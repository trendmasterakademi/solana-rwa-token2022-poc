#![forbid(unsafe_code)]

//! Deterministic compliance validation and SPL Token-2022 extension
//! interaction rules for regulated real-world asset (RWA) tokens.
//!
//! Keeping invariant checks in a zero-dependency crate allows instant property
//! testing and static analysis independent of SBF validator runtime overhead,
//! while the Anchor on-chain program calls the exact same state machine.

/// Domain-level errors mapped directly to Anchor `#[error_code]` variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComplianceError {
    ProtocolPaused,
    NotTransferringContext,
    ZeroTransferAmount,
    TransferExceedsSingleLimit,
    SenderKycMissing,
    SenderKycExpired,
    SenderSanctioned,
    SenderLockupActive,
    SenderJurisdictionRestricted,
    ReceiverKycMissing,
    ReceiverKycExpired,
    ReceiverSanctioned,
    ReceiverJurisdictionRestricted,
    UnauthorizedRedemptionCaller,
    InsufficientRedemptionBalance,
    UnprotectedHolderSelfBurnPossible,
}

/// Mint-scoped regulatory policy configuration stored in the `PolicyState` PDA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyConfig {
    pub paused: bool,
    pub allowed_jurisdictions_mask: u32,
    pub enforce_default_frozen_custody: bool,
    pub max_single_transfer_amount: u64,
}

/// Per-wallet compliance state stored in the `InvestorRecord` PDA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvestorComplianceState {
    pub kyc_verified: bool,
    pub kyc_expires_at: i64,
    pub jurisdiction_bit: u32,
    pub sanctioned: bool,
    pub lockup_until: i64,
}

/// Runtime context extracted during a Token-2022 `TransferHook` CPI call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookExecutionContext {
    /// Must reflect `bool::from(TransferHookAccount.transferring)` on the
    /// source token account to prevent direct external CPI spoofing.
    pub is_currently_transferring: bool,
    /// True only when the active transfer authority is the mint's designated
    /// `PermanentDelegate` PDA executing an authorized clawback or recovery.
    pub is_permanent_delegate_authority: bool,
    pub amount: u64,
    pub now_ts: i64,
}

/// Atomic CPI execution plan required to perform permissioned burn or
/// regulatory clawback on potentially frozen Token-2022 accounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtomicCpiPlan {
    pub requires_pre_thaw: bool,
    pub execute_delegate_action: bool,
    pub requires_post_freeze: bool,
}

/// Validates a Token-2022 `TransferHook` execution.
///
/// Key compatibility rule:
/// - Standard peer transfers require both sender and receiver to hold active,
///   unexpired KYC in allowed jurisdictions, with sender lockup expired and
///   neither wallet sanctioned.
/// - Authorized `PermanentDelegate` clawbacks MUST still pass `TransferHook`
///   because `spl-token-2022` invokes the hook on delegate transfers too.
///   In that recovery path, a sanctioned or expired-KYC source wallet is
///   permitted to be swept into a verified compliance treasury receiver.
pub fn validate_transfer_hook(
    policy: &PolicyConfig,
    sender: &InvestorComplianceState,
    receiver: &InvestorComplianceState,
    ctx: &HookExecutionContext,
) -> Result<(), ComplianceError> {
    if !ctx.is_currently_transferring {
        return Err(ComplianceError::NotTransferringContext);
    }

    if ctx.amount == 0 {
        return Err(ComplianceError::ZeroTransferAmount);
    }

    if policy.paused && !ctx.is_permanent_delegate_authority {
        return Err(ComplianceError::ProtocolPaused);
    }

    if !receiver.kyc_verified {
        return Err(ComplianceError::ReceiverKycMissing);
    }

    if receiver.kyc_expires_at <= ctx.now_ts {
        return Err(ComplianceError::ReceiverKycExpired);
    }

    if receiver.sanctioned {
        return Err(ComplianceError::ReceiverSanctioned);
    }

    if (policy.allowed_jurisdictions_mask & receiver.jurisdiction_bit) == 0 {
        return Err(ComplianceError::ReceiverJurisdictionRestricted);
    }

    // PermanentDelegate recovery/clawback transfers bypass sender-side
    // restrictions and single-transfer caps while still enforcing that the
    // destination treasury/custody account is verified and eligible.
    if ctx.is_permanent_delegate_authority {
        return Ok(());
    }

    if policy.max_single_transfer_amount > 0 && ctx.amount > policy.max_single_transfer_amount {
        return Err(ComplianceError::TransferExceedsSingleLimit);
    }

    if !sender.kyc_verified {
        return Err(ComplianceError::SenderKycMissing);
    }

    if sender.kyc_expires_at <= ctx.now_ts {
        return Err(ComplianceError::SenderKycExpired);
    }

    if sender.sanctioned {
        return Err(ComplianceError::SenderSanctioned);
    }

    if ctx.now_ts < sender.lockup_until {
        return Err(ComplianceError::SenderLockupActive);
    }

    if (policy.allowed_jurisdictions_mask & sender.jurisdiction_bit) == 0 {
        return Err(ComplianceError::SenderJurisdictionRestricted);
    }

    Ok(())
}

/// Computes and validates the atomic CPI sequence for permissioned burn
/// (issuer redemption) or regulatory clawback on a Token-2022 account.
///
/// Key compatibility rule:
/// In `spl-token-2022`, a frozen token account rejects `burn_checked` and
/// `transfer_checked` even when signed by the `PermanentDelegate`. The
/// controller PDA holding both `FreezeAuthority` and `PermanentDelegate` must
/// atomically thaw, execute the burn/transfer, and re-freeze if required.
pub fn plan_permissioned_redemption_or_clawback(
    policy: &PolicyConfig,
    caller_is_authorized: bool,
    account_is_frozen: bool,
    preserve_account_frozen_after: bool,
    account_balance: u64,
    action_amount: u64,
) -> Result<AtomicCpiPlan, ComplianceError> {
    if !caller_is_authorized {
        return Err(ComplianceError::UnauthorizedRedemptionCaller);
    }

    if action_amount == 0 {
        return Err(ComplianceError::ZeroTransferAmount);
    }

    if account_balance < action_amount {
        return Err(ComplianceError::InsufficientRedemptionBalance);
    }

    let requires_pre_thaw = account_is_frozen;
    let requires_post_freeze = account_is_frozen
        || preserve_account_frozen_after
        || policy.enforce_default_frozen_custody;

    Ok(AtomicCpiPlan {
        requires_pre_thaw,
        execute_delegate_action: true,
        requires_post_freeze,
    })
}

/// Validates whether unilateral holder self-burn is blocked at the mint level.
///
/// Because `spl_token_2022::instruction::burn_checked` does NOT invoke
/// `TransferHook`, a mint that leaves investor token accounts thawed allows
/// holders to unilaterally burn their own balances. Blocking holder self-burn
/// requires `DefaultAccountState::Frozen` custody with atomic wrapper CPIs.
pub fn assert_holder_self_burn_blocked(policy: &PolicyConfig) -> Result<(), ComplianceError> {
    if !policy.enforce_default_frozen_custody {
        return Err(ComplianceError::UnprotectedHolderSelfBurnPossible);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const JUR_UAE: u32 = 1 << 0;
    const JUR_CH: u32 = 1 << 1;
    const JUR_SG: u32 = 1 << 2;
    const JUR_BLOCKED: u32 = 1 << 7;

    fn sample_policy() -> PolicyConfig {
        PolicyConfig {
            paused: false,
            allowed_jurisdictions_mask: JUR_UAE | JUR_CH | JUR_SG,
            enforce_default_frozen_custody: true,
            max_single_transfer_amount: 1_000_000,
        }
    }

    fn compliant_investor(jurisdiction_bit: u32) -> InvestorComplianceState {
        InvestorComplianceState {
            kyc_verified: true,
            kyc_expires_at: 2_000_000_000,
            jurisdiction_bit,
            sanctioned: false,
            lockup_until: 1_700_000_000,
        }
    }

    fn active_transfer_ctx(amount: u64) -> HookExecutionContext {
        HookExecutionContext {
            is_currently_transferring: true,
            is_permanent_delegate_authority: false,
            amount,
            now_ts: 1_800_000_000,
        }
    }

    #[test]
    fn allows_compliant_kyc_peer_transfer() {
        let policy = sample_policy();
        let sender = compliant_investor(JUR_UAE);
        let receiver = compliant_investor(JUR_CH);
        let ctx = active_transfer_ctx(250_000);

        assert_eq!(validate_transfer_hook(&policy, &sender, &receiver, &ctx), Ok(()));
    }

    #[test]
    fn rejects_direct_hook_invocation_when_not_transferring() {
        let policy = sample_policy();
        let sender = compliant_investor(JUR_UAE);
        let receiver = compliant_investor(JUR_SG);
        let mut ctx = active_transfer_ctx(10_000);
        ctx.is_currently_transferring = false;

        assert_eq!(
            validate_transfer_hook(&policy, &sender, &receiver, &ctx),
            Err(ComplianceError::NotTransferringContext)
        );
    }

    #[test]
    fn rejects_peer_transfer_when_protocol_paused() {
        let mut policy = sample_policy();
        policy.paused = true;
        let sender = compliant_investor(JUR_UAE);
        let receiver = compliant_investor(JUR_UAE);
        let ctx = active_transfer_ctx(50_000);

        assert_eq!(
            validate_transfer_hook(&policy, &sender, &receiver, &ctx),
            Err(ComplianceError::ProtocolPaused)
        );
    }

    #[test]
    fn rejects_expired_receiver_kyc() {
        let policy = sample_policy();
        let sender = compliant_investor(JUR_UAE);
        let mut receiver = compliant_investor(JUR_UAE);
        receiver.kyc_expires_at = 1_750_000_000;
        let ctx = active_transfer_ctx(50_000);

        assert_eq!(
            validate_transfer_hook(&policy, &sender, &receiver, &ctx),
            Err(ComplianceError::ReceiverKycExpired)
        );
    }

    #[test]
    fn rejects_restricted_jurisdiction_bitmask() {
        let policy = sample_policy();
        let sender = compliant_investor(JUR_UAE);
        let receiver = compliant_investor(JUR_BLOCKED);
        let ctx = active_transfer_ctx(50_000);

        assert_eq!(
            validate_transfer_hook(&policy, &sender, &receiver, &ctx),
            Err(ComplianceError::ReceiverJurisdictionRestricted)
        );
    }

    #[test]
    fn rejects_transfer_during_active_sender_lockup() {
        let policy = sample_policy();
        let mut sender = compliant_investor(JUR_UAE);
        sender.lockup_until = 1_900_000_000;
        let receiver = compliant_investor(JUR_SG);
        let ctx = active_transfer_ctx(50_000);

        assert_eq!(
            validate_transfer_hook(&policy, &sender, &receiver, &ctx),
            Err(ComplianceError::SenderLockupActive)
        );
    }

    #[test]
    fn rejects_sanctioned_sender_in_peer_transfer() {
        let policy = sample_policy();
        let mut sender = compliant_investor(JUR_UAE);
        sender.sanctioned = true;
        let receiver = compliant_investor(JUR_UAE);
        let ctx = active_transfer_ctx(50_000);

        assert_eq!(
            validate_transfer_hook(&policy, &sender, &receiver, &ctx),
            Err(ComplianceError::SenderSanctioned)
        );
    }

    #[test]
    fn allows_permanent_delegate_clawback_from_sanctioned_holder_into_treasury() {
        let mut policy = sample_policy();
        policy.paused = true;
        let mut sanctioned_holder = compliant_investor(JUR_BLOCKED);
        sanctioned_holder.sanctioned = true;
        sanctioned_holder.kyc_expires_at = 1_000_000;
        let verified_treasury = compliant_investor(JUR_UAE);

        let ctx = HookExecutionContext {
            is_currently_transferring: true,
            is_permanent_delegate_authority: true,
            amount: 5_000_000,
            now_ts: 1_800_000_000,
        };

        assert_eq!(
            validate_transfer_hook(&policy, &sanctioned_holder, &verified_treasury, &ctx),
            Ok(())
        );
    }

    #[test]
    fn plans_atomic_thaw_burn_refreeze_for_frozen_account_redemption() {
        let policy = sample_policy();
        let plan =
            plan_permissioned_redemption_or_clawback(&policy, true, true, true, 500_000, 200_000)
                .expect("authorized redemption on frozen account must produce atomic plan");

        assert_eq!(
            plan,
            AtomicCpiPlan {
                requires_pre_thaw: true,
                execute_delegate_action: true,
                requires_post_freeze: true,
            }
        );
    }

    #[test]
    fn rejects_unauthorized_redemption_and_flags_unprotected_self_burn() {
        let mut policy = sample_policy();
        assert_eq!(
            plan_permissioned_redemption_or_clawback(&policy, false, true, true, 500_000, 100_000),
            Err(ComplianceError::UnauthorizedRedemptionCaller)
        );
        assert_eq!(
            plan_permissioned_redemption_or_clawback(&policy, true, false, false, 50_000, 100_000),
            Err(ComplianceError::InsufficientRedemptionBalance)
        );

        assert_eq!(assert_holder_self_burn_blocked(&policy), Ok(()));
        policy.enforce_default_frozen_custody = false;
        assert_eq!(
            assert_holder_self_burn_blocked(&policy),
            Err(ComplianceError::UnprotectedHolderSelfBurnPossible)
        );
    }
}
