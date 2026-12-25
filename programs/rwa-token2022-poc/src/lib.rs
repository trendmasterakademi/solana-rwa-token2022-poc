#![allow(unexpected_cfgs, deprecated)]

use anchor_lang::prelude::*;
use anchor_spl::token_2022::spl_token_2022::extension::permanent_delegate::PermanentDelegate;
use anchor_spl::token_2022::spl_token_2022::extension::transfer_hook::TransferHookAccount;
use anchor_spl::token_2022::spl_token_2022::extension::{
    BaseStateWithExtensions, PodStateWithExtensions,
};
use anchor_spl::token_2022::spl_token_2022::pod::{PodAccount, PodMint};
use anchor_spl::token_interface::{
    burn_checked, freeze_account, thaw_account, transfer_checked, BurnChecked, FreezeAccount,
    Mint, ThawAccount, Token2022, TokenAccount, TransferChecked,
};
use rwa_compliance_core::{
    plan_permissioned_redemption_or_clawback, validate_transfer_hook, ComplianceError,
    HookExecutionContext, InvestorComplianceState, PolicyConfig,
};
use spl_discriminator::SplDiscriminate;
use spl_tlv_account_resolution::account::ExtraAccountMeta;
use spl_tlv_account_resolution::seeds::Seed;
use spl_tlv_account_resolution::state::ExtraAccountMetaList;
use spl_transfer_hook_interface::instruction::ExecuteInstruction;

declare_id!("RWA7k22PoC111111111111111111111111111111111");

pub const POLICY_SEED: &[u8] = b"rwa-policy";
pub const INVESTOR_SEED: &[u8] = b"investor";
pub const EXTRA_METAS_SEED: &[u8] = b"extra-account-metas";

#[program]
pub mod rwa_token2022_poc {
    use super::*;

    /// Initializes the mint-scoped regulatory policy PDA.
    ///
    /// In the recommended Token-2022 RWA setup, this `policy_state` PDA is
    /// designated as both `PermanentDelegate` and `FreezeAuthority` on the
    /// Token-2022 mint so redemptions and clawbacks can execute atomically.
    pub fn initialize_policy(
        ctx: Context<InitializePolicy>,
        allowed_jurisdictions_mask: u32,
        enforce_default_frozen_custody: bool,
        max_single_transfer_amount: u64,
    ) -> Result<()> {
        let policy = &mut ctx.accounts.policy_state;
        policy.mint = ctx.accounts.mint.key();
        policy.compliance_authority = ctx.accounts.compliance_authority.key();
        policy.redemption_authority = ctx.accounts.redemption_authority.key();
        policy.paused = false;
        policy.allowed_jurisdictions_mask = allowed_jurisdictions_mask;
        policy.enforce_default_frozen_custody = enforce_default_frozen_custody;
        policy.max_single_transfer_amount = max_single_transfer_amount;
        policy.bump = ctx.bumps.policy_state;
        Ok(())
    }

    /// Updates emergency pause or jurisdiction bitmask parameters.
    pub fn update_policy(
        ctx: Context<UpdatePolicy>,
        paused: bool,
        allowed_jurisdictions_mask: u32,
        max_single_transfer_amount: u64,
    ) -> Result<()> {
        let policy = &mut ctx.accounts.policy_state;
        policy.paused = paused;
        policy.allowed_jurisdictions_mask = allowed_jurisdictions_mask;
        policy.max_single_transfer_amount = max_single_transfer_amount;
        Ok(())
    }

    /// Creates or updates an investor KYC, jurisdiction, sanction, and lockup PDA.
    pub fn upsert_investor_record(
        ctx: Context<UpsertInvestorRecord>,
        kyc_verified: bool,
        kyc_expires_at: i64,
        jurisdiction_bit: u32,
        sanctioned: bool,
        lockup_until: i64,
    ) -> Result<()> {
        let record = &mut ctx.accounts.investor_record;
        record.mint = ctx.accounts.mint.key();
        record.wallet = ctx.accounts.investor_wallet.key();
        record.kyc_verified = kyc_verified;
        record.kyc_expires_at = kyc_expires_at;
        record.jurisdiction_bit = jurisdiction_bit;
        record.sanctioned = sanctioned;
        record.lockup_until = lockup_until;
        record.bump = ctx.bumps.investor_record;
        Ok(())
    }

    /// Initializes the `ExtraAccountMetaList` PDA required by `spl-token-2022`
    /// to resolve compliance accounts dynamically during `transfer_checked`.
    ///
    /// Account index layout during `ExecuteInstruction`:
    /// - 0: source token account
    /// - 1: mint
    /// - 2: destination token account
    /// - 3: source authority / delegate
    /// - 4: extra_account_meta_list PDA
    /// - 5: policy_state PDA `["rwa-policy", mint]`
    /// - 6: sender_investor_record PDA `["investor", mint, source_token.owner]`
    /// - 7: receiver_investor_record PDA `["investor", mint, destination_token.owner]`
    pub fn initialize_extra_account_meta_list(
        ctx: Context<InitializeExtraAccountMetaList>,
    ) -> Result<()> {
        let account_metas = vec![
            // Index 5: PolicyState PDA
            ExtraAccountMeta::new_with_seeds(
                &[
                    Seed::Literal {
                        bytes: POLICY_SEED.to_vec(),
                    },
                    Seed::AccountKey { index: 1 },
                ],
                false,
                false,
            )
            .map_err(|_| error!(RwaError::ExtraMetaSerializationFailed))?,
            // Index 6: Sender InvestorRecord PDA (owner sits at byte offset 32..64 of SPL TokenAccount)
            ExtraAccountMeta::new_with_seeds(
                &[
                    Seed::Literal {
                        bytes: INVESTOR_SEED.to_vec(),
                    },
                    Seed::AccountKey { index: 1 },
                    Seed::AccountData {
                        account_index: 0,
                        data_index: 32,
                        length: 32,
                    },
                ],
                false,
                false,
            )
            .map_err(|_| error!(RwaError::ExtraMetaSerializationFailed))?,
            // Index 7: Receiver InvestorRecord PDA (owner sits at byte offset 32..64 of destination TokenAccount)
            ExtraAccountMeta::new_with_seeds(
                &[
                    Seed::Literal {
                        bytes: INVESTOR_SEED.to_vec(),
                    },
                    Seed::AccountKey { index: 1 },
                    Seed::AccountData {
                        account_index: 2,
                        data_index: 32,
                        length: 32,
                    },
                ],
                false,
                false,
            )
            .map_err(|_| error!(RwaError::ExtraMetaSerializationFailed))?,
        ];

        let mut data = ctx.accounts.extra_account_meta_list.try_borrow_mut_data()?;
        ExtraAccountMetaList::init::<ExecuteInstruction>(&mut data, &account_metas)
            .map_err(|_| error!(RwaError::ExtraMetaSerializationFailed))?;
        Ok(())
    }

    /// Token-2022 Transfer Hook entrypoint wired directly to the 8-byte
    /// `spl-transfer-hook-interface:execute` discriminator via Anchor 0.31+.
    #[instruction(discriminator = ExecuteInstruction::SPL_DISCRIMINATOR_SLICE)]
    pub fn transfer_hook(ctx: Context<TransferHook>, amount: u64) -> Result<()> {
        let is_currently_transferring =
            is_source_account_transferring(&ctx.accounts.source_token)?;

        let policy_key = ctx.accounts.policy_state.key();
        let is_permanent_delegate_authority = ctx.accounts.authority.key() == policy_key
            && mint_has_permanent_delegate(&ctx.accounts.mint, &policy_key)?;

        let clock = Clock::get()?;
        let core_policy = ctx.accounts.policy_state.to_core_policy();
        let sender_state = ctx.accounts.sender_investor_record.to_core_state();
        let receiver_state = ctx.accounts.receiver_investor_record.to_core_state();
        let hook_ctx = HookExecutionContext {
            is_currently_transferring,
            is_permanent_delegate_authority,
            amount,
            now_ts: clock.unix_timestamp,
        };

        validate_transfer_hook(&core_policy, &sender_state, &receiver_state, &hook_ctx)
            .map_err(map_compliance_error)?;
        Ok(())
    }

    /// Permissioned burn workflow for regulated redemptions.
    ///
    /// Coordinates `FreezeAuthority` and `PermanentDelegate` atomically:
    /// 1. Validates `redemption_authority` signature and balance invariants.
    /// 2. Temporarily thaws `investor_token` if currently frozen.
    /// 3. Executes `burn_checked` signed by `policy_state` (`PermanentDelegate`).
    /// 4. Re-freezes `investor_token` inside the same transaction when required.
    pub fn redeem_permissioned(
        ctx: Context<RedeemPermissioned>,
        amount: u64,
        preserve_frozen_after: bool,
    ) -> Result<()> {
        let expected_authority = ctx.accounts.policy_state.redemption_authority;
        let caller_authorized = ctx.accounts.redemption_authority.key() == expected_authority;
        let was_frozen = ctx.accounts.investor_token.is_frozen();
        let core_policy = ctx.accounts.policy_state.to_core_policy();

        let plan = plan_permissioned_redemption_or_clawback(
            &core_policy,
            caller_authorized,
            was_frozen,
            preserve_frozen_after,
            ctx.accounts.investor_token.amount,
            amount,
        )
        .map_err(map_compliance_error)?;

        let mint_key = ctx.accounts.mint.key();
        let signer_seeds: &[&[&[u8]]] = &[&[
            POLICY_SEED,
            mint_key.as_ref(),
            &[ctx.accounts.policy_state.bump],
        ]];

        if plan.requires_pre_thaw {
            thaw_account(CpiContext::new_with_signer(
                ctx.accounts.token_program.to_account_info(),
                ThawAccount {
                    account: ctx.accounts.investor_token.to_account_info(),
                    mint: ctx.accounts.mint.to_account_info(),
                    authority: ctx.accounts.policy_state.to_account_info(),
                },
                signer_seeds,
            ))?;
        }

        if plan.execute_delegate_action {
            burn_checked(
                CpiContext::new_with_signer(
                    ctx.accounts.token_program.to_account_info(),
                    BurnChecked {
                        mint: ctx.accounts.mint.to_account_info(),
                        from: ctx.accounts.investor_token.to_account_info(),
                        authority: ctx.accounts.policy_state.to_account_info(),
                    },
                    signer_seeds,
                ),
                amount,
                ctx.accounts.mint.decimals,
            )?;
        }

        if plan.requires_post_freeze {
            freeze_account(CpiContext::new_with_signer(
                ctx.accounts.token_program.to_account_info(),
                FreezeAccount {
                    account: ctx.accounts.investor_token.to_account_info(),
                    mint: ctx.accounts.mint.to_account_info(),
                    authority: ctx.accounts.policy_state.to_account_info(),
                },
                signer_seeds,
            ))?;
        }

        Ok(())
    }

    /// Regulatory recovery / clawback from a frozen or sanctioned account into
    /// a verified compliance treasury account.
    ///
    /// Note: `transfer_checked` via `PermanentDelegate` still invokes
    /// `transfer_hook`, so callers pass the resolved hook accounts via
    /// `remaining_accounts` (typically packed inside a `v0` transaction + ALT).
    pub fn clawback_frozen<'info>(
        ctx: Context<'_, '_, '_, 'info, ClawbackFrozen<'info>>,
        amount: u64,
    ) -> Result<()> {
        let expected_authority = ctx.accounts.policy_state.compliance_authority;
        let caller_authorized = ctx.accounts.compliance_authority.key() == expected_authority;
        let was_frozen = ctx.accounts.source_token.is_frozen();
        let core_policy = ctx.accounts.policy_state.to_core_policy();

        let plan = plan_permissioned_redemption_or_clawback(
            &core_policy,
            caller_authorized,
            was_frozen,
            true,
            ctx.accounts.source_token.amount,
            amount,
        )
        .map_err(map_compliance_error)?;

        let mint_key = ctx.accounts.mint.key();
        let signer_seeds: &[&[&[u8]]] = &[&[
            POLICY_SEED,
            mint_key.as_ref(),
            &[ctx.accounts.policy_state.bump],
        ]];

        if plan.requires_pre_thaw {
            thaw_account(CpiContext::new_with_signer(
                ctx.accounts.token_program.to_account_info(),
                ThawAccount {
                    account: ctx.accounts.source_token.to_account_info(),
                    mint: ctx.accounts.mint.to_account_info(),
                    authority: ctx.accounts.policy_state.to_account_info(),
                },
                signer_seeds,
            ))?;
        }

        let mut transfer_cpi = CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            TransferChecked {
                from: ctx.accounts.source_token.to_account_info(),
                mint: ctx.accounts.mint.to_account_info(),
                to: ctx.accounts.treasury_token.to_account_info(),
                authority: ctx.accounts.policy_state.to_account_info(),
            },
            signer_seeds,
        );
        transfer_cpi.remaining_accounts = ctx.remaining_accounts.to_vec();

        transfer_checked(transfer_cpi, amount, ctx.accounts.mint.decimals)?;

        if plan.requires_post_freeze {
            freeze_account(CpiContext::new_with_signer(
                ctx.accounts.token_program.to_account_info(),
                FreezeAccount {
                    account: ctx.accounts.source_token.to_account_info(),
                    mint: ctx.accounts.mint.to_account_info(),
                    authority: ctx.accounts.policy_state.to_account_info(),
                },
                signer_seeds,
            ))?;
        }

        Ok(())
    }
}

fn is_source_account_transferring(source_token: &InterfaceAccount<TokenAccount>) -> Result<bool> {
    let account_info = source_token.to_account_info();
    let account_data = account_info.try_borrow_data()?;
    let pod_state = PodStateWithExtensions::<PodAccount>::unpack(&account_data)
        .map_err(|_| error!(RwaError::InvalidToken2022ExtensionState))?;
    let hook_ext = pod_state
        .get_extension::<TransferHookAccount>()
        .map_err(|_| error!(RwaError::InvalidToken2022ExtensionState))?;
    Ok(bool::from(hook_ext.transferring))
}

fn mint_has_permanent_delegate(
    mint: &InterfaceAccount<Mint>,
    expected_delegate: &Pubkey,
) -> Result<bool> {
    let mint_info = mint.to_account_info();
    let mint_data = mint_info.try_borrow_data()?;
    let pod_mint = PodStateWithExtensions::<PodMint>::unpack(&mint_data)
        .map_err(|_| error!(RwaError::InvalidToken2022ExtensionState))?;
    match pod_mint.get_extension::<PermanentDelegate>() {
        Ok(ext) => {
            let configured = Option::<Pubkey>::from(ext.delegate);
            Ok(configured == Some(*expected_delegate))
        }
        Err(_) => Ok(false),
    }
}

fn map_compliance_error(err: ComplianceError) -> Error {
    match err {
        ComplianceError::ProtocolPaused => error!(RwaError::ProtocolPaused),
        ComplianceError::NotTransferringContext => error!(RwaError::NotTransferringContext),
        ComplianceError::ZeroTransferAmount => error!(RwaError::ZeroTransferAmount),
        ComplianceError::TransferExceedsSingleLimit => error!(RwaError::TransferExceedsSingleLimit),
        ComplianceError::SenderKycMissing => error!(RwaError::SenderKycMissing),
        ComplianceError::SenderKycExpired => error!(RwaError::SenderKycExpired),
        ComplianceError::SenderSanctioned => error!(RwaError::SenderSanctioned),
        ComplianceError::SenderLockupActive => error!(RwaError::SenderLockupActive),
        ComplianceError::SenderJurisdictionRestricted => {
            error!(RwaError::SenderJurisdictionRestricted)
        }
        ComplianceError::ReceiverKycMissing => error!(RwaError::ReceiverKycMissing),
        ComplianceError::ReceiverKycExpired => error!(RwaError::ReceiverKycExpired),
        ComplianceError::ReceiverSanctioned => error!(RwaError::ReceiverSanctioned),
        ComplianceError::ReceiverJurisdictionRestricted => {
            error!(RwaError::ReceiverJurisdictionRestricted)
        }
        ComplianceError::UnauthorizedRedemptionCaller => {
            error!(RwaError::UnauthorizedRedemptionCaller)
        }
        ComplianceError::InsufficientRedemptionBalance => {
            error!(RwaError::InsufficientRedemptionBalance)
        }
        ComplianceError::UnprotectedHolderSelfBurnPossible => {
            error!(RwaError::UnprotectedHolderSelfBurnPossible)
        }
    }
}

#[account]
#[derive(InitSpace)]
pub struct PolicyState {
    pub mint: Pubkey,
    pub compliance_authority: Pubkey,
    pub redemption_authority: Pubkey,
    pub paused: bool,
    pub allowed_jurisdictions_mask: u32,
    pub enforce_default_frozen_custody: bool,
    pub max_single_transfer_amount: u64,
    pub bump: u8,
}

impl PolicyState {
    pub fn to_core_policy(&self) -> PolicyConfig {
        PolicyConfig {
            paused: self.paused,
            allowed_jurisdictions_mask: self.allowed_jurisdictions_mask,
            enforce_default_frozen_custody: self.enforce_default_frozen_custody,
            max_single_transfer_amount: self.max_single_transfer_amount,
        }
    }
}

#[account]
#[derive(InitSpace)]
pub struct InvestorRecord {
    pub mint: Pubkey,
    pub wallet: Pubkey,
    pub kyc_verified: bool,
    pub kyc_expires_at: i64,
    pub jurisdiction_bit: u32,
    pub sanctioned: bool,
    pub lockup_until: i64,
    pub bump: u8,
}

impl InvestorRecord {
    pub fn to_core_state(&self) -> InvestorComplianceState {
        InvestorComplianceState {
            kyc_verified: self.kyc_verified,
            kyc_expires_at: self.kyc_expires_at,
            jurisdiction_bit: self.jurisdiction_bit,
            sanctioned: self.sanctioned,
            lockup_until: self.lockup_until,
        }
    }
}

#[derive(Accounts)]
pub struct InitializePolicy<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    pub compliance_authority: Signer<'info>,
    /// CHECK: Stored as designated redemption authority pubkey.
    pub redemption_authority: UncheckedAccount<'info>,
    #[account(mint::token_program = token_program)]
    pub mint: InterfaceAccount<'info, Mint>,
    #[account(
        init,
        payer = payer,
        space = 8 + PolicyState::INIT_SPACE,
        seeds = [POLICY_SEED, mint.key().as_ref()],
        bump,
    )]
    pub policy_state: Account<'info, PolicyState>,
    pub token_program: Program<'info, Token2022>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct UpdatePolicy<'info> {
    pub compliance_authority: Signer<'info>,
    #[account(
        mut,
        seeds = [POLICY_SEED, policy_state.mint.as_ref()],
        bump = policy_state.bump,
        has_one = compliance_authority,
    )]
    pub policy_state: Account<'info, PolicyState>,
}

#[derive(Accounts)]
pub struct UpsertInvestorRecord<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    pub compliance_authority: Signer<'info>,
    pub mint: InterfaceAccount<'info, Mint>,
    /// CHECK: Wallet address being registered in the compliance registry.
    pub investor_wallet: UncheckedAccount<'info>,
    #[account(
        seeds = [POLICY_SEED, mint.key().as_ref()],
        bump = policy_state.bump,
        has_one = compliance_authority,
    )]
    pub policy_state: Account<'info, PolicyState>,
    #[account(
        init_if_needed,
        payer = payer,
        space = 8 + InvestorRecord::INIT_SPACE,
        seeds = [INVESTOR_SEED, mint.key().as_ref(), investor_wallet.key().as_ref()],
        bump,
    )]
    pub investor_record: Account<'info, InvestorRecord>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct InitializeExtraAccountMetaList<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    pub compliance_authority: Signer<'info>,
    pub mint: InterfaceAccount<'info, Mint>,
    #[account(
        seeds = [POLICY_SEED, mint.key().as_ref()],
        bump = policy_state.bump,
        has_one = compliance_authority,
    )]
    pub policy_state: Account<'info, PolicyState>,
    /// CHECK: Allocated with exact space for 3 `ExtraAccountMeta` entries.
    #[account(
        init,
        payer = payer,
        space = ExtraAccountMetaList::size_of(3).unwrap(),
        seeds = [EXTRA_METAS_SEED, mint.key().as_ref()],
        bump,
    )]
    pub extra_account_meta_list: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct TransferHook<'info> {
    #[account(token::mint = mint)]
    pub source_token: InterfaceAccount<'info, TokenAccount>,
    pub mint: InterfaceAccount<'info, Mint>,
    #[account(token::mint = mint)]
    pub destination_token: InterfaceAccount<'info, TokenAccount>,
    /// CHECK: Source owner or PermanentDelegate PDA resolved by Token-2022.
    pub authority: UncheckedAccount<'info>,
    /// CHECK: Validated by PDA seeds against the mint.
    #[account(seeds = [EXTRA_METAS_SEED, mint.key().as_ref()], bump)]
    pub extra_account_meta_list: UncheckedAccount<'info>,
    #[account(seeds = [POLICY_SEED, mint.key().as_ref()], bump = policy_state.bump)]
    pub policy_state: Account<'info, PolicyState>,
    #[account(
        seeds = [INVESTOR_SEED, mint.key().as_ref(), source_token.owner.as_ref()],
        bump = sender_investor_record.bump,
    )]
    pub sender_investor_record: Account<'info, InvestorRecord>,
    #[account(
        seeds = [INVESTOR_SEED, mint.key().as_ref(), destination_token.owner.as_ref()],
        bump = receiver_investor_record.bump,
    )]
    pub receiver_investor_record: Account<'info, InvestorRecord>,
}

#[derive(Accounts)]
pub struct RedeemPermissioned<'info> {
    pub redemption_authority: Signer<'info>,
    #[account(mut, mint::token_program = token_program)]
    pub mint: InterfaceAccount<'info, Mint>,
    #[account(
        mut,
        token::mint = mint,
        token::token_program = token_program,
    )]
    pub investor_token: InterfaceAccount<'info, TokenAccount>,
    #[account(
        seeds = [POLICY_SEED, mint.key().as_ref()],
        bump = policy_state.bump,
    )]
    pub policy_state: Account<'info, PolicyState>,
    pub token_program: Program<'info, Token2022>,
}

#[derive(Accounts)]
pub struct ClawbackFrozen<'info> {
    pub compliance_authority: Signer<'info>,
    #[account(mint::token_program = token_program)]
    pub mint: InterfaceAccount<'info, Mint>,
    #[account(
        mut,
        token::mint = mint,
        token::token_program = token_program,
    )]
    pub source_token: InterfaceAccount<'info, TokenAccount>,
    #[account(
        mut,
        token::mint = mint,
        token::token_program = token_program,
    )]
    pub treasury_token: InterfaceAccount<'info, TokenAccount>,
    #[account(
        seeds = [POLICY_SEED, mint.key().as_ref()],
        bump = policy_state.bump,
    )]
    pub policy_state: Account<'info, PolicyState>,
    pub token_program: Program<'info, Token2022>,
}

#[error_code]
pub enum RwaError {
    #[msg("Protocol transfers are currently paused by compliance authority")]
    ProtocolPaused,
    #[msg("Transfer Hook invoked outside an active Token-2022 transfer")]
    NotTransferringContext,
    #[msg("Transfer or burn amount must be greater than zero")]
    ZeroTransferAmount,
    #[msg("Transfer exceeds single transaction policy ceiling")]
    TransferExceedsSingleLimit,
    #[msg("Sender wallet lacks verified KYC record")]
    SenderKycMissing,
    #[msg("Sender KYC attestation has expired")]
    SenderKycExpired,
    #[msg("Sender wallet is flagged under sanctions screening")]
    SenderSanctioned,
    #[msg("Sender tokens remain under regulatory lockup")]
    SenderLockupActive,
    #[msg("Sender jurisdiction is not permitted for this asset")]
    SenderJurisdictionRestricted,
    #[msg("Receiver wallet lacks verified KYC record")]
    ReceiverKycMissing,
    #[msg("Receiver KYC attestation has expired")]
    ReceiverKycExpired,
    #[msg("Receiver wallet is flagged under sanctions screening")]
    ReceiverSanctioned,
    #[msg("Receiver jurisdiction is not permitted for this asset")]
    ReceiverJurisdictionRestricted,
    #[msg("Caller is not authorized to execute permissioned redemption or clawback")]
    UnauthorizedRedemptionCaller,
    #[msg("Token account balance is lower than requested burn or clawback amount")]
    InsufficientRedemptionBalance,
    #[msg("Unilateral holder self-burn is possible unless default frozen custody is enabled")]
    UnprotectedHolderSelfBurnPossible,
    #[msg("Failed to initialize or serialize ExtraAccountMetaList TLV state")]
    ExtraMetaSerializationFailed,
    #[msg("Failed to unpack Token-2022 TransferHookAccount extension state")]
    InvalidToken2022ExtensionState,
}
