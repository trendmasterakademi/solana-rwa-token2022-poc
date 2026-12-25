# SPL Token-2022 RWA Extension Compatibility Matrix

This document summarizes the runtime interaction behavior validated in this technical proof of concept when combining **Transfer Hook**, **Permanent Delegate**, **Freeze Authority / DefaultAccountState**, and **Permissioned Burn** for regulated real-world asset (RWA) tokens on Solana.

---

## 1. Extension Interaction Summary

| Scenario | Extensions Involved | Native `spl-token-2022` Behavior | PoC Mitigation & Design Pattern |
| :--- | :--- | :--- | :--- |
| **Peer-to-Peer Investor Transfer** | `TransferHook` | Invokes hook `Execute` via CPI with signer/writable privileges stripped on outer accounts; resolves dynamic PDAs from `ExtraAccountMetaList`. | Uses Anchor `0.31+` custom discriminator (`ExecuteInstruction::SPL_DISCRIMINATOR_SLICE`), verifies `TransferHookAccount.transferring == true`, and checks KYC, expiry, sanction, lockup, and jurisdiction bitmask PDAs. |
| **Direct External Hook Call (Spoofing)** | `TransferHook` | Any external caller or program can invoke the hook program's `Execute` instruction directly outside a real token transfer. | `is_source_account_transferring` unpacks `PodStateWithExtensions::<PodAccount>` and rejects with `NotTransferringContext` whenever `TransferHookAccount.transferring` is `false`. |
| **Holder Unilateral Self-Burn** | `TransferHook` + `BurnChecked` | **Trap:** Standard `burn` / `burn_checked` does **not** trigger `TransferHook`. Any holder of a thawed token account can burn their own regulated tokens unconditionally. | If legal terms forbid unilateral holder burn, mint enables `DefaultAccountState::Frozen` so accounts remain custodially frozen at rest and all redemptions route through `redeem_permissioned`. |
| **Issuer Redemption on Frozen Account** | `PermanentDelegate` + `FreezeAuthority` | **Trap:** Even the `PermanentDelegate` fails with `TokenError::AccountFrozen` when attempting `burn_checked` on a frozen token account. | `policy_state` PDA holds both `FreezeAuthority` and `PermanentDelegate`, executing an atomic single-transaction CPI sequence: `thaw_account` -> `burn_checked` -> `freeze_account`. |
| **Regulatory Clawback from Sanctioned / Frozen Wallet** | `PermanentDelegate` + `FreezeAuthority` + `TransferHook` | **Double Trap:** Account is frozen (blocking `PermanentDelegate`), **and** `transfer_checked` via `PermanentDelegate` still fires `TransferHook` (which would revert on a sanctioned source wallet). | `clawback_frozen` performs atomic `thaw_account` -> `transfer_checked` -> `freeze_account`, while `transfer_hook` inspects `PodMint` `PermanentDelegate` authority so recovery sweeps into a KYC-verified treasury succeed without opening peer transfer loopholes. |
| **Legacy 1,232-Byte Packet Limit** | `TransferHook` (`ExtraAccountMetaList`) | Appending hook program, `ExtraAccountMetaList`, `PolicyState`, and dual `InvestorRecord` PDAs inflates legacy transaction size. | `sdk/rwa-v0-transfer.ts` compiles transfers into `v0` `VersionedTransaction` messages backed by Address Lookup Tables (ALTs) and explicit `ComputeBudgetProgram` limits. |

---

## 2. Validated Negative Test Cases (`crates/rwa-compliance-core`)

1. **`NotTransferringContext`:** Direct invocation of `transfer_hook` when `TransferHookAccount.transferring == false`.
2. **`ProtocolPaused`:** Peer-to-peer transfer rejected during emergency compliance pause (while authorized `PermanentDelegate` treasury recovery remains operational).
3. **`ReceiverKycExpired` / `SenderKycMissing`:** Transfer rejected when either party lacks active, unexpired KYC attestation.
4. **`ReceiverJurisdictionRestricted`:** Bitmask mismatch against `allowed_jurisdictions_mask` reverts deterministically.
5. **`SenderLockupActive`:** Transfer blocked prior to investor `lockup_until` Unix timestamp.
6. **`SenderSanctioned`:** Sanctioned wallet blocked from peer transfers, yet recoverable via authorized `clawback_frozen` into verified treasury.
7. **`UnauthorizedRedemptionCaller` & `InsufficientRedemptionBalance`:** Non-authority signers and over-burn attempts rejected before any `thaw_account` CPI occurs.
8. **`UnprotectedHolderSelfBurnPossible`:** Policy audit helper flags configurations where holder self-burn is unguarded due to disabled `DefaultAccountState::Frozen`.
