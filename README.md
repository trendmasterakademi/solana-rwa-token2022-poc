# Solana RWA Token-2022 Extension Compatibility PoC

Technical proof of concept and reference architecture validating **SPL Token-2022** extension interactions for regulated real-world asset (RWA) tokenization on **Solana** using **Rust** and **Anchor 0.31**.

## Scope & Validated Mechanics

Combining Token-2022 extensions on regulated security or trade-finance tokens introduces non-obvious runtime conflicts that do not appear when testing extensions in isolation. This workspace validates the interplay between:

1. **Transfer Hook (`spl-transfer-hook-interface` + `ExtraAccountMetaList`):**
   - Wired directly to the 8-byte `spl-transfer-hook-interface:execute` discriminator via Anchor `#[instruction(discriminator = ...)]`.
   - Dynamically resolves `PolicyState` PDA, sender `InvestorRecord` PDA, and receiver `InvestorRecord` PDA from token account owner offsets (`32..64`) via `ExtraAccountMetaList`.
   - Unpacks `PodStateWithExtensions::<PodAccount>` on the source token account to assert `TransferHookAccount.transferring == true`, blocking direct external CPI spoofing.
2. **Permanent Delegate & Regulatory Clawback:**
   - Because `transfer_checked` signed by a `PermanentDelegate` still invokes the `TransferHook`, a naive hook blocks court-ordered clawbacks from sanctioned or expired-KYC wallets.
   - The hook verifies `PodMint` `PermanentDelegate` authority against `PolicyState` PDA, allowing authorized recovery sweeps into a KYC-verified treasury while keeping peer transfers strictly locked.
3. **Permissioned Burn & Frozen Account Coordination:**
   - Native `spl-token-2022` `burn_checked` bypasses `TransferHook`, and `Frozen` token accounts reject even `PermanentDelegate` burns and transfers (`AccountFrozen`).
   - `redeem_permissioned` and `clawback_frozen` coordinate `FreezeAuthority` and `PermanentDelegate` under a single controller PDA (`["rwa-policy", mint]`), executing atomic `thaw_account` -> `burn_checked` / `transfer_checked` -> `freeze_account` CPI sequences within one transaction.
4. **Transaction Size & Compute Budgeting:**
   - `sdk/rwa-v0-transfer.ts` demonstrates resolving `ExtraAccountMetaList` accounts into a `v0` `VersionedTransaction` with `AddressLookupTableAccount` (ALT) support and explicit `ComputeBudgetProgram` limits to stay comfortably below Solana's 1,232-byte packet ceiling.

## Repository Structure

```text
.
├── .github/workflows/ci.yml             # Formatting, zero-warning Clippy, test suite & program check
├── crates/rwa-compliance-core/          # Zero-dependency deterministic policy & CPI planning engine
├── programs/rwa-token2022-poc/          # Anchor 0.31 Token-2022 smart contract implementation
├── idl/rwa_token2022_poc.json           # Preliminary Anchor v0.1.0 IDL specification
├── sdk/rwa-v0-transfer.ts               # TypeScript v0 + ALT Transfer Hook client helper
├── docs/EXTENSION_COMPATIBILITY_MATRIX.md
├── Anchor.toml
├── Cargo.toml
└── Dockerfile                           # Containerized solana-verify reproducible build target
```

## Verification & Automated Tests

Run formatting, strict static analysis, and the positive/negative RWA extension compatibility suite:

```bash
cargo fmt --package rwa-compliance-core -- --check
cargo clippy --package rwa-compliance-core --all-targets -- -D warnings
cargo test --package rwa-compliance-core -- --nocapture
```

Typecheck the on-chain Anchor Token-2022 program:

```bash
cargo check --package rwa-token2022-poc
```

Build verifiable SBF binary (requires Docker and `solana-verify` / Anchor CLI `0.31.1`):

```bash
anchor build --verifiable
```

## License

MIT
