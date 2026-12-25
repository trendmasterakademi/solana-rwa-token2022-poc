import {
  AddressLookupTableAccount,
  ComputeBudgetProgram,
  Connection,
  PublicKey,
  Signer,
  TransactionMessage,
  VersionedTransaction,
} from "@solana/web3.js";
import {
  TOKEN_2022_PROGRAM_ID,
  createTransferCheckedWithTransferHookInstruction,
} from "@solana/spl-token";

export interface CompliantTransferParams {
  connection: Connection;
  payer: Signer;
  owner: Signer;
  sourceTokenAccount: PublicKey;
  mint: PublicKey;
  destinationTokenAccount: PublicKey;
  amount: bigint;
  decimals: number;
  lookupTableAddress?: PublicKey;
  computeUnitLimit?: number;
}

/**
 * Builds and signs a v0 VersionedTransaction that resolves all Token-2022
 * Transfer Hook `ExtraAccountMetaList` PDAs (PolicyState, Sender InvestorRecord,
 * Receiver InvestorRecord) and packs static compliance accounts via an Address
 * Lookup Table so multi-PDA transfers never exceed Solana's 1,232-byte limit.
 */
export async function buildCompliantRwaTransferV0(
  params: CompliantTransferParams
): Promise<VersionedTransaction> {
  const {
    connection,
    payer,
    owner,
    sourceTokenAccount,
    mint,
    destinationTokenAccount,
    amount,
    decimals,
    lookupTableAddress,
    computeUnitLimit = 120_000,
  } = params;

  const computeIx = ComputeBudgetProgram.setComputeUnitLimit({
    units: computeUnitLimit,
  });

  const transferWithHookIx =
    await createTransferCheckedWithTransferHookInstruction(
      connection,
      sourceTokenAccount,
      mint,
      destinationTokenAccount,
      owner.publicKey,
      amount,
      decimals,
      [],
      "confirmed",
      TOKEN_2022_PROGRAM_ID
    );

  const lookupTables: AddressLookupTableAccount[] = [];
  if (lookupTableAddress) {
    const lutResp = await connection.getAddressLookupTable(lookupTableAddress);
    if (lutResp.value) {
      lookupTables.push(lutResp.value);
    }
  }

  const { blockhash } = await connection.getLatestBlockhash("confirmed");
  const messageV0 = new TransactionMessage({
    payerKey: payer.publicKey,
    recentBlockhash: blockhash,
    instructions: [computeIx, transferWithHookIx],
  }).compileToV0Message(lookupTables);

  const tx = new VersionedTransaction(messageV0);
  const signers =
    payer.publicKey.equals(owner.publicKey) ? [payer] : [payer, owner];
  tx.sign(signers);
  return tx;
}
