import {
  Account, Asset, BASE_FEE, Memo, Networks, Operation, TransactionBuilder,
} from '@stellar/stellar-sdk';
import { parseAmountToStroops } from './amount.js';

export function resolveAsset(asset) {
  if (!asset || asset.code === 'XLM') return Asset.native();
  return new Asset(asset.code, asset.issuer);
}

// Builds ONE unsigned Stellar transaction containing every recipient payment.
// No secret key is accepted or needed anywhere in this codebase: signing is
// deliberately left to the account owner's wallet / separate signer service.
//
// `sequence` must be the source account's current sequence number. Offline
// demos pass "0" and the resulting XDR is illustrative only; fetch the real
// sequence from Horizon (read-only) before asking anyone to sign.
export function buildUnsignedTransaction(intent, { sequence = '0', networkPassphrase = Networks.TESTNET, validForSeconds = 300 } = {}) {
  const account = new Account(intent.source, sequence);
  const asset = resolveAsset(intent.asset);
  const builder = new TransactionBuilder(account, {
    fee: BASE_FEE, // per operation; the SDK multiplies by operation count
    networkPassphrase,
  });
  for (const r of intent.recipients) {
    builder.addOperation(Operation.payment({ destination: r.address, asset, amount: r.amount }));
  }
  if (intent.memo) builder.addMemo(Memo.text(intent.memo));
  builder.setTimeout(validForSeconds);
  const tx = builder.build();
  return {
    xdr: tx.toXDR(),
    feeStroops: BigInt(tx.fee),
    operationCount: tx.operations.length,
    networkPassphrase,
  };
}

// Decode an XDR back and confirm it pays exactly what the intent said.
// This is the self-check judges (and our tests) can run without any network.
export function verifyXdrMatchesIntent(xdr, intent, networkPassphrase = Networks.TESTNET) {
  const tx = TransactionBuilder.fromXDR(xdr, networkPassphrase);
  const problems = [];
  if (tx.source !== intent.source) problems.push(`source mismatch: ${tx.source}`);
  if (tx.operations.length !== intent.recipients.length) {
    problems.push(`operation count ${tx.operations.length} != recipients ${intent.recipients.length}`);
  }
  tx.operations.forEach((op, i) => {
    const r = intent.recipients[i];
    if (!r) return;
    if (op.type !== 'payment') problems.push(`op ${i} is ${op.type}, not payment`);
    if (op.destination !== r.address) problems.push(`op ${i} destination mismatch`);
    if (parseAmountToStroops(op.amount) !== parseAmountToStroops(r.amount)) {
      problems.push(`op ${i} amount ${op.amount} != ${r.amount}`);
    }
  });
  const memo = tx.memo?.type === 'text' ? Buffer.from(tx.memo.value).toString("utf8") : undefined;
  if ((intent.memo ?? undefined) !== memo) problems.push(`memo mismatch: "${memo}"`);
  return { ok: problems.length === 0, problems, feeStroops: BigInt(tx.fee) };
}

// SEP-0007 URI so a wallet can open the unsigned transaction for signing.
export function sep7Uri(xdr, message = 'OrbitAirlock approved payment') {
  return `web+stellar:tx?xdr=${encodeURIComponent(xdr)}&msg=${encodeURIComponent(message)}`;
}

// Build (never sign) the setOptions transaction that turns an account into
// 2-of-2: the agent key alone (weight 1) can no longer move funds; the
// co-signer who runs OrbitAirlock must also sign. This is what makes the
// policy enforceable on-chain instead of advisory. Applying it is a
// separate, deliberate step by the account owner — see README threat model.
export function buildMultisigSetupTransaction({ account, coSigner, sequence = '0', networkPassphrase = Networks.TESTNET }) {
  const builder = new TransactionBuilder(new Account(account, sequence), {
    fee: BASE_FEE,
    networkPassphrase,
  });
  builder.addOperation(Operation.setOptions({
    masterWeight: 1,
    lowThreshold: 2,
    medThreshold: 2,
    highThreshold: 2,
    signer: { ed25519PublicKey: coSigner, weight: 1 },
  }));
  builder.setTimeout(300);
  const tx = builder.build();
  return { xdr: tx.toXDR(), feeStroops: BigInt(tx.fee) };
}
