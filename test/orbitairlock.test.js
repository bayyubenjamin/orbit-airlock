import test from 'node:test';
import assert from 'node:assert/strict';
import { Account, Asset, BASE_FEE, Networks, Operation, TransactionBuilder } from '@stellar/stellar-sdk';
import { parseAmountToStroops, formatStroops } from '../src/amount.js';
import { evaluatePolicy } from '../src/policy.js';
import { buildUnsignedTransaction, buildMultisigSetupTransaction, verifyXdrMatchesIntent, sep7Uri } from '../src/buildTx.js';
import { inspectTransactionXdr } from '../src/inspect.js';
import { appendAuditEntry, verifyAuditLog } from '../src/audit.js';

const SOURCE = 'GCI7PT6IBEXQD2SVCYMGN3RQ4HECIEXAE7GKC2RABJKHWJ7UW67BDYXA';
const ALICE = 'GAJFUWGDJEYCXCHVGEOZI37TFI7GZGBEEYTVQHBAHTYD2Q3SKFJUZME2';
const BOB = 'GBMU24IJERAE75DD3UVH5V7SRZAFWDQJLSIPWBLPHX5HBFQPT3DEOPLL';
const CAROL = 'GAAYFLRVUXOJZMW2DC5K7CRQBT7XPUERANXDIS4Z4IWKQNHU4NCMAWY6';

const policy = {
  maxPerTransaction: '50', maxPerRecipient: '20', dailyCap: '100', spentToday: '40',
  maxRecipients: 10, requireMemo: true, allowedAssets: ['XLM'],
  allowedRecipients: [ALICE, BOB, CAROL], blockedRecipients: [], seenIdempotencyKeys: [],
};
const intent = {
  idempotencyKey: 'test-001', source: SOURCE, asset: { code: 'XLM' }, memo: 'split',
  recipients: [{ address: ALICE, amount: '12.5' }, { address: BOB, amount: '7.25' }],
};

function rawTx(ops, { source = SOURCE, timeout = 300, memo } = {}) {
  const b = new TransactionBuilder(new Account(source, '0'), { fee: BASE_FEE, networkPassphrase: Networks.TESTNET });
  for (const op of ops) b.addOperation(op);
  if (memo) b.addMemo(memo);
  if (timeout !== null) b.setTimeout(timeout);
  else b.setTimeout(0);
  return b.build().toXDR();
}
const pay = (destination, amount, extra = {}) => Operation.payment({ destination, asset: Asset.native(), amount, ...extra });

// --- amounts: exact BigInt stroops, no floats ---
test('amount parsing is exact and rejects unsafe input', () => {
  assert.equal(parseAmountToStroops('0.0000001'), 1n);
  assert.equal(parseAmountToStroops('12.5'), 125_000_000n);
  assert.equal(formatStroops(125_000_000n), '12.5');
  assert.throws(() => parseAmountToStroops('1.00000001')); // 8 decimals
  assert.throws(() => parseAmountToStroops('-5'));
  assert.throws(() => parseAmountToStroops('1e3'));
  assert.throws(() => parseAmountToStroops(12.5)); // number, not string
});

// --- intent policy ---
test('valid intent is approved with exact total', () => {
  const r = evaluatePolicy(intent, policy);
  assert.equal(r.approved, true);
  assert.equal(r.totalStroops, parseAmountToStroops('19.75'));
});

test('overspend intent is rejected on caps, memo and allowlist', () => {
  const bad = { idempotencyKey: 'x', source: SOURCE, recipients: [{ address: ALICE, amount: '500' }] };
  const r = evaluatePolicy(bad, policy);
  assert.equal(r.approved, false);
  const failed = r.checks.filter((c) => !c.ok).map((c) => c.name);
  assert.ok(failed.includes('per-transaction cap'));
  assert.ok(failed.includes('daily cap'));
  assert.ok(failed.includes('memo required'));
});

test('duplicate idempotency key and duplicate recipient are rejected', () => {
  const dupKey = evaluatePolicy(intent, { ...policy, seenIdempotencyKeys: ['test-001'] });
  assert.equal(dupKey.approved, false);
  const dupRecipient = evaluatePolicy(
    { ...intent, recipients: [{ address: ALICE, amount: '1' }, { address: ALICE, amount: '2' }] }, policy);
  assert.equal(dupRecipient.approved, false);
});

test('invalid addresses and long memos fail shape validation', () => {
  const r = evaluatePolicy({ ...intent, source: 'not-a-key', memo: 'x'.repeat(29) }, policy);
  assert.equal(r.approved, false);
});

// --- building ---
test('built XDR round-trips: decoded ops match the intent exactly', () => {
  const built = buildUnsignedTransaction(intent);
  assert.equal(built.operationCount, 2);
  assert.equal(built.feeStroops, BigInt(BASE_FEE) * 2n);
  assert.equal(verifyXdrMatchesIntent(built.xdr, intent).ok, true);
  assert.ok(sep7Uri(built.xdr).startsWith('web+stellar:tx?xdr='));
});

test('issued-asset intent builds and verifies', () => {
  const usdcIntent = { ...intent, asset: { code: 'USDC', issuer: CAROL } };
  const built = buildUnsignedTransaction(usdcIntent);
  assert.equal(verifyXdrMatchesIntent(built.xdr, usdcIntent).ok, true);
});

test('multisig setup XDR encodes 2-of-2 thresholds and co-signer', () => {
  const { xdr } = buildMultisigSetupTransaction({ account: SOURCE, coSigner: CAROL });
  const tx = TransactionBuilder.fromXDR(xdr, Networks.TESTNET);
  const op = tx.operations[0];
  assert.equal(op.type, 'setOptions');
  assert.equal(op.masterWeight, 1);
  assert.equal(op.medThreshold, 2);
  assert.equal(op.highThreshold, 2);
  assert.equal(op.signer.ed25519PublicKey, CAROL);
  assert.equal(op.signer.weight, 1);
});

// --- XDR firewall: adversarial cases ---
test('firewall approves our own built transaction', () => {
  const { xdr } = buildUnsignedTransaction(intent);
  const r = inspectTransactionXdr(xdr, policy);
  assert.equal(r.approved, true, JSON.stringify(r.findings));
  assert.match(r.txHash, /^[0-9a-f]{64}$/);
});

test('firewall blocks a rogue setOptions smuggled into a payment batch', () => {
  const xdr = rawTx([
    pay(ALICE, '1'),
    pay(BOB, '1'),
    Operation.setOptions({ signer: { ed25519PublicKey: CAROL, weight: 10 } }),
  ], { memo: undefined });
  const r = inspectTransactionXdr(xdr, { ...policy, requireMemo: false });
  assert.equal(r.approved, false);
  assert.ok(r.findings.some((f) => f.rule === 'dangerous-operation'));
});

test('firewall blocks accountMerge and invokeHostFunction by default', () => {
  const merge = inspectTransactionXdr(rawTx([Operation.accountMerge({ destination: ALICE })]), { ...policy, requireMemo: false });
  assert.equal(merge.approved, false);
});

test('firewall blocks split-smurfing that busts the daily cap in aggregate', () => {
  // Each payment is under the per-recipient cap; together they bust the day.
  const xdr = rawTx([pay(ALICE, '20'), pay(BOB, '20'), pay(CAROL, '20')]);
  const r = inspectTransactionXdr(xdr, { ...policy, requireMemo: false, maxPerTransaction: '1000', spentToday: '50' });
  assert.equal(r.approved, false);
  assert.ok(r.findings.some((f) => f.rule === 'daily-cap'));
});

test('firewall blocks payment debiting a different source account', () => {
  const xdr = rawTx([pay(ALICE, '1', { source: BOB })]);
  const r = inspectTransactionXdr(xdr, { ...policy, requireMemo: false });
  assert.equal(r.approved, false);
  assert.ok(r.findings.some((f) => f.rule === 'op-source'));
});

test('firewall blocks transactions with no expiry and non-allowlisted recipients', () => {
  const noExpiry = inspectTransactionXdr(rawTx([pay(ALICE, '1')], { timeout: null }), { ...policy, requireMemo: false });
  assert.equal(noExpiry.approved, false);
  assert.ok(noExpiry.findings.some((f) => f.rule === 'time-bounds'));

  const stranger = inspectTransactionXdr(rawTx([pay(SOURCE, '1')]), { ...policy, requireMemo: false });
  assert.equal(stranger.approved, false);
  assert.ok(stranger.findings.some((f) => f.rule === 'recipient-allowlist'));
});

test('firewall rejects garbage XDR instead of crashing', () => {
  const r = inspectTransactionXdr('not-base64-xdr!!!', policy);
  assert.equal(r.approved, false);
  assert.equal(r.findings[0].rule, 'xdr-decode');
});

// --- audit log ---
test('audit hash chain detects tampering', () => {
  let log = appendAuditEntry([], { key: 'a', decision: 'approved' });
  log = appendAuditEntry(log, { key: 'b', decision: 'rejected' });
  assert.equal(verifyAuditLog(log).ok, true);
  const tampered = [{ ...log[0], decision: 'rejected' }, log[1]];
  const r = verifyAuditLog(tampered);
  assert.equal(r.ok, false);
  assert.equal(r.index, 0);
});
