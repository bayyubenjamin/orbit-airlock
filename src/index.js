#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import { evaluatePolicy } from './policy.js';
import { buildUnsignedTransaction, verifyXdrMatchesIntent, sep7Uri } from './buildTx.js';
import { inspectTransactionXdr } from './inspect.js';
import { appendAuditEntry, verifyAuditLog } from './audit.js';
import { formatStroops } from './amount.js';

// Usage:
//   node src/index.js <intent.json> <policy.json>     approve an intent, print unsigned XDR
//   node src/index.js inspect <xdr-base64> <policy.json>
//                                                     judge untrusted XDR before signing
// Exit 0 = approved, 2 = rejected/blocked by policy, 1 = bad input.
const args = process.argv.slice(2);

if (args[0] === 'inspect') {
  const [, xdr, policyPath] = args;
  if (!xdr || !policyPath) {
    console.error('Usage: node src/index.js inspect <xdr-base64> <policy.json>');
    process.exit(1);
  }
  const policy = JSON.parse(await readFile(policyPath, 'utf8'));
  const result = inspectTransactionXdr(xdr, policy);
  console.log('OrbitAirlock — inspecting untrusted transaction XDR');
  for (const f of result.findings) {
    console.log(`  ${f.level === 'block' ? 'BLOCK' : f.level === 'warn' ? 'WARN ' : 'OK   '}  ${f.rule}: ${f.detail}`);
  }
  if (result.txHash) console.log(`  tx hash (signature payload): ${result.txHash}`);
  console.log(result.approved
    ? '\nAPPROVED — safe to hand to the signer.'
    : '\nBLOCKED — do not sign this transaction.');
  process.exit(result.approved ? 0 : 2);
}

const [intentPath, policyPath] = args;
if (!intentPath || !policyPath) {
  console.error('Usage: node src/index.js <intent.json> <policy.json>');
  console.error('       node src/index.js inspect <xdr-base64> <policy.json>');
  process.exit(1);
}

const intent = JSON.parse(await readFile(intentPath, 'utf8'));
const policy = JSON.parse(await readFile(policyPath, 'utf8'));

const { approved, checks, totalStroops } = evaluatePolicy(intent, policy);

console.log(`OrbitAirlock — policy check for intent "${intent.idempotencyKey}"`);
for (const c of checks) console.log(`  ${c.ok ? 'PASS' : 'FAIL'}  ${c.name}: ${c.detail}`);

const auditLog = appendAuditEntry([], {
  idempotencyKey: intent.idempotencyKey,
  decision: approved ? 'approved' : 'rejected',
  total: formatStroops(totalStroops),
  asset: intent.asset?.code ?? 'XLM',
  recipients: intent.recipients?.map((r) => r.address) ?? [],
});
console.log(`  audit entry hash: ${auditLog[0].hash} (chain valid: ${verifyAuditLog(auditLog).ok})`);

if (!approved) {
  console.log('\nREJECTED — no transaction was built. Fix the FAIL lines above and resubmit with a new idempotencyKey.');
  process.exit(2);
}

const built = buildUnsignedTransaction(intent);
const selfCheck = verifyXdrMatchesIntent(built.xdr, intent);
const inspection = inspectTransactionXdr(built.xdr, policy);
console.log(`\nAPPROVED — total ${formatStroops(totalStroops)} ${intent.asset?.code ?? 'XLM'} to ${intent.recipients.length} recipient(s) in ONE transaction`);
console.log(`  operations: ${built.operationCount}, fee: ${built.feeStroops} stroops, network: testnet`);
console.log(`  XDR self-check (decoded ops match intent): ${selfCheck.ok ? 'OK' : `FAILED ${selfCheck.problems.join('; ')}`}`);
console.log(`  XDR firewall re-inspection: ${inspection.approved ? 'APPROVED' : 'BLOCKED'} (tx hash ${inspection.txHash})`);
console.log('\nUnsigned transaction XDR (sign it with the source account wallet; OrbitAirlock never holds keys):');
console.log(built.xdr);
console.log('\nSEP-0007 signing URI:');
console.log(sep7Uri(built.xdr));
console.log('\nNote: demo sequence number is 0, so this XDR is illustrative. Fetch the real');
console.log('sequence from Horizon (read-only) before signing — see README "From demo to testnet".');
console.log('Try the firewall yourself: node src/index.js inspect <xdr-above> examples/policy.json');
