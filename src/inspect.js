import { Networks, TransactionBuilder } from '@stellar/stellar-sdk';
import { parseAmountToStroops, formatStroops } from './amount.js';

// OrbitAirlock's core: take UNTRUSTED transaction XDR (built by an AI agent,
// a facilitator, or anyone) and decide — from the actual bytes, not from a
// JSON claim about the bytes — whether a signer should sign it.
//
// Default posture is deny: any operation type that is not a plain payment
// is blocked, because a "payment" transaction that quietly contains a
// setOptions (add a rogue signer) or accountMerge operation is the classic
// way agent wallets get drained.

const PAYMENT_OPS = new Set(['payment', 'pathPaymentStrictReceive', 'pathPaymentStrictSend', 'createAccount']);

function assetKeyOf(asset) {
  if (!asset || asset.isNative()) return 'XLM';
  return `${asset.code}:${asset.issuer}`;
}

function extractPayment(op) {
  switch (op.type) {
    case 'payment':
      return { destination: op.destination, amount: op.amount, asset: assetKeyOf(op.asset) };
    case 'pathPaymentStrictReceive':
      return { destination: op.destination, amount: op.destAmount, asset: assetKeyOf(op.destAsset) };
    case 'pathPaymentStrictSend':
      return { destination: op.destination, amount: op.destMin, asset: assetKeyOf(op.destAsset), note: 'destMin (minimum received)' };
    case 'createAccount':
      return { destination: op.destination, amount: op.startingBalance, asset: 'XLM', note: 'account creation funding' };
    default:
      return null;
  }
}

export function inspectTransactionXdr(xdr, policy = {}, networkPassphrase = Networks.TESTNET) {
  const findings = [];
  const block = (rule, detail) => findings.push({ level: 'block', rule, detail });
  const warn = (rule, detail) => findings.push({ level: 'warn', rule, detail });
  const ok = (rule, detail) => findings.push({ level: 'ok', rule, detail });

  let parsed;
  try {
    parsed = TransactionBuilder.fromXDR(xdr, networkPassphrase);
  } catch (e) {
    return { approved: false, findings: [{ level: 'block', rule: 'xdr-decode', detail: `cannot decode XDR: ${e.message}` }], payments: [] };
  }

  const isFeeBump = Boolean(parsed.innerTransaction);
  const tx = isFeeBump ? parsed.innerTransaction : parsed;
  const feePayer = isFeeBump ? parsed.feeSource : null;
  if (isFeeBump) warn('fee-bump', `fee paid by ${feePayer.slice(0, 8)}… for inner tx from ${tx.source.slice(0, 8)}…`);
  if (tx.signatures?.length) warn('pre-signed', `transaction already carries ${tx.signatures.length} signature(s)`);

  // Replay window: a transaction with no expiry can be submitted much later.
  const maxValidity = policy.maxValiditySeconds ?? 3600;
  const nowSeconds = policy.nowSeconds ?? Math.floor(Date.now() / 1000);
  const tb = tx.timeBounds;
  if (!tb || Number(tb.maxTime) === 0) {
    block('time-bounds', 'no expiry (maxTime=0): transaction could be replayed/submitted indefinitely');
  } else if (Number(tb.maxTime) <= nowSeconds) {
    block('time-bounds', 'transaction already expired');
  } else {
    const remaining = Number(tb.maxTime) - nowSeconds;
    if (remaining > maxValidity) block('time-bounds', `still valid for ${remaining}s, exceeds policy max ${maxValidity}s`);
    else ok('time-bounds', `expires in ${remaining}s`);
  }

  const memo = tx.memo?.type === 'text' ? Buffer.from(tx.memo.value).toString("utf8") : undefined;
  if (policy.requireMemo && !memo?.trim()) block('memo-required', 'policy requires a memo, transaction has none');
  else if (memo) ok('memo', `"${memo}"`);

  const payments = [];
  tx.operations.forEach((op, i) => {
    const opSource = op.source ?? tx.source;
    if (opSource !== tx.source) {
      block('op-source', `operation ${i} (${op.type}) debits ${opSource.slice(0, 8)}… instead of tx source ${tx.source.slice(0, 8)}…`);
    }
    if (feePayer && opSource === feePayer && tx.source !== feePayer) {
      block('fee-payer-hijack', `operation ${i} (${op.type}) would debit the fee payer ${feePayer.slice(0, 8)}…`);
    }
    if (!PAYMENT_OPS.has(op.type)) {
      if (op.type === 'invokeHostFunction' && policy.allowInvokeHostFunction) {
        const authCount = op.auth?.length ?? 0;
        warn('invoke-host-function', `operation ${i} invokes a Soroban contract with ${authCount} auth entr${authCount === 1 ? 'y' : 'ies'}; auth-entry contents are NOT inspected in this version`);
      } else {
        block('dangerous-operation', `operation ${i} is "${op.type}", not a plain payment — blocked by default`);
      }
      return;
    }
    const p = extractPayment(op);
    payments.push({ index: i, ...p, stroops: parseAmountToStroops(p.amount) });
  });

  if (payments.length === 0 && !findings.some((f) => f.level === 'block')) {
    block('no-payments', 'transaction contains no payment operations');
  }
  if (policy.maxRecipients !== undefined && payments.length > policy.maxRecipients) {
    block('recipient-count', `${payments.length} payments exceeds max ${policy.maxRecipients}`);
  }

  // Caps are applied per asset: 50 XLM and 50 USDC are different budgets.
  const totalsByAsset = new Map();
  for (const p of payments) {
    totalsByAsset.set(p.asset, (totalsByAsset.get(p.asset) ?? 0n) + p.stroops);
    if (policy.allowedAssets && !policy.allowedAssets.includes(p.asset)) {
      block('asset-allowlist', `payment ${p.index} uses ${p.asset}, not in [${policy.allowedAssets.join(', ')}]`);
    }
    if (policy.allowedRecipients && !policy.allowedRecipients.includes(p.destination)) {
      block('recipient-allowlist', `payment ${p.index} to ${p.destination.slice(0, 8)}… is not allowlisted`);
    }
    if (policy.blockedRecipients?.includes(p.destination)) {
      block('recipient-blocklist', `payment ${p.index} to blocked ${p.destination.slice(0, 8)}…`);
    }
    if (policy.maxPerRecipient !== undefined && p.stroops > parseAmountToStroops(policy.maxPerRecipient)) {
      block('per-recipient-cap', `payment ${p.index} of ${p.amount} ${p.asset} exceeds ${policy.maxPerRecipient}`);
    }
  }
  for (const [asset, total] of totalsByAsset) {
    if (policy.maxPerTransaction !== undefined && total > parseAmountToStroops(policy.maxPerTransaction)) {
      block('per-transaction-cap', `total ${formatStroops(total)} ${asset} exceeds cap ${policy.maxPerTransaction}`);
    }
    if (policy.dailyCap !== undefined) {
      const spent = parseAmountToStroops(policy.spentToday ?? '0');
      if (spent + total > parseAmountToStroops(policy.dailyCap)) {
        block('daily-cap', `spent today ${formatStroops(spent)} + total ${formatStroops(total)} ${asset} exceeds daily cap ${policy.dailyCap}`);
      }
    }
    if (!findings.some((f) => f.level === 'block')) {
      ok('totals', `${formatStroops(total)} ${asset} across ${payments.length} payment(s)`);
    }
  }

  return {
    approved: !findings.some((f) => f.level === 'block'),
    findings,
    payments: payments.map(({ stroops, ...p }) => p),
    source: tx.source,
    feePayer,
    feeStroops: BigInt(parsed.fee),
    txHash: Buffer.from(tx.hash()).toString("hex"),
    memo,
  };
}
