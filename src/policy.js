import { StrKey } from '@stellar/stellar-sdk';
import { parseAmountToStroops, formatStroops } from './amount.js';

// A payment intent is what an AI agent (or a teammate) *proposes*.
// OrbitGuard never signs: it either rejects the intent with reasons,
// or approves it and hands back an unsigned transaction for a separate signer.

export function assetKey(asset) {
  if (!asset || asset.code === 'XLM') return 'XLM';
  return `${asset.code}:${asset.issuer}`;
}

export function validateIntentShape(intent) {
  const errors = [];
  if (!intent || typeof intent !== 'object') return ['intent must be a JSON object'];
  if (!intent.idempotencyKey || typeof intent.idempotencyKey !== 'string') {
    errors.push('idempotencyKey is required (string)');
  }
  if (!StrKey.isValidEd25519PublicKey(intent.source ?? '')) {
    errors.push('source must be a valid Stellar public key (G...)');
  }
  if (!Array.isArray(intent.recipients) || intent.recipients.length === 0) {
    errors.push('recipients must be a non-empty array');
  } else {
    intent.recipients.forEach((r, i) => {
      if (!StrKey.isValidEd25519PublicKey(r?.address ?? '')) {
        errors.push(`recipients[${i}].address is not a valid Stellar public key`);
      }
      try {
        if (parseAmountToStroops(r?.amount) <= 0n) {
          errors.push(`recipients[${i}].amount must be greater than zero`);
        }
      } catch (e) {
        errors.push(`recipients[${i}]: ${e.message}`);
      }
    });
    const seen = new Set();
    for (const r of intent.recipients) {
      if (seen.has(r.address)) errors.push(`duplicate recipient ${r.address}: merge the amounts instead`);
      seen.add(r.address);
    }
  }
  const asset = intent.asset ?? { code: 'XLM' };
  if (asset.code !== 'XLM') {
    if (!/^[A-Za-z0-9]{1,12}$/.test(asset.code ?? '')) errors.push('asset.code must be 1-12 alphanumeric characters');
    if (!StrKey.isValidEd25519PublicKey(asset.issuer ?? '')) errors.push('asset.issuer must be a valid Stellar public key for issued assets');
  }
  if (intent.memo !== undefined) {
    if (typeof intent.memo !== 'string') errors.push('memo must be a string');
    else if (Buffer.byteLength(intent.memo, 'utf8') > 28) errors.push('memo exceeds 28 bytes (Stellar text memo limit)');
  }
  return errors;
}

// policy: {
//   maxPerTransaction, maxPerRecipient, dailyCap   (decimal strings, optional)
//   spentToday                                      (decimal string, from your ledger)
//   allowedRecipients: [G...]  (optional allowlist)
//   blockedRecipients: [G...]
//   allowedAssets: ["XLM", "USDC:G..."]             (optional)
//   requireMemo: boolean
//   maxRecipients: number
//   seenIdempotencyKeys: [string]                   (from your audit log)
// }
export function evaluatePolicy(intent, policy = {}) {
  const checks = [];
  const add = (name, ok, detail) => checks.push({ name, ok, detail });

  const shapeErrors = validateIntentShape(intent);
  add('intent shape', shapeErrors.length === 0, shapeErrors.join('; ') || 'valid');
  if (shapeErrors.length > 0) return { approved: false, checks, totalStroops: 0n };

  const amounts = intent.recipients.map((r) => parseAmountToStroops(r.amount));
  const total = amounts.reduce((a, b) => a + b, 0n);
  const asset = assetKey(intent.asset);

  if (policy.maxRecipients !== undefined) {
    add('recipient count', intent.recipients.length <= policy.maxRecipients,
      `${intent.recipients.length} recipient(s), max ${policy.maxRecipients}`);
  }
  if (policy.allowedAssets) {
    add('asset allowlist', policy.allowedAssets.includes(asset),
      `${asset} ${policy.allowedAssets.includes(asset) ? 'is' : 'is not'} in [${policy.allowedAssets.join(', ')}]`);
  }
  if (policy.requireMemo) {
    add('memo required', Boolean(intent.memo?.trim()), intent.memo ? `"${intent.memo}"` : 'memo is empty');
  }
  if (policy.maxPerRecipient !== undefined) {
    const cap = parseAmountToStroops(policy.maxPerRecipient);
    const over = intent.recipients.filter((r, i) => amounts[i] > cap);
    add('per-recipient cap', over.length === 0,
      over.length ? `${over.map((r) => `${r.address.slice(0, 8)}…=${r.amount}`).join(', ')} exceeds ${policy.maxPerRecipient}`
        : `largest ${formatStroops(amounts.reduce((a, b) => (a > b ? a : b)))} <= ${policy.maxPerRecipient}`);
  }
  if (policy.maxPerTransaction !== undefined) {
    const cap = parseAmountToStroops(policy.maxPerTransaction);
    add('per-transaction cap', total <= cap, `total ${formatStroops(total)} vs cap ${policy.maxPerTransaction}`);
  }
  if (policy.dailyCap !== undefined) {
    const cap = parseAmountToStroops(policy.dailyCap);
    const spent = parseAmountToStroops(policy.spentToday ?? '0');
    add('daily cap', spent + total <= cap,
      `spent today ${formatStroops(spent)} + total ${formatStroops(total)} vs daily cap ${policy.dailyCap}`);
  }
  if (policy.allowedRecipients) {
    const bad = intent.recipients.filter((r) => !policy.allowedRecipients.includes(r.address));
    add('recipient allowlist', bad.length === 0,
      bad.length ? `not allowlisted: ${bad.map((r) => r.address.slice(0, 8) + '…').join(', ')}` : 'all recipients allowlisted');
  }
  if (policy.blockedRecipients?.length) {
    const bad = intent.recipients.filter((r) => policy.blockedRecipients.includes(r.address));
    add('recipient blocklist', bad.length === 0,
      bad.length ? `blocked: ${bad.map((r) => r.address.slice(0, 8) + '…').join(', ')}` : 'no blocked recipients');
  }
  if (policy.seenIdempotencyKeys) {
    const dup = policy.seenIdempotencyKeys.includes(intent.idempotencyKey);
    add('idempotency', !dup, dup ? `key "${intent.idempotencyKey}" already processed` : `key "${intent.idempotencyKey}" is new`);
  }

  return { approved: checks.every((c) => c.ok), checks, totalStroops: total };
}
