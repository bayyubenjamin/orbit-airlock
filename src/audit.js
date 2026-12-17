import { createHash } from 'node:crypto';

// Tamper-evident audit log: each entry hashes the previous entry's hash
// plus a canonical encoding of itself. Editing history breaks the chain.
export function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

export function hashEntry(prevHash, entry) {
  return createHash('sha256').update(`${prevHash}\n${canonicalJson(entry)}`).digest('hex');
}

export function appendAuditEntry(log, entry) {
  const prevHash = log.length ? log[log.length - 1].hash : 'GENESIS';
  return [...log, { ...entry, prevHash, hash: hashEntry(prevHash, entry) }];
}

export function verifyAuditLog(log) {
  let prevHash = 'GENESIS';
  for (const [i, item] of log.entries()) {
    const { hash, prevHash: storedPrev, ...entry } = item;
    if (storedPrev !== prevHash) return { ok: false, index: i, reason: 'prevHash mismatch' };
    if (hashEntry(prevHash, entry) !== hash) return { ok: false, index: i, reason: 'hash mismatch (entry was modified)' };
    prevHash = hash;
  }
  return { ok: true, entries: log.length };
}
