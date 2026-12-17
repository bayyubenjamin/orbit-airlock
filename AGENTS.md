# AGENTS.md

OrbitAirlock: deterministic policy firewall for Stellar agent payments.
No keys, no signing, no network in the demo path.

## Run

```bash
npm ci
npm test    # offline node:test suite
npm start   # approve examples/intent.json, print unsigned XDR
node src/index.js inspect <xdr-base64> examples/policy.json
```

Requires Node >= 22.12.0. Exit codes: 0 approved, 2 policy rejection, 1 bad input.

## Layout

- `src/policy.js` — intent shape + policy evaluation
- `src/inspect.js` — untrusted XDR firewall (deny-by-default operation types)
- `src/buildTx.js` — unsigned payment / 2-of-2 multisig setup XDR, SEP-0007 URI
- `src/audit.js` — SHA-256 hash-chained audit entries
- `src/amount.js` — exact BigInt stroop parsing/formatting (never floats)
- `test/orbitairlock.test.js` — adversarial + happy-path tests

## Rules for changes

- Never add signing, secret-key handling, or network calls to the default path.
- Amounts stay decimal strings -> BigInt stroops; reject >7 decimal places.
- New operation types stay blocked in `inspect.js` until explicitly reviewed.
- Keep README's "Unfinished" list honest when scope changes.
