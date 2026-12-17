# OrbitAirlock

**A deterministic policy firewall for Stellar agent payments.** OrbitAirlock sits
between an AI agent (or any automated payer) and the signer: it judges the actual
transaction XDR bytes before anyone signs, and it can build approved payments as
unsigned XDR. It never holds keys and never signs.

Built for **Stellar Hacks: Full Orbit** (Dec 2026).

## Why

Giving an AI agent a Stellar wallet means a prompt injection, a buggy tool, or a
greedy paid-API server can talk it into signing the wrong thing. Checking the
agent's JSON *intent* is not enough: what drains wallets is what is inside the
**signed bytes** — a `setOptions` operation smuggled into a payment batch adding a
rogue signer, an `accountMerge`, a payment debiting a different source account, a
transaction with no expiry that can be submitted months later.

OrbitAirlock therefore does two things:

1. **Inspect untrusted XDR** (`inspect`): decode a base64 `TransactionEnvelope`
   (including fee-bump wrappers) with `@stellar/stellar-sdk`, extract every
   operation, and apply a deny-by-default policy:
   - only plain payments (`payment`, path payments, `createAccount`) pass;
     every other operation type is blocked, including `setOptions`,
     `accountMerge`, and `invokeHostFunction`;
   - per-recipient, per-transaction, and daily caps (exact `BigInt` stroop math,
     no floats), recipient allow/block lists, asset allowlist;
   - operation-source and fee-payer hijack checks;
   - expiry required, with a maximum validity window;
   - optional required memo.
2. **Build approved payments** from a JSON intent: validate the intent against
   the same policy, then emit **one unsigned transaction** containing all
   recipient payments, a SEP-0007 signing URI, and a hash-chained audit entry.
   The output XDR is immediately re-inspected by the firewall as a self-check.

To make the policy enforceable on-chain instead of advisory, the library can also
build (never sign) a **2-of-2 multisig setup transaction**
(`buildMultisigSetupTransaction`): agent key weight 1, co-signer weight 1,
thresholds 2 — so the network itself rejects payments the co-signer (running
OrbitAirlock) did not approve.

## Who is it for

- Builders giving AI agents Stellar spending power (x402/MPP-style paid APIs,
  autonomous purchasing) who need a hard "no" before a signature exists.
- Small teams/creators splitting payouts to several recipients in one transaction
  with caps and an audit trail.
- Co-signers and fee-payer/relayer operators who must verify transactions they
  did not build.

## Run it (no secrets, no network)

Requires Node.js `>=22.12.0` (required by `@stellar/stellar-sdk@17.5.0`).

```bash
npm ci
npm test     # 16 tests, offline, <1s
npm start    # approve examples/intent.json -> unsigned XDR + SEP-0007 URI
```

Judge the XDR yourself, or any XDR someone hands you:

```bash
node src/index.js inspect <xdr-base64> examples/policy.json
# exit 0 = approved, exit 2 = blocked (reasons printed), exit 1 = bad input
```

See a rejection:

```bash
node src/index.js examples/intent-rejected.json examples/policy.json  # exit 2
```

The example addresses are throwaway public keys generated for this repo; they
hold no funds and no secret keys are stored anywhere in this project.

## Policy format

See `examples/policy.json`. Amounts are decimal strings (max 7 decimal places).
Caps are applied per asset. `spentToday` and `seenIdempotencyKeys` are supplied
by the caller from their own ledger/audit log — see "Unfinished" below.

## Threat model & non-goals

- A local policy **cannot** restrain an agent that holds a single-key hot wallet:
  it can bypass this tool and submit directly. OrbitAirlock is a gate for a
  signer/co-signer/fee-payer, and the 2-of-2 setup builder exists so the gate
  can be enforced by the network. We do not claim otherwise.
- OrbitAirlock does not sign, submit, custody keys, convert currencies, or talk
  to Horizon/RPC in this version.
- Soroban authorization-entry *contents* are not inspected yet:
  `invokeHostFunction` operations are blocked by default, and only pass with
  `allowInvokeHostFunction: true`, which prints an explicit warning.

## How this differs from existing agent-payment tools

| Tool | What it checks | Gap OrbitAirlock fills |
| --- | --- | --- |
| `stellar-agent-pay` (Stellar CLI plugin) | The x402 quote (domain, amount, budgets) before signing an auth entry | Blind to classic transaction XDR contents: smuggled operations, op-source/fee-payer hijacks, expiry |
| `stellar-agent-wallet` | Policy rules + hash-chained audit in its own wallet/CLI flow | OrbitAirlock is a stateless inspector for *other people's* XDR in front of any signer/co-signer, plus a multisig setup builder |
| `stellar tx new payment --build-only` | Builds unsigned XDR | No policy layer: it builds whatever it is told |

## Testnet proof (done 17 Dec 2026)

The offline demo uses sequence number `0`, so its XDR is illustrative. A real
Stellar **testnet** transaction was additionally produced end-to-end through
OrbitAirlock: two ephemeral testnet accounts were funded via Friendbot, the
intent passed policy evaluation (9/9 checks), the unsigned XDR passed
`inspectTransactionXdr`, and only then was it signed with the ephemeral
account's key (held in process memory only, never stored) and submitted.

- Tx hash: `679e37f2b6f32974a0ea9080be02d7c629dc89b6834c56beedfa8bda92b5269e`
- Explorer: https://stellar.expert/explorer/testnet/tx/679e37f2b6f32974a0ea9080be02d7c629dc89b6834c56beedfa8bda92b5269e
- Ledger 6293607, successful, 1.0000000 XLM payment, memo `OrbitAirlock testnet`
- Source: `GDUXFILGUWAKI42OZJ4O5LR5OAD5WETBZ5EZVRFZBNYTNSPQK6B7NY25`
- Destination: `GAEPPAPF4TWVCGA3HB3U3IO2F7VQYFEP5KME4NCJEADWQPHPWLPGU7FM`

Signing/submission stays outside this repo by design: OrbitAirlock itself
never holds keys and never signs.

## Unfinished / mock parts (honest list)

- Testnet tx hash exists (see above); the repo demo itself still runs offline.
- `spentToday` / `seenIdempotencyKeys` come from the caller; there is no
  persisted ledger file or rolling-24h window yet. The audit hash-chain
  (`src/audit.js`) is a library + demo print, not yet an append-only JSONL file
  with a `verify-audit` command.
- Soroban `SorobanAuthorizationEntry` decoding (SEP-41 `transfer` amounts,
  nested `subInvocations`) is not implemented; such operations are blocked.
- No Horizon sequence fetching, no submission, no web UI, no LLM in the loop
  (deliberate: deterministic, secret-free, judge-runnable).

## AI assistance disclosure

This project was built with substantial AI assistance (code, tests, and this
README were drafted by AI agents under human direction, with design choices
debated and audited before implementation). All claims above are verifiable by
running `npm test` and `npm start`; anything not yet built is listed under
"Unfinished".

## License

MIT
