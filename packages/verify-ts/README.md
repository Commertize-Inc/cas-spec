# @commertize/cas-verify

Reference verifier for CAS-1 (Commertize Agent Standard, draft `cas-1.0`). CAS is a proposed standard; no standards body has adopted it. It checks a credential's live status, and a principal-signed EIP-712 mandate's signature, window, scope and on-chain anchor.

- **Read-only.** It never signs, holds no key and sends no transaction. The only RPC methods it calls are `eth_chainId`, `eth_blockNumber`, `eth_getCode` and `eth_call`.
- **Your provider, your issuers.** You pass any EIP-1193 provider and your own trusted-issuer list. It calls no Commertize service.
- **No runtime dependencies.** Keccak-256, secp256k1 recovery and EIP-712 hashing are written out in `src/` and pinned by tests to published values and to `node:crypto`.
- **Fail closed.** Every error path gives a reason code, never `VALID`.

## API

| Function | What it does |
|---|---|
| `verify(options)` | Parts of the procedure of spec section 6: credential, then mandate, then the mandate's anchor, all at one pinned block |
| `verifyCredential(chainId, contract, id, { trustedIssuers, provider \| snapshot, subject?, kind?, blockNumber? })` | One credential, live or from a snapshot |
| `verifyMandate(typedData, signature, { chainId, contract, agent?, action?, at? })` | Offline mandate checks: type, domain, signer, window, spend cap, scope. Does not read the chain |
| `allows(mandate, action)` | The scope check alone |
| `mandateAnchorId(agent, digest)` | The id of the anchor credential, `idFor(agent, TASK_MANDATE, digest)` |
| `CREDENTIAL_INTERFACE`, `SELECTORS` | The read interface this package calls |

Offline mode: pass `snapshot` instead of `provider` (shape in spec section 6.4). The result says `source: "snapshot"` and carries the snapshot's block number.

## Limits

- **A draft for testing.** Do not rely on it for production decisions. No CAS contract is deployed on a mainnet.
- **A snapshot decides its own answer.** A snapshot is unsigned and has no freshness check, so whoever supplies it decides the result. Treat a snapshot result as a record of that snapshot, not a decision to act (spec section 6.4).
- **Live mode trusts the provider.** It reads the latest block the provider reports, with no finality margin. A provider that lies can return any result.
- **`verifyMandate` alone** checks that a mandate is well formed and signed by the principal it names. Any key can sign a mandate naming itself as principal. Whether a mandate is in force (its anchor credential, and its revocation) is checked only by `verify`.
- **Send the action.** `verify` without `mandate` checks the credential only and returns the same `VALID` shape as a mandate-checked result. To require a mandate, pass `action`: an action without a mandate is refused.
- **The scope check covers what the action names.** An action that leaves out `counterparty` or `assetClass` is not checked against those lists (spec section 4.5). Fill the action in.
- **The mandate window uses the local clock** unless you pass `at` in whole unix seconds.
- **ESM only, Node.js 22.6 or later.**
- **Kinds 4 and 5, and subject revocation, are not read.** A record of credential kind 4 or 5 (spec section 3.1) gives `INCONSISTENT_STATE`, which fails closed. The verifier does not call `kyaRevoked(subject)` (spec section 3.2), so another revoked KYA credential of the same subject does not change the result for an issued one.

## Install

Pack the package from a clone and install the tarball in your project:

```bash
npm ci
npm pack --workspace @commertize/cas-verify
cd /path/to/your-project
npm install /path/to/cas-spec/commertize-cas-verify-0.1.0.tgz
```

with `import { verify } from "@commertize/cas-verify"`.

## From a clone

```bash
node --experimental-strip-types your-script.ts
```

with `import { verify } from "./packages/verify-ts/src/index.ts"`.

## Scope

It does not resolve registry aliases to wallets, evaluate attestations, validate receipts or verify contract-wallet (ERC-1271) signatures. Those are listed in the spec as later work or as out of scope.
