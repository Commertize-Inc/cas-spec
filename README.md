# CAS: Commertize Agent Standard

CAS is a proposed standard; no standards body has adopted it.

> **DRAFT v0.** This is a working draft. Its text, data formats and verifier behaviour may change before a stable version; do not rely on it for production decisions.

CAS is what a software agent shows before it acts on a real asset or on someone else's behalf: a **credential** (who stands behind this agent), a signed **mandate** (what it may do) and **receipts** (what it did). Anyone can verify a credential and a mandate, with no key and no account, from chain state.

This repository holds the draft specification, a reference verifier and the conformance suite. Status: **DRAFT v0** (first draft release label: `v0.1.0-draft`). This repository publishes no credential contract address.

| Path | What it is | Licence |
|---|---|---|
| `spec/CAS-S1.md` | CAS-1 draft: credential, mandate (EIP-712), receipt, attestation, verify semantics, versioning, registry compatibility | CC-BY-4.0 (`LICENSE-SPEC`) |
| `packages/verify-ts` | `@commertize/cas-verify`, a TypeScript reference verifier. No runtime dependencies, no key, read-only | Apache-2.0 |
| `conformance/` | Verifier test vectors and the badge rule | vectors Apache-2.0, README CC-BY-4.0 |

## Licences

| Paths | Licence |
|---|---|
| `packages/`, `scripts/`, `conformance/vectors/`, test generators, any `*.schema.json` | Apache-2.0 (`LICENSE`) |
| Specification prose (`spec/*.md`), `conformance/README.md` and the other `*.md` documentation | CC BY 4.0 (`LICENSE-SPEC`) |

Copyright and the trademark policy are in `NOTICE`.

The specification and code are provided as is, without warranty (see the licences). A relying party decides for itself whom to trust and what to allow; CAS results are inputs to that decision, not advice.

## Quick look

```ts
import { verify } from "@commertize/cas-verify";

const result = await verify({
	chainId: 84532,                // Base Sepolia (testnet); no mainnet deployment exists
	contract: "0x...",             // the credential contract
	trustedIssuers: ["0x..."],     // you choose; there is no default
	provider,                      // any EIP-1193 provider you trust
	subject: "0x...",              // the agent wallet
	credentialId: "123...",
	mandate: { typedData, signature },
	action: { taskClass: "draft" },
});
// { valid: true, reason: "VALID", step: "done", ... } or the first failing reason
```

Use the package from a clone (see `packages/verify-ts/README.md`).

## Develop

Node 22.6 or later. No runtime dependencies; TypeScript and Node types are dev-only.

```bash
npm ci --ignore-scripts
npm run check:wording
npm run typecheck
npm test
```

## Contributing and security

Issues and pull requests are welcome; see `CONTRIBUTING.md` and `CODE_OF_CONDUCT.md`. Report vulnerabilities privately as described in `SECURITY.md`.

## Trademarks

"Commertize", "Commertize Agent Standard" and the "CAS-1 Conformant" marks are claimed as trademarks of Commertize, Inc. No registration is claimed. The licences above grant no general trademark licence; they do not restrict customary descriptions of origin, required attribution or other uses permitted by law. A verifier that passes every published vector in an identified CAS-1 verifier conformance suite may truthfully state that result, naming the suite and specification versions. Such a statement is self-declared and does not mean that Commertize, Inc. has tested, sponsored or endorsed the verifier. Use of a Commertize logo, or any other use of a Commertize mark that suggests approval by Commertize, Inc., needs written permission, except where the law permits otherwise. The full policy is in `NOTICE`, and the badge rule is in `conformance/README.md`.
