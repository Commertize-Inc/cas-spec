# CAS-1 conformance

CAS is a proposed standard; no standards body has adopted it.

Suite version: `cas-1.0-verifier`, pinned to spec version `cas-1.0`. Draft until the spec is tagged.

## Verifier vectors

`vectors/cas-1.0.json` is a list of cases. Each case gives the inputs of `verify` (section 6 of the spec) and the expected `{ valid, reason, step }`, plus `revokeReason` where one applies. The state each case reads is an offline snapshot (spec section 6.4), so any implementation can run the file with no network. The reference suite runs every case twice: once from the snapshot, and once live, with the same state served by a fake provider that answers the way a credential contract does.

A case may instead carry `modes: ["live"]` and `liveReads`: values the contract's `isValid` and `paused` (booleans) and `status` (a number) reads give instead of what the snapshot state implies, each encoded as one 32-byte word. Such a case runs live only, because a snapshot cannot disagree with itself. `credential-inconsistent-state` uses it: `isValid` answers false for an issued credential on an unpaused contract, and the expected result is `INCONSISTENT_STATE`.

Two behaviours have named vectors:

- **Pause is not revocation.** `credential-paused`, `mandate-anchor-paused` and `mandate-anchor-revoked-while-paused` expect `PAUSED` with no revocation reason. `credential-paused-revoked` expects `REVOKED`, because a credential revoked before or during a pause still reads as revoked.
- **Revoke by digest.** A mandate is revoked by revoking its anchor: the `TASK_MANDATE` credential at `idFor(agent, 1, digest)` whose `ref` is the mandate digest (spec section 4.4). `mandate-revoked-mandate-ended`, `mandate-revoked-kya-lapsed`, `mandate-revoked-misuse`, `mandate-revoked-error`, `mandate-revoked-holder-request` and `mandate-revoked-legal-order` cover each reason and expect `MANDATE_REVOKED` at step `anchor`.

**How the signatures were made.** The generator (`packages/verify-ts/test/generate-vectors.ts`) derives secp256k1 keys and signing nonces from a fixed public seed (`packages/verify-ts/test/vector-file.ts`), signs each mandate, and writes only addresses and signatures. Because the seed is public, the keys are public by construction: they are test keys, were never funded and must never hold anything. Anyone can regenerate the file byte for byte with `npm run vectors`; `npm run vectors:check` (also a CI job) fails on any byte difference. The test suite also builds a fresh set with new random keys on every run, so the vectors do not depend on any one key.

An implementation is a conformant verifier for `cas-1.0` when, for every case in the file at that suite version, its result matches the case's `valid`, `reason` and, where present, `revokeReason`. The `step` value is informative (see below).

**Suite version before a tag.** Until the spec is tagged `cas-1.0`, the suite version `cas-1.0-verifier` names the vector file at the commit a run links to, not a fixed set of cases: the file can still gain cases under the same name. A link to a passing run therefore names a commit. At the commit that added this line, `vectors/cas-1.0.json` has 130 cases; its sha256 is the one computed from the file at that commit.

## File format

```
{
  "suite": "cas-1.0-verifier",
  "spec": "cas-1.0",
  "note": "...",
  "vectors": [ <case>, ... ]
}
```

Each case:

| Field | Meaning |
|---|---|
| `name` | Unique, stable id of the case. |
| `description` | What the case shows, with the spec section it comes from. |
| `input.chainId`, `input.contract` | The chain and credential contract the relying party expects (spec 6.2 step 1). |
| `input.trustedIssuers` | The relying party's trusted-issuer set (spec 6.1). |
| `input.subject` | The agent wallet. Absent only in `subject-missing`, which must be refused. |
| `input.credentialId` | The subject's `KYA_REGISTERED` credential id, as a decimal string. |
| `input.mandate` | Optional. `{ typedData, signature }`: the EIP-712 typed data (sections 4.1 and 4.2) and the 65-byte signature as `0x` hex (section 4.3). |
| `input.action` | Optional. `{ taskClass, assetClass?, counterparty?, amount? }` (section 4.5). |
| `input.at` | Unix seconds at which the mandate window is judged. |
| `input.snapshot` | The chain state the case reads (spec 6.4): `{ spec, chainId, contract, blockNumber, paused, credentials }`, credentials keyed by decimal id, enums by name. |
| `input.liveReads` | Optional, live only. Replacement values for the `isValid`, `paused` and `status` reads (see above). A `status` outside the enum (for example 4) is an out-of-range word. |
| `input.liveFailures` | Optional, live only (added 2026-12-16). RPC methods, for example `eth_call`, whose request the provider rejects. |
| `modes` | Optional. `["live"]` for cases that only a live read can express. Absent means both modes. |
| `expect` | `{ valid, reason, step, revokeReason? }`. `reason` is a section 6.5 code. `step` is `input`, `credential`, `mandate`, `anchor` or `done`: the reference verifier's stage label, informative only (see below). |

The 2026-12-16 additions keep this format. The one new field, `liveFailures`, appears only on cases marked `modes: ["live"]`, so a runner that only runs snapshot mode never sees it. A live runner that ignores it does not reject the methods named, so those cases fail rather than pass. Every earlier case is byte-identical to the previous file: new cases draw their seeded keys and nonces after the earlier ones.

## How to run the vectors against an implementation

For each case, and for each mode the case lists (default: both):

1. **Snapshot mode.** Call your verifier with `input` as given, reading state from `input.snapshot`. Ignore `liveReads` and `liveFailures`.
2. **Live mode.** Serve `input.snapshot` behind an EIP-1193-style provider that answers `eth_chainId` (the snapshot's `chainId`), `eth_blockNumber` (its `blockNumber`), `eth_getCode` (non-empty code at `snapshot.contract` only) and `eth_call` for `credential(uint256)`, `paused()`, `isValid(uint256)` and `status(uint256)` (spec 3.3), where `isValid` is true only when not paused, `status == ISSUED` and the kind is not 4 or 5. Apply `liveReads` as replacement words and reject every method in `liveFailures`. A reference fake provider is `fakeProvider` in `packages/verify-ts/test/helpers.ts`.
3. Compare your result's `valid`, `reason` and, where present, `revokeReason` with `expect`. These must match. Do not fail a case on `step` alone: `step` is the reference verifier's stage label, not a term the spec defines (spec 6.2 numbers its steps 1 Chain, 2 Credential, 3 Mandate, 4 Anchor, and the reference reports chain checks under `credential`). An implementation that uses the same five labels may compare `step` too.

The reference runner is `packages/verify-ts/test/conformance.test.ts`:

```
node --experimental-strip-types --test packages/verify-ts/test/conformance.test.ts
```

It runs the committed file in every listed mode and, because it tests the reference verifier itself, also compares `step`. It also runs a fresh set with new random keys, the byte-identity check against the seed, and a check that the coverage table below names every vector and only vectors that exist.

## Coverage

Spec clause to vector ids. Every verifier-side MUST or MUST NOT in sections 4 and 6 has at least one case. Normative text in those sections that does not use those words is not all covered: see the lists below. The table is checked by the reference suite: a vector missing from it, or a name in it that is not a vector, fails the run.

<!-- coverage:start -->
| Spec clause | Vectors |
|---|---|
| 3.1 id derivation; 6.2 step 2 `INVALID_ID` | `credential-invalid-id`, `mandate-anchor-wrong-kind`, `mandate-anchor-ref-mismatch` |
| 3.2, 3.4, 6.2 step 2 `REVOKED` with each reason | `credential-revoked-mandate-ended`, `credential-revoked-kya-lapsed`, `credential-revoked-misuse`, `credential-revoked-error`, `credential-revoked-holder-request`, `credential-revoked-legal-order` |
| 3.2 pause; 6.2 step 2 `PAUSED` is never `REVOKED`; revocation reads while paused | `credential-paused`, `credential-paused-revoked`, `mandate-anchor-paused`, `mandate-anchor-revoked-while-paused`, `order-unlinked-while-paused` |
| 3.2 unlink; 6.2 step 2 `UNLINKED` | `credential-unlinked` |
| 3.3 consumer MUST check kind `KYA_REGISTERED`; 6.2 `WRONG_KIND` | `credential-wrong-kind` |
| 3.3 reads agree; 6.2 step 2 `INCONSISTENT_STATE` (reads disagree or a word out of range) | `credential-inconsistent-state`, `credential-inconsistent-status-read`, `credential-inconsistent-paused-read`, `credential-inconsistent-before-revoked`, `credential-status-word-out-of-range` |
| 4.1 domain has exactly four fields with fixed name and version | `mandate-domain-salt`, `mandate-domain-missing-contract`, `mandate-domain-wrong-name`, `mandate-domain-wrong-version` |
| 4.1 and 9 replay across chains or contracts | `mandate-wrong-domain-chain`, `mandate-wrong-domain-contract` |
| 4.2 type is fixed; no other declared type | `mandate-unsupported-type`, `mandate-type-field-order`, `mandate-type-field-type`, `mandate-type-field-renamed`, `mandate-type-extra-declared` |
| 4.2 and 8 refuse a major version not implemented | `mandate-unsupported-schema`, `mandate-unsupported-schema-major-0` |
| 4.2 principal and agent non-zero | `mandate-zero-principal`, `mandate-zero-agent` |
| 4.2 class lists: count, distinct, syntax | `mandate-task-classes-empty`, `mandate-task-classes-65`, `mandate-task-classes-64`, `mandate-task-classes-duplicate`, `mandate-task-class-upper-case`, `mandate-task-class-65-chars`, `mandate-task-class-64-chars`, `mandate-task-class-leading-dash`, `mandate-asset-classes-65`, `mandate-asset-classes-duplicate` |
| 4.2 counterparties: count, distinct, addresses | `mandate-counterparties-duplicate`, `mandate-counterparty-not-address`, `mandate-counterparties-65` |
| 4.2 decimal strings in JSON | `mandate-credential-id-number`, `mandate-spend-cap-hex` |
| 4.2 `spendCap` MUST be 0 | `mandate-spend-cap` |
| 4.2 window: `validAfter <= t < validBefore`; `validBefore` greater than `validAfter` | `mandate-not-yet-valid`, `mandate-first-second`, `mandate-last-second`, `mandate-expired-at-bound`, `mandate-window-empty`, `mandate-window-reversed` |
| 4.2 nonce is 32 bytes | `mandate-nonce-short` |
| 4.3 refuse high s | `mandate-high-s` |
| 4.3 v is 27 or 28, 0 or 1 accepted, any other v refused | `mandate-sig-v-0-or-1`, `mandate-sig-v-29` |
| 4.3 r and s inside `[1, n-1]` | `mandate-sig-r-zero`, `mandate-sig-r-n`, `mandate-sig-s-zero`, `mandate-sig-s-n` |
| 4.3 signature is 65 bytes of hex | `mandate-sig-64-bytes`, `mandate-sig-66-bytes`, `mandate-sig-not-hex` |
| 4.3 recovered address MUST equal the principal | `mandate-wrong-signer`, `mandate-tampered`, `mandate-tampered-nonce` |
| 4.4 unanchored mandate is not in force | `mandate-not-anchored` |
| 4.4 revoking or unlinking the anchor ends the mandate, with the reason | `mandate-revoked-mandate-ended`, `mandate-revoked-kya-lapsed`, `mandate-revoked-misuse`, `mandate-revoked-error`, `mandate-revoked-holder-request`, `mandate-revoked-legal-order`, `mandate-anchor-unlinked` |
| 4.5 scope: task, asset, counterparty, amount | `scope-task-denied`, `scope-task-missing`, `scope-asset-denied`, `scope-asset-exact-match`, `scope-counterparty-denied`, `scope-counterparty-not-address`, `scope-counterparty-case-insensitive`, `scope-amount-denied`, `scope-amount-zero-explicit`, `scope-amount-not-integer`, `scope-amount-negative` |
| 4.5 empty lists grant nothing | `scope-empty-lists-grant-nothing`, `scope-empty-counterparties` |
| 6 accepting paths | `credential-valid`, `mandate-valid`, `mandate-valid-no-action`, `credential-trusted-issuer-lower-case` |
| 6 and 6.1 inputs: subject required, action needs a mandate, ids are uint256 (decimal: reference behaviour, see below) | `subject-missing`, `subject-not-address`, `action-without-mandate`, `credential-id-not-decimal`, `credential-id-over-uint256` |
| 6.1 empty trusted-issuer set fails closed | `credential-no-trusted-issuers` |
| 6.2 step 1 `WRONG_CHAIN`, `NO_CONTRACT` | `credential-wrong-chain`, `credential-no-contract` |
| 6.2 step 2 `NOT_FOUND`, `UNTRUSTED_ISSUER`, `SUBJECT_MISMATCH` | `credential-not-found`, `credential-untrusted-issuer`, `credential-subject-mismatch` |
| 6.2 step 2 order of reasons | `order-invalid-id-before-revoked`, `order-revoked-before-untrusted`, `order-unlinked-before-untrusted`, `order-untrusted-before-subject`, `order-subject-before-kind`, `order-kind-before-paused`, `order-untrusted-before-paused`, `order-credential-before-mandate` |
| 6.2 step 3 checks: agent, credential id | `mandate-other-agent`, `mandate-credential-mismatch` |
| 6.2 step 3 order of reasons | `order-version-before-shape`, `order-shape-before-domain`, `order-domain-before-signature`, `order-signature-before-agent`, `order-agent-before-spend-cap`, `order-spend-cap-before-window`, `order-window-before-scope`, `order-scope-before-credential-id`, `order-credential-id-before-anchor` |
| 6.2 step 4 other anchor failures pass through | `mandate-anchor-untrusted` |
| 6.2 any provider error is `PROVIDER_ERROR` | `provider-error-chain-id`, `provider-error-eth-call` |
<!-- coverage:end -->

Cases where the reference verifier decides something the spec does not yet state. Each is **reference behaviour, pending spec text**: the case stays in the suite, and a spec change that decides otherwise changes the case.

- **Order of the step 3 checks.** Spec 6.2 says "in order" for step 2 but lists step 3 without it. These cases follow the order of that list: `order-version-before-shape`, `order-shape-before-domain`, `order-domain-before-signature`, `order-signature-before-agent`, `order-agent-before-spend-cap`, `order-spend-cap-before-window`, `order-window-before-scope`, `order-scope-before-credential-id`.
- **An empty or reversed window is `MALFORMED`.** Spec 4.2 requires `validBefore` greater than `validAfter` but names no reason code: `mandate-window-empty`, `mandate-window-reversed`.
- **A signature that is not 65 bytes of hex is `BAD_SIGNATURE`.** Spec 4.3 says 65 bytes but names no reason code: `mandate-sig-64-bytes`, `mandate-sig-66-bytes`, `mandate-sig-not-hex`.
- **A credential id given to `verify` in hex is `MALFORMED`.** The spec makes the mandate's `credentialId` and the snapshot keys decimal, but says nothing of the id passed to `verify`: `credential-id-not-decimal`.

Clauses with no vector in this suite, and why:

- **`NOT_A_CREDENTIAL` (sections 3.2 and 6.2).** The reference verifier does not implement it yet (spec section 10), so a case expecting it would fail the reference run. It is the first case to add once it does.
- **Issuer and contract rules (section 3.2 `issue`/`reinstate` reverts, section 3.3 interface).** They bind credential contracts, not verifiers. This directory has no issuer suite.
- **Receipts (section 5.1).** The v0.1 receipt format is not yet published at a pinned location (spec section 5.1), so no receipt case can be written against it. Section 10 lists the receipt cases needed before `cas-1.0` is tagged.
- **Freshness (section 6.3)** governs how a relying party caches a result, not what a verifier computes.

## Issuer conformance

A credential contract conforms when it exposes the read interface and events of spec section 3.3, writes only as in section 3.2, and is not transferable. This directory contains no issuer suite. An issuer mark cannot be shown until one exists at a pinned suite version.

## Badge rule

The marks are **"CAS-1 Conformant (verifier)"** and **"CAS-1 Conformant (issuer)"**.

- A project may show a mark only while it links to a passing run, in a public CI system, of this suite at a pinned suite version, run against the project's own released code.
- The badge names the suite version. It shows no counts or percentages.
- The badge text MUST read 'CAS-1 Conformant (verifier) · cas-1.0-verifier' or the issuer equivalent, and MUST NOT include 'certified', 'approved', 'verified by Commertize' or the Commertize logo.
- The mark is self-declared. It means the project's own CI ran this suite at that version and passed. Commertize does not test, review, certify or endorse any project, operator or agent, and is not responsible for a project's use of the mark.
- If a newer suite version is published, the mark stays tied to the version it links to.

## Licence

The vectors and the generator are Apache-2.0. This README is CC-BY-4.0.
