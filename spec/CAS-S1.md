# CAS-1: Commertize Agent Standard, version 1 (draft)

CAS is a proposed standard; no standards body has adopted it.

Status: **draft for public review**, spec version `cas-1.0`. Nothing in this document is final until it is tagged `cas-1.0` in this repository. Editor: Commertize, Inc. Licence: CC-BY-4.0 (see `LICENSE-SPEC`).

Networks: the examples and conformance vectors in this draft use Base Sepolia (chain id 84532), a test network. No mainnet credential contract exists, and this repository publishes no contract address.

The key words MUST, MUST NOT, SHOULD and MAY are used as described in RFC 2119 and RFC 8174.

## 1. Purpose and scope

CAS is what a software agent shows before it acts on a real asset or on someone else's behalf. It answers three questions:

1. **Who stands behind this agent?** A *credential*: a non-transferable on-chain record about an agent wallet, written by an issuer under checks the issuer itself describes.
2. **What may it do?** A *mandate*: a scope that a human principal signed (EIP-712 typed data) and that can be revoked.
3. **What did it do?** A *receipt*: a signed, hash-linked record of one action taken under a mandate.

An *attestation* is the issuer's public statement of the checks behind a credential class.

Verification is open to anyone. It needs no key and no account, and it can run without contacting the issuer: the section 6 result is a deterministic function of chain state plus the mandate body. Receipt checks (section 5.1) also depend on the key sources a verifier trusts. A hosted verification endpoint, where one exists, is a convenience and never the authority.

Out of scope: agent identity and discovery (CAS reads existing registries and agent cards and does not replace them), payment rails, custody of any asset or key, and any judgement about an agent's quality. A VALID result means only that the checks in section 6 passed at the block read. It is not an endorsement of the agent, the principal or any action.

## 2. Terms

| Term | Meaning |
|---|---|
| Subject | The agent wallet address a credential is about. CAS keys on this address. |
| Issuer | An address holding the issuer role on a credential contract. CAS-1.0 has no built-in issuer: every verifier supplies its own trusted-issuer set (section 6.1). |
| Principal | The human or organisation that signs a mandate for an agent. |
| Credential contract | A contract that implements the read interface in section 3.3. |
| Relying party | Whoever runs the verification before letting the agent act. |
| KYA | "Know your agent": the checks an issuer states, in its attestation (section 5.2), that it ran before issuing a credential. CAS defines no minimum checks. A credential says only that the issuer recorded it; it is not identity verification performed for, or on behalf of, any relying party. |

## 3. Credential

### 3.1 Record

A credential is a record in a credential contract, addressed by a 256-bit id:

| Field | Type | Meaning |
|---|---|---|
| `subject` | address | The agent wallet. Never zero. |
| `kind` | uint8 enum | `0 KYA_REGISTERED`, `1 TASK_MANDATE`, `2 WORK_ACCEPTED`, `3 ATTESTATION`, `4 STATUS_REVOKED`, `5 STATUS_REINSTATED`. Kinds 4 and 5 record a status and confer nothing (section 3.2). |
| `status` | uint8 enum | `0 NONE`, `1 ISSUED`, `2 REVOKED`, `3 UNLINKED`. |
| `reason` | uint8 enum | Revocation reason (section 3.4). Meaningful only when `status` is `REVOKED`. |
| `issuedAt` | uint64 | Block timestamp at issue. |
| `issuer` | address | The address that issued it. |
| `ref` | bytes32 | The issuer's reference. For `TASK_MANDATE` it is the mandate digest (section 4.4). Never zero. |
| `contentHash` | bytes32 | A keyed hash binding the credential to off-chain records of the principal. It carries no personal data and a verifier cannot open it. Never zero. |

The id is deterministic: `id = uint256(keccak256(word(subject) || word(kind) || ref))`, where `word` left-pads to 32 bytes (the standard Solidity argument encoding of `(address, uint8, bytes32)`, 96 bytes in all). One `(subject, kind, ref)` can be issued once; a second issue of the same triple MUST fail.

A credential is not transferable. There is no transfer function, no approval and no balance. The only writes are issue, revoke, unlink and pause (section 3.2).

### 3.2 Writes

| Write | Who | Effect |
|---|---|---|
| `issue(subject, kind, ref, contentHash)` | issuer role, only while not paused | `NONE` to `ISSUED`; emits `Issued`. |
| `reinstate(oldSubject, newSubject, contentHash)` | issuer role, only while not paused | Issues `STATUS_REINSTATED` to `newSubject` with the opaque `ref = keccak256(enc("CAS-REINSTATE", oldSubject, contentHash))`, where `enc` is the standard Solidity argument encoding of `(string, address, bytes32)` (a 0x60 offset word, the address word, the content hash, then the string length word and its bytes right-padded to 32); `NONE` to `ISSUED`; emits `Issued` and `Reinstated`. Reverts with `StatusKindMisuse` unless `oldSubject` is revoked, `newSubject` is not revoked, and the two differ; with `ReinstatedAlready` if `oldSubject` was reinstated before (once per old address); with `SuccessorAlreadyUsed` if `newSubject` already succeeds another revoked address (one old per new, so two revoked histories never merge); with `SuccessorNotRegistered` unless `newSubject` already holds an `ISSUED` `KYA_REGISTERED` credential. |
| `revoke(id, reason)` | issuer role, also while paused | `ISSUED` or `UNLINKED` to `REVOKED`; emits `Revoked`. Final. |
| `unlink(id)` | the subject only, also while paused | `ISSUED` to `UNLINKED`; emits `Unlinked`. The holder can always walk away. |
| `pause()` / `unpause()` | admin role | While paused no credential verifies as VALID and nothing can be issued. Revocation and unlinking still work and still read. |

**Revoked subjects.** A subject is *revoked* when any of its `KYA_REGISTERED` credentials is `REVOKED`. Because revocation is final, this flag is monotone: once revoked, an address stays revoked.
- A revoked subject receives no credential that confers standing, permission or reputation: no `KYA_REGISTERED`, `TASK_MANDATE`, `WORK_ACCEPTED`, or `ATTESTATION` (or any later kind that vouches for, grades or credits the subject).
- Every issuer MUST read the subject's revoked flag (`kyaRevoked(subject)`, section 3.3) before any issue.
- The credential contract MUST enforce this on chain: `issue(subject, kind, ref, contentHash)` MUST revert for a revoked subject and any of these kinds, whatever the `ref`.
- The status kinds record the revocation and its outcome and confer nothing:
  - `STATUS_REVOKED` (kind 4) is the only kind issuable to a revoked subject, and it is issuable only to one: `issue(subject, 4, ref, contentHash)` MUST revert unless `subject` is revoked.
  - `STATUS_REINSTATED` (kind 5) is issued only by `reinstate(oldSubject, newSubject, contentHash)`, to the new address. Its `ref` is an opaque hash of the old address and the content hash, so the record itself does not name the old address. The `STATUS_REINSTATED` ref is `keccak256(enc("CAS-REINSTATE", oldSubject, contentHash))` and does not reveal the old address; readers and indexers MUST obtain the old address from the `Reinstated(id, newSubject, oldSubject)` event (section 3.3), never by deriving it from the ref. An old address is reinstated at most once, a new address succeeds at most one revoked address (`reinstatedTo` and `reinstatedFrom`, section 3.3, read the link both ways), and the new address MUST already hold an `ISSUED` `KYA_REGISTERED` credential: it registers through the normal flow first. `issue(subject, 5, ...)` MUST revert with `StatusKindMisuse`, as MUST `issue(subject, 4, ...)` for a subject that is not revoked.
  - Neither is a credential for section 5 or section 6: a verifier MUST NOT treat either as standing, a permission or a vouch, and the result of `verify` is never `VALID` for one. Read as a credential, a status record gives `NOT_A_CREDENTIAL` (section 6.2), whatever kind was asked for. Read as a status, it is reported as a status record.
- Reinstating an agent means rotation: the new address first receives its own `KYA_REGISTERED` credential, then `reinstate(revoked, new, contentHash)` records `STATUS_REINSTATED` on the new address and emits `Reinstated` linking it to the revoked one. The revoked address is never registered again. This also governs renewal: renewing a revoked agent is a rotation.
- Work already in flight settles under its escrow terms, but no `WORK_ACCEPTED` credential is issued to a revoked subject. The rule is what stops a receipt signed while a key was revoked, and anchored after a re-issue, from passing its `credential_at_anchor` check (section 5.1) under the later credential; the verifier alone cannot tell such a receipt apart. (Where one address holds several credentials, a verifier MUST still decide deterministically: an anchored receipt (section 5.1) passes its `credential_at_anchor` check if it passes under any applicable credential, and it passes under a later credential only if it was anchored at or after that credential was issued, so every verifier reading the same state reaches the same result; laundering is possible only in the state this rule forbids.)

CAS-1.0 credentials carry no expiry field. A credential whose underlying checks lapse is revoked with `KYA_LAPSED`. Time limits on what an agent may do live in the mandate window (section 4).

### 3.3 Read interface

A credential contract MUST expose these view functions (Solidity signatures; selectors are the first four bytes of the keccak-256 of the canonical signature):

```
function status(uint256 id) view returns (uint8)
function isValid(uint256 id) view returns (bool)          // true iff not paused, status == ISSUED, and kind is not 4 or 5
function kyaRevoked(address subject) view returns (bool)  // true iff any KYA_REGISTERED credential of subject is REVOKED (section 3.2)
function reinstatedTo(address oldSubject) view returns (address)    // the successor of oldSubject; zero when unset
function reinstatedFrom(address newSubject) view returns (address)  // the revoked address newSubject succeeds; zero when unset
function paused() view returns (bool)
function credential(uint256 id) view returns ((address subject, uint8 kind, uint8 status, uint8 reason,
                                                uint64 issuedAt, address issuer, bytes32 ref, bytes32 contentHash))
function idFor(address subject, uint8 kind, bytes32 ref) pure returns (uint256)
```

And these events:

```
event Issued(uint256 indexed id, address indexed subject, uint8 indexed kind, bytes32 ref, bytes32 contentHash, address issuer)
event Revoked(uint256 indexed id, address indexed subject, uint8 reason, address by)
event Unlinked(uint256 indexed id, address indexed subject)
event Reinstated(uint256 indexed id, address indexed newSubject, address indexed oldSubject)
```

The `Reinstated` event carries addresses and the id only, never a reason or any data about the principal.

And these errors, among others (the remaining errors are implementation-defined):

```
error StatusKindMisuse(address subject, uint8 kind)   // a status kind outside the rules of section 3.2
error ReinstatedAlready(address oldSubject)           // oldSubject was already reinstated
error SuccessorNotRegistered(address newSubject)      // newSubject holds no ISSUED KYA_REGISTERED credential
error SuccessorAlreadyUsed(address newSubject)        // newSubject already succeeds another revoked address
```

`isValid` is the single source of truth for validity. It is false for a status record (kinds 4 and 5) even when issued, so `isValid(id) && subject == caller` never admits a revoked agent through its own `STATUS_REVOKED` record. That check still accepts any kind 0 to 3: a consumer that needs KYA standing MUST also check that the record's kind is `KYA_REGISTERED` (0). `kyaRevoked(subject)` is the revoked flag of section 3.2, the read every issuer makes before an issue. The other reads exist so a verifier can explain a failure and can detect a contract whose reads disagree (section 6.2, `INCONSISTENT_STATE`).

### 3.4 Revocation reasons

A fixed enum. New reasons need a new minor version (section 8).

| Value | Name | Use |
|---|---|---|
| 0 | `MANDATE_ENDED` | The work or relationship the credential covered has ended. |
| 1 | `KYA_LAPSED` | The checks behind the credential are out of date. |
| 2 | `MISUSE` | Used outside its terms. |
| 3 | `ERROR` | Issued by mistake. |
| 4 | `HOLDER_REQUEST` | The subject or principal asked for it. |
| 5 | `LEGAL_ORDER` | Required by law or a competent authority. |

A reason is a category, not a finding about any person. User-facing text SHOULD show the name and nothing stronger.

## 4. Mandate

A mandate is a scope a principal grants to one agent. The body is EIP-712 typed data, signed by the principal and kept off-chain by the parties. Its digest is anchored on-chain as a `TASK_MANDATE` credential (section 4.4), which is also how it is revoked.

### 4.1 Domain

```
EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)
name              = "CAS Mandate"
version           = "1"
chainId           = the chain of the credential contract
verifyingContract = the credential contract that anchors the mandate
```

The domain MUST have exactly these four fields. A `salt` or any other field makes the mandate invalid (`WRONG_DOMAIN`).

### 4.2 Type

```
Mandate(string schema,address principal,address agent,uint256 credentialId,string[] taskClasses,
        string[] assetClasses,address[] counterparties,uint256 spendCap,uint64 validAfter,
        uint64 validBefore,bytes32 nonce)
```

| Field | Rule |
|---|---|
| `schema` | `"cas-1.0"` for this version. A verifier MUST refuse a major version it does not implement. |
| `principal` | The signer. Non-zero. |
| `agent` | The subject the mandate is for. Non-zero. |
| `credentialId` | The agent's `KYA_REGISTERED` credential id (decimal string in JSON). |
| `taskClasses` | 1 to 64 distinct class names, lower case `[a-z0-9][a-z0-9._:-]{0,63}`. |
| `assetClasses` | 0 to 64 distinct class names, same syntax. |
| `counterparties` | 0 to 64 distinct addresses the agent may deal with. |
| `spendCap` | Base units, decimal string in JSON. **MUST be `0` in CAS-1.0**: a CAS-1.0 mandate authorises no movement of value. |
| `validAfter`, `validBefore` | Unix seconds. `validAfter <= t < validBefore`. `validBefore` MUST be greater than `validAfter`. |
| `nonce` | 32 random bytes, so two otherwise equal mandates have different digests. |

The type is fixed. A typed-data object whose `Mandate` type differs in any field name, type or order is refused (`UNSUPPORTED_VERSION`), and so is one that declares any type other than `EIP712Domain` and `Mandate`.

Class vocabularies (which task and asset class names exist) are published separately and versioned on their own. The scope check below compares names exactly and does not interpret them.

### 4.3 Signature

A 65-byte `r || s || v` secp256k1 signature over `keccak256(0x19 0x01 || domainSeparator || hashStruct(message))`. `v` is 27 or 28 (0 or 1 is accepted). A verifier MUST refuse `s > n/2` (the malleable form), `r` or `s` outside `[1, n-1]`, and any other `v`. The recovered address MUST equal `principal`. Signatures from contract wallets (ERC-1271) are out of scope for CAS-1.0.

### 4.4 Anchor and revocation

The issuer anchors an accepted mandate by issuing a credential with `subject = agent`, `kind = TASK_MANDATE`, `ref = digest`. Its id is therefore `idFor(agent, 1, digest)`, which any verifier can compute from the mandate alone.

- An unanchored mandate is not in force (`MANDATE_NOT_ANCHORED`), however well signed.
- Revoking the anchor ends the mandate (`MANDATE_REVOKED`, with the reason). The principal asks the issuer to revoke; the agent can end it itself with `unlink`.
- Issuing the anchor is the issuer's statement that the signer is the principal bound to the agent's credential. A verifier does not need to see that binding.

### 4.5 Scope check

`allows(mandate, action)` is true only if every element the action names is granted:

1. `action.taskClass` is in `taskClasses`.
2. If `action.assetClass` is present, it is in `assetClasses`.
3. If `action.counterparty` is present, it is a valid address and is in `counterparties` (case-insensitive).
4. `action.amount` (default `0`, decimal integer string) is at most `spendCap`, compared as integers.

Empty lists grant nothing: an action that names an asset class or a counterparty is denied when the list is empty. Anything malformed is denied.

## 5. Receipt and attestation

### 5.1 Receipt

A receipt is a signed, hash-linked record of one action under a mandate. CAS-1.0 adopts the CAS v0.1 receipt format: JCS-canonical JSON, a SHA-256 record hash, one or more signatures, and a `prev_hash` chain per mandate. **Status: the v0.1 format (its receipt schema and rules C-0 to C-2 and R-1 to R-3) is not yet published at a retrievable, pinned location. It is to be carried in this repository before `cas-1.0` is tagged. Until then the receipt rules in this section cannot be implemented independently, and no conformance mark covers them (section 10).** For a CAS-1 mandate, `mandate_id` MUST be the mandate digest as `0x`-prefixed lowercase hex. A receipt MAY reference a venue's own signature or other evidence in `evidence.refs`.

**What a receipt means (normative).** A receipt is its receipt signer's signed statement of what that signer observed. It is not proof that a payment is final, settled or irrevocable, that funds were available, or of the solvency or identity of any party, and it is not a register entry. Nor is it a statement that the action was lawful, authorised by anyone other than the mandate it cites, or suitable for any party. Its meaning is limited to its signer's signature and the on-chain or rail references it contains. A receipt signed by anyone other than Commertize, Inc. is not a statement of Commertize, Inc. A relying party that needs finality MUST check the referenced settlement itself; a receipt verifier's output is not that check. In this section "receipt signer" means the holder of a key that signed the receipt; it is not the Issuer of section 2.

**Signer and signatures (normative).** The `signatures` property is outside the hashed body, so anyone holding a receipt can add or remove an entry without changing its hash. The agent's signature is the one that binds the receipt to the mandate. For CAS-1.0 it is a `signatures` entry with `alg` `secp256k1` whose `sig` decodes to 65 bytes `r || s || v`, with `v`, `r` and `s` accepted or refused exactly as in section 4.3, and which recovers, over the agent-signature message, to the cited mandate's `agent`. The agent-signature message is the keccak-256 of the UTF-8 bytes of `"CAS-v0.1\n"` followed by the recomputed `hash` string. Every other entry is a co-signature. A co-signature says nothing about the agent, and the agent's signature says nothing about which co-signatures are present.

**Checks (normative).** A receipt verifier MUST report each check as a separate fact, with an identifier and one of three outcomes: `pass`, `fail` or `not_checked`. An error while running a check is `fail`. A check whose inputs were not supplied is `not_checked`. A check that could not run because an earlier check failed is `not_checked`. The following checks are required, and each MUST appear in the output:

| Identifier | `pass` when |
|---|---|
| `schema` | the receipt is valid against the v0.1 receipt schema |
| `record_hash` | `hash` equals the hash the verifier recomputes from the record (rule C-1) |
| `signature` | every entry in `signatures` is a valid signature over the message its `alg` defines (for `secp256k1`, the agent-signature message above). The agent's key is taken from the cited mandate; any other key comes from a source the verifier trusts. Each entry is also reported as its own fact, identified as `signature[<index>]` (zero-based position in `signatures`). An entry under a key the verifier has no source for is `not_checked`. The `signature` outcome is `fail` if any entry fails, otherwise `not_checked` if any entry is `not_checked`, otherwise `pass` |
| `signer_is_mandate_agent` | at least one entry meets the agent-signature rule above for the cited mandate |
| `mandate_digest` | the verifier recomputed the cited mandate's digest (section 4) from the mandate body, and it equals `mandate_id` |
| `mandate_signature` | the mandate body's signature passes section 4.3: it recovers to the mandate's `principal` |
| `mandate_window` | the receipt's `occurred_at` is inside the mandate's window (section 4.2) |
| `anchor_state_at_block` | at the evaluation block, section 6.2 steps 1, 2 and 4 pass for the cited mandate, with the mandate's `agent` as the subject and its `credentialId` as the credential, on the chain and contract the relying party expects and with the relying party's trusted-issuer set (section 6.1). A chain or contract named only by the mandate's domain does not count |

**Evaluation block.** For an anchored receipt, `anchor_state_at_block` is evaluated at the anchoring block. For a receipt that is not anchored, it is evaluated at the latest block the verifier reads. The verifier reports the block number with the outcome. A receipt that is not anchored therefore does not pass under a mandate that was revoked or ended before that read.

A verifier with no chain access reports `anchor_state_at_block` as `not_checked`, so its summary is `false` (see Summary). Passing every required check does not show that `occurred_at` is true; see section 9.

A verifier MAY add other checks (for example `mandate_scope`, `chain_link`). An anchor, revocation or credential check names the block it read. A relying party MAY remove `signatures` entries it does not recognise before verifying; the agent's signature is unaffected.

**Anchored receipt.** In this document a receipt is anchored when its `hash` is recorded in a transaction on the chain the relying party expects. Its anchoring block is the earliest block that records it, and its anchoring time is that block's timestamp. How a receipt is anchored is part of the v0.1 receipt format, which is not yet published (see Status above). The rule in section 3.2 for an address with several credentials is carried by the check `credential_at_anchor`: it passes when the receipt is anchored and the agent's key passes under at least one applicable credential that was issued at or before the receipt's anchoring time. An applicable credential is a `KYA_REGISTERED` credential of the mandate's `agent`, from an issuer in the relying party's trusted-issuer set, on the contract the relying party expects. For an anchored receipt, `credential_at_anchor` is required and MUST appear in the output. For a receipt that is not anchored, the check is omitted. The `signature` check never consults a credential.

**Summary (normative).** A verifier MAY also report a summary. If it does, the summary MUST be a boolean named `all_reported_checks_passed`, MUST appear in the same output object as the checks, and MUST list the identifiers of every reported check. Its value MUST be `true` if and only if every required check is reported with outcome `pass` and every reported check, required or optional, has outcome `pass`. An omitted required check, or any reported outcome of `fail` or `not_checked`, makes the summary `false`. The summary states only the outcomes of these checks. It does not state any fact they do not test, including payment finality, lawfulness or endorsement by Commertize, Inc. A receipt verifier MUST NOT use `VALID` or any section 6 reason code for a receipt.

A receipt verifier MUST NOT describe any check or summary, in a field name, a value or user-facing text, as paid, settled, final, cleared or irrevocable, or by any other term that asserts payment finality. CAS-1.0 mandates carry `spendCap = 0` and authorise no movement of value, so this version defines no settlement check.

### 5.1.1 Fields that MUST NOT appear in a public receipt (normative)

A public receipt is assumed to be permanent and copied (on-chain, in logs, in third-party caches). A public receipt MUST NOT contain:

- natural-person names, email addresses, phone numbers, postal addresses, IP addresses or device identifiers;
- government identity numbers, dates of birth, identity-check or business-check results, identity-provider applicant or case identifiers, or investor-status determinations;
- bank account or routing numbers, payment card data, or ACH trace numbers tied to a person;
- free-text memo fields, and prompt or conversation content from the agent's call;
- precise geolocation, tax identifiers, or health, biometric or other special-category data;
- holdings or positions in a security, or names or identifiers of private transactions or their sponsors;
- API keys, session or bearer credentials, mandate secrets, or a spend policy that reveals business terms.

A public receipt MAY contain pseudonymous key ids or addresses, salted hashes or commitments of private details, amounts and asset ids (except where the pair discloses a position in a security), timestamps, chain and transaction references, the mandate id, and the receipt signer's signature. A wallet address can still be personal data once it is linked to a person; a receipt signer MUST NOT publish address-to-identity joins. The salt of a salted hash MUST NOT be published with the receipt, and an unsalted hash of an email address or other identifier MUST NOT appear. Private details MAY travel in a separate envelope encrypted to the counterparty and linked to the public receipt by hash.

### 5.2 Attestation

An attestation is a credential of kind `ATTESTATION` whose `subject` is the issuer and whose `ref` is the keccak-256 of a public policy document. The document states, for one credential class, which checks are run, by whom, and under which policy version. Changing the policy means a new document and a new attestation. The reference verifier does not evaluate attestations in this version.

## 6. Verify semantics (normative)

`verify(subject, credentialId, mandate?, action?, at?)` evaluates to `VALID` only if every step passes. Otherwise it gives the first failing reason code and the step that produced it.

### 6.1 Inputs

- The relying party MUST supply its trusted-issuer set. An empty set fails closed (`NO_TRUSTED_ISSUER`). There is no default.
- Live mode reads through a provider the relying party chooses. Offline mode reads a state snapshot the relying party supplies (section 6.4).
- An `action` without a `mandate` is `MALFORMED`.

### 6.2 Steps

1. **Chain.** The provider's chain id MUST equal the expected chain (`WRONG_CHAIN`), and the contract MUST have code (`NO_CONTRACT`). Every read in one verification uses one pinned block number.
2. **Credential.** Read `credential(id)`, `paused()`, `isValid(id)` and `status(id)`. If they disagree, or any word is out of range, the result is `INCONSISTENT_STATE`. Then, in order: `NONE` gives `NOT_FOUND`; a record whose `idFor(subject, kind, ref)` is not the id it was read under gives `INVALID_ID`; a record of a status kind (`STATUS_REVOKED`, `STATUS_REINSTATED`) gives `NOT_A_CREDENTIAL`, before revocation, trust, subject and kind are judged, so a status record is never `VALID` and never reads as a revoked credential; `REVOKED` gives `REVOKED` with the reason; `UNLINKED` gives `UNLINKED`; an issuer outside the trusted set gives `UNTRUSTED_ISSUER`; another subject gives `SUBJECT_MISMATCH`; a kind other than `KYA_REGISTERED` gives `WRONG_KIND`; a paused contract gives `PAUSED`. Revocation is reported even while paused. `PAUSED` is its own result and is never reported as `REVOKED`: a pause is an incident on the contract, a revocation is a decision about one credential, and an integrator MUST be able to tell them apart. A pause carries no revocation reason.
3. **Mandate** (if given): type and schema (`UNSUPPORTED_VERSION`), shape (`MALFORMED`), domain (`WRONG_DOMAIN`), signature (`BAD_SIGNATURE`, `PRINCIPAL_MISMATCH`), `agent` equals the subject (`SUBJECT_MISMATCH`), `spendCap` is 0 (`UNSUPPORTED_SPEND_CAP`), window (`NOT_YET_VALID`, `EXPIRED`), scope (`SCOPE_DENIED`), and `credentialId` equals the credential verified in step 2 (`CREDENTIAL_MISMATCH`).
4. **Anchor** (if a mandate is given): verify `idFor(agent, 1, digest)` as in step 2, with kind `TASK_MANDATE`. `NOT_FOUND` gives `MANDATE_NOT_ANCHORED`; `REVOKED` or `UNLINKED` gives `MANDATE_REVOKED`; other failures pass through. The anchor's `ref` MUST equal the digest.

Any provider error is `PROVIDER_ERROR`. No failure path may produce `VALID`.

### 6.3 Freshness

The live status read is the truth. A relying party MUST NOT cache a `VALID` result for longer than one block before letting an agent act on it, and MUST re-verify after any `Revoked` or `Unlinked` event for the ids involved.

### 6.4 Offline mode

A snapshot is `{ spec, chainId, contract, blockNumber, paused, credentials }`, where `credentials` maps decimal ids to records with enum names. Offline results carry `source: "snapshot"` and the snapshot's block number. A snapshot is only as current as its block, and only as trustworthy as whoever produced it; it suits record checks, tests and air-gapped review, not a decision to act.

### 6.5 Reason codes

`VALID`, `MALFORMED`, `NO_TRUSTED_ISSUER`, `PROVIDER_ERROR`, `WRONG_CHAIN`, `NO_CONTRACT`, `INCONSISTENT_STATE`, `NOT_FOUND`, `REVOKED`, `UNLINKED`, `UNTRUSTED_ISSUER`, `SUBJECT_MISMATCH`, `WRONG_KIND`, `PAUSED`, `INVALID_ID`, `UNSUPPORTED_VERSION`, `WRONG_DOMAIN`, `BAD_SIGNATURE`, `PRINCIPAL_MISMATCH`, `UNSUPPORTED_SPEND_CAP`, `NOT_YET_VALID`, `EXPIRED`, `SCOPE_DENIED`, `CREDENTIAL_MISMATCH`, `MANDATE_NOT_ANCHORED`, `MANDATE_REVOKED`, `NOT_A_CREDENTIAL` (a status record read as a credential, sections 3.2 and 6.2).

## 7. Compatibility with agent registries and agent cards (informative)

CAS reads identity and discovery layers and does not duplicate them. This section describes the mapping to ERC-8004-style agent registries (a draft Ethereum standard: an identity registry, a registration file per agent, and optional reputation and validation registries). This mapping follows the draft text of that standard as read on 2026-10-26 and may change if the final text differs.

1. **CAS keys on the agent wallet.** The subject of record is always the wallet address. A registry identity `(registry, agentId)` is an optional alias: a verifier MAY resolve it to the identity's agent wallet at the same pinned block and then verify that wallet. The registry id is never stored as the identity of record.
2. **Registration file.** An agent that holds a CAS credential MAY list `"cas-1"` in the registration file's `supportedTrust` array and add a `cas` entry:

   ```json
   "cas": {
     "spec": "cas-1.0",
     "chainId": 84532,
     "contract": "0x<credential contract>",
     "subject": "0x<agent wallet>",
     "credentialId": "<decimal id>"
   }
   ```

3. **Agent cards.** An agent card MAY carry the same object as `extensions.cas`. A hosted verification URL MAY be added as `verifyUrl`; it is a convenience only (section 1).
4. **A transferred identity breaks the link, by design.** Registry identities can change hands; CAS credentials cannot. When a registry identity is transferred or its agent wallet changes, the alias resolves to a different wallet, which holds no credential of its own (`NOT_FOUND` or `SUBJECT_MISMATCH`). Mandates do not carry over. The new holder must obtain its own credential and its own mandate.
5. **Receipts as evidence.** With the principal's consent, a receipt (section 5.1) MAY be cited as an evidence link in a registry's feedback record. CAS publishes no feedback of its own.
6. **Fields CAS does not touch:** names, endpoints, descriptions and any transferable registry entry.

## 8. Versioning

- The spec is semver-tagged in this repository: `cas-1.0`, `cas-1.1`, and so on.
- Minor versions are additive only (a new reason, a new optional field read by new verifiers, a new class vocabulary). A verifier for `cas-1.x` MUST accept every `cas-1.y` mandate with `y <= x` and refuse other majors.
- A major version means a new credential contract, with a migration that reads both and writes only the new one.
- A conformance suite version is pinned to a spec version (see `conformance/README.md`).

## 9. Security considerations

- **Fail closed.** Missing trusted issuers, provider errors, inconsistent reads and malformed input never verify.
- **Replay across chains or contracts** is blocked by the domain (`chainId`, `verifyingContract`). Replay of the same mandate on the same contract is harmless: the anchor is one record.
- **Signature malleability** is blocked by refusing high-s signatures.
- **Snapshot trust.** Offline mode trusts the snapshot producer; prefer live reads before an agent acts.
- **Issuer compromise.** A relying party controls its own trusted-issuer set and can drop an issuer at once. Credentials an issuer wrote stay readable on-chain after that.
- **Receipt time and chains.** A receipt's `occurred_at` is its signer's claim, not proof of time; only an anchoring time read from chain bounds it. Duplicate, reordered or forked `prev_hash` chains are detected only by the optional `chain_link` check.
- **Privacy.** No personal data is on-chain. `contentHash` is keyed so it cannot be reversed by guessing.

## 10. Reference implementation

`packages/verify-ts` (`@commertize/cas-verify`, Apache-2.0) implements parts of sections 3, 4 and 6 as of the vectors' suite version, with no runtime dependencies. The `NOT_A_CREDENTIAL` result of section 6.2 is not yet implemented or covered by the vectors. It does not verify receipts. `conformance/` holds the verifier test vectors. They cover section 6 only, so the "CAS-1 Conformant (verifier)" mark says nothing about receipts. Receipt conformance vectors are needed before `cas-1.0` is tagged, including: a summary over a partial check set, a required check left `not_checked`, a receipt signed by a key other than the mandate's agent, one valid plus one invalid signature, a mandate signed by a key other than its principal, a verifier with no chain access, an anchor on a contract the relying party does not expect, an unknown-key co-signature, and `credential_at_anchor` for a receipt anchored before and after the credential was issued.
