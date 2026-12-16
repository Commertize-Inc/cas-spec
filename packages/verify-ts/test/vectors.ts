// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Commertize, Inc.

// Builds the CAS-1 verifier conformance vectors with fresh throwaway keys.
// Used by the tests (fresh keys every run) and by generate-vectors.ts (the committed file).

import { mandateAnchorId, type Action, type Mandate } from "../src/mandate.ts";
import { typedDataDigest, type TypedData } from "../src/eip712.ts";
import { bigToBytes32, bytesToHex, concat, hexToBytes, type Hex } from "../src/hex.ts";
import { keccak256 } from "../src/keccak.ts";
import { REVOKE_REASONS, type CredentialRecord, type Snapshot, type VerifyReason } from "../src/credential.ts";
import { N } from "../src/secp256k1.ts";
import { highS, mandateTypedData, randomHash, signTyped, throwawayKey } from "./helpers.ts";

export interface Vector {
	name: string;
	description: string;
	input: {
		chainId: number;
		contract: string;
		trustedIssuers: string[];
		/** Absent only in the missing-subject vector, which must be refused as MALFORMED. */
		subject?: string;
		credentialId: string;
		mandate?: { typedData: unknown; signature: string };
		action?: Action;
		at: number;
		snapshot: Snapshot;
		/** Live-only: values the contract's isValid/paused/status reads return instead of what the snapshot state implies. */
		liveReads?: { isValid?: boolean; paused?: boolean; status?: number };
		/** Live-only (added 2026-12-16): RPC methods, for example "eth_call", whose request the provider rejects. A runner that ignores this field fails those cases; it cannot pass them. */
		liveFailures?: string[];
	};
	/** Modes the case runs in. Absent means both. A case with liveReads or liveFailures runs live only: a snapshot cannot disagree with itself or fail a read. */
	modes?: ("snapshot" | "live")[];
	expect: { valid: boolean; reason: VerifyReason; step: string; revokeReason?: string };
}

const CHAIN = 84532; // a public test network id; vectors are network-agnostic
const AT = 1_800_000_000;
const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

/** idFor(subject, kind, ref) = uint256(keccak256(word(subject) || word(kind) || ref)), for any kind (spec 3.1). */
export function idFor(agent: string, kind: number, ref: Hex): string {
	return BigInt(bytesToHex(keccak256(concat(new Uint8Array(12), hexToBytes(agent), bigToBytes32(BigInt(kind)), hexToBytes(ref))))).toString();
}
const id = idFor;

export function buildVectors(): Vector[] {
	const contract = throwawayKey().address; // any address; the snapshot names it
	const issuer = throwawayKey().address;
	const otherIssuer = throwawayKey().address;
	const agent = throwawayKey();
	const principal = throwawayKey();
	const stranger = throwawayKey();
	const counterparty = throwawayKey().address;

	const kyaRef = randomHash();
	const credentialId = id(agent.address, 0, kyaRef);
	const kya: CredentialRecord = { subject: agent.address, kind: "KYA_REGISTERED", status: "ISSUED", reason: "MANDATE_ENDED", issuedAt: AT - 86_400, issuer, ref: kyaRef, contentHash: randomHash() };

	const mandate: Mandate = {
		schema: "cas-1.0",
		principal: principal.address,
		agent: agent.address,
		credentialId,
		taskClasses: ["read", "draft"],
		assetClasses: ["real-estate"],
		counterparties: [counterparty],
		spendCap: "0",
		validAfter: AT - 3600,
		validBefore: AT + 3600,
		nonce: randomHash(),
	};
	const action: Action = { taskClass: "draft", assetClass: "real-estate", counterparty };

	const signed = (m: Mandate, key = principal, mutate?: (td: TypedData) => void) => {
		const td = mandateTypedData(CHAIN, contract, m);
		mutate?.(td);
		return { td, sig: signTyped(td, key), digest: bytesToHex(typedDataDigest(td)) };
	};
	const anchorOf = (digest: Hex, over: Partial<CredentialRecord> = {}): [string, CredentialRecord] => [
		mandateAnchorId(agent.address, digest),
		{ subject: agent.address, kind: "TASK_MANDATE", status: "ISSUED", reason: "MANDATE_ENDED", issuedAt: AT - 3000, issuer, ref: digest, contentHash: randomHash(), ...over },
	];
	const snap = (creds: Record<string, CredentialRecord>, paused = false): Snapshot => ({ spec: "cas-1.0", chainId: CHAIN, contract, blockNumber: 1234, paused, credentials: creds });

	const good = signed(mandate);
	const [goodAnchorId, goodAnchor] = anchorOf(good.digest);
	const baseSnap = snap({ [credentialId]: kya, [goodAnchorId]: goodAnchor });
	const base = { chainId: CHAIN, contract, trustedIssuers: [issuer], subject: agent.address, credentialId, at: AT, snapshot: baseSnap };
	const withMandate = (s = good, a: Action | undefined = action, snapshot = baseSnap) => ({ ...base, mandate: { typedData: s.td, signature: s.sig }, ...(a ? { action: a } : {}), snapshot });
	const V = (name: string, description: string, input: Vector["input"], expect: Vector["expect"]): Vector => ({ name, description, input: clone(input), expect });

	const out: Vector[] = [
		V("credential-valid", "issued KYA_REGISTERED credential, trusted issuer, not paused", base, { valid: true, reason: "VALID", step: "done" }),
		V("mandate-valid", "valid credential plus an anchored mandate whose scope allows the action", withMandate(), { valid: true, reason: "VALID", step: "done" }),
		V("mandate-valid-no-action", "a mandate without an action checks signature, window and anchor only", withMandate(good, undefined), { valid: true, reason: "VALID", step: "done" }),
		V("credential-invalid-id", "the record under the id was issued for another ref: the id does not derive from it", { ...base, snapshot: snap({ [credentialId]: { ...kya, ref: randomHash() } }) }, { valid: false, reason: "INVALID_ID", step: "credential" }),
		{
			...V("credential-inconsistent-state", "live only: the contract's isValid answers false for an issued credential on an unpaused contract; the reads disagree", { ...base, liveReads: { isValid: false } }, { valid: false, reason: "INCONSISTENT_STATE", step: "credential" }),
			modes: ["live"],
		},
		V("credential-not-found", "no record at the id", { ...base, snapshot: snap({}) }, { valid: false, reason: "NOT_FOUND", step: "credential" }),
		V("credential-unlinked", "the subject unlinked its credential", { ...base, snapshot: snap({ [credentialId]: { ...kya, status: "UNLINKED" } }) }, { valid: false, reason: "UNLINKED", step: "credential" }),
		V("credential-paused", "the contract is paused: nothing is valid", { ...base, snapshot: snap({ [credentialId]: kya }, true) }, { valid: false, reason: "PAUSED", step: "credential" }),
		V("credential-paused-revoked", "revocation still reads while paused", { ...base, snapshot: snap({ [credentialId]: { ...kya, status: "REVOKED", reason: "MISUSE" } }, true) }, { valid: false, reason: "REVOKED", step: "credential", revokeReason: "MISUSE" }),
		V("credential-untrusted-issuer", "issued by an address the verifier does not trust", { ...base, snapshot: snap({ [credentialId]: { ...kya, issuer: otherIssuer } }) }, { valid: false, reason: "UNTRUSTED_ISSUER", step: "credential" }),
		V("credential-no-trusted-issuers", "an empty trusted-issuer list fails closed", { ...base, trustedIssuers: [] }, { valid: false, reason: "NO_TRUSTED_ISSUER", step: "credential" }),
		V("credential-subject-mismatch", "the record belongs to another subject", { ...base, subject: stranger.address }, { valid: false, reason: "SUBJECT_MISMATCH", step: "credential" }),
		V("credential-wrong-kind", "credentialId names a TASK_MANDATE record", { ...base, credentialId: goodAnchorId }, { valid: false, reason: "WRONG_KIND", step: "credential" }),
		V("credential-wrong-chain", "snapshot taken on another chain", { ...base, snapshot: { ...baseSnap, chainId: 1 } }, { valid: false, reason: "WRONG_CHAIN", step: "credential" }),
		V("mandate-wrong-signer", "signed by a key that is not the principal", withMandate(signed(mandate, stranger)), { valid: false, reason: "PRINCIPAL_MISMATCH", step: "mandate" }),
		V("mandate-high-s", "the malleable high-s form of a valid signature is refused", { ...withMandate(), mandate: { typedData: good.td, signature: highS(good.sig) } }, { valid: false, reason: "BAD_SIGNATURE", step: "mandate" }),
		V("mandate-tampered", "message changed after signing (task class added)", { ...withMandate(), mandate: { typedData: { ...good.td, message: { ...mandate, taskClasses: ["read", "draft", "file"] } }, signature: good.sig } }, { valid: false, reason: "PRINCIPAL_MISMATCH", step: "mandate" }),
		V("mandate-wrong-domain-chain", "signed for another chain id", withMandate(signed(mandate, principal, (td) => (td.domain.chainId = 1))), { valid: false, reason: "WRONG_DOMAIN", step: "mandate" }),
		V("mandate-wrong-domain-contract", "signed for another verifying contract", withMandate(signed(mandate, principal, (td) => (td.domain.verifyingContract = otherIssuer))), { valid: false, reason: "WRONG_DOMAIN", step: "mandate" }),
		V("mandate-unsupported-type", "a Mandate type that is not the CAS-1 type", withMandate(signed(mandate, principal, (td) => {
			td.types.Mandate = td.types.Mandate!.filter((f) => f.name !== "counterparties");
			const { counterparties: _c, ...rest } = td.message;
			td.message = rest;
		})), { valid: false, reason: "UNSUPPORTED_VERSION", step: "mandate" }),
		V("mandate-unsupported-schema", "schema string of another major version", withMandate(signed({ ...mandate, schema: "cas-2.0" })), { valid: false, reason: "UNSUPPORTED_VERSION", step: "mandate" }),
		V("mandate-spend-cap", "CAS-1.0 mandates carry spendCap 0", withMandate(signed({ ...mandate, spendCap: "1" })), { valid: false, reason: "UNSUPPORTED_SPEND_CAP", step: "mandate" }),
		V("mandate-not-yet-valid", "before validAfter", { ...withMandate(), at: AT - 3601 }, { valid: false, reason: "NOT_YET_VALID", step: "mandate" }),
		V("mandate-expired-at-bound", "validBefore is exclusive", { ...withMandate(), at: AT + 3600 }, { valid: false, reason: "EXPIRED", step: "mandate" }),
		V("mandate-last-second", "one second before validBefore is inside the window", { ...withMandate(), at: AT + 3599 }, { valid: true, reason: "VALID", step: "done" }),
		V("scope-task-denied", "task class not granted", withMandate(good, { ...action, taskClass: "file" }), { valid: false, reason: "SCOPE_DENIED", step: "mandate" }),
		V("scope-asset-denied", "asset class not granted", withMandate(good, { ...action, assetClass: "compute" }), { valid: false, reason: "SCOPE_DENIED", step: "mandate" }),
		V("scope-counterparty-denied", "counterparty not on the allowlist", withMandate(good, { ...action, counterparty: stranger.address }), { valid: false, reason: "SCOPE_DENIED", step: "mandate" }),
		V("scope-amount-denied", "any amount above the cap (0) is denied", withMandate(good, { ...action, amount: "1" }), { valid: false, reason: "SCOPE_DENIED", step: "mandate" }),
		V("scope-empty-lists-grant-nothing", "a mandate with no asset classes or counterparties denies an action that names one", (() => {
			const s = signed({ ...mandate, assetClasses: [], counterparties: [] });
			const [aid, a] = anchorOf(s.digest);
			return withMandate(s, { taskClass: "draft", assetClass: "real-estate" }, snap({ [credentialId]: kya, [aid]: a }));
		})(), { valid: false, reason: "SCOPE_DENIED", step: "mandate" }),
		V("mandate-credential-mismatch", "mandate names another credential id", (() => {
			const s = signed({ ...mandate, credentialId: "1" });
			const [aid, a] = anchorOf(s.digest);
			return withMandate(s, action, snap({ [credentialId]: kya, [aid]: a }));
		})(), { valid: false, reason: "CREDENTIAL_MISMATCH", step: "mandate" }),
		V("mandate-not-anchored", "signed and in scope but no anchor credential", withMandate(good, action, snap({ [credentialId]: kya })), { valid: false, reason: "MANDATE_NOT_ANCHORED", step: "anchor" }),
		V("mandate-anchor-untrusted", "anchor issued by an untrusted issuer", withMandate(good, action, snap({ [credentialId]: kya, [goodAnchorId]: { ...goodAnchor, issuer: otherIssuer } })), { valid: false, reason: "UNTRUSTED_ISSUER", step: "anchor" }),
		V("mandate-anchor-wrong-kind", "the record at the anchor id is not a TASK_MANDATE, so the id is not idFor(subject, kind, ref)", withMandate(good, action, snap({ [credentialId]: kya, [goodAnchorId]: { ...goodAnchor, kind: "WORK_ACCEPTED" } })), { valid: false, reason: "INVALID_ID", step: "anchor" }),
		V("mandate-anchor-ref-mismatch", "the record at the anchor id carries another ref", withMandate(good, action, snap({ [credentialId]: kya, [goodAnchorId]: { ...goodAnchor, ref: randomHash() } })), { valid: false, reason: "INVALID_ID", step: "anchor" }),
		V("mandate-anchor-paused", "a paused contract stops the mandate too", withMandate(good, action, snap({ [credentialId]: kya, [goodAnchorId]: goodAnchor }, true)), { valid: false, reason: "PAUSED", step: "credential" }),
		V("mandate-anchor-revoked-while-paused", "a pause is reported as PAUSED, not as the anchor's revocation: the credential step decides first", withMandate(good, action, snap({ [credentialId]: kya, [goodAnchorId]: { ...goodAnchor, status: "REVOKED", reason: "MANDATE_ENDED" } }, true)), { valid: false, reason: "PAUSED", step: "credential" }),
		V("mandate-anchor-unlinked", "the agent unlinked the mandate anchor", withMandate(good, action, snap({ [credentialId]: kya, [goodAnchorId]: { ...goodAnchor, status: "UNLINKED" } })), { valid: false, reason: "MANDATE_REVOKED", step: "anchor" }),
		V("mandate-other-agent", "a mandate for another agent, even with an anchor at the subject's id", (() => {
			const s = signed({ ...mandate, agent: stranger.address });
			const [aid, a] = anchorOf(s.digest);
			return withMandate(s, action, snap({ [credentialId]: kya, [aid]: a }));
		})(), { valid: false, reason: "SUBJECT_MISMATCH", step: "mandate" }),
		V("action-without-mandate", "an action needs a mandate", { ...base, action }, { valid: false, reason: "MALFORMED", step: "input" }),
		V("subject-missing", "no subject: an issued credential id alone never verifies", (({ subject: _s, ...rest }) => rest)(base), { valid: false, reason: "MALFORMED", step: "input" }),
	];
	for (const reason of REVOKE_REASONS) {
		out.push(V(`credential-revoked-${reason.toLowerCase().replace(/_/g, "-")}`, `credential revoked with ${reason}`, { ...base, snapshot: snap({ [credentialId]: { ...kya, status: "REVOKED", reason } }) }, { valid: false, reason: "REVOKED", step: "credential", revokeReason: reason }));
		out.push(V(`mandate-revoked-${reason.toLowerCase().replace(/_/g, "-")}`, `mandate anchor revoked with ${reason}`, withMandate(good, action, snap({ [credentialId]: kya, [goodAnchorId]: { ...goodAnchor, status: "REVOKED", reason } })), { valid: false, reason: "MANDATE_REVOKED", step: "anchor", revokeReason: reason }));
	}
	// Every vector above draws its keys, hashes and signing nonces before anything below does, so the cases
	// added on 2026-12-16 leave the bytes of the earlier cases unchanged in the committed file.
	out.push(...expandedVectors({ V, base, baseSnap, snap, anchorOf, mandate, action, kya, credentialId, good, goodAnchorId, goodAnchor, otherIssuer, stranger, principal, counterparty }));
	return out;
}

/** The shared fixture buildVectors hands to the expanded set. */
interface Fixture {
	V: (name: string, description: string, input: Vector["input"], expect: Vector["expect"]) => Vector;
	base: Vector["input"] & { subject: string };
	baseSnap: Snapshot;
	snap: (creds: Record<string, CredentialRecord>, paused?: boolean) => Snapshot;
	anchorOf: (digest: Hex, over?: Partial<CredentialRecord>) => [string, CredentialRecord];
	mandate: Mandate;
	action: Action;
	kya: CredentialRecord;
	credentialId: string;
	good: { td: TypedData; sig: Hex; digest: Hex };
	goodAnchorId: string;
	goodAnchor: CredentialRecord;
	otherIssuer: Hex;
	stranger: ReturnType<typeof throwawayKey>;
	principal: ReturnType<typeof throwawayKey>;
	counterparty: Hex;
}

/** Replaces bytes [from, to) of a 0x-hex signature with the given hex (no 0x). */
const spliceSig = (sig: Hex, from: number, to: number, hex: string): Hex => `0x${sig.slice(2, 2 + from * 2)}${hex}${sig.slice(2 + to * 2)}` as Hex;
const word32 = (v: bigint): string => v.toString(16).padStart(64, "0");

/**
 * Cases added 2026-12-16 so every verifier-side MUST in sections 4 and 6 of the spec has at least one vector: the domain's exact
 * four fields, the fixed Mandate type, each signature-encoding refusal of section 4.3, each mandate field rule of
 * section 4.2, the step order of section 6.2, the live-only reads (NO_CONTRACT, PROVIDER_ERROR, disagreeing or
 * out-of-range words), the scope rules of section 4.5, and the boundaries on the accepting side.
 */
function expandedVectors(f: Fixture): Vector[] {
	const { V, base, baseSnap, snap, anchorOf, mandate, action, kya, credentialId, good, goodAnchorId, goodAnchor, otherIssuer, stranger, principal, counterparty } = f;
	const AT_ = base.at;
	const out: Vector[] = [];
	const add = (v: Vector) => out.push(v);
	const ok = { valid: true, reason: "VALID", step: "done" } as const;
	const bad = (reason: VerifyReason, step: string, revokeReason?: string): Vector["expect"] => ({ valid: false, reason, step, ...(revokeReason ? { revokeReason } : {}) });

	// Signs when the typed data can be hashed; otherwise reuses the good signature. Either way the case is decided
	// before the signature is read (the shape, type or domain check comes first), so the signature is not what fails.
	const trySigned = (m: Mandate, key = principal, mutate?: (td: TypedData) => void) => {
		const td = mandateTypedData(base.chainId, base.contract, m);
		mutate?.(td);
		let digest: Hex | undefined;
		try {
			digest = bytesToHex(typedDataDigest(td));
		} catch {
			digest = undefined;
		}
		return { td, sig: digest ? signTyped(td, key) : good.sig, digest };
	};
	// A mandate with its own anchor in the snapshot, so the only defect in the case is the one it names.
	const anchored = (s: { td: TypedData; sig: Hex; digest?: Hex }, a: Action | undefined = action) => {
		const creds: Record<string, CredentialRecord> = { [credentialId]: kya };
		if (s.digest) {
			const [aid, rec] = anchorOf(s.digest);
			creds[aid] = rec;
		}
		return { ...base, mandate: { typedData: s.td, signature: s.sig }, ...(a ? { action: a } : {}), snapshot: snap(creds) };
	};
	const goodInput = (a: Action | undefined = action) => ({ ...base, mandate: { typedData: good.td, signature: good.sig }, ...(a ? { action: a } : {}), snapshot: baseSnap });
	const withSig = (sig: string) => ({ ...goodInput(), mandate: { typedData: good.td, signature: sig } });
	const liveOnly = (v: Vector): Vector => ({ ...v, modes: ["live"] });

	// --- Section 4.1: the domain has exactly the four fields, with these values.
	add(V("mandate-domain-salt", "4.1: a domain with a salt field (signed over it) is refused", anchored(trySigned(mandate, principal, (td) => {
		td.types.EIP712Domain = [...td.types.EIP712Domain!, { name: "salt", type: "bytes32" }];
		(td.domain as Record<string, unknown>).salt = `0x${word32(1n)}`;
	})), bad("WRONG_DOMAIN", "mandate")));
	add(V("mandate-domain-missing-contract", "4.1: a domain without verifyingContract is refused", anchored(trySigned(mandate, principal, (td) => {
		td.types.EIP712Domain = td.types.EIP712Domain!.filter((x) => x.name !== "verifyingContract");
		delete (td.domain as Record<string, unknown>).verifyingContract;
	})), bad("WRONG_DOMAIN", "mandate")));
	add(V("mandate-domain-wrong-name", "4.1: domain name other than \"CAS Mandate\"", anchored(trySigned(mandate, principal, (td) => ((td.domain as Record<string, unknown>).name = "CAS Mandates"))), bad("WRONG_DOMAIN", "mandate")));
	add(V("mandate-domain-wrong-version", "4.1: domain version other than \"1\"", anchored(trySigned(mandate, principal, (td) => ((td.domain as Record<string, unknown>).version = "2"))), bad("WRONG_DOMAIN", "mandate")));

	// --- Section 4.2: the type is fixed (name, type and order of every field; no other declared type).
	add(V("mandate-type-field-order", "4.2: validAfter and validBefore swapped in the declared Mandate type", anchored(trySigned(mandate, principal, (td) => {
		const t = td.types.Mandate!;
		const i = t.findIndex((x) => x.name === "validAfter");
		[t[i], t[i + 1]] = [t[i + 1]!, t[i]!];
	})), bad("UNSUPPORTED_VERSION", "mandate")));
	add(V("mandate-type-field-type", "4.2: spendCap declared as uint128 instead of uint256", anchored(trySigned(mandate, principal, (td) => {
		td.types.Mandate = td.types.Mandate!.map((x) => (x.name === "spendCap" ? { ...x, type: "uint128" } : x));
	})), bad("UNSUPPORTED_VERSION", "mandate")));
	add(V("mandate-type-field-renamed", "4.2: the nonce field renamed in the type and the message", anchored(trySigned(mandate, principal, (td) => {
		td.types.Mandate = td.types.Mandate!.map((x) => (x.name === "nonce" ? { ...x, name: "salt" } : x));
		const { nonce, ...rest } = td.message;
		td.message = { ...rest, salt: nonce };
	})), bad("UNSUPPORTED_VERSION", "mandate")));
	add(V("mandate-type-extra-declared", "4.2: a type other than EIP712Domain and Mandate is declared (unused)", anchored(trySigned(mandate, principal, (td) => {
		td.types.Extra = [{ name: "x", type: "uint256" }];
	})), bad("UNSUPPORTED_VERSION", "mandate")));
	add(V("mandate-unsupported-schema-major-0", "4.2 and 8: schema of major version 0 is refused", anchored(trySigned({ ...mandate, schema: "cas-0.9" })), bad("UNSUPPORTED_VERSION", "mandate")));

	// --- Section 4.2: field rules (MALFORMED).
	const zero = "0x0000000000000000000000000000000000000000" as Hex;
	const malformed = (name: string, description: string, m: Mandate) => add(V(name, description, anchored(trySigned(m)), bad("MALFORMED", "mandate")));
	malformed("mandate-zero-principal", "4.2: principal is the zero address", { ...mandate, principal: zero });
	malformed("mandate-zero-agent", "4.2: agent is the zero address", { ...mandate, agent: zero });
	malformed("mandate-task-classes-empty", "4.2: taskClasses needs at least one entry", { ...mandate, taskClasses: [] });
	malformed("mandate-task-classes-65", "4.2: taskClasses holds at most 64 entries", { ...mandate, taskClasses: Array.from({ length: 65 }, (_, i) => `t${i}`) });
	malformed("mandate-task-classes-duplicate", "4.2: taskClasses entries are distinct", { ...mandate, taskClasses: ["read", "draft", "read"] });
	malformed("mandate-task-class-upper-case", "4.2: class names are lower case", { ...mandate, taskClasses: ["Read"] });
	malformed("mandate-task-class-65-chars", "4.2: a class name is at most 64 characters", { ...mandate, taskClasses: [`a${"x".repeat(64)}`] });
	malformed("mandate-task-class-leading-dash", "4.2: a class name starts with [a-z0-9]", { ...mandate, taskClasses: ["-read"] });
	malformed("mandate-asset-classes-65", "4.2: assetClasses holds at most 64 entries", { ...mandate, assetClasses: Array.from({ length: 65 }, (_, i) => `a${i}`) });
	malformed("mandate-asset-classes-duplicate", "4.2: assetClasses entries are distinct", { ...mandate, assetClasses: ["real-estate", "real-estate"] });
	malformed("mandate-counterparties-duplicate", "4.2: counterparties are distinct addresses (compared case-insensitively)", { ...mandate, counterparties: [counterparty, counterparty.toLowerCase() as Hex] });
	malformed("mandate-counterparty-not-address", "4.2: counterparties are addresses", { ...mandate, counterparties: ["0x1234" as Hex] });
	malformed("mandate-counterparties-65", "4.2: counterparties holds at most 64 entries", { ...mandate, counterparties: Array.from({ length: 65 }, (_, i) => `0x${(i + 1).toString(16).padStart(40, "0")}` as Hex) });
	malformed("mandate-credential-id-number", "4.2: credentialId is a decimal string in JSON, not a number", { ...mandate, credentialId: 7 as unknown as string });
	malformed("mandate-spend-cap-hex", "4.2: spendCap is a decimal string in JSON", { ...mandate, spendCap: "0x0" });
	malformed("mandate-window-empty", "4.2: validBefore must be greater than validAfter (equal is refused)", { ...mandate, validAfter: AT_, validBefore: AT_ });
	malformed("mandate-window-reversed", "4.2: validBefore before validAfter is refused", { ...mandate, validAfter: AT_ + 10, validBefore: AT_ - 10 });
	malformed("mandate-nonce-short", "4.2: nonce is 32 bytes", { ...mandate, nonce: `0x${"ab".repeat(16)}` as Hex });

	// --- Section 4.2: accepting-side boundaries.
	add(V("mandate-task-classes-64", "4.2: exactly 64 task classes is accepted", anchored(trySigned({ ...mandate, taskClasses: [...Array.from({ length: 62 }, (_, i) => `t${i}`), "read", "draft"] })), ok));
	add(V("mandate-task-class-64-chars", "4.2: a class name of exactly 64 characters is accepted", anchored(trySigned({ ...mandate, taskClasses: ["read", "draft", `a${"x".repeat(63)}`] })), ok));
	add(V("mandate-first-second", "4.2: t == validAfter is inside the window (validAfter is inclusive)", { ...goodInput(), at: AT_ - 3600 }, ok));

	// --- Section 4.3: signature encoding. Each starts from the valid signature and changes one thing.
	const s = good.sig;
	const v = parseInt(s.slice(130, 132), 16);
	add(V("mandate-sig-v-0-or-1", "4.3: v given as 0 or 1 instead of 27 or 28 is accepted", withSig(spliceSig(s, 64, 65, (v - 27).toString(16).padStart(2, "0"))), ok));
	add(V("mandate-sig-v-29", "4.3: any v other than 0, 1, 27, 28 is refused", withSig(spliceSig(s, 64, 65, "1d")), bad("BAD_SIGNATURE", "mandate")));
	add(V("mandate-sig-r-zero", "4.3: r = 0 is refused", withSig(spliceSig(s, 0, 32, word32(0n))), bad("BAD_SIGNATURE", "mandate")));
	add(V("mandate-sig-r-n", "4.3: r = n (outside [1, n-1]) is refused", withSig(spliceSig(s, 0, 32, word32(N))), bad("BAD_SIGNATURE", "mandate")));
	add(V("mandate-sig-s-zero", "4.3: s = 0 is refused", withSig(spliceSig(s, 32, 64, word32(0n))), bad("BAD_SIGNATURE", "mandate")));
	add(V("mandate-sig-s-n", "4.3: s = n (outside [1, n-1]) is refused", withSig(spliceSig(s, 32, 64, word32(N))), bad("BAD_SIGNATURE", "mandate")));
	add(V("mandate-sig-64-bytes", "4.3: a 64-byte signature (v dropped) is refused", withSig(s.slice(0, 130)), bad("BAD_SIGNATURE", "mandate")));
	add(V("mandate-sig-66-bytes", "4.3: a 66-byte signature (one trailing byte) is refused", withSig(`${s}00`), bad("BAD_SIGNATURE", "mandate")));
	add(V("mandate-sig-not-hex", "4.3: a signature that is not hex is refused", withSig(`0x${"zz".repeat(65)}`), bad("BAD_SIGNATURE", "mandate")));
	add(V("mandate-tampered-nonce", "4.3: the nonce changed after signing; the signature recovers to another address", { ...goodInput(), mandate: { typedData: { ...good.td, message: { ...good.td.message, nonce: `0x${word32(2n)}` } }, signature: s } }, bad("PRINCIPAL_MISMATCH", "mandate")));

	// --- Section 4.5: scope.
	add(V("scope-counterparty-case-insensitive", "4.5: the counterparty matches the allowlist case-insensitively", goodInput({ ...action, counterparty: counterparty.toLowerCase() }), ok));
	add(V("scope-counterparty-not-address", "4.5: a counterparty that is not a valid address is denied", goodInput({ ...action, counterparty: "0x1234" }), bad("SCOPE_DENIED", "mandate")));
	add(V("scope-asset-exact-match", "4.5: names are compared exactly (case differs)", goodInput({ ...action, assetClass: "Real-Estate" }), bad("SCOPE_DENIED", "mandate")));
	add(V("scope-amount-zero-explicit", "4.5: an explicit amount of 0 is at most spendCap 0", goodInput({ ...action, amount: "0" }), ok));
	add(V("scope-amount-not-integer", "4.5: an amount that is not a decimal integer string is denied", goodInput({ ...action, amount: "0.0" }), bad("SCOPE_DENIED", "mandate")));
	add(V("scope-amount-negative", "4.5: a negative amount is malformed and denied", goodInput({ ...action, amount: "-1" }), bad("SCOPE_DENIED", "mandate")));
	add(V("scope-empty-counterparties", "4.5: an empty counterparties list denies an action that names a counterparty", anchored(trySigned({ ...mandate, counterparties: [] }), { taskClass: "draft", counterparty }), bad("SCOPE_DENIED", "mandate")));
	add(V("scope-task-missing", "4.5: an action without a task class is denied", goodInput({ assetClass: "real-estate" } as Action), bad("SCOPE_DENIED", "mandate")));

	// --- Section 6.1 and 6.2: inputs.
	add(V("credential-id-not-decimal", "6.2: a credential id given as hex is malformed", { ...base, credentialId: `0x${BigInt(credentialId).toString(16)}` }, bad("MALFORMED", "credential")));
	add(V("credential-id-over-uint256", "6.2: a credential id above 2^256-1 is malformed", { ...base, credentialId: (1n << 256n).toString() }, bad("MALFORMED", "credential")));
	add(V("subject-not-address", "6: a subject that is not an address is malformed", { ...base, subject: "0x1234" }, bad("MALFORMED", "input")));
	add(V("credential-trusted-issuer-lower-case", "6.1: a trusted issuer written in lower case is the same address", { ...base, trustedIssuers: [kya.issuer.toLowerCase()] }, ok));

	// --- Section 6.2 step 2: order of the credential reasons.
	const one = (over: Partial<CredentialRecord>, paused = false) => snap({ [credentialId]: { ...kya, ...over } }, paused);
	add(V("order-invalid-id-before-revoked", "6.2: a revoked record that does not derive from its id gives INVALID_ID first", { ...base, snapshot: one({ ref: `0x${word32(3n)}`, status: "REVOKED", reason: "MISUSE" }) }, bad("INVALID_ID", "credential")));
	add(V("order-revoked-before-untrusted", "6.2: revocation is reported before the issuer is judged", { ...base, snapshot: one({ issuer: otherIssuer, status: "REVOKED", reason: "ERROR" }) }, bad("REVOKED", "credential", "ERROR")));
	add(V("order-unlinked-before-untrusted", "6.2: unlinked is reported before the issuer is judged", { ...base, snapshot: one({ issuer: otherIssuer, status: "UNLINKED" }) }, bad("UNLINKED", "credential")));
	add(V("order-unlinked-while-paused", "6.2: unlinked is reported even while paused", { ...base, snapshot: one({ status: "UNLINKED" }, true) }, bad("UNLINKED", "credential")));
	add(V("order-untrusted-before-subject", "6.2: an untrusted issuer is reported before a subject mismatch", { ...base, subject: stranger.address, snapshot: one({ issuer: otherIssuer }) }, bad("UNTRUSTED_ISSUER", "credential")));
	add(V("order-subject-before-kind", "6.2: a subject mismatch is reported before the wrong kind", { ...base, subject: stranger.address, credentialId: goodAnchorId }, bad("SUBJECT_MISMATCH", "credential")));
	add(V("order-kind-before-paused", "6.2: the wrong kind is reported before a pause", { ...base, credentialId: goodAnchorId, snapshot: snap({ [credentialId]: kya, [goodAnchorId]: goodAnchor }, true) }, bad("WRONG_KIND", "credential")));
	add(V("order-untrusted-before-paused", "6.2: an untrusted issuer is reported before a pause", { ...base, snapshot: one({ issuer: otherIssuer }, true) }, bad("UNTRUSTED_ISSUER", "credential")));
	add(V("order-credential-before-mandate", "6.2: the credential step decides before a broken mandate is read", { ...withSig(highS(s)), snapshot: snap({ [credentialId]: { ...kya, status: "REVOKED", reason: "KYA_LAPSED" }, [goodAnchorId]: goodAnchor }) }, bad("REVOKED", "credential", "KYA_LAPSED")));

	// --- Section 6.2 step 3: order of the mandate reasons.
	add(V("order-version-before-shape", "6.2 step 3: an unsupported schema is reported before a malformed field", anchored(trySigned({ ...mandate, schema: "cas-2.0", taskClasses: [] })), bad("UNSUPPORTED_VERSION", "mandate")));
	add(V("order-shape-before-domain", "6.2 step 3: a malformed field is reported before a wrong domain", anchored(trySigned({ ...mandate, taskClasses: ["read", "read"] }, principal, (td) => ((td.domain as Record<string, unknown>).chainId = 1))), bad("MALFORMED", "mandate")));
	add(V("order-domain-before-signature", "6.2 step 3: a wrong domain is reported before a wrong signer", anchored(trySigned(mandate, stranger, (td) => ((td.domain as Record<string, unknown>).chainId = 1))), bad("WRONG_DOMAIN", "mandate")));
	add(V("order-signature-before-agent", "6.2 step 3: a wrong signer is reported before a mandate for another agent", anchored(trySigned({ ...mandate, agent: stranger.address }, stranger)), bad("PRINCIPAL_MISMATCH", "mandate")));
	add(V("order-agent-before-spend-cap", "6.2 step 3: a mandate for another agent is reported before a non-zero spend cap", anchored(trySigned({ ...mandate, agent: stranger.address, spendCap: "5" })), bad("SUBJECT_MISMATCH", "mandate")));
	add(V("order-spend-cap-before-window", "6.2 step 3: a non-zero spend cap is reported before an expired window", { ...anchored(trySigned({ ...mandate, spendCap: "5" })), at: AT_ + 7200 }, bad("UNSUPPORTED_SPEND_CAP", "mandate")));
	add(V("order-window-before-scope", "6.2 step 3: an expired window is reported before a scope denial", { ...goodInput({ ...action, taskClass: "file" }), at: AT_ + 7200 }, bad("EXPIRED", "mandate")));
	add(V("order-scope-before-credential-id", "6.2 step 3: a scope denial is reported before a credential mismatch", anchored(trySigned({ ...mandate, credentialId: "1" }), { ...action, taskClass: "file" }), bad("SCOPE_DENIED", "mandate")));
	add(V("order-credential-id-before-anchor", "6.2 steps 3 and 4: a credential mismatch is reported before a missing anchor", (() => {
		const m1 = trySigned({ ...mandate, credentialId: "1" });
		return { ...base, mandate: { typedData: m1.td, signature: m1.sig }, action, snapshot: snap({ [credentialId]: kya }) };
	})(), bad("CREDENTIAL_MISMATCH", "mandate")));

	// --- Section 6.2 steps 1 and 2, live only: what a snapshot cannot express.
	add(liveOnly(V("credential-no-contract", "6.2 step 1, live: no code at the contract address", { ...base, contract: otherIssuer }, bad("NO_CONTRACT", "credential"))));
	add(liveOnly(V("credential-inconsistent-status-read", "6.2 step 2, live: status() disagrees with the record's status", { ...base, liveReads: { status: 3 } }, bad("INCONSISTENT_STATE", "credential"))));
	add(liveOnly(V("credential-inconsistent-paused-read", "6.2 step 2, live: paused() answers true while isValid answers true", { ...base, liveReads: { paused: true } }, bad("INCONSISTENT_STATE", "credential"))));
	add(liveOnly(V("credential-inconsistent-before-revoked", "6.2 step 2, live: isValid true for a revoked record is INCONSISTENT_STATE, not REVOKED", { ...base, snapshot: one({ status: "REVOKED", reason: "MISUSE" }), liveReads: { isValid: true } }, bad("INCONSISTENT_STATE", "credential"))));
	add(liveOnly(V("credential-status-word-out-of-range", "6.2 step 2, live: a status word outside the enum is INCONSISTENT_STATE", { ...base, liveReads: { status: 4 } }, bad("INCONSISTENT_STATE", "credential"))));
	add(liveOnly(V("provider-error-chain-id", "6.2, live: the provider rejects eth_chainId", { ...base, liveFailures: ["eth_chainId"] }, bad("PROVIDER_ERROR", "credential"))));
	add(liveOnly(V("provider-error-eth-call", "6.2, live: the provider rejects eth_call", { ...base, liveFailures: ["eth_call"] }, bad("PROVIDER_ERROR", "credential"))));
	return out;
}
