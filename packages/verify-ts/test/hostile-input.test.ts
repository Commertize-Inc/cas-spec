// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Commertize, Inc.

// Inputs an agent or a broken provider can send. Each must give a reason code and never throw (the README's
// "every error path gives a reason code, never VALID"). Cases from the pre-publish independent review (M1, L1, L3, L5).

import { test } from "node:test";
import assert from "node:assert/strict";
import { verify, verifyCredential, type Provider } from "../src/credential.ts";
import { allows, verifyMandate, type Mandate } from "../src/mandate.ts";
import { buildVectors, type Vector } from "./vectors.ts";

const vectors = buildVectors();
/** A vector's input. The vectors used here all carry a subject. */
const byName = (n: string) => {
	const v = vectors.find((x) => x.name === n);
	if (!v || typeof v.input.subject !== "string") throw new Error(`no vector ${n} with a subject`);
	return structuredClone(v.input) as Vector["input"] & { subject: string };
};
const good = byName("mandate-valid");
const td = good.mandate!.typedData as { types: Record<string, unknown>; message: Record<string, unknown> };
const sig = good.mandate!.signature;
const mopts = { chainId: good.chainId, contract: good.contract, at: good.at };

/** Calls fn; fails the test if it throws, else returns its result. */
async function noThrow<T>(label: string, fn: () => T | Promise<T>): Promise<T> {
	try {
		return await fn();
	} catch (e) {
		assert.fail(`${label} threw: ${(e as Error)?.message ?? String(e)}`);
	}
}

test("M1: a Mandate type of eleven nulls gives a reason code, not a TypeError", async () => {
	const bad = { ...td, types: { ...td.types, Mandate: Array.from({ length: 11 }, () => null) } };
	const r = await noThrow("verifyMandate", () => verifyMandate(bad, sig, mopts));
	assert.equal(r.valid, false);
	assert.equal(r.reason, "UNSUPPORTED_VERSION");
	const v = await noThrow("verify", () => verify({ ...good, mandate: { typedData: bad, signature: sig } }));
	assert.deepEqual([v.valid, v.reason, v.step], [false, "UNSUPPORTED_VERSION", "mandate"]);
});

test("M1: mandate: null is refused as MALFORMED at the input step", async () => {
	const { action: _a, ...noAction } = good;
	for (const input of [{ ...noAction, mandate: null }, { ...good, mandate: null }, { ...noAction, mandate: "x" }]) {
		const v = await noThrow("verify", () => verify(input as never));
		assert.deepEqual([v.valid, v.reason, v.step], [false, "MALFORMED", "input"], JSON.stringify(input.mandate));
	}
});

/** A provider that answers the chain id, block number and code, and rejects with `reason` on `failOn`. */
function provider(failOn: string, reason: unknown): Provider {
	return {
		request: async ({ method }: { method: string }) => {
			if (method === failOn) return Promise.reject(reason);
			if (method === "eth_chainId") return `0x${good.chainId.toString(16)}`;
			if (method === "eth_blockNumber") return "0x10";
			if (method === "eth_getCode") return "0x6001";
			return Promise.reject(new Error(`unexpected ${method}`));
		},
	};
}

test("M1: a provider that rejects with any value, even one String() cannot print, gives PROVIDER_ERROR at every read", async () => {
	// A null-prototype object, and an object whose toString throws: String() itself throws on both.
	const noProto = Object.create(null);
	const badToString = { toString: () => { throw new Error("no"); } };
	const cases: [string, unknown][] = [["undefined", undefined], ["null", null], ["a string", "a string"], ["7", 7], ["null-prototype object", noProto], ["throwing toString", badToString]];
	for (const [label, reason] of cases) {
		for (const method of ["eth_chainId", "eth_blockNumber", "eth_getCode", "eth_call"]) {
			const c = await noThrow(`verifyCredential ${method} ${label}`, () =>
				verifyCredential(good.chainId, good.contract, good.credentialId, { trustedIssuers: good.trustedIssuers, provider: provider(method, reason) }),
			);
			assert.deepEqual([c.valid, c.reason], [false, "PROVIDER_ERROR"], `${method} ${label}`);
		}
		const { snapshot: _s, ...live } = good;
		const v = await noThrow(`verify ${label}`, () => verify({ ...live, provider: provider("eth_blockNumber", reason) }));
		assert.deepEqual([v.valid, v.reason, v.step], [false, "PROVIDER_ERROR", "input"], label);
	}
});

test("a provider rejection's detail: an Error's message, \"rejected with <value>\" for anything else, \"provider error\" when unprintable", async () => {
	// Found by a mutation run: no test read the detail of a non-Error rejection, so reading .message of any value survived.
	const cases: [string, unknown, string][] = [
		["an Error", new Error("rpc down"), "rpc down"],
		["a string", "rate limited", "rejected with rate limited"],
		["a number", 7, "rejected with 7"],
		["null", null, "rejected with null"],
		["undefined", undefined, "rejected with undefined"],
		["an object", { code: -32000 }, "rejected with [object Object]"],
		["a null-prototype object", Object.create(null), "provider error"],
	];
	for (const [label, reason, detail] of cases) {
		for (const method of ["eth_chainId", "eth_blockNumber", "eth_getCode", "eth_call"]) {
			const c = await noThrow(`verifyCredential ${method} ${label}`, () =>
				verifyCredential(good.chainId, good.contract, good.credentialId, { trustedIssuers: good.trustedIssuers, provider: provider(method, reason) }),
			);
			assert.deepEqual([c.valid, c.reason, c.detail], [false, "PROVIDER_ERROR", detail], `${method} ${label}`);
		}
	}
});

test("M1: at must be whole non-negative unix seconds: NaN, 1.5, null, a string, -1 and Infinity are MALFORMED", async () => {
	for (const at of [Number.NaN, 1.5, null, "1800000000", -1, Number.POSITIVE_INFINITY]) {
		const r = await noThrow(`verifyMandate at=${String(at)}`, () => verifyMandate(td, sig, { ...mopts, at: at as never }));
		assert.deepEqual([r.valid, r.reason], [false, "MALFORMED"], String(at));
		const v = await noThrow(`verify at=${String(at)}`, () => verify({ ...good, at: at as never }));
		assert.deepEqual([v.valid, v.reason, v.step], [false, "MALFORMED", "mandate"], String(at));
	}
	// The control: the vector's own whole-second `at` still verifies, and an absent `at` means now.
	assert.equal((await verify(good)).valid, true);
	assert.equal(verifyMandate(td, sig, { chainId: good.chainId, contract: good.contract }).reason !== "MALFORMED", true);
});

test("L1 and L5: the schema must be exactly cas-1.0; near misses and a 1 MB schema are refused before any hashing", async () => {
	for (const schema of ["cas-1.", "cas-1.999", "cas-1.0-anything", "cas-1.0 ", "CAS-1.0", "x".repeat(1 << 20)]) {
		const bad = { ...td, message: { ...td.message, schema } };
		const r = await noThrow("verifyMandate", () => verifyMandate(bad, sig, mopts));
		assert.deepEqual([r.valid, r.reason, r.digest], [false, "UNSUPPORTED_VERSION", undefined], schema.slice(0, 20));
	}
});

test("options that are not an object give MALFORMED, never a throw: verifyCredential, verify and verifyMandate", async () => {
	for (const bad of [undefined, null, 7, "options"]) {
		const c = await noThrow(`verifyCredential opts=${String(bad)}`, () => verifyCredential(good.chainId, good.contract, good.credentialId, bad as never));
		assert.deepEqual([c.valid, c.reason], [false, "MALFORMED"], String(bad));
		const v = await noThrow(`verify ${String(bad)}`, () => verify(bad as never));
		assert.deepEqual([v.valid, v.reason, v.step], [false, "MALFORMED", "input"], String(bad));
		const m = await noThrow(`verifyMandate opts=${String(bad)}`, () => verifyMandate(td, sig, bad as never));
		assert.deepEqual([m.valid, m.reason], [false, "MALFORMED"], String(bad));
	}
});

test("allows() refuses a bad list element or a bad spendCap even when the action is granted", () => {
	const m = td.message as unknown as Mandate;
	const granted = { taskClass: m.taskClasses[0]! };
	assert.equal(allows(m, granted).ok, true, "control: the action is granted by the real mandate");
	for (const bad of [
		{ ...m, taskClasses: [...m.taskClasses, 7] },
		{ ...m, assetClasses: [...m.assetClasses, null] },
		{ ...m, counterparties: [...m.counterparties, 7] },
		{ ...m, spendCap: 0 },
		{ ...m, spendCap: "abc" },
	]) {
		let r: ReturnType<typeof allows>;
		try {
			r = allows(bad as never, granted);
		} catch (e) {
			assert.fail(`allows threw: ${(e as Error)?.message ?? String(e)}`);
		}
		assert.deepEqual(r, { ok: false, detail: "not a CAS-1 mandate" }, JSON.stringify(bad));
	}
});

test("L3: allows() refuses a mandate whose lists or spendCap are not the CAS-1 shape", () => {
	const m = td.message as unknown as Mandate;
	const action = { taskClass: "transfer" };
	for (const bad of [
		{ ...m, taskClasses: "transfer.execute" },
		{ ...m, assetClasses: "real-estate" },
		{ ...m, counterparties: null },
		{ ...m, spendCap: 0 },
		{ ...m, taskClasses: [7] },
		null,
		"mandate",
	]) {
		const r = allows(bad as never, action);
		assert.equal(r.ok, false, JSON.stringify(bad));
	}
	// The control: a real mandate still grants its own task class.
	assert.equal(allows(m, { taskClass: m.taskClasses[0]! }).ok, true);
});
