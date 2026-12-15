// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Commertize, Inc.

// Pins the hand-written primitives to values published elsewhere, and to node:crypto.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createECDH, createPublicKey, createHash, verify as nodeVerify } from "node:crypto";
import { keccak256 } from "../src/keccak.ts";
import { bytesToHex, hexToBytes, isAddress, toChecksumAddress, utf8, bigToBytes32, bytesToBig, concat } from "../src/hex.ts";
import { domainSeparator, encodeType, hashStruct, typedDataDigest, type TypedData } from "../src/eip712.ts";
import { addressOf, G, mul, recoverAddress } from "../src/secp256k1.ts";
import { SELECTORS } from "../src/credential.ts";
import { highS, signDigest, throwawayKey } from "./helpers.ts";

const k = (s: string) => bytesToHex(keccak256(utf8(s)));

test("keccak256 matches published values (empty, abc, and across the 136-byte block boundary)", () => {
	assert.equal(k(""), "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
	assert.equal(k("abc"), "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
	assert.equal(k("transfer(address,uint256)").slice(0, 10), "0xa9059cbb");
	assert.equal(SELECTORS.paused, "0x5c975abb");
	// 135, 136 and 137 bytes exercise the padding boundary; the digests must all differ and be stable.
	const d = [135, 136, 137, 272].map((n) => k("a".repeat(n)));
	assert.equal(new Set(d).size, 4);
	assert.equal(k("a".repeat(136)), k("a".repeat(136)));
});

test("keccak256 at the rate boundary matches the Keccak team's ShortMsgKAT_256 (Len 1080, 1088, 1096)", () => {
	// Review L6: the test above only showed the digests differ. These three entries come from the Keccak team's
	// ShortMsgKAT_256.txt (Keccak-256 with the original padding that Ethereum uses; its Len = 0 entry is the empty
	// digest pinned above). 135 bytes puts both padding bits in one byte; 136 bytes is exactly one rate block, so
	// the padding needs a second block; 137 bytes starts the second block.
	const kat: [number, string, string][] = [
		[
			1080,
			"B771D5CEF5D1A41A93D15643D7181D2A2EF0A8E84D91812F20ED21F147BEF732BF3A60EF4067C3734B85BC8CD471780F10DC9E8291B58339A677B960218F71E793F2797AEA349406512829065D37BB55EA796FA4F56FD8896B49B2CD19B43215AD967C712B24E5032D065232E02C127409D2ED4146B9D75D763D52DB98D949D3B0FED6A8052FBB",
			"BD6F5492582A7C1B116304DE28314DF9FFFE95B0DA11AF52FE9440A717A34859",
		],
		[
			1088,
			"B32D95B0B9AAD2A8816DE6D06D1F86008505BD8C14124F6E9A163B5A2ADE55F835D0EC3880EF50700D3B25E42CC0AF050CCD1BE5E555B23087E04D7BF9813622780C7313A1954F8740B6EE2D3F71F768DD417F520482BD3A08D4F222B4EE9DBD015447B33507DD50F3AB4247C5DE9A8ABD62A8DECEA01E3B87C8B927F5B08BEB37674C6F8E380C04",
			"E717A7769448ABBE5FEF8187954A88AC56DED1D22E63940AB80D029585A21921",
		],
		[
			1096,
			"04410E31082A47584B406F051398A6ABE74E4DA59BB6F85E6B49E8A1F7F2CA00DFBA5462C2CD2BFDE8B64FB21D70C083F11318B56A52D03B81CAC5EEC29EB31BD0078B6156786DA3D6D8C33098C5C47BB67AC64DB14165AF65B44544D806DDE5F487D5373C7F9792C299E9686B7E5821E7C8E2458315B996B5677D926DAC57B3F22DA873C601016A0D",
			"A95D50B50B4545F0947441DF74A1E9D74622EB3BAA49C1BBFC3A0CCE6619C1AA",
		],
	];
	for (const [bits, msg, md] of kat) {
		const bytes = hexToBytes(`0x${msg.toLowerCase()}`);
		assert.equal(bytes.length * 8, bits, `Len ${bits}`);
		assert.equal(bytesToHex(keccak256(bytes)), `0x${md.toLowerCase()}`, `Len ${bits}`);
	}
});

test("EIP-712 Mail example from the EIP text: type, domain, struct, digest and signer", () => {
	const td: TypedData = {
		types: {
			EIP712Domain: [
				{ name: "name", type: "string" },
				{ name: "version", type: "string" },
				{ name: "chainId", type: "uint256" },
				{ name: "verifyingContract", type: "address" },
			],
			Person: [
				{ name: "name", type: "string" },
				{ name: "wallet", type: "address" },
			],
			Mail: [
				{ name: "from", type: "Person" },
				{ name: "to", type: "Person" },
				{ name: "contents", type: "string" },
			],
		},
		primaryType: "Mail",
		domain: { name: "Ether Mail", version: "1", chainId: 1, verifyingContract: "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC" },
		message: {
			from: { name: "Cow", wallet: "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826" },
			to: { name: "Bob", wallet: "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB" },
			contents: "Hello, Bob!",
		},
	};
	assert.equal(encodeType(td.types, "Mail"), "Mail(Person from,Person to,string contents)Person(string name,address wallet)");
	assert.equal(bytesToHex(domainSeparator(td.domain)), "0xf2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f");
	assert.equal(bytesToHex(hashStruct(td.types, "Mail", td.message)), "0xc52c0ee5d84264471806290a3f2c4cecfc5490626bf912d01f240d7a274b371e");
	const digest = typedDataDigest(td);
	assert.equal(bytesToHex(digest), "0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2");
	const sig = hexToBytes(
		"0x4355c47d63924e8a72e509b65029052eb6c299d53a04e167c5775fd466751c9d07299936d304c153f6443dfa05f40ff007d72911b6f72307f996231605b915621c",
	);
	assert.equal(recoverAddress(digest, sig), "0xcd2a3d9f938e13cd947ec05abc7fe734df8dd826");
	// The EIP's private key is keccak256("cow").
	assert.equal(toChecksumAddress(addressOf(mul(G, bytesToBig(keccak256(utf8("cow")))))), "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826");
});

test("address derivation agrees with node:crypto ECDH on fresh keys; private key 1 is the known address", () => {
	assert.equal(toChecksumAddress(addressOf(mul(G, 1n))), "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf");
	for (let i = 0; i < 5; i++) {
		const key = throwawayKey();
		const ecdh = createECDH("secp256k1");
		ecdh.setPrivateKey(Buffer.from(bigToBytes32(key.priv)));
		const pub = ecdh.getPublicKey();
		assert.equal(bytesToHex(keccak256(pub.subarray(1))).slice(26), key.address.slice(2).toLowerCase());
	}
});

test("the test signer's ECDSA output verifies under node:crypto (independent of our recovery code)", () => {
	const key = throwawayKey();
	const ecdh = createECDH("secp256k1");
	ecdh.setPrivateKey(Buffer.from(bigToBytes32(key.priv)));
	const pub = ecdh.getPublicKey();
	const jwk = { kty: "EC", crv: "secp256k1", x: pub.subarray(1, 33).toString("base64url"), y: pub.subarray(33).toString("base64url") };
	const pk = createPublicKey({ key: jwk, format: "jwk" });
	const msg = Buffer.from("cas conformance");
	const digest = createHash("sha256").update(msg).digest();
	const sig = hexToBytes(signDigest(digest, key));
	assert.ok(nodeVerify("sha256", msg, { key: pk, dsaEncoding: "ieee-p1363" }, sig.slice(0, 64)));
	assert.equal(recoverAddress(digest, sig), key.address.toLowerCase());
});

test("recovery refuses malformed and malleable signatures", () => {
	const key = throwawayKey();
	const digest = keccak256(utf8("x"));
	const good = signDigest(digest, key);
	assert.equal(recoverAddress(digest, hexToBytes(good)), key.address.toLowerCase());
	assert.throws(() => recoverAddress(digest, hexToBytes(highS(good))), /high s/);
	const b = hexToBytes(good);
	assert.throws(() => recoverAddress(digest, b.slice(0, 64)), /65 bytes/);
	assert.throws(() => recoverAddress(digest.slice(1), b), /32 bytes/);
	for (const v of [2, 3, 26, 29]) {
		const badV = b.slice();
		badV[64] = v;
		assert.throws(() => recoverAddress(digest, badV), /recovery id/, `v=${v}`);
	}
	const zeroR = b.slice();
	zeroR.fill(0, 0, 32);
	assert.throws(() => recoverAddress(digest, zeroR), /r out of range/);
	const zeroS = b.slice();
	zeroS.fill(0, 32, 64);
	assert.throws(() => recoverAddress(digest, zeroS), /s out of range/);
	// v 0/1 is accepted as well as 27/28, and flipping v changes the signer.
	const v01 = b.slice();
	v01[64] = b[64]! - 27;
	assert.equal(recoverAddress(digest, v01), key.address.toLowerCase());
	const flipped = b.slice();
	flipped[64] = b[64] === 27 ? 28 : 27;
	assert.notEqual(recoverAddress(digest, flipped), key.address.toLowerCase());
});

test("encodeType sorts dependencies by name; hashStruct refuses unknown and missing fields", () => {
	const types = {
		Top: [
			{ name: "z", type: "Zed" },
			{ name: "a", type: "Alpha[]" },
		],
		Zed: [{ name: "v", type: "uint8" }],
		Alpha: [{ name: "w", type: "bool" }],
	};
	assert.equal(encodeType(types, "Top"), "Top(Zed z,Alpha[] a)Alpha(bool w)Zed(uint8 v)");
	const msg = { z: { v: 1 }, a: [{ w: true }] };
	hashStruct(types, "Top", msg);
	assert.throws(() => hashStruct(types, "Top", { ...msg, extra: 1 }), /unknown field extra/);
	assert.throws(() => hashStruct(types, "Top", { z: { v: 1 } }), /missing field a/);
});

test("L4: encodeType finds a struct behind a multi-dimensional array, and hashStruct matches the EIP-712 definition", () => {
	// Review L4: baseOf stripped one array suffix, so B[][] and B[2][] lost their B(...) part.
	const B = [{ name: "y", type: "uint256" }];
	assert.equal(encodeType({ A: [{ name: "x", type: "B[][]" }], B }, "A"), "A(B[][] x)B(uint256 y)");
	assert.equal(encodeType({ A: [{ name: "x", type: "B[2][]" }], B }, "A"), "A(B[2][] x)B(uint256 y)");
	assert.equal(encodeType({ A: [{ name: "x", type: "B[][3][]" }], B }, "A"), "A(B[][3][] x)B(uint256 y)");
	// hashStruct for x = [[{y:1}], [{y:2},{y:3}]], composed by hand from the definition:
	// hashStruct(s) = keccak(typeHash || encodeData(s)); an array encodes as keccak of its members' encodings.
	const h = (b: Uint8Array) => keccak256(b);
	const hB = (y: bigint) => h(concat(h(utf8("B(uint256 y)")), bigToBytes32(y)));
	const want = h(concat(h(utf8("A(B[][] x)B(uint256 y)")), h(concat(h(hB(1n)), h(concat(hB(2n), hB(3n)))))));
	const got = hashStruct({ A: [{ name: "x", type: "B[][]" }], B }, "A", { x: [[{ y: 1 }], [{ y: 2 }, { y: 3 }]] });
	assert.equal(bytesToHex(got), bytesToHex(want));
});

test("L4: type names are looked up as own keys only (Object.prototype names are not types)", () => {
	// Each throw must be a plain Error from the encoder, never a TypeError from treating a prototype function as a field list.
	const plainError = (re: RegExp) => (e: unknown) => e instanceof Error && e.constructor === Error && re.test(e.message);
	for (const name of ["toString", "constructor", "hasOwnProperty", "valueOf"]) {
		assert.equal(encodeType({ A: [{ name: "x", type: name }] }, "A"), `A(${name} x)`, name);
		assert.equal(encodeType({ A: [{ name: "x", type: `${name}[]` }] }, "A"), `A(${name}[] x)`, name);
		assert.throws(() => hashStruct({ A: [{ name: "x", type: name }] }, "A", { x: 1 }), plainError(new RegExp(`unsupported type ${name}`)), name);
		assert.throws(() => hashStruct({}, name, {}), plainError(new RegExp(`unknown type ${name}`)), name);
		assert.throws(() => encodeType({}, name), plainError(new RegExp(`unknown type ${name}`)), name);
	}
	assert.throws(() => encodeType({ A: [] }, "Missing"), plainError(/unknown type Missing/));
});

test("utf8() matches TextEncoder, including astral and lone surrogates", () => {
	for (const s of ["", "abc", "é", "€", "\u{1F600}", "a\uD800b", "\uDC00", "x\uD83D"])
		assert.deepEqual(utf8(s), new TextEncoder().encode(s), JSON.stringify(s));
});

test("addresses: EIP-55 checksum is enforced for mixed case", () => {
	assert.ok(isAddress("0xcd2a3d9f938e13cd947ec05abc7fe734df8dd826"));
	assert.ok(isAddress("0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"));
	assert.ok(!isAddress("0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD827"));
	assert.ok(!isAddress("0xCd2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"));
	assert.ok(!isAddress("0xcd2a3d9f938e13cd947ec05abc7fe734df8dd8"));
});
