// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Commertize, Inc.

// scripts/dts-specifiers.mjs: the build step that makes the shipped .d.ts files name the shipped .js files.
// The inputs below are the lines tsc 5.9.3 wrote into the 0.1.0 declaration files.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const scriptUrl = new URL("../scripts/dts-specifiers.mjs", import.meta.url);
const { rewriteSpecifiers, leftoverSpecifiers, rewriteDist } = (await import(scriptUrl.href)) as {
	rewriteSpecifiers: (text: string) => string;
	leftoverSpecifiers: (text: string) => string[];
	rewriteDist: (distDir: string) => string[];
};

test("rewriteSpecifiers: the 0.1.0 declaration lines name .js files", () => {
	const cases: [string, string][] = [
		['import { type Hex } from "./hex.ts";', 'import { type Hex } from "./hex.js";'],
		['import { type Action, type MandateReason } from "./mandate.ts";', 'import { type Action, type MandateReason } from "./mandate.js";'],
		['export { recoverAddress } from "./secp256k1.ts";', 'export { recoverAddress } from "./secp256k1.js";'],
		['export * from "./keccak.ts";', 'export * from "./keccak.js";'],
		['export declare const h: import("./hex.ts").Hex;', 'export declare const h: import("./hex.js").Hex;'],
		["import './side.ts';", "import './side.js';"],
		['export { a } from "../up/a.mts";', 'export { a } from "../up/a.mjs";'],
		['export { b } from "./b.cts";', 'export { b } from "./b.cjs";'],
	];
	for (const [from, to] of cases) assert.equal(rewriteSpecifiers(from), to, from);
});

test("rewriteSpecifiers: leaves package names, .js paths, .d.ts paths and other strings alone", () => {
	for (const line of [
		'import { readFileSync } from "node:fs";',
		'import { x } from "some-pkg/file.ts";',
		'export { a } from "./a.js";',
		'import type { T } from "./types.d.ts";',
		'export declare const SPEC_VERSION: "cas-1.0";',
		'export declare const s = "./not-a-specifier.ts";',
	])
		assert.equal(rewriteSpecifiers(line), line, line);
});

test("leftoverSpecifiers: any quoted relative .ts path is reported, wherever it sits", () => {
	assert.deepEqual(leftoverSpecifiers('export declare const s = "./not-a-specifier.ts";'), ["./not-a-specifier.ts"]);
	assert.deepEqual(leftoverSpecifiers('import { x } from "./x.js";'), []);
	assert.deepEqual(leftoverSpecifiers(rewriteSpecifiers('import { x } from "./x.ts";')), []);
});

function dist(files: Record<string, string>) {
	const d = mkdtempSync(join(tmpdir(), "cas-dts-"));
	for (const [name, text] of Object.entries(files)) writeFileSync(join(d, name), text);
	return d;
}

test("rewriteDist: rewrites every .d.ts in place, leaves .js files alone, and is idempotent", () => {
	const js = 'import { keccak256 } from "./keccak.js";\n';
	const d = dist({
		"hex.d.ts": "export type Hex = `0x${string}`;\n",
		"hex.js": "export {};\n",
		"keccak.js": "export {};\n",
		"keccak.d.ts": 'import { type Hex } from "./hex.ts";\nexport declare function keccak256(b: Uint8Array): Uint8Array;\n',
		"index.d.ts": 'export { keccak256 } from "./keccak.ts";\nexport { type Hex } from "./hex.ts";\n',
		"index.js": js,
	});
	assert.deepEqual(rewriteDist(d), []);
	assert.equal(readFileSync(join(d, "index.d.ts"), "utf8"), 'export { keccak256 } from "./keccak.js";\nexport { type Hex } from "./hex.js";\n');
	assert.equal(readFileSync(join(d, "keccak.d.ts"), "utf8").split("\n")[0], 'import { type Hex } from "./hex.js";');
	assert.equal(readFileSync(join(d, "index.js"), "utf8"), js);
	const once = readFileSync(join(d, "index.d.ts"), "utf8");
	assert.deepEqual(rewriteDist(d), []);
	assert.equal(readFileSync(join(d, "index.d.ts"), "utf8"), once);
});

test("rewriteDist: refuses a target that is not in dist, a path outside dist, a leftover .ts path, and an empty dist", () => {
	assert.deepEqual(rewriteDist(dist({ "index.d.ts": 'export { a } from "./missing.ts";\n' })), ['dist/index.d.ts names "./missing.js", which is not in dist']);
	assert.deepEqual(rewriteDist(dist({ "index.d.ts": 'export { a } from "../elsewhere.js";\n' })), ['dist/index.d.ts names "../elsewhere.js", outside dist']);
	assert.deepEqual(rewriteDist(dist({ "index.d.ts": 'export { a } from "./a.json";\n', "a.json": "{}" })), ['dist/index.d.ts names "./a.json", not a .js file']);
	assert.deepEqual(rewriteDist(dist({ "index.d.ts": 'export declare const s = "./x.ts";\n' })), ['dist/index.d.ts still names "./x.ts"']);
	assert.deepEqual(rewriteDist(dist({ "index.js": "" })).length, 1);
});

test("dts-specifiers (run): exits 0 and prints nothing on a good dist; exits 1 and names the problem otherwise", () => {
	const file = fileURLToPath(scriptUrl);
	const good = dist({ "index.d.ts": 'export { a } from "./a.ts";\n', "a.js": "", "a.d.ts": "" });
	const ok = spawnSync(process.execPath, [file, good], { encoding: "utf8", timeout: 30000 });
	assert.deepEqual([ok.status, ok.stdout, ok.stderr], [0, "", ""]);
	assert.equal(readFileSync(join(good, "index.d.ts"), "utf8"), 'export { a } from "./a.js";\n');
	const bad = spawnSync(process.execPath, [file, dist({ "index.d.ts": 'export { a } from "./gone.ts";\n' })], { encoding: "utf8", timeout: 30000 });
	assert.equal(bad.status, 1);
	assert.match(bad.stderr, /names "\.\/gone\.js", which is not in dist/);
	const none = spawnSync(process.execPath, [file], { encoding: "utf8", timeout: 30000 });
	assert.equal(none.status, 1);
});
