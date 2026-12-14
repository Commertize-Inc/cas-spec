// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Commertize, Inc.
// What the npm package ships and how it is published: package.json fields, the prepack step
// (licence files copied in, dist checked against src) and the manual-only publish workflow.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

type Prepack = {
	LEGAL_FILES: readonly string[];
	copyLegal: (repoRoot: string, pkgDir: string) => string[];
	checkDist: (srcDir: string, distDir: string) => string[];
};
const prepackUrl = new URL("../scripts/prepack.mjs", import.meta.url).href;
const { LEGAL_FILES, copyLegal, checkDist } = (await import(prepackUrl)) as Prepack;

const pkgPath = new URL("../package.json", import.meta.url);
const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as {
	name: string;
	description: string;
	files: string[];
	publishConfig?: Record<string, unknown>;
	scripts: Record<string, string>;
};
const workflow = readFileSync(new URL("../../../.github/workflows/publish.yml", import.meta.url), "utf8");

const HOUSE_LINE = "CAS is a proposed standard; no standards body has adopted it.";

test("package: name, public access, and no provenance flag that would break a hand publish", () => {
	assert.equal(pkg.name, "@commertize/cas-verify");
	// A scoped package publishes as restricted unless told otherwise.
	assert.equal(pkg.publishConfig?.access, "public");
	// Provenance can only be generated in CI; the first version is published by hand.
	assert.equal(pkg.publishConfig?.provenance, undefined);
});

test("package: files ships the build, the README and both licence files, nothing else", () => {
	assert.deepEqual([...pkg.files].sort(), ["LICENSE", "NOTICE", "README.md", "dist"]);
	assert.deepEqual([...LEGAL_FILES].sort(), ["LICENSE", "NOTICE"]);
});

test("package: prepack builds, then copies the licence files and checks dist", () => {
	assert.equal(pkg.scripts.build, "tsc -p tsconfig.json");
	assert.equal(pkg.scripts.prepack, "npm run build && node scripts/prepack.mjs");
});

test("package: description makes no live claim and carries the proposed-standard line", () => {
	assert.doesNotMatch(pkg.description, /\blive\b/i);
	assert.ok(pkg.description.endsWith(` ${HOUSE_LINE}`), pkg.description);
	assert.equal(pkg.description.split(HOUSE_LINE).length, 2, "house line exactly once");
});

function legalFixture() {
	const root = mkdtempSync(join(tmpdir(), "cas-prepack-"));
	const pkgDir = join(root, "packages", "verify-ts");
	mkdirSync(pkgDir, { recursive: true });
	writeFileSync(join(root, "LICENSE"), "Apache License\nVersion 2.0\n");
	writeFileSync(join(root, "NOTICE"), "Example NOTICE\n");
	return { root, pkgDir };
}

test("copyLegal: copies LICENSE and NOTICE byte for byte", () => {
	const { root, pkgDir } = legalFixture();
	assert.deepEqual(copyLegal(root, pkgDir), ["LICENSE", "NOTICE"]);
	for (const f of ["LICENSE", "NOTICE"]) assert.deepEqual(readFileSync(join(pkgDir, f)), readFileSync(join(root, f)));
});

test("copyLegal: overwrites a stale copy", () => {
	const { root, pkgDir } = legalFixture();
	writeFileSync(join(pkgDir, "NOTICE"), "stale\n");
	copyLegal(root, pkgDir);
	assert.equal(readFileSync(join(pkgDir, "NOTICE"), "utf8"), "Example NOTICE\n");
});

test("copyLegal: an empty source file refuses and copies nothing", () => {
	const { root, pkgDir } = legalFixture();
	writeFileSync(join(root, "NOTICE"), "");
	assert.throws(() => copyLegal(root, pkgDir), /NOTICE/);
	assert.equal(existsSync(join(pkgDir, "LICENSE")), false, "LICENSE not copied when NOTICE refuses");
	assert.equal(existsSync(join(pkgDir, "NOTICE")), false);
});

test("copyLegal: a missing repository root refuses and copies nothing", () => {
	const { root, pkgDir } = legalFixture();
	assert.throws(() => copyLegal(join(root, "missing-root"), pkgDir), /LICENSE/);
	assert.equal(existsSync(join(pkgDir, "LICENSE")), false);
	assert.equal(existsSync(join(pkgDir, "NOTICE")), false);
});

function distFixture(src: string[], dist: string[]) {
	const root = mkdtempSync(join(tmpdir(), "cas-dist-"));
	const srcDir = join(root, "src");
	const distDir = join(root, "dist");
	mkdirSync(srcDir);
	mkdirSync(distDir);
	for (const f of src) writeFileSync(join(srcDir, f), "");
	for (const f of dist) writeFileSync(join(distDir, f), "");
	return { srcDir, distDir };
}

test("checkDist: one .js and one .d.ts per source file passes", () => {
	const { srcDir, distDir } = distFixture(["a.ts", "index.ts"], ["a.js", "a.d.ts", "index.js", "index.d.ts"]);
	assert.deepEqual(checkDist(srcDir, distDir), []);
});

test("checkDist: a missing output is refused", () => {
	const { srcDir, distDir } = distFixture(["a.ts", "index.ts"], ["a.js", "index.js", "index.d.ts"]);
	assert.deepEqual(checkDist(srcDir, distDir), ["dist/a.d.ts missing"]);
});

test("checkDist: a file in dist with no source (stale build) is refused", () => {
	const { srcDir, distDir } = distFixture(["index.ts"], ["index.js", "index.d.ts", "old.js"]);
	assert.deepEqual(checkDist(srcDir, distDir), ["dist/old.js has no source in src"]);
});

test("checkDist: an empty or absent dist is refused", () => {
	const { srcDir, distDir } = distFixture([], []);
	assert.deepEqual(checkDist(srcDir, distDir), ["src has no .ts files"]);
	const { srcDir: s2 } = distFixture(["index.ts"], []);
	assert.deepEqual(checkDist(s2, join(s2, "..", "nope")), ["dist missing"]);
});

test("checkDist: a sub-folder in src or dist is refused, not skipped", () => {
	const { srcDir, distDir } = distFixture(["index.ts"], ["index.js", "index.d.ts"]);
	mkdirSync(join(distDir, "sub"));
	assert.deepEqual(checkDist(srcDir, distDir), ["dist/sub is a folder"]);
});

// Top-level keys under `on:`, read from the raw text (no YAML dependency). Fails closed: the trigger
// list must be exactly workflow_dispatch, so any new trigger (push, tag, release, schedule) is red.
function triggers(text: string): string[] {
	const lines = text.split("\n");
	const start = lines.indexOf("on:");
	assert.notEqual(start, -1, "workflow has a block-style `on:` line");
	const keys: string[] = [];
	for (const line of lines.slice(start + 1)) {
		if (/^\S/.test(line)) break;
		const m = /^ {2}([A-Za-z_]+):/.exec(line);
		if (m) keys.push(m[1]!);
	}
	return keys;
}

test("publish workflow: manual trigger only", () => {
	assert.deepEqual(triggers(workflow), ["workflow_dispatch"]);
	assert.equal(workflow.split("\n").filter((l) => /^on\b|^"on"|^'on'/.test(l)).length, 1, "one `on` key");
});

test("publish workflow: main only, release environment, provenance, public access", () => {
	assert.match(workflow, /^ {4}if: github\.ref == 'refs\/heads\/main'$/m);
	assert.match(workflow, /^ {4}environment: release$/m);
	assert.match(workflow, /npm publish --workspace @commertize\/cas-verify --provenance --access public --tag "\$DIST_TAG"/);
	assert.match(workflow, /^permissions:\n {2}contents: read$/m);
});

test("publish workflow: the typed version must equal package.json before publishing", () => {
	const check = workflow.indexOf('test "$INPUT_VERSION" = "$v"');
	const publish = workflow.indexOf("npm publish ");
	assert.ok(check > 0 && publish > check, "version check runs before the publish step");
});

test("publish workflow: inputs reach shell steps only through env, never interpolated into run", () => {
	const exprLines = workflow.split("\n").filter((l) => l.includes("${{"));
	for (const l of exprLines) assert.match(l, /^ +[A-Z_]+: \$\{\{ inputs\.[a-z_]+ \}\}$/, l);
	assert.ok(exprLines.length >= 2);
});
