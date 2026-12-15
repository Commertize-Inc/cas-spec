// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Commertize, Inc.

// The built package, as a consumer gets it. Every other test imports src/*.ts through type stripping; this one
// packs the workspace (prepack builds dist), installs the tarball into an empty project, imports the package by
// name, runs one conformance vector through it, and typechecks a two-line consumer against the shipped .d.ts.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = fileURLToPath(new URL("../../../", import.meta.url));
const npm = process.platform === "win32" ? "npm.cmd" : "npm";
const run = (cmd: string, args: string[], cwd: string) => spawnSync(cmd, args, { cwd, encoding: "utf8", timeout: 150_000 });

test("packed tarball: installs into an empty project, runs a vector by package name, and typechecks a consumer", { timeout: 300_000 }, () => {
	const out = mkdtempSync(join(tmpdir(), "cas-pack-"));
	const pack = run(npm, ["pack", "--workspace", "@commertize/cas-verify", "--pack-destination", out], repoRoot);
	assert.equal(pack.status, 0, pack.stderr);
	const tgz = readdirSync(out).filter((f) => f.endsWith(".tgz"));
	assert.equal(tgz.length, 1, tgz.join(","));

	const proj = mkdtempSync(join(tmpdir(), "cas-consumer-"));
	writeFileSync(join(proj, "package.json"), JSON.stringify({ name: "consumer", version: "0.0.0", private: true, type: "module" }));
	const inst = run(npm, ["install", "--no-audit", "--no-fund", "--ignore-scripts", join(out, tgz[0]!)], proj);
	assert.equal(inst.status, 0, inst.stderr);

	// One conformance vector through the installed package, imported by its name (its exports point at dist/).
	const vectors = JSON.parse(readFileSync(join(repoRoot, "conformance", "vectors", "cas-1.0.json"), "utf8")).vectors as {
		name: string;
		input: Record<string, unknown>;
		expect: { valid: boolean; reason: string; step: string };
	}[];
	const v = vectors.find((x) => x.name === "mandate-valid")!;
	writeFileSync(join(proj, "vector.json"), JSON.stringify(v.input));
	writeFileSync(
		join(proj, "run.mjs"),
		[
			'import { readFileSync } from "node:fs";',
			'import { verify } from "@commertize/cas-verify";',
			'const r = await verify(JSON.parse(readFileSync("vector.json", "utf8")));',
			"console.log(JSON.stringify({ valid: r.valid, reason: r.reason, step: r.step }));",
			"",
		].join("\n"),
	);
	const exec = run(process.execPath, ["run.mjs"], proj);
	assert.equal(exec.status, 0, exec.stderr);
	assert.deepEqual(JSON.parse(exec.stdout.trim()), { valid: v.expect.valid, reason: v.expect.reason, step: v.expect.step });

	// A two-line consumer typechecks against the shipped declaration files (strict, Node module resolution).
	writeFileSync(
		join(proj, "consumer.ts"),
		'import { verify, type VerifyResult } from "@commertize/cas-verify";\nexport const r: Promise<VerifyResult> = verify({} as Parameters<typeof verify>[0]);\n',
	);
	const tsc = join(repoRoot, "node_modules", "typescript", "bin", "tsc");
	const tc = run(process.execPath, [tsc, "--noEmit", "--strict", "--module", "nodenext", "--moduleResolution", "nodenext", "--target", "es2022", "consumer.ts"], proj);
	assert.equal(tc.status, 0, tc.stdout + tc.stderr);
});
