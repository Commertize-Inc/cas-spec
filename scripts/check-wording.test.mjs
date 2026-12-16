// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Commertize, Inc.

// Behavioural tests for the .py exemption in check-wording.mjs: each case copies the real script into a fresh
// directory with one .py fixture and runs it. The banned word is assembled at run time so this file passes the guard.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const SCRIPT = new URL("./check-wording.mjs", import.meta.url).pathname;
const R = "rai" + "se";

function run(py) {
	const dir = mkdtempSync(join(tmpdir(), "cw-test-"));
	try {
		mkdirSync(join(dir, "scripts"));
		copyFileSync(SCRIPT, join(dir, "scripts", "check-wording.mjs"));
		writeFileSync(join(dir, "fixture.py"), py);
		try {
			execFileSync(process.execPath, [join(dir, "scripts", "check-wording.mjs")], { stdio: "pipe" });
			return 0;
		} catch (e) {
			return e.status;
		}
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
}

const fail = [
	["docstring line opening with the word", `def f():\n    """Text.\n\n    ${R} capital now\n    """\n`],
	["docstring line shaped like a statement", `def f():\n    """\n    ${R} capital from investors\n    """\n`],
	["single-quote docstring", `x = '''\n${R} ValueError\n'''\n`],
	["prose after the keyword", `${R} capital now\n`],
	["inflection in a statement", `${R}d = 1\n`],
	["banned word in the message", `${R} ValueError("${R} funds")\n`],
];
const pass = [
	["exception call", `${R} ValueError("x")\n`],
	["bare statement", `try:\n    pass\nexcept Exception:\n    ${R}\n`],
	["chained", `${R} exc from e\n`],
	["name only", `    ${R} Unprintable()\n`],
	["after a closed one-line docstring", `def f():\n    """Text."""\n    ${R} ValueError("x")\n`],
	["after a closed multi-line docstring", `def f():\n    """\n    Text.\n    """\n    ${R} ValueError("x")\n`],
];

for (const [name, py] of fail) test(`refused: ${name}`, () => assert.equal(run(py), 1, name));
for (const [name, py] of pass) test(`allowed: ${name}`, () => assert.equal(run(py), 0, name));
