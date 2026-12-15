// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Commertize, Inc.

// The package README ships in the tarball and becomes the package's npm page, fixed per version. A
// sentence about whether the package is on npm is true on one side of the first publish and false on
// the other, so the README carries none. Four rules, all fail closed:
//   1. The README file's sha256 is README_SHA256 below. Any other bytes are refused, so a README
//      change passes only in a commit that also moves README_SHA256, where review sees it. Rules 2
//      to 4 read text, not rendered markdown, and pass some lines that render as npm or state
//      availability (a link target holding `)`, a phrase split by emphasis, code or a line break, a
//      fenced registry install line); rule 1 is what refuses those. checkReadmeFile applies all four;
//      readmeProblems applies rules 2 to 4.
//   2. Outside a fenced code line that is exactly `npm ci`, `npm pack ...` or `npm install ...` (no
//      `#` comment), no line names npm. Any prose about npm is a deliberate edit of this file.
//   3. No line, fenced or not, uses an availability phrase (not yet, not on, unpublished, coming
//      soon, now available, published to the registry, ...).
//   4. The README is printable ASCII (tab allowed) with no HTML character reference (no `&` before
//      `#` or a letter, semicolon or not), no raw HTML and no markdown image (`![`), and rule 2 also
//      reads each line with emphasis, code, escape and simple link marks removed. That refuses the
//      spellings of npm listed in the package tests; it does not refuse every one.
// Run by prepack (so `npm pack` and every `npm publish`, by hand or by the workflow, stop on a
// problem), by the publish workflow as its own step, and by the package tests.
// Usage: node packages/verify-ts/scripts/check-readme.mjs   (reads the README beside this folder)
import { createHash } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

/** sha256 of packages/verify-ts/README.md, the only README bytes that pass. */
export const README_SHA256 = "1697d3adce970c8a6ec78f6d8bfa7158921d9e1af146f398da99ae4e4eb9c951";

const FENCE = /^\s*(```|~~~)/;
const NPM_COMMAND = /^npm (ci|pack|install)( [^#\s]+)*$/;
export const AVAILABILITY =
	/\b(not\s+(yet\s+)?(on|published|released|available)|unpublished|pre-?release|coming\s+soon|(is|are|now)\s+(now\s+)?(published|released|available)|(published|released|available)\s+(on|to|in|at|from)\s+(the\s+)?(npm|registry)|yet)\b/i;

const NON_ASCII = /[^\t\x20-\x7e]/;
// Any `&` before `#` or a letter: browsers decode some references that have no semicolon.
const ENTITY = /&[#a-z]/i;
const RAW_HTML = /<[a-z!/?]/i;
const IMAGE = /!\[/;
/** The line with markdown emphasis, code, escape and link marks removed (what a reader sees, roughly). */
const unmarked = (line) => line.replace(/\]\([^)]*\)|\]\[[^\]]*\]/g, "").replace(/[*_`~\\[\]]/g, "");

/** Problems with the README text under rules 2 to 4, one line each. An empty list means none of them fired. */
export function readmeProblems(text) {
	if (typeof text !== "string" || text.length === 0) return ["README: empty or not text"];
	const problems = [];
	let fence = false;
	text.split("\n").forEach((line, i) => {
		if (NON_ASCII.test(line)) problems.push(`README line ${i + 1} has a character outside printable ASCII`);
		if (ENTITY.test(line)) problems.push(`README line ${i + 1} has an HTML character reference`);
		if (RAW_HTML.test(line)) problems.push(`README line ${i + 1} has raw HTML`);
		if (IMAGE.test(line)) problems.push(`README line ${i + 1} has a markdown image`);
		if (FENCE.test(line)) {
			fence = !fence;
			return;
		}
		if (!(fence && NPM_COMMAND.test(line)) && (/npm/i.test(line) || /npm/i.test(unmarked(line)))) problems.push(`README line ${i + 1} names npm outside a fenced npm ci/pack/install line`);
		if (AVAILABILITY.test(line)) problems.push(`README line ${i + 1} states whether the package is available`);
	});
	if (fence) problems.push("README: a code fence is never closed");
	return problems;
}

/** Problems with the README file at path under all four rules; a missing or unreadable file is a problem. */
export function checkReadmeFile(path) {
	let bytes;
	try {
		bytes = readFileSync(path);
	} catch (e) {
		return [`README: cannot read ${path}: ${e.message}`];
	}
	const problems = [];
	const sha256 = createHash("sha256").update(bytes).digest("hex");
	if (sha256 !== README_SHA256) {
		problems.push(
			`README: sha256 ${sha256} is not the pinned ${README_SHA256}. ` +
				"If the README change is meant, have it reviewed, then set README_SHA256 in packages/verify-ts/scripts/check-readme.mjs to the new sha256 in the same commit.",
		);
	}
	return [...problems, ...readmeProblems(bytes.toString("utf8"))];
}

const isMain = (() => {
	try {
		return !!process.argv[1] && pathToFileURL(realpathSync(process.argv[1])).href === pathToFileURL(realpathSync(fileURLToPath(import.meta.url))).href;
	} catch {
		return false;
	}
})();
if (isMain) {
	const path = join(dirname(fileURLToPath(import.meta.url)), "..", "README.md");
	const problems = checkReadmeFile(path);
	if (problems.length) {
		console.error(problems.join("\n"));
		console.error(`check-readme: ${problems.length} problem(s); the package README must not say whether the package is on npm`);
		process.exit(1);
	}
	console.error("check-readme: ok");
}
