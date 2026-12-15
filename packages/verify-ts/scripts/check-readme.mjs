// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Commertize, Inc.

// The package README ships in the tarball. In npm 10.9.4 (read in its source and run), an `npm
// publish` of the package folder takes the package page text, fixed per version, from package.json's
// `readme` key when it has one, and otherwise from a README or README.* file in the package folder
// (any case, a markdown-like extension first), which need not be README.md (npm 10.9.4 took a
// `readme.mkd` beside it). So checkPackageReadme refuses every other source, and more than npm 10.9.4
// reads: a `readme` or `readmeFilename` key in package.json (any case), any entry in the package
// folder whose name starts with `readme` (any case, file, folder or symlink) other than README.md,
// and a README.md that is not a regular file (a symlink is refused, not followed). With those
// refused, npm 10.9.4 takes the page from README.md; later npm versions are not checked here.
// A sentence about whether the package is on npm is true on one side of the first publish and false
// on the other, so the README carries none. Four rules for README.md, all fail closed:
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
// Run by prepack, by the publish workflow as its own step before `npm publish`, and by the package
// tests; both scripts call checkPackageReadme. prepack stops `npm pack`, and an `npm publish` of the
// package folder, on a problem. npm does not run prepack when ignore-scripts is set from any source
// (the --ignore-scripts flag, an .npmrc, the npm_config_ignore_scripts environment variable, or
// package.json's publishConfig; measured in npm 10.9.4), or when a prebuilt tarball is published, so
// those skip this check. checkPackageReadme refuses any publishConfig key but `access`, which closes
// the package.json source; it cannot see an .npmrc or the environment. On the automated path the
// workflow's own step is the check, whatever npm does with scripts; a hand publish must be a folder
// publish with ignore-scripts unset from every source for prepack to check it.
// Usage: node packages/verify-ts/scripts/check-readme.mjs   (checks the package folder beside this folder)
import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

/** sha256 of packages/verify-ts/README.md, the only README bytes checkReadmeFile passes. */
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

const README_KEY = /^readme(filename)?$/i;
/** The only publishConfig keys allowed. Others, such as ignore-scripts, can stop npm from running prepack. */
export const PUBLISH_CONFIG_KEYS = Object.freeze(["access"]);

/** Names in a package folder listing, other than the exact name README.md, that start with readme in any case. */
export function otherReadmeNames(names) {
	return [...names].sort().filter((name) => name !== "README.md" && name.toLowerCase().startsWith("readme"));
}

/** Problems with package.json's publishConfig: absent, or an object holding only PUBLISH_CONFIG_KEYS. */
function publishConfigProblems(manifest) {
	if (!Object.hasOwn(manifest, "publishConfig")) return [];
	const config = manifest.publishConfig;
	if (config === null || typeof config !== "object" || Array.isArray(config)) return ["package.json: publishConfig is not a JSON object"];
	return Object.keys(config)
		.filter((key) => !PUBLISH_CONFIG_KEYS.includes(key))
		.map((key) => `package.json: publishConfig key "${key}" is refused; publishConfig may hold only ${PUBLISH_CONFIG_KEYS.join(", ")}`);
}

/** Problems with where npm could take the page from in package folder pkgDir, other than README.md, and with publishConfig. */
export function readmeSourceProblems(pkgDir) {
	const manifestPath = join(pkgDir, "package.json");
	let manifest;
	try {
		manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
	} catch (e) {
		return [`README source: cannot read ${manifestPath} as JSON: ${e.message}`];
	}
	if (manifest === null || typeof manifest !== "object" || Array.isArray(manifest)) return [`README source: ${manifestPath} is not a JSON object`];
	const problems = [];
	for (const key of Object.keys(manifest)) {
		if (README_KEY.test(key)) problems.push(`README source: package.json has a "${key}" key; only README.md may supply the package page`);
	}
	problems.push(...publishConfigProblems(manifest));
	let names;
	try {
		names = readdirSync(pkgDir);
	} catch (e) {
		return [...problems, `README source: cannot list ${pkgDir}: ${e.message}`];
	}
	for (const name of otherReadmeNames(names)) {
		problems.push(`README source: ${name} in the package folder is refused; only README.md may supply the package page`);
	}
	let stat;
	try {
		stat = lstatSync(join(pkgDir, "README.md"));
	} catch (e) {
		return [...problems, `README source: cannot read README.md in ${pkgDir}: ${e.message}`];
	}
	if (!stat.isFile()) problems.push("README source: README.md is not a regular file (a symlink or a folder is refused)");
	return problems;
}

/** Problems with the package folder at pkgDir: other page sources, then README.md under all four rules. */
export function checkPackageReadme(pkgDir) {
	return [...readmeSourceProblems(pkgDir), ...checkReadmeFile(join(pkgDir, "README.md"))];
}

const isMain = (() => {
	try {
		return !!process.argv[1] && pathToFileURL(realpathSync(process.argv[1])).href === pathToFileURL(realpathSync(fileURLToPath(import.meta.url))).href;
	} catch {
		return false;
	}
})();
if (isMain) {
	const problems = checkPackageReadme(join(dirname(fileURLToPath(import.meta.url)), ".."));
	if (problems.length) {
		console.error(problems.join("\n"));
		console.error(`check-readme: ${problems.length} problem(s); the package README must not say whether the package is on npm`);
		process.exit(1);
	}
	console.error("check-readme: ok");
}
