// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Commertize, Inc.
// What the npm package ships and how it is published: package.json fields, the prepack step
// (licence files copied in, dist checked against src) and the manual-only publish workflow.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync, existsSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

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
	version: string;
	description: string;
	files: string[];
	exports: Record<string, Record<string, string>>;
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

test("package: every export target ships in the tarball (no condition points at a file npm leaves out)", () => {
	// Node does not fall back to the next condition when a matched target is missing, so a target
	// outside `files` breaks every consumer that sets that condition.
	assert.deepEqual(Object.keys(pkg.exports), ["."]);
	const targets = Object.entries(pkg.exports["."]!);
	assert.deepEqual(targets.map(([k]) => k), ["types", "default"]);
	for (const [cond, target] of targets) {
		assert.match(target, /^\.\/dist\/[a-z0-9-]+\.(js|d\.ts)$/, `${cond} -> ${target}`);
	}
	assert.ok(pkg.files.includes("dist"));
});

test("package: prepack builds, then copies the licence files and checks dist", () => {
	// The second step makes the .d.ts files name ./x.js, the shipped files (scripts/dts-specifiers.mjs).
	assert.equal(pkg.scripts.build, "tsc -p tsconfig.json && node scripts/dts-specifiers.mjs dist");
	assert.equal(pkg.scripts.prepack, "npm run build && node scripts/prepack.mjs");
});

// Byte for byte the description in pull request #7 (the licence split and NOTICE change), so this
// branch and #7 merge in either order without a conflict on the line. Changing it here alone brings
// the conflict back; change it in both, or after both have landed.
const DESCRIPTION =
	"Reference verifier for CAS-1 (Commertize Agent Standard): credential status and signed mandates, live or offline. Read-only, no keys, no runtime dependencies. CAS is a proposed standard; no standards body has adopted it.";

test("package: description is the exact line pull request #7 carries, with the proposed-standard line once", () => {
	assert.equal(pkg.description, DESCRIPTION);
	assert.ok(pkg.description.endsWith(` ${HOUSE_LINE}`), pkg.description);
	assert.equal(pkg.description.split(HOUSE_LINE).length, 2, "house line exactly once");
});

// The README ships in the tarball, and npm 10.9.4 takes the package page from it, fixed per version,
// as long as package.json has no readme key and the package folder no other README* file (refused below).
// So it says nothing about whether the package is on npm: a sentence true before the first publish is
// false on the page it is published to. Outside a fenced npm command line it does not name npm at all,
// and no line anywhere states availability. The rule lives in scripts/check-readme.mjs, which prepack
// and the publish workflow also run.
type CheckReadme = {
	readmeProblems: (text: unknown) => string[];
	checkReadmeFile: (path: string) => string[];
	readmeSourceProblems: (pkgDir: string) => string[];
	checkPackageReadme: (pkgDir: string) => string[];
	otherReadmeNames: (names: string[]) => string[];
	README_SHA256: string;
};
const checkReadmeUrl = new URL("../scripts/check-readme.mjs", import.meta.url).href;
const { readmeProblems: npmAvailabilityProblems, checkReadmeFile, readmeSourceProblems, checkPackageReadme, otherReadmeNames, README_SHA256 } = (await import(checkReadmeUrl)) as CheckReadme;
const README_TEXT = readFileSync(new URL("../README.md", import.meta.url), "utf8");
const INSTALL_LEAD = "Pack the package from a clone and install the tarball in your project:";

test("README: says nothing about whether the package is on npm", () => {
	assert.deepEqual(npmAvailabilityProblems(README_TEXT), []);
	for (const bad of [
		"This package is not on npm yet.",
		"This package is not yet published.",
		// The repository's wording guard bans this phrase, so it is assembled, never written out.
		["Coming", "soon to npm."].join(" "),
		"Now available on npm.",
		"It is published to the npm registry.",
		"This package is `not on npm` yet.",
		"<!-- not on NPM -->",
		"Install it from npmjs.com.",
		"It is unpublished.",
	]) {
		assert.notDeepEqual(npmAvailabilityProblems(`${INSTALL_LEAD}\n\n${bad}\n`), [], bad);
	}
	for (const bad of ["npm install @commertize/cas-verify # not on npm yet", "# not on npm yet", "npm view @commertize/cas-verify"]) {
		assert.notDeepEqual(npmAvailabilityProblems(`\`\`\`bash\n${bad}\n\`\`\`\n`), [], bad);
	}
	assert.deepEqual(npmAvailabilityProblems("```bash\nnpm ci\nnpm pack --workspace @commertize/cas-verify\n```\n"), []);
	// Fails closed: no text, an unclosed fence (which would hide prose as commands), a missing file.
	for (const bad of ["", undefined, null, 7]) assert.notDeepEqual(npmAvailabilityProblems(bad), [], String(bad));
	assert.deepEqual(npmAvailabilityProblems("```bash\nnpm ci\n"), ["README: a code fence is never closed"]);
	assert.match(checkReadmeFile(join(mkdtempSync(join(tmpdir(), "cas-readme-")), "README.md")).join("\n"), /^README: cannot read /);
	assert.deepEqual(checkReadmeFile(fileURLToPath(new URL("../README.md", import.meta.url))), []);
});

test("README: npm written with a character reference, a non-ASCII character, raw HTML or split by markup is refused", () => {
	// Each of these renders as the word npm on the package page, and none of them matches /npm/ as typed.
	const cases: [string, RegExp][] = [
		["Get it with n&#112;m.", /character reference/],
		["Get it with n&#x70;m.", /character reference/],
		["Get it with &nbsp;the registry.", /character reference/],
		// Browsers decode some references with no semicolon; any `&` before `#` or a letter is refused.
		["Get it with n&#112m.", /character reference/],
		["Get it with n&shypm.", /character reference/],
		["Get it with n​pm.", /outside printable ASCII/],
		["Get it with n­pm.", /outside printable ASCII/],
		["Get it with ｎｐｍ.", /outside printable ASCII/],
		["Get it with n<span>p</span>m.", /raw HTML/],
		["Get it with n<!-- -->pm.", /raw HTML/],
		["Get it with n**p**m.", /names npm/],
		["Get it with n_p_m.", /names npm/],
		["Get it with n`p`m.", /names npm/],
		["Get it with [n](https://example.com)pm.", /names npm/],
		["Get it with [n][1]pm.", /names npm/],
	];
	for (const [bad, why] of cases) {
		const problems = npmAvailabilityProblems(`${INSTALL_LEAD}\n\n${bad}\n`);
		assert.match(problems.join("\n"), why, bad);
		assert.doesNotMatch(problems.join("\n"), /states whether/, `${bad}: refused by its own limb, not the phrase list`);
	}
	// The character rules read fence lines and fenced lines too.
	assert.deepEqual(npmAvailabilityProblems("```bash​\nnpm ci\n```\n"), ["README line 1 has a character outside printable ASCII"]);
	assert.deepEqual(npmAvailabilityProblems("```bash\nnpm ci &amp;\n```\n"), ["README line 2 has an HTML character reference"]);
	// Ordinary markup and code spans still pass.
	assert.deepEqual(npmAvailabilityProblems("- **Read-only.** It calls `eth_chainId` and `eth_call`.\n\tIndented.\n"), []);
});

test("README: a fenced npm command line with a # comment is refused by the npm-word rule itself", () => {
	// The availability phrase list would also catch `# not on npm yet`; this comment has no such phrase.
	assert.deepEqual(npmAvailabilityProblems("```bash\nnpm install @commertize/cas-verify # see npmjs.com\n```\n"), [
		"README line 2 names npm outside a fenced npm ci/pack/install line",
	]);
	assert.deepEqual(npmAvailabilityProblems("```bash\nnpm pack --workspace @commertize/cas-verify extra#npm\n```\n"), [
		"README line 2 names npm outside a fenced npm ci/pack/install line",
	]);
});

test("README: a markdown image is refused by its own limb (an image can show any text)", () => {
	for (const bad of ["![status](https://example.com/banner.png)", "Get it with n![p](x)m."]) {
		const problems = npmAvailabilityProblems(`${INSTALL_LEAD}\n\n${bad}\n`);
		assert.deepEqual(problems, ["README line 3 has a markdown image"], bad);
	}
	// A `!` before anything but `[` is ordinary text.
	assert.deepEqual(npmAvailabilityProblems("Fail closed! [See the spec][1].\n"), []);
});

test("README: npm only inside a link destination or reference label is refused (the raw line is read, not only the unmarked one)", () => {
	// unmarked() removes `](...)` and `][...]`, so these lines name npm only in the raw text.
	for (const bad of ["See [the registry](https://www.npmjs.com/package/@commertize/cas-verify).", "See [the registry][npm]."]) {
		assert.deepEqual(npmAvailabilityProblems(`${INSTALL_LEAD}\n\n${bad}\n`), ["README line 3 names npm outside a fenced npm ci/pack/install line"], bad);
	}
});

test("README: a carriage return is refused by the ASCII rule, so the line rules refuse CRLF line endings too", () => {
	assert.deepEqual(npmAvailabilityProblems("Fail closed.\rAgain.\n"), ["README line 1 has a character outside printable ASCII"]);
	assert.ok(npmAvailabilityProblems(README_TEXT.replaceAll("\n", "\r\n")).includes("README line 1 has a character outside printable ASCII"));
});

test("README: an indented closing fence still closes the fence, so a prose npm line after it is refused", () => {
	assert.deepEqual(npmAvailabilityProblems("```bash\nnpm ci\n   ```\nnpm install @commertize/cas-verify\n```\n"), [
		"README line 4 names npm outside a fenced npm ci/pack/install line",
		"README: a code fence is never closed",
	]);
});

// The README file's bytes are pinned in check-readme.mjs (README_SHA256). The line rules above read
// text, not rendered markdown, and pass some lines that render as npm or state availability. The pin
// refuses those, and every other README change, until README_SHA256 is moved in the same commit.
const PIN_LINE = /^README: sha256 [0-9a-f]{64} is not the pinned [0-9a-f]{64}\. /m;
function readmeFileProblems(text: string) {
	const path = join(mkdtempSync(join(tmpdir(), "cas-readme-pin-")), "README.md");
	writeFileSync(path, text);
	return checkReadmeFile(path);
}
const withParagraph = (line: string) => README_TEXT.replace(`${INSTALL_LEAD}\n`, `${INSTALL_LEAD}\n\n${line}\n`);

test("README pin: README_SHA256 is the sha256 of the README bytes, and a byte-identical copy passes", () => {
	assert.match(README_SHA256, /^[0-9a-f]{64}$/);
	assert.equal(createHash("sha256").update(readFileSync(new URL("../README.md", import.meta.url))).digest("hex"), README_SHA256);
	assert.deepEqual(readmeFileProblems(README_TEXT), []);
});

test("README pin: any change, even one the line rules pass, is refused with a line that says how to move the pin", () => {
	for (const changed of [`${README_TEXT}\nA harmless sentence.\n`, README_TEXT.replace("Fail closed.", "Fails closed."), README_TEXT.replaceAll("\n", "\r\n"), README_TEXT.slice(0, -1)]) {
		// CRLF is compared with its carriage returns removed: with them, the ASCII rule refuses it too.
		assert.deepEqual(npmAvailabilityProblems(changed.replaceAll("\r", "")), [], "the line rules alone pass it once carriage returns are removed");
		const problems = readmeFileProblems(changed);
		assert.match(problems[0] ?? "", PIN_LINE);
		assert.match(problems[0] ?? "", /set README_SHA256 in packages\/verify-ts\/scripts\/check-readme\.mjs to the new sha256 in the same commit/);
	}
});

test("README pin: a link whose destination or title holds `)` is refused", () => {
	for (const bad of ["Get it with [n](x(y))pm.", 'Get it with [n](x ")")pm.', "Get it with [n](<1)>)pm."]) {
		assert.match(readmeFileProblems(withParagraph(bad)).join("\n"), PIN_LINE, bad);
	}
});

test("README pin: an availability word wrapped in emphasis or code, or split over two lines, is refused", () => {
	for (const bad of ["The package is **available** from the registry.", "This package is not _published_ anywhere.", "It is `released` on the registry.", "This package is not\npublished."]) {
		assert.match(readmeFileProblems(withParagraph(bad)).join("\n"), PIN_LINE, bad);
	}
});

test("README pin: a fenced registry install line is refused", () => {
	const fenced = README_TEXT.replace("```bash\nnpm ci\n", "```bash\nnpm ci\nnpm install @commertize/cas-verify\n");
	assert.notEqual(fenced, README_TEXT);
	assert.match(readmeFileProblems(fenced).join("\n"), PIN_LINE);
});

// In npm 10.9.4, a folder publish takes the package page from package.json's `readme` key when it has
// one, and otherwise from a README or README.* file (any case, a markdown-like extension first), which
// need not be README.md (it took a `readme.mkd` beside README.md). The pin reads README.md only, so
// every other readme* name and both readme keys are refused, more than npm 10.9.4 reads.
const PKG_JSON = readFileSync(pkgPath, "utf8");
const SOURCE_LINE = /^README source: /m;
function sourceFixture(opts: { pkgJson?: string; extra?: string[]; readme?: "file" | "symlink" | "folder" } = {}) {
	const dir = join(mkdtempSync(join(tmpdir(), "cas-readme-source-")), "verify-ts");
	mkdirSync(dir);
	writeFileSync(join(dir, "package.json"), opts.pkgJson ?? PKG_JSON);
	const readme = opts.readme ?? "file";
	if (readme === "file") writeFileSync(join(dir, "README.md"), README_TEXT);
	if (readme === "folder") mkdirSync(join(dir, "README.md"));
	if (readme === "symlink") {
		writeFileSync(join(dir, "pinned.md"), README_TEXT);
		symlinkSync("pinned.md", join(dir, "README.md"));
	}
	for (const name of opts.extra ?? []) writeFileSync(join(dir, name), "This package is now available on npm.\n");
	return dir;
}
const withKey = (key: string) => JSON.stringify({ ...JSON.parse(PKG_JSON), [key]: "This package is now available on npm.\n" }, null, "\t");

test("README source: a readme or readmeFilename key in package.json is refused (only README.md may supply the page)", () => {
	assert.deepEqual(checkPackageReadme(sourceFixture()), [], "control: README.md alone passes");
	for (const key of ["readme", "readmeFilename", "README", "ReadmeFileName"]) {
		const problems = checkPackageReadme(sourceFixture({ pkgJson: withKey(key) }));
		assert.equal(problems.length, 1, `${key}: ${problems.join(" | ")}`);
		assert.match(problems[0] ?? "", new RegExp(`^README source: package\\.json has a "${key}" key`), key);
	}
});

test("README source: any other readme* entry in the package folder is refused, whatever its case or type", () => {
	for (const name of ["readme.mkd", "README.markdown", "README", "readme.txt", "Readme-old.md"]) {
		const problems = checkPackageReadme(sourceFixture({ extra: [name] }));
		assert.equal(problems.length, 1, `${name}: ${problems.join(" | ")}`);
		assert.match(problems[0] ?? "", new RegExp(`^README source: ${name.replace(".", "\\.")} in the package folder`), name);
	}
	// A folder or a symlink with a readme* name is refused by its name alone.
	const withFolder = sourceFixture();
	mkdirSync(join(withFolder, "readme.d"));
	assert.match(checkPackageReadme(withFolder).join("\n"), /^README source: readme\.d in the package folder/m);
	const withLink = sourceFixture();
	symlinkSync("README.md", join(withLink, "readme.mkd"));
	assert.match(checkPackageReadme(withLink).join("\n"), /^README source: readme\.mkd in the package folder/m);
	// README.md itself must be a regular file: a symlink to the pinned bytes, or a folder, is refused.
	assert.deepEqual(checkPackageReadme(sourceFixture({ readme: "symlink" })), ["README source: README.md is not a regular file (a symlink or a folder is refused)"]);
	assert.match(checkPackageReadme(sourceFixture({ readme: "folder" })).join("\n"), /^README source: README\.md is not a regular file/m);
});

test("README source: a missing or unreadable package.json, or one that is not an object, is refused", () => {
	for (const bad of ["", "not json", "[]", "null", "7"]) {
		assert.match(checkPackageReadme(sourceFixture({ pkgJson: bad })).join("\n"), SOURCE_LINE, JSON.stringify(bad));
	}
	const noManifest = sourceFixture();
	const missing = join(dirname(noManifest), "missing");
	assert.match(checkPackageReadme(missing).join("\n"), /^README source: cannot read /m);
});

test("README source: this package.json has no readme key and the package folder no other readme* file", () => {
	assert.deepEqual(Object.keys(JSON.parse(PKG_JSON)).filter((k) => /^readme(filename)?$/i.test(k)), []);
	const pkgDir = fileURLToPath(new URL("..", import.meta.url));
	assert.deepEqual(readmeSourceProblems(pkgDir), []);
	assert.deepEqual(checkPackageReadme(pkgDir), []);
});

test("README source: only the exact name README.md is exempt; a lowercase readme.md beside it is refused", () => {
	// A case-insensitive file system cannot hold README.md and readme.md together, so the name rule is
	// checked on a list of names. Linux, where the publish workflow runs, can hold both.
	assert.deepEqual(otherReadmeNames(["LICENSE", "README.md", "readme.md", "README.MD", "Readme.md", "dist"]), ["README.MD", "Readme.md", "readme.md"]);
	assert.deepEqual(otherReadmeNames(["README.md", "LICENSE", "NOTICE", "dist", "package.json"]), []);
});

// npm skips prepack when ignore-scripts is set from any source, package.json's publishConfig included
// (measured in npm 10.9.4). prepack cannot refuse a setting that stops it from running, so the check
// the publish workflow runs as its own step limits publishConfig to the keys this package uses.
const PUBLISH_CONFIG_LINE = /^package\.json: publishConfig /m;
const withPublishConfig = (publishConfig: unknown) => JSON.stringify({ ...JSON.parse(PKG_JSON), publishConfig }, null, "\t");

test("package.json check: a publishConfig key other than access is refused (ignore-scripts there skips prepack)", () => {
	assert.deepEqual(checkPackageReadme(sourceFixture({ pkgJson: withPublishConfig({ access: "public" }) })), [], "control: access only passes");
	// JSON.stringify drops a key whose value is undefined, so this package.json has no publishConfig at all.
	assert.equal(Object.hasOwn(JSON.parse(withPublishConfig(undefined)), "publishConfig"), false);
	assert.deepEqual(checkPackageReadme(sourceFixture({ pkgJson: withPublishConfig(undefined) })), [], "no publishConfig passes");
	const keys = ["ignore-scripts", "ignoreScripts", "provenance", "tag", "registry"];
	const refused = keys.map((key) => checkPackageReadme(sourceFixture({ pkgJson: withPublishConfig({ access: "public", [key]: true }) })));
	// One compare over every key, so a failure shows each key's result.
	assert.deepEqual(
		refused.map((problems, i) => `${keys[i]}: ${problems.length} ${PUBLISH_CONFIG_LINE.test(problems.join("\n"))}`),
		keys.map((key) => `${key}: 1 true`),
	);
	for (const bad of ["public", [], null, 7]) {
		assert.match(checkPackageReadme(sourceFixture({ pkgJson: withPublishConfig(bad) })).join("\n"), PUBLISH_CONFIG_LINE, JSON.stringify(bad));
	}
});

test("package: publishConfig holds only access", () => {
	assert.deepEqual(Object.keys(pkg.publishConfig ?? {}), ["access"]);
});

test("README: install section packs from a clone and installs the tarball npm pack writes for this version", () => {
	const readme = README_TEXT;
	assert.equal(readme.split("\n## Install\n").length, 2, "one Install section");
	assert.ok(readme.includes(`\n## Install\n\n${INSTALL_LEAD}\n\n\`\`\`bash\nnpm ci\n`), "the lead-in line, then the commands");
	assert.equal(readme.split(INSTALL_LEAD).length, 2, "the lead-in line, once");
	assert.doesNotMatch(readme, /\b(npm|pnpm|yarn|bun)\s+(i|install|add)\s+(-\S+\s+)*@commertize\/cas-verify\b/);
	assert.ok(readme.includes(`\nnpm pack --workspace ${pkg.name}\n`), "pack command names this package");
	assert.ok(readme.includes(`\nnpm install /path/to/cas-spec/commertize-cas-verify-${pkg.version}.tgz\n`), "tarball name matches this version");
	assert.ok(readme.includes(`with \`import { verify } from "${pkg.name}"\`.`), "import by package name");
	// The section sits before the from-a-clone route.
	assert.ok(readme.indexOf("\n## Install\n") < readme.indexOf("\n## From a clone\n"));
});

// The limits stay, as fine print under a neutral heading; no heading on the page says what the
// package is not or does not do.
const SCOPE_TEXT =
	"It does not resolve registry aliases to wallets, evaluate attestations, validate receipts or verify contract-wallet (ERC-1271) signatures. Those are listed in the spec as later work or as out of scope.";
test("README: the closing section is headed Scope, and no heading is a negative", () => {
	assert.ok(README_TEXT.endsWith(`\n## Scope\n\n${SCOPE_TEXT}\n`), "Scope heading, then the limits sentence, at the end");
	const headings = README_TEXT.split("\n").filter((l) => /^#{1,6}\s/.test(l));
	assert.ok(headings.length >= 4, headings.join("\n"));
	for (const h of headings) assert.doesNotMatch(h, /\bnot\b|n't\b/i, h);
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

test("checkDist: a dist file that still names a .ts path (a build that skipped a rewrite) is refused", () => {
	const { srcDir, distDir } = distFixture(["hex.ts", "index.ts"], ["hex.js", "hex.d.ts", "index.js", "index.d.ts"]);
	writeFileSync(join(distDir, "index.d.ts"), 'export { isAddress } from "./hex.ts";\nexport declare const h: import("./hex.ts").Hex;\n');
	assert.deepEqual(checkDist(srcDir, distDir), ['dist/index.d.ts names "./hex.ts", a .ts path', 'dist/index.d.ts names "./hex.ts", a .ts path']);
	writeFileSync(join(distDir, "index.d.ts"), 'export { isAddress } from "./hex.js";\nexport declare const h: import("./hex.js").Hex;\n');
	assert.deepEqual(checkDist(srcDir, distDir), [], "control: the rewritten file passes");
	writeFileSync(join(distDir, "index.js"), "export { isAddress } from './hex.ts';\n");
	assert.deepEqual(checkDist(srcDir, distDir), ['dist/index.js names "./hex.ts", a .ts path']);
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

// prepack's main block, run as `npm pack` runs it: a copy of the script in a fixture package laid out
// like the repository (LICENSE and NOTICE at the root, the package under packages/verify-ts).
const prepackFile = fileURLToPath(new URL("../scripts/prepack.mjs", import.meta.url));
const checkReadmeFileJs = fileURLToPath(new URL("../scripts/check-readme.mjs", import.meta.url));
function prepackRun(opts: { dist: string[]; legal?: boolean; readme?: string | null; pkgJson?: string; extra?: string[] }) {
	const root = mkdtempSync(join(tmpdir(), "cas-prepack-run-"));
	const pkgDir = join(root, "packages", "verify-ts");
	for (const d of ["scripts", "src", "dist"]) mkdirSync(join(pkgDir, d), { recursive: true });
	copyFileSync(prepackFile, join(pkgDir, "scripts", "prepack.mjs"));
	copyFileSync(checkReadmeFileJs, join(pkgDir, "scripts", "check-readme.mjs"));
	writeFileSync(join(pkgDir, "package.json"), opts.pkgJson ?? PKG_JSON);
	for (const name of opts.extra ?? []) writeFileSync(join(pkgDir, name), "This package is now available on npm.\n");
	if (opts.readme !== null) writeFileSync(join(pkgDir, "README.md"), opts.readme ?? README_TEXT);
	if (opts.legal !== false) {
		writeFileSync(join(root, "LICENSE"), "Apache License\n");
		writeFileSync(join(root, "NOTICE"), "Example NOTICE\n");
	}
	writeFileSync(join(pkgDir, "src", "index.ts"), "");
	for (const f of opts.dist) writeFileSync(join(pkgDir, "dist", f), "");
	const r = spawnSync(process.execPath, [join(pkgDir, "scripts", "prepack.mjs")], { cwd: pkgDir, encoding: "utf8", timeout: 30000 });
	return { status: r.status, stdout: r.stdout, stderr: r.stderr, pkgDir };
}

test("prepack (run): a matching dist exits 0 and writes nothing to stdout (npm pack --json stays JSON)", () => {
	const r = prepackRun({ dist: ["index.js", "index.d.ts"] });
	assert.equal(r.status, 0, r.stderr);
	assert.equal(r.stdout, "");
	assert.match(r.stderr, /^prepack: ok \(README checked; LICENSE, NOTICE copied; dist matches src\)\n$/);
	assert.equal(existsSync(join(r.pkgDir, "LICENSE")), true);
});

test("prepack (run): a README that says whether the package is on npm exits non-zero before anything is copied", () => {
	for (const readme of [README_TEXT.replace(`${INSTALL_LEAD}\n`, `This package is not on npm yet. ${INSTALL_LEAD}\n`), `${README_TEXT}\nNow available on npm.\n`, null]) {
		const r = prepackRun({ dist: ["index.js", "index.d.ts"], readme });
		assert.equal(r.status, 1, String(readme).slice(-40));
		assert.match(r.stderr, /^README/m);
		assert.doesNotMatch(r.stdout + r.stderr, /prepack: ok/);
		assert.equal(existsSync(join(r.pkgDir, "LICENSE")), false, "nothing copied");
	}
});

// check-readme's main block, run as the publish workflow step runs it, in a fixture package folder.
function checkReadmeRun(opts: { readme?: string; pkgJson?: string; extra?: string[] }) {
	const pkgDir = join(mkdtempSync(join(tmpdir(), "cas-readme-run-")), "verify-ts");
	mkdirSync(join(pkgDir, "scripts"), { recursive: true });
	copyFileSync(checkReadmeFileJs, join(pkgDir, "scripts", "check-readme.mjs"));
	writeFileSync(join(pkgDir, "package.json"), opts.pkgJson ?? PKG_JSON);
	for (const name of opts.extra ?? []) writeFileSync(join(pkgDir, name), "This package is now available on npm.\n");
	writeFileSync(join(pkgDir, "README.md"), opts.readme ?? README_TEXT);
	return spawnSync(process.execPath, [join(pkgDir, "scripts", "check-readme.mjs")], { encoding: "utf8", timeout: 30000 });
}

const SOURCE_CASES: [string, { pkgJson?: string; extra?: string[] }][] = [
	["readme key", { pkgJson: withKey("readme") }],
	["readmeFilename key", { pkgJson: withKey("readmeFilename") }],
	["second readme.mkd", { extra: ["readme.mkd"] }],
];

test("check-readme (run): a readme key in package.json or a second readme.mkd exits 1 (the workflow step refuses another page source)", () => {
	const runs = SOURCE_CASES.map(([, opts]) => checkReadmeRun(opts));
	// All three cases in one compare, so a failure shows each case's exit status.
	assert.deepEqual(runs.map((r, i) => `${SOURCE_CASES[i]![0]}: ${r.status}`), SOURCE_CASES.map(([name]) => `${name}: 1`));
	for (const r of runs) {
		assert.match(r.stderr, SOURCE_LINE);
		assert.doesNotMatch(r.stderr, /check-readme: ok/);
	}
});

test("check-readme (run): a publishConfig that sets ignore-scripts exits 1 (the workflow step runs even when prepack would not)", () => {
	const r = checkReadmeRun({ pkgJson: withPublishConfig({ access: "public", "ignore-scripts": true }) });
	assert.equal(r.status, 1, r.stderr);
	assert.match(r.stderr, PUBLISH_CONFIG_LINE);
	assert.doesNotMatch(r.stderr, /check-readme: ok/);
});

test("prepack (run): a readme key in package.json or a second readme.mkd exits non-zero before anything is copied", () => {
	const runs = SOURCE_CASES.map(([, opts]) => prepackRun({ dist: ["index.js", "index.d.ts"], ...opts }));
	assert.deepEqual(runs.map((r, i) => `${SOURCE_CASES[i]![0]}: ${r.status}`), SOURCE_CASES.map(([name]) => `${name}: 1`));
	for (const r of runs) {
		assert.match(r.stderr, SOURCE_LINE);
		assert.doesNotMatch(r.stdout + r.stderr, /prepack: ok/);
		assert.equal(existsSync(join(r.pkgDir, "LICENSE")), false, "nothing copied");
	}
});

test("check-readme (run): exits 0 on this README, 1 on an availability sentence", () => {
	const run = (readme: string) => checkReadmeRun({ readme });
	const ok = run(README_TEXT);
	assert.equal(ok.status, 0, ok.stderr);
	assert.equal(ok.stdout, "");
	const bad = run(`${README_TEXT}\nThis package is not on npm yet.\n`);
	assert.equal(bad.status, 1);
	assert.match(bad.stderr, /states whether the package is available/);
	assert.doesNotMatch(bad.stderr, /check-readme: ok/);
	// The publish workflow's own step runs this file, so the pin binds there too.
	const changed = run(`${README_TEXT}\nA harmless sentence.\n`);
	assert.equal(changed.status, 1);
	assert.match(changed.stderr, PIN_LINE);
	assert.doesNotMatch(changed.stderr, /check-readme: ok/);
});

test("prepack (run): a README with any change exits non-zero on the pin before anything is copied (a hand publish runs prepack)", () => {
	const r = prepackRun({ dist: ["index.js", "index.d.ts"], readme: `${README_TEXT}\nA harmless sentence.\n` });
	assert.equal(r.status, 1);
	assert.match(r.stderr, PIN_LINE);
	assert.doesNotMatch(r.stdout + r.stderr, /prepack: ok/);
	assert.equal(existsSync(join(r.pkgDir, "LICENSE")), false, "nothing copied");
});

test("prepack (run): a stale extra dist file exits non-zero and never prints ok", () => {
	const r = prepackRun({ dist: ["index.js", "index.d.ts", "old.js"] });
	assert.equal(r.status, 1);
	assert.match(r.stderr, /dist\/old\.js has no source in src/);
	assert.match(r.stderr, /dist does not match src \(1 problem\(s\)\)/);
	assert.doesNotMatch(r.stdout + r.stderr, /prepack: ok/);
});

test("prepack (run): a missing dist output exits non-zero", () => {
	const r = prepackRun({ dist: ["index.js"] });
	assert.equal(r.status, 1);
	assert.match(r.stderr, /dist\/index\.d\.ts missing/);
	assert.doesNotMatch(r.stdout + r.stderr, /prepack: ok/);
});

test("prepack (run): a missing LICENSE at the repository root exits non-zero before the dist check", () => {
	const r = prepackRun({ dist: ["index.js", "index.d.ts"], legal: false });
	assert.equal(r.status, 1);
	assert.match(r.stderr, /prepack: LICENSE not found/);
	assert.doesNotMatch(r.stdout + r.stderr, /prepack: ok|dist does not match/);
});

// The wording guard's exemption for the OIDC permission line: one exact line, in one file, nothing else.
const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const wordingFile = join(repoRoot, "scripts", "check-wording.mjs");
// This file is itself scanned by the guard, so the banned word is assembled, never written out.
const W = ["t", "o", "k", "e", "n"].join("");
const EXEMPT_ID_LINE = `      id-${W}: write`;
function wordingRun(tree: Record<string, string>) {
	const root = mkdtempSync(join(tmpdir(), "cas-wording-"));
	mkdirSync(join(root, "scripts"));
	copyFileSync(wordingFile, join(root, "scripts", "check-wording.mjs"));
	for (const [rel, body] of Object.entries(tree)) {
		mkdirSync(dirname(join(root, rel)), { recursive: true });
		writeFileSync(join(root, rel), body);
	}
	const r = spawnSync(process.execPath, [join(root, "scripts", "check-wording.mjs")], { cwd: root, encoding: "utf8", timeout: 30000 });
	return { status: r.status, out: r.stdout + r.stderr };
}
const wf = (...lines: string[]) => ["jobs:", "  publish:", "    permissions:", ...lines, ""].join("\n");

test("check-wording (run): the exact exempt line in publish.yml passes", () => {
	const r = wordingRun({ ".github/workflows/publish.yml": wf(EXEMPT_ID_LINE) });
	assert.equal(r.status, 0, r.out);
	assert.match(r.out, /check-wording: ok \(1 files\)/);
});

test("check-wording (run): another line in publish.yml naming the banned word is red (the exemption is per line, not per file)", () => {
	const r = wordingRun({ ".github/workflows/publish.yml": wf(EXEMPT_ID_LINE, `      # npm ${W}`) });
	assert.equal(r.status, 1, r.out);
	assert.match(r.out, /\.github\/workflows\/publish\.yml:5: phrase/);
	assert.doesNotMatch(r.out, /publish\.yml:4:/);
});

test("check-wording (run): the exempt line with any byte changed is red", () => {
	for (const line of [`${EXEMPT_ID_LINE} # ${W}s`,`${EXEMPT_ID_LINE} `, `\t${EXEMPT_ID_LINE.trim()}`, `${EXEMPT_ID_LINE}\r`]) {
		const r = wordingRun({ ".github/workflows/publish.yml": wf(line) });
		assert.equal(r.status, 1, JSON.stringify(line));
	}
});

test("check-wording (run): the exempt line in any other file is red", () => {
	for (const rel of [".github/workflows/ci.yml", ".github/workflows/publish.yaml", "packages/verify-ts/.github/workflows/publish.yml", "publish.yml"]) {
		const r = wordingRun({ [rel]: wf(EXEMPT_ID_LINE) });
		assert.equal(r.status, 1, rel);
	}
});

test("check-wording: the exemption table is exactly two lines in two files", () => {
	const src = readFileSync(wordingFile, "utf8");
	const start = src.indexOf("const EXEMPT_LINES = new Map([");
	const end = src.indexOf("]);", start);
	assert.ok(start > 0 && end > start, "EXEMPT_LINES table found");
	const body = src.slice(start, end + 3).split("\n");
	assert.equal(body.length, 4, body.join("\n"));
	// The badge-rule entry: one line, and it is a real line of conformance/README.md.
	const badge = /^\t\["conformance\/README\.md", new Set\(\["([^"]+)"\]\)\],$/.exec(body[1]!);
	assert.ok(badge, body[1]);
	assert.ok(readFileSync(join(repoRoot, "conformance", "README.md"), "utf8").split("\n").includes(badge[1]!), "badge line exists");
	assert.equal(body[2], `\t[".github/workflows/publish.yml", new Set(["${EXEMPT_ID_LINE}"])],`);
	// Only one read of the table, and it is an exact per-file, per-line lookup.
	assert.equal(src.split("EXEMPT_LINES").length, 3, "declared once, read once");
	assert.match(src, /^\t\tif \(EXEMPT_LINES\.get\(rel\)\?\.has\(line\)\) return;$/m);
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

// Jobs under `jobs:`, as name -> the job's lines (raw text, no YAML dependency).
function jobs(text: string): Map<string, string> {
	const lines = text.split("\n");
	const start = lines.indexOf("jobs:");
	assert.notEqual(start, -1, "workflow has a `jobs:` line");
	const out = new Map<string, string[]>();
	let cur: string[] | undefined;
	for (const line of lines.slice(start + 1)) {
		if (/^\S/.test(line)) break;
		const m = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(line);
		if (m) out.set(m[1]!, (cur = []));
		else if (line.trim() !== "") {
			assert.ok(cur, `line before the first job: ${line}`);
			cur.push(line);
		}
	}
	return new Map([...out].map(([k, v]) => [k, v.join("\n")]));
}
// Lines matching re, comment lines left out (the header and step comments may name the command).
const count = (text: string, re: RegExp) => text.split("\n").filter((l) => !/^\s*#/.test(l) && re.test(l)).length;

test("publish workflow: main only, release environment, provenance, public access", () => {
	const publish = jobs(workflow).get("publish") ?? "";
	assert.match(publish, /^ {4}if: github\.ref == 'refs\/heads\/main'$/m);
	assert.match(publish, /^ {4}environment: release$/m);
	assert.match(publish, /npm publish --workspace @commertize\/cas-verify --provenance --access public --tag "\$DIST_TAG"/);
	assert.match(workflow, /^permissions:\n {2}contents: read$/m);
});

test("publish workflow: exactly one publishing path (one OIDC grant, one npm publish, both in the gated job)", () => {
	const j = jobs(workflow);
	assert.deepEqual([...j.keys()], ["preconditions", "publish"]);
	const idGrant = new RegExp(`^\\s*id-${W}:`);
	assert.equal(count(workflow, idGrant), 1, "one OIDC permission line in the file");
	assert.equal(count(workflow, /\bnpm\b.*\bpublish\b|\bpublish\b.*--provenance/), 1, "one npm publish in the file");
	assert.equal(count(workflow, /--provenance/), 1);
	const publish = j.get("publish")!;
	assert.equal(count(publish, new RegExp(`^ {6}id-${W}: write$`)), 1, "the grant sits in the publish job's permissions");
	assert.equal(count(publish, /^ {8}run: npm publish /), 1);
	assert.match(publish, /^ {4}needs: preconditions$/m);
	// Job-level permissions replace the top level: the publish job lists exactly these two.
	assert.match(publish, new RegExp(`^ {4}permissions:\\n {6}contents: read\\n {6}id-${W}: write\\n {4}steps:$`, "m"));
	const pre = j.get("preconditions")!;
	assert.doesNotMatch(pre, idGrant);
	assert.doesNotMatch(pre, /publish|environment:/);
	assert.match(pre, /^ {4}if: github\.ref == 'refs\/heads\/main'$/m);
	assert.match(pre, /^ {4}permissions:\n {6}contents: read\n {6}actions: read\n {4}steps:$/m);
});

test("publish workflow: the preconditions job reads settings only (GET), and fails the run before publish", () => {
	const pre = jobs(workflow).get("preconditions")!;
	const apiCalls = pre.split("\n").filter((l) => /\bgh\b/.test(l));
	assert.equal(apiCalls.length, 3, apiCalls.join("\n"));
	for (const l of apiCalls) {
		assert.match(l, /^ {10}gh api "repos\/\$GITHUB_REPOSITORY\/(environments\/release|environments\/release\/deployment-branch-policies\?per_page=100|rules\/branches\/main\?per_page=100)" > "\$d\/[a-z-]+\.json"$/, l);
		assert.doesNotMatch(l, /--method|-X|-f |-F |--field|--input/);
	}
	assert.match(pre, /set -euo pipefail/);
	assert.match(pre, /run: node scripts\/check-release-preconditions\.mjs "\$RUNNER_TEMP\/release-settings"$/m);
});

test("publish workflow: no preconditions failure can be swallowed (no continue-on-error, no step-level if)", () => {
	// continue-on-error (job or step) or a step `if:` lets the preconditions job end in success
	// with the settings wrong, and then publish starts. Key spellings: bare, quoted, any indent.
	const key = (k: string) => new RegExp(`^\\s*(- )?["']?${k}["']?\\s*:`);
	assert.equal(count(workflow, key("continue-on-error")), 0, "no continue-on-error anywhere in the file");
	const pre = jobs(workflow).get("preconditions")!;
	const ifs = pre.split("\n").filter((l) => !/^\s*#/.test(l) && key("if").test(l));
	assert.deepEqual(ifs, ["    if: github.ref == 'refs/heads/main'"], "the job's main-only if is the only if in the job");
	assert.equal(count(pre, /\bcontinue-on-error\b/), 0);
	// The step list is pinned: the check is the last step, and no step is added around it.
	const steps = pre.split("\n").filter((l) => /^ {6}- /.test(l));
	assert.deepEqual(steps, ["      - name: Checkout", "      - name: Setup Node", "      - name: Read release settings", "      - name: Settings match the preconditions"]);
});

test("publish workflow: every action is pinned by full commit SHA", () => {
	const uses = workflow.split("\n").filter((l) => /^\s*(- )?uses:/.test(l));
	assert.ok(uses.length >= 4);
	for (const l of uses) assert.match(l, /uses: [\w.-]+\/[\w.-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$/, l);
});

test("publish workflow: the README check runs as its own step in the publish job, before npm publish", () => {
	const publish = jobs(workflow).get("publish")!;
	const lines = publish.split("\n");
	const step = lines.indexOf("        run: node packages/verify-ts/scripts/check-readme.mjs");
	const pub = lines.findIndex((l) => /^ {8}run: npm publish /.test(l));
	assert.ok(step > 0 && pub > step, "README check before npm publish");
	assert.equal(lines[step - 1], "      - name: Package README says nothing about npm availability");
	assert.equal(count(workflow, /check-readme\.mjs/), 1, "one call in the file");
});

test("publish workflow: the typed version must equal package.json before publishing", () => {
	const check = workflow.indexOf('test "$INPUT_VERSION" = "$v"');
	const publish = workflow.indexOf("npm publish ");
	assert.ok(check > 0 && publish > check, "version check runs before the publish step");
});

test("publish workflow: inputs reach shell steps only through env, never interpolated into run", () => {
	const exprLines = workflow.split("\n").filter((l) => l.includes("${{"));
	// The one other expression: the read-only GITHUB_TOKEN for the preconditions job's API reads.
	const ghLine = "          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}";
	assert.equal(exprLines.filter((l) => l === ghLine).length, 1);
	assert.ok((jobs(workflow).get("preconditions") ?? "").split("\n").includes(ghLine), "only in the preconditions job");
	for (const l of exprLines.filter((l) => l !== ghLine)) assert.match(l, /^ +[A-Z_]+: \$\{\{ inputs\.[a-z_]+ \}\}$/, l);
	assert.equal(exprLines.length, 3);
});
