// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Commertize, Inc.

// Runs on `npm pack` and on an `npm publish` of the package folder, after `npm run build`
// (package.json "prepack"). It does not run when ignore-scripts is set from any source (flag, .npmrc,
// environment or publishConfig; measured in npm 10.9.4) or when a prebuilt tarball is published; see
// scripts/check-readme.mjs.
// 1. Refuses any npm page source other than README.md (a readme key in package.json, another readme*
//    entry, a README.md that is not a regular file), and a README.md that is not the pinned bytes or
//    says whether the package is on npm (scripts/check-readme.mjs, checkPackageReadme).
// 2. Copies the repository's LICENSE and NOTICE into the package folder, so the tarball carries the
//    licence text. The copies are generated (gitignored); the repository root stays the one source.
// 3. Refuses a dist that does not match src: every src/*.ts has dist/*.js and dist/*.d.ts, no
//    dist file is left over from an older build, and no dist file names a .ts path.
// Fails closed: any problem exits non-zero, which stops the pack or the publish it runs in.
import { copyFileSync, existsSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { checkPackageReadme } from "./check-readme.mjs";

export const LEGAL_FILES = Object.freeze(["LICENSE", "NOTICE"]);

/** Copy LICENSE and NOTICE from repoRoot into pkgDir. Checks every source first; copies nothing on a problem. */
export function copyLegal(repoRoot, pkgDir) {
	for (const f of LEGAL_FILES) {
		const p = join(repoRoot, f);
		if (!existsSync(p) || !statSync(p).isFile()) throw new Error(`prepack: ${f} not found at ${p}`);
		if (statSync(p).size === 0) throw new Error(`prepack: ${f} at ${p} is empty`);
	}
	for (const f of LEGAL_FILES) {
		const from = join(repoRoot, f);
		const to = join(pkgDir, f);
		copyFileSync(from, to);
		if (!readFileSync(from).equals(readFileSync(to))) throw new Error(`prepack: ${f} copy differs from ${from}`);
	}
	return [...LEGAL_FILES];
}

/** Problems with dist compared to src, as "dist/<file> ..." lines. An empty list means dist matches. */
export function checkDist(srcDir, distDir) {
	const problems = [];
	const list = (dir, label) => {
		const names = [];
		for (const name of readdirSync(dir).sort()) {
			if (statSync(join(dir, name)).isDirectory()) problems.push(`${label}/${name} is a folder`);
			else names.push(name);
		}
		return names;
	};
	const stems = list(srcDir, "src")
		.filter((n) => n.endsWith(".ts") && !n.endsWith(".d.ts"))
		.map((n) => n.slice(0, -3));
	if (stems.length === 0) return ["src has no .ts files"];
	if (!existsSync(distDir)) return ["dist missing"];
	const dist = new Set(list(distDir, "dist"));
	const expected = new Set(stems.flatMap((s) => [`${s}.js`, `${s}.d.ts`]));
	for (const e of [...expected].sort()) if (!dist.has(e)) problems.push(`dist/${e} missing`);
	for (const d of [...dist].sort()) if (!expected.has(d)) problems.push(`dist/${d} has no source in src`);
	// tsc rewrites "./x.ts" to "./x.js" in the .js files, and the build's second step does it in the .d.ts files
	// (scripts/dts-specifiers.mjs). A dist file that still names a .ts path comes from a build that skipped one.
	for (const d of [...dist].sort()) {
		if (!expected.has(d)) continue;
		for (const m of readFileSync(join(distDir, d), "utf8").matchAll(/(["'])(\.\.?\/[^"'\r\n]*\.[mc]?ts)\1/g)) problems.push(`dist/${d} names "${m[2]}", a .ts path`);
	}
	return problems;
}

const isMain = (() => {
	try {
		return !!process.argv[1] && pathToFileURL(realpathSync(process.argv[1])).href === pathToFileURL(realpathSync(fileURLToPath(import.meta.url))).href;
	} catch {
		return false;
	}
})();
if (isMain) {
	const pkgDir = join(dirname(fileURLToPath(import.meta.url)), "..");
	const repoRoot = join(pkgDir, "..", "..");
	const readme = checkPackageReadme(pkgDir);
	if (readme.length) {
		console.error(readme.join("\n"));
		console.error(`prepack: the README must not say whether the package is on npm (${readme.length} problem(s))`);
		process.exit(1);
	}
	try {
		copyLegal(repoRoot, pkgDir);
	} catch (e) {
		console.error(e.message);
		process.exit(1);
	}
	const problems = checkDist(join(pkgDir, "src"), join(pkgDir, "dist"));
	if (problems.length) {
		console.error(problems.join("\n"));
		console.error(`prepack: dist does not match src (${problems.length} problem(s)); remove dist and pack again`);
		process.exit(1);
	}
	// stderr, not stdout: `npm pack --json` and `npm publish --json` print their JSON on stdout.
	console.error(`prepack: ok (README checked; ${LEGAL_FILES.join(", ")} copied; dist matches src)`);
}
