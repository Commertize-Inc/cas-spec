// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Commertize, Inc.

// Runs after tsc in `npm run build` (package.json "build"). The sources import each other as "./hex.ts", so
// that node can run them with type stripping. tsc's rewriteRelativeImportExtensions turns those into
// "./hex.js" in the emitted .js files, but leaves "./hex.ts" in the emitted .d.ts files (TypeScript 5.9.3).
// TypeScript 5.0 and later resolve that, older versions do not, and no other tool needs to. This step
// rewrites every relative ".ts" specifier in dist/*.d.ts to ".js", the file that ships beside it, so the
// shipped declarations name the shipped files.
// Fails closed: a relative specifier that still ends in .ts, .mts or .cts after the rewrite, or one whose
// rewritten target is not in dist, is a problem; the build exits non-zero and nothing is packed.
import { readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

// A relative specifier after `from`, `import(` or a bare `import`, ending in .ts, .mts or .cts (never .d.ts).
const SPECIFIER = /(\bfrom\s*|\bimport\s*\(\s*|\bimport\s+)(["'])(\.\.?\/[^"'\r\n]*?)(?<!\.d)\.([mc]?)ts\2/g;
// Any quoted relative path that ends in a TypeScript source extension, wherever it sits.
const LEFTOVER = /(["'])(\.\.?\/[^"'\r\n]*\.[mc]?ts)\1/g;
// Any quoted relative specifier after `from`, `import(` or a bare `import`, for the target check.
const RELATIVE = /(?:\bfrom\s*|\bimport\s*\(\s*|\bimport\s+)(["'])(\.\.?\/[^"'\r\n]*)\1/g;

/** The text with every relative .ts/.mts/.cts specifier rewritten to .js/.mjs/.cjs. */
export function rewriteSpecifiers(text) {
	return text.replace(SPECIFIER, (_m, lead, q, path, x) => `${lead}${q}${path}.${x}js${q}`);
}

/** Relative TypeScript-extension paths still quoted in the text. */
export function leftoverSpecifiers(text) {
	return [...text.matchAll(LEFTOVER)].map((m) => m[2]);
}

/**
 * Rewrites dist/*.d.ts in place. Returns the problems, one line each; an empty list means every
 * declaration file names only .js files that exist in dist.
 */
export function rewriteDist(distDir) {
	const problems = [];
	const names = readdirSync(distDir)
		.filter((n) => n.endsWith(".d.ts"))
		.sort();
	if (names.length === 0) return [`no .d.ts files in ${distDir}`];
	for (const name of names) {
		const p = join(distDir, name);
		if (!statSync(p).isFile()) {
			problems.push(`dist/${name} is not a file`);
			continue;
		}
		const before = readFileSync(p, "utf8");
		const after = rewriteSpecifiers(before);
		if (after !== before) writeFileSync(p, after);
		for (const left of leftoverSpecifiers(after)) problems.push(`dist/${name} still names "${left}"`);
		for (const m of after.matchAll(RELATIVE)) {
			const target = resolve(distDir, m[2]);
			if (dirname(target) !== resolve(distDir)) problems.push(`dist/${name} names "${m[2]}", outside dist`);
			else if (!/\.[mc]?js$/.test(m[2])) problems.push(`dist/${name} names "${m[2]}", not a .js file`);
			else {
				let ok = false;
				try {
					ok = statSync(target).isFile();
				} catch {
					ok = false;
				}
				if (!ok) problems.push(`dist/${name} names "${m[2]}", which is not in dist`);
			}
		}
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
	const dir = process.argv[2];
	if (!dir) {
		console.error("usage: node scripts/dts-specifiers.mjs <dist dir>");
		process.exit(1);
	}
	let problems;
	try {
		problems = rewriteDist(dir);
	} catch (e) {
		problems = [`dts-specifiers: ${e.message}`];
	}
	if (problems.length) {
		console.error(problems.join("\n"));
		console.error(`dts-specifiers: ${problems.length} problem(s); the declaration files do not name the shipped .js files`);
		process.exit(1);
	}
}
