// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Commertize, Inc.

// Wording guard for everything this repository publishes (adapted from Commertize-Inc/agent-kit).
// 1. Phrases a public reader must never see from us.
// 2. Spec-only terms: CAS carries no fee, price, value or rating concepts.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const ROOT = new URL("..", import.meta.url).pathname;
const SKIP_DIRS = new Set(["node_modules", "dist", ".git", "__pycache__", ".pytest_cache", "build", ".venv"]);
const SKIP_FILES = new Set(["LICENSE", "pnpm-lock.yaml", "package-lock.json", "check-wording.mjs"]);
const TEXT = /\.(md|json|ts|mjs|js|py|toml|ya?ml|txt|sh)$/;

const PHRASES = [
	/coming soon/i,
	/verified by commertize/i,
	/commertize[- ]verified/i,
	/\bcertified\b/i,
	/\bcertification\b/i,
	/tamper[- ]?(evident|proof)/i,
	/\bguarantee[sd]?\b/i,
	// Agent Kit additions (2026-10-26): no performance or capital-raising language,
	// and no model/framework vendor names in kit copy (other restricted names: private pre-push check).
	/\byields?\b/i,
	/\bapy\b/i,
	/\bapr\b/i,
	/token launch/i,
	/\braise[sd]?\b/i,
	/\braising\b/i,
	/\breturns? (on|of)\b/i,
	/\b(annual|expected|projected|target|historical|high|strong) returns?\b/i,
	/passive income/i,
	/\b(openai|anthropic|claude|chatgpt|gpt-?\d|gemini|mistral|llama|langchain|langgraph|crewai|autogen|llamaindex|vercel ai)\b/i,
	// CAS spec repository additions: a credential is never called a token, coin or NFT, and it is not an endorsement.
	/\b(nfts?|coins?|tokens?|tokenized|tokenization)\b/i,
	/\b(approved|vetted|trusted) by commertize\b/i,
];
const SPEC_TERMS = /\b(fees?|pric(e|es|ing)|payouts?|royalt(y|ies)|stak(e|ing)|rewards?|points|yields?|returns|accredit(ed|ation)|rankings?|ratings?|scores?|apy|apr)\b/i;

// Exact lines allowed to name a banned phrase because they ban it (badge rule), or because the word is
// a fixed GitHub Actions key, not the concept (the OIDC permission npm provenance needs).
// The whole line must match byte for byte; any edit to it re-arms the guard.
const EXEMPT_LINES = new Map([
	["conformance/README.md", new Set(["- The badge text MUST read 'CAS-1 Conformant (verifier) · cas-1.0-verifier' or the issuer equivalent, and MUST NOT include 'certified', 'approved', 'verified by Commertize' or the Commertize logo."])],
	[".github/workflows/publish.yml", new Set(["      id-token: write"])],
	[".github/workflows/publish-py.yml", new Set(["      id-token: write"])],
]);

const files = [];
const walk = (dir) => {
	for (const name of readdirSync(dir)) {
		if (SKIP_DIRS.has(name)) continue;
		const p = join(dir, name);
		if (statSync(p).isDirectory()) walk(p);
		else if (TEXT.test(name) && !SKIP_FILES.has(name)) files.push(p);
	}
};
walk(ROOT);

const problems = [];
for (const f of files) {
	const rel = relative(ROOT, f);
	const lines = readFileSync(f, "utf8").split("\n");
	const isPy = rel.endsWith(".py");
	let inTriple = null; // the triple quote (""" or ''') a .py line starts inside, or null
	lines.forEach((line, i) => {
		const startsInTriple = inTriple !== null;
		if (isPy) for (const m of line.matchAll(/"""|'''/g)) inTriple = inTriple === null ? m[0] : inTriple === m[0] ? null : inTriple;
		if (EXEMPT_LINES.get(rel)?.has(line)) return;
		// The Python keyword that opens a raise statement is not the concept. Only that one leading keyword is
		// dropped, only in .py code (never inside a triple-quoted string), and only when the rest has the shape of a
		// raise statement: bare, or a name or dotted name followed by a call, the line end, or `from`. The rest of
		// the line (its message) is still checked.
		const RAISE_STMT = /^(\s*)raise(?=\s*$|\s+[A-Za-z_][\w.]*\s*(\(|$|\s+from\b))/;
		const phraseLine = isPy && !startsInTriple ? line.replace(RAISE_STMT, "$1") : line;
		for (const re of PHRASES) if (re.test(phraseLine)) problems.push(`${rel}:${i + 1}: phrase ${re}`);
		// The Solidity keyword in an interface signature ("function f() view returns (bool)") is not the concept.
		const specLine = /^\s*function \w+\(/.test(line) ? line.replace(/\breturns \(/g, "(") : line;
		if ((rel.startsWith("spec/") || rel.startsWith("conformance/")) && SPEC_TERMS.test(specLine)) problems.push(`${rel}:${i + 1}: spec term "${line.match(SPEC_TERMS)[0]}"`);
	});
}
if (problems.length) {
	console.error(problems.join("\n"));
	console.error(`check-wording: ${problems.length} problem(s) in ${files.length} files`);
	process.exit(1);
}
console.log(`check-wording: ok (${files.length} files)`);
