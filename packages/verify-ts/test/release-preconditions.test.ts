// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Commertize, Inc.
// scripts/check-release-preconditions.mjs: the read-only check the publish workflow runs before the
// job that names the `release` environment. Fixtures are API response shapes (GitHub REST, 2022-11-28).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

type Settings = { environment: unknown; branchPolicies: unknown; rules: unknown };
const scriptUrl = new URL("../../../scripts/check-release-preconditions.mjs", import.meta.url);
const { checkReleasePreconditions, SETTINGS_FILES } = (await import(scriptUrl.href)) as {
	checkReleasePreconditions: (s: Settings) => string[];
	SETTINGS_FILES: Readonly<Record<keyof Settings, string>>;
};

function good() {
	return {
		environment: {
			id: 1,
			name: "release",
			protection_rules: [
				{ id: 2, node_id: "x", type: "required_reviewers", prevent_self_review: false, reviewers: [{ type: "User", reviewer: { login: "owner-account", id: 3 } }] },
			],
			deployment_branch_policy: { protected_branches: false, custom_branch_policies: true },
			// "Allow administrators to bypass configured protection rules", off. The GET response carries it,
			// though GitHub's response schema for the endpoint does not list it.
			can_admins_bypass: false as unknown,
		},
		branchPolicies: { total_count: 1, branch_policies: [{ id: 4, node_id: "y", name: "main", type: "branch" }] },
		rules: [
			{ type: "non_fast_forward", ruleset_source_type: "Repository", ruleset_source: "o/r", ruleset_id: 5 },
			{
				type: "pull_request",
				ruleset_source_type: "Repository",
				ruleset_source: "o/r",
				ruleset_id: 5,
				parameters: {
					required_approving_review_count: 1,
					dismiss_stale_reviews_on_push: true,
					require_code_owner_review: false,
					require_last_push_approval: true,
					required_review_thread_resolution: false,
				} as Record<string, unknown>,
			},
		],
	};
}
type Good = ReturnType<typeof good>;
const check = (edit: (s: Good) => void) => {
	const s = good();
	edit(s);
	return checkReleasePreconditions(s);
};

test("preconditions: the full set passes", () => {
	assert.deepEqual(checkReleasePreconditions(good()), []);
});

test("preconditions: `update` instead of `pull_request` also blocks direct pushes", () => {
	assert.deepEqual(check((s) => (s.rules[1]!.type = "update")), []);
});

test("preconditions: an environment by another name is refused", () => {
	assert.match(check((s) => (s.environment.name = "Release")).join("\n"), /environment is named "Release"/);
});

test("preconditions: no required reviewer (the auto-created, unprotected environment) is refused", () => {
	assert.match(check((s) => (s.environment.protection_rules = [])).join("\n"), /exactly one required-reviewers rule \(found 0\)/);
	const waitOnly = check((s) => (s.environment.protection_rules = [{ id: 9, node_id: "z", type: "wait_timer", wait_timer: 5 } as never]));
	assert.match(waitOnly.join("\n"), /found 0/);
});

test("preconditions: more than one reviewer, or a team, is refused", () => {
	const two = check((s) => s.environment.protection_rules[0]!.reviewers.push({ type: "User", reviewer: { login: "second", id: 7 } }));
	assert.match(two.join("\n"), /exactly one reviewer \(found 2\)/);
	const team = check((s) => (s.environment.protection_rules[0]!.reviewers[0]!.type = "Team"));
	assert.match(team.join("\n"), /reviewer is a Team, not a User/);
	const none = check((s) => (s.environment.protection_rules[0]!.reviewers = []));
	assert.match(none.join("\n"), /exactly one reviewer \(found 0\)/);
});

// The automation account's GitHub user id, written out here (not imported) so a change to the pinned
// constant in the script is red.
const AUTOMATION_ID = 282965967;
const setReviewer = (s: Good, reviewer: unknown) => ((s.environment.protection_rules[0]!.reviewers[0] as { reviewer: unknown }).reviewer = reviewer);

test("preconditions: the automation account as the reviewer is refused, by id whatever its login", () => {
	for (const login of ["any-login", "renamed", "owner-account"]) {
		const r = check((s) => setReviewer(s, { login, id: AUTOMATION_ID }));
		assert.deepEqual(r, ["environment: the reviewer is the automation account; it would approve its own deployment"], login);
	}
	// Neighbouring ids are other accounts.
	assert.deepEqual(check((s) => setReviewer(s, { login: "x", id: AUTOMATION_ID + 1 })), []);
	assert.deepEqual(check((s) => setReviewer(s, { login: "x", id: AUTOMATION_ID - 1 })), []);
});

test("preconditions: a reviewer without a usable numeric id is refused (cannot rule out the automation account)", () => {
	for (const reviewer of [undefined, null, {}, [], { login: "x" }, { id: String(AUTOMATION_ID) }, { id: 0 }, { id: -1 }, { id: 1.5 }, { id: 2 ** 53 }]) {
		const r = check((s) => setReviewer(s, reviewer));
		assert.deepEqual(r, ["environment: the reviewer has no numeric user id; cannot confirm it is not the automation account"], JSON.stringify(reviewer));
	}
});

test("preconditions: deployment branches not limited to a custom list are refused", () => {
	assert.match(check((s) => (s.environment.deployment_branch_policy = null as never)).join("\n"), /deployment branches are not limited/);
	assert.match(
		check((s) => (s.environment.deployment_branch_policy = { protected_branches: true, custom_branch_policies: false })).join("\n"),
		/deployment branches are not limited/,
	);
	// Both switches on is not "custom list only": each switch is checked on its own.
	assert.match(
		check((s) => (s.environment.deployment_branch_policy = { protected_branches: true, custom_branch_policies: true })).join("\n"),
		/deployment branches are not limited/,
	);
});

test("preconditions: two required-reviewers rules are refused, even with one user each", () => {
	const r = check((s) => s.environment.protection_rules.push({ ...s.environment.protection_rules[0]!, id: 6 }));
	assert.match(r.join("\n"), /exactly one required-reviewers rule \(found 2\)/);
});

test("preconditions: a non-object entry among otherwise good rules is refused", () => {
	const r = check((s) => (s.rules as unknown[]).push(null));
	assert.deepEqual(r, ["rules on main: an entry is not an object"]);
});

test("preconditions: a branch list other than exactly `main` is refused", () => {
	assert.match(check((s) => (s.branchPolicies.branch_policies[0]!.name = "*")).join("\n"), /exactly one deployment branch, `main`/);
	assert.match(check((s) => (s.branchPolicies.branch_policies[0]!.name = "main*")).join("\n"), /`main`/);
	assert.match(check((s) => (s.branchPolicies.branch_policies[0]!.type = "tag")).join("\n"), /`main`/);
	const two = check((s) => {
		s.branchPolicies.branch_policies.push({ id: 8, node_id: "w", name: "dev", type: "branch" });
		s.branchPolicies.total_count = 2;
	});
	assert.match(two.join("\n"), /`main`/);
	// A count that disagrees with the list (a truncated page) is refused, not trusted.
	assert.match(check((s) => (s.branchPolicies.total_count = 2)).join("\n"), /`main`/);
});

test("preconditions: main without a force-push rule, or without a direct-push rule, is refused", () => {
	assert.match(check((s) => s.rules.shift()).join("\n"), /force pushes \(non_fast_forward\)/);
	assert.match(check((s) => s.rules.pop()).join("\n"), /direct pushes \(pull_request or update\)/);
	assert.equal(check((s) => (s.rules = [])).length, 2);
});

const ZERO_APPROVALS = "rules on main: the pull_request rule needs no approving review (required_approving_review_count must be 1 or more)";
const prParams = (s: Good) => (s.rules[1] as { parameters: unknown }).parameters as Record<string, unknown>;

test("preconditions: a pull_request rule that needs no approving review is refused", () => {
	assert.deepEqual(check((s) => (prParams(s).required_approving_review_count = 0)), [ZERO_APPROVALS]);
	for (const bad of [undefined, null, "1", 1.5, -1, 2 ** 53, true]) {
		assert.deepEqual(check((s) => (prParams(s).required_approving_review_count = bad)), [ZERO_APPROVALS], String(bad));
	}
	assert.deepEqual(check((s) => delete (s.rules[1] as { parameters?: unknown }).parameters), [ZERO_APPROVALS]);
	assert.deepEqual(check((s) => ((s.rules[1] as { parameters: unknown }).parameters = null)), [ZERO_APPROVALS]);
	assert.deepEqual(check((s) => ((s.rules[1] as { parameters: unknown }).parameters = [1])), [ZERO_APPROVALS]);
	assert.deepEqual(check((s) => (prParams(s).required_approving_review_count = 2)), []);
});

test("preconditions: with two pull_request rules, one that needs an approving review is enough", () => {
	const r = check((s) => {
		s.rules.push({ ...s.rules[1]!, ruleset_id: 6, parameters: { required_approving_review_count: 0 } });
	});
	assert.deepEqual(r, []);
	const both0 = check((s) => {
		prParams(s).required_approving_review_count = 0;
		s.rules.push({ ...s.rules[1]!, ruleset_id: 6, parameters: { required_approving_review_count: 0 } });
	});
	assert.deepEqual(both0, [ZERO_APPROVALS]);
});

test("preconditions: an `update` rule blocks direct pushes even beside a zero-approval pull_request rule", () => {
	const r = check((s) => {
		prParams(s).required_approving_review_count = 0;
		s.rules.push({ type: "update", ruleset_source_type: "Repository", ruleset_source: "o/r", ruleset_id: 5 } as never);
	});
	assert.deepEqual(r, []);
});

const STALE_APPROVAL =
	"rules on main: an approving review on the pull_request rule survives a later push or can come from the account that pushed last (dismiss_stale_reviews_on_push and require_last_push_approval must both be true on the same rule)";

test("preconditions: a pull_request rule without both fresh-approval switches is refused", () => {
	const set = (s: Good, dismiss: unknown, lastPush: unknown) => {
		prParams(s).dismiss_stale_reviews_on_push = dismiss;
		prParams(s).require_last_push_approval = lastPush;
	};
	// GitHub's defaults: both off.
	assert.deepEqual(check((s) => set(s, false, false)), [STALE_APPROVAL]);
	assert.deepEqual(
		check((s) => {
			delete prParams(s).dismiss_stale_reviews_on_push;
			delete prParams(s).require_last_push_approval;
		}),
		[STALE_APPROVAL],
	);
	// Only the boolean true counts, never a truthy stand-in, even with the other switch on.
	for (const bad of ["true", 1, {}, [], null, undefined]) {
		assert.deepEqual(check((s) => set(s, bad, true)), [STALE_APPROVAL], `dismiss ${JSON.stringify(bad)}`);
		assert.deepEqual(check((s) => set(s, true, bad)), [STALE_APPROVAL], `last push ${JSON.stringify(bad)}`);
	}
	// Dismiss-stale alone: an account can push to another account's pull request and then approve
	// its own push. Last-push alone: whether an approval given before a later push still counts is
	// GitHub's reading, not this check's. Both switches are required.
	assert.deepEqual(check((s) => set(s, true, false)), [STALE_APPROVAL]);
	assert.deepEqual(check((s) => set(s, false, true)), [STALE_APPROVAL]);
	assert.deepEqual(check((s) => set(s, true, true)), []);
	// Zero approvals is still its own refusal, whatever the switches say.
	assert.deepEqual(check((s) => (prParams(s).required_approving_review_count = 0)), [ZERO_APPROVALS]);
});

test("preconditions: the approving review and both fresh-approval switches must be on the same pull_request rule", () => {
	const split = check((s) => {
		prParams(s).dismiss_stale_reviews_on_push = false;
		prParams(s).require_last_push_approval = false;
		s.rules.push({
			...s.rules[1]!,
			ruleset_id: 6,
			parameters: { required_approving_review_count: 0, dismiss_stale_reviews_on_push: true, require_last_push_approval: true },
		});
	});
	assert.deepEqual(split, [STALE_APPROVAL]);
	const oneWhole = check((s) => {
		prParams(s).dismiss_stale_reviews_on_push = false;
		prParams(s).require_last_push_approval = false;
		s.rules.push({
			...s.rules[1]!,
			ruleset_id: 6,
			parameters: { required_approving_review_count: 1, dismiss_stale_reviews_on_push: true, require_last_push_approval: true },
		});
	});
	assert.deepEqual(oneWhole, []);
	// Two approving rules, one switch each: no single rule has both.
	const oneEach = check((s) => {
		prParams(s).dismiss_stale_reviews_on_push = true;
		prParams(s).require_last_push_approval = false;
		s.rules.push({ ...s.rules[1]!, ruleset_id: 6, parameters: { required_approving_review_count: 1, dismiss_stale_reviews_on_push: false, require_last_push_approval: true } });
	});
	assert.deepEqual(oneEach, [STALE_APPROVAL]);
});

test("preconditions: an `update` rule still passes beside a pull_request rule whose approvals survive a push", () => {
	const r = check((s) => {
		prParams(s).dismiss_stale_reviews_on_push = false;
		prParams(s).require_last_push_approval = false;
		s.rules.push({ type: "update", ruleset_source_type: "Repository", ruleset_source: "o/r", ruleset_id: 5 } as never);
	});
	assert.deepEqual(r, []);
});

test("preconditions: the admin-bypass switch must read exactly false; on, absent or any other value is refused", () => {
	const msg = /environment: administrators can bypass the protection rules, or the switch is not readable \(can_admins_bypass must be false\)/;
	for (const v of [true, "false", 0, null, undefined, "", {}]) {
		const r = check((s) => (s.environment.can_admins_bypass = v));
		assert.match(r.join("\n"), msg, JSON.stringify(v) ?? "undefined");
		assert.equal(r.length, 1, `${JSON.stringify(v) ?? "undefined"}: only this problem`);
	}
	const absent = check((s) => delete (s.environment as { can_admins_bypass?: unknown }).can_admins_bypass);
	assert.equal(absent.length, 1);
	assert.match(absent[0]!, msg);
	assert.deepEqual(check((s) => (s.environment.can_admins_bypass = false)), [], "control: false passes");
});

test("preconditions: a full page of rules (100) is refused as possibly truncated", () => {
	const r = check((s) => {
		while (s.rules.length < 100) s.rules.push({ type: "deletion" } as never);
	});
	assert.match(r.join("\n"), /100 rules/);
});

test("preconditions: unexpected shapes fail closed, never throw and never pass", () => {
	for (const bad of [null, undefined, 7, "x", [], {}]) {
		const r = checkReleasePreconditions({ environment: bad, branchPolicies: bad, rules: bad });
		assert.ok(r.length >= 3, JSON.stringify(bad));
	}
	assert.ok(check((s) => ((s.environment as { protection_rules: unknown }).protection_rules = "x")).length > 0);
	assert.ok(check((s) => ((s.branchPolicies as { branch_policies: unknown }).branch_policies = {})).length > 0);
	assert.ok(check((s) => ((s.rules as unknown[])[0] = null)).length > 0);
});

function run(files: Partial<Record<keyof Settings, string>>) {
	const dir = mkdtempSync(join(tmpdir(), "cas-release-"));
	for (const [k, body] of Object.entries(files)) writeFileSync(join(dir, SETTINGS_FILES[k as keyof Settings]), body);
	const r = spawnSync(process.execPath, [fileURLToPath(scriptUrl), dir], { encoding: "utf8", timeout: 30000 });
	return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}
const asFiles = (s: Settings) => ({
	environment: JSON.stringify(s.environment),
	branchPolicies: JSON.stringify(s.branchPolicies),
	rules: JSON.stringify(s.rules),
});

test("preconditions (run): the full set exits 0 with one ok line", () => {
	const r = run(asFiles(good()));
	assert.equal(r.status, 0, r.stderr);
	assert.equal(r.stdout, "check-release-preconditions: ok\n");
});

test("preconditions (run): a failed check exits 1 and names the problem", () => {
	const s = good();
	s.environment.protection_rules = [];
	const r = run(asFiles(s));
	assert.equal(r.status, 1);
	assert.match(r.stderr, /required-reviewers/);
	assert.doesNotMatch(r.stdout + r.stderr, /: ok/);
});

test("preconditions (run): a missing or unreadable settings file exits 1", () => {
	const { rules: _rules, ...noRules } = asFiles(good());
	const missing = run(noRules);
	assert.equal(missing.status, 1);
	assert.match(missing.stderr, /rules\.json/);
	const garbled = run({ ...asFiles(good()), rules: "{not json" });
	assert.equal(garbled.status, 1);
	const noArg = spawnSync(process.execPath, [fileURLToPath(scriptUrl)], { encoding: "utf8", timeout: 30000 });
	assert.equal(noArg.status, 1);
	assert.match(noArg.stderr, /usage/);
});

test("preconditions (run): the admin-bypass switch on exits 1", () => {
	const s = good();
	s.environment.can_admins_bypass = true;
	const r = run(asFiles(s));
	assert.equal(r.status, 1);
	assert.match(r.stderr, /can_admins_bypass must be false/);
	assert.doesNotMatch(r.stdout + r.stderr, /: ok/);
});

test("preconditions (run): a pull_request rule with dismiss-stale alone exits 1", () => {
	const s = good();
	prParams(s).dismiss_stale_reviews_on_push = true;
	prParams(s).require_last_push_approval = false;
	const r = run(asFiles(s));
	assert.equal(r.status, 1);
	assert.match(r.stderr, /survives a later push/);
	assert.doesNotMatch(r.stdout + r.stderr, /: ok/);
});
