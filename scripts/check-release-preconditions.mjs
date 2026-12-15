// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Commertize, Inc.

// Read-only check of the repository settings the publish workflow depends on, run by its
// `preconditions` job before the job that names the `release` environment starts.
// Usage: node scripts/check-release-preconditions.mjs <dir>
//   <dir> holds three GitHub REST responses (API version 2022-11-28), fetched with GET only:
//     environment.json      GET repos/{repo}/environments/release
//     branch-policies.json  GET repos/{repo}/environments/release/deployment-branch-policies?per_page=100
//     rules.json            GET repos/{repo}/rules/branches/main?per_page=100
// Passes only when: the `release` environment has exactly one required-reviewers rule naming exactly
// one user, and that user is not the automation account that commits to this repository (matched by
// numeric user id, which survives a rename); its admin-bypass switch reads false (`can_admins_bypass`,
// a field the GET response carries although GitHub's response schema for it does not list it; if the
// field is missing, the check fails); its deployment branches are a custom list that is exactly
// the branch `main`; and the rules in force on main block force pushes (non_fast_forward) and direct
// pushes (update, or a pull_request rule whose required_approving_review_count is 1 or more and
// which sets both dismiss_stale_reviews_on_push and require_last_push_approval, so an approval does
// not survive a later push and cannot come from the account that pushed last).
// What it does not check: that the reviewer is the repository owner's own account (the API returns
// the reviewer's login and id, but no account is pinned here, so that stays a check by hand). What it
// cannot see: ruleset bypass actors and npm's trusted-publisher settings. Those stay owner checks (see
// the header of .github/workflows/publish.yml). Like any check in a workflow file, it binds only a run of
// the file as committed on main.
// Fails closed: a missing file, unparsable JSON or an unexpected shape is a problem, never a pass.
import { readFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const SETTINGS_FILES = Object.freeze({
	environment: "environment.json",
	branchPolicies: "branch-policies.json",
	rules: "rules.json",
});

// GitHub user id of the automation account that commits and opens pull requests in this repository
// (public data: GET users/{login}). It must never be the release reviewer: it would approve its own
// deployment.
export const AUTOMATION_ACCOUNT_ID = 282965967;

const isObj = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
const isCount = (v) => Number.isSafeInteger(v) && v >= 1;

/** Problems with the release settings, one line each. An empty list means every checked precondition holds. */
export function checkReleasePreconditions({ environment, branchPolicies, rules }) {
	const problems = [];

	if (!isObj(environment)) {
		problems.push("environment: not an object (does the `release` environment exist?)");
	} else {
		if (environment.name !== "release") problems.push(`environment is named ${JSON.stringify(environment.name)}, expected "release"`);
		const pr = Array.isArray(environment.protection_rules) ? environment.protection_rules : null;
		if (!pr) problems.push("environment: protection_rules is not a list");
		const rr = (pr ?? []).filter((r) => isObj(r) && r.type === "required_reviewers");
		if (rr.length !== 1) {
			problems.push(`environment: expected exactly one required-reviewers rule (found ${rr.length})`);
		} else {
			const reviewers = Array.isArray(rr[0].reviewers) ? rr[0].reviewers : [];
			if (reviewers.length !== 1) problems.push(`environment: expected exactly one reviewer (found ${reviewers.length})`);
			else if (!isObj(reviewers[0]) || reviewers[0].type !== "User") {
				problems.push(`environment: the reviewer is a ${isObj(reviewers[0]) ? reviewers[0].type : "non-object"}, not a User`);
			} else {
				const id = isObj(reviewers[0].reviewer) ? reviewers[0].reviewer.id : undefined;
				if (!Number.isSafeInteger(id) || id < 1) {
					problems.push("environment: the reviewer has no numeric user id; cannot confirm it is not the automation account");
				} else if (id === AUTOMATION_ACCOUNT_ID) {
					problems.push("environment: the reviewer is the automation account; it would approve its own deployment");
				}
			}
		}
		// "Allow administrators to bypass configured protection rules". Only an exact false passes: true, a
		// missing field (GitHub could stop returning it) or any other value is a problem.
		if (environment.can_admins_bypass !== false) {
			problems.push("environment: administrators can bypass the protection rules, or the switch is not readable (can_admins_bypass must be false)");
		}
		const dbp = environment.deployment_branch_policy;
		if (!isObj(dbp) || dbp.custom_branch_policies !== true || dbp.protected_branches !== false) {
			problems.push("environment: deployment branches are not limited to a custom list (expected custom_branch_policies true, protected_branches false)");
		}
	}

	const list = isObj(branchPolicies) && Array.isArray(branchPolicies.branch_policies) ? branchPolicies.branch_policies : null;
	const only = list?.length === 1 && branchPolicies.total_count === 1 ? list[0] : null;
	if (!(isObj(only) && only.name === "main" && only.type === "branch")) {
		problems.push(`deployment branch policies: expected exactly one deployment branch, \`main\` (got ${JSON.stringify(list?.map((p) => (isObj(p) ? `${p.type}:${p.name}` : p)) ?? branchPolicies)})`);
	}

	if (!Array.isArray(rules)) {
		problems.push("rules on main: not a list");
		problems.push("rules on main: cannot confirm force pushes or direct pushes are blocked");
	} else {
		if (rules.length >= 100) problems.push(`rules on main: ${rules.length} rules is a full page; refusing a possibly truncated list`);
		const types = new Set(rules.filter(isObj).map((r) => r.type));
		if (rules.some((r) => !isObj(r))) problems.push("rules on main: an entry is not an object");
		if (!types.has("non_fast_forward")) problems.push("rules on main: nothing blocks force pushes (non_fast_forward)");
		if (!types.has("pull_request") && !types.has("update")) problems.push("rules on main: nothing blocks direct pushes (pull_request or update)");
		else if (!types.has("update")) {
			// A pull_request rule that needs zero approvals lets an account merge its own pull request.
			const approving = rules.filter((r) => isObj(r) && r.type === "pull_request" && isObj(r.parameters) && isCount(r.parameters.required_approving_review_count));
			// An approval that survives a later push lets an account approved once push another change
			// onto the same pull request and merge it (dismiss_stale_reviews_on_push closes that). An
			// account that pushes to another account's pull request can then approve its own push
			// (require_last_push_approval closes that). Both switches must be on the same rule.
			const fresh = approving.filter((r) => r.parameters.dismiss_stale_reviews_on_push === true && r.parameters.require_last_push_approval === true);
			if (approving.length === 0) problems.push("rules on main: the pull_request rule needs no approving review (required_approving_review_count must be 1 or more)");
			else if (fresh.length === 0) {
				problems.push(
					"rules on main: an approving review on the pull_request rule survives a later push or can come from the account that pushed last (dismiss_stale_reviews_on_push and require_last_push_approval must both be true on the same rule)",
				);
			}
		}
	}
	return problems;
}

/** Reads the three files from dir. Throws on a missing file or bad JSON, naming the file. */
export function readSettings(dir) {
	const out = {};
	for (const [key, file] of Object.entries(SETTINGS_FILES)) {
		const p = join(dir, file);
		try {
			out[key] = JSON.parse(readFileSync(p, "utf8"));
		} catch (e) {
			throw new Error(`check-release-preconditions: cannot read ${p}: ${e.message}`);
		}
	}
	return out;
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
		console.error("usage: node scripts/check-release-preconditions.mjs <dir with environment.json, branch-policies.json, rules.json>");
		process.exit(1);
	}
	let problems;
	try {
		problems = checkReleasePreconditions(readSettings(dir));
	} catch (e) {
		problems = [e.message];
	}
	if (problems.length) {
		console.error(problems.join("\n"));
		console.error(`check-release-preconditions: ${problems.length} problem(s); the publish job will not start`);
		process.exit(1);
	}
	console.log("check-release-preconditions: ok");
}
