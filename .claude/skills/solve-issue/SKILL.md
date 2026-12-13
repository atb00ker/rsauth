---
name: solve-issue
description: Take one GitHub issue of RSAuth from reading to a merged pull request (branch, plan, build, checks, changelog, PR, CI, merge, issue comment). Use when asked to solve, fix, implement, or work on an issue, or to pick the next issue.
argument-hint: "<issue number>"
---

# Solve an Issue

The owner's workflow for one issue, end to end. The rules behind it are in `.claude/rules/owner-workflow.md` and the Non-Negotiables in `CLAUDE.md`.

1. **Read.** Read the issue, its comments, and linked issues or pull requests (`gh api repos/{owner}/{repo}/issues/<n>` and `/comments`). Decisions the owner made in comments win over the issue body. Issues labelled `needs-hardware`, `blocked`, or `future` wait for what the label names; do not ship untested authenticator or hardware code.
2. **Scope.** One issue per branch and pull request. Split a large issue into parts and say which part this pull request covers; the rest stays in the issue or new issues.
3. **Branch.** Branch from the latest `main`.
4. **Design.** Read `docs/design/rsauth.md` and the ADRs the change touches. A new security decision, protocol, or method gets a new ADR in `docs/adr/`. For work that spans several files or steps, follow `/feature-conductor` and `/agent-workflows` (at most 2 agents; security changes get a security review).
5. **Build.** Keep RSAuth generic (no application names). Domain rules in `rsauth-core`; adapters implement ports. A new sign-in method is its own Cargo feature, off by default if it talks to an outside provider, with no code in builds that leave it out and no service, routes, or outbound requests unless `AUTH_METHODS` enables it. Add tests for every rule, including a test that a disabled method stays sealed.
6. **Document.** Update `docs/reference.md` (features, routes, settings), `docs/integration.md` when applications must change something, and `CHANGELOG.md` under "Unreleased" with upgrade notes. No history or old names in docs.
7. **Check.** `make check` (see `/sandbox-setup` on a fresh machine) and `make test-db` when you touch `rsauth-postgres`, migrations, or services that store data. Run `make contracts` after contract changes. Say which checks could not run and why.
8. **Commit.** Plain imperative subject with the issue, as in the history: `Add Sign in with Apple as its own method (#<n>)`. No em-dashes.
9. **Pull request.** Same title. Body: what changed, why, upgrade notes, how it was checked, what is left; `Closes #<n>` only when the issue is finished.
10. **Merge.** Auto-merge is off in this repository: squash merge through the API (`gh api -X PUT repos/{owner}/{repo}/pulls/<pr>/merge -f merge_method=squash`) as soon as CI is green, without waiting for review.
11. **Close the loop.** Comment on the issue when it stays open. File follow-up issues. If applications such as those built on the RustInit template must change to pick this up, say so in the pull request so their next repin adapts.
