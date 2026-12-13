# AGENTS.md

Instructions for AI coding agents working in this repository. Claude Code reads the same rules from `CLAUDE.md` and `.claude/`; every other agent follows them too.

## Read First

1. [CLAUDE.md](./CLAUDE.md): what RSAuth is, the commands that verify work, the package map, and the Non-Negotiables.
2. [.claude/rules/owner-workflow.md](./.claude/rules/owner-workflow.md): the owner's standing rules for issues, pull requests, merging, compatibility, writing, and privacy. They apply to every change.
3. The other files in [.claude/rules/](./.claude/rules/): a rule with a `paths:` list applies whenever you touch a matching file; a rule without one always applies.
4. [docs/design/rsauth.md](./docs/design/rsauth.md) before changing behavior.

## Skills

[.claude/skills/](./.claude/skills/) holds step-by-step procedures. Open the matching `SKILL.md` before doing that kind of work:

| Skill | When |
| --- | --- |
| `solve-issue` | Any GitHub issue, from reading it to a merged pull request |
| `sandbox-setup` | A fresh machine, or a check that fails for a missing tool or service |
| `agent-workflows` | Several agents, reviews, model choice, CI jobs |
| `feature-conductor` | A feature that spans several files or steps |
| `version-bump` | Only when the owner asks for a new version |

## Before You Finish

Run `make check` (and `make test-db` when you touch storage). Say which checks could not run and why; never skip or weaken a test or lint to pass.
