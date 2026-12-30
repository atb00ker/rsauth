---
name: version-bump
description: Changes the version of rsauth (the crates, the npm packages, the changelog). Use ONLY when the owner explicitly asks for a new version, for example "bump rsauth to 0.2.0" or "release 0.1.1". Never on your own initiative, never because a change looks breaking, and never as part of other work.
---

# Version Bump

The owner decides every version. Until `1.0.0`, the version changes **only when the owner says so**, to the number the owner names; a breaking change does not bump it by itself, and agents never propose a bump as part of other work. From `1.0.0` on, versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (breaking changes bump the major, additions the minor, fixes the patch), and the owner still says when a release happens.

Until the owner asks, every change goes under `## [Unreleased]` in `CHANGELOG.md` and the version stays as it is.

## Where the Version Lives

One version covers the whole repository. Change all of these together, in one commit:

| File | What to change |
| --- | --- |
| `Cargo.toml` | `[workspace.package] version` (every crate inherits it) |
| `Cargo.lock` | Refreshed by `cargo check --workspace` after the change above; commit it |
| `interop/soft-key/Cargo.lock` | A workspace of its own that records the versions of `rsauth-vault` and `rsauth-vault-ctap`; refreshed in step 3 |
| `packages/contracts/package.json` | `"version"` of `@rsauth/contracts` (same version as the crates) |
| `packages/vault/package.json` | `"version"` of `@rsauth/vault` (same version) |
| `package.json` | `"version"` of the root workspace package |
| `CHANGELOG.md` | Rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD`, add a fresh empty `## [Unreleased]` above it (`Nothing yet.`), and update the compare links at the bottom (`[Unreleased]: .../compare/vX.Y.Z...HEAD`, `[X.Y.Z]: .../releases/tag/vX.Y.Z`) |
| `README.md` | The "Status" paragraph, if it names the version |
| `docs/design/rsauth.md` | The `Status:` line, if it names the version |

Do not change versions inside released changelog entries or migrations.

When the target is `1.0.0`, turn the migration hook back on in the same commit: add the `PreToolUse` entry for `.claude/hooks/deny-migration-edits.py` to `.claude/settings.json` (matcher `Write|Edit|MultiEdit|NotebookEdit|Bash`), drop the "Before 1.0" section of the `migrations` rule.

At `1.0.0`, also turn the release wait for dependencies back on in the same change, as [dependency updates](../../../docs/dependency-updates.md#turning-the-wait-back-on) describes.

## Steps

1. Confirm the target version is the one the owner named, and that the repository is on the branch the owner wants released.
2. Edit the files in the table. Write the release's upgrade notes under its new heading if the Unreleased section lacks them (schema changes, breaking changes, whether it may be skipped).
3. Run `cargo check --workspace` (refreshes `Cargo.lock`) and `cargo metadata --format-version 1 --manifest-path interop/soft-key/Cargo.toml > /dev/null` (refreshes its lock file), then `make check`. `rsauth::VERSION` comes from `Cargo.toml`, so nothing else needs editing.
4. Commit as `chore(release): vX.Y.Z` and follow [the shipping procedure](../ship-change/SKILL.md). Keep that subject on the commit that lands on `main`: it starts the [code scans](../../../.github/workflows/security-scan.yml). Check that they pass before tagging.
5. When the owner explicitly authorizes a tag, tag the verified merged commit `vX.Y.Z`.
6. Tell the owner that applications still pin the earlier commit or tag; moving their pins is a separate step the owner asks for.
