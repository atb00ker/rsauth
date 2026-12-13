# Owner Workflow

The owner's standing rules for every agent that works in this repository, Claude or not. They hold until the owner says otherwise in the conversation.

## Issues, Branches, and Pull Requests

- GitHub issues are the task tracker and the roadmap. Do not add `TASKS.md`, `TODO.md`, or roadmap files; file an issue instead, and put plans and progress checklists in the issue body or its comments.
- One issue at a time, end to end: one branch and one pull request per issue (a second pull request for the same issue is fine when the first is merged). Never batch several issues into one branch or pull request.
- Reference the issue in the pull request title and body (`(#123)`, `Closes #123` when the pull request finishes it). When an issue stays open after a merge, comment what is done and what is left.
- Work that you find along the way and that is not part of the issue becomes a new issue, not extra commits.
- Merge your own pull request as soon as CI is green (squash merge); do not wait for a human review. If merging is blocked, say so and keep working on what does not depend on it.
- Never skip, disable, or weaken a test or lint to get CI green. A failure you can show is transient (a registry or Maven Central timeout or 429, a Gradle download error) gets one re-run; anything else gets fixed.

## Compatibility

No backward compatibility until after the first release past `1.0.0`: no compatibility shims, aliases for old names, fallbacks for old formats, migrations kept only for old data, deprecated paths, or default trait methods kept for old implementers. Remove such code when you touch it; never add new ones. Versions change only when the owner asks (see the `version-bump` skill). Record every change under "Unreleased" in `CHANGELOG.md`, with the upgrade notes an application must follow.

## Writing

- No em-dashes anywhere: code, comments, docs, commit messages, pull requests, issues. Use a colon, a semicolon, parentheses, or a new sentence.
- The owner dictates by voice, so a word in a request may be a speech-to-text mistake. Read it in context; when the meaning is still unclear, ask.
- Docs describe the product as it is now. No history ("we used to", "renamed from", "since version"), no old names, and no names of competing products.
- The product name in prose is "RSAuth" (crate and package names stay `rsauth`, `@rsauth/*`).
- The README says what RSAuth is, its features, and how to start, then links to the docs; technical detail lives in `docs/reference.md` (features, routes, settings) and `docs/dev.md` (working on the repository).

## Questions and Autonomy

- Keep going without waiting for the owner. Make reasonable decisions where the issue is silent, write them down (issue comment, ADR, docs), and continue.
- Ask only when a choice changes the goal or cannot be undone, and ask as a multiple-choice question with a recommended option. Keep working on everything that does not depend on the answer.
- Steps that cannot be undone (production changes, deleting data, publishing a release or tag, messages outside the repository) wait for the owner's go-ahead.

## Privacy

The repository is public. Never commit personal names, email addresses, private hostnames, tokens, or links to private chats, documents, or tools.
