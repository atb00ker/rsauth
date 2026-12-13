#!/usr/bin/env python3
"""Claude Code PreToolUse hook: keep committed migrations immutable.

Policy (see .claude/rules/migrations.md). Paused until the 1.0.0 release: not wired in
.claude/settings.json until the version-bump skill turns it back on.

- Files under crates/rsauth-postgres/migrations/ that exist in the last commit are read-only for
  AI assistants: no edits, renames, or deletes. sqlx checksums applied migrations, so changing one
  breaks every database that already ran it.
- New, uncommitted migration files may be written.
- Applying migrations by hand is the developer's step: `sqlx migrate run|revert` and
  `sqlx database drop|reset` are blocked.
- Shell commands that name the migrations folder are blocked; use the Read/Glob tools to inspect
  it and the Write/Edit tools for new files.

Reads the PreToolUse payload on stdin; exit 2 blocks and stderr goes back to Claude.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

MIGRATIONS_DIR = "crates/rsauth-postgres/migrations"

EDIT_MESSAGE = (
    "Committed migrations are read-only: sqlx checksums every applied migration. "
    "Add a new migration instead (new, uncommitted `.up.sql` and `.down.sql` files) "
    "and let the developer review it."
)
APPLY_MESSAGE = (
    "Applying or reverting migrations by hand is the developer's step. Tell the user to review "
    "the new migration."
)
SHELL_PATH_MESSAGE = (
    "Do not run shell commands against crates/rsauth-postgres/migrations/. Use the Read or Glob "
    "tools to inspect it and Write/Edit for new, uncommitted migration files."
)

APPLY_PATTERNS = (
    re.compile(r"\bsqlx\s+migrate\s+(?:run|revert)\b"),
    re.compile(r"\bsqlx\s+database\s+(?:drop|reset)\b"),
)

FILE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}


def project_root() -> str:
    root = os.environ.get("CLAUDE_PROJECT_DIR")
    if root:
        return root
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def relative_path(path: str, root: str) -> str:
    normalized = path.replace("\\", "/")
    if os.path.isabs(normalized):
        normalized = os.path.relpath(normalized, root).replace("\\", "/")
    return normalized.removeprefix("./")


def is_migration_path(relative: str) -> bool:
    return relative == MIGRATIONS_DIR or relative.startswith(MIGRATIONS_DIR + "/")


def is_committed(relative: str, root: str) -> bool:
    """True when the file exists in HEAD. Fails closed (True) if git cannot answer."""
    try:
        result = subprocess.run(
            ["git", "-C", root, "cat-file", "-e", f"HEAD:{relative}"],
            capture_output=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return True
    if result.returncode == 0:
        return True
    # No commits yet, or the path is not in HEAD: a new file.
    stderr = result.stderr.decode(errors="replace")
    return "Not a git repository" in stderr or "not a git repository" in stderr


def file_denial(path: str, root: str) -> str | None:
    if not path:
        return None
    relative = relative_path(path, root)
    if is_migration_path(relative) and is_committed(relative, root):
        return EDIT_MESSAGE
    return None


def shell_denial(command: str) -> str | None:
    if any(pattern.search(command) for pattern in APPLY_PATTERNS):
        return APPLY_MESSAGE
    if MIGRATIONS_DIR in command.replace("\\", "/"):
        return SHELL_PATH_MESSAGE
    return None


def parse_tool_input(raw: object) -> dict:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def handle(data: dict, root: str) -> None:
    tool_name = data.get("tool_name", "")
    tool_input = parse_tool_input(data.get("tool_input"))

    message = None
    if tool_name in FILE_TOOLS:
        path = tool_input.get("file_path") or tool_input.get("notebook_path") or ""
        message = file_denial(path, root)
    elif tool_name == "Bash":
        message = shell_denial(tool_input.get("command", ""))

    if message:
        print(message, file=sys.stderr)
        sys.exit(2)
    sys.exit(0)


def main() -> None:
    try:
        data = json.load(sys.stdin)
    except json.JSONDecodeError:
        sys.exit(0)
    if not isinstance(data, dict):
        sys.exit(0)

    handle(data, project_root())


if __name__ == "__main__":
    main()
