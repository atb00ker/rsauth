#!/usr/bin/env bash
# Only skip checks for positively identified paths. Include both sides of renames.
set -eu

classify() (
  case "$1" in
    push|pull_request) ;;
    *) return 1 ;;
  esac
  [[ "$2" =~ ^[0-9a-f]{40}$ ]] || return 1
  git merge-base --is-ancestor "$2" HEAD 2>/dev/null || return 1

  paths=$(mktemp) || return 1
  trap 'rm -f -- "$paths"' EXIT
  git diff --no-renames --name-only -z "$2" HEAD -- > "$paths" || return 1
  [[ -s "$paths" ]] || return 1
  rust=false web=false markdown=false
  while IFS= read -r -d '' path; do
    case "$path" in
      # The facade runs the reference's Rust examples as doctests, and the contracts package reads
      # its route table; the core checks that the integration guide names every sign-in method
      # and setting. A storage test compares the tables of the migrations with the data page.
      docs/reference.md) rust=true web=true markdown=true ;;
      docs/integration.md|docs/server-data.md) rust=true markdown=true ;;
      *.md) markdown=true ;;
      # Scripts of the example and test vectors: Biome reads them too.
      examples/*.js|examples/*.mjs|examples/*.ts|crates/*.json) rust=true web=true ;;
      Cargo.lock|Cargo.toml|rust-toolchain.toml|rustfmt.toml|.cargo/*|crates/*|examples/*|interop/*) rust=true ;;
      packages/contracts/*) rust=true web=true ;;
      packages/vault/*) web=true ;;
      *) return 1 ;;
    esac
  done < "$paths"
  printf 'rust=%s\nweb=%s\nmarkdown=%s\n' "$rust" "$web" "$markdown"
)

classify "${1-}" "${2-}" || printf 'rust=true\nweb=true\nmarkdown=true\n'
