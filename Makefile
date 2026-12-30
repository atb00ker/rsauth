.PHONY: help install update update-latest vault contracts package test audit check example clean

.DEFAULT_GOAL := help

CONTRACTS_TS := packages/contracts/ts/generated
# `make example` runs the example server against its own database. Override it on the command
# line or in the environment; the default matches docker-compose.yml (`pnpm db:start`).
EXAMPLE_DATABASE_URL ?= postgres://postgres:postgres@localhost:5433/rsauth

help:
	@echo "Targets:"
	@echo "  install        Install pnpm and Cargo dependencies"
	@echo "  update         Update dependencies within semver ranges"
	@echo "  update-latest  Update pnpm dependencies to latest stable (Cargo: see docs/dependency-updates.md)"
	@echo "  vault          Build @rsauth/vault (rsauth-vault as WebAssembly; needs the wasm32 target and wasm-bindgen CLI)"
	@echo "  contracts      Regenerate TypeScript bindings from Rust contracts"
	@echo "  package        Install the npm packages into scratch apps as applications do (HEAD); needs what vault needs"
	@echo "  test           Rust and TypeScript unit tests"
	@echo "  audit          Dependency advisories, licenses, and sources (needs cargo-deny and the network)"
	@echo "  check          Format, lint, type-check, test, and check dependency boundaries"
	@echo "  example        Run the example server (uses EXAMPLE_DATABASE_URL)"
	@echo "  clean          Wipe build output, dependencies, and the database volume"

install:
	pnpm install
	cargo fetch

update:
	pnpm update
	cargo update

update-latest:
	pnpm update-latest
	cargo update

vault:
	bash packages/vault/scripts/build.sh

contracts:
	rm -rf $(CONTRACTS_TS)
	cargo test -q -p rsauth-contracts --features ts export_bindings

package:
	bash scripts/check-package.sh
	bash scripts/check-vault-package.sh

test: vault
	cargo test --workspace
	@# Alone, without the features other members turn on: the facade as non-axum applications get it.
	cargo test -p rsauth
	cargo test -p rsauth --all-features --doc
	cargo test -p rsauth-smtp
	pnpm test

# The Security workflow runs the same checks; `deny.toml` holds the rules.
audit:
	@command -v cargo-deny >/dev/null || (echo "Install cargo-deny first: cargo install --locked cargo-deny" && false)
	cargo deny --all-features check
	cargo deny --manifest-path interop/soft-key/Cargo.toml --all-features check advisories bans sources
	pnpm audit --prod

check:
	cargo fmt --all
	pnpm check:fix:all
	pnpm check:markdown:fix
	cargo clippy --workspace --all-targets --all-features -- -D warnings
	bash scripts/lint-rust-imports.sh
	RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps
	$(MAKE) --no-print-directory vault
	pnpm type-check
	$(MAKE) --no-print-directory test
	pnpm boundaries
	bash scripts/check-defaults.sh
	bash scripts/check-methods.sh

example:
	DATABASE_URL=$(EXAMPLE_DATABASE_URL) cargo run -p example-server

clean:
	docker compose down -v
	cargo clean
	find . -name node_modules -type d -prune -exec rm -rf {} +
