// What each workspace crate may depend on, checked by `pnpm boundaries` (scripts/boundaries.mjs).
// Cargo already limits a crate to what its Cargo.toml lists; these lists stop the wrong entries
// from being added there. A new dependency or crate fails until it is listed here, which only the
// owner approves (shared domain-driven design guidance). The table in docs/design/rsauth.md
// ("Repository Layout") says the same for the rsauth crates.
//
// Normal and build dependencies count; dev-dependencies are only compiled for tests.

/** @type {Record<string, { comment: string, only: string[] }>} */
export default {
  rsauth: {
    comment:
      "The facade, the composition root: it wires the adapters into the core services. No HTTP client, HTTP framework, or OpenAPI crate of its own.",
    only: [
      "async-trait",
      "rsauth-axum",
      "rsauth-contracts",
      "rsauth-core",
      "rsauth-crypto",
      "rsauth-microsoft",
      "rsauth-oidc",
      "rsauth-opaque",
      "rsauth-postgres",
      "rsauth-smtp",
      "rsauth-vault",
      "rsauth-vault-ctap",
      "rsauth-webauthn",
      "sqlx",
      "thiserror",
      "tokio",
      "tracing",
      "utoipa-axum",
    ],
  },
  "rsauth-core": {
    comment:
      "The domain: no HTTP, database, OpenAPI, TypeScript, or hashing crates, and no other rsauth crate. Put IO, frameworks and SDKs behind a port in an adapter crate.",
    only: ["async-trait", "jiff", "serde", "serde_json", "subtle", "thiserror", "tracing", "uuid"],
  },
  "rsauth-contracts": {
    comment: "DTOs only: no database or HTTP framework crates.",
    only: ["jiff", "rsauth-core", "serde", "serde_json", "ts-rs", "utoipa", "uuid"],
  },
  "rsauth-crypto": {
    comment: "Implements core ports only: no HTTP or database crates.",
    only: [
      "base64",
      "chacha20poly1305",
      "getrandom",
      "hmac",
      "rsauth-core",
      "rsauth-vault",
      "sha1",
      "sha2",
      "url",
    ],
  },
  "rsauth-postgres": {
    comment: "Implements core ports only: no HTTP, OpenAPI, or crypto crates.",
    only: ["async-trait", "jiff", "jiff-sqlx", "rsauth-core", "sqlx", "tokio", "tracing", "uuid"],
  },
  "rsauth-https": {
    comment:
      "The HTTPS fetch alone, the only outbound HTTP (hyper and rustls, no reqwest): no rsauth crate, database, HTTP framework, or OpenAPI crate.",
    only: [
      "async-trait",
      "base64",
      "http-body-util",
      "hyper",
      "hyper-rustls",
      "hyper-util",
      "rustls",
      "rustls-native-certs",
      "serde",
      "serde_json",
      "tokio",
      "tracing",
      "webpki-roots",
    ],
  },
  "rsauth-microsoft": {
    comment: "Implements the core identity verifier only: no database or HTTP framework.",
    only: [
      "async-trait",
      "aws-lc-rs",
      "base64",
      "jiff",
      "rsauth-core",
      "rsauth-https",
      "serde",
      "serde_json",
      "tracing",
      "uuid",
    ],
  },
  "rsauth-oidc": {
    comment: "Implements the core identity verifier only: no database or HTTP framework.",
    only: [
      "async-trait",
      "aws-lc-rs",
      "base64",
      "jiff",
      "rsauth-core",
      "rsauth-https",
      "serde",
      "serde_json",
      "tracing",
    ],
  },
  "rsauth-opaque": {
    comment: "The core OPAQUE server and a Rust client: pure protocol on bytes.",
    only: ["argon2", "opaque-ke", "rand_core", "rsauth-core", "sha2", "thiserror", "zeroize"],
  },
  "rsauth-webauthn": {
    comment: "Implements the core passkey verifier only: pure checks on bytes.",
    only: ["aws-lc-rs", "rsauth-core", "serde", "serde_json"],
  },
  "rsauth-smtp": {
    comment: "Implements the core mailer only: SMTP with lettre, no database, HTTP, or OpenAPI.",
    only: ["async-trait", "lettre", "rsauth-core", "rustls", "tokio", "tracing"],
  },
  "rsauth-vault": {
    comment: "The client side of the vault: pure cryptography for native and WebAssembly clients.",
    only: [
      "argon2",
      "chacha20poly1305",
      "data-encoding",
      "ed25519-dalek",
      "getrandom",
      "hkdf",
      "hmac",
      "serde",
      "serde_json",
      "sha2",
      "subtle",
      "thiserror",
      "unicode-normalization",
      "x-wing",
      "zeroize",
    ],
  },
  "rsauth-vault-ctap": {
    comment:
      "Talks CTAP2 to security keys for native clients: the vault and the crates CTAP2 needs.",
    only: [
      "aes",
      "cbc",
      "ciborium",
      "libc",
      "ring",
      "rsauth-vault",
      "serde_json",
      "sha2",
      "unicode-normalization",
      "zeroize",
    ],
  },
  "rsauth-vault-wasm": {
    comment: "Only binds rsauth-vault for @rsauth/vault.",
    only: [
      "getrandom",
      "js-sys",
      "rsauth-vault",
      "serde",
      "serde-wasm-bindgen",
      "serde_json",
      "wasm-bindgen",
      "zeroize",
    ],
  },
  "rsauth-axum": {
    comment: "Talks to core services only; the facade wires the storage and crypto adapters.",
    only: [
      "axum",
      "http-body",
      "http-body-util",
      "rsauth-contracts",
      "rsauth-core",
      "serde",
      "serde_json",
      "tokio",
      "tower",
      "tracing",
      "utoipa",
      "utoipa-axum",
      "uuid",
    ],
  },
  "example-server": {
    comment: "Shows the supported integration: the rsauth facade, never the inner crates.",
    only: [
      "async-trait",
      "axum",
      "rsauth",
      "serde",
      "sqlx",
      "tokio",
      "tracing",
      "tracing-subscriber",
      "utoipa",
      "utoipa-axum",
    ],
  },
};
