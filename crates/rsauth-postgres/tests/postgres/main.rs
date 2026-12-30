//! Repository and migration tests against a real Postgres.
//!
//! `#[sqlx::test]` gives each test a throwaway database on the server that `DATABASE_URL` points
//! at (the default is the server's `postgres` maintenance database). The tests are
//! ignored by default, so `make test` needs no database.

mod callers;
mod emails;
mod factors;
mod identities;
mod limits;
mod lockout;
mod locks;
mod mfa;
mod migrate;
mod opaque;
mod passkeys;
mod replays;
mod reseal;
mod restore;
mod services;
mod sessions;
mod sharing;
mod signups;
mod statements;
mod support;
mod users;
mod vaults;
mod ways;
