//! Tests of the facade as an application uses it: over the core's in-memory fakes, and on Postgres
//! in `postgres`.

#[cfg(feature = "axum")]
mod builder;
mod custom_storage;
mod fixture;
mod guide;
#[cfg(feature = "password")]
mod opaque;
mod plain;
#[cfg(all(feature = "axum", feature = "opaque", feature = "postgres"))]
mod postgres;
#[cfg(all(feature = "crypto", feature = "password", feature = "vault-os"))]
mod ring;
