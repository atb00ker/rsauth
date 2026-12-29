use crate::ring::world::World;

fn variable(key: &str, default: u64) -> u64 {
    match std::env::var(key) {
        Ok(value) => value
            .parse()
            .unwrap_or_else(|_| panic!("{key} must be an unsigned integer")),
        Err(std::env::VarError::NotPresent) => default,
        Err(error) => panic!("{key}: {error}"),
    }
}

#[tokio::test]
async fn seeded_histories_match_the_visibility_ledger() {
    let count = variable("RSAUTH_HISTORIES", 1);
    assert!(count > 0, "RSAUTH_HISTORIES must be positive");
    let start = variable("RSAUTH_SEED", 0);
    for offset in 0..count {
        let seed = start.wrapping_add(offset);
        let result = tokio::task::LocalSet::new()
            .run_until(async move {
                tokio::task::spawn_local(async move { World::new(seed).await.history(20).await })
                    .await
            })
            .await;
        assert!(result.is_ok(), "seed {seed}: {result:?}");
    }
}

#[tokio::test]
async fn an_offline_shared_manager_syncs_after_account_rotation() {
    let seed = variable("RSAUTH_SEED", 0);
    World::new(seed).await.shared_manager_rotation().await;
}

#[cfg(all(feature = "postgres", feature = "opaque"))]
#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn seeded_history_matches_the_visibility_ledger_on_postgres(pool: sqlx::PgPool) {
    let seed = variable("RSAUTH_SEED", 0);
    World::on_postgres(seed, pool).await.history(20).await;
}
