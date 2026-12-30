//! The size of the answers that read groups, as the routes send them.

use axum::Router;
use rsauth::SHARING_ANSWER_BYTES;
use rsauth::vault::{Access, Operation};
use serde_json::Value;
use sqlx::PgPool;

use crate::postgres::send;
use crate::postgres::sharing_renewal::setup_owner;

const GROUP: &str = "0198c3d2-7890-7000-8000-000000000001";

/// The answer of one read, which fits the limit.
async fn read(router: &Router, token: &str, path: &str) -> Value {
    let (status, body) = send(router, "GET", path, Some(token), None).await;
    assert!(status.is_success(), "{status} {body}");
    let bytes = body.to_string().len();
    assert!(bytes <= SHARING_ANSWER_BYTES, "{path}: {bytes}");
    body["data"].clone()
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn every_answer_with_groups_fits_the_limit(pool: PgPool) {
    let (auth, mut ann, router, token) = setup_owner(pool.clone(), Access::Server).await;
    let create = Operation::Create {
        group: GROUP.to_owned(),
        parent: None,
    };
    let share = Operation::Share {
        group: GROUP.to_owned(),
        people: Vec::new(),
        inside: Vec::new(),
    };
    ann.act(&auth, &[create, share]).await;
    // Headers as long as the server takes, of text that JSON has to escape, and many past keys.
    for statement in [
        "INSERT INTO auth.sharing_headers (created_at, epoch, position, group_id, header, \
         signature) SELECT h.created_at, h.epoch + n, h.position, h.group_id, \
         repeat('\"\\', 32768), h.signature \
         FROM auth.sharing_headers AS h, generate_series(1, 12) AS n",
        "INSERT INTO auth.sharing_past_keys (retired_at, position, group_id, kid, next_kid, wrap) \
         SELECT now(), n, id, lpad(n::text, 21, 'A') || 'A', repeat('A', 22), repeat('A', 340) \
         FROM auth.sharing_groups, generate_series(1, 3000) AS n",
        "UPDATE auth.sharing_groups SET epoch = epoch + 12",
    ] {
        sqlx::query(statement)
            .execute(&pool)
            .await
            .expect(statement);
    }

    let page = read(&router, &token, "/api/auth/sharing/groups?seen=0").await;
    assert!(page["groups"][0]["rest"].is_object(), "{page}");

    let path = format!("/api/auth/sharing/groups/{GROUP}");
    let mut group = read(&router, &token, &format!("{path}?from=1")).await;
    let (mut headers, mut past) = (0, 0);
    loop {
        headers += group["headers"].as_array().expect("headers").len();
        past += group["past"].as_array().expect("past").len();
        let Some(rest) = group.get("rest") else { break };
        let next = format!("{path}?from={}&past={}", rest["from"], rest["past"]);
        group = read(&router, &token, &next).await;
    }
    assert_eq!((headers, past), (13, 3000));
}
