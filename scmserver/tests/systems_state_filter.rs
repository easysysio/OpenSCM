// systems_state_filter.rs — Systems page: show online or offline systems (1.1.5).
//
// The Systems Inventory gets a "Show" list (All / Online / Offline). Each row
// carries data-state from the server, by the same offline threshold as the
// Offline badge; pending systems are neither. Bulk actions take every ticked
// system the filter shows, not only the page on screen.
//
// 1.2.0: a system that checks in through scmproxy shows "via <proxy>", and a
// Connection filter (Direct / Through a proxy) appears once any does.

use axum::extract::{Extension, Query};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use scmserver::models::AuthSession;
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::sync::Arc;

// ─────────────────────────────────────────────────────────────────────────────
// Helper: page
// Renders /systems with three systems: one seen a minute ago, one seen two
// hours ago (threshold 60 minutes), one pending. Returns the HTML.
// ─────────────────────────────────────────────────────────────────────────────
async fn page() -> String {
    page_with(&[]).await
}

// The same, with `extra` statements run after the three systems are added.
async fn page_with(extra: &[&str]) -> String {
    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
    scmserver::schema::initialize_database(&pool).await.unwrap();
    scmserver::schema::run_migrations(&pool).await.unwrap();
    for q in [
        "INSERT INTO users (id, tenant_id, username, password, role) VALUES (1, 'default', 'admin', 'x', 'admin')",
        "INSERT OR REPLACE INTO settings (tenant_id, skey, value) VALUES ('default', 'offline_threshold', '60')",
        "INSERT INTO systems (id, tenant_id, name, status, last_seen) VALUES (1, 'default', 'up-host', 'active', datetime('now', '-1 minutes'))",
        "INSERT INTO systems (id, tenant_id, name, status, last_seen) VALUES (2, 'default', 'gone-host', 'active', datetime('now', '-2 hours'))",
        "INSERT INTO systems (id, tenant_id, name, status) VALUES (3, 'default', 'new-host', 'pending')",
    ] {
        sqlx::query(q).execute(&pool).await.unwrap_or_else(|e| panic!("{q}: {e}"));
    }
    for q in extra {
        sqlx::query(q).execute(&pool).await.unwrap_or_else(|e| panic!("{q}: {e}"));
    }
    let admin = AuthSession { username: "admin".into(), userid: 1, tenant_id: "default".into(),
                              role: "admin".into(), impersonating: None };
    let resp = scmserver::systems::systems(
        admin, Query(HashMap::new()), Extension(pool), Extension(Arc::new(scmserver::init_tera().unwrap())),
    ).await.into_response();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 22).await.unwrap();
    String::from_utf8_lossy(&bytes).to_string()
}

// The data-state of the row for system `id`.
fn state_of(html: &str, id: i64) -> String {
    let row = html.split("<tr ").find(|r| r.contains(&format!("data-system-id=\"{id}\""))).expect("row");
    row.split("data-state=\"").nth(1).unwrap().split('"').next().unwrap().to_string()
}

#[tokio::test]
async fn each_row_says_whether_the_system_is_online() {
    let html = page().await;
    assert_eq!(state_of(&html, 1), "online");
    assert_eq!(state_of(&html, 2), "offline");
    assert_eq!(state_of(&html, 3), "pending", "a pending system is neither online nor offline");
}

#[tokio::test]
async fn the_page_offers_the_filter_and_bulk_actions_see_every_page() {
    let html = page().await;
    for opt in [r#"<select id="state-filter""#, r#"<option value="online">Online</option>"#,
                r#"<option value="offline">Offline</option>"#] {
        assert!(html.contains(opt), "missing {opt}");
    }
    assert!(html.contains("table.rows({ search: 'applied' }).nodes()).find('.row-checkbox:checked')"),
            "bulk actions must take the ticked rows of every page");
    assert!(!html.contains("return $('.row-checkbox:checked')"), "the page-only selector is back");
}

// The <tr> of system `id`, up to its first cell's end.
fn row_of(html: &str, id: i64) -> String {
    html.split("<tr ").find(|r| r.contains(&format!("data-system-id=\"{id}\""))).expect("row")
        .split("</tr>").next().unwrap().to_string()
}

#[tokio::test]
async fn a_system_behind_a_proxy_says_so_and_can_be_filtered() {
    let html = page_with(&[
        "INSERT INTO proxies (id, tenant_id, key, name, status) VALUES (4, 'default', 'k', 'dmz-proxy', 'active')",
        "UPDATE systems SET via_proxy_id = 4 WHERE id = 1",
    ]).await;
    let up = row_of(&html, 1);
    assert!(up.contains(r#"data-via="proxy""#));
    assert!(up.contains("via dmz-proxy"), "the badge names the proxy");
    let gone = row_of(&html, 2);
    assert!(gone.contains(r#"data-via="direct""#));
    assert!(!gone.contains("via dmz-proxy"));
    assert!(html.contains(r#"<select id="via-filter""#));
    assert!(html.contains(r#"<option value="proxy">Through a proxy</option>"#));
}

#[tokio::test]
async fn without_proxies_there_is_no_connection_filter() {
    let html = page().await;
    assert!(!html.contains(r#"<select id="via-filter""#));
    assert!(row_of(&html, 1).contains(r#"data-via="direct""#));
}
