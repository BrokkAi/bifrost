//! The `update_paths` fence pins the revision it replaces (issue #13570), so
//! cache collection cannot reclaim a revision a request on the replaced
//! snapshot may still read. The next fence rotates the pin; the session's end
//! releases it.

use std::time::{Duration, Instant};

use brokk_bifrost_core::cache_leases::{RevisionKey, live_leases};
use brokk_bifrost_mcp::searchtools_service::SearchToolsService;
use serde_json::json;

fn selected_rust_revision(service: &SearchToolsService) -> RevisionKey {
    let snapshot = service.analyzer_snapshot().expect("workspace snapshot");
    let snapshots = snapshot
        .analyzer()
        .selected_workspace_snapshots_for_reads()
        .expect("a Rust workspace selects a snapshot");
    let selected = snapshots.get("rust").expect("the Rust snapshot");
    RevisionKey {
        workspace_id: selected.workspace_id.as_str().to_owned(),
        lang: selected.lang.clone(),
        generation: selected.generation.0,
        revision: selected.revision,
    }
}

fn edit_and_update(service: &SearchToolsService, root: &std::path::Path, body: &str) {
    std::fs::write(root.join("src/lib.rs"), body).expect("edit source");
    service
        .call_tool_value("update_paths", json!({"paths": ["src/lib.rs"]}))
        .expect("update_paths");
}

/// Waits for background warm threads, which hold request leases of their own.
fn wait_until(db: &std::path::Path, what: &str, done: impl Fn(&[RevisionKey]) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let live = live_leases(db).expect("lease listing");
        if done(&live) {
            return;
        }
        assert!(Instant::now() < deadline, "{what}; live leases: {live:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn fence_pin_rotates_at_the_next_fence_and_ends_with_the_session() {
    // This integration test owns its process environment.
    unsafe { std::env::set_var("BIFROST_OPEN_PACKS_DISABLE", "1") };
    let temp = tempfile::tempdir().expect("workspace");
    let root = temp.path().canonicalize().expect("absolute root");
    let cache = tempfile::tempdir().expect("cache root");
    unsafe { std::env::set_var("BIFROST_CACHE_ROOT", cache.path()) };
    std::fs::create_dir(root.join("src")).expect("source directory");
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"fence_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("manifest");
    std::fs::write(root.join("src/lib.rs"), "pub fn one() {}\n").expect("source");

    let service = SearchToolsService::new_manual_persisted(root.clone()).expect("service");
    let db = service
        .analyzer_snapshot()
        .expect("workspace snapshot")
        .persisted_store_path()
        .expect("a persisted store");
    let first = selected_rust_revision(&service);

    edit_and_update(&service, &root, "pub fn one() {}\npub fn two() {}\n");
    let second = selected_rust_revision(&service);
    assert_ne!(first, second, "an edit publishes a new revision");
    wait_until(
        &db,
        "the first fence pins the revision it replaced",
        |live| live.contains(&first) && live.contains(&second),
    );

    edit_and_update(&service, &root, "pub fn one() {}\npub fn three() {}\n");
    let third = selected_rust_revision(&service);
    assert_ne!(second, third);
    wait_until(
        &db,
        "the second fence releases the first pin and pins the second revision",
        |live| live.contains(&second) && live.contains(&third) && !live.contains(&first),
    );

    drop(service);
    wait_until(&db, "the session's end releases its pins", |live| {
        live.is_empty()
    });
}
