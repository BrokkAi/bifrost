#![cfg(all(feature = "test-support", target_os = "linux"))]
//! Calibration of the semantic retained-byte estimator against the live heap.
//!
//! Each fixture is lowered, stored and published exactly as the semantic
//! service does, with a System allocator that counts live requested and usable
//! bytes and the bytes the same allocations would occupy under jemalloc's size
//! classes (the shipped allocator). The estimate must cover both for every
//! artifact (a lower estimate would let real memory exceed the budget), and the
//! ratios are recorded in `expected.txt` so a representation change that moves
//! the estimate shows up in review. Re-bless with `BIFROST_BLESS=1`.
//!
//! This binary holds one test and installs the counting allocator, so no
//! other test's allocations count.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use brokk_bifrost_analysis::analyzer::LanguageAdapter;
use brokk_bifrost_analysis::analyzer::semantic::service::{
    artifact_exclusive_retained_bytes, semantic_artifact_retained_bytes,
};
use brokk_bifrost_analysis::analyzer::semantic::{
    ContentIdentity, SemanticArtifact, SemanticBudget, SemanticOutcome, SemanticRequest,
    SemanticWork, StableDigest, WorkspaceMountId, WorkspaceRelativePath,
};
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::{
    PreparedSyntaxPreparation, prepare_exact_syntax_tree,
};
use brokk_bifrost_core::allocation_size::counting::{
    CountingSystem, live_jemalloc_bytes, live_requested_bytes, live_usable_bytes,
};
use brokk_bifrost_core::analyzer::model::{Language, LanguageDialect, ProjectFile};
use brokk_bifrost_core::analyzer::prepared_syntax::{PreparedSourceOrigin, PreparedSyntaxSource};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_semantic::analyzer::semantic::service::semantic_artifact_key_from_content;
use brokk_bifrost_store::analyzer::store::AnalyzerStore;
use brokk_bifrost_store::analyzer::store::semantic_ir::{
    PreparedSemanticIr, SemanticIrLoweringOutcome, SemanticIrMountScope, insert_semantic_ir_tx,
    semantic_ir_producer_epoch,
};
use brokk_bifrost_test_macros::hardwon;
// Linked for its language-support registration.
use brokk_bifrost_language_registry as _;

#[global_allocator]
static ALLOCATOR: CountingSystem = CountingSystem;

const FIXTURES: &str = "tests/fixtures/semantic-retained-calibration";

struct Publication {
    store: AnalyzerStore,
    key: brokk_bifrost_analysis::analyzer::store::BlobKey,
    scope: SemanticIrMountScope,
    artifact_key: brokk_bifrost_semantic::analyzer::semantic::ids::SemanticArtifactKey,
    capabilities: brokk_bifrost_analysis::analyzer::semantic::SemanticCapabilities,
}

fn publish<A: LanguageAdapter>(
    adapter: &A,
    language: Language,
    lang: &str,
    root: &Path,
    rel: &str,
    source: &str,
) -> Publication {
    let file = ProjectFile::new(root.to_path_buf(), PathBuf::from(rel));
    let prepared = match prepare_exact_syntax_tree(
        adapter,
        &file,
        PreparedSyntaxSource::Exact(Arc::from(source)),
        PreparedSourceOrigin::Disk,
        None,
        std::time::Instant::now() + std::time::Duration::from_secs(600),
    ) {
        PreparedSyntaxPreparation::Complete(Some(prepared)) => prepared,
        _ => panic!("fixture parses"),
    };
    let lowerer = adapter
        .parse_time_semantic_lowerer()
        .expect("adapter lowers parse time")
        .lowerer();
    let cancellation = CancellationToken::default();
    let parts = match lowerer.lower(
        &file,
        &prepared,
        &SemanticBudget::uniform(1usize << 30).unwrap(),
        &cancellation,
        &brokk_bifrost_core::retention_budget::RetentionBudget::new(8 << 30),
    ) {
        Ok(SemanticOutcome::Complete { value, .. }) => value,
        Ok(other) => panic!("lowering did not complete: {}", other.label()),
        Err(error) => panic!("lowering failed: {error}"),
    };
    let content = ContentIdentity::from_digest(StableDigest::from_array(prepared.source_sha256()));
    let artifact_key = semantic_artifact_key_from_content(
        &file,
        prepared.dialect(),
        content,
        None,
        lowerer.identity(),
    )
    .expect("key");
    let epoch = semantic_ir_producer_epoch(adapter.language(), &lowerer.identity());
    let rows = PreparedSemanticIr::prepare(
        SemanticIrLoweringOutcome::Complete {
            parts: parts.clone(),
        },
        None,
        &epoch,
        content,
        source.len(),
        Some(0),
    );
    let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
    let scope = SemanticIrMountScope::new(
        WorkspaceMountId::from_root(file.root()),
        WorkspaceRelativePath::try_from_path(file.rel_path()).unwrap(),
        LanguageDialect::for_path(language, file.rel_path()),
        content,
    );
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    assert!(
        store
            .ensure_semantic_ir_producer_epoch(lang, &epoch)
            .unwrap()
    );
    {
        let mut conn = store.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, ?2, 0)",
            rusqlite::params![oid.to_string(), lang],
        )
        .unwrap();
        let blob_id = conn.last_insert_rowid();
        let tx = conn.transaction().unwrap();
        assert!(
            insert_semantic_ir_tx(&tx, blob_id, lang, &rows, &CancellationToken::default())
                .unwrap()
        );
        tx.commit().unwrap();
    }
    Publication {
        key: brokk_bifrost_analysis::analyzer::store::BlobKey {
            oid,
            lang: lang.into(),
            variant: brokk_bifrost_core::gitblob::ParseVariant::Empty,
        },
        store,
        scope,
        capabilities: lowerer.capabilities(),
        artifact_key,
    }
}

fn stored_root(
    publication: &Publication,
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Arc<SemanticArtifact> {
    use brokk_bifrost_analysis::analyzer::store::semantic_ir::SemanticIrHeadObservation;
    let (head, parts) = publication
        .store
        .read_semantic_ir_with_peak_admitted(
            &publication.key,
            &brokk_bifrost_analysis::analyzer::store::semantic_ir::SemanticIrMountFields {
                mount: publication.scope.mount,
                path: publication.scope.path.clone(),
                language: publication.scope.language,
            },
            &mut |_| Ok(()),
        )
        .unwrap();
    let SemanticIrHeadObservation::Present { row_digest, .. } = head else {
        panic!("complete head");
    };
    let (parts, _, exceeded_partial_flow_procedures) =
        parts.expect("rows").expect("unlimited admission");
    let mut semantic_budget = SemanticBudget::uniform(1usize << 30).unwrap();
    let staged = semantic_budget.clone();
    let cancellation = CancellationToken::default();
    let mut request = SemanticRequest::new(&mut semantic_budget, &cancellation);
    let outcome = brokk_bifrost_analysis::analyzer::semantic::service::publish_lowered(
        budget,
        publication.artifact_key.clone(),
        publication.capabilities.clone(),
        Some((row_digest, exceeded_partial_flow_procedures)),
        Some(0),
        SemanticOutcome::Complete {
            value: parts,
            work: SemanticWork::default(),
        },
        SemanticWork::default(),
        SemanticWork::default(),
        staged,
        &mut request,
    )
    .unwrap();
    let SemanticOutcome::Complete { value, .. } = outcome else {
        panic!("complete")
    };
    value
}

fn shared_child(
    publication: &Publication,
    root: &SemanticArtifact,
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Option<(Arc<SemanticArtifact>, usize)> {
    use brokk_bifrost_analysis::analyzer::store::semantic_ir::GuardedBaseRead;
    let (_, rows) = publication
        .store
        .semantic_ir_candidate_macro_alternate(
            &publication.key,
            &publication.scope,
            root.base_publication(),
        )
        .unwrap();
    let guarded = match rows {
        Some(GuardedBaseRead::Reused(guarded)) => guarded,
        None => return None,
        _ => panic!("bound base reused"),
    };
    if guarded.is_empty() {
        return None;
    }
    let mut budget_used = SemanticBudget::uniform(1usize << 30).unwrap();
    let mut child = SemanticArtifact::try_new_over_shared_base(
        root,
        guarded.iter().map(|decoded| {
            (
                decoded.parts.clone(),
                decoded.candidates.clone().into_boxed_slice(),
            )
        }),
        &mut budget_used,
        &CancellationToken::default(),
    )
    .expect("alternates validate");
    child.charge_guarded_arena(budget);
    let count = guarded.len();
    Some((Arc::new(child), count))
}

/// Live heap bytes (requested, usable under the system allocator, occupied
/// under jemalloc's size classes) right now.
fn live() -> (i64, i64, i64) {
    (
        live_requested_bytes(),
        live_usable_bytes(),
        live_jemalloc_bytes(),
    )
}

/// One measured artifact: the estimate the retention budget charges and the
/// live heap the artifact really holds.
struct Measured {
    label: &'static str,
    estimate: u64,
    requested: i64,
    usable: i64,
    jemalloc: i64,
}

impl Measured {
    /// Record this measurement; return why the estimate fails to cover the
    /// live heap, if it does. An estimate below the live heap would let real
    /// memory pass the budget.
    fn render(&self, rendered: &mut String) -> Option<String> {
        use std::fmt::Write as _;
        // The estimate is exact. The live heap moves by a few dozen bytes
        // between runs, so only its ratios to the estimate are recorded, to
        // one decimal: against the system allocator's usable bytes (measured)
        // and against the bytes jemalloc, the shipped allocator, would occupy
        // for the same allocations (from its size classes).
        writeln!(
            rendered,
            "{}: estimate {} estimate/usable {:.1} estimate/jemalloc {:.1}",
            self.label,
            self.estimate,
            self.estimate as f64 / self.usable as f64,
            self.estimate as f64 / self.jemalloc as f64,
        )
        .unwrap();
        println!(
            "{}: estimate {} requested {} usable {} jemalloc {}",
            self.label, self.estimate, self.requested, self.usable, self.jemalloc
        );
        let estimate = self.estimate as i64;
        if estimate < self.usable {
            Some(format!(
                "{} estimate {} is below the live usable heap {} (requested {})",
                self.label, self.estimate, self.usable, self.requested
            ))
        } else if estimate < self.jemalloc {
            Some(format!(
                "{} estimate {} is below the jemalloc size-class bytes {} (requested {})",
                self.label, self.estimate, self.jemalloc, self.requested
            ))
        } else {
            None
        }
    }
}

fn measure_stored<A: LanguageAdapter>(
    adapter: &A,
    language: Language,
    lang: &str,
    name: &str,
    out: &mut String,
    violations: &mut Vec<String>,
) {
    let source = std::fs::read_to_string(Path::new(FIXTURES).join(name)).unwrap();
    let root = std::env::temp_dir().join("bifrost-16289");
    let publication = publish(adapter, language, lang, &root, name, &source);
    let budget = brokk_bifrost_core::retention_budget::RetentionBudget::new(1 << 30);
    // The first read warms the store's statement cache, which stays live.
    drop(stored_root(&publication, &budget));

    let before = live();
    let root_artifact = stored_root(&publication, &budget);
    let after = live();
    Measured {
        label: "root",
        estimate: semantic_artifact_retained_bytes(&root_artifact),
        requested: after.0 - before.0,
        usable: after.1 - before.1,
        jemalloc: after.2 - before.2,
    }
    .render(out)
    .into_iter()
    .for_each(|violation| violations.push(violation));

    // The guarded read prepares statements of its own, which stay cached.
    drop(shared_child(&publication, &root_artifact, &budget));

    let before = live();
    let child = shared_child(&publication, &root_artifact, &budget);
    let after = live();
    if let Some((child, count)) = child {
        use std::fmt::Write as _;
        writeln!(out, "alternates: {count}").unwrap();
        Measured {
            label: "alternate child",
            estimate: artifact_exclusive_retained_bytes(&child),
            requested: after.0 - before.0,
            usable: after.1 - before.1,
            jemalloc: after.2 - before.2,
        }
        .render(out)
        .into_iter()
        .for_each(|violation| violations.push(violation));
    }
}

/// Python has no parse-time rows: its artifact is materialized from source.
fn measure_materialized(
    language: Language,
    name: &str,
    out: &mut String,
    violations: &mut Vec<String>,
) {
    let source = std::fs::read_to_string(Path::new(FIXTURES).join(name)).unwrap();
    let materialize = || {
        let fixture = brokk_bifrost_analysis::test_support::AnalyzerFixture::new_for_language(
            language,
            &[(name, source.as_str())],
        );
        let file = ProjectFile::new(fixture.project_root(), name);
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = fixture
            .analyzer
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("materialize")
            .available_value()
            .cloned()
            .expect("artifact");
        (fixture, artifact)
    };
    let (fixture, artifact) = materialize();
    // Drop the fixture first: it owns the workspace and its caches, which would
    // otherwise stay live across the window. The estimate is taken before the
    // window so its own allocations and memoization stay outside it.
    // `strong_count == 1` checks that this is the final Arc, so the drop window
    // measures the artifact's own allocations rather than fixture state.
    drop(fixture);
    assert_eq!(
        Arc::strong_count(&artifact),
        1,
        "materialized artifact must have one owner before its drop window"
    );
    let estimate = semantic_artifact_retained_bytes(&artifact);
    let before = live();
    drop(artifact);
    let after = live();
    Measured {
        label: "materialized",
        estimate,
        requested: before.0 - after.0,
        usable: before.1 - after.1,
        jemalloc: before.2 - after.2,
    }
    .render(out)
    .into_iter()
    .for_each(|violation| violations.push(violation));
}

#[test]
#[hardwon("#16289: the retained-byte estimate charged about 2.3 times the live heap")]
fn retained_byte_estimate_covers_the_live_heap_of_each_artifact() {
    let mut rendered = String::new();
    let mut violations = Vec::new();
    for (heading, name) in [
        ("rust sample.rs", "sample.rs"),
        ("go sample.go", "sample.go"),
        ("python sample.py", "sample.py"),
    ] {
        rendered.push_str(&format!("== {heading}\n"));
        match name {
            "sample.rs" => measure_stored(
                &brokk_bifrost_rust_analysis::analyzer::rust::adapter::RustAdapter::for_tests(),
                Language::Rust,
                "rust",
                name,
                &mut rendered,
                &mut violations,
            ),
            "sample.go" => measure_stored(
                &brokk_bifrost_go_analysis::analyzer::go::adapter::GoAdapter::default(),
                Language::Go,
                "go",
                name,
                &mut rendered,
                &mut violations,
            ),
            _ => measure_materialized(Language::Python, name, &mut rendered, &mut violations),
        }
    }
    let expected = Path::new(FIXTURES).join("expected.txt");
    if std::env::var_os("BIFROST_BLESS").is_some_and(|value| value == "1") {
        std::fs::write(&expected, &rendered).unwrap();
        println!("{rendered}");
        assert!(violations.is_empty(), "{violations:#?}");
        return;
    }
    assert!(violations.is_empty(), "{violations:#?}\n{rendered}");
    let want = std::fs::read_to_string(&expected)
        .unwrap_or_else(|error| panic!("read {expected:?}: {error}; run with BIFROST_BLESS=1"));
    assert_eq!(rendered, want, "rerun with BIFROST_BLESS=1 to accept");
}
