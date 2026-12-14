use crate::analyzer::rust::RustAnalyzer;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery;

use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
use rustdoc_types::{Id, Item, ItemEnum, Visibility};

pub(crate) fn model_scope(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    snapshot: Option<
        std::sync::Arc<
            brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
        >,
    >,
) -> brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope<'_> {
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        SemanticModelActivationRead, SemanticModelOverlayStatus,
    };
    let status = if snapshot.is_some() {
        SemanticModelOverlayStatus::Ready
    } else {
        SemanticModelOverlayStatus::NoModels
    };
    brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::with_semantic_model_activation_read(
        analyzer, SemanticModelActivationRead::for_test(snapshot, status),
    )
}

#[track_caller]
pub(crate) fn project<R: AsRef<str>, C: AsRef<str>>(
    files: &[(R, C)],
) -> (tempfile::TempDir, RustAnalyzer) {
    let (temp, analyzer) = lazy_project(files);
    let _ = analyzer.get_analyzed_files();
    prepare_rust_for_test(&analyzer);
    (temp, analyzer)
}

/// Attempt Rust resolution preparation for a fixture whose listing or inputs
/// are deliberately incomplete, so the attempt may legitimately fail closed.
#[track_caller]
pub(crate) fn attempt_rust_for_test(
    analyzer: &RustAnalyzer,
) -> brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome {
    use brokk_bifrost_analysis::analyzer::IAnalyzer;
    let cancellation = CancellationToken::default();
    analyzer
        .ensure_resolution_for_tool(&cancellation, &cancellation)
        .expect("attempt fixture Rust resolution")
}

#[track_caller]
pub(crate) fn prepare_rust_for_test(analyzer: &RustAnalyzer) {
    use brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome;
    let outcome = attempt_rust_for_test(analyzer);
    assert!(
        matches!(outcome, ResolutionEnsureOutcome::Ready(_)),
        "{outcome:?}"
    );
}

/// Attempt Rust resolution preparation on a fixture workspace and return the
/// outcome without requiring it to be ready.
#[track_caller]
pub(crate) fn attempt_rust_workspace_resolution_for_test(
    workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
) -> Result<
    brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome,
    brokk_bifrost_analysis::analyzer::store::StoreError,
> {
    let cancellation = CancellationToken::default();
    workspace.ensure_resolution_for_languages(&[Language::Rust], &cancellation, &cancellation)
}

/// Prepare Rust resolution on a workspace built by a fixture, as the workspace
/// owner would on the first Rust query.
#[track_caller]
pub(crate) fn prepare_rust_workspace_for_test(
    workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
) {
    let outcome = attempt_rust_workspace_resolution_for_test(workspace)
        .expect("attempt workspace Rust resolution");
    assert!(
        matches!(
            outcome,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{outcome:?}"
    );
}

/// A language-agnostic analyzer fixture over Rust `files` whose Rust resolution
/// is already prepared, as the eager analyzer build used to leave it.
#[track_caller]
pub(crate) fn ready_analyzer_fixture(
    files: &[(&str, &str)],
) -> brokk_bifrost_analysis::test_support::AnalyzerFixture {
    let fixture = brokk_bifrost_analysis::test_support::AnalyzerFixture::new_for_language(
        Language::Rust,
        files,
    );
    prepare_rust_workspace_for_test(&fixture.analyzer);
    fixture
}

#[track_caller]
pub(crate) fn lazy_project<R: AsRef<str>, C: AsRef<str>>(
    files: &[(R, C)],
) -> (tempfile::TempDir, RustAnalyzer) {
    let mut builder = crate::inline_project::InlineTestProject::with_language(Language::Rust);
    for (relative_path, body) in files {
        builder = builder.file(relative_path.as_ref(), body.as_ref());
    }
    let fixture = builder.build();
    let analyzer = RustAnalyzer::from_project(fixture.project().clone());
    let temp = fixture.into_temp_dir();
    (temp, analyzer)
}

#[track_caller]
pub(crate) fn inline_source_project(
    package_name: &str,
    source: &str,
) -> (crate::inline_project::BuiltInlineTestProject, RustAnalyzer) {
    let manifest =
        format!("[package]\nname = \"{package_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n");
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", manifest)
        .file("src/lib.rs", source)
        .build();
    let analyzer = RustAnalyzer::new(fixture.project_dyn());
    prepare_rust_for_test(&analyzer);
    (fixture, analyzer)
}

/// A Rust analyzer over the directory `root` whose source listing is certified.
///
/// Uses the production filesystem project's listing and snapshot build path.
#[track_caller]
pub(crate) fn certified_analyzer(
    root: &std::path::Path,
) -> (
    brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
    RustAnalyzer,
) {
    certified_analyzer_with_config(
        root,
        brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
    )
}

fn build_certified_workspace(
    root: &std::path::Path,
    config: brokk_bifrost_core::analyzer::config::AnalyzerConfig,
) -> brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer {
    let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
        config.retention_budget_bytes(),
    );
    brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_footgun_with_budget(
        crate::inline_project::certified_project_at(root),
        config,
        &budget,
    )
    .expect("certified fixture workspace builds")
}

/// [`certified_analyzer`] for a fixture whose input deliberately makes Rust
/// resolution preparation fail closed (an unreadable or malformed configuration). The
/// attempt is made and its outcome is the caller's to observe through the
/// analyzer's incomplete reads, as the eager build left it.
#[track_caller]
pub(crate) fn certified_analyzer_attempting_resolution(
    root: &std::path::Path,
    expected_error: &str,
) -> (
    brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
    RustAnalyzer,
) {
    let workspace = build_certified_workspace(root, Default::default());
    if let Err(error) = attempt_rust_workspace_resolution_for_test(&workspace) {
        assert!(error.to_string().contains(expected_error), "{error}");
    }
    workspace
        .ensure_semantic_ir_for_languages(
            &[Language::Rust],
            &CancellationToken::default(),
            &CancellationToken::default(),
        )
        .expect("attempt fixture Rust semantic IR");
    let analyzer =
        brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<RustAnalyzer>(
            workspace.analyzer(),
        )
        .expect("workspace contains the Rust analyzer")
        .clone();
    (workspace, analyzer)
}

#[track_caller]
pub(crate) fn certified_analyzer_with_config(
    root: &std::path::Path,
    config: brokk_bifrost_core::analyzer::config::AnalyzerConfig,
) -> (
    brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
    RustAnalyzer,
) {
    let workspace = build_certified_workspace(root, config);
    prepare_rust_workspace_for_test(&workspace);
    // The fixture materializes stored semantic IR directly. A cold parse
    // persists canonical source and resolution only, so ensure the Rust IR the
    // guarded readers expect, as the pre-deferral parse did implicitly.
    let outcome = workspace
        .ensure_semantic_ir_for_languages(
            &[Language::Rust],
            &CancellationToken::default(),
            &CancellationToken::default(),
        )
        .expect("ensure fixture Rust semantic IR");
    assert!(
        matches!(
            outcome,
            brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Ready(_)
        ),
        "{outcome:?}"
    );
    // Semantic IR publication advances the store write epoch. Refresh the
    // placement witness before these direct, low-level fixture reads.
    prepare_rust_workspace_for_test(&workspace);
    let analyzer =
        brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<RustAnalyzer>(
            workspace.analyzer(),
        )
        .expect("workspace contains the Rust analyzer")
        .clone();
    (workspace, analyzer)
}

/// A temporary directory of fixture files and the workspace that certified its
/// listing. The analyzer cloned from the workspace is valid while this lives.
pub(crate) struct CertifiedFixture {
    _temp: tempfile::TempDir,
    _workspace: brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
}

/// [`project`] with a certified listing, so route answers are complete.
#[track_caller]
pub(crate) fn certified_project<R: AsRef<str>, C: AsRef<str>>(
    files: &[(R, C)],
) -> (CertifiedFixture, RustAnalyzer) {
    let (temp, _uncertified) = lazy_project(files);
    let (workspace, analyzer) = certified_analyzer(temp.path());
    let _ = analyzer.get_analyzed_files();
    (
        CertifiedFixture {
            _temp: temp,
            _workspace: workspace,
        },
        analyzer,
    )
}

/// Select a fixture file without confusing dependency crates with the caller.
#[track_caller]
pub(crate) fn exact_analyzed_file(analyzer: &RustAnalyzer, path: &str) -> ProjectFile {
    analyzer
        .get_analyzed_files()
        .into_iter()
        .find(|file| file.rel_path() == std::path::Path::new(path))
        .unwrap_or_else(|| panic!("{path} is analyzed"))
}

pub(crate) fn analyzed_file(analyzer: &RustAnalyzer, suffix: &str) -> ProjectFile {
    analyzer
        .get_analyzed_files()
        .into_iter()
        .find(|file| file.rel_path().ends_with(suffix))
        .unwrap_or_else(|| panic!("{suffix} is analyzed"))
}

pub(crate) fn bounded_receiver_query<'a>(
    analyzer: &'a RustAnalyzer,
    file: &'a ProjectFile,
    source: &'a str,
    tree: Option<&'a tree_sitter::Tree>,
    site: &'a ResolvedReferenceSite,
    budget: ReceiverAnalysisBudget,
    cancellation: Option<&'a CancellationToken>,
) -> BoundedReceiverQuery<'a> {
    BoundedReceiverQuery {
        analyzer,
        file,
        source,
        tree,
        site,
        budget,
        cancellation,
    }
}

pub(crate) fn rustdoc_item(
    id: u32,
    name: Option<&str>,
    visibility: Visibility,
    inner: ItemEnum,
) -> Item {
    Item {
        id: Id(id),
        crate_id: 0,
        name: name.map(str::to_owned),
        span: None,
        visibility,
        docs: None,
        links: std::collections::HashMap::new(),
        attrs: Vec::new(),
        deprecation: None,
        stability: None,
        const_stability: None,
        inner,
    }
}

// Inject the stopped provider answer at the demand boundary, while retaining
// the real selection, Main bridge and deferred completion machinery (#12928).
thread_local! {
    pub(super) static LOCAL_GLOB_DEMAND_FAULT: std::cell::RefCell<Option<Result<(), brokk_bifrost_analysis::analyzer::store::StoreError>>> = const { std::cell::RefCell::new(None) };
}

pub(super) fn with_local_glob_demand_fault<T>(
    fault: Result<(), brokk_bifrost_analysis::analyzer::store::StoreError>,
    run: impl FnOnce() -> T,
) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            LOCAL_GLOB_DEMAND_FAULT.with(|slot| {
                slot.take();
            });
        }
    }
    LOCAL_GLOB_DEMAND_FAULT.with(|slot| {
        assert!(slot.replace(Some(fault)).is_none());
    });
    let _reset = Reset;
    run()
}

thread_local! {
    pub(super) static UNAVAILABLE_HIERARCHY_FACTS: std::cell::RefCell<Option<(ProjectFile, usize, usize)>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) fn with_unavailable_hierarchy_facts<T>(
    file: ProjectFile,
    run: impl FnOnce() -> T,
) -> (T, usize) {
    with_unavailable_hierarchy_facts_after(file, 0, run)
}

pub(super) fn with_unavailable_hierarchy_facts_after<T>(
    file: ProjectFile,
    skip: usize,
    run: impl FnOnce() -> T,
) -> (T, usize) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            UNAVAILABLE_HIERARCHY_FACTS.with(|slot| {
                slot.take();
            });
        }
    }
    UNAVAILABLE_HIERARCHY_FACTS.with(|slot| assert!(slot.replace(Some((file, 0, skip))).is_none()));
    let _reset = Reset;
    let value = run();
    let hits = UNAVAILABLE_HIERARCHY_FACTS.with(|slot| slot.borrow().as_ref().unwrap().1);
    (value, hits)
}

thread_local! {
    pub(super) static CANCEL_HIERARCHY_FACTS: std::cell::RefCell<Option<(ProjectFile, usize)>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) fn with_cancelled_hierarchy_facts<T>(
    file: ProjectFile,
    run: impl FnOnce() -> T,
) -> (T, usize) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            CANCEL_HIERARCHY_FACTS.with(|slot| {
                slot.take();
            });
        }
    }
    CANCEL_HIERARCHY_FACTS.with(|slot| assert!(slot.replace(Some((file, 0))).is_none()));
    let _reset = Reset;
    let value = run();
    let hits = CANCEL_HIERARCHY_FACTS.with(|slot| slot.borrow().as_ref().unwrap().1);
    (value, hits)
}

/// How an injected inventory read fails.
#[derive(Clone, Copy)]
pub(super) enum InventoryFault {
    /// A recorded store failure, which reaches the census as `Unavailable`.
    Store,
    Cancelled,
}

/// Where an injected failure lands: one inventory kind, or the per-declaration
/// trait-spelling read.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FaultSite {
    Inventory(brokk_bifrost_analysis::analyzer::read_ledger::LookupKind),
    TraitSpellings,
}

impl From<brokk_bifrost_analysis::analyzer::read_ledger::LookupKind> for FaultSite {
    fn from(kind: brokk_bifrost_analysis::analyzer::read_ledger::LookupKind) -> Self {
        Self::Inventory(kind)
    }
}

/// Sites to fail, each after `skip` successful reads, with the number of reads
/// of that site seen so far.
type InventoryFaults = Vec<(FaultSite, InventoryFault, usize, usize)>;

thread_local! {
    pub(super) static INVENTORY_FAULT: std::cell::RefCell<InventoryFaults> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// The injected failure for the next read at `site`, if any.
pub(super) fn injected_fault(site: FaultSite) -> Option<InventoryFault> {
    INVENTORY_FAULT.with(|slot| {
        slot.borrow_mut()
            .iter_mut()
            .find(|(failing, ..)| *failing == site)
            .and_then(|(_, fault, skip, hits)| {
                *hits += 1;
                (*hits > *skip).then_some(*fault)
            })
    })
}

/// Fail every read of one site; returns how many reads were seen.
pub(super) fn with_inventory_fault<T>(
    site: impl Into<FaultSite>,
    fault: InventoryFault,
    run: impl FnOnce() -> T,
) -> (T, usize) {
    let (value, hits) = with_inventory_faults(&[(site.into(), fault, 0)], run);
    (value, hits[0])
}

/// Fail reads of several sites, each after `skip` successful reads; returns how
/// many reads of each were seen.
pub(super) fn with_inventory_faults<T>(
    faults: &[(FaultSite, InventoryFault, usize)],
    run: impl FnOnce() -> T,
) -> (T, Vec<usize>) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            INVENTORY_FAULT.with(|slot| slot.take());
        }
    }
    INVENTORY_FAULT.with(|slot| {
        assert!(slot.borrow().is_empty());
        *slot.borrow_mut() = faults
            .iter()
            .map(|&(site, fault, skip)| (site, fault, skip, 0))
            .collect();
    });
    let _reset = Reset;
    let value = run();
    let hits = INVENTORY_FAULT.with(|slot| slot.borrow().iter().map(|fault| fault.3).collect());
    (value, hits)
}

thread_local! {
    pub(super) static UNAVAILABLE_MACRO_DECISIONS: std::cell::RefCell<Option<(ProjectFile, usize)>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) fn with_unavailable_macro_decisions<T>(
    file: ProjectFile,
    run: impl FnOnce() -> T,
) -> (T, usize) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            UNAVAILABLE_MACRO_DECISIONS.with(|slot| {
                slot.take();
            });
        }
    }
    UNAVAILABLE_MACRO_DECISIONS.with(|slot| assert!(slot.replace(Some((file, 0))).is_none()));
    let _reset = Reset;
    let value = run();
    let hits = UNAVAILABLE_MACRO_DECISIONS.with(|slot| slot.borrow().as_ref().unwrap().1);
    (value, hits)
}

thread_local! {
    pub(super) static UNAVAILABLE_DECLARATION_FACTS: std::cell::RefCell<Option<ProjectFile>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) fn with_unavailable_declaration_facts<T>(
    file: ProjectFile,
    run: impl FnOnce() -> T,
) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            UNAVAILABLE_DECLARATION_FACTS.with(|slot| {
                slot.take();
            });
        }
    }
    UNAVAILABLE_DECLARATION_FACTS.with(|slot| assert!(slot.replace(Some(file)).is_none()));
    let _reset = Reset;
    run()
}
