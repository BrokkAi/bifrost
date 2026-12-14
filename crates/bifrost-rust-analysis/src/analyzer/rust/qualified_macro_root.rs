//! Selected, recorded proof of a qualified logging macro root.
use super::{RustAnalyzer, route_kinds};
use brokk_bifrost_analysis::analyzer::QueryScope;
use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerQueryScope, IAnalyzer};
use brokk_bifrost_analysis::analyzer::operation::RustSelectedOperation;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
use brokk_bifrost_analysis::analyzer::usages::call_relations::{
    CallDispatchSourceWitness, SpecialDispatchMemos,
};
use brokk_bifrost_core::analyzer::model::{ProjectFile, StructuredImportPathKind};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_rust::graph_support::RustSource;
use brokk_bifrost_rust::root_binding::{
    RustCrateRootStatus, RustOpaqueRegionKind, RustRootBinder, RustRootBindingSite,
    RustRootBindingSiteKind, RustRootBindingStop, rust_root_binding_bounded,
};
use brokk_bifrost_rust::std_path_frontier::RustFrontierNamespace;
use brokk_bifrost_semantic::analyzer::semantic::derivation::{Demanded, UnavailableCause};

/// The dispatched invocation the root proof must describe.
///
/// The proof parses the physical source, where an invocation inside a macro
/// token-tree operand is not an invocation of its own. Supplying the expected
/// site lets the proof reject the enclosing macro instead of proving its root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct QualifiedLoggingSite {
    pub start_byte: usize,
    pub path_start_byte: usize,
    pub path_end_byte: usize,
}

/// The selected package plus the dependency boundary it was selected through.
///
/// A workspace package merely named `log` is not the published log crate; a
/// consumer that models the published crate's macro expansion must require
/// `external`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct QualifiedLoggingRoot {
    pub package: String,
    pub external: bool,
}

/// The typed cause behind an open qualified-root answer.
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub(crate) enum QualifiedRootFailure {
    /// The session's selected operation could not open.
    OpenUnavailable(String),
    /// The session's selected operation was stale.
    OpenStale(String),
    /// The store failed while opening the session's selected operation.
    OpenStoreError(String),
    /// The selected bytes do not match the dispatched site or its source
    /// snapshot (`snapshot_stale`).
    SourceMismatch,
    /// The dispatched site needs an operand-fragment proof that is not
    /// available: an unsupported wrapper, a missing intermediate, or a site
    /// that is not in the parsed operand tree.
    Fragment(String),
    /// A bounded proof ran out of work.
    Budget,
    /// A selected read was unavailable or incomplete.
    Provider(String),
}

impl QualifiedRootFailure {
    pub(crate) fn describe(&self) -> String {
        match self {
            Self::OpenUnavailable(reason) => {
                format!("selected operation unavailable: {reason}")
            }
            Self::OpenStale(reason) => {
                format!("snapshot_stale: selected operation stale: {reason}")
            }
            Self::OpenStoreError(reason) => format!("selected operation store error: {reason}"),
            Self::SourceMismatch => {
                "snapshot_stale: the dispatched site does not match the selected source".to_owned()
            }
            Self::Fragment(reason) => format!("fragment proof unavailable: {reason}"),
            Self::Budget => "budget exhausted".to_owned(),
            Self::Provider(reason) => format!("selected read unavailable: {reason}"),
        }
    }
}

/// The root answer for one dispatched qualified logging site.
#[derive(Debug)]
#[doc(hidden)]
pub(crate) enum QualifiedRootOutcome {
    Root(QualifiedLoggingRoot),
    /// The site provably does not name an external log root.
    NoRoot,
    /// The request stopped before it could answer.
    Cancelled,
    /// The proof could not answer; the cause is typed, not a missing value.
    Operational(QualifiedRootFailure),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RootStop {
    Cancelled,
    Operational(QualifiedRootFailure),
}

pub(crate) type RootResult<T> = Result<T, RootStop>;

impl RootStop {
    fn provider(reason: impl Into<String>) -> Self {
        Self::Operational(QualifiedRootFailure::Provider(reason.into()))
    }
}

impl From<UnavailableCause> for RootStop {
    fn from(cause: UnavailableCause) -> Self {
        match cause {
            UnavailableCause::Cancelled => Self::Cancelled,
            UnavailableCause::Failed(reason) if reason.contains("budget") => {
                Self::Operational(QualifiedRootFailure::Budget)
            }
            other => Self::provider(format!("{other:?}")),
        }
    }
}

fn to_unavailable(stop: RootStop) -> UnavailableCause {
    match stop {
        RootStop::Cancelled => UnavailableCause::Cancelled,
        RootStop::Operational(QualifiedRootFailure::Budget) => {
            UnavailableCause::Failed("budget".into())
        }
        RootStop::Operational(failure) => UnavailableCause::Failed(failure.describe().into()),
    }
}

/// The session's admitted overlay inputs.
///
/// Admission scans the dirty and overlay files once per dispatch session. The
/// admitted masks and content mounts are owned `Send + Sync` data, cached in
/// the session's `SpecialDispatchMemos`; each site then opens a cheap selected
/// operation over that admission instead of re-admitting the overlays.
pub(crate) struct QualifiedRootAdmission {
    snapshot: brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
    masks: Vec<brokk_bifrost_resolution::operation::selection::SelectedResolutionOverlayMask>,
    content_mounts:
        Vec<brokk_bifrost_resolution::operation::selection::SelectedResolutionContentMountRequest>,
}

impl QualifiedRootAdmission {
    /// Conservative owned bytes of the cached admission: the mask and mount
    /// records, their paths, and a fixed allowance for the witness-owned
    /// strings a mount carries.
    fn retained_bytes(&self) -> usize {
        let mut bytes = std::mem::size_of::<Self>();
        for mask in &self.masks {
            bytes = bytes
                .saturating_add(std::mem::size_of_val(mask))
                .saturating_add(mask.storage_language().len())
                .saturating_add(mask.persisted_relative_path().len());
        }
        for mount in &self.content_mounts {
            bytes = bytes
                .saturating_add(std::mem::size_of_val(mount))
                .saturating_add(mount.persisted_relative_path().len())
                .saturating_add(256);
        }
        bytes
    }
}

#[cfg(test)]
thread_local! {
    static QUALIFIED_ROOT_ADMISSIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn reset_qualified_root_admissions() {
    QUALIFIED_ROOT_ADMISSIONS.with(|admissions| admissions.set(0));
}

#[cfg(test)]
pub(crate) fn qualified_root_admissions() -> usize {
    QUALIFIED_ROOT_ADMISSIONS.with(std::cell::Cell::get)
}

/// The session's admitted overlay inputs, computed once and reused.
pub(crate) fn qualified_root_admission(
    rust: &RustAnalyzer,
    memos: &mut SpecialDispatchMemos,
    cancellation: &CancellationToken,
) -> RootResult<std::sync::Arc<QualifiedRootAdmission>> {
    use brokk_bifrost_analysis::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome;

    if cancellation.is_cancelled() {
        return Err(RootStop::Cancelled);
    }
    let snapshots = rust.inner.selected_workspace_snapshots();
    let snapshot = snapshots
        .get("rust")
        .cloned()
        .ok_or_else(|| RootStop::provider("selected Rust snapshot unavailable"))?;
    if let Some(cached) = memos.session_value::<QualifiedRootAdmission>()
        && cached.snapshot == snapshot
    {
        return Ok(cached);
    }
    #[cfg(test)]
    QUALIFIED_ROOT_ADMISSIONS.with(|admissions| admissions.set(admissions.get() + 1));
    let outcome = rust
        .inner
        .selected_rust_resolution_overlay_inputs(snapshots.as_ref(), cancellation);
    if cancellation.is_cancelled() {
        return Err(RootStop::Cancelled);
    }
    let (masks, content_mounts) = match outcome {
        Ok(SelectedResolutionOverlayInputsOutcome::Ready {
            masks,
            content_mounts,
        }) => (masks, content_mounts),
        Ok(SelectedResolutionOverlayInputsOutcome::Cancelled) => {
            return Err(RootStop::Cancelled);
        }
        Ok(SelectedResolutionOverlayInputsOutcome::Stale(reason)) => {
            return Err(RootStop::Operational(QualifiedRootFailure::OpenStale(
                format!("{reason:?}"),
            )));
        }
        Ok(SelectedResolutionOverlayInputsOutcome::Unavailable(reason)) => {
            return Err(RootStop::Operational(
                QualifiedRootFailure::OpenUnavailable(format!("{reason:?}")),
            ));
        }
        Err(error) => {
            rust.inner.record_store_error(error);
            return Err(RootStop::Operational(QualifiedRootFailure::OpenStoreError(
                "selected overlay admission failed".to_owned(),
            )));
        }
    };
    let admission = std::sync::Arc::new(QualifiedRootAdmission {
        snapshot,
        masks,
        content_mounts,
    });
    memos.set_session_value(
        std::sync::Arc::clone(&admission),
        admission.retained_bytes(),
        &rust._retention_budget,
    );
    Ok(admission)
}

/// Open one selected operation over the session's cached admission.
pub(crate) fn open_qualified_root_operation<'a>(
    rust: &'a RustAnalyzer,
    admission: &QualifiedRootAdmission,
    cancellation: &CancellationToken,
) -> RootResult<Box<dyn RustSelectedOperation<'a> + 'a>> {
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage;
    use brokk_bifrost_resolution::operation::open::SelectedResolutionOperationOpenApi;

    if cancellation.is_cancelled() {
        return Err(RootStop::Cancelled);
    }
    let snapshots = rust.inner.selected_workspace_snapshots();
    let languages = [SelectedResolutionLanguage::new(
        "rust",
        brokk_bifrost_core::analyzer::model::Language::Rust,
    )];
    let input = rust
        .selected_resolution_operation_input(snapshots.as_ref(), &languages, &admission.masks)
        .with_content_mounts(admission.content_mounts.clone());
    let outcome = SelectedResolutionOperationOpenApi::open_selected_operation(
        rust.inner.analyzer_store().as_ref(),
        input,
        cancellation,
    );
    if cancellation.is_cancelled() {
        return Err(RootStop::Cancelled);
    }
    match outcome {
        Ok(SelectedOperationOpenOutcome::Ready(operation)) => Ok(operation),
        Ok(SelectedOperationOpenOutcome::Cancelled) => Err(RootStop::Cancelled),
        Ok(SelectedOperationOpenOutcome::Unavailable(reason)) => Err(RootStop::Operational(
            QualifiedRootFailure::OpenUnavailable(format!("{reason:?}")),
        )),
        Ok(SelectedOperationOpenOutcome::Stale(reason)) => Err(RootStop::Operational(
            QualifiedRootFailure::OpenStale(format!("{reason:?}")),
        )),
        Err(error) => {
            rust.inner.record_store_error(error);
            Err(RootStop::Operational(QualifiedRootFailure::OpenStoreError(
                "selected operation open failed".to_owned(),
            )))
        }
    }
}

/// Revalidate the per-site selection before its proven root is published.
///
/// `finish_native` rechecks the analyzer generation, the mount inventory and
/// the content-mount overlay authority against the view the operation opened.
/// A stale view must not publish a root from the earlier selection.
fn finish_qualified_root(
    analyzer: &RustAnalyzer,
    operation: &mut dyn RustSelectedOperation<'_>,
    root: QualifiedLoggingRoot,
    cancellation: &CancellationToken,
) -> QualifiedRootOutcome {
    use brokk_bifrost_analysis::analyzer::operation::SelectedOperationExt;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome;
    use brokk_bifrost_resolution::resolution::model::ResolutionCompletion;

    if cancellation.is_cancelled() {
        return QualifiedRootOutcome::Cancelled;
    }
    match operation.finish_native(root, &ResolutionCompletion::Complete, cancellation) {
        Ok(SelectedResolutionOperationOutcome::Native(root)) => QualifiedRootOutcome::Root(root),
        Ok(SelectedResolutionOperationOutcome::Cancelled(_)) => QualifiedRootOutcome::Cancelled,
        Ok(SelectedResolutionOperationOutcome::Stale(reason)) => QualifiedRootOutcome::Operational(
            QualifiedRootFailure::OpenStale(format!("{reason:?}")),
        ),
        Ok(SelectedResolutionOperationOutcome::Unavailable(reason)) => {
            QualifiedRootOutcome::Operational(QualifiedRootFailure::Provider(format!(
                "selected operation finish unavailable: {reason:?}"
            )))
        }
        Err(error) => {
            analyzer.inner.record_store_error(error);
            QualifiedRootOutcome::Operational(QualifiedRootFailure::Provider(
                "selected operation finish failed".to_owned(),
            ))
        }
    }
}

/// Prove the root for one dispatched site. Cancellation is checked before any
/// interpretation, so a cancelled request never answers `NoRoot`.
pub(crate) fn prove_qualified_root(
    analyzer: &RustAnalyzer,
    operation: &mut dyn RustSelectedOperation<'_>,
    file: &ProjectFile,
    site: QualifiedLoggingSite,
    caller_source: &str,
    caller_witness: Option<&CallDispatchSourceWitness>,
    cancellation: &CancellationToken,
) -> QualifiedRootOutcome {
    if cancellation.is_cancelled() {
        return QualifiedRootOutcome::Cancelled;
    }
    let result = prove_with_operation(
        analyzer,
        operation,
        file,
        site,
        caller_source,
        caller_witness,
        cancellation,
    );
    if cancellation.is_cancelled() {
        return QualifiedRootOutcome::Cancelled;
    }
    match result {
        Ok(Some(root)) => finish_qualified_root(analyzer, operation, root, cancellation),
        Ok(None) => QualifiedRootOutcome::NoRoot,
        Err(RootStop::Cancelled) => QualifiedRootOutcome::Cancelled,
        Err(RootStop::Operational(failure)) => QualifiedRootOutcome::Operational(failure),
    }
}

struct ResolvedQualifiedSite {
    root: String,
    member: String,
    binding_byte: usize,
    leading_absolute: bool,
    fragments: Vec<tree_sitter::Tree>,
}

fn find_macro_invocation(tree: &tree_sitter::Tree, start: usize) -> Option<tree_sitter::Node<'_>> {
    let mut node = tree
        .root_node()
        .named_descendant_for_byte_range(start, start.checked_add(1)?)?;
    loop {
        if node.kind() == "macro_invocation" && node.start_byte() == start {
            return Some(node);
        }
        node = node.parent()?;
    }
}

/// Locate the dispatched site in the parsed operand tree, following only
/// proven std/core/alloc runtime-wrapper operands from the physical tree.
fn resolve_qualified_site(
    analyzer: &RustAnalyzer,
    syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
    caller_source: &str,
    site: QualifiedLoggingSite,
    file: &ProjectFile,
    cancellation: &CancellationToken,
    scope: &AnalyzerQueryScope<'_>,
) -> RootResult<Option<ResolvedQualifiedSite>> {
    brokk_bifrost_rust::graph_support::with_usage_read_frame(analyzer, || {
        resolve_qualified_site_inner(
            analyzer,
            syntax,
            caller_source,
            site,
            file,
            cancellation,
            scope,
        )
    })
}

fn resolve_qualified_site_inner(
    analyzer: &RustAnalyzer,
    syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
    caller_source: &str,
    site: QualifiedLoggingSite,
    file: &ProjectFile,
    cancellation: &CancellationToken,
    scope: &AnalyzerQueryScope<'_>,
) -> RootResult<Option<ResolvedQualifiedSite>> {
    use brokk_bifrost_rust::format_args::rust_macro_runtime_layout;
    use brokk_bifrost_rust::graph_support::{rust_path_is_leading_absolute, rust_path_segments};
    use brokk_bifrost_rust::macro_matcher::{
        parse_macro_operands, rust_standard_macro_root_is_shadowed_in_scopes,
    };

    let fragment_limit =
        |reason: &str| RootStop::Operational(QualifiedRootFailure::Fragment(reason.to_owned()));
    let keep_going = || !cancellation.is_cancelled();
    let mut walks = None;
    let mut fragments: Vec<tree_sitter::Tree> = Vec::new();
    let mut current = syntax.tree().clone();
    let mut binding_byte = None;
    for _ in 0..32 {
        check_cancelled(cancellation)?;
        if let Some(invocation) = find_macro_invocation(&current, site.start_byte) {
            let path = invocation
                .child_by_field_name("macro")
                .ok_or_else(|| fragment_limit("the dispatched path is unavailable"))?;
            if path.start_byte() != site.path_start_byte || path.end_byte() != site.path_end_byte {
                return Err(if fragments.is_empty() {
                    RootStop::Operational(QualifiedRootFailure::SourceMismatch)
                } else {
                    fragment_limit("the parsed operand invocation does not match the dispatch site")
                });
            }
            let leading_absolute = rust_path_is_leading_absolute(path);
            let segments = rust_path_segments(path)
                .ok_or_else(|| fragment_limit("the dispatched path has no segments"))?;
            let [root, member] = segments.as_slice() else {
                return Ok(None);
            };
            let root = brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                brokk_bifrost_rust::declarations::rust_node_text(*root, caller_source),
            );
            let member = brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                brokk_bifrost_rust::declarations::rust_node_text(*member, caller_source),
            );
            return Ok(Some(ResolvedQualifiedSite {
                root: root.to_owned(),
                member: member.to_owned(),
                binding_byte: binding_byte.unwrap_or(invocation.start_byte()),
                leading_absolute,
                fragments,
            }));
        }
        let mut containing = current
            .root_node()
            .named_descendant_for_byte_range(site.start_byte, site.start_byte + 1)
            .ok_or_else(|| fragment_limit("the dispatched bytes are outside the parsed tree"))?;
        while containing.kind() != "macro_invocation" {
            containing = containing
                .parent()
                .ok_or_else(|| fragment_limit("no enclosing invocation holds the site"))?;
        }
        if containing.start_byte() >= site.start_byte {
            return Err(fragment_limit(
                "the enclosing invocation does not hold the site",
            ));
        }
        let path = containing
            .child_by_field_name("macro")
            .ok_or_else(|| fragment_limit("the enclosing path is unavailable"))?;
        let segments = rust_path_segments(path)
            .ok_or_else(|| fragment_limit("the enclosing path has no segments"))?;
        let [owner, member] = segments.as_slice() else {
            return Err(fragment_limit(
                "the enclosing wrapper is not a two-segment standard path",
            ));
        };
        let owner = brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
            brokk_bifrost_rust::declarations::rust_node_text(*owner, caller_source),
        );
        let member = brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
            brokk_bifrost_rust::declarations::rust_node_text(*member, caller_source),
        );
        if rust_macro_runtime_layout(owner, member).is_none() {
            return Err(fragment_limit(&format!(
                "enclosing wrapper {owner}::{member} has no proven runtime layout"
            )));
        }
        if !matches!(owner, "std" | "core" | "alloc") {
            return Err(fragment_limit(&format!(
                "enclosing wrapper root {owner:?} is not a standard crate"
            )));
        }
        let leading_absolute = rust_path_is_leading_absolute(path);
        if walks.is_none() {
            walks = Some(
                brokk_bifrost_rust::usage_walks::RustUsageWalks::new_while(
                    analyzer,
                    scope.token(),
                    &keep_going,
                )
                .map_err(|error| {
                    RootStop::provider(format!("operand wrapper walks unavailable: {error:?}"))
                })?,
            );
        }
        let wrapper_scope = super::format_macro_dispatch::RustMacroSourceScope {
            byte: containing.start_byte(),
            leading_absolute,
            fragments: &fragments,
            source: caller_source,
        };
        match rust_standard_macro_root_is_shadowed_in_scopes(
            analyzer,
            walks.as_ref().expect("walks were created above"),
            file,
            owner,
            &wrapper_scope,
        ) {
            Ok(false) => {}
            Ok(true) => {
                check_cancelled(cancellation)?;
                return Ok(None);
            }
            Err(error) => {
                return Err(RootStop::provider(format!(
                    "enclosing wrapper identity unavailable: {error:?}"
                )));
            }
        }
        binding_byte.get_or_insert(containing.start_byte());
        let operands = parse_macro_operands(containing, caller_source)
            .ok_or_else(|| fragment_limit("the enclosing operands are not parseable"))?;
        let operand = operands
            .into_iter()
            .find(|operand| {
                operand.binding.start_byte <= site.start_byte
                    && site.start_byte < operand.binding.end_byte
            })
            .ok_or_else(|| fragment_limit("no enclosing operand holds the site"))?;
        fragments.push(operand.tree);
        current = fragments
            .last()
            .expect("an operand was just pushed")
            .clone();
    }
    Err(fragment_limit(
        "operand nesting exceeds the supported depth",
    ))
}

fn prove_with_operation(
    analyzer: &RustAnalyzer,
    operation: &mut dyn RustSelectedOperation<'_>,
    file: &ProjectFile,
    site: QualifiedLoggingSite,
    caller_source: &str,
    caller_witness: Option<&CallDispatchSourceWitness>,
    cancellation: &CancellationToken,
) -> RootResult<Option<QualifiedLoggingRoot>> {
    let scope = AnalyzerQueryScope::with_cancellation(analyzer, cancellation);
    selected_imports(analyzer, operation, file, cancellation)?;
    check_cancelled(cancellation)?;
    let syntax = analyzer
        .prepared_syntax(scope.token(), file)
        .ok_or_else(|| {
            if cancellation.is_cancelled() {
                RootStop::Cancelled
            } else {
                RootStop::provider("selected source syntax unavailable")
            }
        })?;
    prepared_source_is_selected(analyzer, operation, file, &syntax, cancellation)?;
    check_cancelled(cancellation)?;
    // The dispatcher parsed the caller's exact source, while `syntax` is the
    // analyzer's prepared source. A session witness carries the exact backing
    // allocation and prepared identity; an arbitrary `&str` caller still takes
    // the whole-text comparator.
    caller_source_is_selected(
        analyzer,
        operation,
        file,
        caller_source,
        caller_witness,
        cancellation,
    )?;
    check_cancelled(cancellation)?;
    let plan = resolve_qualified_site(
        analyzer,
        &syntax,
        caller_source,
        site,
        file,
        cancellation,
        &scope,
    )?
    .ok_or_else(|| {
        RootStop::Operational(QualifiedRootFailure::Fragment(
            "the dispatched site is not in the parsed operand tree".to_owned(),
        ))
    })?;
    let root = plan.root.as_str();
    let member = plan.member.as_str();
    if root != "log" || brokk_bifrost_rust::format_args::rust_logging_macro(root, member).is_none()
    {
        return Ok(None);
    }
    if plan.leading_absolute {
        return Ok(None);
    }
    let Some(binding_invocation) = find_macro_invocation(syntax.tree(), plan.binding_byte) else {
        return Err(RootStop::Operational(QualifiedRootFailure::Fragment(
            "the enclosing physical invocation is unavailable".to_owned(),
        )));
    };
    if !plan.fragments.is_empty() {
        if brokk_bifrost_rust::macro_matcher::rust_macro_fragment_root_shadow(
            syntax.tree().root_node(),
            caller_source,
            plan.binding_byte,
            "log",
        ) {
            check_cancelled(cancellation)?;
            return Ok(None);
        }
        let keep_going = || !cancellation.is_cancelled();
        let walks = brokk_bifrost_rust::usage_walks::RustUsageWalks::new_while(
            analyzer,
            scope.token(),
            &keep_going,
        )
        .map_err(|error| {
            RootStop::provider(format!("operand shadow walks unavailable: {error:?}"))
        })?;
        let shadow_scope = super::format_macro_dispatch::RustMacroSourceScope {
            byte: site.start_byte,
            leading_absolute: plan.leading_absolute,
            fragments: &plan.fragments,
            source: caller_source,
        };
        match brokk_bifrost_rust::macro_matcher::rust_macro_root_is_shadowed_in_scopes(
            analyzer,
            &walks,
            file,
            "log",
            &shadow_scope,
        ) {
            Ok(false) => {}
            Ok(true) => {
                check_cancelled(cancellation)?;
                return Ok(None);
            }
            Err(error) => {
                return Err(RootStop::provider(format!(
                    "operand log shadow proof unavailable: {error:?}"
                )));
            }
        }
    }
    if !prelude_enabled(
        analyzer,
        operation,
        file,
        syntax.source_oid(),
        plan.binding_byte,
        cancellation,
    )? {
        check_cancelled(cancellation)?;
        return Ok(None);
    }
    check_cancelled(cancellation)?;
    let _frame = analyzer
        .retained_operation_read_frame(operation)
        .map_err(|_| RootStop::provider("selected operation read frame unavailable"))?;
    let host = analyzer
        .inner
        .derivations()
        .ok_or_else(|| RootStop::provider("derivation host unavailable"))?;
    // RustOwnerProof also records route derivations through the route inventory;
    // its walk completion replays those reads (walk_completion::capture).
    let snapshot = analyzer
        .inner
        .selected_workspace_snapshots()
        .get("rust")
        .cloned()
        .ok_or_else(|| RootStop::provider("selected Rust snapshot unavailable"))?;
    let path = brokk_bifrost_core::path_utils::workspace_relative_slash_path(file.rel_path());
    let answer = analyzer.with_rust_route_inventory_cancellable(
        snapshot,
        cancellation,
        |inventory| {
            let Demanded::Available {
                value: units,
                complete: true,
                ..
            } = host.demand::<route_kinds::RustFileUnits>(analyzer, inventory, &path)
            else {
                return match host.demand::<route_kinds::RustFileUnits>(analyzer, inventory, &path) {
                    Demanded::Unavailable(cause) => Err(cause),
                    _ => Err(UnavailableCause::Incomplete(
                        brokk_bifrost_semantic::analyzer::semantic::derivation::IncompleteReason::Answer,
                    )),
                };
            };
            let mut selected: Option<QualifiedLoggingRoot> = None;
            for unit in units.iter() {
                let routes = match host.demand::<route_kinds::RustUnitRoutes>(
                    analyzer, inventory, unit,
                ) {
                    Demanded::Available {
                        value: routes,
                        complete: true,
                        ..
                    } => routes,
                    Demanded::Unavailable(cause) => return Err(cause),
                    Demanded::Available { .. } => {
                        return Err(UnavailableCause::Failed(
                            "selected unit routes are incomplete".into(),
                        ));
                    }
                };
                let Some((crate_root, active)) = routes.index.owner_placement(file) else {
                    return Err(UnavailableCause::Failed(
                        "selected unit has no placement for the site".into(),
                    ));
                };
                if !active && crate_root != file {
                    return Ok(None);
                }
                let mut editions = routes
                    .rows
                    .iter()
                    .filter(|row| row.unit_key == *unit.key())
                    .map(|row| row.edition.as_str());
                let edition = editions
                    .next()
                    .and_then(brokk_bifrost_rust::prelude::RustEdition::from_crate_row)
                    .ok_or_else(|| {
                        UnavailableCause::Failed("selected unit edition unavailable".into())
                    })?;
                if editions.any(|other| {
                    brokk_bifrost_rust::prelude::RustEdition::from_crate_row(other) != Some(edition)
                }) {
                    return Err(UnavailableCause::Failed(
                        "selected units disagree on the edition".into(),
                    ));
                }
                let plain = brokk_bifrost_rust::lexical_scope::RustPlainScope::new(
                    &syntax,
                    analyzer.lexical_caches(),
                );
                let binding_site = RustRootBindingSite {
                    file,
                    plain_scope: &plain,
                    site: RustRootBindingSiteKind::Node(binding_invocation),
                    root,
                    namespace: RustFrontierNamespace::Type,
                    edition: Some(edition),
                    crate_root: if crate_root == file {
                        RustCrateRootStatus::Root
                    } else {
                        RustCrateRootStatus::NotRoot
                    },
                };
                let answer = match rust_root_binding_bounded(
                    &binding_site,
                    &mut 1_000_000,
                    cancellation,
                ) {
                    Ok(answer) => answer,
                    Err(RustRootBindingStop::Cancelled) => {
                        return Err(UnavailableCause::Cancelled);
                    }
                    Err(RustRootBindingStop::Budget) => {
                        return Err(UnavailableCause::Failed("budget".into()));
                    }
                };
                let exposed = root_alias(
                    analyzer,
                    operation,
                    crate_root,
                    root,
                    scope.token(),
                    cancellation,
                )
                .map_err(to_unavailable)?;
                let exposed = match &answer.binder {
                    RustRootBinder::ExternCrate { crate_name, .. } => crate_name.to_string(),
                    _ => exposed,
                };
                let identities = match host.demand::<route_kinds::RustUnitDependencyIdentities>(
                    analyzer,
                    inventory,
                    unit.key(),
                ) {
                    Demanded::Available {
                        value: identities,
                        complete: true,
                        ..
                    } => identities,
                    Demanded::Unavailable(cause) => return Err(cause),
                    Demanded::Available { .. } => {
                        return Err(UnavailableCause::Failed(
                            "selected unit dependency identities are incomplete".into(),
                        ));
                    }
                };
                // The route row's own target kind decides which dependency
                // table Cargo exposes: build dependencies serve build targets,
                // dev dependencies serve test, bench and example targets, and
                // normal dependencies serve every other target.
                let Some(external) = routes.rows.iter().find_map(|row| {
                    (row.dependency_extern_name.as_deref() == Some(exposed.as_str())
                        && matches!(
                            row.dependency_boundary.as_deref(),
                            Some("external" | "workspace")
                        ) && row.dependency_kind.is_some_and(|kind| {
                        brokk_bifrost_rust::selected_context::dependency_available_to_route_target(
                            kind.into(),
                            &row.target_kind,
                        )
                    }))
                    .then_some(row.dependency_boundary.as_deref() == Some("external"))
                }) else {
                    return Ok(None);
                };
                let mut packages = identities
                    .iter()
                    .filter(|(_, name, _)| name == &exposed)
                    .map(|(_, _, identity)| identity.0.as_ref().ok());
                let package = match packages.next() {
                    Some(Some(package)) => package,
                    Some(None) => {
                        return Err(UnavailableCause::Failed(
                            "selected dependency package identity is unavailable".into(),
                        ));
                    }
                    None => return Ok(None),
                };
                if packages.any(|other| other != Some(package)) {
                    return Err(UnavailableCause::Failed(
                        "selected dependency package identities disagree".into(),
                    ));
                }
                // The site's own statement is in `preceding`; it is not a hazard.
                let own_region =
                    |region: &brokk_bifrost_rust::root_binding::RustRootBindingRegion<'_>| {
                        matches!(
                            &region.region,
                            Some(brokk_bifrost_rust::std_path_frontier::RustOpaqueRegion::Item {
                                node,
                            }) if *node == binding_invocation
                                || binding_invocation.parent() == Some(*node)
                        )
                    };
                // rustc E0659 cases 2, 5a/5b and 6a/6b reject a glob, item-macro,
                // statement-macro, attribute or derive binding that competes with
                // the proven extern prelude root in a plain-source macro path. A
                // statement macro can emit items into the enclosing block, and an
                // attribute or derive on an item can emit items beside it, so they
                // are the same hazard class. The plain-source and prelude
                // conditions were proven above.
                let macro_hazard =
                    |region: &brokk_bifrost_rust::root_binding::RustRootBindingRegion<'_>| {
                        !own_region(region)
                            && matches!(
                                region.kind,
                                RustOpaqueRegionKind::Glob
                                    | RustOpaqueRegionKind::AttributeMacro
                                    | RustOpaqueRegionKind::Derive
                                    | RustOpaqueRegionKind::ItemMacro
                                    | RustOpaqueRegionKind::StatementMacro
                            )
                    };
                if exposed != root && answer.preceding.iter().any(macro_hazard) {
                    return Ok(None);
                }
                if answer.preceding.iter().any(|region| {
                    !own_region(region)
                        && !matches!(
                            region.kind,
                            RustOpaqueRegionKind::Glob
                                | RustOpaqueRegionKind::AttributeMacro
                                | RustOpaqueRegionKind::Derive
                                | RustOpaqueRegionKind::ItemMacro
                                | RustOpaqueRegionKind::StatementMacro
                        )
                }) {
                    return Err(UnavailableCause::Failed(
                        "an unresolved macro region precedes the site".into(),
                    ));
                }
                // Only the extern prelude and an extern-crate declaration can
                // certify the external log root. An import's own first segment
                // can resolve through a local module, so a use-import root
                // stays unproven even when its spelling matches `log`.
                let transparent = match answer.binder {
                    RustRootBinder::Unbound { .. } => true,
                    RustRootBinder::ExternCrate { crate_name, .. } => {
                        crate_name.as_ref() == exposed
                    }
                    _ => false,
                };
                let candidate = QualifiedLoggingRoot {
                    package: package.clone(),
                    external,
                };
                if !transparent
                    || selected
                        .as_ref()
                        .is_some_and(|previous| previous != &candidate)
                {
                    return Ok(None);
                }
                selected = Some(candidate);
            }
            if cancellation.is_cancelled() {
                return Err(UnavailableCause::Cancelled);
            }
            Ok(selected)
        },
    );
    check_cancelled(cancellation)?;
    match answer {
        Ok(selected) => Ok(selected),
        Err(cause) => Err(RootStop::from(cause)),
    }
}

fn check_cancelled(cancellation: &CancellationToken) -> RootResult<()> {
    if cancellation.is_cancelled() {
        Err(RootStop::Cancelled)
    } else {
        Ok(())
    }
}

fn selected_imports(
    analyzer: &RustAnalyzer,
    operation: &mut dyn RustSelectedOperation<'_>,
    file: &ProjectFile,
    cancellation: &CancellationToken,
) -> RootResult<()> {
    if super::std_types::selected_import_infos(analyzer, operation, file, cancellation).is_some() {
        return check_cancelled(cancellation);
    }
    if cancellation.is_cancelled() {
        return Err(RootStop::Cancelled);
    }
    Err(RootStop::provider("selected imports unavailable"))
}

fn prelude_enabled(
    analyzer: &RustAnalyzer,
    operation: &mut dyn RustSelectedOperation<'_>,
    file: &ProjectFile,
    source_oid: git2::Oid,
    byte: usize,
    cancellation: &CancellationToken,
) -> RootResult<bool> {
    if cancellation.is_cancelled() {
        return Err(RootStop::Cancelled);
    }
    let enabled = super::std_types::selected_macro_root_prelude_enabled(
        analyzer,
        file,
        source_oid,
        byte,
        operation,
        cancellation,
    )?;
    if cancellation.is_cancelled() {
        return Err(RootStop::Cancelled);
    }
    Ok(enabled)
}

#[cfg(test)]
thread_local! {
    static WHOLE_SOURCE_COMPARISONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn reset_qualified_root_whole_source_comparisons() {
    WHOLE_SOURCE_COMPARISONS.with(|count| count.set(0));
}

#[cfg(test)]
pub(crate) fn qualified_root_whole_source_comparisons() -> usize {
    WHOLE_SOURCE_COMPARISONS.with(std::cell::Cell::get)
}

/// Compare the prepared tree's once-hashed source identity with the current
/// selected mount. This never rehashes the file.
fn prepared_source_is_selected(
    analyzer: &RustAnalyzer,
    operation: &dyn RustSelectedOperation<'_>,
    file: &ProjectFile,
    prepared: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
    cancellation: &CancellationToken,
) -> RootResult<()> {
    if cancellation.is_cancelled() {
        return Err(RootStop::Cancelled);
    }
    let path = brokk_bifrost_core::path_utils::rel_path_string(file);
    let selected = operation.mount_table().blob_oid_for_path("rust", &path);
    if cancellation.is_cancelled() {
        return Err(RootStop::Cancelled);
    }
    match selected {
        Ok(Some(oid)) if prepared.source_oid() == oid => Ok(()),
        Ok(Some(_)) | Ok(None) => Err(RootStop::Operational(QualifiedRootFailure::SourceMismatch)),
        Err(error) => {
            analyzer.inner.record_store_error(error);
            Err(RootStop::provider("selected source selection failed"))
        }
    }
}

/// Accept a session witness only when it is the exact live backing allocation
/// for this caller, the file matches, and its prepared identity is still the
/// selected raw blob. Arbitrary `&str` callers take the whole-text comparator.
fn caller_source_is_selected(
    analyzer: &RustAnalyzer,
    operation: &dyn RustSelectedOperation<'_>,
    file: &ProjectFile,
    caller_source: &str,
    witness: Option<&CallDispatchSourceWitness>,
    cancellation: &CancellationToken,
) -> RootResult<()> {
    if let Some(witness) = witness
        && witness.file() == file
        && witness.source().as_ptr() == caller_source.as_ptr()
        && witness.source().len() == caller_source.len()
    {
        if cancellation.is_cancelled() {
            return Err(RootStop::Cancelled);
        }
        let path = brokk_bifrost_core::path_utils::rel_path_string(file);
        let selected = operation.mount_table().blob_oid_for_path("rust", &path);
        if cancellation.is_cancelled() {
            return Err(RootStop::Cancelled);
        }
        return match selected {
            Ok(Some(oid)) if witness.source_oid() == oid => Ok(()),
            Ok(Some(_)) | Ok(None) => {
                Err(RootStop::Operational(QualifiedRootFailure::SourceMismatch))
            }
            Err(error) => {
                analyzer.inner.record_store_error(error);
                Err(RootStop::provider("selected source selection failed"))
            }
        };
    }
    selected_source(analyzer, operation, file, caller_source, cancellation)
}

fn selected_source(
    analyzer: &RustAnalyzer,
    operation: &dyn RustSelectedOperation<'_>,
    file: &ProjectFile,
    source: &str,
    cancellation: &CancellationToken,
) -> RootResult<()> {
    #[cfg(test)]
    WHOLE_SOURCE_COMPARISONS.with(|count| count.set(count.get() + 1));
    if cancellation.is_cancelled() {
        return Err(RootStop::Cancelled);
    }
    let path = brokk_bifrost_core::path_utils::rel_path_string(file);
    let selected = operation.mount_table().blob_oid_for_path("rust", &path);
    if cancellation.is_cancelled() {
        return Err(RootStop::Cancelled);
    }
    match selected {
        Ok(Some(oid)) if analyzer.inner.source_matches_blob_oid(file, source, oid) => Ok(()),
        Ok(Some(_)) | Ok(None) => Err(RootStop::Operational(QualifiedRootFailure::SourceMismatch)),
        Err(error) => {
            analyzer.inner.record_store_error(error);
            Err(RootStop::provider("selected source selection failed"))
        }
    }
}

fn root_alias(
    analyzer: &RustAnalyzer,
    operation: &dyn RustSelectedOperation<'_>,
    file: &ProjectFile,
    root: &str,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    cancellation: &CancellationToken,
) -> RootResult<String> {
    if cancellation.is_cancelled() {
        return Err(RootStop::Cancelled);
    }
    let Some(imports) =
        super::std_types::selected_import_infos(analyzer, operation, file, cancellation)
    else {
        return if cancellation.is_cancelled() {
            Err(RootStop::Cancelled)
        } else {
            Err(RootStop::provider("crate-root imports unavailable"))
        };
    };
    check_cancelled(cancellation)?;
    let Some(syntax) = analyzer.prepared_syntax(token, file) else {
        return if cancellation.is_cancelled() {
            Err(RootStop::Cancelled)
        } else {
            Err(RootStop::provider("crate-root syntax unavailable"))
        };
    };
    prepared_source_is_selected(analyzer, operation, file, &syntax, cancellation)?;
    check_cancelled(cancellation)?;
    let mut alias = None;
    for import in imports {
        let Some(path) = import.path.as_ref() else {
            continue;
        };
        if path.kind != Some(StructuredImportPathKind::ExternCrate)
            || !path.lexical_scopes.is_empty()
            || !path.lexical_prefixes.is_empty()
            || import.local_name() != Some(root)
        {
            continue;
        }
        let Some(node) = syntax.tree().root_node().descendant_for_byte_range(
            path.declaration_start_byte,
            path.declaration_start_byte + 1,
        ) else {
            return Err(RootStop::provider(
                "crate-root alias declaration unavailable",
            ));
        };
        let Some(node) = std::iter::successors(Some(node), |n| n.parent())
            .find(|n| n.kind() == "extern_crate_declaration")
        else {
            return Err(RootStop::provider(
                "crate-root alias declaration unavailable",
            ));
        };
        if node
            .parent()
            .is_none_or(|parent| parent.kind() != "source_file")
        {
            continue;
        }
        if brokk_bifrost_rust::lexical_scope::rust_effective_cfg_condition(node, syntax.source())
            != brokk_bifrost_rust::lexical_scope::RustCfgCondition::Always
        {
            return Err(RootStop::provider("crate-root alias is cfg-conditional"));
        }
        let [name] = path.segments.as_slice() else {
            return Err(RootStop::provider("crate-root alias path is malformed"));
        };
        if alias.replace(name.clone()).is_some() {
            return Err(RootStop::provider(
                "multiple crate-root aliases bind the root",
            ));
        }
    }
    check_cancelled(cancellation)?;
    Ok(alias.unwrap_or_else(|| root.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::rust::test_support::{certified_analyzer, exact_analyzed_file, project};
    use brokk_bifrost_analysis::analyzer::i_analyzer::{QueryReadReceipt, capture_query_reads};

    const MANIFEST: &str = "[package]\nname='caller'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nlog='0.4'\nother={path='other'}\n[workspace]\nexclude=['log','other']\n";
    const ALTERED: &str = "[package]\nname='caller'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nlog={package='other',path='other'}\n[workspace]\nexclude=['log','other']\n";
    const DEP: &str = "version='0.1.0'\nedition='2021'\n";
    const ROOT: &str = "mod child;";
    const CHILD: &str = "pub fn run() { log::info!(); }";

    fn observe(analyzer: &RustAnalyzer, child: &str) -> (Option<String>, QueryReadReceipt) {
        observe_at(analyzer, "src/child.rs", child)
    }

    fn observe_at(
        analyzer: &RustAnalyzer,
        path: &str,
        child: &str,
    ) -> (Option<String>, QueryReadReceipt) {
        let (root, receipt) = observe_root_at(analyzer, path, child);
        (root.map(|root| root.package), receipt)
    }

    fn observe_root_at(
        analyzer: &RustAnalyzer,
        path: &str,
        child: &str,
    ) -> (Option<QualifiedLoggingRoot>, QueryReadReceipt) {
        let file = exact_analyzed_file(analyzer, path);
        let cancellation = CancellationToken::new();
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(child, None).unwrap();
        let start = child.rfind("log::info").unwrap();
        let mut invocation = tree
            .root_node()
            .named_descendant_for_byte_range(start, start + 1)
            .expect("site node");
        while invocation.kind() != "macro_invocation" || invocation.start_byte() != start {
            invocation = invocation.parent().expect("macro invocation");
        }
        let site_path = invocation.child_by_field_name("macro").expect("path");
        let site = QualifiedLoggingSite {
            start_byte: invocation.start_byte(),
            path_start_byte: site_path.start_byte(),
            path_end_byte: site_path.end_byte(),
        };
        let mut memos = SpecialDispatchMemos::default();
        let (outcome, receipt) = QueryReadReceipt::capture_deferred(analyzer, || {
            let admission = qualified_root_admission(analyzer, &mut memos, &cancellation)
                .expect("session admission");
            let mut operation = open_qualified_root_operation(analyzer, &admission, &cancellation)
                .expect("selected operation");
            prove_qualified_root(
                analyzer,
                &mut *operation,
                &file,
                site,
                child,
                None,
                &cancellation,
            )
        });
        let (_, reads) = capture_query_reads(analyzer, || receipt.replay(analyzer));
        assert!(!reads.keys().is_empty(), "proof must record its inputs");
        let root = match outcome {
            QualifiedRootOutcome::Root(root) => Some(root),
            _ => None,
        };
        (root, receipt)
    }

    fn check_edit(path: &str, new_value: &str, expected: Option<&str>) {
        let log = format!("[package]\nname='log'\n{DEP}");
        let other = format!("[package]\nname='other'\n{DEP}");
        let make = |manifest: &str, root: &str, child: &str| {
            project(&[
                ("Cargo.toml", manifest),
                ("src/lib.rs", root),
                ("src/child.rs", child),
                ("log/Cargo.toml", log.as_str()),
                ("log/src/lib.rs", ""),
                ("other/Cargo.toml", other.as_str()),
                ("other/src/lib.rs", ""),
            ])
        };
        let (temp, _) = make(MANIFEST, ROOT, CHILD);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        let (initial, receipt) = observe(&analyzer, CHILD);
        assert_eq!(initial.as_deref(), Some("log"));
        let cancellation = CancellationToken::new();
        let current =
            brokk_bifrost_analysis::analyzer::derivation_host::verify_query_receipt_for_test(
                Some(&_workspace),
                &analyzer,
                &receipt,
                &cancellation,
            );
        assert!(current, "initial receipt must verify before the edit");
        std::fs::write(temp.path().join(path), new_value).unwrap();
        let warm = analyzer.update_all();
        super::super::test_support::prepare_rust_for_test(&warm);
        let manifest = if path == "Cargo.toml" {
            new_value
        } else {
            MANIFEST
        };
        let root = if path == "src/lib.rs" {
            new_value
        } else {
            ROOT
        };
        let child = if path == "src/child.rs" {
            new_value
        } else {
            CHILD
        };
        let warm_answer = observe(&warm, child).0;
        let cancellation = CancellationToken::new();
        let current =
            brokk_bifrost_analysis::analyzer::derivation_host::verify_query_receipt_for_test(
                None,
                &warm,
                &receipt,
                &cancellation,
            );
        assert!(
            !current,
            "old answer receipt must become stale after {path}"
        );
        let (fresh_temp, _) = make(manifest, root, child);
        let (_fresh_workspace, fresh) = certified_analyzer(fresh_temp.path());
        assert_eq!(warm_answer, observe(&fresh, child).0);
        assert_eq!(warm_answer.as_deref(), expected);
    }

    #[test]
    fn qualified_root_incremental_site_binder() {
        check_edit(
            "src/child.rs",
            "mod log {} pub fn run() { log::info!(); }",
            None,
        );
    }

    #[test]
    fn qualified_root_incremental_crate_alias() {
        check_edit(
            "src/lib.rs",
            "extern crate other as log; mod child;",
            Some("other"),
        );
    }

    #[test]
    fn qualified_root_incremental_ancestor_prelude() {
        check_edit("src/lib.rs", "#![no_implicit_prelude] mod child;", None);
    }

    #[test]
    fn qualified_root_incremental_manifest() {
        check_edit("Cargo.toml", ALTERED, Some("other"));
    }
    #[test]
    fn qualified_root_binding_controls() {
        let other = format!("[package]\nname='other'\n{DEP}");
        let old = MANIFEST.replace("edition='2021'", "edition='2015'");
        for (manifest, root, child, expected) in [
            (old.as_str(), ROOT, CHILD, Some("log")),
            (
                MANIFEST,
                ROOT,
                "macro_rules! m { () => {} } m!(); pub fn run() { log::info!(); }",
                Some("log"),
            ),
            (
                MANIFEST,
                ROOT,
                "mod x {} use crate::x::*; pub fn run() { log::info!(); }",
                Some("log"),
            ),
            (
                MANIFEST,
                "extern crate other as log; mod child;",
                "mod x {} use crate::x::*; pub fn run() { log::info!(); }",
                None,
            ),
            (
                MANIFEST,
                ROOT,
                "use log::log; pub fn run() { log::info!(); }",
                None,
            ),
            (
                MANIFEST,
                ROOT,
                "use log::info as log; pub fn run() { log::info!(); }",
                None,
            ),
            (
                MANIFEST,
                ROOT,
                "mod fake {} use crate::fake as log; pub fn run() { log::info!(); }",
                None,
            ),
            (
                MANIFEST,
                "extern crate other as log; mod child;",
                "extern crate log; pub fn run() { log::info!(); }",
                Some("log"),
            ),
        ] {
            let (temp, _) = project(&[
                ("Cargo.toml", manifest),
                ("src/lib.rs", root),
                ("src/child.rs", child),
                ("other/Cargo.toml", other.as_str()),
                ("other/src/lib.rs", ""),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            assert_eq!(observe(&analyzer, child).0.as_deref(), expected, "{child}");
        }
    }
    #[test]
    fn qualified_root_uses_the_build_targets_dependency() {
        const BUILD: &str = "fn main() { log::info!(); }";
        const LIB: &str = "pub fn run() { log::info!(); }";
        let manifest = "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[build-dependencies]\nlog='0.4'\n";
        let (temp, _) = project(&[
            ("Cargo.toml", manifest),
            ("build.rs", BUILD),
            ("src/lib.rs", LIB),
        ]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        assert_eq!(
            observe_at(&analyzer, "build.rs", BUILD).0.as_deref(),
            Some("log")
        );
        // A build-only dependency is not available to the library target.
        assert_eq!(observe_at(&analyzer, "src/lib.rs", LIB).0, None);
    }

    #[test]
    fn qualified_root_discharges_an_unrelated_attribute_macro() {
        let log = format!("[package]\nname='log'\n{DEP}");
        let other = format!("[package]\nname='other'\n{DEP}");
        let source = "pub fn run() { log::info!(); }\n#[some_attribute] pub struct Decorated;";
        let (temp, _) = project(&[
            ("Cargo.toml", MANIFEST),
            ("src/lib.rs", ROOT),
            ("src/child.rs", source),
            ("log/Cargo.toml", log.as_str()),
            ("log/src/lib.rs", ""),
            ("other/Cargo.toml", other.as_str()),
            ("other/src/lib.rs", ""),
        ]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        assert_eq!(observe(&analyzer, source).0.as_deref(), Some("log"));
    }

    #[test]
    fn qualified_root_refuses_a_workspace_package_named_log() {
        let log = format!("[package]\nname='log'\n{DEP}");
        let other = format!("[package]\nname='other'\n{DEP}");
        let manifest = MANIFEST.replace("log='0.4'", "log={path='log'}");
        let (temp, _) = project(&[
            ("Cargo.toml", manifest.as_str()),
            ("src/lib.rs", ROOT),
            ("src/child.rs", CHILD),
            ("log/Cargo.toml", log.as_str()),
            ("log/src/lib.rs", ""),
            ("other/Cargo.toml", other.as_str()),
            ("other/src/lib.rs", ""),
        ]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        // A workspace package named log is not an unmodified registry
        // requirement, so the proof stays open.
        assert_eq!(observe_root_at(&analyzer, "src/child.rs", CHILD).0, None);
    }

    #[test]
    fn qualified_root_marks_a_workspace_alias_external_false() {
        let log = format!("[package]\nname='log'\n{DEP}");
        let other = format!("[package]\nname='other'\n{DEP}");
        let (temp, _) = project(&[
            ("Cargo.toml", MANIFEST),
            ("src/lib.rs", "extern crate other as log; mod child;"),
            ("src/child.rs", CHILD),
            ("log/Cargo.toml", log.as_str()),
            ("log/src/lib.rs", ""),
            ("other/Cargo.toml", other.as_str()),
            ("other/src/lib.rs", ""),
        ]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        assert_eq!(
            observe_root_at(&analyzer, "src/child.rs", CHILD)
                .0
                .map(|root| (root.package, root.external)),
            Some(("other".to_owned(), false))
        );
    }

    #[test]
    fn qualified_root_discharges_a_preceding_statement_macro() {
        let log = format!("[package]\nname='log'\n{DEP}");
        let other = format!("[package]\nname='other'\n{DEP}");
        let source = "pub fn run() { log::warn!(); log::info!(); }";
        let (temp, _) = project(&[
            ("Cargo.toml", MANIFEST),
            ("src/lib.rs", ROOT),
            ("src/child.rs", source),
            ("log/Cargo.toml", log.as_str()),
            ("log/src/lib.rs", ""),
            ("other/Cargo.toml", other.as_str()),
            ("other/src/lib.rs", ""),
        ]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        assert_eq!(observe(&analyzer, source).0.as_deref(), Some("log"));
    }

    #[test]
    fn qualified_root_inactive_prelude_is_a_named_refusal() {
        let other = format!("[package]\nname='other'\n{DEP}");
        for root in [
            "#![no_implicit_prelude] mod child;",
            "#[no_implicit_prelude] mod child;",
            "#![no_implicit_prelude] extern crate log; mod child;",
        ] {
            let (temp, _) = project(&[
                ("Cargo.toml", MANIFEST),
                ("src/lib.rs", root),
                ("src/child.rs", CHILD),
                ("other/Cargo.toml", other.as_str()),
                ("other/src/lib.rs", ""),
            ]);
            let (_workspace, analyzer) = certified_analyzer(temp.path());
            let file = exact_analyzed_file(&analyzer, "src/child.rs");
            let cancellation = CancellationToken::new();
            let start = CHILD.rfind("log::info").unwrap();
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(CHILD, None).unwrap();
            let mut invocation = tree
                .root_node()
                .named_descendant_for_byte_range(start, start + 1)
                .expect("site node");
            while invocation.kind() != "macro_invocation" || invocation.start_byte() != start {
                invocation = invocation.parent().expect("macro invocation");
            }
            let path = invocation.child_by_field_name("macro").expect("path");
            let site = QualifiedLoggingSite {
                start_byte: invocation.start_byte(),
                path_start_byte: path.start_byte(),
                path_end_byte: path.end_byte(),
            };
            let mut memos = SpecialDispatchMemos::default();
            let admission = qualified_root_admission(&analyzer, &mut memos, &cancellation)
                .expect("session admission");
            let mut operation = open_qualified_root_operation(&analyzer, &admission, &cancellation)
                .expect("selected operation");
            let result = prove_qualified_root(
                &analyzer,
                &mut *operation,
                &file,
                site,
                CHILD,
                None,
                &cancellation,
            );
            assert!(
                matches!(result, QualifiedRootOutcome::NoRoot),
                "{root}: {result:?}"
            );
            assert_eq!(observe(&analyzer, CHILD).0, None);
        }
    }
    #[test]
    fn qualified_root_dev_dependency_follows_selected_unit() {
        let manifest = "[package]\nname='caller'\nversion='0.1.0'\nedition='2021'\n[dev-dependencies]\nlog='0.4'\n";
        let (temp, _) = project(&[
            ("Cargo.toml", manifest),
            ("src/lib.rs", CHILD),
            ("tests/check.rs", CHILD),
        ]);
        let (_workspace, analyzer) = certified_analyzer(temp.path());
        assert_eq!(observe_at(&analyzer, "src/lib.rs", CHILD).0, None);
        assert_eq!(
            observe_at(&analyzer, "tests/check.rs", CHILD).0.as_deref(),
            Some("log")
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "mutate the opened overlay behind the operation authority so the finish path must refuse the stale view"
    )]
    fn stale_operation_finish_does_not_publish_a_root() {
        use super::super::test_support::{analyzed_file, certified_project};
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome;

        const SOURCE: &str = "pub fn run() { log::info!(\"x\"); }";
        const MANIFEST: &str = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n";
        let (_fixture, analyzer) =
            certified_project(&[("Cargo.toml", MANIFEST), ("src/lib.rs", SOURCE)]);
        let file = analyzed_file(&analyzer, "src/lib.rs");
        let cancellation = CancellationToken::new();
        let mut operation = match analyzer
            .open_selected_rust_operation_for_test(&cancellation)
            .outcome
            .unwrap()
        {
            SelectedResolutionOperationOpenOutcome::Ready(operation) => operation,
            outcome => panic!("fixture operation did not open: {outcome:?}"),
        };
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(SOURCE, None).unwrap();
        let start = SOURCE.find("log::info!").unwrap();
        let mut invocation = tree
            .root_node()
            .named_descendant_for_byte_range(start, start + 1)
            .expect("site node");
        while invocation.kind() != "macro_invocation" || invocation.start_byte() != start {
            invocation = invocation.parent().expect("macro invocation");
        }
        let path = invocation.child_by_field_name("macro").expect("path");
        let site = QualifiedLoggingSite {
            start_byte: invocation.start_byte(),
            path_start_byte: path.start_byte(),
            path_end_byte: path.end_byte(),
        };
        // Prove the root against the view the operation opened.
        let root = prove_with_operation(
            &analyzer,
            operation.as_mut(),
            &file,
            site,
            SOURCE,
            None,
            &cancellation,
        )
        .expect("proof")
        .expect("root");
        // Change the selected overlay authority after the proof but before
        // publishing it; the finish path must refuse the earlier view.
        operation
            .ready
            .inventory
            .connection()
            .execute(
                "INSERT INTO temp.selected_resolution_overlay_masks(storage_language,persisted_relative_path,intent) VALUES('rust','src/lib.rs','removal')",
                [],
            )
            .unwrap();
        let outcome = finish_qualified_root(&analyzer, operation.as_mut(), root, &cancellation);
        match outcome {
            QualifiedRootOutcome::Operational(failure) => {
                assert!(failure.describe().contains("snapshot_stale"), "{failure:?}");
            }
            other => panic!("a stale finish must not publish a root: {other:?}"),
        }
    }
}
