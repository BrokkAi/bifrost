//! External callable evidence from native scope authority and activated models.

use crate::analyzer::usages::get_definition::rust::{RustExactProof, RustExternalBasis};
use brokk_bifrost_analysis::analyzer::operation::RustSelectedOperation;
#[cfg(test)]
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead;
#[cfg(test)]
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayStatus;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::rust_crate_rows::RustAbsoluteRoot;
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
use std::sync::Arc;

use crate::analyzer::rust::native_points;

use crate::analyzer::rust::rust_import_binder_visible_at_byte;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery;

use brokk_bifrost_analysis::analyzer::languages::ExternalCalleeFileEvidence;

use brokk_bifrost_analysis::analyzer::languages::ExternalCalleeSite;

use crate::analyzer::semantic_model::{
    SemanticModelCallApplication, SemanticModelCallableDisposition, SemanticModelCallableKey,
    SemanticModelCallableMatch, SemanticModelMemberTargetDisposition, SemanticModelSymbolKind,
};
use brokk_bifrost_analysis::analyzer::semantic::oracle::dispatch::ResolverOwnedExternalCalleeIdentity;
use brokk_bifrost_analysis::analyzer::semantic_model::overlay::{
    RustReexportLookup, RustReexportNamespace, SemanticModelOverlay,
};
use brokk_bifrost_analysis::analyzer::semantic_model::{
    FamilyOpen, SemanticModelOverlayDisposition,
};

use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome;

use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

use brokk_bifrost_analysis::analyzer::usages::get_definition::ExactExternalCallProof;

use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

use brokk_bifrost_analysis::analyzer::usages::get_definition::UnindexedClaimKind;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::ImportInfo;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::LanguageDialect;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::query_token::QueryToken;

use brokk_bifrost_core::analyzer::model::Range;

use crate::analyzer::RustOverlayCrates;
use brokk_bifrost_rust::declarations::rust_node_text;
use brokk_bifrost_rust::graph_support::{rust_path_is_leading_absolute, rust_path_segments};
use brokk_bifrost_rust::imports::rust_focused_use_path;
use brokk_bifrost_rust::prelude::rust_std_type_fact;
use tree_sitter::{Node, Tree};

/// The callee path that contains the focus, obtained from the call's AST fields.
pub(crate) fn call_path(tree: &Tree, byte: usize) -> Option<Node<'_>> {
    let mut node = tree
        .root_node()
        .named_descendant_for_byte_range(byte, byte.saturating_add(1))?;
    loop {
        if node.kind() == "call_expression" {
            let function = node.child_by_field_name("function")?;
            return (function.start_byte() <= byte && byte < function.end_byte())
                .then_some(function);
        }
        node = node.parent()?;
    }
}

/// The structured callee field that contains one resolved call-reference
/// span. The span can cover a whole chained callee such as
/// `Command::new("true").spawn`, so choose the outer call whose function
/// contains the complete span rather than the nested `Command::new` call at
/// its first byte.
pub(crate) fn call_path_for_site<'tree>(
    tree: &'tree Tree,
    site: &ResolvedReferenceSite,
) -> Option<Node<'tree>> {
    if site.focus_start_byte >= site.focus_end_byte {
        return None;
    }
    let mut node = tree
        .root_node()
        .named_descendant_for_byte_range(site.focus_start_byte, site.focus_start_byte + 1)?;
    loop {
        if node.kind() == "call_expression"
            && let Some(function) = node.child_by_field_name("function")
            && function.start_byte() <= site.focus_start_byte
            && site.focus_end_byte <= function.end_byte()
        {
            return Some(function);
        }
        node = node.parent()?;
    }
}

pub(crate) fn relative_extern_root_survives_globs_with(
    analyzer: &dyn IAnalyzer,
    tree: &Tree,
    source: &str,
    head_node: Node<'_>,
    root_name: &str,
    glob_is_absent: impl FnMut(&ImportInfo) -> bool,
) -> bool {
    if rust_path_is_leading_absolute(head_node) {
        return true;
    }
    let Some(rust) = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
        crate::analyzer::rust::RustAnalyzer,
    >(analyzer) else {
        return false;
    };
    brokk_bifrost_rust::lexical_scope::relative_extern_root_survives_globs_with(
        rust.inner.adapter().lexical_caches(),
        tree.root_node(),
        source,
        head_node.start_byte(),
        root_name,
        glob_is_absent,
    )
}

pub(crate) fn selected_relative_extern_root_survives_globs(
    analyzer: &dyn IAnalyzer,
    operation: &dyn RustSelectedOperation<'_>,
    file: &ProjectFile,
    tree: &Tree,
    source: &str,
    head_node: Node<'_>,
    root_name: &str,
) -> bool {
    relative_extern_root_survives_globs_with(
        analyzer,
        tree,
        source,
        head_node,
        root_name,
        |import| {
            crate::analyzer::rust::std_types::selected_glob_name_absent(
                analyzer,
                operation,
                file,
                import,
                brokk_bifrost_rust::graph_support::RustGlobNamespace::Type,
                root_name,
            )
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn native_external_root(
    analyzer: &dyn IAnalyzer,
    _token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    root: Node<'_>,
    cancellation: Option<&CancellationToken>,
    imports: Option<&[ImportInfo]>,
    operation_factory: &native_points::RustDefinitionOperationFactory<'_>,
    operation: &mut dyn RustSelectedOperation<'_>,
) -> bool {
    if rust_path_is_leading_absolute(root) {
        // The root of a written `use ::std::str` path is the scoped identifier
        // `::std`; the extern name is its `name` field. A call path's root is
        // already that identifier.
        let head = root.child_by_field_name("name").unwrap_or(root);
        match selected_absolute_root(
            analyzer,
            operation,
            file,
            rust_node_text(head, source),
            ResolutionNamespace::Type,
            cancellation,
        ) {
            Some(RustAbsoluteRoot::External(_) | RustAbsoluteRoot::Standard(_)) => return true,
            Some(RustAbsoluteRoot::Indexed { .. } | RustAbsoluteRoot::CrateRootImport { .. }) => {}
            Some(RustAbsoluteRoot::Unavailable { .. }) | None => return false,
        }
    }
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return false;
    }
    let selected_imports;
    let imports = if let Some(imports) = imports {
        imports
    } else {
        let cancellation = cancellation.cloned().unwrap_or_default();
        let Some(imports) = crate::analyzer::rust::std_types::selected_import_infos(
            analyzer,
            operation,
            file,
            &cancellation,
        ) else {
            return false;
        };
        selected_imports = imports;
        &selected_imports
    };
    let root_name = rust_node_text(root, source);
    if !native_external_root_precheck(root_name, root.start_byte(), tree, imports) {
        return false;
    }
    if !selected_relative_extern_root_survives_globs(
        analyzer, operation, file, tree, source, root, root_name,
    ) {
        return false;
    }
    resolve_native_external_root_after_precheck(
        analyzer,
        file,
        source,
        tree,
        root,
        root_name,
        cancellation,
        |query| operation_factory.resolve(operation, query),
    )
}

/// The shared external-crate root rule, including visible import binders and
/// selected resolver evidence. Receiver type proofs supply the same operation
/// that proved the nominal head rather than opening an unrelated lookup.
pub(crate) fn native_external_root_precheck(
    name: &str,
    root_start_byte: usize,
    tree: &Tree,
    imports: &[ImportInfo],
) -> bool {
    if matches!(name, "crate" | "self" | "super") {
        return false;
    }
    for import in imports {
        if !import.is_wildcard
            && import.local_name() == Some(name)
            && import
                .path
                .as_ref()
                .is_some_and(|path| rust_import_binder_visible_at_byte(path, root_start_byte, tree))
        {
            return false;
        }
    }
    true
}

pub(crate) fn classify_native_external_root_outcome(
    analyzer: &dyn IAnalyzer,
    name: &str,
    value: &DefinitionLookupOutcome,
) -> bool {
    if value.status == DefinitionLookupStatus::Ambiguous
        || !value.definitions.is_empty()
        || value.lexical_definition.is_some()
    {
        // Rust paths consult lexical bindings before the extern prelude. A
        // local module or type parameter can share a spelling with a modeled
        // crate root; the model must not override the selected resolver's
        // source-backed binding.
        return false;
    }
    if value.status == DefinitionLookupStatus::UnresolvableImportBoundary
        && value.definitions.is_empty()
        && value.lexical_definition.is_none()
    {
        return true;
    }
    if analyzer
        .semantic_model_overlay_read()
        .published()
        .as_deref()
        .and_then(|overlay| RustOverlayCrates::new(Some(overlay)).referenceable_owner(name))
        .is_some_and(|symbol| {
            symbol.kind == crate::analyzer::semantic_model::SemanticModelSymbolKind::Module
        })
    {
        return true;
    }
    // `std`, `core`, and `alloc` are Rust's implicit extern-prelude roots.
    // The selected-context builder records these roots as declared-but-
    // unindexed external dependencies, so an incomplete point lookup for the
    // root must not make an otherwise structured external call disappear.
    // Explicit import binders were rejected above; a leading `::` was handled
    // above as well. This keeps the fallback at the root/prelude boundary and
    // does not classify arbitrary missing paths as external. A point
    // operation that could not answer (`native_unavailable`, for example a
    // resolved declaration that has no definition unit) reports Incomplete
    // too, but its target may be a local item spelled `std`, so it never
    // certifies the root.
    value.status == DefinitionLookupStatus::Incomplete
        && value.definitions.is_empty()
        && value.lexical_definition.is_none()
        && !value
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "native_unavailable")
        && matches!(name, "alloc" | "core" | "std")
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn native_external_root_with_resolver(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    root: Node<'_>,
    cancellation: Option<&CancellationToken>,
    imports: &[ImportInfo],
    glob_is_absent: impl FnMut(&ImportInfo) -> bool,
    resolve: impl FnOnce(BoundedReceiverQuery<'_>) -> BoundedResolution<DefinitionLookupOutcome>,
) -> bool {
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return false;
    }
    let name = rust_node_text(root, source);
    if !native_external_root_precheck(name, root.start_byte(), tree, imports) {
        return false;
    }
    if !relative_extern_root_survives_globs_with(analyzer, tree, source, root, name, glob_is_absent)
    {
        return false;
    }
    resolve_native_external_root_after_precheck(
        analyzer,
        file,
        source,
        tree,
        root,
        name,
        cancellation,
        resolve,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_native_external_root_after_precheck(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    root: Node<'_>,
    name: &str,
    cancellation: Option<&CancellationToken>,
    resolve: impl FnOnce(BoundedReceiverQuery<'_>) -> BoundedResolution<DefinitionLookupOutcome>,
) -> bool {
    let site = ResolvedReferenceSite {
        path: name.to_owned(),
        text: name.to_owned(),
        range: Range {
            start_byte: root.start_byte(),
            end_byte: root.end_byte(),
            start_line: root.start_position().row + 1,
            end_line: root.end_position().row + 1,
        },
        focus_start_byte: root.start_byte(),
        focus_end_byte: root.end_byte(),
    };
    let query = BoundedReceiverQuery {
        analyzer,
        file,
        source,
        tree: Some(tree),
        site: &site,
        budget: crate::analyzer::rust::std_types::native_proof_budget(),
        cancellation,
    };
    let resolution = resolve(query);
    crate::analyzer::rust::std_types::observe_proof_resolution(&resolution);
    match &resolution {
        BoundedResolution::Complete { value, .. } => {
            classify_native_external_root_outcome(analyzer, name, value)
        }
        _ => false,
    }
}

pub(super) fn selected_absolute_root(
    analyzer: &dyn IAnalyzer,
    operation: &dyn RustSelectedOperation<'_>,
    file: &ProjectFile,
    name: &str,
    namespace: ResolutionNamespace,
    cancellation: Option<&CancellationToken>,
) -> Option<RustAbsoluteRoot> {
    selected_absolute_root_with_files(analyzer, operation, file, name, namespace, cancellation)
        .map(|(answer, _, _)| answer)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SelectedStandardRootProof {
    pub root: brokk_bifrost_rust::ownership::RustStandardRoot,
    pub evidence: SelectedStandardRootEvidence,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SelectedStandardRootEvidence {
    ImplicitOrExisting,
    AuthoredAlloc(Vec<brokk_bifrost_rust::ownership::RustStandardRootBinderEvidence>),
}

/// Standard roots certify the build configured by recorded inputs, with Cargo
/// invoked at the workspace root or a member-package directory. Other working
/// directories, ignored member configuration outside the selection, uncaptured
/// environment overrides, and command-line `--config` or `-Z` are outside it.
/// The isolated ownership lowering also requires a site-specific lexical
/// proof; this root answer alone does not prove a written path. Legacy raw
/// path projections remain outside this certificate (#14436).
pub(crate) fn selected_standard_root(
    analyzer: &dyn IAnalyzer,
    operation: &dyn RustSelectedOperation<'_>,
    file: &ProjectFile,
    name: &str,
    cancellation: Option<&CancellationToken>,
) -> Option<SelectedStandardRootProof> {
    use super::configuration_kinds::{RustUnitConfiguration, RustUnitConfigurationKey};
    use brokk_bifrost_semantic::analyzer::semantic::derivation::{Demanded, UnavailableCause};
    let rust = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
        super::RustAnalyzer,
    >(analyzer)
    .expect("Rust proof requires Rust analyzer");
    let frame = match rust.retained_operation_read_frame(operation) {
        Ok(frame) => frame,
        Err(error) => {
            rust.inner.record_store_error(error);
            super::std_types::unavailable_proof_input(
                brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::StandardRootConfigurationFrameUnavailable,
            );
            return None;
        }
    };
    let (answer, roots, routes_complete) = selected_absolute_root_with_files(
        analyzer,
        operation,
        file,
        name,
        ResolutionNamespace::Type,
        cancellation,
    )?;
    let canonical = match &answer {
        RustAbsoluteRoot::Standard(path) if path.len() == 1 => path[0].as_str(),
        _ => {
            let label = if name == "alloc" {
                "standard_root_alloc_binder_unproven"
            } else {
                "standard_root_extern_names_unproven"
            };
            let detail = if name == "alloc" {
                format!("standard root {name} has no proven standard terminal: {answer:?}")
            } else {
                format!("standard root {name} has no proven standard terminal")
            };
            super::std_types::incomplete_proof_with_gap(label, Some(detail.into_boxed_str()));
            if name == "alloc" {
                super::std_types::incomplete_proof_with_gap(
                    "standard_root_extern_names_unproven",
                    Some(
                        format!("standard root {name} has no proven standard terminal")
                            .into_boxed_str(),
                    ),
                );
            }
            return None;
        }
    };
    if canonical != name {
        super::std_types::incomplete_proof_with_gap(
            "standard_root_extern_names_unproven",
            Some(format!("standard root {name} resolves to {canonical:?}").into_boxed_str()),
        );
        return None;
    }
    let cancellation = cancellation.cloned().unwrap_or_default();
    if cancellation.is_cancelled() {
        super::std_types::operational_proof_stop(
            brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled(
                "standard root configuration cancelled",
            ),
        );
        return None;
    }
    let host = rust
        .inner
        .derivations()
        .expect("Rust analyzer owns derivations");
    let answer = match host.demand_in_operation::<super::route_kinds::RustFileCompilationTargets>(
        analyzer,
        operation,
        &file.rel_path().to_string_lossy().into_owned(),
    ) {
        Demanded::Available { value, .. } => value,
        Demanded::Unavailable(cause) => {
            if cause == UnavailableCause::Cancelled {
                super::std_types::operational_proof_stop(
                    brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled(
                        "standard root configuration cancelled",
                    ),
                );
            } else {
                super::std_types::unavailable_proof_input(
                    brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::StandardRootConfigurationTargetsUnavailable,
                );
            }
            return None;
        }
    };
    let targets = &answer.targets;
    let all_units_have_configuration = targets.membership_complete;
    if !all_units_have_configuration {
        super::std_types::unavailable_proof_input(
            brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::StandardRootUnitLacksConfigurationAuthority,
        );
    }
    let mut proven = routes_complete
        && all_units_have_configuration
        && !roots.is_empty()
        && !targets.targets.is_empty();
    if roots.is_empty() {
        super::std_types::unavailable_proof_input(
            brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::DetachedStandardRootHasNoCompilationAuthority,
        );
    } else if targets.targets.is_empty() {
        super::std_types::unavailable_proof_input(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::StandardRootConfigurationTargetsEmpty);
    }
    let mut needs_explicit_core = false;
    for target in &targets.targets {
        let key = RustUnitConfigurationKey {
            manifest_path: target.manifest_path.clone(),
            target_kind: target.target_kind.clone(),
            target_name: target.target_name.clone(),
        };
        let config = match host
            .demand_in_operation::<RustUnitConfiguration>(analyzer, operation, &key)
        {
            Demanded::Available { value, .. } => value,
            Demanded::Unavailable(cause) => {
                proven = false;
                needs_explicit_core |= canonical == "core";
                if cause == UnavailableCause::Cancelled {
                    super::std_types::operational_proof_stop(
                        brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled(
                            "standard root configuration cancelled",
                        ),
                    );
                } else {
                    super::std_types::unavailable_proof_input(
                        brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::StandardRootConfigurationUnavailable,
                    );
                }
                continue;
            }
        };
        needs_explicit_core |= canonical == "core"
            && config.0.edition == brokk_bifrost_rust::selected_context::RustCargoEdition::Rust2015;
        if let Some(failure) = &config.1 {
            proven = false;
            match failure.class {
                super::configuration_kinds::ReachabilityFailureClass::Content => {
                    super::std_types::incomplete_proof_with_gap(
                        "standard_root_configuration_unmodeled",
                        Some(
                            format!("unit {key:?}: reaching roots: {}", failure.detail)
                                .into_boxed_str(),
                        ),
                    );
                }
                super::configuration_kinds::ReachabilityFailureClass::Provider => {
                    super::std_types::unavailable_proof_input(
                        brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::StandardRootReachabilityUnavailable,
                    );
                }
            }
            if !failure.gaps.is_empty() {
                super::std_types::incomplete_proof_with_gap(
                    "standard_root_configuration_unmodeled",
                    Some(format!("unit {key:?}: {:?}", failure.gaps).into_boxed_str()),
                );
            }
        }
        match &config.0.standard_root_config_gaps {
            None => {
                proven = false;
                super::std_types::unavailable_proof_input(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::StandardRootAcquisitionUnavailable);
            }
            Some(gaps) if !gaps.is_empty() => {
                use brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap as Gap;
                proven = false;
                let mut other = false;
                for gap in gaps {
                    match gap {
                        Gap::UnprovableTargetEdition(detail) => {
                            super::std_types::incomplete_proof_with_gap(
                                "rust_target_edition_not_provable",
                                Some(format!("unit {key:?}: {detail}").into_boxed_str()),
                            );
                        }
                        _ => other = true,
                    }
                }
                if other {
                    super::std_types::incomplete_proof_with_gap(
                        "standard_root_configuration_unmodeled",
                        Some(format!("unit {key:?}: {gaps:?}").into_boxed_str()),
                    );
                }
            }
            Some(_) => {}
        }
        if config.0.standard_root_rustflags_extern {
            proven = false;
            super::std_types::incomplete_proof_with_gap(
                "standard_root_rustflags_extern",
                Some(format!("unit {key:?}: rustflags --extern").into_boxed_str()),
            );
        }
        if config.0.extern_names.iter().any(|extern_name| {
            brokk_bifrost_rust::imports::rust_binding_name_matches(extern_name, canonical)
        }) {
            proven = false;
            super::std_types::incomplete_proof_with_gap(
                "standard_root_extern_names_unproven",
                Some(
                    format!("unit {key:?}: declared extern may shadow {canonical}")
                        .into_boxed_str(),
                ),
            );
        }
        if !config.0.extern_names_complete {
            proven = false;
            super::std_types::incomplete_proof_with_gap(
                "standard_root_extern_names_unproven",
                Some(format!("unit {key:?}: {:?}", config.0.extern_name_gaps).into_boxed_str()),
            );
        }
    }
    for root in &roots {
        proven &= standard_root_attributes_allow(
            analyzer,
            operation,
            root,
            canonical,
            needs_explicit_core,
            &cancellation,
        );
    }
    if canonical == "alloc" && !proven {
        super::std_types::incomplete_proof_with_gap(
            "standard_root_alloc_binder_unproven",
            Some("incomplete unit or root authority".into()),
        );
    }
    if !proven {
        return None;
    }
    use brokk_bifrost_rust::ownership::RustStandardRoot;
    let (root, evidence) = match canonical {
        "std" => (
            RustStandardRoot::Std,
            SelectedStandardRootEvidence::ImplicitOrExisting,
        ),
        "core" => (
            RustStandardRoot::Core,
            SelectedStandardRootEvidence::ImplicitOrExisting,
        ),
        "alloc" => {
            let mut binders = Vec::new();
            for root in &roots {
                binders.extend(selected_root_alloc_binders(
                    analyzer,
                    operation,
                    root,
                    &frame,
                    &cancellation,
                )?);
            }
            binders.sort_unstable();
            binders.dedup();
            (
                RustStandardRoot::Alloc,
                SelectedStandardRootEvidence::AuthoredAlloc(binders),
            )
        }
        _ => return None,
    };
    Some(SelectedStandardRootProof { root, evidence })
}

/// Check selected root facts. A nested cfg_attr is unknown because its payload
/// is not represented by the inner-attribute fact projection.
pub(super) fn standard_root_attributes_allow(
    analyzer: &dyn IAnalyzer,
    operation: &dyn RustSelectedOperation<'_>,
    root: &ProjectFile,
    canonical: &str,
    needs_explicit_core: bool,
    cancellation: &CancellationToken,
) -> bool {
    let facts = super::configuration_kinds::root_certificate_facts(
        analyzer,
        operation,
        root,
        || {
            let (selected, imports) = match operation.selected_rust_import_infos(
                root,
                None,
                cancellation,
            ) {
                Ok(Some(value)) => value,
                _ => {
                    if cancellation.is_cancelled() {
                        super::std_types::operational_proof_stop(brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled("standard root configuration cancelled"));
                    } else {
                        super::std_types::unavailable_proof_input(
                            brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::StandardRootSourceUnavailable,
                        );
                    }
                    return None;
                }
            };
            let inventory = operation.inventory();
            let parse_error = match inventory.rust_root_has_parse_error(selected) {
                Ok(Some(value)) => value,
                _ => {
                    super::std_types::unavailable_proof_input(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::StandardRootSyntaxUnavailable);
                    return None;
                }
            };
            let attributes = match inventory.rust_inner_attributes(selected) {
                Ok(attributes) => attributes,
                Err(_) => {
                    super::std_types::unavailable_proof_input(
                        brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::StandardRootAttributesUnavailable,
                    );
                    return None;
                }
            };
            let mut no_core = false;
            let mut no_std = false;
            for (name, arguments) in attributes {
                let args: Vec<String> = match serde_json::from_str(&arguments) {
                    Ok(args) => args,
                    Err(_) => {
                        super::std_types::unavailable_proof_input(
                            brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::StandardRootAttributesInvalid,
                        );
                        return None;
                    }
                };
                let name = name.strip_prefix("r#").unwrap_or(&name);
                no_core |= name == "no_core";
                no_std |= name == "no_std";
                if name == "cfg_attr" {
                    for arg in &args {
                        match arg.strip_prefix("r#").unwrap_or(arg) {
                            "no_core" | "cfg_attr" => no_core = true,
                            "no_std" => no_std = true,
                            _ => {}
                        }
                    }
                }
            }
            use brokk_bifrost_core::analyzer::model::StructuredImportPathKind;
            let mut shadow_core = false;
            let mut shadow_std = false;
            // Rustc-accepted cross-file aliases must refuse; conflicting
            // injected binders are rejected by rustc (controls SHA-256
            // 7c84bcfc715dbadb173cbeb25be1d8b634ad39b5f85392b8d02315ecf9faf2aa).
            // Generated aliases for core, or std in a std crate, conflict with
            // rustc's injected binders (1.99.1 controls SHA-256
            // 96cb5def2de72774c96aaaa9dcfc70e7cfadcf44f86638dab6033e29a969d570).
            for import in &imports {
                if !import.path.as_ref().is_some_and(|path| {
                    path.kind == Some(StructuredImportPathKind::ExternCrate)
                        && path.lexical_scopes.is_empty()
                }) {
                    continue;
                }
                let Some(name) = import.identifier.as_deref() else {
                    continue;
                };
                if let Some(local) = import.local_name() {
                    use brokk_bifrost_rust::imports::rust_binding_name_matches;
                    shadow_core |= rust_binding_name_matches(local, "core")
                        && !rust_binding_name_matches(name, "core");
                    shadow_std |= rust_binding_name_matches(local, "std")
                        && !rust_binding_name_matches(name, "std");
                }
            }
            Some(super::configuration_kinds::RootCertificateFacts {
                oid: selected,
                no_core,
                no_std,
                shadow_core,
                shadow_std,
                parse_error,
                map_entry_bytes: 0,
            })
        },
    );
    let Some(facts) = facts else {
        return false;
    };
    // In a no_std crate an unread root macro can introduce a fake std alias;
    // refuse std (rustc 1.99.1 controls SHA-256 96cb5def2de72774c96aaaa9dcfc70e7cfadcf44f86638dab6033e29a969d570).
    let mut unproven = facts.parse_error
        || facts.no_core
        || (canonical == "std" && (facts.no_std || facts.shadow_std))
        || (canonical == "core" && facts.shadow_core);
    if !unproven && needs_explicit_core {
        unproven = match selected_root_has_authored_core(analyzer, root, facts.oid, cancellation) {
            Some(value) => !value,
            None => return false,
        };
    }
    if unproven {
        super::std_types::incomplete_proof_with_gap(
            "standard_root_extern_names_unproven",
            Some(
                format!(
                    "crate root {:?}: standard extern unavailable or ambiguous",
                    root.rel_path()
                )
                .into_boxed_str(),
            ),
        );
        return false;
    }
    true
}

// Only cfg_attr with structurally valid predicates and inert no_std payloads
// can preserve the authored binder.
fn alloc_cfg_attr_inert(attribute: tree_sitter::Node<'_>, source: &str) -> bool {
    attribute
        .named_child(0)
        .and_then(|meta| meta.child_by_field_name("arguments"))
        .and_then(|arguments| brokk_bifrost_rust::rust_cfg_attr_inner_attributes(arguments, source))
        .is_some_and(|attributes| {
            !attributes.is_empty()
                && attributes.iter().all(|attribute| {
                    attribute.path.len() == 1
                        && brokk_bifrost_rust::declarations::rust_node_text(
                            attribute.path[0],
                            source,
                        ) == "no_std"
                        && attribute.arguments.is_none()
                        && !attribute.has_value
                })
        })
}

fn alloc_attribute_path_text<'a>(
    attribute: tree_sitter::Node<'_>,
    source: &'a str,
) -> Option<&'a str> {
    let path = attribute
        .named_child(0)
        .filter(|child| child.kind() == "attribute")
        .and_then(|attribute| attribute.named_child(0))?;
    source.get(path.byte_range())
}

/// Crate-root inner attributes and binder outer attributes may be `cfg`,
/// `cfg_attr` (checked structurally by the caller), the root-fact attributes,
/// or a built-in that [`brokk_bifrost_rust::item_free::rust_builtin_attribute_effects`]
/// classifies as non-expanding and resolution-neutral. Raw spellings and every
/// other path stay unsupported.
fn alloc_inner_attribute_path_is_supported(attribute: tree_sitter::Node<'_>, source: &str) -> bool {
    let Some(path) = alloc_attribute_path_text(attribute, source) else {
        return false;
    };
    !path.starts_with("r#")
        && (matches!(path, "no_std" | "no_core" | "cfg" | "cfg_attr")
            || brokk_bifrost_rust::item_free::rust_builtin_attribute_effects(path)
                .is_some_and(|effects| !effects.rewrites_tokens && !effects.affects_resolution))
}

fn alloc_binder_outer_attribute_is_inert(attribute: tree_sitter::Node<'_>, source: &str) -> bool {
    let Some(path) = alloc_attribute_path_text(attribute, source) else {
        return false;
    };
    !path.starts_with("r#")
        // cfg was already accepted: activation is checked separately.
        && (path == "cfg"
            || brokk_bifrost_rust::item_free::rust_builtin_attribute_effects(path)
                .is_some_and(|effects| !effects.rewrites_tokens && !effects.affects_resolution))
}

fn selected_root_alloc_binders(
    analyzer: &dyn IAnalyzer,
    operation: &dyn RustSelectedOperation<'_>,
    root: &ProjectFile,
    frame: &super::RetainedOperationReadFrame<'_>,
    cancellation: &CancellationToken,
) -> Option<Vec<brokk_bifrost_rust::ownership::RustStandardRootBinderEvidence>> {
    use brokk_bifrost_rust::ownership::RustStandardRootBinderEvidence;
    use brokk_bifrost_rust::selected_context::RustSelectedActivation;
    let (selected, _) = match operation.selected_rust_import_infos(root, None, cancellation) {
        Ok(Some(value)) => value,
        _ => {
            if cancellation.is_cancelled() {
                super::std_types::operational_proof_stop(
                    brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled(
                        "alloc root source cancelled",
                    ),
                );
            } else {
                super::std_types::unavailable_proof_input(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AllocRootSourceUnavailable);
            }
            return None;
        }
    };
    let source = match brokk_bifrost_analysis::analyzer::usages::rust_source::request_rust_source(
        analyzer,
        root,
        Some(cancellation),
    ) {
        Ok(Some(source)) if source.prepared.source_oid() == selected => source,
        Err(_) => {
            super::std_types::operational_proof_stop(
                brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled(
                    "alloc root source cancelled",
                ),
            );
            return None;
        }
        _ => {
            super::std_types::unavailable_proof_input(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AllocRootSourceUnavailable);
            return None;
        }
    };
    let contexts = match super::std_types::selected_cfg_contexts(
        analyzer,
        operation,
        root,
        cancellation,
        frame,
    ) {
        Ok(Some(contexts)) => contexts,
        Ok(None) => {
            super::std_types::operational_proof_stop(
                brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled(
                    "alloc cfg cancelled",
                ),
            );
            return None;
        }
        Err(_) => {
            if cancellation.is_cancelled() {
                super::std_types::operational_proof_stop(
                    brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled(
                        "alloc cfg cancelled",
                    ),
                );
            } else {
                super::std_types::unavailable_proof_input(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AllocCfgUnavailable);
            }
            return None;
        }
    };
    let tree = source.prepared.tree().root_node();
    let text = source.prepared.source();
    let mut binders = Vec::new();
    let mut candidates = 0;
    let mut detail = "missing or differently named binder";
    let mut inert = !tree.has_error();
    let mut inner_attribute_path_supported = true;
    let mut cursor = tree.walk();
    for raw in tree.named_children(&mut cursor) {
        if cancellation.is_cancelled() {
            super::std_types::operational_proof_stop(
                brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled(
                    "alloc source cancelled",
                ),
            );
            return None;
        }
        if raw.kind() == "inner_attribute_item" {
            if !alloc_inner_attribute_path_is_supported(raw, text) {
                inner_attribute_path_supported = false;
            }
            if brokk_bifrost_rust::syntax::attribute_item_has_path(raw, text, "cfg_attr")
                && !alloc_cfg_attr_inert(raw, text)
            {
                inert = false;
            }
        }
        let item = brokk_bifrost_rust::syntax::unwrap_attributes(raw);
        if item.kind() != "extern_crate_declaration" {
            continue;
        }
        let matches = |field| {
            item.child_by_field_name(field).is_some_and(|n| {
                brokk_bifrost_rust::imports::rust_binding_name_matches(
                    brokk_bifrost_rust::declarations::rust_node_text(n, text).trim(),
                    "alloc",
                )
            })
        };
        if !matches("name") || (item.child_by_field_name("alias").is_some() && !matches("alias")) {
            continue;
        }
        candidates += 1;
        let attributes_allow = brokk_bifrost_rust::syntax::outer_attributes(item).all(|attr| {
            brokk_bifrost_rust::syntax::attribute_item_has_path(attr, text, "cfg")
                || (brokk_bifrost_rust::syntax::attribute_item_has_path(attr, text, "cfg_attr")
                    && alloc_cfg_attr_inert(attr, text))
                || alloc_binder_outer_attribute_is_inert(attr, text)
        });
        // A per-unit association could accept disagreeing cfg contexts, but needs
        // a verified unit-to-target mapping from the membership producer.
        let activation = contexts.activation(
            &brokk_bifrost_rust::lexical_scope::rust_effective_cfg_condition(item, text),
        );
        detail = if !attributes_allow {
            "binder has a malformed or non-inert attribute"
        } else {
            match activation {
                RustSelectedActivation::Active => "active binder",
                RustSelectedActivation::Inactive => "binder cfg inactive",
                RustSelectedActivation::Unknown => "binder cfg unknown or target contexts disagree",
            }
        };
        if attributes_allow && activation == RustSelectedActivation::Active {
            binders.push(RustStandardRootBinderEvidence {
                root_file: root.clone(),
                source_oid: selected,
                range: brokk_bifrost_core::analyzer::model::Range {
                    start_byte: item.start_byte(),
                    end_byte: item.end_byte(),
                    start_line: item.start_position().row + 1,
                    end_line: item.end_position().row + 1,
                },
            });
        }
    }
    if !inert || !inner_attribute_path_supported || candidates != 1 || binders.len() != 1 {
        let cause = if !inert {
            "root parse error or malformed or non-inert inner cfg_attr"
        } else if !inner_attribute_path_supported {
            "raw or unsupported inner attribute path"
        } else if candidates > 1 {
            "duplicate binders"
        } else {
            detail
        };
        super::std_types::incomplete_proof_with_gap(
            "standard_root_alloc_binder_unproven",
            Some(format!("root {:?}: {cause}", root.rel_path()).into_boxed_str()),
        );
        return None;
    }
    Some(binders)
}

#[cfg(test)]
thread_local! {
    pub(super) static FAIL_CORE_BINDER_SOURCE_READ: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(super) static CORE_BINDER_SOURCE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The 2015-only binder question reads the selected root source, separately
/// from the ordinary configuration facts shared with modern editions.
fn selected_root_has_authored_core(
    analyzer: &dyn IAnalyzer,
    root: &ProjectFile,
    selected: git2::Oid,
    cancellation: &CancellationToken,
) -> Option<bool> {
    #[cfg(test)]
    {
        CORE_BINDER_SOURCE_READS.with(|reads| reads.set(reads.get() + 1));
        if FAIL_CORE_BINDER_SOURCE_READ.with(std::cell::Cell::get) {
            super::std_types::unavailable_proof_input(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::StandardRootBinderSourceUnavailable);
            return None;
        }
    }
    let source = match brokk_bifrost_analysis::analyzer::usages::rust_source::request_rust_source(
        analyzer,
        root,
        Some(cancellation),
    ) {
        Ok(Some(source)) if source.prepared.source_oid() == selected => source,
        Ok(Some(_)) | Ok(None) => {
            super::std_types::unavailable_proof_input(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::StandardRootBinderSourceUnavailable);
            return None;
        }
        Err(_) => {
            super::std_types::operational_proof_stop(
                brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled(
                    "standard root source cancelled",
                ),
            );
            return None;
        }
    };
    match root_has_authored_core(
        source.prepared.tree().root_node(),
        source.prepared.source(),
        cancellation,
    ) {
        Some(answer) => Some(answer),
        None => {
            super::std_types::operational_proof_stop(
                brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled(
                    "standard root source cancelled",
                ),
            );
            None
        }
    }
}

/// A 2015 crate has a standard `core` root only with an unconditional,
/// authored root binder. Conditional attributes are not an active proof.
fn root_has_authored_core(
    root: tree_sitter::Node<'_>,
    source: &str,
    cancellation: &CancellationToken,
) -> Option<bool> {
    if root.kind() != "source_file" || root.has_error() || root.is_missing() {
        return Some(false);
    }
    let mut cursor = root.walk();
    for raw in root.named_children(&mut cursor) {
        if cancellation.is_cancelled() {
            return None;
        }
        let item = brokk_bifrost_rust::syntax::unwrap_attributes(raw);
        if item.kind() != "extern_crate_declaration"
            || brokk_bifrost_rust::syntax::outer_attributes(item)
                .next()
                .is_some()
        {
            continue;
        }
        let name_is_core = item.child_by_field_name("name").is_some_and(|name| {
            brokk_bifrost_rust::imports::rust_binding_name_matches(
                brokk_bifrost_rust::declarations::rust_node_text(name, source).trim(),
                "core",
            )
        });
        let alias_is_core = item.child_by_field_name("alias").is_none_or(|alias| {
            brokk_bifrost_rust::imports::rust_binding_name_matches(
                brokk_bifrost_rust::declarations::rust_node_text(alias, source).trim(),
                "core",
            )
        });
        if name_is_core && alias_is_core {
            return Some(true);
        }
    }
    (!cancellation.is_cancelled()).then_some(false)
}

fn selected_absolute_root_with_files(
    analyzer: &dyn IAnalyzer,
    operation: &dyn RustSelectedOperation<'_>,
    file: &ProjectFile,
    name: &str,
    namespace: ResolutionNamespace,
    cancellation: Option<&CancellationToken>,
) -> Option<(RustAbsoluteRoot, Vec<ProjectFile>, bool)> {
    let rust = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
        crate::analyzer::rust::RustAnalyzer,
    >(analyzer)
    .expect("Rust proof requires Rust analyzer");
    // Route derivations record Cargo configuration (including edition), target
    // membership and dependency names. Bind the lookup to this exact selection.
    let _frame = match rust.retained_operation_read_frame(operation) {
        Ok(frame) => frame,
        Err(error) => {
            rust.inner.record_store_error(error);
            crate::analyzer::rust::std_types::operational_proof_stop(
                brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AbsoluteRootRouteFrameUnavailable));
            return None;
        }
    };
    // Absolute roots still read binders from published summary members.
    // Equal module topology does not prove those binders match the selection.
    if let Err(cause) = rust.route_replay_content(operation.inventory()) {
        use brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause;
        if cause == UnavailableCause::Cancelled {
            crate::analyzer::rust::std_types::operational_proof_stop(
                brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled(
                    "absolute root content unavailable",
                ),
            );
        } else {
            crate::analyzer::rust::std_types::unavailable_proof_input(
                brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AbsoluteRootContentUnavailable,
            );
        }
        return None;
    }
    let keep_going = || !cancellation.is_some_and(CancellationToken::is_cancelled);
    let (roots, routes_complete) = match rust.file_routes(file, Some(&keep_going)) {
        Ok(routes) => {
            let roots = routes.target_roots(file);
            if !routes.is_complete() {
                crate::analyzer::rust::std_types::unavailable_proof_input(
                    brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AbsoluteRootRoutesIncomplete,
                );
            }
            // No Cargo target reaches a detached file; it is its own crate root,
            // and the complete routes just read prove that no target does.
            let import_files = if roots.is_empty() {
                std::slice::from_ref(file)
            } else {
                roots.as_slice()
            };
            for root in import_files {
                // The source key covers extern-crate binders and no_std, even
                // when the import list itself is empty.
                crate::analyzer::rust::std_types::selected_import_infos(
                    analyzer,
                    operation,
                    root,
                    &cancellation.cloned().unwrap_or_default(),
                )?;
            }
            (roots, routes.is_complete())
        }
        Err(error) => {
            crate::analyzer::rust::std_types::cargo_route_proof_stop(
                brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AbsoluteRootRoutesUnavailable,
                &error,
            );
            return None;
        }
    };
    let answer = match operation.rust_absolute_root(
        file,
        name,
        namespace,
        &cancellation.cloned().unwrap_or_default(),
    ) {
        Ok(answer) => answer,
        Err(error) => {
            let rust = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
                crate::analyzer::rust::RustAnalyzer,
            >(analyzer)
            .expect("Rust proof requires Rust analyzer");
            rust.inner.record_store_error(error);
            crate::analyzer::rust::std_types::operational_proof_stop(
                brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AbsoluteRootStoreUnavailable));
            return None;
        }
    };
    if let RustAbsoluteRoot::Unavailable { reason, .. } = &answer {
        // Provider until certified (#11510): an unavailable absolute root is
        // refused for retention even when the store marks it content-determined,
        // because no read-closure proof covers that decision yet.
        crate::analyzer::rust::std_types::unavailable_proof_input(*reason);
    }
    Some((answer, roots, routes_complete))
}

pub(crate) fn absolute_external_components(
    analyzer: &dyn IAnalyzer,
    operation: &dyn RustSelectedOperation<'_>,
    file: &ProjectFile,
    name: &str,
    cancellation: Option<&CancellationToken>,
) -> Option<Vec<String>> {
    match selected_absolute_root(
        analyzer,
        operation,
        file,
        name,
        ResolutionNamespace::Type,
        cancellation,
    )? {
        RustAbsoluteRoot::External(path) | RustAbsoluteRoot::Standard(path) => Some(path),
        RustAbsoluteRoot::Indexed { .. }
        | RustAbsoluteRoot::CrateRootImport { .. }
        | RustAbsoluteRoot::Unavailable { .. } => None,
    }
}

fn canonical_absolute_owner(
    analyzer: &dyn IAnalyzer,
    operation: &dyn RustSelectedOperation<'_>,
    file: &ProjectFile,
    head: &str,
    remaining: impl Iterator<Item = String>,
    cancellation: Option<&CancellationToken>,
) -> Option<Vec<String>> {
    Some(
        absolute_external_components(analyzer, operation, file, head, cancellation)?
            .into_iter()
            .chain(remaining)
            .collect(),
    )
}

/// The crate root file whose active top-level `use` binds the leading-`::`
/// head `name` (edition 2015), when the selected absolute root says one does.
///
/// Edition 2015 resolves `::name` in the crate root module, so the binder is a
/// top-level `use` of the crate root file, wherever the call is written. A
/// file that several Cargo targets hold has several roots; they are not
/// proven to agree, so that answer is refused and recorded as a stop rather
/// than dropped.
pub(crate) fn crate_root_import_file(
    analyzer: &dyn IAnalyzer,
    operation: &dyn RustSelectedOperation<'_>,
    file: &ProjectFile,
    name: &str,
    namespace: ResolutionNamespace,
    cancellation: Option<&CancellationToken>,
) -> Option<ProjectFile> {
    // Keep the route-derived files together with the absolute-root proof. No
    // second lookup may outlive the selected read frame that certified them.
    let (answer, roots, _) = selected_absolute_root_with_files(
        analyzer,
        operation,
        file,
        name,
        namespace,
        cancellation,
    )?;
    if !matches!(answer, RustAbsoluteRoot::CrateRootImport { .. }) {
        return None;
    }
    match roots.as_slice() {
        [root] => Some(root.clone()),
        _ => {
            crate::analyzer::rust::std_types::operational_proof_stop(
                brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::CrateRootImportHasNoSingleCrateRoot));
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn canonical_rust_external_owner_components(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    owners: &[Node<'_>],
    cancellation: Option<&CancellationToken>,
    operation_factory: &native_points::RustDefinitionOperationFactory<'_>,
    operation: &mut dyn RustSelectedOperation<'_>,
) -> Vec<String> {
    if let Some(root) = owners
        .first()
        .filter(|root| rust_path_is_leading_absolute(**root))
    {
        let head = root.child_by_field_name("name").unwrap_or(*root);
        if let Some(owner) = canonical_absolute_owner(
            analyzer,
            operation,
            file,
            rust_node_text(head, source),
            owners
                .iter()
                .skip(1)
                .map(|node| rust_node_text(*node, source).to_owned()),
            cancellation,
        ) {
            return owner;
        }
    }

    canonical_rust_external_owner_components_with_resolver(
        analyzer,
        file,
        source,
        tree,
        owners,
        cancellation,
        |query| operation_factory.resolve(operation, query),
    )
}

pub(crate) fn canonical_rust_external_owner_components_with_resolver(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    owners: &[Node<'_>],
    cancellation: Option<&CancellationToken>,
    resolve: impl FnOnce(BoundedReceiverQuery<'_>) -> BoundedResolution<DefinitionLookupOutcome>,
) -> Vec<String> {
    let components = owners
        .iter()
        .map(|node| rust_node_text(*node, source).to_owned())
        .collect::<Vec<_>>();
    let Some(root) = owners.first().copied() else {
        return components;
    };
    let root_text = components[0].clone();
    let site = ResolvedReferenceSite {
        path: root_text.clone(),
        text: root_text,
        range: Range {
            start_byte: root.start_byte(),
            end_byte: root.end_byte(),
            start_line: root.start_position().row + 1,
            end_line: root.end_position().row + 1,
        },
        focus_start_byte: root.start_byte(),
        focus_end_byte: root.end_byte(),
    };
    let query = BoundedReceiverQuery {
        analyzer,
        file,
        source,
        tree: Some(tree),
        site: &site,
        budget: crate::analyzer::rust::std_types::native_proof_budget(),
        cancellation,
    };
    let resolution = resolve(query);
    crate::analyzer::rust::std_types::observe_proof_resolution(&resolution);
    let BoundedResolution::Complete { value, .. } = resolution else {
        return if rust_path_is_leading_absolute(root) {
            Vec::new()
        } else {
            components
        };
    };
    if let Some(path) = crate::analyzer::rust::std_types::standard_wrapper_owner(&value) {
        return path
            .into_iter()
            .chain(components.iter().skip(1).cloned())
            .collect();
    }
    if let Some(prelude) = crate::analyzer::rust::std_types::prelude_item_of(&value, "type")
        && let Some(fact) = rust_std_type_fact(&prelude)
    {
        return fact
            .path
            .iter()
            .map(|segment| (*segment).to_owned())
            .chain(components.iter().skip(1).cloned())
            .collect();
    }
    if let Some((crate_name, name)) =
        crate::analyzer::rust::std_types::prelude_item_identity_of(&value, "type")
        && let Some(module) = brokk_bifrost_rust::prelude::rust_prelude_trait_module(&name)
    {
        return [crate_name, module.to_owned(), name]
            .into_iter()
            .chain(components.iter().skip(1).cloned())
            .collect();
    }
    if value.status == DefinitionLookupStatus::UnresolvableImportBoundary
        && value.definitions.is_empty()
        && value.lexical_definition.is_none()
    {
        let subjects = value
            .diagnostics
            .iter()
            .filter_map(|diagnostic| diagnostic.claim.as_ref())
            .filter(|claim| claim.kind == UnindexedClaimKind::ExternalBoundary)
            .flat_map(|claim| claim.subjects.iter())
            .collect::<Vec<_>>();
        if let [subject] = subjects.as_slice() {
            // This dotted identity belongs to the resolver, not source syntax.
            if let Some(path) =
                super::crate_identity::expand_import_reference(subject, &components[1..])
            {
                return path;
            }
        }
    }
    if rust_path_is_leading_absolute(root) {
        Vec::new()
    } else {
        components
    }
}

fn external_call_proof_and_identity(
    analyzer: &dyn IAnalyzer,
    owner_components: &[String],
    member: &str,
    parameter_count: u32,
    cancellation: Option<&CancellationToken>,
) -> Option<(ExactExternalCallProof, ResolverOwnedExternalCalleeIdentity)> {
    if owner_components.is_empty() {
        return None;
    }
    let written_owner = owner_components.join(".");
    let qualified_name = format!("{written_owner}.{member}");
    let canonical = if let Some(overlay) = analyzer.semantic_model_overlay_read().published() {
        let owner_lookup = overlay.rust_reexport_lookup_recording_with_cancellation(
            &written_owner,
            RustReexportNamespace::TypeOrModule,
            cancellation,
        );
        let local_type_owner = owner_components.len() > 1
            && matches!(owner_lookup, RustReexportLookup::Absent)
            && overlay
                .symbols_named(&written_owner)
                .records
                .iter()
                .any(|symbol| symbol.kind.is_type_declaration() && symbol.kind != brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind::Module);
        if local_type_owner {
            None
        } else {
            match overlay.rust_reexport_lookup_recording_with_cancellation(
                &qualified_name,
                RustReexportNamespace::Value,
                cancellation,
            ) {
                RustReexportLookup::Bound { symbol } => Some(symbol.qualified_name.clone()),
                RustReexportLookup::Absent => match owner_lookup {
                    RustReexportLookup::Bound { symbol } => {
                        Some(format!("{}.{}", symbol.qualified_name, member))
                    }
                    RustReexportLookup::Absent => None,
                    RustReexportLookup::MissingEvidence(_) => return None,
                },
                RustReexportLookup::MissingEvidence(_) => return None,
            }
        }
    } else {
        None
    };
    let canonical_parts = canonical
        .as_deref()
        .and_then(brokk_bifrost_analysis::analyzer::semantic_model::rust_qualified_path::RustQualifiedPath::parse)
        .and_then(|path| path.parent_and_member());
    let (owner, member) = canonical_parts
        .as_ref()
        .map(|(owner, member)| (owner.as_str(), *member))
        .unwrap_or((&written_owner, member));
    Some((
        ExactExternalCallProof::rust_external_call(
            format!("{}::{member}", owner.replace('.', "::")),
            parameter_count,
        ),
        ResolverOwnedExternalCalleeIdentity::new(Language::Rust, owner, member),
    ))
}

// Keep probe reads, but defer completion until we know which route supplied the answer.
struct ExternalCallProbe<T> {
    value: Option<T>,
    reasons: Vec<brokk_bifrost_analysis::analyzer::QueryReadIncomplete>,
}

impl<T> ExternalCallProbe<T> {
    fn capture(analyzer: &dyn IAnalyzer, probe: impl FnOnce() -> Option<T>) -> Self {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        let _advisory = AnalyzerQueryScope::for_advisory_read(analyzer);
        let capture = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        let value = probe();
        Self {
            value,
            reasons: capture.captured_read_incompleteness(),
        }
    }

    fn or_else(self, analyzer: &dyn IAnalyzer, fallback: impl FnOnce() -> Option<T>) -> Option<T> {
        if (self.value.is_none() || !self.reasons.is_empty())
            && let Some(answer) = fallback()
        {
            return Some(answer);
        }
        for reason in self.reasons {
            analyzer.record_query_incomplete(reason);
        }
        self.value
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_exact_rust_external_call_with_operation<'analyzer, 'factory, 'selection>(
    analyzer: &'analyzer dyn IAnalyzer,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    site: &ResolvedReferenceSite,
    receiver_facts: impl FnOnce() -> Option<Arc<crate::analyzer::rust::semantic::RustReceiverTypeFacts>>,
    cancellation: Option<&CancellationToken>,
    operation_factory: &'factory native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &mut dyn RustSelectedOperation<'selection>,
    evaluated: &mut Vec<(
        ProjectFile,
        brokk_bifrost_core::analyzer::structural::facts::Span,
    )>,
) -> Option<RustExactProof> {
    resolve_exact_rust_external_call_with_operation_inner(
        analyzer,
        token,
        file,
        source,
        tree,
        site,
        receiver_facts,
        cancellation,
        operation_factory,
        operation,
        None,
        Some(evaluated),
    )
}

/// Prove a selected terminal only if the whole attempt completed.
pub(crate) fn selected_external_import_proof(
    query: &BoundedReceiverQuery<'_>,
    groups: &native_points::RustBoundaryCoordinates,
    operation: &mut dyn RustSelectedOperation<'_>,
    cancellation: &CancellationToken,
    evaluated: &[(
        ProjectFile,
        brokk_bifrost_core::analyzer::structural::facts::Span,
    )],
) -> Option<RustExactProof> {
    if evaluated.is_empty() {
        brokk_bifrost_core::profile_count!("rust_reexport_terminal.non_binder", 1);
    } else {
        brokk_bifrost_core::profile_count!("rust_reexport_terminal.caller_binder", 1);
    }
    let result = match crate::analyzer::rust::std_types::completed_proof(
        query.analyzer,
        Some(cancellation),
        || {
            native_points::prove_selected_external_import(
                query,
                groups,
                operation,
                cancellation,
                evaluated,
            )
        },
    ) {
        crate::analyzer::rust::std_types::RustProofAttempt::Complete(value) => value,
        crate::analyzer::rust::std_types::RustProofAttempt::Incomplete { .. } => None,
    };
    if result.is_some() {
        brokk_bifrost_core::profile_count!("rust_reexport_terminal.proof", 1);
    }
    result
}

/// Resolve an exact external call or fall back to its imported external callee
/// expansion without repeating `exact_rust_external_type_call_with_operation`
/// or the binder expansion when the exact route already evaluated them.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_rust_external_call_with_operation<'analyzer, 'factory, 'selection>(
    analyzer: &'analyzer dyn IAnalyzer,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    site: &ResolvedReferenceSite,
    callee_start_byte: usize,
    cancellation: Option<&CancellationToken>,
    operation_factory: &'factory native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &mut dyn RustSelectedOperation<'selection>,
) -> Option<brokk_bifrost_analysis::analyzer::languages::ImportedExternalCallee> {
    let mut binder_result: Option<
        Option<brokk_bifrost_analysis::analyzer::languages::ImportedExternalCallee>,
    > = None;
    if let Some(RustExactProof {
        proof, identity, ..
    }) = resolve_exact_rust_external_call_with_operation_inner(
        analyzer,
        token,
        file,
        source,
        tree,
        site,
        || None,
        cancellation,
        operation_factory,
        &mut *operation,
        Some(&mut binder_result),
        None,
    ) {
        return Some(
            brokk_bifrost_analysis::analyzer::languages::ImportedExternalCallee::proven(
                proof, identity,
            ),
        );
    }
    if cancellation.is_some_and(CancellationToken::is_cancelled)
        || brokk_bifrost_analysis::analyzer::i_analyzer::current_captured_proof_stop().is_some_and(
            |stop| {
                matches!(
                    stop.base_cause(),
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::ProofStopped {
                        stop, ..
                    } if matches!(stop.reason(), "depth_limit" | "cancelled_or_deadline")
                )
            },
        )
    {
        return None;
    }
    let same_callee = call_path_for_site(tree, site)
        .zip(call_path(tree, callee_start_byte))
        .is_some_and(|(by_site, by_byte)| by_site == by_byte);
    if same_callee && let Some(computed) = binder_result {
        return computed;
    }
    let file_evidence = ExternalCalleeFileEvidence::default();
    let external_site = ExternalCalleeSite {
        source,
        tree,
        callee_start_byte,
        file_evidence: &file_evidence,
    };
    if same_callee
        && call_path_for_site(tree, site).is_some_and(|function| {
            brokk_bifrost_rust::structural::call_function_target(function).kind()
                != "field_expression"
        })
    {
        crate::analyzer::rust::expand_rust_imported_external_callee_binder_only_proof_recording_with_operation(
            analyzer,
            file,
            "",
            Some(&external_site),
            operation_factory,
            operation,
            None,
        )
        .map(RustExactProof::into_imported_external_callee)
    } else {
        crate::analyzer::rust::expand_rust_imported_external_callee_with_operation(
            analyzer,
            file,
            "",
            Some(&external_site),
            operation_factory,
            operation,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_exact_rust_external_call_with_operation_inner<'analyzer, 'factory, 'selection>(
    analyzer: &'analyzer dyn IAnalyzer,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    site: &ResolvedReferenceSite,
    receiver_facts: impl FnOnce() -> Option<Arc<crate::analyzer::rust::semantic::RustReceiverTypeFacts>>,
    cancellation: Option<&CancellationToken>,
    operation_factory: &'factory native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &mut dyn RustSelectedOperation<'selection>,
    binder_result: Option<
        &mut Option<Option<brokk_bifrost_analysis::analyzer::languages::ImportedExternalCallee>>,
    >,
    evaluated: Option<
        &mut Vec<(
            ProjectFile,
            brokk_bifrost_core::analyzer::structural::facts::Span,
        )>,
    >,
) -> Option<RustExactProof> {
    let function = call_path_for_site(tree, site)?;
    let callee = brokk_bifrost_rust::structural::call_function_target(function);
    if callee.kind() == "field_expression" {
        let proof = ExternalCallProbe::capture(analyzer, || {
            exact_rust_external_method_call_with_operation(
                analyzer,
                file,
                source,
                site,
                cancellation,
                operation_factory,
                &mut *operation,
            )
        });
        return proof
            .or_else(analyzer, || {
                let receiver_facts = receiver_facts()?;
                exact_rust_external_receiver_call(
                    analyzer,
                    file,
                    source,
                    tree,
                    site,
                    function,
                    &receiver_facts,
                    cancellation,
                    operation_factory,
                    operation,
                )
            })
            .map(|pair| RustExactProof::new(pair, RustExternalBasis::ModelDeclared));
    }
    let proof = ExternalCallProbe::capture(analyzer, || {
        exact_rust_external_type_call_with_operation(
            analyzer,
            file,
            source,
            tree,
            site,
            operation_factory,
            &mut *operation,
            cancellation,
        )
    });
    let hit_limit_or_cancel = proof.reasons.iter().any(|reason| {
        matches!(
            reason.base_cause(),
            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::ProofStopped { stop, .. }
                if matches!(stop.reason(), "depth_limit" | "cancelled_or_deadline")
        )
    });
    let proof = ExternalCallProbe {
        value: proof
            .value
            .map(|pair| RustExactProof::new(pair, RustExternalBasis::ModelDeclared)),
        reasons: proof.reasons,
    };
    proof.or_else(analyzer, || {
        if hit_limit_or_cancel {
            return None;
        }
        let segments = rust_path_segments(callee)?;
        let (terminal, owners) = segments.split_last()?;
        // A crate-level free function such as `tokio::spawn` has one owner
        // segment. A bare `spawn` has none and cannot establish an external crate
        // identity; focus must cover only the terminal name.
        if owners.is_empty()
            || terminal.start_byte() > site.focus_start_byte
            || site.focus_end_byte > terminal.end_byte()
        {
            return None;
        }
        // The import binder decides first, for any owner depth: `net::TcpStream::connect`
        // with `use std::net as net;` binds through the leading segment `net` (#3491).
        // A binder that proves nothing leaves the written path to the native root check.
        let file_evidence = ExternalCalleeFileEvidence::default();
        let external_site = ExternalCalleeSite {
            source,
            tree,
            callee_start_byte: site.focus_start_byte,
            file_evidence: &file_evidence,
        };
        // The binder's own result carries whether its proof relied on a model
        // declaration, so the basis is the producer's, not re-derived here.
        let imported =
            crate::analyzer::rust::expand_rust_imported_external_callee_binder_only_proof_recording_with_operation(
                analyzer,
                file,
                "",
                Some(&external_site),
                operation_factory,
                &mut *operation,
                evaluated,
            );
        if let Some(imported) = imported {
            return Some(imported);
        }
        if let Some(slot) = binder_result {
            *slot = Some(None);
        }
        let root = owners.first()?;
        if !native_external_root(
            analyzer,
            token,
            file,
            source,
            tree,
            *root,
            cancellation,
            None,
            operation_factory,
            &mut *operation,
        ) {
            return None;
        }
        let parameter_count = rust_call_written_arity(tree, callee.start_byte())?;
        let owner_components = canonical_rust_external_owner_components(
            analyzer,
            file,
            source,
            tree,
            owners,
            cancellation,
            operation_factory,
            operation,
        );
        let member = rust_node_text(*terminal, source);
        let declared = rust_external_callable_declaration(
            analyzer,
            &owner_components,
            member,
            parameter_count,
            operation_factory,
            operation,
            false,
            cancellation,
        );
        // The unmodeled-std identity is for a path the author wrote as an extern
        // crate: a leading `::` or the root identifier alloc, core or std. A
        // prelude spelling such as `String::from` canonicalizes to a std owner
        // too, but it stays outside this path (#4317).
        let written_extern_root = rust_path_is_leading_absolute(*root)
            || matches!(rust_node_text(*root, source), "alloc" | "core" | "std");
        let unmodeled_std = if written_extern_root {
            consume_unmodeled_std_path_proof(rust_external_identity_is_unmodeled_std_path(
                analyzer,
                &owner_components,
                member,
            ))?
        } else {
            false
        };
        if !unmodeled_std && !declared {
            return None;
        }
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        external_call_proof_and_identity(
            analyzer,
            &owner_components,
            member,
            parameter_count,
            cancellation,
        )
        .map(|pair| {
            RustExactProof::new(
                pair,
                if declared {
                    RustExternalBasis::ModelDeclared
                } else {
                    RustExternalBasis::ResolverExact
                },
            )
        })
    })
}

/// Select a member written through a proven nominal type, such as
/// String::from(x), or a structurally normalized UFCS trait call.
#[allow(clippy::too_many_arguments)]
pub(crate) fn exact_rust_external_type_call_with_operation<'analyzer>(
    analyzer: &'analyzer dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    site: &ResolvedReferenceSite,
    factory: &native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &mut dyn RustSelectedOperation<'_>,
    cancellation: Option<&CancellationToken>,
) -> Option<(ExactExternalCallProof, ResolverOwnedExternalCalleeIdentity)> {
    let function = call_path_for_site(tree, site)?;
    let callee = brokk_bifrost_rust::structural::call_function_target(function);
    let terminal = callee.child_by_field_name("name")?;
    let mut qualifier = callee.child_by_field_name("path")?;
    let mut trait_node = None;
    if qualifier.kind() == "bracketed_type" {
        qualifier = qualifier.named_child(0)?;
        if qualifier.kind() == "qualified_type" {
            trait_node = Some(qualifier.child_by_field_name("alias")?);
            qualifier = qualifier.child_by_field_name("type")?;
        }
    }
    let overlay = analyzer.semantic_model_overlay_read().published()?;
    let resolve_owner = |node: Node<'_>, operation: &mut dyn RustSelectedOperation<'_>| {
        let owners = rust_path_segments(node)?;
        let root = *owners.first()?;
        let components = canonical_rust_external_owner_components(
            analyzer,
            file,
            source,
            tree,
            &owners,
            cancellation,
            factory,
            &mut *operation,
        );
        let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(analyzer);
        let token = brokk_bifrost_core::analyzer::query_token::QueryScope::token(&scope);
        let written = owners
            .iter()
            .map(|node| rust_node_text(*node, source))
            .collect::<Vec<_>>();
        // Native canonicalization changes the route only after selected
        // prelude/import evidence. Otherwise the external root must prove it.
        if components.iter().map(String::as_str).eq(written)
            && !native_external_root(
                analyzer,
                token,
                file,
                source,
                tree,
                root,
                cancellation,
                None,
                factory,
                operation,
            )
        {
            return None;
        }
        let owner = components.join(".");
        let symbol = RustOverlayCrates::new(Some(&overlay)).referenceable_owner(&owner)?;
        if symbol.kind != SemanticModelSymbolKind::Trait {
            if node.kind() == "generic_type" {
                return None;
            }
            let active = analyzer.active_semantic_models()?;
            let mut declarations = active.types_with_id(&symbol.id);
            declarations.records.retain(|record| {
                brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                    &record.shard.manifest.language,
                ) == "rust"
            });
            if declarations.records.is_empty() {
                return None;
            }
        }
        Some(symbol.qualified_name.clone())
    };
    let nominal_owner = ExternalCallProbe::capture(analyzer, || {
        crate::analyzer::rust::std_types::rust_nominal_receiver_owner_with_operation(
            analyzer,
            file,
            source,
            qualifier,
            factory,
            &mut *operation,
            cancellation,
        )
    });
    let mut owner =
        nominal_owner.or_else(analyzer, || resolve_owner(qualifier, &mut *operation))?;
    let mut symbol = RustOverlayCrates::new(Some(&overlay)).referenceable_owner(&owner)?;
    // A bare/imported trait path fixes the trait, while its explicit self
    // supplies the implementing type. A bracketed type fixes that type itself.
    if trait_node.is_none() && symbol.kind == SemanticModelSymbolKind::Trait {
        trait_node = Some(qualifier);
    }
    let constraint = if let Some(node) = trait_node {
        let trait_owner = resolve_owner(node, &mut *operation)?;
        let symbol = RustOverlayCrates::new(Some(&overlay)).referenceable_owner(&trait_owner)?;
        if symbol.kind != SemanticModelSymbolKind::Trait {
            return None;
        }
        let arguments = node
            .child_by_field_name("type_arguments")
            .map(super::trait_applicability::source_type_arguments);
        Some(crate::analyzer::rust::modeled_members::UfcsTrait {
            owner: trait_owner,
            arguments,
        })
    } else {
        None
    };
    let mut actual_owner_verified = false;
    let mut explicit_self_cache: Option<Option<crate::analyzer::semantic_model::TypeRef>> = None;
    if symbol.kind == SemanticModelSymbolKind::Trait {
        let member = rust_node_text(terminal, source);
        let members = overlay
            .members_of_in_family(&symbol.id, "rust")
            .records
            .into_iter()
            .filter(|record| {
                record.name == member
                    && crate::analyzer::semantic_model::symbol_kind_is_callable(record.kind)
            })
            .collect::<Vec<_>>();
        // A receiverless trait function has no self actual from which to
        // infer its implementing type. Keep that missing type structured.
        if members.is_empty() || members.iter().any(|record| !record.has_receiver()) {
            return None;
        }
        let call = function
            .parent()
            .filter(|node| node.kind() == "call_expression")?;
        let actual = call.child_by_field_name("arguments")?.named_child(0)?;
        let facts = factory.receiver_facts_for_source(analyzer, file, source, tree);
        owner = rust_expression_owner_with_operation(
            analyzer,
            file,
            source,
            tree,
            actual,
            &facts,
            &overlay,
            factory,
            &mut *operation,
            cancellation,
        )
        .or_else(|| {
            modeled_receiver_owner_with_operation(
                analyzer,
                file,
                actual,
                &overlay,
                factory,
                &mut *operation,
                cancellation,
            )
        })?;
        symbol = RustOverlayCrates::new(Some(&overlay)).referenceable_owner(&owner)?;
        actual_owner_verified = true;
    }
    if !matches!(
        symbol.kind,
        SemanticModelSymbolKind::Struct
            | SemanticModelSymbolKind::Enum
            | SemanticModelSymbolKind::Union
    ) {
        return None;
    }
    let arity = rust_call_written_arity(tree, terminal.start_byte())?;
    let mut selected = None;
    for has_receiver in [false, true] {
        let Some(parameter_count) = arity.checked_sub(u32::from(has_receiver)) else {
            continue;
        };
        if let Some(declaring) =
            crate::analyzer::rust::modeled_members::select_with_explicit_self_cache(
                analyzer,
                file,
                source,
                site,
                &owner,
                has_receiver,
                parameter_count,
                factory,
                &mut *operation,
                constraint.as_ref(),
                None,
                cancellation,
                Some(&mut explicit_self_cache),
            )
        {
            if selected.is_some() {
                return None;
            }
            selected = Some((declaring, has_receiver, parameter_count));
        }
    }
    let (declaring_owner, has_receiver, parameter_count) = selected?;
    if has_receiver && !actual_owner_verified && !declaring_owner.explicit_self_verified {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        let actual = function
            .parent()?
            .child_by_field_name("arguments")?
            .named_child(0)?;
        let facts = factory.receiver_facts_for_source(analyzer, file, source, tree);
        let actual_owner = rust_expression_owner_with_operation(
            analyzer,
            file,
            source,
            tree,
            actual,
            &facts,
            &overlay,
            factory,
            &mut *operation,
            cancellation,
        )
        .or_else(|| {
            if explicit_self_cache.is_some() {
                return None;
            }
            modeled_receiver_owner_with_operation(
                analyzer,
                file,
                actual,
                &overlay,
                factory,
                &mut *operation,
                cancellation,
            )
        })?;
        if actual_owner != owner {
            return None;
        }
    }
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return None;
    }
    let member = rust_node_text(terminal, source);
    let proof = if has_receiver {
        declaring_owner.proof(member, parameter_count)
    } else {
        declaring_owner.static_proof(member, parameter_count)
    };
    Some((
        proof,
        ResolverOwnedExternalCalleeIdentity::new(Language::Rust, declaring_owner.owner, member),
    ))
}

#[allow(clippy::too_many_arguments)]
fn rust_expression_owner_with_operation<'analyzer>(
    analyzer: &'analyzer dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    expression: Node<'_>,
    receiver_facts: &crate::analyzer::rust::semantic::RustReceiverTypeFacts,
    overlay: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    factory: &native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &mut dyn RustSelectedOperation<'_>,
    cancellation: Option<&CancellationToken>,
) -> Option<String> {
    use crate::analyzer::rust::semantic::RustReceiverOwnerQuery;
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return None;
    }
    receiver_facts.owner_of_expression(
        source,
        tree,
        expression,
        overlay,
        &mut |query| match query {
            RustReceiverOwnerQuery::NominalType(ty) => {
                crate::analyzer::rust::std_types::rust_nominal_receiver_owner_with_operation(
                    analyzer,
                    file,
                    source,
                    ty,
                    factory,
                    &mut *operation,
                    cancellation,
                )
            }
            RustReceiverOwnerQuery::SelectedMember {
                member_node,
                owner,
                has_receiver,
                parameter_count,
            } => {
                let member = rust_node_text(member_node, source);
                let member_site = ResolvedReferenceSite {
                    path: member.to_owned(),
                    text: member.to_owned(),
                    range: Range {
                        start_byte: member_node.start_byte(),
                        end_byte: member_node.end_byte(),
                        start_line: member_node.start_position().row + 1,
                        end_line: member_node.end_position().row + 1,
                    },
                    focus_start_byte: member_node.start_byte(),
                    focus_end_byte: member_node.end_byte(),
                };
                crate::analyzer::rust::modeled_members::select(
                    analyzer,
                    file,
                    source,
                    &member_site,
                    owner,
                    has_receiver,
                    parameter_count,
                    factory,
                    &mut *operation,
                    None,
                    None,
                    cancellation,
                )
                .map(|selected| selected.owner)
            }
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn modeled_receiver_owner_with_operation<'analyzer>(
    analyzer: &'analyzer dyn IAnalyzer,
    file: &ProjectFile,
    actual: Node<'_>,
    overlay: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    factory: &native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &mut dyn RustSelectedOperation<'_>,
    cancellation: Option<&CancellationToken>,
) -> Option<String> {
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return None;
    }
    let mut inner = actual;
    loop {
        if inner.kind() == "parenthesized_expression"
            && let Some(child) = inner.named_child(0)
        {
            inner = child;
            continue;
        }
        if inner.kind() == "reference_expression"
            && let Some(child) =
                brokk_bifrost_rust::ownership::rust_reference_expression_value(inner)
        {
            inner = child;
            continue;
        }
        break;
    }
    let mut modeled = crate::analyzer::rust::std_types::rust_modeled_receiver_type_with_operation(
        analyzer,
        file,
        inner,
        factory,
        &mut *operation,
        cancellation,
    )?;
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return None;
    }
    modeled = crate::analyzer::rust::std_types::normalized_receiver_application(analyzer, modeled)?;
    while let crate::analyzer::semantic_model::TypeRef::ByRef { element, .. } = modeled {
        modeled = *element;
    }
    match modeled {
        crate::analyzer::semantic_model::TypeRef::Declared { id, .. } => Some(
            overlay
                .symbols_with_id_in_family(&id, "rust")
                .unique()?
                .qualified_name
                .clone(),
        ),
        crate::analyzer::semantic_model::TypeRef::Named { name, .. } => Some(
            RustOverlayCrates::new(Some(overlay))
                .referenceable_owner(&name)?
                .qualified_name
                .clone(),
        ),
        crate::analyzer::semantic_model::TypeRef::Slice { .. } => {
            Some("core.primitive.slice".to_owned())
        }
        crate::analyzer::semantic_model::TypeRef::FixedArray { .. } => {
            Some("core.primitive.array".to_owned())
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn exact_rust_external_receiver_call<'analyzer>(
    analyzer: &'analyzer dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    site: &ResolvedReferenceSite,
    function: Node<'_>,
    receiver_facts: &crate::analyzer::rust::semantic::RustReceiverTypeFacts,
    cancellation: Option<&CancellationToken>,
    operation_factory: &native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &mut dyn RustSelectedOperation<'_>,
) -> Option<(ExactExternalCallProof, ResolverOwnedExternalCalleeIdentity)> {
    let (receiver, member_node) = brokk_bifrost_rust::structural::rust_method_call_parts(function)?;
    // A reference site may include the wrapper's explicit type arguments.
    if site.focus_start_byte < function.start_byte()
        || site.focus_end_byte > function.end_byte()
        || site.focus_start_byte > member_node.start_byte()
        || member_node.end_byte() > site.focus_end_byte
        || cancellation.is_some_and(CancellationToken::is_cancelled)
    {
        return None;
    }
    let member = rust_node_text(member_node, source);
    let parameter_count = rust_call_written_arity(tree, member_node.start_byte())?;
    let overlay = analyzer.semantic_model_overlay_read().published()?;
    let owner = rust_expression_owner_with_operation(
        analyzer,
        file,
        source,
        tree,
        receiver,
        receiver_facts,
        &overlay,
        operation_factory,
        &mut *operation,
        cancellation,
    )?;
    let owner = crate::analyzer::rust::modeled_members::select(
        analyzer,
        file,
        source,
        site,
        &owner,
        true,
        parameter_count,
        operation_factory,
        operation,
        None,
        None,
        cancellation,
    )?;
    if !rust_external_bound_receiver_callable_declaration(
        &overlay,
        &owner.owner,
        member,
        parameter_count,
        cancellation,
    ) || cancellation.is_some_and(CancellationToken::is_cancelled)
    {
        return None;
    }
    Some((
        owner.proof(member, parameter_count),
        ResolverOwnedExternalCalleeIdentity::new(Language::Rust, owner.owner, member),
    ))
}

/// `file`, `source` and `tree` are the file that declares `import` and
/// `imports`; `parameter_count` is the written arity of the call being proved,
/// which may sit in another file (a crate-root import used from a descendant).
#[allow(clippy::too_many_arguments)]
pub(crate) fn rust_import_binder_external_callee<'analyzer>(
    analyzer: &'analyzer dyn IAnalyzer,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    parameter_count: u32,
    import: &ImportInfo,
    imports: &[ImportInfo],
    member: &str,
    owner_components: &[String],
    operation_factory: &native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &mut dyn RustSelectedOperation<'_>,
    cancellation: Option<&CancellationToken>,
) -> Option<RustExactProof> {
    let path = import.path.as_ref()?;
    if path.segments.len() < 2 {
        return None;
    }
    let (written, _) = import_path_in_tree(import, tree, source)?;
    let canonical_owner;
    let owner_components = if rust_path_is_leading_absolute(written.root) {
        let head = written
            .root
            .child_by_field_name("name")
            .unwrap_or(written.root);
        canonical_owner = canonical_absolute_owner(
            analyzer,
            operation,
            file,
            rust_node_text(head, source),
            owner_components.iter().skip(1).cloned(),
            cancellation,
        )?;
        canonical_owner.as_slice()
    } else {
        owner_components
    };
    if written.segments != path.segments
        || !native_external_root(
            analyzer,
            token,
            file,
            source,
            tree,
            written.root,
            cancellation,
            Some(imports),
            operation_factory,
            operation,
        )
    {
        return None;
    }
    let unmodeled_std = consume_unmodeled_std_path_proof(
        rust_external_identity_is_unmodeled_std_path(analyzer, owner_components, member),
    )?;
    // An unmodeled std path needs no declaration; every other proof stands on
    // an active model's declaration of the callable.
    let basis = if unmodeled_std {
        RustExternalBasis::ResolverExact
    } else if rust_external_callable_declaration(
        analyzer,
        owner_components,
        member,
        parameter_count,
        operation_factory,
        operation,
        true,
        cancellation,
    ) {
        RustExternalBasis::ModelDeclared
    } else {
        return None;
    };
    external_call_proof_and_identity(
        analyzer,
        owner_components,
        member,
        parameter_count,
        cancellation,
    )
    .map(|pair| RustExactProof::new(pair, basis))
}

/// Reuse selected import hydration and its exact read receipt within a request.
pub(crate) fn selected_glob_imports(
    analyzer: &dyn IAnalyzer,
    operation: &dyn RustSelectedOperation<'_>,
    file: &ProjectFile,
    cancellation: &CancellationToken,
) -> Option<Vec<brokk_bifrost_core::analyzer::model::ImportInfo>> {
    use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
    use brokk_bifrost_core::analyzer::project::analyzer_input_epoch;
    use brokk_bifrost_core::path_utils::workspace_relative_slash_path;
    let cold = || {
        crate::analyzer::rust::std_types::selected_import_infos(
            analyzer,
            operation,
            file,
            cancellation,
        )
    };
    if cancellation.is_cancelled() {
        return cold();
    }
    let Some(rust) = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
        super::RustAnalyzer,
    >(analyzer) else {
        return cold();
    };
    let Some(memo) = rust
        .inner
        .active_query_request_registry()
        .and_then(|registry| registry.memo::<native_points::ModeledImportScopeRequestMemo>())
    else {
        return cold();
    };
    let Some(stage) = operation.request_memo_caller_macro_stage_state(file.rel_path()) else {
        return cold();
    };
    let epoch = analyzer_input_epoch();
    let generation = analyzer.project().analysis_generation();
    let inventory = operation.inventory().fingerprint();
    let scope = operation.inventory().scope_identity();
    let Some(active) = analyzer.active_semantic_models() else {
        return cold();
    };
    let snapshots = operation.read_snapshot_epochs();
    let key = native_points::RequestSelectedImportsKey {
        // Imports are read from the operation's selected mount, not caller text.
        // Routing and publication witnesses pin that mount and its blob OID.
        inventory_fingerprint: inventory,
        routing_digest: stage.routing_digest,
        overlay_oids_digest: stage.overlay_oids_digest,
        scope_identity: scope,
        store_identity: stage.store_identity,
        reader_serial: stage.reader_serial,
        main_data_version: stage.main_data_version,
        analyzer_input_epoch: epoch,
        operation_analysis_generation: stage.operation_analysis_generation,
        project_analysis_generation: generation,
        canonical_caller_path: workspace_relative_slash_path(file.rel_path()),
        active_model_set_hash: active.active_model_set_hash().to_owned(),
        caller_macro_staged: stage.caller_macro_staged,
        non_derive_content_epoch: stage.non_derive_content_epoch,
        read_snapshot_epochs: snapshots,
    };
    let current = || {
        !cancellation.is_cancelled()
            && operation.request_memo_caller_macro_stage_state(file.rel_path()) == Some(stage)
            && analyzer_input_epoch() == epoch
            && analyzer.project().analysis_generation() == generation
            && operation.inventory().fingerprint() == inventory
            && operation.inventory().scope_identity() == scope
            && operation.read_snapshot_epochs() == snapshots
    };
    if let Some(hit) = memo.selected_imports.peek(&key)
        && !cancellation.is_cancelled()
    {
        memo.selected_import_hits
            .0
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        hit.receipt.replay(analyzer);
        return Some(hit.imports.clone());
    }
    let (result, mut receipt) = QueryReadReceipt::capture(analyzer, cold);
    let imports = result?;
    if receipt.reads_allow_request_replay() && receipt.incomplete_reasons().is_empty() && current()
    {
        receipt.retain_root();
        memo.selected_imports.insert(
            key,
            native_points::RetainedSelectedImports {
                imports: imports.clone(),
                receipt,
            },
        );
    }
    Some(imports)
}

/// The external free function that a bare call names only through glob
/// imports, such as `stdout()` under `use std::io::*;` (#9949).
///
/// The caller passes only a site whose selected answer stopped at an unindexed
/// import boundary with no definition and no lexical binding, so the selected
/// resolver has already applied Rust's precedence and namespaces: no local
/// value, no workspace item and no workspace glob binds the name in the value
/// namespace. A glob is the weakest binder, so what is left to prove is which
/// glob binds the name. Each glob visible at the call in the call's own module
/// is decided by the activated models' enumeration of the module it names.
/// One glob whose module exports a free function of the name, with every other
/// visible glob proven to export no value of that name, selects the function.
/// Anything less leaves the call open: a named import of the same spelling,
/// which the named-binder route decides; a glob into the workspace, whose
/// exports are the resolver's to enumerate and which may forward an external
/// glob; a glob under a `cfg` attribute; a module that no model enumerates
/// completely; and two globs that both export the name.
///
/// Returns the proof, the identity and the glob's written module path, which
/// is the witness that the glob route, not the call's spelling, selected it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_rust_glob_external_call_with_operation<'analyzer>(
    analyzer: &'analyzer dyn IAnalyzer,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    site: &ResolvedReferenceSite,
    cancellation: Option<&CancellationToken>,
    operation_factory: &native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &mut dyn RustSelectedOperation<'_>,
) -> Option<(RustExactProof, String)> {
    let callee = call_path_for_site(tree, site)?;
    if callee.kind() != "identifier"
        || callee.start_byte() > site.focus_start_byte
        || site.focus_end_byte > callee.end_byte()
    {
        return None;
    }
    let name = rust_node_text(callee, source);
    let parameter_count = rust_call_written_arity(tree, callee.start_byte())?;
    // Missing authority stays open: without an activated model no glob's
    // module can be enumerated.
    let overlay = analyzer.semantic_model_overlay_read().published()?;
    let selected_cancellation = cancellation.cloned().unwrap_or_default();
    let imports = selected_glob_imports(analyzer, operation, file, &selected_cancellation)?;
    let mut selected: Option<RustPathRoute> = None;
    for import in &imports {
        let Some(path) = import.path.as_ref() else {
            // A route-less glob names no module this proof could enumerate.
            if import.is_wildcard {
                return None;
            }
            continue;
        };
        if !rust_import_binder_visible_at_byte(path, callee.start_byte(), tree) {
            continue;
        }
        if !import.is_wildcard {
            // An explicit import outranks every glob. Whether it binds a
            // value is the named-binder route's question, not this one's.
            // Only a same-name import can decide this call; an unrelated
            // named import has no route to extract here (`{self}` has no
            // binder span) and must not abort the glob proof.
            if import.local_name() == Some(name) {
                return None;
            }
            continue;
        }
        let (written, _) = import_path_in_tree(import, tree, source)?;
        let declaration = enclosing_use_declaration(written.root)?;
        if brokk_bifrost_rust::lexical_scope::rust_cfg_condition(declaration, source)
            != brokk_bifrost_rust::lexical_scope::RustCfgCondition::Always
        {
            return None;
        }
        if !native_external_root(
            analyzer,
            token,
            file,
            source,
            tree,
            written.root,
            cancellation,
            Some(&imports),
            operation_factory,
            &mut *operation,
        ) {
            return None;
        }
        match rust_glob_value_binding(
            analyzer,
            &overlay,
            &written.segments,
            name,
            parameter_count,
            operation_factory,
            &mut *operation,
            cancellation,
        ) {
            RustGlobValueBinding::DeclaredFunction => match &selected {
                // Two globs of one module bind one item.
                Some(route) if route.segments == written.segments => {}
                Some(_) => return None,
                None => {
                    selected = Some(RustPathRoute {
                        segments: written.segments,
                        written: written.full_path,
                    });
                }
            },
            RustGlobValueBinding::Absent => {}
            RustGlobValueBinding::Open => return None,
        }
    }
    let route = selected?;
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return None;
    }
    let pair = external_call_proof_and_identity(
        analyzer,
        &route.segments,
        name,
        parameter_count,
        cancellation,
    )?;
    // Only `DeclaredFunction` selects a route, and it is a model declaration.
    Some((
        RustExactProof::new(pair, RustExternalBasis::ModelDeclared),
        route.written,
    ))
}

/// One glob's module route: its segments and its written spelling.
struct RustPathRoute {
    segments: Vec<String>,
    written: String,
}

/// What the enumerated surface of one glob's module says about one
/// value-namespace name.
enum RustGlobValueBinding {
    /// An active model declares a free function of that name at the written
    /// arity in the module, so a proof of it relies on that declaration.
    DeclaredFunction,
    /// The module's complete surface holds no value of that name: no member,
    /// or only a module, type, trait or macro, which other namespaces hold.
    Absent,
    /// The surface cannot decide: no model declares the module, its surface is
    /// partial or conflicting, or the name is a value other than a free
    /// function of the written arity.
    Open,
}

#[allow(clippy::too_many_arguments)]
fn rust_glob_value_binding<'analyzer>(
    analyzer: &'analyzer dyn IAnalyzer,
    overlay: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    module: &[String],
    name: &str,
    parameter_count: u32,
    operation_factory: &native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &mut dyn RustSelectedOperation<'_>,
    cancellation: Option<&CancellationToken>,
) -> RustGlobValueBinding {
    let Some(owner) = RustOverlayCrates::new(Some(overlay))
        .referenceable_symbol(&RustOverlayCrates::pack_name(module))
    else {
        return RustGlobValueBinding::Open;
    };
    if owner.kind != SemanticModelSymbolKind::Module {
        return RustGlobValueBinding::Open;
    }
    // A declared public callable is a positive fact even in a partial pack: a
    // module's value namespace holds at most one item of a name.
    if rust_external_callable_declaration(
        analyzer,
        module,
        name,
        parameter_count,
        operation_factory,
        operation,
        false,
        cancellation,
    ) {
        return RustGlobValueBinding::DeclaredFunction;
    }
    let members = overlay.member_target_on_owner(&owner.id, name);
    match members.disposition {
        SemanticModelMemberTargetDisposition::Absent => RustGlobValueBinding::Absent,
        SemanticModelMemberTargetDisposition::Unique => {
            let [member] = members.records.as_slice() else {
                unreachable!("a unique member target has one record: {members:?}");
            };
            // A unique record of the owner's own surface needs only that
            // record to be complete, but a record in another namespace leaves
            // room for a same-named value that a partial surface omitted, so
            // the absence also needs the whole surface (the same test
            // `member_target_on_owner` applies before it reports Absent).
            // Unit and tuple structs also declare a value constructor, so a
            // struct does not prove the value namespace empty.
            if matches!(
                member.kind,
                SemanticModelSymbolKind::Module
                    | SemanticModelSymbolKind::Trait
                    | SemanticModelSymbolKind::TypeAlias
                    | SemanticModelSymbolKind::Enum
                    | SemanticModelSymbolKind::Union
                    | SemanticModelSymbolKind::Macro
            ) && overlay.owner_surface(&owner).proves_absence()
                && overlay
                    .gapped_member_surface(&owner.qualified_name, name)
                    .is_none()
            {
                RustGlobValueBinding::Absent
            } else {
                RustGlobValueBinding::Open
            }
        }
        SemanticModelMemberTargetDisposition::Incomplete
        | SemanticModelMemberTargetDisposition::Conflict => RustGlobValueBinding::Open,
    }
}

/// The `use` declaration that contains one node of its route.
fn enclosing_use_declaration(node: Node<'_>) -> Option<Node<'_>> {
    let mut current = Some(node);
    while let Some(candidate) = current {
        if candidate.kind() == "use_declaration" {
            return Some(candidate);
        }
        current = candidate.parent();
    }
    None
}

/// The parser-backed route of one import binder, shared by member selection
/// and exact imported-call proof. The returned focus names the imported
/// declaration (or glob namespace), including when its binder is renamed.
pub(crate) fn import_path_in_tree<'tree>(
    import: &ImportInfo,
    tree: &'tree Tree,
    source: &str,
) -> Option<(
    brokk_bifrost_rust::imports::RustFocusedUsePath<'tree>,
    Node<'tree>,
)> {
    if import.is_wildcard {
        let path = import.path.as_ref()?;
        let declaration = tree.root_node().named_descendant_for_byte_range(
            path.declaration_start_byte,
            path.declaration_start_byte + 1,
        )?;
        let mut pending = vec![declaration];
        while let Some(node) = pending.pop() {
            if node.kind() == "use_wildcard" {
                let focused = node
                    .child_by_field_name("path")
                    .or_else(|| node.named_child(0))
                    .or_else(|| node.parent()?.child_by_field_name("path"));
                if let Some(focused) = focused
                    && let Some(written) = rust_focused_use_path(focused, source)
                    && written.segments == path.segments
                {
                    let terminal = *rust_path_segments(focused)?.last()?;
                    return Some((written, terminal));
                }
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        return None;
    }
    let span = import.binder_span?;
    let mut focused = tree
        .root_node()
        .named_descendant_for_byte_range(span.start_byte, span.end_byte)?;
    if let Some(parent) = focused.parent()
        && parent.kind() == "use_as_clause"
        && parent
            .child_by_field_name("alias")
            .is_some_and(|alias| alias.id() == focused.id())
    {
        focused = parent.child_by_field_name("path")?;
    }
    let written = rust_focused_use_path(focused, source)?;
    let terminal = *rust_path_segments(focused)?.last()?;
    Some((written, terminal))
}

/// An exact external identity for the Rust method call whose method name the
/// focus spans, `receiver.member(args)`, when the resolver concluded that no
/// workspace declaration answers it (#3757).
///
/// The receiver's type comes from its written structure through built-in
/// reference dereferences only: a `&str`, a binding of a reviewed std prelude
/// type, or a binding of a `use`-imported external type
/// ([`super::std_types::rust_method_receiver_owner`]). The activated model must
/// declare that owner and one externally visible instance member at the
/// written arity. A concrete Rust receiver type dispatches statically, so the
/// selected member is closed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn exact_rust_external_method_call_with_operation<'analyzer, 'factory, 'selection>(
    analyzer: &'analyzer dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    site: &ResolvedReferenceSite,
    cancellation: Option<&CancellationToken>,
    operation_factory: &'factory native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &mut dyn RustSelectedOperation<'selection>,
) -> Option<(ExactExternalCallProof, ResolverOwnedExternalCalleeIdentity)> {
    exact_rust_external_method_call_attempt_with_operation(
        analyzer,
        file,
        source,
        site,
        cancellation,
        operation_factory,
        operation,
    )
    .into_value()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn exact_rust_external_method_call_attempt_with_operation<
    'analyzer,
    'factory,
    'selection,
>(
    analyzer: &'analyzer dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    site: &ResolvedReferenceSite,
    cancellation: Option<&CancellationToken>,
    operation_factory: &'factory native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &mut dyn RustSelectedOperation<'selection>,
) -> crate::analyzer::rust::std_types::RustProofAttempt<(
    ExactExternalCallProof,
    ResolverOwnedExternalCalleeIdentity,
)> {
    crate::analyzer::rust::std_types::completed_proof(analyzer, cancellation, || {
        let method = site.focus_start_byte..site.focus_end_byte;
        let (owner, arity) =
            crate::analyzer::rust::std_types::rust_method_receiver_owner_with_operation(
                analyzer,
                file,
                source,
                method,
                operation_factory,
                &mut *operation,
                cancellation,
            )?;
        let member = source.get(site.focus_start_byte..site.focus_end_byte)?;
        let owner = owner.key();
        let parameter_count = u32::try_from(arity).ok()?;
        let owner = crate::analyzer::rust::modeled_members::select(
            analyzer,
            file,
            source,
            site,
            &owner,
            true,
            parameter_count,
            operation_factory,
            operation,
            None,
            None,
            cancellation,
        )?;
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        Some((
            owner.proof(member, parameter_count),
            ResolverOwnedExternalCalleeIdentity::new(Language::Rust, owner.owner, member),
        ))
    })
}

#[allow(clippy::too_many_arguments)]
fn rust_external_callable_declaration<'analyzer>(
    analyzer: &'analyzer dyn IAnalyzer,
    owner_components: &[String],
    member: &str,
    parameter_count: u32,
    operation_factory: &native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &mut dyn RustSelectedOperation<'_>,
    record_stops: bool,
    cancellation: Option<&CancellationToken>,
) -> bool {
    let Some(overlay) = analyzer.semantic_model_overlay_read().published() else {
        return false;
    };
    let Some(active) = analyzer.active_semantic_models() else {
        return false;
    };
    let owner = RustOverlayCrates::pack_name(owner_components);
    let Some(owner_symbol) = RustOverlayCrates::new(Some(&overlay)).referenceable_owner(&owner)
    else {
        return false;
    };
    if !matches!(
        owner_symbol.kind,
        SemanticModelSymbolKind::Module
            | SemanticModelSymbolKind::Struct
            | SemanticModelSymbolKind::Enum
            | SemanticModelSymbolKind::Union
    ) {
        return false;
    }
    let owner_is_module = owner_symbol.kind == SemanticModelSymbolKind::Module;
    let owner_declaration = (!owner_is_module)
        .then(|| {
            brokk_bifrost_analysis::analyzer::semantic_model::overlay::owner_declaration(
                &active,
                &owner_symbol,
            )
        })
        .flatten();
    if !owner_is_module {
        let Some(declaration) = &owner_declaration else {
            return false;
        };
        if !declaration.type_parameters.is_empty() {
            if record_stops {
                crate::analyzer::rust::std_types::incomplete_proof(
                    "external_receiver_type_arguments_unknown",
                );
            }
            return false;
        }
    }
    let Some(callable) = rust_external_callable_match_with_overlay(
        &overlay,
        &owner,
        member,
        parameter_count,
        false,
        cancellation,
    ) else {
        return false;
    };
    let disposition_ok = match callable.disposition {
        SemanticModelCallableDisposition::Unique => true,
        SemanticModelCallableDisposition::CompatibleLayout => {
            callable.callable_family_id().is_some()
        }
        _ => false,
    };
    if !disposition_ok {
        return false;
    }
    let mut has_applicable = false;
    for record in &callable.records {
        let mut member_rows = active.all_member_records_with_id(&record.id);
        if let Some(open) = member_rows.open_for_language(&record.language) {
            let _cause =
                SemanticModelOverlay::record_open_proof(open, brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ModelCallableDeclaration);
            return false;
        }
        let Some(fact) = member_rows
            .rows
            .find(|row| row.shard.manifest.semantic_sha256 == record.provenance.pack_digest)
            .map(|row| row.into_record())
        else {
            return false;
        };
        // A joined owner reads the proven representative raw fact; the
        // contributor's own sparse row cannot narrow the generic surface.
        let callable_owner = crate::analyzer::semantic_model::ModelSymbolRef {
            symbol_id: fact.owner.clone(),
            provider: crate::analyzer::semantic_model::ModelProvider::from(&record.provenance),
        };
        let composed_owner = owner_symbol.composed_identity();
        let default_cancellation = CancellationToken::new();
        let mapping_cancellation = cancellation.unwrap_or(&default_cancellation);
        let mapped_owner = overlay.model_canonical_ref(
            &callable_owner,
            &active.model_provider_selection(),
            mapping_cancellation,
        );
        if owner_symbol.is_authored_joined_owner()
            && fact.owner == owner_symbol.id
            && !matches!(&mapped_owner,
                Ok(crate::analyzer::semantic_model::overlay::ModelRefMapping::Mapped(mapped))
                    if *mapped == composed_owner.representative)
        {
            return false;
        }
        let declaring_declaration = if !owner_is_module
            && fact.owner == owner_symbol.id
            && matches!(mapped_owner,
                Ok(crate::analyzer::semantic_model::overlay::ModelRefMapping::Mapped(ref mapped))
                    if *mapped == composed_owner.representative)
        {
            let Some(declaration) = &owner_declaration else {
                return false;
            };
            declaration.clone()
        } else {
            let mut owner_rows = active.all_type_records_with_id(&fact.owner);
            if let Some(open) = owner_rows.open_for_language(&record.language) {
                let _cause =
                    SemanticModelOverlay::record_open_proof(open, brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ModelCallableDeclaration);
                return false;
            }
            let Some(declaration) = owner_rows
                .rows
                .find(|row| row.shard.manifest.semantic_sha256 == record.provenance.pack_digest)
                .map(|row| row.into_record())
            else {
                return false;
            };
            declaration
        };
        if declaring_declaration.type_kind == crate::analyzer::semantic_model::TypeKind::Module {
            has_applicable = true;
            continue;
        }
        if !declaring_declaration.type_parameters.is_empty() {
            if record_stops {
                crate::analyzer::rust::std_types::incomplete_proof(
                    "external_receiver_type_arguments_unknown",
                );
            }
            return false;
        }
        if fact.implemented_trait.is_some()
            && !matches!(
                crate::analyzer::rust::trait_applicability::trait_member_applicability(
                    &owner_symbol,
                    &declaring_declaration,
                    &crate::analyzer::semantic_model::TypeRef::Unknown,
                    Some(&fact),
                ),
                crate::analyzer::rust::trait_applicability::InherentMemberApplicability::Applicable
            )
        {
            if record_stops {
                crate::analyzer::rust::std_types::incomplete_proof(
                    "external_receiver_type_arguments_unknown",
                );
            }
            return false;
        }
        let unrecorded_rustdoc_bounds = fact.inherent_impl_bounds.is_none()
            && matches!(
                fact.member_kind,
                crate::analyzer::semantic_model::MemberKind::Method
                    | crate::analyzer::semantic_model::MemberKind::Constructor
                    | crate::analyzer::semantic_model::MemberKind::Function
            )
            && !matches!(
                declaring_declaration.type_kind,
                crate::analyzer::semantic_model::TypeKind::Module
                    | crate::analyzer::semantic_model::TypeKind::Trait
                    | crate::analyzer::semantic_model::TypeKind::TypeAlias
            )
            && record.provenance.producer == "bifrost-rustdoc-json"
            && crate::analyzer::rust::external::rustdoc_producer_retains_negative_sized(
                &record.provenance.producer_version,
            );
        if fact.implemented_trait.is_none()
            && (unrecorded_rustdoc_bounds
                || fact
                    .inherent_impl_bounds
                    .as_ref()
                    .is_some_and(|bounds| bounds.iter().any(|bound| !bound.maybe)))
        {
            let declaring_owner = if owner_symbol.id == fact.owner
                && matches!(&mapped_owner,
                    Ok(crate::analyzer::semantic_model::overlay::ModelRefMapping::Mapped(mapped))
                        if *mapped == composed_owner.representative)
            {
                owner_symbol.clone()
            } else {
                let candidates = overlay.symbols_with_id_in_family(&fact.owner, "rust");
                if let SemanticModelOverlayDisposition::Open(open) = candidates.disposition {
                    let _cause =
                        SemanticModelOverlay::record_open_proof(open, brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ModelCallableDeclaration);
                    return false;
                }
                let mut matched = candidates.records.into_iter().filter(|symbol| {
                    !symbol.provenance.ambiguous
                        && symbol.provenance.pack_digest == record.provenance.pack_digest
                });
                let Some(symbol) = matched.next().filter(|_| matched.next().is_none()) else {
                    return false;
                };
                symbol
            };
            let Some(rust) = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
                crate::analyzer::RustAnalyzer,
            >(analyzer) else {
                return false;
            };
            let Some(resolver) = crate::analyzer::rust::std_types::model_proof_resolver(
                analyzer,
                operation_factory,
                &mut *operation,
                cancellation,
            ) else {
                return false;
            };
            let applicability = crate::analyzer::rust::trait_applicability::ModelApplicability::new(
                analyzer,
                rust,
                &overlay,
                &active,
                resolver.as_ref(),
            );
            let actual = applicability.abstract_receiver(&declaring_owner);
            match applicability.inherent_member_applicability(
                &declaring_owner,
                &declaring_declaration,
                &actual,
                record,
                &fact,
            ) {
                crate::analyzer::rust::trait_applicability::InherentMemberApplicability::Applicable => {
                    has_applicable = true;
                }
                crate::analyzer::rust::trait_applicability::InherentMemberApplicability::Inapplicable => {
                    if !record.callable_family_complete {
                        if record_stops {
                            crate::analyzer::rust::std_types::incomplete_proof(
                                "external_receiver_type_arguments_unknown",
                            );
                        }
                        return false;
                    }
                }
                crate::analyzer::rust::trait_applicability::InherentMemberApplicability::Unknown {
                    stop_reason,
                    gap_detail,
                } => {
                    if record_stops {
                        crate::analyzer::rust::std_types::incomplete_proof_with_gap(
                            stop_reason,
                            gap_detail,
                        );
                    }
                    return false;
                }
            }
        } else {
            has_applicable = true;
        }
    }
    has_applicable
}

fn consume_unmodeled_std_path_proof(answer: Result<bool, FamilyOpen>) -> Option<bool> {
    match answer {
        Ok(answer) => Some(answer),
        Err(open) => {
            let _cause =
                SemanticModelOverlay::record_open_proof(open, brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ExternalModelUnavailable);
            // An Open cannot establish unmodeled std absence.
            None
        }
    }
}

/// A std/core/alloc extern-prelude path can supply an identity without an
/// activated callable declaration only when no active model speaks to that
/// exact owner/member surface. Any declaration row, extraction gap, or
/// receiverless summary leaves the declaration gate in control, including
/// conflicts, private members, and incomplete overload sets. An Open cannot
/// establish absence, even when its diagnostic family label is not Rust.
fn rust_external_identity_is_unmodeled_std_path(
    analyzer: &dyn IAnalyzer,
    owner_components: &[String],
    member: &str,
) -> Result<bool, FamilyOpen> {
    if !owner_components
        .first()
        .is_some_and(|root| matches!(root.as_str(), "alloc" | "core" | "std"))
    {
        return Ok(false);
    }
    let owner = RustOverlayCrates::pack_name(owner_components);
    let language = LanguageDialect::from(Language::Rust).semantic_pack_label();
    if let Some(active) = analyzer.active_semantic_models() {
        let modeled = match active
            .has_receiverless_procedure_summary_member(language, &owner, member)
        {
            brokk_bifrost_analysis::analyzer::store::active_models::FamilyPresence::Present => true,
            brokk_bifrost_analysis::analyzer::store::active_models::FamilyPresence::Absent => false,
            brokk_bifrost_analysis::analyzer::store::active_models::FamilyPresence::Open(open) => {
                return Err(open);
            }
        };
        if modeled || active.gapped_member_surface(&owner, member).is_some() {
            return Ok(false);
        }
    }
    let Some(overlay) = analyzer.semantic_model_overlay_read().published() else {
        return Ok(true);
    };
    let member_name = format!("{owner}.{member}");
    let owners = overlay.symbols_named_for(&owner, "rust");
    if let SemanticModelOverlayDisposition::Open(open) = owners.disposition {
        return Err(open);
    }
    let owner_is_declared = owners
        .records
        .into_iter()
        .any(|symbol| symbol.language == language && symbol.qualified_name == owner);
    let members = overlay.symbols_named_for(&member_name, "rust");
    if let SemanticModelOverlayDisposition::Open(open) = members.disposition {
        return Err(open);
    }
    let member_is_declared = members
        .records
        .into_iter()
        .any(|symbol| symbol.language == language && symbol.qualified_name == member_name);
    Ok(!owner_is_declared && !member_is_declared)
}

fn rust_external_bound_receiver_callable_declaration(
    overlay: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    owner: &str,
    member: &str,
    parameter_count: u32,
    cancellation: Option<&CancellationToken>,
) -> bool {
    let Some(callable) = rust_external_callable_match_with_overlay(
        overlay,
        owner,
        member,
        parameter_count,
        true,
        cancellation,
    ) else {
        return false;
    };
    if callable.disposition != SemanticModelCallableDisposition::Unique {
        return false;
    }
    let [callable] = callable.records.as_slice() else {
        return false;
    };
    callable.externally_visible() && !callable.provenance.ambiguous
}

fn rust_external_callable_match_with_overlay(
    overlay: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    owner: &str,
    member: &str,
    parameter_count: u32,
    has_receiver: bool,
    cancellation: Option<&CancellationToken>,
) -> Option<SemanticModelCallableMatch> {
    // Preserve the written facade route before owner canonicalization. A
    // module reexport selects its provider only on the complete call path.
    let written_path = format!("{owner}.{member}");
    let reexported = match overlay.rust_reexport_lookup_recording_with_cancellation(
        &written_path,
        RustReexportNamespace::Value,
        cancellation,
    ) {
        RustReexportLookup::Bound { symbol } => Some(symbol),
        RustReexportLookup::Absent => None,
        RustReexportLookup::MissingEvidence(_) => return None,
    };
    let reexported_owner = if reexported.is_none() {
        match overlay.rust_reexport_lookup_recording_with_cancellation(
            owner,
            RustReexportNamespace::TypeOrModule,
            cancellation,
        ) {
            RustReexportLookup::Bound { symbol } => Some(symbol),
            RustReexportLookup::Absent => None,
            RustReexportLookup::MissingEvidence(_) => return None,
        }
    } else {
        None
    };
    let owner = RustOverlayCrates::new(Some(overlay)).referenceable_owner(owner);
    let (callable_owner, callable_member) = reexported
        .as_ref()
        .and_then(|symbol| {
            brokk_bifrost_analysis::analyzer::semantic_model::rust_qualified_path::RustQualifiedPath::parse(
                &symbol.qualified_name,
            )
            .and_then(|path| path.parent_and_member())
            .map(|(owner, member)| (owner, member.to_owned()))
        })
        .or_else(|| reexported_owner.as_ref().map(|owner| (owner.qualified_name.clone(), member.to_owned())))
        .or_else(|| owner.map(|owner| (owner.qualified_name.clone(), member.to_owned())))?;
    let key = SemanticModelCallableKey::new(
        Language::Rust.config_label(),
        &callable_owner,
        &callable_member,
        has_receiver,
        parameter_count,
    );
    let application = SemanticModelCallApplication::positional(parameter_count);
    let callable = if let Some(symbol) = reexported.as_ref() {
        overlay.callable_for_selected_rust_reexport_application(
            key,
            &application,
            (
                symbol.provenance.pack_digest.as_str(),
                symbol.provenance.record_id.as_str(),
            ),
            cancellation,
        )
    } else if let Some(owner) = reexported_owner {
        overlay.callable_for_rust_reexported_owner_application(key, &application, owner)
    } else {
        overlay.callable_for_selected_application(key, &application, None)
    };
    // A private or crate-visible member of a public owner is not an external API.
    callable
        .records
        .iter()
        .all(|record| record.externally_visible())
        .then_some(callable)
}

pub(crate) fn rust_call_written_arity(tree: &Tree, callee_start_byte: usize) -> Option<u32> {
    let mut node = tree
        .root_node()
        .named_descendant_for_byte_range(callee_start_byte, callee_start_byte.saturating_add(1))?;
    while node.kind() != "call_expression" {
        node = node.parent()?;
    }
    let arguments = node.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    u32::try_from(arguments.named_children(&mut cursor).count()).ok()
}

#[cfg(test)]
mod probe_completion_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerQueryScope, IAnalyzer};
    use brokk_bifrost_analysis::analyzer::{MultiAnalyzer, QueryReadIncomplete};
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#14842: a stale extern crate alias target survived a source edit")]
    fn absolute_root_follows_a_saved_extern_crate_alias() {
        use crate::RustAnalyzer;
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;

        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='absolute_alias'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nfoo='1'\nbar='1'\n",
            )
            .file("src/lib.rs", "extern crate foo as dep;\nmod child;\n")
            .file("src/child.rs", "pub fn probe() { ::dep::run(); }")
            .build();
        let (_workspace, base) =
            crate::analyzer::rust::test_support::certified_analyzer(project.root());
        let child = project.file("src/child.rs");
        let cancellation = CancellationToken::default();
        let answer = |analyzer: &RustAnalyzer| {
            let _scope = AnalyzerQueryScope::new(analyzer);
            let factory =
                native_points::RustDefinitionOperationFactory::new(analyzer, &cancellation)
                    .unwrap();
            let SelectedOperationOpenOutcome::Ready(operation) =
                factory.open(&cancellation).unwrap()
            else {
                panic!("absolute root requires a selected Rust operation");
            };
            selected_absolute_root(
                analyzer,
                &*operation,
                &child,
                "dep",
                ResolutionNamespace::Type,
                Some(&cancellation),
            )
        };
        assert_eq!(
            answer(&base),
            Some(RustAbsoluteRoot::External(vec!["foo".to_owned()]))
        );

        project
            .file("src/lib.rs")
            .write("extern crate bar as dep;\nmod child;\n")
            .unwrap();
        // A saved root binder edit re-lists and re-derives this generation.
        let analyzer = base.update_all();
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let selected = answer(&analyzer);
        assert_eq!(
            selected,
            Some(RustAbsoluteRoot::External(vec!["bar".to_owned()])),
            "a saved root binder edit must reach the absolute root reader"
        );
    }

    #[test]
    #[hardwon("#14073: operational model Open panicked or certified an unmodeled std identity")]
    fn open_std_absence_cannot_supply_an_external_identity() {
        use crate::analyzer::rust::std_types::{RustProofAttempt, completed_proof};
        use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;

        use brokk_bifrost_analysis::analyzer::semantic_model::catalog::{
            CatalogError, CatalogOptions, SemanticPackCatalog, SessionPackSource,
            SessionPackSourceKind, statements,
        };
        use brokk_bifrost_analysis::analyzer::semantic_model::runtime::{
            SemanticModelActivationEvidence, SemanticModelActivationRequest,
            SemanticModelRuntimeLimits, SemanticModelRuntimeOutcome,
        };
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            CatalogCoordinate, CompilerOptions, SourceFormat, compile_source,
        };
        use brokk_bifrost_store::analyzer::store::model_catalog::{
            CatalogRowReader, OwnedCatalogRows,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct FailedSummaryQuestion {
            open: std::sync::Mutex<Option<FamilyOpen>>,
            calls: AtomicUsize,
        }

        impl CatalogRowReader for FailedSummaryQuestion {
            fn row_error(
                &self,
                operation: &'static str,
                error: brokk_bifrost_store::analyzer::store::model_catalog::CatalogRowError,
            ) -> brokk_bifrost_store::analyzer::store::model_catalog::CatalogReadError {
                brokk_bifrost_store::analyzer::store::model_catalog::catalog_row_error(
                    operation, error,
                )
                .into()
            }

            fn owned_rows(
                &self,
                statement: &str,
                _bindings: &[(
                    &str,
                    brokk_bifrost_store::analyzer::store::model_catalog::CatalogParam<'_>,
                )],
                _cancellation: &CancellationToken,
            ) -> std::result::Result<
                OwnedCatalogRows,
                brokk_bifrost_analysis::analyzer::store::model_catalog::CatalogReadError,
            > {
                let result: Result<OwnedCatalogRows, CatalogError> = 'catalog_read: {
                    if statement
                        .contains(statements::SUMMARY_MEMBER.trim_end().trim_end_matches(';'))
                    {
                        self.calls.fetch_add(1, Ordering::Relaxed);
                        if let Some(open) = *self.open.lock().unwrap() {
                            break 'catalog_read Err(CatalogError::FamilyOpen(open));
                        }
                    }
                    Ok(OwnedCatalogRows {
                        columns: Vec::new(),
                        rows: Vec::new(),
                    })
                };
                result.map_err(Into::into)
            }
        }

        let root = tempfile::tempdir().unwrap();
        let analyzer = MultiAnalyzer::new(std::collections::BTreeMap::from([(
            Language::Rust,
            brokk_bifrost_analysis::analyzer::multi_analyzer::AnalyzerDelegate::new(
                crate::RustAnalyzer::from_project(brokk_bifrost_analysis::TestProject::new(
                    root.path(),
                    Language::Rust,
                )),
            ),
        )]));
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        // Test-only declarations: a real row owner must be present before the
        // extra reader can fail a merged question. A decoded-only snapshot
        // would bypass that question and make this regression vacuous.
        let pack = serde_json::json!({
            "schema_version": 2, "pack_id": "test.rust-open", "version": "1.0.0",
            "producer": {"name":"test-only", "version":"1.0.0"},
            "language":"rust", "ecosystem":"cargo", "compatibility":{"bifrost":"*"},
            "provenance":{"source":"test-only #14073", "revision":"reviewed"},
            "license":"NOASSERTION", "completeness":"complete",
            "safety":{"generated_code_only":false, "review_required":false},
            "shards":[{"id":"main", "activation":[{"package":{"name":"app"}}], "payload":{
                "kind":"declaration_facts", "types":[{
                    "id":"std.marker", "name":"std.Marker", "type_kind":"struct", "visibility":"public",
                    "locator":{"kind":"artifact", "path":"fixture.json", "symbol":"std.Marker"}
                }], "members":[], "relations":[]
            }}]
        });
        let compiled = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&pack).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        catalog
            .register_compiled_pack(
                &compiled,
                &SessionPackSource {
                    kind: SessionPackSourceKind::EphemeralWorkspace,
                    source_id: "test-only #14073".into(),
                },
            )
            .unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation:
                brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            approximate_standard_libraries: Vec::new(),
            evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
                language: "rust".into(),
                ecosystem: "cargo".into(),
                package: Some(CatalogCoordinate {
                    name: "app".into(),
                    version: Some(semver::Version::new(0, 1, 0)),
                }),
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            }],
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let (activation_outcome, activation_read) = brokk_bifrost_analysis::analyzer::semantic_model::acquire_active_semantic_models_with_read(
            &analyzer,
            &catalog,
            None,
            &request,
            &CancellationToken::new(),
        );
        let SemanticModelRuntimeOutcome::Ready { snapshot, .. } = activation_outcome else {
            panic!("the test-only Rust declaration pack must activate");
        };
        assert!(
            snapshot
                .active_models()
                .shards()
                .iter()
                .any(|shard| shard.decoded.is_none()),
            "the fault must exercise the row-backed production question"
        );
        for (owner, eligible) in [
            (vec!["std".into(), "io".into()], true),
            (vec!["std".into(), "Marker".into()], false),
            (vec!["other".into()], false),
        ] {
            let outer = AnalyzerQueryScope::with_semantic_model_activation_read(
                &analyzer,
                activation_read.clone(),
            );
            assert_eq!(
                rust_external_identity_is_unmodeled_std_path(&analyzer, &owner, "stdout"),
                Ok(eligible)
            );
            assert_eq!(outer.read_completion(), Ok(()));
        }
        let owner = ["std".to_owned(), "io".to_owned()];
        let fault = Arc::new(FailedSummaryQuestion {
            open: std::sync::Mutex::new(None),
            calls: AtomicUsize::new(0),
        });
        let selected = snapshot.test_with_question_reader(fault.clone());
        let cell = brokk_bifrost_analysis::analyzer::common::QueryCacheCell::new();
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
            64 * 1024 * 1024,
        );
        let cache = brokk_bifrost_analysis::analyzer::common::build_replayable_query_cache(
            &budget,
            "rust.test.external_calls",
            |_: &Option<bool>| 0,
        );
        let key = ("std.io", "stdout");
        // One reader, activation, key and cache survive cancellation, a failed
        // read, and recovery. Neither stopped value may become a warm hit.
        for open in [
            Some(FamilyOpen::jvm_cancelled()),
            Some(FamilyOpen::jvm("provider read failed")),
            None,
        ] {
            *fault.open.lock().unwrap() = open;
            let _outer = AnalyzerQueryScope::with_semantic_model_activation_read(
                &analyzer,
                SemanticModelActivationRead::for_test(
                    Some(Arc::clone(&selected)),
                    SemanticModelOverlayStatus::Ready,
                ),
            );
            let before = fault.calls.load(Ordering::Relaxed);
            let fill = || {
                let capture = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let attempt = completed_proof(&analyzer, None, || {
                    let answer =
                        rust_external_identity_is_unmodeled_std_path(&analyzer, &owner, "stdout");
                    assert_eq!(answer, open.map_or(Ok(true), Err));
                    if !consume_unmodeled_std_path_proof(answer)? {
                        return None;
                    }
                    external_call_proof_and_identity(&analyzer, &owner, "stdout", 0, None)
                        .map(|_| true)
                });
                match (open, &attempt) {
                    (
                        Some(open),
                        RustProofAttempt::Incomplete {
                            value,
                            reason,
                            cause,
                            ..
                        },
                    ) => {
                        assert!(value.is_none());
                        assert_eq!(*reason, "external_model_unavailable");
                        assert_eq!(
                            *cause,
                            Some(if open.is_cancellation() {
                                DerivationExecutionCause::Cancelled
                            } else {
                                DerivationExecutionCause::Provider
                            })
                        );
                        let original = SemanticModelOverlay::open_read_incompleteness(open);
                        let reasons = capture.captured_read_incompleteness();
                        assert!(
                            reasons
                                .iter()
                                .any(|reason| reason.base_cause() == original.base_cause()),
                            "{reasons:?}"
                        );
                        assert!(
                            reasons
                                .iter()
                                .all(|reason| !reason.has_stable_replay_reason()),
                            "transient causes must not become stable replay records: {reasons:?}"
                        );
                    }
                    (None, RustProofAttempt::Complete(Some(true))) => {}
                    (_, unexpected) => panic!("unexpected model proof: {unexpected:?}"),
                }
                attempt.into_value()
            };
            let answer = brokk_bifrost_analysis::analyzer::common::complete_query_cache_cell(
                &analyzer, &cell, fill,
            );
            assert_eq!(answer, open.is_none().then_some(true));
            let entry = brokk_bifrost_analysis::analyzer::common::read_replayable_query_cache(
                &cache,
                &key,
                || {
                    brokk_bifrost_analysis::analyzer::common::replayable_query_cache_value(
                        &analyzer, fill,
                    )
                },
            );
            assert_eq!(*entry.replay(), answer);
            assert!(
                fault.calls.load(Ordering::Relaxed) > before,
                "every stopped retry must reach the actual SUMMARY_MEMBER question"
            );
            if open.is_some() {
                assert!(
                    cell.get().is_none(),
                    "a stopped proof must not fill the complete-only memo"
                );
                assert!(
                    cache.get(&key).is_none(),
                    "a stopped proof must not publish a replayable key"
                );
                assert!(
                    entry
                        .incomplete_reasons()
                        .iter()
                        .all(|reason| !reason.has_stable_replay_reason())
                );
            } else {
                assert_eq!(cell.get(), Some(&Some(true)));
                assert!(cache.get(&key).is_some());
                assert!(entry.incomplete_reasons().is_empty());
                let before_hit = fault.calls.load(Ordering::Relaxed);
                assert_eq!(
                    brokk_bifrost_analysis::analyzer::common::complete_query_cache_cell(
                        &analyzer,
                        &cell,
                        || panic!("healthy memo must hit")
                    ),
                    Some(true)
                );
                let hit = brokk_bifrost_analysis::analyzer::common::read_replayable_query_cache(
                    &cache,
                    &key,
                    || panic!("healthy replay cache must hit"),
                );
                assert_eq!(*hit.replay(), Some(true));
                assert_eq!(fault.calls.load(Ordering::Relaxed), before_hit);
            }
        }
    }

    #[test]
    #[hardwon("#14073: Open handling must preserve complete std absence and nonstd controls")]
    fn complete_std_absence_still_supplies_an_external_identity() {
        use crate::analyzer::rust::std_types::{RustProofAttempt, completed_proof};

        for (root, eligible) in [
            ("std", true),
            ("core", true),
            ("alloc", true),
            ("other", false),
        ] {
            let analyzer = MultiAnalyzer::default();
            let outer = AnalyzerQueryScope::new(&analyzer);
            let owner = [root.to_owned(), "unmodeled".to_owned()];
            let attempt = completed_proof(&analyzer, None, || {
                if !consume_unmodeled_std_path_proof(rust_external_identity_is_unmodeled_std_path(
                    &analyzer, &owner, "call",
                ))? {
                    return None;
                }
                external_call_proof_and_identity(&analyzer, &owner, "call", 0, None)
            });
            let RustProofAttempt::Complete(identity) = attempt else {
                panic!("a complete model read must not acquire an operational stop");
            };
            assert_eq!(identity.is_some(), eligible);
            assert_eq!(outer.read_completion(), Ok(()));
        }
    }

    #[test]
    #[hardwon("#11145: optional external probes hid stops without a successful fallback")]
    fn stopped_external_probe_completion_follows_selected_route() {
        for (probe_value, fallback, incomplete) in [
            (Some(7), None, true),
            (Some(7), Some(8), false),
            (None, None, true),
            (None, Some(8), false),
        ] {
            let analyzer = MultiAnalyzer::default();
            let outer = AnalyzerQueryScope::new(&analyzer);
            let probe = ExternalCallProbe::capture(&analyzer, || {
                crate::analyzer::rust::std_types::completed_proof(&analyzer, None, || {
                    crate::analyzer::rust::std_types::operational_proof_stop(
                        brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget(
                            "depth_limit",
                        ),
                    );
                    probe_value
                })
                .into_value()
            });
            let result = probe.or_else(&analyzer, || fallback);
            assert_eq!(result, fallback.or(probe_value));
            assert_eq!(
                outer.read_completion(),
                if incomplete {
                    Err(QueryReadIncomplete::ProofStopped {
                        stop:
                            brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget(
                                "depth_limit",
                            ),
                        scope: QueryReadIncomplete::GLOBAL_STOP,
                    })
                } else {
                    Ok(())
                }
            );
        }
    }

    #[test]
    #[hardwon("#16490: a callable borrowed another provider's nongeneric owner declaration")]
    fn callable_keeps_its_declaring_providers_generic_owner() {
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            CatalogCoordinate, CatalogOptions, CompilerOptions, SemanticModelActivationEvidence,
            SemanticModelActivationRequest, SemanticModelRuntimeLimits,
            SemanticModelRuntimeOutcome, SemanticPackCatalog, SessionPackSource,
            SessionPackSourceKind, SourceFormat, acquire_active_semantic_models, compile_source,
        };
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
        for generic in [false, true] {
            let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
                .file(
                    "Cargo.toml",
                    "[package]\nname='owner_fixture'\nversion='0.1.0'\nedition='2021'\n",
                )
                .file("src/lib.rs", "pub fn run() {}\n")
                .build();
            let (workspace, _rust) =
                crate::analyzer::rust::test_support::certified_analyzer(project.root());
            let analyzer = workspace.analyzer();
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            for visible in [true, false] {
                let id = if visible {
                    "fixture.rust.visible-owner"
                } else {
                    "fixture.rust.callable-owner"
                };
                let source = serde_json::json!({
                    "schema_version": crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION,
                    "pack_id":id, "version":"1.0.0", "producer":{"name":"test-only", "version":"1.0.0"},
                    "language":"rust", "ecosystem":"cargo", "compatibility":{"toolchains":[]},
                    "provenance":{"source":"test-only provider-scoped owner"}, "license":"NOASSERTION",
                    "completeness":"partial", "safety":{"generated_code_only":false,"review_required":false},
                    "shards":[{"id":"main", "activation": if visible { serde_json::json!([{"package":{"name":"owner_fixture","version":"=0.1.0"}}]) } else { serde_json::json!([{}]) },
                    "payload":{"kind":"declaration_facts", "types":[{
                        "id":"cookie.root", "name":"cookie", "type_kind":"module", "visibility":"public",
                        "locator":{"kind":"artifact", "path":"lib.rs", "symbol":"cookie"}
                    },{
                        "id":"cookie.widget", "name":"cookie.Widget", "type_kind":"struct", "visibility":"public",
                        "type_parameters": if !visible && generic { vec!["T"] } else { vec![] },
                        "locator":{"kind":"artifact", "path":"lib.rs", "symbol":"cookie.Widget"}
                    }], "members": if visible { serde_json::json!([]) } else { serde_json::json!([{
                        "id":"cookie.widget.make", "owner":"cookie.widget", "name":"make", "member_kind":"method",
                        "visibility":"public", "is_static":true, "callable_family_complete":true,
                        "signature":{"parameters":[]}, "locator":{"kind":"artifact", "path":"lib.rs", "symbol":"cookie.Widget.make"}
                    }]) }}}]
                });
                let pack = compile_source(
                    SourceFormat::Json,
                    &serde_json::to_vec(&source).unwrap(),
                    &CompilerOptions::default(),
                )
                .unwrap();
                catalog
                    .register_compiled_pack(
                        &pack,
                        &SessionPackSource {
                            kind: SessionPackSourceKind::EphemeralWorkspace,
                            source_id: id.into(),
                        },
                    )
                    .unwrap();
            }
            let request = SemanticModelActivationRequest {
                release_selection: Default::default(),
                host_activation:
                    crate::analyzer::semantic_model::HostActivationContext::library_none(),
                bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
                approximate_standard_libraries: vec![],
                evidence: vec![SemanticModelActivationEvidence {
                    authored_block: None,
                    language: "rust".into(),
                    ecosystem: "cargo".into(),
                    package: Some(CatalogCoordinate {
                        name: "owner_fixture".into(),
                        version: Some(semver::Version::new(0, 1, 0)),
                    }),
                    module: None,
                    toolchain: None,
                    target: None,
                    configuration: None,
                    production_input_digest: None,
                    verified_raw_artifacts: vec![],
                }],
                controls: vec![],
                limits: SemanticModelRuntimeLimits::default(),
            };
            let cancellation = CancellationToken::new();
            let SemanticModelRuntimeOutcome::Ready { snapshot, .. } =
                acquire_active_semantic_models(analyzer, &catalog, None, &request, &cancellation)
            else {
                panic!("fixture activation");
            };
            let _scope = AnalyzerQueryScope::with_semantic_model_input(
                analyzer,
                crate::analyzer::semantic_model::SemanticModelInput::Activation(
                    crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                        Some(snapshot),
                        crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
                    ),
                ),
            );
            let overlay = analyzer.semantic_model_overlay_read().published().unwrap();
            let owner = RustOverlayCrates::new(Some(&overlay))
                .referenceable_owner("cookie.Widget")
                .unwrap();
            // Agreeing same-ID owners now publish one representative, while
            // retaining the formerly visible provider as a contributor.
            assert!(owner.is_authored_joined_owner());
            let identity = owner.composed_identity();
            assert!(
                std::iter::once(&identity.representative)
                    .chain(&identity.contributors)
                    .any(|reference| reference.provider.pack_id == "fixture.rust.visible-owner")
            );
            assert!(
                std::iter::once(&identity.representative)
                    .chain(&identity.contributors)
                    .any(|reference| reference.provider.pack_id == "fixture.rust.callable-owner")
            );
            let matched = rust_external_callable_match_with_overlay(
                &overlay,
                "cookie.Widget",
                "make",
                0,
                false,
                Some(&cancellation),
            )
            .expect("the foreign provider's callable must reach declaration certification");
            assert_eq!(matched.records.len(), 1);
            assert_eq!(
                matched.records[0].provenance.pack_id,
                "fixture.rust.callable-owner"
            );
            let factory =
                native_points::RustDefinitionOperationFactory::new(analyzer, &cancellation)
                    .unwrap();
            let SelectedOperationOpenOutcome::Ready(mut operation) =
                factory.open(&cancellation).unwrap()
            else {
                panic!("selected Rust operation");
            };
            assert_eq!(
                rust_external_callable_declaration(
                    analyzer,
                    &["cookie".into(), "Widget".into()],
                    "make",
                    0,
                    &factory,
                    &mut *operation,
                    false,
                    Some(&cancellation)
                ),
                !generic
            );
        }
    }

    #[test]
    #[hardwon("#15892: imported function proofs retain their model or exact basis")]
    fn imported_functions_keep_producer_basis() {
        use crate::analyzer::usages::get_definition::rust::RustExternalBasis;
        use brokk_bifrost_analysis::analyzer::QueryScope;
        use brokk_bifrost_analysis::analyzer::languages::{
            ExternalCalleeFileEvidence, ExternalCalleeSite,
        };
        use brokk_bifrost_analysis::analyzer::semantic_model::catalog::{
            CatalogOptions, SemanticPackCatalog, SessionPackSource, SessionPackSourceKind,
        };
        use brokk_bifrost_analysis::analyzer::semantic_model::runtime::{
            SemanticModelActivationEvidence, SemanticModelActivationRequest,
            SemanticModelRuntimeLimits, SemanticModelRuntimeOutcome,
            acquire_active_semantic_models,
        };
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            CatalogCoordinate, CompilerOptions, SourceFormat, compile_source,
        };
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;

        let source = "mod modeled { use cookie::make; pub fn run() { let _ = make(); } }\nmod standard { use std::env::var; pub fn run() { let _ = var(\"KEY\"); } }\n";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname='binder_fixture'\nversion='0.1.0'\nedition='2021'\n[dependencies]\ncookie='1'\n")
            .file("src/lib.rs", source)
            .build();
        let (workspace, rust) =
            crate::analyzer::rust::test_support::certified_analyzer(project.root());
        let analyzer = workspace.analyzer();
        let pack = serde_json::json!({
            "schema_version": 18, "pack_id":"fixture.rust.binder", "version":"1.0.0",
            "producer":{"name":"test", "version":"1.0.0"}, "language":"rust", "ecosystem":"cargo",
            "compatibility":{"toolchains":[]}, "provenance":{"source":"test", "revision":"1"},
            "license":"Apache-2.0", "completeness":"partial", "safety":{"generated_code_only":false,"review_required":false},
            "shards":[{"id":"main", "activation":[{"targets":[],"configurations":[]}], "payload":{
                "kind":"declaration_facts", "types":[{"id":"cookie.module", "name":"cookie", "type_kind":"module", "visibility":"public", "locator":{"kind":"artifact","path":"src/lib.rs","symbol":"cookie"}}],
                "members":[{"id":"cookie.make","owner":"cookie.module","name":"make","member_kind":"function","visibility":"public","is_static":true,"callable_family_complete":true,"signature":{"parameters":[]},"locator":{"kind":"artifact","path":"src/lib.rs","symbol":"cookie.make"}}]
            }}]
        });
        let compiled = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&pack).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        catalog
            .register_compiled_pack(
                &compiled,
                &SessionPackSource {
                    kind: SessionPackSourceKind::EphemeralWorkspace,
                    source_id: "binder test".into(),
                },
            )
            .unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            approximate_standard_libraries: Vec::new(),
            evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,language:"rust".into(), ecosystem:"cargo".into(), package:Some(CatalogCoordinate{name:"binder_fixture".into(),version:Some(semver::Version::new(0,1,0))}), module:None, toolchain:None, target:None, configuration:None, production_input_digest:None, verified_raw_artifacts:Vec::new()}],
            controls:Vec::new(), limits:SemanticModelRuntimeLimits::default(),
        };
        let cancellation = CancellationToken::default();
        let SemanticModelRuntimeOutcome::Ready { snapshot, .. } =
            acquire_active_semantic_models(analyzer, &catalog, None, &request, &cancellation)
        else {
            panic!("test model must activate")
        };
        let scope = AnalyzerQueryScope::with_semantic_model_input(
            analyzer,
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::Activation(
                brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                    Some(snapshot),
                    brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
                ),
            ),
        );
        let file = project.file("src/lib.rs");
        let prepared = rust.prepared_syntax(scope.token(), &file).unwrap();
        let file_evidence = ExternalCalleeFileEvidence::default();
        for (call, expected) in [
            ("make();", RustExternalBasis::ModelDeclared),
            ("var(\"KEY\");", RustExternalBasis::ResolverExact),
        ] {
            let start = source.find(call).unwrap();
            let site = ExternalCalleeSite {
                source,
                tree: prepared.tree(),
                callee_start_byte: start,
                file_evidence: &file_evidence,
            };
            for binder_only in [true, false] {
                let factory =
                    native_points::RustDefinitionOperationFactory::new(analyzer, &cancellation)
                        .unwrap();
                let SelectedOperationOpenOutcome::Ready(mut operation) =
                    factory.open(&cancellation).unwrap()
                else {
                    panic!("selected Rust operation")
                };
                let proof = if binder_only {
                    crate::analyzer::rust::expand_rust_imported_external_callee_binder_only_proof_recording_with_operation(analyzer, &file, "", Some(&site), &factory, &mut *operation, None)
                } else {
                    crate::analyzer::rust::expand_rust_imported_external_callee_attempt_inner(analyzer, &file, Some(&site), &factory, &mut *operation, true, None).into_value()
                }.expect("named import must prove external callee");
                assert_eq!(proof.basis, expected, "{call}, binder_only={binder_only}");
            }
        }
    }
}
