//! Measurement-only external macro identity. Its answers are not receipts and
//! cannot be consumed by admission; a tracked graph read is required first.

use crate::graph_support::{RustCargoRouteError, RustFactSource};
use crate::macro_matcher::{RustMacroSourceScope, rust_macro_root_is_shadowed_in_scopes};
use crate::usage_walks::RustUsageWalks;
use brokk_bifrost_core::analyzer::ProjectFile;

/// The selected provider's answer to a single glob namespace question.
/// Execution-dependent incompleteness is kept separate from stable content
/// incompleteness so a stopped lookup cannot become a reusable refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GlobFrontierAnswer {
    ClosedAbsent,
    Present,
    Incomplete,
    External,
    Stopped(brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause),
}

/// Request-local conditional import proof. This does not assert a namespace.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FacadeExternalImport {
    pub module: String,
    pub file: String,
    pub visible_name: String,
    pub written_path: Vec<String>,
    pub declaration_start: usize,
    pub declaration_end: usize,
    pub projection: [u8; 32],
}

/// Published evidence for the carrier. An undetermined route is not a binder;
/// the caller must prove the literal source import and exact macro claim.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FacadeCarrierEvidence {
    Agreed(FacadeExternalImport),
    Undetermined {
        module: String,
        file: String,
        published_paths: Vec<Vec<String>>,
        projection: [u8; 32],
    },
}

/// Bridge from the syntax walk to the selected, receipt-bearing glob provider.
/// Implementations replay all reads, including those behind a refusal.
pub trait GlobFrontier {
    fn query<'tree>(
        &mut self,
        file: &ProjectFile,
        region: &crate::std_path_frontier::RustOpaqueRegion<'tree>,
        namespace: crate::graph_support::RustGlobNamespace,
        name: &str,
    ) -> GlobFrontierAnswer;
    /// The caller asks only after the absence provider reports External.
    fn conditional_import<'tree>(
        &mut self,
        _file: &ProjectFile,
        _region: &crate::std_path_frontier::RustOpaqueRegion<'tree>,
        _name: &str,
    ) -> Result<Option<FacadeCarrierEvidence>, Stop> {
        Ok(None)
    }
}

pub trait FacadeProvider: GlobFrontier {
    /// Measurement-only claim seam. E2b-1 will use the real macro claim lookup.
    fn macro_claim(&mut self, _package: &LockedPackageInstance, _path: &[String]) -> bool {
        false
    }
    /// Conservatively reject every selected published type-root endpoint.
    fn root_noncontradiction(
        &mut self,
        site_file: &ProjectFile,
        carriers: &[(usize, Vec<String>)],
        parent_file: &ProjectFile,
        parent_module: &str,
        root: &str,
        units: &[[u8; 32]],
    ) -> Result<bool, Stop>;
    /// Every selected unit compiling the parent, with its selected edition.
    fn parent_units(
        &mut self,
        file: &ProjectFile,
    ) -> Result<Vec<([u8; 32], crate::prelude::RustEdition)>, Stop>;
    /// Resolve the edge in exactly this selected unit and record its reads.
    fn dependency(
        &mut self,
        file: &ProjectFile,
        unit: &[u8; 32],
        root: &str,
        member: &str,
    ) -> Result<GraphQuestion, GraphFailure>;
    fn placements(
        &mut self,
        unit: &[u8; 32],
        file: &ProjectFile,
    ) -> Result<Vec<(String, crate::cargo_routes::RustPlacementState)>, Stop>;
}

/// One selected Cargo unit and the complete module routes read for that unit.
/// The caller obtains these from RustFileUnits and RustUnitRoutes; each unit is
/// evaluated separately before the resulting edges are compared.
pub struct FacadeUnit {
    pub key: [u8; 32],
    pub root: ProjectFile,
    pub root_package: String,
    pub edition: crate::prelude::RustEdition,
    pub routes: std::sync::Arc<crate::cargo_routes::RustCargoRouteIndex>,
    pub placements: Vec<(String, crate::cargo_routes::RustPlacementState)>,
}

/// A candidate carrier found at one invocation in one selected unit. The
/// caller must still prove the source module, all cross-file macro scopes,
/// the parent import's root and its locked dependency edge.
pub struct FacadeCarrier {
    pub path: Vec<String>,
    pub external_imports: Vec<FacadeCarrierEvidence>,
    pub carrier_queries: Vec<(usize, Vec<String>)>,
    pub ancestor_file_macros: bool,
    pub crate_exported_macros: bool,
}

/// A parent module's explicit imported macro edge. Cross-file macro scope and
/// type-namespace glob proofs remain obligations of the caller.
pub struct FacadeParentImport {
    pub root: String,
    pub member: String,
    pub leaf: (usize, usize),
    pub binding_name: String,
    pub ancestor_file_macros: bool,
    pub crate_exported_macros: bool,
}

/// Remaining obligations after the local type-root query.
#[derive(Debug, PartialEq, Eq)]
pub struct FacadeParentRoot {
    pub needs_namespace_fact: bool,
    pub prelude: crate::root_binding::RustPreludeActivation,
    pub derive_names: Vec<String>,
    pub derive_roots: Vec<(String, usize)>,
}

fn facade_charge(
    work: &mut usize,
    cancellation: &brokk_bifrost_core::CancellationToken,
) -> Result<(), Outcome> {
    if cancellation.is_cancelled() {
        return Err(Outcome::Stopped(Stop::Cancelled));
    }
    *work = work.checked_sub(1).ok_or(Outcome::Stopped(Stop::Budget))?;
    Ok(())
}

// Charge the entire attribute tree before the shared parser allocates. Walk
// with a cursor so the accounting itself does not allocate a worklist.
fn facade_charge_attribute(
    attribute: tree_sitter::Node<'_>,
    work: &mut usize,
    cancellation: &brokk_bifrost_core::CancellationToken,
) -> Result<(), Outcome> {
    let mut cursor = attribute.walk();
    loop {
        facade_charge(work, cancellation)?;
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cancellation.is_cancelled() {
                return Err(Outcome::Stopped(Stop::Cancelled));
            }
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return Ok(());
            }
        }
    }
}

// Keep list boundaries so a trailing comma on each derive attribute is
// distinguishable from an empty entry between attributes or within a list.
fn facade_derive_paths<'tree>(
    item: tree_sitter::Node<'tree>,
    source: &str,
    work: &mut usize,
    cancellation: &brokk_bifrost_core::CancellationToken,
) -> Result<Vec<Vec<tree_sitter::Node<'tree>>>, Outcome> {
    let refuse = || Outcome::Refused(Refusal::GlobMayBindRoot);
    let mut paths = Vec::new();
    for raw in crate::syntax::outer_attributes(item) {
        facade_charge_attribute(raw, work, cancellation)?;
        // Conditional attributes are opaque in this route. Refuse before the
        // shared cfg_attr expander can repeatedly traverse nested payloads.
        if raw
            .named_child(0)
            .and_then(|a| a.named_child(0))
            .is_some_and(|p| crate::syntax::rust_attribute_path_is(p, source, "cfg_attr"))
        {
            return Err(refuse());
        }
        let attributes = crate::resolution::rust_effective_attributes(std::iter::once(raw), source)
            .ok_or_else(refuse)?;
        for attribute in attributes {
            facade_charge(work, cancellation)?;
            if !matches!(attribute.path.as_slice(), [name]
                if name.kind() == "identifier"
                    && crate::declarations::rust_node_text(*name, source) == "derive")
            {
                continue;
            }
            let arguments = attribute.arguments.ok_or_else(refuse)?;
            if attribute.has_value || arguments.has_error() {
                return Err(refuse());
            }
            // The attribute subtree was charged before the shared parser
            // allocates its token and group vectors. Its groups retain empty
            // interior entries while allowing one trailing comma.
            let groups =
                crate::resolution::rust_attribute_argument_groups(arguments).ok_or_else(refuse)?;
            if groups.is_empty() {
                return Err(refuse());
            }
            for group in groups {
                facade_charge(work, cancellation)?;
                if group.is_empty() {
                    return Err(refuse());
                }
                paths.push(group);
            }
        }
    }
    Ok(paths)
}

/// Prove the import's written root in its own module. The caller must resolve
/// an unknown prelude up to the crate root and ask about every module glob.
pub fn facade_parent_root(
    site: &crate::root_binding::RustRootBindingSite<'_, '_>,
    frontier: &mut dyn GlobFrontier,
    reads: &mut Vec<Read>,
    work: &mut usize,
    cancellation: &brokk_bifrost_core::CancellationToken,
) -> Result<FacadeParentRoot, Outcome> {
    use crate::root_binding::{
        RustOpaqueRegionKind, RustRootBinder, RustRootBindingSiteKind, RustRootBindingStop,
    };
    use crate::std_path_frontier::RustFrontierNamespace;
    assert_eq!(site.namespace, RustFrontierNamespace::Type);
    assert!(matches!(
        site.site,
        RustRootBindingSiteKind::ModuleLevel { .. }
    ));
    if cancellation.is_cancelled() {
        return Err(Outcome::Stopped(Stop::Cancelled));
    }
    if !facade_site_active(site) {
        return Err(Outcome::Refused(Refusal::CfgUnproved));
    }
    let answer = crate::root_binding::rust_root_binding_bounded(site, work, cancellation).map_err(
        |stop| {
            Outcome::Stopped(match stop {
                RustRootBindingStop::Budget => Stop::Budget,
                RustRootBindingStop::Cancelled => Stop::Cancelled,
            })
        },
    )?;
    let mut derive_names = Vec::new();
    let mut derive_roots = Vec::new();
    let mut processed_derive_items = std::collections::HashSet::new();
    for region in &answer.preceding {
        match (&region.kind, &region.region) {
            (RustOpaqueRegionKind::Glob, _) => {}
            (
                RustOpaqueRegionKind::Derive,
                Some(crate::std_path_frontier::RustOpaqueRegion::Item { node }),
            ) => {
                facade_charge(work, cancellation)?;
                if !processed_derive_items.insert(node.id()) {
                    continue;
                }
                let paths =
                    facade_derive_paths(*node, site.plain_scope.source(), work, cancellation)?;
                if paths.is_empty() {
                    return Err(Outcome::Refused(Refusal::GlobMayBindRoot));
                }
                for path in paths {
                    facade_charge(work, cancellation)?;
                    let mut parts = Vec::new();
                    for (i, token) in path.iter().enumerate() {
                        facade_charge(work, cancellation)?;
                        if i % 2 == 0 && token.kind() == "identifier" {
                            parts.push(crate::declarations::rust_node_text(
                                *token,
                                site.plain_scope.source(),
                            ));
                        } else if i % 2 != 1 || token.kind() != "::" {
                            return Err(Outcome::Refused(Refusal::GlobMayBindRoot));
                        }
                    }
                    if parts.is_empty()
                        || path.len() != parts.len() * 2 - 1
                        || crate::prelude::rust_builtin_derive(&parts).is_none()
                    {
                        return Err(Outcome::Refused(Refusal::GlobMayBindRoot));
                    }
                    if parts.len() > 1 {
                        facade_charge(work, cancellation)?;
                        derive_roots.push((parts[0].to_owned(), node.start_byte()));
                        continue;
                    }
                    let name = parts[0];
                    let derive_site = crate::root_binding::RustRootBindingSite {
                        site: RustRootBindingSiteKind::ModuleLevel {
                            module: match site.site {
                                RustRootBindingSiteKind::ModuleLevel { module, .. } => module,
                                _ => unreachable!(),
                            },
                            before: Some(node.start_byte()),
                        },
                        root: name,
                        namespace: RustFrontierNamespace::Macro,
                        ..*site
                    };
                    let answer = crate::root_binding::rust_root_binding_bounded(
                        &derive_site,
                        work,
                        cancellation,
                    )
                    .map_err(|stop| {
                        Outcome::Stopped(match stop {
                            RustRootBindingStop::Budget => Stop::Budget,
                            RustRootBindingStop::Cancelled => Stop::Cancelled,
                        })
                    })?;
                    if !matches!(answer.binder, RustRootBinder::Unbound { .. })
                        || answer.preceding.iter().any(|r| {
                            matches!(
                                r.kind,
                                RustOpaqueRegionKind::MacroUseExternCrate
                                    | RustOpaqueRegionKind::AttributeMacro
                                    | RustOpaqueRegionKind::ItemMacro
                                    | RustOpaqueRegionKind::StatementMacro
                            )
                        })
                    {
                        return Err(Outcome::Refused(Refusal::GlobMayBindRoot));
                    }
                    for region in &answer.preceding {
                        if region.kind != RustOpaqueRegionKind::Glob {
                            continue;
                        }
                        let Some(glob) = &region.region else {
                            return Err(Outcome::Refused(Refusal::GlobMayBindRoot));
                        };
                        match frontier.query(
                            site.file,
                            glob,
                            crate::graph_support::RustGlobNamespace::Macro,
                            name,
                        ) {
                            GlobFrontierAnswer::Present => {
                                reads.push(Read::Diagnostic(
                                    "facade-refusal:derive_contradiction".into(),
                                ));
                                return Err(Outcome::Refused(Refusal::GlobMayBindRoot));
                            }
                            GlobFrontierAnswer::ClosedAbsent | GlobFrontierAnswer::External => {}
                            GlobFrontierAnswer::Incomplete => {
                                return Err(Outcome::Refused(Refusal::GlobMayBindRoot));
                            }
                            GlobFrontierAnswer::Stopped(cause) => return Err(frontier_stop(cause)),
                        }
                    }
                    facade_charge(work, cancellation)?;
                    derive_names.push(name.to_owned());
                }
            }
            _ => return Err(Outcome::Refused(Refusal::GlobMayBindRoot)),
        }
    }
    let needs_namespace_fact = match answer.binder {
        RustRootBinder::Unbound { .. } => false,
        RustRootBinder::Import {
            source_path,
            leading_absolute: false,
            ..
        } if (source_path.len() == 1 && source_path[0].as_ref() == site.root)
            || (source_path.len() == 2
                && source_path[0].as_ref() == site.root
                && source_path[1].as_ref() == "self") =>
        {
            false
        }
        RustRootBinder::Import {
            source_path,
            leading_absolute: false,
            ..
        } if source_path.len() == 2
            && source_path[0].as_ref() == site.root
            && source_path[1].as_ref() == site.root =>
        {
            true
        }
        RustRootBinder::Unknown { cause, .. } => return Err(binding_unknown(cause)),
        _ => return Err(Outcome::Refused(Refusal::Shadowed)),
    };
    let RustRootBindingSiteKind::ModuleLevel { module, .. } = site.site else {
        unreachable!()
    };
    let prelude = crate::root_binding::prelude_activation(
        module,
        site.plain_scope.source(),
        site.crate_root,
        work,
        cancellation,
    )
    .map_err(|stop| {
        Outcome::Stopped(match stop {
            RustRootBindingStop::Budget => Stop::Budget,
            RustRootBindingStop::Cancelled => Stop::Cancelled,
        })
    })?;
    Ok(FacadeParentRoot {
        needs_namespace_fact,
        prelude,
        derive_names,
        derive_roots,
    })
}

/// Discharge every glob written directly in the parent module. This is
/// independent of whether an explicit binding takes precedence in the root
/// query: the glob can still rebind the external import's written root.
pub fn facade_parent_globs(
    site: &crate::root_binding::RustRootBindingSite<'_, '_>,
    frontier: &mut dyn GlobFrontier,
    work: &mut usize,
    cancellation: &brokk_bifrost_core::CancellationToken,
) -> Result<(), Outcome> {
    use crate::graph_support::RustGlobNamespace;
    use crate::imports::RustImportBindingName;
    use crate::root_binding::RustRootBindingSiteKind;
    use crate::std_path_frontier::{RustFrontierNamespace, RustOpaqueRegion};
    assert_eq!(site.namespace, RustFrontierNamespace::Type);
    let RustRootBindingSiteKind::ModuleLevel { module, .. } = site.site else {
        panic!("parent must be module-level")
    };
    let body = if module.kind() == "mod_item" {
        module
            .child_by_field_name("body")
            .ok_or(Outcome::Stopped(Stop::RouteUnavailable))?
    } else {
        module
    };
    let source = site.plain_scope.source();
    let mut cursor = body.walk();
    for raw in body.named_children(&mut cursor) {
        if cancellation.is_cancelled() {
            return Err(Outcome::Stopped(Stop::Cancelled));
        }
        *work = work.checked_sub(1).ok_or(Outcome::Stopped(Stop::Budget))?;
        let declaration = crate::syntax::unwrap_attributes(raw);
        if declaration.kind() != "use_declaration" {
            continue;
        }
        let imports = crate::imports::rust_imports_with_visibility_from_use_declaration_bounded(
            declaration,
            source,
            |n| {
                *work = work.checked_sub(n).ok_or(Outcome::Stopped(Stop::Budget))?;
                Ok::<_, Outcome>(())
            },
        )?;
        for leaf in imports {
            if !matches!(leaf.import.binding_name(), RustImportBindingName::Glob) {
                continue;
            }
            let region = RustOpaqueRegion::Glob {
                declaration,
                path: leaf
                    .import
                    .path()
                    .iter()
                    .map(|part| part.as_str().into())
                    .collect(),
                leading_absolute: leaf.import.info.is_global,
            };
            match frontier.query(site.file, &region, RustGlobNamespace::Type, site.root) {
                GlobFrontierAnswer::ClosedAbsent => {}
                GlobFrontierAnswer::Stopped(cause) => return Err(frontier_stop(cause)),
                _ => return Err(Outcome::Refused(Refusal::GlobMayBindRoot)),
            }
        }
    }
    Ok(())
}

fn facade_parent_has_glob(
    site: &crate::root_binding::RustRootBindingSite<'_, '_>,
    work: &mut usize,
    cancellation: &brokk_bifrost_core::CancellationToken,
) -> Result<bool, Outcome> {
    use crate::root_binding::RustRootBindingSiteKind;
    let RustRootBindingSiteKind::ModuleLevel { module, .. } = site.site else {
        unreachable!()
    };
    let body = if module.kind() == "mod_item" {
        module
            .child_by_field_name("body")
            .ok_or(Outcome::Stopped(Stop::RouteUnavailable))?
    } else {
        module
    };
    let mut cursor = body.walk();
    for raw in body.named_children(&mut cursor) {
        if cancellation.is_cancelled() {
            return Err(Outcome::Stopped(Stop::Cancelled));
        }
        *work = work.checked_sub(1).ok_or(Outcome::Stopped(Stop::Budget))?;
        let node = crate::syntax::unwrap_attributes(raw);
        if node.kind() != "use_declaration" {
            continue;
        }
        let imports = crate::imports::rust_imports_with_visibility_from_use_declaration_bounded(
            node,
            site.plain_scope.source(),
            |n| {
                *work = work.checked_sub(n).ok_or(Outcome::Stopped(Stop::Budget))?;
                Ok::<_, Outcome>(())
            },
        )?;
        if imports
            .iter()
            .any(|leaf| leaf.import.binding_name().is_glob())
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn facade_site_active(site: &crate::root_binding::RustRootBindingSite<'_, '_>) -> bool {
    use crate::root_binding::RustRootBindingSiteKind;
    let node = match site.site {
        RustRootBindingSiteKind::Node(node) => node,
        RustRootBindingSiteKind::ModuleLevel { module, .. } => module,
    };
    crate::lexical_scope::rust_effective_cfg_condition(node, site.plain_scope.source())
        == crate::lexical_scope::RustCfgCondition::Always
}

pub fn facade_parent_import(
    site: &crate::root_binding::RustRootBindingSite<'_, '_>,
    work: &mut usize,
    cancellation: &brokk_bifrost_core::CancellationToken,
) -> Result<FacadeParentImport, Outcome> {
    use crate::root_binding::{
        RustOpaqueRegionKind, RustRootBinder, RustRootBindingSiteKind, RustRootBindingStop,
    };
    use crate::std_path_frontier::RustFrontierNamespace;
    assert_eq!(site.namespace, RustFrontierNamespace::Macro);
    assert!(matches!(
        site.site,
        RustRootBindingSiteKind::ModuleLevel { .. }
    ));
    if cancellation.is_cancelled() {
        return Err(Outcome::Stopped(Stop::Cancelled));
    }
    if !facade_site_active(site) {
        return Err(Outcome::Refused(Refusal::CfgUnproved));
    }
    let answer = crate::root_binding::rust_root_binding_bounded(site, work, cancellation).map_err(
        |stop| {
            Outcome::Stopped(match stop {
                RustRootBindingStop::Budget => Stop::Budget,
                RustRootBindingStop::Cancelled => Stop::Cancelled,
            })
        },
    )?;
    let mut ancestor_file_macros = false;
    let mut crate_exported_macros = false;
    for region in &answer.preceding {
        match region.kind {
            RustOpaqueRegionKind::MacroUseExternCrate => {
                return Err(Outcome::Refused(Refusal::LegacyScope));
            }
            RustOpaqueRegionKind::AncestorFileMacros => ancestor_file_macros = true,
            RustOpaqueRegionKind::CrateExportedMacros => crate_exported_macros = true,
            _ => {}
        }
    }
    match answer.binder {
        RustRootBinder::Import {
            source_path,
            leaf,
            binding_name,
            leading_absolute: false,
            ..
        } if source_path.len() == 2
            && crate::imports::rust_binding_name_matches(&binding_name, site.root) =>
        {
            // Attribute macros can rewrite this leaf or an enclosing inline module.
            // An unknown attribute is conservatively refused.
            let mut current = Some(leaf);
            while let Some(node) = current {
                if matches!(node.kind(), "use_declaration" | "mod_item") {
                    let (cfg, regions) =
                        crate::root_binding::item_regions(node, site.plain_scope.source(), work)
                            .map_err(|stop| {
                                Outcome::Stopped(match stop {
                                    RustRootBindingStop::Budget => Stop::Budget,
                                    RustRootBindingStop::Cancelled => Stop::Cancelled,
                                })
                            })?;
                    if cfg || !regions.is_empty() {
                        return Err(Outcome::Refused(Refusal::FacadeEdgeUnbound));
                    }
                }
                current = node.parent();
            }
            Ok(FacadeParentImport {
                root: source_path[0].to_string(),
                member: source_path[1].to_string(),
                leaf: (leaf.start_byte(), leaf.end_byte()),
                binding_name: binding_name.to_string(),
                ancestor_file_macros,
                crate_exported_macros,
            })
        }
        RustRootBinder::TextualMacro { .. } => Err(Outcome::Refused(Refusal::Shadowed)),
        RustRootBinder::Unknown { cause, .. } => Err(binding_unknown(cause)),
        _ => Err(Outcome::Refused(Refusal::FacadeEdgeUnbound)),
    }
}

/// Inspect the invocation's enclosing lexical scopes with the shared binding
/// query. Other globs are negative questions; the carrier is cross-checked as
/// a positive question before a parent route can be followed.
pub fn facade_carrier(
    site: &crate::root_binding::RustRootBindingSite<'_, '_>,
    frontier: &mut dyn GlobFrontier,
    reads: &mut Vec<Read>,
    work: &mut usize,
    cancellation: &brokk_bifrost_core::CancellationToken,
) -> Result<FacadeCarrier, Outcome> {
    use crate::graph_support::RustGlobNamespace;
    use crate::root_binding::{RustOpaqueRegionKind, RustRootBinder, RustRootBindingStop};
    use crate::std_path_frontier::{RustFrontierNamespace, RustOpaqueRegion};
    assert_eq!(site.namespace, RustFrontierNamespace::Macro);
    if cancellation.is_cancelled() {
        return Err(Outcome::Stopped(Stop::Cancelled));
    }
    if !facade_site_active(site) {
        return Err(Outcome::Refused(Refusal::CfgUnproved));
    }
    let answer = crate::root_binding::rust_root_binding_bounded(site, work, cancellation).map_err(
        |stop| {
            Outcome::Stopped(match stop {
                RustRootBindingStop::Budget => Stop::Budget,
                RustRootBindingStop::Cancelled => Stop::Cancelled,
            })
        },
    )?;
    let binding_answer = format!("{:?}", answer.binder);
    match answer.binder {
        RustRootBinder::Unbound { .. } => {}
        RustRootBinder::TextualMacro { .. } => return Err(Outcome::Refused(Refusal::Shadowed)),
        RustRootBinder::Import { .. } => {
            // The facade route requires an unbound site name supplied by a
            // super glob. A direct import is outside that route, even when
            // another glob makes the E2a answer ambiguous.
            reads.push(Read::Diagnostic(
                "facade-not-applicable:direct-import".into(),
            ));
            return Err(Outcome::Refused(Refusal::FacadeEdgeUnbound));
        }
        RustRootBinder::Unknown { cause, .. } => {
            use brokk_bifrost_core::analyzer::derivation_cause::reason;
            let class = match cause {
                reason::RUST_ROOT_BINDING_SITE_INSIDE_ATTRIBUTE_MACRO => "B2",
                reason::RUST_ROOT_BINDING_CFG => "B5",
                _ => "B1",
            };
            reads.push(Read::Diagnostic(format!("facade-refusal:{class}")));
            return Err(binding_unknown(cause));
        }
        _ => return Err(Outcome::Refused(Refusal::FacadeEdgeUnbound)),
    }
    let site_start = match site.site {
        crate::root_binding::RustRootBindingSiteKind::Node(node) => node.start_byte(),
        crate::root_binding::RustRootBindingSiteKind::ModuleLevel { before, .. } => {
            before.unwrap_or(usize::MAX)
        }
    };
    let mut carriers = Vec::new();
    let mut carrier_path: Option<Vec<String>> = None;
    let mut others = Vec::new();
    let mut ancestor_file_macros = false;
    let mut crate_exported_macros = false;
    for region in &answer.preceding {
        match region.kind {
            RustOpaqueRegionKind::Glob => {
                let Some(
                    glob @ RustOpaqueRegion::Glob {
                        path,
                        leading_absolute,
                        ..
                    },
                ) = &region.region
                else {
                    return Err(Outcome::Stopped(Stop::Provider));
                };
                if !*leading_absolute
                    && !path.is_empty()
                    && path.iter().all(|s| s.as_ref() == "super")
                {
                    let path: Vec<String> = path.iter().map(ToString::to_string).collect();
                    if carrier_path
                        .as_ref()
                        .is_some_and(|existing| existing != &path)
                    {
                        return Err(Outcome::Refused(Refusal::Ambiguous));
                    }
                    carrier_path = Some(path);
                    carriers.push(glob);
                } else {
                    others.push(glob);
                }
            }
            RustOpaqueRegionKind::MacroUseExternCrate => {
                return Err(Outcome::Refused(Refusal::LegacyScope));
            }
            RustOpaqueRegionKind::AncestorFileMacros => ancestor_file_macros = true,
            RustOpaqueRegionKind::CrateExportedMacros => crate_exported_macros = true,
            // Expansions can generate textual macro_rules before the site,
            // or items and imports anywhere in the scope. The scope scan also
            // includes the site's own invocation, which is not a competitor.
            RustOpaqueRegionKind::AttributeMacro
            | RustOpaqueRegionKind::ItemMacro
            | RustOpaqueRegionKind::StatementMacro => {
                let Some(RustOpaqueRegion::Item { node }) = &region.region else {
                    return Err(Outcome::Stopped(Stop::Provider));
                };
                let own_call = matches!(
                    region.kind,
                    RustOpaqueRegionKind::ItemMacro | RustOpaqueRegionKind::StatementMacro
                ) && node.start_byte() <= site_start
                    && site_start < node.end_byte();
                if !own_call {
                    reads.push(Read::Diagnostic("facade-refusal:expansion".into()));
                    return Err(Outcome::Refused(Refusal::GlobMayBindRoot));
                }
            }
            RustOpaqueRegionKind::Derive => {
                reads.push(Read::Diagnostic("facade-refusal:expansion".into()));
                return Err(Outcome::Refused(Refusal::GlobMayBindRoot));
            }
        }
    }
    let Some(path) = carrier_path else {
        reads.push(Read::Diagnostic("facade-no-carrier".into()));
        return Err(Outcome::Refused(Refusal::FacadeEdgeUnbound));
    };
    let mut external_imports = Vec::new();
    let mut carrier_queries = Vec::new();
    for carrier in carriers {
        let RustOpaqueRegion::Glob {
            declaration, path, ..
        } = carrier
        else {
            unreachable!()
        };
        carrier_queries.push((
            declaration.start_byte(),
            path.iter().map(ToString::to_string).collect(),
        ));
        let result = frontier.query(site.file, carrier, RustGlobNamespace::Macro, site.root);
        reads.push(Read::SourceFact(format!(
            "facade carrier: binding={binding_answer}; glob={result:?}"
        )));
        let leaf = if result == GlobFrontierAnswer::External {
            frontier
                .conditional_import(site.file, carrier, site.root)
                .map_err(Outcome::Stopped)?
        } else {
            None
        };
        if let Some(leaf) = leaf {
            external_imports.push(leaf);
        } else {
            reads.push(Read::SourceFact(format!(
                "facade carrier disagreement: binding={binding_answer}; glob={result:?}"
            )));
            reads.push(Read::Diagnostic("facade-refusal:X1".into()));
            return Err(match result {
                GlobFrontierAnswer::Stopped(cause) => frontier_stop(cause),
                _ => Outcome::Refused(Refusal::FacadeEdgeUnbound),
            });
        }
    }
    for glob in others {
        match frontier.query(site.file, glob, RustGlobNamespace::Macro, site.root) {
            GlobFrontierAnswer::ClosedAbsent => {}
            GlobFrontierAnswer::Stopped(cause) => {
                reads.push(Read::Diagnostic("facade-refusal:B4-negative".into()));
                return Err(frontier_stop(cause));
            }
            _ => {
                reads.push(Read::Diagnostic("facade-refusal:B4-negative".into()));
                return Err(Outcome::Refused(Refusal::Ambiguous));
            }
        }
    }
    Ok(FacadeCarrier {
        path,
        external_imports,
        carrier_queries,
        ancestor_file_macros,
        crate_exported_macros,
    })
}

fn frontier_stop(
    cause: brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause,
) -> Outcome {
    use brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause;
    Outcome::Stopped(match cause {
        DerivationExecutionCause::Cancelled => Stop::Cancelled,
        DerivationExecutionCause::Budget => Stop::Budget,
        DerivationExecutionCause::Snapshot => Stop::RouteUnavailable,
        DerivationExecutionCause::Provider => Stop::Provider,
    })
}

fn binding_unknown(cause: &'static str) -> Outcome {
    use brokk_bifrost_core::analyzer::derivation_cause::reason;
    Outcome::Refused(match cause {
        reason::RUST_ROOT_BINDING_CFG => Refusal::CfgUnproved,
        reason::RUST_ROOT_BINDING_AMBIGUOUS => Refusal::Ambiguous,
        _ => Refusal::FacadeEdgeUnbound,
    })
}

#[derive(Clone)]
struct FacadeFrame {
    file: ProjectFile,
    module_start: Option<usize>,
    before: Option<usize>,
}

fn facade_module_node<'tree>(
    root: tree_sitter::Node<'tree>,
    start: Option<usize>,
) -> Option<tree_sitter::Node<'tree>> {
    let Some(start) = start else {
        return Some(root);
    };
    let mut node = root.descendant_for_byte_range(start, start + 1)?;
    loop {
        if node.kind() == "mod_item" && node.start_byte() == start {
            return Some(node);
        }
        node = node.parent()?;
    }
}

fn facade_append_frames(
    file: &ProjectFile,
    node: tree_sitter::Node<'_>,
    frames: &mut Vec<FacadeFrame>,
) {
    let mut before = node.start_byte();
    let mut parent = node.parent();
    while let Some(current) = parent {
        if current.kind() == "mod_item" && current.child_by_field_name("body").is_some() {
            frames.push(FacadeFrame {
                file: file.clone(),
                module_start: Some(current.start_byte()),
                before: Some(before),
            });
            before = current.start_byte();
        } else if current.kind() == "source_file" {
            frames.push(FacadeFrame {
                file: file.clone(),
                module_start: None,
                before: Some(before),
            });
            break;
        }
        parent = current.parent();
    }
}

/// The file and syntax node identifying the measured invocation.
#[derive(Clone, Copy)]
pub struct FacadeSite<'file, 'tree> {
    pub file: &'file ProjectFile,
    pub invocation: tree_sitter::Node<'tree>,
}

/// Find every selected physical module chain for one recorded file placement.
/// The suffix strings are structured Cargo-route facts, not source syntax.
fn facade_frames(
    rust: &dyn RustFactSource,
    walks: &RustUsageWalks<'_>,
    unit: &FacadeUnit,
    site: FacadeSite<'_, '_>,
    placement: &str,
    work: &mut usize,
    cancellation: &brokk_bifrost_core::CancellationToken,
) -> Result<Vec<Vec<FacadeFrame>>, Outcome> {
    let FacadeSite { file, invocation } = site;
    let expected = placement
        .strip_prefix("crate")
        .and_then(|suffix| {
            if suffix.is_empty() {
                Some("")
            } else {
                suffix.strip_prefix("::")
            }
        })
        .ok_or(Outcome::Stopped(Stop::RouteUnavailable))?;
    let expected = if expected.is_empty() {
        Vec::new()
    } else {
        expected.split("::").map(str::to_owned).collect::<Vec<_>>()
    };
    let mut first = Vec::new();
    facade_append_frames(file, invocation, &mut first);
    let mut pending = vec![(
        file.clone(),
        first,
        Vec::<String>::new(),
        vec![file.clone()],
        false,
        false,
    )];
    let mut complete = Vec::new();
    while let Some((current, frames, suffix, seen, uncertain, attribute_macro)) = pending.pop() {
        if cancellation.is_cancelled() {
            return Err(Outcome::Stopped(Stop::Cancelled));
        }
        *work = work.checked_sub(1).ok_or(Outcome::Stopped(Stop::Budget))?;
        if current == unit.root {
            if suffix == expected {
                if uncertain {
                    return Err(Outcome::Refused(Refusal::CfgUnproved));
                }
                if attribute_macro {
                    return Err(Outcome::Refused(Refusal::FacadeEdgeUnbound));
                }
                complete.push(frames);
            }
            continue;
        }
        // Every scanned edge is charged, including unrelated ones, so a
        // crate with many modules cannot repeat an uncharged scan at each
        // ancestor.
        for edge in unit.routes.external_module_declarations() {
            *work = work.checked_sub(1).ok_or(Outcome::Stopped(Stop::Budget))?;
            if edge.target_file != current {
                continue;
            }
            if cancellation.is_cancelled() {
                return Err(Outcome::Stopped(Stop::Cancelled));
            }
            if seen.contains(&edge.declaring_file) {
                continue;
            }
            let Some((_, active)) = unit.routes.owner_placement(&edge.declaring_file) else {
                continue;
            };
            if !active && edge.declaring_file != unit.root {
                continue;
            }
            let Some(syntax) = rust.prepared_syntax(walks.token(), &edge.declaring_file) else {
                return Err(Outcome::Stopped(Stop::Provider));
            };
            for declaration in &edge.declared_modules {
                *work = work.checked_sub(1).ok_or(Outcome::Stopped(Stop::Budget))?;
                let mut next_suffix = declaration
                    .module_suffix
                    .split("::")
                    .map(str::to_owned)
                    .collect::<Vec<_>>();
                next_suffix.extend(suffix.iter().cloned());
                if !expected.ends_with(&next_suffix) {
                    continue;
                }
                let Some(node) = facade_module_node(
                    syntax.tree().root_node(),
                    Some(declaration.declaration_start_byte),
                ) else {
                    return Err(Outcome::Stopped(Stop::RouteUnavailable));
                };
                let cfg = crate::lexical_scope::rust_effective_cfg_condition(node, syntax.source())
                    != crate::lexical_scope::RustCfgCondition::Always;
                // This declaration encloses the site across the file boundary.
                // The module-level walk visits its parent, not this item.
                let expands =
                    crate::root_binding::enclosing_attribute_macro(node, syntax.source(), work)
                        .map_err(|stop| {
                            Outcome::Stopped(match stop {
                                crate::root_binding::RustRootBindingStop::Budget => Stop::Budget,
                                crate::root_binding::RustRootBindingStop::Cancelled => {
                                    Stop::Cancelled
                                }
                            })
                        })?;
                let mut next_frames = frames.clone();
                facade_append_frames(&edge.declaring_file, node, &mut next_frames);
                let mut next_seen = seen.clone();
                next_seen.push(edge.declaring_file.clone());
                pending.push((
                    edge.declaring_file.clone(),
                    next_frames,
                    next_suffix,
                    next_seen,
                    uncertain || cfg,
                    attribute_macro || expands,
                ));
            }
        }
    }
    if complete.is_empty() {
        return Err(Outcome::Stopped(Stop::RouteUnavailable));
    }
    Ok(complete)
}

// Association keys describe the owner of an edge, not the resolved package.
fn same_locked_package(a: &LockedPackageInstance, b: &LockedPackageInstance) -> bool {
    a.lock_path == b.lock_path
        && a.lock_oid == b.lock_oid
        && a.name == b.name
        && a.version == b.version
        && a.source == b.source
        && a.checksum == b.checksum
}

fn same_facade_identity(
    a: &(LockedPackageInstance, String, String),
    b: &(LockedPackageInstance, String, String),
) -> bool {
    same_locked_package(&a.0, &b.0) && a.1 == b.1 && a.2 == b.2
}

/// Resolve the restricted parent-import route in every selected unit. This
/// returns measurement evidence only; it is not an admission receipt.
pub fn resolve_facade(
    rust: &dyn RustFactSource,
    walks: &RustUsageWalks<'_>,
    site: FacadeSite<'_, '_>,
    units: &[FacadeUnit],
    frontier: &mut dyn FacadeProvider,
    facts: &[NamespaceFact],
    cancellation: &brokk_bifrost_core::CancellationToken,
) -> Measurement {
    let FacadeSite { file, invocation } = site;
    let mut reads = vec![Read::NamespaceFacts(format!("{facts:?}"))];
    let mut stage = "other";
    let result = (|| -> Result<Outcome, Outcome> {
        use crate::cargo_routes::RustPlacementState;
        use crate::root_binding::{
            RustCrateRootStatus, RustOpaqueRegionKind, RustPreludeActivation, RustRootBinder,
            RustRootBindingSite, RustRootBindingSiteKind, RustRootBindingStop,
        };
        use crate::std_path_frontier::RustFrontierNamespace;
        let syntax = rust
            .prepared_syntax(walks.token(), file)
            .ok_or(Outcome::Stopped(Stop::Provider))?;
        let root = syntax.tree().root_node();
        let node = root
            .descendant_for_byte_range(invocation.start_byte(), invocation.end_byte())
            .ok_or(Outcome::Stopped(Stop::Provider))?;
        let path = node
            .child_by_field_name("macro")
            .ok_or(Outcome::Refused(Refusal::MissingMacroPath))?;
        let segments = crate::graph_support::rust_path_segments(path)
            .ok_or(Outcome::Refused(Refusal::UnsupportedPathSyntax))?;
        let [name_node] = segments.as_slice() else {
            return Err(Outcome::Refused(Refusal::UnsupportedPathArity));
        };
        // `::bail!()` also has one segment, but it names an extern crate root
        // and never reads the lexical `use super::*` binding.
        if path.kind() != "identifier" {
            return Err(Outcome::Refused(Refusal::FragmentOrAbsolute));
        }
        let name = brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
            crate::declarations::rust_node_text(*name_node, syntax.source()),
        );
        let scope = crate::lexical_scope::RustPlainScope::new(&syntax, rust.lexical_caches());
        let mut work = 1_000_000usize;
        let mut selected: Option<(LockedPackageInstance, String, String)> = None;
        if units.is_empty() {
            return Err(Outcome::Stopped(Stop::Provider));
        }
        for unit in units {
            reads.push(Read::FileUnits(format!(
                "{:02x?}: {:?} {:?}",
                unit.key, unit.root, unit.edition
            )));
            let status = if unit.root == *file {
                RustCrateRootStatus::Root
            } else {
                RustCrateRootStatus::NotRoot
            };
            let site = RustRootBindingSite {
                file,
                plain_scope: &scope,
                site: RustRootBindingSiteKind::Node(node),
                root: name,
                namespace: RustFrontierNamespace::Macro,
                edition: Some(unit.edition),
                crate_root: status,
            };
            stage = "B1";
            let carrier = facade_carrier(&site, frontier, &mut reads, &mut work, cancellation)?;
            let mut active = false;
            for (placement, state) in &unit.placements {
                // Inline module placements in the crate-root file are already
                // traversed by facade_append_frames. They are not additional
                // physical file placements. A file explicitly mounted as a
                // module stays in the traversal and must prove every route.
                if unit.root == *file
                    && placement != "crate"
                    && !unit
                        .routes
                        .external_module_declarations()
                        .iter()
                        .any(|edge| edge.target_file == *file)
                {
                    continue;
                }
                match state {
                    RustPlacementState::Inactive => continue,
                    RustPlacementState::Undecided => {
                        return Err(Outcome::Refused(Refusal::CfgUnproved));
                    }
                    RustPlacementState::Active => active = true,
                }
                stage = "X3";
                let chains = facade_frames(
                    rust,
                    walks,
                    unit,
                    FacadeSite {
                        file,
                        invocation: node,
                    },
                    placement,
                    &mut work,
                    cancellation,
                )?;
                for frames in chains {
                    let parent = frames
                        .get(carrier.path.len())
                        .ok_or(Outcome::Refused(Refusal::FacadeEdgeUnbound))?;
                    // Resolve the same parent through the existing structured module resolver.
                    let mut module_components = placement
                        .strip_prefix("crate")
                        .and_then(|p| {
                            if p.is_empty() {
                                Some("")
                            } else {
                                p.strip_prefix("::")
                            }
                        })
                        .ok_or(Outcome::Stopped(Stop::RouteUnavailable))?
                        .split("::")
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect::<Vec<_>>();
                    let same_file = frames
                        .iter()
                        .take_while(|frame| frame.file == *file)
                        .count();
                    for frame in frames[..same_file]
                        .iter()
                        .rev()
                        .filter(|frame| frame.module_start.is_some())
                    {
                        let module = facade_module_node(root, frame.module_start)
                            .ok_or(Outcome::Stopped(Stop::RouteUnavailable))?;
                        let module_name = module
                            .child_by_field_name("name")
                            .ok_or(Outcome::Stopped(Stop::RouteUnavailable))?;
                        module_components.push(
                            brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                                crate::declarations::rust_node_text(module_name, syntax.source()),
                            )
                            .to_owned(),
                        );
                    }
                    if carrier.path.len() > module_components.len() {
                        return Err(Outcome::Refused(Refusal::FacadeEdgeUnbound));
                    }
                    let current_package = if module_components.is_empty() {
                        unit.root_package.clone()
                    } else {
                        format!("{}.{}", unit.root_package, module_components.join("."))
                    };
                    let parent_components =
                        &module_components[..module_components.len() - carrier.path.len()];
                    let parent_package = if parent_components.is_empty() {
                        unit.root_package.clone()
                    } else {
                        format!("{}.{}", unit.root_package, parent_components.join("."))
                    };
                    let parent_key = crate::rust_paths::ModuleKey::with_crate_root(
                        &unit.root_package,
                        &parent_package,
                    );
                    let routes = walks
                        .resolve_segments(file, &current_package, &carrier.path)
                        .map_err(route_outcome)?;
                    let mut same_module = routes
                        .iter()
                        .filter(|route| route.target_module == parent_key)
                        .collect::<Vec<_>>();
                    if !same_module
                        .iter()
                        .any(|route| route.target_file == parent.file)
                    {
                        return Err(Outcome::Stopped(Stop::RouteUnavailable));
                    }
                    same_module.sort_by(|a, b| a.target_file.cmp(&b.target_file));
                    let mut bodies = vec![parent.file.clone()];
                    let expected_parent = if parent_components.is_empty() {
                        "crate".to_owned()
                    } else {
                        format!("crate::{}", parent_components.join("::"))
                    };
                    for route in same_module {
                        if route.target_file == parent.file {
                            continue;
                        }
                        let placements = frontier
                            .placements(&unit.key, &route.target_file)
                            .map_err(Outcome::Stopped)?;
                        for (candidate, state) in placements {
                            if candidate != expected_parent {
                                continue;
                            }
                            match state {
                                RustPlacementState::Active => {
                                    bodies.push(route.target_file.clone())
                                }
                                RustPlacementState::Undecided => {
                                    return Err(Outcome::Refused(Refusal::CfgUnproved));
                                }
                                RustPlacementState::Inactive => {}
                            }
                        }
                    }
                    bodies.sort();
                    bodies.dedup();
                    if bodies.len() != 1 {
                        return Err(Outcome::Refused(Refusal::Ambiguous));
                    }
                    let parent_syntax = rust
                        .prepared_syntax(walks.token(), &parent.file)
                        .ok_or(Outcome::Stopped(Stop::Provider))?;
                    let parent_scope = crate::lexical_scope::RustPlainScope::new(
                        &parent_syntax,
                        rust.lexical_caches(),
                    );
                    let parent_node =
                        facade_module_node(parent_syntax.tree().root_node(), parent.module_start)
                            .ok_or(Outcome::Stopped(Stop::RouteUnavailable))?;
                    let parent_status = if parent.file == unit.root {
                        RustCrateRootStatus::Root
                    } else {
                        RustCrateRootStatus::NotRoot
                    };
                    let parent_site = RustRootBindingSite {
                        file: &parent.file,
                        plain_scope: &parent_scope,
                        site: RustRootBindingSiteKind::ModuleLevel {
                            module: parent_node,
                            before: parent.before,
                        },
                        root: name,
                        namespace: RustFrontierNamespace::Macro,
                        edition: Some(unit.edition),
                        crate_root: parent_status,
                    };
                    stage = "B1";
                    let imported = facade_parent_import(&parent_site, &mut work, cancellation)?;
                    stage = "X1";
                    let parent_file = brokk_bifrost_core::path_utils::workspace_relative_slash_path(
                        parent.file.rel_path(),
                    );
                    let mut undetermined = false;
                    for evidence in &carrier.external_imports {
                        match evidence {
                            FacadeCarrierEvidence::Agreed(leaf) => {
                                if leaf.module != expected_parent
                                    || leaf.file != parent_file
                                    || leaf.visible_name != imported.binding_name
                                    || leaf.written_path
                                        != [imported.root.clone(), imported.member.clone()]
                                    || imported.leaf.0 < leaf.declaration_start
                                    || imported.leaf.1 > leaf.declaration_end
                                {
                                    return Err(Outcome::Refused(Refusal::FacadeEdgeUnbound));
                                }
                            }
                            FacadeCarrierEvidence::Undetermined { module, file, .. } => {
                                if module != &expected_parent || file != &parent_file {
                                    return Err(Outcome::Refused(Refusal::FacadeEdgeUnbound));
                                }
                                undetermined = true;
                            }
                        }
                    }
                    let mut leaf_projection =
                        brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
                            b"bifrost-rust-facade-selected-leaf:v1",
                        );
                    leaf_projection.value(expected_parent.as_bytes());
                    leaf_projection.value(parent_file.as_bytes());
                    leaf_projection.value(imported.binding_name.as_bytes());
                    leaf_projection.value(imported.root.as_bytes());
                    leaf_projection.value(imported.member.as_bytes());
                    leaf_projection.value(&imported.leaf.0.to_le_bytes());
                    leaf_projection.value(&imported.leaf.1.to_le_bytes());
                    reads.push(Read::SourceFact(format!(
                        "facade selected leaf projection {:02x?}",
                        leaf_projection.finish()
                    )));
                    reads.push(Read::Syntax(format!(
                        "parent import {:?} {:?} {:?}",
                        parent.file, imported.leaf, imported.binding_name
                    )));
                    for evidence in &carrier.external_imports {
                        let projection = match evidence {
                            FacadeCarrierEvidence::Agreed(leaf) => &leaf.projection,
                            FacadeCarrierEvidence::Undetermined { projection, .. } => projection,
                        };
                        reads.push(Read::SourceFact(format!(
                            "facade conditional projection {:02x?}",
                            projection
                        )));
                    }
                    let type_site = RustRootBindingSite {
                        root: &imported.root,
                        namespace: RustFrontierNamespace::Type,
                        ..parent_site
                    };
                    stage = "B4-negative";
                    let root_proof = facade_parent_root(
                        &type_site,
                        frontier,
                        &mut reads,
                        &mut work,
                        cancellation,
                    )?;
                    reads.push(Read::Syntax(format!(
                        "derive binder queries {:?} {:?}",
                        root_proof.derive_names, root_proof.derive_roots
                    )));
                    let glob_parent =
                        facade_parent_has_glob(&parent_site, &mut work, cancellation)?;
                    if undetermined && !glob_parent {
                        return Err(Outcome::Refused(Refusal::FacadeEdgeUnbound));
                    }
                    if !glob_parent {
                        facade_parent_globs(&type_site, frontier, &mut work, cancellation)?;
                    }
                    for (standard_root, byte) in &root_proof.derive_roots {
                        let scope = RustMacroSourceScope {
                            byte: *byte,
                            leading_absolute: false,
                            fragments: &[],
                            source: parent_syntax.source(),
                        };
                        if crate::macro_matcher::rust_standard_macro_root_is_shadowed_in_scopes(
                            rust,
                            walks,
                            &parent.file,
                            standard_root,
                            &scope,
                        )
                        .map_err(route_outcome)?
                        {
                            return Err(Outcome::Refused(Refusal::GlobMayBindRoot));
                        }
                    }
                    stage = "X3";
                    let mut prelude_active = root_proof.prelude == RustPreludeActivation::Active;
                    if root_proof.prelude == RustPreludeActivation::Disabled {
                        return Err(Outcome::Refused(Refusal::Shadowed));
                    }
                    for (frame_index, frame) in frames.iter().enumerate().skip(1) {
                        let other_syntax = rust
                            .prepared_syntax(walks.token(), &frame.file)
                            .ok_or(Outcome::Stopped(Stop::Provider))?;
                        let other_scope = crate::lexical_scope::RustPlainScope::new(
                            &other_syntax,
                            rust.lexical_caches(),
                        );
                        let module =
                            facade_module_node(other_syntax.tree().root_node(), frame.module_start)
                                .ok_or(Outcome::Stopped(Stop::RouteUnavailable))?;
                        let status = if frame.file == unit.root {
                            RustCrateRootStatus::Root
                        } else {
                            RustCrateRootStatus::NotRoot
                        };
                        let ancestor_site = RustRootBindingSite {
                            file: &frame.file,
                            plain_scope: &other_scope,
                            site: RustRootBindingSiteKind::ModuleLevel {
                                module,
                                before: frame.before,
                            },
                            root: name,
                            namespace: RustFrontierNamespace::Macro,
                            edition: Some(unit.edition),
                            crate_root: status,
                        };
                        if !facade_site_active(&ancestor_site) {
                            return Err(Outcome::Refused(Refusal::CfgUnproved));
                        }
                        let answer = crate::root_binding::rust_root_binding_bounded(
                            &ancestor_site,
                            &mut work,
                            cancellation,
                        )
                        .map_err(|stop| {
                            Outcome::Stopped(match stop {
                                RustRootBindingStop::Budget => Stop::Budget,
                                RustRootBindingStop::Cancelled => Stop::Cancelled,
                            })
                        })?;
                        if answer
                            .preceding
                            .iter()
                            .any(|region| region.kind == RustOpaqueRegionKind::MacroUseExternCrate)
                        {
                            return Err(Outcome::Refused(Refusal::LegacyScope));
                        }
                        if answer.preceding.iter().any(|region| {
                            matches!(
                                region.kind,
                                RustOpaqueRegionKind::AttributeMacro
                                    | RustOpaqueRegionKind::ItemMacro
                                    | RustOpaqueRegionKind::StatementMacro
                                    | RustOpaqueRegionKind::Derive
                            )
                        }) {
                            reads.push(Read::Diagnostic("facade-refusal:expansion".into()));
                            return Err(Outcome::Refused(Refusal::GlobMayBindRoot));
                        }
                        match answer.binder {
                            RustRootBinder::TextualMacro { .. } => {
                                return Err(Outcome::Refused(Refusal::Shadowed));
                            }
                            RustRootBinder::Unknown { cause, .. } => {
                                return Err(binding_unknown(cause));
                            }
                            _ => {}
                        }
                        if frame_index < carrier.path.len() {
                            continue;
                        }
                        if frame_index > carrier.path.len() {
                            for derive_name in &root_proof.derive_names {
                                let derive_site = RustRootBindingSite {
                                    root: derive_name,
                                    ..ancestor_site
                                };
                                let derive_answer = crate::root_binding::rust_root_binding_bounded(
                                    &derive_site,
                                    &mut work,
                                    cancellation,
                                )
                                .map_err(|stop| {
                                    Outcome::Stopped(match stop {
                                        RustRootBindingStop::Budget => Stop::Budget,
                                        RustRootBindingStop::Cancelled => Stop::Cancelled,
                                    })
                                })?;
                                if !matches!(derive_answer.binder, RustRootBinder::Unbound { .. })
                                    || derive_answer.preceding.iter().any(|r| {
                                        matches!(
                                            r.kind,
                                            RustOpaqueRegionKind::MacroUseExternCrate
                                                | RustOpaqueRegionKind::AttributeMacro
                                                | RustOpaqueRegionKind::ItemMacro
                                                | RustOpaqueRegionKind::StatementMacro
                                        )
                                    })
                                {
                                    return Err(Outcome::Refused(Refusal::GlobMayBindRoot));
                                }
                            }
                        }
                        let prelude = crate::root_binding::prelude_activation(
                            module,
                            other_scope.source(),
                            status,
                            &mut work,
                            cancellation,
                        )
                        .map_err(|stop| {
                            Outcome::Stopped(match stop {
                                RustRootBindingStop::Budget => Stop::Budget,
                                RustRootBindingStop::Cancelled => Stop::Cancelled,
                            })
                        })?;
                        match prelude {
                            RustPreludeActivation::Disabled => {
                                return Err(Outcome::Refused(Refusal::Shadowed));
                            }
                            RustPreludeActivation::Active => prelude_active = true,
                            RustPreludeActivation::Unknown => {}
                        }
                    }
                    if !prelude_active {
                        return Err(Outcome::Stopped(Stop::RouteUnavailable));
                    }
                    for declaration in walks
                        .macro_declarations_named(name)
                        .map_err(route_outcome)?
                    {
                        if unit
                            .routes
                            .owner_placement(declaration.source())
                            .is_some_and(|(_, active)| active || declaration.source() == &unit.root)
                            && crate::graph_support::is_rust_macro_export_declaration(
                                rust,
                                &declaration,
                            )
                            .map_err(route_outcome)?
                        {
                            return Err(Outcome::Refused(Refusal::Shadowed));
                        }
                    }
                    for derive_name in &root_proof.derive_names {
                        for declaration in walks
                            .macro_declarations_named(derive_name)
                            .map_err(route_outcome)?
                        {
                            if unit
                                .routes
                                .owner_placement(declaration.source())
                                .is_some_and(|(_, active)| {
                                    active || declaration.source() == &unit.root
                                })
                                && crate::graph_support::is_rust_macro_export_declaration(
                                    rust,
                                    &declaration,
                                )
                                .map_err(route_outcome)?
                            {
                                return Err(Outcome::Refused(Refusal::GlobMayBindRoot));
                            }
                        }
                    }
                    let normalized_root =
                        brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                            &imported.root,
                        );
                    let normalized_member =
                        brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                            &imported.member,
                        );
                    stage = "other";
                    let graph = frontier
                        .dependency(&parent.file, &unit.key, normalized_root, normalized_member)
                        .map_err(|failure| {
                            reads.extend(failure.reads);
                            match failure.outcome {
                                GraphFailureKind::Refused(reason) => Outcome::Refused(reason),
                                GraphFailureKind::Stopped(stop) => Outcome::Stopped(stop),
                            }
                        })?;
                    reads.extend(graph.reads.iter().cloned());
                    // TODO(E2b-1): replace the measurement-only claim input with
                    // the selected MacroEffectClaim catalog lookup.
                    // Claims name the macro without a raw-identifier prefix.
                    if !frontier.macro_claim(&graph.package, &[normalized_member.to_owned()]) {
                        stage = "X1";
                        return Err(Outcome::Refused(Refusal::FacadeEdgeUnbound));
                    }
                    {
                        let parent_units = frontier
                            .parent_units(&parent.file)
                            .map_err(Outcome::Stopped)?;
                        if parent_units.is_empty() {
                            return Err(Outcome::Stopped(Stop::RouteUnavailable));
                        }
                        let unit_keys =
                            parent_units.iter().map(|(key, _)| *key).collect::<Vec<_>>();
                        if glob_parent
                            && !frontier
                                .root_noncontradiction(
                                    file,
                                    &carrier.carrier_queries,
                                    &parent.file,
                                    &expected_parent,
                                    normalized_root,
                                    &unit_keys,
                                )
                                .map_err(Outcome::Stopped)?
                        {
                            reads
                                .push(Read::Diagnostic("facade-refusal:root_contradiction".into()));
                            return Err(Outcome::Refused(Refusal::Shadowed));
                        }
                        for (parent_unit, edition) in parent_units {
                            reads.push(Read::FileUnits(format!(
                                "parent {:02x?} {edition:?}",
                                parent_unit
                            )));
                            if edition < crate::prelude::RustEdition::E2018 {
                                return Err(Outcome::Refused(Refusal::CfgUnproved));
                            }
                            let candidate = frontier
                                .dependency(
                                    &parent.file,
                                    &parent_unit,
                                    normalized_root,
                                    normalized_member,
                                )
                                .map_err(|failure| {
                                    reads.extend(failure.reads);
                                    match failure.outcome {
                                        GraphFailureKind::Refused(reason) => {
                                            Outcome::Refused(reason)
                                        }
                                        GraphFailureKind::Stopped(stop) => Outcome::Stopped(stop),
                                    }
                                })?;
                            let same = same_locked_package(&candidate.package, &graph.package);
                            reads.extend(candidate.reads);
                            if !same {
                                return Err(Outcome::Refused(Refusal::Ambiguous));
                            }
                        }
                    }
                    reads.push(Read::Diagnostic(
                        if undetermined {
                            "facade-evidence:published-side-undetermined"
                        } else {
                            "facade-evidence:published-path-agreed"
                        }
                        .into(),
                    ));
                    if root_proof.needs_namespace_fact
                        && !facts
                            .iter()
                            .any(|fact| fact.matches(&graph.package, normalized_root))
                    {
                        return Err(Outcome::Refused(Refusal::Shadowed));
                    }
                    let edge = (
                        graph.package,
                        normalized_root.to_owned(),
                        normalized_member.to_owned(),
                    );
                    stage = "X4";
                    if selected
                        .as_ref()
                        .is_some_and(|previous| !same_facade_identity(previous, &edge))
                    {
                        return Err(Outcome::Refused(Refusal::Ambiguous));
                    }
                    selected = Some(edge);
                }
            }
            if !active {
                return Err(Outcome::Stopped(Stop::RouteUnavailable));
            }
        }
        let (package, dependency_name, member) =
            selected.ok_or(Outcome::Stopped(Stop::RouteUnavailable))?;
        Ok(Outcome::PackageProven {
            package: Box::new(package),
            dependency_name,
            exported_path: vec![member],
            export: ExportEvidence::ClaimRequired,
        })
    })();
    if let Err(outcome) = &result
        && !reads.iter().any(
            |read| matches!(read, Read::Diagnostic(note) if note.starts_with("facade-refusal:")),
        )
    {
        let class = if matches!(outcome, Outcome::Refused(Refusal::CfgUnproved)) {
            "B5"
        } else {
            stage
        };
        reads.push(Read::Diagnostic(format!("facade-refusal:{class}")));
    }
    Measurement {
        outcome: result.unwrap_or_else(|outcome| outcome),
        reads,
    }
}

fn route_outcome(error: RustCargoRouteError) -> Outcome {
    Outcome::Stopped(match error {
        RustCargoRouteError::Unavailable => Stop::Provider,
        RustCargoRouteError::Cancelled => Stop::Cancelled,
    })
}

pub use crate::cargo_lock_identity::{
    CargoLockSourceKind as SourceKind, CargoLockedPackage as LockedPackageInstance,
};

/// A description for measurement, not an authority receipt. Values describe
/// the input actually read, including negative and incomplete reads.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Read {
    Snapshot(String),
    FileUnits(String),
    Manifest(String),
    Graph(String),
    Lock(String),
    Syntax(String),
    SourceFact(String),
    NamespaceFacts(String),
    /// Aggregate-only measurement classification; this is not an input read.
    Diagnostic(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Stop {
    Provider,
    RouteUnavailable,
    Budget,
    Cancelled,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Refusal {
    ItemPosition,
    Shadowed,
    GlobMayBindRoot,
    LegacyScope,
    FacadeEdgeUnbound,
    DollarCrateUnbound,
    MissingMacroPath,
    UnsupportedPathSyntax,
    UnsupportedPathArity,
    EditionUnproved,
    NoSelectedTarget,
    FragmentOrAbsolute,
    BareImportMissing,
    BareImportPath,
    Ambiguous,
    MissingEdge,
    CfgUnproved,
    ProcMacro,
    MissingLock,
    UnsupportedSource(SourceKind),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphQuestion {
    pub package: LockedPackageInstance,
    pub reads: Vec<Read>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphFailure {
    pub outcome: GraphFailureKind,
    pub reads: Vec<Read>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GraphFailureKind {
    Refused(Refusal),
    Stopped(Stop),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExportEvidence {
    ClaimRequired,
}

/// This result intentionally has no conversion to an admission proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// The selected package edge is proven. Its macro export requires an
    /// applicable audited claim; this alone does not prove a defining package.
    PackageProven {
        package: Box<LockedPackageInstance>,
        dependency_name: String,
        exported_path: Vec<String>,
        export: ExportEvidence,
    },
    Refused(Refusal),
    Stopped(Stop),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Measurement {
    pub outcome: Outcome,
    pub reads: Vec<Read>,
}

/// An injected measurement fact, not an admission claim or receipt.
/// The item has no externally nameable type-namespace binding at this exact
/// lock instance under any supported configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NamespaceFact {
    pub lock_path: std::path::PathBuf,
    pub lock_oid: git2::Oid,
    pub package_name: String,
    pub version: String,
    pub source: Option<String>,
    pub checksum: crate::cargo_lock_identity::CargoLockChecksum,
    pub item: String,
}

impl NamespaceFact {
    fn matches(&self, package: &LockedPackageInstance, item: &str) -> bool {
        self.item == item
            && self.lock_path == package.lock_path
            && self.lock_oid == package.lock_oid
            && self.package_name == package.name
            && self.version == package.version
            && self.source == package.source
            && self.checksum == package.checksum
    }
}

/// Measure a structurally selected invocation. This cannot be built
/// in a normal production configuration. E2b must introduce a verified read
/// receipt before any answer-bearing consumer is allowed to use this result.
pub fn resolve_qualified(
    rust: &dyn RustFactSource,
    walks: &RustUsageWalks<'_>,
    file: &ProjectFile,
    invocation: tree_sitter::Node<'_>,
    scope: &RustMacroSourceScope<'_>,
) -> Measurement {
    resolve_qualified_with_namespace_facts(rust, walks, file, invocation, scope, &[])
}

/// Measure using explicitly injected namespace facts. No production claim
/// provider is connected to this measurement-only entry point.
pub fn resolve_qualified_with_namespace_facts(
    rust: &dyn RustFactSource,
    walks: &RustUsageWalks<'_>,
    file: &ProjectFile,
    invocation: tree_sitter::Node<'_>,
    scope: &RustMacroSourceScope<'_>,
    facts: &[NamespaceFact],
) -> Measurement {
    let mut syntax = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
        b"external-macro-measurement-syntax:v1",
    );
    syntax.value(scope.source.as_bytes());
    let mut reads = vec![
        Read::Syntax(format!("{:?}", syntax.finish())),
        Read::NamespaceFacts(format!("{facts:?}")),
    ];
    let refuse = |reason, reads| Measurement {
        outcome: Outcome::Refused(reason),
        reads,
    };
    let Some(parent) = invocation.parent() else {
        return refuse(Refusal::ItemPosition, reads);
    };
    let container = if parent.kind() == "expression_statement" {
        parent.parent().unwrap_or(parent)
    } else {
        parent
    };
    if matches!(container.kind(), "source_file" | "declaration_list") {
        return refuse(Refusal::ItemPosition, reads);
    }
    let Some(path) = invocation.child_by_field_name("macro") else {
        return refuse(Refusal::MissingMacroPath, reads);
    };
    let Some(segments) = crate::graph_support::rust_path_segments(path) else {
        let dollar_crate = path.child_by_field_name("path").is_some_and(|root| {
            root.kind() == "metavariable"
                && crate::declarations::rust_node_text(root, scope.source) == "$crate"
        });
        return refuse(
            if dollar_crate {
                Refusal::DollarCrateUnbound
            } else {
                Refusal::UnsupportedPathSyntax
            },
            reads,
        );
    };
    let routes = walks.file_routes(file);
    if !routes.is_complete() {
        return Measurement {
            outcome: Outcome::Stopped(Stop::RouteUnavailable),
            reads,
        };
    }
    if routes.target_roots(file).is_empty() {
        return refuse(Refusal::NoSelectedTarget, reads);
    }
    if !routes.file_is_provably_2018_plus_edition(file) {
        return refuse(Refusal::EditionUnproved, reads);
    }
    match has_legacy_macro_use(walks, file, scope.byte) {
        Ok(true) => return refuse(Refusal::LegacyScope, reads),
        Ok(false) => {}
        Err(error) => {
            return Measurement {
                outcome: Outcome::Stopped(match error {
                    RustCargoRouteError::Unavailable => Stop::Provider,
                    RustCargoRouteError::Cancelled => Stop::Cancelled,
                }),
                reads,
            };
        }
    }
    let mut import_site = None;
    let (root, member) = match segments.as_slice() {
        [root, member] => (
            crate::declarations::rust_node_text(*root, scope.source).to_owned(),
            crate::declarations::rust_node_text(*member, scope.source).to_owned(),
        ),
        [member] => match bare_import(
            rust,
            walks,
            file,
            crate::declarations::rust_node_text(*member, scope.source),
            scope,
        ) {
            Ok((root, _, _)) if matches!(root.as_str(), "self" | "super" | "crate") => {
                return refuse(Refusal::FacadeEdgeUnbound, reads);
            }
            Ok((root, member, site)) => {
                import_site = Some(site);
                (root, member)
            }
            Err(Outcome::Refused(reason)) => return refuse(reason, reads),
            Err(outcome) => return Measurement { outcome, reads },
        },
        _ => return refuse(Refusal::UnsupportedPathArity, reads),
    };
    let root_file = import_site.as_ref().map_or(file, |site| &site.owner);
    let import_scope = import_site.as_ref().map(|site| RustMacroSourceScope {
        byte: site.byte,
        leading_absolute: site.leading_absolute,
        fragments: &[],
        source: &site.source,
    });
    let root_scope = import_scope.as_ref().unwrap_or(scope);
    if let Some(site) = &import_site {
        let mut syntax = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
            b"external-macro-measurement-syntax:v1",
        );
        syntax.value(site.source.as_bytes());
        reads.push(Read::Syntax(format!("{:?}", syntax.finish())));
    }
    let requirements = match root_namespace_requirements(rust, walks, root_file, &root, root_scope)
    {
        Ok(requirements) => requirements,
        Err(outcome) => return Measurement { outcome, reads },
    };
    for (item, missing) in &requirements {
        if !facts.iter().any(|fact| &fact.item == item) {
            return refuse(missing.clone(), reads);
        }
    }
    match rust_macro_root_is_shadowed_in_scopes(rust, walks, root_file, &root, root_scope) {
        Ok(true) => match identity_preserving_root_imports(
            walks,
            root_file,
            &root,
            root_scope,
            !requirements.is_empty(),
        ) {
            Ok(true) => {}
            Ok(false) => return refuse(Refusal::Shadowed, reads),
            Err(error) => {
                return Measurement {
                    outcome: Outcome::Stopped(match error {
                        RustCargoRouteError::Unavailable => Stop::Provider,
                        RustCargoRouteError::Cancelled => Stop::Cancelled,
                    }),
                    reads,
                };
            }
        },
        Ok(false) => {}
        Err(error) => {
            return Measurement {
                outcome: Outcome::Stopped(match error {
                    RustCargoRouteError::Unavailable => Stop::Provider,
                    RustCargoRouteError::Cancelled => Stop::Cancelled,
                }),
                reads,
            };
        }
    }
    let graph = match rust.external_macro_dependency(root_file, &root, &member) {
        Ok(answer) => {
            reads.extend(answer.reads);
            answer.package
        }
        Err(error) => {
            reads.extend(error.reads);
            return Measurement {
                outcome: match error.outcome {
                    GraphFailureKind::Refused(reason) => Outcome::Refused(reason),
                    GraphFailureKind::Stopped(stop) => Outcome::Stopped(stop),
                },
                reads,
            };
        }
    };
    for (item, missing) in requirements {
        if !facts.iter().any(|fact| fact.matches(&graph, &item)) {
            return refuse(missing, reads);
        }
    }
    if walks.has_available_declared_dependency(root_file, &root) != Some(true) {
        return Measurement {
            outcome: Outcome::Stopped(Stop::Provider),
            reads,
        };
    }
    Measurement {
        outcome: Outcome::PackageProven {
            package: Box::new(graph),
            dependency_name: root,
            exported_path: vec![member],
            export: ExportEvidence::ClaimRequired,
        },
        reads,
    }
}

// Extent offsets belong to the importing file, not the invocation file.
fn import_visible_at(
    extent: &crate::rust_paths::RustImportExtent,
    owner: &ProjectFile,
    file: &ProjectFile,
    byte: usize,
) -> bool {
    use crate::rust_paths::RustImportExtent;
    match extent {
        RustImportExtent::Module { .. } => owner != file || extent.contains(byte),
        RustImportExtent::LocalOnly { .. } => owner == file && extent.contains(byte),
    }
}

// Inspect every in-scope binder of the relied root, independently of which
// import group supplied the macro. A namespace fact discharges only the
// exact root item; other named binders still shadow.
fn root_namespace_requirements(
    rust: &dyn RustFactSource,
    walks: &RustUsageWalks<'_>,
    file: &ProjectFile,
    root: &str,
    scope: &RustMacroSourceScope<'_>,
) -> Result<Vec<(String, Refusal)>, Outcome> {
    use crate::graph_support::{RustGlobNameAbsence, RustGlobNamespace};
    use crate::imports::RustImportOwner;
    use crate::rust_paths::RustImportExtent;
    use brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition;

    let stop = |error| {
        Outcome::Stopped(match error {
            RustCargoRouteError::Unavailable => Stop::Provider,
            RustCargoRouteError::Cancelled => Stop::Cancelled,
        })
    };
    if scope.leading_absolute || !scope.fragments.is_empty() {
        // The existing root check handles these without an injected fact.
        return Ok(Vec::new());
    }
    let Some(module) = walks
        .queries()
        .module_at_byte(file, scope.byte)
        .map_err(stop)?
    else {
        return Err(Outcome::Stopped(Stop::Provider));
    };
    let files = walks.files_for_module(&module);
    if !files.is_closed() {
        return Err(Outcome::Stopped(Stop::Provider));
    }
    let mut requirements = Vec::new();
    let mut saw_self = false;
    let mut saw_fact_binder = false;
    for owner in files.iter() {
        for binding in walks.import_bindings_of(owner).map_err(stop)?.iter() {
            if binding.importer_module != module {
                continue;
            }
            if !import_visible_at(&binding.extent, owner, file, scope.byte) {
                continue;
            }
            if binding.local_name.is_glob() {
                if binding.path.as_slice() == [root] {
                    requirements.push((root.to_owned(), Refusal::GlobMayBindRoot));
                    continue;
                }
                let Some(syntax) = rust.prepared_syntax(walks.token(), owner) else {
                    return Err(Outcome::Refused(Refusal::GlobMayBindRoot));
                };
                let mut found = false;
                for projected in crate::imports::rust_import_projection(
                    syntax.tree().root_node(),
                    syntax.source(),
                    "",
                ) {
                    if !projected.import.binding_name().is_glob()
                        || projected.import.path() != binding.path
                    {
                        continue;
                    }
                    let extent = match projected.owner {
                        RustImportOwner::Module { start, end, .. } => {
                            RustImportExtent::Module { start, end }
                        }
                        RustImportOwner::LocalOnly {
                            module_start,
                            module_end,
                            start,
                            end,
                            ..
                        } => RustImportExtent::LocalOnly {
                            module_start,
                            module_end,
                            start,
                            end,
                        },
                    };
                    if extent != binding.extent {
                        continue;
                    }
                    found = true;
                    let start = projected
                        .import
                        .info
                        .path
                        .as_ref()
                        .expect("structured import")
                        .declaration_start_byte;
                    if rust.local_glob_name_absence(
                        owner,
                        start,
                        &binding.path,
                        RustGlobNamespace::Type,
                        root,
                    ) != RustGlobNameAbsence::ClosedAbsent
                    {
                        return Err(Outcome::Refused(Refusal::GlobMayBindRoot));
                    }
                }
                if !found {
                    return Err(Outcome::Refused(Refusal::GlobMayBindRoot));
                }
            } else if binding.local_name.named() == Some(root) {
                match binding.path.as_slice() {
                    [name, tail] if !binding.is_extern_crate && name == root && tail == "self" => {
                        saw_self = true;
                    }
                    [name, tail] if !binding.is_extern_crate && name == root && tail == root => {
                        saw_fact_binder = true;
                        requirements.push((root.to_owned(), Refusal::Shadowed));
                    }
                    [name] if name == root && !binding.is_extern_crate => {
                        if binding.cfg_condition != RustCfgCondition::Always {
                            return Err(Outcome::Refused(Refusal::CfgUnproved));
                        }
                        // The root check and graph verify the selected extern.
                    }
                    [name] if name == root => {}
                    _ => return Err(Outcome::Refused(Refusal::Shadowed)),
                }
            }
        }
    }
    if saw_self && saw_fact_binder {
        return Err(Outcome::Refused(Refusal::Shadowed));
    }
    Ok(requirements)
}

// The general shadow check cannot discharge the structured crate-self route
// or an audited namespace fact. Retain its declaration and route checks while
// allowing only those two explicitly checked binders.
fn identity_preserving_root_imports(
    walks: &RustUsageWalks<'_>,
    file: &ProjectFile,
    root: &str,
    scope: &RustMacroSourceScope<'_>,
    allow_fact_binder: bool,
) -> Result<bool, RustCargoRouteError> {
    use crate::rust_paths::RustReferenceNamespace;
    use brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition;

    if scope.leading_absolute || !scope.fragments.is_empty() {
        return Ok(false);
    }
    let Some(module) = walks.queries().module_at_byte(file, scope.byte)? else {
        return Ok(false);
    };
    let mut self_imports = 0;
    let mut fact_imports = 0;
    let mut direct_imports = 0;
    for owner in walks.files_for_module(&module).iter() {
        let facts = walks.queries().declaration_facts_of(owner)?;
        if facts.identities.iter().any(|(_, identity)| {
            identity.module == module
                && identity.name == root
                && identity
                    .namespace
                    .accepts(RustReferenceNamespace::PathPrefix)
        }) {
            return Ok(false);
        }
        if walks.bindings_at(owner, &module)?.iter().any(|binding| {
            binding.name == root
                && binding
                    .namespace
                    .accepts(RustReferenceNamespace::PathPrefix)
        }) {
            return Ok(false);
        }
        for binding in walks.import_bindings_of(owner)?.iter() {
            if binding.importer_module != module
                || !import_visible_at(&binding.extent, owner, file, scope.byte)
                || binding.local_name.named() != Some(root)
            {
                continue;
            }
            if binding.is_extern_crate {
                return Ok(false);
            }
            match binding.path.as_slice() {
                [name] if name == root && binding.cfg_condition == RustCfgCondition::Always => {
                    direct_imports += 1;
                }
                [name, tail] if name == root && tail == "self" => self_imports += 1,
                [name, tail] if allow_fact_binder && name == root && tail == root => {
                    fact_imports += 1;
                }
                _ => return Ok(false),
            }
        }
        if !walks
            .resolve_segments(owner, &module.package(), &[root.to_owned()])?
            .is_empty()
        {
            return Ok(false);
        }
    }
    if direct_imports > 1
        || (direct_imports != 0 && self_imports + fact_imports != 0)
        || (direct_imports + self_imports + fact_imports == 0)
        || (self_imports != 0 && fact_imports != 0)
    {
        return Ok(false);
    }
    for owner in walks.files_for_module(&module).iter() {
        let routes = walks.origin_routes_of(owner)?;
        if routes.get(root).is_some_and(|routes| {
            routes.iter().any(|route| {
                route.importer_module == module
                    && import_visible_at(&route.extent, owner, file, scope.byte)
                    && route.namespace.accepts(RustReferenceNamespace::PathPrefix)
            })
        }) {
            return Ok(false);
        }
    }
    Ok(true)
}

// Prove the written macro name absent from every syntax leaf represented by
// this glob binding. Unavailable or non-local inventories remain open.
fn glob_macro_name_absent(
    rust: &dyn RustFactSource,
    walks: &RustUsageWalks<'_>,
    owner: &ProjectFile,
    binding: &crate::declaration_rows::RustImportBinding,
    name: &str,
) -> bool {
    use crate::graph_support::{RustGlobNameAbsence, RustGlobNamespace};
    use crate::imports::RustImportOwner;
    use crate::rust_paths::RustImportExtent;

    let Some(syntax) = rust.prepared_syntax(walks.token(), owner) else {
        return false;
    };
    let mut found = false;
    for projected in
        crate::imports::rust_import_projection(syntax.tree().root_node(), syntax.source(), "")
    {
        if !projected.import.binding_name().is_glob() || projected.import.path() != binding.path {
            continue;
        }
        let extent = match projected.owner {
            RustImportOwner::Module { start, end, .. } => RustImportExtent::Module { start, end },
            RustImportOwner::LocalOnly {
                module_start,
                module_end,
                start,
                end,
                ..
            } => RustImportExtent::LocalOnly {
                module_start,
                module_end,
                start,
                end,
            },
        };
        if extent != binding.extent {
            continue;
        }
        let Some(path) = projected.import.info.path.as_ref() else {
            return false;
        };
        found = true;
        if rust.local_glob_name_absence(
            owner,
            path.declaration_start_byte,
            &binding.path,
            RustGlobNamespace::Macro,
            name,
        ) != RustGlobNameAbsence::ClosedAbsent
        {
            return false;
        }
    }
    found
}

struct ImportSite {
    owner: ProjectFile,
    byte: usize,
    leading_absolute: bool,
    source: String,
}

/// Resolve a bare occurrence only from explicit structured imports. A local
/// macro, uncertain import cfg, multiple globs, or legacy macro-use remains open.
fn bare_import(
    rust: &dyn RustFactSource,
    walks: &RustUsageWalks<'_>,
    file: &ProjectFile,
    name: &str,
    scope: &RustMacroSourceScope<'_>,
) -> Result<(String, String, ImportSite), Outcome> {
    use brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition;
    fn route(error: RustCargoRouteError) -> Outcome {
        Outcome::Stopped(match error {
            RustCargoRouteError::Unavailable => Stop::Provider,
            RustCargoRouteError::Cancelled => Stop::Cancelled,
        })
    }
    if scope.leading_absolute || !scope.fragments.is_empty() {
        return Err(Outcome::Refused(Refusal::FragmentOrAbsolute));
    }
    let Some(module) = walks
        .queries()
        .module_at_byte(file, scope.byte)
        .map_err(route)?
    else {
        return Err(Outcome::Stopped(Stop::Provider));
    };
    for declaration in walks.macro_declarations_named(name).map_err(route)? {
        let visible = walks.macro_visible_ranges_of(&declaration).map_err(route)?;
        let exported = crate::graph_support::is_rust_macro_export_declaration(rust, &declaration)
            .map_err(route)?;
        if exported
            && walks
                .target_roots_of(file)
                .iter()
                .any(|root| walks.target_roots_of(declaration.source()).contains(root))
        {
            return Err(Outcome::Refused(Refusal::Shadowed));
        }
        if !visible.is_closed() {
            return Err(Outcome::Stopped(Stop::Provider));
        }
        for (key, ranges) in visible.iter() {
            if key.file == *file
                && key.module == module
                && ranges
                    .iter()
                    .any(|&(start, end)| start <= scope.byte && scope.byte < end)
            {
                return Err(Outcome::Refused(Refusal::Shadowed));
            }
        }
    }
    let mut explicit = Vec::new();
    let mut globs = Vec::new();
    let mut glob_bindings = Vec::new();
    let owners = walks.files_for_module(&module);
    if !owners.is_closed() {
        return Err(Outcome::Stopped(Stop::Provider));
    }
    for owner in owners.iter() {
        for binding in walks.import_bindings_of(owner).map_err(route)?.iter() {
            if binding.importer_module != module
                || !import_visible_at(&binding.extent, owner, file, scope.byte)
            {
                continue;
            }
            if binding.local_name.named() != Some(name) && !binding.local_name.is_glob() {
                continue;
            }
            let is_glob = binding.local_name.is_glob();
            let candidate =
                if binding.is_extern_crate || binding.cfg_condition != RustCfgCondition::Always {
                    Err(Outcome::Refused(Refusal::CfgUnproved))
                } else if is_glob {
                    match binding.path.as_slice() {
                        [root] => Ok((root.clone(), name.to_owned())),
                        _ => Err(Outcome::Refused(Refusal::Ambiguous)),
                    }
                } else {
                    match binding.path.as_slice() {
                        [root, member] => Ok((root.clone(), member.clone())),
                        _ => Err(Outcome::Refused(Refusal::BareImportPath)),
                    }
                };
            let candidate = candidate.and_then(|(root, member)| {
                let syntax = rust
                    .prepared_syntax(walks.token(), owner)
                    .ok_or(Outcome::Stopped(Stop::Provider))?;
                let mut sites = Vec::new();
                for projected in crate::imports::rust_import_projection(
                    syntax.tree().root_node(),
                    syntax.source(),
                    "",
                ) {
                    use crate::imports::RustImportOwner;
                    use crate::rust_paths::RustImportExtent;
                    let extent = match projected.owner {
                        RustImportOwner::Module { start, end, .. } => {
                            RustImportExtent::Module { start, end }
                        }
                        RustImportOwner::LocalOnly {
                            module_start,
                            module_end,
                            start,
                            end,
                            ..
                        } => RustImportExtent::LocalOnly {
                            module_start,
                            module_end,
                            start,
                            end,
                        },
                    };
                    if extent != binding.extent
                        || projected.import.path() != binding.path
                        || projected.import.binding_name() != binding.local_name
                    {
                        continue;
                    }
                    let Some(path) = projected.import.info.path.as_ref() else {
                        continue;
                    };
                    sites.push(ImportSite {
                        owner: owner.clone(),
                        byte: path.declaration_start_byte,
                        leading_absolute: projected.import.info.is_global,
                        source: syntax.source().to_owned(),
                    });
                }
                if sites.len() != 1 {
                    return Err(Outcome::Refused(Refusal::Ambiguous));
                }
                Ok((root, member, sites.pop().expect("one import site")))
            });
            if is_glob {
                glob_bindings.push((owner.clone(), binding.clone()));
                globs.push(candidate);
            } else {
                explicit.push(candidate);
            }
        }
    }
    // A named import may bind only the type or value namespace. It can
    // exclude globs only when each is closed absent for the written macro.
    if !explicit.is_empty()
        && glob_bindings
            .iter()
            .any(|(owner, binding)| !glob_macro_name_absent(rust, walks, owner, binding, name))
    {
        return Err(Outcome::Refused(Refusal::Ambiguous));
    }
    let mut candidates = if explicit.is_empty() { globs } else { explicit };
    if candidates.len() != 1 {
        return Err(Outcome::Refused(if candidates.is_empty() {
            Refusal::BareImportMissing
        } else {
            Refusal::Ambiguous
        }));
    }
    candidates.pop().expect("one candidate")
}

fn has_legacy_macro_use(
    walks: &RustUsageWalks<'_>,
    file: &ProjectFile,
    byte: usize,
) -> Result<bool, RustCargoRouteError> {
    let mut owners = walks.target_roots_of(file);
    if let Some(module) = walks.queries().module_at_byte(file, byte)? {
        owners.extend(walks.files_for_module(&module).iter().cloned());
    } else {
        return Err(RustCargoRouteError::Unavailable);
    }
    for owner in owners {
        if walks
            .import_bindings_of(&owner)?
            .iter()
            .any(|binding| binding.is_macro_use && binding.is_extern_crate)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod import_visibility_tests {
    use super::import_visible_at;
    use crate::rust_paths::RustImportExtent;
    use brokk_bifrost_core::analyzer::ProjectFile;

    #[test]
    fn extent_offsets_belong_to_the_importing_file() {
        let site = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("synthetic"),
            "site.rs",
        );
        let other = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("synthetic"),
            "other.rs",
        );
        let module = RustImportExtent::Module { start: 10, end: 20 };
        let block = RustImportExtent::LocalOnly {
            module_start: 0,
            module_end: 100,
            start: 10,
            end: 20,
        };
        assert!(import_visible_at(&module, &other, &site, 200));
        assert!(!import_visible_at(&block, &other, &site, 15));
        for extent in [&module, &block] {
            assert!(import_visible_at(extent, &site, &site, 15));
            assert!(!import_visible_at(extent, &site, &site, 20));
            assert!(!import_visible_at(extent, &site, &site, 9));
        }
    }
}

#[cfg(test)]
mod facade_tests {
    use super::*;
    use crate::lexical_scope::{RustLexicalCaches, RustPlainScope};
    use crate::prelude::RustEdition;
    use crate::root_binding::{RustCrateRootStatus, RustRootBindingSite, RustRootBindingSiteKind};
    use crate::std_path_frontier::{RustFrontierNamespace, RustOpaqueRegion};
    use brokk_bifrost_core::analyzer::model::{Language, LanguageDialect};
    use brokk_bifrost_core::analyzer::prepared_syntax::{
        PreparedSourceOrigin, PreparedSyntaxSource, PreparedSyntaxTree,
    };
    use brokk_bifrost_core::retention_budget::RetentionBudget;
    use std::sync::Arc;

    struct Frontier {
        carrier: GlobFrontierAnswer,
        other: GlobFrontierAnswer,
    }
    impl GlobFrontier for Frontier {
        fn query<'tree>(
            &mut self,
            _: &ProjectFile,
            region: &RustOpaqueRegion<'tree>,
            _: crate::graph_support::RustGlobNamespace,
            _: &str,
        ) -> GlobFrontierAnswer {
            match region {
                RustOpaqueRegion::Glob { path, .. }
                    if path.first().is_some_and(|p| p.as_ref() == "super") =>
                {
                    self.carrier
                }
                _ => self.other,
            }
        }
        fn conditional_import<'tree>(
            &mut self,
            _: &ProjectFile,
            _: &RustOpaqueRegion<'tree>,
            _: &str,
        ) -> Result<Option<FacadeCarrierEvidence>, Stop> {
            Ok(Some(FacadeCarrierEvidence::Agreed(FacadeExternalImport {
                module: "crate".into(),
                file: "src/lib.rs".into(),
                visible_name: "bail".into(),
                written_path: vec!["anyhow".into(), "bail".into()],
                declaration_start: 0,
                declaration_end: usize::MAX,
                projection: [0; 32],
            })))
        }
    }

    fn check(
        source: &str,
        carrier: GlobFrontierAnswer,
        other: GlobFrontierAnswer,
    ) -> Result<FacadeCarrier, Outcome> {
        let tree = crate::test_helpers::parse_rust(source);
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::from(source)),
            tree,
            brokk_bifrost_core::text_utils::compute_line_starts(source),
            LanguageDialect::Standard(Language::Rust),
            PreparedSourceOrigin::Disk,
        );
        let caches = RustLexicalCaches::new(&RetentionBudget::retain_nothing());
        let scope = RustPlainScope::new(&prepared, &caches);
        let offset = source.find("bail!()").unwrap();
        let node = prepared
            .tree()
            .root_node()
            .descendant_for_byte_range(offset, offset + 4)
            .unwrap();
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("tmp/project"),
            "src/lib.rs",
        );
        let site = RustRootBindingSite {
            file: &file,
            plain_scope: &scope,
            site: RustRootBindingSiteKind::Node(node),
            root: "bail",
            namespace: RustFrontierNamespace::Macro,
            edition: Some(RustEdition::E2021),
            crate_root: RustCrateRootStatus::Root,
        };
        facade_carrier(
            &site,
            &mut Frontier { carrier, other },
            &mut Vec::new(),
            &mut 1_000_000,
            &brokk_bifrost_core::CancellationToken::new(),
        )
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16287: lexical macro competitors can silently change the facade binding"
    )]
    fn carrier_cross_checks_and_scoped_competitors() {
        use GlobFrontierAnswer::{ClosedAbsent, External, Present};
        let base = "use anyhow::bail; mod child { use super::*; fn f() { bail!(); } }";
        assert_eq!(check(base, External, ClosedAbsent).unwrap().path, ["super"]);
        assert!(check(base, ClosedAbsent, ClosedAbsent).is_err());
        let duplicate =
            "use anyhow::bail; mod child { use super::*; use super::*; fn f() { bail!(); } }";
        assert!(check(duplicate, External, ClosedAbsent).is_ok());
        let competing =
            "use anyhow::bail; mod child { use super::*; fn f() { use other::*; bail!(); } }";
        assert!(check(competing, External, ClosedAbsent).is_ok());
        assert!(check(competing, External, Present).is_err());
        let explicit =
            "use anyhow::bail; mod child { use super::*; fn f() { use other::bail; bail!(); } }";
        assert!(check(explicit, External, ClosedAbsent).is_err());
        let textual = "use anyhow::bail; mod child { use super::*; fn f() { macro_rules! bail {() => {}} bail!(); } }";
        assert!(check(textual, External, ClosedAbsent).is_err());
        let parent_macro_use = "#[macro_use] mod macros { macro_rules! bail { () => {} } } use anyhow::bail; mod child { use super::*; fn f() { bail!(); } }";
        assert!(matches!(
            check(parent_macro_use, External, ClosedAbsent),
            Err(Outcome::Refused(Refusal::Shadowed))
        ));
        let attributed =
            "use anyhow::bail; mod child { use super::*; #[rewrite] fn f() { bail!(); } }";
        assert!(check(attributed, External, ClosedAbsent).is_err());
        // An earlier expansion may define a textual `bail` that Rust picks
        // before the super glob.
        for expansion in [
            "use anyhow::bail; mod child { use super::*; fn f() { shadow!(); bail!(); } }",
            "use anyhow::bail; mod child { use super::*; shadow!(); fn f() { bail!(); } }",
        ] {
            assert!(matches!(
                check(expansion, External, ClosedAbsent),
                Err(Outcome::Refused(Refusal::GlobMayBindRoot))
            ));
        }
        // Later expansions can generate imports that apply to the whole scope.
        for expansion in [
            "use anyhow::bail; mod child { use super::*; fn f() { bail!(); shadow!(); } }",
            "use anyhow::bail; mod child { use super::*; fn f() { bail!(); } shadow!(); }",
            "use anyhow::bail; mod child { use super::*; #[derive(Custom)] struct S; fn f() { bail!(); } }",
            "use anyhow::bail; mod child { use super::*; #[derive(Debug)] struct S; fn f() { bail!(); } }",
        ] {
            assert!(matches!(
                check(expansion, External, ClosedAbsent),
                Err(Outcome::Refused(Refusal::GlobMayBindRoot))
            ));
        }
        for cfg in [
            "use anyhow::bail; #[cfg(test)] mod child { use super::*; fn f() { bail!(); } }",
            "use anyhow::bail; mod child { use super::*; #[cfg(test)] fn f() { bail!(); } }",
        ] {
            assert!(matches!(
                check(cfg, External, ClosedAbsent),
                Err(Outcome::Refused(Refusal::CfgUnproved))
            ));
        }
    }

    #[test]
    fn parent_binding_preserves_grouped_alias_target() {
        let source =
            "use anyhow::{bail as b, ensure}; mod child { use super::*; fn f() { b!(); } }";
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::from(source)),
            crate::test_helpers::parse_rust(source),
            brokk_bifrost_core::text_utils::compute_line_starts(source),
            LanguageDialect::Standard(Language::Rust),
            PreparedSourceOrigin::Disk,
        );
        let caches = RustLexicalCaches::new(&RetentionBudget::retain_nothing());
        let scope = RustPlainScope::new(&prepared, &caches);
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("tmp/project"),
            "src/lib.rs",
        );
        let site = RustRootBindingSite {
            file: &file,
            plain_scope: &scope,
            site: RustRootBindingSiteKind::ModuleLevel {
                module: prepared.tree().root_node(),
                before: None,
            },
            root: "b",
            namespace: RustFrontierNamespace::Macro,
            edition: Some(RustEdition::E2021),
            crate_root: RustCrateRootStatus::Root,
        };
        let binding = facade_parent_import(
            &site,
            &mut 1_000_000,
            &brokk_bifrost_core::CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(
            (binding.root.as_str(), binding.member.as_str()),
            ("anyhow", "bail")
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16287: a local type item rebinds an external import root"
    )]
    fn parent_root_distinguishes_external_and_local_type_bindings() {
        fn check_root(source: &str) -> Result<FacadeParentRoot, Outcome> {
            let prepared = PreparedSyntaxTree::new(
                PreparedSyntaxSource::Exact(Arc::from(source)),
                crate::test_helpers::parse_rust(source),
                brokk_bifrost_core::text_utils::compute_line_starts(source),
                LanguageDialect::Standard(Language::Rust),
                PreparedSourceOrigin::Disk,
            );
            let caches = RustLexicalCaches::new(&RetentionBudget::retain_nothing());
            let scope = RustPlainScope::new(&prepared, &caches);
            let file = ProjectFile::new(
                brokk_bifrost_core::test_support::absolute_test_root("tmp/project"),
                "src/lib.rs",
            );
            let site = RustRootBindingSite {
                file: &file,
                plain_scope: &scope,
                site: RustRootBindingSiteKind::ModuleLevel {
                    module: prepared.tree().root_node(),
                    before: None,
                },
                root: "anyhow",
                namespace: RustFrontierNamespace::Type,
                edition: Some(RustEdition::E2021),
                crate_root: RustCrateRootStatus::Root,
            };
            facade_parent_root(
                &site,
                &mut Frontier {
                    carrier: GlobFrontierAnswer::External,
                    other: GlobFrontierAnswer::ClosedAbsent,
                },
                &mut Vec::new(),
                &mut 1_000_000,
                &brokk_bifrost_core::CancellationToken::new(),
            )
        }
        assert!(
            !check_root("use anyhow::bail;")
                .unwrap()
                .needs_namespace_fact
        );
        assert!(
            check_root("use anyhow::{anyhow, bail};")
                .unwrap()
                .needs_namespace_fact
        );
        let derived = check_root("#[derive(Debug, Clone)] struct S; use anyhow::bail;").unwrap();
        assert_eq!(derived.derive_names, ["Debug", "Clone"]);
        for source in [
            "#[derive(Debug,)] struct S; use anyhow::bail;",
            "#[derive(\n Debug,\n Clone,\n)] struct S; use anyhow::bail;",
            "#[derive(Debug,)] #[derive(Clone,)] struct S; use anyhow::bail;",
        ] {
            assert!(check_root(source).is_ok(), "{source}");
        }
        for source in [
            "#[derive(Debug,, Clone)] struct S; use anyhow::bail;",
            "#[derive(,Debug)] struct S; use anyhow::bail;",
            "#[derive(Debug,,)] struct S; use anyhow::bail;",
            "#[derive()] struct S; use anyhow::bail;",
            "#[derive(Debug)] #[derive(Clone,,)] struct S; use anyhow::bail;",
        ] {
            assert!(check_root(source).is_err(), "{source}");
        }

        assert!(
            check_root("use other::Debug; #[derive(Debug)] struct S; use anyhow::bail;").is_err()
        );
        assert!(check_root("#[derive(Custom)] struct S; use anyhow::bail;").is_err());
        assert!(
            check_root("#[cfg_attr(feature = \"x\", derive(Debug))] struct S; use anyhow::bail;")
                .is_err()
        );
        let qualified =
            check_root("#[derive(core::fmt::Debug)] struct S; use anyhow::bail;").unwrap();
        assert_eq!(qualified.derive_roots.len(), 1);
        assert_eq!(qualified.derive_roots[0].0, "core");
        assert!(check_root("#[rewrite] struct S; use anyhow::bail;").is_err());
        assert!(matches!(
            check_root("mod anyhow {} use anyhow::bail;"),
            Err(Outcome::Refused(Refusal::Shadowed))
        ));
    }

    #[test]
    fn facade_multiple_derive_attributes_are_processed_once_and_bounded() {
        let source =
            "#[derive(Debug,)] #[derive(Clone, core::fmt::Debug)] struct S; use anyhow::bail;";
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::from(source)),
            crate::test_helpers::parse_rust(source),
            brokk_bifrost_core::text_utils::compute_line_starts(source),
            LanguageDialect::Standard(Language::Rust),
            PreparedSourceOrigin::Disk,
        );
        let caches = RustLexicalCaches::new(&RetentionBudget::retain_nothing());
        let scope = RustPlainScope::new(&prepared, &caches);
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("tmp/project"),
            "src/lib.rs",
        );
        let site = RustRootBindingSite {
            file: &file,
            plain_scope: &scope,
            site: RustRootBindingSiteKind::ModuleLevel {
                module: prepared.tree().root_node(),
                before: None,
            },
            root: "anyhow",
            namespace: RustFrontierNamespace::Type,
            edition: Some(RustEdition::E2021),
            crate_root: RustCrateRootStatus::Root,
        };
        let cancellation = brokk_bifrost_core::CancellationToken::new();
        let run = |work: &mut usize| {
            facade_parent_root(
                &site,
                &mut Frontier {
                    carrier: GlobFrontierAnswer::External,
                    other: GlobFrontierAnswer::ClosedAbsent,
                },
                &mut Vec::new(),
                work,
                &cancellation,
            )
        };
        let mut remaining = 1_000_000;
        let result = run(&mut remaining).unwrap();
        assert_eq!(result.derive_names, ["Debug", "Clone"]);
        assert_eq!(result.derive_roots.len(), 1);
        assert_eq!(result.derive_roots[0].0, "core");
        let consumed = 1_000_000 - remaining;
        assert!(consumed > 0);
        assert_eq!(
            run(&mut (consumed - 1)),
            Err(Outcome::Stopped(Stop::Budget))
        );
    }

    #[test]
    fn facade_identity_compares_resolved_package_and_path_not_edge_owner() {
        use crate::cargo_lock_identity::{CargoLockAssociationKey, CargoLockChecksum};
        use crate::selected_context::RustCargoDependencyKind;
        let package = LockedPackageInstance {
            key: CargoLockAssociationKey {
                owner_manifest: "a/Cargo.toml".into(),
                owner_manifest_oid: git2::Oid::zero(),
                dependency_key: "anyhow".into(),
                dependency_kind: RustCargoDependencyKind::Normal,
                target_predicate: None,
            },
            lock_path: "Cargo.lock".into(),
            lock_oid: git2::Oid::zero(),
            dependency_reference: "anyhow".into(),
            name: "anyhow".into(),
            version: "1.0".into(),
            source_kind: SourceKind::CratesIo,
            source: Some("registry+index".into()),
            checksum: CargoLockChecksum::Sha256("abc".into()),
        };
        let baseline = (package, "anyhow".to_owned(), "bail".to_owned());
        let mut other = baseline.clone();
        other.0.key.owner_manifest = "b/Cargo.toml".into();
        other.0.key.owner_manifest_oid = git2::Oid::from_bytes(&[1; 20]).unwrap();
        other.0.key.dependency_kind = RustCargoDependencyKind::Build;
        other.0.dependency_reference = "another edge".into();
        assert!(same_facade_identity(&baseline, &other));
        macro_rules! differs {
            ($change:expr) => {{
                let mut changed = other.clone();
                ($change)(&mut changed);
                assert!(!same_facade_identity(&baseline, &changed));
            }};
        }
        differs!(
            |v: &mut (LockedPackageInstance, String, String)| v.0.lock_path = "other.lock".into()
        );
        differs!(
            |v: &mut (LockedPackageInstance, String, String)| v.0.lock_oid =
                git2::Oid::from_bytes(&[2; 20]).unwrap()
        );
        differs!(|v: &mut (LockedPackageInstance, String, String)| v.0.name = "other".into());
        differs!(|v: &mut (LockedPackageInstance, String, String)| v.0.version = "2".into());
        differs!(|v: &mut (LockedPackageInstance, String, String)| v.0.source = None);
        differs!(
            |v: &mut (LockedPackageInstance, String, String)| v.0.checksum =
                CargoLockChecksum::Missing
        );
        differs!(|v: &mut (LockedPackageInstance, String, String)| v.1 = "alias".into());
        differs!(|v: &mut (LockedPackageInstance, String, String)| v.2 = "ensure".into());
    }

    #[test]
    fn parent_glob_scan_charges_non_import_children() {
        let source = "struct A; struct B; struct C;";
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::from(source)),
            crate::test_helpers::parse_rust(source),
            brokk_bifrost_core::text_utils::compute_line_starts(source),
            LanguageDialect::Standard(Language::Rust),
            PreparedSourceOrigin::Disk,
        );
        let caches = RustLexicalCaches::new(&RetentionBudget::retain_nothing());
        let scope = RustPlainScope::new(&prepared, &caches);
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("tmp/project"),
            "src/lib.rs",
        );
        let site = RustRootBindingSite {
            file: &file,
            plain_scope: &scope,
            site: RustRootBindingSiteKind::ModuleLevel {
                module: prepared.tree().root_node(),
                before: None,
            },
            root: "anyhow",
            namespace: RustFrontierNamespace::Type,
            edition: Some(RustEdition::E2021),
            crate_root: RustCrateRootStatus::Root,
        };
        let cancellation = brokk_bifrost_core::CancellationToken::new();
        assert_eq!(
            facade_parent_has_glob(&site, &mut 2, &cancellation),
            Err(Outcome::Stopped(Stop::Budget))
        );
        assert_eq!(
            facade_parent_has_glob(&site, &mut 3, &cancellation),
            Ok(false)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#16287: a parent glob may bind the written import root")]
    fn parent_globs_query_the_written_type_root() {
        struct Recorder(Vec<(crate::graph_support::RustGlobNamespace, String)>);
        impl GlobFrontier for Recorder {
            fn query<'tree>(
                &mut self,
                _: &ProjectFile,
                _: &RustOpaqueRegion<'tree>,
                ns: crate::graph_support::RustGlobNamespace,
                name: &str,
            ) -> GlobFrontierAnswer {
                self.0.push((ns, name.to_owned()));
                GlobFrontierAnswer::ClosedAbsent
            }
        }
        let source = "use ext_alias::bail; use first::*; use second::*;";
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::from(source)),
            crate::test_helpers::parse_rust(source),
            brokk_bifrost_core::text_utils::compute_line_starts(source),
            LanguageDialect::Standard(Language::Rust),
            PreparedSourceOrigin::Disk,
        );
        let caches = RustLexicalCaches::new(&RetentionBudget::retain_nothing());
        let scope = RustPlainScope::new(&prepared, &caches);
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("tmp/project"),
            "src/lib.rs",
        );
        let site = RustRootBindingSite {
            file: &file,
            plain_scope: &scope,
            site: RustRootBindingSiteKind::ModuleLevel {
                module: prepared.tree().root_node(),
                before: None,
            },
            root: "ext_alias",
            namespace: RustFrontierNamespace::Type,
            edition: Some(RustEdition::E2021),
            crate_root: RustCrateRootStatus::Root,
        };
        let mut frontier = Recorder(Vec::new());
        facade_parent_globs(
            &site,
            &mut frontier,
            &mut 1_000_000,
            &brokk_bifrost_core::CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(
            frontier.0,
            vec![
                (
                    crate::graph_support::RustGlobNamespace::Type,
                    "ext_alias".to_owned()
                );
                2
            ]
        );
    }
}
