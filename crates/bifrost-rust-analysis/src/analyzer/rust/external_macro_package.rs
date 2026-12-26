//! Uncached measurement of selected manifest and lock evidence.
use super::{RustAnalyzer, route_kinds};
use brokk_bifrost_analysis::analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::semantic_model::{
    DependencyEvidence, DependencyEvidenceGapKind, DependencyEvidenceKind,
};
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_rust::external_macro_identity::{
    GraphFailure, GraphFailureKind, GraphQuestion, Read, Refusal, SourceKind, Stop,
};
use brokk_bifrost_rust::unit_externs::{
    RustDependencyExternInput, RustExternNameCompleteness, rust_dependency_extern_name,
};
use brokk_bifrost_semantic::analyzer::semantic::derivation::{Demanded, UnavailableCause};

#[cfg(test)]
static CONDITIONAL_QUERY_CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
static CONDITIONAL_QUERY_NANOS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
static CONDITIONAL_QUERY_SQL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(test)]
#[derive(Eq, Hash, PartialEq)]
struct FacadeRootCheckKey {
    parent_path: String,
    parent_module: String,
    root: String,
    unit_keys: Vec<[u8; 32]>,
}

#[cfg(test)]
struct SelectedGlobFrontier<'a, 'input> {
    analyzer: &'a RustAnalyzer,
    operation: &'a dyn brokk_bifrost_analysis::analyzer::operation::RustSelectedOperation<'input>,
    claims: &'a [MeasurementMacroClaim],
    root_checks: std::collections::HashMap<
        FacadeRootCheckKey,
        (
            bool,
            brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
        ),
    >,
}

#[cfg(test)]
struct MeasurementMacroClaim {
    lock_path: std::path::PathBuf,
    lock_oid: git2::Oid,
    package_name: String,
    version: String,
    source: Option<String>,
    checksum: brokk_bifrost_rust::cargo_lock_identity::CargoLockChecksum,
    path: Vec<String>,
}

#[cfg(test)]
fn facade_units(
    analyzer: &RustAnalyzer,
    file: &ProjectFile,
    wanted: Option<&[u8; 32]>,
) -> Result<Vec<brokk_bifrost_rust::external_macro_identity::FacadeUnit>, Stop> {
    use brokk_bifrost_rust::external_macro_identity::FacadeUnit;
    use brokk_bifrost_rust::prelude::RustEdition;
    let cancellation = analyzer.active_query_cancellation().unwrap_or_default();
    let host = analyzer.inner.derivations().ok_or(Stop::Provider)?;
    let snapshot = analyzer
        .inner
        .selected_workspace_snapshots()
        .get("rust")
        .cloned()
        .ok_or(Stop::Provider)?;
    let relative = brokk_bifrost_core::path_utils::workspace_relative_slash_path(file.rel_path());
    let answer =
        analyzer.with_rust_route_inventory_cancellable(snapshot, &cancellation, |inventory| {
            let units =
                match host.demand::<route_kinds::RustFileUnits>(analyzer, inventory, &relative) {
                    Demanded::Available {
                        value,
                        complete: true,
                        ..
                    } => value,
                    Demanded::Available { .. } => return Ok(None),
                    Demanded::Unavailable(cause) => return Err(cause),
                };
            // An empty membership set does not establish that this is an
            // available source file. Preserve the provider refusal in that case.
            if units.is_empty() {
                return Ok(None);
            }
            let mut result = Vec::new();
            for unit in units.iter() {
                if wanted.is_some_and(|key| key != unit.key()) {
                    continue;
                }
                let fragment =
                    match host.demand::<route_kinds::RustUnitRoutes>(analyzer, inventory, unit) {
                        Demanded::Available {
                            value,
                            complete: true,
                            ..
                        } => value,
                        Demanded::Available { .. } => return Ok(None),
                        Demanded::Unavailable(cause) => return Err(cause),
                    };
                let Some((root, active)) = fragment.index.owner_placement(file) else {
                    return Ok(None);
                };
                if !active && root != file {
                    return Ok(None);
                }
                let mut editions = fragment
                    .rows
                    .iter()
                    .filter(|row| row.unit_key == *unit.key())
                    .map(|row| row.edition.as_str())
                    .collect::<Vec<_>>();
                editions.sort_unstable();
                editions.dedup();
                let [edition] = editions.as_slice() else {
                    return Ok(None);
                };
                let Some(edition) = RustEdition::from_crate_row(edition) else {
                    return Ok(None);
                };
                if edition == RustEdition::E2015 {
                    return Ok(None);
                }
                let mut packages = fragment
                    .rows
                    .iter()
                    .filter(|row| row.unit_key == *unit.key())
                    .filter_map(|row| row.root_package.clone())
                    .collect::<Vec<_>>();
                packages.sort();
                packages.dedup();
                let [root_package] = packages.as_slice() else {
                    return Ok(None);
                };
                let placements = match fragment.inactive.placements.get(file) {
                    Some(placements) => placements.clone(),
                    None if root == file => vec![(
                        "crate".to_owned(),
                        brokk_bifrost_rust::cargo_routes::RustPlacementState::Active,
                    )],
                    None => return Ok(None),
                };
                result.push(FacadeUnit {
                    key: *unit.key(),
                    root: root.clone(),
                    root_package: root_package.clone(),
                    edition,
                    routes: fragment.index.clone(),
                    placements,
                });
            }
            Ok(Some(result))
        });
    match answer {
        Ok(Some(units)) => Ok(units),
        Err(UnavailableCause::Cancelled) => Err(Stop::Cancelled),
        _ => Err(Stop::Provider),
    }
}

#[cfg(test)]
fn selected_external_import(
    analyzer: &RustAnalyzer,
    operation: &dyn brokk_bifrost_analysis::analyzer::operation::RustSelectedOperation<'_>,
    file: &str,
    start: usize,
    segments: &[String],
    namespace: brokk_bifrost_rust::graph_support::RustGlobNamespace,
    name: &str,
) -> Result<brokk_bifrost_resolution::inventory::RustGlobExternalImportEvidence, Stop> {
    // Every facade conditional demand is counted, for the Macro carrier and
    // the Type-root noncontradiction query alike, including demands that stop
    // on budget, cancellation or provider failure. Only complete evidence
    // reports its SQL statement count.
    use std::sync::atomic::Ordering;
    let started = std::time::Instant::now();
    let result = selected_external_import_uncounted(
        analyzer, operation, file, start, segments, namespace, name,
    );
    CONDITIONAL_QUERY_CALLS.fetch_add(1, Ordering::Relaxed);
    CONDITIONAL_QUERY_NANOS.fetch_add(
        started.elapsed().as_nanos().min(u64::MAX as u128) as u64,
        Ordering::Relaxed,
    );
    if let Ok(evidence) = &result {
        CONDITIONAL_QUERY_SQL.fetch_add(evidence.sql_statements, Ordering::Relaxed);
    }
    result
}

#[cfg(test)]
fn selected_external_import_uncounted(
    analyzer: &RustAnalyzer,
    operation: &dyn brokk_bifrost_analysis::analyzer::operation::RustSelectedOperation<'_>,
    file: &str,
    start: usize,
    segments: &[String],
    namespace: brokk_bifrost_rust::graph_support::RustGlobNamespace,
    name: &str,
) -> Result<brokk_bifrost_resolution::inventory::RustGlobExternalImportEvidence, Stop> {
    use brokk_bifrost_analysis::analyzer::i_analyzer::{QueryReadReceipt, capture_query_reads};
    use brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause;
    let host = analyzer.inner.derivations().ok_or(Stop::Provider)?;
    let key =
        route_kinds::RustGlobExternalImport::key(file.to_owned(), start, segments, namespace, name);
    let ((result, receipt), reads) = capture_query_reads(analyzer, || {
        QueryReadReceipt::capture(analyzer, || {
            match host.demand_in_operation::<route_kinds::RustGlobExternalImport>(
                analyzer, operation, &key,
            ) {
                Demanded::Available { value, .. } if value.evidence.stopped => Err(Stop::Budget),
                Demanded::Available {
                    value,
                    complete: true,
                    ..
                } => Ok(value.evidence.clone()),
                Demanded::Unavailable(UnavailableCause::Cancelled) => Err(Stop::Cancelled),
                _ => Err(Stop::Provider),
            }
        })
    });
    // A refusal is as dependent on the question as an affirmative answer.
    receipt.replay(analyzer);
    if let Some(cause) = receipt
        .incomplete_reasons()
        .iter()
        .find_map(|reason| reason.execution_cause())
    {
        return Err(match cause {
            DerivationExecutionCause::Cancelled => Stop::Cancelled,
            DerivationExecutionCause::Budget => Stop::Budget,
            DerivationExecutionCause::Snapshot => Stop::RouteUnavailable,
            DerivationExecutionCause::Provider => Stop::Provider,
        });
    }
    if analyzer
        .active_query_cancellation()
        .is_some_and(|token| token.is_cancelled())
    {
        return Err(Stop::Cancelled);
    }
    if reads.budget_dependences() != 0 {
        return Err(Stop::Budget);
    }
    if reads.execution_dependences() != 0 {
        return Err(Stop::Provider);
    }
    let evidence = result?;
    if evidence.stopped {
        return Err(Stop::Budget);
    }
    Ok(evidence)
}

#[cfg(test)]
impl brokk_bifrost_rust::external_macro_identity::GlobFrontier for SelectedGlobFrontier<'_, '_> {
    fn query<'tree>(
        &mut self,
        file: &ProjectFile,
        region: &brokk_bifrost_rust::std_path_frontier::RustOpaqueRegion<'tree>,
        namespace: brokk_bifrost_rust::graph_support::RustGlobNamespace,
        name: &str,
    ) -> brokk_bifrost_rust::external_macro_identity::GlobFrontierAnswer {
        use brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause;
        use brokk_bifrost_rust::external_macro_identity::GlobFrontierAnswer as Answer;
        use brokk_bifrost_rust::graph_support::RustGlobNameAbsence;
        use brokk_bifrost_rust::std_path_frontier::RustOpaqueRegion;

        let RustOpaqueRegion::Glob {
            declaration,
            path,
            leading_absolute,
        } = region
        else {
            return Answer::Incomplete;
        };
        if *leading_absolute {
            return Answer::Incomplete;
        }
        let segments = path.iter().map(ToString::to_string).collect::<Vec<_>>();
        let name = brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(name);
        // TODO(#16858): use QueryReadReceipt::has_execution_dependence.
        let ((answer, cause), reads) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(
                self.analyzer,
                || {
                    let proof = super::std_types::selected_glob_name_absence(
                        self.analyzer,
                        self.operation,
                        file,
                        declaration.start_byte(),
                        &segments,
                        namespace,
                        name,
                    );
                    let cause = proof
                        .receipt
                        .incomplete_reasons()
                        .iter()
                        .find_map(|reason| reason.execution_cause());
                    proof.receipt.replay(self.analyzer);
                    (proof.answer, cause)
                },
            );
        if reads.execution_dependences() != 0 || cause.is_some() {
            return Answer::Stopped(cause.unwrap_or(DerivationExecutionCause::Provider));
        }
        match answer {
            RustGlobNameAbsence::ClosedAbsent => Answer::ClosedAbsent,
            RustGlobNameAbsence::Present => Answer::Present,
            RustGlobNameAbsence::Incomplete => Answer::Incomplete,
            RustGlobNameAbsence::ExternalGlobInventoryUnavailable
            | RustGlobNameAbsence::SelectedGlobRouteMissing => Answer::External,
        }
    }

    fn conditional_import<'tree>(
        &mut self,
        file: &ProjectFile,
        region: &brokk_bifrost_rust::std_path_frontier::RustOpaqueRegion<'tree>,
        name: &str,
    ) -> Result<Option<brokk_bifrost_rust::external_macro_identity::FacadeCarrierEvidence>, Stop>
    {
        use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
        use brokk_bifrost_rust::external_macro_identity::{
            FacadeCarrierEvidence, FacadeExternalImport,
        };
        use brokk_bifrost_rust::std_path_frontier::RustOpaqueRegion;
        let RustOpaqueRegion::Glob {
            declaration,
            path,
            leading_absolute: false,
        } = region
        else {
            return Ok(None);
        };
        let path = path.iter().map(ToString::to_string).collect::<Vec<_>>();
        let relative =
            brokk_bifrost_core::path_utils::workspace_relative_slash_path(file.rel_path());
        let _frame = self
            .analyzer
            .retained_operation_read_frame(self.operation)
            .map_err(|_| Stop::Provider)?;
        let inventory = self.operation.inventory();
        // Use E2a's selected-content authority: Main's summary is valid only
        // for the same configuration and unchanged inputs in this glob closure.
        use brokk_bifrost_resolution::language_support::StoreLanguageSupport;
        let changed = inventory
            .selected_content_comparisons(&[], &|_| true)
            .map_err(|_| Stop::Provider)?
            .into_iter()
            .filter(|input| !input.unchanged())
            .collect::<Vec<_>>();
        if changed.iter().any(|input| {
            input.path.as_deref().is_none_or(|path| {
                super::RustSupport.is_configuration_input_path(std::path::Path::new(path))
            })
        }) {
            return Ok(None);
        }
        let overlaid = changed
            .into_iter()
            .filter_map(|input| input.path)
            .collect::<Vec<_>>();
        if !overlaid.is_empty()
            && inventory
                .rust_local_glob_closure_reads_paths(&relative, &overlaid)
                .map_err(|_| Stop::Provider)?
        {
            return Ok(None);
        }
        let evidence = selected_external_import(
            self.analyzer,
            self.operation,
            &relative,
            declaration.start_byte(),
            &path,
            brokk_bifrost_rust::graph_support::RustGlobNamespace::Macro,
            brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(name),
        )?;
        if evidence
            .consulted_files
            .iter()
            .any(|path| overlaid.iter().any(|other| other == path))
        {
            return Ok(None);
        }
        let Some(leaf) = evidence.leaf else {
            let Some(parent) = evidence.undetermined else {
                return Ok(None);
            };
            if overlaid.iter().any(|path| path == &parent.file) {
                return Ok(None);
            }
            let mut projection = CanonicalHasher::new(b"bifrost-rust-facade-undetermined:v1");
            projection.value(parent.module.as_bytes());
            projection.value(parent.file.as_bytes());
            projection.sequence("paths", &parent.published_paths, |hash, path| {
                hash.sequence("path", path, |hash, part| hash.value(part.as_bytes()));
            });
            return Ok(Some(FacadeCarrierEvidence::Undetermined {
                module: parent.module,
                file: parent.file,
                published_paths: parent.published_paths,
                projection: projection.finish(),
            }));
        };
        if overlaid.iter().any(|path| path == &leaf.file) {
            return Ok(None);
        }
        // Bind the identity-bearing leaf fields into the route's evidence;
        // the selected question separately owns its registered projection.
        let mut projection = CanonicalHasher::new(b"bifrost-rust-facade-import:v1");
        projection.value(leaf.module.as_bytes());
        projection.value(leaf.file.as_bytes());
        projection.value(leaf.visible_name.as_bytes());
        projection.sequence("path", &leaf.written_path, |hash, part| {
            hash.value(part.as_bytes())
        });
        projection.value(&leaf.declaration_start.to_le_bytes());
        projection.value(&leaf.declaration_end.to_le_bytes());
        for position in [leaf.target_start, leaf.target_end] {
            match position {
                Some(value) => {
                    projection.value(&[1]);
                    projection.value(&(value as u64).to_le_bytes());
                }
                None => projection.value(&[0]),
            }
        }
        let projection = projection.finish();
        Ok(Some(FacadeCarrierEvidence::Agreed(FacadeExternalImport {
            module: leaf.module,
            file: leaf.file,
            visible_name: leaf.visible_name,
            written_path: leaf.written_path,
            declaration_start: leaf.declaration_start,
            declaration_end: leaf.declaration_end,
            projection,
        })))
    }
}

#[cfg(test)]
impl brokk_bifrost_rust::external_macro_identity::FacadeProvider for SelectedGlobFrontier<'_, '_> {
    fn root_noncontradiction(
        &mut self,
        site_file: &ProjectFile,
        carriers: &[(usize, Vec<String>)],
        parent_file: &ProjectFile,
        parent_module: &str,
        root: &str,
        units: &[[u8; 32]],
    ) -> Result<bool, Stop> {
        use brokk_bifrost_rust::graph_support::RustGlobNamespace;
        let mut unit_keys = units.to_vec();
        unit_keys.sort();
        unit_keys.dedup();
        let parent_path =
            brokk_bifrost_core::path_utils::workspace_relative_slash_path(parent_file.rel_path());
        let site_path =
            brokk_bifrost_core::path_utils::workspace_relative_slash_path(site_file.rel_path());
        let cache_key = FacadeRootCheckKey {
            parent_path: parent_path.clone(),
            parent_module: parent_module.to_owned(),
            root: root.to_owned(),
            unit_keys,
        };
        if let Some((answer, receipt)) = self.root_checks.get(&cache_key) {
            receipt.replay(self.analyzer);
            return Ok(*answer);
        }
        let analyzer = self.analyzer;
        let ((result, receipt), reads) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(analyzer, || {
                brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture(
                    analyzer,
                    || {
                        let _frame = analyzer
                            .retained_operation_read_frame(self.operation)
                            .map_err(|_| Stop::Provider)?;
                        let inventory = self.operation.inventory();
                        use brokk_bifrost_resolution::language_support::StoreLanguageSupport;
                        let changed = inventory
                            .selected_content_comparisons(&[], &|_| true)
                            .map_err(|_| Stop::Provider)?
                            .into_iter()
                            .filter(|input| !input.unchanged())
                            .collect::<Vec<_>>();
                        if changed.iter().any(|input| {
                            input.path.as_deref().is_none_or(|path| {
                                super::RustSupport
                                    .is_configuration_input_path(std::path::Path::new(path))
                            })
                        }) {
                            return Err(Stop::Provider);
                        }
                        let overlaid = changed
                            .into_iter()
                            .filter_map(|input| input.path)
                            .collect::<Vec<_>>();
                        if !overlaid.is_empty()
                            && inventory
                                .rust_local_glob_closure_reads_paths(&site_path, &overlaid)
                                .map_err(|_| Stop::Provider)?
                        {
                            return Err(Stop::Provider);
                        }
                        let mut noncontradictory = true;
                        for (start, path) in carriers {
                            let evidence = selected_external_import(
                                self.analyzer,
                                self.operation,
                                &site_path,
                                *start,
                                path,
                                RustGlobNamespace::Type,
                                root,
                            )?;
                            if evidence
                                .consulted_files
                                .iter()
                                .any(|path| overlaid.iter().any(|other| other == path))
                            {
                                return Err(Stop::Provider);
                            }
                            let Some(answer) = evidence.root else {
                                return Err(Stop::Provider);
                            };
                            if answer.module != parent_module || answer.file != parent_path {
                                return Ok(false);
                            }
                            // Conservatively refuse every published type endpoint;
                            // an equal-to-dependency endpoint needs a dedicated control.
                            noncontradictory &= !answer.has_endpoints;
                        }
                        Ok(noncontradictory)
                    },
                )
            });
        receipt.replay(analyzer);
        if let Some(cause) = receipt
            .incomplete_reasons()
            .iter()
            .find_map(|reason| reason.execution_cause())
        {
            use brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause;
            return Err(match cause {
                DerivationExecutionCause::Cancelled => Stop::Cancelled,
                DerivationExecutionCause::Budget => Stop::Budget,
                DerivationExecutionCause::Snapshot => Stop::RouteUnavailable,
                DerivationExecutionCause::Provider => Stop::Provider,
            });
        }
        if reads.execution_dependences() != 0 {
            return Err(
                if self
                    .analyzer
                    .active_query_cancellation()
                    .is_some_and(|cancellation| cancellation.is_cancelled())
                {
                    Stop::Cancelled
                } else if reads.budget_dependences() != 0 {
                    Stop::Budget
                } else {
                    Stop::Provider
                },
            );
        }
        if let Ok(answer) = result {
            self.root_checks.insert(cache_key, (answer, receipt));
        }
        result
    }
    fn parent_units(
        &mut self,
        file: &ProjectFile,
    ) -> Result<Vec<([u8; 32], brokk_bifrost_rust::prelude::RustEdition)>, Stop> {
        Ok(facade_units(self.analyzer, file, None)?
            .into_iter()
            .map(|unit| (unit.key, unit.edition))
            .collect())
    }
    // TODO(E2b-1): replace this measurement-only injected claim with the
    // selected catalog claim for the exact locked package and macro path.
    fn macro_claim(
        &mut self,
        package: &brokk_bifrost_rust::external_macro_identity::LockedPackageInstance,
        path: &[String],
    ) -> bool {
        self.claims.iter().any(|claim| {
            claim.lock_path == package.lock_path
                && claim.lock_oid == package.lock_oid
                && claim.package_name == package.name
                && claim.version == package.version
                && claim.source == package.source
                && claim.checksum == package.checksum
                && claim.path == path
        })
    }

    fn dependency(
        &mut self,
        file: &ProjectFile,
        unit: &[u8; 32],
        root: &str,
        member: &str,
    ) -> Result<GraphQuestion, GraphFailure> {
        detect_unbound_facade(
            self.analyzer,
            dependency_for_unit(self.analyzer, file, root, Some(unit))?,
            member,
        )
    }

    fn placements(
        &mut self,
        unit: &[u8; 32],
        file: &ProjectFile,
    ) -> Result<Vec<(String, brokk_bifrost_rust::cargo_routes::RustPlacementState)>, Stop> {
        // The route may name a file belonging only to a different selected
        // unit. A complete unit set proves this unit has no placement there.
        Ok(facade_units(self.analyzer, file, Some(unit))?
            .into_iter()
            .find(|candidate| &candidate.key == unit)
            .map(|candidate| candidate.placements)
            .unwrap_or_default())
    }
}

fn condition<'a>(row: &'a DependencyEvidence, name: &str) -> Option<&'a str> {
    row.conditions
        .iter()
        .find(|item| item.kind == name)
        .map(|item| item.value.as_str())
}

/// Classify the effective Cargo source. Crates.io content additionally needs
/// a valid lock checksum; source replacement is assumed to verify that checksum.
fn classify_source(source_id: Option<&str>) -> SourceKind {
    match source_id {
        Some("registry+https://github.com/rust-lang/crates.io-index") => SourceKind::CratesIo,
        Some(value)
            if value.starts_with("registry+")
                || value.starts_with("sparse+")
                || value.starts_with("registry-name:") =>
        {
            SourceKind::AlternativeRegistry
        }
        Some(value) if value.starts_with("git+") => SourceKind::Git,
        Some(value) if value.starts_with("path:") => SourceKind::Path,
        None => SourceKind::Path,
        Some(_) => SourceKind::Unknown,
    }
}

fn declaration_extern_name(
    workspace: &brokk_bifrost_rust::selected_context::RustTargetConfigurationWorkspace,
    row: &DependencyEvidence,
) -> Option<brokk_bifrost_rust::unit_externs::RustDependencyExternName> {
    let mount = workspace.manifests().get(&row.build_file)?;
    let alias = condition(row, "cargo.alias")?;
    let fact = mount.facts.dependencies.iter().find(|fact| {
        fact.manifest_name == alias
            && Some(match fact.kind {
                brokk_bifrost_rust::selected_context::RustCargoDependencyKind::Normal => "normal",
                brokk_bifrost_rust::selected_context::RustCargoDependencyKind::Development => "dev",
                brokk_bifrost_rust::selected_context::RustCargoDependencyKind::Build => "build",
            }) == condition(row, "cargo.dependency_kind")
            && fact.target_predicate.as_deref() == condition(row, "cargo.target_condition")
    })?;
    if fact.workspace_inherited && condition(row, "cargo.inherited_from").is_none() {
        return None;
    }
    let raw = fact.source_value(mount.document());
    let (effective, _) = brokk_bifrost_rust::cargo_routes::cargo_dependency_value(
        std::path::Path::new(""),
        row.build_file.parent()?,
        mount.document(),
        alias,
        raw,
        workspace.cargo_manifests(),
    )?;
    let library = condition(row, "cargo.path_candidate")
        .and_then(|path| workspace.manifests().get(std::path::Path::new(path)))
        .and_then(|manifest| manifest.facts.package.as_ref());
    Some(rust_dependency_extern_name(&RustDependencyExternInput {
        key: alias,
        package_name: &row.package,
        renamed: effective.get("package").is_some(),
        // Inheritance was resolved above, including an inherited rename.
        workspace_inherited: false,
        source_kind: classify_source(row.source.as_deref()),
        manifest_library_name: library.map(|package| package.library_name.as_str()),
        manifest_library_explicit: library
            .is_some_and(|package| package.automatic_targets.library_explicit),
        recorded_library_name: None,
        resolved_extern_name: None,
    }))
}

pub(super) fn dependency(
    analyzer: &RustAnalyzer,
    file: &ProjectFile,
    exposed: &str,
) -> Result<GraphQuestion, GraphFailure> {
    dependency_for_unit(analyzer, file, exposed, None)
}

// A summary's development capability describes whether a target supports test
// builds; it does not identify the selected compilation profile. An ordinary
// lib/bin unit therefore cannot prove a dev edge, but must not discard one
// that could compete with a normal edge in a test compilation either.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DevelopmentEdge {
    Applicable,
    Conditional,
    Inapplicable,
}

fn development_edge_applicability(
    target_kind: &str,
    development_capable: bool,
    selected_unit: bool,
) -> DevelopmentEdge {
    if !selected_unit {
        return if development_capable {
            DevelopmentEdge::Applicable
        } else {
            DevelopmentEdge::Inapplicable
        };
    }
    match target_kind {
        "lib" | "bin" => DevelopmentEdge::Conditional,
        "example" | "test" | "bench" if development_capable => DevelopmentEdge::Applicable,
        "example" | "test" | "bench" => DevelopmentEdge::Conditional,
        _ => DevelopmentEdge::Inapplicable,
    }
}

fn dependency_for_unit(
    analyzer: &RustAnalyzer,
    file: &ProjectFile,
    exposed: &str,
    selected_unit: Option<&[u8; 32]>,
) -> Result<GraphQuestion, GraphFailure> {
    let mut reads = Vec::new();
    let failure = |outcome, reads| GraphFailure { outcome, reads };
    let cancellation = analyzer.active_query_cancellation().unwrap_or_default();
    if cancellation.is_cancelled() {
        return Err(failure(GraphFailureKind::Stopped(Stop::Cancelled), reads));
    }
    let Some(host) = analyzer.inner.derivations() else {
        return Err(failure(GraphFailureKind::Stopped(Stop::Provider), reads));
    };
    let Some(snapshot) = analyzer
        .inner
        .selected_workspace_snapshots()
        .get("rust")
        .cloned()
    else {
        return Err(failure(GraphFailureKind::Stopped(Stop::Provider), reads));
    };
    reads.push(Read::Snapshot(format!("{snapshot:?}")));
    let relative = brokk_bifrost_core::path_utils::workspace_relative_slash_path(file.rel_path());
    let selected = analyzer.with_rust_route_inventory_cancellable(
        snapshot.clone(),
        &cancellation,
        |inventory| {
            let units =
                match host.demand::<route_kinds::RustFileUnits>(analyzer, inventory, &relative) {
                    Demanded::Available {
                        value,
                        complete: true,
                        ..
                    } => value,
                    Demanded::Available { .. } => return Ok(None),
                    Demanded::Unavailable(cause) => return Err(cause),
                };
            let mut selected = Vec::new();
            for unit in units.iter() {
                if selected_unit.is_some_and(|wanted| unit.key() != wanted) {
                    continue;
                }
                if cancellation.is_cancelled() {
                    return Err(UnavailableCause::Cancelled);
                }
                let rows = inventory
                    .rust_summary_cargo_route_rows_for_unit(&snapshot, unit.key())
                    .map_err(|_| UnavailableCause::StoreFailure)?;
                let mut contexts = rows
                    .iter()
                    .filter_map(|row| {
                        row.manifest_rel_path.as_ref().map(|manifest| {
                            (
                                manifest.clone(),
                                row.target_kind.clone(),
                                row.development_capable,
                            )
                        })
                    })
                    .collect::<Vec<_>>();
                contexts.sort();
                contexts.dedup();
                if contexts.is_empty() {
                    return Ok(None);
                }
                selected.push((format!("{:02x?}", unit.key()), contexts));
            }
            selected.sort();
            let inputs = inventory
                .rust_configuration_inputs(&snapshot)
                .map_err(|_| UnavailableCause::StoreFailure)?;
            let unavailable = inventory
                .rust_unavailable_configuration_inputs(&snapshot)
                .map_err(|error| {
                    if error.is_cancelled() || cancellation.is_cancelled() {
                        UnavailableCause::Cancelled
                    } else {
                        UnavailableCause::StoreFailure
                    }
                })?;
            Ok(Some((selected, inputs, unavailable)))
        },
    );
    let (selected, inputs, mut unavailable) = match selected {
        Ok(Some((selected, inputs, unavailable))) if !selected.is_empty() => {
            (selected, inputs, unavailable)
        }
        Err(UnavailableCause::Cancelled) => {
            return Err(failure(GraphFailureKind::Stopped(Stop::Cancelled), reads));
        }
        _ => return Err(failure(GraphFailureKind::Stopped(Stop::Provider), reads)),
    };
    reads.push(Read::FileUnits(format!("{selected:?}")));
    reads.push(Read::Graph(format!(
        "{:?}",
        inputs
            .iter()
            .map(|(path, oid, _)| (path, oid))
            .collect::<Vec<_>>()
    )));
    if !unavailable.is_empty() {
        unavailable.sort();
        reads.push(Read::Graph(format!(
            "{:?}",
            unavailable
                .iter()
                .map(|entry| (&entry.rel_path, entry.cause.as_str()))
                .collect::<Vec<_>>()
        )));
        if cancellation.is_cancelled() {
            return Err(failure(GraphFailureKind::Stopped(Stop::Cancelled), reads));
        }
        if unavailable.iter().any(|entry| {
            super::file_dependency_evidence::cargo_input(std::path::Path::new(&entry.rel_path))
        }) {
            return Err(failure(
                GraphFailureKind::Stopped(Stop::RouteUnavailable),
                reads,
            ));
        }
    }
    let mut check = || {
        if cancellation.is_cancelled() {
            Err("cancelled".to_owned())
        } else {
            Ok(())
        }
    };
    let expected_manifests = inputs
        .iter()
        .filter(|(path, _, _)| {
            std::path::Path::new(path)
                .file_name()
                .is_some_and(|name| name == "Cargo.toml")
        })
        .count();
    let manifests =
        match super::configuration_kinds::selected_manifests_with_check(&inputs, &mut check) {
            Ok((manifests, failed_workspace_manifests))
                if failed_workspace_manifests.is_empty()
                    && manifests.len() == expected_manifests
                    && manifests.iter().all(|manifest| {
                        inputs.iter().any(|(path, oid, _)| {
                            std::path::Path::new(path) == manifest.relative_path.as_path()
                                && oid == &manifest.content_oid.to_string()
                        })
                    }) =>
            {
                manifests
            }
            _ if cancellation.is_cancelled() => {
                return Err(failure(GraphFailureKind::Stopped(Stop::Cancelled), reads));
            }
            _ => {
                return Err(failure(
                    GraphFailureKind::Stopped(Stop::RouteUnavailable),
                    reads,
                ));
            }
        };
    let workspace =
        match brokk_bifrost_rust::selected_context::RustTargetConfigurationWorkspace::new_with_check(
            manifests, &mut check,
        ) {
            Ok(workspace) => workspace,
            Err(_) if cancellation.is_cancelled() => {
                return Err(failure(GraphFailureKind::Stopped(Stop::Cancelled), reads));
            }
            Err(_) => {
                return Err(failure(
                    GraphFailureKind::Stopped(Stop::RouteUnavailable),
                    reads,
                ));
            }
        };
    // A manifest that failed workspace-dependency validation has already made
    // this route inventory incomplete above, so the measurement consumes no
    // per-manifest failure attribution: catalog construction stays
    // all-or-nothing instead of measuring unaffected packages.
    let catalog =
        match super::file_dependency_evidence::SelectedCargoLockCatalog::from_selected_inputs(
            &inputs,
            &workspace,
            &Default::default(),
            &mut check,
        ) {
            Ok(catalog) => catalog,
            Err(_) if cancellation.is_cancelled() => {
                return Err(failure(GraphFailureKind::Stopped(Stop::Cancelled), reads));
            }
            Err(_) => return Err(failure(GraphFailureKind::Stopped(Stop::Provider), reads)),
        };
    let evidence = match analyzer.dependency_file_evidence() {
        Ok(evidence) => evidence,
        Err(_) if cancellation.is_cancelled() => {
            return Err(failure(GraphFailureKind::Stopped(Stop::Cancelled), reads));
        }
        Err(_) => return Err(failure(GraphFailureKind::Stopped(Stop::Provider), reads)),
    };
    if evidence
        .gaps
        .iter()
        .any(|gap| gap.kind == DependencyEvidenceGapKind::Cancelled)
    {
        return Err(failure(GraphFailureKind::Stopped(Stop::Cancelled), reads));
    }
    if evidence
        .gaps
        .iter()
        .any(|gap| gap.kind == DependencyEvidenceGapKind::Limit)
    {
        return Err(failure(GraphFailureKind::Stopped(Stop::Budget), reads));
    }
    if evidence
        .gaps
        .iter()
        .any(|gap| gap.build_file.as_os_str().is_empty())
    {
        return Err(failure(GraphFailureKind::Stopped(Stop::Provider), reads));
    }
    let mut candidates = Vec::new();
    let mut gated = false;
    for (_, contexts) in &selected {
        for (manifest, target_kind, development_capable) in contexts {
            if cancellation.is_cancelled() {
                return Err(failure(GraphFailureKind::Stopped(Stop::Cancelled), reads));
            }
            reads.push(Read::Manifest(manifest.clone()));
            for gap in evidence
                .gaps
                .iter()
                .filter(|gap| gap.build_file == std::path::Path::new(manifest))
            {
                let outcome = match gap.kind {
                    DependencyEvidenceGapKind::Unresolved => continue,
                    DependencyEvidenceGapKind::Missing => {
                        GraphFailureKind::Refused(Refusal::MissingLock)
                    }
                    DependencyEvidenceGapKind::Conflict => {
                        GraphFailureKind::Refused(Refusal::Ambiguous)
                    }
                    _ => GraphFailureKind::Stopped(Stop::Provider),
                };
                return Err(failure(outcome, reads));
            }
            let declarations = evidence
                .rows
                .iter()
                .filter(|row| {
                    row.kind == DependencyEvidenceKind::Declared
                        && row.build_file == std::path::Path::new(manifest)
                })
                .filter_map(|row| {
                    let applicability = match condition(row, "cargo.dependency_kind") {
                        Some("normal") if target_kind != "build" => DevelopmentEdge::Applicable,
                        Some("build") if target_kind == "build" => DevelopmentEdge::Applicable,
                        Some("dev") | Some("development") => development_edge_applicability(
                            target_kind,
                            *development_capable,
                            selected_unit.is_some(),
                        ),
                        _ => DevelopmentEdge::Inapplicable,
                    };
                    (applicability != DevelopmentEdge::Inapplicable).then_some((row, applicability))
                });
            let mut matching = Vec::new();
            for (declaration, applicability) in declarations {
                if cancellation.is_cancelled() {
                    return Err(failure(GraphFailureKind::Stopped(Stop::Cancelled), reads));
                }
                let Some(name) = declaration_extern_name(&workspace, declaration) else {
                    return Err(failure(GraphFailureKind::Stopped(Stop::Provider), reads));
                };
                reads.push(Read::Graph(format!(
                    "extern-name {}: {name:?}",
                    declaration.package
                )));
                if matches!(name.completeness, RustExternNameCompleteness::Unknown(_)) {
                    return Err(failure(
                        GraphFailureKind::Refused(Refusal::Ambiguous),
                        reads,
                    ));
                }
                if name.name == exposed {
                    matching.push((declaration, applicability));
                }
            }
            let declarations = matching;
            reads.push(Read::Graph(format!(
                "{:?}",
                declarations.iter().map(|(row, _)| row).collect::<Vec<_>>()
            )));
            if declarations.is_empty() {
                return Err(failure(
                    GraphFailureKind::Refused(Refusal::MissingEdge),
                    reads,
                ));
            }
            let mut has_definite_edge = false;
            for (declaration, applicability) in declarations {
                if cancellation.is_cancelled() {
                    return Err(failure(GraphFailureKind::Stopped(Stop::Cancelled), reads));
                }
                let Some(association) = condition(declaration, "cargo.lock_association") else {
                    return Err(failure(GraphFailureKind::Stopped(Stop::Provider), reads));
                };
                if association != "exact" {
                    let reason = if association == "ambiguous" {
                        Refusal::Ambiguous
                    } else {
                        Refusal::MissingEdge
                    };
                    return Err(failure(GraphFailureKind::Refused(reason), reads));
                }
                let Some(candidate) = condition(declaration, "cargo.lock_candidate") else {
                    return Err(failure(GraphFailureKind::Stopped(Stop::Provider), reads));
                };
                let locked = evidence
                    .rows
                    .iter()
                    .filter(|row| {
                        row.kind == DependencyEvidenceKind::Locked
                            && row.declared_by.is_none()
                            && row.locator.as_deref() == Some(candidate)
                    })
                    .collect::<Vec<_>>();
                let [locked] = locked.as_slice() else {
                    return Err(failure(GraphFailureKind::Stopped(Stop::Provider), reads));
                };
                reads.push(Read::Lock(format!("{locked:?}")));
                if evidence
                    .gaps
                    .iter()
                    .any(|gap| gap.build_file == locked.build_file)
                {
                    return Err(failure(GraphFailureKind::Stopped(Stop::Provider), reads));
                }
                let source_kind = classify_source(locked.source.as_deref());
                if source_kind != SourceKind::CratesIo {
                    return Err(failure(
                        GraphFailureKind::Refused(Refusal::UnsupportedSource(source_kind)),
                        reads,
                    ));
                }
                let instance = match catalog.external_package(
                    &workspace,
                    declaration,
                    locked,
                    source_kind,
                    &mut check,
                ) {
                    Ok(Some(instance)) => instance,
                    _ if cancellation.is_cancelled() => {
                        return Err(failure(GraphFailureKind::Stopped(Stop::Cancelled), reads));
                    }
                    _ => return Err(failure(GraphFailureKind::Stopped(Stop::Provider), reads)),
                };
                if !matches!(
                    &instance.checksum,
                    brokk_bifrost_rust::cargo_lock_identity::CargoLockChecksum::Sha256(_)
                ) {
                    return Err(failure(
                        GraphFailureKind::Refused(Refusal::MissingLock),
                        reads,
                    ));
                }
                let edge_gated = condition(declaration, "cargo.target_condition").is_some()
                    || condition(declaration, "cargo.optional") != Some("false");
                // Direct E2a keeps its existing all-edges gate. For a facade,
                // gated edges can corroborate a definite edge but cannot prove
                // availability, even when their target kind is applicable.
                gated |= selected_unit.is_none() && edge_gated;
                let applicability = if selected_unit.is_some() && edge_gated {
                    DevelopmentEdge::Conditional
                } else {
                    applicability
                };
                has_definite_edge |= applicability == DevelopmentEdge::Applicable;
                candidates.push((instance, applicability));
            }
            // Each selected unit context must itself guarantee availability.
            // A conditional dev edge may corroborate that package but cannot
            // make a dev-only dependency available to an ordinary unit.
            if !has_definite_edge {
                return Err(failure(
                    GraphFailureKind::Refused(Refusal::CfgUnproved),
                    reads,
                ));
            }
        }
    }
    candidates.sort_by(|(a, _), (b, _)| {
        (&a.lock_path, &a.lock_oid, &a.name, &a.version, &a.source).cmp(&(
            &b.lock_path,
            &b.lock_oid,
            &b.name,
            &b.version,
            &b.source,
        ))
    });
    // Keep the returned association from a definite edge. Edge owner, kind,
    // and features are not part of the resolved locked package identity.
    let Some((package, _)) = candidates
        .iter()
        .find(|(_, applicability)| *applicability == DevelopmentEdge::Applicable)
    else {
        return Err(failure(
            GraphFailureKind::Refused(Refusal::CfgUnproved),
            reads,
        ));
    };
    let same_package = |other: &brokk_bifrost_rust::cargo_lock_identity::CargoLockedPackage| {
        package.lock_path == other.lock_path
            && package.lock_oid == other.lock_oid
            && package.name == other.name
            && package.version == other.version
            && package.source == other.source
            && package.checksum == other.checksum
    };
    if candidates.iter().any(|(other, applicability)| {
        *applicability == DevelopmentEdge::Applicable && !same_package(other)
    }) {
        return Err(failure(
            GraphFailureKind::Refused(Refusal::Ambiguous),
            reads,
        ));
    }
    if candidates.iter().any(|(other, _)| !same_package(other)) {
        return Err(failure(
            GraphFailureKind::Refused(Refusal::CfgUnproved),
            reads,
        ));
    }
    if gated {
        return Err(failure(
            GraphFailureKind::Refused(Refusal::CfgUnproved),
            reads,
        ));
    }
    Ok(GraphQuestion {
        package: package.clone(),
        reads,
    })
}

/// A rustdoc route can reveal a facade, but Cargo.lock alone does not bind
/// that route's crate spelling to the facade's selected dependency edge.
pub(super) fn detect_unbound_facade(
    analyzer: &RustAnalyzer,
    mut answer: GraphQuestion,
    member: &str,
) -> Result<GraphQuestion, GraphFailure> {
    use brokk_bifrost_analysis::analyzer::semantic_model::RustExternalReexport;
    let Some(snapshot) = analyzer.active_semantic_model_snapshot() else {
        answer
            .reads
            .push(Read::Snapshot("models unavailable".into()));
        return Ok(answer);
    };
    answer
        .reads
        .push(Read::Snapshot(format!("{:?}", snapshot.input_identity())));
    let package = &answer.package;
    let has_route = snapshot.active_models().shards().iter().any(|shard| {
        if shard.manifest.language != "rust" {
            return false;
        }
        std::iter::once(&shard.matched_evidence)
            .chain(&shard.matching_evidence)
            .any(|evidence| {
                let Some(coordinate) = &evidence.package else {
                    return false;
                };
                let Some(module) = &evidence.module else {
                    return false;
                };
                if coordinate.name != package.name
                    || coordinate
                        .version
                        .as_ref()
                        .map(ToString::to_string)
                        .as_deref()
                        != Some(package.version.as_str())
                {
                    return false;
                }
                let full = format!("{}::{member}", module.name);
                shard
                    .manifest
                    .rust_external_reexports
                    .iter()
                    .any(|route| match route {
                        RustExternalReexport::ExplicitUse { facade_path, .. }
                        | RustExternalReexport::InlinedItem { facade_path, .. } => {
                            facade_path == &full
                        }
                        RustExternalReexport::GlobUse {
                            facade_module_path, ..
                        } => facade_module_path == &module.name,
                    })
            })
    });
    if has_route {
        return Err(GraphFailure {
            outcome: GraphFailureKind::Refused(Refusal::FacadeEdgeUnbound),
            reads: answer.reads,
        });
    }
    Ok(answer)
}

/// Each attempt has its own capture. Its keys describe inputs, but do not
/// authorize admission or turn an overlay read into a reusable receipt.
#[cfg(test)]
#[derive(Debug)]
pub(super) enum LegacyComparison {
    Agree,
    Disagree { legacy: String, candidate: String },
    Unavailable,
}

#[cfg(test)]
pub(super) fn measure(
    analyzer: &RustAnalyzer,
    walks: &brokk_bifrost_rust::usage_walks::RustUsageWalks<'_>,
    file: &ProjectFile,
    invocation: tree_sitter::Node<'_>,
    scope: &brokk_bifrost_rust::macro_matcher::RustMacroSourceScope<'_>,
) -> (
    brokk_bifrost_rust::external_macro_identity::Measurement,
    Option<LegacyComparison>,
) {
    measure_with_namespace_facts(analyzer, walks, file, invocation, scope, &[])
}

#[cfg(test)]
fn measure_with_namespace_facts(
    analyzer: &RustAnalyzer,
    walks: &brokk_bifrost_rust::usage_walks::RustUsageWalks<'_>,
    file: &ProjectFile,
    invocation: tree_sitter::Node<'_>,
    scope: &brokk_bifrost_rust::macro_matcher::RustMacroSourceScope<'_>,
    facts: &[brokk_bifrost_rust::external_macro_identity::NamespaceFact],
) -> (
    brokk_bifrost_rust::external_macro_identity::Measurement,
    Option<LegacyComparison>,
) {
    measure_with_claims(analyzer, walks, file, invocation, scope, facts, &[])
}

#[cfg(test)]
fn measure_with_claims(
    analyzer: &RustAnalyzer,
    walks: &brokk_bifrost_rust::usage_walks::RustUsageWalks<'_>,
    file: &ProjectFile,
    invocation: tree_sitter::Node<'_>,
    scope: &brokk_bifrost_rust::macro_matcher::RustMacroSourceScope<'_>,
    facts: &[brokk_bifrost_rust::external_macro_identity::NamespaceFact],
    claims: &[MeasurementMacroClaim],
) -> (
    brokk_bifrost_rust::external_macro_identity::Measurement,
    Option<LegacyComparison>,
) {
    let (mut measurement, ledger) =
        brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(analyzer, || {
            use brokk_bifrost_rust::external_macro_identity::{Measurement, Outcome};
            let mut baseline =
                brokk_bifrost_rust::external_macro_identity::resolve_qualified_with_namespace_facts(
                    analyzer, walks, file, invocation, scope, facts,
                );
            let baseline_class = match &baseline.outcome {
                // Same export predicate as the procedure coverage arm check.
                Outcome::PackageProven {
                    package,
                    exported_path,
                    ..
                } if package.name == "anyhow"
                    && matches!(
                        exported_path.as_slice(),
                        [member] if matches!(member.as_str(), "anyhow" | "bail" | "ensure")
                    ) =>
                {
                    "anyhow"
                }
                Outcome::Refused(Refusal::FacadeEdgeUnbound) => "facade",
                Outcome::Refused(Refusal::GlobMayBindRoot) => "glob",
                _ => "other",
            };
            baseline
                .reads
                .push(Read::Diagnostic(format!("baseline:{baseline_class}")));
            if !matches!(
                baseline.outcome,
                Outcome::Refused(
                    Refusal::FacadeEdgeUnbound | Refusal::Ambiguous | Refusal::BareImportMissing
                )
            ) {
                return baseline;
            }
            if !invocation
                .child_by_field_name("macro")
                .and_then(brokk_bifrost_rust::graph_support::rust_path_segments)
                .is_some_and(|segments| segments.len() == 1)
            {
                return baseline;
            }
            let cancellation = analyzer.active_query_cancellation().unwrap_or_default();
            let attempt = super::native_graph::with_rust_graph_operation(
                analyzer,
                &cancellation,
                |operation| {
                    let _frame = analyzer.retained_operation_read_frame(&*operation)?;
                    let units = match facade_units(analyzer, file, None) {
                        Ok(units) => units,
                        Err(stop) => {
                            return Ok(Measurement {
                                outcome: Outcome::Stopped(stop),
                                reads: Vec::new(),
                            });
                        }
                    };
                    let facade_walks = match brokk_bifrost_rust::usage_walks::RustUsageWalks::new(
                        analyzer,
                        walks.token(),
                    ) {
                        Ok(walks) => walks,
                        Err(_) => {
                            return Ok(Measurement {
                                outcome: Outcome::Stopped(Stop::Provider),
                                reads: Vec::new(),
                            });
                        }
                    };
                    let mut frontier = SelectedGlobFrontier {
                        analyzer,
                        operation: &*operation,
                        claims,
                        root_checks: Default::default(),
                    };
                    let mut answer = brokk_bifrost_rust::external_macro_identity::resolve_facade(
                        analyzer,
                        &facade_walks,
                        brokk_bifrost_rust::external_macro_identity::FacadeSite {
                            file,
                            invocation,
                        },
                        &units,
                        &mut frontier,
                        facts,
                        &cancellation,
                    );
                    if !facade_walks.has_closed_reads() {
                        answer.outcome = Outcome::Stopped(Stop::Provider);
                    }
                    Ok(answer)
                },
            );
            let mut facade = match attempt {
                Ok(Ok(facade)) => facade,
                _ if cancellation.is_cancelled() => Measurement {
                    outcome: Outcome::Stopped(Stop::Cancelled),
                    reads: Vec::new(),
                },
                _ => Measurement {
                    outcome: Outcome::Stopped(Stop::Provider),
                    reads: Vec::new(),
                },
            };
            if matches!(
                baseline.outcome,
                Outcome::Refused(Refusal::Ambiguous | Refusal::BareImportMissing)
            ) && matches!(facade.outcome, Outcome::Refused(_))
                && facade
                .reads
                .iter()
                .any(|read| matches!(read, Read::Diagnostic(note) if matches!(note.as_str(), "facade-no-carrier" | "facade-not-applicable:direct-import")))
            {
                baseline.reads.extend(facade.reads);
                return baseline;
            }
            facade.reads.splice(0..0, baseline.reads);
            facade
        });
    let mut keys = ledger
        .keys()
        .iter()
        .map(|key| format!("{key:?}"))
        .collect::<Vec<_>>();
    keys.sort();
    measurement
        .reads
        .extend(keys.into_iter().map(Read::SourceFact));
    if ledger.budget_dependences() != 0 {
        measurement.outcome =
            brokk_bifrost_rust::external_macro_identity::Outcome::Stopped(Stop::Budget);
    } else if analyzer
        .active_query_cancellation()
        .is_some_and(|token| token.is_cancelled())
    {
        measurement.outcome =
            brokk_bifrost_rust::external_macro_identity::Outcome::Stopped(Stop::Cancelled);
    } else if ledger.execution_dependences() != 0 {
        measurement.outcome =
            brokk_bifrost_rust::external_macro_identity::Outcome::Stopped(Stop::Provider);
    }
    let comparison = match &measurement.outcome {
        brokk_bifrost_rust::external_macro_identity::Outcome::PackageProven {
            package,
            dependency_name,
            ..
        } => Some(
            match analyzer.selected_dependency_package(file, dependency_name) {
                Ok(legacy) if legacy == package.name => LegacyComparison::Agree,
                Ok(legacy) => LegacyComparison::Disagree {
                    legacy,
                    candidate: package.name.clone(),
                },
                Err(_) => LegacyComparison::Unavailable,
            },
        ),
        _ => None,
    };
    (measurement, comparison)
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
    use brokk_bifrost_core::analyzer::query_token::QueryScope;
    use brokk_bifrost_rust::external_macro_identity::Outcome;
    use brokk_bifrost_rust::graph_support::with_usage_read_frame;
    use brokk_bifrost_rust::macro_matcher::RustMacroSourceScope;
    use brokk_bifrost_rust::usage_walks::RustUsageWalks;
    use brokk_bifrost_test_macros::hardwon;
    use std::collections::BTreeMap;

    fn fixture_measure(
        manifest: &str,
        lock: &str,
        source: &str,
    ) -> (
        brokk_bifrost_rust::external_macro_identity::Measurement,
        brokk_bifrost_rust::external_macro_identity::Measurement,
    ) {
        fixture_measure_files(
            &[
                ("Cargo.toml", manifest),
                ("Cargo.lock", lock),
                ("src/lib.rs", source),
            ],
            "src/lib.rs",
            source,
        )
    }

    fn fixture_measure_files(
        files: &[(&str, &str)],
        source_path: &str,
        source: &str,
    ) -> (
        brokk_bifrost_rust::external_macro_identity::Measurement,
        brokk_bifrost_rust::external_macro_identity::Measurement,
    ) {
        fixture_measure_files_with_snapshot(files, source_path, source, None)
    }

    fn fixture_measure_files_with_snapshot(
        files: &[(&str, &str)],
        source_path: &str,
        source: &str,
        snapshot: Option<
            std::sync::Arc<
                brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
            >,
        >,
    ) -> (
        brokk_bifrost_rust::external_macro_identity::Measurement,
        brokk_bifrost_rust::external_macro_identity::Measurement,
    ) {
        fixture_measure_files_with_facts(files, source_path, source, snapshot, &[])
    }

    fn fixture_measure_files_with_facts(
        files: &[(&str, &str)],
        source_path: &str,
        source: &str,
        snapshot: Option<
            std::sync::Arc<
                brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
            >,
        >,
        facts: &[brokk_bifrost_rust::external_macro_identity::NamespaceFact],
    ) -> (
        brokk_bifrost_rust::external_macro_identity::Measurement,
        brokk_bifrost_rust::external_macro_identity::Measurement,
    ) {
        fixture_measure_files_with_claims(files, source_path, source, snapshot, facts, &[])
    }

    fn fixture_measure_files_with_claims(
        files: &[(&str, &str)],
        source_path: &str,
        source: &str,
        snapshot: Option<
            std::sync::Arc<
                brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
            >,
        >,
        facts: &[brokk_bifrost_rust::external_macro_identity::NamespaceFact],
        claims: &[MeasurementMacroClaim],
    ) -> (
        brokk_bifrost_rust::external_macro_identity::Measurement,
        brokk_bifrost_rust::external_macro_identity::Measurement,
    ) {
        let (_fixture, analyzer) = super::super::test_support::certified_project(files);
        let file = super::super::test_support::exact_analyzed_file(&analyzer, source_path);
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut pending = vec![tree.root_node()];
        let invocation = loop {
            let node = pending.pop().expect("macro invocation fixture");
            if node.kind() == "macro_invocation" {
                break node;
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        };
        let scope = crate::analyzer::rust::test_support::model_scope(&analyzer, snapshot);
        with_usage_read_frame(&analyzer, || {
            let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
            let macro_scope = RustMacroSourceScope {
                byte: invocation.start_byte(),
                leading_absolute: false,
                fragments: &[],
                source,
            };
            let first = measure_with_claims(
                &analyzer,
                &walks,
                &file,
                invocation,
                &macro_scope,
                facts,
                claims,
            )
            .0;
            let second = measure_with_claims(
                &analyzer,
                &walks,
                &file,
                invocation,
                &macro_scope,
                facts,
                claims,
            )
            .0;
            (first, second)
        })
    }

    fn fixture_macro_claim(lock: &str, name: &str) -> MeasurementMacroClaim {
        MeasurementMacroClaim {
            lock_path: "Cargo.lock".into(),
            lock_oid: git2::Oid::hash_object(git2::ObjectType::Blob, lock.as_bytes()).unwrap(),
            package_name: "widget".into(),
            version: "1.2.3".into(),
            source: Some("registry+https://github.com/rust-lang/crates.io-index".into()),
            checksum: brokk_bifrost_rust::cargo_lock_identity::CargoLockChecksum::Sha256(
                "ab".repeat(32),
            ),
            path: vec![name.into()],
        }
    }

    fn lock(checksum: Option<&str>) -> String {
        let checksum = checksum
            .map(|checksum| format!("checksum = \"{checksum}\"\n"))
            .unwrap_or_default();
        format!(
            "version = 4\n[[package]]\nname = \"consumer\"\nversion = \"0.1.0\"\ndependencies = [\"widget\"]\n[[package]]\nname = \"widget\"\nversion = \"1.2.3\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n{checksum}"
        )
    }

    #[test]
    fn source_classification_never_equates_alternative_registry_with_crates_io() {
        assert_eq!(
            classify_source(Some(
                "registry+https://github.com/rust-lang/crates.io-index"
            )),
            SourceKind::CratesIo
        );
        assert_eq!(
            classify_source(Some("registry+https://example.invalid/index")),
            SourceKind::AlternativeRegistry
        );
        assert_eq!(
            classify_source(Some("sparse+https://example.invalid/index/")),
            SourceKind::AlternativeRegistry
        );
        assert_eq!(
            classify_source(Some("git+https://example.invalid/repo#rev")),
            SourceKind::Git
        );
        assert_eq!(classify_source(None), SourceKind::Path);
    }

    #[test]
    fn standard_and_local_invocations_are_not_sent_to_external_resolution() {
        let source = "macro_rules! locally { () => {} } fn f() { println!(\"ok\"); locally!(); }";
        let (_fixture, analyzer) = super::super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", source),
        ]);
        let file = super::super::test_support::exact_analyzed_file(&analyzer, "src/lib.rs");
        let standard = crate::test_support::standard_macro_identity_at(
            &analyzer,
            &file,
            source,
            source.find("println!").unwrap(),
        );
        assert_eq!(non_external_category(&standard), Some("standard"));
        let local = crate::test_support::standard_macro_identity_at(
            &analyzer,
            &file,
            source,
            source.find("locally!()").unwrap(),
        );
        assert!(
            matches!(
                non_external_category(&local),
                Some("local_or_shadowed" | "source_definition")
            ),
            "{local:?}"
        );
    }

    #[test]
    fn renamed_dependency_proves_selected_package_on_cold_and_warm_reads() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let checksum = "ab".repeat(32);
        let (cold, warm) = fixture_measure(
            manifest,
            &lock(Some(&checksum)),
            "fn f() { alias::bail!(); }\n",
        );
        assert_eq!(cold, warm);
        let Outcome::PackageProven {
            package,
            dependency_name,
            exported_path,
            ..
        } = cold.outcome
        else {
            panic!("expected a selected package: {:?}", cold.outcome);
        };
        assert_eq!(package.name, "widget");
        assert_eq!(package.version, "1.2.3");
        assert_eq!(
            package.checksum,
            brokk_bifrost_rust::cargo_lock_identity::CargoLockChecksum::Sha256(checksum)
        );
        assert_eq!(dependency_name, "alias");
        assert_eq!(exported_path, ["bail"]);
    }

    #[test]
    fn selected_library_name_exposes_competing_unrenamed_dependency() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nfoo={package='widget',version='1'}\nbar={path='bar'}\n";
        let bar = "[package]\nname='bar'\nversion='0.1.0'\n[lib]\nname='foo'\n";
        let locked = format!(
            "version=4\n[[package]]\nname='consumer'\nversion='0.1.0'\ndependencies=['widget','bar']\n[[package]]\nname='bar'\nversion='0.1.0'\n[[package]]\nname='widget'\nversion='1.2.3'\nsource='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{}'\n",
            "ab".repeat(32)
        );
        let source = "fn f() { foo::bail!(); }\n";
        let (answer, _) = fixture_measure_files(
            &[
                ("Cargo.toml", manifest),
                ("Cargo.lock", &locked),
                ("bar/Cargo.toml", bar),
                ("bar/src/lib.rs", ""),
                ("src/lib.rs", source),
            ],
            "src/lib.rs",
            source,
        );
        assert!(
            !matches!(answer.outcome, Outcome::PackageProven { .. }),
            "{:?}",
            answer.outcome
        );
    }

    #[test]
    fn unrenamed_registry_name_is_recorded_as_assumed() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nwidget='1'\n";
        let (answer, _) = fixture_measure(
            manifest,
            &lock(Some(&"ab".repeat(32))),
            "fn f() { widget::bail!(); }\n",
        );
        assert!(
            matches!(answer.outcome, Outcome::PackageProven { .. }),
            "{:?}",
            answer.outcome
        );
        assert!(answer.reads.iter().any(|read| matches!(read, Read::Graph(value) if value.contains("Assumed(RegistryManifestUnavailable)"))), "{:?}", answer.reads);
    }

    #[test]
    fn facade_parent_unit_uses_selected_extern_name_evidence() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nwidget='1'\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let source =
            "use widget::bail; use unknown::*; mod child { use super::*; fn f() { bail!(); } }";
        let files = [
            ("Cargo.toml", manifest),
            ("Cargo.lock", locked.as_str()),
            ("src/lib.rs", source),
        ];
        let claims = [fixture_macro_claim(&locked, "bail")];
        let (cold, warm) =
            fixture_measure_files_with_claims(&files, "src/lib.rs", source, None, &[], &claims);
        assert_eq!(cold, warm);
        assert!(
            matches!(cold.outcome, Outcome::PackageProven { .. }),
            "{cold:?}"
        );
        assert!(cold.reads.iter().any(|read| matches!(read, Read::Graph(value) if value.contains("Assumed(RegistryManifestUnavailable)"))), "{cold:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16287: facade traversal installs its selected operation read frame"
    )]
    fn facade_measurement_without_enclosing_usage_frame() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nwidget='1'\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let source =
            "use widget::bail; use unknown::*; mod child { use super::*; fn f() { bail!(); } }";
        let files = [
            ("Cargo.toml", manifest),
            ("Cargo.lock", locked.as_str()),
            ("src/lib.rs", source),
        ];
        let (_fixture, analyzer) = super::super::test_support::certified_project(&files);
        let file = super::super::test_support::exact_analyzed_file(&analyzer, "src/lib.rs");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut pending = vec![tree.root_node()];
        let invocation = loop {
            let node = pending.pop().expect("macro invocation fixture");
            if node.kind() == "macro_invocation" {
                break node;
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        };
        let scope = crate::analyzer::rust::test_support::model_scope(&analyzer, None);
        let walks = with_usage_read_frame(&analyzer, || {
            RustUsageWalks::new(&analyzer, scope.token()).unwrap()
        });
        let macro_scope = RustMacroSourceScope {
            byte: invocation.start_byte(),
            leading_absolute: false,
            fragments: &[],
            source,
        };
        let claims = [fixture_macro_claim(&locked, "bail")];
        let (answer, _) = measure_with_claims(
            &analyzer,
            &walks,
            &file,
            invocation,
            &macro_scope,
            &[],
            &claims,
        );
        assert!(
            matches!(answer.outcome, Outcome::PackageProven { .. }),
            "{answer:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16287: private parent macro imports are visible through a child glob"
    )]
    fn parent_private_macro_facade_and_lexical_refusals() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let positive = "use alias::{bail as b}; mod child { use super::*; fn f() { b!(); } }";
        let (cold, warm) = fixture_measure(manifest, &locked, positive);
        assert_eq!(cold, warm);
        assert!(
            matches!(cold.outcome, Outcome::Refused(Refusal::FacadeEdgeUnbound)),
            "{cold:?}"
        );
        assert!(
            cold.reads.iter().any(
                |read| matches!(read, Read::SourceFact(value) if value.contains("glob=External"))
            ),
            "{cold:?}"
        );
        for source in [
            "use alias::bail; mod child { use super::*; fn f() { use other::bail; bail!(); } }",
            "use alias::bail; mod child { use super::*; fn f() { macro_rules! bail {() => {}} bail!(); } }",
            "use alias::bail; mod child { use super::*; #[rewrite] fn f() { bail!(); } }",
            "use alias::bail; #[cfg(test)] mod child { use super::*; fn f() { bail!(); } }",
            "mod alias {} use alias::bail; mod child { use super::*; fn f() { bail!(); } }",
            "mod facade { pub use alias::bail; } use crate::facade::bail; mod child { use super::*; fn f() { bail!(); } }",
            "#[cfg(foo)] use alias::bail; #[cfg(not(foo))] use alias::bail; mod child { use super::*; fn f() { bail!(); } }",
            "#[rewrite] use alias::bail; mod child { use super::*; fn f() { bail!(); } }",
            "mod shadow { pub mod alias {} } use alias::bail; use shadow::*; mod child { use super::*; fn f() { bail!(); } }",
            "mod shadow { pub mod alias {} } use r#alias::bail; use shadow::*; mod child { use super::*; fn f() { bail!(); } }",
            "use alias::bail; mod other { pub use alias::bail; } mod child { use super::*; use crate::other::*; fn f() { bail!(); } }",
        ] {
            let files = [
                ("Cargo.toml", manifest),
                ("Cargo.lock", locked.as_str()),
                ("src/lib.rs", source),
            ];
            let claims = [fixture_macro_claim(&locked, "bail")];
            let (answer, _) =
                fixture_measure_files_with_claims(&files, "src/lib.rs", source, None, &[], &claims);
            assert!(
                !matches!(answer.outcome, Outcome::PackageProven { .. }),
                "{source}: {:?}",
                answer.outcome
            );
        }
    }

    #[test]
    fn parent_private_macro_facade_positive_after_provider_change() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let locked = lock(Some(&"ab".repeat(32)));
        for source in [
            "use alias::{bail as b}; mod child { use super::*; fn f() { b!(); } }",
            "use alias::bail; mod child { use super::*; fn bail() {} fn f() { bail!(); } }",
            "use alias::bail; mod child { use super::*; struct bail; fn f() { bail!(); } }",
            "use alias::bail; mod child { use super::*; fn f() { r#bail!(); } }",
            "use alias::bail; fn unused() { use alias::ensure; } mod child { use super::*; fn f() { bail!(); } }",
        ] {
            let files = [
                ("Cargo.toml", manifest),
                ("Cargo.lock", locked.as_str()),
                ("src/lib.rs", source),
            ];
            let claims = [fixture_macro_claim(&locked, "bail")];
            let (answer, _) =
                fixture_measure_files_with_claims(&files, "src/lib.rs", source, None, &[], &claims);
            assert!(
                matches!(answer.outcome, Outcome::PackageProven { .. }),
                "{source}: {answer:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#16287: a local super glob can be open because its imported macro target is external"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "Inspect the selected synthetic route and inventory"
    )]
    fn super_glob_selected_route_probe() {
        use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedMountInventoryOpenOutcome;
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let source = "use alias::{bail as b}; mod child { use super::*; fn f() { b!(); } }";
        let (_fixture, analyzer) = super::super::test_support::certified_project(&[
            ("Cargo.toml", manifest),
            ("Cargo.lock", locked.as_str()),
            ("src/lib.rs", source),
        ]);
        let file = super::super::test_support::exact_analyzed_file(&analyzer, "src/lib.rs");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let start = source.find("b!()").unwrap();
        let mut invocation = tree
            .root_node()
            .descendant_for_byte_range(start, start + 1)
            .unwrap();
        while invocation.kind() != "macro_invocation" {
            invocation = invocation.parent().unwrap();
        }
        let scope = AnalyzerQueryScope::new(&analyzer);
        with_usage_read_frame(&analyzer, || {
            let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
            let macro_scope = RustMacroSourceScope {
                byte: start,
                leading_absolute: false,
                fragments: &[],
                source,
            };
            let (answer, _) = measure(&analyzer, &walks, &file, invocation, &macro_scope);
            assert!(
                answer.reads.iter().any(
                    |read| matches!(read, Read::Diagnostic(value) if value == "facade-refusal:X1")
                ),
                "{answer:?}"
            );
            assert!(answer.reads.iter().any(|read| matches!(read, Read::SourceFact(value) if value.contains("glob=External"))), "{answer:?}");
        });
        let selected = analyzer
            .open_selected_rust_inventory(&brokk_bifrost_core::CancellationToken::new())
            .unwrap();
        let SelectedMountInventoryOpenOutcome::Ready(selected) = selected else {
            panic!("selected inventory unavailable")
        };
        let inventory =
            brokk_bifrost_analysis::analyzer::store::concrete_inventory(selected.as_ref()).unwrap();
        let conn = inventory.connection();
        let routes = conn.prepare(
            "SELECT owner.summary_id, route.module_path, target.summary_id, route.target_module_path, source.cfg_condition
             FROM main.resolution_unit_summary_members member INDEXED BY resolution_unit_summary_members_path
             CROSS JOIN selected_rust_unit_summaries owner USING(summary_id)
             CROSS JOIN temp.selected_unit_member_blobs attachment ON attachment.summary_id=member.summary_id AND attachment.member_ordinal=member.member_ordinal
             CROSS JOIN source_imports import ON import.blob_id=attachment.blob_id
             CROSS JOIN source_rust_import_targets source ON source.blob_id=import.blob_id AND source.source_import_id=import.import_id
             LEFT JOIN main.rust_resolution_unit_summary_glob_imports route ON route.summary_id=member.summary_id AND route.member_ordinal=member.member_ordinal AND route.source_import_id=import.import_id AND route.route_ordinal=source.ordinal
             LEFT JOIN selected_rust_unit_summaries target ON target.unit_key=route.target_unit_key
             WHERE member.rel_path=?1 AND import.declaration_start_byte=?2 AND import.is_wildcard=1
             AND json((SELECT json_group_array(segment ORDER BY ordinal) FROM source_import_segments WHERE blob_id=import.blob_id AND import_id=import.import_id))=json(?3)"
        ).unwrap().query_map(rusqlite::params!["src/lib.rs", source.find("use super").unwrap(), "[\"super\"]"], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Option<String>>(1)?, row.get::<_, Option<i64>>(2)?, row.get::<_, Option<String>>(3)?, row.get::<_, String>(4)?))
        }).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        assert!(!routes.is_empty(), "missing selected source import route");
        for (requester, requester_path, target, target_module, cfg) in routes {
            let requester_path = requester_path.expect("glob requester module");
            let target = target.expect("local parent target selected");
            let target_module = target_module.expect("local parent module");
            assert_eq!(requester_path, "crate::child");
            assert_eq!(target_module, "crate");
            assert_eq!(cfg, "always");
            let mut statement = conn.prepare(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::PUBLISHED_OPEN_INVENTORY).unwrap();
            let gaps = statement
                .query_map(
                    rusqlite::params![
                        target,
                        target_module,
                        "macro",
                        "b",
                        requester,
                        requester_path
                    ],
                    |row| {
                        Ok((
                            row.get::<_, Option<String>>(0)?,
                            row.get::<_, Option<String>>(1)?,
                            row.get::<_, Option<String>>(2)?,
                        ))
                    },
                )
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            eprintln!("synthetic super-glob parent inventory: {gaps:?}");
            assert!(
                !gaps.is_empty(),
                "the external answer must have an inventory blocker"
            );
        }
    }

    #[hardwon(
        "#16287: a local super glob can be open because its imported macro target is external"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "Inspect the selected synthetic route and inventory"
    )]
    fn multiple_imports_selected_route_probe(source: &str) {
        use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedMountInventoryOpenOutcome;
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\nother_ext={package='other',version='1'}\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let (_fixture, analyzer) = super::super::test_support::certified_project(&[
            ("Cargo.toml", manifest),
            ("Cargo.lock", locked.as_str()),
            ("src/lib.rs", source),
        ]);
        let selected = analyzer
            .open_selected_rust_inventory(&brokk_bifrost_core::CancellationToken::new())
            .unwrap();
        let SelectedMountInventoryOpenOutcome::Ready(selected) = selected else {
            panic!("selected inventory unavailable")
        };
        let inventory =
            brokk_bifrost_analysis::analyzer::store::concrete_inventory(selected.as_ref()).unwrap();
        let conn = inventory.connection();
        let conditional = brokk_bifrost_store::analyzer::store::AnalyzerStore::rust_glob_external_import_with_evidence(
            conn, "src/lib.rs", source.find("use super").unwrap(), &["super".to_owned()],
            brokk_bifrost_rust::graph_support::RustGlobNamespace::Macro, "bail",
        ).unwrap();
        eprintln!("CONDITIONAL {source}: {conditional:?}");
        if source.starts_with("use other_ext::*;") {
            let answer = brokk_bifrost_store::analyzer::store::AnalyzerStore::rust_local_glob_name_absence_with_evidence(
                conn,
                "src/lib.rs",
                source.find("use super").unwrap(),
                &["super".to_owned()],
                brokk_bifrost_rust::graph_support::RustGlobNamespace::Macro,
                "bail",
            ).unwrap();
            eprintln!("GLOB ALONE ANSWER: {answer:?}");
            assert_ne!(
                answer.answer,
                brokk_bifrost_rust::graph_support::RustGlobNameAbsence::ClosedAbsent
            );
        }
        let routes = conn.prepare(
            "SELECT owner.summary_id, route.module_path, target.summary_id, route.target_module_path, source.cfg_condition
             FROM main.resolution_unit_summary_members member INDEXED BY resolution_unit_summary_members_path
             CROSS JOIN selected_rust_unit_summaries owner USING(summary_id)
             CROSS JOIN temp.selected_unit_member_blobs attachment ON attachment.summary_id=member.summary_id AND attachment.member_ordinal=member.member_ordinal
             CROSS JOIN source_imports import ON import.blob_id=attachment.blob_id
             CROSS JOIN source_rust_import_targets source ON source.blob_id=import.blob_id AND source.source_import_id=import.import_id
             LEFT JOIN main.rust_resolution_unit_summary_glob_imports route ON route.summary_id=member.summary_id AND route.member_ordinal=member.member_ordinal AND route.source_import_id=import.import_id AND route.route_ordinal=source.ordinal
             LEFT JOIN selected_rust_unit_summaries target ON target.unit_key=route.target_unit_key
             WHERE member.rel_path=?1 AND import.declaration_start_byte=?2 AND import.is_wildcard=1
             AND json((SELECT json_group_array(segment ORDER BY ordinal) FROM source_import_segments WHERE blob_id=import.blob_id AND import_id=import.import_id))=json(?3)"
        ).unwrap().query_map(rusqlite::params!["src/lib.rs", source.find("use super").unwrap(), "[\"super\"]"], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Option<String>>(1)?, row.get::<_, Option<i64>>(2)?, row.get::<_, Option<String>>(3)?, row.get::<_, String>(4)?))
        }).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        assert!(!routes.is_empty(), "missing selected source import route");
        for (requester, requester_path, target, target_module, cfg) in routes {
            let requester_path = requester_path.expect("glob requester module");
            let target = target.expect("local parent target selected");
            let target_module = target_module.expect("local parent module");
            assert_eq!(requester_path, "crate::child");
            assert_eq!(target_module, "crate");
            assert_eq!(cfg, "always");
            let mut statement = conn.prepare(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::PUBLISHED_OPEN_INVENTORY).unwrap();
            let gaps = statement
                .query_map(
                    rusqlite::params![
                        target,
                        target_module,
                        "macro",
                        "bail",
                        requester,
                        requester_path
                    ],
                    |row| {
                        Ok((
                            row.get::<_, Option<String>>(0)?,
                            row.get::<_, Option<String>>(1)?,
                            row.get::<_, Option<String>>(2)?,
                        ))
                    },
                )
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            eprintln!("PROBE {source}: {gaps:?}");
            if source.starts_with("use alias::{bail, ensure, Context}") {
                let detail: serde_json::Value =
                    serde_json::from_str(gaps[0].0.as_ref().unwrap()).unwrap();
                assert_eq!(
                    detail["evidence"][0]["import_paths"],
                    serde_json::json!([["alias", "bail"]])
                );
            }
            if source.starts_with("#[cfg(foo)]") {
                assert_eq!(gaps.len(), 2, "{gaps:?}");
            }
            if source.starts_with("use alias::bail; mod facade") {
                let detail: serde_json::Value =
                    serde_json::from_str(gaps[0].0.as_ref().unwrap()).unwrap();
                assert_eq!(
                    detail["evidence"][0]["import_paths"],
                    serde_json::json!([["alias", "bail"], ["alias", "bail"]])
                );
            }
            assert!(
                !gaps.is_empty() || source.starts_with("use other_ext::*;"),
                "the external answer must have an inventory blocker"
            );
        }
    }

    #[test]
    #[hardwon("#17973: a crate-root glob opened a qualified lookup into an unrelated module")]
    #[expect(
        clippy::disallowed_methods,
        reason = "inspect selected inventory boundary"
    )]
    fn external_glob_inventory_uses_only_the_requested_module() {
        use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedMountInventoryOpenOutcome;
        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::PUBLISHED_OPEN_INVENTORY;
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n";
        let source = "pub use std::*; mod bridge {} fn run() { bridge::println!(\"hi\"); }";
        let (_fixture, analyzer) = super::super::test_support::certified_project(&[
            ("Cargo.toml", manifest),
            ("src/lib.rs", source),
        ]);
        let selected = analyzer
            .open_selected_rust_inventory(&brokk_bifrost_core::CancellationToken::new())
            .unwrap();
        let SelectedMountInventoryOpenOutcome::Ready(selected) = selected else {
            panic!("selected inventory unavailable")
        };
        let inventory =
            brokk_bifrost_analysis::analyzer::store::concrete_inventory(selected.as_ref()).unwrap();
        let conn = inventory.connection();
        let summary: i64 = conn
            .query_row(
                "SELECT summary_id FROM selected_rust_unit_summaries LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        for (namespace, name) in [
            ("macro", "println"),
            ("value", "stdout"),
            ("type", "Stdout"),
        ] {
            let query = |module: &str| {
                conn.prepare(PUBLISHED_OPEN_INVENTORY)
                    .unwrap()
                    .query_map(
                        rusqlite::params![summary, module, namespace, name, summary, "crate"],
                        |row| {
                            Ok((
                                row.get::<_, Option<String>>(0)?,
                                row.get::<_, Option<String>>(1)?,
                                row.get::<_, Option<String>>(2)?,
                            ))
                        },
                    )
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap()
            };
            let bridge = query("crate::bridge");
            assert!(
                bridge.is_empty(),
                "{namespace}: bridge inventory should be a complete miss: {bridge:?}"
            );
            let root = query("crate");
            assert!(
                root.iter().any(|(detail, _, _)| detail
                    .as_deref()
                    .is_some_and(|value| value.contains("UncertifiedExternalGlob"))),
                "{namespace}: root glob boundary missing: {root:?}"
            );
        }
    }

    #[test]
    fn g1_external_glob_probe() {
        multiple_imports_selected_route_probe(
            "use alias::bail; use other_ext::*; mod child { use super::*; fn f() { bail!(); } }",
        );
    }

    #[test]
    fn g2_complementary_cfg_probe() {
        multiple_imports_selected_route_probe(
            "#[cfg(foo)] use alias::bail; #[cfg(not(foo))] use alias::bail; mod child { use super::*; fn f() { bail!(); } }",
        );
    }

    #[test]
    fn g2_local_reexport_probe() {
        multiple_imports_selected_route_probe(
            "use alias::bail; mod facade { pub use alias::bail; } use crate::facade::bail; mod child { use super::*; fn f() { bail!(); } }",
        );
    }

    #[test]
    fn g4_external_glob_alone_probe() {
        multiple_imports_selected_route_probe(
            "use other_ext::*; mod child { use super::*; fn f() { bail!(); } }",
        );
    }

    #[test]
    fn g4_item_macro_frontier_probe() {
        multiple_imports_selected_route_probe(
            "use alias::bail; generate!(); mod child { use super::*; fn f() { bail!(); } }",
        );
    }

    #[test]
    fn g4_conditional_named_import_probe() {
        multiple_imports_selected_route_probe(
            "use alias::bail; #[cfg(foo)] use other_ext::bail; mod child { use super::*; fn f() { bail!(); } }",
        );
    }

    #[test]
    fn g4_macro_use_module_probe() {
        let source = "use alias::bail; #[macro_use] mod macros { macro_rules! bail { () => {} } } mod child { use super::*; fn f() { bail!(); } }";
        multiple_imports_selected_route_probe(source);
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let files = [
            ("Cargo.toml", manifest),
            ("Cargo.lock", locked.as_str()),
            ("src/lib.rs", source),
        ];
        let claim = [fixture_macro_claim(&locked, "bail")];
        let (cold, warm) =
            fixture_measure_files_with_claims(&files, "src/lib.rs", source, None, &[], &claim);
        assert_eq!(cold, warm);
        assert!(
            !matches!(cold.outcome, Outcome::PackageProven { .. }),
            "{cold:?}"
        );
    }

    #[test]
    fn g3_distinct_names_probe() {
        multiple_imports_selected_route_probe(
            "use alias::{bail, ensure, Context}; use std::fmt; mod child { use super::*; fn f() { bail!(); } }",
        );
    }

    #[test]
    #[hardwon(
        "#16287: an explicit function-only external name does not shadow a macro from a glob"
    )]
    fn facade_refuses_without_macro_claim() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\nother_ext={package='other',version='1'}\n";
        let locked = lock(Some(&"ab".repeat(32)));
        for source in [
            "use alias::bail; mod child { use super::*; fn f() { bail!(); } }",
            "use alias::bail; use other_ext::*; mod child { use super::*; fn f() { bail!(); } }",
        ] {
            let (answer, _) = fixture_measure(manifest, &locked, source);
            assert!(
                !matches!(answer.outcome, Outcome::PackageProven { .. }),
                "{answer:?}"
            );
        }
    }

    #[test]
    #[hardwon("#16287: an absolute macro path bypasses the child's super glob")]
    fn facade_refuses_absolute_macro_path() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let source = "use alias::bail; mod child { use super::*; fn f() { ::bail!(); } }";
        let files = [
            ("Cargo.toml", manifest),
            ("Cargo.lock", locked.as_str()),
            ("src/lib.rs", source),
        ];
        let claim = [fixture_macro_claim(&locked, "bail")];
        let (answer, _) =
            fixture_measure_files_with_claims(&files, "src/lib.rs", source, None, &[], &claim);
        assert!(
            !matches!(answer.outcome, Outcome::PackageProven { .. }),
            "{answer:?}"
        );
    }

    #[test]
    #[hardwon(
        "#16287: an unindexed competing glob is admitted only under the compiling-unit premise"
    )]
    fn unindexed_parent_glob_compiling_unit_premise() {
        // If this glob really supplied a different root, Rust reports E0659;
        // the exact macro claim is required for the explicit leaf to shadow it.
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let source =
            "use alias::bail; use unknown::*; mod child { use super::*; fn f() { bail!(); } }";
        let files = [
            ("Cargo.toml", manifest),
            ("Cargo.lock", locked.as_str()),
            ("src/lib.rs", source),
        ];
        let claim = [fixture_macro_claim(&locked, "bail")];
        let (answer, _) =
            fixture_measure_files_with_claims(&files, "src/lib.rs", source, None, &[], &claim);
        assert!(
            matches!(answer.outcome, Outcome::PackageProven { .. }),
            "{answer:?}"
        );
        let (without_claim, _) =
            fixture_measure_files_with_claims(&files, "src/lib.rs", source, None, &[], &[]);
        assert!(
            !matches!(without_claim.outcome, Outcome::PackageProven { .. }),
            "{without_claim:?}"
        );
    }

    #[test]
    #[hardwon(
        "#16287: glob-parent imports require an exact namespace claim and non-contradictory evidence"
    )]
    fn glob_parent_ruling_controls() {
        let manifest = "[workspace]\nmembers=['other']\n[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\nother_ext={package='other',path='other'}\ndepc={version='1'}\n";
        let locked = format!(
            "{}\n[[package]]\nname='other'\nversion='0.1.0'\n[[package]]\nname='depc'\nversion='1.0.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{}'\n",
            lock(Some(&"ab".repeat(32))).replace(
                "dependencies = [\"widget\"]",
                "dependencies = [\"widget\", \"other\", \"depc\"]"
            ),
            "cd".repeat(32)
        );
        let claim = [fixture_macro_claim(&locked, "bail")];
        let other_manifest = "[package]\nname='other'\nversion='0.1.0'\nedition='2021'\n";
        let other_source = "#[macro_export] macro_rules! bail { () => { 2 } }";
        let cases = [
            (
                "r1",
                "mod parent { #[allow(unused_imports)] use alias::bail; #[allow(unused_imports)] pub use self::child::*; pub mod child { #[allow(unused_imports)] use super::*; pub fn f() { bail!(); } } }",
                true,
            ),
            (
                "n2",
                "mod parent { use alias::bail; use other_ext::*; pub mod child { use super::*; pub fn f() { bail!(); } } }",
                true,
            ),
            (
                "r3",
                "mod stuff { pub mod alias { pub use other_ext::bail; } } mod parent { use crate::stuff::*; use alias::bail; pub mod child { use super::*; pub fn f() { bail!(); } } }",
                false,
            ),
            (
                "r4-unindexed",
                "mod parent { use depc::*; use alias::bail; pub mod child { use super::*; pub fn f() { bail!(); } } }",
                true,
            ),
            (
                "r5",
                "mod stuff { pub struct alias; } mod parent { use crate::stuff::*; use alias::bail; pub mod child { use super::*; pub fn f() { bail!(); } } }",
                false,
            ),
            (
                "r6-same-crate",
                "mod prelude { pub use ::alias; } mod parent { use crate::prelude::*; use alias::bail; pub mod child { use super::*; pub fn f() { bail!(); } } }",
                true,
            ),
            (
                "r7",
                "mod parent { use alias::bail; pub use self::child::*; pub mod child { use super::*; pub mod alias { pub use other_ext::bail; } pub fn f() { bail!(); } } }",
                false,
            ),
            (
                "local endpoint",
                "#[macro_export] macro_rules! local_bail { () => {} } mod parent { pub use crate::local_bail as bail; use alias::bail; pub mod child { use super::*; pub fn f() { bail!(); } } }",
                false,
            ),
        ];
        let mut mismatches = Vec::new();
        for (label, source, admitted) in cases {
            let files = [
                ("Cargo.toml", manifest),
                ("Cargo.lock", locked.as_str()),
                ("src/lib.rs", source),
                ("other/Cargo.toml", other_manifest),
                ("other/src/lib.rs", other_source),
            ];
            let (answer, _) =
                fixture_measure_files_with_claims(&files, "src/lib.rs", source, None, &[], &claim);
            let actual = matches!(answer.outcome, Outcome::PackageProven { .. });
            eprintln!(
                "{label}: admitted={actual}, outcome={:?}, diagnostics={:?}",
                answer.outcome,
                answer
                    .reads
                    .iter()
                    .filter(|read| matches!(
                        read,
                        Read::Diagnostic(_) | Read::Syntax(_) | Read::SourceFact(_)
                    ))
                    .collect::<Vec<_>>()
            );
            if label == "r5" {
                assert!(answer.reads.iter().any(|read| matches!(read, Read::Diagnostic(note) if note == "facade-refusal:root_contradiction")), "{answer:?}");
            }
            if actual != admitted {
                mismatches.push(label);
            }
        }
        let source = "mod parent { use alias::bail; use other_ext::*; pub mod child { use super::*; pub fn f() { bail!(); } } }";
        let files = [
            ("Cargo.toml", manifest),
            ("Cargo.lock", locked.as_str()),
            ("src/lib.rs", source),
            ("other/Cargo.toml", other_manifest),
            ("other/src/lib.rs", other_source),
        ];
        let (no_claim, _) =
            fixture_measure_files_with_claims(&files, "src/lib.rs", source, None, &[], &[]);
        if matches!(no_claim.outcome, Outcome::PackageProven { .. }) {
            mismatches.push("n1");
        }
        for (label, changed_manifest) in [
            ("r8", manifest.replace("edition='2021'", "edition='2015'")),
            (
                "dev-only",
                manifest
                    .replace("alias={package='widget',version='1'}\n", "")
                    .replace(
                        "[dependencies]",
                        "[dev-dependencies]\nalias={package='widget',version='1'}\n[dependencies]",
                    ),
            ),
        ] {
            let files = [
                ("Cargo.toml", changed_manifest.as_str()),
                ("Cargo.lock", locked.as_str()),
                ("src/lib.rs", source),
                ("other/Cargo.toml", other_manifest),
                ("other/src/lib.rs", other_source),
            ];
            let (answer, _) =
                fixture_measure_files_with_claims(&files, "src/lib.rs", source, None, &[], &claim);
            if matches!(answer.outcome, Outcome::PackageProven { .. }) {
                mismatches.push(label);
            }
        }
        assert!(
            mismatches.is_empty(),
            "unexpected c43 control outcomes: {mismatches:?}"
        );
    }

    #[test]
    #[hardwon("#16287: a parent root-name import needs an exact negative type fact")]
    fn glob_parent_root_name_requires_exact_fact() {
        use brokk_bifrost_rust::external_macro_identity::NamespaceFact;
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let source = "mod parent { use alias::{alias, bail}; use unknown::*; pub mod child { use super::*; pub fn f() { bail!(); } } }";
        let files = [
            ("Cargo.toml", manifest),
            ("Cargo.lock", locked.as_str()),
            ("src/lib.rs", source),
        ];
        let claim = [fixture_macro_claim(&locked, "bail")];
        let fact = NamespaceFact {
            lock_path: "Cargo.lock".into(),
            lock_oid: git2::Oid::hash_object(git2::ObjectType::Blob, locked.as_bytes()).unwrap(),
            package_name: "widget".into(),
            version: "1.2.3".into(),
            source: Some("registry+https://github.com/rust-lang/crates.io-index".into()),
            checksum: brokk_bifrost_rust::cargo_lock_identity::CargoLockChecksum::Sha256(
                "ab".repeat(32),
            ),
            item: "alias".into(),
        };
        let (yes, _) = fixture_measure_files_with_claims(
            &files,
            "src/lib.rs",
            source,
            None,
            std::slice::from_ref(&fact),
            &claim,
        );
        assert!(
            matches!(yes.outcome, Outcome::PackageProven { .. }),
            "{yes:?}"
        );
        let (no, _) =
            fixture_measure_files_with_claims(&files, "src/lib.rs", source, None, &[], &claim);
        assert!(
            !matches!(no.outcome, Outcome::PackageProven { .. }),
            "{no:?}"
        );
        let controls = [
            (
                "t3-value-only",
                "mod parent { use alias::{alias, bail}; use unknown::*; fn alias() {} pub mod child { use super::*; pub fn f() { bail!(); } } }",
                true,
            ),
            (
                "t4-self",
                "mod parent { use alias::{self, bail}; use unknown::*; pub mod child { use super::*; pub fn f() { bail!(); } } }",
                true,
            ),
            // rustc: root intact (c43 t5); refused by A2 until other-rooted leaves get their own proof.
            (
                "t5-other-macro",
                "mod parent { use other::bail as alias; use alias::bail; use unknown::*; pub mod child { use super::*; pub fn f() { bail!(); } } }",
                false,
            ),
            (
                "t6-other-module",
                "mod parent { mod alias {} use alias::bail; use unknown::*; pub mod child { use super::*; pub fn f() { bail!(); } } }",
                false,
            ),
            (
                "qualified-child-glob",
                "mod parent { use alias::{alias, bail}; use unknown::*; pub mod child { use super::*; pub fn f() { alias::bail!(); } } }",
                false,
            ),
        ];
        for (label, source, expected) in controls {
            let files = [
                ("Cargo.toml", manifest),
                ("Cargo.lock", locked.as_str()),
                ("src/lib.rs", source),
            ];
            let (answer, _) = fixture_measure_files_with_claims(
                &files,
                "src/lib.rs",
                source,
                None,
                std::slice::from_ref(&fact),
                &claim,
            );
            assert_eq!(
                matches!(answer.outcome, Outcome::PackageProven { .. }),
                expected,
                "{label}: {answer:?}"
            );
        }
    }

    #[test]
    #[hardwon("#16287: standard derives may not hide a shadowing derive binder")]
    fn facade_standard_derive_controls() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let claims = [fixture_macro_claim(&locked, "bail")];
        let cases = [
            (
                "d1",
                "mod parent { use alias::bail; use unknown::*; #[derive(Debug, Clone)] struct S; pub mod child { use super::*; pub fn f() { bail!(); } } }",
                false,
            ),
            (
                "d2-unindexed",
                "mod parent { use alias::bail; use other::*; #[derive(Debug)] struct S; pub mod child { use super::*; pub fn f() { bail!(); } } }",
                false,
            ),
            (
                "d3",
                "mod parent { use alias::bail; use other::Debug; #[derive(Debug)] struct S; pub mod child { use super::*; pub fn f() { bail!(); } } }",
                false,
            ),
            (
                "attribute",
                "mod parent { use alias::bail; #[rewrite] struct S; pub mod child { use super::*; pub fn f() { bail!(); } } }",
                false,
            ),
        ];
        for (label, source, expected) in cases {
            let files = [
                ("Cargo.toml", manifest),
                ("Cargo.lock", locked.as_str()),
                ("src/lib.rs", source),
            ];
            let (answer, _) =
                fixture_measure_files_with_claims(&files, "src/lib.rs", source, None, &[], &claims);
            assert_eq!(
                matches!(answer.outcome, Outcome::PackageProven { .. }),
                expected,
                "{label}: {answer:?}"
            );
        }
    }

    #[test]
    #[hardwon("#16287: a published derive from a glob contradicts the compile premise")]
    fn facade_indexed_glob_derive_contradiction() {
        let manifest = "[workspace]\nmembers=['other']\n[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\nother={path='other'}\n";
        let locked = format!(
            "{}\n[[package]]\nname='other'\nversion='0.1.0'\n",
            lock(Some(&"ab".repeat(32))).replace(
                "dependencies = [\"widget\"]",
                "dependencies = [\"widget\", \"other\"]"
            )
        );
        let other_manifest = "[package]\nname='other'\nversion='0.1.0'\nedition='2021'\n";
        let other_source = "#[macro_export] macro_rules! Debug { () => {} }";
        let source = "mod parent { use alias::bail; use other::*; #[derive(Debug)] struct S; pub mod child { use super::*; pub fn f() { bail!(); } } }";
        let files = [
            ("Cargo.toml", manifest),
            ("Cargo.lock", locked.as_str()),
            ("src/lib.rs", source),
            ("other/Cargo.toml", other_manifest),
            ("other/src/lib.rs", other_source),
        ];
        let claims = [fixture_macro_claim(&locked, "bail")];
        let (answer, _) =
            fixture_measure_files_with_claims(&files, "src/lib.rs", source, None, &[], &claims);
        assert!(
            !matches!(answer.outcome, Outcome::PackageProven { .. }),
            "{answer:?}"
        );
        assert!(answer.reads.iter().any(|r| matches!(r, Read::Diagnostic(note) if note == "facade-refusal:derive_contradiction")), "{answer:?}");
    }

    #[test]
    #[hardwon("#16287: the same-crate re-export is read in the type namespace")]
    #[expect(
        clippy::disallowed_methods,
        reason = "Inspect the selected synthetic root evidence"
    )]
    fn glob_parent_same_crate_root_publication() {
        use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedMountInventoryOpenOutcome;
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let source = "mod prelude { pub use ::alias; } mod parent { use crate::prelude::*; use alias::bail; pub mod child { use super::*; pub fn f() { bail!(); } } }";
        let (_fixture, analyzer) = super::super::test_support::certified_project(&[
            ("Cargo.toml", manifest),
            ("Cargo.lock", locked.as_str()),
            ("src/lib.rs", source),
        ]);
        let selected = analyzer
            .open_selected_rust_inventory(&brokk_bifrost_core::CancellationToken::new())
            .unwrap();
        let SelectedMountInventoryOpenOutcome::Ready(selected) = selected else {
            panic!("selected inventory unavailable")
        };
        let inventory =
            brokk_bifrost_analysis::analyzer::store::concrete_inventory(selected.as_ref()).unwrap();
        let evidence = brokk_bifrost_store::analyzer::store::AnalyzerStore::rust_glob_external_import_with_evidence(
            inventory.connection(), "src/lib.rs", source.find("use super").unwrap(), &["super".into()],
            brokk_bifrost_rust::graph_support::RustGlobNamespace::Type, "alias").unwrap();
        eprintln!("same-crate selected root evidence: {:?}", evidence.root);
        assert!(evidence.root.is_some(), "{evidence:?}");
    }

    #[test]
    #[hardwon("#16287: a parent content edit must invalidate a recorded facade import read")]
    fn facade_parent_content_edit_invalidates_read() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
        use brokk_bifrost_analysis::analyzer::{
            ChangedFacts, LookupMemo, LookupReplayLimits, NoSummaryAnswers, ReadKey,
            verify_read_set,
        };
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let child = "use super::*; fn f() { bail!(); }";
        let (temp, _) = super::super::test_support::project(&[
            ("Cargo.toml", manifest),
            ("Cargo.lock", &locked),
            ("src/lib.rs", "mod prelude { pub use ::alias; } mod parent;"),
            (
                "src/parent.rs",
                "use crate::prelude::*; use alias::bail; pub mod child;",
            ),
            ("src/parent/child.rs", child),
        ]);
        let (workspace, analyzer) = super::super::test_support::certified_analyzer(temp.path());
        let file =
            super::super::test_support::exact_analyzed_file(&analyzer, "src/parent/child.rs");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(child, None).unwrap();
        let start = child.find("bail!()").unwrap();
        let mut invocation = tree
            .root_node()
            .descendant_for_byte_range(start, start + 1)
            .unwrap();
        while invocation.kind() != "macro_invocation" {
            invocation = invocation.parent().unwrap();
        }
        let scope = AnalyzerQueryScope::new(&analyzer);
        let claims = [fixture_macro_claim(&locked, "bail")];
        let (answer, reads) = capture_query_reads(&analyzer, || {
            with_usage_read_frame(&analyzer, || {
                let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
                let macro_scope = RustMacroSourceScope {
                    byte: start,
                    leading_absolute: false,
                    fragments: &[],
                    source: child,
                };
                measure_with_claims(
                    &analyzer,
                    &walks,
                    &file,
                    invocation,
                    &macro_scope,
                    &[],
                    &claims,
                )
                .0
            })
        });
        assert!(
            matches!(answer.outcome, Outcome::PackageProven { .. }),
            "{answer:?}"
        );
        assert!(answer.reads.iter().any(|read| matches!(read, Read::Diagnostic(note) if note == "facade-evidence:published-side-undetermined")), "{answer:?}");
        assert!(
            reads.keys().iter().any(|read| matches!(read,
                ReadKey::Lookup {
                    kind: brokk_bifrost_analysis::analyzer::LookupKind::Derivation(id), ..
                } if id.0 == "derivation:rust_glob_external_import:v1"
            )),
            "conditional query must be recorded: {:?}",
            reads.keys()
        );
        let parent_reads = reads
            .keys()
            .iter()
            .filter(|read| {
                matches!(read,
                    ReadKey::File { rel_path, .. } if rel_path.as_ref() == "src/parent.rs"
                )
            })
            .cloned()
            .collect::<Vec<_>>();
        assert!(!parent_reads.is_empty(), "{:?}", reads.keys());
        let verify = |head: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer| {
            verify_read_set(
                head,
                &ChangedFacts::between(&workspace, head),
                &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
                &parent_reads,
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            )
        };
        assert!(verify(&workspace).is_unchanged());
        std::fs::write(
            temp.path().join("src/parent.rs"),
            "use alias::ensure; mod child;",
        )
        .unwrap();
        let updated = workspace.update_all();
        let after = verify(&updated);
        assert!(
            !after.is_unchanged(),
            "parent file read must invalidate: {after:?}"
        );
    }

    #[test]
    #[hardwon("#16287: an out-of-line module declaration can rewrite its child")]
    fn facade_out_of_line_ancestor_attribute_is_checked() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let child = "use super::*; fn f() { bail!(); }";
        let claims = [fixture_macro_claim(&locked, "bail")];
        for (parent, accepted) in [
            ("use alias::bail; #[doc(hidden)] mod child;", true),
            // An attribute in the parent can introduce a type-root binder;
            // the macro-name sibling rule does not prove this root absent.
            (
                "use alias::bail; mod child; #[rewrite] mod sibling {}",
                false,
            ),
            // This expansion is confined to another module's scope.
            (
                "use alias::bail; mod child; mod sibling { #[rewrite] struct S; }",
                true,
            ),
            ("use alias::bail; #[rewrite] mod child;", false),
            (
                "use alias::bail; #[cfg_attr(feature = \"x\", rewrite)] mod child;",
                false,
            ),
        ] {
            let files = [
                ("Cargo.toml", manifest),
                ("Cargo.lock", locked.as_str()),
                ("src/lib.rs", "mod parent;"),
                ("src/parent.rs", parent),
                ("src/parent/child.rs", child),
            ];
            let (answer, _) = fixture_measure_files_with_claims(
                &files,
                "src/parent/child.rs",
                child,
                None,
                &[],
                &claims,
            );
            assert_eq!(
                matches!(answer.outcome, Outcome::PackageProven { .. }),
                accepted,
                "{parent}: {answer:?}"
            );
        }
    }

    #[test]
    #[hardwon("#16287: the parent import belongs to the module body file, not its declaring file")]
    fn facade_parent_body_and_multiple_units() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let child = "use super::*; fn f() { bail!(); }";
        let files = [
            ("Cargo.toml", manifest),
            ("Cargo.lock", locked.as_str()),
            ("src/lib.rs", "mod parent;"),
            ("src/parent.rs", "use alias::bail; mod child;"),
            ("src/parent/child.rs", child),
        ];
        let claims = [fixture_macro_claim(&locked, "bail")];
        let (answer, _) = fixture_measure_files_with_claims(
            &files,
            "src/parent/child.rs",
            child,
            None,
            &[],
            &claims,
        );
        assert!(
            matches!(answer.outcome, Outcome::PackageProven { .. }),
            "{answer:?}"
        );
        let grandchild =
            "use alias::bail; mod outer { mod inner { use super::super::*; fn f() { bail!(); } } }";
        let grand_files = [
            ("Cargo.toml", manifest),
            ("Cargo.lock", locked.as_str()),
            ("src/lib.rs", grandchild),
        ];
        let (answer, _) = fixture_measure_files_with_claims(
            &grand_files,
            "src/lib.rs",
            grandchild,
            None,
            &[],
            &claims,
        );
        assert!(
            matches!(answer.outcome, Outcome::PackageProven { .. }),
            "{answer:?}"
        );
        let shared_manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='src/shared.rs'\n[[bin]]\nname='consumer-bin'\npath='src/shared.rs'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let shared = "use alias::bail; mod child { use super::*; fn f() { bail!(); } }";
        let files = [
            ("Cargo.toml", shared_manifest),
            ("Cargo.lock", locked.as_str()),
            ("src/shared.rs", shared),
        ];
        let (answer, _) =
            fixture_measure_files_with_claims(&files, "src/shared.rs", shared, None, &[], &claims);
        assert!(
            matches!(answer.outcome, Outcome::PackageProven { .. }),
            "{answer:?}"
        );
    }

    #[test]
    #[hardwon("#16287: ancestor textual macros and macro_use cross file boundaries")]
    fn facade_refuses_cross_file_ancestor_macro_bindings() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let claims = [fixture_macro_claim(&locked, "bail")];
        let child = "use super::*; fn f() { bail!(); }";
        for (root, expected) in [
            // The carrier cross-check refuses this opaque ancestor before
            // the route reaches the ancestor walk.
            ("shadow!(); mod parent;", Refusal::FacadeEdgeUnbound),
            (
                "macro_rules! bail { () => {} } mod parent;",
                Refusal::Shadowed,
            ),
            (
                "#[macro_use] extern crate alias; mod parent;",
                Refusal::LegacyScope,
            ),
        ] {
            let files = [
                ("Cargo.toml", manifest),
                ("Cargo.lock", locked.as_str()),
                ("src/lib.rs", root),
                ("src/parent.rs", "use alias::bail; mod child;"),
                ("src/parent/child.rs", child),
            ];
            let (cold, warm) = fixture_measure_files_with_claims(
                &files,
                "src/parent/child.rs",
                child,
                None,
                &[],
                &claims,
            );
            assert_eq!(cold, warm);
            assert_eq!(cold.outcome, Outcome::Refused(expected), "{root}: {cold:?}");
        }
    }

    #[test]
    #[hardwon("#16287: facade dev edges require a proven development target")]
    fn facade_dev_dependency_requires_development_target() {
        // `development_capable` means the target supports test builds. It is
        // not itself evidence that this selected lib/bin unit is a test build.
        for (kind, capable, selected, expected) in [
            ("lib", true, true, DevelopmentEdge::Conditional),
            ("bin", true, true, DevelopmentEdge::Conditional),
            ("lib", false, true, DevelopmentEdge::Conditional),
            ("example", true, true, DevelopmentEdge::Applicable),
            ("test", true, true, DevelopmentEdge::Applicable),
            ("bench", true, true, DevelopmentEdge::Applicable),
            ("test", false, true, DevelopmentEdge::Conditional),
            ("build", false, true, DevelopmentEdge::Inapplicable),
            // Keep the direct E2a lookup's existing behavior.
            ("lib", true, false, DevelopmentEdge::Applicable),
            ("lib", false, false, DevelopmentEdge::Inapplicable),
        ] {
            assert_eq!(
                development_edge_applicability(kind, capable, selected),
                expected,
                "{kind} capable={capable} selected={selected}"
            );
        }

        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dev-dependencies]\nalias={package='widget',version='1'}\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let source = "use alias::bail; mod child { use super::*; fn f() { bail!(); } }";
        let files = [
            ("Cargo.toml", manifest),
            ("Cargo.lock", locked.as_str()),
            (
                "src/lib.rs",
                "#[cfg(test)] mod test_only { use alias::bail; mod child { use super::*; fn f() { bail!(); } } }",
            ),
            ("tests/control.rs", source),
            ("examples/control.rs", source),
        ];
        let (_fixture, analyzer) = super::super::test_support::certified_project(&files);
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let cancellation = brokk_bifrost_core::CancellationToken::new();
        let result = super::super::native_graph::with_rust_graph_operation(
            &analyzer,
            &cancellation,
            |operation| {
                let _frame = analyzer
                    .retained_operation_read_frame(&*operation)
                    .expect("selected operation read frame");
                for (path, kind, admit) in [
                    ("src/lib.rs", "lib", false),
                    ("tests/control.rs", "test", true),
                    ("examples/control.rs", "example", true),
                ] {
                    let file = super::super::test_support::exact_analyzed_file(&analyzer, path);
                    let units = facade_units(&analyzer, &file, None).unwrap();
                    assert_eq!(units.len(), 1, "{path}: selected unit count");
                    let answer = dependency_for_unit(&analyzer, &file, "alias", Some(&units[0].key));
                    let reads = match &answer {
                        Ok(answer) => &answer.reads,
                        Err(failure) => &failure.reads,
                    };
                    assert!(reads.iter().any(|read| matches!(read, Read::FileUnits(value) if value.contains(&format!("\"{kind}\", true")))), "{path}: {reads:?}");
                    if admit {
                        assert_eq!(answer.unwrap().package.name, "widget", "{path}");
                    } else {
                        assert!(matches!(&answer, Err(GraphFailure { outcome: GraphFailureKind::Refused(Refusal::CfgUnproved), .. })), "{path}: {answer:?}");
                    }
                }
                Ok(())
            },
        ).unwrap();
        assert!(result.is_ok(), "selected Rust graph operation unavailable");
    }

    #[test]
    #[hardwon("#16287: a possible dev edge cannot be discarded when proving a unique facade edge")]
    fn facade_normal_edge_refuses_possible_dev_competitor() {
        let source = "use alias::bail; mod child { use super::*; fn f() { bail!(); } }";
        for (dev, second_name, second_version, refused) in [
            ("", "", "", false),
            (
                "[dev-dependencies]\nalias={package='widget',version='1',features=['extra']}\n",
                "",
                "",
                false,
            ),
            (
                "[dev-dependencies]\nother={package='gadget',version='2'}\n",
                "gadget",
                "2.0.0",
                false,
            ),
            (
                "[dev-dependencies]\nalias={package='widget',version='2'}\n",
                "widget",
                "2.0.0",
                true,
            ),
            (
                "[dev-dependencies]\nalias={package='widget',version='3'}\n",
                "",
                "",
                true,
            ),
        ] {
            let manifest = format!(
                "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={{package='widget',version='1'}}\n{dev}"
            );
            let mut locked = lock(Some(&"ab".repeat(32)));
            if !second_name.is_empty() {
                locked = locked.replace(
                    "dependencies = [\"widget\"]",
                    &format!(
                        "dependencies = [\"widget 1.2.3\", \"{second_name} {second_version}\"]"
                    ),
                );
                locked.push_str(&format!("\n[[package]]\nname='{second_name}'\nversion='{second_version}'\nsource='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{}'\n", "cd".repeat(32)));
            }
            let files = [
                ("Cargo.toml", manifest.as_str()),
                ("Cargo.lock", locked.as_str()),
                ("src/lib.rs", source),
                ("src/main.rs", source),
            ];
            let (_fixture, analyzer) = super::super::test_support::certified_project(&files);
            let _scope = AnalyzerQueryScope::new(&analyzer);
            let cancellation = brokk_bifrost_core::CancellationToken::new();
            let result = super::super::native_graph::with_rust_graph_operation(
                &analyzer,
                &cancellation,
                |operation| {
                    let _frame = analyzer
                        .retained_operation_read_frame(&*operation)
                        .expect("selected operation read frame");
                    for path in ["src/lib.rs", "src/main.rs"] {
                        let file = super::super::test_support::exact_analyzed_file(&analyzer, path);
                        let units = facade_units(&analyzer, &file, None).unwrap();
                        assert_eq!(units.len(), 1, "{path}: selected unit count");
                        let answer =
                            dependency_for_unit(&analyzer, &file, "alias", Some(&units[0].key));
                        if refused {
                            if dev.contains("version='3'") {
                                assert!(answer.is_err(), "unresolved {path} {dev}: {answer:?}");
                            } else {
                                assert!(
                                    matches!(
                                        &answer,
                                        Err(GraphFailure {
                                            outcome: GraphFailureKind::Refused(Refusal::CfgUnproved),
                                            ..
                                        })
                                    ),
                                    "{path} {dev}: {answer:?}"
                                );
                            }
                        } else {
                            let answer = answer.unwrap();
                            assert_eq!(answer.package.version, "1.2.3", "{path} {dev}");
                            assert_eq!(
                                answer.package.key.dependency_kind,
                                brokk_bifrost_rust::selected_context::RustCargoDependencyKind::Normal,
                                "{path} {dev}"
                            );
                            if dev.contains("features=['extra']") {
                                assert_eq!(answer.reads.iter().filter(|read| matches!(read, Read::Lock(_))).count(), 2, "both declarations must resolve their own lock association");
                            }
                        }
                    }
                    Ok(())
                },
            )
            .unwrap();
            assert!(result.is_ok(), "selected Rust graph operation unavailable");
            if dev.contains("features=['extra']") {
                let claims = [fixture_macro_claim(&locked, "bail")];
                let (cold, warm) = fixture_measure_files_with_claims(
                    &files,
                    "src/lib.rs",
                    source,
                    None,
                    &[],
                    &claims,
                );
                assert_eq!(cold, warm);
                assert!(
                    matches!(cold.outcome, Outcome::PackageProven { .. }),
                    "{cold:?}"
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "#16287: facade availability requires an unconditional edge in each selected context"
    )]
    fn facade_gated_edges_corroborate_only_a_guaranteed_package() {
        let source = "use alias::bail; mod child { use super::*; fn f() { bail!(); } }";
        let cases = [
            (
                "same-with-test-disabled",
                "[lib]\ntest=false\n[dependencies]\nalias={package='widget',version='1'}\n[target.'cfg(unix)'.dev-dependencies]\nalias={package='widget',version='1',features=['extra']}\n",
                false,
                true,
                true,
            ),
            (
                "same-with-test-enabled",
                "[lib]\ntest=true\n[dependencies]\nalias={package='widget',version='1'}\n[target.'cfg(unix)'.dev-dependencies]\nalias={package='widget',version='1',features=['extra']}\n",
                false,
                true,
                false,
            ),
            (
                "target-only",
                "[target.'cfg(unix)'.dependencies]\nalias={package='widget',version='1'}\n",
                false,
                false,
                false,
            ),
            (
                "optional-only",
                "[dependencies]\nalias={package='widget',version='1',optional=true}\n",
                false,
                false,
                false,
            ),
            (
                "different-target-dev",
                "[lib]\ntest=false\n[dependencies]\nalias={package='widget',version='1'}\n[target.'cfg(unix)'.dev-dependencies]\nalias={package='widget',version='2'}\n",
                true,
                false,
                true,
            ),
            (
                "different-target-normal",
                "[dependencies]\nalias={package='widget',version='1'}\n[target.'cfg(unix)'.dependencies]\nalias={package='widget',version='2'}\n",
                true,
                false,
                false,
            ),
        ];
        for (label, dependencies, second_version, selected_ok, direct_ok) in cases {
            let manifest = format!(
                "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n{dependencies}"
            );
            let mut locked = lock(Some(&"ab".repeat(32)));
            if second_version {
                locked = locked.replace(
                    "dependencies = [\"widget\"]",
                    "dependencies = [\"widget 1.2.3\", \"widget 2.0.0\"]",
                );
                locked.push_str(&format!("\n[[package]]\nname='widget'\nversion='2.0.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{}'\n", "cd".repeat(32)));
            }
            let files = [
                ("Cargo.toml", manifest.as_str()),
                ("Cargo.lock", locked.as_str()),
                ("src/lib.rs", source),
            ];
            let (_fixture, analyzer) = super::super::test_support::certified_project(&files);
            let _scope = AnalyzerQueryScope::new(&analyzer);
            let file = super::super::test_support::exact_analyzed_file(&analyzer, "src/lib.rs");
            let cancellation = brokk_bifrost_core::CancellationToken::new();
            let result = super::super::native_graph::with_rust_graph_operation(
                &analyzer,
                &cancellation,
                |operation| {
                    let _frame = analyzer
                        .retained_operation_read_frame(&*operation)
                        .expect("selected operation read frame");
                    let units = facade_units(&analyzer, &file, None).unwrap();
                    assert_eq!(units.len(), 1, "{label}");
                    let selected = dependency_for_unit(&analyzer, &file, "alias", Some(&units[0].key));
                    if selected_ok {
                        let answer = selected.unwrap();
                        assert_eq!(answer.package.version, "1.2.3", "{label}");
                        assert_eq!(answer.package.key.target_predicate, None, "{label}");
                        assert_eq!(answer.reads.iter().filter(|read| matches!(read, Read::Lock(_))).count(), 2, "{label}: both edges resolved");
                        if label == "same-with-test-disabled" {
                            assert!(answer.reads.iter().any(|read| matches!(read, Read::FileUnits(value) if value.contains("\"lib\", false"))), "{label}: {:?}", answer.reads);
                        }
                    } else {
                        assert!(matches!(&selected, Err(GraphFailure { outcome: GraphFailureKind::Refused(Refusal::CfgUnproved), .. })), "{label}: {selected:?}");
                    }
                    let direct = dependency_for_unit(&analyzer, &file, "alias", None);
                    assert_eq!(direct.is_ok(), direct_ok, "{label}: direct {direct:?}");
                    Ok(())
                },
            ).unwrap();
            assert!(
                result.is_ok(),
                "{label}: selected Rust graph operation unavailable"
            );
            if label == "same-with-test-disabled" {
                let claims = [fixture_macro_claim(&locked, "bail")];
                let (cold, warm) = fixture_measure_files_with_claims(
                    &files,
                    "src/lib.rs",
                    source,
                    None,
                    &[],
                    &claims,
                );
                assert_eq!(cold, warm);
                assert!(
                    matches!(cold.outcome, Outcome::PackageProven { .. }),
                    "{cold:?}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#16287: a file mounted twice must satisfy both parent placements")]
    fn facade_refuses_conflicting_file_placements() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let claims = [fixture_macro_claim(&locked, "bail")];
        let root = "use alias::bail; #[path = \"shared.rs\"] mod first; macro_rules! bail { () => {} } #[path = \"shared.rs\"] mod second;";
        let child = "use super::*; fn f() { bail!(); }";
        let files = [
            ("Cargo.toml", manifest),
            ("Cargo.lock", locked.as_str()),
            ("src/lib.rs", root),
            ("src/shared.rs", child),
        ];
        let (_fixture, analyzer) = super::super::test_support::certified_project(&files);
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let file = super::super::test_support::exact_analyzed_file(&analyzer, "src/shared.rs");
        let units = facade_units(&analyzer, &file, None).unwrap();
        let placements = units
            .iter()
            .flat_map(|unit| unit.placements.iter())
            .collect::<Vec<_>>();
        assert!(
            placements.iter().any(|(path, state)| path == "crate::first"
                && *state == brokk_bifrost_rust::cargo_routes::RustPlacementState::Active),
            "{placements:?}"
        );
        assert!(
            placements
                .iter()
                .any(|(path, state)| path == "crate::second"
                    && *state == brokk_bifrost_rust::cargo_routes::RustPlacementState::Active),
            "{placements:?}"
        );
        let (cold, warm) =
            fixture_measure_files_with_claims(&files, "src/shared.rs", child, None, &[], &claims);
        assert_eq!(cold, warm);
        assert!(matches!(cold.outcome, Outcome::Refused(_)), "{cold:?}");
    }

    #[test]
    #[hardwon("#16287: every owner of a shared file must select the same locked macro")]
    fn facade_compares_edges_from_distinct_owner_packages() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
        use brokk_bifrost_analysis::analyzer::{LookupKind, ReadKey};
        use brokk_bifrost_rust::external_macro_identity::FacadeProvider;
        let workspace = "[workspace]\nresolver='2'\nmembers=['b']\n[package]\nname='owner-a'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='b/src/owner_a.rs'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let root = "mod shared;";
        let parent = "use alias::bail; mod child;";
        let source = "use super::*; fn f() { bail!(); }";
        for different in [false, true] {
            let owner_b = format!(
                "[package]\nname='owner-b'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={{package='widget',version='{}'}}\n",
                if different { "2" } else { "1" }
            );
            let second = if different {
                format!(
                    "[[package]]\nname='widget'\nversion='2.0.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{}'\n",
                    "cd".repeat(32)
                )
            } else {
                String::new()
            };
            let locked = format!(
                "version=4\n[[package]]\nname='owner-a'\nversion='0.1.0'\ndependencies=['widget 1.2.3']\n[[package]]\nname='owner-b'\nversion='0.1.0'\ndependencies=['widget {}']\n[[package]]\nname='widget'\nversion='1.2.3'\nsource='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{}'\n{second}",
                if different { "2.0.0" } else { "1.2.3" },
                "ab".repeat(32)
            );
            let files = [
                ("Cargo.toml", workspace),
                ("Cargo.lock", locked.as_str()),
                ("b/Cargo.toml", owner_b.as_str()),
                ("b/src/owner_a.rs", root),
                ("b/src/lib.rs", root),
                ("b/src/shared.rs", parent),
                ("b/src/shared/child.rs", source),
            ];
            let (_fixture, analyzer) = super::super::test_support::certified_project(&files);
            let _scope = AnalyzerQueryScope::new(&analyzer);
            let file =
                super::super::test_support::exact_analyzed_file(&analyzer, "b/src/shared.rs");
            let cancellation = brokk_bifrost_core::CancellationToken::new();
            let selected = super::super::native_graph::with_rust_graph_operation(
                &analyzer,
                &cancellation,
                |operation| {
                    let _frame = analyzer
                        .retained_operation_read_frame(&*operation)
                        .expect("selected operation read frame");
                    let units = facade_units(&analyzer, &file, None).unwrap();
                    assert_eq!(units.len(), 2, "selected owner count");
                    let mut roots = units
                        .iter()
                        .map(|unit| unit.root.rel_path().to_owned())
                        .collect::<Vec<_>>();
                    roots.sort();
                    assert_eq!(
                        roots,
                        [
                            std::path::PathBuf::from("b/src/lib.rs"),
                            std::path::PathBuf::from("b/src/owner_a.rs")
                        ]
                    );
                    assert!(units.iter().all(|unit| unit.placements.iter().any(
                        |(path, state)| path == "crate::shared"
                            && *state
                                == brokk_bifrost_rust::cargo_routes::RustPlacementState::Active
                    )));
                    assert!(units.iter().all(|unit| unit.placements.len() == 1));
                    let child = super::super::test_support::exact_analyzed_file(
                        &analyzer,
                        "b/src/shared/child.rs",
                    );
                    let child_units = facade_units(&analyzer, &child, None).unwrap();
                    assert_eq!(child_units.len(), 2);
                    assert!(child_units.iter().all(|unit| unit.placements
                        == vec![(
                            "crate::shared::child".to_owned(),
                            brokk_bifrost_rust::cargo_routes::RustPlacementState::Active,
                        )]));
                    let owner_a = units
                        .iter()
                        .find(|unit| {
                            unit.root.rel_path() == std::path::Path::new("b/src/owner_a.rs")
                        })
                        .unwrap();
                    let owner_b = units
                        .iter()
                        .find(|unit| unit.root.rel_path() == std::path::Path::new("b/src/lib.rs"))
                        .unwrap();
                    let b_root =
                        super::super::test_support::exact_analyzed_file(&analyzer, "b/src/lib.rs");
                    let mut frontier = SelectedGlobFrontier {
                        analyzer: &analyzer,
                        operation: &*operation,
                        claims: &[],
                        root_checks: Default::default(),
                    };
                    let (absent, reads) = capture_query_reads(&analyzer, || {
                        frontier.placements(&owner_a.key, &b_root)
                    });
                    assert!(absent.unwrap().is_empty());
                    assert!(
                        reads.keys().iter().any(|read| matches!(read,
                            ReadKey::Lookup { kind: LookupKind::Derivation(id), .. }
                                if id.0 == "derivation:rust_file_units:v1"
                        )),
                        "{:?}",
                        reads.keys()
                    );
                    assert_eq!(reads.execution_dependences(), 0);
                    assert!(
                        !frontier
                            .placements(&owner_b.key, &b_root)
                            .unwrap()
                            .is_empty()
                    );
                    let missing = ProjectFile::new(
                        analyzer.project().root().to_path_buf(),
                        "b/src/missing.rs",
                    );
                    assert!(matches!(
                        frontier.placements(&owner_a.key, &missing),
                        Err(Stop::Provider)
                    ));
                    let mut versions = units
                        .iter()
                        .map(|unit| {
                            dependency_for_unit(&analyzer, &file, "alias", Some(&unit.key))
                                .unwrap()
                                .package
                                .version
                        })
                        .collect::<Vec<_>>();
                    versions.sort();
                    assert_eq!(
                        versions,
                        if different {
                            vec!["1.2.3", "2.0.0"]
                        } else {
                            vec!["1.2.3", "1.2.3"]
                        }
                    );
                    Ok(())
                },
            )
            .unwrap();
            assert!(
                selected.is_ok(),
                "selected Rust graph operation unavailable"
            );
            let mut claims = vec![fixture_macro_claim(&locked, "bail")];
            if different {
                let mut claim = fixture_macro_claim(&locked, "bail");
                claim.version = "2.0.0".into();
                claim.checksum = brokk_bifrost_rust::cargo_lock_identity::CargoLockChecksum::Sha256(
                    "cd".repeat(32),
                );
                claims.push(claim);
            }
            let (cold, warm) = fixture_measure_files_with_claims(
                &files,
                "b/src/shared/child.rs",
                source,
                None,
                &[],
                &claims,
            );
            assert_eq!(cold, warm);
            if different {
                assert_eq!(
                    cold.outcome,
                    Outcome::Refused(Refusal::Ambiguous),
                    "{cold:?}"
                );
            } else {
                assert!(
                    matches!(cold.outcome, Outcome::PackageProven { .. }),
                    "{cold:?}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#16287: a candidate placement depends on its own unit, not an unrelated edition")]
    fn facade_placement_ignores_other_unit_edition() {
        use brokk_bifrost_rust::external_macro_identity::FacadeProvider;
        let (_fixture, analyzer) = super::super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[workspace]\nmembers=['b']\n[package]\nname='owner-a'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='b/src/owner_a.rs'\n",
            ),
            (
                "b/Cargo.toml",
                "[package]\nname='owner-b'\nversion='0.1.0'\nedition='2015'\n",
            ),
            ("b/src/owner_a.rs", "mod shared;"),
            ("b/src/lib.rs", "mod shared;"),
            ("b/src/shared.rs", "pub fn f() {}"),
        ]);
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let file = super::super::test_support::exact_analyzed_file(&analyzer, "b/src/shared.rs");
        let cancellation = brokk_bifrost_core::CancellationToken::new();
        let result = super::super::native_graph::with_rust_graph_operation(
            &analyzer,
            &cancellation,
            |operation| {
                let _frame = analyzer.retained_operation_read_frame(&*operation)?;
                let snapshot = analyzer
                    .inner
                    .selected_workspace_snapshots()
                    .get("rust")
                    .cloned()
                    .unwrap();
                let host = analyzer.inner.derivations().unwrap();
                let keys = analyzer
                    .with_rust_route_inventory_cancellable(snapshot, &cancellation, |inventory| {
                        match host.demand::<route_kinds::RustFileUnits>(
                            &analyzer,
                            inventory,
                            &"b/src/shared.rs".to_owned(),
                        ) {
                            Demanded::Available {
                                value,
                                complete: true,
                                ..
                            } => Ok(value.iter().map(|unit| *unit.key()).collect::<Vec<_>>()),
                            _ => panic!("expected complete shared-file membership"),
                        }
                    })
                    .unwrap();
                assert_eq!(keys.len(), 2);
                assert!(matches!(
                    facade_units(&analyzer, &file, None),
                    Err(Stop::Provider)
                ));
                let good = keys
                    .iter()
                    .find(|key| facade_units(&analyzer, &file, Some(key)).is_ok())
                    .unwrap();
                let old = keys.iter().find(|key| *key != good).unwrap();
                let mut frontier = SelectedGlobFrontier {
                    analyzer: &analyzer,
                    operation: &*operation,
                    claims: &[],
                    root_checks: Default::default(),
                };
                assert!(!frontier.placements(good, &file).unwrap().is_empty());
                assert!(matches!(
                    frontier.placements(old, &file),
                    Err(Stop::Provider)
                ));
                Ok(())
            },
        )
        .unwrap();
        assert!(result.is_ok(), "selected Rust graph operation unavailable");
    }

    #[test]
    #[hardwon("#16287: a refused conditional import retains its query reads")]
    fn conditional_import_refusal_receipt_replays_on_cold_and_warm_queries() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::{QueryReadReceipt, capture_query_reads};
        use brokk_bifrost_analysis::analyzer::{LookupKind, ReadKey};
        use brokk_bifrost_rust::graph_support::RustGlobNamespace;
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let source = "use alias::bail; mod child { #[cfg(foo)] use super::*; fn f() { bail!(); } }";
        let (_fixture, analyzer) = super::super::test_support::certified_project(&[
            ("Cargo.toml", manifest),
            ("Cargo.lock", &locked),
            ("src/lib.rs", source),
        ]);
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let cancellation = brokk_bifrost_core::CancellationToken::new();
        let result = super::super::native_graph::with_rust_graph_operation(
            &analyzer,
            &cancellation,
            |operation| {
                let _frame = analyzer
                    .retained_operation_read_frame(&*operation)
                    .expect("selected operation read frame");
                for _ in 0..2 {
                    let (result, receipt) = QueryReadReceipt::capture_deferred(&analyzer, || {
                        selected_external_import(
                            &analyzer,
                            &*operation,
                            "src/lib.rs",
                            source.find("use super").unwrap(),
                            &["super".to_owned()],
                            RustGlobNamespace::Macro,
                            "bail",
                        )
                    });
                    let evidence = result.unwrap();
                    assert!(
                        !evidence.stopped
                            && evidence.leaf.is_none()
                            && evidence.undetermined.is_none(),
                        "{evidence:?}"
                    );
                    let (_, reads) = capture_query_reads(&analyzer, || receipt.replay(&analyzer));
                    assert!(
                        reads.keys().iter().any(|read| matches!(read,
                            ReadKey::Lookup { kind: LookupKind::Derivation(id), .. }
                                if id.0 == "derivation:rust_glob_external_import:v1"
                        )),
                        "refusal receipt lost its conditional lookup: {:?}",
                        reads.keys()
                    );
                }
                Ok(())
            },
        )
        .unwrap();
        assert!(result.is_ok(), "selected Rust graph operation unavailable");
    }

    #[test]
    fn reexport_perturbation_changes_measurement_and_refuses_facade() {
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            CatalogCoordinate, CatalogPackSourceKind, CompilerOptions,
            SemanticModelActivationEvidence, SourceFormat, compile_source,
            test_snapshot_from_compiled_pack,
        };
        let snapshot = |member: &str| {
            let pack = serde_json::json!({
                "schema_version": 29, "pack_id": "test.macro-facade", "version": "1.0.0",
                "producer": {"name":"test-only", "version":"1.0.0"},
                "language":"rust", "ecosystem":"cargo", "compatibility":{},
                "provenance":{"source":"test-only facade evidence", "revision":"fixture"},
                "license":"NOASSERTION", "completeness":"complete",
                "safety":{"generated_code_only":false, "review_required":false},
                "rust_external_reexports": [{"kind":"explicit_use",
                    "facade_path": format!("widget::{member}"), "use_item_id":1,
                    "target":{"external_crate_id":1, "external_crate_name":"inner",
                              "item_id":2, "path":["inner", "bail"]}}],
                "shards":[{"id":"main", "activation":[{"package":{"name":"widget"}}],
                    "payload":{"kind":"declaration_facts", "types":[{"id":"widget.marker", "name":"widget.Marker", "type_kind":"struct", "visibility":"public", "locator":{"kind":"artifact", "path":"fixture.json", "symbol":"widget.Marker"}}], "members":[], "relations":[]}}]
            });
            let compiled = compile_source(
                SourceFormat::Json,
                &serde_json::to_vec(&pack).unwrap(),
                &CompilerOptions::default(),
            )
            .unwrap();
            test_snapshot_from_compiled_pack(
                compiled,
                SemanticModelActivationEvidence {
                    authored_block: None,
                    language: "rust".into(),
                    ecosystem: "cargo".into(),
                    package: Some(CatalogCoordinate {
                        name: "widget".into(),
                        version: Some(semver::Version::new(1, 2, 3)),
                    }),
                    module: Some(CatalogCoordinate {
                        name: "widget".into(),
                        version: None,
                    }),
                    toolchain: None,
                    target: None,
                    configuration: None,
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                },
                CatalogPackSourceKind::EphemeralWorkspace,
            )
        };
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let source = "fn f() { alias::bail!(); }\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let files = [
            ("Cargo.toml", manifest),
            ("Cargo.lock", locked.as_str()),
            ("src/lib.rs", source),
        ];
        let (unrelated, _) = fixture_measure_files_with_snapshot(
            &files,
            "src/lib.rs",
            source,
            Some(snapshot("other")),
        );
        let (facade, _) = fixture_measure_files_with_snapshot(
            &files,
            "src/lib.rs",
            source,
            Some(snapshot("bail")),
        );
        assert!(
            matches!(unrelated.outcome, Outcome::PackageProven { .. }),
            "{:?}",
            unrelated.outcome
        );
        assert!(
            matches!(facade.outcome, Outcome::Refused(Refusal::FacadeEdgeUnbound)),
            "{:?}",
            facade.outcome
        );
        let model_read = |value: &brokk_bifrost_rust::external_macro_identity::Measurement| {
            value.reads.iter().rev().find_map(|read| match read {
                Read::Snapshot(value) => Some(value.clone()),
                _ => None,
            })
        };
        assert_ne!(model_read(&unrelated), model_read(&facade));
    }

    #[test]
    fn workspace_inheritance_and_unselected_member_manifest() {
        let root = "[workspace]\nresolver='3'\nmembers=['app','other']\ndefault-members=['app']\n[workspace.package]\nedition='2024'\n[workspace.dependencies]\nalias={package='widget',version='1'}\n";
        let app = "[package]\nname='consumer'\nversion='0.1.0'\nedition.workspace=true\n[dependencies]\nalias.workspace=true\n";
        let other = "[package]\nname='other'\nversion='0.1.0'\nedition.workspace=true\n";
        let source = "fn f() { alias::bail!(); }\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let (omitted, _) = fixture_measure_files(
            &[
                ("Cargo.toml", root),
                ("Cargo.lock", &locked),
                ("app/Cargo.toml", app),
                ("app/src/lib.rs", source),
            ],
            "app/src/lib.rs",
            source,
        );
        let (included, _) = fixture_measure_files(
            &[
                ("Cargo.toml", root),
                ("Cargo.lock", &locked),
                ("app/Cargo.toml", app),
                ("app/src/lib.rs", source),
                ("other/Cargo.toml", other),
            ],
            "app/src/lib.rs",
            source,
        );
        assert!(
            matches!(omitted.outcome, Outcome::Stopped(Stop::RouteUnavailable)),
            "{:?}",
            omitted.outcome
        );
        assert!(
            matches!(included.outcome, Outcome::PackageProven { .. }),
            "{:?}",
            included.outcome
        );
    }

    #[test]
    fn unreadable_workspace_member_manifest_refuses_the_route() {
        let root = "[workspace]\nmembers=['app','other']\ndefault-members=['app']\n";
        let app = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let source = "fn f() { alias::bail!(); }\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let (result, _) = fixture_measure_files(
            &[
                ("Cargo.toml", root),
                ("Cargo.lock", &locked),
                ("app/Cargo.toml", app),
                ("app/src/lib.rs", source),
                (
                    "other/Cargo.toml",
                    "[package]\nname='bad\u{1b}name'\nversion='0.1.0'\n",
                ),
            ],
            "app/src/lib.rs",
            source,
        );
        assert!(
            matches!(result.outcome, Outcome::Stopped(Stop::RouteUnavailable)),
            "{:?}",
            result.outcome
        );
    }

    #[test]
    fn missing_checksum_and_item_position_are_refused() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let (missing, _) = fixture_measure(manifest, &lock(None), "fn f() { alias::bail!(); }\n");
        assert!(
            matches!(missing.outcome, Outcome::Refused(Refusal::MissingLock)),
            "{:?}",
            missing.outcome
        );
        let (malformed, _) = fixture_measure(
            manifest,
            &lock(Some("not-a-sha256")),
            "fn f() { alias::bail!(); }\n",
        );
        assert!(
            matches!(malformed.outcome, Outcome::Refused(Refusal::MissingLock)),
            "{:?}",
            malformed.outcome
        );
        let checksum = "cd".repeat(32);
        let (item, _) = fixture_measure(manifest, &lock(Some(&checksum)), "alias::bail!();\n");
        assert!(
            matches!(item.outcome, Outcome::Refused(Refusal::ItemPosition)),
            "{:?}",
            item.outcome
        );
    }

    #[test]
    fn bare_import_resolves_root_at_its_declaration() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let locked = lock(Some(&"ab".repeat(32)));
        for source in [
            "mod other {} use alias::bail; fn f() { use crate::other as alias; bail!(); }\n",
            "mod alias {} use ::alias::bail; fn f() { bail!(); }\n",
        ] {
            let (answer, _) = fixture_measure(manifest, &locked, source);
            assert!(
                matches!(answer.outcome, Outcome::PackageProven { .. }),
                "{source}: {:?}",
                answer.outcome
            );
        }
        let source =
            "mod other {} fn f() { use crate::other as alias; use alias::bail; bail!(); }\n";
        let (answer, _) = fixture_measure(manifest, &locked, source);
        assert!(
            !matches!(answer.outcome, Outcome::PackageProven { .. }),
            "{:?}",
            answer.outcome
        );
    }

    #[test]
    fn later_textual_macro_does_not_shadow_but_export_remains_open() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let source = "use alias::bail; fn f() { bail!(); } macro_rules! bail { () => {} }\n";
        let (answer, _) = fixture_measure(manifest, &locked, source);
        assert!(
            matches!(answer.outcome, Outcome::PackageProven { .. }),
            "{:?}",
            answer.outcome
        );
        let source =
            "use alias::bail; fn f() { bail!(); } #[macro_export] macro_rules! bail { () => {} }\n";
        let (answer, _) = fixture_measure(manifest, &locked, source);
        assert!(
            matches!(answer.outcome, Outcome::Refused(Refusal::Shadowed)),
            "{:?}",
            answer.outcome
        );
    }

    #[test]
    #[hardwon("f0cc0b686b58: glob imports hid higher-priority explicit macro imports")]
    fn imports_shadowing_and_globs_are_scoped() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let checksum = "ab".repeat(32);
        let locked = lock(Some(&checksum));
        {
            let source = "use alias::bail; fn f() { bail!(); }\n";
            let (answer, _) = fixture_measure(manifest, &locked, source);
            assert!(
                matches!(answer.outcome, Outcome::PackageProven { .. }),
                "{:?}",
                answer.outcome
            );
        }
        let (glob, _) = fixture_measure(manifest, &locked, "use alias::*; fn f() { bail!(); }\n");
        assert!(
            matches!(glob.outcome, Outcome::Refused(Refusal::GlobMayBindRoot)),
            "{:?}",
            glob.outcome
        );
        let (shadow, _) = fixture_measure(
            manifest,
            &locked,
            "use alias::bail; macro_rules! bail { () => {} } fn f() { bail!(); }\n",
        );
        assert!(
            matches!(shadow.outcome, Outcome::Refused(Refusal::Shadowed)),
            "{:?}",
            shadow.outcome
        );
        let (ambiguous, _) = fixture_measure(
            manifest,
            &locked,
            "use alias::*; use other::*; fn f() { bail!(); }\n",
        );
        assert!(
            matches!(ambiguous.outcome, Outcome::Refused(Refusal::Ambiguous)),
            "{:?}",
            ambiguous.outcome
        );
        let (explicit, _) = fixture_measure(
            manifest,
            &locked,
            "use alias::bail; use other::*; fn f() { bail!(); }\n",
        );
        assert!(
            matches!(explicit.outcome, Outcome::Refused(Refusal::Ambiguous)),
            "{:?}",
            explicit.outcome
        );
        let (legacy, _) = fixture_measure(
            manifest,
            &locked,
            "#[macro_use] extern crate alias; fn f() { alias::bail!(); }\n",
        );
        assert!(
            matches!(legacy.outcome, Outcome::Refused(Refusal::LegacyScope)),
            "{:?}",
            legacy.outcome
        );
    }

    #[test]
    fn direct_use_of_cargo_renamed_dependency() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let (answer, _) =
            fixture_measure(manifest, &locked, "use alias; fn f() { alias::bail!(); }\n");
        assert!(
            matches!(answer.outcome, Outcome::PackageProven { ref dependency_name, .. } if dependency_name == "alias"),
            "{:?}",
            answer.outcome
        );
        for source in [
            "use alias; mod alias {} fn f() { alias::bail!(); }\n",
            "#[cfg(feature = \"x\")] use alias; fn f() { alias::bail!(); }\n",
        ] {
            let (answer, _) = fixture_measure(manifest, &locked, source);
            assert!(
                !matches!(answer.outcome, Outcome::PackageProven { .. }),
                "{source}: {:?}",
                answer.outcome
            );
        }
    }

    #[test]
    fn explicit_non_macro_import_does_not_defeat_macro_glob() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let locked = lock(Some(&"ab".repeat(32)));
        let source = "mod other { macro_rules! bail { () => {} } pub(crate) use bail; } use alias::bail; use other::*; fn f() { bail!(); }\n";
        let (answer, warm) = fixture_measure(manifest, &locked, source);
        assert_eq!(answer, warm);
        assert!(
            matches!(answer.outcome, Outcome::Refused(Refusal::Ambiguous)),
            "{:?}",
            answer.outcome
        );
        assert!(
            answer.reads.iter().any(|read| matches!(read,
                Read::Diagnostic(note) if note == "facade-not-applicable:direct-import"
            )),
            "{answer:?}"
        );
    }

    #[test]
    #[hardwon("f0cc0b686b58: grouped self imports were treated as root shadows")]
    fn grouped_external_macro_imports_keep_the_selected_package() {
        let checksum = "ab".repeat(32);
        let mut failures = Vec::new();
        for (package, source) in [
            ("anyhow", "use anyhow::bail; fn f() { bail!(\"x\"); }"),
            (
                "anyhow",
                "use anyhow::{Context, Result, bail}; fn f() { bail!(\"x\"); }",
            ),
            (
                "anyhow",
                "use anyhow::{bail, ensure}; fn f() { bail!(\"x\"); }",
            ),
            (
                "anyhow",
                "use anyhow::{bail, ensure}; fn f() { ensure!(true, \"x\"); }",
            ),
            (
                "anyhow",
                "use anyhow::{self, bail}; fn f() { bail!(\"x\"); }",
            ),
            (
                "tracing",
                "use tracing::{info, warn}; fn f() { info!(\"x\"); }",
            ),
            (
                "tracing",
                "use tracing::{info, warn}; fn f() { warn!(\"x\"); }",
            ),
        ] {
            let manifest = format!(
                "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\n{package}='1'\n"
            );
            let locked = lock(Some(&checksum)).replace("widget", package);
            let (answer, _) = fixture_measure(&manifest, &locked, source);
            if !matches!(&answer.outcome, Outcome::PackageProven { package: selected, .. } if selected.name == package)
            {
                failures.push((source, answer.outcome));
            }
        }
        assert!(failures.is_empty(), "{failures:?}");
    }

    #[test]
    #[hardwon("33272a72561b: root rebinding depends on scoped lock-bound namespace facts")]
    fn namespace_facts_discharge_only_the_selected_root_binder() {
        use brokk_bifrost_rust::external_macro_identity::NamespaceFact;
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nanyhow='1'\n";
        let locked = lock(Some(&"ab".repeat(32))).replace("widget", "anyhow");
        let (base, _) = fixture_measure(manifest, &locked, "fn f() { anyhow::bail!(); }");
        let Outcome::PackageProven { package, .. } = base.outcome else {
            panic!("expected lock instance: {:?}", base.outcome);
        };
        let fact = NamespaceFact {
            lock_path: package.lock_path,
            lock_oid: package.lock_oid,
            package_name: package.name,
            version: package.version,
            source: package.source,
            checksum: package.checksum,
            item: "anyhow".into(),
        };
        let measure_source =
            |source: &str, facts: &[NamespaceFact], lockfile: &str, manifest: &str| {
                fixture_measure_files_with_facts(
                    &[
                        ("Cargo.toml", manifest),
                        ("Cargo.lock", lockfile),
                        ("src/lib.rs", source),
                    ],
                    "src/lib.rs",
                    source,
                    None,
                    facts,
                )
                .0
                .outcome
            };
        for source in [
            "use anyhow::{anyhow, bail}; fn f() { bail!(); }",
            "use anyhow::anyhow; use anyhow::bail; fn f() { bail!(); }",
            "use anyhow::bail; fn f() { bail!(); } use anyhow::anyhow;",
            "fn f() { use anyhow::{anyhow, bail}; bail!(); }",
            "use anyhow::anyhow; fn f() { anyhow::bail!(); }",
        ] {
            let without = measure_source(source, &[], &locked, manifest);
            assert!(
                matches!(without, Outcome::Refused(Refusal::Shadowed)),
                "{source}: {without:?}"
            );
            let with = measure_source(source, std::slice::from_ref(&fact), &locked, manifest);
            assert!(
                matches!(with, Outcome::PackageProven { .. }),
                "{source}: {with:?}"
            );
        }
        let alias = "use anyhow::{anyhow as a, bail}; fn f() { bail!(); }";
        assert!(matches!(
            measure_source(alias, &[], &locked, manifest),
            Outcome::PackageProven { .. }
        ));
        let other_block = "use anyhow::bail; fn f() { { use anyhow::anyhow; } bail!(); }";
        assert!(matches!(
            measure_source(other_block, &[], &locked, manifest),
            Outcome::PackageProven { .. }
        ));
        let conditional = "#[cfg(feature = \"optional\")] use anyhow::anyhow; use anyhow::bail; fn f() { bail!(); }";
        assert!(matches!(
            measure_source(conditional, &[], &locked, manifest),
            Outcome::Refused(Refusal::Shadowed)
        ));
        assert!(matches!(
            measure_source(conditional, std::slice::from_ref(&fact), &locked, manifest),
            Outcome::PackageProven { .. }
        ));
        let self_import = "use anyhow::{self, bail}; fn f() { bail!(); }";
        assert!(matches!(
            measure_source(self_import, &[], &locked, manifest),
            Outcome::PackageProven { .. }
        ));
        let pack_glob = "use anyhow::*; fn f() { bail!(); }";
        assert!(matches!(
            measure_source(pack_glob, &[], &locked, manifest),
            Outcome::Refused(Refusal::GlobMayBindRoot)
        ));
        assert!(matches!(
            measure_source(pack_glob, std::slice::from_ref(&fact), &locked, manifest),
            Outcome::PackageProven { .. }
        ));
        let other = "use other::*; use anyhow::bail; fn f() { bail!(); }";
        assert!(matches!(
            measure_source(other, std::slice::from_ref(&fact), &locked, manifest),
            Outcome::Refused(Refusal::Ambiguous)
        ));
        // The selected macro-namespace inventory is unavailable for this
        // bare explicit-plus-glob case, so the competing macro remains open.
        let bare_local_clear = "mod helpers { pub struct Unrelated; } use self::helpers::*; use anyhow::bail; fn f() { bail!(); }";
        assert!(matches!(
            measure_source(bare_local_clear, &[], &locked, manifest),
            Outcome::Refused(Refusal::Ambiguous)
        ));
        let local_clear = "mod helpers { pub struct Unrelated; } use self::helpers::*; use anyhow::bail; fn f() { anyhow::bail!(); }";
        let local_clear_outcome = measure_source(local_clear, &[], &locked, manifest);
        assert!(
            matches!(local_clear_outcome, Outcome::PackageProven { .. }),
            "{local_clear_outcome:?}"
        );
        let local_competing = "mod helpers { pub mod anyhow {} } use self::helpers::*; use anyhow::bail; fn f() { anyhow::bail!(); }";
        assert!(matches!(
            measure_source(
                local_competing,
                std::slice::from_ref(&fact),
                &locked,
                manifest
            ),
            Outcome::Refused(Refusal::GlobMayBindRoot)
        ));
        let local_reexport_clear = "mod inner { pub struct Other; } mod helpers { pub use crate::inner::*; } use self::helpers::*; use anyhow::bail; fn f() { anyhow::bail!(); }";
        assert!(matches!(
            measure_source(local_reexport_clear, &[], &locked, manifest),
            Outcome::PackageProven { .. }
        ));
        for local_reexport in [
            "mod inner { pub mod anyhow {} } mod helpers { pub use crate::inner::*; } use self::helpers::*; use anyhow::bail; fn f() { anyhow::bail!(); }",
            "mod inner { pub mod anyhow {} } mod helpers { pub use crate::inner::anyhow; } use self::helpers::*; use anyhow::bail; fn f() { anyhow::bail!(); }",
        ] {
            assert!(matches!(
                measure_source(
                    local_reexport,
                    std::slice::from_ref(&fact),
                    &locked,
                    manifest
                ),
                Outcome::Refused(Refusal::GlobMayBindRoot)
            ));
        }
        let changed = locked.replace("1.2.3", "1.2.4");
        let grouped = "use anyhow::{anyhow, bail}; fn f() { bail!(); }";
        let mut wrong_name = fact.clone();
        wrong_name.package_name = "different".into();
        let mut wrong_version = fact.clone();
        wrong_version.version = "1.2.4".into();
        let mut wrong_source = fact.clone();
        wrong_source.source = Some("registry+https://example.invalid/index".into());
        let mut wrong_checksum = fact.clone();
        wrong_checksum.checksum =
            brokk_bifrost_rust::cargo_lock_identity::CargoLockChecksum::Sha256("cd".repeat(32));
        let mut wrong_path = fact.clone();
        wrong_path.lock_path = "other.lock".into();
        let mut wrong_oid = fact.clone();
        wrong_oid.lock_oid = git2::Oid::zero();
        let mut wrong_item = fact.clone();
        wrong_item.item = "other".into();
        for wrong in [
            wrong_name,
            wrong_version,
            wrong_source,
            wrong_checksum,
            wrong_path,
            wrong_oid,
            wrong_item,
        ] {
            assert!(matches!(
                measure_source(grouped, &[wrong], &locked, manifest),
                Outcome::Refused(Refusal::Shadowed)
            ));
        }
        assert!(matches!(
            measure_source(grouped, std::slice::from_ref(&fact), &changed, manifest),
            Outcome::Refused(Refusal::Shadowed)
        ));
        let legacy = manifest.replace("2021", "2015");
        let nested = "mod inner { use anyhow::{anyhow, bail}; fn f() { bail!(); } }";
        assert!(matches!(
            measure_source(nested, std::slice::from_ref(&fact), &locked, &legacy),
            Outcome::Refused(Refusal::EditionUnproved)
        ));
    }

    #[test]
    #[hardwon("f0cc0b686b58: grouped external imports were classified as local")]
    fn grouped_external_imports_are_not_classified_as_local() {
        let checksum = "ab".repeat(32);
        let mut failures = Vec::new();
        for (package, source, invocation) in [
            (
                "anyhow",
                "use anyhow::{Context, Result, bail}; fn f() { bail!(\"x\"); }",
                "bail!(",
            ),
            (
                "anyhow",
                "use anyhow::{self, bail}; fn f() { bail!(\"x\"); }",
                "bail!(",
            ),
            (
                "tracing",
                "use tracing::{info, warn}; fn f() { info!(\"x\"); }",
                "info!(",
            ),
        ] {
            let manifest = format!(
                "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\n{package}='1'\n"
            );
            let locked = lock(Some(&checksum)).replace("widget", package);
            let (_fixture, analyzer) = super::super::test_support::certified_project(&[
                ("Cargo.toml", manifest.as_str()),
                ("Cargo.lock", locked.as_str()),
                ("src/lib.rs", source),
            ]);
            let file = super::super::test_support::exact_analyzed_file(&analyzer, "src/lib.rs");
            let identity = crate::test_support::standard_macro_identity_at(
                &analyzer,
                &file,
                source,
                source.find(invocation).unwrap(),
            );
            if non_external_category(&identity).is_some() {
                failures.push((source, format!("{identity:?}")));
            }
        }
        assert!(failures.is_empty(), "{failures:?}");
    }

    #[test]
    fn grouped_self_import_does_not_hide_competing_roots() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nanyhow='1'\n";
        let locked = lock(Some(&"ab".repeat(32))).replace("widget", "anyhow");
        for source in [
            "mod anyhow {} use anyhow::{self, bail}; fn f() { bail!(\"x\"); }",
            "mod local {} use crate::local as anyhow; use anyhow::{self, bail}; fn f() { bail!(\"x\"); }",
            "#[cfg(feature = \"maybe\")] use anyhow::{self, bail}; fn f() { bail!(\"x\"); }",
        ] {
            let (answer, _) = fixture_measure(manifest, &locked, source);
            assert!(
                !matches!(answer.outcome, Outcome::PackageProven { .. }),
                "{source}: {:?}",
                answer.outcome
            );
        }
    }

    #[test]
    #[hardwon("33272a72561b: an imported macro name can also bind a competing module")]
    fn grouped_import_with_competing_dependency_module_stays_refused() {
        let workspace = "[workspace]\nresolver='2'\nmembers=['consumer','anyhow']\n";
        let consumer = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nanyhow={path='../anyhow'}\n";
        let dependency = "[package]\nname='anyhow'\nversion='1.0.0'\nedition='2021'\n";
        let locked = "version=3\n[[package]]\nname='consumer'\nversion='0.1.0'\ndependencies=['anyhow']\n[[package]]\nname='anyhow'\nversion='1.0.0'\n";
        let macros = "#[macro_export] macro_rules! anyhow { () => { 1u8 } }\n#[macro_export] macro_rules! bail { () => { 1u8 } }\n#[macro_export] macro_rules! nested_bail { () => { 1u16 } }\n";
        // Rust binds both namespaces for the same imported name; the bare
        // invocation resolves through the imported module, not the crate root.
        let source =
            "use anyhow::{anyhow, bail}; fn f() { let _: u8 = anyhow!(); let _: u16 = bail!(); }\n";
        for competing in [
            "pub mod anyhow { pub use crate::nested_bail as bail; }",
            "#[doc(hidden)] pub mod anyhow { pub use crate::nested_bail as bail; }",
            "mod exports { pub mod anyhow { pub use crate::nested_bail as bail; } } pub use exports::*;",
        ] {
            let provider = format!("{macros}{competing}\n");
            let (answer, _) = fixture_measure_files(
                &[
                    ("Cargo.toml", workspace),
                    ("Cargo.lock", locked),
                    ("consumer/Cargo.toml", consumer),
                    ("consumer/src/lib.rs", source),
                    ("anyhow/Cargo.toml", dependency),
                    ("anyhow/src/lib.rs", provider.as_str()),
                ],
                "consumer/src/lib.rs",
                source,
            );
            assert!(
                matches!(answer.outcome, Outcome::Refused(Refusal::Shadowed)),
                "{competing}: {:?}",
                answer.outcome
            );
        }
    }

    #[test]
    fn lock_edge_selects_one_of_two_coexisting_versions() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\nsecond={package='widget',version='2'}\n";
        let checksum = "ab".repeat(32);
        let locked = lock(Some(&checksum)).replace(
            "dependencies = [\"widget\"]",
            "dependencies = [\"widget 1.2.3\", \"widget 2.0.0\"]",
        ) + &format!(
            "[[package]]\nname = \"widget\"\nversion = \"2.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\n",
            "cd".repeat(32)
        );
        let (answer, _) = fixture_measure(manifest, &locked, "fn f() { alias::bail!(); }\n");
        let Outcome::PackageProven { package, .. } = answer.outcome else {
            panic!("expected selected lock instance: {:?}", answer.outcome);
        };
        assert_eq!(package.version, "1.2.3");
    }

    #[test]
    fn changed_lock_or_manifest_inputs_change_the_selected_evidence_read() {
        fn selected_read(value: &brokk_bifrost_rust::external_macro_identity::Measurement) -> &str {
            value
                .reads
                .iter()
                .find_map(|read| match read {
                    Read::SourceFact(value) if value.contains("SelectedDependencyEvidence") => {
                        Some(value.as_str())
                    }
                    _ => None,
                })
                .expect("selected evidence input is recorded")
        }
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalias={package='widget',version='1'}\n";
        let checksum = "ab".repeat(32);
        let source = "fn f() { alias::bail!(); }\n";
        let baseline_lock = lock(Some(&checksum));
        let (baseline, _) = fixture_measure(manifest, &baseline_lock, source);
        let variants = [
            (manifest.to_owned(), baseline_lock.replace("1.2.3", "1.5.0")),
            (
                manifest.to_owned(),
                baseline_lock.replace("dependencies = [\"widget\"]", "dependencies = []"),
            ),
            (
                manifest.replace("alias={", "renamed={"),
                baseline_lock.clone(),
            ),
            (
                manifest.to_owned(),
                baseline_lock.replace(
                    "registry+https://github.com/rust-lang/crates.io-index",
                    "registry+https://registry.example/index",
                ),
            ),
            (
                manifest.replace("version='1'", "version='1',optional=true"),
                baseline_lock.clone(),
            ),
        ];
        for (changed_manifest, changed_lock) in variants {
            let (changed, _) = fixture_measure(&changed_manifest, &changed_lock, source);
            assert_ne!(baseline.outcome, changed.outcome);
            assert_ne!(selected_read(&baseline), selected_read(&changed));
        }
    }

    // These are token shapes, not Rust macro fragment matches. Nested token
    // trees stay opaque, so concat!(...) starts an expression arm.
    fn macro_arm_shape(
        invocation: tree_sitter::Node<'_>,
        name: &str,
        source: &str,
    ) -> Vec<&'static str> {
        let Some(tree) =
            brokk_bifrost_rust::declarations::rust_macro_invocation_arguments(invocation)
        else {
            return vec!["other_or_unparseable"];
        };
        if tree.has_error() || tree.child_count() < 2 {
            return vec!["other_or_unparseable"];
        }
        let mut cursor = tree.walk();
        let children = tree.children(&mut cursor).collect::<Vec<_>>();
        let tokens = children[1..children.len() - 1]
            .iter()
            .copied()
            .filter(|node| !matches!(node.kind(), "line_comment" | "block_comment"))
            .collect::<Vec<_>>();
        let Some(operands) =
            brokk_bifrost_rust::macro_matcher::parse_macro_operands(invocation, source)
        else {
            return vec!["other_or_unparseable"];
        };
        let message_index = usize::from(name == "ensure");
        let mut labels = Vec::new();
        let message = if name == "ensure" {
            let Some(condition) = operands.first() else {
                return vec!["other_or_unparseable"];
            };
            let Some(comma) = tokens.iter().position(|node| {
                node.kind() == "," && node.start_byte() >= condition.binding.end_byte
            }) else {
                return vec!["message_less"];
            };
            let rest = &tokens[comma + 1..];
            if rest.is_empty() {
                return vec!["message_less"];
            }
            labels.push("with_message");
            rest
        } else {
            tokens.as_slice()
        };
        let shape = match message {
            [] => "other_or_unparseable",
            [first, rest @ ..]
                if matches!(first.kind(), "string_literal" | "raw_string_literal") =>
            {
                match rest {
                    [] => "literal_only",
                    [comma] if comma.kind() == "," => "literal_only",
                    [comma, ..] if comma.kind() == "," => "format_with_args",
                    _ if operands.len() == message_index + 1 => "single_expression",
                    _ => "other_or_unparseable",
                }
            }
            _ if operands.len() == message_index + 1 => "single_expression",
            _ => "other_or_unparseable",
        };
        labels.push(shape);
        labels
    }

    #[derive(Default)]
    struct BasenameArmShapes {
        invocations: u64,
        labels: BTreeMap<String, u64>,
    }

    impl BasenameArmShapes {
        fn record(&mut self, basename: &str, shapes: &[&str]) {
            self.invocations += 1;
            for shape in shapes {
                *self
                    .labels
                    .entry(format!("{basename}:{shape}"))
                    .or_default() += 1;
            }
        }

        fn shares(&self) -> BTreeMap<&String, Option<f64>> {
            self.labels
                .iter()
                .map(|(shape, count)| {
                    (
                        shape,
                        (self.invocations != 0).then(|| *count as f64 / self.invocations as f64),
                    )
                })
                .collect()
        }
    }

    fn anyhow_exported_member(outcome: Option<&Outcome>) -> Option<&str> {
        let Some(Outcome::PackageProven {
            package,
            exported_path,
            ..
        }) = outcome
        else {
            return None;
        };
        match (package.name.as_str(), exported_path.as_slice()) {
            ("anyhow", [member]) if matches!(member.as_str(), "anyhow" | "bail" | "ensure") => {
                Some(member)
            }
            _ => None,
        }
    }

    fn anyhow_supported_arm(member: Option<&str>, shapes: &[&str]) -> bool {
        member.is_some_and(|name| {
            (shapes.contains(&"literal_only") || shapes.contains(&"format_with_args"))
                && (name != "ensure" || shapes.contains(&"with_message"))
        })
    }

    #[derive(Default)]
    struct MacroCoverage {
        standard: bool,
        anyhow: bool,
        anyhow_exempt: bool,
        basename: String,
        effective_name: String,
        operand_question_sites: u64,
        operand_err_sites: u64,
        operand_open_blocks: u64,
        operand_hidden_seed_boundaries: u64,
        operands_unavailable: bool,
        anyhow_blockers: std::collections::BTreeSet<String>,
        facade_evidence: std::collections::BTreeSet<String>,
        baseline_blockers: std::collections::BTreeSet<String>,
        facade_shapes: std::collections::BTreeSet<String>,
        glob_sources: std::collections::BTreeSet<String>,
    }

    impl MacroCoverage {
        fn operands_complete(&self) -> bool {
            !self.operands_unavailable
                && self.operand_open_blocks == 0
                && self.operand_hidden_seed_boundaries == 0
        }
    }

    #[derive(serde::Deserialize)]
    struct ProcedureJoin {
        groups: Vec<ProcedureGroup>,
        ranges: Vec<ProcedureRange>,
    }

    #[derive(serde::Deserialize)]
    struct ProcedureGroup {
        path: String,
        name: String,
        n: usize,
    }

    #[derive(serde::Deserialize)]
    struct ProcedureRange {
        path: String,
        start: usize,
        end: usize,
    }

    #[derive(Default)]
    struct ProcedureJoinCount {
        matched: usize,
        all_supported: usize,
        incomplete: usize,
        no_anyhow: usize,
        identity_supported: usize,
        previous_facade_only: usize,
        previous_facade_only_recovered: usize,
        admission_evidence: BTreeMap<String, usize>,
        blocker_combinations: BTreeMap<String, usize>,
        facade_shapes: BTreeMap<String, usize>,
        glob_sources: BTreeMap<String, usize>,
    }

    #[derive(Clone, Default)]
    struct ProcedureAnyhowCoverage {
        seen: usize,
        supported: usize,
        identity_supported: usize,
        facade_evidence: std::collections::BTreeSet<String>,
        baseline_blockers: std::collections::BTreeSet<String>,
        blockers: std::collections::BTreeSet<String>,
        facade_shapes: std::collections::BTreeSet<String>,
        glob_sources: std::collections::BTreeSet<String>,
    }

    impl ProcedureJoinCount {
        fn record(&mut self, coverage: ProcedureAnyhowCoverage) {
            self.matched += 1;
            let agreed = coverage.facade_evidence.contains("published-path-agreed");
            let undetermined = coverage
                .facade_evidence
                .contains("published-side-undetermined");
            let evidence = match (agreed, undetermined) {
                (true, true) => "both",
                (true, false) => "published-path-agreed",
                (false, true) => "published-side-undetermined",
                (false, false) => "direct-or-other",
            };
            if coverage.seen != 0 && coverage.identity_supported == coverage.seen {
                self.identity_supported += 1;
                *self
                    .admission_evidence
                    .entry(format!("identity:{evidence}"))
                    .or_default() += 1;
            }
            if coverage.seen != 0 && coverage.supported == coverage.seen {
                *self
                    .admission_evidence
                    .entry(format!("shape:{evidence}"))
                    .or_default() += 1;
            }
            if coverage.baseline_blockers.len() == 1
                && coverage.baseline_blockers.contains("facade")
            {
                self.previous_facade_only += 1;
                if coverage.seen != 0 && coverage.seen == coverage.supported {
                    self.previous_facade_only_recovered += 1;
                }
            }
            if coverage.seen == 0 {
                self.no_anyhow += 1;
            } else if coverage.seen == coverage.supported {
                self.all_supported += 1;
            } else {
                self.incomplete += 1;
                let combination = if coverage.blockers.is_empty() {
                    "other:unclassified".to_owned()
                } else {
                    coverage.blockers.into_iter().collect::<Vec<_>>().join("+")
                };
                *self.blocker_combinations.entry(combination).or_default() += 1;
                for shape in coverage.facade_shapes {
                    *self.facade_shapes.entry(shape).or_default() += 1;
                }
                for source in coverage.glob_sources {
                    *self.glob_sources.entry(source).or_default() += 1;
                }
            }
        }
    }

    fn procedure_anyhow_coverage(
        procedure: tree_sitter::Node<'_>,
        macros: &std::collections::HashMap<usize, MacroCoverage>,
    ) -> ProcedureAnyhowCoverage {
        let mut coverage = ProcedureAnyhowCoverage::default();
        let Some(body) = procedure.child_by_field_name("body") else {
            return coverage;
        };
        let mut pending = vec![body];
        while let Some(node) = pending.pop() {
            if node.id() != procedure.id()
                && matches!(
                    node.kind(),
                    "closure_expression" | "function_item" | "async_block"
                )
            {
                continue;
            }
            if node.kind() == "macro_invocation"
                && let Some(info) = macros.get(&node.id())
                && (info.anyhow || matches!(info.basename.as_str(), "anyhow" | "bail" | "ensure"))
            {
                coverage.seen += 1;
                coverage.supported += usize::from(info.anyhow_exempt && info.operands_complete());
                coverage.identity_supported += usize::from(info.anyhow);
                coverage
                    .facade_evidence
                    .extend(info.facade_evidence.iter().cloned());
                coverage
                    .baseline_blockers
                    .extend(info.baseline_blockers.iter().cloned());
                if info.operands_unavailable {
                    coverage.blockers.insert("operands:unavailable".to_owned());
                }
                if info.operand_open_blocks > 0 {
                    coverage.blockers.insert("operands:open".to_owned());
                }
                if info.operand_hidden_seed_boundaries > 0 {
                    coverage.blockers.insert("operands:hidden_seed".to_owned());
                }
                coverage
                    .blockers
                    .extend(info.anyhow_blockers.iter().cloned());
                coverage
                    .facade_shapes
                    .extend(info.facade_shapes.iter().cloned());
                coverage
                    .glob_sources
                    .extend(info.glob_sources.iter().cloned());
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        coverage
    }

    #[test]
    fn procedure_blockers_are_unique_and_exclude_nested_procedures() {
        let source = "fn f() { bail!(\"x\"); bail!(\"y\"); ensure!(true); let _ = || anyhow!(value); } fn g() { bail!(\"ok\"); }";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut macros = std::collections::HashMap::new();
        let mut functions = Vec::new();
        let mut pending = vec![tree.root_node()];
        while let Some(node) = pending.pop() {
            if node.kind() == "function_item" {
                functions.push(node);
            }
            if node.kind() == "macro_invocation" {
                let name = brokk_bifrost_rust::declarations::rust_node_text(
                    node.child_by_field_name("macro").unwrap(),
                    source,
                );
                let mut info = MacroCoverage {
                    basename: name.to_owned(),
                    effective_name: name.to_owned(),
                    ..Default::default()
                };
                if name == "ensure" {
                    info.anyhow_blockers
                        .insert("unsupported:message_less".to_owned());
                } else if name == "anyhow" {
                    info.anyhow_blockers.insert("glob".to_owned());
                    info.glob_sources.insert("source_unresolved".to_owned());
                } else {
                    let mut owner = node.parent().expect("function ancestor");
                    while owner.kind() != "function_item" {
                        owner = owner.parent().expect("function ancestor");
                    }
                    let owner_name = brokk_bifrost_rust::declarations::rust_node_text(
                        owner.child_by_field_name("name").unwrap(),
                        source,
                    );
                    if owner_name == "f" {
                        info.anyhow_blockers.insert("facade".to_owned());
                        info.facade_shapes.insert("parent_glob_other".to_owned());
                    } else {
                        info.anyhow_exempt = true;
                    }
                }
                macros.insert(node.id(), info);
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        let mut totals = ProcedureJoinCount::default();
        for function in functions {
            totals.record(procedure_anyhow_coverage(function, &macros));
        }
        assert_eq!(totals.matched, 2);
        assert_eq!(totals.all_supported, 1);
        assert_eq!(totals.incomplete, 1);
        assert_eq!(
            totals.blocker_combinations,
            BTreeMap::from([("facade+unsupported:message_less".to_owned(), 1)])
        );
        assert_eq!(
            totals.facade_shapes,
            BTreeMap::from([("parent_glob_other".to_owned(), 1)])
        );
        assert!(totals.glob_sources.is_empty());
    }

    fn non_external_category(
        identity: &brokk_bifrost_rust::macro_matcher::StandardMacroIdentity,
    ) -> Option<&'static str> {
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentity;
        match identity {
            StandardMacroIdentity::Standard { .. } => Some("standard"),
            StandardMacroIdentity::LocallyBound => Some("local_or_shadowed"),
            StandardMacroIdentity::SourceDefinition { .. } => Some("source_definition"),
            StandardMacroIdentity::Shadowed
            | StandardMacroIdentity::NotStandard
            | StandardMacroIdentity::Unknown(_) => None,
        }
    }

    // These are basename groups for measurement, not proof of a macro's owner.
    fn macro_basename_family(name: &str) -> &'static str {
        match name {
            "anyhow" | "bail" | "ensure" => "anyhow",
            "json" => "json",
            "select" | "join" | "try_join" | "pin" | "task_local" => "tokio",
            "trace" | "debug" | "info" | "warn" | "error" | "event" | "span" | "trace_span"
            | "debug_span" | "info_span" | "warn_span" | "error_span" => "tracing",
            _ => "other",
        }
    }

    fn standard_macro_exempt(
        identity: &brokk_bifrost_rust::macro_matcher::StandardMacroIdentity,
        invocation: tree_sitter::Node<'_>,
        source: &str,
    ) -> bool {
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity, StandardMacroOwner, parse_macro_operands,
        };
        let StandardMacroIdentity::Standard { owner, member } = identity else {
            return false;
        };
        if !matches!(
            owner,
            StandardMacroOwner::Std | StandardMacroOwner::Core | StandardMacroOwner::Alloc
        ) || !matches!(
            member.as_str(),
            "format"
                | "format_args"
                | "print"
                | "println"
                | "eprint"
                | "eprintln"
                | "write"
                | "writeln"
                | "panic"
                | "unreachable"
                | "todo"
                | "unimplemented"
                | "assert"
                | "assert_eq"
                | "assert_ne"
                | "debug_assert"
                | "debug_assert_eq"
                | "debug_assert_ne"
                | "matches"
                | "vec"
                | "dbg"
                | "concat"
                | "stringify"
                | "line"
                | "column"
                | "file"
                | "module_path"
                | "cfg"
                | "env"
                | "option_env"
        ) {
            return false;
        }
        let Some(operands) = parse_macro_operands(invocation, source) else {
            return false;
        };
        operands.iter().all(|operand| {
            let mut pending = vec![operand.node()];
            while let Some(node) = pending.pop() {
                if node.has_error()
                    || node.is_missing()
                    || matches!(
                        node.kind(),
                        "try_expression"
                            | "return_expression"
                            | "break_expression"
                            | "continue_expression"
                            | "await_expression"
                            | "call_expression"
                            | "macro_invocation"
                    )
                {
                    return false;
                }
                let mut cursor = node.walk();
                pending.extend(node.named_children(&mut cursor));
            }
            true
        })
    }

    fn is_syntax_err_call(node: tree_sitter::Node<'_>, source: &str) -> bool {
        if node.kind() != "call_expression" {
            return false;
        }
        let Some(segments) = node
            .child_by_field_name("function")
            .and_then(brokk_bifrost_rust::graph_support::rust_path_segments)
        else {
            return false;
        };
        let values = segments
            .iter()
            .map(|node| brokk_bifrost_rust::declarations::rust_node_text(*node, source))
            .collect::<Vec<_>>();
        matches!(values.as_slice(), ["Err"] | ["Result", "Err"])
    }

    fn operand_syntax_sites(
        invocation: tree_sitter::Node<'_>,
        source: &str,
    ) -> Option<(u64, u64, u64, u64)> {
        let operands = brokk_bifrost_rust::macro_matcher::parse_macro_operands(invocation, source)?;
        let (mut question, mut err, mut blocks, mut hidden_seeds) = (0, 0, 0, 0);
        for operand in &operands {
            let mut pending = vec![operand.node()];
            while let Some(node) = pending.pop() {
                if node.kind() == "macro_invocation" {
                    // Operand trees are reparsed, so this invocation has no independent coverage.
                    blocks += 1;
                    continue;
                }
                if matches!(
                    node.kind(),
                    "closure_expression" | "function_item" | "async_block"
                ) {
                    // Count the outer boundary only; its nested seeds are also unavailable.
                    hidden_seeds += 1;
                    continue;
                }
                if node.kind() == "try_expression" {
                    question += 1;
                }
                if matches!(node.kind(), "try_block" | "const_block") {
                    blocks += 1;
                }
                if node.kind() == "return_expression" {
                    let mut cursor = node.walk();
                    if node
                        .named_children(&mut cursor)
                        .any(|child| is_syntax_err_call(child, source))
                    {
                        err += 1;
                    }
                }
                let mut cursor = node.walk();
                pending.extend(node.named_children(&mut cursor));
            }
        }
        Some((question, err, blocks, hidden_seeds))
    }

    fn seed_counts(
        seed: tree_sitter::Node<'_>,
        source: &str,
        macros: &std::collections::HashMap<usize, MacroCoverage>,
        totals: &mut BTreeMap<String, u64>,
    ) {
        let (family, body) = match seed.kind() {
            "function_item" => {
                let Some(body) = seed.child_by_field_name("body") else {
                    return;
                };
                let mut cursor = seed.walk();
                let is_async = seed.children(&mut cursor).any(|child| {
                    child.kind() == "function_modifiers" && {
                        let mut modifiers = child.walk();

                        child
                            .children(&mut modifiers)
                            .any(|modifier| modifier.kind() == "async")
                    }
                });
                (if is_async { "async_fn" } else { "function" }, body)
            }
            "closure_expression" => {
                let Some(body) = seed.child_by_field_name("body") else {
                    return;
                };
                ("closure", body)
            }
            "async_block" => ("async_block", seed),
            _ => return,
        };
        let is_result = seed.child_by_field_name("return_type").is_some_and(|ty| {
            let path = if ty.kind() == "generic_type" {
                ty.child_by_field_name("type").unwrap_or(ty)
            } else {
                ty
            };
            let Some(segments) = brokk_bifrost_rust::graph_support::rust_path_segments(path) else {
                return false;
            };
            let values = segments
                .iter()
                .map(|node| brokk_bifrost_rust::declarations::rust_node_text(*node, source))
                .collect::<Vec<_>>();
            ty.kind() == "generic_type"
                && matches!(values.as_slice(), ["Result"] | ["anyhow", "Result"])
        });
        let mut collected = 0_u64;
        let mut standard_only = family != "async_fn";
        let mut clears = standard_only;
        let mut has_anyhow = false;
        let mut has_anyhow_basename = false;
        let (mut bail, mut ensure, mut question, mut err) = (0_u64, 0_u64, 0_u64, 0_u64);
        let mut operand_unavailable = 0_u64;
        let mut operand_hidden_seeds = 0_u64;
        let mut pending = vec![body];
        while let Some(node) = pending.pop() {
            if node.id() != seed.id()
                && matches!(
                    node.kind(),
                    "closure_expression" | "function_item" | "async_block"
                )
            {
                continue;
            }
            match node.kind() {
                "macro_invocation" => {
                    collected += 1;
                    let Some(info) = macros.get(&node.id()) else {
                        clears = false;
                        standard_only = false;
                        continue;
                    };
                    has_anyhow |= info.anyhow;
                    has_anyhow_basename |=
                        matches!(info.basename.as_str(), "anyhow" | "bail" | "ensure");
                    bail += u64::from(info.effective_name == "bail");
                    ensure += u64::from(info.effective_name == "ensure");
                    question += info.operand_question_sites;
                    err += info.operand_err_sites;
                    operand_unavailable += u64::from(info.operands_unavailable);
                    operand_hidden_seeds += info.operand_hidden_seed_boundaries;
                    collected += info.operand_open_blocks + info.operand_hidden_seed_boundaries;
                    standard_only &= info.standard && info.operands_complete();
                    clears &= (info.standard || info.anyhow_exempt) && info.operands_complete();
                    continue;
                }
                "try_block" | "const_block" => {
                    collected += 1;
                    standard_only = false;
                    clears = false;
                }
                "try_expression" => question += 1,
                "return_expression" => {
                    let mut cursor = node.walk();
                    if node
                        .named_children(&mut cursor)
                        .any(|child| is_syntax_err_call(child, source))
                    {
                        err += 1;
                    }
                }
                _ => {}
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        let tail_body = if seed.kind() == "async_block" {
            let mut cursor = body.walk();
            body.named_children(&mut cursor)
                .find(|child| child.kind() == "block")
        } else {
            Some(body)
        };
        let tail = tail_body.and_then(|node| {
            if node.kind() == "block" {
                brokk_bifrost_rust::structural::rust_block_tail_expression(node)
            } else {
                Some(node)
            }
        });
        if tail.is_some_and(|node| is_syntax_err_call(node, source)) {
            err += 1;
        }
        let mut add = |name: &str, value: u64| {
            *totals.entry(format!("{family}:{name}")).or_default() += value
        };
        add("seeds_total", 1);
        add("seeds_with_items", u64::from(collected > 0));
        add("seeds_clear", u64::from(clears));
        add("seeds_standard_only_clear", u64::from(standard_only));
        add("seeds_with_anyhow", u64::from(has_anyhow));
        add("seeds_with_anyhow_clear", u64::from(has_anyhow && clears));
        add("seeds_with_anyhow_basename", u64::from(has_anyhow_basename));
        add(
            "seeds_with_anyhow_basename_clear",
            u64::from(has_anyhow_basename && clears),
        );
        for (name, value) in [
            ("bail_sites", bail),
            ("ensure_sites", ensure),
            ("err_sites", err),
            ("macro_operands_unavailable", operand_unavailable),
            ("operand_hidden_seed_boundaries", operand_hidden_seeds),
            (
                if is_result {
                    "question_result_sites"
                } else {
                    "question_alias_or_unknown_sites"
                },
                question,
            ),
        ] {
            add(&format!("all_{name}"), value);
            if clears {
                add(&format!("clearing_{name}"), value);
            }
        }
    }

    #[test]
    fn macro_arm_shapes_are_token_based() {
        for (source, name, expected) in [
            ("bail!(\"oops\")", "bail", vec!["literal_only"]),
            ("bail!(\"{}\", x)", "bail", vec!["format_with_args"]),
            (
                "anyhow!(\"failed\".to_owned())",
                "anyhow",
                vec!["single_expression"],
            ),
            ("bail!(\"bad\" + suffix)", "bail", vec!["single_expression"]),
            ("bail!(\"bad\".)", "bail", vec!["other_or_unparseable"]),
            (
                "bail!(\"{}\", value => other)",
                "bail",
                vec!["other_or_unparseable"],
            ),
            (
                "anyhow!(concat!(\"a\", \"b\"))",
                "anyhow",
                vec!["single_expression"],
            ),
            ("ensure!(ok)", "ensure", vec!["message_less"]),
            (
                "ensure!(ok, \"bad\".to_owned())",
                "ensure",
                vec!["with_message", "single_expression"],
            ),
            ("ensure!(check::<A, B>())", "ensure", vec!["message_less"]),
            (
                "ensure!(check::<A, B>(), \"message\")",
                "ensure",
                vec!["with_message", "literal_only"],
            ),
            (
                "ensure!(check::<A, B>(), \"{}\", value)",
                "ensure",
                vec!["with_message", "format_with_args"],
            ),
            (
                "ensure!(ok, \"bad\")",
                "ensure",
                vec!["with_message", "literal_only"],
            ),
            (
                "ensure!(ok, \"{}\", value)",
                "ensure",
                vec!["with_message", "format_with_args"],
            ),
            (
                "ensure!(ok, error)",
                "ensure",
                vec!["with_message", "single_expression"],
            ),
            ("bail!()", "bail", vec!["other_or_unparseable"]),
        ] {
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            let mut pending = vec![tree.root_node()];
            let invocation = loop {
                let node = pending.pop().expect("macro invocation");
                if node.kind() == "macro_invocation" {
                    break node;
                }
                let mut cursor = node.walk();
                pending.extend(node.named_children(&mut cursor));
            };
            assert_eq!(
                macro_arm_shape(invocation, name, source),
                expected,
                "{source}"
            );
        }
    }

    #[test]
    fn basename_shares_count_invocations_once_despite_overlapping_labels() {
        let mut shapes = BasenameArmShapes::default();
        shapes.record("ensure", &["with_message", "literal_only"]);
        shapes.record("bail", &["single_expression"]);
        assert_eq!(shapes.invocations, 2);
        let shares = shapes.shares();
        assert_eq!(shares[&"ensure:with_message".to_owned()], Some(0.5));
        assert_eq!(shares[&"ensure:literal_only".to_owned()], Some(0.5));
        assert_eq!(shares[&"bail:single_expression".to_owned()], Some(0.5));
    }

    #[test]
    fn anyhow_aliases_use_exported_member_for_coverage() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nanyhow='1'\n";
        let locked = lock(Some(&"ab".repeat(32))).replace("widget", "anyhow");
        for (import, invocation, member, supported) in [
            ("ensure as bail", "bail!(true)", "ensure", false),
            ("ensure as bail", "bail!(true, \"bad\")", "ensure", true),
            ("bail as fail", "fail!(\"bad\")", "bail", true),
        ] {
            let source = format!("use anyhow::{import}; fn f() {{ {invocation}; }}\n");
            let (measurement, _) = fixture_measure(manifest, &locked, &source);
            let resolved = anyhow_exported_member(Some(&measurement.outcome));
            assert_eq!(
                resolved,
                Some(member),
                "{source}: {:?}",
                measurement.outcome
            );
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(&source, None).unwrap();
            let mut pending = vec![tree.root_node()];
            let mut procedure = None;
            let mut call = None;
            while let Some(node) = pending.pop() {
                if node.kind() == "function_item" {
                    procedure = Some(node);
                }
                if node.kind() == "macro_invocation" {
                    call = Some(node);
                }
                let mut cursor = node.walk();
                pending.extend(node.named_children(&mut cursor));
            }
            let call = call.unwrap();
            let shapes = macro_arm_shape(call, resolved.unwrap(), &source);
            let exempt = anyhow_supported_arm(resolved, &shapes);
            assert_eq!(exempt, supported, "{source}: {shapes:?}");
            let basename = if member == "ensure" { "bail" } else { "fail" };
            let macros = std::collections::HashMap::from([(
                call.id(),
                MacroCoverage {
                    anyhow: true,
                    anyhow_exempt: exempt,
                    basename: basename.to_owned(),
                    effective_name: member.to_owned(),
                    ..Default::default()
                },
            )]);
            let coverage = procedure_anyhow_coverage(procedure.unwrap(), &macros);
            assert_eq!(
                (coverage.seen, coverage.supported),
                (1, usize::from(supported))
            );
            let mut totals = BTreeMap::new();
            seed_counts(procedure.unwrap(), &source, &macros, &mut totals);
            assert_eq!(
                totals["function:all_bail_sites"],
                u64::from(member == "bail")
            );
            assert_eq!(
                totals["function:all_ensure_sites"],
                u64::from(member == "ensure")
            );
        }
    }

    #[test]
    fn opaque_nested_operand_macro_is_open() {
        let source = "fn f() { anyhow!(\"{}\", helper!()); }";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut pending = vec![tree.root_node()];
        let invocation = loop {
            let node = pending.pop().expect("outer invocation");
            if node.kind() == "macro_invocation" {
                break node;
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        };
        assert_eq!(operand_syntax_sites(invocation, source), Some((0, 0, 1, 0)));
    }

    #[test]
    fn reparsed_operand_seed_boundaries_are_reported_as_unavailable() {
        for operand in ["|| { other!(); 1 }", "async { other!(); 1 }"] {
            let source = format!("fn f() {{ anyhow::bail!(\"{{:?}}\", {operand}); }}");
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(&source, None).unwrap();
            let mut pending = vec![tree.root_node()];
            let mut procedure = None;
            let mut invocation = None;
            let mut discovered_nested_seeds = 0;
            while let Some(node) = pending.pop() {
                if node.kind() == "function_item" {
                    procedure = Some(node);
                }
                if node.kind() == "macro_invocation" {
                    invocation = Some(node);
                }
                if matches!(node.kind(), "closure_expression" | "async_block") {
                    discovered_nested_seeds += 1;
                }
                let mut cursor = node.walk();
                pending.extend(node.named_children(&mut cursor));
            }
            assert_eq!(discovered_nested_seeds, 0, "{source}");
            let invocation = invocation.unwrap();
            assert!(anyhow_supported_arm(
                Some("bail"),
                &macro_arm_shape(invocation, "bail", &source)
            ));
            let (question, err, open, hidden) = operand_syntax_sites(invocation, &source).unwrap();
            assert_eq!((question, err, open, hidden), (0, 0, 0, 1), "{source}");
            let macros = std::collections::HashMap::from([(
                invocation.id(),
                MacroCoverage {
                    anyhow: true,
                    anyhow_exempt: true,
                    basename: "bail".to_owned(),
                    effective_name: "bail".to_owned(),
                    operand_hidden_seed_boundaries: hidden,
                    ..Default::default()
                },
            )]);
            let coverage = procedure_anyhow_coverage(procedure.unwrap(), &macros);
            assert_eq!((coverage.seen, coverage.supported), (1, 0));
            assert!(coverage.blockers.contains("operands:hidden_seed"));
            let mut totals = BTreeMap::new();
            seed_counts(procedure.unwrap(), &source, &macros, &mut totals);
            assert_eq!(totals["function:seeds_clear"], 0);
            assert_eq!(totals["function:seeds_with_anyhow_clear"], 0);
            assert_eq!(totals["function:all_operand_hidden_seed_boundaries"], 1);
        }
    }

    #[test]
    fn unavailable_operands_block_seed_and_procedure_coverage() {
        let source = "fn f() { bail!(\"{}\", value => other); }";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut pending = vec![tree.root_node()];
        let mut procedure = None;
        let mut invocation = None;
        while let Some(node) = pending.pop() {
            if node.kind() == "function_item" {
                procedure = Some(node);
            }
            if node.kind() == "macro_invocation" {
                invocation = Some(node);
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        let invocation = invocation.unwrap();
        let shapes = macro_arm_shape(invocation, "bail", source);
        assert_eq!(shapes, ["other_or_unparseable"]);
        assert_eq!(operand_syntax_sites(invocation, source), None);
        for (unavailable, open) in [(true, 0), (false, 1), (false, 0)] {
            let macros = std::collections::HashMap::from([(
                invocation.id(),
                MacroCoverage {
                    // Exercise both independently recognized outer categories.
                    standard: true,
                    anyhow: true,
                    anyhow_exempt: true,
                    basename: "bail".to_owned(),
                    effective_name: "bail".to_owned(),
                    operands_unavailable: unavailable,
                    operand_open_blocks: open,
                    ..Default::default()
                },
            )]);
            let complete = !unavailable && open == 0;
            let coverage = procedure_anyhow_coverage(procedure.unwrap(), &macros);
            assert_eq!(
                (coverage.seen, coverage.supported),
                (1, usize::from(complete))
            );
            if unavailable {
                assert!(coverage.blockers.contains("operands:unavailable"));
            }
            if open > 0 {
                assert!(coverage.blockers.contains("operands:open"));
            }
            let mut totals = BTreeMap::new();
            seed_counts(procedure.unwrap(), source, &macros, &mut totals);
            for name in [
                "seeds_clear",
                "seeds_standard_only_clear",
                "seeds_with_anyhow_clear",
                "seeds_with_anyhow_basename_clear",
            ] {
                assert_eq!(
                    totals[&format!("function:{name}")],
                    u64::from(complete),
                    "{name}"
                );
            }
            assert_eq!(
                totals["function:all_macro_operands_unavailable"],
                u64::from(unavailable)
            );
            assert_eq!(
                totals.contains_key("function:clearing_bail_sites"),
                complete
            );
        }
    }

    #[test]
    fn seed_boundaries_and_syntax_sites_are_separate() {
        let source = r#"
            fn outer() -> Result<(), E> {
                let _closure = || { bail!("bad"); };
                fn inner() { unknown!(); }
                println!("ok");
                work()?;
                Err(e)
            }
            async fn later() { println!("later"); }
        "#;
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut macros = std::collections::HashMap::new();
        let mut seeds = Vec::new();
        let mut pending = vec![tree.root_node()];
        while let Some(node) = pending.pop() {
            if matches!(
                node.kind(),
                "function_item" | "closure_expression" | "async_block"
            ) {
                seeds.push(node);
            }
            if node.kind() == "macro_invocation" {
                let path = node.child_by_field_name("macro").unwrap();
                let name = brokk_bifrost_rust::declarations::rust_node_text(path, source);
                macros.insert(
                    node.id(),
                    MacroCoverage {
                        standard: name == "println",
                        anyhow: name == "bail",
                        anyhow_exempt: name == "bail",
                        basename: name.to_owned(),
                        effective_name: name.to_owned(),
                        ..Default::default()
                    },
                );
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        let mut totals = BTreeMap::new();
        for seed in seeds {
            seed_counts(seed, source, &macros, &mut totals);
        }
        assert_eq!(totals["function:seeds_total"], 2);
        assert_eq!(totals["function:seeds_clear"], 1);
        assert_eq!(totals["function:seeds_with_anyhow"], 0);
        assert_eq!(totals["function:clearing_question_result_sites"], 1);
        assert_eq!(totals["function:clearing_err_sites"], 1);
        assert_eq!(totals["closure:seeds_with_anyhow_clear"], 1);
        assert_eq!(totals["closure:clearing_bail_sites"], 1);
        assert_eq!(totals["async_fn:seeds_clear"], 0);
    }

    #[test]
    fn implicit_err_tail_counts_respect_seed_and_statement_boundaries() {
        for (source, kind, family, expected) in [
            (
                "fn f() { let x = || Err(e); }",
                "closure_expression",
                "closure",
                1,
            ),
            (
                "fn f() { let x = async { Err(e) }; }",
                "async_block",
                "async_block",
                1,
            ),
            (
                "fn f() { Err(e) // trailing comment\n }",
                "function_item",
                "function",
                1,
            ),
            (
                "fn f() { Err(e); // trailing comment\n }",
                "function_item",
                "function",
                0,
            ),
            ("fn f() { return Err(e); }", "function_item", "function", 1),
            (
                "fn f() { let x = || return Err(e); }",
                "closure_expression",
                "closure",
                1,
            ),
            (
                "fn f() { let x = || || Err(e); }",
                "closure_expression",
                "closure",
                0,
            ),
            (
                "fn f() { let x = || async { Err(e) }; }",
                "closure_expression",
                "closure",
                0,
            ),
            (
                "fn f() { let x = async { Err(e); }; }",
                "async_block",
                "async_block",
                0,
            ),
        ] {
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            let mut pending = vec![tree.root_node()];
            let seed = loop {
                let node = pending.pop().expect("seed");
                if node.kind() == kind {
                    break node;
                }
                let mut cursor = node.walk();
                pending.extend(node.named_children(&mut cursor));
            };
            let mut totals = BTreeMap::new();
            seed_counts(seed, source, &std::collections::HashMap::new(), &mut totals);
            assert_eq!(
                totals[&format!("{family}:all_err_sites")],
                expected,
                "{source}"
            );
        }
    }

    #[test]
    fn direct_nested_closure_and_async_macros_belong_to_their_own_seed() {
        let source =
            r#"fn f() { let a = || || bail!("x"); let b = || async { ensure!(true, "x"); }; }"#;
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut macros = std::collections::HashMap::new();
        let mut seeds = Vec::new();
        let mut pending = vec![tree.root_node()];
        while let Some(node) = pending.pop() {
            if matches!(
                node.kind(),
                "function_item" | "closure_expression" | "async_block"
            ) {
                seeds.push(node);
            }
            if node.kind() == "macro_invocation" {
                let name = brokk_bifrost_rust::declarations::rust_node_text(
                    node.child_by_field_name("macro").unwrap(),
                    source,
                );
                macros.insert(
                    node.id(),
                    MacroCoverage {
                        anyhow: true,
                        anyhow_exempt: true,
                        basename: name.to_owned(),
                        effective_name: name.to_owned(),
                        ..Default::default()
                    },
                );
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        assert_eq!(seeds.len(), 5);
        for seed in seeds {
            let text = brokk_bifrost_rust::declarations::rust_node_text(seed, source);
            let (family, bail, ensure) = match text {
                r#"|| bail!("x")"# => ("closure", 1, 0),
                r#"async { ensure!(true, "x"); }"# => ("async_block", 0, 1),
                _ if seed.kind() == "function_item" => ("function", 0, 0),
                _ if seed.kind() == "closure_expression" => ("closure", 0, 0),
                _ => panic!("unexpected seed: {text}"),
            };
            let mut totals = BTreeMap::new();
            seed_counts(seed, source, &macros, &mut totals);
            assert_eq!(totals[&format!("{family}:all_bail_sites")], bail, "{text}");
            assert_eq!(
                totals[&format!("{family}:all_ensure_sites")],
                ensure,
                "{text}"
            );
            if seed.kind() == "function_item" {
                assert_eq!(procedure_anyhow_coverage(seed, &macros).seen, 0);
            }
        }
    }

    // Explain only already-refused invocations. This is diagnostic evidence,
    // not a replacement for the resolver's conservative shadow check.
    fn shadow_detail(
        walks: &RustUsageWalks<'_>,
        file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        node: tree_sitter::Node<'_>,
        source: &str,
    ) -> Result<&'static str, brokk_bifrost_rust::graph_support::RustCargoRouteError> {
        use brokk_bifrost_rust::rust_paths::RustReferenceNamespace;
        let Some(module) = walks.queries().module_at_byte(file, node.start_byte())? else {
            return Ok("module_unavailable");
        };
        let Some(segments) = node
            .child_by_field_name("macro")
            .and_then(brokk_bifrost_rust::graph_support::rust_path_segments)
        else {
            return Ok("unsupported_path");
        };
        let parts = segments
            .iter()
            .map(|part| brokk_bifrost_rust::declarations::rust_node_text(*part, source))
            .collect::<Vec<_>>();
        let root = match parts.as_slice() {
            [name] => {
                let mut later_definition = false;
                for declaration in walks.macro_declarations_named(name)? {
                    let visible = walks.macro_visible_ranges_of(&declaration)?;
                    if !visible.is_closed() {
                        return Ok("declaration_visibility_unavailable");
                    }
                    for (key, ranges) in visible.iter() {
                        if key.file == *file && key.module == module {
                            for &(start, end) in ranges {
                                if start <= node.start_byte() && node.start_byte() < end {
                                    return Ok("local_definition_visible");
                                }
                                if start >= node.start_byte() {
                                    later_definition = true;
                                }
                            }
                        }
                    }
                }
                if later_definition {
                    return Ok("local_definition_later");
                }
                let mut explicit = Vec::new();
                let mut globs = Vec::new();
                for owner in walks.files_for_module(&module).iter() {
                    for binding in walks.import_bindings_of(owner)?.iter() {
                        if binding.importer_module != module
                            || !binding.extent.contains(node.start_byte())
                        {
                            continue;
                        }
                        if binding.local_name.named() == Some(*name) {
                            if let [root, _] = binding.path.as_slice() {
                                explicit.push(root.clone());
                            }
                        } else if binding.local_name.is_glob()
                            && let [root] = binding.path.as_slice()
                        {
                            globs.push(root.clone());
                        }
                    }
                }
                let roots = if explicit.is_empty() { globs } else { explicit };
                if roots.len() != 1 {
                    return Ok("import_root_unavailable");
                }
                roots.into_iter().next().expect("one root")
            }
            [root, _] => (*root).to_owned(),
            _ => return Ok("unsupported_path"),
        };
        for owner in walks.files_for_module(&module).iter() {
            let facts = walks.queries().declaration_facts_of(owner)?;
            if facts.identities.iter().any(|(_, identity)| {
                identity.module == module
                    && identity.name == root
                    && identity
                        .namespace
                        .accepts(RustReferenceNamespace::PathPrefix)
            }) {
                return Ok("competing_root_declaration");
            }
            let bindings = walks.bindings_at(owner, &module)?;
            for binding in walks.import_bindings_of(owner)?.iter() {
                if binding.importer_module != module
                    || !binding.extent.contains(node.start_byte())
                    || binding.local_name.named() != Some(root.as_str())
                {
                    continue;
                }
                if matches!(binding.path.as_slice(), [name] if name == &root)
                    || matches!(binding.path.as_slice(), [name, tail] if name == &root && tail == "self")
                {
                    continue;
                }
                if !binding.is_extern_crate && !bindings.iter().any(|bound| bound.name == root) {
                    return Ok("import_namespace_unavailable");
                }
                if binding.is_extern_crate
                    || bindings.iter().any(|bound| {
                        bound.name == root
                            && bound.namespace.accepts(RustReferenceNamespace::PathPrefix)
                    })
                {
                    return Ok("competing_root_import");
                }
            }
        }
        if !walks
            .resolve_segments(file, &module.package(), std::slice::from_ref(&root))?
            .is_empty()
        {
            return Ok("resolved_root_route");
        }
        if walks
            .origin_routes_of(file)?
            .get(&root)
            .is_some_and(|routes| {
                routes.iter().any(|route| {
                    route.importer_module == module
                        && route.extent.contains(node.start_byte())
                        && route.namespace.accepts(RustReferenceNamespace::PathPrefix)
                })
            })
        {
            return Ok("competing_root_route");
        }
        Ok("other_or_identity_preserving_import")
    }

    // Recover the same syntactic root candidate as the measurement. This is
    // diagnostic only: it does not establish an external identity or an edge.
    fn diagnostic_import_root(
        walks: &RustUsageWalks<'_>,
        file: &ProjectFile,
        node: tree_sitter::Node<'_>,
        source: &str,
    ) -> Result<
        Option<(String, String, bool)>,
        brokk_bifrost_rust::graph_support::RustCargoRouteError,
    > {
        let Some(module) = walks.queries().module_at_byte(file, node.start_byte())? else {
            return Ok(None);
        };
        let Some(path) = node
            .child_by_field_name("macro")
            .and_then(brokk_bifrost_rust::graph_support::rust_path_segments)
        else {
            return Ok(None);
        };
        let parts = path
            .iter()
            .map(|part| brokk_bifrost_rust::declarations::rust_node_text(*part, source))
            .collect::<Vec<_>>();
        match parts.as_slice() {
            [root, member] => Ok(Some(((*root).to_owned(), (*member).to_owned(), false))),
            [name] => {
                let mut explicit = Vec::new();
                let mut globs = Vec::new();
                for owner in walks.files_for_module(&module).iter() {
                    for binding in walks.import_bindings_of(owner)?.iter() {
                        if binding.importer_module != module
                            || !binding.extent.contains(node.start_byte())
                        {
                            continue;
                        }
                        if binding.local_name.named() == Some(*name) {
                            if let [root, member] = binding.path.as_slice() {
                                explicit.push((root.clone(), member.clone(), false));
                            }
                        } else if binding.local_name.is_glob()
                            && let [root] = binding.path.as_slice()
                        {
                            globs.push((root.clone(), (*name).to_owned(), true));
                        }
                    }
                }
                let mut candidates = if explicit.is_empty() { globs } else { explicit };
                Ok((candidates.len() == 1).then(|| candidates.pop().expect("one candidate")))
            }
            _ => Ok(None),
        }
    }

    fn test_context(node: tree_sitter::Node<'_>, file: &ProjectFile, source: &str) -> bool {
        if file
            .rel_path()
            .components()
            .any(|part| part.as_os_str() == "tests")
        {
            return true;
        }
        let mut current = Some(node);
        while let Some(item) = current {
            if item.kind() == "mod_item"
                && item.child_by_field_name("name").is_some_and(|name| {
                    brokk_bifrost_rust::declarations::rust_node_text(name, source) == "tests"
                })
            {
                return true;
            }
            if matches!(item.kind(), "mod_item" | "function_item")
                && brokk_bifrost_rust::syntax::outer_attributes(item).any(|attribute| {
                    brokk_bifrost_rust::test_detection::rust_attribute_is_test_evidence(
                        attribute, source,
                    )
                })
            {
                return true;
            }
            current = item.parent();
        }
        false
    }

    fn facade_shape(
        walks: &RustUsageWalks<'_>,
        file: &ProjectFile,
        node: tree_sitter::Node<'_>,
        source: &str,
    ) -> std::collections::BTreeSet<String> {
        use brokk_bifrost_core::analyzer::rust_facts::RustVisibility;
        let mut shapes = std::collections::BTreeSet::new();
        let Ok(Some((root, member, glob))) = diagnostic_import_root(walks, file, node, source)
        else {
            shapes.insert("unclassified".to_owned());
            return shapes;
        };
        let shape = match (root.as_str(), glob, test_context(node, file, source)) {
            ("super", true, true) => "parent_glob_test",
            ("super", true, false) => "parent_glob_other",
            ("super", false, _) => "parent_named",
            ("self", true, _) => "self_glob",
            ("self", false, _) => "self_named",
            ("crate", true, _) => "crate_glob",
            ("crate", false, _) => "crate_named",
            _ => "external_facade_or_other",
        };
        shapes.insert(shape.to_owned());
        if root == "super" && glob {
            let routes = walks
                .queries()
                .module_at_byte(file, node.start_byte())
                .ok()
                .flatten()
                .and_then(|module| {
                    walks
                        .resolve_segments(file, &module.package(), &[root])
                        .ok()
                });
            if let Some(routes) = routes {
                let mut found = false;
                let mut complete = !routes.is_empty();
                for route in routes {
                    match walks.import_bindings_of(&route.target_file) {
                        Ok(imports) => {
                            for binding in imports.iter().filter(|binding| {
                                binding.importer_module == route.target_module
                                    && binding.local_name.named() == Some(member.as_str())
                            }) {
                                if matches!(binding.path.as_slice(), [external, _] if external == "anyhow")
                                {
                                    found = true;
                                    shapes.insert(
                                        match &binding.visibility {
                                            RustVisibility::Public => "parent_direct_anyhow_public",
                                            RustVisibility::Private
                                            | RustVisibility::SelfModule => {
                                                "parent_direct_anyhow_private"
                                            }
                                            _ => "parent_direct_anyhow_restricted",
                                        }
                                        .to_owned(),
                                    );
                                }
                            }
                        }
                        Err(_) => complete = false,
                    }
                }
                if !found {
                    shapes.insert(
                        if complete {
                            "parent_direct_anyhow_not_observed"
                        } else {
                            "parent_imports_unavailable"
                        }
                        .to_owned(),
                    );
                }
            } else {
                shapes.insert("parent_imports_unavailable".to_owned());
            }
        }
        shapes
    }

    fn glob_refusal_sources(
        rust: &dyn brokk_bifrost_rust::graph_support::RustFactSource,
        walks: &RustUsageWalks<'_>,
        file: &ProjectFile,
        node: tree_sitter::Node<'_>,
        source: &str,
        facts: &[brokk_bifrost_rust::external_macro_identity::NamespaceFact],
    ) -> std::collections::BTreeSet<String> {
        use brokk_bifrost_rust::graph_support::{RustGlobNameAbsence, RustGlobNamespace};
        use brokk_bifrost_rust::imports::RustImportOwner;
        use brokk_bifrost_rust::rust_paths::{RustImportExtent, RustRouteProvenance};
        let mut reasons = std::collections::BTreeSet::new();
        let Ok(Some(module)) = walks.queries().module_at_byte(file, node.start_byte()) else {
            reasons.insert("module_unavailable".to_owned());
            return reasons;
        };
        let Ok(Some((root, member, _))) = diagnostic_import_root(walks, file, node, source) else {
            reasons.insert("root_unavailable".to_owned());
            return reasons;
        };
        for owner in walks.files_for_module(&module).iter() {
            let Ok(imports) = walks.import_bindings_of(owner) else {
                reasons.insert("imports_unavailable".to_owned());
                continue;
            };
            for binding in imports.iter().filter(|binding| {
                binding.importer_module == module
                    && binding.local_name.is_glob()
                    && match &binding.extent {
                        RustImportExtent::Module { .. } => {
                            owner != file || binding.extent.contains(node.start_byte())
                        }
                        RustImportExtent::LocalOnly { .. } => {
                            owner == file && binding.extent.contains(node.start_byte())
                        }
                    }
            }) {
                if binding.path.as_slice() == [root.as_str()] {
                    let covered = rust
                        .external_macro_dependency(file, &root, &member)
                        .ok()
                        .is_some_and(|answer| {
                            let package = &answer.package;
                            facts.iter().any(|fact| {
                                fact.item == root
                                    && fact.lock_path == package.lock_path
                                    && fact.lock_oid == package.lock_oid
                                    && fact.package_name == package.name
                                    && fact.version == package.version
                                    && fact.source == package.source
                                    && fact.checksum == package.checksum
                            })
                        });
                    if !covered {
                        reasons.insert("pack_glob_fact_unavailable".to_owned());
                    }
                    continue;
                }
                let routes = walks
                    .resolve_segments(owner, &module.package(), &binding.path)
                    .ok();
                let local = matches!(
                    binding.path.first().map(String::as_str),
                    Some("crate" | "self" | "super")
                ) || routes.as_ref().is_some_and(|routes| {
                    !routes.is_empty()
                        && routes.iter().all(|route| {
                            matches!(
                                route.provenance,
                                RustRouteProvenance::Local | RustRouteProvenance::CurrentLibrary
                            )
                        })
                });
                let nonlocal = if routes.as_ref().is_some_and(|routes| {
                    !routes.is_empty()
                        && routes
                            .iter()
                            .all(|route| route.provenance == RustRouteProvenance::Dependency)
                }) {
                    "external_resolved"
                } else if routes.as_ref().is_some_and(Vec::is_empty)
                    && binding.path.first().is_some_and(|first| {
                        walks.has_available_declared_dependency(owner, first) == Some(true)
                    })
                {
                    "external_declared_unresolved"
                } else {
                    "source_unresolved"
                };
                let Some(syntax) = rust.prepared_syntax(walks.token(), owner) else {
                    reasons.insert(
                        if local {
                            "local_syntax_unavailable"
                        } else {
                            nonlocal
                        }
                        .to_owned(),
                    );
                    continue;
                };
                let mut found = false;
                for projected in brokk_bifrost_rust::imports::rust_import_projection(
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
                    let answer = rust.local_glob_name_absence(
                        owner,
                        start,
                        &binding.path,
                        RustGlobNamespace::Type,
                        &root,
                    );
                    let label = match (local, answer) {
                        (_, RustGlobNameAbsence::ClosedAbsent) => continue,
                        (true, RustGlobNameAbsence::Present) => "local_root_present",
                        (true, RustGlobNameAbsence::Incomplete) => "local_incomplete",
                        (
                            true,
                            RustGlobNameAbsence::ExternalGlobInventoryUnavailable
                            | RustGlobNameAbsence::SelectedGlobRouteMissing,
                        ) => "local_external_reexport_unavailable",
                        (false, _) => nonlocal,
                    };
                    reasons.insert(label.to_owned());
                }
                if !found {
                    reasons.insert(
                        if local {
                            "local_projection_unavailable"
                        } else {
                            nonlocal
                        }
                        .to_owned(),
                    );
                }
            }
        }
        if reasons.is_empty() {
            reasons.insert("unclassified".to_owned());
        }
        reasons
    }

    #[test]
    fn facade_and_glob_diagnostics_use_structured_routes() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nanyhow='1'\nexternal='1'\n";
        let locked = lock(Some(&"ab".repeat(32)))
            .replace("widget", "anyhow")
            .replace(
                "dependencies = [\"anyhow\"]",
                "dependencies = [\"anyhow\", \"external\"]",
            )
            + &format!(
                "[[package]]\nname='external'\nversion='1.0.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{}'\n",
                "cd".repeat(32)
            );
        for (source, facade, expected) in [
            (
                "mod parent { use anyhow::bail; mod tests { use super::*; fn f() { bail!(); } } }",
                true,
                "parent_glob_test",
            ),
            (
                "mod parent { pub use anyhow::bail; mod child { use super::*; fn f() { bail!(); } } }",
                true,
                "parent_direct_anyhow_public",
            ),
            (
                "use external::*; fn f() { anyhow::bail!(); }",
                false,
                "external_declared_unresolved",
            ),
            (
                "use missing::*; fn f() { anyhow::bail!(); }",
                false,
                "source_unresolved",
            ),
            (
                "mod extra { pub mod anyhow {} } use self::extra::*; fn f() { anyhow::bail!(); }",
                false,
                "local_root_present",
            ),
            (
                "use anyhow::*; fn f() { bail!(); }",
                false,
                "pack_glob_fact_unavailable",
            ),
        ] {
            let (_fixture, analyzer) = super::super::test_support::certified_project(&[
                ("Cargo.toml", manifest),
                ("Cargo.lock", locked.as_str()),
                ("src/lib.rs", source),
            ]);
            let file = super::super::test_support::exact_analyzed_file(&analyzer, "src/lib.rs");
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            let mut pending = vec![tree.root_node()];
            let invocation = loop {
                let node = pending.pop().expect("macro invocation");
                if node.kind() == "macro_invocation" {
                    break node;
                }
                let mut cursor = node.walk();
                pending.extend(node.named_children(&mut cursor));
            };
            let scope = AnalyzerQueryScope::new(&analyzer);
            with_usage_read_frame(&analyzer, || {
                let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
                let macro_scope = RustMacroSourceScope {
                    byte: invocation.start_byte(),
                    leading_absolute: false,
                    fragments: &[],
                    source,
                };
                let (answer, _) = measure(&analyzer, &walks, &file, invocation, &macro_scope);
                let labels = if facade {
                    assert!(
                        matches!(answer.outcome, Outcome::Refused(Refusal::FacadeEdgeUnbound)),
                        "{source}: {:?}",
                        answer.outcome
                    );
                    facade_shape(&walks, &file, invocation, source)
                } else {
                    assert!(
                        matches!(answer.outcome, Outcome::Refused(Refusal::GlobMayBindRoot)),
                        "{source}: {:?}",
                        answer.outcome
                    );
                    glob_refusal_sources(&analyzer, &walks, &file, invocation, source, &[])
                };
                assert!(labels.contains(expected), "{source}: {labels:?}");
            });
        }
    }

    #[test]
    #[hardwon("33272a72561b: parent-glob routes and unknown namespaces both refused as shadows")]
    fn shadow_detail_distinguishes_unknown_namespace_and_local_roots() {
        let manifest = "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nanyhow='1'\n";
        let locked = lock(Some(&"ab".repeat(32))).replace("widget", "anyhow");
        for (source, expected) in [
            (
                "use anyhow::{anyhow, bail}; fn f() { bail!(\"x\"); }",
                "import_namespace_unavailable",
            ),
            (
                "mod anyhow {} use anyhow::bail; fn f() { bail!(\"x\"); }",
                "competing_root_declaration",
            ),
            (
                "use anyhow::bail; macro_rules! bail { () => {} } fn f() { bail!(); }",
                "local_definition_visible",
            ),
            (
                "mod parent { use anyhow::{anyhow, bail}; mod child { use super::*; fn f() { bail!(\"x\"); } } }",
                "resolved_root_route",
            ),
        ] {
            let (_fixture, analyzer) = super::super::test_support::certified_project(&[
                ("Cargo.toml", manifest),
                ("Cargo.lock", locked.as_str()),
                ("src/lib.rs", source),
            ]);
            let file = super::super::test_support::exact_analyzed_file(&analyzer, "src/lib.rs");
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            let start = source.find("bail!(").unwrap();
            let node = tree
                .root_node()
                .descendant_for_byte_range(start, start + 5)
                .unwrap();
            let mut invocation = node;
            while invocation.kind() != "macro_invocation" {
                invocation = invocation.parent().expect("macro invocation");
            }
            let scope = AnalyzerQueryScope::new(&analyzer);
            with_usage_read_frame(&analyzer, || {
                let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
                let macro_scope = RustMacroSourceScope {
                    byte: invocation.start_byte(),
                    leading_absolute: false,
                    fragments: &[],
                    source,
                };
                let (measurement, _) = measure(&analyzer, &walks, &file, invocation, &macro_scope);
                let refusal = if expected == "resolved_root_route" {
                    Refusal::FacadeEdgeUnbound
                } else {
                    Refusal::Shadowed
                };
                assert!(
                    matches!(&measurement.outcome, Outcome::Refused(actual) if *actual == refusal),
                    "{source}: {:?}",
                    measurement.outcome
                );
                assert_eq!(
                    shadow_detail(&walks, &file, invocation, source).unwrap(),
                    expected,
                    "{source}"
                );
            });
        }
    }

    struct CorpusSelection {
        members: Vec<std::path::PathBuf>,
        defaults: Vec<std::path::PathBuf>,
    }

    impl CorpusSelection {
        fn load(corpus: &std::path::Path) -> Self {
            let output = std::process::Command::new("cargo")
                .current_dir(corpus)
                .args([
                    "metadata",
                    "--frozen",
                    "--no-deps",
                    "--format-version",
                    "1",
                    "--manifest-path",
                ])
                .arg(corpus.join("Cargo.toml"))
                .output()
                .expect("run cargo metadata");
            assert!(
                output.status.success(),
                "cargo metadata failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let metadata: serde_json::Value =
                serde_json::from_slice(&output.stdout).expect("cargo metadata JSON");
            let workspace_root =
                std::path::Path::new(metadata["workspace_root"].as_str().expect("workspace root"))
                    .canonicalize()
                    .expect("canonical workspace root");
            assert_eq!(
                workspace_root, corpus,
                "corpus must be the Cargo workspace root"
            );
            let ids = |key: &str| {
                metadata[key]
                    .as_array()
                    .expect("metadata member IDs")
                    .iter()
                    .map(|id| id.as_str().expect("member ID"))
                    .collect::<std::collections::HashSet<_>>()
            };
            let member_ids = ids("workspace_members");
            let default_ids = ids("workspace_default_members");
            let mut members = Vec::new();
            let mut defaults = Vec::new();
            for package in metadata["packages"].as_array().expect("metadata packages") {
                let id = package["id"].as_str().expect("package ID");
                if !member_ids.contains(id) {
                    continue;
                }
                let manifest =
                    std::path::Path::new(package["manifest_path"].as_str().expect("manifest path"));
                let directory = manifest
                    .parent()
                    .expect("manifest directory")
                    .canonicalize()
                    .expect("canonical package directory");
                let relative = directory
                    .strip_prefix(corpus)
                    .expect("workspace member outside corpus")
                    .to_path_buf();
                if default_ids.contains(id) {
                    defaults.push(relative.clone());
                }
                members.push(relative);
            }
            assert_eq!(
                members.len(),
                member_ids.len(),
                "all members must be inside the corpus"
            );
            assert_eq!(
                defaults.len(),
                default_ids.len(),
                "all default members must be workspace members"
            );
            Self { members, defaults }
        }

        // A nested manifest marks a separate package, including one excluded from
        // the workspace. Use the nearest boundary to avoid counting its files as
        // belonging to an enclosing default member.
        fn selected(&self, path: &std::path::Path, boundaries: &[std::path::PathBuf]) -> bool {
            boundaries
                .iter()
                .filter(|root| path.starts_with(root))
                .max_by_key(|root| root.components().count())
                .is_some_and(|root| self.defaults.contains(root))
        }
    }

    #[test]
    fn corpus_selection_uses_cargo_workspace_defaults_and_boundaries() {
        fn write(root: &std::path::Path, path: &str, contents: &str) {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        fn package(root: &std::path::Path, dir: &str, name: &str) {
            write(
                root,
                &format!("{dir}/Cargo.toml"),
                &format!("[package]\nname='{name}'\nversion='0.1.0'\nedition='2021'\n"),
            );
            write(root, &format!("{dir}/src/lib.rs"), "");
        }
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        write(
            &root,
            "Cargo.toml",
            "[workspace]\nresolver='2'\nmembers=['crates/*', 'crates/a/nested']\ndefault-members=['crates/a*']\nexclude=['crates/excluded']\n",
        );
        package(&root, "crates/a", "a");
        package(&root, "crates/a/nested", "nested");
        package(&root, "crates/b", "b");
        package(&root, "crates/excluded", "excluded");
        let selection = CorpusSelection::load(&root);
        let path = std::path::Path::new;
        assert_eq!(selection.members.len(), 3);
        assert_eq!(selection.defaults, vec![path("crates/a").to_path_buf()]);
        let boundaries = [
            "",
            "crates/a",
            "crates/a/nested",
            "crates/b",
            "crates/excluded",
        ]
        .map(|p| path(p).to_path_buf());
        assert!(selection.selected(path("crates/a/src/lib.rs"), &boundaries));
        assert!(!selection.selected(path("crates/a/nested/src/lib.rs"), &boundaries));
        assert!(!selection.selected(path("crates/b/src/lib.rs"), &boundaries));
        assert!(!selection.selected(path("crates/excluded/src/lib.rs"), &boundaries));

        write(
            &root,
            "Cargo.toml",
            "[workspace]\nresolver='2'\nmembers=['crates/*', 'crates/a/nested']\nexclude=['crates/excluded']\n",
        );
        let selection = CorpusSelection::load(&root);
        assert_eq!(
            selection.defaults.len(),
            3,
            "virtual workspace defaults to all members"
        );
        assert!(selection.selected(path("crates/a/nested/src/lib.rs"), &boundaries));
    }

    #[test]
    fn corpus_selection_package_root_defaults_to_root_only() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/lib.rs"), "").unwrap();
        std::fs::create_dir_all(root.join("child/src")).unwrap();
        std::fs::write(root.join("child/src/lib.rs"), "").unwrap();
        std::fs::write(
            root.join("child/Cargo.toml"),
            "[package]\nname='child'\nversion='0.1.0'\n",
        )
        .unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='root'\nversion='0.1.0'\n[workspace]\nmembers=['child']\n",
        )
        .unwrap();
        let selection = CorpusSelection::load(&root);
        assert_eq!(selection.members.len(), 2);
        assert_eq!(selection.defaults, vec![std::path::PathBuf::new()]);
        let boundaries = vec![std::path::PathBuf::new(), "child".into()];
        assert!(selection.selected(std::path::Path::new("src/lib.rs"), &boundaries));
        assert!(!selection.selected(std::path::Path::new("child/src/lib.rs"), &boundaries));
    }

    /// Input: BIFROST_E2A_CORPUS names a workspace directory. This reports
    /// aggregates only; it does not print paths, source text or per-site data.
    #[test]
    #[ignore = "indexes a caller-supplied corpus"]
    fn external_macro_measure_corpus() {
        let started = std::time::Instant::now();
        eprintln!("corpus progress: preparing workspace; elapsed=0s");
        let progress = std::sync::Arc::new((
            std::sync::atomic::AtomicUsize::new(0),
            std::sync::atomic::AtomicUsize::new(0),
        ));
        let reported = progress.clone();
        let (stop_progress, stop_receiver) = std::sync::mpsc::channel();
        let progress_thread = std::thread::spawn(move || {
            use std::sync::atomic::Ordering;
            loop {
                match stop_receiver.recv_timeout(std::time::Duration::from_secs(30)) {
                    Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                }
                let done = reported.0.load(Ordering::Relaxed);
                let total = reported.1.load(Ordering::Relaxed);
                eprintln!(
                    "corpus progress: {done}/{total} files done; elapsed={}s",
                    started.elapsed().as_secs()
                );
            }
        });
        let corpus =
            std::env::var_os("BIFROST_E2A_CORPUS").expect("BIFROST_E2A_CORPUS is required");
        use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
        use brokk_bifrost_core::analyzer::project::{FilesystemProject, Project};
        let corpus = std::path::Path::new(&corpus)
            .canonicalize()
            .expect("workspace root");
        let selection = CorpusSelection::load(&corpus);
        let facts = match std::env::var("BIFROST_E2A_NAMESPACE_FACT").ok().as_deref() {
            None => Vec::new(),
            Some("anyhow-1.0.102") => {
                use brokk_bifrost_rust::cargo_lock_identity::CargoLockChecksum;
                use brokk_bifrost_rust::external_macro_identity::NamespaceFact;
                let lock_bytes = std::fs::read(corpus.join("Cargo.lock")).expect("lockfile");
                let lock_text = std::str::from_utf8(&lock_bytes).expect("lockfile UTF-8");
                let lock: toml::Value = toml::from_str(lock_text).expect("lockfile TOML");
                let candidates = lock["package"]
                    .as_array()
                    .expect("lock packages")
                    .iter()
                    .filter(|row| {
                        row.get("name").and_then(toml::Value::as_str) == Some("anyhow")
                            && row.get("version").and_then(toml::Value::as_str) == Some("1.0.102")
                    })
                    .collect::<Vec<_>>();
                assert_eq!(candidates.len(), 1, "one audited instance");
                let package = candidates[0];
                let source = package["source"].as_str().expect("source");
                let checksum = package["checksum"].as_str().expect("checksum");
                assert_eq!(
                    source,
                    "registry+https://github.com/rust-lang/crates.io-index"
                );
                assert_eq!(
                    checksum,
                    "7f202df86484c868dbad7eaa557ef785d5c66295e41b460ef922eca0723b842c"
                );
                vec![NamespaceFact {
                    lock_path: "Cargo.lock".into(),
                    lock_oid: git2::Oid::hash_object(git2::ObjectType::Blob, &lock_bytes)
                        .expect("lock OID"),
                    package_name: "anyhow".into(),
                    version: "1.0.102".into(),
                    source: Some(source.to_owned()),
                    checksum: CargoLockChecksum::Sha256(checksum.to_owned()),
                    item: "anyhow".into(),
                }]
            }
            Some(_) => panic!("unsupported injected namespace fact"),
        };
        // TODO(E2b-1): corpus claims are injected solely for measurement.
        // Replace with a selected catalog claim for the exact lock and path.
        let claims = facts
            .iter()
            .flat_map(|fact| {
                ["anyhow", "bail", "ensure"]
                    .into_iter()
                    .map(|name| MeasurementMacroClaim {
                        lock_path: fact.lock_path.clone(),
                        lock_oid: fact.lock_oid,
                        package_name: fact.package_name.clone(),
                        version: fact.version.clone(),
                        source: fact.source.clone(),
                        checksum: fact.checksum.clone(),
                        path: vec![name.into()],
                    })
            })
            .collect::<Vec<_>>();
        let procedure_join = std::env::var_os("BIFROST_E2A_PROCEDURES").map(|path| {
            let input: ProcedureJoin =
                serde_json::from_slice(&std::fs::read(path).expect("procedure join input"))
                    .expect("procedure join JSON");
            let mut groups = BTreeMap::new();
            for group in input.groups {
                assert!(
                    groups
                        .insert(
                            (group.path, group.name),
                            (group.n, ProcedureJoinCount::default())
                        )
                        .is_none(),
                    "duplicate procedure group"
                );
            }
            let ranges = input
                .ranges
                .into_iter()
                .map(|range| (range.path, range.start, range.end))
                .collect::<std::collections::HashSet<_>>();
            (groups, ranges)
        });
        let full = FilesystemProject::new(&corpus).expect("workspace listing");
        let all_files = full.all_files().expect("workspace files");
        let mut boundaries = all_files
            .iter()
            .filter_map(|file| {
                let path = file.rel_path();
                (path.file_name() == Some(std::ffi::OsStr::new("Cargo.toml")))
                    .then(|| path.parent().expect("manifest parent").to_path_buf())
            })
            .collect::<Vec<_>>();
        boundaries.extend(selection.members.iter().cloned());
        let workspace = WorkspaceAnalyzer::build_ephemeral_for_languages_footgun(
            std::sync::Arc::new(full),
            Default::default(),
            &std::collections::BTreeSet::from([
                brokk_bifrost_core::analyzer::model::Language::Rust,
            ]),
        )
        .expect("selected workspace builds");
        let analyzer = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
            RustAnalyzer,
        >(workspace.analyzer())
        .expect("Rust analyzer");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("Rust grammar");
        let mut seen = 0_u64;
        let mut positions = BTreeMap::<&str, u64>::new();
        let mut proven = 0_u64;
        let mut files_unavailable = 0_u64;
        let mut counts = BTreeMap::<String, u64>::new();
        let mut packages = BTreeMap::<String, u64>::new();
        let mut comparisons = BTreeMap::<String, u64>::new();
        let mut non_external = BTreeMap::<&str, u64>::new();
        let mut anyhow_proven = 0_u64;
        let mut anyhow_shapes = BTreeMap::<String, u64>::new();
        let mut basename_shapes = BasenameArmShapes::default();
        let mut family_outcomes = BTreeMap::<String, u64>::new();
        let mut anyhow_basename_outcomes = BTreeMap::<String, u64>::new();
        let mut anyhow_shadow_details = BTreeMap::<String, u64>::new();
        let mut anyhow_facade_shapes = BTreeMap::<String, u64>::new();
        let mut anyhow_glob_sources = BTreeMap::<String, u64>::new();
        let mut seed_totals = BTreeMap::<String, u64>::new();
        let mut cc_procedures = ProcedureJoinCount::default();
        let mut procedure_join = procedure_join;
        let analyzed_files = analyzer
            .get_analyzed_files()
            .into_iter()
            .filter(|file| selection.selected(file.rel_path(), &boundaries))
            .collect::<Vec<_>>();
        let total_files = analyzed_files.len();
        progress
            .1
            .store(total_files, std::sync::atomic::Ordering::Relaxed);
        for (done, file) in analyzed_files.into_iter().enumerate() {
            progress.0.store(done, std::sync::atomic::Ordering::Relaxed);
            if done % 10 == 0 {
                eprintln!(
                    "corpus progress: {done}/{total_files} files done; elapsed={}s",
                    started.elapsed().as_secs()
                );
            }
            let Ok(source) = std::fs::read_to_string(file.abs_path()) else {
                files_unavailable += 1;
                continue;
            };
            let Some(tree) = parser.parse(&source, None) else {
                files_unavailable += 1;
                continue;
            };
            let scope = AnalyzerQueryScope::new(analyzer);
            with_usage_read_frame(analyzer, || {
                let Ok(walks) = RustUsageWalks::new(analyzer, scope.token()) else {
                    files_unavailable += 1;
                    return;
                };
                let exported =
                    brokk_bifrost_rust::macro_matcher::ExportedMacroDefinitions::from_root(
                        tree.root_node(),
                        &source,
                    );
                let mut macros = std::collections::HashMap::<usize, MacroCoverage>::new();
                let mut seeds = Vec::new();
                let mut pending = vec![tree.root_node()];
                while let Some(node) = pending.pop() {
                    if matches!(
                        node.kind(),
                        "function_item" | "closure_expression" | "async_block"
                    ) {
                        seeds.push(node);
                    }
                    if node.kind() == "macro_invocation" {
                        seen += 1;
                        let parent = node.parent();
                        let container = parent.and_then(|parent| {
                            if parent.kind() == "expression_statement" {
                                parent.parent()
                            } else {
                                Some(parent)
                            }
                        });
                        let position = if container.is_some_and(|node| {
                            matches!(node.kind(), "source_file" | "declaration_list")
                        }) {
                            "item"
                        } else if parent.is_some_and(|node| node.kind() == "expression_statement") {
                            "statement"
                        } else {
                            "expression"
                        };
                        *positions.entry(position).or_default() += 1;
                        let leading_absolute = node.child_by_field_name("macro").is_some_and(
                            brokk_bifrost_rust::graph_support::rust_path_is_leading_absolute,
                        );
                        let macro_scope = RustMacroSourceScope {
                            byte: node.start_byte(),
                            leading_absolute,
                            fragments: &[],
                            source: &source,
                        };
                        use brokk_bifrost_rust::macro_matcher::standard_macro_identity;
                        let identity = standard_macro_identity(
                            analyzer,
                            walks.token(),
                            &|| true,
                            &file,
                            node,
                            &source,
                            &tree,
                            Some(&exported),
                            node,
                            &[],
                        );
                        let category = non_external_category(&identity);
                        if let Some(category) = category {
                            *non_external.entry(category).or_default() += 1;
                        }
                        let measured = category.is_none().then(|| {
                            measure_with_claims(
                                analyzer,
                                &walks,
                                &file,
                                node,
                                &macro_scope,
                                &facts,
                                &claims,
                            )
                        });
                        let basename = node
                            .child_by_field_name("macro")
                            .and_then(brokk_bifrost_rust::graph_support::rust_path_segments)
                            .and_then(|segments| segments.last().copied())
                            .map(|name| {
                                brokk_bifrost_rust::declarations::rust_node_text(name, &source)
                            });
                        let shape_name = basename.unwrap_or("other");
                        let outcome = if let Some(category) = category {
                            format!("bucket:{category}")
                        } else {
                            match &measured.as_ref().expect("external measurement").0.outcome {
                                Outcome::PackageProven { .. } => "proven".to_owned(),
                                Outcome::Refused(reason) => format!("refused:{reason:?}"),
                                Outcome::Stopped(reason) => format!("stopped:{reason:?}"),
                            }
                        };
                        *family_outcomes
                            .entry(format!("{}|{outcome}", macro_basename_family(shape_name)))
                            .or_default() += 1;
                        if matches!(shape_name, "anyhow" | "bail" | "ensure") {
                            let detail = match measured.as_ref().map(|(value, _)| &value.outcome) {
                                Some(Outcome::PackageProven { package, .. }) => {
                                    format!("proven:{}", package.name)
                                }
                                _ => outcome.clone(),
                            };
                            *anyhow_basename_outcomes
                                .entry(format!("{shape_name}|{detail}"))
                                .or_default() += 1;
                            if matches!(
                                measured.as_ref().map(|(value, _)| &value.outcome),
                                Some(Outcome::Refused(Refusal::Shadowed))
                            ) {
                                let reason = shadow_detail(&walks, &file, node, &source)
                                    .unwrap_or("diagnostic_unavailable");
                                *anyhow_shadow_details.entry(reason.to_owned()).or_default() += 1;
                            }
                        }
                        let outcome_ref = measured.as_ref().map(|(value, _)| &value.outcome);
                        let member = anyhow_exported_member(outcome_ref);
                        let effective_name = member.unwrap_or(shape_name).to_owned();
                        let shapes = macro_arm_shape(node, &effective_name, &source);
                        let is_anyhow = member.is_some();
                        let anyhow_exempt = anyhow_supported_arm(member, &shapes);
                        let baseline_class = measured
                            .as_ref()
                            .and_then(|(measurement, _)| {
                                measurement.reads.iter().find_map(|read| match read {
                                    Read::Diagnostic(note) => note.strip_prefix("baseline:"),
                                    _ => None,
                                })
                            })
                            .unwrap_or("other");
                        let mut baseline_blockers = std::collections::BTreeSet::new();
                        match baseline_class {
                            "anyhow" => {}
                            "facade" => {
                                baseline_blockers.insert("facade".to_owned());
                            }
                            "glob" => {
                                baseline_blockers.insert("glob".to_owned());
                            }
                            _ => {
                                baseline_blockers.insert("other".to_owned());
                            }
                        }
                        if !anyhow_supported_arm(Some(&effective_name), &shapes) {
                            baseline_blockers.insert("unsupported".to_owned());
                        }
                        let facade_evidence = measured
                            .as_ref()
                            .into_iter()
                            .flat_map(|(measurement, _)| &measurement.reads)
                            .filter_map(|read| match read {
                                Read::Diagnostic(note) => {
                                    note.strip_prefix("facade-evidence:").map(str::to_owned)
                                }
                                _ => None,
                            })
                            .collect();
                        let mut anyhow_blockers = std::collections::BTreeSet::new();
                        let mut facade_shapes = std::collections::BTreeSet::new();
                        let mut glob_sources = std::collections::BTreeSet::new();
                        if (is_anyhow || matches!(shape_name, "anyhow" | "bail" | "ensure"))
                            && !anyhow_exempt
                        {
                            match measured.as_ref().map(|(value, _)| &value.outcome) {
                                Some(Outcome::Refused(Refusal::FacadeEdgeUnbound)) => {
                                    anyhow_blockers.insert("facade".to_owned());
                                    facade_shapes = facade_shape(&walks, &file, node, &source);
                                }
                                Some(Outcome::Refused(Refusal::GlobMayBindRoot)) => {
                                    anyhow_blockers.insert("glob".to_owned());
                                    glob_sources = glob_refusal_sources(
                                        analyzer, &walks, &file, node, &source, &facts,
                                    );
                                }
                                Some(Outcome::Refused(reason)) => {
                                    anyhow_blockers.insert(format!("other_refusal:{reason:?}"));
                                }
                                Some(Outcome::Stopped(reason)) => {
                                    anyhow_blockers.insert(format!("other_stop:{reason:?}"));
                                }
                                Some(Outcome::PackageProven { .. }) if !is_anyhow => {
                                    anyhow_blockers.insert("other_package".to_owned());
                                }
                                None => {
                                    anyhow_blockers.insert(format!(
                                        "other_bucket:{}",
                                        category.unwrap_or("unknown")
                                    ));
                                }
                                _ => {}
                            }
                            if shapes.contains(&"single_expression") {
                                anyhow_blockers.insert("unsupported:single_expression".to_owned());
                            }
                            if shapes.contains(&"message_less") {
                                anyhow_blockers.insert("unsupported:message_less".to_owned());
                            }
                            if shapes.contains(&"other_or_unparseable") {
                                anyhow_blockers.insert("unsupported:other".to_owned());
                            }
                        }
                        for shape in &facade_shapes {
                            *anyhow_facade_shapes.entry(shape.clone()).or_default() += 1;
                        }
                        for glob in &glob_sources {
                            *anyhow_glob_sources.entry(glob.clone()).or_default() += 1;
                        }
                        let standard = standard_macro_exempt(&identity, node, &source);
                        let operand_sites = operand_syntax_sites(node, &source);
                        let (
                            operand_question_sites,
                            operand_err_sites,
                            operand_open_blocks,
                            operand_hidden_seed_boundaries,
                        ) = operand_sites.unwrap_or_default();
                        if operand_sites.is_none()
                            || operand_open_blocks != 0
                            || operand_hidden_seed_boundaries != 0
                        {
                            baseline_blockers.insert("unsupported".to_owned());
                        }
                        macros.insert(
                            node.id(),
                            MacroCoverage {
                                standard,
                                anyhow: is_anyhow,
                                anyhow_exempt,
                                basename: shape_name.to_owned(),
                                effective_name: effective_name.clone(),
                                operand_question_sites,
                                operand_err_sites,
                                operand_open_blocks,
                                operand_hidden_seed_boundaries,
                                operands_unavailable: operand_sites.is_none(),
                                anyhow_blockers,
                                facade_evidence,
                                baseline_blockers,
                                facade_shapes,
                                glob_sources,
                            },
                        );
                        if matches!(basename, Some("anyhow" | "bail" | "ensure")) {
                            let spelling_shapes = macro_arm_shape(node, shape_name, &source);
                            basename_shapes.record(shape_name, &spelling_shapes);
                        }
                        if let Some((measurement, legacy)) = measured {
                            match measurement.outcome {
                                Outcome::PackageProven { package, .. } => {
                                    proven += 1;
                                    if package.name == "anyhow" {
                                        anyhow_proven += 1;
                                        for shape in &shapes {
                                            *anyhow_shapes
                                                .entry(format!("{effective_name}:{shape}"))
                                                .or_default() += 1;
                                        }
                                    }
                                    *packages.entry(package.name).or_default() += 1;
                                }
                                Outcome::Refused(reason) => {
                                    *counts.entry(format!("refused:{reason:?}")).or_default() += 1
                                }
                                Outcome::Stopped(reason) => {
                                    *counts.entry(format!("stopped:{reason:?}")).or_default() += 1
                                }
                            }
                            if let Some(legacy) = legacy {
                                let label = match legacy {
                                    LegacyComparison::Agree => "agree".to_owned(),
                                    LegacyComparison::Unavailable => "unavailable".to_owned(),
                                    LegacyComparison::Disagree { legacy, candidate } => {
                                        format!("disagree:{legacy}:{candidate}")
                                    }
                                };
                                *comparisons.entry(label).or_default() += 1;
                            }
                        }
                    }
                    let mut cursor = node.walk();
                    pending.extend(node.named_children(&mut cursor));
                }
                for seed in seeds {
                    let coverage = (seed.kind() == "function_item")
                        .then(|| procedure_anyhow_coverage(seed, &macros));
                    if let Some(coverage) = coverage.as_ref().filter(|coverage| coverage.seen != 0)
                    {
                        cc_procedures.record(coverage.clone());
                    }
                    if let Some((groups, ranges)) = &mut procedure_join
                        && seed.kind() == "function_item"
                    {
                        let path = file.rel_path().to_string_lossy().into_owned();
                        if ranges.contains(&(path.clone(), seed.start_byte(), seed.end_byte()))
                            && let Some(name) = seed.child_by_field_name("name")
                        {
                            let name =
                                brokk_bifrost_rust::declarations::rust_node_text(name, &source);
                            if let Some((_, count)) = groups.get_mut(&(path, name.to_owned())) {
                                count.record(coverage.clone().expect("function coverage"));
                            }
                        }
                    }
                    seed_counts(seed, &source, &macros, &mut seed_totals);
                }
            });
        }
        stop_progress.send(()).expect("stop progress reporter");
        progress_thread.join().expect("progress reporter failed");
        eprintln!(
            "corpus progress: {total_files}/{total_files} files done; elapsed={}s",
            started.elapsed().as_secs()
        );
        println!(
            "invocations_seen={seen} package_proven={proven} export_claim_required={proven} rustdoc_verified_export=0 files_unavailable={files_unavailable}"
        );
        println!("invocations_by_position={positions:?}");
        println!("non_external_classification={non_external:?}");
        println!("macro_family_outcomes={family_outcomes:?}");
        println!("anyhow_basename_outcomes={anyhow_basename_outcomes:?}");
        println!("anyhow_shadow_details={anyhow_shadow_details:?}");
        println!("anyhow_facade_shapes={anyhow_facade_shapes:?}");
        println!("anyhow_glob_sources={anyhow_glob_sources:?}");
        println!(
            "facade_conditional_demands={} facade_conditional_nanos={} facade_reported_evidence_sql={}",
            CONDITIONAL_QUERY_CALLS.load(std::sync::atomic::Ordering::Relaxed),
            CONDITIONAL_QUERY_NANOS.load(std::sync::atomic::Ordering::Relaxed),
            CONDITIONAL_QUERY_SQL.load(std::sync::atomic::Ordering::Relaxed)
        );
        if let Some((groups, _)) = procedure_join {
            let mut totals = BTreeMap::<&str, usize>::new();
            let mut combinations = BTreeMap::<String, usize>::new();
            let mut admission_evidence = BTreeMap::<String, usize>::new();
            let mut facade_shapes = BTreeMap::<String, usize>::new();
            let mut glob_sources = BTreeMap::<String, usize>::new();
            for (_, (expected, count)) in groups {
                *totals.entry("expected").or_default() += expected;
                if expected != count.matched {
                    *totals.entry("unmatched_expected").or_default() += expected;
                    *totals.entry("unmatched_observed").or_default() += count.matched;
                } else {
                    *totals.entry("all_supported").or_default() += count.all_supported;
                    *totals.entry("identity_supported").or_default() += count.identity_supported;
                    *totals.entry("previous_facade_only").or_default() +=
                        count.previous_facade_only;
                    *totals.entry("previous_facade_only_recovered").or_default() +=
                        count.previous_facade_only_recovered;
                    *totals.entry("incomplete").or_default() += count.incomplete;
                    *totals.entry("no_anyhow").or_default() += count.no_anyhow;
                    for (key, n) in count.admission_evidence {
                        *admission_evidence.entry(key).or_default() += n;
                    }
                    for (key, n) in count.blocker_combinations {
                        *combinations.entry(key).or_default() += n;
                    }
                    for (key, n) in count.facade_shapes {
                        *facade_shapes.entry(key).or_default() += n;
                    }
                    for (key, n) in count.glob_sources {
                        *glob_sources.entry(key).or_default() += n;
                    }
                }
            }
            println!("arm0_procedure_join={totals:?}");
            println!("arm0_admission_evidence={admission_evidence:?}");
            println!("arm0_blocker_combinations={combinations:?}");
            println!("arm0_facade_shapes={facade_shapes:?}");
            println!("arm0_glob_sources={glob_sources:?}");
        }
        println!(
            "cc_procedure_join={:?}",
            BTreeMap::from([
                ("with_anyhow", cc_procedures.matched),
                ("all_supported", cc_procedures.all_supported),
                ("identity_supported", cc_procedures.identity_supported),
                ("previous_facade_only", cc_procedures.previous_facade_only),
                (
                    "previous_facade_only_recovered",
                    cc_procedures.previous_facade_only_recovered
                ),
                ("incomplete", cc_procedures.incomplete),
            ])
        );
        println!(
            "cc_blocker_combinations={:?}",
            cc_procedures.blocker_combinations
        );
        println!(
            "cc_admission_evidence={:?}",
            cc_procedures.admission_evidence
        );
        println!("cc_facade_shapes={:?}", cc_procedures.facade_shapes);
        println!("cc_glob_sources={:?}", cc_procedures.glob_sources);
        println!("anyhow_package_proven={anyhow_proven} anyhow_arm_shapes={anyhow_shapes:?}");
        println!(
            "anyhow_bail_ensure_basename_invocations={} anyhow_bail_ensure_basename_arm_shapes={:?}",
            basename_shapes.invocations, basename_shapes.labels
        );
        let shares = anyhow_shapes
            .iter()
            .map(|(shape, count)| {
                (
                    shape,
                    (anyhow_proven != 0).then(|| *count as f64 / anyhow_proven as f64),
                )
            })
            .collect::<BTreeMap<_, _>>();
        println!("anyhow_arm_shape_shares_of_package_proven={shares:?}");
        let basename_shares = basename_shapes.shares();
        println!("basename_arm_shape_shares_of_basename_invocations={basename_shares:?}");
        println!("seed_coverage_and_syntax_sites={seed_totals:?}");
        println!(
            "site_counts_are_syntax_proxies=true raise_event_assumed=true async_functions_always_open=true"
        );
        println!("refusals_and_stops={counts:?}");
        println!("selected_packages={packages:?}");
        println!("selected_package_legacy_comparison={comparisons:?}");
        println!("defining_package_claim_required={proven} lexical_guard_obstructions=unavailable");
    }

    struct RustUnavailableOptIn;
    impl brokk_bifrost_store::analyzer::store::StoreLanguageSupport for RustUnavailableOptIn {
        fn captures_unavailable_configuration_inputs(&self) -> bool {
            true
        }

        fn is_configuration_input_path(&self, path: &std::path::Path) -> bool {
            super::super::file_dependency_evidence::cargo_input(path)
                || super::super::toolchain_evidence::rust_toolchain_input(path)
        }
    }

    fn seed_unavailable_configuration(analyzer: &RustAnalyzer, path: Option<&str>) {
        let snapshot = analyzer
            .inner
            .selected_workspace_snapshots()
            .get("rust")
            .cloned()
            .unwrap();
        let path = path.map(str::to_owned);
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .conn
        .execute(move |connection| {
            connection.execute(
                "DELETE FROM workspace_unavailable_configuration_inputs
                 WHERE workspace_id=?1 AND lang='rust' AND generation=?2",
                rusqlite::params![snapshot.workspace_id.as_str(), snapshot.generation.get()],
            )?;
            if let Some(path) = path {
                // The store records an absent configuration coordinate as a
                // `file_present=0` row; a refused file leaves no such row.
                connection.execute(
                    "DELETE FROM workspace_file_versions
                     WHERE workspace_id=?1 AND lang='rust' AND generation=?2
                       AND input_kind='configuration' AND rel_path=?3
                       AND file_present=0",
                    rusqlite::params![
                        snapshot.workspace_id.as_str(),
                        snapshot.generation.get(),
                        &path
                    ],
                )?;
                let selected_rows: i64 = connection.query_row(
                    "SELECT COUNT(*) FROM workspace_file_versions
                     WHERE workspace_id=?1 AND lang='rust' AND generation=?2
                       AND input_kind='configuration' AND rel_path=?3
                       AND valid_from<=?4 AND (valid_until IS NULL OR ?4<valid_until)",
                    rusqlite::params![
                        snapshot.workspace_id.as_str(),
                        snapshot.generation.get(),
                        &path,
                        snapshot.revision
                    ],
                    |row| row.get(0),
                )?;
                assert_eq!(
                    selected_rows, 0,
                    "unavailable path {path} must be disjoint from selected configuration rows"
                );
                connection.execute(
                    "INSERT INTO workspace_unavailable_configuration_inputs(
                        workspace_id,lang,generation,rel_path,cause,valid_from)
                     VALUES(?1,'rust',?2,?3,'refused',?4)",
                    rusqlite::params![
                        snapshot.workspace_id.as_str(),
                        snapshot.generation.get(),
                        &path,
                        snapshot.revision
                    ],
                )?;
            }
            Ok::<(), brokk_bifrost_analysis::analyzer::store::StoreError>(())
        })
        .unwrap();
    }

    fn unavailable_dependency_answer(
        analyzer: &RustAnalyzer,
    ) -> Result<GraphQuestion, GraphFailure> {
        let file = super::super::test_support::exact_analyzed_file(analyzer, "src/lib.rs");
        let units = facade_units(analyzer, &file, None).unwrap();
        assert!(!units.is_empty());
        super::super::native_graph::with_rust_graph_operation(
            analyzer,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
            |operation| {
                let _frame = analyzer
                    .retained_operation_read_frame(&*operation)
                    .expect("selected operation read frame");
                Ok(dependency_for_unit(
                    analyzer,
                    &file,
                    "alias",
                    Some(&units[0].key),
                ))
            },
        )
        .unwrap()
        .unwrap_or_else(|_| panic!("selected Rust graph operation unavailable"))
    }

    #[test]
    #[hardwon("#22308: Rust external macro graph ignored unavailable configuration")]
    fn unavailable_configuration_stops_macro_routes_and_empty_preserves_reads() {
        let locked = lock(Some(&"ab".repeat(32)));
        let manifest = concat!(
            "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n",
            "[dependencies]\nalias={package='widget',version='1'}\n"
        );
        let source = "use alias::bail; fn f() { bail!(); }";
        let cases: [(&str, Vec<(&str, &str)>); 3] = [
            (
                "other/Cargo.toml",
                vec![
                    ("Cargo.toml", manifest),
                    ("Cargo.lock", locked.as_str()),
                    (".cargo/config.toml", "[build]\n"),
                    ("src/lib.rs", source),
                ],
            ),
            (
                "Cargo.lock",
                vec![
                    ("Cargo.toml", manifest),
                    (".cargo/config.toml", "[build]\n"),
                    ("src/lib.rs", source),
                ],
            ),
            (
                ".cargo/config.toml",
                vec![
                    ("Cargo.toml", manifest),
                    ("Cargo.lock", locked.as_str()),
                    ("src/lib.rs", source),
                ],
            ),
        ];

        use brokk_bifrost_store::analyzer::store::language_support::neutral_fixture;
        for (path, files) in cases {
            let (_fixture, analyzer) = super::super::test_support::certified_project(&files);
            let _scope = AnalyzerQueryScope::new(&analyzer);
            let first = unavailable_dependency_answer(&analyzer);
            let second = unavailable_dependency_answer(&analyzer);
            assert_eq!(format!("{first:?}"), format!("{second:?}"), "{path}");

            let _rules = neutral_fixture::demand_installer_fixture(
                brokk_bifrost_core::analyzer::Language::Rust,
                &RustUnavailableOptIn,
            );
            seed_unavailable_configuration(&analyzer, Some(path));
            let failure = unavailable_dependency_answer(&analyzer).unwrap_err();
            assert!(
                matches!(
                    failure.outcome,
                    GraphFailureKind::Stopped(Stop::RouteUnavailable)
                ),
                "{path}: {failure:?}"
            );
            let expected_read = format!("[({path:?}, \"refused\")]");
            assert!(
                failure
                    .reads
                    .iter()
                    .any(|read| matches!(read, Read::Graph(value) if value == &expected_read)),
                "{path}: {:?}",
                failure.reads
            );
            seed_unavailable_configuration(&analyzer, None);
            assert_eq!(
                format!("{first:?}"),
                format!("{:?}", unavailable_dependency_answer(&analyzer)),
                "{path} recovery"
            );
        }
    }
}
