//! Files-only Go evidence projected into the shared #2442 contract.
//!
//! One bounded acquisition owns the returned rows. No workspace index, process,
//! disk read, semantic-pack production, or query-triggered discovery lives here.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::path::{Component, Path, PathBuf};

use brokk_bifrost_go::build_files::{
    BuildFileIssueKind, BuildFileLimits, GoBuildDocument, GoChecksumTarget, GoDirective,
    GoDirectiveEntry, parse_go_mod, parse_go_sum, parse_go_work, parse_vendor_modules,
};

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_analysis::analyzer::semantic_model::{
    DependencyCondition, DependencyEvidence, DependencyEvidenceGap, DependencyEvidenceGapKind,
    DependencyEvidenceKind, DependencyFileEvidence, DependencyFileEvidenceLimits,
};

use brokk_bifrost_analysis::analyzer::topology::DependencyScope;

use brokk_bifrost_analysis::analyzer::topology::TopologyCompleteness;

use brokk_bifrost_analysis::analyzer::topology::{
    TopologyBuildSystem, TopologyEntity, TopologyEntityAttributes,
};

use brokk_bifrost_analysis::analyzer::topology::TopologyEntityKind;

use brokk_bifrost_analysis::analyzer::topology::TopologyProvenance;

use brokk_bifrost_analysis::analyzer::topology::TopologyProvenanceKind;

use brokk_bifrost_analysis::workspace_document::has_portable_windows_path_prefix;

use brokk_bifrost_analysis::workspace_document::validate_workspace_relative_path;

/// An exact, authorized snapshot supplied by the upstream store/acquisition.
/// Paths are workspace-relative; source may come from a committed or overlay
/// snapshot. The reader never falls back to the ambient disk.
#[derive(Debug, Clone, Copy)]
pub struct GoBuildSnapshot<'a> {
    pub path: &'a Path,
    pub source: &'a str,
    /// Blob identity of the selected snapshot's original bytes. Rows record
    /// it as their source digest, which the store checks against the
    /// retained input it presents.
    pub oid: git2::Oid,
}

/// Shared topology identity convention for a Go module's build project.
/// Internal ownership publication must use this same entity, not display names.
pub fn go_build_project(path: &Path, module: &str) -> Option<TopologyEntity> {
    go_build_entity(path, Some(module))
}

/// Shared topology identity convention for an explicitly supplied go.work.
pub fn go_build_workspace(path: &Path) -> Option<TopologyEntity> {
    go_build_entity(path, None)
}

/// Derive Go project and workspace coordinates from their manifest in one place.
fn go_build_entity(path: &Path, module: Option<&str>) -> Option<TopologyEntity> {
    let location = path.to_string_lossy().replace('\\', "/");
    let (kind, name) = match module {
        Some(module) => (
            TopologyEntityKind::BuildProject,
            format!("go:{location}:{module}"),
        ),
        None => (TopologyEntityKind::Workspace, format!("go:{location}")),
    };
    TopologyEntity::project(
        TopologyBuildSystem::Go,
        None,
        module.unwrap_or(""),
        TopologyEntityAttributes {
            kind,
            name,
            owner_id: None,
            root: path.parent().map(Path::to_path_buf),
            provenance: vec![TopologyProvenance::new(
                path,
                TopologyProvenanceKind::ProjectDeclaration,
            )],
            completeness: TopologyCompleteness::Complete,
        },
    )
}

struct DeclarationFile<'a> {
    snapshot: GoBuildSnapshot<'a>,
    document: GoBuildDocument,
    owner: Option<String>,
    digest: String,
}

/// Acquire declarations, checksum observations and unvalidated vendor rows.
/// Root requirements deliberately do not establish the complete MVS graph.
///
/// `unavailable` names inputs the caller could not supply, and whether more
/// of them may exist. The caller reports their gaps.
pub fn collect_go_build_evidence(
    snapshots: &[GoBuildSnapshot<'_>],
    unavailable: brokk_bifrost_analysis::analyzer::store::SelectedUnavailableDependencyInputs<'_>,
    limits: &DependencyFileEvidenceLimits,
    cancellation: Option<&CancellationToken>,
) -> DependencyFileEvidence {
    let cancelled = || cancellation.is_some_and(CancellationToken::is_cancelled);
    let mut result = DependencyFileEvidence::default();
    let parser_limits = BuildFileLimits {
        max_bytes: limits.max_file_bytes,
        max_tokens: limits.max_rows.saturating_mul(8).saturating_add(32),
        max_entries: limits.max_rows,
    };
    let mut declarations = HashMap::new();
    let mut integrity = Vec::new();
    let mut seen = HashSet::new();
    // Whether every supplied go.work was read, parsed completely and has only
    // `use` paths inside the snapshot. Until then, any of them may `use` a
    // module and so unvalidate its listing. This is deliberately global: one
    // such go.work anywhere, even under testdata or vendor, unvalidates every
    // module listing. A go.work the caller could not supply, or may have
    // omitted, is unknown too (#23169).
    let mut workfiles_known = !unavailable.truncated
        && !unavailable
            .paths
            .iter()
            .any(|(path, _)| path.file_name().is_some_and(|name| name == "go.work"));
    let mut attempted_files = 0;
    for snapshot in snapshots {
        let name = snapshot.path.file_name().and_then(|name| name.to_str());
        let vendor = snapshot.path.ends_with(Path::new("vendor/modules.txt"));
        if !matches!(name, Some("go.mod" | "go.work" | "go.sum" | "go.work.sum")) && !vendor {
            continue;
        }
        if cancelled() {
            gap(
                &mut result,
                snapshot.path,
                0..0,
                DependencyEvidenceGapKind::Cancelled,
                "Go acquisition cancelled",
            );
            workfiles_known = false;
            break;
        }
        if attempted_files >= limits.max_files
            || snapshot.source.len() > limits.max_file_bytes
            || snapshot.source.len() > limits.max_total_bytes.saturating_sub(result.bytes_read)
        {
            gap(
                &mut result,
                snapshot.path,
                0..0,
                DependencyEvidenceGapKind::Limit,
                "Go build-file acquisition limit",
            );
            workfiles_known = false;
            break;
        }
        // Rejected paths and duplicate snapshots still consume acquisition
        // work. Otherwise an arbitrarily long invalid input could bypass the
        // file bound and accumulate unbounded diagnostics.
        attempted_files += 1;
        let path = match validate_workspace_relative_path(snapshot.path) {
            Ok(path) if path == snapshot.path => path,
            _ => {
                workfiles_known &= name != Some("go.work");
                gap(
                    &mut result,
                    snapshot.path,
                    0..0,
                    DependencyEvidenceGapKind::UnsafePath,
                    "Go snapshot path must be canonical and workspace-relative",
                );
                continue;
            }
        };
        if !seen.insert(path.clone()) {
            workfiles_known &= name != Some("go.work");
            // Conflicting snapshots cannot make the first supplied file
            // authoritative, especially during vendor reconciliation.
            declarations.remove(&path);
            integrity.retain(|previous: &GoBuildSnapshot<'_>| previous.path != path);
            gap(
                &mut result,
                &path,
                0..0,
                DependencyEvidenceGapKind::Conflict,
                "Multiple snapshots supplied for one build file",
            );
            continue;
        }
        result.files_read += 1;
        result.bytes_read += snapshot.source.len();
        if name == Some("go.mod") || name == Some("go.work") {
            let document = if name == Some("go.mod") {
                parse_go_mod(snapshot.source, &parser_limits, cancelled)
            } else {
                parse_go_work(snapshot.source, &parser_limits, cancelled)
            };
            for error in &document.issues {
                syntax_gap(&mut result, &path, error.kind, error.range.clone());
            }
            workfiles_known &= name != Some("go.work") || document.complete();
            let mut identities =
                document
                    .entries
                    .iter()
                    .filter_map(|entry| match &entry.directive {
                        GoDirective::Module(module) => Some(module.value.as_str()),
                        _ => None,
                    });
            let module = identities.next();
            let owner = if name == Some("go.work") {
                go_build_workspace(&path).map(|entity| entity.id().to_string())
            } else {
                module
                    .filter(|_| identities.next().is_none())
                    .and_then(|module| go_build_project(&path, module))
                    .map(|entity| entity.id().to_string())
            };
            if owner.is_none() {
                gap(
                    &mut result,
                    &path,
                    0..0,
                    DependencyEvidenceGapKind::Unresolved,
                    "Module ownership requires exactly one valid module declaration",
                );
            }
            declarations.insert(
                path,
                DeclarationFile {
                    snapshot: *snapshot,
                    document,
                    owner,
                    digest: snapshot.oid.to_string(),
                },
            );
        } else {
            integrity.push(*snapshot);
        }
    }

    // Sort only this bounded acquisition's paths so order never selects a
    // workspace or changes row identity. Nothing survives the return.
    let mut paths: Vec<_> = declarations.keys().cloned().collect();
    paths.sort();
    // Supplied go.mod files that some supplied go.work `use`s. Membership is
    // proved only by an exact match on a supplied go.mod. Any other `use`
    // (absolute, outside the snapshot, with a backslash, or naming a missing
    // or differently spelled directory, which a case-insensitive or symlinked
    // filesystem may alias to a module here) leaves membership unknown. Go
    // refuses to build a workspace whose member it cannot load.
    let mut workspace_members = HashSet::new();
    for (path, file) in &declarations {
        if path.file_name().is_none_or(|name| name != "go.work") {
            continue;
        }
        for entry in &file.document.entries {
            let GoDirective::Use(member) = &entry.directive else {
                continue;
            };
            match relative_reference(path, &member.value).map(|root| root.join("go.mod")) {
                Some(manifest)
                    if !member.value.contains('\\') && declarations.contains_key(&manifest) =>
                {
                    workspace_members.insert(manifest);
                }
                _ => workfiles_known = false,
            }
        }
    }
    for path in &paths {
        let file = &declarations[path];
        for entry in &file.document.entries {
            if cancelled() {
                gap(
                    &mut result,
                    path,
                    entry.range.clone(),
                    DependencyEvidenceGapKind::Cancelled,
                    "Go declaration projection cancelled",
                );
                return result;
            }
            if let Some(mut row) = declaration_row(file, entry) {
                apply_requirement_context(&mut row, file, &declarations);
                if !push_row(&mut result, row, limits) {
                    return result;
                }
            }
            match &entry.directive {
                GoDirective::Use(member) => {
                    let manifest =
                        relative_reference(path, &member.value).map(|root| root.join("go.mod"));
                    match manifest {
                        Some(manifest)
                            if declarations
                                .get(&manifest)
                                .is_some_and(|member| member.owner.is_some()) => {}
                        Some(_) => gap(
                            &mut result,
                            path,
                            member.range.clone(),
                            DependencyEvidenceGapKind::Missing,
                            "Workspace member has no supplied valid go.mod snapshot",
                        ),
                        None => gap(
                            &mut result,
                            path,
                            member.range.clone(),
                            DependencyEvidenceGapKind::UnsafePath,
                            "Workspace member is outside the authorized snapshot",
                        ),
                    }
                }
                GoDirective::Replace {
                    source,
                    local: true,
                    ..
                } => {
                    match relative_reference(path, &source.value).map(|root| root.join("go.mod")) {
                        Some(manifest)
                            if declarations
                                .get(&manifest)
                                .is_some_and(|replacement| replacement.owner.is_some()) => {}
                        Some(_) => gap(
                            &mut result,
                            path,
                            source.range.clone(),
                            DependencyEvidenceGapKind::Unresolved,
                            "Local replacement path retained; its version and module selection remain unknown",
                        ),
                        None => gap(
                            &mut result,
                            path,
                            source.range.clone(),
                            DependencyEvidenceGapKind::UnsafePath,
                            "Local replacement source is outside the supplied workspace snapshot",
                        ),
                    }
                }
                _ => {}
            }
        }
    }

    integrity.sort_by(|left, right| left.path.cmp(right.path));
    for snapshot in integrity {
        let path = snapshot.path;
        let digest = snapshot.oid.to_string();
        let parent = path.parent().expect("build file has parent");
        let declaration_path = if path.file_name().is_some_and(|name| name == "go.work.sum") {
            parent.join("go.work")
        } else if path.ends_with(Path::new("vendor/modules.txt")) {
            parent.parent().unwrap_or(Path::new("")).join("go.mod")
        } else {
            parent.join("go.mod")
        };
        let declaring = declarations.get(&declaration_path);
        let owner = declaring.and_then(|file| file.owner.clone());
        if path.ends_with(Path::new("vendor/modules.txt")) {
            let document = parse_vendor_modules(snapshot.source, &parser_limits, cancelled);
            let owner = if document.workspace.is_some() {
                declarations
                    .get(&parent.parent().unwrap_or(Path::new("")).join("go.work"))
                    .and_then(|file| file.owner.clone())
            } else {
                owner
            };
            // In workspace mode the go command reads only the workspace's own
            // vendor directory and ignores every module's listing (#23140).
            // A default build from the module directory enters the first
            // go.work at or above it, whatever that file contains; a build
            // from any workspace that uses the module ignores the listing too.
            let module_root = declaration_path.parent().expect("go.mod has a parent");
            let workspace_mode = !workfiles_known
                || workspace_members.contains(&declaration_path)
                || module_root
                    .ancestors()
                    .any(|directory| seen.contains(&directory.join("go.work")));
            let validated = document.complete()
                && document.workspace.is_none()
                && !workspace_mode
                && declaring.is_some_and(|file| module_vendor_consistent(file, &document));
            if !validated {
                gap(
                    &mut result,
                    path,
                    0..0,
                    DependencyEvidenceGapKind::Unresolved,
                    "Vendor snapshot selection is unvalidated against module/workspace declarations",
                );
            }
            for error in document.issues {
                syntax_gap(&mut result, path, error.kind, error.range);
            }
            for module in document.modules {
                let source = module.replacement.as_ref().map_or_else(
                    || Some(format!("module:{}", module.module.value)),
                    |replacement| {
                        Some(format!(
                            "{}:{}",
                            if replacement.local { "local" } else { "module" },
                            replacement.source.value
                        ))
                    },
                );
                let package = module
                    .replacement
                    .as_ref()
                    .filter(|replacement| !replacement.local)
                    .map_or_else(
                        || module.module.value.clone(),
                        |replacement| replacement.source.value.clone(),
                    );
                let version = module.replacement.as_ref().map_or_else(
                    || module.version.as_ref().map(|version| version.value.clone()),
                    |replacement| {
                        replacement
                            .version
                            .as_ref()
                            .map(|version| version.value.clone())
                    },
                );
                let mut conditions = vec![condition(
                    "go_evidence",
                    if validated {
                        "validated_module_vendor_snapshot"
                    } else {
                        "unvalidated_vendor_snapshot"
                    },
                )];
                if module.explicit.is_some() {
                    conditions.push(condition("go_vendor_explicit", "true"));
                }
                let mut evidence_range = module.header_range.clone();
                if let Some(explicit) = &module.explicit {
                    evidence_range.end = evidence_range.end.max(explicit.end);
                }
                if let Some(go) = &module.declared_go {
                    evidence_range.end = evidence_range.end.max(go.range.end);
                    conditions.push(condition("go_requirement", &go.value));
                }
                if module.replacement.is_some() {
                    conditions.push(condition("go_original_module", &module.module.value));
                    if let Some(version) = &module.version {
                        conditions.push(condition("go_original_version", &version.value));
                    }
                    if module.explicit.is_none() && module.packages.is_empty() {
                        conditions.push(condition("go_constraint", "replacement_only"));
                    }
                }
                let row = DependencyEvidence {
                    ecosystem: GO_MODULE_ECOSYSTEM.to_owned(),
                    package,
                    // Until reconciliation, this is a constraint/observation,
                    // not a locked selected graph or installed instance.
                    kind: if validated
                        && module.version.is_some()
                        && (module.explicit.is_some() || !module.packages.is_empty())
                    {
                        DependencyEvidenceKind::Locked
                    } else {
                        DependencyEvidenceKind::Constraint
                    },
                    version_requirement: None,
                    exact_version: version,
                    source,
                    locator: Some(format!("vendor:{}", module.header_range.start)),
                    declared_by: owner.clone(),
                    scope: DependencyScope::Unknown,
                    conditions,
                    build_file: path.to_path_buf(),
                    source_digest: digest.clone(),
                    byte_range: evidence_range,
                    complete: validated,
                };
                if !push_row(&mut result, row, limits) {
                    return result;
                }
            }
        } else {
            let document = parse_go_sum(snapshot.source, &parser_limits, cancelled);
            for error in document.issues {
                syntax_gap(&mut result, path, error.kind, error.range);
            }
            for entry in document.entries {
                let row = DependencyEvidence {
                    ecosystem: GO_MODULE_ECOSYSTEM.to_owned(),
                    package: entry.module.value.clone(),
                    kind: DependencyEvidenceKind::Checksum,
                    version_requirement: None,
                    exact_version: Some(entry.version.value),
                    source: Some(format!("module:{}", entry.module.value)),
                    locator: Some(format!("checksum:{}", entry.checksum.value)),
                    declared_by: owner.clone(),
                    scope: DependencyScope::Unknown,
                    conditions: vec![condition(
                        "go_checksum_target",
                        match entry.target {
                            GoChecksumTarget::Module => "module",
                            GoChecksumTarget::Manifest => "go.mod",
                        },
                    )],
                    build_file: path.to_path_buf(),
                    source_digest: digest.clone(),
                    byte_range: entry.range,
                    complete: true,
                };
                if !push_row(&mut result, row, limits) {
                    return result;
                }
            }
        }
    }
    // Every files-only acquisition retains the selection frontier, even when
    // all supplied declarations parsed successfully. No root requirements or
    // checksum entry justify a complete empty selected dependency graph.
    if let Some(path) = paths.first() {
        gap(
            &mut result,
            path,
            0..0,
            DependencyEvidenceGapKind::Unresolved,
            "Files-only root requirements do not establish the MVS-selected graph or installed toolchain",
        );
    } else {
        gap(
            &mut result,
            Path::new("go.mod"),
            0..0,
            DependencyEvidenceGapKind::Missing,
            "No module/workspace declarations supplied; integrity observations do not establish selection",
        );
    }
    result
}

fn declaration_row(
    file: &DeclarationFile<'_>,
    entry: &GoDirectiveEntry,
) -> Option<DependencyEvidence> {
    let (package, kind, requirement, source, conditions) = match &entry.directive {
        GoDirective::Module(_) | GoDirective::Use(_) => return None,
        GoDirective::Require {
            module,
            version,
            indirect,
        } => (
            module.value.clone(),
            DependencyEvidenceKind::Declared,
            Some(version.value.clone()),
            Some(format!("module:{}", module.value)),
            vec![condition(
                "go_indirect",
                if indirect.is_some() { "true" } else { "false" },
            )],
        ),
        GoDirective::Exclude { module, version } => (
            module.value.clone(),
            DependencyEvidenceKind::Constraint,
            Some(version.value.clone()),
            Some(format!("module:{}", module.value)),
            vec![condition("go_constraint", "excluded")],
        ),
        GoDirective::Replace {
            module,
            version,
            source,
            source_version,
            local,
        } => {
            let mut conditions = vec![
                condition("go_constraint", "replacement"),
                condition("go_original_module", &module.value),
            ];
            if let Some(version) = version {
                conditions.push(condition("go_original_version", &version.value));
            }
            (
                if *local {
                    module.value.clone()
                } else {
                    source.value.clone()
                },
                DependencyEvidenceKind::Constraint,
                source_version.as_ref().map(|version| version.value.clone()),
                Some(format!(
                    "{}:{}",
                    if *local { "local" } else { "module" },
                    source.value
                )),
                conditions,
            )
        }
        GoDirective::Go(version) => (
            "go".to_owned(),
            DependencyEvidenceKind::Constraint,
            Some(version.value.clone()),
            None,
            vec![condition("go_constraint", "declared_language_requirement")],
        ),
        GoDirective::Toolchain(version) => (
            "go".to_owned(),
            DependencyEvidenceKind::Constraint,
            Some(version.value.clone()),
            None,
            vec![condition("go_constraint", "declared_toolchain_requirement")],
        ),
    };
    Some(DependencyEvidence {
        ecosystem: if package == "go" && source.is_none() {
            GO_TOOLCHAIN_ECOSYSTEM
        } else {
            GO_MODULE_ECOSYSTEM
        }
        .to_owned(),
        package,
        kind,
        version_requirement: requirement,
        exact_version: None,
        source,
        locator: None,
        declared_by: file.owner.clone(),
        scope: DependencyScope::Unknown,
        conditions,
        build_file: file.snapshot.path.to_path_buf(),
        source_digest: file.digest.clone(),
        byte_range: entry.range.clone(),
        complete: file.document.complete() && file.owner.is_some(),
    })
}

/// A `replace` recorded by a declaration or a vendor listing row.
pub(crate) struct GoReplacement<'a> {
    /// The module whose source is replaced.
    pub module: &'a str,
    /// The replacement as `module:<path>` or `local:<path>`.
    pub source: &'a str,
    /// The version of `module` that is built instead, when the replacement is
    /// another version of the same module. A fork or a directory has none.
    pub version: Option<&'a str>,
}

pub(crate) fn row_replacement(row: &DependencyEvidence) -> Option<GoReplacement<'_>> {
    let module = row
        .conditions
        .iter()
        .find(|condition| condition.kind == "go_original_module")?
        .value
        .as_str();
    let source = row
        .source
        .as_deref()
        .expect("a replacement row names its source");
    let version = (source.strip_prefix("module:") == Some(module))
        .then_some(
            row.exact_version
                .as_deref()
                .or(row.version_requirement.as_deref()),
        )
        .flatten();
    Some(GoReplacement {
        module,
        source,
        version,
    })
}

fn condition(kind: &str, value: &str) -> DependencyCondition {
    DependencyCondition {
        kind: kind.to_owned(),
        value: value.to_owned(),
    }
}

fn gap(
    result: &mut DependencyFileEvidence,
    path: &Path,
    range: Range<usize>,
    kind: DependencyEvidenceGapKind,
    message: &str,
) {
    result.gaps.push(DependencyEvidenceGap {
        kind,
        build_file: path.to_path_buf(),
        byte_range: range,
        message: message.to_owned(),
    });
}

fn syntax_gap(
    result: &mut DependencyFileEvidence,
    path: &Path,
    kind: BuildFileIssueKind,
    range: Range<usize>,
) {
    let kind = match kind {
        BuildFileIssueKind::Malformed => DependencyEvidenceGapKind::Malformed,
        BuildFileIssueKind::Unsupported => DependencyEvidenceGapKind::Unsupported,
        BuildFileIssueKind::Duplicate | BuildFileIssueKind::Conflict => {
            DependencyEvidenceGapKind::Conflict
        }
        BuildFileIssueKind::ByteLimit
        | BuildFileIssueKind::TokenLimit
        | BuildFileIssueKind::EntryLimit => DependencyEvidenceGapKind::Limit,
        BuildFileIssueKind::Cancelled => DependencyEvidenceGapKind::Cancelled,
    };
    gap(
        result,
        path,
        range,
        kind,
        "Go build-file syntax could not be interpreted completely",
    );
}

fn push_row(
    result: &mut DependencyFileEvidence,
    row: DependencyEvidence,
    limits: &DependencyFileEvidenceLimits,
) -> bool {
    if result.rows.len() >= limits.max_rows {
        gap(
            result,
            &row.build_file,
            row.byte_range.clone(),
            DependencyEvidenceGapKind::Limit,
            "Go dependency evidence row limit",
        );
        false
    } else {
        result.rows.push(row);
        true
    }
}

fn relative_reference(build_file: &Path, reference: &str) -> Option<PathBuf> {
    if has_portable_windows_path_prefix(reference) || Path::new(reference).is_absolute() {
        return None;
    }
    let mut resolved = build_file.parent()?.to_path_buf();
    for component in Path::new(reference).components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !resolved.pop() {
                    return None;
                }
            }
            Component::Normal(component) => {
                if has_portable_windows_path_prefix(component.to_str()?) {
                    return None;
                }
                resolved.push(component);
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(resolved)
}

fn apply_requirement_context(
    row: &mut DependencyEvidence,
    file: &DeclarationFile<'_>,
    declarations: &HashMap<PathBuf, DeclarationFile<'_>>,
) {
    if row.kind != DependencyEvidenceKind::Declared {
        return;
    }
    let mut workspaces: Vec<_> = declarations.values().filter(|workspace| {
        workspace.snapshot.path.file_name().is_some_and(|name| name == "go.work")
            && workspace.document.entries.iter().any(|entry| matches!(&entry.directive, GoDirective::Use(member)
                if relative_reference(workspace.snapshot.path, &member.value).is_some_and(|root| root.join("go.mod") == file.snapshot.path)))
    }).collect();
    workspaces.sort_by_key(|workspace| workspace.snapshot.path);
    if workspaces.len() > 1 {
        row.source = None;
        row.complete = false;
        row.conditions
            .push(condition("go_workspace_selection", "ambiguous"));
        return;
    }
    if let Some(workspace) = workspaces.first() {
        row.conditions.push(condition(
            "go_workspace",
            &workspace.snapshot.path.to_string_lossy().replace('\\', "/"),
        ));
    }
    let replacement = workspaces
        .first()
        .and_then(|workspace| {
            select_replacement(workspace, &row.package, row.version_requirement.as_deref())
        })
        .or_else(|| select_replacement(file, &row.package, row.version_requirement.as_deref()));
    if let Some(replacement) = replacement {
        let GoDirective::Replace {
            source,
            source_version,
            local,
            ..
        } = &replacement.directive
        else {
            unreachable!();
        };
        // Original declaration coordinates stay intact, but cannot serve as
        // applicable artifact/version evidence for the redirected source.
        row.source = None;
        row.complete = false;
        row.conditions
            .push(condition("go_source_status", "replaced"));
        row.conditions.push(condition(
            "go_replacement_source",
            &format!(
                "{}:{}",
                if *local { "local" } else { "module" },
                source.value
            ),
        ));
        if let Some(version) = source_version {
            row.conditions
                .push(condition("go_replacement_version", &version.value));
        }
    }
    if file.document.entries.iter().any(|entry| {
        matches!(&entry.directive,
        GoDirective::Exclude { module, version }
        if module.value == row.package && Some(&version.value) == row.version_requirement.as_ref())
    }) {
        row.source = None;
        row.complete = false;
        row.conditions
            .push(condition("go_source_status", "excluded"));
    }
}

/// Deliberately narrow validation: one module, exact explicit requirements and
/// replacement source equality, no workspace vendoring or inferred MVS graph.
/// A mismatch retains the vendor observation and selection frontier.
fn module_vendor_consistent(
    file: &DeclarationFile<'_>,
    vendor: &brokk_bifrost_go::build_files::GoVendorDocument,
) -> bool {
    if !file.document.complete() || file.owner.is_none() {
        return false;
    }
    // Without a `go` line the go command neither selects the vendor
    // directory by default nor checks the listing beyond pre-1.14 rules, so
    // the listing does not show what the build compiles.
    let Some(language) = file
        .document
        .entries
        .iter()
        .find_map(|entry| match &entry.directive {
            GoDirective::Go(version) => Some(version.value.as_str()),
            _ => None,
        })
        .and_then(|version| GoToolchainVersion::parse(version).ok())
    else {
        return false;
    };
    // Both cutoffs predate Go 1.21, so 1.N equals 1.N.0.
    let at_least =
        |minor: &str| language >= GoToolchainVersion::parse(minor).expect("valid Go version");
    // Older language versions list no `## explicit` markers to compare.
    if !at_least("1.14") {
        return false;
    }
    // A pruned module graph (Go 1.17) makes the go command require every
    // module that provides a vendored package at its exact go.mod version
    // ("should be required explicitly"). A requirement must be marked
    // explicit below, so a packaged header without the marker fails. The go
    // command still admits one listed after a higher version of its path;
    // that rare listing stays unvalidated.
    if at_least("1.17")
        && vendor
            .modules
            .iter()
            .any(|module| !module.packages.is_empty() && module.explicit.is_none())
    {
        return false;
    }
    let required: HashMap<_, _> = file
        .document
        .entries
        .iter()
        .filter_map(|entry| match &entry.directive {
            GoDirective::Require {
                module, version, ..
            } => Some((module.value.as_str(), version.value.as_str())),
            _ => None,
        })
        .collect();
    if required.iter().any(|(name, version)| {
        !vendor.modules.iter().any(|module| {
            module.module.value == *name
                && module
                    .version
                    .as_ref()
                    .is_some_and(|selected| selected.value == *version)
                && module.explicit.is_some()
        })
    }) {
        return false;
    }
    for module in &vendor.modules {
        if module.explicit.is_some()
            && required.get(module.module.value.as_str()).copied()
                != module
                    .version
                    .as_ref()
                    .map(|version| version.value.as_str())
        {
            return false;
        }
        if file.document.entries.iter().any(|entry| matches!(&entry.directive,
            GoDirective::Exclude { module: excluded, version }
            if excluded.value == module.module.value && module.version.as_ref().is_some_and(|selected| selected.value == version.value)))
        { return false; }
        let expected = file.document.entries.iter().filter(|entry| matches!(&entry.directive,
            GoDirective::Replace { module: replaced, version, .. }
            if replaced.value == module.module.value && version.as_ref().is_none_or(|version| module.version.as_ref().is_some_and(|selected| selected.value == version.value))))
            .max_by_key(|entry| matches!(&entry.directive, GoDirective::Replace { version: Some(_), .. }));
        match (expected.map(|entry| &entry.directive), &module.replacement) {
            (None, None) => {}
            (
                Some(GoDirective::Replace {
                    source,
                    source_version,
                    local,
                    ..
                }),
                Some(actual),
            ) => {
                // The go command copies the go.mod spelling into the listing
                // and compares the two verbatim, local paths included.
                if *local != actual.local
                    || source.value != actual.source.value
                    || source_version.as_ref().map(|version| &version.value)
                        != actual.version.as_ref().map(|version| &version.value)
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
    // Every declared replacement must have a replaced vendor header for the
    // same module and version: the go command looks up `replace X => Y` under
    // a version-less `# X => Y` header and `replace X v => Y` under
    // `# X v => Y`. Otherwise a stale snapshot cannot validate.
    file.document
        .entries
        .iter()
        .filter_map(|entry| match &entry.directive {
            GoDirective::Replace {
                module, version, ..
            } => Some((module, version)),
            _ => None,
        })
        .all(|(name, version)| {
            vendor.modules.iter().any(|module| {
                module.module.value == name.value
                    && module.version.as_ref().map(|listed| &listed.value)
                        == version.as_ref().map(|declared| &declared.value)
                    && module.replacement.is_some()
            })
        })
}

fn select_replacement<'a>(
    file: &'a DeclarationFile<'_>,
    package: &str,
    version: Option<&str>,
) -> Option<&'a GoDirectiveEntry> {
    file.document.entries.iter().filter(|entry| matches!(&entry.directive,
        GoDirective::Replace { module, version: original_version, .. }
        if module.value == package && original_version.as_ref().is_none_or(|original| Some(original.value.as_str()) == version)))
        .max_by_key(|entry| matches!(&entry.directive, GoDirective::Replace { version: Some(_), .. }))
}

pub use brokk_bifrost_go::version::{
    GO_MODULE_ECOSYSTEM, GO_TOOLCHAIN_ECOSYSTEM, GoToolchainVersion, GoVersion, GoVersionRange,
};

/// Whether one complete locked or installed row of the range's ecosystem has
/// an exact version in `range`. Declared minimums (`go`, `toolchain`,
/// `require`), constraints, checksums, replaced or excluded sources and
/// unvalidated vendor snapshots have no exact selected version and stay
/// unknown, so a minimum is never mistaken for the toolchain that builds.
pub fn go_dependency_version_matches(
    row: &DependencyEvidence,
    range: &GoVersionRange,
) -> Result<Option<bool>, String> {
    if row.ecosystem != range.ecosystem()
        || !row.complete
        || !matches!(
            row.kind,
            DependencyEvidenceKind::Locked | DependencyEvidenceKind::Installed
        )
        || !range.row_selects_version(&row.package, row.source.as_deref())
    {
        return Ok(None);
    }
    row.exact_version
        .as_deref()
        .map(|version| range.matches_exact(version))
        .transpose()
}

#[cfg(test)]
mod tests {

    use crate::analyzer::go::build_evidence::*;

    fn acquire(inputs: &[(&str, &str)]) -> DependencyFileEvidence {
        let snapshots: Vec<_> = inputs
            .iter()
            .map(|(path, source)| GoBuildSnapshot {
                path: Path::new(path),
                source,
                oid: git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap(),
            })
            .collect();
        collect_go_build_evidence(
            &snapshots,
            Default::default(),
            &DependencyFileEvidenceLimits::default(),
            None,
        )
    }

    #[test]
    fn workspace_declarations_have_distinct_owners_and_checksums_do_not_select() {
        let result = acquire(&[
            (
                "go.work",
                "go 1.26\nuse (\n ./affected\n ./fixed\n ./missing\n)\n",
            ),
            (
                "affected/go.mod",
                "module example.com/affected\ngo 1.26\nrequire example.com/lib v1.2.0\nreplace example.com/local => ../local\n",
            ),
            (
                "fixed/go.mod",
                "module example.com/fixed\ngo 1.26\nrequire example.com/lib v1.3.0\n",
            ),
            (
                "affected/go.sum",
                "example.com/lib v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
            ),
        ]);
        let requirements: Vec<_> = result
            .rows
            .iter()
            .filter(|row| row.kind == DependencyEvidenceKind::Declared)
            .collect();
        assert_eq!(requirements.len(), 2);
        assert_eq!(
            requirements[0].version_requirement.as_deref(),
            Some("v1.2.0")
        );
        assert_eq!(
            requirements[1].version_requirement.as_deref(),
            Some("v1.3.0")
        );
        assert_ne!(requirements[0].declared_by, requirements[1].declared_by);
        assert!(requirements.iter().all(|row| row.exact_version.is_none()));
        let checksum = result
            .rows
            .iter()
            .find(|row| row.kind == DependencyEvidenceKind::Checksum)
            .unwrap();
        assert_eq!(checksum.exact_version.as_deref(), Some("v1.0.0"));
        assert_eq!(checksum.declared_by, requirements[0].declared_by);
        assert!(
            result
                .gaps
                .iter()
                .any(|gap| gap.kind == DependencyEvidenceGapKind::Missing)
        );
        assert!(
            result
                .gaps
                .iter()
                .any(|gap| gap.kind == DependencyEvidenceGapKind::Unresolved)
        );
        assert!(!result.complete());
    }

    #[test]
    fn replacements_and_exclusions_never_publish_original_artifact_applicability() {
        let result = acquire(&[
            (
                "go.work",
                "go 1.26\nuse ./app\nreplace example.com/lib => example.com/fork/v2 v2.0.0\n",
            ),
            (
                "app/go.mod",
                "module example.com/app\ngo 1.26\nrequire example.com/lib v1.2.0\nrequire example.com/other v1.0.0\nexclude example.com/other v1.0.0\n",
            ),
        ]);
        let requirements: Vec<_> = result
            .rows
            .iter()
            .filter(|row| row.kind == DependencyEvidenceKind::Declared)
            .collect();
        assert_eq!(requirements.len(), 2);
        assert!(
            requirements
                .iter()
                .all(|row| row.source.is_none() && !row.complete)
        );
        let replacement = result
            .rows
            .iter()
            .find(|row| row.package == "example.com/fork/v2")
            .unwrap();
        assert_eq!(
            replacement.source.as_deref(),
            Some("module:example.com/fork/v2")
        );
        assert_eq!(replacement.version_requirement.as_deref(), Some("v2.0.0"));
        assert!(replacement.exact_version.is_none());
    }

    #[test]
    fn only_consistent_module_vendor_snapshots_publish_locked_rows() {
        let manifest = "module example.com/app\ngo 1.26\nrequire example.com/lib v1.2.0\n";
        let consistent = "# example.com/lib v1.2.0\n## explicit; go 1.26\nexample.com/lib/sub\n";
        let result = acquire(&[("go.mod", manifest), ("vendor/modules.txt", consistent)]);
        let locked = result
            .rows
            .iter()
            .find(|row| row.kind == DependencyEvidenceKind::Locked)
            .unwrap();
        assert_eq!(locked.exact_version.as_deref(), Some("v1.2.0"));
        assert!(locked.complete);
        let stale = acquire(&[
            ("go.mod", manifest),
            (
                "vendor/modules.txt",
                "# example.com/lib v1.1.0\n## explicit\n",
            ),
        ]);
        assert!(
            stale
                .rows
                .iter()
                .all(|row| row.kind != DependencyEvidenceKind::Locked)
        );
        assert!(!stale.complete());
    }

    /// Listings `go build -mod=vendor` (go1.26) rejects or ignores never
    /// publish Locked rows; the listings it builds from still do.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#23135: Go vendor listings that go build rejects or ignores (a packaged module without `## explicit` under go 1.17+, a wildcard replace without its version-less header, a go.mod without a go line) published Locked rows"
    )]
    fn vendor_listings_the_go_command_rejects_publish_no_locked_rows() {
        const LIB: &str = "# example.com/lib v1.0.0\n## explicit\nexample.com/lib\n";
        const OBSOLETE: &str = "# example.com/obsolete v1.0.0\nexample.com/obsolete/pkg\n";
        let manifest = |go_line: &str, extra: &str| {
            format!("module example.com/app\n{go_line}require example.com/lib v1.0.0\n{extra}")
        };
        let locked = |go_mod: &str, listing: &str| {
            acquire(&[("go.mod", go_mod), ("vendor/modules.txt", listing)])
                .rows
                .iter()
                .any(|row| row.kind == DependencyEvidenceKind::Locked)
        };
        let unrequired = format!("{LIB}{OBSOLETE}");
        let lower_first = format!("# example.com/lib v0.9.0\nexample.com/lib/old\n{LIB}");
        let replaced = format!("{LIB}# example.com/foo v1.0.0 => ./foo\nexample.com/foo\n");
        let bare = format!("{LIB}# example.com/foo v1.0.0\n");
        let versioned_only = "# example.com/lib v1.0.0 => ./lib\n## explicit\nexample.com/lib\n";
        let both = format!("{versioned_only}# example.com/lib => ./lib\n");
        let wildcard = "replace example.com/lib => ./lib\n";
        for (name, go_mod, listing, expected) in [
            // Pruned graphs need every packaged module required explicitly.
            (
                "1.17 unrequired",
                manifest("go 1.17\n", ""),
                &*unrequired,
                false,
            ),
            (
                "1.25 unrequired",
                manifest("go 1.25\n", ""),
                &unrequired,
                false,
            ),
            (
                "1.21 lower version first",
                manifest("go 1.21\n", ""),
                &lower_first,
                false,
            ),
            (
                "1.21 unrequired replaced",
                manifest("go 1.21\n", "replace example.com/foo v1.0.0 => ./foo\n"),
                &replaced,
                false,
            ),
            // Unpruned graphs and prereleases below 1.17 admit them.
            (
                "1.16 unrequired",
                manifest("go 1.16\n", ""),
                &unrequired,
                true,
            ),
            (
                "1.17rc1 unrequired",
                manifest("go 1.17rc1\n", ""),
                &unrequired,
                true,
            ),
            // A header without packages selects nothing.
            ("1.21 bare header", manifest("go 1.21\n", ""), &bare, true),
            // A wildcard replace needs its version-less header.
            (
                "wildcard, versioned header",
                manifest("go 1.21\n", wildcard),
                versioned_only,
                false,
            ),
            (
                "wildcard, both headers",
                manifest("go 1.21\n", wildcard),
                &both,
                true,
            ),
            // Without a go line the vendor directory is not the default build.
            ("no go line", manifest("", ""), LIB, false),
            (
                "custom prerelease",
                manifest("go 1.24preview1\n", ""),
                LIB,
                true,
            ),
            (
                "before vendoring",
                manifest("go 1.14preview1\n", ""),
                LIB,
                false,
            ),
            ("go line", manifest("go 1.21\n", ""), LIB, true),
        ] {
            assert_eq!(locked(&go_mod, listing), expected, "{name}");
        }
    }

    /// In workspace mode go1.26 reads only `<go.work dir>/vendor` and ignores
    /// every module's own listing. It takes the first go.work at or above the
    /// build directory whether or not that file `use`s the module, and fails
    /// below a malformed one, so only a module no supplied go.work covers or
    /// uses keeps Locked rows.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#23140: a module vendor/modules.txt published Locked rows while a go.work at or above the module (or one that uses it) put the go command in workspace mode, where it ignores module vendor listings"
    )]
    fn module_listings_under_or_used_by_a_workspace_publish_no_locked_rows() {
        const TOOL: &str = "module example.com/tool\ngo 1.22\nrequire example.com/dep v1.0.0\n";
        const APP: &str = "module example.com/app\ngo 1.22\n";
        const LISTING: &str = "# example.com/dep v1.0.0\n## explicit\nexample.com/dep\n";
        let locked = |files: &[(&str, &str)], limits: &DependencyFileEvidenceLimits| {
            let snapshots: Vec<_> = files
                .iter()
                .map(|(path, source)| GoBuildSnapshot {
                    path: Path::new(path),
                    source,
                    oid: git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap(),
                })
                .collect();
            let result = collect_go_build_evidence(&snapshots, Default::default(), limits, None);
            let listing = result
                .rows
                .iter()
                .filter(|row| row.build_file.ends_with("tool/vendor/modules.txt"))
                .collect::<Vec<_>>();
            // The listing is always observed; only its authority changes.
            assert_eq!(listing.len(), 1, "{files:?}: {result:?}");
            let row = listing[0];
            let unvalidated = row.kind == DependencyEvidenceKind::Constraint
                && !row.complete
                && row.conditions.iter().any(|condition| {
                    condition.kind == "go_evidence"
                        && condition.value == "unvalidated_vendor_snapshot"
                })
                && result.gaps.iter().any(|gap| {
                    gap.build_file == row.build_file
                        && gap.kind == DependencyEvidenceGapKind::Unresolved
                });
            assert!(
                row.kind == DependencyEvidenceKind::Locked && row.complete || unvalidated,
                "{files:?}: {result:?}"
            );
            row.kind == DependencyEvidenceKind::Locked
        };
        let module = |prefix: &str| {
            [
                (format!("{prefix}tool/go.mod"), TOOL),
                (format!("{prefix}tool/vendor/modules.txt"), LISTING),
            ]
        };
        let defaults = DependencyFileEvidenceLimits::default();
        for (name, prefix, workfiles, expected) in [
            ("no go.work", "", &[][..], true),
            (
                "root go.work uses the module",
                "",
                &[("go.work", "go 1.22\nuse (\n\t./app\n\t./tool\n)\n")][..],
                false,
            ),
            (
                "nearer go.work wins",
                "sub/",
                &[
                    ("go.work", "go 1.22\nuse ./app\n"),
                    ("sub/go.work", "go 1.22\nuse ./tool\n"),
                ][..],
                false,
            ),
            // The go command refuses to build a module its go.work omits.
            (
                "ancestor go.work omits the module",
                "",
                &[("go.work", "go 1.22\nuse ./app\n")][..],
                false,
            ),
            ("empty ancestor go.work", "", &[("go.work", "")][..], false),
            (
                "malformed ancestor go.work",
                "",
                &[("go.work", "go 1.22\nuse (\n\t./tool\n")][..],
                false,
            ),
            (
                "go.work in the module",
                "",
                &[("tool/go.work", "go 1.22\nuse .\n")][..],
                false,
            ),
            // A build from the other workspace ignores the listing.
            (
                "sibling go.work uses the module",
                "",
                &[("other/go.work", "go 1.22\nuse ../tool\n")][..],
                false,
            ),
            (
                "sibling go.work omits the module",
                "",
                &[("other/go.work", "go 1.22\nuse ../app\n")][..],
                true,
            ),
            // An absolute `use` may name the module.
            (
                "absolute use in a sibling go.work",
                "",
                &[("other/go.work", "go 1.22\nuse /checkout/tool\n")][..],
                false,
            ),
            (
                "backslash use in a sibling go.work",
                "",
                &[("other/go.work", "go 1.22\nuse ..\\tool\n")][..],
                false,
            ),
            // On a case-insensitive filesystem `../Tool` may be `tool`.
            (
                "differently spelled use in a sibling go.work",
                "",
                &[("other/go.work", "go 1.22\nuse ../Tool\n")][..],
                false,
            ),
            // A malformed sibling may hide a `use` of the module.
            (
                "malformed sibling go.work",
                "",
                &[("other/go.work", "go 1.22\nuse (\n\t../app\n")][..],
                false,
            ),
        ] {
            let module = module(prefix);
            let mut files: Vec<(&str, &str)> = module
                .iter()
                .map(|(path, source)| (path.as_str(), *source))
                .collect();
            files.push(("app/go.mod", APP));
            files.extend_from_slice(workfiles);
            assert_eq!(locked(&files, &defaults), expected, "{name}");
        }
        // Conflicting go.work snapshots leave its `use` set unknown.
        let files = [
            ("tool/go.mod", TOOL),
            ("tool/vendor/modules.txt", LISTING),
            ("other/go.work", "go 1.22\nuse ../app\n"),
            ("other/go.work", "go 1.22\nuse ../tool\n"),
        ];
        assert!(!locked(&files, &defaults));
        // A go.work beyond the acquisition limit is never read, so it cannot
        // be ruled out.
        let limited = DependencyFileEvidenceLimits {
            max_files: 2,
            ..defaults
        };
        let files = [
            ("tool/go.mod", TOOL),
            ("tool/vendor/modules.txt", LISTING),
            ("go.work", "go 1.22\nuse ./tool\n"),
        ];
        assert!(!locked(&files, &limited));
        assert!(locked(&files[..2], &limited));
    }
}
