use brokk_bifrost_analysis::analyzer::common::{
    BudgetedKeyedCache, BudgetedReplayingAccountedCache, BudgetedReplayingCache,
    BudgetedReplayingSelfChargedCache,
};
use brokk_bifrost_analysis::analyzer::{WorkspaceAuthorityMemo, WorkspaceFactFamily};
use brokk_bifrost_core::analyzer::model::{CodeUnit, ProjectFile};
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_js_ts::graph::resolver::JsTsUsageIndex;
use std::sync::Arc;

pub(crate) struct JsTsResolutionInputs {
    pub(crate) digest: brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest,
    pub(crate) targets: std::collections::BTreeSet<std::path::PathBuf>,
    prefixes: Box<[String]>,
}

fn normalized_prefix_text(path: &std::path::Path) -> Option<std::borrow::Cow<'_, str>> {
    let text = path.to_str()?;
    if cfg!(windows) {
        Some(std::borrow::Cow::Owned(text.replace('\\', "/")))
    } else {
        Some(std::borrow::Cow::Borrowed(text))
    }
}

fn prefix_matcher(mut prefixes: Vec<String>) -> Box<[String]> {
    prefixes.sort_unstable();
    prefixes.dedup_by(|later, kept| later.starts_with(kept.as_str()));
    prefixes.into_boxed_slice()
}

fn matches_prefix(prefixes: &[String], path: &std::path::Path) -> bool {
    let Some(first) = prefixes.first() else {
        return false;
    };
    if first.is_empty() {
        return true;
    }
    let Some(name) = normalized_prefix_text(path) else {
        return false;
    };
    let end = prefixes.partition_point(|p| p.as_str() <= name.as_ref());
    prefixes[..end]
        .last()
        .is_some_and(|p| name.starts_with(p.as_str()))
}

fn has_path_under(
    set: &std::collections::BTreeSet<std::path::PathBuf>,
    prefix: &std::path::Path,
) -> bool {
    set.range::<std::path::Path, _>((
        std::ops::Bound::Included(prefix),
        std::ops::Bound::Unbounded,
    ))
    .next()
    .is_some_and(|path| path.starts_with(prefix))
}

impl JsTsResolutionInputs {
    pub(crate) fn matches_path(&self, path: &std::path::Path) -> bool {
        self.targets.contains(path) || matches_prefix(&self.prefixes, path)
    }
}

fn lookup_listed_files(
    files: &std::collections::BTreeSet<ProjectFile>,
    root: &std::path::Path,
    path: &std::path::Path,
) -> brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind {
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind as Kind;
    if path.as_os_str().is_empty() {
        return Kind::Directory;
    }
    let probe = ProjectFile::new(root, path);
    if files.contains(&probe) {
        return Kind::File;
    }
    for ancestor in path
        .ancestors()
        .skip(1)
        .filter(|p| !p.as_os_str().is_empty())
    {
        if files.contains(&ProjectFile::new(root, ancestor)) {
            return Kind::Refused;
        }
    }
    if files
        .range((
            std::ops::Bound::Excluded(&probe),
            std::ops::Bound::Unbounded,
        ))
        .next()
        .is_some_and(|f| f.rel_path().starts_with(path))
    {
        return Kind::Directory;
    }
    Kind::Absent
}

type Omission = brokk_bifrost_core::analyzer::project::WorkspaceFileOmission;
type Kind = brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;

// A sorted listing needs no copied paths or index. For other listings, the
// normalized keys and their original row offsets are charged to the owner.
enum OmissionIndex {
    Sorted,
    Indexed {
        rows: Vec<(usize, Option<std::path::PathBuf>)>,
        _charge: brokk_bifrost_core::retention_budget::AllocationCharge,
    },
    Invalid,
}

enum AncestorOmission {
    Continue,
    BoundedTree,
    Indeterminate,
}

fn is_normalized_relative(path: &std::path::Path) -> bool {
    path.components()
        .all(|c| matches!(c, std::path::Component::Normal(_)))
}

fn normalized_omission_path<'a>(
    path: &'a std::path::Path,
) -> Option<std::borrow::Cow<'a, std::path::Path>> {
    if is_normalized_relative(path) {
        Some(std::borrow::Cow::Borrowed(path))
    } else {
        brokk_bifrost_core::analyzer_owned_paths::normalize_relative(path)
            .map(std::borrow::Cow::Owned)
    }
}

fn classify_ancestor_omission(
    row: &Omission,
    ancestor: &std::path::Path,
    files: &std::collections::BTreeSet<ProjectFile>,
    root: &std::path::Path,
) -> AncestorOmission {
    use brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason as Reason;
    match row.reason {
        Reason::NotSelected => AncestorOmission::Continue,
        Reason::BoundedTree if ancestor.as_os_str().is_empty() => AncestorOmission::BoundedTree,
        Reason::Symlink if files.contains(&ProjectFile::new(root, ancestor)) => {
            AncestorOmission::Continue
        }
        Reason::Unknown
        | Reason::NotSupplied
        | Reason::WalkError
        | Reason::NonUtf8GitPath
        | Reason::Symlink
        | Reason::SymlinkToDirectory
        | Reason::DanglingSymlink
        | Reason::UnreadableSymlink
        | Reason::SymlinkToNonRegular
        | Reason::NonRegular
        | Reason::NonUtf8Name
        | Reason::NonUtf8Directory
        | Reason::BoundedTree => AncestorOmission::Indeterminate,
    }
}

impl OmissionIndex {
    fn new(
        rows: &[Omission],
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Self {
        use brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason as Reason;
        let mut all_normalized = true;
        for row in rows {
            let Some(norm) = normalized_omission_path(&row.path) else {
                return Self::Invalid;
            };
            if row.reason == Reason::NotSelected && !norm.as_os_str().is_empty() {
                return Self::Invalid;
            }
            if !is_normalized_relative(&row.path) {
                all_normalized = false;
            }
        }
        if all_normalized && rows.windows(2).all(|pair| pair[0].path <= pair[1].path) {
            return Self::Sorted;
        }
        let mut indexed = Vec::with_capacity(rows.len());
        for (i, row) in rows.iter().enumerate() {
            let path = if is_normalized_relative(&row.path) {
                None
            } else {
                Some(
                    brokk_bifrost_core::analyzer_owned_paths::normalize_relative(&row.path)
                        .expect("validated above"),
                )
            };
            indexed.push((i, path));
        }
        indexed.sort_unstable_by(|a, b| {
            a.1.as_deref()
                .unwrap_or(&rows[a.0].path)
                .cmp(b.1.as_deref().unwrap_or(&rows[b.0].path))
        });
        let bytes = indexed
            .capacity()
            .saturating_mul(std::mem::size_of::<(usize, Option<std::path::PathBuf>)>())
            .saturating_add(
                indexed
                    .iter()
                    .filter_map(|(_, path)| path.as_ref())
                    .map(std::path::PathBuf::capacity)
                    .sum::<usize>(),
            );
        let charge =
            brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required_with_control(
                budget, bytes,
            );
        Self::Indexed {
            rows: indexed,
            _charge: charge,
        }
    }

    fn len(&self, rows: &[Omission]) -> usize {
        match self {
            Self::Sorted => rows.len(),
            Self::Indexed { rows, .. } => rows.len(),
            Self::Invalid => 0,
        }
    }
    fn path<'a>(&'a self, rows: &'a [Omission], i: usize) -> &'a std::path::Path {
        match self {
            Self::Sorted => &rows[i].path,
            Self::Indexed { rows: index, .. } => {
                index[i].1.as_deref().unwrap_or(&rows[index[i].0].path)
            }
            Self::Invalid => unreachable!(),
        }
    }
    fn row<'a>(&self, rows: &'a [Omission], i: usize) -> &'a Omission {
        match self {
            Self::Sorted => &rows[i],
            Self::Indexed { rows: index, .. } => &rows[index[i].0],
            Self::Invalid => unreachable!(),
        }
    }
    fn lower_bound(&self, rows: &[Omission], path: &std::path::Path) -> usize {
        let (mut lo, mut hi) = (0, self.len(rows));
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.path(rows, mid) < path {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }
}

fn listing_may_alias(
    files: &std::collections::BTreeSet<ProjectFile>,
    rows: &[Omission],
    index: &OmissionIndex,
    root: &std::path::Path,
    caches: &JsTsMemoCaches,
    path: &std::path::Path,
) -> bool {
    use brokk_bifrost_core::analyzer::project::{
        ListingComponentEquivalenceIndex, direct_negative_path_may_alias,
    };
    if path.to_str().is_none() {
        return true;
    }
    debug_assert!(
        !matches!(index, OmissionIndex::Invalid),
        "Invalid omissions must return Indeterminate before alias lookup"
    );
    let paths = || {
        files.iter().map(ProjectFile::rel_path).chain(
            (0..index.len(rows))
                .map(|i| index.path(rows, i))
                .filter(|p| !p.as_os_str().is_empty()),
        )
    };
    let exact = |prefix: &std::path::Path| {
        files
            .range(ProjectFile::new(root, prefix)..)
            .next()
            .is_some_and(|file| file.root() == root && file.rel_path().starts_with(prefix))
            || {
                let i = index.lower_bound(rows, prefix);
                i < index.len(rows) && index.path(rows, i).starts_with(prefix)
            }
    };
    caches.listing_equivalence.negative_path_may_alias(
        path,
        exact,
        || ListingComponentEquivalenceIndex::new(paths()),
        || direct_negative_path_may_alias(paths(), path, exact),
    )
}

pub(super) enum FoldedModulePathDecision {
    Folded(Kind),
    DelegateUncertified,
    DelegateOutsideFold,
}

pub(super) fn decide_folded_module_path(
    membership: &brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership,
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
    caches: &JsTsMemoCaches,
    path: &std::path::Path,
) -> FoldedModulePathDecision {
    if (project.host_external_context().is_some()
        && path
            .components()
            .any(|part| part.as_os_str() == "node_modules"))
        || project
            .analyzer_owned_paths()
            .classify(&project.root().join(path))
            .is_some()
    {
        return FoldedModulePathDecision::DelegateOutsideFold;
    }
    if !membership.configuration_omissions_complete() {
        return FoldedModulePathDecision::DelegateUncertified;
    }
    if brokk_bifrost_core::analyzer_owned_paths::normalize_relative(path)
        .is_some_and(|path| !membership.covers_relative_path(&path))
    {
        return FoldedModulePathDecision::DelegateOutsideFold;
    }
    FoldedModulePathDecision::Folded(lookup_listing_path_indexed(
        membership, project, caches, path,
    ))
}

pub(crate) fn lookup_listing_path_indexed(
    membership: &brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership,
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
    caches: &JsTsMemoCaches,
    path: &std::path::Path,
) -> Kind {
    if !membership.configuration_omissions_complete() {
        return Kind::Indeterminate;
    }
    let Some(path) = brokk_bifrost_core::analyzer_owned_paths::normalize_relative(path) else {
        return Kind::Indeterminate;
    };
    if !membership.covers_relative_path(&path) {
        return Kind::Indeterminate;
    }
    let Ok(listing) = membership.listing() else {
        return Kind::Indeterminate;
    };
    let rows = listing.omissions();
    let index = caches
        .omission_index
        .get_or_init(|| OmissionIndex::new(rows, &caches.omission_budget));
    let kind = lookup_listed_files(listing.files(), project.root(), &path);
    let mut bounded_tree = false;
    let mut omission_ancestor_dir = false;
    match index {
        OmissionIndex::Invalid => return Kind::Indeterminate,
        OmissionIndex::Sorted | OmissionIndex::Indexed { .. } => {
            for ancestor in path.ancestors() {
                let mut i = index.lower_bound(rows, ancestor);
                while i < index.len(rows) && index.path(rows, i) == ancestor {
                    match classify_ancestor_omission(
                        index.row(rows, i),
                        ancestor,
                        listing.files(),
                        project.root(),
                    ) {
                        AncestorOmission::Continue => {}
                        AncestorOmission::BoundedTree => bounded_tree = true,
                        AncestorOmission::Indeterminate => return Kind::Indeterminate,
                    }
                    i += 1;
                }
            }
            if kind == Kind::Absent && !path.as_os_str().is_empty() {
                let i = index.lower_bound(rows, &path);
                if i < index.len(rows) && index.path(rows, i).starts_with(&path) {
                    omission_ancestor_dir = true;
                }
            }
        }
    }
    if kind == Kind::Refused {
        return kind;
    }
    if bounded_tree {
        return brokk_bifrost_core::analyzer::project_reads::admitted_workspace_path_kind(
            project, &path,
        );
    }
    if kind == Kind::Absent && omission_ancestor_dir {
        return Kind::Directory;
    }
    if kind == Kind::Absent
        && listing_may_alias(listing.files(), rows, index, project.root(), caches, &path)
    {
        return Kind::Indeterminate;
    }
    kind
}

#[cfg(test)]
fn lookup_listing_path(
    membership: &brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership,
    root: &std::path::Path,
    path: &std::path::Path,
) -> Kind {
    let project = brokk_bifrost_core::analyzer::project::TestProject::new(
        root,
        brokk_bifrost_core::analyzer::model::Language::TypeScript,
    );
    let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_tests();
    let caches = JsTsMemoCaches::new(1024 * 1024, &budget);
    lookup_listing_path_indexed(membership, &project, &caches, path)
}

pub(crate) struct JsTsIdentityExtension {
    pub(crate) memo_caches: Arc<JsTsMemoCaches>,
}

pub(crate) fn resolution_inputs(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
) -> Option<JsTsResolutionInputs> {
    use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
    use brokk_bifrost_core::analyzer::project_reads::{
        WorkspacePathKind, observed_path_kind_digest, without_project_reads,
        workspace_omission_digest,
    };
    use brokk_bifrost_js_ts::tsconfig::{WorkspaceConfigExtendsTargets, is_workspace_config};
    without_project_reads(|| {
        let membership = analyzer.generation_membership();
        let listing = membership.listing().ok()?;
        use brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason as Reason;
        let mut is_scoped = false;
        let mut real_count = 0_usize;
        for omission in listing.omissions().iter() {
            if omission.reason == Reason::NotSelected {
                if !omission.path.as_os_str().is_empty() {
                    return None;
                }
                is_scoped = true;
            } else {
                if omission.path.as_os_str().is_empty() {
                    return None;
                }
                real_count += 1;
            }
        }
        if real_count != 0 && !membership.configuration_omissions_complete() {
            return None;
        }
        let files = listing.files();
        // Charge before allocating the omission digest's copies or sort table.
        let temporary_limit = 64 * 1024 * 1024_u64;
        let mut temporary_bytes = 0_u64;
        if real_count != 0 {
            let has_host_path = |path: &std::path::Path| {
                path.components().any(|component| {
                    matches!(
                        component,
                        std::path::Component::RootDir
                            | std::path::Component::Prefix(_)
                            | std::path::Component::ParentDir
                    )
                })
            };
            for omission in listing.omissions().iter() {
                // Link and directory evidence is workspace-relative; never
                // incorporate absolute host paths from malformed records.
                if omission
                    .link_target
                    .as_ref()
                    .is_some_and(|path| has_host_path(path))
                    || omission
                        .directory_entries
                        .as_ref()
                        .is_some_and(|entries| entries.iter().any(|path| has_host_path(path)))
                {
                    return None;
                }
                let mut bytes = (omission.path.as_os_str().as_encoded_bytes().len() as u64)
                    .saturating_add(
                        omission
                            .link_target
                            .as_ref()
                            .map_or(0, |p| p.as_os_str().as_encoded_bytes().len() as u64),
                    );
                if let Some(bounded) = &omission.bounded {
                    bytes = bytes.saturating_add(bounded.tree().as_bytes().len() as u64);
                }
                if let Some(entries) = &omission.directory_entries {
                    for entry in entries.iter() {
                        bytes = bytes
                            .saturating_add(entry.as_os_str().as_encoded_bytes().len() as u64)
                            .saturating_add(128);
                    }
                }
                temporary_bytes = temporary_bytes
                    .saturating_add(bytes.saturating_mul(8))
                    .saturating_add(1024);
                if temporary_bytes > temporary_limit {
                    return None;
                }
            }
        }
        let mut configs = std::collections::BTreeSet::new();
        let mut non_owned = std::collections::BTreeSet::new();
        for file in files.iter() {
            let path = file.rel_path();
            if project.host_external_context().is_some()
                && path
                    .components()
                    .any(|component| component.as_os_str() == "node_modules")
            {
                continue;
            }
            if is_workspace_config(path)
                || path.file_name().is_some_and(|name| name == "package.json")
                || brokk_bifrost_js_ts::imports::is_js_ts_module_candidate(path)
                || path.extension().is_none()
            {
                temporary_bytes = temporary_bytes
                    .saturating_add((path.as_os_str().len() as u64).saturating_mul(4))
                    .saturating_add(512);
                if temporary_bytes > temporary_limit {
                    return None;
                }
            }
            if is_workspace_config(path)
                || path.file_name().is_some_and(|name| name == "package.json")
            {
                configs.insert(path.to_path_buf());
            }
            if matches!(
                brokk_bifrost_core::analyzer::model::Language::from_path(path),
                brokk_bifrost_core::analyzer::model::Language::JavaScript
                    | brokk_bifrost_core::analyzer::model::Language::TypeScript
            ) && let Some(parent) = path.parent()
            {
                for ancestor in parent.ancestors() {
                    for name in ["package.json", "tsconfig.json", "jsconfig.json"] {
                        let path = ancestor.join(name);
                        if !configs.contains(&path) {
                            temporary_bytes = temporary_bytes.saturating_add(
                                (path.as_os_str().len() as u64).saturating_add(256),
                            );
                            if temporary_bytes > temporary_limit {
                                return None;
                            }
                            configs.insert(path);
                        }
                    }
                }
            }
            // The generation's source digest already covers owned paths. Folding all
            // module-shaped membership paths here also covers unowned dialects
            // without asking the analyzer for its attributed source listing, which
            // would recursively request the identity being computed.
            if brokk_bifrost_js_ts::imports::is_js_ts_module_candidate(path)
                || path.extension().is_none()
            {
                non_owned.insert(path.to_path_buf());
            }
        }
        let extends = match brokk_bifrost_js_ts::tsconfig::workspace_config_admission_targets(
            project,
            &|| false,
        )
        .ok()?
        {
            WorkspaceConfigExtendsTargets::Paths(paths) => paths,
            WorkspaceConfigExtendsTargets::All => return None,
        };
        configs.extend(extends.iter().map(std::path::PathBuf::from));
        let (mut targets, mut prefixes) =
            brokk_bifrost_js_ts::tsconfig::workspace_literal_config_targets(
                project,
                &extends,
                temporary_limit.saturating_sub(temporary_bytes),
            )?;
        let mut hasher = CanonicalHasher::new(b"bifrost-js-ts-resolution-inputs:v1");
        hasher.field(
            "omission-certification",
            &brokk_bifrost_core::analyzer::project_reads::workspace_omission_certification_digest(
                membership.configuration_omissions_complete(),
            ),
        );
        if is_scoped {
            hasher.field("scoped-selection", b"not-selected");
            if files.is_empty() {
                membership.selected_listing_digest()?;
            }
        }
        for path in &configs {
            if project.host_external_context().is_some()
                && path
                    .components()
                    .any(|part| part.as_os_str() == "node_modules")
            {
                return None;
            }
            let file = ProjectFile::new(project.root(), path);
            let kind = if files.contains(&file) && !project.is_pinned_view() {
                WorkspacePathKind::File
            } else {
                project.lookup_literal(path).1
            };
            let path_str = path.to_str()?;
            hasher.field("config-path", path_str.as_bytes());
            hasher.field("config-kind", &observed_path_kind_digest(kind)?);
            match kind {
                WorkspacePathKind::File => {
                    let snapshot = project
                        .read_source_snapshot_limited(&file, 1024 * 1024)
                        .ok()??;
                    hasher.field("config-oid", snapshot.oid().as_bytes());
                    if path.file_name().is_some_and(|name| name == "package.json")
                        && let Ok(value) =
                            brokk_bifrost_js_ts::workspace_packages::decode_package_manifest(
                                snapshot.source().as_bytes(),
                                1024 * 1024,
                            )
                    {
                        let manifest_targets =
                            brokk_bifrost_js_ts::workspace_packages::literal_manifest_targets(
                                &value,
                                path.parent()?,
                            );
                        let manifest_prefixes =
                            brokk_bifrost_js_ts::workspace_packages::manifest_wildcard_prefixes(
                                &value,
                                path.parent()?,
                            );
                        for target in manifest_targets {
                            temporary_bytes = temporary_bytes.saturating_add(
                                (target.as_os_str().len() as u64).saturating_add(256),
                            );
                            if temporary_bytes > temporary_limit {
                                return None;
                            }
                            targets.insert(target);
                        }
                        for prefix in manifest_prefixes {
                            temporary_bytes = temporary_bytes.saturating_add(
                                (prefix.as_os_str().len() as u64).saturating_add(256),
                            );
                            if temporary_bytes > temporary_limit {
                                return None;
                            }
                            prefixes.insert(prefix);
                        }
                    }
                }
                WorkspacePathKind::Absent | WorkspacePathKind::Directory => {}
                _ => return None,
            }
        }
        let mut candidate_paths = std::collections::BTreeSet::new();
        for base in &targets {
            for path in brokk_bifrost_js_ts::imports::configured_module_candidate_paths(base) {
                temporary_bytes = temporary_bytes
                    .saturating_add((path.as_os_str().len() as u64).saturating_mul(2))
                    .saturating_add(256);
                if temporary_bytes > temporary_limit {
                    return None;
                }
                candidate_paths.insert(path);
            }
        }
        let mut ancestor_kinds: std::collections::BTreeMap<
            std::path::PathBuf,
            (WorkspacePathKind, [u8; 32]),
        > = std::collections::BTreeMap::new();
        for path in &candidate_paths {
            if project.host_external_context().is_some()
                && path
                    .components()
                    .any(|part| part.as_os_str() == "node_modules")
            {
                return None;
            }
            let file = ProjectFile::new(project.root(), path);
            let kind = if files.contains(&file) && !project.is_pinned_view() {
                WorkspacePathKind::File
            } else {
                project.lookup_literal(path).1
            };
            hasher.field("target-path", path.to_str()?.as_bytes());
            hasher.field("target-kind", &observed_path_kind_digest(kind)?);
            if kind == WorkspacePathKind::Refused {
                let ancestors = path
                    .ancestors()
                    .skip(1)
                    .filter(|p| !p.as_os_str().is_empty())
                    .collect::<Vec<_>>();
                for ancestor in ancestors.into_iter().rev() {
                    let ancestor_kind = if let Some((kind, _)) = ancestor_kinds.get(ancestor) {
                        *kind
                    } else {
                        ancestor.to_str()?;
                        temporary_bytes = temporary_bytes
                            .saturating_add((ancestor.as_os_str().len() as u64).saturating_mul(4))
                            .saturating_add(512);
                        if temporary_bytes > temporary_limit {
                            return None;
                        }
                        let file = ProjectFile::new(project.root(), ancestor);
                        let kind = if files.contains(&file) && !project.is_pinned_view() {
                            WorkspacePathKind::File
                        } else {
                            project.lookup_literal(ancestor).1
                        };
                        let digest = observed_path_kind_digest(kind)?;
                        ancestor_kinds.insert(ancestor.to_path_buf(), (kind, digest));
                        kind
                    };
                    if !matches!(
                        ancestor_kind,
                        WorkspacePathKind::Absent | WorkspacePathKind::Directory
                    ) {
                        break;
                    }
                }
            }
        }
        for (ancestor, (_, digest)) in &ancestor_kinds {
            hasher.field(
                "target-refused-ancestor-path",
                ancestor.to_str()?.as_bytes(),
            );
            hasher.field("target-refused-ancestor-kind", digest);
        }
        targets.extend(ancestor_kinds.into_keys());
        // Match wildcard prefixes by predecessor search over sorted,
        // prefix-free strings.
        if real_count != 0 {
            for prefix in &prefixes {
                temporary_bytes = temporary_bytes
                    .saturating_add(
                        (prefix.as_os_str().as_encoded_bytes().len() as u64).saturating_mul(4),
                    )
                    .saturating_add(256);
                if temporary_bytes > temporary_limit {
                    return None;
                }
            }
        }
        let prefix_strings = prefix_matcher(
            prefixes
                .iter()
                .map(|prefix| normalized_prefix_text(prefix).map(|text| text.into_owned()))
                .collect::<Option<Vec<_>>>()?,
        );
        if real_count != 0 {
            let mut omissions = listing
                .omissions()
                .iter()
                .filter(|o| o.reason != Reason::NotSelected)
                .collect::<Vec<_>>();
            omissions.sort_unstable_by(|a, b| {
                a.path
                    .as_os_str()
                    .as_encoded_bytes()
                    .cmp(b.path.as_os_str().as_encoded_bytes())
                    .then_with(|| a.reason.cmp(&b.reason))
            });
            hasher.field(
                "listing-omissions:v1",
                &workspace_omission_digest(true, listing.omissions()),
            );
            for omission in omissions {
                let path = &omission.path;
                let normalized =
                    brokk_bifrost_core::analyzer_owned_paths::normalize_relative(path)?;
                if normalized != *path {
                    return None;
                }
                normalized.to_str()?;
                let file = ProjectFile::new(project.root(), &normalized);
                let listed = files.contains(&file);
                let kind = project.lookup_literal(&normalized).1;
                let closed = kind == WorkspacePathKind::Refused
                    && project.proves_closed_refused_prefix(&normalized);
                if super::is_js_ts_config_file(&file)
                    || is_workspace_config(&normalized)
                    || matches!(
                        brokk_bifrost_core::analyzer::model::Language::from_path(&normalized),
                        brokk_bifrost_core::analyzer::model::Language::JavaScript
                            | brokk_bifrost_core::analyzer::model::Language::TypeScript
                    )
                    || brokk_bifrost_js_ts::imports::is_js_ts_module_candidate(&normalized)
                    || normalized
                        .components()
                        .any(|part| part.as_os_str() == "node_modules")
                    || [&configs, &targets, &candidate_paths, &non_owned]
                        .into_iter()
                        .any(|set| has_path_under(set, &normalized))
                {
                    return None;
                }
                let intersects_prefix = matches_prefix(&prefix_strings, &normalized)
                    || has_path_under(&prefixes, &normalized);
                if intersects_prefix
                    && !(omission.reason == Reason::Symlink
                        && listed
                        && kind == WorkspacePathKind::File)
                {
                    return None;
                }
                // An unpopulated submodule in a revision tree: the view lists the
                // exact entry as a gitlink and answers nothing at or below it, so
                // every JS/TS probe there is indeterminate whatever the commit holds.
                let opaque_gitlink = omission.reason == Reason::Unknown
                    && !listed
                    && kind == WorkspacePathKind::Indeterminate
                    && omission.link_target.is_none()
                    && omission.bounded.is_none()
                    && omission.directory_entries.is_none()
                    && project.proves_opaque_gitlink(&normalized);
                match omission.reason {
                    Reason::Unknown if opaque_gitlink => {}
                    Reason::Symlink
                        if (listed && kind == WorkspacePathKind::File)
                            || (!listed && kind == WorkspacePathKind::Refused)
                            || (!is_scoped
                                && !listed
                                && kind == WorkspacePathKind::File
                                && omission
                                    .link_target
                                    .as_ref()
                                    .is_some_and(|target| !target.as_os_str().is_empty())) => {}
                    Reason::DanglingSymlink
                        if !listed
                            && (kind == WorkspacePathKind::Absent
                                || (kind == WorkspacePathKind::Refused && closed)) => {}
                    Reason::NonRegular | Reason::SymlinkToNonRegular
                        if !listed && kind == WorkspacePathKind::Other => {}
                    Reason::NotSupplied
                        if !listed
                            && matches!(
                                kind,
                                WorkspacePathKind::Absent
                                    | WorkspacePathKind::Refused
                                    | WorkspacePathKind::Other
                            ) => {}
                    Reason::SymlinkToDirectory | Reason::UnreadableSymlink
                        if !listed && kind == WorkspacePathKind::Refused && closed => {}
                    Reason::NotSelected
                    | Reason::Symlink
                    | Reason::DanglingSymlink
                    | Reason::SymlinkToNonRegular
                    | Reason::NonRegular
                    | Reason::NotSupplied
                    | Reason::SymlinkToDirectory
                    | Reason::UnreadableSymlink
                    | Reason::NonUtf8Name
                    | Reason::WalkError
                    | Reason::Unknown
                    | Reason::NonUtf8GitPath
                    | Reason::NonUtf8Directory
                    | Reason::BoundedTree => return None,
                }
                hasher.field("omission-path", path.as_os_str().as_encoded_bytes());
                hasher.field("omission-listed", &[u8::from(listed)]);
                if is_scoped {
                    hasher.field(
                        "omission-selected",
                        &[u8::from(membership.contains_selected_source(&file)?)],
                    );
                }
                if opaque_gitlink {
                    hasher.field("omission-kind", b"opaque-revision-gitlink:v1");
                } else {
                    hasher.field("omission-kind", &observed_path_kind_digest(kind)?);
                }
                hasher.field("omission-closed", &[u8::from(closed)]);
            }
        }
        for file in files.iter() {
            let path = file.rel_path();
            let name = path.to_str()?;
            if !is_scoped {
                let field = if project.host_external_context().is_some()
                    && path
                        .components()
                        .any(|part| part.as_os_str() == "node_modules")
                {
                    "hosted-node-modules-listed-path"
                } else {
                    "listed-path"
                };
                hasher.field(field, name.as_bytes());
            }
            if is_scoped {
                let field = if membership.contains_selected_source(file)? {
                    "scoped-admitted-path"
                } else {
                    "scoped-listed-only-path"
                };
                hasher.field(field, name.as_bytes());
            }
            if matches_prefix(&prefix_strings, path) {
                if project.host_external_context().is_some()
                    && path
                        .components()
                        .any(|component| component.as_os_str() == "node_modules")
                {
                    return None;
                }
                hasher.field("config-prefix-entry", name.as_bytes());
            }
        }
        for path in non_owned {
            if project.host_external_context().is_some()
                && path
                    .components()
                    .any(|part| part.as_os_str() == "node_modules")
            {
                return None;
            }
            hasher.field("non-owned-module", path.to_str()?.as_bytes());
        }
        targets.extend(candidate_paths);
        targets.extend(configs);
        Some(JsTsResolutionInputs {
            digest: brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest::from_array(
                hasher.finish(),
            ),
            targets,
            prefixes: prefix_strings,
        })
    })
}

impl JsTsMemoCaches {
    pub(crate) fn resolution_inputs_digest(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        project: &dyn brokk_bifrost_core::analyzer::project::Project,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest> {
        if let Some(digest) = self.resolution_digest.get() {
            return Some(*digest);
        }
        let built = self
            .js_ts_resolution_inputs
            .get_or_build_pool_independent(|| {
                #[cfg(any(test, feature = "test-support"))]
                self.resolution_inputs_builds
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                resolution_inputs(analyzer, project)
            });
        let digest = built.as_ref().as_ref()?.digest;
        Some(*self.resolution_digest.get_or_init(|| digest))
    }
}

impl brokk_bifrost_analysis::analyzer::content_identity::WorkspaceIdentityExtension
    for JsTsIdentityExtension
{
    fn fold(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        project: &dyn brokk_bifrost_core::analyzer::project::Project,
        sources: brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest> {
        let input = self
            .memo_caches
            .resolution_inputs_digest(analyzer, project)?;
        let mut hasher = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
            b"bifrost-js-ts-content-with-resolution-inputs:v1",
        );
        hasher.field("sources", sources.as_bytes());
        hasher.field("resolution-inputs", input.as_bytes());
        Some(
            brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest::from_array(
                hasher.finish(),
            ),
        )
    }
}

pub(crate) type AttributedCache<K, V> = BudgetedReplayingCache<K, Arc<V>>;
pub(crate) struct ImportedUnitsValue(
    pub(crate)  brokk_bifrost_analysis::analyzer::common::ReplayableQueryCacheValue<
        Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>>,
    >,
);

impl brokk_bifrost_core::retention_budget::SelfCharged for ImportedUnitsValue {
    fn allocation_charge(&self) -> &brokk_bifrost_core::retention_budget::AllocationCharge {
        self.0.value().allocation_charge()
    }
}

pub(crate) type ImportedUnitsCache =
    BudgetedReplayingSelfChargedCache<ProjectFile, ImportedUnitsValue>;

/// Analyzer-cached query-time state shared by the JavaScript and TypeScript
/// adapters. Both hold this behind a single `Arc<JsTsMemoCaches>` (so every
/// analyzer clone shares one bucket) and replace the whole bucket on
/// `update`/`update_all`, which is what invalidates every cache at once. The
/// two adapters previously kept byte-identical cache fields with different
/// wrappers (JS a private struct, TS flat `Arc<..>`-per-cell fields); this is
/// the reconciled shape.
pub(crate) struct JsTsMemoCaches {
    omission_index: std::sync::OnceLock<OmissionIndex>,
    listing_equivalence: brokk_bifrost_core::analyzer::project::BudgetedEquivalenceSlot,
    _listing_equivalence_lease: Option<Arc<dyn Send + Sync>>,
    omission_budget: brokk_bifrost_core::retention_budget::RetentionBudget,
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) resolution_inputs_builds: Arc<std::sync::atomic::AtomicUsize>,
    pub(crate) resolution_digest:
        std::sync::OnceLock<brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest>,
    pub(crate) js_ts_resolution_inputs:
        brokk_bifrost_analysis::analyzer::common::BudgetedArcCell<Option<JsTsResolutionInputs>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) usage_index_builds: Arc<std::sync::atomic::AtomicUsize>,
    pub(crate) source_facts: BudgetedKeyedCache<
        (
            brokk_bifrost_analysis::analyzer::store::GenerationId,
            brokk_bifrost_core::gitblob::BlobKey,
            ProjectFile,
        ),
        brokk_bifrost_js_ts::source_facts::JsTsFileSourceFacts,
    >,
    /// Declarations imported by a file, keyed by importing file.
    pub(crate) imported_code_units: ImportedUnitsCache,
    /// Raw file-path resolution targets of a file's imports (module specifier -> file), keyed by the
    /// importing file. Distinct from `imported_code_units`: this is a file-level check (does an import
    /// statement's path resolve to this file) used by `could_import_file`, not a symbol-level one --
    /// caching it separately avoids re-running import-path resolution for every candidate/target
    /// pair the shared usages candidate walker checks.
    pub(crate) imported_target_files: AttributedCache<ProjectFile, HashSet<ProjectFile>>,
    /// Files that import a given file, keyed by imported file.
    pub(crate) referencing_files: AttributedCache<ProjectFile, HashSet<ProjectFile>>,
    /// Resolved direct supertypes, keyed by the unit and its authoritative spellings.
    pub(crate) direct_ancestors: AttributedCache<(CodeUnit, Vec<String>), Vec<CodeUnit>>,
    /// Whole-workspace class descendant index, built once per bucket.
    /// Byte-bounded outcomes and read receipts, separated by test-filter
    /// variant (#1748). Cold builds do not wait behind another query's deadline.
    pub(crate) direct_descendant_index: super::workspace_facts::DescendantMemos,
    /// Byte-bounded reverse import edges and their complete read receipts.
    pub(crate) reverse_import_index: WorkspaceAuthorityMemo<
        brokk_bifrost_analysis::analyzer::common::ReplayableQueryCache<
            (),
            Arc<super::workspace_facts::ReverseImports>,
        >,
    >,
    /// JS/TS usage-resolution maps, built once per bucket and reused across queries.
    pub(crate) jsts_usage_index: BudgetedReplayingAccountedCache<(), JsTsUsageIndex>,
    /// Parsed workspace dependency versions and their replayable input reads.
    pub(crate) npm_versions: AttributedCache<(), super::dependency_evidence::WorkspaceNpmVersions>,
    #[allow(clippy::type_complexity)]
    pub(crate) usage_wave: std::sync::Mutex<
        std::sync::Weak<
            brokk_bifrost_core::analyzer::pool_memo::PoolSafeMemo<
                Arc<
                    brokk_bifrost_analysis::analyzer::workspace_authority::ReplayingMemoEntry<
                        Arc<brokk_bifrost_core::retention_budget::Accounted<JsTsUsageIndex>>,
                        brokk_bifrost_analysis::analyzer::ReadKey,
                    >,
                >,
            >,
        >,
    >,
}

impl JsTsMemoCaches {
    pub(crate) fn fresh_dependencies(
        &self,
        budget_bytes: u64,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Self {
        let mut fresh = Self::new(budget_bytes, budget);
        fresh.source_facts = self.source_facts.clone();
        #[cfg(any(test, feature = "test-support"))]
        {
            fresh.usage_index_builds = Arc::clone(&self.usage_index_builds);
        }
        fresh
    }

    pub(crate) fn new(
        budget_bytes: u64,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Self {
        let listing_equivalence =
            brokk_bifrost_core::analyzer::project::BudgetedEquivalenceSlot::default();
        let lease = listing_equivalence.adopt_retention_budget(budget, "jsts.listing_equivalence");
        Self {
            omission_index: std::sync::OnceLock::new(),
            listing_equivalence,
            _listing_equivalence_lease: lease,
            omission_budget: budget.clone(),
            #[cfg(any(test, feature = "test-support"))]
            resolution_inputs_builds: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            resolution_digest: std::sync::OnceLock::new(),
            js_ts_resolution_inputs: brokk_bifrost_analysis::analyzer::common::BudgetedArcCell::new(
                budget,
                "jsts.resolution_inputs",
                |value: &Option<JsTsResolutionInputs>| {
                    value.as_ref().map_or(0, |value| {
                        value
                            .targets
                            .iter()
                            .map(|path| path.capacity().saturating_add(128))
                            .sum::<usize>()
                            .saturating_add(
                                value
                                    .prefixes
                                    .iter()
                                    .map(|prefix| {
                                        prefix
                                            .capacity()
                                            .saturating_add(std::mem::size_of::<String>())
                                    })
                                    .sum::<usize>(),
                            )
                    })
                },
            ),
            source_facts: BudgetedKeyedCache::with_byte_cap(
                budget,
                "jsts.source_facts",
                budget_bytes / 8,
                |(_, _, file): &(
                    brokk_bifrost_analysis::analyzer::store::GenerationId,
                    brokk_bifrost_core::gitblob::BlobKey,
                    ProjectFile,
                )| {
                    256 + file.root().as_os_str().len() * 2 + file.rel_path().as_os_str().len() * 2
                },
                |value: &brokk_bifrost_js_ts::source_facts::JsTsFileSourceFacts| {
                    value.estimated_retained_bytes() + 256
                },
            ),
            imported_code_units: ImportedUnitsCache::with_byte_cap(
                budget,
                "jsts.imported_code_units",
                budget_bytes / 4,
                project_file_bytes,
            ),
            imported_target_files: BudgetedReplayingCache::with_byte_cap(
                budget,
                "jsts.imported_target_files",
                budget_bytes / 8,
                project_file_bytes,
            ),
            referencing_files: BudgetedReplayingCache::with_byte_cap(
                budget,
                "jsts.referencing_files",
                budget_bytes / 8,
                project_file_bytes,
            ),
            direct_ancestors: BudgetedReplayingCache::with_byte_cap(
                budget,
                "jsts.direct_ancestors",
                budget_bytes / 8,
                |(unit, spellings): &(CodeUnit, Vec<String>)| {
                    code_unit_bytes(unit)
                        + spellings.capacity() * std::mem::size_of::<String>()
                        + spellings.iter().map(String::capacity).sum::<usize>()
                },
            ),
            direct_descendant_index: super::workspace_facts::DescendantMemos::new(budget),
            reverse_import_index: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::JsTsReverseImports,
                super::workspace_facts::reverse_import_memo(budget),
            ),
            #[cfg(any(test, feature = "test-support"))]
            usage_index_builds: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            usage_wave: std::sync::Mutex::new(std::sync::Weak::new()),
            jsts_usage_index: BudgetedReplayingAccountedCache::with_byte_cap(
                budget,
                "jsts.usage_index",
                budget_bytes,
                |_| 0,
            ),
            npm_versions: BudgetedReplayingCache::with_byte_cap(
                budget,
                "jsts.npm_versions",
                budget_bytes / 8,
                |_| 0,
            ),
        }
    }
}

fn project_file_bytes(file: &ProjectFile) -> usize {
    256 + 2 * (file.root().as_os_str().len() + file.rel_path().as_os_str().len())
}
fn code_unit_bytes(unit: &CodeUnit) -> usize {
    brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(unit) + 128
}

#[cfg(test)]
mod tests {
    use brokk_bifrost_core::path_normalization::NormalizePath;
    use std::path::PathBuf;

    fn canonical_tempdir() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap().normalize();
        (dir, root)
    }

    use super::*;
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21621: literal config targets retain precedence under tiny memory and unavailable folds"
    )]
    fn literal_routes_survive_unretainable_and_corrupt_fold() {
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_core::analyzer::project::{FilesystemProject, Project};
        use brokk_bifrost_js_ts::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        let (_dir, root) = canonical_tempdir();
        std::fs::write(root.join(".gitignore"), "generated/\n").unwrap();
        std::fs::create_dir(root.join("generated")).unwrap();
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::create_dir(root.join("bad")).unwrap();
        for (path, source) in [
            ("app.ts", "export const a = 1;"),
            ("generated/x.ts", "export const x = 1;"),
            ("src/fallback.ts", "export const f = 1;"),
            ("bad/tsconfig.json", "{}"),
            (
                "tsconfig.json",
                r#"{"compilerOptions":{"paths":{"@gen":["generated/x.ts","src/fallback.ts"]}}}"#,
            ),
            (
                "package.json",
                r#"{"name":"testpkg","exports":{"./gen":"./generated/x.ts"}}"#,
            ),
        ] {
            std::fs::write(root.join(path), source).unwrap();
        }
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let analyzer = crate::TypescriptAnalyzer::new(Arc::clone(&project));
        let inputs =
            resolution_inputs(&analyzer, project.as_ref()).expect("certified literal targets");
        assert!(inputs.matches_path(std::path::Path::new("generated/x.ts")));
        assert!(inputs.matches_path(std::path::Path::new("src/fallback.ts")));
        let tiny = JsTsMemoCaches::new(1, &RetentionBudget::for_test_capacity(1));
        let roomy = JsTsMemoCaches::new(1024 * 1024, &RetentionBudget::for_tests());
        let tiny_digest = tiny.resolution_inputs_digest(&analyzer, project.as_ref());
        assert!(tiny_digest.is_some());
        assert_eq!(
            tiny_digest,
            roomy.resolution_inputs_digest(&analyzer, project.as_ref())
        );
        for capacity in [1, 1024 * 1024] {
            analyzer.evict_resolution_inputs_for_test();
            let cache = Arc::new(JsTsMemoCaches::new(
                capacity,
                &RetentionBudget::for_test_capacity(capacity),
            ));
            let resolver =
                super::super::providers::alias_resolver(&analyzer.inner, Arc::clone(&cache));
            for specifier in ["@gen", "testpkg/gen"] {
                let answer = resolve_js_ts_binder_module(
                    project.as_ref(),
                    &ProjectFile::new(&root, "app.ts"),
                    specifier,
                    Language::TypeScript,
                    Some(&resolver),
                );
                assert!(
                    matches!(&answer, JsTsModuleResolution::Unanalyzed(target) if target.target.rel_path() == std::path::Path::new("generated/x.ts")),
                    "{capacity}: {specifier}: {answer:?}"
                );
            }
        }
        std::fs::write(root.join("bad/tsconfig.json"), [0xff, 0]).unwrap();
        let cache = Arc::new(JsTsMemoCaches::new(
            1,
            &RetentionBudget::for_test_capacity(1),
        ));
        assert!(
            cache
                .resolution_inputs_digest(&analyzer, project.as_ref())
                .is_none()
        );
        let resolver = super::super::providers::alias_resolver(&analyzer.inner, Arc::clone(&cache));
        for specifier in ["@gen", "testpkg/gen"] {
            let answer = resolve_js_ts_binder_module(
                project.as_ref(),
                &ProjectFile::new(&root, "app.ts"),
                specifier,
                Language::TypeScript,
                Some(&resolver),
            );
            assert!(
                matches!(&answer, JsTsModuleResolution::Unanalyzed(target) if target.target.rel_path() == std::path::Path::new("generated/x.ts")),
                "{specifier}: {answer:?}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21621: certified listing remains authoritative under tight memory"
    )]
    fn certified_listing_and_tight_budget_do_not_build_folds_during_resolution() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_core::analyzer::project::{FileSetProject, FilesystemProject, Project};
        use brokk_bifrost_js_ts::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        use std::path::PathBuf;
        let (_dir, root) = canonical_tempdir();
        std::fs::write(root.join("app.ts"), "import './x';").unwrap();
        std::fs::write(root.join("x.ts"), "export const x=1;").unwrap();
        std::fs::create_dir(root.join("generated")).unwrap();
        std::fs::write(root.join("generated/x.ts"), "export const y=1;").unwrap();
        let project: Arc<dyn Project> = Arc::new(
            FileSetProject::from_listing(
                &root,
                [PathBuf::from("app.ts"), PathBuf::from("x.ts")],
                vec![],
            )
            .with_listing_certified(true)
            .with_project_build(Arc::new(FilesystemProject::new(&root).unwrap()))
            .with_live_sources_subset(),
        );
        let analyzer = crate::TypescriptAnalyzer::new(Arc::clone(&project));
        assert!(
            analyzer
                .generation_membership()
                .configuration_omissions_complete()
        );
        let tiny = Arc::new(JsTsMemoCaches::new(
            1,
            &RetentionBudget::for_test_capacity(1),
        ));
        let roomy = JsTsMemoCaches::new(1024 * 1024, &RetentionBudget::for_tests());
        let resolver = super::super::providers::alias_resolver(&analyzer.inner, Arc::clone(&tiny));
        for _ in 0..4 {
            let resolve = |name| {
                resolve_js_ts_binder_module(
                    project.as_ref(),
                    &ProjectFile::new(&root, "app.ts"),
                    name,
                    Language::TypeScript,
                    Some(&resolver),
                )
            };
            assert!(
                matches!(resolve("./x"), JsTsModuleResolution::Resolved(files) if files.contains(&ProjectFile::new(&root, "x.ts")))
            );
            assert_eq!(resolve("./generated/x"), JsTsModuleResolution::Unresolved);
        }
        assert!(tiny.omission_index.get().is_some());
        assert_eq!(
            tiny.resolution_inputs_builds
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        let tiny_digest = tiny
            .resolution_inputs_digest(&analyzer, project.as_ref())
            .expect("tiny digest");
        assert_eq!(
            Some(tiny_digest),
            roomy.resolution_inputs_digest(&analyzer, project.as_ref())
        );
        assert_eq!(
            Some(tiny_digest),
            tiny.resolution_inputs_digest(&analyzer, project.as_ref())
        );
        assert_eq!(
            tiny.resolution_inputs_builds
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21621: folded paths skip a blocking file but refuse directory links"
    )]
    fn folded_wildcard_skips_blocking_regular_file() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_core::analyzer::project::{FilesystemProject, Project};
        use brokk_bifrost_js_ts::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        let (_dir, root) = canonical_tempdir();
        std::fs::create_dir_all(root.join("src/sub")).unwrap();
        for (path, text) in [
            ("app.ts", "import '@/x';"),
            ("blocked", "file"),
            ("src/x.ts", "export const x=1;"),
            ("src/sub/y.ts", "export const y=1;"),
            (
                "tsconfig.json",
                r#"{"compilerOptions":{"paths":{"@/*":["blocked/*","src/*"]}}}"#,
            ),
        ] {
            std::fs::write(root.join(path), text).unwrap();
        }
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let analyzer = crate::TypescriptAnalyzer::new(Arc::clone(&project));
        assert!(
            analyzer
                .generation_membership()
                .configuration_omissions_complete()
        );
        let resolver = super::super::providers::alias_resolver(
            &analyzer.inner,
            Arc::clone(&analyzer.memo_caches),
        );
        for (specifier, expected) in [("@/x", "src/x.ts"), ("@/sub/y", "src/sub/y.ts")] {
            let answer = resolve_js_ts_binder_module(
                project.as_ref(),
                &ProjectFile::new(&root, "app.ts"),
                specifier,
                Language::TypeScript,
                Some(&resolver),
            );
            assert!(
                matches!(answer, JsTsModuleResolution::Resolved(files) if files.contains(&ProjectFile::new(&root, expected))),
                "{specifier}"
            );
        }
        #[cfg(unix)]
        {
            let (_external_dir, external) = canonical_tempdir();
            std::fs::write(external.join("x.ts"), "export const z=1;").unwrap();
            std::fs::remove_file(root.join("blocked")).unwrap();
            std::os::unix::fs::symlink(&external, root.join("blocked")).unwrap();
            let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
            let analyzer = crate::TypescriptAnalyzer::new(Arc::clone(&project));
            let resolver = super::super::providers::alias_resolver(
                &analyzer.inner,
                Arc::clone(&analyzer.memo_caches),
            );
            assert_eq!(
                resolve_js_ts_binder_module(
                    project.as_ref(),
                    &ProjectFile::new(&root, "app.ts"),
                    "@/x",
                    Language::TypeScript,
                    Some(&resolver)
                ),
                JsTsModuleResolution::InventoryUnavailable
            );
        }
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21621: unrelated non-UTF-8 omission must not invalidate unaffected JS/TS module probes"
    )]
    fn non_utf8_omissions_only_block_their_prefix() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, Project, WorkspaceFileOmission, WorkspaceFileOmissionReason as R,
        };
        use brokk_bifrost_js_ts::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        use std::os::unix::ffi::OsStringExt;
        use std::path::{Path, PathBuf};
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/app.ts"), "import './util';").unwrap();
        std::fs::write(dir.path().join("src/util.js"), "export const x=1;").unwrap();
        for (prefix, probes) in [
            (
                "assets",
                vec![
                    ("ASSETS", true),
                    ("ASSETS/foo.ts", true),
                    ("src/util.ts", false),
                ],
            ),
            (
                "assets/sub",
                vec![
                    ("ASSETS/other.ts", true),
                    ("assets/other.ts", false),
                    ("assets/sub/other.ts", true),
                    ("src/util.ts", false),
                    ("ASSETS/SUB", true),
                    ("ASSETS/SUB/other.ts", true),
                ],
            ),
            ("", vec![("anything.ts", true)]),
        ] {
            let mut path = PathBuf::from(prefix);
            path.push(std::ffi::OsString::from_vec(vec![255]));
            let omission = WorkspaceFileOmission {
                path,
                reason: R::NonUtf8Name,
                link_target: None,
                bounded: None,
                directory_entries: None,
            };
            let project: Arc<dyn Project> = Arc::new(
                FileSetProject::from_listing(
                    dir.path(),
                    [PathBuf::from("src/app.ts"), PathBuf::from("src/util.js")],
                    vec![omission],
                )
                .with_listing_certified(true),
            );
            let analyzer = crate::TypescriptAnalyzer::new(Arc::clone(&project));
            let caches = Arc::new(JsTsMemoCaches::new(4096, &RetentionBudget::for_tests()));
            let membership = analyzer.generation_membership();
            for (probe, blocked) in probes {
                assert_eq!(
                    lookup_listing_path_indexed(
                        membership.as_ref(),
                        project.as_ref(),
                        &caches,
                        Path::new(probe)
                    ),
                    if blocked {
                        Kind::Indeterminate
                    } else {
                        Kind::Absent
                    },
                    "{prefix}: {probe}"
                );
            }
            if !prefix.is_empty() {
                let resolver = super::super::providers::alias_resolver(&analyzer.inner, caches);
                let result = resolve_js_ts_binder_module(
                    project.as_ref(),
                    &ProjectFile::new(dir.path(), "src/app.ts"),
                    "./util",
                    brokk_bifrost_core::analyzer::model::Language::TypeScript,
                    Some(&resolver),
                );
                assert!(
                    matches!(result, JsTsModuleResolution::Resolved(files) if files.contains(&ProjectFile::new(dir.path(), "src/util.js")))
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21621: listing evidence preserves answers under tight budgets"
    )]
    fn listing_equivalence_survives_tight_budgets() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, Project, WorkspaceFileOmission, WorkspaceFileOmissionReason as R,
        };
        use brokk_bifrost_core::retention_budget::AllocationCharge;
        use brokk_bifrost_js_ts::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        use std::path::{Path, PathBuf};
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src/a/b/c/d/e/f/g")).unwrap();
        std::fs::write(dir.path().join("src/app.ts"), "import './util';").unwrap();
        std::fs::write(dir.path().join("src/util.js"), "export const x=1;").unwrap();
        let mut files = vec![PathBuf::from("src/app.ts"), PathBuf::from("src/util.js")];
        for i in 0..256 {
            files.push(PathBuf::from(format!("src/a/b/c/d/e/f/g/f_{i}.ts")));
        }
        let omissions = vec![
            WorkspaceFileOmission {
                path: "z/missing".into(),
                reason: R::WalkError,
                link_target: None,
                bounded: None,
                directory_entries: None,
            },
            WorkspaceFileOmission {
                path: "a/missing".into(),
                reason: R::WalkError,
                link_target: None,
                bounded: None,
                directory_entries: None,
            },
        ];
        let project: Arc<dyn Project> = Arc::new(
            FileSetProject::from_listing(dir.path(), files, omissions).with_listing_certified(true),
        );
        let analyzer = crate::TypescriptAnalyzer::new(Arc::clone(&project));
        for (capacity, held) in [(4096, true), (1, false), (1024 * 1024, false)] {
            let budget = RetentionBudget::for_test_capacity(capacity);
            let lease = held.then(|| AllocationCharge::acquire(&budget, 4000));
            let before = budget.accounted_bytes();
            {
                let caches = Arc::new(JsTsMemoCaches::new(capacity, &budget));
                let membership = analyzer.generation_membership();
                let probe = |p| {
                    lookup_listing_path_indexed(
                        membership.as_ref(),
                        project.as_ref(),
                        &caches,
                        Path::new(p),
                    )
                };
                assert_eq!(probe("src/util.js"), Kind::File);
                let resolver =
                    super::super::providers::alias_resolver(&analyzer.inner, Arc::clone(&caches));
                for _ in 0..2 {
                    let result = resolve_js_ts_binder_module(
                        project.as_ref(),
                        &ProjectFile::new(dir.path(), "src/app.ts"),
                        "./util",
                        brokk_bifrost_core::analyzer::model::Language::TypeScript,
                        Some(&resolver),
                    );
                    assert!(
                        matches!(result, JsTsModuleResolution::Resolved(files) if files.contains(&ProjectFile::new(dir.path(), "src/util.js")))
                    );
                }
                assert!(matches!(
                    caches.omission_index.get(),
                    Some(OmissionIndex::Indexed { .. })
                ));
                assert_eq!(probe("a"), Kind::Directory);
                assert_eq!(probe("a/missing"), Kind::Indeterminate);
                assert_eq!(probe("src/missing.ts"), Kind::Absent);
                assert!(budget.accounted_bytes() > before);
            }
            assert_eq!(budget.accounted_bytes(), before);
            drop(lease);
            assert_eq!(budget.accounted_bytes(), 0);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21621: case-folded listing collisions must not certify absence"
    )]
    fn listing_case_fold_collisions_are_budget_independent() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, Project, WorkspaceFileOmission, WorkspaceFileOmissionReason as R,
        };
        use std::path::{Path, PathBuf};
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src/utils")).unwrap();
        for path in ["Message.txt", "src/utils/index.ts", "Foo", "other.txt"] {
            std::fs::write(dir.path().join(path), "export const x = 1;").unwrap();
        }
        let omission = WorkspaceFileOmission {
            path: "Vendor".into(),
            reason: R::WalkError,
            link_target: None,
            bounded: None,
            directory_entries: None,
        };
        let project: Arc<dyn Project> = Arc::new(
            FileSetProject::from_listing(
                dir.path(),
                [
                    PathBuf::from("Message.txt"),
                    PathBuf::from("src/utils/index.ts"),
                    PathBuf::from("Foo"),
                ],
                vec![omission],
            )
            .with_listing_certified(true),
        );
        let analyzer = crate::TypescriptAnalyzer::new(Arc::clone(&project));
        let membership = analyzer.generation_membership();
        for capacity in [1, 1024 * 1024] {
            let budget = RetentionBudget::for_test_capacity(capacity);
            let caches = JsTsMemoCaches::new(capacity, &budget);
            let probe = |path| {
                lookup_listing_path_indexed(
                    membership.as_ref(),
                    project.as_ref(),
                    &caches,
                    Path::new(path),
                )
            };
            assert_eq!(probe("Message.txt"), Kind::File);
            for (path, expected) in [
                ("message.txt", Kind::Indeterminate),
                ("src/Utils", Kind::Indeterminate),
                ("src/utils/Index.ts", Kind::Indeterminate),
                ("foo/bar.ts", Kind::Indeterminate),
                ("vendor/util.ts", Kind::Indeterminate),
                ("vendor", Kind::Indeterminate),
                ("src/missing.ts", Kind::Absent),
                ("other.txt", Kind::Absent),
            ] {
                assert_eq!(probe(path), expected, "capacity={capacity} path={path}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22101: portable listing aliases remain conservative at every retention budget"
    )]
    fn portable_listing_equivalence_matches_under_eviction() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, Project, WorkspaceFileOmission, WorkspaceFileOmissionReason as R,
        };
        use brokk_bifrost_core::retention_budget::AllocationCharge;
        use std::os::unix::ffi::OsStringExt;
        use std::path::{Path, PathBuf};
        let dir = tempfile::tempdir().unwrap();
        let files = [
            "src/Foo.ts",
            "unicode/caf\u{e9}.ts",
            "inverse/cafe\u{301}.ts",
            "sharp/Stra\u{df}e.ts",
            "listed/LONGFI~1.ts",
            "queried/LongFilename.ts",
            "trail/Foo.ts.",
            "other/Bar.ts",
        ];
        for name in files {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "export const x = 1;").unwrap();
        }
        let mut paths: Vec<PathBuf> = files.into_iter().map(PathBuf::from).collect();
        paths.push(PathBuf::from("opaque").join(std::ffi::OsString::from_vec(vec![255])));
        let rows = ["a/missing", "a/../b/file", "./z_hidden/mod.ts"]
            .into_iter()
            .map(|path| WorkspaceFileOmission {
                path: path.into(),
                reason: R::WalkError,
                link_target: None,
                bounded: None,
                directory_entries: None,
            })
            .collect();
        let project: Arc<dyn Project> = Arc::new(
            FileSetProject::from_listing(dir.path(), paths, rows).with_listing_certified(true),
        );
        let analyzer = crate::TypescriptAnalyzer::new(Arc::clone(&project));
        let membership = analyzer.generation_membership();
        let cases = [
            ("src/Foo.ts", Kind::File),
            ("src/foo.ts", Kind::Indeterminate),
            ("unicode/cafe\u{301}.ts", Kind::Indeterminate),
            ("inverse/caf\u{e9}.ts", Kind::Indeterminate),
            ("sharp/Strasse.ts", Kind::Indeterminate),
            ("listed/other.ts", Kind::Indeterminate),
            ("queried/LONGFI~1.ts", Kind::Indeterminate),
            ("trail/Foo.ts", Kind::Indeterminate),
            ("other/Bar.ts ", Kind::Indeterminate),
            ("other/\u{0130}.ts", Kind::Indeterminate),
            ("opaque/missing.ts", Kind::Indeterminate),
            ("a/other.ts", Kind::Absent),
            ("B", Kind::Indeterminate),
            ("Z_HIDDEN/mod.ts", Kind::Indeterminate),
            ("safe/missing.ts", Kind::Absent),
        ];
        for capacity in [0, 64, 1_000_000] {
            let budget = RetentionBudget::for_test_capacity(capacity);
            let caches = JsTsMemoCaches::new(capacity, &budget);
            let probe = |path: &Path| {
                lookup_listing_path_indexed(membership.as_ref(), project.as_ref(), &caches, path)
            };
            for (name, expected) in cases {
                assert_eq!(
                    probe(Path::new(name)),
                    expected,
                    "capacity={capacity}: {name}"
                );
            }
            let opaque_probe =
                PathBuf::from("missing").join(std::ffi::OsString::from_vec(vec![255]));
            assert_eq!(probe(&opaque_probe), Kind::Indeterminate);
            let snapshot = budget.snapshot();
            let region = snapshot
                .regions
                .iter()
                .find(|r| r.name == "jsts.listing_equivalence")
                .unwrap();
            if capacity == 1_000_000 {
                assert_eq!(region.stats.entries, 1);
                let pressure = AllocationCharge::acquire_required(&budget, capacity as usize);
                assert_eq!(
                    budget
                        .snapshot()
                        .regions
                        .iter()
                        .find(|r| r.name == "jsts.listing_equivalence")
                        .unwrap()
                        .stats
                        .entries,
                    0
                );
                for (name, expected) in cases {
                    assert_eq!(probe(Path::new(name)), expected);
                }
                drop(pressure);
                for _ in 0..33 {
                    assert_eq!(probe(Path::new("src/foo.ts")), Kind::Indeterminate);
                }
                assert_eq!(
                    budget
                        .snapshot()
                        .regions
                        .iter()
                        .find(|r| r.name == "jsts.listing_equivalence")
                        .unwrap()
                        .stats
                        .entries,
                    1
                );
            } else {
                assert_eq!(region.stats.entries, 0);
            }
            drop(caches);
            assert_eq!(budget.accounted_bytes(), 0);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21621: a folded earlier wildcard candidate must not select a later one"
    )]
    fn folded_wildcard_candidate_does_not_choose_later_target() {
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_core::analyzer::project::{FileSetProject, FilesystemProject, Project};
        use brokk_bifrost_js_ts::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        use std::path::PathBuf;
        let (_dir, root) = canonical_tempdir();
        std::fs::create_dir_all(root.join("first")).unwrap();
        std::fs::create_dir_all(root.join("second")).unwrap();
        for (path, text) in [
            ("app.ts", "import '@/foo';"),
            ("first/Foo.ts", "export const x=1;"),
            ("second/foo.ts", "export const y=1;"),
            (
                "tsconfig.json",
                r#"{"compilerOptions":{"paths":{"@/*":["first/*","second/*"]}}}"#,
            ),
        ] {
            std::fs::write(root.join(path), text).unwrap();
        }
        let project: Arc<dyn Project> = Arc::new(
            FileSetProject::from_listing(
                &root,
                ["app.ts", "first/Foo.ts", "second/foo.ts", "tsconfig.json"]
                    .into_iter()
                    .map(PathBuf::from),
                vec![],
            )
            .with_listing_certified(true)
            .with_project_build(Arc::new(FilesystemProject::new(&root).unwrap()))
            .with_live_sources_subset(),
        );
        let analyzer = crate::TypescriptAnalyzer::new(Arc::clone(&project));
        let resolver = super::super::providers::alias_resolver(
            &analyzer.inner,
            Arc::clone(&analyzer.memo_caches),
        );
        let answer = resolve_js_ts_binder_module(
            project.as_ref(),
            &ProjectFile::new(&root, "app.ts"),
            "@/foo",
            Language::TypeScript,
            Some(&resolver),
        );
        assert_eq!(answer, JsTsModuleResolution::InventoryUnavailable);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22101: portable aliases in an earlier wildcard must block later targets"
    )]
    fn portable_wildcard_alias_blocks_later_target() {
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_core::analyzer::project::{FileSetProject, FilesystemProject, Project};
        use brokk_bifrost_js_ts::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        use std::path::PathBuf;
        let (_dir, root) = canonical_tempdir();
        std::fs::create_dir_all(root.join("first")).unwrap();
        std::fs::create_dir_all(root.join("second")).unwrap();
        for (path, text) in [
            ("app.ts", "import '@/foo';"),
            ("first/FOO~1.txt", "asset"),
            ("second/foo.ts", "export const y=1;"),
            (
                "tsconfig.json",
                r#"{"compilerOptions":{"paths":{"@/*":["first/*","second/*"]}}}"#,
            ),
        ] {
            std::fs::write(root.join(path), text).unwrap();
        }
        for alias in [true, false] {
            let mut files = vec!["app.ts", "second/foo.ts", "tsconfig.json"];
            if alias {
                files.push("first/FOO~1.txt");
            }
            let project: Arc<dyn Project> = Arc::new(
                FileSetProject::from_listing(&root, files.into_iter().map(PathBuf::from), vec![])
                    .with_listing_certified(true)
                    .with_project_build(Arc::new(FilesystemProject::new(&root).unwrap()))
                    .with_live_sources_subset(),
            );
            let analyzer = crate::TypescriptAnalyzer::new(Arc::clone(&project));
            let resolver = super::super::providers::alias_resolver(
                &analyzer.inner,
                Arc::clone(&analyzer.memo_caches),
            );
            let answer = resolve_js_ts_binder_module(
                project.as_ref(),
                &ProjectFile::new(&root, "app.ts"),
                "@/foo",
                Language::TypeScript,
                Some(&resolver),
            );
            if alias {
                assert_eq!(answer, JsTsModuleResolution::InventoryUnavailable);
            } else {
                assert!(
                    matches!(answer, JsTsModuleResolution::Resolved(files) if files.contains(&ProjectFile::new(&root, "second/foo.ts")))
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21621: listed symlink omissions must not hide a healthy module"
    )]
    fn listed_symlink_and_conflicting_omissions() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, Project, WorkspaceFileOmission, WorkspaceFileOmissionReason as R,
        };
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("link.ts"), "export const x = 1;").unwrap();
        let row = |path: &str, reason| WorkspaceFileOmission {
            path: path.into(),
            reason,
            link_target: None,
            bounded: None,
            directory_entries: None,
        };
        let probe = |rows: Vec<WorkspaceFileOmission>, path: &str| {
            let project: Arc<dyn Project> = Arc::new(
                FileSetProject::from_listing(
                    root.path(),
                    [std::path::PathBuf::from("link.ts")],
                    rows,
                )
                .with_listing_certified(true),
            );
            let analyzer = crate::TypescriptAnalyzer::new(Arc::clone(&project));
            lookup_listing_path_indexed(
                analyzer.generation_membership().as_ref(),
                project.as_ref(),
                &analyzer.memo_caches,
                std::path::Path::new(path),
            )
        };
        assert_eq!(
            probe(vec![row("link.ts", R::Symlink)], "link.ts"),
            Kind::File
        );
        assert_eq!(
            probe(vec![row("link.ts", R::Symlink)], "link.ts/child"),
            Kind::Refused
        );
        assert_eq!(
            probe(
                vec![row("link.ts", R::Symlink), row("link.ts", R::WalkError)],
                "link.ts"
            ),
            Kind::Indeterminate
        );
        assert_eq!(
            probe(vec![row("other", R::WalkError)], "link.ts"),
            Kind::File
        );
        assert_eq!(
            probe(vec![row("hidden", R::WalkError)], "hidden/file.ts"),
            Kind::Indeterminate
        );
        assert_eq!(probe(vec![], "../escape"), Kind::Indeterminate);
        let files = std::collections::BTreeSet::from([
            ProjectFile::new(root.path(), "link.ts"),
            ProjectFile::new(root.path(), "link.ts/child/nested.ts"),
        ]);
        assert_eq!(
            lookup_listed_files(&files, root.path(), std::path::Path::new("link.ts/child")),
            Kind::Refused
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22124: sibling roots cannot certify unowned anchor paths"
    )]
    fn sibling_roots_do_not_fold_unowned_anchor_paths() {
        use brokk_bifrost_analysis::analyzer::{FactSubject, IAnalyzer, WorkspaceFactFamily};
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_core::analyzer::project::{MultiRootProject, Project};
        use brokk_bifrost_js_ts::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        use std::path::Path;

        let (_dir, root) = canonical_tempdir();
        std::fs::create_dir_all(root.join("first")).unwrap();
        std::fs::create_dir_all(root.join("second")).unwrap();
        for (path, contents) in [
            ("shared.ts", "export const shared = 1;"),
            ("tsconfig.json", "{}"),
            ("first/app.ts", "import '../shared';"),
            ("first/local.ts", "export const local = 1;"),
            ("first/.gitignore", "ignored.ts\n"),
            ("first/ignored.ts", "export const ignored = 1;"),
            ("second/other.ts", "export const other = 1;"),
        ] {
            std::fs::write(root.join(path), contents).unwrap();
        }
        let project: Arc<dyn Project> =
            Arc::new(MultiRootProject::new([root.join("first"), root.join("second")]).unwrap());
        assert_eq!(project.root(), root);
        let analyzer = crate::TypescriptAnalyzer::new(Arc::clone(&project));
        let membership = analyzer.generation_membership();
        assert!(membership.configuration_omissions_complete());
        for path in [
            "shared.ts",
            "tsconfig.json",
            "missing_anchor.ts",
            "first/../shared.ts",
        ] {
            assert_eq!(
                lookup_listing_path_indexed(
                    membership.as_ref(),
                    project.as_ref(),
                    &analyzer.memo_caches,
                    Path::new(path)
                ),
                Kind::Indeterminate,
                "{path}"
            );
            assert!(
                matches!(
                    decide_folded_module_path(
                        membership.as_ref(),
                        project.as_ref(),
                        &analyzer.memo_caches,
                        Path::new(path)
                    ),
                    FoldedModulePathDecision::DelegateOutsideFold
                ),
                "{path}"
            );
            let subject = FactSubject::FileNamedMember {
                rel_path: path.into(),
                owner: super::super::workspace_facts::FOLDED_MODULE_PATH_OWNER.into(),
                member: "".into(),
                environment: None,
            };
            assert!(
                super::super::workspace_facts::answer(
                    &analyzer,
                    WorkspaceFactFamily::JsTsModulePaths,
                    Language::TypeScript,
                    &subject
                )
                .is_none(),
                "{path}"
            );
        }
        for (path, expected) in [
            ("first/local.ts", Kind::File),
            ("first/absent.ts", Kind::Absent),
            ("first/ignored.ts", Kind::Absent),
        ] {
            assert_eq!(
                lookup_listing_path_indexed(
                    membership.as_ref(),
                    project.as_ref(),
                    &analyzer.memo_caches,
                    Path::new(path)
                ),
                expected,
                "{path}"
            );
        }
        assert_eq!(
            project.lookup_literal(Path::new("shared.ts")).1,
            Kind::Refused
        );
        let resolver = super::super::providers::alias_resolver(
            &analyzer.inner,
            Arc::clone(&analyzer.memo_caches),
        );
        assert_eq!(
            resolve_js_ts_binder_module(
                project.as_ref(),
                &ProjectFile::new(&root, "first/app.ts"),
                "../shared",
                Language::TypeScript,
                Some(&resolver)
            ),
            JsTsModuleResolution::InventoryUnavailable
        );
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21621: unrelated omissions in uncertified listings must not block modules"
    )]
    fn uncertified_live_projects_keep_healthy_files() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, MultiRootProject, Project, TestProject,
        };
        use brokk_bifrost_js_ts::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        use std::path::Path;
        let root = tempfile::tempdir().unwrap();
        let external = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("src")).unwrap();
        for (path, contents) in [
            ("main.ts", "export const x = 1;"),
            ("app.ts", "import './main';"),
            ("src/x.ts", "export const y = 1;"),
            (
                "tsconfig.json",
                r#"{"compilerOptions":{"paths":{"@/*":["link/*","src/*"]}}}"#,
            ),
        ] {
            std::fs::write(root.path().join(path), contents).unwrap();
        }
        std::fs::write(external.path().join("x.ts"), "export const z = 1;").unwrap();
        std::os::unix::fs::symlink(external.path(), root.path().join("link")).unwrap();
        let _socket =
            std::os::unix::net::UnixListener::bind(root.path().join("unrelated.sock")).unwrap();
        // #22124: a single-root MultiRootProject certifies its enrolled-root
        // listing, while TestProject and an explicit FileSetProject remain
        // uncertified and must delegate to live lookup.
        let projects: Vec<(Arc<dyn Project>, bool)> = vec![
            (
                Arc::new(TestProject::new(root.path(), Language::TypeScript)),
                false,
            ),
            (
                Arc::new(MultiRootProject::new([root.path().to_path_buf()]).unwrap()),
                true,
            ),
            (
                Arc::new(FileSetProject::from_listing(
                    root.path(),
                    [std::path::PathBuf::from("main.ts")],
                    vec![],
                )),
                false,
            ),
        ];
        for (i, (project, certified)) in projects.into_iter().enumerate() {
            let analyzer = crate::TypescriptAnalyzer::new(Arc::clone(&project));
            let membership = analyzer.generation_membership();
            assert_eq!(membership.configuration_omissions_complete(), certified);
            for (path, expected) in [
                (
                    "main.ts",
                    if certified {
                        Kind::File
                    } else {
                        Kind::Indeterminate
                    },
                ),
                (
                    "missing.ts",
                    if certified {
                        Kind::Absent
                    } else {
                        Kind::Indeterminate
                    },
                ),
            ] {
                assert_eq!(
                    lookup_listing_path_indexed(
                        membership.as_ref(),
                        project.as_ref(),
                        &analyzer.memo_caches,
                        Path::new(path)
                    ),
                    expected
                );
            }
            if i < 2 {
                let resolver = super::super::providers::alias_resolver(
                    &analyzer.inner,
                    Arc::clone(&analyzer.memo_caches),
                );
                let resolve = |name| {
                    resolve_js_ts_binder_module(
                        project.as_ref(),
                        &ProjectFile::new(root.path(), "app.ts"),
                        name,
                        Language::TypeScript,
                        Some(&resolver),
                    )
                };
                assert!(
                    matches!(resolve("./main"), JsTsModuleResolution::Resolved(files) if files.contains(&ProjectFile::new(root.path(), "main.ts")))
                );
                assert_eq!(resolve("@/x"), JsTsModuleResolution::InventoryUnavailable);
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21621: unsorted omission lookup must remain bounded and charged"
    )]
    fn omission_index_sorted_and_unsorted_agree() {
        use brokk_bifrost_core::analyzer::project::{
            WorkspaceFileOmission, WorkspaceFileOmissionReason as R,
        };
        let mut rows: Vec<_> = (0..2048)
            .map(|i| WorkspaceFileOmission {
                path: format!("dir/{i:04}/file").into(),
                reason: R::WalkError,
                link_target: None,
                bounded: None,
                directory_entries: None,
            })
            .collect();
        let budget = RetentionBudget::for_tests();
        let sorted = OmissionIndex::new(&rows, &budget);
        assert!(matches!(sorted, OmissionIndex::Sorted));
        rows.reverse();
        let unsorted = OmissionIndex::new(&rows, &budget);
        assert!(matches!(unsorted, OmissionIndex::Indexed { .. }));
        assert!(budget.accounted_bytes() > 0);
        for path in ["dir/0000/file", "dir/1024", "dir/2047/file", "missing"] {
            let path = std::path::Path::new(path);
            let pos = unsorted.lower_bound(&rows, path);
            let actual = (pos < unsorted.len(&rows)).then(|| unsorted.path(&rows, pos));
            let expected = rows
                .iter()
                .map(|row| row.path.as_path())
                .filter(|p| *p >= path)
                .min();
            assert_eq!(actual, expected);
        }
        let dotted = vec![WorkspaceFileOmission {
            path: "./hidden/file".into(),
            reason: R::WalkError,
            link_target: None,
            bounded: None,
            directory_entries: None,
        }];
        let dotted_index = OmissionIndex::new(&dotted, &budget);
        assert!(matches!(dotted_index, OmissionIndex::Indexed { .. }));
        assert_eq!(
            dotted_index.path(&dotted, 0),
            std::path::Path::new("hidden/file")
        );
        let tiny = RetentionBudget::for_test_capacity(1);
        assert!(matches!(
            OmissionIndex::new(&dotted, &tiny),
            OmissionIndex::Indexed { .. }
        ));
        assert!(matches!(
            OmissionIndex::new(&rows, &tiny),
            OmissionIndex::Indexed { .. }
        ));
        let invalid = vec![WorkspaceFileOmission {
            path: "sub".into(),
            reason: R::NotSelected,
            link_target: None,
            bounded: None,
            directory_entries: None,
        }];
        assert!(matches!(
            OmissionIndex::new(&invalid, &tiny),
            OmissionIndex::Invalid
        ));
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("app.ts"), "export const x = 1;").unwrap();
        std::fs::write(dir.path().join("link.ts"), "export const y = 2;").unwrap();
        let unsorted_project: Arc<dyn brokk_bifrost_core::analyzer::project::Project> = Arc::new(
            brokk_bifrost_core::analyzer::project::FileSetProject::from_listing(
                dir.path(),
                [
                    std::path::PathBuf::from("app.ts"),
                    std::path::PathBuf::from("link.ts"),
                ],
                vec![
                    WorkspaceFileOmission {
                        path: "./z_hidden/mod.ts".into(),
                        reason: R::WalkError,
                        link_target: None,
                        bounded: None,
                        directory_entries: None,
                    },
                    WorkspaceFileOmission {
                        path: "link.ts".into(),
                        reason: R::Symlink,
                        link_target: None,
                        bounded: None,
                        directory_entries: None,
                    },
                ],
            )
            .with_listing_certified(true),
        );
        let analyzer = crate::TypescriptAnalyzer::new(Arc::clone(&unsorted_project));
        let membership =
            brokk_bifrost_analysis::analyzer::IAnalyzer::generation_membership(&analyzer.inner);
        let roomy_caches = JsTsMemoCaches::new(1024 * 1024, &budget);
        let tiny_caches = JsTsMemoCaches::new(1, &tiny);
        for (probe, expected) in [
            ("app.ts", Kind::File),
            ("link.ts", Kind::File),
            ("link.ts/child", Kind::Refused),
            ("z_hidden", Kind::Directory),
            ("z_hidden/mod.ts", Kind::Indeterminate),
            ("absent.ts", Kind::Absent),
        ] {
            let roomy_kind = lookup_listing_path_indexed(
                membership.as_ref(),
                unsorted_project.as_ref(),
                &roomy_caches,
                std::path::Path::new(probe),
            );
            let tiny_kind = lookup_listing_path_indexed(
                membership.as_ref(),
                unsorted_project.as_ref(),
                &tiny_caches,
                std::path::Path::new(probe),
            );
            assert_eq!(roomy_kind, expected, "roomy {probe}");
            assert_eq!(tiny_kind, expected, "tiny {probe}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21621: omitted index files must remain visible through their ancestor directory"
    )]
    fn unavailable_fold_preserves_omission_ancestor_directories() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, FilesystemProject, Project, WorkspaceFileOmission,
            WorkspaceFileOmissionReason as Reason,
        };
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind as Kind;
        use brokk_bifrost_js_ts::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        use std::path::{Path, PathBuf};
        let (_dir, root) = canonical_tempdir();
        for (path, contents) in [
            ("app.ts", "import './sub';"),
            ("index.ts", "export const root = 1;"),
        ] {
            std::fs::write(root.join(path), contents).unwrap();
        }
        let omission = |path: &str, reason| WorkspaceFileOmission {
            path: PathBuf::from(path),
            reason,
            link_target: None,
            bounded: None,
            directory_entries: None,
        };
        let project: Arc<dyn Project> = Arc::new(
            FileSetProject::from_listing(
                &root,
                [PathBuf::from("app.ts"), PathBuf::from("index.ts")],
                vec![
                    omission("sub/index.ts", Reason::WalkError),
                    omission("other/unrelated.bin", Reason::WalkError),
                    omission("sub/nested/index.ts", Reason::WalkError),
                ],
            )
            .with_listing_certified(true)
            .with_project_build(Arc::new(FilesystemProject::new(&root).unwrap()))
            .with_live_sources_subset(),
        );
        let analyzer = crate::TypescriptAnalyzer::new(Arc::clone(&project));
        let membership = analyzer.generation_membership();
        assert!(membership.configuration_omissions_complete());
        assert_eq!(
            lookup_listing_path(membership.as_ref(), &root, Path::new("sub")),
            Kind::Directory
        );
        assert_eq!(
            lookup_listing_path(membership.as_ref(), &root, Path::new("sub/index.ts")),
            Kind::Indeterminate
        );
        assert_eq!(
            lookup_listing_path(membership.as_ref(), &root, Path::new("")),
            Kind::Directory
        );
        let resolver = super::super::providers::alias_resolver(
            &analyzer.inner,
            Arc::clone(&analyzer.memo_caches),
        );
        let resolve = |specifier| {
            resolve_js_ts_binder_module(
                project.as_ref(),
                &ProjectFile::new(&root, "app.ts"),
                specifier,
                Language::TypeScript,
                Some(&resolver),
            )
        };
        assert_eq!(resolve("./sub"), JsTsModuleResolution::InventoryUnavailable);
        assert_eq!(resolve("./other"), JsTsModuleResolution::Unresolved);
        assert!(
            matches!(resolve("./"), JsTsModuleResolution::Resolved(files) if files.contains(&ProjectFile::new(&root, "index.ts")))
        );
        let bad_project: Arc<dyn Project> = Arc::new(
            FileSetProject::from_listing(
                &root,
                [PathBuf::from("app.ts")],
                vec![omission("hidden", Reason::NotSelected)],
            )
            .with_listing_certified(true)
            .with_project_build(Arc::new(FilesystemProject::new(&root).unwrap()))
            .with_live_sources_subset(),
        );
        let bad = crate::TypescriptAnalyzer::new(Arc::clone(&bad_project));
        assert_eq!(
            lookup_listing_path(
                bad.generation_membership().as_ref(),
                &root,
                Path::new("app.ts")
            ),
            Kind::Indeterminate
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21621: unretainable resolution inputs must build once and use listing authority"
    )]
    fn unavailable_fold_reuses_listing_without_rebuilding() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, FilesystemProject, Project, WorkspaceFileOmission,
            WorkspaceFileOmissionReason,
        };
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind as Kind;
        use std::path::PathBuf;
        let (_dir, root) = canonical_tempdir();
        std::fs::write(root.join("app.js"), "import './missing';").unwrap();
        std::fs::write(root.join(".gitignore"), "generated/\n").unwrap();
        std::fs::create_dir(root.join("generated")).unwrap();
        std::fs::write(root.join("generated/x.ts"), "export const hidden = 1;").unwrap();
        let project: Arc<dyn Project> = Arc::new(
            FileSetProject::from_listing(
                &root,
                [PathBuf::from("app.js")],
                vec![WorkspaceFileOmission {
                    path: PathBuf::from("hidden"),
                    reason: WorkspaceFileOmissionReason::WalkError,
                    link_target: None,
                    bounded: None,
                    directory_entries: None,
                }],
            )
            .with_listing_certified(true)
            .with_project_build(Arc::new(FilesystemProject::new(&root).unwrap()))
            .with_live_sources_subset(),
        );
        let analyzer = crate::JavascriptAnalyzer::new(Arc::clone(&project));
        let budget = RetentionBudget::for_test_capacity(1);
        let membership = analyzer.generation_membership();
        assert_eq!(
            lookup_listing_path(
                membership.as_ref(),
                &root,
                std::path::Path::new("hidden/target.js")
            ),
            Kind::Indeterminate
        );
        let omitted_resolver = super::super::providers::alias_resolver(
            &analyzer.inner,
            Arc::clone(&analyzer.memo_caches),
        );
        assert_eq!(
            brokk_bifrost_js_ts::imports::resolve_js_ts_binder_module(
                project.as_ref(),
                &ProjectFile::new(&root, "app.js"),
                "./hidden/target.js",
                brokk_bifrost_core::analyzer::model::Language::JavaScript,
                Some(&omitted_resolver)
            ),
            brokk_bifrost_js_ts::imports::JsTsModuleResolution::InventoryUnavailable
        );
        let normal: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let normal_analyzer = crate::JavascriptAnalyzer::new(Arc::clone(&normal));
        let normal_cache = Arc::new(JsTsMemoCaches::new(1, &budget));
        let resolver = super::super::providers::alias_resolver(
            &normal_analyzer.inner,
            Arc::clone(&normal_cache),
        );
        for specifier in ["./generated/x", "./missing", "./other"] {
            let result = brokk_bifrost_js_ts::imports::resolve_js_ts_binder_module(
                normal.as_ref(),
                &ProjectFile::new(&root, "app.js"),
                specifier,
                brokk_bifrost_core::analyzer::model::Language::JavaScript,
                Some(&resolver),
            );
            assert_eq!(
                result,
                brokk_bifrost_js_ts::imports::JsTsModuleResolution::Unresolved,
                "{specifier}"
            );
        }
        assert_eq!(
            normal_cache
                .resolution_inputs_builds
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        assert!(
            normal_cache
                .resolution_inputs_digest(&normal_analyzer, normal.as_ref())
                .is_some()
        );
        assert_eq!(
            normal_cache
                .resolution_inputs_builds
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        assert_eq!(
            lookup_listing_path(
                normal_analyzer.generation_membership().as_ref(),
                &root,
                std::path::Path::new("generated/x.ts")
            ),
            Kind::Absent
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21950: scoped JS identity must distinguish its selected domain and reject real omissions"
    )]
    fn scoped_identity_distinguishes_selection_and_real_omissions() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, FilesystemProject, Project, WorkspaceFileOmission,
            WorkspaceFileOmissionReason,
        };
        use std::{path::PathBuf, sync::Arc};

        fn omission(path: &str, reason: WorkspaceFileOmissionReason) -> WorkspaceFileOmission {
            WorkspaceFileOmission {
                path: PathBuf::from(path),
                reason,
                link_target: None,
                bounded: None,
                directory_entries: None,
            }
        }
        fn scoped(
            root: &std::path::Path,
            files: &[&str],
            extra: Vec<WorkspaceFileOmission>,
        ) -> Option<JsTsResolutionInputs> {
            let delegate = Arc::new(FilesystemProject::new(root).unwrap());
            let mut omissions = vec![omission("", WorkspaceFileOmissionReason::NotSelected)];
            omissions.extend(extra);
            let project: Arc<dyn Project> = Arc::new(
                FileSetProject::from_listing(root, files.iter().map(PathBuf::from), omissions)
                    .with_project_build(delegate)
                    .with_live_sources_subset(),
            );
            let analyzer = crate::JavascriptAnalyzer::new(Arc::clone(&project));
            resolution_inputs(&analyzer, project.as_ref())
        }
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        for root in [first.path(), second.path()] {
            std::fs::write(root.join("a.js"), "export function a() {}\n").unwrap();
            std::fs::write(root.join("b.js"), "export function b() {}\n").unwrap();
            std::fs::write(root.join("README.txt"), "asset\n").unwrap();
            std::fs::write(root.join("helper.py"), "value = 1\n").unwrap();
        }
        let a = scoped(first.path(), &["a.js"], vec![]).expect("scoped identity");
        let same = scoped(second.path(), &["a.js"], vec![]).expect("scoped identity");
        let both = scoped(first.path(), &["a.js", "b.js"], vec![]).expect("scoped identity");
        assert_eq!(a.digest, same.digest);
        assert_ne!(a.digest, both.digest);
        let asset = scoped(first.path(), &["a.js", "README.txt"], vec![]).unwrap();
        let python = scoped(first.path(), &["a.js", "helper.py"], vec![]).unwrap();
        assert_ne!(a.digest, asset.digest);
        assert_ne!(a.digest, python.digest);
        assert_ne!(asset.digest, python.digest);
        assert_eq!(
            asset.digest,
            scoped(second.path(), &["a.js", "README.txt"], vec![])
                .unwrap()
                .digest
        );
        assert_eq!(
            python.digest,
            scoped(second.path(), &["a.js", "helper.py"], vec![])
                .unwrap()
                .digest
        );
        assert!(
            scoped(
                first.path(),
                &["a.js"],
                vec![omission("hidden", WorkspaceFileOmissionReason::WalkError)]
            )
            .is_none()
        );
        let full_project: Arc<dyn Project> =
            Arc::new(FilesystemProject::new(first.path()).unwrap());
        let full_analyzer = crate::JavascriptAnalyzer::new(Arc::clone(&full_project));
        let full = resolution_inputs(&full_analyzer, full_project.as_ref()).expect("full identity");
        assert_ne!(both.digest, full.digest);
        assert!(
            scoped(
                first.path(),
                &["a.js"],
                vec![omission(
                    "missing",
                    WorkspaceFileOmissionReason::DanglingSymlink
                )]
            )
            .is_none()
        );
        std::fs::write(first.path().join("package.json"), "{\"name\":\"first\"}").unwrap();
        let with_manifest =
            scoped(first.path(), &["a.js", "package.json"], vec![]).expect("manifest identity");
        std::fs::write(first.path().join("package.json"), "{\"name\":\"second\"}").unwrap();
        let changed_manifest = scoped(first.path(), &["a.js", "package.json"], vec![])
            .expect("changed manifest identity");
        assert_ne!(with_manifest.digest, changed_manifest.digest);
        std::fs::write(
            first.path().join("tsconfig.json"),
            " ".repeat(1024 * 1024 + 1),
        )
        .unwrap();
        assert!(scoped(first.path(), &["a.js", "tsconfig.json"], vec![]).is_none());
    }

    #[test]
    fn source_cache_eviction_keeps_live_value_charged() {
        let budget = RetentionBudget::for_tests();
        let cache = BudgetedKeyedCache::with_entry_cap(
            &budget,
            "jsts.test.live",
            Some(1),
            |_| 0,
            |value: &Vec<u8>| value.capacity() + 128,
        );
        let baseline = budget.accounted_bytes();
        let view = cache.clone();
        let first = view.insert(1_u8, vec![3; 4096]);
        cache.insert(2_u8, vec![4; 4096]);
        view.invalidate_all();
        drop(view);
        assert_eq!(first[0], 3);
        assert!(budget.accounted_bytes() > baseline);
        drop(first);
        drop(cache);
        assert_eq!(budget.accounted_bytes(), baseline);
    }
    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21975: unlisted walk links require unrelated paths and recorded targets"
    )]
    fn walk_symlink_requires_safe_disposition() {
        use brokk_bifrost_core::analyzer::project::{
            FilesystemProject, Project, WorkspaceFileListingCache,
        };
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("main.js"), "export const x = 1;\n").unwrap();
        std::fs::write(root.path().join("target.md"), "same\n").unwrap();
        symlink("target.md", root.path().join("alias.md")).unwrap();
        let identity = || {
            let cache = Arc::new(WorkspaceFileListingCache::new(root.path().to_path_buf()));
            let project: Arc<dyn Project> =
                Arc::new(FilesystemProject::with_cached_listing(root.path(), cache).unwrap());
            let analyzer = crate::JavascriptAnalyzer::new(Arc::clone(&project));
            resolution_inputs(&analyzer, project.as_ref()).is_some()
        };
        assert!(identity(), "unrelated walk file link is admitted");
        std::fs::write(
            root.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"alias/*":["alias*"]}}}"#,
        )
        .unwrap();
        assert!(!identity(), "unlisted link intersects wildcard");
        std::fs::write(
            root.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"alias":["alias.md"]}}}"#,
        )
        .unwrap();
        assert!(!identity(), "unlisted link is a literal target");
        std::fs::remove_file(root.path().join("tsconfig.json")).unwrap();
        std::fs::remove_file(root.path().join("alias.md")).unwrap();
        symlink(root.path().join("target.md"), root.path().join("alias.md")).unwrap();
        assert!(
            !identity(),
            "absolute link lacks workspace-relative target evidence"
        );
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21975: unrelated symlink omissions must retain attested JS identities"
    )]
    fn omission_attestation_rejects_reentry_and_tracks_raw_evidence() {
        use brokk_bifrost_core::analyzer::project::{FilesystemProject, Project};
        use std::os::unix::fs::symlink;
        use std::sync::Arc;
        let outside = tempfile::tempdir().unwrap();
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let roots = [first.path(), second.path()];
        for root in roots {
            std::fs::write(root.join("main.js"), "export function f() { return 1; }\n").unwrap();
            std::fs::write(root.join("AGENTS.md"), "same\n").unwrap();
            std::fs::write(root.join("OTHER.md"), "same\n").unwrap();
            std::fs::write(root.join("CLAUDE.md"), "same\n").unwrap();
            let repo = git2::Repository::init(root).unwrap();
            let mut index = repo.index().unwrap();
            for file in ["main.js", "AGENTS.md", "OTHER.md", "CLAUDE.md"] {
                index.add_path(std::path::Path::new(file)).unwrap();
            }
            index.write().unwrap();
        }
        let digest = |root: &std::path::Path| {
            let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root).unwrap());
            let analyzer = crate::JavascriptAnalyzer::new(Arc::clone(&project));
            resolution_inputs(&analyzer, project.as_ref()).map(|inputs| inputs.digest)
        };
        let clean = digest(first.path()).expect("clean identity");
        for root in roots {
            std::fs::remove_file(root.join("CLAUDE.md")).unwrap();
            symlink("AGENTS.md", root.join("CLAUDE.md")).unwrap();
            symlink(outside.path(), root.join("external")).unwrap();
            symlink(outside.path().join("missing"), root.join("dangling")).unwrap();
            let repo = git2::Repository::open(root).unwrap();
            let mut index = repo.index().unwrap();
            for file in ["CLAUDE.md", "external", "dangling"] {
                index.add_path(std::path::Path::new(file)).unwrap();
            }
            index.write().unwrap();
        }
        let with_links = digest(first.path()).expect("unrelated links are attested");
        assert_ne!(clean, with_links);
        assert_eq!(Some(with_links), digest(second.path()));
        assert_eq!(Some(with_links), digest(first.path()));
        std::fs::remove_file(first.path().join("CLAUDE.md")).unwrap();
        symlink("OTHER.md", first.path().join("CLAUDE.md")).unwrap();
        assert_ne!(
            Some(with_links),
            digest(first.path()),
            "retargeting changes raw evidence"
        );
        std::fs::remove_file(first.path().join("CLAUDE.md")).unwrap();
        symlink("AGENTS.md", first.path().join("CLAUDE.md")).unwrap();
        std::fs::create_dir(outside.path().join("missing")).unwrap();
        assert_ne!(
            Some(with_links),
            digest(first.path()),
            "a dangling target becoming a directory rekeys"
        );
        std::fs::remove_dir(outside.path().join("missing")).unwrap();
        let project = FilesystemProject::new(first.path()).unwrap();
        assert!(project.proves_closed_refused_prefix(std::path::Path::new("external")));
        assert!(project.proves_closed_refused_prefix(std::path::Path::new("dangling")));
        symlink("..", first.path().join("up")).unwrap();
        let project = FilesystemProject::new(first.path()).unwrap();
        assert!(!project.proves_closed_refused_prefix(std::path::Path::new("up")));
        assert!(
            digest(first.path()).is_none(),
            "relative reentry cannot be certified"
        );
        std::fs::remove_file(first.path().join("up")).unwrap();
        symlink(outside.path().join("missing"), first.path().join("up")).unwrap();
        assert!(
            digest(first.path()).is_some(),
            "absolute external link is closed"
        );
        symlink("main.js", first.path().join("package.json")).unwrap();
        assert!(
            digest(first.path()).is_none(),
            "configuration link is relevant"
        );
        std::fs::remove_file(first.path().join("package.json")).unwrap();
        symlink("main.js", first.path().join("alias.ts")).unwrap();
        assert!(digest(first.path()).is_none(), "module link is relevant");
        std::fs::remove_file(first.path().join("alias.ts")).unwrap();
        std::fs::create_dir(first.path().join("inner")).unwrap();
        symlink("inner", first.path().join("inside-dir")).unwrap();
        assert!(
            digest(first.path()).is_none(),
            "in-tree directory link is open"
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21975: every listing omission reason must be classified fail closed"
    )]
    fn omission_reason_table_and_certification() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, Project, WorkspaceFileOmission, WorkspaceFileOmissionReason as R,
        };
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("main.js"), "export const x = 1;\n").unwrap();
        let inspect = |reason, name: &str, certified| {
            let row = WorkspaceFileOmission {
                path: name.into(),
                reason,
                link_target: None,
                bounded: None,
                directory_entries: None,
            };
            let project: Arc<dyn Project> = Arc::new(
                FileSetProject::from_listing(
                    root.path(),
                    [std::path::PathBuf::from("main.js")],
                    vec![row],
                )
                .with_listing_certified(certified),
            );
            let analyzer = crate::JavascriptAnalyzer::new(Arc::clone(&project));
            resolution_inputs(&analyzer, project.as_ref()).is_some()
        };
        for (reason, path, expected) in [
            (R::Unknown, "missing", false),
            (R::NotSupplied, "missing", true),
            (R::WalkError, "missing", false),
            (R::NonUtf8GitPath, "missing", false),
            (R::Symlink, "missing", false),
            (R::SymlinkToDirectory, "missing", true),
            (R::DanglingSymlink, "missing", true),
            (R::UnreadableSymlink, "missing", false),
            (R::NonRegular, "missing", false),
            (R::SymlinkToNonRegular, "missing", false),
            (R::NonUtf8Name, "missing", false),
            (R::NonUtf8Directory, "missing", false),
            (R::BoundedTree, "missing", false),
            (R::NotSelected, "", true),
        ] {
            assert_eq!(inspect(reason, path, true), expected, "{reason:?}");
        }
        assert!(!inspect(R::NotSelected, "nonroot", true));
        assert!(!inspect(R::DanglingSymlink, "missing", false));
        assert!(!inspect(R::DanglingSymlink, "", true));
        assert!(!inspect(R::NotSupplied, "package.json", true));
        assert!(!inspect(R::NotSupplied, "node_modules/hidden", true));
        assert!(!inspect(R::NotSupplied, &"x".repeat(9 * 1024 * 1024), true));
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21975: selected descendants override an omitted directory prefix"
    )]
    fn selected_descendant_prevents_closed_prefix_proof() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, Project, WorkspaceFileOmission, WorkspaceFileOmissionReason,
        };
        let root = tempfile::tempdir().unwrap();
        let row = WorkspaceFileOmission {
            path: "link".into(),
            reason: WorkspaceFileOmissionReason::SymlinkToDirectory,
            link_target: None,
            bounded: None,
            directory_entries: None,
        };
        let hidden = FileSetProject::from_listing(
            root.path(),
            [std::path::PathBuf::from("main.js")],
            vec![row.clone()],
        );
        assert!(hidden.proves_closed_refused_prefix(std::path::Path::new("link")));
        let selected = FileSetProject::from_listing(
            root.path(),
            [
                std::path::PathBuf::from("main.js"),
                std::path::PathBuf::from("link/member.ts"),
            ],
            vec![row],
        );
        assert!(!selected.proves_closed_refused_prefix(std::path::Path::new("link")));
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21975: wildcard prefixes cannot attest omitted candidate paths"
    )]
    fn omission_wildcard_prefix_intersections_fail_closed() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, Project, WorkspaceFileOmission, WorkspaceFileOmissionReason,
        };
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("main.js"), "export const x = 1;\n").unwrap();
        for target in ["*", "src/*", "hidden/sub/*"] {
            let config = format!(r#"{{"compilerOptions":{{"paths":{{"alias/*":["{target}"]}}}}}}"#);
            std::fs::write(root.path().join("tsconfig.json"), config).unwrap();
            let inspect = |omissions| {
                let project: Arc<dyn Project> = Arc::new(
                    FileSetProject::from_listing(
                        root.path(),
                        [
                            std::path::PathBuf::from("main.js"),
                            std::path::PathBuf::from("tsconfig.json"),
                        ],
                        omissions,
                    )
                    .with_listing_certified(true),
                );
                let analyzer = crate::JavascriptAnalyzer::new(Arc::clone(&project));
                resolution_inputs(&analyzer, project.as_ref()).is_some()
            };
            assert!(
                inspect(vec![]),
                "control proves the configuration was accepted: {target}"
            );
            let row = WorkspaceFileOmission {
                path: "src/hidden".into(),
                reason: WorkspaceFileOmissionReason::DanglingSymlink,
                link_target: None,
                bounded: None,
                directory_entries: None,
            };
            if target != "hidden/sub/*" {
                assert!(!inspect(vec![row]), "omitted wildcard candidate: {target}");
            }
            if target == "hidden/sub/*" {
                let row = WorkspaceFileOmission {
                    path: "hidden".into(),
                    reason: WorkspaceFileOmissionReason::DanglingSymlink,
                    link_target: None,
                    bounded: None,
                    directory_entries: None,
                };
                assert!(!inspect(vec![row]), "omitted ancestor of nested wildcard");
            }
            if target == "src/*" {
                let row = WorkspaceFileOmission {
                    path: "src".into(),
                    reason: WorkspaceFileOmissionReason::DanglingSymlink,
                    link_target: None,
                    bounded: None,
                    directory_entries: None,
                };
                assert!(!inspect(vec![row]), "omitted ancestor of wildcard prefix");
            }
        }
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21975: prefix-free wildcard search preserves all prefix matches"
    )]
    fn prefix_matcher_agrees_with_naive_search() {
        use std::path::Path;
        for raw in [
            vec![],
            vec!["", "a"],
            vec!["a", "ab", "ac", "b"],
            vec!["src/pre", "src/other", "z"],
            vec!["\u{f1}", "\u{f1}and", "\u{6771}\u{4eac}"],
        ] {
            let matcher = prefix_matcher(raw.iter().map(|s| s.to_string()).collect());
            for name in [
                "",
                "a",
                "ab",
                "ac",
                "ad",
                "b",
                "src/prefix.md",
                "src/other/x",
                "src/p",
                "\u{f1}and\u{fa}",
                "\u{6771}\u{4eac}/x",
                "z",
            ] {
                assert_eq!(
                    matches_prefix(&matcher, Path::new(name)),
                    raw.iter().any(|p| name.starts_with(p)),
                    "{raw:?} {name}"
                );
            }
        }
        assert_eq!(
            &*prefix_matcher(vec!["a".into(), "ab".into(), "ac".into()]),
            &["a"]
        );
        assert_eq!(&*prefix_matcher(vec!["".into(), "a".into()]), &[""]);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21975: normalized and long omitted paths respect wildcard boundaries"
    )]
    fn wildcard_omissions_normalize_and_scale() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, Project, WorkspaceFileOmission, WorkspaceFileOmissionReason as R,
        };
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("main.js"), "export const x = 1;\n").unwrap();
        std::fs::write(
            root.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"alias/*":["pkg/src/*"]}}}"#,
        )
        .unwrap();
        let inspect = |name: String| {
            let row = WorkspaceFileOmission {
                path: name.into(),
                reason: R::DanglingSymlink,
                link_target: None,
                bounded: None,
                directory_entries: None,
            };
            let project: Arc<dyn Project> = Arc::new(
                FileSetProject::from_listing(
                    root.path(),
                    [
                        std::path::PathBuf::from("main.js"),
                        std::path::PathBuf::from("tsconfig.json"),
                    ],
                    vec![row],
                )
                .with_listing_certified(true),
            );
            let analyzer = crate::JavascriptAnalyzer::new(Arc::clone(&project));
            resolution_inputs(&analyzer, project.as_ref()).is_some()
        };
        assert!(!inspect("pkg//src/hidden".into()));
        assert!(!inspect("pkg/./src/hidden".into()));
        let suffix = "a".repeat(1024);
        assert!(inspect(format!("other/{suffix}")));
        assert!(!inspect(format!("pkg/src/{suffix}")));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21975: wildcard paths use platform separators consistently"
    )]
    fn wildcard_prefix_uses_platform_path_components() {
        use std::path::Path;
        let prefix = Path::new("pkg").join("src");
        let strings = prefix_matcher(vec![normalized_prefix_text(&prefix).unwrap().into_owned()]);
        assert!(matches_prefix(&strings, &prefix.join("entry.ts")));
        assert!(!matches_prefix(
            &strings,
            &Path::new("other").join("entry.ts")
        ));
        assert!(prefix.ancestors().any(|path| path == Path::new("pkg")));
        #[cfg(windows)]
        assert!(matches_prefix(&strings, Path::new(r"pkg\src\entry.ts")));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21975: many dangling omissions retain an attested identity"
    )]
    fn many_dangling_omissions_are_attested() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, Project, WorkspaceFileOmission, WorkspaceFileOmissionReason as R,
        };
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("main.js"), "export const x = 1;\n").unwrap();
        let rows = (0..2000)
            .map(|i| WorkspaceFileOmission {
                path: format!("unrelated-{i}").into(),
                reason: R::DanglingSymlink,
                link_target: None,
                bounded: None,
                directory_entries: None,
            })
            .collect();
        let project: Arc<dyn Project> = Arc::new(
            FileSetProject::from_listing(root.path(), [std::path::PathBuf::from("main.js")], rows)
                .with_listing_certified(true),
        );
        let analyzer = crate::JavascriptAnalyzer::new(Arc::clone(&project));
        let started = std::time::Instant::now();
        assert!(resolution_inputs(&analyzer, project.as_ref()).is_some());
        eprintln!("2000 omissions: {:?}", started.elapsed());
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21975: unrelated non-regular entries must be observed without opening them"
    )]
    fn non_regular_omission_is_bound_to_other_observation() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_core::analyzer::project::{
            FilesystemProject, Project, WorkspaceFileOmissionReason,
        };
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("main.js"), "export const x = 1;\n").unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(root.path().join("socket")).unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let analyzer = crate::JavascriptAnalyzer::new(Arc::clone(&project));
        assert!(
            analyzer
                .generation_membership()
                .listing()
                .unwrap()
                .omissions()
                .iter()
                .any(|row| row.path == std::path::Path::new("socket")
                    && row.reason == WorkspaceFileOmissionReason::NonRegular)
        );
        assert_eq!(
            project.lookup_literal(std::path::Path::new("socket")).1,
            WorkspacePathKind::Other
        );
        assert!(resolution_inputs(&analyzer, project.as_ref()).is_some());
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21975: an omission above a literal configured target cannot certify absence"
    )]
    fn omission_ancestor_of_literal_target_fails_closed() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, Project, WorkspaceFileOmission, WorkspaceFileOmissionReason,
        };
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("main.js"), "export const x = 1;\n").unwrap();
        std::fs::write(
            root.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"alias":["hidden/module"]}}}"#,
        )
        .unwrap();
        let inspect = |name: &str| {
            let row = WorkspaceFileOmission {
                path: name.into(),
                reason: WorkspaceFileOmissionReason::NotSupplied,
                link_target: None,
                bounded: None,
                directory_entries: None,
            };
            let project: Arc<dyn Project> = Arc::new(
                FileSetProject::from_listing(
                    root.path(),
                    [
                        std::path::PathBuf::from("main.js"),
                        std::path::PathBuf::from("tsconfig.json"),
                    ],
                    vec![row],
                )
                .with_listing_certified(true),
            );
            let analyzer = crate::JavascriptAnalyzer::new(Arc::clone(&project));
            resolution_inputs(&analyzer, project.as_ref()).is_some()
        };
        assert!(inspect("unrelated"), "unrelated omission control");
        assert!(!inspect("hidden"), "ancestor of configured target");
        assert!(!inspect("package-lock.json"), "lockfile is relevant");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22125: hosted listing case-fold inputs must enter the resolution digest"
    )]
    fn hosted_case_fold_listing_rekeys_resolution_inputs() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_analysis::revision_input::image::{
            RevisionImageProject, RevisionObjectDatabase,
        };
        use brokk_bifrost_analysis::revision_input::tree_builder::{
            SyntheticTreeBuilder, TreeChange,
        };
        use brokk_bifrost_core::analyzer::project::Project;
        use brokk_bifrost_core::analyzer::tree_identity::{HostExternalContext, TreeScope};
        use std::path::Path;
        let (_dir, root) = canonical_tempdir();
        let objects = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let make_project = |extra: Option<&str>| {
            let mut files = vec![("app.ts", "export const x = 1;")];
            if let Some(path) = extra {
                files.push((path, "asset"));
            }
            let changes: Vec<_> = files
                .into_iter()
                .map(|(path, source)| TreeChange::UpsertBytes {
                    rel_path: path.into(),
                    bytes: source.as_bytes().to_vec(),
                    mode: 0o100644,
                })
                .collect();
            let tree = SyntheticTreeBuilder::build(&objects, None, &changes).unwrap();
            let project: Arc<dyn Project> = Arc::new(
                RevisionImageProject::from_tree(
                    Arc::clone(&objects),
                    tree,
                    root.clone(),
                    TreeScope::Whole,
                    HostExternalContext::default(),
                    Vec::new(),
                    None,
                )
                .unwrap(),
            );
            project
        };
        let inspect = |analyzer: &crate::TypescriptAnalyzer| {
            let project = analyzer.inner.shared_project();
            let project = project.as_ref();
            let digest = resolution_inputs(analyzer, project).unwrap().digest;
            let membership = analyzer.generation_membership();
            let kind = lookup_listing_path_indexed(
                membership.as_ref(),
                project,
                &analyzer.memo_caches,
                Path::new("NODE_MODULES/Thing.txt"),
            );
            (digest, kind)
        };
        let first = crate::TypescriptAnalyzer::new(make_project(None));
        let absent = inspect(&first);
        let second = crate::TypescriptAnalyzer::new(make_project(Some("node_modules/Thing.txt")));
        let present = inspect(&second);
        let third = crate::TypescriptAnalyzer::new(make_project(Some("node_modules/Other.txt")));
        let renamed = inspect(&third);
        assert_eq!(absent.1, Kind::Absent);
        assert_eq!(present.1, Kind::Indeterminate);
        assert_ne!(absent.0, present.0);
        assert_ne!(present.0, renamed.0);
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22101: portable blockers rekey warm and reopened JS/TS path answers"
    )]
    fn portable_blockers_rekey_warm_and_reopened_paths() {
        use super::super::providers::resolve_js_ts_source;
        use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
        use brokk_bifrost_analysis::analyzer::{
            AnalyzerConfig, ChangedFacts, FactSubject, LookupMemo, LookupQuestion,
            LookupReplayLimits, NoSummaryAnswers, ReadKey, ReadVerdict, WorkspaceFactFamily,
            capture_query_reads,
        };
        use brokk_bifrost_analysis::inline_project::InlineTestProject;
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_js_ts::imports::resolve_js_ts_binder_module;
        let variants = [
            ("assets/caf\u{e9}.txt", "assets/cafe\u{301}.txt"),
            ("assets/LONGFI~1.txt", "assets/LongFilename.txt"),
            ("assets/Foo.txt.", "assets/Foo.txt"),
        ];
        for (actual, query) in variants {
            let project = InlineTestProject::with_language(Language::TypeScript)
                .file("app.ts", "export const app = 1;")
                .file("assets/base.txt", "asset")
                .build();
            let languages = std::collections::BTreeSet::from([Language::TypeScript]);
            let mut workspace = WorkspaceAnalyzer::build_persisted_for_languages(
                project.certified_project_dyn(),
                AnalyzerConfig::default(),
                &languages,
            )
            .unwrap();
            let inspect = |workspace: &WorkspaceAnalyzer| {
                let host =
                    resolve_js_ts_source(workspace.analyzer(), Language::TypeScript).unwrap();
                let digest = resolution_inputs(host.analyzer(), host.project())
                    .unwrap()
                    .digest;
                let kind = lookup_listing_path_indexed(
                    host.analyzer().generation_membership().as_ref(),
                    host.project(),
                    host.memo_caches(),
                    std::path::Path::new(query),
                );
                (digest, kind)
            };
            let initial = inspect(&workspace);
            assert_eq!(initial.1, Kind::Absent);
            let host = resolve_js_ts_source(workspace.analyzer(), Language::TypeScript).unwrap();
            let specifier = format!("./{query}");
            let (_, reads) = capture_query_reads(workspace.analyzer(), || {
                resolve_js_ts_binder_module(
                    host.project(),
                    &project.file("app.ts"),
                    &specifier,
                    Language::TypeScript,
                    Some(host.alias_resolver()),
                )
            });
            let keys = reads.keys();
            assert!(keys.iter().any(|key| matches!(key, ReadKey::Lookup { question: LookupQuestion::WorkspaceFact { family: WorkspaceFactFamily::JsTsModulePaths, subject: FactSubject::FileNamedMember { rel_path, owner, .. }, .. }, .. } if rel_path.as_ref() == query && owner.as_ref() == super::super::workspace_facts::FOLDED_MODULE_PATH_OWNER)), "{query}: {keys:?}");
            std::fs::write(project.root().join(actual), "asset").unwrap();
            let changed = std::collections::BTreeSet::from([project.file(actual)]);
            let updated = workspace.update(&changed);
            let warm = inspect(&updated);
            assert_eq!(warm.1, Kind::Indeterminate, "{query}");
            assert_ne!(initial.0, warm.0);
            let verdict = brokk_bifrost_analysis::analyzer::read_verification::verify_read_set(
                &updated,
                &ChangedFacts::between(&workspace, &updated),
                &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
                &keys,
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            );
            assert_ne!(verdict, ReadVerdict::Unchanged);
            let reopened = WorkspaceAnalyzer::build_persisted_for_languages(
                project.certified_project_dyn(),
                AnalyzerConfig::default(),
                &languages,
            )
            .unwrap();
            let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
            assert_eq!(warm, inspect(&reopened));
            assert_eq!(warm, inspect(&fresh));
            let renamed_path = "assets/renamed.txt";
            std::fs::rename(
                project.root().join(actual),
                project.root().join(renamed_path),
            )
            .unwrap();
            let renamed_changes = std::collections::BTreeSet::from([
                project.file(actual),
                project.file(renamed_path),
            ]);
            let renamed = updated.update(&renamed_changes);
            let renamed_answer = inspect(&renamed);
            assert_eq!(renamed_answer.1, Kind::Absent);
            assert_ne!(warm.0, renamed_answer.0);
            let reopened = WorkspaceAnalyzer::build_persisted_for_languages(
                project.certified_project_dyn(),
                AnalyzerConfig::default(),
                &languages,
            )
            .unwrap();
            assert_eq!(renamed_answer, inspect(&reopened));
            std::fs::remove_file(project.root().join(renamed_path)).unwrap();
            workspace = renamed.update(&std::collections::BTreeSet::from([
                project.file(renamed_path)
            ]));
            assert_eq!(initial, inspect(&workspace));
            let reopened = WorkspaceAnalyzer::build_persisted_for_languages(
                project.certified_project_dyn(),
                AnalyzerConfig::default(),
                &languages,
            )
            .unwrap();
            assert_eq!(initial, inspect(&reopened));
        }
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22125: refused configured targets must bind ancestor blocker kinds"
    )]
    fn configured_refusal_tracks_ancestor_blocker() {
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_core::analyzer::project::{FilesystemProject, Project};
        use brokk_bifrost_js_ts::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        use std::path::Path;
        let (_dir, root) = canonical_tempdir();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.join("generated")).unwrap();
        std::fs::create_dir(root.join("fallback")).unwrap();
        for (path, source) in [
            (".gitignore", "generated/\n"),
            ("app.ts", "import 'alias';"),
            ("fallback/target.ts", "export const x = 1;"),
            (
                "tsconfig.json",
                r#"{"compilerOptions":{"paths":{"alias":["generated/blocked/target.ts","fallback/target.ts"]}}}"#,
            ),
            ("generated/blocked", "blocker"),
        ] {
            std::fs::write(root.join(path), source).unwrap();
        }
        let inspect = |analyzer: &crate::TypescriptAnalyzer| {
            let project = analyzer.inner.shared_project();
            let project = project.as_ref();
            let inputs = resolution_inputs(analyzer, project).unwrap();
            assert!(inputs.matches_path(Path::new("generated/blocked")));
            assert_eq!(
                project
                    .lookup_literal(Path::new("generated/blocked/target.ts"))
                    .1,
                Kind::Refused
            );
            let resolver = super::super::providers::alias_resolver(
                &analyzer.inner,
                Arc::clone(&analyzer.memo_caches),
            );
            let result = resolve_js_ts_binder_module(
                project,
                &ProjectFile::new(&root, "app.ts"),
                "alias",
                Language::TypeScript,
                Some(&resolver),
            );
            (inputs.digest, result)
        };
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let analyzer = crate::TypescriptAnalyzer::new(project);
        let fresh =
            || crate::TypescriptAnalyzer::new(Arc::new(FilesystemProject::new(&root).unwrap()));
        let first = inspect(&analyzer);
        assert!(
            matches!(first.1, JsTsModuleResolution::Resolved(ref files) if files.contains(&ProjectFile::new(&root, "fallback/target.ts")))
        );
        std::fs::remove_file(root.join("generated/blocked")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("generated/blocked")).unwrap();
        let updated = analyzer.update_all_with_progress(None);
        let second = inspect(&updated);
        assert_eq!(second, inspect(&fresh()));
        assert_eq!(second.1, JsTsModuleResolution::InventoryUnavailable);
        assert_ne!(first.0, second.0);
        std::fs::remove_file(root.join("generated/blocked")).unwrap();
        std::fs::write(root.join("generated/blocked"), "blocker").unwrap();
        let restored = updated.update_all_with_progress(None);
        assert_eq!(first, inspect(&restored));
        assert_eq!(first, inspect(&fresh()));
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21975: non-UTF-8 omission paths cannot certify disjointness"
    )]
    fn non_utf8_omission_path_fails_closed() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, Project, WorkspaceFileOmission, WorkspaceFileOmissionReason,
        };
        use std::os::unix::ffi::OsStringExt;
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("main.js"), "export const x = 1;\n").unwrap();
        let row = WorkspaceFileOmission {
            path: std::ffi::OsString::from_vec(vec![b'x', 0xff]).into(),
            reason: WorkspaceFileOmissionReason::NotSupplied,
            link_target: None,
            bounded: None,
            directory_entries: None,
        };
        let project: Arc<dyn Project> = Arc::new(
            FileSetProject::from_listing(
                root.path(),
                [std::path::PathBuf::from("main.js")],
                vec![row],
            )
            .with_listing_certified(true),
        );
        let analyzer = crate::JavascriptAnalyzer::new(Arc::clone(&project));
        assert!(resolution_inputs(&analyzer, project.as_ref()).is_none());
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21975: scoped selections with real omissions require listing certification"
    )]
    fn scoped_selection_with_real_omission_requires_certification() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, Project, WorkspaceFileOmission, WorkspaceFileOmissionReason as R,
        };
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("main.js"), "export const x = 1;\n").unwrap();
        let inspect = |certified| {
            let row = |path: &str, reason| WorkspaceFileOmission {
                path: path.into(),
                reason,
                link_target: None,
                bounded: None,
                directory_entries: None,
            };
            let project: Arc<dyn Project> = Arc::new(
                FileSetProject::from_listing(
                    root.path(),
                    [std::path::PathBuf::from("main.js")],
                    vec![
                        row("", R::NotSelected),
                        row("unrelated", R::DanglingSymlink),
                    ],
                )
                .with_listing_certified(certified),
            );
            let analyzer = crate::JavascriptAnalyzer::new(Arc::clone(&project));
            resolution_inputs(&analyzer, project.as_ref()).is_some()
        };
        assert!(inspect(true), "certified selected listing is reusable");
        assert!(!inspect(false), "uncertified real omission stays open");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21621: certification must partition JS resolution identities"
    )]
    fn omission_certification_changes_resolution_and_workspace_identities() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_core::analyzer::project::{FileSetProject, Project};
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        for root in [first.path(), second.path()] {
            std::fs::write(root.join("app.js"), "import './message.txt';\n").unwrap();
            std::fs::write(root.join("Message.txt"), "asset\n").unwrap();
        }
        let inspect = |root: &std::path::Path, certified| {
            let project: Arc<dyn Project> = Arc::new(
                FileSetProject::from_listing(root, ["app.js".into(), "Message.txt".into()], vec![])
                    .with_listing_certified(certified),
            );
            let analyzer = crate::JavascriptAnalyzer::new(Arc::clone(&project));
            (
                resolution_inputs(&analyzer, project.as_ref())
                    .unwrap()
                    .digest,
                analyzer
                    .workspace_content_identity()
                    .expect("workspace identity"),
            )
        };
        let certified = inspect(first.path(), true);
        let uncertified = inspect(first.path(), false);
        assert_ne!(certified.0, uncertified.0);
        assert_ne!(certified.1, uncertified.1);
        assert_eq!(certified, inspect(second.path(), true));
        assert_eq!(uncertified, inspect(second.path(), false));
    }
}
