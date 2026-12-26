//! The `LanguageAdapter` forwarding shell for Rust.
//!
//! Every answer below comes from [`brokk_bifrost_rust`]; this file exists only
//! because `LanguageAdapter` and `ParsedFile` are analysis-owned types the Rust
//! crate cannot name.

use brokk_bifrost_analysis::analyzer::cognitive_complexity;
use brokk_bifrost_core::retention_budget::RetentionBudget;
use brokk_bifrost_rust::crate_naming::RustCrateNamingCaches;
use brokk_bifrost_rust::lexical_scope::RustLexicalCaches;
use std::sync::Arc;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter;

use brokk_bifrost_core::analyzer::model::PackageAnchor;

use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_rust::adapter::{RUST_COGNITIVE_CONFIG, RUST_FILE_EXTENSION};
use brokk_bifrost_rust::declarations::{
    parse_rust_file_with, rust_file_package_fq_with, rust_package_name_with,
    rust_semantic_package_fq,
};
use brokk_bifrost_rust::queries::RUST_QUERY_DIRECTORY;
use brokk_bifrost_rust::test_detection::rust_source_contains_tests;
use tree_sitter::Tree;

/// Rust persists every unit's package prefix as an anchor plus a
/// content-stable tail, so `code_units.content_qualifier` is always empty for
/// this language. The SQL package prefilters that read that column
/// (`persisted_package_exists`, `forward_fqn_prefix_exists` in
/// `tree_sitter_analyzer.rs`) therefore cannot see any Rust row and would
/// report a false negative if one were ever asked about a Rust package. No
/// Rust caller reaches them today; a future one must resolve the anchor
/// instead of matching persisted text.
#[derive(Clone)]
#[doc(hidden)]
pub struct RustAdapter {
    project: Option<Arc<dyn brokk_bifrost_core::analyzer::project::Project>>,
    pub(crate) naming: Arc<RustCrateNamingCaches>,
    pub(crate) lexical: Arc<RustLexicalCaches>,
}

impl std::fmt::Debug for RustAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RustAdapter").finish_non_exhaustive()
    }
}

use brokk_bifrost_analysis::analyzer::store::{StoreError, WithheldDeclarationIdentity};
use brokk_bifrost_core::analyzer::fq_name::FqName;
use brokk_bifrost_core::analyzer::pinned_reads::PinnedSelectionReads;
use brokk_bifrost_rust::crate_naming::{
    RustManifestBlock, rust_manifest_blocker_with, rust_package_using,
};

fn blocked_manifest(path: std::path::PathBuf) -> WithheldDeclarationIdentity {
    WithheldDeclarationIdentity {
        input_path: Some(brokk_bifrost_core::path_utils::workspace_relative_slash_path(&path)),
        detail: None,
    }
}

fn unresolved_manifest(path: std::path::PathBuf) -> StoreError {
    StoreError::unresolved_anchor(format!("Rust manifest unavailable: {}", path.display()))
}

fn manifest_block_error(block: RustManifestBlock) -> StoreError {
    match block {
        RustManifestBlock::Unavailable(path) => unresolved_manifest(path),
        RustManifestBlock::Failed(error) => error,
    }
}

impl RustAdapter {
    fn held_package(
        &self,
        conn: &dyn PinnedSelectionReads,
        anchor: PackageAnchor,
        file: &ProjectFile,
    ) -> Result<FqName, StoreError> {
        let Some(project) = &self.project else {
            if let Some(block) = rust_manifest_blocker_with(&self.naming, file) {
                return Err(manifest_block_error(block));
            }
            use brokk_bifrost_analysis::analyzer::store::StoreLanguageAdapter;
            return Ok(self
                .resolve_package_anchor(anchor, "", file)
                .expect("Rust anchor"));
        };
        rust_package_using(&self.naming, file, anchor, &|path| {
            project.selected_configuration_bytes_with_conn(conn, path.rel_path())
        })
        .map_err(manifest_block_error)
    }

    pub fn new(naming: Arc<RustCrateNamingCaches>, lexical: Arc<RustLexicalCaches>) -> Self {
        Self {
            naming,
            lexical,
            project: None,
        }
    }

    /// An adapter with no owner to charge, for parsing outside any analyzer.
    /// Its caches admit nothing, so each call computes and drops its own
    /// values.
    pub fn ownerless() -> Self {
        let budget = RetentionBudget::retain_nothing();
        Self::new(
            Arc::new(RustCrateNamingCaches::new(&budget)),
            Arc::new(RustLexicalCaches::new(&budget)),
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn for_tests() -> Self {
        let budget = RetentionBudget::for_tests();
        Self::new(
            Arc::new(RustCrateNamingCaches::new(&budget)),
            RustLexicalCaches::shared_for_budget(&budget),
        )
    }

    pub fn lexical_caches(&self) -> &RustLexicalCaches {
        &self.lexical
    }
}

static RUST_SEMANTIC_LOWERER: crate::analyzer::rust::semantic::RustSemanticLowerer =
    crate::analyzer::rust::semantic::RustSemanticLowerer;

pub(super) struct SelectedManifestSource(
    pub Arc<dyn brokk_bifrost_core::analyzer::project::Project>,
);
struct SelectedManifestView<'a>(
    Box<dyn brokk_bifrost_core::analyzer::project::SelectedConfigurationView + 'a>,
);
impl brokk_bifrost_rust::crate_naming::RustManifestSource for SelectedManifestView<'_> {
    fn observed_unavailable(&self) -> bool {
        self.0.observed_unavailable()
    }
    fn lists_path(&self, file: &ProjectFile) -> bool {
        self.0.lists_path(file.rel_path())
    }
    fn bytes(&self, file: &ProjectFile) -> std::io::Result<Option<Vec<u8>>> {
        self.0.bytes(file.rel_path())
    }
}
impl brokk_bifrost_rust::crate_naming::RustManifestSource for SelectedManifestSource {
    fn selected_failure_counter(
        &self,
    ) -> Option<&brokk_bifrost_core::analyzer::configuration::SelectedFailureCounter> {
        self.0.selected_failure_counter()
    }
    fn fill(&self) -> Option<Box<dyn brokk_bifrost_rust::crate_naming::RustManifestSource + '_>> {
        self.0.selected_configuration_view().map(|view| {
            Box::new(SelectedManifestView(view))
                as Box<dyn brokk_bifrost_rust::crate_naming::RustManifestSource>
        })
    }
    fn lists_path(&self, file: &ProjectFile) -> bool {
        self.0.selected_configuration_lists_path(file.rel_path())
    }
    fn retained_bytes(&self) -> usize {
        self.0.selected_configuration_retained_bytes()
    }
    fn bytes(&self, file: &ProjectFile) -> std::io::Result<Option<Vec<u8>>> {
        self.0.selected_configuration_bytes(file.rel_path())
    }
}

impl LanguageAdapter for RustAdapter {
    fn has_structural_item_regions(&self) -> bool {
        true
    }

    fn structural_unread_item_regions(
        &self,
        facts: &brokk_bifrost_core::analyzer::parsed_file::ParsedSourceFacts,
    ) -> Vec<brokk_bifrost_core::analyzer::Range> {
        brokk_bifrost_rust::declarations::rust_structural_unread_item_regions(facts)
    }

    fn stored_structural_unread_item_regions(
        &self,
        store: &brokk_bifrost_analysis::analyzer::store::AnalyzerStore,
        oid: git2::Oid,
        generation: brokk_bifrost_analysis::analyzer::store::GenerationId,
        source: &str,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<
        Option<Vec<brokk_bifrost_core::analyzer::Range>>,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    > {
        let Some(spans) = store.rust_unread_item_macro_spans(oid, generation, keep_going)? else {
            return Ok(None);
        };
        if spans.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let lines = brokk_bifrost_core::text_utils::compute_line_starts(source);
        Ok(Some(
            spans
                .into_iter()
                .map(
                    |(start_byte, end_byte)| brokk_bifrost_core::analyzer::Range {
                        start_byte,
                        end_byte,
                        start_line: brokk_bifrost_core::text_utils::line_column_for_offset(
                            source, &lines, start_byte,
                        )
                        .0,
                        end_line: brokk_bifrost_core::text_utils::line_column_for_offset(
                            source, &lines, end_byte,
                        )
                        .0,
                    },
                )
                .collect(),
        ))
    }

    fn parse_time_semantic_lowerer(
        &self,
    ) -> Option<brokk_bifrost_semantic::analyzer::semantic::service::ParseTimeSemanticLowerer> {
        Some(
            brokk_bifrost_semantic::analyzer::semantic::service::ParseTimeSemanticLowerer::new(
                &RUST_SEMANTIC_LOWERER,
            ),
        )
    }

    fn local_test_evidence_proves_production(&self) -> bool {
        // An external module can be gated by cfg(test) in its declaring parent.
        false
    }

    fn for_project(
        &self,
        project: Arc<dyn brokk_bifrost_core::analyzer::project::Project>,
    ) -> Option<Self> {
        let source = Arc::new(SelectedManifestSource(Arc::clone(&project)));
        Some(Self {
            naming: Arc::new(self.naming.for_source(source)),
            lexical: Arc::clone(&self.lexical),
            project: Some(project),
        })
    }

    fn record_file_identity_inputs(
        &self,
        analyzer: &brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzerCore,
        file: &ProjectFile,
    ) {
        if file
            .rel_path()
            .extension()
            .is_none_or(|extension| extension != "rs")
            || !brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(analyzer)
                .is_capturing()
        {
            return;
        }
        brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::record_identity_walk_inputs(
            analyzer,
            Language::Rust,
            brokk_bifrost_rust::crate_naming::rust_file_identity_inputs_with(&self.naming, file)
                .iter(),
        );
    }

    fn line_data_kinds(&self) -> brokk_bifrost_core::analyzer::tree_walk::LineDataKinds {
        brokk_bifrost_core::analyzer::tree_walk::LineDataKinds {
            literals: &[
                "string_literal",
                "raw_string_literal",
                "integer_literal",
                "float_literal",
                "char_literal",
            ],
            interpolations: &[],
            composites: &[
                ("array_expression", &["[", "]", ",", ";"]),
                ("tuple_expression", &["(", ")", ","]),
                ("unary_expression", &["-"]),
            ],
        }
    }

    fn supports_cross_file_children(&self) -> bool {
        true
    }

    fn cross_file_children(
        &self,
        analyzer: &brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzerCore,
        owner: &brokk_bifrost_core::analyzer::model::CodeUnit,
        limit: usize,
    ) -> Option<brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::CrossFileChildren> {
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::CrossFileChildren;

        if !owner.is_class() {
            return None;
        }
        let Some(read) = analyzer.canonical_source_read(owner.source(), "rust") else {
            return Some(CrossFileChildren {
                children: Vec::new(),
                complete: false,
            });
        };
        use brokk_bifrost_analysis::analyzer::store::declaration_placements::DeclarationPlacementOverlayLookup;

        let placement_overlay = match analyzer.declaration_placement_overlay() {
            DeclarationPlacementOverlayLookup::Clean => None,
            DeclarationPlacementOverlayLookup::Delta(overlay) => Some(overlay),
            DeclarationPlacementOverlayLookup::Unavailable => {
                return Some(CrossFileChildren {
                    children: Vec::new(),
                    complete: false,
                });
            }
        };
        if let Some(overlay) = placement_overlay.as_deref()
            && (overlay.invalidates_file(owner.source().rel_path())
                || overlay.invalidates_topology(owner.rust_placement_crate()))
        {
            return Some(CrossFileChildren {
                children: Vec::new(),
                complete: false,
            });
        }
        // No complete selected derivation adds no members. An impl the selected
        // summaries cannot attribute to the owner (an endpoint left unresolved, or a
        // name form several declarations carry) may hide children: report it as
        // incomplete, never as an empty complete answer.
        Some(
            read.read(
                "reading resolved impl children",
                |store, oid, generation, adapter| {
                    let found = brokk_bifrost_analysis::analyzer::store::AnalyzerStoreRustGoApi::rust_impl_children(
                        store,
                        oid,
                        generation,
                        analyzer.selected_workspace_snapshots().as_ref(),
                        adapter,
                        owner,
                        limit,
                        analyzer.project().root(),
                    )?;
                    for key in found.placement_reads {
                        analyzer.record_read_key(key);
                    }
                    let mut complete = !found.incomplete
                        && !placement_overlay.as_deref().is_some_and(|overlay| {
                            overlay.has_route_additions_or_broad_changes()
                        });
                    let mut children = Vec::with_capacity(found.rows.len());
                    for row in found.rows {
                        let rel_path = row.rel_path.clone();
                        if let Some(overlay) = placement_overlay.as_deref()
                            && (overlay.invalidates_file(std::path::Path::new(&rel_path))
                                || overlay.invalidates_topology(Some(row.impl_crate_key)))
                        {
                            complete = false;
                            continue;
                        }
                        let physical = row.unit?;
                        if let Some(member_read) =
                            analyzer.canonical_source_read(physical.source(), "rust")
                        {
                            member_read.record_read_key();
                        }
                        let Some(Some(placements)) = found.placements_by_path.get(&rel_path) else {
                            complete = false;
                            continue;
                        };
                        let projected = analyzer.analyzer_store().place_rust_declaration(
                            adapter,
                            physical,
                            placements,
                        );
                        let matched: Vec<_> = if projected.len() == 1
                            && projected[0].rust_placement_crate().is_none()
                        {
                            projected
                        } else {
                            projected
                                .into_iter()
                                .filter(|unit| {
                                    unit.rust_placement_crate() == Some(row.impl_crate_key)
                                        && match (
                                            row.impl_owner_module_path.as_deref(),
                                            unit.rust_placement_container(),
                                        ) {
                                            (Some(owner_mod), Some(container)) => {
                                                owner_mod == container
                                                    || owner_mod
                                                        .strip_prefix(container)
                                                        .is_some_and(|rest| rest.starts_with("::"))
                                            }
                                            _ => true,
                                        }
                                })
                                .collect()
                        };
                        if let Ok([unit]) = <[_; 1]>::try_from(matched) {
                            let entry = (unit, row.primary_range);
                            if !children.contains(&entry) {
                                children.push(entry);
                            }
                        } else {
                            complete = false;
                        }
                    }
                    Ok(CrossFileChildren { children, complete })
                },
            )
            .unwrap_or(CrossFileChildren {
                children: Vec::new(),
                complete: false,
            }),
        )
    }

    /// Relative to `brokk-bifrost-rust`'s crate root: the `.scm` assets moved
    /// with the language knowledge and are embedded there.
    fn query_directory(&self) -> &'static str {
        RUST_QUERY_DIRECTORY
    }

    fn file_extension(&self) -> &'static str {
        RUST_FILE_EXTENSION
    }

    fn persisted_content_qualifier_supports_substring_search(&self) -> bool {
        false
    }

    fn has_workspace_package_identity_inputs(&self) -> bool {
        true
    }

    fn workspace_package_identity_input_path(&self, path: &std::path::Path) -> bool {
        crate::analyzer::rust::is_cargo_topology_input(path)
    }

    /// The same parse crate reconciliation reads, minus what no Rust reader
    /// consumes. An input that does not parse has no meaning to compare, so
    /// any edit to it rebuilds.
    fn workspace_package_identity_digest(
        &self,
        file: &ProjectFile,
        source: &[u8],
    ) -> Option<[u8; 32]> {
        if brokk_bifrost_rust::cargo_config::is_cargo_configuration_path(file.rel_path()) {
            brokk_bifrost_rust::cargo_config::RustCargoConfigDocument::from_source_bytes(source)
                .ok()
                .map(|document| document.topology_digest())
        } else {
            brokk_bifrost_rust::cargo_manifest::RustCargoManifestDocument::from_source_bytes(
                source.into(),
            )
            .ok()
            .map(|document| document.topology_digest())
        }
    }

    fn contains_tests(
        &self,
        _file: &ProjectFile,
        source: &str,
        tree: &Tree,
        _parsed: &brokk_bifrost_core::analyzer::parsed_file::ParsedFile,
    ) -> bool {
        rust_source_contains_tests(tree.root_node(), source)
    }

    fn parse_file(
        &self,
        file: &ProjectFile,
        source: &str,
        tree: &Tree,
    ) -> brokk_bifrost_core::analyzer::parsed_file::ParsedFile {
        parse_rust_file_with(&self.naming, file, source, tree)
    }

    fn parse_declaration_projection(
        &self,
        file: &ProjectFile,
        source: &str,
        tree: &Tree,
    ) -> brokk_bifrost_core::analyzer::parsed_file::DeclarationProjection {
        brokk_bifrost_rust::declarations::parse_rust_declaration_projection_with(
            &self.naming,
            file,
            source,
            tree,
        )
    }

    fn parse_file_prepared(
        &self,
        file: &ProjectFile,
        prepared: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
    ) -> (
        brokk_bifrost_core::analyzer::parsed_file::ParsedFile,
        Vec<(
            &'static str,
            brokk_bifrost_core::analyzer::parsed_file::ParsedFile,
        )>,
    ) {
        (
            brokk_bifrost_rust::declarations::parse_rust_file_prepared_with(
                &self.naming,
                &self.lexical,
                file,
                prepared,
            ),
            Vec::new(),
        )
    }

    fn cognitive_complexity_config(&self) -> Option<&'static cognitive_complexity::Config> {
        Some(&RUST_COGNITIVE_CONFIG)
    }
}

impl brokk_bifrost_analysis::analyzer::store::StoreLanguageAdapter for RustAdapter {
    fn source_fact_writer(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::store::SourceFactWriterKind> {
        Some(brokk_bifrost_analysis::analyzer::store::SourceFactWriterKind::Rust)
    }

    fn language(&self) -> Language {
        Language::Rust
    }

    /// `parse_rust_file` fills none of the language-specific families: Rust
    /// relations are crate rows, not supertypes, and the other four belong to
    /// Ruby, Scala, C++ and the materializing languages.
    fn side_fact_families(&self) -> brokk_bifrost_analysis::analyzer::store::SideFactFamilies {
        brokk_bifrost_analysis::analyzer::store::SideFactFamilies::NONE
    }

    fn storage_content_qualifier(
        &self,
        _code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit,
        _content_qualifier: &str,
    ) -> String {
        // Every Rust unit carries an effective package anchor (its own, or this
        // adapter's default), so its package prefix is re-derived from the live
        // path at hydration. Baking the path-derived text into the row would
        // make a content-addressed blob unusable at a second mount point. A
        // unit that falls back to a fully persisted name needs no qualifier
        // either: mode FULL restores the complete structured name on its own.
        String::new()
    }

    fn storage_file_content_qualifier(&self, _package_name: &str) -> String {
        String::new()
    }

    fn hydrate_content_qualifier(
        &self,
        content_qualifier: &str,
        file: &ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<String> {
        if let Some(block) = rust_manifest_blocker_with(&self.naming, file) {
            return Err(manifest_block_error(block));
        }
        Ok(if content_qualifier.is_empty() {
            rust_package_name_with(&self.naming, file)
        } else {
            content_qualifier.to_string()
        })
    }

    fn tracks_unresolved_anchor_inventory(&self) -> bool {
        true
    }

    fn withheld_declaration_identity(
        &self,
        file: &ProjectFile,
    ) -> Result<Option<WithheldDeclarationIdentity>, StoreError> {
        match rust_manifest_blocker_with(&self.naming, file) {
            Some(RustManifestBlock::Unavailable(path)) => Ok(Some(blocked_manifest(path))),
            Some(RustManifestBlock::Failed(error)) => Err(error),
            None => Ok(None),
        }
    }

    fn hydrate_content_qualifier_with_conn(
        &self,
        conn: &dyn PinnedSelectionReads,
        qualifier: &str,
        file: &ProjectFile,
    ) -> Result<String, StoreError> {
        let package = self.held_package(conn, PackageAnchor::OwnModule { pop: 0 }, file)?;
        Ok(if qualifier.is_empty() {
            package.display(brokk_bifrost_core::analyzer::fq_name::segment_interner())
        } else {
            qualifier.to_owned()
        })
    }

    fn hydrate_package_anchor(
        &self,
        anchor: PackageAnchor,
        qualifier: &str,
        file: &ProjectFile,
    ) -> Result<Option<FqName>, StoreError> {
        if let Some(block) = rust_manifest_blocker_with(&self.naming, file) {
            return Err(manifest_block_error(block));
        }
        Ok(self.resolve_package_anchor(anchor, qualifier, file))
    }

    fn hydrate_package_anchor_with_conn(
        &self,
        conn: &dyn PinnedSelectionReads,
        anchor: PackageAnchor,
        _qualifier: &str,
        file: &ProjectFile,
    ) -> Result<Option<FqName>, StoreError> {
        self.held_package(conn, anchor, file).map(Some)
    }

    fn default_package_anchor(&self) -> Option<PackageAnchor> {
        Some(PackageAnchor::OwnModule { pop: 0 })
    }

    fn resolve_package_anchor(
        &self,
        anchor: PackageAnchor,
        _content_qualifier: &str,
        file: &ProjectFile,
    ) -> Option<brokk_bifrost_core::analyzer::fq_name::FqName> {
        match anchor {
            PackageAnchor::OwnModule { pop } => {
                let package = rust_file_package_fq_with(&self.naming, file);
                let keep = package.len().saturating_sub(usize::from(pop));
                Some(package.prefix(keep))
            }
            // An empty crate root (a crate mounted at the repository root) is a
            // legitimate empty prefix, not an absent one: it is what lets an
            // `impl crate::Type` member persist a package-free tail.
            PackageAnchor::CrateRoot => Some(rust_semantic_package_fq(
                &brokk_bifrost_rust::imports::rust_crate_root_package_with(&self.naming, file),
            )),
        }
    }

    fn declaration_visibility_facts_version(&self) -> Option<i64> {
        Some(brokk_bifrost_core::analyzer::source_facts::SOURCE_DECLARATION_VISIBILITY_VERSION)
    }

    fn produces_canonical_source_facts(&self) -> bool {
        true
    }
}
