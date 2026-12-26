//! Ruby's import surface: the analyzer-bound half.
//!
//! Every decision here is [`brokk_bifrost_ruby::imports`]. What stays is the
//! budgeted memoized state for the autoload and reverse-import indexes,
//! Zeitwerk projections, and per-file imports.
//!

use crate::analyzer::ruby::source_facts::RubySourceFacts;

use crate::analyzer::ruby::*;

use brokk_bifrost_core::analyzer::model::ImportInfo;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_ruby::imports::{
    build_autoload_constant_files, build_zeitwerk_autoload_code_units,
    gemfile_declares_zeitwerk_autoloading, gemfile_lock_declares_zeitwerk_autoloading,
    is_zeitwerk_autoload_file, ruby_effective_imported_code_units, ruby_imported_files_from_infos,
    ruby_required_files, ruby_transitive_referencing_files_of,
};
use brokk_bifrost_ruby::mixins::RubyOwnerRelationFact;
use std::sync::Arc;

#[derive(Default)]
pub(super) struct RubyActiveScanInputs {
    zeitwerk_autoload_files:
        brokk_bifrost_analysis::analyzer::common::ActiveScanSlot<HashSet<ProjectFile>>,
    zeitwerk_consumer_files:
        brokk_bifrost_analysis::analyzer::common::ActiveScanSlot<HashSet<ProjectFile>>,
    zeitwerk_autoload_code_units:
        brokk_bifrost_analysis::analyzer::common::ActiveScanSlot<HashSet<CodeUnit>>,
    pub(super) constants_by_identifier:
        brokk_bifrost_analysis::analyzer::common::ActiveScanSlot<HashMap<String, Vec<CodeUnit>>>,
}

impl RubyAnalyzer {
    pub(super) fn active_scan_inputs(&self) -> Option<Arc<RubyActiveScanInputs>> {
        brokk_bifrost_core::analyzer::carried_context::active_scan_input_bundle(
            self.inner.analyzer_store().retention_budget().owner_id(),
        )
    }

    fn load_authority_files(
        &self,
        reads: &brokk_bifrost_analysis::analyzer::ReadLedger,
    ) -> Arc<[ReadKey]> {
        reads
            .keys()
            .into_iter()
            .filter(|key| match key {
                ReadKey::PathAbsent { .. } => true,
                ReadKey::File { rel_path, .. } => {
                    let file = ProjectFile::new(
                        self.inner.project().root().to_path_buf(),
                        rel_path.as_ref(),
                    );
                    file_language(&file) != Language::Ruby
                }
                _ => false,
            })
            .collect()
    }

    fn canonical_source_files(&self) -> Option<Vec<ProjectFile>> {
        let files = self
            .inner
            .project()
            .all_files_shared()
            .map_err(|error| {
                self.record_query_failure(
                    brokk_bifrost_analysis::analyzer::store::StoreError::new(format!(
                        "reading Ruby source inventory: {error}"
                    )),
                );
            })
            .ok()?;
        Some(
            files
                .iter()
                .filter(|file| file_language(file) == Language::Ruby)
                .cloned()
                .collect(),
        )
    }

    fn zeitwerk_files(&self) -> HashSet<ProjectFile> {
        if !brokk_bifrost_ruby::graph_support::RubySource::has_zeitwerk_autoload_conventions(self) {
            return HashSet::default();
        }
        match self.project().analyzable_files(Language::Ruby) {
            Ok(files) => files.into_iter().collect(),
            Err(error) => {
                self.record_query_failure(
                    brokk_bifrost_analysis::analyzer::store::StoreError::new(format!(
                        "Ruby Zeitwerk inventory IO: {error}"
                    )),
                );
                HashSet::default()
            }
        }
    }

    pub(crate) fn canonical_sources_ready(&self) -> bool {
        self.source_readiness.read(
            &memo_attribution(self),
            |memo| {
                if memo.get().is_some() {
                    return true;
                }
                let Some(files) = self.canonical_source_files() else {
                    return false;
                };
                if !files
                    .iter()
                    .all(|file| self.inner.canonical_ruby_source_facts(file).is_some())
                {
                    return false;
                }
                memo.get_or_init(|| ());
                true
            },
            |_| AuthorityInputs::SourceOf(&[Language::Ruby]),
        )
    }

    /// Project files this file pulls in via supported Ruby require forms.
    pub(crate) fn required_files(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Vec<ProjectFile> {
        ruby_required_files(self, token, file)
    }

    pub(crate) fn zeitwerk_autoload_files(
        &self,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<ProjectFile>>> {
        self.observe_authority_inputs();
        let active = self.active_scan_inputs();
        self.zeitwerk_autoload_files.read(
            &memo_attribution(self),
            |memo| {
                brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell_in_active_scan(
                    self,
                    memo,
                    active
                        .as_ref()
                        .map(|bundle| &bundle.zeitwerk_autoload_files),
                    || {
                        self.zeitwerk_files()
                            .into_iter()
                            .filter(is_zeitwerk_autoload_file)
                            .collect()
                    },
                )
            },
            |_| self.authority_inputs(),
        )
    }

    pub(crate) fn build_reverse_import_index(
        &self,
        token: QueryToken<'_>,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<ReverseImports>> {
        if !self.canonical_sources_ready() {
            return Arc::new(
                brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                    self.inner.analyzer_store().retention_budget(),
                    HashMap::default(),
                    0,
                ),
            );
        }
        self.observe_authority_inputs();
        self.reverse_import_index
            .read(
                &memo_attribution(self),
                |memo| {
                    let build = |parallel: bool| {
                        let (index, reads) =
                            brokk_bifrost_analysis::analyzer::capture_query_reads(self, || {
                                brokk_bifrost_core::analyzer::capabilities::build_reverse_file_index(
                                    &self.inner.all_files(),
                                    |file| self.required_files(token, file),
                                    parallel,
                                )
                            });
                        let bytes = index
                            .iter()
                            .map(|(file, files)| {
                                brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(
                                    file,
                                ) + brokk_bifrost_core::analyzer::weighted_cache::weight_project_file_set(
                                    file, files,
                                ) as usize
                            })
                            .sum::<usize>()
                            .saturating_add(std::mem::size_of::<ReverseImports>());
                        let value = Arc::new(
                            brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                                self.inner.analyzer_store().retention_budget(),
                                index,
                                bytes,
                            ),
                        );
                        RubyWithAuthorityFiles::new(
                            value,
                            self.load_authority_files(&reads).to_vec(),
                        )
                    };
                    brokk_bifrost_analysis::analyzer::common::complete_budgeted_self_charged_cell_pool(
                        self,
                        memo,
                        || build(true),
                        || build(false),
                    )
                },
                |entry| self.authority_inputs_with(entry.files.as_slice()),
            )
            .value
            .clone()
    }
}

impl ImportAnalysisProvider for RubyAnalyzer {
    fn import_infos_for_files(
        &self,
        files: &[ProjectFile],
    ) -> Option<
        brokk_bifrost_core::hash::HashMap<
            ProjectFile,
            Vec<brokk_bifrost_core::analyzer::model::ImportInfo>,
        >,
    > {
        Some(self.inner.bulk_import_infos(files.iter().cloned()))
    }

    fn file_dependency_facts_for_files(
        &self,
        files: &[ProjectFile],
    ) -> Option<
        brokk_bifrost_core::hash::HashMap<
            ProjectFile,
            brokk_bifrost_core::analyzer::capabilities::FileDependencyFacts,
        >,
    > {
        Some(self.inner.bulk_file_dependency_facts(files.iter().cloned()))
    }

    fn imported_code_units_of(
        &self,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>> {
        {
            if !self.canonical_sources_ready() {
                return Arc::new(
                    brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                        self.imported_code_units.budget(),
                        HashSet::default(),
                        std::mem::size_of::<HashSet<CodeUnit>>(),
                    ),
                );
            }
            let value = self
                    .imported_code_units
                    .read(&memo_attribution(self), |cache, capture| {
                        Ok::<_, std::convert::Infallible>(brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache::get_entry(cache, file).unwrap_or_else(|| {
                            let cache_fill =
                                brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(self);
                            let entry = capture.build_weighted(|| {
                                let value = {
                                    let scope = AnalyzerQueryScope::new(self);
                                    let token = scope.token();

                                    {
                                        let units = ruby_effective_imported_code_units(self, token, file);
                                        let bytes = brokk_bifrost_core::analyzer::weighted_cache::weight_code_unit_set_ref(&units) as usize;
                                        Arc::new(brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(self.imported_code_units.budget(), units, bytes))
                                    }
                                };
                                let bytes = brokk_bifrost_core::analyzer::weighted_cache::weight_code_unit_set_ref(&value) as usize;
                                (value, bytes)
                            });
                            if cache_fill.is_complete() {
                                self.imported_code_units.retain_entry(cache, file.clone(), entry)
                            } else {
                                Arc::new(entry)
                            }
                        }))
                    })
                    .expect("import memo build is infallible");
            Arc::clone(&value)
        }
    }

    fn referencing_files_of(&self, file: &ProjectFile) -> HashSet<ProjectFile> {
        // Ruby loads admit any project file, so without the sources the
        // importers of every target, Ruby or not, are unknown.
        if !self.canonical_sources_ready() {
            self.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    format!(
                        "Ruby source inventory or facts unavailable for importer lookup: {file:?}"
                    )
                    .into(),
                ),
            );
            return HashSet::default();
        }
        let value = self
            .referencing_files
            .read(&memo_attribution(self), |cache, capture| {
                Ok::<_, std::convert::Infallible>(
                    brokk_bifrost_analysis::analyzer::common::BudgetedReplayingCache::get_entry(
                        cache, file,
                    )
                    .unwrap_or_else(|| {
                        let cache_fill =
                            brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(self);
                        let entry = capture.build_weighted(|| {
                            let value = {
                                let referencing = ruby_transitive_referencing_files_of(self, file);

                                Arc::new(referencing)
                            };
                            let bytes = weight_project_file_set(file, &value) as usize;
                            (value, bytes)
                        });
                        if cache_fill.is_complete() {
                            self.referencing_files
                                .retain_entry(cache, file.clone(), entry)
                        } else {
                            Arc::new(entry)
                        }
                    }),
                )
            })
            .expect("import memo build is infallible");
        (**value).clone()
    }

    fn import_info_of(&self, token: QueryToken<'_>, file: &ProjectFile) -> Vec<ImportInfo> {
        self.import_info_of_checked(token, file).unwrap_or_default()
    }

    fn import_info_of_checked(
        &self,
        _token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Vec<ImportInfo>> {
        self.inner.canonical_ruby_source_facts(file).map(|facts| {
            facts
                .loads
                .into_iter()
                .filter(|load| load.generic)
                .map(|load| load.import)
                .collect()
        })
    }

    fn imported_files_from_infos(
        &self,
        file: &ProjectFile,
        imports: &[ImportInfo],
    ) -> Option<HashSet<ProjectFile>> {
        ruby_imported_files_from_infos(self, file, imports)
    }
}

/// The memoized products Ruby's language logic resolves through.
///
/// Every cell stays on the analyzer because `IAnalyzer::update`/`update_all`
/// rebuild it wholesale through `Self::from_inner`; this impl is the only place
/// the crate can reach them.
impl brokk_bifrost_ruby::graph_support::RubySource for RubyAnalyzer {
    fn retention_budget(&self) -> &brokk_bifrost_core::retention_budget::RetentionBudget {
        self.inner.analyzer_store().retention_budget()
    }
    fn required_file_exists(&self, file: &ProjectFile) -> bool {
        use brokk_bifrost_analysis::analyzer::store::workspace_inputs;
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        let meta = workspace_inputs::metadata_project(self.inner.project(), file.rel_path());
        let (admitted, kind) = meta.lookup_literal(file.rel_path());
        let record_reads = brokk_bifrost_analysis::analyzer::read_attribution_records_reads(|| {
            self.read_ledger_attached()
        });
        match (admitted, kind) {
            (Some(admitted), WorkspacePathKind::File) => {
                if record_reads {
                    match meta.read_file_snapshot(&admitted) {
                        Ok(snapshot) => self.record_read(ReadKey::file(
                            Language::Ruby,
                            brokk_bifrost_core::path_utils::rel_path_string(&admitted),
                            snapshot.oid(),
                            brokk_bifrost_core::gitblob::ParseVariant::Empty,
                        )),
                        Err(error) => {
                            self.record_query_failure(
                                brokk_bifrost_analysis::analyzer::store::StoreError::new(format!(
                                    "reading Ruby load candidate {file:?}: {error}"
                                )),
                            );
                            self.record_unattributed_read();
                        }
                    }
                }
                true
            }
            (_, WorkspacePathKind::Absent | WorkspacePathKind::Directory) => {
                if record_reads {
                    self.record_read(ReadKey::path_absent(
                        Language::Ruby,
                        brokk_bifrost_core::path_utils::rel_path_string(file),
                    ));
                }
                false
            }
            _ => {
                self.record_query_failure(
                    brokk_bifrost_analysis::analyzer::store::StoreError::new(format!(
                        "probing Ruby load candidate {file:?}: {kind:?}"
                    )),
                );
                if record_reads {
                    self.record_unattributed_read();
                }
                false
            }
        }
    }

    fn required_file_candidate(
        &self,
        file: &ProjectFile,
    ) -> brokk_bifrost_ruby::graph_support::RequiredFileCandidate {
        use brokk_bifrost_core::analyzer::project::ProjectPathAbsence;
        use brokk_bifrost_ruby::graph_support::RequiredFileCandidate;
        if self.inner.indexed_blob_oid(file).is_some() {
            if self.required_file_exists(file) {
                return RequiredFileCandidate::Indexed(file.clone());
            }
            self.record_unattributed_read();
            return RequiredFileCandidate::Unavailable(file.clone());
        }
        let project = brokk_bifrost_analysis::analyzer::store::workspace_inputs::metadata_project(
            self.inner.project(),
            file.rel_path(),
        );
        if project.is_pinned_view() {
            let (listed, kind) = project.lookup_literal(file.rel_path());
            if kind == brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::File
                && let Some(listed) = listed
            {
                self.record_unattributed_read();
                return RequiredFileCandidate::UnindexedPresent(listed);
            }
        }
        match project.probe_exact_path_absence(file.rel_path()) {
            ProjectPathAbsence::ProvenAbsent => {
                // The negative is a dependency: adding the target changes what
                // the load resolves to, so a reused result must see it.
                if brokk_bifrost_analysis::analyzer::read_attribution_records_reads(|| {
                    self.read_ledger_attached()
                }) {
                    self.record_read(ReadKey::path_absent(
                        Language::Ruby,
                        brokk_bifrost_core::path_utils::rel_path_string(file),
                    ));
                }
                RequiredFileCandidate::ProvenAbsent
            }
            ProjectPathAbsence::PresentOrUnproven => {
                self.record_unattributed_read();
                RequiredFileCandidate::Unavailable(file.clone())
            }
        }
    }

    fn report_unavailable_load_target(&self, file: &ProjectFile) {
        self.record_query_incomplete(
            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StructureUnavailable(
                file.clone(),
            ),
        );
    }

    fn reports_unindexed_load_target(&self, file: &ProjectFile) -> bool {
        // Membership in this generation's indexed snapshot, never the disk: a
        // scoped session indexes only its selected sources, and a full one
        // leaves out ignored and non-Ruby files.
        if self.inner.indexed_blob_oid(file).is_some() {
            return false;
        }
        self.record_query_incomplete(
            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StructureUnavailable(
                file.clone(),
            ),
        );
        true
    }

    fn all_files(&self) -> Vec<ProjectFile> {
        self.inner.all_files()
    }

    fn source_files(&self) -> Option<Vec<ProjectFile>> {
        self.canonical_source_files()
    }

    fn source_facts(
        &self,
        file: &ProjectFile,
    ) -> Option<brokk_bifrost_core::analyzer::ruby_facts::RubyFileSourceInfo> {
        self.inner.canonical_ruby_source_facts(file)
    }

    fn autoload_constant_files(
        &self,
    ) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<AutoloadConstantFiles>>> {
        self.observe_authority_inputs();
        self.autoload_constant_files
            .read(
                &memo_attribution(self),
                |memo| {
                    let build = || {
                        let (index, reads) =
                            brokk_bifrost_analysis::analyzer::capture_query_reads(self, || {
                                build_autoload_constant_files(self)
                            });
                        let index = index?;
                        let bytes =
                            brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(
                                &index,
                            );
                        let value = Arc::new(
                            brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                                self.inner.analyzer_store().retention_budget(),
                                index,
                                bytes,
                            ),
                        );
                        Some(RubyWithAuthorityFiles::new(
                            value,
                            self.load_authority_files(&reads).to_vec(),
                        ))
                    };
                    brokk_bifrost_analysis::analyzer::common::complete_budgeted_self_charged_cell_pool_while(
                        self,
                        memo,
                        &|| true,
                        build,
                        build,
                    )
                },
                |answer| {
                    self.authority_inputs_with(
                        answer.as_ref().map_or(&[], |entry| entry.files.as_slice()),
                    )
                },
            )
            .map(|entry| Arc::clone(&entry.value))
    }

    fn has_zeitwerk_autoload_conventions(&self) -> bool {
        self.observe_authority_inputs();
        self.zeitwerk_project.read(
            &memo_attribution(self),
            |memo| {
                brokk_bifrost_analysis::analyzer::common::complete_query_cache_cell(
                    self,
                    memo,
                    || {
                        for (path, matches) in [
                            (
                                "Gemfile",
                                gemfile_declares_zeitwerk_autoloading as fn(&str) -> bool,
                            ),
                            (
                                "Gemfile.lock",
                                gemfile_lock_declares_zeitwerk_autoloading as fn(&str) -> bool,
                            ),
                        ] {
                            use brokk_bifrost_analysis::analyzer::store::workspace_inputs;
                            let rel = std::path::Path::new(path);
                            let meta = workspace_inputs::metadata_project(self.project(), rel);
                            let source = workspace_inputs::lookup_optional_metadata_rel(meta, rel)
                                .and_then(|file| {
                                    file.map(|file| meta.read_source(&file)).transpose()
                                });
                            match source {
                                Ok(Some(source)) if matches(&source) => return true,
                                Ok(_) => {}
                                Err(error) => self.record_query_failure(
                                    brokk_bifrost_analysis::analyzer::store::StoreError::new(
                                        format!("Ruby Zeitwerk {path} IO: {error}"),
                                    ),
                                ),
                            }
                        }
                        false
                    },
                )
            },
            |_| self.authority_inputs(),
        )
    }

    fn zeitwerk_autoload_files(
        &self,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<ProjectFile>>> {
        RubyAnalyzer::zeitwerk_autoload_files(self)
    }

    fn zeitwerk_consumer_files(
        &self,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<ProjectFile>>> {
        self.observe_authority_inputs();
        let active = self.active_scan_inputs();
        self.zeitwerk_consumer_files.read(
            &memo_attribution(self),
            |memo| {
                brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell_in_active_scan(
                    self,
                    memo,
                    active
                        .as_ref()
                        .map(|bundle| &bundle.zeitwerk_consumer_files),
                    || self.zeitwerk_files(),
                )
            },
            |_| self.authority_inputs(),
        )
    }

    fn zeitwerk_autoload_code_units(
        &self,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>> {
        self.observe_authority_inputs();
        let active = self.active_scan_inputs();
        self.zeitwerk_autoload_code_units.read(
            &memo_attribution(self),
            |memo| {
                brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell_in_active_scan(
                    self,
                    memo,
                    active
                        .as_ref()
                        .map(|bundle| &bundle.zeitwerk_autoload_code_units),
                    || build_zeitwerk_autoload_code_units(self),
                )
            },
            |_| self.authority_inputs(),
        )
    }

    fn reverse_import_index(
        &self,
    ) -> Arc<
        brokk_bifrost_core::retention_budget::Accounted<
            HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>,
        >,
    > {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        self.build_reverse_import_index(token)
    }

    fn mixin_relations(
        &self,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<TypeRelation>>> {
        RubyAnalyzer::mixin_relations(self)
    }

    fn semantic_facts(
        &self,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<RubySemanticFacts>> {
        RubyAnalyzer::semantic_facts(self)
    }

    fn constants_by_identifier(
        &self,
    ) -> std::sync::Arc<
        brokk_bifrost_core::retention_budget::Accounted<HashMap<String, Vec<CodeUnit>>>,
    > {
        RubyAnalyzer::constants_by_identifier(self)
    }

    fn method_dispatch_mode(&self, unit: &CodeUnit) -> RubyMethodDispatchMode {
        RubyAnalyzer::method_dispatch_mode(self, unit)
    }

    /// The one accessor with no landed precedent: it reads
    /// `TreeSitterAnalyzer::fetch_file_state`, whose `Arc<FileState>` is
    /// crate-private here, and hands the decoded facts across.
    fn forward_owner_relation_facts(&self, owner: &CodeUnit) -> Vec<RubyOwnerRelationFact> {
        RubyAnalyzer::forward_owner_relation_facts(self, owner)
    }
}
