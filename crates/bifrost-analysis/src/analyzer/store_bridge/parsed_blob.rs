//! Engine retained-source publication and configured epoch conveniences.
use crate::CancellationToken;
#[cfg(any(test, feature = "test-support"))]
use crate::analyzer::Language;
use crate::analyzer::ProjectFile;

use crate::analyzer::store::*;
use crate::analyzer::tree_sitter_analyzer::LanguageAdapter;
use crate::analyzer::tree_sitter_analyzer::PreparedSyntaxTree;
use crate::analyzer::tree_sitter_analyzer::{
    FileState, PreparedSyntaxPreparation, reparse_retained_source,
};
use crate::hash::HashMap;
use brokk_bifrost_core::gitblob::BlobKey;
#[cfg(any(test, feature = "test-support"))]
pub use brokk_bifrost_store::analyzer::store::prepare_parsed_blob_at_generations;
use std::sync::Arc;
#[doc(hidden)]
pub trait AnalyzerStoreEngineExt {
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    fn prepare_indexed_blob_at_generations(
        &self,
        syntax: &PreparedSyntaxTree,
        key: &BlobKey,
        generations: &HashMap<String, GenerationId>,
        adapter: &dyn LanguageAdapter,
        state: Arc<FileState>,
        required_existing_additional_storage_languages: &[String],
        cancellation: &CancellationToken,
    ) -> Result<PreparedParsedBlobPreparation>;
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    fn prepare_parsed_blob_at_generations(
        &self,
        syntax: &PreparedSyntaxTree,
        key: &BlobKey,
        generations: &HashMap<String, GenerationId>,
        adapter: &dyn LanguageAdapter,
        state: Arc<FileState>,
        required_existing_additional_storage_languages: &[String],
        cancellation: &CancellationToken,
    ) -> Result<PreparedParsedBlobPreparation>;

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    fn write_parsed_blob(
        &self,
        key: &BlobKey,
        adapter: &dyn LanguageAdapter,
        state: &FileState,
    ) -> Result<()>;

    #[doc(hidden)]
    fn write_parsed_blob_at_generation(
        &self,
        file: &ProjectFile,
        key: &BlobKey,
        generation: GenerationId,
        adapter: &dyn LanguageAdapter,
        state: &FileState,
    ) -> Result<()>;

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    fn prepare_parsed_blob(
        key: &BlobKey,
        generation: GenerationId,
        adapter: &dyn LanguageAdapter,
        state: Arc<FileState>,
    ) -> Result<PreparedParsedBlob>;

    fn ensure_language_epoch(&self, adapter: &dyn LanguageAdapter) -> Result<GenerationId>;
}

impl<T: brokk_bifrost_resolution_api::store_api::AnalyzerStoreApi + ?Sized> AnalyzerStoreEngineExt
    for T
{
    #[allow(clippy::too_many_arguments)]
    fn prepare_indexed_blob_at_generations(
        &self,
        syntax: &PreparedSyntaxTree,
        key: &BlobKey,
        generations: &HashMap<String, GenerationId>,
        adapter: &dyn LanguageAdapter,
        state: Arc<FileState>,
        required_existing_additional_storage_languages: &[String],
        cancellation: &CancellationToken,
    ) -> Result<PreparedParsedBlobPreparation> {
        self.prepare_canonical_source_blob_rows(
            syntax,
            key,
            generations,
            adapter,
            state,
            required_existing_additional_storage_languages,
            cancellation,
        )
    }
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    fn prepare_parsed_blob_at_generations(
        &self,
        syntax: &PreparedSyntaxTree,
        key: &BlobKey,
        generations: &HashMap<String, GenerationId>,
        adapter: &dyn LanguageAdapter,
        state: Arc<FileState>,
        required_existing_additional_storage_languages: &[String],
        cancellation: &CancellationToken,
    ) -> Result<PreparedParsedBlobPreparation> {
        self.prepare_parsed_blob_payload(
            syntax,
            key,
            generations,
            adapter,
            state,
            required_existing_additional_storage_languages,
            cancellation,
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    fn write_parsed_blob(
        &self,
        key: &BlobKey,
        adapter: &dyn LanguageAdapter,
        state: &FileState,
    ) -> Result<()> {
        let lang = key.lang.as_str();
        let generation = self.current_generation(lang)?;
        self.write_parsed_blob_at_generation(
            &brokk_bifrost_store::analyzer::store::test_blob_file(),
            key,
            generation,
            adapter,
            state,
        )
    }

    #[doc(hidden)]
    fn write_parsed_blob_at_generation(
        &self,
        file: &ProjectFile,
        key: &BlobKey,
        generation: GenerationId,
        adapter: &dyn LanguageAdapter,
        state: &FileState,
    ) -> Result<()> {
        let oid = key.oid;
        let lang = key.lang.as_str();
        let mut generations = HashMap::default();
        generations.insert(lang.to_owned(), generation);
        if !state.additional_projections.is_empty() {
            for (projection_lang, _) in &state.additional_projections {
                let projection_generation = self.current_generation(projection_lang)?;
                if generations
                    .insert((*projection_lang).to_owned(), projection_generation)
                    .is_some()
                {
                    return Err(StoreError::new(format!(
                        "duplicate parsed storage projection {projection_lang} for blob {oid}"
                    )));
                }
            }
        }
        for storage_language in generations.keys() {
            self.ensure_resolution_producer_epoch_value(
                storage_language,
                adapter.language(),
                crate::analyzer::store::resolution::resolution_producer_epoch(adapter),
            )?;
        }
        require_complete_file_state(state)?;
        let syntax = match reparse_retained_source(adapter, file, state, Some(oid), None) {
            PreparedSyntaxPreparation::Complete(Some(syntax)) => syntax,
            PreparedSyntaxPreparation::Refused(reason) => {
                return Err(StoreError::new(format!(
                    "refusing to write parsed blob {oid}/{lang}: {reason}"
                )));
            }
            PreparedSyntaxPreparation::Complete(None) | PreparedSyntaxPreparation::TimedOut => {
                return Err(StoreError::new(format!(
                    "parsed blob {oid}/{lang} source does not parse within its budget"
                )));
            }
            PreparedSyntaxPreparation::Cancelled => {
                unreachable!("no cancellation token supplied")
            }
        };
        let prepared = match self.prepare_parsed_blob_at_generations(
            &syntax,
            key,
            &generations,
            adapter,
            Arc::new(state.clone()),
            &[],
            &CancellationToken::default(),
        )? {
            PreparedParsedBlobPreparation::Prepared(prepared) => *prepared,
            PreparedParsedBlobPreparation::Cancelled => {
                return Err(StoreError::new("parsed blob preparation was cancelled"));
            }
        };
        let (mut outcomes, _) =
            self.persist_prepared_blobs(vec![prepared], PersistBatchTargets::PRODUCTION)?;
        let outcome = outcomes.pop().expect("one prepared blob has one outcome");
        match outcome.error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    fn prepare_parsed_blob(
        key: &BlobKey,
        generation: GenerationId,
        adapter: &dyn LanguageAdapter,
        state: Arc<FileState>,
    ) -> Result<PreparedParsedBlob> {
        prepare_parsed_blob(key, generation, adapter, state)
    }

    fn ensure_language_epoch(&self, adapter: &dyn LanguageAdapter) -> Result<GenerationId> {
        let epoch = adapter.canonical_source_epoch(&adapter.parser_language());
        let language = adapter.language().config_label().to_owned();
        let mut generations = self.ensure_language_epoch_values(&[(language.clone(), epoch)])?;
        Ok(generations
            .remove(&language)
            .expect("requested epoch returns its generation"))
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn prepare_parsed_blob(
    key: &BlobKey,
    generation: GenerationId,
    adapter: &dyn LanguageAdapter,
    state: Arc<FileState>,
) -> Result<PreparedParsedBlob> {
    let lang = key.lang.as_str();
    if !state.additional_projections.is_empty() {
        return Err(StoreError::new(
            "preparing projected parsed blobs requires the captured generation map",
        ));
    }
    let mut generations = HashMap::default();
    generations.insert(lang.to_owned(), generation);
    let file = brokk_bifrost_store::analyzer::store::test_blob_file();
    let syntax = test_blob_syntax(adapter, &file, &state);
    match prepare_parsed_blob_at_generations(
        &syntax,
        key,
        &generations,
        adapter,
        state,
        &[],
        &CancellationToken::default(),
    )? {
        PreparedParsedBlobPreparation::Prepared(prepared) => Ok(*prepared),
        PreparedParsedBlobPreparation::Cancelled => {
            Err(StoreError::new("parsed blob preparation was cancelled"))
        }
    }
}
/// The tree a test blob's state is prepared with: the state's source parsed
/// again, the way a path that dropped its tree does.
#[cfg(any(test, feature = "test-support"))]
fn test_blob_syntax(
    adapter: &dyn LanguageAdapter,
    file: &ProjectFile,
    state: &FileState,
) -> Arc<PreparedSyntaxTree> {
    match reparse_retained_source(adapter, file, state, None, None) {
        PreparedSyntaxPreparation::Complete(Some(syntax)) => syntax,
        _ => panic!("a test blob's source must parse within its budget"),
    }
}

#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_store::analyzer::store::python_unit_summaries::{
    PythonEnvironmentPublication, portable,
};
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_store::analyzer::store::resolution_publication::{
    ResolutionContentInput, ResolutionContentPublicationOutcome,
};

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub trait PythonEnvironmentPublicationEngineExt {
    /// Publish selected membership and native inputs; return the actual revision.
    /// Configuration and file inventories live only for this publication call.
    fn publish_sources(
        &self,
        project: Arc<dyn crate::analyzer::Project>,
        files: &std::collections::BTreeSet<ProjectFile>,
        adapter: &dyn LanguageAdapter,
    ) -> Result<i64>;
    #[allow(clippy::too_many_arguments)]
    /// Publish one prepared source under an already published workspace revision.
    /// The language crate owns parsing; preparation artifacts die here.
    fn publish_prepared_source(
        &self,
        file: ProjectFile,
        syntax: &PreparedSyntaxTree,
        oid: git2::Oid,
        adapter: &dyn LanguageAdapter,
        state: Arc<FileState>,
        revision: i64,
    ) -> Result<()>;
}
#[cfg(any(test, feature = "test-support"))]
impl PythonEnvironmentPublicationEngineExt for PythonEnvironmentPublication {
    fn publish_sources(
        &self,
        project: Arc<dyn crate::analyzer::Project>,
        files: &std::collections::BTreeSet<ProjectFile>,
        adapter: &dyn LanguageAdapter,
    ) -> Result<i64> {
        use crate::analyzer::store::{WorkspaceConfigurationInput, WorkspaceFileRow};
        let mut members = Vec::new();
        for file in files {
            let source = project.read_source(file)?;
            members.push(WorkspaceFileRow {
                decision: None,
                rel_path: portable(file.rel_path()),
                blob_oid: git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())?,
            });
        }
        let mut metadata = std::collections::BTreeSet::new();
        let mut unavailable_paths = std::collections::BTreeMap::new();
        WorkspaceConfigurationInput::include_native_metadata_paths_capturing_unavailable(
            project.as_ref(),
            files,
            Language::Python,
            &mut metadata,
            &mut unavailable_paths,
        )?;
        // A metadata file the view observed as a file can still fail to read
        // for a path-local reason; record it as unavailable evidence, as the
        // production capture does, instead of aborting the revision.
        let mut configuration = Vec::new();
        for file in metadata {
            // Read through the build authority that admitted the file, as the
            // production capture does.
            let owner = brokk_bifrost_core::analyzer::project::metadata_project(
                project.as_ref(),
                file.rel_path(),
            );
            let max_bytes = crate::analyzer::store::store_language_support(Language::Python)
                .and_then(|s| s.configuration_input_max_bytes(file.rel_path()));
            let snapshot = match max_bytes {
                Some(max_bytes) => owner
                    .read_file_snapshot_limited(&file, max_bytes)
                    .map(|snapshot| snapshot.filter(|s| s.bytes().len() <= max_bytes)),
                None => owner.read_file_snapshot(&file).map(Some),
            };
            match snapshot {
                Ok(Some(snapshot)) => {
                    unavailable_paths.remove(&file);
                    configuration.push(WorkspaceConfigurationInput::new(
                        portable(file.rel_path()),
                        snapshot.bytes().to_vec().into_boxed_slice(),
                    ));
                }
                Ok(None) => {
                    unavailable_paths.insert(
                        file,
                        crate::analyzer::store::UnavailableConfigurationCause::Oversized,
                    );
                }
                Err(error) => {
                    unavailable_paths.insert(
                        file,
                        crate::analyzer::store::UnavailableConfigurationCause::from_io_error(
                            &error,
                        ),
                    );
                }
            }
        }
        // Stored rows key a path by its folded string; where distinct files
        // fold to one key the unavailable evidence wins.
        let unavailable_paths = crate::analyzer::store::UnavailableConfigurationCause::fold_by_key(
            unavailable_paths,
            |file| portable(file.rel_path()),
        );
        configuration.retain(|input| !unavailable_paths.contains_key(input.relative_path()));
        let unavailable = unavailable_paths
            .into_iter()
            .map(
                |(rel_path, cause)| crate::analyzer::store::UnavailableConfigurationInput {
                    rel_path,
                    cause,
                },
            )
            .collect::<Vec<_>>();
        let snapshot = self
            .store
            .sync_workspace_inputs_with_unavailable_configuration(
                &self.snapshot.workspace_id,
                "python",
                self.snapshot.generation,
                &members,
                &[],
                &[],
                &[],
                &[],
                &[],
                &configuration,
                &unavailable,
                &[],
                &[],
                &[],
                None,
            )?;
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(
                &crate::analyzer::parser_language_for(Language::Python).expect("Python grammar"),
            )
            .expect("compatible Python grammar");
        for (file, member) in files.iter().zip(&members) {
            let source = project.read_source(file)?;
            let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())?;
            if oid != member.blob_oid {
                return Err(StoreError::new(format!(
                    "selected Python source changed during publication: {:?}",
                    file.rel_path()
                )));
            }
            let tree = parser.parse(&source, None).expect("Python parse tree");
            let mut parsed = brokk_bifrost_python::declarations::parse_python_file(
                project.as_ref(),
                file,
                &source,
                &tree,
            );
            parsed.add_file_scope(file, &source);
            let state = Arc::new(
                crate::analyzer::tree_sitter_analyzer::TreeSitterAnalyzerCore::file_state_from_parsed(
                    source.clone(),
                    parsed,
                    false,
                    Some(Vec::new()),
                    true,
                ),
            );
            use brokk_bifrost_core::analyzer::prepared_syntax::{
                PreparedSourceOrigin, PreparedSyntaxSource,
            };
            let syntax = PreparedSyntaxTree::new(
                PreparedSyntaxSource::Indexed(state.clone()),
                tree,
                brokk_bifrost_core::text_utils::compute_line_starts(&source),
                brokk_bifrost_core::analyzer::model::LanguageDialect::Standard(Language::Python),
                PreparedSourceOrigin::Disk,
            )
            .with_source_oid(oid);
            self.publish_prepared_source(
                file.clone(),
                &syntax,
                oid,
                adapter,
                state,
                snapshot.revision,
            )?;
        }
        Ok(snapshot.revision)
    }
    #[allow(clippy::too_many_arguments)]
    fn publish_prepared_source(
        &self,
        file: ProjectFile,
        syntax: &PreparedSyntaxTree,
        oid: git2::Oid,
        adapter: &dyn LanguageAdapter,
        state: Arc<FileState>,
        revision: i64,
    ) -> Result<()> {
        let generations = [("python".to_owned(), self.snapshot.generation)]
            .into_iter()
            .collect();
        let prepared = self.store.prepare_parsed_blob_at_generations(
            syntax,
            &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "python"),
            &generations,
            adapter,
            state,
            &[],
            &CancellationToken::default(),
        )?;
        let PreparedParsedBlobPreparation::Prepared(prepared) = prepared else {
            return Err(StoreError::new("native Python preparation was cancelled"));
        };
        let mut snapshot = self.snapshot.clone();
        snapshot.revision = revision;
        // The explicit native harness bridges cached admission and publication.
        // Keep that pair atomic with respect to other harness sessions: a second
        // profile must not replace identical blob rows and cascade old summaries.
        // This bounded lock retains no workspace data and is never on production.
        static PUBLICATION: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let publication_guard = PUBLICATION.lock().expect("native publication lock");
        let cached = brokk_bifrost_resolution_api::operation::open::SelectedResolutionOperationOpenApi::admit_cached_selected_content(&self.store,
            &snapshot,
            &portable(file.rel_path()),
            &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "python"),
            &ResolutionContentInput::Parsed {
                key: brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "python"),
                semantic_language: Language::Python,
            },
            &CancellationToken::default(),
        )?;
        let current = if let ResolutionContentPublicationOutcome::Ready(content) = &cached {
            self.store
                .python_binding_source_is_current(content.witness().blob_id())?
        } else {
            false
        };
        let published = if current {
            cached
        } else {
            self.store.publish_selected_parsed_content(
                &snapshot,
                &portable(file.rel_path()),
                *prepared,
                &CancellationToken::default(),
            )?
        };
        drop(publication_guard);
        let ResolutionContentPublicationOutcome::Ready(_) = published else {
            return Err(StoreError::new(format!(
                "native Python publication: {published:?}"
            )));
        };
        Ok(())
    }
}

/// Compile a consumer that only knows the object-safe store root.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn analyzer_store_trait_object_canary<A: LanguageAdapter>(
    store: &dyn brokk_bifrost_resolution_api::store_api::AnalyzerStoreApi,
    file: &ProjectFile,
    syntax: &PreparedSyntaxTree,
    key: &BlobKey,
    generations: &HashMap<String, GenerationId>,
    adapter: &A,
    state: Arc<FileState>,
) -> Result<()> {
    analyzer_store_generic_canary(store, file, syntax, key, generations, adapter, state)
}

#[allow(clippy::too_many_arguments)]
fn analyzer_store_generic_canary<
    T: brokk_bifrost_resolution_api::store_api::AnalyzerStoreApi + ?Sized,
    A: LanguageAdapter,
>(
    store: &T,
    file: &ProjectFile,
    syntax: &PreparedSyntaxTree,
    key: &BlobKey,
    generations: &HashMap<String, GenerationId>,
    adapter: &A,
    state: Arc<FileState>,
) -> Result<()> {
    let prepare = || {
        store.prepare_parsed_blob_at_generations(
            syntax,
            key,
            generations,
            adapter,
            Arc::clone(&state),
            &[],
            &CancellationToken::default(),
        )
    };
    if let PreparedParsedBlobPreparation::Prepared(prepared) = prepare()? {
        store.ensure_prepared_resolution_epochs(std::slice::from_ref(&prepared))?;
        store.persist_prepared_blobs(vec![*prepared], PersistBatchTargets::PRODUCTION)?;
    }
    if let PreparedParsedBlobPreparation::Prepared(prepared) = prepare()? {
        store.persist_prepared_blobs_with_cancellation(
            vec![*prepared],
            &CancellationToken::default(),
            PersistBatchTargets::PRODUCTION,
        )?;
    }
    if let PreparedParsedBlobPreparation::Prepared(prepared) = prepare()? {
        store.repair_prepared_blob(*prepared)?;
    }
    if let PreparedParsedBlobPreparation::Prepared(prepared) = prepare()? {
        store.persist_prepared_analysis_publications_with_cancellation(
            vec![prepared.preserve_source_publications(&[])?],
            &CancellationToken::default(),
            PersistBatchTargets::PRODUCTION,
        )?;
    }
    store.write_parsed_blob_at_generation(file, key, GenerationId::BOOTSTRAP, adapter, &state)
}
