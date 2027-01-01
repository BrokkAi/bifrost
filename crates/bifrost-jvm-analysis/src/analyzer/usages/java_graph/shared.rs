use crate::analyzer::usages::java_graph::{LazyAnnotationOwners, build_java_edges};
use crate::analyzer::usages::java_graph::{java_cache_omission, java_source_omission};
use brokk_bifrost_analysis::analyzer::usages::inverted_edges::RootedUsageEdges;
use brokk_bifrost_core::analyzer::usages::inverted_edges::DeclarationKinds;

use crate::analyzer::usages::java_graph::build_java_file_cache_evidence;

use crate::analyzer::usages::java_graph::build_java_file_usage_evidence;

use crate::analyzer::usages::java_graph::merge_java_cached_file_evidence;

use crate::analyzer::usages::java_graph::merge_java_file_evidence;
use brokk_bifrost_analysis::analyzer::content_identity::WorkspaceContentIdentity;
use brokk_bifrost_analysis::analyzer::semantic::StableDigest;

use brokk_bifrost_core::analyzer::common::language_for_file;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::EdgeNodeDomain;

use brokk_bifrost_core::analyzer::usages::inverted_edges::UsageEdgeWeights;

use brokk_bifrost_core::analyzer::usages::inverted_edges::UsageEdges;

use brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceCacheAcquisition;

use brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceCacheKey;

use brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceSemanticModelIdentity;

use brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceTargetKey;

use brokk_bifrost_core::analyzer::usages::outcome::GraphFailureReason;

use brokk_bifrost_core::analyzer::usages::outcome::GraphUsageOutcome;

use brokk_bifrost_analysis::analyzer::usages::traits::UsageQueryResolver;

use brokk_bifrost_core::analyzer::usages::scan_scope::UsageScanScope;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BulkFileStateSource;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use crate::analyzer::JavaAnalyzer;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::analyzer::usages::accumulator::{UsageAccumulator, UsageFlow};
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_jvm::java::graph::extractor::JavaFileEvidenceBuildOutcome;
use brokk_bifrost_jvm::java::graph::extractor::OwnedReturnTypeCaches;

pub(crate) struct JavaQueryResolver<'a> {
    java: &'a JavaAnalyzer,
}

fn java_target_spec_fingerprint(
    spec: &brokk_bifrost_jvm::java::graph::resolver::TargetSpec,
) -> StableDigest {
    let mut hasher = CanonicalHasher::new(b"bifrost-java-usage-evidence:target-spec:v1");
    let kind = match spec.kind {
        brokk_bifrost_jvm::java::graph::resolver::TargetKind::Type => "type",
        brokk_bifrost_jvm::java::graph::resolver::TargetKind::Constructor => "constructor",
        brokk_bifrost_jvm::java::graph::resolver::TargetKind::Method => "method",
        brokk_bifrost_jvm::java::graph::resolver::TargetKind::Field => "field",
    };
    hasher.field("kind", kind.as_bytes());
    hasher.field("owner", spec.owner.declaration_id().as_str().as_bytes());
    hasher.field("member", spec.member_name.as_bytes());

    let mut receiver_owners = spec.receiver_owner_fq_names.iter().collect::<Vec<_>>();
    receiver_owners.sort_unstable();
    hasher.sequence("receiver-owners", &receiver_owners, |digest, owner| {
        digest.value(owner.as_bytes());
    });

    let mut arities = spec
        .callable_arities
        .as_ref()
        .map(|values| {
            values
                .iter()
                .map(|arity| (arity.required(), arity.total(), arity.is_repeated()))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    arities.sort_unstable();
    hasher.sequence(
        "callable-arities",
        &arities,
        |digest, (required, total, repeated)| {
            digest.value(&required.to_be_bytes());
            digest.value(&total.to_be_bytes());
            digest.value(&[*repeated as u8]);
        },
    );
    StableDigest::from_array(hasher.finish())
}

fn java_resolution_policy_fingerprint(analyzer: &dyn IAnalyzer) -> Option<StableDigest> {
    let external_dispatch = analyzer.external_dispatch_behavior_identity()?;
    let mut hasher = CanonicalHasher::new(b"bifrost-java-usage-evidence:resolution-policy:v1");
    hasher.field("external-dispatch", external_dispatch.as_bytes());
    hasher.field("java-graph-representation", b"exact-uncapped-v1");
    Some(StableDigest::from_array(hasher.finish()))
}

fn java_evidence_cache_key(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    overloads: &[CodeUnit],
    spec: &brokk_bifrost_jvm::java::graph::resolver::TargetSpec,
) -> Option<(UsageEvidenceCacheKey, WorkspaceContentIdentity)> {
    let content = analyzer.workspace_content_identity()?;
    let policy = java_resolution_policy_fingerprint(analyzer)?;
    let semantic_model_identity = analyzer
        .active_semantic_model_snapshot()
        .map(|snapshot| {
            UsageEvidenceSemanticModelIdentity::ActiveModelSet(StableDigest::sha256(
                snapshot.active_models().active_model_set_hash().as_bytes(),
            ))
        })
        .unwrap_or(UsageEvidenceSemanticModelIdentity::None);
    let target =
        UsageEvidenceTargetKey::from_targets(overloads, java_target_spec_fingerprint(spec));
    Some((
        UsageEvidenceCacheKey::new(
            Language::Java,
            content,
            file.clone(),
            target,
            semantic_model_identity,
            policy,
        ),
        content,
    ))
}

impl<'a> UsageQueryResolver<'a> for JavaQueryResolver<'a> {
    fn try_new(analyzer: &'a dyn IAnalyzer) -> Option<Self> {
        Some(Self {
            java: resolve_analyzer::<JavaAnalyzer>(analyzer)?,
        })
    }

    fn find_usages(
        &self,
        analyzer: &dyn IAnalyzer,
        overloads: &[CodeUnit],
        scan_scope: &UsageScanScope<'_>,
        max_usages: usize,
    ) -> GraphUsageOutcome {
        brokk_bifrost_core::analyzer::usages::outcome::find_overload_usages_per_target(
            overloads,
            scan_scope,
            max_usages,
            |target| self.find_one_usage(analyzer, target, scan_scope, max_usages),
        )
    }
}

impl JavaQueryResolver<'_> {
    fn find_one_usage(
        &self,
        analyzer: &dyn IAnalyzer,
        target: &CodeUnit,
        scan_scope: &UsageScanScope<'_>,
        max_usages: usize,
    ) -> GraphUsageOutcome {
        let scope = AnalyzerQueryScope::new(analyzer);
        let token = scope.token();

        let uncancelled = brokk_bifrost_core::cancellation::CancellationToken::new();
        let cancellation = scan_scope.cancellation().unwrap_or(&uncancelled);
        let target_spec_scope = brokk_bifrost_core::profiling::scope("java_graph::target_spec");
        let Some(spec) =
            brokk_bifrost_jvm::java::graph::resolver::TargetSpec::from_target(self.java, target)
        else {
            return GraphUsageOutcome::fallback_safe(
                target.fq_name(),
                GraphFailureReason::UnsupportedTargetShape("target shape is unsupported"),
                "JavaUsageGraphStrategy",
            );
        };
        drop(target_spec_scope);

        let select_files_scope = brokk_bifrost_core::profiling::scope("java_graph::select_files");
        let candidate_files = scan_scope.candidate_files();
        let mut files: Vec<ProjectFile> = candidate_files
            .iter()
            .filter(|file| language_for_file(file) == Language::Java)
            .cloned()
            .collect();
        if scan_scope.allows(target.source()) {
            files.push(target.source().clone());
        }
        files.sort();
        files.dedup();
        drop(select_files_scope);
        let mut usages = UsageAccumulator::bounded(max_usages);
        let mut source_failures = Vec::new();
        let mut relational_session = None;
        let return_caches = OwnedReturnTypeCaches::new(self.java.read_capability());
        for file in &files {
            let _scan_scope = brokk_bifrost_core::profiling::scope("java_graph::scan_file");
            // A warm cache entry is keyed by the analyzer generation, not by
            // the request's view. Admit the path in the selected view first so
            // a retained hit cannot publish a path the view refuses or serves
            // with different bytes.
            if let Err(reason) =
                brokk_bifrost_jvm::java::graph::extractor::admit_selected_source(analyzer, file)
            {
                brokk_bifrost_core::profiling::note_with(|| {
                    format!("Java file evidence omitted for {:?}: {reason:?}", file)
                });
                if let Some(failure) = java_source_omission(file, java_cache_omission(reason)) {
                    source_failures.push(failure);
                    continue;
                }
                return GraphUsageOutcome::fallback_safe(
                    target.fq_name(),
                    GraphFailureReason::MissingAnalyzerCapability(
                        "a Java file has no complete semantic evidence",
                    ),
                    "JavaUsageGraphStrategy",
                );
            }
            let (cache_key, stopped) =
                brokk_bifrost_analysis::analyzer::i_analyzer::capture_provider_stop_during(
                    analyzer,
                    || java_evidence_cache_key(analyzer, file, std::slice::from_ref(target), &spec),
                );
            if stopped {
                super::record_stopped_graph_work(
                    analyzer,
                    target,
                    &usages,
                    scan_scope.max_unproven(),
                    max_usages,
                );
                return GraphUsageOutcome::fallback_safe(
                    target.fq_name(),
                    GraphFailureReason::MissingAnalyzerCapability(
                        "JVM external provider is not prepared",
                    ),
                    "JavaUsageGraphStrategy",
                );
            }
            if let (Some(caches), Some((key, content))) = (analyzer.snapshot_caches(), cache_key) {
                let (acquisition, stopped) =
                    brokk_bifrost_analysis::analyzer::i_analyzer::capture_provider_stop_during(
                        analyzer,
                        || {
                            caches.usage_evidence().acquire(
                    analyzer,
                    key,
                    cancellation,
                    || {
                        let relational_session = relational_session.get_or_insert_with(|| {
                            brokk_bifrost_analysis::analyzer::relational_frontier::RelationalFrontierSession::new(
                                analyzer,
                                cancellation,
                            )
                        });
                        let (evidence, stopped) = brokk_bifrost_analysis::analyzer::i_analyzer::capture_provider_stop_during(analyzer, || build_java_file_cache_evidence(
                            relational_session,
                            analyzer,
                            self.java,
                            token,
                            file,
                            &spec,
                            &return_caches,
                            cancellation,
                        ));
                        if stopped {
                            if let brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceBuildOutcome::Complete(evidence) = evidence {
                                merge_java_cached_file_evidence(&evidence, &mut usages);
                            }
                            return brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceBuildOutcome::Omitted(brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceOmission::Failed);
                        }
                        match evidence {
                            brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceBuildOutcome::Complete(_)
                                if scope.store_error().is_some() =>
                            {
                                brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceBuildOutcome::Omitted(
                                    brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceOmission::QueryStoreError,
                                )
                            }
                            evidence => evidence,
                        }
                    },
                    || {
                        analyzer.workspace_content_matches(content)
                            && brokk_bifrost_jvm::java::graph::extractor::admit_selected_source(
                                analyzer, file,
                            )
                            .is_ok()
                    },
                )
                        },
                    );
                if stopped {
                    super::record_stopped_graph_work(
                        analyzer,
                        target,
                        &usages,
                        scan_scope.max_unproven(),
                        max_usages,
                    );
                    return GraphUsageOutcome::fallback_safe(
                        target.fq_name(),
                        GraphFailureReason::MissingAnalyzerCapability(
                            "JVM external provider is not prepared",
                        ),
                        "JavaUsageGraphStrategy",
                    );
                }
                match acquisition {
                    UsageEvidenceCacheAcquisition::Ready {
                        evidence,
                        lifecycle,
                        wait,
                    } => {
                        if let Err(reason) =
                            brokk_bifrost_jvm::java::graph::extractor::admit_selected_source(
                                analyzer, file,
                            )
                        {
                            brokk_bifrost_core::profiling::note_with(|| {
                                format!("Java file evidence omitted for {:?}: {reason:?}", file)
                            });
                            if let Some(failure) =
                                java_source_omission(file, java_cache_omission(reason))
                            {
                                source_failures.push(failure);
                                continue;
                            }
                            return GraphUsageOutcome::fallback_safe(
                                target.fq_name(),
                                GraphFailureReason::MissingAnalyzerCapability(
                                    "a Java file has no complete semantic evidence",
                                ),
                                "JavaUsageGraphStrategy",
                            );
                        }
                        brokk_bifrost_core::profiling::note_with(|| {
                            format!(
                                "java usage evidence {:?}; waits={} wait_ns={}",
                                lifecycle, wait.waits, wait.wait_ns
                            )
                        });
                        if merge_java_cached_file_evidence(&evidence, &mut usages)
                            == UsageFlow::LimitReached
                        {
                            break;
                        }
                    }
                    UsageEvidenceCacheAcquisition::Omitted(reason) => {
                        brokk_bifrost_core::profiling::note_with(|| {
                            format!("Java file evidence omitted for {:?}: {reason:?}", file)
                        });
                        if let Some(failure) = java_source_omission(file, reason) {
                            source_failures.push(failure);
                            continue;
                        }
                        return GraphUsageOutcome::fallback_safe(
                            target.fq_name(),
                            GraphFailureReason::MissingAnalyzerCapability(
                                "a Java file has no complete semantic evidence",
                            ),
                            "JavaUsageGraphStrategy",
                        );
                    }
                    UsageEvidenceCacheAcquisition::Cancelled => break,
                    UsageEvidenceCacheAcquisition::Stale => {
                        brokk_bifrost_core::profiling::note_with(|| {
                            format!("Java file evidence became stale for {:?}", file)
                        });
                        return GraphUsageOutcome::fallback_safe(
                            target.fq_name(),
                            GraphFailureReason::MissingAnalyzerCapability(
                                "a Java file evidence snapshot became stale",
                            ),
                            "JavaUsageGraphStrategy",
                        );
                    }
                }
            } else {
                // Without an attested cache owner/key, run the same exact
                // uncapped producer locally. Keep one frontier for all misses.
                let relational_session = relational_session.get_or_insert_with(|| {
                    brokk_bifrost_analysis::analyzer::relational_frontier::RelationalFrontierSession::new(
                        analyzer,
                        cancellation,
                    )
                });
                let (evidence, stopped) =
                    brokk_bifrost_analysis::analyzer::i_analyzer::capture_provider_stop_during(
                        analyzer,
                        || {
                            build_java_file_usage_evidence(
                                relational_session,
                                analyzer,
                                self.java,
                                token,
                                file,
                                &spec,
                                &return_caches,
                                cancellation,
                            )
                        },
                    );
                if stopped {
                    if let JavaFileEvidenceBuildOutcome::Complete(evidence) = evidence {
                        merge_java_file_evidence(evidence, &mut usages);
                    }
                    super::record_stopped_graph_work(
                        analyzer,
                        target,
                        &usages,
                        scan_scope.max_unproven(),
                        max_usages,
                    );
                    return GraphUsageOutcome::fallback_safe(
                        target.fq_name(),
                        GraphFailureReason::MissingAnalyzerCapability(
                            "JVM external provider is not prepared",
                        ),
                        "JavaUsageGraphStrategy",
                    );
                }
                match evidence {
                    JavaFileEvidenceBuildOutcome::Complete(evidence) => {
                        if scope.store_error().is_some() {
                            return GraphUsageOutcome::fallback_safe(
                                target.fq_name(),
                                GraphFailureReason::MissingAnalyzerCapability(
                                    "a Java evidence build observed a store failure",
                                ),
                                "JavaUsageGraphStrategy",
                            );
                        }
                        if merge_java_file_evidence(evidence, &mut usages)
                            == UsageFlow::LimitReached
                        {
                            break;
                        }
                    }
                    JavaFileEvidenceBuildOutcome::Cancelled => break,
                    JavaFileEvidenceBuildOutcome::Omitted(reason) => {
                        brokk_bifrost_core::profiling::note_with(|| {
                            format!("Java file evidence omitted for {:?}: {reason:?}", file)
                        });
                        if let Some(failure) =
                            java_source_omission(file, java_cache_omission(reason))
                        {
                            source_failures.push(failure);
                            continue;
                        }
                        return GraphUsageOutcome::fallback_safe(
                            target.fq_name(),
                            GraphFailureReason::MissingAnalyzerCapability(
                                "a Java file has no complete semantic evidence",
                            ),
                            "JavaUsageGraphStrategy",
                        );
                    }
                }
            }
        }
        let _scala_scope = brokk_bifrost_core::profiling::scope("java_graph::scan_scala_files");
        let scala_complete = crate::analyzer::usages::java_graph::scan_scala_files_for_java_target(
            analyzer,
            candidate_files,
            &spec,
            &mut usages,
            cancellation,
            &mut source_failures,
        );
        drop(_scala_scope);
        if !scala_complete {
            return GraphUsageOutcome::fallback_safe(
                target.fq_name(),
                GraphFailureReason::UnsupportedTargetShape("the Scala file frontier failed"),
                "JavaUsageGraphStrategy",
            );
        }
        // A Java class is equally nameable from Kotlin source; the realm is one
        // candidate space, so find-references on a Java type must see its Kotlin
        // call sites too (#1239 milestone 4).
        let _kotlin_scope = brokk_bifrost_core::profiling::scope("java_graph::scan_kotlin_files");
        crate::analyzer::usages::kotlin_graph::scan_kotlin_files_for_jvm_type(
            analyzer,
            candidate_files,
            target,
            &mut usages,
            cancellation,
            &mut source_failures,
        );
        drop(_kotlin_scope);

        GraphUsageOutcome::source_incomplete(
            target,
            usages.finish(target, scan_scope.max_unproven()),
            source_failures,
        )
    }
}

pub(crate) struct JavaEdgeResolver<'a> {
    java: &'a JavaAnalyzer,
    files: Vec<ProjectFile>,
}

/// The whole-workspace `caller -> callee` scan behind this language's
/// [`LanguageEdgePass`](brokk_bifrost_analysis::analyzer::languages::LanguageEdgePass): borrow the concrete
/// analyzer once, then walk every file once and finalize into either site-bearing edges or
/// reference-kind weights.
impl<'a> JavaEdgeResolver<'a> {
    pub(crate) fn try_new(analyzer: &'a dyn IAnalyzer) -> Option<Self> {
        let java = resolve_analyzer::<JavaAnalyzer>(analyzer)?;
        let files = brokk_bifrost_analysis::analyzer::usages::common::analyzable_usage_graph_files(
            analyzer,
            Language::Java,
        )?;
        Some(Self { java, files })
    }

    pub(crate) fn build_edges<F>(
        &self,
        analyzer: &dyn IAnalyzer,
        nodes: &HashSet<String>,
        kinds: &DeclarationKinds,
        units: &[&CodeUnit],
        keep_file: F,
    ) -> Result<UsageEdges, super::Cancelled>
    where
        F: Fn(&ProjectFile) -> bool + Sync,
    {
        self.build_closed_domain_edges(
            analyzer,
            EdgeNodeDomain::Closed(nodes),
            kinds,
            units,
            keep_file,
        )
    }

    fn build_closed_domain_edges<Output, F>(
        &self,
        analyzer: &dyn IAnalyzer,
        domain: EdgeNodeDomain<'_>,
        kinds: &DeclarationKinds,
        units: &[&CodeUnit],
        keep_file: F,
    ) -> Result<Output, super::Cancelled>
    where
        Output:
            brokk_bifrost_analysis::analyzer::usages::inverted_edges::UsageEdgeBuildOutput<String>,
        F: Fn(&ProjectFile) -> bool + Sync,
    {
        let cancellation = analyzer.active_query_cancellation().unwrap_or_default();
        let annotation_owners = LazyAnnotationOwners::new(domain.callers(), kinds, units);
        let selected_files =
            brokk_bifrost_analysis::analyzer::usages::common::select_usage_graph_files(
                &self.files,
                &keep_file,
            );
        let file_states = self
            .java
            .bulk_file_states(selected_files, BulkFileStateSource::Omit);
        build_java_edges(
            analyzer,
            &cancellation,
            self.java,
            &self.files,
            &file_states,
            domain,
            Some(&annotation_owners),
            keep_file,
        )
    }

    pub(crate) fn build_rooted_edges<F>(
        &self,
        analyzer: &dyn IAnalyzer,
        cancellation: &super::CancellationToken,
        callers: &HashSet<String>,
        keep_file: F,
    ) -> Result<RootedUsageEdges, super::Cancelled>
    where
        F: Fn(&ProjectFile) -> bool + Sync,
    {
        let selected_files =
            brokk_bifrost_analysis::analyzer::usages::common::select_usage_graph_files(
                &self.files,
                &keep_file,
            );
        let file_states = self
            .java
            .bulk_file_states(selected_files, BulkFileStateSource::Omit);
        build_java_edges(
            analyzer,
            cancellation,
            self.java,
            &self.files,
            &file_states,
            EdgeNodeDomain::Rooted(callers),
            None,
            keep_file,
        )
    }

    pub(crate) fn build_edge_weights<F>(
        &self,
        analyzer: &dyn IAnalyzer,
        nodes: &HashSet<String>,
        kinds: &DeclarationKinds,
        units: &[&CodeUnit],
        keep_file: F,
    ) -> Result<UsageEdgeWeights, super::Cancelled>
    where
        F: Fn(&ProjectFile) -> bool + Sync,
    {
        self.build_closed_domain_edges(
            analyzer,
            EdgeNodeDomain::Graph(nodes),
            kinds,
            units,
            keep_file,
        )
    }
}
