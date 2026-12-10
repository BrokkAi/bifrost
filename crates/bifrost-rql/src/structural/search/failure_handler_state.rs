//! Native failure-handler identity and body state over prepared syntax.

use super::super::provider::StructuralSyntaxLimitedOutcome;
use super::bounded_file_lru::BoundedFileLru;
use super::results::{
    CodeQueryDiagnostic, CodeQueryDiagnosticCode, CodeQueryDiagnosticImpact,
    CodeQueryFailureHandlerState, CodeQueryResultRef, DetailedCodeQueryKey,
};
use super::*;
use crate::analyzer::semantic::{ContentIdentity, StableDigest};
use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
use brokk_bifrost_analysis::analyzer::read_ledger::reason as derivation_reason;
use brokk_bifrost_analysis::analyzer::structural::failure_handlers::{
    FailureSelection, HandlerBodyShape, HandlerBodyState, HandlerIdentityProof,
    NativeFailureBranch, ScalaCatchBodyShape, cpp_catch_body_shape, java_catch_body_shape,
    js_ts_catch_body_shape, kotlin_catch_body_shape, php_catch_body_shape,
    python_except_body_shape, ruby_rescue_body_shape, scala_catch_body_shapes,
};
use brokk_bifrost_analysis::analyzer::workspace_authority::{CaptureScopedMemo, memo_attribution};
use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;

use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
use brokk_bifrost_analysis::analyzer::i_analyzer::RustFailureIdentities;

const MAX_HANDLER_SOURCE_BYTES: usize = 1024 * 1024;

#[derive(Default)]
pub(super) struct FailureHandlerStateCache {
    pub(super) reporting: FailureHandlerReportingState,
    /// The execution dependences marked through this cache; the query joins
    /// it into its reuse verdict.
    pub(super) reuse: ReuseVerdict,
    // Compatibility executions with no caller token share this query-owned
    // token; supplied cancellation is always forwarded instead.
    uncancelled: CancellationToken,
    syntax: CaptureScopedMemo<BoundedFileLru<ProjectFile, Arc<StructuralSyntaxLimitedOutcome>>>,
    go_branches: CaptureScopedMemo<HashMap<ProjectFile, HashMap<Range, Vec<NativeFailureBranch>>>>,
    // One file's Result identity proofs share one selected resolution
    // operation; proving per callable reopened it at every constructor (#8853).
    rust_identities: CaptureScopedMemo<HashMap<ProjectFile, RustFailureIdentities>>,
    regions: CaptureScopedMemo<
        HashMap<
            ProjectFile,
            brokk_bifrost_core::analyzer::structural::conditional_regions::ConditionalRegions,
        >,
    >,
}

impl FailureHandlerStateCache {
    /// Drop prepared syntax retained for the file window. Reporting, reuse,
    /// and the compatibility cancellation token stay with the query.
    pub(super) fn release_file_window(&mut self) {
        self.syntax = CaptureScopedMemo::default();
    }
}

#[derive(Default)]
pub(super) struct FailureHandlerReportingState {
    reported: HashSet<(ProjectFile, String, &'static str)>,
}

#[derive(Debug, Clone)]
pub(super) struct FailureHandlerStateValue {
    pub(super) row: CodeQueryFailureHandlerState,
    pub(super) file: ProjectFile,
    pub(super) anchor: Range,
}

impl FailureHandlerStateValue {
    pub(super) fn key(&self) -> String {
        self.row.id.clone()
    }
}

#[derive(Clone, Copy)]
struct HandlerFacts {
    selection: &'static str,
    try_has_else: &'static str,
}

impl HandlerFacts {
    fn uninspected(language: Language) -> Self {
        Self {
            selection: if matches!(language, Language::Rust | Language::Go) {
                "unknown"
            } else {
                "not_applicable"
            },
            try_has_else: if matches!(language, Language::Python | Language::Ruby) {
                "unknown"
            } else {
                "not_applicable"
            },
        }
    }
}

struct ExpansionSpec {
    handler_facts: HandlerFacts,
    anchor: Range,
    catch_ast_id: String,
    body: Option<Range>,
    verdict: &'static str,
    reason: Option<&'static str>,
    cause: Option<DerivationExecutionCause>,
    csharp_facts: Option<brokk_bifrost_analysis::analyzer::i_analyzer::CatchFacts>,
}

/// Whether the adapter publishes any failure-handler state rows for this
/// language. The query preflight shares this declaration so a language with
/// no handler producer cannot appear as a complete empty relation.
pub(super) fn supports_language(language: Language) -> bool {
    matches!(
        language,
        Language::Rust
            | Language::Go
            | Language::Java
            | Language::JavaScript
            | Language::TypeScript
            | Language::Python
            | Language::CSharp
            | Language::Php
            | Language::Cpp
            | Language::Kotlin
            | Language::Ruby
            | Language::Scala
    )
}

fn make_value(seed: &SeedMatch, spec: &ExpansionSpec) -> FailureHandlerStateValue {
    let is_throw = seed.facts.node(seed.fact_match.node).kind == NormalizedKind::Throw;
    let id = format!(
        "failure_handler_state:{}:{}",
        rel_path_string(&seed.file),
        spec.catch_ast_id
    );
    // An identity gap cannot affect the nonempty verdict. Keep its inexact
    // handler proof, but do not publish it as an unfinished body search.
    let incomplete = spec.reason.is_some()
        && !(spec.verdict == "nonempty" && spec.reason == HandlerIdentityProof::Open.gap());
    FailureHandlerStateValue {
        row: CodeQueryFailureHandlerState {
            selection: spec.handler_facts.selection,
            try_has_else: spec.handler_facts.try_has_else,
            id,
            path: rel_path_string(&seed.file),
            language: seed.language.config_label(),
            range: super::render::public_range(&seed.facts, spec.anchor),
            catch_ast_id: if is_throw {
                String::new()
            } else {
                spec.catch_ast_id.clone()
            },
            body_range: spec
                .body
                .map(|body| super::render::public_range(&seed.facts, body)),
            verdict: spec.verdict,
            proof: if spec.reason.is_some() {
                "unknown"
            } else {
                "exact"
            },
            coverage: if incomplete {
                "incomplete"
            } else {
                "exhaustive"
            },
            reason: spec.reason,
            caught_type: spec
                .csharp_facts
                .as_ref()
                .and_then(|facts| facts.caught_type.clone()),
            caught_type_relation: spec
                .csharp_facts
                .as_ref()
                .map(|facts| facts.caught_type_relation.label()),
            has_filter: spec.csharp_facts.as_ref().map(|facts| facts.has_filter),
            rethrow_kind: spec
                .csharp_facts
                .as_ref()
                .map(|facts| facts.rethrow.label()),
            throw_relation: (seed.language == Language::CSharp && is_throw).then_some("unknown"),
        },
        file: seed.file.clone(),
        anchor: spec.anchor,
    }
}

fn expansion(
    analyzer: &dyn IAnalyzer,
    cache: &mut FailureHandlerStateCache,
    seed: &SeedMatch,
    body: Option<Range>,
    verdict: &'static str,
    reason: Option<&'static str>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    expansion_with_facts(
        analyzer,
        cache,
        seed,
        body,
        verdict,
        reason,
        HandlerFacts::uninspected(seed.language),
        None,
        diagnostics,
    )
}

#[allow(clippy::too_many_arguments)]
fn expansion_with_facts(
    analyzer: &dyn IAnalyzer,
    cache: &mut FailureHandlerStateCache,
    seed: &SeedMatch,
    body: Option<Range>,
    verdict: &'static str,
    reason: Option<&'static str>,
    handler_facts: HandlerFacts,
    cause: Option<DerivationExecutionCause>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    let anchor = seed.facts.node(seed.fact_match.node).range;
    let catch_ast_id = crate::analyzer::structural::occurrence_rows::ast_id(
        seed.facts.source_identity(),
        seed.fact_match.node,
    );
    expansion_at(
        analyzer,
        cache,
        seed,
        ExpansionSpec {
            handler_facts,
            anchor,
            catch_ast_id,
            body,
            verdict,
            reason,
            cause,
            csharp_facts: None,
        },
        diagnostics,
    )
}

pub(super) use brokk_bifrost_rql_api::structural::search::is_syntax_local_catch_language;

fn expansion_at(
    analyzer: &dyn IAnalyzer,
    cache: &mut FailureHandlerStateCache,
    seed: &SeedMatch,
    spec: ExpansionSpec,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    let value = make_value(seed, &spec);
    if value.row.coverage == "incomplete"
        && let Some(reason) = spec.reason
        && cache
            .reporting
            .reported
            .insert((value.file.clone(), value.row.id.clone(), reason))
    {
        let cause = spec
            .cause
            .or_else(|| DerivationExecutionCause::from_reason(reason));
        if cause.is_none() && is_syntax_local_catch_language(seed.language) {
            GapCapture::record_gap_site(
                CodeQueryDiagnosticCode::FailureHandlerDerivationIncomplete,
                WorkspaceRelativePath::try_from_path(value.file.rel_path())
                    .ok()
                    .and_then(|path| {
                        GapSite::site(
                            path,
                            None,
                            &format!("Failure handler is incomplete: {reason}"),
                        )
                    }),
            );
        }
        // Only syntax-local handlers with content gaps are confined to the
        // handler's file; cross-file and execution causes remain unknown.
        let _proof =
            (cause.is_none() && is_syntax_local_catch_language(seed.language)).then(|| {
                GapCapture::local_diagnostic_proof(
                    CodeQueryDiagnosticCode::FailureHandlerDerivationIncomplete,
                    WorkspaceRelativePath::try_from_path(value.file.rel_path()).ok(),
                )
            });
        diagnostics.push(super::QueryExecutionState::diagnostic(
            analyzer,
            CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: if cause.is_none() {
                    DiagnosticOriginPaths::single_file(&value.file)
                } else {
                    DiagnosticOriginPaths::Global
                },
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::FailureHandlerDerivationIncomplete,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: seed.language.config_label(),
                message: brokk_bifrost_core::bounded_prose!(
                    "failure handler {} in {} is incomplete: {reason}",
                    value.row.catch_ast_id,
                    value.row.path
                ),
                exhausted_roots: Vec::new(),
                withheld_rows_path: if cause.is_none()
                    && is_syntax_local_catch_language(seed.language)
                {
                    super::attributed_rows_path(&value.file)
                } else {
                    None
                },
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            }),
            cause,
        ));
    }
    vec![pipeline_expansion(PipelineValue::FailureHandlerState(
        Box::new(value),
    ))]
}

pub(super) fn failure_handler_state_expansions(
    analyzer: &dyn IAnalyzer,
    workspace: Option<&WorkspaceAnalyzer>,
    cache: &mut FailureHandlerStateCache,
    seed: &Arc<SeedMatch>,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    let seed_kind = seed.facts.node(seed.fact_match.node).kind;
    let native_seed = matches!(seed.language, Language::Rust | Language::Go)
        && seed_kind.satisfies(NormalizedKind::Callable);
    let throw_seed = seed_kind == NormalizedKind::Throw;
    if !native_seed && seed_kind != NormalizedKind::Catch && !throw_seed {
        return Vec::new();
    }
    if throw_seed && seed.language != Language::CSharp {
        return expansion(
            analyzer,
            cache,
            seed,
            None,
            "unknown",
            Some(derivation_reason::UNSUPPORTED_LANGUAGE),
            diagnostics,
        );
    }
    // Rust's native branches are selected below from callable seeds. A stale
    // or hand-written Catch query must not reintroduce the shared vocabulary
    // that the adapter deliberately does not publish.
    if seed.language == Language::Rust && !native_seed {
        return Vec::new();
    }
    let classify: Option<fn(&PreparedSyntaxTree, Range) -> HandlerBodyShape> = if native_seed {
        None
    } else {
        match seed.language {
            Language::Java => Some(java_catch_body_shape),
            Language::JavaScript | Language::TypeScript => Some(js_ts_catch_body_shape),
            Language::Python => Some(python_except_body_shape),
            Language::CSharp => None,
            Language::Php => Some(php_catch_body_shape),
            Language::Cpp => Some(cpp_catch_body_shape),
            Language::Kotlin => Some(kotlin_catch_body_shape),
            Language::Ruby => Some(ruby_rescue_body_shape),
            Language::Scala => None,
            _ => {
                return expansion(
                    analyzer,
                    cache,
                    seed,
                    None,
                    "unknown",
                    Some(derivation_reason::UNSUPPORTED_LANGUAGE),
                    diagnostics,
                );
            }
        }
    };
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return expansion(
            analyzer,
            cache,
            seed,
            None,
            "unknown",
            Some(derivation_reason::CANCELLED),
            diagnostics,
        );
    }
    if !cache.syntax.read(&memo_attribution(analyzer), |syntax| {
        syntax.contains_key(&seed.file)
    }) {
        let outcome = analyzer
            .structural_fact_providers()
            .into_iter()
            .find(|provider| provider.structural_language() == seed.language)
            .map_or(StructuralSyntaxLimitedOutcome::Unavailable, |provider| {
                provider.structural_syntax_limited(
                    &seed.file,
                    MAX_HANDLER_SOURCE_BYTES,
                    cancellation,
                )
            });
        cache
            .syntax
            .read_mut(&memo_attribution(analyzer), |syntax| {
                syntax.insert(seed.file.clone(), Arc::new(outcome))
            });
    }
    let syntax = match cache
        .syntax
        .read_mut(&memo_attribution(analyzer), |syntax| {
            syntax.get(&seed.file).cloned()
        })
        .expect("syntax was cached")
        .as_ref()
    {
        StructuralSyntaxLimitedOutcome::Available(syntax) => {
            let actual = ContentIdentity::from_source_digest(
                StableDigest::from_array(syntax.prepared().source_sha256()),
                syntax.prepared().dialect().language(),
                syntax.prepared().parse_variant(),
            );
            if actual != seed.facts.source_identity() {
                return expansion(
                    analyzer,
                    cache,
                    seed,
                    None,
                    "unknown",
                    Some(derivation_reason::SNAPSHOT_MISMATCH),
                    diagnostics,
                );
            }
            syntax.clone_prepared()
        }
        outcome @ (StructuralSyntaxLimitedOutcome::Exceeded { .. }
        | StructuralSyntaxLimitedOutcome::Stopped(_)) => {
            return expansion_with_facts(
                analyzer,
                cache,
                seed,
                None,
                "unknown",
                Some(
                    outcome
                        .stop_reason()
                        .unwrap_or(derivation_reason::SOURCE_LIMIT),
                ),
                HandlerFacts::uninspected(seed.language),
                Some(
                    outcome
                        .stop_cause()
                        .unwrap_or(DerivationExecutionCause::Budget),
                ),
                diagnostics,
            );
        }
        StructuralSyntaxLimitedOutcome::Cancelled => {
            return expansion(
                analyzer,
                cache,
                seed,
                None,
                "unknown",
                Some(derivation_reason::CANCELLED),
                diagnostics,
            );
        }
        StructuralSyntaxLimitedOutcome::Unavailable => {
            return expansion(
                analyzer,
                cache,
                seed,
                None,
                "unknown",
                Some(derivation_reason::SYNTAX_UNAVAILABLE),
                diagnostics,
            );
        }
    };
    let handler_seed = seed.facts.node(seed.fact_match.node).range;
    if throw_seed {
        // Throw expressions share the normalized kind, but this relation is
        // defined only for statements (matching CodeQL ThrowStmt).
        if syntax
            .tree()
            .root_node()
            .named_descendant_for_byte_range(handler_seed.start_byte, handler_seed.end_byte)
            .is_some_and(|node| node.kind() == "throw_expression")
        {
            return Vec::new();
        }
        let Some((owner, relation)) =
            brokk_bifrost_analysis::analyzer::structural::failure_handlers::csharp_throw_facts(
                &syntax,
                handler_seed,
            )
        else {
            return expansion(
                analyzer,
                cache,
                seed,
                None,
                "unknown",
                Some(derivation_reason::SYNTAX_RECOVERY),
                diagnostics,
            );
        };
        let body = owner.map(|owner| {
            let node = syntax
                .tree()
                .root_node()
                .named_descendant_for_byte_range(owner.start_byte, owner.end_byte)
                .expect("owning catch was selected from this syntax tree");
            node.child_by_field_name("body")
                .map(brokk_bifrost_core::analyzer::tree_walk::node_range)
                .expect("owner walk requires a catch body")
        });
        let catch_ast_id = match owner {
            Some(owner) => {
                let Some(id) = seed
                    .facts
                    .nodes()
                    .iter()
                    .position(|node| node.range == owner)
                else {
                    return expansion(
                        analyzer,
                        cache,
                        seed,
                        None,
                        "unknown",
                        Some(derivation_reason::SYNTAX_RECOVERY),
                        diagnostics,
                    );
                };
                crate::analyzer::structural::occurrence_rows::ast_id(
                    seed.facts.source_identity(),
                    id as u32,
                )
            }
            None => String::new(),
        };
        let throw_ast_id = crate::analyzer::structural::occurrence_rows::ast_id(
            seed.facts.source_identity(),
            seed.fact_match.node,
        );
        // Without an owner, body state is unknown while ownership proof stays exact.
        let mut value = make_value(
            seed,
            &ExpansionSpec {
                handler_facts: HandlerFacts::uninspected(seed.language),
                anchor: handler_seed,
                catch_ast_id: throw_ast_id,
                body,
                verdict: if owner.is_some() {
                    "nonempty"
                } else {
                    "unknown"
                },
                reason: None,
                cause: None,
                csharp_facts: None,
            },
        );
        value.row.throw_relation = Some(relation.label());
        value.row.catch_ast_id = catch_ast_id;
        // Capture provenance only after installing the owning catch identity.
        return vec![pipeline_expansion(PipelineValue::FailureHandlerState(
            Box::new(value),
        ))];
    }
    if native_seed {
        let workspace = workspace.expect("native failure-handler hooks require a workspace");
        let cancellation = cancellation.unwrap_or(&cache.uncancelled);
        // Each file is filled once per capture-scoped memo, which shares this
        // cache's lifetime, so joining a fill's verdict into `cache.reuse`
        // covers every later hit on that file.
        let reuse = &mut cache.reuse;
        let branches = if seed.language == Language::Go {
            cache
                .go_branches
                .read_mut(&memo_attribution(analyzer), |go_branches| {
                    go_branches
                        .entry(seed.file.clone())
                        .or_insert_with(|| {
                            let (shapes, verdict) = analyzer
                                .failure_handler_file_body_shapes(
                                    workspace,
                                    &seed.file,
                                    &syntax,
                                    cancellation,
                                )
                                .unwrap_or_else(|| {
                                analyzer.record_query_incomplete(brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable("failure-handler provider unavailable".into()));
                                (Default::default(), brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(brokk_bifrost_analysis::analyzer::reuse_verdict::ExecutionCause::Other))
                            });
                            reuse.join_in(verdict);
                            shapes
                        })
                        .get(&handler_seed)
                        .cloned()
                        .unwrap_or_default()
                })
        } else {
            cache
                .rust_identities
                .read_mut(&memo_attribution(analyzer), |rust_identities| {
                    let identities =
                        rust_identities.entry(seed.file.clone()).or_insert_with(|| {
                            let identities = analyzer
                                .rust_failure_identities(workspace, &seed.file, &syntax)
                                .unwrap_or_else(|| {
                                    analyzer.mark_execution_dependent();
                                    analyzer.record_query_incomplete(
                                        QueryReadIncomplete::SemanticEvidenceUnavailable(
                                            "Rust failure provider unavailable".into(),
                                        ),
                                    );
                                    Default::default()
                                });
                            reuse.join_in(identities.reuse_verdict());
                            identities
                        });
                    analyzer
                        .rust_failure_shapes(&seed.file, identities, &syntax, handler_seed)
                        .unwrap_or_else(|| {
                            analyzer.mark_execution_dependent();
                            analyzer.record_query_incomplete(
                                QueryReadIncomplete::SemanticEvidenceUnavailable(
                                    "Rust failure provider unavailable".into(),
                                ),
                            );
                            Default::default()
                        })
                })
        };
        let callable_ast_id = crate::analyzer::structural::occurrence_rows::ast_id(
            seed.facts.source_identity(),
            seed.fact_match.node,
        );
        let mut expansions = Vec::with_capacity(branches.len());
        for branch in branches {
            let (verdict, reason) = match branch.shape.state {
                HandlerBodyState::Open(gap) => (
                    "unknown",
                    Some(handler_gap_label(analyzer, &mut cache.reuse, gap)),
                ),
                HandlerBodyState::Nonempty => ("nonempty", branch.identity.gap()),
                HandlerBodyState::Empty => match branch.identity.gap() {
                    Some(reason) => ("unknown", Some(reason)),
                    None => ("empty", None),
                },
            };
            let catch_ast_id = format!(
                "{callable_ast_id}:native_failure:{:x}",
                branch.handler.start_byte
            );
            expansions.extend(expansion_at(
                analyzer,
                cache,
                seed,
                ExpansionSpec {
                    handler_facts: HandlerFacts {
                        selection: match branch.selection {
                            FailureSelection::Narrowed => "narrowed",
                            FailureSelection::Other => "other",
                            FailureSelection::Unknown => "unknown",
                        },
                        try_has_else: "not_applicable",
                    },
                    anchor: branch.handler,
                    catch_ast_id,
                    body: branch.shape.body,
                    verdict,
                    reason,
                    cause: None,
                    csharp_facts: None,
                },
                diagnostics,
            ));
        }
        return expansions;
    }
    if seed.language == Language::Scala {
        let shapes = scala_catch_body_shapes(&syntax, handler_seed);
        let mut expansions = Vec::with_capacity(shapes.len());
        for ScalaCatchBodyShape { handler, shape } in shapes {
            let node_id = seed
                .facts
                .nodes()
                .iter()
                .enumerate()
                .find(|(_, node)| node.range == handler)
                .map(|(id, _)| id as u32);
            let Some(node_id) = node_id else {
                expansions.extend(expansion(
                    analyzer,
                    cache,
                    seed,
                    shape.body,
                    "unknown",
                    Some(derivation_reason::UNSUPPORTED_CASE_FACT),
                    diagnostics,
                ));
                continue;
            };
            let catch_ast_id = crate::analyzer::structural::occurrence_rows::ast_id(
                seed.facts.source_identity(),
                node_id,
            );
            let (verdict, reason) = match shape.state {
                HandlerBodyState::Open(gap) => (
                    "unknown",
                    Some(handler_gap_label(analyzer, &mut cache.reuse, gap)),
                ),
                HandlerBodyState::Nonempty => ("nonempty", None),
                HandlerBodyState::Empty => ("empty", None),
            };
            expansions.extend(expansion_at(
                analyzer,
                cache,
                seed,
                ExpansionSpec {
                    handler_facts: HandlerFacts::uninspected(seed.language),
                    anchor: handler,
                    catch_ast_id,
                    body: shape.body,
                    verdict,
                    reason,
                    cause: None,
                    csharp_facts: None,
                },
                diagnostics,
            ));
        }
        return expansions;
    }
    if seed.language == Language::CSharp {
        let facts = cache
            .regions
            .read_mut(&memo_attribution(analyzer), |regions| {
                let regions = regions
                    .entry(seed.file.clone())
                    .or_insert_with(|| syntax.conditional_regions());
                analyzer.catch_facts(analyzer, &seed.file, &syntax, handler_seed, regions)
            });
        let Some(facts) = facts else {
            return expansion(
                analyzer,
                cache,
                seed,
                None,
                "unknown",
                Some(derivation_reason::CAUGHT_TYPE_UNRESOLVED),
                diagnostics,
            );
        };
        let (verdict, body_reason) = match facts.body.state {
            HandlerBodyState::Open(gap) => (
                "unknown",
                Some(handler_gap_label(analyzer, &mut cache.reuse, gap)),
            ),
            HandlerBodyState::Nonempty => ("nonempty", None),
            HandlerBodyState::Empty => ("empty", None),
        };
        let reason = body_reason.or(facts.type_reason);
        let anchor = seed.facts.node(seed.fact_match.node).range;
        let catch_ast_id = crate::analyzer::structural::occurrence_rows::ast_id(
            seed.facts.source_identity(),
            seed.fact_match.node,
        );
        return expansion_at(
            analyzer,
            cache,
            seed,
            ExpansionSpec {
                handler_facts: HandlerFacts::uninspected(seed.language),
                anchor,
                catch_ast_id,
                body: facts.body.body,
                verdict,
                reason,
                cause: None,
                csharp_facts: Some(facts),
            },
            diagnostics,
        );
    }
    let shape = classify.expect("catch language has a classifier")(&syntax, handler_seed);
    let (verdict, reason) = match shape.state {
        HandlerBodyState::Open(gap) => (
            "unknown",
            Some(handler_gap_label(analyzer, &mut cache.reuse, gap)),
        ),
        HandlerBodyState::Nonempty => ("nonempty", None),
        HandlerBodyState::Empty => ("empty", None),
    };
    let mut handler_facts = HandlerFacts::uninspected(seed.language);
    if matches!(seed.language, Language::Python | Language::Ruby) {
        handler_facts.try_has_else = match try_has_else(&syntax, handler_seed, seed.language) {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        };
    }
    expansion_with_facts(
        analyzer,
        cache,
        seed,
        shape.body,
        verdict,
        reason,
        handler_facts,
        None,
        diagnostics,
    )
}

fn try_has_else(syntax: &PreparedSyntaxTree, range: Range, language: Language) -> Option<bool> {
    let node = syntax
        .tree()
        .root_node()
        .named_descendant_for_byte_range(range.start_byte, range.end_byte)?;
    if node.start_byte() != range.start_byte
        || node.end_byte() != range.end_byte
        || node.has_error()
    {
        return None;
    }
    let parent = node.parent()?;
    let (handler, owner, else_kind) = match language {
        Language::Python => ("except_clause", &["try_statement"][..], "else_clause"),
        Language::Ruby => ("rescue", &["begin", "body_statement"][..], "else"),
        _ => return None,
    };
    if node.kind() != handler
        || !owner.contains(&parent.kind())
        || parent.has_error()
        || brokk_bifrost_analysis::analyzer::structural::failure_handlers::has_error_ancestor(node)
    {
        return None;
    }
    let mut cursor = parent.walk();
    Some(
        parent
            .named_children(&mut cursor)
            .any(|child| child.kind() == else_kind),
    )
}

pub(super) fn detailed_key(value: &FailureHandlerStateValue) -> DetailedCodeQueryKey {
    DetailedCodeQueryKey::FailureHandlerState {
        id: value.row.id.clone(),
        catch_ast_id: value.row.catch_ast_id.clone(),
        verdict: value.row.verdict.to_owned(),
    }
}

pub(super) fn result_ref(value: &FailureHandlerStateValue) -> CodeQueryResultRef {
    CodeQueryResultRef::FailureHandlerState {
        id: value.row.id.clone(),
        path: value.row.path.clone(),
        range: value.row.range,
        catch_ast_id: value.row.catch_ast_id.clone(),
        verdict: value.row.verdict,
    }
}

fn handler_gap_label(
    analyzer: &dyn IAnalyzer,
    reuse: &mut ReuseVerdict,
    gap: brokk_bifrost_analysis::analyzer::structural::failure_handlers::HandlerBodyGap,
) -> &'static str {
    if gap.execution_cause().is_some() {
        analyzer.mark_execution_dependent();
        reuse.join_in(EXECUTION_DEPENDENT);
    }
    gap.label()
}

#[cfg(test)]
mod window_tests {
    use super::*;
    use crate::analyzer::ProjectFile;

    #[test]
    fn syntax_window_keeps_eight_files_and_release_preserves_reporting() {
        let analyzer = crate::analyzer::MultiAnalyzer::default();
        let mut cache = FailureHandlerStateCache::default();
        let file = |index: usize| {
            ProjectFile::new(
                std::env::temp_dir().join("handler-window"),
                format!("f{index}.py"),
            )
        };
        let first = file(0);
        let last = file(8);
        cache.reporting.reported.insert((
            first.clone(),
            crate::path_utils::rel_path_string(&first),
            "cause",
        ));
        let reuse = cache.reuse;
        for index in 0..9 {
            let file = file(index);
            cache
                .syntax
                .read_mut(&memo_attribution(&analyzer), |syntax| {
                    syntax.insert(file, Arc::new(StructuralSyntaxLimitedOutcome::Unavailable));
                });
        }
        assert_eq!(cache.syntax.account(|syntax| syntax.len()), 8);
        assert!(cache.syntax.read(&memo_attribution(&analyzer), |syntax| {
            !syntax.contains_key(&first) && syntax.contains_key(&last)
        }));
        cache.release_file_window();
        assert_eq!(cache.syntax.account(|syntax| syntax.len()), 0);
        assert!(cache.reporting.reported.contains(&(
            first.clone(),
            crate::path_utils::rel_path_string(&first),
            "cause",
        )));
        assert_eq!(cache.reuse, reuse);
        assert!(!cache.uncancelled.is_cancelled());
    }
}
