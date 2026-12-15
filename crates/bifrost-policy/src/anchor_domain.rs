//! Proof boundaries for primary finding anchors.
//!
//! A listing is not a discovery certificate. Until one can be sealed for a
//! generation, the global domain stays unknown. Computing it uses only the
//! listing and its certificates, never file contents or analysis; the expected
//! cost is linear in the certified paths and their path bytes.

use std::collections::BTreeSet;

use brokk_bifrost_analysis::analyzer::Language;
use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use brokk_bifrost_rql_api::query::{
    CodeQuery, CodeQueryPlan, CodeQueryPlanSource, QueryStep, SetOperator,
};
use brokk_bifrost_rql_api::structural::results::{GapReceipt, NonEmptyPaths};

use crate::definition::{PolicyAnalysis, RowBindingName};
use crate::relational::RelationalPlanIr;
use crate::resolved::LoadedPolicy;

/// A bound on the root languages of every projected primary finding. `None`
/// means unknown, not an empty domain or a discovery/coverage certificate.
#[allow(dead_code)] // The coordinator consumer is implemented separately.
pub(crate) fn positive_anchor_languages(policy: &LoadedPolicy) -> Option<BTreeSet<Language>> {
    positive_anchor_languages_using(policy, query_anchor_languages)
}

/// Selection-local disjointness can additionally prove enclosing declarations
/// stay in the seed file and narrow intersections via declaration-output arms.
/// Keep this separate from evaluation observers: those run for whole-workspace
/// requests too.
pub(crate) fn selected_disjoint_anchor_languages(
    policy: &LoadedPolicy,
) -> Option<BTreeSet<Language>> {
    positive_anchor_languages_using(policy, selected_disjoint_query_anchor_languages)
}

fn positive_anchor_languages_using(
    policy: &LoadedPolicy,
    query_languages: impl Fn(&CodeQueryPlan) -> Option<BTreeSet<Language>>,
) -> Option<BTreeSet<Language>> {
    match &policy.definition().analysis {
        PolicyAnalysis::Match { .. } => {
            query_languages(&crate::evaluator::compiled_match_query(policy)?.plan)
        }
        PolicyAnalysis::Assertion { spec } => {
            // Use exactly the same classification as the output fence. A
            // retained file-set finding cannot be excluded by primary file.
            if spec.asserts.iter().any(|assertion| {
                crate::evaluator::is_file_set_assertion(spec, assertion.id().as_str())
            }) {
                return None;
            }
            if let Some(plan) = &spec.relational {
                let primary = primary_relational_binding(policy)?;
                let binding = plan
                    .bindings
                    .iter()
                    .find(|binding| &binding.name == primary)?;
                query_languages(
                    &crate::evaluator::relational_binding_query(policy, binding)
                        .ok()?
                        .plan,
                )
            } else {
                if spec.asserts.is_empty() {
                    return None;
                }
                query_languages(&crate::evaluator::assertion_subject_selector_query(policy)?.plan)
            }
        }
        PolicyAnalysis::Taint { .. }
        | PolicyAnalysis::Typestate { .. }
        | PolicyAnalysis::Flow { .. } => None,
    }
}

/// The binding whose source row always supplies a relational finding's
/// primary location, when the lowered plan proves one exists. This names the
/// producer to observe; it does not certify that the query completed or that a
/// particular source row contributed to a published finding.
pub(crate) fn primary_relational_binding(policy: &LoadedPolicy) -> Option<&RowBindingName> {
    let spec = match &policy.definition().analysis {
        PolicyAnalysis::Assertion { spec } => spec,
        PolicyAnalysis::Match { .. }
        | PolicyAnalysis::Taint { .. }
        | PolicyAnalysis::Typestate { .. }
        | PolicyAnalysis::Flow { .. } => return None,
    };
    if spec
        .asserts
        .iter()
        .any(|assertion| crate::evaluator::is_file_set_assertion(spec, assertion.id().as_str()))
    {
        return None;
    }
    let plan = spec.relational.as_ref()?;
    let ir = crate::relational::lower_relational_assertion_plan(plan).ok()?;
    crate::relational::validate_plan_ir(&ir).ok()?;
    let primary = ir.mandatory_primary_binding()?;
    plan.bindings
        .iter()
        .find(|binding| &binding.name == primary)
        .map(|binding| &binding.name)
}

fn seed_anchor_languages(
    seed: &brokk_bifrost_rql_api::query::CodeQuerySeed,
) -> Option<BTreeSet<Language>> {
    if seed.languages.is_empty()
        || seed.languages.contains(&Language::None)
        || (!seed.positive_capture_names().is_empty()
            && !brokk_bifrost_rql_api::structural::search::seed_is_value_local(seed))
    {
        None
    } else {
        Some(seed.languages.iter().copied().collect())
    }
}

fn query_anchor_languages(plan: &CodeQueryPlan) -> Option<BTreeSet<Language>> {
    if !plan.steps.iter().all(output_stays_at_seed) {
        return None;
    }
    match &plan.source {
        CodeQueryPlanSource::Seed(seed) => seed_anchor_languages(seed),
        CodeQueryPlanSource::Set { op, branches } => match op {
            SetOperator::Union => {
                if branches.is_empty() {
                    return None;
                }
                let mut languages = BTreeSet::new();
                for branch in branches {
                    languages.extend(query_anchor_languages(branch)?);
                }
                Some(languages)
            }
            // The executor retains first-branch rows for both operators. An
            // intersection merges evidence into that row; for the admitted
            // structural/call-shape/call-binding values this does not change
            // its file. The other branches decide membership, not placement.
            SetOperator::Intersect | SetOperator::Except => {
                query_anchor_languages(branches.first()?)
            }
        },
        CodeQueryPlanSource::Occurrences(_)
        | CodeQueryPlanSource::Scopes(_)
        | CodeQueryPlanSource::Bindings(_)
        | CodeQueryPlanSource::Paths(_)
        | CodeQueryPlanSource::GenerationSites(_)
        | CodeQueryPlanSource::Exports(_)
        | CodeQueryPlanSource::ConfigurationFacts(_)
        | CodeQueryPlanSource::DependencyEvidence(_)
        | CodeQueryPlanSource::CallReachability(_)
        | CodeQueryPlanSource::Correlate(_)
        | CodeQueryPlanSource::RequireBoth(_)
        | CodeQueryPlanSource::Join(_) => None,
    }
}

fn selected_disjoint_step_stays_at_seed(step: &QueryStep) -> bool {
    matches!(step, QueryStep::EnclosingDecl) || output_stays_at_seed(step)
}

/// Whether every surviving row of `plan` is a `PipelineValue::Declaration`.
/// This checks output shape only; callers must pair it with
/// `selected_disjoint_query_anchor_languages`, which returns `None` after any
/// step that can leave the seed file.
fn plan_outputs_declaration(plan: &CodeQueryPlan) -> bool {
    match plan
        .steps
        .iter()
        .rev()
        .find(|step| !matches!(step, QueryStep::Filter(..)))
    {
        Some(QueryStep::EnclosingDecl) => true,
        Some(_) => false,
        None => match &plan.source {
            CodeQueryPlanSource::Set {
                op: SetOperator::Union,
                branches,
            } => !branches.is_empty() && branches.iter().all(plan_outputs_declaration),
            CodeQueryPlanSource::Set {
                op: SetOperator::Except,
                branches,
            } => branches.first().is_some_and(plan_outputs_declaration),
            CodeQueryPlanSource::Set {
                op: SetOperator::Intersect,
                branches,
            } => !branches.is_empty() && branches.iter().any(plan_outputs_declaration),
            _ => false,
        },
    }
}

fn selected_disjoint_query_anchor_languages(plan: &CodeQueryPlan) -> Option<BTreeSet<Language>> {
    if !plan.steps.iter().all(selected_disjoint_step_stays_at_seed) {
        return None;
    }
    match &plan.source {
        CodeQueryPlanSource::Seed(seed) => seed_anchor_languages(seed),
        CodeQueryPlanSource::Set { op, branches } => match op {
            SetOperator::Union => {
                if branches.is_empty() {
                    return None;
                }
                let mut languages = BTreeSet::new();
                for branch in branches {
                    languages.extend(selected_disjoint_query_anchor_languages(branch)?);
                }
                Some(languages)
            }
            // Declaration intersection matches on `DeclarationValue` (`CodeUnit`,
            // whose equality compares `source: ProjectFile`, plus exact range)
            // and merges only `structural_kind`. Any declaration-output branch
            // whose own bound stays in its seed file therefore upper-bounds
            // every surviving row's file, even when an earlier branch can cross
            // files or languages.
            SetOperator::Intersect => {
                let (first, rest) = branches.split_first()?;
                let mut bound = selected_disjoint_query_anchor_languages(first);
                for branch in rest {
                    if plan_outputs_declaration(branch)
                        && let Some(branch_languages) =
                            selected_disjoint_query_anchor_languages(branch)
                    {
                        bound = Some(match bound {
                            Some(existing) => {
                                existing.intersection(&branch_languages).copied().collect()
                            }
                            None => branch_languages,
                        });
                    }
                }
                bound.filter(|languages| !languages.is_empty())
            }
            SetOperator::Except => selected_disjoint_query_anchor_languages(branches.first()?),
        },
        CodeQueryPlanSource::Occurrences(_)
        | CodeQueryPlanSource::Scopes(_)
        | CodeQueryPlanSource::Bindings(_)
        | CodeQueryPlanSource::Paths(_)
        | CodeQueryPlanSource::GenerationSites(_)
        | CodeQueryPlanSource::Exports(_)
        | CodeQueryPlanSource::ConfigurationFacts(_)
        | CodeQueryPlanSource::DependencyEvidence(_)
        | CodeQueryPlanSource::CallReachability(_)
        | CodeQueryPlanSource::Correlate(_)
        | CodeQueryPlanSource::RequireBoth(_)
        | CodeQueryPlanSource::Join(_) => None,
    }
}

/// Only steps whose output primary remains in the seed file are admitted.
/// Exhaustive matching forces every new query operator to be reviewed.
fn output_stays_at_seed(step: &QueryStep) -> bool {
    match step {
        QueryStep::Filter(..)
        | QueryStep::CallShape
        | QueryStep::CallBindings
        | QueryStep::ResolvedCall(..)
        | QueryStep::CallArgument(..)
        | QueryStep::SiblingArgument { .. } => true,
        QueryStep::LeftOf
        | QueryStep::RightOf
        | QueryStep::Project(..)
        | QueryStep::CaptureAnchor(..)
        | QueryStep::IdenticalCaptures { .. }
        | QueryStep::ConfigurationAbsence(..)
        | QueryStep::StatementFacts(..)
        | QueryStep::CppFacts(..)
        | QueryStep::EnclosingDecl
        | QueryStep::ContractCases { .. }
        | QueryStep::ValueTransfers { .. }
        | QueryStep::GuardedPaths { .. }
        | QueryStep::ProcedureOf
        | QueryStep::ProgramPointOf
        | QueryStep::ProgramPointById { .. }
        | QueryStep::CfgEntry
        | QueryStep::CfgExits
        | QueryStep::CfgSuccessorEdges
        | QueryStep::CfgPredecessorEdges
        | QueryStep::CfgEdgeSource
        | QueryStep::CfgEdgeTarget
        | QueryStep::Typestate(..)
        | QueryStep::ValueFlow(..)
        | QueryStep::ClassSet
        | QueryStep::AbsentMember(..)
        | QueryStep::Taint(..)
        | QueryStep::Witness(..)
        | QueryStep::FileOf
        | QueryStep::ImportsOf
        | QueryStep::ImportersOf
        | QueryStep::PythonImportSite
        | QueryStep::PythonImportCycles
        | QueryStep::PythonCommentedOutCode
        | QueryStep::Supertypes(..)
        | QueryStep::Subtypes(..)
        | QueryStep::ClassHierarchy
        | QueryStep::ClassBases
        | QueryStep::ClassMro
        | QueryStep::MroMembers
        | QueryStep::PythonOverrides
        | QueryStep::PythonCallRelations
        | QueryStep::PythonOverrideSignatures
        | QueryStep::Members
        | QueryStep::Owner
        | QueryStep::ReferencesOf(..)
        | QueryStep::UsedBy(..)
        | QueryStep::Uses(..)
        | QueryStep::Callers(..)
        | QueryStep::Callees(..)
        | QueryStep::CallSitesTo(..)
        | QueryStep::CallSitesFrom(..)
        | QueryStep::CallInput(..)
        | QueryStep::JsxAttributeValue(..)
        | QueryStep::ReceiverTargets(..)
        | QueryStep::PointsTo(..)
        | QueryStep::MemberTargets(..)
        | QueryStep::KeyedReadValue(..)
        | QueryStep::FieldWriteValue(..)
        | QueryStep::ReceiverOutcome
        | QueryStep::ReceiverEvidence
        | QueryStep::PointsToCandidates
        | QueryStep::ExactExternalCallee(_)
        | QueryStep::CallResults
        | QueryStep::ResultSubjectUses
        | QueryStep::CallArgumentGroups
        | QueryStep::CallArguments
        | QueryStep::ResolvedValue(..)
        | QueryStep::CppBadStrncpySize
        | QueryStep::CppNetworkToHostFunctionAsArrayBound
        | QueryStep::CppNonConstantFormat
        | QueryStep::CppWrongNumberFormatArguments
        | QueryStep::CppTooManyFormatArguments
        | QueryStep::CppWrongTypeFormatArgument
        | QueryStep::CppNonPortablePrintf
        | QueryStep::CppOverflowingSnprintf
        | QueryStep::CallEffects
        | QueryStep::ResultContractCalls
        | QueryStep::CallResultContracts
        | QueryStep::CallResultObligations
        | QueryStep::ProcedureReturnProfile
        | QueryStep::PythonIteratorReturnProtocol
        | QueryStep::PythonBuiltinIdentity
        | QueryStep::PythonUninitializedVariable
        | QueryStep::PythonRaiseNotImplemented
        | QueryStep::PythonUnsafeCyclicImport
        | QueryStep::PythonDocumentation
        | QueryStep::PythonUselessClass
        | QueryStep::PythonAttributeShadowsMethod
        | QueryStep::PythonModificationOfDefaultValue
        | QueryStep::PythonOverlyComplexDelete
        | QueryStep::CallResultUse
        | QueryStep::PythonAssertionContext
        | QueryStep::TupleReturnAssignment
        | QueryStep::PythonImplicitStringConcatenation
        | QueryStep::TupleReturnGroups
        | QueryStep::LambdaForwarding
        | QueryStep::PythonFormatIssues
        | QueryStep::PythonUrlConstruction
        | QueryStep::PythonRaiseLegality
        | QueryStep::PythonSpecialMethodRaise
        | QueryStep::ResultContractUses
        | QueryStep::ResultContractOperationUses
        | QueryStep::ResultContractFailureUses(..)
        | QueryStep::NilnessOperations
        | QueryStep::SwitchCoverage
        | QueryStep::AssignmentRelations(..)
        | QueryStep::DetachedTaskTransfers
        | QueryStep::ProcedureEffects
        | QueryStep::CallableSignature
        | QueryStep::LiteralOccurrences
        | QueryStep::CallableMetrics
        | QueryStep::SignatureParameters
        | QueryStep::DecoratorBindings(..)
        | QueryStep::CallableApplicability
        | QueryStep::OverloadSelection
        | QueryStep::MemberSelection
        | QueryStep::DispatchOutcome
        | QueryStep::DispatchTargets
        | QueryStep::MemberFamily
        | QueryStep::FamilyEdges
        | QueryStep::OccurrencesOf(..)
        | QueryStep::OccurrencesIn(..)
        | QueryStep::OccurrenceTarget
        | QueryStep::ScopeOf
        | QueryStep::ScopeAncestors
        | QueryStep::BindingsIn(..)
        | QueryStep::BindingOf(..)
        | QueryStep::PythonComparisonConstants
        | QueryStep::PythonComparisonUsingIs
        | QueryStep::PythonComparisonUsingIsNonPortable
        | QueryStep::BindingOccurrence
        | QueryStep::BindingUses
        | QueryStep::PythonVariableOf
        | QueryStep::PythonVariableDefinitions
        | QueryStep::PythonVariableUses
        | QueryStep::PythonVariablePeers
        | QueryStep::PythonVariableNestedLoops
        | QueryStep::IdenticalOperands
        | QueryStep::PythonMissingSelf
        | QueryStep::CandidatesOf(..)
        | QueryStep::CandidateHierarchy
        | QueryStep::CandidateTarget
        | QueryStep::EdgesOf(..)
        | QueryStep::EdgesFrom(..)
        | QueryStep::EdgeTarget
        | QueryStep::StateEventsOf(..)
        | QueryStep::BindingInitializerCallsOf
        | QueryStep::SelectedPropertyRelationsOf
        | QueryStep::FieldWritesOf
        | QueryStep::FieldReadsOf
        | QueryStep::FlowRelationsOf(..)
        | QueryStep::FlowSource
        | QueryStep::FlowTarget
        | QueryStep::ControlRelations(..)
        | QueryStep::BranchRelations(..)
        | QueryStep::DirectivesOf
        | QueryStep::CppExpressions
        | QueryStep::CppInconsistentLoopDirection
        | QueryStep::CppUnsafeArrayForDaysOfTheYear
        | QueryStep::CppProvenance(..)
        | QueryStep::LoopRelations
        | QueryStep::FailureHandlerState
        | QueryStep::StatementReachability
        | QueryStep::PendingCleanupFlows
        | QueryStep::RustMarkerImplsOf
        | QueryStep::RustPointerFindings
        | QueryStep::GuardsOf
        | QueryStep::LocksHeldAt
        | QueryStep::TargetOf
        | QueryStep::FileTargetOwnershipOf
        | QueryStep::SourceSetOf
        | QueryStep::TopologyEdgesOf
        | QueryStep::BuildConfigurationOf
        | QueryStep::RewritePathsOf(..)
        | QueryStep::SegmentsOf(..)
        | QueryStep::SegmentTarget
        | QueryStep::Generates
        | QueryStep::GeneratedBy
        | QueryStep::DeclarationStateOf(..)
        | QueryStep::ImplementationOf
        | QueryStep::StubsOf
        | QueryStep::ExportTarget => false,
    }
}

/// A conservative upper bound on a compiled plan's primary finding anchors.
#[allow(dead_code)] // The selection-fence consumer is added by #16935.
pub(crate) enum AnchorDomain {
    Files(BTreeSet<WorkspaceRelativePath>),
    /// This plan's findings have no file anchor.
    Workspace,
    Unknown,
}

/// Borrowed compiled plans and their actual supported primary projections.
pub(crate) enum CompiledAnchorPlan<'a> {
    /// A match finding's primary file is projected from its detailed row.
    Match(&'a CodeQuery),
    /// Occurrence findings anchor at the selected subject's capture in its file.
    OccurrenceAssertion {
        query: &'a CodeQuery,
        spec: &'a crate::definition::AssertionPolicySpec,
    },
    /// Relational findings use the contributor selected by this lowered IR.
    Relational(&'a RelationalPlanIr),
}

/// A sealed generation view. No constructor can mint it without an exhaustive
/// positive-root discovery certificate, which is not available at this boundary.
/// A future selection-local hostability certificate is a separate input.
#[allow(dead_code)]
pub(crate) struct AnchorUniverse<'a> {
    _generation: &'a brokk_bifrost_core::budgeted_value_cache::GenerationSnapshot,
    _sealed: private::Seal,
}

mod private {
    pub(super) struct Seal;
}

/// No global domain is asserted until root discovery is certified.
#[allow(dead_code)]
pub(crate) fn finding_anchor_domain(
    _plan: &CompiledAnchorPlan<'_>,
    _universe: Option<&AnchorUniverse<'_>>,
) -> AnchorDomain {
    AnchorDomain::Unknown
}

/// Convert a withheld-row file proof to a primary-anchor file proof. This is
/// separate from the global domain: neither proof implies the other.
pub(crate) fn withheld_finding_anchor_files<'g>(
    plan: &CompiledAnchorPlan<'_>,
    receipt: &'g GapReceipt,
) -> Option<&'g NonEmptyPaths> {
    let follows_row = match plan {
        CompiledAnchorPlan::Match(query) => direct_seed(query),
        CompiledAnchorPlan::OccurrenceAssertion { query, spec } => {
            direct_seed(query)
                && !spec.asserts.is_empty()
                && spec.asserts.iter().all(|assertion| {
                    matches!(assertion, crate::definition::PolicyAssert::Occurrence(_))
                })
        }
        CompiledAnchorPlan::Relational(ir) => ir.anchors_missed_findings_at_missed_rows(),
    };
    if follows_row {
        receipt.file_paths()
    } else {
        None
    }
}

fn direct_seed(query: &CodeQuery) -> bool {
    matches!(query.plan.source, CodeQueryPlanSource::Seed(_))
        && query.plan.steps.iter().all(|step| {
            matches!(step, QueryStep::Filter(_))
                && brokk_bifrost_rql_api::structural::search::step_preserves_except_withheld_rows_path(step)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_rql_api::structural::results::GapAttribution;

    fn languages(source: &str) -> Option<BTreeSet<Language>> {
        let registry =
            crate::test_support::registry_with_policy("anchor.rqlp", source, "valid anchor policy");
        let policy = registry.policies().next().unwrap();
        positive_anchor_languages(policy)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16759: selected-root anchor proof must not enable a whole-workspace observer"
    )]
    fn enclosing_decl_proof_is_selection_local() {
        let source = include_str!(
            "../policy-packs/bifrost.effects/policies/python/selected-boundary-no-network-io.rqlp"
        );
        let registry =
            crate::test_support::registry_with_policy("effects.rqlp", source, "effects policy");
        let policy = registry.policies().next().unwrap();
        assert_eq!(positive_anchor_languages(policy), None);
        assert_eq!(
            selected_disjoint_anchor_languages(policy),
            Some(BTreeSet::from([Language::Python]))
        );
    }

    #[test]
    fn relational_primary_contributor_is_not_the_group_key() {
        let source = r#"(policy :schema-version 1 :id "test.anchor-relational" :name "Anchors" :message "Match" :severity warning
          :analysis (analysis :type assertion
            (bind :name checks :query (rql (language javascript (call :callee (name "toyCheck")))))
            (bind :name uses :query (rql (language javascript (call :callee (name "toyUse")))))
            (bind :name reaches :query (rql (language javascript (call :callee (name "toyCheck")))))
            (join :left checks :right uses :on ((kind kind)))
            (join :left checks :right reaches :on ((id id)))
            (group :name by-use :by (uses.id)
              (aggregate :name matched :op count :where ((reaches.kind eq uses.kind))))
            (assert :group by-use :value matched :cardinality (exactly 0))))"#;
        assert_eq!(
            languages(source),
            Some(BTreeSet::from([Language::JavaScript]))
        );
        let registry =
            crate::test_support::registry_with_policy("anchor.rqlp", source, "valid fixture");
        let policy = registry.policies().next().unwrap();
        assert_eq!(
            primary_relational_binding(policy).unwrap().as_str(),
            "checks"
        );
        let PolicyAnalysis::Assertion { spec } = &policy.definition().analysis else {
            panic!("assertion fixture")
        };
        let ir =
            crate::relational::lower_relational_assertion_plan(spec.relational.as_ref().unwrap())
                .unwrap();
        assert_eq!(ir.mandatory_primary_binding().unwrap().as_str(), "checks");

        // The use and reaches producers remain JavaScript; changing just the
        // earlier primary producer must change the bound.
        let (checks, rest) = source.split_once("            (bind :name uses").unwrap();
        let changed = format!(
            "{}            (bind :name uses{}",
            checks.replace("(language javascript", "(language python"),
            rest
        );
        assert_eq!(
            languages(&changed),
            Some(BTreeSet::from([Language::Python]))
        );

        // A later known producer cannot prove the unscoped primary's language.
        let changed = source.replacen(
            "(language javascript (call :callee (name \"toyCheck\")))",
            "(call :callee (name \"toyCheck\"))",
            1,
        );
        assert_ne!(changed, source);
        assert_eq!(languages(&changed), None);
    }

    #[test]
    fn language_proof_refuses_unbounded_and_nonlocal_queries() {
        let query = |q: &str| query_anchor_languages(&CodeQuery::from_sexp(q).unwrap().plan);
        assert_eq!(
            query("(language rust (function))"),
            Some(BTreeSet::from([Language::Rust]))
        );
        assert_eq!(
            query("(union (language rust (function)) (language python (function)))"),
            Some(BTreeSet::from([Language::Rust, Language::Python]))
        );
        assert_eq!(
            query(
                "(call-argument :formal-index 0 (call-bindings (call-shape (language javascript (call)))))"
            ),
            Some(BTreeSet::from([Language::JavaScript]))
        );
        assert_eq!(query("(function)"), None);
        assert_eq!(query("(union (language rust (function)) (function))"), None);
        assert_eq!(
            query(
                "(except (except (language rust (function)) (language python (function))) (language javascript (function)))"
            ),
            Some(BTreeSet::from([Language::Rust]))
        );
        assert_eq!(
            query("(intersect (language rust (function)) (language python (function)))"),
            Some(BTreeSet::from([Language::Rust]))
        );
        assert_eq!(
            query("(except (function) (language rust (function)))"),
            None
        );
        assert_eq!(
            query("(except (language rust (function)) (function))"),
            Some(BTreeSet::from([Language::Rust]))
        );
        assert_eq!(
            query("(callers (enclosing-decl (language rust (function))))"),
            None
        );
        assert_eq!(
            query(r#"(anchor :capture "selected" (language rust (function :capture "selected")))"#),
            None
        );
    }

    #[test]
    fn mixed_file_set_assertions_never_have_a_language_bound() {
        let policy = r#"(policy :schema-version 1 :id "test.anchor-mixed" :name "Mixed" :message "Finding" :severity warning
          :analysis (analysis :type assertion
            :subject (rql :schema-version 1 (language rust (identifier :name "x" :capture "site")))
            :asserts [(assert :id no-reads :at "site" :role value_reference :expect none)
                      (assert-rewrite-termination :id term :domain rust-import-alias)]))"#;
        assert_eq!(languages(policy), None);
        let pure = r#"(policy :schema-version 1 :id "test.anchor-pure" :name "Pure" :message "Finding" :severity warning
          :analysis (analysis :type assertion
            :subject (rql :schema-version 1 (language rust (identifier :name "x" :capture "site")))
            :asserts [(assert-rewrite-termination :id term :domain rust-import-alias)]))"#;
        assert_eq!(languages(pure), None);
    }

    #[test]
    fn absent_discovery_certificate_never_certifies_a_domain() {
        let query = CodeQuery::from_sexp("(language rust (function))").unwrap();
        assert!(matches!(
            finding_anchor_domain(&CompiledAnchorPlan::Match(&query), None),
            AnchorDomain::Unknown
        ));
    }

    #[test]
    fn withheld_rows_require_a_local_primary_projection() {
        let local = CodeQuery::from_sexp("(language rust (function))").unwrap();
        let nonlocal =
            CodeQuery::from_sexp("(callers (enclosing-decl (language rust (function))))").unwrap();
        let captured = CodeQuery::from_sexp(
            r#"(anchor :capture "selected" (language rust (function :capture "selected")))"#,
        )
        .unwrap();
        let files = GapReceipt::Gap(GapAttribution::Files(NonEmptyPaths::new(
            [WorkspaceRelativePath::new("src/lib.rs").unwrap()]
                .into_iter()
                .collect(),
        )));
        assert_eq!(
            withheld_finding_anchor_files(&CompiledAnchorPlan::Match(&local), &files),
            files.file_paths()
        );
        assert_eq!(
            withheld_finding_anchor_files(&CompiledAnchorPlan::Match(&nonlocal), &files),
            None
        );
        assert_eq!(
            withheld_finding_anchor_files(&CompiledAnchorPlan::Match(&captured), &files),
            None
        );
        let with_causes = GapReceipt::for_file(WorkspaceRelativePath::new("src/lib.rs").unwrap());
        assert_eq!(
            withheld_finding_anchor_files(&CompiledAnchorPlan::Match(&local), &with_causes),
            with_causes.file_paths()
        );
        for receipt in [GapReceipt::NoGap, GapReceipt::Gap(GapAttribution::Unknown)] {
            assert_eq!(
                withheld_finding_anchor_files(&CompiledAnchorPlan::Match(&local), &receipt),
                None
            );
        }
    }

    #[test]
    fn selected_disjoint_intersect_uses_seed_local_declaration_later_branch() {
        let parse = |selector: &str| {
            let source = format!(
                r#"(policy :schema-version 1 :id "test.anchor-intersect" :name "Intersect" :message "Match" :severity warning
                  :analysis (analysis :type match :selector (rql :schema-version 1 {selector})))"#
            );
            let registry =
                crate::test_support::registry_with_policy("intersect.rqlp", &source, "valid");
            let policy = registry.policies().next().unwrap();
            (
                positive_anchor_languages(policy),
                selected_disjoint_anchor_languages(policy),
            )
        };

        let python_occ = r#"(occurrence-target
            (occurrences-in :class reference :role member_position
              (language python (call :callee (name "append")))))"#;
        let bounded = format!(
            "(except (intersect {python_occ} (enclosing-decl (language python (assignment)))) {python_occ})"
        );
        assert_eq!(
            parse(&bounded),
            (None, Some(BTreeSet::from([Language::Python])))
        );

        // Output shape alone is insufficient: a later EnclosingDecl wrapped
        // around a step that can leave the seed file must not bound the intersect.
        let nonlocal_occ = format!(
            "(intersect {python_occ} (enclosing-decl (occurrences-of :class reference {python_occ})))"
        );
        assert_eq!(parse(&nonlocal_occ), (None, None));
        let nonlocal_call_sites = format!(
            "(intersect {python_occ} (enclosing-decl (call-sites-to (enclosing-decl (language python (function))))))"
        );
        assert_eq!(parse(&nonlocal_call_sites), (None, None));
        // Also cover the direct plan shape `EnclosingDecl(OccurrenceTarget(...))`
        // bypassing inline step-type validation.
        let occ_plan = CodeQuery::from_sexp(python_occ).unwrap().plan;
        let mut synthetic_later = occ_plan.clone();
        synthetic_later.steps.push(QueryStep::EnclosingDecl);
        assert!(plan_outputs_declaration(&synthetic_later));
        assert_eq!(
            selected_disjoint_query_anchor_languages(&synthetic_later),
            None
        );
        let synthetic_intersect = CodeQueryPlan {
            source: CodeQueryPlanSource::Set {
                op: SetOperator::Intersect,
                branches: vec![occ_plan, synthetic_later],
            },
            steps: Vec::new(),
        };
        assert_eq!(
            selected_disjoint_query_anchor_languages(&synthetic_intersect),
            None
        );

        // Disjoint declaration intersections fail closed to None even if a third
        // branch repeats one of the languages.
        let disjoint = "(intersect (enclosing-decl (language python (assignment))) (enclosing-decl (language rust (function))))";
        assert_eq!(parse(disjoint), (None, None));
        let three_way_disjoint = "(intersect (enclosing-decl (language java (class))) (enclosing-decl (language python (assignment))) (enclosing-decl (language python (assignment))))";
        assert_eq!(parse(three_way_disjoint), (None, None));

        // A later non-declaration arm cannot bound an unknown first arm (even on
        // an unvalidated mixed-row-kind plan).
        let structural_later = CodeQuery::from_sexp("(language python (assignment))")
            .unwrap()
            .plan;
        assert!(!plan_outputs_declaration(&structural_later));
        let non_decl_intersect = CodeQueryPlan {
            source: CodeQueryPlanSource::Set {
                op: SetOperator::Intersect,
                branches: vec![
                    CodeQuery::from_sexp(python_occ).unwrap().plan,
                    structural_later,
                ],
            },
            steps: Vec::new(),
        };
        assert_eq!(
            selected_disjoint_query_anchor_languages(&non_decl_intersect),
            None
        );
    }
}
