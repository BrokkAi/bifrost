//! Query execution reads the selected durable publication, never build files.
use super::*;
use crate::query::{DependencyEvidenceFilter, DependencyEvidenceSeed};
use brokk_bifrost_analysis::analyzer::semantic_model::{DependencyEvidence, DependencyEvidenceGap};
use brokk_bifrost_csharp::nuget_version::NUGET_ECOSYSTEM;
use brokk_bifrost_js_ts::npm_version::NPM_ECOSYSTEM;
use brokk_bifrost_jvm::version::MavenVersionRange;

#[derive(Debug, Clone)]
pub(super) struct DependencyEvidenceValue {
    pub(super) row: Arc<DependencyEvidence>,
    pub(super) file: ProjectFile,
    pub(super) location:
        Option<brokk_bifrost_analysis::analyzer::semantic_model::DependencyEvidenceLocation>,
}
impl DependencyEvidenceValue {
    pub(super) fn display_range(&self) -> Option<CodeQueryRange> {
        self.location.map(|l| CodeQueryRange {
            start_line: l.start_line,
            start_column: l.start_column,
            end_line: l.end_line,
            end_column: l.end_column,
        })
    }

    pub(super) fn file(&self) -> &ProjectFile {
        &self.file
    }
}
fn axis(values: &[String], value: Option<&str>) -> bool {
    values.is_empty() || value.is_some_and(|value| values.iter().any(|v| v == value))
}
enum VersionRange {
    Cargo(semver::VersionReq),
    Npm(brokk_bifrost_js_ts::npm_version::NpmVersionRange),
    Nuget(brokk_bifrost_csharp::nuget_version::NugetVersionRange),
    Go(brokk_bifrost_go::version::GoVersionRange),
    Ruby(brokk_bifrost_ruby::version::RubyVersionRange),
    Composer(brokk_bifrost_php::version::ComposerVersionRange),
    Maven(MavenVersionRange),
}

/// Parse one validated range with its ecosystem's own version semantics.
fn version_range(ecosystem: &str, requirement: &str) -> VersionRange {
    match ecosystem {
        "npm" => VersionRange::Npm(
            brokk_bifrost_js_ts::npm_version::NpmVersionRange::parse(requirement)
                .expect("validated npm range"),
        ),
        "nuget" => VersionRange::Nuget(
            brokk_bifrost_csharp::nuget_version::NugetVersionRange::parse(requirement)
                .expect("validated NuGet range"),
        ),
        brokk_bifrost_go::version::GO_MODULE_ECOSYSTEM
        | brokk_bifrost_go::version::GO_TOOLCHAIN_ECOSYSTEM => VersionRange::Go(
            brokk_bifrost_go::version::GoVersionRange::parse(ecosystem, requirement)
                .expect("validated Go range"),
        ),
        brokk_bifrost_ruby::version::RUBYGEMS_ECOSYSTEM
        | brokk_bifrost_ruby::version::RUBY_TOOLCHAIN_ECOSYSTEM => VersionRange::Ruby(
            brokk_bifrost_ruby::version::RubyVersionRange::parse(ecosystem, requirement)
                .expect("validated Ruby range"),
        ),
        brokk_bifrost_php::version::COMPOSER_ECOSYSTEM
        | brokk_bifrost_php::version::PHP_TOOLCHAIN_ECOSYSTEM => VersionRange::Composer(
            brokk_bifrost_php::version::ComposerVersionRange::parse(ecosystem, requirement)
                .expect("validated Composer range"),
        ),
        brokk_bifrost_jvm::version::MAVEN_ECOSYSTEM
        | brokk_bifrost_jvm::version::JVM_TOOLCHAIN_ECOSYSTEM => VersionRange::Maven(
            MavenVersionRange::parse(ecosystem, requirement).expect("validated Maven range"),
        ),
        "cargo" | brokk_bifrost_rust::ecosystem::RUST_TOOLCHAIN_ECOSYSTEM => VersionRange::Cargo(
            semver::VersionReq::parse(requirement).expect("validated Cargo range"),
        ),
        _ => unreachable!("version range ecosystems are validated"),
    }
}
/// Reuse the seed's strict ecosystem-specific version interpretation for a
/// mitigation on this exact row. Unsupported evidence stays unknown.
pub(super) fn mitigation_version_predicate(
    ecosystem: &str,
    requirements: &[String],
) -> impl Fn(&DependencyEvidence) -> Option<bool> {
    let ranges = requirements
        .iter()
        .map(|requirement| version_range(ecosystem, requirement))
        .collect::<Vec<_>>();
    let filter = DependencyEvidenceFilter {
        ecosystems: vec![ecosystem.to_owned()],
        ..Default::default()
    };
    move |row| matches(row, &filter, &ranges).ok()
}

/// Why a row's predicate is unknown: the predicate's name and the reason.
type Unresolved = (&'static str, String);

fn matches(
    row: &DependencyEvidence,
    filter: &DependencyEvidenceFilter,
    ranges: &[VersionRange],
) -> Result<bool, Unresolved> {
    if !(axis(&filter.ecosystems, Some(&row.ecosystem))
        && axis(&filter.packages, Some(&row.package))
        && axis(&filter.kinds, Some(row.kind.label()))
        && axis(&filter.exact_versions, row.exact_version.as_deref())
        && axis(&filter.sources, row.source.as_deref())
        && axis(&filter.declared_by, row.declared_by.as_deref())
        && axis(&filter.scopes, Some(row.scope.label()))
        && lock_association_matches(row, &filter.lock_associations))
    {
        return Ok(false);
    }
    // Three-valued AND: a definite false on either predicate wins over the
    // other's unknown.
    let features = requests_feature(row, &filter.features).map_err(|e| ("feature", e));
    if features == Ok(false) {
        return Ok(false);
    }
    let version = version_matches(row, ranges).map_err(|e| ("version", e));
    match (features, version) {
        (_, Ok(false)) => Ok(false),
        (Err(unresolved), _) | (_, Err(unresolved)) => Err(unresolved),
        (Ok(_), Ok(true)) => Ok(true),
    }
}

/// Whether a Cargo row's recorded lock association is one of `wanted`. A
/// member owns its direct lock instance and every transitive copy through
/// `declared_by`; the association is what tells them apart (#9919). The
/// producer records it on every declaration and owned lock row, so a row
/// without one (an unowned lock instance) is a definite non-match.
fn lock_association_matches(row: &DependencyEvidence, wanted: &[String]) -> bool {
    wanted.is_empty()
        || row.conditions.iter().any(|condition| {
            condition.kind == "cargo.lock_association" && wanted.contains(&condition.value)
        })
}

/// Whether the manifest that owns this Cargo row requests any of `features`
/// of the row's package. A request is not an enabled build feature, and the
/// absence of an explicit request is a definite `false` only when nothing in
/// the owning manifest can request the feature indirectly: the package's
/// default features (whose list a files-only checkout does not have), a
/// member-level `default-features` setting, a member `[features]` entry that
/// forwards to this dependency, or another requested feature that the
/// package's own feature table may imply. Rows that record no request of
/// their own (an unowned or transitive lock instance) are unknown.
fn requests_feature(row: &DependencyEvidence, features: &[String]) -> Result<bool, String> {
    if features.is_empty() {
        return Ok(true);
    }
    let values = |kind: &'static str| {
        row.conditions
            .iter()
            .filter(move |condition| condition.kind == kind)
            .map(|condition| condition.value.as_str())
    };
    if values("cargo.default_features").next().is_none()
        || values("cargo.lock_association").any(|value| value == "transitive")
    {
        return Err("the row records no feature request of its own".into());
    }
    let requested = values("cargo.requested_feature").collect::<Vec<_>>();
    if requested
        .iter()
        .any(|feature| features.iter().any(|wanted| wanted == feature))
    {
        return Ok(true);
    }
    if values("cargo.default_features")
        .chain(values("cargo.member_default_features"))
        .any(|value| value == "true")
    {
        return Err("default features are enabled and their list is unknown".into());
    }
    let conditional = values("cargo.conditional_requested_feature").collect::<Vec<_>>();
    if !conditional.is_empty() {
        return Err(format!(
            "member feature tables request {conditional:?} when enabled"
        ));
    }
    if !requested.is_empty() {
        return Err(format!(
            "the package's own feature table may imply a requested feature from {requested:?}"
        ));
    }
    Ok(false)
}

/// The exact version of a row the caller selected for a range, else `None`.
fn selected(row: &DependencyEvidence, selected: bool) -> Option<&str> {
    selected.then_some(row.exact_version.as_deref()).flatten()
}

fn version_matches(row: &DependencyEvidence, ranges: &[VersionRange]) -> Result<bool, String> {
    const NO_EXACT: &str = "no complete exact version evidence";
    if ranges.is_empty() {
        return Ok(true);
    }
    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyEvidenceKind;
    if !row.complete
        || !matches!(
            row.kind,
            DependencyEvidenceKind::Locked | DependencyEvidenceKind::Installed
        )
    {
        return Err(NO_EXACT.into());
    }
    // Ecosystem and row selection are decided on the row's scalars; the
    // ecosystem crates own version grammar, order and exact-version matching.
    let mut matched = false;
    for range in ranges {
        matched |= match range {
            VersionRange::Npm(range) => selected(row, row.ecosystem == NPM_ECOSYSTEM)
                .map(|version| range.matches_exact(version))
                .transpose()
                .map_err(|e| e.to_string())?
                .ok_or(NO_EXACT)?,
            VersionRange::Nuget(range) => selected(row, row.ecosystem == NUGET_ECOSYSTEM)
                .map(|version| range.matches_exact(version))
                .transpose()?
                .ok_or(NO_EXACT)?,
            VersionRange::Go(range) => selected(
                row,
                row.ecosystem == range.ecosystem()
                    && range.row_selects_version(&row.package, row.source.as_deref()),
            )
            .map(|version| range.matches_exact(version))
            .transpose()?
            .ok_or(NO_EXACT)?,
            VersionRange::Ruby(range) => selected(
                row,
                row.ecosystem == range.ecosystem()
                    && range.row_selects_version(
                        row.conditions
                            .iter()
                            .map(|condition| (condition.kind.as_str(), condition.value.as_str())),
                    ),
            )
            .map(|version| range.matches_exact(version))
            .transpose()?
            .ok_or(NO_EXACT)?,
            VersionRange::Composer(range) => selected(
                row,
                row.ecosystem == range.ecosystem()
                    && range.row_selects_version(row.source.as_deref()),
            )
            .and_then(|version| range.matches_exact(version))
            .ok_or(NO_EXACT)?,
            VersionRange::Maven(range) => {
                selected(row, MavenVersionRange::is_maven_ecosystem(&row.ecosystem))
                    .map(|version| range.matches_exact(version))
                    .transpose()?
                    .ok_or(NO_EXACT)?
            }
            VersionRange::Cargo(range) => {
                let raw = row.exact_version.as_deref().ok_or(NO_EXACT)?;
                let version = semver::Version::parse(raw).map_err(|e| e.to_string())?;
                range.matches(&version)
            }
        };
    }
    Ok(matched)
}
fn dependency_gap_diagnostic(gap: &DependencyEvidenceGap) -> CodeQueryDiagnostic {
    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        // A dependency-evidence gap has no call-binding refusal site.
        origin_paths: DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness: Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language: "workspace",
        message: brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
            format_args!(
                "dependency evidence {:?} at {}:{}..{}: {}",
                gap.kind,
                crate::path_utils::workspace_relative_slash_path(&gap.build_file),
                gap.byte_range.start,
                gap.byte_range.end,
                gap.message
            ),
            format_args!(
                "dependency evidence {:?} is incomplete; detail_kind=DependencyEvidenceGap; omitted_source_context_items=1",
                gap.kind
            ),
            std::iter::once(gap),
        ),
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    })
}

pub(super) fn execute_dependency_evidence_seed(
    seed: &DependencyEvidenceSeed,
    terminal_cap: Option<usize>,
    state: &mut QueryExecutionState<'_>,
    limits: CodeQueryExecutionLimits,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> PlanExecution {
    if state
        .cancellation
        .is_some_and(CancellationToken::is_cancelled)
    {
        return PlanExecution::cancelled();
    }
    let cap = terminal_cap.unwrap_or(limits.max_pipeline_rows).min(
        limits
            .max_pipeline_rows
            .saturating_sub(state.budget.pipeline_rows),
    );
    let ranges = seed
        .filter
        .version_ranges
        .iter()
        .map(|range| version_range(&seed.filter.ecosystems[0], range))
        .collect::<Vec<_>>();
    let evidence = match state
        .analyzer
        .dependency_file_evidence_for_ecosystems(&seed.filter.ecosystems)
    {
        Ok(evidence) => evidence,
        Err(error) => {
            brokk_bifrost_core::profiling::note_with(|| {
                format!(
                    "policy.units unbounded origin={}:{} cause=provider:dependency_evidence detail={error:?}",
                    file!(),
                    line!()
                )
            });
            state.mark_execution_dependent();
            diagnostics.push(super::QueryExecutionState::diagnostic(
                state.analyzer,
                CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                    origin_paths: DiagnosticOriginPaths::Global,
                    ambiguity_sites: Vec::new(),
                    has_non_utf8_refusal: false,
                    refusal_sites: Default::default(),
                    undecided_call_sites: Default::default(),
                    call_relation_facts: None,
                    uses_omissions: Vec::new(),
                    incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                        brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                    ),
                    related: Vec::new(),
                    source: None,
                    code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language: "workspace",
                    message: brokk_bifrost_core::bounded_prose!(
                        "static dependency publication is unavailable: {error}"
                    ),
                    exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
                    step_index: None,
                    step_op: None,
                    no_rows_reason: None,
                    cause_codes: Vec::new(),
                }),
                Some(DerivationExecutionCause::Provider),
            ));
            return PlanExecution::truncated();
        }
    };
    let mut incomplete = !evidence.complete();
    for gap in &evidence.gaps {
        diagnostics.push(dependency_gap_diagnostic(gap));
    }
    let locations = match state
        .analyzer
        .dependency_file_locations_for_ecosystems(&seed.filter.ecosystems)
    {
        Ok(locations) => locations.into_iter().collect::<HashMap<_, _>>(),
        Err(error) => {
            incomplete = true;
            diagnostics.push(super::QueryExecutionState::diagnostic(
                state.analyzer,
                CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                    origin_paths: DiagnosticOriginPaths::Global,
                    ambiguity_sites: Vec::new(),
                    has_non_utf8_refusal: false,
                    refusal_sites: Default::default(),
                    undecided_call_sites: Default::default(),
                    call_relation_facts: None,
                    uses_omissions: Vec::new(),
                    incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                        brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                    ),
                    related: Vec::new(),
                    source: None,
                    code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language: "workspace",
                    message: brokk_bifrost_core::bounded_prose!(
                        "dependency source presentation proof unavailable: {error}"
                    ),
                    exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
                    step_index: None,
                    step_op: None,
                    no_rows_reason: None,
                    cause_codes: Vec::new(),
                }),
                Some(DerivationExecutionCause::Provider),
            ));
            HashMap::default()
        }
    };
    let mut rows = Vec::new();
    let mut indexes = HashMap::default();
    let mut reservation = MemoryReservation::new(state.memory_budget.clone());
    let mut index_reservation = MemoryReservation::new(state.memory_budget.clone());
    let mut truncated = incomplete;
    let mut missing_location_reported = false;
    for row in evidence.rows {
        if state
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
        {
            return PlanExecution::cancelled();
        }
        let file = ProjectFile::new(state.analyzer.project().root(), row.build_file.clone());
        if !seed.where_globs.matches(&rel_path_string(&file)) {
            continue;
        }
        match matches(&row, &seed.filter, &ranges) {
            Ok(true) => {}
            Ok(false) => continue,
            Err((predicate, reason)) => {
                truncated = true;
                diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                    origin_paths: DiagnosticOriginPaths::Global,
                    ambiguity_sites: Vec::new(),
                    has_non_utf8_refusal: false,
                    refusal_sites: Default::default(),
                    undecided_call_sites: Default::default(),
                    call_relation_facts: None,
                    uses_omissions: Vec::new(),
                    incompleteness: Incompleteness::Content,
                    related: Vec::new(),
                    source: None,
                    code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language: "workspace",
                    message: brokk_bifrost_core::bounded_prose!(
                        "dependency {predicate} predicate unresolved for {} at {}: {reason}",
                        row.id(),
                        crate::path_utils::workspace_relative_slash_path(&row.build_file),
                    ),
                    exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
                    step_index: None,
                    step_op: None,
                    no_rows_reason: None,
                    cause_codes: Vec::new(),
                }));
                continue;
            }
        }
        if !locations.contains_key(&row.id()) && !missing_location_reported {
            missing_location_reported = true;
            truncated = true;
            diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: Incompleteness::Content,
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: "workspace",
                message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                    "selected dependency rows lack retained source presentation proof",
                ),
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            }));
        }
        if rows.len() >= cap {
            truncated = true;
            push_pipeline_budget_diagnostic(diagnostics, &state.budget);
            break;
        }
        state.budget.pipeline_rows = state.budget.pipeline_rows.saturating_add(1);
        if let Err(exceeded) = insert_pipeline_row_budgeted(
            &mut rows,
            &mut indexes,
            PipelineValue::DependencyEvidence(DependencyEvidenceValue {
                location: locations.get(&row.id()).copied(),
                row: Arc::new(row),
                file,
            }),
            Vec::new(),
            false,
            &mut reservation,
            &mut index_reservation,
            &mut state.seed_cache,
        ) {
            push_memory_budget_diagnostic(diagnostics, exceeded, "dependency_evidence");
            state.mark_execution_dependent();
            truncated = true;
            break;
        }
    }
    PlanExecution::new(rows, truncated, reservation)
}
pub(super) fn public_row(value: &DependencyEvidenceValue) -> results::CodeQueryDependencyEvidence {
    let row = &value.row;
    results::CodeQueryDependencyEvidence {
        id: row.id(),
        path: rel_path_string(&value.file),
        ecosystem: row.ecosystem.clone(),
        package: row.package.clone(),
        evidence_kind: row.kind.label().into(),
        version_requirement: row.version_requirement.clone(),
        exact_version: row.exact_version.clone(),
        source: row.source.clone(),
        locator: row.locator.clone(),
        declared_by: row.declared_by.clone(),
        scope: row.scope.label().into(),
        conditions: row
            .conditions
            .iter()
            .map(|c| results::CodeQueryDependencyCondition {
                kind: c.kind.clone(),
                value: c.value.clone(),
            })
            .collect(),
        source_digest: row.source_digest.clone(),
        range: value.display_range(),
        start_byte: row.byte_range.start,
        end_byte: row.byte_range.end,
        complete: row.complete,
    }
}

pub(super) fn evidence_key(value: &DependencyEvidenceValue) -> DetailedCodeQueryKey {
    let row = &value.row;
    DetailedCodeQueryKey::DependencyEvidence {
        id: row.id(),
        ecosystem: row.ecosystem.clone(),
        package: row.package.clone(),
        evidence_kind: row.kind.label().into(),
        scope: row.scope.label().into(),
        source_digest: row.source_digest.clone(),
        version_requirement: row.version_requirement.clone(),
        exact_version: row.exact_version.clone(),
        source: row.source.clone(),
        declared_by: row.declared_by.clone(),
    }
}

#[cfg(test)]
mod diagnostic_prose_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyEvidenceGapKind;
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21506: dependency ecosystem vocabulary must map to publishing languages"
    )]
    fn dependency_evidence_21506_vocabulary() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::dependency_evidence_languages_for_ecosystems as languages;
        for ecosystem in [
            "cargo",
            brokk_bifrost_rust::ecosystem::RUST_TOOLCHAIN_ECOSYSTEM,
            NPM_ECOSYSTEM,
            "npm-toolchain",
            NUGET_ECOSYSTEM,
            brokk_bifrost_go::version::GO_MODULE_ECOSYSTEM,
            brokk_bifrost_go::version::GO_TOOLCHAIN_ECOSYSTEM,
            brokk_bifrost_ruby::version::RUBYGEMS_ECOSYSTEM,
            brokk_bifrost_ruby::version::RUBY_TOOLCHAIN_ECOSYSTEM,
            brokk_bifrost_php::version::COMPOSER_ECOSYSTEM,
            brokk_bifrost_php::version::PHP_TOOLCHAIN_ECOSYSTEM,
            brokk_bifrost_jvm::version::MAVEN_ECOSYSTEM,
            brokk_bifrost_jvm::version::JVM_TOOLCHAIN_ECOSYSTEM,
        ] {
            assert!(languages(&[ecosystem.to_owned()]).is_some(), "{ecosystem}");
        }
        assert!(languages(&[]).is_none());
        assert!(languages(&["cargo".into(), "unknown".into()]).is_none());
        assert!(languages(&["Cargo".into()]).is_none());
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12527: a forwarded dependency gap can carry an upstream collection beyond the prose bound"
    )]
    fn dependency_gap_prose_retains_typed_gap_and_cause() {
        let mut gap = DependencyEvidenceGap {
            kind: DependencyEvidenceGapKind::Conflict,
            build_file: std::path::PathBuf::from("Cargo.toml"),
            byte_range: 1..2,
            message: "two declarations".into(),
        };
        let fitting = dependency_gap_diagnostic(&gap);
        assert_eq!(
            fitting.message,
            "dependency evidence Conflict at Cargo.toml:1..2: two declarations"
        );
        gap.message = "x".repeat(10_000);
        let bounded = dependency_gap_diagnostic(&gap);
        assert_eq!(bounded.code, fitting.code);
        assert_eq!(bounded.impact, fitting.impact);
        assert_eq!(bounded.incompleteness, fitting.incompleteness);
        assert_eq!(bounded.incompleteness, Incompleteness::Content);
        assert!(
            bounded.message.len()
                <= brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES
        );
        assert!(bounded.message.contains("Conflict"));
        assert!(
            bounded
                .message
                .contains("detail_kind=DependencyEvidenceGap")
        );
        assert!(bounded.message.ends_with("omitted_items=1"));
    }
}
