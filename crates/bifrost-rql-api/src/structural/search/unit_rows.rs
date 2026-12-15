use crate::structural::DetailedCodeQueryDomain;
use crate::structural::results::{self, *};
use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use brokk_bifrost_analysis::analyzer::*;
use brokk_bifrost_core::path_utils::rel_path_string;
use serde::{Deserialize, Serialize};
use std::path::Path;
/// The dedup identity of one rendered row, over stable identities only.
///
/// This is the projection of the executor's private `PipelineKey`: every arm
/// is rendered over workspace-relative paths, content-derived declaration
/// identities, mount-free semantic wire ids, and the typed keys' own stable
/// fields. Nothing that carries a workspace root or a process-local handle
/// address enters it, so the same row keyed at two different roots -- a head
/// workspace and a base revision exported to a temporary directory -- projects
/// to the same key.
///
/// The rendering is structured rather than concatenated: `arm` names the row
/// family and `parts` are that family's identity fields in a fixed order, so
/// no separator convention can make two different rows compare equal.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UnitRowKey {
    arm: Box<str>,
    parts: Vec<Box<str>>,
}

impl UnitRowKey {
    #[doc(hidden)]
    pub fn new(arm: Box<str>, parts: Vec<Box<str>>) -> Self {
        Self { arm, parts }
    }
    #[doc(hidden)]
    pub fn into_parts(self) -> (Box<str>, Vec<Box<str>>) {
        (self.arm, self.parts)
    }
    #[doc(hidden)]
    pub fn heap_bytes(&self) -> usize {
        self.arm.len()
            + self.parts.capacity() * std::mem::size_of::<Box<str>>()
            + self.parts.iter().map(|part| part.len()).sum::<usize>()
    }

    /// The row family this key addresses.
    pub fn arm(&self) -> &str {
        &self.arm
    }

    /// The family's identity fields, in the family's own declared order.
    pub fn parts(&self) -> &[Box<str>] {
        &self.parts
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoundedMemberRow {
    #[doc(hidden)]
    pub identity: UnitRowKey,
    #[doc(hidden)]
    pub depth: usize,
}

/// The bounded traversal's own member rows, retained before suffix projection.
/// Only stable declaration identities are retained, not duplicate rendered rows,
/// provenance or evidence. Depth-zero seeds are member rows too.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoundedCallAnswer {
    #[doc(hidden)]
    pub traversal: String,
    #[doc(hidden)]
    pub members: Vec<BoundedMemberRow>,
    #[doc(hidden)]
    pub bound: usize,
    #[doc(hidden)]
    pub frontier: Vec<(UnitRowKey, UnitRowKey)>,
    #[doc(hidden)]
    pub undecided_frontier: Vec<UnitRowKey>,
    #[doc(hidden)]
    pub membership_unknown: bool,
    #[serde(default)]
    #[doc(hidden)]
    pub budget_stopped: bool,
}

impl BoundedCallAnswer {
    pub fn status(&self) -> DepthBoundStatus {
        if self.membership_unknown {
            DepthBoundStatus::Unknown
        } else if !self.frontier.is_empty() {
            DepthBoundStatus::Reached
        } else if !self.undecided_frontier.is_empty() || self.budget_stopped {
            DepthBoundStatus::Unknown
        } else {
            DepthBoundStatus::NotReached
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitRowEvidence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_path_evidence: Option<CallPathEvidence>,
    pub domain: DetailedCodeQueryDomain,
    pub key: DetailedCodeQueryKey,
    pub rel_path: Box<str>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nonportable_native_path: bool,
    pub byte_span: Option<std::ops::Range<usize>>,
    pub stable_owner_candidate: Option<CodeQueryStableOwnerCandidate>,
    pub identities: UnitRowIdentities,
    pub source_slice_sha256: Option<[u8; 32]>,
    pub provenance: Vec<UnitRowProvenance>,
    /// See `DetailedCodeQueryEvidence::source_occurrence`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_occurrence: Option<u32>,
}

/// One provenance trace of a row, projected like its evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitRowProvenance {
    pub branch: Vec<usize>,
    pub seed: UnitRowProvenanceRef,
    pub steps: Vec<UnitRowProvenanceStep>,
}

/// One step of a provenance trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitRowProvenanceStep {
    pub op: String,
    pub result: UnitRowProvenanceRef,
    pub via: Option<UnitRowProvenanceRef>,
}

/// One value a provenance trace passed through.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitRowProvenanceRef {
    pub domain: DetailedCodeQueryDomain,
    pub key: DetailedCodeQueryKey,
    pub rel_path: Box<str>,
    pub byte_span: Option<std::ops::Range<usize>>,
    pub display_range: Option<CodeQueryRange>,
    pub identities: UnitRowIdentities,
    pub source_slice_sha256: Option<[u8; 32]>,
}

/// The provenance identities a row or trace value carries.
// Adjacently tagged rather than internally tagged like its siblings: two of
// these variants are newtypes over an optional, and an internally tagged
// newtype variant containing an optional has no map form to write the tag
// into. The alternative -- giving those two variants a named field -- would
// rename the same value at twenty call sites to change one serialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "identities", content = "identity", rename_all = "snake_case")]
pub enum UnitRowIdentities {
    None,
    Primary(Option<UnitRowIdentityCandidate>),
    ReferenceTarget(Option<UnitRowIdentityCandidate>),
    Call {
        caller: Option<UnitRowIdentityCandidate>,
        callee: Option<UnitRowIdentityCandidate>,
    },
}

/// One stable owner candidate and the file it was found in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitRowIdentityCandidate {
    pub rel_path: Box<str>,
    pub candidate: CodeQueryStableOwnerCandidate,
}

fn project_provenance_ref_fields(
    domain: DetailedCodeQueryDomain,
    key: &DetailedCodeQueryKey,
    file: &ProjectFile,
    byte_span: &Option<std::ops::Range<usize>>,
    display_range: Option<CodeQueryRange>,
    identities: &DetailedCodeQueryProvenanceIdentities,
    source_slice_sha256: Option<[u8; 32]>,
) -> UnitRowProvenanceRef {
    UnitRowProvenanceRef {
        domain,
        key: key.clone(),
        rel_path: Box::from(rel_path_string(file).as_str()),
        byte_span: byte_span.clone(),
        display_range,
        identities: UnitRowIdentities::project(identities),
        source_slice_sha256,
    }
}

#[allow(clippy::too_many_arguments)]
fn detailed_provenance_ref_fields(
    domain: DetailedCodeQueryDomain,
    key: &DetailedCodeQueryKey,
    rel_path: &str,
    byte_span: &Option<std::ops::Range<usize>>,
    display_range: Option<CodeQueryRange>,
    identities: &UnitRowIdentities,
    source_slice_sha256: Option<[u8; 32]>,
    root: &Path,
) -> DetailedCodeQueryProvenanceRefEvidence {
    DetailedCodeQueryProvenanceRefEvidence {
        domain,
        key: key.clone(),
        file: ProjectFile::new(root, Path::new(rel_path)),
        byte_span: byte_span.clone(),
        display_range,
        identities: identities.clone().into_detailed(root),
        source_slice_sha256,
    }
}

impl UnitRowEvidence {
    /// Project one execution's evidence row.
    pub fn project(evidence: &DetailedCodeQueryEvidence) -> Self {
        let reference = project_provenance_ref_fields(
            evidence.domain,
            &evidence.key,
            &evidence.file,
            &evidence.byte_span,
            None,
            &evidence.identities,
            evidence.source_slice_sha256,
        );
        Self {
            domain: reference.domain,
            key: reference.key,
            rel_path: reference.rel_path,
            nonportable_native_path: WorkspaceRelativePath::try_from_path(evidence.file.rel_path())
                .is_err(),
            byte_span: reference.byte_span,
            call_path_evidence: evidence.call_path_evidence.clone(),
            stable_owner_candidate: evidence.stable_owner_candidate.clone(),
            identities: reference.identities,
            source_slice_sha256: reference.source_slice_sha256,
            provenance: evidence
                .provenance
                .iter()
                .map(UnitRowProvenance::project)
                .collect(),
            source_occurrence: evidence.source_occurrence,
        }
    }

    /// Rebuild the executor's evidence row against a workspace root.
    ///
    /// `decorated_parameter` is always `None`: a plan whose rows need it is
    /// never partitioned, so no unit row ever carried one to lose.
    pub fn to_detailed(&self, root: &Path, result_index: usize) -> DetailedCodeQueryEvidence {
        let reference = detailed_provenance_ref_fields(
            self.domain,
            &self.key,
            &self.rel_path,
            &self.byte_span,
            None,
            &self.identities,
            self.source_slice_sha256,
            root,
        );
        DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: reference.domain,
            key: reference.key,
            file: reference.file,
            byte_span: reference.byte_span,
            stable_owner_candidate: self.stable_owner_candidate.clone(),
            identities: reference.identities,
            source_slice_sha256: reference.source_slice_sha256,
            provenance: self
                .provenance
                .iter()
                .map(|provenance| provenance.to_detailed(root))
                .collect(),
            source_occurrence: self.source_occurrence,
            decorated_parameter: None,
            call_path_evidence: self.call_path_evidence.clone(),
            runtime_keyed_read: None,
        }
    }
}

impl UnitRowProvenance {
    /// Project one execution's provenance trace.
    pub fn project(provenance: &DetailedCodeQueryProvenanceEvidence) -> Self {
        let (branch, seed, steps) = project_provenance_trace(
            &provenance.branch,
            &provenance.seed,
            provenance.steps.iter(),
            UnitRowProvenanceRef::project,
            |step| UnitRowProvenanceStep {
                op: step.op.clone(),
                result: UnitRowProvenanceRef::project(&step.result),
                via: step.via.as_ref().map(UnitRowProvenanceRef::project),
            },
        );
        Self {
            branch,
            seed,
            steps,
        }
    }

    fn to_detailed(&self, root: &Path) -> DetailedCodeQueryProvenanceEvidence {
        DetailedCodeQueryProvenanceEvidence {
            branch: self.branch.clone(),
            seed: self.seed.to_detailed(root),
            steps: self
                .steps
                .iter()
                .map(|step| DetailedCodeQueryProvenanceStepEvidence {
                    op: step.op.clone(),
                    result: step.result.to_detailed(root),
                    via: step.via.as_ref().map(|via| via.to_detailed(root)),
                })
                .collect(),
        }
    }
}

fn project_provenance_trace<Seed, Step, ProjectedSeed, ProjectedStep>(
    branch: &[usize],
    seed: &Seed,
    steps: impl Iterator<Item = Step>,
    project_seed: impl Fn(&Seed) -> ProjectedSeed,
    project_step: impl FnMut(Step) -> ProjectedStep,
) -> (Vec<usize>, ProjectedSeed, Vec<ProjectedStep>) {
    (
        branch.to_vec(),
        project_seed(seed),
        steps.map(project_step).collect(),
    )
}

impl UnitRowProvenanceRef {
    fn project(reference: &DetailedCodeQueryProvenanceRefEvidence) -> Self {
        project_provenance_ref_fields(
            reference.domain,
            &reference.key,
            &reference.file,
            &reference.byte_span,
            reference.display_range,
            &reference.identities,
            reference.source_slice_sha256,
        )
    }

    fn to_detailed(&self, root: &Path) -> DetailedCodeQueryProvenanceRefEvidence {
        detailed_provenance_ref_fields(
            self.domain,
            &self.key,
            &self.rel_path,
            &self.byte_span,
            self.display_range,
            &self.identities,
            self.source_slice_sha256,
            root,
        )
    }
}

impl UnitRowIdentities {
    fn project(identities: &DetailedCodeQueryProvenanceIdentities) -> Self {
        let candidate = |candidate: &Option<DetailedCodeQueryIdentityCandidate>| {
            candidate
                .as_ref()
                .map(|candidate| UnitRowIdentityCandidate {
                    rel_path: Box::from(rel_path_string(&candidate.file).as_str()),
                    candidate: candidate.candidate.clone(),
                })
        };
        match identities {
            DetailedCodeQueryProvenanceIdentities::None => Self::None,
            DetailedCodeQueryProvenanceIdentities::Primary(value) => {
                Self::Primary(candidate(value))
            }
            DetailedCodeQueryProvenanceIdentities::ReferenceTarget(value) => {
                Self::ReferenceTarget(candidate(value))
            }
            DetailedCodeQueryProvenanceIdentities::Call { caller, callee } => Self::Call {
                caller: candidate(caller),
                callee: candidate(callee),
            },
        }
    }

    fn into_detailed(self, root: &Path) -> DetailedCodeQueryProvenanceIdentities {
        let candidate = |candidate: Option<UnitRowIdentityCandidate>| {
            candidate.map(|candidate| DetailedCodeQueryIdentityCandidate {
                file: ProjectFile::new(root, Path::new(candidate.rel_path.as_ref())),
                candidate: candidate.candidate,
            })
        };
        match self {
            Self::None => DetailedCodeQueryProvenanceIdentities::None,
            Self::Primary(value) => {
                DetailedCodeQueryProvenanceIdentities::Primary(candidate(value))
            }
            Self::ReferenceTarget(value) => {
                DetailedCodeQueryProvenanceIdentities::ReferenceTarget(candidate(value))
            }
            Self::Call { caller, callee } => DetailedCodeQueryProvenanceIdentities::Call {
                caller: candidate(caller),
                callee: candidate(callee),
            },
        }
    }
}

/// One rendered row's public value and provenance, projected onto exactly the
/// fields the policy match adapter reads.
///
/// `CodeQueryResultItem` cannot round-trip: its value tree spells 196 static
/// labels across 118 public wire types, so a `Deserialize` implementation
/// would mean re-interning every one of them. The adapter reads a small,
/// closed subset of that tree -- a domain, a path, a display range, and a
/// handful of per-family identity and status fields -- so a unit's product
/// carries that subset and nothing else. The projection is exhaustive by
/// construction: a new row family cannot reach the adapter as a silently
/// unsupported row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitRowItem {
    pub domain: DetailedCodeQueryDomain,
    pub path: Box<str>,
    pub range: Option<CodeQueryRange>,
    /// The row-level semantic evidence object exactly as live query transports
    /// publish it. Absent for row families whose status fields describe a
    /// different domain fact rather than analysis evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<CodeQuerySemanticEvidence>,
    /// What the analysis that produced this row proves about the rows of the
    /// same partition it did not return, and which partition that is (#3205).
    ///
    /// Carried unconditionally rather than derived from `fields`: a query
    /// projection may drop the status column the coverage was derived from, and
    /// a relation whose projection hid its solver outcome must not read as
    /// exhaustive. Absent for a family that runs no solver, whose coverage is
    /// the executed query's own envelope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<CodeQueryRowCoverage>,
    /// Every scalar the row's domain declares and this row carries, in the
    /// domain's own declaration order.
    ///
    /// Together with `unknown_fields`, this carries the row's ordinary
    /// addressable surface. An unprepared explicit-demand-only field remains
    /// unavailable on lookup without being enumerated. This is carried because a relational
    /// assertion reads its bindings' rows by field name, and it reads them
    /// from the merged product of units rather than from a live execution.
    /// Optional fields the row does not carry are absent rather than null, the
    /// same answer the live row gives.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<UnitRowField>,
    /// Projected output names in schema order. Empty means the domain's native
    /// public schema; a non-empty list is the exact query projection schema.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub projected_field_names: Vec<Box<str>>,
    /// Registered fields whose evidence is unavailable. Preserve this across
    /// unit reuse so a cached unknown cannot become an ordinary absent value.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown_fields: Vec<UnitRowUnknownField>,
    /// The per-family fields the policy match adapter reads, or `None` for an
    /// analysis-only row the adapter refuses before reading any field of it.
    pub terminal: Option<UnitRowItemTerminal>,
    pub provenance: Vec<UnitRowItemProvenance>,
    pub provenance_truncated: bool,
}

impl UnitRowItem {
    #[doc(hidden)]
    pub fn cap_complete_flow_endpoint(
        &mut self,
        projection: &[crate::query::QueryRowProjectionColumn],
        status: CodeQueryFlowStatus,
        reason: &'static str,
    ) {
        let mut apply = |names: &mut dyn Iterator<Item = (&str, &str)>| {
            let mut next = 0;
            for (source, name) in names {
                let field = match source {
                    "status" => UnitRowScalar::ConstrainedEnum(status.label().into()),
                    "reason" => UnitRowScalar::String(reason.into()),
                    _ => {
                        next +=
                            usize::from(self.fields.get(next).is_some_and(|f| &*f.name == name));
                        continue;
                    }
                };
                if let Some(existing) = self.fields.get_mut(next).filter(|f| &*f.name == name) {
                    existing.value = field;
                } else {
                    self.fields.insert(
                        next,
                        UnitRowField {
                            name: name.into(),
                            value: field,
                        },
                    );
                }
                next += 1;
            }
        };
        if projection.is_empty() {
            apply(
                &mut self
                    .domain
                    .row_fields()
                    .iter()
                    .map(|field| (field.name, field.name)),
            );
        } else {
            apply(
                &mut projection
                    .iter()
                    .map(|column| (column.source.as_str(), column.name.as_str())),
            );
        }
        self.coverage
            .as_mut()
            .expect("flow endpoints have coverage")
            .extent = results::flow_status_extent(status);
    }

    /// Project one rendered row.
    pub fn project(item: &CodeQueryResultItem) -> Self {
        let domain = item
            .value
            .detailed_domain()
            .expect("policy unit rows must be native; join selectors are rejected");
        let row = item.value.row();
        let mut fields = Vec::new();
        let mut unknown_fields = Vec::new();
        let projected_field_names = item
            .row_projection
            .iter()
            .map(|column| boxed(&column.name))
            .collect::<Vec<_>>();
        let columns = if item.row_projection.is_empty() {
            domain
                .default_row_fields()
                .map(|field| (field.name, field.name))
                .collect::<Vec<_>>()
        } else {
            item.row_projection
                .iter()
                .map(|column| (column.source.as_str(), column.name.as_str()))
                .collect()
        };
        for (source, name) in columns {
            match row.field(source) {
                Ok(Some(value)) => fields.push(UnitRowField {
                    name: boxed(name),
                    value: UnitRowScalar::project(value),
                }),
                Ok(None) => {}
                Err(error) => unknown_fields.push(UnitRowUnknownField {
                    name: boxed(name),
                    reason: error
                        .unknown_reason()
                        .expect("registered fields fail only for unavailable evidence"),
                }),
            }
        }
        Self {
            domain,
            path: boxed(row_path(&item.value)),
            range: item.value.display_range(),
            evidence: row_semantic_evidence(&item.value).cloned(),
            coverage: item.value.row_coverage(),
            fields,
            projected_field_names,
            unknown_fields,
            terminal: UnitRowItemTerminal::project(&item.value),
            provenance: item
                .provenance
                .iter()
                .map(UnitRowItemProvenance::project)
                .collect(),
            provenance_truncated: item.provenance_truncated,
        }
    }

    /// One scalar of this row, by the field name its domain declares.
    ///
    /// The same answer [`CodeQueryRowRef::field`] gives for the row this was
    /// projected from: `Err` for an unregistered field or unavailable evidence,
    /// and `Ok(None)` for a genuinely absent optional value. Unknown evidence
    /// carries a typed reason and must not be interpreted as null.
    fn field_is_registered(&self, name: &str) -> bool {
        if self.projected_field_names.is_empty() {
            self.domain
                .row_fields()
                .iter()
                .any(|field| field.name == name)
        } else {
            self.projected_field_names
                .iter()
                .any(|field| field.as_ref() == name)
        }
    }

    /// Test unavailable evidence without cloning its potentially large cause.
    pub fn field_is_unknown(&self, name: &str) -> bool {
        self.unknown_fields
            .iter()
            .any(|field| field.name.as_ref() == name)
            && self.field_is_registered(name)
    }

    pub fn field(
        &self,
        name: &str,
    ) -> Result<Option<CodeQueryRowScalarRef<'_>>, CodeQueryRowFieldError> {
        if !self.field_is_registered(name) {
            return Err(CodeQueryRowFieldError::unregistered(self.domain, name));
        }
        if let Some(field) = self
            .unknown_fields
            .iter()
            .find(|field| field.name.as_ref() == name)
        {
            return Err(CodeQueryRowFieldError::unknown(
                self.domain,
                name,
                field.reason.clone(),
            ));
        }
        let value = self
            .fields
            .iter()
            .find(|field| field.name.as_ref() == name)
            .map(|field| field.value.borrowed());
        if value.is_none()
            && self.projected_field_names.is_empty()
            && self.domain.is_row_envelope_path_field(name)
        {
            return Ok(Some(CodeQueryRowScalarRef::String(&self.path)));
        }
        if value.is_none()
            && self.domain == DetailedCodeQueryDomain::CallSite
            && name == "self_recursion_bound"
        {
            return Err(CodeQueryRowFieldError::unknown(
                self.domain,
                name,
                CodeQueryRowFieldUnknownReason::SelfRecursionBoundUnavailable,
            ));
        }
        Ok(value)
    }
}

fn row_semantic_evidence(value: &CodeQueryResultValue) -> Option<&CodeQuerySemanticEvidence> {
    match value {
        CodeQueryResultValue::Procedure { value } => Some(&value.evidence),
        CodeQueryResultValue::ProgramPoint { value } => Some(&value.evidence),
        CodeQueryResultValue::ControlEdge { value } => Some(&value.evidence),
        CodeQueryResultValue::TypestateWitness { value } => Some(&value.evidence),
        CodeQueryResultValue::FlowWitness { value } => Some(&value.evidence),
        CodeQueryResultValue::AbsentMemberWitness { value } => Some(&value.evidence),
        CodeQueryResultValue::TaintFinding { value } => Some(&value.evidence),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitRowUnknownField {
    pub name: Box<str>,
    pub reason: CodeQueryRowFieldUnknownReason,
}

/// One scalar of a row's addressable field surface, owned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitRowField {
    pub name: Box<str>,
    pub value: UnitRowScalar,
}

/// The owned form of [`CodeQueryRowScalarRef`].
///
/// The borrowed form is what a live row answers with and what every reader
/// consumes; this is the same value in a shape that survives serialization,
/// and the two convert without loss in either direction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scalar", content = "value", rename_all = "snake_case")]
pub enum UnitRowScalar {
    StableId(Box<str>),
    String(Box<str>),
    StringList(Vec<String>),
    IntegerList(Vec<u64>),
    Integer(u64),
    Boolean(bool),
    ConstrainedEnum(Box<str>),
    DeclarationIdentity(Box<str>),
    SiteValue(crate::structural::results::SiteConstant),
}

impl UnitRowScalar {
    #[doc(hidden)]
    pub fn project(value: CodeQueryRowScalarRef<'_>) -> Self {
        match value {
            CodeQueryRowScalarRef::StableId(value) => Self::StableId(boxed(value)),
            CodeQueryRowScalarRef::String(value) => Self::String(boxed(value)),
            CodeQueryRowScalarRef::StringList(value) => Self::StringList(value.to_vec()),
            CodeQueryRowScalarRef::IntegerList(value) => Self::IntegerList(value.to_vec()),
            CodeQueryRowScalarRef::Integer(value) => Self::Integer(value),
            CodeQueryRowScalarRef::Boolean(value) => Self::Boolean(value),
            CodeQueryRowScalarRef::ConstrainedEnum(value) => Self::ConstrainedEnum(boxed(value)),
            CodeQueryRowScalarRef::DeclarationIdentity(value) => {
                Self::DeclarationIdentity(boxed(value))
            }
            CodeQueryRowScalarRef::SiteValue(value) => Self::SiteValue(value.to_owned()),
        }
    }

    fn borrowed(&self) -> CodeQueryRowScalarRef<'_> {
        match self {
            Self::StableId(value) => CodeQueryRowScalarRef::StableId(value),
            Self::String(value) => CodeQueryRowScalarRef::String(value),
            Self::StringList(value) => CodeQueryRowScalarRef::StringList(value),
            Self::IntegerList(value) => CodeQueryRowScalarRef::IntegerList(value),
            Self::Integer(value) => CodeQueryRowScalarRef::Integer(*value),
            Self::Boolean(value) => CodeQueryRowScalarRef::Boolean(*value),
            Self::ConstrainedEnum(value) => CodeQueryRowScalarRef::ConstrainedEnum(value),
            Self::DeclarationIdentity(value) => CodeQueryRowScalarRef::DeclarationIdentity(value),
            Self::SiteValue(value) => CodeQueryRowScalarRef::SiteValue(value.borrowed()),
        }
    }
}

/// The native directive prologue scope, independent of row projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnitRowDirectiveScope {
    Module,
    Function,
}

/// The per-family fields a presented row carries beyond its domain, path and
/// display range.
///
/// `SourcePosition` is the shared case: a row whose presentation is decided by
/// its domain, path and range alone, and which no terminal result shape names.
/// An analysis-only row gets a source-position terminal only when it has an
/// exact display range; the policy adapter also verifies its paired evidence
/// before using that range as a finding anchor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "terminal_kind", rename_all = "snake_case")]
pub enum UnitRowItemTerminal {
    PythonHierarchyFact {
        id: String,
        root_id: String,
        declaration_id: Option<String>,
        owner_id: Option<String>,
        target_id: Option<String>,
        target_owner_id: Option<String>,
        fact_kind: String,
        outcome: String,
        coverage: String,
        reason: Option<String>,
        ancestry_basis:
            brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonAncestryBasis,
    },
    SourcePosition,
    Directive {
        id: Box<str>,
        scope: UnitRowDirectiveScope,
    },
    RustPointerFinding {
        source_ranges: Vec<CodeQuerySourceSpan>,
        #[serde(default)]
        source_ranges_omitted: brokk_bifrost_core::omission::OmissionCount,
    },
    GenerationSite {
        id: Box<str>,
        ast_id: Option<Box<str>>,
        kind: Box<str>,
    },
    /// A cross-domain row (#3284). The row itself is anchored at its code
    /// row (or at the configuration fact of a configuration witness); the
    /// configuration fact's own exact anchor travels here so a correlated
    /// finding keeps both sides' evidence.
    CrossDomain {
        operator: Box<str>,
        domain: Box<str>,
        configuration: Option<UnitRowConfigurationAnchor>,
        dependency_mitigation: Option<Box<UnitRowDependencyMitigation>>,
    },
    StructuralMatch {
        kind: Box<str>,
        /// The matched node's own range, which is where an assertion subject
        /// row is anchored. Absent when the match carried no node range.
        node_range: Option<CodeQueryRange>,
        /// Every capture the pattern bound, which is the whole of an assertion
        /// subject's join: an assert names a capture, and the capture's AST id
        /// is what the row families are joined on.
        captures: Vec<UnitRowCapture>,
        /// Why the selecting language relation is only a heuristic, when it
        /// is one; the match adapter then reports the finding as possible.
        heuristic: Option<Box<str>>,
    },
    Declaration {
        kind: Box<str>,
        fq_name: Box<str>,
    },
    Binding {
        id: Box<str>,
        ast_id: Option<Box<str>>,
        name: Box<str>,
        kind: Box<str>,
    },
    Occurrence {
        id: Box<str>,
        ast_id: Box<str>,
        class: Box<str>,
        role: Box<str>,
        namespace: Box<str>,
    },
    File,
    ReferenceSite {
        proof: Box<str>,
        target_fq_name: Box<str>,
        usage_kind: Box<str>,
        reference_facets: UnitRowReferenceFacets,
    },
    ReferenceEdge {
        id: Box<str>,
        reference_facets: UnitRowReferenceFacets,
        proof: Box<str>,
        usage_kind: Box<str>,
        site_class: Box<str>,
        owner_relation: Box<str>,
        edge_provenance: Box<str>,
        generation: u64,
    },
    CallSite {
        proof: Box<str>,
        caller_fq_name: Box<str>,
        callee_fq_name: Box<str>,
    },
    ExpressionSite {
        input_kind: Box<str>,
        parameter_index: Option<usize>,
        parameter_name: Option<Box<str>>,
    },
    DecoratedParameter {
        id: Box<str>,
        parameter_id: Box<str>,
        terminal: bool,
        completion: Box<str>,
        coverage: Box<str>,
    },
    JsxAttributeValue {
        id: Box<str>,
        ast_id: Box<str>,
        element_identity: Box<str>,
        coverage: Box<str>,
        reason: Option<Box<str>>,
    },
    FieldWriteValue {
        id: Box<str>,
        assignment_ast_id: Box<str>,
        rhs_ast_id: Box<str>,
        receiver_identity_id: Box<str>,
        member_target_id: Box<str>,
        proof: Box<str>,
        completeness: Box<str>,
        coverage: Box<str>,
    },
    CallResult {
        proof: Box<str>,
    },
    /// A call-effect row selected from a structural seed. It keeps the
    /// effect-domain terminal distinct while exposing the seed captures to
    /// assertion policies that join loop/input evidence after filtering.
    CallEffect {
        captures: Vec<UnitRowCapture>,
    },
    ResultSubjectUse {
        proof: Box<str>,
        completeness: Box<str>,
        outcome: Box<str>,
    },
    AbsentMemberFinding {
        also_fails_at: Vec<UnitRowLocation>,
    },
}

/// Exact source location retained with an absent-member policy row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitRowLocation {
    pub path: Box<str>,
    pub range: CodeQueryRange,
    pub start_byte: u64,
    pub end_byte: u64,
}

/// One capture of a structural match, projected onto the fields a policy joins
/// on.
///
/// The captured text and its start line are not carried: nothing that consumes
/// a projected row reads them, and a row's own evidence already locates it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitRowCapture {
    pub name: Box<str>,
    pub ast_id: Option<Box<str>>,
    /// The captured node's normalized kind, which says whether the capture is
    /// an identifier occurrence at all.
    pub kind: Option<Box<str>>,
    /// The captured node's display region, which is what a containment assert
    /// compares a declaring scope against.
    pub range: Option<CodeQueryRange>,
}

impl UnitRowCapture {
    fn project(capture: &CodeQueryCapture) -> Self {
        Self {
            name: boxed(&capture.name),
            ast_id: capture.ast_id.as_deref().map(boxed),
            kind: capture.kind.map(boxed),
            range: capture.range,
        }
    }
}

/// The exact anchor of the configuration fact a cross-domain row carries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitRowConfigurationAnchor {
    pub path: Box<str>,
    pub start_byte: usize,
    pub end_byte: usize,
    pub range: CodeQueryRange,
}

/// Query-lifetime/persisted unit projection of the dependency relation proof.
/// This carries explicit reviewed mapping and bounded effective-file evidence,
/// never a runtime safety assertion.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitRowDependencyMitigation {
    pub dependency_id: String,
    pub owner: String,
    pub mapping_id: String,
    pub mitigated: bool,
    pub effective: Option<serde_json::Value>,
    pub contributors: Vec<UnitRowConfigurationAnchor>,
}

/// Borrow a public row string as the projection's owned form.
#[doc(hidden)]
pub fn boxed(value: &str) -> Box<str> {
    Box::from(value)
}

impl UnitRowItemTerminal {
    fn project(value: &CodeQueryResultValue) -> Option<Self> {
        let terminal = match value {
            CodeQueryResultValue::Pair { .. } => {
                unreachable!("policy joins are rejected before unit projection")
            }
            CodeQueryResultValue::PythonHierarchyFact { value } => Self::PythonHierarchyFact {
                id: value.id.clone(),
                root_id: value.root_id.clone(),
                declaration_id: value.declaration_id.clone(),
                owner_id: value.owner_id.clone(),
                target_id: value.target_id.clone(),
                target_owner_id: value.target_owner_id.clone(),
                fact_kind: value.fact_kind.to_owned(),
                outcome: value.outcome.to_owned(),
                coverage: value.coverage.to_owned(),
                reason: value.reason.map(str::to_owned),
                ancestry_basis: value.ancestry_basis.clone(),
            },
            CodeQueryResultValue::StructuralMatch { value } => {
                UnitRowItemTerminal::StructuralMatch {
                    kind: boxed(value.kind),
                    node_range: value.node_range,
                    captures: value.captures.iter().map(UnitRowCapture::project).collect(),
                    heuristic: value.heuristic.map(boxed),
                }
            }
            CodeQueryResultValue::Declaration { value } => UnitRowItemTerminal::Declaration {
                kind: boxed(value.kind),
                fq_name: boxed(&value.fq_name),
            },
            CodeQueryResultValue::Binding { value } => UnitRowItemTerminal::Binding {
                id: boxed(&value.id),
                ast_id: value.ast_id.as_deref().map(boxed),
                name: boxed(&value.name),
                kind: boxed(value.kind),
            },
            CodeQueryResultValue::Occurrence { value } => UnitRowItemTerminal::Occurrence {
                id: boxed(&value.id),
                ast_id: boxed(&value.ast_id),
                class: boxed(value.class),
                role: boxed(value.role),
                namespace: boxed(value.namespace),
            },
            CodeQueryResultValue::File { .. } => UnitRowItemTerminal::File,
            CodeQueryResultValue::GenerationSite { value } => UnitRowItemTerminal::GenerationSite {
                id: boxed(&value.id),
                ast_id: value.ast_id.as_deref().map(boxed),
                kind: boxed(value.kind),
            },
            CodeQueryResultValue::ReferenceSite { value } => UnitRowItemTerminal::ReferenceSite {
                proof: boxed(value.proof),
                target_fq_name: boxed(&value.target.fq_name),
                usage_kind: boxed(value.usage_kind),
                reference_facets: (&value.reference_facets).into(),
            },
            CodeQueryResultValue::ReferenceEdge { value } => UnitRowItemTerminal::ReferenceEdge {
                id: boxed(&value.id),
                reference_facets: (&value.reference_facets).into(),
                proof: boxed(value.proof),
                usage_kind: boxed(value.usage_kind),
                site_class: boxed(value.site_class),
                owner_relation: boxed(value.owner_relation),
                edge_provenance: boxed(value.provenance),
                generation: value.generation,
            },
            CodeQueryResultValue::CallSite { value } => UnitRowItemTerminal::CallSite {
                proof: boxed(value.proof),
                caller_fq_name: boxed(&value.caller.fq_name),
                callee_fq_name: boxed(value.callee.as_ref().map_or(
                    value.target_fq_name.as_deref().unwrap_or("<unresolved>"),
                    |callee| callee.fq_name.as_str(),
                )),
            },
            CodeQueryResultValue::ExpressionSite { value } => UnitRowItemTerminal::ExpressionSite {
                input_kind: boxed(value.input_kind),
                parameter_index: value.parameter_index,
                parameter_name: value.parameter_name.as_deref().map(boxed),
            },
            CodeQueryResultValue::DecoratedParameter { value } => {
                UnitRowItemTerminal::DecoratedParameter {
                    id: boxed(&value.id),
                    parameter_id: boxed(&value.parameter_id),
                    terminal: value.terminal,
                    completion: boxed(value.completion),
                    coverage: boxed(value.coverage),
                }
            }
            CodeQueryResultValue::JsxAttributeValue { value } => {
                UnitRowItemTerminal::JsxAttributeValue {
                    id: boxed(&value.id),
                    ast_id: boxed(&value.ast_id),
                    element_identity: boxed(value.element_identity),
                    coverage: boxed(value.coverage),
                    reason: value.reason.map(boxed),
                }
            }
            CodeQueryResultValue::FieldWriteValue { value } => {
                UnitRowItemTerminal::FieldWriteValue {
                    id: boxed(&value.id),
                    assignment_ast_id: boxed(&value.assignment_ast_id),
                    rhs_ast_id: boxed(&value.rhs_ast_id),
                    receiver_identity_id: boxed(&value.receiver_identity_id),
                    member_target_id: boxed(&value.member_target_id),
                    proof: boxed(value.proof),
                    completeness: boxed(value.completeness),
                    coverage: boxed(value.coverage),
                }
            }
            CodeQueryResultValue::RuntimeKeyedReadValue { .. } => {
                UnitRowItemTerminal::SourcePosition
            }
            CodeQueryResultValue::CallResult { value } => UnitRowItemTerminal::CallResult {
                proof: boxed(value.proof),
            },
            CodeQueryResultValue::CallEffect { value } => {
                if value.captures.is_empty() {
                    return None;
                }
                UnitRowItemTerminal::CallEffect {
                    captures: value.captures.iter().map(UnitRowCapture::project).collect(),
                }
            }
            CodeQueryResultValue::ResultSubjectUse { value } => {
                UnitRowItemTerminal::ResultSubjectUse {
                    proof: boxed(value.proof),
                    completeness: boxed(value.completeness),
                    outcome: boxed(value.outcome.label()),
                }
            }
            CodeQueryResultValue::AbsentMemberFinding { value } => {
                UnitRowItemTerminal::AbsentMemberFinding {
                    also_fails_at: value
                        .also_fails_at_locations
                        .iter()
                        .map(|location| UnitRowLocation {
                            path: boxed(&location.path),
                            range: location.range,
                            start_byte: u64::try_from(location.start_byte)
                                .expect("source byte offsets fit in u64"),
                            end_byte: u64::try_from(location.end_byte)
                                .expect("source byte offsets fit in u64"),
                        })
                        .collect(),
                }
            }
            CodeQueryResultValue::Directive { value } => UnitRowItemTerminal::Directive {
                id: boxed(&value.id),
                scope: match value.scope {
                    "module" => UnitRowDirectiveScope::Module,
                    "function" => UnitRowDirectiveScope::Function,
                    other => unreachable!("invalid directive scope: {other}"),
                },
            },
            CodeQueryResultValue::GuardedPath { .. }
            | CodeQueryResultValue::ContractCase { .. }
            | CodeQueryResultValue::ValueTransfer { .. } => return None,
            CodeQueryResultValue::LexicalScope { .. }
            | CodeQueryResultValue::ResolutionCandidate { .. }
            | CodeQueryResultValue::StateEvent { .. }
            | CodeQueryResultValue::BindingInitializerCall { .. }
            | CodeQueryResultValue::FieldWrite { .. }
            | CodeQueryResultValue::FieldRead { .. }
            | CodeQueryResultValue::RewritePath { .. }
            | CodeQueryResultValue::FlowRelation { .. }
            | CodeQueryResultValue::ControlRelation { .. }
            | CodeQueryResultValue::BranchRelation { .. }
            | CodeQueryResultValue::CppExpression { .. }
            | CodeQueryResultValue::LoopRelation { .. }
            | CodeQueryResultValue::FailureHandlerState { .. }
            | CodeQueryResultValue::StatementReachability { .. }
            | CodeQueryResultValue::PendingCleanupFlow { .. }
            | CodeQueryResultValue::PythonRuleFact { .. }
            | CodeQueryResultValue::RustMarkerImpl { .. }
            | CodeQueryResultValue::Guard { .. }
            | CodeQueryResultValue::LockHeld { .. }
            | CodeQueryResultValue::QualifiedPath { .. }
            | CodeQueryResultValue::Export { .. }
            | CodeQueryResultValue::DeclarationState { .. }
            | CodeQueryResultValue::PathSegment { .. }
            | CodeQueryResultValue::SourceSet { .. }
            | CodeQueryResultValue::BuildTarget { .. }
            | CodeQueryResultValue::FileTargetOwnership { .. }
            | CodeQueryResultValue::TopologyEdge { .. }
            | CodeQueryResultValue::BuildConfiguration { .. }
            | CodeQueryResultValue::DependencyEvidence { .. }
            | CodeQueryResultValue::ConfigurationFact { .. } => UnitRowItemTerminal::SourcePosition,
            CodeQueryResultValue::RustPointerFinding { value } => {
                UnitRowItemTerminal::RustPointerFinding {
                    source_ranges: value.source_ranges.clone(),
                    source_ranges_omitted: value.source_ranges_omitted,
                }
            }
            CodeQueryResultValue::CrossDomain { value } => UnitRowItemTerminal::CrossDomain {
                operator: boxed(value.operator),
                domain: boxed(value.domain),
                dependency_mitigation: value.mitigated.map(|mitigated| {
                    Box::new(UnitRowDependencyMitigation {
                        dependency_id: value
                            .dependency_id
                            .clone()
                            .expect("dependency mitigation witnesses carry dependency identity"),
                        owner: value
                            .owner
                            .clone()
                            .expect("dependency mitigation witnesses carry owner mapping"),
                        mapping_id: value
                            .mapping_id
                            .clone()
                            .expect("dependency mitigation witnesses carry mapping identity"),
                        mitigated,
                        effective: value.effective_configuration.as_ref().map(|effective| {
                            serde_json::to_value(effective)
                                .expect("canonical effective configuration serializes")
                        }),
                        contributors: value
                            .configuration_contributors
                            .iter()
                            .map(|fact| UnitRowConfigurationAnchor {
                                path: boxed(&fact.path),
                                start_byte: fact.start_byte,
                                end_byte: fact.end_byte,
                                range: fact.range,
                            })
                            .collect(),
                    })
                }),
                configuration: value.configuration.as_ref().map(|configuration| {
                    UnitRowConfigurationAnchor {
                        path: boxed(&configuration.path),
                        start_byte: configuration.start_byte,
                        end_byte: configuration.end_byte,
                        range: configuration.range,
                    }
                }),
            },
            CodeQueryResultValue::Procedure { .. }
            | CodeQueryResultValue::ProgramPoint { .. }
            | CodeQueryResultValue::ControlEdge { .. }
            | CodeQueryResultValue::TypestateFinding { .. }
            | CodeQueryResultValue::TypestateWitness { .. }
            | CodeQueryResultValue::FlowEndpoint { .. }
            | CodeQueryResultValue::FlowWitness { .. }
            | CodeQueryResultValue::AbsentMemberWitness { .. }
            | CodeQueryResultValue::TaintFinding { .. }
            | CodeQueryResultValue::ClassSetRow { .. }
            | CodeQueryResultValue::ReceiverAnalysis { .. }
            | CodeQueryResultValue::MemberTargetAnalysis { .. }
            | CodeQueryResultValue::ReceiverOutcome { .. }
            | CodeQueryResultValue::ReceiverEvidence { .. }
            | CodeQueryResultValue::PointsToCandidate { .. }
            | CodeQueryResultValue::CallShape { .. }
            | CodeQueryResultValue::CallArgumentGroup { .. }
            | CodeQueryResultValue::CallArgument { .. }
            | CodeQueryResultValue::CallBinding { .. }
            | CodeQueryResultValue::CallResultContract { .. }
            | CodeQueryResultValue::CallResultObligation { .. }
            | CodeQueryResultValue::ResultContractUse { .. }
            | CodeQueryResultValue::ResultContractFailureUse { .. }
            | CodeQueryResultValue::NilnessOperation { .. }
            | CodeQueryResultValue::SwitchCoverage { .. }
            | CodeQueryResultValue::AssignmentRelation { .. }
            | CodeQueryResultValue::DetachedTaskTransfer { .. }
            | CodeQueryResultValue::ProcedureEffect { .. }
            | CodeQueryResultValue::CallableSignature { .. }
            | CodeQueryResultValue::LiteralOccurrence { .. }
            | CodeQueryResultValue::CallableMetrics { .. }
            | CodeQueryResultValue::SignatureParameter { .. }
            | CodeQueryResultValue::CallableApplicability { .. }
            | CodeQueryResultValue::OverloadSelection { .. }
            | CodeQueryResultValue::MemberSelection { .. }
            | CodeQueryResultValue::CandidateHop { .. }
            | CodeQueryResultValue::DispatchOutcome { .. }
            | CodeQueryResultValue::DispatchTarget { .. }
            | CodeQueryResultValue::MemberFamily { .. }
            | CodeQueryResultValue::MemberFamilyEdge { .. } => {
                if value.display_range().is_some() {
                    UnitRowItemTerminal::SourcePosition
                } else {
                    return None;
                }
            }
        };
        Some(terminal)
    }
}

/// The path a presented row's own terminal presentation compares against the
/// evidence file.
///
/// A topology row's claim is about the build file it read, so that is its
/// path; every other family spells its own source file. Exhaustive, so a new
/// row family must state which of the two it is.
fn row_path(value: &CodeQueryResultValue) -> &str {
    match value {
        CodeQueryResultValue::Pair { .. } => {
            unreachable!("policy joins are rejected before unit projection")
        }
        CodeQueryResultValue::StructuralMatch { value } => &value.path,
        CodeQueryResultValue::Declaration { value } => &value.path,
        CodeQueryResultValue::File { value } => &value.path,
        CodeQueryResultValue::ReferenceSite { value } => &value.path,
        CodeQueryResultValue::CallSite { value } => &value.path,
        CodeQueryResultValue::ExpressionSite { value } => &value.path,
        CodeQueryResultValue::DecoratedParameter { value } => &value.path,
        CodeQueryResultValue::JsxAttributeValue { value } => &value.path,
        CodeQueryResultValue::FieldWriteValue { value } => &value.path,
        CodeQueryResultValue::RuntimeKeyedReadValue { value } => &value.path,
        CodeQueryResultValue::CallResult { value } => &value.path,
        CodeQueryResultValue::Occurrence { value } => &value.path,
        CodeQueryResultValue::LexicalScope { value } => &value.path,
        CodeQueryResultValue::Binding { value } => &value.path,
        CodeQueryResultValue::ResolutionCandidate { value } => &value.path,
        CodeQueryResultValue::GenerationSite { value } => &value.path,
        CodeQueryResultValue::StateEvent { value } => &value.path,
        CodeQueryResultValue::BindingInitializerCall { value } => &value.path,
        CodeQueryResultValue::FieldWrite { value } => &value.path,
        CodeQueryResultValue::FieldRead { value } => &value.path,
        CodeQueryResultValue::RewritePath { value } => &value.path,
        CodeQueryResultValue::FlowRelation { value } => &value.path,
        CodeQueryResultValue::ControlRelation { value } => &value.path,
        CodeQueryResultValue::BranchRelation { value } => &value.path,
        CodeQueryResultValue::Directive { value } => &value.path,
        CodeQueryResultValue::CppExpression { value } => &value.path,
        CodeQueryResultValue::GuardedPath { value } => {
            value.event.file.as_deref().unwrap_or_default()
        }
        CodeQueryResultValue::ContractCase { value } => {
            value.exit.file.as_deref().unwrap_or_default()
        }
        CodeQueryResultValue::ValueTransfer { value } => value
            .selected_port
            .site
            .as_ref()
            .map_or("", |site| site.file.as_str()),
        CodeQueryResultValue::LoopRelation { value } => &value.path,
        CodeQueryResultValue::FailureHandlerState { value } => &value.path,
        CodeQueryResultValue::StatementReachability { value } => &value.path,
        CodeQueryResultValue::PendingCleanupFlow { value } => &value.path,
        CodeQueryResultValue::PythonRuleFact { value } => &value.path,
        CodeQueryResultValue::Guard { value } => &value.path,
        CodeQueryResultValue::LockHeld { value } => &value.path,
        CodeQueryResultValue::ReferenceEdge { value } => &value.path,
        CodeQueryResultValue::QualifiedPath { value } => &value.path,
        CodeQueryResultValue::Export { value } => &value.path,
        CodeQueryResultValue::DeclarationState { value } => &value.path,
        CodeQueryResultValue::PathSegment { value } => &value.path,
        CodeQueryResultValue::DependencyEvidence { value } => &value.path,
        CodeQueryResultValue::ConfigurationFact { value } => &value.path,
        CodeQueryResultValue::CrossDomain { value } => &value.path,
        CodeQueryResultValue::SourceSet { value } => &value.build_file,
        CodeQueryResultValue::BuildTarget { value } => &value.build_file,
        CodeQueryResultValue::FileTargetOwnership { value } => &value.path,
        CodeQueryResultValue::TopologyEdge { value } => &value.build_file,
        CodeQueryResultValue::BuildConfiguration { value } => &value.path,
        CodeQueryResultValue::Procedure { value } => &value.path,
        CodeQueryResultValue::ProgramPoint { value } => &value.path,
        CodeQueryResultValue::ControlEdge { value } => &value.path,
        CodeQueryResultValue::TypestateFinding { value } => &value.path,
        CodeQueryResultValue::TypestateWitness { value } => &value.path,
        CodeQueryResultValue::FlowEndpoint { value } => &value.path,
        CodeQueryResultValue::FlowWitness { value } => &value.path,
        CodeQueryResultValue::AbsentMemberWitness { value } => &value.path,
        CodeQueryResultValue::TaintFinding { value } => &value.path,
        CodeQueryResultValue::RustMarkerImpl { value } => &value.path,
        CodeQueryResultValue::RustPointerFinding { value } => &value.path,
        CodeQueryResultValue::ClassSetRow { value } => &value.file,
        CodeQueryResultValue::AbsentMemberFinding { value } => &value.file,
        CodeQueryResultValue::ReceiverAnalysis { value } => &value.path,
        CodeQueryResultValue::MemberTargetAnalysis { value } => &value.path,
        CodeQueryResultValue::ReceiverOutcome { value } => &value.path,
        CodeQueryResultValue::ReceiverEvidence { value } => &value.path,
        CodeQueryResultValue::PointsToCandidate { value } => &value.path,
        CodeQueryResultValue::CallShape { value } => &value.path,
        CodeQueryResultValue::CallArgumentGroup { value } => &value.path,
        CodeQueryResultValue::CallArgument { value } => &value.path,
        CodeQueryResultValue::CallBinding { value } => &value.path,
        CodeQueryResultValue::CallEffect { value } => &value.path,
        CodeQueryResultValue::CallResultContract { value } => &value.path,
        CodeQueryResultValue::CallResultObligation { value } => &value.path,
        CodeQueryResultValue::ResultSubjectUse { value } => &value.path,
        CodeQueryResultValue::ResultContractUse { value } => &value.path,
        CodeQueryResultValue::ResultContractFailureUse { value } => &value.path,
        CodeQueryResultValue::NilnessOperation { value } => &value.path,
        CodeQueryResultValue::SwitchCoverage { value } => &value.path,
        CodeQueryResultValue::AssignmentRelation { value } => &value.path,
        CodeQueryResultValue::DetachedTaskTransfer { value } => &value.path,
        CodeQueryResultValue::ProcedureEffect { value } => &value.path,
        CodeQueryResultValue::CallableSignature { value } => &value.path,
        CodeQueryResultValue::LiteralOccurrence { value } => &value.path,
        CodeQueryResultValue::CallableMetrics { value } => &value.path,
        CodeQueryResultValue::SignatureParameter { value } => &value.path,
        CodeQueryResultValue::CallableApplicability { value } => &value.path,
        CodeQueryResultValue::OverloadSelection { value } => &value.path,
        CodeQueryResultValue::MemberSelection { value } => &value.path,
        CodeQueryResultValue::CandidateHop { value } => &value.path,
        CodeQueryResultValue::DispatchOutcome { value } => &value.path,
        CodeQueryResultValue::DispatchTarget { value } => &value.path,
        CodeQueryResultValue::MemberFamily { value } => &value.path,
        CodeQueryResultValue::MemberFamilyEdge { value } => &value.path,
        CodeQueryResultValue::PythonHierarchyFact { value } => &value.path,
    }
}

/// One provenance trace of a rendered row, projected like the row itself.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitRowItemProvenance {
    pub branch: Vec<usize>,
    pub seed: UnitRowItemRef,
    pub steps: Vec<UnitRowItemProvenanceStep>,
}

/// One step of a projected provenance trace.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitRowItemProvenanceStep {
    pub op: Box<str>,
    pub result: UnitRowItemRef,
    pub via: Option<UnitRowItemRef>,
}

/// One value a projected provenance trace passed through.
///
/// `kind` and `path` are the two fields every reference carries and the
/// adapter reads for every family, including the ones it can only publish as
/// unsupported; `value` is the per-family payload of the arms it adapts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitRowItemRef {
    pub kind: Box<str>,
    pub path: Box<str>,
    pub value: UnitRowItemRefValue,
}

/// Owned reference facets retained in unit rows and policy findings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitRowReferenceFacets {
    pub known: Vec<Box<str>>,
    pub undecided: Vec<Box<str>>,
}

impl From<&CodeQueryReferenceFacets> for UnitRowReferenceFacets {
    fn from(facets: &CodeQueryReferenceFacets) -> Self {
        Self {
            known: facets.known.iter().map(|label| boxed(label)).collect(),
            undecided: facets.undecided.iter().map(|label| boxed(label)).collect(),
        }
    }
}

/// The per-family fields of one projected provenance reference.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "ref", rename_all = "snake_case")]
pub enum UnitRowItemRefValue {
    PythonHierarchyFact {
        id: String,
        root_id: String,
        declaration_id: Option<String>,
        owner_id: Option<String>,
        target_id: Option<String>,
        target_owner_id: Option<String>,
        fact_kind: String,
        outcome: String,
        coverage: String,
        reason: Option<String>,
        range: CodeQueryRange,
        ancestry_basis:
            brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonAncestryBasis,
    },
    Unsupported,
    Directive {
        id: Box<str>,
        range: CodeQueryRange,
    },
    StructuralMatch {
        kind: Box<str>,
        node_range: Option<CodeQueryRange>,
    },
    Binding {
        id: Box<str>,
        ast_id: Option<Box<str>>,
        name: Box<str>,
        kind: Box<str>,
        range: CodeQueryRange,
    },
    LexicalScope {
        id: Box<str>,
        ast_id: Option<Box<str>>,
        index: u32,
        range: CodeQueryRange,
    },
    Occurrence {
        id: Box<str>,
        ast_id: Box<str>,
        class: Box<str>,
        role: Box<str>,
        namespace: Box<str>,
        range: CodeQueryRange,
    },
    Declaration {
        kind: Box<str>,
        fq_name: Box<str>,
        node_range: Option<CodeQueryRange>,
    },
    File,
    GenerationSite {
        id: Box<str>,
        ast_id: Option<Box<str>>,
        kind: Box<str>,
        range: CodeQueryRange,
    },
    ReferenceSite {
        range: CodeQueryRange,
        target_fq_name: Box<str>,
        usage_kind: Option<Box<str>>,
        proof: Box<str>,
        reference_facets: UnitRowReferenceFacets,
    },
    ReferenceEdge {
        id: Box<str>,
        range: CodeQueryRange,
        proof: Box<str>,
        reference_facets: UnitRowReferenceFacets,
    },
    CallSite {
        range: CodeQueryRange,
        caller_fq_name: Box<str>,
        callee_fq_name: Box<str>,
        proof: Box<str>,
    },
    ExpressionSite {
        range: CodeQueryRange,
        input_kind: Box<str>,
        parameter_index: Option<usize>,
        parameter_name: Option<Box<str>>,
    },
    JsxAttributeValue {
        id: Box<str>,
        ast_id: Box<str>,
        range: CodeQueryRange,
        element_identity: Box<str>,
        coverage: Box<str>,
    },
    MemberTargetAnalysis {
        site_id: Box<str>,
        receiver_range: CodeQueryRange,
        outcome: Box<str>,
        coverage: Box<str>,
        capture: Option<Box<str>>,
    },
    FieldWriteValue {
        id: Box<str>,
        assignment_ast_id: Box<str>,
        rhs_ast_id: Box<str>,
        receiver_identity_id: Box<str>,
        member_target_id: Box<str>,
        range: CodeQueryRange,
        proof: Box<str>,
        completeness: Box<str>,
        coverage: Box<str>,
    },
    ReceiverAnalysis {
        range: CodeQueryRange,
        analysis_kind: Box<str>,
        outcome: Box<str>,
        capture: Option<Box<str>>,
    },
    CallableSignature {
        id: Box<str>,
        declaration_id: Option<Box<str>>,
        site_id: Box<str>,
        role: Box<str>,
        coverage: Box<str>,
        range: CodeQueryRange,
    },
    SignatureParameter {
        id: Box<str>,
        signature_id: Box<str>,
        parameter_index: usize,
        range: CodeQueryRange,
    },
    DecoratedParameter {
        id: Box<str>,
        parameter_id: Box<str>,
        range: CodeQueryRange,
    },
    /// Canonical source owner; never an executable interpretation ID.
    Procedure {
        source_owner: CodeQueryStableOwnerCandidate,
    },
}

impl UnitRowItemProvenance {
    #[doc(hidden)]
    pub fn project(provenance: &CodeQueryProvenance) -> Self {
        let (branch, seed, steps) = project_provenance_trace(
            &provenance.branch,
            &provenance.seed,
            provenance.steps.iter(),
            UnitRowItemRef::project,
            |step| UnitRowItemProvenanceStep {
                op: boxed(step.op),
                result: UnitRowItemRef::project(&step.result),
                via: step.via.as_ref().map(UnitRowItemRef::project),
            },
        );
        Self {
            branch,
            seed,
            steps,
        }
    }
}

impl UnitRowItemRef {
    fn project(reference: &CodeQueryResultRef) -> Self {
        let value = match reference {
            CodeQueryResultRef::StructuralMatch {
                kind, node_range, ..
            } => UnitRowItemRefValue::StructuralMatch {
                kind: boxed(kind),
                node_range: *node_range,
            },
            CodeQueryResultRef::PythonHierarchyFact {
                id,
                root_id,
                declaration_id,
                owner_id,
                target_id,
                target_owner_id,
                range,
                fact_kind,
                outcome,
                coverage,
                reason,
                ancestry_basis,
                ..
            } => UnitRowItemRefValue::PythonHierarchyFact {
                id: id.clone(),
                root_id: root_id.clone(),
                declaration_id: declaration_id.clone(),
                owner_id: owner_id.clone(),
                target_id: target_id.clone(),
                target_owner_id: target_owner_id.clone(),
                fact_kind: (*fact_kind).to_owned(),
                outcome: (*outcome).to_owned(),
                coverage: (*coverage).to_owned(),
                reason: reason.map(str::to_owned),
                range: *range,
                ancestry_basis: ancestry_basis.clone(),
            },
            CodeQueryResultRef::Binding {
                id,
                ast_id,
                name,
                kind,
                range,
                ..
            } => UnitRowItemRefValue::Binding {
                id: boxed(id),
                ast_id: ast_id.as_deref().map(boxed),
                name: boxed(name),
                kind: boxed(kind),
                range: *range,
            },
            CodeQueryResultRef::LexicalScope {
                id,
                ast_id,
                index,
                range,
                ..
            } => UnitRowItemRefValue::LexicalScope {
                id: boxed(id),
                ast_id: ast_id.as_deref().map(boxed),
                index: *index,
                range: *range,
            },
            CodeQueryResultRef::Occurrence {
                id,
                ast_id,
                class,
                role,
                namespace,
                range,
                ..
            } => UnitRowItemRefValue::Occurrence {
                id: boxed(id),
                ast_id: boxed(ast_id),
                class: boxed(class),
                role: boxed(role),
                namespace: boxed(namespace),
                range: *range,
            },
            CodeQueryResultRef::Declaration {
                kind,
                fq_name,
                node_range,
                ..
            } => UnitRowItemRefValue::Declaration {
                kind: boxed(kind),
                fq_name: boxed(fq_name),
                node_range: *node_range,
            },
            CodeQueryResultRef::Directive { id, range, .. } => UnitRowItemRefValue::Directive {
                id: boxed(id),
                range: *range,
            },
            CodeQueryResultRef::File { .. } => UnitRowItemRefValue::File,
            CodeQueryResultRef::GenerationSite {
                id,
                ast_id,
                range,
                kind,
                ..
            } => UnitRowItemRefValue::GenerationSite {
                id: boxed(id),
                ast_id: ast_id.as_deref().map(boxed),
                kind: boxed(kind),
                range: *range,
            },
            CodeQueryResultRef::ReferenceSite {
                range,
                target_fq_name,
                usage_kind,
                proof,
                reference_facets,
                ..
            } => UnitRowItemRefValue::ReferenceSite {
                range: *range,
                target_fq_name: boxed(target_fq_name),
                usage_kind: usage_kind.map(boxed),
                proof: boxed(proof),
                reference_facets: reference_facets.into(),
            },
            CodeQueryResultRef::ReferenceEdge {
                id,
                range,
                proof,
                reference_facets,
                ..
            } => UnitRowItemRefValue::ReferenceEdge {
                id: boxed(id),
                range: *range,
                proof: boxed(proof),
                reference_facets: reference_facets.into(),
            },
            CodeQueryResultRef::CallSite {
                range,
                caller_fq_name,
                callee_fq_name,
                proof,
                ..
            } => UnitRowItemRefValue::CallSite {
                range: *range,
                caller_fq_name: boxed(caller_fq_name),
                callee_fq_name: boxed(callee_fq_name),
                proof: boxed(proof),
            },
            CodeQueryResultRef::ExpressionSite {
                range,
                input_kind,
                parameter_index,
                parameter_name,
                ..
            } => UnitRowItemRefValue::ExpressionSite {
                range: *range,
                input_kind: boxed(input_kind),
                parameter_index: *parameter_index,
                parameter_name: parameter_name.as_deref().map(boxed),
            },
            CodeQueryResultRef::JsxAttributeValue {
                id,
                ast_id,
                range,
                element_identity,
                coverage,
                ..
            } => UnitRowItemRefValue::JsxAttributeValue {
                id: boxed(id),
                ast_id: boxed(ast_id),
                range: *range,
                element_identity: boxed(element_identity),
                coverage: boxed(coverage),
            },
            CodeQueryResultRef::MemberTargetAnalysis {
                site_id,
                receiver_range,
                outcome,
                coverage,
                capture,
                ..
            } => UnitRowItemRefValue::MemberTargetAnalysis {
                site_id: boxed(site_id),
                receiver_range: *receiver_range,
                outcome: boxed(outcome),
                coverage: boxed(coverage),
                capture: capture.as_deref().map(boxed),
            },
            CodeQueryResultRef::FieldWriteValue {
                id,
                assignment_ast_id,
                rhs_ast_id,
                receiver_identity_id,
                member_target_id,
                range,
                proof,
                completeness,
                coverage,
                ..
            } => UnitRowItemRefValue::FieldWriteValue {
                id: boxed(id),
                assignment_ast_id: boxed(assignment_ast_id),
                rhs_ast_id: boxed(rhs_ast_id),
                receiver_identity_id: boxed(receiver_identity_id),
                member_target_id: boxed(member_target_id),
                range: *range,
                proof: boxed(proof),
                completeness: boxed(completeness),
                coverage: boxed(coverage),
            },
            CodeQueryResultRef::ReceiverAnalysis {
                range,
                analysis_kind,
                outcome,
                capture,
                ..
            } => UnitRowItemRefValue::ReceiverAnalysis {
                range: *range,
                analysis_kind: boxed(analysis_kind),
                outcome: boxed(outcome),
                capture: capture.as_deref().map(boxed),
            },
            CodeQueryResultRef::PythonRuleFact {
                range, relation, ..
            } => UnitRowItemRefValue::StructuralMatch {
                kind: boxed(relation),
                node_range: Some(*range),
            },
            CodeQueryResultRef::RustMarkerImpl {
                range, relation, ..
            } => UnitRowItemRefValue::StructuralMatch {
                kind: boxed(relation),
                node_range: Some(*range),
            },
            CodeQueryResultRef::RustPointerFinding {
                range, relation, ..
            } => UnitRowItemRefValue::StructuralMatch {
                kind: boxed(relation),
                node_range: Some(*range),
            },
            CodeQueryResultRef::CallableSignature {
                id,
                declaration_id,
                site_id,
                role,
                coverage,
                range,
                ..
            } => UnitRowItemRefValue::CallableSignature {
                id: boxed(id),
                declaration_id: declaration_id.as_deref().map(boxed),
                site_id: boxed(site_id),
                role: boxed(role),
                coverage: boxed(coverage),
                range: *range,
            },
            CodeQueryResultRef::SignatureParameter {
                id,
                signature_id,
                parameter_index,
                range,
                ..
            } => UnitRowItemRefValue::SignatureParameter {
                id: boxed(id),
                signature_id: boxed(signature_id),
                parameter_index: *parameter_index,
                range: *range,
            },
            CodeQueryResultRef::DecoratedParameter {
                id,
                parameter_id,
                range,
                ..
            } => UnitRowItemRefValue::DecoratedParameter {
                id: boxed(id),
                parameter_id: boxed(parameter_id),
                range: *range,
            },
            CodeQueryResultRef::CppExpression { kind, range, .. } => {
                UnitRowItemRefValue::StructuralMatch {
                    kind: boxed(kind),
                    node_range: Some(*range),
                }
            }
            CodeQueryResultRef::Procedure {
                source_owner: Some(source_owner),
                ..
            } => UnitRowItemRefValue::Procedure {
                source_owner: source_owner.clone(),
            },
            _ => UnitRowItemRefValue::Unsupported,
        };
        Self {
            kind: boxed(reference.kind_label()),
            path: boxed(reference.path()),
            value,
        }
    }
}

/// One rendered row of a unit execution, with the identity a merge deduplicates
/// it by.
///
/// `item` is the row every existing consumer reads; `evidence` is the same
/// evidence the detailed result carries, projected; `key` is the row's dedup
/// identity over stable identities. The three travel together because the
/// policy adapter zips results with evidence positionally, so nothing may
/// reorder one without the other.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitRow {
    pub item: UnitRowItem,
    pub evidence: UnitRowEvidence,
    pub key: UnitRowKey,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn row_path_uses_envelope_unless_explicitly_projected() {
        let mut item = CodeQueryResultItem {
            value: CodeQueryResultValue::Declaration {
                value: CodeQueryDeclaration {
                    path: "src/a.rs".into(),
                    language: "rust",
                    kind: "function",
                    fq_name: "a".into(),
                    start_line: 1,
                    end_line: 1,
                    signature: None,
                    id: None,
                    site_id: None,
                    node_range: None,
                    semantic_model: None,
                },
            },
            provenance: Vec::new(),
            provenance_truncated: false,
            row_projection: Vec::new(),
        };
        let wire = serde_json::to_value(&item).unwrap();
        let mut unit = UnitRowItem::project(&item);
        assert!(
            !unit
                .fields
                .iter()
                .any(|field| field.name.as_ref() == "path")
        );
        let encoded = serde_json::to_value(&unit).unwrap();
        assert_eq!(encoded["path"], "src/a.rs");
        assert!(
            !encoded["fields"]
                .as_array()
                .unwrap()
                .iter()
                .any(|field| field["name"] == "path")
        );
        assert_eq!(serde_json::to_value(&item).unwrap(), wire);
        for domain in [
            DetailedCodeQueryDomain::StructuralMatch,
            DetailedCodeQueryDomain::Declaration,
            DetailedCodeQueryDomain::CallSite,
            DetailedCodeQueryDomain::CallShape,
            DetailedCodeQueryDomain::CallBinding,
            DetailedCodeQueryDomain::FileTargetOwnership,
        ] {
            unit.domain = domain;
            assert!(matches!(
                unit.field("path"),
                Ok(Some(CodeQueryRowScalarRef::String("src/a.rs")))
            ));
        }
        item.row_projection
            .push(crate::query::QueryRowProjectionColumn {
                source: "path".into(),
                name: "source_path".into(),
            });
        let explicit = UnitRowItem::project(&item);
        assert!(matches!(
            explicit.field("source_path"),
            Ok(Some(CodeQueryRowScalarRef::String("src/a.rs")))
        ));
        assert!(explicit.field("path").is_err());
    }

    #[test]
    fn unprepared_explicit_demand_field_is_unavailable_without_enumeration() {
        let mut row = UnitRowItem {
            domain: DetailedCodeQueryDomain::CallSite,
            path: "src/lib.rs".into(),
            range: None,
            evidence: None,
            coverage: None,
            fields: Vec::new(),
            projected_field_names: Vec::new(),
            unknown_fields: Vec::new(),
            terminal: None,
            provenance: Vec::new(),
            provenance_truncated: false,
        };
        assert_eq!(
            row.field("self_recursion_bound")
                .unwrap_err()
                .unknown_reason(),
            Some(CodeQueryRowFieldUnknownReason::SelfRecursionBoundUnavailable)
        );
        assert!(!row.field_is_unknown("self_recursion_bound"));
        assert!(row.unknown_fields.is_empty());
        row.projected_field_names
            .push("self_recursion_bound".into());
        row.fields.push(UnitRowField {
            name: "self_recursion_bound".into(),
            value: UnitRowScalar::ConstrainedEnum("proven".into()),
        });
        assert!(matches!(
            row.field("self_recursion_bound"),
            Ok(Some(CodeQueryRowScalarRef::ConstrainedEnum("proven")))
        ));
    }
}

/// Components of a native directive row identity.
#[derive(Debug, PartialEq, Eq)]
pub struct DirectiveRowId<'a> {
    pub path: &'a str,
    pub digest: &'a str,
    pub start: usize,
    pub end: usize,
}

/// Format the native identity of a directive row.
pub fn format_directive_row_id(path: &str, digest: &str, start: usize, end: usize) -> String {
    format!("directive:{path}:{digest}:{start}:{end}")
}

/// Parse a native directive row identity, allowing colons in the path.
pub fn parse_directive_row_id(id: &str) -> Option<DirectiveRowId<'_>> {
    let (rest, end) = id.rsplit_once(':')?;
    let (rest, start) = rest.rsplit_once(':')?;
    let (path, digest) = rest.rsplit_once(':')?;
    let path = path.strip_prefix("directive:")?;
    let start = start.parse().ok()?;
    let end = end.parse().ok()?;
    if digest.is_empty() || start > end {
        return None;
    }
    Some(DirectiveRowId {
        path,
        digest,
        start,
        end,
    })
}

#[cfg(test)]
mod directive_row_id_tests {
    use super::*;

    #[test]
    fn directive_row_id_round_trip_and_malformed() {
        let id = format_directive_row_id("dir:part/app.js", "abc", 1, 6);
        assert_eq!(
            parse_directive_row_id(&id),
            Some(DirectiveRowId {
                path: "dir:part/app.js",
                digest: "abc",
                start: 1,
                end: 6
            })
        );
        for id in [
            "directive:app.js::1:6",
            "directive:app.js:abc:x:6",
            "directive:app.js:abc:6:1",
            "wrong:app.js:abc:1:6",
        ] {
            assert_eq!(parse_directive_row_id(id), None);
        }
    }
}
