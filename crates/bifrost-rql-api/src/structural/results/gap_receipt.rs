//! Exhaustive attribution of rows withheld by an incomplete query.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use brokk_bifrost_analysis::analyzer::semantic::ids::WorkspaceRelativePath;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A nonempty set of portable, workspace-relative file paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonEmptyPaths(BTreeSet<WorkspaceRelativePath>);

impl NonEmptyPaths {
    /// Construct a set of paths. An incomplete gap cannot have an empty set.
    pub fn new(paths: BTreeSet<WorkspaceRelativePath>) -> Self {
        assert!(!paths.is_empty(), "a file-attributed gap must name a file");
        Self(paths)
    }

    pub fn paths(&self) -> &BTreeSet<WorkspaceRelativePath> {
        &self.0
    }
}

impl Serialize for NonEmptyPaths {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0
            .iter()
            .map(WorkspaceRelativePath::as_str)
            .collect::<Vec<_>>()
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for NonEmptyPaths {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let strings = Vec::<String>::deserialize(deserializer)?;
        let paths = strings
            .into_iter()
            .map(|path| WorkspaceRelativePath::new(path).map_err(serde::de::Error::custom))
            .collect::<Result<BTreeSet<_>, D::Error>>()?;
        if paths.is_empty() {
            return Err(serde::de::Error::custom(
                "a file-attributed gap must name a file",
            ));
        }
        Ok(Self(paths))
    }
}

/// Exhaustive origin of withheld rows, or an explicit lack of proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapAttribution {
    Files(NonEmptyPaths),
    Unknown,
    /// File attribution and the bounded classes that justify it.
    FilesWithCauses {
        files: NonEmptyPaths,
        causes: GapCauses,
    },
    /// Paths were forgotten, but the complete set of cause classes remains.
    UnknownWithCauses(GapCauses),
}

/// Producer cause classes. Unclassified and operational causes never admit
/// a per-binding absence proof. The finite enum bounds every cause set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapCause {
    Environment,
    Occurrence,
    Syntax,
    Operational,
    Unclassified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GapCauses {
    codes: BTreeSet<GapCause>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    branch_owners: Option<BranchOwnerGaps>,
}

impl<'de> Deserialize<'de> for GapCauses {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        fn present_owner<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<BranchOwnerGaps>, D::Error> {
            BranchOwnerGaps::deserialize(deserializer).map(Some)
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Value {
            codes: BTreeSet<GapCause>,
            #[serde(default, deserialize_with = "present_owner")]
            branch_owners: Option<BranchOwnerGaps>,
        }
        let value = Value::deserialize(deserializer)?;
        if value.codes.is_empty()
            || (value.branch_owners.is_some()
                && value.codes != [GapCause::Unclassified].into_iter().collect())
        {
            return Err(serde::de::Error::custom("invalid gap causes"));
        }
        Ok(Self {
            codes: value.codes,
            branch_owners: value.branch_owners,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
struct BranchOwnerGaps {
    limit: usize,
    owners: BTreeSet<String>,
    /// Accounting metadata is derived from allocations, not part of the proof.
    #[serde(skip)]
    retained_bytes: usize,
}

impl PartialEq for BranchOwnerGaps {
    fn eq(&self, other: &Self) -> bool {
        self.limit == other.limit && self.owners == other.owners
    }
}

impl Eq for BranchOwnerGaps {}

impl<'de> Deserialize<'de> for BranchOwnerGaps {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Value {
            limit: usize,
            owners: BTreeSet<String>,
        }
        let value = Value::deserialize(deserializer)?;
        if value.limit == 0
            || value.owners.is_empty()
            || value.owners.len() > value.limit
            || value.owners.iter().any(|owner| !valid_branch_owner(owner))
        {
            return Err(serde::de::Error::custom("invalid branch owner gap"));
        }
        let retained_bytes = value.owners.iter().fold(0_usize, |total, owner| {
            total.saturating_add(branch_owner_bytes(owner.capacity()))
        });
        Ok(Self {
            limit: value.limit,
            owners: value.owners,
            retained_bytes,
        })
    }
}

fn valid_branch_owner(owner: &str) -> bool {
    owner.len() == 64
        && owner
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// A Rust B-tree node holds at most 11 keys and 12 child pointers. Charge one
/// complete internal node per distinct owner (every retained node has at
/// least one key), including two header words as in `RetainedHeap::btree_set`.
/// Also charge the owner's string allocation and, conservatively per owner,
/// the capture's Rc control allocation and the singleton gap-cause node.
/// The allocator bound covers rounding and allocation overhead. Charging a
/// whole node per key makes admission additive, including a singleton or a
/// split, without walking the tree on every insert or merge.
fn branch_owner_bytes(string_capacity: usize) -> usize {
    use brokk_bifrost_core::allocation_size::{allocation_size, conservative_heap_bytes};
    let heap = |bytes| allocation_size(bytes).max(conservative_heap_bytes(bytes));
    let word = std::mem::size_of::<usize>();
    let node = 11 * std::mem::size_of::<String>() + 14 * word;
    let capture = std::mem::size_of::<std::cell::RefCell<OwnerCapture>>() + 2 * word;
    let causes = 11 * std::mem::size_of::<GapCause>() + 14 * word;
    heap(node)
        .saturating_add(heap(string_capacity))
        .saturating_add(heap(capture))
        .saturating_add(heap(causes))
}

impl GapCauses {
    fn new(codes: BTreeSet<GapCause>) -> Self {
        Self {
            codes,
            branch_owners: None,
        }
    }
    pub fn contains(&self, cause: GapCause) -> bool {
        self.codes.contains(&cause)
    }
    pub fn contains_diagnostic(&self, code: super::CodeQueryDiagnosticCode) -> bool {
        self.codes.contains(&cause_for_code(code))
    }
    fn union(mut self, other: Self) -> Self {
        self.codes.extend(other.codes);
        self.branch_owners = match (self.branch_owners, other.branch_owners) {
            (Some(mut left), Some(right)) => {
                left.limit = left.limit.min(right.limit);
                for owner in right.owners {
                    let bytes = branch_owner_bytes(owner.capacity());
                    if left.owners.insert(owner) {
                        if left.owners.len() > left.limit {
                            return Self {
                                codes: self.codes,
                                branch_owners: None,
                            };
                        }
                        left.retained_bytes = left.retained_bytes.saturating_add(bytes);
                    }
                }
                (left.owners.len() <= left.limit).then_some(left)
            }
            _ => None,
        };
        self
    }
    pub fn binding_proof_covers(&self) -> bool {
        !self.codes.is_empty()
            && self
                .codes
                .iter()
                .all(|cause| matches!(cause, GapCause::Environment | GapCause::Occurrence))
    }
    pub fn accounts_for_diagnostics(&self, diagnostics: &[super::CodeQueryDiagnostic]) -> bool {
        let mut seen = BTreeSet::new();
        for diagnostic in diagnostics {
            if diagnostic.impact == super::CodeQueryDiagnosticImpact::Invalid {
                return false;
            }
            if diagnostic.impact != super::CodeQueryDiagnosticImpact::Incomplete {
                continue;
            }
            if !diagnostic.cause_codes.is_empty()
                || !diagnostic.exhausted_roots.is_empty()
                || diagnostic
                    .incompleteness_inventory()
                    .any(|cause| cause != super::Incompleteness::Content)
            {
                return false;
            }
            seen.insert(cause_for_code(diagnostic.code));
        }
        self.binding_proof_covers() && seen == self.codes
    }
}

fn cause_for_code(code: super::CodeQueryDiagnosticCode) -> GapCause {
    use super::CodeQueryDiagnosticCode as C;
    match code {
        C::EnvironmentDerivationIncomplete | C::EnvironmentAxisUnsupported => GapCause::Environment,
        C::EnvironmentBoundedWorkLimit => GapCause::Operational,
        C::OccurrenceResolutionIncomplete | C::OccurrenceRoleUnsupported => GapCause::Occurrence,
        C::RecoveredSyntaxIncomplete => GapCause::Syntax,
        _ => GapCause::Unclassified,
    }
}

/// Private persisted receipt version; unsupported versions require recomputation.
pub const GAP_RECEIPT_VERSION: u8 = 3;

/// A complete gap ledger, separate from retained diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GapReceipt {
    NoGap,
    Gap(GapAttribution),
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum GapReceiptValue {
    NoGap,
    Gap(GapAttribution),
}

impl Serialize for GapReceipt {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "snake_case")]
        enum ReceiptRef<'a> {
            NoGap,
            Gap(&'a GapAttribution),
        }
        #[derive(Serialize)]
        struct Envelope<'a> {
            version: u8,
            receipt: ReceiptRef<'a>,
        }
        let receipt = match self {
            Self::NoGap => ReceiptRef::NoGap,
            Self::Gap(gap) => ReceiptRef::Gap(gap),
        };
        Envelope {
            version: GAP_RECEIPT_VERSION,
            receipt,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for GapReceipt {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Envelope {
            version: u8,
            receipt: GapReceiptValue,
        }
        let envelope = Envelope::deserialize(deserializer)?;
        if envelope.version != GAP_RECEIPT_VERSION {
            return Err(serde::de::Error::custom("unsupported gap receipt version"));
        }
        Ok(match envelope.receipt {
            GapReceiptValue::NoGap => Self::NoGap,
            GapReceiptValue::Gap(gap) => Self::Gap(gap),
        })
    }
}

impl GapReceipt {
    /// Drop only the optional owner proof, retaining independent file scope.
    pub fn discard_branch_owners(&mut self) {
        if let Self::Gap(
            GapAttribution::UnknownWithCauses(causes)
            | GapAttribution::FilesWithCauses { causes, .. },
        ) = self
        {
            causes.branch_owners = None;
        }
    }

    /// Copy the non-owner receipt without allocating an uncharged owner set.
    pub fn clone_without_branch_owners(&self) -> Self {
        match self {
            Self::Gap(GapAttribution::UnknownWithCauses(causes)) => Self::Gap(
                GapAttribution::UnknownWithCauses(GapCauses::new(causes.codes.clone())),
            ),
            Self::Gap(GapAttribution::FilesWithCauses { files, causes }) => {
                Self::Gap(GapAttribution::FilesWithCauses {
                    files: files.clone(),
                    causes: GapCauses::new(causes.codes.clone()),
                })
            }
            _ => self.clone(),
        }
    }

    /// Rebind an exhaustive unit proof to the current query's owner limit.
    /// Returns whether the proof exceeded that limit. Unit keys do not include
    /// execution limits, so a stored proof must be rebound before merging.
    pub fn rebind_branch_owner_limit(&mut self, limit: usize) -> bool {
        let Self::Gap(
            GapAttribution::UnknownWithCauses(causes)
            | GapAttribution::FilesWithCauses { causes, .. },
        ) = self
        else {
            return false;
        };
        let Some(owners) = &mut causes.branch_owners else {
            return false;
        };
        if owners.owners.len() > limit {
            causes.branch_owners = None;
            true
        } else {
            owners.limit = limit;
            false
        }
    }
    /// Exhaustive owners of the withheld identical-body rows, when this
    /// narrower row-domain proof survived every producer and operator.
    pub fn affected_branch_owners(&self) -> Option<&BTreeSet<String>> {
        match self {
            Self::Gap(
                GapAttribution::UnknownWithCauses(causes)
                | GapAttribution::FilesWithCauses { causes, .. },
            ) if causes.codes.len() == 1 && causes.codes.contains(&GapCause::Unclassified) => {
                causes.branch_owners.as_ref().map(|value| &value.owners)
            }
            _ => None,
        }
    }

    /// Retained heap estimate for this private proof, for unit replay budgets.
    pub fn estimated_branch_owner_bytes(&self) -> usize {
        match self {
            Self::Gap(
                GapAttribution::FilesWithCauses { causes, .. }
                | GapAttribution::UnknownWithCauses(causes),
            ) => causes
                .branch_owners
                .as_ref()
                .map_or(0, |owners| owners.retained_bytes),
            _ => 0,
        }
    }
    pub fn file_paths(&self) -> Option<&NonEmptyPaths> {
        match self {
            Self::Gap(
                GapAttribution::Files(paths) | GapAttribution::FilesWithCauses { files: paths, .. },
            ) => Some(paths),
            _ => None,
        }
    }

    pub fn is_unknown(&self) -> bool {
        matches!(
            self,
            Self::Gap(GapAttribution::Unknown | GapAttribution::UnknownWithCauses(_))
        )
    }

    /// A receipt-only gap still prevents an exhaustive completion claim.
    pub fn effective_completion(
        &self,
        completion: super::CodeQueryCompletion,
    ) -> super::CodeQueryCompletion {
        if matches!(self, Self::Gap(_))
            && matches!(
                completion,
                super::CodeQueryCompletion::Complete
                    | super::CodeQueryCompletion::ProvenSubset { .. }
            )
        {
            super::CodeQueryCompletion::Incomplete {
                codes: vec![super::CodeQueryDiagnosticCode::SemanticResultsOmitted],
            }
        } else {
            completion
        }
    }

    /// At the result limit an omitted row can displace a row in any file.
    pub fn widen_at_result_limit(&mut self, rows: usize, limit: usize) -> bool {
        if rows == limit
            && (self.affected_branch_owners().is_some()
                || matches!(
                    self,
                    Self::Gap(GapAttribution::Files(_) | GapAttribution::FilesWithCauses { .. })
                ))
        {
            *self = std::mem::replace(self, Self::NoGap).union(Self::Gap(GapAttribution::Unknown));
            true
        } else {
            false
        }
    }

    /// One producer-proven file gap.
    pub fn for_file(path: WorkspaceRelativePath) -> Self {
        Self::Gap(GapAttribution::FilesWithCauses {
            files: NonEmptyPaths::new([path].into_iter().collect()),
            causes: GapCauses::new([GapCause::Unclassified].into_iter().collect()),
        })
    }

    /// Fallback for a leaf with no richer receipt; derived results must carry
    /// and join their operands' receipts instead of inferring from completion.
    pub fn from_completion(completion: &super::CodeQueryCompletion) -> Self {
        if matches!(
            completion,
            super::CodeQueryCompletion::Complete | super::CodeQueryCompletion::ProvenSubset { .. }
        ) {
            Self::NoGap
        } else {
            Self::Gap(GapAttribution::Unknown)
        }
    }

    /// Join all independent causes; unknown attribution absorbs file sets.
    pub fn union(self, other: Self) -> Self {
        match (self, other) {
            (Self::NoGap, Self::Gap(GapAttribution::Files(paths)))
            | (Self::Gap(GapAttribution::Files(paths)), Self::NoGap)
                if paths.0.len() > MAX_CAPTURED_FILES =>
            {
                Self::Gap(GapAttribution::Unknown)
            }
            (Self::NoGap, Self::Gap(GapAttribution::FilesWithCauses { files, causes }))
            | (Self::Gap(GapAttribution::FilesWithCauses { files, causes }), Self::NoGap)
                if files.0.len() > MAX_CAPTURED_FILES =>
            {
                Self::Gap(GapAttribution::UnknownWithCauses(causes))
            }
            (Self::NoGap, other) | (other, Self::NoGap) => other,
            (
                Self::Gap(GapAttribution::Files(mut left)),
                Self::Gap(GapAttribution::Files(right)),
            ) => {
                if left.0.len() > MAX_CAPTURED_FILES || right.0.len() > MAX_CAPTURED_FILES {
                    return Self::Gap(GapAttribution::Unknown);
                }
                for path in right.0 {
                    if !insert_bounded_path(&mut left.0, path) {
                        return Self::Gap(GapAttribution::Unknown);
                    }
                }
                Self::Gap(GapAttribution::Files(left))
            }
            (
                Self::Gap(GapAttribution::UnknownWithCauses(a)),
                Self::Gap(GapAttribution::UnknownWithCauses(b)),
            ) => Self::Gap(GapAttribution::UnknownWithCauses(a.union(b))),
            (
                Self::Gap(GapAttribution::FilesWithCauses {
                    files: mut a,
                    causes: ac,
                }),
                Self::Gap(GapAttribution::FilesWithCauses {
                    files: b,
                    causes: bc,
                }),
            ) => {
                let causes = ac.union(bc);
                if a.0.len() > MAX_CAPTURED_FILES || b.0.len() > MAX_CAPTURED_FILES {
                    return Self::Gap(GapAttribution::UnknownWithCauses(causes));
                }
                for path in b.0 {
                    if !insert_bounded_path(&mut a.0, path) {
                        return Self::Gap(GapAttribution::UnknownWithCauses(causes));
                    }
                }
                Self::Gap(GapAttribution::FilesWithCauses { files: a, causes })
            }
            (
                Self::Gap(GapAttribution::Files(mut files)),
                Self::Gap(GapAttribution::FilesWithCauses {
                    files: other,
                    mut causes,
                }),
            )
            | (
                Self::Gap(GapAttribution::FilesWithCauses {
                    files: other,
                    mut causes,
                }),
                Self::Gap(GapAttribution::Files(mut files)),
            ) => {
                // The plain file receipt has no exhaustive owner proof.
                causes.codes.insert(GapCause::Unclassified);
                causes.branch_owners = None;
                if files.0.len() > MAX_CAPTURED_FILES || other.0.len() > MAX_CAPTURED_FILES {
                    return Self::Gap(GapAttribution::UnknownWithCauses(causes));
                }
                for path in other.0 {
                    if !insert_bounded_path(&mut files.0, path) {
                        return Self::Gap(GapAttribution::UnknownWithCauses(causes));
                    }
                }
                Self::Gap(GapAttribution::FilesWithCauses { files, causes })
            }
            (
                Self::Gap(GapAttribution::UnknownWithCauses(a)),
                Self::Gap(GapAttribution::FilesWithCauses { causes: b, .. }),
            )
            | (
                Self::Gap(GapAttribution::FilesWithCauses { causes: b, .. }),
                Self::Gap(GapAttribution::UnknownWithCauses(a)),
            ) => Self::Gap(GapAttribution::UnknownWithCauses(a.union(b))),
            (
                Self::Gap(
                    GapAttribution::UnknownWithCauses(mut causes)
                    | GapAttribution::FilesWithCauses { mut causes, .. },
                ),
                Self::Gap(GapAttribution::Unknown),
            )
            | (
                Self::Gap(GapAttribution::Unknown),
                Self::Gap(
                    GapAttribution::UnknownWithCauses(mut causes)
                    | GapAttribution::FilesWithCauses { mut causes, .. },
                ),
            ) => {
                causes.codes.insert(GapCause::Unclassified);
                causes.branch_owners = None;
                Self::Gap(GapAttribution::UnknownWithCauses(causes))
            }
            (
                Self::Gap(GapAttribution::UnknownWithCauses(mut causes)),
                Self::Gap(GapAttribution::Files(_)),
            )
            | (
                Self::Gap(GapAttribution::Files(_)),
                Self::Gap(GapAttribution::UnknownWithCauses(mut causes)),
            ) => {
                causes.codes.insert(GapCause::Unclassified);
                causes.branch_owners = None;
                Self::Gap(GapAttribution::UnknownWithCauses(causes))
            }
            _ => Self::Gap(GapAttribution::Unknown),
        }
    }

    /// Forget provenance after an operator that can move or synthesize rows.
    pub fn forget_file_attribution(self) -> Self {
        match self {
            Self::NoGap => Self::NoGap,
            Self::Gap(
                GapAttribution::FilesWithCauses { mut causes, .. }
                | GapAttribution::UnknownWithCauses(mut causes),
            ) => {
                causes.branch_owners = None;
                Self::Gap(GapAttribution::UnknownWithCauses(causes))
            }
            Self::Gap(_) => Self::Gap(GapAttribution::Unknown),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22034: candidate certificates are scoped, bounded and poisoned by unrelated gaps"
    )]
    fn open_candidate_certificate_requires_exclusive_events() {
        use super::super::{
            CodeQueryDiagnostic, CodeQueryDiagnosticCode as Code, CodeQueryRange,
            CodeQuerySourceSpan, Incompleteness,
        };
        let mut template = super::super::incomplete_diagnostic(
            Code::ResolutionTraceIncomplete,
            Incompleteness::Content,
            "python",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("selection"),
            Vec::new(),
        );
        template.source = Some(CodeQuerySourceSpan {
            path: "a.py".into(),
            range: CodeQueryRange {
                start_line: 1,
                start_column: 1,
                end_line: 1,
                end_column: 2,
            },
            start_byte: 0,
            end_byte: 1,
        });
        let path = WorkspaceRelativePath::new("a.py").unwrap();
        {
            let capture = GapCapture::enter(true);
            let proof =
                GapCapture::open_candidate_selection_proof(path.clone(), vec![(0, 1, "x".into())]);
            let diagnostic = CodeQueryDiagnostic::new(template.clone());
            GapCapture::report_unknown();
            drop(proof);
            let evidence = capture.evidence();
            assert_eq!(
                evidence
                    .certified_open_candidate_sites(std::slice::from_ref(&diagnostic))
                    .unwrap()
                    .len(),
                1
            );
            assert!(
                evidence
                    .clone()
                    .forget_file_attribution_preserving_open_candidates()
                    .certified_open_candidate_sites(std::slice::from_ref(&diagnostic))
                    .is_some()
            );
            assert!(
                GapEvidence::from_replayed(&GapReceipt::NoGap, &[])
                    .certified_open_candidate_sites(std::slice::from_ref(&diagnostic))
                    .is_none()
            );
            GapCapture::report_unknown();
            assert!(
                capture
                    .evidence()
                    .certified_open_candidate_sites(&[diagnostic])
                    .is_none()
            );
        }
        {
            let capture = GapCapture::enter(true);
            let proof =
                GapCapture::open_candidate_selection_proof(path.clone(), vec![(0, 1, "x".into())]);
            let diagnostic = CodeQueryDiagnostic::new(template.clone());
            drop(proof);
            let _other = CodeQueryDiagnostic::new(template.clone());
            assert!(
                capture
                    .evidence()
                    .certified_open_candidate_sites(&[diagnostic])
                    .is_none()
            );
        }
        {
            let capture = GapCapture::enter(true);
            let proof = GapCapture::open_candidate_selection_proof(
                path.clone(),
                (0..257).map(|n| (n, n + 1, "x".into())).collect(),
            );
            let diagnostic = CodeQueryDiagnostic::new(template);
            drop(proof);
            assert!(
                capture
                    .evidence()
                    .certified_open_candidate_sites(&[diagnostic])
                    .is_none()
            );
        }
        let mut evidence = GapEvidence::default();
        evidence.files.insert(path);
        evidence.open_candidate_sites = Some(
            [(
                std::sync::Arc::new(WorkspaceRelativePath::new("a.py").unwrap()),
                0,
                1,
                "x".into(),
            )]
            .into_iter()
            .collect(),
        );
        assert!(
            evidence
                .forget_file_attribution()
                .open_candidate_sites
                .is_none()
        );
    }

    #[test]
    fn typed_cause_union_forget_and_json_fail_closed() {
        let path = WorkspaceRelativePath::new("a.rs").unwrap();
        let environment = GapReceipt::Gap(GapAttribution::FilesWithCauses {
            files: NonEmptyPaths::new([path].into_iter().collect()),
            causes: GapCauses::new([GapCause::Environment].into_iter().collect()),
        });
        let occurrence = GapReceipt::Gap(GapAttribution::UnknownWithCauses(GapCauses::new(
            [GapCause::Occurrence].into_iter().collect(),
        )));
        let combined = environment.forget_file_attribution().union(occurrence);
        let GapReceipt::Gap(GapAttribution::UnknownWithCauses(causes)) = &combined else {
            panic!("{combined:?}")
        };
        assert_eq!(
            causes.codes,
            [GapCause::Environment, GapCause::Occurrence]
                .into_iter()
                .collect()
        );
        assert!(causes.binding_proof_covers());
        for absorbing in [
            GapCause::Operational,
            GapCause::Unclassified,
            GapCause::Syntax,
        ] {
            let mut mixed = causes.clone();
            mixed.codes.insert(absorbing);
            assert!(!mixed.binding_proof_covers());
        }
        let encoded = serde_json::to_string(&combined).unwrap();
        assert_eq!(
            serde_json::from_str::<GapReceipt>(&encoded).unwrap(),
            combined
        );
        assert!(serde_json::from_str::<GapReceipt>(r#"{"gap":"unknown"}"#).is_err());
        assert!(serde_json::from_str::<GapReceipt>(r#""no_gap""#).is_err());
    }

    #[test]
    fn dispatch_certificate_accounts_for_raw_events_and_rejects_hidden_causes() {
        use super::super::{
            CodeQueryDiagnosticCode as Code, CodeQueryRange, CodeQuerySourceSpan, Incompleteness,
        };
        let emit = |offset: usize, retain: bool| {
            let proof = GapCapture::dispatch_diagnostic_proof();
            let mut diagnostic = super::super::incomplete_diagnostic(
                Code::CallBindingDispatchPartial,
                Incompleteness::Content,
                "java",
                brokk_bifrost_core::bounded_output::BoundedProse::fixed("audited binding"),
                Vec::new(),
            );
            diagnostic.source = Some(CodeQuerySourceSpan {
                path: "App.java".into(),
                range: CodeQueryRange {
                    start_line: 1,
                    start_column: offset + 1,
                    end_line: 1,
                    end_column: offset + 2,
                },
                start_byte: offset,
                end_byte: offset + 1,
            });
            diagnostic.step_index = Some(1);
            diagnostic.step_op = Some("call_bindings".into());
            if retain {
                proof.retained();
            }
            diagnostic
        };
        {
            let capture = GapCapture::enter(true);
            let first = emit(0, true);
            let second = emit(1, true);
            let raw = [first.clone(), second];
            let mut node = capture.evidence();
            node.reconcile_dispatch_diagnostics(&raw, false);
            assert!(dispatch_diagnostics_match(
                node.dispatch_counts,
                &raw,
                false,
                true
            ));
            assert!(GapCapture::dispatch_event_certificate(&raw, false, false).is_some());
            // Normalization can group same-code sites into one diagnostic.
            assert!(
                GapCapture::dispatch_event_certificate(std::slice::from_ref(&first), false, true)
                    .is_some()
            );
            assert!(
                GapCapture::dispatch_event_certificate(std::slice::from_ref(&first), false, false)
                    .is_none()
            );
            assert!(GapCapture::dispatch_event_certificate(&raw, true, false).is_none());
            let mut loss = first.clone();
            loss.has_non_utf8_refusal = true;
            assert!(GapCapture::dispatch_event_certificate(&[loss], false, true).is_none());
            let mut wrong_step = first;
            wrong_step.step_op = Some("call_shape".into());
            assert!(GapCapture::dispatch_event_certificate(&[wrong_step], false, true).is_none());
        }
        {
            let _capture = GapCapture::enter(true);
            let first = emit(0, true);
            let _hidden = emit(1, false);
            assert!(GapCapture::dispatch_event_certificate(&[first], false, true).is_none());
        }
        for hidden_code in [
            Code::CallBindingDispatchPartial,
            Code::SemanticAnalysisPartial,
        ] {
            let _capture = GapCapture::enter(true);
            let first = emit(0, true);
            assert!(
                GapCapture::dispatch_event_certificate(std::slice::from_ref(&first), false, true)
                    .is_some()
            );
            // Even an independent event at the same path and source span, with
            // the same code, vetoes a certificate obtained moments earlier.
            let mut independent = first.clone();
            independent.code = hidden_code;
            let _hidden = super::super::CodeQueryDiagnostic::new(independent);
            assert!(GapCapture::dispatch_event_certificate(&[first], false, true).is_none());
        }
        {
            // Positive dispatch rows do not make an incomplete argument
            // mapping eligible, even if the diagnostic survives normalization.
            let _capture = GapCapture::enter(true);
            let first = emit(0, true);
            let mut missing_binding = first.clone();
            missing_binding.code = Code::SemanticAnalysisPartial;
            let missing_binding = super::super::CodeQueryDiagnostic::new(missing_binding);
            assert!(
                GapCapture::dispatch_event_certificate(&[first, missing_binding], false, true)
                    .is_none()
            );
        }
        {
            let capture = GapCapture::enter(true);
            let first = emit(0, true);
            assert!(
                GapCapture::dispatch_event_certificate(std::slice::from_ref(&first), false, false)
                    .is_some()
            );
            capture.absorb(GapEvidence::from_replayed(&GapReceipt::NoGap, &[]));
            assert!(GapCapture::dispatch_event_certificate(&[first], false, true).is_none());
        }
        {
            let _capture = GapCapture::enter(true);
            let first = emit(0, true);
            GapCapture::report_unknown();
            assert!(GapCapture::dispatch_event_certificate(&[first], false, true).is_none());
        }
    }

    #[test]
    fn terminal_certificate_requires_retained_exclusive_events() {
        use super::super::{CodeQueryDiagnosticCode as Code, Incompleteness};
        let emit = |path: &str, retain: bool| {
            let path = WorkspaceRelativePath::new(path).unwrap();
            let proof = GapCapture::terminal_diagnostic_proof(Some(path.clone()));
            let mut diagnostic = super::super::incomplete_file_gap_diagnostic(
                Code::CallBindingSelectorRejected,
                "python",
                brokk_bifrost_core::bounded_output::BoundedProse::fixed("undecided"),
                Some(path),
            );
            diagnostic.step_index = Some(2);
            if retain {
                proof.retained();
            }
            diagnostic
        };
        {
            let capture = GapCapture::enter(true);
            let diagnostic = emit("a.py", true);
            let mut own = capture.evidence();
            own.reconcile_terminal_diagnostics(std::slice::from_ref(&diagnostic));
            assert!(terminal_diagnostics_match(
                own.terminal_counts,
                own.unknown,
                &own.file_causes,
                std::slice::from_ref(&diagnostic),
                true
            ));
            assert!(
                GapCapture::terminal_event_certificate(std::slice::from_ref(&diagnostic), false)
                    .is_some()
            );
            assert!(
                GapCapture::terminal_event_certificate(std::slice::from_ref(&diagnostic), true)
                    .is_none()
            );
            let mut lost = diagnostic.clone();
            lost.undecided_call_sites.lost_sites = true;
            assert!(GapCapture::terminal_event_certificate(&[lost], false).is_none());
        }
        {
            let _capture = GapCapture::enter(true);
            let diagnostic = emit("a.py", true);
            let _hidden = emit("a.py", false);
            assert!(GapCapture::terminal_event_certificate(&[diagnostic], false).is_none());
        }
        {
            // A retained diagnostic from one node cannot stand in for an
            // independently hidden event at another node, even at the same
            // path and with the same code.
            let parent = GapCapture::enter(true);
            let child = GapCapture::enter(true);
            let diagnostic = emit("a.py", true);
            let mut visible = child.evidence();
            visible.reconcile_terminal_diagnostics(std::slice::from_ref(&diagnostic));
            drop(child);
            let child = GapCapture::enter(true);
            let _hidden = emit("a.py", false);
            let mut hidden = child.evidence();
            hidden.reconcile_terminal_diagnostics(&[]);
            drop(child);
            parent.absorb(visible.union(hidden));
            assert!(GapCapture::terminal_event_certificate(&[diagnostic], false).is_none());
        }
        {
            let _capture = GapCapture::enter(true);
            let diagnostic = emit("a.py", true);
            let _independent = super::super::incomplete_file_gap_diagnostic(
                Code::CallBindingSelectorRejected,
                "python",
                brokk_bifrost_core::bounded_output::BoundedProse::fixed("independent"),
                Some(WorkspaceRelativePath::new("a.py").unwrap()),
            );
            assert!(GapCapture::terminal_event_certificate(&[diagnostic], false).is_none());
        }
        {
            let _capture = GapCapture::enter(true);
            let diagnostic = emit("a.py", true);
            let _other = super::super::incomplete_diagnostic(
                Code::SemanticAnalysisPartial,
                Incompleteness::Content,
                "python",
                brokk_bifrost_core::bounded_output::BoundedProse::fixed("hidden"),
                Vec::new(),
            );
            assert!(GapCapture::terminal_event_certificate(&[diagnostic], false).is_none());
        }
        {
            let capture = GapCapture::enter(true);
            let diagnostic = emit("a.py", true);
            let replay = GapEvidence::from_replayed(&GapReceipt::NoGap, &[]);
            capture.absorb(replay);
            assert!(GapCapture::terminal_event_certificate(&[diagnostic], false).is_none());
        }
        {
            let _capture = GapCapture::enter(true);
            let diagnostic = emit("a.py", true);
            GapCapture::forget_files();
            assert!(GapCapture::terminal_event_certificate(&[diagnostic], false).is_none());
        }
    }

    #[test]
    fn terminal_certificate_matches_path_permutations_and_rejects_missing_or_duplicate() {
        use super::super::CodeQueryDiagnosticCode as Code;
        let _capture = GapCapture::enter(true);
        let mut diagnostics = Vec::new();
        // ProjectFile path-component ordering and portable string ordering can
        // disagree for these paths. The proof must accept either order.
        for name in ["a/inner.rs", "a.rs"] {
            let path = WorkspaceRelativePath::new(name).unwrap();
            let proof = GapCapture::terminal_diagnostic_proof(Some(path.clone()));
            let mut diagnostic = super::super::incomplete_file_gap_diagnostic(
                Code::CallBindingSelectorRejected,
                "rust",
                brokk_bifrost_core::bounded_output::BoundedProse::fixed("undecided"),
                Some(path),
            );
            diagnostic.step_index = Some(2);
            diagnostics.push(diagnostic);
            proof.retained();
        }
        assert!(GapCapture::terminal_event_certificate(&diagnostics, false).is_some());
        diagnostics.reverse();
        assert!(GapCapture::terminal_event_certificate(&diagnostics, false).is_some());
        assert!(GapCapture::terminal_event_certificate(&diagnostics[..1], false).is_none());
        let duplicate = [diagnostics[0].clone(), diagnostics[0].clone()];
        assert!(GapCapture::terminal_event_certificate(&duplicate, false).is_none());
        let mut wrong = diagnostics.clone();
        wrong[1].withheld_rows_path = Some("other.rs".to_owned());
        assert!(GapCapture::terminal_event_certificate(&wrong, false).is_none());
        diagnostics.push(diagnostics[0].clone());
        assert!(GapCapture::terminal_event_certificate(&diagnostics, false).is_none());
    }

    #[test]
    fn terminal_certificate_stops_before_public_scope_truncation() {
        use super::super::CodeQueryDiagnosticCode as Code;
        // The receipt transfers 257 paths so the consumer can observe that
        // its 256-file public scope truncated. A certificate must stop at 256.
        for (count, certified, transferred) in [
            (MAX_CAPTURED_FILES - 1, true, true),
            (MAX_CAPTURED_FILES, false, true),
            (MAX_CAPTURED_FILES + 1, false, false),
        ] {
            let _capture = GapCapture::enter(true);
            let mut diagnostics = Vec::new();
            for index in 0..count {
                let path = WorkspaceRelativePath::new(format!("file{index:04}.py")).unwrap();
                let proof = GapCapture::terminal_diagnostic_proof(Some(path.clone()));
                let mut diagnostic = super::super::incomplete_file_gap_diagnostic(
                    Code::CallBindingSelectorRejected,
                    "python",
                    brokk_bifrost_core::bounded_output::BoundedProse::fixed("undecided"),
                    Some(path),
                );
                diagnostic.step_index = Some(2);
                diagnostics.push(diagnostic);
                proof.retained();
            }
            assert_eq!(
                GapCapture::terminal_event_certificate(&diagnostics, false).is_some(),
                certified,
                "certificate at {count} paths"
            );
            let completion = super::super::CodeQueryCompletion::Incomplete {
                codes: vec![Code::CallBindingSelectorRejected],
            };
            let receipt = GapCapture::current(&completion, false, &diagnostics);
            if transferred {
                assert!(
                    matches!(receipt, GapReceipt::Gap(GapAttribution::FilesWithCauses { files, .. })
                    if files.paths().len() == count),
                    "receipt at {count} paths"
                );
            } else {
                assert!(
                    receipt.is_unknown(),
                    "receipt at {count} paths: {receipt:?}"
                );
            }
        }
    }

    #[test]
    fn file_receipts_round_trip_and_reject_invalid_paths() {
        let receipt = GapReceipt::Gap(GapAttribution::Files(NonEmptyPaths::new(
            [WorkspaceRelativePath::new("src/a.rs").unwrap()]
                .into_iter()
                .collect(),
        )));
        let encoded = serde_json::to_string(&receipt).unwrap();
        assert_eq!(
            serde_json::from_str::<GapReceipt>(&encoded).unwrap(),
            receipt
        );
        for invalid in [
            r#"{"gap":{"files":[]}}"#,
            r#"{"gap":{"files":["../a.rs"]}}"#,
        ] {
            assert!(serde_json::from_str::<GapReceipt>(invalid).is_err());
        }
        assert_eq!(
            receipt.union(GapReceipt::Gap(GapAttribution::Unknown)),
            GapReceipt::Gap(GapAttribution::Unknown)
        );
    }

    #[test]
    fn capture_keeps_hidden_unknown_causes_and_forgets_nonlocal_files() {
        let _capture = GapCapture::enter(true);
        let code = super::super::CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete;
        let diagnostics = ["a.rs", "b.rs"].map(|path| {
            super::super::incomplete_file_gap_diagnostic(
                code,
                "rust",
                brokk_bifrost_core::bounded_output::BoundedProse::fixed("recovered syntax"),
                Some(WorkspaceRelativePath::new(path).unwrap()),
            )
        });
        let completion = super::super::CodeQueryCompletion::Incomplete { codes: vec![code] };
        assert!(matches!(
            GapCapture::current(&completion, false, &diagnostics),
            GapReceipt::Gap(GapAttribution::FilesWithCauses { files: paths, .. }) if paths.paths().len() == 2
        ));
        record_file_gap(code, Some(WorkspaceRelativePath::new("a.rs").unwrap()));
        GapCapture::forget_files();
        assert!(matches!(
            GapCapture::current(&completion, false, &diagnostics),
            GapReceipt::Gap(GapAttribution::UnknownWithCauses(_))
        ));
    }

    #[test]
    fn unknown_cause_survives_a_complete_presentation() {
        let _capture = GapCapture::enter(true);
        record_file_gap(
            super::super::CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete,
            Some(WorkspaceRelativePath::new("a.rs").unwrap()),
        );
        GapCapture::report_unknown();
        assert!(matches!(
            GapCapture::current(&super::super::CodeQueryCompletion::Complete, false, &[]),
            GapReceipt::Gap(GapAttribution::UnknownWithCauses(_))
        ));
    }

    #[test]
    fn incomplete_work_on_another_thread_without_a_receipt_is_unknown() {
        let capture = GapCapture::enter(true);
        std::thread::spawn(GapCapture::report_unknown)
            .join()
            .expect("producer thread");
        let completion = super::super::CodeQueryCompletion::Incomplete { codes: Vec::new() };
        assert_eq!(
            GapCapture::current(&completion, false, &[]),
            GapReceipt::Gap(GapAttribution::Unknown)
        );
        drop(capture);
        assert_eq!(
            GapCapture::current(&completion, false, &[]),
            GapReceipt::Gap(GapAttribution::Unknown)
        );
        assert_eq!(
            GapCapture::current(&super::super::CodeQueryCompletion::Complete, true, &[]),
            GapReceipt::Gap(GapAttribution::Unknown)
        );
    }

    #[test]
    fn an_uncaptured_incomplete_cause_widens_a_recorded_file_gap() {
        use super::super::{CodeQueryCompletion, CodeQueryDiagnosticCode, Incompleteness};
        let _capture = GapCapture::enter(true);
        let file_code = CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete;
        let file = super::super::incomplete_file_gap_diagnostic(
            file_code,
            "python",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("recovered syntax"),
            Some(WorkspaceRelativePath::new("f.py").unwrap()),
        );
        let other = std::thread::spawn(|| {
            super::super::incomplete_diagnostic(
                CodeQueryDiagnosticCode::UnsupportedStructuralFeature,
                Incompleteness::Content,
                "python",
                brokk_bifrost_core::bounded_output::BoundedProse::fixed("unaccounted content gap"),
                Vec::new(),
            )
        })
        .join()
        .unwrap();
        let completion = CodeQueryCompletion::Incomplete {
            codes: vec![file_code, other.code],
        };
        assert_eq!(
            GapCapture::current(&completion, false, &[file.clone(), other]),
            GapReceipt::Gap(GapAttribution::Unknown)
        );
        // The same producer code from an unobserved file is not accounted for
        // by a recorded event in f.py.
        let other_file = std::thread::spawn(move || {
            super::super::incomplete_file_gap_diagnostic(
                file_code,
                "python",
                brokk_bifrost_core::bounded_output::BoundedProse::fixed("other recovered file"),
                Some(WorkspaceRelativePath::new("g.py").unwrap()),
            )
        })
        .join()
        .unwrap();
        let completion = CodeQueryCompletion::Incomplete {
            codes: vec![file_code],
        };
        assert_eq!(
            GapCapture::current(&completion, false, &[file, other_file]),
            GapReceipt::Gap(GapAttribution::Unknown)
        );
    }

    #[test]
    fn assignment_proof_cannot_hide_an_unrelated_cause() {
        use super::super::{
            CodeQueryCompletion, CodeQueryDiagnostic, CodeQueryDiagnosticCode, CodeQueryRange,
            CodeQuerySourceSpan, Incompleteness,
        };
        let code = CodeQueryDiagnosticCode::FlowStateAxisUnsupported;
        let mut diagnostic = super::super::incomplete_diagnostic(
            code,
            Incompleteness::Content,
            "csharp",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("local flow gap"),
            Vec::new(),
        );
        diagnostic.source = Some(CodeQuerySourceSpan {
            path: "f.cs".into(),
            range: CodeQueryRange {
                start_line: 1,
                start_column: 1,
                end_line: 1,
                end_column: 2,
            },
            start_byte: 0,
            end_byte: 1,
        });
        diagnostic.withheld_rows_path = Some("f.cs".into());
        let _capture = GapCapture::enter(true);
        let proof = GapCapture::local_diagnostic_proof(
            code,
            Some(WorkspaceRelativePath::new("f.cs").unwrap()),
        );
        let diagnostic = CodeQueryDiagnostic::new(diagnostic);
        drop(proof);
        let completion = CodeQueryCompletion::Incomplete { codes: vec![code] };
        assert!(matches!(
            GapCapture::current(&completion, false, std::slice::from_ref(&diagnostic)),
            GapReceipt::Gap(GapAttribution::FilesWithCauses { .. })
        ));
        let other = super::super::incomplete_diagnostic(
            CodeQueryDiagnosticCode::UnsupportedStructuralFeature,
            Incompleteness::Content,
            "csharp",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("other gap"),
            Vec::new(),
        );
        let completion = CodeQueryCompletion::Incomplete {
            codes: vec![code, other.code],
        };
        assert!(matches!(
            GapCapture::current(&completion, false, &[diagnostic, other]),
            GapReceipt::Gap(GapAttribution::UnknownWithCauses(_))
        ));
    }

    #[test]
    fn captured_file_paths_are_bounded_and_dropped_after_unknown() {
        let capture = GapCapture::enter(true);
        let code = super::super::CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete;
        let mut merged = GapReceipt::NoGap;
        for index in 0..=MAX_CAPTURED_FILES {
            let path = WorkspaceRelativePath::new(format!("file{index}.rs")).unwrap();
            merged = merged.union(GapReceipt::Gap(GapAttribution::FilesWithCauses {
                files: NonEmptyPaths::new([path.clone()].into_iter().collect()),
                causes: GapCauses::new([GapCause::Syntax].into_iter().collect()),
            }));
            record_file_gap(code, Some(path));
        }
        {
            let events = capture.0.borrow();
            assert!(events.unknown);
            assert!(events.files.is_empty());
            assert!(events.file_causes.is_empty());
        }
        record_file_gap(code, Some(WorkspaceRelativePath::new("later.rs").unwrap()));
        assert!(capture.0.borrow().files.is_empty());
        let completion = super::super::CodeQueryCompletion::Incomplete { codes: vec![code] };
        let captured = GapCapture::current(&completion, false, &[]);
        assert!(matches!(
            captured,
            GapReceipt::Gap(GapAttribution::UnknownWithCauses(_))
        ));
        assert_eq!(
            merged, captured,
            "sliced and whole gaps have the same bound"
        );
    }

    #[test]
    fn qualifying_event_sites_cannot_substitute_for_one_another() {
        use super::super::{
            CodeQueryCompletion, CodeQueryDiagnostic, CodeQueryDiagnosticCode, CodeQueryRange,
            CodeQuerySourceSpan, Incompleteness,
        };
        let code = CodeQueryDiagnosticCode::QualifyingTypeUnresolved;
        let mut diagnostic = super::super::incomplete_diagnostic(
            code,
            Incompleteness::Content,
            "rust",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("site"),
            Vec::new(),
        );
        diagnostic.source = Some(CodeQuerySourceSpan {
            path: "a.rs".into(),
            range: CodeQueryRange {
                start_line: 1,
                start_column: 1,
                end_line: 1,
                end_column: 2,
            },
            start_byte: 0,
            end_byte: 1,
        });
        diagnostic.withheld_rows_path = Some("a.rs".into());
        let _capture = GapCapture::enter(true);
        let _proof = GapCapture::local_diagnostic_proof(
            code,
            Some(WorkspaceRelativePath::new("a.rs").unwrap()),
        );
        let first = CodeQueryDiagnostic::new(diagnostic.clone());
        diagnostic.source.as_mut().unwrap().start_byte = 2;
        diagnostic.source.as_mut().unwrap().end_byte = 3;
        let _second = CodeQueryDiagnostic::new(diagnostic);
        let completion = CodeQueryCompletion::Incomplete { codes: vec![code] };
        assert_eq!(
            GapCapture::current(&completion, false, &[first.clone(), first]),
            GapReceipt::Gap(GapAttribution::Unknown)
        );
    }

    #[test]
    fn qualifying_file_overflow_cannot_hide_an_unknown_cause() {
        use super::super::{
            CodeQueryDiagnostic, CodeQueryDiagnosticCode, CodeQueryRange, CodeQuerySourceSpan,
            Incompleteness,
        };
        let code = CodeQueryDiagnosticCode::QualifyingTypeUnresolved;
        let mut diagnostic = super::super::incomplete_diagnostic(
            code,
            Incompleteness::Content,
            "rust",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("site"),
            Vec::new(),
        );
        diagnostic.source = Some(CodeQuerySourceSpan {
            path: String::new(),
            range: CodeQueryRange {
                start_line: 1,
                start_column: 1,
                end_line: 1,
                end_column: 2,
            },
            start_byte: 0,
            end_byte: 1,
        });
        let capture = GapCapture::enter(true);
        for index in 0..=MAX_CAPTURED_FILES {
            let path = format!("file{index}.rs");
            diagnostic.source.as_mut().unwrap().path = path.clone();
            diagnostic.withheld_rows_path = Some(path.clone());
            let _proof = GapCapture::local_diagnostic_proof(
                code,
                Some(WorkspaceRelativePath::new(path).unwrap()),
            );
            CodeQueryDiagnostic::new(diagnostic.clone());
        }
        assert!(capture.evidence().qualifying_file_overflow());
        GapCapture::report_unknown();
        assert!(!capture.evidence().qualifying_file_overflow());
        assert!(matches!(
            GapCapture::current(&super::super::CodeQueryCompletion::Complete, false, &[]),
            GapReceipt::Gap(GapAttribution::UnknownWithCauses(_))
        ));
    }

    #[test]
    fn qualifying_site_bound_agrees_for_whole_and_sliced_evidence() {
        let path = WorkspaceRelativePath::new("a.rs").unwrap();
        let other = WorkspaceRelativePath::new("b.rs").unwrap();
        let code = super::super::CodeQueryDiagnosticCode::QualifyingTypeUnresolved;
        let mut first = GapEvidence::default();
        first.files.insert(path.clone());
        first.file_causes.insert((code, path.clone()));
        for offset in 0..MAX_CAPTURED_QUALIFYING_SITES {
            assert!(insert_qualifying_site(
                &mut first.qualifying_sites,
                (path.clone(), offset, offset + 1),
                1
            ));
        }
        let mut overflow = GapEvidence::default();
        overflow.files.insert(path.clone());
        overflow.file_causes.insert((code, path.clone()));
        assert!(insert_qualifying_site(
            &mut overflow.qualifying_sites,
            (
                path,
                MAX_CAPTURED_QUALIFYING_SITES,
                MAX_CAPTURED_QUALIFYING_SITES + 1
            ),
            1
        ));
        let capture = GapCapture::enter(true);
        capture.absorb(first.clone());
        capture.absorb(overflow.clone());
        let completion = super::super::CodeQueryCompletion::Incomplete { codes: vec![code] };
        let whole = GapCapture::current(&completion, false, &[]);
        assert!(matches!(
            whole,
            GapReceipt::Gap(GapAttribution::UnknownWithCauses(_))
        ));
        drop(capture);
        let sliced = GapCapture::enter(true);
        sliced.absorb(first.clone().union(overflow));
        assert_eq!(GapCapture::current(&completion, false, &[]), whole);
        drop(sliced);

        // Independent file slices do not consume one another's site budget.
        let mut second_file = GapEvidence::default();
        second_file.files.insert(other.clone());
        second_file.file_causes.insert((code, other.clone()));
        for offset in 0..MAX_CAPTURED_QUALIFYING_SITES {
            assert!(insert_qualifying_site(
                &mut second_file.qualifying_sites,
                (other.clone(), offset, offset + 1),
                1
            ));
        }
        assert!(!first.union(second_file).unknown);
        // The sliced seed-union finalizer checks its raw diagnostics through
        // the same insertion rule before it can discharge their receipts.
        use super::super::{CodeQueryRange, CodeQuerySourceSpan, Incompleteness};
        let mut diagnostic = super::super::incomplete_diagnostic(
            code,
            Incompleteness::Content,
            "rust",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("site"),
            Vec::new(),
        );
        diagnostic.source = Some(CodeQuerySourceSpan {
            path: "a.rs".into(),
            range: CodeQueryRange {
                start_line: 1,
                start_column: 1,
                end_line: 1,
                end_column: 2,
            },
            start_byte: 0,
            end_byte: 1,
        });
        let mut diagnostics = Vec::new();
        for offset in 0..MAX_CAPTURED_QUALIFYING_SITES {
            let source = diagnostic.source.as_mut().unwrap();
            source.start_byte = offset;
            source.end_byte = offset + 1;
            diagnostics.push(diagnostic.clone());
        }
        assert!(GapEvidence::qualifying_diagnostics_fit(&diagnostics));
        diagnostic.source.as_mut().unwrap().start_byte = MAX_CAPTURED_QUALIFYING_SITES;
        diagnostic.source.as_mut().unwrap().end_byte = MAX_CAPTURED_QUALIFYING_SITES + 1;
        diagnostics.push(diagnostic);
        assert!(!GapEvidence::qualifying_diagnostics_fit(&diagnostics));
    }

    #[test]
    fn declared_subset_omission_does_not_discharge_unrelated_causes() {
        use super::super::{
            CodeQueryCompletion, CodeQueryDiagnostic, CodeQueryDiagnosticCode, Incompleteness,
        };
        let omitted = super::super::incomplete_diagnostic(
            CodeQueryDiagnosticCode::CallRelationCandidatesOmitted,
            Incompleteness::Content,
            "java",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("omitted"),
            Vec::new(),
        );
        let other = super::super::incomplete_diagnostic(
            CodeQueryDiagnosticCode::PipelineBudgetExhausted,
            Incompleteness::Content,
            "java",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("budget"),
            Vec::new(),
        );
        let mut budget_omission = omitted.clone();
        budget_omission.incompleteness =
            Incompleteness::Operational(super::super::DiagnosticExecutionCause::Budget);
        let mut mixed_omission = omitted.clone();
        mixed_omission
            .cause_codes
            .push(CodeQueryDiagnosticCode::UnsupportedStructuralFeature);
        {
            let _capture = GapCapture::enter(true);
            let _proof = GapCapture::declared_subset_omissions();
            CodeQueryDiagnostic::new(omitted.clone());
            assert_eq!(
                GapCapture::current(&CodeQueryCompletion::Complete, false, &[]),
                GapReceipt::NoGap
            );
        }
        {
            let _capture = GapCapture::enter(true);
            let _proof = GapCapture::declared_subset_omissions();
            CodeQueryDiagnostic::new(omitted);
            CodeQueryDiagnostic::new(other);
            assert!(matches!(
                GapCapture::current(&CodeQueryCompletion::Complete, false, &[]),
                GapReceipt::Gap(GapAttribution::UnknownWithCauses(_))
            ));
        }
        {
            let _capture = GapCapture::enter(true);
            let _proof = GapCapture::declared_subset_omissions();
            CodeQueryDiagnostic::new(budget_omission);
            assert!(matches!(
                GapCapture::current(&CodeQueryCompletion::Complete, false, &[]),
                GapReceipt::Gap(GapAttribution::UnknownWithCauses(_))
            ));
        }
        {
            let _capture = GapCapture::enter(true);
            let _proof = GapCapture::declared_subset_omissions();
            CodeQueryDiagnostic::new(mixed_omission);
            assert!(matches!(
                GapCapture::current(&CodeQueryCompletion::Complete, false, &[]),
                GapReceipt::Gap(GapAttribution::UnknownWithCauses(_))
            ));
        }
    }

    #[test]
    fn worker_evidence_crosses_the_thread_boundary_as_a_value() {
        let parent = GapCapture::enter(true);
        let (diagnostic, evidence) = std::thread::spawn(|| {
            let capture = GapCapture::enter(true);
            let diagnostic = super::super::incomplete_file_gap_diagnostic(
                super::super::CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete,
                "rust",
                brokk_bifrost_core::bounded_output::BoundedProse::fixed("recovered syntax"),
                Some(WorkspaceRelativePath::new("worker.rs").unwrap()),
            );
            (diagnostic, capture.evidence())
        })
        .join()
        .unwrap();
        let completion = super::super::CodeQueryCompletion::Incomplete {
            codes: vec![diagnostic.code],
        };
        parent.absorb(evidence);
        assert!(matches!(
            GapCapture::current(&completion, false, &[diagnostic]),
            GapReceipt::Gap(GapAttribution::FilesWithCauses { files: paths, .. })
                if paths.paths().iter().any(|path| path.as_str() == "worker.rs")
        ));
    }

    #[test]
    fn a_budget_root_cannot_hide_behind_a_matching_file_event() {
        let _capture = GapCapture::enter(true);
        let code = super::super::CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete;
        let file = super::super::incomplete_file_gap_diagnostic(
            code,
            "rust",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("recovered syntax"),
            Some(WorkspaceRelativePath::new("a.rs").unwrap()),
        );
        let mut other = file.clone();
        other
            .exhausted_roots
            .push(super::super::CodeQueryExhaustedRoot {
                path: "a.rs".into(),
                procedure: None,
                lane: "query/fact_nodes".into(),
                stage: None,
                budget: None,
                charge: None,
                feedback_iteration: None,
            });
        let completion = super::super::CodeQueryCompletion::Incomplete { codes: vec![code] };
        assert_eq!(
            GapCapture::current(&completion, false, &[file, other]),
            GapReceipt::Gap(GapAttribution::Unknown)
        );
    }
}

// Capture is local to one synchronous producer. Nested operators return their
// evidence as a value; a scheduler worker never writes to its caller's stack.
type OpenCandidateProofState = Option<(WorkspaceRelativePath, Vec<(usize, usize, Box<str>)>, bool)>;
thread_local! {
    static CAPTURES: std::cell::RefCell<Vec<std::rc::Rc<std::cell::RefCell<GapEvents>>>> = const { std::cell::RefCell::new(Vec::new()) };
    static SITE_CAPTURES: std::cell::RefCell<Vec<std::rc::Rc<std::cell::RefCell<super::GapSiteAccumulator<super::CodeQueryDiagnosticCode>>>>> = const { std::cell::RefCell::new(Vec::new()) };
    static LOCAL_DIAGNOSTIC_PROOFS: std::cell::RefCell<Vec<(super::CodeQueryDiagnosticCode, Option<WorkspaceRelativePath>)>> = const { std::cell::RefCell::new(Vec::new()) };
    static OPEN_CANDIDATE_PROOF: std::cell::RefCell<OpenCandidateProofState> = const { std::cell::RefCell::new(None) };
    static DISPATCH_PROOF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static TERMINAL_PROOFS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static DECLARED_SUBSET_OMISSIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Exact request-local memo identity for display observations.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum GapSiteMemoKey {
    ReferenceInbound(brokk_bifrost_analysis::analyzer::CodeUnit),
    ReferenceOutbound(brokk_bifrost_analysis::analyzer::ProjectFile),
}

/// Capture one memo fill's display events without changing the proof capture.
#[doc(hidden)]
pub struct GapSiteCapture(
    std::rc::Rc<std::cell::RefCell<super::GapSiteAccumulator<super::CodeQueryDiagnosticCode>>>,
);

impl GapSiteCapture {
    pub fn enter() -> Self {
        let sample =
            std::rc::Rc::new(std::cell::RefCell::new(super::GapSiteAccumulator::default()));
        SITE_CAPTURES.with(|captures| captures.borrow_mut().push(sample.clone()));
        Self(sample)
    }

    pub fn finish(self) -> super::GapSiteAccumulator<super::CodeQueryDiagnosticCode> {
        self.0.borrow().clone()
    }
}

impl Drop for GapSiteCapture {
    fn drop(&mut self) {
        SITE_CAPTURES.with(|captures| {
            let last = captures
                .borrow_mut()
                .pop()
                .expect("site capture stack is balanced");
            assert!(
                std::rc::Rc::ptr_eq(&last, &self.0),
                "site captures close in stack order"
            );
        });
    }
}

/// A caller that explicitly reclassifies call-relation omissions as declared
/// subset evidence. Other diagnostic causes continue to record Unknown.
#[doc(hidden)]
pub struct DeclaredSubsetOmissions;

impl Drop for DeclaredSubsetOmissions {
    fn drop(&mut self) {
        DECLARED_SUBSET_OMISSIONS.with(|count| {
            count.set(
                count
                    .get()
                    .checked_sub(1)
                    .expect("subset proof scopes balance"),
            );
        });
    }
}

#[derive(Default)]
struct GapEvents {
    gap_sites: super::GapSiteAccumulator<super::CodeQueryDiagnosticCode>,
    memo_gap_sites: HashMap<
        GapSiteMemoKey,
        std::sync::Arc<super::GapSiteAccumulator<super::CodeQueryDiagnosticCode>>,
    >,
    open_candidate_sites: Option<OpenCandidateSites>,
    dispatch_counts: Option<DispatchCounts>,
    terminal_counts: Option<(usize, usize)>,
    files: BTreeSet<WorkspaceRelativePath>,
    file_causes: BTreeSet<(super::CodeQueryDiagnosticCode, WorkspaceRelativePath)>,
    qualifying_sites: QualifyingSites,
    unknown: bool,
    causes: BTreeSet<GapCause>,
    local_seed: bool,
    owner_capture: Option<std::rc::Rc<std::cell::RefCell<OwnerCapture>>>,
    owner_root: bool,
}

#[derive(Default)]
struct OwnerCapture {
    limit: usize,
    owners: BTreeSet<String>,
    unknown: bool,
    reservation: Option<brokk_bifrost_core::execution_memory_budget::MemoryReservation>,
    reuse: brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
}

impl OwnerCapture {
    fn discard(&mut self) {
        self.unknown = true;
        self.owners.clear();
        self.reservation = None;
    }
}

/// Producer events carried with an operator result before diagnostics are
/// reconciled at its enclosing query boundary.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct GapEvidence {
    open_candidate_sites: Option<OpenCandidateSites>,
    dispatch_counts: Option<DispatchCounts>,
    terminal_counts: Option<(usize, usize)>,
    files: BTreeSet<WorkspaceRelativePath>,
    file_causes: BTreeSet<(super::CodeQueryDiagnosticCode, WorkspaceRelativePath)>,
    qualifying_sites: QualifyingSites,
    unknown: bool,
    causes: BTreeSet<GapCause>,
}

impl Default for GapEvidence {
    fn default() -> Self {
        Self {
            open_candidate_sites: Some(BTreeSet::new()),
            dispatch_counts: Some(DispatchCounts::default()),
            terminal_counts: Some((0, 0)),
            files: BTreeSet::new(),
            file_causes: BTreeSet::new(),
            qualifying_sites: QualifyingSites::default(),
            unknown: false,
            causes: BTreeSet::new(),
        }
    }
}

/// Proof of exclusively audited call-binding content gaps, before diagnostic
/// merging. It is request-local and is never reconstructed from a receipt.
#[derive(Debug, Clone, Copy)]
pub struct DispatchEventCertificate(());

#[derive(Debug, Clone, Copy, Default)]
struct DispatchCounts {
    emitted: usize,
    retained: usize,
}

fn join_dispatch_counts(into: &mut Option<DispatchCounts>, other: Option<DispatchCounts>) {
    *into = match (*into, other) {
        (Some(a), Some(b)) => a
            .emitted
            .checked_add(b.emitted)
            .zip(a.retained.checked_add(b.retained))
            .map(|(emitted, retained)| DispatchCounts { emitted, retained }),
        _ => None,
    };
}

// Before normalization counts must agree exactly. After normalization a
// nonempty diagnostic still represents the grouped audited dispatch events.
fn dispatch_diagnostics_match(
    counts: Option<DispatchCounts>,
    diagnostics: &[super::CodeQueryDiagnostic],
    normalized: bool,
    require_event: bool,
) -> bool {
    let Some(counts) = counts else {
        return false;
    };
    if counts.emitted != counts.retained || (require_event && counts.emitted == 0) {
        return false;
    }
    let mut observed = 0usize;
    for diagnostic in diagnostics {
        if diagnostic.impact == super::CodeQueryDiagnosticImpact::Invalid {
            return false;
        }
        if diagnostic.impact != super::CodeQueryDiagnosticImpact::Incomplete {
            continue;
        }
        if diagnostic.code != super::CodeQueryDiagnosticCode::CallBindingDispatchPartial
            || diagnostic
                .incompleteness_inventory()
                .any(|cause| cause != super::Incompleteness::Content)
            || !diagnostic.cause_codes.is_empty()
            || !diagnostic.exhausted_roots.is_empty()
            || diagnostic.has_non_utf8_refusal
            || diagnostic.undecided_call_sites.lost_sites
            || diagnostic.source.is_none()
            || !diagnostic.branch.is_empty()
            || diagnostic.step_op.as_deref() != Some("call_bindings")
        {
            return false;
        }
        let Some(count) = observed.checked_add(1) else {
            return false;
        };
        observed = count;
    }
    if normalized {
        (observed != 0) == (counts.emitted != 0)
    } else {
        observed == counts.emitted
    }
}

/// A request-local proof for exclusively retained direct selector rejections.
/// This proof is never serialized or reconstructed from a receipt.
#[derive(Debug, Clone, Copy)]
pub struct TerminalEventCertificate(());

fn join_terminal_counts(a: &mut Option<(usize, usize)>, b: Option<(usize, usize)>) {
    *a = match (*a, b) {
        (Some((ae, ar)), Some((be, br))) => ae.checked_add(be).zip(ar.checked_add(br)),
        _ => None,
    };
}

// Compare the existing bounded event set with diagnostics independently of
// presentation order, using a fixed-size stack array of borrowed paths.
fn terminal_diagnostics_match(
    counts: Option<(usize, usize)>,
    unknown: bool,
    causes: &BTreeSet<(super::CodeQueryDiagnosticCode, WorkspaceRelativePath)>,
    diagnostics: &[super::CodeQueryDiagnostic],
    require_event: bool,
) -> bool {
    let Some((events, retained)) = counts else {
        return false;
    };
    // The transfer ledger carries one extra file to signal that the public
    // inconclusive scope will truncate. Such an inventory is not an exhaustive
    // terminal certificate, even though the receipt still retains that path.
    if unknown
        || events != retained
        || events != causes.len()
        || events >= MAX_CAPTURED_FILES
        || (require_event && events == 0)
    {
        return false;
    }
    let mut paths = [""; MAX_CAPTURED_FILES - 1];
    let mut path_count = 0;
    let mut terminal_step = None;
    for d in diagnostics {
        if d.impact == super::CodeQueryDiagnosticImpact::Invalid {
            return false;
        }
        if d.impact != super::CodeQueryDiagnosticImpact::Incomplete {
            continue;
        }
        if d.code != super::CodeQueryDiagnosticCode::CallBindingSelectorRejected
            || !d.cause_codes.is_empty()
            || !d.exhausted_roots.is_empty()
            || d.undecided_call_sites.lost_sites
            || !d.branch.is_empty()
            || d.incompleteness_inventory()
                .any(|c| c != super::Incompleteness::Content)
        {
            return false;
        }
        let Some(step) = d.step_index else {
            return false;
        };
        if terminal_step.is_some_and(|prior| prior != step) {
            return false;
        }
        terminal_step = Some(step);
        let Some(path) = d.withheld_rows_path.as_deref() else {
            return false;
        };
        // `events` is already bounded by the array, but the diagnostic
        // inventory itself can be longer. Never overwrite or index past it.
        if path_count >= events {
            return false;
        }
        paths[path_count] = path;
        path_count += 1;
    }
    if path_count != events {
        return false;
    }
    let paths = &mut paths[..path_count];
    paths.sort_unstable();
    causes
        .iter()
        .zip(paths.iter())
        .all(|((code, path), observed)| {
            *code == super::CodeQueryDiagnosticCode::CallBindingSelectorRejected
                && path.as_str() == *observed
        })
}

fn open_candidate_diagnostic(d: &super::CodeQueryDiagnostic) -> bool {
    d.code == super::CodeQueryDiagnosticCode::ResolutionTraceIncomplete
        && d.impact == super::CodeQueryDiagnosticImpact::Incomplete
        && d.language == "python"
        && d.source.is_some()
        && d.cause_codes.is_empty()
        && d.exhausted_roots.is_empty()
        && !d.has_non_utf8_refusal
        && d.incompleteness_inventory().all(|c| {
            matches!(
                c,
                super::Incompleteness::Content
                    | super::Incompleteness::Operational(super::DiagnosticExecutionCause::Provider)
            )
        })
}

impl GapEvidence {
    pub fn certified_open_candidate_sites(
        &self,
        diagnostics: &[super::CodeQueryDiagnostic],
    ) -> Option<&OpenCandidateSites> {
        let sites = self
            .open_candidate_sites
            .as_ref()
            .filter(|sites| !sites.is_empty())?;
        let mut found = false;
        for d in diagnostics {
            match d.impact {
                super::CodeQueryDiagnosticImpact::Invalid
                | super::CodeQueryDiagnosticImpact::DeclaredNonExhaustive => return None,
                super::CodeQueryDiagnosticImpact::Incomplete => {
                    if !open_candidate_diagnostic(d) {
                        return None;
                    }
                    found = true;
                }
                _ => {}
            }
        }
        found.then_some(sites)
    }
    /// Check the producing node before its events join other nodes.
    pub fn reconcile_dispatch_diagnostics(
        &mut self,
        diagnostics: &[super::CodeQueryDiagnostic],
        truncated: bool,
    ) {
        if truncated || !dispatch_diagnostics_match(self.dispatch_counts, diagnostics, false, false)
        {
            self.dispatch_counts = None;
        }
    }

    /// Widen a coarse receipt while preserving only the independent audited
    /// dispatch state already reconciled at its producing node.
    pub fn unknown_preserving_dispatch(self) -> Self {
        let dispatch_counts = self.dispatch_counts.filter(|counts| counts.emitted != 0);
        let mut unknown = Self::unknown();
        unknown.dispatch_counts = dispatch_counts;
        unknown
    }

    /// Reconcile one operator before its evidence joins another operator.
    pub fn reconcile_terminal_diagnostics(&mut self, diagnostics: &[super::CodeQueryDiagnostic]) {
        if !terminal_diagnostics_match(
            self.terminal_counts,
            self.unknown,
            &self.file_causes,
            diagnostics,
            false,
        ) {
            self.terminal_counts = None;
        }
    }

    /// True only for a bounded, exclusively qualifying overflow. Unknown
    /// events and other producer codes cannot be discharged by a union.
    pub fn qualifying_file_overflow(&self) -> bool {
        self.files.len() > MAX_CAPTURED_FILES
            && self.is_only_code(super::CodeQueryDiagnosticCode::QualifyingTypeUnresolved)
    }
    /// Check the same per-file proof bound used by producer capture and union.
    pub fn qualifying_diagnostics_fit(diagnostics: &[super::CodeQueryDiagnostic]) -> bool {
        qualifying_sites(diagnostics).is_some()
    }

    /// A union may discharge qualifying sites only when every such producer
    /// event is represented by a diagnostic at the union's proof point.
    pub fn accounts_for_qualifying_diagnostics(
        &self,
        diagnostics: &[super::CodeQueryDiagnostic],
    ) -> bool {
        self.is_only_code(super::CodeQueryDiagnosticCode::QualifyingTypeUnresolved)
            && self.accounts_for_diagnostics(diagnostics)
    }

    /// Match every retained incomplete diagnostic to its producer event.
    /// Other audited causes can coexist with qualifying sites in a union.
    pub fn accounts_for_diagnostics(&self, diagnostics: &[super::CodeQueryDiagnostic]) -> bool {
        if self.unknown || qualifying_sites(diagnostics).as_ref() != Some(&self.qualifying_sites) {
            return false;
        }
        let mut causes = BTreeSet::new();
        for diagnostic in diagnostics {
            if diagnostic.impact == super::CodeQueryDiagnosticImpact::Invalid {
                return false;
            }
            if diagnostic.impact != super::CodeQueryDiagnosticImpact::Incomplete {
                continue;
            }
            let Some(path) = diagnostic
                .withheld_rows_path
                .as_deref()
                .and_then(|path| WorkspaceRelativePath::new(path).ok())
            else {
                return false;
            };
            if !diagnostic.cause_codes.is_empty()
                || !diagnostic.exhausted_roots.is_empty()
                || diagnostic
                    .incompleteness_inventory()
                    .any(|cause| cause != super::Incompleteness::Content)
                || (diagnostic.code == super::CodeQueryDiagnosticCode::QualifyingTypeUnresolved
                    && diagnostic
                        .source
                        .as_ref()
                        .is_none_or(|source| source.path != path.as_str()))
            {
                return false;
            }
            causes.insert((diagnostic.code, path));
        }
        causes == self.file_causes
            && causes
                .iter()
                .map(|(_, path)| path.clone())
                .collect::<BTreeSet<_>>()
                == self.files
    }

    /// Keep the qualifying events left by a union's same-site discharge.
    /// The caller first proves that this evidence accounts for every incoming
    /// incomplete diagnostic. Surviving sites must be a sub-multiset of it.
    pub fn after_qualifying_discharge(
        &self,
        diagnostics: &[super::CodeQueryDiagnostic],
    ) -> (GapReceipt, Self) {
        assert!(!self.unknown);
        let unknown = || (GapReceipt::Gap(GapAttribution::Unknown), Self::unknown());
        let Some(sites) = qualifying_sites(diagnostics) else {
            return unknown();
        };
        if diagnostics.iter().any(|diagnostic| {
            diagnostic.impact == super::CodeQueryDiagnosticImpact::Invalid
                || (diagnostic.impact == super::CodeQueryDiagnosticImpact::Incomplete
                    && diagnostic.code == super::CodeQueryDiagnosticCode::QualifyingTypeUnresolved
                    && diagnostic.source.as_ref().is_none_or(|source| {
                        diagnostic.withheld_rows_path.as_deref() != Some(source.path.as_str())
                    }))
        }) || sites.iter().any(|(path, retained)| {
            self.qualifying_sites.get(path).is_none_or(|original| {
                retained
                    .iter()
                    .any(|(site, count)| original.get(site).is_none_or(|before| count > before))
            })
        }) {
            return unknown();
        }
        let qualifying = super::CodeQueryDiagnosticCode::QualifyingTypeUnresolved;
        let mut causes = self.file_causes.clone();
        causes.retain(|(code, path)| *code != qualifying || sites.contains_key(path));
        if causes.is_empty() {
            let evidence = Self::default();
            return if evidence.accounts_for_diagnostics(diagnostics) {
                (GapReceipt::NoGap, evidence)
            } else {
                unknown()
            };
        }
        let files: BTreeSet<_> = causes.iter().map(|(_, path)| path.clone()).collect();
        if files.len() > MAX_CAPTURED_FILES {
            return unknown();
        }
        let receipt = GapReceipt::Gap(GapAttribution::FilesWithCauses {
            files: NonEmptyPaths::new(files.clone()),
            causes: GapCauses::new(
                causes
                    .iter()
                    .map(|(code, _)| cause_for_code(*code))
                    .collect(),
            ),
        });
        let evidence = Self {
            open_candidate_sites: None,
            dispatch_counts: None,
            terminal_counts: None,
            files,
            file_causes: causes,
            qualifying_sites: sites,
            unknown: false,
            causes: BTreeSet::new(),
        };
        if !evidence.accounts_for_diagnostics(diagnostics) {
            unknown()
        } else {
            (receipt, evidence)
        }
    }
    pub fn is_only_code(&self, code: super::CodeQueryDiagnosticCode) -> bool {
        !self.unknown
            && !self.file_causes.is_empty()
            && self
                .file_causes
                .iter()
                .all(|(candidate, _)| *candidate == code)
    }

    pub fn unknown() -> Self {
        Self {
            open_candidate_sites: None,
            dispatch_counts: None,
            unknown: true,
            causes: [GapCause::Unclassified].into_iter().collect(),
            ..Self::default()
        }
    }

    /// Restore the event index for a previously certified product. The
    /// receipt is the authority; each replayed diagnostic must agree with it.
    pub fn from_replayed(receipt: &GapReceipt, diagnostics: &[super::CodeQueryDiagnostic]) -> Self {
        let mut evidence = Self::from_replayed_inner(receipt, diagnostics);
        evidence.terminal_counts = None;
        evidence.dispatch_counts = None;
        evidence.open_candidate_sites = None;
        evidence
    }

    fn from_replayed_inner(
        receipt: &GapReceipt,
        diagnostics: &[super::CodeQueryDiagnostic],
    ) -> Self {
        if let GapReceipt::Gap(GapAttribution::UnknownWithCauses(causes)) = receipt {
            return Self {
                unknown: true,
                causes: causes.codes.clone(),
                ..Self::default()
            };
        }
        let paths = match receipt {
            GapReceipt::Gap(
                GapAttribution::Files(paths) | GapAttribution::FilesWithCauses { files: paths, .. },
            ) => paths,
            _ => {
                return if matches!(receipt, GapReceipt::NoGap)
                    && diagnostics.iter().all(|diagnostic| {
                        !matches!(
                            diagnostic.impact,
                            super::CodeQueryDiagnosticImpact::Incomplete
                                | super::CodeQueryDiagnosticImpact::Invalid
                        )
                    }) {
                    Self::default()
                } else {
                    Self::unknown()
                };
            }
        };
        if paths.paths().len() > MAX_CAPTURED_FILES {
            return Self::unknown();
        }
        if diagnostics
            .iter()
            .any(|diagnostic| diagnostic.impact == super::CodeQueryDiagnosticImpact::Invalid)
        {
            return Self::unknown();
        }
        let mut evidence = Self::default();
        for diagnostic in diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.impact == super::CodeQueryDiagnosticImpact::Incomplete)
        {
            let Some(path) = diagnostic
                .withheld_rows_path
                .as_deref()
                .and_then(|path| WorkspaceRelativePath::new(path).ok())
            else {
                return Self::unknown();
            };
            if !paths.paths().contains(&path)
                || !diagnostic.cause_codes.is_empty()
                || !diagnostic.exhausted_roots.is_empty()
                || diagnostic
                    .incompleteness_inventory()
                    .any(|cause| cause != super::Incompleteness::Content)
            {
                return Self::unknown();
            }
            evidence.file_causes.insert((diagnostic.code, path));
        }
        let Some(sites) = qualifying_sites(diagnostics) else {
            return Self::unknown();
        };
        evidence.qualifying_sites = sites;
        if evidence.file_causes.is_empty() {
            return Self::unknown();
        }
        if let GapReceipt::Gap(GapAttribution::FilesWithCauses { causes, .. }) = receipt {
            let observed: BTreeSet<_> = evidence
                .file_causes
                .iter()
                .map(|(code, _)| cause_for_code(*code))
                .collect();
            if observed != causes.codes {
                return Self::unknown();
            }
        }
        evidence.files.extend(paths.paths().iter().cloned());
        evidence
    }

    pub fn union(mut self, other: Self) -> Self {
        join_open_candidate_sites(&mut self.open_candidate_sites, other.open_candidate_sites);
        join_dispatch_counts(&mut self.dispatch_counts, other.dispatch_counts);
        join_terminal_counts(&mut self.terminal_counts, other.terminal_counts);
        if self.unknown || other.unknown {
            self.causes.extend(other.causes);
            self.causes.extend(
                self.file_causes
                    .iter()
                    .map(|(code, _)| cause_for_code(*code)),
            );
            self.causes.extend(
                other
                    .file_causes
                    .iter()
                    .map(|(code, _)| cause_for_code(*code)),
            );
            self.unknown = true;
            self.files.clear();
            self.file_causes.clear();
            self.qualifying_sites.clear();
            return self;
        }
        let qualifying = self
            .file_causes
            .iter()
            .chain(&other.file_causes)
            .all(|(code, _)| *code == super::CodeQueryDiagnosticCode::QualifyingTypeUnresolved);
        for path in other.files {
            if !insert_evidence_path(&mut self.files, path, qualifying) {
                return Self::unknown();
            }
        }
        self.file_causes.extend(other.file_causes);
        if !merge_qualifying_sites(&mut self.qualifying_sites, other.qualifying_sites) {
            return Self::unknown();
        }
        self
    }

    pub fn forget_file_attribution(mut self) -> Self {
        self.open_candidate_sites = None;
        self.forget_file_attribution_preserving_open_candidates()
    }

    /// Start a new selection certificate only after its input is proved gap-free.
    pub fn begin_open_candidate_sites(&mut self) {
        self.open_candidate_sites = (!self.unknown
            && self.files.is_empty()
            && self.file_causes.is_empty()
            && self.causes.is_empty())
        .then(BTreeSet::new);
    }

    pub fn clear_open_candidate_sites(&mut self) {
        self.open_candidate_sites = None;
    }

    pub fn forget_file_attribution_preserving_open_candidates(mut self) -> Self {
        if !self.files.is_empty() {
            self.open_candidate_sites = None;
        }
        if !self.files.is_empty() || self.unknown {
            self.terminal_counts = None;
        }
        self.causes.extend(
            self.file_causes
                .iter()
                .map(|(code, _)| cause_for_code(*code)),
        );
        self.unknown |= !self.files.is_empty();
        self.files.clear();
        self.file_causes.clear();
        self.qualifying_sites.clear();
        self
    }
}

// A public scope reports at most 256 paths. Keep one extra path so it can
// signal truncation; any larger set is equivalent to a run-wide gap.
pub const MAX_OPEN_CANDIDATE_SITES: usize = 256;
type OpenCandidateSites = BTreeSet<(
    std::sync::Arc<WorkspaceRelativePath>,
    usize,
    usize,
    Box<str>,
)>;
fn join_open_candidate_sites(
    into: &mut Option<OpenCandidateSites>,
    other: Option<OpenCandidateSites>,
) {
    match (into.take(), other) {
        (Some(mut left), Some(right)) => {
            for site in right {
                if !left.contains(&site) && left.len() >= MAX_OPEN_CANDIDATE_SITES {
                    return;
                }
                left.insert(site);
            }
            *into = Some(left);
        }
        _ => *into = None,
    }
}
const MAX_CAPTURED_FILES: usize = 257;
// Pending qualifying sites can be discharged by a union. Bound their file and
// site inventories before applying the public cap. Beyond either pending
// bound a whole run widens to Unknown even if sliced units could discharge all
// their sites; that conservative divergence bounds transient memory.
const MAX_PENDING_QUALIFYING_FILES: usize = super::MAX_SCANNED_FILES;
const MAX_PENDING_QUALIFYING_SITES: usize = super::MAX_PIPELINE_ROWS;
// Seed partitions are file-scoped. A per-file bound makes a whole execution
// and its file-sliced execution widen on the same evidence.
const MAX_CAPTURED_QUALIFYING_SITES: usize = 4096;
type QualifyingSite = (WorkspaceRelativePath, usize, usize);
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct QualifyingSites {
    files: BTreeMap<WorkspaceRelativePath, BTreeMap<(usize, usize), usize>>,
    total: usize,
}

impl std::ops::Deref for QualifyingSites {
    type Target = BTreeMap<WorkspaceRelativePath, BTreeMap<(usize, usize), usize>>;
    fn deref(&self) -> &Self::Target {
        &self.files
    }
}

impl QualifyingSites {
    fn clear(&mut self) {
        self.files.clear();
        self.total = 0;
    }
}

fn merge_qualifying_sites(into: &mut QualifyingSites, from: QualifyingSites) -> bool {
    for (path, sites) in from.files {
        for ((start, end), count) in sites {
            if !insert_qualifying_site(into, (path.clone(), start, end), count) {
                return false;
            }
        }
    }
    true
}

fn insert_qualifying_site(into: &mut QualifyingSites, site: QualifyingSite, count: usize) -> bool {
    if into.len() >= MAX_PENDING_QUALIFYING_FILES && !into.contains_key(&site.0) {
        return false;
    }
    let offset = (site.1, site.2);
    let is_new = into
        .files
        .get(&site.0)
        .is_none_or(|sites| !sites.contains_key(&offset));
    if is_new && into.total >= MAX_PENDING_QUALIFYING_SITES {
        return false;
    }
    let sites = into.files.entry(site.0).or_default();
    if sites.len() >= MAX_CAPTURED_QUALIFYING_SITES && !sites.contains_key(&offset) {
        return false;
    }
    let slot = sites.entry(offset).or_default();
    if is_new {
        into.total += 1;
    }
    *slot = slot
        .checked_add(count)
        .expect("qualifying event count fits in memory");
    true
}

fn qualifying_sites(diagnostics: &[super::CodeQueryDiagnostic]) -> Option<QualifyingSites> {
    let mut sites = QualifyingSites::default();
    for diagnostic in diagnostics.iter().filter(|d| {
        d.impact == super::CodeQueryDiagnosticImpact::Incomplete
            && d.code == super::CodeQueryDiagnosticCode::QualifyingTypeUnresolved
    }) {
        let source = diagnostic.source.as_ref()?;
        let path = WorkspaceRelativePath::new(&source.path).ok()?;
        let site = (path, source.start_byte, source.end_byte);
        if !insert_qualifying_site(&mut sites, site, 1) {
            return None;
        }
    }
    Some(sites)
}

fn insert_bounded_path(
    paths: &mut BTreeSet<WorkspaceRelativePath>,
    path: WorkspaceRelativePath,
) -> bool {
    if paths.len() >= MAX_CAPTURED_FILES && !paths.contains(&path) {
        return false;
    }
    paths.insert(path);
    true
}

fn insert_evidence_path(
    paths: &mut BTreeSet<WorkspaceRelativePath>,
    path: WorkspaceRelativePath,
    qualifying: bool,
) -> bool {
    let limit = if qualifying {
        MAX_PENDING_QUALIFYING_FILES
    } else {
        MAX_CAPTURED_FILES
    };
    if paths.len() > limit || (paths.len() == limit && !paths.contains(&path)) {
        return false;
    }
    paths.insert(path);
    true
}

impl GapEvents {
    fn forget_paths(&mut self) {
        self.open_candidate_sites = None;
        self.terminal_counts = None;
        self.causes.extend(
            self.file_causes
                .iter()
                .map(|(code, _)| cause_for_code(*code)),
        );
        self.unknown = true;
        self.files.clear();
        self.file_causes.clear();
        self.qualifying_sites.clear();
    }
    fn widen(&mut self) {
        self.open_candidate_sites = None;
        self.terminal_counts = None;
        self.causes.extend(
            self.file_causes
                .iter()
                .map(|(code, _)| cause_for_code(*code)),
        );
        self.causes.insert(GapCause::Unclassified);
        self.unknown = true;
        self.files.clear();
        self.file_causes.clear();
        self.qualifying_sites.clear();
    }

    fn absorb(&mut self, evidence: GapEvidence) {
        join_open_candidate_sites(
            &mut self.open_candidate_sites,
            evidence.open_candidate_sites,
        );
        join_dispatch_counts(&mut self.dispatch_counts, evidence.dispatch_counts);
        join_terminal_counts(&mut self.terminal_counts, evidence.terminal_counts);
        self.local_seed |= evidence.unknown || !evidence.files.is_empty();
        if self.unknown || evidence.unknown {
            self.causes.extend(evidence.causes);
            self.causes.extend(
                self.file_causes
                    .iter()
                    .map(|(code, _)| cause_for_code(*code)),
            );
            self.causes.extend(
                evidence
                    .file_causes
                    .iter()
                    .map(|(code, _)| cause_for_code(*code)),
            );
            self.unknown = true;
            self.files.clear();
            self.file_causes.clear();
            self.qualifying_sites.clear();
            return;
        }
        let qualifying = self
            .file_causes
            .iter()
            .chain(&evidence.file_causes)
            .all(|(code, _)| *code == super::CodeQueryDiagnosticCode::QualifyingTypeUnresolved);
        for path in evidence.files {
            if !insert_evidence_path(&mut self.files, path, qualifying) {
                self.widen();
                return;
            }
        }
        self.file_causes.extend(evidence.file_causes);
        if !merge_qualifying_sites(&mut self.qualifying_sites, evidence.qualifying_sites) {
            self.widen();
        }
    }
}

/// A request-local ledger used only while an audited synchronous seed runs.
#[doc(hidden)]
pub struct GapCapture(std::rc::Rc<std::cell::RefCell<GapEvents>>);

/// An audited producer's proof for diagnostics emitted in this scope.
#[doc(hidden)]
pub struct LocalDiagnosticProof(
    (
        super::CodeQueryDiagnosticCode,
        Option<WorkspaceRelativePath>,
    ),
);

pub struct OpenCandidateSelectionProof;
impl Drop for OpenCandidateSelectionProof {
    fn drop(&mut self) {
        OPEN_CANDIDATE_PROOF.with(|proof| {
            assert!(
                proof.borrow_mut().take().is_some(),
                "open candidate proof scopes balance"
            )
        });
    }
}

/// Covers exactly one audited call-binding diagnostic and its retained push.
#[doc(hidden)]
pub struct DispatchDiagnosticProof;
impl DispatchDiagnosticProof {
    pub fn retained(&self) {
        CAPTURES.with(|captures| {
            if let Some(events) = captures.borrow().last() {
                let mut events = events.borrow_mut();
                events.dispatch_counts = events.dispatch_counts.and_then(|mut counts| {
                    counts.retained = counts.retained.checked_add(1)?;
                    Some(counts)
                });
            }
        });
    }
}
impl Drop for DispatchDiagnosticProof {
    fn drop(&mut self) {
        DISPATCH_PROOF.with(|proof| assert!(proof.replace(false), "dispatch proof scopes balance"));
    }
}

/// Encloses the audited producer and its insertion into the diagnostics list.
#[doc(hidden)]
pub struct TerminalDiagnosticProof {
    _local: LocalDiagnosticProof,
}
impl TerminalDiagnosticProof {
    pub fn retained(&self) {
        CAPTURES.with(|captures| {
            if let Some(events) = captures.borrow().last() {
                let mut events = events.borrow_mut();
                events.terminal_counts = events.terminal_counts.and_then(|(emitted, retained)| {
                    retained.checked_add(1).map(|retained| (emitted, retained))
                });
            }
        });
    }
}
impl Drop for TerminalDiagnosticProof {
    fn drop(&mut self) {
        TERMINAL_PROOFS.with(|depth| {
            depth.set(
                depth
                    .get()
                    .checked_sub(1)
                    .expect("terminal proof scopes balance"),
            )
        });
    }
}

impl Drop for LocalDiagnosticProof {
    fn drop(&mut self) {
        LOCAL_DIAGNOSTIC_PROOFS.with(|proofs| {
            assert_eq!(
                proofs
                    .borrow_mut()
                    .pop()
                    .expect("local proof stack is balanced"),
                self.0,
                "local proof scopes close in stack order"
            );
        });
    }
}

impl GapCapture {
    /// Record a display observation independently of the gap proof.
    pub fn record_gap_site(code: super::CodeQueryDiagnosticCode, site: Option<super::GapSite>) {
        let mut site = site;
        let captured = SITE_CAPTURES.with(|captures| {
            if let Some(sample) = captures.borrow().last() {
                sample.borrow_mut().record(code, site.take());
                true
            } else {
                false
            }
        });
        if !captured {
            CAPTURES.with(|captures| {
                if let Some(events) = captures.borrow().last() {
                    events.borrow_mut().gap_sites.record(code, site);
                }
            });
        }
    }

    /// Replay a memo observation under its exact scan key.
    pub fn record_memo_gap_sites(
        key: GapSiteMemoKey,
        sample: std::sync::Arc<super::GapSiteAccumulator<super::CodeQueryDiagnosticCode>>,
    ) {
        if sample.is_empty() {
            return;
        }
        CAPTURES.with(|captures| {
            if let Some(events) = captures.borrow().last() {
                let mut events = events.borrow_mut();
                if let Some(old) = events.memo_gap_sites.get_mut(&key) {
                    if sample.total_observations() > old.total_observations()
                        || (sample.total_observations() == old.total_observations()
                            && sample.canonical_cmp(old).is_lt())
                    {
                        *old = sample;
                    }
                } else {
                    events.memo_gap_sites.insert(key, sample);
                }
            }
        });
    }

    pub fn memo_gap_sites(
        &self,
    ) -> Vec<(
        GapSiteMemoKey,
        std::sync::Arc<super::GapSiteAccumulator<super::CodeQueryDiagnosticCode>>,
    )> {
        self.0
            .borrow()
            .memo_gap_sites
            .iter()
            .map(|(key, sample)| (key.clone(), sample.clone()))
            .collect()
    }

    /// Snapshot this capture's display observations for a result or memo.
    pub fn gap_sites(&self) -> super::GapSiteAccumulator<super::CodeQueryDiagnosticCode> {
        self.0.borrow().gap_sites.clone()
    }

    pub fn current_gap_sites() -> super::GapSiteAccumulator<super::CodeQueryDiagnosticCode> {
        CAPTURES.with(|captures| {
            captures
                .borrow()
                .last()
                .map_or_else(Default::default, |events| events.borrow().gap_sites.clone())
        })
    }

    /// Replay a disjoint memo product exactly once into the current capture.
    pub fn absorb_gap_sites(sites: super::GapSiteAccumulator<super::CodeQueryDiagnosticCode>) {
        CAPTURES.with(|captures| {
            if let Some(events) = captures.borrow().last() {
                events.borrow_mut().gap_sites.merge(sites);
            }
        });
    }

    /// Execution dependence of this query's owner evidence, retained even if
    /// the proof was subsequently discarded for another reason.
    pub fn identical_body_owner_reuse(
        &self,
    ) -> brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict {
        self.0.borrow().owner_capture.as_ref().map_or(
            brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
            |capture| capture.borrow().reuse,
        )
    }

    /// Read the active query's owner-ledger verdict after downstream work.
    pub fn current_identical_body_owner_reuse()
    -> brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict {
        CAPTURES.with(|captures| {
            captures
                .borrow()
                .last()
                .and_then(|events| events.borrow().owner_capture.clone())
                .map_or(
                    brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
                    |capture| {
                        let capture = capture.borrow();
                        capture.reuse
                    },
                )
        })
    }
    /// Scope one audited complete-binding, open-dispatch emission.
    pub fn dispatch_diagnostic_proof() -> DispatchDiagnosticProof {
        DISPATCH_PROOF.with(|proof| assert!(!proof.replace(true), "dispatch proofs do not nest"));
        DispatchDiagnosticProof
    }

    /// Scope exactly the call-binding terminal rejection and its retained push.
    pub fn terminal_diagnostic_proof(
        path: Option<WorkspaceRelativePath>,
    ) -> TerminalDiagnosticProof {
        TERMINAL_PROOFS.with(|depth| {
            depth.set(
                depth
                    .get()
                    .checked_add(1)
                    .expect("terminal proof depth fits"),
            )
        });
        TerminalDiagnosticProof {
            _local: Self::local_diagnostic_proof(
                super::CodeQueryDiagnosticCode::CallBindingSelectorRejected,
                path,
            ),
        }
    }

    pub fn declared_subset_omissions() -> DeclaredSubsetOmissions {
        DECLARED_SUBSET_OMISSIONS.with(|count| {
            count.set(count.get().checked_add(1).expect("subset proof depth fits"));
        });
        DeclaredSubsetOmissions
    }
    pub fn enter(local_seed: bool) -> Self {
        let owner_capture = CAPTURES.with(|captures| {
            captures
                .borrow()
                .last()
                .and_then(|events| events.borrow().owner_capture.clone())
        });
        let events = std::rc::Rc::new(std::cell::RefCell::new(GapEvents {
            local_seed,
            open_candidate_sites: Some(BTreeSet::new()),
            dispatch_counts: Some(DispatchCounts::default()),
            terminal_counts: Some((0, 0)),
            owner_capture,
            ..GapEvents::default()
        }));
        CAPTURES.with(|captures| captures.borrow_mut().push(events.clone()));
        Self(events)
    }

    /// Start a fresh query-local owner ledger. Nested operator captures share
    /// this ledger, while another query always starts with an empty one.
    pub fn enter_with_owner_limit(local_seed: bool, owner_limit: usize) -> Self {
        let events = std::rc::Rc::new(std::cell::RefCell::new(GapEvents {
            local_seed,
            open_candidate_sites: Some(BTreeSet::new()),
            dispatch_counts: Some(DispatchCounts::default()),
            terminal_counts: Some((0, 0)),
            owner_capture: Some(std::rc::Rc::new(std::cell::RefCell::new(OwnerCapture {
                limit: owner_limit,
                unknown: owner_limit == 0,
                ..OwnerCapture::default()
            }))),
            owner_root: true,
            ..GapEvents::default()
        }));
        CAPTURES.with(|captures| captures.borrow_mut().push(events.clone()));
        Self(events)
    }

    /// Begin another query without inheriting its caller's owner ledger.
    pub fn enter_isolated(local_seed: bool) -> Self {
        let events = std::rc::Rc::new(std::cell::RefCell::new(GapEvents {
            local_seed,
            open_candidate_sites: Some(BTreeSet::new()),
            dispatch_counts: Some(DispatchCounts::default()),
            terminal_counts: Some((0, 0)),
            ..GapEvents::default()
        }));
        CAPTURES.with(|captures| captures.borrow_mut().push(events.clone()));
        Self(events)
    }

    pub fn identical_body_owners_enabled() -> bool {
        CAPTURES.with(|captures| {
            captures.borrow().last().is_some_and(|events| {
                events
                    .borrow()
                    .owner_capture
                    .as_ref()
                    .is_some_and(|capture| !capture.borrow().unknown)
            })
        })
    }

    /// Whether this query has only audited, content-local owner gaps at the
    /// result boundary. A generic unknown or an unsupported diagnostic does
    /// not acquire a result-limit claim from an unrelated owner event.
    pub fn has_identical_body_owner_gaps(diagnostics: &[super::CodeQueryDiagnostic]) -> bool {
        use super::{CodeQueryDiagnosticCode as C, CodeQueryDiagnosticImpact as I, Incompleteness};
        let mut found = false;
        for diagnostic in diagnostics {
            if diagnostic.impact == I::Invalid {
                return false;
            }
            if diagnostic.impact != I::Incomplete {
                continue;
            }
            if !matches!(
                diagnostic.code,
                C::BranchRelationDerivationIncomplete | C::RowPredicateUndecided
            ) || !diagnostic.cause_codes.is_empty()
                || !diagnostic.exhausted_roots.is_empty()
                || diagnostic
                    .incompleteness_inventory()
                    .any(|cause| cause != Incompleteness::Content)
            {
                return false;
            }
            found = true;
        }
        found
            && CAPTURES.with(|captures| {
                captures.borrow().last().is_some_and(|events| {
                    let events = events.borrow();
                    events.owner_root
                        && events.owner_capture.as_ref().is_some_and(|owner| {
                            let owner = owner.borrow();
                            !owner.unknown && !owner.owners.is_empty()
                        })
                })
            })
    }

    pub fn set_identical_body_budget(
        budget: std::sync::Arc<brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget>,
    ) {
        CAPTURES.with(|captures| {
            if let Some(capture) = captures
                .borrow()
                .last()
                .and_then(|events| events.borrow().owner_capture.clone())
            {
                let mut capture = capture.borrow_mut();
                assert!(capture.reservation.is_none() && capture.owners.is_empty());
                capture.reservation = Some(
                    brokk_bifrost_core::execution_memory_budget::MemoryReservation::new(budget),
                );
            }
        });
    }

    /// Transfer the captured owner's charge to the retained query product.
    pub fn transfer_identical_body_reservation(
        destination: &mut brokk_bifrost_core::execution_memory_budget::MemoryReservation,
    ) {
        CAPTURES.with(|captures| {
            if let Some(capture) = captures
                .borrow()
                .last()
                .and_then(|events| events.borrow().owner_capture.clone())
                && let Some(reservation) = capture.borrow_mut().reservation.as_mut()
            {
                reservation.take_into(destination);
            }
        });
    }

    pub fn record_identical_body_owner(owner: &str) {
        CAPTURES.with(|captures| {
            if let Some(capture) = captures
                .borrow()
                .last()
                .and_then(|events| events.borrow().owner_capture.clone())
            {
                let mut capture = capture.borrow_mut();
                if capture.unknown || capture.owners.contains(owner) {
                    return;
                }
                if !valid_branch_owner(owner) {
                    capture.discard();
                } else if capture.owners.len() >= capture.limit {
                    capture.reuse.join_in(
                        brokk_bifrost_core::analyzer::carried_context::record_owned_budget_refusal(),
                    );
                    capture.discard();
                } else {
                    let Some(reservation) = capture.reservation.as_mut() else {
                        capture.discard();
                        return;
                    };
                    if reservation
                        .reserve(branch_owner_bytes(owner.len()))
                        .is_err()
                    {
                        capture.reuse.join_in(
                            brokk_bifrost_core::analyzer::carried_context::record_owned_budget_refusal(),
                        );
                        capture.discard();
                        return;
                    }
                    // A boxed str has exactly its length as String capacity;
                    // admission above therefore covers the allocation before
                    // it is made, without relying on a growth heuristic.
                    let owned = Box::<str>::from(owner).into_string();
                    debug_assert_eq!(owned.capacity(), owner.len());
                    capture.owners.insert(owned);
                }
            }
        });
    }

    pub fn forget_identical_body_owners() {
        CAPTURES.with(|captures| {
            if let Some(capture) = captures
                .borrow()
                .last()
                .and_then(|events| events.borrow().owner_capture.clone())
            {
                let mut capture = capture.borrow_mut();
                capture.discard();
            }
        });
    }

    /// Release optional owner evidence when it prevents retaining a result.
    /// Return the refusal verdict only if a live reservation was released.
    pub fn release_identical_body_owners_for_output()
    -> Option<brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict> {
        Self::release_identical_body_owners(false)
    }

    /// Reclaim only a live ledger whose owners have not moved to a receipt.
    /// The returned verdict remains in the ledger until query finalization.
    pub fn release_identical_body_owners_for_execution()
    -> Option<brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict> {
        Self::release_identical_body_owners(true)
    }

    fn release_identical_body_owners(
        require_live_owners: bool,
    ) -> Option<brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict> {
        CAPTURES.with(|captures| {
            let capture = captures
                .borrow()
                .last()
                .and_then(|events| events.borrow().owner_capture.clone())?;
            let mut capture = capture.borrow_mut();
            if (require_live_owners && capture.owners.is_empty())
                || capture
                    .reservation
                    .as_ref()
                    .map_or(0, |charge| charge.bytes())
                    == 0
            {
                return None;
            }
            let refusal =
                brokk_bifrost_core::analyzer::carried_context::record_owned_budget_refusal();
            capture.reuse.join_in(refusal);
            capture.discard();
            Some(refusal)
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn identical_body_owner_reserved_bytes() -> usize {
        CAPTURES.with(|captures| {
            captures
                .borrow()
                .last()
                .and_then(|events| events.borrow().owner_capture.clone())
                .map(|capture| {
                    let capture = capture.borrow();
                    capture.reservation.as_ref().map_or(0, |r| r.bytes())
                })
                .unwrap_or(0)
        })
    }

    /// Add owner coverage only after the entire audited query and its
    /// presentation have finished. Preserve independently proved file scope;
    /// the owner evidence alone never proves which files have gaps.
    pub fn refine_identical_body_owners(
        receipt: GapReceipt,
        completion: &super::CodeQueryCompletion,
        truncated: bool,
        diagnostics: &[super::CodeQueryDiagnostic],
    ) -> GapReceipt {
        use super::{
            CodeQueryCompletion, CodeQueryDiagnosticCode as C, CodeQueryDiagnosticImpact as I,
            Incompleteness,
        };
        let supported = |code| {
            matches!(
                code,
                C::BranchRelationDerivationIncomplete | C::RowPredicateUndecided
            )
        };
        if truncated
            || !matches!(receipt, GapReceipt::Gap(_))
            || !matches!(completion, CodeQueryCompletion::Incomplete { codes } if !codes.is_empty() && codes.iter().copied().all(supported))
            || super::code_query_completion(false, diagnostics) != *completion
            || diagnostics.iter().any(|diagnostic| {
                diagnostic.impact == I::Invalid
                    || (diagnostic.impact == I::Incomplete
                        && (!supported(diagnostic.code)
                            || !diagnostic.cause_codes.is_empty()
                            || !diagnostic.exhausted_roots.is_empty()
                            || diagnostic
                                .incompleteness_inventory()
                                .any(|cause| cause != Incompleteness::Content)))
            })
        {
            return receipt;
        }
        if matches!(
            &receipt,
            GapReceipt::Gap(
                GapAttribution::UnknownWithCauses(causes)
                    | GapAttribution::FilesWithCauses { causes, .. }
            ) if causes.codes != [GapCause::Unclassified].into_iter().collect()
        ) {
            return receipt;
        }
        CAPTURES.with(|captures| {
            let captures = captures.borrow();
            let Some(events) = captures.last() else {
                return receipt;
            };
            let events = events.borrow();
            if !events.owner_root {
                return receipt;
            }
            let Some(capture) = &events.owner_capture else {
                return receipt;
            };
            let mut capture = capture.borrow_mut();
            if capture.unknown || capture.owners.is_empty() {
                return receipt;
            }
            let retained_bytes = capture
                .reservation
                .as_ref()
                .expect("captured owners have a reservation")
                .bytes();
            let causes = GapCauses {
                codes: [GapCause::Unclassified].into_iter().collect(),
                branch_owners: Some(BranchOwnerGaps {
                    limit: capture.limit,
                    owners: std::mem::take(&mut capture.owners),
                    retained_bytes,
                }),
            };
            match receipt {
                GapReceipt::Gap(GapAttribution::Files(files))
                | GapReceipt::Gap(GapAttribution::FilesWithCauses { files, .. }) => {
                    GapReceipt::Gap(GapAttribution::FilesWithCauses { files, causes })
                }
                _ => GapReceipt::Gap(GapAttribution::UnknownWithCauses(causes)),
            }
        })
    }

    /// Return this synchronous scope's events as an owned branch value.
    pub fn evidence(&self) -> GapEvidence {
        let events = self.0.borrow();
        GapEvidence {
            open_candidate_sites: events.open_candidate_sites.clone(),
            dispatch_counts: events.dispatch_counts,
            terminal_counts: events.terminal_counts,
            files: events.files.clone(),
            file_causes: events.file_causes.clone(),
            qualifying_sites: events.qualifying_sites.clone(),
            unknown: events.unknown,
            causes: events.causes.clone(),
        }
    }

    pub fn current_evidence() -> GapEvidence {
        CAPTURES.with(|captures| {
            captures
                .borrow()
                .last()
                .map_or_else(GapEvidence::unknown, |events| {
                    let events = events.borrow();
                    GapEvidence {
                        open_candidate_sites: events.open_candidate_sites.clone(),
                        dispatch_counts: events.dispatch_counts,
                        terminal_counts: events.terminal_counts,
                        files: events.files.clone(),
                        file_causes: events.file_causes.clone(),
                        qualifying_sites: events.qualifying_sites.clone(),
                        unknown: events.unknown,
                        causes: events.causes.clone(),
                    }
                })
        })
    }

    pub fn absorb_current(evidence: GapEvidence) {
        CAPTURES.with(|captures| {
            if let Some(events) = captures.borrow().last() {
                let mut events = events.borrow_mut();
                if (evidence.unknown || !evidence.files.is_empty() || !evidence.causes.is_empty())
                    && let Some(owner) = &events.owner_capture
                {
                    owner.borrow_mut().unknown = true;
                }
                events.absorb(evidence);
                events.terminal_counts = None;
                events.dispatch_counts = None;
            }
        });
    }

    /// Reconcile a completed child's events in its enclosing scope.
    pub fn absorb(&self, evidence: GapEvidence) {
        if (evidence.unknown || !evidence.files.is_empty() || !evidence.causes.is_empty())
            && let Some(owner) = &self.0.borrow().owner_capture
        {
            owner.borrow_mut().unknown = true;
        }
        self.0.borrow_mut().absorb(evidence);
    }

    /// The exact owner-admitted query reconciles its already checked operator
    /// evidence here, including its own deliberately broad branch receipt.
    pub fn absorb_audited_query(&self, evidence: GapEvidence) {
        self.0.borrow_mut().absorb(evidence);
    }

    /// Inspect a memoized producer without consuming its enclosing node's
    /// ledger. Memo ownership needs a separate bounded copy of the evidence.
    pub fn preview_current(
        completion: &super::CodeQueryCompletion,
        truncated: bool,
        diagnostics: &[super::CodeQueryDiagnostic],
    ) -> GapReceipt {
        if CAPTURES.with(|captures| captures.borrow().is_empty()) {
            return if truncated {
                GapReceipt::Gap(GapAttribution::Unknown)
            } else {
                GapReceipt::from_completion(completion)
            };
        }
        let evidence = Self::current_evidence();
        let capture = Self::enter(true);
        capture.absorb(evidence);
        Self::current(completion, truncated, diagnostics)
    }

    /// Record a producer or boundary without an exhaustive file proof.
    pub fn report_unknown() {
        Self::forget_identical_body_owners();
        let preserve =
            OPEN_CANDIDATE_PROOF.with(|p| p.borrow().as_ref().is_some_and(|(_, _, used)| *used));
        if preserve {
            CAPTURES.with(|captures| {
                if let Some(events) = captures.borrow().last() {
                    let mut events = events.borrow_mut();
                    let sites = events.open_candidate_sites.take();
                    events.dispatch_counts = None;
                    events.widen();
                    events.open_candidate_sites = sites;
                }
            });
        } else {
            record_unknown_gap();
        }
    }

    pub fn open_candidate_selection_proof(
        path: WorkspaceRelativePath,
        spans: Vec<(usize, usize, Box<str>)>,
    ) -> OpenCandidateSelectionProof {
        OPEN_CANDIDATE_PROOF.with(|proof| {
            assert!(
                proof.borrow_mut().replace((path, spans, false)).is_none(),
                "open candidate proofs do not nest"
            )
        });
        OpenCandidateSelectionProof
    }

    /// Scope an audited synchronous producer while it emits diagnostics.
    /// The caller proves every row withheld by this code is in `path`.
    #[doc(hidden)]
    pub fn local_diagnostic_proof(
        code: super::CodeQueryDiagnosticCode,
        path: Option<WorkspaceRelativePath>,
    ) -> LocalDiagnosticProof {
        assert!(matches!(
            code,
            super::CodeQueryDiagnosticCode::FlowStateAxisUnsupported
                | super::CodeQueryDiagnosticCode::EffectDerivationIncomplete
                | super::CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete
                | super::CodeQueryDiagnosticCode::FailureHandlerDerivationIncomplete
                | super::CodeQueryDiagnosticCode::OccurrenceRoleUnsupported
                | super::CodeQueryDiagnosticCode::OccurrenceResolutionIncomplete
                | super::CodeQueryDiagnosticCode::EnvironmentDerivationIncomplete
                | super::CodeQueryDiagnosticCode::SemanticAnalysisPartial
                | super::CodeQueryDiagnosticCode::SemanticCapabilityUnsupported
                | super::CodeQueryDiagnosticCode::UnsupportedStructuralFeature
                | super::CodeQueryDiagnosticCode::CallBindingSelectorRejected
                | super::CodeQueryDiagnosticCode::QualifyingTypeUnresolved
                | super::CodeQueryDiagnosticCode::StructuralRoleCoverageIncomplete
        ));
        let proof = (code, path);
        LOCAL_DIAGNOSTIC_PROOFS.with(|proofs| proofs.borrow_mut().push(proof.clone()));
        LocalDiagnosticProof(proof)
    }

    /// A nonlocal operator cannot carry earlier file attribution forward.
    pub fn forget_files() {
        CAPTURES.with(|captures| {
            if let Some(events) = captures.borrow().last() {
                let mut events = events.borrow_mut();
                if !events.files.is_empty() {
                    events.forget_paths();
                }
            }
        });
    }

    /// Check raw or normalized diagnostics against the independent audited
    /// dispatch inventory without interpreting a collapsed gap receipt.
    pub fn dispatch_event_certificate(
        diagnostics: &[super::CodeQueryDiagnostic],
        truncated: bool,
        normalized: bool,
    ) -> Option<DispatchEventCertificate> {
        if truncated {
            return None;
        }
        CAPTURES.with(|captures| {
            let captures = captures.borrow();
            let events = captures.last()?.borrow();
            dispatch_diagnostics_match(events.dispatch_counts, diagnostics, normalized, true)
                .then_some(DispatchEventCertificate(()))
        })
    }

    /// Check the live ledger without cloning its bounded path set.
    pub fn terminal_event_certificate(
        diagnostics: &[super::CodeQueryDiagnostic],
        truncated: bool,
    ) -> Option<TerminalEventCertificate> {
        if truncated {
            return None;
        }
        CAPTURES.with(|captures| {
            let captures = captures.borrow();
            let events = captures.last()?.borrow();
            terminal_diagnostics_match(
                events.terminal_counts,
                events.unknown,
                &events.file_causes,
                diagnostics,
                true,
            )
            .then_some(TerminalEventCertificate(()))
        })
    }

    /// Consume the live file ledger before the query's diagnostics are adapted.
    pub fn current(
        completion: &super::CodeQueryCompletion,
        truncated: bool,
        diagnostics: &[super::CodeQueryDiagnostic],
    ) -> GapReceipt {
        let receipt = CAPTURES.with(|captures| {
            if truncated {
                return GapReceipt::Gap(GapAttribution::Unknown);
            }
            let captures = captures.borrow();
            let Some(events) = captures.last() else {
                return GapReceipt::from_completion(completion);
            };
            let mut events = events.borrow_mut();
            // Outside the audited seed-rooted plans, some traversal causes
            // are reclassified or discharged before query completion (for
            // example an explicitly declared proven subset). Their final raw
            // completion is authoritative until those transforms carry typed
            // receipts of their own.
            if events.local_seed && events.unknown {
                return if events.causes.is_empty() {
                    GapReceipt::Gap(GapAttribution::Unknown)
                } else {
                    GapReceipt::Gap(GapAttribution::UnknownWithCauses(GapCauses::new(
                        events.causes.clone(),
                    )))
                };
            }
            if events.files.is_empty() {
                return GapReceipt::from_completion(completion);
            }
            let super::CodeQueryCompletion::Incomplete { codes } = completion else {
                return GapReceipt::Gap(GapAttribution::Unknown);
            };
            if !events.local_seed
                || codes.is_empty()
                || diagnostics.iter().any(|diagnostic| {
                    diagnostic.impact == super::CodeQueryDiagnosticImpact::Invalid
                })
            {
                return GapReceipt::Gap(GapAttribution::Unknown);
            }
            let mut accounted_codes = BTreeSet::new();
            let mut accounted_causes = BTreeSet::new();
            for diagnostic in diagnostics.iter().filter(|diagnostic| {
                diagnostic.impact == super::CodeQueryDiagnosticImpact::Incomplete
            }) {
                let code = diagnostic.code;
                if diagnostic
                    .incompleteness_inventory()
                    .any(|cause| cause != super::Incompleteness::Content)
                    || !diagnostic.cause_codes.is_empty()
                    || !diagnostic.exhausted_roots.is_empty()
                {
                    return GapReceipt::Gap(GapAttribution::Unknown);
                }
                let Some(path) = diagnostic
                    .withheld_rows_path
                    .as_deref()
                    .and_then(|path| WorkspaceRelativePath::new(path).ok())
                else {
                    return GapReceipt::Gap(GapAttribution::Unknown);
                };
                if !events.file_causes.contains(&(code, path.clone())) {
                    return GapReceipt::Gap(GapAttribution::Unknown);
                }
                accounted_causes.insert((code, path));
                accounted_codes.insert(code);
            }
            if codes.iter().any(|code| !accounted_codes.contains(code))
                || events.file_causes != accounted_causes
                || qualifying_sites(diagnostics).as_ref() != Some(&events.qualifying_sites)
            {
                return GapReceipt::Gap(GapAttribution::Unknown);
            }
            if events.files.len() > MAX_CAPTURED_FILES {
                return GapReceipt::Gap(GapAttribution::Unknown);
            }
            let causes = GapCauses::new(
                events
                    .file_causes
                    .iter()
                    .map(|(code, _)| cause_for_code(*code))
                    .collect(),
            );
            let files = std::mem::take(&mut events.files);
            events.file_causes.clear();
            events.qualifying_sites.clear();
            GapReceipt::Gap(GapAttribution::FilesWithCauses {
                files: NonEmptyPaths::new(files),
                causes,
            })
        });
        debug_assert!(
            !matches!(
                completion,
                super::CodeQueryCompletion::Incomplete { .. }
                    | super::CodeQueryCompletion::Cancelled
                    | super::CodeQueryCompletion::Invalid { .. }
            ) || !matches!(receipt, GapReceipt::NoGap),
            "an incomplete query must carry a gap receipt"
        );
        receipt
    }
}

impl Drop for GapCapture {
    fn drop(&mut self) {
        CAPTURES.with(|captures| {
            let last = captures
                .borrow_mut()
                .pop()
                .expect("gap capture stack is balanced");
            assert!(
                std::rc::Rc::ptr_eq(&last, &self.0),
                "gap captures close in stack order"
            );
        });
    }
}

pub(super) fn record_unknown_gap() {
    GapCapture::forget_identical_body_owners();
    record_unknown_gap_without_owner_poison();
}

fn record_unknown_gap_without_owner_poison() {
    CAPTURES.with(|captures| {
        if let Some(events) = captures.borrow().last() {
            let mut events = events.borrow_mut();
            events.dispatch_counts = None;
            events.widen();
        }
    });
}

pub(super) fn record_diagnostic_gap(diagnostic: &super::CodeQueryDiagnostic) {
    let certified = OPEN_CANDIDATE_PROOF.with(|proof| {
        let mut proof = proof.borrow_mut();
        let (path, spans, used) = proof.as_mut()?;
        if *used
            || spans.is_empty()
            || !open_candidate_diagnostic(diagnostic)
            || diagnostic
                .source
                .as_ref()
                .is_none_or(|s| s.path != path.as_str())
        {
            return None;
        }
        *used = true;
        let path = std::sync::Arc::new(path.clone());
        Some(
            spans
                .iter()
                .map(|(start, end, spelling)| (path.clone(), *start, *end, spelling.clone()))
                .collect::<OpenCandidateSites>(),
        )
    });
    CAPTURES.with(|captures| {
        if let Some(events) = captures.borrow().last() {
            let mut events = events.borrow_mut();
            match &certified {
                Some(sites) => {
                    join_open_candidate_sites(&mut events.open_candidate_sites, Some(sites.clone()))
                }
                None => events.open_candidate_sites = None,
            }
        }
    });
    if !matches!(
        diagnostic.code,
        super::CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete
            | super::CodeQueryDiagnosticCode::RowPredicateUndecided
    ) || diagnostic.impact != super::CodeQueryDiagnosticImpact::Incomplete
        || !diagnostic.cause_codes.is_empty()
        || !diagnostic.exhausted_roots.is_empty()
        || diagnostic
            .incompleteness_inventory()
            .any(|cause| cause != super::Incompleteness::Content)
    {
        GapCapture::forget_identical_body_owners();
    }
    let audited_dispatch = DISPATCH_PROOF.with(|proof| proof.get())
        && diagnostic.code == super::CodeQueryDiagnosticCode::CallBindingDispatchPartial
        && diagnostic.impact == super::CodeQueryDiagnosticImpact::Incomplete
        && diagnostic
            .incompleteness_inventory()
            .all(|cause| cause == super::Incompleteness::Content)
        && diagnostic.cause_codes.is_empty()
        && diagnostic.exhausted_roots.is_empty();
    CAPTURES.with(|captures| {
        if let Some(events) = captures.borrow().last() {
            let mut events = events.borrow_mut();
            if audited_dispatch {
                events.dispatch_counts = events.dispatch_counts.and_then(|mut counts| {
                    counts.emitted = counts.emitted.checked_add(1)?;
                    Some(counts)
                });
            } else {
                events.dispatch_counts = None;
            }
        }
    });
    if !TERMINAL_PROOFS.with(|depth| depth.get() > 0) {
        CAPTURES.with(|captures| {
            if let Some(events) = captures.borrow().last() {
                events.borrow_mut().terminal_counts = None;
            }
        });
    }
    if diagnostic.code == super::CodeQueryDiagnosticCode::CallRelationCandidatesOmitted
        && diagnostic.impact == super::CodeQueryDiagnosticImpact::Incomplete
        && DECLARED_SUBSET_OMISSIONS.with(|count| count.get() != 0)
        && diagnostic.cause_codes.is_empty()
        && diagnostic.exhausted_roots.is_empty()
        && diagnostic
            .call_relation_facts
            .as_ref()
            .is_none_or(|facts| facts.incomplete_reads.is_empty())
        && diagnostic.incompleteness_inventory().all(|cause| {
            matches!(
                cause,
                super::Incompleteness::Content
                    | super::Incompleteness::Operational(super::DiagnosticExecutionCause::Provider)
            )
        })
    {
        CAPTURES.with(|captures| {
            if let Some(events) = captures.borrow().last() {
                events.borrow_mut().terminal_counts = None;
            }
        });
        return;
    }
    let proof = LOCAL_DIAGNOSTIC_PROOFS.with(|proofs| proofs.borrow().last().cloned());
    if let Some((code, Some(path))) = proof
        && diagnostic.code == code
        && diagnostic.impact == super::CodeQueryDiagnosticImpact::Incomplete
        && diagnostic
            .incompleteness_inventory()
            .all(|cause| cause == super::Incompleteness::Content)
        && diagnostic.cause_codes.is_empty()
        && diagnostic.exhausted_roots.is_empty()
        && diagnostic
            .source
            .as_ref()
            .is_none_or(|source| source.path == path.as_str())
    {
        record_file_gap(code, Some(path));
        if code == super::CodeQueryDiagnosticCode::QualifyingTypeUnresolved {
            let Some(sites) = qualifying_sites(std::slice::from_ref(diagnostic)) else {
                record_unknown_gap();
                return;
            };
            CAPTURES.with(|captures| {
                if let Some(events) = captures.borrow().last() {
                    let mut events = events.borrow_mut();
                    if events.local_seed
                        && !events.unknown
                        && !merge_qualifying_sites(&mut events.qualifying_sites, sites)
                    {
                        events.widen();
                    }
                }
            });
        }
    } else if diagnostic.impact == super::CodeQueryDiagnosticImpact::Incomplete
        && diagnostic
            .incompleteness_inventory()
            .all(|cause| cause == super::Incompleteness::Content)
        && diagnostic.cause_codes.is_empty()
        && diagnostic.exhausted_roots.is_empty()
        && matches!(
            cause_for_code(diagnostic.code),
            GapCause::Environment | GapCause::Occurrence
        )
    {
        CAPTURES.with(|captures| {
            if let Some(events) = captures.borrow().last() {
                let mut events = events.borrow_mut();
                let inherited: Vec<_> = events
                    .file_causes
                    .iter()
                    .map(|(code, _)| cause_for_code(*code))
                    .collect();
                events.causes.extend(inherited);
                events.causes.insert(cause_for_code(diagnostic.code));
                events.unknown = true;
                events.files.clear();
                events.file_causes.clear();
                events.qualifying_sites.clear();
            }
        });
    } else if diagnostic.impact == super::CodeQueryDiagnosticImpact::Incomplete
        && diagnostic
            .incompleteness_inventory()
            .any(|cause| cause != super::Incompleteness::Content)
    {
        CAPTURES.with(|captures| {
            if let Some(events) = captures.borrow().last() {
                let mut events = events.borrow_mut();
                let inherited: Vec<_> = events
                    .file_causes
                    .iter()
                    .map(|(code, _)| cause_for_code(*code))
                    .collect();
                events.causes.extend(inherited);
                events.causes.insert(GapCause::Operational);
                events.unknown = true;
                events.files.clear();
                events.file_causes.clear();
                events.qualifying_sites.clear();
            }
        });
    } else if audited_dispatch {
        // The public receipt remains Unknown; this separate, audited channel
        // tracks exactly which event caused it.
        CAPTURES.with(|captures| {
            if let Some(events) = captures.borrow().last() {
                events.borrow_mut().widen();
            }
        });
    } else {
        if matches!(
            diagnostic.code,
            super::CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete
                | super::CodeQueryDiagnosticCode::RowPredicateUndecided
        ) && diagnostic.impact == super::CodeQueryDiagnosticImpact::Incomplete
            && diagnostic.cause_codes.is_empty()
            && diagnostic.exhausted_roots.is_empty()
            && diagnostic
                .incompleteness_inventory()
                .all(|cause| cause == super::Incompleteness::Content)
        {
            // Final presentation replays these already authenticated events.
            record_unknown_gap_without_owner_poison();
        } else if certified.is_some() {
            GapCapture::forget_identical_body_owners();
            CAPTURES.with(|captures| {
                if let Some(events) = captures.borrow().last() {
                    let mut events = events.borrow_mut();
                    let sites = events.open_candidate_sites.take();
                    events.dispatch_counts = None;
                    events.widen();
                    events.open_candidate_sites = sites;
                }
            });
        } else {
            record_unknown_gap();
        }
    }
}

pub(super) fn record_file_gap(
    code: super::CodeQueryDiagnosticCode,
    path: Option<WorkspaceRelativePath>,
) {
    if !matches!(
        code,
        super::CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete
            | super::CodeQueryDiagnosticCode::RowPredicateUndecided
    ) || path.is_none()
    {
        GapCapture::forget_identical_body_owners();
    }
    CAPTURES.with(|captures| {
        if let Some(events) = captures.borrow().last() {
            let mut events = events.borrow_mut();
            events.open_candidate_sites = None;
            events.dispatch_counts = None;
            if code == super::CodeQueryDiagnosticCode::CallBindingSelectorRejected
                && TERMINAL_PROOFS.with(|depth| depth.get() > 0)
            {
                events.terminal_counts = events.terminal_counts.and_then(|(emitted, retained)| {
                    emitted.checked_add(1).map(|emitted| (emitted, retained))
                });
            } else {
                events.terminal_counts = None;
            }
            if events.unknown {
                events.causes.insert(cause_for_code(code));
                return;
            }
            if !events.local_seed {
                return;
            }
            match &path {
                Some(path) => {
                    let qualifying = code
                        == super::CodeQueryDiagnosticCode::QualifyingTypeUnresolved
                        && events
                            .file_causes
                            .iter()
                            .all(|(candidate, _)| *candidate == code);
                    if !insert_evidence_path(&mut events.files, path.clone(), qualifying) {
                        events.forget_paths();
                        events.causes.insert(cause_for_code(code));
                        return;
                    }
                    events.file_causes.insert((code, path.clone()));
                }
                None => events.widen(),
            }
        }
    });
}

#[cfg(test)]
mod owner_capture_tests {
    use super::*;
    use crate::structural::results::{
        CodeQueryCompletion, CodeQueryDiagnosticCode, Incompleteness, incomplete_diagnostic,
    };
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;

    #[test]
    fn execution_reclamation_does_not_uncharge_a_moved_receipt() {
        use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};

        let capture = GapCapture::enter_with_owner_limit(false, 2);
        let budget = ExecutionMemoryBudget::new(8192, None);
        GapCapture::set_identical_body_budget(budget.clone());
        GapCapture::record_identical_body_owner(&"a".repeat(64));
        let completion = CodeQueryCompletion::Incomplete {
            codes: vec![CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete],
        };
        let diagnostic = incomplete_diagnostic(
            CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete,
            Incompleteness::Content,
            "java",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("open branch"),
            Vec::new(),
        );
        let mut receipt = GapCapture::refine_identical_body_owners(
            GapReceipt::Gap(GapAttribution::Unknown),
            &completion,
            false,
            &[diagnostic],
        );
        assert!(receipt.affected_branch_owners().is_some());
        assert!(GapCapture::release_identical_body_owners_for_execution().is_none());
        assert!(budget.local_live_bytes() > 0);
        assert_eq!(capture.identical_body_owner_reuse(), ReuseVerdict::Content);
        assert_eq!(
            GapCapture::release_identical_body_owners_for_output(),
            Some(ReuseVerdict::ExecutionDependent(
                ExecutionCause::BudgetRefusal
            ))
        );
        receipt.discard_branch_owners();
        assert_eq!(budget.local_live_bytes(), 0);
        assert_eq!(
            GapCapture::current_identical_body_owner_reuse(),
            ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
        );
    }

    fn file_gap(path: &str) -> GapReceipt {
        GapReceipt::for_file(WorkspaceRelativePath::new(path).unwrap())
    }

    fn refine_with_owner(receipt: GapReceipt, owner: &str) -> GapReceipt {
        let _capture = GapCapture::enter_with_owner_limit(true, 4);
        GapCapture::set_identical_body_budget(ExecutionMemoryBudget::new(8192, None));
        GapCapture::record_identical_body_owner(owner);
        let diagnostic = incomplete_diagnostic(
            CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete,
            Incompleteness::Content,
            "java",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("open branch"),
            Vec::new(),
        );
        let completion = CodeQueryCompletion::Incomplete {
            codes: vec![CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete],
        };
        GapCapture::refine_identical_body_owners(receipt, &completion, false, &[diagnostic])
    }

    #[test]
    fn owner_refinement_preserves_only_independently_proved_files() {
        let owner = "a".repeat(64);
        let path = WorkspaceRelativePath::new("a.java").unwrap();
        let plain = GapReceipt::Gap(GapAttribution::Files(NonEmptyPaths::new(
            [path.clone()].into_iter().collect(),
        )));
        for original in [plain, file_gap("a.java")] {
            let mut refined = refine_with_owner(original, &owner);
            assert!(refined.file_paths().unwrap().paths().contains(&path));
            assert!(refined.affected_branch_owners().unwrap().contains(&owner));
            assert!(refined.estimated_branch_owner_bytes() > 0);
            let encoded = serde_json::to_string(&refined).unwrap();
            let decoded: GapReceipt = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, refined);
            let copy = refined.clone_without_branch_owners();
            assert_eq!(copy.file_paths(), refined.file_paths());
            assert!(copy.affected_branch_owners().is_none());
            assert_eq!(copy.estimated_branch_owner_bytes(), 0);
            assert!(!refined.rebind_branch_owner_limit(8));
            assert!(refined.rebind_branch_owner_limit(0));
            assert_eq!(refined.file_paths(), copy.file_paths());
            assert!(refined.affected_branch_owners().is_none());
        }
        let unknown = refine_with_owner(GapReceipt::Gap(GapAttribution::Unknown), &owner);
        assert!(unknown.is_unknown());
        assert!(unknown.file_paths().is_none());
        assert!(unknown.affected_branch_owners().unwrap().contains(&owner));

        let unsupported = GapReceipt::Gap(GapAttribution::FilesWithCauses {
            files: NonEmptyPaths::new([path].into_iter().collect()),
            causes: GapCauses::new([GapCause::Operational].into_iter().collect()),
        });
        assert_eq!(refine_with_owner(unsupported.clone(), &owner), unsupported);
    }

    #[test]
    fn owner_and_file_proofs_union_independently() {
        let first = "a".repeat(64);
        let second = "b".repeat(64);
        let left = refine_with_owner(file_gap("a.java"), &first);
        let right = refine_with_owner(file_gap("b.java"), &second);
        let merged = left.clone().union(right.clone());
        assert_eq!(merged.file_paths().unwrap().paths().len(), 2);
        assert_eq!(merged.affected_branch_owners().unwrap().len(), 2);
        assert_eq!(
            merged.estimated_branch_owner_bytes(),
            left.estimated_branch_owner_bytes() + right.estimated_branch_owner_bytes()
        );
        let unknown = refine_with_owner(GapReceipt::Gap(GapAttribution::Unknown), &second);
        let mixed = left.clone().union(unknown);
        assert!(mixed.is_unknown());
        assert!(mixed.file_paths().is_none());
        assert_eq!(mixed.affected_branch_owners().unwrap().len(), 2);

        // A file-only gap still contributes file coverage, but provides no
        // owner proof for its withheld rows.
        let plain = GapReceipt::Gap(GapAttribution::Files(NonEmptyPaths::new(
            [WorkspaceRelativePath::new("c.java").unwrap()]
                .into_iter()
                .collect(),
        )));
        for merged in [left.clone().union(plain.clone()), plain.union(left)] {
            assert_eq!(merged.file_paths().unwrap().paths().len(), 2);
            assert!(merged.affected_branch_owners().is_none());
            assert_eq!(merged.estimated_branch_owner_bytes(), 0);
        }
    }

    #[test]
    fn nested_queries_are_isolated_and_exact_limit_widens() {
        let _outer = GapCapture::enter_with_owner_limit(false, 2);
        GapCapture::set_identical_body_budget(ExecutionMemoryBudget::new(1024, None));
        let first = "a".repeat(64);
        GapCapture::record_identical_body_owner(&first);
        {
            let _inner = GapCapture::enter_isolated(false);
            assert!(!GapCapture::identical_body_owners_enabled());
            GapCapture::record_identical_body_owner(&"b".repeat(64));
        }
        assert!(GapCapture::identical_body_owners_enabled());
        let completion = CodeQueryCompletion::Incomplete {
            codes: vec![CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete],
        };
        let diagnostic = incomplete_diagnostic(
            CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete,
            Incompleteness::Content,
            "java",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("open branch"),
            Vec::new(),
        );
        assert!(GapCapture::has_identical_body_owner_gaps(
            std::slice::from_ref(&diagnostic)
        ));
        let mut unsupported = diagnostic.clone();
        unsupported.code = CodeQueryDiagnosticCode::SemanticAnalysisPartial;
        assert!(!GapCapture::has_identical_body_owner_gaps(&[unsupported]));
        assert!(!GapCapture::has_identical_body_owner_gaps(&[]));
        let mut receipt = GapCapture::refine_identical_body_owners(
            GapReceipt::Gap(GapAttribution::Unknown),
            &completion,
            false,
            &[diagnostic],
        );
        assert_eq!(receipt.affected_branch_owners().unwrap().len(), 1);
        assert!(receipt.affected_branch_owners().unwrap().contains(&first));
        assert!(receipt.widen_at_result_limit(2, 2));
        assert!(receipt.affected_branch_owners().is_none());
    }

    #[test]
    fn owner_capture_refuses_unreserved_and_over_limit_evidence() {
        use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        for owner_limit in [1, 2] {
            let capture = GapCapture::enter_with_owner_limit(false, owner_limit);
            let owner_bytes = branch_owner_bytes(64);
            let budget = ExecutionMemoryBudget::new(owner_bytes, None);
            GapCapture::set_identical_body_budget(budget.clone());
            GapCapture::record_identical_body_owner(&"a".repeat(64));
            assert_eq!(budget.local_live_bytes(), owner_bytes);
            GapCapture::record_identical_body_owner(&"b".repeat(64));
            assert!(!GapCapture::identical_body_owners_enabled());
            assert_eq!(budget.local_live_bytes(), 0);
            let expected = ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal);
            assert_eq!(capture.identical_body_owner_reuse(), expected);
            GapCapture::forget_identical_body_owners();
            assert_eq!(capture.identical_body_owner_reuse(), expected);
        }
        let _capture = GapCapture::enter_with_owner_limit(false, 1);
        let budget = ExecutionMemoryBudget::new(branch_owner_bytes(64), None);
        GapCapture::set_identical_body_budget(budget.clone());
        GapCapture::record_identical_body_owner(&"a".repeat(64));
        GapCapture::forget_identical_body_owners();
        assert!(!GapCapture::identical_body_owners_enabled());
        assert_eq!(budget.local_live_bytes(), 0);
    }

    #[test]
    fn singleton_owner_requires_a_full_node_charge() {
        use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        let capture = GapCapture::enter_with_owner_limit(false, 2);
        let old_slot_estimate =
            64 + std::mem::size_of::<String>() + 4 * std::mem::size_of::<usize>();
        let budget = ExecutionMemoryBudget::new(old_slot_estimate, None);
        GapCapture::set_identical_body_budget(budget.clone());
        GapCapture::record_identical_body_owner(&"a".repeat(64));
        assert!(!GapCapture::identical_body_owners_enabled());
        assert_eq!(budget.local_live_bytes(), 0);
        assert_eq!(
            capture.identical_body_owner_reuse(),
            ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
        );
    }

    #[test]
    fn owner_capture_charges_before_node_splits_without_charging_duplicates() {
        let capture = GapCapture::enter_with_owner_limit(false, 16);
        let per_owner = branch_owner_bytes(64);
        let budget = ExecutionMemoryBudget::new(16 * per_owner, None);
        GapCapture::set_identical_body_budget(budget.clone());
        for index in 0..16 {
            GapCapture::record_identical_body_owner(&format!("{index:064x}"));
            assert_eq!(budget.local_live_bytes(), (index + 1) * per_owner);
        }
        GapCapture::record_identical_body_owner(&format!("{:064x}", 0));
        assert_eq!(budget.local_live_bytes(), 16 * per_owner);
        assert!(capture.identical_body_owner_reuse().is_content());
        let diagnostic = incomplete_diagnostic(
            CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete,
            Incompleteness::Content,
            "java",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("open branch"),
            Vec::new(),
        );
        let completion = CodeQueryCompletion::Incomplete {
            codes: vec![CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete],
        };
        let receipt = GapCapture::refine_identical_body_owners(
            GapReceipt::Gap(GapAttribution::Unknown),
            &completion,
            false,
            &[diagnostic],
        );
        assert_eq!(receipt.estimated_branch_owner_bytes(), 16 * per_owner);
    }

    #[test]
    fn decoded_owner_capacity_is_charged_but_does_not_change_proof_identity() {
        let mut owner = String::with_capacity(4096);
        owner.push_str(&"a".repeat(64));
        let mut wire = serde_json::json!({
            "version": GAP_RECEIPT_VERSION,
            "receipt": {"gap": {"unknown_with_causes": {
                "codes": ["unclassified"],
                "branch_owners": {"limit": 2, "owners": []}
            }}}
        });
        wire["receipt"]["gap"]["unknown_with_causes"]["branch_owners"]["owners"] =
            serde_json::Value::Array(vec![serde_json::Value::String(owner)]);
        let receipt: GapReceipt = serde_json::from_value(wire).unwrap();
        let actual = receipt
            .affected_branch_owners()
            .unwrap()
            .iter()
            .next()
            .unwrap();
        assert_eq!(
            receipt.estimated_branch_owner_bytes(),
            branch_owner_bytes(actual.capacity())
        );
        assert!(receipt.estimated_branch_owner_bytes() >= branch_owner_bytes(64));
        let encoded = serde_json::to_string(&receipt).unwrap();
        let round_trip: GapReceipt = serde_json::from_str(&encoded).unwrap();
        assert_eq!(receipt, round_trip);
    }

    #[test]
    fn owner_union_charges_only_distinct_owners_and_keeps_the_smaller_limit() {
        fn receipt(limit: usize, owners: Vec<String>) -> GapReceipt {
            let owners: BTreeSet<_> = owners.into_iter().collect();
            let retained_bytes = owners.iter().fold(0_usize, |total, owner| {
                total.saturating_add(branch_owner_bytes(owner.capacity()))
            });
            GapReceipt::Gap(GapAttribution::UnknownWithCauses(GapCauses {
                codes: [GapCause::Unclassified].into_iter().collect(),
                branch_owners: Some(BranchOwnerGaps {
                    limit,
                    owners,
                    retained_bytes,
                }),
            }))
        }
        let mut wide = String::with_capacity(4096);
        wide.push_str(&"a".repeat(64));
        let duplicate = "a".repeat(64);
        let other = "b".repeat(64);
        let added_bytes = branch_owner_bytes(other.capacity());
        let left = receipt(3, vec![wide]);
        let before = left.estimated_branch_owner_bytes();
        let merged = left.union(receipt(3, vec![duplicate.clone(), other]));
        assert_eq!(merged.affected_branch_owners().unwrap().len(), 2);
        assert_eq!(merged.estimated_branch_owner_bytes(), before + added_bytes);

        // Even if the second receipt contributes no new value, its smaller
        // bound still invalidates an already larger set.
        let left = receipt(3, vec![duplicate.clone(), "c".repeat(64)]);
        let narrowed = left.union(receipt(1, vec![duplicate]));
        assert!(narrowed.affected_branch_owners().is_none());
        assert_eq!(narrowed.estimated_branch_owner_bytes(), 0);
    }

    #[test]
    fn disabled_owner_capture_remains_content_reusable() {
        use brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict;
        let capture = GapCapture::enter_isolated(false);
        GapCapture::record_identical_body_owner(&"a".repeat(64));
        assert_eq!(capture.identical_body_owner_reuse(), ReuseVerdict::Content);
    }

    #[test]
    fn owner_cap_does_not_change_existing_global_or_file_gap_behavior() {
        let mut global = GapReceipt::Gap(GapAttribution::Unknown);
        assert!(!global.widen_at_result_limit(1, 1));
        assert_eq!(global, GapReceipt::Gap(GapAttribution::Unknown));

        let mut file = GapReceipt::for_file(WorkspaceRelativePath::new("src/a.rs").unwrap());
        assert!(file.widen_at_result_limit(1, 1));
        assert!(file.is_unknown());
    }
}
