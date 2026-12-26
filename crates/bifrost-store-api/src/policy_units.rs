use brokk_bifrost_core::{
    analyzer::{Language, reuse_verdict::SelectionView},
    gitblob::ParseVariant,
};
use brokk_bifrost_semantic_api::analyzer::semantic::read_ledger::{ReadKey, SelectionRead};
use git2::Oid;

/// Compact UTF-8 JSON length and number of arrays and objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactJsonShape {
    pub utf8_bytes: usize,
    pub containers: usize,
}

/// Bound compact JSON and SQLite JSONB after replacing work subtrees by their
/// maximal shapes. A JSONB element uses a payload plus a header; compact JSON
/// provides at least one delimiter per element, while payload lengths at or
/// beyond 12 bytes need at most one extra header byte per 12 input bytes.
/// Container headers need at most three additional bytes per container. Thus
/// n + 1 + n/12 + 3*c bounds both representations, including the root header.
/// See the JSONB encoder in sqlite3.c:213756-214480.
pub fn policy_unit_product_read_bytes(
    actual_shape: CompactJsonShape,
    actual_work_shapes: &[CompactJsonShape],
    max_work_shapes: &[CompactJsonShape],
) -> Option<usize> {
    if actual_work_shapes.len() != max_work_shapes.len() {
        return None;
    }
    let (mut actual_n, mut actual_c, mut max_n, mut max_c) = (0usize, 0usize, 0usize, 0usize);
    for (actual, maximum) in actual_work_shapes.iter().zip(max_work_shapes) {
        if actual.utf8_bytes > maximum.utf8_bytes || actual.containers > maximum.containers {
            return None;
        }
        actual_n = actual_n.checked_add(actual.utf8_bytes)?;
        actual_c = actual_c.checked_add(actual.containers)?;
        max_n = max_n.checked_add(maximum.utf8_bytes)?;
        max_c = max_c.checked_add(maximum.containers)?;
    }
    let n = actual_shape
        .utf8_bytes
        .checked_sub(actual_n)?
        .checked_add(max_n)?;
    let c = actual_shape
        .containers
        .checked_sub(actual_c)?
        .checked_add(max_c)?;
    n.checked_add(1)?
        .checked_add(n / 12)?
        .checked_add(c.checked_mul(3)?)
}

/// Ensure admission accounts for the full allocation, independent of spare capacity.
pub fn normalize_exact_product_string(product: String) -> String {
    product.into_boxed_str().into_string()
}

/// Which partition of a workspace one persisted unit covers.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PolicyUnitPartitionRow {
    /// One seed file, and the blob that path resolved to.
    Seed {
        rel_path: String,
        blob: Oid,
        language: Language,
    },
    /// One seed file of one row binding of a relational assertion policy: the
    /// file, the blob that path resolved to, and the digest of the binding's
    /// name. The binding is part of the key because one policy runs one query
    /// per binding over the same seed files, and two of them keyed by the file
    /// alone would answer each other's question.
    Binding {
        rel_path: String,
        blob: Oid,
        language: Language,
        binding: String,
    },
    /// One subject file of an assertion policy: the file, the blob that path
    /// resolved to, and the digest of the subject rows this unit asserted over.
    /// The digest is part of the key because two runs whose subject selector
    /// bound different rows in the same bytes asked different questions.
    AssertFile {
        rel_path: String,
        blob: Oid,
        language: Language,
        subjects: String,
    },
    /// One solver root of a typestate policy: the file the root procedure is
    /// declared in, the blob that path resolved to, and the root's own
    /// checkout-independent semantic locator. The locator is part of the key
    /// because one file declares many procedures and a typestate policy solves
    /// each of them separately. Compilation also changes the question at one
    /// locator, so both values are independent key columns.
    Root {
        rel_path: String,
        blob: Oid,
        language: Language,
        locator: String,
        compilation: String,
    },
    /// One seed file of one selector of a policy that compiles selectors: the
    /// file, the blob that path resolved to, and the digest of the selector's
    /// document path. The selector is part of the key because one policy
    /// compiles many selectors over the same seed files, and two of them keyed
    /// by the file alone would answer each other's question.
    Selector {
        rel_path: String,
        blob: Oid,
        language: Language,
        selector: String,
    },
    Prefix {
        rel_path: String,
        blob: Oid,
        language: Language,
        cut: String,
        input: String,
    },
    Output {
        rel_path: String,
        blob: Oid,
        language: Language,
        anchor: String,
        compilation: String,
    },
    /// The whole policy, which is what a widened evaluation publishes.
    Whole,
    /// One ordinary-plan question, with no seed-file ownership. The question
    /// includes its role, canonical plan and binding query's physical grant.
    Operand { question: String },
}

/// Everything that decides whether two persisted units answer the same
/// question. The policy crate's `PolicyUnitKey` projects onto exactly this.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PolicyUnitRowKey {
    /// The policy's semantic hash, as lowercase hex.
    pub policy_semantic_hash: String,
    /// The policy family's stable label.
    pub family: String,
    pub partition: PolicyUnitPartitionRow,
    /// The analyzer configuration fingerprint, as lowercase hex.
    pub configuration_fingerprint: String,
    /// The active semantic-model set digest, as lowercase hex.
    pub active_model_set_hash: String,
    /// The analysis epoch digest, as lowercase hex.
    pub engine_epoch: String,
}

/// One published unit: its key, the product it produced, and the reads that
/// licence reusing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyUnitRow {
    /// Write-time attachment input. Loaded rows have no write authority.
    pub seed_parse_variant: Option<ParseVariant>,
    pub key: PolicyUnitRowKey,
    /// The product kind's stable label. Only `rows` exists today, and the
    /// schema says so.
    pub product_kind: String,
    /// The product as canonical JSON.
    pub product: String,
    /// Schedule-independent maximum read allocation for the stored product.
    pub product_read_bytes: usize,
    pub peak_tracked_bytes: Option<u64>,
    pub read_set_digest: [u8; 32],
    pub reads: Vec<ReadKey>,
    /// The content identities of the workspace snapshots this unit's
    /// name-index answers are known to hold on.
    ///
    /// A unit's name-index reads are proved against the names that moved
    /// between two snapshots, which holds only for index answers of the first
    /// of them. The reader looks for one of the snapshots its own comparison is
    /// between here and recomputes a unit whose index answers are attested on
    /// neither. A publication names at least one; a load returns the most
    /// recent [`MAX_UNIT_SNAPSHOTS`].
    pub snapshots: Vec<[u8; 32]>,
}

/// A loaded unit that a later run verified on one more snapshot.
///
/// Verification proves that the unit's name-index answers on `verified_on`
/// are its answers on each of `snapshots` too. The row it applies to is found
/// by its key and read-set digest, and only a row already attested on
/// `verified_on` gains the new snapshots: a row another run published under
/// the same key since this run loaded it holds answers of some other snapshot,
/// which this verification says nothing about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyUnitAttestation {
    pub key: PolicyUnitRowKey,
    pub read_set_digest: [u8; 32],
    pub verified_on: [u8; 32],
    pub snapshots: Vec<[u8; 32]>,
}

/// The shared key of one base-evaluation context.
///
/// The policy id and its source and semantic identities are stored on each
/// completed child row, so a policy-set change does not invalidate unrelated
/// policy evidence.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PolicyEvaluationRowKey {
    /// The git tree id of the exported workspace subtree, as lowercase hex.
    pub base_tree_oid: String,
    pub options_digest: String,
    pub configuration_fingerprint: String,
    pub active_model_set_hash: String,
    pub engine_epoch: String,
}

/// The effective limits and certified source volume of one evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyReplayEvidence {
    /// Named-field JSON supplied by the policy executor.
    pub effective_grant: String,
    pub census_files: u64,
    pub census_bytes: u64,
}

/// One policy result under a shared base-evaluation context.
///
/// The policy row records its completion tier and diagnostics. Only a
/// `complete` row's identities are eligible for diff classification; an empty
/// identity vector on such a row is a complete answer with no findings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEvaluationPolicyRow {
    pub evidence: Option<PolicyReplayEvidence>,
    pub policy_id: String,
    /// The authored source identity, as lowercase hex.
    pub source_hash: String,
    /// The resolved policy and dependency identity, as lowercase hex.
    pub semantic_hash: String,
    /// Stable completion tier: `complete`, `proven_subset`, `proven_by_summary`,
    /// `inconclusive`, `unsupported`, or `failed`.
    pub completion: String,
    /// Canonical JSON for the typed completion value, including its reasons.
    pub completion_detail: String,
    /// Why this row cannot classify findings when `qualified` is false.
    pub qualification_detail: String,
    /// Whether this result can classify findings from the head. A policy may
    /// finish exhaustively while report-level evidence was truncated.
    pub qualified: bool,
    /// Complete per-policy diagnostic collection, each entry formatted from
    /// the diagnostic's Debug representation.
    pub diagnostics: Vec<String>,
    /// Strong finding identities. Incomplete rows must keep this empty.
    pub identities: Vec<[u8; 32]>,
    /// Complete units this policy published during the evaluation.
    pub units: Vec<PolicyUnitRowKey>,
}

/// Completed policy answers published under one base-evaluation context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEvaluationRow {
    /// Hint input digest when any policy was evaluator-cut; otherwise independent.
    pub cut_hint_digest: Option<[u8; 32]>,

    pub evidence: Option<PolicyReplayEvidence>,
    pub evidence_complete: Option<bool>,
    pub key: PolicyEvaluationRowKey,
    /// The commit the requested revision resolved to, as lowercase hex.
    pub resolved_commit: String,
    /// The runnable policy identities used to produce `unreliable_detail`.
    /// This is metadata, not part of the shared evidence lookup key.
    pub policy_set_digest: String,
    /// The cold base's aggregate reliability explanation, if any.
    pub unreliable_detail: Option<String>,
    /// Whether the cold base's aggregate result was unreliable.
    pub aggregate_unreliable: bool,
    /// The content identity of the base workspace this evaluation analyzed.
    ///
    /// A later run that reuses this evaluation builds no base workspace, so
    /// this is how it knows which published units were computed on its base.
    pub base_content_identity: [u8; 32],
    /// Exhaustive policy results published by this evaluation.
    pub policies: Vec<PolicyEvaluationPolicyRow>,
    /// Policies evaluated without an exhaustive result. Remove any older
    /// answer for these ids so a prior complete row cannot mask this result.
    pub unqualified_policy_ids: Vec<String>,
    /// The selection-authority reads the evaluation consumed: answers that
    /// discovery or the environment decides, which the key does not fix. They
    /// describe every policy row, so a publication whose reads differ from the
    /// stored ones replaces the stored policy rows (#11482). A `Split` read
    /// carries the tree part it was taken under (#11607).
    pub selection_reads: Vec<SelectionRead>,
    /// What the evaluation's analyzer was built over. Replay admits an
    /// `ExportDetermined` read only for an export of the key's tree (#11607).
    pub selection_view: SelectionView,
}

/// One loaded base evaluation.
///
/// The identities are the whole answer: a run that finds this row skips the
/// export, the build and the evaluation of the base entirely and joins against
/// these. The units it published are found by their own keys when the head
/// asks about them, so they are not loaded here.
#[derive(Debug, Clone)]
pub struct LoadedPolicyEvaluation {
    pub evidence: Option<PolicyReplayEvidence>,
    pub evidence_complete: Option<bool>,
    pub resolved_commit: String,
    pub policy_set_digest: String,
    pub unreliable_detail: Option<String>,
    pub aggregate_unreliable: bool,
    /// The content identity of the base workspace the evaluation analyzed.
    pub base_content_identity: [u8; 32],
    pub selection_reads: Vec<SelectionRead>,
    pub selection_view: SelectionView,
    pub policies: Vec<LoadedPolicyEvaluationPolicy>,
}

/// One loaded, exhaustively completed policy answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedPolicyEvaluationPolicy {
    pub evidence: Option<PolicyReplayEvidence>,
    pub policy_id: String,
    pub source_hash: String,
    pub semantic_hash: String,
    pub completion: String,
    pub completion_detail: String,
    pub qualified: bool,
    pub qualification_detail: String,
    pub diagnostics: Vec<String>,
    pub identities: Vec<[u8; 32]>,
}

pub fn policy_unit_row_allocated_bytes(unit: &PolicyUnitRow, min_snapshot_slots: usize) -> usize {
    debug_assert!(unit.product.capacity() <= unit.product_read_bytes);
    let mut heap = crate::cache_budget::RetainedHeap::allocated();
    heap.add(std::mem::size_of::<PolicyUnitRow>());
    match &unit.key.partition {
        PolicyUnitPartitionRow::Whole | PolicyUnitPartitionRow::Operand { .. } => {}
        PolicyUnitPartitionRow::Seed { rel_path, .. }
        | PolicyUnitPartitionRow::Binding { rel_path, .. }
        | PolicyUnitPartitionRow::AssertFile { rel_path, .. }
        | PolicyUnitPartitionRow::Root { rel_path, .. }
        | PolicyUnitPartitionRow::Selector { rel_path, .. }
        | PolicyUnitPartitionRow::Prefix { rel_path, .. }
        | PolicyUnitPartitionRow::Output { rel_path, .. } => {
            heap.add_allocation(rel_path.capacity())
        }
    }
    for text in [
        &unit.key.policy_semantic_hash,
        &unit.key.family,
        &unit.key.configuration_fingerprint,
        &unit.key.active_model_set_hash,
        &unit.key.engine_epoch,
        &unit.product_kind,
    ] {
        heap.add_allocation(text.capacity());
    }
    heap.add_allocation(unit.product_read_bytes);
    match &unit.key.partition {
        PolicyUnitPartitionRow::Binding { binding, .. } => heap.add_allocation(binding.capacity()),
        PolicyUnitPartitionRow::AssertFile { subjects, .. } => {
            heap.add_allocation(subjects.capacity())
        }
        PolicyUnitPartitionRow::Root {
            locator,
            compilation,
            ..
        } => {
            heap.add_allocation(locator.capacity());
            heap.add_allocation(compilation.capacity());
        }
        PolicyUnitPartitionRow::Selector { selector, .. } => {
            heap.add_allocation(selector.capacity())
        }
        PolicyUnitPartitionRow::Prefix { cut, input, .. } => {
            heap.add_allocation(cut.capacity());
            heap.add_allocation(input.capacity());
        }
        PolicyUnitPartitionRow::Output {
            anchor,
            compilation,
            ..
        } => {
            heap.add_allocation(anchor.capacity());
            heap.add_allocation(compilation.capacity());
        }
        PolicyUnitPartitionRow::Operand { question } => heap.add_allocation(question.capacity()),
        PolicyUnitPartitionRow::Whole | PolicyUnitPartitionRow::Seed { .. } => {}
    }
    heap.vec(&unit.reads);
    for read in &unit.reads {
        crate::cache_budget::retained_read_key(&mut heap, read);
    }
    // Account up front for the snapshot attestations populated right after the
    // unit batch finishes (at most MAX_UNIT_SNAPSHOTS entries per unit).
    let snapshot_slots = unit.snapshots.capacity().max(min_snapshot_slots);
    heap.add_allocation(snapshot_slots.saturating_mul(std::mem::size_of::<[u8; 32]>()));
    heap.total()
}

#[cfg(test)]
mod product_read_bytes_tests {
    use super::{CompactJsonShape, normalize_exact_product_string, policy_unit_product_read_bytes};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21670: reject overlapping or overflowing product shape debits"
    )]
    fn checked_product_shape_debit() {
        let shape = |utf8_bytes, containers| CompactJsonShape {
            utf8_bytes,
            containers,
        };
        for n in [0, 11, 12, 255, 256, 65_535, 65_536] {
            assert_eq!(
                policy_unit_product_read_bytes(shape(n, 0), &[], &[]),
                Some(n + 1 + n / 12)
            );
        }
        assert_eq!(
            policy_unit_product_read_bytes(
                shape(4, 1),
                &[shape(3, 1), shape(3, 0)],
                &[shape(10, 1), shape(10, 0)]
            ),
            None
        );
        assert_eq!(
            policy_unit_product_read_bytes(shape(3, 1), &[shape(3, 1)], &[shape(2, 1)]),
            None
        );
        assert_eq!(
            policy_unit_product_read_bytes(shape(usize::MAX, 0), &[], &[]),
            None
        );
        assert_eq!(
            policy_unit_product_read_bytes(shape(1, 0), &[shape(1, 0)], &[]),
            None
        );
        let max_number = u64::MAX.to_string();
        let n = max_number.len();
        assert_eq!(
            policy_unit_product_read_bytes(shape(n, 0), &[], &[]),
            Some(n + 1 + n / 12)
        );
        assert_eq!(
            policy_unit_product_read_bytes(shape(1, usize::MAX), &[], &[]),
            None
        );
        assert_eq!(
            policy_unit_product_read_bytes(shape(2, 1), &[shape(1, 1)], &[shape(usize::MAX, 1)]),
            None
        );
        let mut text = String::with_capacity(1024);
        text.push_str("é\\u0000");
        let text = normalize_exact_product_string(text);
        assert_eq!(text.capacity(), text.len());
    }
}
