//! Persisted policy evaluation units and base evaluations (migration 0036).
//!
//! A policy evaluation unit is one policy evaluated over one partition of a
//! workspace, together with the read set that licenses reusing it. This module is
//! the store side of that: the row shapes and the SQL that writes and reads
//! them. The shared store read-key codec turns each [`ReadKey`] into columns
//! and back.
//!
//! The row shapes are deliberately store-neutral. The policy crate owns the
//! typed key ([`PolicyUnitKey`]) and the typed product; the store owns rows.
//! Everything a lookup or a sweep needs is an ordinary column, and the only
//! JSON is the product, which no query inspects.
//!
//! Every read key round-trips: the columns are decoded back into a `ReadKey`
//! and the key's own canonical digest is compared with the stored one. A row
//! that fails that check is a load error, never a silently different read set,
//! because a read set that lost a key would license a reuse nobody proved.
//!
//! [`PolicyUnitKey`]: https://docs.rs/  (crates/bifrost-policy/src/units.rs)

pub use brokk_bifrost_store_api::policy_units::{
    CompactJsonShape, LoadedPolicyEvaluation, LoadedPolicyEvaluationPolicy,
    PolicyEvaluationPolicyRow, PolicyEvaluationRow, PolicyEvaluationRowKey, PolicyReplayEvidence,
    PolicyUnitAttestation, PolicyUnitPartitionRow, PolicyUnitRow, PolicyUnitRowKey,
    normalize_exact_product_string, policy_unit_product_read_bytes,
    policy_unit_row_allocated_bytes,
};

use brokk_bifrost_core::analyzer::external_selection::{
    JvmDependencyBasis, JvmDependencyBasisEntry,
};
use brokk_bifrost_core::analyzer::reuse_verdict::SelectionView;
#[cfg(test)]
use brokk_bifrost_core::gitblob::ParseVariant;

use brokk_bifrost_semantic::analyzer::semantic::read_ledger::SelectionRead;
#[cfg(test)]
use brokk_bifrost_semantic::analyzer::semantic::read_ledger::{FactSubject, WorkspaceFactFamily};
use git2::Oid;
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use std::collections::{HashMap, HashSet};

use super::{PARSED_BLOB_COMPLETE_CONDITION, Result, StoreError};
use crate::analyzer::Language;
use crate::analyzer::read_ledger::ReadKey;
use crate::analyzer::store::AnalyzerStore;

use super::read_keys::{ReadKeyBatch, ReadKeyColumns};

/// How many base evaluations one store retains.
///
/// A base evaluation is keyed by a tree id, which no blob cascade can reclaim,
/// so the table is bounded here instead. The bound is per store, which is per
/// primary repository: enough for a working set of branches and pull requests,
/// small enough that the table never becomes a corpus of its own.
pub const MAX_RETAINED_POLICY_EVALUATIONS: usize = 64;

/// How long a published unit or evaluation stays reusable.
///
/// Content-keyed rows never become wrong with age, only useless: a branch that
/// no run has asked about in two weeks is not the working set. The sweep is
/// what keeps a long-lived repository cache from growing one unit per policy
/// per file revision forever.
pub const POLICY_ROW_MAX_AGE_SECS: i64 = 14 * 24 * 60 * 60;

/// How many snapshots one unit keeps attestations for.
///
/// Each check that reuses a unit attests it on that check's head, so a unit
/// that survives a long chain of checks would collect one row per commit. A
/// later check asks about its own base and head, which are almost always the
/// most recent snapshots any run verified, so the oldest attestations are the
/// ones dropped.
pub const MAX_UNIT_SNAPSHOTS: usize = 8;

trait PolicyUnitPartitionRowStoreExt: Sized {
    fn kind(&self) -> &'static str;
    fn key_columns(&self) -> (String, String, [String; 10]);
    fn blob(&self) -> Option<(&Oid, &Language)>;
}
impl PolicyUnitPartitionRowStoreExt for PolicyUnitPartitionRow {
    fn kind(&self) -> &'static str {
        match self {
            Self::Seed { .. } => "seed",
            Self::Binding { .. } => "binding",
            Self::AssertFile { .. } => "assert_file",
            Self::Root { .. } => "root",
            Self::Selector { .. } => "selector",
            Self::Prefix { .. } => "prefix",
            Self::Output { .. } => "output",
            Self::Whole => "whole",
            Self::Operand { .. } => "operand",
        }
    }

    fn key_columns(&self) -> (String, String, [String; 10]) {
        let mut digests: [String; 10] = std::array::from_fn(|_| String::new());
        let (rel_path, blob) = match self {
            Self::Whole => return (String::new(), String::new(), digests),
            Self::Operand { question } => {
                digests[9] = question.clone();
                return (String::new(), String::new(), digests);
            }
            Self::Seed { rel_path, blob, .. } => (rel_path, blob),
            Self::Binding {
                rel_path,
                blob,
                binding,
                ..
            } => {
                digests[0] = binding.clone();
                (rel_path, blob)
            }
            Self::AssertFile {
                rel_path,
                blob,
                subjects,
                ..
            } => {
                digests[1] = subjects.clone();
                (rel_path, blob)
            }
            Self::Root {
                rel_path,
                blob,
                locator,
                compilation,
                ..
            } => {
                digests[2] = locator.clone();
                digests[3] = compilation.clone();
                (rel_path, blob)
            }
            Self::Selector {
                rel_path,
                blob,
                selector,
                ..
            } => {
                digests[4] = selector.clone();
                (rel_path, blob)
            }
            Self::Prefix {
                rel_path,
                blob,
                cut,
                input,
                ..
            } => {
                digests[5] = cut.clone();
                digests[6] = input.clone();
                (rel_path, blob)
            }
            Self::Output {
                rel_path,
                blob,
                anchor,
                compilation,
                ..
            } => {
                digests[7] = anchor.clone();
                digests[8] = compilation.clone();
                (rel_path, blob)
            }
        };
        (rel_path.clone(), blob.to_string(), digests)
    }

    /// The blob this partition hangs off, when it covers one file.
    fn blob(&self) -> Option<(&Oid, &Language)> {
        match self {
            Self::Seed { blob, language, .. }
            | Self::Binding { blob, language, .. }
            | Self::AssertFile { blob, language, .. }
            | Self::Root { blob, language, .. }
            | Self::Selector { blob, language, .. }
            | Self::Prefix { blob, language, .. }
            | Self::Output { blob, language, .. } => Some((blob, language)),
            Self::Whole | Self::Operand { .. } => None,
        }
    }
}

fn replay_evidence(
    effective_grant: Option<String>,
    census_files: Option<u64>,
    census_bytes: Option<u64>,
) -> Option<PolicyReplayEvidence> {
    Some(PolicyReplayEvidence {
        effective_grant: effective_grant?,
        census_files: census_files?,
        census_bytes: census_bytes?,
    })
}

impl AnalyzerStore {
    /// Per-store policy cache access attempts: unit reads, evaluation reads,
    /// unit writes, evaluation writes. Monotonic counters include publication
    /// reads, and are available only to test-support callers.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn policy_cache_accesses_for_test(&self) -> [usize; 4] {
        self.policy_cache_accesses
            .each_ref()
            .map(|counter| counter.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Publish `units`, replacing any row already published under the same key.
    ///
    /// One transaction for the whole batch: a partially published policy would
    /// let a later run reuse some of a policy's units and recompute the rest,
    /// which is exactly the state the unit key exists to make impossible.
    ///
    /// The caller decides whether to publish at all. A cancelled or
    /// deadline-terminated run never reaches here, because its units describe
    /// work that stopped early.
    pub fn publish_policy_units(&self, units: Vec<PolicyUnitRow>) -> Result<usize> {
        if units.is_empty() {
            return Ok(0);
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            self.policy_cache_accesses[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.policy_cache_accesses[2].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let published_at = brokk_bifrost_core::cache_db::now_unix_seconds();
        self.conn.execute(move |conn| {
            // Immediate: the transaction resolves blob ids and interns read
            // keys before it inserts, so a deferred write upgrade could
            // collide with a concurrent publication between the read and the
            // write.
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut written = 0;
            for unit in &units {
                write_unit(&tx, unit, published_at)?;
                written += 1;
            }
            tx.commit()?;
            Ok(written)
        })
    }

    /// Record that loaded units were verified on more snapshots.
    ///
    /// An attestation whose row was replaced or retired since it was loaded
    /// applies to nothing and is dropped: the row now under its key was
    /// computed by another run, on answers this verification did not check.
    /// Returns how many units gained attestations.
    pub fn attest_policy_units(&self, attestations: Vec<PolicyUnitAttestation>) -> Result<usize> {
        if attestations.is_empty() {
            return Ok(0);
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            self.policy_cache_accesses[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.policy_cache_accesses[2].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        self.conn.execute(move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut attested = 0;
            for attestation in &attestations {
                let Some(unit_id) = unit_id_for_key(&tx, &attestation.key)? else {
                    continue;
                };
                let verified = tx
                    .prepare_cached(
                        "SELECT 1 FROM policy_units AS units
                         JOIN policy_unit_snapshots AS snapshots
                           ON snapshots.unit_id = units.unit_id
                         WHERE units.unit_id = ?1 AND units.read_set_digest = ?2
                           AND snapshots.content_identity = ?3",
                    )?
                    .exists(params![
                        unit_id,
                        attestation.read_set_digest.as_slice(),
                        attestation.verified_on.as_slice(),
                    ])?;
                if verified {
                    insert_unit_snapshots(&tx, unit_id, &attestation.snapshots)?;
                    attested += 1;
                }
            }
            tx.commit()?;
            Ok(attested)
        })
    }

    /// The published units for `keys`, in the same order, with `None` where
    /// nothing was published.
    ///
    /// Partition tuples travel as one JSON array parameter (`json_each`),
    /// chunked by measured UTF-8 bytes against the connection's
    /// `SQLITE_LIMIT_LENGTH` via the shared store helper. That keeps the bound
    /// variable count constant regardless of how many units a policy asks
    /// about (#14590) while seeking the unique index once per partition.
    pub fn policy_units_for_keys(
        &self,
        keys: &[PolicyUnitRowKey],
    ) -> Result<Vec<Option<PolicyUnitRow>>> {
        self.policy_units_for_keys_with_peak_limit(keys, None)
    }

    pub fn policy_units_for_keys_with_peak_limit(
        &self,
        keys: &[PolicyUnitRowKey],
        max_peak: Option<usize>,
    ) -> Result<Vec<Option<PolicyUnitRow>>> {
        let (rows, _) = self.policy_units_for_keys_with_limits(keys, max_peak, None)?;
        Ok(rows)
    }

    /// Load published policy units for `keys`, skipping products whose recorded
    /// peak exceeds `max_peak` and stopping materialization before the batch
    /// exceeds `max_batch_bytes`. Returns `(rows, truncated)` where `truncated`
    /// is true when one or more peak-admissible units were skipped because of
    /// `max_batch_bytes`.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn policy_units_for_keys_with_limits(
        &self,
        keys: &[PolicyUnitRowKey],
        max_peak: Option<usize>,
        max_batch_bytes: Option<usize>,
    ) -> Result<(Vec<Option<PolicyUnitRow>>, bool)> {
        if keys.is_empty() {
            return Ok((Vec::new(), false));
        }
        #[cfg(any(test, feature = "test-support"))]
        self.policy_cache_accesses[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut conn = self.read_conn()?;
        // Hold one read transaction across all partition batches, read-key
        // loads, and snapshot batches so concurrent writes or rowid reuse
        // cannot split a single prefetch across SQLite snapshots.
        let tx = conn.transaction()?;
        let (rows, truncated) = policy_units_for_keys_on(&tx, keys, max_peak, max_batch_bytes)?;
        tx.commit()?;
        Ok((rows, truncated))
    }

    /// Record exhaustive policy answers over one committed subtree.
    ///
    /// Policy rows are replaced independently. A membership whose unit row is
    /// gone -- its blob was re-parsed between the flush and this write -- is
    /// dropped rather than refusing the policy answer, since a unit is an
    /// optimization for the head and never part of the answer. Publishing also
    /// sweeps, because a base evaluation is keyed by a tree id and has no blob
    /// to follow out of the cache.
    /// Raw rows cannot cross the durable publication boundary.
    ///
    /// ```compile_fail,E0308
    /// use brokk_bifrost_store::analyzer::store::AnalyzerStore;
    /// use brokk_bifrost_store::analyzer::store::policy_units::PolicyEvaluationRow;
    /// fn unadmitted(store: &AnalyzerStore, row: PolicyEvaluationRow) {
    ///     store.publish_policy_evaluation(row).unwrap();
    /// }
    /// ```
    pub fn publish_policy_evaluation(
        &self,
        evaluation: brokk_bifrost_core::analyzer::reuse_verdict::Admitted<PolicyEvaluationRow>,
    ) -> Result<bool> {
        let evaluation = evaluation.into_inner();
        #[cfg(any(test, feature = "test-support"))]
        {
            // Publishing an evaluation always sweeps policy units, even if
            // this evaluation has no unit memberships.
            self.policy_cache_accesses[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.policy_cache_accesses[2].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.policy_cache_accesses[1].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.policy_cache_accesses[3].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let published_at = brokk_bifrost_core::cache_db::now_unix_seconds();
        self.conn.execute(move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut memberships: Vec<(String, i64)> = Vec::new();
            for policy in &evaluation.policies {
                for key in &policy.units {
                    if let Some(unit_id) = unit_id_for_key(&tx, key)? {
                        memberships.push((policy.policy_id.clone(), unit_id));
                    }
                }
            }
            let key = &evaluation.key;
            let export_tree = match &evaluation.selection_view {
                SelectionView::Export { tree_oid } => Some(tree_oid.to_string()),
                SelectionView::Worktree => None,
            };
            // The view the stored row was produced over, read before the
            // upsert overwrites it: a row written over another view answers a
            // different question.
            let stored_export_tree = tx
                .query_row(
                    "SELECT selection_export_tree, cut_hint_digest FROM policy_evaluations
                     WHERE base_tree_oid = ?1 AND options_digest = ?2
                       AND configuration_fingerprint = ?3 AND active_model_set_hash = ?4
                       AND engine_epoch = ?5",
                    params![
                        key.base_tree_oid,
                        key.options_digest,
                        key.configuration_fingerprint,
                        key.active_model_set_hash,
                        key.engine_epoch,
                    ],
                    |row| {
                        Ok((
                            row.get::<_, Option<String>>(0)?,
                            row.get::<_, Option<Vec<u8>>>(1)?,
                        ))
                    },
                )
                .optional()?;
            // A live worktree's answer for a tree never replaces the answer an
            // export of that tree gave: the export is exactly the tree, while
            // the worktree also holds untracked files and restore output.
            if export_tree.is_none()
                && stored_export_tree
                    .as_ref()
                    .is_some_and(|(view, _)| view.is_some())
            {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO policy_evaluations(
                   base_tree_oid, options_digest, configuration_fingerprint,
                   active_model_set_hash, engine_epoch, policy_set_digest,
                   unreliable_detail, aggregate_unreliable, resolved_commit, published_at,
                   base_content_identity, effective_grant, census_files,
                   census_bytes, evidence_complete, selection_export_tree, cut_hint_digest
                 ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                          ?12, ?13, ?14, ?15, ?16, ?17)
                 ON CONFLICT(base_tree_oid, options_digest, configuration_fingerprint,
                             active_model_set_hash, engine_epoch)
                 DO UPDATE SET resolved_commit = excluded.resolved_commit,
                               policy_set_digest = excluded.policy_set_digest,
                               unreliable_detail = excluded.unreliable_detail,
                               aggregate_unreliable = excluded.aggregate_unreliable,
                               published_at = excluded.published_at,
                               base_content_identity = excluded.base_content_identity,
                               effective_grant = excluded.effective_grant,
                               census_files = excluded.census_files,
                               census_bytes = excluded.census_bytes,
                               evidence_complete = excluded.evidence_complete,
                               selection_export_tree = excluded.selection_export_tree,
                               cut_hint_digest = excluded.cut_hint_digest",
                params![
                    key.base_tree_oid,
                    key.options_digest,
                    key.configuration_fingerprint,
                    key.active_model_set_hash,
                    key.engine_epoch,
                    evaluation.policy_set_digest,
                    evaluation.unreliable_detail,
                    evaluation.aggregate_unreliable,
                    evaluation.resolved_commit,
                    published_at,
                    evaluation.base_content_identity.as_slice(),
                    evaluation
                        .evidence
                        .as_ref()
                        .map(|e| e.effective_grant.as_str()),
                    evaluation.evidence.as_ref().map(|e| e.census_files),
                    evaluation.evidence.as_ref().map(|e| e.census_bytes),
                    evaluation.evidence_complete,
                    export_tree,
                    evaluation
                        .cut_hint_digest
                        .as_ref()
                        .map(|digest| digest.as_slice()),
                ],
            )?;
            let evaluation_id = tx.query_row(
                "SELECT evaluation_id FROM policy_evaluations
                 WHERE base_tree_oid = ?1 AND options_digest = ?2
                   AND configuration_fingerprint = ?3 AND active_model_set_hash = ?4
                   AND engine_epoch = ?5",
                params![
                    key.base_tree_oid,
                    key.options_digest,
                    key.configuration_fingerprint,
                    key.active_model_set_hash,
                    key.engine_epoch,
                ],
                |row| row.get::<_, i64>(0),
            )?;
            // The stored policy rows answer under the stored reads. Policy
            // rows are replaced independently, so keeping any of them under
            // different reads would pair an answer with a discovery that did
            // not produce it.
            let mut reads = evaluation
                .selection_reads
                .iter()
                .map(|read| Ok((intern_read_key(&tx, &read.key)?, read.basis.as_ref())))
                .collect::<rusqlite::Result<Vec<_>>>()?;
            reads.sort_by_key(|(read_id, _)| *read_id);
            reads.dedup_by_key(|(read_id, _)| *read_id);
            let stored_reads = stored_selection_bases(&tx, evaluation_id)?;
            // A changed aggregate hint guard must not retain another policy's
            // cut answer while replacing the parent with a different guard.
            let unchanged = stored_export_tree.is_none_or(|(stored, hint)| {
                stored == export_tree
                    && hint.as_deref()
                        == evaluation
                            .cut_hint_digest
                            .as_ref()
                            .map(|digest| digest.as_slice())
            }) && stored_reads.len() == reads.len()
                && stored_reads.iter().zip(&reads).all(
                    |((stored_id, stored), (read_id, basis))| {
                        stored_id == read_id && stored.as_ref() == *basis
                    },
                );
            if !unchanged {
                tx.execute(
                    "DELETE FROM policy_evaluation_policies WHERE evaluation_id = ?1",
                    params![evaluation_id],
                )?;
                tx.execute(
                    "DELETE FROM policy_evaluation_read_coordinates WHERE evaluation_id = ?1",
                    params![evaluation_id],
                )?;
                tx.execute(
                    "DELETE FROM policy_evaluation_reads WHERE evaluation_id = ?1",
                    params![evaluation_id],
                )?;
                let mut member = tx.prepare_cached(
                    "INSERT INTO policy_evaluation_reads(
                       evaluation_id, read_id, basis_platform_override
                     ) VALUES(?1, ?2, ?3)",
                )?;
                let mut coordinate = tx.prepare_cached(
                    "INSERT INTO policy_evaluation_read_coordinates(
                       evaluation_id, read_id, ordinal, group_id, artifact_id,
                       version, scope, declared_by
                     ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                )?;
                for (read_id, basis) in &reads {
                    member.execute(params![
                        evaluation_id,
                        read_id,
                        basis.map(|basis| basis.platform_override)
                    ])?;
                    for (ordinal, entry) in
                        basis.iter().flat_map(|basis| &basis.entries).enumerate()
                    {
                        coordinate.execute(params![
                            evaluation_id,
                            read_id,
                            ordinal as i64,
                            entry.group_id,
                            entry.artifact_id,
                            entry.version,
                            entry.scope,
                            entry.declared_by,
                        ])?;
                    }
                }
            }
            for policy_id in &evaluation.unqualified_policy_ids {
                tx.execute(
                    "DELETE FROM policy_evaluation_policies
                     WHERE evaluation_id = ?1 AND policy_id = ?2",
                    params![evaluation_id, policy_id],
                )?;
            }
            for policy in &evaluation.policies {
                tx.execute(
                    "DELETE FROM policy_evaluation_policies
                     WHERE evaluation_id = ?1 AND policy_id = ?2",
                    params![evaluation_id, policy.policy_id],
                )?;
                tx.execute(
                    "INSERT INTO policy_evaluation_policies(
                       evaluation_id, policy_id, source_hash, semantic_hash,
                       completion, completion_detail, qualified,
                       qualification_detail, diagnostics, effective_grant,
                       census_files, census_bytes
                     ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                    params![
                        evaluation_id,
                        policy.policy_id,
                        policy.source_hash,
                        policy.semantic_hash,
                        policy.completion,
                        policy.completion_detail,
                        policy.qualified,
                        policy.qualification_detail,
                        serde_json::to_string(&policy.diagnostics)
                            .expect("policy diagnostic strings serialize"),
                        policy.evidence.as_ref().map(|e| e.effective_grant.as_str()),
                        policy.evidence.as_ref().map(|e| e.census_files),
                        policy.evidence.as_ref().map(|e| e.census_bytes),
                    ],
                )?;
                for finding_id in &policy.identities {
                    tx.execute(
                        "INSERT INTO policy_evaluation_identities(
                           evaluation_id, policy_id, finding_id
                         ) VALUES(?1, ?2, ?3)",
                        params![evaluation_id, policy.policy_id, finding_id.as_slice()],
                    )?;
                }
                for (policy_id, unit_id) in &memberships {
                    if policy_id == &policy.policy_id {
                        tx.execute(
                            "INSERT INTO policy_evaluation_units(
                               evaluation_id, policy_id, unit_id
                             ) VALUES(?1, ?2, ?3)",
                            params![evaluation_id, policy_id, unit_id],
                        )?;
                    }
                }
            }
            sweep_policy_rows(&tx, published_at)?;
            tx.commit()?;
            Ok(true)
        })
    }

    /// The base evaluation published under `key`, with the identities it
    /// concluded.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn policy_evaluation_for_key(
        &self,
        key: &PolicyEvaluationRowKey,
        hint_digest: &[u8; 32],
    ) -> Result<Option<LoadedPolicyEvaluation>> {
        #[cfg(any(test, feature = "test-support"))]
        self.policy_cache_accesses[1].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let conn = self.read_conn()?;
        let row = conn
            .query_row(
                POLICY_EVALUATION_LOOKUP_SQL,
                params![
                    key.base_tree_oid,
                    key.options_digest,
                    key.configuration_fingerprint,
                    key.active_model_set_hash,
                    key.engine_epoch,
                    hint_digest.as_slice(),
                ],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, bool>(4)?,
                        row.get::<_, Vec<u8>>(5)?,
                        row.get::<_, Option<String>>(6)?,
                        row.get::<_, Option<u64>>(7)?,
                        row.get::<_, Option<u64>>(8)?,
                        row.get::<_, Option<bool>>(9)?,
                        row.get::<_, Option<String>>(10)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            evaluation_id,
            resolved_commit,
            policy_set_digest,
            unreliable_detail,
            aggregate_unreliable,
            base_content_identity,
            effective_grant,
            census_files,
            census_bytes,
            evidence_complete,
            export_tree,
        )) = row
        else {
            return Ok(None);
        };
        let evidence = replay_evidence(effective_grant, census_files, census_bytes);
        let base_content_identity = <[u8; 32]>::try_from(base_content_identity.as_slice())
            .map_err(|_| {
                StoreError::new(format!(
                    "policy evaluation {evaluation_id} has a base content identity of {} bytes",
                    base_content_identity.len()
                ))
            })?;
        // The child row exists even for a complete policy with no findings;
        // the LEFT JOIN therefore distinguishes that answer from no evidence.
        let mut policies: Vec<LoadedPolicyEvaluationPolicy> = Vec::new();
        let mut statement = conn.prepare_cached(POLICY_EVALUATION_IDENTITY_SQL)?;
        let mut rows = statement.query(params![evaluation_id])?;
        while let Some(row) = rows.next()? {
            let policy_id = row.get::<_, String>(0)?;
            let source_hash = row.get::<_, String>(1)?;
            let semantic_hash = row.get::<_, String>(2)?;
            let completion = row.get::<_, String>(3)?;
            let completion_detail = row.get::<_, String>(4)?;
            let qualified = row.get::<_, bool>(5)?;
            let qualification_detail = row.get::<_, String>(6)?;
            let diagnostics_json = row.get::<_, String>(7)?;
            let evidence = replay_evidence(
                row.get::<_, Option<String>>(9)?,
                row.get::<_, Option<u64>>(10)?,
                row.get::<_, Option<u64>>(11)?,
            );
            match policies.last() {
                Some(last) if last.policy_id == policy_id => {}
                _ => policies.push(LoadedPolicyEvaluationPolicy {
                    policy_id,
                    evidence,
                    source_hash,
                    semantic_hash,
                    completion,
                    completion_detail,
                    qualified,
                    qualification_detail,
                    diagnostics: serde_json::from_str(&diagnostics_json).map_err(|error| {
                        StoreError::new(format!(
                            "policy evaluation {evaluation_id} has invalid diagnostic JSON: {error}"
                        ))
                    })?,
                    identities: Vec::new(),
                }),
            }
            if let Some(finding_id) = row.get::<_, Option<Vec<u8>>>(8)? {
                let finding_id = <[u8; 32]>::try_from(finding_id.as_slice()).map_err(|_| {
                    StoreError::new(format!(
                        "policy evaluation {evaluation_id} records a finding identity of {} bytes",
                        finding_id.len()
                    ))
                })?;
                policies
                    .last_mut()
                    .expect("the joined policy row was just loaded")
                    .identities
                    .push(finding_id);
            }
        }
        Ok(Some(LoadedPolicyEvaluation {
            evidence,
            evidence_complete,
            resolved_commit,
            policy_set_digest,
            unreliable_detail,
            aggregate_unreliable,
            base_content_identity,
            selection_reads: load_selection_reads(&conn, evaluation_id)?,
            selection_view: match export_tree {
                Some(tree_oid) => SelectionView::Export {
                    tree_oid: tree_oid.into(),
                },
                None => SelectionView::Worktree,
            },
            policies,
        }))
    }
}

fn policy_unit_row_materialized_bytes(unit: &PolicyUnitRow) -> usize {
    brokk_bifrost_store_api::policy_units::policy_unit_row_allocated_bytes(unit, MAX_UNIT_SNAPSHOTS)
}

fn parse_product_read_bytes(value: rusqlite::types::ValueRef<'_>) -> Result<Option<(i64, usize)>> {
    match value {
        rusqlite::types::ValueRef::Null => Ok(None),
        rusqlite::types::ValueRef::Integer(value) if value > 0 => {
            let bound = usize::try_from(value)
                .map_err(|_| StoreError::corrupt("policy unit product read bound overflows"))?;
            Ok(Some((value, bound)))
        }
        _ => Err(StoreError::corrupt(
            "invalid policy unit product read bound",
        )),
    }
}

/// Load published policy units for `keys` on `conn`, chunking both the
/// partition lookup and snapshot lookup by `conn`'s `SQLITE_LIMIT_LENGTH`.
fn policy_units_for_keys_on(
    conn: &rusqlite::Connection,
    keys: &[PolicyUnitRowKey],
    max_peak: Option<usize>,
    max_batch_bytes: Option<usize>,
) -> Result<(Vec<Option<PolicyUnitRow>>, bool)> {
    if keys.is_empty() {
        return Ok((Vec::new(), false));
    }
    let head = &keys[0];
    for key in keys {
        assert_eq!(
            (
                &key.policy_semantic_hash,
                &key.family,
                &key.configuration_fingerprint,
                &key.active_model_set_hash,
                &key.engine_epoch
            ),
            (
                &head.policy_semantic_hash,
                &head.family,
                &head.configuration_fingerprint,
                &head.active_model_set_hash,
                &head.engine_epoch
            ),
            "one unit lookup asks about one policy under one engine"
        );
    }
    let mut found: HashMap<PolicyUnitRowKey, (PolicyUnitRow, usize)> = HashMap::new();
    let mut keys_by_id: HashMap<i64, PolicyUnitRowKey> = HashMap::new();
    let mut materialized_bytes = 0usize;
    let mut truncated = false;
    let max_peak_i64 = max_peak.map(|peak| i64::try_from(peak).unwrap_or(i64::MAX));
    let max_batch_i64 = max_batch_bytes.map(|limit| i64::try_from(limit).unwrap_or(i64::MAX));
    let mut statement = conn.prepare_cached(POLICY_UNIT_BATCH_SQL)?;
    let mut unique = HashSet::with_capacity(keys.len());
    super::for_each_json_array_batch(
        conn,
        "policy_units",
        "POLICY_UNIT_BATCH_SQL",
        keys.iter().filter(|key| unique.insert(*key)).map(|key| {
            let (rel_path, blob_oid, digests) = key.partition.key_columns();
            let [d0, d1, d2, d3, d4, d5, d6, d7, d8, d9] = digests;
            [
                key.partition.kind().to_owned(),
                rel_path,
                blob_oid,
                d0,
                d1,
                d2,
                d3,
                d4,
                d5,
                d6,
                d7,
                d8,
                d9,
            ]
        }),
        |partitions_json| {
            let mut rows = statement.query(params![
                &head.policy_semantic_hash,
                &head.family,
                &head.configuration_fingerprint,
                &head.active_model_set_hash,
                &head.engine_epoch,
                partitions_json,
                max_peak_i64,
                max_batch_i64,
            ])?;
            while let Some(row) = rows.next()? {
                let unit_id: i64 = row.get(0)?;
                if keys_by_id.contains_key(&unit_id) {
                    continue;
                }
                let product_kind: String = row.get(19)?;
                let peak: Option<i64> = row.get(23)?;
                let peak_admitted = match (peak, max_peak_i64) {
                    (Some(p), None) => p >= 0,
                    (Some(p), Some(cap)) => p >= 0 && p <= cap,
                    (None, None) => true,
                    (None, Some(_)) => {
                        !matches!(product_kind.as_str(), "rows" | "selector" | "prefix")
                    }
                };
                if !peak_admitted {
                    continue;
                }
                let Some((bound_i64, bound)) = parse_product_read_bytes(row.get_ref(25)?)? else {
                    continue;
                };
                let raw_len: i64 = row.get(24)?;
                if raw_len < 0 || raw_len > bound_i64 {
                    return Err(StoreError::corrupt(
                        "policy unit JSONB exceeds its read bound",
                    ));
                }
                if max_batch_bytes
                    .is_some_and(|limit| materialized_bytes.saturating_add(bound) > limit)
                {
                    truncated = true;
                    return Ok(false);
                }
                let bytes = match row.get_ref(20)? {
                    rusqlite::types::ValueRef::Text(bytes) => bytes,
                    _ => return Err(StoreError::corrupt("policy unit product is not JSON text")),
                };
                if bytes.len() > bound {
                    return Err(StoreError::corrupt(
                        "policy unit JSON text exceeds its read bound",
                    ));
                }
                let text = std::str::from_utf8(bytes)
                    .map_err(|_| StoreError::corrupt("policy unit product is not UTF-8"))?;
                let product = brokk_bifrost_store_api::policy_units::normalize_exact_product_string(
                    text.to_owned(),
                );
                let (unit_id, mut unit) = decode_unit_row(row, product, bound)?;
                let base_unit_bytes = policy_unit_row_materialized_bytes(&unit);
                let remaining_for_reads = if let Some(limit) = max_batch_bytes {
                    let Some(remaining) =
                        limit.checked_sub(materialized_bytes.saturating_add(base_unit_bytes))
                    else {
                        truncated = true;
                        return Ok(false);
                    };
                    Some(remaining)
                } else {
                    None
                };
                unit.reads = match load_unit_reads_bounded(conn, unit_id, remaining_for_reads) {
                    Ok(Some(reads)) => reads,
                    Ok(None) => {
                        truncated = true;
                        return Ok(false);
                    }
                    Err(error) if error.is_unsupported_read_key() => {
                        // Unsupported products still own attestations whose
                        // stored shape must be validated before omission.
                        keys_by_id.insert(unit_id, unit.key.clone());
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                let unit_bytes = policy_unit_row_materialized_bytes(&unit);
                if let Some(limit) = max_batch_bytes
                    && materialized_bytes.saturating_add(unit_bytes) > limit
                {
                    truncated = true;
                    return Ok(false);
                }
                materialized_bytes = materialized_bytes.saturating_add(unit_bytes);
                keys_by_id.insert(unit_id, unit.key.clone());
                found.insert(unit.key.clone(), (unit, unit_bytes));
            }
            Ok(true)
        },
    )?;
    if !keys_by_id.is_empty() {
        // Load snapshots newest first in batches bounded by the
        // connection's SQLITE_LIMIT_LENGTH; each unit id is unique across
        // batches so per-unit recency truncation stays exact.
        let mut statement = conn.prepare_cached(POLICY_UNIT_SNAPSHOTS_SQL)?;
        super::for_each_json_array_batch(
            conn,
            "policy_unit_snapshots",
            "POLICY_UNIT_SNAPSHOTS_SQL",
            keys_by_id.keys().copied(),
            |ids| {
                let mut rows = statement.query(params![ids])?;
                while let Some(row) = rows.next()? {
                    let unit_id = row.get::<_, i64>(0)?;
                    let snapshot = row.get::<_, Vec<u8>>(1)?;
                    let snapshot = <[u8; 32]>::try_from(snapshot.as_slice()).map_err(|_| {
                        StoreError::new(format!(
                            "policy unit {unit_id} is attested on a content identity of {} bytes",
                            snapshot.len()
                        ))
                    })?;
                    // The absent products are precisely those with unsupported
                    // receipts. Their attestation was checked above as well.
                    if let Some((unit, _)) = found.get_mut(&keys_by_id[&unit_id])
                        && unit.snapshots.len() < MAX_UNIT_SNAPSHOTS
                    {
                        unit.snapshots.push(snapshot);
                    }
                }
                Ok(true)
            },
        )?;
    }
    let mut remaining: HashMap<&PolicyUnitRowKey, usize> = HashMap::with_capacity(found.len());
    let mut admitted = Vec::with_capacity(keys.len());
    for key in keys {
        let Some((_, unit_bytes)) = found.get(key) else {
            admitted.push(false);
            continue;
        };
        let count = remaining.entry(key).or_insert(0);
        if *count > 0 {
            if max_batch_bytes
                .is_some_and(|limit| materialized_bytes.saturating_add(*unit_bytes) > limit)
            {
                truncated = true;
                admitted.push(false);
                continue;
            }
            materialized_bytes = materialized_bytes.saturating_add(*unit_bytes);
        }
        *count += 1;
        admitted.push(true);
    }
    Ok((
        keys.iter()
            .zip(admitted)
            .map(|(key, admitted)| {
                if !admitted {
                    return None;
                }
                let count = remaining
                    .get_mut(key)
                    .expect("every admitted key was counted");
                *count -= 1;
                if *count == 0 {
                    found.remove(key).map(|(unit, _)| unit)
                } else {
                    found.get(key).map(|(unit, _)| unit.clone())
                }
            })
            .collect(),
        truncated,
    ))
}

/// The batched unit lookup, with `?6` holding a JSON array of 13-element
/// partition string arrays.
///
/// Shared with the query-plan pin, which asserts that this exact statement
/// seeks the unit key index instead of scanning the table.
pub(crate) const POLICY_UNIT_BATCH_SQL: &str = "SELECT units.unit_id, units.policy_semantic_hash, units.family, \
     units.partition_kind, units.seed_rel_path, units.seed_blob_oid, units.binding_digest, units.subjects_digest, units.root_locator, units.root_compilation, units.selector_digest, units.prefix_cut_digest, units.prefix_input_digest, units.anchor_locator, units.compilation_digest, \
     units.lang, units.configuration_fingerprint, units.active_model_set_hash, \
     units.engine_epoch, units.product_kind, \
     CASE WHEN units.product_read_bytes IS NOT NULL AND typeof(units.product_read_bytes) = 'integer' AND units.product_read_bytes > 0 AND length(units.product) <= units.product_read_bytes \
          AND (?8 IS NULL OR units.product_read_bytes <= ?8) \
          AND ((units.peak_tracked_bytes >= 0 AND (?7 IS NULL OR units.peak_tracked_bytes <= ?7)) OR (units.peak_tracked_bytes IS NULL AND (?7 IS NULL OR units.product_kind NOT IN ('rows', 'selector', 'prefix')))) \
          THEN json(units.product) END, units.read_set_digest, units.operand_question_digest, units.peak_tracked_bytes, length(units.product), units.product_read_bytes \
     FROM json_each(?6) AS requested \
     CROSS JOIN policy_units AS units \
       ON units.policy_semantic_hash = ?1 \
      AND units.family = ?2 \
      AND units.configuration_fingerprint = ?3 \
      AND units.active_model_set_hash = ?4 \
      AND units.engine_epoch = ?5 \
      AND units.partition_kind = requested.value ->> 0 \
      AND units.seed_rel_path = requested.value ->> 1 \
      AND units.seed_blob_oid = requested.value ->> 2 \
      AND units.binding_digest = requested.value ->> 3 \
      AND units.subjects_digest = requested.value ->> 4 \
      AND units.root_locator = requested.value ->> 5 \
      AND units.root_compilation = requested.value ->> 6 \
      AND units.selector_digest = requested.value ->> 7 \
      AND units.prefix_cut_digest = requested.value ->> 8 \
      AND units.prefix_input_digest = requested.value ->> 9 \
      AND units.anchor_locator = requested.value ->> 10 \
      AND units.compilation_digest = requested.value ->> 11 \
      AND units.operand_question_digest = requested.value ->> 12";

/// The snapshots every unit of one lookup batch is attested on, newest first.
///
/// `?1` is a JSON array of unit ids; each id is one seek on the leading column
/// of the snapshot table's primary key.
pub(crate) const POLICY_UNIT_SNAPSHOTS_SQL: &str = "SELECT unit_id, content_identity
     FROM policy_unit_snapshots
     WHERE unit_id IN (SELECT value FROM json_each(?1))
     ORDER BY unit_id, attestation DESC";

/// The evaluation lookup, shared with its query-plan pin.
/// #12413: an aggregate hint digest is sufficient to decide reuse before
/// loading child policies. It costs a miss only when some policy was cut;
/// uncut evaluations remain reusable after acceptance documents change.
pub(crate) const POLICY_EVALUATION_LOOKUP_SQL: &str = "SELECT evaluation_id, resolved_commit,
            policy_set_digest, unreliable_detail, aggregate_unreliable, base_content_identity,
            effective_grant, census_files, census_bytes, evidence_complete,
            selection_export_tree
     FROM policy_evaluations
     WHERE base_tree_oid = ?1 AND options_digest = ?2
       AND configuration_fingerprint = ?3 AND active_model_set_hash = ?4
       AND engine_epoch = ?5
       AND (cut_hint_digest IS NULL OR cut_hint_digest = ?6)";

/// The identity read, shared with its query-plan pin.
///
/// One seek on the leading column of a `WITHOUT ROWID` primary key, which
/// returns the rows already grouped by policy.
pub(crate) const POLICY_EVALUATION_IDENTITY_SQL: &str =
    "SELECT policies.policy_id, policies.source_hash, policies.semantic_hash,
            policies.completion, policies.completion_detail, policies.qualified,
            policies.qualification_detail, policies.diagnostics,
            identities.finding_id, policies.effective_grant,
            policies.census_files, policies.census_bytes
     FROM policy_evaluation_policies AS policies
     LEFT JOIN policy_evaluation_identities AS identities
       ON identities.evaluation_id = policies.evaluation_id
      AND identities.policy_id = policies.policy_id
     WHERE policies.evaluation_id = ?1
     ORDER BY policies.policy_id, identities.finding_id";

/// The id of the row published under `key`, if there is one.
fn unit_id_for_key(
    conn: &rusqlite::Connection,
    key: &PolicyUnitRowKey,
) -> rusqlite::Result<Option<i64>> {
    let (rel_path, blob_oid, digests) = key.partition.key_columns();
    conn.query_row(
        "SELECT unit_id FROM policy_units
         WHERE policy_semantic_hash = ?1 AND family = ?2
           AND configuration_fingerprint = ?3 AND active_model_set_hash = ?4
           AND engine_epoch = ?5 AND partition_kind = ?6
           AND seed_rel_path = ?7 AND seed_blob_oid = ?8 AND binding_digest = ?9 AND subjects_digest = ?10 AND root_locator = ?11 AND root_compilation = ?12 AND selector_digest = ?13 AND prefix_cut_digest = ?14 AND prefix_input_digest = ?15 AND anchor_locator = ?16 AND compilation_digest = ?17 AND operand_question_digest = ?18",
        params![
            key.policy_semantic_hash,
            key.family,
            key.configuration_fingerprint,
            key.active_model_set_hash,
            key.engine_epoch,
            key.partition.kind(),
            rel_path,
            blob_oid,
            digests[0], digests[1], digests[2], digests[3], digests[4], digests[5], digests[6], digests[7], digests[8], digests[9],
        ],
        |row| row.get::<_, i64>(0),
    )
    .optional()
}

/// Write one unit and its read-set membership, replacing what its key held.
fn write_unit(conn: &rusqlite::Connection, unit: &PolicyUnitRow, published_at: i64) -> Result<()> {
    let bound = i64::try_from(unit.product_read_bytes)
        .map_err(|_| StoreError::new("policy unit product bound exceeds SQLite integer"))?;
    if bound <= 0 || unit.product.len() > unit.product_read_bytes {
        return Err(StoreError::new("invalid policy unit product read bound"));
    }
    let key = &unit.key;
    let (rel_path, blob_oid, digests) = key.partition.key_columns();
    let (blob_id, lang) = match key.partition.blob() {
        Some((blob, language)) => {
            let lang = language.config_label();
            let blob_key = super::BlobKey {
                oid: *blob,
                lang: lang.to_owned(),
                variant: unit
                    .seed_parse_variant
                    .expect("a computed file unit carries its seed parse variant"),
            };
            // Resolved under the complete-blob condition the fact tables use:
            // a unit hangs off its seed blob so that re-parsing that blob
            // takes the unit with it.
            let blob_id = conn
                .query_row(
                    &format!(
                        "SELECT meta.blob_id FROM blob_meta AS meta
                         JOIN blobs ON blobs.id = meta.blob_id
                         WHERE blobs.blob_oid = ?1 AND blobs.lang = ?2 AND blobs.parse_variant = ?3
                           AND {PARSED_BLOB_COMPLETE_CONDITION}"
                    ),
                    params![blob_key.oid.to_string(), blob_key.lang, blob_key.variant],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?;
            match blob_id {
                Some(blob_id) => (Some(blob_id), Some(lang.to_string())),
                None => (None, None),
            }
        }
        None => (None, None),
    };
    conn.execute(
        "DELETE FROM policy_units
         WHERE policy_semantic_hash = ?1 AND family = ?2
           AND configuration_fingerprint = ?3 AND active_model_set_hash = ?4
           AND engine_epoch = ?5 AND partition_kind = ?6
           AND seed_rel_path = ?7 AND seed_blob_oid = ?8 AND binding_digest = ?9 AND subjects_digest = ?10 AND root_locator = ?11 AND root_compilation = ?12 AND selector_digest = ?13 AND prefix_cut_digest = ?14 AND prefix_input_digest = ?15 AND anchor_locator = ?16 AND compilation_digest = ?17 AND operand_question_digest = ?18",
        params![
            key.policy_semantic_hash,
            key.family,
            key.configuration_fingerprint,
            key.active_model_set_hash,
            key.engine_epoch,
            key.partition.kind(),
            rel_path,
            blob_oid,
            digests[0], digests[1], digests[2], digests[3], digests[4], digests[5], digests[6], digests[7], digests[8], digests[9],
        ],
    )?;
    conn.execute(
        "INSERT INTO policy_units(
           policy_semantic_hash, family, partition_kind, seed_rel_path,
           seed_blob_oid, binding_digest, subjects_digest, root_locator, root_compilation, selector_digest, prefix_cut_digest, prefix_input_digest, anchor_locator, compilation_digest, operand_question_digest, seed_blob_id, lang,
           configuration_fingerprint, active_model_set_hash, engine_epoch,
           completion, budget_mode, product_kind, product, read_set_digest,
           published_at, peak_tracked_bytes, product_read_bytes
         ) VALUES(
           ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, 'complete',
           'exhaustive', ?21, jsonb(?22), ?23, ?24, ?25, ?26
         )",
        params![
            key.policy_semantic_hash,
            key.family,
            key.partition.kind(),
            rel_path,
            blob_oid,
            digests[0], digests[1], digests[2], digests[3], digests[4], digests[5], digests[6], digests[7], digests[8], digests[9],
            blob_id,
            lang,
            key.configuration_fingerprint,
            key.active_model_set_hash,
            key.engine_epoch,
            unit.product_kind,
            unit.product,
            unit.read_set_digest.as_slice(),
            published_at,
            unit.peak_tracked_bytes.map(|peak| i64::try_from(peak).unwrap_or(i64::MAX)),
            bound,
        ],
    )?;
    let unit_id = conn.last_insert_rowid();
    let (blob_len, json_len): (i64, i64) = conn.query_row("SELECT length(product), length(CAST(json(product) AS BLOB)) FROM policy_units WHERE unit_id=?1", [unit_id], |row| Ok((row.get(0)?, row.get(1)?)))?;
    if blob_len < 0 || blob_len > bound || json_len < 0 || json_len > bound {
        return Err(StoreError::new(
            "policy unit product exceeds its claimed read bound",
        ));
    }
    assert!(
        !unit.snapshots.is_empty(),
        "a published unit's index answers hold on the snapshot that computed it"
    );
    insert_unit_snapshots(conn, unit_id, &unit.snapshots)?;
    let mut member = conn.prepare_cached(
        "INSERT INTO policy_unit_reads(unit_id, read_id) VALUES(?1, ?2)
         ON CONFLICT(unit_id, read_id) DO NOTHING",
    )?;
    for read in &unit.reads {
        member.execute(params![unit_id, intern_read_key(conn, read)?])?;
    }
    Ok(())
}

/// Intern `read` in `policy_read_keys` and return its row id. Units and
/// evaluations share this one interning, so a read key has one row however many
/// products name it.
fn intern_read_key(conn: &rusqlite::Connection, read: &ReadKey) -> rusqlite::Result<i64> {
    // policy_read_keys.digest is per-kind: File stores the parse variant
    // (NULL means Empty); Lookup stores the answer digest; Models, Policy,
    // Configuration and Epoch store the named non-source input's digest.
    const INTERN_READ_KEY_SQL: &str = "INSERT INTO policy_read_keys(
           key_digest, kind, family, languages, rel_path, name, index_key,
           blob_oid, subject, start_byte, end_byte, digest, site_ordinal, decl_kind, decl_signature, workspace_fact_family, fact_member, fact_names, copy_owning_unit, copy_target_unit, copy_module_path, copy_target_identity_digest, copy_census_version, copy_config_digest, copy_producer_digest, parse_variant_kind, parse_variant_digest, structural_role, structural_keyword, selected_receiver_question, selected_resolution_epoch, selected_application_digest, selected_receiver_digest, selected_transfer_rule_digest, selected_reference_digest,drop_owning_unit,drop_module_path,drop_identity_digest,drop_config_digest,drop_proof_version
         ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, jsonb(?18), ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34, ?35, ?36, ?37, ?38, ?39, ?40)
         ON CONFLICT(key_digest) DO NOTHING";
    let columns = ReadKeyColumns::of(read)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    conn.prepare_cached(INTERN_READ_KEY_SQL)?.execute(params![
        columns.key_digest.as_slice(),
        columns.kind,
        columns.family,
        columns.languages,
        columns.rel_path,
        columns.name,
        columns.index_key,
        columns.blob_oid,
        columns.subject,
        columns.start_byte,
        columns.end_byte,
        columns.digest,
        columns.site_ordinal,
        columns.decl_kind,
        columns.decl_signature,
        columns.workspace_fact_family,
        columns.fact_member,
        columns.fact_names,
        columns.copy_owning_unit,
        columns.copy_target_unit,
        columns.copy_module_path,
        columns.copy_target_identity_digest,
        columns.copy_census_version,
        columns.copy_config_digest,
        columns.copy_producer_digest,
        columns.parse_variant_kind,
        columns.parse_variant_digest,
        columns.structural_role,
        columns.structural_keyword,
        columns.selected_receiver_question,
        columns.selected_resolution_epoch,
        columns.selected_application_digest,
        columns.selected_receiver_digest,
        columns.selected_transfer_rule_digest,
        columns.selected_reference_digest,
        columns.drop_owning_unit,
        columns.drop_module_path,
        columns.drop_identity_digest,
        columns.drop_config_digest,
        columns.drop_proof_version,
    ])?;
    conn.prepare_cached("SELECT read_id FROM policy_read_keys WHERE key_digest = ?1")?
        .query_row(params![columns.key_digest.as_slice()], |row| {
            row.get::<_, i64>(0)
        })
}

/// Attest `unit_id` on `snapshots`, then keep only its most recent
/// [`MAX_UNIT_SNAPSHOTS`] attestations.
///
/// Each snapshot takes the unit's next attestation number, including one the
/// unit already held, so the numbers order attestations by recency without a
/// clock that would tie within one run.
fn insert_unit_snapshots(
    conn: &rusqlite::Connection,
    unit_id: i64,
    snapshots: &[[u8; 32]],
) -> rusqlite::Result<()> {
    let mut insert = conn.prepare_cached(
        "INSERT INTO policy_unit_snapshots(unit_id, content_identity, attestation)
         VALUES(?1, ?2, (SELECT coalesce(max(attestation), 0) + 1
                         FROM policy_unit_snapshots WHERE unit_id = ?1))
         ON CONFLICT(unit_id, content_identity) DO UPDATE SET attestation = excluded.attestation",
    )?;
    for snapshot in snapshots {
        insert.execute(params![unit_id, snapshot.as_slice()])?;
    }
    conn.prepare_cached(
        "DELETE FROM policy_unit_snapshots
         WHERE unit_id = ?1 AND attestation < (
           SELECT attestation FROM policy_unit_snapshots WHERE unit_id = ?1
           ORDER BY attestation DESC LIMIT 1 OFFSET ?2
         )",
    )?
    .execute(params![unit_id, MAX_UNIT_SNAPSHOTS as i64 - 1])?;
    Ok(())
}

/// Retire the evaluations and units this store no longer needs.
///
/// Age first, then count: a repository that runs one diff-gated evaluation an
/// hour keeps its recent bases, and one that never runs again keeps nothing
/// forever. Units survive independently of evaluations, because a head run
/// reuses a unit whose evaluation is long gone; they are retired by the same
/// age, and by their blob's cascade before that.
fn sweep_policy_rows(conn: &rusqlite::Connection, now: i64) -> rusqlite::Result<()> {
    let oldest_retained = now.saturating_sub(POLICY_ROW_MAX_AGE_SECS);
    conn.execute(
        "DELETE FROM policy_evaluations WHERE published_at < ?1",
        params![oldest_retained],
    )?;
    conn.execute(
        "DELETE FROM policy_evaluations
         WHERE evaluation_id NOT IN (
           SELECT evaluation_id FROM policy_evaluations
           ORDER BY published_at DESC, evaluation_id DESC
           LIMIT ?1
         )",
        params![MAX_RETAINED_POLICY_EVALUATIONS as i64],
    )?;
    conn.execute(
        "DELETE FROM policy_units
         WHERE published_at < ?1
           AND unit_id NOT IN (SELECT unit_id FROM policy_evaluation_units)",
        params![oldest_retained],
    )?;
    // An interned read key nobody reads is dead weight, and the membership
    // rows that named it are already gone with their units.
    conn.execute(
        "DELETE FROM policy_read_keys
         WHERE read_id NOT IN (SELECT read_id FROM policy_unit_reads)
           AND read_id NOT IN (SELECT read_id FROM policy_evaluation_reads)",
        [],
    )?;
    Ok(())
}

/// One unit row, without its reads. The columns are selected by
/// [`POLICY_UNIT_BATCH_SQL`], in order.
fn decode_unit_row(
    row: &rusqlite::Row<'_>,
    product: String,
    product_read_bytes: usize,
) -> Result<(i64, PolicyUnitRow)> {
    let unit_id = row.get::<_, i64>(0)?;
    let policy_semantic_hash = row.get::<_, String>(1)?;
    let family = row.get::<_, String>(2)?;
    let partition_kind = row.get::<_, String>(3)?;
    let seed_rel_path = row.get::<_, String>(4)?;
    let seed_blob_oid = row.get::<_, String>(5)?;
    let digests: [String; 10] = [
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
        row.get(12)?,
        row.get(13)?,
        row.get(14)?,
        row.get(22)?,
    ];
    let lang = row.get::<_, Option<String>>(15)?;
    let configuration_fingerprint = row.get::<_, String>(16)?;
    let active_model_set_hash = row.get::<_, String>(17)?;
    let engine_epoch = row.get::<_, String>(18)?;
    let product_kind = row.get::<_, String>(19)?;
    let peak_tracked_bytes = row.get::<_, Option<u64>>(23)?;
    let read_set_digest = row.get::<_, Vec<u8>>(21)?;
    let partition = match partition_kind.as_str() {
        "seed" | "binding" | "assert_file" | "root" | "selector" | "prefix" | "output" => {
            let blob = Oid::from_str(&seed_blob_oid).map_err(|error| {
                StoreError::new(format!(
                    "policy unit {unit_id} names an unreadable seed blob `{seed_blob_oid}`: {error}"
                ))
            })?;
            // The stored language is the blob's storage language and is absent
            // when the seed blob left the cache; the path's own language is
            // what the key means either way.
            let language = lang
                .as_deref()
                .and_then(Language::from_config_label)
                .unwrap_or_else(|| language_of_rel_path(&seed_rel_path));
            match partition_kind.as_str() {
                "seed" => PolicyUnitPartitionRow::Seed {
                    rel_path: seed_rel_path,
                    blob,
                    language,
                },
                "binding" => PolicyUnitPartitionRow::Binding {
                    rel_path: seed_rel_path,
                    blob,
                    language,
                    binding: digests[0].clone(),
                },
                "assert_file" => PolicyUnitPartitionRow::AssertFile {
                    rel_path: seed_rel_path,
                    blob,
                    language,
                    subjects: digests[1].clone(),
                },
                "root" => PolicyUnitPartitionRow::Root {
                    rel_path: seed_rel_path,
                    blob,
                    language,
                    locator: digests[2].clone(),
                    compilation: digests[3].clone(),
                },
                "selector" => PolicyUnitPartitionRow::Selector {
                    rel_path: seed_rel_path,
                    blob,
                    language,
                    selector: digests[4].clone(),
                },
                "prefix" => PolicyUnitPartitionRow::Prefix {
                    rel_path: seed_rel_path,
                    blob,
                    language,
                    cut: digests[5].clone(),
                    input: digests[6].clone(),
                },
                "output" => PolicyUnitPartitionRow::Output {
                    rel_path: seed_rel_path,
                    blob,
                    language,
                    anchor: digests[7].clone(),
                    compilation: digests[8].clone(),
                },
                _ => unreachable!(),
            }
        }
        "whole" => PolicyUnitPartitionRow::Whole,
        "operand" => PolicyUnitPartitionRow::Operand {
            question: digests[9].clone(),
        },
        other => {
            return Err(StoreError::new(format!(
                "policy unit {unit_id} has unknown partition kind `{other}`"
            )));
        }
    };
    let read_set_digest = <[u8; 32]>::try_from(read_set_digest.as_slice()).map_err(|_| {
        StoreError::new(format!(
            "policy unit {unit_id} has a read-set digest of {} bytes",
            read_set_digest.len()
        ))
    })?;
    Ok((
        unit_id,
        PolicyUnitRow {
            seed_parse_variant: None,
            key: PolicyUnitRowKey {
                policy_semantic_hash,
                family,
                partition,
                configuration_fingerprint,
                active_model_set_hash,
                engine_epoch,
            },
            product_kind,
            product,
            product_read_bytes,
            peak_tracked_bytes,
            read_set_digest,
            reads: Vec::new(),
            snapshots: Vec::new(),
        },
    ))
}

/// The language a workspace-relative path belongs to, for a unit whose seed
/// blob has left the cache and taken its storage language with it.
fn language_of_rel_path(rel_path: &str) -> Language {
    Language::from_path(std::path::Path::new(rel_path))
}

macro_rules! read_keys_by_membership {
    ($table:literal, $owner:literal) => {
        concat!(
            "SELECT keys.key_digest, keys.kind, keys.family, keys.languages, keys.rel_path,
                keys.name, keys.index_key, keys.blob_oid, keys.subject,
                keys.start_byte, keys.end_byte, keys.digest, keys.site_ordinal, keys.decl_kind, keys.decl_signature, keys.workspace_fact_family, keys.fact_member, json(keys.fact_names), keys.copy_owning_unit, keys.copy_target_unit, keys.copy_module_path, keys.copy_target_identity_digest, keys.copy_census_version, keys.copy_config_digest, keys.copy_producer_digest, keys.parse_variant_kind, keys.parse_variant_digest, keys.structural_role, keys.structural_keyword, keys.selected_receiver_question, keys.selected_resolution_epoch, keys.selected_application_digest, keys.selected_receiver_digest, keys.selected_transfer_rule_digest, keys.selected_reference_digest, keys.drop_owning_unit, keys.drop_module_path, keys.drop_identity_digest, keys.drop_config_digest, keys.drop_proof_version
         FROM ",
            $table,
            " AS membership
         JOIN policy_read_keys AS keys ON keys.read_id = membership.read_id
         WHERE membership.",
            $owner,
            " = ?1"
        )
    };
}
const UNIT_READS_SQL: &str = read_keys_by_membership!("policy_unit_reads", "unit_id");
const EVALUATION_READS_SQL: &str =
    read_keys_by_membership!("policy_evaluation_reads", "evaluation_id");

/// Every read key one unit recorded.
#[cfg(test)]
fn load_unit_reads(conn: &rusqlite::Connection, unit_id: i64) -> Result<Vec<ReadKey>> {
    load_read_keys(conn, UNIT_READS_SQL, unit_id)
}

fn load_unit_reads_bounded(
    conn: &rusqlite::Connection,
    unit_id: i64,
    max_bytes: Option<usize>,
) -> Result<Option<Vec<ReadKey>>> {
    load_read_keys_bounded(conn, UNIT_READS_SQL, unit_id, max_bytes)
}

/// The read keys one membership statement selects for its owner row.
fn load_read_keys(
    conn: &rusqlite::Connection,
    sql: &'static str,
    owner: i64,
) -> Result<Vec<ReadKey>> {
    load_read_keys_bounded(conn, sql, owner, None)
        .map(|keys| keys.expect("unbounded read-key load never truncates"))
}

fn load_read_keys_bounded(
    conn: &rusqlite::Connection,
    sql: &'static str,
    owner: i64,
    max_bytes: Option<usize>,
) -> Result<Option<Vec<ReadKey>>> {
    let mut statement = conn.prepare_cached(sql)?;
    let mut rows = statement.query(params![owner])?;
    let mut reads = ReadKeyBatch::default();
    while let Some(row) = rows.next()? {
        reads.push(row)?;
        if let Some(limit) = max_bytes
            && reads.materialized_bytes() > limit
        {
            return Ok(None);
        }
    }
    reads.finish_with(|keys, _| Ok(Some(keys)))
}

/// The read ids an evaluation recorded with the tree part each carries, in read
/// id order.
fn stored_selection_bases(
    conn: &rusqlite::Connection,
    evaluation_id: i64,
) -> rusqlite::Result<Vec<(i64, Option<JvmDependencyBasis>)>> {
    let mut reads = conn
        .prepare_cached(
            "SELECT read_id, basis_platform_override FROM policy_evaluation_reads
             WHERE evaluation_id = ?1 ORDER BY read_id",
        )?
        .query_map(params![evaluation_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Option<bool>>(1)?
                    .map(|platform_override| JvmDependencyBasis {
                        entries: Vec::new(),
                        platform_override,
                    }),
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut statement = conn.prepare_cached(
        "SELECT read_id, group_id, artifact_id, version, scope, declared_by
         FROM policy_evaluation_read_coordinates
         WHERE evaluation_id = ?1 ORDER BY read_id, ordinal",
    )?;
    let mut rows = statement.query(params![evaluation_id])?;
    while let Some(row) = rows.next()? {
        let read_id = row.get::<_, i64>(0)?;
        let entry = JvmDependencyBasisEntry {
            group_id: row.get(1)?,
            artifact_id: row.get(2)?,
            version: row.get(3)?,
            scope: row.get(4)?,
            declared_by: row.get(5)?,
        };
        reads
            .iter_mut()
            .find(|(id, _)| *id == read_id)
            .and_then(|(_, basis)| basis.as_mut())
            .expect("a coordinate row belongs to a read recorded with a tree part")
            .entries
            .push(entry);
    }
    Ok(reads)
}

/// The selection reads one evaluation recorded, each with its tree part.
fn load_selection_reads(
    conn: &rusqlite::Connection,
    evaluation_id: i64,
) -> Result<Vec<SelectionRead>> {
    let keys = load_read_keys(conn, EVALUATION_READS_SQL, evaluation_id)?;
    let mut bases = stored_selection_bases(conn, evaluation_id)?;
    let mut by_digest = HashMap::new();
    let mut statement = conn.prepare_cached(
        "SELECT keys.key_digest, membership.read_id FROM policy_evaluation_reads AS membership
         JOIN policy_read_keys AS keys ON keys.read_id = membership.read_id
         WHERE membership.evaluation_id = ?1",
    )?;
    let mut rows = statement.query(params![evaluation_id])?;
    while let Some(row) = rows.next()? {
        by_digest.insert(row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?);
    }
    keys.into_iter()
        .map(|key| {
            let digest = ReadKeyColumns::of(&key)?.key_digest;
            let read_id = by_digest
                .get(digest.as_slice())
                .expect("a loaded read key is a member of its evaluation");
            let basis = bases
                .iter_mut()
                .find(|(id, _)| id == read_id)
                .and_then(|(_, basis)| basis.take());
            Ok(SelectionRead { key, basis })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::content_identity::WorkspaceContentIdentity;
    use crate::analyzer::invalidation::{DerivedArtifactId, DerivedArtifactKind};
    use crate::analyzer::read_ledger::{
        CallSiteLocator, IndexFamily, LookupKind, LookupQuestion, read_set_digest,
    };
    use crate::analyzer::semantic::ids::StableDigest;
    // Every EXPLAIN QUERY PLAN pin below runs its assertions once against a
    // store with no planner statistics and once with the statistics captured
    // from real corpus stores, because production carries the latter (#3016).

    const POLICY_HASH: &str = "aa11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee";
    const CONFIGURATION: &str = "bb11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee";
    const MODELS: &str = "cc11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee";
    const EPOCH: &str = "dd11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee";
    const BLOB: &str = "1111111111111111111111111111111111111111";
    const SUBJECTS: &str = "ee11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee";
    const TREE: &str = "2222222222222222222222222222222222222222";
    const COMMIT: &str = "3333333333333333333333333333333333333333";
    const SNAPSHOT: [u8; 32] = [7; 32];

    /// One assertion policy's assert unit over `rel_path`.
    fn assert_file_key(rel_path: &str) -> PolicyUnitRowKey {
        PolicyUnitRowKey {
            policy_semantic_hash: POLICY_HASH.to_string(),
            family: "assertion".to_string(),
            partition: PolicyUnitPartitionRow::AssertFile {
                rel_path: rel_path.to_string(),
                blob: Oid::from_str(BLOB).unwrap(),
                language: Language::Java,
                subjects: SUBJECTS.to_string(),
            },
            configuration_fingerprint: CONFIGURATION.to_string(),
            active_model_set_hash: MODELS.to_string(),
            engine_epoch: EPOCH.to_string(),
        }
    }

    fn seed_key(rel_path: &str) -> PolicyUnitRowKey {
        PolicyUnitRowKey {
            policy_semantic_hash: POLICY_HASH.to_string(),
            family: "match".to_string(),
            partition: PolicyUnitPartitionRow::Seed {
                rel_path: rel_path.to_string(),
                blob: Oid::from_str(BLOB).unwrap(),
                language: Language::Java,
            },
            configuration_fingerprint: CONFIGURATION.to_string(),
            active_model_set_hash: MODELS.to_string(),
            engine_epoch: EPOCH.to_string(),
        }
    }

    /// One key of every shape the vocabulary has, so the row encoding is
    /// exercised where it is easiest to get wrong: in the columns one shape
    /// fills and another leaves empty.
    fn every_read_key_shape() -> Vec<ReadKey> {
        let digest = StableDigest::sha256(b"answer");
        let mut reads = super::super::read_keys::selected_receiver_proof_keys();
        reads.extend([
            ReadKey::lookup(
                LookupKind::ExternalSelection,
                LookupQuestion::ExternalSelection {
                    question_digest: *StableDigest::sha256(b"selection question").as_bytes(),
                },
                digest,
            ),
            ReadKey::lookup(
                LookupKind::RustCopyAbsence,
                LookupQuestion::RustCopyAbsence {
                    owning_unit: StableDigest::sha256(b"owner"),
                    target_unit: StableDigest::sha256(b"target"),
                    module_path: "crate::resource".into(),
                    target_identity_digest: StableDigest::sha256(b"Resource"),
                    census_version: 1,
                    config_digest: StableDigest::sha256(b"cfg"),
                    producer_digest: StableDigest::sha256(b"producer"),
                },
                digest,
            ),
            ReadKey::file(
                Language::Java,
                "src/Main.java",
                Oid::from_str(BLOB).unwrap(),
                brokk_bifrost_core::gitblob::ParseVariant::Empty,
            ),
            ReadKey::path_absent(Language::Java, "src/Missing.java"),
            ReadKey::index(IndexFamily::DefinitionExact, b"com.example.Main"),
            ReadKey::lookup(
                LookupKind::StructuralRoleNameInventory,
                LookupQuestion::StructuralRoleName {
                    language: Language::Java,
                    role: brokk_bifrost_core::analyzer::structural::kinds::Role::Callee,
                    name: "Main".into(),
                    keyword: true,
                    authority: StableDigest::sha256(b"structural selection"),
                },
                digest,
            ),
            ReadKey::lookup(
                LookupKind::StructuralNameInventory,
                LookupQuestion::StructuralName {
                    language: Language::Java,
                    name: "Main".into(),
                    authority: StableDigest::sha256(b"structural selection"),
                },
                digest,
            ),
            ReadKey::lookup(
                LookupKind::StructuralRecoveredInventory,
                LookupQuestion::StructuralRecovered {
                    language: Language::Java,
                    authority: StableDigest::sha256(b"structural selection"),
                },
                digest,
            ),
            ReadKey::lookup(
                LookupKind::ResolvedName,
                LookupQuestion::Name {
                    language: Some(Language::Java),
                    name: Box::from("com.example.Main"),
                },
                digest,
            ),
            ReadKey::lookup(
                LookupKind::ResolvedName,
                LookupQuestion::Name {
                    language: None,
                    name: Box::from("com.example.Main"),
                },
                digest,
            ),
            ReadKey::lookup(
                LookupKind::Definitions,
                LookupQuestion::Name {
                    language: Some(Language::Java),
                    name: Box::from("com.example.Main"),
                },
                digest,
            ),
            ReadKey::lookup(
                LookupKind::Definitions,
                LookupQuestion::Name {
                    language: None,
                    name: Box::from("com.example.Main"),
                },
                digest,
            ),
            ReadKey::lookup(
                LookupKind::IdentifierCandidates,
                LookupQuestion::Name {
                    language: Some(Language::Java),
                    name: Box::from("com.example.Main"),
                },
                digest,
            ),
            ReadKey::lookup(
                LookupKind::IdentifierCandidates,
                LookupQuestion::Name {
                    language: None,
                    name: Box::from("com.example.Main"),
                },
                digest,
            ),
            ReadKey::lookup(
                LookupKind::ShortNameCandidates,
                LookupQuestion::Name {
                    language: Some(Language::Java),
                    name: Box::from("com.example.Main"),
                },
                digest,
            ),
            ReadKey::lookup(
                LookupKind::ShortNameCandidates,
                LookupQuestion::Name {
                    language: None,
                    name: Box::from("com.example.Main"),
                },
                digest,
            ),
            ReadKey::lookup(
                LookupKind::DeclarationFacts,
                LookupQuestion::Declaration {
                    rel_path: Box::from("src/Main.java"),
                    fq_name: Box::from("com.example.Main#run"),
                    kind: brokk_bifrost_core::analyzer::model::CodeUnitType::Function,
                    signature: None,
                },
                digest,
            ),
            ReadKey::lookup(
                LookupKind::SignatureMetadata,
                LookupQuestion::Declaration {
                    rel_path: Box::from("src/Main.java"),
                    fq_name: Box::from("com.example.Main#run"),
                    kind: brokk_bifrost_core::analyzer::model::CodeUnitType::Function,
                    signature: Some("run(int)".to_owned()),
                },
                digest,
            ),
            ReadKey::lookup(
                LookupKind::Callers,
                LookupQuestion::Declaration {
                    rel_path: Box::from("src/Main.java"),
                    fq_name: Box::from("com.example.Main#run"),
                    kind: brokk_bifrost_core::analyzer::model::CodeUnitType::Function,
                    signature: None,
                },
                digest,
            ),
            ReadKey::lookup(
                LookupKind::Importers,
                LookupQuestion::File {
                    rel_path: Box::from("src/Main.java"),
                },
                digest,
            ),
            ReadKey::lookup(
                LookupKind::Dispatch,
                LookupQuestion::CallSite {
                    rel_path: Box::from("src/Main.java"),
                    procedure: StableDigest::sha256(b"artifact"),
                    site: CallSiteLocator { ordinal: 0 },
                },
                digest,
            ),
            ReadKey::lookup(
                LookupKind::ProcedureDispatch,
                LookupQuestion::CallSite {
                    rel_path: Box::from("src/Main.java"),
                    procedure: StableDigest::sha256(b"procedure"),
                    site: CallSiteLocator { ordinal: 0 },
                },
                digest,
            ),
            ReadKey::lookup(
                LookupKind::WorkspaceFact,
                LookupQuestion::WorkspaceFact {
                    family: WorkspaceFactFamily::JsTsUsageIndex,
                    language: Language::TypeScript,
                    subject: FactSubject::Whole,
                },
                digest,
            ),
            ReadKey::lookup(
                LookupKind::WorkspaceFact,
                LookupQuestion::WorkspaceFact {
                    family: WorkspaceFactFamily::FieldSlots,
                    language: Language::Python,
                    subject: FactSubject::Class {
                        class: StableDigest::sha256(b"class"),
                    },
                },
                digest,
            ),
            ReadKey::lookup(
                LookupKind::ProcedureSummary,
                LookupQuestion::Summary {
                    identity: StableDigest::sha256(b"summary"),
                },
                digest,
            ),
            ReadKey::artifact(
                DerivedArtifactId::new(
                    DerivedArtifactKind::SemanticArtifact,
                    StableDigest::sha256(b"ir"),
                ),
                Some("src/Main.java"),
            ),
            ReadKey::artifact(
                DerivedArtifactId::new(
                    DerivedArtifactKind::WorkspaceUsageGraph,
                    StableDigest::sha256(b"graph"),
                ),
                None,
            ),
            ReadKey::scope(
                [Language::Java, Language::Go],
                WorkspaceContentIdentity::from_digest(StableDigest::sha256(b"scope")),
            ),
            ReadKey::Models(StableDigest::sha256(b"models")),
            ReadKey::Policy {
                semantic_hash: StableDigest::sha256(b"policy"),
                source: StableDigest::sha256(b"source"),
            },
            ReadKey::Configuration(StableDigest::sha256(b"configuration")),
            ReadKey::Epoch(StableDigest::sha256(b"epoch")),
        ]);
        reads
    }

    fn unit_row(rel_path: &str, reads: Vec<ReadKey>) -> PolicyUnitRow {
        PolicyUnitRow {
            seed_parse_variant: Some(ParseVariant::Empty),
            key: seed_key(rel_path),
            product_kind: "rows".to_string(),
            peak_tracked_bytes: None,
            product: "{\"rows\":[]}".to_string(),
            product_read_bytes: 64,
            read_set_digest: *read_set_digest(&reads).digest().as_bytes(),
            reads,
            snapshots: vec![SNAPSHOT],
        }
    }

    #[test]
    #[hardwon("#21670: duplicate policy keys must each fit the returned-row byte budget")]
    fn policy_unit_duplicate_keys_charge_each_returned_copy() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let unit = unit_row("src/a.java", Vec::new());
        let key = unit.key.clone();
        store.publish_policy_units(vec![unit]).unwrap();
        let fits = |limit| {
            let (rows, truncated) = store
                .policy_units_for_keys_with_limits(std::slice::from_ref(&key), None, Some(limit))
                .unwrap();
            !truncated && rows[0].is_some()
        };
        let (mut low, mut high) = (0usize, 1usize);
        while !fits(high) {
            high = high.checked_mul(2).unwrap();
        }
        while low + 1 < high {
            let mid = low + (high - low) / 2;
            if fits(mid) {
                high = mid;
            } else {
                low = mid;
            }
        }
        assert!(!fits(high - 1));
        let twice = high.checked_mul(2).unwrap();
        for (limit, expected_second) in [
            (Some(high), false),
            (Some(twice - 1), false),
            (Some(twice), true),
            (None, true),
        ] {
            let (rows, truncated) = store
                .policy_units_for_keys_with_limits(&[key.clone(), key.clone()], None, limit)
                .unwrap();
            assert!(rows[0].is_some(), "limit={limit:?}");
            assert_eq!(rows[1].is_some(), expected_second, "limit={limit:?}");
            assert_eq!(truncated, !expected_second, "limit={limit:?}");
            if expected_second {
                assert_eq!(rows[0], rows[1]);
            }
        }
    }

    #[test]
    #[hardwon("#21670: policy products must be bounded before SQLite decodes JSONB")]
    fn policy_unit_product_read_bound_rejects_invalid_and_legacy_rows() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let mut unit = unit_row("lib.rs", Vec::new());
        unit.key.partition = PolicyUnitPartitionRow::Whole;
        unit.seed_parse_variant = None;
        let key = unit.key.clone();
        store.publish_policy_units(vec![unit.clone()]).unwrap();
        let update = |sql: &'static str| {
            store
                .conn
                .execute(move |conn| conn.execute_batch(sql))
                .unwrap();
        };
        update(
            "PRAGMA ignore_check_constraints=ON; UPDATE policy_units SET product=x'ff', product_read_bytes=NULL; PRAGMA ignore_check_constraints=OFF;",
        );
        let (rows, truncated) = store
            .policy_units_for_keys_with_limits(std::slice::from_ref(&key), None, None)
            .unwrap();
        assert!(rows[0].is_none() && !truncated);
        update(
            "PRAGMA ignore_check_constraints=ON; UPDATE policy_units SET product_read_bytes=100; PRAGMA ignore_check_constraints=OFF;",
        );
        let (rows, truncated) = store
            .policy_units_for_keys_with_limits(std::slice::from_ref(&key), None, Some(99))
            .unwrap();
        assert!(rows[0].is_none() && truncated);
        assert!(
            store
                .policy_units_for_keys(std::slice::from_ref(&key))
                .is_err()
        );
        assert!(store.conn.execute(|conn| conn.execute("UPDATE policy_units SET product_read_bytes='bad'", [])).is_err(), "STRICT must reject text");
        use rusqlite::types::ValueRef;
        for invalid in [
            ValueRef::Text(b"bad"),
            ValueRef::Real(1.0),
            ValueRef::Blob(b"x"),
            ValueRef::Integer(0),
            ValueRef::Integer(-1),
        ] {
            assert!(parse_product_read_bytes(invalid).unwrap_err().is_corrupt());
        }
        assert_eq!(parse_product_read_bytes(ValueRef::Null).unwrap(), None);
        assert_eq!(
            parse_product_read_bytes(ValueRef::Integer(1)).unwrap(),
            Some((1, 1))
        );
        for sql in [
            "PRAGMA ignore_check_constraints=ON; UPDATE policy_units SET product_read_bytes=0; PRAGMA ignore_check_constraints=OFF;",
            "PRAGMA ignore_check_constraints=ON; UPDATE policy_units SET product_read_bytes=-1; PRAGMA ignore_check_constraints=OFF;",
            "PRAGMA ignore_check_constraints=ON; UPDATE policy_units SET product=x'ffff', product_read_bytes=1; PRAGMA ignore_check_constraints=OFF;",
            r#"UPDATE policy_units SET product=jsonb('"abc"'), product_read_bytes=4;"#,
        ] {
            update(sql);
            assert!(
                store
                    .policy_units_for_keys(std::slice::from_ref(&key))
                    .unwrap_err()
                    .is_corrupt(),
                "{sql}"
            );
        }
        unit.product_read_bytes = 1;
        assert!(store.publish_policy_units(vec![unit]).is_err());
    }

    #[test]
    #[hardwon("#21670: compact JSON bounds must include SQLite JSONB headers")]
    fn policy_unit_product_bound_covers_real_jsonb_thresholds() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        for n in [0, 11, 12, 255, 256, 65535, 65536] {
            for text in ["a".repeat(n), r#"é\""#.repeat(n)] {
                let json = serde_json::to_string(&vec![text]).unwrap();
                let shape = CompactJsonShape {
                    utf8_bytes: json.len(),
                    containers: 1,
                };
                let bound = policy_unit_product_read_bytes(shape, &[], &[]).unwrap();
                let (blob_len, json_len): (usize, usize) = conn
                    .query_row(
                        "SELECT length(jsonb(?1)),length(CAST(json(jsonb(?1)) AS BLOB))",
                        [&json],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .unwrap();
                assert!(
                    blob_len <= bound && json_len <= bound,
                    "{n}: {blob_len}, {json_len}, {bound}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#15280: SQLite materialized unit payloads before checking replay peaks")]
    fn peak_limit_sql_does_not_materialize_refused_payloads() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            AnalyzerStore::open_persistent(&dir.path().join("policy-units.sqlite3")).unwrap();
        let mut unit = unit_row("lib.rs", Vec::new());
        unit.key.partition = PolicyUnitPartitionRow::Whole;
        unit.peak_tracked_bytes = Some(512);
        let key = unit.key.clone();
        store.publish_policy_units(vec![unit]).unwrap();
        store
            .conn
            .execute(|conn| {
                conn.execute_batch(
                    "PRAGMA ignore_check_constraints=ON;
                UPDATE policy_units SET product=x'ff';
                PRAGMA ignore_check_constraints=OFF;",
                )
            })
            .unwrap();

        let keys = [key];
        assert!(
            store
                .policy_units_for_keys_with_peak_limit(&keys, Some(511))
                .unwrap()[0]
                .is_none()
        );
        assert!(
            store
                .policy_units_for_keys_with_peak_limit(&keys, Some(512))
                .is_err(),
            "the same payload fails if SQLite tries to materialize it"
        );
        for sql in [
            "UPDATE policy_units SET peak_tracked_bytes=NULL",
            "UPDATE policy_units SET peak_tracked_bytes=-1",
        ] {
            store
                .conn
                .execute(move |conn| conn.execute_batch(sql))
                .unwrap();
            assert!(
                store
                    .policy_units_for_keys_with_peak_limit(&keys, Some(512))
                    .unwrap()[0]
                    .is_none()
            );
        }
    }

    #[test]
    #[hardwon(
        "481bc04d0739: macro keys violated persisted CHECKs and legacy keys corrupted products"
    )]
    fn macro_invocation_policy_keys_persist_and_legacy_products_recompute() {
        use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
        for decided in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("upgrade.sqlite3");
            let store = AnalyzerStore::open_persistent(&path).unwrap();
            let key = ReadKey::lookup(
                LookupKind::RustMacroInvocations,
                LookupQuestion::RustMacroInvocations {
                    unit_key: StableDigest::sha256(b"owner"),
                    module_path: "crate".into(),
                    macro_name: "unknown".into(),
                    decided,
                },
                StableDigest::sha256(b"answer"),
            );
            let mut unit = unit_row("src/lib.rs", vec![key]);
            unit.key.partition = PolicyUnitPartitionRow::Operand {
                question: StableDigest::sha256(b"macro inventory upgrade").to_string(),
            };
            unit.seed_parse_variant = None;
            unit.product_kind = "prefix".into();
            unit.product = "{\"operand\":[]}".into();
            store.publish_policy_units(vec![unit.clone()]).unwrap();
            assert_eq!(
                store
                    .policy_units_for_keys(std::slice::from_ref(&unit.key))
                    .unwrap(),
                vec![Some(unit.clone())]
            );
            // Recreate the previous codec, including its canonical hashes, then reopen
            // the persisted product with the new reader and rebuild it on the miss.
            let encode_legacy = |hash: &mut CanonicalHasher| {
                hash.value(b"lookup");
                hash.field("kind", b"rust_macro_invocations");
                hash.field("question", b"rust_macro_invocations");
                hash.field("unit_key", StableDigest::sha256(b"owner").as_bytes());
                hash.field("module_path", b"crate");
                hash.field("macro_name", b"unknown");
                hash.field("digest", StableDigest::sha256(b"answer").as_bytes());
            };
            let mut legacy_key =
                CanonicalHasher::new(crate::analyzer::read_ledger::READ_KEY_DOMAIN);
            encode_legacy(&mut legacy_key);
            let mut legacy_set = CanonicalHasher::new(b"bifrost-read-ledger:set:v1");
            legacy_set.value(&1_u64.to_be_bytes());
            encode_legacy(&mut legacy_set);
            drop(store);
            {
                let conn = rusqlite::Connection::open(&path).unwrap();
                conn.execute("UPDATE policy_read_keys SET site_ordinal=NULL,key_digest=?1 WHERE family='rust_macro_invocations'", [legacy_key.finish().as_slice()]).unwrap();
                conn.execute(
                    "UPDATE policy_units SET read_set_digest=?1",
                    [legacy_set.finish().as_slice()],
                )
                .unwrap();
            }
            let store = AnalyzerStore::open_persistent(&path).unwrap();
            assert_eq!(
                store
                    .policy_units_for_keys(std::slice::from_ref(&unit.key))
                    .unwrap(),
                vec![None]
            );
            store.publish_policy_units(vec![unit.clone()]).unwrap();
            assert_eq!(
                store
                    .policy_units_for_keys(std::slice::from_ref(&unit.key))
                    .unwrap(),
                vec![Some(unit)]
            );
        }
    }

    #[test]
    fn operand_questions_round_trip_without_a_seed_blob() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let mut keys = Vec::new();
        for question in ["selected calls", "different selected calls"] {
            let mut unit = unit_row("unused.rs", every_read_key_shape());
            unit.key.partition = PolicyUnitPartitionRow::Operand {
                question: StableDigest::sha256(question).to_string(),
            };
            unit.seed_parse_variant = None;
            unit.product_kind = "prefix".into();
            unit.product = "{\"operand\":[]}".into();
            keys.push(unit.key.clone());
            store.publish_policy_units(vec![unit]).unwrap();
        }
        let loaded = store.policy_units_for_keys(&keys).unwrap();
        assert_eq!(loaded.len(), 2);
        for (answer, expected) in loaded.into_iter().zip(keys) {
            let answer = answer.expect("a distinct operand question owns its unit");
            assert_eq!(answer.key, expected);
            assert_eq!(answer.product_kind, "prefix");
            assert!(answer.seed_parse_variant.is_none());
        }
    }

    /// An assert unit and a seed unit over the same file and blob are two
    /// units, because the assert unit's key carries the digest of the subject
    /// rows it asserted over and the seed unit's does not. Without that column
    /// one would overwrite the other and a run would answer an assertion with a
    /// query's rows.
    #[test]
    fn an_assert_file_unit_and_a_seed_unit_over_one_file_are_two_rows() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let reads = vec![ReadKey::Epoch(StableDigest::sha256(b"epoch"))];
        let seed = unit_row("src/Main.java", reads.clone());
        let asserted = PolicyUnitRow {
            seed_parse_variant: Some(ParseVariant::Empty),
            key: assert_file_key("src/Main.java"),
            product_kind: "assert_file".to_string(),
            peak_tracked_bytes: None,
            product: "{\"findings\":[]}".to_string(),
            product_read_bytes: 64,
            read_set_digest: *read_set_digest(&reads).digest().as_bytes(),
            reads,
            snapshots: vec![SNAPSHOT],
        };

        let written = store
            .publish_policy_units(vec![seed, asserted])
            .expect("both units publish");

        assert_eq!(written, 2);
        let answers = store
            .policy_units_for_keys(&[assert_file_key("src/Main.java")])
            .expect("the assert unit is looked up by its own key");
        let [Some(loaded)] = answers.as_slice() else {
            panic!("one key, one answer: {answers:#?}");
        };
        assert_eq!(loaded.product_kind, "assert_file");
        assert_eq!(loaded.key, assert_file_key("src/Main.java"));
    }

    /// An attestation adds snapshots only to the row it verified: the same
    /// key and read set, already attested on the snapshot it was verified
    /// from. A unit keeps its most recent attestations, and republishing a key
    /// starts its row over with only the snapshots the publication names.
    #[test]
    fn an_attestation_extends_only_the_row_it_verified_and_keeps_the_newest() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let reads = vec![ReadKey::Epoch(StableDigest::sha256(b"epoch"))];
        let unit = unit_row("src/Main.java", reads.clone());
        store.publish_policy_units(vec![unit.clone()]).unwrap();
        let attestation = |verified_on: [u8; 32], snapshots: Vec<[u8; 32]>| PolicyUnitAttestation {
            key: seed_key("src/Main.java"),
            read_set_digest: unit.read_set_digest,
            verified_on,
            snapshots,
        };
        let loaded_snapshots = || {
            let [loaded] = store
                .policy_units_for_keys(&[seed_key("src/Main.java")])
                .unwrap()
                .try_into()
                .expect("one key, one answer");
            let mut snapshots = loaded.expect("the unit is published").snapshots;
            snapshots.sort();
            snapshots
        };

        let attested = store
            .attest_policy_units(vec![
                attestation(SNAPSHOT, vec![[8; 32]]),
                attestation([9; 32], vec![[10; 32]]),
                PolicyUnitAttestation {
                    read_set_digest: [0; 32],
                    ..attestation(SNAPSHOT, vec![[11; 32]])
                },
            ])
            .unwrap();
        assert_eq!(
            attested, 1,
            "only the attestation verified on a held snapshot applies"
        );
        assert_eq!(loaded_snapshots(), vec![SNAPSHOT, [8; 32]]);

        let many = (20..20 + MAX_UNIT_SNAPSHOTS as u8)
            .map(|byte| [byte; 32])
            .collect::<Vec<_>>();
        store
            .attest_policy_units(vec![attestation([8; 32], many.clone())])
            .unwrap();
        let kept = loaded_snapshots();
        assert_eq!(kept.len(), MAX_UNIT_SNAPSHOTS, "{kept:?}");
        assert!(
            many.iter().all(|snapshot| kept.contains(snapshot)),
            "the newest attestations are kept: {kept:?}"
        );

        store.publish_policy_units(vec![unit]).unwrap();
        assert_eq!(loaded_snapshots(), vec![SNAPSHOT]);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10126: review found future vocabulary hid malformed known outer read envelopes"
    )]
    fn malformed_outer_read_envelopes_are_not_unsupported_evidence() {
        let file = ReadKey::file(
            Language::Python,
            "src/app.py",
            Oid::from_str(BLOB).unwrap(),
            ParseVariant::Empty,
        );
        for (read, changes) in [
            (
                ReadKey::index(IndexFamily::DefinitionExact, b"name"),
                "family='future_index', index_key=NULL",
            ),
            (
                ReadKey::artifact(
                    DerivedArtifactId::semantic_artifact(StableDigest::sha256(b"artifact")),
                    Some("src/app.py"),
                ),
                "family='future_artifact', subject=NULL",
            ),
            (
                file.clone(),
                "languages='Future.Language-v2+custom', rel_path=NULL",
            ),
            (
                file.clone(),
                "languages='Future.Language-v2+custom', blob_oid=NULL",
            ),
            (
                file,
                "languages='Future.Language-v2+custom', blob_oid='zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz'",
            ),
            (
                ReadKey::path_absent(Language::Python, "src/missing.py"),
                "languages='Future.Language-v2+custom', rel_path=NULL",
            ),
            (
                ReadKey::scope(
                    [Language::Java, Language::Python],
                    WorkspaceContentIdentity::from_digest(StableDigest::sha256(b"scope")),
                ),
                "languages='Future.Language-v2+custom', digest=NULL",
            ),
        ] {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let digest = read.canonical_digest();
            let unit = unit_row("src/Main.java", vec![read]);
            store.publish_policy_units(vec![unit.clone()]).unwrap();
            {
                let conn = store.conn.lock().unwrap();
                conn.execute_batch("PRAGMA ignore_check_constraints=ON")
                    .unwrap();
                conn.execute(
                    &format!("UPDATE policy_read_keys SET {changes} WHERE key_digest=?1"),
                    [digest.as_bytes().as_slice()],
                )
                .unwrap();
                conn.execute_batch("PRAGMA ignore_check_constraints=OFF")
                    .unwrap();
            }
            let error = store
                .policy_units_for_keys(std::slice::from_ref(&unit.key))
                .expect_err("a malformed known outer envelope is not a cache miss");
            assert!(!error.is_unsupported_read_key(), "{changes}: {error:?}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10126: an unsupported read hid later damaged read or snapshot evidence"
    )]
    fn unsupported_reads_do_not_hide_other_unit_corruption() {
        for unsupported_index in 0..2 {
            for corrupt_snapshot in [false, true] {
                let store = AnalyzerStore::open_ephemeral().unwrap();
                let unit = unit_row(
                    "src/Main.java",
                    vec![
                        ReadKey::Epoch(StableDigest::sha256(b"epoch")),
                        ReadKey::Models(StableDigest::sha256(b"models")),
                    ],
                );
                store.publish_policy_units(vec![unit.clone()]).unwrap();
                {
                    let conn = store.conn.lock().unwrap();
                    let ids = conn
                        .prepare("SELECT read_id FROM policy_unit_reads ORDER BY read_id")
                        .unwrap()
                        .query_map([], |row| row.get::<_, i64>(0))
                        .unwrap()
                        .collect::<rusqlite::Result<Vec<_>>>()
                        .unwrap();
                    conn.execute_batch("PRAGMA ignore_check_constraints=ON")
                        .unwrap();
                    conn.execute("UPDATE policy_read_keys SET kind='lookup', family='future_lookup' WHERE read_id=?1", [ids[unsupported_index]]).unwrap();
                    if corrupt_snapshot {
                        conn.execute(
                            "UPDATE policy_unit_snapshots SET content_identity=x'00'",
                            [],
                        )
                        .unwrap();
                    } else {
                        conn.execute(
                            "UPDATE policy_read_keys SET digest=NULL WHERE read_id=?1",
                            [ids[1 - unsupported_index]],
                        )
                        .unwrap();
                    }
                    conn.execute_batch("PRAGMA ignore_check_constraints=OFF")
                        .unwrap();
                }
                assert!(
                    store.policy_units_for_keys(&[unit.key]).is_err(),
                    "unsupported_index={unsupported_index}, corrupt_snapshot={corrupt_snapshot}"
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10126: review found malformed language scalars and scope lists became unsupported vocabulary"
    )]
    fn malformed_language_syntax_is_not_future_vocabulary() {
        for (kind, labels, unsupported) in [
            ("file", "python,java", false),
            ("file", "", false),
            ("file", " ", false),
            ("file", "Py", false),
            ("file", "python ", false),
            ("scope", "", false),
            ("scope", "Future.Language-v2+custom,,python", false),
            ("scope", "java,Future.Language-v2+custom,", false),
            ("scope", "python,Future.Language-v2+custom,java", false),
            ("scope", "java,java,Future.Language-v2+custom", false),
            (
                "scope",
                "Future.Language-v2+custom,Future.Language-v2+custom",
                false,
            ),
            ("scope", "java,Py,Future.Language-v2+custom", false),
            ("file", "Future.Language-v2+custom", true),
            ("file", "New language+v2", true),
            ("scope", "java,Future.Language-v2+custom,python", true),
        ] {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let read = if kind == "scope" {
                ReadKey::scope(
                    [Language::Java, Language::Python],
                    WorkspaceContentIdentity::from_digest(StableDigest::sha256(b"scope")),
                )
            } else {
                ReadKey::file(
                    Language::Python,
                    "src/app.py",
                    Oid::from_str(BLOB).unwrap(),
                    ParseVariant::Empty,
                )
            };
            let digest = read.canonical_digest();
            let affected = unit_row("src/Main.java", vec![read]);
            let mut unaffected = unit_row(
                "src/Other.java",
                vec![ReadKey::Epoch(StableDigest::sha256(b"other"))],
            );
            store
                .publish_policy_units(vec![affected.clone(), unaffected.clone()])
                .unwrap();
            store
                .conn
                .lock()
                .unwrap()
                .execute(
                    "UPDATE policy_read_keys SET languages=?1 WHERE key_digest=?2",
                    params![labels, digest.as_bytes().as_slice()],
                )
                .unwrap();
            let result = store.policy_units_for_keys(&[affected.key, unaffected.key.clone()]);
            if unsupported {
                unaffected.seed_parse_variant = None;
                assert_eq!(
                    result.unwrap(),
                    vec![None, Some(unaffected)],
                    "{kind}: {labels}"
                );
            } else {
                let error = result.expect_err("malformed language syntax is not a cache miss");
                assert!(
                    !error.is_unsupported_read_key(),
                    "{kind}: {labels}: {error:?}"
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10126: future read vocabulary made policy-unit loads fail instead of miss"
    )]
    fn unsupported_read_evidence_misses_only_its_policy_unit() {
        use crate::analyzer::semantic::derivation::{DerivationKindId, DerivationQuestion};
        for label in ["derivation:future_kind:v1", "derivation:unit_summary:v2"] {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let affected = unit_row(
                "src/Main.java",
                vec![
                    ReadKey::lookup(
                        LookupKind::Derivation(DerivationKindId("derivation:unit_summary:v1")),
                        LookupQuestion::Derivation(DerivationQuestion {
                            language: Some(Language::Rust),
                            subject: Some([7; 32]),
                            rel_path: None,
                            name: None,
                        }),
                        StableDigest::sha256(b"summary"),
                    ),
                    ReadKey::Epoch(StableDigest::sha256(b"epoch")),
                ],
            );
            let mut unaffected = unit_row(
                "src/Other.java",
                vec![ReadKey::Epoch(StableDigest::sha256(b"other"))],
            );
            store
                .publish_policy_units(vec![affected.clone(), unaffected.clone()])
                .unwrap();
            {
                let conn = store.conn.lock().unwrap();
                // A future format can use columns today's family forbids.
                conn.execute_batch("PRAGMA ignore_check_constraints=ON")
                    .unwrap();
                conn.execute(
                    "UPDATE policy_read_keys SET family=?1, languages='python,java', structural_role='callee', structural_keyword=1,
                     parse_variant_kind='digest', parse_variant_digest=?2, copy_owning_unit=?2,
                     workspace_fact_family='future_family' WHERE family='derivation:unit_summary:v1'",
                    params![label, [9_u8;32].as_slice()],
                ).unwrap();
                conn.execute_batch("PRAGMA ignore_check_constraints=OFF")
                    .unwrap();
            }
            unaffected.seed_parse_variant = None;
            let loaded = store
                .policy_units_for_keys(&[affected.key.clone(), unaffected.key.clone()])
                .expect("future read vocabulary is unavailable cache evidence, not a load error");
            assert_eq!(loaded, vec![None, Some(unaffected)], "{label}");
            // Unsupported vocabulary cannot conceal common row corruption.
            for (column, damaged) in [
                ("digest", rusqlite::types::Value::Null),
                ("digest", vec![0_u8; 31].into()),
                ("subject", vec![0_u8; 31].into()),
                ("key_digest", vec![0_u8; 31].into()),
            ] {
                let original = {
                    let conn = store.conn.lock().unwrap();
                    let original: Vec<u8> = conn
                        .query_row(
                            &format!("SELECT {column} FROM policy_read_keys WHERE family=?1"),
                            [label],
                            |row| row.get(0),
                        )
                        .unwrap();
                    conn.execute_batch("PRAGMA ignore_check_constraints=ON")
                        .unwrap();
                    conn.execute(
                        &format!("UPDATE policy_read_keys SET {column}=?1 WHERE family=?2"),
                        params![damaged, label],
                    )
                    .unwrap();
                    conn.execute_batch("PRAGMA ignore_check_constraints=OFF")
                        .unwrap();
                    original
                };
                let error = store
                    .policy_units_for_keys(std::slice::from_ref(&affected.key))
                    .unwrap_err();
                assert!(
                    !error.is_unsupported_read_key(),
                    "{label}: {column}: {error:?}"
                );
                let conn = store.conn.lock().unwrap();
                conn.execute_batch("PRAGMA ignore_check_constraints=ON")
                    .unwrap();
                conn.execute(
                    &format!("UPDATE policy_read_keys SET {column}=?1 WHERE family=?2"),
                    params![original, label],
                )
                .unwrap();
                conn.execute_batch("PRAGMA ignore_check_constraints=OFF")
                    .unwrap();
            }
        }
    }

    #[test]
    fn retired_rust_macro_inventory_misses_only_its_unit_after_reopen() {
        use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy-units.sqlite3");
        let store = AnalyzerStore::open_persistent(&path).unwrap();
        let question = LookupQuestion::Name {
            language: Some(Language::Rust),
            name: "Shape".into(),
        };
        let digest = StableDigest::sha256(b"answer");
        // Operand units survive a reopen without synthetic seed blobs.
        let operand = |name: &str, read| {
            let mut unit = unit_row("unused.rs", vec![read]);
            unit.key.partition = PolicyUnitPartitionRow::Operand {
                question: StableDigest::sha256(name).to_string(),
            };
            unit.seed_parse_variant = None;
            unit.product_kind = "prefix".into();
            unit.product = r#"{"operand":[]}"#.into();
            unit
        };
        let affected = operand(
            "implementations",
            ReadKey::lookup(
                LookupKind::RustUnresolvedTraitImplInventory,
                question.clone(),
                digest,
            ),
        );
        let sibling = operand("other", ReadKey::Epoch(StableDigest::sha256(b"other")));
        let keys = [affected.key.clone(), sibling.key.clone()];
        store
            .publish_policy_units(vec![affected.clone(), sibling.clone()])
            .unwrap();
        assert_eq!(
            store.policy_units_for_keys(&keys).unwrap(),
            vec![Some(affected.clone()), Some(sibling.clone())]
        );

        // Recreate the old label and both hashes. Otherwise interning the
        // recomputed read would find the old row under the new key's digest.
        let legacy = |hash: &mut CanonicalHasher| {
            hash.value(b"lookup");
            hash.field("kind", b"rust_macro_expansion_inventory");
            question.push_canonical(hash);
            hash.field("digest", digest.as_bytes());
        };
        let mut key = CanonicalHasher::new(crate::analyzer::read_ledger::READ_KEY_DOMAIN);
        legacy(&mut key);
        let mut set = CanonicalHasher::new(b"bifrost-read-ledger:set:v1");
        set.value(&1_u64.to_be_bytes());
        legacy(&mut set);
        store.conn.execute(move |conn| {
            assert_eq!(conn.execute(
                "UPDATE policy_read_keys SET family='rust_macro_expansion_inventory', key_digest=?1
                 WHERE family='rust_unresolved_trait_impl_inventory'",
                [key.finish().as_slice()],
            ).unwrap(), 1);
            assert_eq!(
                conn.execute(
                    "UPDATE policy_units SET read_set_digest=?1 WHERE read_set_digest=?2",
                    params![set.finish().as_slice(), affected.read_set_digest.as_slice()],
                )
                .unwrap(),
                1
            );
        });
        drop(store);
        let store = AnalyzerStore::open_persistent(&path).unwrap();
        assert_eq!(
            store.policy_units_for_keys(&keys).unwrap(),
            vec![None, Some(sibling.clone())]
        );
        store.publish_policy_units(vec![affected.clone()]).unwrap();
        assert_eq!(
            store.policy_units_for_keys(&keys).unwrap(),
            vec![Some(affected), Some(sibling)]
        );
    }

    #[test]
    fn selected_receiver_proof_future_family_is_a_policy_unit_miss() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store
            .publish_policy_units(vec![unit_row(
                "C.cs",
                super::super::read_keys::selected_receiver_proof_keys(),
            )])
            .unwrap();
        {
            let conn = store.conn.lock().unwrap();
            conn.execute_batch("PRAGMA ignore_check_constraints=ON; UPDATE policy_read_keys SET family='selected_receiver_proof:v2' WHERE selected_receiver_question IS NOT NULL; PRAGMA ignore_check_constraints=OFF;").unwrap();
        }
        assert_eq!(
            store.policy_units_for_keys(&[seed_key("C.cs")]).unwrap(),
            vec![None]
        );
        for column in [
            "selected_application_digest",
            "selected_receiver_digest",
            "selected_transfer_rule_digest",
            "selected_reference_digest",
        ] {
            {
                let conn = store.conn.lock().unwrap();
                conn.execute_batch(&format!(
                    "PRAGMA ignore_check_constraints=ON; UPDATE policy_read_keys SET {column}=zeroblob(31) WHERE selected_receiver_question IS NOT NULL; PRAGMA ignore_check_constraints=OFF;"
                )).unwrap();
            }
            let error = store
                .policy_units_for_keys(&[seed_key("C.cs")])
                .unwrap_err();
            assert!(!error.is_unsupported_read_key(), "{column}: {error}");
            {
                let conn = store.conn.lock().unwrap();
                conn.execute_batch(&format!(
                    "PRAGMA ignore_check_constraints=ON; UPDATE policy_read_keys SET {column}=zeroblob(32) WHERE selected_receiver_question IS NOT NULL; PRAGMA ignore_check_constraints=OFF;"
                )).unwrap();
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10879: Drop receipts violated blob constraints and rolled back policy publication"
    )]
    fn a_published_unit_round_trips_with_every_read_key_shape() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let mut reads = every_read_key_shape();
        reads.extend(super::super::read_keys::rust_drop_receipt_keys());
        reads.push(ReadKey::lookup(
            LookupKind::WorkspaceFact,
            LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::SelectedLanguageFileInventory,
                language: Language::JavaScript,
                subject: FactSubject::Whole,
            },
            StableDigest::sha256(b"selected JS inventory"),
        ));
        reads.extend(
            super::super::read_keys::workspace_fact_subjects()
                .into_iter()
                .map(|subject| {
                    ReadKey::lookup(
                        LookupKind::WorkspaceFact,
                        LookupQuestion::WorkspaceFact {
                            family: WorkspaceFactFamily::FieldSlots,
                            language: Language::Python,
                            subject,
                        },
                        StableDigest::sha256(b"answer"),
                    )
                }),
        );
        reads.push(ReadKey::lookup(
            LookupKind::WorkspaceFact,
            LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::CSharpCompilationMembershipCompleteness,
                language: Language::CSharp,
                subject: FactSubject::Whole,
            },
            StableDigest::sha256(b"membership"),
        ));
        // Retired #21879 facts remain decodable in pre-existing policy units.
        reads.push(ReadKey::lookup(
            LookupKind::WorkspaceFact,
            LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::RubySingletonMemberMutation,
                language: Language::Ruby,
                subject: FactSubject::NamedMember {
                    owner: "Marshal".into(),
                    member: "load".into(),
                },
            },
            StableDigest::sha256(b"old ruby singleton answer"),
        ));
        reads.sort();
        reads.dedup();
        store
            .publish_policy_units(vec![unit_row("src/Main.java", reads.clone())])
            .unwrap();

        let [loaded] = store
            .policy_units_for_keys(&[seed_key("src/Main.java")])
            .unwrap()
            .try_into()
            .expect("one key, one answer");
        let mut loaded = loaded.expect("the published unit is found by its key");
        loaded.reads.sort();
        let mut expected = reads;
        expected.sort();
        assert_eq!(loaded.reads, expected);
        assert_eq!(loaded.key, seed_key("src/Main.java"));
        assert_eq!(loaded.product, "{\"rows\":[]}");
        let conn = store.conn.lock().unwrap();
        let unit_id = conn
            .query_row("SELECT unit_id FROM policy_units", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap();
        let role_id = conn.query_row("SELECT read_id FROM policy_read_keys WHERE family='structural_role_name_inventory'", [], |row| row.get::<_, i64>(0)).unwrap();
        let other_id = conn
            .query_row(
                "SELECT read_id FROM policy_read_keys WHERE family='structural_name_inventory'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap();
        for (sql, read_id) in [
            (
                "UPDATE policy_read_keys SET structural_role=NULL WHERE read_id=?1",
                role_id,
            ),
            (
                "UPDATE policy_read_keys SET structural_keyword=NULL WHERE read_id=?1",
                role_id,
            ),
            (
                "UPDATE policy_read_keys SET structural_role='bogus' WHERE read_id=?1",
                role_id,
            ),
            (
                "UPDATE policy_read_keys SET structural_keyword=2 WHERE read_id=?1",
                role_id,
            ),
            (
                "UPDATE policy_read_keys SET structural_role='callee' WHERE read_id=?1",
                other_id,
            ),
            (
                "UPDATE policy_read_keys SET structural_keyword=1 WHERE read_id=?1",
                other_id,
            ),
        ] {
            conn.execute_batch("SAVEPOINT malformed_role_read").unwrap();
            if conn.execute(sql, [read_id]).is_ok() {
                assert!(
                    load_unit_reads(&conn, unit_id).unwrap_err().is_corrupt(),
                    "{sql}"
                );
            }
            conn.execute_batch("ROLLBACK TO malformed_role_read; RELEASE malformed_role_read")
                .unwrap();
        }
        let text_name_group = ReadKey::lookup(
            LookupKind::WorkspaceFact,
            LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::FieldSlots,
                language: Language::Python,
                subject: FactSubject::name_group_member(
                    vec!["pkg.A".into(), "pkg.B".into()],
                    "method".into(),
                ),
            },
            StableDigest::sha256(b"answer"),
        );
        let text_columns = ReadKeyColumns::of(&text_name_group).unwrap();
        let text_error = conn
            .execute(
                "INSERT INTO policy_read_keys(
                    key_digest,kind,family,languages,rel_path,name,index_key,blob_oid,subject,
                    start_byte,end_byte,digest,site_ordinal,decl_kind,decl_signature,
                    workspace_fact_family,fact_member,fact_names
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
                params![
                    [0u8; 32].as_slice(),
                    text_columns.kind,
                    text_columns.family,
                    text_columns.languages,
                    text_columns.rel_path,
                    text_columns.name,
                    text_columns.index_key,
                    text_columns.blob_oid,
                    text_columns.subject,
                    text_columns.start_byte,
                    text_columns.end_byte,
                    text_columns.digest,
                    text_columns.site_ordinal,
                    text_columns.decl_kind,
                    text_columns.decl_signature,
                    text_columns.workspace_fact_family,
                    text_columns.fact_member,
                    text_columns.fact_names,
                ],
            )
            .expect_err("the STRICT BLOB column rejects TEXT fact_names");
        assert!(
            text_error
                .to_string()
                .contains("cannot store TEXT value in BLOB column"),
            "{text_error}"
        );
        conn.execute("UPDATE policy_read_keys SET workspace_fact_family = 'unregistered' WHERE family = 'workspace_fact'", []).unwrap();
        let unit_id = conn
            .query_row("SELECT unit_id FROM policy_units", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap();
        // A future workspace-fact family is unsupported vocabulary, distinct
        // from the malformed known structural-role rows checked above.
        assert!(
            load_unit_reads(&conn, unit_id)
                .unwrap_err()
                .is_unsupported_read_key()
        );
    }

    #[test]
    #[hardwon("#5113: policy replay mixed traversal and resident census in one persisted total")]
    fn policy_budget_replay_numbers_are_sql_readable_jsonb() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let accounting = crate::analyzer::semantic::SemanticBudgetReplay {
            cumulative: crate::analyzer::semantic::SemanticWork {
                events: 21,
                ..Default::default()
            },
            performed: crate::analyzer::semantic::SemanticWork {
                events: 15,
                ..Default::default()
            },
            root_work_peak: crate::analyzer::semantic::SemanticWork {
                events: 8,
                ..Default::default()
            },
            retained: crate::analyzer::semantic::SemanticWork {
                events: 6,
                ..Default::default()
            },
            resident_peak: crate::analyzer::semantic::SemanticWork {
                events: 9,
                ..Default::default()
            },
        };
        let mut unit = unit_row("src/Main.java", vec![]);
        unit.product = serde_json::json!({"semantic": accounting}).to_string();
        unit.product_read_bytes = unit.product.len() * 2 + 64;
        store.publish_policy_units(vec![unit]).unwrap();
        let conn = store.conn.lock().expect("store mutex");
        let observed: (String, i64, i64, i64, i64) = conn.query_row(
            "SELECT typeof(product), json_extract(product, '$.semantic.cumulative.events'), json_extract(product, '$.semantic.root_work_peak.events'), json_extract(product, '$.semantic.retained.events'), json_extract(product, '$.semantic.resident_peak.events') FROM policy_units", [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        ).unwrap();
        assert_eq!(observed, ("blob".into(), 21, 8, 6, 9));
    }

    #[test]
    fn a_unit_published_twice_keeps_one_row_and_the_second_product() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store
            .publish_policy_units(vec![unit_row("src/Main.java", vec![])])
            .unwrap();
        let mut second = unit_row("src/Main.java", vec![]);
        second.product = "{\"rows\":[1]}".to_string();
        store.publish_policy_units(vec![second]).unwrap();

        let conn = store.conn.lock().expect("store mutex");
        let rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM policy_units", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 1, "one key names one unit");
        let product: String = conn
            .query_row("SELECT json(product) FROM policy_units", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(product, "{\"rows\":[1]}");
    }

    #[test]
    fn a_read_key_row_that_lost_a_column_is_a_load_error() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store
            .publish_policy_units(vec![unit_row(
                "src/Main.java",
                vec![ReadKey::index(
                    IndexFamily::DefinitionExact,
                    b"com.example.Main",
                )],
            )])
            .unwrap();
        {
            let conn = store.conn.lock().expect("store mutex");
            conn.execute(
                "UPDATE policy_read_keys SET index_key = ?1",
                params![b"com.example.Other".as_slice()],
            )
            .unwrap();
        }

        let error = store
            .policy_units_for_keys(&[seed_key("src/Main.java")])
            .expect_err("a key that no longer rebuilds to its identity is an error");
        assert!(error.to_string().contains("did not rebuild"), "{error}");
    }

    #[test]
    fn hint_changes_invalidate_cut_rows_and_preserve_uncut_rows() {
        let temp = tempfile::tempdir().unwrap();
        let store = AnalyzerStore::open_persistent(&temp.path().join("policy-cache.db")).unwrap();
        let key = evaluation_key();
        let publish = |cut_hint_digest, policy_id| {
            store.publish_policy_evaluation(
                brokk_bifrost_core::analyzer::reuse_verdict::admit(
                    brokk_bifrost_core::analyzer::reuse_verdict::CapBinding::Unbound,
                    PolicyEvaluationRow {
                        cut_hint_digest,
                        evidence: None,
                        evidence_complete: None,
                        key: key.clone(),
                        resolved_commit: COMMIT.to_string(),
                        policy_set_digest: POLICY_HASH.to_string(),
                        unreliable_detail: None,
                        aggregate_unreliable: false,
                        base_content_identity: SNAPSHOT,
                        policies: vec![policy_result(policy_id, &["finding"])],
                        unqualified_policy_ids: Vec::new(),
                        selection_reads: Vec::new(),
                        selection_view: SelectionView::Worktree,
                    },
                    brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
                    brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
                    brokk_bifrost_core::analyzer::reuse_verdict::SelectionEvidence::NotApplicable,
                ).unwrap()
            ).unwrap();
        };
        let original = [1; 32];
        let suppression_edit = [2; 32];
        let baseline_edit = [3; 32];
        publish(Some(original), "test.cut");
        assert!(
            store
                .policy_evaluation_for_key(&key, &original)
                .unwrap()
                .is_some()
        );
        for changed in [suppression_edit, baseline_edit] {
            assert!(
                store
                    .policy_evaluation_for_key(&key, &changed)
                    .unwrap()
                    .is_none()
            );
        }
        // An uncut publication must also remove the older, differently guarded
        // child's answer rather than dropping its guard from the parent alone.
        publish(None, "test.uncut");
        for changed in [original, suppression_edit, baseline_edit] {
            let loaded = store
                .policy_evaluation_for_key(&key, &changed)
                .unwrap()
                .unwrap();
            assert_eq!(
                loaded
                    .policies
                    .iter()
                    .map(|policy| policy.policy_id.as_str())
                    .collect::<Vec<_>>(),
                ["test.uncut"]
            );
        }
        publish(Some(suppression_edit), "test.new-cut");
        assert!(
            store
                .policy_evaluation_for_key(&key, &original)
                .unwrap()
                .is_none()
        );
        let loaded = store
            .policy_evaluation_for_key(&key, &suppression_edit)
            .unwrap()
            .unwrap();
        assert_eq!(loaded.policies.len(), 1);
        assert_eq!(loaded.policies[0].policy_id, "test.new-cut");
    }

    fn evaluation_key() -> PolicyEvaluationRowKey {
        PolicyEvaluationRowKey {
            base_tree_oid: TREE.to_string(),
            options_digest: CONFIGURATION.to_string(),
            configuration_fingerprint: CONFIGURATION.to_string(),
            active_model_set_hash: MODELS.to_string(),
            engine_epoch: EPOCH.to_string(),
        }
    }

    fn finding_id(seed: &str) -> [u8; 32] {
        *StableDigest::sha256(seed.as_bytes()).as_bytes()
    }

    fn policy_result(policy_id: &str, findings: &[&str]) -> PolicyEvaluationPolicyRow {
        PolicyEvaluationPolicyRow {
            evidence: None,
            policy_id: policy_id.to_string(),
            source_hash: POLICY_HASH.to_string(),
            semantic_hash: POLICY_HASH.to_string(),
            completion: "complete".to_string(),
            completion_detail: "\"complete\"".to_string(),
            qualified: true,
            qualification_detail: String::new(),
            diagnostics: Vec::new(),
            identities: findings.iter().map(|seed| finding_id(seed)).collect(),
            units: Vec::new(),
        }
    }

    use brokk_bifrost_test_macros::hardwon;

    #[hardwon("#2586: a complete empty policy is distinct from missing evidence")]
    #[test]
    fn a_complete_empty_policy_is_distinct_from_missing_evidence() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("policy-cache.db");
        let store = AnalyzerStore::open_persistent(&path).unwrap();
        let key = evaluation_key();
        store
            .publish_policy_evaluation(
                brokk_bifrost_core::analyzer::reuse_verdict::admit(
                    brokk_bifrost_core::analyzer::reuse_verdict::CapBinding::Unbound,
                    PolicyEvaluationRow {
                        cut_hint_digest: None,
                        evidence: None,
                        evidence_complete: None,
                        key: key.clone(),
                        resolved_commit: COMMIT.to_string(),
                        policy_set_digest: POLICY_HASH.to_string(),
                        unreliable_detail: None,
                        aggregate_unreliable: false,
                        base_content_identity: SNAPSHOT,
                        policies: vec![policy_result("test.clean", &[])],
                        unqualified_policy_ids: Vec::new(),
                        selection_reads: Vec::new(),
                        selection_view: SelectionView::Worktree,
                    },
                    brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
                    brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
                    brokk_bifrost_core::analyzer::reuse_verdict::SelectionEvidence::NotApplicable,
                )
                .unwrap(),
            )
            .unwrap();
        drop(store);

        let store = AnalyzerStore::open_persistent(&path).unwrap();
        let loaded = store
            .policy_evaluation_for_key(&key, &[0; 32])
            .unwrap()
            .expect("the shared evaluation exists");
        assert_eq!(loaded.evidence, None);
        assert_eq!(loaded.evidence_complete, None);
        assert_eq!(loaded.policies[0].evidence, None);
        assert_eq!(loaded.policies.len(), 1);
        assert_eq!(loaded.policies[0].policy_id, "test.clean");
        assert_eq!(loaded.policies[0].completion, "complete");
        assert!(loaded.policies[0].qualified);
        assert!(loaded.policies[0].identities.is_empty());

        for different_question in [
            PolicyEvaluationRowKey {
                base_tree_oid: "other-tree".to_string(),
                ..key.clone()
            },
            PolicyEvaluationRowKey {
                options_digest: "other-options-and-limits".to_string(),
                ..key.clone()
            },
            PolicyEvaluationRowKey {
                configuration_fingerprint: "other-configuration".to_string(),
                ..key.clone()
            },
            PolicyEvaluationRowKey {
                active_model_set_hash: "other-models".to_string(),
                ..key.clone()
            },
            PolicyEvaluationRowKey {
                engine_epoch: "other-epoch".to_string(),
                ..key.clone()
            },
        ] {
            assert!(
                store
                    .policy_evaluation_for_key(&different_question, &[0; 32])
                    .unwrap()
                    .is_none(),
                "a complete empty answer must not cross shared input keys: {different_question:?}"
            );
        }
    }

    #[test]
    fn an_evaluation_whose_unit_is_missing_still_records_its_identities() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let key = evaluation_key();
        store
            .publish_policy_evaluation(
                brokk_bifrost_core::analyzer::reuse_verdict::admit(
                    brokk_bifrost_core::analyzer::reuse_verdict::CapBinding::Unbound,
                    PolicyEvaluationRow {
                        cut_hint_digest: None,
                        evidence: None,
                        evidence_complete: None,
                        key: key.clone(),
                        resolved_commit: COMMIT.to_string(),
                        policy_set_digest: POLICY_HASH.to_string(),
                        unreliable_detail: None,
                        aggregate_unreliable: false,
                        base_content_identity: SNAPSHOT,
                        policies: vec![PolicyEvaluationPolicyRow {
                            evidence: None,
                            units: vec![seed_key("src/Gone.java")],
                            ..policy_result("test.policy", &["only"])
                        }],
                        unqualified_policy_ids: Vec::new(),
                        selection_reads: Vec::new(),
                        selection_view: SelectionView::Worktree,
                    },
                    brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
                    brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
                    brokk_bifrost_core::analyzer::reuse_verdict::SelectionEvidence::NotApplicable,
                )
                .unwrap(),
            )
            .unwrap();

        let loaded = store
            .policy_evaluation_for_key(&key, &[0; 32])
            .unwrap()
            .expect("an evaluation is its identities, not its units");
        assert_eq!(loaded.policies[0].identities, vec![finding_id("only")]);
        let conn = store.conn.lock().expect("store mutex");
        let memberships: i64 = conn
            .query_row("SELECT COUNT(*) FROM policy_evaluation_units", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(
            memberships, 0,
            "a unit that left the cache leaves no membership behind"
        );
    }

    #[hardwon("#2586: an evaluation replaces only republished policy evidence")]
    #[test]
    fn an_evaluation_replaces_only_republished_policy_evidence() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let key = evaluation_key();
        let (first, second) = ("first", "second");
        let high = PolicyReplayEvidence {
            effective_grant: r#"{"limit":100}"#.to_string(),
            census_files: 3,
            census_bytes: 300,
        };
        let low = PolicyReplayEvidence {
            effective_grant: r#"{"limit":10}"#.to_string(),
            census_files: 2,
            census_bytes: 200,
        };
        let mut first_policy = policy_result("test.policy", &[first]);
        first_policy.evidence = Some(high.clone());
        let mut retained_policy = policy_result("test.other", &["other"]);
        retained_policy.evidence = Some(high.clone());
        store
            .publish_policy_evaluation(
                brokk_bifrost_core::analyzer::reuse_verdict::admit(
                    brokk_bifrost_core::analyzer::reuse_verdict::CapBinding::Unbound,
                    PolicyEvaluationRow {
                        cut_hint_digest: None,
                        evidence: Some(high.clone()),
                        evidence_complete: Some(true),
                        key: key.clone(),
                        resolved_commit: COMMIT.to_string(),
                        policy_set_digest: POLICY_HASH.to_string(),
                        unreliable_detail: None,
                        aggregate_unreliable: false,
                        base_content_identity: SNAPSHOT,
                        policies: vec![first_policy, retained_policy],
                        unqualified_policy_ids: Vec::new(),
                        selection_reads: Vec::new(),
                        selection_view: SelectionView::Worktree,
                    },
                    brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
                    brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
                    brokk_bifrost_core::analyzer::reuse_verdict::SelectionEvidence::NotApplicable,
                )
                .unwrap(),
            )
            .unwrap();
        let mut replacement = policy_result("test.policy", &[second]);
        replacement.evidence = Some(low.clone());
        store
            .publish_policy_evaluation(
                brokk_bifrost_core::analyzer::reuse_verdict::admit(
                    brokk_bifrost_core::analyzer::reuse_verdict::CapBinding::Unbound,
                    PolicyEvaluationRow {
                        cut_hint_digest: None,
                        evidence: Some(low.clone()),
                        evidence_complete: Some(false),
                        key: key.clone(),
                        resolved_commit: COMMIT.to_string(),
                        policy_set_digest: POLICY_HASH.to_string(),
                        unreliable_detail: None,
                        aggregate_unreliable: false,
                        base_content_identity: SNAPSHOT,
                        policies: vec![replacement],
                        unqualified_policy_ids: Vec::new(),
                        selection_reads: Vec::new(),
                        selection_view: SelectionView::Worktree,
                    },
                    brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
                    brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
                    brokk_bifrost_core::analyzer::reuse_verdict::SelectionEvidence::NotApplicable,
                )
                .unwrap(),
            )
            .unwrap();
        let loaded = store
            .policy_evaluation_for_key(&key, &[0; 32])
            .unwrap()
            .expect("the evaluation is found by its key");
        assert_eq!(
            loaded
                .policies
                .iter()
                .map(|policy| policy.policy_id.as_str())
                .collect::<Vec<_>>(),
            vec!["test.other", "test.policy"],
            "updating one child leaves the other policy's evidence intact"
        );
        assert_eq!(loaded.policies[0].identities, vec![finding_id("other")]);
        assert_eq!(loaded.policies[1].identities, vec![finding_id("second")]);
        assert_eq!(loaded.evidence, Some(low.clone()));
        assert_eq!(loaded.evidence_complete, Some(false));
        assert_eq!(loaded.policies[0].evidence, Some(high));
        assert_eq!(loaded.policies[1].evidence, Some(low));
        let conn = store.conn.lock().expect("store mutex");
        let rows: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM policy_evaluation_identities",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(rows, 2);
    }

    // An aggregate's selection reads describe every policy row under it, so a
    // publication under different reads must not keep rows another discovery
    // produced, and a read key that an evaluation names survives collection.
    #[test]
    fn an_evaluation_keeps_policy_rows_only_under_the_reads_it_recorded() {
        use brokk_bifrost_core::analyzer::reuse_verdict::{
            CapBinding, ReuseVerdict, SelectionEvidence, admit,
        };
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let key = evaluation_key();
        let read = |byte: u8| {
            ReadKey::lookup(
                LookupKind::WorkspaceFact,
                LookupQuestion::WorkspaceFact {
                    family: WorkspaceFactFamily::GoBuildSelection,
                    language: Language::Go,
                    subject: FactSubject::Named {
                        name: "profile".into(),
                    },
                },
                StableDigest::from_array([byte; 32]),
            )
        };
        let publish = |policy: &str, reads: Vec<ReadKey>| {
            store
                .publish_policy_evaluation(
                    admit(
                        CapBinding::Unbound,
                        PolicyEvaluationRow {
                            cut_hint_digest: None,
                            evidence: None,
                            evidence_complete: None,
                            key: key.clone(),
                            resolved_commit: COMMIT.to_string(),
                            policy_set_digest: POLICY_HASH.to_string(),
                            unreliable_detail: None,
                            aggregate_unreliable: false,
                            base_content_identity: SNAPSHOT,
                            policies: vec![policy_result(policy, &[policy])],
                            unqualified_policy_ids: Vec::new(),
                            selection_reads: reads.into_iter().map(SelectionRead::keyed).collect(),
                            selection_view: SelectionView::Worktree,
                        },
                        ReuseVerdict::Content,
                        ReuseVerdict::Content,
                        SelectionEvidence::Complete,
                    )
                    .unwrap(),
                )
                .unwrap();
            let loaded = store
                .policy_evaluation_for_key(&key, &[0; 32])
                .unwrap()
                .unwrap();
            (
                loaded
                    .policies
                    .into_iter()
                    .map(|policy| policy.policy_id)
                    .collect::<Vec<_>>(),
                loaded
                    .selection_reads
                    .into_iter()
                    .map(|read| read.key)
                    .collect::<Vec<_>>(),
            )
        };
        let interned = || -> i64 {
            store
                .conn
                .lock()
                .expect("store mutex")
                .query_row("SELECT COUNT(*) FROM policy_read_keys", [], |row| {
                    row.get(0)
                })
                .unwrap()
        };
        // Policies published under the same reads accumulate.
        assert_eq!(publish("test.a", vec![read(1)]).1, vec![read(1)]);
        assert_eq!(
            publish("test.b", vec![read(1)]),
            (
                vec!["test.a".to_string(), "test.b".to_string()],
                vec![read(1)]
            )
        );
        assert_eq!(interned(), 1);
        // A discovery that answered differently replaces them all.
        assert_eq!(
            publish("test.c", vec![read(2)]),
            (vec!["test.c".to_string()], vec![read(2)])
        );
        assert_eq!(interned(), 1, "the superseded read key is collected");
    }

    /// A live worktree's answer for a tree must not replace the answer an
    /// export of that tree gave, because replay admits the export's reads by
    /// provenance (#11607).
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11607: the head's own publication for a tree overwrote the export row the next edited run would reuse"
    )]
    fn a_worktree_row_does_not_replace_an_export_row() {
        use brokk_bifrost_core::analyzer::reuse_verdict::{
            CapBinding, ReuseVerdict, SelectionEvidence, admit,
        };
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let key = evaluation_key();
        let publish = |policy: &str, view: SelectionView| {
            let written = store
                .publish_policy_evaluation(
                    admit(
                        CapBinding::Unbound,
                        PolicyEvaluationRow {
                            cut_hint_digest: None,
                            evidence: None,
                            evidence_complete: None,
                            key: key.clone(),
                            resolved_commit: COMMIT.to_string(),
                            policy_set_digest: POLICY_HASH.to_string(),
                            unreliable_detail: None,
                            aggregate_unreliable: false,
                            base_content_identity: SNAPSHOT,
                            policies: vec![policy_result(policy, &[policy])],
                            unqualified_policy_ids: Vec::new(),
                            selection_reads: Vec::new(),
                            selection_view: view,
                        },
                        ReuseVerdict::Content,
                        ReuseVerdict::Content,
                        SelectionEvidence::Complete,
                    )
                    .unwrap(),
                )
                .unwrap();
            let loaded = store
                .policy_evaluation_for_key(&key, &[0; 32])
                .unwrap()
                .unwrap();
            (
                written,
                loaded.selection_view,
                loaded
                    .policies
                    .into_iter()
                    .map(|policy| policy.policy_id)
                    .collect::<Vec<_>>(),
            )
        };
        let export = SelectionView::Export {
            tree_oid: TREE.into(),
        };
        assert_eq!(
            publish("test.a", export.clone()),
            (true, export.clone(), vec!["test.a".to_string()])
        );
        assert_eq!(
            publish("test.b", SelectionView::Worktree),
            (false, export.clone(), vec!["test.a".to_string()])
        );
        // An export evaluation does replace a worktree one.
        let other = SelectionView::Export {
            tree_oid: COMMIT.into(),
        };
        assert_eq!(
            publish("test.c", other.clone()),
            (true, other, vec!["test.c".to_string()])
        );
    }

    #[test]
    fn an_assert_partition_carrying_query_rows_is_refused() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let reads = vec![ReadKey::Epoch(StableDigest::sha256(b"epoch"))];
        let mismatched = PolicyUnitRow {
            seed_parse_variant: Some(ParseVariant::Empty),
            key: assert_file_key("src/Main.java"),
            product_kind: "rows".to_string(),
            peak_tracked_bytes: None,
            product: "{\"rows\":[]}".to_string(),
            product_read_bytes: 64,
            read_set_digest: *read_set_digest(&reads).digest().as_bytes(),
            reads,
            snapshots: vec![SNAPSHOT],
        };

        store
            .publish_policy_units(vec![mismatched])
            .expect_err("a file's findings are an assert's product, not a query's");
    }

    #[test]
    #[hardwon(
        "#14590: policy-unit prefetch bound 13 SQL variables per unit and failed above ~2,520 units"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#14590: lower SQLITE_LIMIT_LENGTH on the pooled reader to exercise multi-batch chunking"
    )]
    fn policy_units_for_keys_loads_more_than_three_thousand_units_and_chunks_by_sqlite_length_limit()
     {
        use rusqlite::StatementStatus;

        const PUBLISHED_UNITS: usize = 3_100;
        const MISSING_UNITS: usize = 100;
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let reads = vec![ReadKey::Epoch(StableDigest::sha256(b"epoch"))];
        let mut units = Vec::with_capacity(PUBLISHED_UNITS + 2);
        for index in 0..PUBLISHED_UNITS {
            let mut unit = unit_row(&format!("src/unit_{index:04}.java"), reads.clone());
            unit.product = format!(r#"{{"rows":[{index}]}}"#);
            units.push(unit);
        }
        // Include a path with quotes, backslashes, and non-ASCII UTF-8 plus a
        // non-Seed Operand partition to pin JSON escaping and all partition columns.
        let mut special_path = unit_row("src/dir/\"quote\"\\caf\u{00e9}.java", reads.clone());
        special_path.product = r#"{"rows":["special"]}"#.to_string();
        special_path.snapshots = (1..=MAX_UNIT_SNAPSHOTS as u8 + 2)
            .map(|byte| [byte; 32])
            .collect();
        let expected_special_snapshots: Vec<[u8; 32]> = (3..=MAX_UNIT_SNAPSHOTS as u8 + 2)
            .rev()
            .map(|byte| [byte; 32])
            .collect();
        units.push(special_path.clone());

        let mut operand_unit = unit_row("unused.java", reads.clone());
        operand_unit.key.partition = PolicyUnitPartitionRow::Operand {
            question: StableDigest::sha256("operand-question").to_string(),
        };
        operand_unit.seed_parse_variant = None;
        operand_unit.product_kind = "prefix".to_string();
        operand_unit.product = r#"{"rows":["operand"]}"#.to_string();
        units.push(operand_unit.clone());

        assert_eq!(
            store.publish_policy_units(units.clone()).unwrap(),
            units.len()
        );

        // Interleave published, duplicate, special-char, operand, and missing keys
        // in non-sorted order so completeness, dedup, and caller order are verified.
        let mut requested = Vec::with_capacity(units.len() + MISSING_UNITS + 1);
        requested.push(special_path.key.clone());
        requested.push(operand_unit.key.clone());
        for index in (0..PUBLISHED_UNITS).rev() {
            requested.push(units[index].key.clone());
            if index < MISSING_UNITS {
                requested.push(seed_key(&format!("src/missing_{index:04}.java")));
            }
        }
        // Duplicate of an already-requested published key must return Some too.
        requested.push(special_path.key.clone());
        assert!(requested.len() > 3_000);

        let verify = |loaded: Vec<Option<PolicyUnitRow>>, phase: &str| {
            assert_eq!(loaded.len(), requested.len(), "{phase}");
            let mut present_count = 0;
            let mut missing_count = 0;
            for (expected_key, actual) in requested.iter().zip(loaded) {
                match &expected_key.partition {
                    PolicyUnitPartitionRow::Operand { .. } => {
                        let row = actual.unwrap_or_else(|| panic!("{phase}: operand unit missing"));
                        assert_eq!(row.key, *expected_key, "{phase}");
                        assert_eq!(row.product, operand_unit.product, "{phase}");
                        assert_eq!(row.reads, reads, "{phase}");
                        assert_eq!(row.snapshots, vec![SNAPSHOT], "{phase}");
                        present_count += 1;
                    }
                    PolicyUnitPartitionRow::Seed { rel_path, .. }
                        if rel_path == "src/dir/\"quote\"\\caf\u{00e9}.java" =>
                    {
                        let row =
                            actual.unwrap_or_else(|| panic!("{phase}: special-path unit missing"));
                        assert_eq!(row.key, *expected_key, "{phase}");
                        assert_eq!(row.product, special_path.product, "{phase}");
                        assert_eq!(row.reads, reads, "{phase}");
                        assert_eq!(row.snapshots, expected_special_snapshots, "{phase}");
                        present_count += 1;
                    }
                    PolicyUnitPartitionRow::Seed { rel_path, .. } => {
                        if let Some(index_str) = rel_path
                            .strip_prefix("src/unit_")
                            .and_then(|rest| rest.strip_suffix(".java"))
                        {
                            let index: usize = index_str.parse().unwrap();
                            let row = actual.unwrap_or_else(|| {
                                panic!("{phase}: published key {rel_path} was missing")
                            });
                            assert_eq!(row.key, *expected_key, "{phase}: {rel_path}");
                            assert_eq!(row.product, format!(r#"{{"rows":[{index}]}}"#), "{phase}");
                            assert_eq!(row.reads, reads, "{phase}: {rel_path}");
                            assert_eq!(row.snapshots, vec![SNAPSHOT], "{phase}: {rel_path}");
                            present_count += 1;
                        } else {
                            assert!(
                                actual.is_none(),
                                "{phase}: unpublished key {rel_path} unexpectedly loaded"
                            );
                            missing_count += 1;
                        }
                    }
                    other => panic!("{phase}: unexpected partition {other:?}"),
                }
            }
            assert_eq!(present_count, units.len() + 1, "{phase}");
            assert_eq!(missing_count, MISSING_UNITS, "{phase}");
        };

        // 1. Default connection limits through public API: >3,000 keys (>39,000 old SQL variables).
        let loaded = store
            .policy_units_for_keys(&requested)
            .expect("3,200+ policy unit keys must load without SQL variable overflow");
        verify(loaded, "default limit");

        // 2. Tight SQLITE_LIMIT_LENGTH on the actual reader connection: forces
        //    multi-batch byte chunking on BOTH POLICY_UNIT_BATCH_SQL and
        //    POLICY_UNIT_SNAPSHOTS_SQL and proves both execute > 1 batch.
        let conn = store.read_conn().expect("checkout reader");
        let previous_limit = conn
            .set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, 4096)
            .expect("lower SQLITE_LIMIT_LENGTH on reader");
        let batch_runs_before = conn
            .prepare_cached(POLICY_UNIT_BATCH_SQL)
            .unwrap()
            .get_status(StatementStatus::Run);
        let snapshot_runs_before = conn
            .prepare_cached(POLICY_UNIT_SNAPSHOTS_SQL)
            .unwrap()
            .get_status(StatementStatus::Run);
        let (chunked, truncated) = policy_units_for_keys_on(&conn, &requested, None, None)
            .expect("chunked lookup under lowered SQLITE_LIMIT_LENGTH must succeed");
        assert!(!truncated);
        let batch_runs_after = conn
            .prepare_cached(POLICY_UNIT_BATCH_SQL)
            .unwrap()
            .get_status(StatementStatus::Run);
        let snapshot_runs_after = conn
            .prepare_cached(POLICY_UNIT_SNAPSHOTS_SQL)
            .unwrap()
            .get_status(StatementStatus::Run);
        conn.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, previous_limit)
            .expect("restore SQLITE_LIMIT_LENGTH on reader");
        let batch_runs = batch_runs_after - batch_runs_before;
        let snapshot_runs = snapshot_runs_after - snapshot_runs_before;
        assert!(
            batch_runs > 1,
            "lowered SQLITE_LIMIT_LENGTH must split POLICY_UNIT_BATCH_SQL across batches: runs={batch_runs}"
        );
        assert!(
            snapshot_runs > 1,
            "lowered SQLITE_LIMIT_LENGTH must split POLICY_UNIT_SNAPSHOTS_SQL across batches: runs={snapshot_runs}"
        );
        verify(chunked, "lowered SQLITE_LIMIT_LENGTH on reader");

        // 3. Tight max_batch_bytes stops before materializing excess units
        //    and signals truncation so callers fall back to read-through.
        let (bounded, truncated) = store
            .policy_units_for_keys_with_limits(&requested, None, Some(8 * 1024))
            .expect("bounded batch lookup");
        assert!(
            truncated,
            "tight batch byte limit must truncate large prefetch"
        );
        let loaded_count = bounded.iter().filter(|row| row.is_some()).count();
        assert!(
            loaded_count > 0 && loaded_count < units.len(),
            "expected partial prefix admission, got {loaded_count} of {}",
            units.len()
        );
        // A tiny single-row cap refuses even one JSONB blob in SQL without materializing.
        let (none_fit, truncated_tiny) = store
            .policy_units_for_keys_with_limits(&requested, None, Some(1))
            .expect("tiny batch lookup");
        assert!(truncated_tiny, "1-byte batch cap must signal truncation");
        assert!(
            none_fit.iter().all(Option::is_none),
            "1-byte batch cap must materialize zero units"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#15280: inspect UNIT_READS_SQL VM steps on the pooled reader to prove mid-receipt cutoff"
    )]
    fn bounded_unit_lookup_stops_mid_receipt_when_reads_exceed_limit() {
        use rusqlite::StatementStatus;

        let store = AnalyzerStore::open_ephemeral().expect("open ephemeral store");
        let reads = (0..200)
            .map(|i| {
                ReadKey::path_absent(
                    Language::Java,
                    format!("src/very/long/package/path/MissingFile{i:04}.java"),
                )
            })
            .collect::<Vec<_>>();
        let mut row = unit_row("src/heavy_receipt.java", reads);
        row.product = "{}".to_owned();
        let key = row.key.clone();
        assert_eq!(store.publish_policy_units(vec![row]).expect("publish"), 1);

        let conn = store.read_conn().expect("read conn");
        let steps_before_bounded = conn
            .prepare_cached(UNIT_READS_SQL)
            .unwrap()
            .get_status(StatementStatus::VmStep);
        let (bounded, truncated) =
            policy_units_for_keys_on(&conn, std::slice::from_ref(&key), None, Some(4 * 1024))
                .expect("bounded receipt lookup");
        let steps_after_bounded = conn
            .prepare_cached(UNIT_READS_SQL)
            .unwrap()
            .get_status(StatementStatus::VmStep);
        assert!(truncated, "oversized receipt must report truncation");
        assert!(
            bounded[0].is_none(),
            "oversized receipt must not be admitted under tight byte limit"
        );

        let (unbounded, truncated_unbounded) =
            policy_units_for_keys_on(&conn, std::slice::from_ref(&key), None, None)
                .expect("unbounded receipt lookup");
        let steps_after_unbounded = conn
            .prepare_cached(UNIT_READS_SQL)
            .unwrap()
            .get_status(StatementStatus::VmStep);
        assert!(!truncated_unbounded);
        assert_eq!(unbounded[0].as_ref().expect("unit").reads.len(), 200);

        let bounded_steps = steps_after_bounded - steps_before_bounded;
        let unbounded_steps = steps_after_unbounded - steps_after_bounded;
        assert!(
            bounded_steps < unbounded_steps / 2,
            "bounded lookup must stop mid-receipt (bounded_steps={bounded_steps}, unbounded_steps={unbounded_steps})"
        );
    }
}
