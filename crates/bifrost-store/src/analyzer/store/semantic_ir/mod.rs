//! A blob's lowered semantic IR, stored as rows.
//!
//! A language adapter that lowers at parse time hands the lowered procedures
//! to [`PreparedSemanticIr::prepare`]; the blob writer inserts them with
//! [`insert_semantic_ir_tx`] in the blob's own transaction. A reader looks up
//! the head with [`AnalyzerStore::semantic_ir_publication`] and rebuilds the
//! procedures with [`AnalyzerStore::read_semantic_ir`]. The rows depend only
//! on the blob's bytes and the producer epoch, so they are unit-local facts
//! in the derivation contract's sense. Nothing here is specific to one
//! language; the schema and its conventions are described in migration
//! `0165-semantic-ir-rows.sql`.

mod codes;
mod decode;
use brokk_bifrost_semantic::analyzer::semantic::SemanticIrVersionCurrent;
#[doc(hidden)]
pub use decode::GuardedProcedure;
mod encode;
#[cfg(test)]
mod measure;
mod references;
mod stored;
#[cfg(test)]
pub(crate) mod tests;

use rusqlite::{OptionalExtension, ToSql, TransactionBehavior, params};

use super::{AnalyzerStore, Result, StoreError};
use crate::CancellationToken;
use crate::analyzer::semantic::partial_flow::fixpoint::{
    PartialFlowOutcome, ProcedurePartialFlows,
};
use crate::analyzer::semantic::service::SemanticAdapterIdentity;
use crate::analyzer::semantic::{
    ContentIdentity, GoPredeclaredBuiltin, LengthDelimitedDigest, ProcedureId,
    ProcedureSemanticsParts, SemanticArtifact, SemanticBudgetExceeded, SemanticIrVersion,
    StableDigest,
};
use crate::analyzer::semantic::{
    FOOTPRINT_COVERAGE_CONTRACT_VERSION, FootprintClass, FootprintDisposition, FootprintExclusion,
    FootprintRefusal, SemanticGapSubject,
};
use codes::RowCode;
use stored::{Place, StoredIr};

/// The semantic IR rows lever (#11570): the row encoding's own version, folded
/// into the producer epoch, one change name per line in
/// `levers/semantic-ir-rows.tokens`. Add a line when the encoder or decoder
/// changes what a row means, and when the partial-flow derivation changes: the
/// port table, the kill rules, or the fixpoint. Partial-flow rows are published
/// under the same head as the IR rows, so this is their only version.
fn semantic_ir_rows_version() -> &'static str {
    brokk_bifrost_core::lever_label!("semantic-ir-rows", "semantic-ir-rows.tokens")
}

pub use brokk_bifrost_store_api::semantic_ir::SemanticIrLoweringOutcome;

/// The head values and encoded child rows of one blob, ready to insert.
#[derive(Debug, PartialEq)]
#[doc(hidden)]
pub struct PreparedSemanticIr {
    producer_epoch: String,
    content: ContentIdentity,
    source_bytes: usize,
    construction_peak: Option<u64>,
    outcome: i64,
    detail: Option<String>,
    budget: Option<SemanticBudgetExceeded>,
    procedure_count: usize,
    exceeded_partial_flow_procedures: Option<String>,
    /// JSON array of builtin names, stored as JSONB.
    go_predeclared_builtins: String,
    decode_census: Option<decode::DecodeCensus>,
    stored: StoredIr,
    candidate_stored: StoredIr,
    /// One (procedure, record) pair per guarded candidate row.
    candidates: Vec<(u32, crate::analyzer::semantic::CandidateRecord)>,
    /// Rows and estimated payload bytes per logical table.
    #[cfg(any(test, feature = "test-support"))]
    census: Vec<(&'static str, usize, usize)>,
}

/// Base rows and interning state retained until the validated artifact's flows exist.
pub(super) struct StagedSemanticIr {
    rows: encode::StagedRows,
    bounds: Option<Vec<decode::PartBound>>,
    content: ContentIdentity,
    procedure_count: usize,
    candidate_stored: StoredIr,
    candidates: Vec<(u32, crate::analyzer::semantic::CandidateRecord)>,
    #[cfg(any(test, feature = "test-support"))]
    candidate_census: Vec<(&'static str, usize, usize)>,
}

impl StagedSemanticIr {
    pub(super) fn finish(
        self,
        artifact: &SemanticArtifact,
        flows: &[ProcedurePartialFlows],
        fixed_limit_exceeded: &[u32],
        producer_epoch: &str,
        source_bytes: usize,
    ) -> PreparedSemanticIr {
        assert!(!producer_epoch.is_empty());
        assert_eq!(
            artifact.key().revision().content(),
            self.content,
            "artifact content changed"
        );
        assert_eq!(artifact.slot_count(), self.procedure_count);
        let exceeded_partial_flow_procedures =
            exceeded_partial_flow_summary(Some(flows), fixed_limit_exceeded, self.procedure_count);
        let (rows, base) = self.rows.finish(artifact, flows);
        #[cfg(any(test, feature = "test-support"))]
        let census = {
            let mut census = row_census(&rows);
            census.extend(self.candidate_census);
            census
        };
        let stored = stored::store_compacted(&rows, base);
        let builtins = builtin_names(artifact.go_predeclared_builtin_assumptions());
        let decode_census = decode::DecodeCensus::new(
            &rows,
            &stored,
            self.bounds,
            &builtins,
            exceeded_partial_flow_procedures.as_deref(),
        );
        PreparedSemanticIr {
            decode_census,
            producer_epoch: producer_epoch.to_owned(),
            content: self.content,
            source_bytes,
            construction_peak: Some(artifact.construction_peak()),
            outcome: codes::OutcomeTag::Complete.code(),
            detail: None,
            budget: None,
            procedure_count: self.procedure_count,
            exceeded_partial_flow_procedures,
            go_predeclared_builtins: builtins,
            stored,
            candidate_stored: self.candidate_stored,
            candidates: self.candidates,
            #[cfg(any(test, feature = "test-support"))]
            census,
        }
    }
}

fn exceeded_partial_flow_summary(
    flows: Option<&[ProcedurePartialFlows]>,
    fixed_limit_exceeded: &[u32],
    procedure_count: usize,
) -> Option<String> {
    assert!(
        fixed_limit_exceeded
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    if let Some(flows) = flows {
        assert_eq!(
            flows.len(),
            procedure_count,
            "partial flows align with encoded procedures"
        );
        for &index in fixed_limit_exceeded {
            assert!((index as usize) < procedure_count);
            assert_eq!(
                flows[index as usize].outcome,
                PartialFlowOutcome::ExceededBudget
            );
        }
    } else {
        assert!(fixed_limit_exceeded.is_empty());
    }
    (!fixed_limit_exceeded.is_empty())
        .then(|| serde_json::to_string(fixed_limit_exceeded).expect("indices serialize"))
}

fn builtin_names<'a>(builtins: impl IntoIterator<Item = &'a GoPredeclaredBuiltin>) -> String {
    let mut names = builtins
        .into_iter()
        .map(|builtin| builtin.name())
        .collect::<Vec<_>>();
    names.sort_unstable();
    names.dedup();
    serde_json::to_string(&names).expect("builtin names serialize")
}

#[cfg(any(test, feature = "test-support"))]
fn row_census(rows: &encode::EncodedRows) -> Vec<(&'static str, usize, usize)> {
    Table::ALL
        .iter()
        .map(|table| {
            (
                table.spec().name,
                rows.rows(*table),
                rows.table_payload_bytes(*table),
            )
        })
        .collect()
}

#[cfg(any(test, feature = "test-support"))]
fn candidate_census(
    rows: &encode::EncodedRows,
    candidates: &[(u32, crate::analyzer::semantic::CandidateRecord)],
) -> Vec<(&'static str, usize, usize)> {
    let mut census = Table::ALL
        .iter()
        .filter_map(|table| {
            let count = rows.rows(*table);
            (count > 0).then(|| {
                (
                    table.candidate_spec().name,
                    count,
                    rows.table_payload_bytes(*table),
                )
            })
        })
        .collect::<Vec<_>>();
    if !candidates.is_empty() {
        census.push((
            "candidate_macro_semantic_ir_candidates",
            candidates.len(),
            std::mem::size_of_val(candidates),
        ));
    }
    census
}

impl PreparedSemanticIr {
    /// Encode base rows while the mutable parts are still available.
    /// Poll during row traversal, compaction and key ownership. An individual
    /// sort or footprint-presence scan completes before cancellation is observed.
    pub(super) fn stage(
        parts: &[ProcedureSemanticsParts],
        content: ContentIdentity,
        cancellation: &CancellationToken,
    ) -> Option<StagedSemanticIr> {
        if cancellation.is_cancelled() {
            return None;
        }
        let (candidate_rows, candidates) = encode::stage_candidates(parts, content, cancellation)?;
        if cancellation.is_cancelled() {
            return None;
        }
        #[cfg(any(test, feature = "test-support"))]
        let candidate_census = candidate_census(&candidate_rows, &candidates);
        if cancellation.is_cancelled() {
            return None;
        }
        let candidate_stored =
            stored::store_cancellable(&candidate_rows, &[Place::Body], Some(cancellation))?;
        drop(candidate_rows);
        if cancellation.is_cancelled() {
            return None;
        }
        let rows = encode::stage_rows(parts, content, cancellation)?;
        if cancellation.is_cancelled() {
            return None;
        }
        let mut bounds = Vec::with_capacity(parts.len());
        for part in parts {
            if cancellation.is_cancelled() {
                return None;
            }
            bounds.push(decode::PartBound::new(part));
        }
        Some(StagedSemanticIr {
            bounds: bounds.into_iter().collect(),
            rows,
            content,
            procedure_count: parts.len(),
            candidate_stored,
            candidates,
            #[cfg(any(test, feature = "test-support"))]
            candidate_census,
        })
    }

    /// `partial_flows` holds one entry per procedure of a complete outcome.
    /// Its rows are encoded in the same pass as the IR, because the flows name
    /// locators and texts that the IR's own interning assigns. Guarded
    /// candidate-macro alternates store their IR only; a query that selects one
    /// solves its partial flows (#10379).
    #[doc(hidden)]
    pub fn prepare(
        outcome: SemanticIrLoweringOutcome,
        partial_flows: Option<&[ProcedurePartialFlows]>,
        producer_epoch: &str,
        content: ContentIdentity,
        source_bytes: usize,
        construction_peak: Option<u64>,
    ) -> Self {
        Self::prepare_with_fixed(
            outcome,
            partial_flows,
            &[],
            producer_epoch,
            content,
            source_bytes,
            construction_peak,
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn prepare_with_exceeded_partial_flows(
        outcome: SemanticIrLoweringOutcome,
        partial_flows: Option<&[ProcedurePartialFlows]>,
        fixed_limit_exceeded: &[u32],
        producer_epoch: &str,
        content: ContentIdentity,
        source_bytes: usize,
        construction_peak: Option<u64>,
    ) -> Self {
        Self::prepare_with_fixed(
            outcome,
            partial_flows,
            fixed_limit_exceeded,
            producer_epoch,
            content,
            source_bytes,
            construction_peak,
        )
    }

    fn prepare_with_fixed(
        outcome: SemanticIrLoweringOutcome,
        partial_flows: Option<&[ProcedurePartialFlows]>,
        fixed_limit_exceeded: &[u32],
        producer_epoch: &str,
        content: ContentIdentity,
        source_bytes: usize,
        construction_peak: Option<u64>,
    ) -> Self {
        assert!(!producer_epoch.is_empty());
        assert!(
            partial_flows.is_none()
                || matches!(outcome, SemanticIrLoweringOutcome::Complete { .. }),
            "partial flows accompany a complete outcome only"
        );
        let code = codes::OutcomeTag::of(&outcome).code();
        let mut detail = None;
        let mut budget = None;
        let mut procedure_count = 0;
        let mut go_predeclared_builtins = "[]".to_owned();
        let mut exceeded_partial_flow_procedures = None;
        let mut decode_census = Some(decode::DecodeCensus::default());
        let mut stored = StoredIr::default();
        let mut candidate_stored = StoredIr::default();
        let mut candidates = Vec::new();
        #[cfg(any(test, feature = "test-support"))]
        let mut census = Vec::new();
        match outcome {
            SemanticIrLoweringOutcome::Complete { mut parts } => {
                for procedure in &mut parts {
                    refuse_contradictory_footprint_rows(procedure);
                    validate_footprint_coverage(procedure, || false);
                }
                procedure_count = parts.len();
                exceeded_partial_flow_procedures = exceeded_partial_flow_summary(
                    partial_flows,
                    fixed_limit_exceeded,
                    procedure_count,
                );
                let (candidate_rows, candidate_records) =
                    encode::encode_candidates(&parts, content);
                candidates = candidate_records;
                let encoded = encode::encode(&parts, partial_flows, content);
                go_predeclared_builtins = encoded.go_predeclared_builtins;
                #[cfg(any(test, feature = "test-support"))]
                {
                    census = row_census(&encoded.rows);
                    census.extend(candidate_census(&candidate_rows, &candidates));
                }
                stored = stored::store(&encoded.rows, &Place::PER_PROCEDURE);
                decode_census = decode::DecodeCensus::new(
                    &encoded.rows,
                    &stored,
                    parts.iter().map(decode::PartBound::new).collect(),
                    &go_predeclared_builtins,
                    exceeded_partial_flow_procedures.as_deref(),
                );
                candidate_stored = stored::store(&candidate_rows, &[Place::Body]);
            }
            SemanticIrLoweringOutcome::ExceededBudget(exceeded) => budget = Some(exceeded),
            SemanticIrLoweringOutcome::Unsupported(capability) => {
                detail = Some(capability.label().to_owned());
            }
            SemanticIrLoweringOutcome::Incomplete { label } => detail = Some(label.to_owned()),
            SemanticIrLoweringOutcome::Error(message) => detail = Some(message),
        }
        Self {
            producer_epoch: producer_epoch.to_owned(),
            content,
            source_bytes,
            construction_peak,
            outcome: code,
            detail,
            budget,
            procedure_count,
            exceeded_partial_flow_procedures,
            go_predeclared_builtins,
            stored,
            decode_census,
            candidate_stored,
            candidates,
            #[cfg(any(test, feature = "test-support"))]
            census,
        }
    }

    /// The producer epoch the rows were prepared under.
    pub(crate) fn producer_epoch(&self) -> &str {
        &self.producer_epoch
    }

    /// The head row, every procedure row, and the candidate publication,
    /// procedure and candidate rows when the blob has guarded alternates.
    #[doc(hidden)]
    pub fn logical_rows(&self) -> usize {
        1 + self.stored.row_count()
            + if self.candidate_stored.is_empty() {
                0
            } else {
                1 + self.candidate_stored.row_count() + self.candidates.len()
            }
    }

    /// An estimate: 4 bytes per integer cell plus the bytes of every text
    /// and blob cell, over the head and the child rows.
    #[doc(hidden)]
    pub fn payload_bytes(&self) -> usize {
        let head = 5 * 8
            + self.producer_epoch.len()
            + self.content.as_bytes().len()
            + self.detail.as_ref().map_or(0, String::len)
            + self.go_predeclared_builtins.len()
            + self
                .exceeded_partial_flow_procedures
                .as_ref()
                .map_or(0, String::len);
        head + self.stored.payload_bytes()
            + self.candidate_stored.payload_bytes()
            + self.candidates.len()
                * std::mem::size_of::<(u32, crate::analyzer::semantic::CandidateRecord)>()
    }

    /// Rows and estimated payload bytes per logical table, before they are
    /// grouped into the stored procedure rows.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn table_census(&self) -> Vec<(&'static str, usize, usize)> {
        self.census.clone()
    }
}

/// A class assertion cannot prove source exhaustiveness here, but it must
/// agree with the corresponding IR row family before its witness is stored.
fn has_contradictory_footprint_rows(procedure: &ProcedureSemanticsParts) -> bool {
    let present = crate::analyzer::semantic::present_footprint_classes(procedure);
    let coverage = &procedure.footprint_coverage;
    FootprintClass::ALL.into_iter().any(|class| {
        let index = (class.code() - 1) as usize;
        if !matches!(
            class,
            FootprintClass::MemoryWrite
                | FootprintClass::MemoryRead
                | FootprintClass::PublicationEscape
                | FootprintClass::StaticGlobal
                | FootprintClass::Capture
                | FootprintClass::NestedCall
                | FootprintClass::CallTarget
                | FootprintClass::NormalExit
                | FootprintClass::ExceptionalExit
                | FootprintClass::DeferredExecution
        ) {
            return false;
        }
        match coverage.classes[index] {
            // Represented means every encountered instance was handled; a class
            // with no instances satisfies that claim.
            FootprintDisposition::Represented => false,
            FootprintDisposition::Excluded(FootprintExclusion::NoInstance) => {
                present.contains(&class)
            }
            FootprintDisposition::Excluded(_) | FootprintDisposition::Refused(_) => false,
        }
    })
}

fn refuse_contradictory_footprint_rows(procedure: &mut ProcedureSemanticsParts) {
    if has_contradictory_footprint_rows(procedure) {
        procedure.footprint_coverage.boundary = Err(FootprintRefusal::ContradictoryOwnership);
    }
}

fn validate_footprint_coverage(
    procedure: &ProcedureSemanticsParts,
    mut should_stop: impl FnMut() -> bool,
) -> bool {
    if should_stop() {
        return false;
    }
    let coverage = &procedure.footprint_coverage;
    assert_eq!(
        coverage.contract_version,
        FOOTPRINT_COVERAGE_CONTRACT_VERSION
    );
    for obligation in &coverage.call_target_obligations {
        if should_stop() {
            return false;
        }
        let call = procedure.call_sites.get(obligation.call.index());
        let gap = procedure.gaps.get(obligation.gap.index());
        assert_eq!(call.map(|call| call.id), Some(obligation.call));
        assert_eq!(gap.map(|gap| gap.id), Some(obligation.gap));
        let gap = gap.expect("footprint obligation gap exists");
        assert_eq!(gap.subject, SemanticGapSubject::CallSite(obligation.call));
        assert_eq!(gap.impacts, obligation.impacts);
        // A call-target gap remains an obligation whether its class is
        // represented or refused; contradictions refuse the boundary.
    }
    true
}

/// Insert one blob's head as `building`, its procedure rows, then seal the
/// head `complete`. Returns false when cancelled; the caller rolls back.
#[doc(hidden)]
pub fn insert_semantic_ir_tx(
    tx: &rusqlite::Transaction<'_>,
    blob_id: i64,
    lang: &str,
    prepared: &PreparedSemanticIr,
    cancellation: &CancellationToken,
) -> Result<bool> {
    if cancellation.is_cancelled() {
        return Ok(false);
    }
    let budget = prepared.budget;
    if prepared.outcome == 0 && prepared.construction_peak.is_none() {
        return Err(StoreError::new(
            "complete semantic IR publication has no construction peak",
        ));
    }
    tx.prepare_cached(
        "INSERT INTO semantic_ir_publications(
           blob_id, lang, producer_epoch, content_digest, source_bytes, outcome, detail,
           budget_dimension, budget_limit, budget_attempted, procedure_count, logical_rows,
           payload_bytes, publication_state, go_predeclared_builtins, texts,
           declaration_segments, locators, construction_peak, exceeded_partial_flow_procedures
         ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 'building',
                  jsonb(?14), jsonb(?15), jsonb(?16), jsonb(?17), ?18, CASE WHEN ?19 IS NULL THEN NULL ELSE jsonb(?19) END)",
    )?
    .execute(params![
        blob_id,
        lang,
        prepared.producer_epoch,
        prepared.content.as_bytes().as_slice(),
        usize_to_i64(prepared.source_bytes),
        prepared.outcome,
        prepared.detail,
        budget.map(|budget| budget.dimension().code()),
        budget.map(|budget| usize_to_i64(budget.limit())),
        budget.map(|budget| usize_to_i64(budget.attempted())),
        usize_to_i64(prepared.procedure_count),
        usize_to_i64(prepared.logical_rows()),
        usize_to_i64(prepared.payload_bytes()),
        prepared.go_predeclared_builtins,
        prepared.stored.texts,
        prepared.stored.declaration_segments,
        prepared.stored.locators,
        prepared
            .construction_peak
            .map(i64::try_from)
            .transpose()
            .map_err(|_| StoreError::new("semantic IR construction peak exceeds i64"))?,
        prepared.exceeded_partial_flow_procedures,
    ])?;
    {
        let mut statement = tx.prepare_cached(
            "INSERT INTO semantic_ir_procedures(
               blob_id, procedure, locator, lexical_parent, kind, is_async, is_generator,
               is_static, is_synthetic, invocation, dispatch_extensibility, call_boundary,
               receiver_binding, construction_return, source, evidence, has_declared_results,
               body, partial_flows, coverage, go_predeclared_builtins
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                      ?17, jsonb(?18), jsonb(?19), jsonb(?20), jsonb(?21))",
        )?;
        for procedure in &prepared.stored.procedures {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            let mut values = Vec::<&dyn ToSql>::with_capacity(21);
            values.push(&blob_id);
            values.extend(procedure.header.iter().map(|cell| cell as &dyn ToSql));
            values.push(&procedure.body);
            values.push(&procedure.partial_flows);
            values.push(&procedure.coverage);
            values.push(&procedure.go_predeclared_builtins);
            statement.execute(values.as_slice())?;
        }
    }
    if !prepared.candidate_stored.is_empty() {
        let candidate = &prepared.candidate_stored;
        tx.prepare_cached(
            "INSERT INTO candidate_macro_semantic_ir_publications(
               blob_id, texts, declaration_segments, locators
             ) VALUES(?1, jsonb(?2), jsonb(?3), jsonb(?4))",
        )?
        .execute(params![
            blob_id,
            candidate.texts,
            candidate.declaration_segments,
            candidate.locators
        ])?;
        let mut statement = tx.prepare_cached(
            "INSERT INTO candidate_macro_semantic_ir_procedures(
               blob_id, procedure, locator, lexical_parent, kind, is_async, is_generator,
               is_static, is_synthetic, invocation, dispatch_extensibility, call_boundary,
               receiver_binding, construction_return, source, evidence, has_declared_results,
               body
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                      ?17, jsonb(?18))",
        )?;
        for procedure in &candidate.procedures {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            let mut values = Vec::<&dyn ToSql>::with_capacity(18);
            values.push(&blob_id);
            values.extend(procedure.header.iter().map(|cell| cell as &dyn ToSql));
            values.push(&procedure.body);
            statement.execute(values.as_slice())?;
        }
    }
    for &(procedure, record) in &prepared.candidates {
        use crate::analyzer::semantic::CandidateRealization;
        let (realization, alternate_call) = match record.realization {
            CandidateRealization::RuntimeCall(call) => ("call", Some(call.get())),
            CandidateRealization::Intrinsic => ("intrinsic", None),
            CandidateRealization::LexicalNoItemsIntroduced => ("lexical_no_items_introduced", None),
        };
        tx.prepare_cached("INSERT INTO candidate_macro_semantic_ir_candidates(blob_id, procedure, anchor_start, anchor_end, base_call, realization, alternate_call) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)")?
            .execute(params![
                blob_id,
                procedure,
                record.anchor.start_byte,
                record.anchor.end_byte,
                record.base_call.get(),
                realization,
                alternate_call
            ])?;
    }
    if cancellation.is_cancelled() {
        return Ok(false);
    }
    if let Some(peak) = prepared.construction_peak {
        // The typed and JSON node census was completed before the write
        // transaction. Only SQLite knows the final JSONB byte lengths.
        let (head, identity, summary) = tx.query_row(
            "SELECT length(go_predeclared_builtins),
                    length(texts) + length(declaration_segments) + length(locators),
                    coalesce(length(exceeded_partial_flow_procedures), 0)
               FROM semantic_ir_publications WHERE blob_id=?1",
            [blob_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        let mut statement = tx.prepare_cached(
            "SELECT length(body) + coalesce(length(go_predeclared_builtins), 0)
               FROM semantic_ir_procedures WHERE blob_id=?1 ORDER BY procedure",
        )?;
        let lengths = statement
            .query_map([blob_id], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<usize>>>()?;
        let bytes = prepared
            .decode_census
            .as_ref()
            .and_then(|census| {
                census.decoded_reservation_bytes(peak, head, identity, summary, &lengths)
            })
            .ok_or_else(|| StoreError::new("semantic IR decoded reservation size overflow"))?;
        let bytes = i64::try_from(bytes)
            .map_err(|_| StoreError::new("semantic IR decoded reservation exceeds i64"))?;
        tx.execute(
            "UPDATE semantic_ir_publications SET decoded_reservation_bytes = ?2 WHERE blob_id = ?1",
            params![blob_id, bytes],
        )?;
    }
    // The digest is taken before the seal, so the head is sealed and digested
    // by one UPDATE and a complete head never has a NULL digest.
    let row_digest = sealed_publication_digest(tx, blob_id)?;
    super::publication::seal(
        tx,
        "semantic_ir_publications",
        "blob_id",
        blob_id,
        &[("row_digest", &row_digest.as_bytes().as_slice())],
    )?;
    Ok(true)
}

/// Recompute a test-mutated publication with the production sealing digest.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn reseal_publication_for_test(conn: &mut rusqlite::Connection, blob_id: i64) -> Result<()> {
    let tx = conn.transaction()?;
    let row_digest = sealed_publication_digest(&tx, blob_id)?;
    tx.execute(
        "UPDATE semantic_ir_publications SET row_digest = ?2 WHERE blob_id = ?1",
        params![blob_id, row_digest.as_bytes().as_slice()],
    )?;
    tx.commit()?;
    Ok(())
}

/// Mark one stored procedure as budget-stopped and reseal its publication for a test.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn mark_procedure_exceeded_partial_flow_for_test(
    store: &AnalyzerStore,
    procedure_index: u32,
    listed_in_summary: bool,
) -> Result<()> {
    let mut conn = store.conn.lock().unwrap();
    mark_procedure_exceeded_partial_flow_on_connection_for_test(
        &mut conn,
        procedure_index,
        listed_in_summary,
    )
}

/// Mark one stored procedure using an independent connection to a persistent store.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn mark_procedure_exceeded_partial_flow_at_path_for_test(
    path: &std::path::Path,
    procedure_index: u32,
    listed_in_summary: bool,
) -> Result<()> {
    let mut conn = rusqlite::Connection::open(path)?;
    mark_procedure_exceeded_partial_flow_on_connection_for_test(
        &mut conn,
        procedure_index,
        listed_in_summary,
    )
}

#[cfg(any(test, feature = "test-support"))]
fn mark_procedure_exceeded_partial_flow_on_connection_for_test(
    conn: &mut rusqlite::Connection,
    procedure_index: u32,
    listed_in_summary: bool,
) -> Result<()> {
    let count: i64 = conn.query_row("SELECT count(*) FROM semantic_ir_procedures WHERE procedure=?1 AND partial_flows IS NOT NULL", [procedure_index], |row| row.get(0))?;
    assert_eq!(count, 1, "test fixture must select exactly one blob");
    let blob_id: i64 = conn.query_row("SELECT blob_id FROM semantic_ir_procedures WHERE procedure=?1 AND partial_flows IS NOT NULL", [procedure_index], |row| row.get(0))?;
    let changed = conn.execute("UPDATE semantic_ir_procedures SET partial_flows=jsonb('[[],[],[[2,null,1,0,0,0,[]]]]') WHERE blob_id=?1 AND procedure=?2", params![blob_id, procedure_index])?;
    assert_eq!(changed, 1);
    conn.execute("UPDATE semantic_ir_publications SET exceeded_partial_flow_procedures=CASE WHEN ?1 THEN jsonb(json_array(?2)) ELSE NULL END, decoded_reservation_bytes=decoded_reservation_bytes+128 WHERE blob_id=?3", params![listed_in_summary, procedure_index, blob_id])?;
    reseal_publication_for_test(conn, blob_id)
}

/// The relational columns of a procedure row, then its JSONB columns.
const PROCEDURE_HEADER_COLUMNS: &str = "procedure, locator, lexical_parent, kind, is_async, \
    is_generator, is_static, is_synthetic, invocation, dispatch_extensibility, call_boundary, \
    receiver_binding, construction_return, source, evidence, has_declared_results";

/// Hash SQLite's final values, including JSONB after `jsonb(?)` and the
/// derived counts written to the sealed head. Each table is read in primary
/// key order; the blob id is deliberately omitted because identical blobs
/// can have different local row ids after replacement.
///
/// A table contributes its column names once and then one digest update per
/// row. Per-cell updates made sealing a large share of parse-time
/// publication: a corpus of a few hundred million cells became billions of
/// tiny SHA-256 updates (#10379). The stored procedure rows hold the whole IR,
/// so a row is one update however many facts it carries.
fn sealed_publication_digest(tx: &rusqlite::Connection, blob_id: i64) -> Result<StableDigest> {
    let mut digest = LengthDelimitedDigest::new(b"bifrost-semantic-ir-sealed-publication-rows-v4");
    let head_columns = [
        "lang",
        "producer_epoch",
        "content_digest",
        "source_bytes",
        "outcome",
        "detail",
        "budget_dimension",
        "budget_limit",
        "budget_attempted",
        "procedure_count",
        "logical_rows",
        "payload_bytes",
        "go_predeclared_builtins",
        "texts",
        "declaration_segments",
        "locators",
        "construction_peak",
        "decoded_reservation_bytes",
        "exceeded_partial_flow_procedures",
        "publication_state",
    ];
    // The digest describes the sealed head, so it hashes the state the seal
    // writes rather than the stored one. The seal computes it while the head
    // is still building and writes both in one UPDATE.
    let (stored_columns, state_column) = head_columns.split_at(head_columns.len() - 1);
    assert_eq!(state_column, ["publication_state"]);
    let head_sql = format!(
        "SELECT {}, '{}' FROM semantic_ir_publications WHERE blob_id = ?1",
        stored_columns.join(", "),
        super::publication::PublicationState::Complete.as_sql()
    );
    digest.push(b"semantic_ir_publications");
    hash_stored_rows(tx, &head_sql, blob_id, &head_columns, &mut digest)?;
    digest.push(b"semantic_ir_procedures");
    let procedure_columns = format!(
        "{PROCEDURE_HEADER_COLUMNS}, body, partial_flows, coverage, go_predeclared_builtins"
    );
    hash_stored_rows(
        tx,
        &format!(
            "SELECT {procedure_columns} FROM semantic_ir_procedures \
             WHERE blob_id = ?1 ORDER BY procedure"
        ),
        blob_id,
        &procedure_columns.split(", ").collect::<Vec<_>>(),
        &mut digest,
    )?;
    digest.push(b"candidate_macro_semantic_ir_publications");
    hash_stored_rows(
        tx,
        "SELECT texts, declaration_segments, locators \
         FROM candidate_macro_semantic_ir_publications WHERE blob_id = ?1",
        blob_id,
        &["texts", "declaration_segments", "locators"],
        &mut digest,
    )?;
    digest.push(b"candidate_macro_semantic_ir_procedures");
    let procedure_columns = format!("{PROCEDURE_HEADER_COLUMNS}, body");
    hash_stored_rows(
        tx,
        &format!(
            "SELECT {procedure_columns} FROM candidate_macro_semantic_ir_procedures \
             WHERE blob_id = ?1 ORDER BY procedure"
        ),
        blob_id,
        &procedure_columns.split(", ").collect::<Vec<_>>(),
        &mut digest,
    )?;
    digest.push(b"candidate_macro_semantic_ir_candidates");
    hash_stored_rows(
        tx,
        "SELECT procedure, anchor_start, anchor_end, base_call, realization, alternate_call FROM candidate_macro_semantic_ir_candidates WHERE blob_id = ?1 ORDER BY procedure, base_call, anchor_start, anchor_end",
        blob_id,
        &[
            "procedure",
            "anchor_start",
            "anchor_end",
            "base_call",
            "realization",
            "alternate_call",
        ],
        &mut digest,
    )?;
    Ok(digest.finish())
}

fn hash_stored_rows(
    tx: &rusqlite::Connection,
    sql: &str,
    blob_id: i64,
    columns: &[&str],
    digest: &mut LengthDelimitedDigest,
) -> Result<()> {
    for column in columns {
        digest.push(column.as_bytes());
    }
    let mut statement = tx.prepare_cached(sql)?;
    let mut rows = statement.query([blob_id])?;
    // The column count is fixed and every variable-length value carries its
    // length, so one row's encoding is unambiguous within the table.
    let mut encoded = Vec::new();
    while let Some(row) = rows.next()? {
        encoded.clear();
        for index in 0..columns.len() {
            append_fingerprint_cell(&mut encoded, row.get_ref(index)?);
        }
        digest.push(&encoded);
    }
    digest.push(b"end-table");
    Ok(())
}

fn append_fingerprint_cell(encoded: &mut Vec<u8>, cell: rusqlite::types::ValueRef<'_>) {
    match cell {
        rusqlite::types::ValueRef::Null => encoded.push(0),
        rusqlite::types::ValueRef::Integer(value) => {
            encoded.push(1);
            encoded.extend_from_slice(&value.to_le_bytes());
        }
        rusqlite::types::ValueRef::Real(value) => {
            encoded.push(2);
            encoded.extend_from_slice(&value.to_bits().to_le_bytes());
        }
        rusqlite::types::ValueRef::Text(value) => {
            encoded.push(3);
            encoded.extend_from_slice(&(value.len() as u64).to_le_bytes());
            encoded.extend_from_slice(value);
        }
        rusqlite::types::ValueRef::Blob(value) => {
            encoded.push(4);
            encoded.extend_from_slice(&(value.len() as u64).to_le_bytes());
            encoded.extend_from_slice(value);
        }
    }
}

pub(super) use encode::flow_input_digest;

/// Every stored row of one logical IR table over every published blob: the
/// blob id, then the row's cells in the table's column order (`procedure`
/// first for a per-procedure table). `name` is a logical table name such as
/// `semantic_ir_gaps`, or its `candidate_macro_` twin. For tests that
/// inspect what a lowerer stored; no answer path reads rows this way.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn logical_rows(
    conn: &rusqlite::Connection,
    name: &str,
) -> Result<Vec<(i64, Vec<serde_json::Value>)>> {
    let (layout, table) = Table::ALL
        .iter()
        .find_map(|table| {
            if table.spec().name == name {
                Some((decode::Layout::Ordinary, *table))
            } else if table.candidate_spec().name == name {
                Some((decode::Layout::Candidate, *table))
            } else {
                None
            }
        })
        .ok_or_else(|| StoreError::new(format!("{name} is not a logical semantic IR table")))?;
    decode::logical_rows(conn, layout, table)
}

/// The columns of a logical IR table, in the order [`logical_rows`] returns
/// them after the blob id.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn logical_columns(name: &str) -> &'static [&'static str] {
    Table::ALL
        .iter()
        .find(|table| table.spec().name == name || table.candidate_spec().name == name)
        .unwrap_or_else(|| panic!("{name} is not a logical semantic IR table"))
        .spec()
        .columns
}

/// The producer epoch of a lowerer's stored rows: the adapter, the IR
/// schema, the configuration and the row encoding. The dependency
/// fingerprint is deliberately absent; structural source facts have a
/// separate format identity because their mappings are consumed by the rows.
#[doc(hidden)]
pub fn semantic_ir_producer_epoch(
    language: brokk_bifrost_core::analyzer::model::Language,
    identity: &SemanticAdapterIdentity,
) -> String {
    semantic_ir_producer_epoch_with_format(
        identity,
        brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(language),
    )
}

fn semantic_ir_producer_epoch_with_format(
    identity: &SemanticAdapterIdentity,
    format: brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity,
) -> String {
    let mut digest = LengthDelimitedDigest::new(b"bifrost-semantic-ir-rows-producer-epoch");
    digest.push(identity.adapter.name().as_bytes());
    digest.push(identity.adapter.fingerprint().as_bytes());
    digest.push(SemanticIrVersion::current().as_bytes());
    digest.push(identity.configuration.as_bytes());
    digest.push(semantic_ir_rows_version().as_bytes());
    if format.facts_version
        != brokk_bifrost_store_api::structural_vocabulary::STRUCTURAL_FORMAT_ROLLOUT_GLOBAL_VERSION
        || format.witness.is_some()
    {
        digest.push(b"structural-facts-format-v1");
        digest.push(format.epoch_frame().as_bytes());
    }
    digest.finish().to_string()
}

pub use brokk_bifrost_store_api::semantic_ir::{
    SemanticIrHeadObservation, SemanticIrPublication, SemanticIrPublicationOutcome,
};

use super::SourcePublicationWitness;
use super::derived_publication::SourcePublicationWitnessSql;
use brokk_bifrost_resolution::store_api::{
    CompleteAnalysisBlobRequest, PreparedSemanticIrRows,
    SemanticIrPublicationOutcome as SemanticIrWriteOutcome,
};
use brokk_bifrost_store_api::blob_declaration::PersistBatchTargets;

fn observe_semantic_ir_head(
    tx: &rusqlite::Connection,
    key: &super::BlobKey,
) -> Result<SemanticIrHeadObservation> {
    let head = tx
        .query_row(
            "SELECT publications.blob_id, publications.producer_epoch,
                publications.publication_state, publications.outcome, publications.row_digest,
                publications.content_digest, epochs.producer_epoch, publications.source_bytes
           FROM blobs
           JOIN semantic_ir_publications AS publications ON publications.blob_id = blobs.id
           LEFT JOIN semantic_ir_producer_epochs AS epochs ON epochs.lang = publications.lang
          WHERE blobs.blob_oid = ?1 AND blobs.lang = ?2 AND blobs.parse_variant = ?3",
            params![key.oid.to_string(), key.lang, key.variant],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<Vec<u8>>>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, i64>(7)?,
                ))
            },
        )
        .optional()?;
    let Some((
        blob_id,
        producer_epoch,
        state,
        outcome,
        row_digest,
        content,
        active_epoch,
        source_bytes,
    )) = head
    else {
        return Ok(SemanticIrHeadObservation::Missing);
    };
    let Some(active_epoch) = active_epoch else {
        return Ok(SemanticIrHeadObservation::StaleEpoch);
    };
    if producer_epoch != active_epoch {
        return Ok(SemanticIrHeadObservation::StaleEpoch);
    }
    if super::publication::PublicationState::from_sql(&state)?
        != super::publication::PublicationState::Complete
        || outcome != 0
    {
        return Ok(SemanticIrHeadObservation::NotComplete);
    }
    let Some(row_digest) = row_digest else {
        return Ok(SemanticIrHeadObservation::LegacyNoDigest);
    };
    let row_digest: [u8; 32] = row_digest.try_into().map_err(|value: Vec<u8>| {
        StoreError::new(format!("semantic IR row digest has {} bytes", value.len()))
    })?;
    let content: [u8; 32] = content.try_into().map_err(|value: Vec<u8>| {
        StoreError::new(format!(
            "semantic IR source digest has {} bytes",
            value.len()
        ))
    })?;
    Ok(SemanticIrHeadObservation::Present {
        blob_id,
        active_epoch,
        row_digest: StableDigest::from_array(row_digest),
        content: ContentIdentity::from_digest(StableDigest::from_array(content)),
        source_bytes: i64_to_usize(source_bytes)?,
    })
}

fn read_semantic_ir_with_peak_admitted_in_snapshot(
    tx: &rusqlite::Connection,
    key: &super::BlobKey,
    fields: &SemanticIrMountFields,
    admit: &mut dyn FnMut(
        usize,
    ) -> std::result::Result<
        (),
        brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
    >,
) -> Result<(
    SemanticIrHeadObservation,
    Option<brokk_bifrost_store_api::semantic_ir::AdmittedSemanticIrRows>,
)> {
    let observation = observe_semantic_ir_head(tx, key)?;
    let parts = match &observation {
        SemanticIrHeadObservation::Present {
            blob_id, content, ..
        } => {
            let (peak, bytes) = decode::read_construction_metadata(tx, *blob_id)?;
            let bytes = decode::mounted_bytes(bytes, &fields.path)
                .ok_or_else(|| decode::corrupt(*blob_id, "mounted reservation size overflow"))?;
            match admit(bytes) {
                Err(error) => return Ok((observation, Some(Err(error)))),
                Ok(()) => {
                    match decode::read_and_decode_admitted(
                        tx,
                        *blob_id,
                        &fields.with_content(*content),
                    )? {
                        Some(parts) => {
                            let summary = decode::read_exceeded_partial_flow_procedures(
                                tx,
                                *blob_id,
                                parts.len(),
                            )?;
                            Some(Ok((parts, peak, summary)))
                        }
                        None => None,
                    }
                }
            }
        }
        _ => None,
    };
    Ok((observation, parts))
}

pub use brokk_bifrost_store_api::semantic_ir::{StoredFootprintCoverage, StoredFootprintRefusal};

pub use brokk_bifrost_store_api::semantic_ir::{SemanticIrMountFields, SemanticIrMountScope};

/// The head lookup. Its validity rule is the one the missing-analysis
/// predicate uses: complete, and written under the active producer epoch.
pub(super) const SEMANTIC_IR_PUBLICATION_SQL: &str = "SELECT publications.blob_id,
       publications.content_digest, publications.source_bytes, publications.outcome,
       publications.detail, publications.budget_dimension, publications.budget_limit,
       publications.budget_attempted
  FROM blobs
  JOIN semantic_ir_publications AS publications ON publications.blob_id = blobs.id
  JOIN semantic_ir_producer_epochs AS epochs ON epochs.lang = publications.lang
 WHERE blobs.blob_oid = ?1 AND blobs.lang = ?2 AND blobs.parse_variant = ?3
   AND publications.publication_state = 'complete'
   AND publications.producer_epoch = epochs.producer_epoch";

/// Base and guarded procedure rows decoded from one publication snapshot.
pub type GuardedSemanticIrParts = (Vec<ProcedureSemanticsParts>, Vec<GuardedProcedure>);

pub use brokk_bifrost_store_api::semantic_ir::GuardedBaseRead;

impl AnalyzerStore {
    /// Publish a fixture's already-prepared semantic IR on an existing blob.
    /// This is a test-only stand-in for parse-time publication by a language
    /// that cannot yet publish there. It does not register a blob or replace
    /// an existing publication, and uses the ordinary sealed writer.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn seed_semantic_ir_for_test(
        &self,
        key: &super::BlobKey,
        prepared: PreparedSemanticIr,
    ) -> Result<()> {
        self.ensure_semantic_ir_producer_epoch(&key.lang, &prepared.producer_epoch)?;
        let key = key.clone();
        self.conn.execute(move |conn| {
            let tx = conn.transaction()?;
            let blob_id: i64 = tx.query_row(
                "SELECT id FROM blobs WHERE blob_oid = ?1 AND lang = ?2 AND parse_variant = ?3",
                params![key.oid.to_string(), key.lang, key.variant],
                |row| row.get(0),
            )?;
            let inserted = insert_semantic_ir_tx(
                &tx,
                blob_id,
                &key.lang,
                &prepared,
                &CancellationToken::default(),
            )?;
            assert!(inserted, "fixture publication cannot be cancelled");
            tx.commit()?;
            Ok(())
        })
    }

    /// Test guarded membership without decoding executable rows.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn semantic_ir_candidate_macro_presence(
        &self,
        key: &super::BlobKey,
        procedure: ProcedureId,
    ) -> Result<(SemanticIrHeadObservation, Option<bool>)> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        let observation = observe_semantic_ir_head(&tx, key)?;
        let present = match &observation {
            SemanticIrHeadObservation::Present { blob_id, .. } => Some(tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM candidate_macro_semantic_ir_candidates WHERE blob_id = ?1 AND procedure = ?2)",
                rusqlite::params![blob_id, procedure.get()],
                |row| row.get(0),
            )?),
            _ => None,
        };
        tx.commit()?;
        Ok((observation, present))
    }

    /// Decode guarded candidate-macro alternatives for one published blob.
    /// This is the sole public seam for the semantic owner that selects them.
    ///
    /// `resident_base` is the sealed row digest of the publication a resident
    /// base was decoded from. The head, its seal and the digest comparison are
    /// all read in this one snapshot: on equality the base rows are not decoded
    /// again, otherwise (including a resident base of an older publication) they
    /// are decoded here, so guarded rows are never paired with another
    /// publication's base.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn semantic_ir_candidate_macro_alternate(
        &self,
        key: &super::BlobKey,
        scope: &SemanticIrMountScope,
        resident_base: Option<StableDigest>,
    ) -> Result<(SemanticIrHeadObservation, Option<GuardedBaseRead>)> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        let observation = observe_semantic_ir_head(&tx, key)?;
        let parts = match &observation {
            SemanticIrHeadObservation::Present {
                blob_id,
                row_digest,
                ..
            } => {
                let stored: Vec<u8> = tx.query_row(
                    "SELECT row_digest FROM semantic_ir_publications WHERE blob_id = ?1",
                    [blob_id],
                    |row| row.get(0),
                )?;
                let actual = sealed_publication_digest(&tx, *blob_id)?;
                if stored.as_slice() != actual.as_bytes() {
                    return Err(StoreError::corrupt(format!(
                        "guarded semantic IR blob {blob_id}: sealing digest mismatch"
                    )));
                }
                if resident_base == Some(*row_digest) {
                    Some(GuardedBaseRead::Reused(decode::read_guarded(
                        &tx, *blob_id, scope,
                    )?))
                } else {
                    match decode::read_and_decode(&tx, *blob_id, scope)? {
                        Some(base) => Some(GuardedBaseRead::Fresh((
                            base,
                            decode::read_guarded(&tx, *blob_id, scope)?,
                        ))),
                        None => None,
                    }
                }
            }
            _ => None,
        };
        tx.commit()?;
        Ok((observation, parts))
    }

    /// The guarded rows with a freshly decoded base, for a caller with no resident base.
    #[doc(hidden)]
    pub fn semantic_ir_candidate_macro_alternate_decoded(
        &self,
        key: &super::BlobKey,
        scope: &SemanticIrMountScope,
    ) -> Result<(SemanticIrHeadObservation, Option<GuardedSemanticIrParts>)> {
        let (observation, rows) = self.semantic_ir_candidate_macro_alternate(key, scope, None)?;
        let rows = rows.map(|rows| match rows {
            GuardedBaseRead::Fresh(parts) => parts,
            GuardedBaseRead::Reused(_) => unreachable!("no resident base was offered"),
        });
        Ok((observation, rows))
    }

    /// Decode a whole publication under the content observed in this snapshot.
    #[doc(hidden)]
    pub fn read_semantic_ir_with_observed_scope(
        &self,
        key: &super::BlobKey,
        fields: &SemanticIrMountFields,
    ) -> Result<(
        SemanticIrHeadObservation,
        Option<Vec<ProcedureSemanticsParts>>,
    )> {
        let (observation, parts) = self.read_semantic_ir_with_peak(key, fields)?;
        Ok((observation, parts.map(|(parts, _)| parts)))
    }

    /// Decode a whole publication and its construction peak in one snapshot.
    #[doc(hidden)]
    #[allow(clippy::type_complexity)]
    pub fn read_semantic_ir_with_peak(
        &self,
        key: &super::BlobKey,
        fields: &SemanticIrMountFields,
    ) -> Result<(
        SemanticIrHeadObservation,
        Option<(Vec<ProcedureSemanticsParts>, u64)>,
    )> {
        let (observation, parts) =
            self.read_semantic_ir_with_peak_admitted(key, fields, &mut |_| Ok(()))?;
        Ok((
            observation,
            parts.map(|parts| {
                let (parts, peak, _) = parts.expect("unbounded admission cannot refuse");
                (parts, peak)
            }),
        ))
    }

    /// Admit the whole decode before materializing JSON or procedure rows.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn read_semantic_ir_with_peak_admitted(
        &self,
        key: &super::BlobKey,
        fields: &SemanticIrMountFields,
        admit: &mut dyn FnMut(
            usize,
        ) -> std::result::Result<
            (),
            brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
        >,
    ) -> Result<(
        SemanticIrHeadObservation,
        Option<brokk_bifrost_store_api::semantic_ir::AdmittedSemanticIrRows>,
    )> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        let result = read_semantic_ir_with_peak_admitted_in_snapshot(&tx, key, fields, admit)?;
        if matches!(&result.1, Some(Err(_))) {
            // A read-only transaction needs no commit on refusal; a commit
            // failure must not mask the definitive typed memory stop.
            return Ok(result);
        }
        tx.commit()?;
        Ok(result)
    }

    /// Observe an exact head and active epoch in one SQLite snapshot, without
    /// decoding its children. The lookup has no validity filter.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn semantic_ir_head_observation(
        &self,
        key: &super::BlobKey,
    ) -> Result<SemanticIrHeadObservation> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        let observation = observe_semantic_ir_head(&tx, key)?;
        tx.commit()?;
        Ok(observation)
    }

    /// Observe the head and decode its complete child set from one snapshot.
    /// The caller binds its selected file and variant to `key` before use.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn read_semantic_ir_with_observation(
        &self,
        key: &super::BlobKey,
        scope: &SemanticIrMountScope,
    ) -> Result<(
        SemanticIrHeadObservation,
        Option<Vec<ProcedureSemanticsParts>>,
    )> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        let observation = observe_semantic_ir_head(&tx, key)?;
        let parts = match &observation {
            SemanticIrHeadObservation::Present { blob_id, .. } => {
                decode::read_and_decode(&tx, *blob_id, scope)?
            }
            _ => None,
        };
        tx.commit()?;
        Ok((observation, parts))
    }

    /// Observe and decode one procedure's partial flows in the same snapshot.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn read_partial_flows_with_observation(
        &self,
        key: &super::BlobKey,
        scope: &SemanticIrMountScope,
        procedure: ProcedureId,
    ) -> Result<(SemanticIrHeadObservation, Option<ProcedurePartialFlows>)> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        let observation = observe_semantic_ir_head(&tx, key)?;
        let flows = match &observation {
            SemanticIrHeadObservation::Present { blob_id, .. } => {
                decode::read_partial_flows(&tx, *blob_id, scope, procedure.get())?
            }
            _ => None,
        };
        tx.commit()?;
        Ok((observation, flows))
    }

    /// Observe and decode one procedure's semantic parts in the same snapshot.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn read_semantic_ir_procedure_with_observation(
        &self,
        key: &super::BlobKey,
        scope: &SemanticIrMountScope,
        procedure: ProcedureId,
    ) -> Result<(SemanticIrHeadObservation, Option<ProcedureSemanticsParts>)> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        let observation = observe_semantic_ir_head(&tx, key)?;
        let parts = match &observation {
            SemanticIrHeadObservation::Present { blob_id, .. } => {
                decode::read_one_procedure(&tx, *blob_id, scope, procedure.get())?
            }
            _ => None,
        };
        tx.commit()?;
        Ok((observation, parts))
    }

    /// Read one selected complete publication and its footprint in one snapshot.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn read_footprint_coverage(
        &self,
        key: &super::BlobKey,
        content: ContentIdentity,
        procedure: ProcedureId,
    ) -> Result<StoredFootprintCoverage> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        let result = decode::read_footprint_coverage(&tx, key, content, procedure)?;
        tx.commit()?;
        Ok(result)
    }

    /// Observe the selected head and read its footprint in the same snapshot.
    /// A replaced or absent head cannot supply coverage for this observation.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn read_footprint_coverage_with_observation(
        &self,
        key: &super::BlobKey,
        content: ContentIdentity,
        procedure: ProcedureId,
    ) -> Result<(SemanticIrHeadObservation, Option<StoredFootprintCoverage>)> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        let observation = observe_semantic_ir_head(&tx, key)?;
        let coverage = match &observation {
            SemanticIrHeadObservation::Present {
                content: observed, ..
            } if *observed == content => Some(decode::read_footprint_coverage(
                &tx, key, content, procedure,
            )?),
            _ => None,
        };
        tx.commit()?;
        Ok((observation, coverage))
    }

    /// Read the independent scoped call/control claim from one complete publication.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn read_call_control_coverage(
        &self,
        key: &super::BlobKey,
        content: ContentIdentity,
        procedure: ProcedureId,
    ) -> Result<StoredFootprintCoverage> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        let result = decode::read_call_control_coverage(&tx, key, content, procedure)?;
        tx.commit()?;
        Ok(result)
    }

    /// Install the active producer epoch for one storage language. Returns
    /// whether it changed. Heads written under another epoch stop being
    /// valid; replacing their blob removes them.
    #[doc(hidden)]
    pub fn ensure_semantic_ir_producer_epoch(
        &self,
        storage_language: &str,
        producer_epoch: &str,
    ) -> Result<bool> {
        assert!(!storage_language.is_empty());
        assert!(!producer_epoch.is_empty());
        let storage_language = storage_language.to_owned();
        let producer_epoch = producer_epoch.to_owned();
        self.conn.execute(move |conn| {
            let read_epoch = |conn: &rusqlite::Connection| {
                conn.prepare_cached(
                    "SELECT producer_epoch FROM semantic_ir_producer_epochs WHERE lang = ?1",
                )?
                .query_row([&storage_language], |row| row.get::<_, String>(0))
                .optional()
            };
            if super::candidate_isolation::writer_has_active_candidate(conn) {
                return if read_epoch(conn)?.as_deref() == Some(producer_epoch.as_str()) {
                    Ok(false)
                } else {
                    Err(StoreError::incompatible_epoch())
                };
            }
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if read_epoch(&tx)?.as_deref() == Some(producer_epoch.as_str()) {
                tx.commit()?;
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO semantic_ir_producer_epochs(lang, producer_epoch)
                 VALUES(?1, ?2)
                 ON CONFLICT(lang) DO UPDATE SET producer_epoch = excluded.producer_epoch",
                params![storage_language, producer_epoch],
            )?;
            tx.commit()?;
            Ok(true)
        })
    }

    /// The valid head of one blob, or `None` when there is no head or it was
    /// written under another producer epoch.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn semantic_ir_publication(
        &self,
        key: &super::BlobKey,
    ) -> Result<Option<SemanticIrPublication>> {
        let conn = self.read_conn()?;
        let mut statement = conn.prepare_cached(SEMANTIC_IR_PUBLICATION_SQL)?;
        let publication = statement
            .query_row(params![key.oid.to_string(), key.lang, key.variant], |row| {
                let blob_id: i64 = row.get(0)?;
                let digest: Vec<u8> = row.get(1)?;
                let source_bytes: i64 = row.get(2)?;
                let outcome: i64 = row.get(3)?;
                let detail: Option<String> = row.get(4)?;
                let budget: (Option<i64>, Option<i64>, Option<i64>) =
                    (row.get(5)?, row.get(6)?, row.get(7)?);
                Ok((blob_id, digest, source_bytes, outcome, detail, budget))
            })
            .optional()?;
        publication
            .map(
                |(blob_id, digest, source_bytes, outcome, detail, budget)| -> Result<_> {
                    let digest: [u8; 32] = digest.try_into().map_err(|digest: Vec<u8>| {
                        StoreError::corrupt(format!(
                            "semantic_ir_publications blob {blob_id}: content digest has {} bytes",
                            digest.len()
                        ))
                    })?;
                    Ok(SemanticIrPublication {
                        blob_id,
                        content: ContentIdentity::from_digest(StableDigest::from_array(digest)),
                        source_bytes: i64_to_usize(source_bytes)?,
                        outcome: decode::publication_outcome(blob_id, outcome, detail, budget)?,
                    })
                },
            )
            .transpose()
    }

    /// One procedure's partial flows, read in one transaction, or `None` when
    /// the procedure has no head row. `scope` is the mount the locators of the
    /// blob are rebuilt under, as for [`Self::read_semantic_ir`].
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn read_partial_flows(
        &self,
        blob_id: i64,
        procedure: ProcedureId,
        scope: &SemanticIrMountScope,
    ) -> Result<Option<ProcedurePartialFlows>> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        let flows = decode::read_partial_flows(&tx, blob_id, scope, procedure.get())?;
        tx.commit()?;
        Ok(flows)
    }

    /// Every procedure's partial flows of one blob in procedure order, read in
    /// one transaction. Use it to read a whole blob's flows: unlike one
    /// [`Self::read_partial_flows`] call per procedure, it decodes the blob's
    /// identities once.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn read_blob_partial_flows(
        &self,
        blob_id: i64,
        scope: &SemanticIrMountScope,
    ) -> Result<Vec<(ProcedureId, ProcedurePartialFlows)>> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        let flows = decode::read_blob_partial_flows(&tx, blob_id, scope)?;
        tx.commit()?;
        Ok(flows
            .into_iter()
            .map(|(procedure, flows)| (ProcedureId::new(procedure), flows))
            .collect())
    }

    /// Decode one procedure from its rows in a single read transaction.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn read_semantic_ir_procedure(
        &self,
        blob_id: i64,
        scope: &SemanticIrMountScope,
        procedure: ProcedureId,
    ) -> Result<ProcedureSemanticsParts> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        let parts = decode::read_one_procedure(&tx, blob_id, scope, procedure.get())?;
        tx.commit()?;
        parts.ok_or_else(|| {
            StoreError::new(format!(
                "semantic IR rows of blob {blob_id} are no longer published"
            ))
        })
    }

    /// Every row of one blob, read in one transaction and decoded into the
    /// procedures the lowerer produced, including their own Go assumptions.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn read_semantic_ir(
        &self,
        blob_id: i64,
        scope: &SemanticIrMountScope,
    ) -> Result<Vec<ProcedureSemanticsParts>> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        let parts = decode::read_and_decode(&tx, blob_id, scope)?;
        tx.commit()?;
        parts.ok_or_else(|| {
            StoreError::new(format!(
                "semantic IR rows of blob {blob_id} are no longer published"
            ))
        })
    }
}

/// Requested primary blobs that lack a healthy canonical source publication
/// paired with a sealed semantic IR head at the active
/// `semantic_ir_producer_epoch`. A missing `blobs` row, an incomplete
/// `blob_meta` row, or unavailable source facts all leave the blob here: no
/// negative proof may treat an unready input as prepared. Every terminal
/// lowering outcome is sealed as `publication_state = 'complete'`, so a
/// budget-exhausted, unsupported or deterministically failing blob is present
/// and never retries. Projection storage languages are excluded: a C++
/// projection carries no semantic IR rows of its own.
const MISSING_SEMANTIC_IR_PUBLICATION_SQL: &str =
    "SELECT requested.blob_oid, requested.lang, requested.parse_variant
     FROM temp.requested_parsed_blobs AS requested
     LEFT JOIN analysis_epochs AS epoch
       ON epoch.lang = requested.lang
     LEFT JOIN blobs AS blob
       ON blob.blob_oid = requested.blob_oid
      AND blob.lang = requested.lang
      AND blob.parse_variant = requested.parse_variant
      AND blob.generation = COALESCE(epoch.generation, 0)
     LEFT JOIN blob_meta AS meta
       ON meta.blob_id = blob.id
      AND meta.lang = requested.lang
      AND meta.is_complete = 1
      AND EXISTS (SELECT 1 FROM source_fact_readiness AS readiness
                  WHERE readiness.blob_id = meta.blob_id AND readiness.available = 1)
     LEFT JOIN semantic_ir_producer_epochs AS active_epoch
       ON active_epoch.lang = requested.lang
      AND active_epoch.producer_epoch = ?1
     LEFT JOIN semantic_ir_publications AS publication
       ON publication.blob_id = meta.blob_id
      AND publication.producer_epoch = active_epoch.producer_epoch
      AND publication.publication_state = 'complete'
     WHERE publication.blob_id IS NULL
       AND NOT EXISTS (
         SELECT 1 FROM temp.requested_analysis_projections AS projection
         WHERE projection.blob_oid = requested.blob_oid
           AND projection.projection_lang = requested.lang
           AND projection.parse_variant = requested.parse_variant)
     ORDER BY requested.ordinal";

/// Requested primary blobs that currently have an admitted canonical source
/// publication (healthy `blob_meta` with non-null witness and available source
/// facts) yet lack a sealed semantic IR head at the active
/// `semantic_ir_producer_epoch`.
///
/// Checking source admission and IR completeness in one SQLite read
/// transaction eliminates any snapshot gap between checking which blobs are
/// admitted and checking which lack IR. Blobs whose canonical source was
/// withdrawn as corrupt (`blob_meta.is_complete = 0`) are excluded so they
/// never block healthy siblings; if a source is restored, the same query
/// immediately includes it.
const MISSING_ADMITTED_SEMANTIC_IR_PUBLICATION_SQL: &str =
    "SELECT requested.blob_oid, requested.lang, requested.parse_variant
     FROM temp.requested_parsed_blobs AS requested
     LEFT JOIN analysis_epochs AS epoch
       ON epoch.lang = requested.lang
     JOIN blobs AS blob
       ON blob.blob_oid = requested.blob_oid
      AND blob.lang = requested.lang
      AND blob.parse_variant = requested.parse_variant
      AND blob.generation = COALESCE(epoch.generation, 0)
     JOIN blob_meta AS meta
       ON meta.blob_id = blob.id
      AND meta.lang = requested.lang
      AND meta.is_complete = 1
      AND meta.publication_witness IS NOT NULL
     JOIN source_fact_readiness AS readiness
       ON readiness.blob_id = blob.id
      AND readiness.available = 1
     LEFT JOIN semantic_ir_producer_epochs AS active_epoch
       ON active_epoch.lang = requested.lang
      AND active_epoch.producer_epoch = ?1
     LEFT JOIN semantic_ir_publications AS publication
       ON publication.blob_id = blob.id
      AND publication.producer_epoch = active_epoch.producer_epoch
      AND publication.publication_state = 'complete'
     WHERE publication.blob_id IS NULL
       AND NOT EXISTS (
         SELECT 1 FROM temp.requested_analysis_projections AS projection
         WHERE projection.blob_oid = requested.blob_oid
           AND projection.projection_lang = requested.lang
           AND projection.parse_variant = requested.parse_variant)
     ORDER BY requested.ordinal";

fn missing_semantic_ir_publication_blob_keys_conn(
    conn: &rusqlite::Connection,
    requests: &[CompleteAnalysisBlobRequest],
    semantic_ir_producer_epoch: &str,
    sql: &str,
) -> Result<Vec<super::BlobKey>> {
    let keys = requests
        .iter()
        .map(|request| request.key().clone())
        .collect::<Vec<_>>();
    super::sync_requested_parsed_blobs(conn, &keys)?;
    super::sync_requested_analysis_projections(conn, requests)?;
    let mut statement = conn.prepare_cached(sql)?;
    let rows = statement.query_map([semantic_ir_producer_epoch], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, brokk_bifrost_core::gitblob::ParseVariant>(2)?,
        ))
    })?;
    let mut missing = Vec::new();
    for row in rows {
        let (oid, lang, variant) = row?;
        missing.push(super::BlobKey {
            oid: brokk_bifrost_store_api::Oid::from_str(&oid)
                .map_err(|error| StoreError::corrupt(error.to_string()))?,
            lang,
            variant,
        });
    }
    Ok(missing)
}

// Runs immediately before the writer commits a prepared IR batch, after the
// rows and their accounting are written. Store unit tests use it to cancel a
// batch at the final boundary, where the rollback must still happen.
#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static BEFORE_SEMANTIC_IR_COMMIT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Install a one-shot hook for the next prepared IR batch commit on this
/// thread.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn before_semantic_ir_commit_for_test(hook: impl FnOnce() + 'static) {
    BEFORE_SEMANTIC_IR_COMMIT.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(hook));
    });
}

#[cfg(any(test, feature = "test-support"))]
fn run_before_semantic_ir_commit_hook() {
    BEFORE_SEMANTIC_IR_COMMIT.with(|slot| {
        if let Some(hook) = slot.borrow_mut().take() {
            hook();
        }
    });
}

impl AnalyzerStore {
    /// The requested primary blobs that lack a healthy canonical source
    /// publication paired with a sealed semantic IR head at
    /// `semantic_ir_producer_epoch`. A missing blob row, incomplete source
    /// facts, or unavailable source facts count as unprepared.
    #[doc(hidden)]
    pub fn missing_semantic_ir_publication_blob_keys_at_generation(
        &self,
        requests: &[CompleteAnalysisBlobRequest],
        generations: &crate::hash::HashMap<String, brokk_bifrost_store_api::snapshot::GenerationId>,
        language: crate::analyzer::model::Language,
        semantic_ir_producer_epoch: &str,
    ) -> Result<Vec<super::BlobKey>> {
        assert_ne!(language, crate::analyzer::model::Language::None);
        assert!(!semantic_ir_producer_epoch.is_empty());
        let mut conn = self.active_read_conn()?;
        let tx = conn.transaction()?;
        super::require_generation_map(
            &tx,
            generations,
            requests.iter().map(|request| request.storage_language()),
        )?;
        let missing = missing_semantic_ir_publication_blob_keys_conn(
            &tx,
            requests,
            semantic_ir_producer_epoch,
            MISSING_SEMANTIC_IR_PUBLICATION_SQL,
        )?;
        tx.commit()?;
        Ok(missing)
    }

    /// The subset of `requests` that currently have a healthy, complete
    /// canonical source publication at `generations` yet lack a sealed
    /// semantic IR head at `semantic_ir_producer_epoch`. Both source admission
    /// and IR completeness are checked inside one SQLite read transaction.
    #[doc(hidden)]
    pub fn missing_admitted_semantic_ir_publication_blob_keys_at_generation(
        &self,
        requests: &[CompleteAnalysisBlobRequest],
        generations: &crate::hash::HashMap<String, brokk_bifrost_store_api::snapshot::GenerationId>,
        language: crate::analyzer::model::Language,
        semantic_ir_producer_epoch: &str,
    ) -> Result<Vec<super::BlobKey>> {
        assert_ne!(language, crate::analyzer::model::Language::None);
        assert!(!semantic_ir_producer_epoch.is_empty());
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self.active_read_conn()?;
        let tx = conn.transaction()?;
        super::require_generation_map(
            &tx,
            generations,
            requests.iter().map(|request| request.storage_language()),
        )?;
        let missing = missing_semantic_ir_publication_blob_keys_conn(
            &tx,
            requests,
            semantic_ir_producer_epoch,
            MISSING_ADMITTED_SEMANTIC_IR_PUBLICATION_SQL,
        )?;
        tx.commit()?;
        Ok(missing)
    }

    /// Lower one prepared syntax tree to semantic IR rows. This runs no writer
    /// transaction and takes no build lock: the caller lowers outside both and
    /// publishes the returned rows later.
    #[doc(hidden)]
    pub fn prepare_semantic_ir_for_publication(
        &self,
        lowerer: &dyn crate::analyzer::semantic::service::ProgramSemanticsLowerer,
        file: &crate::analyzer::model::ProjectFile,
        syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        key: &super::BlobKey,
        cancellation: &CancellationToken,
    ) -> Result<Option<PreparedSemanticIrRows>> {
        let Some(prepared) = super::prepare_parse_time_semantic_ir(
            lowerer,
            file,
            syntax,
            key,
            cancellation,
            &self.cache_budget,
        )?
        else {
            return Ok(None);
        };
        let rows = prepared.rows;
        let logical_rows = rows.logical_rows();
        let payload_bytes = rows.payload_bytes();
        Ok(Some(PreparedSemanticIrRows::new(
            key.clone(),
            rows,
            logical_rows,
            payload_bytes,
        )))
    }

    /// Publish one prepared head under its validated source publication
    /// witness.
    #[doc(hidden)]
    pub fn publish_prepared_semantic_ir(
        &self,
        witness: &SourcePublicationWitness,
        prepared: PreparedSemanticIrRows,
        cancellation: &CancellationToken,
    ) -> Result<SemanticIrWriteOutcome> {
        let mut outcomes = self.publish_prepared_semantic_irs(
            vec![(witness.clone(), prepared)],
            cancellation,
            PersistBatchTargets::PRODUCTION,
        )?;
        Ok(outcomes.pop().expect("one outcome per prepared IR head"))
    }

    /// Publish prepared heads in bounded writer batches. Each batch acquires
    /// the cross-process build lock and releases it before the next batch
    /// lowers or writes anything else.
    #[doc(hidden)]
    pub fn publish_prepared_semantic_irs(
        &self,
        prepared: Vec<(SourcePublicationWitness, PreparedSemanticIrRows)>,
        cancellation: &CancellationToken,
        limits: PersistBatchTargets,
    ) -> Result<Vec<SemanticIrWriteOutcome>> {
        let limits = limits.normalized();
        let total = prepared.len();
        let mut outcomes = Vec::with_capacity(total);
        let mut remaining = prepared.into_iter().peekable();
        while let Some(item) = remaining.next() {
            if cancellation.is_cancelled() {
                outcomes.push(SemanticIrWriteOutcome::Cancelled);
                outcomes.extend(std::iter::repeat_n(
                    SemanticIrWriteOutcome::Cancelled,
                    remaining.count(),
                ));
                break;
            }
            let mut batch = vec![item];
            let mut batch_rows = batch[0].1.logical_rows();
            let mut batch_bytes = batch[0].1.payload_bytes();
            while let Some((_, next)) = remaining.peek() {
                let exceeds = batch.len() >= limits.max_blobs
                    || batch_rows.saturating_add(next.logical_rows()) > limits.max_rows
                    || batch_bytes.saturating_add(next.payload_bytes()) > limits.max_payload_bytes;
                if exceeds {
                    break;
                }
                let (witness, next) = remaining.next().expect("a peeked batch item is present");
                batch_rows = batch_rows.saturating_add(next.logical_rows());
                batch_bytes = batch_bytes.saturating_add(next.payload_bytes());
                batch.push((witness, next));
            }
            let batch_outcomes = self.publish_prepared_semantic_ir_batch(batch, cancellation)?;
            let cancelled = batch_outcomes.contains(&SemanticIrWriteOutcome::Cancelled);
            outcomes.extend(batch_outcomes);
            if cancelled {
                outcomes.extend(std::iter::repeat_n(
                    SemanticIrWriteOutcome::Cancelled,
                    remaining.count(),
                ));
                break;
            }
        }
        Ok(outcomes)
    }

    fn publish_prepared_semantic_ir_batch(
        &self,
        batch: Vec<(SourcePublicationWitness, PreparedSemanticIrRows)>,
        cancellation: &CancellationToken,
    ) -> Result<Vec<SemanticIrWriteOutcome>> {
        let _lock = match self.db_path() {
            Some(path) => {
                match brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock::acquire_cancellable(
                    path,
                    "publishing semantic IR",
                    cancellation,
                ) {
                    Ok(lock) => Some(lock),
                    Err(_) if cancellation.is_cancelled() => {
                        // The caller's build was revoked while waiting for the
                        // lock; no rows were written, so this batch is cancelled
                        // rather than a store failure.
                        return Ok(vec![SemanticIrWriteOutcome::Cancelled; batch.len()]);
                    }
                    Err(error) => {
                        return Err(StoreError::new(format!(
                            "acquiring the analyzer cache build lock to publish semantic IR: {error}"
                        )));
                    }
                }
            }
            None => None,
        };
        let cancellation = cancellation.clone();
        self.conn.execute(move |conn| {
            publish_prepared_semantic_ir_batch_conn(conn, batch, &cancellation)
        })
    }
}

fn publish_prepared_semantic_ir_batch_conn(
    conn: &mut rusqlite::Connection,
    batch: Vec<(SourcePublicationWitness, PreparedSemanticIrRows)>,
    cancellation: &CancellationToken,
) -> Result<Vec<SemanticIrWriteOutcome>> {
    let total = batch.len();
    // Content-addressed IR rows are safe before the candidate commits when
    // this caller owns the sole live fence. Only unowned or rollback-only
    // fences still block the publication.
    if super::candidate_isolation::writer_has_unowned_active_candidate(conn) {
        return Ok(vec![SemanticIrWriteOutcome::CandidateBuildActive; total]);
    }
    if cancellation.is_cancelled() {
        return Ok(vec![SemanticIrWriteOutcome::Cancelled; total]);
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut outcomes = Vec::with_capacity(total);
    for (witness, prepared) in batch {
        if cancellation.is_cancelled() {
            return Ok(vec![SemanticIrWriteOutcome::Cancelled; total]);
        }
        if prepared.key() != witness.key() {
            return Err(StoreError::corrupt(format!(
                "prepared semantic IR rows for {:?} were paired with the source witness for {:?}",
                prepared.key(),
                witness.key()
            )));
        }
        let prepared = prepared
            .into_inner()
            .downcast::<PreparedSemanticIr>()
            .map_err(|_| {
                StoreError::corrupt("prepared semantic IR rows came from another store")
            })?;
        match witness.validate(&tx) {
            Ok(()) => {}
            Err(error) if error.is_stale_resolution() => {
                outcomes.push(SemanticIrWriteOutcome::StaleSource);
                continue;
            }
            Err(error) => return Err(error),
        }
        // Lowering runs outside the build lock, so a binary sharing the cache
        // may have advanced the active producer epoch after these rows were
        // prepared. Writing them would publish an inactive head and delete a
        // newer active one.
        let active_epoch: Option<String> = tx
            .prepare_cached(
                "SELECT producer_epoch FROM semantic_ir_producer_epochs WHERE lang = ?1",
            )?
            .query_row([witness.key().lang.as_str()], |row| row.get(0))
            .optional()?;
        if active_epoch.as_deref() != Some(prepared.producer_epoch()) {
            outcomes.push(SemanticIrWriteOutcome::StaleEpoch);
            continue;
        }
        let previous = tx
            .query_row(
                "SELECT producer_epoch, publication_state, outcome, payload_bytes
                   FROM semantic_ir_publications WHERE blob_id = ?1",
                [witness.blob_id()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()?;
        if let Some((epoch, state, outcome, _)) = &previous
            && epoch == prepared.producer_epoch()
            && state == "complete"
        {
            outcomes.push(if *outcome == 0 {
                SemanticIrWriteOutcome::UnchangedComplete
            } else {
                SemanticIrWriteOutcome::UnchangedTerminalFailure
            });
            continue;
        }
        let old_ir_bytes = previous.as_ref().map_or(0, |(_, _, _, bytes)| *bytes);
        // The head owns the procedures, candidate-macro rows and footprint
        // coverage by cascading foreign keys, so one delete replaces them.
        tx.execute(
            "DELETE FROM semantic_ir_publications WHERE blob_id = ?1",
            [witness.blob_id()],
        )?;
        if !insert_semantic_ir_tx(
            &tx,
            witness.blob_id(),
            &witness.key().lang,
            &prepared,
            cancellation,
        )? {
            return Ok(vec![SemanticIrWriteOutcome::Cancelled; total]);
        }
        let prepared_bytes = usize_to_i64(prepared.payload_bytes());
        let current: i64 = tx.query_row(
            "SELECT COALESCE((SELECT payload_bytes FROM blob_payload_costs WHERE blob_id = ?1), 0)",
            [witness.blob_id()],
            |row| row.get(0),
        )?;
        let next = current
            .saturating_sub(old_ir_bytes)
            .saturating_add(prepared_bytes)
            .max(0);
        // The canonical adoption path upserts the same row shape; an insert-only
        // cost would lose the IR term when the canonical row already exists.
        tx.execute(
            "INSERT INTO blob_payload_costs(blob_id, payload_bytes) VALUES(?1, ?2)
             ON CONFLICT(blob_id) DO UPDATE SET payload_bytes = excluded.payload_bytes",
            params![witness.blob_id(), next],
        )?;
        // The cached cascade cost covers the replaced IR rows.
        #[cfg(any(test, feature = "test-support"))]
        super::test_support::execute_clear_blob_cascade_cost_under_audit(&tx, witness.blob_id())?;
        #[cfg(not(any(test, feature = "test-support")))]
        tx.execute(
            "UPDATE blobs SET cascade_logical_rows = NULL, cascade_payload_bytes = NULL WHERE id = ?1",
            [witness.blob_id()],
        )?;
        outcomes.push(SemanticIrWriteOutcome::Published);
    }
    #[cfg(any(test, feature = "test-support"))]
    run_before_semantic_ir_commit_hook();
    if cancellation.is_cancelled() {
        return Ok(vec![SemanticIrWriteOutcome::Cancelled; total]);
    }
    tx.commit()?;
    Ok(outcomes)
}

/// One child table: its name, its columns after `blob_id` in row order, the
/// columns stored as JSONB, and its primary-key order.
#[derive(Debug, Clone, Copy)]
pub(super) struct TableSpec {
    pub(super) name: &'static str,
    pub(super) columns: &'static [&'static str],
    pub(super) jsonb: &'static [&'static str],
    pub(super) order_by: &'static str,
}

macro_rules! tables {
    ($($variant:ident => $name:literal [$($column:literal),+ $(,)?] jsonb [$($jsonb:literal),*] order $order:literal;)+) => {
        /// Exact guarded relation names; SQL access stays inside this module.
        pub(in crate::analyzer::store) const GUARDED_ROW_RELATIONS: &[&str] = &[
            "candidate_macro_semantic_ir_candidates",
            "candidate_macro_semantic_ir_procedures",
            "candidate_macro_semantic_ir_publications",
        ];

        /// Every child table of a blob's semantic IR.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(super) enum Table {
            $($variant),+
        }

        impl Table {
            pub(super) const ALL: &'static [Table] = &[$(Table::$variant),+];
            pub(super) const COUNT: usize = Self::ALL.len();

            pub(super) const fn candidate_spec(self) -> TableSpec {
                let mut spec = self.spec();
                spec.name = match self { $(Table::$variant => concat!("candidate_macro_", $name)),+ };
                spec
            }

            pub(super) const fn spec(self) -> TableSpec {
                match self {
                    $(Table::$variant => TableSpec {
                        name: $name,
                        columns: &[$($column),+],
                        jsonb: &[$($jsonb),*],
                        order_by: $order,
                    }),+
                }
            }
        }
    };
}

tables! {
    Texts => "semantic_ir_texts" ["text_id", "text"] jsonb [] order "text_id";
    DeclarationSegments => "semantic_ir_declaration_segments" [
        "declaration", "ordinal", "kind", "name", "start_byte", "start_line", "start_column",
        "end_byte", "end_line", "end_column", "occurrence", "sibling_ordinal",
    ] jsonb [] order "declaration, ordinal";
    Locators => "semantic_ir_locators" [
        "locator", "path", "declaration", "role", "start_byte", "start_line", "start_column", "end_byte",
        "end_line", "end_column", "occurrence",
    ] jsonb [] order "locator";
    Procedures => "semantic_ir_procedures" [
        "procedure", "locator", "lexical_parent", "kind", "is_async", "is_generator",
        "is_static", "is_synthetic", "invocation", "dispatch_extensibility", "call_boundary",
        "receiver_binding", "construction_return", "source", "evidence", "has_declared_results",
    ] jsonb [] order "procedure";
    ResultTypeClasses => "semantic_ir_result_type_classes" [
        "procedure", "ordinal", "class",
    ] jsonb [] order "procedure, ordinal";
    Values => "semantic_ir_values" [
        "procedure", "value", "kind", "ordinal", "multiplicity", "rest_domain",
        "rest_domain_text", "name", "passing_mode", "flag", "magnitude", "float_bits", "text",
        "source", "evidence", "static_type_class", "static_origin_call", "static_origin_ordinal", "actual_borrow",
    ] jsonb [] order "procedure, value";
    Allocations => "semantic_ir_allocations" [
        "procedure", "allocation", "point", "result", "kind", "kind_text", "source", "evidence",
    ] jsonb [] order "procedure, allocation";
    MemoryLocations => "semantic_ir_memory_locations" [
        "procedure", "location", "kind", "base", "member", "property_key", "index_value",
        "constant_index", "index_identity", "lexical_parent", "binding", "value_copy",
        "value_copy_identity", "source", "evidence",
    ] jsonb [] order "procedure, location";
    Captures => "semantic_ir_captures" [
        "procedure", "capture", "point", "callable", "target", "environment", "captured_kind",
        "captured", "destination", "mode", "mode_text", "source", "evidence",
    ] jsonb [] order "procedure, capture";
    CallSites => "semantic_ir_call_sites" [
        "procedure", "call_site", "point", "invocation_mode", "execution_timing", "callee",
        "receiver", "result", "thrown", "normal_results", "target_resolution", "targets",
        "target_evidence", "normal_continuation", "normal_target", "exceptional_continuation",
        "exceptional_target", "source", "evidence", "member", "receiver_place_kind",
        "receiver_place_locator", "receiver_place_location", "receiver_pointer_depth",
    ] jsonb ["normal_results"] order "procedure, call_site";
    CallArguments => "semantic_ir_call_arguments" [
        "procedure", "call_site", "ordinal", "value", "expansion", "domain", "domain_text",
        "keyword",
    ] jsonb [] order "procedure, call_site, ordinal";
    CallableTargets => "semantic_ir_callable_targets" [
        "procedure", "targets", "ordinal", "kind", "local_procedure", "locator",
        "artifact_identity",
    ] jsonb ["artifact_identity"] order "procedure, targets, ordinal";
    SourceMappings => "semantic_ir_source_mappings" [
        "procedure", "mapping", "locator", "kind", "ast_node",
    ] jsonb [] order "procedure, mapping";
    StatementEntries => "semantic_ir_statement_entries" [
        "procedure", "ordinal", "source", "evidence", "point",
    ] jsonb [] order "procedure, ordinal";
    ProgramPointSources => "semantic_ir_program_point_sources" [
        "procedure", "ordinal", "source", "evidence", "point",
    ] jsonb [] order "procedure, ordinal";
    LoopSites => "semantic_ir_loop_sites" [
        "procedure", "ordinal", "source", "evidence", "header", "body",
    ] jsonb [] order "procedure, ordinal";
    Evidence => "semantic_ir_evidence" [
        "procedure", "evidence", "proof", "proof_reason", "completeness",
        "completeness_reason", "sources",
    ] jsonb ["sources"] order "procedure, evidence";
    CleanupNodes => "semantic_ir_cleanup_nodes" [
        "procedure", "node", "parent", "region",
    ] jsonb [] order "procedure, node";
    Gaps => "semantic_ir_gaps" [
        "procedure", "gap", "point", "subject", "subject_a", "subject_b", "capability",
        "impacts", "kind", "budget_dimension", "budget_limit", "budget_attempted", "discharge",
        "detail", "source", "evidence", "segment_head", "segment_stop",
    ] jsonb [] order "procedure, gap";
    Blocks => "semantic_ir_blocks" [
        "procedure", "block", "points", "source", "evidence",
    ] jsonb ["points"] order "procedure, block";
    Points => "semantic_ir_points" [
        "procedure", "point", "block", "source", "evidence",
    ] jsonb [] order "procedure, point";
    Events => "semantic_ir_events" [
        "procedure", "point", "ordinal", "effect", "sub_kind", "value_a", "value_b", "value_c",
        "location", "allocation", "call_site", "capture", "gap", "locator", "suspend_point",
        "source", "evidence",
    ] jsonb [] order "procedure, point, ordinal";
    EventTransfers => "semantic_ir_event_transfers" [
        "procedure", "point", "ordinal", "transfer_kind", "transfer_detail", "operation",
        "call_site", "digest",
    ] jsonb [] order "procedure, point, ordinal";
    EventOffsets => "semantic_ir_event_offsets" [
        "procedure", "point", "ordinal", "offset_kind", "magnitude", "offset_value", "negative",
        "allocation", "return_ordinal",
    ] jsonb [] order "procedure, point, ordinal";
    EventCallables => "semantic_ir_event_callables" [
        "procedure", "point", "ordinal", "target_resolution", "targets", "target_evidence",
    ] jsonb [] order "procedure, point, ordinal";
    EventSynchronizations => "semantic_ir_event_synchronizations" [
        "procedure", "point", "ordinal", "payload_kind", "value", "copy_kind", "copy_identity",
    ] jsonb [] order "procedure, point, ordinal";
    EventAsyncSuspends => "semantic_ir_event_async_suspends" [
        "procedure", "point", "ordinal", "normal_continuation", "normal_target",
        "exceptional_continuation", "exceptional_target",
    ] jsonb [] order "procedure, point, ordinal";
    ControlEdges => "semantic_ir_control_edges" [
        "procedure", "ordinal", "source_point", "target_point", "kind", "source", "evidence",
    ] jsonb [] order "procedure, ordinal";
    GuardFacts => "semantic_ir_guard_facts" [
        "procedure", "guard", "point", "subject", "predicate", "flag", "relation", "constant",
        "operand_a", "operand_b", "digest", "true_target", "true_kind", "false_target",
        "false_kind", "source", "evidence",
    ] jsonb [] order "procedure, guard";
    SwitchFacts => "semantic_ir_switch_facts" [
        "procedure", "switch", "kind", "point", "selector", "selector_domain",
        "default_present", "default_source_point", "default_target", "default_kind", "source",
        "evidence",
    ] jsonb [] order "procedure, switch";
    SwitchCases => "semantic_ir_switch_cases" [
        "procedure", "switch", "ordinal", "value", "source_point", "target_point", "edge_kind",
    ] jsonb [] order "procedure, switch, ordinal";
    Drops => "semantic_ir_drops" [
        "procedure", "ordinal", "place_kind", "place_locator", "place_location", "point",
        "behavior", "destructor_resolution", "destructor_targets", "source", "evidence",
    ] jsonb [] order "procedure, ordinal";
    MoveOuts => "semantic_ir_move_outs" [
        "procedure", "ordinal", "place_kind", "place_locator", "place_location", "point",
        "source_value", "target_value", "state_after", "source", "evidence",
    ] jsonb [] order "procedure, ordinal";
    ScopeEnds => "semantic_ir_scope_ends" [
        "procedure", "ordinal", "place_kind", "place_locator", "place_location", "at_kind",
        "at_point", "edge_source", "edge_target", "edge_kind", "source", "evidence",
    ] jsonb [] order "procedure, ordinal";
    PointerOrigins => "semantic_ir_pointer_origins" [
        "procedure", "origin", "point", "kind", "place_kind", "place_locator", "place_location",
        "allocation", "byte_extent", "source", "evidence",
    ] jsonb [] order "procedure, origin";
    PointerAliases => "semantic_ir_pointer_aliases" [
        "procedure", "ordinal", "point", "pointer", "origin", "offset_kind", "offset_exact",
        "offset_value", "offset_min", "offset_max", "strength", "source", "evidence",
    ] jsonb [] order "procedure, ordinal";
    PointerAccesses => "semantic_ir_pointer_accesses" [
        "procedure", "ordinal", "point", "pointer", "kind", "width_kind", "width_exact",
        "width_value", "width_multiplier", "source", "evidence",
    ] jsonb [] order "procedure, ordinal";
    PointerInvalidations => "semantic_ir_pointer_invalidations" [
        "procedure", "ordinal", "point", "target_kind", "target_value", "target_origin", "cause",
        "strength", "source", "evidence",
    ] jsonb [] order "procedure, ordinal";
    IncompleteFacts => "semantic_ir_incomplete_facts" [
        "procedure", "ordinal", "point", "subject", "place_kind", "place_locator",
        "place_location", "value", "origin", "reason_domain", "reason", "source", "evidence",
    ] jsonb [] order "procedure, ordinal";
    ReceiverTypeFacts => "semantic_ir_receiver_type_facts" [
        "procedure", "call_site", "member", "receiver_type",
    ] jsonb ["receiver_type"] order "procedure, call_site";
    GuardedPatternProjections => "semantic_ir_guarded_pattern_projections" [
        "procedure", "ordinal", "point", "whole_value", "binder", "pattern_source",
        "binder_source", "path_len", "status", "gap",
    ] jsonb [] order "procedure, ordinal";
    GuardedPatternSteps => "semantic_ir_guarded_pattern_steps" [
        "procedure", "candidate", "step", "kind", "tuple_ordinal", "named_text",
    ] jsonb [] order "procedure, candidate, step";
    CleanupActions => "semantic_ir_cleanup_actions" [
        "procedure", "node", "ordinal", "kind", "place_kind", "place_locator", "place_location", "behavior", "destructor_resolution", "destructor_targets", "source", "evidence", "reason_domain", "reason", "incomplete_evidence",
    ] jsonb [] order "procedure, node, ordinal";
    CleanupOwners => "semantic_ir_cleanup_owners" [
        "procedure", "node", "ordinal", "value", "place_kind", "place_locator", "place_location", "lifecycle", "target_kind", "target_value", "target_origin", "invalidation_cause", "invalidation_strength", "source", "evidence",
    ] jsonb [] order "procedure, node, ordinal";
    CleanupProjections => "semantic_ir_cleanup_projections" [
        "procedure", "projection",
    ] jsonb [] order "procedure, projection";
    CleanupProjectionMembers => "semantic_ir_cleanup_projection_members" [
        "procedure", "projection", "ordinal", "node", "action_ordinal",
    ] jsonb [] order "procedure, projection, ordinal";
    CleanupAnchors => "semantic_ir_cleanup_anchors" [
        "procedure", "anchor", "point", "head", "stop", "destination", "destination_kind", "edge_kind", "drop_offset", "scope_end_offset", "incomplete_offset", "pointer_invalidation_offset", "projection", "purpose",
    ] jsonb [] order "procedure, anchor";
    PartialPorts => "semantic_ir_ports" [
        "procedure", "port", "kind", "a", "b", "root", "selectors", "tail",
    ] jsonb ["selectors"] order "procedure, port";
    PartialFlows => "semantic_ir_partial_flows" [
        "procedure", "from_port", "to_port", "uncertain", "crossed",
    ] jsonb ["crossed"] order "procedure, from_port, to_port";
    PartialFlowHeads => "semantic_ir_partial_flow_heads" [
        "procedure", "outcome", "detail", "open", "relations_complete", "port_count", "flow_count",
        "discharged_gaps",
    ] jsonb ["discharged_gaps"] order "procedure";
    FootprintCoverage => "semantic_ir_footprint_coverage" [
        "procedure", "contract_version", "boundary_disposition", "boundary_reason", "residual_conversions",
    ] jsonb ["residual_conversions"] order "procedure";
    FootprintCoverageClasses => "semantic_ir_footprint_coverage_classes" [
        "procedure", "class", "disposition", "reason",
    ] jsonb [] order "procedure, class";
    FootprintCallTargetObligations => "semantic_ir_footprint_call_target_obligations" [
        "procedure", "call_site", "gap", "impacts",
    ] jsonb [] order "procedure, call_site, gap";
    CallControlCoverage => "semantic_ir_call_control_coverage" [
        "procedure", "contract_version", "source_boundary", "source_reason", "admission", "admission_reason", "obligation_count", "residual_conversions",
    ] jsonb ["residual_conversions"] order "procedure";
    CallControlClasses => "semantic_ir_call_control_classes" [
        "procedure", "class", "disposition", "reason",
    ] jsonb [] order "procedure, class";
    CallControlObligations => "semantic_ir_call_control_obligations" [
        "procedure", "call_site", "gap", "impacts",
    ] jsonb [] order "procedure, call_site, gap";
}

fn usize_to_i64(value: usize) -> i64 {
    i64::try_from(value).expect("semantic IR count fits i64")
}

fn i64_to_usize(value: i64) -> Result<usize> {
    usize::try_from(value)
        .map_err(|_| StoreError::corrupt(format!("stored semantic IR count {value} is negative")))
}
