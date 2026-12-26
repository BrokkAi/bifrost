//! Durable C# compilation membership.
//!
//! C# merges the global namespace across a compilation and the projects it
//! references, so type lookup must know which compilation holds a source file.
//! One revision's MSBuild configuration inputs (`.csproj`, `.props`,
//! `.targets`) derive a set of membership rules: one compilation per project,
//! its default Compile glob, its explicit Compile items and its resolved
//! ProjectReference edges. The set is keyed by the ordered configuration paths
//! and contents and the derivation version, so every revision with the same
//! configuration shares it, and a source edit publishes no new rules.
//!
//! Readers share an immutable, owner-budgeted index of one set publication
//! within their operation. Source selection and revision checks stay at the
//! read boundary; shared rule evidence lives only as long as its operation
//! and returned answers. Reference traversal remains a recursive SQL query.
//!
//! Validity rule, used by publisher and readers alike: a revision's selection
//! names a set whose `derivation_identity` is [`derivation_identity()`]. A
//! revision without one (unpublished, published by an older derivation, or
//! whose retained configuration bytes were missing) proves nothing; the next
//! publication of that revision retries.

pub(super) fn framework_qualified_label(label: String, framework: Option<&str>) -> String {
    match framework {
        Some(framework) => format!("{label} [TargetFramework={framework}]"),
        None => label,
    }
}

pub(super) mod extent;

pub(super) const FILE_PROGRAM_EVIDENCE_SQL: &str = "SELECT EXISTS(SELECT 1 FROM resolution_fragment_interiors interior JOIN resolution_producer_epochs epoch ON epoch.lang=interior.lang WHERE interior.blob_id=?1 AND interior.publication_state='complete' AND interior.producer_epoch=epoch.producer_epoch), EXISTS(SELECT 1 FROM resolution_gap_reasons WHERE blob_id=?1 AND origin=?2)";
mod rule_index;
use brokk_bifrost_core::retention_budget::RetentionBudget;
pub use brokk_bifrost_resolution::store_csharp_api::CSharpOpenRegions;
pub use rule_index::{CSharpRuleIndex, CSharpRuleIndexHandle};
#[cfg(any(test, feature = "test-support"))]
pub(super) use rule_index::{RULE_COMPILATIONS_SQL, RULE_GAPS_SQL, RULE_ITEMS_SQL};
use std::sync::Arc;

use super::workspace_inputs::UnavailableConfigurationInput;
use super::{
    AnalyzerStore, GenerationId, ReaderGuard, Result, StoreError, WorkspaceId, WorkspaceSnapshotId,
};
use crate::analyzer::canonical_hash::CanonicalHasher;
pub use brokk_bifrost_resolution::store_csharp_api::{
    AnalyzerStoreCsharpApi, CSharpCapturedConfigurationInput, SelectedCSharpCompilationsApi,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

/// Increment when the rules derived from the same inputs change. Older sets
/// stop satisfying the validity rule and the next publication replaces them.
// v4 retains ancestor absence and rejects unmodeled SDK imports.
// v3 includes symbol derivation and the SDK 10.0.403 implicit-symbol table v1.
pub use brokk_bifrost_resolution::csharp_compilation::{
    CONFIGURATION_FILE_CAP, CONFIGURATION_TOTAL_BYTE_CAP, IMPLICIT_SYMBOL_TABLE_VERSION,
    MEMBERSHIP_CAP_CODES, PROJECT_FILE_CAP, STORAGE_LANGUAGE, compilation_input_digest,
    compilation_input_digest_with_unavailable, is_membership_cap,
};
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn derivation_identity_before_last_token() -> [u8; 32] {
    brokk_bifrost_core::lever_tokens::lever_identity_before_last_token(
        "csharp-compilation-derivation",
        brokk_bifrost_core::lever_file!("csharp-compilation-derivation.tokens"),
    )
}

// #8632: parent-relative open items resolve before workspace portability.
// #8831: Target property assignments change membership; 10 because #8832/#8839 also landed 9 on master.
// #8845: per-framework Razor path evaluation changes membership; 11 because #8831 landed 10 on master.
// #7314: coverage reasons now include source-enumeration gaps; 13 fences coverage rows written before the reason existed.
// #7314 AD3d: ordered MSBuild property evaluation changes membership; 14 above master's 13.
// #10356: derived Razor SDK default Compile membership changes; 15 above master's 14.
// #7314 AD3d EC2 r5: three-valued MSBuild conditions change membership; 16.
// #7314 M10a0: framework instances change compilation identity; 17.
// #7314 M10a0 part 2: named-open configuration symbols change membership; 19 above master 17.
// #7314 AD3d EC2 r5: three-valued MSBuild conditions decide more groups, changing membership; 16 above master's 14 and #10356's 15.
// #7314 M10a0: framework instances change compilation identity; 17 above master's 16.
// #10342: count only compilation import enumeration evidence; derivation 18 remains above master.
// #7314 M10a0 part 2 final merge: derivation 19 above master 18.
// #7314 M10a0: per-framework Compile items change membership for unchanged configuration bytes.
// Per-instance metadata uses the evaluated import chain and retained item guards.
pub fn derivation_identity() -> [u8; 32] {
    static IDENTITY: std::sync::LazyLock<[u8; 32]> = std::sync::LazyLock::new(|| {
        brokk_bifrost_core::lever_tokens::lever_identity(
            "csharp-compilation-derivation",
            brokk_bifrost_core::lever_file!("csharp-compilation-derivation.tokens"),
        )
    });
    *IDENTITY
}
/// Rotate this table identity and derivation_identity() together when SDK rules change.
const MAX_CONFIGURATION_FILES: usize = 16 * 1024;
const MAX_CONFIGURATION_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_CONFIGURATION_TOTAL_BYTES: usize = 64 * 1024 * 1024;

pub use brokk_bifrost_resolution::csharp_compilation::*;

pub(super) const COMPILATION_METADATA_SQL: &str =
    "SELECT assembly_name, global_usings_complete, internals_visible_to_complete,
                    json(global_usings), json(internals_visible_to)
             FROM csharp_compilations WHERE set_id = ?1 AND compilation_id = ?2";

/// Inputs to the preprocessor evaluator for one owning compilation.
pub use brokk_bifrost_resolution::store_csharp_api::CSharpOwnerEnvironment;

/// Only C# file versions carry a decision today; every other language publishes none.
/// Content identity and local address of one compilation set.
pub use brokk_bifrost_resolution::store_csharp_api::CSharpCompilationSetRef;

pub use brokk_bifrost_store_api::csharp_compilation::UndecidedChainRow;

pub(super) const INSERT_UNDECIDED_CHAIN_SQL: &str = "INSERT INTO csharp_undecided_chains(blob_id,chain,directive_start,directive_end,omitted_nonblank,invalid_condition,unknown_symbols,open_reasons,disagreeing_owners) VALUES(?1,?2,?3,?4,?5,?6,jsonb(?7),jsonb(?8),jsonb(?9))";
pub(super) const DELETE_STALE_EPOCH_CHAINS_SQL: &str =
    "DELETE FROM csharp_undecided_chains WHERE blob_id IN (
                                   SELECT id FROM blobs WHERE blob_oid = ?1 AND lang = ?2
                                     AND parse_variant = ?4 AND generation <> ?3)";
pub(super) const DELETE_REPLACED_CHAINS_SQL: &str =
    "DELETE FROM csharp_undecided_chains WHERE blob_id IN (
               SELECT id FROM blobs WHERE blob_oid = ?1 AND lang = ?2 AND parse_variant = ?3)";
pub(super) const DELETE_RECLAIMED_CHAINS_SQL: &str = "DELETE FROM csharp_undecided_chains WHERE blob_id IN (
                       SELECT id FROM blobs WHERE blob_oid = ?1 AND lang = ?2 AND parse_variant = ?3
                         AND generation <> COALESCE((SELECT generation FROM analysis_epochs WHERE lang = ?2), 0))";

pub use brokk_bifrost_store_api::csharp_compilation::UnseenBranchFile;

pub use brokk_bifrost_store_api::blob_declaration::FileVersionDecision;

pub(super) fn decode_file_decision(
    row: &rusqlite::Row<'_>,
    offset: usize,
) -> rusqlite::Result<Option<FileVersionDecision>> {
    let Some(decision) = row.get::<_, Option<Vec<u8>>>(offset)? else {
        return Ok(None);
    };
    let assignment = row.get::<_, Vec<u8>>(offset + 1)?;
    let digest = |bytes: Vec<u8>, column| {
        bytes.try_into().map_err(|_: Vec<u8>| {
            rusqlite::Error::FromSqlConversionFailure(
                column,
                rusqlite::types::Type::Blob,
                "invalid C# digest length".into(),
            )
        })
    };
    Ok(Some(FileVersionDecision {
        decision_digest: digest(decision, offset)?,
        assignment_digest: digest(assignment, offset + 1)?,
    }))
}

pub(super) const OWNER_ENVIRONMENT_SQL: &str =
    "SELECT c.project_path, c.symbols_closed, c.open_reason, s.symbol, json(c.named_open_symbols), c.target_framework
     FROM csharp_compilations AS c
     JOIN csharp_compilation_sets AS owner ON owner.set_id = c.set_id AND owner.reclaiming = 0
     LEFT JOIN csharp_compilation_symbols AS s ON s.compilation_id = c.compilation_id
     WHERE c.compilation_id = ?1 AND c.set_id = ?2 ORDER BY s.symbol";

pub(super) const SELECTED_CONFIGURATIONS_SQL: &str =
    "SELECT c.project_path, c.configuration, c.target_framework,
            c.symbols_closed, c.open_reason, s.symbol, c.compilation_id, json(c.named_open_symbols)
     FROM csharp_compilations c
     LEFT JOIN csharp_compilation_symbols s USING(compilation_id)
     WHERE c.set_id = ?1
     ORDER BY c.compilation_id, s.symbol";

pub(super) const MISSING_DECISIONS_SQL: &str = "SELECT COUNT(*)
     FROM workspace_file_versions AS files
     WHERE files.workspace_id = ?1 AND files.lang = 'csharp' AND files.generation = ?2
       AND files.input_kind = 'source' AND files.valid_until IS NULL
       AND files.decision_digest IS NULL";

pub(super) const SELECTED_FILE_DECISION_SQL: &str =
    "SELECT files.decision_digest, files.assignment_digest
     FROM workspace_file_versions AS files
     WHERE files.workspace_id = ?1 AND files.lang = ?2 AND files.generation = ?3
       AND files.input_kind = 'source' AND files.rel_path = ?4
       AND files.valid_from <= ?5 AND (files.valid_until IS NULL OR ?5 < files.valid_until)";

pub(super) const SELECTED_REFUSAL_PATHS_SQL: &str =
    "SELECT rel_path, blob_oid FROM workspace_source_refusals
     WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3
       AND valid_from <= ?4 AND (valid_until IS NULL OR ?4 < valid_until)";

pub(super) const FILE_DECISION_SQL: &str =
    "SELECT files.decision_digest, files.assignment_digest
     FROM workspace_file_versions AS files
     WHERE files.decision_digest IS NOT NULL AND files.workspace_id = ?1 AND files.lang = ?2 AND files.generation = ?3
       AND files.input_kind = 'source' AND files.rel_path = ?4
       AND files.valid_from <= ?5 AND (files.valid_until IS NULL OR ?5 < files.valid_until)";

pub(super) const UNSEEN_BRANCH_FILES_SQL: &str = "SELECT files.rel_path, blobs.parse_variant,
       chains.chain, chains.directive_start, chains.directive_end, chains.omitted_nonblank,
       chains.invalid_condition, json(chains.unknown_symbols), json(chains.open_reasons), json(chains.disagreeing_owners)
  FROM csharp_undecided_chains AS chains INDEXED BY idx_csharp_undecided_chains_nonblank
  CROSS JOIN blobs ON blobs.id = chains.blob_id AND blobs.lang = 'csharp' AND blobs.generation = ?2
  CROSS JOIN workspace_file_versions AS files INDEXED BY idx_workspace_file_versions_snapshot_blob
    ON files.workspace_id = ?1 AND files.lang = 'csharp' AND files.generation = ?2
   AND files.blob_oid = blobs.blob_oid AND files.input_kind = 'source'
   AND files.valid_from <= ?3 AND (files.valid_until IS NULL OR ?3 < files.valid_until)
   AND files.decision_digest = blobs.parse_variant
 WHERE chains.omitted_nonblank = 1";

pub(super) const UNCERTIFIED_SELECTED_CSHARP_SQL: &str = "SELECT files.rel_path
  FROM workspace_file_versions AS files INDEXED BY idx_workspace_file_versions_snapshot_kind
  LEFT JOIN analysis_epochs AS epochs ON epochs.lang = 'csharp' AND epochs.generation = files.generation
  LEFT JOIN blobs ON blobs.blob_oid = files.blob_oid AND blobs.lang = 'csharp'
    AND blobs.parse_variant = files.decision_digest AND blobs.generation = ?2
  LEFT JOIN blob_meta ON blob_meta.blob_id = blobs.id AND blob_meta.is_complete = 1
 WHERE files.workspace_id = ?1 AND files.lang = 'csharp' AND files.generation = ?2
   AND files.input_kind = 'source'
   AND files.valid_from <= ?3 AND (files.valid_until IS NULL OR ?3 < files.valid_until)
   AND NOT EXISTS (SELECT 1 FROM json_each(?4) AS overlays WHERE overlays.value = files.rel_path)
   AND (epochs.lang IS NULL OR files.decision_digest IS NULL OR blob_meta.blob_id IS NULL)";

pub(super) const REFERENCED_SYMBOLS_SQL: &str = "SELECT symbols.symbol FROM blobs AS keys
     JOIN csharp_source_condition_symbols AS symbols ON symbols.blob_id = keys.id
     WHERE keys.blob_oid = ?1 AND keys.lang = ?2 AND keys.parse_variant = ?3
     ORDER BY symbols.symbol";

pub(super) const CAPTURED_SET_SQL: &str = "SELECT output_digest FROM csharp_compilation_sets WHERE set_id=?1 AND derivation_identity=?2 AND reclaiming=0";

pub(super) const SET_MEMBERSHIP_SQL: &str = "SELECT 1 FROM csharp_compilation_sets
     WHERE set_id = ?1 AND derivation_identity = ?2 AND reclaiming = 0";

pub(super) const EXISTING_SET_SQL: &str =
    "SELECT set_id, output_digest FROM csharp_compilation_sets
             WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3
               AND derivation_identity = ?4 AND input_digest = ?5 AND reclaiming = 0";

pub(super) const SELECTED_SET_SQL: &str =
    "SELECT sets.set_id, sets.derivation_identity, sets.output_digest
     FROM csharp_compilation_selections AS selections
     JOIN csharp_compilation_sets AS sets ON sets.set_id = selections.set_id
     WHERE selections.workspace_id = ?1 AND selections.lang = ?2
       AND selections.generation = ?3 AND selections.revision = ?4 AND sets.reclaiming = 0";

const CONFIGURATION_IDENTITIES_SQL: &str = "SELECT rel_path, blob_oid, file_present
     FROM workspace_file_versions
     WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3
       AND input_kind = 'configuration'
       AND valid_from <= ?4 AND (valid_until IS NULL OR ?4 < valid_until)
     ORDER BY rel_path";

const CONFIGURATION_BYTES_SQL: &str = "SELECT versions.rel_path, length(retained.source_bytes),
            CASE WHEN length(retained.source_bytes) <= ?5 THEN retained.source_bytes END, versions.file_present
     FROM workspace_file_versions AS versions
     LEFT JOIN workspace_input_sources AS retained ON retained.content_oid = versions.blob_oid
     WHERE versions.workspace_id = ?1 AND versions.lang = ?2 AND versions.generation = ?3
       AND versions.input_kind = 'configuration'
       AND versions.valid_from <= ?4 AND (versions.valid_until IS NULL OR ?4 < versions.valid_until)
     ORDER BY versions.rel_path
     LIMIT ?6";

pub const SELECTED_CONFIGURATION_MASK_SQL: &str = "SELECT EXISTS(
 SELECT 1 FROM temp.selected_resolution_overlay_masks mask
 CROSS JOIN workspace_file_versions version ON version.workspace_id=?1 AND version.lang='csharp'
 AND version.generation=?2 AND version.rel_path=mask.persisted_relative_path
 WHERE mask.storage_language='csharp' AND version.input_kind='configuration'
 AND version.valid_from<=?3 AND (version.valid_until IS NULL OR version.valid_until>?3))";

pub(super) const SELECTED_SOURCE_SQL: &str = "SELECT 1
     FROM workspace_file_versions
     WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3
       AND input_kind = 'source' AND rel_path = ?4
       AND valid_from <= ?5 AND (valid_until IS NULL OR ?5 < valid_until)";

pub(super) const MEMBERSHIP_COVERAGE_SQL: &str = "SELECT NOT EXISTS(
 SELECT 1 FROM csharp_compilation_membership_coverage WHERE set_id=?1 AND membership_complete=0)";

pub(super) const OPEN_INVENTORIES_SQL: &str = "WITH RECURSIVE reach(compilation_id) AS (
 SELECT compilation_id FROM csharp_compilations WHERE compilation_id=?1 AND set_id=?2 UNION SELECT edge.target_compilation_id FROM reach
 CROSS JOIN csharp_project_references edge ON edge.from_compilation_id=reach.compilation_id)
 SELECT compilation.compilation_id,compilation.project_path,
 json(compilation.inventory_gap_indices)
 FROM reach CROSS JOIN csharp_compilations compilation USING(compilation_id)
 WHERE compilation.inventory_open=1 AND compilation.set_id=?2 ORDER BY compilation.compilation_id";

/// Every compilation `?1` reaches over any edge, with whether its direct
/// references and declaration inventory are complete: the bound on what
/// `?1` can possibly see, including the proof required for a negative.
// Keep reachable nodes outermost even when representative statistics inflate
// the recursive CTE estimate after its captured-set root seek. The recursive
// inventory and visibility walks use the same frontier-first ordering.
pub(super) const REFERENCE_CLOSURE_SQL: &str = "WITH RECURSIVE reach(compilation_id) AS (
         SELECT compilation_id FROM csharp_compilations WHERE compilation_id=?1 AND set_id=?2
         UNION
         SELECT edges.target_compilation_id
         FROM reach
         CROSS JOIN csharp_project_references AS edges ON edges.from_compilation_id = reach.compilation_id
     )
     SELECT compilations.compilation_id,
            compilations.references_complete AND NOT compilations.inventory_open AS complete
     FROM reach
     CROSS JOIN csharp_compilations AS compilations
     WHERE compilations.compilation_id = reach.compilation_id
       AND compilations.set_id = ?2";

/// The compilations `?1` provably sees: itself, its direct edges, and edges
/// beyond them only while both `?1` and each intermediate project flow
/// references transitively.
pub(super) const VISIBLE_CLOSURE_SQL: &str = "WITH RECURSIVE reach(compilation_id, expand) AS (
         SELECT compilation_id, 1 FROM csharp_compilations WHERE compilation_id=?1 AND set_id=?2
         UNION
         SELECT edges.target_compilation_id,
                targets.transitive_flow
                  AND (SELECT root.transitive_flow FROM csharp_compilations AS root
                       WHERE root.compilation_id = ?1 AND root.set_id=?2)
         FROM reach
         JOIN csharp_project_references AS edges
           ON edges.from_compilation_id = reach.compilation_id
         CROSS JOIN csharp_compilations AS targets
           ON targets.compilation_id = edges.target_compilation_id
         WHERE reach.expand
     )
     SELECT compilation_id FROM reach";

pub(super) const PROJECT_COUNT_SQL: &str = "SELECT count(*)
     FROM csharp_compilations
     WHERE set_id = ?1 AND project_path IS NOT NULL";

pub(super) const UNSELECTED_INCLUDE_SQL: &str = "SELECT EXISTS(
         SELECT 1 FROM csharp_compilation_items AS items
         WHERE items.set_id = ?1 AND items.kind = 'include'
           AND NOT EXISTS(
               SELECT 1 FROM workspace_file_versions AS versions
               WHERE versions.workspace_id = ?2 AND versions.lang = ?3
                 AND versions.generation = ?4 AND versions.input_kind = 'source'
                 AND versions.rel_path = items.rel_path
                 AND versions.valid_from <= ?5
                 AND (versions.valid_until IS NULL OR ?5 < versions.valid_until)))";

/// Derive and select this revision's compilation membership, in the
/// transaction that publishes the revision.
pub(super) fn publish(tx: &Transaction<'_>, snapshot: &WorkspaceSnapshotId) -> Result<()> {
    if snapshot.lang != STORAGE_LANGUAGE {
        return Ok(());
    }
    let Some(_support) = super::store_language_support(crate::analyzer::Language::CSharp) else {
        return Ok(());
    };
    // Legacy empty probes have unknown presence. Refuse before consulting any
    // retained selection or set identity, even when a file cap omits the row.
    let unvalidated: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM workspace_file_versions WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND input_kind='configuration' AND file_present IS NULL AND valid_from<=?4 AND (valid_until IS NULL OR ?4<valid_until))",
        snapshot_params(snapshot), |row| row.get(0),
    )?;
    if unvalidated {
        return Ok(());
    }
    let selected = selected_set_record(tx, snapshot)?.map(|(_, version)| version);
    if selected == Some(derivation_identity()) {
        return Ok(());
    }

    let mut identities = Vec::new();
    {
        let mut statement = tx.prepare_cached(CONFIGURATION_IDENTITIES_SQL)?;
        let mut rows = statement.query(snapshot_params(snapshot))?;
        while let Some(row) = rows.next()? {
            identities.push((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<bool>>(2)?
                    .expect("selected inputs validated presence"),
            ));
        }
    }
    // Capture records an input it could neither read nor prove absent beside,
    // never among, the retained identities; both streams are in path order.
    let unavailable =
        super::workspace_inputs::read_selected_unavailable_configuration(tx, snapshot)?;
    validate_unavailable_inputs(
        &unavailable,
        identities.iter().map(|(path, _, _)| path.as_str()),
    )?;
    let input_digest = compilation_input_digest_with_unavailable(
        identities
            .iter()
            .map(|(path, oid, present)| (path.as_str(), oid.as_str(), *present)),
        unavailable
            .iter()
            .map(|input| (input.rel_path.as_str(), input.cause)),
    );
    let set_id = if let Some(set_id) = existing_set(
        tx,
        &snapshot.workspace_id,
        snapshot.generation,
        &input_digest,
    )? {
        set_id
    } else {
        let Some((inputs, store_gaps)) = selected_inputs(tx, snapshot, &unavailable)? else {
            return Ok(());
        };
        let Some(set_id) = derive_set(
            tx,
            &snapshot.workspace_id,
            snapshot.generation,
            &input_digest,
            &inputs,
            store_gaps,
        )?
        else {
            return Ok(());
        };
        set_id
    };
    tx.execute(
        "INSERT INTO csharp_compilation_selections(workspace_id, lang, generation, revision, set_id)
         VALUES(?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(workspace_id, lang, generation, revision) DO UPDATE SET set_id = excluded.set_id",
        params![
            snapshot.workspace_id.as_str(),
            snapshot.lang,
            snapshot.generation.0,
            snapshot.revision,
            set_id.id
        ],
    )?;
    Ok(())
}

fn existing_set(
    conn: &Connection,
    workspace_id: &super::WorkspaceId,
    generation: super::GenerationId,
    input_digest: &[u8; 32],
) -> Result<Option<CSharpCompilationSetRef>> {
    Ok(conn
        .query_row(
            EXISTING_SET_SQL,
            params![
                workspace_id.as_str(),
                STORAGE_LANGUAGE,
                generation.0,
                derivation_identity(),
                input_digest.as_slice()
            ],
            |row| {
                Ok(CSharpCompilationSetRef {
                    id: row.get(0)?,
                    output_digest: row.get(1)?,
                })
            },
        )
        .optional()?)
}

fn derive_set(
    tx: &Transaction<'_>,
    workspace_id: &super::WorkspaceId,
    generation: super::GenerationId,
    input_digest: &[u8; 32],
    inputs: &[CSharpConfigurationInput],
    mut store_gaps: Vec<CSharpCompilationGap>,
) -> Result<Option<CSharpCompilationSetRef>> {
    if let Some(set_id) = existing_set(tx, workspace_id, generation, input_digest)? {
        return Ok(Some(set_id));
    }
    let Some(support) = super::store_language_support(crate::analyzer::Language::CSharp) else {
        return Ok(None);
    };
    let Some(mut facts) = support.csharp_compilation_facts(inputs) else {
        return Ok(None);
    };
    if !store_gaps.is_empty() {
        let first_gap = facts.gaps.len();
        for compilation in &mut facts.compilations {
            let indices = (first_gap..first_gap + store_gaps.len()).collect::<Vec<_>>();
            compilation.inventory_gap_indices.extend(&indices);
            compilation.items.push(CSharpCompileItem {
                kind: CSharpCompileItemKind::OpenTree,
                rel_path: String::new(),
                excluded_trees: Vec::new(),
                gap_indices: indices,
            });
            compilation.metadata.assembly_name = None;
            compilation.metadata.global_usings_complete = false;
            compilation.metadata.internals_visible_to_complete = false;
        }
        facts.gaps.append(&mut store_gaps);
    }
    Ok(Some(insert_set(
        tx,
        workspace_id,
        generation,
        input_digest,
        &facts,
    )?))
}

fn snapshot_params(snapshot: &WorkspaceSnapshotId) -> (&str, &str, i64, i64) {
    (
        snapshot.workspace_id.as_str(),
        snapshot.lang.as_str(),
        snapshot.generation.0,
        snapshot.revision,
    )
}

/// The revision's configuration inputs within the publication caps, plus a
/// gap for each cap that omitted inputs. `None` when a selected input has no
/// retained bytes.
fn selected_inputs(
    tx: &Transaction<'_>,
    snapshot: &WorkspaceSnapshotId,
    unavailable: &[UnavailableConfigurationInput],
) -> Result<Option<(Vec<CSharpConfigurationInput>, Vec<CSharpCompilationGap>)>> {
    let mut statement = tx.prepare_cached(CONFIGURATION_BYTES_SQL)?;
    let rows = statement.query_map(
        params![
            snapshot.workspace_id.as_str(),
            snapshot.lang,
            snapshot.generation.0,
            snapshot.revision,
            MAX_CONFIGURATION_FILE_BYTES,
            MAX_CONFIGURATION_FILES.saturating_add(1)
        ],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<usize>>(1)?,
                row.get::<_, Option<Vec<u8>>>(2)?,
                row.get::<_, Option<bool>>(3)?,
            ))
        },
    )?;
    bounded_configuration_inputs(rows.map(|row| row.map_err(Into::into)), unavailable)
}

/// `unavailable` must be strictly increasing by path and disjoint from the
/// retained input paths, which are also strictly increasing.
fn validate_unavailable_inputs<'a>(
    unavailable: &[UnavailableConfigurationInput],
    retained: impl IntoIterator<Item = &'a str>,
) -> Result<()> {
    if let Some(pair) = unavailable
        .windows(2)
        .find(|pair| pair[0].rel_path >= pair[1].rel_path)
    {
        return Err(StoreError::corrupt(format!(
            "unavailable C# configuration inputs are not strictly ordered: {pair:?}"
        )));
    }
    let mut retained = retained.into_iter().peekable();
    for input in unavailable {
        while retained
            .next_if(|path| *path < input.rel_path.as_str())
            .is_some()
        {}
        if retained.peek() == Some(&input.rel_path.as_str()) {
            return Err(StoreError::corrupt(format!(
                "C# configuration input is both retained and unavailable: {}",
                input.rel_path
            )));
        }
    }
    Ok(())
}

type ConfigurationRow = (String, Option<usize>, Option<Vec<u8>>, Option<bool>);

/// Merge the retained rows and the unavailable inputs, both in path order,
/// under the file and byte caps. An unavailable input is an input with no
/// bytes; it counts toward the file cap and adds nothing to the byte total.
fn bounded_configuration_inputs(
    rows: impl IntoIterator<Item = Result<ConfigurationRow>>,
    unavailable: &[UnavailableConfigurationInput],
) -> Result<Option<(Vec<CSharpConfigurationInput>, Vec<CSharpCompilationGap>)>> {
    let mut inputs = Vec::new();
    let mut gaps = Vec::new();
    let mut total = 0_usize;
    let mut rows = rows.into_iter().peekable();
    let mut unavailable = unavailable.iter().peekable();
    loop {
        let take_unavailable = match (rows.peek(), unavailable.peek()) {
            (None, None) => break,
            (None, Some(_)) => true,
            (Some(_), None) | (Some(Err(_)), _) => false,
            (Some(Ok((path, ..))), Some(input)) => match input.rel_path.cmp(path) {
                std::cmp::Ordering::Less => true,
                std::cmp::Ordering::Equal => {
                    return Err(StoreError::corrupt(format!(
                        "C# configuration input is both retained and unavailable: {path}"
                    )));
                }
                std::cmp::Ordering::Greater => false,
            },
        };
        if take_unavailable {
            let input = unavailable.next().expect("peeked an unavailable input");
            if inputs.len() == MAX_CONFIGURATION_FILES {
                gaps.push(CSharpCompilationGap {
                    code: CONFIGURATION_FILE_CAP.into(),
                    path: input.rel_path.clone(),
                    evidence: format!("more than {MAX_CONFIGURATION_FILES} configuration inputs"),
                });
                break;
            }
            inputs.push(CSharpConfigurationInput {
                rel_path: input.rel_path.clone(),
                source: CSharpConfigurationSource::Unavailable(input.cause),
            });
            continue;
        }
        let (rel_path, length, source, present) = rows.next().expect("peeked a retained row")?;
        let Some(present) = present else {
            return Ok(None);
        };
        if inputs.len() == MAX_CONFIGURATION_FILES {
            gaps.push(CSharpCompilationGap {
                code: CONFIGURATION_FILE_CAP.into(),
                path: rel_path,
                evidence: format!("more than {MAX_CONFIGURATION_FILES} configuration inputs"),
            });
            break;
        }
        let Some(length) = length else {
            return Ok(None);
        };
        let source = match source {
            Some(source) if total.saturating_add(length) <= MAX_CONFIGURATION_TOTAL_BYTES => {
                total += length;
                Some(source)
            }
            Some(_) => {
                gaps.push(CSharpCompilationGap {
                    code: CONFIGURATION_TOTAL_BYTE_CAP.into(),
                    path: rel_path.clone(),
                    evidence: format!(
                        "configuration inputs exceed {MAX_CONFIGURATION_TOTAL_BYTES} bytes"
                    ),
                });
                None
            }
            None => None,
        };
        let source = if !present {
            CSharpConfigurationSource::Absent
        } else {
            source
                .map(|bytes| CSharpConfigurationSource::Bytes(bytes.into_boxed_slice()))
                .unwrap_or(CSharpConfigurationSource::Capped)
        };
        inputs.push(CSharpConfigurationInput { rel_path, source });
    }
    Ok(Some((inputs, gaps)))
}

fn insert_set(
    tx: &Transaction<'_>,
    workspace_id: &super::WorkspaceId,
    generation: super::GenerationId,
    input_digest: &[u8; 32],
    facts: &CSharpCompilationFacts,
) -> Result<CSharpCompilationSetRef> {
    let mut output = CanonicalHasher::new(b"bifrost-csharp-compilation-rules:v2");

    for compilation in &facts.compilations {
        output.field(
            "project",
            compilation.project_path.as_deref().unwrap_or("").as_bytes(),
        );
        output.field("implicit", &[u8::from(compilation.project_path.is_none())]);
        output.field(
            "references_complete",
            &[u8::from(compilation.references_complete)],
        );
        output.field("transitive_flow", &[u8::from(compilation.transitive_flow)]);
        output.field("symbols", &compilation.symbols.digest());
        let metadata = &compilation.metadata;
        output.field(
            "assembly_name",
            &serde_json::to_vec(&metadata.assembly_name).expect("name serializes"),
        );
        output.field(
            "global_usings",
            &serde_json::to_vec(&metadata.global_usings).expect("usings serialize"),
        );
        output.field(
            "global_usings_complete",
            &[u8::from(metadata.global_usings_complete)],
        );
        output.field(
            "internals_visible_to",
            &serde_json::to_vec(&metadata.internals_visible_to).expect("friends serialize"),
        );
        output.field(
            "internals_visible_to_complete",
            &[u8::from(metadata.internals_visible_to_complete)],
        );
        output.field(
            "inventory_gap_indices",
            &serde_json::to_vec(&compilation.inventory_gap_indices).expect("indices serialize"),
        );
        for item in &compilation.items {
            output.field(
                "gap_indices",
                &serde_json::to_vec(&item.gap_indices).expect("indices serialize"),
            );
            output.field(item.kind.label(), item.rel_path.as_bytes());
            for excluded in &item.excluded_trees {
                output.field("excluded_tree", excluded.as_bytes());
            }
        }
        for reference in &compilation.references {
            output.field("reference", reference.as_bytes());
        }
    }
    // Gaps are caller-visible through `gaps()`, so they are output too.
    for gap in &facts.gaps {
        output.field("gap_code", gap.code.as_bytes());
        output.field("gap_path", gap.path.as_bytes());
        output.field("gap_evidence", gap.evidence.as_bytes());
    }
    let output_digest = output.finish();
    let gaps = serde_json::to_string(
        &facts
            .gaps
            .iter()
            .map(|gap| [&gap.code, &gap.path, &gap.evidence])
            .collect::<Vec<_>>(),
    )
    .expect("string triples serialize");
    tx.execute(
        "INSERT INTO csharp_compilation_sets(
           workspace_id, lang, generation, derivation_identity, input_digest, output_digest,
           gaps
         ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, jsonb(?7))",
        params![
            workspace_id.as_str(),
            STORAGE_LANGUAGE,
            generation.0,
            derivation_identity(),
            input_digest.as_slice(),
            output_digest.as_slice(),
            gaps
        ],
    )?;
    let set_id = tx.last_insert_rowid();

    let mut ids = crate::hash::HashMap::default();
    {
        let mut insert = tx.prepare_cached(
            "INSERT INTO csharp_compilations(
               set_id, project_path, references_complete, transitive_flow,
               assembly_name, global_usings_complete, internals_visible_to_complete,
               global_usings, internals_visible_to, configuration, target_framework,
               symbols_closed, open_reason, symbol_set_digest, inventory_open, inventory_gap_indices, named_open_symbols
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, jsonb(?8), jsonb(?9), ?10, ?11, ?12, ?13, ?14, ?15, jsonb(?16), jsonb(?17))",
        )?;
        let mut items = tx.prepare_cached(
            "INSERT INTO csharp_compilation_items(
               compilation_id, ordinal, set_id, kind, rel_path, excluded_trees, gap_indices
             ) VALUES(?1, ?2, ?3, ?4, ?5, jsonb(?6), jsonb(?7))",
        )?;
        for compilation in &facts.compilations {
            assert!(
                compilation
                    .inventory_gap_indices
                    .iter()
                    .all(|&index| index < facts.gaps.len()),
                "inventory gap indices are canonical"
            );
            assert!(
                compilation.items.iter().all(|item| item
                    .gap_indices
                    .iter()
                    .all(|index| compilation.inventory_gap_indices.contains(index))),
                "every open item opens its inventory"
            );
            insert.execute(params![
                set_id,
                compilation.project_path,
                compilation.references_complete,
                compilation.transitive_flow,
                compilation.metadata.assembly_name,
                compilation.metadata.global_usings_complete,
                compilation.metadata.internals_visible_to_complete,
                serde_json::to_string(&compilation.metadata.global_usings)
                    .expect("usings serialize"),
                serde_json::to_string(&compilation.metadata.internals_visible_to)
                    .expect("friends serialize"),
                compilation.symbols.configuration,
                compilation.symbols.target_framework,
                compilation.symbols.open_reason.is_none(),
                compilation.symbols.open_reason,
                compilation.symbols.digest().as_slice(),
                !compilation.inventory_gap_indices.is_empty(),
                serde_json::to_string(&compilation.inventory_gap_indices)
                    .expect("indices serialize"),
                serde_json::to_string(&compilation.symbols.named_open).expect("symbols serialize")
            ])?;
            let compilation_id = tx.last_insert_rowid();
            for (symbol, source) in &compilation.symbols.symbols {
                tx.execute(
                    "INSERT INTO csharp_compilation_symbols(compilation_id, symbol, source) VALUES(?1, ?2, ?3)",
                    params![compilation_id, symbol, source],
                )?;
            }
            if let Some(path) = compilation.project_path.as_deref() {
                assert!(
                    ids.insert(
                        (path, compilation.symbols.target_framework.as_deref()),
                        compilation_id
                    )
                    .is_none(),
                    "one compilation per project and framework: {path}"
                );
            }
            for (ordinal, item) in compilation.items.iter().enumerate() {
                let excluded_trees = matches!(
                    item.kind,
                    CSharpCompileItemKind::IncludeTree
                        | CSharpCompileItemKind::DefaultTree
                        | CSharpCompileItemKind::OpenTree
                )
                .then(|| serde_json::to_string(&item.excluded_trees).expect("strings serialize"));
                items.execute(params![
                    compilation_id,
                    ordinal,
                    set_id,
                    item.kind.label(),
                    item.rel_path,
                    excluded_trees,
                    serde_json::to_string(&item.gap_indices).expect("indices serialize")
                ])?;
            }
        }
    }
    let mut edges = tx.prepare_cached(
        "INSERT OR IGNORE INTO csharp_project_references(from_compilation_id, target_compilation_id)
         VALUES(?1, ?2)",
    )?;
    for compilation in &facts.compilations {
        let Some(path) = compilation.project_path.as_deref() else {
            assert!(
                compilation.references.is_empty(),
                "the implicit compilation has no references"
            );
            continue;
        };
        for reference in &compilation.references {
            // Multi-target references must have been retained as typed open
            // edges by evaluation until nearest-framework selection is available.
            let mut targets = ids.iter().filter(|((project, _), _)| *project == reference);
            let (_, target) = targets.next().unwrap_or_else(|| {
                panic!("{path} references {reference}, which is not a compilation in its set")
            });
            if targets.next().is_some() {
                assert!(
                    !compilation.references_complete,
                    "an ambiguous framework reference cannot be complete"
                );
                continue;
            }
            edges.execute(params![
                ids[&(path, compilation.symbols.target_framework.as_deref())],
                target
            ])?;
        }
    }
    Ok(CSharpCompilationSetRef {
        id: set_id,
        output_digest,
    })
}

/// One revision's selected compilation rules, read per demand.
pub struct SelectedCSharpCompilations<'a> {
    conn: ReaderGuard<'a>,
    snapshot: WorkspaceSnapshotId,
    set_id: i64,
    output_digest: [u8; 32],
    input_digest: [u8; 32],
    // Derived predicate of this immutable selected set; never declaration authority.
    membership_capped: bool,
    index: Arc<CSharpRuleIndex>,
}

pub use brokk_bifrost_resolution::store_csharp_api::SelectedCSharpCompilationConfiguration;

impl AnalyzerStore {
    /// The current-format compilation set selected by this retained snapshot.
    #[doc(hidden)]
    pub fn csharp_selected_compilation_set(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<Option<CSharpCompilationSetRef>> {
        let conn = self.revision_read(&super::WorkspaceSnapshots::from_iter([(
            snapshot.lang.clone(),
            snapshot.clone(),
        )]))?;
        selected_set(&conn, snapshot)
    }

    /// Read one owner's evaluator inputs without retaining a compilation index.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn csharp_owner_environment(
        &self,
        captured: CSharpCompilationSetRef,
        compilation_id: i64,
    ) -> Result<Option<CSharpOwnerEnvironment>> {
        let mut conn = self.read_conn()?;
        conn.with_read_transaction(|conn| {
            rule_index::with_captured_set(conn, captured, |_validated| {
                let mut statement = conn.prepare_cached(OWNER_ENVIRONMENT_SQL)?;
                let mut rows = statement.query(params![compilation_id, captured.id])?;
                let Some(row) = rows.next()? else {
                    return Ok(None);
                };
                // NUL cannot occur in a workspace path on any supported platform.
                // This reserved loose owner key is distinct from the evaluator's empty no-owner key.
                let owner_key = row
                    .get::<_, Option<String>>(0)?
                    .unwrap_or_else(|| "\0loose".into());
                let owner_key = framework_qualified_label(
                    owner_key,
                    row.get::<_, Option<String>>(5)?.as_deref(),
                );
                let open_reason: Option<String> = row.get(2)?;
                let closed = validate_symbol_closure(row.get(1)?, open_reason.as_deref())?;
                let mut environment = CSharpOwnerEnvironment {
                    owner_key,
                    symbols: Vec::new(),
                    named_open: serde_json::from_str(&row.get::<_, String>(4)?).map_err(|e| {
                        super::StoreError::corrupt(format!("invalid C# named open symbols: {e}"))
                    })?,
                    closed,
                    open_reason,
                };
                if let Some(symbol) = row.get::<_, Option<String>>(3)? {
                    environment.symbols.push(symbol);
                }
                while let Some(row) = rows.next()? {
                    if let Some(symbol) = row.get::<_, Option<String>>(3)? {
                        environment.symbols.push(symbol);
                    }
                }
                Ok(Some(environment))
            })
        })
    }

    /// Count missing decisions at a process's first read of this generation.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn csharp_missing_decision_count(
        &self,
        workspace: &WorkspaceId,
        generation: GenerationId,
    ) -> Result<u64> {
        let conn = self.read_conn()?;
        Ok(conn.query_row(
            MISSING_DECISIONS_SQL,
            params![workspace.as_str(), generation.0],
            |row| row.get(0),
        )?)
    }

    /// Revisioned C# source refusals in the selected snapshot, keyed by path.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn csharp_selected_refusal_paths(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<crate::hash::HashMap<String, git2::Oid>> {
        let conn = self.read_conn()?;
        let mut statement = conn.prepare_cached(SELECTED_REFUSAL_PATHS_SQL)?;
        let rows = statement.query_map(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.lang,
                snapshot.generation.0,
                snapshot.revision
            ],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )?;
        let mut refusals = crate::hash::HashMap::default();
        for row in rows {
            let (path, blob): (String, String) = row?;
            let oid = blob.parse().map_err(|error| {
                StoreError::corrupt(format!("invalid source refusal blob OID {blob:?}: {error}"))
            })?;
            refusals.insert(path, oid);
        }
        Ok(refusals)
    }

    /// The decision attached to this path in the specified retained revision.
    /// None means no selected source version; Some(None) means a corrupt C#
    /// source version without its required decision.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn csharp_selected_file_decision(
        &self,
        snapshot: &WorkspaceSnapshotId,
        rel_path: &str,
    ) -> Result<Option<Option<FileVersionDecision>>> {
        let conn = self.read_conn()?;
        conn.query_row(
            SELECTED_FILE_DECISION_SQL,
            params![
                snapshot.workspace_id.as_str(),
                snapshot.lang,
                snapshot.generation.0,
                rel_path,
                snapshot.revision
            ],
            |row| decode_file_decision(row, 0),
        )
        .optional()
        .map_err(Into::into)
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn csharp_file_version_decision(
        &self,
        snapshot: &WorkspaceSnapshotId,
        rel_path: &str,
    ) -> Result<Option<FileVersionDecision>> {
        let conn = self.read_conn()?;
        Ok(conn
            .query_row(
                FILE_DECISION_SQL,
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.lang,
                    snapshot.generation.0,
                    rel_path,
                    snapshot.revision
                ],
                |row| decode_file_decision(row, 0),
            )
            .optional()?
            .flatten())
    }

    pub fn unseen_branch_files(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<Vec<UnseenBranchFile>> {
        assert_eq!(snapshot.lang, "csharp");
        let conn = self.checkout_read_conn()?;
        read_unseen_branch_files(&conn, snapshot)
    }

    /// Inventory-first certificate and the published nonempty chains from one read transaction.
    pub fn csharp_selected_unseen_branch_census(
        &self,
        snapshot: &WorkspaceSnapshotId,
        captured_generation: GenerationId,
        overlay_paths: &[String],
    ) -> Result<SelectedUnseenBranchCensus> {
        assert_eq!(snapshot.lang, "csharp");
        assert_eq!(captured_generation, snapshot.generation);
        let mut conn = self.checkout_read_conn()?;
        let tx = conn.transaction()?;
        super::require_current_generation(&tx, "csharp", captured_generation)?;
        let overlays = serde_json::to_string(overlay_paths).expect("overlay paths serialize");
        let mut stmt = tx.prepare_cached(UNCERTIFIED_SELECTED_CSHARP_SQL)?;
        let mut paths = stmt.query(params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision,
            overlays
        ])?;
        let mut uncertified_count = 0u64;
        let mut sample = Vec::new();
        while let Some(row) = paths.next()? {
            uncertified_count += 1;
            if sample.len() < 5 {
                sample.push(row.get(0)?);
            }
        }
        drop(paths);
        drop(stmt);
        let mut rows = read_unseen_branch_files(&tx, snapshot)?;
        let overlay_set: crate::hash::HashSet<&str> =
            overlay_paths.iter().map(String::as_str).collect();
        rows.retain(|row| !overlay_set.contains(row.rel_path.as_str()));
        tx.commit()?;
        Ok(SelectedUnseenBranchCensus {
            uncertified_count,
            sample,
            rows,
        })
    }
}

pub use brokk_bifrost_resolution::store_csharp_api::SelectedUnseenBranchCensus;

fn read_unseen_branch_files(
    conn: &rusqlite::Connection,
    snapshot: &WorkspaceSnapshotId,
) -> Result<Vec<UnseenBranchFile>> {
    let mut stmt = conn.prepare_cached(UNSEEN_BRANCH_FILES_SQL)?;
    let rows = stmt.query_map(
        params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision
        ],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                UndecidedChainRow {
                    chain: row.get(2)?,
                    directive_start: row.get(3)?,
                    directive_end: row.get(4)?,
                    omitted_nonblank: row.get(5)?,
                    invalid_condition: row.get(6)?,
                    unknown_symbols: serde_json::from_str(&row.get::<_, String>(7)?).map_err(
                        |e| {
                            rusqlite::Error::FromSqlConversionFailure(
                                7,
                                rusqlite::types::Type::Text,
                                Box::new(e),
                            )
                        },
                    )?,
                    open_reasons: serde_json::from_str(&row.get::<_, String>(8)?).map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            8,
                            rusqlite::types::Type::Text,
                            Box::new(e),
                        )
                    })?,
                    disagreeing_owners: serde_json::from_str(&row.get::<_, String>(9)?).map_err(
                        |e| {
                            rusqlite::Error::FromSqlConversionFailure(
                                9,
                                rusqlite::types::Type::Text,
                                Box::new(e),
                            )
                        },
                    )?,
                },
            ))
        },
    )?;
    let mut rows = rows.collect::<rusqlite::Result<Vec<_>>>()?;
    rows.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.chain.cmp(&b.2.chain)));
    let mut files: Vec<UnseenBranchFile> = Vec::new();
    for row in rows {
        let (rel_path, variant, chain) = row;
        let variant: [u8; 32] = variant
            .try_into()
            .map_err(|_| super::StoreError::corrupt("invalid C# variant digest"))?;
        if files.last().is_none_or(|file| file.rel_path != rel_path) {
            files.push(UnseenBranchFile {
                rel_path,
                variant,
                chains: Vec::new(),
            });
        }
        files
            .last_mut()
            .expect("one file pushed")
            .chains
            .push(chain);
    }
    Ok(files)
}

impl AnalyzerStore {
    /// Referenced symbols of the exact immutable variant, in symbol order.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn csharp_referenced_symbols(&self, key: &crate::gitblob::BlobKey) -> Result<Vec<String>> {
        let conn = self.read_conn()?;
        let mut statement = conn.prepare_cached(REFERENCED_SYMBOLS_SQL)?;
        Ok(statement
            .query_map(params![key.oid.to_string(), key.lang, key.variant], |row| {
                row.get(0)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Persist a content-addressed compilation set before publishing a revision.
    /// Inputs must be ordered by unique workspace-relative path, as in capture.
    /// No revision or selection row is created. None means the C# producer is unavailable.
    #[doc(hidden)]
    pub fn derive_csharp_compilation_set(
        &self,
        workspace_id: &super::WorkspaceId,
        generation: super::GenerationId,
        captured: &[super::workspace_inputs::WorkspaceConfigurationInput],
        unavailable: &[UnavailableConfigurationInput],
    ) -> Result<Option<CSharpCompilationSetRef>> {
        let captured: Vec<_> = captured
            .iter()
            .map(|input| CSharpCapturedConfigurationInput {
                relative_path: &input.relative_path,
                content_oid: input.content_oid(),
                source_bytes: input.source_bytes(),
                file_present: input.file_present,
            })
            .collect();
        self.derive_csharp_compilation_set_from_inputs(
            workspace_id,
            generation,
            &captured,
            unavailable,
        )
    }

    pub(crate) fn derive_csharp_compilation_set_from_inputs(
        &self,
        workspace_id: &super::WorkspaceId,
        generation: super::GenerationId,
        captured: &[CSharpCapturedConfigurationInput<'_>],
        unavailable: &[UnavailableConfigurationInput],
    ) -> Result<Option<CSharpCompilationSetRef>> {
        validate_unavailable_inputs(
            unavailable,
            captured.iter().map(|input| input.relative_path),
        )?;
        let mut identities = Vec::with_capacity(captured.len());
        let mut previous: Option<&str> = None;
        for input in captured {
            assert!(
                previous.is_none_or(|path| path < input.relative_path),
                "configuration inputs must be ordered by unique path"
            );
            previous = Some(input.relative_path);
            let derived_oid = git2::Oid::hash_object(git2::ObjectType::Blob, input.source_bytes)
                .map_err(|error| {
                    StoreError::new(format!("hashing C# configuration input: {error}"))
                })?;
            if input.content_oid != derived_oid {
                return Err(StoreError::corrupt(format!(
                    "C# configuration input OID mismatch for {}",
                    input.relative_path
                )));
            }
            if !input.file_present && !input.source_bytes.is_empty() {
                return Err(StoreError::corrupt(format!(
                    "absent C# configuration input has bytes for {}",
                    input.relative_path
                )));
            }
            identities.push((
                input.relative_path,
                derived_oid.to_string(),
                input.file_present,
            ));
        }
        let input_digest = compilation_input_digest_with_unavailable(
            identities
                .iter()
                .map(|(path, oid, present)| (*path, oid.as_str(), *present)),
            unavailable
                .iter()
                .map(|input| (input.rel_path.as_str(), input.cause)),
        );
        let (inputs, gaps) = bounded_configuration_inputs(
            captured.iter().map(|input| {
                let bytes = input.source_bytes;
                Ok((
                    input.relative_path.to_owned(),
                    Some(bytes.len()),
                    (bytes.len() <= MAX_CONFIGURATION_FILE_BYTES).then(|| bytes.to_vec()),
                    Some(input.file_present),
                ))
            }),
            unavailable,
        )?
        .expect("captured configuration inputs retain their bytes");
        let workspace_id = workspace_id.clone();
        self.conn.execute(move |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            super::require_current_generation(&tx, STORAGE_LANGUAGE, generation)?;
            let set = derive_set(&tx, &workspace_id, generation, &input_digest, &inputs, gaps)?;
            tx.commit()?;
            Ok(set)
        })
    }

    /// Owners of a candidate from the build's inventory, before revision publication.
    /// The caller supplies a captured inventory path; this entry has no selected-source guard.
    /// None means the set is absent, obsolete or membership-capped.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn csharp_compilations_of_set(
        &self,
        set_id: i64,
        candidate_path: &str,
    ) -> Result<Option<CSharpMembership>> {
        let mut conn = self.read_conn()?;
        // A captured set has no revision lease: keep its fence check and full
        // inventory load in one WAL snapshot, or refuse a reclaiming owner.
        conn.with_read_transaction(|conn| {
            let complete = conn
                .query_row(
                    SET_MEMBERSHIP_SQL,
                    params![set_id, derivation_identity()],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?;
            if complete.is_none() {
                return Ok(None);
            }
            let digest = conn.query_row(
                "SELECT output_digest FROM csharp_compilation_sets WHERE set_id=?1",
                [set_id],
                |row| row.get(0),
            )?;
            let index = CSharpRuleIndex::load(conn, self.retention_budget(), set_id, digest)?;
            if index.membership_capped() {
                return Ok(None);
            }
            Ok(Some(index.membership(candidate_path)))
        })
    }

    /// The compilation rules `snapshot` selects, or `None` when the revision
    /// has no selection that satisfies the validity rule.
    #[doc(hidden)]
    pub fn selected_csharp_compilations(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<Option<SelectedCSharpCompilations<'_>>> {
        let mut conn = self.revision_read(&super::WorkspaceSnapshots::from_iter([(
            snapshot.lang.clone(),
            snapshot.clone(),
        )]))?;
        let captured = conn.with_read_transaction(|conn| {
            let Some(set_id) = selected_set(conn, snapshot)? else {
                return Ok(None);
            };
            let index = CSharpRuleIndex::load(
                conn,
                self.retention_budget(),
                set_id.id,
                set_id.output_digest,
            )?;
            let membership_capped = index.membership_capped();
            let input_digest = selected_input_digest(conn, set_id.id)?;
            Ok(Some((set_id, index, input_digest, membership_capped)))
        })?;
        let Some((set_id, index, input_digest, membership_capped)) = captured else {
            return Ok(None);
        };
        Ok(Some(SelectedCSharpCompilations {
            conn,
            snapshot: snapshot.clone(),
            set_id: set_id.id,
            output_digest: set_id.output_digest,
            input_digest,
            membership_capped,
            index,
        }))
    }
}

fn selected_input_digest(conn: &Connection, set_id: i64) -> Result<[u8; 32]> {
    Ok(conn.query_row(
        "SELECT input_digest FROM csharp_compilation_sets WHERE set_id=?1",
        [set_id],
        |row| row.get(0),
    )?)
}

fn selected_set_record(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
) -> Result<Option<(CSharpCompilationSetRef, [u8; 32])>> {
    Ok(conn
        .query_row(SELECTED_SET_SQL, snapshot_params(snapshot), |row| {
            Ok((
                CSharpCompilationSetRef {
                    id: row.get(0)?,
                    output_digest: row.get(2)?,
                },
                row.get(1)?,
            ))
        })
        .optional()?)
}

fn selected_set(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
) -> Result<Option<CSharpCompilationSetRef>> {
    let selected = selected_set_record(conn, snapshot)?;
    let Some((set_id, _identity)) =
        selected.filter(|(_, identity)| *identity == derivation_identity())
    else {
        return Ok(None);
    };
    Ok(Some(set_id))
}

/// One operation's borrowed connection and shared immutable compilation rules.
/// The shared selection's connection is the one an operation already holds;
/// a second checkout would deadlock a test-only single-connection store. The production
/// owner keeps its ReaderGuard and delegates each read through this view.
pub(super) struct CSharpCompilationView<'a> {
    conn: &'a Connection,
    snapshot: &'a WorkspaceSnapshotId,
    set_id: i64,
    output_digest: [u8; 32],
    #[allow(dead_code)] // Consumed when the native read slice adds certification.
    input_digest: [u8; 32],
    // Derived predicate of this immutable selected set; never declaration authority.
    membership_capped: bool,
    index: Arc<CSharpRuleIndex>,
}

#[derive(Clone, Debug)]
pub(super) struct CSharpSelectedHandle {
    pub snapshot: WorkspaceSnapshotId,
    pub set_id: i64,
    pub output_digest: [u8; 32],
    pub input_digest: [u8; 32],
    pub membership_capped: bool,
    index: Arc<CSharpRuleIndex>,
}

impl PartialEq for CSharpSelectedHandle {
    fn eq(&self, other: &Self) -> bool {
        self.snapshot == other.snapshot
            && self.set_id == other.set_id
            && self.output_digest == other.output_digest
            && self.input_digest == other.input_digest
            && self.membership_capped == other.membership_capped
    }
}
impl Eq for CSharpSelectedHandle {}

#[derive(Debug)]
#[cfg_attr(not(any(test, feature = "test-support")), allow(dead_code))]
pub struct CertifiedCSharpHandle<'op>(
    pub(super) CSharpSelectedHandle,
    pub(super) std::marker::PhantomData<&'op ()>,
);

#[cfg(any(test, feature = "test-support"))]
impl<'op> CertifiedCSharpHandle<'op> {
    /// Direct reader fixtures only; production obtains this through certification.
    pub fn unchecked_for_test(
        conn: &'op Connection,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<Option<Self>> {
        Ok(
            CSharpCompilationView::selected(
                conn,
                snapshot,
                &RetentionBudget::for_test_capacity(0),
            )?
            .map(|view| Self(view.handle(), std::marker::PhantomData)),
        )
    }
}

impl SelectedCSharpCompilations<'_> {
    fn with_captured_read<T>(
        &self,
        read: impl FnOnce(CSharpCompilationView<'_>) -> Result<T>,
    ) -> Result<T> {
        let transaction = if self.conn.is_autocommit() {
            Some(self.conn.unchecked_transaction()?)
        } else {
            None
        };
        let result = read(self.view())?;
        if let Some(transaction) = transaction {
            transaction.commit()?;
        }
        Ok(result)
    }

    pub fn input_digest(&self) -> [u8; 32] {
        self.input_digest
    }
    /// Configuration rows for rendering one selected set in one request.
    pub fn configurations(&self) -> Result<Vec<SelectedCSharpCompilationConfiguration>> {
        self.with_captured_read(|view| {
            rule_index::with_captured_set(
                view.conn,
                CSharpCompilationSetRef {
                    id: self.set_id,
                    output_digest: self.output_digest,
                },
                |_validated| {
                    let mut statement = self.conn.prepare_cached(SELECTED_CONFIGURATIONS_SQL)?;
                    let mut rows = statement.query([self.set_id])?;
                    let mut configurations: Vec<SelectedCSharpCompilationConfiguration> =
                        Vec::new();
                    let mut last_compilation_id = None;
                    while let Some(row) = rows.next()? {
                        let project_path: Option<String> = row.get(0)?;
                        let compilation_id: i64 = row.get(6)?;
                        if last_compilation_id != Some(compilation_id) {
                            last_compilation_id = Some(compilation_id);
                            let open_reason: Option<String> = row.get(4)?;
                            let closed =
                                validate_symbol_closure(row.get(3)?, open_reason.as_deref())?;
                            configurations.push(SelectedCSharpCompilationConfiguration {
                                project_path,
                                configuration: row.get(1)?,
                                target_framework: row.get(2)?,
                                closed,
                                open_reason,
                                symbols: Vec::new(),
                                named_open: serde_json::from_str(&row.get::<_, String>(7)?)
                                    .map_err(|e| {
                                        super::StoreError::corrupt(format!(
                                            "invalid C# named open symbols: {e}"
                                        ))
                                    })?,
                            });
                        }
                        if let Some(symbol) = row.get(5)? {
                            configurations
                                .last_mut()
                                .expect("compilation row exists")
                                .symbols
                                .push(symbol);
                        }
                    }
                    for configuration in &mut configurations {
                        configuration.symbols.sort_unstable();
                    }
                    Ok(configurations)
                },
            )
        })
    }

    pub fn membership_capped(&self) -> bool {
        self.membership_capped
    }
    fn view(&self) -> CSharpCompilationView<'_> {
        CSharpCompilationView {
            conn: &self.conn,
            snapshot: &self.snapshot,
            set_id: self.set_id,
            output_digest: self.output_digest,
            input_digest: self.input_digest,
            membership_capped: self.membership_capped,
            index: self.index.clone(),
        }
    }

    /// Assembly and compilation-wide imports for one selected compilation.
    pub fn metadata(&self, compilation_id: i64) -> Result<Option<CSharpCompilationMetadata>> {
        self.with_captured_read(|view| view.metadata(compilation_id))
    }

    /// Whether the rules state all source membership.
    pub fn membership_complete(&self) -> Result<bool> {
        self.with_captured_read(|view| view.membership_complete())
    }

    /// Selected source memberships; None when membership is unproven.
    pub fn compilations_of(&self, rel_path: &str) -> Result<Option<CSharpMembership>> {
        self.with_captured_read(|view| view.compilations_of(rel_path))
    }

    pub fn open_inventories(&self, compilation: i64) -> Result<Vec<CSharpOpenInventory>> {
        self.with_captured_read(|view| view.open_inventories(compilation))
    }

    pub fn inventory_gaps(&self, compilation: i64) -> Result<Vec<CSharpCompilationGap>> {
        self.with_captured_read(|view| view.inventory_gaps(compilation))
    }

    /// All reference edges reachable from root, and their completeness.
    pub fn referenced_closure(&self, root: i64) -> Result<(Vec<i64>, bool)> {
        self.with_captured_read(|view| view.referenced_closure(root))
    }

    /// Compilations provably visible from root, including root itself.
    pub fn visible_closure(&self, root: i64) -> Result<Vec<i64>> {
        self.with_captured_read(|view| view.visible_closure(root))
    }

    /// Project count; zero denotes the implicit compilation.
    pub fn project_count(&self) -> Result<usize> {
        self.with_captured_read(|view| view.project_count())
    }

    /// Whether every explicit include selects a source in this revision.
    pub fn includes_selected(&self) -> Result<bool> {
        self.with_captured_read(|view| view.includes_selected())
    }

    /// The selected set's recorded diagnostic gaps.
    pub fn gaps(&self) -> Result<Vec<CSharpCompilationGap>> {
        self.with_captured_read(|view| view.gaps())
    }
}

pub use brokk_bifrost_resolution::store_csharp_api::CSharpOpenInventory;

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static SOURCE_ENUMERATION_RECOMPUTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn source_enumeration_recomputes_for_test() -> usize {
    SOURCE_ENUMERATION_RECOMPUTES.with(std::cell::Cell::get)
}

/// One file's placements. Open compilations never erase independent proven ones.
pub use brokk_bifrost_resolution::store_csharp_api::CSharpMembership;
pub use brokk_bifrost_resolution::store_csharp_api::CSharpOpenPlacement;
pub use brokk_bifrost_resolution::store_csharp_api::CSharpOpenRegion;
fn decode_gaps(encoded: &str) -> Result<Vec<CSharpCompilationGap>> {
    let rows: Vec<[String; 3]> = serde_json::from_str(encoded)
        .map_err(|e| super::StoreError::corrupt(format!("invalid C# gap pointers: {e}")))?;
    Ok(rows
        .into_iter()
        .map(|[code, path, evidence]| CSharpCompilationGap {
            code,
            path,
            evidence,
        })
        .collect())
}

/// Membership of a caller whose source authority is checked by the selection.
#[derive(Debug)]
pub(super) enum SelectedCSharpMembership {
    Proven(CSharpMembership),
    Unproven {
        #[cfg(any(test, feature = "test-support"))]
        code: &'static str,
        #[cfg(any(test, feature = "test-support"))]
        gaps: Vec<CSharpCompilationGap>,
        #[cfg(any(test, feature = "test-support"))]
        evidence: String,
    },
    #[cfg(any(test, feature = "test-support"))]
    NotSelected,
}

impl<'a> CSharpCompilationView<'a> {
    fn with_validated_set<T>(
        &self,
        read: impl FnOnce(&rule_index::ValidatedCSharpSet<'_>) -> Result<T>,
    ) -> Result<T> {
        rule_index::with_captured_set(
            self.conn,
            CSharpCompilationSetRef {
                id: self.set_id,
                output_digest: self.output_digest,
            },
            read,
        )
    }

    fn index(&self) -> &CSharpRuleIndex {
        self.index.validate(self.set_id, self.output_digest);
        &self.index
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn handle(&self) -> CSharpSelectedHandle {
        CSharpSelectedHandle {
            snapshot: self.snapshot.clone(),
            set_id: self.set_id,
            output_digest: self.output_digest,
            input_digest: self.input_digest,
            membership_capped: self.membership_capped,
            index: self.index.clone(),
        }
    }

    #[cfg_attr(not(any(test, feature = "test-support")), allow(dead_code))]
    pub(super) fn certified(
        conn: &'a Connection,
        snapshot: &'a WorkspaceSnapshotId,
        certified: &CertifiedCSharpHandle<'_>,
    ) -> Self {
        assert_eq!(snapshot, &certified.0.snapshot);
        Self {
            conn,
            snapshot,
            set_id: certified.0.set_id,
            output_digest: certified.0.output_digest,
            input_digest: certified.0.input_digest,
            membership_capped: certified.0.membership_capped,
            index: certified.0.index.clone(),
        }
    }
    // The native read slice consumes this captured identity.
    #[allow(dead_code)]
    pub(super) fn input_digest(&self) -> [u8; 32] {
        self.input_digest
    }
    pub(in crate::analyzer::store::csharp_compilation) fn selected(
        conn: &'a Connection,
        snapshot: &'a WorkspaceSnapshotId,
        budget: &RetentionBudget,
    ) -> Result<Option<Self>> {
        let Some(set_id) = selected_set(conn, snapshot)? else {
            return Ok(None);
        };
        let index = CSharpRuleIndex::load(conn, budget, set_id.id, set_id.output_digest)?;
        let membership_capped = index.membership_capped();
        Ok(Some(Self {
            conn,
            snapshot,
            set_id: set_id.id,
            output_digest: set_id.output_digest,
            input_digest: selected_input_digest(conn, set_id.id)?,
            membership_capped,
            index,
        }))
    }

    /// Assembly and compilation-wide imports for one member of this selection.
    pub(super) fn metadata(
        &self,
        compilation_id: i64,
    ) -> Result<Option<CSharpCompilationMetadata>> {
        rule_index::with_captured_set(
            self.conn,
            CSharpCompilationSetRef {
                id: self.set_id,
                output_digest: self.output_digest,
            },
            |_validated| {
                let row = self
                    .conn
                    .query_row(
                        COMPILATION_METADATA_SQL,
                        params![self.set_id, compilation_id],
                        |row| {
                            Ok((
                                row.get::<_, Option<String>>(0)?,
                                row.get::<_, bool>(1)?,
                                row.get::<_, bool>(2)?,
                                row.get::<_, String>(3)?,
                                row.get::<_, String>(4)?,
                            ))
                        },
                    )
                    .optional()?;
                row.map(
                    |(
                        assembly_name,
                        global_usings_complete,
                        internals_visible_to_complete,
                        usings,
                        friends,
                    )| {
                        Ok(CSharpCompilationMetadata {
                            assembly_name,
                            global_usings_complete,
                            internals_visible_to_complete,
                            global_usings: serde_json::from_str(&usings).map_err(|error| {
                                super::StoreError::corrupt(format!(
                                    "invalid C# global usings: {error}"
                                ))
                            })?,
                            internals_visible_to: serde_json::from_str(&friends).map_err(
                                |error| {
                                    super::StoreError::corrupt(format!(
                                        "invalid C# friend assemblies: {error}"
                                    ))
                                },
                            )?,
                        })
                    },
                )
                .transpose()
            },
        )
    }

    /// Whether the rules state all source membership.
    pub(super) fn membership_complete(&self) -> Result<bool> {
        rule_index::with_captured_set(
            self.conn,
            CSharpCompilationSetRef {
                id: self.set_id,
                output_digest: self.output_digest,
            },
            |_validated| {
                Ok(self
                    .conn
                    .prepare_cached(MEMBERSHIP_COVERAGE_SQL)?
                    .query_row([self.set_id], |r| r.get(0))?)
            },
        )
    }

    pub(super) fn open_inventories(&self, compilation: i64) -> Result<Vec<CSharpOpenInventory>> {
        rule_index::with_captured_set(
            self.conn,
            CSharpCompilationSetRef {
                id: self.set_id,
                output_digest: self.output_digest,
            },
            |_validated| {
                let mut statement = self.conn.prepare_cached(OPEN_INVENTORIES_SQL)?;
                let mut rows = statement.query(params![compilation, self.set_id])?;
                let mut result = Vec::new();
                while let Some(row) = rows.next()? {
                    let gaps = self.index().indexed_gaps(&row.get::<_, String>(2)?)?;
                    if gaps.is_empty() {
                        return Err(super::StoreError::corrupt(
                            "open C# inventory lacks evidence",
                        ));
                    }
                    result.push(CSharpOpenInventory {
                        compilation_id: row.get(0)?,
                        project_path: row.get(1)?,
                        gaps,
                    });
                }
                Ok(result)
            },
        )
    }

    pub(super) fn inventory_gaps(&self, compilation: i64) -> Result<Vec<CSharpCompilationGap>> {
        rule_index::with_captured_set(
            self.conn,
            CSharpCompilationSetRef {
                id: self.set_id,
                output_digest: self.output_digest,
            },
            |_validated| self.index().inventory_gaps(compilation),
        )
    }

    /// The compilations that contain the selected source `rel_path`, possibly
    /// none. `None` when membership is not proven: the rules are incomplete
    /// or the revision does not select that source.
    pub(super) fn compilations_of(&self, rel_path: &str) -> Result<Option<CSharpMembership>> {
        rule_index::with_captured_set(
            self.conn,
            CSharpCompilationSetRef {
                id: self.set_id,
                output_digest: self.output_digest,
            },
            |_validated| {
                let selected = self
                    .conn
                    .prepare_cached(SELECTED_SOURCE_SQL)?
                    .query_row(
                        params![
                            self.snapshot.workspace_id.as_str(),
                            self.snapshot.lang,
                            self.snapshot.generation.0,
                            rel_path,
                            self.snapshot.revision
                        ],
                        |_| Ok(()),
                    )
                    .optional()?;
                if selected.is_none() {
                    return Ok(None);
                }

                match self.evaluate_membership(_validated, rel_path)? {
                    SelectedCSharpMembership::Proven(membership) => Ok(Some(membership)),
                    SelectedCSharpMembership::Unproven { .. } => Ok(None),
                    #[cfg(any(test, feature = "test-support"))]
                    SelectedCSharpMembership::NotSelected => Ok(None),
                }
            },
        )
    }

    /// Membership for a source authorized by this selected inventory, including
    /// a new transient source with no persisted file-version row.
    #[cfg(any(test, feature = "test-support"))]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(super) fn selected_compilations_of(
        &self,
        selection: &super::resolution_selection::SelectedResolutionMountInventory<'_>,
        rel_path: &str,
    ) -> Result<SelectedCSharpMembership> {
        rule_index::with_captured_set(
            self.conn,
            CSharpCompilationSetRef {
                id: self.set_id,
                output_digest: self.output_digest,
            },
            |_validated| {
                let Some(mount) = selection.mount_record_for_path("csharp", rel_path)? else {
                    return Ok(SelectedCSharpMembership::NotSelected);
                };
                if mount.workspace_id() != self.snapshot.workspace_id.as_str()
                    || mount.generation() != self.snapshot.generation.0
                    || mount.revision() != self.snapshot.revision
                {
                    return Ok(SelectedCSharpMembership::NotSelected);
                }
                // A selected source does not authorize borrowing rules derived from
                // replaced configuration content. A new derived set is needed first.
                let changed = selection
                    .connection()
                    .prepare_cached(SELECTED_CONFIGURATION_MASK_SQL)?
                    .query_row(
                        params![
                            self.snapshot.workspace_id.as_str(),
                            self.snapshot.generation.0,
                            self.snapshot.revision
                        ],
                        |row| row.get::<_, bool>(0),
                    )?;
                if changed {
                    return self.unproven_selected_membership(
                        _validated,
                        rel_path,
                        "configuration_replaced",
                    );
                }
                let membership = if self.membership_capped {
                    capped_membership(self.index(), rel_path)?
                } else {
                    SelectedCSharpMembership::Proven(self.index().membership(rel_path))
                };
                self.with_file_program_evidence(_validated, membership, mount.blob_id(), rel_path)
            },
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    fn unproven_selected_membership(
        &self,
        validated: &rule_index::ValidatedCSharpSet<'_>,
        rel_path: &str,
        code: &'static str,
    ) -> Result<SelectedCSharpMembership> {
        validated.assert_for(self.conn, self.set_id, self.output_digest);
        let gaps = self.index().gaps();
        let entries = gaps
            .iter()
            .map(|gap| format!("{} at {}", gap.code, gap.path))
            .collect::<Vec<_>>()
            .join("; ");
        Ok(SelectedCSharpMembership::Unproven {
            code,
            evidence: format!("{code}: {entries}; caller: {rel_path}"),
            gaps,
        })
    }

    /// Exact, linked, tree and implicit rules have one evaluator, independent
    /// of how the caller proved that the source belongs to its selection.
    fn evaluate_membership(
        &self,
        validated: &rule_index::ValidatedCSharpSet<'_>,
        rel_path: &str,
    ) -> Result<SelectedCSharpMembership> {
        validated.assert_for(self.conn, self.set_id, self.output_digest);
        if self.membership_capped {
            return capped_membership(self.index(), rel_path);
        }
        let membership = SelectedCSharpMembership::Proven(self.index().membership(rel_path));
        // The file-program obligation applies only to a source no compilation
        // claims. The selected-blob lookup it needs is one statement per
        // membership evaluation, so ordinary members must not pay for it.
        if !matches!(
            &membership,
            SelectedCSharpMembership::Proven(members)
                if members.proven.is_empty() && members.open.is_empty()
        ) {
            return Ok(membership);
        }
        let blob = self
            .conn
            .query_row(
                "SELECT blobs.id FROM workspace_file_versions files
             LEFT JOIN blobs ON blobs.blob_oid=files.blob_oid AND blobs.lang=files.lang
               AND blobs.generation=files.generation AND blobs.parse_variant=files.decision_digest
             WHERE files.workspace_id=?1 AND files.lang='csharp' AND files.generation=?2
               AND files.rel_path=?3 AND files.input_kind='source'
               AND files.valid_from<=?4 AND (files.valid_until IS NULL OR ?4<files.valid_until)",
                params![
                    self.snapshot.workspace_id.as_str(),
                    self.snapshot.generation.0,
                    rel_path,
                    self.snapshot.revision
                ],
                |row| row.get::<_, Option<i64>>(0),
            )
            .optional()?;

        match blob {
            Some(Some(blob)) => {
                self.with_file_program_evidence(validated, membership, blob, rel_path)
            }
            Some(None) => Ok(SelectedCSharpMembership::Unproven {
                #[cfg(any(test, feature = "test-support"))]
                code: "resolution_unavailable",
                #[cfg(any(test, feature = "test-support"))]
                evidence: format!("resolution_unavailable: {rel_path}"),
                #[cfg(any(test, feature = "test-support"))]
                gaps: vec![CSharpCompilationGap {
                    code: "resolution_unavailable".into(),
                    path: rel_path.into(),
                    evidence: "current resolution facts are unavailable".into(),
                }],
            }),
            None => Ok(membership),
        }
    }

    fn with_file_program_evidence(
        &self,
        validated: &rule_index::ValidatedCSharpSet<'_>,
        membership: SelectedCSharpMembership,
        blob: i64,
        _rel_path: &str,
    ) -> Result<SelectedCSharpMembership> {
        validated.assert_for(self.conn, self.set_id, self.output_digest);
        if let SelectedCSharpMembership::Proven(ref members) = membership
            && members.proven.is_empty()
            && members.open.is_empty()
        {
            let (current, evidence): (bool, bool) = self.conn.query_row(
                FILE_PROGRAM_EVIDENCE_SQL,
                params![blob, super::resolution_prepare::resolution_rows::gap_origin_code(
                    crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::FileProgramEvidence))],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            if !current || evidence {
                #[cfg(any(test, feature = "test-support"))]
                let (code, detail) = if current {
                    (
                        "file_program_unevaluated",
                        "file program membership has not been evaluated",
                    )
                } else {
                    (
                        "resolution_unavailable",
                        "current resolution facts are unavailable",
                    )
                };
                return Ok(SelectedCSharpMembership::Unproven {
                    #[cfg(any(test, feature = "test-support"))]
                    code,
                    #[cfg(any(test, feature = "test-support"))]
                    evidence: format!("{code}: {_rel_path}"),
                    #[cfg(any(test, feature = "test-support"))]
                    gaps: vec![CSharpCompilationGap {
                        code: code.into(),
                        path: _rel_path.into(),
                        evidence: detail.into(),
                    }],
                });
            }
        }
        Ok(membership)
    }

    /// Every compilation `root` reaches over any ProjectReference edge,
    /// itself included, and whether every reached compilation has known
    /// direct references and a closed declaration inventory. Only then is a
    /// compilation outside the closure provably invisible.
    pub(super) fn referenced_closure(&self, root: i64) -> Result<(Vec<i64>, bool)> {
        rule_index::with_captured_set(
            self.conn,
            CSharpCompilationSetRef {
                id: self.set_id,
                output_digest: self.output_digest,
            },
            |_validated| {
                let mut statement = self.conn.prepare_cached(REFERENCE_CLOSURE_SQL)?;
                let mut rows = statement.query(params![root, self.set_id])?;
                let mut reached = Vec::new();
                let mut complete = true;
                while let Some(row) = rows.next()? {
                    reached.push(row.get::<_, i64>(0)?);
                    complete &= row.get::<_, bool>(1)?;
                }
                reached.sort_unstable();
                Ok((reached, complete))
            },
        )
    }

    /// The compilations `root` provably sees through proven edges and
    /// proven transitive flow, itself included.
    pub(super) fn visible_closure(&self, root: i64) -> Result<Vec<i64>> {
        rule_index::with_captured_set(
            self.conn,
            CSharpCompilationSetRef {
                id: self.set_id,
                output_digest: self.output_digest,
            },
            |_validated| {
                let mut statement = self.conn.prepare_cached(VISIBLE_CLOSURE_SQL)?;
                let mut visible = statement
                    .query_map(params![root, self.set_id], |row| row.get::<_, i64>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                // A compilation can be reached both expanding and not.
                visible.sort_unstable();
                visible.dedup();
                Ok(visible)
            },
        )
    }

    /// How many project files the configuration declares. Zero means the
    /// one implicit compilation of every selected source.
    pub(super) fn project_count(&self) -> Result<usize> {
        rule_index::with_captured_set(
            self.conn,
            CSharpCompilationSetRef {
                id: self.set_id,
                output_digest: self.output_digest,
            },
            |_validated| {
                Ok(self
                    .conn
                    .prepare_cached(PROJECT_COUNT_SQL)?
                    .query_row(params![self.set_id], |row| row.get::<_, usize>(0))?)
            },
        )
    }

    /// Whether every explicit Compile Include names a source the revision
    /// selects. An unselected include is a compilation member whose global
    /// directives and declarations this analysis cannot see.
    pub(super) fn includes_selected(&self) -> Result<bool> {
        rule_index::with_captured_set(
            self.conn,
            CSharpCompilationSetRef {
                id: self.set_id,
                output_digest: self.output_digest,
            },
            |_validated| {
                Ok(!self
                    .conn
                    .prepare_cached(UNSELECTED_INCLUDE_SQL)?
                    .query_row(
                        params![
                            self.set_id,
                            self.snapshot.workspace_id.as_str(),
                            self.snapshot.lang,
                            self.snapshot.generation.0,
                            self.snapshot.revision
                        ],
                        |row| row.get::<_, bool>(0),
                    )?)
            },
        )
    }

    /// The set's recorded gaps, for diagnostics.
    pub(super) fn gaps(&self) -> Result<Vec<CSharpCompilationGap>> {
        rule_index::with_captured_set(
            self.conn,
            CSharpCompilationSetRef {
                id: self.set_id,
                output_digest: self.output_digest,
            },
            |_validated| Ok(self.index().gaps()),
        )
    }
}

pub(super) fn selected_csharp_handle(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    budget: &RetentionBudget,
) -> Result<Option<CSharpSelectedHandle>> {
    let Some(set_id) = selected_set(conn, snapshot)? else {
        return Ok(None);
    };
    let index = CSharpRuleIndex::load(conn, budget, set_id.id, set_id.output_digest)?;
    Ok(Some(CSharpSelectedHandle {
        snapshot: snapshot.clone(),
        set_id: set_id.id,
        output_digest: set_id.output_digest,
        input_digest: selected_input_digest(conn, set_id.id)?,
        membership_capped: index.membership_capped(),
        index,
    }))
}

fn capped_membership(
    _index: &CSharpRuleIndex,
    _rel_path: &str,
) -> Result<SelectedCSharpMembership> {
    #[cfg(any(test, feature = "test-support"))]
    let gaps = _index
        .gaps()
        .into_iter()
        .filter(|gap| is_membership_cap(&gap.code))
        .collect::<Vec<_>>();
    #[cfg(any(test, feature = "test-support"))]
    let entries = gaps
        .iter()
        .map(|gap| format!("{} at {}: {}", gap.code, gap.path, gap.evidence))
        .collect::<Vec<_>>()
        .join("; ");
    Ok(SelectedCSharpMembership::Unproven {
        #[cfg(any(test, feature = "test-support"))]
        code: "membership_unproven",
        #[cfg(any(test, feature = "test-support"))]
        evidence: format!("membership_unproven: {entries}; caller: {_rel_path}"),
        #[cfg(any(test, feature = "test-support"))]
        gaps,
    })
}

/// Cross-check incremental certificates against the independent membership recount.
#[cfg(any(test, feature = "test-support"))]
pub fn verify_using_counts_for_test(conn: &Connection) {
    let tx = conn.unchecked_transaction().unwrap();
    let blobs = tx
        .prepare("SELECT id FROM blobs WHERE lang='csharp'")
        .unwrap()
        .query_map([], |r| r.get::<_, i64>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    for blob in blobs {
        extent::content_available(&tx, "csharp", blob).unwrap();
        extent::content_available(&tx, "csharp", blob).unwrap();
    }
    let mut statement=tx.prepare("SELECT workspace_id,generation,compilation_id,valid_from,publications_expected,publications_installed,membership_complete,metadata_complete,json(reasons) FROM csharp_compilation_using_coverage").unwrap();
    let mut rows = statement.query([]).unwrap();
    while let Some(row) = rows.next().unwrap() {
        let workspace: String = row.get(0).unwrap();
        let generation: i64 = row.get(1).unwrap();
        let compilation: i64 = row.get(2).unwrap();
        let revision: i64 = row.get(3).unwrap();
        let actual: (i64, i64) = (row.get(4).unwrap(), row.get(5).unwrap());
        let expected: (i64, i64) = tx
            .query_row(
                extent::COUNTS_SQL,
                params![
                    workspace,
                    generation,
                    compilation,
                    revision,
                    tx.query_row(
                        "SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='csharp'",
                        [],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()
                    .unwrap(),
                    0
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(actual, expected, "{workspace}/{compilation}@{revision}");
        let source_enumeration =
            extent::source_enumeration_paths(&tx, &workspace, generation, compilation, revision)
                .unwrap();
        assert_eq!(
            row.get::<_, String>(8).unwrap(),
            extent::coverage_reasons(
                row.get(6).unwrap(),
                row.get(7).unwrap(),
                expected.0,
                expected.1,
                &source_enumeration
            ),
            "{workspace}/{compilation}@{revision}: reasons follow the evidence"
        );
    }
}

fn validate_symbol_closure(closed: i64, open_reason: Option<&str>) -> super::Result<bool> {
    let valid = matches!(
        (closed, open_reason),
        (1, None)
            | (
                0,
                Some(
                    "loose_files"
                        | "unrestored"
                        | "condition"
                        | "dynamic_property"
                        | "unevaluated_import"
                        | "package_build_import"
                        | "unsupported_framework"
                        | "unknown_configuration_presence"
                        | "target_assignment"
                        | "dynamic_target_property"
                        | "treat_as_local_property",
                ),
            )
    );
    if !valid {
        return Err(super::StoreError::corrupt(format!(
            "invalid C# symbol closure ({closed}, {open_reason:?})"
        )));
    }
    Ok(closed == 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::store::planner_statistics::pinned_plans::{explain_pin, pinned};
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;

    const WORKSPACE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const GENERATION: i64 = 1;
    const REVISION: i64 = 1;
    const SET_ID: i64 = 1;
    const COMPILATION_COUNT: i64 = 50;
    const SOURCE_ROWS: i64 = 300;

    /// The alias or table name a plan row scans, when that row is a `SCAN`.
    fn scanned_name(detail: &str) -> Option<&str> {
        detail.strip_prefix("SCAN ")?.split_whitespace().next()
    }

    fn assert_pin_plan(
        state: PlannerStatisticsState,
        name: &str,
        plan: &[String],
        required: &[&[&str]],
    ) {
        for alternatives in required {
            assert!(
                plan.iter()
                    .any(|detail| alternatives.iter().any(|needle| detail.contains(needle))),
                "{state} {name}: expected one of {alternatives:?}: {plan:#?}"
            );
        }
        for detail in plan {
            let scanned = scanned_name(detail);
            assert!(
                !matches!(
                    scanned,
                    Some(
                        "csharp_compilations"
                            | "compilations"
                            | "csharp_compilation_items"
                            | "items"
                            | "csharp_project_references"
                            | "edges"
                            | "workspace_file_versions"
                            | "versions"
                            | "csharp_compilation_sets"
                            | "sets"
                            | "csharp_compilation_selections"
                            | "selections"
                    )
                ),
                "{state} {name}: scanned a membership table: {plan:#?}"
            );
            assert!(
                !detail.contains("AUTOMATIC"),
                "{state} {name}: built an automatic index: {plan:#?}"
            );
            assert!(
                !detail.contains("TEMP B-TREE"),
                "{state} {name}: built a temp B-tree: {plan:#?}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15980: independently supplied configuration OIDs could persist edited C# rules under stale input identities"
    )]
    fn csharp_compilation_rejects_configuration_oid_bytes_mismatch_without_publication() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let source_bytes = b"<Project><PropertyGroup><DefineConstants>EDITED</DefineConstants></PropertyGroup></Project>";
        let stale_oid = git2::Oid::hash_object(git2::ObjectType::Blob, b"<Project />").unwrap();
        let actual_oid = git2::Oid::hash_object(git2::ObjectType::Blob, source_bytes).unwrap();
        for (content_oid, file_present) in [(stale_oid, true), (actual_oid, false)] {
            let error = store
                .derive_csharp_compilation_set_from_inputs(
                    &super::super::WorkspaceId(WORKSPACE.to_owned()),
                    super::super::GenerationId(0),
                    &[CSharpCapturedConfigurationInput {
                        relative_path: "App.csproj",
                        content_oid,
                        source_bytes,
                        file_present,
                    }],
                    &[],
                )
                .unwrap_err();
            assert_eq!(error.kind, super::super::StoreErrorKind::Corrupt);
            let sets: i64 = store
                .conn
                .lock()
                .unwrap()
                .query_row("SELECT count(*) FROM csharp_compilation_sets", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(sets, 0, "invalid captured input must never publish rules");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10342: local covering gaps poisoned global using certificates"
    )]
    fn csharp_compilation_enumeration_predicates_follow_error_edits() {
        use super::super::resolution_prepare::resolution_rows::gap_origin_code;
        use crate::analyzer::Language;
        use crate::analyzer::resolution::LoweringGapOrigin;
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind;
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let trial = super::super::resolution::csharp_trial_bundle_epoch();
        store
            .ensure_resolution_producer_epoch_value("csharp", Language::CSharp, trial)
            .unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = super::super::sealed_families::Fixture::new(&conn);
        conn.execute_batch("INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(1,'1111111111111111111111111111111111111111','csharp',1);
            INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,logical_rows,payload_bytes,publication_state,expected_semantic_site_count) VALUES(1,'csharp','csharp',(SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='csharp'),zeroblob(32),1,0,'complete',0);
            INSERT INTO resolution_gap_reasons VALUES(1,0,0,0);
            INSERT INTO resolution_gaps VALUES(1,1,0,0,0,0);
            CREATE TEMP TABLE selected_csharp_compilation_members(compilation_id INTEGER,rel_path TEXT,blob_id INTEGER);
            INSERT INTO selected_csharp_compilation_members VALUES(1,'Peer.cs',1);").unwrap();
        conn.execute("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,'csharp',1,1)", [WORKSPACE]).unwrap();
        conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,input_kind,projection_digest,valid_from) VALUES(?1,'csharp',1,'Peer.cs','1111111111111111111111111111111111111111','source',?2,1)", params![WORKSPACE, "a".repeat(64)]).unwrap();
        conn.execute("INSERT INTO csharp_compilation_sets(set_id,workspace_id,lang,generation,derivation_identity,input_digest,output_digest,gaps) VALUES(1,?1,'csharp',1,zeroblob(32),zeroblob(32),zeroblob(32),jsonb('[]'))", [WORKSPACE]).unwrap();
        conn.execute_batch("INSERT INTO csharp_compilations(compilation_id,set_id,references_complete,transitive_flow,global_usings_complete,internals_visible_to_complete,global_usings,internals_visible_to) VALUES(1,1,1,0,1,1,jsonb('[]'),jsonb('[]'));").unwrap();
        conn.execute("INSERT INTO csharp_compilation_members(workspace_id,lang,generation,compilation_id,rel_path,file_version_id,valid_from) SELECT ?1,'csharp',1,1,'Peer.cs',file_version_id,1 FROM workspace_file_versions WHERE workspace_id=?1", [WORKSPACE]).unwrap();
        for (kind, incomplete) in [
            (ResolutionGapKind::UnsupportedRoute, false),
            (ResolutionGapKind::CompilationImportsUnenumerated, true),
            (ResolutionGapKind::UnsupportedRoute, false),
        ] {
            conn.execute(
                "UPDATE resolution_gap_reasons SET origin=?1",
                [gap_origin_code(LoweringGapOrigin::Extracted(kind))],
            )
            .unwrap();
            let delta: bool = conn
                .query_row(extent::BLOB_COVERING_GAP_SQL, [1], |row| row.get(0))
                .unwrap();
            let overlay: String = conn
                .query_row(extent::OVERLAY_COUNTS_SQL, [1], |row| row.get(2))
                .unwrap();
            let enumerated: Vec<String> = conn
                .prepare(extent::SOURCE_ENUMERATION_SQL)
                .unwrap()
                .query_map(params![WORKSPACE, 1, 1, 1], |row| row.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            assert_eq!(
                enumerated,
                if incomplete { vec!["Peer.cs"] } else { vec![] }
            );
            assert_eq!(delta, incomplete);
            assert_eq!(overlay, if incomplete { "[\"Peer.cs\"]" } else { "[]" });
        }
        conn.execute("UPDATE resolution_gap_reasons SET origin=29", [])
            .unwrap();
        conn.execute("INSERT INTO csharp_compilation_using_coverage(workspace_id,lang,generation,compilation_id,valid_from,membership_complete,publications_expected,publications_installed,metadata_complete,reasons) VALUES(?1,'csharp',1,1,1,1,1,1,1,jsonb(?2))", params![WORKSPACE, r#"[{"kind":"source_enumeration","paths":["Peer.cs"]}]"#]).unwrap();
        conn.execute_batch("INSERT INTO csharp_compilations(compilation_id,set_id,references_complete,transitive_flow,global_usings_complete,internals_visible_to_complete,global_usings,internals_visible_to) VALUES(2,1,1,0,1,1,jsonb('[]'),jsonb('[]'));").unwrap();
        conn.execute("INSERT INTO csharp_compilation_members(workspace_id,lang,generation,compilation_id,rel_path,file_version_id,valid_from) SELECT ?1,'csharp',1,2,'Peer.cs',file_version_id,1 FROM workspace_file_versions WHERE workspace_id=?1", [WORKSPACE]).unwrap();
        conn.execute("INSERT INTO csharp_compilation_using_coverage(workspace_id,lang,generation,compilation_id,valid_from,membership_complete,publications_expected,publications_installed,metadata_complete,reasons) VALUES(?1,'csharp',1,2,1,1,1,0,1,jsonb('[{\"kind\":\"publications\"}]'))", [WORKSPACE]).unwrap();
        conn.execute_batch("INSERT INTO csharp_using_publications VALUES(1,'older-epoch'); INSERT INTO resolution_root_imports(blob_id,import_site,root_scope,anchor,position,kind,bound_name) VALUES(1,0,0,'root',NULL,'glob',NULL);").unwrap();
        conn.execute("INSERT INTO csharp_global_using_extent(workspace_id,lang,generation,compilation_id,rel_path,blob_id,import_site,valid_from) VALUES(?1,'csharp',1,1,'Peer.cs',1,0,1)", [WORKSPACE]).unwrap();
        drop(_fixture);
        drop(conn);
        store
            .ensure_resolution_producer_epoch("csharp", Language::CSharp)
            .unwrap();
        let mut conn = store.conn.lock().unwrap();
        let (delta, enumerated) = super::super::test_support::with_resolution_read_audit(
            &mut conn,
            false,
            |conn, audit| {
                let delta: bool = audit
                    .prepare_gated(conn, extent::BLOB_COVERING_GAP_SQL)
                    .unwrap()
                    .query_row([1], |row| row.get(0))
                    .unwrap();
                let enumerated: Vec<String> = audit
                    .prepare_gated(conn, extent::SOURCE_ENUMERATION_SQL)
                    .unwrap()
                    .query_map(params![WORKSPACE, 1, 1, 1], |row| row.get(0))
                    .unwrap()
                    .collect::<rusqlite::Result<_>>()
                    .unwrap();
                assert!(audit.violations().is_empty(), "{:?}", audit.violations());
                (delta, enumerated)
            },
        );
        let overlay: String = conn
            .query_row(extent::OVERLAY_COUNTS_SQL, [1], |row| row.get(2))
            .unwrap();
        assert!(enumerated.is_empty());
        assert!(!delta);
        assert_eq!(overlay, "[]");
        let (installed, reasons): (i64, String) = conn.query_row("SELECT publications_installed,json(reasons) FROM csharp_compilation_using_coverage", [], |row| Ok((row.get(0)?, row.get(1)?))).unwrap();
        assert_eq!(installed, 0);
        assert_eq!(conn.query_row("SELECT count(*) FROM csharp_compilation_using_coverage WHERE publications_installed=0", [], |r| r.get::<_, i64>(0)).unwrap(), 2);
        assert!(
            reasons.contains("publications") && !reasons.contains("source_enumeration"),
            "{reasons}"
        );
        for table in ["csharp_using_publications", "csharp_global_using_extent"] {
            assert_eq!(
                conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                    .get::<_, i64>(0))
                    .unwrap(),
                0,
                "{table}"
            );
        }
        assert_eq!(
            conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
            0
        );
        // A retained mark at the active epoch must be counted, including its
        // active covering gap, instead of being cleared with obsolete marks.
        let _fixture = super::super::sealed_families::Fixture::new(&conn);
        conn.execute("UPDATE resolution_fragment_interiors SET producer_epoch=(SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='csharp')", []).unwrap();
        conn.execute("INSERT INTO csharp_using_publications SELECT 1,producer_epoch FROM resolution_producer_epochs WHERE lang='csharp'", []).unwrap();
        let active: String = conn
            .query_row(
                "SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='csharp'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let tx = conn.unchecked_transaction().unwrap();
        extent::retire_obsolete_epoch(&tx, &active).unwrap();
        tx.commit().unwrap();
        let correct: i64 = conn.query_row("SELECT count(*) FROM csharp_compilation_using_coverage WHERE publications_installed=1 AND json_extract(reasons,'$[0].kind')='source_enumeration'", [], |r| r.get(0)).unwrap();
        assert_eq!(correct, 2);
        // Simulate a baseline store already at the active epoch but retaining
        // accounting written by an older producer.
        conn.execute(
            "UPDATE csharp_using_publications SET producer_epoch='older-epoch'",
            [],
        )
        .unwrap();
        conn.execute("INSERT INTO csharp_global_using_extent(workspace_id,lang,generation,compilation_id,rel_path,blob_id,import_site,valid_from) VALUES(?1,'csharp',1,1,'Peer.cs',1,0,1)", [WORKSPACE]).unwrap();
        drop(_fixture);
        drop(conn);
        assert!(
            !store
                .ensure_resolution_producer_epoch("csharp", Language::CSharp)
                .unwrap()
        );
        let conn = store.conn.lock().unwrap();
        for table in ["csharp_using_publications", "csharp_global_using_extent"] {
            assert_eq!(
                conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                0,
                "{table}"
            );
        }
        assert_eq!(conn.query_row("SELECT count(*) FROM csharp_compilation_using_coverage WHERE publications_installed=0", [], |r| r.get::<_, i64>(0)).unwrap(), 2);
        assert_eq!(
            conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r
                .get::<_, i64>(
                0
            ))
            .unwrap(),
            0
        );
        // An unmarked extent alone also needs cleanup at an unchanged epoch.
        conn.execute("INSERT INTO csharp_global_using_extent(workspace_id,lang,generation,compilation_id,rel_path,blob_id,import_site,valid_from) VALUES(?1,'csharp',1,1,'Peer.cs',1,0,1)", [WORKSPACE]).unwrap();
        drop(conn);
        assert!(
            !store
                .ensure_resolution_producer_epoch("csharp", Language::CSharp)
                .unwrap()
        );
        let conn = store.conn.lock().unwrap();
        assert_eq!(
            conn.query_row("SELECT count(*) FROM csharp_global_using_extent", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        // A current mark on a stale interior is invalid too: both the mark
        // and its extent must be removed and the repair must be idempotent.
        let fixture = super::super::sealed_families::Fixture::new(&conn);
        conn.execute(
            "UPDATE resolution_fragment_interiors SET producer_epoch='stale-again'",
            [],
        )
        .unwrap();
        conn.execute("INSERT INTO csharp_using_publications SELECT 1,producer_epoch FROM resolution_producer_epochs WHERE lang='csharp'", []).unwrap();
        conn.execute("INSERT INTO csharp_global_using_extent(workspace_id,lang,generation,compilation_id,rel_path,blob_id,import_site,valid_from) VALUES(?1,'csharp',1,1,'Peer.cs',1,0,1)", [WORKSPACE]).unwrap();
        drop(fixture);
        drop(conn);
        assert!(
            !store
                .ensure_resolution_producer_epoch("csharp", Language::CSharp)
                .unwrap()
        );
        let conn = store.conn.lock().unwrap();
        for table in ["csharp_using_publications", "csharp_global_using_extent"] {
            assert_eq!(
                conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                0,
                "{table}"
            );
        }
        let tx = conn.unchecked_transaction().unwrap();
        assert!(!extent::has_obsolete_epoch_accounting(&tx, &active).unwrap());
        tx.commit().unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3737: returning to a prior C# epoch lost its global using publication"
    )]
    fn csharp_epoch_round_trip_restores_existing_global_usings() {
        use crate::analyzer::Language;
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store
            .ensure_resolution_producer_epoch("csharp", Language::CSharp)
            .unwrap();
        let conn = store.conn.lock().unwrap();
        let fixture = super::super::sealed_families::Fixture::new(&conn);
        conn.execute_batch("INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(1,'1111111111111111111111111111111111111111','csharp',1);
            INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete,source_facts_version) VALUES(1,'csharp',0,'',0,0,0,0,0,0,0,0,1,1);
            INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(1,1,0,0,0,0,0,0,0,1,0,'building');
            UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=1;
            INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,logical_rows,payload_bytes,publication_state,expected_semantic_site_count) VALUES(1,'csharp','csharp',(SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='csharp'),zeroblob(32),1,0,'complete',0);
            INSERT INTO resolution_root_imports(blob_id,import_site,root_scope,anchor,position,kind,bound_name) VALUES(1,0,0,'root',NULL,'glob',NULL);
            INSERT INTO resolution_compilation_imports VALUES(1,0);").unwrap();
        conn.execute("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,'csharp',1,1)", [WORKSPACE]).unwrap();
        conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,input_kind,projection_digest,valid_from) VALUES(?1,'csharp',1,'Peer.cs','1111111111111111111111111111111111111111','source',?2,1)", params![WORKSPACE,"a".repeat(64)]).unwrap();
        conn.execute("INSERT INTO csharp_compilation_sets(set_id,workspace_id,lang,generation,derivation_identity,input_digest,output_digest,gaps) VALUES(1,?1,'csharp',1,zeroblob(32),zeroblob(32),zeroblob(32),jsonb('[]'))", [WORKSPACE]).unwrap();
        conn.execute_batch("INSERT INTO csharp_compilations(compilation_id,set_id,references_complete,transitive_flow,global_usings_complete,internals_visible_to_complete,global_usings,internals_visible_to) VALUES(1,1,1,0,1,1,jsonb('[]'),jsonb('[]'));").unwrap();
        conn.execute("INSERT INTO csharp_compilation_members(workspace_id,lang,generation,compilation_id,rel_path,file_version_id,valid_from) SELECT ?1,'csharp',1,1,'Peer.cs',file_version_id,1 FROM workspace_file_versions WHERE workspace_id=?1", [WORKSPACE]).unwrap();
        conn.execute("INSERT INTO csharp_compilation_using_coverage(workspace_id,lang,generation,compilation_id,valid_from,membership_complete,publications_expected,publications_installed,metadata_complete,reasons) VALUES(?1,'csharp',1,1,1,1,1,1,1,jsonb('[]'))", [WORKSPACE]).unwrap();
        conn.execute("INSERT INTO csharp_using_publications SELECT 1,producer_epoch FROM resolution_producer_epochs WHERE lang='csharp'", []).unwrap();
        conn.execute("INSERT INTO csharp_global_using_extent(workspace_id,lang,generation,compilation_id,rel_path,blob_id,import_site,valid_from) VALUES(?1,'csharp',1,1,'Peer.cs',1,0,1)", [WORKSPACE]).unwrap();
        assert!(
            conn.query_row(
                "SELECT available FROM source_fact_readiness WHERE blob_id=1",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
        );
        drop(fixture);
        drop(conn);
        assert!(
            store
                .ensure_resolution_producer_epoch_value(
                    "csharp",
                    Language::CSharp,
                    super::super::resolution::csharp_trial_bundle_epoch()
                )
                .unwrap()
        );
        {
            let conn = store.conn.lock().unwrap();
            let (marks, extents, installed, reasons): (i64,i64,i64,String) = conn.query_row("SELECT (SELECT count(*) FROM csharp_using_publications),(SELECT count(*) FROM csharp_global_using_extent),publications_installed,json(reasons) FROM csharp_compilation_using_coverage", [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
            assert_eq!((marks, extents, installed), (0, 0, 0));
            assert!(reasons.contains("publications"), "{reasons}");
        }
        assert!(
            store
                .ensure_resolution_producer_epoch("csharp", Language::CSharp)
                .unwrap()
        );
        let conn = store.conn.lock().unwrap();
        let (marks, extents, installed): (i64,i64,i64) = conn.query_row("SELECT (SELECT count(*) FROM csharp_using_publications),(SELECT count(*) FROM csharp_global_using_extent),publications_installed FROM csharp_compilation_using_coverage", [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!((marks, extents, installed), (1, 1, 1));
        let epoch = super::super::resolution::resolution_bundle_epoch(Language::CSharp);
        assert!(!extent::has_obsolete_epoch_accounting(&conn, epoch).unwrap());
        assert_eq!(
            conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r
                .get::<_, i64>(
                0
            ))
            .unwrap(),
            0
        );
        // A store already returned to A by older code also repairs an absent
        // mark without claiming that the epoch itself changed.
        conn.execute_batch("DELETE FROM csharp_global_using_extent; DELETE FROM csharp_using_publications; UPDATE csharp_compilation_using_coverage SET publications_installed=0,reasons=jsonb('[{\"kind\":\"publications\"}]');").unwrap();
        assert!(extent::has_obsolete_epoch_accounting(&conn, epoch).unwrap());
        drop(conn);
        assert!(
            !store
                .ensure_resolution_producer_epoch("csharp", Language::CSharp)
                .unwrap()
        );
        let conn = store.conn.lock().unwrap();
        let restored: (i64,i64,i64) = conn.query_row("SELECT (SELECT count(*) FROM csharp_using_publications),(SELECT count(*) FROM csharp_global_using_extent),publications_installed FROM csharp_compilation_using_coverage", [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!(restored, (1, 1, 1));
        assert!(!extent::has_obsolete_epoch_accounting(&conn, epoch).unwrap());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13570: captured C# membership repeated the publication check for every file and nested read"
    )]
    fn csharp_compilation_readers_plan_on_membership_indexes() {
        let store = AnalyzerStore::open_ephemeral_temp_file(
            &Default::default(),
            &brokk_bifrost_core::retention_budget::RetentionBudget::new(1024 * 1024 * 1024),
        )
        .unwrap();
        let conn = store.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision)
             VALUES(?1, 'csharp', ?2, ?3)",
            params![WORKSPACE, GENERATION, REVISION],
        )
        .unwrap();
        {
            let mut insert = conn
                .prepare(
                    "INSERT INTO workspace_file_versions(
                       workspace_id, lang, generation, rel_path, blob_oid, input_kind,
                       projection_digest, valid_from
                     ) VALUES(?1, 'csharp', ?2, ?3, ?4, 'source', ?5, ?6)",
                )
                .unwrap();
            for index in 0..SOURCE_ROWS {
                let rel_path = if index < 240 {
                    format!("App/Source{index:03}.cs")
                } else {
                    format!("App/Sub/Source{index:03}.cs")
                };
                insert
                    .execute(params![
                        WORKSPACE,
                        GENERATION,
                        rel_path,
                        format!("{index:040x}"),
                        format!("{index:064x}"),
                        REVISION
                    ])
                    .unwrap();
            }
            insert
                .execute(params![
                    WORKSPACE,
                    GENERATION,
                    "App/Sub/Thing.cs",
                    format!("{:040x}", SOURCE_ROWS),
                    format!("{:064x}", SOURCE_ROWS),
                    REVISION
                ])
                .unwrap();
        }
        {
            let mut insert = conn
                .prepare(
                    "INSERT INTO workspace_file_versions(
                       workspace_id, lang, generation, rel_path, blob_oid, input_kind,
                       projection_digest, valid_from, file_present
                     ) VALUES(?1, 'csharp', ?2, ?3, ?4, 'configuration', NULL, ?5, 1)",
                )
                .unwrap();
            for (index, rel_path) in [
                "Directory.Build.props",
                "App/App.csproj",
                "App/Sub/Sub.csproj",
                "Lib/Lib.csproj",
                "src/src.csproj",
                "tools/tools.csproj",
            ]
            .iter()
            .enumerate()
            {
                insert
                    .execute(params![
                        WORKSPACE,
                        GENERATION,
                        rel_path,
                        format!("{:040x}", 10_000 + index),
                        REVISION
                    ])
                    .unwrap();
            }
        }
        // A nonblank chain in this snapshot, one in another generation and
        // one in another workspace must all be present while planning.
        conn.execute_batch("INSERT INTO blobs(blob_oid,lang,parse_variant,generation)
            VALUES(printf('%040x',0),'csharp',zeroblob(32),1),
                  (printf('%040x',998),'csharp',zeroblob(32),2),
                  (printf('%040x',999),'csharp',zeroblob(32),1);
            INSERT INTO csharp_undecided_chains(blob_id,chain,directive_start,directive_end,omitted_nonblank,invalid_condition,unknown_symbols,open_reasons,disagreeing_owners)
            SELECT id,0,0,1,1,0,jsonb('[]'),jsonb('[]'),jsonb('[]') FROM blobs;
            INSERT INTO csharp_undecided_chains(blob_id,chain,directive_start,directive_end,omitted_nonblank,invalid_condition,unknown_symbols,open_reasons,disagreeing_owners)
            SELECT id,1,2,3,0,0,jsonb('[]'),jsonb('[]'),jsonb('[]') FROM blobs WHERE generation=1 LIMIT 1;
            UPDATE workspace_file_versions SET decision_digest=zeroblob(32),assignment_digest=zeroblob(32) WHERE rel_path='App/Source000.cs';").unwrap();
        conn.execute(
            "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(?1,'csharp',2,1)",
            [WORKSPACE],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(?1,'csharp',1,1)",
            ["b".repeat(64)],
        )
        .unwrap();
        for (workspace, generation, path, oid) in [
            (
                WORKSPACE.to_string(),
                2,
                "OtherGeneration.cs",
                format!("{:040x}", 998),
            ),
            (
                "b".repeat(64),
                1,
                "OtherWorkspace.cs",
                format!("{:040x}", 999),
            ),
        ] {
            conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from) VALUES(?1,'csharp',?2,?3,?4,?5,1)",params![workspace,generation,path,oid,"0".repeat(64)]).unwrap();
            conn.execute("UPDATE workspace_file_versions SET decision_digest=zeroblob(32),assignment_digest=zeroblob(32) WHERE file_version_id=?1",[conn.last_insert_rowid()]).unwrap();
        }
        conn.execute(
            "INSERT INTO csharp_compilation_sets(
               set_id, workspace_id, lang, generation, derivation_identity,
               input_digest, output_digest, gaps
             ) VALUES(?1, ?2, 'csharp', ?3, ?4, ?5, ?5, jsonb(?6))",
            params![
                SET_ID,
                WORKSPACE,
                GENERATION,
                derivation_identity(),
                &[0_u8; 32][..],
                "[]"
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO csharp_compilation_selections(
               workspace_id, lang, generation, revision, set_id
             ) VALUES(?1, 'csharp', ?2, ?3, ?4)",
            params![WORKSPACE, GENERATION, REVISION, SET_ID],
        )
        .unwrap();

        let directories = ["", "App", "App/Sub", "Lib", "App/Lib", "src", "tools"];
        for compilation_id in 1..=COMPILATION_COUNT {
            let project_path = (compilation_id != 1)
                .then(|| format!("Proj{compilation_id}/Proj{compilation_id}.csproj"));
            conn.execute(
                "INSERT INTO csharp_compilations(
                   compilation_id, set_id, project_path, references_complete, transitive_flow,
                   global_usings_complete, internals_visible_to_complete, global_usings, internals_visible_to
                 ) VALUES(?1, ?2, ?3, 1, 1, 1, 1, jsonb('[]'), jsonb('[]'))",
                params![compilation_id, SET_ID, project_path],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO csharp_compilation_items(
                   compilation_id, ordinal, set_id, kind, rel_path, excluded_trees
                 ) VALUES(?1, 0, ?2, 'default_tree', ?3, jsonb('[]'))",
                params![
                    compilation_id,
                    SET_ID,
                    directories[compilation_id as usize % directories.len()]
                ],
            )
            .unwrap();
        }
        {
            let mut insert = conn
                .prepare(
                    "INSERT INTO csharp_compilation_items(
                       compilation_id, ordinal, set_id, kind, rel_path
                     ) VALUES(?1, ?2, ?3, ?4, ?5)",
                )
                .unwrap();
            for compilation_id in 1..=COMPILATION_COUNT {
                for ordinal in 1..4 {
                    let rel_path = match ordinal {
                        1 => format!("App/Source{compilation_id:03}.cs"),
                        2 => "App/Sub/Thing.cs".to_owned(),
                        _ => format!("App/Sub/Source{:03}.cs", 240 + compilation_id),
                    };
                    let kind = if ordinal == 3 { "remove" } else { "include" };
                    insert
                        .execute(params![compilation_id, ordinal, SET_ID, kind, rel_path])
                        .unwrap();
                }
            }
        }
        {
            let mut insert = conn
                .prepare(
                    "INSERT INTO csharp_project_references(
                       from_compilation_id, target_compilation_id
                     ) VALUES(?1, ?2)",
                )
                .unwrap();
            for from in (2..COMPILATION_COUNT).step_by(2) {
                insert.execute(params![from, from + 1]).unwrap();
            }
        }

        {
            let tx = conn.unchecked_transaction().unwrap();
            extent::publish(
                &tx,
                &WorkspaceSnapshotId {
                    workspace_id: crate::analyzer::store::WorkspaceId(WORKSPACE.into()),
                    lang: STORAGE_LANGUAGE.into(),
                    generation: crate::analyzer::store::GenerationId(GENERATION),
                    revision: REVISION,
                },
                None,
                &[],
                &RetentionBudget::for_test_capacity(0),
            )
            .unwrap();
            tx.commit().unwrap();
        }
        crate::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(&conn);
        conn.execute("INSERT INTO temp.selected_resolution_overlay_masks(storage_language,persisted_relative_path,intent)
            VALUES('csharp','App/Sub/Thing.cs','removal')",[]).unwrap();
        let affected = conn
            .prepare(extent::OVERLAY_AFFECTED_SQL)
            .unwrap()
            .query_map(
                params![SET_ID, false, WORKSPACE, GENERATION, REVISION],
                |r| r.get::<_, i64>(0),
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(affected.len(), COMPILATION_COUNT as usize, "{affected:?}");
        {
            let retained = store.checkout_read_conn().unwrap();
            crate::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(
                &retained,
            );
            let conn = &*retained;
            conn.execute(
                "INSERT INTO temp.selected_resolution_context VALUES(0,?1)",
                [WORKSPACE],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO temp.selected_workspace_revisions VALUES(?1,'csharp',?2,?3)",
                params![WORKSPACE, GENERATION, REVISION],
            )
            .unwrap();
            let tx = conn.unchecked_transaction().unwrap();
            assert!(
                extent::stage(
                    &tx,
                    &crate::CancellationToken::new(),
                    store.retention_budget()
                )
                .unwrap()
            );
            let first: i64 = tx
                .query_row(
                    "SELECT count(*) FROM temp.selected_csharp_compilation_using_coverage",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(first > 0, "staging ran");
            assert!(
                extent::stage(
                    &tx,
                    &crate::CancellationToken::new(),
                    store.retention_budget()
                )
                .unwrap()
            );
            assert_eq!(
                tx.query_row(
                    "SELECT count(*) FROM temp.selected_csharp_compilation_using_coverage",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
                first
            );
            tx.commit().unwrap();
        }
        let cases: [(&str, Vec<Vec<&str>>); 32] = [
            (
                "csharp_compilation_metadata",
                vec![vec!["USING INTEGER PRIMARY KEY"]],
            ),
            (
                "csharp_owner_environment",
                vec![vec!["USING INTEGER PRIMARY KEY"], vec!["USING PRIMARY KEY"]],
            ),
            (
                "csharp_selected_configurations",
                vec![
                    vec!["idx_csharp_compilations_set_instance"],
                    vec!["USING COVERING INDEX", "USING PRIMARY KEY"],
                ],
            ),
            (
                "csharp_selected_file_decision",
                vec![vec![
                    "idx_workspace_file_versions_snapshot_path",
                    "idx_workspace_file_versions_snapshot_kind",
                ]],
            ),
            (
                "csharp_selected_refusal_paths",
                vec![vec![
                    "USING PRIMARY KEY",
                    "workspace_source_refusals_gc_revision_anchor",
                ]],
            ),
            (
                "csharp_file_version_decision",
                vec![vec![
                    "idx_workspace_file_versions_snapshot_path",
                    "idx_workspace_file_versions_snapshot_kind",
                ]],
            ),
            (
                "csharp_referenced_symbols",
                vec![vec!["USING COVERING INDEX"], vec!["USING PRIMARY KEY"]],
            ),
            (
                "csharp_set_membership",
                vec![vec!["USING INTEGER PRIMARY KEY"]],
            ),
            (
                "csharp_missing_decisions",
                vec![vec!["idx_workspace_file_versions"]],
            ),
            (
                "workspace_path_parse_variants",
                vec![
                    vec!["CORRELATED SCALAR SUBQUERY"],
                    vec![
                        "idx_workspace_file_versions_snapshot_path",
                        "idx_workspace_file_versions_snapshot_kind",
                    ],
                ],
            ),
            (
                "csharp_existing_set_content",
                vec![vec!["csharp_compilation_sets_reusable"]],
            ),
            (
                "csharp_selected_set_content",
                vec![vec!["selections USING PRIMARY KEY"]],
            ),
            (
                "csharp_selected_source",
                vec![vec![
                    "idx_workspace_file_versions_snapshot_kind",
                    "idx_workspace_file_versions_snapshot_path",
                ]],
            ),
            (
                "csharp_reference_closure",
                vec![vec![
                    "edges USING PRIMARY KEY",
                    "csharp_project_references USING PRIMARY KEY",
                ]],
            ),
            (
                "csharp_visible_closure",
                vec![vec![
                    "edges USING PRIMARY KEY",
                    "csharp_project_references USING PRIMARY KEY",
                ]],
            ),
            (
                "csharp_project_count",
                vec![vec!["sqlite_autoindex_csharp_compilations"]],
            ),
            (
                "csharp_uncertified_selected",
                vec![
                    vec!["idx_workspace_file_versions_snapshot_kind"],
                    vec![
                        "SEARCH blobs USING COVERING INDEX",
                        "SEARCH blobs USING INDEX",
                    ],
                    vec!["SEARCH blob_meta USING PRIMARY KEY"],
                ],
            ),
            (
                "csharp_extent_retained_mark_members",
                vec![
                    vec!["idx_csharp_members_snapshot"],
                    vec!["SEARCH p USING INTEGER PRIMARY KEY"],
                ],
            ),
            (
                "csharp_extent_source_enumeration",
                vec![vec!["idx_csharp_members_snapshot"]],
            ),
            (
                "csharp_extent_path_source_enumeration",
                vec![vec!["idx_csharp_members_path"]],
            ),
            ("csharp_extent_overlay_counts", vec![]),
            (
                "csharp_extent_blob_covering_gap",
                vec![
                    vec!["SEARCH g USING PRIMARY KEY"],
                    vec!["SEARCH r USING PRIMARY KEY"],
                ],
            ),
            (
                "csharp_extent_stored_source_enumeration",
                vec![vec!["USING PRIMARY KEY", "USING COVERING INDEX"]],
            ),
            ("csharp_selected_global_using_inventory", vec![]),
            ("csharp_selected_compilation_labels", vec![]),
            (
                "csharp_unseen_branch_files",
                vec![
                    vec!["SCAN chains USING INDEX idx_csharp_undecided_chains_nonblank"],
                    vec!["SEARCH blobs USING INTEGER PRIMARY KEY"],
                    vec!["SEARCH files USING INDEX idx_workspace_file_versions_snapshot_blob"],
                ],
            ),
            (
                "open_file_version_decision",
                vec![vec!["idx_workspace_file_versions"]],
            ),
            (
                "open_partition_decisions",
                vec![vec!["idx_workspace_file_versions"]],
            ),
            (
                "csharp_unselected_include",
                vec![
                    vec!["idx_csharp_compilation_items_path"],
                    vec![
                        "idx_workspace_file_versions_snapshot_kind",
                        "idx_workspace_file_versions_snapshot_path",
                    ],
                ],
            ),
            ("csharp_rule_gaps", vec![vec!["USING INTEGER PRIMARY KEY"]]),
            (
                "csharp_rule_compilations",
                vec![vec!["idx_csharp_compilations_set_instance"]],
            ),
            (
                "csharp_rule_items",
                vec![vec!["idx_csharp_compilation_items_path"]],
            ),
        ];
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for (name, required) in &cases {
                let query = pinned(name);
                let plan = explain_pin(&conn, &query);
                if name.contains("source_enumeration")
                    || name.contains("covering_gap")
                    || name.contains("global_using")
                    || *name == "csharp_extent_overlay_counts"
                {
                    // Only one-row constants, JSON of one value, the one-row
                    // extent state and a compilation's staged members may be
                    // scanned; every persisted table is reached by an index.
                    for detail in &plan {
                        assert!(
                            !detail.starts_with("SCAN ")
                                || [
                                    "SCAN CONSTANT ROW",
                                    "SCAN j VIRTUAL TABLE",
                                    "SCAN m",
                                    // One route's key-ordered children, each
                                    // reached by its own primary-key SEARCH.
                                    "SCAN (subquery-",
                                    "SCAN temp.selected_csharp_extent_state"
                                ]
                                .iter()
                                .any(|allowed| detail.starts_with(allowed)),
                            "{state} {name}: scanned a table: {plan:#?}"
                        );
                    }
                }
                if *name == "csharp_unseen_branch_files" {
                    assert!(
                        plan.first().is_some_and(|line| line.contains(
                            "SCAN chains USING INDEX idx_csharp_undecided_chains_nonblank"
                        )),
                        "{state}: nonblank chains must drive the reader: {plan:?}"
                    );
                }
                let required = required
                    .iter()
                    .map(|alternatives| alternatives.as_slice())
                    .collect::<Vec<_>>();
                assert_pin_plan(state, name, &plan, &required);
            }
            let plan = explain_pin(&conn, &pinned("csharp_extent_overlay_affected"));
            assert!(
                plan.iter()
                    .any(|line| line
                        .contains("idx_csharp_members_path (workspace_id=? AND rel_path=?)")),
                "{state}: overlay masks must seek individual member paths: {plan:?}"
            );
        }
        conn.execute("UPDATE csharp_compilations SET symbols_closed = 1, open_reason = NULL WHERE compilation_id = 1", []).unwrap();
        conn.execute("INSERT INTO csharp_compilation_symbols(compilation_id, symbol, source) VALUES(1, 'DEBUG', 'define_constants')", []).unwrap();
        drop(conn);
        let environment = store
            .csharp_owner_environment(
                CSharpCompilationSetRef {
                    id: SET_ID,
                    output_digest: [0; 32],
                },
                1,
            )
            .unwrap()
            .unwrap();
        assert_eq!(environment.owner_key, "\0loose");
        assert_eq!(environment.symbols, ["DEBUG"]);
        assert!(environment.closed);
        assert_eq!(environment.open_reason, None);
        assert_eq!(
            store
                .csharp_owner_environment(
                    CSharpCompilationSetRef {
                        id: SET_ID,
                        output_digest: [0; 32]
                    },
                    2
                )
                .unwrap()
                .unwrap()
                .owner_key,
            "Proj2/Proj2.csproj"
        );
        assert_eq!(
            store
                .csharp_owner_environment(
                    CSharpCompilationSetRef {
                        id: SET_ID,
                        output_digest: [0; 32]
                    },
                    -1
                )
                .unwrap(),
            None
        );
        let snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId(WORKSPACE.to_owned()),
            lang: STORAGE_LANGUAGE.to_owned(),
            generation: super::super::GenerationId(GENERATION),
            revision: REVISION,
        };
        let selected = store
            .selected_csharp_compilations(&snapshot)
            .unwrap()
            .unwrap();
        let probes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&probes);
        let subscription = brokk_bifrost_core::cache_db::sql_profile::subscribe_test_statements(
            &selected.conn,
            std::sync::Arc::new(move |sql| {
                if sql == CAPTURED_SET_SQL {
                    counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }),
        );
        let path = "App/Sub/Thing.cs";
        assert_eq!(
            selected.compilations_of(path).unwrap().unwrap().proven,
            store
                .csharp_compilations_of_set(SET_ID, path)
                .unwrap()
                .unwrap()
                .proven
        );
        assert_eq!(
            probes.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "standalone membership validates once, including nested evaluation"
        );
        drop(subscription);
        let candidate = "App/Sub/NotYetPublished.cs";
        assert_eq!(
            selected
                .compilations_of(candidate)
                .unwrap()
                .map(|m| m.proven),
            None
        );
        assert!(
            store
                .csharp_compilations_of_set(SET_ID, candidate)
                .unwrap()
                .unwrap()
                .proven
                .contains(&1)
        );
        assert_eq!(
            store
                .csharp_compilations_of_set(-1, candidate)
                .unwrap()
                .map(|m| m.proven),
            None
        );
        drop(selected);
        let mut conn = store.conn.lock().unwrap();
        probes.store(0, std::sync::atomic::Ordering::Relaxed);
        let counted = std::sync::Arc::clone(&probes);
        let _subscription = brokk_bifrost_core::cache_db::sql_profile::subscribe_test_statements(
            &conn,
            std::sync::Arc::new(move |sql| {
                if sql == CAPTURED_SET_SQL {
                    counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }),
        );
        let tx = conn.transaction().unwrap();
        extent::publish(&tx, &snapshot, None, &[], store.retention_budget()).unwrap();
        assert_eq!(
            probes.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "all selected files share one transaction-bound publication proof"
        );
        tx.rollback().unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15587: an inconsistent (symbols_closed, open_reason) pair was read as a closed or open C# symbol set"
    )]
    fn corrupt_symbol_closure_fails_closed_on_both_readers() {
        for (closed, open_reason) in [
            // Closed with a reason, open without one, and an unknown reason.
            ("1", "'unrestored'"),
            ("0", "NULL"),
            ("0", "'bogus_reason'"),
            // A boolean outside {0, 1}.
            ("2", "NULL"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let db = dir.path().join("cache.db");
            let store = AnalyzerStore::open_persistent(&db).unwrap();
            let conn = rusqlite::Connection::open(&db).unwrap();
            conn.pragma_update(None, "foreign_keys", true).unwrap();
            conn.execute(
                "INSERT OR IGNORE INTO analysis_epochs(lang,generation) VALUES('csharp',0)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO workspace_revisions VALUES(?1,'csharp',0,1,0)",
                [WORKSPACE],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO workspace_heads VALUES(?1,'csharp',0,1)",
                [WORKSPACE],
            )
            .unwrap();
            conn.execute("INSERT INTO csharp_compilation_sets(set_id,workspace_id,lang,generation,derivation_identity,input_digest,output_digest,gaps) VALUES(1,?1,'csharp',0,?2,?3,?3,jsonb('[]'))",params![WORKSPACE,derivation_identity(),[1_u8;32].as_slice()]).unwrap();
            conn.execute(
                "INSERT INTO csharp_compilation_selections VALUES(?1,'csharp',0,1,1)",
                [WORKSPACE],
            )
            .unwrap();
            conn.execute_batch("INSERT INTO csharp_compilations(compilation_id,set_id,references_complete,transitive_flow,global_usings_complete,internals_visible_to_complete,global_usings,internals_visible_to) VALUES(1,1,1,0,1,1,jsonb('[]'),jsonb('[]'));").unwrap();
            let captured = CSharpCompilationSetRef {
                id: 1,
                output_digest: [1; 32],
            };
            let snapshot = WorkspaceSnapshotId {
                workspace_id: WorkspaceId(WORKSPACE.into()),
                lang: "csharp".into(),
                generation: GenerationId(0),
                revision: 1,
            };
            // The valid default row reads before the corruption.
            assert!(
                store
                    .csharp_owner_environment(captured, 1)
                    .unwrap()
                    .is_some()
            );
            conn.execute_batch("PRAGMA ignore_check_constraints=ON")
                .unwrap();
            conn.execute_batch(&format!(
                "UPDATE csharp_compilations SET symbols_closed={closed}, open_reason={open_reason} WHERE compilation_id=1"
            ))
            .unwrap();
            conn.execute_batch("PRAGMA ignore_check_constraints=OFF")
                .unwrap();
            let error = store.csharp_owner_environment(captured, 1).unwrap_err();
            assert!(
                error.is_corrupt(),
                "owner environment ({closed}, {open_reason}): {error:?}"
            );
            let selected = store
                .selected_csharp_compilations(&snapshot)
                .unwrap()
                .unwrap();
            let error = selected.configurations().unwrap_err();
            assert!(
                error.is_corrupt(),
                "selected configurations ({closed}, {open_reason}): {error:?}"
            );
        }
    }

    #[test]
    fn unseen_branch_reader_keeps_retained_revision_flags() {
        use super::super::{ParseVariant, WorkspaceFileRow, WorkspaceId};
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let generation = store
            .ensure_language_epoch_value("csharp", "unseen-test")
            .unwrap();
        let workspace = WorkspaceId("e".repeat(64));
        let oid = git2::Oid::from_str("1111111111111111111111111111111111111111").unwrap();
        let other_oid = git2::Oid::from_str("2222222222222222222222222222222222222222").unwrap();
        let keys = [
            crate::gitblob::BlobKey {
                oid,
                lang: "csharp".into(),
                variant: ParseVariant::Digest([1; 32]),
            },
            crate::gitblob::BlobKey {
                oid: other_oid,
                lang: "csharp".into(),
                variant: ParseVariant::Digest([2; 32]),
            },
            crate::gitblob::BlobKey {
                oid,
                lang: "csharp".into(),
                variant: ParseVariant::Digest([3; 32]),
            },
        ];
        let decision = |byte| FileVersionDecision {
            decision_digest: [byte; 32],
            assignment_digest: [byte; 32],
        };
        let first_files = [
            WorkspaceFileRow {
                rel_path: "Flagged.cs".into(),
                blob_oid: oid,
                decision: Some(decision(1)),
            },
            WorkspaceFileRow {
                rel_path: "Quiet.cs".into(),
                blob_oid: other_oid,
                decision: Some(decision(2)),
            },
        ];
        let publish = |files: &[WorkspaceFileRow]| {
            store
                .sync_workspace_inputs_for_workspace(
                    &workspace,
                    "csharp",
                    generation,
                    files,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                )
                .unwrap()
        };
        let old = publish(&first_files);
        assert!(store.unseen_branch_files(&old).unwrap().is_empty());
        store.register_blobs(&keys, generation).unwrap();
        let conn = store.conn.lock().unwrap();
        conn.execute("INSERT INTO csharp_undecided_chains(blob_id,chain,directive_start,directive_end,omitted_nonblank,invalid_condition,unknown_symbols,open_reasons,disagreeing_owners) VALUES((SELECT id FROM blobs WHERE blob_oid=?1 AND lang='csharp' AND parse_variant=?2),0,4,12,1,0,jsonb('[\"DEBUG\"]'),jsonb('[]'),jsonb('[]'))", params![oid.to_string(), [1u8; 32].as_slice()]).unwrap();
        drop(conn);
        let expected = UnseenBranchFile {
            rel_path: "Flagged.cs".into(),
            variant: [1; 32],
            chains: vec![UndecidedChainRow {
                chain: 0,
                directive_start: 4,
                directive_end: 12,
                omitted_nonblank: true,
                invalid_condition: false,
                unknown_symbols: vec!["DEBUG".into()],
                open_reasons: vec![],
                disagreeing_owners: vec![],
            }],
        };
        assert_eq!(
            store.unseen_branch_files(&old).unwrap(),
            std::slice::from_ref(&expected)
        );
        let new = publish(&[
            WorkspaceFileRow {
                decision: Some(decision(3)),
                ..first_files[0].clone()
            },
            first_files[1].clone(),
        ]);
        assert_eq!(store.unseen_branch_files(&old).unwrap(), [expected]);
        assert!(store.unseen_branch_files(&new).unwrap().is_empty());
    }

    #[test]
    fn selected_source_census_counts_missing_and_incomplete_publications() {
        use super::super::{BlobKey, ParseVariant, WorkspaceFileRow, WorkspaceId};
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let generation = store
            .ensure_language_epoch_value("csharp", "census-fixture")
            .unwrap();
        let workspace = WorkspaceId("a".repeat(64));
        let names = [
            "Flagged.cs",
            "Empty.cs",
            "Incomplete.cs",
            "MissingBlob.cs",
            "MissingDecision.cs",
        ];
        let oids = (1..=5)
            .map(|n| git2::Oid::from_str(&format!("{n:040x}")).unwrap())
            .collect::<Vec<_>>();
        let files = names
            .iter()
            .enumerate()
            .map(|(i, name)| WorkspaceFileRow {
                rel_path: (*name).into(),
                blob_oid: oids[i],
                decision: (i != 4).then_some(FileVersionDecision {
                    decision_digest: [i as u8 + 1; 32],
                    assignment_digest: [i as u8 + 1; 32],
                }),
            })
            .collect::<Vec<_>>();
        let snapshot = store
            .sync_workspace_inputs_for_workspace(
                &workspace,
                "csharp",
                generation,
                &files,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
            )
            .unwrap();
        let keys = (0..3)
            .map(|i| BlobKey {
                oid: oids[i],
                lang: "csharp".into(),
                variant: ParseVariant::Digest([i as u8 + 1; 32]),
            })
            .collect::<Vec<_>>();
        store.register_blobs(&keys, generation).unwrap();
        let insert_meta = |oid: git2::Oid, digest: u8, complete: bool| {
            store.conn.lock().unwrap().execute(
                "INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete) SELECT id,'csharp',0,'',0,0,0,0,0,0,0,0,?3 FROM blobs WHERE blob_oid=?1 AND parse_variant=?2",
                params![oid.to_string(), [digest;32].as_slice(), complete],
            ).unwrap();
        };
        insert_meta(oids[0], 1, true);
        insert_meta(oids[1], 2, true); // A complete zero-chain result is certified.
        insert_meta(oids[2], 3, false);
        store.conn.lock().unwrap().execute(
            "INSERT INTO csharp_undecided_chains(blob_id,chain,directive_start,directive_end,omitted_nonblank,invalid_condition,unknown_symbols,open_reasons,disagreeing_owners) VALUES((SELECT id FROM blobs WHERE blob_oid=?1 AND parse_variant=?2),0,0,1,1,0,jsonb('[]'),jsonb('[]'),jsonb('[]'))",
            params![oids[0].to_string(), [1u8;32].as_slice()],
        ).unwrap();
        let census = store
            .csharp_selected_unseen_branch_census(&snapshot, generation, &[])
            .unwrap();
        assert_eq!(census.uncertified_count, 3);
        assert_eq!(census.rows.len(), 1);
        assert_eq!(census.rows[0].rel_path, "Flagged.cs");
        assert_eq!(census.sample.len(), 3);
        let masked = store
            .csharp_selected_unseen_branch_census(
                &snapshot,
                generation,
                &["MissingDecision.cs".into(), "Flagged.cs".into()],
            )
            .unwrap();
        assert_eq!(masked.uncertified_count, 2);
        assert!(masked.rows.is_empty());
        let zero_chain_only = store
            .csharp_selected_unseen_branch_census(
                &snapshot,
                generation,
                &[
                    "Flagged.cs".into(),
                    "Incomplete.cs".into(),
                    "MissingBlob.cs".into(),
                    "MissingDecision.cs".into(),
                ],
            )
            .unwrap();
        assert_eq!(zero_chain_only.uncertified_count, 0);
        assert!(zero_chain_only.rows.is_empty());
        store.conn.lock().unwrap().execute(
            "UPDATE blob_meta SET is_complete=1 WHERE blob_id=(SELECT id FROM blobs WHERE blob_oid=?1 AND parse_variant=?2)",
            params![oids[2].to_string(), [3u8;32].as_slice()],
        ).unwrap();
        let census = store
            .csharp_selected_unseen_branch_census(&snapshot, generation, &[])
            .unwrap();
        assert_eq!(census.uncertified_count, 2);
        let key = BlobKey {
            oid: oids[3],
            lang: "csharp".into(),
            variant: ParseVariant::Digest([4; 32]),
        };
        store.register_blobs(&[key], generation).unwrap();
        insert_meta(oids[3], 4, true);
        let census = store
            .csharp_selected_unseen_branch_census(&snapshot, generation, &[])
            .unwrap();
        assert_eq!(census.uncertified_count, 1);
        assert_eq!(census.sample, ["MissingDecision.cs"]);
        store
            .ensure_language_epoch_value("csharp", "next-census-epoch")
            .unwrap();
        let stale = store.csharp_selected_unseen_branch_census(&snapshot, generation, &[]);
        assert!(
            stale.is_err(),
            "old generation cannot certify after an epoch advance"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn decision_replacement_keeps_earlier_revisions_for_unchanged_content() {
        use super::super::{WorkspaceFileRow, WorkspaceId, WorkspaceSnapshots};
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let generation = store
            .ensure_language_epoch_value("csharp", "configured-test")
            .unwrap();
        let workspace = WorkspaceId("c".repeat(64));
        let oid = git2::Oid::from_str("1111111111111111111111111111111111111111").unwrap();
        let files = [WorkspaceFileRow {
            decision: None,
            rel_path: "App.cs".into(),
            blob_oid: oid,
        }];
        let first = FileVersionDecision {
            decision_digest: [1; 32],
            assignment_digest: [11; 32],
        };
        let second = FileVersionDecision {
            decision_digest: [2; 32],
            assignment_digest: [12; 32],
        };
        let third = FileVersionDecision {
            decision_digest: [3; 32],
            assignment_digest: [13; 32],
        };
        let publish = |decision| {
            store
                .sync_workspace_inputs_for_workspace(
                    &workspace,
                    "csharp",
                    generation,
                    &[WorkspaceFileRow {
                        decision: Some(decision),
                        ..files[0].clone()
                    }],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                )
                .unwrap()
        };
        let legacy = store
            .sync_workspace_inputs_for_workspace(
                &workspace,
                "csharp",
                generation,
                &files,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
            )
            .unwrap();
        let old = publish(first);
        assert!(old.revision > legacy.revision);
        assert_eq!(
            store
                .csharp_file_version_decision(&legacy, "App.cs")
                .unwrap(),
            None
        );
        let current = publish(second);
        assert!(current.revision > old.revision);
        assert_eq!(
            publish(second),
            current,
            "unchanged identity carries the file version forward"
        );
        assert_eq!(
            store.csharp_file_version_decision(&old, "App.cs").unwrap(),
            Some(first)
        );
        assert_eq!(
            store
                .csharp_file_version_decision(&current, "App.cs")
                .unwrap(),
            Some(second)
        );
        assert_eq!(
            store
                .csharp_file_version_decision(&current, "Absent.cs")
                .unwrap(),
            None
        );
        let snapshots = [("csharp".into(), current.clone())]
            .into_iter()
            .collect::<WorkspaceSnapshots>();
        let generations = [("csharp".into(), generation)]
            .into_iter()
            .collect::<crate::hash::HashMap<_, _>>();
        let changed = store
            .replace_path_symbol_unit(
                &workspace,
                &snapshots,
                &store
                    .capture_workspace_projection_incarnations(&snapshots)
                    .unwrap(),
                &["csharp".into()],
                &generations,
                "App.cs",
                Some(("csharp", oid, Some(third))),
                None,
                &[],
                &[],
                &[],
                &[],
                None,
                None,
            )
            .unwrap();
        assert_eq!(
            store
                .csharp_file_version_decision(&changed["csharp"], "App.cs")
                .unwrap(),
            Some(third)
        );
        assert_eq!(
            store.csharp_file_version_decision(&old, "App.cs").unwrap(),
            Some(first)
        );
        assert_eq!(
            store
                .csharp_file_version_decision(&current, "App.cs")
                .unwrap(),
            Some(second)
        );
        let conn = store.read_conn().unwrap();
        assert_eq!(conn.query_row("SELECT count(*), count(DISTINCT blob_oid) FROM workspace_file_versions WHERE input_kind = 'source'", [], |row| Ok((row.get::<_,i64>(0)?,row.get::<_,i64>(1)?))).unwrap(), (4,1));
        drop(conn);
        let other = WorkspaceId("d".repeat(64));
        let legacy = store
            .sync_workspace_inputs_for_workspace(
                &other,
                "csharp",
                generation,
                &files,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
            )
            .unwrap();
        let base = [("csharp".into(), legacy.clone())]
            .into_iter()
            .collect::<WorkspaceSnapshots>();
        let updated = store
            .replace_path_symbol_unit(
                &other,
                &base,
                &store
                    .capture_workspace_projection_incarnations(&base)
                    .unwrap(),
                &["csharp".into()],
                &generations,
                "App.cs",
                Some(("csharp", oid, Some(first))),
                None,
                &[],
                &[],
                &[],
                &[],
                None,
                None,
            )
            .unwrap();
        assert!(updated["csharp"].revision > legacy.revision);
        assert_eq!(
            store
                .csharp_file_version_decision(&legacy, "App.cs")
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .csharp_file_version_decision(&updated["csharp"], "App.cs")
                .unwrap(),
            Some(first)
        );
    }

    #[test]
    fn output_digest_covers_recorded_gaps() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let mut conn = store.conn.lock().unwrap();
        let tx = conn.transaction().unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: crate::analyzer::store::WorkspaceId(WORKSPACE.to_owned()),
            lang: STORAGE_LANGUAGE.to_owned(),
            generation: crate::analyzer::store::GenerationId(GENERATION),
            revision: REVISION,
        };
        let facts = |missing: &str| CSharpCompilationFacts {
            compilations: vec![CSharpCompilationFact {
                symbols: Default::default(),
                project_path: Some("App/App.csproj".to_owned()),
                items: Vec::new(),
                inventory_gap_indices: Vec::new(),
                references: Vec::new(),
                references_complete: false,
                transitive_flow: true,
                metadata: CSharpCompilationMetadata::default(),
            }],
            membership_complete: true,
            gaps: vec![CSharpCompilationGap {
                code: "unresolved_project_reference".to_owned(),
                path: "App/App.csproj".to_owned(),
                evidence: missing.to_owned(),
            }],
        };
        let digest = |set_id: i64| {
            tx.query_row(
                "SELECT output_digest FROM csharp_compilation_sets WHERE set_id = ?1",
                [set_id],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .unwrap()
        };
        let first = insert_set(
            &tx,
            &snapshot.workspace_id,
            snapshot.generation,
            &[1; 32],
            &facts("../MissingA/MissingA.csproj"),
        )
        .unwrap();
        let second = insert_set(
            &tx,
            &snapshot.workspace_id,
            snapshot.generation,
            &[2; 32],
            &facts("../MissingB/MissingB.csproj"),
        )
        .unwrap();
        let same = insert_set(
            &tx,
            &snapshot.workspace_id,
            snapshot.generation,
            &[3; 32],
            &facts("../MissingA/MissingA.csproj"),
        )
        .unwrap();
        assert_ne!(
            digest(first.id),
            digest(second.id),
            "gap evidence is caller-visible output"
        );
        assert_eq!(
            digest(first.id),
            digest(same.id),
            "equal rules and gaps keep one output identity"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13570: a writer reused a C# set while GC was draining its payload"
    )]
    fn reclaiming_set_writer_creates_same_digest_while_gc_drains() {
        use brokk_bifrost_core::cache_gc::{after_batch_commit_for_test, force_gc};
        use std::{cell::Cell, rc::Rc, sync::Arc};
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("cache.db");
        let store = Arc::new(AnalyzerStore::open_persistent(&db).unwrap());
        let mut conn = rusqlite::Connection::open(&db).unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        conn.execute("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,'csharp',0,1),(?1,'csharp',0,2)",[WORKSPACE]).unwrap();
        conn.execute(
            "INSERT INTO workspace_heads VALUES(?1,'csharp',0,2)",
            [WORKSPACE],
        )
        .unwrap();
        conn.execute("INSERT INTO csharp_compilation_sets(set_id,workspace_id,lang,generation,derivation_identity,input_digest,output_digest,gaps) VALUES(1,?1,'csharp',0,?2,?3,zeroblob(32),jsonb('[]'))",params![WORKSPACE,derivation_identity(),[9_u8;32].as_slice()]).unwrap();
        conn.execute(
            "INSERT INTO csharp_compilation_selections VALUES(?1,'csharp',0,1,1)",
            [WORKSPACE],
        )
        .unwrap();
        conn.execute_batch("INSERT INTO csharp_compilations(compilation_id,set_id,references_complete,transitive_flow,global_usings_complete,internals_visible_to_complete,global_usings,internals_visible_to) VALUES(1,1,1,0,1,1,jsonb('[]'),jsonb('[]'));
            WITH RECURSIVE n(x) AS(VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<12000) INSERT INTO csharp_compilation_symbols SELECT 1,printf('OLD_%d',x),'sdk' FROM n;").unwrap();
        let fresh = Rc::new(Cell::new(0));
        let result = fresh.clone();
        let writer = store.clone();
        after_batch_commit_for_test(move || {
            assert!(
                writer
                    .csharp_owner_environment(
                        CSharpCompilationSetRef {
                            id: 1,
                            output_digest: [0; 32]
                        },
                        1
                    )
                    .unwrap_err()
                    .is_revision_retired()
            );
            assert!(
                writer
                    .csharp_compilations_of_set(1, "Probe.cs")
                    .unwrap()
                    .is_none()
            );
            assert!(
                rule_index::CSharpRuleIndexHandle::default()
                    .get(&writer, 1, [0; 32])
                    .unwrap_err()
                    .is_revision_retired()
            );
            let id=writer.conn.execute(move |conn| -> Result<i64> {
                let tx=conn.transaction()?;
                assert!(tx.query_row("SELECT count(*) FROM csharp_compilation_symbols WHERE compilation_id=1",[],|row|row.get::<_,i64>(0))? >0,"writer must interleave before old drain completes");
                let workspace=super::super::WorkspaceId(WORKSPACE.to_owned());
                assert!(existing_set(&tx,&workspace,super::super::GenerationId(0),&[9;32])?.is_none());
                let facts=CSharpCompilationFacts { compilations:vec![CSharpCompilationFact { symbols:Default::default(),project_path:Some("Fresh.csproj".into()),items:Vec::new(),inventory_gap_indices:Vec::new(),references:Vec::new(),references_complete:true,transitive_flow:true,metadata:CSharpCompilationMetadata::default() }],membership_complete:true,gaps:Vec::new() };
                let next=insert_set(&tx,&workspace,super::super::GenerationId(0),&[9;32],&facts)?;
                assert_ne!(next.id,1);
                tx.execute("INSERT INTO csharp_compilation_selections VALUES(?1,'csharp',0,2,?2)",params![WORKSPACE,next.id])?;
                tx.commit()?; Ok(next.id)
            }).unwrap();
            result.set(id);
        });
        let repo = git2::Repository::init(dir.path()).unwrap();
        force_gc(&db, &repo, dir.path()).unwrap();
        assert!(fresh.get() > 1);
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM csharp_compilation_sets WHERE set_id=1",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM csharp_compilations WHERE set_id=?1",
                [fresh.get()],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1,
            "fresh writer payload must survive old drain"
        );
        let tx = conn.transaction().unwrap();
        assert_eq!(
            existing_set(
                &tx,
                &super::super::WorkspaceId(WORKSPACE.to_owned()),
                super::super::GenerationId(0),
                &[9; 32]
            )
            .unwrap()
            .unwrap()
            .id,
            fresh.get()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13570: discarded diff workspace retained its newest C# set and complete inventory forever"
    )]
    fn discarded_workspace_releases_its_newest_unselected_set() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("cache.db");
        let store = AnalyzerStore::open_persistent(&db).unwrap();
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        conn.execute("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,'csharp',0,1),(?2,'csharp',0,1)",params![WORKSPACE,"b".repeat(64)]).unwrap();
        conn.execute(
            "INSERT INTO workspace_heads VALUES(?1,'csharp',0,1),(?2,'csharp',0,1)",
            params![WORKSPACE, "b".repeat(64)],
        )
        .unwrap();
        conn.execute("INSERT INTO csharp_compilation_sets(set_id,workspace_id,lang,generation,derivation_identity,input_digest,output_digest,gaps)
            VALUES(1,?1,'csharp',0,zeroblob(32),zeroblob(32),zeroblob(32),jsonb('[]')),
                  (2,?2,'csharp',0,zeroblob(32),zeroblob(32),zeroblob(32),jsonb('[]'))",params![WORKSPACE,"b".repeat(64)]).unwrap();
        conn.execute(
            "INSERT INTO csharp_compilation_selections VALUES(?1,'csharp',0,1,1)",
            [WORKSPACE],
        )
        .unwrap();
        conn.execute_batch("INSERT INTO csharp_compilations(compilation_id,set_id,references_complete,transitive_flow,global_usings_complete,internals_visible_to_complete,global_usings,internals_visible_to)
            VALUES(1,1,1,0,1,1,jsonb('[]'),jsonb('[]'));
            WITH RECURSIVE n(x) AS(VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<12000)
            INSERT INTO csharp_compilation_symbols SELECT 1,printf('SYM_%d',x),'sdk' FROM n;").unwrap();
        assert_eq!(
            store
                .delete_workspace_projection(&super::super::WorkspaceId(WORKSPACE.to_owned()))
                .unwrap(),
            1
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM csharp_compilation_sets WHERE set_id=1",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1,
            "teardown itself must not cascade the set"
        );
        let repo = git2::Repository::init(dir.path()).unwrap();
        brokk_bifrost_core::cache_gc::force_gc(&db, &repo, dir.path()).unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM csharp_compilation_sets WHERE set_id=1",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM csharp_compilation_symbols",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM csharp_compilation_sets WHERE set_id=2 AND reclaiming=0",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1,
            "a live workspace keeps its newest unselected derivation"
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13570: reclaimed C# publication and compilation IDs aliased captured rules"
    )]
    fn captured_publication_refuses_reused_compilation_and_set_identity() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("cache.db");
        let store = std::sync::Arc::new(AnalyzerStore::open_persistent(&db).unwrap());
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO analysis_epochs(lang,generation) VALUES('csharp',0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO workspace_revisions VALUES(?1,'csharp',0,1,0)",
            [WORKSPACE],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO workspace_heads VALUES(?1,'csharp',0,1)",
            [WORKSPACE],
        )
        .unwrap();
        for (id, digest) in [(1, 1_u8), (2, 2_u8)] {
            conn.execute("INSERT INTO csharp_compilation_sets(set_id,workspace_id,lang,generation,derivation_identity,input_digest,output_digest,gaps) VALUES(?1,?2,'csharp',0,?3,?4,?4,jsonb('[]'))",params![id,WORKSPACE,derivation_identity(),[digest;32].as_slice()]).unwrap();
        }
        conn.execute(
            "INSERT INTO csharp_compilation_selections VALUES(?1,'csharp',0,1,1)",
            [WORKSPACE],
        )
        .unwrap();
        conn.execute_batch("INSERT INTO csharp_compilations(compilation_id,set_id,references_complete,transitive_flow,global_usings_complete,internals_visible_to_complete,global_usings,internals_visible_to) VALUES(1,1,1,0,1,1,jsonb('[]'),jsonb('[]'));").unwrap();
        conn.execute_batch("UPDATE csharp_compilation_sets SET gaps=jsonb('[[\"fixture_open\",\"Root\",\"unproved\"]]') WHERE set_id=1;
            UPDATE csharp_compilations SET inventory_open=1,inventory_gap_indices=jsonb('[0]') WHERE compilation_id=1;
            INSERT INTO csharp_compilation_items(compilation_id,ordinal,set_id,kind,rel_path,excluded_trees,gap_indices) VALUES(1,0,1,'open_tree','',jsonb('[]'),jsonb('[0]'));").unwrap();
        let captured = CSharpCompilationSetRef {
            id: 1,
            output_digest: [1; 32],
        };
        let handle = rule_index::CSharpRuleIndexHandle::default();
        assert!(handle.get(&store, 1, [1; 32]).unwrap().is_some());
        conn.execute_batch("WITH RECURSIVE n(x) AS(VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<12000) INSERT INTO csharp_compilation_symbols SELECT 1,printf('OLD_%d',x),'sdk' FROM n;").unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId(WORKSPACE.into()),
            lang: "csharp".into(),
            generation: GenerationId(0),
            revision: 1,
        };
        let old_view = store
            .selected_csharp_compilations(&snapshot)
            .unwrap()
            .unwrap();
        assert_eq!(old_view.referenced_closure(1).unwrap().0, [1]);
        assert!(!old_view.membership_complete().unwrap());
        conn.execute(
            "UPDATE csharp_compilation_selections SET set_id=2 WHERE workspace_id=?1",
            [WORKSPACE],
        )
        .unwrap();
        std::thread::scope(|scope| {
            let (paused_tx, paused_rx) = std::sync::mpsc::channel();
            let (resume_tx, resume_rx) = std::sync::mpsc::channel();
            let root = dir.path().to_path_buf();
            let db = db.clone();
            let collector = scope.spawn(move || {
                brokk_bifrost_core::cache_gc::after_batch_commit_for_test(move || {
                    paused_tx.send(()).unwrap();
                    resume_rx
                        .recv_timeout(std::time::Duration::from_secs(120))
                        .unwrap();
                });
                let repo = git2::Repository::init(&root).unwrap();
                brokk_bifrost_core::cache_gc::force_gc(&db, &repo, &root).unwrap();
            });
            paused_rx
                .recv_timeout(std::time::Duration::from_secs(120))
                .unwrap();
            // Always release and join the collector, including on assertion failure.
            let checks = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let left: i64 = conn
                    .query_row(
                        "SELECT count(*) FROM csharp_compilation_symbols WHERE compilation_id=1",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert!(
                    left > 0 && left < 12000,
                    "test must pause during an actual GC payload drain: {left}"
                );
                assert_eq!(
                    conn.query_row(
                        "SELECT reclaiming FROM csharp_compilation_sets WHERE set_id=1",
                        [],
                        |row| row.get::<_, i64>(0)
                    )
                    .unwrap(),
                    1
                );
                assert!(
                    old_view
                        .membership_complete()
                        .unwrap_err()
                        .is_revision_retired()
                );
                assert!(
                    old_view
                        .includes_selected()
                        .unwrap_err()
                        .is_revision_retired()
                );
                assert!(old_view.project_count().unwrap_err().is_revision_retired());
                assert!(old_view.metadata(1).unwrap_err().is_revision_retired());
                assert!(old_view.configurations().unwrap_err().is_revision_retired());
                assert!(
                    old_view
                        .compilations_of("Any.cs")
                        .unwrap_err()
                        .is_revision_retired()
                );
                assert!(
                    old_view
                        .inventory_gaps(1)
                        .unwrap_err()
                        .is_revision_retired()
                );
                assert!(old_view.gaps().unwrap_err().is_revision_retired());
                assert!(
                    old_view
                        .referenced_closure(1)
                        .unwrap_err()
                        .is_revision_retired()
                );
                assert!(
                    old_view
                        .visible_closure(1)
                        .unwrap_err()
                        .is_revision_retired()
                );
                assert!(
                    old_view
                        .open_inventories(1)
                        .unwrap_err()
                        .is_revision_retired()
                );
                assert!(
                    handle
                        .get(&store, 1, [1; 32])
                        .unwrap_err()
                        .is_revision_retired()
                );
                assert!(
                    store
                        .csharp_owner_environment(captured, 1)
                        .unwrap_err()
                        .is_revision_retired()
                );
            }));
            resume_tx.send(()).unwrap();
            collector.join().unwrap();
            if let Err(panic) = checks {
                std::panic::resume_unwind(panic);
            }
        });
        conn.execute_batch("INSERT INTO csharp_compilations(set_id,references_complete,transitive_flow,global_usings_complete,internals_visible_to_complete,global_usings,internals_visible_to) VALUES(2,1,0,1,1,jsonb('[]'),jsonb('[]'));").unwrap();
        assert_eq!(
            conn.last_insert_rowid(),
            1,
            "compilation ID reuse is independent of fenced set IDs"
        );
        assert!(
            old_view
                .referenced_closure(1)
                .unwrap_err()
                .is_revision_retired()
        );
        assert!(
            old_view
                .visible_closure(1)
                .unwrap_err()
                .is_revision_retired()
        );
        assert!(
            old_view
                .open_inventories(1)
                .unwrap_err()
                .is_revision_retired()
        );
        assert!(
            handle
                .get(&store, 1, [1; 32])
                .unwrap_err()
                .is_revision_retired()
        );
        assert!(
            store
                .csharp_owner_environment(captured, 1)
                .unwrap_err()
                .is_revision_retired()
        );
        assert!(
            store
                .csharp_owner_environment(
                    CSharpCompilationSetRef {
                        id: 2,
                        output_digest: [2; 32]
                    },
                    1
                )
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .csharp_owner_environment(
                    CSharpCompilationSetRef {
                        id: 2,
                        output_digest: [2; 32]
                    },
                    99
                )
                .unwrap()
                .is_none()
        );
        // Explicitly simulate the old non-AUTOINCREMENT allocator to test the
        // independent digest fence. Automatic allocation is covered in core.
        conn.execute("INSERT INTO csharp_compilation_sets(set_id,workspace_id,lang,generation,derivation_identity,input_digest,output_digest,gaps) VALUES(1,?1,'csharp',0,?2,?3,?4,jsonb('[]'))",params![WORKSPACE,derivation_identity(),[3_u8;32].as_slice(),[2_u8;32].as_slice()]).unwrap();
        assert!(
            rule_index::CSharpRuleIndexHandle::default()
                .get(&store, 1, [1; 32])
                .unwrap_err()
                .is_revision_retired()
        );
        assert!(
            handle
                .get(&store, 1, [1; 32])
                .unwrap_err()
                .is_revision_retired()
        );
        assert!(
            CSharpRuleIndex::load(&conn, store.retention_budget(), 1, [1; 32])
                .unwrap_err()
                .is_revision_retired()
        );
        assert!(
            store
                .csharp_owner_environment(
                    CSharpCompilationSetRef {
                        id: 1,
                        output_digest: [2; 32]
                    },
                    1
                )
                .unwrap()
                .is_none(),
            "valid replacement set must not borrow a different set's reused owner ID"
        );
    }

    use super::super::workspace_inputs::UnavailableConfigurationCause;

    const OID_A: &str = "1111111111111111111111111111111111111111";

    fn input_unavailable(
        path: &str,
        cause: UnavailableConfigurationCause,
    ) -> UnavailableConfigurationInput {
        UnavailableConfigurationInput {
            rel_path: path.to_owned(),
            cause,
        }
    }

    fn digest_with(
        unavailable: &[UnavailableConfigurationInput],
        items: &[(&str, &str, bool)],
    ) -> [u8; 32] {
        compilation_input_digest_with_unavailable(
            items.iter().copied(),
            unavailable
                .iter()
                .map(|input| (input.rel_path.as_str(), input.cause)),
        )
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: unavailable C# input shared the cached set of an absent or healthy one"
    )]
    fn csharp_input_digest_separates_unavailable_inputs_and_keeps_healthy_digests() {
        let items = [("A/A.csproj", OID_A, true), ("B/B.csproj", OID_A, true)];
        assert_eq!(
            digest_with(&[], &items),
            compilation_input_digest(items.iter().copied()),
            "a workspace with no unavailable input keeps its digest byte for byte"
        );
        let oversized = digest_with(
            &[input_unavailable(
                "C/C.csproj",
                UnavailableConfigurationCause::Oversized,
            )],
            &items,
        );
        assert_ne!(oversized, digest_with(&[], &items));
        assert_ne!(
            oversized,
            digest_with(
                &[input_unavailable(
                    "C/C.csproj",
                    UnavailableConfigurationCause::ReadUnavailable
                )],
                &items,
            ),
            "the cause is part of the identity"
        );
        assert_ne!(
            oversized,
            digest_with(
                &[input_unavailable(
                    "D/D.csproj",
                    UnavailableConfigurationCause::Oversized
                )],
                &items,
            ),
            "the path is part of the identity"
        );
        let absent = [
            items[0],
            items[1],
            (
                "C/C.csproj",
                "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391",
                false,
            ),
        ];
        assert_ne!(
            oversized,
            digest_with(&[], &absent),
            "unavailable is not the same evidence as absent"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: unavailable inputs were dropped or double counted when merged with rows"
    )]
    fn csharp_bounded_inputs_merge_unavailable_rows_in_path_order() {
        let row = |path: &str, bytes: &[u8]| -> Result<ConfigurationRow> {
            Ok((
                path.to_owned(),
                Some(bytes.len()),
                Some(bytes.to_vec()),
                Some(true),
            ))
        };
        let unavailable = [
            input_unavailable(
                "A/Directory.Build.props",
                UnavailableConfigurationCause::Oversized,
            ),
            input_unavailable("C/C.csproj", UnavailableConfigurationCause::NonRegular),
        ];
        let (inputs, gaps) = bounded_configuration_inputs(
            [row("A/A.csproj", b"a"), row("B/B.csproj", b"b")],
            &unavailable,
        )
        .unwrap()
        .unwrap();
        assert!(gaps.is_empty(), "{gaps:?}");
        let rendered: Vec<_> = inputs
            .iter()
            .map(|input| {
                (
                    input.rel_path.as_str(),
                    match &input.source {
                        CSharpConfigurationSource::Bytes(_) => "bytes".to_owned(),
                        CSharpConfigurationSource::Unavailable(cause) => cause.as_str().to_owned(),
                        other => format!("{other:?}"),
                    },
                )
            })
            .collect();
        assert_eq!(
            rendered,
            [
                ("A/A.csproj", "bytes".to_owned()),
                ("A/Directory.Build.props", "oversized".to_owned()),
                ("B/B.csproj", "bytes".to_owned()),
                ("C/C.csproj", "non_regular".to_owned()),
            ]
        );

        let error =
            bounded_configuration_inputs([row("C/C.csproj", b"c")], &unavailable[1..]).unwrap_err();
        assert_eq!(error.kind, super::super::StoreErrorKind::Corrupt);
        let error =
            validate_unavailable_inputs(&unavailable, ["A/Directory.Build.props"]).unwrap_err();
        assert_eq!(error.kind, super::super::StoreErrorKind::Corrupt);
        let reversed = [unavailable[1].clone(), unavailable[0].clone()];
        let error = validate_unavailable_inputs(&reversed, []).unwrap_err();
        assert_eq!(error.kind, super::super::StoreErrorKind::Corrupt);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: unavailable inputs escaped the file cap or counted toward the byte total"
    )]
    fn csharp_bounded_inputs_count_unavailable_rows_in_the_file_cap_only() {
        let rows = (0..MAX_CONFIGURATION_FILES).map(|index| {
            Ok((
                format!("P{index:06}/P.csproj"),
                Some(1),
                Some(vec![b'x']),
                Some(true),
            ))
        });
        let unavailable = [input_unavailable(
            "Z/Z.csproj",
            UnavailableConfigurationCause::Oversized,
        )];
        let (inputs, gaps) = bounded_configuration_inputs(rows, &unavailable)
            .unwrap()
            .unwrap();
        assert_eq!(inputs.len(), MAX_CONFIGURATION_FILES);
        assert_eq!(
            gaps.iter()
                .map(|gap| (gap.code.as_str(), gap.path.as_str()))
                .collect::<Vec<_>>(),
            [(CONFIGURATION_FILE_CAP, "Z/Z.csproj")]
        );

        // Unavailable rows add no bytes: a full byte budget still admits them.
        let big = vec![b'x'; MAX_CONFIGURATION_FILE_BYTES];
        let rows = (0..MAX_CONFIGURATION_TOTAL_BYTES / MAX_CONFIGURATION_FILE_BYTES)
            .map(|index| {
                Ok((
                    format!("B{index:03}/B.csproj"),
                    Some(big.len()),
                    Some(big.clone()),
                    Some(true),
                ))
            })
            .collect::<Vec<_>>();
        let (inputs, gaps) = bounded_configuration_inputs(rows, &unavailable)
            .unwrap()
            .unwrap();
        assert!(gaps.is_empty(), "{gaps:?}");
        assert!(matches!(
            inputs.last().unwrap().source,
            CSharpConfigurationSource::Unavailable(UnavailableConfigurationCause::Oversized)
        ));
    }
}
