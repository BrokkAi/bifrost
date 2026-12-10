use super::placement_access::{
    PlacementKey, PlacementRead, certified_predecessor_or_selected_mount, read_placements,
};
use super::rust_privacy::complete_access_source_read;
use super::*;
use crate::analyzer::resolution::{
    DeclarationAccessDecision, DeclarationAccessRequest, DeclarationAccessRow, FactPageVisitor,
    LoweredRustDeclarationAuthority, LoweredRustReferenceContext, ReasonOwnerRow,
    SelectedDeclarationAccessSource, SelectedTypedFactSource, SelectedTypedRow,
    TypedFactReadOutcome, TypedFactRequest,
};

pub(crate) const REASON_OWNERS_SQL: &str = "SELECT gap.reason, authority.semantic_key
FROM resolution_gap_reasons AS gap
CROSS JOIN resolution_sites AS site
  ON site.blob_id=gap.blob_id AND site.site=gap.site AND site.role=1
CROSS JOIN resolution_rust_declaration_authorities AS authority
  ON authority.blob_id=site.blob_id AND authority.source_site=site.site
WHERE gap.blob_id=?1
  AND gap.reason IN (SELECT value FROM json_each(?2))
ORDER BY gap.reason";

pub use brokk_bifrost_resolution::inventory::RustBlobActivity;

/// Reverse-reference gate: the activity of each requested blob, aggregated over
/// the non-detached selected units whose summaries store a placement of the
/// blob's path. The per-unit verdict is `file_activity`
/// (`rust_file_activity.sql`, the one definition shared with the route index).
/// Across units: active when any unit says active; inactive when every unit
/// that mentions the file says inactive; unknown otherwise, including when no
/// unit mentions it. A unit mentions a file by a placement, an inactive
/// placement, or an undecided, unplaced or duplicate-placement gap naming it.
///
/// The stored rows describe the persisted files. A selection that overlays any
/// Rust file of a unit (a replacement or removal mask, or a content mount) can
/// change which modules its declaring files mount, so for such a unit an
/// `Inactive` verdict is stale and becomes `Unknown`: the caller is kept. The
/// summaries do not record which file declares an inactive module, so the
/// downgrade covers the whole unit. A manifest overlay that differs from the
/// selected revision makes the whole selection unavailable and has no row here.
pub(crate) const BLOB_PLACEMENT_ACTIVITY: &str = concat!(
    "WITH unresolved_path(summary_id, rel_path) AS MATERIALIZED (
 SELECT unit.summary_id, json_extract(gap.detail, '$.path')
 FROM selected_rust_unit_summaries AS unit
 CROSS JOIN main.rust_resolution_unit_summary_contexts AS context
  ON context.summary_id=unit.summary_id AND context.target_kind<>'detached'
 CROSS JOIN main.rust_resolution_unit_summary_gaps AS gap
  ON gap.summary_id=unit.summary_id
 AND gap.gap_kind IN ('unknown_activation','unplaced_module','duplicate_placement')
 WHERE json_extract(gap.detail, '$.path') IS NOT NULL
), probe(summary_id, rel_path) AS MATERIALIZED (
 SELECT unit.summary_id, mount.persisted_relative_path
 FROM json_each(?1) AS requested
 CROSS JOIN temp.selected_resolution_mounts AS mount ON mount.blob_id=requested.value
 CROSS JOIN main.resolution_unit_summary_members AS member
  INDEXED BY resolution_unit_summary_members_path
  ON member.rel_path=mount.persisted_relative_path
 CROSS JOIN selected_rust_unit_summaries AS unit
  ON unit.summary_id=member.summary_id
 AND unit.workspace_id=mount.workspace_id AND unit.generation=mount.generation
 CROSS JOIN main.rust_resolution_unit_summary_contexts AS context
  ON context.summary_id=unit.summary_id AND context.target_kind<>'detached'
 UNION
 SELECT unit.summary_id, mount.persisted_relative_path
 FROM json_each(?1) AS requested
 CROSS JOIN temp.selected_resolution_mounts AS mount ON mount.blob_id=requested.value
 CROSS JOIN main.resolution_unit_summary_input_files AS input
  INDEXED BY resolution_unit_summary_input_files_path
  ON input.rel_path=mount.persisted_relative_path
 CROSS JOIN selected_rust_unit_summaries AS unit
  ON unit.summary_id=input.summary_id
 AND unit.workspace_id=mount.workspace_id AND unit.generation=mount.generation
 CROSS JOIN main.rust_resolution_unit_summary_contexts AS context
  ON context.summary_id=unit.summary_id AND context.target_kind<>'detached'
 UNION
 SELECT unresolved_path.summary_id, mount.persisted_relative_path
 FROM json_each(?1) AS requested
 CROSS JOIN temp.selected_resolution_mounts AS mount ON mount.blob_id=requested.value
 CROSS JOIN unresolved_path ON unresolved_path.rel_path=mount.persisted_relative_path
 CROSS JOIN selected_rust_unit_summaries AS unit
  ON unit.summary_id=unresolved_path.summary_id
 AND unit.workspace_id=mount.workspace_id AND unit.generation=mount.generation
), ",
    include_str!("rust_file_activity.sql"),
    ", overlaid_summary(summary_id) AS (
 SELECT member.summary_id FROM (
   SELECT persisted_relative_path FROM temp.selected_resolution_overlay_masks WHERE storage_language='rust'
   UNION
   SELECT persisted_relative_path FROM temp.selected_resolution_content_mounts WHERE storage_language='rust'
  ) AS overlay
 CROSS JOIN main.resolution_unit_summary_members AS member
  INDEXED BY resolution_unit_summary_members_path
  ON member.rel_path=overlay.persisted_relative_path
 UNION
 SELECT input.summary_id FROM (
   SELECT persisted_relative_path FROM temp.selected_resolution_overlay_masks WHERE storage_language='rust'
   UNION
   SELECT persisted_relative_path FROM temp.selected_resolution_content_mounts WHERE storage_language='rust'
  ) AS overlay
 CROSS JOIN main.resolution_unit_summary_input_files AS input
  INDEXED BY resolution_unit_summary_input_files_path
  ON input.rel_path=overlay.persisted_relative_path
), gate_activity(summary_id, rel_path, activation) AS (
 SELECT summary_id, rel_path,
        CASE WHEN activation=0 AND summary_id IN (SELECT summary_id FROM overlaid_summary)
             THEN -1 ELSE activation END
 FROM file_activity
)
SELECT requested.value,
 CASE WHEN EXISTS (
  SELECT 1 FROM temp.selected_resolution_mounts AS mount
  CROSS JOIN gate_activity AS activity ON activity.rel_path=mount.persisted_relative_path
  CROSS JOIN selected_rust_unit_summaries AS unit
   ON unit.summary_id=activity.summary_id
  AND unit.workspace_id=mount.workspace_id AND unit.generation=mount.generation
  WHERE mount.blob_id=requested.value AND activity.activation=1
 ) THEN 1
 WHEN EXISTS (
  SELECT 1 FROM temp.selected_resolution_mounts AS mount
  CROSS JOIN gate_activity AS activity ON activity.rel_path=mount.persisted_relative_path
  CROSS JOIN selected_rust_unit_summaries AS unit
   ON unit.summary_id=activity.summary_id
  AND unit.workspace_id=mount.workspace_id AND unit.generation=mount.generation
  WHERE mount.blob_id=requested.value AND activity.activation=0
 ) AND NOT EXISTS (
  SELECT 1 FROM temp.selected_resolution_mounts AS mount
  CROSS JOIN gate_activity AS activity ON activity.rel_path=mount.persisted_relative_path
  CROSS JOIN selected_rust_unit_summaries AS unit
   ON unit.summary_id=activity.summary_id
  AND unit.workspace_id=mount.workspace_id AND unit.generation=mount.generation
  WHERE mount.blob_id=requested.value AND activity.activation<>0
 ) THEN 0 ELSE -1 END
FROM json_each(?1) AS requested ORDER BY requested.key"
);

impl SelectedResolutionOperation<'_, '_> {
    /// Read one verdict per input blob, preserving input order and duplicates.
    /// The batch and its evidence live only for this query; detached placements
    /// cannot prove activity or override positive Cargo inactivity evidence.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_blob_placement_activity(
        &self,
        blobs: &[i64],
    ) -> Result<Vec<(i64, super::RustBlobActivity)>> {
        let requested = serde_json::to_string(blobs).expect("blob ids serialize");
        let rows = self
            .ready
            .inventory
            .connection()
            .prepare_cached(BLOB_PLACEMENT_ACTIVITY)?
            .query_map([requested], |row| {
                let activation: i64 = row.get(1)?;
                Ok((row.get(0)?, RustBlobActivity::from_activation(activation)))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}

#[derive(Debug)]
#[doc(hidden)]
pub struct RustCrateAccessPolicy {
    pub(super) crate_keys: Vec<[u8; 32]>,
    pub(super) base_blobs: Vec<(BindingFragmentId, i64)>,
    /// The policy names itself with one identity the context minted for it.
    /// It belongs to no file, and it used to be a digest of the policy's own
    /// crate keys; the request's table numbers that digest now.
    pub(super) identity: SemanticId,
}

impl RustCrateAccessPolicy {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn new(
        crate_keys: Vec<[u8; 32]>,
        base_blobs: Vec<(BindingFragmentId, i64)>,
        identity: SemanticId,
    ) -> Self {
        Self {
            crate_keys,
            base_blobs,
            identity,
        }
    }
}

#[derive(Debug)]
pub(super) struct RustCrateSetAccessPolicy {
    pub(super) crate_keys: Vec<[u8; 32]>,
    pub(super) base_blobs: Vec<(BindingFragmentId, i64)>,
    /// See [`RustCrateAccessPolicy::identity`].
    pub(super) identity: SemanticId,
}

trait RustAccessDecisionSource: Send + Sync {
    fn identity(&self) -> SemanticId;
    fn decide(
        &self,
        facts: &dyn SelectedTypedFactSource,
        reference: Option<&SelectedTypedRow<LoweredRustReferenceContext>>,
        definition: Option<&SelectedTypedRow<LoweredRustDeclarationAuthority>>,
    ) -> Result<DeclarationAccessDecision>;
    fn visit_rust_access_pages(
        &self,
        facts: &dyn SelectedTypedFactSource,
        requests: TypedFactRequest<DeclarationAccessRequest>,
        cancellation: &CancellationToken,
        visitor: &mut FactPageVisitor<'_, DeclarationAccessRow>,
    ) -> Result<TypedFactReadOutcome>;
}

/// Rust declaration-authority rows are keyed by a declaration in one source
/// fragment. A shared name is a lookup recipe, not a concrete declaration.
fn local_rust_authority_definition(definition: SemanticId) -> Option<SemanticId> {
    definition.local_key().map(|_| definition)
}

pub(super) fn site_cfg_activation(
    atoms: &BTreeSet<String>,
    detached: bool,
    condition: &brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition,
) -> (
    brokk_bifrost_rust::selected_context::RustSelectedActivation,
    bool,
    Option<brokk_bifrost_rust::cfg::RustCfgSiteAssignment>,
) {
    if detached {
        brokk_bifrost_rust::cfg::detached_site_cfg_activation(atoms, condition)
    } else {
        brokk_bifrost_rust::cfg::crate_site_cfg_activation(atoms, condition)
    }
}

fn site_cfg_context<'a>(
    rows: impl IntoIterator<Item = (&'a BTreeSet<String>, bool)>,
    condition: &brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition,
) -> (
    brokk_bifrost_rust::selected_context::RustSelectedActivation,
    bool,
    Option<brokk_bifrost_rust::cfg::RustCfgSiteAssignment>,
) {
    use brokk_bifrost_rust::selected_context::RustSelectedActivation;

    let mut selected = None;
    for (atoms, detached) in rows {
        let context = site_cfg_activation(atoms, detached, condition);
        if selected
            .as_ref()
            .is_some_and(|previous| previous != &context)
        {
            return (RustSelectedActivation::Unknown, false, None);
        }
        selected = Some(context);
    }
    selected.unwrap_or((RustSelectedActivation::Unknown, false, None))
}

type RustAccessEndpointRows = (
    BTreeMap<SemanticId, SelectedTypedRow<LoweredRustReferenceContext>>,
    BTreeMap<SemanticId, SelectedTypedRow<LoweredRustDeclarationAuthority>>,
);

fn read_rust_access_endpoints(
    facts: &dyn SelectedTypedFactSource,
    requests: &[DeclarationAccessRequest],
    cancellation: &CancellationToken,
    visitor: &mut FactPageVisitor<'_, DeclarationAccessRow>,
) -> Result<std::ops::ControlFlow<TypedFactReadOutcome, RustAccessEndpointRows>> {
    let mut references = BTreeSet::new();
    let mut definitions = BTreeSet::new();
    for request in requests {
        if cancellation.is_cancelled() {
            return Ok(std::ops::ControlFlow::Break(
                TypedFactReadOutcome::cancelled(ResolutionCompletion::Complete),
            ));
        }
        references.insert(request.reference);
        definitions.insert(request.definition);
    }
    let references = references.into_iter().collect::<Vec<_>>();
    let definitions = definitions
        .into_iter()
        .filter_map(local_rust_authority_definition)
        .collect::<Vec<_>>();

    let mut reference_rows = BTreeMap::new();
    let mut collect_references = |rows: &[SelectedTypedRow<LoweredRustReferenceContext>]| {
        for row in rows {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            let key = row.row().reference();
            if reference_rows.insert(key, row.clone()).is_some() {
                return Err(StoreError::corrupt(format!(
                    "selected Rust reference context returned duplicate semantic: {key:?}"
                )));
            }
        }
        Ok(true)
    };
    let reference_outcome = if let Some(session) = visitor.resolution_session() {
        let mut nested_visitor = FactPageVisitor::with_maximum_rows_in_session(
            &mut collect_references,
            MAX_SOURCE_ROWS_PER_BATCH,
            session,
        );
        facts.visit_rust_reference_context_pages(
            TypedFactRequest::new(&references),
            cancellation,
            &mut nested_visitor,
        )?
    } else {
        let mut nested_visitor =
            FactPageVisitor::with_maximum_rows(&mut collect_references, MAX_SOURCE_ROWS_PER_BATCH);
        facts.visit_rust_reference_context_pages(
            TypedFactRequest::new(&references),
            cancellation,
            &mut nested_visitor,
        )?
    };
    if let Some(outcome) =
        complete_access_source_read(reference_outcome, cancellation, "Rust reference context")?
    {
        return Ok(std::ops::ControlFlow::Break(outcome));
    }

    let mut definition_rows = BTreeMap::new();
    let mut collect_definitions = |rows: &[SelectedTypedRow<LoweredRustDeclarationAuthority>]| {
        for row in rows {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            let key = row.row().definition();
            if definition_rows.insert(key, row.clone()).is_some() {
                return Err(StoreError::corrupt(format!(
                    "selected Rust declaration authority returned duplicate semantic: {key:?}"
                )));
            }
        }
        Ok(true)
    };
    let definition_outcome = if let Some(session) = visitor.resolution_session() {
        let mut nested_visitor = FactPageVisitor::with_maximum_rows_in_session(
            &mut collect_definitions,
            MAX_SOURCE_ROWS_PER_BATCH,
            session,
        );
        facts.visit_rust_declaration_authority_pages(
            TypedFactRequest::new(&definitions),
            cancellation,
            &mut nested_visitor,
        )?
    } else {
        let mut nested_visitor =
            FactPageVisitor::with_maximum_rows(&mut collect_definitions, MAX_SOURCE_ROWS_PER_BATCH);
        facts.visit_rust_declaration_authority_pages(
            TypedFactRequest::new(&definitions),
            cancellation,
            &mut nested_visitor,
        )?
    };
    if let Some(outcome) = complete_access_source_read(
        definition_outcome,
        cancellation,
        "Rust declaration authority",
    )? {
        return Ok(std::ops::ControlFlow::Break(outcome));
    }

    Ok(std::ops::ControlFlow::Continue((
        reference_rows,
        definition_rows,
    )))
}

// The engine trait is foreign, so the policy implementations are written out
// for each local policy type instead of as a blanket impl over
// `RustSelectedAccessPolicy`.
macro_rules! impl_selected_declaration_access_source {
    ($($policy:ty),+ $(,)?) => {$(
    impl SelectedDeclarationAccessSource for $policy {
    fn qualify_selection_path(
        &self,
        facts: &dyn SelectedTypedFactSource,
        reference: SemanticId,
        path: &mut PartialPath,
        cancellation: &CancellationToken,
    ) -> Result<Option<bool>> {
        super::declaration_access::SelectedDeclarationAccessRules::qualify_selection_path(
            &RustPointSelectedRules {
                policy: self,
                source: facts,
            },
            facts,
            reference,
            path,
            cancellation,
        )
    }

    fn identity(&self) -> SemanticId {
        RustAccessDecisionSource::identity(self)
    }

    fn declaration_activation(
        &self,
        facts: &dyn SelectedTypedFactSource,
        definition: SemanticId,
        cancellation: &CancellationToken,
        session: Option<&ResolutionSession>,
    ) -> Result<Option<(DeclarationAccessDecision, Option<SemanticId>)>> {
        rust_declaration_activation(self, facts, definition, cancellation, session)
    }

    fn visit_access_pages(
        &self,
        facts: &dyn SelectedTypedFactSource,
        requests: TypedFactRequest<DeclarationAccessRequest>,
        cancellation: &CancellationToken,
        visitor: &mut FactPageVisitor<'_, DeclarationAccessRow>,
    ) -> Result<TypedFactReadOutcome> {
        self.visit_rust_access_pages(facts, requests, cancellation, visitor)
    }

    fn visit_reason_owners(
        &self,
        facts: &dyn SelectedTypedFactSource,
        reasons: TypedFactRequest<SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut FactPageVisitor<'_, ReasonOwnerRow>,
    ) -> Result<TypedFactReadOutcome> {
        super::declaration_access::SelectedDeclarationAccessRules::visit_reason_owners(
            &RustPointSelectedRules {
                policy: self,
                source: facts,
            },
            facts,
            reasons,
            cancellation,
            visitor,
        )
    }
    }
    )+};
}

impl_selected_declaration_access_source!(RustCrateAccessPolicy, RustCrateSetAccessPolicy);

// Seek the blob's materialized placements before scanning its dependency
// closure. Driving from graph used to repeat all module alignment per crate.
pub(crate) const PLACEMENTS: &str =
    "SELECT placement.summary_id, placement.container_path, json(context.cfg_atoms)
FROM selected_rust_container_placements AS placement
CROSS JOIN selected_rust_unit_closure AS graph
  ON graph.root_unit_key=?1 AND graph.summary_id=placement.summary_id
CROSS JOIN main.rust_resolution_unit_summary_contexts AS context
  ON context.summary_id=graph.summary_id
WHERE placement.placement_blob=?2 AND placement.module_declaration IS ?3";

/// The module placements of a blob in the crate being resolved only, with the
/// same columns as [`PLACEMENTS`]. See `reference_placements`.
pub(super) const REFERENCE_PLACEMENTS: &str = "SELECT placement.summary_id,
 placement.container_path, json(context.cfg_atoms)
FROM selected_rust_container_placements AS placement
CROSS JOIN selected_rust_unit_summaries AS unit
  ON unit.summary_id=placement.summary_id
CROSS JOIN main.rust_resolution_unit_summary_contexts AS context
  ON context.summary_id=unit.summary_id
WHERE unit.unit_key=?1 AND placement.placement_blob=?2
  AND placement.module_declaration IS ?3";

pub(super) const MEMBERSHIPS: &str =
    "SELECT graph.summary_id, json(context.cfg_atoms), context.target_kind
FROM selected_rust_unit_closure AS graph
CROSS JOIN main.rust_resolution_unit_summary_contexts AS context
  ON context.summary_id=graph.summary_id
WHERE graph.root_unit_key=?1 AND EXISTS (
 SELECT 1 FROM temp.selected_unit_member_blobs AS member
 WHERE member.summary_id=graph.summary_id AND member.blob_id=?2
)";

pub(super) const VISIBILITY: &str = "SELECT CASE WHEN ?5='public' THEN 1
 WHEN ?1<>?3 THEN 0 WHEN ?5='crate' THEN 1
 WHEN ?5 IN ('private','self') THEN (?2=?4 OR substr(?2,1,length(?4)+2)=?4 || '::')
 ELSE (?2=cr_restriction(?5,?4,?6) OR substr(?2,1,length(cr_restriction(?5,?4,?6))+2)=cr_restriction(?5,?4,?6) || '::') END
 FROM selected_rust_unit_summaries AS unit
 CROSS JOIN main.rust_unit_summary_containers AS container
  ON container.summary_id=unit.summary_id
 WHERE unit.summary_id=?3 AND container.module_path=?4";

type CratePlacement = (i64, String, BTreeSet<String>);
type CrateMembership = (i64, BTreeSet<String>, String);
type VisibilityKey = ((i64, String), (i64, String), (String, Option<String>));

/// One crate stage's answers from [`PLACEMENTS`] and [`MEMBERSHIPS`], keyed by
/// their bound parameters.
///
/// Both statements rebuild the dependency closure of the stage's crate before
/// they look up one blob. On the whole tract graph they ran 757,326 times for
/// 24 s, asking the same few blobs of the crate again for every access
/// decision. The rows they read (selected unit summaries, shared dependency
/// rows, Rust placements and contexts, and the blob's module scopes) do not
/// change while a stage runs.
///
/// Only a crate stage holds one, with the export memo beside it: see
/// `rust_crate_rows::CrateStageMemos`. Outside a crate stage the decisions run
/// the statements directly.
pub(crate) struct CrateAccessMemo {
    placements: super::placement_access::PlacementMemo<CratePlacement>,
    reference_placements: super::placement_access::PlacementMemo<CratePlacement>,
    memberships: super::placement_access::PlacementMemo<CrateMembership>,
    // Exact bound parameters; entries exist only while the stage snapshot and
    // selected mounts are fixed. RustPlacementRules bypasses both regions
    // under an unattributed capture so SQLite's statement-start callback can
    // mark the read, just as it does for uncached point queries. The forward
    // and graph stage guards clear this memo when their stage ends.
    parents: BudgetRegion<(i64, String), Option<String>>,
    visibility: BudgetRegion<VisibilityKey, Option<bool>>,
    /// Whether a definition, by mount ordinal and semantic key, declares a
    /// module (`rust_crate_rows::MODULE_DEFINITIONS`). Every projection round
    /// asks it again for the same targets: on the whole tract graph the
    /// statement ran 1,295,894 times for 17.3 s. A definition's declaration
    /// kind does not change while a stage runs.
    pub(super) module_definitions: HashMap<(u32, i64), bool>,
}

impl CrateAccessMemo {
    pub(super) fn new(budget: &RetentionBudget) -> Self {
        Self {
            placements: Default::default(),
            reference_placements: Default::default(),
            memberships: Default::default(),
            parents: budget.region("store.rust-stage-access-parents", None),
            visibility: budget.region("store.rust-stage-access-visibility", None),
            module_definitions: Default::default(),
        }
    }
}

impl Drop for CrateAccessMemo {
    fn drop(&mut self) {
        self.parents.invalidate_all();
        self.visibility.invalidate_all();
    }
}

fn definition_placements(
    selection: &super::super::resolution_selection::SelectedResolutionMountInventory<'_>,
    crate_key: [u8; 32],
    base_blobs: &[(BindingFragmentId, i64)],
    fragment: BindingFragmentId,
    declaration: Option<SourceDeclarationId>,
) -> Result<Vec<CratePlacement>> {
    placement_rows(
        selection,
        crate_key,
        base_blobs,
        fragment,
        declaration,
        PLACEMENTS,
        |memo| &mut memo.placements,
    )
}

fn reference_placements(
    selection: &super::super::resolution_selection::SelectedResolutionMountInventory<'_>,
    crate_key: [u8; 32],
    base_blobs: &[(BindingFragmentId, i64)],
    fragment: BindingFragmentId,
    declaration: Option<SourceDeclarationId>,
) -> Result<Vec<CratePlacement>> {
    let own = placement_rows(
        selection,
        crate_key,
        base_blobs,
        fragment,
        declaration,
        REFERENCE_PLACEMENTS,
        |memo| &mut memo.reference_placements,
    )?;
    if !own.is_empty() {
        return Ok(own);
    }
    definition_placements(selection, crate_key, base_blobs, fragment, declaration)
}

#[allow(clippy::too_many_arguments)]
fn placement_rows(
    selection: &super::super::resolution_selection::SelectedResolutionMountInventory<'_>,
    crate_key: [u8; 32],
    base_blobs: &[(BindingFragmentId, i64)],
    fragment: BindingFragmentId,
    declaration: Option<SourceDeclarationId>,
    sql: &'static str,
    memo_rows: fn(
        &mut CrateAccessMemo,
    ) -> &mut super::placement_access::PlacementMemo<CratePlacement>,
) -> Result<Vec<CratePlacement>> {
    let Some(subject) = certified_predecessor_or_selected_mount(selection, base_blobs, fragment)?
    else {
        return Ok(Vec::new());
    };
    let key = PlacementKey {
        language: Language::Rust,
        unit_digest: crate_key,
        subject,
        declaration: declaration.map(SourceDeclarationId::get),
    };
    // Like the parent and visibility memos, preserve SQL attribution under capture.
    let mut access_memo = super::rust_crate_rows::crate_memo_mut(selection.crate_access_memo());
    read_placements(
        selection,
        &key,
        PlacementRead {
            sql,
            bind: |key: &PlacementKey| {
                vec![
                    key.unit_digest.to_vec().into(),
                    key.subject.blob.into(),
                    key.declaration.map(i64::from).into(),
                ]
            },
            decode: |row: &rusqlite::Row<'_>| {
                let atoms: String = row.get(2)?;
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    serde_json::from_str(&atoms)
                        .map_err(|error| StoreError::corrupt(error.to_string()))?,
                ))
            },
        },
        access_memo.as_deref_mut().map(memo_rows),
    )
}

pub(crate) fn access(
    selection: &super::super::resolution_selection::SelectedResolutionMountInventory<'_>,
    crate_key: [u8; 32],
    base_blobs: &[(BindingFragmentId, i64)],
    reference: Option<&SelectedTypedRow<LoweredRustReferenceContext>>,
    definition: Option<&SelectedTypedRow<LoweredRustDeclarationAuthority>>,
) -> Result<Option<DeclarationAccessDecision>> {
    use brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition;
    use brokk_bifrost_rust::selected_context::RustSelectedActivation;
    let references = reference
        .map(|row| {
            reference_placements(
                selection,
                crate_key,
                base_blobs,
                row.fragment(),
                row.row().module_declaration(),
            )
        })
        .transpose()?
        .unwrap_or_default();
    let definitions = definition
        .map(|row| {
            definition_placements(
                selection,
                crate_key,
                base_blobs,
                row.fragment(),
                row.row().module_declaration(),
            )
        })
        .transpose()?
        .unwrap_or_default();
    if (reference.is_some() && references.is_empty())
        || (reference.is_none() && definition.is_some() && definitions.is_empty())
    {
        return Ok(None);
    }
    // A definition-only check is declaration self-activation (including the
    // reverse-usage preflight). Its own cfg is the premise until concrete
    // reference sites are checked below with their site cfgs.
    let site_condition = reference
        .map(|row| row.row().cfg_condition())
        .or_else(|| definition.map(|row| row.row().cfg_condition()))
        .expect("Rust access has a reference or declaration cfg");
    let site_rows = if reference.is_some() {
        &references
    } else {
        &definitions
    };
    let (site_activation, _, assignment) = site_cfg_context(
        site_rows.iter().map(|(_, _, atoms)| (atoms, false)),
        site_condition,
    );
    match site_activation {
        RustSelectedActivation::Unknown => {
            return Ok(Some(DeclarationAccessDecision::UnknownActivation));
        }
        RustSelectedActivation::Inactive => {
            return Ok(Some(DeclarationAccessDecision::InactiveActivation));
        }
        RustSelectedActivation::Active => (),
    }
    let activation = |rows: &[CratePlacement], condition: &RustCfgCondition| {
        let mut active = false;
        for (_, _, atoms) in rows {
            let selected = brokk_bifrost_rust::cfg::crate_activation_under_site_cfg(
                atoms,
                condition,
                assignment.as_ref(),
            );
            match selected {
                RustSelectedActivation::Unknown => return RustSelectedActivation::Unknown,
                RustSelectedActivation::Active => active = true,
                RustSelectedActivation::Inactive => (),
            }
        }
        if active || (rows.is_empty() && condition == &RustCfgCondition::Always) {
            RustSelectedActivation::Active
        } else if rows.is_empty() {
            RustSelectedActivation::Unknown
        } else {
            RustSelectedActivation::Inactive
        }
    };
    for state in [
        reference.map(|row| activation(&references, row.row().cfg_condition())),
        definition.map(|row| activation(&definitions, row.row().cfg_condition())),
    ]
    .into_iter()
    .flatten()
    {
        match state {
            RustSelectedActivation::Unknown => {
                return Ok(Some(DeclarationAccessDecision::UnknownActivation));
            }
            RustSelectedActivation::Inactive => {
                return Ok(Some(DeclarationAccessDecision::InactiveActivation));
            }
            RustSelectedActivation::Active => (),
        }
    }
    finish_placement_access(selection, reference, definition, &references, &definitions)
}

pub(crate) fn set_access(
    selection: &super::super::resolution_selection::SelectedResolutionMountInventory<'_>,
    crate_key: [u8; 32],
    base_blobs: &[(BindingFragmentId, i64)],
    reference: Option<&SelectedTypedRow<LoweredRustReferenceContext>>,
    definition: Option<&SelectedTypedRow<LoweredRustDeclarationAuthority>>,
) -> Result<Option<DeclarationAccessDecision>> {
    use brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition;
    use brokk_bifrost_rust::selected_context::RustSelectedActivation;
    let memberships = |fragment| {
        let Some(subject) =
            certified_predecessor_or_selected_mount(selection, base_blobs, fragment)?
        else {
            return Ok(Vec::new());
        };
        let key = PlacementKey {
            language: Language::Rust,
            unit_digest: crate_key,
            subject,
            declaration: None,
        };
        let mut access_memo = super::rust_crate_rows::crate_memo_mut(selection.crate_access_memo());
        read_placements(
            selection,
            &key,
            PlacementRead {
                sql: MEMBERSHIPS,
                bind: |key: &PlacementKey| {
                    vec![key.unit_digest.to_vec().into(), key.subject.blob.into()]
                },
                decode: |row: &rusqlite::Row<'_>| {
                    let atoms: String = row.get(1)?;
                    Ok((
                        row.get(0)?,
                        serde_json::from_str(&atoms)
                            .map_err(|error| StoreError::corrupt(error.to_string()))?,
                        row.get(2)?,
                    ))
                },
            },
            access_memo.as_deref_mut().map(|memo| &mut memo.memberships),
        )
    };
    let references = reference
        .map(|row| {
            reference_placements(
                selection,
                crate_key,
                base_blobs,
                row.fragment(),
                row.row().module_declaration(),
            )
        })
        .transpose()?
        .unwrap_or_default();
    let definitions = definition
        .map(|row| {
            definition_placements(
                selection,
                crate_key,
                base_blobs,
                row.fragment(),
                row.row().module_declaration(),
            )
        })
        .transpose()?
        .unwrap_or_default();
    let reference_memberships = reference
        .map(|row| memberships(row.fragment()))
        .transpose()?
        .unwrap_or_default();
    let definition_memberships = definition
        .map(|row| memberships(row.fragment()))
        .transpose()?
        .unwrap_or_default();
    if (reference.is_some() && reference_memberships.is_empty())
        || (reference.is_none() && definition.is_some() && definition_memberships.is_empty())
    {
        return Ok(None);
    }
    // A definition-only check is declaration self-activation (including the
    // reverse-usage preflight). Its own cfg is the premise until concrete
    // reference sites are checked below with their site cfgs.
    let site_condition = reference
        .map(|row| row.row().cfg_condition())
        .or_else(|| definition.map(|row| row.row().cfg_condition()))
        .expect("Rust access has a reference or declaration cfg");
    let site_rows = if reference.is_some() {
        &reference_memberships
    } else {
        &definition_memberships
    };
    let (site_activation, _, assignment) = site_cfg_context(
        site_rows
            .iter()
            .map(|(_, atoms, kind)| (atoms, kind == "detached")),
        site_condition,
    );
    match site_activation {
        RustSelectedActivation::Unknown => {
            return Ok(Some(DeclarationAccessDecision::UnknownActivation));
        }
        RustSelectedActivation::Inactive => {
            return Ok(Some(DeclarationAccessDecision::InactiveActivation));
        }
        RustSelectedActivation::Active => (),
    }
    let activation = |rows: &[CrateMembership], condition: &RustCfgCondition| {
        let mut active = false;
        for (_, atoms, kind) in rows {
            let state = if kind == "detached" {
                brokk_bifrost_rust::cfg::detached_activation_under_site_cfg(
                    atoms,
                    condition,
                    assignment.as_ref(),
                )
            } else {
                brokk_bifrost_rust::cfg::crate_activation_under_site_cfg(
                    atoms,
                    condition,
                    assignment.as_ref(),
                )
            };
            match state {
                RustSelectedActivation::Unknown => return RustSelectedActivation::Unknown,
                RustSelectedActivation::Active => active = true,
                RustSelectedActivation::Inactive => (),
            }
        }
        if active || (rows.is_empty() && condition == &RustCfgCondition::Always) {
            RustSelectedActivation::Active
        } else if rows.is_empty() {
            RustSelectedActivation::Unknown
        } else {
            RustSelectedActivation::Inactive
        }
    };
    for state in [
        reference.map(|row| activation(&reference_memberships, row.row().cfg_condition())),
        definition.map(|row| activation(&definition_memberships, row.row().cfg_condition())),
    ]
    .into_iter()
    .flatten()
    {
        match state {
            RustSelectedActivation::Unknown => {
                return Ok(Some(DeclarationAccessDecision::UnknownActivation));
            }
            RustSelectedActivation::Inactive => {
                return Ok(Some(DeclarationAccessDecision::InactiveActivation));
            }
            RustSelectedActivation::Active => (),
        }
    }
    finish_placement_access(selection, reference, definition, &references, &definitions)
}

trait RustSelectedAccessPolicy: RustAccessDecisionSource {
    fn crate_keys(&self) -> &[[u8; 32]];
    fn base_blobs(&self) -> &[(BindingFragmentId, i64)];
    fn policy_identity(&self) -> SemanticId;
}

/// Selected point requests keep crate contexts as targets. The shared iterator
/// is lazy: Allowed in one crate must not execute reads for later crate keys.
struct RustPointSelectedRules<'a> {
    policy: &'a dyn RustSelectedAccessPolicy,
    source: &'a dyn SelectedTypedFactSource,
}

struct RustPointEndpoint {
    reference: Option<SelectedTypedRow<LoweredRustReferenceContext>>,
    definition: Option<SelectedTypedRow<LoweredRustDeclarationAuthority>>,
    crate_key: Option<[u8; 32]>,
}

#[derive(Default)]
struct RustPointFacts {
    requests: Vec<DeclarationAccessRequest>,
    targets: HashMap<SemanticId, Vec<RustPointEndpoint>>,
    activation_reasons: HashMap<SemanticId, SemanticId>,
}

fn rust_access_evidence(
    decision: DeclarationAccessDecision,
) -> super::declaration_access::AccessEvidence {
    super::declaration_access::AccessEvidence {
        decision,
        activation_reason: None,
        visibility_applies: false,
        subclass_access: None,
    }
}

impl super::declaration_access::DeclarationAccessRules for RustPointSelectedRules<'_> {
    type Endpoint = RustPointEndpoint;
    type Facts = RustPointFacts;
    type TargetContext = ();

    fn prepare_target(&self, _target: &Self::Endpoint) -> Result<()> {
        Ok(())
    }

    fn declaration_relation(
        &self,
        caller: &Self::Endpoint,
        target: &Self::Endpoint,
        _facts: &Self::Facts,
        _context: &(),
    ) -> Result<Option<super::declaration_access::AccessEvidence>> {
        Ok(self
            .source
            .rust_crate_access(
                target
                    .crate_key
                    .expect("a point target names its crate context"),
                self.policy.base_blobs(),
                caller.reference.as_ref(),
                target.definition.as_ref(),
            )?
            .map(|decision| {
                let mut evidence = rust_access_evidence(decision);
                evidence.activation_reason = target
                    .definition
                    .as_ref()
                    .and_then(|row| row.row().activation_reason());
                evidence
            }))
    }

    fn combine_placements(
        &self,
        answers: impl Iterator<Item = Result<super::declaration_access::AccessEvidence>>,
    ) -> Result<super::declaration_access::AccessEvidence> {
        combine_rust_point_answers(
            answers,
            rust_access_evidence(DeclarationAccessDecision::Denied),
        )
    }

    fn unknown_reason(&self) -> super::declaration_access::AccessEvidence {
        rust_access_evidence(DeclarationAccessDecision::Unknown)
    }
}

fn combine_rust_point_answers(
    answers: impl Iterator<Item = Result<super::declaration_access::AccessEvidence>>,
    empty: super::declaration_access::AccessEvidence,
) -> Result<super::declaration_access::AccessEvidence> {
    let mut selected = None;
    for answer in answers {
        let mut answer = answer?;
        if answer.decision == DeclarationAccessDecision::Allowed {
            return Ok(answer);
        }
        if selected
            .as_ref()
            .is_some_and(|previous: &super::declaration_access::AccessEvidence| {
                previous.decision != answer.decision
            })
        {
            answer.decision = DeclarationAccessDecision::Unknown;
        }
        selected = Some(answer);
    }
    Ok(selected.unwrap_or(empty))
}

/// Declaration self-activation has no caller placement. Its empty crate-context
/// result depends on the declaration's cfg, rather than denying a reference.
struct RustDeclarationActivationRules<'a> {
    point: RustPointSelectedRules<'a>,
    definition: Option<&'a SelectedTypedRow<LoweredRustDeclarationAuthority>>,
}

impl super::declaration_access::DeclarationAccessRules for RustDeclarationActivationRules<'_> {
    type Endpoint = RustPointEndpoint;
    type Facts = RustPointFacts;
    type TargetContext = ();

    fn prepare_target(&self, target: &Self::Endpoint) -> Result<()> {
        self.point.prepare_target(target)
    }

    fn declaration_relation(
        &self,
        caller: &Self::Endpoint,
        target: &Self::Endpoint,
        facts: &Self::Facts,
        context: &(),
    ) -> Result<Option<super::declaration_access::AccessEvidence>> {
        self.point
            .declaration_relation(caller, target, facts, context)
    }

    fn combine_placements(
        &self,
        answers: impl Iterator<Item = Result<super::declaration_access::AccessEvidence>>,
    ) -> Result<super::declaration_access::AccessEvidence> {
        use brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition;
        let empty = if self
            .definition
            .is_some_and(|definition| definition.row().cfg_condition() == &RustCfgCondition::Always)
        {
            DeclarationAccessDecision::Allowed
        } else {
            DeclarationAccessDecision::Unknown
        };
        combine_rust_point_answers(answers, rust_access_evidence(empty))
    }

    fn unknown_reason(&self) -> super::declaration_access::AccessEvidence {
        rust_access_evidence(DeclarationAccessDecision::Unknown)
    }
}

impl super::declaration_access::SelectedDeclarationAccessRules for RustPointSelectedRules<'_> {
    fn visit_reason_owners(
        &self,
        facts: &dyn SelectedTypedFactSource,
        reasons: TypedFactRequest<SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut FactPageVisitor<'_, ReasonOwnerRow>,
    ) -> Result<TypedFactReadOutcome> {
        let maximum_rows = visitor.maximum_rows().min(MAX_SOURCE_ROWS_PER_BATCH);
        let session = visitor.resolution_session();
        let mut adapt = |page: &[(SemanticId, SemanticId)]| {
            let rows = page
                .iter()
                .map(|&(reason, definition)| ReasonOwnerRow { reason, definition })
                .collect::<Vec<_>>();
            visitor.visit_page(&rows)
        };
        let mut typed_visitor = match session {
            Some(session) => {
                FactPageVisitor::with_maximum_rows_in_session(&mut adapt, maximum_rows, session)
            }
            None => FactPageVisitor::with_maximum_rows(&mut adapt, maximum_rows),
        };
        facts.visit_rust_reason_owners(reasons, cancellation, &mut typed_visitor)
    }
    fn qualify_selection_path(
        &self,
        facts: &dyn SelectedTypedFactSource,
        reference: SemanticId,
        path: &mut PartialPath,
        cancellation: &CancellationToken,
    ) -> Result<Option<bool>> {
        facts.qualify_selection_path(reference, path, cancellation)
    }

    fn identity(&self) -> SemanticId {
        self.policy.policy_identity()
    }

    fn read_endpoints(
        &self,
        facts: &dyn SelectedTypedFactSource,
        requests: &[DeclarationAccessRequest],
        cancellation: &CancellationToken,
        visitor: &mut FactPageVisitor<'_, DeclarationAccessRow>,
    ) -> Result<super::declaration_access::AccessEndpointRead<Self::Endpoint, Self::Facts>> {
        let (references, definitions) =
            match read_rust_access_endpoints(facts, requests, cancellation, visitor)? {
                std::ops::ControlFlow::Continue(rows) => rows,
                std::ops::ControlFlow::Break(outcome) => {
                    return Ok(super::declaration_access::AccessEndpointRead::Terminal(
                        outcome,
                    ));
                }
            };
        let endpoints = references
            .into_iter()
            .map(|(key, reference)| {
                (
                    key,
                    vec![RustPointEndpoint {
                        reference: Some(reference),
                        definition: None,
                        crate_key: None,
                    }],
                )
            })
            .collect();
        let targets = requests
            .iter()
            .map(|request| request.definition)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|definition| {
                let rows = self
                    .policy
                    .crate_keys()
                    .iter()
                    .map(|key| RustPointEndpoint {
                        reference: None,
                        definition: definitions.get(&definition).cloned(),
                        crate_key: Some(*key),
                    })
                    .collect();
                (definition, rows)
            })
            .collect();
        Ok(super::declaration_access::AccessEndpointRead::Ready(
            super::declaration_access::AccessEndpoints {
                endpoints,
                facts: RustPointFacts {
                    requests: requests.to_vec(),
                    targets,
                    activation_reasons: definitions
                        .iter()
                        .filter_map(|(key, row)| {
                            row.row().activation_reason().map(|reason| (*key, reason))
                        })
                        .collect(),
                },
            },
        ))
    }

    fn request_endpoints<'a>(
        &self,
        request: &DeclarationAccessRequest,
        selected: &'a super::declaration_access::AccessEndpoints<Self::Endpoint, Self::Facts>,
    ) -> Result<super::declaration_access::AccessEndpointPair<'a, Self::Endpoint>> {
        let callers = selected.endpoints.get(&request.reference).ok_or_else(|| {
            let received = selected.endpoints.keys().copied().collect::<BTreeSet<_>>();
            StoreError::corrupt(format!(
                "selected Rust access source omitted requested reference context: requests={:?}, received={:?}",
                selected.facts.requests, received.into_iter().collect::<Vec<_>>(),
            ))
        })?;
        Ok((
            callers,
            selected
                .facts
                .targets
                .get(&request.definition)
                .expect("every requested definition has a crate-context list"),
        ))
    }

    fn request_activation_reason(
        &self,
        request: &DeclarationAccessRequest,
        selected: &super::declaration_access::AccessEndpoints<Self::Endpoint, Self::Facts>,
    ) -> Option<SemanticId> {
        selected
            .facts
            .activation_reasons
            .get(&request.definition)
            .copied()
    }

    fn declaration_activation(
        &self,
        facts: &dyn SelectedTypedFactSource,
        definition: SemanticId,
        cancellation: &CancellationToken,
        session: Option<&ResolutionSession>,
    ) -> Result<Option<(DeclarationAccessDecision, Option<SemanticId>)>> {
        rust_declaration_activation(self.policy, facts, definition, cancellation, session)
    }
}

/// Module-placement visibility is a different reduction from the enclosing
/// crate-context choice: mixed reachable and unreachable placements are unknown.
struct RustPlacementRules<'a> {
    conn: &'a rusqlite::Connection,
    visibility: String,
    reaches: RefCell<rusqlite::CachedStatement<'a>>,
    memo: &'a RefCell<Option<CrateAccessMemo>>,
}

impl super::declaration_access::DeclarationAccessRules for RustPlacementRules<'_> {
    type Endpoint = CratePlacement;
    type Facts = ();
    type TargetContext = Option<String>;

    fn prepare_target(&self, target: &Self::Endpoint) -> Result<Self::TargetContext> {
        let key = (target.0, target.1.clone());
        let cacheable = super::rust_crate_rows::crate_memo_enabled();
        if cacheable
            && let Some(answer) = self
                .memo
                .borrow()
                .as_ref()
                .and_then(|memo| memo.parents.get(&key))
        {
            return Ok((*answer).clone());
        }
        let answer = self
            .conn
            .prepare_cached(super::rust_crate_context::PARENT)?
            .query_row(rusqlite::params![target.0, target.1], |row| row.get(0))
            .optional()?;
        if cacheable && let Some(memo) = self.memo.borrow_mut().as_mut() {
            drop(memo.parents.insert(key, answer.clone()));
        }
        Ok(answer)
    }

    fn declaration_relation(
        &self,
        caller: &Self::Endpoint,
        target: &Self::Endpoint,
        _facts: &(),
        parent: &Self::TargetContext,
    ) -> Result<Option<super::declaration_access::AccessEvidence>> {
        let key = (
            (caller.0, caller.1.clone()),
            (target.0, target.1.clone()),
            (self.visibility.clone(), parent.clone()),
        );
        let cacheable = super::rust_crate_rows::crate_memo_enabled();
        let cached = if cacheable {
            self.memo
                .borrow()
                .as_ref()
                .and_then(|memo| memo.visibility.get(&key).map(|answer| *answer))
        } else {
            None
        };
        let reaches = if let Some(answer) = cached {
            answer
        } else {
            let answer = self.reaches.borrow_mut().query_row(
                rusqlite::params![
                    caller.0,
                    caller.1,
                    target.0,
                    target.1,
                    self.visibility,
                    parent
                ],
                |row| row.get(0),
            )?;
            if cacheable && let Some(memo) = self.memo.borrow_mut().as_mut() {
                drop(memo.visibility.insert(key, answer));
            }
            answer
        };
        Ok(Some(rust_access_evidence(match reaches {
            Some(true) => DeclarationAccessDecision::Allowed,
            Some(false) => DeclarationAccessDecision::Denied,
            None => DeclarationAccessDecision::Unknown,
        })))
    }

    fn combine_placements(
        &self,
        answers: impl Iterator<Item = Result<super::declaration_access::AccessEvidence>>,
    ) -> Result<super::declaration_access::AccessEvidence> {
        let mut allowed = false;
        let mut denied = false;
        let mut unknown = false;
        // Consume every relation even after uncertainty, preserving recorded reads.
        for answer in answers {
            match answer?.decision {
                DeclarationAccessDecision::Allowed => allowed = true,
                DeclarationAccessDecision::Denied => denied = true,
                DeclarationAccessDecision::Unknown => unknown = true,
                other => unreachable!("placement visibility cannot decide activation: {other:?}"),
            }
        }
        Ok(rust_access_evidence(match (allowed, denied, unknown) {
            (true, false, false) => DeclarationAccessDecision::Allowed,
            (false, true, false) => DeclarationAccessDecision::Denied,
            _ => DeclarationAccessDecision::Unknown,
        }))
    }

    fn unknown_reason(&self) -> super::declaration_access::AccessEvidence {
        rust_access_evidence(DeclarationAccessDecision::Unknown)
    }
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn finish_placement_access(
    selection: &super::super::resolution_selection::SelectedResolutionMountInventory<'_>,
    reference: Option<&SelectedTypedRow<LoweredRustReferenceContext>>,
    definition: Option<&SelectedTypedRow<LoweredRustDeclarationAuthority>>,
    references: &[CratePlacement],
    definitions: &[CratePlacement],
) -> Result<Option<DeclarationAccessDecision>> {
    use brokk_bifrost_core::analyzer::rust_facts::encode_rust_visibility;
    let (Some(_), Some(definition)) = (reference, definition) else {
        return Ok(Some(DeclarationAccessDecision::Allowed));
    };
    let Some(visibility) = definition.row().visibility() else {
        return Ok(Some(DeclarationAccessDecision::Unknown));
    };
    let conn = selection.connection();
    let rules = RustPlacementRules {
        conn,
        memo: selection.crate_access_memo(),
        visibility: encode_rust_visibility(visibility),
        reaches: RefCell::new(conn.prepare_cached(VISIBILITY)?),
    };
    Ok(Some(
        super::declaration_access::evaluate_placements(&rules, references, definitions, &())?
            .decision,
    ))
}

impl RustAccessDecisionSource for RustCrateAccessPolicy {
    fn visit_rust_access_pages(
        &self,
        facts: &dyn SelectedTypedFactSource,
        requests: TypedFactRequest<DeclarationAccessRequest>,
        cancellation: &CancellationToken,
        visitor: &mut FactPageVisitor<'_, DeclarationAccessRow>,
    ) -> Result<TypedFactReadOutcome> {
        if cancellation.is_cancelled() {
            return Ok(TypedFactReadOutcome::cancelled(
                ResolutionCompletion::Complete,
            ));
        }
        if requests.is_empty() {
            return Ok(TypedFactReadOutcome::exhausted(
                ResolutionCompletion::Complete,
            ));
        }
        super::declaration_access::visit_access_pages(
            &RustPointSelectedRules {
                policy: self,
                source: facts,
            },
            facts,
            requests,
            cancellation,
            visitor,
        )
    }

    fn identity(&self) -> SemanticId {
        self.identity
    }

    fn decide(
        &self,
        facts: &dyn SelectedTypedFactSource,
        reference: Option<&SelectedTypedRow<LoweredRustReferenceContext>>,
        definition: Option<&SelectedTypedRow<LoweredRustDeclarationAuthority>>,
    ) -> Result<DeclarationAccessDecision> {
        let point = RustPointSelectedRules {
            policy: self,
            source: facts,
        };
        let callers = [RustPointEndpoint {
            reference: reference.cloned(),
            definition: None,
            crate_key: None,
        }];
        let targets = self
            .crate_keys
            .iter()
            .map(|key| RustPointEndpoint {
                reference: None,
                definition: definition.cloned(),
                crate_key: Some(*key),
            })
            .collect::<Vec<_>>();
        let endpoint_facts = RustPointFacts::default();
        let evidence = if reference.is_none() {
            super::declaration_access::evaluate_placements(
                &RustDeclarationActivationRules { point, definition },
                &callers,
                &targets,
                &endpoint_facts,
            )?
        } else {
            super::declaration_access::evaluate_placements(
                &point,
                &callers,
                &targets,
                &endpoint_facts,
            )?
        };
        Ok(evidence.decision)
    }
}

impl RustAccessDecisionSource for RustCrateSetAccessPolicy {
    fn visit_rust_access_pages(
        &self,
        facts: &dyn SelectedTypedFactSource,
        requests: TypedFactRequest<DeclarationAccessRequest>,
        cancellation: &CancellationToken,
        visitor: &mut FactPageVisitor<'_, DeclarationAccessRow>,
    ) -> Result<TypedFactReadOutcome> {
        if cancellation.is_cancelled() {
            return Ok(TypedFactReadOutcome::cancelled(
                ResolutionCompletion::Complete,
            ));
        }
        if requests.is_empty() {
            return Ok(TypedFactReadOutcome::exhausted(
                ResolutionCompletion::Complete,
            ));
        }
        super::declaration_access::visit_access_pages(
            &RustSetSelectedRules {
                point: RustPointSelectedRules {
                    policy: self,
                    source: facts,
                },
                empty_decision: DeclarationAccessDecision::Denied,
            },
            facts,
            requests,
            cancellation,
            visitor,
        )
    }
    fn identity(&self) -> SemanticId {
        self.identity
    }

    fn decide(
        &self,
        facts: &dyn SelectedTypedFactSource,
        reference: Option<&SelectedTypedRow<LoweredRustReferenceContext>>,
        definition: Option<&SelectedTypedRow<LoweredRustDeclarationAuthority>>,
    ) -> Result<DeclarationAccessDecision> {
        let point = RustPointSelectedRules {
            policy: self,
            source: facts,
        };
        let callers = [RustPointEndpoint {
            reference: reference.cloned(),
            definition: None,
            crate_key: None,
        }];
        let targets = self
            .crate_keys
            .iter()
            .map(|key| RustPointEndpoint {
                reference: None,
                definition: definition.cloned(),
                crate_key: Some(*key),
            })
            .collect::<Vec<_>>();
        Ok(super::declaration_access::evaluate_placements(
            &RustSetSelectedRules {
                point,
                empty_decision: if reference.is_some() {
                    DeclarationAccessDecision::Denied
                } else if definition.is_some_and(|definition| {
                    definition.row().cfg_condition()
                        == &brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition::Always
                }) {
                    DeclarationAccessDecision::Allowed
                } else {
                    DeclarationAccessDecision::UnknownActivation
                },
            },
            &callers,
            &targets,
            &RustPointFacts::default(),
        )?
        .decision)
    }
}

/// Qualify only source-owned Rust import choices. The import token marks
/// the rank it guards in the path trace. It already carries source provenance
/// in the catalog, so no workspace inventory or answer cache is needed.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub(crate) fn qualify_import_path(
    selection: &super::super::resolution_selection::SelectedResolutionMountInventory<'_>,
    reference: SemanticId,
    path: &mut PartialPath,
    cancellation: &CancellationToken,
) -> Result<Option<bool>> {
    use crate::analyzer::resolution::SelectedSemanticMount;
    use brokk_bifrost_rust::selected_context::RustSelectedActivation;
    let reference_mount = match selection.mount_rebaser().borrow().semantic_mount(reference) {
        SelectedSemanticMount::FragmentLocal(mount) => mount,
        SelectedSemanticMount::Shared(_) => return Ok(Some(true)),
    };
    let mut groups: Vec<(SelectedResolutionMountOrdinal, Vec<u32>)> = Vec::new();
    for step in path.precedence() {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let mount = match selection
            .mount_rebaser()
            .borrow()
            .semantic_mount(step.semantic)
        {
            SelectedSemanticMount::FragmentLocal(mount) => mount,
            SelectedSemanticMount::Shared(_) => continue,
        };
        // Selected stage choices can belong to a mount without having a
        // blob-local catalog key. The source lookup cannot match those.
        let Some(key) = step.semantic.local_key() else {
            continue;
        };
        if let Some((_, keys)) = groups
            .iter_mut()
            .find(|(ordinal, _)| *ordinal == mount.ordinal())
        {
            keys.push(key);
        } else {
            groups.push((mount.ordinal(), vec![key]));
        }
    }
    let mut conditional = Vec::new();
    for (ordinal, keys) in groups {
        let owner = selection.mount_record_by_ordinal(ordinal)?;
        if owner.semantic_language() != Language::Rust {
            continue;
        }
        // One index per owner blob answers every token of the group. Holding
        // the value across the group means a refusing or evicting budget
        // costs one build per call and owner, never one per token.
        let Some(index) =
            selected_rust_import_provenance(selection, owner.blob_id(), cancellation)?
        else {
            return Ok(None);
        };
        // Preserve path order.
        for key in keys {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let token = SemanticId::local(ordinal.get(), key);
            match index.by_token.get(&key) {
                None => {}
                Some(ImportProvenanceEntry::Conditional {
                    condition,
                    choice_key,
                }) => conditional.push((token, *choice_key, condition.clone())),
                Some(ImportProvenanceEntry::Unestablished) => {
                    // The producer invariants failed for this token, so its
                    // choice step is unknown. Report it; never pick a row.
                    path.completion = path.completion.combine(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(token),
                    ]));
                }
            }
        }
    }
    if conditional.is_empty() {
        return Ok(Some(true));
    }
    // Most paths have no conditional import. Only those that do need the
    // reference premise and selected crate contexts, once per call.
    let record = selection.mount_record_by_ordinal(reference_mount.ordinal())?;
    if record.semantic_language() != Language::Rust {
        return Ok(Some(true));
    }
    let conn = selection.connection();
    let site: Option<String> = conn
        .prepare_cached(
            "SELECT json(cfg_condition) FROM resolution_rust_reference_contexts
         WHERE blob_id=?1 AND semantic_key=?2",
        )?
        .query_row(
            rusqlite::params![record.blob_id(), reference.local_key()],
            |row| row.get(0),
        )
        .optional()?;
    let Some(site) = site else {
        return Ok(Some(true));
    };
    let site = super::super::resolution_prepare::rust_authority::decode_cfg(&site)?;
    let contexts = conn
        .prepare_cached(
            "SELECT DISTINCT json(context.cfg_atoms), context.target_kind
         FROM selected_rust_container_placements placement
         CROSS JOIN main.rust_resolution_unit_summary_contexts context
           ON context.summary_id=placement.summary_id
         WHERE placement.placement_blob=?1",
        )?
        .query_map([record.blob_id()], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let contexts = contexts
        .into_iter()
        .map(|(atoms, kind)| {
            let atoms = serde_json::from_str::<BTreeSet<String>>(&atoms)
                .map_err(|error| StoreError::corrupt(error.to_string()))?;
            Ok((atoms, kind == "detached"))
        })
        .collect::<Result<Vec<_>>>()?;
    for (token, choice_key, condition) in conditional {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let mut activation = None;
        for (atoms, detached) in &contexts {
            let (_, _, premise) = site_cfg_activation(atoms, *detached, &site);
            let selected = if *detached {
                brokk_bifrost_rust::cfg::detached_activation_under_site_cfg(
                    atoms,
                    &condition,
                    premise.as_ref(),
                )
            } else {
                brokk_bifrost_rust::cfg::crate_activation_under_site_cfg(
                    atoms,
                    &condition,
                    premise.as_ref(),
                )
            };
            activation = Some(match activation {
                Some(previous) if previous != selected => RustSelectedActivation::Unknown,
                _ => selected,
            });
        }
        match activation.unwrap_or(RustSelectedActivation::Unknown) {
            RustSelectedActivation::Inactive => return Ok(Some(false)),
            RustSelectedActivation::Active => {}
            RustSelectedActivation::Unknown => {
                // Unknown named imports can bind, but cannot prove shadowing
                // of the glob alternative. Their own route gap stays live.
                // Joined paths deduplicate repeated choice points. Find the
                // source choice by identity rather than relying on adjacency.
                let choice = SemanticId::local(
                    token.ordinal().expect("an import token is fragment-local"),
                    choice_key,
                );
                for step in &mut path.precedence {
                    if step.semantic == choice {
                        step.ordinal = 1;
                    }
                }
                path.completion = path.completion.combine(&ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(token),
                ]));
            }
        }
    }
    Ok(Some(true))
}

/// Every non-null-scope import context of one blob, one row per distinct tuple.
pub(crate) const RUST_IMPORT_CONTEXTS_SQL: &str = "SELECT context.declaration_occurrence_id,
                context.declaration_start_byte, context.declaration_end_byte,
                context.native_scope, context.cfg_condition,
                source.declaration_occurrence_id,
                source.declaration_start_byte, source.declaration_end_byte
         FROM rust_import_targets target
         CROSS JOIN source_rust_import_contexts context
           ON context.blob_id=target.blob_id
          AND context.declaration_occurrence_id=target.source_context_occurrence_id
         LEFT JOIN source_imports source
           ON source.blob_id=target.blob_id AND source.import_id=target.source_import_id
         WHERE target.blob_id=?1
           AND target.source_context_occurrence_id IS NOT NULL
           AND context.native_scope IS NOT NULL
         GROUP BY context.declaration_occurrence_id, context.declaration_start_byte,
                  context.declaration_end_byte, context.native_scope, context.cfg_condition,
                  source.declaration_occurrence_id, source.declaration_start_byte,
                  source.declaration_end_byte
         ORDER BY context.declaration_occurrence_id";

/// Routes ending at an import token, from the scopes of conditional contexts.
pub(crate) const RUST_IMPORT_ROUTES_SQL: &str =
    "SELECT scope.source_scope, token.local_key, token.import_start_byte,
                token.import_end_byte, json_extract(route.body, '$[8][2][2]')
         FROM resolution_node_catalog scope
         CROSS JOIN resolution_paths route
           ON route.blob_id=scope.blob_id AND route.start_node=scope.local_key
          AND route.end_node=-1 AND route.root_terminal IS NOT NULL
         CROSS JOIN resolution_semantic_catalog token
           ON token.blob_id=route.blob_id
          AND token.local_key=json_extract(route.body, '$[4][#-2]')
          AND token.import_source_site IS NOT NULL
         WHERE scope.blob_id=?1
           AND scope.source_scope IN (
             SELECT native_scope FROM source_rust_import_contexts
             WHERE blob_id=?1 AND native_scope IS NOT NULL AND cfg_condition<>'always')";

/// What qualifying one import token needs, for one blob. An absent token is
/// unconditional: no import context contains it, or its one context is `always`.
pub(crate) struct RustImportProvenance {
    by_token: HashMap<u32, ImportProvenanceEntry>,
}

enum ImportProvenanceEntry {
    /// The one source import's non-`always` cfg and its route choice key.
    Conditional {
        condition: brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition,
        choice_key: u32,
    },
    /// A producer invariant failed for this token (several distinct cfg and
    /// choice pairs, an inconsistent context, or no integer choice key).
    Unestablished,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for RustImportProvenance {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + brokk_bifrost_core::hash::allocated_table_slot_bytes::<(u32, ImportProvenanceEntry)>(
                self.by_token.capacity(),
            )
            + self
                .by_token
                .values()
                .map(|entry| match entry {
                    ImportProvenanceEntry::Conditional { condition, .. } => {
                        condition.allocated_retained_bytes()
                    }
                    ImportProvenanceEntry::Unestablished => 0,
                })
                .sum::<usize>()
    }
}

/// One selected request's import provenance, keyed by blob. The sealed rows it
/// summarizes are immutable while the request's selection lives.
pub(crate) struct SelectedRustImportProvenance(BudgetRegion<i64, RustImportProvenance>);

impl SelectedRustImportProvenance {
    pub(crate) fn new(budget: &RetentionBudget) -> Self {
        Self(budget.region("store.selected-rust-import-provenance", None))
    }

    pub(crate) fn clear(&self) {
        self.0.invalidate_all();
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn stats(&self) -> brokk_bifrost_core::retention_budget::RegionStats {
        self.0.stats()
    }
}

impl Drop for SelectedRustImportProvenance {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static IMPORT_PROVENANCE_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static IMPORT_PROVENANCE_CONTAINMENT_CHECKS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Import contexts examined for containment on this thread since the last
/// call; a test-only cost counter.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_rust_import_provenance_containment_checks_for_test() -> usize {
    IMPORT_PROVENANCE_CONTAINMENT_CHECKS.with(|checks| checks.replace(0))
}

/// Builds on this thread since the last call; a test-only build counter.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_rust_import_provenance_builds_for_test() -> usize {
    IMPORT_PROVENANCE_BUILDS.with(|builds| builds.replace(0))
}

/// A hit, or a build that is retained when the owner budget admits it. A
/// refused or evicted value is rebuilt by this same builder; nothing falls back
/// to a per-token read.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub(super) fn selected_rust_import_provenance(
    selection: &super::super::resolution_selection::SelectedResolutionMountInventory<'_>,
    blob_id: i64,
    cancellation: &CancellationToken,
) -> Result<Option<BudgetedValue<RustImportProvenance>>> {
    let region = &selection.rust_import_provenance.0;
    if let Some(hit) = region.get(&blob_id) {
        return Ok(Some(BudgetedValue::Retained(hit)));
    }
    let Some(built) = build_rust_import_provenance(selection.connection(), blob_id, cancellation)?
    else {
        return Ok(None);
    };
    Ok(Some(region.insert(blob_id, built)))
}

/// Folds the blob's import contexts and conditional-scope routes in Rust,
/// replacing one arena-scanning statement per candidate token. The sealed
/// scalar spans equal the arena occurrences (both come from one parse in one
/// transaction), so the arena is not read. Production seal validation is
/// sampled, so each producer invariant is checked here and a violation yields
/// `Unestablished` rather than an arbitrary row. The invariants: one tuple per
/// context id, a context span equal to its source import row, a non-empty
/// route span (start < end), and context spans within one scope that may touch
/// (`use a::x;use a::y;`) but never overlap.
pub(crate) fn build_rust_import_provenance(
    conn: &rusqlite::Connection,
    blob_id: i64,
    cancellation: &CancellationToken,
) -> Result<Option<RustImportProvenance>> {
    use brokk_bifrost_core::analyzer::rust_facts::{RustCfgCondition, decode_rust_cfg_condition};
    #[cfg(any(test, feature = "test-support"))]
    IMPORT_PROVENANCE_BUILDS.with(|builds| builds.set(builds.get() + 1));
    struct Context {
        start: i64,
        end: i64,
        scope: i64,
        cfg: String,
        consistent: bool,
    }
    let mut contexts: Vec<(i64, Context)> = Vec::new();
    // A grouped import's leaves share one context, so equal tuples collapse
    // here. A second distinct tuple for one context id broke a producer
    // invariant; so does a span that disagrees with the source import row.
    let mut rows = conn.prepare_cached(RUST_IMPORT_CONTEXTS_SQL)?;
    let mut query = rows.query([blob_id])?;
    while let Some(row) = query.next()? {
        let id: i64 = row.get(0)?;
        let (start, end): (i64, i64) = (row.get(1)?, row.get(2)?);
        let source: (Option<i64>, Option<i64>, Option<i64>) =
            (row.get(5)?, row.get(6)?, row.get(7)?);
        if let Some((previous, context)) = contexts.last_mut()
            && *previous == id
        {
            context.consistent = false;
            continue;
        }
        contexts.push((
            id,
            Context {
                start,
                end,
                scope: row.get(3)?,
                cfg: row.get(4)?,
                consistent: source == (Some(id), Some(start), Some(end)),
            },
        ));
    }
    drop(query);
    drop(rows);
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let mut decoded: HashMap<&str, RustCfgCondition> = HashMap::default();
    for (_, context) in &contexts {
        if !decoded.contains_key(context.cfg.as_str()) {
            let condition = decode_rust_cfg_condition(&context.cfg).ok_or_else(|| {
                StoreError::corrupt(format!("stored import cfg condition {:?}", context.cfg))
            })?;
            decoded.insert(context.cfg.as_str(), condition);
        }
    }
    // A blob whose imports are all unconditional has nothing to qualify.
    if decoded
        .values()
        .all(|condition| *condition == RustCfgCondition::Always)
    {
        return Ok(Some(RustImportProvenance {
            by_token: HashMap::default(),
        }));
    }
    // Per token: the distinct (cfg text, choice) pairs of its containing
    // contexts, and whether any contributing context was inconsistent.
    #[derive(Default)]
    struct Matches<'a> {
        pairs: Vec<(&'a str, Option<u32>)>,
        suspect: bool,
    }
    let mut matches: HashMap<u32, Matches<'_>> = HashMap::default();
    // Contexts by scope, ordered by start. Distinct `use` items never overlap
    // (they may touch), so a non-empty route is contained in at most the last
    // context starting at or before it and one binary search finds that
    // candidate. A scope whose spans overlap broke a producer invariant: its
    // routes are suspect.
    struct Group<'a> {
        contexts: Vec<&'a Context>,
        disjoint: bool,
    }
    let mut groups: HashMap<i64, Group<'_>> = HashMap::default();
    for (_, context) in &contexts {
        groups
            .entry(context.scope)
            .or_insert_with(|| Group {
                contexts: Vec::new(),
                disjoint: true,
            })
            .contexts
            .push(context);
    }
    for group in groups.values_mut() {
        group.contexts.sort_by_key(|context| context.start);
        let mut max_end = i64::MIN;
        group.disjoint = group.contexts.iter().all(|context| {
            let disjoint = context.start >= max_end;
            max_end = max_end.max(context.end);
            disjoint
        });
    }
    let mut routes = conn.prepare_cached(RUST_IMPORT_ROUTES_SQL)?;
    let mut query = routes.query([blob_id])?;
    while let Some(row) = query.next()? {
        let scope: i64 = row.get(0)?;
        let token: u32 = row.get(1)?;
        let (start, end): (i64, i64) = (row.get(2)?, row.get(3)?);
        let choice = match row.get::<_, rusqlite::types::Value>(4)? {
            rusqlite::types::Value::Integer(choice) => u32::try_from(choice).ok(),
            _ => None,
        };
        let Some(group) = groups.get(&scope) else {
            continue;
        };
        if start >= end || !group.disjoint {
            matches.entry(token).or_default().suspect = true;
            continue;
        }
        let after = group
            .contexts
            .partition_point(|context| context.start <= start);
        let candidates = &group.contexts[after.saturating_sub(1)..after];
        #[cfg(any(test, feature = "test-support"))]
        IMPORT_PROVENANCE_CONTAINMENT_CHECKS
            .with(|checks| checks.set(checks.get() + candidates.len()));
        for context in candidates {
            if context.start > start || context.end < end {
                continue;
            }
            let entry = matches.entry(token).or_default();
            entry.suspect |= !context.consistent;
            let pair = (context.cfg.as_str(), choice);
            if !entry.pairs.contains(&pair) {
                entry.pairs.push(pair);
            }
        }
    }
    drop(query);
    drop(routes);
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let mut by_token = HashMap::default();
    for (token, found) in matches {
        let entry = match (found.pairs.as_slice(), found.suspect) {
            ([(cfg, Some(choice_key))], false) => {
                let condition = &decoded[cfg];
                if *condition == RustCfgCondition::Always {
                    continue;
                }
                ImportProvenanceEntry::Conditional {
                    condition: condition.clone(),
                    choice_key: *choice_key,
                }
            }
            _ => ImportProvenanceEntry::Unestablished,
        };
        by_token.insert(token, entry);
    }
    Ok(Some(RustImportProvenance { by_token }))
}

impl RustImportProvenance {
    pub(super) fn condition(
        &self,
        token: u32,
    ) -> Option<&brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition> {
        use brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition;
        match self.by_token.get(&token) {
            None => Some(&RustCfgCondition::Always),
            Some(ImportProvenanceEntry::Conditional { condition, .. }) => Some(condition),
            Some(ImportProvenanceEntry::Unestablished) => None,
        }
    }

    /// Sorted `(token, rendering)` rows, for differential tests.
    #[cfg(any(test, feature = "test-support"))]
    fn render_for_test(&self) -> Vec<(u32, String)> {
        let mut rows = self
            .by_token
            .iter()
            .map(|(token, entry)| {
                let text = match entry {
                    ImportProvenanceEntry::Conditional {
                        condition,
                        choice_key,
                    } => format!("{condition:?} choice {choice_key}"),
                    ImportProvenanceEntry::Unestablished => "unestablished".to_owned(),
                };
                (*token, text)
            })
            .collect::<Vec<_>>();
        rows.sort();
        rows
    }
}

/// The builder's rows for one blob, straight from a connection.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn build_rust_import_provenance_rows_for_test(
    conn: &rusqlite::Connection,
    blob_id: i64,
) -> Result<Vec<(u32, String)>> {
    Ok(
        build_rust_import_provenance(conn, blob_id, &CancellationToken::new())?
            .expect("an uncancelled build returns an index")
            .render_for_test(),
    )
}

/// The index of one blob read through the request's region (so a second call
/// is a hit), its rows, and how many entries the region then holds.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn selected_rust_import_provenance_probe_for_test(
    selection: &super::super::resolution_selection::SelectedResolutionMountInventory<'_>,
    blob_id: i64,
    cancellation: &CancellationToken,
) -> Result<(Vec<(u32, String)>, usize)> {
    let index = selected_rust_import_provenance(selection, blob_id, cancellation)?
        .expect("an uncancelled read returns an index");
    Ok((
        index.render_for_test(),
        selection.rust_import_provenance.stats().entries,
    ))
}

/// Region statistics for refusal and eviction tests.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn selected_rust_import_provenance_stats_for_test(
    selection: &super::super::resolution_selection::SelectedResolutionMountInventory<'_>,
) -> brokk_bifrost_core::retention_budget::RegionStats {
    selection.rust_import_provenance.stats()
}

/// Empties the request's region, as `Drop` does.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn clear_selected_rust_import_provenance_for_test(
    selection: &super::super::resolution_selection::SelectedResolutionMountInventory<'_>,
) {
    selection.rust_import_provenance.clear();
}

impl RustSelectedAccessPolicy for RustCrateAccessPolicy {
    fn crate_keys(&self) -> &[[u8; 32]] {
        &self.crate_keys
    }
    fn base_blobs(&self) -> &[(BindingFragmentId, i64)] {
        &self.base_blobs
    }
    fn policy_identity(&self) -> SemanticId {
        self.identity
    }
}

impl RustSelectedAccessPolicy for RustCrateSetAccessPolicy {
    fn crate_keys(&self) -> &[[u8; 32]] {
        &self.crate_keys
    }
    fn base_blobs(&self) -> &[(BindingFragmentId, i64)] {
        &self.base_blobs
    }
    fn policy_identity(&self) -> SemanticId {
        self.identity
    }
}

fn rust_declaration_activation(
    policy: &dyn RustAccessDecisionSource,
    facts: &dyn SelectedTypedFactSource,
    definition: SemanticId,
    cancellation: &CancellationToken,
    session: Option<&ResolutionSession>,
) -> Result<Option<(DeclarationAccessDecision, Option<SemanticId>)>> {
    let Some(definition) = local_rust_authority_definition(definition) else {
        return Ok(Some((DeclarationAccessDecision::Allowed, None)));
    };
    let mut authority = None;
    let mut collect = |rows: &[SelectedTypedRow<LoweredRustDeclarationAuthority>]| {
        for row in rows {
            assert_eq!(row.row().definition(), definition);
            assert!(
                authority.replace(row.clone()).is_none(),
                "one target owns one item authority"
            );
        }
        Ok(!cancellation.is_cancelled())
    };
    let mut visitor = match session {
        Some(session) => FactPageVisitor::with_maximum_rows_in_session(
            &mut collect,
            MAX_SOURCE_ROWS_PER_BATCH,
            session,
        ),
        None => FactPageVisitor::new(&mut collect),
    };
    let outcome = facts.visit_rust_declaration_authority_pages(
        TypedFactRequest::new(&[definition]),
        cancellation,
        &mut visitor,
    )?;
    if complete_access_source_read(outcome, cancellation, "Rust target activation")?.is_some() {
        return Ok(None);
    }
    let Some(authority) = authority else {
        return Ok(Some((DeclarationAccessDecision::Allowed, None)));
    };
    Ok(Some((
        policy.decide(facts, None, Some(&authority))?,
        authority.row().activation_reason(),
    )))
}

struct RustSetSelectedRules<'a> {
    point: RustPointSelectedRules<'a>,
    // The already-computed empty answer, not a traversal or policy mode.
    empty_decision: DeclarationAccessDecision,
}
impl super::declaration_access::DeclarationAccessRules for RustSetSelectedRules<'_> {
    type Endpoint = RustPointEndpoint;
    type Facts = RustPointFacts;
    type TargetContext = ();
    fn prepare_target(&self, _: &Self::Endpoint) -> Result<()> {
        Ok(())
    }
    fn declaration_relation(
        &self,
        caller: &Self::Endpoint,
        target: &Self::Endpoint,
        _: &Self::Facts,
        _: &(),
    ) -> Result<Option<super::declaration_access::AccessEvidence>> {
        Ok(self
            .point
            .source
            .rust_crate_set_access(
                target.crate_key.expect("set target names its crate"),
                self.point.policy.base_blobs(),
                caller.reference.as_ref(),
                target.definition.as_ref(),
            )?
            .map(rust_access_evidence))
    }
    fn combine_placements(
        &self,
        answers: impl Iterator<Item = Result<super::declaration_access::AccessEvidence>>,
    ) -> Result<super::declaration_access::AccessEvidence> {
        let mut decisions = answers
            .map(|answer| answer.map(|answer| answer.decision))
            .collect::<Result<Vec<_>>>()?;
        use DeclarationAccessDecision::*;
        let decision = if decisions.contains(&UnknownActivation) {
            UnknownActivation
        } else if !decisions.is_empty()
            && decisions
                .iter()
                .all(|decision| *decision == InactiveActivation)
        {
            InactiveActivation
        } else {
            decisions.retain(|decision| *decision != InactiveActivation);
            if decisions.contains(&Allowed) {
                Allowed
            } else if let Some(first) = decisions.first().copied() {
                if decisions.iter().all(|decision| *decision == first) {
                    first
                } else {
                    Unknown
                }
            } else {
                self.empty_decision
            }
        };
        Ok(rust_access_evidence(decision))
    }
    fn unknown_reason(&self) -> super::declaration_access::AccessEvidence {
        rust_access_evidence(DeclarationAccessDecision::Unknown)
    }
}
impl super::declaration_access::SelectedDeclarationAccessRules for RustSetSelectedRules<'_> {
    fn identity(&self) -> SemanticId {
        self.point.policy.policy_identity()
    }
    fn read_endpoints(
        &self,
        facts: &dyn SelectedTypedFactSource,
        requests: &[DeclarationAccessRequest],
        cancellation: &CancellationToken,
        visitor: &mut FactPageVisitor<'_, DeclarationAccessRow>,
    ) -> Result<super::declaration_access::AccessEndpointRead<Self::Endpoint, Self::Facts>> {
        self.point
            .read_endpoints(facts, requests, cancellation, visitor)
    }
    fn request_endpoints<'a>(
        &self,
        request: &DeclarationAccessRequest,
        selected: &'a super::declaration_access::AccessEndpoints<Self::Endpoint, Self::Facts>,
    ) -> Result<super::declaration_access::AccessEndpointPair<'a, Self::Endpoint>> {
        self.point.request_endpoints(request, selected)
    }
    fn request_activation_reason(
        &self,
        request: &DeclarationAccessRequest,
        selected: &super::declaration_access::AccessEndpoints<Self::Endpoint, Self::Facts>,
    ) -> Option<SemanticId> {
        self.point.request_activation_reason(request, selected)
    }
    fn declaration_activation(
        &self,
        facts: &dyn SelectedTypedFactSource,
        definition: SemanticId,
        cancellation: &CancellationToken,
        session: Option<&ResolutionSession>,
    ) -> Result<Option<(DeclarationAccessDecision, Option<SemanticId>)>> {
        self.point
            .declaration_activation(facts, definition, cancellation, session)
    }
}

#[cfg(test)]
mod import_provenance_budget_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition;
    use brokk_bifrost_core::retention_budget::RetainedBytes;

    fn index(tokens: u32) -> RustImportProvenance {
        RustImportProvenance {
            by_token: (0..tokens)
                .map(|token| {
                    (
                        token,
                        ImportProvenanceEntry::Conditional {
                            condition: RustCfgCondition::Atom("feature_flag".to_owned()),
                            choice_key: token,
                        },
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn retained_bytes_are_physical_and_grow_with_the_entries() {
        let empty = index(0).retained_bytes();
        assert_eq!(empty, std::mem::size_of::<RustImportProvenance>());
        assert!(index(64).retained_bytes() > empty + 64 * std::mem::size_of::<u32>());
    }

    /// Admission, hit, owner-pressure eviction, refusal and `clear` all go
    /// through one region; a refused or evicted value is rebuilt by the same
    /// builder, so the consumer needs no other path.
    #[test]
    fn region_hits_evicts_refuses_and_clears() {
        let one = index(8);
        let capacity = one.retained_bytes()
            + 0_i64.retained_bytes()
            + brokk_bifrost_core::retention_budget::ENTRY_OVERHEAD_BYTES
            + 1;
        let budget = RetentionBudget::for_test_capacity(capacity as u64);
        let region = SelectedRustImportProvenance::new(&budget);
        assert!(matches!(
            region.0.insert(1, index(8)),
            BudgetedValue::Retained(_)
        ));
        assert_eq!(region.0.get(&1).expect("a hit").by_token.len(), 8);
        // A second blob does not fit beside the first: the older one is evicted.
        drop(region.0.insert(2, index(8)));
        assert!(region.0.get(&1).is_none(), "owner pressure evicts blob 1");
        assert!(region.0.get(&2).is_some());
        assert_eq!(region.stats().entries, 1);
        // An entry larger than the whole budget is returned uncached.
        let oversized = region.0.insert(3, index(4096));
        assert!(matches!(oversized, BudgetedValue::RequestOwned { .. }));
        assert_eq!(
            oversized.by_token.len(),
            4096,
            "refusal does not refuse the read"
        );
        assert!(region.0.get(&3).is_none());
        // A budget that retains nothing refuses everything.
        let nothing = RetentionBudget::retain_nothing();
        let refusing = SelectedRustImportProvenance::new(&nothing);
        assert!(matches!(
            refusing.0.insert(1, index(1)),
            BudgetedValue::RequestOwned { .. }
        ));
        assert!(refusing.0.get(&1).is_none());
        region.clear();
        assert!(region.0.get(&2).is_none());
        assert_eq!(region.stats().entries, 0);
        drop(region.0.insert(4, index(1)));
        drop(region);
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 0, "drop invalidates residents");
    }
}

#[cfg(test)]
mod access_memo_tests {
    use super::super::declaration_access::DeclarationAccessRules;
    use super::*;
    use brokk_bifrost_core::analyzer::rust_facts::{RustVisibility, encode_rust_visibility};
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::{Arc, Mutex};

    fn fixture() -> rusqlite::Connection {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::analyzer::store::rust_crates::derivation::register_export_functions(&conn).unwrap();
        conn.execute_batch("\
            CREATE VIEW selected_rust_unit_summaries AS SELECT 1 AS summary_id UNION ALL SELECT 2;\
            CREATE TABLE resolution_unit_summary_containers(summary_id INTEGER, container_path TEXT, parent_container_path TEXT);\
            CREATE TABLE rust_resolution_unit_summary_container_attributes(summary_id INTEGER, container_path TEXT, kind TEXT);\
            CREATE TABLE resolution_unit_summary_placements(summary_id INTEGER, container_path TEXT);\
            CREATE TABLE rust_unit_summary_containers(summary_id INTEGER, module_path TEXT);\
            INSERT INTO resolution_unit_summary_containers VALUES\
                (1,'crate::a',''),(1,'crate::a::b','crate::a'),(2,'crate::a','');\
            INSERT INTO rust_resolution_unit_summary_container_attributes \
                SELECT summary_id, container_path, 'module' FROM resolution_unit_summary_containers;\
            INSERT INTO resolution_unit_summary_placements \
                SELECT summary_id, container_path FROM resolution_unit_summary_containers;\
            INSERT INTO rust_unit_summary_containers \
                SELECT summary_id, container_path FROM resolution_unit_summary_containers;\
            INSERT INTO rust_unit_summary_containers VALUES(1,'crate::missing');").unwrap();
        conn
    }

    fn placement(summary: i64, path: &str) -> CratePlacement {
        (summary, path.to_owned(), BTreeSet::new())
    }

    fn probe(
        conn: &rusqlite::Connection,
        memo: &RefCell<Option<CrateAccessMemo>>,
        caller: &CratePlacement,
        target: &CratePlacement,
        visibility: &RustVisibility,
    ) -> (Option<String>, DeclarationAccessDecision) {
        let rules = RustPlacementRules {
            conn,
            memo,
            visibility: encode_rust_visibility(visibility),
            reaches: RefCell::new(conn.prepare_cached(VISIBILITY).unwrap()),
        };
        let parent = rules.prepare_target(target).unwrap();
        let answer = rules
            .declaration_relation(caller, target, &(), &parent)
            .unwrap()
            .unwrap()
            .decision;
        (parent, answer)
    }

    #[test]
    #[hardwon(
        "#16147: Rust container-parent and visibility lookups re-ran per candidate without a memo"
    )]
    fn access_reads_once_per_binding_and_stage() {
        let conn = fixture();
        let _listener =
            brokk_bifrost_core::cache_db::sql_profile::attach_listener(&conn, Arc::new(|_| {}));
        let statements = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured = Arc::clone(&statements);
        let _subscription = brokk_bifrost_core::cache_db::sql_profile::subscribe_test_statements(
            &conn,
            Arc::new(move |sql| captured.lock().unwrap().push(sql.to_owned())),
        );
        let rows = RefCell::new(None);
        let memo = RefCell::new(None);
        let budget = RetentionBudget::for_tests();
        let stage =
            super::super::rust_crate_rows::RustGraphStageTables::install(&rows, &memo, &budget);
        let a = placement(1, "crate::a");
        let b = placement(1, "crate::a::b");
        for _ in 0..5 {
            probe(&conn, &memo, &a, &b, &RustVisibility::Private);
            probe(&conn, &memo, &b, &b, &RustVisibility::Private);
            probe(&conn, &memo, &a, &b, &RustVisibility::Public);
        }
        let counts = |statements: &[String]| {
            (
                statements
                    .iter()
                    .filter(|s| s.starts_with("SELECT CASE container.parent_container_path"))
                    .count(),
                statements
                    .iter()
                    .filter(|s| s.starts_with("SELECT CASE WHEN ?5='public'"))
                    .count(),
            )
        };
        assert_eq!(counts(&statements.lock().unwrap()), (1, 3));
        assert!(budget.accounted_bytes() > 0);
        drop(stage);
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 0);
        let _stage =
            super::super::rust_crate_rows::RustGraphStageTables::install(&rows, &memo, &budget);
        probe(&conn, &memo, &a, &b, &RustVisibility::Private);
        assert_eq!(counts(&statements.lock().unwrap()), (2, 4));
    }

    #[test]
    fn memoized_access_matches_point_reads_across_stages() {
        let conn = fixture();
        let fresh = RefCell::new(None);
        let rows = RefCell::new(None);
        let memo = RefCell::new(None);
        let budget = RetentionBudget::for_tests();
        let callers = [
            placement(1, "crate::a"),
            placement(1, "crate::a::b"),
            placement(2, "crate::a"),
        ];
        let targets = [
            placement(1, "crate::a"),
            placement(1, "crate::a::b"),
            placement(2, "crate::a"),
            placement(1, "crate::missing"),
        ];
        let visibilities = [
            RustVisibility::Public,
            RustVisibility::Crate,
            RustVisibility::Private,
            RustVisibility::SuperModule,
            RustVisibility::InPath(vec!["crate".into(), "a".into()]),
        ];
        for stage in 0..2 {
            if stage == 1 {
                conn.execute("UPDATE resolution_unit_summary_containers SET parent_container_path='' WHERE summary_id=1 AND container_path='crate::a::b'", []).unwrap();
            }
            let _stage =
                super::super::rust_crate_rows::RustGraphStageTables::install(&rows, &memo, &budget);
            for caller in &callers {
                for target in &targets {
                    for visibility in &visibilities {
                        let expected = probe(&conn, &fresh, caller, target, visibility);
                        assert_eq!(probe(&conn, &memo, caller, target, visibility), expected);
                        assert_eq!(probe(&conn, &memo, caller, target, visibility), expected);
                    }
                }
            }
        }
    }

    #[test]
    fn exhausted_budget_recomputes_access_from_point_reads() {
        let conn = fixture();
        let _listener =
            brokk_bifrost_core::cache_db::sql_profile::attach_listener(&conn, Arc::new(|_| {}));
        let statements = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured = Arc::clone(&statements);
        let _subscription = brokk_bifrost_core::cache_db::sql_profile::subscribe_test_statements(
            &conn,
            Arc::new(move |sql| captured.lock().unwrap().push(sql.to_owned())),
        );
        let rows = RefCell::new(None);
        let memo = RefCell::new(None);
        let budget = RetentionBudget::retain_nothing();
        let stage =
            super::super::rust_crate_rows::RustGraphStageTables::install(&rows, &memo, &budget);
        let caller = placement(1, "crate::a");
        let target = placement(1, "crate::a::b");
        let expected = probe(
            &conn,
            &RefCell::new(None),
            &caller,
            &target,
            &RustVisibility::SuperModule,
        );
        statements.lock().unwrap().clear();
        for _ in 0..2 {
            assert_eq!(
                probe(&conn, &memo, &caller, &target, &RustVisibility::SuperModule),
                expected
            );
        }
        let statements = statements.lock().unwrap();
        assert_eq!(
            statements
                .iter()
                .filter(|s| s.starts_with("SELECT CASE container.parent_container_path"))
                .count(),
            2
        );
        assert_eq!(
            statements
                .iter()
                .filter(|s| s.starts_with("SELECT CASE WHEN ?5='public'"))
                .count(),
            2
        );
        drop(statements);
        drop(stage);
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 0);
    }
    #[test]
    fn unattributed_capture_bypasses_warm_access_memos() {
        use brokk_bifrost_core::attribution::{AttributionFrame, ConnectionTag, enter_frame};

        #[derive(Default)]
        struct Capture(Mutex<Vec<String>>);
        impl AttributionFrame for Capture {
            fn mark_unattributed(&self, sql: &str, _: Option<&'static str>, _: ConnectionTag) {
                self.0.lock().unwrap().push(sql.to_owned());
            }
        }

        let conn = fixture();
        let _listener =
            brokk_bifrost_core::cache_db::sql_profile::attach_listener(&conn, Arc::new(|_| {}));
        let rows = RefCell::new(None);
        let memo = RefCell::new(None);
        let budget = RetentionBudget::for_tests();
        let _stage =
            super::super::rust_crate_rows::RustGraphStageTables::install(&rows, &memo, &budget);
        let caller = placement(1, "crate::a");
        let target = placement(1, "crate::a::b");
        let expected = probe(&conn, &memo, &caller, &target, &RustVisibility::Private);
        let capture = |memo: &RefCell<Option<CrateAccessMemo>>, visibility: &RustVisibility| {
            let frame = Arc::new(Capture::default());
            let guard = enter_frame(frame.clone());
            let answer = probe(&conn, memo, &caller, &target, visibility);
            drop(guard);
            let sql = frame.0.lock().unwrap().clone();
            (answer, sql)
        };
        let (cold, cold_reads) = capture(&RefCell::new(None), &RustVisibility::Private);
        let (warm, warm_reads) = capture(&memo, &RustVisibility::Private);
        assert_eq!(cold, expected);
        assert_eq!(warm, expected);
        assert_eq!(cold_reads, warm_reads);
        assert_eq!(cold_reads.len(), 2, "{cold_reads:?}");
        assert!(cold_reads[0].starts_with("SELECT CASE container.parent_container_path"));
        assert!(cold_reads[1].starts_with("SELECT CASE WHEN ?5='public'"));

        // An unscoped capture also must not publish a new memo entry.
        let fresh = RefCell::new(None);
        let fresh_rows = RefCell::new(None);
        let _fresh_stage = super::super::rust_crate_rows::RustGraphStageTables::install(
            &fresh_rows,
            &fresh,
            &budget,
        );
        let (_, first_reads) = capture(&fresh, &RustVisibility::Crate);
        assert_eq!(first_reads.len(), 2);
        let statements = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured = Arc::clone(&statements);
        let _subscription = brokk_bifrost_core::cache_db::sql_profile::subscribe_test_statements(
            &conn,
            Arc::new(move |sql| captured.lock().unwrap().push(sql.to_owned())),
        );
        probe(&conn, &fresh, &caller, &target, &RustVisibility::Crate);
        probe(&conn, &fresh, &caller, &target, &RustVisibility::Crate);
        assert_eq!(statements.lock().unwrap().len(), 2);
    }
}
