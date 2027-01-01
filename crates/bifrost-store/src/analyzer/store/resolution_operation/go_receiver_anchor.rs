//! Keyed Go receiver anchors shared by point and reverse resolution.
use crate::analyzer::store::resolution_operation::ConcreteFactOperationBlueprintConstruction;
use brokk_bifrost_core::analyzer::type_layers::TypeLayers;
pub use brokk_bifrost_resolution::operation::go::{
    GoReceiverAnchorMember, GoReceiverAnchorRole, GoReceiverAnchorTypes,
    GoReceiverReferenceBinding, GoReceiverTypeAnchor,
};

use super::*;
use crate::analyzer::resolution::{ResolutionSlotValue, ResolutionTypeRef};

const fn persisted_role(role: GoReceiverAnchorRole) -> i64 {
    match role {
        GoReceiverAnchorRole::FieldType | GoReceiverAnchorRole::BindingValue => 0,
        GoReceiverAnchorRole::BindingParameter => 1,
        // The callable's first result: DeclarationTypeRole::CallableFirstResult,
        // the enum's last index in ALL_DECLARATION_TYPE_ROLES.
        GoReceiverAnchorRole::CallableResult => 5,
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct GoReceiverAnchorTypesReadKey {
    context_id: i64,
    package_id: i64,
    source_role: String,
    mount: SelectedResolutionMountOrdinal,
    definition: SemanticId,
    role: GoReceiverAnchorRole,
    scope: [u8; 32],
    stage_epoch: (u64, u64),
}

pub(super) type GoReceiverAnchorTypesMemo = super::super::selected_read_memo::ExactReadMemo<
    GoReceiverAnchorTypesReadKey,
    Option<GoReceiverAnchorTypes>,
>;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct GoPointReceiverAnchorReadKey {
    context_id: i64,
    package_id: i64,
    source_role: String,
    caller_mount: SelectedResolutionMountOrdinal,
    anchor_kind: u8,
    owner_type_name: String,
    anchor_name: String,
    scope: [u8; 32],
    stage_epoch: (u64, u64),
}

pub(super) type GoPointReceiverAnchorMemo = super::super::selected_read_memo::ExactReadMemo<
    GoPointReceiverAnchorReadKey,
    Option<(SelectedResolutionMountOrdinal, i64, GoReceiverAnchorRole)>,
>;

#[derive(Default)]
pub(super) struct GoPointReceiverAnchorStats {
    pub operation_id: u64,
    pub questions: usize,
    pub hits: usize,
    pub misses: usize,
    pub refused: usize,
    pub admitted: usize,
    pub unique_keys:
        super::super::selected_read_memo::ExactReadMemo<GoPointReceiverAnchorReadKey, ()>,
    pub unique_count: usize,
    pub unique_truncated: bool,
}

impl GoPointReceiverAnchorStats {
    pub fn new() -> Self {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let mut stats = Self::default();
        stats.operation_id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        stats
    }
}

impl Drop for GoPointReceiverAnchorStats {
    fn drop(&mut self) {
        if self.questions > 0 {
            crate::profiling::note_with(|| {
                format!(
                    "go.receiver_anchor operation={:#x} questions={} hits={} misses={} refused={} unique_keys_at_least={} unique_truncated={} admitted_keys={}",
                    self.operation_id,
                    self.questions,
                    self.hits,
                    self.misses,
                    self.refused,
                    self.unique_count,
                    self.unique_truncated,
                    self.admitted,
                )
            });
        }
    }
}

pub(crate) static GO_POINT_NULL_RECEIVER_FRONTIER: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            r#"
SELECT DISTINCT obligation.receiver_slot
FROM temp.selected_resolution_mounts mounted
JOIN ({}) selected_file
  ON selected_file.file_version_id=mounted.file_version_id AND selected_file.context_id=?4 AND selected_file.source_role<>'ignored'
JOIN main.resolution_sites site
  ON site.blob_id=mounted.blob_id AND site.start_byte=?2 AND site.end_byte=?3
 AND site.receiver_origin IS NOT NULL
JOIN main.resolution_semantic_sites semantic
  ON semantic.blob_id=site.blob_id AND semantic.source_site=site.site
 AND semantic.semantic_role='reference'
JOIN main.resolution_call_obligations obligation
  ON obligation.blob_id=semantic.blob_id
 AND obligation.callee_reference=semantic.semantic_key
JOIN main.resolution_type_frontiers frontier
  ON frontier.blob_id=obligation.blob_id AND frontier.slot=obligation.receiver_slot
WHERE mounted.mount_ordinal=?1 AND frontier.identity_reference IS NULL
"#,
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
        )
    });

pub(crate) const GO_POINT_RECEIVER_ANCHOR: &str = r#"
WITH RECURSIVE package_files(mount_ordinal,blob_id) AS (
  SELECT mounted.mount_ordinal,mounted.blob_id
  FROM temp.selected_go_context_source_files provider
  JOIN temp.selected_resolution_mounts mounted
    ON mounted.file_version_id=provider.file_version_id
  JOIN temp.selected_resolution_scope_mounts selected
    ON selected.mount_ordinal=mounted.mount_ordinal
  WHERE provider.context_id=?1 AND provider.package_id=?2
    AND provider.source_role IN ('go',?3) AND mounted.storage_language='go'
    AND mounted.mount_ordinal<>?4
    AND NOT EXISTS(
      SELECT 1 FROM temp.selected_resolution_stage_package_references staged
      WHERE staged.host_ordinal=mounted.mount_ordinal
    )
    AND NOT EXISTS(
      SELECT 1 FROM temp.selected_resolution_stage_package_members staged
      WHERE staged.host_ordinal=mounted.mount_ordinal
    )
  UNION
  SELECT placed.mount_ordinal,mounted.blob_id
  FROM temp.selected_go_context_source_files provider
  JOIN temp.selected_go_transient_placements placed
    ON placed.file_version_id=provider.file_version_id
  JOIN temp.selected_resolution_mounts mounted
    ON mounted.mount_ordinal=placed.mount_ordinal
  JOIN temp.selected_resolution_scope_mounts selected
    ON selected.mount_ordinal=placed.mount_ordinal
  WHERE provider.context_id=?1 AND provider.package_id=?2
    AND provider.source_role IN ('go',?3) AND placed.mount_ordinal<>?4
    AND NOT EXISTS(
      SELECT 1 FROM temp.selected_resolution_stage_package_references staged
      WHERE staged.host_ordinal=placed.mount_ordinal
    )
    AND NOT EXISTS(
      SELECT 1 FROM temp.selected_resolution_stage_package_members staged
      WHERE staged.host_ordinal=placed.mount_ordinal
    )
), callable_receiver_types(mount_ordinal,blob_id,declaration_id,type_id) AS (
  SELECT peer.mount_ordinal,peer.blob_id,callable.declaration_id,callable.receiver_type_id
  FROM package_files peer
  JOIN main.source_go_callables callable ON callable.blob_id=peer.blob_id
  WHERE ?5=1 AND callable.name=?7 AND callable.is_method=1
    AND callable.receiver_type_id IS NOT NULL
  UNION
  SELECT receiver.mount_ordinal,receiver.blob_id,receiver.declaration_id,type.child1
  FROM callable_receiver_types receiver
  JOIN main.source_go_types type
    ON type.blob_id=receiver.blob_id AND type.type_id=receiver.type_id
  WHERE type.child1 IS NOT NULL
), anchors(mount_ordinal,blob_id,declaration_id,role) AS (
  SELECT peer.mount_ordinal,peer.blob_id,field.declaration_id,0
  FROM package_files peer
  JOIN main.source_go_fields field ON field.blob_id=peer.blob_id
  JOIN main.source_go_type_declarations owner
    ON owner.blob_id=field.blob_id AND owner.type_id=field.owner_type_id
  WHERE ?5=0 AND field.name=?7 AND owner.name=?6 AND owner.file_scope=1
  UNION ALL
  SELECT peer.mount_ordinal,peer.blob_id,callable.declaration_id,2
  FROM package_files peer
  JOIN main.source_go_callables callable
    ON callable.blob_id=peer.blob_id AND callable.name=?7
  JOIN callable_receiver_types receiver
    ON receiver.mount_ordinal=peer.mount_ordinal
   AND receiver.blob_id=callable.blob_id
   AND receiver.declaration_id=callable.declaration_id
  JOIN main.source_go_type_names receiver_name
    ON receiver_name.blob_id=receiver.blob_id
   AND receiver_name.type_id=receiver.type_id
  JOIN main.source_go_type_declarations owner
    ON owner.blob_id=peer.blob_id AND owner.name=?6 AND owner.file_scope=1
  WHERE ?5=1 AND receiver_name.name=owner.name
), anchor_definitions(mount_ordinal,blob_id,definition,role) AS (
  SELECT anchor.mount_ordinal,anchor.blob_id,semantic.semantic_key,anchor.role
  FROM anchors anchor
  JOIN main.source_native_declaration_bridges bridge
    ON bridge.blob_id=anchor.blob_id AND bridge.declaration_id=anchor.declaration_id
  JOIN main.resolution_semantic_sites semantic
    ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site
   AND semantic.semantic_role='definition'
)
SELECT DISTINCT mount_ordinal,definition,role
FROM anchor_definitions
ORDER BY mount_ordinal,definition,role
"#;

pub(crate) const GO_POINT_CALLABLE_RESULT_ANCHOR: &str = r#"
WITH package_files(mount_ordinal,blob_id) AS (
  SELECT mounted.mount_ordinal,mounted.blob_id
  FROM temp.selected_go_context_source_files provider
  JOIN temp.selected_resolution_mounts mounted
    ON mounted.file_version_id=provider.file_version_id
  JOIN temp.selected_resolution_scope_mounts selected
    ON selected.mount_ordinal=mounted.mount_ordinal
  WHERE provider.context_id=?1 AND provider.package_id=?2
    AND provider.source_role IN ('go',?3) AND mounted.storage_language='go'
    AND NOT EXISTS(
      SELECT 1 FROM temp.selected_resolution_stage_package_references staged
      WHERE staged.host_ordinal=mounted.mount_ordinal
    )
    AND NOT EXISTS(
      SELECT 1 FROM temp.selected_resolution_stage_package_members staged
      WHERE staged.host_ordinal=mounted.mount_ordinal
    )
  UNION
  SELECT placed.mount_ordinal,mounted.blob_id
  FROM temp.selected_go_context_source_files provider
  JOIN temp.selected_go_transient_placements placed
    ON placed.file_version_id=provider.file_version_id
  JOIN temp.selected_resolution_mounts mounted
    ON mounted.mount_ordinal=placed.mount_ordinal
  JOIN temp.selected_resolution_scope_mounts selected
    ON selected.mount_ordinal=placed.mount_ordinal
  WHERE provider.context_id=?1 AND provider.package_id=?2
    AND provider.source_role IN ('go',?3)
    AND NOT EXISTS(
      SELECT 1 FROM temp.selected_resolution_stage_package_references staged
      WHERE staged.host_ordinal=placed.mount_ordinal
    )
    AND NOT EXISTS(
      SELECT 1 FROM temp.selected_resolution_stage_package_members staged
      WHERE staged.host_ordinal=placed.mount_ordinal
    )
), caller_reference(namespace,domain_shared,lookup_shared) AS (
  SELECT package_reference.namespace,domain.shared_identity,lookup.shared_identity
  FROM temp.selected_resolution_mounts mounted
  JOIN temp.selected_go_context_source_files caller
    ON caller.file_version_id=mounted.file_version_id AND caller.context_id=?1
   AND caller.package_id=?2 AND caller.source_role=?3
  JOIN main.resolution_semantic_sites semantic
    ON semantic.blob_id=mounted.blob_id AND semantic.semantic_key=?5
   AND semantic.semantic_role='reference'
  JOIN main.resolution_package_references package_reference
    ON package_reference.blob_id=semantic.blob_id
   AND package_reference.reference_key=semantic.semantic_key
   AND package_reference.source_site=semantic.source_site
   AND package_reference.namespace IN ('value','callable')
  JOIN main.resolution_semantic_catalog lookup
    ON lookup.blob_id=package_reference.blob_id
   AND lookup.local_key=package_reference.lookup_key
  JOIN main.resolution_semantic_catalog domain
    ON domain.blob_id=package_reference.blob_id
   AND domain.local_key=package_reference.domain_key
  WHERE mounted.mount_ordinal=?4 AND mounted.storage_language='go'
)
SELECT DISTINCT package_file.mount_ordinal,definition.semantic_key
FROM package_files package_file
JOIN main.resolution_package_members member
  ON member.blob_id=package_file.blob_id
JOIN main.resolution_semantic_catalog lookup
  ON lookup.blob_id=member.blob_id AND lookup.local_key=member.lookup_key
JOIN main.resolution_semantic_catalog domain
  ON domain.blob_id=member.blob_id AND domain.local_key=member.domain_key
JOIN caller_reference reference
  ON reference.namespace=member.namespace
 AND reference.domain_shared=domain.shared_identity
 AND reference.lookup_shared=lookup.shared_identity
JOIN main.source_native_declaration_bridges bridge
  ON bridge.blob_id=member.blob_id AND bridge.source_site=member.source_site
JOIN main.source_go_callables callable
  ON callable.blob_id=bridge.blob_id AND callable.declaration_id=bridge.declaration_id
 AND callable.is_method=0
JOIN main.resolution_semantic_sites definition
  ON definition.blob_id=bridge.blob_id AND definition.source_site=bridge.source_site
 AND definition.semantic_role='definition'
WHERE member.namespace IN ('value','callable')
ORDER BY package_file.mount_ordinal,definition.semantic_key
"#;

pub(crate) const GO_POINT_TYPE_NAME: &str = r#"
SELECT type.name
FROM temp.selected_resolution_mounts mounted
JOIN main.resolution_semantic_sites semantic
  ON semantic.blob_id=mounted.blob_id AND semantic.semantic_key=?2
 AND semantic.semantic_role='definition'
JOIN main.source_native_declaration_bridges bridge
  ON bridge.blob_id=semantic.blob_id AND bridge.source_site=semantic.source_site
JOIN main.source_go_type_declarations type
  ON type.blob_id=bridge.blob_id AND type.declaration_id=bridge.declaration_id
WHERE mounted.mount_ordinal=?1 AND mounted.storage_language='go'
UNION
SELECT alias.name
FROM temp.selected_resolution_mounts mounted
JOIN main.resolution_package_members member INDEXED BY resolution_package_members_definition
 ON member.blob_id=mounted.blob_id AND member.definition_key=?2 AND member.namespace='type'
JOIN main.resolution_semantic_catalog catalog ON catalog.blob_id=member.blob_id
 AND catalog.local_key=member.lookup_key
JOIN main.resolution_identities identity ON identity.id=catalog.shared_identity
JOIN main.source_go_aliases alias ON alias.blob_id=member.blob_id
 AND alias.name=identity.spelling
WHERE mounted.mount_ordinal=?1 AND mounted.storage_language='go'
"#;

pub(crate) const GO_POINT_BINDING_RECEIVER_ANCHOR: &str = r#"
SELECT semantic.semantic_key,declared.role
FROM temp.selected_resolution_mounts mounted
CROSS JOIN main.source_declarations declaration INDEXED BY source_declarations_name_range
  ON declaration.blob_id=mounted.blob_id
 AND declaration.name_start_byte=?2 AND declaration.name_end_byte=?3
CROSS JOIN main.source_native_declaration_bridges bridge INDEXED BY source_native_declaration_bridges_declaration
  ON bridge.blob_id=declaration.blob_id
 AND bridge.declaration_id=declaration.declaration_id
CROSS JOIN main.resolution_semantic_sites semantic
  ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site
 AND semantic.semantic_role='definition'
CROSS JOIN main.resolution_declaration_types declared
  ON declared.blob_id=semantic.blob_id AND declared.definition=semantic.semantic_key
 AND declared.role IN (0,1)
WHERE mounted.mount_ordinal=?1 AND mounted.storage_language='go'
"#;

pub(crate) const GO_RECEIVER_ANCHOR_DECLARED_TYPE: &str = r#"
WITH RECURSIVE package_files(mount_ordinal,blob_id) AS (
  SELECT mounted.mount_ordinal,mounted.blob_id
  FROM temp.selected_go_context_source_files provider
  JOIN temp.selected_resolution_mounts mounted
    ON mounted.file_version_id=provider.file_version_id
  JOIN temp.selected_resolution_scope_mounts selected
    ON selected.mount_ordinal=mounted.mount_ordinal
  WHERE provider.context_id=?1 AND provider.package_id=?2
    AND provider.source_role IN ('go',?3) AND mounted.storage_language='go'
    AND NOT EXISTS(
      SELECT 1 FROM temp.selected_resolution_stage_package_references staged
      WHERE staged.host_ordinal=mounted.mount_ordinal
    )
    AND NOT EXISTS(
      SELECT 1 FROM temp.selected_resolution_stage_package_members staged
      WHERE staged.host_ordinal=mounted.mount_ordinal
    )
  UNION
  SELECT placed.mount_ordinal,mounted.blob_id
  FROM temp.selected_go_context_source_files provider
  JOIN temp.selected_go_transient_placements placed
    ON placed.file_version_id=provider.file_version_id
  JOIN temp.selected_resolution_mounts mounted
    ON mounted.mount_ordinal=placed.mount_ordinal
  JOIN temp.selected_resolution_scope_mounts selected
    ON selected.mount_ordinal=placed.mount_ordinal
  WHERE provider.context_id=?1 AND provider.package_id=?2
    AND provider.source_role IN ('go',?3)
    AND NOT EXISTS(
      SELECT 1 FROM temp.selected_resolution_stage_package_references staged
      WHERE staged.host_ordinal=placed.mount_ordinal
    )
    AND NOT EXISTS(
      SELECT 1 FROM temp.selected_resolution_stage_package_members staged
      WHERE staged.host_ordinal=placed.mount_ordinal
    )
), anchor_slots(mount_ordinal,blob_id,slot) AS MATERIALIZED (
  SELECT mounted.mount_ordinal,mounted.blob_id,declared.slot
  FROM temp.selected_resolution_mounts mounted
  JOIN temp.selected_resolution_scope_mounts selected
    ON selected.mount_ordinal=mounted.mount_ordinal
  JOIN main.resolution_semantic_sites semantic
    ON semantic.blob_id=mounted.blob_id
   AND semantic.semantic_key=?5 AND semantic.semantic_role='definition'
  JOIN main.resolution_declaration_types declared
    ON declared.blob_id=semantic.blob_id AND declared.definition=semantic.semantic_key
   AND declared.role=?6
  WHERE mounted.mount_ordinal=?4 AND mounted.storage_language='go'
), slots(mount_ordinal,blob_id,slot,indirection,reference_indirection,visited) AS (
  SELECT mount_ordinal,blob_id,slot,0,0,printf(',%d,',slot)
  FROM anchor_slots
  UNION ALL
  SELECT slots.mount_ordinal,slots.blob_id,transfer.source_slot,
         slots.indirection+transfer.indirection_delta,
         slots.reference_indirection+transfer.reference_indirection_delta,
         slots.visited||printf('%d,',transfer.source_slot)
  FROM slots
  JOIN main.resolution_type_transfers transfer
    ON transfer.blob_id=slots.blob_id AND transfer.target_slot=slots.slot
  WHERE instr(slots.visited,printf(',%d,',transfer.source_slot))=0
), type_references(mount_ordinal,blob_id,slot,indirection,reference_indirection,reference_key) AS MATERIALIZED (
  SELECT slots.mount_ordinal,slots.blob_id,slots.slot,slots.indirection,slots.reference_indirection,
         frontier.identity_reference
  FROM slots
  -- The demanded slots drive primary-key seeks. The reference-only covering
  -- index otherwise makes SQLite scan frontiers outside the selected anchor.
  CROSS JOIN main.resolution_type_frontiers frontier
    INDEXED BY sqlite_autoindex_resolution_type_frontiers_1
    ON frontier.blob_id=slots.blob_id AND frontier.slot=slots.slot
  WHERE frontier.identity_reference IS NOT NULL
  UNION ALL
  SELECT slots.mount_ordinal,slots.blob_id,slots.slot,slots.indirection,slots.reference_indirection,
         projection.reference
  FROM slots
  CROSS JOIN main.resolution_binding_projections projection
    INDEXED BY resolution_binding_projections_output
    ON projection.blob_id=slots.blob_id AND projection.output_slot=slots.slot
), package_members(mount_ordinal,blob_id,definition,domain_shared,namespace,lookup_shared) AS (
  SELECT package_file.mount_ordinal,package_file.blob_id,member.definition_key,
         domain.shared_identity,member.namespace,lookup.shared_identity
  FROM package_files package_file
  -- A namespace auto-index otherwise scans members from every stored blob.
  CROSS JOIN main.resolution_package_members member ON member.blob_id=package_file.blob_id
  JOIN main.resolution_semantic_catalog lookup
    ON lookup.blob_id=member.blob_id AND lookup.local_key=member.lookup_key
  JOIN main.resolution_semantic_catalog domain
    ON domain.blob_id=member.blob_id AND domain.local_key=member.domain_key
)
-- Resolve the small anchor demand before expanding package members. Keeping
-- these reads outside the demand made empty anchors enumerate the package.
SELECT DISTINCT reference.mount_ordinal,reference_site.semantic_key,
       member.mount_ordinal,member.definition,
       reference.indirection,reference.reference_indirection,
       reference.slot,anchor_slots.slot
FROM type_references reference
CROSS JOIN anchor_slots ON anchor_slots.mount_ordinal=reference.mount_ordinal
 AND anchor_slots.blob_id=reference.blob_id
CROSS JOIN main.resolution_package_references package_reference
  ON package_reference.blob_id=reference.blob_id
 AND package_reference.reference_key=reference.reference_key
 AND package_reference.namespace='type'
CROSS JOIN main.resolution_sites site
  ON site.blob_id=package_reference.blob_id
 AND site.site=package_reference.source_site
 AND site.unqualified=1 AND site.go_package_qualifier=0
CROSS JOIN main.resolution_semantic_sites reference_site
  ON reference_site.blob_id=package_reference.blob_id
 AND reference_site.source_site=package_reference.source_site
 AND reference_site.semantic_role='reference'
CROSS JOIN main.resolution_semantic_catalog lookup
  ON lookup.blob_id=package_reference.blob_id
 AND lookup.local_key=package_reference.lookup_key
CROSS JOIN main.resolution_semantic_catalog domain
  ON domain.blob_id=package_reference.blob_id
 AND domain.local_key=package_reference.domain_key
CROSS JOIN package_members member
  ON member.namespace=package_reference.namespace
 AND member.domain_shared=domain.shared_identity
 AND member.lookup_shared=lookup.shared_identity
CROSS JOIN main.resolution_semantic_sites definition_site
  ON definition_site.blob_id=member.blob_id
 AND definition_site.semantic_key=member.definition
 AND definition_site.semantic_role='definition'
WHERE member.namespace='type'
ORDER BY reference.mount_ordinal,reference_site.semantic_key,
         member.mount_ordinal,member.definition,
         reference.indirection,reference.reference_indirection,
         reference.slot,anchor_slots.slot
"#;

const GO_POINT_REFERENCE_AT: &str = r#"
SELECT semantic.semantic_key
FROM temp.selected_resolution_mounts mounted
JOIN main.resolution_sites site
  ON site.blob_id=mounted.blob_id AND site.start_byte=?2 AND site.end_byte=?3
JOIN main.resolution_semantic_sites semantic
  ON semantic.blob_id=site.blob_id AND semantic.source_site=site.site
 AND semantic.semantic_role='reference'
WHERE mounted.mount_ordinal=?1 AND mounted.storage_language='go'
"#;

const GO_POINT_CALL_REFERENCE_AT: &str = r#"
SELECT semantic.semantic_key
FROM temp.selected_resolution_mounts mounted
JOIN main.resolution_sites site
  ON site.blob_id=mounted.blob_id AND site.start_byte=?2 AND site.end_byte=?3
JOIN main.resolution_semantic_sites semantic
  ON semantic.blob_id=site.blob_id AND semantic.source_site=site.site
 AND semantic.semantic_role='reference'
JOIN main.resolution_call_obligations obligation
  ON obligation.blob_id=semantic.blob_id AND obligation.callee_reference=semantic.semantic_key
WHERE mounted.mount_ordinal=?1 AND mounted.storage_language='go'
"#;

// The anchor reference identifies one expression occurrence, not merely the
// declaration it binds to. Its projection and construction rows therefore
// select the expression's own value slot, even for repeated literals of one type.
// An independent construction value takes precedence over a call-result slot:
// constructor applicability may be open while the created type is already known.
pub(crate) const POINT_EXPRESSION_VALUE_SLOT_AT: &str = r#"
WITH anchors AS (
  SELECT mounted.blob_id, semantic.semantic_key
  FROM temp.selected_resolution_mounts mounted
  JOIN main.resolution_sites site
    ON site.blob_id=mounted.blob_id AND site.start_byte=?2 AND site.end_byte=?3
  JOIN main.resolution_semantic_sites semantic
    ON semantic.blob_id=site.blob_id AND semantic.source_site=site.site
   AND semantic.semantic_role='reference'
  WHERE mounted.mount_ordinal=?1 AND mounted.storage_language=?4
    AND site.site_kind IS NOT ?5
), expression_values AS (
  SELECT transfer.target_slot AS slot
  FROM anchors
  JOIN main.resolution_binding_projections projection
    ON projection.blob_id=anchors.blob_id AND projection.reference=anchors.semantic_key
  JOIN main.resolution_type_transfers transfer
    ON transfer.blob_id=projection.blob_id AND transfer.source_slot=projection.output_slot
   AND transfer.kind=10 -- Construction in ALL_RESOLUTION_TYPE_TRANSFER_KINDS
  JOIN main.resolution_type_frontiers frontier
    ON frontier.blob_id=transfer.blob_id AND frontier.slot=transfer.target_slot
   AND frontier.role=7 -- ExpressionValue in ALL_RESOLUTION_TYPE_SLOT_ROLES
)
SELECT slot FROM expression_values
UNION
SELECT obligation.result_slot
FROM anchors
JOIN main.resolution_call_obligations obligation
  ON obligation.blob_id=anchors.blob_id
 AND obligation.callee_reference=anchors.semantic_key
WHERE NOT EXISTS (SELECT 1 FROM expression_values)
"#;

pub(crate) const POINT_CALL_ARGUMENT_SLOT_AT: &str = r#"
SELECT argument.value->>2
FROM temp.selected_resolution_mounts mounted
JOIN main.resolution_sites site
  ON site.blob_id=mounted.blob_id AND site.start_byte=?2 AND site.end_byte=?3
JOIN main.resolution_semantic_sites semantic
  ON semantic.blob_id=site.blob_id AND semantic.source_site=site.site
 AND semantic.semantic_role='reference'
JOIN main.resolution_call_obligations obligation
  ON obligation.blob_id=semantic.blob_id AND obligation.callee_reference=semantic.semantic_key
JOIN json_each(obligation.argument_slots, '$[0]') argument
  ON argument.value->>0=0 AND argument.value->>1=?5
WHERE mounted.mount_ordinal=?1 AND mounted.storage_language=?4
  AND site.site_kind IS NOT ?6
"#;

const GO_POINT_CALLABLE_RESULT_SLOT: &str = r#"
SELECT CASE WHEN ?3=0 THEN obligation.result_slot
            ELSE json_extract(obligation.type_argument_slots, '$[4][' || (?3-1) || ']') END
FROM temp.selected_resolution_mounts mounted
JOIN main.resolution_call_obligations obligation
  ON obligation.blob_id=mounted.blob_id AND obligation.callee_reference=?2
WHERE mounted.mount_ordinal=?1 AND mounted.storage_language='go'
"#;

// Package files must drive both callable reads. Reordering these joins builds
// a name auto-index over callables outside the requested package (#5658).
pub(crate) const GO_RECEIVER_ANCHOR_MEMBER: &str = r#"
WITH RECURSIVE package_files(mount_ordinal,blob_id) AS (
  SELECT mounted.mount_ordinal,mounted.blob_id
  FROM temp.selected_go_context_source_files provider
  JOIN temp.selected_resolution_mounts mounted
    ON mounted.file_version_id=provider.file_version_id
  JOIN temp.selected_resolution_scope_mounts selected
    ON selected.mount_ordinal=mounted.mount_ordinal
  WHERE provider.context_id=?1 AND provider.package_id=?2
    AND provider.source_role IN ('go',?3) AND mounted.storage_language='go'
    AND NOT EXISTS(
      SELECT 1 FROM temp.selected_resolution_stage_package_references staged
      WHERE staged.host_ordinal=mounted.mount_ordinal
    )
    AND NOT EXISTS(
      SELECT 1 FROM temp.selected_resolution_stage_package_members staged
      WHERE staged.host_ordinal=mounted.mount_ordinal
    )
  UNION
  SELECT placed.mount_ordinal,mounted.blob_id
  FROM temp.selected_go_context_source_files provider
  JOIN temp.selected_go_transient_placements placed
    ON placed.file_version_id=provider.file_version_id
  JOIN temp.selected_resolution_mounts mounted
    ON mounted.mount_ordinal=placed.mount_ordinal
  JOIN temp.selected_resolution_scope_mounts selected
    ON selected.mount_ordinal=placed.mount_ordinal
  WHERE provider.context_id=?1 AND provider.package_id=?2
    AND provider.source_role IN ('go',?3)
    AND NOT EXISTS(
      SELECT 1 FROM temp.selected_resolution_stage_package_references staged
      WHERE staged.host_ordinal=placed.mount_ordinal
    )
    AND NOT EXISTS(
      SELECT 1 FROM temp.selected_resolution_stage_package_members staged
      WHERE staged.host_ordinal=placed.mount_ordinal
    )
), selected_type AS (
  SELECT declaration.blob_id,declaration.name,declaration.type_id
  FROM temp.selected_resolution_mounts mounted
  JOIN temp.selected_resolution_scope_mounts selected
    ON selected.mount_ordinal=mounted.mount_ordinal
  JOIN main.resolution_semantic_sites semantic
    ON semantic.blob_id=mounted.blob_id
   AND semantic.semantic_key=?5 AND semantic.semantic_role='definition'
  JOIN main.source_native_declaration_bridges bridge
    ON bridge.blob_id=semantic.blob_id AND bridge.source_site=semantic.source_site
  JOIN main.source_go_type_declarations declaration
    ON declaration.blob_id=bridge.blob_id AND declaration.declaration_id=bridge.declaration_id
  WHERE mounted.mount_ordinal=?4 AND mounted.storage_language='go'
), callable_receiver_types(mount_ordinal,blob_id,declaration_id,type_id) AS (
  SELECT package_file.mount_ordinal,package_file.blob_id,callable.declaration_id,callable.receiver_type_id
  FROM package_files package_file
  CROSS JOIN main.source_go_callables callable ON callable.blob_id=package_file.blob_id
  JOIN selected_type selected ON 1=1
  WHERE callable.name=?6 AND callable.is_method=1
    AND callable.receiver_type_id IS NOT NULL
  UNION
  SELECT receiver.mount_ordinal,receiver.blob_id,receiver.declaration_id,type.child1
  FROM callable_receiver_types receiver
  JOIN main.source_go_types type
    ON type.blob_id=receiver.blob_id AND type.type_id=receiver.type_id
  WHERE type.child1 IS NOT NULL
), member_declarations(blob_id,declaration_id) AS (
  SELECT callable.blob_id,callable.declaration_id
  FROM package_files package_file
  CROSS JOIN main.source_go_callables callable ON callable.blob_id=package_file.blob_id
  JOIN selected_type selected ON 1=1
  WHERE callable.name=?6
    AND ((callable.blob_id=selected.blob_id AND callable.owner_type_id=selected.type_id) OR EXISTS (
      SELECT 1 FROM callable_receiver_types receiver
      JOIN main.source_go_type_names receiver_name
        ON receiver_name.blob_id=receiver.blob_id
       AND receiver_name.type_id=receiver.type_id
      WHERE receiver.mount_ordinal=package_file.mount_ordinal
        AND receiver.blob_id=callable.blob_id
        AND receiver.declaration_id=callable.declaration_id
        AND receiver_name.name=selected.name
    ))
  UNION ALL
  SELECT field.blob_id,field.declaration_id
  FROM package_files package_file
  JOIN main.source_go_fields field ON field.blob_id=package_file.blob_id
  JOIN selected_type selected
    ON selected.blob_id=field.blob_id AND selected.type_id=field.owner_type_id
  WHERE field.name=?6
)
SELECT DISTINCT package_file.mount_ordinal,semantic.semantic_key
FROM member_declarations member
JOIN package_files package_file ON package_file.blob_id=member.blob_id
JOIN main.source_native_declaration_bridges bridge
  ON bridge.blob_id=member.blob_id AND bridge.declaration_id=member.declaration_id
JOIN main.resolution_semantic_sites semantic
  ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site
 AND semantic.semantic_role='definition'
ORDER BY package_file.mount_ordinal,semantic.semantic_key
"#;

/// Receiver anchors read the caller's package peers by the caller's own role.
/// An external test package is a different package, and an ignored caller is
/// compiled with the production package alone, never with unrelated ignored
/// files (#20492), so neither may anchor on that peer set.
fn eligible_for_receiver_anchor(source_role: &str) -> bool {
    !matches!(source_role, "xtest" | "ignored")
}

impl SelectedResolutionOperation<'_, '_> {
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn go_point_reference_at(
        &self,
        caller_path: &str,
        start_byte: usize,
        end_byte: usize,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticId>> {
        self.check_point_read(cancellation)?;
        let Some(caller) = go_read_or_error!(self.go_mount_for_path(caller_path, cancellation))
        else {
            return Ok(None);
        };
        let mut statement = self
            .ready
            .inventory
            .connection()
            .prepare_cached(GO_POINT_REFERENCE_AT)?;
        let mut rows = statement.query(rusqlite::params![
            caller.ordinal().get(),
            i64::try_from(start_byte).expect("Go source offsets fit SQLite integers"),
            i64::try_from(end_byte).expect("Go source offsets fit SQLite integers")
        ])?;
        let row = rows.next()?;
        self.check_point_read(cancellation)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let key: i64 = row.get(0)?;
        let ambiguous = rows.next()?.is_some();
        self.check_point_read(cancellation)?;
        if ambiguous {
            return Ok(None);
        }
        Ok(Some(SemanticId::local(
            caller.ordinal().get(),
            u32::try_from(key).expect("a Go reference has a nonnegative local identity"),
        )))
    }

    /// Point and slot reads report a caller or selected-read stop as
    /// cancellation, never as an absent answer.
    fn check_point_read(&self, cancellation: &CancellationToken) -> Result<()> {
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Err(StoreError::cancelled("point read cancelled"));
        }
        Ok(())
    }

    /// Select the callable identity at a call site. Generic Go invocations
    /// can publish a type-name and callable reference at the same byte range.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn go_point_call_reference_at(
        &self,
        caller_path: &str,
        start_byte: usize,
        end_byte: usize,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticId>> {
        self.check_point_read(cancellation)?;
        let Some(caller) = go_read_or_error!(self.go_mount_for_path(caller_path, cancellation))
        else {
            return Ok(None);
        };
        let mut statement = self
            .ready
            .inventory
            .connection()
            .prepare_cached(GO_POINT_CALL_REFERENCE_AT)?;
        let mut rows = statement.query(rusqlite::params![
            caller.ordinal().get(),
            i64::try_from(start_byte).expect("Go source offsets fit SQLite integers"),
            i64::try_from(end_byte).expect("Go source offsets fit SQLite integers")
        ])?;
        let row = rows.next()?;
        self.check_point_read(cancellation)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let key: i64 = row.get(0)?;
        let ambiguous = rows.next()?.is_some();
        self.check_point_read(cancellation)?;
        if ambiguous {
            return Ok(None);
        }
        Ok(Some(SemanticId::local(
            caller.ordinal().get(),
            u32::try_from(key).expect("a Go call has a nonnegative callable identity"),
        )))
    }

    #[doc(hidden)]
    pub fn go_point_expression_value_slot_at(
        &self,
        caller_path: &str,
        start_byte: usize,
        end_byte: usize,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticId>> {
        self.point_expression_value_slot_at("go", caller_path, start_byte, end_byte, cancellation)
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub(crate) fn point_expression_value_slot_at(
        &self,
        storage_language: &str,
        caller_path: &str,
        start_byte: usize,
        end_byte: usize,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticId>> {
        self.check_point_read(cancellation)?;
        let Some(caller) = self
            .mount_table()
            .mount_for_path(storage_language, caller_path)?
        else {
            self.check_point_read(cancellation)?;
            return Ok(None);
        };
        let mut statement = self
            .ready
            .inventory
            .connection()
            .prepare_cached(POINT_EXPRESSION_VALUE_SLOT_AT)?;
        let mut rows = statement.query(rusqlite::params![
            caller.ordinal().get(),
            i64::try_from(start_byte).expect("source offsets fit SQLite integers"),
            i64::try_from(end_byte).expect("source offsets fit SQLite integers"),
            storage_language,
            crate::analyzer::resolution::vocabulary_codes::site_kind_code(
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::ConventionReference,
            ),
        ])?;
        let row = rows.next()?;
        self.check_point_read(cancellation)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let slot: i64 = row.get(0)?;
        let ambiguous = rows.next()?.is_some();
        self.check_point_read(cancellation)?;
        if ambiguous {
            return Ok(None);
        }
        Ok(Some(SemanticId::local(
            caller.ordinal().get(),
            u32::try_from(slot).expect("an expression slot has a nonnegative local identity"),
        )))
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub(crate) fn point_call_argument_slot_at(
        &self,
        storage_language: &str,
        caller_path: &str,
        start_byte: usize,
        end_byte: usize,
        ordinal: u32,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticId>> {
        self.check_point_read(cancellation)?;
        let Some(caller) = self
            .mount_table()
            .mount_for_path(storage_language, caller_path)?
        else {
            self.check_point_read(cancellation)?;
            return Ok(None);
        };
        let mut statement = self
            .ready
            .inventory
            .connection()
            .prepare_cached(POINT_CALL_ARGUMENT_SLOT_AT)?;
        let mut rows = statement.query(rusqlite::params![
            caller.ordinal().get(),
            i64::try_from(start_byte).expect("source offsets fit SQLite integers"),
            i64::try_from(end_byte).expect("source offsets fit SQLite integers"),
            storage_language,
            ordinal,
            crate::analyzer::resolution::vocabulary_codes::site_kind_code(
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::ConventionReference,
            ),
        ])?;
        let row = rows.next()?;
        #[cfg(any(test, feature = "test-support"))]
        self.go_point_post_read_cancel_probe();
        self.check_point_read(cancellation)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let slot: i64 = row.get(0)?;
        let ambiguous = rows.next()?.is_some();
        self.check_point_read(cancellation)?;
        if ambiguous {
            return Ok(None);
        }
        Ok(Some(SemanticId::local(
            caller.ordinal().get(),
            u32::try_from(slot).expect("an argument slot has a nonnegative local identity"),
        )))
    }

    /// Export all result scalars together so a consumer lowers a callable once.
    #[doc(hidden)]
    #[allow(clippy::type_complexity)]
    pub fn go_selected_callable_result_types(
        &self,
        member: &crate::analyzer::semantic_model::overlay::ModelSymbolRef,
        cancellation: &CancellationToken,
    ) -> Result<
        Option<(
            Vec<Option<crate::analyzer::resolution::CanonicalTypeIdentity>>,
            usize,
        )>,
    > {
        self.ready
            .typed_source()
            .selected_go_callable_result_types(member, cancellation)
    }

    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn go_point_callable_result_slot(
        &self,
        caller_path: &str,
        reference: SemanticId,
        result_ordinal: u32,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticId>> {
        self.check_point_read(cancellation)?;
        let Some(caller) = go_read_or_error!(self.go_mount_for_path(caller_path, cancellation))
        else {
            return Ok(None);
        };
        let Some(reference_key) = reference.local_key() else {
            return Ok(None);
        };
        let mut statement = self
            .ready
            .inventory
            .connection()
            .prepare_cached(GO_POINT_CALLABLE_RESULT_SLOT)?;
        let mut rows = statement.query(rusqlite::params![
            caller.ordinal().get(),
            i64::from(reference_key),
            i64::from(result_ordinal)
        ])?;
        let row = rows.next()?;
        self.check_point_read(cancellation)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let slot: Option<i64> = row.get(0)?;
        let ambiguous = rows.next()?.is_some();
        self.check_point_read(cancellation)?;
        if ambiguous {
            return Ok(None);
        }
        let Some(slot) = slot else { return Ok(None) };
        Ok(Some(SemanticId::local(
            caller.ordinal().get(),
            u32::try_from(slot).expect("a Go result slot has a nonnegative local identity"),
        )))
    }

    /// Select a package function's persisted callable-result anchor from one
    /// exact call reference in the caller blob.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn go_point_callable_result_anchor(
        &self,
        context_id: i64,
        caller_path: &str,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<(i64, String, GoReceiverTypeAnchor)>> {
        let effective = self.go_effective_cancellation(cancellation);
        let cancellation = &effective;
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Go point anchor cancelled"));
        }
        let Some(caller) = go_read_or_error!(self.go_mount_for_path(caller_path, cancellation))
        else {
            return Ok(None);
        };
        let Some(source_role) = go_read_or_error!(self.go_source_role_for_mount_read(
            context_id,
            caller.ordinal(),
            cancellation
        )) else {
            return Ok(None);
        };
        if !eligible_for_receiver_anchor(&source_role) {
            return Ok(None);
        }
        let Some(version) = self
            .ready
            .inventory
            .mount_record_by_ordinal(caller.ordinal())?
            .file_version_id()
        else {
            return Ok(None);
        };
        let Some(package_id) = go_read_or_error!(self.go_selected_package_id(
            context_id,
            version,
            &source_role,
            cancellation
        )) else {
            return Ok(None);
        };
        let Some(reference_key) = reference.local_key() else {
            return Ok(None);
        };
        let mut statement = self
            .ready
            .inventory
            .connection()
            .prepare_cached(GO_POINT_CALLABLE_RESULT_ANCHOR)?;
        let mut rows = statement.query(rusqlite::params![
            context_id,
            package_id,
            source_role,
            caller.ordinal().get(),
            i64::from(reference_key)
        ])?;
        let row = rows.next()?;
        #[cfg(any(test, feature = "test-support"))]
        self.go_point_post_read_cancel_probe();
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Go point anchor cancelled"));
        }
        let Some(row) = row else {
            return Ok(None);
        };
        let mount = SelectedResolutionMountOrdinal::new(row.get(0)?);
        let definition_key: i64 = row.get(1)?;
        #[cfg(any(test, feature = "test-support"))]
        self.go_point_uniqueness_step_probe();
        let ambiguous = rows.next()?.is_some();
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Go point anchor cancelled"));
        }
        if ambiguous {
            return Ok(None);
        }
        let definition = SemanticId::local(
            mount.get(),
            u32::try_from(definition_key)
                .expect("a Go callable anchor has a nonnegative definition key"),
        );
        // A package spelling is only a candidate. The call's positioned lexical
        // path must select this declaration or reach package scope without a
        // local binding; parameters and earlier variable specs take precedence.
        #[cfg(any(test, feature = "test-support"))]
        self.go_point_post_read_cancel_probe();
        if !self.go_reference_selects_package_definition(reference, definition, cancellation)? {
            return Ok(None);
        }
        Ok(Some((
            package_id,
            source_role,
            GoReceiverTypeAnchor {
                mount,
                definition,
                role: GoReceiverAnchorRole::CallableResult,
                member_name: String::new(),
            },
        )))
    }

    /// Read the declared Go type name belonging to one selected type identity.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn go_point_type_name(
        &self,
        identity: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<String>> {
        self.check_point_read(cancellation)?;
        let (Some(mount), Some(local_key)) = (identity.ordinal(), identity.local_key()) else {
            return Ok(None);
        };
        let mut statement = self
            .ready
            .inventory
            .connection()
            .prepare_cached(GO_POINT_TYPE_NAME)?;
        let mut rows = statement.query(rusqlite::params![mount, i64::from(local_key)])?;
        let row = rows.next()?;
        self.check_point_read(cancellation)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let name: String = row.get(0)?;
        let ambiguous = rows.next()?.is_some();
        self.check_point_read(cancellation)?;
        if ambiguous {
            return Ok(None);
        }
        Ok(Some(name))
    }

    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn go_point_receiver_slot(
        &self,
        context_id: i64,
        caller_path: &str,
        focus_start_byte: usize,
        focus_end_byte: usize,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticId>> {
        #[cfg(any(test, feature = "test-support"))]
        {
            use std::sync::atomic::Ordering;
            self.ready
                .store
                .go_receiver_slot_read_attempts
                .fetch_add(1, Ordering::SeqCst);
            if self
                .ready
                .store
                .go_receiver_slot_read_failure
                .swap(false, Ordering::SeqCst)
            {
                return Err(StoreError::new("injected Go receiver slot read failure"));
            }
        }
        self.check_point_read(cancellation)?;
        let Some(caller) = go_read_or_error!(self.go_mount_for_path(caller_path, cancellation))
        else {
            return Ok(None);
        };
        let mut statement = self
            .ready
            .inventory
            .connection()
            .prepare_cached(&GO_POINT_NULL_RECEIVER_FRONTIER)?;
        let mut rows = statement.query(rusqlite::params![
            caller.ordinal().get(),
            i64::try_from(focus_start_byte).expect("Go source offsets fit SQLite integers"),
            i64::try_from(focus_end_byte).expect("Go source offsets fit SQLite integers"),
            context_id
        ])?;
        let row = rows.next()?;
        self.check_point_read(cancellation)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let slot: i64 = row.get(0)?;
        let ambiguous = rows.next()?.is_some();
        self.check_point_read(cancellation)?;
        if ambiguous {
            return Ok(None);
        }
        Ok(Some(SemanticId::local(
            caller.ordinal().get(),
            u32::try_from(slot).expect("a Go receiver slot has a nonnegative local identity"),
        )))
    }

    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn go_point_receiver_type_anchor(
        &self,
        context_id: i64,
        caller_path: &str,
        anchor_kind: u8,
        owner_type_name: &str,
        anchor_name: &str,
        member_name: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<(i64, String, GoReceiverTypeAnchor)>> {
        let effective = self.go_effective_cancellation(cancellation);
        let cancellation = &effective;
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Go point anchor cancelled"));
        }
        if anchor_kind > 1 {
            return Ok(None);
        }
        let Some(caller) = go_read_or_error!(self.go_mount_for_path(caller_path, cancellation))
        else {
            return Ok(None);
        };
        let Some(source_role) = go_read_or_error!(self.go_source_role_for_mount_read(
            context_id,
            caller.ordinal(),
            cancellation
        )) else {
            return Ok(None);
        };
        if !eligible_for_receiver_anchor(&source_role) {
            return Ok(None);
        }
        let Some(version) = self
            .ready
            .inventory
            .mount_record_by_ordinal(caller.ordinal())?
            .file_version_id()
        else {
            return Ok(None);
        };
        let Some(package_id) = go_read_or_error!(self.go_selected_package_id(
            context_id,
            version,
            &source_role,
            cancellation
        )) else {
            return Ok(None);
        };
        let key = GoPointReceiverAnchorReadKey {
            context_id,
            package_id,
            source_role: source_role.clone(),
            caller_mount: caller.ordinal(),
            anchor_kind,
            owner_type_name: owner_type_name.to_owned(),
            anchor_name: anchor_name.to_owned(),
            scope: self.ready.inventory.scope_identity(),
            stage_epoch: self.ready.inventory.staged_read_epoch(),
        };
        if let Some(stats) = self.go_point_receiver_anchor_stats.borrow_mut().as_mut() {
            stats.questions += 1;
            if stats.unique_keys.get(&key).is_none() {
                let bytes = std::mem::size_of::<GoPointReceiverAnchorReadKey>()
                    + key.source_role.len()
                    + key.owner_type_name.len()
                    + key.anchor_name.len();
                if stats
                    .unique_keys
                    .insert_bounded_weighed(key.clone(), (), bytes)
                {
                    stats.unique_count += 1;
                } else {
                    stats.unique_truncated = true;
                }
            }
        }
        let cached = self
            .go_point_receiver_anchor_memo
            .borrow()
            .get(&key)
            .copied();
        let answer = if let Some(answer) = cached {
            if let Some(stats) = self.go_point_receiver_anchor_stats.borrow_mut().as_mut() {
                stats.hits += 1;
            }
            answer
        } else {
            if let Some(stats) = self.go_point_receiver_anchor_stats.borrow_mut().as_mut() {
                stats.misses += 1;
            }
            let mut statement = self
                .ready
                .inventory
                .connection()
                .prepare_cached(GO_POINT_RECEIVER_ANCHOR)?;
            let mut rows = statement.query(rusqlite::params![
                context_id,
                package_id,
                source_role,
                caller.ordinal().get(),
                i64::from(anchor_kind),
                owner_type_name,
                anchor_name
            ])?;
            let row = rows.next()?;
            #[cfg(any(test, feature = "test-support"))]
            self.go_point_post_read_cancel_probe();
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("Go point anchor cancelled"));
            }
            let first = if let Some(row) = row {
                let mount = SelectedResolutionMountOrdinal::new(row.get(0)?);
                let definition_key: i64 = row.get(1)?;
                let role: i64 = row.get(2)?;
                Some((mount, definition_key, role))
            } else {
                None
            };
            let answer = if let Some((mount, definition_key, role)) = first {
                #[cfg(any(test, feature = "test-support"))]
                self.go_point_uniqueness_step_probe();
                let ambiguous = rows.next()?.is_some();
                if cancellation.is_cancelled() {
                    return Err(StoreError::cancelled("Go point anchor cancelled"));
                }
                if ambiguous {
                    None
                } else {
                    Some((
                        mount,
                        definition_key,
                        match role {
                            0 => GoReceiverAnchorRole::FieldType,
                            2 => GoReceiverAnchorRole::CallableResult,
                            _ => unreachable!(
                                "the Go receiver anchor query selects field or callable rows"
                            ),
                        },
                    ))
                }
            } else {
                None
            };
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("Go point anchor cancelled"));
            }
            let bytes = std::mem::size_of::<GoPointReceiverAnchorReadKey>()
                + std::mem::size_of::<
                    Option<(SelectedResolutionMountOrdinal, i64, GoReceiverAnchorRole)>,
                >()
                + key.source_role.len()
                + key.owner_type_name.len()
                + key.anchor_name.len();
            if !self
                .go_point_receiver_anchor_memo
                .borrow_mut()
                .insert_bounded_weighed(key, answer, bytes)
            {
                if let Some(stats) = self.go_point_receiver_anchor_stats.borrow_mut().as_mut() {
                    stats.refused += 1;
                }
            } else if let Some(stats) = self.go_point_receiver_anchor_stats.borrow_mut().as_mut() {
                stats.admitted += 1;
            }
            answer
        };
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Go point anchor cancelled"));
        }
        let Some((mount, definition_key, role)) = answer else {
            return Ok(None);
        };
        Ok(Some((
            package_id,
            source_role,
            GoReceiverTypeAnchor {
                mount,
                definition: SemanticId::local(
                    mount.get(),
                    u32::try_from(definition_key)
                        .expect("a Go anchor definition has a nonnegative local identity"),
                ),
                role,
                member_name: member_name.to_owned(),
            },
        )))
    }

    /// Whether a package-scope candidate is the declaration that a positioned
    /// Go reference names. A package spelling or a package reference row is
    /// only a lookup request: the reference's lexical path must either select
    /// `definition` as its one local binding or reach package scope with no
    /// local binding. A nearer local type, alias or type parameter, or an
    /// uncertified path, rejects the candidate.
    fn go_reference_selects_package_definition(
        &self,
        reference: SemanticId,
        definition: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        let evidence = self
            .ready
            .lexical_source()
            .reference_local_path_evidence(reference, cancellation)?;
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Go point anchor cancelled"));
        }
        let Some(evidence) = evidence else {
            return Ok(false);
        };
        Ok(evidence.local_bindings_certified()
            && match evidence.local_definitions() {
                [] => evidence.reaches_package_root_scope(),
                [target] => *target == definition,
                _ => false,
            })
    }

    /// [`Self::go_point_receiver_type_anchor`] for an owner type that the
    /// caller spelled at `type_start_byte..type_end_byte`. The keyed lookup
    /// reads peer files only, so the spelling must be a package-scope type
    /// reference at that position: a type, alias or type parameter declared
    /// in an enclosing scope names something the peer lookup cannot see. The
    /// check runs per site, outside the name-keyed anchor memo.
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn go_point_spelled_receiver_type_anchor(
        &self,
        context_id: i64,
        caller_path: &str,
        anchor_kind: u8,
        owner_type_name: &str,
        type_start_byte: usize,
        type_end_byte: usize,
        anchor_name: &str,
        member_name: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<(i64, String, GoReceiverTypeAnchor)>> {
        let effective = self.go_effective_cancellation(cancellation);
        let cancellation = &effective;
        let Some(answer) = self.go_point_receiver_type_anchor(
            context_id,
            caller_path,
            anchor_kind,
            owner_type_name,
            anchor_name,
            member_name,
            cancellation,
        )?
        else {
            return Ok(None);
        };
        let reference =
            self.go_point_reference_at(caller_path, type_start_byte, type_end_byte, cancellation)?;
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Go point anchor cancelled"));
        }
        let Some(reference) = reference else {
            return Ok(None);
        };
        // The peer anchor is never a definition in the caller's fragment, so
        // only a path that reaches package scope with no local binding admits
        // it.
        if !self.go_reference_selects_package_definition(
            reference,
            answer.2.definition,
            cancellation,
        )? {
            return Ok(None);
        }
        Ok(Some(answer))
    }

    /// Select the exact local or parameter binding whose declared type
    /// anchors a Go receiver. The AST supplies the selected declaration-name
    /// range; each join stays within that caller blob.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn go_point_binding_type_anchor(
        &self,
        context_id: i64,
        caller_path: &str,
        declaration_start_byte: usize,
        declaration_end_byte: usize,
        member_name: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<(i64, String, GoReceiverTypeAnchor)>> {
        let effective = self.go_effective_cancellation(cancellation);
        let cancellation = &effective;
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Go point anchor cancelled"));
        }
        let Some(caller) = go_read_or_error!(self.go_mount_for_path(caller_path, cancellation))
        else {
            return Ok(None);
        };
        let Some(source_role) = go_read_or_error!(self.go_source_role_for_mount_read(
            context_id,
            caller.ordinal(),
            cancellation
        )) else {
            return Ok(None);
        };
        if !eligible_for_receiver_anchor(&source_role) {
            return Ok(None);
        }
        let Some(version) = self
            .ready
            .inventory
            .mount_record_by_ordinal(caller.ordinal())?
            .file_version_id()
        else {
            return Ok(None);
        };
        let Some(package_id) = go_read_or_error!(self.go_selected_package_id(
            context_id,
            version,
            &source_role,
            cancellation
        )) else {
            return Ok(None);
        };
        let mut statement = self
            .ready
            .inventory
            .connection()
            .prepare_cached(GO_POINT_BINDING_RECEIVER_ANCHOR)?;
        let mut rows = statement.query(rusqlite::params![
            caller.ordinal().get(),
            i64::try_from(declaration_start_byte)
                .expect("Go declaration offsets fit SQLite integers"),
            i64::try_from(declaration_end_byte)
                .expect("Go declaration offsets fit SQLite integers")
        ])?;
        let row = rows.next()?;
        #[cfg(any(test, feature = "test-support"))]
        self.go_point_post_read_cancel_probe();
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Go point anchor cancelled"));
        }
        let Some(row) = row else {
            return Ok(None);
        };
        let definition_key: i64 = row.get(0)?;
        let role: i64 = row.get(1)?;
        #[cfg(any(test, feature = "test-support"))]
        self.go_point_uniqueness_step_probe();
        let ambiguous = rows.next()?.is_some();
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Go point anchor cancelled"));
        }
        if ambiguous {
            return Ok(None);
        }
        let role = match role {
            0 => GoReceiverAnchorRole::BindingValue,
            1 => GoReceiverAnchorRole::BindingParameter,
            _ => unreachable!("the binding anchor query selects value or parameter rows"),
        };
        let mount = caller.ordinal();
        Ok(Some((
            package_id,
            source_role,
            GoReceiverTypeAnchor {
                mount,
                definition: SemanticId::local(
                    mount.get(),
                    u32::try_from(definition_key)
                        .expect("a Go binding anchor has a nonnegative definition key"),
                ),
                role,
                member_name: member_name.to_owned(),
            },
        )))
    }

    /// Resolve the type declared by one selected field/callable anchor and the
    /// declaration of `member_name` under that type. This is a fixed number of
    /// keyed reads, shared by Go point confirmation and reverse candidates.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn resolve_go_receiver_anchor_member(
        &self,
        context_id: i64,
        package_id: i64,
        source_role: &str,
        anchor: &GoReceiverTypeAnchor,
        cancellation: &CancellationToken,
    ) -> Result<GoReceiverAnchorMember> {
        self.check_point_read(cancellation)?;
        if !eligible_for_receiver_anchor(source_role) {
            return Ok(GoReceiverAnchorMember::Unknown);
        }
        let Some(types) = self.go_receiver_anchor_types(
            context_id,
            package_id,
            source_role,
            anchor,
            cancellation,
        )?
        else {
            return Ok(GoReceiverAnchorMember::Unknown);
        };
        let receiver_type = types.receiver_type;
        let mut statement = self
            .ready
            .inventory
            .connection()
            .prepare_cached(GO_RECEIVER_ANCHOR_MEMBER)?;
        let mut rows = statement.query(rusqlite::params![
            context_id,
            package_id,
            source_role,
            receiver_type
                .identity()
                .ordinal()
                .expect("the Go receiver type is selected"),
            i64::from(
                receiver_type
                    .identity()
                    .local_key()
                    .expect("selected type has local key")
            ),
            anchor.member_name
        ])?;
        let row = rows.next()?;
        self.check_point_read(cancellation)?;
        let Some(row) = row else {
            return Ok(GoReceiverAnchorMember::Unknown);
        };
        let member_mount = SelectedResolutionMountOrdinal::new(row.get(0)?);
        let member_key: i64 = row.get(1)?;
        let ambiguous = rows.next()?.is_some();
        self.check_point_read(cancellation)?;
        if ambiguous {
            return Ok(GoReceiverAnchorMember::Unknown);
        }
        let member = SemanticId::local(
            member_mount.get(),
            u32::try_from(member_key)
                .expect("a Go member declaration has a nonnegative local identity"),
        );
        let member_result_anchor = GoReceiverTypeAnchor {
            mount: member_mount,
            definition: member,
            role: GoReceiverAnchorRole::CallableResult,
            member_name: String::new(),
        };
        let mut reference_bindings = types.reference_bindings.into_vec();
        let mut typed_slots = types.typed_slots.into_vec();
        let mut member_result_type = None;
        if let Some(result_types) = self.go_receiver_anchor_types(
            context_id,
            package_id,
            source_role,
            &member_result_anchor,
            cancellation,
        )? {
            member_result_type = Some(result_types.receiver_type);
            reference_bindings.extend(result_types.reference_bindings.iter().copied());
            typed_slots.extend(result_types.typed_slots.iter().copied());
        }
        reference_bindings.sort_unstable();
        reference_bindings.dedup();
        let known = GoReceiverAnchorMember::Known {
            receiver_type,
            member,
            member_result_type,
            reference_bindings: reference_bindings.into_boxed_slice(),
            typed_slots: typed_slots.into_boxed_slice(),
        };
        self.check_point_read(cancellation)?;
        Ok(known)
    }

    #[doc(hidden)]
    pub fn go_receiver_anchor_types(
        &self,
        context_id: i64,
        package_id: i64,
        source_role: &str,
        anchor: &GoReceiverTypeAnchor,
        cancellation: &CancellationToken,
    ) -> Result<Option<GoReceiverAnchorTypes>> {
        self.check_point_read(cancellation)?;
        if !eligible_for_receiver_anchor(source_role) {
            return Ok(None);
        }
        let key = GoReceiverAnchorTypesReadKey {
            context_id,
            package_id,
            source_role: source_role.to_owned(),
            mount: anchor.mount,
            definition: anchor.definition,
            // FieldType and BindingValue share a persisted SQL role, but the
            // returned runtime slot has different mutability for those roles.
            role: anchor.role,
            scope: self.ready.inventory.scope_identity(),
            stage_epoch: self.ready.inventory.staged_read_epoch(),
        };
        let cached = self
            .go_receiver_anchor_types_memo
            .borrow()
            .get(&key)
            .cloned();
        if let Some(types) = cached {
            self.check_point_read(cancellation)?;
            return Ok(types);
        }
        let types = self.read_go_receiver_anchor_types(
            context_id,
            package_id,
            source_role,
            anchor,
            cancellation,
        )?;
        let admitted = types.clone();
        self.check_point_read(cancellation)?;
        self.go_receiver_anchor_types_memo
            .borrow_mut()
            .insert(key, admitted);
        Ok(types)
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn read_go_receiver_anchor_types(
        &self,
        context_id: i64,
        package_id: i64,
        source_role: &str,
        anchor: &GoReceiverTypeAnchor,
        cancellation: &CancellationToken,
    ) -> Result<Option<GoReceiverAnchorTypes>> {
        self.check_point_read(cancellation)?;
        if !eligible_for_receiver_anchor(source_role) {
            return Ok(None);
        }
        let anchor_key = anchor
            .definition
            .local_key()
            .expect("a selected Go receiver anchor has a fragment-local definition");
        let mut statement = self
            .ready
            .inventory
            .connection()
            .prepare_cached(GO_RECEIVER_ANCHOR_DECLARED_TYPE)?;
        let mut rows = statement.query(rusqlite::params![
            context_id,
            package_id,
            source_role,
            anchor.mount.get(),
            i64::from(anchor_key),
            persisted_role(anchor.role)
        ])?;
        let mut types = Vec::new();
        let mut reference_bindings = Vec::new();
        let mut typed_slots = Vec::new();
        while let Some(row) = rows.next()? {
            self.check_point_read(cancellation)?;
            let reference_mount = SelectedResolutionMountOrdinal::new(row.get(0)?);
            let reference_key: i64 = row.get(1)?;
            let definition_mount = SelectedResolutionMountOrdinal::new(row.get(2)?);
            let definition_key: i64 = row.get(3)?;
            let indirection: i64 = row.get(4)?;
            let reference_indirection: i64 = row.get(5)?;
            let reference_slot = SemanticId::local(
                reference_mount.get(),
                u32::try_from(row.get::<_, i64>(6)?)
                    .expect("a Go type-reference slot has a nonnegative identity"),
            );
            let declaration_slot = SemanticId::local(
                anchor.mount.get(),
                u32::try_from(row.get::<_, i64>(7)?)
                    .expect("a Go declaration type slot has a nonnegative identity"),
            );
            let Ok(indirection) = u32::try_from(indirection) else {
                return Ok(None);
            };
            if reference_indirection != 0 {
                return Ok(None);
            }
            let layers = TypeLayers::pointers(indirection);
            types.push((
                SemanticId::local(
                    definition_mount.get(),
                    u32::try_from(definition_key)
                        .expect("a Go declared type definition has a nonnegative local identity"),
                ),
                layers,
            ));
            let type_identity = SemanticId::local(
                definition_mount.get(),
                u32::try_from(definition_key)
                    .expect("a Go declared type definition has a nonnegative local identity"),
            );
            typed_slots.push((
                reference_slot,
                ResolutionSlotValue::type_object(ResolutionTypeRef::new(type_identity, 0)),
            ));
            typed_slots.push((
                declaration_slot,
                // Go receiver addressability: Go selects the shallowest member
                // whatever the receiver's addressability, and has no overloading,
                // so addressability only decides whether a pointer-method call
                // compiles. Treating a receiver as addressable can change an
                // answer only for a call the compiler rejects. Today a FieldType
                // anchor is also always `variable.field` (the point recognizer
                // admits only an identifier owner), which Go makes addressable
                // for a value or pointer variable. A BindingValue seed is an
                // initializer's value, which is not addressable.
                ResolutionSlotValue::runtime(
                    ResolutionTypeRef::with_layers(type_identity, layers),
                    anchor.role == GoReceiverAnchorRole::FieldType,
                ),
            ));
            reference_bindings.push(GoReceiverReferenceBinding {
                reference: SemanticId::local(
                    reference_mount.get(),
                    u32::try_from(reference_key)
                        .expect("a Go declared type reference has a nonnegative local identity"),
                ),
                definition: SemanticId::local(
                    definition_mount.get(),
                    u32::try_from(definition_key)
                        .expect("a Go declared type definition has a nonnegative local identity"),
                ),
            });
        }
        self.check_point_read(cancellation)?;
        types.sort_unstable();
        types.dedup();
        let [(type_definition, layers)] = types.as_slice() else {
            return Ok(None);
        };
        let receiver_type = ResolutionTypeRef::with_layers(*type_definition, *layers);
        reference_bindings.sort_unstable();
        reference_bindings.dedup();
        // Each row joined a package reference by spelling. Every reference on
        // the chain must lexically select its package type, or a nearer local
        // type, alias or type parameter owns the slot.
        for binding in &reference_bindings {
            if !self.go_reference_selects_package_definition(
                binding.reference,
                binding.definition,
                cancellation,
            )? {
                return Ok(None);
            }
        }
        typed_slots.sort_unstable();
        typed_slots.dedup();
        Ok(Some(GoReceiverAnchorTypes {
            receiver_type,
            reference_bindings: reference_bindings.into_boxed_slice(),
            typed_slots: typed_slots.into_boxed_slice(),
        }))
    }
}

pub use crate::analyzer::resolution::go_static_members::{
    GoMemberRejectionCause, GoStaticMemberCandidate, GoStaticMemberRejection, GoStaticMembership,
    GoStaticTypeMember,
};

impl SelectedResolutionOperation<'_, '_> {
    /// Intern the callable lookup in the same selected identity table used by
    /// DeferredMemberOwnerLookupName and MemberSelectionRequest.
    pub fn go_static_member_lookup(&self, member_name: &str) -> SemanticId {
        crate::analyzer::resolution::ResolutionLookupSemanticRecipe::new(
            Language::Go,
            ResolutionNamespace::Callable,
            member_name,
        )
        .semantic(&self.ready.shared_names())
    }

    /// Select a member of an already completed native static type. Identities
    /// belong to this selected operation; no names are rendered or re-resolved.
    /// The request's budget and cancellation cover inventory, promotion and
    /// signature reads, and remain distinct terminal outcomes.
    #[allow(clippy::too_many_arguments)]
    pub fn go_static_type_member(
        &mut self,
        prepared: super::go_named::GoPreparedImportContext,
        caller_path: &str,
        receiver: ResolutionTypeRef,
        lookup: SemanticId,
        receiver_addressable: bool,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<BoundedResolution<SelectedResolutionOperationOutcome<GoStaticTypeMember>>> {
        let context = match self.prepare_context(
            prepared.context,
            cancellation,
            &SelectedResolutionContextMetrics,
        )? {
            SelectedResolutionContextValidationOutcome::Ready(context) => context,
            SelectedResolutionContextValidationOutcome::Cancelled => {
                return Ok(BoundedResolution::Cancelled {
                    work: session.finish(()).work(),
                });
            }
        };
        let blueprint = match self.ready.collect_blueprint(context, cancellation)? {
            ConcreteFactOperationBlueprintConstruction::Ready(blueprint) => blueprint,
            ConcreteFactOperationBlueprintConstruction::Cancelled { .. } => {
                return Ok(BoundedResolution::Cancelled {
                    work: session.finish(()).work(),
                });
            }
        };
        if matches!(
            self.ready.register_context(&blueprint, cancellation)?,
            ContextRegistrationOutcome::Cancelled
        ) {
            return Ok(BoundedResolution::Cancelled {
                work: session.finish(()).work(),
            });
        }
        let result = {
            let lexical = self.ready.lexical_source();
            let typed = self.ready.typed_source();
            let observed_lexical = SeamProfiled::observing(&lexical);
            let observed_typed = SeamProfiled::observing(&typed);
            self.with_go_forward_operation(
                GoForwardOperationContext {
                    blueprint: &blueprint,
                    demand: prepared.demand,
                    caller_path,
                    lexical: &observed_lexical,
                    typed: &observed_typed,
                    cancellation,
                    session,
                },
                None,
                |operation| operation.go_static_type_member(receiver, lookup, receiver_addressable),
            )?
        };
        let result = match result {
            std::ops::ControlFlow::Continue(value) => value,
            std::ops::ControlFlow::Break(super::go_demand::GoForwardStop::Cancelled(_)) => {
                return Ok(BoundedResolution::Cancelled {
                    work: session.finish(()).work(),
                });
            }
            std::ops::ControlFlow::Break(super::go_demand::GoForwardStop::Unavailable) => {
                return Ok(
                    session.finish(SelectedResolutionOperationOutcome::Unavailable(
                        SelectedResolutionUnavailable::GoContextUnavailable {
                            persisted_relative_path: caller_path.to_owned(),
                        },
                    )),
                );
            }
        };
        let completion = result.completion.clone();
        let result = self.finish_native(result, &completion, cancellation)?;
        Ok(session.finish(result))
    }
}

#[cfg(test)]
mod tests {
    use super::super::go_world::tests::with_go_read_fixture;
    use super::*;

    fn assert_cancelled<T: std::fmt::Debug>(read: &str, result: Result<T>) {
        match result {
            Err(error) if error.is_cancelled() => {}
            other => panic!("{read} must report cancellation, got {other:?}"),
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22521: Go point and slot reads returned Ok(None) after cancellation"
    )]
    fn go_point_reads_report_cancellation() {
        with_go_read_fixture(|operation| {
            let live = CancellationToken::new();
            let mount = operation
                .go_mount_for_path("fixture.go", &live)
                .unwrap()
                .unwrap()
                .ordinal()
                .get();
            let identity = SemanticId::local(mount, 0);
            let reads = |token: &CancellationToken| -> Vec<(&'static str, Result<bool>)> {
                vec![
                    (
                        "reference",
                        operation
                            .go_point_reference_at("fixture.go", 0, 1, token)
                            .map(|answer| answer.is_some()),
                    ),
                    (
                        "reference mount miss",
                        operation
                            .go_point_reference_at("missing.go", 0, 1, token)
                            .map(|answer| answer.is_some()),
                    ),
                    (
                        "call reference",
                        operation
                            .go_point_call_reference_at("fixture.go", 0, 1, token)
                            .map(|answer| answer.is_some()),
                    ),
                    (
                        "expression slot",
                        operation
                            .go_point_expression_value_slot_at("fixture.go", 0, 1, token)
                            .map(|answer| answer.is_some()),
                    ),
                    (
                        "expression slot mount miss",
                        operation
                            .point_expression_value_slot_at("go", "missing.go", 0, 1, token)
                            .map(|answer| answer.is_some()),
                    ),
                    (
                        "argument slot",
                        operation
                            .point_call_argument_slot_at("go", "fixture.go", 0, 1, 0, token)
                            .map(|answer| answer.is_some()),
                    ),
                    (
                        "callable result slot",
                        operation
                            .go_point_callable_result_slot("fixture.go", identity, 0, token)
                            .map(|answer| answer.is_some()),
                    ),
                    (
                        "type name",
                        operation
                            .go_point_type_name(identity, token)
                            .map(|answer| answer.is_some()),
                    ),
                    (
                        "receiver slot",
                        operation
                            .go_point_receiver_slot(1, "fixture.go", 0, 1, token)
                            .map(|answer| answer.is_some()),
                    ),
                    (
                        "callable result anchor mount miss",
                        operation
                            .go_point_callable_result_anchor(1, "missing.go", identity, token)
                            .map(|answer| answer.is_some()),
                    ),
                    (
                        "receiver type anchor mount miss",
                        operation
                            .go_point_receiver_type_anchor(1, "missing.go", 0, "T", "f", "m", token)
                            .map(|answer| answer.is_some()),
                    ),
                    (
                        "binding type anchor mount miss",
                        operation
                            .go_point_binding_type_anchor(1, "missing.go", 0, 1, "m", token)
                            .map(|answer| answer.is_some()),
                    ),
                ]
            };
            for (read, result) in reads(&live) {
                assert!(!result.unwrap(), "{read} has no answer in the fixture");
            }
            let stopped = CancellationToken::new();
            stopped.cancel();
            for (read, result) in reads(&stopped) {
                assert_cancelled(read, result);
            }
            operation
                .ready
                .inventory
                .selected_read_cancellation()
                .cancel();
            for (read, result) in reads(&live) {
                assert_cancelled(read, result);
            }
            assert!(!live.is_cancelled());
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22521: Go receiver anchor types returned a memoized answer or Unknown after cancellation"
    )]
    fn go_receiver_anchor_types_report_cancellation() {
        with_go_read_fixture(|operation| {
            let live = CancellationToken::new();
            let mount = operation
                .go_mount_for_path("fixture.go", &live)
                .unwrap()
                .unwrap()
                .ordinal();
            let anchor = GoReceiverTypeAnchor {
                mount,
                definition: SemanticId::local(mount.get(), 0),
                role: GoReceiverAnchorRole::FieldType,
                member_name: "m".to_owned(),
            };
            assert!(
                operation
                    .go_receiver_anchor_types(1, 1, "go", &anchor, &live)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(operation.go_receiver_anchor_types_memo.borrow().len(), 1);
            assert!(matches!(
                operation
                    .resolve_go_receiver_anchor_member(1, 1, "go", &anchor, &live)
                    .unwrap(),
                GoReceiverAnchorMember::Unknown
            ));
            let stopped = CancellationToken::new();
            stopped.cancel();
            assert_cancelled(
                "types",
                operation.go_receiver_anchor_types(1, 1, "go", &anchor, &stopped),
            );
            assert_cancelled(
                "member",
                operation.resolve_go_receiver_anchor_member(1, 1, "go", &anchor, &stopped),
            );
            operation
                .ready
                .inventory
                .selected_read_cancellation()
                .cancel();
            assert_cancelled(
                "memoized types",
                operation.go_receiver_anchor_types(1, 1, "go", &anchor, &live),
            );
            assert_cancelled(
                "member",
                operation.resolve_go_receiver_anchor_member(1, 1, "go", &anchor, &live),
            );
            assert!(!live.is_cancelled());
        });
    }
}
