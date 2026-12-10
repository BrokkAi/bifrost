-- Whether unqualified macro invocation ?2 of blob ?1, mounted at selection
-- ordinal ?4, is free of textual-scope hazards on every mount chain that
-- compiles the file (#6140, #16577).
--
-- A `macro_rules!` in textual scope wins over any path-based resolution of the
-- invocation name, and a macro- or attribute-expanded definition can introduce
-- one this store never names. The invocation is closed only when every ancestor
-- module that textually precedes its file's mount edge is known to define
-- nothing. A replayed or macro-produced invocation (provenance not 0) is never
-- closed: the compile premise does not constrain an expansion that emits both
-- a definition and an invocation inside its own body.
--
-- * Every enclosing context is primary source without parser errors, and
--   published its expanding attributes (NULL is a row from an older producer
--   and proves nothing).
-- * No enclosing context holds an expanding attribute, a macro invocation or
--   an authored macro definition that is unnamed or whose name is one of the
--   names the proof has to resolve (?7), before the anchor. A differently
--   named definition is harmless. Textual scope flows only forward from such
--   an item, and a sibling body's items cannot reach this one. An
--   attribute on an enclosing item precedes the anchor, so it is covered too.
--   `macro_use` counts as expanding: it imports a child's or crate's textual
--   macros.
-- * Every mount edge is a declared file module (root, `mod_declaration` or
--   `path_attribute`) that is active, complete, not depth-capped, mounted at
--   the anchored `mod` item's byte in the declaring file, and sits in a sealed
--   walk. An included file stays open, and an overlay of an ancestor file
--   means the persisted chain no longer describes the selected bytes.
-- * Every macro fact and macro context version in every chain file is current.
-- * A `source_rust_macro_definitions` row whose context is NULL names no
--   context this proof can place, so it is a hazard wherever it appears in a
--   chain file.
--
-- ?5 and ?6 are the macro source-fact and macro context versions. ?8 is 1
-- when the caller established non-expanded bindings for the invoked and
-- call-site names. Expanded bindings competing with these are rejected by
-- rustc, so earlier expansion hazards can be discharged. Authored definitions
-- and macro_use prelude bindings remain subject to their independent checks.
-- Unknown attribute facts (NULL) always remain hazards.
--
-- The second result column is the #6140 named-import witness: exactly one
-- non-glob, unconditional, qualified `use` of ?3 is declared in the invocation
-- module's path scope. The first result column is textual safety alone, which
-- the reviewed census route composes with its own path-based supplier proof.
WITH RECURSIVE
invocation AS (
  SELECT expansion.context_occurrence_id AS context,
         expansion.invocation_start_byte AS start_byte
  FROM source_rust_item_macro_expansions AS expansion
  CROSS JOIN source_rust_macro_invocations AS occurrence
    ON occurrence.blob_id=expansion.blob_id
   AND occurrence.occurrence_id=expansion.invocation_occurrence_id
  WHERE expansion.blob_id=?1 AND expansion.invocation_occurrence_id=?2
    AND occurrence.provenance=0
),
placements AS (
  SELECT mount.mount_ordinal, member.summary_id, member.member_ordinal, member.rel_path,
         attribute.placement, attribute.source_kind
  FROM temp.selected_resolution_mounts AS mount
  CROSS JOIN main.resolution_unit_summary_members AS member
    INDEXED BY resolution_unit_summary_members_path
    ON member.rel_path=mount.persisted_relative_path
  CROSS JOIN temp.selected_unit_member_blobs AS attachment
    ON attachment.summary_id=member.summary_id
   AND attachment.member_ordinal=member.member_ordinal
   AND attachment.blob_id=mount.blob_id
  CROSS JOIN selected_rust_unit_summaries AS unit
    ON unit.summary_id=member.summary_id
  LEFT JOIN main.rust_resolution_unit_summary_placement_attributes_surface AS attribute
    ON attribute.summary_id=member.summary_id
   AND attribute.member_ordinal=member.member_ordinal
   AND attribute.placement IN ('root','mod_declaration','path_attribute','include')
  WHERE mount.mount_ordinal=?4 AND mount.blob_id=?1
),
host_occurrences AS (
  SELECT placements.summary_id, placements.member_ordinal, occurrence.placement_ordinal,
         occurrence.walk_ordinal, row.placement AS walk_placement,
         row.activation AS walk_activation, row.depth_capped, row.mount_start, row.attachment
  FROM placements
  CROSS JOIN main.rust_resolution_unit_summary_walk_occurrences AS occurrence
    ON occurrence.summary_id=placements.summary_id
   AND occurrence.rel_path=placements.rel_path
   AND occurrence.path_role='declared'
  CROSS JOIN main.rust_resolution_unit_summary_walk_rows AS row
    ON row.summary_id=occurrence.summary_id AND row.walk_ordinal=occurrence.walk_ordinal
   AND row.placement IN ('root','mod_declaration','path_attribute')
  CROSS JOIN invocation
),
-- One row per file whose textual prefix bounds the invocation: the invocation
-- itself, then every declaring file reached through a mount edge. The anchor
-- is the invocation byte in the host file and the child `mod` item's byte in
-- each ancestor file.
mount_steps(summary_id, member_ordinal, chain_occurrence, occurrence_id, step, file_path,
            blob_id, anchor_context, anchor_byte, depth) AS (
  SELECT host.summary_id, host.member_ordinal, host.placement_ordinal,
         host.placement_ordinal, 0,
         placements.rel_path, ?1, invocation.context, invocation.start_byte, 0
  FROM host_occurrences AS host
  CROSS JOIN placements
    ON placements.summary_id=host.summary_id
   AND placements.member_ordinal=host.member_ordinal
  CROSS JOIN invocation
  UNION ALL
  SELECT prior.summary_id, prior.member_ordinal, prior.chain_occurrence,
         parent.placement_ordinal, prior.step+1,
         child.declaring_path, declaring.blob_id, anchor.occurrence_id,
         child_row.mount_start, prior.depth+1
  FROM mount_steps AS prior
  CROSS JOIN main.rust_resolution_unit_summary_walk_occurrences AS child
    ON child.summary_id=prior.summary_id AND child.placement_ordinal=prior.occurrence_id
  CROSS JOIN main.rust_resolution_unit_summary_walk_rows AS child_row
    ON child_row.summary_id=child.summary_id AND child_row.walk_ordinal=child.walk_ordinal
  CROSS JOIN main.rust_resolution_unit_summary_walk_occurrences AS parent
    ON parent.summary_id=prior.summary_id
   AND parent.placement_ordinal=child.parent_placement_ordinal
  CROSS JOIN temp.selected_resolution_mounts AS declaring
    ON declaring.storage_language='rust'
   AND declaring.persisted_relative_path=child.declaring_path
  CROSS JOIN main.blobs AS declaring_blob
    ON declaring_blob.id=declaring.blob_id
  CROSS JOIN source_rust_item_contexts AS anchor
    ON anchor.blob_id=declaring.blob_id
   AND anchor.start_byte<=child_row.mount_start
   AND child_row.mount_start<anchor.end_byte
   AND anchor.occurrence_id=(
     SELECT inner.occurrence_id
     FROM source_rust_item_contexts AS inner
     WHERE inner.blob_id=declaring.blob_id
       AND inner.start_byte<=child_row.mount_start
       AND child_row.mount_start<inner.end_byte
     ORDER BY inner.start_byte DESC, inner.end_byte ASC
     LIMIT 1)
  WHERE child.parent_placement_ordinal IS NOT NULL
    AND prior.depth<256
    AND declaring_blob.blob_oid=child_row.mount_oid
),
context_chain(summary_id, member_ordinal, occurrence_id, step, blob_id, anchor_byte,
              context_occurrence_id, parent_occurrence_id, context_kind, provenance,
              expanding_attribute_starts, depth) AS (
  SELECT step.summary_id, step.member_ordinal, step.chain_occurrence, step.step, step.blob_id,
         step.anchor_byte, context.occurrence_id, context.parent_occurrence_id,
         context.context_kind, context.provenance, context.expanding_attribute_starts, 0
  FROM mount_steps AS step
  CROSS JOIN source_rust_item_contexts AS context
    ON context.blob_id=step.blob_id AND context.occurrence_id=step.anchor_context
  UNION ALL
  SELECT chain.summary_id, chain.member_ordinal, chain.occurrence_id, chain.step,
         chain.blob_id, chain.anchor_byte, context.occurrence_id,
         context.parent_occurrence_id, context.context_kind, context.provenance,
         context.expanding_attribute_starts, chain.depth+1
  FROM context_chain AS chain
  CROSS JOIN source_rust_item_contexts AS context
    ON context.blob_id=chain.blob_id
   AND context.occurrence_id=chain.parent_occurrence_id
  WHERE chain.depth<256
),
hazard_contexts AS (
  SELECT DISTINCT blob_id, context_occurrence_id AS occurrence_id, expanding_attribute_starts
  FROM context_chain
),
