-- CodeUnit -> source declaration -> native declaration site -> the selected
-- summary member/export bridge (the subjects CTE below), then the impls that name that
-- declaration as their subject, all read from the selected unit summaries:
--   trait impls   trait endpoint rows, subject resolved (independent of the trait endpoint), found by
--                 the subject's (unit key, module path, identity);
--   inherent impls whose subject is a member and site of the impl's own unit, found
--                 by (summary, subject member, subject site);
--   inherent impls whose subject is another unit's name form, found by that name
--                 form, and only when exactly one declaration export carries it.
-- A name form that several exports carry (cfg alternatives) or an endpoint the
-- summary left unresolved cannot attribute its impl to one declaration;
-- rust_impl_children_gaps.sql reports that, and this statement returns no child for it.
-- ?12 is the JSON array of impl summary ids admitted by Current with a
-- matching digest. The caller reports any withheld owner as incomplete.
WITH {subjects}, {impls}, members AS (
 SELECT DISTINCT impl_member.blob_id AS blob_id, impl_member.rel_path AS rel_path,
                 units.unit_key, impl_unit.unit_key AS impl_crate_key,
                 impls.impl_owner_module_path
 FROM impls
 CROSS JOIN resolution_unit_summary_members AS impl_member
   ON impl_member.summary_id=impls.summary_id
  AND impl_member.member_ordinal=impls.impl_member_ordinal
 CROSS JOIN selected_rust_unit_summaries AS impl_unit ON impl_unit.summary_id=impls.summary_id
 CROSS JOIN selected_workspace_file_versions AS file
   ON file.workspace_id=impl_unit.workspace_id AND file.lang=impl_unit.lang
  AND file.generation=impl_unit.generation AND file.rel_path=impl_member.rel_path
 -- Rust-only derived-from blob until #11183 M3 converts Rust child rows
 CROSS JOIN blobs AS impl_blob
   ON impl_blob.id=impl_member.blob_id AND impl_blob.blob_oid=file.blob_oid
  AND impl_blob.lang=file.lang AND impl_blob.generation=file.generation
 CROSS JOIN source_rust_item_body_children AS child
   ON child.blob_id=impl_member.blob_id
  AND child.owner_declaration_id=impls.impl_declaration_id
 CROSS JOIN source_declaration_units AS units
   ON units.blob_id=child.blob_id AND units.declaration_id=child.declaration_id
 WHERE impl_unit.summary_id IN (SELECT value FROM json_each(?12))
)
SELECT {projection}, members.rel_path,
       ranges.start_byte, ranges.end_byte, ranges.start_line, ranges.end_line,
       members.impl_crate_key, members.impl_owner_module_path
FROM members
CROSS JOIN code_units AS child
 ON child.blob_id=members.blob_id AND child.unit_key=members.unit_key
CROSS JOIN blobs AS keys ON keys.id=child.blob_id
CROSS JOIN blob_meta AS meta ON meta.blob_id=child.blob_id
LEFT JOIN unit_ranges AS ranges
 ON ranges.blob_id=child.blob_id AND ranges.unit_key=child.unit_key AND ranges.ordinal=0
WHERE {complete}
ORDER BY members.rel_path, ranges.start_byte, ranges.end_byte, child.unit_key,
         members.impl_crate_key, members.impl_owner_module_path
LIMIT ?13
