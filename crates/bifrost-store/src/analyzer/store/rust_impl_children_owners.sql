-- The units that name the asked declaration (role 1), the units whose impls
-- would contribute its children (role 0), and a marker row (role 2) when the
-- asked owner is a module-level nominal type declaration (struct/enum/union/
-- trait/type-alias, excluding associated types and block-local items) missing
-- from subjects so an unpublished or unexported nominal type is withheld
-- fail-closed as incomplete, while non-nominal impl containers and associated
-- types emit no rows and return empty and complete. Same subject parameters as
-- rust_impl_children.sql (?1..?9).
WITH {subjects}, {impls}
SELECT selected.summary_id, selected.unit_key, summary.summary_digest, 1 AS role
FROM subjects
CROSS JOIN selected_rust_unit_summaries AS selected ON selected.summary_id=subjects.summary_id
CROSS JOIN resolution_unit_summaries AS summary ON summary.summary_id=selected.summary_id
UNION
SELECT impl_unit.summary_id, impl_unit.unit_key, summary.summary_digest, 0 AS role
FROM impls
CROSS JOIN selected_rust_unit_summaries AS impl_unit ON impl_unit.summary_id=impls.summary_id
CROSS JOIN resolution_unit_summaries AS summary ON summary.summary_id=impl_unit.summary_id
UNION
SELECT NULL, NULL, NULL, 2 AS role
FROM blobs AS asked
CROSS JOIN code_units AS owner ON owner.blob_id=asked.id
CROSS JOIN source_declaration_units AS source
  ON source.blob_id=owner.blob_id AND source.unit_key=owner.unit_key
CROSS JOIN source_declarations AS decl
  ON decl.blob_id=source.blob_id AND decl.declaration_id=source.declaration_id
  AND decl.lexical_kind IS NULL
CROSS JOIN source_rust_declaration_properties AS property
  ON property.blob_id=source.blob_id AND property.declaration_id=source.declaration_id
  AND property.declaration_kind IN (0, 1, 2, 3, 13)
  AND COALESCE(property.has_impl_or_trait_ancestor, 0)=0
CROSS JOIN source_native_declaration_bridges AS bridge
  INDEXED BY source_native_declaration_bridges_declaration
  ON bridge.blob_id=source.blob_id AND bridge.declaration_id=source.declaration_id
WHERE asked.blob_oid=?1 AND asked.lang='rust'
  AND owner.kind=?3 AND owner.signature IS ?4 AND owner.synthetic=?5
  AND owner.fq_anchor_kind IS ?6 AND owner.fq_anchor_pop IS ?7
  AND owner.fq_package_tail_segments=?8 AND owner.exact_fqn_tail=?9
  AND NOT EXISTS(SELECT 1 FROM subjects)
