-- The impls whose members would be children of the asked declaration, from the
-- selected summaries (see rust_impl_children.sql). Shared by the children
-- statement and its owner statement, so both see the same contributing impls.
impls AS (
 SELECT subject.summary_id, subject.member_ordinal AS impl_member_ordinal,
        subject.impl_declaration_surface_ordinal, subject.owner_module_path AS impl_owner_module_path
 FROM subjects
 CROSS JOIN rust_resolution_unit_summary_trait_endpoints_surface AS subject
   INDEXED BY rust_resolution_unit_summary_trait_endpoints_surface_target
   ON subject.target_unit_key=subjects.unit_key
  AND subject.target_module_path=subjects.module_path
  AND subject.target_identity_id=subjects.identity_id
  AND subject.endpoint_role='subject' AND subject.endpoint_state='resolved'
 WHERE (SELECT COALESCE(sum(same_name.occurrences),0) FROM rust_resolution_unit_summary_exports_surface AS same_name
        INDEXED BY rust_summary_decl_export_surface_endpoint
        WHERE same_name.summary_id=subjects.summary_id
          AND same_name.module_path=subjects.module_path
          AND same_name.namespace='type' AND same_name.name=subjects.name
          AND same_name.origin='declaration')=1
 UNION ALL
 SELECT inherent.summary_id, inherent.impl_member_ordinal, inherent.impl_declaration_surface_ordinal,
        NULL AS impl_owner_module_path
 FROM subjects
 CROSS JOIN rust_resolution_unit_summary_inherent_impls_surface AS inherent
   INDEXED BY rust_summary_inherent_surface_local_subject
   ON inherent.summary_id=subjects.summary_id
  AND inherent.subject_member_ordinal=subjects.member_ordinal
  AND inherent.subject_site_surface_ordinal=subjects.source_site
  AND inherent.subject_form='local_site'
 WHERE (SELECT count(DISTINCT other.module_path) FROM rust_resolution_unit_summary_exports_surface AS other
        INDEXED BY rust_resolution_unit_summary_exports_surface_declaration
        WHERE other.summary_id=subjects.summary_id
          AND other.declaration_member_ordinal=subjects.member_ordinal
          AND other.declaration_site_surface_ordinal=subjects.source_site
          AND other.namespace='type' AND other.origin='declaration')=1
 UNION ALL
 SELECT inherent.summary_id, inherent.impl_member_ordinal, inherent.impl_declaration_surface_ordinal,
        NULL AS impl_owner_module_path
 FROM subjects
 CROSS JOIN rust_resolution_unit_summary_inherent_impls_surface AS inherent
   INDEXED BY rust_summary_inherent_surface_subject
   ON inherent.subject_unit_key=subjects.unit_key
  AND inherent.subject_module_path=subjects.module_path
  AND inherent.subject_kind='declaration' AND inherent.subject_namespace='type'
  AND inherent.subject_name=subjects.name AND inherent.subject_origin='declaration'
  AND inherent.subject_form='foreign'
 WHERE (SELECT COALESCE(sum(same_name.occurrences),0) FROM rust_resolution_unit_summary_exports_surface AS same_name
        INDEXED BY rust_summary_decl_export_surface_endpoint
        WHERE same_name.summary_id=subjects.summary_id
          AND same_name.module_path=subjects.module_path
          AND same_name.namespace='type' AND same_name.name=subjects.name
          AND same_name.origin='declaration')=1
)
