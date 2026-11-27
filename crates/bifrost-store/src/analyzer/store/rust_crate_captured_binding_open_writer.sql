WITH {captured}
INSERT INTO cr_binding_captured_openness
 SELECT DISTINCT owner.owner,gap.subject_level,gap.namespace
 FROM cr_binding_owners owner CROSS JOIN captured_foreign gap
 ON gap.crate_key=owner.crate_key AND gap.lookup_path=owner.module_path
 WHERE NOT EXISTS(SELECT 1 FROM cr_binding_captured_openness existing
  WHERE existing.owner=owner.owner AND existing.subject_level IS gap.subject_level
   AND existing.namespace IS gap.namespace);
