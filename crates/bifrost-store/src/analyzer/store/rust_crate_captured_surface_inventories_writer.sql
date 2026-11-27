WITH {captured}
-- A reachable open inventory cannot prove an empty complete surface, even
-- when its presently known bindings are empty. Read only the reached module.
INSERT INTO cr_surface_facts
SELECT * FROM (
SELECT 'public_module_inventory_unavailable', frontier.crate_key, frontier.module_path,
       '', '', X'', ''
FROM cr_surface_frontier AS frontier
WHERE frontier.crate_key = (SELECT crate_key FROM cr_identity)
  AND EXISTS (SELECT 1 FROM cr_gaps AS gap
               WHERE gap.gap_kind = 'open_export_inventory'
                 AND gap.subject = frontier.module_path)
UNION ALL
SELECT 'public_module_inventory_unavailable', frontier.crate_key, frontier.module_path,
       '', '', X'', ''
FROM captured_foreign AS gap
CROSS JOIN cr_surface_frontier AS frontier ON gap.crate_key=frontier.crate_key
 AND gap.lookup_path=frontier.module_path
) WHERE true ON CONFLICT DO NOTHING;
