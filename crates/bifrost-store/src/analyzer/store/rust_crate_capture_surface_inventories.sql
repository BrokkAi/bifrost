-- Drive gaps from the selected summary so the subject index cannot scan other summaries.
WITH evaluated AS MATERIALIZED (
 SELECT k.ordinal,EXISTS(SELECT 1 FROM cr_foreign_summary s CROSS JOIN rust_resolution_unit_summary_gaps g WHERE s.crate_key=k.crate_key AND g.summary_id=s.summary_id AND g.subject=k.path AND g.gap_kind='open_export_inventory') AS present FROM cr_capture_keys k
)
SELECT ordinal,present,json_array(present),json_array() FROM evaluated ORDER BY ordinal;
