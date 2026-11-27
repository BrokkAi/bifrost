WITH counted AS MATERIALIZED ({rankless})
SELECT ordinal,NOT unpublished,CASE WHEN unpublished THEN NULL ELSE json_array(declaration_count) END,
 json_array(declaration_count) FROM counted ORDER BY ordinal;
