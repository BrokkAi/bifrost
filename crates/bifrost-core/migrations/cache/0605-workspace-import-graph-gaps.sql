ALTER TABLE workspace_import_sources ADD COLUMN incompleteness_jsonb BLOB
    CHECK(incompleteness_jsonb IS NULL OR (json_valid(incompleteness_jsonb, 8) AND json_type(incompleteness_jsonb) = 'array' AND json_array_length(incompleteness_jsonb) > 0));

CREATE INDEX idx_workspace_import_sources_incomplete
    ON workspace_import_sources(workspace_id, source_path)
    WHERE incompleteness_jsonb IS NOT NULL;
