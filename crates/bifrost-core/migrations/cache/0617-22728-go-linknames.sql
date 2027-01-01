CREATE TABLE source_go_linknames(
  blob_id INTEGER NOT NULL REFERENCES blobs(id) ON DELETE CASCADE,
  ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
  local_name TEXT NOT NULL CHECK(length(local_name) > 0),
  target TEXT CHECK(target IS NULL OR length(target) > 0),
  -- Symbol for an IDENT.IDENT tail, whole dotless target, or '' for complex symbols.
  target_name TEXT,
  CHECK((target IS NULL) = (target_name IS NULL)),
  PRIMARY KEY(blob_id, ordinal)
) STRICT, WITHOUT ROWID;
CREATE INDEX source_go_linknames_target_name ON source_go_linknames(target_name, blob_id);
CREATE INDEX source_go_linknames_local_name ON source_go_linknames(local_name, blob_id);

DROP VIEW source_go_fact_costs;
CREATE VIEW source_go_fact_costs AS
SELECT blob.id AS blob_id,
       1
       + (SELECT COUNT(*) FROM source_go_types WHERE blob_id = blob.id)
       + (SELECT COUNT(*) FROM source_go_type_names WHERE blob_id = blob.id)
       + (SELECT COUNT(*) FROM source_go_type_children WHERE blob_id = blob.id)
       + (SELECT COUNT(*) FROM source_go_type_declarations WHERE blob_id = blob.id)
       + (SELECT COUNT(*) FROM source_go_aliases WHERE blob_id = blob.id)
       + (SELECT COUNT(*) FROM source_go_fields WHERE blob_id = blob.id)
       + (SELECT COUNT(*) FROM source_go_callables WHERE blob_id = blob.id)
       + (SELECT COUNT(*) FROM source_go_callable_parameters WHERE blob_id = blob.id)
       + (SELECT COUNT(*) FROM source_go_embeddings WHERE blob_id = blob.id)
       + (SELECT COUNT(*) FROM source_go_linknames WHERE blob_id = blob.id) AS logical_rows,
       COALESCE((SELECT SUM(length(CAST(text AS BLOB))) FROM source_go_types WHERE blob_id = blob.id), 0)
       + COALESCE((SELECT SUM(length(CAST(name AS BLOB))) FROM source_go_type_names WHERE blob_id = blob.id), 0)
       + COALESCE((SELECT SUM(length(CAST(name AS BLOB))) FROM source_go_type_declarations WHERE blob_id = blob.id), 0)
       + COALESCE((SELECT SUM(length(CAST(name AS BLOB))) FROM source_go_aliases WHERE blob_id = blob.id), 0)
       + COALESCE((SELECT SUM(length(CAST(name AS BLOB)) + COALESCE(length(tag), 0)) FROM source_go_fields WHERE blob_id = blob.id), 0)
       + COALESCE((SELECT SUM(length(CAST(name AS BLOB))) FROM source_go_callables WHERE blob_id = blob.id), 0)
       + COALESCE((SELECT SUM(length(CAST(local_name AS BLOB)) + COALESCE(length(CAST(target AS BLOB)) + length(CAST(target_name AS BLOB)), 0))
                   FROM source_go_linknames WHERE blob_id = blob.id), 0) AS payload_bytes
FROM blobs AS blob;
