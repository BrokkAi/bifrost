CREATE TABLE source_structural_recovered_words(
  blob_id INTEGER NOT NULL,
  word    TEXT NOT NULL CHECK(word != ''),
  PRIMARY KEY(blob_id, word),
  FOREIGN KEY(blob_id)
    REFERENCES source_fact_manifests(blob_id) ON DELETE CASCADE
) WITHOUT ROWID, STRICT;

ALTER TABLE workspace_file_versions ADD COLUMN recovered_words_candidate INTEGER
  CHECK(recovered_words_candidate IS NULL OR recovered_words_candidate = 1);

CREATE INDEX idx_workspace_file_versions_recovered_words
  ON workspace_file_versions(workspace_id, lang, generation, valid_until, valid_from, blob_oid)
  WHERE input_kind = 'source' AND recovered_words_candidate = 1;
