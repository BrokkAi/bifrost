CREATE TABLE workspace_unavailable_configuration_inputs(
  workspace_id TEXT    NOT NULL,
  lang         TEXT    NOT NULL,
  generation   INTEGER NOT NULL,
  rel_path     TEXT    NOT NULL CHECK(length(rel_path) > 0),
  cause        TEXT    NOT NULL,
  valid_from   INTEGER NOT NULL CHECK(valid_from > 0),
  valid_until  INTEGER CHECK(valid_until IS NULL OR valid_until > valid_from),
  PRIMARY KEY(workspace_id, lang, generation, rel_path, valid_from),
  FOREIGN KEY(workspace_id, lang, generation, valid_from)
    REFERENCES workspace_revisions(workspace_id, lang, generation, revision)
      ON DELETE CASCADE
) WITHOUT ROWID, STRICT;

CREATE UNIQUE INDEX idx_workspace_unavailable_config_open
  ON workspace_unavailable_configuration_inputs(workspace_id, lang, generation, rel_path)
  WHERE valid_until IS NULL;

CREATE INDEX workspace_unavailable_configuration_inputs_gc_revision_anchor
  ON workspace_unavailable_configuration_inputs(+workspace_id, lang, generation, valid_from)
  WHERE +workspace_id IS NOT NULL;
