-- BREAKING #13639: fence readers that cannot preserve AST-to-point aliases.
-- Source/evidence/point IDs are scoped by their owning lowered-IR publication.

CREATE TABLE semantic_ir_program_point_sources(
  blob_id   INTEGER NOT NULL,
  procedure INTEGER NOT NULL,
  ordinal   INTEGER NOT NULL,
  source    INTEGER NOT NULL,
  evidence  INTEGER NOT NULL,
  point     INTEGER NOT NULL,
  PRIMARY KEY(blob_id, procedure, ordinal),
  FOREIGN KEY(blob_id) REFERENCES semantic_ir_publications(blob_id) ON DELETE CASCADE
) WITHOUT ROWID, STRICT;

CREATE TABLE candidate_macro_semantic_ir_program_point_sources(
  blob_id   INTEGER NOT NULL,
  procedure INTEGER NOT NULL,
  ordinal   INTEGER NOT NULL,
  source    INTEGER NOT NULL,
  evidence  INTEGER NOT NULL,
  point     INTEGER NOT NULL,
  PRIMARY KEY(blob_id, procedure, ordinal),
  FOREIGN KEY(blob_id) REFERENCES semantic_ir_publications(blob_id) ON DELETE CASCADE
) WITHOUT ROWID, STRICT;
