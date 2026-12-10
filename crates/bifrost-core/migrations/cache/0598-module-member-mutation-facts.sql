-- The workspace fold needs event order, not source ranges or statement order.
CREATE TABLE module_member_mutation_facts(
  blob_id INTEGER NOT NULL REFERENCES blobs(id) ON DELETE CASCADE,
  dialect TEXT NOT NULL CHECK(dialect IN ('javascript', 'javascript-jsx', 'typescript', 'typescript-tsx')),
  producer_epoch TEXT NOT NULL,
  facts BLOB NOT NULL CHECK(json_valid(facts,8) AND json_type(facts)='object'),
  payload_bytes INTEGER NOT NULL CHECK(payload_bytes>=0),
  PRIMARY KEY(blob_id,dialect)
) STRICT;
