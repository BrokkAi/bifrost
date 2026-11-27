-- Older writers retire workspace revisions without knowing about bindings.
-- Both Cargo and detached bindings cascade with their opening revision.
CREATE TABLE rust_unit_manifest_bindings (
    binding_id INTEGER PRIMARY KEY,
    workspace_id TEXT NOT NULL CHECK(length(workspace_id) = 64),
    lang TEXT NOT NULL DEFAULT 'rust' CHECK(lang = 'rust'),
    generation INTEGER NOT NULL CHECK(generation >= 0),
    unit_key BLOB NOT NULL CHECK(length(unit_key) = 32),
    valid_from INTEGER NOT NULL CHECK(valid_from > 0),
    valid_until INTEGER CHECK(valid_until IS NULL OR valid_until >= valid_from),
    manifest_file_version_id INTEGER
        REFERENCES workspace_file_versions(file_version_id) ON DELETE CASCADE,
    FOREIGN KEY(workspace_id, lang, generation, valid_from)
        REFERENCES workspace_revisions(workspace_id, lang, generation, revision) ON DELETE CASCADE
) STRICT;

CREATE INDEX rust_unit_manifest_bindings_history
    ON rust_unit_manifest_bindings(workspace_id, generation, unit_key, valid_from, valid_until)
    WHERE valid_until IS NULL OR valid_until > valid_from;

CREATE UNIQUE INDEX rust_unit_manifest_bindings_open
    ON rust_unit_manifest_bindings(workspace_id, generation, unit_key)
    WHERE valid_until IS NULL;

CREATE INDEX rust_unit_manifest_bindings_manifest_version
    ON rust_unit_manifest_bindings(manifest_file_version_id);

CREATE INDEX rust_unit_manifest_bindings_opening_revision
    ON rust_unit_manifest_bindings(workspace_id, lang, generation, valid_from);

CREATE TABLE rust_unit_manifest_binding_receipts (
    workspace_id TEXT NOT NULL,
    lang TEXT NOT NULL CHECK(lang = 'rust'),
    generation INTEGER NOT NULL CHECK(generation >= 0),
    revision INTEGER NOT NULL CHECK(revision > 0),
    roster TEXT NOT NULL CHECK(roster IN ('cargo', 'detached')),
    derivation_identity BLOB NOT NULL CHECK(length(derivation_identity) = 32),
    PRIMARY KEY(workspace_id, lang, generation, revision, roster, derivation_identity),
    FOREIGN KEY(workspace_id, lang, generation, revision)
        REFERENCES workspace_revisions(workspace_id, lang, generation, revision) ON DELETE CASCADE
) WITHOUT ROWID, STRICT;
