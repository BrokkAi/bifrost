-- Compatible additive proof storage. No evidence can be backfilled from old products.
-- Readers select a scoped consumer's exact topology/content key; providers are
-- immutable capture identities and deliberately have no foreign publication FK.
CREATE TABLE rust_content_frontiers (
    frontier_id INTEGER PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    consumer_unit BLOB NOT NULL CHECK(length(consumer_unit)=32),
    topology_id INTEGER NOT NULL REFERENCES rust_crate_topologies(topology_id) ON DELETE CASCADE,
    summary_id INTEGER REFERENCES resolution_unit_summaries(summary_id) ON DELETE CASCADE,
    raw_input BLOB NOT NULL CHECK(length(raw_input)=32),
    content_key BLOB NOT NULL CHECK(length(content_key)=32),
    derivation_identity BLOB NOT NULL CHECK(length(derivation_identity)=32),
    captured_identities_digest BLOB NOT NULL CHECK(length(captured_identities_digest)=32),
    publication_context BLOB CHECK(publication_context IS NULL OR length(publication_context)=32),
    provider_count INTEGER NOT NULL CHECK(provider_count>=0),
    reader_count INTEGER NOT NULL CHECK(reader_count>=0),
    key_count INTEGER NOT NULL CHECK(key_count>=0),
    footprint_count INTEGER NOT NULL CHECK(footprint_count>=0),
    CHECK((summary_id IS NULL)=(publication_context IS NULL)),
    UNIQUE(workspace_id,generation,consumer_unit,content_key)
) STRICT;
-- Parent deletion and exact proof acquisition.
CREATE INDEX rust_content_frontiers_topology ON rust_content_frontiers(topology_id);
CREATE INDEX rust_content_frontiers_summary ON rust_content_frontiers(summary_id);
CREATE TABLE rust_frontier_providers (
    provider_id INTEGER PRIMARY KEY,
    frontier_id INTEGER NOT NULL REFERENCES rust_content_frontiers(frontier_id) ON DELETE CASCADE,
    provider_unit BLOB NOT NULL CHECK(length(provider_unit)=32),
    captured_publication_digest BLOB CHECK(captured_publication_digest IS NULL OR length(captured_publication_digest)=32),
    availability TEXT NOT NULL CHECK(availability IN ('present','absent','unavailable')),
    read_kind TEXT NOT NULL CHECK(read_kind IN ('reexport_hop','module_hop','endpoint','absence','closure_bindings','trait_endpoint')),
    CHECK((availability='present')=(captured_publication_digest IS NOT NULL)),
    UNIQUE(frontier_id,provider_unit)
) STRICT;
CREATE TABLE rust_frontier_readers (
    reader_id INTEGER PRIMARY KEY,
    provider_id INTEGER NOT NULL REFERENCES rust_frontier_providers(provider_id) ON DELETE CASCADE,
    reader TEXT NOT NULL CHECK(reader IN (
        'rust_crate_insert_foreign',
        'rust_crate_containers_all',
        'rust_crate_foreign_reexport_steps',
        'rust_crate_foreign_glob_steps',
        'rust_crate_canonical_dependency_declarations',
        'rust_crate_dependency_exports',
        'rust_crate_macro_use_imports',
        'rust_crate_public_surface_lookup',
        'rust_binding_foreign',
        'rust_crate_public_surface_bindings',
        'rust_crate_public_surface_globs',
        'rust_crate_public_surface_inventories',
        'rust_binding_foreign_macro',
        'rust_binding_foreign_root',
        'rust_binding_unproven',
        'rust_crate_public_surface_aliases',
        'rust_crate_public_surface_lookup_aliases',
        'rust_binding_foreign_open',
        'rust_binding_authority_blockers',
        'rust_binding_authority_explicit_names',
        'rust_binding_authority_alternatives',
        'rust_binding_foreign_conflict',
        'rust_binding_uncertain',
        'rust_binding_ambiguity',
        'rust_binding_pending',
        'rust_binding_gap_names',
        'rust_crate_impl_declaration_groups',
        'rust_crate_impl_source_groups')),
    expected_digest BLOB NOT NULL CHECK(length(expected_digest)=32),
    key_count INTEGER NOT NULL CHECK(key_count>0),
    footprint_complete INTEGER NOT NULL CHECK(footprint_complete IN (0,1)),
    -- One whole-reader JSONB array: each element is
    -- [key_kind, canonical_digest_hex, field...], the key's fields in declaration
    -- order; key_kind fixes their count and types.
    keys BLOB NOT NULL CHECK(json_valid(keys,8)),
    UNIQUE(provider_id,reader)
) STRICT;
-- Footprint disjointness can be checked without loading reader keys.
-- Ordinal groups one footprint's families. Explicit wildcard bits distinguish
-- wildcard from the exact empty string; wildcard payloads are always empty.
CREATE TABLE rust_frontier_footprints (
    reader_id INTEGER NOT NULL REFERENCES rust_frontier_readers(reader_id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL CHECK(ordinal>=0),
    family TEXT NOT NULL CHECK(family IN ('exports','crate_name','containers','reexports','globs','macros','gaps','blockers','bindings','sources')),
    module_any INTEGER NOT NULL CHECK(module_any IN (0,1)),
    module_path TEXT NOT NULL,
    name_any INTEGER NOT NULL CHECK(name_any IN (0,1)),
    name TEXT NOT NULL,
    CHECK(module_any=0 OR module_path=''),
    CHECK(name_any=0 OR name=''),
    PRIMARY KEY(reader_id,ordinal,family)
) STRICT, WITHOUT ROWID;

-- Reader-subset conflicts seek the declared family before wildcard filtering.
CREATE INDEX rust_frontier_footprints_reader_family ON rust_frontier_footprints(
    reader_id,family,module_any,module_path,name_any,name
);

-- COMPATIBLE: additive nullable column. Existing rows keep NULL, which reads
-- as NOT intact (unknown -> full derive, never 0). No data is deleted. Older
-- binaries never open this user_version (DatabaseTooFarAhead), so no old writer
-- can produce a row without the count. Go/Python summaries re-derive once on
-- upgrade; Rust summaries were already withdrawn by 0548.
ALTER TABLE resolution_unit_summaries ADD COLUMN consumed_count INTEGER
    CHECK(consumed_count IS NULL OR consumed_count>=0);
