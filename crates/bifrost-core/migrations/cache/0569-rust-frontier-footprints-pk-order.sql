-- COMPATIBLE (#15546): O(1) additive replacement for rust_frontier_footprints
-- aligning the WITHOUT ROWID PK to (reader_id, family, module_any, module_path,
-- name_any, name) with zero secondary indexes and dropping unused ordinal.
-- Legacy rust_frontier_footprints + rust_frontier_footprints_reader_family stay
-- untouched at startup (no table rebuild, row copy, or DROP under secure_delete=ON);
-- legacy v3 frontiers miss fail-closed via producer_identity() and legacy
-- footprint leaf rows drain in bounded cache_gc_reclaim batches (retaining
-- live-owner v3 metadata headers until replacement or expiry).
CREATE TABLE rust_frontier_footprints_v2 (
    reader_id INTEGER NOT NULL REFERENCES rust_frontier_readers(reader_id) ON DELETE CASCADE,
    family TEXT NOT NULL CHECK(family IN ('exports','crate_name','containers','reexports','globs','macros','gaps','blockers','bindings','sources')),
    module_any INTEGER NOT NULL CHECK(module_any IN (0,1)),
    module_path TEXT NOT NULL,
    name_any INTEGER NOT NULL CHECK(name_any IN (0,1)),
    name TEXT NOT NULL,
    CHECK(module_any=0 OR module_path=''),
    CHECK(name_any=0 OR name=''),
    PRIMARY KEY(reader_id,family,module_any,module_path,name_any,name)
) STRICT, WITHOUT ROWID;
