//! One crate's monotone import binding relation. Endpoints are admitted before
//! inventories close; closure is needed only to conclude that a name is absent.
use super::*;
use crate::analyzer::semantic::CancellationToken;
use crate::analyzer::semantic::cfg_algorithms::{
    CfgAlgorithmBudget, CfgAlgorithmRequest, DenseUsizeGraph, strongly_connected_components,
};

pub(super) const SCHEMA_SQL: &str = "
CREATE TEMP TABLE IF NOT EXISTS cr_binding_owners(
 owner INTEGER PRIMARY KEY, crate_key BLOB NOT NULL, module_path TEXT NOT NULL,
 blob_id INTEGER NOT NULL, binder_scope INTEGER NOT NULL,
 parent_owner INTEGER, open INTEGER NOT NULL DEFAULT 0,
 UNIQUE(crate_key,module_path,blob_id,binder_scope));
-- Keep private lookup obligations in the graph while final writers publish
-- only ordinary owners. The full identity is distinct from the extern prelude.
CREATE TEMP VIEW IF NOT EXISTS cr_binding_publication_owners AS
 SELECT owner.* FROM cr_binding_owners owner CROSS JOIN cr_identity identity
 ON identity.crate_key=owner.crate_key
 WHERE NOT (owner.crate_key=identity.crate_key AND owner.module_path=''
 AND owner.blob_id=0 AND owner.binder_scope=-1);
CREATE TEMP TABLE IF NOT EXISTS cr_binding_imports(
 blob_id INTEGER NOT NULL, import_ordinal INTEGER NOT NULL, module_path TEXT NOT NULL,
 owner INTEGER NOT NULL, is_glob INTEGER NOT NULL, bound_name TEXT, imported_name TEXT,
 visibility TEXT NOT NULL, restricted_module_path TEXT, segments INTEGER NOT NULL,
 is_extern_crate INTEGER NOT NULL CHECK(is_extern_crate IN (0,1))
 CHECK(is_extern_crate=0 OR import_ordinal>=0),
 PRIMARY KEY(blob_id,import_ordinal,module_path)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS cr_binding_imports_owner
 ON cr_binding_imports(owner,bound_name,is_glob);
-- Fixed extern facts are revisited each pass. Their pinned reads must not
-- enumerate ordinary imports or generic root/impl requests when none exist.
CREATE INDEX IF NOT EXISTS cr_binding_imports_extern
 ON cr_binding_imports(imported_name,bound_name) WHERE is_extern_crate=1;
-- Absolute requests read the extern prelude in its own lookup context, so
-- module declarations cannot shadow it (Rust 2018 and later).
CREATE TEMP TABLE IF NOT EXISTS cr_binding_absolute_sources(
 blob_id INTEGER NOT NULL,import_ordinal INTEGER NOT NULL,module_path TEXT NOT NULL,
 PRIMARY KEY(blob_id,import_ordinal,module_path)) WITHOUT ROWID;
-- Historical decoded demands live only for this binding attempt. Module
-- keys replace current name demands, while this relation keeps both histories.
CREATE TEMP TABLE IF NOT EXISTS cr_binding_capture_demands(
 crate_key BLOB NOT NULL,kind TEXT NOT NULL CHECK(kind IN ('module','name')),
 module_path TEXT NOT NULL,namespace TEXT NOT NULL,name TEXT NOT NULL,
 PRIMARY KEY(crate_key,kind,module_path,namespace,name)) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_names(
 owner INTEGER NOT NULL, namespace TEXT NOT NULL, name TEXT NOT NULL,
 PRIMARY KEY(owner,namespace,name)) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_targets(
 owner INTEGER NOT NULL, namespace TEXT NOT NULL, name TEXT NOT NULL,
 target_crate_key BLOB NOT NULL, target_module_path TEXT NOT NULL, target_name TEXT NOT NULL,
 declaration_blob_id INTEGER, declaration_site INTEGER,
 origin TEXT NOT NULL, visibility TEXT NOT NULL, restricted_module_path TEXT,
 PRIMARY KEY(owner,namespace,name,target_crate_key,target_module_path,target_name)) WITHOUT ROWID;
-- Symbolic foreign facts are separate from own source witnesses. Foreign
-- targets have NULL locations even in the transient derivation worklist.
CREATE TEMP TABLE IF NOT EXISTS cr_foreign_binding_symbols(
 crate_key BLOB NOT NULL,module_path TEXT NOT NULL,namespace TEXT NOT NULL,name TEXT NOT NULL,
 origin TEXT NOT NULL,visibility TEXT NOT NULL,restricted_module_path TEXT,
 target_crate_key BLOB NOT NULL,target_module_path TEXT NOT NULL,target_name TEXT NOT NULL,
 declaration_kind TEXT NOT NULL,occurrences INTEGER NOT NULL,
 PRIMARY KEY(crate_key,module_path,namespace,name,target_crate_key,target_module_path,target_name,declaration_kind)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS cr_foreign_binding_symbols_target
 ON cr_foreign_binding_symbols(target_crate_key,target_module_path,namespace,target_name,declaration_kind);
-- Keep canonical lookups as indexed scalar reads. The per-class maxima avoid
-- counting a second exposing alias as a second defining declaration.
CREATE TEMP TABLE IF NOT EXISTS cr_foreign_binding_endpoints(
 target_crate_key BLOB NOT NULL,target_module_path TEXT NOT NULL,namespace TEXT NOT NULL,target_name TEXT NOT NULL,
 occurrences INTEGER NOT NULL,declaration_kind TEXT NOT NULL,
 PRIMARY KEY(target_crate_key,target_module_path,namespace,target_name)) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS cr_foreign_binding_classes(
 target_crate_key BLOB NOT NULL,target_module_path TEXT NOT NULL,namespace TEXT NOT NULL,target_name TEXT NOT NULL,
 declaration_kind TEXT NOT NULL,occurrences INTEGER NOT NULL,
 PRIMARY KEY(target_crate_key,target_module_path,namespace,target_name,declaration_kind)) WITHOUT ROWID;
CREATE TEMP TRIGGER IF NOT EXISTS cr_foreign_binding_symbols_insert AFTER INSERT ON cr_foreign_binding_symbols BEGIN
 INSERT INTO cr_foreign_binding_endpoints VALUES(NEW.target_crate_key,NEW.target_module_path,NEW.namespace,NEW.target_name,0,'unknown')
 ON CONFLICT DO NOTHING;
 UPDATE cr_foreign_binding_endpoints SET
 occurrences=occurrences+max(0,NEW.occurrences-COALESCE((SELECT counts.occurrences FROM cr_foreign_binding_classes counts
 WHERE counts.target_crate_key=NEW.target_crate_key AND counts.target_module_path=NEW.target_module_path
 AND counts.namespace=NEW.namespace AND counts.target_name=NEW.target_name AND counts.declaration_kind=NEW.declaration_kind),0)),
 declaration_kind=CASE WHEN EXISTS(SELECT 1 FROM cr_foreign_binding_classes counts
 WHERE counts.target_crate_key=NEW.target_crate_key AND counts.target_module_path=NEW.target_module_path
 AND counts.namespace=NEW.namespace AND counts.target_name=NEW.target_name AND counts.declaration_kind<>NEW.declaration_kind)
 THEN 'unknown' ELSE NEW.declaration_kind END
 WHERE target_crate_key=NEW.target_crate_key AND target_module_path=NEW.target_module_path
 AND namespace=NEW.namespace AND target_name=NEW.target_name;
 INSERT INTO cr_foreign_binding_classes VALUES(NEW.target_crate_key,NEW.target_module_path,NEW.namespace,NEW.target_name,NEW.declaration_kind,NEW.occurrences)
 ON CONFLICT DO UPDATE SET occurrences=max(occurrences,excluded.occurrences);
 INSERT INTO cr_binding_targets
 SELECT owner.owner,NEW.namespace,NEW.name,NEW.target_crate_key,NEW.target_module_path,NEW.target_name,
 NULL,NULL,NEW.origin,NEW.visibility,NEW.restricted_module_path
 FROM cr_binding_owners owner WHERE owner.crate_key=NEW.crate_key AND owner.module_path=NEW.module_path
 AND owner.blob_id=0 AND owner.binder_scope=0
 ON CONFLICT DO NOTHING;
END;
CREATE INDEX IF NOT EXISTS cr_binding_targets_name ON cr_binding_targets(owner,name,namespace);
-- Uncertain endpoints remain in the canonical relation and in published
-- evidence. They are never projected as exact exports or import bindings.
CREATE TEMP TABLE IF NOT EXISTS cr_binding_uncertain(
 node INTEGER NOT NULL,target_crate_key BLOB NOT NULL,target_module_path TEXT NOT NULL,target_name TEXT NOT NULL,
 PRIMARY KEY(node,target_crate_key,target_module_path,target_name)) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_certain(
 node INTEGER NOT NULL,target_crate_key BLOB NOT NULL,target_module_path TEXT NOT NULL,target_name TEXT NOT NULL,
 PRIMARY KEY(node,target_crate_key,target_module_path,target_name)) WITHOUT ROWID;
-- An import whose path crosses a module name that resolves to more than one
-- module, or crosses a binding that is itself unproven, proves nothing (rustc
-- E0659). UNPROVEN_PATHS_SQL lists those imports.
-- For a named import, and for a binding that depends on one, the whole node is
-- unproven (UNPROVEN_SQL.as_str()). A glob import expands to names the importing module
-- cannot know, so its endpoints are unproven one by one
-- (UNPROVEN_GLOB_ENDPOINTS_SQL). Unproven endpoints keep their place in the
-- canonical relation but are never projected as exact exports or bindings.
CREATE TEMP TABLE IF NOT EXISTS cr_binding_unproven_paths(
 blob_id INTEGER NOT NULL,import_ordinal INTEGER NOT NULL,module_path TEXT NOT NULL,
 PRIMARY KEY(blob_id,import_ordinal,module_path)) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_unproven(node INTEGER PRIMARY KEY);
CREATE TEMP TABLE IF NOT EXISTS cr_binding_unproven_endpoints(
 node INTEGER NOT NULL,target_crate_key BLOB NOT NULL,target_module_path TEXT NOT NULL,target_name TEXT NOT NULL,
 PRIMARY KEY(node,target_crate_key,target_module_path,target_name)) WITHOUT ROWID;
CREATE TEMP VIEW IF NOT EXISTS cr_binding_unproven_imports AS
 SELECT DISTINCT source.blob_id,source.import_ordinal,source.module_path
 FROM cr_binding_imports source
 CROSS JOIN cr_binding_destinations destination ON destination.blob_id=source.blob_id
 AND destination.import_ordinal=source.import_ordinal AND destination.module_path=source.module_path
 CROSS JOIN cr_binding_nodes node INDEXED BY cr_binding_nodes_owner_name
   ON node.owner=destination.owner AND node.name=source.bound_name
 WHERE source.is_glob=0 AND (EXISTS(SELECT 1 FROM cr_binding_unproven unproven WHERE unproven.node=node.node)
 OR EXISTS(SELECT 1 FROM cr_binding_unproven_endpoints bad WHERE bad.node=node.node));
CREATE TEMP VIEW IF NOT EXISTS cr_binding_exact_targets AS
 SELECT target.* FROM cr_binding_targets target CROSS JOIN cr_binding_nodes node
 ON node.owner=target.owner AND node.namespace=target.namespace AND node.name=target.name
 CROSS JOIN cr_binding_certain proof ON proof.node=node.node
 AND proof.target_crate_key=target.target_crate_key
 AND proof.target_module_path=target.target_module_path AND proof.target_name=target.target_name
 WHERE NOT EXISTS(SELECT 1 FROM cr_binding_unproven unproven WHERE unproven.node=node.node)
 AND NOT EXISTS(SELECT 1 FROM cr_binding_unproven_endpoints bad WHERE bad.node=node.node
 AND bad.target_crate_key=target.target_crate_key AND bad.target_module_path=target.target_module_path
 AND bad.target_name=target.target_name);

CREATE TEMP VIEW IF NOT EXISTS cr_binding_exact_declarations AS
 SELECT target.* FROM cr_binding_exact_targets target
 WHERE target.declaration_blob_id<>0 OR EXISTS(
 SELECT 1 FROM cr_foreign_binding_endpoints symbol
 WHERE symbol.target_crate_key=target.target_crate_key
 AND symbol.target_module_path=target.target_module_path
 AND symbol.namespace=target.namespace AND symbol.target_name=target.target_name);
CREATE TEMP TABLE IF NOT EXISTS cr_binding_delta AS SELECT * FROM cr_binding_targets WHERE 0;
CREATE UNIQUE INDEX IF NOT EXISTS cr_binding_delta_key ON cr_binding_delta(owner,namespace,name,target_crate_key,target_module_path,target_name);
CREATE TEMP TABLE IF NOT EXISTS cr_binding_delta_next AS SELECT * FROM cr_binding_targets WHERE 0;
CREATE UNIQUE INDEX IF NOT EXISTS cr_binding_delta_next_key ON cr_binding_delta_next(owner,namespace,name,target_crate_key,target_module_path,target_name);
CREATE TEMP TRIGGER IF NOT EXISTS cr_binding_delta_insert AFTER INSERT ON cr_binding_targets BEGIN
 INSERT INTO cr_binding_delta_next VALUES(NEW.owner,NEW.namespace,NEW.name,
 NEW.target_crate_key,NEW.target_module_path,NEW.target_name,NEW.declaration_blob_id,NEW.declaration_site,
 NEW.origin,NEW.visibility,NEW.restricted_module_path) ON CONFLICT(owner,namespace,name,target_crate_key,target_module_path,target_name)
 DO UPDATE SET declaration_blob_id=excluded.declaration_blob_id,declaration_site=excluded.declaration_site,
 origin=excluded.origin,visibility=excluded.visibility,restricted_module_path=excluded.restricted_module_path;
END;
CREATE TEMP TRIGGER IF NOT EXISTS cr_binding_delta_update AFTER UPDATE ON cr_binding_targets BEGIN
 INSERT INTO cr_binding_delta_next VALUES(NEW.owner,NEW.namespace,NEW.name,
 NEW.target_crate_key,NEW.target_module_path,NEW.target_name,NEW.declaration_blob_id,NEW.declaration_site,
 NEW.origin,NEW.visibility,NEW.restricted_module_path) ON CONFLICT(owner,namespace,name,target_crate_key,target_module_path,target_name)
 DO UPDATE SET declaration_blob_id=excluded.declaration_blob_id,declaration_site=excluded.declaration_site,
 origin=excluded.origin,visibility=excluded.visibility,restricted_module_path=excluded.restricted_module_path;
END;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_complete(
 owner INTEGER NOT NULL, namespace TEXT NOT NULL, name TEXT NOT NULL,
 PRIMARY KEY(owner,namespace,name)) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_paths(
 blob_id INTEGER NOT NULL, import_ordinal INTEGER NOT NULL, module_path TEXT NOT NULL,
 position INTEGER NOT NULL, owner INTEGER NOT NULL,
 PRIMARY KEY(blob_id,import_ordinal,module_path,position,owner)) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_path_complete(
 blob_id INTEGER NOT NULL, import_ordinal INTEGER NOT NULL, module_path TEXT NOT NULL,
 position INTEGER NOT NULL,
 PRIMARY KEY(blob_id,import_ordinal,module_path,position)) WITHOUT ROWID;
-- Completion queues contain proof keys, not endpoint deltas. A target can
-- close long after the path that first requested its name was discovered.
CREATE TEMP TABLE IF NOT EXISTS cr_binding_path_dirty(
 blob_id INTEGER NOT NULL,import_ordinal INTEGER NOT NULL,module_path TEXT NOT NULL,position INTEGER NOT NULL,
 PRIMARY KEY(blob_id,import_ordinal,module_path,position)) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_path_work(
 blob_id INTEGER NOT NULL,import_ordinal INTEGER NOT NULL,module_path TEXT NOT NULL,position INTEGER NOT NULL,
 PRIMARY KEY(blob_id,import_ordinal,module_path,position)) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_import_dirty(
 blob_id INTEGER NOT NULL,import_ordinal INTEGER NOT NULL,module_path TEXT NOT NULL,
 PRIMARY KEY(blob_id,import_ordinal,module_path)) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_import_work(
 blob_id INTEGER NOT NULL,import_ordinal INTEGER NOT NULL,module_path TEXT NOT NULL,
 PRIMARY KEY(blob_id,import_ordinal,module_path)) WITHOUT ROWID;
CREATE TEMP TRIGGER IF NOT EXISTS cr_binding_prefix_completed AFTER INSERT ON cr_binding_path_complete BEGIN
 INSERT OR IGNORE INTO cr_binding_path_dirty VALUES(NEW.blob_id,NEW.import_ordinal,NEW.module_path,NEW.position);
 INSERT OR IGNORE INTO cr_binding_import_dirty VALUES(NEW.blob_id,NEW.import_ordinal,NEW.module_path);
END;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_segments(
 blob_id INTEGER NOT NULL,import_ordinal INTEGER NOT NULL,ordinal INTEGER NOT NULL,segment TEXT NOT NULL,
 PRIMARY KEY(blob_id,import_ordinal,ordinal)) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_route_sources(
 segments_table TEXT NOT NULL,blob_id INTEGER NOT NULL,source_key INTEGER NOT NULL,module_path TEXT NOT NULL,
 import_ordinal INTEGER NOT NULL,
 PRIMARY KEY(segments_table,blob_id,source_key,module_path)) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_import_present(
 blob_id INTEGER NOT NULL,import_ordinal INTEGER NOT NULL,module_path TEXT NOT NULL,namespace TEXT NOT NULL,
 PRIMARY KEY(blob_id,import_ordinal,module_path,namespace)) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_open_sources(
 blob_id INTEGER NOT NULL,import_ordinal INTEGER NOT NULL,module_path TEXT NOT NULL,
 namespace TEXT NOT NULL,PRIMARY KEY(blob_id,import_ordinal,module_path,namespace)) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_import_complete(
 blob_id INTEGER NOT NULL, import_ordinal INTEGER NOT NULL, module_path TEXT NOT NULL,
 namespace TEXT NOT NULL,
 PRIMARY KEY(blob_id,import_ordinal,module_path,namespace)) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_open_names(
 owner INTEGER NOT NULL,namespace TEXT NOT NULL,name TEXT NOT NULL,
 reason TEXT NOT NULL DEFAULT 'OpenBoundary',boundary TEXT NOT NULL DEFAULT 'workspace_local',
 inventory TEXT NOT NULL DEFAULT 'null' CHECK(json_valid(inventory)),
 PRIMARY KEY(owner,namespace,name,reason,boundary,inventory)) WITHOUT ROWID;
-- NULL namespace denotes an owner-wide opening. A binding inventory may
-- instead open one namespace; feed those through existing open-name inputs.
-- Foreign evidence is staged only by the witnessed BindingOpen capture.
CREATE TEMP TABLE IF NOT EXISTS cr_binding_captured_openness(
 owner INTEGER NOT NULL,subject_level TEXT,namespace TEXT,
 UNIQUE(owner,subject_level,namespace));
CREATE TEMP VIEW IF NOT EXISTS cr_binding_inventory_openness AS
SELECT owner, CASE WHEN json_extract(evidence.value,'$.subject_level')='binding'
                   THEN NULLIF(json_extract(evidence.value,'$.namespace'),'') END AS namespace
FROM (
 SELECT owner.owner AS owner,gap.detail AS detail
 FROM cr_binding_owners owner CROSS JOIN cr_identity identity ON identity.crate_key=owner.crate_key
 CROSS JOIN cr_gaps gap ON gap.subject=owner.module_path
 AND gap.gap_kind IN ('open_export_inventory','unknown_activation','unresolved_visibility')
) AS inventory
-- Match gap_evidence: a flat detail is one item, not an empty inventory.
CROSS JOIN json_each(CASE WHEN json_type(inventory.detail,'$.evidence') IS NOT NULL
 THEN json_extract(inventory.detail,'$.evidence') ELSE json_array(json(inventory.detail)) END) evidence
UNION
SELECT owner,CASE WHEN subject_level='binding' THEN namespace END
FROM cr_binding_captured_openness;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_fallback(
 owner INTEGER NOT NULL, namespace TEXT NOT NULL, name TEXT NOT NULL,
 PRIMARY KEY(owner,namespace,name)) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_globs(
 owner INTEGER NOT NULL, target_owner INTEGER NOT NULL,
 PRIMARY KEY(owner,target_owner)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS cr_binding_globs_target ON cr_binding_globs(target_owner,owner);
CREATE TEMP TABLE IF NOT EXISTS cr_binding_masks(
 owner INTEGER PRIMARY KEY,base_owner INTEGER NOT NULL,blob_id INTEGER NOT NULL,
 import_ordinal INTEGER NOT NULL,module_path TEXT NOT NULL,name TEXT NOT NULL,
 UNIQUE(blob_id,import_ordinal,module_path));
CREATE TEMP TABLE IF NOT EXISTS cr_binding_destinations(
 blob_id INTEGER NOT NULL,import_ordinal INTEGER NOT NULL,module_path TEXT NOT NULL,
 owner INTEGER NOT NULL,is_glob INTEGER NOT NULL,PRIMARY KEY(blob_id,import_ordinal,module_path,owner)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS cr_binding_destinations_owner ON cr_binding_destinations(owner,blob_id,import_ordinal,module_path);
-- ADMIT_SQL: the glob imports that read into a consumer. An owner's named
-- imports outnumber its globs by orders of magnitude.
CREATE INDEX IF NOT EXISTS cr_binding_destinations_glob_owner ON cr_binding_destinations(owner,blob_id,import_ordinal,module_path) WHERE is_glob=1;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_lookups(
 blob_id INTEGER NOT NULL,import_ordinal INTEGER NOT NULL,module_path TEXT NOT NULL,
 position INTEGER NOT NULL,owner INTEGER NOT NULL,namespace TEXT NOT NULL,name TEXT NOT NULL,
 PRIMARY KEY(blob_id,import_ordinal,module_path,position,owner,namespace,name)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS cr_binding_lookups_target ON cr_binding_lookups(owner,namespace,name);
-- DEPENDENCIES_SQL: a named import's destination name.
CREATE INDEX IF NOT EXISTS cr_binding_names_name ON cr_binding_names(owner,name);
CREATE TEMP TABLE IF NOT EXISTS cr_binding_nodes(
 node INTEGER PRIMARY KEY,owner INTEGER NOT NULL,namespace TEXT NOT NULL,name TEXT NOT NULL,
 UNIQUE(owner,namespace,name));
-- The unproven-imports view asks across namespaces for one destination name.
CREATE INDEX IF NOT EXISTS cr_binding_nodes_owner_name ON cr_binding_nodes(owner,name);
CREATE TEMP TABLE IF NOT EXISTS cr_binding_edges(
 source INTEGER NOT NULL,target INTEGER NOT NULL,negative INTEGER NOT NULL,propagates_ambiguity INTEGER NOT NULL,
 PRIMARY KEY(source,target,negative)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS cr_binding_edges_target ON cr_binding_edges(target,source,negative,propagates_ambiguity);
CREATE TEMP TABLE IF NOT EXISTS cr_binding_components(
 node INTEGER PRIMARY KEY, component INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS cr_binding_components_component
 ON cr_binding_components(component,node);
CREATE INDEX IF NOT EXISTS cr_binding_paths_target ON cr_binding_paths(owner,blob_id,import_ordinal,module_path,position);
CREATE INDEX IF NOT EXISTS cr_binding_imports_terminal ON cr_binding_imports(segments,imported_name,is_glob);
-- Glob paths enumerate their owner. Named paths seek the exact destination
-- name so one terminal path per declaration does not rescan the owner.
CREATE TEMP TRIGGER IF NOT EXISTS cr_binding_new_path AFTER INSERT ON cr_binding_paths BEGIN
 INSERT INTO cr_binding_delta_next
 SELECT target.* FROM cr_binding_imports source
 CROSS JOIN cr_binding_targets target ON target.owner=NEW.owner
 WHERE source.blob_id=NEW.blob_id AND source.import_ordinal=NEW.import_ordinal
 AND source.module_path=NEW.module_path AND source.segments=NEW.position
 AND source.is_glob=1
 UNION ALL
 SELECT target.* FROM cr_binding_imports source
 CROSS JOIN cr_binding_targets target INDEXED BY cr_binding_targets_name
   ON target.owner=NEW.owner AND target.name=source.imported_name
 WHERE source.blob_id=NEW.blob_id AND source.import_ordinal=NEW.import_ordinal
 AND source.module_path=NEW.module_path AND source.segments=NEW.position
 AND source.is_glob<>1 ON CONFLICT(owner,namespace,name,target_crate_key,target_module_path,target_name)
 DO UPDATE SET declaration_blob_id=excluded.declaration_blob_id,declaration_site=excluded.declaration_site,
 origin=excluded.origin,visibility=excluded.visibility,restricted_module_path=excluded.restricted_module_path;
END;
-- A named import shadows every glob of its name in a namespace where it
-- binds nothing, once it is settled in that namespace, whenever it binds the
-- name in some other namespace. An import that binds nothing in any namespace
-- is an error in rustc: its name stays bound to the failed import and never to
-- a glob or the extern prelude. It therefore leaves no row here and keeps
-- shadowing.
CREATE TEMP VIEW IF NOT EXISTS cr_binding_import_releases_namespace AS
 SELECT done.blob_id,done.import_ordinal,done.module_path,done.namespace FROM cr_binding_import_complete done
 WHERE NOT EXISTS(SELECT 1 FROM cr_binding_import_present present WHERE present.blob_id=done.blob_id
 AND present.import_ordinal=done.import_ordinal AND present.module_path=done.module_path AND present.namespace=done.namespace)
 AND EXISTS(SELECT 1 FROM cr_binding_import_present resolved WHERE resolved.blob_id=done.blob_id
 AND resolved.import_ordinal=done.import_ordinal AND resolved.module_path=done.module_path);
-- A glob endpoint waits for the import to be absent in its namespace. That
-- happens when the import completes there or when it first binds elsewhere.
CREATE TEMP TRIGGER IF NOT EXISTS cr_binding_named_determined AFTER INSERT ON cr_binding_import_complete BEGIN
 INSERT INTO cr_binding_delta_next
 SELECT target.* FROM cr_binding_imports source
 CROSS JOIN cr_binding_globs glob ON glob.owner=source.owner
 CROSS JOIN cr_binding_targets target ON target.owner=glob.target_owner
 AND target.namespace=NEW.namespace AND target.name=source.bound_name
 WHERE source.blob_id=NEW.blob_id AND source.import_ordinal=NEW.import_ordinal
 AND source.module_path=NEW.module_path AND source.is_glob=0
 AND EXISTS(SELECT 1 FROM cr_binding_import_releases_namespace absent WHERE absent.blob_id=NEW.blob_id
 AND absent.import_ordinal=NEW.import_ordinal AND absent.module_path=NEW.module_path AND absent.namespace=NEW.namespace)
 ON CONFLICT(owner,namespace,name,target_crate_key,target_module_path,target_name)
 DO UPDATE SET declaration_blob_id=excluded.declaration_blob_id,declaration_site=excluded.declaration_site,
 origin=excluded.origin,visibility=excluded.visibility,restricted_module_path=excluded.restricted_module_path;
END;
CREATE TEMP TRIGGER IF NOT EXISTS cr_binding_named_resolved AFTER INSERT ON cr_binding_import_present BEGIN
 INSERT INTO cr_binding_delta_next
 SELECT target.* FROM cr_binding_imports source
 CROSS JOIN cr_binding_import_releases_namespace absent ON absent.blob_id=source.blob_id
 AND absent.import_ordinal=source.import_ordinal AND absent.module_path=source.module_path
 CROSS JOIN cr_binding_globs glob ON glob.owner=source.owner
 CROSS JOIN cr_binding_targets target ON target.owner=glob.target_owner
 AND target.namespace=absent.namespace AND target.name=source.bound_name
 WHERE source.blob_id=NEW.blob_id AND source.import_ordinal=NEW.import_ordinal
 AND source.module_path=NEW.module_path AND source.is_glob=0
 ON CONFLICT(owner,namespace,name,target_crate_key,target_module_path,target_name)
 DO UPDATE SET declaration_blob_id=excluded.declaration_blob_id,declaration_site=excluded.declaration_site,
 origin=excluded.origin,visibility=excluded.visibility,restricted_module_path=excluded.restricted_module_path;
END;

CREATE TEMP TRIGGER IF NOT EXISTS cr_binding_new_lookup AFTER INSERT ON cr_binding_lookups BEGIN
 INSERT INTO cr_binding_delta_next SELECT target.* FROM cr_binding_targets target
 WHERE target.owner=NEW.owner AND target.namespace=NEW.namespace AND target.name=NEW.name ON CONFLICT(owner,namespace,name,target_crate_key,target_module_path,target_name)
 DO UPDATE SET declaration_blob_id=excluded.declaration_blob_id,declaration_site=excluded.declaration_site,
 origin=excluded.origin,visibility=excluded.visibility,restricted_module_path=excluded.restricted_module_path;
END;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_path_delta AS SELECT * FROM cr_binding_paths WHERE 0;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_path_next AS SELECT * FROM cr_binding_paths WHERE 0;
CREATE INDEX IF NOT EXISTS cr_binding_path_next_key ON cr_binding_path_next(blob_id,import_ordinal,module_path,position);
CREATE TEMP TABLE IF NOT EXISTS cr_binding_name_delta AS SELECT * FROM cr_binding_names WHERE 0;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_name_next AS SELECT * FROM cr_binding_names WHERE 0;
-- Foreign root-owner names and glob targets inserted since the last foreign
-- binding demand refresh, so a refresh reads only what is new. Names and
-- globs are only inserted while a binding attempt runs.
CREATE TEMP TABLE IF NOT EXISTS cr_binding_demand_names(
 owner INTEGER NOT NULL, namespace TEXT NOT NULL, name TEXT NOT NULL,
 PRIMARY KEY(owner,namespace,name)) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS cr_binding_demand_globs(owner INTEGER PRIMARY KEY);
CREATE TEMP TABLE IF NOT EXISTS cr_binding_lookup_new AS SELECT * FROM cr_binding_lookups WHERE 0;
CREATE INDEX IF NOT EXISTS cr_binding_name_delta_owner ON cr_binding_name_delta(owner,namespace,name);
CREATE TEMP TRIGGER IF NOT EXISTS cr_binding_path_queued AFTER INSERT ON cr_binding_paths BEGIN
 INSERT OR IGNORE INTO cr_binding_path_dirty VALUES(NEW.blob_id,NEW.import_ordinal,NEW.module_path,NEW.position);
 INSERT OR IGNORE INTO cr_binding_import_dirty VALUES(NEW.blob_id,NEW.import_ordinal,NEW.module_path);
 INSERT INTO cr_binding_path_next VALUES(NEW.blob_id,NEW.import_ordinal,NEW.module_path,NEW.position,NEW.owner);
END;
CREATE TEMP TRIGGER IF NOT EXISTS cr_binding_name_queued AFTER INSERT ON cr_binding_names BEGIN
 INSERT INTO cr_binding_name_next VALUES(NEW.owner,NEW.namespace,NEW.name);
 INSERT OR IGNORE INTO cr_binding_demand_names SELECT NEW.owner,NEW.namespace,NEW.name
 WHERE EXISTS(SELECT 1 FROM cr_binding_owners o WHERE o.owner=NEW.owner AND o.blob_id=0 AND o.binder_scope=0
  AND o.crate_key<>(SELECT crate_key FROM cr_identity));
END;
CREATE TEMP TRIGGER IF NOT EXISTS cr_binding_glob_demand_queued AFTER INSERT ON cr_binding_globs BEGIN
 INSERT OR IGNORE INTO cr_binding_demand_globs SELECT NEW.target_owner
 WHERE EXISTS(SELECT 1 FROM cr_binding_owners o WHERE o.owner=NEW.target_owner AND o.blob_id=0 AND o.binder_scope=0
  AND o.crate_key<>(SELECT crate_key FROM cr_identity));
END;
CREATE TEMP TRIGGER IF NOT EXISTS cr_binding_lookup_queued AFTER INSERT ON cr_binding_lookups BEGIN
 INSERT OR IGNORE INTO cr_binding_path_dirty VALUES(NEW.blob_id,NEW.import_ordinal,NEW.module_path,NEW.position);
 INSERT OR IGNORE INTO cr_binding_import_dirty VALUES(NEW.blob_id,NEW.import_ordinal,NEW.module_path);
 INSERT INTO cr_binding_lookup_new VALUES(NEW.blob_id,NEW.import_ordinal,NEW.module_path,NEW.position,NEW.owner,NEW.namespace,NEW.name);
END;
CREATE TEMP TRIGGER IF NOT EXISTS cr_binding_target_completed AFTER INSERT ON cr_binding_complete BEGIN
 INSERT OR IGNORE INTO cr_binding_path_dirty
 SELECT lookup.blob_id,lookup.import_ordinal,lookup.module_path,lookup.position
 FROM cr_binding_lookups lookup INDEXED BY cr_binding_lookups_target
 WHERE lookup.owner=NEW.owner AND lookup.namespace=NEW.namespace AND lookup.name=NEW.name;
 INSERT OR IGNORE INTO cr_binding_import_dirty
 SELECT lookup.blob_id,lookup.import_ordinal,lookup.module_path
 FROM cr_binding_lookups lookup INDEXED BY cr_binding_lookups_target
 WHERE lookup.owner=NEW.owner AND lookup.namespace=NEW.namespace AND lookup.name=NEW.name;
END;
CREATE TEMP TRIGGER IF NOT EXISTS cr_binding_glob_names AFTER INSERT ON cr_binding_globs BEGIN
 INSERT INTO cr_binding_names SELECT * FROM (
SELECT NEW.target_owner,namespace,name FROM cr_binding_names WHERE owner=NEW.owner
) WHERE true ON CONFLICT DO NOTHING;
 INSERT INTO cr_binding_names SELECT * FROM (
SELECT NEW.owner,namespace,name FROM cr_binding_targets target WHERE owner=NEW.target_owner
 AND NOT EXISTS(SELECT 1 FROM cr_binding_masks mask WHERE mask.owner=NEW.owner AND mask.name<>target.name)
) WHERE true ON CONFLICT DO NOTHING;
END;
CREATE INDEX IF NOT EXISTS cr_binding_lookups_name ON cr_binding_lookups(name,namespace,position);
-- This owner is private to an extern declaration's RHS. Semantic payloads
-- always name real crate roots; the empty owner path is never a target path.
CREATE TEMP VIEW IF NOT EXISTS cr_binding_extern_inventory AS
 SELECT inventory.extern_name,inventory.dependency_crate_key
 FROM cr_extern_inventory inventory CROSS JOIN cr_identity identity
 WHERE inventory.dependency_crate_key IS NOT NULL AND (
 (inventory.extern_name='self' AND inventory.dependency_crate_key=identity.crate_key)
 OR EXISTS(SELECT 1 FROM cr_foreign current
 WHERE current.crate_key=inventory.dependency_crate_key AND current.topology_id=inventory.topology_id));
CREATE TEMP VIEW IF NOT EXISTS cr_binding_prelude_reads(blob_id,import_ordinal,module_path,position,owner,namespace,name,target_crate_key,target_module_path,target_name,declaration_blob_id,declaration_site,origin,visibility,restricted_module_path) AS
 SELECT lookup.blob_id,lookup.import_ordinal,lookup.module_path,lookup.position,
 lookup.owner,'type',lookup.name,dependency.dependency_crate_key,'crate','self',0,0,'prelude','public',NULL
 FROM cr_dependencies dependency CROSS JOIN cr_binding_lookups lookup INDEXED BY cr_binding_lookups_name
 ON lookup.name=dependency.extern_name AND dependency.dependency_crate_key IS NOT NULL
 CROSS JOIN cr_binding_imports source ON source.blob_id=lookup.blob_id
 AND source.import_ordinal=lookup.import_ordinal AND source.module_path=lookup.module_path
 AND source.is_extern_crate=0
 LEFT JOIN cr_binding_masks mask ON mask.owner=lookup.owner
 CROSS JOIN cr_binding_owners context ON context.owner=lookup.owner
 WHERE lookup.position=0 AND lookup.namespace='type'
 AND NOT (context.crate_key=(SELECT crate_key FROM cr_identity)
 AND context.module_path='' AND context.blob_id=0 AND context.binder_scope=-1)
 AND (context.parent_owner IS NULL OR NOT EXISTS(
 WITH RECURSIVE ancestor(owner) AS (
 SELECT context.parent_owner
 UNION ALL
 SELECT parent.parent_owner FROM ancestor
 CROSS JOIN cr_binding_owners parent ON parent.owner=ancestor.owner
 WHERE parent.parent_owner IS NOT NULL
 )
 SELECT 1 FROM ancestor
 WHERE NOT EXISTS(SELECT 1 FROM cr_binding_complete parent
 WHERE parent.owner=ancestor.owner AND parent.namespace='type' AND parent.name=lookup.name)
 OR EXISTS(SELECT 1 FROM cr_binding_targets parent
 WHERE parent.owner=ancestor.owner AND parent.namespace='type' AND parent.name=lookup.name
 AND parent.origin IN ('declaration','reexport'))
 OR EXISTS(SELECT 1 FROM cr_binding_imports blocker
 WHERE blocker.owner=ancestor.owner AND blocker.bound_name=lookup.name AND blocker.is_glob=0
 AND NOT EXISTS(SELECT 1 FROM cr_binding_import_releases_namespace absent
 WHERE absent.blob_id=blocker.blob_id AND absent.import_ordinal=blocker.import_ordinal
 AND absent.module_path=blocker.module_path AND absent.namespace='type'))
 ))
 AND NOT EXISTS(SELECT 1 FROM cr_binding_targets strong WHERE strong.owner=lookup.owner
 AND strong.namespace='type' AND strong.name=lookup.name AND strong.origin IN ('declaration','reexport'))
 AND NOT EXISTS(SELECT 1 FROM cr_binding_imports blocker
 WHERE blocker.owner=COALESCE(mask.base_owner,lookup.owner) AND blocker.bound_name=lookup.name AND blocker.is_glob=0
 AND (mask.owner IS NULL OR blocker.blob_id<>mask.blob_id OR blocker.import_ordinal<>mask.import_ordinal OR blocker.module_path<>mask.module_path)
 AND NOT EXISTS(SELECT 1 FROM cr_binding_import_releases_namespace absent WHERE absent.blob_id=blocker.blob_id
 AND absent.import_ordinal=blocker.import_ordinal AND absent.module_path=blocker.module_path AND absent.namespace='type'))
 UNION ALL
 SELECT lookup.blob_id,lookup.import_ordinal,lookup.module_path,lookup.position,
 lookup.owner,'type',lookup.name,inventory.dependency_crate_key,'crate','self',0,0,'prelude','public',NULL
 -- Bound the synthetic read to this crate's private owner before visiting
 -- lookups; ordinary imports must not add work to this extern-only arm.
 FROM cr_identity identity CROSS JOIN cr_binding_owners rhs
 ON rhs.crate_key=identity.crate_key AND rhs.module_path='' AND rhs.blob_id=0
 AND rhs.binder_scope=-1 AND rhs.parent_owner IS NULL
 CROSS JOIN cr_binding_lookups lookup ON lookup.owner=rhs.owner
 CROSS JOIN cr_binding_imports source ON source.blob_id=lookup.blob_id
 AND source.import_ordinal=lookup.import_ordinal AND source.module_path=lookup.module_path
 AND source.is_extern_crate=1
 CROSS JOIN cr_binding_extern_inventory inventory ON inventory.extern_name=lookup.name
 WHERE lookup.position=0 AND lookup.namespace='type';
CREATE TEMP VIEW IF NOT EXISTS cr_binding_delta_reads AS
 SELECT lookup.blob_id,lookup.import_ordinal,lookup.module_path,lookup.position,target.*
 FROM cr_binding_delta target CROSS JOIN cr_binding_lookups lookup INDEXED BY cr_binding_lookups_target
 ON target.owner=lookup.owner AND target.namespace=lookup.namespace AND target.name=lookup.name
 UNION ALL SELECT * FROM cr_binding_prelude_reads;
CREATE TEMP VIEW IF NOT EXISTS cr_binding_reads AS
 SELECT lookup.blob_id,lookup.import_ordinal,lookup.module_path,lookup.position,target.*
 FROM cr_binding_lookups lookup CROSS JOIN cr_binding_targets target
 ON target.owner=lookup.owner AND target.namespace=lookup.namespace AND target.name=lookup.name
 UNION ALL SELECT * FROM cr_binding_prelude_reads;

-- A completeness dependency need not carry a binding: a source can contain
-- only private names. Ambiguity follows the accessible admitted endpoints.
CREATE TEMP VIEW IF NOT EXISTS cr_binding_carries AS
 WITH accessible AS (
 SELECT glob.owner,glob.target_owner,provided.namespace,provided.name,provided.target_crate_key,
 provided.target_module_path,provided.target_name,provided.visibility,provided.restricted_module_path,
 consumer.crate_key AS consumer_crate,consumer.module_path AS consumer_module,
 provider.crate_key AS provider_crate,
 CASE provided.visibility WHEN 'public' THEN NULL WHEN 'private' THEN provider.module_path
 WHEN 'crate' THEN 'crate' ELSE provided.restricted_module_path END AS domain
 FROM cr_binding_globs glob
 CROSS JOIN cr_binding_owners consumer ON consumer.owner=glob.owner
 CROSS JOIN cr_binding_owners provider ON provider.owner=glob.target_owner
 CROSS JOIN cr_binding_targets provided ON provided.owner=glob.target_owner
 )
 SELECT accessible.owner,accessible.target_owner,accessible.namespace,accessible.name
 FROM accessible CROSS JOIN cr_binding_targets admitted
 ON admitted.owner=accessible.owner AND admitted.namespace=accessible.namespace AND admitted.name=accessible.name
 AND admitted.target_crate_key=accessible.target_crate_key
 AND admitted.target_module_path=accessible.target_module_path AND admitted.target_name=accessible.target_name
 WHERE accessible.visibility='public' OR (accessible.consumer_crate=accessible.provider_crate
 AND accessible.domain IS NOT NULL AND (accessible.consumer_module=accessible.domain
 OR substr(accessible.consumer_module,1,length(accessible.domain)+2)=accessible.domain || '::'));
-- A point visibility probe supplies both owner keys and the endpoint key.
-- Keep it separate from the union of lookup demands used to report gaps.
CREATE TEMP VIEW IF NOT EXISTS cr_binding_target_access AS
 SELECT consumer.owner AS consumer,target.*, CASE WHEN target.visibility='public' OR (consumer.crate_key=provider.crate_key AND
 (consumer.module_path=CASE target.visibility WHEN 'private' THEN provider.module_path
 WHEN 'crate' THEN 'crate' ELSE target.restricted_module_path END
 OR substr(consumer.module_path,1,length(CASE target.visibility WHEN 'private' THEN provider.module_path
 WHEN 'crate' THEN 'crate' ELSE target.restricted_module_path END)+2)=
 CASE target.visibility WHEN 'private' THEN provider.module_path WHEN 'crate' THEN 'crate'
 ELSE target.restricted_module_path END || '::')) THEN 1 ELSE 0 END AS accessible
 FROM cr_binding_owners consumer CROSS JOIN cr_binding_targets target
 CROSS JOIN cr_binding_owners provider ON provider.owner=target.owner;
CREATE TEMP VIEW IF NOT EXISTS cr_binding_visibility_reads AS
 WITH reads(consumer,provider,namespace,name) AS (
 SELECT glob.owner,glob.target_owner,target.namespace,target.name
 FROM cr_binding_globs glob CROSS JOIN cr_binding_targets target ON target.owner=glob.target_owner
 WHERE NOT EXISTS(SELECT 1 FROM cr_binding_targets strong WHERE strong.owner=glob.owner
 AND strong.namespace=target.namespace AND strong.name=target.name AND strong.origin IN ('declaration','reexport'))
 UNION
 SELECT source.owner,lookup.owner,lookup.namespace,lookup.name
 FROM cr_binding_lookups lookup CROSS JOIN cr_binding_imports source
 ON source.blob_id=lookup.blob_id AND source.import_ordinal=lookup.import_ordinal AND source.module_path=lookup.module_path
 )
 SELECT reads.*,target.target_crate_key,target.target_module_path,target.target_name,target.origin,
 target.visibility,target.restricted_module_path,target.accessible
 FROM reads CROSS JOIN cr_binding_target_access target ON target.consumer=reads.consumer
 AND target.owner=reads.provider AND target.namespace=reads.namespace AND target.name=reads.name;

";

pub(super) const CLEAR_SQL: &str = "
DELETE FROM cr_binding_absolute_sources; DELETE FROM cr_binding_unproven_paths; DELETE FROM cr_binding_unproven; DELETE FROM cr_binding_unproven_endpoints; DELETE FROM cr_binding_certain; DELETE FROM cr_binding_uncertain; DELETE FROM cr_binding_masks; DELETE FROM cr_binding_destinations; DELETE FROM cr_binding_lookups; DELETE FROM cr_binding_nodes; DELETE FROM cr_binding_edges; DELETE FROM cr_binding_delta; DELETE FROM cr_binding_delta_next; DELETE FROM cr_binding_segments; DELETE FROM cr_binding_route_sources; DELETE FROM cr_binding_targets; DELETE FROM cr_binding_names;
DELETE FROM cr_foreign_binding_symbols; DELETE FROM cr_foreign_binding_endpoints; DELETE FROM cr_foreign_binding_classes; DELETE FROM cr_binding_complete; DELETE FROM cr_binding_paths;
DELETE FROM cr_binding_path_complete; DELETE FROM cr_binding_import_complete;
DELETE FROM cr_binding_captured_openness; DELETE FROM cr_binding_open_names; DELETE FROM cr_binding_fallback; DELETE FROM cr_binding_globs; DELETE FROM cr_binding_components;
DELETE FROM cr_binding_open_sources; DELETE FROM cr_binding_import_present; DELETE FROM cr_binding_imports; DELETE FROM cr_binding_owners;DELETE FROM cr_binding_path_delta;
DELETE FROM cr_binding_path_next;
DELETE FROM cr_binding_name_delta;
DELETE FROM cr_binding_name_next;
DELETE FROM cr_binding_lookup_new;
DELETE FROM cr_binding_capture_demands;
DELETE FROM cr_binding_demand_names; DELETE FROM cr_binding_demand_globs;
DELETE FROM cr_binding_path_dirty; DELETE FROM cr_binding_path_work;
DELETE FROM cr_binding_import_dirty; DELETE FROM cr_binding_import_work;
";

pub(super) const OWNERS_SQL: &str = "INSERT INTO cr_binding_owners(
 crate_key,module_path,blob_id,binder_scope)
 SELECT * FROM (
SELECT crate_key,container_path,0,0 FROM cr_containers_all WHERE container_path<>''
 AND NOT EXISTS(SELECT 1 FROM cr_speculative_foreign seed WHERE seed.crate_key=cr_containers_all.crate_key)
 UNION SELECT crate_key,'crate',0,-1 FROM cr_identity
 UNION SELECT crate_key,'',0,-1 FROM cr_identity
 UNION SELECT identity.crate_key,source.module_path,source.blob_id,source.binder_scope
 FROM cr_identity identity CROSS JOIN cr_source_imports source
 WHERE source.module_path<>'' AND NOT EXISTS(SELECT 1 FROM cr_module_imports module
 WHERE module.blob_id=source.blob_id AND module.import_ordinal=source.import_ordinal
 AND module.module_path=source.module_path)
) WHERE true ON CONFLICT DO NOTHING";

pub(super) const PARENTS_SQL: &str = "UPDATE cr_binding_owners AS owner SET parent_owner=(
 SELECT parent.owner FROM cr_binding_owners parent
 WHERE parent.crate_key=owner.crate_key AND parent.module_path=owner.module_path
 AND parent.blob_id=0 AND parent.binder_scope=0)
 WHERE owner.blob_id<>0";

// Import contexts carry lexical extents as well as native scope identities.
// Select an enclosing local owner, if any, instead of merging equal aliases in
// separate functions into a module-wide binding.
pub(super) const LEXICAL_PARENTS_SQL: &str =
    "UPDATE cr_binding_owners AS owner SET parent_owner=COALESCE((
 SELECT enclosing.owner FROM cr_binding_owners enclosing
 CROSS JOIN cr_source_imports inner_import
 ON inner_import.blob_id=owner.blob_id AND inner_import.binder_scope=owner.binder_scope
 AND inner_import.module_path=owner.module_path
 CROSS JOIN source_rust_import_targets inner_source
 ON inner_source.blob_id=inner_import.blob_id AND inner_source.ordinal=inner_import.import_ordinal
 CROSS JOIN cr_source_imports outer_import
 ON outer_import.blob_id=enclosing.blob_id AND outer_import.binder_scope=enclosing.binder_scope
 AND outer_import.module_path=enclosing.module_path
 CROSS JOIN source_rust_import_targets outer_source
 ON outer_source.blob_id=outer_import.blob_id AND outer_source.ordinal=outer_import.import_ordinal
 WHERE enclosing.crate_key=owner.crate_key AND enclosing.module_path=owner.module_path
 AND enclosing.blob_id=owner.blob_id AND enclosing.owner<>owner.owner
 AND outer_source.local_start<=inner_source.local_start
 AND outer_source.local_end>=inner_source.local_end
 AND outer_source.local_end-outer_source.local_start>inner_source.local_end-inner_source.local_start
 ORDER BY outer_source.local_end-outer_source.local_start LIMIT 1),parent_owner)
 WHERE owner.blob_id<>0";

pub(super) const IMPORTS_SQL: &str = "INSERT INTO cr_binding_imports
 SELECT source.blob_id,source.import_ordinal,source.module_path,owner.owner,
 source.is_glob,source.bound_name,source.imported_name,cr_visibility(source.visibility),
 restriction.restricted_module_path,
 (SELECT COUNT(*) FROM source_rust_import_module_segments segment
 WHERE segment.blob_id=source.blob_id AND segment.import_ordinal=source.import_ordinal),source.is_extern_crate
 FROM cr_source_imports source
 CROSS JOIN cr_identity identity
 CROSS JOIN cr_binding_owners owner ON owner.crate_key=identity.crate_key
 AND owner.module_path=source.module_path
 AND NOT (owner.module_path='' AND owner.blob_id=0 AND owner.binder_scope=-1)
 AND ((owner.blob_id=source.blob_id AND owner.binder_scope=source.binder_scope)
 OR (owner.blob_id=0 AND owner.binder_scope=0 AND EXISTS(
 SELECT 1 FROM cr_module_imports module WHERE module.blob_id=source.blob_id
 AND module.import_ordinal=source.import_ordinal AND module.module_path=source.module_path)))
 LEFT JOIN cr_restrictions restriction ON restriction.module_path=source.module_path
 AND restriction.visibility=source.visibility";

pub(super) const SEED_SQL: &str = "INSERT INTO cr_binding_targets
 SELECT * FROM (
SELECT owner.owner,exports.namespace,exports.name,exports.crate_key,exports.module_path,exports.name,
 exports.declaration_blob_id,exports.declaration_site,'declaration',exports.visibility,exports.restricted_module_path
 FROM cr_exports exports CROSS JOIN cr_binding_owners owner
 ON owner.crate_key=exports.crate_key AND owner.module_path=exports.module_path
 AND owner.blob_id=0 AND owner.binder_scope=0 WHERE exports.origin='declaration' AND exports.crate_key=(SELECT crate_key FROM cr_identity)
) WHERE true ON CONFLICT DO NOTHING";

// The root anchor is already lowered into the path's first local identity.
// Read it by the source path/catalog keys; no syntax or lowered fact changes.
pub(super) const ABSOLUTE_SOURCES_SQL: &str = "INSERT INTO cr_binding_absolute_sources
 SELECT * FROM (
SELECT source.blob_id,source.import_ordinal,source.module_path
 FROM cr_source_imports source CROSS JOIN source_rust_import_targets syntax
 ON syntax.blob_id=source.blob_id AND syntax.ordinal=source.import_ordinal
 WHERE syntax.leading_absolute=1
 UNION ALL SELECT source.blob_id,-2-4*source.relation_key,source.module_path
 FROM cr_impl_sources source CROSS JOIN source_rust_impl_items item
 ON item.blob_id=source.blob_id AND item.declaration_id=source.impl_declaration_id
 CROSS JOIN source_rust_types target ON target.blob_id=item.blob_id
 AND target.occurrence_id=item.target_type_occurrence_id AND target.leading_absolute=1
 UNION ALL SELECT source.blob_id,-3-4*source.relation_key,source.module_path
 FROM cr_impl_sources source CROSS JOIN source_rust_impl_items item
 ON item.blob_id=source.blob_id AND item.declaration_id=source.impl_declaration_id
 CROSS JOIN source_rust_types target ON target.blob_id=item.blob_id
 AND target.occurrence_id=item.trait_type_occurrence_id AND target.leading_absolute=1
) WHERE true ON CONFLICT DO NOTHING";

pub(super) const SEED_PATHS_SQL: &str = "INSERT INTO cr_binding_paths
 SELECT * FROM (
SELECT source.blob_id,source.import_ordinal,source.module_path,0,
 CASE WHEN source.is_extern_crate=1 THEN inventory_rhs.owner
 WHEN ?1<>'2015' AND EXISTS(SELECT 1 FROM cr_binding_absolute_sources absolute
 WHERE absolute.blob_id=source.blob_id AND absolute.import_ordinal=source.import_ordinal
 AND absolute.module_path=source.module_path) THEN extern_prelude.owner
 WHEN ?1='2015' AND (source.import_ordinal>=0 OR EXISTS(SELECT 1 FROM cr_binding_absolute_sources absolute
 WHERE absolute.blob_id=source.blob_id AND absolute.import_ordinal=source.import_ordinal
 AND absolute.module_path=source.module_path)) AND NOT EXISTS(SELECT 1 FROM cr_binding_segments first
 WHERE first.blob_id=source.blob_id AND first.import_ordinal=source.import_ordinal
 AND first.ordinal=0 AND first.segment IN ('crate','self','super'))
 THEN root.owner ELSE source.owner END
 FROM cr_binding_imports source CROSS JOIN cr_identity identity
 CROSS JOIN cr_binding_owners root ON root.crate_key=identity.crate_key
 AND root.module_path='crate' AND root.blob_id=0 AND root.binder_scope=0
 CROSS JOIN cr_binding_owners extern_prelude ON extern_prelude.crate_key=identity.crate_key
 AND extern_prelude.module_path='crate' AND extern_prelude.blob_id=0 AND extern_prelude.binder_scope=-1
 CROSS JOIN cr_binding_owners inventory_rhs ON inventory_rhs.crate_key=identity.crate_key
 AND inventory_rhs.module_path='' AND inventory_rhs.blob_id=0 AND inventory_rhs.binder_scope=-1
 AND inventory_rhs.parent_owner IS NULL
) WHERE true ON CONFLICT DO NOTHING";

// Diagnostic sanity only: disjoint constructors and full consumer predicates
// provide isolation in every build. These checks are not a soundness boundary.
#[cfg(any(debug_assertions, test, feature = "test-support"))]
const EXTERN_RHS_INVARIANTS_SQL: &str = "/* debug-only */ WITH rhs AS (
 SELECT owner.owner FROM cr_binding_owners owner CROSS JOIN cr_identity identity
 ON identity.crate_key=owner.crate_key WHERE owner.module_path=''
 AND owner.blob_id=0 AND owner.binder_scope=-1 AND owner.parent_owner IS NULL
) SELECT (SELECT COUNT(*) FROM rhs)<>1
 OR EXISTS(SELECT 1 FROM cr_containers_all WHERE container_path='')
 OR EXISTS(SELECT 1 FROM cr_binding_imports source JOIN rhs ON rhs.owner=source.owner)
 OR EXISTS(SELECT 1 FROM cr_binding_destinations destination JOIN rhs ON rhs.owner=destination.owner)
 OR EXISTS(SELECT 1 FROM cr_binding_masks mask JOIN rhs ON rhs.owner IN (mask.owner,mask.base_owner))
 OR EXISTS(SELECT 1 FROM cr_binding_owners child JOIN rhs ON rhs.owner=child.parent_owner)
 OR EXISTS(SELECT 1 FROM cr_binding_globs glob JOIN rhs ON rhs.owner IN (glob.owner,glob.target_owner))
 OR EXISTS(SELECT 1 FROM cr_binding_targets target JOIN rhs ON rhs.owner=target.owner)
 OR EXISTS(SELECT 1 FROM cr_binding_targets WHERE target_module_path='')
 OR EXISTS(SELECT 1 FROM cr_routes WHERE target_module_path='')
 OR EXISTS(SELECT 1 FROM cr_authority_owner_keys published JOIN rhs ON rhs.owner=published.owner)
 OR EXISTS(SELECT 1 FROM cr_binding_paths path JOIN rhs ON rhs.owner=path.owner
 JOIN cr_binding_imports source USING(blob_id,import_ordinal,module_path) WHERE source.is_extern_crate=0)";

#[cfg(debug_assertions)]
fn debug_assert_extern_rhs_isolated(conn: &Connection) -> Result<()> {
    let violated: bool = conn
        .prepare_cached(EXTERN_RHS_INVARIANTS_SQL)?
        .query_row([], |row| row.get(0))?;
    debug_assert!(
        !violated,
        "extern RHS owner escaped its private inventory context"
    );
    Ok(())
}

pub(super) const SEED_PATH_COMPLETE_SQL: &str = "INSERT INTO cr_binding_path_complete
 SELECT * FROM (
SELECT blob_id,import_ordinal,module_path,0 FROM cr_binding_imports
) WHERE true ON CONFLICT DO NOTHING";

pub(super) const SEED_DEMANDS_SQL: &str = "INSERT INTO cr_binding_names
 SELECT * FROM (
SELECT source.owner,namespace.value,source.bound_name FROM cr_binding_imports source
 CROSS JOIN json_each('[\"type\",\"value\",\"macro\"]') namespace
 WHERE source.is_glob=0 AND source.bound_name IS NOT NULL
 UNION SELECT mask.owner,namespace.value,mask.name FROM cr_binding_masks mask
 CROSS JOIN json_each('[\"type\",\"value\",\"macro\"]') namespace
) WHERE true ON CONFLICT DO NOTHING";

pub(super) const DEMANDS_SQL: &str = "INSERT INTO cr_binding_names
 SELECT * FROM (
SELECT owner,namespace,name FROM cr_binding_delta
 UNION SELECT owner,namespace,name FROM cr_binding_lookup_new
 UNION SELECT glob.target_owner,name.namespace,name.name FROM cr_binding_globs glob
 CROSS JOIN cr_binding_name_delta name ON name.owner=glob.owner
 UNION SELECT glob.owner,target.namespace,target.name FROM cr_binding_globs glob
 CROSS JOIN cr_binding_delta target ON target.owner=glob.target_owner
 WHERE NOT EXISTS(SELECT 1 FROM cr_binding_masks mask WHERE mask.owner=glob.owner AND mask.name<>target.name)
 UNION SELECT owner.parent_owner,name.namespace,name.name FROM cr_binding_name_delta name
 CROSS JOIN cr_binding_owners owner ON owner.owner=name.owner WHERE owner.parent_owner IS NOT NULL
) WHERE true ON CONFLICT DO NOTHING";

// Foreign target insertion puts every root route in the target delta, which
// also seeds cr_binding_names. Only a lookup of that exact namespace/name
// consumes the foreign route. Glob edges already reach an active owner; ADMIT
// copies their accessible, unshadowed endpoints to local targets.
pub(super) const DEMANDED_TARGET_CRATES: &str = "SELECT target.target_crate_key
 FROM cr_binding_targets target CROSS JOIN cr_binding_owners owner ON owner.owner=target.owner
 CROSS JOIN cr_identity identity
 WHERE target.target_crate_key<>identity.crate_key AND (
 (owner.crate_key=identity.crate_key AND EXISTS(SELECT 1 FROM cr_binding_names name
  WHERE name.owner=target.owner AND name.namespace=target.namespace AND name.name=target.name))
 OR (owner.crate_key<>identity.crate_key AND target.visibility='public'
  AND EXISTS(SELECT 1 FROM cr_binding_lookups lookup
   WHERE lookup.owner=target.owner AND lookup.namespace=target.namespace AND lookup.name=target.name)))";

static REACHED_SPECULATIVE_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
        "SELECT seed.crate_key FROM cr_speculative_foreign seed
         WHERE seed.crate_key IN ({DEMANDED_TARGET_CRATES}) ORDER BY seed.crate_key"
    )
});

const PROMOTE_OWNERS_SQL: &str =
    "INSERT INTO cr_binding_owners(crate_key,module_path,blob_id,binder_scope)
 SELECT crate_key,container_path,0,0 FROM cr_containers_all
 WHERE crate_key=?1 AND container_path<>'' ON CONFLICT DO NOTHING";

pub(super) const PATHS_SQL: &str = "INSERT INTO cr_binding_paths
 SELECT * FROM (
SELECT path.blob_id,path.import_ordinal,path.module_path,path.position+1,destination.owner
 FROM cr_binding_path_delta path CROSS JOIN cr_binding_segments segment
 ON segment.blob_id=path.blob_id AND segment.import_ordinal=path.import_ordinal AND segment.ordinal=path.position
 CROSS JOIN cr_binding_owners current ON current.owner=path.owner
 CROSS JOIN cr_binding_owners destination ON destination.blob_id=0 AND destination.binder_scope=0
 AND destination.crate_key=current.crate_key AND destination.module_path=CASE
 WHEN segment.segment='crate' AND path.position=0 THEN 'crate'
 WHEN segment.segment='self' THEN current.module_path
 WHEN segment.segment='super' THEN (SELECT parent_module_path FROM cr_members member
 WHERE member.module_path=current.module_path AND member.placement<>'include' LIMIT 1) END
 WHERE segment.segment IN ('crate','self','super')
 UNION ALL
 SELECT binding.blob_id,binding.import_ordinal,binding.module_path,binding.position+1,destination.owner
 FROM cr_binding_delta_reads binding CROSS JOIN cr_binding_segments segment
 ON segment.blob_id=binding.blob_id AND segment.import_ordinal=binding.import_ordinal
 AND segment.ordinal=binding.position AND segment.segment=binding.name
 CROSS JOIN cr_binding_owners current ON current.owner=binding.owner
 CROSS JOIN cr_binding_imports source ON source.blob_id=binding.blob_id
 AND source.import_ordinal=binding.import_ordinal AND source.module_path=binding.module_path
 CROSS JOIN cr_binding_owners requesting ON requesting.owner=source.owner
 CROSS JOIN cr_binding_owners destination ON destination.blob_id=0 AND destination.binder_scope=0
 AND destination.crate_key=binding.target_crate_key
 AND destination.module_path=CASE WHEN binding.target_name='self' THEN binding.target_module_path
 ELSE binding.target_module_path || '::' || binding.target_name END
 WHERE binding.namespace='type' AND segment.segment NOT IN ('crate','self','super')
 AND (binding.visibility='public' OR (requesting.crate_key=current.crate_key
 AND (requesting.module_path=CASE binding.visibility WHEN 'private' THEN current.module_path
 WHEN 'crate' THEN 'crate' ELSE binding.restricted_module_path END
 OR substr(requesting.module_path,1,length(CASE binding.visibility WHEN 'private' THEN current.module_path
 WHEN 'crate' THEN 'crate' ELSE binding.restricted_module_path END)+2)=
 CASE binding.visibility WHEN 'private' THEN current.module_path
 WHEN 'crate' THEN 'crate' ELSE binding.restricted_module_path END || '::')))
) WHERE true ON CONFLICT DO NOTHING";

pub(super) const GLOB_EDGES_SQL: &str = "INSERT INTO cr_binding_globs
 SELECT * FROM (
SELECT destination.owner,path.owner FROM cr_binding_imports source
 CROSS JOIN cr_binding_paths path ON path.blob_id=source.blob_id AND path.import_ordinal=source.import_ordinal
 AND path.module_path=source.module_path AND path.position=source.segments
 CROSS JOIN cr_binding_destinations destination ON destination.blob_id=source.blob_id
 AND destination.import_ordinal=source.import_ordinal AND destination.module_path=source.module_path WHERE source.is_glob=1
) WHERE true ON CONFLICT DO NOTHING";

// All binding writes share accessibility, domain intersection and endpoint
// deduplication. Precedence is decided before a glob endpoint can enter.
pub(super) const ADMIT_SQL: &str = include_str!("rust_crate_export_fixpoint.sql");

pub(super) const FALLBACK_REQUESTS_SQL: &str = "INSERT INTO cr_binding_fallback
 SELECT * FROM (
SELECT owner.owner,done.namespace,done.name FROM cr_binding_owners owner
 CROSS JOIN cr_binding_complete done ON done.owner=owner.owner
 LEFT JOIN cr_binding_masks mask ON mask.owner=owner.owner
 WHERE owner.parent_owner IS NOT NULL AND NOT EXISTS(SELECT 1 FROM cr_binding_targets local
 WHERE local.owner=owner.owner AND local.namespace=done.namespace AND local.name=done.name)
 AND NOT EXISTS(SELECT 1 FROM cr_binding_imports named
 WHERE named.owner=COALESCE(mask.base_owner,owner.owner) AND named.is_glob=0 AND named.bound_name=done.name
 AND (mask.owner IS NULL OR named.blob_id<>mask.blob_id OR named.import_ordinal<>mask.import_ordinal OR named.module_path<>mask.module_path)
 AND NOT EXISTS(SELECT 1 FROM cr_binding_import_releases_namespace absent
 WHERE absent.blob_id=named.blob_id AND absent.import_ordinal=named.import_ordinal
 AND absent.module_path=named.module_path AND absent.namespace=done.namespace))
) WHERE true ON CONFLICT DO NOTHING";

pub(super) const FALLBACK_SQL: &str = "INSERT INTO cr_binding_targets
 SELECT * FROM (
SELECT owner.owner,target.namespace,target.name,target.target_crate_key,target.target_module_path,target.target_name,
 target.declaration_blob_id,target.declaration_site,target.origin,target.visibility,target.restricted_module_path
 FROM cr_binding_owners owner CROSS JOIN cr_binding_targets target ON target.owner=owner.parent_owner
 CROSS JOIN cr_binding_fallback done ON done.owner=owner.owner AND done.namespace=target.namespace AND done.name=target.name
) WHERE true ON CONFLICT DO NOTHING";

pub(super) const EDGES_SQL: &str = "SELECT node.node,edge.target,COALESCE(edge.negative,0) FROM cr_binding_nodes node LEFT JOIN cr_binding_edges edge ON edge.source=node.node ORDER BY node.node,edge.target";

pub(super) fn components(conn: &Connection) -> Result<()> {
    super::topology_statement(conn, NODES_SQL)?.execute([])?;
    super::topology_statement(conn, CLEAR_EDGES_SQL)?.execute([])?;
    super::topology_statement(conn, DEPENDENCIES_SQL)?.execute([])?;
    let rows = super::topology_statement(conn, EDGES_SQL)?
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Option<i64>>(1)?,
                row.get::<_, bool>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let ids = rows
        .iter()
        .map(|&(id, _, _)| id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let index = ids
        .iter()
        .enumerate()
        .map(|(i, &id)| (id, i))
        .collect::<HashMap<_, _>>();
    let graph = DenseUsizeGraph::new(
        ids.len(),
        rows.iter()
            .filter_map(|&(from, to, _)| to.map(|to| (index[&from], index[&to]))),
    );
    let cancellation = CancellationToken::new();
    let mut budget = CfgAlgorithmBudget::default();
    let components = strongly_connected_components(
        &graph,
        &mut CfgAlgorithmRequest::new(&mut budget, &cancellation),
    )
    .expect("uncancelled unbounded import component query completes")
    .components;
    super::topology_statement(conn, CLEAR_COMPONENTS_SQL)?.execute([])?;
    let mut insert = super::topology_statement(conn, INSERT_COMPONENT_SQL)?;
    for (component, members) in components.iter().enumerate() {
        for &member in members {
            insert.execute(params![ids[member], component as i64])?;
        }
    }
    Ok(())
}

// Drain snapshots separately: a newly completed prefix can settle an import
// in this pass, while its next prefix must wait until the next path pass.
// Notifications raised while stepping a completion statement stay queued.
// Paths promoted from cr_binding_path_next into cr_binding_path_delta at the
// start of the pass are also included directly so completion retries once
// LOOKUPS_SQL has materialized their lookups, without adding extra SQL statements.
pub(super) const ADVANCE_PATH_COMPLETION_SQL: &str = "DELETE FROM cr_binding_path_work;
INSERT INTO cr_binding_path_work SELECT blob_id,import_ordinal,module_path,position FROM cr_binding_path_dirty
 UNION SELECT blob_id,import_ordinal,module_path,position FROM cr_binding_path_delta;
DELETE FROM cr_binding_path_dirty;";
pub(super) const ADVANCE_IMPORT_COMPLETION_SQL: &str = "DELETE FROM cr_binding_import_work;
INSERT INTO cr_binding_import_work SELECT blob_id,import_ordinal,module_path FROM cr_binding_import_dirty
 UNION SELECT blob_id,import_ordinal,module_path FROM cr_binding_path_delta;
DELETE FROM cr_binding_import_dirty;";
pub(super) const PATH_COMPLETE_SQL: &str = "INSERT INTO cr_binding_path_complete
 SELECT * FROM (
SELECT done.blob_id,done.import_ordinal,done.module_path,done.position+1
 FROM cr_binding_path_work dirty
 CROSS JOIN cr_binding_path_complete done ON done.blob_id=dirty.blob_id
 AND done.import_ordinal=dirty.import_ordinal AND done.module_path=dirty.module_path AND done.position=dirty.position
 CROSS JOIN cr_binding_segments segment
 ON segment.blob_id=done.blob_id AND segment.import_ordinal=done.import_ordinal AND segment.ordinal=done.position
 WHERE NOT EXISTS(SELECT 1 FROM cr_binding_path_complete next WHERE next.blob_id=done.blob_id
 AND next.import_ordinal=done.import_ordinal AND next.module_path=done.module_path AND next.position=done.position+1)
 AND NOT EXISTS(SELECT 1 FROM cr_binding_path_next pending WHERE pending.blob_id=done.blob_id
 AND pending.import_ordinal=done.import_ordinal AND pending.module_path=done.module_path AND pending.position=done.position)
 AND NOT EXISTS(SELECT 1 FROM cr_binding_lookups lookup WHERE lookup.blob_id=done.blob_id
 AND lookup.import_ordinal=done.import_ordinal AND lookup.module_path=done.module_path AND lookup.position=done.position
 AND NOT EXISTS(SELECT 1 FROM cr_binding_complete target WHERE target.owner=lookup.owner
 AND target.namespace=lookup.namespace AND target.name=lookup.name))
) WHERE true ON CONFLICT DO NOTHING";

// Preserve the old covering-index and namespace traversal when emitting the
// dirty subset: insertion order also orders downstream diagnostic evidence.
pub(super) const IMPORT_COMPLETE_SQL: &str = "INSERT INTO cr_binding_import_complete
 SELECT * FROM (
SELECT source.blob_id,source.import_ordinal,source.module_path,namespace.value
 FROM cr_binding_import_work dirty CROSS JOIN cr_binding_imports source
 ON source.blob_id=dirty.blob_id AND source.import_ordinal=dirty.import_ordinal AND source.module_path=dirty.module_path
 CROSS JOIN json_each('[\"type\",\"value\",\"macro\"]') namespace
 CROSS JOIN cr_binding_path_complete done ON done.blob_id=source.blob_id AND done.import_ordinal=source.import_ordinal
 AND done.module_path=source.module_path AND done.position=source.segments
 WHERE NOT EXISTS(SELECT 1 FROM cr_binding_import_complete settled WHERE settled.blob_id=source.blob_id
 AND settled.import_ordinal=source.import_ordinal AND settled.module_path=source.module_path AND settled.namespace=namespace.value)
 AND NOT EXISTS(SELECT 1 FROM cr_binding_open_sources opened WHERE opened.blob_id=source.blob_id
 AND opened.import_ordinal=source.import_ordinal AND opened.module_path=source.module_path AND opened.namespace=namespace.value)
 AND (source.is_glob=1 OR (
 NOT EXISTS(SELECT 1 FROM cr_binding_path_next pending WHERE pending.blob_id=source.blob_id
 AND pending.import_ordinal=source.import_ordinal AND pending.module_path=source.module_path AND pending.position=source.segments)
 AND NOT EXISTS(SELECT 1 FROM cr_binding_lookups lookup
 WHERE lookup.blob_id=source.blob_id AND lookup.import_ordinal=source.import_ordinal
 AND lookup.module_path=source.module_path AND lookup.position=source.segments AND lookup.namespace=namespace.value
 AND NOT EXISTS(SELECT 1 FROM cr_binding_complete target WHERE target.owner=lookup.owner
 AND target.namespace=lookup.namespace AND target.name=lookup.name))))
 ORDER BY source.segments,source.imported_name,source.is_glob,source.blob_id,source.import_ordinal,source.module_path,namespace.key
) WHERE true ON CONFLICT DO NOTHING";

pub(super) const DECLARATION_COMPLETE_SQL: &str = "INSERT INTO cr_binding_complete
 SELECT * FROM (
SELECT target.owner,target.namespace,target.name FROM cr_binding_targets target
 WHERE target.origin='declaration'
) WHERE true ON CONFLICT DO NOTHING";

// Close an entire positive stratum together after propagation quiesces.
// Pending negative predecessors and open inputs block their positive dependents.
// This avoids rescanning every positive chain once per component; negative
// strata still re-enter propagation before their successors can close.
pub(super) const COMPLETE_SQL: &str = "INSERT INTO cr_binding_complete
 SELECT * FROM (
WITH RECURSIVE settled AS MATERIALIZED (SELECT * FROM cr_binding_complete),
 blocked(component) AS (
 SELECT DISTINCT component.component FROM cr_binding_components component
 CROSS JOIN cr_binding_nodes key ON key.node=component.node
 CROSS JOIN cr_binding_owners owner ON owner.owner=key.owner
 WHERE NOT EXISTS(SELECT 1 FROM settled done WHERE done.owner=key.owner AND done.namespace=key.namespace AND done.name=key.name)
 AND ((owner.open<>0 AND NOT EXISTS(SELECT 1 FROM cr_binding_targets binding WHERE binding.owner=key.owner
 AND binding.namespace=key.namespace AND binding.name=key.name))
 OR EXISTS(SELECT 1 FROM cr_binding_open_names input WHERE input.owner=key.owner AND input.namespace=key.namespace AND input.name=key.name)
 OR EXISTS(SELECT 1 FROM cr_binding_edges edge CROSS JOIN cr_binding_components target_component ON target_component.node=edge.target
 CROSS JOIN cr_binding_nodes target ON target.node=edge.target
 WHERE edge.source=key.node AND edge.negative=1 AND (target_component.component=component.component
 OR NOT EXISTS(SELECT 1 FROM settled done WHERE done.owner=target.owner AND done.namespace=target.namespace AND done.name=target.name))))
 UNION SELECT consumer.component FROM blocked
 CROSS JOIN cr_binding_components dependency ON dependency.component=blocked.component
 CROSS JOIN cr_binding_edges edge INDEXED BY cr_binding_edges_target ON edge.target=dependency.node AND edge.negative=0
 CROSS JOIN cr_binding_components consumer ON consumer.node=edge.source
 )
 SELECT node.owner,node.namespace,node.name FROM cr_binding_nodes node
 CROSS JOIN cr_binding_components component ON component.node=node.node
 WHERE NOT EXISTS(SELECT 1 FROM blocked WHERE blocked.component=component.component)
) WHERE true ON CONFLICT DO NOTHING";

pub(super) const SELF_SQL: &str = "INSERT INTO cr_binding_targets
 SELECT * FROM (
SELECT owner.owner,'type','self',owner.crate_key,owner.module_path,'self',0,0,'declaration',
 CASE WHEN declaration.visibility='private' AND declaration.module_path='crate' THEN 'crate'
 WHEN declaration.visibility='private' THEN 'restricted' ELSE COALESCE(declaration.visibility,'public') END,
 CASE WHEN declaration.visibility='private' AND declaration.module_path<>'crate' THEN declaration.module_path
 ELSE declaration.restricted_module_path END
 FROM cr_binding_owners owner
 LEFT JOIN cr_module_declarations module ON module.module_path=owner.module_path
 LEFT JOIN cr_enums enumeration ON enumeration.container_path=owner.module_path
 LEFT JOIN cr_exports declaration ON declaration.crate_key=owner.crate_key
 AND declaration.module_path=COALESCE(module.parent_module_path,enumeration.module_path)
 AND declaration.namespace='type' AND declaration.origin='declaration'
 AND (declaration.name=module.module_name OR (module.module_name IS NULL
 AND owner.module_path=declaration.module_path || '::' || declaration.name))
 WHERE owner.blob_id=0 AND owner.binder_scope=0
) WHERE true ON CONFLICT DO NOTHING";

pub(super) const OPEN_SQL: &str = "UPDATE cr_binding_owners AS owner SET open=1
 WHERE EXISTS(SELECT 1 FROM cr_binding_inventory_openness opened
 WHERE opened.owner=owner.owner AND opened.namespace IS NULL)";

pub(super) static FOREIGN_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    super::captured_statement_sql(
        super::foreign_capture::Reader::BindingForeign,
        include_str!("rust_crate_captured_binding_foreign_writer.sql"),
    )
});
// Conflict evidence preserves private members too: a consumer needs the whole
// group to decide whether its effective visibility is known from these facts.
// Owners and foreign gaps are fixed, so each queued name needs one read.
pub(super) static FOREIGN_CONFLICT_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        super::captured_statement_sql(
            super::foreign_capture::Reader::ForeignConflict,
            include_str!("rust_crate_captured_foreign_conflict_writer.sql"),
        )
    });
pub(super) static FOREIGN_OPEN_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    super::captured_statement_sql(
        super::foreign_capture::Reader::BindingOpen,
        include_str!("rust_crate_captured_binding_open_writer.sql"),
    )
});
pub(super) const EXPORTS_SQL: &str = "INSERT INTO cr_exports(crate_key,module_path,namespace,name,origin,visibility,restricted_module_path,declaration_blob_id,declaration_site,target_form,target_unit_key,target_module_path,target_kind,target_name,target_origin,occurrences)
 SELECT * FROM (
SELECT owner.crate_key,owner.module_path,target.namespace,target.name,target.origin,
 target.visibility,target.restricted_module_path,
 CASE WHEN target.target_crate_key=identity.crate_key THEN target.declaration_blob_id END,
 CASE WHEN target.target_crate_key=identity.crate_key THEN target.declaration_site END,
 CASE WHEN target.target_crate_key=identity.crate_key THEN 'local_site' ELSE 'foreign' END,
 CASE WHEN target.target_crate_key<>identity.crate_key THEN target.target_crate_key END,
 CASE WHEN target.target_crate_key<>identity.crate_key THEN target.target_module_path END,
 CASE WHEN target.target_crate_key<>identity.crate_key THEN 'declaration' END,
 CASE WHEN target.target_crate_key<>identity.crate_key THEN target.target_name END,
 CASE WHEN target.target_crate_key<>identity.crate_key THEN 'declaration' END,
 COALESCE((SELECT symbol.occurrences FROM cr_foreign_binding_endpoints symbol
 WHERE symbol.target_crate_key=target.target_crate_key AND symbol.target_module_path=target.target_module_path
 AND symbol.namespace=target.namespace AND symbol.target_name=target.target_name),1)
 FROM cr_binding_exact_declarations target CROSS JOIN cr_binding_owners owner ON owner.owner=target.owner
 CROSS JOIN cr_identity identity ON identity.crate_key=owner.crate_key
 WHERE owner.blob_id=0 AND owner.binder_scope=0
 AND (target.origin='declaration' OR target.visibility<>'private')
) WHERE true ON CONFLICT DO NOTHING";

pub(super) const ROUTES_SQL: &str = "INSERT OR IGNORE INTO cr_routes
 SELECT source.blob_id,source.import_ordinal,source.module_path,owner.crate_key,owner.module_path
 FROM cr_binding_imports source CROSS JOIN cr_binding_paths path
 ON path.blob_id=source.blob_id AND path.import_ordinal=source.import_ordinal
 AND path.module_path=source.module_path AND path.position=source.segments
 CROSS JOIN cr_binding_owners owner ON owner.owner=path.owner
 WHERE source.import_ordinal>=0 AND source.is_extern_crate=0 AND owner.module_path<>''
 AND NOT (source.is_glob=1 AND EXISTS(SELECT 1 FROM cr_binding_unproven_paths hop
 WHERE hop.blob_id=source.blob_id AND hop.import_ordinal=source.import_ordinal AND hop.module_path=source.module_path))";

// A path is unproven when a module segment holds more than one binding or is
// itself an unproven binding (a node in cr_binding_unproven, or one holding an
// unproven endpoint): no endpoint of the import is proven, the same rule the
// summary walk applies. Ambiguity of the leaf name needs no such test, because
// its competing endpoints are already a conflict group with their own gap.
// This predicate, UNPROVEN_SQL.as_str() and UNPROVEN_GLOB_ENDPOINTS_SQL feed one
// another, so derive runs them until none adds a row.
pub(super) const UNPROVEN_PATHS_SQL: &str = "INSERT INTO cr_binding_unproven_paths
 SELECT * FROM (
SELECT DISTINCT lookup.blob_id,lookup.import_ordinal,lookup.module_path
 FROM cr_binding_lookups lookup
 CROSS JOIN cr_binding_imports source ON source.blob_id=lookup.blob_id
 AND source.import_ordinal=lookup.import_ordinal AND source.module_path=lookup.module_path
 WHERE (source.is_glob=1 OR source.bound_name IS NOT NULL)
 AND lookup.position<source.segments AND lookup.namespace='type'
 AND ((SELECT COUNT(*) FROM cr_binding_targets hop WHERE hop.owner=lookup.owner
 AND hop.namespace='type' AND hop.name=lookup.name)>1
 OR EXISTS(SELECT 1 FROM cr_binding_nodes segment WHERE segment.owner=lookup.owner
 AND segment.namespace='type' AND segment.name=lookup.name
 AND (EXISTS(SELECT 1 FROM cr_binding_unproven unproven WHERE unproven.node=segment.node)
 OR EXISTS(SELECT 1 FROM cr_binding_unproven_endpoints bad WHERE bad.node=segment.node))))
) WHERE true ON CONFLICT DO NOTHING";

// The dependency edges that carry ambiguity also carry this unproof to the
// bindings that read the import.
pub(super) static UNPROVEN_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    super::captured_statement_sql(
        super::foreign_capture::Reader::Unproven,
        include_str!("rust_crate_captured_unproven_writer.sql"),
    )
});
// A glob edge is sound when some glob import of the same destination reaches
// the same provider without an unproven path. A glob endpoint is unproven when
// only unsound edges supply it. The edges that carry ambiguity then carry the
// unproof to the endpoint a reader binds from it, unless a sound glob edge
// of the reader reaches a provider that still proves that endpoint. Derive
// repeats this statement, so a provider that turns unproven later withdraws
// the exemption it gave earlier.
pub(super) const UNPROVEN_GLOB_ENDPOINTS_SQL: &str = "INSERT INTO cr_binding_unproven_endpoints
 SELECT * FROM (
WITH edges AS MATERIALIZED (
 SELECT destination.owner AS owner,path.owner AS provider,
 MAX(hop.blob_id IS NULL) AS sound
 FROM cr_binding_imports source
 CROSS JOIN cr_binding_destinations destination ON destination.blob_id=source.blob_id
 AND destination.import_ordinal=source.import_ordinal AND destination.module_path=source.module_path
 CROSS JOIN cr_binding_paths path ON path.blob_id=source.blob_id
 AND path.import_ordinal=source.import_ordinal AND path.module_path=source.module_path
 AND path.position=source.segments
 LEFT JOIN cr_binding_unproven_paths hop ON hop.blob_id=source.blob_id
 AND hop.import_ordinal=source.import_ordinal AND hop.module_path=source.module_path
 WHERE source.is_glob=1 GROUP BY destination.owner,path.owner
 ), moved(node,target_crate_key,target_module_path,target_name) AS (
 SELECT node.node,glob.target_crate_key,glob.target_module_path,glob.target_name
 FROM edges bad CROSS JOIN cr_binding_targets glob ON glob.owner=bad.owner AND glob.origin='glob_reexport'
 CROSS JOIN cr_binding_nodes node ON node.owner=glob.owner AND node.namespace=glob.namespace AND node.name=glob.name
 WHERE bad.sound=0
 AND EXISTS(SELECT 1 FROM cr_binding_targets supplied WHERE supplied.owner=bad.provider
 AND supplied.namespace=glob.namespace AND supplied.name=glob.name
 AND supplied.target_crate_key=glob.target_crate_key AND supplied.target_module_path=glob.target_module_path
 AND supplied.target_name=glob.target_name)
 AND NOT EXISTS(SELECT 1 FROM edges good CROSS JOIN cr_binding_targets supplied ON supplied.owner=good.provider
 WHERE good.owner=glob.owner AND good.sound=1 AND supplied.namespace=glob.namespace AND supplied.name=glob.name
 AND supplied.target_crate_key=glob.target_crate_key AND supplied.target_module_path=glob.target_module_path
 AND supplied.target_name=glob.target_name)
 UNION
 SELECT consumer.node,unproven.target_crate_key,unproven.target_module_path,unproven.target_name
 FROM cr_binding_unproven_endpoints unproven CROSS JOIN cr_binding_edges edge INDEXED BY cr_binding_edges_target
 ON edge.target=unproven.node AND edge.negative=0 AND edge.propagates_ambiguity=1
 CROSS JOIN cr_binding_nodes consumer ON consumer.node=edge.source
 CROSS JOIN cr_binding_targets bound ON bound.owner=consumer.owner AND bound.namespace=consumer.namespace
 AND bound.name=consumer.name AND bound.target_crate_key=unproven.target_crate_key
 AND bound.target_module_path=unproven.target_module_path AND bound.target_name=unproven.target_name
 AND bound.origin<>'declaration'
 WHERE NOT EXISTS(SELECT 1 FROM edges good CROSS JOIN cr_binding_targets supplied ON supplied.owner=good.provider
 WHERE good.owner=consumer.owner AND good.sound=1 AND supplied.namespace=consumer.namespace
 AND supplied.name=consumer.name AND supplied.target_crate_key=unproven.target_crate_key
 AND supplied.target_module_path=unproven.target_module_path AND supplied.target_name=unproven.target_name
 AND NOT EXISTS(SELECT 1 FROM cr_binding_unproven_endpoints sub CROSS JOIN cr_binding_nodes provider
 ON provider.node=sub.node WHERE provider.owner=good.provider AND provider.namespace=consumer.namespace
 AND provider.name=consumer.name AND sub.target_crate_key=unproven.target_crate_key
 AND sub.target_module_path=unproven.target_module_path AND sub.target_name=unproven.target_name)
 AND NOT EXISTS(SELECT 1 FROM cr_binding_unproven whole CROSS JOIN cr_binding_nodes provider
 ON provider.node=whole.node WHERE provider.owner=good.provider AND provider.namespace=consumer.namespace
 AND provider.name=consumer.name))
 ) SELECT * FROM moved
) WHERE true ON CONFLICT DO NOTHING";

// The importing module cannot know which names an ambiguous glob brings, so
// its inventory is open. The reason is not a binding-level one: a reader sees
// an incomplete crate context, not a proved absence.
pub(super) const UNPROVEN_GLOB_GAPS_SQL: &str = "INSERT INTO cr_gaps(
 gap_kind,subject,detail,inventory_owner_module,inventory_source_module,inventory_source_path,inventory_extra)
 SELECT 'open_export_inventory',source.module_path,
 json_object('subject_level','module','member_blob',source.blob_id,'import_ordinal',source.import_ordinal,
 'reason','AmbiguousGlobSource'),source.module_path,source.module_path,placed.rel_path,
 row_number() OVER (
   PARTITION BY hop.blob_id,hop.import_ordinal,hop.module_path ORDER BY placed.rel_path
 )>1
 FROM cr_binding_unproven_paths hop CROSS JOIN cr_binding_imports source ON source.blob_id=hop.blob_id
 AND source.import_ordinal=hop.import_ordinal AND source.module_path=hop.module_path
 LEFT JOIN cr_member_imports placed ON placed.blob_id=source.blob_id
 AND placed.import_ordinal=source.import_ordinal AND placed.module_path=source.module_path
 WHERE source.is_glob=1";

// A partially accessible glob conflict has no fact-defined export visibility.
// Classify it only after the binding fixed point, without choosing an import
// order or withdrawing endpoints. Completeness and binding-flow dependencies
// both retain the uncertainty; only actual endpoints are excluded from exact
// publication, so an independent visible binding remains available.
pub(super) static UNCERTAIN_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    super::captured_statement_sql(
        super::foreign_capture::Reader::Uncertain,
        include_str!("rust_crate_captured_uncertain_writer.sql"),
    )
});
// An endpoint can have both an uncertain source and an independent exact
// witness. Keep that witness even when endpoint deduplication merged the rows.
// This finite positive proof closure runs once, after the canonical fixed
// point: no binding is withdrawn and no per-round relation is recomputed.
pub(super) const CERTAIN_SQL: &str = "INSERT INTO cr_binding_certain
 SELECT * FROM (
WITH RECURSIVE partial AS MATERIALIZED (
 SELECT consumer,provider,namespace,name FROM cr_binding_visibility_reads
 GROUP BY consumer,provider,namespace,name HAVING MIN(accessible)=0 AND MAX(accessible)=1
 AND MIN(origin)='glob_reexport' AND MAX(origin)='glob_reexport'
 ), proof(node,target_crate_key,target_module_path,target_name) AS (
 SELECT node.node,target.target_crate_key,target.target_module_path,target.target_name
 FROM cr_binding_targets target CROSS JOIN cr_binding_nodes node
 ON node.owner=target.owner AND node.namespace=target.namespace AND node.name=target.name
 WHERE target.origin='declaration' OR NOT EXISTS(SELECT 1 FROM cr_binding_uncertain uncertain
 WHERE uncertain.node=node.node AND uncertain.target_crate_key=target.target_crate_key
 AND uncertain.target_module_path=target.target_module_path AND uncertain.target_name=target.target_name)
 UNION
 SELECT consumer.node,target.target_crate_key,target.target_module_path,target.target_name
 FROM proof CROSS JOIN cr_binding_edges edge INDEXED BY cr_binding_edges_target
 ON edge.target=proof.node AND edge.negative=0 AND edge.propagates_ambiguity=1
 CROSS JOIN cr_binding_nodes consumer ON consumer.node=edge.source
 CROSS JOIN cr_binding_nodes provider ON provider.node=edge.target
 CROSS JOIN cr_binding_targets target ON target.owner=consumer.owner
 AND target.namespace=consumer.namespace AND target.name=consumer.name
 AND target.target_crate_key=proof.target_crate_key AND target.target_module_path=proof.target_module_path AND target.target_name=proof.target_name
 WHERE NOT EXISTS(SELECT 1 FROM partial WHERE partial.consumer=consumer.owner AND partial.provider=provider.owner
 AND partial.namespace=provider.namespace AND partial.name=provider.name)
 ) SELECT * FROM proof
) WHERE true ON CONFLICT DO NOTHING";

pub(super) const MIXED_VISIBILITY_SQL: &str = "INSERT INTO cr_gaps(gap_kind,subject,detail,inventory_owner_module)
 SELECT 'open_export_inventory',owner.module_path || '::' || node.name,
 json_object('subject_level','binding','reason','UnsupportedGlobConflictVisibility','namespace',node.namespace,
 'member_blob',owner.blob_id,'binder_scope',owner.binder_scope,
 'detail','a glob conflict group with mixed member visibility, whose export depends on rustc''s import resolution order',
 'exact_targets',json((SELECT json_group_array(json_object('crate',hex(proof.target_crate_key),
 'module',proof.target_module_path,'name',proof.target_name)
 ORDER BY proof.target_crate_key,proof.target_module_path,proof.target_name)
 FROM cr_binding_certain proof WHERE proof.node=node.node)),
 'targets',json_group_array(json_object('crate',hex(uncertain.target_crate_key),'module',uncertain.target_module_path,'name',uncertain.target_name)
 ORDER BY uncertain.target_crate_key,uncertain.target_module_path,uncertain.target_name)),
 owner.module_path
 FROM cr_binding_uncertain uncertain CROSS JOIN cr_binding_nodes node ON node.node=uncertain.node
 CROSS JOIN cr_binding_publication_owners owner ON owner.owner=node.owner
 CROSS JOIN cr_identity identity ON identity.crate_key=owner.crate_key
 WHERE node.name<>'self' AND NOT EXISTS(SELECT 1 FROM cr_binding_masks mask WHERE mask.owner=node.owner)
 GROUP BY node.node";

// The destination of a named import through an unproven path carries the same
// precedence uncertainty as a binding with competing exact targets. Without
// its own gap a qualified reader that never reaches the binding would report a
// definite absence. Propagated importers keep the evidence they already get
// from the module and foreign gap paths; seeding them all would also make a
// private glob conflict's non-exported name ambiguous to unrelated readers.
pub(super) static AMBIGUITY_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    super::captured_statement_sql(
        super::foreign_capture::Reader::Ambiguity,
        include_str!("rust_crate_captured_ambiguity_writer.sql"),
    )
});
// Preserve the originating invocation through dependency edges. A modeled
// expansion can discharge exactly that inventory, while any other inventory
// or boundary remains an independent obligation.
pub(super) static PENDING_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    super::captured_statement_sql(
        super::foreign_capture::Reader::Pending,
        include_str!("rust_crate_captured_pending_writer.sql"),
    )
});
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub static EXTRA_COVERING_INDEX: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// The statements of one fixpoint pass, in order. The flag says whether the
/// statement writes an edge input: a table that NODES_SQL or DEPENDENCIES_SQL
/// reads, directly, through a view, or through a trigger the statement fires.
/// `pass_statements_name_their_edge_inputs` derives the flag from SQLite.
pub(super) static PASS_STATEMENTS: std::sync::LazyLock<Vec<(&'static str, bool)>> =
    std::sync::LazyLock::new(|| {
        vec![
            (LOOKUPS_SQL, true),
            (DEMANDS_SQL, true),
            (GAP_NAMES_SQL.as_str(), false),
            (FOREIGN_SQL.as_str(), true),
            (FOREIGN_CONFLICT_SQL.as_str(), true),
            (FOREIGN_MACRO_SQL.as_str(), true),
            (FOREIGN_ROOT_SQL.as_str(), true),
            (PATHS_SQL, true),
            (GLOB_EDGES_SQL, true),
            (FALLBACK_REQUESTS_SQL, false),
            (FALLBACK_SQL, true),
            (SOURCE_OPEN_SQL, false),
            (OPEN_NAMES_SQL, false),
            (PRESENT_SQL, false),
            (ADMIT_SQL, true),
            (DECLARATION_COMPLETE_SQL, false),
            (PATH_COMPLETE_SQL, false),
            (IMPORT_COMPLETE_SQL, false),
        ]
    });

pub(super) fn derive(
    conn: &Connection,
    edition: &str,
    _crate_name: &str,
    cfg: &str,
    foreign: &mut super::ForeignCaptureContext<'_>,
) -> Result<()> {
    #[cfg(any(test, feature = "test-support"))]
    if EXTRA_COVERING_INDEX.load(std::sync::atomic::Ordering::SeqCst) {
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS cr_binding_targets_covering
 ON cr_binding_targets(owner,namespace,name,target_module_path DESC,target_crate_key,target_name,
 visibility,restricted_module_path,origin,declaration_blob_id,declaration_site)",
        )?;
    }
    conn.execute_batch(CLEAR_SQL)?;
    foreign.begin_binding_demands();
    conn.execute_batch("CREATE TEMP TABLE IF NOT EXISTS cr_authority_local_seeds AS SELECT * FROM cr_binding_targets WHERE 0;
 DELETE FROM cr_authority_local_seeds;")?;
    let mut openness_dirty = !foreign.speculative_units.is_empty();
    let initial_openness: &[&str] = if openness_dirty {
        &[]
    } else {
        &[FOREIGN_OPEN_SQL.as_str(), OPEN_SQL]
    };
    for sql in [
        OWNERS_SQL,
        super::binding_authority::LOCAL_OWNERS_SQL,
        PARENTS_SQL,
        LEXICAL_PARENTS_SQL,
        super::binding_authority::LOCAL_PARENTS_SQL,
        IMPORTS_SQL,
        GENERIC_SOURCES_SQL,
        ROUTE_SOURCES_SQL,
        SEGMENTS_SQL,
    ]
    .into_iter()
    .chain([
        MASK_OWNERS_SQL,
        MASKS_SQL,
        DESTINATIONS_SQL,
        SEED_SQL,
        MACRO_SEED_SQL,
        SELF_SQL,
        MASK_SEED_SQL,
        SEED_DEMANDS_SQL,
    ])
    .chain(initial_openness.iter().copied())
    .chain([SEED_PATH_COMPLETE_SQL])
    {
        super::execute_derivation_statement(conn, foreign, sql)?;
    }
    super::topology_statement(conn, super::binding_authority::LOCAL_DECLARATIONS_SQL)?
        .execute([cfg])?;
    super::topology_statement(
        conn,
        "INSERT INTO cr_binding_targets SELECT * FROM (
SELECT * FROM cr_authority_local_seeds
) WHERE true ON CONFLICT DO NOTHING",
    )?
    .execute([])?;
    super::topology_statement(conn, ABSOLUTE_SOURCES_SQL)?.execute([])?;
    super::topology_statement(conn, SEED_PATHS_SQL)?.execute([edition])?;
    #[cfg(debug_assertions)]
    debug_assert_extern_rhs_isolated(conn)?;
    #[cfg(any(test, feature = "test-support"))]
    let mut pass = 0;
    // The setup statements above wrote every edge input.
    let mut edge_inputs_changed = true;
    loop {
        let mut changed = 0;
        loop {
            conn.execute_batch(ADVANCE_DELTA_SQL)?;
            #[cfg(any(test, feature = "test-support"))]
            let started = std::time::Instant::now();
            #[cfg(any(test, feature = "test-support"))]
            let delta_rows = super::temp_table_rows(conn, "cr_binding_delta")?;
            #[cfg(any(test, feature = "test-support"))]
            let source_rows = super::temp_table_rows(conn, "cr_binding_imports")?;
            #[cfg(any(test, feature = "test-support"))]
            let (mut export_written, mut export_steps, mut route_steps) = (0, 0, 0);
            let mut added = 0;
            for &(sql, writes_edge_input) in PASS_STATEMENTS.iter() {
                if sql == PATHS_SQL && !foreign.speculative_units.is_empty() {
                    let reached = super::topology_statement(conn, &REACHED_SPECULATIVE_SQL)?
                        .query_map([], |row| row.get::<_, CrateKey>(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    if !reached.is_empty() {
                        for key in reached {
                            super::topology_statement(conn, PROMOTE_OWNERS_SQL)?
                                .execute([key.as_slice()])?;
                            foreign.promote_speculative(conn, key)?;
                        }
                        for sql in [SELF_SQL, FOREIGN_ROOT_SQL.as_str()] {
                            let (written, _steps) =
                                super::execute_derivation_with_vm_steps(conn, foreign, sql)?;
                            added += written;
                            #[cfg(any(test, feature = "test-support"))]
                            {
                                route_steps += _steps;
                            }
                        }
                        openness_dirty = true;
                        added += 1;
                        edge_inputs_changed = true;
                    }
                }
                if sql == IMPORT_COMPLETE_SQL && openness_dirty {
                    continue;
                }
                if sql == PATH_COMPLETE_SQL {
                    conn.execute_batch(ADVANCE_PATH_COMPLETION_SQL)?;
                } else if sql == IMPORT_COMPLETE_SQL {
                    conn.execute_batch(ADVANCE_IMPORT_COMPLETION_SQL)?;
                }
                let (written, _steps) =
                    super::execute_derivation_with_vm_steps(conn, foreign, sql)?;
                added += written;
                edge_inputs_changed |= writes_edge_input && written > 0;
                #[cfg(any(test, feature = "test-support"))]
                if sql == ADMIT_SQL {
                    export_written += written;
                    export_steps += _steps;
                } else {
                    route_steps += _steps;
                }
            }
            #[cfg(any(test, feature = "test-support"))]
            if super::CAPTURE_ROUTE_PASS_METRICS.load(std::sync::atomic::Ordering::Relaxed) {
                super::EXPORT_FIXPOINT_PASS_METRICS
                    .lock()
                    .expect("export metrics lock")
                    .push((
                        _crate_name.to_owned(),
                        super::ExportFixpointPassMetrics {
                            pass,
                            delta_rows_read: delta_rows,
                            source_rows,
                            rows_written: export_written,
                            sqlite_vm_steps: export_steps,
                            elapsed_micros: u64::try_from(started.elapsed().as_micros())
                                .unwrap_or(u64::MAX),
                            derive_elapsed_micros: 0,
                        },
                    ));
                super::ROUTE_PASS_METRICS
                    .lock()
                    .expect("route metrics lock")
                    .push((
                        _crate_name.to_owned(),
                        super::RoutePassMetrics {
                            pass,
                            source_import_rows_read: source_rows,
                            reexport_step_rows_read: 0,
                            glob_step_rows_read: 0,
                            route_rows_written: added - export_written,
                            reexport_step_rows_written: 0,
                            reexport_closure_rows_deleted: 0,
                            reexport_closure_rows_written: 0,
                            glob_step_rows_written: 0,
                            glob_closure_rows_deleted: 0,
                            glob_closure_rows_written: 0,
                            sqlite_vm_steps: route_steps,
                            derive_elapsed_micros: 0,
                        },
                    ));
            }
            #[cfg(any(test, feature = "test-support"))]
            {
                pass += 1;
            }
            changed += added;
            if added == 0 {
                if openness_dirty {
                    for sql in [FOREIGN_OPEN_SQL.as_str(), OPEN_SQL] {
                        let (written, _steps) =
                            super::execute_derivation_with_vm_steps(conn, foreign, sql)?;
                        added += written;
                        edge_inputs_changed |= written > 0;
                    }
                    openness_dirty = false;
                    changed += added;
                    continue;
                }
                break;
            }
        }
        // Only after propagation quiesces: see MACRO_OPEN_NAMES_SQL.
        changed += super::topology_statement(conn, MACRO_OPEN_NAMES_SQL)?.execute([])?;
        // Edges and components are a function of the edge inputs alone, so a
        // round whose passes wrote none of them would rebuild the same graph.
        if edge_inputs_changed {
            components(conn)?;
            edge_inputs_changed = false;
        }
        let completed = super::topology_statement(conn, COMPLETE_SQL)?.execute([])?;
        if completed == 0 && changed == 0 {
            break;
        }
    }
    // Final readers must never observe a partially collected name stream.
    foreign.finalize_binding_demands(conn)?;
    loop {
        let mut added = 0;
        for sql in [
            UNPROVEN_PATHS_SQL,
            UNPROVEN_SQL.as_str(),
            UNPROVEN_GLOB_ENDPOINTS_SQL,
        ] {
            added += super::execute_derivation_statement(conn, foreign, sql)?;
        }
        if added == 0 {
            break;
        }
    }
    for sql in [
        UNPROVEN_GLOB_GAPS_SQL,
        UNCERTAIN_SQL.as_str(),
        CERTAIN_SQL,
        EXPORTS_SQL,
        ROUTES_SQL,
        AMBIGUITY_SQL.as_str(),
        MIXED_VISIBILITY_SQL,
        PENDING_SQL.as_str(),
    ] {
        super::execute_derivation_statement(conn, foreign, sql)?;
    }
    #[cfg(debug_assertions)]
    debug_assert_extern_rhs_isolated(conn)?;
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn query_registry() -> Vec<(&'static str, &'static str, usize)> {
    vec![
        ("rust_binding_mask_owners_sql", MASK_OWNERS_SQL, 0),
        ("rust_binding_masks_sql", MASKS_SQL, 0),
        ("rust_binding_destinations_sql", DESTINATIONS_SQL, 0),
        ("rust_binding_mask_seed_sql", MASK_SEED_SQL, 0),
        ("rust_binding_seed_demands_sql", SEED_DEMANDS_SQL, 0),
        ("rust_binding_lookups_sql", LOOKUPS_SQL, 0),
        ("rust_binding_nodes_sql", NODES_SQL, 0),
        ("rust_binding_dependencies_sql", DEPENDENCIES_SQL, 0),
        ("rust_binding_owners", OWNERS_SQL, 0),
        ("rust_binding_parents", PARENTS_SQL, 0),
        ("rust_binding_lexical_parents", LEXICAL_PARENTS_SQL, 0),
        ("rust_binding_imports", IMPORTS_SQL, 0),
        ("rust_binding_seed", SEED_SQL, 0),
        ("rust_binding_macro_seed", MACRO_SEED_SQL, 0),
        ("rust_binding_open_names", OPEN_NAMES_SQL, 0),
        ("rust_binding_open_sources", SOURCE_OPEN_SQL, 0),
        ("rust_binding_generic_sources", GENERIC_SOURCES_SQL, 0),
        ("rust_binding_route_sources", ROUTE_SOURCES_SQL, 0),
        ("rust_binding_segments", SEGMENTS_SQL, 0),
        ("rust_binding_self", SELF_SQL, 0),
        ("rust_binding_open", OPEN_SQL, 0),
        ("rust_binding_foreign_open", FOREIGN_OPEN_SQL.as_str(), 0),
        ("rust_binding_absolute_sources", ABSOLUTE_SOURCES_SQL, 0),
        ("rust_binding_seed_paths", SEED_PATHS_SQL, 1),
        (
            "rust_binding_extern_rhs_invariants",
            EXTERN_RHS_INVARIANTS_SQL,
            0,
        ),
        ("rust_binding_seed_path_complete", SEED_PATH_COMPLETE_SQL, 0),
        ("rust_binding_demands", DEMANDS_SQL, 0),
        ("rust_binding_gap_names", GAP_NAMES_SQL.as_str(), 0),
        ("rust_binding_macro_open_names", MACRO_OPEN_NAMES_SQL, 0),
        ("rust_binding_foreign", FOREIGN_SQL.as_str(), 0),
        (
            "rust_binding_foreign_conflict",
            FOREIGN_CONFLICT_SQL.as_str(),
            0,
        ),
        ("rust_binding_foreign_macro", FOREIGN_MACRO_SQL.as_str(), 0),
        ("rust_binding_foreign_root", FOREIGN_ROOT_SQL.as_str(), 0),
        ("rust_binding_paths", PATHS_SQL, 0),
        ("rust_binding_glob_edges", GLOB_EDGES_SQL, 0),
        ("rust_binding_present", PRESENT_SQL, 0),
        ("rust_binding_admit", ADMIT_SQL, 0),
        ("rust_binding_path_complete", PATH_COMPLETE_SQL, 0),
        ("rust_binding_import_complete", IMPORT_COMPLETE_SQL, 0),
        (
            "rust_binding_declaration_complete",
            DECLARATION_COMPLETE_SQL,
            0,
        ),
        ("rust_binding_fallback_requests", FALLBACK_REQUESTS_SQL, 0),
        ("rust_binding_fallback", FALLBACK_SQL, 0),
        ("rust_binding_clear_edges", CLEAR_EDGES_SQL, 0),
        ("rust_binding_clear_components", CLEAR_COMPONENTS_SQL, 0),
        ("rust_binding_insert_component", INSERT_COMPONENT_SQL, 2),
        ("rust_binding_edges", EDGES_SQL, 0),
        ("rust_binding_complete", COMPLETE_SQL, 0),
        ("rust_binding_exports", EXPORTS_SQL, 0),
        ("rust_binding_routes", ROUTES_SQL, 0),
        ("rust_binding_unproven_paths", UNPROVEN_PATHS_SQL, 0),
        ("rust_binding_unproven", UNPROVEN_SQL.as_str(), 0),
        (
            "rust_binding_unproven_glob_endpoints",
            UNPROVEN_GLOB_ENDPOINTS_SQL,
            0,
        ),
        ("rust_binding_unproven_glob_gaps", UNPROVEN_GLOB_GAPS_SQL, 0),
        ("rust_binding_uncertain", UNCERTAIN_SQL.as_str(), 0),
        ("rust_binding_certain", CERTAIN_SQL, 0),
        ("rust_binding_mixed_visibility", MIXED_VISIBILITY_SQL, 0),
        ("rust_binding_ambiguity", AMBIGUITY_SQL.as_str(), 0),
        ("rust_binding_pending", PENDING_SQL.as_str(), 0),
    ]
}

// Negative ordinals are connection-local request identities, disjoint from
// producer import ordinals. All stored source keys are nonnegative u32 facts.
pub(super) const GENERIC_SOURCES_SQL: &str = "INSERT INTO cr_binding_imports
 SELECT source.blob_id,-2-4*source.relation_key,source.module_path,owner.owner,0,NULL,source.subject_name,
 'private',NULL,source.subject_segments,0
 FROM cr_impl_sources source CROSS JOIN cr_identity identity
 CROSS JOIN cr_binding_owners owner ON owner.crate_key=identity.crate_key
 AND owner.module_path=source.module_path AND owner.blob_id=0 AND owner.binder_scope=0
 WHERE source.subject_name IS NOT NULL
 UNION ALL
 SELECT source.blob_id,-3-4*source.relation_key,source.module_path,owner.owner,0,NULL,source.trait_name,
 'private',NULL,source.trait_segments,0
 FROM cr_impl_sources source CROSS JOIN cr_identity identity
 CROSS JOIN cr_binding_owners owner ON owner.crate_key=identity.crate_key
 AND owner.module_path=source.module_path AND owner.blob_id=0 AND owner.binder_scope=0
 WHERE source.trait_name IS NOT NULL";

pub(super) const ROUTE_SOURCES_SQL: &str = "INSERT INTO cr_binding_route_sources
 SELECT 'source_rust_import_module_segments',blob_id,import_ordinal,module_path,import_ordinal
 FROM cr_source_imports
 UNION ALL SELECT 'cr_impl_subject_segments',blob_id,relation_key,module_path,-2-4*relation_key FROM cr_impl_sources
 WHERE subject_name IS NOT NULL
 UNION ALL SELECT 'cr_impl_trait_segments',blob_id,relation_key,module_path,-3-4*relation_key FROM cr_impl_sources
 WHERE trait_name IS NOT NULL";

pub(super) const SEGMENTS_SQL: &str = "INSERT INTO cr_binding_segments
 SELECT * FROM (
SELECT segment.blob_id,segment.import_ordinal,segment.ordinal,segment.segment
 FROM cr_source_imports source CROSS JOIN source_rust_import_module_segments segment
 ON segment.blob_id=source.blob_id AND segment.import_ordinal=source.import_ordinal
 UNION ALL SELECT segment.blob_id,-2-4*segment.relation_key,segment.ordinal,segment.segment
 FROM cr_impl_sources source CROSS JOIN cr_impl_subject_segments segment
 ON segment.blob_id=source.blob_id AND segment.relation_key=source.relation_key
 UNION ALL SELECT segment.blob_id,-3-4*segment.relation_key,segment.ordinal,segment.segment
 FROM cr_impl_sources source CROSS JOIN cr_impl_trait_segments segment
 ON segment.blob_id=source.blob_id AND segment.relation_key=source.relation_key
) WHERE true ON CONFLICT DO NOTHING";

pub(super) const MACRO_SEED_SQL: &str = "INSERT INTO cr_binding_targets
 SELECT * FROM (
SELECT owner.owner,item.namespace,item.name,owner.crate_key,item.module_path,item.name,
 0,0,'declaration',item.visibility,item.restricted_module_path
 FROM cr_macro_items item CROSS JOIN cr_identity identity
 CROSS JOIN cr_binding_owners owner ON owner.crate_key=identity.crate_key
 AND owner.module_path=item.module_path AND owner.blob_id=0 AND owner.binder_scope=0
) WHERE true ON CONFLICT DO NOTHING";

pub(super) const OPEN_NAMES_SQL: &str = "INSERT INTO cr_binding_open_names(owner,namespace,name,boundary)
 SELECT * FROM (
SELECT destination.owner,opened.namespace,COALESCE(source.bound_name,name.name),'external_declared_unindexed'
 FROM cr_binding_open_sources opened CROSS JOIN cr_binding_imports source
 ON source.blob_id=opened.blob_id AND source.import_ordinal=opened.import_ordinal AND source.module_path=opened.module_path
 CROSS JOIN cr_binding_destinations destination ON destination.blob_id=source.blob_id
 AND destination.import_ordinal=source.import_ordinal AND destination.module_path=source.module_path
 LEFT JOIN cr_binding_names name ON source.is_glob=1 AND name.owner=destination.owner AND name.namespace=opened.namespace
 LEFT JOIN cr_binding_masks mask ON mask.owner=destination.owner
 WHERE (source.is_glob=0 AND source.bound_name IS NOT NULL) OR (source.is_glob=1 AND name.name IS NOT NULL
 AND (mask.owner IS NULL OR mask.name=name.name)
 AND NOT EXISTS(SELECT 1 FROM cr_binding_targets strong WHERE strong.owner=name.owner
 AND strong.namespace=name.namespace AND strong.name=name.name AND strong.origin IN ('declaration','reexport'))
 AND NOT EXISTS(SELECT 1 FROM cr_binding_imports named WHERE named.owner=source.owner
 AND named.is_glob=0 AND named.bound_name=name.name
 AND (mask.owner IS NULL OR named.blob_id<>mask.blob_id OR named.import_ordinal<>mask.import_ordinal OR named.module_path<>mask.module_path)
 AND NOT EXISTS(SELECT 1 FROM cr_binding_import_releases_namespace absent WHERE absent.blob_id=named.blob_id
 AND absent.import_ordinal=named.import_ordinal AND absent.module_path=named.module_path AND absent.namespace=name.namespace)))
 UNION
 SELECT rhs.owner,'type',source.imported_name,'external_declared_unindexed'
 FROM cr_binding_open_sources opened CROSS JOIN cr_binding_imports source
 ON source.blob_id=opened.blob_id AND source.import_ordinal=opened.import_ordinal
 AND source.module_path=opened.module_path AND source.is_extern_crate=1 AND opened.namespace='type'
 CROSS JOIN cr_identity identity CROSS JOIN cr_binding_owners rhs
 ON rhs.crate_key=identity.crate_key AND rhs.module_path=''
 AND rhs.blob_id=0 AND rhs.binder_scope=-1 AND rhs.parent_owner IS NULL
 UNION
 SELECT name.owner,name.namespace,name.name,'workspace_local'
 FROM cr_binding_names name CROSS JOIN cr_binding_inventory_openness opened
 ON opened.owner=name.owner AND opened.namespace=name.namespace
) WHERE true ON CONFLICT DO NOTHING";

const ADVANCE_DELTA_SQL: &str = "DELETE FROM cr_binding_delta;
 INSERT INTO cr_binding_delta SELECT * FROM cr_binding_delta_next;
 DELETE FROM cr_binding_delta_next;
 DELETE FROM cr_binding_path_delta;
 INSERT INTO cr_binding_path_delta SELECT * FROM cr_binding_path_next;
 DELETE FROM cr_binding_path_next;
 DELETE FROM cr_binding_name_delta;
 INSERT INTO cr_binding_name_delta SELECT * FROM cr_binding_name_next;
 DELETE FROM cr_binding_name_next;
 DELETE FROM cr_binding_lookup_new;";

pub(super) static FOREIGN_MACRO_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    super::captured_statement_sql(
        super::foreign_capture::Reader::BindingMacro,
        include_str!("rust_crate_captured_binding_macro_writer.sql"),
    )
});
// Presence is independent of the publication frontier. A determined named
// source with an endpoint queued for publication still blocks every glob in
// that namespace; absence is concluded only after both facts are settled.
pub(super) const PRESENT_SQL: &str = "INSERT INTO cr_binding_import_present
 SELECT * FROM (
SELECT explicit_extern.blob_id,explicit_extern.import_ordinal,explicit_extern.module_path,'type'
 FROM cr_binding_imports explicit_extern INDEXED BY cr_binding_imports_extern
 WHERE explicit_extern.is_extern_crate=1 AND explicit_extern.bound_name IS NOT NULL
 UNION
SELECT source.blob_id,source.import_ordinal,source.module_path,target.namespace
 FROM cr_binding_imports source
 CROSS JOIN cr_binding_paths path ON path.blob_id=source.blob_id
 AND path.import_ordinal=source.import_ordinal AND path.module_path=source.module_path
 AND path.position=source.segments
 CROSS JOIN cr_binding_delta_reads target ON target.blob_id=path.blob_id AND target.import_ordinal=path.import_ordinal
 AND target.module_path=path.module_path AND target.position=path.position AND target.name=source.imported_name
 CROSS JOIN cr_binding_owners owner ON owner.owner=source.owner
 CROSS JOIN cr_binding_owners exporting ON exporting.owner=target.owner
 WHERE source.is_glob=0 AND source.bound_name IS NOT NULL
 AND (target.visibility='public' OR (owner.crate_key=exporting.crate_key
 AND (owner.module_path=CASE target.visibility WHEN 'private' THEN exporting.module_path
 WHEN 'crate' THEN 'crate' ELSE target.restricted_module_path END
 OR substr(owner.module_path,1,length(CASE target.visibility WHEN 'private' THEN exporting.module_path
 WHEN 'crate' THEN 'crate' ELSE target.restricted_module_path END)+2)=
 CASE target.visibility WHEN 'private' THEN exporting.module_path
 WHEN 'crate' THEN 'crate' ELSE target.restricted_module_path END || '::')))
) WHERE true ON CONFLICT DO NOTHING";

pub(super) static FOREIGN_ROOT_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    super::captured_statement_sql(
        super::foreign_capture::Reader::BindingRoot,
        include_str!("rust_crate_captured_binding_root_writer.sql"),
    )
});
// Each row depends on one name and on gaps, owners and foreign crates that
// are fixed while the fixpoint runs, so only the names a pass queued need
// reading. Every name reaches cr_binding_name_delta through its insert trigger.
pub(super) static GAP_NAMES_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    super::captured_statement_sql(
        super::foreign_capture::Reader::GapNames,
        include_str!("rust_crate_captured_gap_names_writer.sql"),
    )
});
pub(super) const MASK_OWNERS_SQL: &str = "INSERT INTO cr_binding_owners(crate_key,module_path,blob_id,binder_scope,parent_owner)
 SELECT owner.crate_key,owner.module_path,owner.blob_id,-1-row_number() OVER(ORDER BY source.blob_id,source.import_ordinal,source.module_path),owner.parent_owner
 FROM cr_binding_imports source CROSS JOIN cr_binding_owners owner ON owner.owner=source.owner
 WHERE source.is_glob=0 AND source.bound_name IS NOT NULL";

pub(super) const MASKS_SQL: &str = "INSERT INTO cr_binding_masks
 SELECT masked.owner,source.owner,source.blob_id,source.import_ordinal,source.module_path,source.bound_name
 FROM (SELECT source.*, -1-row_number() OVER(ORDER BY blob_id,import_ordinal,module_path) AS mask_scope
 FROM cr_binding_imports source WHERE source.is_glob=0 AND source.bound_name IS NOT NULL) source
 CROSS JOIN cr_binding_owners base ON base.owner=source.owner
 CROSS JOIN cr_binding_owners masked ON masked.crate_key=base.crate_key AND masked.module_path=base.module_path
 AND masked.blob_id=base.blob_id AND masked.binder_scope=source.mask_scope";

pub(super) const DESTINATIONS_SQL: &str = "INSERT INTO cr_binding_destinations
 SELECT blob_id,import_ordinal,module_path,owner,is_glob FROM cr_binding_imports
 UNION SELECT source.blob_id,source.import_ordinal,source.module_path,mask.owner,source.is_glob
 FROM cr_binding_masks mask CROSS JOIN cr_binding_imports source ON source.owner=mask.base_owner
 WHERE (source.is_glob=1 OR source.bound_name=mask.name)
 AND (source.blob_id<>mask.blob_id OR source.import_ordinal<>mask.import_ordinal OR source.module_path<>mask.module_path)";

pub(super) const MASK_SEED_SQL: &str = "INSERT INTO cr_binding_targets
 SELECT * FROM (
SELECT mask.owner,target.namespace,target.name,target.target_crate_key,target.target_module_path,target.target_name,
 target.declaration_blob_id,target.declaration_site,target.origin,target.visibility,target.restricted_module_path
 FROM cr_binding_masks mask CROSS JOIN cr_binding_targets target ON target.owner=mask.base_owner
 AND target.name=mask.name AND target.origin='declaration'
) WHERE true ON CONFLICT DO NOTHING";

pub(super) const LOOKUPS_SQL: &str = "INSERT INTO cr_binding_lookups
 SELECT * FROM (
SELECT path.blob_id,path.import_ordinal,path.module_path,path.position,
 CASE WHEN path.owner=source.owner AND name.name=source.bound_name THEN COALESCE(mask.owner,path.owner) ELSE path.owner END,
 name.namespace,name.name
 FROM cr_binding_path_delta path CROSS JOIN cr_binding_imports source
 ON source.blob_id=path.blob_id AND source.import_ordinal=path.import_ordinal AND source.module_path=path.module_path
 LEFT JOIN cr_binding_masks mask ON mask.blob_id=source.blob_id AND mask.import_ordinal=source.import_ordinal AND mask.module_path=source.module_path
 CROSS JOIN (SELECT path.blob_id,path.import_ordinal,path.module_path,path.position,'type' AS namespace,segment.segment AS name
 FROM cr_binding_path_delta path CROSS JOIN cr_binding_segments segment ON segment.blob_id=path.blob_id
 AND segment.import_ordinal=path.import_ordinal AND segment.ordinal=path.position WHERE segment.segment NOT IN ('crate','self','super')
 UNION SELECT path.blob_id,path.import_ordinal,path.module_path,path.position,namespace.value,source.imported_name
 FROM cr_binding_path_delta path CROSS JOIN cr_binding_imports source ON source.blob_id=path.blob_id
 AND source.import_ordinal=path.import_ordinal AND source.module_path=path.module_path AND path.position=source.segments
 CROSS JOIN json_each('[\"type\",\"value\",\"macro\"]') namespace WHERE source.is_glob=0 AND source.imported_name IS NOT NULL) name
 ON name.blob_id=path.blob_id AND name.import_ordinal=path.import_ordinal AND name.module_path=path.module_path AND name.position=path.position
) WHERE true ON CONFLICT DO NOTHING";

// Node ids follow the names' key order, whichever index the planner reads.
pub(super) const NODES_SQL: &str =
    "INSERT INTO cr_binding_nodes(owner,namespace,name) SELECT * FROM (
SELECT owner,namespace,name FROM cr_binding_names ORDER BY owner,namespace,name
) WHERE true ON CONFLICT DO NOTHING";

// The external-root arm makes a name bound by an import rooted at an unindexed
// crate wait for that root lookup. A glob binds every name of its destination,
// including the root spelling itself; the root never waits on its own import,
// since an import's path cannot resolve through that import's result (#6136:
// `use std::..::*` left `std` and every glob name pending as a cycle).
// Beyond that self-root case, a glob's contribution to a name that another
// import of the same module uses as such a first segment does not wait
// either: rustc resolves an import's path without the import itself, and a
// glob that supplied another import's extern root would be rejected (E0659, a
// glob against an outer scope during import resolution). Otherwise
// `use std::x::*; use dep::y::*;` makes `std` and `dep` wait on each other's
// absence, a cycle that never closes.
pub(super) const DEPENDENCIES_SQL: &str = "INSERT INTO cr_binding_edges
 WITH import_names AS MATERIALIZED (
 -- A destination name an import can bind, with whether it carries the
 -- import's ambiguity. The flag does not depend on the lookup, so it is
 -- computed once here instead of once per lookup position below.
 -- A glob binds every name of its destination; a named import binds only its
 -- own name, which cr_binding_names_name seeks instead of scanning the owner.
 SELECT destination.owner,name.namespace,name.name,source.blob_id,source.import_ordinal,
 source.module_path,source.segments,source.is_extern_crate,1 AS is_glob,EXISTS(
 SELECT 1 FROM cr_binding_paths terminal CROSS JOIN cr_binding_carries carried
 ON carried.owner=destination.owner AND carried.target_owner=terminal.owner
 AND carried.namespace=name.namespace AND carried.name=name.name
 WHERE terminal.blob_id=source.blob_id AND terminal.import_ordinal=source.import_ordinal
 AND terminal.module_path=source.module_path AND terminal.position=source.segments) AS propagates_ambiguity
 FROM cr_binding_destinations destination CROSS JOIN cr_binding_imports source
 ON source.blob_id=destination.blob_id AND source.import_ordinal=destination.import_ordinal AND source.module_path=destination.module_path
 CROSS JOIN cr_binding_names name ON name.owner=destination.owner
 WHERE source.is_glob=1 AND NOT EXISTS(SELECT 1 FROM cr_binding_targets item WHERE item.owner=name.owner
 AND item.namespace=name.namespace AND item.name=name.name AND item.origin IN ('declaration','reexport'))
 UNION ALL
 SELECT destination.owner,name.namespace,name.name,source.blob_id,source.import_ordinal,
 source.module_path,source.segments,source.is_extern_crate,0,1
 FROM cr_binding_destinations destination CROSS JOIN cr_binding_imports source
 ON source.blob_id=destination.blob_id AND source.import_ordinal=destination.import_ordinal AND source.module_path=destination.module_path
 CROSS JOIN cr_binding_names name INDEXED BY cr_binding_names_name
 ON name.owner=destination.owner AND name.name=source.bound_name
 WHERE source.is_glob=0 AND NOT EXISTS(SELECT 1 FROM cr_binding_targets item WHERE item.owner=name.owner
 AND item.namespace=name.namespace AND item.name=name.name AND item.origin='declaration')
 ), dependencies(owner,namespace,name,target_owner,target_namespace,target_name,negative,propagates_ambiguity) AS (
 SELECT glob.owner,name.namespace,name.name,glob.target_owner,name.namespace,name.name,0,
 EXISTS(SELECT 1 FROM cr_binding_carries carried WHERE carried.owner=glob.owner
 AND carried.target_owner=glob.target_owner AND carried.namespace=name.namespace AND carried.name=name.name)
 FROM cr_binding_globs glob CROSS JOIN cr_binding_names name ON name.owner=glob.owner
 WHERE NOT EXISTS(SELECT 1 FROM cr_binding_targets strong WHERE strong.owner=glob.owner
 AND strong.namespace=name.namespace AND strong.name=name.name AND strong.origin IN ('declaration','reexport'))
 UNION SELECT candidate.owner,candidate.namespace,candidate.name,lookup.owner,lookup.namespace,lookup.name,0,
 candidate.propagates_ambiguity
 FROM import_names candidate CROSS JOIN cr_binding_lookups lookup ON lookup.blob_id=candidate.blob_id
 AND lookup.import_ordinal=candidate.import_ordinal AND lookup.module_path=candidate.module_path
 AND (lookup.position<candidate.segments OR lookup.namespace=candidate.namespace)
 UNION SELECT name.owner,name.namespace,name.name,lookup.owner,lookup.namespace,lookup.name,1,0
 FROM cr_binding_names name LEFT JOIN cr_binding_masks mask ON mask.owner=name.owner
 CROSS JOIN cr_binding_imports blocker ON blocker.owner=COALESCE(mask.base_owner,name.owner)
 AND blocker.is_glob=0 AND blocker.bound_name=name.name
 CROSS JOIN cr_binding_lookups lookup ON lookup.blob_id=blocker.blob_id AND lookup.import_ordinal=blocker.import_ordinal
 AND lookup.module_path=blocker.module_path AND (lookup.position<blocker.segments OR lookup.namespace=name.namespace)
 WHERE (mask.owner IS NULL OR blocker.blob_id<>mask.blob_id OR blocker.import_ordinal<>mask.import_ordinal OR blocker.module_path<>mask.module_path)
 AND (EXISTS(SELECT 1 FROM cr_binding_globs glob WHERE glob.owner=name.owner)
 OR (name.namespace='type' AND EXISTS(SELECT 1 FROM cr_dependencies dependency WHERE dependency.extern_name=name.name)))
 AND NOT EXISTS(SELECT 1 FROM cr_binding_targets strong WHERE strong.owner=name.owner AND strong.namespace=name.namespace
 AND strong.name=name.name AND strong.origin IN ('declaration','reexport'))
 UNION SELECT candidate.owner,candidate.namespace,candidate.name,lookup.owner,'type',lookup.name,1,0
 FROM import_names candidate CROSS JOIN cr_binding_lookups lookup ON lookup.blob_id=candidate.blob_id
 AND lookup.import_ordinal=candidate.import_ordinal AND lookup.module_path=candidate.module_path
 AND lookup.position=0 AND lookup.namespace='type'
 WHERE candidate.is_extern_crate=0 AND (lookup.name IN ('std','core','alloc') OR EXISTS(SELECT 1 FROM cr_dependencies dependency
 WHERE dependency.extern_name=lookup.name AND dependency.dependency_crate_key IS NULL))
 AND (candidate.segments>0 OR candidate.namespace='type')
 AND NOT (candidate.owner=lookup.owner AND candidate.namespace='type' AND candidate.name=lookup.name)
 AND NOT (candidate.is_glob=1 AND candidate.namespace='type' AND EXISTS(SELECT 1 FROM cr_binding_lookups root
 CROSS JOIN cr_binding_destinations importing ON importing.blob_id=root.blob_id
 AND importing.import_ordinal=root.import_ordinal AND importing.module_path=root.module_path
 WHERE root.owner=candidate.owner AND root.position=0 AND root.namespace='type' AND root.name=candidate.name
 AND (root.name IN ('std','core','alloc') OR EXISTS(SELECT 1 FROM cr_dependencies dependency
 WHERE dependency.extern_name=root.name AND dependency.dependency_crate_key IS NULL))))
 UNION SELECT candidate.owner,candidate.namespace,candidate.name,context.parent_owner,'type',lookup.name,1,0
 FROM import_names candidate CROSS JOIN cr_binding_lookups lookup ON lookup.blob_id=candidate.blob_id
 AND lookup.import_ordinal=candidate.import_ordinal AND lookup.module_path=candidate.module_path
 AND lookup.position=0 AND lookup.namespace='type'
 CROSS JOIN cr_binding_owners context ON context.owner=lookup.owner
 WHERE candidate.is_extern_crate=0 AND context.parent_owner IS NOT NULL
 AND EXISTS(SELECT 1 FROM cr_dependencies dependency
 WHERE dependency.extern_name=lookup.name AND dependency.dependency_crate_key IS NOT NULL)
 AND (candidate.segments>0 OR candidate.namespace='type')
 AND NOT EXISTS(SELECT 1 FROM cr_binding_targets strong WHERE strong.owner=lookup.owner
 AND strong.namespace='type' AND strong.name=lookup.name AND strong.origin IN ('declaration','reexport'))
 UNION SELECT name.owner,name.namespace,name.name,owner.parent_owner,name.namespace,name.name,0,1
 FROM cr_binding_names name CROSS JOIN cr_binding_owners owner ON owner.owner=name.owner
 WHERE owner.parent_owner IS NOT NULL AND NOT EXISTS(SELECT 1 FROM cr_binding_targets own WHERE own.owner=name.owner
 AND own.namespace=name.namespace AND own.name=name.name))
 SELECT source.node,target.node,dependency.negative,dependency.propagates_ambiguity FROM dependencies dependency
 CROSS JOIN cr_binding_nodes source ON source.owner=dependency.owner AND source.namespace=dependency.namespace AND source.name=dependency.name
 CROSS JOIN cr_binding_nodes target ON target.owner=dependency.target_owner AND target.namespace=dependency.target_namespace AND target.name=dependency.target_name
 WHERE true ON CONFLICT(source,target,negative) DO UPDATE
 SET propagates_ambiguity=MAX(cr_binding_edges.propagates_ambiguity,excluded.propagates_ambiguity)";

pub(super) const CLEAR_EDGES_SQL: &str = "DELETE FROM cr_binding_edges";
pub(super) const CLEAR_COMPONENTS_SQL: &str = "DELETE FROM cr_binding_components";
pub(super) const INSERT_COMPONENT_SQL: &str = "INSERT INTO cr_binding_components VALUES(?1,?2)";

// The first arm opens an explicit extern declaration that the compile
// inventory cannot index, which keeps its own name's lookup open. An ordinary
// import whose root resolves to that unrenamed declaration, in its own owner
// or through enclosing block owners that neither bind the name nor import a
// glob, reading a mask owner's surviving base-owner imports like every other
// lookup. The walk runs only when an unrenamed extern declaration of the root
// name exists, and every probe is keyed, so ordinary imports keep their
// keyed path (`extern crate core; fn f() { use core::marker::Send as Marker; }`), still
// names the unindexed crate it binds, so it opens with its full path like a
// sysroot root whose lookup completed. A renamed declaration (`extern crate dep as core;`) does not: its
// spelling is not the crate's identity (#14436).
pub(super) const SOURCE_OPEN_SQL: &str = "INSERT INTO cr_binding_open_sources
 SELECT * FROM (
SELECT explicit_extern.blob_id,explicit_extern.import_ordinal,explicit_extern.module_path,'type'
 FROM cr_binding_imports explicit_extern INDEXED BY cr_binding_imports_extern
 WHERE explicit_extern.is_extern_crate=1
 AND NOT EXISTS(SELECT 1 FROM cr_binding_extern_inventory inventory
 WHERE inventory.extern_name=explicit_extern.imported_name)
 UNION
SELECT source.blob_id,source.import_ordinal,source.module_path,namespace.value
 FROM cr_binding_imports source CROSS JOIN cr_binding_lookups lookup
 ON lookup.blob_id=source.blob_id AND lookup.import_ordinal=source.import_ordinal
 AND lookup.module_path=source.module_path AND lookup.position=0 AND lookup.namespace='type'
 CROSS JOIN json_each('[\"type\",\"value\",\"macro\"]') namespace
 WHERE source.is_extern_crate=0 AND (source.segments>0 OR namespace.value='type')
 AND (EXISTS(SELECT 1 FROM cr_binding_complete done WHERE done.owner=lookup.owner
 AND done.namespace='type' AND done.name=lookup.name)
 OR (EXISTS(SELECT 1 FROM cr_binding_imports candidate INDEXED BY cr_binding_imports_extern
 WHERE candidate.imported_name=lookup.name AND candidate.bound_name=lookup.name
 AND candidate.is_extern_crate=1)
 AND EXISTS(WITH RECURSIVE visible(owner) AS (SELECT lookup.owner
 UNION SELECT scope.parent_owner FROM visible CROSS JOIN cr_binding_owners scope ON scope.owner=visible.owner
 LEFT JOIN cr_binding_masks mask ON mask.owner=visible.owner
 WHERE scope.parent_owner IS NOT NULL
 AND NOT EXISTS(SELECT 1 FROM cr_binding_imports own INDEXED BY cr_binding_imports_owner
 WHERE own.owner=COALESCE(mask.base_owner,visible.owner) AND own.bound_name=lookup.name
 AND (mask.owner IS NULL OR own.blob_id<>mask.blob_id OR own.import_ordinal<>mask.import_ordinal
 OR own.module_path<>mask.module_path))
 AND NOT EXISTS(SELECT 1 FROM cr_binding_destinations glob INDEXED BY cr_binding_destinations_glob_owner
 WHERE glob.owner=visible.owner AND glob.is_glob=1)
 AND NOT EXISTS(SELECT 1 FROM cr_binding_targets own WHERE own.owner=visible.owner
 AND own.namespace='type' AND own.name=lookup.name))
 SELECT 1 FROM visible LEFT JOIN cr_binding_masks mask ON mask.owner=visible.owner
 CROSS JOIN cr_binding_imports explicit_extern INDEXED BY cr_binding_imports_extern
 ON explicit_extern.imported_name=lookup.name AND explicit_extern.bound_name=lookup.name
 AND explicit_extern.is_extern_crate=1 AND explicit_extern.owner=COALESCE(mask.base_owner,visible.owner)
 WHERE NOT EXISTS(SELECT 1 FROM cr_binding_extern_inventory inventory
 WHERE inventory.extern_name=explicit_extern.imported_name)
 AND NOT EXISTS(SELECT 1 FROM cr_binding_imports own INDEXED BY cr_binding_imports_owner
 WHERE own.owner=explicit_extern.owner AND own.bound_name=lookup.name AND own.is_extern_crate=0
 AND (mask.owner IS NULL OR own.blob_id<>mask.blob_id OR own.import_ordinal<>mask.import_ordinal
 OR own.module_path<>mask.module_path)))))
 AND (lookup.name IN ('std','core','alloc') OR EXISTS(SELECT 1 FROM cr_dependencies dependency
 WHERE dependency.extern_name=lookup.name AND dependency.dependency_crate_key IS NULL))
 AND NOT EXISTS(SELECT 1 FROM cr_binding_targets strong WHERE strong.owner=lookup.owner
 AND strong.namespace='type' AND strong.name=lookup.name AND strong.origin IN ('declaration','reexport'))
) WHERE true ON CONFLICT DO NOTHING";

// An opaque known macro can mention a binding the crate's glob currently
// supplies. Its structured transcriber identifiers are a conservative name
// inventory, not replayed declarations. Explicit item/named bindings still win.
//
// The rows are monotone, so the absence of a named binding must be read from
// settled facts. Run it only once propagation has quiesced, never inside the
// propagation passes: IMPORT_COMPLETE_SQL can mark a named import complete in
// the pass that writes its terminal path, before LOOKUPS_SQL has materialized
// that path's terminal lookups and before PRESENT_SQL has seen the target
// they read. Read mid-pass, `use crate::{Adaptor, TestOutput};` in a module
// with an open macro inventory looked complete with nothing present, and the
// explicitly imported type alias was opened (#6136). At quiescence every
// admitted target has passed through PRESENT_SQL, and COMPLETE_SQL and
// PENDING_SQL.as_str(), the only readers of open names, run after it.
pub(super) const MACRO_OPEN_NAMES_SQL: &str = "INSERT INTO cr_binding_open_names(owner,namespace,name,inventory)
 SELECT * FROM (
SELECT name.owner,name.namespace,name.name,
 CASE WHEN owner.crate_key=(SELECT crate_key FROM cr_identity) THEN gap.detail ELSE 'null' END
 FROM cr_binding_names name CROSS JOIN cr_binding_owners owner ON owner.owner=name.owner
 CROSS JOIN cr_gaps gap ON gap.gap_kind='open_export_inventory' AND gap.subject=owner.module_path
 CROSS JOIN source_rust_macro_definitions definition ON definition.blob_id=json_extract(gap.detail,'$.member_blob')
 CROSS JOIN source_declaration_units mapping ON mapping.blob_id=definition.blob_id AND mapping.declaration_id=definition.declaration_id
 CROSS JOIN code_units unit ON unit.blob_id=mapping.blob_id AND unit.unit_key=mapping.unit_key AND unit.identifier=json_extract(gap.detail,'$.macro')
 CROSS JOIN source_rust_macro_arms arm ON arm.blob_id=definition.blob_id AND arm.declaration_id=definition.declaration_id
 CROSS JOIN json_each(arm.transcriber_identifiers) identifier ON identifier.value=name.name
 WHERE owner.blob_id=0 AND owner.binder_scope=0
 AND json_extract(gap.detail,'$.reason')='UnsupportedMacroGeneratedModule'
 AND NOT EXISTS(SELECT 1 FROM cr_binding_targets item WHERE item.owner=name.owner AND item.namespace=name.namespace
 AND item.name=name.name AND item.origin IN ('declaration','reexport'))
 AND NOT EXISTS(SELECT 1 FROM cr_binding_imports named WHERE named.owner=name.owner AND named.is_glob=0 AND named.bound_name=name.name
 AND NOT EXISTS(SELECT 1 FROM cr_binding_import_releases_namespace absent WHERE absent.blob_id=named.blob_id AND absent.import_ordinal=named.import_ordinal
 AND absent.module_path=named.module_path AND absent.namespace=name.namespace))
) WHERE true ON CONFLICT DO NOTHING";

#[cfg(test)]
mod edge_input_tests {
    use super::*;
    use crate::analyzer::store::AnalyzerStore;
    use std::collections::BTreeSet;

    use brokk_bifrost_test_macros::hardwon;

    // #12898: the statement ran for every edit and took ~24 s with no result
    // because it scanned every captured row for every binding node. It must
    // start from the captured hits and seek the owners and nodes they name, in
    // both statistics states (the temp relations carry no statistics).
    #[test]
    #[hardwon(
        "#12898: the uncertain-binding writer scanned captured rows per node, 24 s for zero rows"
    )]
    fn uncertain_writer_starts_from_captured_hits() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        super::super::prepare_tables(&conn).unwrap();
        let foreign = [7_u8; 32];
        let target = [9_u8; 32];
        let mut node = 0_i64;
        for module in 0..20_i64 {
            conn.execute(
                "INSERT INTO cr_binding_owners VALUES(?1,?2,?3,0,0,NULL,0)",
                rusqlite::params![module + 1, foreign.as_slice(), format!("crate::m{module}")],
            )
            .unwrap();
            for item in 0..50_i64 {
                node += 1;
                conn.execute(
                    "INSERT INTO cr_binding_nodes VALUES(?1,?2,'type',?3)",
                    rusqlite::params![node, module + 1, format!("n{item}")],
                )
                .unwrap();
            }
        }
        let target_hex: String = target.iter().map(|byte| format!("{byte:02x}")).collect();
        let check_plan = |state: &str| {
            let plan = crate::analyzer::store::planner_statistics::pinned_plans::plan_rows_for_sql(
                &conn,
                UNCERTAIN_SQL.as_str(),
                &[],
            )
            .unwrap();
            assert!(
                plan.iter().any(|step| step.contains(
                    "SEARCH node USING COVERING INDEX sqlite_autoindex_cr_binding_nodes_1 (owner=? AND namespace=?)"
                )) && plan.iter().any(|step| step.contains(
                    "SEARCH owner USING COVERING INDEX sqlite_autoindex_cr_binding_owners_1 (crate_key=?)"
                )) && !plan.iter().any(|step| step.contains("AUTOMATIC")
                    || step.starts_with("SCAN node")
                    || step.starts_with("SCAN owner")),
                "{state}: the captured hits must drive seeks of owners and nodes: {plan:?}"
            );
        };
        for state in brokk_bifrost_core::cache_gc::PlannerStatisticsState::BOTH {
            state.install(&conn);
            check_plan(&state.to_string());
        }
        brokk_bifrost_core::cache_gc::refresh_planner_statistics(&conn).unwrap();
        check_plan("bounded refresh");
        let uncertain_reader = super::super::foreign_capture::Reader::Uncertain;
        let target_hex_ref = target_hex.as_str();
        let run = |hits: &[(i64, i64)]| {
            use super::super::foreign_capture::{CapturedRow, KeyCapture, LookupKey, Witness};
            let captures: Vec<KeyCapture> = (0..20_i64)
                .flat_map(|module| {
                    (0..50_i64).map(move |item| {
                        let rows = if hits.contains(&(module, item)) {
                            vec![CapturedRow {
                                canonical: Vec::new(),
                                execution: vec![
                                    serde_json::json!(target_hex_ref),
                                    serde_json::json!("crate::t"),
                                    serde_json::json!("T"),
                                ],
                            }]
                        } else {
                            Vec::new()
                        };
                        KeyCapture {
                            key: LookupKey::BindingSubject {
                                unit_key: foreign,
                                subject: format!("crate::m{module}::n{item}"),
                                namespace: "type".into(),
                            },
                            rows,
                        }
                    })
                })
                .collect();
            let witnesses = vec![Witness {
                reader: uncertain_reader,
                unit_key: foreign,
                captures,
                digest: [0; 32],
            }];
            conn.execute("DELETE FROM cr_binding_uncertain", [])
                .unwrap();
            conn.execute(
                "DELETE FROM temp.cr_captured_foreign WHERE reader=?1",
                [uncertain_reader.family_index() as i64],
            )
            .unwrap();
            uncertain_reader
                .populate_temp_primary(
                    &conn,
                    &witnesses,
                    &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                    &crate::CancellationToken::default(),
                )
                .unwrap();
            conn.execute(UNCERTAIN_SQL.as_str(), []).unwrap();
            conn.prepare(
                "SELECT node,hex(target_crate_key),target_module_path,target_name
                 FROM cr_binding_uncertain ORDER BY node",
            )
            .unwrap()
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
        };
        assert!(run(&[]).is_empty());
        // Module 2 item 3 is node 2*50+3+1; module 19 item 49 is the last node.
        assert_eq!(
            run(&[(2, 3), (19, 49)]),
            vec![
                (
                    104,
                    target_hex.to_uppercase(),
                    "crate::t".into(),
                    "T".into()
                ),
                (
                    1000,
                    target_hex.to_uppercase(),
                    "crate::t".into(),
                    "T".into()
                ),
            ]
        );
    }

    #[test]
    #[hardwon(
        "#14219: a lossy CAST could make a wrong-typed captured value join a row it did not join before"
    )]
    fn uncertain_writer_ignores_wrong_typed_captured_hit() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        super::super::prepare_tables(&conn).unwrap();
        let foreign = [7_u8; 32];
        let target = [9_u8; 32];
        conn.execute(
            "INSERT INTO cr_binding_owners VALUES(1,?1,'crate',0,0,NULL,0)",
            [foreign.as_slice()],
        )
        .unwrap();
        conn.execute("INSERT INTO cr_binding_nodes VALUES(1,1,'type','n')", [])
            .unwrap();
        let hex: String = foreign.iter().map(|byte| format!("{byte:02x}")).collect();
        let target_hex: String = target.iter().map(|byte| format!("{byte:02x}")).collect();
        let payload = |hit: serde_json::Value| {
            serde_json::json!([[
                [hex, "subject", "crate::n", "type", null],
                hit,
                [target_hex, "crate::t", "T"]
            ]])
        };
        let uncertain_oracle_sql = super::super::captured_writer_json_oracle_sql(
            super::super::foreign_capture::Reader::Uncertain,
            UNCERTAIN_SQL.as_str(),
        );
        let matched = |hit: serde_json::Value| {
            let rows = serde_json::json!([[
                [hex, "subject", "crate::n", "type", null],
                hit,
                [target_hex, "crate::t", "T"]
            ]]);
            conn.execute("DELETE FROM cr_binding_uncertain", [])
                .unwrap();
            conn.execute(
                &uncertain_oracle_sql,
                rusqlite::named_params! {":foreign_rows": rows.to_string()},
            )
            .unwrap();
            conn.query_row("SELECT count(*) FROM cr_binding_uncertain", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
        };
        // A wrong-typed guarded column must fail the payload, not read as a
        // miss: a writer could take a missing row for an absence.
        let uncertain = super::super::foreign_capture::Reader::Uncertain;
        for good in [serde_json::json!(true), serde_json::json!(1)] {
            uncertain
                .validate_rows(payload(good).as_array().unwrap())
                .unwrap();
        }
        for wrong in [
            serde_json::json!("1"),
            serde_json::json!(1.5),
            serde_json::Value::Null,
        ] {
            let error = uncertain
                .validate_rows(payload(wrong.clone()).as_array().unwrap())
                .expect_err("wrong-typed _hit must fail the payload");
            assert!(error.to_string().contains("wrong-typed"), "{error}");
        }
        let containers = super::super::foreign_capture::Reader::Containers;
        let container = |summary: serde_json::Value| {
            vec![serde_json::json!([
                [hex, "module", "crate"],
                true,
                [summary, "crate"]
            ])]
        };
        // Good, null and missing guarded values pass; wrong-typed ones fail.
        for good in [
            serde_json::json!(7),
            serde_json::json!(true),
            serde_json::Value::Null,
        ] {
            containers.validate_rows(&container(good)).unwrap();
        }
        containers
            .validate_rows(&[serde_json::json!([[hex, "module", "crate"], true, []])])
            .unwrap();
        for wrong in [serde_json::json!("7"), serde_json::json!(7.5)] {
            containers
                .validate_rows(&container(wrong.clone()))
                .expect_err("wrong-typed execution integer must fail the payload");
        }
        // The encoder writes JSON booleans (and SQL integers) for the hit flag.
        assert_eq!(matched(serde_json::json!(true)), 1);
        assert_eq!(matched(serde_json::json!(1)), 1);
        // A CAST to INTEGER would turn each of these into 1 and join the row.
        for wrong in [
            serde_json::json!("1"),
            serde_json::json!(1.5),
            serde_json::json!("1abc"),
            serde_json::json!(false),
            serde_json::Value::Null,
        ] {
            assert_eq!(matched(wrong.clone()), 0, "hit {wrong:?} must not join");
        }
    }
    #[test]
    #[hardwon("#12898: completed prefixes were rescanned quadratically along long import paths")]
    fn completion_path_chain_vm_steps_scale_with_dirty_prefixes() {
        let mut measurements = Vec::new();
        for length in [256_i64, 512] {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            super::super::prepare_tables(&conn).unwrap();
            conn.execute("INSERT INTO cr_binding_imports VALUES(1,0,'crate',1,0,'item','item','private',NULL,?1,0)", [length]).unwrap();
            for position in 0..length {
                conn.execute(
                    "INSERT INTO cr_binding_segments VALUES(1,0,?1,'segment')",
                    [position],
                )
                .unwrap();
            }
            conn.execute(SEED_PATH_COMPLETE_SQL, []).unwrap();
            let mut steps = 0_u64;
            for _ in 0..=length + 1 {
                conn.execute_batch(ADVANCE_PATH_COMPLETION_SQL).unwrap();
                let (paths, path_steps) =
                    super::super::execute_with_vm_steps(&conn, PATH_COMPLETE_SQL, []).unwrap();
                conn.execute_batch(ADVANCE_IMPORT_COMPLETION_SQL).unwrap();
                let (imports, import_steps) =
                    super::super::execute_with_vm_steps(&conn, IMPORT_COMPLETE_SQL, []).unwrap();
                steps += path_steps + import_steps;
                if paths + imports == 0 {
                    break;
                }
            }
            let prefixes: i64 = conn
                .query_row("SELECT count(*) FROM cr_binding_path_complete", [], |row| {
                    row.get(0)
                })
                .unwrap();
            let completed: i64 = conn
                .query_row(
                    "SELECT count(*) FROM cr_binding_import_complete",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                prefixes,
                length + 1,
                "vacuous prefixes close without lookups"
            );
            assert_eq!(completed, 3, "the terminal import closes in all namespaces");
            eprintln!("completion-path-scale length={length} vm_steps={steps}");
            measurements.push(steps);
        }
        assert!(
            measurements[1] < measurements[0] * 5 / 2,
            "doubling a path must not quadruple completion VM steps: {measurements:?}"
        );
    }

    #[test]
    fn completion_notifies_waiting_prefixes_after_target_closure() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        super::super::prepare_tables(&conn).unwrap();
        conn.execute_batch(
            "INSERT INTO cr_binding_imports VALUES(1,0,'crate',1,0,'item','item','private',NULL,1,0);
            INSERT INTO cr_binding_segments VALUES(1,0,0,'segment');
            INSERT INTO cr_binding_lookups VALUES(1,0,'crate',0,7,'type','segment');
            INSERT INTO cr_binding_lookups VALUES(1,0,'crate',1,8,'value','item');",
        )
        .unwrap();
        conn.execute(SEED_PATH_COMPLETE_SQL, []).unwrap();
        conn.execute_batch(ADVANCE_PATH_COMPLETION_SQL).unwrap();
        assert_eq!(conn.execute(PATH_COMPLETE_SQL, []).unwrap(), 0);
        // No new paths or lookups: only completion of the old requested name.
        conn.execute(
            "INSERT INTO cr_binding_complete VALUES(7,'type','segment')",
            [],
        )
        .unwrap();
        conn.execute_batch(ADVANCE_PATH_COMPLETION_SQL).unwrap();
        assert_eq!(conn.execute(PATH_COMPLETE_SQL, []).unwrap(), 1);
        conn.execute_batch(ADVANCE_IMPORT_COMPLETION_SQL).unwrap();
        assert_eq!(conn.execute(IMPORT_COMPLETE_SQL, []).unwrap(), 2);
        conn.execute(
            "INSERT INTO cr_binding_complete VALUES(8,'value','item')",
            [],
        )
        .unwrap();
        conn.execute_batch(ADVANCE_IMPORT_COMPLETION_SQL).unwrap();
        assert_eq!(conn.execute(IMPORT_COMPLETE_SQL, []).unwrap(), 1);
    }

    /// The tables a statement reads and writes, as SQLite reports them while
    /// compiling it, through the views it expands and the triggers it fires.
    fn accesses(conn: &Connection, sql: &str) -> (BTreeSet<String>, BTreeSet<String>) {
        crate::analyzer::store::connection_authorizer::record_accesses(conn, sql)
    }

    // The fixpoint skips rebuilding edges after a round whose passes wrote no
    // edge input. A pass statement flagged false that does write one would
    // leave the edges stale silently, so the flags are checked against SQLite.
    #[test]
    fn pass_statements_name_their_edge_inputs() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        super::super::prepare_tables(&conn).unwrap();
        let mut edge_inputs = accesses(&conn, NODES_SQL).0;
        edge_inputs.extend(accesses(&conn, DEPENDENCIES_SQL).0);
        let names = query_registry();
        let mismatched = PASS_STATEMENTS
            .iter()
            .filter_map(|&(sql, flagged)| {
                let writes = accesses(&conn, sql).1;
                let actual = writes.iter().any(|table| edge_inputs.contains(table));
                let name = names
                    .iter()
                    .find(|(_, registered, _)| *registered == sql)
                    .map(|(name, _, _)| *name);
                (actual != flagged).then_some((name, flagged, writes))
            })
            .collect::<Vec<_>>();
        assert!(
            mismatched.is_empty(),
            "pass statements whose edge-input flag disagrees with the tables they write: {mismatched:?}; edge inputs: {edge_inputs:?}"
        );
        assert!(
            edge_inputs.contains("cr_binding_targets") && edge_inputs.contains("cr_binding_names"),
            "the authorizer reports reads through views and joins: {edge_inputs:?}"
        );
    }
}

#[cfg(test)]
mod extern_inventory_tests {
    use super::*;
    use crate::analyzer::store::AnalyzerStore;
    use brokk_bifrost_test_macros::hardwon;

    fn inventory_fixture(conn: &Connection) {
        crate::analyzer::store::rust_crates::prepare_pin_context(conn).unwrap();
        conn.execute_batch(
            "INSERT INTO cr_identity VALUES(X'01');
             INSERT INTO cr_containers_all VALUES(X'01','crate');
             INSERT INTO cr_dependencies VALUES('dep',X'02',7);
             INSERT INTO cr_foreign VALUES(X'02',7,'dep');",
        )
        .unwrap();
        conn.execute_batch(super::super::EXTERN_INVENTORY_SQL)
            .unwrap();
        // A later source alias is deliberately absent from the fixed inventory.
        conn.execute_batch("INSERT INTO cr_dependencies VALUES('heap',X'02',7)")
            .unwrap();
        conn.execute_batch(OWNERS_SQL).unwrap();
    }

    fn add_extern(conn: &Connection, name: &str) -> i64 {
        let owner: i64 = conn
            .query_row(
                "SELECT owner FROM cr_binding_owners WHERE crate_key=X'01'
             AND module_path='crate' AND blob_id=0 AND binder_scope=0",
                [],
                |row| row.get(0),
            )
            .unwrap();
        conn.execute(
            "INSERT INTO cr_binding_imports VALUES(11,0,'crate',?1,0,'bound',?2,'public',NULL,0,1)",
            params![owner, name],
        )
        .unwrap();
        for sql in [
            MASK_OWNERS_SQL,
            MASKS_SQL,
            DESTINATIONS_SQL,
            SELF_SQL,
            SEED_DEMANDS_SQL,
            SEED_PATH_COMPLETE_SQL,
        ] {
            conn.execute_batch(sql).unwrap();
        }
        conn.prepare(SEED_PATHS_SQL)
            .unwrap()
            .execute(["2021"])
            .unwrap();
        owner
    }

    fn settle(conn: &Connection) {
        // Exercise the real SQL closure and graph algorithm, including its first
        // monotone closure. Public source/golden tests cover the full derivation.
        for _ in 0..4 {
            conn.execute_batch(ADVANCE_DELTA_SQL).unwrap();
            for sql in [
                LOOKUPS_SQL,
                DEMANDS_SQL,
                SOURCE_OPEN_SQL,
                OPEN_NAMES_SQL,
                PRESENT_SQL,
                ADMIT_SQL,
                ADVANCE_PATH_COMPLETION_SQL,
                PATH_COMPLETE_SQL,
                ADVANCE_IMPORT_COMPLETION_SQL,
                IMPORT_COMPLETE_SQL,
            ] {
                conn.execute_batch(sql).unwrap();
            }
            components(conn).unwrap();
            conn.execute_batch(COMPLETE_SQL).unwrap();
        }
    }

    #[test]
    #[hardwon("#14063: extern RHS lookup entered ordinary import masks and published false cycles")]
    fn extern_inventory_rhs_owner_is_private_and_targets_real_roots() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        inventory_fixture(&conn);
        let owner = add_extern(&conn, "dep");
        settle(&conn);
        let target: (Vec<u8>,String,String,String) = conn.query_row(
            "SELECT target_crate_key,target_module_path,target_name,origin FROM cr_binding_targets
             WHERE owner=?1 AND namespace='type' AND name='bound'",[owner],
            |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
        ).unwrap();
        assert_eq!(
            target,
            (vec![2], "crate".into(), "self".into(), "reexport".into())
        );
        let violated: bool = conn
            .query_row(EXTERN_RHS_INVARIANTS_SQL, [], |row| row.get(0))
            .unwrap();
        assert!(
            !violated,
            "the RHS owner must not enter SELF, destinations, parents, masks or publication"
        );
        let negative: i64 = conn.query_row(
            "SELECT COUNT(*) FROM cr_binding_edges edge JOIN cr_binding_nodes node ON node.node=edge.source
             JOIN cr_binding_owners owner ON owner.owner=node.owner WHERE owner.crate_key=X'01'
             AND owner.module_path='' AND owner.blob_id=0 AND owner.binder_scope=-1 AND edge.negative=1",
            [],|row|row.get(0),
        ).unwrap();
        assert_eq!(
            negative, 0,
            "no lexical negative predecessors for the inventory RHS"
        );
        let complete: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM cr_binding_import_complete WHERE import_ordinal=0 AND namespace='type')",
            [],|row|row.get(0),
        ).unwrap();
        assert!(complete);
    }

    #[test]
    fn extern_inventory_synthetic_reads_reject_impostors_and_generic_requests() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        inventory_fixture(&conn);
        add_extern(&conn, "dep");
        conn.execute_batch(
            "INSERT INTO cr_binding_owners(crate_key,module_path,blob_id,binder_scope)
             VALUES(X'03','',0,-1);
             INSERT INTO cr_binding_lookups
             SELECT 11,0,'crate',0,owner,'type','dep' FROM cr_binding_owners
             WHERE crate_key=X'03' AND module_path='' AND blob_id=0 AND binder_scope=-1;",
        )
        .unwrap();
        conn.execute_batch(GENERIC_SOURCES_SQL).unwrap();
        conn.execute_batch(
            "INSERT INTO cr_binding_imports
             SELECT 11,-1,'crate',owner.owner,0,NULL,'dep','private',NULL,0,0
             FROM cr_binding_owners owner
             WHERE owner.crate_key=X'01' AND owner.module_path='crate'
              AND owner.blob_id=0 AND owner.binder_scope=0;",
        )
        .unwrap();
        conn.execute_batch(
            "INSERT INTO cr_binding_lookups
             SELECT 11,-1,'crate',0,owner,'type','dep' FROM cr_binding_owners
             WHERE crate_key=X'01' AND module_path='' AND blob_id=0 AND binder_scope=-1;",
        )
        .unwrap();
        let reads: i64 = conn
            .query_row("SELECT COUNT(*) FROM cr_binding_prelude_reads", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(
            reads, 0,
            "neither a foreign lookalike nor a generic request can read this inventory"
        );
    }

    #[test]
    #[hardwon("#14063: private extern inventory obligations leaked into published gap rows")]
    fn extern_inventory_unavailable_is_type_present_and_open_before_first_closure() {
        for missing in ["missing", "heap", "stale"] {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            inventory_fixture(&conn);
            if missing == "stale" {
                conn.execute_batch("INSERT INTO cr_extern_inventory VALUES('stale',X'02',8)")
                    .unwrap();
            }
            let owner = add_extern(&conn, missing);
            settle(&conn);
            let actual: (bool,bool,bool,bool,bool) = conn.query_row(
                "SELECT
                 EXISTS(SELECT 1 FROM cr_binding_import_present WHERE import_ordinal=0 AND namespace='type'),
                 EXISTS(SELECT 1 FROM cr_binding_open_sources WHERE import_ordinal=0 AND namespace='type'),
                 EXISTS(SELECT 1 FROM cr_binding_import_complete WHERE import_ordinal=0 AND namespace='type'),
                 EXISTS(SELECT 1 FROM cr_binding_complete WHERE owner=?1 AND namespace='type' AND name='bound'),
                 EXISTS(SELECT 1 FROM cr_binding_targets WHERE owner=?1 AND name='bound')",
                [owner],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?)),
            ).unwrap();
            assert_eq!(
                actual,
                (true, true, false, false, false),
                "unavailable={missing}"
            );
            let released: Vec<String> = conn.prepare(
                "SELECT namespace FROM cr_binding_import_releases_namespace WHERE import_ordinal=0 ORDER BY namespace",
            ).unwrap().query_map([],|row|row.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
            assert_eq!(
                released,
                vec!["macro", "value"],
                "only absent non-TYPE namespaces release: {missing}"
            );
            let private_type_complete: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM cr_binding_complete done JOIN cr_binding_owners rhs ON rhs.owner=done.owner
                 WHERE rhs.crate_key=X'01' AND rhs.module_path='' AND rhs.blob_id=0 AND rhs.binder_scope=-1
                 AND done.namespace='type' AND done.name=?1)",[missing],|row|row.get(0),
            ).unwrap();
            assert!(
                !private_type_complete,
                "unknown inventory is not proved empty"
            );
            for sql in [
                UNPROVEN_GLOB_GAPS_SQL,
                MIXED_VISIBILITY_SQL,
                AMBIGUITY_SQL.as_str(),
                PENDING_SQL.as_str(),
            ] {
                conn.execute_batch(sql).unwrap();
            }
            let published: Vec<(String,String,String,String,i64,i64)> = conn.prepare(
                "SELECT subject,json_extract(detail,'$.namespace'),json_extract(detail,'$.reason'),
                 json_extract(detail,'$.boundary'),json_extract(detail,'$.member_blob'),
                 json_extract(detail,'$.binder_scope') FROM cr_gaps ORDER BY subject",
            ).unwrap().query_map([],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?)))
                .unwrap().collect::<rusqlite::Result<_>>().unwrap();
            assert_eq!(
                published,
                vec![(
                    "crate::bound".into(),
                    "type".into(),
                    "OpenBoundary".into(),
                    "external_declared_unindexed".into(),
                    0,
                    0
                )],
                "final writers preserve the ordinary boundary only: {missing}"
            );
            let still_open: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM cr_binding_open_names opened
                 JOIN cr_binding_owners owner ON owner.owner=opened.owner
                 WHERE owner.crate_key=X'01' AND owner.module_path='' AND owner.blob_id=0
                 AND owner.binder_scope=-1 AND opened.namespace='type' AND opened.name=?1)",
                    [missing],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(
                still_open,
                "publication must not erase the private TYPE obligation"
            );
        }
    }

    #[test]
    fn extern_inventory_self_and_generic_requests_keep_distinct_owners() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        inventory_fixture(&conn);
        add_extern(&conn, "self");
        conn.execute_batch(GENERIC_SOURCES_SQL).unwrap();
        conn.execute_batch(
            "INSERT INTO cr_binding_imports
             SELECT 11,-1,'crate',owner.owner,0,NULL,'dep','private',NULL,0,0
             FROM cr_binding_owners owner
             WHERE owner.crate_key=X'01' AND owner.module_path='crate'
              AND owner.blob_id=0 AND owner.binder_scope=0;",
        )
        .unwrap();
        conn.prepare(SEED_PATHS_SQL)
            .unwrap()
            .execute(["2021"])
            .unwrap();
        let ordinary: (String,i64,i64) = conn.query_row(
            "SELECT owner.module_path,owner.blob_id,owner.binder_scope FROM cr_binding_paths path
             JOIN cr_binding_owners owner ON owner.owner=path.owner WHERE path.import_ordinal=-1",
            [],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
        ).unwrap();
        assert_eq!(ordinary, ("crate".into(), 0, 0));
        let invalid = conn.execute(
            "UPDATE cr_binding_imports SET is_extern_crate=1 WHERE import_ordinal=-1",
            [],
        );
        assert!(
            invalid.is_err(),
            "generic negative requests cannot become extern declarations"
        );
        settle(&conn);
        let self_key: Vec<u8> = conn.query_row(
            "SELECT target_crate_key FROM cr_binding_targets WHERE name='bound' AND namespace='type'",
            [],|row|row.get(0),
        ).unwrap();
        assert_eq!(self_key, vec![1]);
    }

    #[test]
    #[hardwon(
        "#14063: the extern-only admission arm scanned ordinary lookups on every fixpoint pass"
    )]
    fn extern_inventory_lookup_uses_the_name_key_with_and_without_statistics() {
        use crate::analyzer::store::planner_statistics::pinned_plans::{pinned_queries, plan_rows};
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;

        for has_extern in [false, true] {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            inventory_fixture(&conn);
            let owner: i64 = conn
                .query_row(
                    "SELECT owner FROM cr_binding_owners WHERE crate_key=X'01'
                     AND module_path='crate' AND blob_id=0 AND binder_scope=0",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            conn.execute_batch(
                "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<128)
                 INSERT INTO cr_extern_inventory SELECT 'other'||i,NULL,NULL FROM n",
            )
            .unwrap();
            conn.execute(
                "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<2048)
                 INSERT INTO cr_binding_imports
                 SELECT 11,i,'crate',?1,0,'ordinary'||i,'ordinary'||i,'private',NULL,0,0 FROM n",
                [owner],
            )
            .unwrap();
            if has_extern {
                add_extern(&conn, "dep");
            } else {
                for sql in [
                    MASK_OWNERS_SQL,
                    MASKS_SQL,
                    DESTINATIONS_SQL,
                    SELF_SQL,
                    SEED_DEMANDS_SQL,
                    SEED_PATH_COMPLETE_SQL,
                ] {
                    conn.execute_batch(sql).unwrap();
                }
                conn.execute(SEED_PATHS_SQL, ["2021"]).unwrap();
            }
            conn.execute_batch(ADVANCE_DELTA_SQL).unwrap();
            conn.execute_batch(LOOKUPS_SQL).unwrap();
            let ordinary_lookups: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM cr_binding_lookups lookup
                     JOIN cr_binding_imports source USING(blob_id,import_ordinal,module_path)
                     WHERE source.is_extern_crate=0",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(ordinary_lookups >= 6144, "{ordinary_lookups}");
            let targets: Vec<(Vec<u8>, String, String)> = conn
                .prepare(
                    "SELECT target_crate_key,target_module_path,target_name
                     FROM cr_binding_prelude_reads WHERE blob_id=11 AND import_ordinal=0",
                )
                .unwrap()
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            assert_eq!(
                targets,
                if has_extern {
                    vec![(vec![2], "crate".into(), "self".into())]
                } else {
                    Vec::new()
                },
                "has_extern={has_extern}: {targets:?}"
            );
            let queries = pinned_queries();
            let opened = queries
                .iter()
                .find(|query| query.name == "rust_binding_open_sources")
                .expect("registered production source-open query");
            let admitted = queries
                .iter()
                .find(|query| query.name == "rust_binding_admit")
                .expect("registered production admission query");
            let present = queries
                .iter()
                .find(|query| query.name == "rust_binding_present")
                .expect("registered production import-presence query");
            for state in PlannerStatisticsState::BOTH {
                state.install(&conn);
                // Keep the populated TEMP fixture: explain_pin prepares an empty
                // context, which would hide this arm's unrelated-input cost.
                for query in [opened, present] {
                    let plan = plan_rows(&conn, query).unwrap();
                    assert!(
                        plan.iter().any(|row| {
                            row == "SCAN explicit_extern USING INDEX cr_binding_imports_extern"
                                || row
                                    == "SCAN explicit_extern USING COVERING INDEX cr_binding_imports_extern"
                        }),
                        "{} must enumerate only staged extern declarations: {state}, has_extern={has_extern}: {plan:?}",
                        query.name
                    );
                    if query.name == "rust_binding_open_sources" {
                        assert!(
                            plan.iter()
                                .any(|row| row.contains("SEARCH inventory USING PRIMARY KEY")),
                            "{state}, has_extern={has_extern}: {plan:?}"
                        );
                        assert!(
                            !plan.iter().any(|row| row.contains("SCAN inventory")),
                            "{state}, has_extern={has_extern}: {plan:?}"
                        );
                    }
                }
                let plan = plan_rows(&conn, admitted).unwrap();
                let rhs = plan
                    .iter()
                    .position(|row| {
                        row.starts_with("SEARCH rhs USING ")
                            && row.contains(
                                "crate_key=? AND module_path=? AND blob_id=? AND binder_scope=?",
                            )
                    })
                    .unwrap_or_else(|| {
                        panic!("the extern arm must seek its full private owner: {state}, has_extern={has_extern}: {plan:?}")
                    });
                let lookup = plan
                    .iter()
                    .enumerate()
                    .skip(rhs + 1)
                    .find(|(_, row)| {
                        row.starts_with("SEARCH lookup USING ")
                            && row.contains("cr_binding_lookups_target")
                            && row.contains("owner=? AND namespace=?")
                    })
                    .map(|(position, _)| position)
                    .unwrap_or_else(|| {
                        panic!("the private owner must drive an indexed lookup bucket: {state}, has_extern={has_extern}: {plan:?}")
                    });
                assert!(
                    !plan[rhs..lookup].iter().any(|row| row == "UNION ALL"),
                    "the lookup seek must be in the private-owner arm: {state}, has_extern={has_extern}: {plan:?}"
                );
                assert!(
                    !plan.iter().any(|row| row.starts_with("SCAN lookup")),
                    "admission must not scan unrelated lookups: {state}, has_extern={has_extern}: {plan:?}"
                );
                eprintln!(
                    "{state}, has_extern={has_extern}, ordinary_lookups={ordinary_lookups}: {plan:?}"
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "#14063: an unindexed `extern crate core;` dropped the full path of `use core::marker::Send as Marker`, also from enclosed blocks"
    )]
    fn unindexed_extern_root_keeps_ordinary_imports_open_with_full_paths() {
        // An enclosing block owner: none, plain, one that imports a glob
        // (which may supply the root name, so the inherited answer is unknown),
        // or one whose sibling import aliases the root name. The probed import
        // then binds the root name too, so its root lookup starts in its mask
        // owner and must still see the sibling alias.
        #[derive(Debug, Clone, Copy)]
        enum Block {
            None,
            Plain,
            Glob,
            Alias,
        }
        // (extern declaration in the module owner, Marker's owner, expect open)
        for (declaration, block, expected) in [
            (None, Block::None, true),
            (Some(("core", "core")), Block::None, true),
            (Some(("unindexed", "core")), Block::None, false),
            (Some(("core", "core")), Block::Plain, true),
            (Some(("core", "core")), Block::Glob, false),
            (Some(("core", "core")), Block::Alias, false),
        ] {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            inventory_fixture(&conn);
            let module: i64 = conn
                .query_row(
                    "SELECT owner FROM cr_binding_owners WHERE crate_key=X'01'
                 AND module_path='crate' AND blob_id=0 AND binder_scope=0",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            if let Some((imported, bound)) = declaration {
                conn.execute(
                    "INSERT INTO cr_binding_imports VALUES(11,0,'crate',?1,0,?2,?3,'private',NULL,0,1)",
                    params![module, bound, imported],
                )
                .unwrap();
            }
            let owner = match block {
                Block::None => module,
                Block::Plain | Block::Glob | Block::Alias => {
                    conn.execute(
                        "INSERT INTO cr_binding_owners(crate_key,module_path,blob_id,binder_scope,parent_owner)
                         VALUES(X'01','crate',11,5,?1)",
                        [module],
                    )
                    .unwrap();
                    conn.last_insert_rowid()
                }
            };
            if matches!(block, Block::Glob) {
                conn.execute(
                    "INSERT INTO cr_binding_imports VALUES(11,2,'crate',?1,1,NULL,NULL,'private',NULL,1,0)",
                    [owner],
                )
                .unwrap();
                conn.execute_batch("INSERT INTO cr_binding_segments VALUES(11,2,0,'dep');")
                    .unwrap();
            }
            if matches!(block, Block::Alias) {
                conn.execute(
                    "INSERT INTO cr_binding_imports VALUES(11,3,'crate',?1,0,'core','helpers','private',NULL,1,0)",
                    [owner],
                )
                .unwrap();
                conn.execute_batch("INSERT INTO cr_binding_segments VALUES(11,3,0,'crate');")
                    .unwrap();
            }
            let bound = if matches!(block, Block::Alias) {
                "core"
            } else {
                "Marker"
            };
            conn.execute(
                "INSERT INTO cr_binding_imports VALUES(11,1,'crate',?1,0,?2,'Send','private',NULL,2,0)",
                params![owner, bound],
            )
            .unwrap();
            conn.execute_batch(
                "INSERT INTO cr_binding_segments VALUES(11,1,0,'core');
                 INSERT INTO cr_binding_segments VALUES(11,1,1,'marker');",
            )
            .unwrap();
            for sql in [
                MASK_OWNERS_SQL,
                MASKS_SQL,
                DESTINATIONS_SQL,
                SELF_SQL,
                SEED_DEMANDS_SQL,
                SEED_PATH_COMPLETE_SQL,
            ] {
                conn.execute_batch(sql).unwrap();
            }
            conn.prepare(SEED_PATHS_SQL)
                .unwrap()
                .execute(["2021"])
                .unwrap();
            settle(&conn);
            let open: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM cr_binding_open_sources
                 WHERE blob_id=11 AND import_ordinal=1 AND namespace='type')",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(open, expected, "{declaration:?} {block:?}");
        }
    }

    #[test]
    #[hardwon(
        "#15551: nested block-local extern prelude, fallback blocker, and dependencies arm must keep indexed plans"
    )]
    fn block_local_extern_stratification_and_fallback_keep_indexed_plans() {
        use crate::analyzer::store::planner_statistics::pinned_plans::{pinned_queries, plan_rows};
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;

        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        inventory_fixture(&conn);
        let module: i64 = conn
            .query_row(
                "SELECT owner FROM cr_binding_owners WHERE crate_key=X'01'
                 AND module_path='crate' AND blob_id=0 AND binder_scope=0",
                [],
                |row| row.get(0),
            )
            .unwrap();
        conn.execute(
            "INSERT INTO cr_binding_owners(crate_key,module_path,blob_id,binder_scope,parent_owner)
             VALUES(X'01','crate',11,5,?1)",
            [module],
        )
        .unwrap();
        let l1 = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO cr_binding_owners(crate_key,module_path,blob_id,binder_scope,parent_owner)
             VALUES(X'01','crate',11,9,?1)",
            [l1],
        )
        .unwrap();
        let l2 = conn.last_insert_rowid();
        // Unresolved named import `use missing as dep;` in M must block L2's
        // extern-prelude read for `dep` even once M and L1 are complete.
        conn.execute(
            "INSERT INTO cr_binding_imports VALUES(11,0,'crate',?1,0,'dep','missing','private',NULL,0,0)",
            [module],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_binding_imports VALUES(11,1,'crate',?1,0,'f','dep','private',NULL,0,0)",
            [l2],
        )
        .unwrap();
        for sql in [
            MASK_OWNERS_SQL,
            MASKS_SQL,
            DESTINATIONS_SQL,
            SELF_SQL,
            SEED_DEMANDS_SQL,
            SEED_PATH_COMPLETE_SQL,
        ] {
            conn.execute_batch(sql).unwrap();
        }
        conn.prepare(SEED_PATHS_SQL)
            .unwrap()
            .execute(["2021"])
            .unwrap();
        settle(&conn);
        let prelude_hits: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM cr_binding_prelude_reads WHERE blob_id=11 AND import_ordinal=1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            prelude_hits, 0,
            "unresolved ancestor named import must block nested extern-prelude read"
        );
        let queries = pinned_queries();
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for name in [
                "rust_binding_dependencies_sql",
                "rust_binding_fallback_requests",
                "rust_binding_paths",
                "rust_binding_admit",
            ] {
                let query = queries
                    .iter()
                    .find(|query| query.name == name)
                    .unwrap_or_else(|| panic!("missing pinned query {name}"));
                let plan = plan_rows(&conn, query).unwrap();
                assert!(
                    !plan.iter().any(|row| row.contains("AUTOMATIC")),
                    "{name} ({state}): unexpected automatic index: {plan:?}"
                );
                assert!(
                    !plan.iter().any(|row| row.starts_with("SCAN lookup")),
                    "{name} ({state}): unexpected lookup scan: {plan:?}"
                );
                assert!(
                    !plan.iter().any(|row| {
                        row.starts_with("SCAN named") || row.starts_with("SCAN blocker")
                    }),
                    "{name} ({state}): unexpected named/blocker scan: {plan:?}"
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "#15551: a settled block-local root binding must not acquire a negative edge to an open outer scope"
    )]
    fn settled_local_root_binding_does_not_wait_on_open_outer_scope() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        inventory_fixture(&conn);
        let module: i64 = conn
            .query_row(
                "SELECT owner FROM cr_binding_owners WHERE crate_key=X'01'
                 AND module_path='crate' AND blob_id=0 AND binder_scope=0",
                [],
                |row| row.get(0),
            )
            .unwrap();
        // Open the outer module's `dep` binding (as an unindexed glob does).
        conn.execute(
            "INSERT INTO cr_binding_open_names(owner,namespace,name,boundary)
             VALUES(?1,'type','dep','external_declared_unindexed')",
            [module],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_binding_owners(crate_key,module_path,blob_id,binder_scope,parent_owner)
             VALUES(X'01','crate',11,5,?1)",
            [module],
        )
        .unwrap();
        let block = conn.last_insert_rowid();
        // Block-local `use ::dep as dep;` settles `dep` in the block via extern_prelude,
        // and `use dep::foo;` uses that settled local root.
        conn.execute(
            "INSERT INTO cr_binding_imports VALUES(11,0,'crate',?1,0,'dep','dep','private',NULL,0,0)",
            [block],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_binding_absolute_sources VALUES(11,0,'crate')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_binding_imports VALUES(11,1,'crate',?1,0,'foo','foo','private',NULL,1,0)",
            [block],
        )
        .unwrap();
        conn.execute("INSERT INTO cr_binding_segments VALUES(11,1,0,'dep')", [])
            .unwrap();
        for sql in [
            MASK_OWNERS_SQL,
            MASKS_SQL,
            DESTINATIONS_SQL,
            SELF_SQL,
            SEED_DEMANDS_SQL,
            SEED_PATH_COMPLETE_SQL,
        ] {
            conn.execute_batch(sql).unwrap();
        }
        conn.prepare(SEED_PATHS_SQL)
            .unwrap()
            .execute(["2021"])
            .unwrap();
        settle(&conn);
        let local_dep_settled: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM cr_binding_targets
                 WHERE owner=?1 AND namespace='type' AND name='dep' AND origin='reexport')",
                [block],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            local_dep_settled,
            "use ::dep as dep must settle dep locally as a reexport"
        );
        let neg_parent_edges: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM cr_binding_edges edge
                 JOIN cr_binding_nodes src ON src.node=edge.source
                 JOIN cr_binding_nodes dst ON dst.node=edge.target
                 WHERE src.owner=?1 AND src.namespace='type' AND src.name='foo'
                 AND dst.owner=?2 AND dst.namespace='type' AND dst.name='dep'
                 AND edge.negative=1",
                params![block, module],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            neg_parent_edges, 0,
            "settled local dep must not keep a negative edge to the open outer module"
        );
        let foo_complete: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM cr_binding_complete
                 WHERE owner=?1 AND namespace='type' AND name='foo')",
                [block],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            foo_complete,
            "use dep::foo must close once local use ::dep as dep settles dep, even while outer module dep is open"
        );
    }
}
