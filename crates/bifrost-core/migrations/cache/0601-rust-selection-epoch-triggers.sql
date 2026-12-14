-- #21231: invalidate retained Rust selections for their inputs.

-- rust_selected_units_fill.sql reads only placement_impl seals.
CREATE TRIGGER workspace_selection_epochs_rust_summary_coordinate_families_insert
BEFORE INSERT ON rust_summary_coordinate_families
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id,lang,generation,revision,epoch)
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring<>2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807) WHERE v.lang='rust' AND v.summary_id=NEW.summary_id AND NEW.family='placement_impl'
UNION
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM rust_summary_coordinate_families AS displaced JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary ON v.summary_id=displaced.summary_id JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring<>2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807) WHERE v.lang='rust' AND displaced.summary_id=NEW.summary_id AND displaced.family=NEW.family AND displaced.family='placement_impl' ON CONFLICT(workspace_id,lang,generation,revision) DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;
CREATE TRIGGER workspace_selection_epochs_rust_summary_coordinate_families_delete
BEFORE DELETE ON rust_summary_coordinate_families
WHEN OLD.family='placement_impl'
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id,lang,generation,revision,epoch)
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring<>2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807) WHERE v.lang='rust' AND v.summary_id=OLD.summary_id AND OLD.family='placement_impl' ON CONFLICT(workspace_id,lang,generation,revision) DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;
CREATE TRIGGER workspace_selection_epochs_rust_summary_coordinate_families_update
BEFORE UPDATE ON rust_summary_coordinate_families
WHEN (OLD.family='placement_impl' OR NEW.family='placement_impl') AND NOT (OLD.summary_id IS NEW.summary_id AND OLD.family IS NEW.family AND OLD.list_digest IS NEW.list_digest)
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id,lang,generation,revision,epoch)
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring<>2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807) WHERE v.lang='rust' AND v.summary_id=OLD.summary_id AND OLD.family='placement_impl'
UNION
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring<>2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807) WHERE v.lang='rust' AND v.summary_id=NEW.summary_id AND NEW.family='placement_impl'
UNION
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM rust_summary_coordinate_families AS displaced JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary ON v.summary_id=displaced.summary_id JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring<>2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807) WHERE v.lang='rust' AND displaced.summary_id=NEW.summary_id AND displaced.family=NEW.family AND displaced.family='placement_impl' AND NOT (displaced.summary_id IS OLD.summary_id AND displaced.family IS OLD.family) ON CONFLICT(workspace_id,lang,generation,revision) DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;
CREATE TRIGGER workspace_selection_epochs_resolution_unit_summary_members_insert
BEFORE INSERT ON resolution_unit_summary_members
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id,lang,generation,revision,epoch)
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring<>2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807) WHERE v.lang='rust' AND v.summary_id=NEW.summary_id
UNION
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM resolution_unit_summary_members AS displaced JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary ON v.summary_id=displaced.summary_id JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring<>2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807) WHERE v.lang='rust' AND displaced.summary_id=NEW.summary_id AND displaced.member_ordinal=NEW.member_ordinal ON CONFLICT(workspace_id,lang,generation,revision) DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;
CREATE TRIGGER workspace_selection_epochs_resolution_unit_summary_members_delete
BEFORE DELETE ON resolution_unit_summary_members
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id,lang,generation,revision,epoch)
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring<>2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807) WHERE v.lang='rust' AND v.summary_id=OLD.summary_id ON CONFLICT(workspace_id,lang,generation,revision) DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;
CREATE TRIGGER workspace_selection_epochs_resolution_unit_summary_members_update
BEFORE UPDATE ON resolution_unit_summary_members
WHEN NOT (OLD.summary_id IS NEW.summary_id AND OLD.member_ordinal IS NEW.member_ordinal AND OLD.blob_id IS NEW.blob_id AND OLD.rel_path IS NEW.rel_path AND OLD.source_role IS NEW.source_role AND OLD.member_surface_fingerprint IS NEW.member_surface_fingerprint AND OLD.member_no_facts_oid IS NEW.member_no_facts_oid)
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id,lang,generation,revision,epoch)
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring<>2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807) WHERE v.lang='rust' AND v.summary_id=OLD.summary_id
UNION
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring<>2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807) WHERE v.lang='rust' AND v.summary_id=NEW.summary_id
UNION
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM resolution_unit_summary_members AS displaced JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary ON v.summary_id=displaced.summary_id JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring<>2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807) WHERE v.lang='rust' AND displaced.summary_id=NEW.summary_id AND displaced.member_ordinal=NEW.member_ordinal AND NOT (displaced.summary_id IS OLD.summary_id AND displaced.member_ordinal IS OLD.member_ordinal) ON CONFLICT(workspace_id,lang,generation,revision) DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;
-- rust_selected_units_fill.sql reads configuration and selected source inputs.
CREATE TRIGGER workspace_selection_epochs_workspace_file_versions_insert
BEFORE INSERT ON workspace_file_versions
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id,lang,generation,revision,epoch)
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE r.retiring<>2 AND NEW.lang='rust' AND NEW.input_kind IN ('source','configuration') AND r.workspace_id=NEW.workspace_id AND r.lang=NEW.lang AND r.generation=NEW.generation AND r.revision>=NEW.valid_from AND r.revision<=COALESCE(NEW.valid_until-1,9223372036854775807)
UNION
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM workspace_file_versions AS displaced JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring<>2 AND r.workspace_id=displaced.workspace_id AND r.lang=displaced.lang AND r.generation=displaced.generation AND r.revision>=displaced.valid_from AND r.revision<=COALESCE(displaced.valid_until-1,9223372036854775807) WHERE displaced.lang='rust' AND displaced.input_kind IN ('source','configuration') AND (displaced.file_version_id=NEW.file_version_id)
UNION
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM workspace_file_versions AS displaced JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring<>2 AND r.workspace_id=displaced.workspace_id AND r.lang=displaced.lang AND r.generation=displaced.generation AND r.revision>=displaced.valid_from AND r.revision<=COALESCE(displaced.valid_until-1,9223372036854775807) WHERE displaced.lang='rust' AND displaced.input_kind IN ('source','configuration') AND (displaced.workspace_id=NEW.workspace_id AND displaced.lang=NEW.lang AND displaced.generation=NEW.generation AND displaced.input_kind=NEW.input_kind AND displaced.rel_path=NEW.rel_path AND displaced.valid_from=NEW.valid_from)
UNION
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM workspace_file_versions AS displaced JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring<>2 AND r.workspace_id=displaced.workspace_id AND r.lang=displaced.lang AND r.generation=displaced.generation AND r.revision>=displaced.valid_from AND r.revision<=COALESCE(displaced.valid_until-1,9223372036854775807) WHERE displaced.lang='rust' AND displaced.input_kind IN ('source','configuration') AND (displaced.workspace_id=NEW.workspace_id AND displaced.lang=NEW.lang AND displaced.generation=NEW.generation AND displaced.input_kind=NEW.input_kind AND displaced.rel_path=NEW.rel_path AND displaced.valid_until IS NULL AND NEW.valid_until IS NULL) ON CONFLICT(workspace_id,lang,generation,revision) DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;
CREATE TRIGGER workspace_selection_epochs_workspace_file_versions_delete
BEFORE DELETE ON workspace_file_versions
WHEN OLD.lang='rust' AND OLD.input_kind IN ('source','configuration')
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id,lang,generation,revision,epoch)
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE r.retiring<>2 AND OLD.lang='rust' AND OLD.input_kind IN ('source','configuration') AND r.workspace_id=OLD.workspace_id AND r.lang=OLD.lang AND r.generation=OLD.generation AND r.revision>=OLD.valid_from AND r.revision<=COALESCE(OLD.valid_until-1,9223372036854775807) ON CONFLICT(workspace_id,lang,generation,revision) DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;
CREATE TRIGGER workspace_selection_epochs_workspace_file_versions_interval_update
BEFORE UPDATE ON workspace_file_versions
WHEN OLD.lang='rust' AND OLD.input_kind IN ('source','configuration') AND (OLD.file_version_id IS NEW.file_version_id AND OLD.workspace_id IS NEW.workspace_id AND OLD.lang IS NEW.lang AND OLD.generation IS NEW.generation AND OLD.input_kind IS NEW.input_kind AND OLD.rel_path IS NEW.rel_path AND OLD.blob_oid IS NEW.blob_oid AND OLD.projection_digest IS NEW.projection_digest AND OLD.decision_digest IS NEW.decision_digest AND OLD.file_present IS NEW.file_present) AND NOT (OLD.valid_from IS NEW.valid_from AND OLD.valid_until IS NEW.valid_until)
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id,lang,generation,revision,epoch)
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE r.retiring<>2 AND r.workspace_id=OLD.workspace_id AND r.lang=OLD.lang AND r.generation=OLD.generation AND r.revision>=OLD.valid_from AND r.revision<=min(COALESCE(OLD.valid_until-1,9223372036854775807),NEW.valid_from-1)
UNION
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE r.retiring<>2 AND r.workspace_id=OLD.workspace_id AND r.lang=OLD.lang AND r.generation=OLD.generation AND NEW.valid_until IS NOT NULL AND r.revision>=max(OLD.valid_from,NEW.valid_until) AND r.revision<=COALESCE(OLD.valid_until-1,9223372036854775807)
UNION
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE r.retiring<>2 AND r.workspace_id=NEW.workspace_id AND r.lang=NEW.lang AND r.generation=NEW.generation AND r.revision>=NEW.valid_from AND r.revision<=min(COALESCE(NEW.valid_until-1,9223372036854775807),OLD.valid_from-1)
UNION
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE r.retiring<>2 AND r.workspace_id=NEW.workspace_id AND r.lang=NEW.lang AND r.generation=NEW.generation AND OLD.valid_until IS NOT NULL AND r.revision>=max(NEW.valid_from,OLD.valid_until) AND r.revision<=COALESCE(NEW.valid_until-1,9223372036854775807)
UNION
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM workspace_file_versions AS displaced JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring<>2 AND r.workspace_id=displaced.workspace_id AND r.lang=displaced.lang AND r.generation=displaced.generation AND r.revision>=displaced.valid_from AND r.revision<=COALESCE(displaced.valid_until-1,9223372036854775807) WHERE OLD.valid_from IS NOT NEW.valid_from AND displaced.lang='rust' AND displaced.input_kind IN ('source','configuration') AND displaced.workspace_id=NEW.workspace_id AND displaced.lang=NEW.lang AND displaced.generation=NEW.generation AND displaced.input_kind=NEW.input_kind AND displaced.rel_path=NEW.rel_path AND displaced.valid_from=NEW.valid_from AND displaced.file_version_id IS NOT OLD.file_version_id
UNION
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM workspace_file_versions AS displaced JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring<>2 AND r.workspace_id=displaced.workspace_id AND r.lang=displaced.lang AND r.generation=displaced.generation AND r.revision>=displaced.valid_from AND r.revision<=COALESCE(displaced.valid_until-1,9223372036854775807) WHERE NEW.valid_until IS NULL AND OLD.valid_until IS NOT NULL AND displaced.lang='rust' AND displaced.input_kind IN ('source','configuration') AND displaced.workspace_id=NEW.workspace_id AND displaced.lang=NEW.lang AND displaced.generation=NEW.generation AND displaced.input_kind=NEW.input_kind AND displaced.rel_path=NEW.rel_path AND displaced.valid_until IS NULL AND displaced.file_version_id IS NOT OLD.file_version_id ON CONFLICT(workspace_id,lang,generation,revision) DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;
CREATE TRIGGER workspace_selection_epochs_workspace_file_versions_update
BEFORE UPDATE ON workspace_file_versions
WHEN NOT (OLD.file_version_id IS NEW.file_version_id AND OLD.workspace_id IS NEW.workspace_id AND OLD.lang IS NEW.lang AND OLD.generation IS NEW.generation AND OLD.input_kind IS NEW.input_kind AND OLD.rel_path IS NEW.rel_path AND OLD.blob_oid IS NEW.blob_oid AND OLD.projection_digest IS NEW.projection_digest AND OLD.decision_digest IS NEW.decision_digest AND OLD.file_present IS NEW.file_present)
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id,lang,generation,revision,epoch)
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE r.retiring<>2 AND OLD.lang='rust' AND OLD.input_kind IN ('source','configuration') AND r.workspace_id=OLD.workspace_id AND r.lang=OLD.lang AND r.generation=OLD.generation AND r.revision>=OLD.valid_from AND r.revision<=COALESCE(OLD.valid_until-1,9223372036854775807)
UNION
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE r.retiring<>2 AND NEW.lang='rust' AND NEW.input_kind IN ('source','configuration') AND r.workspace_id=NEW.workspace_id AND r.lang=NEW.lang AND r.generation=NEW.generation AND r.revision>=NEW.valid_from AND r.revision<=COALESCE(NEW.valid_until-1,9223372036854775807)
UNION
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM workspace_file_versions AS displaced JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring<>2 AND r.workspace_id=displaced.workspace_id AND r.lang=displaced.lang AND r.generation=displaced.generation AND r.revision>=displaced.valid_from AND r.revision<=COALESCE(displaced.valid_until-1,9223372036854775807) WHERE displaced.lang='rust' AND displaced.input_kind IN ('source','configuration') AND (displaced.file_version_id=NEW.file_version_id) AND displaced.file_version_id IS NOT OLD.file_version_id
UNION
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM workspace_file_versions AS displaced JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring<>2 AND r.workspace_id=displaced.workspace_id AND r.lang=displaced.lang AND r.generation=displaced.generation AND r.revision>=displaced.valid_from AND r.revision<=COALESCE(displaced.valid_until-1,9223372036854775807) WHERE displaced.lang='rust' AND displaced.input_kind IN ('source','configuration') AND (displaced.workspace_id=NEW.workspace_id AND displaced.lang=NEW.lang AND displaced.generation=NEW.generation AND displaced.input_kind=NEW.input_kind AND displaced.rel_path=NEW.rel_path AND displaced.valid_from=NEW.valid_from) AND displaced.file_version_id IS NOT OLD.file_version_id
UNION
SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM workspace_file_versions AS displaced JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring<>2 AND r.workspace_id=displaced.workspace_id AND r.lang=displaced.lang AND r.generation=displaced.generation AND r.revision>=displaced.valid_from AND r.revision<=COALESCE(displaced.valid_until-1,9223372036854775807) WHERE displaced.lang='rust' AND displaced.input_kind IN ('source','configuration') AND (displaced.workspace_id=NEW.workspace_id AND displaced.lang=NEW.lang AND displaced.generation=NEW.generation AND displaced.input_kind=NEW.input_kind AND displaced.rel_path=NEW.rel_path AND displaced.valid_until IS NULL AND NEW.valid_until IS NULL) AND displaced.file_version_id IS NOT OLD.file_version_id ON CONFLICT(workspace_id,lang,generation,revision) DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

CREATE TRIGGER workspace_selection_epochs_blobs_insert BEFORE INSERT ON blobs
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id,lang,generation,revision,epoch)
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM workspace_file_versions AS f INDEXED BY idx_workspace_file_versions_blob_root CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (1) AND f.blob_oid=NEW.blob_oid AND f.lang='rust' AND f.generation=NEW.generation AND f.input_kind='source' AND r.retiring <> 2 AND r.workspace_id=f.workspace_id AND r.lang=f.lang AND r.generation=f.generation AND r.revision>=f.valid_from AND r.revision<=COALESCE(f.valid_until-1,9223372036854775807) AND NEW.lang='rust'
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM blobs AS d CROSS JOIN blobs AS b CROSS JOIN resolution_unit_summary_members AS m INDEXED BY resolution_unit_summary_members_blob CROSS JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (d.id=NEW.id AND b.id=d.id) AND m.blob_id=b.id AND v.summary_id=m.summary_id AND v.lang='rust' AND r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807)
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM blobs AS d CROSS JOIN blobs AS b CROSS JOIN workspace_file_versions AS f INDEXED BY idx_workspace_file_versions_blob_root CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (d.id=NEW.id AND b.id=d.id) AND f.blob_oid=b.blob_oid AND f.lang='rust' AND f.generation=b.generation AND f.input_kind='source' AND r.retiring <> 2 AND r.workspace_id=f.workspace_id AND r.lang=f.lang AND r.generation=f.generation AND r.revision>=f.valid_from AND r.revision<=COALESCE(f.valid_until-1,9223372036854775807) AND b.lang='rust'
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM blobs AS d CROSS JOIN blobs AS b CROSS JOIN resolution_unit_summary_members AS m INDEXED BY resolution_unit_summary_members_blob CROSS JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (d.blob_oid=NEW.blob_oid AND d.lang=NEW.lang AND d.parse_variant=NEW.parse_variant AND b.id=d.id) AND m.blob_id=b.id AND v.summary_id=m.summary_id AND v.lang='rust' AND r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807)
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM blobs AS d CROSS JOIN blobs AS b CROSS JOIN workspace_file_versions AS f INDEXED BY idx_workspace_file_versions_blob_root CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (d.blob_oid=NEW.blob_oid AND d.lang=NEW.lang AND d.parse_variant=NEW.parse_variant AND b.id=d.id) AND f.blob_oid=b.blob_oid AND f.lang='rust' AND f.generation=b.generation AND f.input_kind='source' AND r.retiring <> 2 AND r.workspace_id=f.workspace_id AND r.lang=f.lang AND r.generation=f.generation AND r.revision>=f.valid_from AND r.revision<=COALESCE(f.valid_until-1,9223372036854775807) AND b.lang='rust'
 ON CONFLICT(workspace_id,lang,generation,revision) DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

CREATE TRIGGER workspace_selection_epochs_blobs_update BEFORE UPDATE ON blobs
WHEN NOT (OLD.id IS NEW.id AND OLD.blob_oid IS NEW.blob_oid AND OLD.lang IS NEW.lang AND OLD.parse_variant IS NEW.parse_variant AND OLD.generation IS NEW.generation)
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id,lang,generation,revision,epoch)
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM resolution_unit_summary_members AS m INDEXED BY resolution_unit_summary_members_blob CROSS JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (1) AND m.blob_id=OLD.id AND v.summary_id=m.summary_id AND v.lang='rust' AND r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807)
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM workspace_file_versions AS f INDEXED BY idx_workspace_file_versions_blob_root CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (1) AND f.blob_oid=OLD.blob_oid AND f.lang='rust' AND f.generation=OLD.generation AND f.input_kind='source' AND r.retiring <> 2 AND r.workspace_id=f.workspace_id AND r.lang=f.lang AND r.generation=f.generation AND r.revision>=f.valid_from AND r.revision<=COALESCE(f.valid_until-1,9223372036854775807) AND OLD.lang='rust'
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM resolution_unit_summary_members AS m INDEXED BY resolution_unit_summary_members_blob CROSS JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (1) AND m.blob_id=NEW.id AND v.summary_id=m.summary_id AND v.lang='rust' AND r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807)
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM workspace_file_versions AS f INDEXED BY idx_workspace_file_versions_blob_root CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (1) AND f.blob_oid=NEW.blob_oid AND f.lang='rust' AND f.generation=NEW.generation AND f.input_kind='source' AND r.retiring <> 2 AND r.workspace_id=f.workspace_id AND r.lang=f.lang AND r.generation=f.generation AND r.revision>=f.valid_from AND r.revision<=COALESCE(f.valid_until-1,9223372036854775807) AND NEW.lang='rust'
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM blobs AS d CROSS JOIN blobs AS b CROSS JOIN resolution_unit_summary_members AS m INDEXED BY resolution_unit_summary_members_blob CROSS JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (d.id=NEW.id AND b.id=d.id) AND m.blob_id=b.id AND v.summary_id=m.summary_id AND v.lang='rust' AND r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807)
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM blobs AS d CROSS JOIN blobs AS b CROSS JOIN workspace_file_versions AS f INDEXED BY idx_workspace_file_versions_blob_root CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (d.id=NEW.id AND b.id=d.id) AND f.blob_oid=b.blob_oid AND f.lang='rust' AND f.generation=b.generation AND f.input_kind='source' AND r.retiring <> 2 AND r.workspace_id=f.workspace_id AND r.lang=f.lang AND r.generation=f.generation AND r.revision>=f.valid_from AND r.revision<=COALESCE(f.valid_until-1,9223372036854775807) AND b.lang='rust'
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM blobs AS d CROSS JOIN blobs AS b CROSS JOIN resolution_unit_summary_members AS m INDEXED BY resolution_unit_summary_members_blob CROSS JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (d.blob_oid=NEW.blob_oid AND d.lang=NEW.lang AND d.parse_variant=NEW.parse_variant AND b.id=d.id) AND m.blob_id=b.id AND v.summary_id=m.summary_id AND v.lang='rust' AND r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807)
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM blobs AS d CROSS JOIN blobs AS b CROSS JOIN workspace_file_versions AS f INDEXED BY idx_workspace_file_versions_blob_root CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (d.blob_oid=NEW.blob_oid AND d.lang=NEW.lang AND d.parse_variant=NEW.parse_variant AND b.id=d.id) AND f.blob_oid=b.blob_oid AND f.lang='rust' AND f.generation=b.generation AND f.input_kind='source' AND r.retiring <> 2 AND r.workspace_id=f.workspace_id AND r.lang=f.lang AND r.generation=f.generation AND r.revision>=f.valid_from AND r.revision<=COALESCE(f.valid_until-1,9223372036854775807) AND b.lang='rust'
 ON CONFLICT(workspace_id,lang,generation,revision) DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

CREATE TRIGGER workspace_selection_epochs_blobs_delete BEFORE DELETE ON blobs
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id,lang,generation,revision,epoch)
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM resolution_unit_summary_members AS m INDEXED BY resolution_unit_summary_members_blob CROSS JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (1) AND m.blob_id=OLD.id AND v.summary_id=m.summary_id AND v.lang='rust' AND r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807)
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM workspace_file_versions AS f INDEXED BY idx_workspace_file_versions_blob_root CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (1) AND f.blob_oid=OLD.blob_oid AND f.lang='rust' AND f.generation=OLD.generation AND f.input_kind='source' AND r.retiring <> 2 AND r.workspace_id=f.workspace_id AND r.lang=f.lang AND r.generation=f.generation AND r.revision>=f.valid_from AND r.revision<=COALESCE(f.valid_until-1,9223372036854775807) AND OLD.lang='rust'
 ON CONFLICT(workspace_id,lang,generation,revision) DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

CREATE TRIGGER workspace_selection_epochs_surface_sets_insert BEFORE INSERT ON surface_sets
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id,lang,generation,revision,epoch)
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM blobs AS b CROSS JOIN resolution_unit_summary_members AS m INDEXED BY resolution_unit_summary_members_blob CROSS JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (1 AND b.id=NEW.blob_id) AND m.blob_id=b.id AND v.summary_id=m.summary_id AND v.lang='rust' AND r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807)
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM blobs AS b CROSS JOIN workspace_file_versions AS f INDEXED BY idx_workspace_file_versions_blob_root CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (1 AND b.id=NEW.blob_id) AND f.blob_oid=b.blob_oid AND f.lang='rust' AND f.generation=b.generation AND f.input_kind='source' AND r.retiring <> 2 AND r.workspace_id=f.workspace_id AND r.lang=f.lang AND r.generation=f.generation AND r.revision>=f.valid_from AND r.revision<=COALESCE(f.valid_until-1,9223372036854775807) AND b.lang='rust'
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM surface_sets AS d CROSS JOIN blobs AS b CROSS JOIN resolution_unit_summary_members AS m INDEXED BY resolution_unit_summary_members_blob CROSS JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (d.set_id=NEW.set_id AND b.id=d.blob_id) AND m.blob_id=b.id AND v.summary_id=m.summary_id AND v.lang='rust' AND r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807)
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM surface_sets AS d CROSS JOIN blobs AS b CROSS JOIN workspace_file_versions AS f INDEXED BY idx_workspace_file_versions_blob_root CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (d.set_id=NEW.set_id AND b.id=d.blob_id) AND f.blob_oid=b.blob_oid AND f.lang='rust' AND f.generation=b.generation AND f.input_kind='source' AND r.retiring <> 2 AND r.workspace_id=f.workspace_id AND r.lang=f.lang AND r.generation=f.generation AND r.revision>=f.valid_from AND r.revision<=COALESCE(f.valid_until-1,9223372036854775807) AND b.lang='rust'
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM surface_sets AS d CROSS JOIN blobs AS b CROSS JOIN resolution_unit_summary_members AS m INDEXED BY resolution_unit_summary_members_blob CROSS JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (d.blob_id=NEW.blob_id AND d.list_digest=NEW.list_digest AND b.id=d.blob_id) AND m.blob_id=b.id AND v.summary_id=m.summary_id AND v.lang='rust' AND r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807)
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM surface_sets AS d CROSS JOIN blobs AS b CROSS JOIN workspace_file_versions AS f INDEXED BY idx_workspace_file_versions_blob_root CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (d.blob_id=NEW.blob_id AND d.list_digest=NEW.list_digest AND b.id=d.blob_id) AND f.blob_oid=b.blob_oid AND f.lang='rust' AND f.generation=b.generation AND f.input_kind='source' AND r.retiring <> 2 AND r.workspace_id=f.workspace_id AND r.lang=f.lang AND r.generation=f.generation AND r.revision>=f.valid_from AND r.revision<=COALESCE(f.valid_until-1,9223372036854775807) AND b.lang='rust'
 ON CONFLICT(workspace_id,lang,generation,revision) DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

CREATE TRIGGER workspace_selection_epochs_surface_sets_update BEFORE UPDATE ON surface_sets
WHEN NOT (OLD.set_id IS NEW.set_id AND OLD.blob_id IS NEW.blob_id AND OLD.source_facts_version IS NEW.source_facts_version AND OLD.go_source_version IS NEW.go_source_version AND OLD.producer_epoch IS NEW.producer_epoch AND OLD.list_digest IS NEW.list_digest AND OLD.fingerprint IS NEW.fingerprint AND OLD.admitted IS NEW.admitted AND OLD.format_tag IS NEW.format_tag)
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id,lang,generation,revision,epoch)
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM blobs AS b CROSS JOIN resolution_unit_summary_members AS m INDEXED BY resolution_unit_summary_members_blob CROSS JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (1 AND b.id=OLD.blob_id) AND m.blob_id=b.id AND v.summary_id=m.summary_id AND v.lang='rust' AND r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807)
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM blobs AS b CROSS JOIN workspace_file_versions AS f INDEXED BY idx_workspace_file_versions_blob_root CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (1 AND b.id=OLD.blob_id) AND f.blob_oid=b.blob_oid AND f.lang='rust' AND f.generation=b.generation AND f.input_kind='source' AND r.retiring <> 2 AND r.workspace_id=f.workspace_id AND r.lang=f.lang AND r.generation=f.generation AND r.revision>=f.valid_from AND r.revision<=COALESCE(f.valid_until-1,9223372036854775807) AND b.lang='rust'
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM blobs AS b CROSS JOIN resolution_unit_summary_members AS m INDEXED BY resolution_unit_summary_members_blob CROSS JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (1 AND b.id=NEW.blob_id) AND m.blob_id=b.id AND v.summary_id=m.summary_id AND v.lang='rust' AND r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807)
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM blobs AS b CROSS JOIN workspace_file_versions AS f INDEXED BY idx_workspace_file_versions_blob_root CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (1 AND b.id=NEW.blob_id) AND f.blob_oid=b.blob_oid AND f.lang='rust' AND f.generation=b.generation AND f.input_kind='source' AND r.retiring <> 2 AND r.workspace_id=f.workspace_id AND r.lang=f.lang AND r.generation=f.generation AND r.revision>=f.valid_from AND r.revision<=COALESCE(f.valid_until-1,9223372036854775807) AND b.lang='rust'
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM surface_sets AS d CROSS JOIN blobs AS b CROSS JOIN resolution_unit_summary_members AS m INDEXED BY resolution_unit_summary_members_blob CROSS JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (d.set_id=NEW.set_id AND b.id=d.blob_id) AND m.blob_id=b.id AND v.summary_id=m.summary_id AND v.lang='rust' AND r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807)
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM surface_sets AS d CROSS JOIN blobs AS b CROSS JOIN workspace_file_versions AS f INDEXED BY idx_workspace_file_versions_blob_root CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (d.set_id=NEW.set_id AND b.id=d.blob_id) AND f.blob_oid=b.blob_oid AND f.lang='rust' AND f.generation=b.generation AND f.input_kind='source' AND r.retiring <> 2 AND r.workspace_id=f.workspace_id AND r.lang=f.lang AND r.generation=f.generation AND r.revision>=f.valid_from AND r.revision<=COALESCE(f.valid_until-1,9223372036854775807) AND b.lang='rust'
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM surface_sets AS d CROSS JOIN blobs AS b CROSS JOIN resolution_unit_summary_members AS m INDEXED BY resolution_unit_summary_members_blob CROSS JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (d.blob_id=NEW.blob_id AND d.list_digest=NEW.list_digest AND b.id=d.blob_id) AND m.blob_id=b.id AND v.summary_id=m.summary_id AND v.lang='rust' AND r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807)
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM surface_sets AS d CROSS JOIN blobs AS b CROSS JOIN workspace_file_versions AS f INDEXED BY idx_workspace_file_versions_blob_root CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (d.blob_id=NEW.blob_id AND d.list_digest=NEW.list_digest AND b.id=d.blob_id) AND f.blob_oid=b.blob_oid AND f.lang='rust' AND f.generation=b.generation AND f.input_kind='source' AND r.retiring <> 2 AND r.workspace_id=f.workspace_id AND r.lang=f.lang AND r.generation=f.generation AND r.revision>=f.valid_from AND r.revision<=COALESCE(f.valid_until-1,9223372036854775807) AND b.lang='rust'
 ON CONFLICT(workspace_id,lang,generation,revision) DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

CREATE TRIGGER workspace_selection_epochs_surface_sets_delete BEFORE DELETE ON surface_sets
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id,lang,generation,revision,epoch)
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM blobs AS b CROSS JOIN resolution_unit_summary_members AS m INDEXED BY resolution_unit_summary_members_blob CROSS JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (1 AND b.id=OLD.blob_id) AND m.blob_id=b.id AND v.summary_id=m.summary_id AND v.lang='rust' AND r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807)
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM blobs AS b CROSS JOIN workspace_file_versions AS f INDEXED BY idx_workspace_file_versions_blob_root CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (1 AND b.id=OLD.blob_id) AND f.blob_oid=b.blob_oid AND f.lang='rust' AND f.generation=b.generation AND f.input_kind='source' AND r.retiring <> 2 AND r.workspace_id=f.workspace_id AND r.lang=f.lang AND r.generation=f.generation AND r.revision>=f.valid_from AND r.revision<=COALESCE(f.valid_until-1,9223372036854775807) AND b.lang='rust'
 ON CONFLICT(workspace_id,lang,generation,revision) DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

CREATE TRIGGER workspace_selection_epochs_source_fact_manifests_insert BEFORE INSERT ON source_fact_manifests
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id,lang,generation,revision,epoch)
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM blobs AS b CROSS JOIN resolution_unit_summary_members AS m INDEXED BY resolution_unit_summary_members_blob CROSS JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (1 AND b.id=NEW.blob_id) AND m.blob_id=b.id AND v.summary_id=m.summary_id AND v.lang='rust' AND r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807)
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM blobs AS b CROSS JOIN workspace_file_versions AS f INDEXED BY idx_workspace_file_versions_blob_root CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (1 AND b.id=NEW.blob_id) AND f.blob_oid=b.blob_oid AND f.lang='rust' AND f.generation=b.generation AND f.input_kind='source' AND r.retiring <> 2 AND r.workspace_id=f.workspace_id AND r.lang=f.lang AND r.generation=f.generation AND r.revision>=f.valid_from AND r.revision<=COALESCE(f.valid_until-1,9223372036854775807) AND b.lang='rust'
 ON CONFLICT(workspace_id,lang,generation,revision) DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

CREATE TRIGGER workspace_selection_epochs_source_fact_manifests_delete BEFORE DELETE ON source_fact_manifests
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id,lang,generation,revision,epoch)
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM blobs AS b CROSS JOIN resolution_unit_summary_members AS m INDEXED BY resolution_unit_summary_members_blob CROSS JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (1 AND b.id=OLD.blob_id) AND m.blob_id=b.id AND v.summary_id=m.summary_id AND v.lang='rust' AND r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807)
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1 FROM blobs AS b CROSS JOIN workspace_file_versions AS f INDEXED BY idx_workspace_file_versions_blob_root CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable WHERE (1 AND b.id=OLD.blob_id) AND f.blob_oid=b.blob_oid AND f.lang='rust' AND f.generation=b.generation AND f.input_kind='source' AND r.retiring <> 2 AND r.workspace_id=f.workspace_id AND r.lang=f.lang AND r.generation=f.generation AND r.revision>=f.valid_from AND r.revision<=COALESCE(f.valid_until-1,9223372036854775807) AND b.lang='rust'
 ON CONFLICT(workspace_id,lang,generation,revision) DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

-- Track the summary unit key read by the selected-publication integrity join.
DROP TRIGGER IF EXISTS workspace_selection_epochs_resolution_unit_summaries_update;
CREATE TRIGGER workspace_selection_epochs_resolution_unit_summaries_update
BEFORE UPDATE ON resolution_unit_summaries
WHEN NOT (OLD.summary_id IS NEW.summary_id AND OLD.summary_digest IS NEW.summary_digest AND OLD.lang IS NEW.lang AND OLD.unit_kind IS NEW.unit_kind AND OLD.unit_key IS NEW.unit_key AND OLD.producer_epoch IS NEW.producer_epoch AND OLD.derivation_identity IS NEW.derivation_identity AND OLD.publication_state IS NEW.publication_state)
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807)
 WHERE v.lang='rust' AND v.summary_id=OLD.summary_id AND (1)
 UNION
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807)
 WHERE v.lang='rust' AND v.summary_id=NEW.summary_id AND (1)
 UNION
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summaries AS displaced
 JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary ON v.summary_id=displaced.summary_id
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND r.revision<=COALESCE(v.valid_until-1,9223372036854775807)
 WHERE displaced.lang='rust' AND v.lang='rust'
 AND (displaced.summary_id=NEW.summary_id OR displaced.summary_digest=NEW.summary_digest)
 AND NOT (displaced.summary_id IS OLD.summary_id)
 ON CONFLICT(workspace_id, lang, generation, revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;
