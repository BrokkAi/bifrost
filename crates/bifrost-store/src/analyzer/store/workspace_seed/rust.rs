//! Rust projection rows whose content identities are shared with the source.

use rusqlite::{Transaction, params};

use super::super::{Result, WorkspaceId, WorkspaceSnapshots, sealed_families};

pub(super) fn copy_rust(
    tx: &Transaction<'_>,
    source: &WorkspaceSnapshots,
    destination: &WorkspaceId,
) -> Result<()> {
    let Some(snapshot) = source.get("rust") else {
        return Ok(());
    };
    let key = params![
        snapshot.workspace_id.as_str(),
        snapshot.generation.0,
        snapshot.revision,
        destination.as_str()
    ];
    for sql in [
        "INSERT INTO rust_unit_manifest_bindings(workspace_id,lang,generation,unit_key,valid_from,valid_until,manifest_file_version_id,eligible)
         SELECT ?4,v.lang,v.generation,v.unit_key,1,NULL,m.destination_file_version_id,v.eligible
         FROM rust_unit_manifest_bindings v LEFT JOIN temp.workspace_seed_file_versions m ON m.source_file_version_id=v.manifest_file_version_id
         WHERE v.workspace_id=?1 AND v.generation=?2 AND v.valid_from<=?3 AND (v.valid_until IS NULL OR ?3<v.valid_until)
         AND (v.manifest_file_version_id IS NULL OR m.destination_file_version_id IS NOT NULL)",
        "INSERT INTO rust_workspace_manifest_versions(file_version_id,workspace_id,lang,generation,input_kind,rel_path,blob_oid,valid_from,valid_until,file_present)
         SELECT m.destination_file_version_id,?4,v.lang,v.generation,v.input_kind,v.rel_path,v.blob_oid,1,NULL,v.file_present
         FROM rust_workspace_manifest_versions v JOIN temp.workspace_seed_file_versions m ON m.source_file_version_id=v.file_version_id
         WHERE v.workspace_id=?1 AND v.generation=?2 AND v.valid_from<=?3 AND (v.valid_until IS NULL OR ?3<v.valid_until)",
        "INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id,manifest_file_version_id)
         SELECT ?4,v.lang,v.generation,v.unit_key,v.profile_digest,1,v.summary_id,m.destination_file_version_id
         FROM rust_resolution_unit_summary_versions v
         JOIN resolution_unit_summary_versions p ON p.workspace_id=v.workspace_id AND p.lang=v.lang AND p.generation=v.generation AND p.unit_key=v.unit_key AND p.profile_digest=v.profile_digest AND p.valid_from=v.valid_from
         LEFT JOIN temp.workspace_seed_file_versions m ON m.source_file_version_id=v.manifest_file_version_id
         WHERE v.workspace_id=?1 AND v.generation=?2 AND p.valid_from<=?3 AND (p.valid_until IS NULL OR ?3<p.valid_until)
         AND (v.manifest_file_version_id IS NULL OR m.destination_file_version_id IS NOT NULL)",
    ] { tx.execute(sql, key)?; }
    {
        let _scope = sealed_families::Scope::new(tx, sealed_families::Owner::CrateTopology);
        for sql in [
            "INSERT INTO rust_package_route_versions(workspace_id,generation,manifest_path,manifest_file_version_id,valid_from,valid_until,derivation_identity,input_digest,output_digest)
             SELECT ?4,v.generation,v.manifest_path,m.destination_file_version_id,1,NULL,v.derivation_identity,v.input_digest,v.output_digest
             FROM rust_package_route_versions v JOIN temp.workspace_seed_file_versions m ON m.source_file_version_id=v.manifest_file_version_id
             WHERE v.workspace_id=?1 AND v.generation=?2 AND v.valid_from<=?3 AND (v.valid_until IS NULL OR ?3<v.valid_until)",
            "INSERT INTO rust_package_target_claims(route_set_id,unit_key,rel_path)
             SELECT d.route_set_id,c.unit_key,c.rel_path FROM rust_package_target_claims c
             JOIN rust_package_route_versions s ON s.route_set_id=c.route_set_id
             JOIN rust_package_route_versions d ON d.workspace_id=?4 AND d.generation=s.generation AND d.manifest_path=s.manifest_path AND d.valid_from=1
             WHERE s.workspace_id=?1 AND s.generation=?2 AND s.valid_from<=?3 AND (s.valid_until IS NULL OR ?3<s.valid_until)",
            "INSERT INTO rust_package_unavailable_targets(route_set_id,unit_key,target_kind,target_name,declared_root,normalized_workspace_root,configuration_digest,reason)
             SELECT d.route_set_id,c.unit_key,c.target_kind,c.target_name,c.declared_root,c.normalized_workspace_root,c.configuration_digest,c.reason FROM rust_package_unavailable_targets c
             JOIN rust_package_route_versions s ON s.route_set_id=c.route_set_id
             JOIN rust_package_route_versions d ON d.workspace_id=?4 AND d.generation=s.generation AND d.manifest_path=s.manifest_path AND d.valid_from=1
             WHERE s.workspace_id=?1 AND s.generation=?2 AND s.valid_from<=?3 AND (s.valid_until IS NULL OR ?3<s.valid_until)",
            "INSERT INTO rust_package_route_input_versions(workspace_id,generation,manifest_path,manifest_file_version_id,derivation_identity,valid_from,valid_until,input_digest)
             SELECT ?4,v.generation,v.manifest_path,m.destination_file_version_id,v.derivation_identity,1,NULL,v.input_digest
             FROM rust_package_route_input_versions v JOIN temp.workspace_seed_file_versions m ON m.source_file_version_id=v.manifest_file_version_id
             WHERE v.workspace_id=?1 AND v.generation=?2 AND v.valid_from<=?3 AND (v.valid_until IS NULL OR ?3<v.valid_until)",
            "INSERT INTO rust_package_route_source_inputs(input_set_id,rel_path,content_oid,input_kind,owner_manifest)
             SELECT d.input_set_id,c.rel_path,c.content_oid,c.input_kind,c.owner_manifest FROM rust_package_route_source_inputs c
             JOIN rust_package_route_input_versions s ON s.input_set_id=c.input_set_id
             JOIN rust_package_route_input_versions d ON d.workspace_id=?4 AND d.generation=s.generation AND d.manifest_path=s.manifest_path AND d.valid_from=1
             WHERE s.workspace_id=?1 AND s.generation=?2 AND s.valid_from<=?3 AND (s.valid_until IS NULL OR ?3<s.valid_until)",
            "INSERT INTO rust_package_route_unit_inputs(input_set_id,workspace_id,generation,unit_key,configuration_digest,summary_id,walk_input_digest)
             SELECT d.input_set_id,?4,c.generation,c.unit_key,c.configuration_digest,c.summary_id,c.walk_input_digest FROM rust_package_route_unit_inputs c
             JOIN rust_package_route_input_versions s ON s.input_set_id=c.input_set_id
             JOIN rust_package_route_input_versions d ON d.workspace_id=?4 AND d.generation=s.generation AND d.manifest_path=s.manifest_path AND d.valid_from=1
             WHERE s.workspace_id=?1 AND s.generation=?2 AND s.valid_from<=?3 AND (s.valid_until IS NULL OR ?3<s.valid_until)",
            "INSERT INTO rust_package_route_input_reads(unit_input_id,workspace_id,generation,rel_path,read_kind,probe_key,selected_path,content_oid,present)
             SELECT du.unit_input_id,?4,c.generation,c.rel_path,c.read_kind,c.probe_key,c.selected_path,c.content_oid,c.present FROM rust_package_route_input_reads c
             JOIN rust_package_route_unit_inputs su ON su.unit_input_id=c.unit_input_id
             JOIN rust_package_route_input_versions s ON s.input_set_id=su.input_set_id
             JOIN rust_package_route_input_versions d ON d.workspace_id=?4 AND d.generation=s.generation AND d.manifest_path=s.manifest_path AND d.valid_from=1
             JOIN rust_package_route_unit_inputs du ON du.input_set_id=d.input_set_id AND du.unit_key=su.unit_key
             WHERE s.workspace_id=?1 AND s.generation=?2 AND s.valid_from<=?3 AND (s.valid_until IS NULL OR ?3<s.valid_until)",
            "INSERT INTO rust_workspace_claimed_paths(workspace_id,generation,unit_key,rel_path,derivation_identity,valid_from,valid_until)
             SELECT ?4,generation,unit_key,rel_path,derivation_identity,1,NULL FROM rust_workspace_claimed_paths
             WHERE workspace_id=?1 AND generation=?2 AND valid_from<=?3 AND (valid_until IS NULL OR ?3<valid_until)",
        ] { tx.execute(sql, key)?; }
    }
    // Frontier headers and providers are workspace-local, but reader sets and
    // their footprints are immutable shared objects. Keep those IDs unchanged.
    // Copy only headers a reader of the source revision can select: the
    // consumer's summary selected at R and the current producer identity
    // (HEADER_SQL's owner join and derivation_identity binding). Headers of
    // other retained summaries or older producers are unreadable at (B,1)
    // and would make seed cost grow with retained history. Descendants are
    // driven from the copied destination headers.
    tx.execute(
        "INSERT INTO rust_content_frontiers(workspace_id,generation,consumer_unit,summary_id,attested,raw_input,content_key,derivation_identity,captured_identities_digest,publication_context,provider_count,reader_count,key_count,footprint_count)
         SELECT ?4,f.generation,f.consumer_unit,f.summary_id,f.attested,f.raw_input,f.content_key,f.derivation_identity,f.captured_identities_digest,f.publication_context,f.provider_count,f.reader_count,f.key_count,f.footprint_count
         FROM resolution_unit_summary_versions v
         JOIN rust_resolution_unit_summary_versions a USING(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id)
         JOIN resolution_unit_summaries summary ON summary.summary_id=v.summary_id
         JOIN rust_content_frontiers f ON f.workspace_id=v.workspace_id AND f.generation=v.generation AND f.consumer_unit=v.unit_key AND f.summary_id=v.summary_id
         WHERE v.workspace_id=?1 AND v.lang='rust' AND v.generation=?2 AND v.valid_from<=?3 AND (v.valid_until IS NULL OR ?3<v.valid_until)
           AND summary.publication_state='complete' AND f.derivation_identity=?5",
        params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision,
            destination.as_str(),
            super::super::rust_frontier_evidence::producer_identity().as_slice()
        ],
    )?;
    for sql in [
        "INSERT INTO rust_frontier_providers(frontier_id,provider_unit,captured_publication_digest,availability,read_kind)
         SELECT d.frontier_id,p.provider_unit,p.captured_publication_digest,p.availability,p.read_kind FROM rust_content_frontiers d
         JOIN rust_content_frontiers s ON s.workspace_id=?1 AND s.generation=d.generation AND s.consumer_unit=d.consumer_unit AND s.content_key=d.content_key
         JOIN rust_frontier_providers p ON p.frontier_id=s.frontier_id
         WHERE d.workspace_id=?4 AND d.generation=?2 AND ?3>0",
        "INSERT INTO rust_frontier_readers_v2(provider_id,reader,reader_set_id,expected_digest)
         SELECT dp.provider_id,r.reader,r.reader_set_id,r.expected_digest FROM rust_content_frontiers d
         JOIN rust_content_frontiers s ON s.workspace_id=?1 AND s.generation=d.generation AND s.consumer_unit=d.consumer_unit AND s.content_key=d.content_key
         JOIN rust_frontier_providers sp ON sp.frontier_id=s.frontier_id
         JOIN rust_frontier_providers dp ON dp.frontier_id=d.frontier_id AND dp.provider_unit=sp.provider_unit
         JOIN rust_frontier_readers_v2 r ON r.provider_id=sp.provider_id
         WHERE d.workspace_id=?4 AND d.generation=?2 AND ?3>0",
        "INSERT INTO rust_snapshot_manifest_set_digests(workspace_id,lang,generation,revision,state,manifest_set_digest)
         SELECT ?4,lang,generation,1,state,manifest_set_digest FROM rust_snapshot_manifest_set_digests WHERE workspace_id=?1 AND generation=?2 AND revision=?3",
        "INSERT INTO rust_source_listing_certificates(workspace_id,lang,generation,revision,derivation_identity,complete,bounded_tree_oid,materialized_digest)
         SELECT ?4,lang,generation,1,derivation_identity,complete,bounded_tree_oid,materialized_digest FROM rust_source_listing_certificates WHERE workspace_id=?1 AND generation=?2 AND revision=?3",
        "INSERT INTO rust_source_listing_failures(workspace_id,lang,generation,revision,rel_path,reason)
         SELECT ?4,lang,generation,1,rel_path,reason FROM rust_source_listing_failures WHERE workspace_id=?1 AND generation=?2 AND revision=?3",
        "INSERT INTO rust_source_listing_materialized(workspace_id,lang,generation,revision,role,path)
         SELECT ?4,lang,generation,1,role,path FROM rust_source_listing_materialized WHERE workspace_id=?1 AND generation=?2 AND revision=?3",
        "INSERT INTO rust_unit_manifest_binding_receipts(workspace_id,lang,generation,revision,roster,derivation_identity,discovery_complete)
         SELECT ?4,lang,generation,1,roster,derivation_identity,discovery_complete FROM rust_unit_manifest_binding_receipts WHERE workspace_id=?1 AND generation=?2 AND revision=?3",
        "INSERT INTO rust_unit_manifest_binding_receipt_failures(workspace_id,lang,generation,revision,roster,derivation_identity,scope_path,category)
         SELECT ?4,lang,generation,1,roster,derivation_identity,scope_path,category FROM rust_unit_manifest_binding_receipt_failures WHERE workspace_id=?1 AND generation=?2 AND revision=?3",
    ] { tx.execute(sql, key)?; }
    {
        let _scope = sealed_families::Scope::new(tx, sealed_families::Owner::CrateTopology);
        for sql in [
            "INSERT INTO rust_package_route_publications(workspace_id,lang,generation,revision,derivation_identity,complete)
             SELECT ?4,lang,generation,1,derivation_identity,complete FROM rust_package_route_publications WHERE workspace_id=?1 AND generation=?2 AND revision=?3",
            "INSERT INTO rust_crate_reconciliations(workspace_id,generation,revision,derivation_identity,route_publication_attempt)
             SELECT ?4,generation,1,derivation_identity,route_publication_attempt FROM rust_crate_reconciliations WHERE workspace_id=?1 AND generation=?2 AND revision=?3",
            "INSERT INTO rust_feature_discoveries(workspace_id,generation,input_digest,publication_revision)
             SELECT ?4,s.generation,s.input_digest,1 FROM rust_feature_discoveries s
             JOIN rust_crate_reconciliations d ON d.workspace_id=?4 AND d.generation=s.generation
             WHERE s.workspace_id=?1 AND s.generation=?2 AND s.publication_revision=?3",
            "INSERT INTO rust_feature_projections(workspace_id,generation,input_digest,unit_key,projection_digest,complete,reason,manifest_path,configuration_directory)
             SELECT ?4,s.generation,s.input_digest,s.unit_key,s.projection_digest,s.complete,s.reason,s.manifest_path,s.configuration_directory FROM rust_feature_projections s
             JOIN rust_feature_discoveries d ON d.workspace_id=?4 AND d.generation=s.generation AND d.input_digest=s.input_digest
             WHERE s.workspace_id=?1 AND s.generation=?2 AND ?3>0",
            "INSERT INTO rust_feature_projection_packages(workspace_id,generation,input_digest,unit_key,manifest_path,features,complete)
             SELECT ?4,s.generation,s.input_digest,s.unit_key,s.manifest_path,s.features,s.complete FROM rust_feature_projection_packages s
             JOIN rust_feature_projections d ON d.workspace_id=?4 AND d.generation=s.generation AND d.input_digest=s.input_digest AND d.unit_key=s.unit_key
             WHERE s.workspace_id=?1 AND s.generation=?2 AND ?3>0",
        ] { tx.execute(sql, key)?; }
    }
    {
        let _scope = sealed_families::Scope::new(tx, sealed_families::Owner::UnitSummary);
        // The immutable products are shared. Only the intervals active at the
        // source revision belong to the new projection, starting at revision 1.
        tx.execute(
            "INSERT INTO rust_placement_root_route_selections(workspace_id,lang,generation,unit_key,rel_path,valid_from,valid_until,summary_id,blob_id,product_digest)
             SELECT ?4,s.lang,s.generation,s.unit_key,s.rel_path,1,NULL,s.summary_id,s.blob_id,s.product_digest
             FROM rust_placement_root_route_selections s
             JOIN rust_placement_root_route_publications p ON p.workspace_id=s.workspace_id AND p.lang=s.lang AND p.generation=s.generation AND p.revision=?3
             JOIN workspace_revision_incarnations source_i ON source_i.workspace_id=p.workspace_id AND source_i.lang=p.lang AND source_i.generation=p.generation AND source_i.revision=p.revision AND source_i.incarnation=p.incarnation
             JOIN workspace_revision_incarnations destination_i ON destination_i.workspace_id=?4 AND destination_i.lang=p.lang AND destination_i.generation=p.generation AND destination_i.revision=1
             WHERE s.workspace_id=?1 AND s.lang='rust' AND s.generation=?2 AND s.valid_from<=?3 AND (s.valid_until IS NULL OR ?3<s.valid_until)", key,
        )?;
        tx.execute(
            "INSERT INTO rust_placement_root_route_publications(workspace_id,lang,generation,revision,incarnation,derivation_identity,authority_digest,expected_file_count)
             SELECT ?4,p.lang,p.generation,1,i.incarnation,p.derivation_identity,p.authority_digest,p.expected_file_count FROM rust_placement_root_route_publications p
             JOIN workspace_revision_incarnations source_i ON source_i.workspace_id=p.workspace_id AND source_i.lang=p.lang AND source_i.generation=p.generation AND source_i.revision=p.revision AND source_i.incarnation=p.incarnation
             JOIN workspace_revision_incarnations i ON i.workspace_id=?4 AND i.lang=p.lang AND i.generation=p.generation AND i.revision=1
             WHERE p.workspace_id=?1 AND p.generation=?2 AND p.revision=?3", key,
        )?;
    }
    Ok(())
}
