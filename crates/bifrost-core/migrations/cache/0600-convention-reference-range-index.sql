DROP INDEX resolution_sites_reference_range;
CREATE INDEX resolution_sites_reference_range ON resolution_sites(blob_id, start_byte, end_byte, role, site, namespace, site_kind);
