-- Every trait implementation a member blob declares, placed in the module whose
-- body contains its impl header. The tier-1 trait-implementation family carries
-- both halves of `impl Trait for Type` as spelled routes and the impl's own
-- site, so this reads one relation per member blob, exactly as the root-route
-- family is read. The terminal row's position is the number of module segments
-- the side spells, which is 0 for a bare name.
--
-- The impl's own source declaration is found from its site. `impl_site` is the
-- subject type's reference site, whose reference context names the source
-- occurrence of the reference; that occurrence is a path segment of exactly
-- one Rust type, and that type is the subject of exactly one impl item. A
-- reference site is also its blob-local semantic key, so each step is a key
-- seek. When the steps do not name exactly one impl item the column is NULL.
-- Resolve source occurrence ownership once per trait-bearing blob. A lookup from
-- each reference context would repeatedly scan the blob's type segments:
-- their primary key uses the type occurrence rather than the segment.
-- Use the trait table's primary key for the existence probe even after ANALYZE.
WITH declarations AS MATERIALIZED (
  SELECT segment.blob_id, segment.occurrence_id,
         CASE WHEN count(DISTINCT item.declaration_id) = 1
              THEN min(item.declaration_id) END AS declaration_id
  FROM (
    SELECT DISTINCT members.blob_id
    FROM cr_members AS members
    WHERE EXISTS (
      SELECT 1 FROM resolution_trait_implementations AS has_trait NOT INDEXED
      WHERE has_trait.blob_id = members.blob_id
        AND has_trait.side = 'subject'
        AND has_trait.terminal_spelling IS NOT NULL
    )
  ) AS blobs
  CROSS JOIN source_rust_impl_items AS item ON item.blob_id=blobs.blob_id
  CROSS JOIN source_rust_type_segments AS segment
    ON segment.blob_id=item.blob_id
   AND segment.type_occurrence_id=item.target_type_occurrence_id
  GROUP BY segment.blob_id, segment.occurrence_id
)
INSERT INTO cr_impl_sources
SELECT DISTINCT members.blob_id, subject.relation_key, members.module_path, subject.impl_site,
       subject.terminal_spelling, subject.position,
       implemented.terminal_spelling, implemented.position, declaration.declaration_id
FROM cr_members AS members
CROSS JOIN resolution_trait_implementations AS subject NOT INDEXED
  ON subject.blob_id=members.blob_id AND subject.side='subject'
 AND subject.terminal_spelling IS NOT NULL
CROSS JOIN resolution_trait_implementations AS implemented
  ON implemented.blob_id=subject.blob_id
 AND implemented.relation_key=subject.relation_key
 AND implemented.side='trait' AND implemented.terminal_spelling IS NOT NULL
LEFT JOIN resolution_rust_reference_contexts AS context
  ON context.blob_id=subject.blob_id AND context.semantic_key=subject.impl_site
LEFT JOIN declarations AS declaration
  ON declaration.blob_id=context.blob_id AND declaration.occurrence_id=context.source_occurrence
{placement};
