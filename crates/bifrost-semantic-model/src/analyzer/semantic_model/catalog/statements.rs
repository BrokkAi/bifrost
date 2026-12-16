//! Raw questions on one immutable active set. Guards, ranking, composition and
//! language interpretation remain with the shared runtime algorithms.

/// Exact provider-bound owner lookup. The caller supplies only its selected
/// manifest digests and still validates shard ownership at the reader boundary.
/// Both rows are returned when the public owner has a private original, so the
/// caller can detect inconsistent or duplicated publication.
pub const JVM_PROVIDER_HIERARCHY_OWNER: &str = r#"WITH manifests AS MATERIALIZED (
 SELECT DISTINCT CAST(value AS TEXT) AS digest FROM json_each(:manifests)
)
SELECT t.source_db,t.shard_key,t.record_json,0 AS private
FROM active_catalog_declaration_types t
JOIN manifests m ON m.digest=t.manifest_digest
WHERE t.record_id=:id
UNION ALL
SELECT p.source_db,p.shard_key,
       json_extract(p.record_json,'$.__jvm_hierarchy_payload.type') AS record_json,1 AS private
FROM active_jvm_hierarchy_payloads p
JOIN active_catalog_semantic_rows_indexed_shards s USING(source_db,shard_key)
JOIN manifests m ON m.digest=s.manifest_digest
WHERE p.record_id=char(1)||:id;"#;

pub const TYPES_BY_ID: &str =
    r#"SELECT t.* FROM active_catalog_declaration_types AS t WHERE t.record_id=:id;"#;

/// Batch the same indexed raw-ID question for matching search records and
/// identity conflicts. No owner/member family is hydrated by this question.
pub const TYPES_BY_IDS: &str = r#"WITH ids AS MATERIALIZED (
 SELECT DISTINCT CAST(value AS TEXT) AS id FROM json_each(:ids)
)
SELECT t.* FROM ids CROSS JOIN active_catalog_declaration_types t ON t.record_id=ids.id;"#;

pub const MEMBERS_BY_IDS: &str = r#"WITH ids AS MATERIALIZED (
 SELECT DISTINCT CAST(value AS TEXT) AS id FROM json_each(:ids)
)
SELECT m.* FROM ids CROSS JOIN active_catalog_declaration_members m ON m.record_id=ids.id;"#;

/// Raw IDs are pack-local. Materialize the two scalar inputs separately so
/// joining the compound active views cannot move an ID scan inside the name
/// loop. Seek names through their record index for these selected owners only;
/// their database and shard predicates preserve active membership. The names
/// view would let SQLite choose a whole-shard scan even for one requested key.
pub const SEARCH_OWNER_QUALIFICATIONS: &str = r#"WITH ids AS MATERIALIZED (
 SELECT DISTINCT CAST(value AS TEXT) AS id FROM json_each(:ids)
), selected_types AS MATERIALIZED (
 SELECT t.source_db,t.shard_key,t.record_key,t.record_id,
        COALESCE(json_type(t.record_json,'$.guard') <> 'null',0) AS guarded,
        json_extract(t.record_json,'$.name') AS owner_name
 FROM ids CROSS JOIN active_catalog_declaration_types t ON t.record_id=ids.id
), names AS MATERIALIZED (
 SELECT 'durable' AS source_db,n.shard_key,n.record_key,n.language
 FROM selected_types st CROSS JOIN main.catalog_declaration_names n
 INDEXED BY catalog_declaration_names_record
 ON n.record_key=st.record_key AND n.shard_key=st.shard_key
 WHERE st.source_db='durable' AND n.identity_name=1
 UNION ALL
 SELECT 'session' AS source_db,n.shard_key,n.record_key,n.language
 FROM selected_types st CROSS JOIN session.catalog_declaration_names n
 INDEXED BY catalog_declaration_names_record
 ON n.record_key=st.record_key AND n.shard_key=st.shard_key
 WHERE st.source_db='session' AND n.identity_name=1
)
SELECT t.source_db,t.shard_key,t.record_key,t.record_id,n.language,t.guarded,t.owner_name
FROM selected_types t JOIN names n USING(source_db,shard_key,record_key);"#;

pub const TYPES_BY_IDENTITY_NAME: &str = r#"SELECT t.* FROM active_catalog_declaration_names AS n
JOIN active_catalog_declaration_types AS t
  USING(source_db,shard_key,record_key)
WHERE n.name=:name AND n.identity_name=1;"#;

/// Exact surviving member guards for a bounded provider/record set. The
/// selected physical shards and pack digests come from the owning readers.
pub const SURVIVING_PROVIDER_MEMBERS_GUARDS: &str = r#"WITH selected AS MATERIALIZED (
 SELECT json_extract(value,'$.source_db') AS source_db,
        CAST(json_extract(value,'$.shard_key') AS INTEGER) AS shard_key,
        json_extract(value,'$.digest') AS digest FROM json_each(:shards)
), requested AS MATERIALIZED (
 SELECT json_extract(value,'$[0]') AS digest, json_extract(value,'$[1]') AS record_id
 FROM json_each(:pairs)
) SELECT m.source_db,m.shard_key,r.digest,r.record_id,
         json_extract(m.record_json,'$.id') AS actual_id,
         json_extract(m.record_json,'$.guard') AS guard_json
FROM requested r CROSS JOIN active_catalog_declaration_members m ON m.record_id=r.record_id
JOIN selected s ON s.source_db=m.source_db AND s.shard_key=m.shard_key AND s.digest=r.digest
LIMIT :cap"#;

pub const MEMBERS_BY_ID: &str =
    r#"SELECT m.* FROM active_catalog_declaration_members AS m WHERE m.record_id=:id;"#;

pub const MEMBERS_BY_OWNER_NAME: &str = r#"SELECT m.* FROM active_catalog_declaration_members AS m
WHERE m.owner_id=:owner AND m.name=:name
UNION ALL
SELECT m.* FROM active_catalog_member_aliases AS a
JOIN active_catalog_declaration_members AS m
  ON m.source_db=a.source_db AND m.shard_key=a.shard_key
 AND m.record_key=a.member_key
WHERE a.alias=:name AND m.owner_id=:owner;"#;

pub const MEMBER_IDS_BY_OWNERS: &str = r#"WITH owners AS MATERIALIZED (
  SELECT DISTINCT value FROM json_each(:owner_ids)
)
SELECT m.source_db,m.shard_key,m.record_key,m.record_id
FROM owners CROSS JOIN active_catalog_declaration_members m
WHERE m.owner_id=owners.value;"#;

pub const MEMBERS_BY_OWNERS: &str = r#"SELECT m.* FROM active_catalog_declaration_members AS m
WHERE m.owner_id IN (SELECT value FROM json_each(:owner_ids));"#;

pub const TYPES_BY_NAME: &str = r#"SELECT t.* FROM active_catalog_declaration_names AS n
JOIN active_catalog_declaration_types AS t
  USING(source_db,shard_key,record_key)
WHERE n.name=:name;"#;

/// One declared type named `root` or below the dotted root: a sargable range
/// over the indexed `name` (the `substr` only drops spellings that merely sort
/// inside the range), stopping at the first row and returning its optional
/// declaration guard so the caller can enforce target/toolchain exclusions.
pub const TYPE_ROOT_PRESENT: &str = r#"WITH selected_names AS NOT MATERIALIZED (
  SELECT 'durable' AS source_db,n.shard_key,n.record_key
  FROM main.catalog_declaration_names n INDEXED BY catalog_declaration_names_lookup
  WHERE n.name>=:root AND n.name<:high AND n.language='rust'
    AND (n.name=:root OR substr(n.name,1,length(:low))=:low)
  UNION ALL
  SELECT 'session' AS source_db,n.shard_key,n.record_key
  FROM session.catalog_declaration_names n INDEXED BY catalog_declaration_names_lookup
  WHERE n.name>=:root AND n.name<:high AND n.language='rust'
    AND (n.name=:root OR substr(n.name,1,length(:low))=:low)
)
SELECT t.source_db,t.shard_key,t.record_key,t.record_id,
       CASE
         WHEN json_type(t.record_json,'$.guard') IS NULL
           OR json_type(t.record_json,'$.guard')='null' THEN NULL
         ELSE json(json_extract(t.record_json,'$.guard'))
       END AS guard_json
FROM selected_names n CROSS JOIN active_catalog_declaration_types t
  ON t.source_db=n.source_db AND t.shard_key=n.shard_key AND t.record_key=n.record_key
LIMIT 1;"#;

/// Full candidate scan for `declares_type_root` when the `LIMIT 1` probe
/// (`TYPE_ROOT_PRESENT`) landed on a guarded declaration excluded by the
/// shard's active target or toolchain.
pub const TYPE_ROOT_PRESENT_ALL: &str = r#"WITH selected_names AS NOT MATERIALIZED (
  SELECT 'durable' AS source_db,n.shard_key,n.record_key
  FROM main.catalog_declaration_names n INDEXED BY catalog_declaration_names_lookup
  WHERE n.name>=:root AND n.name<:high AND n.language='rust'
    AND (n.name=:root OR substr(n.name,1,length(:low))=:low)
  UNION ALL
  SELECT 'session' AS source_db,n.shard_key,n.record_key
  FROM session.catalog_declaration_names n INDEXED BY catalog_declaration_names_lookup
  WHERE n.name>=:root AND n.name<:high AND n.language='rust'
    AND (n.name=:root OR substr(n.name,1,length(:low))=:low)
)
SELECT t.source_db,t.shard_key,t.record_key,t.record_id,
       CASE
         WHEN json_type(t.record_json,'$.guard') IS NULL
           OR json_type(t.record_json,'$.guard')='null' THEN NULL
         ELSE json(json_extract(t.record_json,'$.guard'))
       END AS guard_json
FROM selected_names n CROSS JOIN active_catalog_declaration_types t
  ON t.source_db=n.source_db AND t.shard_key=n.shard_key AND t.record_key=n.record_key;"#;

pub const TYPE_IDENTITY_NAMES: &str = r#"SELECT n.* FROM active_catalog_declaration_names AS n
WHERE n.source_db=:source_db AND n.shard_key=:shard_key
  AND n.record_key=:record_key AND n.identity_name=1;"#;

pub const GROUP_OWNER_IDS: &str = r#"SELECT t.source_db,t.shard_key,t.record_key,t.record_id
FROM active_catalog_declaration_names n
JOIN active_catalog_declaration_types t USING(source_db,shard_key,record_key)
WHERE n.name=:name AND n.language=:language AND n.namespace=:namespace
  AND n.identity_name=1;"#;

pub const GROUP_OWNERS: &str = r#"SELECT t.* FROM active_catalog_declaration_names AS n
JOIN active_catalog_declaration_types AS t
  USING(source_db,shard_key,record_key)
WHERE n.name=:name AND n.language=:language AND n.namespace=:namespace
  AND n.identity_name=1;"#;

pub const RELATIONS_BY_ID: &str = r#"SELECT r.* FROM active_catalog_declaration_relations AS r
WHERE r.record_id=:id AND r.origin='relation_fact';"#;

pub const RELATIONS_FROM: &str = r#"SELECT r.* FROM active_catalog_declaration_relations AS r
WHERE r.from_id=:id AND r.origin='relation_fact';"#;

pub const RELATIONS_TO: &str = r#"SELECT r.* FROM active_catalog_declaration_relations AS r
WHERE r.to_id=:id AND r.origin='relation_fact';"#;

/// Seek the relation index once per requested ID. With `from_id IN (SELECT ...
/// json_each)` through the compound active view the planner drove the view's
/// branches from the active-shard list and filtered every relation row of every
/// active shard (about 10 ms a statement, whatever the ID count). Materializing
/// the IDs and joining them in as the outer loop makes `from_id=?` the seek, as
/// MEMBER_IDS_BY_OWNERS does. `DISTINCT` keeps one row per relation when an ID is
/// repeated, as `IN` did.
pub const OVERLAY_RELATIONS_FROM: &str = r#"WITH owners AS MATERIALIZED (
  SELECT DISTINCT value FROM json_each(:owner_ids)
)
SELECT r.* FROM owners CROSS JOIN active_catalog_declaration_relations r
WHERE r.from_id=owners.value;"#;

/// The target-side twin of OVERLAY_RELATIONS_FROM, seeking `to_id`.
pub const OVERLAY_RELATIONS_TO: &str = r#"WITH targets AS MATERIALIZED (
  SELECT DISTINCT value FROM json_each(:raw_targets)
)
SELECT r.* FROM targets CROSS JOIN active_catalog_declaration_relations r
WHERE r.to_id=targets.value;"#;

pub const ANCESTOR_RELATIONS: &str = r#"SELECT r.* FROM active_catalog_declaration_relations AS r
WHERE r.from_id IN (SELECT value FROM json_each(:owner_ids))
  AND r.relation_kind IN ('extends','implements','uses_trait',
                         'mixin_include','mixin_prepend');"#;

pub const REFERENCE_RELATIONS: &str = r#"SELECT r.* FROM active_catalog_declaration_relations AS r
WHERE r.to_id IN (SELECT value FROM json_each(:raw_targets))
  AND r.relation_kind='references';"#;

pub const RULES_BY_ID: &str =
    r#"SELECT g.* FROM active_catalog_generator_rules AS g WHERE g.record_id=:id;"#;

pub const RULES: &str = r#"SELECT g.* FROM active_catalog_generator_rules AS g;"#;

pub const RULES_BY_TRIGGER: &str = r#"SELECT g.* FROM active_catalog_generator_rules AS g
WHERE g.trigger_family=:family AND g.trigger_key=:key;"#;

pub const RULES_BY_CALL: &str = r#"SELECT g.* FROM active_catalog_generator_rules AS g
WHERE g.trigger_family='call' AND g.trigger_key=:owner AND g.call_member=:member;"#;

pub const SUMMARY_TARGET: &str = r#"SELECT p.* FROM active_catalog_procedure_summaries AS p
WHERE p.language=:realm AND p.target_path=:path AND p.target_symbol=:symbol
  AND p.has_receiver=:receiver AND p.declared_arity=:formal_arity;"#;

pub const SUMMARY_PATH: &str = "SELECT p.* FROM active_catalog_procedure_summaries p WHERE p.language=:realm AND p.target_path=:path";

pub const SUMMARY_MEMBER: &str = r#"SELECT p.* FROM active_catalog_procedure_summaries AS p
WHERE p.language=:realm AND p.owner_fqn IN (SELECT value FROM json_each(:owners))
  AND p.member=:member AND p.has_receiver=:receiver;"#;

pub const SUMMARY_APPLICABLE: &str = r#"SELECT p.* FROM active_catalog_procedure_summaries AS p
WHERE p.language=:realm AND p.owner_fqn IN (SELECT value FROM json_each(:owners))
  AND p.member=:member AND p.has_receiver=:receiver
  AND ((p.variadic=0 AND p.declared_arity=:actual_arity)
    OR (p.variadic=1 AND p.minimum_actual_count<=:actual_arity)
    OR (p.optional_minimum IS NOT NULL
        AND p.optional_minimum<=:actual_arity AND p.declared_arity>=:actual_arity));"#;

pub const SUMMARY_ABSENT_OWNERS: &str = r#"SELECT DISTINCT p.owner_fqn FROM active_catalog_procedure_summaries AS p
WHERE p.language=:realm AND p.member=:member AND p.has_receiver=:receiver
  AND p.normal_continuation_absent=1 AND p.owner_fqn IS NOT NULL;"#;

pub const SUMMARY_ABSENT_FAMILIES: &str = r#"SELECT DISTINCT p.owner_fqn,p.member,p.has_receiver
FROM active_catalog_procedure_summaries AS p
WHERE p.language=:realm AND p.normal_continuation_absent=1
  AND p.owner_fqn IS NOT NULL AND p.member IS NOT NULL;"#;

pub const SUMMARY_MEMBER_CANDIDATES: &str = r#"SELECT p.* FROM active_catalog_procedure_summaries AS p
WHERE p.language=:realm AND p.member=:member AND p.has_receiver=:receiver;"#;

pub const SUMMARY_RECEIVERLESS: &str = r#"SELECT 1 FROM active_catalog_procedure_summaries AS p
WHERE p.language=:realm AND p.owner_fqn=:owner AND p.member=:member
  AND p.has_receiver=0 LIMIT 1;"#;

pub const SUMMARY_TARGETS_BY_SHARD: &str = "SELECT p.source_db,p.shard_key,p.record_id,json_extract(p.record_json,'$.target') AS target_json FROM active_catalog_procedure_summaries p WHERE p.source_db=:source_db AND p.shard_key=:shard_key ORDER BY p.record_key";
pub const SUMMARY_CONTRACT_TARGETS_BY_SHARD: &str = "SELECT p.source_db,p.shard_key,p.record_id,json_extract(p.record_json,'$.target') AS target_json FROM active_catalog_procedure_summaries p WHERE p.source_db=:source_db AND p.shard_key=:shard_key AND (json_array_length(p.record_json,'$.result_contracts')>0 OR (json_extract(p.record_json,'$.completeness') IS NOT 'complete' AND p.normal_continuation_absent=0)) ORDER BY p.record_key";

pub const SUMMARY_BY_ID: &str = r#"SELECT p.* FROM active_catalog_procedure_summaries AS p
WHERE p.source_db=:source_db AND p.shard_key=:shard_key
  AND p.record_id=:id;"#;

// The schema does not prove the first (model_id, id) key unique across
// shards. Equal first keys require the full-sequence tie-break; it must not
// be removed as redundant.
pub const SUMMARY_SHARD_SEQUENCE: &str = r#"SELECT p.record_id,json_extract(p.record_json,'$.model_id') AS model_id
FROM active_catalog_procedure_summaries AS p
WHERE p.source_db=:source_db AND p.shard_key=:shard_key
ORDER BY p.record_id;"#;

// The schema does not prove the first (model_id, id) key unique across
// shards. Equal first keys require the full-sequence tie-break; it must not
// be removed as redundant.
pub const SUMMARY_SHARD_FIRST: &str = r#"SELECT p.record_id,json_extract(p.record_json,'$.model_id') AS model_id
FROM active_catalog_procedure_summaries AS p
WHERE p.source_db=:source_db AND p.shard_key=:shard_key
ORDER BY p.record_id LIMIT 1;"#;

pub const COLLECTION_FLOWS: &str = r#"SELECT f.* FROM active_catalog_collection_flows AS f
WHERE f.callable IN (SELECT value FROM json_each(:callable_ids));"#;

pub const CONDITIONAL_REFINEMENTS: &str = r#"SELECT f.* FROM active_catalog_conditional_type_refinements AS f
WHERE f.callable IN (SELECT value FROM json_each(:callable_ids));"#;

pub const DEFERRED_YIELDS: &str = r#"SELECT y.* FROM active_catalog_deferred_yields AS y
WHERE y.factory IN (SELECT value FROM json_each(:factory_ids))
  AND y.resume=:resume AND y.handle_type=:handle_type;"#;

pub const DEFERRED_YIELDS_BY_FACTORY: &str = r#"SELECT y.* FROM active_catalog_deferred_yields AS y
WHERE y.factory IN (SELECT value FROM json_each(:factory_ids));"#;

pub const COLLECTION_FLOWS_BY_SHARD: &str = "SELECT f.* FROM active_catalog_collection_flows f WHERE f.source_db=:source_db AND f.shard_key=:shard_key ORDER BY f.record_key";
pub const CONDITIONAL_REFINEMENTS_BY_SHARD: &str = "SELECT f.* FROM active_catalog_conditional_type_refinements f WHERE f.source_db=:source_db AND f.shard_key=:shard_key ORDER BY f.record_key";
pub const DEFERRED_YIELDS_BY_SHARD: &str = "SELECT f.* FROM active_catalog_deferred_yields f WHERE f.source_db=:source_db AND f.shard_key=:shard_key ORDER BY f.record_key";
pub const RULES_BY_SHARD: &str = "SELECT f.* FROM active_catalog_generator_rules f WHERE f.source_db=:source_db AND f.shard_key=:shard_key ORDER BY f.record_key";
pub const SOURCE_TYPES: &str =
    "SELECT t.* FROM active_catalog_declaration_types t WHERE t.authored_path IS NOT NULL";
pub const SOURCE_MEMBERS: &str =
    "SELECT m.* FROM active_catalog_declaration_members m WHERE m.authored_path IS NOT NULL";

pub const RUNTIME_VALUES: &str = r#"SELECT p.* FROM active_catalog_runtime_value_payloads AS p
WHERE p.source_db=:source_db AND p.shard_key=:shard_key;"#;

pub const RUNTIME_CONTRACTS: &str = r#"SELECT p.* FROM active_catalog_runtime_contract_payloads AS p
WHERE p.source_db=:source_db AND p.shard_key=:shard_key;"#;

pub const ALL_RUNTIME_VALUES: &str =
    r#"SELECT p.* FROM active_catalog_runtime_value_payloads AS p;"#;

pub const ALL_RUNTIME_CONTRACTS: &str =
    r#"SELECT p.* FROM active_catalog_runtime_contract_payloads AS p;"#;

pub const RUNTIME_EXPOSURES: &str = r#"SELECT e.source_db,e.shard_key,e.payload_key,e.exposure_ordinal,
       p.manifest_digest,p.shard_id,
       json_extract(p.record_json,'$.exposures['||e.exposure_ordinal||']') AS exposure_json
FROM active_catalog_runtime_exposures AS e
JOIN active_catalog_runtime_value_payloads AS p
  ON p.source_db=e.source_db AND p.shard_key=e.shard_key
 AND p.record_key=e.payload_key
WHERE e.binding_name=:binding;"#;

pub const RUNTIME_BEHAVIORS: &str = r#"SELECT b.source_db,b.shard_key,b.payload_key,b.behavior_ordinal,
       p.manifest_digest,p.shard_id,
       json_extract(p.record_json,'$.behaviors['||b.behavior_ordinal||']') AS behavior_json
FROM active_catalog_runtime_behaviors AS b
JOIN active_catalog_runtime_value_payloads AS p
  ON p.source_db=b.source_db AND p.shard_key=b.shard_key
 AND p.record_key=b.payload_key
WHERE b.exposure_id=:exposure AND b.container_member=:container;"#;

pub const PAYLOAD_FAMILY_PRESENCE: &str = r#"SELECT EXISTS(
SELECT 1 FROM active_catalog_semantic_payload_families AS f
WHERE f.source_db=:source_db AND f.shard_key=:shard_key AND f.family=:family);"#;

pub const TYPE_SPELLINGS: &str = r#"SELECT t.* FROM active_catalog_declaration_names AS n
JOIN active_catalog_declaration_types AS t USING(source_db,shard_key,record_key)
WHERE n.name=:name;"#;

pub const TYPE_SPELLINGS_FOLDED: &str = r#"WITH selected_names AS NOT MATERIALIZED (
  SELECT 'durable' AS source_db,n.shard_key,n.record_key
  FROM main.catalog_declaration_names n INDEXED BY catalog_declaration_names_ascii_folded
  WHERE n.name=:name COLLATE NOCASE AND n.language=:language
  UNION ALL
  SELECT 'session' AS source_db,n.shard_key,n.record_key
  FROM session.catalog_declaration_names n INDEXED BY catalog_declaration_names_ascii_folded
  WHERE n.name=:name COLLATE NOCASE AND n.language=:language
)
SELECT t.* FROM selected_names n CROSS JOIN active_catalog_declaration_types t
  ON t.source_db=n.source_db AND t.shard_key=n.shard_key AND t.record_key=n.record_key;"#;

pub const MEMBER_SPELLINGS: &str =
    r#"SELECT m.* FROM active_catalog_declaration_members AS m WHERE m.name=:name;"#;

pub const MEMBER_ALIASES: &str = r#"SELECT m.* FROM active_catalog_member_aliases AS a
JOIN active_catalog_declaration_members AS m
  ON m.source_db=a.source_db AND m.shard_key=a.shard_key
 AND m.record_key=a.member_key
WHERE a.alias=:name;"#;

pub const MEMBERS_QUALIFIED: &str = r#"SELECT m.* FROM active_catalog_declaration_names AS n
JOIN active_catalog_declaration_types AS t USING(source_db,shard_key,record_key)
JOIN active_catalog_declaration_members AS m
  ON m.owner_id=t.record_id AND m.language=n.language
WHERE n.name=:owner_name AND n.identity_name=1 AND m.name=:member;"#;

pub const MEMBERS_ALIAS_QUALIFIED: &str = r#"SELECT m.* FROM active_catalog_declaration_names AS n
JOIN active_catalog_declaration_types AS t USING(source_db,shard_key,record_key)
JOIN active_catalog_declaration_members AS m
  ON m.owner_id=t.record_id AND m.language=n.language
JOIN active_catalog_member_aliases AS a
  ON a.source_db=m.source_db AND a.shard_key=m.shard_key
 AND a.member_key=m.record_key
WHERE n.name=:owner_name AND n.identity_name=1 AND a.alias=:member;"#;

pub const TYPES_BY_PATH: &str =
    r#"SELECT t.* FROM active_catalog_declaration_types AS t WHERE t.authored_path=:path;"#;

pub const MEMBERS_BY_PATH: &str =
    r#"SELECT m.* FROM active_catalog_declaration_members AS m WHERE m.authored_path=:path;"#;

// Resolve path-index candidates before active-shard joins. Letting the
// planner start at active_shards walks every declaration of each active shard.
pub const SOURCE_TYPES_TOUCHING_PATH: &str = r#"WITH requested AS MATERIALIZED (SELECT value FROM json_each(:ancestors)),
candidates AS MATERIALIZED (
SELECT 'durable' AS source_db,r.shard_key,r.record_key
FROM main.catalog_declaration_types r INDEXED BY catalog_declaration_types_path
WHERE r.authored_path IN (SELECT value FROM requested)
UNION ALL
SELECT 'durable' AS source_db,r.shard_key,r.record_key
FROM main.catalog_declaration_types r INDEXED BY catalog_declaration_types_path
WHERE r.authored_path>=:descendant_start AND r.authored_path<:descendant_end
UNION ALL
SELECT 'session' AS source_db,r.shard_key,r.record_key
FROM session.catalog_declaration_types r INDEXED BY catalog_declaration_types_path
WHERE r.authored_path IN (SELECT value FROM requested)
UNION ALL
SELECT 'session' AS source_db,r.shard_key,r.record_key
FROM session.catalog_declaration_types r INDEXED BY catalog_declaration_types_path
WHERE r.authored_path>=:descendant_start AND r.authored_path<:descendant_end)
SELECT r.* FROM candidates c CROSS JOIN active_catalog_declaration_types r
ON r.source_db=c.source_db AND r.shard_key=c.shard_key AND r.record_key=c.record_key;"#;

pub const SOURCE_MEMBERS_TOUCHING_PATH: &str = r#"WITH requested AS MATERIALIZED (SELECT value FROM json_each(:ancestors)),
candidates AS MATERIALIZED (
SELECT 'durable' AS source_db,r.shard_key,r.record_key
FROM main.catalog_declaration_members r INDEXED BY catalog_declaration_members_path
WHERE r.authored_path IN (SELECT value FROM requested)
UNION ALL
SELECT 'durable' AS source_db,r.shard_key,r.record_key
FROM main.catalog_declaration_members r INDEXED BY catalog_declaration_members_path
WHERE r.authored_path>=:descendant_start AND r.authored_path<:descendant_end
UNION ALL
SELECT 'session' AS source_db,r.shard_key,r.record_key
FROM session.catalog_declaration_members r INDEXED BY catalog_declaration_members_path
WHERE r.authored_path IN (SELECT value FROM requested)
UNION ALL
SELECT 'session' AS source_db,r.shard_key,r.record_key
FROM session.catalog_declaration_members r INDEXED BY catalog_declaration_members_path
WHERE r.authored_path>=:descendant_start AND r.authored_path<:descendant_end)
SELECT r.* FROM candidates c CROSS JOIN active_catalog_declaration_members r
ON r.source_db=c.source_db AND r.shard_key=c.shard_key AND r.record_key=c.record_key;"#;

pub const SEARCH_TYPES: &str = r#"SELECT n.source_db,n.shard_key,n.record_key,n.manifest_digest,n.shard_id,
       n.name AS spelling,n.language,n.namespace,n.identity_name,t.record_id,t.record_json
FROM active_catalog_declaration_names AS n
JOIN active_catalog_declaration_types AS t USING(source_db,shard_key,record_key);"#;

/// Search composition reads only scalar type identity, not the JSON payload.
pub const SEARCH_TYPE_IDENTITIES: &str = r#"SELECT n.source_db,n.shard_key,n.record_key,n.manifest_digest,
       n.name AS spelling,n.language,n.namespace,n.identity_name,t.record_id
FROM active_catalog_declaration_names AS n
JOIN active_catalog_declaration_types AS t USING(source_db,shard_key,record_key);"#;

pub const SEARCH_MEMBERS: &str = r#"SELECT m.source_db,m.shard_key,m.record_key,m.manifest_digest,m.shard_id,
       m.name AS spelling,m.record_id,m.record_json
FROM active_catalog_declaration_members AS m;"#;

pub const SEARCH_RAW_QUALIFIED_MEMBERS: &str = r#"SELECT m.source_db,m.shard_key,m.record_key,m.manifest_digest,m.shard_id,
       m.owner_id||'.'||m.name AS spelling,m.record_id,m.record_json
FROM active_catalog_declaration_members AS m;"#;

pub const SEARCH_OWNER_QUALIFIED_MEMBERS: &str = r#"SELECT m.source_db,m.shard_key,m.record_key,m.manifest_digest,m.shard_id,
       json_extract(t.record_json,'$.name')||'.'||m.name AS spelling,
       m.record_id,m.record_json
FROM active_catalog_declaration_members AS m
JOIN active_catalog_declaration_types AS t ON t.record_id=m.owner_id
JOIN active_catalog_declaration_names AS n
  ON n.source_db=t.source_db AND n.shard_key=t.shard_key
 AND n.record_key=t.record_key AND n.name=json_extract(t.record_json,'$.name')
 AND n.language=m.language AND n.identity_name=1;"#;

pub const SEARCH_MEMBER_ALIASES: &str = r#"SELECT m.source_db,m.shard_key,m.record_key,m.manifest_digest,m.shard_id,
       a.alias AS spelling,m.record_id,m.record_json
FROM active_catalog_member_aliases AS a
JOIN active_catalog_declaration_members AS m
  ON m.source_db=a.source_db AND m.shard_key=a.shard_key
 AND m.record_key=a.member_key;"#;

pub const SEARCH_TYPES_LITERAL: &str = r#"SELECT n.source_db,n.shard_key,n.record_key,n.manifest_digest,n.shard_id,
       n.name AS spelling,t.record_id,t.record_json
FROM active_catalog_declaration_names AS n
JOIN active_catalog_declaration_types AS t USING(source_db,shard_key,record_key)
WHERE n.name LIKE :prefilter ESCAPE '\';"#;

pub const RELATION_ORIGINS: &str = "SELECT r.from_id FROM active_catalog_declaration_relations r";

pub const ALL_RELATIONS: &str = r#"SELECT r.* FROM active_catalog_declaration_relations AS r;"#;

pub const VISIBLE_TRAIT_CANDIDATES: &str = r#"SELECT t.* FROM active_catalog_declaration_members AS m
JOIN active_catalog_declaration_types AS t ON t.record_id=m.owner_id
JOIN active_catalog_declaration_names AS n
  ON n.source_db=t.source_db AND n.shard_key=t.shard_key
 AND n.record_key=t.record_key AND n.name=json_extract(t.record_json,'$.name')
 AND n.language=m.language AND n.identity_name=1
WHERE m.name=:member AND m.language=:language AND t.type_kind='trait';"#;

pub const ALL_SUMMARIES: &str = r#"SELECT p.* FROM active_catalog_procedure_summaries AS p;"#;

pub const SUMMARIES_BY_LANGUAGE: &str =
    r#"SELECT p.* FROM active_catalog_procedure_summaries AS p WHERE p.language=:realm;"#;

pub const MEMBERS_BY_NAME_LANGUAGE: &str = "SELECT m.* FROM active_catalog_declaration_members m WHERE m.name=:name AND m.language=:language";

/// Target family before formal-shape posting selection (including variadic minima).
pub const SUMMARY_TARGET_FAMILY: &str = "SELECT p.* FROM active_catalog_procedure_summaries p WHERE p.language=:realm AND p.target_path=:path AND p.target_symbol=:symbol AND p.has_receiver=:receiver";

/// Scalar candidate buffer only; composing a candidate releases this cursor
/// before issuing nested keyed questions on the same active-set connection.
pub const SEARCH_OWNER_KEYS: &str = "SELECT DISTINCT m.language,m.owner_id FROM active_catalog_declaration_members m ORDER BY m.language,m.owner_id";
/// Owner keys come from SEARCH_OWNER_KEYS's DISTINCT pairs. Materialization
/// decodes that map once; TEXT affinity lets SQLite index both join columns.
/// Materializing the scalar member stream keeps every alias arm on that keyed
/// join in both statistics states. Both streams and the index are query-local.
pub const SEARCH_ORDERED_CANDIDATES: &str = r#"
WITH owner_names AS MATERIALIZED (
 SELECT CAST(json_extract(owner_json.value,'$.language') AS TEXT) AS language,
        CAST(json_extract(owner_json.value,'$.id') AS TEXT) AS owner_id,
        json_extract(owner_json.value,'$.name') AS name
 FROM json_each(:owner_names) AS owner_json
), member_names AS MATERIALIZED (
 SELECT m.source_db,m.shard_key,m.record_key,m.record_id,m.owner_id,m.language,m.name,
        m.name AS spelling FROM active_catalog_declaration_members m
 UNION ALL
 SELECT m.source_db,m.shard_key,m.record_key,m.record_id,m.owner_id,m.language,m.name,
        a.alias AS spelling FROM active_catalog_member_aliases a
 JOIN active_catalog_declaration_members m
   ON m.source_db=a.source_db AND m.shard_key=a.shard_key AND m.record_key=a.member_key
), candidates AS (
 SELECT t.source_db,t.shard_key,t.record_key,'type' AS row_kind,t.record_id,NULL AS owner_id,n.language AS language,
        json_extract(t.record_json,'$.name') AS qualified_name,
        n.name AS spelling,json_extract(t.record_json,'$.name') AS record_name
 FROM active_catalog_declaration_types t JOIN active_catalog_declaration_names n
 USING(source_db,shard_key,record_key)
 UNION ALL
 SELECT m.source_db,m.shard_key,m.record_key,'member' AS row_kind,m.record_id,m.owner_id,m.language,
        COALESCE(o.name,m.owner_id)||'.'||m.name,
        m.spelling,m.name AS record_name
 FROM member_names m LEFT JOIN owner_names o
   ON o.language=m.language AND o.owner_id=m.owner_id
)
SELECT c.*,json_extract(s.value,'$.digest') AS pack_digest
FROM candidates c JOIN json_each(:shards) s
  ON json_extract(s.value,'$.source_db')=c.source_db
 AND json_extract(s.value,'$.shard_key')=c.shard_key
;
"#;

pub const ALL_TYPES: &str = "SELECT r.* FROM active_catalog_declaration_types r";

pub const ALL_MEMBERS: &str = "SELECT r.* FROM active_catalog_declaration_members r";

pub const ALL_COLLECTION_FLOWS: &str = "SELECT r.* FROM active_catalog_collection_flows r";

pub const ALL_CONDITIONAL_REFINEMENTS: &str =
    "SELECT r.* FROM active_catalog_conditional_type_refinements r";

pub const ALL_DEFERRED_YIELDS: &str = "SELECT r.* FROM active_catalog_deferred_yields r";

pub const ALL_RUNTIME_EXPOSURES: &str = "SELECT r.* FROM active_catalog_runtime_exposures r";

pub const ALL_RUNTIME_BEHAVIORS: &str = "SELECT r.* FROM active_catalog_runtime_behaviors r";

/// The product statements, shared with the schema/decoded parity oracle.
pub const RAW_STATEMENTS: &[(&str, &str)] = &[
    ("SUMMARY_TARGETS_BY_SHARD", SUMMARY_TARGETS_BY_SHARD),
    (
        "SUMMARY_CONTRACT_TARGETS_BY_SHARD",
        SUMMARY_CONTRACT_TARGETS_BY_SHARD,
    ),
    ("COLLECTION_FLOWS_BY_SHARD", COLLECTION_FLOWS_BY_SHARD),
    (
        "CONDITIONAL_REFINEMENTS_BY_SHARD",
        CONDITIONAL_REFINEMENTS_BY_SHARD,
    ),
    ("DEFERRED_YIELDS_BY_SHARD", DEFERRED_YIELDS_BY_SHARD),
    ("RULES_BY_SHARD", RULES_BY_SHARD),
    ("SOURCE_TYPES", SOURCE_TYPES),
    ("SOURCE_MEMBERS", SOURCE_MEMBERS),
    ("ALL_RUNTIME_BEHAVIORS", ALL_RUNTIME_BEHAVIORS),
    ("ALL_RUNTIME_EXPOSURES", ALL_RUNTIME_EXPOSURES),
    ("ALL_DEFERRED_YIELDS", ALL_DEFERRED_YIELDS),
    ("ALL_CONDITIONAL_REFINEMENTS", ALL_CONDITIONAL_REFINEMENTS),
    ("ALL_COLLECTION_FLOWS", ALL_COLLECTION_FLOWS),
    ("ALL_MEMBERS", ALL_MEMBERS),
    ("SEARCH_OWNER_KEYS", SEARCH_OWNER_KEYS),
    ("SEARCH_ORDERED_CANDIDATES", SEARCH_ORDERED_CANDIDATES),
    ("ALL_TYPES", ALL_TYPES),
    ("SUMMARY_TARGET_FAMILY", SUMMARY_TARGET_FAMILY),
    ("SUMMARY_PATH", SUMMARY_PATH),
    ("TYPES_BY_ID", TYPES_BY_ID),
    ("TYPES_BY_IDS", TYPES_BY_IDS),
    ("MEMBERS_BY_IDS", MEMBERS_BY_IDS),
    ("SEARCH_OWNER_QUALIFICATIONS", SEARCH_OWNER_QUALIFICATIONS),
    ("TYPES_BY_IDENTITY_NAME", TYPES_BY_IDENTITY_NAME),
    ("MEMBERS_BY_ID", MEMBERS_BY_ID),
    ("MEMBERS_BY_OWNER_NAME", MEMBERS_BY_OWNER_NAME),
    ("MEMBERS_BY_OWNERS", MEMBERS_BY_OWNERS),
    ("MEMBER_IDS_BY_OWNERS", MEMBER_IDS_BY_OWNERS),
    ("TYPES_BY_NAME", TYPES_BY_NAME),
    ("TYPE_IDENTITY_NAMES", TYPE_IDENTITY_NAMES),
    ("GROUP_OWNERS", GROUP_OWNERS),
    ("GROUP_OWNER_IDS", GROUP_OWNER_IDS),
    ("RELATIONS_BY_ID", RELATIONS_BY_ID),
    ("RELATIONS_FROM", RELATIONS_FROM),
    ("RELATIONS_TO", RELATIONS_TO),
    ("OVERLAY_RELATIONS_FROM", OVERLAY_RELATIONS_FROM),
    ("OVERLAY_RELATIONS_TO", OVERLAY_RELATIONS_TO),
    ("ANCESTOR_RELATIONS", ANCESTOR_RELATIONS),
    ("REFERENCE_RELATIONS", REFERENCE_RELATIONS),
    ("RULES_BY_ID", RULES_BY_ID),
    ("RULES", RULES),
    ("RULES_BY_TRIGGER", RULES_BY_TRIGGER),
    ("RULES_BY_CALL", RULES_BY_CALL),
    ("SUMMARY_TARGET", SUMMARY_TARGET),
    ("SUMMARY_MEMBER", SUMMARY_MEMBER),
    ("SUMMARY_APPLICABLE", SUMMARY_APPLICABLE),
    ("SUMMARY_ABSENT_OWNERS", SUMMARY_ABSENT_OWNERS),
    ("SUMMARY_ABSENT_FAMILIES", SUMMARY_ABSENT_FAMILIES),
    ("SUMMARY_MEMBER_CANDIDATES", SUMMARY_MEMBER_CANDIDATES),
    ("SUMMARY_RECEIVERLESS", SUMMARY_RECEIVERLESS),
    ("SUMMARY_BY_ID", SUMMARY_BY_ID),
    ("SUMMARY_SHARD_SEQUENCE", SUMMARY_SHARD_SEQUENCE),
    ("SUMMARY_SHARD_FIRST", SUMMARY_SHARD_FIRST),
    ("COLLECTION_FLOWS", COLLECTION_FLOWS),
    ("CONDITIONAL_REFINEMENTS", CONDITIONAL_REFINEMENTS),
    ("DEFERRED_YIELDS", DEFERRED_YIELDS),
    ("DEFERRED_YIELDS_BY_FACTORY", DEFERRED_YIELDS_BY_FACTORY),
    ("RUNTIME_VALUES", RUNTIME_VALUES),
    ("RUNTIME_CONTRACTS", RUNTIME_CONTRACTS),
    ("ALL_RUNTIME_VALUES", ALL_RUNTIME_VALUES),
    ("ALL_RUNTIME_CONTRACTS", ALL_RUNTIME_CONTRACTS),
    ("RUNTIME_EXPOSURES", RUNTIME_EXPOSURES),
    ("RUNTIME_BEHAVIORS", RUNTIME_BEHAVIORS),
    ("PAYLOAD_FAMILY_PRESENCE", PAYLOAD_FAMILY_PRESENCE),
    ("TYPE_SPELLINGS", TYPE_SPELLINGS),
    ("TYPE_SPELLINGS_FOLDED", TYPE_SPELLINGS_FOLDED),
    ("MEMBER_SPELLINGS", MEMBER_SPELLINGS),
    ("MEMBER_ALIASES", MEMBER_ALIASES),
    ("MEMBERS_QUALIFIED", MEMBERS_QUALIFIED),
    ("MEMBERS_ALIAS_QUALIFIED", MEMBERS_ALIAS_QUALIFIED),
    ("SOURCE_TYPES_TOUCHING_PATH", SOURCE_TYPES_TOUCHING_PATH),
    ("SOURCE_MEMBERS_TOUCHING_PATH", SOURCE_MEMBERS_TOUCHING_PATH),
    ("TYPES_BY_PATH", TYPES_BY_PATH),
    ("MEMBERS_BY_PATH", MEMBERS_BY_PATH),
    ("SEARCH_TYPES", SEARCH_TYPES),
    ("SEARCH_MEMBERS", SEARCH_MEMBERS),
    ("SEARCH_RAW_QUALIFIED_MEMBERS", SEARCH_RAW_QUALIFIED_MEMBERS),
    (
        "SEARCH_OWNER_QUALIFIED_MEMBERS",
        SEARCH_OWNER_QUALIFIED_MEMBERS,
    ),
    ("SEARCH_MEMBER_ALIASES", SEARCH_MEMBER_ALIASES),
    ("SEARCH_TYPES_LITERAL", SEARCH_TYPES_LITERAL),
    ("ALL_RELATIONS", ALL_RELATIONS),
    ("RELATION_ORIGINS", RELATION_ORIGINS),
    ("VISIBLE_TRAIT_CANDIDATES", VISIBLE_TRAIT_CANDIDATES),
    ("ALL_SUMMARIES", ALL_SUMMARIES),
    ("SUMMARIES_BY_LANGUAGE", SUMMARIES_BY_LANGUAGE),
    ("MEMBERS_BY_NAME_LANGUAGE", MEMBERS_BY_NAME_LANGUAGE),
];

/// The provider's own AssemblyDef identity. Historical packs have no row.
pub const ASSEMBLY_IDENTITY_BY_PROVIDER: &str = r#"SELECT DISTINCT name,version,culture,public_key_token
FROM active_catalog_assembly_identities WHERE manifest_digest=:manifest AND shard_id=:shard;"#;

pub const TYPE_FORWARDS_BY_PROVIDER_NAME: &str = r#"SELECT DISTINCT target_name,target_version,target_culture,target_public_key_token
FROM active_catalog_type_forwards WHERE name=:name AND manifest_digest=:manifest AND shard_id=:shard;"#;

/// Version unification uses four numeric CLI components in the request-local
/// walker, never lexical string ordering. Only selected providers participate.
/// A reference without a public key token matches any selected provider of
/// that simple name and culture, as the compiler and runtime bind. A token,
/// when present, must be equal (#7338 fourth amendment).
pub const ASSEMBLIES_BY_REFERENCE: &str = r#"SELECT DISTINCT a.manifest_digest,a.shard_id,a.name,a.version,a.culture,a.public_key_token
FROM active_catalog_assembly_identities a
WHERE a.name=:name AND a.culture IS :culture
  AND (:token IS NULL OR a.public_key_token=:token)
  AND EXISTS(SELECT 1 FROM json_each(:providers) p
    WHERE json_extract(p.value,'$.manifest_digest')=a.manifest_digest
      AND json_extract(p.value,'$.shard_id')=a.shard_id);"#;

// Materialize name hits before provider filtering so SQLite does not choose
// a whole-shard name scan on catalogs that have not run ANALYZE.
pub const ASSEMBLY_DEFINED_TYPES_BY_NAME: &str = r#"WITH names AS MATERIALIZED (
  SELECT n.* FROM active_catalog_declaration_names n WHERE n.name=:name AND n.identity_name=1
)
SELECT COALESCE(json_extract(t.record_json,'$.visibility') IN ('public','protected','protected_internal'),0)
FROM names n CROSS JOIN active_catalog_declaration_types t
  ON t.source_db=n.source_db AND t.shard_key=n.shard_key AND t.record_key=n.record_key
WHERE n.manifest_digest=:manifest AND n.shard_id=:shard
  AND json_extract(t.record_json,'$.name')=:name;"#;

pub const TYPE_FORWARD_PROVIDERS_BY_NAME: &str = r#"SELECT DISTINCT manifest_digest,shard_id
FROM active_catalog_type_forwards WHERE name=:name;"#;

/// Binary ordering selects namespace N and its descendants in [N, N + '/').
/// '.' sorts immediately below '/', and no C# identifier character sorts
/// below '.'. For N = "", this selects exactly the global namespace.
/// Nested exports carry the root's structured namespace, so no outer filter
/// is needed; UNION returns each forwarding assembly pair only once.
// Keep the range-seek table first in each source branch. Flattening the
// general active UNION view lets SQLite choose a whole-provider scan instead.
pub const TYPE_FORWARD_PAIRS_BY_NAMESPACE: &str = r#"SELECT i.name,f.target_name
FROM main.catalog_type_forwards f INDEXED BY catalog_type_forwards_namespace
CROSS JOIN main.catalog_semantic_rows_indexed_shards s
  ON s.manifest_digest=f.manifest_digest AND s.shard_id=f.shard_id
CROSS JOIN temp.active_shards active
  ON active.source_db='durable' AND active.shard_key=s.shard_key
CROSS JOIN main.catalog_assembly_identities i
  ON i.manifest_digest=f.manifest_digest AND i.shard_id=f.shard_id
WHERE f.namespace >= :ns AND f.namespace < :ns_upper AND s.index_version=4
UNION ALL
SELECT i.name,f.target_name
FROM session.catalog_type_forwards f INDEXED BY catalog_type_forwards_namespace
CROSS JOIN session.catalog_semantic_rows_indexed_shards s
  ON s.manifest_digest=f.manifest_digest AND s.shard_id=f.shard_id
CROSS JOIN temp.active_shards active
  ON active.source_db='session' AND active.shard_key=s.shard_key
CROSS JOIN session.catalog_assembly_identities i
  ON i.manifest_digest=f.manifest_digest AND i.shard_id=f.shard_id
WHERE f.namespace >= :ns AND f.namespace < :ns_upper AND s.index_version=4
;"#;

/// A complete miss needs the same forwarding assemblies as the retained index,
/// not merely an activated reader that happens to contain other providers.
pub const TYPE_FORWARD_SOURCES_COMPLETE: &str = r#"SELECT a.name,a.version,a.culture,a.public_key_token
FROM active_catalog_assembly_identities a;"#;

pub const CATALOG_TYPES: &str = "SELECT record_json FROM active_catalog_declaration_types WHERE source_db=?1 AND shard_key=?2 ORDER BY record_key";
pub const CATALOG_MEMBERS: &str = "SELECT record_json FROM active_catalog_declaration_members WHERE source_db=?1 AND shard_key=?2 ORDER BY record_key";
/// Visible declaration (record id, name) pairs of one shard: hidden records
/// carry no `$.name` at the top level, so they are never catalog-visible.
pub const CATALOG_TYPE_NAMES: &str = "SELECT record_id, json_extract(record_json,'$.name') FROM active_catalog_declaration_types WHERE source_db=?1 AND shard_key=?2 AND json_extract(record_json,'$.name') IS NOT NULL ORDER BY record_key";

/// Pack-scoped names for durable JVM projection. A left join retains empty
/// indexed shards so callers can verify the whole declaration pack is read.
/// The private hierarchy-only record-id prefix filter and the null guard filter
/// implement the same rule as `jvm_external_owner_is_projectable`.
/// `complete_jvm_pack_declaration_names` rejects records without a name.
/// Ordering by `(shard_id, record_key)`, followed by manifest shard order,
/// selects the first record as the duplicate-name winner.
pub const CATALOG_PACK_TYPE_NAMES: &str = r#"
SELECT shard_id,record_id,name FROM (
 SELECT s.shard_id,t.record_id,json_extract(t.record_json,'$.name') AS name,t.record_key
 FROM main.catalog_semantic_rows_indexed_shards s
 LEFT JOIN main.catalog_declaration_types t ON t.shard_key=s.shard_key AND substr(t.record_id,1,1)<>char(1) AND json_extract(t.record_json,'$.guard') IS NULL
 WHERE :source_db='durable' AND s.manifest_digest=:manifest_digest AND s.index_version=4
 UNION ALL
 SELECT s.shard_id,t.record_id,json_extract(t.record_json,'$.name') AS name,t.record_key
 FROM session.catalog_semantic_rows_indexed_shards s
 LEFT JOIN session.catalog_declaration_types t ON t.shard_key=s.shard_key AND substr(t.record_id,1,1)<>char(1) AND json_extract(t.record_json,'$.guard') IS NULL
 WHERE :source_db='session' AND s.manifest_digest=:manifest_digest AND s.index_version=4
) ORDER BY shard_id, record_key
"#;

/// One shard's additive lock projection coverage and presence.
pub const LOCK_ACQUIRE_PRESENCE: &str = "SELECT EXISTS(SELECT 1 FROM active_catalog_lock_acquire_indexed_shards WHERE source_db=:source AND shard_key=:shard) AS covered, EXISTS(SELECT 1 FROM active_catalog_lock_acquire_members WHERE source_db=:source AND shard_key=:shard AND language=:realm) AS present";
/// Indexed sparse family projection, scoped to an active source shard. The
/// explicit family index avoids a per-shard scan of unrelated lock members
/// when SQLite has no planner statistics.
pub const LOCK_ACQUIRE_FAMILIES: &str = r#"SELECT r.owner_fqn,r.member,r.has_receiver
FROM main.catalog_lock_acquire_members AS r INDEXED BY catalog_lock_acquire_members_shard_family
JOIN main.catalog_semantic_rows_indexed_shards AS s ON s.shard_key=r.shard_key AND s.index_version=4
JOIN temp.active_shards AS a ON a.shard_key=r.shard_key AND a.source_db='durable'
WHERE :source='durable' AND r.shard_key=:shard AND r.language=:realm AND r.member=:member AND r.has_receiver=:receiver
UNION ALL
SELECT r.owner_fqn,r.member,r.has_receiver
FROM session.catalog_lock_acquire_members AS r INDEXED BY catalog_lock_acquire_members_shard_family
JOIN session.catalog_semantic_rows_indexed_shards AS s ON s.shard_key=r.shard_key AND s.index_version=4
JOIN temp.active_shards AS a ON a.shard_key=r.shard_key AND a.source_db='session'
WHERE :source='session' AND r.shard_key=:shard AND r.language=:realm AND r.member=:member AND r.has_receiver=:receiver"#;
