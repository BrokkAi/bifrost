//! Cross-row validation for the Rust summary walk evidence schema.
use rusqlite::{Connection, OptionalExtension};
use std::fmt;

#[derive(Debug)]
pub(in crate::analyzer::store) enum CensusViolation {
    OccurrencePath {
        placement_ordinal: i64,
        walk_ordinal: i64,
    },
    OccurrencePlacement {
        placement_ordinal: i64,
        walk_ordinal: i64,
        source_site_kind: String,
        walk_placement: String,
    },
    OccurrenceAncestry {
        placement_ordinal: i64,
        walk_ordinal: i64,
        parent_placement_ordinal: Option<i64>,
    },
    DeclaringSource {
        placement_ordinal: i64,
        parent_placement_ordinal: Option<i64>,
    },
    OccurrenceDepth {
        placement_ordinal: i64,
        depth: i64,
        expected_depth: i64,
        depth_capped: bool,
    },
    OccurrenceActivation {
        placement_ordinal: i64,
        expected: i64,
        actual: i64,
    },
    ExtraRootOccurrence {
        placement_ordinal: i64,
    },
    GroupMultiplicity {
        walk_ordinal: i64,
        multiplicity: i64,
        occurrences: i64,
    },
    ScopeSourceVersion {
        placement_ordinal: i64,
        scope_ordinal: i64,
        walk_ordinal: i64,
    },
    InlineScopeCoordinate {
        placement_ordinal: i64,
        expected: i64,
        actual: Option<i64>,
    },
    ModuleScopeParent {
        placement_ordinal: i64,
        expected_parent: Option<i64>,
        actual_parent: Option<i64>,
        parent_scope: Option<i64>,
    },
    Sqlite(rusqlite::Error),
}

impl From<rusqlite::Error> for CensusViolation {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

impl fmt::Display for CensusViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OccurrencePath {
                placement_ordinal,
                walk_ordinal,
            } => write!(
                f,
                "walk occurrence {placement_ordinal} and its grouped row {walk_ordinal} disagree on source path"
            ),
            Self::OccurrencePlacement {
                placement_ordinal,
                walk_ordinal,
                source_site_kind,
                walk_placement,
            } => write!(
                f,
                "walk occurrence {placement_ordinal} at {source_site_kind} points to grouped row {walk_ordinal} with placement {walk_placement}"
            ),
            Self::OccurrenceAncestry {
                placement_ordinal,
                walk_ordinal,
                parent_placement_ordinal,
            } => write!(
                f,
                "walk occurrence {placement_ordinal} points to grouped row {walk_ordinal} with module ancestry inconsistent with parent placement {parent_placement_ordinal:?}"
            ),
            Self::DeclaringSource {
                placement_ordinal,
                parent_placement_ordinal,
            } => write!(
                f,
                "walk occurrence {placement_ordinal} claims a declaring path or role inconsistent with parent placement {parent_placement_ordinal:?}"
            ),
            Self::OccurrenceDepth {
                placement_ordinal,
                depth,
                expected_depth,
                depth_capped,
            } => write!(
                f,
                "walk occurrence {placement_ordinal} has depth {depth}, expected {expected_depth}, with grouped depth cap flag {depth_capped}"
            ),
            Self::OccurrenceActivation {
                placement_ordinal,
                expected,
                actual,
            } => write!(
                f,
                "walk occurrence {placement_ordinal} expects grouped activation {expected}, got {actual}"
            ),
            Self::ExtraRootOccurrence { placement_ordinal } => write!(
                f,
                "walk occurrence {placement_ordinal} is a second crate root"
            ),
            Self::GroupMultiplicity {
                walk_ordinal,
                multiplicity,
                occurrences,
            } => write!(
                f,
                "grouped walk row {walk_ordinal} has {occurrences} occurrences for multiplicity {multiplicity}"
            ),
            Self::ScopeSourceVersion {
                placement_ordinal,
                scope_ordinal,
                walk_ordinal,
            } => write!(
                f,
                "walk scope {scope_ordinal} at placement {placement_ordinal} and its grouped row {walk_ordinal} disagree on source OID or parse variant"
            ),
            Self::InlineScopeCoordinate {
                placement_ordinal,
                expected,
                actual,
            } => write!(
                f,
                "inline module scope at placement {placement_ordinal} expected surface ordinal {expected}, got {actual:?}"
            ),
            Self::ModuleScopeParent {
                placement_ordinal,
                expected_parent,
                actual_parent,
                parent_scope,
            } => write!(
                f,
                "module scope at placement {placement_ordinal} expected parent placement {expected_parent:?}, got {actual_parent:?} at scope ordinal {parent_scope:?}"
            ),
            Self::Sqlite(error) => fmt::Display::fmt(error, f),
        }
    }
}

impl std::error::Error for CensusViolation {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite(error) => Some(error),
            _ => None,
        }
    }
}

/// Validate relational consistency within a complete set of persisted walk evidence rows.
/// Binding declaration sites to source facts requires the caller's selected inputs.
/// The caller owns the transaction, so it can check a batch regardless of insert order.
pub(in crate::analyzer::store) fn verify_walk_census(
    conn: &Connection,
    summary_id: i64,
) -> Result<(), CensusViolation> {
    // An include uses its host's module path and the host module's own parent.
    // Each declared module instead names the host module as its parent.
    let group_violation = conn
        .prepare_cached(
            "SELECT occurrence.placement_ordinal, occurrence.walk_ordinal,
                    occurrence.source_site_kind, walk.placement, occurrence.parent_placement_ordinal,
                    occurrence.depth, coalesce(parent_occurrence.depth + 1, 0) AS expected_depth,
                    walk.depth_capped, walk.activation,
                    CASE WHEN occurrence.depth=256 AND occurrence.activation=1 THEN -1
                         ELSE occurrence.activation END AS expected_activation,
                    occurrence.rel_path IS NOT walk.rel_path AS path_differs,
                    occurrence.source_site_kind <> CASE walk.placement
                      WHEN 'root' THEN 'root'
                      WHEN 'include' THEN 'include_invocation'
                      ELSE 'module_declaration'
                    END AS kind_differs,
                    CASE WHEN walk.placement='include' THEN
                      walk.module_path IS NOT parent_walk.module_path
                        OR walk.parent_module_path IS NOT parent_walk.parent_module_path
                    ELSE walk.parent_module_path IS NOT parent_walk.module_path
                    END AS ancestry_differs,
                    occurrence.declaring_path IS NOT parent_occurrence.rel_path
                      OR occurrence.declaring_role IS NOT parent_occurrence.path_role AS declaring_source_differs,
                    occurrence.depth <> coalesce(parent_occurrence.depth + 1, 0)
                      OR walk.depth_capped <> (occurrence.depth = 256) AS depth_differs
             FROM rust_resolution_unit_summary_walk_occurrences occurrence
             JOIN rust_resolution_unit_summary_walk_rows walk USING(summary_id,walk_ordinal)
             LEFT JOIN rust_resolution_unit_summary_walk_occurrences parent_occurrence
               ON parent_occurrence.summary_id=occurrence.summary_id
              AND parent_occurrence.placement_ordinal=occurrence.parent_placement_ordinal
             LEFT JOIN rust_resolution_unit_summary_walk_rows parent_walk
               ON parent_walk.summary_id=parent_occurrence.summary_id
              AND parent_walk.walk_ordinal=parent_occurrence.walk_ordinal
             WHERE occurrence.summary_id=?1
               AND (path_differs OR kind_differs OR ancestry_differs OR declaring_source_differs
                    OR depth_differs OR walk.activation <> expected_activation)
             ORDER BY occurrence.placement_ordinal
             LIMIT 1",
        )?
        .query_row([summary_id], |row| {
            let placement_ordinal = row.get(0)?;
            let walk_ordinal = row.get(1)?;
            if row.get("path_differs")? {
                Ok(CensusViolation::OccurrencePath {
                    placement_ordinal,
                    walk_ordinal,
                })
            } else if row.get("kind_differs")? {
                Ok(CensusViolation::OccurrencePlacement {
                    placement_ordinal,
                    walk_ordinal,
                    source_site_kind: row.get(2)?,
                    walk_placement: row.get(3)?,
                })
            } else if row.get("ancestry_differs")? {
                Ok(CensusViolation::OccurrenceAncestry {
                    placement_ordinal,
                    walk_ordinal,
                    parent_placement_ordinal: row.get(4)?,
                })
            } else if row.get("declaring_source_differs")? {
                Ok(CensusViolation::DeclaringSource {
                    placement_ordinal,
                    parent_placement_ordinal: row.get(4)?,
                })
            } else if row.get("depth_differs")? {
                Ok(CensusViolation::OccurrenceDepth {
                    placement_ordinal,
                    depth: row.get(5)?,
                    expected_depth: row.get("expected_depth")?,
                    depth_capped: row.get(7)?,
                })
            } else {
                Ok(CensusViolation::OccurrenceActivation {
                    placement_ordinal,
                    expected: row.get("expected_activation")?,
                    actual: row.get("activation")?,
                })
            }
        })
        .optional()?;
    if let Some(violation) = group_violation {
        return Err(violation);
    }
    let second_root = conn
        .prepare_cached(
            "SELECT placement_ordinal
             FROM rust_resolution_unit_summary_walk_occurrences
             WHERE summary_id=?1 AND parent_placement_ordinal IS NULL
             ORDER BY placement_ordinal
             LIMIT 1 OFFSET 1",
        )?
        .query_row([summary_id], |row| {
            Ok(CensusViolation::ExtraRootOccurrence {
                placement_ordinal: row.get(0)?,
            })
        })
        .optional()?;
    if let Some(violation) = second_root {
        return Err(violation);
    }
    let multiplicity_violation = conn
        .prepare_cached(
            "SELECT walk.walk_ordinal, walk.multiplicity, count(occurrence.placement_ordinal)
             FROM rust_resolution_unit_summary_walk_rows walk
             LEFT JOIN rust_resolution_unit_summary_walk_occurrences occurrence USING(summary_id,walk_ordinal)
             WHERE walk.summary_id=?1
             GROUP BY walk.walk_ordinal, walk.multiplicity
             HAVING count(occurrence.placement_ordinal) <> walk.multiplicity
             ORDER BY walk.walk_ordinal
             LIMIT 1",
        )?
        .query_row([summary_id], |row| {
            Ok(CensusViolation::GroupMultiplicity {
                walk_ordinal: row.get(0)?,
                multiplicity: row.get(1)?,
                occurrences: row.get(2)?,
            })
        })
        .optional()?;
    if let Some(violation) = multiplicity_violation {
        return Err(violation);
    }
    let scope_violation = conn
        .prepare_cached(
            "SELECT scope.placement_ordinal, scope.scope_ordinal, occurrence.walk_ordinal,
                    occurrence.parent_placement_ordinal, scope.parent_placement_ordinal,
                    scope.parent_scope_ordinal, walk.scope_surface_ordinal, scope.scope_surface_ordinal,
                    scope.source_oid IS NOT walk.source_oid
                      OR scope.parse_variant IS NOT walk.parse_variant AS version_differs,
                    scope.scope_kind='module' AND walk.placement='inline'
                      AND scope.scope_surface_ordinal IS NOT walk.scope_surface_ordinal AS inline_coordinate_differs
             FROM rust_resolution_unit_summary_walk_scopes scope
             JOIN rust_resolution_unit_summary_walk_occurrences occurrence
               USING(summary_id,placement_ordinal)
             JOIN rust_resolution_unit_summary_walk_rows walk
               ON walk.summary_id=occurrence.summary_id AND walk.walk_ordinal=occurrence.walk_ordinal
             WHERE scope.summary_id=?1
               AND (version_differs OR inline_coordinate_differs OR (scope.scope_kind='module'
                 AND (scope.parent_placement_ordinal IS NOT occurrence.parent_placement_ordinal
                   OR (occurrence.parent_placement_ordinal IS NOT NULL
                       AND scope.parent_scope_ordinal IS NOT 0))))
             ORDER BY scope.placement_ordinal, scope.scope_ordinal
             LIMIT 1",
        )?
        .query_row([summary_id], |row| {
            let placement_ordinal = row.get(0)?;
            if row.get("version_differs")? {
                Ok(CensusViolation::ScopeSourceVersion {
                    placement_ordinal,
                    scope_ordinal: row.get(1)?,
                    walk_ordinal: row.get(2)?,
                })
            } else if row.get("inline_coordinate_differs")? {
                Ok(CensusViolation::InlineScopeCoordinate {
                    placement_ordinal,
                    expected: row.get(6)?,
                    actual: row.get(7)?,
                })
            } else {
                Ok(CensusViolation::ModuleScopeParent {
                    placement_ordinal,
                    expected_parent: row.get(3)?,
                    actual_parent: row.get(4)?,
                    parent_scope: row.get(5)?,
                })
            }
        })
        .optional()?;
    scope_violation.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::cache_db::{
        cache_db_schema_version, test_connection_through_migration,
    };
    use brokk_bifrost_test_macros::hardwon;

    fn fixture() -> Connection {
        let conn = test_connection_through_migration(cache_db_schema_version());
        conn.execute_batch(
            "INSERT INTO resolution_unit_summaries(
                summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,
                derivation_identity,complete,publication_state
             ) VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'fixture',zeroblob(32),0,'building');
             INSERT INTO rust_resolution_unit_summary_walk_rows(
                summary_id,walk_ordinal,module_path,rel_path,parent_module_path,placement,activation,
                frontier,depth_capped,source_oid,parse_variant,attachment,multiplicity
             ) VALUES
                (1,0,'crate','a.rs',NULL,'root',1,0,0,printf('%040x',1),x'','building',1),
                (1,1,'crate::b','b.rs','crate','mod_declaration',1,0,0,printf('%040x',2),x'','building',1),
                (1,2,'crate::c','c.rs','crate','mod_declaration',1,0,0,printf('%040x',3),x'','building',1),
                (1,3,'crate::missing',NULL,'crate','mod_declaration',1,0,0,NULL,NULL,'unplaced',1);
             INSERT INTO rust_resolution_unit_summary_walk_occurrences(
                summary_id,placement_ordinal,walk_ordinal,parent_placement_ordinal,rel_path,
                path_role,source_site_kind,declaring_path,declaring_role,
                source_site_surface_ordinal,depth,activation
             ) VALUES
                (1,0,0,NULL,'a.rs','declared','root',NULL,NULL,NULL,0,1),
                (1,1,1,0,'b.rs','declared','module_declaration','a.rs','declared',0,1,1),
                (1,2,2,0,'c.rs','declared','module_declaration','a.rs','declared',1,1,1),
                (1,3,3,0,NULL,'declared','module_declaration','a.rs','declared',2,1,1);",
        )
        .unwrap();
        conn
    }

    #[test]
    #[hardwon("e1bae217b932: an inactive occurrence could share an active walk group")]
    fn walk_census_checks_occurrence_activation() {
        let conn = fixture();
        verify_walk_census(&conn, 1).unwrap();
        conn.execute(
            "UPDATE rust_resolution_unit_summary_walk_occurrences SET activation=0
             WHERE summary_id=1 AND placement_ordinal=1",
            [],
        )
        .unwrap();
        assert!(matches!(
            verify_walk_census(&conn, 1),
            Err(CensusViolation::OccurrenceActivation {
                placement_ordinal: 1,
                expected: 0,
                actual: 1,
            })
        ));
    }

    #[test]
    #[hardwon("e1bae217b932: two root occurrences could share one crate root group")]
    fn walk_census_allows_at_most_one_root_occurrence() {
        let conn = fixture();
        verify_walk_census(&conn, 1).unwrap();
        conn.execute_batch(
            "UPDATE rust_resolution_unit_summary_walk_rows SET multiplicity=2
             WHERE summary_id=1 AND walk_ordinal=0;
             INSERT INTO rust_resolution_unit_summary_walk_occurrences(
                summary_id,placement_ordinal,walk_ordinal,rel_path,path_role,source_site_kind,depth,activation
             ) VALUES (1,4,0,'a.rs','declared','root',0,1);",
        )
        .unwrap();
        assert!(matches!(
            verify_walk_census(&conn, 1),
            Err(CensusViolation::ExtraRootOccurrence {
                placement_ordinal: 4,
            })
        ));

        conn.execute(
            "DELETE FROM rust_resolution_unit_summary_walk_rows WHERE summary_id=1",
            [],
        )
        .unwrap();
        verify_walk_census(&conn, 1).unwrap();
    }

    #[test]
    #[hardwon(
        "9567fb88e7a1: occurrences could name a different declaring source from their parent"
    )]
    fn walk_census_checks_declaring_source() {
        let conn = fixture();
        verify_walk_census(&conn, 1).unwrap();
        for (path, role) in [("other.rs", "declared"), ("a.rs", "include")] {
            conn.execute(
                "UPDATE rust_resolution_unit_summary_walk_occurrences
                 SET declaring_path=?1, declaring_role=?2
                 WHERE summary_id=1 AND placement_ordinal=1",
                [path, role],
            )
            .unwrap();
            assert!(matches!(
                verify_walk_census(&conn, 1),
                Err(CensusViolation::DeclaringSource {
                    placement_ordinal: 1,
                    parent_placement_ordinal: Some(0),
                })
            ));
        }
    }

    #[test]
    #[hardwon("9567fb88e7a1: walk occurrence depth could disagree with the parent or group cap")]
    fn walk_census_checks_occurrence_depth_and_group_cap() {
        let conn = fixture();
        verify_walk_census(&conn, 1).unwrap();
        for (depth, capped) in [(256, true), (1, true)] {
            conn.execute(
                "UPDATE rust_resolution_unit_summary_walk_occurrences SET depth=?1
                 WHERE summary_id=1 AND placement_ordinal=1",
                [depth],
            )
            .unwrap();
            conn.execute(
                "UPDATE rust_resolution_unit_summary_walk_rows SET depth_capped=?1
                 WHERE summary_id=1 AND walk_ordinal=1",
                [capped],
            )
            .unwrap();
            assert!(matches!(
                verify_walk_census(&conn, 1),
                Err(CensusViolation::OccurrenceDepth {
                    placement_ordinal: 1,
                    depth: actual,
                    expected_depth: 1,
                    depth_capped: true,
                }) if actual == depth
            ));
        }
    }

    #[test]
    #[hardwon("51c09d3e9968: grouped include multiplicity did not detect missing occurrences")]
    fn walk_census_counts_every_occurrence_in_each_group() {
        let conn = fixture();
        conn.execute_batch(
            "INSERT INTO rust_resolution_unit_summary_walk_rows(
                summary_id,walk_ordinal,module_path,rel_path,placement,activation,
                frontier,depth_capped,source_oid,attachment,multiplicity
             ) VALUES (1,4,'crate','included.rs','include',1,0,0,printf('%040x',4),'no_blob',2);
             INSERT INTO rust_resolution_unit_summary_walk_occurrences(
                summary_id,placement_ordinal,walk_ordinal,parent_placement_ordinal,rel_path,
                path_role,source_site_kind,declaring_path,declaring_role,
                source_site_surface_ordinal,depth,activation
             ) VALUES
                (1,4,4,0,'included.rs','include','include_invocation','a.rs','declared',3,1,1),
                (1,5,4,0,'included.rs','include','include_invocation','a.rs','declared',4,1,1);",
        )
        .unwrap();
        verify_walk_census(&conn, 1).unwrap();
        for (placement, expected_count) in [(5, 1), (4, 0)] {
            conn.execute(
                "DELETE FROM rust_resolution_unit_summary_walk_occurrences
                 WHERE summary_id=1 AND placement_ordinal=?1",
                [placement],
            )
            .unwrap();
            assert!(matches!(
                verify_walk_census(&conn, 1),
                Err(CensusViolation::GroupMultiplicity {
                    walk_ordinal: 4,
                    multiplicity: 2,
                    occurrences,
                }) if occurrences == expected_count
            ));
        }
    }

    #[test]
    #[hardwon(
        "51c09d3e9968: inline module scopes could use a mismatched or absent surface ordinal"
    )]
    fn walk_census_checks_inline_scope_coordinate() {
        let conn = fixture();
        conn.execute_batch(
            "INSERT INTO rust_resolution_unit_summary_walk_rows(
                summary_id,walk_ordinal,module_path,rel_path,parent_module_path,placement,
                activation,frontier,depth_capped,scope_surface_ordinal,source_oid,
                parse_variant,attachment,multiplicity
             ) VALUES (1,4,'crate::inline','a.rs','crate','inline',1,0,0,7,printf('%040x',1),x'','building',1);
             INSERT INTO rust_resolution_unit_summary_walk_occurrences(
                summary_id,placement_ordinal,walk_ordinal,parent_placement_ordinal,rel_path,
                path_role,source_site_kind,declaring_path,declaring_role,
                source_site_surface_ordinal,depth,activation
             ) VALUES (1,4,4,0,'a.rs','declared','module_declaration','a.rs','declared',3,1,1);
             INSERT INTO rust_resolution_unit_summary_walk_scopes(
                summary_id,rel_path,source_role,placement_ordinal,scope_ordinal,scope_kind,
                source_oid,parse_variant,scope_surface_ordinal,parent_rel_path,parent_source_role,
                parent_placement_ordinal,parent_scope_ordinal
             ) VALUES
                (1,'a.rs','declared',0,0,'module',printf('%040x',1),x'',NULL,NULL,NULL,NULL,NULL),
                (1,'a.rs','declared',4,0,'module',printf('%040x',1),x'',7,'a.rs','declared',0,0);",
        )
        .unwrap();
        verify_walk_census(&conn, 1).unwrap();
        for coordinate in [Some(8), None] {
            conn.execute(
                "UPDATE rust_resolution_unit_summary_walk_scopes SET scope_surface_ordinal=?1
                 WHERE summary_id=1 AND placement_ordinal=4 AND scope_ordinal=0",
                [coordinate],
            )
            .unwrap();
            assert!(matches!(
                verify_walk_census(&conn, 1),
                Err(CensusViolation::InlineScopeCoordinate {
                    placement_ordinal: 4,
                    expected: 7,
                    actual,
                }) if actual == coordinate
            ));
        }
    }

    #[test]
    #[hardwon("9e8bb75996ed: same-path groups could swap between different parent modules")]
    fn walk_census_checks_group_ancestry() {
        let conn = fixture();
        conn.execute_batch(
            "INSERT INTO rust_resolution_unit_summary_walk_rows(
                summary_id,walk_ordinal,module_path,rel_path,parent_module_path,placement,
                activation,frontier,depth_capped,source_oid,attachment,multiplicity
             ) VALUES
                (1,4,'crate::b::child','shared.rs','crate::b','path_attribute',1,0,0,printf('%040x',4),'no_blob',1),
                (1,5,'crate::c::child','shared.rs','crate::c','path_attribute',1,0,0,printf('%040x',4),'no_blob',1),
                (1,6,'crate::b','included.rs','crate','include',1,0,0,printf('%040x',5),'no_blob',1),
                (1,7,'crate::b','nested.rs','crate','include',1,0,0,printf('%040x',6),'no_blob',1);
             INSERT INTO rust_resolution_unit_summary_walk_occurrences(
                summary_id,placement_ordinal,walk_ordinal,parent_placement_ordinal,rel_path,
                path_role,source_site_kind,declaring_path,declaring_role,
                source_site_surface_ordinal,depth,activation
             ) VALUES
                (1,4,4,1,'shared.rs','declared','module_declaration','b.rs','declared',0,2,1),
                (1,5,5,2,'shared.rs','declared','module_declaration','c.rs','declared',0,2,1),
                (1,6,6,1,'included.rs','include','include_invocation','b.rs','declared',1,2,1),
                (1,7,7,6,'nested.rs','include','include_invocation','included.rs','include',0,3,1);",
        )
        .unwrap();
        verify_walk_census(&conn, 1).unwrap();
        conn.execute(
            "UPDATE rust_resolution_unit_summary_walk_occurrences
             SET walk_ordinal=CASE placement_ordinal WHEN 4 THEN 5 ELSE 4 END
             WHERE summary_id=1 AND placement_ordinal IN (4,5)",
            [],
        )
        .unwrap();
        assert!(matches!(
            verify_walk_census(&conn, 1),
            Err(CensusViolation::OccurrenceAncestry {
                placement_ordinal: 4,
                walk_ordinal: 5,
                parent_placement_ordinal: Some(1),
            })
        ));
    }

    #[test]
    #[hardwon(
        "9e8bb75996ed: scope coordinates could use a different source version than their walk row"
    )]
    fn walk_census_checks_scope_source_version() {
        let conn = fixture();
        conn.execute_batch(
            "INSERT INTO rust_resolution_unit_summary_walk_scopes(
                summary_id,rel_path,source_role,placement_ordinal,scope_ordinal,scope_kind,
                source_oid,parse_variant,parent_rel_path,parent_source_role,
                parent_placement_ordinal,parent_scope_ordinal
             ) VALUES
                (1,'a.rs','declared',0,0,'module',printf('%040x',1),x'',NULL,NULL,NULL,NULL),
                (1,'a.rs','declared',0,1,'enum',printf('%040x',1),x'','a.rs','declared',0,0);",
        )
        .unwrap();
        verify_walk_census(&conn, 1).unwrap();
        conn.execute(
            "UPDATE rust_resolution_unit_summary_walk_scopes SET source_oid=printf('%040x',2)
             WHERE summary_id=1 AND placement_ordinal=0 AND scope_ordinal=0",
            [],
        )
        .unwrap();
        assert!(matches!(
            verify_walk_census(&conn, 1),
            Err(CensusViolation::ScopeSourceVersion {
                placement_ordinal: 0,
                scope_ordinal: 0,
                walk_ordinal: 0,
            })
        ));
        conn.execute_batch(
            "UPDATE rust_resolution_unit_summary_walk_scopes SET source_oid=printf('%040x',1)
             WHERE summary_id=1 AND placement_ordinal=0 AND scope_ordinal=0;
             UPDATE rust_resolution_unit_summary_walk_scopes SET parse_variant=zeroblob(32)
             WHERE summary_id=1 AND placement_ordinal=0 AND scope_ordinal=1;",
        )
        .unwrap();
        assert!(matches!(
            verify_walk_census(&conn, 1),
            Err(CensusViolation::ScopeSourceVersion {
                placement_ordinal: 0,
                scope_ordinal: 1,
                walk_ordinal: 0,
            })
        ));
    }

    #[test]
    #[hardwon(
        "c4a7e7866126: walk census accepted swapped declaration and include occurrences of the same path"
    )]
    fn walk_census_rejects_swapped_occurrences_with_the_same_path() {
        let conn = fixture();
        conn.execute_batch(
            "UPDATE rust_resolution_unit_summary_walk_rows SET placement='path_attribute'
             WHERE summary_id=1 AND walk_ordinal=1;
             INSERT INTO rust_resolution_unit_summary_walk_rows(
                summary_id,walk_ordinal,module_path,rel_path,placement,activation,
                frontier,depth_capped,source_oid,attachment,multiplicity
             ) VALUES (1,4,'crate','b.rs','include',1,0,0,printf('%040x',2),'no_blob',1);
             INSERT INTO rust_resolution_unit_summary_walk_occurrences(
                summary_id,placement_ordinal,walk_ordinal,parent_placement_ordinal,rel_path,
                path_role,source_site_kind,declaring_path,declaring_role,
                source_site_surface_ordinal,depth,activation
             ) VALUES (1,4,4,0,'b.rs','include','include_invocation','a.rs','declared',3,1,1);",
        )
        .unwrap();
        verify_walk_census(&conn, 1).unwrap();

        conn.execute(
            "UPDATE rust_resolution_unit_summary_walk_occurrences
             SET walk_ordinal=CASE placement_ordinal WHEN 1 THEN 4 ELSE 1 END
             WHERE summary_id=1 AND placement_ordinal IN (1,4)",
            [],
        )
        .unwrap();
        assert!(matches!(
            verify_walk_census(&conn, 1),
            Err(CensusViolation::OccurrencePlacement {
                placement_ordinal: 1,
                walk_ordinal: 4,
                source_site_kind,
                walk_placement,
            }) if source_site_kind == "module_declaration" && walk_placement == "include"
        ));
    }

    #[test]
    fn walk_census_requires_null_safe_group_path_agreement() {
        let conn = fixture();
        verify_walk_census(&conn, 1).unwrap();
        for (placement, group, original_group) in [(1, 0, 1), (1, 3, 1), (3, 1, 3)] {
            let reassign = |walk_ordinal| {
                conn.execute(
                    "UPDATE rust_resolution_unit_summary_walk_occurrences SET walk_ordinal=?1
                     WHERE summary_id=1 AND placement_ordinal=?2",
                    rusqlite::params![walk_ordinal, placement],
                )
                .unwrap();
            };
            reassign(group);
            assert!(matches!(
                verify_walk_census(&conn, 1),
                Err(CensusViolation::OccurrencePath {
                    placement_ordinal,
                    walk_ordinal,
                }) if placement_ordinal == placement && walk_ordinal == group
            ));
            reassign(original_group);
        }
    }

    #[test]
    fn walk_census_rejects_nonancestor_module_scope_parents() {
        let conn = fixture();
        conn.execute_batch(
            "INSERT INTO rust_resolution_unit_summary_walk_scopes(
                summary_id,rel_path,source_role,placement_ordinal,scope_ordinal,scope_kind,
                source_oid,parse_variant,parent_rel_path,parent_source_role,
                parent_placement_ordinal,parent_scope_ordinal
             ) VALUES
                (1,'a.rs','declared',0,0,'module',printf('%040x',1),x'',NULL,NULL,NULL,NULL),
                (1,'b.rs','declared',1,0,'module',printf('%040x',2),x'','a.rs','declared',0,0),
                (1,'c.rs','declared',2,0,'module',printf('%040x',3),x'','a.rs','declared',0,0);",
        )
        .unwrap();
        verify_walk_census(&conn, 1).unwrap();

        let reparent = |path, placement| {
            conn.execute(
                "UPDATE rust_resolution_unit_summary_walk_scopes
                 SET parent_rel_path=?1, parent_placement_ordinal=?2
                 WHERE summary_id=1 AND placement_ordinal=2 AND scope_ordinal=0",
                rusqlite::params![path, placement],
            )
        };
        assert!(matches!(
            reparent("c.rs", 2),
            Err(rusqlite::Error::SqliteFailure(error, _))
                if error.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_CHECK
        ));
        reparent("b.rs", 1).unwrap();
        assert!(matches!(
            verify_walk_census(&conn, 1),
            Err(CensusViolation::ModuleScopeParent {
                placement_ordinal: 2,
                expected_parent: Some(0),
                actual_parent: Some(1),
                parent_scope: Some(0),
            })
        ));

        conn.execute(
            "UPDATE rust_resolution_unit_summary_walk_scopes
             SET parent_rel_path=NULL, parent_source_role=NULL,
                 parent_placement_ordinal=NULL, parent_scope_ordinal=NULL
             WHERE summary_id=1 AND placement_ordinal IN (1,2)",
            [],
        )
        .unwrap();
        assert!(matches!(
            verify_walk_census(&conn, 1),
            Err(CensusViolation::ModuleScopeParent {
                placement_ordinal: 1,
                expected_parent: Some(0),
                actual_parent: None,
                parent_scope: None,
            })
        ));
    }
}
