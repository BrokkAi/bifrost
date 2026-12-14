#[cfg(test)]
mod jvm_extraction_tests {

    use brokk_bifrost_analysis::native_resolution_test_support::SharedNameInterner;
    use brokk_bifrost_store::analyzer::store::resolution_stage::allocation::BASE;

    use brokk_bifrost_analysis::analyzer::resolution::model::BindingFragmentId;

    use brokk_bifrost_analysis::analyzer::resolution::model::BindingNodeId;

    use brokk_bifrost_core::cancellation::CancellationToken;

    use brokk_bifrost_store::analyzer::store::resolution_stage::allocation::END;

    use brokk_bifrost_analysis::analyzer::resolution::local_identity::SelectedResolutionMountOrdinal;

    use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;

    use brokk_bifrost_store::analyzer::store::resolution_stage::allocation::assign_catalog;

    use brokk_bifrost_store::analyzer::store::resolution_stage::allocation::assign_keys;

    use brokk_bifrost_store::analyzer::store::resolution_stage::allocation::assign_node;

    use brokk_bifrost_store::analyzer::store::resolution_stage::allocation::tests::catalog;

    use brokk_bifrost_store::analyzer::store::resolution_stage::codec;

    use brokk_bifrost_store::analyzer::store::resolution_stage::allocation::tests::counters;

    use brokk_bifrost_store::analyzer::store::resolution_lexical::hex_digest;

    use brokk_bifrost_store::analyzer::store::resolution_stage::allocation::tests::producer;

    use brokk_bifrost_store::analyzer::store::resolution_stage::allocation::replay_catalog;

    use brokk_bifrost_store::analyzer::store::resolution_stage::allocation::reserve;

    use brokk_bifrost_store::analyzer::store::resolution_stage::coordinates::PreparedStageCoordinates;

    use brokk_bifrost_analysis::analyzer::resolution::local_identity::PerRequestSharedNames;

    use brokk_bifrost_analysis::analyzer::resolution::local_identity::ResolutionIdentityCatalogBuilder;

    use brokk_bifrost_analysis::analyzer::resolution::local_identity::ResolutionNodeIdentity;

    use brokk_bifrost_analysis::analyzer::resolution::local_identity::ResolutionSemanticIdentity;

    use brokk_bifrost_analysis::analyzer::resolution::local_identity::ResolutionStackVariableIdentity;

    use brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionTempTransaction;

    #[test]
    fn catalog_replay_preserves_variables_and_clear_preserves_high_water() {
        let fixture = crate::selection_fixture_support::JvmSelectionFixture::shared_blob(2);
        let selection = fixture.open_ready(&[]);
        let host = SelectedResolutionMountOrdinal::new(0);
        let dense = catalog();
        let cancellation = CancellationToken::new();
        let (first_producer, first) = selection
            .with_owned_temp_transaction(|connection| {
                let assigned =
                    assign_catalog(&selection, connection, host, &dense, &cancellation)?.unwrap();
                let runtime = dense.clone().retargeted(&assigned);
                let producer = producer(connection, host.get(), 1)?;
                PreparedStageCoordinates::new(&runtime, &[], &cancellation)
                    .unwrap()
                    .insert(connection, producer, host)?;
                let before = counters(connection);
                let replay = replay_catalog(
                    &selection,
                    connection,
                    producer,
                    host,
                    &dense,
                    &cancellation,
                )?
                .unwrap();
                assert_eq!(dense.clone().retargeted(&replay), runtime);
                assert_eq!(
                    counters(connection),
                    before,
                    "exact replay allocates nothing"
                );
                Ok(SelectedResolutionTempTransaction::Commit((
                    producer, runtime,
                )))
            })
            .unwrap();
        selection
            .with_owned_temp_transaction(|connection| {
                let assigned =
                    assign_catalog(&selection, connection, host, &dense, &cancellation)?.unwrap();
                let second = dense.clone().retargeted(&assigned);
                assert_eq!(second.semantics(), first.semantics());
                assert_eq!(second.nodes(), first.nodes());
                assert_eq!(second.paths(), first.paths());
                assert_ne!(
                    second.stack_variables(),
                    first.stack_variables(),
                    "new producer variables are fresh"
                );
                // Shared entries still consume one key on a new producer even on reuse.
                assert_eq!(
                    counters(connection)
                        .iter()
                        .find(|row| row.1 == 0)
                        .unwrap()
                        .2,
                    BASE + 3
                );
                let producer = producer(connection, host.get(), 2)?;
                PreparedStageCoordinates::new(&second, &[], &cancellation)
                    .unwrap()
                    .insert(connection, producer, host)?;
                let before = counters(connection);
                connection.execute("DELETE FROM temp.selected_resolution_stage_producers", [])?;
                assert_eq!(counters(connection), before);
                assert_eq!(
                    connection.query_row(
                        "SELECT count(*) FROM temp.selected_resolution_stage_variable_coordinates",
                        [],
                        |row| row.get::<_, i64>(0)
                    )?,
                    0
                );
                assert!(
                    replay_catalog(
                        &selection,
                        connection,
                        first_producer,
                        host,
                        &dense,
                        &cancellation
                    )
                    .is_err()
                );
                let after =
                    assign_catalog(&selection, connection, host, &dense, &cancellation)?.unwrap();
                let after = dense.clone().retargeted(&after);
                assert!(after.nodes()[0].0.local_key() > first.nodes()[0].0.local_key());
                assert!(after.paths()[0].0.local_key() > first.paths()[0].0.local_key());
                assert!(
                    after.stack_variables()[0].0.local_key()
                        > second.stack_variables()[0].0.local_key()
                );
                Ok(SelectedResolutionTempTransaction::Rollback(()))
            })
            .unwrap();
    }
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn ordered_reservations_match_scalar_policy_and_roll_back_overflow() {
        let fixture = crate::selection_fixture_support::JvmSelectionFixture::shared_blob(2);
        let selection = fixture.open_ready(&[]);
        let host = SelectedResolutionMountOrdinal::new(1);
        let cancellation = CancellationToken::new();
        for domain in 0..4 {
            selection
                .with_owned_temp_transaction(|connection| {
                    let reused = |key| {
                        Some(i64::try_from(SemanticId::local(host.get(), key).get()).unwrap())
                    };
                    // None at position two includes the shared-name counter burn.
                    let inputs = [
                        None,
                        reused((BASE + 10) as u32),
                        None,
                        None,
                        reused(17),
                        None,
                    ];
                    let actual =
                        assign_keys(connection, host, domain, &inputs, &cancellation)?.unwrap();
                    let mut next = BASE;
                    let expected = inputs
                        .iter()
                        .map(|runtime| match runtime {
                            Some(runtime) => {
                                let key = runtime & i64::from(u32::MAX);
                                next = next.max(key + 1);
                                key as u32
                            }
                            None => {
                                let key = next;
                                next += 1;
                                key as u32
                            }
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(actual, expected);
                    assert_eq!(
                        actual,
                        vec![
                            BASE as u32,
                            (BASE + 10) as u32,
                            (BASE + 11) as u32,
                            (BASE + 12) as u32,
                            17,
                            (BASE + 13) as u32
                        ]
                    );
                    reserve(connection, host, domain, END - 1, 1)?;
                    assert!(reserve(connection, host, domain, BASE, 1).is_err());
                    assert_eq!(counters(connection), vec![(host.get(), domain, END)]);
                    Ok(SelectedResolutionTempTransaction::Rollback(()))
                })
                .unwrap();
            assert!(counters(selection.connection()).is_empty());
        }
    }
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn cancellation_and_cross_host_failure_leave_no_reservations() {
        let fixture = crate::selection_fixture_support::JvmSelectionFixture::shared_blob(2);
        let selection = fixture.open_ready(&[]);
        let dense = catalog();
        for budget in [0, 3, 12, 25] {
            selection
                .with_owned_temp_transaction(|connection| {
                    let cancellation = CancellationToken::cancel_after_checks_for_test(budget);
                    let outcome = assign_catalog(
                        &selection,
                        connection,
                        SelectedResolutionMountOrdinal::new(0),
                        &dense,
                        &cancellation,
                    )?;
                    assert!(outcome.is_none());
                    Ok(SelectedResolutionTempTransaction::Rollback(()))
                })
                .unwrap();
            assert!(counters(selection.connection()).is_empty());
        }
        selection
            .with_owned_temp_transaction(|connection| {
                let cancellation = CancellationToken::new();
                for host in [0, 1] {
                    let host = SelectedResolutionMountOrdinal::new(host);
                    let assigned =
                        assign_catalog(&selection, connection, host, &dense, &cancellation)?
                            .unwrap();
                    let runtime = dense.clone().retargeted(&assigned);
                    let producer = producer(connection, host.get(), 3)?;
                    PreparedStageCoordinates::new(&runtime, &[], &cancellation)
                        .unwrap()
                        .insert(connection, producer, host)?;
                }
                assert_eq!(counters(connection).len(), 8);
                Ok(SelectedResolutionTempTransaction::Rollback(()))
            })
            .unwrap();
        assert!(counters(selection.connection()).is_empty());
        assert_eq!(
            selection
                .connection()
                .query_row(
                    "SELECT count(*) FROM temp.selected_resolution_stage_producers",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
    }
    #[test]
    fn ordinary_and_all_stage_owners_must_agree_independent_of_read_scope() {
        let fixture = crate::selection_fixture_support::JvmSelectionFixture::shared_blob(2);
        let selection = fixture.open_ready(&[]);
        let host = SelectedResolutionMountOrdinal::new(1);
        selection.with_owned_temp_transaction(|connection| {
        let (key,digest):(u32,Vec<u8>)=connection.query_row("SELECT catalog.local_key,catalog.identity_digest FROM temp.selected_resolution_mounts mount JOIN main.resolution_node_catalog catalog ON catalog.blob_id=mount.blob_id WHERE mount.mount_ordinal=1 LIMIT 1",[],|row|Ok((row.get(0)?,row.get(1)?)))?;
        let identity = ResolutionNodeIdentity::new(digest.try_into().unwrap());
        let runtime = BindingNodeId::local(host.get(),key);
        connection.execute("DELETE FROM temp.selected_resolution_scope_mounts",[])?;
        assert_eq!(assign_node(&selection,connection,host,identity,&CancellationToken::new())?,Some(runtime));
        for marker in [4,5] {
            let producer = producer(connection,host.get(),marker)?;
            connection.execute("INSERT INTO temp.selected_resolution_stage_node_coordinates(host_ordinal,producer_id,dense_key,runtime_key,identity_digest) VALUES(?1,?2,0,?3,?4)",params![host.get(),producer,codec::encode_node(runtime),identity.digest().as_slice()])?;
        }
        assert_eq!(assign_node(&selection,connection,host,identity,&CancellationToken::new())?,Some(runtime));
        connection.execute("UPDATE temp.selected_resolution_stage_node_coordinates SET runtime_key=runtime_key+1 WHERE producer_id=(SELECT max(producer_id) FROM temp.selected_resolution_stage_producers)",[])?;
        assert!(assign_node(&selection,connection,host,identity,&CancellationToken::new()).is_err());
        Ok(SelectedResolutionTempTransaction::Rollback(()))
    }).unwrap();
    }
    #[test]
    fn missing_or_changed_variable_correspondence_rejects_exact_replay() {
        let fixture = crate::selection_fixture_support::JvmSelectionFixture::shared_blob(1);
        let selection = fixture.open_ready(&[]);
        let host = SelectedResolutionMountOrdinal::new(0);
        let dense = catalog();
        let cancellation = CancellationToken::new();
        selection.with_owned_temp_transaction(|connection| {
        let assigned = assign_catalog(&selection,connection,host,&dense,&cancellation)?.unwrap();
        let runtime = dense.clone().retargeted(&assigned);
        let producer = producer(connection,host.get(),6)?;
        PreparedStageCoordinates::new(&runtime, &[], &cancellation).unwrap().insert(connection,producer,host)?;
        connection.execute("UPDATE temp.selected_resolution_stage_variable_coordinates SET identity_digest=zeroblob(32) WHERE producer_id=?1",[producer])?;
        assert!(replay_catalog(&selection,connection,producer,host,&dense,&cancellation).is_err());
        connection.execute("DELETE FROM temp.selected_resolution_stage_variable_coordinates WHERE producer_id=?1",[producer])?;
        assert!(replay_catalog(&selection,connection,producer,host,&dense,&cancellation).is_err());
        Ok(SelectedResolutionTempTransaction::Rollback(()))
    }).unwrap();
    }
    #[test]
    fn bundled_identity_seeks_use_existing_indexes_under_both_statistics_states() {
        use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::pinned;

        use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::plan_rows;

        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context;
        use rusqlite::{StatementStatus, types::Value};
        let fixture = crate::selection_fixture_support::JvmSelectionFixture::shared_blob(2);
        let writer = fixture.store.conn.lock().unwrap();
        let connection = &*writer;
        let _fixture =
            brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(connection);
        prepare_pin_context(connection);
        // Populate both ordinary authorities and stage namespaces with the same
        // digests. Shared requests must never pick the matching ordinary local ID.
        {
            let transaction = connection.unchecked_transaction().unwrap();
            let connection = &transaction;
            let producer = producer(connection, 1, 7).unwrap();
            let shared_producer = brokk_bifrost_store::analyzer::store::resolution_stage::allocation::tests::producer(connection, 1, 9).unwrap();
            let blob: i64 = connection
                .query_row(
                    "SELECT blob_id FROM main.resolution_fragment_interiors LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            // This test deliberately adds a selected mount row.
            brokk_bifrost_store::analyzer::store::resolution_selection::drop_selected_mount_guards_for_test(connection).unwrap();
            connection
            .execute(
                "INSERT INTO temp.selected_resolution_mounts(mount_ordinal,blob_id) VALUES(1,?1)",
                [blob],
            )
            .unwrap();
            for key in 0..4096_i64 {
                let mut digest = [0_u8; 32];
                digest[..8].copy_from_slice(&key.to_le_bytes());
                for table in ["semantic", "node"] {
                    connection.execute(&format!("INSERT INTO main.resolution_{table}_catalog(blob_id,local_key,identity_digest) VALUES(?1,?2,?3)"), params![blob, 100000 + key, digest.as_slice()]).unwrap();
                }
                for table in ["semantic", "node", "path"] {
                    connection.execute(&format!("INSERT INTO temp.selected_resolution_stage_{table}_coordinates(host_ordinal,producer_id,dense_key,runtime_key,identity_digest) VALUES(1,?1,?2,?3,?4)"), params![producer,key,(1_i64<<32)+100000+key,digest.as_slice()]).unwrap();
                }
                connection.execute("INSERT INTO temp.selected_resolution_stage_semantic_coordinates(host_ordinal,producer_id,dense_key,shared_id,identity_digest) VALUES(1,?1,?2,?3,?4)", params![shared_producer,key,BASE+key,digest.as_slice()]).unwrap();
            }
            transaction.commit().unwrap();
        }
        for statistics in PlannerStatisticsState::BOTH {
            statistics.install(connection);
            for (family, table, spaces) in [
                ("semantics", "semantic", &[0, 1][..]),
                ("nodes", "node", &[0][..]),
                ("paths", "path", &[0][..]),
            ] {
                for &shared in spaces {
                    for arity in [1, 64, 256] {
                        for hit in [true, false] {
                            let mut query =
                                pinned(&format!("stage_allocation_{family}_{shared}_{arity}"));
                            if !hit {
                                let request = (0..arity)
                                    .map(|index| {
                                        let mut digest = [0_u8; 32];
                                        digest[..8]
                                            .copy_from_slice(&(index as i64 + 10000).to_le_bytes());
                                        json!([1, hex_digest(digest), shared])
                                    })
                                    .collect::<Vec<_>>();
                                query.params =
                                    vec![Value::Text(serde_json::to_string(&request).unwrap())];
                            }
                            let plans = plan_rows(connection, &query).unwrap();
                            let stage_index = format!("selected_resolution_stage_{table}_identity");
                            // One min and one max seek per extreme and class
                            // (semantics: local and shared), never a per-owner join.
                            let seeks = plans
                                .iter()
                                .filter(|line| {
                                    line.starts_with("SEARCH staged USING COVERING INDEX")
                                        && line.contains(&stage_index)
                                        && line.contains("host_ordinal=? AND identity_digest=?")
                                })
                                .count();
                            assert_eq!(
                                seeks,
                                if table == "semantic" { 4 } else { 2 },
                                "{statistics}: {}: {plans:?}",
                                query.name
                            );
                            if table != "path" {
                                assert!(
                                    plans.iter().any(|line| line.contains("SEARCH ordinary")
                                        && line.contains("blob_id=? AND identity_digest=?")),
                                    "{statistics}: {}: {plans:?}",
                                    query.name
                                );
                            }
                            assert!(
                                !plans.iter().any(|line| line.contains("SCAN staged")
                                    || line.contains("SCAN ordinary")
                                    || line.contains("AUTOMATIC")
                                    || line.contains("TEMP B-TREE")),
                                "{statistics}: {}: {plans:?}",
                                query.name
                            );
                            let mut statement = connection.prepare(&query.sql).unwrap();
                            let rows = statement
                                .query_map(rusqlite::params_from_iter(query.params.iter()), |row| {
                                    Ok((
                                        row.get::<_, usize>(0)?,
                                        row.get::<_, Option<i64>>(1)?,
                                        [
                                            row.get::<_, Option<i64>>(2)?,
                                            row.get::<_, Option<i64>>(3)?,
                                        ],
                                        [
                                            row.get::<_, Option<i64>>(4)?,
                                            row.get::<_, Option<i64>>(5)?,
                                        ],
                                    ))
                                })
                                .unwrap()
                                .collect::<rusqlite::Result<Vec<_>>>()
                                .unwrap();
                            assert_eq!(rows.len(), arity, "{statistics}: {}", query.name);
                            for (index, ordinary, runtime, name) in rows {
                                // Both extremes of one authority are equal or absent.
                                assert_eq!(runtime[0], runtime[1]);
                                assert_eq!(name[0], name[1]);
                                let (runtime, name) = (runtime[0], name[0]);
                                let local = (1_i64 << 32) + 100000 + index as i64;
                                assert_eq!(
                                    ordinary,
                                    (hit && shared == 0 && table != "path").then_some(local),
                                    "{statistics}: {}",
                                    query.name
                                );
                                assert_eq!(
                                    runtime,
                                    (hit && shared == 0).then_some(local),
                                    "{statistics}: {}",
                                    query.name
                                );
                                assert_eq!(
                                    name,
                                    (hit && shared == 1).then_some(BASE + index as i64),
                                    "{statistics}: {}",
                                    query.name
                                );
                            }
                            assert_eq!(
                                statement.get_status(StatementStatus::FullscanStep),
                                0,
                                "{statistics}: {}",
                                query.name
                            );
                            // A constant per input (four seeks, about 100 steps), not
                            // per owner row: the owners here number thousands.
                            assert!(
                                statement.get_status(StatementStatus::VmStep)
                                    < 128 * arity as i32 + 128,
                                "{statistics}: {}: {plans:?}",
                                query.name
                            );
                        }
                    }
                }
            }
            // The stage path digest-by-runtime reader must stay a seek on its
            // runtime index although the identity index also covers its columns.
            let plans = plan_rows(connection, &pinned("stage_path_identity_by_runtime")).unwrap();
            assert!(
                plans.iter().any(|line| line.contains(
                    "USING INDEX selected_resolution_stage_path_runtime (host_ordinal=? AND runtime_key=?)"
                )),
                "{statistics}: {plans:?}"
            );
            assert!(
                !plans.iter().any(|line| line.contains("SCAN")
                    || line.contains("AUTOMATIC")
                    || line.contains("TEMP B-TREE")),
                "{statistics}: {plans:?}"
            );
        }
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20265: stage allocation lookup returned one row per producer sharing an identity (quadratic include-glob fan-out)"
    )]
    fn many_producers_sharing_host_identities_do_not_multiply_lookup_rows() {
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::pinned;
        use rusqlite::StatementStatus;
        use rusqlite::types::Value;
        const PRODUCERS: u8 = 40;
        for statistics in PlannerStatisticsState::BOTH {
            let fixture = crate::selection_fixture_support::JvmSelectionFixture::shared_blob(1);
            {
                let writer = fixture.store.conn.lock().unwrap();
                statistics.install(&writer);
            }
            let selection = fixture.open_ready(&[]);
            let host = SelectedResolutionMountOrdinal::new(0);
            let dense = catalog();
            let cancellation = CancellationToken::new();
            selection
            .with_owned_temp_transaction(|connection| {
                // The production path: every producer allocates through
                // `assign_catalog`, then stages the same host identities again.
                let mut first = None;
                let mut first_producer = None;
                for marker in 1..=PRODUCERS {
                    let assigned =
                        assign_catalog(&selection, connection, host, &dense, &cancellation)?
                            .unwrap();
                    let runtime = dense.clone().retargeted(&assigned);
                    let first = first.get_or_insert_with(|| runtime.clone());
                    assert_eq!(runtime.semantics(), first.semantics());
                    assert_eq!(runtime.nodes(), first.nodes());
                    assert_eq!(runtime.paths(), first.paths());
                    let producer = producer(connection, host.get(), marker)?;
                    first_producer.get_or_insert(producer);
                    PreparedStageCoordinates::new(&runtime, &[], &cancellation)
                        .unwrap()
                        .insert(connection, producer, host)?;
                }
                for (family, table, class_flags, class_filter) in [
                    ("semantics", "semantic", 0, "AND shared_id IS NULL"),
                    ("semantics", "semantic", 1, "AND shared_id IS NOT NULL"),
                    ("nodes", "node", 0, ""),
                    ("paths", "path", 0, ""),
                ] {
                    let digests: Vec<String> = connection
                        .prepare(&format!(
                            "SELECT DISTINCT hex(identity_digest) FROM temp.selected_resolution_stage_{table}_coordinates WHERE host_ordinal=0 {class_filter}"
                        ))?
                        .query_map([], |row| row.get(0))?
                        .collect::<rusqlite::Result<_>>()?;
                    let owners: i64 = connection.query_row(
                        &format!(
                            "SELECT count(*) FROM temp.selected_resolution_stage_{table}_coordinates WHERE host_ordinal=0 {class_filter}"
                        ),
                        [],
                        |row| row.get(0),
                    )?;
                    // The fan-out exists: every identity has one owner row per producer.
                    assert_eq!(
                        owners,
                        digests.len() as i64 * i64::from(PRODUCERS),
                        "{family}/{table}"
                    );
                    let request = digests
                        .iter()
                        .map(|digest| json!([0, digest, class_flags]))
                        .collect::<Vec<_>>();
                    let mut query = pinned(&format!("stage_allocation_{family}_{class_flags}_1"));
                    query.params = vec![Value::Text(serde_json::to_string(&request).unwrap())];
                    let mut statement = connection.prepare(&query.sql)?;
                    let rows = statement
                        .query_map(rusqlite::params_from_iter(query.params.iter()), |row| {
                            row.get::<_, usize>(0)
                        })?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    let forty_producer_steps = statement.get_status(StatementStatus::VmStep);
                    assert!(!digests.is_empty(), "{family}/{table}");
                    assert!(
                        rows.len() <= digests.len(),
                        "{family}/{table}: {} rows for {} identities held by {PRODUCERS} producers",
                        rows.len(),
                        digests.len()
                    );
                    connection.execute_batch("SAVEPOINT owner_step_probe")?;
                    connection.execute(
                        &format!("DELETE FROM temp.selected_resolution_stage_{table}_coordinates WHERE producer_id <> ?1"),
                        [first_producer.expect("at least one producer")],
                    )?;
                    let mut statement = connection.prepare(&query.sql)?;
                    let one_owner_rows = statement
                        .query_map(rusqlite::params_from_iter(query.params.iter()), |row| {
                            row.get::<_, usize>(0)
                        })?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    let one_producer_steps = statement.get_status(StatementStatus::VmStep);
                    assert_eq!(
                        one_owner_rows.len(),
                        rows.len(),
                        "{statistics}: {family}/{table} one-producer result count"
                    );
                    assert!(
                        forty_producer_steps <= one_producer_steps + 8 * digests.len() as i32 + 64,
                        "{statistics}: {family}/{table} VM steps grew with owners: 1 producer={one_producer_steps}, {PRODUCERS} producers={forty_producer_steps}, identities={}",
                        digests.len()
                    );
                    connection.execute_batch("ROLLBACK TO owner_step_probe; RELEASE owner_step_probe")?;
                }
                Ok(SelectedResolutionTempTransaction::Rollback(()))
            })
            .unwrap();
        }
    }
    #[test]
    fn same_digest_local_and_shared_semantics_keep_distinct_authorities() {
        let fixture = crate::selection_fixture_support::JvmSelectionFixture::shared_blob(1);
        let selection = fixture.open_ready(&[]);
        let names = PerRequestSharedNames::new();
        let mut builder =
            ResolutionIdentityCatalogBuilder::new(BindingFragmentId::at_ordinal(0), &names);
        builder.semantic(ResolutionSemanticIdentity::fragment_local([210; 32]));
        builder.shared_name([210; 32]);
        let dense = builder.finish();
        let cancellation = CancellationToken::new();
        let host = SelectedResolutionMountOrdinal::new(0);
        selection
            .with_owned_temp_transaction(|connection| {
                let assigned =
                    assign_catalog(&selection, connection, host, &dense, &cancellation)?.unwrap();
                let first = dense.clone().retargeted(&assigned);
                let producer = producer(connection, 0, 8)?;
                PreparedStageCoordinates::new(&first, &[], &cancellation)
                    .unwrap()
                    .insert(connection, producer, host)?;
                let assigned =
                    assign_catalog(&selection, connection, host, &dense, &cancellation)?.unwrap();
                assert_eq!(dense.clone().retargeted(&assigned), first);
                assert_eq!(
                    counters(connection)
                        .iter()
                        .find(|row| row.1 == 0)
                        .unwrap()
                        .2,
                    BASE + 3
                );
                Ok(SelectedResolutionTempTransaction::Rollback(()))
            })
            .unwrap();
    }
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn late_persisted_shared_alias_reuses_request_identity_and_replays_both_owners() {
        use brokk_bifrost_analysis::analyzer::resolution::model::SharedNameId;
        let fixture = crate::selection_fixture_support::JvmSelectionFixture::shared_blob(1);
        let selection = fixture.open_ready(&[]);
        let dense = catalog();
        let host = SelectedResolutionMountOrdinal::new(0);
        let cancellation = CancellationToken::new();
        let (first_producer, first) = selection
            .with_owned_temp_transaction(|connection| {
                let assigned =
                    assign_catalog(&selection, connection, host, &dense, &cancellation)?.unwrap();
                let runtime = dense.clone().retargeted(&assigned);
                let producer = producer(connection, 0, 10)?;
                PreparedStageCoordinates::new(&runtime, &[], &cancellation)
                    .unwrap()
                    .insert(connection, producer, host)?;
                Ok(SelectedResolutionTempTransaction::Commit((
                    producer, runtime,
                )))
            })
            .unwrap();
        let request = first
            .semantics()
            .iter()
            .find_map(|(id, _)| id.shared_name_id())
            .unwrap();
        assert!(!request.is_interned());
        // Publish the immutable name after this request has already minted its ID.
        let stored = fixture.store.conn.execute(|connection| {
            connection
                .execute(
                    "INSERT INTO main.resolution_identities(identity_digest) VALUES(?1)",
                    [[202_u8; 32].as_slice()],
                )
                .unwrap();
            SharedNameId::interned(connection.last_insert_rowid())
        });
        let connection = selection.connection();
        assert_ne!(stored, request);
        assert!(
            selection
                .shared_name_table()
                .admit_persisted_names(&[([202; 32], stored)], &cancellation)
        );
        let names = selection.shared_name_table().interner(connection);
        assert_eq!(names.from_persisted(stored), request);
        assert_eq!(names.to_persisted(request), Some(stored));
        selection.with_owned_temp_transaction(|connection| {
        // One active owner carries the original request ID, another the newly
        // persisted alias. All-owner lookup must compare their canonical IDs.
        let second_producer = producer(connection, 0, 11)?;
        PreparedStageCoordinates::new(&first, &[], &cancellation).unwrap().insert(connection, second_producer, host)?;
        connection.execute("UPDATE temp.selected_resolution_stage_semantic_coordinates SET shared_id=?1 WHERE producer_id=?2 AND shared_id IS NOT NULL", params![stored.get(), second_producer])?;
        let before = counters(connection);
        for producer in [first_producer, second_producer] {
            let replay = replay_catalog(&selection, connection, producer, host, &dense, &cancellation)?.unwrap();
            assert_eq!(dense.clone().retargeted(&replay), first);
        }
        assert_eq!(counters(connection), before);
        let assigned = assign_catalog(&selection, connection, host, &dense, &cancellation)?.unwrap();
        assert_eq!(dense.clone().retargeted(&assigned).semantics(), first.semantics());
        assert_eq!(counters(connection).iter().find(|row| row.1 == 0).unwrap().2, BASE + 3);
        Ok(SelectedResolutionTempTransaction::Rollback(()))
    }).unwrap();
    }
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn replay_rejects_extra_wrong_host_and_reordered_variable_rows() {
        let fixture = crate::selection_fixture_support::JvmSelectionFixture::shared_blob(2);
        let selection = fixture.open_ready(&[]);
        let names = PerRequestSharedNames::new();
        let mut builder =
            ResolutionIdentityCatalogBuilder::new(BindingFragmentId::at_ordinal(0), &names);
        builder.stack_variable(ResolutionStackVariableIdentity::new([231; 32]));
        builder.stack_variable(ResolutionStackVariableIdentity::new([232; 32]));
        let dense = builder.finish();
        let host = SelectedResolutionMountOrdinal::new(0);
        let cancellation = CancellationToken::new();
        for corruption in [
            "INSERT INTO temp.selected_resolution_stage_variable_coordinates SELECT host_ordinal,producer_id,2,runtime_key+2,identity_digest FROM temp.selected_resolution_stage_variable_coordinates WHERE dense_key=0",
            "UPDATE temp.selected_resolution_stage_variable_coordinates SET host_ordinal=1 WHERE dense_key=0",
            "UPDATE temp.selected_resolution_stage_variable_coordinates SET runtime_key=runtime_key+4294967296 WHERE dense_key=0",
            "UPDATE temp.selected_resolution_stage_variable_coordinates SET dense_key=2 WHERE dense_key=1",
            "UPDATE temp.selected_resolution_stage_variable_coordinates SET dense_key=dense_key+2; UPDATE temp.selected_resolution_stage_variable_coordinates SET dense_key=3-dense_key",
        ] {
            selection
                .with_owned_temp_transaction(|connection| {
                    let assigned =
                        assign_catalog(&selection, connection, host, &dense, &cancellation)?
                            .unwrap();
                    let runtime = dense.clone().retargeted(&assigned);
                    let producer = producer(connection, 0, 12)?;
                    PreparedStageCoordinates::new(&runtime, &[], &cancellation)
                        .unwrap()
                        .insert(connection, producer, host)?;
                    let replay = replay_catalog(
                        &selection,
                        connection,
                        producer,
                        host,
                        &dense,
                        &cancellation,
                    )?
                    .unwrap();
                    assert_eq!(dense.clone().retargeted(&replay), runtime);
                    assert!(
                        replay_catalog(
                            &selection,
                            connection,
                            producer,
                            SelectedResolutionMountOrdinal::new(1),
                            &dense,
                            &cancellation
                        )
                        .is_err()
                    );
                    let before = counters(connection);
                    connection.execute_batch(corruption)?;
                    assert!(
                        replay_catalog(
                            &selection,
                            connection,
                            producer,
                            host,
                            &dense,
                            &cancellation
                        )
                        .is_err(),
                        "{corruption}"
                    );
                    assert_eq!(counters(connection), before);
                    Ok(SelectedResolutionTempTransaction::Rollback(()))
                })
                .unwrap();
            assert!(counters(selection.connection()).is_empty());
        }
    }

    use rusqlite::params;
    use serde_json::json;
}
