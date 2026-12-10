// The publisher reuses one authority across file groups. Each group needs its
// own complete set of observations, including observations made by a memo hit.
#[test]
fn root_route_memo_hits_replay_the_same_unit_witnesses_as_uncached_resolution() {
    let conn = open_world();
    let units = world_units();
    let find_unit = |key: &UnitKey| -> Result<Option<UnitContext>> { Ok(units.get(key).copied()) };
    let [reference, point, preload] = authorities(&conn, &find_unit);
    let [_, point_uncached, fallback] = authorities_within(&conn, &find_unit, 0, 0);
    let sources = world_sources();
    let (mut multi_unit, mut missing_unit, mut found, mut open) = (0, 0, 0, 0);

    for unit in [1u8, 2] {
        for path in WORLD_MODULES {
            let requester = module_at(unit, path);
            for source in &sources {
                reference.begin_unit_witnesses();
                let expected = answer(&reference, &requester, source);
                let witnesses = reference.take_unit_witnesses().unwrap();
                assert_eq!(
                    witnesses.get(&unit_key(unit)),
                    Some(&units.get(&unit_key(unit)).copied())
                );
                multi_unit += usize::from(witnesses.len() > 1);
                missing_unit += usize::from(witnesses.values().any(Option::is_none));
                found += usize::from(!expected.0.is_empty());
                open += usize::from(expected.1);

                for authority in [&point, &preload, &point_uncached, &fallback] {
                    // Each iteration is a distinct group. The second use must
                    // replay the whole first group's observations from memos.
                    for pass in 0..2 {
                        authority.begin_unit_witnesses();
                        let actual = answer(authority, &requester, source);
                        let captured = authority.take_unit_witnesses().unwrap();
                        assert_eq!(
                            actual,
                            expected,
                            "pass {pass}: {}",
                            describe(&requester, source)
                        );
                        assert_eq!(
                            captured,
                            witnesses,
                            "pass {pass}: {}",
                            describe(&requester, source)
                        );
                    }
                }
            }
        }
    }
    assert!(
        multi_unit > 0 && missing_unit > 0 && found > 0 && open > 0,
        "fixture must exercise cross-unit, missing, resolved and open answers: {multi_unit} {missing_unit} {found} {open}"
    );
    assert!(!point.memo.traversals.borrow().is_empty());
    assert!(!point.memo.externs.borrow().is_empty());
    assert!(!preload.memo.traversals.borrow().is_empty());
    assert!(!preload.memo.externs.borrow().is_empty());
}
