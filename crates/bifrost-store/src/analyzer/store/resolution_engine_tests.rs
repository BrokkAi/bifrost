//! Resolution-engine tests that need a real store: the engine reads them through
//! its source traits, and the rows, fixtures and registered tables come from here.

use crate::CancellationToken;
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_test_macros::hardwon;

mod precedence {
    use super::*;
    use crate::analyzer::resolution::*;
    use brokk_bifrost_core::analyzer::resolution_facts::{
        ResolutionImportRouteKind, ResolutionImportSelectorKind,
    };

    // #7314: the pre-extraction JVM values are the contract for the rules seam.
    #[test]
    fn jvm_rank_table_matches_base_contract() {
        use crate::analyzer::resolution::model::binding_origin_rank;
        use crate::analyzer::store::resolution_operation::jvm_context::{
            jvm_assembled_import_origin, jvm_bridge_import_origin, jvm_lexical_import_head_origin,
            jvm_package_precedence_origin,
        };
        use crate::analyzer::store::resolution_operation::jvm_demand::jvm_root_import_origin;
        use crate::analyzer::store::resolution_operation::nominal_rules::PackageRelation;
        use BindingOrigin::*;
        use ResolutionImportRouteKind as Route;
        use ResolutionImportSelectorKind as Selector;
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportKind;
        use std::fmt::Write as _;

        let mut rendered = String::new();
        for language in [Language::Java, Language::Kotlin, Language::Scala] {
            for origin in [
                LocalOrInherited,
                ExplicitImport,
                WildcardImport,
                SameCompilationUnitPackage,
                OtherCompilationUnitPackage,
                SingleTypeImport,
                OnDemandImport,
                SamePackage,
                StarImport,
                RootPackage,
                DefaultImport,
            ] {
                writeln!(
                    rendered,
                    "{language:?} origin {origin:?} = {:?}",
                    binding_origin_rank(language, origin)
                )
                .unwrap();
            }
            for (kind, import_kind) in [
                ("Named", ResolutionRootImportKind::Named),
                ("Glob", ResolutionRootImportKind::Glob),
            ] {
                writeln!(
                    rendered,
                    "{language:?} root {kind} = {:?}",
                    jvm_root_import_origin(language, import_kind)
                )
                .unwrap();
            }
            for (relation, package_relation) in [
                ("SamePackage", PackageRelation::SamePackage),
                ("OtherPackage", PackageRelation::OtherPackage),
            ] {
                let (tier, origin) = jvm_package_precedence_origin(language, package_relation);
                writeln!(
                    rendered,
                    "{language:?} package {relation} = {tier:?} {origin:?}"
                )
                .unwrap();
            }
            for (context, prefix_length, caller_version, target_version) in [
                ("full-route", 2, Some(1), Some(1)),
                ("package-prefix-same-unit", 1, Some(1), Some(1)),
                ("package-prefix-other-unit", 1, Some(1), Some(2)),
                ("package-prefix-unknown-unit", 1, None, None),
            ] {
                for selector in [
                    Some(Selector::Named),
                    Some(Selector::Star),
                    Some(Selector::ReceiverMember),
                    None,
                ] {
                    let origin = jvm_assembled_import_origin(
                        language,
                        prefix_length,
                        2,
                        caller_version,
                        target_version,
                        selector,
                    );
                    writeln!(
                        rendered,
                        "{language:?} assembly {context} selector={selector:?} = {origin:?}"
                    )
                    .unwrap();
                }
            }
            for route in [
                Some(Route::SingleType),
                Some(Route::TypeOnDemand),
                Some(Route::SingleStatic),
                Some(Route::StaticOnDemand),
                Some(Route::Named),
                Some(Route::Star),
                None,
            ] {
                for selector in [
                    Some(Selector::Named),
                    Some(Selector::Star),
                    Some(Selector::ReceiverMember),
                    None,
                ] {
                    let origin = jvm_bridge_import_origin(language, route, selector);
                    writeln!(
                        rendered,
                        "{language:?} bridge route={route:?} selector={selector:?} = {origin:?}"
                    )
                    .unwrap();
                }
            }
            let lexical_origin = jvm_lexical_import_head_origin(language);
            writeln!(
                rendered,
                "{language:?} lexical-import-head = {lexical_origin:?}"
            )
            .unwrap();
        }
        let expected = "Java origin LocalOrInherited = Some(0)
Java origin ExplicitImport = Some(1)
Java origin WildcardImport = Some(3)
Java origin SameCompilationUnitPackage = Some(2)
Java origin OtherCompilationUnitPackage = Some(2)
Java origin SingleTypeImport = Some(1)
Java origin OnDemandImport = Some(3)
Java origin SamePackage = Some(2)
Java origin StarImport = Some(3)
Java origin RootPackage = None
Java origin DefaultImport = Some(4)
Java root Named = SingleTypeImport
Java root Glob = OnDemandImport
Java package SamePackage = None SamePackage
Java package OtherPackage = None OtherCompilationUnitPackage
Java assembly full-route selector=Some(Named) = SingleTypeImport
Java assembly full-route selector=Some(Star) = WildcardImport
Java assembly full-route selector=Some(ReceiverMember) = OtherCompilationUnitPackage
Java assembly full-route selector=None = OtherCompilationUnitPackage
Java assembly package-prefix-same-unit selector=Some(Named) = SingleTypeImport
Java assembly package-prefix-same-unit selector=Some(Star) = WildcardImport
Java assembly package-prefix-same-unit selector=Some(ReceiverMember) = OtherCompilationUnitPackage
Java assembly package-prefix-same-unit selector=None = OtherCompilationUnitPackage
Java assembly package-prefix-other-unit selector=Some(Named) = SingleTypeImport
Java assembly package-prefix-other-unit selector=Some(Star) = WildcardImport
Java assembly package-prefix-other-unit selector=Some(ReceiverMember) = OtherCompilationUnitPackage
Java assembly package-prefix-other-unit selector=None = OtherCompilationUnitPackage
Java assembly package-prefix-unknown-unit selector=Some(Named) = SingleTypeImport
Java assembly package-prefix-unknown-unit selector=Some(Star) = WildcardImport
Java assembly package-prefix-unknown-unit selector=Some(ReceiverMember) = OtherCompilationUnitPackage
Java assembly package-prefix-unknown-unit selector=None = OtherCompilationUnitPackage
Java bridge route=Some(SingleType) selector=Some(Named) = Some(SingleTypeImport)
Java bridge route=Some(SingleType) selector=Some(Star) = Some(SingleTypeImport)
Java bridge route=Some(SingleType) selector=Some(ReceiverMember) = Some(SingleTypeImport)
Java bridge route=Some(SingleType) selector=None = Some(SingleTypeImport)
Java bridge route=Some(TypeOnDemand) selector=Some(Named) = Some(OnDemandImport)
Java bridge route=Some(TypeOnDemand) selector=Some(Star) = Some(OnDemandImport)
Java bridge route=Some(TypeOnDemand) selector=Some(ReceiverMember) = Some(OnDemandImport)
Java bridge route=Some(TypeOnDemand) selector=None = Some(OnDemandImport)
Java bridge route=Some(SingleStatic) selector=Some(Named) = Some(SingleTypeImport)
Java bridge route=Some(SingleStatic) selector=Some(Star) = Some(SingleTypeImport)
Java bridge route=Some(SingleStatic) selector=Some(ReceiverMember) = Some(SingleTypeImport)
Java bridge route=Some(SingleStatic) selector=None = Some(SingleTypeImport)
Java bridge route=Some(StaticOnDemand) selector=Some(Named) = Some(OnDemandImport)
Java bridge route=Some(StaticOnDemand) selector=Some(Star) = Some(OnDemandImport)
Java bridge route=Some(StaticOnDemand) selector=Some(ReceiverMember) = Some(OnDemandImport)
Java bridge route=Some(StaticOnDemand) selector=None = Some(OnDemandImport)
Java bridge route=Some(Named) selector=Some(Named) = Some(ExplicitImport)
Java bridge route=Some(Named) selector=Some(Star) = Some(WildcardImport)
Java bridge route=Some(Named) selector=Some(ReceiverMember) = None
Java bridge route=Some(Named) selector=None = None
Java bridge route=Some(Star) selector=Some(Named) = Some(ExplicitImport)
Java bridge route=Some(Star) selector=Some(Star) = Some(WildcardImport)
Java bridge route=Some(Star) selector=Some(ReceiverMember) = None
Java bridge route=Some(Star) selector=None = None
Java bridge route=None selector=Some(Named) = Some(ExplicitImport)
Java bridge route=None selector=Some(Star) = Some(WildcardImport)
Java bridge route=None selector=Some(ReceiverMember) = None
Java bridge route=None selector=None = None
Java lexical-import-head = None
Kotlin origin LocalOrInherited = Some(0)
Kotlin origin ExplicitImport = Some(1)
Kotlin origin WildcardImport = Some(3)
Kotlin origin SameCompilationUnitPackage = Some(2)
Kotlin origin OtherCompilationUnitPackage = None
Kotlin origin SingleTypeImport = None
Kotlin origin OnDemandImport = Some(3)
Kotlin origin SamePackage = Some(2)
Kotlin origin StarImport = Some(3)
Kotlin origin RootPackage = Some(4)
Kotlin origin DefaultImport = Some(4)
Kotlin root Named = ExplicitImport
Kotlin root Glob = StarImport
Kotlin package SamePackage = Some(PackageOrModule) SamePackage
Kotlin package OtherPackage = Some(DefaultImport) StarImport
Kotlin assembly full-route selector=Some(Named) = ExplicitImport
Kotlin assembly full-route selector=Some(Star) = StarImport
Kotlin assembly full-route selector=Some(ReceiverMember) = OtherCompilationUnitPackage
Kotlin assembly full-route selector=None = OtherCompilationUnitPackage
Kotlin assembly package-prefix-same-unit selector=Some(Named) = ExplicitImport
Kotlin assembly package-prefix-same-unit selector=Some(Star) = StarImport
Kotlin assembly package-prefix-same-unit selector=Some(ReceiverMember) = OtherCompilationUnitPackage
Kotlin assembly package-prefix-same-unit selector=None = OtherCompilationUnitPackage
Kotlin assembly package-prefix-other-unit selector=Some(Named) = ExplicitImport
Kotlin assembly package-prefix-other-unit selector=Some(Star) = StarImport
Kotlin assembly package-prefix-other-unit selector=Some(ReceiverMember) = OtherCompilationUnitPackage
Kotlin assembly package-prefix-other-unit selector=None = OtherCompilationUnitPackage
Kotlin assembly package-prefix-unknown-unit selector=Some(Named) = ExplicitImport
Kotlin assembly package-prefix-unknown-unit selector=Some(Star) = StarImport
Kotlin assembly package-prefix-unknown-unit selector=Some(ReceiverMember) = OtherCompilationUnitPackage
Kotlin assembly package-prefix-unknown-unit selector=None = OtherCompilationUnitPackage
Kotlin bridge route=Some(SingleType) selector=Some(Named) = Some(SingleTypeImport)
Kotlin bridge route=Some(SingleType) selector=Some(Star) = Some(SingleTypeImport)
Kotlin bridge route=Some(SingleType) selector=Some(ReceiverMember) = Some(SingleTypeImport)
Kotlin bridge route=Some(SingleType) selector=None = Some(SingleTypeImport)
Kotlin bridge route=Some(TypeOnDemand) selector=Some(Named) = Some(OnDemandImport)
Kotlin bridge route=Some(TypeOnDemand) selector=Some(Star) = Some(OnDemandImport)
Kotlin bridge route=Some(TypeOnDemand) selector=Some(ReceiverMember) = Some(OnDemandImport)
Kotlin bridge route=Some(TypeOnDemand) selector=None = Some(OnDemandImport)
Kotlin bridge route=Some(SingleStatic) selector=Some(Named) = Some(SingleTypeImport)
Kotlin bridge route=Some(SingleStatic) selector=Some(Star) = Some(SingleTypeImport)
Kotlin bridge route=Some(SingleStatic) selector=Some(ReceiverMember) = Some(SingleTypeImport)
Kotlin bridge route=Some(SingleStatic) selector=None = Some(SingleTypeImport)
Kotlin bridge route=Some(StaticOnDemand) selector=Some(Named) = Some(OnDemandImport)
Kotlin bridge route=Some(StaticOnDemand) selector=Some(Star) = Some(OnDemandImport)
Kotlin bridge route=Some(StaticOnDemand) selector=Some(ReceiverMember) = Some(OnDemandImport)
Kotlin bridge route=Some(StaticOnDemand) selector=None = Some(OnDemandImport)
Kotlin bridge route=Some(Named) selector=Some(Named) = Some(ExplicitImport)
Kotlin bridge route=Some(Named) selector=Some(Star) = Some(StarImport)
Kotlin bridge route=Some(Named) selector=Some(ReceiverMember) = None
Kotlin bridge route=Some(Named) selector=None = None
Kotlin bridge route=Some(Star) selector=Some(Named) = Some(ExplicitImport)
Kotlin bridge route=Some(Star) selector=Some(Star) = Some(StarImport)
Kotlin bridge route=Some(Star) selector=Some(ReceiverMember) = None
Kotlin bridge route=Some(Star) selector=None = None
Kotlin bridge route=None selector=Some(Named) = Some(ExplicitImport)
Kotlin bridge route=None selector=Some(Star) = Some(StarImport)
Kotlin bridge route=None selector=Some(ReceiverMember) = None
Kotlin bridge route=None selector=None = None
Kotlin lexical-import-head = None
Scala origin LocalOrInherited = Some(0)
Scala origin ExplicitImport = Some(1)
Scala origin WildcardImport = Some(2)
Scala origin SameCompilationUnitPackage = Some(0)
Scala origin OtherCompilationUnitPackage = Some(3)
Scala origin SingleTypeImport = None
Scala origin OnDemandImport = None
Scala origin SamePackage = None
Scala origin StarImport = Some(2)
Scala origin RootPackage = Some(4)
Scala origin DefaultImport = Some(4)
Scala root Named = ExplicitImport
Scala root Glob = WildcardImport
Scala package SamePackage = None OtherCompilationUnitPackage
Scala package OtherPackage = None OtherCompilationUnitPackage
Scala assembly full-route selector=Some(Named) = ExplicitImport
Scala assembly full-route selector=Some(Star) = WildcardImport
Scala assembly full-route selector=Some(ReceiverMember) = OtherCompilationUnitPackage
Scala assembly full-route selector=None = OtherCompilationUnitPackage
Scala assembly package-prefix-same-unit selector=Some(Named) = SameCompilationUnitPackage
Scala assembly package-prefix-same-unit selector=Some(Star) = SameCompilationUnitPackage
Scala assembly package-prefix-same-unit selector=Some(ReceiverMember) = SameCompilationUnitPackage
Scala assembly package-prefix-same-unit selector=None = SameCompilationUnitPackage
Scala assembly package-prefix-other-unit selector=Some(Named) = OtherCompilationUnitPackage
Scala assembly package-prefix-other-unit selector=Some(Star) = OtherCompilationUnitPackage
Scala assembly package-prefix-other-unit selector=Some(ReceiverMember) = OtherCompilationUnitPackage
Scala assembly package-prefix-other-unit selector=None = OtherCompilationUnitPackage
Scala assembly package-prefix-unknown-unit selector=Some(Named) = OtherCompilationUnitPackage
Scala assembly package-prefix-unknown-unit selector=Some(Star) = OtherCompilationUnitPackage
Scala assembly package-prefix-unknown-unit selector=Some(ReceiverMember) = OtherCompilationUnitPackage
Scala assembly package-prefix-unknown-unit selector=None = OtherCompilationUnitPackage
Scala bridge route=Some(SingleType) selector=Some(Named) = Some(SingleTypeImport)
Scala bridge route=Some(SingleType) selector=Some(Star) = Some(SingleTypeImport)
Scala bridge route=Some(SingleType) selector=Some(ReceiverMember) = Some(SingleTypeImport)
Scala bridge route=Some(SingleType) selector=None = Some(SingleTypeImport)
Scala bridge route=Some(TypeOnDemand) selector=Some(Named) = Some(OnDemandImport)
Scala bridge route=Some(TypeOnDemand) selector=Some(Star) = Some(OnDemandImport)
Scala bridge route=Some(TypeOnDemand) selector=Some(ReceiverMember) = Some(OnDemandImport)
Scala bridge route=Some(TypeOnDemand) selector=None = Some(OnDemandImport)
Scala bridge route=Some(SingleStatic) selector=Some(Named) = Some(SingleTypeImport)
Scala bridge route=Some(SingleStatic) selector=Some(Star) = Some(SingleTypeImport)
Scala bridge route=Some(SingleStatic) selector=Some(ReceiverMember) = Some(SingleTypeImport)
Scala bridge route=Some(SingleStatic) selector=None = Some(SingleTypeImport)
Scala bridge route=Some(StaticOnDemand) selector=Some(Named) = Some(OnDemandImport)
Scala bridge route=Some(StaticOnDemand) selector=Some(Star) = Some(OnDemandImport)
Scala bridge route=Some(StaticOnDemand) selector=Some(ReceiverMember) = Some(OnDemandImport)
Scala bridge route=Some(StaticOnDemand) selector=None = Some(OnDemandImport)
Scala bridge route=Some(Named) selector=Some(Named) = Some(ExplicitImport)
Scala bridge route=Some(Named) selector=Some(Star) = Some(WildcardImport)
Scala bridge route=Some(Named) selector=Some(ReceiverMember) = None
Scala bridge route=Some(Named) selector=None = None
Scala bridge route=Some(Star) selector=Some(Named) = Some(ExplicitImport)
Scala bridge route=Some(Star) selector=Some(Star) = Some(WildcardImport)
Scala bridge route=Some(Star) selector=Some(ReceiverMember) = None
Scala bridge route=Some(Star) selector=None = None
Scala bridge route=None selector=Some(Named) = Some(ExplicitImport)
Scala bridge route=None selector=Some(Star) = Some(WildcardImport)
Scala bridge route=None selector=Some(ReceiverMember) = None
Scala bridge route=None selector=None = None
Scala lexical-import-head = Some(RootPackage)
";
        assert_eq!(expected, rendered);
    }
}

mod remount {
    use super::*;
    use crate::analyzer::resolution::*;
    use crate::analyzer::store::resolution_prepare::{
        ResolutionInteriorPreparation, prepare_resolution_bundle_with_unit_keys,
    };

    fn prepared(
        artifact: &LoweredResolutionFactsWithIdentityCatalog,
    ) -> Box<crate::analyzer::store::resolution::PreparedResolutionBundle> {
        let ResolutionInteriorPreparation::Prepared(bundle) =
            prepare_resolution_bundle_with_unit_keys(artifact, None, &CancellationToken::default())
        else {
            panic!("uncancelled remount preparation must finish")
        };
        bundle
    }

    #[cfg(test)]
    #[test]
    fn remount_matches_final_source_lowering_and_preserves_prepared_interior() {
        let _neutral_rules =
            crate::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
                crate::analyzer::Language::Java,
            ]);
        let facts = rich_java_resolution_facts_for_test();
        let provisional = BindingFragmentId::for_test(b"fragment-31");
        let final_fragment = BindingFragmentId::for_test(b"fragment-a7");
        let provisional_artifact =
            crate::analyzer::resolution::lower_resolution_facts_for_selection(
                provisional,
                crate::analyzer::resolution::test_shared_names(),
                Language::Java,
                &facts,
            );
        let provisional_bundle = prepared(&provisional_artifact);

        let remounted = provisional_artifact
            .remount(final_fragment, &CancellationToken::default())
            .expect("uncancelled remount must finish");
        let final_oracle = crate::analyzer::resolution::lower_resolution_facts_for_selection(
            final_fragment,
            crate::analyzer::resolution::test_shared_names(),
            Language::Java,
            &facts,
        );

        assert_eq!(remounted.lexical(), final_oracle.lexical());
        assert_eq!(remounted.typed(), final_oracle.typed());
        assert_eq!(remounted.common(), final_oracle.common());
        assert_eq!(remounted.identities(), final_oracle.identities());
        assert_eq!(provisional_bundle, prepared(&remounted));
    }
}

mod fact_resolution {
    use super::*;
    use crate::analyzer::resolution::fact_resolution::java_fixture::{
        java_chain_facts, java_fixture_from_facts,
    };
    use crate::analyzer::resolution::*;
    use brokk_bifrost_core::analyzer::resolution_facts::{ResolutionNamespace, ResolutionSiteId};
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    #[hardwon(
        "#6597: a raw qualifier completion with an uncataloged gap reason failed catalog lookup"
    )]
    fn raw_qualifier_completion_uncataloged_gap_authority() {
        use crate::analyzer::store::resolution_lexical::SelectedResolutionLexicalSource;
        use crate::analyzer::store::resolution_selection::{
            SelectedResolutionLanguage, SelectedResolutionMountInventoryOutcome,
        };
        let (store, workspace, snapshots) =
            crate::analyzer::store::resolution_selection::tests::qualifier_completion_gap_fixture();
        let cancellation = CancellationToken::new();
        let selected = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &[SelectedResolutionLanguage::new("go", Language::Go)],
                &[],
                &cancellation,
            )
            .unwrap();
        let selection = match selected {
            SelectedResolutionMountInventoryOutcome::Ready(selection) => selection,
            SelectedResolutionMountInventoryOutcome::Unavailable(reason) => {
                panic!("fixture unavailable: {reason:?}")
            }
            SelectedResolutionMountInventoryOutcome::Stale(reason) => {
                panic!("fixture stale: {reason:?}")
            }
            SelectedResolutionMountInventoryOutcome::Cancelled => panic!("fixture cancelled"),
        };
        let lexical = SelectedResolutionLexicalSource::new_on_demand(&selection);
        crate::analyzer::resolution::fact_resolution::assert_raw_and_factored_qualifier_completions_agree_for_test(
            &lexical,
            &cancellation,
        );
    }

    #[cfg(test)]
    #[test]
    #[hardwon(
        "180584722583: review found dropped decoded evidence and slot reads missing alternate authored/member keys; SQL/preload parity pins the corrected joins"
    )]
    fn row_slot_lookup_matches_preload_for_both_names_and_deduplicates() {
        let _neutral_rules =
            crate::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
                crate::analyzer::Language::Java,
            ]);
        use crate::analyzer::store::planner_statistics::pinned_plans::{explain_pin, pinned};
        use crate::analyzer::store::resolution_prepare::{resolution_rows, typed_rows};
        use brokk_bifrost_core::analyzer::resolution_facts::ALL_BINDING_PROJECTION_KINDS;
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        use rusqlite::{Connection, params};

        let mut facts = java_chain_facts();
        facts
            .identifiers
            .iter_mut()
            .find(|identifier| identifier.site == ResolutionSiteId::new(11))
            .unwrap()
            .namespace = ResolutionNamespace::Value;
        facts
            .callable_receiver_origins
            .retain(|origin| origin.reference != ResolutionSiteId::new(11));
        let fixture = java_fixture_from_facts(facts);
        let route = fixture
            .typed
            .qualified_routes()
            .iter()
            .find(|row| row.source_lookup() != row.lookup())
            .expect("callable route has distinct authored and member lookup names");
        // The preloaded fixture uses request-local names. Model a persisted
        // catalog's independent dense numbering without conflating the spaces.
        let lookup_ids = fixture
            .typed
            .qualified_routes()
            .iter()
            .flat_map(|row| [row.lookup(), row.source_lookup()])
            .collect::<BTreeSet<_>>()
            .into_iter()
            .enumerate()
            .map(|(index, name)| (name, i64::try_from(index + 1).unwrap()))
            .collect::<BTreeMap<_, _>>();
        let context = typed_rows::TypedRowContext {
            fragment: fixture.typed.fragment(),
            ordinal: route.reference().ordinal().unwrap(),
            language: fixture.typed.language(),
            names: crate::analyzer::resolution::test_shared_names(),
        };
        for state in PlannerStatisticsState::BOTH {
            let mut conn = Connection::open_in_memory().unwrap();
            brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
            conn.pragma_update(None, "foreign_keys", false).unwrap();
            for row in fixture.typed.qualified_routes() {
                conn.execute(
                    "INSERT INTO resolution_qualified_routes VALUES(1,?1,?2,?3,?4,?5,?6,?7,?8,?9,0)",
                    params![
                        row.reference().local_key().unwrap(),
                        row.precedence_ordinal(),
                        row.qualifier_slot().local_key().unwrap(),
                        lookup_ids[&row.lookup()],
                        lookup_ids[&row.source_lookup()],
                        resolution_rows::namespace_code(row.namespace()),
                        row.projection_output_slot().local_key().unwrap(),
                        resolution_rows::code(ALL_BINDING_PROJECTION_KINDS, row.projection_kind()),
                        row.coarse_gap_reason().local_key().unwrap()
                    ],
                )
                .unwrap();
            }
            // Legal SQL fanout must not turn a two-coordinate seek into a slot scan.
            for n in 0..128_i64 {
                conn.execute(
                    "INSERT INTO resolution_qualified_routes VALUES(1,?1,0,?2,?3,?4,0,0,0,0,0)",
                    params![
                        1_000_000 + n,
                        route.qualifier_slot().local_key().unwrap(),
                        2_000_000 + n,
                        3_000_000 + n
                    ],
                )
                .unwrap();
            }
            state.install(&conn);
            for lookups in [
                vec![route.source_lookup()],
                vec![route.lookup()],
                vec![route.source_lookup(), route.lookup()],
            ] {
                let requests = lookups
                    .iter()
                    .map(|&lookup| QualifiedRouteSlotLookup::new(route.qualifier_slot(), lookup))
                    .collect::<Vec<_>>();
                let mut expected = Vec::new();
                let outcome = fixture
                    .service
                    .visit_qualified_route_pages_for_slot_lookups(
                        TypedFactRequest::new(&requests),
                        &CancellationToken::new(),
                        &mut TypedFactPageVisitor::new(&mut |page| {
                            expected.extend(page.iter().map(|row| row.row()));
                            Ok(true)
                        }),
                    )
                    .unwrap();
                assert!(outcome.is_exhausted());
                assert!(!expected.is_empty());
                let pairs = lookups
                    .iter()
                    .map(|lookup| {
                        [
                            i64::from(route.qualifier_slot().local_key().unwrap()),
                            lookup_ids[lookup],
                        ]
                    })
                    .collect::<Vec<_>>();
                let mut query = pinned("resolution_qualified_routes_by_slot_lookup");
                query.params = vec![1_i64.into(), serde_json::to_string(&pairs).unwrap().into()];
                let plan = explain_pin(&conn, &query);
                for index in [
                    "resolution_qualified_routes_slot",
                    "resolution_qualified_routes_source_slot",
                ] {
                    assert!(
                        plan.iter().any(|line| line.contains(index)),
                        "{state}: {plan:?}"
                    );
                }
                assert!(
                    !plan
                        .iter()
                        .any(|line| line.contains("SCAN resolution_qualified_routes")),
                    "{state}: {plan:?}"
                );
                let mut statement = conn.prepare(&query.sql).unwrap();
                let actual = statement
                    .query_map(rusqlite::params_from_iter(&query.params), |row| {
                        Ok(typed_rows::decode_qualified_route(
                            context,
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                            row.get(6)?,
                            row.get(7)?,
                            row.get(8)?,
                            row.get(9)?,
                        ))
                    })
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap()
                    .into_iter()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                let mut expected = expected
                    .into_iter()
                    .map(|row| {
                        LoweredQualifiedSeededRoute::new_with_source_lookup(
                            row.reference(),
                            row.qualifier_slot(),
                            SemanticId::shared_name(
                                crate::analyzer::resolution::SharedNameId::interned(
                                    lookup_ids[&row.lookup()],
                                ),
                            ),
                            row.namespace(),
                            SemanticId::shared_name(
                                crate::analyzer::resolution::SharedNameId::interned(
                                    lookup_ids[&row.source_lookup()],
                                ),
                            ),
                            row.precedence_ordinal(),
                            row.projection_output_slot(),
                            row.projection_kind(),
                            row.coarse_gap_reason(),
                            row.open_member_surface(),
                        )
                    })
                    .collect::<Vec<_>>();
                expected.sort_by_key(|row| (row.reference(), row.precedence_ordinal()));
                let mut actual = actual;
                actual.sort_by_key(|row| (row.reference(), row.precedence_ordinal()));
                assert_eq!(actual, expected, "{state}: {lookups:?}");
            }
        }
    }
}

mod typed_fact_lowering {
    use super::*;
    use crate::analyzer::store::resolution_prepare::{
        ResolutionInteriorPreparation, prepare_resolution_bundle_with_source_facts,
        prepare_resolution_bundle_with_unit_keys,
    };
    use crate::hash::HashMap;

    #[test]
    #[hardwon(
        "#11510: reader-local evidence must be rejected before a persisted completion-kind conversion"
    )]
    fn unclassified_completion_is_rejected_before_bundle_serialization() {
        let cancellation = CancellationToken::default();
        let lowered = crate::analyzer::resolution::typed_fact_lowering::unclassified_persistence_fixture::unclassified_completion_lowering();
        let ResolutionInteriorPreparation::Rejected(error) =
            prepare_resolution_bundle_with_unit_keys(&lowered, None, &cancellation)
        else {
            panic!("reader-local evidence must return a typed preparation rejection");
        };
        assert!(error.to_string().contains("Unclassified"), "{error}");
        // This entry point rejects before requiring parsed Rust facts, too.
        let Err(error) = prepare_resolution_bundle_with_source_facts(
            &lowered,
            &HashMap::default(),
            None,
            None,
            &cancellation,
        ) else {
            panic!("source-aware preparation must reject reader-local evidence");
        };
        assert!(error.to_string().contains("Unclassified"), "{error}");
    }
    #[test]
    #[hardwon(
        "#18822: durable resolution preparation panicked on operation-local completion reasons instead of refusing them"
    )]
    fn operation_local_completions_are_refused_at_both_durable_entries() {
        use crate::analyzer::resolution::*;
        use brokk_bifrost_core::analyzer::structural::resolution::ResolutionGapOrigin;
        let semantic = SemanticId::for_test("operation-local");
        let fragment = BindingFragmentId::for_test("operation-local");
        let reasons = [
            ResolutionIncompleteReason::Cancelled,
            ResolutionIncompleteReason::CyclicPrefixDependency(semantic),
            ResolutionIncompleteReason::ReceiverBudgetExhausted(semantic),
            ResolutionIncompleteReason::TimeBudgetExceeded(semantic),
            ResolutionIncompleteReason::UnmountedFile { fragment },
            ResolutionIncompleteReason::ReceiverSubclassObligation(semantic),
            ResolutionIncompleteReason::Unclassified(semantic),
            ResolutionIncompleteReason::OverlayFrontierUnknown(semantic),
            ResolutionIncompleteReason::InactiveCfgTarget(semantic),
            ResolutionIncompleteReason::StoredGap {
                semantic,
                origin: ResolutionGapOrigin::MissingBinder,
            },
        ];
        // The same entries still accept an ordinary lowered artifact carrying a
        // persisted reason, and a real cancellation wins over forbidden evidence.
        let mut control = lower_resolution_facts_for_selection(
            fragment,
            test_shared_names(),
            Language::Java,
            &test_support::unsupported_expression_gap_facts(),
        );
        let root = BindingNodeId::universal_root();
        let endpoint = EndpointSignature::new_scoped(
            root,
            StackPattern::closed(Vec::new()),
            StackPattern::closed(Vec::new()),
        );
        let path_id = PartialPathId::local(fragment.ordinal(), 1);
        control.lexical.paths.push((
            path_id,
            PartialPath::new(
                endpoint.clone(),
                endpoint,
                Vec::new(),
                Vec::new(),
                ResolutionCompletion::incomplete([ResolutionIncompleteReason::CyclicExpansion(
                    path_id,
                )]),
            ),
        ));
        let cancellation = CancellationToken::default();
        assert!(matches!(
            prepare_resolution_bundle_with_unit_keys(&control, None, &cancellation),
            ResolutionInteriorPreparation::Prepared(_)
        ));
        assert!(matches!(
            prepare_resolution_bundle_with_source_facts(
                &control,
                &HashMap::default(),
                None,
                None,
                &cancellation
            ),
            Ok(ResolutionInteriorPreparation::Prepared(_))
        ));
        control.lexical.paths[0].1.completion =
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::Cancelled]);
        cancellation.cancel();
        assert!(matches!(
            prepare_resolution_bundle_with_unit_keys(&control, None, &cancellation),
            ResolutionInteriorPreparation::Cancelled
        ));
        assert!(matches!(
            prepare_resolution_bundle_with_source_facts(
                &control,
                &HashMap::default(),
                None,
                None,
                &cancellation
            ),
            Ok(ResolutionInteriorPreparation::Cancelled)
        ));
        for reason in reasons {
            for shape in 0..3 {
                for source_aware in [false, true] {
                    let mut lowered = lower_resolution_facts_for_selection(
                        fragment,
                        test_shared_names(),
                        Language::Java,
                        &test_support::unsupported_expression_gap_facts(),
                    );
                    if shape == 2 {
                        lowered = brokk_bifrost_resolution::resolution::typed_facts::unclassified_persistence_fixture::with_completion(lowered, reason);
                    } else {
                        let root = BindingNodeId::universal_root();
                        let endpoint = EndpointSignature::new_scoped(
                            root,
                            StackPattern::closed(Vec::new()),
                            StackPattern::closed(Vec::new()),
                        );
                        let mut path = PartialPath::new(
                            endpoint.clone(),
                            endpoint,
                            Vec::new(),
                            Vec::new(),
                            ResolutionCompletion::Complete,
                        );
                        let path_id = PartialPathId::local(fragment.ordinal(), 1);
                        if shape == 0 {
                            path.completion = ResolutionCompletion::incomplete([reason]);
                        } else {
                            path = path.with_lexical_choice(
                                LexicalChoiceRecord {
                                    source_fragment: fragment,
                                    source_path: path_id,
                                    reason,
                                    owner: root,
                                    precedence: Box::new([]),
                                    segment_position: 0,
                                },
                                false,
                            );
                        }
                        lowered.lexical.paths.push((path_id, path));
                    }
                    let cancellation = CancellationToken::default();
                    if source_aware {
                        let Err(error) = prepare_resolution_bundle_with_source_facts(
                            &lowered,
                            &HashMap::default(),
                            None,
                            None,
                            &cancellation,
                        ) else {
                            panic!("{reason:?} shape {shape} source-aware must reject")
                        };
                        assert!(
                            error.to_string().contains(&format!("{reason:?}")),
                            "{error}"
                        );
                    } else {
                        let ResolutionInteriorPreparation::Rejected(error) =
                            prepare_resolution_bundle_with_unit_keys(&lowered, None, &cancellation)
                        else {
                            panic!("{reason:?} shape {shape} unit-keys must reject")
                        };
                        assert!(
                            error.to_string().contains(&format!("{reason:?}")),
                            "{error}"
                        );
                    }
                }
            }
        }
    }
}
