// Included by rust_unit_summaries::tests.
#[derive(Debug)]
struct InterfaceState {
    id: i64,
    interface: Vec<u8>,
    lookup: Vec<u8>,
    reads: BTreeMap<String, Vec<u8>>,
    dependencies: BTreeMap<String, Vec<u8>>,
}

#[expect(
    clippy::disallowed_methods,
    reason = "#12820: diagnostic inspection of persisted rows for an incremental/fresh oracle"
)]
fn interface_states(workspace: &WorkspaceAnalyzer) -> BTreeMap<String, InterfaceState> {
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    );
    let conn = store.read_conn().unwrap();
    let mut statement = conn.prepare("SELECT c.crate_name,s.summary_id,s.interface_digest,s.lookup_digest FROM resolution_unit_summary_versions v JOIN resolution_unit_summaries s USING(summary_id) JOIN rust_resolution_unit_summary_contexts c USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL ORDER BY c.crate_name").unwrap();
    statement.query_map([], |row| {
        let id: i64 = row.get(1)?;
        let reads = conn.prepare("SELECT kind || ':' || hex(key_digest),digest FROM resolution_unit_summary_reads WHERE summary_id=?1 ORDER BY 1")?
            .query_map([id], |row| Ok((row.get(0)?,row.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
        let dependencies = conn.prepare("SELECT hex(dependency_unit_key),consumed_interface_digest FROM resolution_unit_summary_dependencies WHERE summary_id=?1 ORDER BY 1")?
            .query_map([id], |row| Ok((row.get(0)?,row.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
        Ok((row.get(0)?, InterfaceState { id, interface: row.get(2)?, lookup: row.get(3)?, reads, dependencies }))
    }).unwrap().collect::<rusqlite::Result<_>>().unwrap()
}

const INTERFACE_ROOT: &str = "pub mod m { pub fn item() {} }\npub mod anchor { pub struct Item; pub trait Trait {} }\nmod body;\npub mod core { pub fn target() {} }\npub mod other { pub fn target() {} }\n";

fn interface_fixture(
    source: &str,
    referenced: bool,
) -> crate::inline_project::BuiltInlineTestProject {
    let root = format!("{INTERFACE_ROOT}{}", if referenced { source } else { "" });
    let fixture = crates_fixture(
        "c",
        &["b"],
        "use b::m; pub fn run() { m::item(); }\n",
        &[("b", &["a"], "pub use a::m;\n"), ("a", &[], &root)],
    );
    std::fs::write(
        fixture.root().join("a/src/body.rs"),
        if referenced { "" } else { source },
    )
    .unwrap();
    fixture
}

#[test]
#[hardwon("#11173: private body imports must not enter dependent interface keys")]
fn rust_interface_private_edits_in_unreferenced_file_preserve_dependent_keys() {
    interface_private_edit_matrix(false);
}

// #11187 removes the foreign BlobRef input even in a referenced file.
#[test]
fn rust_interface_private_edits_in_referenced_file_preserve_dependent_keys() {
    interface_private_edit_matrix(true);
}

#[expect(
    clippy::disallowed_methods,
    reason = "#12820: diagnostic inspection of persisted rows for an incremental/fresh oracle"
)]
fn interface_private_edit_matrix(referenced: bool) {
    let mut moved_unreferenced_keys = Vec::new();
    let baseline =
        "fn private_body() { use crate::core::target as chosen; chosen(); let _n = 1; }\n";
    for (edit, body) in [
        (
            "use-retarget",
            "use crate::other::target as chosen; chosen(); let _n = 1;",
        ),
        (
            "body-local-item",
            "use crate::core::target as chosen; chosen(); let _n = 1; fn hidden() {} struct Hidden;",
        ),
        (
            "literal",
            "use crate::core::target as chosen; chosen(); let _n = 2;",
        ),
        (
            "body-macro",
            "use crate::core::target as chosen; chosen(); let _n = 1; let _v = vec![1];",
        ),
    ] {
        let fixture = interface_fixture(baseline, referenced);
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
        let before = interface_states(&workspace);
        let baseline_answers = chain_answers(&workspace);
        let path = if referenced {
            "a/src/lib.rs"
        } else {
            "a/src/body.rs"
        };
        let source = format!(
            "{}fn private_body() {{ {body} }}\n",
            if referenced { INTERFACE_ROOT } else { "" }
        );
        fixture.file(path).write(source).unwrap();
        let updated = workspace.update(&BTreeSet::from([fixture.file(path)]));
        crate::engine_tests::ensure_test_analyzer_resolution(updated.analyzer());
        let after = interface_states(&updated);
        assert_ne!(
            before["a"].id, after["a"].id,
            "edited unit must derive: {edit}"
        );
        eprintln!(
            "INTERFACE_MATRIX referenced={referenced} edit={edit} unit=a interface_moved={} lookup_moved={}",
            before["a"].interface != after["a"].interface,
            before["a"].lookup != after["a"].lookup
        );
        assert_eq!(
            before["a"].interface, after["a"].interface,
            "private edit changed interface: {edit}"
        );
        for name in ["b", "c"] {
            let moved_reads: Vec<_> = after[name]
                .reads
                .iter()
                .filter(|(key, value)| before[name].reads.get(*key) != Some(*value))
                .map(|(key, _)| key)
                .collect();
            let moved_dependencies: Vec<_> = after[name]
                .dependencies
                .iter()
                .filter(|(key, value)| before[name].dependencies.get(*key) != Some(*value))
                .map(|(key, _)| key)
                .collect();
            eprintln!(
                "INTERFACE_MATRIX referenced={referenced} edit={edit} unit={name} interface_moved={} lookup_moved={} moved_reads={moved_reads:?} moved_dependencies={moved_dependencies:?}",
                before[name].interface != after[name].interface,
                before[name].lookup != after[name].lookup
            );
            assert_eq!(
                before[name].interface, after[name].interface,
                "{edit}: {name}: interface moved"
            );
            assert_eq!(
                before[name].dependencies, after[name].dependencies,
                "{edit}: {name}: dependency components moved"
            );
            assert_eq!(before[name].id, after[name].id, "{edit}: {name} reused");
            if before[name].lookup != after[name].lookup {
                moved_unreferenced_keys.push(format!(
                    "{edit}: {name}: {moved_reads:?}, {moved_dependencies:?}"
                ));
            }
        }
        let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::ensure_test_analyzer_resolution(fresh.analyzer());
        assert_eq!(
            chain_answers(&updated),
            chain_answers(&fresh),
            "{edit}: incremental product answers differ from fresh"
        );
        assert_eq!(
            chain_answers(&updated),
            baseline_answers,
            "{edit}: private edit changed product answers"
        );
        let topologies = |workspace: &WorkspaceAnalyzer| {
            let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref(),
            );
            let conn = store.read_conn().unwrap();
            conn.prepare("SELECT hex(v.unit_key), hex(r.digest) FROM resolution_unit_summary_versions v JOIN resolution_unit_summary_reads r USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL AND r.kind='context_publication' ORDER BY v.unit_key").unwrap()
                .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))).unwrap()
                .collect::<rusqlite::Result<BTreeMap<_, _>>>().unwrap()
        };
        assert_eq!(
            topologies(&updated),
            topologies(&fresh),
            "{edit}: incremental topology identities differ from fresh"
        );
        let fresh_states = interface_states(&fresh);
        for name in ["a", "b", "c"] {
            eprintln!(
                "INTERFACE_FRESH_PARITY referenced={referenced} edit={edit} unit={name} lookup_equal={} reads_equal={}",
                after[name].lookup == fresh_states[name].lookup,
                after[name].reads == fresh_states[name].reads
            );
            assert_eq!(
                after[name].lookup, fresh_states[name].lookup,
                "{edit}: incremental lookup differs from fresh: {name}"
            );
            assert_eq!(
                after[name].reads, fresh_states[name].reads,
                "{edit}: incremental reads differ from fresh: {name}"
            );
            assert_eq!(
                after[name].interface, fresh_states[name].interface,
                "{edit}: incremental interface differs from fresh: {name}"
            );
        }
        let outputs = |workspace: &WorkspaceAnalyzer| {
            live_summaries(workspace)
                .into_iter()
                .map(|(name, (_, digest))| (name, digest))
                .collect::<BTreeMap<_, _>>()
        };
        assert_eq!(
            outputs(&updated),
            outputs(&fresh),
            "{edit}: incremental published output differs from fresh"
        );
    }
    assert!(
        moved_unreferenced_keys.is_empty(),
        "unreferenced edits moved dependent keys: {moved_unreferenced_keys:?}"
    );
}

#[test]
fn rust_interface_body_local_trait_and_inherent_impls_move_dependent_keys() {
    // The exported-macro arm returns with #13016.
    for (edit, body) in [
        (
            "trait-impl",
            "impl crate::anchor::Trait for crate::anchor::Item {}",
        ),
        (
            "inherent-impl",
            "impl crate::anchor::Item { pub fn method(&self) {} }",
        ),
    ] {
        eprintln!("IMPL_CONTROL begin={edit}");
        let fixture = interface_fixture("fn private_body() {}\n", false);
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
        let before = interface_states(&workspace);
        fixture
            .file("a/src/body.rs")
            .write(format!("fn private_body() {{ {body} }}\n"))
            .unwrap();
        let updated = workspace.update(&BTreeSet::from([fixture.file("a/src/body.rs")]));
        crate::engine_tests::ensure_test_analyzer_resolution(updated.analyzer());
        let after = interface_states(&updated);
        eprintln!("IMPL_CONTROL end={edit}");
        assert_ne!(before["a"].interface, after["a"].interface, "{edit}");
        assert_ne!(
            before["b"].lookup, after["b"].lookup,
            "{edit}: direct dependent must consume changed interface"
        );
    }
}

#[test]
fn rust_interface_existing_impl_member_addition_matches_fresh_answers() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::usages::UsageFinder;
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupRequest, trace::resolve_definition_batch_with_trace,
    };
    let source = "pub struct Foo; impl Foo { pub fn x(&self) {} }\n";
    let consumer = "use a::Foo; pub fn run() { Foo.x(); Foo.y(); }\n";
    let fixture = crates_fixture("b", &["a"], consumer, &[("a", &[], source)]);
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
    let member_target = |workspace: &WorkspaceAnalyzer, member: &str| {
        let analyzer = workspace.analyzer();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let file = fixture.file("src/lib.rs");
        // Locate the marked call in this fixed fixture, then ask the product
        // definition surface to resolve its identifier.
        let start = consumer.find(&format!(".{member}()")).unwrap() + 1;
        let answers = resolve_definition_batch_with_trace(
            analyzer,
            vec![DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(start),
                end_byte: Some(start + member.len()),
            }],
            file,
            std::sync::Arc::<str>::from(consumer),
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        );
        let targets = answers[0]
            .0
            .definitions
            .iter()
            .map(|unit| {
                (
                    unit.fq_name().to_string(),
                    unit.source().rel_path().to_path_buf(),
                    format!("{:?}", analyzer.ranges(unit)),
                )
            })
            .collect::<Vec<_>>();
        (format!("{:?}", answers[0].0.status), targets)
    };
    assert_eq!(member_target(&workspace, "x").1[0].0, "a.Foo.x");
    assert!(
        member_target(&workspace, "y").1.is_empty(),
        "new member must be unresolved before the edit"
    );
    // A reused dependent must still query the selected defining source for
    // member answers. Prime the missing lookup before changing that source.
    let before = interface_states(&workspace);
    fixture
        .file("a/src/lib.rs")
        .write("pub struct Foo; impl Foo { pub fn x(&self) {} pub fn y(&self) {} }\n")
        .unwrap();
    let updated = workspace.update(&BTreeSet::from([fixture.file("a/src/lib.rs")]));
    crate::engine_tests::ensure_test_analyzer_resolution(updated.analyzer());
    let after = interface_states(&updated);
    eprintln!(
        "EXISTING_IMPL_MEMBER a_interface_moved={} b_derived={}",
        before["a"].interface != after["a"].interface,
        before["b"].id != after["b"].id
    );
    let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::ensure_test_analyzer_resolution(fresh.analyzer());
    let target = member_target(&updated, "y");
    assert_eq!(
        target,
        member_target(&fresh, "y"),
        "warm and fresh definitions"
    );
    assert_eq!(target.0, "Resolved", "{target:?}");
    assert_eq!(target.1.len(), 1, "{target:?}");
    assert_eq!(target.1[0].0, "a.Foo.y");
    {
        let analyzer = updated.analyzer();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let declarations = analyzer.declarations(&fixture.file("a/src/lib.rs"));
        let method = declarations
            .iter()
            .find(|unit| unit.fq_name() == "a.Foo.y")
            .unwrap();
        let usages = UsageFinder::new().query(analyzer, std::slice::from_ref(method), 1000, 1000);
        assert!(
            usages
                .result
                .all_hits_including_imports()
                .into_iter()
                .any(|hit| hit.file == fixture.file("src/lib.rs")),
            "new method's consumer usage must be found"
        );
    }
    let paths = ["a/src/lib.rs", "src/lib.rs"];
    assert_eq!(
        rendered_rust_answers(&updated, &paths),
        rendered_rust_answers(&fresh, &paths),
        "warm and fresh usages, definitions and ranges"
    );
}

#[test]
#[hardwon("#14175: digest rewrite must stay bit-identical to the canonical oracle")]
#[expect(
    clippy::disallowed_methods,
    reason = "#14175: permanent CI oracle test comparing production digest SQL to independent per-projection SQL"
)]
fn rust_publication_digests_match_canonical_oracle_across_fixture_shapes() {
    let fixture = InlineTestProject::new()
        .file(
            "Cargo.toml",
            "[workspace]\nmembers = [\"dep\", \"mid\", \"top\"]\nresolver = \"2\"\n",
        )
        .file(
            "dep/Cargo.toml",
            "[package]\nname = \"dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "dep/src/lib.rs",
            r#"macro_rules! gen_items {
    ($($item:item)*) => { $(#[cfg(all())] $item)* };
}

pub trait LocalTrait {}
pub struct LocalItem;
impl LocalTrait for LocalItem {}
impl UnknownTrait for LocalItem {}
impl LocalItem {
    pub fn inherent_local(&self) {}
}

pub enum SampleEnum {
    A,
    B,
}

pub mod provider;
pub mod conflict_a { pub struct Clash; }
pub mod conflict_b { pub struct Clash; }
pub mod private_first { use crate::conflict_a::*; pub use crate::conflict_b::*; }
pub mod public_first { pub use crate::conflict_b::*; use crate::conflict_a::*; }
pub mod visible_clash { pub struct Clash; }
pub mod left_clash {
    use crate::private_first::*;
    use crate::visible_clash::*;
    pub fn probe(_: Clash) { let _ = Clash; }
}
pub mod right_clash {
    use crate::public_first::*;
    use crate::visible_clash::*;
    pub fn probe(_: Clash) { let _ = Clash; }
}

pub mod vis {
    pub(super) struct ParentVis;
    pub(in crate::absent_module) struct UnresolvedVis;
}

#[cfg(unknown_feature_flag)]
pub mod gated_mod {
    pub struct GatedItem;
}

pub fn existing() {}
#[cfg(unknown_feature_flag)]
pub use crate::provider::OpaqueTarget as existing;

use crate::provider::OpaqueTarget;
use crate::conflict_a::DoesNotExist;

include!("dup_a.rs");
include!("dup_b.rs");

pub mod inc_one {
    pub struct Wrap;
    include!("shared.rs");
}
pub mod inc_two {
    pub struct Wrap;
    include!("shared.rs");
}

fn private_probe() {
    let _ = crate::conflict_a::NotAName;
    let _ = OpaqueTarget;
    let _ = DoesNotExist;
}
"#,
        )
        .file(
            "dep/src/provider.rs",
            "gen_items! { pub struct GenStruct; pub(crate) struct HiddenGen; pub mod gen_mod {} }\n\
             opaque_inventory!();\n\
             opaque_inventory!();\n",
        )
        .file(
            "dep/src/shared.rs",
            "impl std::ops::Deref for Wrap { type Target = u8; fn deref(&self) -> &u8 { &0 } }\n\
             impl Wrap { pub fn shared_method(&self) {} }\n\
             opaque_shared!();\n\
             opaque_shared!();\n",
        )
        .file("dep/src/dup_a.rs", "pub struct Dup;\n")
        .file(
            "dep/src/dup_b.rs",
            "pub struct Dup;\npub struct OtherDup;\n",
        )
        .file(
            "mid/Cargo.toml",
            "[package]\nname = \"mid\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\ndep = { path = \"../dep\" }\n",
        )
        .file(
            "mid/src/lib.rs",
            "pub use dep::provider::*;\n\
             pub use dep::provider::GenStruct as RenamedGen;\n\
             pub use dep::LocalTrait as MidTrait;\n\
             pub use dep::inc_one::Wrap;\n\
             pub use dep::LocalItem;\n\
             pub struct MidType;\n\
             impl dep::LocalTrait for MidType {}\n\
             impl MidType { pub fn mid_method(&self) {} }\n",
        )
        .file(
            "top/Cargo.toml",
            "[package]\nname = \"top\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\ndep = { path = \"../dep\" }\nmid = { path = \"../mid\" }\n",
        )
        .file(
            "top/src/lib.rs",
            "use mid::*;\n\
             use mid::RenamedGen;\n\
             use dep::SampleEnum;\n\
             pub struct TopType;\n\
             impl mid::MidTrait for TopType {}\n\
             impl TopType { pub fn top_method(&self) {} }\n\
             pub fn run(w: mid::Wrap, item: LocalItem) {\n\
                 w.shared_method();\n\
                 item.inherent_local();\n\
                 let _ = (RenamedGen, SampleEnum::A);\n\
             }\n",
        )
        .build();

    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
    // Also exercise an incremental re-derivation so both initial and updated
    // summary versions are checked against the oracle.
    let mid_lib = fixture.file("mid/src/lib.rs");
    let updated_mid = format!(
        "{}pub fn added_after_edit() {{}}\n",
        std::fs::read_to_string(fixture.root().join("mid/src/lib.rs")).unwrap()
    );
    mid_lib.write(updated_mid).unwrap();
    let workspace = workspace.update(&BTreeSet::from([mid_lib]));
    crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());

    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    );
    let conn = store.read_conn().unwrap();

    let summary_rows: Vec<(i64, String)> = conn
        .prepare(
            "SELECT s.summary_id, c.crate_name
             FROM resolution_unit_summaries AS s
             JOIN rust_resolution_unit_summary_contexts AS c USING(summary_id)
             WHERE s.lang = 'rust'
             ORDER BY s.summary_id",
        )
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert!(
        summary_rows.len() >= 4,
        "expected >= 4 Rust summaries (3 initial + >= 1 updated), got {summary_rows:?}"
    );

    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |row| row.get(0)).unwrap() };

    // Assert every projection and shape from the #14175 digest contract is
    // actually populated in the fixture (non-vacuous coverage).
    assert!(
        count(
            "SELECT count(*) FROM rust_resolution_unit_summary_glob_reexport_routes WHERE visibility='public'"
        ) > 0,
        "fixture must populate public glob re-export routes"
    );
    assert!(
        count("SELECT count(*) FROM rust_resolution_unit_summary_reexport_routes") > 0,
        "fixture must populate explicit re-export routes"
    );
    assert!(
        count(
            "SELECT count(*) FROM rust_resolution_unit_summary_exports_surface WHERE origin='declaration'"
        ) > 0
            && count(
                "SELECT count(*) FROM rust_resolution_unit_summary_exports_surface WHERE origin='reexport'"
            ) > 0,
        "fixture must populate declaration and reexport rows"
    );
    assert!(
        count("SELECT count(*) FROM rust_resolution_unit_summary_effective_bindings") > 0,
        "fixture must populate effective bindings"
    );
    assert!(
        count("SELECT count(*) FROM rust_resolution_unit_summary_container_attributes") > 0,
        "fixture must populate container attributes"
    );
    assert!(
        count("SELECT count(*) FROM rust_resolution_unit_summary_generated_names") > 0,
        "fixture must populate generated names"
    );
    assert!(
        count(
            "SELECT count(*) FROM rust_resolution_unit_summary_binding_owners WHERE kind='module'"
        ) > 0,
        "fixture must populate module binding owners"
    );
    assert!(
        count("SELECT count(*) FROM rust_resolution_unit_summary_binding_names") > 0,
        "fixture must populate shared binding names"
    );
    assert!(
        count(
            "SELECT count(*) FROM rust_resolution_unit_summary_binding_alternatives WHERE origin='declaration'"
        ) > 0
            && count(
                "SELECT count(*) FROM rust_resolution_unit_summary_binding_alternatives WHERE origin='named_import'"
            ) > 0
            && count(
                "SELECT count(*) FROM rust_resolution_unit_summary_binding_alternatives WHERE origin='glob'"
            ) > 0,
        "fixture must populate declaration, named_import, and glob binding alternatives"
    );
    assert!(
        count("SELECT count(*) FROM rust_resolution_unit_summary_binding_blockers WHERE name<>''")
            > 0
            && count(
                "SELECT count(*) FROM rust_resolution_unit_summary_binding_blockers WHERE name=''"
            ) > 0,
        "fixture must populate both named and inventory (name='') binding blockers"
    );
    assert!(
        count(
            "SELECT count(*) FROM rust_resolution_unit_summary_trait_endpoints_surface WHERE endpoint_state='resolved'"
        ) > 0
            && count(
                "SELECT count(*) FROM rust_resolution_unit_summary_trait_endpoints_surface WHERE endpoint_state='unresolved'"
            ) > 0,
        "fixture must populate resolved and unresolved trait endpoints"
    );
    assert!(
        count("SELECT count(*) FROM rust_resolution_unit_summary_inherent_impls_surface") > 0,
        "fixture must populate inherent impls"
    );
    // Identical included file placed at multiple module containers.
    assert!(
        count(
            "SELECT count(*) FROM (
                SELECT m.summary_id, m.rel_path
                FROM resolution_unit_summary_members AS m
                JOIN resolution_unit_summary_placements AS p
                  ON p.summary_id = m.summary_id AND p.member_ordinal = m.member_ordinal
                GROUP BY m.summary_id, m.rel_path
                HAVING count(DISTINCT p.container_path) >= 2
            )"
        ) > 0,
        "fixture must place an identical included file in >= 2 module containers"
    );
    // All three interface gap kinds with evidence detail, plus non-interface gaps.
    for gap_kind in [
        "open_export_inventory",
        "unknown_activation",
        "unresolved_visibility",
    ] {
        let with_evidence: i64 = conn
            .query_row(
                "SELECT count(*)
                 FROM rust_resolution_unit_summary_gaps
                 WHERE gap_kind = ?1
                   AND json_array_length(detail, '$.evidence') > 0",
                [gap_kind],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            with_evidence > 0,
            "fixture must populate {gap_kind} gap with non-empty evidence detail"
        );
    }
    assert!(
        count(
            "SELECT count(*)
             FROM rust_resolution_unit_summary_gaps
             WHERE gap_kind NOT IN ('open_export_inventory','unknown_activation','unresolved_visibility')"
        ) > 0,
        "fixture must populate at least one non-interface gap kind"
    );
    // Specific open_export_inventory evidence sub-shapes decoded by gap_jsonb.
    for reason in [
        "InconsistentPrecedence",
        "UnsupportedGlobConflictVisibility",
        "UnsupportedMacroGeneratedModule",
    ] {
        let matched: i64 = conn
            .query_row(
                "SELECT count(*)
                 FROM rust_resolution_unit_summary_gaps AS g,
                      jsonb_each(g.detail, '$.evidence') AS e
                 WHERE g.gap_kind = 'open_export_inventory'
                   AND json_extract(e.value, '$.reason') = ?1",
                [reason],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            matched > 0,
            "fixture must populate open_export_inventory evidence with reason {reason}"
        );
    }
    // Gap reference multiplicity (occurrences > 1) and evidence sub-objects
    // (targets array and nested inventory object).
    assert!(
        count(
            "SELECT count(*) FROM rust_resolution_unit_summary_gap_references WHERE occurrences > 1"
        ) > 0,
        "fixture must populate gap_references with multiplicity (occurrences > 1)"
    );
    assert!(
        count(
            "SELECT count(*)
             FROM rust_resolution_unit_summary_gaps AS g,
                  jsonb_each(g.detail, '$.evidence') AS e
             WHERE g.gap_kind = 'open_export_inventory'
               AND json_array_length(e.value, '$.targets') > 0"
        ) > 0,
        "fixture must populate open_export_inventory evidence with non-empty targets"
    );
    assert!(
        count(
            "SELECT count(*)
             FROM rust_resolution_unit_summary_gaps AS g,
                  jsonb_each(g.detail, '$.evidence') AS e
             WHERE g.gap_kind IN ('open_export_inventory','unknown_activation','unresolved_visibility')
               AND json_type(e.value, '$.inventory') = 'object'"
        ) > 0,
        "fixture must populate gap evidence with nested inventory objects"
    );
    // Shared names: at least one interface-visible explicit name AND at least one
    // output-only name (blocker/glob-only) so both output and interface filters are exercised.
    assert!(
        count(
            "SELECT count(*)
             FROM rust_resolution_unit_summary_binding_names AS n
             JOIN rust_resolution_unit_summary_binding_owners AS o
               ON o.summary_id = n.summary_id AND o.owner_handle = n.owner_handle
             WHERE o.kind = 'module'
               AND n.complete = 1
               AND EXISTS(
                 SELECT 1 FROM rust_resolution_unit_summary_binding_alternatives AS a
                 WHERE a.summary_id = n.summary_id AND a.owner_handle = n.owner_handle
                   AND a.namespace = n.namespace AND a.name = n.name
                   AND a.origin IN ('declaration','named_import')
               )"
        ) > 0,
        "fixture must populate interface-eligible explicit binding names"
    );
    assert!(
        count(
            "SELECT count(*)
             FROM rust_resolution_unit_summary_binding_names AS n
             JOIN rust_resolution_unit_summary_binding_owners AS o
               ON o.summary_id = n.summary_id AND o.owner_handle = n.owner_handle
             WHERE o.kind = 'module'
               AND (
                 EXISTS(
                   SELECT 1 FROM rust_resolution_unit_summary_binding_alternatives AS a
                   WHERE a.summary_id = n.summary_id AND a.owner_handle = n.owner_handle
                     AND a.namespace = n.namespace AND a.name = n.name
                 )
                 OR EXISTS(
                   SELECT 1 FROM rust_resolution_unit_summary_binding_blockers AS b
                   WHERE b.summary_id = n.summary_id AND b.owner_handle = n.owner_handle
                     AND b.namespace = n.namespace AND b.name = n.name
                 )
               )
               AND NOT (
                 n.complete = 1
                 AND EXISTS(
                   SELECT 1 FROM rust_resolution_unit_summary_binding_alternatives AS a
                   WHERE a.summary_id = n.summary_id AND a.owner_handle = n.owner_handle
                     AND a.namespace = n.namespace AND a.name = n.name
                     AND a.origin IN ('declaration','named_import')
                 )
               )"
        ) > 0,
        "fixture must populate output-only shared binding names excluded from interface"
    );
    drop(conn);

    // Every persisted Rust summary must match the canonical independent-projection
    // oracle bit-for-bit on both output_supplement and interface digests.
    for (summary_id, crate_name) in &summary_rows {
        let cmp = store
            .rust_publication_digest_oracle_comparison(*summary_id)
            .unwrap();
        assert_eq!(
            cmp.actual_output_supplement, cmp.oracle_output_supplement,
            "output_supplement digest mismatch on summary_id={summary_id} crate={crate_name}"
        );
        assert_eq!(
            cmp.actual_interface, cmp.oracle_interface,
            "interface digest mismatch on summary_id={summary_id} crate={crate_name}"
        );
        assert_eq!(
            cmp.persisted_interface_digest, cmp.oracle_interface,
            "persisted interface_digest mismatch on summary_id={summary_id} crate={crate_name}"
        );
    }
}

#[test]
#[hardwon("#15786: cfg-unknown imports in function bodies changed dependency interfaces")]
#[expect(
    clippy::disallowed_methods,
    reason = "#15786: inspect digest and witness publication"
)]
fn rust_cfg_unknown_local_imports_preserve_dependency_digests() {
    fn surface(workspace: &WorkspaceAnalyzer) -> Vec<u8> {
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        store.read_conn().unwrap().query_row(
            "SELECT c.export_surface_digest FROM resolution_unit_summary_versions v JOIN rust_resolution_unit_summary_contexts c USING(summary_id)
             WHERE v.lang='rust' AND v.valid_until IS NULL AND c.crate_name='a' AND c.target_kind='lib'", [], |r| r.get(0)).unwrap()
    }
    let fixture = interface_fixture("fn private_body() {}", true);
    let mut workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
    let before = interface_states(&workspace);
    let before_surface = surface(&workspace);
    let before_output = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    )
    .rust_publication_digest_oracle_comparison(before["a"].id)
    .unwrap()
    .actual_output_supplement;
    let changed = BTreeSet::from([fixture.file("a/src/lib.rs")]);
    for body in [
        "fn private_body() { #[cfg(unknown)] use crate::core::target as chosen; }",
        "fn private_body() { #[cfg(unknown)] use crate::core::target as renamed; }",
    ] {
        fixture
            .file("a/src/lib.rs")
            .write(format!("{INTERFACE_ROOT}{body}"))
            .unwrap();
        workspace = workspace.update(&changed);
        crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
        let after = interface_states(&workspace);
        assert_eq!(
            before_surface,
            surface(&workspace),
            "local imports are not topology exports"
        );
        assert_eq!(
            before["a"].interface, after["a"].interface,
            "local imports are not dependency interfaces"
        );
        for name in ["b", "c"] {
            assert_eq!(before[name].id, after[name].id, "reuse dependent {name}");
            assert_eq!(before[name].reads, after[name].reads);
            assert_eq!(before[name].dependencies, after[name].dependencies);
        }
        let comparison = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        )
        .rust_publication_digest_oracle_comparison(after["a"].id)
        .unwrap();
        assert_ne!(
            before_output, comparison.actual_output_supplement,
            "local output retains the activation evidence"
        );
        assert_eq!(comparison.actual_interface, comparison.oracle_interface);
        assert_eq!(
            comparison.actual_output_supplement,
            comparison.oracle_output_supplement
        );
    }
    fixture.file("a/src/lib.rs").write(format!("{INTERFACE_ROOT}#[cfg(unknown)] pub use crate::core::target as chosen;\nfn private_body() {{ #[cfg(unknown)] use crate::core::target as chosen; }}")).unwrap();
    workspace = workspace.update(&changed);
    crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
    let module = interface_states(&workspace);
    let module_surface = surface(&workspace);
    assert_ne!(before_surface, module_surface);
    assert_ne!(
        before["a"].interface, module["a"].interface,
        "mixed evidence retains the module import"
    );
    fixture.file("a/src/lib.rs").write(format!("{INTERFACE_ROOT}#[cfg(unknown)] pub use crate::core::target as chosen;\nfn private_body() {{ #[cfg(unknown)] use crate::core::target as renamed; }}")).unwrap();
    workspace = workspace.update(&changed);
    crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
    let mixed = interface_states(&workspace);
    // #15786 follow-up: renaming a local alias that shares a module-unknown
    // name can remove demand-created module Pending rows. This rare shape
    // still over-invalidates; scope filtering must not hide those module rows.
    let mixed_surface = surface(&workspace);
    let comparison = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    )
    .rust_publication_digest_oracle_comparison(mixed["a"].id)
    .unwrap();
    assert_eq!(comparison.actual_interface, comparison.oracle_interface);
    assert_eq!(
        comparison.actual_output_supplement,
        comparison.oracle_output_supplement
    );
    fixture.file("a/src/lib.rs").write(format!("{INTERFACE_ROOT}#[cfg(unknown)] pub use crate::core::target as public_alias;\nfn private_body() {{ #[cfg(unknown)] use crate::core::target as renamed; }}")).unwrap();
    workspace = workspace.update(&changed);
    crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
    assert_ne!(
        mixed_surface,
        surface(&workspace),
        "module alias edits change exports"
    );
    assert_ne!(
        mixed["a"].interface,
        interface_states(&workspace)["a"].interface
    );
}
