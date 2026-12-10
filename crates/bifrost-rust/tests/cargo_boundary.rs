//! Cargo manifest/path boundary tests. The oracle is the authored workspace,
//! independently checked with `cargo metadata --offline --no-deps`.
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use brokk_bifrost_rust::cargo_config::RustCargoConfiguration;
use brokk_bifrost_rust::cargo_manifest::RustCargoManifestDocument;
use brokk_bifrost_rust::selected_context::{
    RustSelectedManifestMount, RustSelectedTopologySourceMount,
    prepare_rust_selected_topology_input, rust_crate_targets,
};
use git2::Oid;

fn fixture_files() -> Vec<(PathBuf, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cargo-matrix");
    let mut pending = vec![root.clone()];
    let mut files = Vec::new();
    while let Some(path) = pending.pop() {
        if path.is_dir() {
            pending.extend(std::fs::read_dir(path).unwrap().map(|e| e.unwrap().path()));
        } else if path.file_name().unwrap() != "expected.txt"
            && path.file_name().unwrap() != "Cargo.lock"
        {
            files.push((
                path.strip_prefix(&root).unwrap().to_owned(),
                std::fs::read_to_string(path).unwrap(),
            ));
        }
    }
    files.sort();
    files
}

#[test]
fn cargo_boundary_workspace_matrix() {
    let files = fixture_files();
    // Input ordering must not decide target ownership or feature unification.
    for reverse in [false, true] {
        let mut manifests = Vec::new();
        let mut paths = Vec::new();
        for (path, source) in &files {
            if path.file_name().unwrap() == "Cargo.toml" {
                manifests.push(RustSelectedManifestMount::from_source(path, source).unwrap());
            } else {
                paths.push((path.clone(), Oid::zero()));
            }
        }
        if reverse {
            manifests.reverse();
            paths.reverse();
        }
        let naming =
            brokk_bifrost_rust::crate_naming::RustSelectedCargoNaming::from_selected_inputs(
                paths.iter().map(|(path, _)| path.clone()),
                &manifests,
            )
            .unwrap();
        let anchor = naming
            .resolve_package_anchor(
                brokk_bifrost_core::analyzer::PackageAnchor::CrateRoot,
                "",
                Path::new("nested/src/bin/deep/inner/child.rs"),
            )
            .unwrap();
        assert_eq!(
            anchor
                .display(brokk_bifrost_core::analyzer::fq_name::segment_interner())
                .to_string(),
            "nested.bin.deep"
        );
        let without_member = manifests
            .iter()
            .filter(|m| m.relative_path != Path::new("member/Cargo.toml"))
            .map(|manifest| {
                // Members activate every declared feature (#12164); dep must remain a dependency here.
                if manifest.relative_path == Path::new("Cargo.toml") {
                    RustSelectedManifestMount::from_source(
                        "Cargo.toml",
                        &std::str::from_utf8(manifest.source_bytes())
                            .unwrap()
                            .replace("members = [\"app\", \"dep\",", "members = [\"app\",")
                            .replace("[workspace]", "[workspace]\nexclude = [\"dep\"]"),
                    )
                    .unwrap()
                } else {
                    manifest.clone()
                }
            })
            .collect();
        let reduced = rust_crate_targets(
            paths.clone(),
            without_member,
            &RustCargoConfiguration::default(),
        )
        .unwrap();
        let dep = reduced
            .iter()
            .find(|t| t.manifest_path == Path::new("dep/Cargo.toml"))
            .unwrap();
        assert_eq!(
            dep.features,
            ["leaf_feature".to_string()].into_iter().collect(),
            "workspace dependency features apply only through the inheriting member"
        );
        let targets =
            rust_crate_targets(paths, manifests, &RustCargoConfiguration::default()).unwrap();
        let mut rows = Vec::new();
        for target in targets {
            let mut row = format!(
                "{} | {} | {:?} | {} | {:?} | {:?} | complete={}",
                target.manifest_path.to_string_lossy().replace('\\', "/"),
                target.root_path.to_string_lossy().replace('\\', "/"),
                target.kind,
                target.name,
                target.edition,
                target.features,
                target.inventory_complete
            );
            for dep in target.dependencies {
                write!(
                    row,
                    " | {}:{:?}:{}",
                    dep.extern_name,
                    dep.kind,
                    dep.manifest_path
                        .map(|p| p.to_string_lossy().replace('\\', "/"))
                        .unwrap_or_else(|| "external".into())
                )
                .unwrap();
            }
            rows.push(row);
        }
        rows.sort();
        let actual = rows.join("\n") + "\n";
        let expected = include_str!("fixtures/cargo-matrix/expected.txt");
        assert_eq!(expected, actual);
    }
}

#[test]
fn cargo_boundary_target_edits_invalidate_topology_identity() {
    // Each edit changes Cargo metadata's target inventory or test selection;
    // comments, whitespace and table-key order do not.
    let source = "[package]\nname='app'\nversion='0.1.0'\n[[bin]]\nname='tool'\npath='custom/a.rs'\ntest=true\n";
    let digest = |s: &str| {
        RustCargoManifestDocument::from_source(s)
            .unwrap()
            .topology_digest()
    };
    for edited in [
        source.replace("tool", "other"),
        source.replace("a.rs", "b.rs"),
        source.replace("test=true", "test=false"),
    ] {
        assert_ne!(digest(source), digest(&edited), "{edited}");
    }
    for edited in [
        format!("# comment\n{source}"),
        source.replace(
            "name='tool'\npath='custom/a.rs'",
            "path = 'custom/a.rs'\nname = 'tool'",
        ),
    ] {
        assert_eq!(digest(source), digest(&edited));
    }
}

#[test]
fn cargo_boundary_mounts_reject_escaping_and_noncanonical_paths() {
    for path in ["../escape.rs", "a/../b.rs"] {
        let source = RustSelectedTopologySourceMount {
            relative_path: path.into(),
            content_oid: Oid::zero(),
            facts: Default::default(),
        };
        let error = prepare_rust_selected_topology_input([source], [])
            .err()
            .expect("reject an invalid mount");
        assert!(
            error.contains("source mount path is not normalized"),
            "reject at the mount boundary before source materialization: {error}"
        );
    }
    let source = RustSelectedTopologySourceMount {
        relative_path: "b.rs".into(),
        content_oid: Oid::zero(),
        facts: Default::default(),
    };
    assert!(prepare_rust_selected_topology_input([source.clone()], []).is_ok());
    assert!(prepare_rust_selected_topology_input([source.clone(), source], []).is_err());
}

fn parsed_fixture() -> (
    Vec<brokk_bifrost_rust::selected_context::RustSelectedSourceMount>,
    Vec<RustSelectedManifestMount>,
) {
    use brokk_bifrost_core::analyzer::ProjectFile;
    use brokk_bifrost_rust::declarations::parse_rust_file_with;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .canonicalize()
        .unwrap();
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .unwrap();
    let mut sources = Vec::new();
    let mut manifests = Vec::new();
    for (path, text) in fixture_files() {
        if path.file_name().unwrap() == "Cargo.toml" {
            manifests.push(RustSelectedManifestMount::from_source(path, &text).unwrap());
        } else if path.extension().is_some_and(|s| s == "rs") {
            let file = ProjectFile::new(root.clone(), path.clone());
            let tree = parser.parse(&text, None).unwrap();
            assert!(!tree.root_node().has_error(), "{path:?}");
            let parsed = parse_rust_file_with(
                &brokk_bifrost_rust::crate_naming::RustCrateNamingCaches::new(
                    &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                ),
                &file,
                &text,
                &tree,
            );
            sources.push(
                brokk_bifrost_rust::selected_context::RustSelectedSourceMount {
                    relative_path: path,
                    content_oid: git2::Oid::hash_object(git2::ObjectType::Blob, text.as_bytes())
                        .unwrap(),
                    facts: parsed.rust_usage_facts,
                    resolution_facts: parsed.resolution_facts,
                },
            );
        }
    }
    (sources, manifests)
}

#[test]
fn cargo_boundary_selected_units_keep_disjoint_dependency_routes() {
    use brokk_bifrost_core::{analyzer::ProjectFile, hash::HashMap};
    use brokk_bifrost_rust::cargo_routes::{
        RustCargoDependencyKind, RustCargoRouteIndex, RustCargoRouteSummaryRow,
    };
    let root = tempfile::tempdir().unwrap();
    let file = |p: &str| ProjectFile::new(root.path().to_owned(), p);
    let a = file("app/first.rs");
    let b = file("app/second.rs");
    let left = file("left/lib.rs");
    let right = file("right/lib.rs");
    let row = |unit, source: &ProjectFile, dependency: &ProjectFile, dep_unit, alias: &str| {
        RustCargoRouteSummaryRow {
            unit_key: [unit; 32],
            manifest_directory: Some("app".into()),
            target_kind: "bin".into(),
            crate_name: alias.into(),
            edition: "2021".into(),
            development_capable: false,
            root_file: Some(source.clone()),
            root_package: Some(alias.into()),
            dependency_extern_name: Some(alias.into()),
            dependency_kind: Some(RustCargoDependencyKind::Normal),
            dependency_boundary: Some("workspace".into()),
            dependency_unit_key: Some([dep_unit; 32]),
            dependency_target_kind: Some("lib".into()),
            dependency_root_file: Some(dependency.clone()),
            dependency_root_package: Some(alias.into()),
            dependency_manifest_directory: Some(alias.into()),
        }
    };
    let first = row(1, &a, &left, 3, "left");
    let second = row(2, &b, &right, 4, "right");
    let library = |unit, file: &ProjectFile, name: &str| RustCargoRouteSummaryRow {
        unit_key: [unit; 32],
        manifest_directory: Some(name.into()),
        target_kind: "lib".into(),
        crate_name: name.into(),
        root_file: Some(file.clone()),
        root_package: Some(name.into()),
        dependency_extern_name: None,
        dependency_kind: None,
        dependency_boundary: None,
        dependency_unit_key: None,
        dependency_target_kind: None,
        dependency_root_file: None,
        dependency_root_package: None,
        dependency_manifest_directory: None,
        ..first.clone()
    };
    let rows = [
        first.clone(),
        second,
        library(3, &left, "left"),
        library(4, &right, "right"),
    ];
    struct FixturePaths(Vec<(ProjectFile, String)>);
    impl brokk_bifrost_rust::cargo_routes::RustRoutePathFacts for FixturePaths {
        fn file_exists(&self, file: &ProjectFile) -> bool {
            self.0.iter().any(|(candidate, _)| candidate == file)
        }
        fn workspace_relative(&self, _: &Path, _: &Path, _: &Path) -> Option<PathBuf> {
            unreachable!("authored rows have no module path attributes")
        }
        fn package_name(&self, file: &ProjectFile) -> String {
            self.0
                .iter()
                .find(|(candidate, _)| candidate == file)
                .unwrap()
                .1
                .clone()
        }
    }
    let paths = FixturePaths(vec![
        (a.clone(), "left".into()),
        (b.clone(), "right".into()),
        (left.clone(), "left".into()),
        (right.clone(), "right".into()),
    ]);
    let index = RustCargoRouteIndex::build_from_summary_rows_with_path_facts(
        &[a.clone(), b.clone(), left.clone(), right.clone()],
        &HashMap::default(),
        &rows,
        &paths,
        &Default::default(),
        &|| true,
    )
    .unwrap();
    // Explicit input unit edges, rather than package/manifest names, define
    // this four-cell reachability matrix.
    for (source, dependency, permitted) in [
        (&a, &left, true),
        (&a, &right, false),
        (&b, &left, false),
        (&b, &right, true),
    ] {
        assert_eq!(
            index.file_can_reference_target_of(source, dependency),
            permitted,
            "{source:?} -> {dependency:?}"
        );
    }
}

#[test]
fn cargo_boundary_embedded_import_cfg_matches_authored_conjunction() {
    use brokk_bifrost_rust::{cfg::crate_activation, selected_context::RustSelectedActivation};
    let (sources, _) = parsed_fixture();
    let facts = &sources
        .iter()
        .find(|s| s.relative_path == Path::new("app/loose.rs"))
        .unwrap()
        .facts;
    let imports = facts
        .import_targets
        .iter()
        .filter(|i| i.bound_name.as_deref() == Some("Selected"))
        .collect::<Vec<_>>();
    assert_eq!(imports.len(), 1, "the macro must produce an import");
    let custom = facts
        .import_targets
        .iter()
        .find(|i| i.bound_name.as_deref() == Some("BuildScriptSelected"))
        .unwrap();
    assert_eq!(
        crate_activation(&Default::default(), &custom.cfg_condition),
        RustSelectedActivation::Unknown,
        "a custom build-script cfg is not a Cargo feature"
    );
    for outer in [false, true] {
        for inner in [false, true] {
            let atoms = [("outer", outer), ("inner", inner)]
                .into_iter()
                .filter(|(_, enabled)| *enabled)
                .map(|(feature, _)| format!("feature = {feature:?}"))
                .collect();
            assert_eq!(
                crate_activation(&atoms, &imports[0].cfg_condition),
                if outer && inner {
                    RustSelectedActivation::Active
                } else {
                    RustSelectedActivation::Inactive
                }
            );
        }
    }
}

#[test]
fn cargo_boundary_invalid_manifest_flags_report_incomplete_inventory() {
    for key in [
        "autobins",
        "autoexamples",
        "autotests",
        "autobenches",
        "autolib",
    ] {
        let manifest = RustSelectedManifestMount::from_source(
            "Cargo.toml",
            &format!("[package]\nname='bad'\nversion='0.1.0'\nedition='2021'\n{key}='invalid'\n"),
        )
        .unwrap();
        let targets = rust_crate_targets(
            [("src/lib.rs".into(), Oid::zero())],
            vec![manifest],
            &RustCargoConfiguration::default(),
        )
        .unwrap();
        assert!(!targets.is_empty(), "exercise inventory construction");
        assert!(
            targets.iter().all(|t| !t.inventory_complete),
            "invalid {key} cannot certify completeness: {targets:?}"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "d5446be541d9: quicksilver round 3 survivor review: a cancelled selected-scope walk resumed when later progress calls returned true"
)]
fn cargo_boundary_selected_scope_cancellation_is_not_swallowed() {
    use brokk_bifrost_rust::selected_context::{
        RustSelectedBuildOutcome, RustSelectedContextWork,
        prepare_rust_selected_topology_input_with_progress,
        rust_selected_workspace_profiles_from_prepared_with_progress,
    };
    let (sources, manifests) = parsed_fixture();
    let sources = sources
        .into_iter()
        .filter(|s| s.relative_path == Path::new("app/src/lib.rs"))
        .map(|s| RustSelectedTopologySourceMount {
            relative_path: s.relative_path,
            content_oid: s.content_oid,
            facts: s.facts,
        })
        .collect::<Vec<_>>();
    let manifests = manifests
        .into_iter()
        .filter(|m| {
            m.relative_path == Path::new("app/Cargo.toml")
                || m.relative_path == Path::new("Cargo.toml")
        })
        .collect::<Vec<_>>();
    // The persisted reconciliation runs exactly this pipeline: prepare the
    // mounts, then enumerate the Cargo targets from the prepared input.
    let enumerate = |progress: &mut dyn FnMut(RustSelectedContextWork) -> bool| {
        let RustSelectedBuildOutcome::Ready(prepared) =
            prepare_rust_selected_topology_input_with_progress(
                sources.clone(),
                manifests.clone(),
                &mut |work| progress(work),
            )
            .unwrap()
        else {
            return None;
        };
        match rust_selected_workspace_profiles_from_prepared_with_progress(&prepared, &mut |work| {
            progress(work)
        })
        .unwrap()
        {
            RustSelectedBuildOutcome::Ready(profiles) => Some(profiles),
            RustSelectedBuildOutcome::Stopped => None,
        }
    };
    let mut work = 0;
    let ready = enumerate(&mut |_| {
        work += 1;
        true
    });
    assert!(ready.is_some_and(|profiles| !profiles.profiles.is_empty()));
    assert!(work > 1);
    for stop_at in 0..work {
        let mut visited = 0;
        let mut cancellation_observed = false;
        let result = enumerate(&mut |_| {
            let live = visited != stop_at;
            cancellation_observed |= !live;
            visited += 1;
            live
        });
        assert!(
            cancellation_observed,
            "exercise the cancellation at work event {stop_at}"
        );
        assert!(
            result.is_none(),
            "a rejected work event must stop construction: {stop_at}"
        );
        assert_eq!(
            visited,
            stop_at + 1,
            "stop at the first rejected work event"
        );
    }
}

#[test]
fn cargo_boundary_workspace_ownership_uses_nearest_ancestor() {
    // Literal exclusions only: this intentionally does not settle glob semantics.
    // vendor/deep cannot exclude its parent vendor. The later, deeper z/deep
    // workspace cannot claim unrelated app or vendor packages.
    let documents = [
        (
            "Cargo.toml",
            "[workspace]\nmembers=['app','vendor','other/vendor']\nexclude=['vendor/deep','../vendor','island','z']\n[workspace.package]\nedition='2021'\n",
        ),
        (
            "app/Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition.workspace=true\n",
        ),
        (
            "vendor/Cargo.toml",
            "[package]\nname='vendor'\nversion='0.1.0'\nedition.workspace=true\n",
        ),
        (
            "other/vendor/Cargo.toml",
            "[package]\nname='other-vendor'\nversion='0.1.0'\nedition.workspace=true\n",
        ),
        (
            "island/Cargo.toml",
            "[workspace]\nmembers=['member']\n[workspace.package]\nedition='2024'\n",
        ),
        (
            "island/member/Cargo.toml",
            "[package]\nname='island-member'\nversion='0.1.0'\nedition.workspace=true\n",
        ),
        (
            "z/deep/Cargo.toml",
            "[workspace]\nmembers=['member']\n[workspace.package]\nedition='2018'\n",
        ),
        (
            "z/deep/member/Cargo.toml",
            "[package]\nname='z-member'\nversion='0.1.0'\nedition.workspace=true\n",
        ),
    ];
    let manifests = documents
        .into_iter()
        .map(|(path, text)| RustSelectedManifestMount::from_source(path, text).unwrap())
        .collect();
    let targets = rust_crate_targets(
        [
            "app/src/lib.rs",
            "vendor/src/lib.rs",
            "other/vendor/src/lib.rs",
            "island/member/src/lib.rs",
            "z/deep/member/src/lib.rs",
        ]
        .into_iter()
        .map(|p| (PathBuf::from(p), Oid::zero())),
        manifests,
        &RustCargoConfiguration::default(),
    )
    .unwrap();
    let rows = targets
        .into_iter()
        .map(|t| (t.root_path.to_string_lossy().replace('\\', "/"), t.edition))
        .collect::<std::collections::BTreeSet<_>>();
    use brokk_bifrost_rust::selected_context::RustCargoEdition::*;
    assert_eq!(
        rows,
        [
            ("app/src/lib.rs".into(), Rust2021),
            ("vendor/src/lib.rs".into(), Rust2021),
            ("other/vendor/src/lib.rs".into(), Rust2021),
            ("island/member/src/lib.rs".into(), Rust2024),
            ("z/deep/member/src/lib.rs".into(), Rust2018),
        ]
        .into_iter()
        .collect()
    );
}

#[test]
fn cargo_boundary_visibility_grammar_agrees_with_requester_permissions() {
    use brokk_bifrost_rust::selected_context::rust_declaration_visibility_reaches;
    let (sources, _) = parsed_fixture();
    let facts = &sources
        .iter()
        .find(|s| s.relative_path == Path::new("app/visibility.rs"))
        .unwrap()
        .facts
        .module_routes;
    let declaring = ["a".to_string(), "b".to_string(), "c".to_string()];
    for (name, allowed) in [
        ("up_two", &["a", "a::b", "a::b::c", "a::sibling"][..]),
        ("in_a", &["a", "a::b", "a::b::c", "a::sibling"][..]),
        ("parent", &["a::b", "a::b::c"][..]),
        ("own", &["a::b::c"][..]),
    ] {
        let scope = facts.scopes.iter().find(|s| s.module_name == name).unwrap();
        for (requester, segments) in [
            ("", vec![]),
            ("a", vec!["a"]),
            ("a::b", vec!["a", "b"]),
            ("a::b::c", vec!["a", "b", "c"]),
            ("a::sibling", vec!["a", "sibling"]),
            ("other", vec!["other"]),
        ] {
            let segments = segments.into_iter().map(str::to_string).collect::<Vec<_>>();
            assert_eq!(
                rust_declaration_visibility_reaches(&scope.visibility, true, &segments, &declaring),
                allowed.contains(&requester),
                "{name}: {requester}"
            );
            assert!(
                !rust_declaration_visibility_reaches(
                    &scope.visibility,
                    false,
                    &segments,
                    &declaring
                ),
                "restricted visibility cannot cross crate boundaries"
            );
        }
    }
}

#[test]
fn cargo_boundary_config_debug_selector_controls_rustflag_precedence() {
    use brokk_bifrost_rust::cargo_config::RustCargoConfigDocument;
    // Independently checked with Cargo's verbose rustc invocation: the
    // positive built-in selector replaces build.rustflags; its negation does not.
    for (selector, selected) in [("debug_assertions", true), ("not(debug_assertions)", false)] {
        let text = format!(
            "[build]\nrustflags=['--cfg','fallback']\n[target.'cfg({selector})']\nrustflags=['--cfg','selected_debug']\n"
        );
        let config = RustCargoConfiguration::from_files([(
            ".cargo/config.toml".into(),
            RustCargoConfigDocument::from_source_bytes(text.as_bytes()).unwrap(),
        )]);
        let atoms = config.cfg_atoms(Path::new(""));
        assert_eq!(
            atoms.contains("selected_debug"),
            selected,
            "{selector}: {atoms:?}"
        );
        assert_eq!(
            atoms.contains("fallback"),
            !selected,
            "{selector}: {atoms:?}"
        );
    }
}

#[test]
fn cargo_boundary_canonical_item_capsule_preserves_lexical_and_member_scope() {
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionIdentifierRole;
    use brokk_bifrost_rust::macro_matcher::{
        RustMacroItemContainer, capture_macro_input, lower_selected_macro_input,
        match_local_macro_invocation,
    };
    // The producer's canonical token snapshot crosses into the selected
    // consumer without the source transcriber. Rust's lexical/associated
    // namespace rule is the independent oracle for the same captured item.
    let source =
        "macro_rules! keep { ($item:item) => { $item }; } keep! { pub const Captured: u8 = 1; }";
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source, None).unwrap();
    let mut pending = vec![tree.root_node()];
    let mut invocation = None;
    while let Some(node) = pending.pop() {
        if node.kind() == "macro_invocation" {
            invocation = Some(node);
            break;
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    let invocation = invocation.unwrap();
    let arguments =
        brokk_bifrost_rust::declarations::rust_macro_invocation_arguments(invocation).unwrap();
    let input = capture_macro_input(arguments, source, &|| true).unwrap();
    let arm = match_local_macro_invocation(invocation, source)
        .unwrap()
        .unwrap();
    for (container, lexical_names) in [
        (RustMacroItemContainer::Lexical, vec!["Captured"]),
        (RustMacroItemContainer::Associated, vec![]),
    ] {
        let facts = lower_selected_macro_input(&input, &arm, container);
        let names = facts
            .identifiers
            .iter()
            .filter(|i| i.role == ResolutionIdentifierRole::Declaration)
            .map(|i| facts.name(i.name))
            .collect::<Vec<_>>();
        assert_eq!(names, lexical_names, "{container:?}");
    }
}

/// `#16761`: Cargo target identity is (kind, exact name). A selected root can
/// carry more than one explicit target, two targets can share a path, and an
/// inferred target is dropped only by the same exact name or lexical path.
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16761: two Cargo targets normalized to one unit key and failed initialization"
)]
fn cargo_target_identity_keeps_exact_names_and_shared_roots() {
    use brokk_bifrost_rust::selected_context::{
        RustCallerTargetKind, RustSelectedManifestMount, rust_crate_targets,
        rust_selected_workspace_profiles_from_paths,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    let targets = |manifest: &str, files: &[&str]| {
        let manifests = vec![
            RustSelectedManifestMount::from_source("p/Cargo.toml", manifest)
                .expect("fixture manifest"),
        ];
        let manifest_map = manifests
            .iter()
            .cloned()
            .map(|manifest| (manifest.relative_path.clone(), manifest))
            .collect::<BTreeMap<_, _>>();
        let paths = files
            .iter()
            .map(|path| (PathBuf::from(path), Oid::zero()))
            .collect::<Vec<_>>();
        let selected = rust_crate_targets(paths, manifests, &RustCargoConfiguration::default())
            .expect("enumerate Cargo targets");
        let targets = selected
            .iter()
            .map(|target| {
                (
                    target.kind,
                    target.target_name.clone(),
                    target.name.clone(),
                    target.root_path.to_string_lossy().replace('\\', "/"),
                    target.inventory_complete,
                )
            })
            .collect::<BTreeSet<_>>();
        let sources = files.iter().map(PathBuf::from).collect::<BTreeSet<_>>();
        let inventory = rust_selected_workspace_profiles_from_paths(&sources, &manifest_map)
            .expect("enumerate Cargo profiles");
        (targets, inventory)
    };
    let package = |name: &str, targets: &str| {
        format!("[package]\nname=\"{name}\"\nversion=\"0.1.0\"\nedition=\"2021\"\n{targets}")
    };

    // The issue's raw-path mismatch: the explicit path normalizes onto
    // `tools/foo_bar.rs`, so its declared name `alternate` must survive, while
    // the auto `src/bin/foo-bar.rs` is a second target on a different root.
    let (found, inventory) = targets(
        &package(
            "issue16761",
            "[[bin]]\nname=\"alternate\"\npath=\"src/../tools/foo_bar.rs\"\n",
        ),
        &["p/tools/foo_bar.rs", "p/src/bin/foo-bar.rs"],
    );
    assert_eq!(
        found,
        BTreeSet::from([
            (
                RustCallerTargetKind::Binary,
                "alternate".to_owned(),
                "alternate".to_owned(),
                "p/tools/foo_bar.rs".to_owned(),
                true,
            ),
            (
                RustCallerTargetKind::Binary,
                "foo-bar".to_owned(),
                "foo_bar".to_owned(),
                "p/src/bin/foo-bar.rs".to_owned(),
                true,
            ),
        ]),
        "{inventory:?}"
    );

    // Two auto bins Cargo accepts under one crate name.
    let (found, _) = targets(
        &package("auto-bins", ""),
        &["p/src/bin/foo-bar.rs", "p/src/bin/foo_bar.rs"],
    );
    assert_eq!(
        found,
        BTreeSet::from([
            (
                RustCallerTargetKind::Binary,
                "foo-bar".to_owned(),
                "foo_bar".to_owned(),
                "p/src/bin/foo-bar.rs".to_owned(),
                true,
            ),
            (
                RustCallerTargetKind::Binary,
                "foo_bar".to_owned(),
                "foo_bar".to_owned(),
                "p/src/bin/foo_bar.rs".to_owned(),
                true,
            ),
        ])
    );

    // The `src/main.rs` bin keeps the package name exactly, dashes included,
    // next to an auto `src/bin/foo_bar.rs`.
    let (found, _) = targets(
        &package("foo-bar", ""),
        &["p/src/main.rs", "p/src/bin/foo_bar.rs"],
    );
    assert_eq!(
        found,
        BTreeSet::from([
            (
                RustCallerTargetKind::Binary,
                "foo-bar".to_owned(),
                "foo_bar".to_owned(),
                "p/src/main.rs".to_owned(),
                true,
            ),
            (
                RustCallerTargetKind::Binary,
                "foo_bar".to_owned(),
                "foo_bar".to_owned(),
                "p/src/bin/foo_bar.rs".to_owned(),
                true,
            ),
        ])
    );

    // An explicit target drops the inferred target with the same exact name.
    let (found, _) = targets(
        &package(
            "name-suppressed",
            "[[bin]]\nname=\"foo-bar\"\npath=\"tools/x.rs\"\n",
        ),
        &["p/tools/x.rs", "p/src/bin/foo-bar.rs"],
    );
    assert_eq!(
        found,
        BTreeSet::from([(
            RustCallerTargetKind::Binary,
            "foo-bar".to_owned(),
            "foo_bar".to_owned(),
            "p/tools/x.rs".to_owned(),
            true,
        )])
    );

    // A `./` explicit path drops the same lexical-file inferred target.
    let (found, _) = targets(
        &package(
            "dot-suppressed",
            "[[bin]]\nname=\"alt\"\npath=\"./src/bin/foo-bar.rs\"\n",
        ),
        &["p/src/bin/foo-bar.rs"],
    );
    assert_eq!(
        found,
        BTreeSet::from([(
            RustCallerTargetKind::Binary,
            "alt".to_owned(),
            "alt".to_owned(),
            "p/src/bin/foo-bar.rs".to_owned(),
            true,
        )])
    );

    // Cargo keeps `..` unresolved, so this explicit target does not suppress
    // the inferred target on the same lexical file: two targets, one root.
    let (found, _) = targets(
        &package(
            "dotdot-two",
            "[[bin]]\nname=\"alt\"\npath=\"src/bin/../bin/foo-bar.rs\"\n",
        ),
        &["p/src/bin/foo-bar.rs"],
    );
    assert_eq!(
        found,
        BTreeSet::from([
            (
                RustCallerTargetKind::Binary,
                "alt".to_owned(),
                "alt".to_owned(),
                "p/src/bin/foo-bar.rs".to_owned(),
                true,
            ),
            (
                RustCallerTargetKind::Binary,
                "foo-bar".to_owned(),
                "foo_bar".to_owned(),
                "p/src/bin/foo-bar.rs".to_owned(),
                true,
            ),
        ])
    );

    // Two explicit targets may share one path.
    let (found, _) = targets(
        &package(
            "shared-path",
            "[[bin]]\nname=\"a\"\npath=\"tools/x.rs\"\n[[bin]]\nname=\"b\"\npath=\"tools/x.rs\"\n",
        ),
        &["p/tools/x.rs"],
    );
    assert_eq!(
        found,
        BTreeSet::from([
            (
                RustCallerTargetKind::Binary,
                "a".to_owned(),
                "a".to_owned(),
                "p/tools/x.rs".to_owned(),
                true,
            ),
            (
                RustCallerTargetKind::Binary,
                "b".to_owned(),
                "b".to_owned(),
                "p/tools/x.rs".to_owned(),
                true,
            ),
        ])
    );

    // A named bin whose name differs from the package name does not claim
    // `src/main.rs`; Cargo builds only its `src/bin` path.
    let (found, _) = targets(
        &package("foo_bar", "autobins = false\n[[bin]]\nname=\"foo-bar\"\n"),
        &["p/src/main.rs", "p/src/bin/foo-bar.rs"],
    );
    assert_eq!(
        found,
        BTreeSet::from([(
            RustCallerTargetKind::Binary,
            "foo-bar".to_owned(),
            "foo_bar".to_owned(),
            "p/src/bin/foo-bar.rs".to_owned(),
            true,
        )])
    );

    // Cargo rejects duplicate exact names, but both roots still analyze under
    // distinct keys and the inventory reports the manifest incomplete.
    let (found, inventory) = targets(
        &package(
            "duplicate-explicit",
            "[[bin]]\nname=\"same\"\npath=\"tools/x.rs\"\n[[bin]]\nname=\"same\"\npath=\"tools/y.rs\"\n",
        ),
        &["p/tools/x.rs", "p/tools/y.rs"],
    );
    assert_eq!(
        found,
        BTreeSet::from([
            (
                RustCallerTargetKind::Binary,
                "same".to_owned(),
                "same".to_owned(),
                "p/tools/x.rs".to_owned(),
                false,
            ),
            (
                RustCallerTargetKind::Binary,
                "same".to_owned(),
                "same".to_owned(),
                "p/tools/y.rs".to_owned(),
                false,
            ),
        ])
    );
    assert!(
        inventory
            .incomplete_reasons
            .iter()
            .any(|reason| reason.contains("duplicate bin target name `same`")),
        "{inventory:?}"
    );

    let (found, inventory) = targets(
        &package("duplicate-inferred", ""),
        &["p/src/bin/foo.rs", "p/src/bin/foo/main.rs"],
    );
    assert_eq!(
        found,
        BTreeSet::from([
            (
                RustCallerTargetKind::Binary,
                "foo".to_owned(),
                "foo".to_owned(),
                "p/src/bin/foo.rs".to_owned(),
                false,
            ),
            (
                RustCallerTargetKind::Binary,
                "foo".to_owned(),
                "foo".to_owned(),
                "p/src/bin/foo/main.rs".to_owned(),
                false,
            ),
        ])
    );
    assert!(
        inventory
            .incomplete_reasons
            .iter()
            .any(|reason| reason.contains("duplicate bin target name `foo`")),
        "{inventory:?}"
    );
}
