//! The Rust usage-query tests that need a live analyzer.
//!
//! `RustUsageQueries` lives in [`brokk_bifrost_rust::usage_queries`]; every one
//! of these tests builds a real `RustAnalyzer` so that analysis writes the fact
//! rows the queries read, which `brokk-bifrost-rust` cannot do because it may
//! not name an analyzer.

#[cfg(test)]
mod tests {

    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

    use crate::analyzer::rust::RustAnalyzer;

    use brokk_bifrost_rust::declarations::rust_package_name_with;

    use crate::analyzer::rust::test_support::analyzed_file;

    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

    use brokk_bifrost_core::analyzer::query_token::QueryScope;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_core::analyzer::model::ProjectFile;

    use brokk_bifrost_core::analyzer::project::TestProject;

    use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};
    use brokk_bifrost_core::analyzer::rust_facts::{RUST_OCCURRENCE_CODE, RustCfgCondition};
    use brokk_bifrost_core::hash::HashSet;
    use brokk_bifrost_rust::declaration_rows::RustUsageQueries;
    use brokk_bifrost_rust::graph_support::{RustCargoRouteError, RustFactSource};
    use brokk_bifrost_rust::imports::rust_module_extents;
    use brokk_bifrost_rust::rust_paths::compose_module;
    use brokk_bifrost_rust::rust_paths::{Domain, ModuleKey, RustSymbolNamespace};
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::Arc;
    fn included_declaration_fixture() -> (BuiltInlineTestProject, RustAnalyzer, ProjectFile) {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"placed_keys\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "include!(\"generated.rs\");\n")
            .file(
                "src/generated.rs",
                "pub struct Target; pub type Alias = Target;\n",
            )
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let file = fixture.file("src/generated.rs");
        (fixture, analyzer, file)
    }

    #[test]
    #[hardwon("#14928: mounted declarations missed the physical source-properties keys")]
    fn mounted_rust_declarations_have_source_properties() {
        let (_fixture, analyzer, file) = included_declaration_fixture();
        let facts = RustUsageQueries::new(&analyzer)
            .declaration_facts_of(&file)
            .expect("included declarations have canonical source properties");
        assert!(
            facts
                .identities
                .iter()
                .any(|(unit, _)| unit.fq_name() == "placed_keys.Target")
        );
    }

    #[test]
    #[hardwon("#14928: the Rust alias inventory rejected a placed CodeUnit")]
    fn mounted_rust_type_alias_keeps_alias_classification() {
        let (_fixture, analyzer, file) = included_declaration_fixture();
        let alias = analyzer
            .declarations(&file)
            .into_iter()
            .find(|unit| unit.fq_name() == "placed_keys.Alias")
            .expect("mounted alias");
        assert!(analyzer.is_type_alias(&alias), "{alias:?}");
    }

    #[test]
    #[hardwon(
        "#14928: named and bulk Rust declarations returned physical rather than mounted units"
    )]
    fn rust_named_declarations_share_file_placement() {
        let (_fixture, analyzer, file) = included_declaration_fixture();
        let target = analyzer
            .declarations(&file)
            .into_iter()
            .find(|unit| unit.fq_name() == "placed_keys.Target")
            .expect("mounted type");
        assert_eq!(
            analyzer.declarations_named(&file, "Target").as_slice(),
            std::slice::from_ref(&target)
        );
        assert!(analyzer.declares(&file, &target));
        assert!(
            analyzer.declarations_of_files(std::slice::from_ref(&file))[&file].contains(&target)
        );
    }

    /// Two files with modules, imports, a re-export, and a name that occurs in
    /// one file's code and another file's comment only.
    fn analyzer_with_fixture() -> (tempfile::TempDir, RustAnalyzer, ProjectFile, ProjectFile) {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical root");
        let lib = ProjectFile::new(root.clone(), "src/lib.rs");
        lib.write(
            "pub mod worker;\n\
             pub use worker::Job as Task;\n\
             use std::fmt::Debug;\n\
             pub fn root() {}\n\
             mod inner {\n    \
                 pub fn nested() {}\n\
             }\n",
        )
        .expect("write lib.rs");
        let worker = ProjectFile::new(root.clone(), "src/worker.rs");
        worker
            .write(
                "use crate::root;\n\
                 // mentions nested only in prose\n\
                 pub struct Job;\n\
                 pub fn run() { root(); }\n",
            )
            .expect("write worker.rs");
        // A file whose package name is non-empty, so the composition of a
        // stored file-root-relative module name with the live path is actually
        // exercised rather than trivially the identity.
        ProjectFile::new(root.clone(), "src/deep/leaf.rs")
            .write("pub mod twig {\n    pub fn tip() {}\n}\n")
            .expect("write leaf.rs");
        let analyzer = RustAnalyzer::from_project(TestProject::new(root, Language::Rust));
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        // Force the analysis pass that persists the fact rows.
        let _ = analyzer.get_analyzed_files();
        (temp, analyzer, lib, worker)
    }

    fn repeated_embedded_fixture() -> (BuiltInlineTestProject, RustAnalyzer, ProjectFile) {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"declaration_properties\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file(
                "src/lib.rs",
                "wrap! {\n\
                 #[cfg(feature = \"one\")]\n\
                 pub fn repeated() {}\n\
                 #[cfg(not(feature = \"one\"))]\n\
                 pub fn repeated() {}\n\
             }\n",
            )
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        assert_eq!(analyzer.get_analyzed_files().len(), 1);
        let file = fixture.file("src/lib.rs");
        (fixture, analyzer, file)
    }

    fn hierarchy_mount_fixture() -> (
        BuiltInlineTestProject,
        RustAnalyzer,
        ProjectFile,
        ProjectFile,
    ) {
        let source = r#"
use crate::shared::Helper;

pub trait Runnable {
    fn run(&self);
}

pub struct Worker(Helper);

impl Runnable for Worker {
    fn run(&self) {}
}

pub mod nested {
    pub struct Nested;
}
"#;
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"hierarchy_sources\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", "pub mod one;\npub mod two;\npub mod shared;\n")
            .file("src/one.rs", source)
            .file("src/two.rs", source)
            .file("src/shared.rs", "pub struct Helper;\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        assert_eq!(analyzer.get_analyzed_files().len(), 4);
        let first = fixture.file("src/one.rs");
        let second = fixture.file("src/two.rs");
        (fixture, analyzer, first, second)
    }

    #[test]
    fn hierarchy_source_facts_separate_same_content_mounts_and_cache_entries() {
        let (_fixture, analyzer, first, second) = hierarchy_mount_fixture();
        let first_facts =
            RustFactSource::canonical_rust_hierarchy_source_facts(&analyzer, &first, &|| true)
                .expect("first hierarchy source publication");
        let first_again =
            RustFactSource::canonical_rust_hierarchy_source_facts(&analyzer, &first, &|| true)
                .expect("cached first hierarchy source publication");
        let second_facts =
            RustFactSource::canonical_rust_hierarchy_source_facts(&analyzer, &second, &|| true)
                .expect("second hierarchy source publication");

        assert!(Arc::ptr_eq(&first_facts, &first_again));
        assert!(!Arc::ptr_eq(&first_facts, &second_facts));
        assert_eq!(first_facts.items, second_facts.items);
        assert_eq!(first_facts.types, second_facts.types);
        assert_eq!(first_facts.declarations, second_facts.declarations);
        assert_eq!(first_facts.module_names, second_facts.module_names);
        assert_eq!(first_facts.imports, second_facts.imports);
        assert_ne!(
            first_facts.declaration_units,
            second_facts.declaration_units
        );
        assert!(
            first_facts
                .declaration_units
                .iter()
                .all(|(_, unit)| unit.source() == &first)
        );
        assert!(
            second_facts
                .declaration_units
                .iter()
                .all(|(_, unit)| unit.source() == &second)
        );
    }

    #[test]
    fn cancelled_hierarchy_source_reads_do_not_cache_partial_or_failed_results() {
        let (_fixture, analyzer, file, _second) = hierarchy_mount_fixture();
        let checks = std::cell::Cell::new(0usize);
        let cancelled =
            RustFactSource::canonical_rust_hierarchy_source_facts(&analyzer, &file, &|| {
                let next = checks.get() + 1;
                checks.set(next);
                next < 2
            });
        assert_eq!(cancelled.unwrap_err(), RustCargoRouteError::Cancelled);

        let complete =
            RustFactSource::canonical_rust_hierarchy_source_facts(&analyzer, &file, &|| true)
                .expect("uncancelled hierarchy source read retries");
        let hot_cancelled =
            RustFactSource::canonical_rust_hierarchy_source_facts(&analyzer, &file, &|| false);
        assert_eq!(hot_cancelled.unwrap_err(), RustCargoRouteError::Cancelled);
        let complete_again =
            RustFactSource::canonical_rust_hierarchy_source_facts(&analyzer, &file, &|| true)
                .expect("cached hierarchy source read remains available after cancellation");
        assert!(Arc::ptr_eq(&complete, &complete_again));
    }

    #[test]
    fn repeated_embedded_declarations_retain_cfg_alternatives() {
        let (_fixture, analyzer, file) = repeated_embedded_fixture();
        let properties = analyzer
            .declaration_source_properties(&file, &|| true)
            .expect("canonical declaration properties");
        let (key, repeated_properties) = properties
            .iter()
            .find(|(unit, _)| unit.as_unit().identifier() == "repeated")
            .expect("repeated embedded CodeUnit");
        let unit = key.as_unit();
        assert_eq!(repeated_properties.len(), 2);
        assert_ne!(
            repeated_properties[0].declaration,
            repeated_properties[1].declaration
        );
        assert!(repeated_properties.iter().all(|property| {
            matches!(
                &property.cfg_condition,
                RustCfgCondition::Atom(atom) if atom == "feature = \"one\""
            ) || matches!(
                &property.cfg_condition,
                RustCfgCondition::NotAtom(atom) if atom == "feature = \"one\""
            )
        }));

        let declaration_facts = RustUsageQueries::new(&analyzer)
            .declaration_facts_of(&file)
            .expect("derived declaration facts");
        let (identity, cfg_conditions) = declaration_facts
            .cfg_conditions
            .iter()
            .find(|(identity, _)| {
                identity.name == "repeated" && identity.namespace == RustSymbolNamespace::Value
            })
            .expect("repeated declaration cfg alternatives");
        assert_eq!(cfg_conditions.len(), 2);
        assert!(cfg_conditions.contains(&RustCfgCondition::Atom("feature = \"one\"".into())));
        assert!(cfg_conditions.contains(&RustCfgCondition::NotAtom("feature = \"one\"".into())));

        let (domain_identity, domains) = declaration_facts
            .domains
            .iter()
            .find(|(candidate, _)| candidate == identity)
            .expect("repeated declaration domains");
        assert_eq!(domain_identity, identity);
        assert_eq!(domains, &vec![Domain::Public, Domain::Public]);
        assert_eq!(unit.identifier(), "repeated");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "bd33e1b59a9f: absent live Rust facts must stay unavailable and retry after publication"
    )]
    fn missing_live_fact_publication_is_unavailable_and_retryable_without_empty_cache() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"facts_retry\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file(
                "src/lib.rs",
                "pub mod worker;\nuse worker::run;\npub fn root() { run(); }\n",
            )
            .file("src/worker.rs", "pub fn run() {}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        assert_eq!(analyzer.get_analyzed_files().len(), 2);
        let file = fixture.file("src/lib.rs");
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .delete_rust_facts_for_test("rust");

        let queries = RustUsageQueries::new(&analyzer);
        let scope = AnalyzerQueryScope::new(&analyzer);
        assert_eq!(
            queries.facts_of(&file).unwrap_err(),
            RustCargoRouteError::Unavailable
        );
        assert!(
            scope.store_error().is_some(),
            "missing root publication must record its store diagnostic"
        );
        assert_eq!(
            queries.import_bindings_of(&file).unwrap_err(),
            RustCargoRouteError::Unavailable,
            "a failed facts read must not be cached as empty bindings"
        );
        assert_eq!(queries.import_binding_computations(), 0);

        analyzer.warm_usage_facts();
        let facts = queries
            .facts_of(&file)
            .expect("repaired Rust fact publication")
            .expect("the live file now has a fact publication");
        assert!(
            facts
                .modules
                .first()
                .is_some_and(|module| module.module_name.is_empty() && module.is_inline),
            "repaired publication must include the root module witness: {:?}",
            facts.modules
        );
        let bindings = queries
            .import_bindings_of(&file)
            .expect("repaired Rust import facts");
        assert_eq!(
            bindings.len(),
            1,
            "retry must decode the real import row rather than cached empty facts"
        );
        assert_eq!(queries.import_binding_computations(), 1);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "bd33e1b59a9f: inverse identifier SQL errors must not become empty candidate sets"
    )]
    fn inverse_identifier_sql_failure_is_unavailable_not_empty_success() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"inverse_failure\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", "pub mod worker;\npub use worker::run;\n")
            .file("src/worker.rs", "pub fn run() {}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        assert_eq!(analyzer.get_analyzed_files().len(), 2);
        let lib = fixture.file("src/lib.rs");
        let queries = RustUsageQueries::new(&analyzer);
        let scope = AnalyzerQueryScope::new(&analyzer);

        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .with_unreadable_rust_identifier_occurrences_for_test(|| {
            assert_eq!(
                queries
                    .files_mentioning("worker", RUST_OCCURRENCE_CODE)
                    .unwrap_err(),
                RustCargoRouteError::Unavailable,
                "inverse SQL failure must not become an empty candidate set"
            );
            assert_eq!(
                queries
                    .files_importing_module_component("worker")
                    .unwrap_err(),
                RustCargoRouteError::Unavailable,
                "module-candidate SQL failure must not become an empty candidate set"
            );
        });
        assert!(scope.store_error().is_some());
        assert_eq!(
            queries
                .files_mentioning("worker", RUST_OCCURRENCE_CODE)
                .expect("restored inverse identifier index"),
            vec![lib.clone()],
            "the failed inverse read must not publish an empty result cache"
        );
        assert_eq!(
            queries
                .files_importing_module_component("worker")
                .expect("restored inverse module-component index"),
            vec![lib],
            "the failed module-candidate read must not publish an empty result cache"
        );
    }

    /// The store rows must reproduce the projection the v1 index built from a
    /// live syntax tree. If this drifts, `module_at_byte` silently changes
    /// answers, which is the migration's whole risk.
    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    #[hardwon(
        "#549: The test pins the store-backed module extent projection that the Rust usage-v2 correction restored."
    )]
    fn module_extents_from_the_store_match_the_syntax_tree_projection() {
        let (_temp, analyzer, lib, _worker) = analyzer_with_fixture();
        let scope = AnalyzerQueryScope::new(&analyzer);
        let prepared = analyzer
            .prepared_syntax(scope.token(), &lib)
            .expect("prepared syntax");
        let expected: Vec<_> = rust_module_extents(
            prepared.tree().root_node(),
            prepared.source(),
            &rust_package_name_with(
                &brokk_bifrost_rust::crate_naming::RustCrateNamingCaches::new(
                    &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                ),
                &lib,
            ),
        )
        .into_iter()
        .map(|(module, start, end)| {
            (
                ModuleKey::new_with(
                    &brokk_bifrost_rust::crate_naming::RustCrateNamingCaches::new(
                        &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                    ),
                    &lib,
                    &module,
                ),
                start,
                end,
            )
        })
        .collect();

        let actual = RustUsageQueries::new(&analyzer)
            .module_extents_of(&lib)
            .expect("published Rust facts for lib.rs");

        assert_eq!(actual.len(), expected.len(), "actual {actual:?}");
        for entry in &expected {
            assert!(actual.contains(entry), "{entry:?} missing from {actual:?}");
        }
    }

    /// The same equivalence for a file whose package name is non-empty: the
    /// stored names are relative to the file root, so getting the composition
    /// wrong here produces a module key that resolves to the wrong crate path.
    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    #[hardwon(
        "#549: The test protects correct live package composition when persisted extents use relative names."
    )]
    fn module_extents_compose_the_live_package_into_the_stored_relative_names() {
        let (_temp, analyzer, _lib, _worker) = analyzer_with_fixture();
        let leaf = analyzed_file(&analyzer, "leaf.rs");
        let package = rust_package_name_with(
            &brokk_bifrost_rust::crate_naming::RustCrateNamingCaches::new(
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
            ),
            &leaf,
        );
        assert!(!package.is_empty(), "fixture must have a nested package");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let prepared = analyzer
            .prepared_syntax(scope.token(), &leaf)
            .expect("prepared syntax");
        let expected: Vec<_> =
            rust_module_extents(prepared.tree().root_node(), prepared.source(), &package)
                .into_iter()
                .map(|(module, start, end)| {
                    (
                ModuleKey::new_with(
                    &brokk_bifrost_rust::crate_naming::RustCrateNamingCaches::new(
                        &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                    ),
                    &leaf,
                    &module,
                ),
                start,
                end,
            )
                })
                .collect();

        let actual = RustUsageQueries::new(&analyzer)
            .module_extents_of(&leaf)
            .expect("published Rust facts for leaf.rs");

        assert_eq!(actual.len(), expected.len(), "actual {actual:?}");
        for entry in &expected {
            assert!(actual.contains(entry), "{entry:?} missing from {actual:?}");
        }
    }

    /// The inverted lookups are the candidate half of the design. They must
    /// find the files that mention a name, filter by context so a prose
    /// mention is not offered to a reference search, and stay one indexed
    /// lookup rather than a workspace walk.
    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    #[hardwon(
        "#549: It prevents inverse queries from admitting candidate files outside the current live context."
    )]
    fn inverted_lookups_return_live_candidate_files_filtered_by_context() {
        let (_temp, analyzer, lib, worker) = analyzer_with_fixture();
        let queries = RustUsageQueries::new(&analyzer);

        assert_eq!(
            queries
                .files_mentioning("nested", RUST_OCCURRENCE_CODE)
                .expect("Rust occurrence index for code mentions"),
            vec![lib.clone()],
            "the prose mention in worker.rs must not answer a code search"
        );
        let prose = queries
            .files_mentioning("nested", u32::MAX)
            .expect("Rust occurrence index for prose mentions");
        assert!(
            prose.contains(&worker),
            "the prose mention is still recorded: {prose:?}"
        );

        assert_eq!(
            queries
                .files_importing_module_path("crate")
                .expect("Rust import-path index for crate"),
            vec![worker.clone()]
        );
        assert_eq!(
            queries
                .files_importing_module_path("worker")
                .expect("Rust import-path index for worker"),
            vec![lib.clone()]
        );
        assert_eq!(
            queries
                .files_importing_module_component("worker")
                .expect("Rust import-component index for worker"),
            vec![lib],
            "the module component is the written path for a named import"
        );
        assert_eq!(
            queries
                .files_importing_module_component("root")
                .expect("Rust import-component index for root"),
            vec![worker],
            "a namespace import records the module as its imported name"
        );
    }

    /// An inverted hit is a candidate, never an answer. The store's short-name
    /// index offers every file declaring the identifier, including one whose
    /// only declaration of that name is a method -- an associated item, not a
    /// module-scope identity, so v1 never gave it a `declaration_domains` key.
    /// Returning the candidate unverified would invent an identity in a module
    /// that does not declare the name.
    #[test]
    #[hardwon(
        "#3080: This pins rejection of a candidate file that lacks the module identity required by the Rust import correction."
    )]
    fn a_candidate_file_without_a_module_scope_identity_is_rejected() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical root");
        ProjectFile::new(root.clone(), "Cargo.toml")
            .write(
                "[package]\nname = \"usage_queries_fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .expect("write Cargo.toml");
        let owner = ProjectFile::new(root.clone(), "src/lib.rs");
        owner
            .write("pub mod holder;\npub fn compute() {}\n")
            .expect("write lib.rs");
        let holder = ProjectFile::new(root.clone(), "src/holder.rs");
        holder
            .write("pub struct Holder;\nimpl Holder {\n    pub fn compute(&self) {}\n}\n")
            .expect("write holder.rs");
        let analyzer = RustAnalyzer::from_project(TestProject::new(root, Language::Rust));
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let _ = analyzer.get_analyzed_files();
        let queries = RustUsageQueries::new(&analyzer);

        assert!(
            analyzer
                .lookup_candidates_by_identifier("compute")
                .iter()
                .any(|candidate| candidate.source() == &holder),
            "the method must be offered as a candidate, or the test proves nothing"
        );
        let named = queries
            .identities_named("compute")
            .expect("uncancelled fixture identity lookup");
        assert_eq!(named.len(), 1, "identities were {named:?}");
        assert_eq!(named[0].0.file, owner);
        assert!(
            queries
                .identities_in_file_named(&holder, "compute")
                .expect("uncancelled fixture identity lookup")
                .is_empty(),
            "an associated function declares no module-scope identity"
        );
        let holder_identities = queries
            .identities_in_file_named(&holder, "Holder")
            .expect("uncancelled fixture identity lookup");
        assert_eq!(
            holder_identities
                .iter()
                .map(|(identity, _)| identity.namespace)
                .collect::<HashSet<_>>(),
            HashSet::from_iter([RustSymbolNamespace::Type, RustSymbolNamespace::Value]),
            "the module-scope unit struct still declares a type and its \
             value-namespace constructor: {holder_identities:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "bd33e1b59a9f: Rust usage query swallowed a failed live-fact read as an absent path"
    )]
    fn facts_of_returns_none_for_absent_live_path() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"facts\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", "pub fn present() {}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        let _ = analyzer.get_analyzed_files();
        let queries = RustUsageQueries::new(&analyzer);

        assert_eq!(
            queries
                .facts_of(&fixture.file("src/missing.rs"))
                .expect("an absent live path is not a store failure"),
            None
        );
    }

    #[test]
    fn unavailable_hierarchy_source_publication_retries_after_warm() {
        let (_fixture, analyzer, file, _second) = hierarchy_mount_fixture();
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .delete_rust_facts_for_test("rust");

        assert_eq!(
            RustFactSource::canonical_rust_hierarchy_source_facts(&analyzer, &file, &|| true)
                .unwrap_err(),
            RustCargoRouteError::Unavailable
        );

        analyzer.warm_usage_facts();
        let repaired =
            RustFactSource::canonical_rust_hierarchy_source_facts(&analyzer, &file, &|| true)
                .expect("warmed hierarchy source publication");
        assert!(!repaired.declarations.is_empty());
        assert!(!repaired.declaration_units.is_empty());
    }

    #[test]
    fn hierarchy_source_links_preserve_repeated_embedded_declarations() {
        let (_fixture, analyzer, file) = repeated_embedded_fixture();
        let facts =
            RustFactSource::canonical_rust_hierarchy_source_facts(&analyzer, &file, &|| true)
                .expect("canonical hierarchy source links");
        let links: Vec<_> = facts
            .declaration_units
            .iter()
            .filter(|(_, unit)| unit.identifier() == "repeated")
            .collect();
        assert_eq!(links.len(), 2, "all creation-time alternatives: {links:?}");
        assert_ne!(links[0].0, links[1].0);
        assert_eq!(links[0].1, links[1].1);
        assert_ne!(
            facts.declarations[links[0].0.index()].occurrence,
            facts.declarations[links[1].0.index()].occurrence
        );
    }

    #[test]
    fn cancelled_declaration_property_read_is_not_cached() {
        let (_fixture, analyzer, file) = repeated_embedded_fixture();
        let checks = std::cell::Cell::new(0usize);
        let cancelled = analyzer.declaration_source_properties(&file, &|| {
            let next = checks.get() + 1;
            checks.set(next);
            next < 2
        });
        assert_eq!(cancelled.unwrap_err(), RustCargoRouteError::Cancelled);

        let properties = analyzer
            .declaration_source_properties(&file, &|| true)
            .expect("uncancelled read retries after cancellation");
        let repeated = properties
            .iter()
            .find(|(unit, _)| unit.as_unit().identifier() == "repeated")
            .expect("retried repeated declaration properties");
        assert_eq!(repeated.1.len(), 2);
    }

    #[test]
    fn missing_declaration_property_publication_catches_up_before_read() {
        let (_fixture, analyzer, file) = repeated_embedded_fixture();
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .delete_rust_facts_for_test("rust");
        assert_eq!(
            analyzer
                .rust_files_without_facts_among(std::slice::from_ref(&file))
                .unwrap(),
            vec![file.clone()]
        );

        analyzer.warm_usage_facts();
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);

        let queries = RustUsageQueries::new(&analyzer);
        let declaration_facts = queries
            .declaration_facts_of(&file)
            .expect("declaration properties catch up the missing publication");
        let (_, cfg_conditions) = declaration_facts
            .cfg_conditions
            .iter()
            .find(|(identity, _)| {
                identity.name == "repeated" && identity.namespace == RustSymbolNamespace::Value
            })
            .expect("repeated declaration facts after retry");
        assert_eq!(cfg_conditions.len(), 2);
        assert!(
            analyzer
                .rust_files_without_facts_among(std::slice::from_ref(&file))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn module_at_byte_picks_the_narrowest_enclosing_module() {
        let (_temp, analyzer, lib, _worker) = analyzer_with_fixture();
        let queries = RustUsageQueries::new(&analyzer);
        let source = String::from_utf8(
            brokk_bifrost_core::contained_read::read(lib.root(), lib.rel_path()).unwrap(),
        )
        .unwrap();
        let nested = source.find("nested").expect("nested function present");
        let root_fn = source.find("pub fn root").expect("root function present");

        assert_eq!(
            queries
                .module_at_byte(&lib, nested)
                .expect("published Rust facts for nested function"),
            Some(ModuleKey::new_with(
                &brokk_bifrost_rust::crate_naming::RustCrateNamingCaches::new(
                    &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing()
                ),
                &lib,
                &compose_module(
                    &rust_package_name_with(
                        &brokk_bifrost_rust::crate_naming::RustCrateNamingCaches::new(
                            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(
                            )
                        ),
                        &lib
                    ),
                    "inner"
                )
            ))
        );
        assert_eq!(
            queries
                .module_at_byte(&lib, root_fn)
                .expect("published Rust facts for root function"),
            Some(ModuleKey::new_with(
                &brokk_bifrost_rust::crate_naming::RustCrateNamingCaches::new(
                    &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing()
                ),
                &lib,
                &rust_package_name_with(
                    &brokk_bifrost_rust::crate_naming::RustCrateNamingCaches::new(
                        &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing()
                    ),
                    &lib
                )
            ))
        );
    }

    #[test]
    fn re_exports_come_from_the_rows() {
        let (_temp, analyzer, lib, _worker) = analyzer_with_fixture();
        let queries = RustUsageQueries::new(&analyzer);

        let exports = queries
            .re_exports_of(&lib)
            .expect("published Rust facts for lib.rs");
        assert_eq!(exports.len(), 1, "exports were {exports:?}");
        assert_eq!(exports[0].exported_name.as_deref(), Some("Task"));
        assert_eq!(exports[0].source_path, "worker");
        assert_eq!(exports[0].imported_name.as_deref(), Some("Job"));
        assert!(
            queries
                .re_exports_of(&analyzed_file(&analyzer, "worker.rs"))
                .expect("published Rust facts for worker.rs")
                .is_empty(),
            "a private `use` is not a re-export"
        );
    }

    #[test]
    fn repeated_import_binding_reads_decode_one_file_once() {
        let (_temp, analyzer, lib, _worker) = analyzer_with_fixture();
        let queries = RustUsageQueries::new(&analyzer);

        let first = queries
            .import_bindings_of(&lib)
            .expect("published Rust facts for first import read");
        let second = queries
            .import_bindings_of(&lib)
            .expect("published Rust facts for second import read");

        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(queries.import_binding_computations(), 1);
    }

    #[test]
    #[hardwon("#10202: cfg_if item attributes lacked a retained source guard boundary check")]
    fn cfg_if_item_guards_survive_persisted_source_facts() {
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::persistent_store_context_without_automatic_gc;
        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
        use brokk_bifrost_core::analyzer::rust_facts::decode_rust_cfg_condition;
        use brokk_bifrost_rust::cargo_config::{RustCargoConfigDocument, RustCargoConfiguration};
        use brokk_bifrost_rust::cfg::crate_activation;
        use brokk_bifrost_rust::selected_context::RustSelectedActivation::{Active, Inactive};
        use std::collections::HashMap;
        use std::path::{Path, PathBuf};

        let temp = tempfile::tempdir().expect("fixture project");
        let root = temp.path().canonicalize().expect("absolute fixture root");
        ProjectFile::new(root.clone(), "Cargo.toml")
            .write("[package]\nname = \"cfg-if-guard-boundary\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\ncfg-if = \"1\"\n[features]\ndefault = []\nx = []\n")
            .expect("Cargo manifest");
        let cargo_config = "[build]\ntarget = \"x86_64-unknown-linux-gnu\"\n";
        ProjectFile::new(root.clone(), ".cargo/config.toml")
            .write(cargo_config)
            .expect("explicit Linux target");
        let source = "mod unrelated;\npub fn target() {}\ncfg_if::cfg_if! {\n    if #[cfg(unix)] {\n        #[cfg(feature = \"x\")]\n        pub fn only_x() { target(); }\n        #[cfg(unix)]\n        pub fn enabled_attr() { target(); }\n        pub fn control() { target(); }\n    }\n}\n";
        let file = ProjectFile::new(root.clone(), "src/lib.rs");
        file.write(source).expect("Rust source");
        let unrelated = ProjectFile::new(root.clone(), "src/unrelated.rs");
        unrelated
            .write("pub fn only_x() {}\n")
            .expect("unrelated Rust source");
        let project = Arc::new(TestProject::new(root, Language::Rust));

        let context = persistent_store_context_without_automatic_gc(project.as_ref())
            .expect("persistent analyzer store");
        let analyzer = RustAnalyzer::new_with_config_store_context(
            project.clone(),
            AnalyzerConfig::default(),
            context,
            None,
        )
        .expect("Rust analyzer");
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        assert_eq!(analyzer.get_analyzed_files().len(), 2);
        assert!(
            analyzer
                .declarations(&file)
                .iter()
                .any(|unit| unit.identifier() == "control")
        );
        assert!(
            analyzer
                .declarations(&unrelated)
                .iter()
                .any(|unit| unit.identifier() == "only_x")
        );
        drop(analyzer);

        let context = persistent_store_context_without_automatic_gc(project.as_ref())
            .expect("reopened persistent analyzer store");
        let reopened = RustAnalyzer::new_with_config_store_context(
            project,
            AnalyzerConfig::default(),
            context,
            None,
        )
        .expect("reopened Rust analyzer");
        crate::analyzer::rust::test_support::prepare_rust_for_test(&reopened);
        assert_eq!(reopened.get_analyzed_files().len(), 2);
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
        let snapshots = reopened.inner.selected_workspace_snapshots();
        let languages = [brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionLanguage::new(
            "rust", Language::Rust,
        )];
        let brokk_bifrost_store::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome::Ready {
            masks,
            content_mounts,
        } = reopened
            .inner
            .selected_rust_resolution_overlay_inputs(snapshots.as_ref(), &cancellation)
            .expect("selected Rust overlay inputs")
        else {
            panic!("selected Rust overlay inputs must be ready");
        };
        let input = brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationInput::new(
            reopened.inner.project(),
            reopened.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &masks,
        )
        .with_content_mounts(content_mounts);
        let brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Ready(operation) = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(reopened
            .analyzer_store().as_ref())
            .open_selected_resolution_operation(input, &cancellation)
            .expect("selected Rust operation")
        else {
            panic!("selected Rust operation must be ready");
        };
        let selected_blob_id = operation
            .mount_table()
            .blob_for_path("rust", "src/lib.rs")
            .expect("selected fixture source mapping")
            .and_then(std::num::NonZeroI64::new)
            .filter(|id| id.get() > 0)
            .expect("positive selected fixture source blob ID");
        drop(operation);
        let connection = rusqlite::Connection::open(
            reopened
                .analyzer_store()
                .db_path()
                .expect("persistent store"),
        )
        .expect("read retained store");
        let all_guard_rows: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM source_rust_declaration_properties",
                [],
                |row| row.get(0),
            )
            .expect("all retained guard rows");
        let fixture_guard_rows: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM source_rust_declaration_properties WHERE blob_id = ?1",
                [selected_blob_id.get()],
                |row| row.get(0),
            )
            .expect("fixture guard rows");
        assert!(
            all_guard_rows > fixture_guard_rows,
            "another published blob shares this store"
        );
        let mut statement = connection
            .prepare(
                "SELECT d.name_start_byte, d.name_end_byte, p.cfg_condition
                 FROM source_declarations AS d
                 JOIN source_rust_declaration_properties AS p
                   USING (blob_id, declaration_id)
                 WHERE d.blob_id = ?1 AND d.name_start_byte IS NOT NULL",
            )
            .expect("retained Rust declaration guards");
        let mut guards = HashMap::new();
        for row in statement
            .query_map([selected_blob_id.get()], |row| {
                Ok((
                    row.get::<_, usize>(0)?,
                    row.get::<_, usize>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .expect("read retained guards")
        {
            let (start, end, encoded) = row.expect("declaration guard row");
            let name = source
                .get(start..end)
                .expect("declaration name range in source");
            if ["only_x", "enabled_attr", "control"].contains(&name) {
                let guard = decode_rust_cfg_condition(&encoded).expect("typed retained cfg guard");
                assert!(
                    guards.insert(name, guard).is_none(),
                    "one declaration for {name}"
                );
            }
        }
        assert_eq!(
            guards.len(),
            3,
            "all attributed and control declarations retained: {guards:?}"
        );

        // The concrete target cfg comes from the same Cargo configuration reader,
        // without selected inventory incompleteness from the external dependency.
        // #10255 tracks the separate native usage consumer of these facts.
        let config = RustCargoConfigDocument::from_source_bytes(cargo_config.as_bytes())
            .expect("parsed explicit Linux target");
        let mut linux =
            RustCargoConfiguration::from_files([(PathBuf::from(".cargo/config.toml"), config)])
                .cfg_atoms(Path::new(""));
        assert!(linux.contains("unix") && linux.contains("target_os = \"linux\""));
        linux.insert("feature = \"default\"".to_owned());
        let mut linux_with_x = linux.clone();
        linux_with_x.insert("feature = \"x\"".to_owned());
        for (name, without_x, with_x) in [
            ("only_x", Inactive, Active),
            ("enabled_attr", Active, Active),
            ("control", Active, Active),
        ] {
            let guard = &guards[name];
            assert_eq!(
                crate_activation(&linux, guard),
                without_x,
                "{name} without x"
            );
            assert_eq!(
                crate_activation(&linux_with_x, guard),
                with_x,
                "{name} with x"
            );
        }
    }
}
#[cfg(test)]
mod issue_3080_phase_two {

    use crate::analyzer::rust::RustAnalyzer;

    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

    use brokk_bifrost_core::analyzer::query_token::QueryScope;

    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::model::Language;
    use brokk_bifrost_rust::declaration_rows::RustUsageQueries;
    use brokk_bifrost_rust::graph_support::RustCargoRouteError;
    use brokk_bifrost_rust::lexical_scope::RustCfgCondition;
    use brokk_bifrost_rust::rust_paths::{RustImportEdgeKind, RustSymbolNamespace};
    use brokk_bifrost_rust::usage::{
        usage_binding_local_names, usage_binding_names, usage_binding_seeds_while,
        usage_candidate_files_from_binding_seeds_while,
    };
    use brokk_bifrost_rust::usage_walks::RustUsageWalks;
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn fixture() -> (
        (
            crate::inline_project::BuiltInlineTestProject,
            brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        ),
        RustAnalyzer,
    ) {
        let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname = \"unnamed_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
        .file("src/lib.rs", "pub mod model; pub mod barrel; pub mod consumer; pub mod named; pub mod namespace; pub mod glob;\n")
        .file("src/model.rs", "pub trait Trait { fn ping(&self); }\npub struct Value;\nimpl Trait for Value { fn ping(&self) {} }\n#[cfg(feature = \"a\")] pub struct Pair<T>(pub T);\n#[cfg(not(feature = \"a\"))] pub struct Pair<T, U>(T, U);\n")
        .file("src/barrel.rs", "pub use crate::model::Trait as _;\n")
        .file("src/consumer.rs", "use crate::barrel::*;\nfn call(value: crate::model::Value) { value.ping(); }\n")
        .file("src/named.rs", "use crate::model::Trait as Alias;\nfn call(value: crate::model::Value) { value.ping(); }\n")
        .file("src/namespace.rs", "use crate::model as ns;\nfn call(value: ns::Value) { ns::Trait::ping(&value); }\n")
        .file("src/glob.rs", "use crate::model::*;\nfn call(value: Value) { value.ping(); }\n")
        .build();
        let (workspace, analyzer) =
            crate::analyzer::rust::test_support::certified_analyzer(project.root());
        ((project, workspace), analyzer)
    }

    #[test]
    #[hardwon(
        "#3080: This fix preserves unnamed glob consumers even though they have no ordinary reference name."
    )]
    fn unnamed_glob_consumers_are_candidates_without_reference_names() {
        let ((project, _workspace), analyzer) = fixture();
        let roots = analyzer
            .declarations(&project.file("src/model.rs"))
            .into_iter()
            .filter(|unit| unit.identifier() == "Trait")
            .collect();
        let scope = AnalyzerQueryScope::new(&analyzer);
        let seeds = usage_binding_seeds_while(&analyzer, scope.token(), &roots, &|| true)
            .expect("complete seed query")
            .expect("complete seeds");
        let consumer = project.file("src/consumer.rs");
        assert!(
            seeds
                .verified_importer_files()
                .any(|file| file == &consumer)
        );
        let candidates = usage_candidate_files_from_binding_seeds_while(
            &analyzer,
            scope.token(),
            &seeds,
            &|| true,
        )
        .expect("complete candidate query")
        .expect("complete candidates");
        assert!(candidates.contains(&consumer), "{candidates:?}");
        assert!(
            seeds
                .unnamed_visibility()
                .any(|route| route.importer == consumer && route.target.name == "Trait")
        );
        assert!(
            !usage_binding_local_names(&analyzer, scope.token(), &consumer, &seeds)
                .expect("complete consumer binding query")
                .contains("_")
        );
        assert!(
            usage_binding_local_names(
                &analyzer,
                scope.token(),
                &project.file("src/named.rs"),
                &seeds
            )
            .expect("complete named binding query")
            .contains("Alias")
        );
        assert!(
            usage_binding_local_names(
                &analyzer,
                scope.token(),
                &project.file("src/glob.rs"),
                &seeds
            )
            .expect("complete glob binding query")
            .contains("Trait")
        );
        let (_, qualified) = usage_binding_names(
            &analyzer,
            scope.token(),
            &project.file("src/namespace.rs"),
            &seeds,
        )
        .expect("complete namespace binding query");
        assert!(qualified.contains("ns::Trait"), "{qualified:?}");
        let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("complete usage walks");
        assert!(walks
            .forward_import_edges_of(&project.file("src/barrel.rs"))
            .expect("complete barrel edges")
            .iter()
            .any(|edge| matches!(&edge.kind, RustImportEdgeKind::Unnamed { imported_name } if imported_name == "Trait")));
        assert!(walks
            .forward_import_edges_of(&project.file("src/named.rs"))
            .expect("complete named edges")
            .iter()
            .any(|edge| matches!(&edge.kind, RustImportEdgeKind::Named { imported_name, local_name } if imported_name == "Trait" && local_name == "Alias")));
        assert!(walks
            .forward_import_edges_of(&project.file("src/namespace.rs"))
            .expect("complete namespace edges")
            .iter()
            .any(|edge| matches!(&edge.kind, RustImportEdgeKind::Namespace { local_name } if local_name == "ns")));
        assert!(
            walks
                .forward_import_edges_of(&consumer)
                .expect("complete consumer edges")
                .iter()
                .any(|edge| matches!(&edge.kind, RustImportEdgeKind::Glob))
        );
    }

    #[test]
    #[hardwon(
        "#3080: It prevents Rust occurrence lowering from separating declaration and constructor cfg guards."
    )]
    fn declaration_and_constructor_guards_remain_paired() {
        let ((project, _workspace), analyzer) = fixture();
        let queries = RustUsageQueries::new(&analyzer);
        let facts = queries
            .declaration_facts_of(&project.file("src/model.rs"))
            .expect("complete declaration facts");
        for namespace in [RustSymbolNamespace::Type, RustSymbolNamespace::Value] {
            let (_, occurrences) = facts
                .domain_cfg_occurrences
                .iter()
                .find(|(identity, _)| identity.name == "Pair" && identity.namespace == namespace)
                .expect("paired identity");
            assert_eq!(occurrences.len(), 2, "{occurrences:?}");
            for (domain, guard) in occurrences {
                let public_expected = namespace == RustSymbolNamespace::Type
                    || matches!(guard, RustCfgCondition::Atom(_));
                assert_eq!(
                    *domain == brokk_bifrost_rust::rust_paths::Domain::Public,
                    public_expected,
                    "visibility must remain paired with its occurrence guard: {occurrences:?}"
                );
            }
            assert!(
                occurrences
                    .iter()
                    .any(|(_, guard)| matches!(guard, RustCfgCondition::Atom(_))),
                "{occurrences:?}"
            );
            assert!(
                occurrences
                    .iter()
                    .any(|(_, guard)| matches!(guard, RustCfgCondition::NotAtom(_))),
                "{occurrences:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#3080: The test retains both conditional guard alternatives on macro item occurrences."
    )]
    fn macro_item_occurrences_preserve_both_guards() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"macro_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                r#"
macro_rules! items { ($($item:item)*) => { $($item)* }; }
items! {
    #[cfg(feature = "a")] pub struct Pair(pub u8);
    #[cfg(not(feature = "a"))] pub struct Pair(pub u16);
}
"#,
            )
            .build();
        let analyzer = RustAnalyzer::from_project(project.project().clone());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let queries = RustUsageQueries::new(&analyzer);
        let facts = queries
            .declaration_facts_of(&project.file("src/lib.rs"))
            .expect("complete declaration facts");
        for namespace in [RustSymbolNamespace::Type, RustSymbolNamespace::Value] {
            let (_, occurrences) = facts
                .domain_cfg_occurrences
                .iter()
                .find(|(identity, _)| identity.name == "Pair" && identity.namespace == namespace)
                .expect("macro item identity");
            assert_eq!(occurrences.len(), 2, "{occurrences:?}");
            assert!(
                occurrences
                    .iter()
                    .any(|(_, guard)| matches!(guard, RustCfgCondition::Atom(_))),
                "{occurrences:?}"
            );
            assert!(
                occurrences
                    .iter()
                    .any(|(_, guard)| matches!(guard, RustCfgCondition::NotAtom(_))),
                "{occurrences:?}"
            );
        }
    }

    #[test]
    fn cancelled_seed_or_candidate_walk_publishes_no_partial_set() {
        let ((project, _workspace), analyzer) = fixture();
        let roots = analyzer
            .declarations(&project.file("src/model.rs"))
            .into_iter()
            .filter(|unit| unit.identifier() == "Trait")
            .collect();
        let scope = AnalyzerQueryScope::new(&analyzer);
        // The package view is lazy, so building the walker polls nothing: a
        // cancelled seed query reports `Ok(None)` or `Err(Cancelled)` from
        // wherever the walk next polls, and never publishes seeds.
        assert!(matches!(
            usage_binding_seeds_while(&analyzer, scope.token(), &roots, &|| false),
            Ok(None) | Err(RustCargoRouteError::Cancelled)
        ));
        let calls = AtomicUsize::new(0);
        assert!(matches!(
            usage_binding_seeds_while(&analyzer, scope.token(), &roots, &|| calls
                .fetch_add(1, Ordering::Relaxed)
                < 8),
            Ok(None) | Err(RustCargoRouteError::Cancelled)
        ));
        let seeds = usage_binding_seeds_while(&analyzer, scope.token(), &roots, &|| true)
            .expect("complete seed query after cancellation")
            .expect("complete seeds after cancellation");
        // The candidate read itself reports the cancellation.
        assert!(matches!(
            usage_candidate_files_from_binding_seeds_while(
                &analyzer,
                scope.token(),
                &seeds,
                &|| false
            ),
            Ok(None)
        ));
    }
}
