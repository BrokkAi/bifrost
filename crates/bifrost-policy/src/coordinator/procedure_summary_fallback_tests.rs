use std::sync::Arc;

use crate::inline_project::InlineTestProject;
use brokk_bifrost_analysis::analyzer::AnalyzerConfig;
use brokk_bifrost_analysis::analyzer::semantic_model::{
    CatalogOptions, CompilerOptions, SemanticModelActivationEvidence, SemanticModelRuntimeLimits,
    SessionPackSource, SessionPackSourceKind, SourceFormat, compile_source,
};

const SUMMARY_MODEL: &str = r#"{
  "schema_version": 2,
  "pack_id": "test.summary-fallback",
  "version": "1.0.0",
  "producer": { "name": "bifrost-test", "version": "1.0.0" },
  "language": "go",
  "ecosystem": "go",
  "compatibility": { "bifrost": ">=0.10.5, <1.0.0", "toolchains": [] },
  "provenance": { "source": "test:summary-fallback", "revision": "reviewed" },
  "license": "Apache-2.0",
  "completeness": "complete",
  "safety": { "generated_code_only": false, "review_required": false },
  "shards": [{
    "id": "test.summary-fallback.open",
    "activation": [{}],
    "payload": {
      "kind": "procedure_summaries",
      "summaries": [{
        "id": "summary.open",
        "target": {
          "path": "review.go",
          "symbol": "example.com/review.Open(name string)",
          "has_receiver": false,
          "parameter_count": 1
        },
        "completeness": "complete",
        "transfers": [{
          "input": { "kind": "parameter", "ordinal": 0 },
          "exit_kind": "normal",
          "output": { "kind": "normal_return" }
        }],
        "effects": []
      }]
    }
  }]
}"#;

#[test]
fn language_scoped_summary_match_evidence_is_byte_identical() {
    use super::*;
    use brokk_bifrost_analysis::analyzer::semantic::authored_procedure_target_identity;

    fn legacy_candidate_declarations(
        analyzer: &dyn IAnalyzer,
        target_member_identifiers: &HashSet<String>,
    ) -> BTreeSet<CodeUnit> {
        let indexed_lookup = analyzer.has_complete_symbol_lookup_index();
        let candidate_units = if indexed_lookup {
            target_member_identifiers
                .iter()
                .flat_map(|member| analyzer.lookup_candidates_by_identifier(member))
                .collect::<BTreeSet<_>>()
        } else {
            analyzer.all_declarations().collect::<BTreeSet<_>>()
        };
        if !indexed_lookup {
            return candidate_units;
        }

        let mut declarations_by_file = HashMap::<_, BTreeSet<_>>::new();
        candidate_units
            .into_iter()
            .filter(|unit| {
                declarations_by_file
                    .entry(unit.source().clone())
                    .or_insert_with(|| analyzer.declarations(unit.source()))
                    .contains(unit)
            })
            .collect()
    }

    fn legacy_match_evidence(
        analyzer: &dyn IAnalyzer,
        active: &ResolvedActiveSemanticModels,
    ) -> Result<
        BTreeMap<String, Vec<PolicyPackProcedureSummaryEvidence>>,
        brokk_bifrost_analysis::analyzer::semantic_model::FamilyOpen,
    > {
        let mut counts = BTreeMap::<(String, String), u64>::new();
        let mut target_member_identifiers = HashSet::new();
        let mut summaries_by_key = HashMap::<ModeledProcedureKey, Vec<(String, String)>>::new();
        active.visit_procedure_summary_targets(|manifest_digest, language, targets| {
            for (id, target) in targets {
                if let Some((owner, member)) =
                    authored_procedure_target_identity(&target.path, &target.symbol)
                {
                    target_member_identifiers.insert(member.to_owned());
                    summaries_by_key
                        .entry(ModeledProcedureKey {
                            ruby_is_static: None,
                            ruby_workspace_source_path: None,
                            language: language.to_owned(),
                            owner: owner.into_owned(),
                            member: member.to_owned(),
                            has_receiver: target.has_receiver,
                            parameter_count: target.parameter_count,
                        })
                        .or_default()
                        .push((manifest_digest.to_owned(), id.to_owned()));
                }
                counts.insert((manifest_digest.to_owned(), id.to_owned()), 0);
            }
        })?;
        // The candidate set is already narrowed to declarations whose terminal name
        // one active summary names. The canonical key is what decides the rest, so
        // there is no second owner derivation here to disagree with it -- the
        // duplicate that #2610 found dropped every module-level declaration before
        // the shared key path ever saw it.
        for unit in legacy_candidate_declarations(analyzer, &target_member_identifiers) {
            let Some(mut key) = modeled_procedure_key_for_unit(analyzer, &unit) else {
                continue;
            };
            key.ruby_workspace_source_path = None;
            let Some(summaries) = summaries_by_key.get(&key) else {
                continue;
            };
            for summary in summaries {
                let count = counts
                    .get_mut(summary)
                    .expect("every active summary target was initialized");
                *count = count.saturating_add(1);
            }
        }

        let mut evidence = BTreeMap::<String, Vec<PolicyPackProcedureSummaryEvidence>>::new();
        active.visit_procedure_summary_targets(|manifest_digest, _language, targets| {
            let entries = evidence.entry(manifest_digest.to_owned()).or_default();
            for (id, target) in targets {
                let match_count = counts
                    .get(&(manifest_digest.to_owned(), id.to_owned()))
                    .copied()
                    .unwrap_or(0);
                entries.push(PolicyPackProcedureSummaryEvidence::new(
                    id.to_owned(),
                    target.symbol.clone(),
                    match_count,
                ));
            }
        })?;
        Ok(evidence)
    }

    // Test-only pack inputs; the source languages deliberately share Open.
    // JS and TS stay distinct even though their syntax and names overlap.
    let project = InlineTestProject::new()
        .file("go.mod", "module example.com/review\n")
        .file("review.go", "package review\nfunc Open(name string) string { return name }\n")
        .file("review.py", "def Open(name):\n    return name\n\ndef shadow(name):\n    def Open(other):\n        return other\n    return Open(name)\n")
        .file("review.js", "export function Open(name) { return name; }\n")
        .file("review.ts", "export function Open(name: string): string { return name; }\nclass Overloaded { Open(name: string): string; Open(name: number): number; Open(name: any): any { return name; } }\n")
        .file("Cargo.toml", "[package]\nname = \"summary-language\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
        .file("src/lib.rs", "pub fn Open(name: &str) -> &str { name }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    assert!(analyzer.has_complete_symbol_lookup_index());
    let members = HashSet::from(["Open".to_owned()]);
    let legacy_candidates = legacy_candidate_declarations(analyzer, &members);
    assert!(
        legacy_candidates.iter().any(|unit| {
            brokk_bifrost_analysis::analyzer::common::language_for_file(unit.source())
                == Language::Rust
        }),
        "the baseline must actually gather unrelated Rust declarations"
    );

    let languages = [
        Language::Go,
        Language::Python,
        Language::JavaScript,
        Language::TypeScript,
    ];
    let scoped_members = languages
        .into_iter()
        .map(|language| (language.config_label().to_owned(), members.clone()))
        .collect();
    let candidates = procedure_summary_candidate_declarations(analyzer, &scoped_members);
    assert!(candidates.iter().all(|unit| {
        brokk_bifrost_analysis::analyzer::common::language_for_file(unit.source()) != Language::Rust
    }));
    for unit in &legacy_candidates {
        assert_eq!(
            analyzer.declares(unit.source(), unit),
            analyzer.declarations(unit.source()).contains(unit)
        );
    }

    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    let mut evidence = Vec::new();
    for language in languages {
        let label = language.config_label();
        let unit = candidates
            .iter()
            .find(|unit| {
                brokk_bifrost_analysis::analyzer::common::language_for_file(unit.source())
                    == language
                    && unit.terminal_name() == "Open"
                    && modeled_procedure_key_for_unit(analyzer, unit).is_some()
            })
            .unwrap_or_else(|| {
                panic!("no modeled Open declaration for {language:?}: {candidates:#?}")
            });
        let key = modeled_procedure_key_for_unit(analyzer, unit).unwrap();
        let mut source: serde_json::Value = serde_json::from_str(SUMMARY_MODEL).unwrap();
        source["pack_id"] = format!("test.summary-language.{label}").into();
        source["language"] = label.into();
        source["ecosystem"] = match language {
            Language::Python => "pypi",
            Language::JavaScript | Language::TypeScript => "npm",
            _ => "go",
        }
        .into();
        source["shards"][0]["id"] = format!("test.summary-language.{label}.open").into();
        let target = &mut source["shards"][0]["payload"]["summaries"][0]["target"];
        target["path"] = unit.source().rel_path().to_str().unwrap().into();
        target["symbol"] = format!("{}.{}", key.owner, key.member).into();
        target["has_receiver"] = key.has_receiver.into();
        target["parameter_count"] = key.parameter_count.into();
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap_or_else(|diagnostics| panic!("{label} model: {diagnostics:#?}"));
        catalog
            .register_session_pack(
                &pack,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: format!("test:summary-language-{label}"),
                },
            )
            .unwrap();
        evidence.push(SemanticModelActivationEvidence {
            authored_block: None,
            language: label.to_owned(),
            ecosystem: source["ecosystem"].as_str().unwrap().to_owned(),
            package: None,
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        });
    }
    let runtime = acquire_active_semantic_models(analyzer, &catalog, None, &SemanticModelActivationRequest {
        release_selection: Default::default(),
        host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
        approximate_standard_libraries: Vec::new(),
        bifrost_version: env!("CARGO_PKG_VERSION").parse().unwrap(),
        evidence, controls: Vec::new(), limits: SemanticModelRuntimeLimits::default(),
    }, &CancellationToken::default());
    let SemanticModelRuntimeOutcome::Ready { active, .. } = runtime else {
        panic!("test models did not activate: {runtime:#?}");
    };
    let old = legacy_match_evidence(analyzer, &active).unwrap();
    let new = procedure_summary_match_evidence(analyzer, &active).unwrap();
    assert_eq!(old.len(), languages.len());
    assert!(
        old.values()
            .all(|entries| entries.iter().any(|entry| entry.match_count() > 0)),
        "{old:#?}"
    );
    assert_eq!(
        serde_json::to_vec(&old).unwrap(),
        serde_json::to_vec(&new).unwrap()
    );
}

#[test]
fn scoped_cpp_identifier_lookup_receipt_verifies_unchanged() {
    use super::StableDigest;
    use brokk_bifrost_analysis::analyzer::capture_query_reads;
    use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, LookupQuestion, ReadKey};
    use brokk_bifrost_analysis::analyzer::read_verification::{
        ChangedFacts, HeadInputs, LookupMemo, LookupReplayLimits, NoSummaryAnswers, verify_read_set,
    };

    let project = InlineTestProject::with_language(super::Language::Cpp)
        .file("fields.h", "#define OWNER_FIELDS int value;\n")
        .file(
            "owner.c",
            "#include \"fields.h\"\nstruct Owner { OWNER_FIELDS };\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let (candidates, reads) = capture_query_reads(analyzer, || {
        analyzer.lookup_candidates_by_identifier_for_language(super::Language::Cpp, "value")
    });
    assert!(
        candidates
            .iter()
            .any(|unit| unit.fq_name() == "Owner.value"),
        "{candidates:#?}"
    );
    let keys = reads.unordered_keys();
    assert!(
        keys.iter().any(|key| matches!(key,
            ReadKey::Lookup { kind: LookupKind::IdentifierCandidates,
                question: LookupQuestion::Name { language: Some(super::Language::Cpp), name }, .. }
            if name.as_ref() == "value"
        )),
        "the scoped identifier receipt must be captured: {reads:#?}"
    );
    let unused = StableDigest::sha256(b"unused-scoped-identifier-inputs");
    let inputs = HeadInputs {
        models: unused,
        policy_semantic_hash: unused,
        policy_source: unused,
        configuration: unused,
        epoch: unused,
    };
    let verdict = verify_read_set(
        &workspace,
        &ChangedFacts::between(&workspace, &workspace),
        &inputs,
        &keys,
        LookupReplayLimits::default(),
        &NoSummaryAnswers,
        &mut LookupMemo::default(),
    );
    assert!(verdict.is_unchanged(), "{verdict:#?}; captured {reads:#?}");
}

#[test]
fn forwarding_scoped_identifier_lookup_queries_once_under_a_ledger() {
    use brokk_bifrost_analysis::analyzer::capture_query_reads;
    use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, LookupQuestion, ReadKey};
    use brokk_bifrost_core::attribution::{StatementObserver, observe_statements};
    use std::sync::Mutex;

    #[derive(Default)]
    struct IdentifierStatements(Mutex<Vec<String>>);
    impl StatementObserver for IdentifierStatements {
        fn statement(&self, sql: &str) {
            if sql.contains("units.identifier IN (") {
                self.0.lock().unwrap().push(sql.to_owned());
            }
        }
    }

    let project = InlineTestProject::with_language(super::Language::Go)
        .file("go.mod", "module example.com/review\n")
        .file(
            "review.go",
            "package review\nfunc Open(name string) string { return name }\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let statements = Arc::new(IdentifierStatements::default());
    let guard = observe_statements(statements.clone());
    let (candidates, reads) = capture_query_reads(workspace.analyzer(), || {
        workspace
            .analyzer()
            .lookup_candidates_by_identifier_for_language(super::Language::Go, "Open")
    });
    drop(guard);
    assert!(
        candidates.iter().any(|unit| unit.terminal_name() == "Open"),
        "{candidates:#?}"
    );
    assert!(
        reads.unordered_keys().iter().any(|key| matches!(key,
            ReadKey::Lookup { kind: LookupKind::IdentifierCandidates,
                question: LookupQuestion::Name { language: Some(super::Language::Go), name }, .. }
            if name.as_ref() == "Open"
        )),
        "the delegate's scoped receipt must remain recorded: {reads:#?}"
    );
    let statements = statements.0.lock().unwrap();
    assert_eq!(
        statements.len(),
        1,
        "candidate queries under the ledger: {statements:#?}"
    );
}
