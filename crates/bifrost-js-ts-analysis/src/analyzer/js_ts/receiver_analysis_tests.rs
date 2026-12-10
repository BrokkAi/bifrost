//! JS/TS receiver-facts coverage, kept beside the analyzers it exercises.
//!
//! The provider itself is [`brokk_bifrost_js_ts::graph::receiver_analysis`].
//! These tests build a concrete `TypescriptAnalyzer` and a request-local
//! definition lookup, so they stay on this side of the crate line.

#[cfg(test)]
mod tests {

    use crate::test_typescript_project as test_project;

    use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup;

    use brokk_bifrost_core::analyzer::model::Language;
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::DEFAULT_RECEIVER_MAX_TARGETS;
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::{
        ReceiverAnalysisBudget, ReceiverAnalysisOutcome, ReceiverValue,
    };
    use brokk_bifrost_core::analyzer::usages::reference_site::smallest_named_node_covering;
    use brokk_bifrost_js_ts::graph::receiver_analysis::*;
    use brokk_bifrost_js_ts::syntax::{JsTsImportBinder, compute_import_binder};
    use tree_sitter::Node;

    fn parse(source: &str) -> tree_sitter::Tree {
        brokk_bifrost_js_ts::test_support::parse_typescript(source)
    }

    fn receiver_node<'tree>(
        root: Node<'tree>,
        source: &str,
        marker: &str,
        receiver: &str,
    ) -> Node<'tree> {
        let marker_start = source.find(marker).expect("marker");
        let receiver_start = source[marker_start..]
            .find(receiver)
            .map(|offset| marker_start + offset)
            .expect("receiver");
        smallest_named_node_covering(root, receiver_start, receiver_start + receiver.len())
            .expect("receiver node")
    }

    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#18300: receiver memo hits dropped deterministic import gaps from later nested captures"
    )]
    fn receiver_memo_hit_replays_import_gap() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, QueryReadIncomplete,
        };
        use brokk_bifrost_core::analyzer::query_read_incomplete::SemanticEvidenceGapKind;
        let source = "import Missing from './absent'; export function run() { return new Missing().call(); }";
        let (_temp, file, analyzer) = test_project(source);
        let tree = parse(source);
        let definitions = AnalyzerDefinitionLookup::new(&analyzer, Language::TypeScript);
        let provider = JsTsReceiverFactProvider::new(
            &analyzer,
            &definitions,
            Language::TypeScript,
            &file,
            source,
            tree.root_node(),
            compute_import_binder(source, &tree),
        );
        let receiver = receiver_node(
            tree.root_node(),
            source,
            "new Missing().call",
            "new Missing()",
        );
        let _outer = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let mut cold_channels = None;
        let mut cold_gaps = None;
        for iteration in 0..2 {
            let inner = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let (result, reads) =
                brokk_bifrost_analysis::analyzer::capture_query_reads(&analyzer, || {
                    provider.resolve_member_targets_report(
                        receiver,
                        "call",
                        receiver.start_byte(),
                        ReceiverAnalysisBudget::default(),
                    )
                });
            let channels = reads.channels();
            if let Some(cold) = cold_channels {
                assert_eq!(channels, cold, "warm ledger channels differ from cold fill");
            } else {
                cold_channels = Some(channels);
            }
            assert!(matches!(
                result.outcome,
                ReceiverAnalysisOutcome::Incomplete { .. }
            ));
            if iteration == 1 {
                assert_eq!(
                    result.work.charged_total(),
                    0,
                    "expected memo hit: {result:?}"
                );
            }
            let gaps = inner.captured_read_incompleteness();
            if let Some(cold) = &cold_gaps {
                assert_eq!(&gaps, cold);
            } else {
                cold_gaps = Some(gaps.clone());
            }
            assert!(gaps.iter().any(|cause| matches!(cause.base_cause(), QueryReadIncomplete::SemanticEvidenceGap(gap) if gap.kind == SemanticEvidenceGapKind::UnresolvedImport)), "{gaps:?}");
        }
    }

    #[test]
    #[hardwon("#18300: nested receiver receipts doubled additive ledger channels on hits")]
    fn receiver_receipt_replays_completion_without_doubling_channels() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            IAnalyzer, capture_query_reads, record_persistence_refusals,
        };
        use brokk_bifrost_analysis::analyzer::multi_analyzer::MultiAnalyzer;
        use brokk_bifrost_analysis::analyzer::workspace_authority::erased_read_capability;
        use brokk_bifrost_core::analyzer::memo_attribution::ReplayingMemoEntry;
        use std::sync::Arc;

        let analyzer: Arc<dyn IAnalyzer> = Arc::new(MultiAnalyzer::default());
        let capability = erased_read_capability(Arc::clone(&analyzer));
        let mut completion = None;
        let (entry, cold) = capture_query_reads(analyzer.as_ref(), || {
            ReplayingMemoEntry::capture(&capability.memo_attribution(), || {
                completion =
                    super::super::providers::capture_receiver_memo(analyzer.as_ref(), &mut || {
                        record_persistence_refusals(analyzer.as_ref(), 1);
                        analyzer.mark_runtime_cache_touched();
                    });
            })
        });
        let completion = completion.unwrap();
        assert!(completion.reusable());
        let (_, warm) = capture_query_reads(analyzer.as_ref(), || {
            entry.replay(&capability.memo_attribution());
            completion.replay();
        });
        assert_eq!(cold.persistence_refusals(), 1);
        assert_eq!(warm.channels(), cold.channels());
        assert!(cold.runtime_cache_touched());
        assert!(warm.runtime_cache_touched());
    }

    #[test]
    #[hardwon("#18846: a receiver cache hit must replay the config question it used")]
    fn receiver_cache_hit_replays_module_path_evidence() {
        use brokk_bifrost_analysis::analyzer::{
            AnalyzerConfig, LookupQuestion, ReadKey, WorkspaceFactFamily, capture_query_reads,
        };
        use brokk_bifrost_analysis::inline_project::InlineTestProject;
        let source = "import {Owner} from '@/owner'; const value = new Owner(); value.run();\n";
        let project = InlineTestProject::new()
            .file("src/app.ts", source)
            .file("src/owner.ts", "export class Owner { run() {} }\n")
            .file(
                "tsconfig.json",
                r#"{"compilerOptions":{"baseUrl":".","paths":{"@/*":["src/*"]}}}"#,
            )
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let host = super::super::providers::resolve_js_ts_source(
            workspace.analyzer(),
            Language::TypeScript,
        )
        .unwrap();
        let file = project.file("src/app.ts");
        let tree = parse(source);
        let definitions = AnalyzerDefinitionLookup::new(host.analyzer(), Language::TypeScript);
        let provider = JsTsReceiverFactProvider::new(
            host,
            &definitions,
            Language::TypeScript,
            &file,
            source,
            tree.root_node(),
            compute_import_binder(source, &tree),
        );
        let receiver = receiver_node(tree.root_node(), source, "value.run", "value");
        let query = || {
            provider.resolve_member_targets_report(
                receiver,
                "run",
                receiver.start_byte(),
                ReceiverAnalysisBudget::default(),
            )
        };
        let (first, first_reads) = capture_query_reads(workspace.analyzer(), query);
        let (second, second_reads) = capture_query_reads(workspace.analyzer(), query);
        assert!(
            matches!(&first.outcome, ReceiverAnalysisOutcome::Precise(targets) if targets.iter().any(|target| target.fq_name().ends_with("Owner.run"))),
            "{first:?}"
        );
        assert!(first.work.charged_total() > 0, "{first:?}");
        assert_eq!(
            second.work.charged_total(),
            0,
            "expected receiver memo hit: {second:?}"
        );
        let first_keys = first_reads.keys();
        let second_keys = second_reads.keys();
        let config_keys = first_keys
            .iter()
            .filter(|key| {
                matches!(
                    key,
                    ReadKey::Lookup {
                        question: LookupQuestion::WorkspaceFact {
                            family: WorkspaceFactFamily::JsTsModulePaths,
                            ..
                        },
                        ..
                    }
                )
            })
            .collect::<Vec<_>>();
        assert!(!config_keys.is_empty(), "{first_reads:?}");
        assert!(
            config_keys.iter().all(|key| second_keys.contains(key)),
            "first={first_reads:?} second={second_reads:?}"
        );
    }

    #[test]
    fn fanout_over_default_target_cap_is_ambiguous() {
        let source = r#"
class A { run() {} }
class B { run() {} }
class C { run() {} }
class D { run() {} }
class E { run() {} }
function make(which: number) {
  if (which === 0) return new A();
  if (which === 1) return new B();
  if (which === 2) return new C();
  if (which === 3) return new D();
  return new E();
}
export function caller(which: number) {
  const service = make(which);
  service.run();
}
"#;
        let (_temp, file, analyzer) = test_project(source);
        let tree = parse(source);
        let definitions = AnalyzerDefinitionLookup::new(&analyzer, Language::TypeScript);
        let provider = JsTsReceiverFactProvider::new(
            &analyzer,
            &definitions,
            Language::TypeScript,
            &file,
            source,
            tree.root_node(),
            JsTsImportBinder::empty(),
        );
        let receiver = receiver_node(tree.root_node(), source, "service.run", "service");

        let report = provider.resolve_member_targets_report(
            receiver,
            "run",
            receiver.start_byte(),
            ReceiverAnalysisBudget::default(),
        );

        assert!(
            matches!(report.outcome, ReceiverAnalysisOutcome::Ambiguous(ref targets) if targets.len() == DEFAULT_RECEIVER_MAX_TARGETS),
            "expected fanout to become ambiguous, got {:?}",
            report.outcome
        );
        assert!(report.outcome.is_terminal_for_graph());
        assert!(report.candidates_truncated);
        assert!(report.work.summary_expansions > 0);
    }

    #[test]
    #[hardwon(
        "de73c59e3a7d: Parses real JS/TS source with Tree-sitter and checks receiver-provider results; regression: an unknown earlier receiver write could be overwritten by annotation-based false exactness"
    )]
    fn receiver_history_does_not_false_prove_after_an_unknown_write() {
        let cases = [
            (
                "annotated",
                r#"
class Store { put() {} }
class Cache { put() {} static make() { return new Cache(); } }
function run(store: Store) {
  store = Cache.make();
  store.put();
}
"#,
                Some("Cache.put"),
            ),
            (
                "dynamic-first",
                r#"
class Store { put() {} static make() { return new Store(); } }
declare function dynamicValue(): unknown;
function run() {
  let store = dynamicValue();
  store = Store.make();
  store.put();
}
"#,
                None,
            ),
        ];

        for (label, source, exact_target) in cases {
            let (_temp, file, analyzer) = test_project(source);
            let tree = parse(source);
            let definitions = AnalyzerDefinitionLookup::new(&analyzer, Language::TypeScript);
            let provider = JsTsReceiverFactProvider::new(
                &analyzer,
                &definitions,
                Language::TypeScript,
                &file,
                source,
                tree.root_node(),
                JsTsImportBinder::empty(),
            );
            let receiver = receiver_node(tree.root_node(), source, "store.put", "store");
            let report = provider.resolve_member_targets_report(
                receiver,
                "put",
                receiver.start_byte(),
                ReceiverAnalysisBudget::default(),
            );

            match exact_target {
                Some(expected) => assert!(
                    matches!(&report.outcome, ReceiverAnalysisOutcome::Precise(targets)
                        if matches!(targets.as_slice(), [target] if target.fq_name() == expected)),
                    "{label}: the straight-line assignment proves Cache, never annotated Store: {report:#?}"
                ),
                None => assert!(
                    !matches!(report.outcome, ReceiverAnalysisOutcome::Precise(_)),
                    "{label}: an unknown earlier write remains explicit: {report:#?}"
                ),
            }
        }
    }

    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    #[hardwon(
        "bec09944c2de: Parses real JS/TS source with Tree-sitter and checks receiver-provider results; regression: TypeScript annotations overrode runtime initializer owner evidence, including conflicting and dynamic values"
    )]
    fn annotated_initializers_do_not_override_value_evidence() {
        let cases = [
            (
                "compatible",
                r#"
class Store { put() {} }
function run() {
  const store: Store = new Store();
  store.put();
}
"#,
                Some("Store.put"),
            ),
            (
                "conflicting",
                r#"
class Store { put() {} }
class Cache { put() {} static make() { return new Cache(); } }
function run() {
  const store: Store = Cache.make();
  store.put();
}
"#,
                Some("Cache.put"),
            ),
            (
                "dynamic",
                r#"
class Store { put() {} }
declare function dynamicValue(): unknown;
function run() {
  const store: Store = dynamicValue() as Store;
  store.put();
}
"#,
                None,
            ),
        ];

        for (label, source, exact_target) in cases {
            let (_temp, file, analyzer) = test_project(source);
            let tree = parse(source);
            let definitions = AnalyzerDefinitionLookup::new(&analyzer, Language::TypeScript);
            let provider = JsTsReceiverFactProvider::new(
                &analyzer,
                &definitions,
                Language::TypeScript,
                &file,
                source,
                tree.root_node(),
                JsTsImportBinder::empty(),
            );
            let receiver = receiver_node(tree.root_node(), source, "store.put", "store");
            let report = provider.resolve_member_targets_report(
                receiver,
                "put",
                receiver.start_byte(),
                ReceiverAnalysisBudget::default(),
            );

            match exact_target {
                Some(expected) => assert!(
                    matches!(&report.outcome, ReceiverAnalysisOutcome::Precise(targets)
                        if matches!(targets.as_slice(), [target] if target.fq_name() == expected)),
                    "{label}: a resolved initializer owns the exact target: {report:#?}"
                ),
                None => assert!(
                    !matches!(report.outcome, ReceiverAnalysisOutcome::Precise(_)),
                    "{label}: an unresolved initializer stays explicit: {report:#?}"
                ),
            }
        }
    }

    #[test]
    fn nested_same_name_factory_does_not_reuse_the_enclosing_declaration() {
        let source = r#"
class Outer {}
class Inner {}
function make() {
  function make() { return new Inner(); }
  return make();
}
"#;
        let (_temp, file, analyzer) = test_project(source);
        let tree = parse(source);
        let definitions = AnalyzerDefinitionLookup::new(&analyzer, Language::TypeScript);
        let provider = JsTsReceiverFactProvider::new(
            &analyzer,
            &definitions,
            Language::TypeScript,
            &file,
            source,
            tree.root_node(),
            JsTsImportBinder::empty(),
        );
        let inner_start = source.rfind("function make").expect("inner factory");
        let inner = smallest_named_node_covering(
            tree.root_node(),
            inner_start,
            inner_start + "function make".len(),
        )
        .expect("inner function node");
        assert_eq!(provider.function_unit_for_node("make", inner), None);
    }

    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    #[hardwon(
        "#2726: Parses real JS/TS source with Tree-sitter and checks receiver-provider results; regression: node:-prefixed builtin imports minted a second owner, so summaries for the bare builtin spelling missed"
    )]
    fn unique_package_imports_are_complete_module_receiver_identities() {
        let source = r#"
import path from "node:path";
import * as os from "node:os";
import { Buffer } from "node:buffer";
const crypto = require("node:crypto");

path.basename("a");
os.platform();
Buffer.from("a");
crypto.randomUUID();
"#;
        let (_temp, file, analyzer) = test_project(source);
        let tree = parse(source);
        let definitions = AnalyzerDefinitionLookup::new(&analyzer, Language::TypeScript);
        let provider = JsTsReceiverFactProvider::new(
            &analyzer,
            &definitions,
            Language::TypeScript,
            &file,
            source,
            tree.root_node(),
            compute_import_binder(source, &tree),
        );

        // Node's `node:` scheme is spelling, not identity, so every module
        // receiver resolves to the bare builtin name (#2609).
        for (marker, receiver, expected) in [
            ("path.basename", "path", "path"),
            ("os.platform", "os", "os"),
            ("Buffer.from", "Buffer", "Buffer"),
            ("crypto.randomUUID", "crypto", "crypto"),
        ] {
            let receiver = receiver_node(tree.root_node(), source, marker, receiver);
            let report =
                provider.resolve_receiver_node_report(receiver, ReceiverAnalysisBudget::default());
            assert!(
                matches!(
                    report.outcome,
                    ReceiverAnalysisOutcome::Precise(ref values)
                        if matches!(
                            values.as_slice(),
                            [ReceiverValue::ModuleOrExportObject(unit)]
                                if unit.fq_name() == expected
                        )
                ),
                "{marker} must resolve to exact imported module identity {expected}: {:?}",
                report.outcome
            );
            assert_eq!(report.work.summary_expansions, 0, "{marker}");
        }
    }

    #[test]
    #[hardwon(
        "#2726: Parses real JS/TS source with Tree-sitter and checks receiver-provider results; regression: competing import candidates produced guessed external ownership; reassigned imports also stay unknown"
    )]
    fn competing_and_reassigned_import_receivers_stay_incomplete() {
        let source = r#"
import api from "pkg-a";
import api from "pkg-b";
import path from "node:path";

api.exec("a");
path = makePath();
path.basename("a");
"#;
        let (_temp, file, analyzer) = test_project(source);
        let tree = parse(source);
        let definitions = AnalyzerDefinitionLookup::new(&analyzer, Language::TypeScript);
        let provider = JsTsReceiverFactProvider::new(
            &analyzer,
            &definitions,
            Language::TypeScript,
            &file,
            source,
            tree.root_node(),
            compute_import_binder(source, &tree),
        );

        let api = receiver_node(tree.root_node(), source, "api.exec", "api");
        assert!(matches!(
            provider
                .resolve_receiver_node_report(api, ReceiverAnalysisBudget::default())
                .outcome,
            ReceiverAnalysisOutcome::Ambiguous(ref values) if values.is_empty()
        ));

        let path = receiver_node(tree.root_node(), source, "path.basename", "path");
        assert!(matches!(
            provider
                .resolve_receiver_node_report(path, ReceiverAnalysisBudget::default())
                .outcome,
            ReceiverAnalysisOutcome::Unknown
        ));
    }
}
