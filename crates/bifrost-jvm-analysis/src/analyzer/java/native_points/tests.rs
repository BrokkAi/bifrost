use crate::analyzer::java::native_points::*;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_analysis::analyzer::native_points::native_point_operation_inputs;

use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage;

use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};
use brokk_bifrost_core::analyzer::model::Range;
use brokk_bifrost_core::analyzer::usages::receiver_analysis::{
    ReceiverAnalysisBudget, ReceiverBudgetLimit,
};
use std::sync::Arc;

use brokk_bifrost_analysis::test_support::{
    ensure_analyzer_resolution, ensure_workspace_resolution,
};

fn prepared_java_analyzer(
    project: Arc<dyn brokk_bifrost_core::analyzer::project::Project>,
) -> JavaAnalyzer {
    let analyzer = JavaAnalyzer::new(project);
    ensure_analyzer_resolution(&analyzer);
    analyzer
}

const CALLER: &str = "package use; import dep.Target; class Use { Target field; }";
const CALLER_PATH: &str = "src/main/java/use/Use.java";
const PROVIDER_PATH: &str = "src/main/java/dep/Target.java";

fn fixture() -> (BuiltInlineTestProject, JavaAnalyzer) {
    let fixture = InlineTestProject::with_language(Language::Java)
        .file("pom.xml", "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>native-point</artifactId><version>1</version></project>")
        .file(CALLER_PATH, CALLER)
        .file(PROVIDER_PATH, "package dep; public class Target {}")
        .file("src/main/java/decoy/Target.java", "package decoy; public class Target {}")
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    (fixture, analyzer)
}

fn site(source: &str) -> ResolvedReferenceSite {
    let start_byte = source.rfind("Target").unwrap();
    let range = Range {
        start_byte,
        end_byte: start_byte + 6,
        start_line: 0,
        end_line: 0,
    };
    brokk_bifrost_analysis::analyzer::usages::common::build_reference_site(
        CALLER_PATH.into(),
        "Target".into(),
        range,
        start_byte,
        start_byte + 6,
    )
}

#[track_caller]
fn assert_cancellation_and_budget<T: std::fmt::Debug>(
    query: BoundedReceiverQuery<'_>,
    resolve: impl for<'a, 'b> Fn(BoundedReceiverQuery<'a>, &'b dyn Fn()) -> BoundedResolution<T>,
) {
    let cancellation = CancellationToken::new();
    let cancel_after_open = || cancellation.cancel();
    let result = resolve(
        BoundedReceiverQuery {
            budget: ReceiverAnalysisBudget::default(),
            cancellation: Some(&cancellation),
            ..query
        },
        &cancel_after_open,
    );
    assert!(
        matches!(result, BoundedResolution::Cancelled { .. }),
        "{result:?}"
    );

    let no_op = || {};
    let result = resolve(
        BoundedReceiverQuery {
            budget: ReceiverAnalysisBudget::tiny(),
            cancellation: None,
            ..query
        },
        &no_op,
    );
    assert!(
        matches!(result, BoundedResolution::Exceeded { .. }),
        "{result:?}"
    );
}

fn complete(result: BoundedResolution<DefinitionLookupOutcome>) -> DefinitionLookupOutcome {
    let BoundedResolution::Complete { value, .. } = result else {
        panic!("{result:?}")
    };
    value
}

fn complete_with_evidence(
    result: BoundedResolution<JavaNativeDefinitionResolution>,
) -> JavaNativeDefinitionResolution {
    let BoundedResolution::Complete { value, .. } = result else {
        panic!("{result:?}")
    };
    value
}

fn native_evidence_at(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
    file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    source: &str,
    focus_start_byte: usize,
    focus_length: usize,
) -> JavaNativeDefinitionResolution {
    let tree =
        brokk_bifrost_jvm::java::declarations::parse_tree(source).expect("Java source parses");
    let site = ResolvedReferenceSite {
        path: file.to_string(),
        text: source[focus_start_byte..focus_start_byte + focus_length].to_owned(),
        range: Range {
            start_byte: focus_start_byte,
            end_byte: focus_start_byte + focus_length,
            start_line: 0,
            end_line: 0,
        },
        focus_start_byte,
        focus_end_byte: focus_start_byte + focus_length,
    };
    complete_with_evidence(resolve_java_definition_with_evidence_bounded(
        BoundedReceiverQuery {
            analyzer,
            file,
            source,
            tree: Some(&tree),
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {},
    ))
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "0242909d77ed: Java census G09 (2026-10-15): resolved super calls must carry nonvirtual dispatch evidence"
)]
fn java_native_super_invocation_keeps_nonvirtual_dispatch_evidence() {
    let source = "class Base { int value() { return 1; } } class Middle extends Base { int value() { return 2; } } class Leaf extends Middle { int value() { return 3; } int test() { return super.value(); } }";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file("SuperOverride.java", source)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let file = fixture.file("SuperOverride.java");
    let focus = source.rfind("value()").expect("super call");
    let resolved = native_evidence_at(&analyzer, &file, source, focus, "value".len());
    assert_eq!(
        resolved.outcome.status,
        DefinitionLookupStatus::Resolved,
        "{resolved:?}"
    );
    assert_eq!(resolved.outcome.definitions.len(), 1, "{resolved:?}");
    assert!(
        resolved.outcome.definitions[0].fq_name().contains("Middle"),
        "{resolved:?}"
    );
    assert_eq!(
        resolved.evidence.dispatch_extensibility(),
        Some(brokk_bifrost_core::analyzer::model::DispatchExtensibility::Closed)
    );
    assert_eq!(
        resolved.evidence.call_application(),
        brokk_bifrost_analysis::analyzer::usages::get_definition::CallApplicationKind::BoundReceiver
    );
}

#[test]
fn java_native_call_adapter_retains_source_authority() {
    let source = "class App { void accept(String value) {} void caller() { accept(\"x\"); } }";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file("App.java", source)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let file = fixture.file("App.java");
    let focus = source.rfind("accept").expect("call name");
    let resolved = native_evidence_at(&analyzer, &file, source, focus, "accept".len());
    assert_eq!(
        resolved.evidence.authority,
        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolutionAuthority::NativeJavaSelected
    );
    assert_eq!(
        resolved.evidence.call_application(),
        brokk_bifrost_analysis::analyzer::usages::get_definition::CallApplicationKind::BoundReceiver
    );
    assert!(
        resolved.evidence.exact_external_call().is_none(),
        "a source call has no external proof: {resolved:?}"
    );
    assert!(
        resolved.evidence.external_callee_identity().is_none(),
        "a source call has no external identity: {resolved:?}"
    );
}

#[test]
fn java_native_point_resolves_qualified_static_call_across_same_package_files() {
    let library_path = "src/main/java/conformance/JavaLibrary.java";
    let caller_path = "src/main/java/conformance/JavaCaller.java";
    let library_source =
        "package conformance; final class JavaLibrary { static int javaLeaf() { return 7; } }";
    let caller_source = "package conformance; final class JavaCaller { static int javaRoot() { return JavaLibrary.javaLeaf(); } }";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file("pom.xml", "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>native-call</artifactId><version>1</version></project>")
        .file(library_path, library_source)
        .file(caller_path, caller_source)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let file = fixture.file(caller_path);
    let owner_focus = caller_source.find("JavaLibrary").expect("type qualifier");
    let owner = native_evidence_at(
        &analyzer,
        &file,
        caller_source,
        owner_focus,
        "JavaLibrary".len(),
    );
    assert_eq!(owner.outcome.definitions.len(), 1, "{owner:?}");
    assert_eq!(
        owner.outcome.definitions[0].short_name(),
        "JavaLibrary",
        "{owner:?}"
    );
    let focus = caller_source.rfind("javaLeaf").expect("call name");
    let resolved = native_evidence_at(&analyzer, &file, caller_source, focus, "javaLeaf".len());

    assert_eq!(
        resolved.outcome.status,
        DefinitionLookupStatus::Resolved,
        "{resolved:?}"
    );
    assert_eq!(resolved.outcome.definitions.len(), 1, "{resolved:?}");
    assert_eq!(
        resolved.evidence.call_application(),
        brokk_bifrost_analysis::analyzer::usages::get_definition::CallApplicationKind::PackageFunction
    );
    assert_eq!(
        resolved.evidence.dispatch_extensibility(),
        Some(brokk_bifrost_core::analyzer::model::DispatchExtensibility::Closed)
    );
}

#[test]
fn java_native_point_resolves_inherited_nested_type_in_class_body() {
    let source = r#"package app;

class Holder { static class Carried {} }
class Middle extends Holder {}
class Leaf extends Middle {
    static class Uses extends Carried {}
}
"#;
    let project = InlineTestProject::with_language(Language::Java)
        .file("app/NestedScope.java", source)
        .build();
    let analyzer = prepared_java_analyzer(project.project_dyn());
    let file = project.file("app/NestedScope.java");
    let focus = source.rfind("Carried").expect("inherited nested type");
    let resolved = native_evidence_at(&analyzer, &file, source, focus, "Carried".len());

    assert_eq!(
        resolved.outcome.status,
        DefinitionLookupStatus::Resolved,
        "{resolved:?}"
    );
    assert_eq!(resolved.outcome.definitions.len(), 1, "{resolved:?}");
    assert_eq!(
        resolved.outcome.definitions[0].short_name(),
        "Holder.Carried",
        "{resolved:?}"
    );
}

#[test]
fn java_native_overload_selection_uses_strict_primitive_widening() {
    let source = "class App { void choose(long value) {} void choose(float value) {} void caller() { choose(1); } }";
    let project = InlineTestProject::with_language(Language::Java)
        .file("App.java", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    ensure_workspace_resolution(&workspace);
    let analyzer = workspace.analyzer();
    let file = project.file("App.java");
    let focus = source.rfind("choose").expect("call name");
    let resolved = native_evidence_at(analyzer, &file, source, focus, "choose".len());

    assert_eq!(
        resolved.outcome.status,
        DefinitionLookupStatus::Resolved,
        "{resolved:?}"
    );
    let [definition] = resolved.outcome.definitions.as_slice() else {
        panic!("one most-specific overload: {resolved:?}");
    };
    let ranges = analyzer.ranges_of(definition);
    let [range] = ranges.as_slice() else {
        panic!("one declaration range: {definition:?}");
    };
    assert_eq!(
        range.start_byte,
        source.find("void choose(long").expect("long overload")
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#2771: a same-arity array overload blocked external String calls"
)]
fn java_native_call_adapter_proves_external_receiver_and_static_import_shapes() {
    use crate::analyzer::jvm::external::TestClassFile;

    use crate::analyzer::jvm::external::TestClassMethod;

    use crate::analyzer::jvm::external::write_test_class_jar;

    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    use brokk_bifrost_core::analyzer::config::JvmAnalyzerConfig;

    use brokk_bifrost_core::analyzer::config::JvmExternalArtifact;

    use brokk_bifrost_core::analyzer::config::JvmExternalDependencies;

    let source = "import static java.net.URLDecoder.decode; class App { void run(String raw) { java.net.URLDecoder.decode(raw); java.net.URLDecoder.decode(1); decode(raw); } }";
    let jar_dir = tempfile::tempdir().expect("jar directory");
    let jar_path = jar_dir.path().join("native-call-evidence.jar");
    write_test_class_jar(
        &jar_path,
        &[
            TestClassFile {
                internal_name: "java/lang/String",
                super_internal_name: "java/lang/Object",
                methods: &[],
                private_nested: false,
            },
            TestClassFile {
                internal_name: "java/net/URLDecoder",
                super_internal_name: "java/lang/Object",
                methods: &[
                    TestClassMethod {
                        name: "decode",
                        descriptor: "(Ljava/lang/String;)Ljava/lang/String;",
                        is_static: true,
                    },
                    TestClassMethod {
                        name: "decode",
                        descriptor: "([Ljava/lang/String;)Ljava/lang/String;",
                        is_static: true,
                    },
                ],
                private_nested: false,
            },
        ],
    );
    let project = InlineTestProject::with_language(Language::Java)
        .file("App.java", source)
        .build();
    let config = AnalyzerConfig {
        jvm: JvmAnalyzerConfig {
            external_dependencies: JvmExternalDependencies {
                artifact_paths: vec![JvmExternalArtifact {
                    artifact_path: jar_path,
                    ..JvmExternalArtifact::default()
                }],
                ..JvmExternalDependencies::default()
            },
            ..JvmAnalyzerConfig::default()
        },
        ..AnalyzerConfig::default()
    };
    let workspace = project.workspace_analyzer(config);
    ensure_workspace_resolution(&workspace);
    let analyzer = workspace.analyzer();
    let file = project.file("App.java");

    let qualified_start = source.find("decode(raw)").expect("qualified call");
    let qualified = native_evidence_at(analyzer, &file, source, qualified_start, "decode".len());
    let qualified_proof = qualified
        .evidence
        .exact_external_call()
        .expect("the selected external static method has one applicable signature");
    assert_eq!(
        qualified_proof.canonical_callee(),
        "java.net.URLDecoder.decode"
    );
    assert_eq!(qualified_proof.parameter_count(), 1);
    assert_eq!(
        qualified.evidence.call_application(),
        brokk_bifrost_analysis::analyzer::usages::get_definition::CallApplicationKind::PackageFunction
    );
    assert_eq!(qualified.evidence.dispatch_extensibility(), None);
    assert_eq!(
        qualified.outcome.resolved_reference_target(),
        Some("java.net.URLDecoder.decode")
    );

    let mismatched_start = source.find("decode(1)").expect("mismatched argument");
    let mismatched = native_evidence_at(analyzer, &file, source, mismatched_start, "decode".len());
    assert!(
        mismatched.evidence.exact_external_call().is_none(),
        "a unique arity match is not applicable to an int actual and String formal: {mismatched:?}"
    );

    let imported_start = source.rfind("decode(raw)").expect("static import call");
    let imported = native_evidence_at(analyzer, &file, source, imported_start, "decode".len());
    let imported_proof = imported
        .evidence
        .exact_external_call()
        .expect("selected static import has one exact external declaration");
    assert_eq!(
        imported_proof.canonical_callee(),
        "java.net.URLDecoder.decode"
    );
    assert_eq!(imported_proof.parameter_count(), 1);
    assert_eq!(
        imported
            .evidence
            .external_callee_identity()
            .map(|identity| { (identity.owner_fqn(), identity.member()) }),
        Some(("java.net.URLDecoder", "decode"))
    );
}

#[test]
fn java_native_operation_mounts_every_selected_jvm_snapshot() {
    let fixture = InlineTestProject::with_language(Language::Java)
        .file("src/main/java/use/Use.java", "package use; class Use {}")
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        analyzer.inner.analyzer_store().as_ref(),
    );
    let workspace_id = analyzer.inner.workspace_id();
    for storage_language in ["kotlin", "scala"] {
        let generation = store
            .ensure_language_epoch_value(storage_language, "native-jvm-mount-test")
            .unwrap();
        store
            .sync_workspace_inputs_for_workspace(
                workspace_id,
                storage_language,
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
            )
            .unwrap();
    }

    let (snapshots, languages) = native_point_operation_inputs(&analyzer.inner).unwrap();
    assert_eq!(snapshots.len(), 3);
    assert_eq!(
        languages
            .iter()
            .map(SelectedResolutionLanguage::storage_language)
            .collect::<Vec<_>>(),
        ["java", "kotlin", "scala"]
    );
}

#[test]
fn java_native_point_resolves_import_target_from_unique_workspace_rows() {
    let (fixture, analyzer) = fixture();
    let file = fixture.file(CALLER_PATH);
    let site = site(CALLER);
    let outcome = complete(resolve_java_definition_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source: CALLER,
            tree: None,
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {},
    ));
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert_eq!(
        outcome.definitions[0].source(),
        &fixture.file(PROVIDER_PATH)
    );
    assert_eq!(outcome.reference.as_ref().unwrap().text, "Target");
    assert!(
        !outcome
            .diagnostics
            .iter()
            .any(|reason| reason.kind == "incomplete_binding"),
        "{outcome:?}"
    );
}

#[test]
fn java_native_point_resolves_declared_method_when_runtime_hierarchy_is_open() {
    let source = "package p; class Worker { public void send(long value) {} } class Use { void run(Worker worker) { worker.send(1); } }";
    let path = "src/p/Use.java";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file(path, source)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let file = fixture.file(path);
    let start = source.find("send(1)").expect("call name");
    let site = ResolvedReferenceSite {
        path: path.into(),
        text: "send".into(),
        range: Range {
            start_byte: start,
            end_byte: start + "send".len(),
            start_line: 0,
            end_line: 0,
        },
        focus_start_byte: start,
        focus_end_byte: start + "send".len(),
    };
    let outcome = complete(resolve_java_definition_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: None,
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {},
    ));
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert_eq!(outcome.definitions[0].fq_name(), "p.Worker.send");
}

#[test]
fn java_native_point_resolves_explicit_and_implicit_this_to_one_method() {
    let source = "class Sample { int value() { return 1; } int f(boolean c) { if (c) return this.value(); else return value(); } }";
    let path = "src/Sample.java";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file(path, source)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let file = fixture.file(path);
    let resolve_at = |start_byte| {
        let site = ResolvedReferenceSite {
            path: path.into(),
            text: "value".into(),
            range: Range {
                start_byte,
                end_byte: start_byte + "value".len(),
                start_line: 0,
                end_line: 0,
            },
            focus_start_byte: start_byte,
            focus_end_byte: start_byte + "value".len(),
        };
        complete(resolve_java_definition_bounded(
            BoundedReceiverQuery {
                analyzer: &analyzer,
                file: &file,
                source,
                tree: None,
                site: &site,
                budget: ReceiverAnalysisBudget::default(),
                cancellation: None,
            },
            || {},
        ))
    };
    let explicit = resolve_at(source.find("this.value()").unwrap() + "this.".len());
    let implicit = resolve_at(source.rfind("value()").unwrap());
    assert_eq!(
        explicit.status,
        DefinitionLookupStatus::Resolved,
        "{explicit:?}"
    );
    assert_eq!(
        implicit.status,
        DefinitionLookupStatus::Resolved,
        "{implicit:?}"
    );
    assert_eq!(explicit.definitions, implicit.definitions);
    assert_eq!(explicit.definitions.len(), 1);
}

#[test]
fn java_native_point_excludes_comments_from_call_arguments() {
    let source = "class Sample { static String newBuilder(String scheme, int length, String path) { return scheme; } static String withComment(String scheme, int port, String path) { return newBuilder(scheme, (port >= 0 ? 6 : 0), /* not an argument */ path); } }";
    let path = "src/Sample.java";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file(path, source)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let file = fixture.file(path);
    let start_byte = source.rfind("newBuilder").unwrap();
    let site = ResolvedReferenceSite {
        path: path.into(),
        text: "newBuilder".into(),
        range: Range {
            start_byte,
            end_byte: start_byte + "newBuilder".len(),
            start_line: 0,
            end_line: 0,
        },
        focus_start_byte: start_byte,
        focus_end_byte: start_byte + "newBuilder".len(),
    };
    let outcome = complete(resolve_java_definition_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: None,
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {},
    ));
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert_eq!(outcome.definitions[0].fq_name(), "Sample.newBuilder");
}

#[test]
fn java_native_point_infers_var_receiver_from_factory_result() {
    let source = "package p; public final class Store { public static native Store open(); public native void put(); } class Use { void run() { var store = Store.open(); store.put(); } }";
    let path = "src/p/Store.java";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file(path, source)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let file = fixture.file(path);
    let start = source.find("store.put").expect("instance call") + "store.".len();
    let site = ResolvedReferenceSite {
        path: path.into(),
        text: "put".into(),
        range: Range {
            start_byte: start,
            end_byte: start + "put".len(),
            start_line: 0,
            end_line: 0,
        },
        focus_start_byte: start,
        focus_end_byte: start + "put".len(),
    };
    let outcome = complete(resolve_java_definition_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: None,
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {},
    ));
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert_eq!(outcome.definitions[0].fq_name(), "p.Store.put");
}

#[test]
fn java_native_point_rejects_source_mismatch() {
    let (fixture, analyzer) = fixture();
    let file = fixture.file(CALLER_PATH);
    let site = site(CALLER);
    let outcome = complete(resolve_java_definition_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source: "class Changed { Target field; }",
            tree: None,
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {},
    ));
    assert_eq!(outcome.status, DefinitionLookupStatus::Unavailable);
    assert!(outcome.definitions.is_empty());
    assert_eq!(outcome.diagnostics[0].kind, "native_source_mismatch");
}

#[test]
fn java_native_point_obeys_cancellation_and_budget() {
    let (fixture, analyzer) = fixture();
    let file = fixture.file(CALLER_PATH);
    let site = site(CALLER);
    assert_cancellation_and_budget(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source: CALLER,
            tree: None,
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        |query, after_open| resolve_java_definition_bounded(query, after_open),
    );
}

#[test]
fn java_native_point_provider_change_withdraws_old_package_target() {
    let (fixture, _disk) = fixture();
    let provider = fixture.file(PROVIDER_PATH);
    provider
        .write("package moved; public class Target {}")
        .expect("move the provider package on disk");
    // The saved edit is a new session, not a request clone: a clone keeps the
    // snapshot it indexed, so it would answer from the pre-move provider.
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    assert!(!analyzer.declarations(&provider).is_empty());
    let file = fixture.file(CALLER_PATH);
    let site = site(CALLER);
    let outcome = complete(resolve_java_definition_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source: CALLER,
            tree: None,
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {},
    ));
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Incomplete,
        "{outcome:?}"
    );
    assert!(outcome.definitions.is_empty(), "{outcome:?}");
}

#[test]
fn java_native_point_projects_local_and_parameter_ranges_from_selected_rows() {
    use brokk_bifrost_core::analyzer::model::DeclarationKind;
    for (source, kind) in [
        (
            "class Use { int f(int target) { return target; } }",
            DeclarationKind::Parameter,
        ),
        (
            "class Use { int[] f(int... target) { return target; } }",
            DeclarationKind::Parameter,
        ),
        (
            "class Use { int f() { int target=1; return target; } }",
            DeclarationKind::LocalVariable,
        ),
    ] {
        let fixture = InlineTestProject::with_language(Language::Java)
            .file(CALLER_PATH, source)
            .build();
        let file = fixture.file(CALLER_PATH);
        for selected in [source.to_owned(), format!("// edited\n{source}")] {
            file.write(&selected).expect("write the selected source");
            // A saved edit reaches the analyzer through a new session; a
            // request clone would keep the snapshot it indexed before the save.
            let analyzer = prepared_java_analyzer(fixture.project_dyn());
            assert!(!analyzer.declarations(&file).is_empty());
            let start_byte = selected.rfind("target").unwrap();
            let line = selected[..start_byte]
                .bytes()
                .filter(|byte| *byte == b'\n')
                .count();
            let site = ResolvedReferenceSite {
                path: CALLER_PATH.into(),
                text: "target".into(),
                range: Range {
                    start_byte,
                    end_byte: start_byte + 6,
                    start_line: line,
                    end_line: line,
                },
                focus_start_byte: start_byte,
                focus_end_byte: start_byte + 6,
            };
            let outcome = complete(resolve_java_definition_bounded(
                BoundedReceiverQuery {
                    analyzer: &analyzer,
                    file: &file,
                    source: &selected,
                    tree: None,
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                },
                || {},
            ));
            assert!(
                matches!(
                    outcome.status,
                    DefinitionLookupStatus::Resolved | DefinitionLookupStatus::Incomplete
                ),
                "{outcome:?}"
            );
            assert!(
                outcome.definitions.is_empty(),
                "a lexical binder is not a workspace unit: {outcome:?}"
            );
            let lexical = outcome
                .lexical_definition
                .expect("selected lexical declaration");
            assert_eq!(lexical.identifier, "target");
            assert_eq!(lexical.kind, kind);
            assert_eq!(lexical.source_file.as_ref(), Some(&file));
            assert_eq!(
                lexical.name_range.start_byte,
                selected.find("target").unwrap()
            );
            assert_eq!(
                &selected[lexical.name_range.start_byte..lexical.name_range.end_byte],
                "target"
            );
            assert!(lexical.declaration_range.start_byte <= lexical.name_range.start_byte);
            assert!(lexical.declaration_range.end_byte >= lexical.name_range.end_byte);
        }
    }
}

#[test]
fn java_native_point_withdraws_answer_when_provider_changes_after_open() {
    let (fixture, disk) = fixture();
    let analyzer = disk;
    let file = fixture.file(CALLER_PATH);
    let provider = fixture.file(PROVIDER_PATH);
    let site = site(CALLER);
    let outcome = complete(resolve_java_definition_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source: CALLER,
            tree: None,
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {
            provider
                .write("package moved; public class Target {}")
                .expect("move the provider package during the query");
        },
    ));
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Unavailable,
        "{outcome:?}"
    );
    assert!(outcome.definitions.is_empty(), "{outcome:?}");
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|reason| reason.kind == "native_stale"),
        "{outcome:?}"
    );
}

#[test]
fn java_native_type_retains_imported_nominal_and_primitive_results() {
    use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus;
    for (source, expected) in [
        (CALLER, "dep.Target"),
        (
            "package use; class Use { int f(int Target) { return Target; } }",
            "int",
        ),
    ] {
        let fixture = InlineTestProject::with_language(Language::Java)
            .file("pom.xml", "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>types</artifactId><version>1</version></project>")
            .file(CALLER_PATH, source)
            .file(PROVIDER_PATH, "package dep; public class Target {}")
            .build();
        let analyzer = prepared_java_analyzer(fixture.project_dyn());
        let file = fixture.file(CALLER_PATH);
        let site = site(source);
        let result = resolve_java_type_bounded(
            BoundedReceiverQuery {
                analyzer: &analyzer,
                file: &file,
                source,
                tree: None,
                site: &site,
                budget: ReceiverAnalysisBudget::default(),
                cancellation: None,
            },
            || {},
        );
        let BoundedResolution::Complete { value, work } = result else {
            panic!("{result:?}")
        };
        assert!(work.scope_nodes > 0);
        assert!(
            matches!(
                value.status,
                TypeLookupStatus::Resolved | TypeLookupStatus::Incomplete
            ),
            "{value:?}"
        );
        assert_eq!(value.types.len(), 1, "{value:?}");
        assert_eq!(value.types[0].fqn, expected);
        if expected == "int" {
            assert!(value.types[0].definitions.is_empty());
        } else {
            assert_eq!(value.types[0].definitions.len(), 1);
            assert_eq!(
                value.types[0].definitions[0].source(),
                &fixture.file(PROVIDER_PATH)
            );
            assert_eq!(
                value.status,
                TypeLookupStatus::Resolved,
                "unique selected single-type import proves the workspace declaration"
            );
        }
    }
}

#[test]
fn java_generic_field_type_does_not_use_go_positional_substitution() {
    use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus;

    let source = "package use; class Box<T> { T value; } class Use { String read(Box<String> box) { return box.value; } }";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file("pom.xml", "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>generic-parity</artifactId><version>1</version></project>")
        .file(CALLER_PATH, source)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let file = fixture.file(CALLER_PATH);
    let site = site_at(CALLER_PATH, source, "box.value", "value");
    let result = resolve_java_type_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: None,
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {},
    );
    let BoundedResolution::Complete { value, .. } = result else {
        panic!("{result:?}")
    };
    assert_eq!(value.status, TypeLookupStatus::Incomplete, "{value:?}");
    assert!(value.types.is_empty(), "{value:?}");
}

#[test]
fn java_native_type_preserves_cancellation_budget_and_source_admission() {
    use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus;
    let (fixture, analyzer) = fixture();
    let file = fixture.file(CALLER_PATH);
    let site = site(CALLER);
    let query = BoundedReceiverQuery {
        analyzer: &analyzer,
        file: &file,
        source: CALLER,
        tree: None,
        site: &site,
        budget: ReceiverAnalysisBudget::default(),
        cancellation: None,
    };
    assert_cancellation_and_budget(query, |query, after_open| {
        resolve_java_type_bounded(query, after_open)
    });
    let result = resolve_java_type_bounded(
        BoundedReceiverQuery {
            source: "class Changed {}",
            ..query
        },
        || {},
    );
    let BoundedResolution::Complete { value, .. } = result else {
        panic!("{result:?}")
    };
    assert_eq!(value.status, TypeLookupStatus::Unavailable);
    assert!(value.types.is_empty());
    assert!(
        value
            .diagnostics
            .iter()
            .any(|reason| reason.kind == "native_source_mismatch")
    );
}

fn site_at(path: &str, source: &str, anchor: &str, needle: &str) -> ResolvedReferenceSite {
    let anchor_start = source.find(anchor).expect("anchor");
    let start_byte = anchor_start
        + source[anchor_start..]
            .find(needle)
            .expect("needle after anchor");
    let end_byte = start_byte + needle.len();
    let line = source[..start_byte]
        .bytes()
        .filter(|byte| *byte == b'\n')
        .count();
    ResolvedReferenceSite {
        path: path.into(),
        text: needle.into(),
        range: Range {
            start_byte,
            end_byte,
            start_line: line,
            end_line: line,
        },
        focus_start_byte: start_byte,
        focus_end_byte: end_byte,
    }
}

#[test]
fn java_native_single_type_import_split_returns_both_readings() {
    let caller = "package bench;\nimport bench.mod00000.Module00000;\npublic class BenchTest { public int total() { return new Module00000().changed(1); } }\n";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file(
            "bench/mod00000.java",
            "package bench; public class mod00000 { public static class Module00000 { public int changed(int value) { return value; } } }",
        )
        .file(
            "bench/mod00000/Module00000.java",
            "package bench.mod00000; public class Module00000 { public int changed(int value) { return value; } }",
        )
        .file("bench/BenchTest.java", caller)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let file = fixture.file("bench/BenchTest.java");
    let site = site_at(
        "bench/BenchTest.java",
        caller,
        "new Module00000",
        "Module00000",
    );
    let outcome = complete(resolve_java_definition_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source: caller,
            tree: None,
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {},
    ));
    // The two source shapes are distinct exact targets, so their ambiguity is
    // reportable even though the external inventory remains open.
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Ambiguous,
        "{outcome:?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "incomplete_binding"),
        "{outcome:?}"
    );
    assert_eq!(outcome.definitions.len(), 2, "{outcome:?}");
}

#[test]
fn java_native_mirrored_single_type_import_collapses_same_declaration_shape() {
    let caller = "package bench;\nimport bench.mod00000.Module00000;\npublic class BenchTest { public int total() { return new Module00000().changed(1); } }\n";
    let module = "package bench.mod00000; public class Module00000 { public int changed(int value) { return value; } }";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file("pom.xml", "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>mirrored-import</artifactId><version>1</version></project>")
        .file("src/main/java/guava/bench/mod00000/Module00000.java", module)
        .file("src/test/java/android/bench/mod00000/Module00000.java", module)
        .file("src/main/java/bench/BenchTest.java", caller)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let path = "src/main/java/bench/BenchTest.java";
    let file = fixture.file(path);
    let site = site_at(path, caller, "new Module00000", "Module00000");
    let outcome = complete(resolve_java_definition_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source: caller,
            tree: None,
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {},
    ));
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert!(
        outcome
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.kind != "incomplete_binding"),
        "{outcome:?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.kind != "java-source-access-open"),
        "the main source set excludes the test declaration and establishes a unique import: {outcome:?}"
    );
}

#[test]
fn java_native_scoped_external_type_uses_ast_qualifier_boundary() {
    let source = "package app; public class UseValue { private com.google.protobuf.Value value; }";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file("app/Value.java", "package app; public class Value {}")
        .file("app/UseValue.java", source)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let path = "app/UseValue.java";
    let file = fixture.file(path);
    let site = site_at(path, source, "Value value", "Value");
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_java::LANGUAGE.into())
        .expect("Java grammar must load");
    let tree = parser.parse(source, None).expect("Java source must parse");
    let outcome = complete(resolve_java_definition_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: Some(&tree),
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {},
    ));

    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "{outcome:?}"
    );
    assert!(outcome.definitions.is_empty(), "{outcome:?}");
    let boundary = outcome
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.kind == "java_scoped_type_external_boundary")
        .expect("scoped external type boundary");
    assert!(boundary.message.contains("com.google.protobuf.Value"));
    assert!(
        boundary.claim.as_ref().is_some_and(|claim| claim
            .subjects
            .iter()
            .any(|subject| subject == "com.google.protobuf.Value")),
        "{outcome:?}"
    );
}

#[test]
fn java_native_scoped_missing_type_in_workspace_package_is_not_external() {
    let source = "package app; public class UseMissing { private app.Missing value; }";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file("app/Known.java", "package app; public class Known {}")
        .file("app/UseMissing.java", source)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let path = "app/UseMissing.java";
    let file = fixture.file(path);
    let site = site_at(path, source, "Missing value", "Missing");
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_java::LANGUAGE.into())
        .expect("Java grammar must load");
    let tree = parser.parse(source, None).expect("Java source must parse");
    let outcome = complete(resolve_java_definition_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: Some(&tree),
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {},
    ));

    assert_ne!(
        outcome.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "{outcome:?}"
    );
}

fn native_java_definition_at(
    path: &str,
    source: &str,
    anchor: &str,
    needle: &str,
) -> DefinitionLookupOutcome {
    let fixture = InlineTestProject::with_language(Language::Java)
        .file(path, source)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let file = fixture.file(path);
    let site = site_at(path, source, anchor, needle);
    complete(resolve_java_definition_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: None,
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {},
    ))
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22701: a Java varargs parameter that was not last panicked lowering for every file in the workspace"
)]
fn java_native_nonfinal_varargs_do_not_block_other_files() {
    const BROKEN_PATH: &str = "src/main/java/use/Broken.java";
    let definition = |broken: &str, path: &str, source: &str, site: ResolvedReferenceSite| {
        let fixture = InlineTestProject::with_language(Language::Java)
            .file(CALLER_PATH, CALLER)
            .file(PROVIDER_PATH, "package dep; public class Target {}")
            .file(BROKEN_PATH, broken)
            .build();
        let analyzer = prepared_java_analyzer(fixture.project_dyn());
        complete(resolve_java_definition_bounded(
            BoundedReceiverQuery {
                analyzer: &analyzer,
                file: &fixture.file(path),
                source,
                tree: None,
                site: &site,
                budget: ReceiverAnalysisBudget::default(),
                cancellation: None,
            },
            || {},
        ))
    };
    let method =
        "package use; class Broken { static void f(int... a, int b) {} void g() { f(1, 2); } }";
    for broken in [
        method,
        "package use; class Broken { Broken(int... a, int b) {} }",
        "package use; record Broken(int... a, int b) {}",
    ] {
        let outcome = definition(broken, CALLER_PATH, CALLER, site(CALLER));
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Resolved,
            "{broken}: {outcome:?}"
        );
        assert_eq!(outcome.definitions.len(), 1, "{broken}: {outcome:?}");
        assert_eq!(outcome.definitions[0].fq_name(), "dep.Target");
    }
    // The invalid signature stays the target, but the call is not proven.
    let call = definition(
        method,
        BROKEN_PATH,
        method,
        site_at(BROKEN_PATH, method, "f(1, 2)", "f"),
    );
    assert_eq!(call.status, DefinitionLookupStatus::Incomplete, "{call:?}");
    assert_eq!(call.definitions.len(), 1, "{call:?}");
    assert!(
        call.diagnostics.iter().any(|diagnostic| {
            diagnostic.kind == "UnsupportedCallApplicability"
                && diagnostic.message.contains(r#""spelling":"a""#)
        }),
        "{call:?}"
    );
}

#[test]
fn java_native_bounded_type_parameter_retains_its_selected_bound_member() {
    let source = "package p; interface Node { Node child(); } class Tree<T extends Node> { void walk(T value) { value.child(); } }";
    let outcome = native_java_definition_at("src/p/Tree.java", source, "value.child()", "child");
    // `child()` is a zero-argument exact match on the indexed interface, so a
    // proven exact selection on an indexed owner closes the owner's ancestor
    // frontier: an implicit-root member of the same signature is overridden by
    // `Node.child`, and one of any other shape is not applicable.
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "a proven exact selection on an indexed owner closes the owner's ancestor frontier: {outcome:?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert_eq!(outcome.definitions[0].fq_name(), "p.Node.child");
}

#[test]
fn java_native_local_type_is_visible_after_its_declaration() {
    let source = "package p; class Owner { Object make() { class Local { Local value; } Local value = new Local(); return value; } }";
    let outcome = native_java_definition_at("src/p/Owner.java", source, "Local value =", "Local");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    let self_reference =
        native_java_definition_at("src/p/Owner.java", source, "Local value;", "Local");
    assert_eq!(
        self_reference.status,
        DefinitionLookupStatus::Resolved,
        "{self_reference:?}"
    );
    assert_eq!(self_reference.definitions.len(), 1, "{self_reference:?}");
}

#[test]
fn java_native_enum_switch_label_uses_the_selector_enum_owner() {
    let source = "package p; enum State { IDLE, BUSY } class Owner { int pick(State state) { switch (state) { case IDLE: return 1; default: return 0; } } }";
    let outcome = native_java_definition_at("src/p/Owner.java", source, "case IDLE", "IDLE");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
}

#[brokk_bifrost_test_macros::hardwon(
    "d1238c7e808b: Separately covers arrow-switch AST shape and verifies the selected enum constant identity"
)]
#[test]
fn java_native_arrow_switch_label_uses_the_selector_enum_owner() {
    let source = "package p; enum State { IDLE, BUSY } class Owner { int pick(State state) { return switch (state) { case IDLE -> 1; default -> 0; }; } }";
    let outcome = native_java_definition_at("src/p/Owner.java", source, "case IDLE", "IDLE");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert!(
        outcome.definitions[0].fq_name().ends_with("p.State.IDLE"),
        "{outcome:?}"
    );
}

#[test]
fn java_native_switch_enum_label_beats_same_named_imported_type() {
    let path = "src/main/java/demo/Router.java";
    let source = "package demo;\nimport demo.spi.FAST;\nclass Router {\n    enum Mode { FAST, SLOW }\n    int pick(Mode mode, FAST marker) {\n        switch (mode) {\n            case FAST: return marker.hashCode();\n            default: return 0;\n        }\n    }\n}\n";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file("pom.xml", "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>switch-labels</artifactId><version>1</version></project>")
        .file(path, source)
        .file(
            "src/main/java/demo/spi/FAST.java",
            "package demo.spi; public class FAST {}",
        )
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    ensure_workspace_resolution(&workspace);
    let analyzer = workspace.analyzer();
    let file = fixture.file(path);
    let site = site_at(path, source, "case FAST:", "FAST");
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_java::LANGUAGE.into())
        .expect("Java grammar must load");
    let tree = parser.parse(source, None).expect("Java source must parse");
    let outcome = complete(resolve_java_definition_bounded(
        BoundedReceiverQuery {
            analyzer,
            file: &file,
            source,
            tree: Some(&tree),
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {},
    ));
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert!(
        outcome.definitions[0]
            .fq_name()
            .ends_with("demo.Router.Mode.FAST"),
        "{outcome:?}"
    );
}

#[brokk_bifrost_test_macros::hardwon(
    "211faf231fb6: a Java type pattern was not lowered as a type reference"
)]
#[test]
fn java_native_switch_type_pattern_keeps_its_type_reference() {
    let source = "package p; class Circle {} class Owner { int pick(Object value) { return switch (value) { case Circle circle -> 1; default -> 0; }; } }";
    let outcome =
        native_java_definition_at("src/p/Owner.java", source, "case Circle circle", "Circle");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
}

#[brokk_bifrost_test_macros::hardwon(
    "211faf231fb6: a this-field switch selector used the enum type declared for that field"
)]
#[test]
fn java_native_this_field_switch_selector_uses_its_declared_enum_type() {
    let source = "package p; enum State { IDLE, BUSY } class Owner { State state; int pick() { return switch (this.state) { case IDLE -> 1; default -> 0; }; } }";
    let outcome = native_java_definition_at("src/p/Owner.java", source, "case IDLE", "IDLE");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert!(
        outcome.definitions[0].fq_name().ends_with("p.State.IDLE"),
        "{outcome:?}"
    );
}

#[test]
fn java_native_synchronized_expression_resolves_an_inherited_field() {
    let source = "package p; class SyncObject { final Object mutex; } class SyncCollection extends SyncObject { void run() { synchronized (mutex) { } } }";
    let outcome =
        native_java_definition_at("src/p/Sync.java", source, "synchronized (mutex", "mutex");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
}

#[test]
fn java_native_static_import_boundary_names_the_imported_owner() {
    let source =
        "package use; import static com.external.Owner.lint; class Use { void run() { lint(); } }";
    let outcome = native_java_definition_at("src/use/Use.java", source, "lint()", "lint");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "{outcome:?}"
    );
    let diagnostic = outcome
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.kind == "java_static_import_external_boundary")
        .expect("the external static import boundary is reported");
    let claim = diagnostic.claim.as_ref().expect("structured import claim");
    assert_eq!(claim.subjects, vec!["com.external.Owner.lint".to_string()]);
}

#[brokk_bifrost_test_macros::hardwon(
    "d1238c7e808b: A real package-collision fixture proves an external static import remains authoritative over a local same-package declaration"
)]
#[test]
fn java_native_static_import_keeps_external_owner_authoritative() {
    let caller = "package butterknife.lint; import static com.android.tools.lint.checks.infrastructure.TestLintTask.lint; class InvalidR2UsageDetectorTest { void run() { lint().run(); } }";
    let registry = "package butterknife.lint; public class LintRegistry { public String name() { return \"butterknife\"; } }";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file(
            "butterknife-lint/src/test/java/butterknife/lint/InvalidR2UsageDetectorTest.java",
            caller,
        )
        .file(
            "butterknife-lint/src/main/java/butterknife/lint/LintRegistry.java",
            registry,
        )
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let file = fixture
        .file("butterknife-lint/src/test/java/butterknife/lint/InvalidR2UsageDetectorTest.java");
    let site = site_at(
        "butterknife-lint/src/test/java/butterknife/lint/InvalidR2UsageDetectorTest.java",
        caller,
        "lint().run()",
        "lint",
    );
    let outcome = complete(resolve_java_definition_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source: caller,
            tree: None,
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {},
    ));
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "{outcome:?}"
    );
    let claim = outcome
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.kind == "java_static_import_external_boundary")
        .and_then(|diagnostic| diagnostic.claim.as_ref())
        .expect("the external static import owns the boundary claim");
    assert_eq!(
        claim.subjects,
        vec!["com.android.tools.lint.checks.infrastructure.TestLintTask.lint".to_string()]
    );
}

#[brokk_bifrost_test_macros::hardwon(
    "d1238c7e808b: Checks the distinct java.* static-import boundary and exact owner claim for a nested call expression"
)]
#[test]
fn java_native_static_import_of_jdk_method_keeps_owner_authority() {
    let source = "package app; import static java.net.URLDecoder.decode; class App { String source() { return \"x\"; } void sink(String value) {} void run() { sink(decode(source(), \"UTF-8\")); } }";
    let outcome =
        native_java_definition_at("src/app/App.java", source, "decode(source()", "decode");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "{outcome:?}"
    );
    let claim = outcome
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.kind == "java_static_import_external_boundary")
        .and_then(|diagnostic| diagnostic.claim.as_ref())
        .expect("the JDK static import owns the boundary claim");
    assert_eq!(
        claim.subjects,
        vec!["java.net.URLDecoder.decode".to_string()]
    );
}

#[brokk_bifrost_test_macros::hardwon(
    "d1238c7e808b: Maven source-root metadata closes source access and a cross-file inherited method resolves to the base declaration"
)]
#[test]
fn java_native_inherited_member_query_keeps_the_selected_base_declaration() {
    const POM: &str = "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>inherited</artifactId><version>1</version></project>";
    let caller =
        "package app; import pkg.Child; class UseChild { void call(Child child) { child.run(); } }";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file("pom.xml", POM)
        .file(
            "src/main/java/pkg/Base.java",
            "package pkg; public class Base { public void run() {} }",
        )
        .file(
            "src/main/java/pkg/Child.java",
            "package pkg; public class Child extends Base {}",
        )
        // Non-Go ownership proofs remain Unknown, including same-name decoys.
        .file(
            "src/main/java/pkg/Decoy.java",
            "package pkg; public class Decoy { public void run() {} }",
        )
        .file("src/main/java/app/UseChild.java", caller)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let file = fixture.file("src/main/java/app/UseChild.java");
    let site = site_at(
        "src/main/java/app/UseChild.java",
        caller,
        "child.run()",
        "run",
    );
    let outcome = complete(resolve_java_definition_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source: caller,
            tree: None,
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {},
    ));
    assert!(
        outcome
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.kind != "java-source-access-open"),
        "the Maven source root closes source access: {outcome:?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert!(
        outcome.definitions[0].fq_name().ends_with("pkg.Base.run"),
        "{outcome:?}"
    );
}

#[brokk_bifrost_test_macros::hardwon(
    "d1238c7e808b: One fixture checks ownership for both a named local class field and an anonymous-class field"
)]
#[test]
fn java_native_local_field_stays_in_its_declaring_type_scope() {
    let source = "package p; class Owner { int outer; Object make() { class Local { int local; int read() { return local; } } return new Object() { int marker; int read() { return marker; } }; } }";
    let local = native_java_definition_at("src/p/Owner.java", source, "return local", "local");
    assert_eq!(local.status, DefinitionLookupStatus::Resolved, "{local:?}");
    assert_eq!(local.definitions.len(), 1, "{local:?}");
    assert!(
        local.definitions[0].short_name().contains("Local.local"),
        "{local:?}"
    );

    let anonymous =
        native_java_definition_at("src/p/Owner.java", source, "return marker", "marker");
    assert_eq!(
        anonymous.status,
        DefinitionLookupStatus::Resolved,
        "{anonymous:?}"
    );
    assert_eq!(anonymous.definitions.len(), 1, "{anonymous:?}");
    assert!(
        anonymous.definitions[0].short_name().contains("$anon$"),
        "{anonymous:?}"
    );
}

#[brokk_bifrost_test_macros::hardwon(
    "d1238c7e808b: Checks nested anonymous owner qualification and enum field ownership as separate nested type forms"
)]
#[test]
fn java_native_nested_anonymous_and_enum_fields_keep_their_owners() {
    let nested = "package p; class Owner { Object make() { return new Object() { Object nested() { return new Object() { int leaf; int read() { return leaf; } }; } }; } }";
    let nested_outcome =
        native_java_definition_at("src/p/Owner.java", nested, "return leaf", "leaf");
    assert_eq!(
        nested_outcome.status,
        DefinitionLookupStatus::Resolved,
        "{nested_outcome:?}"
    );
    assert_eq!(nested_outcome.definitions.len(), 1, "{nested_outcome:?}");
    assert!(
        nested_outcome.definitions[0]
            .short_name()
            .matches("$anon$")
            .count()
            >= 2,
        "{nested_outcome:?}"
    );

    let enumeration = "package p; enum State { READY; private final int marker = 1; int read() { return marker; } }";
    let enum_outcome =
        native_java_definition_at("src/p/State.java", enumeration, "return marker", "marker");
    assert_eq!(
        enum_outcome.status,
        DefinitionLookupStatus::Resolved,
        "{enum_outcome:?}"
    );
    assert_eq!(enum_outcome.definitions.len(), 1, "{enum_outcome:?}");
    assert!(
        enum_outcome.definitions[0]
            .short_name()
            .ends_with("State.marker"),
        "{enum_outcome:?}"
    );
}

#[test]
fn java_native_point_resolves_nested_unqualified_same_class_calls() {
    let source = "class Token {} class Other {} class App { static Token source() { return null; } static void sink(Token value) {} static void sink(Other value) {} void run() { sink(source()); } }";
    let path = "src/App.java";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file(path, source)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let file = fixture.file(path);
    let resolve_at = |needle: &str, method: &str| {
        let start_byte = source.rfind(needle).expect("call site");
        let site = ResolvedReferenceSite {
            path: path.into(),
            text: method.into(),
            range: Range {
                start_byte,
                end_byte: start_byte + method.len(),
                start_line: 0,
                end_line: 0,
            },
            focus_start_byte: start_byte,
            focus_end_byte: start_byte + method.len(),
        };
        complete(resolve_java_definition_bounded(
            BoundedReceiverQuery {
                analyzer: &analyzer,
                file: &file,
                source,
                tree: None,
                site: &site,
                budget: ReceiverAnalysisBudget::default(),
                cancellation: None,
            },
            || {},
        ))
    };

    let source_call = resolve_at("source());", "source");
    let sink_call = resolve_at("sink(source())", "sink");
    assert_eq!(
        source_call.status,
        DefinitionLookupStatus::Resolved,
        "{source_call:?}"
    );
    assert_eq!(source_call.definitions[0].fq_name(), "App.source");
    assert_eq!(
        sink_call.status,
        DefinitionLookupStatus::Resolved,
        "{sink_call:?}"
    );
    let [sink] = sink_call.definitions.as_slice() else {
        panic!("nested source-call result selects one sink overload: {sink_call:?}");
    };
    let ranges = analyzer.ranges_of(sink);
    let [range] = ranges.as_slice() else {
        panic!("one sink declaration range: {sink:?}");
    };
    assert!(
        source[range.start_byte..].starts_with("static void sink(Token"),
        "the nested call result selects the Token formal: {sink_call:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "bd1ff8564f48: a qualified inner creation actual must not borrow an imported top-level type"
)]
fn java_native_nested_creation_actual_never_borrows_an_imported_type() {
    let source = r#"import decoy.Input;
        class Holder { class Input { Input(byte[] bytes) {} } }
        class Types { static class Nested { Nested() {} } }
        class Stream { Stream(Object input) {} }
        class Use {
            void imported(Input value) { new Stream(value); }
            void typeQualified() { new Stream(new Types.Nested()); }
            void known(Holder holder, byte[] bytes) { new Stream(holder.new Input(bytes)); }
            void unknownArgument(Holder holder, Missing bytes) { new Stream(holder.new Input(bytes)); }
            void unknown(Missing holder, byte[] bytes) { new Stream(holder.new Input(bytes)); }
        }"#;
    let fixture = InlineTestProject::with_language(Language::Java)
        .file("Use.java", source)
        .file(
            "decoy/Input.java",
            "package decoy; public class Input { public Input(byte[] bytes) {} }",
        )
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let file = fixture.file("Use.java");
    let tree = brokk_bifrost_jvm::java::declarations::parse_tree(source)
        .expect("nested construction fixture parses");
    let mut pending = vec![tree.root_node()];
    let mut creations = Vec::new();
    while let Some(node) = pending.pop() {
        if node.kind() == "object_creation_expression"
            && node.child_by_field_name("type").is_some_and(|ty| {
                ty.utf8_text(source.as_bytes()).expect("fixture type") == "Stream"
            })
        {
            let actual = node
                .child_by_field_name("arguments")
                .and_then(|arguments| arguments.named_child(0))
                .expect("one actual");
            let mut ancestor = node.parent();
            while let Some(parent) = ancestor {
                if parent.kind() == "method_declaration" {
                    let method = parent.child_by_field_name("name").expect("fixture method");
                    creations.push((
                        method
                            .utf8_text(source.as_bytes())
                            .expect("fixture method name"),
                        actual,
                    ));
                    break;
                }
                ancestor = parent.parent();
            }
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    assert_eq!(creations.len(), 5, "one Stream actual in each method");
    let actual_type = |method: &str| {
        let (_, expression) = creations
            .iter()
            .find(|(name, _)| *name == method)
            .expect("fixture actual");
        let expression = *expression;
        let site = ResolvedReferenceSite {
            path: file.to_string(),
            text: expression
                .utf8_text(source.as_bytes())
                .expect("fixture actual")
                .into(),
            range: Range {
                start_byte: expression.start_byte(),
                end_byte: expression.end_byte(),
                start_line: expression.start_position().row + 1,
                end_line: expression.end_position().row + 1,
            },
            focus_start_byte: expression.start_byte(),
            focus_end_byte: expression.end_byte(),
        };
        let scope = AnalyzerQueryScope::new(&analyzer);
        let query = BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: Some(&tree),
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        };
        let (callee, ordinal) = java_native_argument_projection(expression).expect("outer actual");
        let callee_site = java_native_reference_site_at_node(query, callee).expect("outer callee");
        let argument_query = BoundedReceiverQuery {
            site: &callee_site,
            ..query
        };
        let stored = brokk_bifrost_analysis::analyzer::native_points::resolve_native_call_argument_type_bounded(
            &analyzer.inner,
            argument_query,
            ordinal,
            |operation, path, cancellation| prepare_context(&analyzer, &analyzer, operation, path, cancellation),
            || {},
        );
        if let BoundedResolution::Complete { value, .. } = &stored {
            eprintln!("nested {method} stored argument: {:?}", value.value_types);
        }
        let actual = java_native_argument_type(
            &analyzer,
            query,
            scope.token(),
            expression,
            &mut ReceiverAnalysisWork::default(),
            None,
        )
        .expect("conversion fixture finishes");
        let value_site = java_native_receiver_type_site_node(expression).expect("value site");
        let direct = java_native_expression_value_type_at_node(query, value_site)
            .expect("the expression query completes");
        eprintln!("nested {method} direct value: {:?}", direct.value_types);
        if method == "typeQualified" {
            let BoundedResolution::Complete { value: stored, .. } = stored else {
                panic!("type-qualified stored argument did not finish");
            };
            for outcome in [&stored.value_types, &direct.value_types] {
                assert_eq!(
                    outcome.status,
                    brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus::Resolved,
                    "{outcome:?}"
                );
                let candidates = outcome
                    .types
                    .iter()
                    .map(|ty| ty.fqn.as_str())
                    .collect::<Vec<_>>();
                assert_eq!(candidates, ["Types.Nested"], "{outcome:?}");
                // JLS 6.4.2: the unique source type answers the qualified-prefix obligation.
                assert!(outcome.diagnostics.is_empty(), "{outcome:?}");
            }
        }
        assert_eq!(
            direct.static_type, actual,
            "expression and actual coordinates retain the same static type: {method}"
        );
        actual
    };
    let imported = actual_type("imported");
    let type_qualified = actual_type("typeQualified");
    let known_owner = actual_type("known");
    let unknown_argument = actual_type("unknownArgument");
    let unknown_owner = actual_type("unknown");
    eprintln!(
        "nested actual types: imported={imported:?}, known_owner={known_owner:?}, unknown_owner={unknown_owner:?}"
    );
    assert!(
        imported.is_some(),
        "the explicitly typed imported control has a static type"
    );
    assert!(
        known_owner.is_some() && known_owner != imported,
        "the known enclosing instance supplies Holder.Input, never the imported Input: {known_owner:?}"
    );
    // The selected type frontier discharges the qualified-prefix obligation (JLS 6.4.2).
    assert!(
        type_qualified.is_some() && type_qualified != imported && type_qualified != known_owner,
        "a type-qualified creation never borrows either Input type: {type_qualified:?}"
    );
    // #5344: both focused selectors must finish, not just retain the right target.
    let creation = source
        .find("new Types.Nested()")
        .expect("qualified creation");
    for (offset, name, expected) in [
        ("new ".len(), "Types", "Types"),
        ("new Types.".len(), "Nested", "Types.Nested.Nested"),
    ] {
        let resolved = native_evidence_at(&analyzer, &file, source, creation + offset, name.len());
        assert_eq!(
            resolved.outcome.status,
            DefinitionLookupStatus::Resolved,
            "{resolved:?}"
        );
        let targets = resolved
            .outcome
            .definitions
            .iter()
            .map(|definition| definition.fq_name())
            .collect::<Vec<_>>();
        assert_eq!(targets, [expected], "{resolved:?}");
    }
    assert_eq!(
        unknown_argument, known_owner,
        "unknown constructor applicability cannot erase the known created type"
    );
    assert!(
        unknown_owner.is_none(),
        "an unknown enclosing instance must not supply an imported type: {unknown_owner:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "0242909d77ed: Java census G01 (2026-10-15) declaration names were reported as unavailable references"
)]
fn java_census_g01_declaration_name_is_not_a_reference() {
    let source = "class App { void declared() {} }";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file("App.java", source)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let answer = native_evidence_at(
        &analyzer,
        &fixture.file("App.java"),
        source,
        source.find("declared").unwrap(),
        "declared".len(),
    );
    assert_eq!(
        answer.outcome.status,
        DefinitionLookupStatus::NoDefinition,
        "{answer:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "0242909d77ed: Java census G02 (2026-10-15) import binders had no queryable native reference"
)]
fn java_census_g02_import_target_has_a_native_reference() {
    // A canonical import must not follow the same-file type named `dep`.
    let source = format!("{CALLER} class dep {{ static class Target {{}} }}");
    let fixture = InlineTestProject::with_language(Language::Java)
        .file("pom.xml", "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>native-point</artifactId><version>1</version></project>")
        .file(CALLER_PATH, source.as_str())
        .file(PROVIDER_PATH, "package dep; public class Target {}")
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let answer = native_evidence_at(
        &analyzer,
        &fixture.file(CALLER_PATH),
        &source,
        source.find("Target").unwrap(),
        "Target".len(),
    );
    assert_eq!(
        answer.outcome.status,
        DefinitionLookupStatus::Resolved,
        "{answer:?}"
    );
    assert_eq!(answer.outcome.definitions[0].fq_name_str(), "dep.Target");
    let prefix = native_evidence_at(
        &analyzer,
        &fixture.file(CALLER_PATH),
        &source,
        source.find("dep.Target").unwrap(),
        "dep".len(),
    );
    assert_eq!(
        prefix.outcome.status,
        DefinitionLookupStatus::NoDefinition,
        "the canonical package prefix must not select the lexical dep class: {prefix:?}",
    );
    assert_eq!(
        answer
            .outcome
            .reference
            .as_ref()
            .map(|reference| (reference.focus_start_byte, reference.focus_end_byte,)),
        source
            .find("Target")
            .map(|start| (start, start + "Target".len())),
        "the resolved reference is the import-terminal Target: {answer:?}",
    );

    let source = "import missing.External; class App {}";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file("App.java", source)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let answer = native_evidence_at(
        &analyzer,
        &fixture.file("App.java"),
        source,
        source.find("External").unwrap(),
        "External".len(),
    );
    assert_eq!(
        answer.outcome.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "an import names an external boundary when no selected provider indexes it: {answer:?}",
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#5331: unsupported static getter aliases lost incomplete evidence"
)]
fn java_native_static_accessor_aliases_preserve_incomplete_evidence() {
    for selector in ["getAnswer", "*"] {
        let source = format!(
            "package use; import static dep.AccessorsKt.{selector}; class Use {{ int run() {{ return getAnswer(); }} }}"
        );
        let fixture = InlineTestProject::new()
            .file("pom.xml", "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>static-accessor</artifactId><version>1</version></project>")
            .file("src/main/kotlin/dep/Accessors.kt", "package dep\nval answer: Int = 42\n")
            .file(CALLER_PATH, source.as_str())
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        ensure_workspace_resolution(&workspace);
        let file = fixture.file(CALLER_PATH);
        let focus = source.rfind("getAnswer").expect("accessor call");
        let resolved = native_evidence_at(
            workspace.analyzer(),
            &file,
            &source,
            focus,
            "getAnswer".len(),
        );
        let outcome = resolved.outcome;
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Incomplete,
            "{outcome:#?}"
        );
        assert!(
            outcome.definitions.is_empty(),
            "a callable alias cannot resolve directly to a property: {outcome:#?}"
        );
        assert!(
            outcome
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.kind == "jvm-import-alias-route-open"),
            "{outcome:#?}"
        );
        assert!(
            outcome
                .diagnostics
                .iter()
                .all(|diagnostic| diagnostic.kind != "java_static_import_external_boundary"),
            "the published alias proves its owner exists: {outcome:#?}"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "085f9a4e947b: a proved Java type prefix retained package ambiguity"
)]
fn java_native_type_prefix_obscures_package_only_after_complete_lookup() {
    let source = "import absent.*; class Types { static class Nested { Nested() {} } } \
        class Open extends Missing {} class Use { \
        void known() { new Types.Nested(); } \
        void unknown() { new MissingTypes.Nested(); } \
        void hierarchy() { new Open.Nested(); } }";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file("Use.java", source)
        .file(
            "Types/Nested.java",
            "package Types; public class Nested { public Nested() {} }",
        )
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let file = fixture.file("Use.java");
    let known = source.find("new Types.Nested()").expect("known creation");
    for (offset, name, expected) in [(4, "Types", "Types"), (10, "Nested", "Types.Nested.Nested")] {
        let result = native_evidence_at(&analyzer, &file, source, known + offset, name.len());
        assert_eq!(
            result.outcome.status,
            DefinitionLookupStatus::Resolved,
            "{result:?}"
        );
        assert_eq!(result.outcome.definitions.len(), 1, "{result:?}");
        assert_eq!(
            result.outcome.definitions[0].fq_name(),
            expected,
            "{result:?}"
        );
        assert_eq!(result.outcome.definitions[0].source(), &file, "{result:?}");
    }
    let member_at = |analyzer: &JavaAnalyzer,
                     file: &brokk_bifrost_core::analyzer::model::ProjectFile,
                     creation: &str| {
        let start = source.find(creation).expect("unproved creation");
        let member = start + creation.find("Nested").expect("member identifier");
        native_evidence_at(analyzer, file, source, member, "Nested".len())
    };
    let open = member_at(&analyzer, &file, "new Open.Nested()");
    eprintln!("qualified unknown-base member: {open:?}");
    assert_eq!(
        open.outcome.status,
        DefinitionLookupStatus::Incomplete,
        "{open:?}"
    );
    let missing = member_at(&analyzer, &file, "new MissingTypes.Nested()");
    eprintln!("qualified wildcard without workspace package: {missing:?}");
    assert!(missing.outcome.definitions.is_empty(), "{missing:?}");
    assert_eq!(
        missing.outcome.status,
        DefinitionLookupStatus::Incomplete,
        "{missing:?}"
    );
    let binding = missing
        .outcome
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.kind == "incomplete_binding")
        .expect("unproved prefix retains its incompleteness reasons");
    // Continuations of an open head carry the head's protected reason.
    // See "Open heads in qualified JVM names" in the name-resolution design.
    // #8487 records the unacquired import alternatives as OpenBoundary facts
    // and carries their acquisition subjects as query obligations.
    assert_eq!(
        binding.message,
        "selected native binding is incomplete: Incomplete [OpenBoundary: semantic: external_declared_unindexed, OpenBoundary: semantic: external_declared_unindexed, UnsupportedSemantic: Use.java:1:170, UnsupportedSemantic: Use.java:1:183, UnsupportedSemantic: Use.java:1:183, UnsupportedSemantic: semantic]"
    );
    assert_eq!(
        missing
            .outcome
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.kind.as_str())
            .collect::<Vec<_>>(),
        [
            "UnsupportedCallApplicability",
            "UnsupportedSemantic",
            "UnsupportedSemantic",
            "UnsupportedSemantic",
            "jvm-package-provider-unacquired",
            "jvm-package-provider-unacquired",
            "incomplete_binding",
            "query_obligation",
            "query_obligation"
        ]
    );
    assert!(
        missing.outcome.diagnostics.iter().any(|diagnostic| {
            diagnostic.kind == "query_obligation"
                && diagnostic.message
                    == "jvm-package-provider-unacquired:absent.MissingTypes:unacquired"
        }),
        "{missing:?}"
    );
}

#[test]
fn java_native_prefix_export_uses_selected_answer_on_replay() {
    let cases = [
        (
            "unacquired competing prefix",
            "import absent.*; class Use { void go() { new MissingTypes.Nested(); } }",
            "MissingTypes",
            None,
        ),
        (
            "selected single type",
            "import absent.*; import dep.Types; class Use { void go() { new Types.Nested(); } }",
            "Types",
            Some((
                "dep/Types.java",
                "package dep; public class Types { public static class Nested { public Nested() {} } }",
            )),
        ),
        (
            "acquired package with unrelated import",
            "import other.*; class Types { static class Nested { Nested() {} } } class Use { Unrelated value; void go() { new Types.Nested(); } }",
            "Types",
            Some((
                "Types/Nested.java",
                "package Types; public class Nested { public Nested() {} }",
            )),
        ),
    ];
    for (label, source, prefix_name, provider) in cases {
        let mut project = InlineTestProject::with_language(Language::Java).file("Use.java", source);
        if let Some((path, content)) = provider {
            project = project.file(path, content);
        }
        let fixture = project.build();
        let analyzer = prepared_java_analyzer(fixture.project_dyn());
        let file = fixture.file("Use.java");
        let creation = source.find("new ").unwrap();
        let prefix_at = creation + 4;
        let child_at = source[creation..].find("Nested").unwrap() + creation;
        let read = || {
            [
                native_evidence_at(&analyzer, &file, source, prefix_at, prefix_name.len()),
                native_evidence_at(&analyzer, &file, source, child_at, "Nested".len()),
            ]
        };
        let cold = read();
        let warm = read();
        for (recipient, (before, after)) in ["prefix", "child"]
            .into_iter()
            .zip(cold.into_iter().zip(warm))
        {
            eprintln!("{label} {recipient} cold: {:?}", before.outcome);
            eprintln!("{label} {recipient} warm: {:?}", after.outcome);
            assert_eq!(
                format!("{:?}", before.outcome),
                format!("{:?}", after.outcome),
                "{label} {recipient}"
            );
            let expected = match (label, recipient) {
                ("unacquired competing prefix", "prefix") => {
                    (DefinitionLookupStatus::Incomplete, 1, 1)
                }
                ("unacquired competing prefix", "child") => {
                    (DefinitionLookupStatus::Incomplete, 4, 2)
                }
                _ => (DefinitionLookupStatus::Resolved, 0, 0),
            };
            assert_eq!(
                before.outcome.status, expected.0,
                "{label} {recipient}: {before:?}"
            );
            let binding = before
                .outcome
                .diagnostics
                .iter()
                .find(|diagnostic| diagnostic.kind == "incomplete_binding");
            let message = binding.map_or("", |diagnostic| diagnostic.message.as_str());
            assert_eq!(
                message.matches("UnsupportedSemantic:").count(),
                expected.1,
                "{label} {recipient}: {before:?}"
            );
            assert_eq!(
                message.matches("OpenBoundary:").count(),
                expected.2,
                "{label} {recipient}: {before:?}"
            );
            if (label, recipient) == ("unacquired competing prefix", "child") {
                // Continuations of an open head carry the head's protected reason.
                // See "Open heads in qualified JVM names" in the name-resolution design.
                assert_eq!(
                    message,
                    "selected native binding is incomplete: Incomplete [OpenBoundary: semantic: external_declared_unindexed, OpenBoundary: semantic: external_declared_unindexed, UnsupportedSemantic: Use.java:1:46, UnsupportedSemantic: Use.java:1:59, UnsupportedSemantic: Use.java:1:59, UnsupportedSemantic: semantic]"
                );
                assert_eq!(
                    before
                        .outcome
                        .diagnostics
                        .iter()
                        .map(|diagnostic| diagnostic.kind.as_str())
                        .collect::<Vec<_>>(),
                    [
                        "UnsupportedCallApplicability",
                        "UnsupportedSemantic",
                        "UnsupportedSemantic",
                        "UnsupportedSemantic",
                        "jvm-package-provider-unacquired",
                        "jvm-package-provider-unacquired",
                        "incomplete_binding",
                        "query_obligation",
                        "query_obligation"
                    ]
                );
                assert!(before.outcome.diagnostics.iter().any(|diagnostic| diagnostic.kind == "query_obligation" && diagnostic.message == "jvm-package-provider-unacquired:MissingTypes.Nested:unacquired"));
            }
            if label == "unacquired competing prefix" {
                assert!(before.outcome.diagnostics.iter().any(|diagnostic| diagnostic.kind == "query_obligation" && diagnostic.message == "jvm-package-provider-unacquired:absent.MissingTypes:unacquired"), "{label} {recipient}: {before:?}");
            }
            if label != "unacquired competing prefix" {
                assert!(
                    before
                        .outcome
                        .diagnostics
                        .iter()
                        .all(|diagnostic| diagnostic.kind != "query_obligation"),
                    "{label} {recipient}: {before:?}"
                );
            }
        }
        if label == "acquired package with unrelated import" {
            let unrelated_at = source.find("Unrelated value").unwrap();
            let unrelated =
                native_evidence_at(&analyzer, &file, source, unrelated_at, "Unrelated".len());
            eprintln!("{label} unrelated: {:?}", unrelated.outcome);
            assert!(
                unrelated
                    .outcome
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.kind == "query_obligation"
                        && diagnostic.message.contains("other.Unrelated")),
                "{unrelated:?}"
            );
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#5556: an unindexed wildcard may obscure a workspace package prefix"
)]
#[ignore = "finds real bug: #5556 workspace package resolves although an unindexed wildcard may supply an obscuring type"]
fn java_native_unindexed_wildcard_keeps_workspace_package_prefix_incomplete() {
    let source = "import absent.*; class Use { void unknown() { new MissingTypes.Nested(); } }";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file("Use.java", source)
        .file(
            "MissingTypes/Nested.java",
            "package MissingTypes; public class Nested { public Nested() {} }",
        )
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let member = source.find("Nested").expect("member identifier");
    let answer = native_evidence_at(
        &analyzer,
        &fixture.file("Use.java"),
        source,
        member,
        "Nested".len(),
    );
    assert_eq!(
        answer.outcome.status,
        DefinitionLookupStatus::Incomplete,
        "a workspace package and an unindexed wildcard type must stay ambiguous: {answer:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "0242909d77ed: Java census G14 binary actuals lost static types or borrowed operand types"
)]
fn java_native_binary_actuals_promote_together_and_string_decides_unknown_operands() {
    let source = r#"class Use {
        void consume(Object value) {}
        void small(byte left, short right) { consume(left + right); }
        void shift(int left, long right) { consume(left << right); }
        void wide(int left, long right) { consume(left + right); }
        void decimal(float left, double right) { consume(left * right); }
        void bits(boolean left, boolean right) { consume(left ^ right); }
        void text(Missing value) { consume("prefix" + value); }
        void unknown(int left, Missing right) { consume(left + right); }
        void repeated(byte value) { consume(value + value); }
        void comparison(Missing value) { consume(value == null); }
        void instance(Missing value) { consume(value instanceof Object); }
    }"#;
    let fixture = InlineTestProject::with_language(Language::Java)
        .file("Use.java", source)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let file = fixture.file("Use.java");
    let _scope = AnalyzerQueryScope::new(&analyzer);
    let tree =
        brokk_bifrost_jvm::java::declarations::parse_tree(source).expect("binary fixture parses");
    let expected = [
        ("small", Some("int")),
        ("shift", Some("int")),
        ("wide", Some("long")),
        ("decimal", Some("double")),
        ("bits", Some("boolean")),
        ("text", Some("java.lang.String")),
        ("unknown", None),
        ("repeated", Some("int")),
        ("comparison", Some("boolean")),
        ("instance", Some("boolean")),
    ];
    let mut observed = std::collections::BTreeMap::new();
    let mut failures = Vec::new();
    let mut pending = vec![tree.root_node()];
    while let Some(node) = pending.pop() {
        if node.kind() == "method_invocation"
            && node
                .child_by_field_name("name")
                .is_some_and(|name| name.utf8_text(source.as_bytes()).unwrap() == "consume")
        {
            let actual = node
                .child_by_field_name("arguments")
                .and_then(|arguments| arguments.named_child(0))
                .expect("one actual");
            let mut ancestor = node.parent();
            let method = loop {
                let parent = ancestor.expect("call belongs to a fixture method");
                if parent.kind() == "method_declaration" {
                    break parent
                        .child_by_field_name("name")
                        .unwrap()
                        .utf8_text(source.as_bytes())
                        .unwrap();
                }
                ancestor = parent.parent();
            };
            let name = node.child_by_field_name("name").unwrap();
            let site = ResolvedReferenceSite {
                path: file.to_string(),
                text: "consume".into(),
                range: Range {
                    start_byte: name.start_byte(),
                    end_byte: name.end_byte(),
                    start_line: name.start_position().row + 1,
                    end_line: name.end_position().row + 1,
                },
                focus_start_byte: name.start_byte(),
                focus_end_byte: name.end_byte(),
            };
            let query = BoundedReceiverQuery {
                analyzer: &analyzer,
                file: &file,
                source,
                tree: Some(&tree),
                site: &site,
                budget: ReceiverAnalysisBudget::default(),
                cancellation: None,
            };
            let answer = brokk_bifrost_analysis::analyzer::native_points::resolve_native_call_argument_type_bounded(
                &analyzer.inner,
                query,
                0,
                |operation, path, cancellation| prepare_context(&analyzer, &analyzer, operation, path, cancellation),
                || {},
            );
            let BoundedResolution::Complete { value, .. } = answer else {
                panic!("{method}: bounded native query did not complete");
            };
            eprintln!(
                "binary {method} {:?}: {:?}",
                actual.utf8_text(source.as_bytes()).unwrap(),
                value.value_types
            );
            let wanted = expected.iter().find(|(name, _)| *name == method).unwrap().1;
            let names = value
                .value_types
                .types
                .iter()
                .map(|ty| ty.fqn.as_str())
                .collect::<Vec<_>>();
            let correct = if let Some(wanted) = wanted {
                value.value_types.status
                    == brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus::Resolved
                    && value.static_type.is_some()
                    && names == [wanted]
            } else {
                value.static_type.is_none()
                    && value.value_types.status
                        == brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus::Incomplete
            };
            if !correct {
                failures.push(format!(
                    "{method}: expected {wanted:?}, observed {:?}, static {:?}",
                    value.value_types, value.static_type
                ));
            }
            assert!(observed.insert(method, ()).is_none());
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    assert_eq!(observed.len(), expected.len());
    assert!(
        failures.is_empty(),
        "binary actual mismatches: {failures:?}"
    );
}

fn model_declared_class_inventory(
    models: &[&str],
) -> (
    brokk_bifrost_analysis::analyzer::semantic_model::SemanticPackCatalog,
    brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRequest,
) {
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        CatalogCoordinate, CatalogOptions, DurablePackSource, DurablePackSourceKind,
        SemanticModelActivationEvidence, SemanticModelActivationRequest,
        SemanticModelRuntimeLimits, SemanticPackCatalog,
    };
    use brokk_bifrost_semantic_model::analyzer::semantic_model::compiler::{
        CompilerOptions, compile_source,
    };
    use brokk_bifrost_semantic_model::analyzer::semantic_model::source::SourceFormat;

    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    for &model in models {
        let type_id = format!("type.{model}");
        let payload = serde_json::json!({"kind": "declaration_facts", "types": [{
                    "id": type_id, "name": "java.lang.Class", "type_kind": "class",
                    "visibility": "public", "is_abstract": false, "is_sealed": false,
                    "has_explicit_type_terms": false, "type_parameters": [], "type_parameter_constraints": [],
                    "embedded_types": [], "hierarchy": [], "aliases": [], "extension_surfaces": [],
                    "locator": {"kind": "artifact", "path": "java/lang/Class.class", "symbol": "java.lang.Class"},
                    "jvm_inventory": {"callables_complete": true, "values_complete": false, "types_complete": false,
                        "supertypes_complete": true, "supertypes": [], "nested_types": [], "additional_members": []}
                }], "members": [{
                    "id": format!("member.{model}"), "owner": type_id, "name": "forName", "member_kind": "method",
                    "visibility": "public", "is_static": true, "is_abstract": false, "is_virtual": false,
                    "signature": {"type_parameters": [], "parameters": [{"name": "n", "type": TypeRef::named("java.lang.String"), "optional": false, "variadic": false}], "returns": TypeRef::named("java.lang.Class")},
                    "aliases": [], "locator": {"kind": "artifact", "path": "java/lang/Class.class", "symbol": "java.lang.Class.forName"}
                }, {
                    "id": format!("resource.{model}"), "owner": type_id, "name": "getResource", "member_kind": "method",
                    "visibility": "public", "is_static": false, "is_abstract": false, "is_virtual": true,
                    "signature": {"type_parameters": [], "parameters": [{"name": "n", "type": TypeRef::named("java.lang.String"), "optional": false, "variadic": false}], "returns": TypeRef::named("java.net.URL")},
                    "aliases": [], "locator": {"kind": "artifact", "path": "java/lang/Class.class", "symbol": "java.lang.Class.getResource"}
                }], "relations": []});
        let document = serde_json::json!({
            "schema_version": 2, "pack_id": format!("test.7728-{model}"), "version": "1.0.0",
            "producer": {"name": "bifrost-test", "version": "1.0.0"},
            "language": "java", "ecosystem": "jdk",
            "compatibility": {"bifrost": ">=0.14.0,<1.0.0", "toolchains": [{"name": "jdk", "requirement": ">=21.0.0"}]},
            "provenance": {"source": "test:inline", "revision": "7728"},
            "license": "Apache-2.0", "completeness": "complete",
            "safety": {"generated_code_only": false, "review_required": false},
            "shards": [{"id": "decls", "activation": [{"toolchain": {"name": "jdk", "version": ">=21.0.0"}, "targets": ["jvm"], "configurations": []}],
                "payload": payload
            }]
        });
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&document).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        catalog
            .install(
                &pack,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Installed,
                    source_id: model.into(),
                },
            )
            .unwrap();
    }
    let request = SemanticModelActivationRequest {
        release_selection: Default::default(),
        host_activation:
            brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
        approximate_standard_libraries: Vec::new(),
        bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
        evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
            language: "java".into(),
            ecosystem: "jdk".into(),
            package: None,
            module: None,
            toolchain: Some(CatalogCoordinate {
                name: "jdk".into(),
                version: Some(semver::Version::new(21, 0, 0)),
            }),
            target: Some("jvm".into()),
            configuration: None,
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        }],
        controls: Vec::new(),
        limits: SemanticModelRuntimeLimits::default(),
    };
    (catalog, request)
}

#[test]
fn static_type_qualifier_boundary_requires_its_active_model_owner_identity() {
    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::{
        SemanticModelResolutionOutcome, resolve_active_semantic_models,
    };
    use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;
    use brokk_bifrost_resolution::resolution::{
        ExternalMemberIdentity, ExternalOwnerIdentity, ResolutionCompletion,
        ResolutionIncompleteReason, SemanticId,
    };
    let (catalog, request) = model_declared_class_inventory(&["first", "second"]);
    let SemanticModelResolutionOutcome::Ready(active) =
        resolve_active_semantic_models(&catalog, &request, &CancellationToken::default())
    else {
        panic!("both test models must activate");
    };
    let records = active.types_named("java.lang.Class").records;
    assert_eq!(
        records.len(),
        2,
        "both models must actually be active: {records:?}"
    );
    let owners: Vec<_> = records
        .iter()
        .map(|record| ExternalOwnerIdentity {
            provider_id: Arc::from(brokk_bifrost_analysis::analyzer::store::jvm_external_publication::jvm_external_provider_id(&record.shard.manifest.semantic_sha256)),
            owner_fqn: Arc::from("java.lang.Class"),
        })
        .collect();
    assert_ne!(owners[0], owners[1]);
    let boundary = SemanticId::local(0, 1);
    let digest = [42; 32];
    let binding = NativeExternalArgumentBinding {
        inherited_external_member: None,
        implicit_receiver: false,
        completion: ResolutionCompletion::incomplete([ResolutionIncompleteReason::OpenBoundary {
            semantic: boundary,
            status: BoundaryStatus::ExternalDeclaredUnindexed,
            provenance: None,
        }]),
        // Exercise the path without shared members: FQN equality alone would
        // otherwise be the only check of the proof's inventory owner.
        members: Vec::new(),
        reason_digests: vec![(boundary, digest)],
        call_binding_reason_digests: Vec::new(),
        constructor_hierarchy_reason_digests: Vec::new(),
        static_type_qualifier_reason_digests: vec![(owners[0].clone(), digest)],
        obscuring_name_reason_digests: Vec::new(),
    };
    let proofs: Vec<_> = owners
        .into_iter()
        .map(|owner| {
            ExactExternalCallProof::java_static_external_member("java.lang.Class", "forName", 1)
                .with_external_member_identity(Some(ExternalMemberIdentity {
                    owner,
                    ordinal: 0,
                    hidden_owner_record_id: None,
                    hidden_visible_lookup: None,
                }))
        })
        .collect();
    let mut same_model = Vec::new();
    binding.extend_static_type_qualifier_reasons(&proofs[0], &mut same_model);
    assert_eq!(same_model, vec![digest], "prove the identity guard ran");
    assert!(binding.admits(&proofs[0], "java.lang.Class", "forName", &same_model, &[]));
    let mut other_model = Vec::new();
    binding.extend_static_type_qualifier_reasons(&proofs[1], &mut other_model);
    assert!(other_model.is_empty());
    assert!(!binding.admits(&proofs[1], "java.lang.Class", "forName", &other_model, &[]));
}

#[test]
fn model_declared_value_receiver_keeps_its_owner_boundary() {
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        SemanticModelRuntimeOutcome, acquire_active_semantic_models,
    };
    use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;
    use brokk_bifrost_resolution::resolution::{ResolutionCompletion, ResolutionIncompleteReason};
    let source = "import java.lang.Class; class App { void run(Class raw) { raw.getResource(\"x\"); Class.forName(\"x\"); } }";
    let project = InlineTestProject::with_language(Language::Java)
        .file("App.java", source)
        .build();
    let workspace =
        project.workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    ensure_workspace_resolution(&workspace);
    let (catalog, request) = model_declared_class_inventory(&["value-receiver"]);
    let activation = acquire_active_semantic_models(
        workspace.analyzer(),
        &catalog,
        None,
        &request,
        &CancellationToken::default(),
    );
    assert!(
        matches!(activation, SemanticModelRuntimeOutcome::Ready { .. }),
        "{activation:?}"
    );
    let java = resolve_analyzer::<JavaAnalyzer>(workspace.analyzer()).unwrap();
    let _scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::with_outer_request(
        workspace.analyzer(),
        brokk_bifrost_analysis::analyzer::OuterRequest::new(),
    );
    let file = project.file("App.java");
    let tree = brokk_bifrost_jvm::java::declarations::parse_tree(source).unwrap();
    let site = |name: &str| {
        let start = source.find(name).unwrap();
        ResolvedReferenceSite {
            path: file.to_string(),
            text: name.into(),
            range: Range {
                start_byte: start,
                end_byte: start + name.len(),
                start_line: 0,
                end_line: 0,
            },
            focus_start_byte: start,
            focus_end_byte: start + name.len(),
        }
    };
    let qualifier_site = site("forName");
    let query = BoundedReceiverQuery {
        analyzer: workspace.analyzer(),
        file: &file,
        source,
        tree: Some(&tree),
        site: &qualifier_site,
        budget: ReceiverAnalysisBudget::default(),
        cancellation: None,
    };
    // Obtain the actual registered model-declared owner obligation and digest.
    // Isolate that receipt at the bridge input so no unrelated call-local gap
    // can mask a mistaken static-qualifier discharge on the value receiver.
    let BoundedResolution::Complete {
        value: (mut outcome, Some((completion, reason_digests, qualifiers))),
        ..
    } = resolve_native_definition_answer_bounded_in_batch(
        &java.inner,
        query,
        None,
        None,
        |operation, path, cancellation| {
            prepare_context(java, query.analyzer, operation, path, cancellation)
        },
        || {},
        |answer| {
            (
                answer
                    .argument_binding
                    .as_ref()
                    .unwrap()
                    .completion()
                    .clone(),
                answer.argument_reason_digests.clone(),
                answer.static_type_qualifier_reason_digests.clone(),
            )
        },
    )
    else {
        panic!("the registered qualifier receipt must be available");
    };
    assert_eq!(
        qualifiers.len(),
        1,
        "one declaring inventory: {qualifiers:?}"
    );
    let digest = qualifiers[0].1;
    let semantic = reason_digests
        .iter()
        .find(|(_, candidate)| *candidate == digest)
        .unwrap()
        .0;
    let owner_reason = ResolutionIncompleteReason::OpenBoundary {
        semantic,
        status: BoundaryStatus::ExternalDeclaredUnindexed,
        provenance: None,
    };
    assert!(
        matches!(completion, ResolutionCompletion::Incomplete(ref reasons) if reasons.iter().any(|reason| reason == &owner_reason))
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|reason| reason.message.contains("jvm-model-declared-type")),
        "{outcome:?}"
    );
    let binding = NativeExternalArgumentBinding {
        inherited_external_member: None,
        implicit_receiver: false,
        completion: ResolutionCompletion::incomplete([owner_reason]),
        members: Vec::new(),
        reason_digests: vec![(semantic, digest)],
        call_binding_reason_digests: Vec::new(),
        constructor_hierarchy_reason_digests: Vec::new(),
        static_type_qualifier_reason_digests: qualifiers,
        obscuring_name_reason_digests: Vec::new(),
    };
    let value_site = site("getResource");
    let mut discharged = Vec::new();
    let evidence = java_native_call_evidence(
        java,
        BoundedReceiverQuery {
            site: &value_site,
            ..query
        },
        &mut outcome,
        &[],
        Some(&binding),
        &mut discharged,
        &mut ReceiverAnalysisWork::default(),
        None,
        0,
        false,
    )
    .expect("call evidence must complete");
    assert_eq!(
        evidence
            .external_callee_identity()
            .map(|identity| (identity.owner_fqn(), identity.member())),
        Some(("java.lang.Class", "getResource")),
        "the bridge must reach the selected external member: {evidence:?}",
    );
    assert!(
        evidence.exact_external_call().is_none(),
        "a value receiver must not use the static qualifier's owner discharge: {evidence:?}"
    );
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "{outcome:?}"
    );
    assert!(
        discharged.is_empty(),
        "the owner obligation must remain: {discharged:?}"
    );
}

// Java erases a single bound; intersections remain undecided. Array element
// types must never establish the carrier's nominal immutability.
#[test]
fn java_native_carrier_frontier_preserves_type_variables_and_arrays() {
    use brokk_bifrost_analysis::analyzer::semantic::{
        ObservedValueType, ValueShape, ValueTypeBarrierReason,
    };
    let source = "package p; interface Bound {} class Use<S extends String, O extends Object, I extends Object & Comparable<I>, J extends String & java.io.Serializable> { void test(S single, O object, I objectIntersection, J stringIntersection, Bound[] array, Missing absent, Bound nominal) { consume(single); consume(object); consume(objectIntersection); consume(stringIntersection); consume(array); consume(absent); consume(nominal); } void consume(Object value) {} }";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file("p/Use.java", source)
        .file(
            "java/lang/String.java",
            "package java.lang; public final class String {}",
        )
        .file(
            "java/lang/Object.java",
            "package java.lang; public class Object {}",
        )
        .file(
            "java/lang/Comparable.java",
            "package java.lang; public interface Comparable<T> {}",
        )
        .file(
            "java/io/Serializable.java",
            "package java.io; public interface Serializable {}",
        )
        .build();
    // Acquisition completeness requires the filesystem project's certified view.
    let analyzer = prepared_java_analyzer(fixture.certified_project_dyn());
    let file = fixture.file("p/Use.java");
    for (name, expected) in [
        (
            "single",
            ObservedValueType::Named {
                canonical: "java.lang.String".to_owned(),
            },
        ),
        // Object is a resolved static type, but the immutable whitelist rejects it.
        (
            "object",
            ObservedValueType::Named {
                canonical: "java.lang.Object".to_owned(),
            },
        ),
        (
            "objectIntersection",
            ObservedValueType::Undecided(ValueTypeBarrierReason::AmbiguousType),
        ),
        (
            "stringIntersection",
            ObservedValueType::Undecided(ValueTypeBarrierReason::AmbiguousType),
        ),
        ("array", ObservedValueType::NonNamed(ValueShape::Array)),
        (
            "absent",
            ObservedValueType::Undecided(ValueTypeBarrierReason::IncompleteType),
        ),
        (
            "nominal",
            ObservedValueType::Named {
                canonical: "p.Bound".to_owned(),
            },
        ),
    ] {
        let site = site_at("p/Use.java", source, &format!("consume({name})"), name);
        let mut evidence = None;
        let result = brokk_bifrost_analysis::analyzer::native_points::resolve_native_observed_value_type_bounded(
            &analyzer.inner,
            BoundedReceiverQuery { analyzer: &analyzer, file: &file, source, tree: None,
                site: &site, budget: ReceiverAnalysisBudget::default(), cancellation: None },
            |operation, path, cancellation| prepare_context(&analyzer, &analyzer, operation, path, cancellation),
            |answer| { evidence = Some(answer.answer.clone()); java_observed_value_type(answer) },
        );
        let BoundedResolution::Complete { value, .. } = result else {
            panic!("{name}: {result:?}");
        };
        assert_eq!(value, expected, "{name}: {evidence:#?}");
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#7886: call-target batches repeatedly opened native operations for nested Java calls"
)]
fn java_native_batch_reuses_nested_points_and_keeps_sibling_contexts_separate() {
    use brokk_bifrost_analysis::analyzer::native_points::{
        native_point_operation_open_count_for_test,
        reset_native_point_operation_open_count_for_test,
    };
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupRequest, resolve_call_target_batch_with_source,
    };
    use brokk_bifrost_core::analyzer::query_token::QueryScope;
    use brokk_bifrost_resolution::resolution::seam_profile::{
        jvm_context_build_count_for_test, reset_jvm_context_build_count_for_test,
    };

    // Exercise the production trial hook in an isolated process. Setting the
    // trial flag in this test process would affect unrelated parallel tests.
    const CHILD: &str = "BIFROST_TEST_NATIVE_BATCH_COUNT_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let profile = tempfile::TempDir::new().unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "analyzer::java::native_points::tests::java_native_batch_reuses_nested_points_and_keeps_sibling_contexts_separate", "--nocapture"])
            .env("BIFROST_SQL_PROFILE", profile.path().join("sql.jsonl"))
            .env("BIFROST_SEAM_PROFILE", profile.path().join("seams.jsonl"))
            .env(CHILD, "1")
            .env("BIFROST_TRIAL_NATIVE_JAVA", "1")
            .output().unwrap();
        assert!(
            output.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    for (expression, expected_operations) in [
        ("f(f(f(f(f(f(0))))))", 11),
        ("f(0); f(0); f(0); f(0); f(0); f(0)", 6),
    ] {
        let source = format!("package p; class A {{ void run(Missing a) {{ {expression}; }} }}");
        let path = "src/main/java/p/A.java";
        let fixture = InlineTestProject::with_language(Language::Java)
            .file(path, &source)
            .build();
        // Acquisition completeness requires the filesystem project's certified view.
        let analyzer = prepared_java_analyzer(fixture.certified_project_dyn());
        let _inventory = analyzer.external_declaration_index();
        let file = fixture.file(path);
        let tree =
            brokk_bifrost_analysis::analyzer::usages::get_definition::parse_tree_for_language(
                &file,
                Language::Java,
                &source,
            )
            .unwrap();
        let mut pending = vec![tree.root_node()];
        let mut sites = Vec::new();
        while let Some(node) = pending.pop() {
            if node.kind() == "method_invocation" {
                sites.push(node.child_by_field_name("name").unwrap());
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        sites.sort_by_key(|node| node.start_byte());
        let requests = sites
            .iter()
            .map(|node| DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(node.start_byte()),
                end_byte: Some(node.end_byte()),
            })
            .collect();
        reset_native_point_operation_open_count_for_test();
        reset_jvm_context_build_count_for_test();
        let sql_before = brokk_bifrost_core::cache_db::sql_profile::totals()
            .expect("the isolated regression child enables SQL profiling")
            .0;
        let scope = AnalyzerQueryScope::new(&analyzer);
        let outcomes = resolve_call_target_batch_with_source(
            &analyzer,
            scope.token(),
            requests,
            file,
            source.into(),
            None,
        );
        let sql = brokk_bifrost_core::cache_db::sql_profile::totals()
            .unwrap()
            .0
            - sql_before;
        if expected_operations == 6 {
            // 1,947 is the six-sibling total before the memo existed, measured in
            // the measure profile. The dev profile adds debug_assert COUNT reads
            // and still passed at this ceiling when #7886 landed, so a later
            // dev-profile excess is a real change in per-point work, not a flake.
            assert!(
                sql <= 1_947,
                "flat siblings must not exceed the no-memo baseline: {sql}"
            );
        }
        assert_eq!(outcomes.len(), 6);
        assert!(
            outcomes
                .iter()
                .all(|value| value.outcome.status == DefinitionLookupStatus::NoDefinition)
        );
        assert_eq!(
            native_point_operation_open_count_for_test(),
            expected_operations,
            "{expression}"
        );
        // Each point keeps its own identities but restores this request's base context.
        assert_eq!(jvm_context_build_count_for_test(), 1, "{expression}");
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13260: nested native resolutions got the full budget and their completed work was not counted"
)]
fn java_native_nested_argument_uses_remaining_budget() {
    // The nested argument is a nominal reference type. #12370 resolves an
    // intrinsic primitive leaf without the exact-type-links walk, which would
    // make the argument point cheaper than the outer binding root.
    let source = "class A { static class B {} void run() { B x0 = new B(); B x1 = x0; B x2 = x1; B x3 = x2; sink(x3); } }";
    let path = "A.java";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file(path, source)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let _inventory = analyzer.external_declaration_index();
    let file = fixture.file(path);
    let tree = brokk_bifrost_jvm::java::declarations::parse_tree(source).unwrap();
    let start = source.find("sink(").unwrap();
    let site = ResolvedReferenceSite {
        path: path.into(),
        text: "sink".into(),
        range: Range {
            start_byte: start,
            end_byte: start + 4,
            start_line: 1,
            end_line: 1,
        },
        focus_start_byte: start,
        focus_end_byte: start + 4,
    };
    let query = BoundedReceiverQuery {
        analyzer: &analyzer,
        file: &file,
        source,
        tree: Some(&tree),
        site: &site,
        budget: Default::default(),
        cancellation: None,
    };
    let outer = resolve_native_definition_bounded(
        &analyzer.inner,
        query,
        None,
        |operation, path, cancellation| {
            prepare_context(&analyzer, &analyzer, operation, path, cancellation)
        },
        || {},
    );
    let BoundedResolution::Complete {
        work: outer_work, ..
    } = outer
    else {
        panic!("outer resolution must complete: {outer:?}");
    };
    let nested = brokk_bifrost_analysis::analyzer::native_points::resolve_native_call_argument_type_bounded_in_batch(
        &analyzer.inner, query, 0, None,
        |operation, path, cancellation| prepare_context(&analyzer, &analyzer, operation, path, cancellation),
        || {},
    );
    let BoundedResolution::Complete {
        work: nested_work, ..
    } = nested
    else {
        panic!("nested resolution must complete");
    };
    // Scope work never refuses (#13216), so the allowance is on rounds.
    let allowance = outer_work
        .resolution_rounds
        .max(nested_work.resolution_rounds);
    assert!(
        outer_work.resolution_rounds + nested_work.resolution_rounds > allowance,
        "both phases must contribute round work: {outer_work:?}, {nested_work:?}"
    );
    let constrained = BoundedReceiverQuery {
        budget: ReceiverAnalysisBudget {
            max_resolution_rounds: allowance,
            ..Default::default()
        },
        ..query
    };
    // Each resolution alone fits this allowance; together they must stop.
    assert!(matches!(
        resolve_native_definition_bounded(
            &analyzer.inner,
            constrained,
            None,
            |operation, path, cancellation| prepare_context(
                &analyzer,
                &analyzer,
                operation,
                path,
                cancellation
            ),
            || {},
        ),
        BoundedResolution::Complete { .. }
    ));
    assert!(matches!(brokk_bifrost_analysis::analyzer::native_points::resolve_native_call_argument_type_bounded_in_batch(
        &analyzer.inner, constrained, 0, None,
        |operation, path, cancellation| prepare_context(&analyzer, &analyzer, operation, path, cancellation),
        || {},
    ), BoundedResolution::Complete { .. }));
    let stopped = resolve_java_definition_with_evidence_bounded(constrained, || {});
    assert!(
        matches!(stopped, BoundedResolution::Exceeded { .. }),
        "{stopped:?}"
    );
    let full = resolve_java_definition_with_evidence_bounded(query, || {});
    let BoundedResolution::Complete {
        work: full_work, ..
    } = full
    else {
        panic!("unconstrained evidence must complete: {full:?}");
    };
    assert!(
        full_work.scope_nodes >= outer_work.scope_nodes + nested_work.scope_nodes,
        "completed nested work must be reported: {full_work:?}, {outer_work:?}, {nested_work:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#7886: a nested argument budget stop was hidden by the completed outer definition"
)]
fn java_native_nested_argument_budget_stop_keeps_outer_point_incomplete() {
    use brokk_bifrost_analysis::analyzer::native_points::{
        native_point_operation_open_count_for_test,
        reset_native_point_operation_open_count_for_test,
    };
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;

    // The nested argument is a nominal reference type. #12370 resolves an
    // intrinsic primitive leaf without the exact-type-links walk, which would
    // make the argument point cheaper than the outer binding root.
    let source = "class A { static class B {} void run() { B x0 = new B(); B x1 = x0; B x2 = x1; B x3 = x2; sink(x3); } }";
    let path = "A.java";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file(path, source)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let _inventory = analyzer.external_declaration_index();
    let file = fixture.file(path);
    let tree = brokk_bifrost_jvm::java::declarations::parse_tree(source).unwrap();
    let start = source.find("sink(").unwrap();
    let site = ResolvedReferenceSite {
        path: path.into(),
        text: "sink".into(),
        range: Range {
            start_byte: start,
            end_byte: start + 4,
            start_line: 1,
            end_line: 1,
        },
        focus_start_byte: start,
        focus_end_byte: start + 4,
    };
    let query = BoundedReceiverQuery {
        analyzer: &analyzer,
        file: &file,
        source,
        tree: Some(&tree),
        site: &site,
        budget: Default::default(),
        cancellation: None,
    };
    let BoundedResolution::Complete { work, .. } = resolve_native_definition_bounded(
        &analyzer.inner,
        query,
        None,
        |operation, path, cancellation| {
            prepare_context(&analyzer, &analyzer, operation, path, cancellation)
        },
        || {},
    ) else {
        panic!("the unconstrained outer definition must finish")
    };
    // The argument-value root requires more work than the binding root. Derive
    // the narrow budget from the latter rather than pinning solver internals.
    let constrained = BoundedReceiverQuery {
        budget: ReceiverAnalysisBudget {
            max_resolution_rounds: work.resolution_rounds + 1,
            ..Default::default()
        },
        ..query
    };
    assert!(matches!(
        resolve_native_definition_bounded(
            &analyzer.inner,
            constrained,
            None,
            |operation, path, cancellation| prepare_context(
                &analyzer,
                &analyzer,
                operation,
                path,
                cancellation
            ),
            || {}
        ),
        BoundedResolution::Complete { .. }
    ));
    let batch = NativePointBatch::new(
        &analyzer.inner,
        &analyzer,
        file.clone(),
        source.into(),
        None,
    )
    .unwrap()
    .expect("selected batch inputs are ready");
    reset_native_point_operation_open_count_for_test();
    for _ in 0..2 {
        let before = native_point_operation_open_count_for_test();
        let (outcome, receipt) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(&analyzer, || {
                resolve_java_definition_with_evidence_in_batch(constrained, Some(&batch), || {})
            });
        assert!(receipt.execution_dependences() > 0);
        assert!(!receipt.is_bounded());
        assert!(matches!(
            outcome,
            BoundedResolution::Exceeded {
                limit: ReceiverBudgetLimit::ResolutionRounds,
                ..
            }
        ));
        assert!(
            native_point_operation_open_count_for_test() > before,
            "a stopped point must open fresh operations on its next lookup"
        );
    }
    assert!(matches!(
        resolve_java_definition_with_evidence_in_batch(query, Some(&batch), || {}),
        BoundedResolution::Complete { .. }
    ));
}

#[test]
fn java_native_batch_hits_replay_captured_reads() {
    use brokk_bifrost_analysis::analyzer::capture_query_reads;
    use brokk_bifrost_analysis::analyzer::native_points::{
        native_point_operation_open_count_for_test,
        reset_native_point_operation_open_count_for_test,
    };

    let (fixture, analyzer) = fixture();
    let _inventory = analyzer.external_declaration_index();
    let file = fixture.file(CALLER_PATH);
    let site = site(CALLER);
    let tree = brokk_bifrost_jvm::java::declarations::parse_tree(CALLER).unwrap();
    let query = BoundedReceiverQuery {
        analyzer: &analyzer,
        file: &file,
        source: CALLER,
        tree: Some(&tree),
        site: &site,
        budget: Default::default(),
        cancellation: None,
    };
    let batch = NativePointBatch::new(
        &analyzer.inner,
        &analyzer,
        file.clone(),
        CALLER.into(),
        None,
    )
    .unwrap()
    .expect("selected batch inputs are ready");
    reset_native_point_operation_open_count_for_test();
    let (first, reads) = capture_query_reads(&analyzer, || {
        complete_with_evidence(resolve_java_definition_with_evidence_in_batch(
            query,
            Some(&batch),
            || {},
        ))
    });
    assert_eq!(first.outcome.status, DefinitionLookupStatus::Resolved);
    let operations = native_point_operation_open_count_for_test();
    assert!(operations > 0, "the cold point opens an operation");
    assert!(!reads.keys().is_empty(), "the fill must record real reads");
    let (second, later_reads) = capture_query_reads(&analyzer, || {
        complete_with_evidence(resolve_java_definition_with_evidence_in_batch(
            query,
            Some(&batch),
            || {},
        ))
    });
    assert_eq!(second.outcome.status, first.outcome.status);
    assert_eq!(later_reads.keys(), reads.keys());
    assert_eq!(later_reads.unattributed_reads(), reads.unattributed_reads());
    assert_eq!(
        native_point_operation_open_count_for_test(),
        operations,
        "the repeated point must hit without opening another operation"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#8127: batch point operations repeated identical import-binding and evidence reads per point"
)]
fn java_native_batch_persisted_reads_keep_operation_ledgers() {
    use brokk_bifrost_analysis::analyzer::capture_query_reads;
    use brokk_bifrost_analysis::analyzer::native_points::{
        native_point_operation_open_count_for_test,
        reset_native_point_operation_open_count_for_test,
    };

    const CALLER: &str = "package use; import dep.*; class Use { Target field; }";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file(CALLER_PATH, CALLER)
        .file(PROVIDER_PATH, "package dep; public class Target {}")
        .build();
    // Acquisition completeness requires the filesystem project's certified view.
    let analyzer = prepared_java_analyzer(fixture.certified_project_dyn());
    let _inventory = analyzer.external_declaration_index();
    let file = fixture.file(CALLER_PATH);
    let site = site(CALLER);
    let tree = brokk_bifrost_jvm::java::declarations::parse_tree(CALLER).unwrap();
    let query = BoundedReceiverQuery {
        analyzer: &analyzer,
        file: &file,
        source: CALLER,
        tree: Some(&tree),
        site: &site,
        budget: Default::default(),
        cancellation: None,
    };
    let batch = NativePointBatch::new(
        &analyzer.inner,
        &analyzer,
        file.clone(),
        CALLER.into(),
        None,
    )
    .unwrap()
    .expect("selected batch inputs are ready");
    reset_native_point_operation_open_count_for_test();
    let (first, reads) = capture_query_reads(&analyzer, || {
        complete_with_evidence(resolve_java_definition_with_evidence_uncached(
            query,
            Some(&batch),
            || {},
        ))
    });
    assert_eq!(first.outcome.status, DefinitionLookupStatus::Resolved);
    let operations = native_point_operation_open_count_for_test();
    assert!(operations > 0, "the cold point opens an operation");
    assert!(!reads.keys().is_empty(), "the fill must record real reads");
    let cold_counts = batch.persisted_read_counts_for_test();
    assert!(
        cold_counts.0 > 0 && cold_counts.1 > 0,
        "both SQL families ran: {cold_counts:?}"
    );
    let (second, later_reads) = capture_query_reads(&analyzer, || {
        complete_with_evidence(resolve_java_definition_with_evidence_uncached(
            query,
            Some(&batch),
            || {},
        ))
    });
    assert_eq!(
        batch.persisted_read_counts_for_test(),
        cold_counts,
        "warm point executes neither persisted SQL family"
    );
    assert_eq!(cold_counts.2, 0);
    assert_eq!(second.outcome.status, first.outcome.status);
    assert_eq!(later_reads.keys(), reads.keys());
    assert_eq!(later_reads.unattributed_reads(), reads.unattributed_reads());
    assert_eq!(
        native_point_operation_open_count_for_test(),
        operations * 2,
        "each point keeps its own operation"
    );
}

#[test]
fn native_batch_hit_replays_fill_query_obligations() {
    use brokk_bifrost_analysis::analyzer::native_points::{map_bounded, probe_native_definition};
    use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution;
    use brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest;

    // A test-only declaration fixes Enumeration's hierarchy but does not
    // acquire scala. Its independent library obligation must survive the hit.
    let source = "class ScalaProbe extends Enumeration { def inherited() = getClass() }";
    let path = "Probe.scala";
    use brokk_bifrost_core::analyzer::project::{
        FilesystemProject, Project, WorkspaceFileListingCache,
    };
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path().canonicalize().unwrap();
    std::fs::write(root.join(path), source).unwrap();
    std::fs::create_dir(root.join(".bifrost")).unwrap();
    std::fs::write(
        root.join(".bifrost/packs.json"),
        r#"{"schema_version":1,"ecosystems":[],"enable":[]}"#,
    )
    .unwrap();
    // A cached filesystem listing supplies the view stamp required by INV-C.
    // With discovery disabled, dependency and JDK absence are certified.
    let listing = std::sync::Arc::new(WorkspaceFileListingCache::new(root.clone()));
    let project =
        std::sync::Arc::new(FilesystemProject::with_cached_listing(root, listing).unwrap());
    let file = project
        .file_by_rel_path(std::path::Path::new(path))
        .unwrap();
    let empty_repository = tempfile::tempdir().unwrap();
    let mut config = brokk_bifrost_analysis::test_support::hermetic_jvm_config();
    config.jvm.external_dependencies.repository_roots = vec![empty_repository.path().to_path_buf()];
    config.jvm.external_dependencies.gradle_cache_roots =
        vec![empty_repository.path().to_path_buf()];
    // Direct construction has no host pack activation; the fixture also
    // explicitly disables workspace dependency-pack activation.
    let analyzer = crate::analyzer::ScalaAnalyzer::new_with_config(project, config);
    ensure_analyzer_resolution(&analyzer);
    {
        let _pre_scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::with_outer_request(
            &analyzer,
            brokk_bifrost_analysis::analyzer::OuterRequest::new(),
        );
        assert!(
            brokk_bifrost_analysis::analyzer::IAnalyzer::semantic_model_overlay(&analyzer)
                .is_none()
        );
    }
    let (_library_fixture, _provider) =
        crate::native_resolution_test_support::scala_library_scope_fixture(&analyzer);
    let _scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::with_outer_request(
        &analyzer,
        brokk_bifrost_analysis::analyzer::OuterRequest::new(),
    );
    let _inventory = analyzer.external_declaration_index();
    let inner = analyzer.tree_sitter_analyzer();
    let tree = brokk_bifrost_analysis::analyzer::usages::get_definition::parse_tree_for_language(
        &file,
        Language::Scala,
        source,
    )
    .unwrap();
    let start = source.find("getClass").unwrap();
    let site = ResolvedReferenceSite {
        path: path.into(),
        text: "getClass".into(),
        range: Range {
            start_byte: start,
            end_byte: start + 8,
            start_line: 0,
            end_line: 0,
        },
        focus_start_byte: start,
        focus_end_byte: start + 8,
    };
    let query = BoundedReceiverQuery {
        analyzer: &analyzer,
        file: &file,
        source,
        tree: Some(&tree),
        site: &site,
        budget: Default::default(),
        cancellation: None,
    };
    let batch = NativePointBatch::new(inner, &analyzer, file.clone(), source.into(), None)
        .unwrap()
        .expect("selected batch inputs are ready");
    let request = SourceLocationRequest {
        file: file.clone(),
        line: None,
        column: None,
        start_byte: Some(start),
        end_byte: Some(start + 8),
    };
    let cold = batch.definition(inner, query, || {
        map_bounded(
            probe_native_definition(
                &analyzer,
                &request,
                source,
                Default::default(),
                &CancellationToken::new(),
            )
            .unwrap(),
            |outcome| DefinitionResolution {
                outcome,
                evidence: Default::default(),
                call_binding_discharge_digests: Vec::new(),
            },
        )
    });
    let BoundedResolution::Complete { value: cold, .. } = cold else {
        panic!("cold fill must complete")
    };
    let obligations = |outcome: &DefinitionLookupOutcome| {
        outcome
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.kind == "query_obligation")
            .map(|diagnostic| diagnostic.message.clone())
            .collect::<Vec<_>>()
    };
    let cold_obligations = obligations(&cold.outcome);
    assert_eq!(
        cold_obligations,
        ["jvm-default-import-package-open:scala:unacquired"],
        "{:?}",
        cold.outcome
    );
    let warm = batch.definition(inner, query, || panic!("expected a memo hit"));
    let BoundedResolution::Complete { value: warm, .. } = warm else {
        panic!("memo hit must complete")
    };
    assert_eq!(cold_obligations, obligations(&warm.outcome));
}

#[test]
fn kotlin_unbound_call_keeps_default_gap_with_unindexed_supertype() {
    use brokk_bifrost_analysis::analyzer::native_points::probe_native_definition;
    use brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest;

    // An explicit supertype import fixes Closeable's identity, not the bare
    // call's identity. Its demanded closure must not retire the call's gaps.
    let source = "import java.io.Closeable\nclass Probe : Closeable {\n  private val names = mutableSetOf<String>()\n}\n";
    let path = "Probe.kt";
    let fixture = InlineTestProject::with_language(Language::Kotlin)
        .file(path, source)
        .file(
            ".bifrost/packs.json",
            r#"{"schema_version":1,"ecosystems":[],"enable":[]}"#,
        )
        .build();
    let empty_repository = tempfile::tempdir().unwrap();
    let mut config = brokk_bifrost_analysis::test_support::hermetic_jvm_config();
    config.jvm.external_dependencies.repository_roots = vec![empty_repository.path().to_path_buf()];
    config.jvm.external_dependencies.gradle_cache_roots =
        vec![empty_repository.path().to_path_buf()];
    let analyzer = crate::analyzer::KotlinAnalyzer::new_with_config(fixture.project_dyn(), config);
    ensure_analyzer_resolution(&analyzer);
    assert!(
        brokk_bifrost_analysis::analyzer::IAnalyzer::semantic_model_overlay(&analyzer).is_none()
    );
    let _inventory = analyzer.external_declaration_index();
    let start = source.find("mutableSetOf").unwrap();
    let request = SourceLocationRequest {
        file: fixture.file(path),
        line: None,
        column: None,
        start_byte: Some(start),
        end_byte: Some(start + "mutableSetOf".len()),
    };
    let outcome = complete(
        probe_native_definition(
            &analyzer,
            &request,
            source,
            Default::default(),
            &CancellationToken::new(),
        )
        .unwrap(),
    );
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Incomplete,
        "{outcome:#?}"
    );
    assert!(outcome.definitions.is_empty(), "{outcome:#?}");
    let default_gaps = outcome
        .diagnostics
        .iter()
        .filter(|diagnostic| {
            diagnostic.kind == "jvm-default-import-package-open"
                && diagnostic.message.contains("kotlin.collections")
                && diagnostic.message.contains("mutableSetOf")
        })
        .count();
    assert!(
        default_gaps > 0,
        "the call's default-import gap must survive: {outcome:#?}"
    );
    assert!(
        outcome.diagnostics.iter().any(|diagnostic| {
            diagnostic.kind == "jvm-import-owner-open"
                && diagnostic.message.contains("java.io")
                && diagnostic.message.contains("Closeable")
        }),
        "the supertype import must remain unindexed: {outcome:#?}"
    );
    let incomplete = outcome
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.kind == "incomplete_binding")
        .unwrap();
    assert_eq!(
        incomplete.message.matches("OpenBoundary:").count(),
        default_gaps + 1,
        "each default-import gap and the supertype import keep their boundary: {outcome:#?}"
    );
    assert!(
        !outcome.diagnostics.iter().any(|diagnostic| {
            diagnostic.kind == "query_obligation"
                && diagnostic.message
                    == "jvm-default-import-package-open:kotlin.collections:unacquired"
        }),
        "an unbound call cannot lift its default-import gap: {outcome:#?}"
    );
}

#[test]
fn java_import_context_snapshot_certificate() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
    let source = "package use; import dep.Target; import ext.External; class Use { Target first; Target second; Peer peer; External external; }";
    let project = InlineTestProject::with_language(Language::Java)
        .file(CALLER_PATH, source)
        .file(PROVIDER_PATH, "package dep; public class Target {}")
        .file("src/main/java/use/Peer.java", "package use; class Peer {}")
        .build();
    use crate::analyzer::jvm::external::{TestClassFile, write_test_class_jar};
    use brokk_bifrost_core::analyzer::config::{
        JvmAnalyzerConfig, JvmExternalArtifact, JvmExternalDependencies,
    };
    let jar_dir = tempfile::tempdir().unwrap();
    let jar_path = jar_dir.path().join("snapshot.jar");
    write_test_class_jar(
        &jar_path,
        &[TestClassFile {
            internal_name: "ext/External",
            super_internal_name: "java/lang/Object",
            methods: &[],
            private_nested: false,
        }],
    );
    let analyzer = JavaAnalyzer::new_with_config(
        project.project_dyn(),
        AnalyzerConfig {
            jvm: JvmAnalyzerConfig {
                external_dependencies: JvmExternalDependencies {
                    artifact_paths: vec![JvmExternalArtifact {
                        artifact_path: jar_path,
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        },
    );
    ensure_analyzer_resolution(&analyzer);
    let file = project.file(CALLER_PATH);
    let points = [
        source.find("Target first").unwrap(),
        source.find("Target second").unwrap(),
        source.find("Peer peer").unwrap(),
        source.find("External external").unwrap(),
    ];
    let resolve = |offset: usize| {
        capture_query_reads(&analyzer, || {
            native_evidence_at(
                &analyzer,
                &file,
                source,
                offset,
                if source[offset..].starts_with("Peer") {
                    4
                } else if source[offset..].starts_with("External") {
                    8
                } else {
                    6
                },
            )
        })
    };
    let cold: Vec<_> = points
        .iter()
        .map(|&offset| {
            let _scope = AnalyzerQueryScope::new(&analyzer);
            resolve(offset)
        })
        .collect();
    let scope = AnalyzerQueryScope::new(&analyzer);
    let memo = analyzer
        .inner
        .active_query_request_memo::<crate::analyzer::jvm::native_points::JvmImportContextSnapshots>()
        .unwrap();
    for (index, &offset) in points.iter().enumerate() {
        let (warm, reads) = resolve(offset);
        assert_eq!(warm.outcome.status, cold[index].0.outcome.status);
        assert_eq!(
            format!("{:?}", warm.outcome),
            format!("{:?}", cold[index].0.outcome)
        );
        assert_eq!(reads.keys(), cold[index].1.keys(), "point {index}");
        assert_eq!(
            reads.unattributed_reads(),
            cold[index].1.unattributed_reads(),
            "point {index}"
        );
        assert_eq!(
            reads.execution_dependences(),
            cold[index].1.execution_dependences(),
            "point {index}"
        );
        assert_eq!(memo.entries.stats().entries, 1);
        assert_eq!(
            memo.restores.load(std::sync::atomic::Ordering::Relaxed),
            index
        );
    }
    // The region pays to the analyzer's own owner while the request lives and
    // is retired with it, even though this test still holds the memo handle.
    let owner = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        analyzer.inner.analyzer_store().as_ref(),
    )
    .retention_budget()
    .clone();
    assert_eq!(memo.entries.stats().entries, 1);
    let charged = owner.accounted_bytes();
    drop(scope);
    assert!(memo.entries.is_closed());
    assert_eq!(memo.entries.stats().entries, 0);
    assert!(
        owner.accounted_bytes() < charged,
        "retirement refunds what the region's own references paid"
    );
}

#[test]
fn domain_registries_use_each_analyzers_own_owner_and_spare_cross_request_regions() {
    let build = |name: &str| {
        let project = InlineTestProject::with_language(Language::Java)
            .file(
                format!("src/main/java/{name}/A.java"),
                format!("package {name}; class A {{}}"),
            )
            .build();
        prepared_java_analyzer(project.project_dyn())
    };
    let (first, second) = (build("one"), build("two"));
    let owner_of = |analyzer: &JavaAnalyzer| {
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.inner.analyzer_store().as_ref(),
        )
        .retention_budget()
        .clone()
    };
    let (first_owner, second_owner) = (owner_of(&first), owner_of(&second));
    assert!(
        !first_owner.ptr_eq(&second_owner),
        "two analyzers keep distinct retention owners"
    );
    let assessments = |owner: &brokk_bifrost_core::retention_budget::RetentionBudget| {
        owner
            .snapshot()
            .regions
            .into_iter()
            .find(|region| region.name == "analysis.statement_assessments_by_procedure")
            .map(|region| (region.namespace, region.stats.entries))
            .expect("the cross-request statement region exists under the store owner")
    };
    let before = assessments(&first_owner);
    let fill = AnalyzerQueryScope::for_retained_fill(&first);
    let first_registry = first
        .inner
        .active_query_request_registry()
        .expect("active fill");
    // One fill spans both analyzers, yet each analyzer's registry keeps its own owner.
    let second_registry = second
        .inner
        .active_query_request_registry()
        .expect("the fill's domain reaches the second analyzer");
    assert!(first_registry.owner().ptr_eq(&first_owner));
    assert!(!first_registry.owner().ptr_eq(&second_owner));
    assert!(second_registry.owner().ptr_eq(&second_owner));
    drop(fill);
    assert!(first_registry.is_retired() && second_registry.is_retired());
    assert_eq!(
        assessments(&first_owner),
        before,
        "retiring a domain leaves the cross-request statement-assessment region alone"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#8404: the snapshot key omitted the native rejection-trace flag that root compilation reads"
)]
fn java_import_context_snapshot_keeps_traced_and_untraced_contexts_apart() {
    // Keep the native trial hook isolated from other tests in this process.
    const CHILD: &str = "BIFROST_TEST_IMPORT_SNAPSHOT_TRACE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "analyzer::java::native_points::tests::java_import_context_snapshot_keeps_traced_and_untraced_contexts_apart", "--nocapture"])
            .env(CHILD, "1")
            .env("BIFROST_TRIAL_NATIVE_JAVA", "1")
            .output().unwrap();
        assert!(
            output.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupRequest, trace::resolve_definition_batch_with_trace,
    };
    let source = "package use; import dep.Target; import dep.Second; class Use { Target first; Second second; }";
    let project = InlineTestProject::with_language(Language::Java)
        .file(CALLER_PATH, source)
        .file(PROVIDER_PATH, "package dep; public class Target {}")
        .file(
            "src/main/java/dep/Second.java",
            "package dep; public class Second {}",
        )
        .build();
    let analyzer = prepared_java_analyzer(project.project_dyn());
    let file = project.file(CALLER_PATH);
    let points = [
        source.find("Target first").unwrap(),
        source.find("Second second").unwrap(),
    ];
    let traced = |offsets: &[usize]| {
        resolve_definition_batch_with_trace(
            &analyzer,
            offsets
                .iter()
                .map(|&offset| DefinitionLookupRequest {
                    file: file.clone(),
                    line: None,
                    column: None,
                    start_byte: Some(offset),
                    end_byte: Some(offset + 6),
                })
                .collect(),
            file.clone(),
            Arc::from(source),
            &CancellationToken::new(),
        )
    };
    let cold: Vec<_> = points
        .iter()
        .map(|&offset| {
            let _scope = AnalyzerQueryScope::new(&analyzer);
            traced(&[offset]).remove(0)
        })
        .collect();
    let _scope = AnalyzerQueryScope::new(&analyzer);
    let memo = analyzer
        .inner
        .active_query_request_memo::<crate::analyzer::jvm::native_points::JvmImportContextSnapshots>()
        .unwrap();
    let untraced_site = site(source);
    let untraced = resolve_java_type_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: None,
            site: &untraced_site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {},
    );
    assert!(
        matches!(untraced, BoundedResolution::Complete { .. }),
        "{untraced:?}"
    );
    assert_eq!(memo.entries.stats().entries, 1);
    assert_eq!(memo.restores.load(std::sync::atomic::Ordering::Relaxed), 0);
    let warm = traced(&points);
    for (index, ((outcome, trace), (cold_outcome, cold_trace))) in
        warm.iter().zip(&cold).enumerate()
    {
        assert_eq!(
            format!("{trace:?}"),
            format!("{cold_trace:?}"),
            "rejection metadata at point {index}"
        );
        assert_eq!(
            format!("{outcome:?}"),
            format!("{cold_outcome:?}"),
            "answer at point {index}"
        );
    }
    assert_eq!(
        memo.restores.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the second traced point restores the traced snapshot"
    );
}

#[test]
fn import_snapshot_acquisition_cancellation_takes_precedence() {
    use crate::analyzer::jvm::external::{
        with_acquisition_observer, with_external_data_stop_for_test,
    };
    use brokk_bifrost_analysis::analyzer::native_points::{
        open_native_point_operation_with_services_for_test, selected_analyzer_services_for_test,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome;
    let (_project, analyzer) = fixture();
    let cancellation = CancellationToken::new();
    let _scope = AnalyzerQueryScope::with_outer_request(
        &analyzer,
        brokk_bifrost_analysis::analyzer::OuterRequest::new(),
    );
    let services = selected_analyzer_services_for_test(&analyzer);
    let SelectedResolutionOperationOpenOutcome::Ready(operation) =
        open_native_point_operation_with_services_for_test(
            &analyzer.inner,
            &services,
            &cancellation,
        )
        .unwrap()
    else {
        panic!("selected operation unavailable")
    };
    let cancelled = cancellation.clone();
    let result = with_acquisition_observer(
        move || cancelled.cancel(),
        || {
            with_external_data_stop_for_test(|| {
                crate::analyzer::jvm::native_points::request_base_import_context(
                    &analyzer.inner,
                    &analyzer,
                    operation.as_ref(),
                    Language::Java,
                    CALLER_PATH,
                    &cancellation,
                )
                .unwrap()
            })
        },
    );
    assert!(cancellation.is_cancelled(), "acquisition observer must run");
    assert!(matches!(result, Some(JavaImportContext::Cancelled)));
}

#[test]
fn java_import_context_snapshot_operation_ordering() {
    use brokk_bifrost_analysis::analyzer::native_points::open_native_point_operation_for_test;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionOperationOpenOutcome,
        jvm_context::{JvmContextReadProfile, JvmImportContextSnapshotRefusal},
    };
    use brokk_bifrost_resolution::resolution::SharedNameInterner;
    let (_project, analyzer) = fixture();
    let cancellation = CancellationToken::new();
    let open = || {
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            open_native_point_operation_for_test(&analyzer.inner, &cancellation).unwrap()
        else {
            panic!("selected operation unavailable")
        };
        operation
    };
    let publish = || {
        let operation = open();
        let key = operation
            .jvm_import_context_snapshot_key(Language::Java, CALLER_PATH)
            .unwrap()
            .unwrap();
        let (JavaImportContext::Ready { context, .. }, snapshot) = operation
            .jvm_import_context_with_snapshot(Language::Java, CALLER_PATH, &cancellation)
            .unwrap()
        else {
            panic!("fixture context is Ready")
        };
        // The publisher's cold build, before anything else touches the operation.
        let cold = (
            context.describe_for_test(),
            format!("{:?}", operation.ready().context_identities),
        );
        let snapshot = snapshot.unwrap();
        assert!(matches!(
            operation
                .jvm_import_context_with_snapshot(Language::Java, CALLER_PATH, &cancellation)
                .unwrap()
                .1,
            Err(JvmImportContextSnapshotRefusal::UsedOperation)
        ));
        (key, snapshot, cold)
    };
    {
        let operation = open();
        operation.ready().inventory.note_stage_content_commit();
        assert!(matches!(
            operation
                .jvm_import_context_with_snapshot(Language::Java, CALLER_PATH, &cancellation)
                .unwrap()
                .1,
            Err(JvmImportContextSnapshotRefusal::UsedOperation)
        ));
    }
    let (first_key, first, first_cold) = publish();
    let (second_key, second, second_cold) = publish();
    assert_eq!(first_key, second_key);
    assert_eq!(first_cold, second_cold, "two cold builds of one key agree");
    let restore = |snapshot: &brokk_bifrost_analysis::analyzer::store::resolution_operation::jvm_context::JvmImportContextSnapshot| {
        let operation = open();
        *operation.ready().jvm_context_profile.borrow_mut() = Some(JvmContextReadProfile::default());
        let JavaImportContext::Ready { context, .. } = operation.restore_jvm_import_context_snapshot(snapshot).unwrap().unwrap() else { panic!("published context is Ready") };
        let restored = (context.describe_for_test(), format!("{:?}", operation.ready().context_identities));
        let before = operation.ready().jvm_context_profile.borrow().as_ref().unwrap().calls("derive_file_context");
        assert!(matches!(operation.jvm_import_context_for_name(Language::Java, CALLER_PATH, "Target", &cancellation).unwrap(), JavaImportContext::Ready { .. }));
        assert_eq!(operation.ready().jvm_context_profile.borrow().as_ref().unwrap().calls("derive_file_context"), before);
        restored
    };
    // A restore reproduces the cold build that published it, field by field.
    assert_eq!(restore(&first), first_cold);
    assert_eq!(restore(&second), second_cold);
    let operation = open();
    operation.ready().shared_names().intern([42; 32]);
    assert!(matches!(
        operation
            .restore_jvm_import_context_snapshot(&first)
            .unwrap(),
        Err(JvmImportContextSnapshotRefusal::MintedNames)
    ));
}

#[test]
fn java_import_context_snapshot_refuses_persistently_interned_name() {
    use brokk_bifrost_analysis::analyzer::native_points::open_native_point_operation_for_test;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionOperationOpenOutcome, jvm_context::JvmImportContextSnapshotRefusal,
    };
    let (_project, analyzer) = fixture();
    let cancellation = CancellationToken::new();
    let open = || {
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            open_native_point_operation_for_test(&analyzer.inner, &cancellation).unwrap()
        else {
            panic!("selected operation unavailable")
        };
        operation
    };
    let (published, snapshot) = {
        let operation = open();
        let (JavaImportContext::Ready { context, .. }, snapshot) = operation
            .jvm_import_context_with_snapshot(Language::Java, CALLER_PATH, &cancellation)
            .unwrap()
        else {
            panic!("fixture context is Ready")
        };
        (format!("{:?}", context.mounts), snapshot.unwrap())
    };
    let digest = snapshot
        .first_minted_digest()
        .expect("fixture minted a shared name");
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        analyzer.inner.analyzer_store().as_ref(),
    )
    .conn
    .execute(move |connection| {
        connection
            .execute(
                "INSERT INTO resolution_identities(identity_digest) VALUES (?1)",
                [digest.as_slice()],
            )
            .unwrap();
    });
    let operation = open();
    assert!(matches!(
        operation
            .restore_jvm_import_context_snapshot(&snapshot)
            .unwrap(),
        Err(JvmImportContextSnapshotRefusal::StoreInternedSincePublish)
    ));
    let JavaImportContext::Ready { context, .. } = operation
        .java_import_context(CALLER_PATH, &cancellation)
        .unwrap()
    else {
        panic!("cold context is Ready")
    };
    assert_eq!(published, format!("{:?}", context.mounts));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#8166: candidate path hydration re-read the same persisted path rows; 94.5% of key reads repeated within one point operation"
)]
fn java_native_batch_candidate_paths_keep_operation_ledgers() {
    use brokk_bifrost_analysis::analyzer::capture_query_reads;
    use brokk_bifrost_analysis::analyzer::native_points::{
        native_point_operation_open_count_for_test,
        reset_native_point_operation_open_count_for_test,
    };

    const CALLER: &str = "package use; import dep.*; class Use { Target field; }";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file(CALLER_PATH, CALLER)
        .file(PROVIDER_PATH, "package dep; public class Target {}")
        .build();
    // Acquisition completeness requires the filesystem project's certified view.
    let analyzer = prepared_java_analyzer(fixture.certified_project_dyn());
    let _inventory = analyzer.external_declaration_index();
    let file = fixture.file(CALLER_PATH);
    let site = site(CALLER);
    let tree = brokk_bifrost_jvm::java::declarations::parse_tree(CALLER).unwrap();
    let query = BoundedReceiverQuery {
        analyzer: &analyzer,
        file: &file,
        source: CALLER,
        tree: Some(&tree),
        site: &site,
        budget: Default::default(),
        cancellation: None,
    };
    let batch = NativePointBatch::new(
        &analyzer.inner,
        &analyzer,
        file.clone(),
        CALLER.into(),
        None,
    )
    .unwrap()
    .expect("selected batch inputs are ready");
    batch
        .persisted_reads_for_test()
        .observe_candidate_paths_for_test();
    reset_native_point_operation_open_count_for_test();
    let (first, reads) = capture_query_reads(&analyzer, || {
        resolve_java_definition_with_evidence_uncached(query, Some(&batch), || {})
    });
    let BoundedResolution::Complete {
        value: first,
        work: cold_work,
    } = first
    else {
        panic!("cold point must complete")
    };
    assert_eq!(first.outcome.status, DefinitionLookupStatus::Resolved);
    let operations = native_point_operation_open_count_for_test();
    assert!(operations > 0, "the cold point opens an operation");
    assert!(!reads.keys().is_empty(), "the fill must record real reads");
    let cold_paths = batch
        .persisted_reads_for_test()
        .take_candidate_paths_for_test();
    assert!(!cold_paths.is_empty());
    assert!(cold_paths.iter().any(|paths| !paths.is_empty()));
    let cold_path_counts = batch
        .persisted_reads_for_test()
        .candidate_path_counts_for_test();
    assert!(cold_path_counts.0 > 0);
    eprintln!(
        "candidate path SQL/fills/refusals/bytes: {cold_path_counts:?}; average charged bytes {}",
        cold_path_counts.3 / cold_path_counts.1
    );
    let cold_counts = batch.persisted_read_counts_for_test();
    assert!(
        cold_counts.0 > 0 && cold_counts.1 > 0,
        "both SQL families ran: {cold_counts:?}"
    );
    let (second, later_reads) = capture_query_reads(&analyzer, || {
        resolve_java_definition_with_evidence_uncached(query, Some(&batch), || {})
    });
    let BoundedResolution::Complete {
        value: second,
        work: warm_work,
    } = second
    else {
        panic!("warm point must complete")
    };
    assert_eq!(
        cold_work, warm_work,
        "all scope, candidate, and receiver work counters are unchanged at the same budget"
    );
    let warm_paths = batch
        .persisted_reads_for_test()
        .take_candidate_paths_for_test();
    assert_eq!(cold_paths, warm_paths);
    let warm_path_counts = batch
        .persisted_reads_for_test()
        .candidate_path_counts_for_test();
    assert!(
        warm_path_counts.0 - cold_path_counts.0 < cold_path_counts.0,
        "warm point must run fewer hydration statements: {cold_path_counts:?} -> {warm_path_counts:?}"
    );
    // Hydration records no ledger keys itself. Its consumers must still record
    // all three read channels in each operation, including when rows are memo hits.
    assert_eq!(
        later_reads.execution_dependences(),
        reads.execution_dependences()
    );
    assert_eq!(
        batch.persisted_read_counts_for_test(),
        cold_counts,
        "warm point executes neither persisted SQL family"
    );
    assert_eq!(cold_counts.2, 0);
    assert_eq!(second.outcome.status, first.outcome.status);
    assert_eq!(later_reads.keys(), reads.keys());
    assert_eq!(later_reads.unattributed_reads(), reads.unattributed_reads());
    assert_eq!(
        native_point_operation_open_count_for_test(),
        operations * 2,
        "each point keeps its own operation"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#11529: an equal omission of one JVM operation passed, since empty profiles emitted no line and lines had no identity"
)]
fn jvm_operation_lines_cover_every_request_range_exactly() {
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupRequest, resolve_call_target_batch_with_source,
    };
    use brokk_bifrost_core::analyzer::query_token::QueryScope;
    use serde_json::Value;
    use std::collections::{BTreeMap, BTreeSet};

    // The profile path is read once per process, so the child process owns it.
    const CHILD: &str = "BIFROST_TEST_JVM_OPERATION_INVENTORY_CHILD";
    let profile = tempfile::TempDir::new().unwrap();
    let seam = profile.path().join("seam.jsonl");
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "analyzer::java::native_points::tests::jvm_operation_lines_cover_every_request_range_exactly",
                "--nocapture",
            ])
            .env("BIFROST_SEAM_PROFILE", &seam)
            .env(CHILD, "1")
            .env("BIFROST_TRIAL_NATIVE_JAVA", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let rows = std::fs::read_to_string(&seam)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        let operations = rows
            .iter()
            .filter(|row| row["kind"] == "jvm_operation_reads")
            .collect::<Vec<_>>();
        let requests = rows
            .iter()
            .filter(|row| row["kind"] == "request")
            .collect::<Vec<_>>();
        let ids = operations
            .iter()
            .map(|operation| operation["op"].as_u64().unwrap())
            .collect::<Vec<_>>();
        // Every id is written once, with nothing missing below the highest.
        assert_eq!(
            ids.iter().copied().collect::<BTreeSet<_>>(),
            (0..ids.len() as u64).collect::<BTreeSet<_>>(),
            "ids are unique and dense: {ids:?}"
        );
        assert!(
            operations
                .iter()
                .all(|operation| operation["status"] == "completed")
        );
        let by_id = operations
            .iter()
            .map(|operation| (operation["op"].as_u64().unwrap(), *operation))
            .collect::<BTreeMap<_, _>>();
        // Four requests: two sequential, then a nested pair that overlap.
        assert_eq!(requests.len(), 4, "{requests:?}");
        let mut covered = BTreeSet::new();
        for request in &requests {
            let seq = request["seq"].as_u64().unwrap();
            let range = &request["jvm_operations"];
            let (first, next) = (
                range["first"].as_u64().unwrap(),
                range["next"].as_u64().unwrap(),
            );
            assert!(next > first, "request {seq} opened no operation: {request}");
            assert_eq!(range["completed"].as_u64().unwrap(), next - first);
            for id in first..next {
                let operation = by_id[&id];
                if request["overlapped"] == true {
                    assert!(
                        operation["overlapped"] == true || operation["request"].is_u64(),
                        "{operation}"
                    );
                } else {
                    assert_eq!(operation["request"], seq, "{operation}");
                    assert!(operation.get("unattributed").is_none());
                }
                // Overlapping requests share the ids opened while both were open.
                if request["overlapped"] == true {
                    covered.insert(id);
                } else {
                    assert!(covered.insert(id), "id {id} is in two request ranges");
                }
            }
        }
        // The batch outside every request is unattributed, and only it is.
        let unattributed = by_id
            .iter()
            .filter(|(_, operation)| operation["unattributed"] == true)
            .map(|(id, _)| *id)
            .collect::<BTreeSet<_>>();
        assert!(!unattributed.is_empty());
        assert_eq!(
            unattributed,
            (0..ids.len() as u64)
                .collect::<BTreeSet<_>>()
                .difference(&covered)
                .copied()
                .collect::<BTreeSet<_>>()
        );
        // The overlapped pair is two requests that opened together.
        assert!(requests[2]["overlapped"] == true && requests[3]["overlapped"] == true);
        assert!(requests[0]["overlapped"] == false && requests[1]["overlapped"] == false);
        // An operation that read nothing is an explicit empty line.
        assert!(
            operations
                .iter()
                .any(|operation| operation["reads"].as_array().unwrap().is_empty()),
            "{operations:?}"
        );
        assert!(
            operations
                .iter()
                .any(|operation| !operation["reads"].as_array().unwrap().is_empty())
        );
        return;
    }

    let source = "package p; class A { void run(Missing a) { f(f(f(0))); f(0); } }";
    let path = "src/main/java/p/A.java";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file(path, source)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let _inventory = analyzer.external_declaration_index();
    let file = fixture.file(path);
    let tree = brokk_bifrost_analysis::analyzer::usages::get_definition::parse_tree_for_language(
        &file,
        Language::Java,
        source,
    )
    .unwrap();
    let mut pending = vec![tree.root_node()];
    let mut sites = Vec::new();
    while let Some(node) = pending.pop() {
        if node.kind() == "method_invocation" {
            sites.push(node.child_by_field_name("name").unwrap());
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    sites.sort_by_key(|node| node.start_byte());
    let lookup = || {
        let requests = sites
            .iter()
            .map(|node| DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(node.start_byte()),
                end_byte: Some(node.end_byte()),
            })
            .collect();
        let scope = AnalyzerQueryScope::new(&analyzer);
        let outcomes = resolve_call_target_batch_with_source(
            &analyzer,
            scope.token(),
            requests,
            file.clone(),
            source.into(),
            None,
        );
        assert_eq!(outcomes.len(), sites.len());
    };
    use brokk_bifrost_analysis::seam_profile::request_scope;
    {
        let _request = request_scope("first");
        lookup();
        // An operation that opens and reads nothing: a known-empty line, not
        // an absent one. Point lookups always read, so open one directly.
        let cancellation = CancellationToken::new();
        let recipe =
            crate::analyzer::jvm::selected_operation::SelectedJvmRecipe::new(analyzer.inner())
                .unwrap();
        let opened = recipe.open(&cancellation).unwrap();
        assert!(matches!(
            opened,
            crate::analyzer::jvm::selected_operation::SelectedJvmOperationOutcome::Ready(_)
        ));
        drop(opened);
    }
    {
        let _request = request_scope("second");
        lookup();
    }
    {
        let _outer = request_scope("outer");
        let _inner = request_scope("inner");
        lookup();
    }
    // Opened while no request is: a warm-up or a path no tool call covers.
    lookup();
}

/// Resolve `names` in one request, and check that every point after the first
/// restores the file's import context and answers exactly as a cold request.
fn assert_points_restore_one_import_context<A>(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
    inner: &brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer<A>,
    file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    source: &str,
    names: &[&str],
) where
    A: brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter,
{
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::native_points::probe_native_definition;
    use brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest;

    let resolve = |name: &str| {
        let start = source.rfind(name).unwrap();
        let request = SourceLocationRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(start),
            end_byte: Some(start + name.len()),
        };
        let outcome = complete(
            probe_native_definition(
                analyzer,
                &request,
                source,
                Default::default(),
                &CancellationToken::new(),
            )
            .unwrap(),
        );
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Resolved,
            "{name}: {outcome:#?}"
        );
        format!("{outcome:?}")
    };
    let cold: Vec<_> = names
        .iter()
        .map(|name| {
            let _scope = AnalyzerQueryScope::new(analyzer);
            resolve(name)
        })
        .collect();
    let _scope = AnalyzerQueryScope::new(analyzer);
    let memo = inner
        .active_query_request_memo::<crate::analyzer::jvm::native_points::JvmImportContextSnapshots>()
        .unwrap();
    for (index, name) in names.iter().enumerate() {
        assert_eq!(resolve(name), cold[index], "{name}");
        assert_eq!(memo.entries.stats().entries, 1, "{name}");
        assert_eq!(
            memo.restores.load(std::sync::atomic::Ordering::Relaxed),
            index,
            "{name}: every point after the first restores the published context"
        );
    }
}

/// Resolve `names` twice in one request, each point in its own operation, and
/// check that the second pass takes the first pass's pure persisted reads from
/// the request (#15340) and answers exactly as a cold request.
fn assert_points_share_point_reads<A>(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
    inner: &brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer<A>,
    file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    source: &str,
    names: &[&str],
) -> usize
where
    A: brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter,
{
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::native_points::{
        probe_native_definition, request_point_read_counts_for_test,
    };
    use brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest;

    let resolve = |name: &str| {
        let start = source.rfind(name).unwrap();
        let request = SourceLocationRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(start),
            end_byte: Some(start + name.len()),
        };
        format!(
            "{:?}",
            complete(
                probe_native_definition(
                    analyzer,
                    &request,
                    source,
                    Default::default(),
                    &CancellationToken::new(),
                )
                .unwrap(),
            )
        )
    };
    let cold: Vec<_> = names
        .iter()
        .map(|name| {
            let _scope = AnalyzerQueryScope::new(analyzer);
            resolve(name)
        })
        .collect();
    let (_, hits_before) = request_point_read_counts_for_test(inner);
    let _scope = AnalyzerQueryScope::new(analyzer);
    for (index, name) in names.iter().enumerate() {
        assert_eq!(resolve(name), cold[index], "{name}");
    }
    let (published, hits_first) = request_point_read_counts_for_test(inner);
    assert!(published > 0, "the first pass publishes its point reads");
    for (index, name) in names.iter().enumerate() {
        assert_eq!(resolve(name), cold[index], "{name}: second pass");
    }
    let (republished, hits_second) = request_point_read_counts_for_test(inner);
    assert_eq!(
        republished, published,
        "the second pass reads no row the first pass published"
    );
    assert!(
        hits_second > hits_first && hits_first >= hits_before,
        "the second pass takes its rows from the request: {hits_before} {hits_first} {hits_second}"
    );
    published
}

const WILDCARD_IMPORT_CALLS: [&str; 3] = ["first", "second", "third"];
const WILDCARD_IMPORT_PACKS: &str = r#"{"schema_version":1,"ecosystems":[],"enable":[]}"#;

fn hermetic_empty_jvm_repository() -> (tempfile::TempDir, AnalyzerConfig) {
    let empty_repository = tempfile::tempdir().unwrap();
    let mut config = brokk_bifrost_analysis::test_support::hermetic_jvm_config();
    config.jvm.external_dependencies.repository_roots = vec![empty_repository.path().to_path_buf()];
    config.jvm.external_dependencies.gradle_cache_roots =
        vec![empty_repository.path().to_path_buf()];
    (empty_repository, config)
}

/// A Scala file whose three calls bind through one wildcard import.
fn scala_wildcard_import_calls() -> (
    tempfile::TempDir,
    BuiltInlineTestProject,
    crate::analyzer::ScalaAnalyzer,
    &'static str,
    &'static str,
) {
    let source = "package use\n\nimport dep.Helper._\n\nobject Use {\n  def run(): Int = first() + second() + third()\n}\n";
    let path = "src/main/scala/use/Use.scala";
    let fixture = InlineTestProject::with_language(Language::Scala)
        .file(path, source)
        .file(
            "src/main/scala/dep/Helper.scala",
            "package dep\n\nobject Helper {\n  def first(): Int = 1\n  def second(): Int = 2\n  def third(): Int = 3\n}\n",
        )
        .file(".bifrost/packs.json", WILDCARD_IMPORT_PACKS)
        .build();
    let (repository, config) = hermetic_empty_jvm_repository();
    let analyzer = crate::analyzer::ScalaAnalyzer::new_with_config(fixture.project_dyn(), config);
    ensure_analyzer_resolution(&analyzer);
    let _inventory = analyzer.external_declaration_index();
    (repository, fixture, analyzer, path, source)
}

/// A Kotlin file whose three calls bind through one star import.
fn kotlin_wildcard_import_calls() -> (
    tempfile::TempDir,
    BuiltInlineTestProject,
    crate::analyzer::KotlinAnalyzer,
    &'static str,
    &'static str,
) {
    let source = "package use\n\nimport dep.*\n\nfun run(): Int = first() + second() + third()\n";
    let path = "src/main/kotlin/use/Use.kt";
    let fixture = InlineTestProject::with_language(Language::Kotlin)
        .file(path, source)
        .file(
            "src/main/kotlin/dep/Helper.kt",
            "package dep\n\nfun first(): Int = 1\nfun second(): Int = 2\nfun third(): Int = 3\n",
        )
        .file(".bifrost/packs.json", WILDCARD_IMPORT_PACKS)
        .build();
    let (repository, config) = hermetic_empty_jvm_repository();
    let analyzer = crate::analyzer::KotlinAnalyzer::new_with_config(fixture.project_dyn(), config);
    ensure_analyzer_resolution(&analyzer);
    let _inventory = analyzer.external_declaration_index();
    (repository, fixture, analyzer, path, source)
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#14711: each Kotlin or Scala point rebuilt its whole file's import context, so one file's call targets used a rule's entire deadline"
)]
fn kotlin_and_scala_points_restore_one_import_context_per_request() {
    let (_repository, fixture, analyzer, path, source) = scala_wildcard_import_calls();
    assert_points_restore_one_import_context(
        &analyzer,
        analyzer.tree_sitter_analyzer(),
        &fixture.file(path),
        source,
        &WILDCARD_IMPORT_CALLS,
    );
    let (_repository, fixture, analyzer, path, source) = kotlin_wildcard_import_calls();
    assert_points_restore_one_import_context(
        &analyzer,
        analyzer.tree_sitter_analyzer(),
        &fixture.file(path),
        source,
        &WILDCARD_IMPORT_CALLS,
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15340: every Kotlin or Scala point operation reread the pure persisted rows of the file it resolves in, 93% of one request's SQL reads"
)]
fn kotlin_and_scala_points_share_point_reads_per_request() {
    let (_repository, fixture, analyzer, path, source) = scala_wildcard_import_calls();
    let scala_reads = assert_points_share_point_reads(
        &analyzer,
        analyzer.tree_sitter_analyzer(),
        &fixture.file(path),
        source,
        &WILDCARD_IMPORT_CALLS,
    );
    assert!(
        scala_reads > 0,
        "the Scala request publishes the point reads its later points reuse"
    );
    let (_repository, fixture, analyzer, path, source) = kotlin_wildcard_import_calls();
    let kotlin_reads = assert_points_share_point_reads(
        &analyzer,
        analyzer.tree_sitter_analyzer(),
        &fixture.file(path),
        source,
        &WILDCARD_IMPORT_CALLS,
    );
    assert!(
        kotlin_reads > 0,
        "the Kotlin request publishes the point reads its later points reuse"
    );
}

#[test]
fn java_constructor_missing_or_ambiguous_owner_never_selects_a_descriptor() {
    for source in [
        "package use; class Use { void f() { new Missing(); } }",
        "package use; import a.Target; import b.Target; class Use { void f() { new Target(); } }",
    ] {
        let fixture = InlineTestProject::with_language(Language::Java)
            .file("src/use/Use.java", source)
            .file(
                "src/a/Target.java",
                "package a; public class Target { public Target() {} }",
            )
            .file(
                "src/b/Target.java",
                "package b; public class Target { public Target() {} }",
            )
            .build();
        let analyzer = prepared_java_analyzer(fixture.project_dyn());
        let file = fixture.file("src/use/Use.java");
        let name = if source.contains("Missing") {
            "Missing"
        } else {
            "Target"
        };
        let focus = source.rfind(name).unwrap();
        let resolved = native_evidence_at(&analyzer, &file, source, focus, name.len());
        assert!(
            resolved.evidence.exact_external_call().is_none(),
            "{source}: {resolved:?}"
        );
    }
}

#[test]
fn java_constructor_pre_cancelled_query_never_returns_a_descriptor() {
    let source = "package use; class Use { void f() { new Missing(); } }";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file("src/use/Use.java", source)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let file = fixture.file("src/use/Use.java");
    let tree = brokk_bifrost_jvm::java::declarations::parse_tree(source).unwrap();
    let start = source.rfind("Missing").unwrap();
    let reference = ResolvedReferenceSite {
        path: file.to_string(),
        text: "Missing".into(),
        range: Range {
            start_byte: start,
            end_byte: start + 7,
            start_line: 0,
            end_line: 0,
        },
        focus_start_byte: start,
        focus_end_byte: start + 7,
    };
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    let result = resolve_java_definition_with_evidence_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: Some(&tree),
            site: &reference,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: Some(&cancellation),
        },
        || {},
    );
    assert!(
        matches!(result, BoundedResolution::Cancelled { .. }),
        "{result:?}"
    );
}

#[test]
fn native_anonymous_creation_keeps_redacted_jdk_owner_as_type_only() {
    use crate::analyzer::jvm::external::{
        TestClassAccess, TestClassFile, TestClassMethod, test_class_file_bytes_with_access,
    };
    use crate::analyzer::jvm::jmod_artifact::test_module_info_class_bytes;
    use brokk_bifrost_core::analyzer::config::{
        JvmSourceToolchainBinding, JvmStandardLibraryDiscoveryConfig,
    };
    use std::io::Write;

    let directory = tempfile::tempdir().unwrap();
    let home = brokk_bifrost_analysis::test_support::write_jdk_release(
        &directory.path().join("jdk"),
        "21.0.2",
    );
    std::fs::create_dir_all(home.join("jmods")).unwrap();
    let mut zip =
        zip::ZipWriter::new(std::fs::File::create(home.join("jmods/java.base.jmod")).unwrap());
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zip.start_file("classes/module-info.class", options)
        .unwrap();
    zip.write_all(&test_module_info_class_bytes(&["java/lang"], &[]))
        .unwrap();
    for (name, parent, flags, methods, method_flags) in [
        ("Object", "", 0x21, vec![], vec![]),
        ("Hidden", "java/lang/Object", 0x20, vec![], vec![]),
        ("Runnable", "java/lang/Object", 0x601, vec![], vec![]),
        (
            "First",
            "java/lang/Hidden",
            0x21,
            vec![TestClassMethod {
                name: "<init>",
                descriptor: "()V",
                is_static: false,
            }],
            vec![0x1],
        ),
    ] {
        let internal = format!("java/lang/{name}");
        let class = TestClassFile {
            internal_name: &internal,
            super_internal_name: parent,
            methods: &methods,
            private_nested: false,
        };
        zip.start_file(format!("classes/{internal}.class"), options)
            .unwrap();
        zip.write_all(&test_class_file_bytes_with_access(
            &class,
            TestClassAccess {
                class: flags,
                methods: &method_flags,
                interfaces: &[],
            },
        ))
        .unwrap();
    }
    zip.finish().unwrap();
    let source = "package client; class App { class Own {} void call(First outer) { new First(); new First() {}; new <String> First(); outer.new First(); outer.new First() {}; outer /* qualifier */ . new /* creation */ First() {}; (outer).new First() {}; new <String> First() {}; new Missing() {}; new Own() {}; class java {} new java.lang.Runnable() {}; } } class Generic<First> { void run() { new First() {}; } }";
    let imported_source = "package client; import java.lang.First; class Imported { void call() { new First() {}; } }";
    let project = InlineTestProject::with_language(Language::Java)
        .file("src/App.java", source)
        .file("src/Imported.java", imported_source)
        .build();
    let mut config = AnalyzerConfig::default();
    config.jvm.standard_library_discovery = JvmStandardLibraryDiscoveryConfig {
        source_toolchains: vec![JvmSourceToolchainBinding::new("src".into(), home)],
        discover_java_home: false,
        ..Default::default()
    };
    // Inline workspaces do not run the service's dependency activation. Mint
    // the real selected JMOD pack before exercising the native point query.
    let workspace = project.workspace_analyzer(config.clone());
    ensure_workspace_resolution(&workspace);
    let catalog =
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticPackCatalog::open_ephemeral(
            brokk_bifrost_analysis::analyzer::semantic_model::CatalogOptions::default(),
        )
        .unwrap();
    let request = brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRequest {
        release_selection: Default::default(),
        host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
        approximate_standard_libraries: Vec::new(),
        bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
        evidence: Vec::new(), controls: Vec::new(), limits: Default::default(),
    };
    let cancellation = CancellationToken::new();
    let activation = workspace.activate_dependency_packs(
        &config,
        &[brokk_bifrost_analysis::analyzer::workspace::DependencyPackEcosystem::Jvm],
        brokk_bifrost_analysis::analyzer::workspace::DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &request,
            limits: Default::default(),
            cancellation: &cancellation,
        },
    );
    assert!(matches!(activation.runtime,
        Some(brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelRuntimeOutcome::Ready { .. })),
        "real JMOD activation: {activation:?}");
    let analyzer = workspace.analyzer();
    let file = project.file("src/App.java");
    let at = |text: &str| {
        source.find(text).unwrap()
            + text.find("First").unwrap_or_else(|| {
                if text.contains("Missing") {
                    text.find("Missing").unwrap()
                } else {
                    text.find("Own").unwrap()
                }
            })
    };
    let ordinary = native_evidence_at(analyzer, &file, source, at("new First();"), "First".len());
    let proof = ordinary
        .evidence
        .exact_external_call()
        .unwrap_or_else(|| panic!("ordinary redacted-owner constructor is selected: {ordinary:?}"));
    assert_eq!(proof.canonical_callee(), "java.lang.First.<init>");
    let anonymous =
        native_evidence_at(analyzer, &file, source, at("new First() {}"), "First".len());
    assert_eq!(
        anonymous.outcome.status,
        DefinitionLookupStatus::NoDefinition,
        "an unproven implicit superclass retains the ordinary type miss: {anonymous:?}"
    );
    assert!(
        anonymous.evidence.exact_external_call().is_none(),
        "anonymous creation is a type reference: {anonymous:?}"
    );
    assert!(
        anonymous.evidence.external_callee_identity().is_none(),
        "anonymous creation must not publish constructor identity: {anonymous:?}"
    );
    assert!(
        anonymous
            .outcome
            .diagnostics
            .iter()
            .all(|diagnostic| !diagnostic.message.contains("First.<init>")),
        "anonymous lookup must not claim a constructor: {anonymous:?}"
    );
    let imported_file = project.file("src/Imported.java");
    let imported = native_evidence_at(
        analyzer,
        &imported_file,
        imported_source,
        imported_source.rfind("First").unwrap(),
        "First".len(),
    );
    assert_eq!(
        imported.outcome.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "an explicitly imported external superclass keeps the ordinary type boundary: {imported:?}"
    );
    assert!(imported.evidence.exact_external_call().is_none());
    assert!(imported.evidence.external_callee_identity().is_none());
    for qualified in [
        "outer.new First() {}",
        "outer /* qualifier */ . new /* creation */ First() {}",
        "(outer).new First() {}",
    ] {
        let answer = native_evidence_at(analyzer, &file, source, at(qualified), "First".len());
        assert_ne!(
            answer
                .outcome
                .reference
                .as_ref()
                .map(|reference| reference.text.as_str()),
            Some("java.lang.First"),
            "a qualified anonymous superclass cannot bind the lexical JDK type: {qualified}: {answer:?}"
        );
        assert!(
            answer
                .outcome
                .diagnostics
                .iter()
                .all(|diagnostic| diagnostic.kind != "java_anonymous_supertype_external_boundary"),
            "qualified anonymous creation must not publish the lexical fallback boundary: {answer:?}"
        );
        assert!(
            answer.evidence.exact_external_call().is_none(),
            "qualified anonymous creation cannot select a constructor: {answer:?}"
        );
        assert!(
            answer.evidence.external_callee_identity().is_none(),
            "qualified anonymous creation cannot publish a constructor identity: {answer:?}"
        );
    }
    let generic = native_evidence_at(
        analyzer,
        &file,
        source,
        at("new <String> First() {}"),
        "First".len(),
    );
    assert!(
        generic.evidence.exact_external_call().is_none(),
        "anonymous creation has no constructor proof even with explicit type arguments: {generic:?}"
    );
    let missing = native_evidence_at(
        analyzer,
        &file,
        source,
        at("new Missing() {}"),
        "Missing".len(),
    );
    assert_ne!(
        missing.outcome.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "an unknown superclass must not acquire an external boundary: {missing:?}"
    );
    let qualified_start = source.find("new java.lang.Runnable()").unwrap() + "new java.lang.".len();
    let bound_miss = native_evidence_at(analyzer, &file, source, qualified_start, "Runnable".len());
    assert!(bound_miss.evidence.exact_external_call().is_none());
    assert!(
        bound_miss
            .outcome
            .reference
            .as_ref()
            .is_none_or(|reference| reference.text != "java.lang.Runnable"),
        "a local class named java binds the prefix and its missing member stops lookup: {bound_miss:?}"
    );
    assert!(
        bound_miss
            .outcome
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.kind != "java_anonymous_supertype_external_boundary"),
        "a bound-prefix miss must not reach the implicit-java.lang retry: {bound_miss:?}"
    );
    let shadowed = native_evidence_at(
        analyzer,
        &file,
        source,
        source.rfind("new First() {}").unwrap() + "new ".len(),
        "First".len(),
    );
    assert_ne!(
        shadowed.outcome.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "a shadowing type parameter cannot select the JDK owner: {shadowed:?}"
    );
    assert!(shadowed.evidence.exact_external_call().is_none());
    let local = native_evidence_at(analyzer, &file, source, at("new Own() {}"), "Own".len());
    assert!(
        local
            .outcome
            .definitions
            .iter()
            .any(|definition| definition.identifier() == "Own"),
        "a workspace superclass retains its selected type: {local:?}"
    );
    for text in ["new <String> First()", "outer.new First()"] {
        let refused = native_evidence_at(analyzer, &file, source, at(text), "First".len());
        assert!(
            refused.evidence.exact_external_call().is_none(),
            "unsupported explicit arguments or enclosing instance: {refused:?}"
        );
    }
}

#[test]
fn anonymous_supertype_site_walk_stays_structured_and_observes_cancellation() {
    let source = "class App { void call(Outer outer) { new First() {}; outer /* a */ . new /* b */ Qualified() {}; new <String> Generic() {}; unknown(); } }";
    let project = InlineTestProject::with_language(Language::Java)
        .file("App.java", source)
        .build();
    let analyzer = prepared_java_analyzer(project.project_dyn());
    let file = project.file("App.java");
    let tree = brokk_bifrost_jvm::java::declarations::parse_tree(source).unwrap();
    let site = |name: &str| {
        let start = source.find(name).unwrap();
        ResolvedReferenceSite {
            path: file.to_string(),
            text: name.to_owned(),
            range: Range {
                start_byte: start,
                end_byte: start + name.len(),
                start_line: 0,
                end_line: 0,
            },
            focus_start_byte: start,
            focus_end_byte: start + name.len(),
        }
    };
    let anonymous = site("First");
    let unrelated = site("unknown");
    let qualified = site("Qualified");
    let generic = site("Generic");
    let work = ReceiverAnalysisWork::default();
    let query = BoundedReceiverQuery {
        analyzer: &analyzer,
        file: &file,
        source,
        tree: Some(&tree),
        site: &anonymous,
        budget: ReceiverAnalysisBudget::default(),
        cancellation: None,
    };
    assert!(
        java_native_anonymous_type_at_site(&query, &work)
            .unwrap()
            .is_some()
    );
    assert!(
        java_native_anonymous_type_at_site(
            &BoundedReceiverQuery {
                site: &unrelated,
                ..query
            },
            &work
        )
        .unwrap()
        .is_none()
    );
    assert!(
        java_native_anonymous_type_at_site(
            &BoundedReceiverQuery {
                site: &qualified,
                ..query
            },
            &work
        )
        .unwrap()
        .is_none(),
        "an enclosing qualifier excludes the lexical retry"
    );
    assert!(
        java_native_anonymous_type_at_site(
            &BoundedReceiverQuery {
                site: &generic,
                ..query
            },
            &work
        )
        .unwrap()
        .is_some(),
        "constructor type arguments do not change the superclass type query"
    );
    assert_cancellation_and_budget(query, |query, after_open| {
        resolve_java_definition_with_evidence_bounded(query, after_open)
    });
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(matches!(
        java_native_anonymous_type_at_site(
            &BoundedReceiverQuery {
                cancellation: Some(&cancelled),
                ..query
            },
            &work
        ),
        Err(JavaNativePointStop::Cancelled(_))
    ));
}

#[test]
fn provider_stop_keeps_previously_spent_native_work() {
    let spent = ReceiverAnalysisWork {
        scope_nodes: 3,
        summary_expansions: 5,
        hierarchy_order_steps: 7,
        ..ReceiverAnalysisWork::default()
    };
    let result = preserve_work_on_provider_stop(
        BoundedResolution::Complete {
            value: (),
            work: spent,
        },
        true,
        None,
    );
    assert!(matches!(result, BoundedResolution::Unavailable { .. }));
    assert_eq!(result.work(), spent);
    assert_eq!(result.work().charged_total(), 15);
    let cancelled = preserve_work_on_provider_stop::<()>(
        BoundedResolution::Cancelled { work: spent },
        true,
        None,
    );
    assert!(matches!(cancelled, BoundedResolution::Cancelled { work } if work == spent));
    let exceeded = preserve_work_on_provider_stop::<()>(
        BoundedResolution::Exceeded {
            limit: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit::SummaryExpansions,
            work: spent,
        },
        true,
        None,
    );
    assert!(matches!(exceeded, BoundedResolution::Exceeded {
        limit: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit::SummaryExpansions,
        work,
    } if work == spent));
    let site = site(CALLER);
    let mut inner = unavailable_definition(&site, "earlier_gap", "earlier reason".into());
    inner.status = DefinitionLookupStatus::Incomplete;
    let incomplete = crate::analyzer::jvm::native_points::apply_provider_stop(
        BoundedResolution::Complete {
            value: inner.clone(),
            work: spent,
        },
        true,
    );
    assert!(
        matches!(incomplete, BoundedResolution::Complete { value, work }
        if value.status == DefinitionLookupStatus::Incomplete
            && value.diagnostics.iter().any(|diagnostic| diagnostic.kind == "earlier_gap")
            && value.definitions.is_empty() && work == spent)
    );
    inner.status = DefinitionLookupStatus::Cancelled;
    assert!(matches!(
        crate::analyzer::jvm::native_points::apply_provider_stop(
            BoundedResolution::Complete { value: inner.clone(), work: spent }, true,
        ),
        BoundedResolution::Cancelled { work } if work == spent
    ));
    inner.status = DefinitionLookupStatus::ExceededBudget(ReceiverBudgetLimit::ResolutionRounds);
    assert!(matches!(
        crate::analyzer::jvm::native_points::apply_provider_stop(
            BoundedResolution::Complete { value: inner.clone(), work: spent }, true,
        ),
        BoundedResolution::Exceeded { limit: ReceiverBudgetLimit::ResolutionRounds, work } if work == spent
    ));
    inner.status = DefinitionLookupStatus::Unavailable;
    assert!(matches!(
        crate::analyzer::jvm::native_points::apply_provider_stop(
            BoundedResolution::Complete { value: inner, work: spent }, true,
        ),
        BoundedResolution::Unavailable { work, .. } if work == spent
    ));
}

#[test]
fn stopped_native_point_does_not_disable_retained_batch() {
    use crate::analyzer::jvm::external::with_external_data_stop_for_test;
    let (fixture, analyzer) = fixture();
    let file = fixture.file(CALLER_PATH);
    let site = site(CALLER);
    let tree = brokk_bifrost_jvm::java::declarations::parse_tree(CALLER).unwrap();
    let query = BoundedReceiverQuery {
        analyzer: &analyzer,
        file: &file,
        source: CALLER,
        tree: Some(&tree),
        site: &site,
        budget: Default::default(),
        cancellation: None,
    };
    let _scope = AnalyzerQueryScope::new(&analyzer);
    let batch = NativePointBatch::new(
        &analyzer.inner,
        &analyzer,
        file.clone(),
        CALLER.into(),
        None,
    )
    .unwrap()
    .expect("selected batch inputs are ready");
    let first = with_external_data_stop_for_test(|| {
        resolve_java_definition_with_evidence_in_batch(query, Some(&batch), || {})
    });
    assert!(
        matches!(
            first,
            BoundedResolution::Unavailable { .. }
                | BoundedResolution::Complete {
                    value: JavaNativeDefinitionResolution {
                        outcome: DefinitionLookupOutcome {
                            selection_reason: None,
                            status: DefinitionLookupStatus::Unavailable
                                | DefinitionLookupStatus::Incomplete,
                            ..
                        },
                        ..
                    },
                    ..
                }
        ),
        "{first:?}"
    );
    let second = resolve_java_definition_with_evidence_in_batch(query, Some(&batch), || {});
    assert!(
        matches!(
            second,
            BoundedResolution::Complete {
                value: JavaNativeDefinitionResolution {
                    outcome: DefinitionLookupOutcome {
                        selection_reason: None,
                        status: DefinitionLookupStatus::Resolved,
                        ..
                    },
                    ..
                },
                ..
            }
        ),
        "{second:?}"
    );
}

#[test]
fn stopped_native_point_does_not_disable_retained_scalar_session() {
    const CHILD: &str = "BIFROST_TEST_STOPPED_SCALAR_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "analyzer::java::native_points::tests::stopped_native_point_does_not_disable_retained_scalar_session", "--nocapture"])
            .env(CHILD, "1")
            .env("BIFROST_TRIAL_NATIVE_JAVA", "1")
            .output().unwrap();
        assert!(
            output.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupRequest, test_support::scalar_provider_stop_recovery,
    };
    let (fixture, analyzer) = fixture();
    let file = fixture.file(CALLER_PATH);
    let start = CALLER.rfind("Target").unwrap();
    let tree = brokk_bifrost_jvm::java::declarations::parse_tree(CALLER).unwrap();
    let request = DefinitionLookupRequest {
        file: file.clone(),
        line: None,
        column: None,
        start_byte: Some(start),
        end_byte: Some(start + "Target".len()),
    };
    let (first, second, store_failed) =
        scalar_provider_stop_recovery(&analyzer, request, file, CALLER.into(), &tree);
    assert!(
        !store_failed,
        "a provider stop must not record a sticky store failure: {first:?}, {second:?}"
    );
    assert!(
        first
            .iter()
            .all(|answer| answer.outcome.definitions.is_empty()),
        "{first:?}"
    );
    assert!(
        first.iter().any(|answer| matches!(
            answer.outcome.status,
            DefinitionLookupStatus::Unavailable | DefinitionLookupStatus::Incomplete
        )),
        "{first:?}"
    );
    assert!(
        second
            .iter()
            .any(|answer| answer.outcome.status == DefinitionLookupStatus::Resolved),
        "{second:?}"
    );
}

#[test]
fn jvm_external_owner_hook_cache_hit_preserves_selected_read_ledger() {
    use brokk_bifrost_analysis::analyzer::native_points::{
        open_native_point_operation_with_services_for_test, selected_analyzer_services_for_test,
    };
    use brokk_bifrost_analysis::analyzer::resolution::SelectedSemanticLocator;
    use brokk_bifrost_analysis::analyzer::resolution::batch::ResolutionBatchMetrics;
    use brokk_bifrost_analysis::analyzer::resolution::selected_context::SelectedResolutionContextValidationOutcome;
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context;
    use brokk_bifrost_analysis::analyzer::{
        AnalyzerConfig, AnalyzerQueryScope, WorkspaceAnalyzer, capture_query_reads,
    };
    use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
    use brokk_bifrost_store::analyzer::store::resolution_operation::{
        ConcreteFactOperationBlueprintConstruction, LocatedSemantic,
        SelectedResolutionContextMetrics, SelectedResolutionOperationOpenOutcome,
        jvm_context::JvmImportContext, jvm_demand::JvmForwardOperationContext,
    };
    let source = "package app\nimport probe.First\nimport probe.Other\nclass App { fun run() { First.abs(); Other.value(); First.max() } }";
    use crate::analyzer::jvm::external::{TestClassFile, TestClassMethod, write_test_class_jar};
    use brokk_bifrost_core::analyzer::config::{JvmDependencyDiscoveryMode, JvmExternalArtifact};
    let jars = tempfile::tempdir().unwrap();
    let jar = jars.path().join("probe.jar");
    write_test_class_jar(
        &jar,
        &[
            TestClassFile {
                internal_name: "probe/First",
                super_internal_name: "java/lang/Object",
                methods: &[
                    TestClassMethod {
                        name: "abs",
                        descriptor: "()V",
                        is_static: true,
                    },
                    TestClassMethod {
                        name: "max",
                        descriptor: "()V",
                        is_static: true,
                    },
                ],
                private_nested: false,
            },
            TestClassFile {
                internal_name: "probe/Other",
                super_internal_name: "java/lang/Object",
                methods: &[TestClassMethod {
                    name: "value",
                    descriptor: "()V",
                    is_static: true,
                }],
                private_nested: false,
            },
        ],
    );
    let mut config = AnalyzerConfig::default();
    config.jvm.external_dependencies.artifact_paths = vec![JvmExternalArtifact {
        artifact_path: jar,
        ..Default::default()
    }];
    config.jvm.dependency_discovery.mode = JvmDependencyDiscoveryMode::Disabled;
    config.jvm.standard_library_discovery.discover_java_home = false;
    let fixture = InlineTestProject::with_language(Language::Kotlin)
        .file("src/main/kotlin/app/App.kt", source)
        .build();
    let run = |warm: bool| {
        let project = fixture.project_dyn();
        let context = ephemeral_store_context(project.as_ref()).unwrap();
        let workspace =
            WorkspaceAnalyzer::build_with_store_context_for_test(project, config.clone(), context)
                .unwrap();
        ensure_workspace_resolution(&workspace);
        let analyzer = brokk_bifrost_analysis::analyzer::resolve_analyzer::<
            crate::analyzer::kotlin::KotlinAnalyzer,
        >(workspace.analyzer())
        .unwrap();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let _inventory = analyzer.external_declaration_index();
        let cancellation = CancellationToken::new();
        let services = selected_analyzer_services_for_test(analyzer);
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            open_native_point_operation_with_services_for_test(
                analyzer.tree_sitter_analyzer_for_test(),
                &services,
                &cancellation,
            )
            .unwrap()
        else {
            panic!("selected Java operation")
        };
        let lexical = operation.ready().lexical_source();
        let typed = operation.ready().typed_source();
        let path = "src/main/kotlin/app/App.kt";
        let refs: Vec<_> = ["First.abs", "Other.value", "First.max"]
            .into_iter()
            .map(|name| {
                let start = source.find(name).unwrap() + name.find('.').unwrap() + 1;
                let end = source[start..].find('(').unwrap() + start;
                let locator =
                    SelectedSemanticLocator::for_reference_range("kotlin", path, start, end);
                let LocatedSemantic::Found(reference) = operation
                    .ready()
                    .lookup_locator(&lexical, &locator, &cancellation)
                    .unwrap()
                else {
                    panic!("selected reference {name}")
                };
                reference
            })
            .collect();
        let JvmImportContext::Ready {
            context,
            scoped_gaps,
            ..
        } = operation
            .jvm_import_context(Language::Kotlin, path, &cancellation)
            .unwrap()
        else {
            panic!("JVM context")
        };
        let SelectedResolutionContextValidationOutcome::Ready(context) = operation
            .prepare_context(*context, &cancellation, &SelectedResolutionContextMetrics)
            .unwrap()
        else {
            panic!("context")
        };
        let ConcreteFactOperationBlueprintConstruction::Ready(blueprint) = operation
            .ready()
            .collect_blueprint(context, &cancellation)
            .unwrap()
        else {
            panic!("blueprint")
        };
        operation
            .ready()
            .register_context(&blueprint, &cancellation)
            .unwrap();
        let session = ResolutionSession::unbounded();
        operation.with_jvm_finalized_forward_operation_for_test(JvmForwardOperationContext { storage_language: "kotlin", blueprint: &blueprint, lexical: &lexical, typed: &typed, caller_path: path, import_gaps: &scoped_gaps, cancellation: &cancellation, session: &session }, |forward| {
            forward.enable_owner_hook_trace_for_test();
            let mut resolve = |index| {
                let before_owner = forward.owner_hook_reads_for_test().len();
                let before_scope = forward.scope_hook_reads_for_test().len();
                let answer = forward.resolve_reference_with_metrics(refs[index], &mut ResolutionBatchMetrics::default())?;
                Ok::<_, brokk_bifrost_analysis::analyzer::store::StoreError>((answer, forward.owner_hook_reads_for_test()[before_owner..].to_vec(), forward.scope_hook_reads_for_test()[before_scope..].to_vec()))
            };
            let first = resolve(if warm { 0 } else { 1 })?;
            let (second, ledger) = capture_query_reads(analyzer, || resolve(2));
            let (answer, owners, scopes) = second?;
            let targets = answer.binding().targets().iter().map(|&target| operation.ready().context_identities.external_member_identity(target).expect("external target identity")).collect::<Vec<_>>();
            let completion = brokk_bifrost_store::analyzer::store::resolution_operation::native_units::selected_public_completion_details_for_test(operation.ready(), answer.completion(), &cancellation, &session)?;
            Ok((first, (targets, completion, owners, scopes), ledger))
        }).unwrap()
    };
    let (cold_warmup, (cold_targets, cold_completion, cold_owners, cold_scopes), cold_ledger) =
        run(false);
    let (warmup, (warm_targets, warm_completion, warm_owners, warm_scopes), warm_ledger) =
        run(true);
    let (_, previous_owners, previous_scopes) = warmup;
    assert!(cold_warmup.1.iter().any(|(_, hit)| !hit));
    assert!(cold_warmup.2.iter().any(|(_, hit)| !hit));
    for (cold, warm, previous) in [
        (cold_owners, warm_owners, previous_owners),
        (cold_scopes, warm_scopes, previous_scopes),
    ] {
        assert!(cold.iter().any(|(_, hit)| !hit), "cold={cold:?}");
        assert!(
            warm.iter().any(|(keys, hit)| *hit
                && previous
                    .iter()
                    .any(|(prior, _)| keys.iter().any(|key| prior.contains(key)))),
            "warm={warm:?} previous={previous:?}"
        );
    }
    assert!(!cold_targets.is_empty());
    assert_eq!(cold_targets, warm_targets);
    assert_eq!(cold_completion, warm_completion);
    assert!(!cold_ledger.keys().is_empty());
    assert_eq!(cold_ledger.keys(), warm_ledger.keys());
    assert_eq!(
        cold_ledger.unattributed_reads(),
        warm_ledger.unattributed_reads()
    );
    assert_eq!(
        cold_ledger.execution_dependences(),
        warm_ledger.execution_dependences()
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#9853: enum constant body lacked its native synthetic definition identity"
)]
fn enum_constant_body_projects_to_its_native_hierarchy_definition() {
    use crate::analyzer::jvm::selected_operation::{
        SelectedJvmOperationOutcome, SelectedJvmRecipe,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::{
        SelectedNativeDefinition, SelectedNativeDefinitions,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        JvmSelectedOperation, LocatedSemantic,
    };
    use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;

    let fixture = InlineTestProject::with_language(Language::Java)
        .file(
            "p/Letter.java",
            "package p; enum Letter { A { void describe() {} }; void describe() {} }",
        )
        .build();
    let java = prepared_java_analyzer(fixture.project_dyn());
    let unit = java
        .all_declarations()
        .into_iter()
        .find(|unit| unit.fq_name_str() == "p.Letter$enum$0")
        .expect("enum constant synthetic class");
    assert!(unit.is_class() && unit.is_synthetic());
    let cancellation = CancellationToken::new();
    let recipe = SelectedJvmRecipe::new(&java.inner).unwrap();
    let SelectedJvmOperationOutcome::Ready(selected) = recipe.open(&cancellation).unwrap() else {
        panic!("selected JVM operation unavailable");
    };
    let operation: &dyn JvmSelectedOperation<'_> = &*selected;
    let session = ResolutionSession::unbounded();
    let LocatedSemantic::Found(definition) = operation
        .selected_hierarchy_definition(&unit, &cancellation, &session)
        .unwrap()
    else {
        panic!("enum body has no selected native definition");
    };
    let SelectedNativeDefinitions::Ready(rows) = operation
        .selected_hierarchy_definition_units(&[definition], &cancellation, &session)
        .unwrap()
    else {
        panic!("native definition projection unavailable");
    };
    assert_eq!(
        rows,
        vec![(definition, SelectedNativeDefinition::Unit(unit))]
    );
}

#[brokk_bifrost_test_macros::hardwon(
    "#9853: access filtering must not certify an inherited private member absent"
)]
#[test]
fn java_native_inaccessible_super_member_is_not_absent() {
    let source = "package p; class Base { private void hidden() {} } class Child extends Base { void use() { super.hidden(); } }";
    let outcome = native_java_definition_at("src/p/Child.java", source, "super.hidden()", "hidden");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Incomplete,
        "{outcome:?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .all(|d| d.kind != "no_indexed_definition"),
        "{outcome:?}"
    );
}

#[brokk_bifrost_test_macros::hardwon(
    "#9853: a denied inherited candidate must not obscure an accessible winner"
)]
#[test]
fn java_native_accessible_winner_stays_complete_with_denied_inherited_candidate() {
    let source = "package p; class Base { private void call() {} } class Child extends Base { public void call() {} void use() { this.call(); } }";
    let without_winner = source.replace("public void call() {} ", "");
    let denied =
        native_java_definition_at("src/p/Child.java", &without_winner, "this.call()", "call");
    assert_eq!(
        denied.status,
        DefinitionLookupStatus::Incomplete,
        "{denied:?}"
    );
    assert!(
        denied
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "UnsupportedSemantic"
                && diagnostic.message.contains("candidate-access-denied")),
        "{denied:?}"
    );
    let outcome = native_java_definition_at("src/p/Child.java", source, "this.call()", "call");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert_eq!(outcome.definitions[0].fq_name(), "p.Child.call");
}

#[brokk_bifrost_test_macros::hardwon(
    "#9853: an accessible same-owner overload must discharge a denied candidate"
)]
#[test]
fn java_native_same_owner_accessible_overload_stays_complete() {
    let source = "package p; class Target { public void run() {} private void run(int x) {} } class Use { void call(Target t) { t.run(); } }";
    let outcome = native_java_definition_at("src/p/Use.java", source, "t.run()", "run");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert_eq!(outcome.definitions[0].fq_name(), "p.Target.run");
}

#[brokk_bifrost_test_macros::hardwon("#9853: a propagated denial retains the denied declaration")]
#[test]
fn java_native_chained_denial_names_denied_declaration() {
    let source = "package p; class Value { public int shown; } class Target { private Value hidden; } class Use { int call(Target t) { return t.hidden.shown; } }";
    let outcome = native_java_definition_at("src/p/Use.java", source, "t.hidden.shown", "shown");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Incomplete,
        "{outcome:?}"
    );
    let access = outcome
        .diagnostics
        .iter()
        .filter(|d| d.message.contains("candidate-access-denied"))
        .collect::<Vec<_>>();
    assert!(!access.is_empty(), "{outcome:?}");
    assert!(
        access.iter().all(|d| d.message.contains("hidden")
            && !d.message.contains("\\\"spelling\\\":\\\"shown\\\"")),
        "{outcome:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#9853: a repeated member name cannot discharge its receiver's access denial"
)]
fn java_native_same_name_chain_keeps_denied_receiver_incomplete() {
    for source in [
        "package p; class B { public B hidden; } class A { private B hidden; } class Use { B call(A a) { return a.hidden.hidden; } }",
        "package p; class B { public B hidden; } class A { private B hidden; } class Use { A a; B call() { return this.a.hidden.hidden; } }",
    ] {
        let outcome = native_java_definition_at("src/p/Use.java", source, ".hidden;", "hidden");
        eprintln!("SAME_NAME_CHAIN {outcome:?}");
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Incomplete,
            "{outcome:?}"
        );
        assert!(
            outcome
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message.contains("candidate-access-denied")),
            "{outcome:?}"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22339: cancellation after JVM provider-frame preparation panicked instead of reporting Cancelled"
)]
fn java_native_imported_bound_reports_cancellation_at_provider_frame_lookup() {
    use brokk_bifrost_store::analyzer::store::resolution_operation::jvm_demand::CANCEL_AT_PROVIDER_FRAME_LOOKUP_FOR_TEST as ARMED;
    use std::sync::atomic::Ordering;
    // `Missing` names an unindexed single-type import, so its value type is
    // read through a prepared JVM provider frame in the store's demand closure.
    let source = "import ext.bridge.Missing; class C<T extends Missing> { void m() { T x = null; x.hop(); } }";
    let fixture = InlineTestProject::with_language(Language::Java)
        .file("src/C.java", source)
        .build();
    let analyzer = prepared_java_analyzer(fixture.project_dyn());
    let file = fixture.file("src/C.java");
    let tree = brokk_bifrost_jvm::java::declarations::parse_tree(source).unwrap();
    let site = site_at("src/C.java", source, "x.hop()", "hop");
    let bound_pos = source.find("Missing>").unwrap();
    let bound = tree
        .root_node()
        .named_descendant_for_byte_range(bound_pos, bound_pos + "Missing".len())
        .unwrap();
    assert_eq!(bound.kind(), "type_identifier");
    let read = |cancellation: &CancellationToken| {
        let query = BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: Some(&tree),
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: Some(cancellation),
        };
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let mut work = ReceiverAnalysisWork::default();
        java_native_expression_value_type_at_node_in_batch(query, bound, &mut work, None)
    };
    let complete = read(&CancellationToken::default())
        .expect("an uncancelled read completes")
        .expect("the bound has a reference site");
    assert!(
        complete
            .value_types
            .diagnostics
            .iter()
            .any(|d| d.kind == "jvm-import-owner-open"),
        "the bound reaches the unindexed import owner: {:?}",
        complete.value_types
    );
    let cancellation = CancellationToken::default();
    ARMED.store(cancellation.identity(), Ordering::SeqCst);
    let result = read(&cancellation);
    let unfired = ARMED.swap(0, Ordering::SeqCst);
    assert_eq!(
        unfired, 0,
        "the read reached a prepared provider frame lookup"
    );
    match result {
        Err(JavaNativePointStop::Cancelled(_)) => {}
        Err(stop) => panic!("expected Cancelled, got {stop:?}"),
        Ok(value) => panic!(
            "expected Cancelled, got a value: {:?}",
            value.map(|value| value.value_types)
        ),
    }
}
