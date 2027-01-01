use crate::analyzer::go::native_points::*;
use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead;
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayStatus;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_analysis::analyzer::languages::StructuralReceiverResolver;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRequest;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelRuntimeLimits;

use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SemanticPackCatalog;

use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

use brokk_bifrost_analysis::analyzer::usages::get_definition::ExactExternalCallProof;

use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use brokk_bifrost_analysis::analyzer::workspace::DependencyPackActivationOutcome;

use brokk_bifrost_analysis::analyzer::workspace::DependencyPackEcosystem;

use brokk_bifrost_analysis::analyzer::workspace::DependencyPackWorkspaceContext;

use brokk_bifrost_core::analyzer::config::GoAnalyzerConfig;

use brokk_bifrost_core::analyzer::config::GoDependencyDiscoveryConfig;

use brokk_bifrost_core::analyzer::config::GoDependencyDiscoveryMode;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::Language;

use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};
use brokk_bifrost_core::analyzer::model::Range;
use brokk_bifrost_core::analyzer::usages::receiver_analysis::{
    INTERACTIVE_TYPE_LOOKUP_BUDGET, ReceiverAnalysisBudget,
};
use brokk_bifrost_test_macros::hardwon;
use std::sync::Arc;
use tree_sitter::Parser;

#[test]
#[hardwon("#12125: public definition lookup panicked on a recovered Go type declaration")]
fn public_recovered_type_lookup_is_not_complete_empty() {
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupRequest, resolve_definition_batch_with_source_tree,
    };

    let source = "package p\n{\ntype T int\n";
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/recovery\n\ngo 1.22\n")
        .file(CALLER, source)
        .build();
    let mut config = AnalyzerConfig::default();
    config.go.dependency_discovery.mode = GoDependencyDiscoveryMode::Disabled;
    let workspace = fixture.workspace_analyzer(config);
    let analyzer = workspace.analyzer();
    let file = fixture.file(CALLER);
    let errors = analyzer
        .parse_errors(&file)
        .expect("retained parser recovery");
    assert!(
        !errors.is_empty(),
        "the damaged source must report recovery"
    );

    let tree = brokk_bifrost_go::parse::parse_go(source).expect("product Go parser");
    let mut pending = vec![tree.root_node()];
    let mut selected = None;
    while let Some(node) = pending.pop() {
        if node.kind() == "type_spec" {
            let name = node.child_by_field_name("name").unwrap();
            assert_eq!(name.utf8_text(source.as_bytes()).unwrap(), "T");
            assert!(selected.is_none(), "the witness has one selected type");
            selected = Some((name.start_byte(), name.end_byte()));
        }
        brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(node, &mut pending);
    }
    let (start, end) = selected.expect("the type survives inside recovery");
    let outcomes = resolve_definition_batch_with_source_tree(
        analyzer,
        vec![DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(start),
            end_byte: Some(end),
        }],
        file,
        Arc::from(source),
        Some(tree.clone()),
    );
    assert_eq!(outcomes.len(), 1);
    let outcome = &outcomes[0];
    eprintln!("recovered_public_definition={outcome:?}");
    assert!(
        matches!(
            outcome.status,
            DefinitionLookupStatus::Incomplete | DefinitionLookupStatus::Unavailable
        ),
        "parser recovery cannot certify a complete empty answer: {outcome:?}"
    );
    assert!(outcome.definitions.is_empty(), "{outcome:?}");
    assert!(!outcome.diagnostics.is_empty(), "{outcome:?}");
}

const PROVIDER: &str = "provider/item.go";
const CALLER: &str = "consumer/use.go";

#[test]
fn go_standalone_native_open_requires_resolution_ensure() {
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(CALLER, "package consumer\nfunc F() {}\n")
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    let token = CancellationToken::new();
    assert!(matches!(
        GoNativePointRequest::open(&analyzer, None, &token).unwrap(),
        GoNativePointRequestOpen::Unavailable {
            kind: "resolution_not_prepared",
            ..
        }
    ));
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    assert!(matches!(
        GoNativePointRequest::open(&analyzer, None, &token).unwrap(),
        GoNativePointRequestOpen::Ready(_)
    ));
    crate::analyzer::go::GO_SUMMARY_READINESS_SLOW_PATHS.with(|count| count.set(0));
    assert!(matches!(
        GoNativePointRequest::open(&analyzer, None, &token).unwrap(),
        GoNativePointRequestOpen::Ready(_)
    ));
    crate::analyzer::go::GO_SUMMARY_READINESS_SLOW_PATHS.with(|count| {
        assert_eq!(
            count.get(),
            0,
            "warm open must execute no summary-readiness SQL"
        )
    });
}

/// The live Go oracles in this file spawn the host Go toolchain, either
/// directly or through Go dependency discovery. The GitHub-hosted macOS
/// runners do not put `go` on PATH (#4953), so a test that needs an oracle
/// returns early instead of failing at the spawn.
fn go_toolchain_available() -> bool {
    std::process::Command::new("go")
        .arg("version")
        .output()
        .is_ok()
}

fn assert_go_discovery_completed(outcome: &DependencyPackActivationOutcome) {
    let Some(go) = outcome
        .ecosystems
        .iter()
        .find(|ecosystem| ecosystem.ecosystem == DependencyPackEcosystem::Go)
    else {
        panic!("live go tool setup failure: Go discovery was not attempted: {outcome:#?}");
    };
    assert!(
        go.discovery.complete,
        "live go tool setup failure: Go dependency discovery was incomplete: {outcome:#?}"
    );
}

fn fixture(source: &str) -> (BuiltInlineTestProject, GoAnalyzer) {
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(PROVIDER, "package vocabulary; type Item struct {}")
        .file(CALLER, source)
        .file("decoy/item.go", "package vocabulary; type Item struct {}")
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    (fixture, analyzer)
}

fn site(source: &str) -> ResolvedReferenceSite {
    site_for(source, "Item")
}

fn site_for(source: &str, identifier: &str) -> ResolvedReferenceSite {
    let start_byte = source.rfind(identifier).unwrap();
    let range = Range {
        start_byte,
        end_byte: start_byte + identifier.len(),
        start_line: 0,
        end_line: 0,
    };
    brokk_bifrost_analysis::analyzer::usages::common::build_reference_site(
        CALLER.into(),
        identifier.into(),
        range,
        start_byte,
        start_byte + identifier.len(),
    )
}

fn selector_field_start(source: &str, name: &str, ordinal: usize) -> usize {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_go::LANGUAGE.into())
        .expect("configure Go parser for the selected member site");
    let tree = parser.parse(source, None).expect("parse Go member fixture");
    let mut pending = vec![tree.root_node()];
    let mut found = 0;
    while let Some(node) = pending.pop() {
        if node.kind() == "selector_expression"
            && let Some(field) = node.child_by_field_name("field")
            && field
                .utf8_text(source.as_bytes())
                .expect("selector field text")
                == name
        {
            if found == ordinal {
                return field.start_byte();
            }
            found += 1;
        }
        pending.extend(
            (0..node.named_child_count())
                .rev()
                .filter_map(|index| node.named_child(index)),
        );
    }
    panic!("selector field {name:?} at ordinal {ordinal} is absent from the Go AST");
}

fn member_site(source: &str, operand_text: &str, field_name: &str) -> ResolvedReferenceSite {
    let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(source).unwrap();
    let mut pending = vec![tree.root_node()];
    while let Some(node) = pending.pop() {
        if node.kind() == "selector_expression"
            && node
                .child_by_field_name("operand")
                .and_then(|operand| operand.utf8_text(source.as_bytes()).ok())
                == Some(operand_text)
            && let Some(field) = node.child_by_field_name("field")
            && field.utf8_text(source.as_bytes()).ok() == Some(field_name)
        {
            let start_byte = field.start_byte();
            let end_byte = field.end_byte();
            return ResolvedReferenceSite {
                path: CALLER.into(),
                text: field_name.into(),
                range: Range {
                    start_byte,
                    end_byte,
                    start_line: 0,
                    end_line: 0,
                },
                focus_start_byte: start_byte,
                focus_end_byte: end_byte,
            };
        }
        pending.extend(
            (0..node.named_child_count())
                .rev()
                .filter_map(|index| node.named_child(index)),
        );
    }
    panic!("selector {operand_text:?}.{field_name} is absent from the Go AST");
}

#[test]
#[hardwon(
    "a25945887125: reverse receiver confirmation missed parameter, typed-local, and field-chain bindings"
)]
fn go_point_receiver_anchor_selects_local_and_parameter_bindings() {
    let source = r#"package consumer
type Client struct{}
type Options struct { Client *Client }
type Connection struct { TunnelClient *Options }
type TestCase struct { Options *Options }
func parameter(parameterOpts *Options) { _ = parameterOpts.Client }
func local() { var localOpts *Options; _ = localOpts.Client }
func (c *Connection) chain() { _ = c.TunnelClient.Client }
func fieldInitializer(cases []TestCase) {
	for _, testCase := range cases {
		fieldOpts := testCase.Options
		_ = fieldOpts.Client
	}
}
func newOptions() *Options { return nil }
func callInitializer() {
	callOpts := newOptions()
	_ = callOpts.Client
}
func rangeOwner(cases []TestCase) {
	for _, tc := range cases {
		_ = tc.Options.Client
	}
}
"#;
    let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(source).unwrap();

    for (operand, expected_name, expected_first_member, followup) in [
        ("parameterOpts", "parameterOpts", "Client", None),
        ("localOpts", "localOpts", "Client", None),
        ("tc.Options", "tc", "Options", Some("Client")),
    ] {
        let site = member_site(source, operand, "Client");
        let anchor = go_point_receiver_anchor(&site, &tree, source)
            .expect("selected member access has a receiver anchor");
        let binding = anchor
            .binding
            .expect("name-based receiver is anchored at its local binding");
        assert_eq!(
            &source[binding.declaration_start_byte..binding.declaration_end_byte],
            expected_name
        );
        assert_eq!(binding.member_name, expected_first_member);
        assert_eq!(binding.followup_member_name.as_deref(), followup);
    }

    // A spelled owner type takes the declared-type route, as the point operation
    // did before binding anchors: the binding route only follows an owner whose
    // type name and call callee are both unavailable.
    let chain_site = member_site(source, "c.TunnelClient", "Client");
    let chain_anchor = go_point_receiver_anchor(&chain_site, &tree, source)
        .expect("field-chain member access has a receiver anchor");
    assert!(chain_anchor.binding.is_none());
    assert_eq!(chain_anchor.owner_type_name.as_deref(), Some("Connection"));

    let local_site = member_site(source, "localOpts", "Client");
    let local_anchor = go_point_receiver_anchor(&local_site, &tree, source)
        .expect("typed local member access has a receiver anchor");
    let local_binding = local_anchor
        .binding
        .expect("typed local uses its declared binding");
    let line_before_local = &source[..local_binding.declaration_start_byte];
    assert!(line_before_local.ends_with("var "));

    let field_site = member_site(source, "fieldOpts", "Client");
    let field_anchor = go_point_receiver_anchor(&field_site, &tree, source)
        .expect("field-initialized local member access has a receiver anchor");
    let field_binding = field_anchor
        .binding
        .expect("field-initialized local uses its selected binding");
    let Some(GoPointBindingInitializer::FieldChain {
        root_declaration_start_byte,
        root_declaration_end_byte,
        member_names,
        ..
    }) = field_binding.initializer
    else {
        panic!("field initializer must preserve its root binding and field path");
    };
    assert_eq!(
        &source[root_declaration_start_byte..root_declaration_end_byte],
        "testCase"
    );
    assert_eq!(member_names, ["Options"]);

    let call_site = member_site(source, "callOpts", "Client");
    let call_anchor = go_point_receiver_anchor(&call_site, &tree, source)
        .expect("call-initialized local member access has a receiver anchor");
    let call_binding = call_anchor
        .binding
        .expect("call-initialized local uses its selected binding");
    let Some(GoPointBindingInitializer::CallResult {
        function_start_byte,
        function_end_byte,
    }) = call_binding.initializer
    else {
        panic!("call initializer must preserve the selected function range");
    };
    assert_eq!(
        &source[function_start_byte..function_end_byte],
        "newOptions"
    );
}

#[test]
#[hardwon("f24c78ded6c7: generic calls with arguments were rejected before keyed call lookup")]
fn go_point_call_anchor_reads_generic_invocations_with_arguments() {
    let source = r#"package consumer
func caller() {
	cache := New[string, struct{}](true)
	_ = cache
}
"#;
    let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(source).unwrap();
    let cache = site_for(source, "cache");
    let reference = tree
        .root_node()
        .named_descendant_for_byte_range(cache.focus_start_byte, cache.focus_end_byte)
        .unwrap();

    assert_eq!(
        go_point_call_callee_reference(reference, reference, source),
        Some((
            source.find("New").unwrap(),
            source.find("New").unwrap() + "New".len()
        ))
    );
}

#[test]
#[hardwon(
    "#10181: the result-slot lookup must abstain at an ordinal the obligation has no slot for"
)]
fn go_point_callable_result_slot_reads_ordinal_slots_and_abstains_beyond_results() {
    let source = r#"package consumer
type Res struct{}
func OpenRes() (*Res, error) { return nil, nil }
func caller() {
	var r *Res
	var err error
	r, err = OpenRes()
	_, _ = r, err
}
"#;
    let (fixture, analyzer) = fixture(source);
    let cancellation = CancellationToken::new();
    let GoNativePointRequestOpen::Ready(request) =
        GoNativePointRequest::open_for_file(&analyzer, &fixture.file(CALLER), None, &cancellation)
            .unwrap()
    else {
        panic!("the caller context must be ready");
    };
    let call = source.rfind("OpenRes").unwrap();
    let reference = request
        .operation
        .go_point_reference_at(CALLER, call, call + "OpenRes".len(), &cancellation)
        .unwrap()
        .expect("the call callee is a persisted reference");
    let slot = |ordinal| {
        request
            .operation
            .go_point_callable_result_slot(CALLER, reference, ordinal, &cancellation)
            .unwrap()
    };

    let first = slot(0);
    let second = slot(1);
    assert!(first.is_some(), "ordinal 0 reads the call's result slot");
    assert!(
        second.is_some(),
        "ordinal 1 reads element 0 of the extra slots"
    );
    assert_ne!(first, second, "each result ordinal has its own slot");
    assert_eq!(slot(2), None, "the call has no third result slot");
}

fn go_types_generic_answers(source: &str) -> std::collections::HashMap<String, String> {
    let oracle = r##"
package main

import (
    "go/ast"
    "go/importer"
    "go/parser"
    "go/token"
    "go/types"
    "encoding/json"
    "fmt"
    "os"
)

func main() {
    if len(os.Args) != 2 { panic("expected source file") }
    source, err := os.ReadFile(os.Args[1])
    if err != nil { panic(err) }
    fset := token.NewFileSet()
    file, err := parser.ParseFile(fset, "generic.go", source, 0)
    if err != nil { panic(err) }
    info := &types.Info{
        Types: make(map[ast.Expr]types.TypeAndValue),
        Defs: make(map[*ast.Ident]types.Object),
        Uses: make(map[*ast.Ident]types.Object),
        Selections: make(map[*ast.SelectorExpr]*types.Selection),
        Instances: make(map[*ast.Ident]types.Instance),
    }
    pkg, err := (&types.Config{Importer: importer.Default()}).Check(
        "example.test/native/consumer", fset, []*ast.File{file}, info,
    )
    if err != nil { panic(err) }
    if len(info.Defs) == 0 || len(info.Uses) == 0 || len(info.Types) == 0 ||
       len(info.Selections) < 3 || len(info.Instances) < 4 {
        panic(fmt.Sprintf("go/types did not populate the generic oracle maps: defs=%d uses=%d types=%d selections=%d instances=%d",
            len(info.Defs), len(info.Uses), len(info.Types), len(info.Selections), len(info.Instances)))
    }
    stringify := func(typ types.Type) string {
        return types.TypeString(typ, func(p *types.Package) string { return p.Path() })
    }
    answers := make(map[string]string)
    declarationNames := map[string]string{
        "fieldInt": "field-int",
        "fieldSlice": "field-slice",
        "receiverResult": "receiver-result",
        "constructedResult": "constructed-result",
        "cacheEntries": "cache-entries",
        "identityExplicit": "identity-explicit",
        "identityInferred": "identity-inferred",
        "sliceResult": "slice-result",
        "nestedResult": "nested-result",
        "inferredNested": "inferred-nested",
    }
    for identifier := range info.Instances {
        switch identifier.Name {
        case "Echo", "Wrap", "Nested", "InferNested":
        default:
            continue
        }
        answers["instance:"+identifier.Name] = "present"
    }
    if answers["instance:Echo"] == "" || answers["instance:Wrap"] == "" || answers["instance:Nested"] == "" ||
       answers["instance:InferNested"] == "" {
        panic(fmt.Sprintf("go/types Instances omitted explicit applications: %v", answers))
    }
    ast.Inspect(file, func(node ast.Node) bool {
        switch current := node.(type) {
        case *ast.SelectorExpr:
            if current.Sel.Name == "Value" || current.Sel.Name == "entries" {
                selection := info.Selections[current]
                if selection == nil || selection.Kind() != types.FieldVal {
                    panic(current.Sel.Name + " selector has no go/types field selection")
                }
            }
        case *ast.AssignStmt:
            if current.Tok != token.DEFINE { break }
            for index, left := range current.Lhs {
                identifier, ok := left.(*ast.Ident)
                if !ok || index >= len(current.Rhs) { continue }
                key, ok := declarationNames[identifier.Name]
                if !ok { continue }
                answers[key] = stringify(info.Types[current.Rhs[index]].Type)
            }
        case *ast.CallExpr:
            name := ""
            explicit := false
            switch function := current.Fun.(type) {
            case *ast.Ident:
                name = function.Name
            case *ast.IndexExpr:
                explicit = true
                if identifier, ok := function.X.(*ast.Ident); ok { name = identifier.Name }
            case *ast.IndexListExpr:
                explicit = true
                if identifier, ok := function.X.(*ast.Ident); ok { name = identifier.Name }
            case *ast.SelectorExpr:
                name = function.Sel.Name
            }
            switch name {
            case "Get":
                if selection := info.Selections[current.Fun.(*ast.SelectorExpr)]; selection == nil || selection.Kind() != types.MethodVal {
                    panic("Get selector has no go/types method selection")
                }
                answers["receiver-result"] = stringify(info.Types[current].Type)
            case "ExpiresAt":
                if selection := info.Selections[current.Fun.(*ast.SelectorExpr)]; selection == nil || selection.Kind() != types.MethodVal {
                    panic("ExpiresAt selector has no go/types method selection")
                }
                answers["constructed-result"] = stringify(info.Types[current].Type)
            case "Echo":
                key := "identity-inferred"
                if explicit { key = "identity-explicit" }
                answers[key] = stringify(info.Types[current].Type)
            case "Wrap":
                answers["slice-result"] = stringify(info.Types[current].Type)
            case "Nested":
                answers["nested-result"] = stringify(info.Types[current].Type)
            case "InferNested":
                answers["inferred-nested"] = stringify(info.Types[current].Type)
            }
        }
        return true
    })
    for _, instance := range []string{"Echo", "Wrap", "Nested", "InferNested"} {
        delete(answers, "instance:"+instance)
    }
    if len(answers) != 10 || pkg.Path() != "example.test/native/consumer" {
        panic(fmt.Sprintf("incomplete go/types cases: %v", answers))
    }
    encoded, err := json.Marshal(answers)
    if err != nil { panic(err) }
    if _, err := os.Stdout.Write(encoded); err != nil { panic(err) }
}
"##;
    let directory = tempfile::tempdir().expect("Go oracle temp directory");
    let path = directory.path().join("generic_oracle.go");
    std::fs::write(&path, oracle).expect("write go/types oracle");
    let source_path = directory.path().join("consumer.gosrc");
    std::fs::write(&source_path, source).expect("write Go type fixture");
    let output = std::process::Command::new("go")
        .args([
            "run",
            path.to_str().expect("oracle path is UTF-8"),
            source_path.to_str().expect("source path is UTF-8"),
        ])
        .env("GO111MODULE", "off")
        .output()
        .expect("the local Go toolchain runs the go/types oracle");
    assert!(
        output.status.success(),
        "go/types oracle failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("go/types oracle emits a JSON type map")
}

fn complete(result: BoundedResolution<DefinitionLookupOutcome>) -> DefinitionLookupOutcome {
    let BoundedResolution::Complete { value, .. } = result else {
        panic!("{result:?}")
    };
    value
}

fn complete_with_evidence(
    result: BoundedResolution<GoNativeDefinitionResolution>,
) -> GoNativeDefinitionResolution {
    let BoundedResolution::Complete { value, .. } = result else {
        panic!("{result:?}")
    };
    value
}

#[test]
fn go_native_point_projects_direct_composite_type_shapes() {
    use brokk_bifrost_resolution::resolution::{
        CanonicalChannelDirection, FactIntrinsicTypeDescriptor, FactProjectedTypeNodeForm,
        FactProjectedTypeShape,
    };
    use brokk_bifrost_store::analyzer::store::resolution_operation::native_units::SelectedNativeTypes;
    type Projected = (
        Option<FactProjectedTypeShape>,
        Vec<FactIntrinsicTypeDescriptor>,
    );

    let source = "package p\nfunc f() {\n\tvar bytes []byte\n\tvar lookup map[string]int\n\tvar values [4]int\n\tvar callback func(int) string\n\tvar stream chan int\n\tconsume(bytes, lookup, values, callback, stream)\n}\n";
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/shapes\n\ngo 1.22\n")
        .file(CALLER, source)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let file = fixture.file(CALLER);
    let cancellation = CancellationToken::default();
    let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(source)
        .expect("parse local composite type shape cases");
    let mut pending = vec![tree.root_node()];
    let mut arguments = std::collections::HashMap::new();
    while let Some(node) = pending.pop() {
        if node.kind() == "identifier"
            && node
                .parent()
                .is_some_and(|parent| parent.kind() == "argument_list")
        {
            arguments.insert(source[node.start_byte()..node.end_byte()].to_owned(), node);
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    let mut request = match GoNativePointRequest::open_for_file(
        &analyzer,
        &file,
        analyzer.inner.semantic_model_overlay(),
        &cancellation,
    )
    .expect("open selected Go native point request")
    {
        GoNativePointRequestOpen::Ready(request) => request,
        GoNativePointRequestOpen::Unavailable { kind, message } => {
            panic!("selected Go point request unavailable: {kind}: {message}")
        }
        GoNativePointRequestOpen::Cancelled => panic!("selected Go point request cancelled"),
    };

    let mut resolve = |name: &str| {
        let node = arguments
            .get(name)
            .unwrap_or_else(|| panic!("AST has no argument reference for {name}"));
        let start = node.start_byte();
        let end = node.end_byte();
        let site = ResolvedReferenceSite {
            path: CALLER.into(),
            text: source[start..end].to_owned(),
            range: Range {
                start_byte: start,
                end_byte: end,
                start_line: node.start_position().row,
                end_line: node.end_position().row,
            },
            focus_start_byte: start,
            focus_end_byte: end,
        };
        let mut projected = (None, Vec::new());
        let outcome = request.resolve_type_with_evidence(
            BoundedReceiverQuery {
                analyzer: &analyzer,
                file: &file,
                source,
                tree: Some(&tree),
                site: &site,
                budget: ReceiverAnalysisBudget::default(),
                cancellation: Some(&cancellation),
            },
            |evidence| {
                let intrinsics = match &evidence.value_types {
                    SelectedNativeTypes::Ready { intrinsic, .. } => intrinsic.to_vec(),
                    SelectedNativeTypes::Unavailable | SelectedNativeTypes::Cancelled => Vec::new(),
                };
                projected = (
                    evidence.answer.projected_type_shapes().first().cloned(),
                    intrinsics,
                );
            },
        );
        let BoundedResolution::Complete { value, .. } = outcome else {
            panic!("native type lookup did not complete for {name}: {outcome:?}")
        };
        assert!(
            matches!(
                value.status,
                TypeLookupStatus::Resolved | TypeLookupStatus::Incomplete
            ),
            "unexpected native type lookup status for {name}: {value:?}"
        );
        projected
    };

    let root_form = |projected: &Projected| {
        let (shape, _) = projected;
        let shape = shape.as_ref().expect("projected type shape");
        shape
            .nodes()
            .iter()
            .find(|node| node.slot() == shape.root_slot())
            .expect("shape root node")
            .form()
            .clone()
    };
    let assert_component = |projected: &Projected, slot, spelling: &str| {
        let (shape, intrinsics) = projected;
        let component = shape
            .as_ref()
            .expect("projected type shape")
            .nodes()
            .iter()
            .find(|node| node.slot() == slot)
            .expect("component node");
        assert_eq!(component.form(), &FactProjectedTypeNodeForm::Leaf);
        assert!(intrinsics.iter().any(|intrinsic| {
            intrinsic.identity() == component.identity() && intrinsic.spelling() == spelling
        }));
    };

    let bytes = resolve("bytes");
    let root = root_form(&bytes);
    let FactProjectedTypeNodeForm::Slice(element) = root else {
        panic!("[]byte must project as Slice: {root:?}")
    };
    // Go's predeclared byte alias resolves to the canonical uint8 intrinsic.
    assert_component(&bytes, element, "uint8");

    let lookup = resolve("lookup");
    let root = root_form(&lookup);
    let FactProjectedTypeNodeForm::Map { key, value } = root else {
        panic!("map[string]int must project as Map: {root:?}")
    };
    assert_component(&lookup, key, "string");
    assert_component(&lookup, value, "int");

    let values = resolve("values");
    let root = root_form(&values);
    let FactProjectedTypeNodeForm::Array(element) = root else {
        panic!("[4]int must project as Array: {root:?}")
    };
    assert_component(&values, element, "int");

    // Function signatures project the intrinsic leaf because they have no
    // component rows. Directional channels project their typed Element.
    let callback = resolve("callback");
    let root = root_form(&callback);
    assert_eq!(root, FactProjectedTypeNodeForm::Leaf);
    let (shape, intrinsics) = &callback;
    let shape = shape.as_ref().expect("function projected leaf shape");
    assert!(intrinsics.iter().any(|intrinsic| {
        intrinsic.identity()
            == shape
                .nodes()
                .iter()
                .find(|node| node.slot() == shape.root_slot())
                .expect("function root")
                .identity()
            && intrinsic.spelling() == "function-type"
    }));
    let stream = resolve("stream");
    let FactProjectedTypeNodeForm::Channel { direction, element } = root_form(&stream) else {
        panic!("chan int must project as Channel: {:?}", root_form(&stream));
    };
    assert_eq!(direction, CanonicalChannelDirection::Both);
    assert_component(&stream, element, "int");
}

#[test]
#[hardwon("#7509: namespace projection required a memo entry after rejected admission")]
fn go_namespace_projection_uses_returned_unretained_context() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::capture_read_execution_cause;
    use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;
    use brokk_bifrost_analysis::analyzer::usages::common::{
        QueryMemoOwner, with_memo_fill_reason_for_test,
    };
    use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, QueryReadIncomplete};

    let source = "package consumer\nimport renamed \"example.test/native/provider\"\nvar value renamed.Item\n";
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(PROVIDER, "package vocabulary; type Item struct {}")
        .file(CALLER, source)
        .build();
    let mut config = AnalyzerConfig::default();
    config.go.dependency_discovery.mode = GoDependencyDiscoveryMode::Disabled;
    let workspace = fixture.workspace_analyzer(config);
    let analyzer = workspace.analyzer();
    let prep = CancellationToken::new();
    let ready = analyzer.ensure_resolution_for_tool(&prep, &prep).unwrap();
    assert!(
        matches!(
            ready,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{ready:?}"
    );
    let go = resolve_analyzer::<GoAnalyzer>(analyzer).unwrap();
    let _attempt = AnalyzerQueryScope::for_advisory_read(analyzer);
    let cancellation = CancellationToken::new();
    let file = fixture.file(CALLER);
    let GoNativePointRequestOpen::Ready(mut request) = GoNativePointRequest::open_for_file(
        go,
        &file,
        analyzer.semantic_model_overlay_read().published(),
        &cancellation,
    )
    .unwrap() else {
        panic!("the selected source context must open")
    };
    let site = site_for(source, "renamed");
    let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(source).unwrap();
    let (result, cause) = capture_read_execution_cause(analyzer, || {
        with_memo_fill_reason_for_test(
            QueryMemoOwner::GoFileContext,
            QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget(
                    "namespace completed preparation is not reusable",
                ),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            },
            || {
                request.resolve_definition_with_evidence(BoundedReceiverQuery {
                    analyzer,
                    file: &file,
                    source,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: Some(&cancellation),
                })
            },
        )
    });
    assert_eq!(cause, Some(DerivationExecutionCause::Budget));
    let BoundedResolution::Complete { value, .. } = result else {
        panic!("completed source projection must return its value: {result:?}")
    };
    assert_eq!(
        value.outcome.status,
        DefinitionLookupStatus::NoDefinition,
        "{:?}",
        value.outcome
    );
    assert!(
        value
            .outcome
            .diagnostics
            .iter()
            .any(|reason| reason.kind == "workspace_package_namespace"),
        "{:?}",
        value.outcome
    );
    assert!(
        request.files.is_empty(),
        "the rejected fill must not remain memoized"
    );
}

#[test]
fn go_native_point_request_reuses_operation_and_path_context_per_file() {
    // The points are value references. A type-name site answers no_type, so the
    // reuse check reads the imported type through the declared values instead.
    let source = "package consumer\n\nimport p \"example.test/native/provider\"\n\nvar First p.Item\nvar Second p.Item\nvar Third = First\nvar Fourth = Second\n";
    let (fixture, analyzer) = fixture(source);
    let file = fixture.file(CALLER);
    let cancellation = CancellationToken::default();
    brokk_bifrost_analysis::analyzer::native_points::reset_native_point_operation_open_count_for_test();
    let mut request = match GoNativePointRequest::open(
        &analyzer,
        analyzer.inner.semantic_model_overlay(),
        &cancellation,
    )
    .unwrap()
    {
        GoNativePointRequestOpen::Ready(request) => request,
        GoNativePointRequestOpen::Unavailable { kind, message } => {
            panic!("selected Go point request unavailable: {kind}: {message}")
        }
        GoNativePointRequestOpen::Cancelled => panic!("selected Go point request was cancelled"),
    };
    assert_eq!(
        brokk_bifrost_analysis::analyzer::native_points::native_point_operation_open_count_for_test(
        ),
        1
    );

    let resolve_at = |request: &mut GoNativePointRequest<'_>, offset: usize, text: &str, budget| {
        let site = ResolvedReferenceSite {
            path: CALLER.into(),
            text: text.into(),
            range: Range {
                start_byte: offset,
                end_byte: offset + text.len(),
                start_line: 0,
                end_line: 0,
            },
            focus_start_byte: offset,
            focus_end_byte: offset + text.len(),
        };
        request.resolve_type(BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: None,
            site: &site,
            budget,
            cancellation: Some(&cancellation),
        })
    };
    let first_offset = source.rfind("First").expect("first selected value");
    let second_offset = source.rfind("Second").expect("second selected value");
    let limited = resolve_at(
        &mut request,
        first_offset,
        "First",
        ReceiverAnalysisBudget {
            max_resolution_rounds: 0,
            ..ReceiverAnalysisBudget::default()
        },
    );
    assert!(
        matches!(&limited, BoundedResolution::Exceeded { .. }),
        "the first point honors its own zero round budget: {limited:?}"
    );
    let BoundedResolution::Complete { value: first, .. } = resolve_at(
        &mut request,
        first_offset,
        "First",
        ReceiverAnalysisBudget::default(),
    ) else {
        panic!("the next point gets a fresh budget");
    };
    let hits_after_first = request
        .forward_candidate_artifacts
        .get(CALLER)
        .expect("the caller file owns its artifact cache")
        .cache_hit_count();
    let BoundedResolution::Complete {
        value: repeated_first,
        ..
    } = resolve_at(
        &mut request,
        first_offset,
        "First",
        ReceiverAnalysisBudget::default(),
    )
    else {
        panic!("a repeated point gets a fresh budget");
    };
    assert!(
        request
            .forward_candidate_artifacts
            .get(CALLER)
            .expect("the caller file owns its artifact cache")
            .cache_hit_count()
            > hits_after_first,
        "a repeated same-file point reuses immutable forward artifacts"
    );
    let hits_before_second = request
        .forward_candidate_artifacts
        .get(CALLER)
        .expect("the caller file owns its artifact cache")
        .cache_hit_count();
    let BoundedResolution::Complete { value: second, .. } = resolve_at(
        &mut request,
        second_offset,
        "Second",
        ReceiverAnalysisBudget::default(),
    ) else {
        panic!("the second point gets a fresh budget");
    };
    assert!(
        request
            .forward_candidate_artifacts
            .get(CALLER)
            .expect("the caller file owns its artifact cache")
            .cache_hit_count()
            > hits_before_second,
        "a distinct same-file point reuses immutable forward artifacts"
    );

    // Cache warmth may close the completion status, but it cannot change the
    // selected declaration for this exact imported type reference.
    assert_eq!(first.types.len(), 1, "{first:?}");
    assert_eq!(
        first.types[0].fqn, "example.test/native/provider.Item",
        "{first:?}"
    );
    for cached in [&repeated_first, &second] {
        assert_eq!(cached.types.len(), first.types.len(), "{cached:?}");
        for (expected, actual) in first.types.iter().zip(&cached.types) {
            assert_eq!(actual.fqn, expected.fqn, "{cached:?}");
            assert_eq!(actual.definitions, expected.definitions, "{cached:?}");
            assert_eq!(
                actual.semantic_model_id, expected.semantic_model_id,
                "{cached:?}"
            );
        }
    }
    assert_eq!(request.files.len(), 1, "one file context per touched path");
    assert_eq!(
        brokk_bifrost_analysis::analyzer::native_points::native_point_operation_open_count_for_test(
        ),
        1,
        "both points share the selected operation opened at request start"
    );
}

#[test]
#[hardwon("#12820: a refused memo fill discarded the live request's file context")]
fn a_refused_go_file_context_fill_keeps_request_state_and_refuses_each_consumer() {
    use brokk_bifrost_analysis::analyzer::usages::common::{
        QueryMemoOwner, with_memo_fill_refusal_for_test,
    };
    let source = "package consumer\n\nimport p \"example.test/native/provider\"\n\nvar First p.Item\nvar Third = First\n";
    let (fixture, analyzer) = fixture(source);
    let file = fixture.file(CALLER);
    let cancellation = CancellationToken::default();
    let GoNativePointRequestOpen::Ready(mut request) = GoNativePointRequest::open(
        &analyzer,
        analyzer.inner.semantic_model_overlay(),
        &cancellation,
    )
    .unwrap() else {
        panic!("selected Go point request must open")
    };
    let offset = source.rfind("First").expect("selected value");
    let resolve = |request: &mut GoNativePointRequest<'_>| {
        let site = ResolvedReferenceSite {
            path: CALLER.into(),
            text: "First".into(),
            range: Range {
                start_byte: offset,
                end_byte: offset + 5,
                start_line: 0,
                end_line: 0,
            },
            focus_start_byte: offset,
            focus_end_byte: offset + 5,
        };
        brokk_bifrost_analysis::analyzer::capture_query_reads(&analyzer.inner, || {
            request.resolve_type(BoundedReceiverQuery {
                analyzer: &analyzer,
                file: &file,
                source,
                tree: None,
                site: &site,
                budget: ReceiverAnalysisBudget::default(),
                cancellation: Some(&cancellation),
            })
        })
    };
    let (first, first_reads) =
        with_memo_fill_refusal_for_test(QueryMemoOwner::GoFileContext, || resolve(&mut request));
    assert!(first_reads.reuse_refused());
    assert!(first_reads.publishable_keys().is_none());
    let BoundedResolution::Complete { value: first, .. } = first else {
        panic!("a refusal does not change completion: {first:?}");
    };
    assert_eq!(first.types.len(), 1, "{first:?}");
    assert_eq!(
        request.files.len(),
        1,
        "the refused fill keeps the context this request still uses"
    );
    assert_eq!(request.prepared_file_contexts_for_test(), 1);
    let (repeat, later_reads) = resolve(&mut request);
    assert!(
        later_reads.reuse_refused(),
        "a hit on refused state must refuse its current consumer"
    );
    assert!(later_reads.publishable_keys().is_none());
    let BoundedResolution::Complete { value: repeat, .. } = repeat else {
        panic!("a repeated point stays complete: {repeat:?}");
    };
    assert_eq!(repeat.types.len(), first.types.len());
    assert_eq!(repeat.types[0].fqn, first.types[0].fqn);
    assert_eq!(request.files.len(), 1);
}

#[test]
#[hardwon("#3790: live Go discovery failures must surface as setup failures")]
fn go_native_point_binds_standard_package_and_external_member_identity() {
    // The standard library comes from the host Go toolchain. Without one the
    // qualifier is correctly incomplete, so this test needs `go` on PATH.
    if !go_toolchain_available() {
        return;
    }
    let source =
        "package consumer\n\nimport \"strings\"\n\nfunc use() {\n _ = strings.ToUpper(\"x\")\n}\n";
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(CALLER, source)
        .build();
    let config = AnalyzerConfig {
        go: GoAnalyzerConfig {
            dependency_discovery: GoDependencyDiscoveryConfig {
                mode: GoDependencyDiscoveryMode::FullProduction,
                ..GoDependencyDiscoveryConfig::default()
            },
        },
        ..AnalyzerConfig::default()
    };
    let workspace =
        brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(
                brokk_bifrost_core::analyzer::project::FilesystemProject::new(
                    fixture.project_dyn().root(),
                )
                .unwrap(),
            ),
            config.clone(),
        )
        .unwrap();
    let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
    let activation = SemanticModelActivationRequest {
        release_selection: Default::default(),
        host_activation:
            brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
        approximate_standard_libraries: Vec::new(),
        bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
        evidence: Vec::new(),
        controls: Vec::new(),
        limits: SemanticModelRuntimeLimits::default(),
    };
    let cancellation = CancellationToken::default();
    let discovery = workspace.activate_dependency_packs(
        &config,
        &[DependencyPackEcosystem::Go],
        DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &activation,
            limits: DependencyPackLimits::default(),
            cancellation: &cancellation,
        },
    );
    assert_go_discovery_completed(&discovery);
    let prep = CancellationToken::new();
    assert!(matches!(
        workspace
            .ensure_resolution_for_languages(&[Language::Go], &prep, &prep)
            .unwrap(),
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
    ));
    assert_eq!(discovery.ecosystems.len(), 1);
    assert_eq!(
        discovery.ecosystems[0].ecosystem,
        DependencyPackEcosystem::Go
    );
    let analyzer = workspace.analyzer();
    let prep = CancellationToken::new();
    let ready = analyzer.ensure_resolution_for_tool(&prep, &prep).unwrap();
    assert!(
        matches!(
            ready,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{ready:?}"
    );
    let file = fixture.file(CALLER);
    let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(source)
        .expect("parse Go package member calls");
    let resolve_at = |needle: &str| {
        let start_byte = source.rfind(needle).expect("source contains focused token");
        let site = ResolvedReferenceSite {
            path: CALLER.into(),
            text: needle.into(),
            range: Range {
                start_byte,
                end_byte: start_byte + needle.len(),
                start_line: 1,
                end_line: 1,
            },
            focus_start_byte: start_byte,
            focus_end_byte: start_byte + needle.len(),
        };
        complete_with_evidence(resolve_go_definition_with_evidence_bounded(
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
        ))
    };

    let qualifier = resolve_at("strings").outcome;
    let Some(qualifier_binding) = qualifier.lexical_definition.as_ref() else {
        panic!("the package qualifier must bind to the selected import: {qualifier:?}");
    };
    assert_eq!(qualifier_binding.identifier, "strings");
    assert_eq!(
        &source[qualifier_binding.declaration_range.start_byte
            ..qualifier_binding.declaration_range.end_byte],
        "\"strings\""
    );

    let member_resolution = resolve_at("ToUpper");
    let member = member_resolution.outcome;
    assert_eq!(
        member.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "the standard-library member must carry an external identity: {member:?}"
    );
    assert_eq!(
        member.resolved_reference_target(),
        Some("strings.ToUpper"),
        "the member identity uses the selected Go import path"
    );
    assert!(
        member.diagnostics.iter().any(|diagnostic| {
            diagnostic.claim.as_ref().is_some_and(|claim| {
                claim.kind
                    == brokk_bifrost_analysis::analyzer::usages::get_definition::UnindexedClaimKind::ExternalBoundary
                    && claim.subjects == ["strings"]
            })
        }),
        "an unmodeled member may claim only its discovered package boundary: {member:?}"
    );
    assert!(
        member_resolution.exact_external_call.is_none(),
        "an absent strings model cannot prove exact call applicability"
    );
}

#[test]
#[hardwon("#7863: Go definition stops lost NativeGoSelected authority on the shared seam")]
fn go_native_point_resolves_modeled_external_receiver_through_field_type() {
    let source = r#"package consumer

import "sync"

type Pool struct { once sync.Once }

func (p *Pool) use() { p.once.Do(func() {}) }
"#;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(CALLER, source)
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let prep = CancellationToken::new();
    let ready = analyzer.ensure_resolution_for_tool(&prep, &prep).unwrap();
    assert!(
        matches!(
            ready,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{ready:?}"
    );
    let _catalog = activate_receiver_models_for_test(analyzer);
    let file = fixture.file(CALLER);
    let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(source)
        .expect("parse imported external receiver field call");
    let resolution = complete_with_evidence(resolve_go_definition_with_evidence_bounded(
        BoundedReceiverQuery {
            analyzer,
            file: &file,
            source,
            tree: Some(&tree),
            site: &site_for(source, "Do"),
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {},
    ));

    assert_eq!(
        resolution.outcome.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "the modeled external field method resolves to its exact package boundary: {:?}",
        resolution.outcome
    );
    assert_eq!(
        resolution.outcome.resolved_reference_target(),
        Some("sync.Once.Do")
    );
    assert_eq!(
        resolution.call_application,
        CallApplicationKind::BoundReceiver
    );
    assert!(resolution.exact_external_call.is_some());

    use brokk_bifrost_analysis::analyzer::QueryScope;

    // Exercise the public driver without a batch: Go's rich structural hook
    // must carry the same proof and call evidence into production lookups.
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionBatchContext, DefinitionLookupRequest, DefinitionResolutionAuthority,
        resolve_one_with_evidence,
    };
    let scope = AnalyzerQueryScope::new(analyzer);
    let mut context = DefinitionBatchContext::new(analyzer, scope.token());
    let start = source.find("Do(func").unwrap();
    let answer = resolve_one_with_evidence(
        analyzer,
        scope.token(),
        &mut context,
        DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(start),
            end_byte: Some(start + 2),
        },
        None,
        None,
        None,
        None,
    );
    assert_eq!(
        answer.outcome.resolved_reference_target(),
        Some("sync.Once.Do")
    );
    assert_eq!(
        answer.evidence.authority,
        DefinitionResolutionAuthority::NativeGoSelected
    );
    let proof = answer
        .evidence
        .exact_external_call
        .as_ref()
        .expect("exact modeled call proof");
    assert_eq!(answer.evidence.call_application, proof.call_application());
    assert_eq!(
        answer.evidence.dispatch_extensibility,
        proof.dispatch_extensibility()
    );
    assert!(answer.evidence.external_callee_identity.is_some());

    let cancellation = CancellationToken::new();
    cancellation.cancel();
    let mut context = DefinitionBatchContext::new(analyzer, scope.token());
    let stopped = resolve_one_with_evidence(
        analyzer,
        scope.token(),
        &mut context,
        DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(start),
            end_byte: Some(start + 2),
        },
        None,
        Some(&cancellation),
        None,
        None,
    );
    assert_eq!(stopped.outcome.status, DefinitionLookupStatus::Cancelled);
    assert_eq!(
        stopped.evidence.authority,
        DefinitionResolutionAuthority::NativeGoSelected
    );
}

#[test]
fn go_native_point_resolves_unqualified_calls_from_complete_source_inventory() {
    let source = format!(
        "package main\nfunc caller() {{ {} }}\n",
        (0..20)
            .map(|_| "go writePointer(&Cell{})")
            .collect::<Vec<_>>()
            .join("; ")
    );
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("main.go", &source)
        .file(
            "helper.go",
            "package main\ntype Cell struct {}\nfunc writePointer(cell *Cell) {}\n",
        )
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    let go = workspace.analyzer();
    let prep = CancellationToken::new();
    let ready = go.ensure_resolution_for_tool(&prep, &prep).unwrap();
    assert!(
        matches!(
            ready,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{ready:?}"
    );
    let start_byte = source.find("writePointer").expect("call callee");
    let site = ResolvedReferenceSite {
        path: "main.go".into(),
        text: "writePointer".into(),
        range: Range {
            start_byte,
            end_byte: start_byte + "writePointer".len(),
            start_line: 1,
            end_line: 1,
        },
        focus_start_byte: start_byte,
        focus_end_byte: start_byte + "writePointer".len(),
    };
    let file = fixture.file("main.go");
    let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(&source)
        .expect("parse same-package call");

    let resolution = complete_with_evidence(resolve_go_definition_with_evidence_bounded(
        BoundedReceiverQuery {
            analyzer: go,
            file: &file,
            source: &source,
            tree: Some(&tree),
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {},
    ));

    assert_eq!(
        resolution.outcome.status,
        DefinitionLookupStatus::Resolved,
        "same-package source inventory resolves the call: {:?}",
        resolution.outcome
    );
    let [target] = resolution.outcome.definitions.as_slice() else {
        panic!("one same-package function target: {:?}", resolution.outcome);
    };
    assert_eq!(target.identifier(), "writePointer");
    assert_eq!(
        resolution.call_application,
        CallApplicationKind::PackageFunction
    );
}

#[test]
fn go_native_point_preserves_source_import_boundary_without_go_tool_context() {
    let source =
        "package consumer\n\nimport files \"os\"\n\nfunc use() { _, _ = files.Open(\"x\") }\n";
    let fixture = InlineTestProject::with_language(Language::Go)
        .file(CALLER, source)
        .build();
    let workspace =
        brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(
                brokk_bifrost_core::analyzer::project::FilesystemProject::new(
                    fixture.project_dyn().root(),
                )
                .unwrap(),
            ),
            AnalyzerConfig::default(),
        )
        .unwrap();
    let analyzer = workspace.analyzer();
    let prep = CancellationToken::new();
    let ready = analyzer.ensure_resolution_for_tool(&prep, &prep).unwrap();
    assert!(
        matches!(
            ready,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{ready:?}"
    );
    let file = fixture.file(CALLER);
    let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(source)
        .expect("parse source-only external package call");
    let start_byte = source
        .rfind("Open")
        .expect("source contains package member");
    let site = ResolvedReferenceSite {
        path: CALLER.into(),
        text: "Open".into(),
        range: Range {
            start_byte,
            end_byte: start_byte + "Open".len(),
            start_line: 5,
            end_line: 5,
        },
        focus_start_byte: start_byte,
        focus_end_byte: start_byte + "Open".len(),
    };
    let resolution = complete_with_evidence(resolve_go_definition_with_evidence_bounded(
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
        resolution.outcome.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "structured source import facts establish the external package boundary: {:?}",
        resolution.outcome
    );
    assert_eq!(
        resolution.outcome.resolved_reference_target(),
        Some("os.Open")
    );
    assert_eq!(
        resolution.call_application,
        CallApplicationKind::PackageFunction
    );
    assert!(resolution.exact_external_call.is_none());
}

#[test]
fn go_native_point_binds_model_backed_import_without_discovery() {
    let source = "package consumer\nimport \"example.com/acme/codec\"\nvar value wire.Buffer\n";
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(CALLER, source)
        .build();
    // This fixture selects source inventory explicitly: a host Go toolchain
    // must not replace the session pack as the modeled import authority.
    let mut config = AnalyzerConfig::default();
    config.go.dependency_discovery.mode = GoDependencyDiscoveryMode::Disabled;
    let workspace =
        brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(
                brokk_bifrost_core::analyzer::project::FilesystemProject::new(
                    fixture.project_dyn().root(),
                )
                .unwrap(),
            ),
            config,
        )
        .unwrap();
    let analyzer = workspace.analyzer();
    let prep = CancellationToken::new();
    let ready = analyzer.ensure_resolution_for_tool(&prep, &prep).unwrap();
    assert!(
        matches!(
            ready,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{ready:?}"
    );
    let _catalog = activate_receiver_models_for_test(analyzer);
    let file = fixture.file(CALLER);
    let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(source)
        .expect("parse model-backed Go import");
    let resolve_at = |identifier: &str| {
        complete_with_evidence(resolve_go_definition_with_evidence_bounded(
            BoundedReceiverQuery {
                analyzer,
                file: &file,
                source,
                tree: Some(&tree),
                site: &site_for(source, identifier),
                budget: ReceiverAnalysisBudget::default(),
                cancellation: None,
            },
            || {},
        ))
    };

    let qualifier = resolve_at("wire").outcome;
    let Some(binding) = qualifier.lexical_definition.as_ref() else {
        panic!("the exact model package identity binds the import: {qualifier:?}");
    };
    assert_eq!(binding.identifier, "wire");
    assert_eq!(
        &source[binding.declaration_range.start_byte..binding.declaration_range.end_byte],
        "\"example.com/acme/codec\""
    );

    let member = resolve_at("Buffer").outcome;
    assert_eq!(
        member.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "the package member uses the exact modeled import identity: {member:?}"
    );
    assert_eq!(
        member.resolved_reference_target(),
        Some("example.com/acme/codec.Buffer")
    );
}

#[test]
fn go_native_point_proves_os_file_close_from_model_backed_import() {
    let source = r#"package client

import "os"

func caller(file *os.File) {
	file.Close()
}
"#;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(CALLER, source)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    crate::analyzer::go::persist_live_go_sources_for_test(&analyzer);
    let _catalog = activate_receiver_models_for_test(&analyzer);
    let file = fixture.file(CALLER);
    let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(source)
        .expect("parse modeled os receiver call");
    let query = BoundedReceiverQuery {
        analyzer: &analyzer,
        file: &file,
        source,
        tree: Some(&tree),
        site: &site_for(source, "Close"),
        budget: ReceiverAnalysisBudget::default(),
        cancellation: None,
    };
    let resolution = GoNativeRolloutPoints.resolve_definition_with_evidence_bounded(query);
    let resolution = match resolution {
        BoundedResolution::Complete { value, .. } => {
            let external_callee_identity = external_callee_identity(value.1.as_ref());
            let call_application = value.1.as_ref().map_or(
                CallApplicationKind::Unknown,
                ExactExternalCallProof::call_application,
            );
            GoNativeDefinitionResolution {
                selected_callable_result_count: None,
                source_member_evidence: None,
                native_resolution: None,
                model_member_selection: None,
                outcome: value.0,
                call_application,
                exact_external_call: value.1,
                external_callee_identity,
            }
        }
        other => panic!("Go native structural receiver returned {other:?}"),
    };

    assert_eq!(
        resolution.outcome.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "the modeled receiver is an exact external boundary: {:?}",
        resolution.outcome
    );
    assert_eq!(
        resolution
            .exact_external_call
            .as_ref()
            .map(ExactExternalCallProof::canonical_callee),
        Some("os.File.Close"),
        "the selected model-backed os import supplies exact receiver authority"
    );
}

#[test]
#[hardwon("#18694: Go model projection discarded a binding stop")]
fn selected_go_model_binding_stop_reaches_policy_capture() {
    use brokk_bifrost_analysis::analyzer::{EvaluationExecution, capture_query_reads};
    use brokk_bifrost_resolution::resolution::{ResolutionIncompleteReason, SemanticId};
    let source = "package client\nimport \"os\"\nfunc caller(file *os.File) { file.Close() }\n";
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(CALLER, source)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::persist_live_go_sources_for_test(&analyzer);
    let _catalog = activate_receiver_models_for_test(&analyzer);
    let file = fixture.file(CALLER);
    let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(source).unwrap();
    let site = site_for(source, "Close");
    for (reason, stopped) in [
        (
            ResolutionIncompleteReason::ReceiverBudgetExhausted(SemanticId::for_test("go budget")),
            true,
        ),
        (
            ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test("go content")),
            false,
        ),
    ] {
        TEST_MODEL_BINDING_STOP.with(|slot| slot.set(Some(reason)));
        TEST_MODEL_BINDING_OBSERVATIONS.with(|count| count.set(0));
        let execution = Arc::new(EvaluationExecution::default());
        let _execution = execution.install();
        let (outcome, receipt) = capture_query_reads(&analyzer, || {
            GoNativeRolloutPoints.resolve_definition_with_evidence_bounded(BoundedReceiverQuery {
                analyzer: &analyzer,
                file: &file,
                source,
                tree: Some(&tree),
                site: &site,
                budget: ReceiverAnalysisBudget::default(),
                cancellation: None,
            })
        });
        assert!(
            matches!(outcome, BoundedResolution::Complete { .. }),
            "production path did not complete"
        );
        assert!(
            TEST_MODEL_BINDING_OBSERVATIONS.with(|count| count.get()) > 0,
            "selected model branch must run"
        );
        assert_eq!(!execution.verdict().is_content(), stopped);
        assert_eq!(receipt.publishable_keys().is_none(), stopped);
        TEST_MODEL_BINDING_STOP.with(|slot| slot.set(None));
    }
}

#[test]
#[hardwon("#18694: Go workspace fallback discarded a binding stop")]
fn selected_go_definition_keeps_binding_stop() {
    use brokk_bifrost_analysis::analyzer::{EvaluationExecution, capture_query_reads};
    use brokk_bifrost_resolution::resolution::{ResolutionIncompleteReason, SemanticId};
    let source = "package consumer\nfunc Target() {}\nfunc use() { Target() }\n";
    // `fixture` prepares the standalone Go analyzer's deferred resolution and
    // summary context; a fresh workspace wrapper never prepared the summaries
    // the native point request requires.
    let (fixture, analyzer) = fixture(source);
    let file = fixture.file(CALLER);
    let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(source).unwrap();
    let site = site_for(source, "Target");
    for (reason, stopped) in [
        (
            ResolutionIncompleteReason::ReceiverBudgetExhausted(SemanticId::for_test(
                "go fallback budget",
            )),
            true,
        ),
        (
            ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(
                "go fallback content",
            )),
            false,
        ),
    ] {
        TEST_NONMODEL_BINDING_STOP.with(|slot| slot.set(Some(reason)));
        TEST_NONMODEL_BINDING_OBSERVATIONS.with(|count| count.set(0));
        let execution = Arc::new(EvaluationExecution::default());
        let _execution = execution.install();
        let (result, receipt) = capture_query_reads(&analyzer, || {
            resolve_go_definition_with_evidence_bounded(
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
            )
        });
        let BoundedResolution::Complete { value, .. } = result else {
            panic!("Go definition must complete")
        };
        assert!(
            TEST_NONMODEL_BINDING_OBSERVATIONS.with(|count| count.get()) > 0,
            "native branch must run"
        );
        assert_ne!(
            value.outcome.status,
            DefinitionLookupStatus::Resolved,
            "workspace fallback discarded the binding stop: {:?}",
            value.outcome
        );
        assert_eq!(!execution.verdict().is_content(), stopped);
        assert_eq!(receipt.publishable_keys().is_none(), stopped);
        TEST_NONMODEL_BINDING_STOP.with(|slot| slot.set(None));
    }
}

#[test]
#[hardwon("#3790: live Go discovery failures must surface as setup failures")]
fn go_native_external_receiver_calls_use_typed_imported_models() {
    // Live Go discovery proves the environment; a small activated synthetic
    // pack supplies deterministic selected receiver declarations.
    if !go_toolchain_available() {
        return;
    }
    let source = r#"package consumer

import (
    "bytes"
	"image"
	"os"
	"strings"
)

func use() {
	var point image.Point
	_ = point.String()

	var builder strings.Builder
	builder.WriteString("x")

	var file *os.File
	_ = file.Close()
}

func pair() ([]byte, error) { return nil, nil }
func argumentShapes(args []byte) {
    var spreadBuffer bytes.Buffer
    spreadBuffer.Write(args...)
    var unknownBuffer bytes.Buffer
    unknownBuffer.Write(missing())
    var pairBuffer bytes.Buffer
    pairBuffer.Write(pair())
}
func variadicReceiver(variadicBuffer ...bytes.Buffer) {
    variadicBuffer.Write(nil)
}

func useUnknown[T interface{ Release() error }](receiver T) {
	_ = receiver.Release()
}
"#;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(CALLER, source)
        .build();
    let config = AnalyzerConfig {
        go: GoAnalyzerConfig {
            dependency_discovery: GoDependencyDiscoveryConfig {
                mode: GoDependencyDiscoveryMode::FullProduction,
                ..GoDependencyDiscoveryConfig::default()
            },
        },
        ..AnalyzerConfig::default()
    };
    let workspace =
        brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_footgun(
            fixture.certified_project_dyn(),
            config.clone(),
        )
        .expect("certified Go workspace");
    let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
    let activation = SemanticModelActivationRequest {
        release_selection: Default::default(),
        host_activation:
            brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
        approximate_standard_libraries: Vec::new(),
        bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
        evidence: Vec::new(),
        controls: Vec::new(),
        limits: SemanticModelRuntimeLimits::default(),
    };
    let cancellation = CancellationToken::default();
    let discovery = workspace.activate_dependency_packs(
        &config,
        &[DependencyPackEcosystem::Go],
        DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &activation,
            limits: DependencyPackLimits::default(),
            cancellation: &cancellation,
        },
    );
    assert_go_discovery_completed(&discovery);
    let prep = CancellationToken::new();
    assert!(matches!(
        workspace
            .ensure_resolution_for_languages(&[Language::Go], &prep, &prep)
            .unwrap(),
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
    ));
    assert_eq!(discovery.ecosystems.len(), 1);
    let analyzer = workspace.analyzer();
    let prep = CancellationToken::new();
    let ready = analyzer.ensure_resolution_for_tool(&prep, &prep).unwrap();
    assert!(
        matches!(
            ready,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{ready:?}"
    );
    let file = fixture.file(CALLER);
    let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(source)
        .expect("parse external receiver calls");
    let _catalog = activate_receiver_models_for_test(analyzer);
    // GoTool confirms these packages; selected model packs declare their types.
    // Keep that provenance intact while minting through the native request.
    let go = resolve_analyzer::<GoAnalyzer>(analyzer).expect("Go delegate");
    let GoNativePointRequestOpen::Ready(mut request) = GoNativePointRequest::open(
        go,
        analyzer.semantic_model_overlay_read().published(),
        &cancellation,
    )
    .unwrap() else {
        panic!("native Go request")
    };
    let GoPointContextRead::Ready(context) = request.file_context(CALLER, &cancellation).unwrap()
    else {
        panic!("selected file");
    };
    for import in ["image", "os", "strings"] {
        assert!(
            context
                .selected_imports
                .iter()
                .any(|selected| selected.import_path == import
                    && matches!(
                        selected.provenance,
                        GoExternalPackageProvenance::GoTool { .. }
                    )),
            "{import}: {:?}",
            context.selected_imports
        );
    }
    drop(request);
    let resolve_at = |selector: &str| {
        let selector_start = source
            .find(selector)
            .expect("source contains focused receiver selector");
        assert_eq!(
            source.matches(selector).count(),
            1,
            "receiver selector `{selector}` is unique"
        );
        let member_offset = selector
            .rfind('.')
            .expect("receiver selector contains a member separator")
            + 1;
        let start_byte = selector_start + member_offset;
        let member = &selector[member_offset..];
        let line = source[..start_byte]
            .bytes()
            .filter(|byte| *byte == b'\n')
            .count();
        let site = ResolvedReferenceSite {
            path: CALLER.into(),
            text: member.into(),
            range: Range {
                start_byte,
                end_byte: start_byte + member.len(),
                start_line: line,
                end_line: line,
            },
            focus_start_byte: start_byte,
            focus_end_byte: start_byte + member.len(),
        };
        complete_with_evidence(resolve_go_definition_with_evidence_bounded(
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
        ))
    };

    for (selector, expected) in [
        ("point.String", "image.Point.String"),
        ("builder.WriteString", "strings.Builder.WriteString"),
        ("file.Close", "os.File.Close"),
    ] {
        let resolution = resolve_at(selector);
        assert!(
            resolution
                .model_member_selection
                .as_ref()
                .is_some_and(
                    |selection| selection
                        .candidates
                        .iter()
                        .any(|candidate| candidate.selected
                            && format!(
                                "{}.{}",
                                candidate.owner.owner_fqn, candidate.declaration.name
                            ) == expected)
                ),
            "{selector} must select a real model owner on the GoTool-bound path"
        );
        assert_eq!(
            resolution.outcome.status,
            DefinitionLookupStatus::UnresolvableImportBoundary,
            "{selector}: {:?}",
            resolution.outcome
        );
        assert_eq!(
            resolution.outcome.resolved_reference_target(),
            Some(expected),
            "{selector}: {:?}",
            resolution.outcome
        );
        assert_eq!(
            resolution
                .exact_external_call
                .as_ref()
                .map(ExactExternalCallProof::canonical_callee),
            Some(expected),
            "{selector} proof: {:?}",
            resolution.exact_external_call
        );
    }

    let unknown = resolve_at("receiver.Release");
    assert_eq!(
        unknown.outcome.status,
        DefinitionLookupStatus::Incomplete,
        "unknown receiver stays incomplete: {:?}",
        unknown.outcome
    );
    assert!(
        unknown.exact_external_call.is_none(),
        "unknown receiver has no exact model proof"
    );
    for selector in [
        "spreadBuffer.Write",
        "unknownBuffer.Write",
        "variadicBuffer.Write",
    ] {
        let resolution = resolve_at(selector);
        assert!(
            resolution.exact_external_call.is_none(),
            "{selector}: {resolution:?}"
        );
    }
    let pair = resolve_at("pairBuffer.Write");
    let proof = pair
        .exact_external_call
        .expect("known sole-call tuple has a receiver candidate");
    assert_eq!(proof.canonical_callee(), "bytes.Buffer.Write");
    assert_eq!(proof.parameter_count, 2);
}

#[test]
fn go_native_point_uses_selected_alias_and_canonical_package_name() {
    for source in [
        "package consumer; import renamed \"example.test/native/provider\"; var Value renamed.Item",
        "package consumer; import \"example.test/native/provider\"; var Value vocabulary.Item",
    ] {
        let (fixture, analyzer) = fixture(source);
        let file = fixture.file(CALLER);
        let site = site(source);
        let outcome = complete(resolve_go_definition_bounded(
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
            "source={source}, {outcome:?}"
        );
        assert_eq!(outcome.definitions.len(), 1, "source={source}, {outcome:?}");
        let provider = fixture.file(PROVIDER);
        assert_eq!(outcome.definitions[0].source(), &provider);
        assert!(
            analyzer
                .declarations(&provider)
                .contains(&outcome.definitions[0])
        );
    }
}

#[test]
fn go_native_point_does_not_guess_package_basename_or_ignore_shadowing() {
    for source in [
        "package consumer; import \"example.test/native/provider\"; var Value provider.Item",
        "package consumer; import renamed \"example.test/native/provider\"; func use() { var renamed int; _ = renamed.Item }",
    ] {
        let (fixture, analyzer) = fixture(source);
        let file = fixture.file(CALLER);
        let site = site(source);
        let outcome = complete(resolve_go_definition_bounded(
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
        assert!(
            outcome.definitions.is_empty(),
            "source={source}, {outcome:?}"
        );
        assert_ne!(
            outcome.status,
            DefinitionLookupStatus::Resolved,
            "{outcome:?}"
        );
    }
}

#[test]
fn go_native_point_preserves_cancel_budget_and_source_admission() {
    let source =
        "package consumer; import renamed \"example.test/native/provider\"; var Value renamed.Item";
    let (fixture, analyzer) = fixture(source);
    let file = fixture.file(CALLER);
    let site = site(source);
    let cancellation = CancellationToken::new();
    let result = resolve_go_definition_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: None,
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: Some(&cancellation),
        },
        || cancellation.cancel(),
    );
    assert!(
        matches!(result, BoundedResolution::Cancelled { .. }),
        "{result:?}"
    );
    let result = resolve_go_definition_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: None,
            site: &site,
            budget: ReceiverAnalysisBudget::tiny(),
            cancellation: None,
        },
        || {},
    );
    assert!(
        matches!(result, BoundedResolution::Exceeded { .. }),
        "{result:?}"
    );
    let outcome = complete(resolve_go_definition_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source: "package consumer; var Value Item",
            tree: None,
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {},
    ));
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Unavailable,
        "{outcome:?}"
    );
    assert_eq!(outcome.diagnostics[0].kind, "native_source_mismatch");
}

fn resolve_last(
    analyzer: &GoAnalyzer,
    fixture: &BuiltInlineTestProject,
    path: &str,
    source: &str,
    needle: &str,
) -> DefinitionLookupOutcome {
    let start_byte = source.rfind(needle).unwrap();
    resolve_at(analyzer, fixture, path, source, start_byte, needle)
}

fn resolve_at(
    analyzer: &GoAnalyzer,
    fixture: &BuiltInlineTestProject,
    path: &str,
    source: &str,
    start_byte: usize,
    reference: &str,
) -> DefinitionLookupOutcome {
    crate::analyzer::go::prepare_go_for_test(analyzer);
    let site = ResolvedReferenceSite {
        path: path.into(),
        text: reference.into(),
        range: Range {
            start_byte,
            end_byte: start_byte + reference.len(),
            start_line: 0,
            end_line: 0,
        },
        focus_start_byte: start_byte,
        focus_end_byte: start_byte + reference.len(),
    };
    let file = fixture.file(path);
    complete(resolve_go_definition_bounded(
        BoundedReceiverQuery {
            analyzer,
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
fn go_native_point_projects_function_literal_results() {
    let source = r#"package consumer

type Other struct{}
func (Other) M() {}
func use() {
    mk := func() Other { return Other{} }
    mk().M()
    var (
        grouped = func() Other { return Other{} }
    )
    grouped().M()
}
"#;
    let (fixture, analyzer) = fixture(source);
    for ordinal in 0..2 {
        let outcome = resolve_at(
            &analyzer,
            &fixture,
            CALLER,
            source,
            selector_field_start(source, "M", ordinal),
            "M",
        );
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Resolved,
            "{outcome:?}"
        );
        assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
        assert_eq!(
            outcome.definitions[0].fq_name().to_string(),
            "example.test/native/consumer.Other.M",
            "{outcome:?}"
        );
    }
}

#[test]
fn go_native_type_preserves_nominal_target_and_projects_predeclared_types() {
    use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus;
    for (source, identifier) in [
        (
            "package consumer; import renamed \"example.test/native/provider\"; var Value renamed.Item; func f() { _ = Value }",
            "Value",
        ),
        (
            "package consumer; func f(Item int) int { return Item }",
            "Item",
        ),
    ] {
        let (fixture, analyzer) = fixture(source);
        let file = fixture.file(CALLER);
        let site = site_for(source, identifier);
        let result = resolve_go_type_bounded(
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
        if source.contains("renamed") {
            assert_eq!(value.status, TypeLookupStatus::Resolved, "{value:?}");
            assert_eq!(value.types.len(), 1, "{value:?}");
            assert_eq!(value.types[0].definitions.len(), 1);
            let unit = &value.types[0].definitions[0];
            assert_eq!(unit.source(), &fixture.file(PROVIDER));
            assert_eq!(value.types[0].fqn, unit.fq_name().to_string());
        } else {
            assert_eq!(value.status, TypeLookupStatus::Resolved, "{value:?}");
            assert_eq!(value.types.len(), 1, "{value:?}");
            assert_eq!(value.types[0].fqn, "int");
            assert!(value.types[0].definitions.is_empty());
        }
    }
}

#[test]
fn go_native_type_lookup_propagates_the_call_result_type_to_a_local_binding() {
    use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus;

    let source = r#"package main

func external() any { return nil }

func Run() {
    value := external()
    _ = value
}
"#;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(CALLER, source)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let file = fixture.file(CALLER);
    let site = site_for(source, "value");
    let result = resolve_go_type_bounded(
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

    assert_eq!(value.status, TypeLookupStatus::Resolved, "{value:?}");
    assert_eq!(value.types.len(), 1, "{value:?}");
    assert_eq!(value.types[0].fqn, "any", "{value:?}");
    assert!(value.types[0].definitions.is_empty(), "{value:?}");
}

#[test]
fn go_native_definition_projects_parameters_receivers_and_locals() {
    use brokk_bifrost_core::analyzer::model::DeclarationKind;
    for (source, kind) in [
        (
            "package consumer; func f(Item int) int { return Item }",
            DeclarationKind::Parameter,
        ),
        (
            "package consumer; type T struct{}; func (Item T) f() T { return Item }",
            DeclarationKind::ReceiverParameter,
        ),
        (
            "package consumer; func f() { var Item int; _ = Item }",
            DeclarationKind::LocalVariable,
        ),
        (
            "package consumer; func f() { Item := 1; _ = Item }",
            DeclarationKind::LocalVariable,
        ),
    ] {
        let (fixture, analyzer) = fixture(source);
        let file = fixture.file(CALLER);
        let site = site(source);
        let outcome = complete(resolve_go_definition_bounded(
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
        assert!(
            matches!(
                outcome.status,
                DefinitionLookupStatus::Resolved | DefinitionLookupStatus::Incomplete
            ),
            "{outcome:?}"
        );
        assert!(
            outcome.definitions.is_empty(),
            "lexical binders are not workspace units: {outcome:?}"
        );
        let lexical = outcome
            .lexical_definition
            .expect("exact lexical source declaration");
        assert_eq!(lexical.kind, kind);
        assert_eq!(lexical.identifier, "Item");
        assert_eq!(lexical.source_file.as_ref(), Some(&file));
        assert_eq!(lexical.name_range.start_byte, source.find("Item").unwrap());
        assert_eq!(
            &source[lexical.name_range.start_byte..lexical.name_range.end_byte],
            "Item"
        );
    }
}

#[test]
fn go_native_definition_projects_type_switch_and_select_clause_binders() {
    use brokk_bifrost_core::analyzer::model::DeclarationKind;

    let source = "package consumer\nfunc inspect(value any, input <-chan int) {\n switch item := value.(type) {\n case int: _ = item\n default: _ = item\n }\n select {\n case item := <-input: _ = item\n }\n}";
    let (fixture, analyzer) = fixture(source);
    let file = fixture.file(CALLER);
    let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(source)
        .expect("parse Go clause binders");
    for (reference, declaration) in [
        ("case int: _ = item", "item := value.(type)"),
        ("default: _ = item", "item := value.(type)"),
        ("case item := <-input: _ = item", "item := <-input"),
    ] {
        let start_byte = source
            .find(reference)
            .and_then(|start| start.checked_add(reference.rfind("item")?))
            .expect("clause reference");
        let site = ResolvedReferenceSite {
            path: CALLER.into(),
            text: "item".into(),
            range: Range {
                start_byte,
                end_byte: start_byte + "item".len(),
                start_line: 0,
                end_line: 0,
            },
            focus_start_byte: start_byte,
            focus_end_byte: start_byte + "item".len(),
        };
        let outcome = complete(resolve_go_definition_bounded(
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
            DefinitionLookupStatus::Resolved,
            "{outcome:?}"
        );
        assert!(outcome.definitions.is_empty(), "{outcome:?}");
        let lexical = outcome.lexical_definition.expect("lexical clause binder");
        assert_eq!(lexical.kind, DeclarationKind::LocalVariable);
        assert_eq!(lexical.identifier, "item");
        let declaration_start = source.find(declaration).expect("clause declaration");
        assert_eq!(lexical.name_range.start_byte, declaration_start);
    }
}

#[test]
fn go_native_point_resolves_local_alias_field_through_matching_type_name() {
    let source = "package consumer; type status struct { disabledGroups []string }; type BlockingResolver struct { status *status }; func (r *BlockingResolver) setDisabledGroups(groups []string) { s := r.status; s.disabledGroups = groups }";
    let (fixture, analyzer) = fixture(source);
    let file = fixture.file(CALLER);
    let reference = site_for(source, "disabledGroups");
    let outcome = complete(resolve_go_definition_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: None,
            site: &reference,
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
    assert!(outcome.diagnostics.is_empty(), "{outcome:?}");
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert_eq!(
        outcome.definitions[0].fq_name().to_string(),
        "example.test/native/consumer.status.disabledGroups",
        "{outcome:?}"
    );
}

#[test]
fn go_native_point_resolves_method_through_named_receiver_field() {
    let source = r#"package consumer

type Helper struct{}
func (h Helper) UpdatePackageMetadata() error { return nil }
type Client struct { npmMetadataHelper Helper }
func (c *Client) Build() error {
    return c.npmMetadataHelper.UpdatePackageMetadata()
}
"#;
    let (fixture, analyzer) = fixture(source);

    let field = resolve_last(&analyzer, &fixture, CALLER, source, "npmMetadataHelper");
    assert_eq!(field.status, DefinitionLookupStatus::Resolved, "{field:?}");
    assert_eq!(field.definitions.len(), 1, "{field:?}");
    assert_eq!(
        field.definitions[0].fq_name().to_string(),
        "example.test/native/consumer.Client.npmMetadataHelper",
        "{field:?}"
    );

    let method = resolve_last(&analyzer, &fixture, CALLER, source, "UpdatePackageMetadata");
    assert_eq!(
        method.status,
        DefinitionLookupStatus::Resolved,
        "{method:?}"
    );
    assert_eq!(method.definitions.len(), 1, "{method:?}");
    assert_eq!(
        method.definitions[0].fq_name().to_string(),
        "example.test/native/consumer.Helper.UpdatePackageMetadata",
        "{method:?}"
    );
}

#[test]
fn go_native_point_types_direct_field_uses_the_selected_receiver_route() {
    use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus;

    let source = r#"package consumer

type baselineState struct { collect []string }
func (b *baselineState) values() []string { return b.collect }
"#;
    let (fixture, analyzer) = fixture(source);
    let definition = resolve_last(&analyzer, &fixture, CALLER, source, "collect");

    assert_eq!(
        definition.status,
        DefinitionLookupStatus::Resolved,
        "the receiver's exact direct field yields a complete typed route: {definition:?}"
    );
    assert_eq!(definition.definitions.len(), 1, "{definition:?}");
    assert_eq!(
        definition.definitions[0].fq_name().to_string(),
        "example.test/native/consumer.baselineState.collect",
        "{definition:?}"
    );

    let file = fixture.file(CALLER);
    let site = site_for(source, "collect");
    let result = resolve_go_type_bounded(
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
    assert_eq!(value.status, TypeLookupStatus::Resolved, "{value:?}");
    assert_eq!(value.types.len(), 1, "{value:?}");
    assert_eq!(value.types[0].fqn, "[]string", "{value:?}");
}

#[test]
fn go_native_type_resolves_cross_file_named_parameter_and_local_types() {
    use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus;

    let types = r#"package main

type counters struct { total int }
type inner struct { counters counters }
type holder struct { inner *inner }
"#;
    let source = r#"package main

func update(holding *holder) {
    _ = holding.inner.counters
}

func local() {
    holding := &holder{inner: &inner{}}
    _ = holding.inner.counters
}
"#;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file("types.go", types)
        .file("use.go", source)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let file = fixture.file("use.go");
    let first_chain = source.find("holding.inner.counters").unwrap();
    let local_chain = source.rfind("holding.inner.counters").unwrap();

    for (name, start_byte, expected) in [
        ("holding", first_chain, "*example.test/native.holder"),
        ("holding", local_chain, "*example.test/native.holder"),
    ] {
        let site = ResolvedReferenceSite {
            path: "use.go".into(),
            text: name.into(),
            range: Range {
                start_byte,
                end_byte: start_byte + name.len(),
                start_line: 0,
                end_line: 0,
            },
            focus_start_byte: start_byte,
            focus_end_byte: start_byte + name.len(),
        };
        let result = resolve_go_type_bounded(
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
            panic!("type lookup for {name} did not complete: {result:?}")
        };
        assert_eq!(
            value.status,
            TypeLookupStatus::Resolved,
            "{name}: {value:?}"
        );
        assert_eq!(value.types.len(), 1, "{name}: {value:?}");
        assert_eq!(value.types[0].fqn, expected, "{name}: {value:?}");
    }
}

#[test]
fn go_native_point_types_common_operators_and_contextual_nil() {
    use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus;

    let source = r#"package consumer

func use(x int, y int, text string, enabled bool, pointer *int) {
    summed := x + y
    added := x + 1
    less := x < 1
    joined := text + "!"
    both := enabled && true
    either := enabled || false
    negated := -x
    positive := +x
    complement := ^x
    inverted := !enabled
    pointer = nil
    _ = []any{summed, added, less, joined, both, either, negated, positive, complement, inverted, pointer}
}
"#;
    let (fixture, analyzer) = fixture(source);

    for (name, expected) in [
        ("summed", "int"),
        ("added", "int"),
        ("less", "bool"),
        ("joined", "string"),
        ("both", "bool"),
        ("either", "bool"),
        ("negated", "int"),
        ("positive", "int"),
        ("complement", "int"),
        ("inverted", "bool"),
    ] {
        let site = site_for(source, name);
        let file = fixture.file(CALLER);
        let result = resolve_go_type_bounded(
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
            panic!("type of {name} did not complete: {result:?}")
        };
        assert_eq!(
            value.status,
            TypeLookupStatus::Resolved,
            "{name}: {value:?}"
        );
        assert_eq!(value.types.len(), 1, "{name}: {value:?}");
        assert_eq!(value.types[0].fqn, expected, "{name}: {value:?}");
    }

    let site = site_for(source, "pointer");
    let file = fixture.file(CALLER);
    let result = resolve_go_type_bounded(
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
        panic!("contextual nil assignment did not retain its pointer type: {result:?}")
    };
    assert_eq!(value.status, TypeLookupStatus::Resolved, "{value:?}");
    assert_eq!(value.types.len(), 1, "{value:?}");
    assert_eq!(value.types[0].fqn, "*int", "{value:?}");
}

#[test]
fn go_native_point_resolves_exact_shallower_field_with_complete_package_inventory() {
    let source = r#"package consumer

type C struct { ID string }
type B struct { C }
type A struct { ID string }
type Service struct { A; B }
func use(s Service) { _ = s.ID }
"#;
    let (fixture, analyzer) = fixture(source);
    let outcome = resolve_last(&analyzer, &fixture, CALLER, source, "ID");

    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert_eq!(
        outcome.definitions[0].fq_name().to_string(),
        "example.test/native/consumer.A.ID",
        "{outcome:?}"
    );
}

#[test]
fn go_native_point_lowers_anonymous_struct_type_body_owner() {
    let source = "package consumer\ntype Item struct{}\nvar value struct { Field Item }\n";
    let (fixture, analyzer) = fixture(source);
    let outcome = resolve_last(&analyzer, &fixture, CALLER, source, "Item");

    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert_eq!(
        outcome.definitions[0].fq_name().to_string(),
        "example.test/native/consumer.Item",
        "the field type reference inside the anonymous TypeBody retains its package target"
    );
}

#[test]
#[hardwon("0a185cf6f3eb: build-constrained package siblings lost native point incompleteness")]
fn go_native_point_keeps_frontier_open_for_unplaced_package_file() {
    let source = r#"package consumer

type C struct { ID string }
type B struct { C }
type A struct { ID string }
type Service struct { A; B }
func use(s Service) { _ = s.ID }
"#;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(PROVIDER, "package vocabulary; type Item struct {}")
        .file(CALLER, source)
        .file(
            "consumer/build_constrained.go",
            "//go:build bifrost_unselected\n\npackage consumer\n\nfunc (Service) ID() {}\n",
        )
        .file("decoy/item.go", "package vocabulary; type Item struct {}")
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let snapshot = analyzer
        .inner
        .selected_workspace_snapshots()
        .get("go")
        .cloned()
        .expect("selected Go snapshot");
    let profile = analyzer.context_profile_for_test().expect("Go profile");
    let context = analyzer
        .inner
        .analyzer_store()
        .selected_go_context(&snapshot, &profile)
        .unwrap()
        .expect("selected Go package context");
    // Reproduce a selected package publication that marks its member inventory
    // complete even though a saved sibling carries a build constraint.
    brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::mark_go_package_complete_for_test(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(analyzer.inner.analyzer_store().as_ref()),
            context.context_id,
            "example.test/native/consumer",
        )
        .unwrap();
    let outcome = resolve_last(&analyzer, &fixture, CALLER, source, "ID");

    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Incomplete,
        "the excluded same-package method could shadow the promoted field: {outcome:?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "go-package-incomplete"),
        "the unplaced file must keep the structured package frontier open: {outcome:?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert_eq!(
        outcome.definitions[0].fq_name().to_string(),
        "example.test/native/consumer.A.ID",
        "the selected build's visible promoted field remains a partial answer"
    );
}

const REFUSED_SIBLING_CALLER: &str = r#"package consumer

type C struct { ID string }
type B struct { C }
type A struct { ID string }
type Service struct { A; B }
func use(s Service) { _ = s.ID }
"#;

/// An ordinary same-package file whose one long line makes source admission
/// refuse it. It is not indexed, so its `ID` method is invisible, yet it would
/// shadow the promoted field.
fn refused_package_member_fixture() -> crate::inline_project::BuiltInlineTestProject {
    let refused = format!(
        "package consumer\n\nfunc (Service) ID() {{}}\n\nvar blob{} int8\n",
        "A".repeat(20_000)
    );
    InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(PROVIDER, "package vocabulary; type Item struct {}")
        .file(CALLER, REFUSED_SIBLING_CALLER)
        .file("consumer/refused.go", refused.as_str())
        .build()
}

fn assert_refused_member_keeps_frontier_open(outcome: &DefinitionLookupOutcome) {
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Incomplete,
        "the refused same-package method could shadow the promoted field: {outcome:?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "go-package-incomplete"),
        "the refused file must keep the structured package frontier open: {outcome:?}"
    );
}

#[test]
#[hardwon("#6650: a package member refused by source admission left same-package lookups complete")]
fn go_native_point_keeps_frontier_open_for_refused_package_file() {
    let fixture = refused_package_member_fixture();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let outcome = resolve_last(&analyzer, &fixture, CALLER, REFUSED_SIBLING_CALLER, "ID");
    assert_refused_member_keeps_frontier_open(&outcome);
}

#[test]
#[hardwon(
    "#8874: review found a package-level function variable treated as a bound-receiver field call"
)]
fn go_native_point_package_function_variable_has_no_bound_receiver() {
    let provider = "package p\nvar F = func() {}\nfunc local() { F() }\n";
    let consumer = "package consumer\nimport \"example.test/native/p\"\nfunc use() { p.F() }\n";
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file("p/p.go", provider)
        .file(CALLER, consumer)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    for (path, source, expected_application) in [
        (CALLER, consumer, CallApplicationKind::Unknown),
        ("p/p.go", provider, CallApplicationKind::PackageFunction),
    ] {
        let start_byte = source.rfind("F()").unwrap();
        let site = brokk_bifrost_analysis::analyzer::usages::common::build_reference_site(
            path.into(),
            "F".into(),
            Range {
                start_byte,
                end_byte: start_byte + 1,
                start_line: 0,
                end_line: 0,
            },
            start_byte,
            start_byte + 1,
        );
        let file = fixture.file(path);
        let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(source).unwrap();
        let answer = complete_with_evidence(resolve_go_definition_with_evidence_bounded(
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
            answer.outcome.status,
            DefinitionLookupStatus::Resolved,
            "{path}: {answer:?}"
        );
        assert_eq!(
            answer.call_application, expected_application,
            "{path}: {answer:?}"
        );
    }
}

#[test]
#[hardwon(
    "#6650: the tool context renamed the gap of an unselected member, hiding it from lookups"
)]
fn go_native_point_keeps_frontier_open_for_refused_package_file_in_tool_context() {
    if !go_toolchain_available() {
        eprintln!(
            "the tool-published context needs a Go toolchain; the toolless test covers the inventory"
        );
        return;
    }
    let fixture = refused_package_member_fixture();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    crate::analyzer::go::activate_go_tool_context_for_test(&fixture, &analyzer);
    let outcome = resolve_last(&analyzer, &fixture, CALLER, REFUSED_SIBLING_CALLER, "ID");
    assert_refused_member_keeps_frontier_open(&outcome);
}

#[test]
fn go_native_point_reports_shared_promoted_field_paths_as_ambiguous() {
    let source = r#"package consumer

type Shared struct{ ID string }
type Left struct{ Shared }
type Right struct{ Shared }
type Model struct{ Left; Right }

func use(model Model) { _ = model.ID }
"#;
    let (fixture, analyzer) = fixture(source);
    let outcome = resolve_last(&analyzer, &fixture, CALLER, source, "ID");

    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Ambiguous,
        "{outcome:?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "ambiguous_definition"),
        "{outcome:?}"
    );
}

// A known range receiver and a promoted receiver must keep the same answer
// when unrelated methods share the spelling. The generic decoy's owner proof
// is deliberately unknown and must keep its ordinary demand path.
#[test]
fn go_native_point_owner_demand_keeps_direct_and_promoted_answers() {
    for (receiver, expected) in [("Good", "Good"), ("Wrapper", "Good")] {
        let source = format!(
            "package consumer; type Good struct {{}}; type Wrapper struct {{ Good }}; func (Good) Name() string {{ return \"good\" }}; func use(values []{receiver}) string {{ for _, value := range values {{ return value.Name() }}; return \"\" }}"
        );
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/native\n\ngo 1.22\n")
            .file(CALLER, &source)
            .file("consumer/decoy.go", "package consumer; type Decoy struct {}; func (Decoy) Name() string { return \"decoy\" }; type Generic[T any] struct {}; func (Generic[T]) Name() string { return \"generic\" }")
            .build();
        let analyzer = GoAnalyzer::new(fixture.project_dyn());
        crate::analyzer::go::prepare_go_for_test(&analyzer);
        let outcome = resolve_last(&analyzer, &fixture, CALLER, &source, "Name");
        assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
        assert_eq!(
            outcome.definitions[0].fq_name().to_string(),
            format!("example.test/native/consumer.{expected}.Name"),
            "{outcome:?}"
        );
    }
}

#[test]
fn go_native_point_resolves_direct_method_selection() {
    let source = "package consumer; type Service struct {}; func (Service) Run() {}; func caller(service Service) { service.Run() }";
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(CALLER, source)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let outcome = resolve_last(&analyzer, &fixture, CALLER, source, "Run");

    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert_eq!(
        outcome.definitions[0].fq_name().to_string(),
        "example.test/native/consumer.Service.Run",
        "{outcome:?}"
    );
}

#[test]
#[hardwon(
    "1476df13bd6d: cli/cli pkg/cmd/discussion/comment/comment.go:148:17: function-valued field calls panic on positioned Go prefix metadata"
)]
fn go_native_point_function_valued_field_call_does_not_panic() {
    if !go_toolchain_available() {
        return;
    }
    let source = r#"package consumer
import "fmt"
type Options struct { Client func() (fmt.Stringer, error) }
func run(opts *Options) { c, err := opts.Client(); _, _ = c, err }
"#;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(CALLER, source)
        .build();
    let config = AnalyzerConfig {
        go: GoAnalyzerConfig {
            dependency_discovery: GoDependencyDiscoveryConfig {
                mode: GoDependencyDiscoveryMode::FullProduction,
                ..GoDependencyDiscoveryConfig::default()
            },
        },
        ..AnalyzerConfig::default()
    };
    let workspace = fixture.workspace_analyzer(config.clone());
    let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
    let activation = SemanticModelActivationRequest {
        release_selection: Default::default(),
        host_activation:
            brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
        approximate_standard_libraries: Vec::new(),
        bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
        evidence: Vec::new(),
        controls: Vec::new(),
        limits: SemanticModelRuntimeLimits::default(),
    };
    let cancellation = CancellationToken::default();
    let discovery = workspace.activate_dependency_packs(
        &config,
        &[DependencyPackEcosystem::Go],
        DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &activation,
            limits: DependencyPackLimits::default(),
            cancellation: &cancellation,
        },
    );
    assert_go_discovery_completed(&discovery);
    let prep = CancellationToken::new();
    assert!(matches!(
        workspace
            .ensure_resolution_for_languages(&[Language::Go], &prep, &prep)
            .unwrap(),
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
    ));
    let analyzer = workspace.analyzer();
    let prep = CancellationToken::new();
    let ready = analyzer.ensure_resolution_for_tool(&prep, &prep).unwrap();
    assert!(
        matches!(
            ready,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{ready:?}"
    );
    let file = fixture.file(CALLER);
    let point = site_for(source, "Client");
    let outcome = complete(resolve_go_definition_bounded(
        BoundedReceiverQuery {
            analyzer,
            file: &file,
            source,
            tree: None,
            site: &point,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: Some(&cancellation),
        },
        || {},
    ));
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert_eq!(
        outcome.definitions[0].fq_name().to_string(),
        "example.test/native/consumer.Options.Client",
        "{outcome:?}"
    );
}

#[test]
#[hardwon("#7509: type method expressions were classified as bound receiver calls")]
fn go_native_point_resolves_method_expressions_with_exact_method_sets() {
    let caller_source = r#"package consumer

type Widget struct{}
func (Widget) Value() {}
func (*Widget) Pointer() {}

func caller(value Widget) {
	Widget.Value(value)
	(*Widget).Value(&value)
	(*Widget).Pointer(&value)
	Widget.Pointer(value)
}
"#;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(CALLER, caller_source)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    crate::analyzer::go::persist_live_go_sources_for_test(&analyzer);

    let first_method_expression = "Widget.Value";
    let type_reference_start = caller_source.find(first_method_expression).unwrap();
    let type_outcome = resolve_at(
        &analyzer,
        &fixture,
        CALLER,
        caller_source,
        type_reference_start,
        "Widget",
    );
    assert_eq!(type_outcome.definitions.len(), 1, "{type_outcome:?}");
    assert_eq!(
        type_outcome.definitions[0].fq_name().to_string(),
        "example.test/native/consumer.Widget",
        "the method-expression type resolves through its lexical declaration"
    );

    for (selector, expected) in [
        ("Widget.Value", "example.test/native/consumer.Widget.Value"),
        (
            "(*Widget).Value",
            "example.test/native/consumer.Widget.Value",
        ),
        (
            "(*Widget).Pointer",
            "example.test/native/consumer.Widget.Pointer",
        ),
    ] {
        let start_byte = caller_source.find(selector).unwrap() + selector.rfind('.').unwrap() + 1;
        let outcome = resolve_at(
            &analyzer,
            &fixture,
            CALLER,
            caller_source,
            start_byte,
            selector.rsplit('.').next().unwrap(),
        );
        assert_eq!(outcome.definitions.len(), 1, "{selector}: {outcome:?}");
        assert_eq!(
            outcome.definitions[0].fq_name().to_string(),
            expected,
            "{selector}: {outcome:?}"
        );
    }

    // The target alone cannot distinguish a bound method value from T.M(x).
    for (selector, expected_application) in [
        ("Widget.Value", CallApplicationKind::ReceiverBindingUnknown),
        ("(*Widget).Value", CallApplicationKind::Unknown),
    ] {
        let start_byte = caller_source.find(selector).unwrap() + selector.rfind('.').unwrap() + 1;
        let site = brokk_bifrost_analysis::analyzer::usages::common::build_reference_site(
            CALLER.into(),
            "Value".into(),
            Range {
                start_byte,
                end_byte: start_byte + "Value".len(),
                start_line: 0,
                end_line: 0,
            },
            start_byte,
            start_byte + "Value".len(),
        );
        let file = fixture.file(CALLER);
        let tree =
            crate::analyzer::usages::get_definition::go::parse_go_tree(caller_source).unwrap();
        let result = complete_with_evidence(resolve_go_definition_with_evidence_bounded(
            BoundedReceiverQuery {
                analyzer: &analyzer,
                file: &file,
                source: caller_source,
                tree: Some(&tree),
                site: &site,
                budget: ReceiverAnalysisBudget::default(),
                cancellation: None,
            },
            || {},
        ));
        assert_eq!(
            result.call_application, expected_application,
            "{selector}: {result:?}"
        );
    }

    let pointer_method_on_value_type = "Widget.Pointer";
    let start_byte = caller_source.rfind(pointer_method_on_value_type).unwrap()
        + pointer_method_on_value_type.rfind('.').unwrap()
        + 1;
    let outcome = resolve_at(
        &analyzer,
        &fixture,
        CALLER,
        caller_source,
        start_byte,
        "Pointer",
    );
    assert!(
        outcome.definitions.is_empty(),
        "T.M must not select a pointer-receiver method: {outcome:?}"
    );
    assert_ne!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "T.M must remain unresolved when M has only a pointer receiver: {outcome:?}"
    );
}

#[test]
#[hardwon("f24c78ded6c7: Go point receiver frontiers lacked peer-file declared type anchors")]
fn go_native_point_resolves_member_receivers_from_peer_type_anchors() {
    let caller_source = r#"package consumer

func exerciseLoad(getOpts options) {
	getOpts.loader.Load(nil)
	getOpts.loader.Load(nil)
}
"#;
    let test_source = r#"package consumer

func exerciseExpiresAt() {
	cache := NewCache[string, struct{}]()
	updatedItem := cache.Set()
	func() { updatedItem.ExpiresAt() }()
}
"#;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(
            "consumer/options.go",
            "package consumer\ntype options struct { loader Loader }\n",
        )
        .file(
            "consumer/cache.go",
            "package consumer\n\
             type Loader interface { Load(*Cache) *Item }\n\
             type Cache struct{}\n\
             func NewCache[K comparable, V any]() *Cache { return &Cache{} }\n\
             func (c *Cache) Set() *Item { return &Item{} }\n",
        )
        .file(
            "consumer/item.go",
            "package consumer\ntype Item struct{}\nfunc (i *Item) ExpiresAt() {}\n",
        )
        .file(CALLER, caller_source)
        .file("consumer/cache_test.go", test_source)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);

    for ordinal in 0..2 {
        let start_byte = selector_field_start(caller_source, "Load", ordinal);
        let outcome = resolve_at(
            &analyzer,
            &fixture,
            CALLER,
            caller_source,
            start_byte,
            "Load",
        );
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Resolved,
            "Load #{ordinal}: {outcome:?}"
        );
        assert!(
            outcome.diagnostics.is_empty(),
            "Load #{ordinal}: {outcome:?}"
        );
        assert_eq!(outcome.definitions.len(), 1, "Load #{ordinal}: {outcome:?}");
        assert_eq!(
            outcome.definitions[0].fq_name().to_string(),
            "example.test/native/consumer.Loader.Load",
            "Load #{ordinal}: {outcome:?}"
        );
    }

    let start_byte = selector_field_start(test_source, "ExpiresAt", 0);
    let outcome = resolve_at(
        &analyzer,
        &fixture,
        "consumer/cache_test.go",
        test_source,
        start_byte,
        "ExpiresAt",
    );
    assert_eq!(outcome.definitions.len(), 1, "ExpiresAt: {outcome:?}");
    assert_eq!(
        outcome.definitions[0].fq_name().to_string(),
        "example.test/native/consumer.Item.ExpiresAt",
        "ExpiresAt: {outcome:?}"
    );
}

#[test]
fn go_native_point_resolves_field_through_range_clause_binder() {
    let source = r#"package history

type History struct { Revision string }

func visit(history []History) {
	for _, history := range history {
		_ = history.Revision
	}
}
"#;
    let path = "history.go";
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(path, source)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let outcome = resolve_last(&analyzer, &fixture, path, source, "Revision");

    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert_eq!(
        outcome.definitions[0].fq_name().to_string(),
        "example.test/native.History.Revision",
        "{outcome:?}"
    );
}

#[test]
fn go_native_point_resolves_type_switch_and_select_case_binders() {
    let source = r#"package consumer

import db "example.test/native/db"

func inspect(value any, input <-chan int) {
    switch db := value.(type) {
    case int:
        _ = db
    default:
        _ = db
    }
    _ = db.Value
    select {
    case db := <-input:
        _ = db
    }
    _ = db.Value
}
"#;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file("db/db.go", "package db\nvar Value int\n")
        .file(CALLER, source)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);

    for anchor in [
        "case int:\n        _ = ",
        "default:\n        _ = ",
        "case db := <-input:\n        _ = ",
    ] {
        let start_byte = source.find(anchor).unwrap() + anchor.len();
        let outcome = resolve_at(&analyzer, &fixture, CALLER, source, start_byte, "db");
        assert!(outcome.definitions.is_empty(), "{anchor}: {outcome:?}");
        assert_eq!(
            outcome
                .lexical_definition
                .as_ref()
                .map(|definition| definition.kind),
            Some(brokk_bifrost_core::analyzer::model::DeclarationKind::LocalVariable),
            "{anchor}: {outcome:?}"
        );
    }
}

#[test]
fn go_native_point_resolves_conversion_type_inside_go_1_26_new() {
    let source = "package consumer; type PackageURL struct {}; func FromString(p PackageURL) *PackageURL { return new(PackageURL(p)) }";
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.26\n")
        .file(CALLER, source)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let outcome = resolve_last(&analyzer, &fixture, CALLER, source, "PackageURL");

    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert_eq!(
        outcome.definitions[0].fq_name().to_string(),
        "example.test/native/consumer.PackageURL",
        "{outcome:?}"
    );
}

#[test]
fn go_native_point_resolves_ordinary_new_type_argument() {
    let source = "package consumer; type Row struct {}; func allocate() { _ = new(Row) }";
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.26\n")
        .file(CALLER, source)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let outcome = resolve_last(&analyzer, &fixture, CALLER, source, "Row");

    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert_eq!(
        outcome.definitions[0].fq_name().to_string(),
        "example.test/native/consumer.Row",
        "{outcome:?}"
    );
}

#[test]
fn go_native_point_does_not_resolve_shadowed_type_conversion_as_type() {
    let source = "package consumer; type PackageURL struct {}; func convert(PackageURL func(int)) { PackageURL(1) }";
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.26\n")
        .file(CALLER, source)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let outcome = resolve_last(&analyzer, &fixture, CALLER, source, "PackageURL");

    assert!(outcome.definitions.is_empty(), "{outcome:?}");
    assert_eq!(
        outcome
            .lexical_definition
            .as_ref()
            .map(|definition| definition.kind),
        Some(brokk_bifrost_core::analyzer::model::DeclarationKind::Parameter),
        "{outcome:?}"
    );
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:?}"
    );
}

#[test]
fn go_native_point_keeps_field_reference_after_go_1_26_new() {
    let source = r#"package consumer

type Row struct {
	limit int
	ents  []int
}

func Build(rows []int, low int, high int) *Row {
	r := &Row{}
	r.limit = *new(max(low, high))
	r.ents = rows
	return r
}
"#;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.26\n")
        .file(CALLER, source)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let outcome = resolve_last(&analyzer, &fixture, CALLER, source, "ents");

    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert_eq!(
        outcome.definitions[0].fq_name().to_string(),
        "example.test/native/consumer.Row.ents",
        "{outcome:?}"
    );
}

#[test]
fn go_native_point_resolves_fields_in_named_elided_container_literals() {
    let source = r#"package consumer

type Item struct { Field string }
type NamedArray [2]*Item
type NestedArray [1][1]*Item
type NamedSlice []Item
type NamedMap map[string]Item
type NamedKeyMap map[Item]string

var array = NamedArray{{Field: "array"}}
var nested = NestedArray{{{Field: "nested"}}}
var slice = NamedSlice{{Field: "slice"}}
var mapped = NamedMap{"item": {Field: "map"}}
var keyed = NamedKeyMap{{Field: "key"}: "value"}
"#;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(CALLER, source)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);

    for occurrence in [
        "Field: \"array\"",
        "Field: \"nested\"",
        "Field: \"slice\"",
        "Field: \"map\"",
        "Field: \"key\"",
    ] {
        let start_byte = source.find(occurrence).unwrap();
        let outcome = resolve_at(&analyzer, &fixture, CALLER, source, start_byte, "Field");
        assert_eq!(outcome.definitions.len(), 1, "{occurrence}: {outcome:?}");
        assert_eq!(
            outcome.definitions[0].fq_name().to_string(),
            "example.test/native/consumer.Item.Field",
            "{occurrence}: {outcome:?}"
        );
    }
}

#[test]
fn go_native_point_distinguishes_nested_map_keys_from_struct_field_labels() {
    let source = r#"package consumer

const NestedKey = "nested"

type Item struct { NestedKey string }

var maps = map[string]map[string]string{
	"outer": {NestedKey: "value"},
}
var direct = NestedKey
var items = map[string]Item{
	"outer": {NestedKey: "field"},
}
"#;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(CALLER, source)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let direct = resolve_at(
        &analyzer,
        &fixture,
        CALLER,
        source,
        source.find("direct = NestedKey").unwrap() + "direct = ".len(),
        "NestedKey",
    );
    assert_eq!(direct.definitions.len(), 1, "{direct:?}");
    let map_key = resolve_at(
        &analyzer,
        &fixture,
        CALLER,
        source,
        source.find("NestedKey: \"value\"").unwrap(),
        "NestedKey",
    );
    assert_eq!(map_key.definitions.len(), 1, "{map_key:?}");
    assert!(
        map_key.definitions[0]
            .fq_name()
            .to_string()
            .ends_with("._module_.NestedKey"),
        "{map_key:?}"
    );

    let field = resolve_at(
        &analyzer,
        &fixture,
        CALLER,
        source,
        source.find("NestedKey: \"field\"").unwrap(),
        "NestedKey",
    );
    assert_eq!(field.definitions.len(), 1, "{field:?}");
    assert_eq!(
        field.definitions[0].fq_name().to_string(),
        "example.test/native/consumer.Item.NestedKey",
        "{field:?}"
    );
}

#[test]
fn go_native_points_project_named_container_components_across_package_files() {
    let types = r#"package consumer

type Item struct { Field int }
type Key struct { KeyField int }
type rowStorage []Item
type Rows rowStorage
type lookupStorage map[Key]Item
type Lookup lookupStorage
type streamStorage chan Item
type ItemStream streamStorage
"#;
    let source = r#"package consumer

func use(rows Rows, lookup Lookup, stream ItemStream) {
	for index, row := range rows { _, _ = index, row.Field }
	for key, value := range lookup { _ = key.KeyField; _ = value.Field }
	for item := range stream { _ = item.Field }
	_ = Rows{{Field: 1}}
	_ = Lookup{Key{KeyField: 3}: {Field: 2}}
}
"#;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file("consumer/types.go", types)
        .file(CALLER, source)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);

    for occurrence in [
        "row.Field",
        "key.KeyField",
        "value.Field",
        "item.Field",
        "{Field: 1}",
        "{Field: 2}",
    ] {
        let identifier = if occurrence.contains("KeyField") {
            "KeyField"
        } else {
            "Field"
        };
        let start_byte = source.find(occurrence).unwrap() + occurrence.find(identifier).unwrap();
        let outcome = resolve_at(&analyzer, &fixture, CALLER, source, start_byte, identifier);
        assert_eq!(outcome.definitions.len(), 1, "{occurrence}: {outcome:?}");
        let expected_owner = if identifier == "KeyField" {
            "Key"
        } else {
            "Item"
        };
        assert_eq!(
            outcome.definitions[0].fq_name().to_string(),
            format!("example.test/native/consumer.{expected_owner}.{identifier}"),
            "{occurrence}: {outcome:?}"
        );
    }
}

#[test]
fn go_native_type_preserves_pointer_depth_and_nominal_identity() {
    use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus;
    let source = "package consumer; type T struct{}; func f(Item *T) *T { return Item }";
    let (fixture, analyzer) = fixture(source);
    let file = fixture.file(CALLER);
    let site = site(source);
    let result = resolve_go_type_bounded(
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
    assert!(
        matches!(
            value.status,
            TypeLookupStatus::Resolved | TypeLookupStatus::Incomplete
        ),
        "{value:?}"
    );
    assert_eq!(value.types.len(), 1, "{value:?}");
    assert_eq!(value.types[0].definitions.len(), 1);
    let unit = &value.types[0].definitions[0];
    assert_eq!(unit.source(), &file);
    assert_eq!(unit.terminal_name(), "T");
    assert_eq!(value.types[0].fqn, format!("*{}", unit.fq_name()));
}

#[test]
fn go_native_generic_type_answers_match_go_types_with_argument_inference() {
    // Every expected type answer comes from the host `go/types` oracle.
    if !go_toolchain_available() {
        return;
    }
    let source = r#"package consumer

type Number struct{}
type Box[T any] struct { Value T }
type Cache[K comparable, V any] struct { entries map[K]V }
type Item[T any] struct{}
func (c *Cache[Key, Value]) Get() Value { var zero Value; return zero }
func (c *Cache[Key, Value]) Put(key Key, value Value) *Item[Value] { return &Item[Value]{} }
func (item *Item[Value]) ExpiresAt() Value { var zero Value; return zero }
func NewCache[K comparable, V any]() *Cache[K, V] { return &Cache[K, V]{} }
func Echo[T any](value T) T { return value }
func Wrap[T any](value T) []T { return []T{value} }
func Nested[T any](value T) Box[[]T] { return Box[[]T]{Value: []T{value}} }
func use() {
    var boxInt Box[int]
    fieldInt := boxInt.Value
    var boxSlice Box[[]int]
    fieldSlice := boxSlice.Value
    var cache *Cache[string, Number]
    receiverResult := cache.Get()
    constructedCache := NewCache[string, Number]()
    constructedItem := constructedCache.Put("key", Number{})
    constructedResult := constructedItem.ExpiresAt()
    cacheEntries := cache.entries
    identityExplicit := Echo[Number](Number{})
    identityInferred := Echo(Number{})
    sliceResult := Wrap[Number](Number{})
    nestedResult := Nested[Number](Number{})
    inferredNested := InferNested(Box[Box[Number]]{})
    _, _, _, _, _, _, _, _, _, _ = fieldInt, fieldSlice, receiverResult, constructedResult, cacheEntries, identityExplicit, identityInferred, sliceResult, nestedResult, inferredNested
}
func InferNested[T any](box Box[Box[T]]) T { return box.Value.Value }
"#;
    let expected = [
        ("fieldInt", "field-int"),
        ("fieldSlice", "field-slice"),
        ("receiverResult", "receiver-result"),
        ("constructedResult", "constructed-result"),
        ("cacheEntries", "cache-entries"),
        ("identityExplicit", "identity-explicit"),
        ("identityInferred", "identity-inferred"),
        ("sliceResult", "slice-result"),
        ("nestedResult", "nested-result"),
        ("inferredNested", "inferred-nested"),
    ];
    let oracle = go_types_generic_answers(source);
    let (fixture, analyzer) = fixture(source);

    let type_reference_start = source.find("Value T").unwrap() + "Value ".len();
    let type_reference_site = ResolvedReferenceSite {
        path: CALLER.into(),
        text: "T".into(),
        range: Range {
            start_byte: type_reference_start,
            end_byte: type_reference_start + 1,
            start_line: 0,
            end_line: 0,
        },
        focus_start_byte: type_reference_start,
        focus_end_byte: type_reference_start + 1,
    };
    let type_reference = complete(resolve_go_definition_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &fixture.file(CALLER),
            source,
            tree: Some(
                &crate::analyzer::usages::get_definition::go::parse_go_tree(source)
                    .expect("parse generic type reference"),
            ),
            site: &type_reference_site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {},
    ));
    assert_eq!(
        type_reference.status,
        DefinitionLookupStatus::Resolved,
        "Box.Value's T reference resolves to its scoped generic formal: {type_reference:?}"
    );
    let lexical_formal = type_reference
        .lexical_definition
        .as_ref()
        .expect("the selected generic formal is a lexical declaration");
    assert_eq!(lexical_formal.identifier, "T");
    assert_eq!(
        &source[lexical_formal.name_range.start_byte..lexical_formal.name_range.end_byte],
        "T"
    );

    let get_tree = crate::analyzer::usages::get_definition::go::parse_go_tree(source)
        .expect("parse generic receiver result type");
    let mut pending = vec![get_tree.root_node()];
    let get_node = loop {
        let node = pending.pop().expect("Get has a method declaration");
        if node
            .child_by_field_name("name")
            .is_some_and(|name| name.utf8_text(source.as_bytes()).ok() == Some("Get"))
        {
            break node;
        }
        pending.extend((0..node.named_child_count()).filter_map(|i| node.named_child(i)));
    };
    let result_type = get_node
        .child_by_field_name("result")
        .expect("Get has a result type");
    let result_start = result_type.start_byte();
    let result_site = ResolvedReferenceSite {
        path: CALLER.into(),
        text: "Value".into(),
        range: Range {
            start_byte: result_start,
            end_byte: result_type.end_byte(),
            start_line: 0,
            end_line: 0,
        },
        focus_start_byte: result_start,
        focus_end_byte: result_type.end_byte(),
    };
    let result_definition = complete(resolve_go_definition_bounded(
        BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &fixture.file(CALLER),
            source,
            tree: Some(&get_tree),
            site: &result_site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {},
    ));
    assert_eq!(
        result_definition.status,
        DefinitionLookupStatus::Resolved,
        "the renamed receiver formal binds inside the method result: {result_definition:?}"
    );
    assert_eq!(
        result_definition
            .lexical_definition
            .as_ref()
            .map(|definition| definition.identifier.as_str()),
        Some("Value")
    );

    let file = fixture.file(CALLER);
    let cancellation = CancellationToken::default();
    let mut native_request = match GoNativePointRequest::open(
        &analyzer,
        analyzer.inner.semantic_model_overlay(),
        &cancellation,
    )
    .expect("open the selected native Go point operation")
    {
        GoNativePointRequestOpen::Ready(request) => request,
        GoNativePointRequestOpen::Unavailable { kind, message } => {
            panic!("native Go point operation unavailable: {kind}: {message}")
        }
        GoNativePointRequestOpen::Cancelled => panic!("native Go point operation cancelled"),
    };

    for (declaration, oracle_key) in expected {
        let expected_type = &oracle[oracle_key];
        let (start, query_text) = match declaration {
            "fieldInt" => (selector_field_start(source, "Value", 0), "Value"),
            "fieldSlice" => (selector_field_start(source, "Value", 1), "Value"),
            "cacheEntries" => (selector_field_start(source, "entries", 0), "entries"),
            "receiverResult" => (source.find("cache.Get()").unwrap() + "cache.".len(), "Get"),
            "constructedResult" => (
                source.rfind("constructedItem.ExpiresAt()").unwrap() + "constructedItem.".len(),
                "ExpiresAt",
            ),
            "identityExplicit" => (source.find("Echo[Number]").unwrap(), "Echo"),
            "identityInferred" => (source.find("Echo(Number").unwrap(), "Echo"),
            "sliceResult" => (source.find("Wrap[Number]").unwrap(), "Wrap"),
            "nestedResult" => (source.find("Nested[Number]").unwrap(), "Nested"),
            "inferredNested" => (source.find("InferNested(Box").unwrap(), "InferNested"),
            _ => unreachable!("every oracle case has a selected expression"),
        };
        let site = ResolvedReferenceSite {
            path: CALLER.into(),
            text: query_text.into(),
            range: Range {
                start_byte: start,
                end_byte: start + query_text.len(),
                start_line: 0,
                end_line: 0,
            },
            focus_start_byte: start,
            focus_end_byte: start + query_text.len(),
        };
        let result = native_request.resolve_type(BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: None,
            site: &site,
            budget: INTERACTIVE_TYPE_LOOKUP_BUDGET,
            cancellation: Some(&cancellation),
        });
        let BoundedResolution::Complete { value: answer, .. } = result else {
            panic!("{declaration}: {result:?}")
        };
        assert_eq!(
            answer.status,
            brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus::Resolved,
            "{declaration} differs from go/types {expected_type}: {answer:?}"
        );
        assert_eq!(answer.types.len(), 1, "{declaration}: {answer:?}");
        assert_eq!(
            answer.types[0].fqn, *expected_type,
            "{declaration}: {answer:?}"
        );
    }
}

#[test]
fn go_native_point_keeps_generic_call_result_incomplete() {
    let source = r#"package consumer

type Result struct{}
func (Result) Maybe() {}
func Identity[T any](value T) T { return value }
func use() { Identity(Result{}).Maybe() }
"#;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(CALLER, source)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let outcome = resolve_last(&analyzer, &fixture, CALLER, source, "Maybe");

    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Incomplete,
        "{outcome:?}"
    );
    assert!(outcome.definitions.is_empty(), "{outcome:?}");
}

#[test]
fn go_native_generic_inference_uses_fixed_arguments_on_variadic_signatures() {
    // The `go test` oracle below compiles the fixture with the host compiler.
    if !go_toolchain_available() {
        return;
    }
    let source = r#"package consumer

type Number struct{}
type Box[T any] struct { Value T }
func InferVariadic[T any](box Box[T], ignored ...T) T { return box.Value }
func use() {
    ignored := []Number{}
    result := InferVariadic(Box[Number]{}, ignored...)
    var _ Number = result
}
"#;
    let oracle_dir = tempfile::tempdir().expect("Go compiler oracle directory");
    std::fs::write(oracle_dir.path().join("variadic.go"), source)
        .expect("write variadic generic compiler oracle");
    let oracle = std::process::Command::new("go")
        .arg("test")
        .current_dir(oracle_dir.path())
        .env("GO111MODULE", "off")
        .output()
        .expect("the local Go compiler runs the variadic generic oracle");
    assert!(
        oracle.status.success(),
        "Go compiler rejected the inferred Number result: {}",
        String::from_utf8_lossy(&oracle.stderr)
    );

    let (fixture, analyzer) = fixture(source);
    let cancellation = CancellationToken::default();
    let mut native_request = match GoNativePointRequest::open(
        &analyzer,
        analyzer.inner.semantic_model_overlay(),
        &cancellation,
    )
    .expect("open selected native Go point operation")
    {
        GoNativePointRequestOpen::Ready(request) => request,
        GoNativePointRequestOpen::Unavailable { kind, message } => {
            panic!("native Go point operation unavailable: {kind}: {message}")
        }
        GoNativePointRequestOpen::Cancelled => panic!("native Go point operation cancelled"),
    };
    let start = source
        .find("InferVariadic(Box")
        .expect("variadic call expression");
    let site = ResolvedReferenceSite {
        path: CALLER.into(),
        text: "InferVariadic".into(),
        range: Range {
            start_byte: start,
            end_byte: start + "InferVariadic".len(),
            start_line: 0,
            end_line: 0,
        },
        focus_start_byte: start,
        focus_end_byte: start + "InferVariadic".len(),
    };
    let BoundedResolution::Complete { value, .. } =
        native_request.resolve_type(BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &fixture.file(CALLER),
            source,
            tree: None,
            site: &site,
            budget: INTERACTIVE_TYPE_LOOKUP_BUDGET,
            cancellation: Some(&cancellation),
        })
    else {
        panic!("variadic generic type lookup did not complete")
    };
    assert_eq!(
        value.status,
        brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus::Resolved,
        "fixed generic parameter must determine the call result: {value:?}"
    );
    assert_eq!(value.types.len(), 1, "{value:?}");
    assert_eq!(
        value.types[0].fqn, "example.test/native/consumer.Number",
        "Go compiler accepted assignment of the result to Number"
    );
}

#[test]
#[hardwon("#5015: reassignment joins changed the Loader method-value work frontier")]
fn go_native_propagates_options_result_to_loader_method_value() {
    // The `go test` oracle below compiles the fixture with the host compiler.
    if !go_toolchain_available() {
        return;
    }
    let source = r#"package consumer

type Loader[K comparable, V any] interface {
    Load(cache *Cache[K, V], key K) *Item[K, V]
}
type Option[K comparable, V any] interface {
    apply(value options[K, V]) options[K, V]
}
type options[K comparable, V any] struct {
    loader Loader[K, V]
}
func applyOptions[K comparable, V any](value options[K, V], values ...Option[K, V]) options[K, V] {
    return value
}
type Item[K comparable, V any] struct{}
type Cache[K comparable, V any] struct {
    options options[K, V]
}
func (cache *Cache[K, V]) get(key K, values ...Option[K, V]) *Item[K, V] {
    getOpts := options[K, V]{loader: cache.options.loader}
    getOpts = applyOptions(getOpts, values...)
    _ = getOpts.loader.Load
    return getOpts.loader.Load(cache, key)
}
"#;
    let oracle_dir = tempfile::tempdir().expect("Go compiler oracle directory");
    std::fs::write(oracle_dir.path().join("cache.go"), source)
        .expect("write generic options fixture for Go compiler oracle");
    let oracle = std::process::Command::new("go")
        .arg("test")
        .current_dir(oracle_dir.path())
        .env("GO111MODULE", "off")
        .output()
        .expect("the local Go compiler runs the generic options oracle");
    assert!(
        oracle.status.success(),
        "Go compiler rejected the options[K,V] call: {}",
        String::from_utf8_lossy(&oracle.stderr)
    );

    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file("cache.go", source)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let resolve_at = |start_byte: usize, budget: ReceiverAnalysisBudget| {
        let site = ResolvedReferenceSite {
            path: "cache.go".into(),
            text: "Load".into(),
            range: Range {
                start_byte,
                end_byte: start_byte + "Load".len(),
                start_line: 0,
                end_line: 0,
            },
            focus_start_byte: start_byte,
            focus_end_byte: start_byte + "Load".len(),
        };
        resolve_go_definition_bounded(
            BoundedReceiverQuery {
                analyzer: &analyzer,
                file: &fixture.file("cache.go"),
                source,
                tree: None,
                site: &site,
                budget,
                cancellation: None,
            },
            || {},
        )
    };
    let definition_at = |start_byte: usize, budget: ReceiverAnalysisBudget| {
        complete(resolve_at(start_byte, budget))
    };
    let method_value_start = source
        .find("_ = getOpts.loader.Load")
        .expect("generic Loader.Load method value")
        + "_ = getOpts.loader.".len();
    let default_method_value = resolve_at(method_value_start, ReceiverAnalysisBudget::default());
    let BoundedResolution::Complete {
        value: default_value,
        work: default_work,
    } = default_method_value
    else {
        panic!("default owner budget must complete the method-value query");
    };
    assert_eq!(default_value.status, DefinitionLookupStatus::Resolved);
    // Go's inferred static type comes from the initializer rather than the
    // observed write join (#18832). Pin the reduced demand-scheduler work
    // alongside the exact method-value answer under both budgets.
    let expected_resolution_rounds = 69;
    assert_eq!(default_work.resolution_rounds, expected_resolution_rounds);
    let wide_method_value = resolve_at(
        method_value_start,
        ReceiverAnalysisBudget {
            max_summary_expansions: 512,
            ..ReceiverAnalysisBudget::default()
        },
    );
    let (method_value, method_value_work) = match wide_method_value {
        BoundedResolution::Complete { value, work } => (value, work),
        other => panic!("wide-budget method-value query did not finish: {other:?}"),
    };
    assert_eq!(
        method_value_work.resolution_rounds,
        expected_resolution_rounds
    );
    assert_eq!(
        method_value.status,
        DefinitionLookupStatus::Resolved,
        "the exact generic Loader receiver resolves without call applicability: {method_value:?}"
    );
    assert_eq!(method_value.definitions.len(), 1, "{method_value:?}");
    assert_eq!(default_value.definitions, method_value.definitions);
    assert_eq!(
        method_value.definitions[0].fq_name().to_string(),
        "example.test/native.Loader.Load",
        "{method_value:?}"
    );
    let invocation_start = source
        .rfind("getOpts.loader.Load(cache, key)")
        .expect("generic Loader.Load invocation")
        + "getOpts.loader.".len();
    let invocation = definition_at(
        invocation_start,
        ReceiverAnalysisBudget {
            max_summary_expansions: 512,
            ..ReceiverAnalysisBudget::default()
        },
    );
    assert_eq!(
        invocation.status,
        DefinitionLookupStatus::Resolved,
        "the static method binding is known; only Go interface dispatch remains open: {invocation:?}"
    );
    assert_eq!(invocation.definitions, method_value.definitions);
}

#[test]
fn go_native_point_projects_each_multi_result_call_position() {
    let source = r#"package consumer

type First struct{}
func (First) FirstResult() {}
type Second struct{}
func (Second) SecondResult() {}

func Pair() (First, Second) { return First{}, Second{} }
func use() {
    first, second := Pair()
    first.FirstResult()
    second.SecondResult()
}

#[test]
fn go_native_point_projects_results_of_function_typed_values() {
    let source = r#"package consumer

type Result struct{}
func (Result) FromFunctionValue() {}
func use(function func() Result) {
    function().FromFunctionValue()
}

#[test]
fn go_native_point_resolves_call_results_through_intermediate_and_promoted_types() {
    const CALLER_PATH: &str = "consumer/use.go";
    let caller = r#"package consumer

import api "example.test/native/api"

func use() {
    value := api.GetDirect()
    value.FromIntermediate()
    api.GetPromoted().FromPromoted()
}

#[test]
fn go_native_point_resolves_declared_function_and_method_call_results() {
    let source = r#"package consumer

type DirectType struct{}
func (DirectType) FromFunction() {}
func MakeDirect() DirectType { return DirectType{} }

type MethodType struct{}
func (MethodType) FromMethod() {}
type Factory struct{}
func (Factory) Get() MethodType { return MethodType{} }

type AssignedType struct{}
func (AssignedType) FromAssignment() {}
func MakeAssigned() AssignedType { return AssignedType{} }

func use(factory Factory) {
    MakeDirect().FromFunction()
    factory.Get().FromMethod()
    value := MakeAssigned()
    value.FromAssignment()
}

#[test]
fn go_native_point_resolves_fields_on_call_results() {
    let source = r#"package consumer

type Result struct{ Name string }
func Detect() Result { return Result{} }
func use() { _ = Detect().Name }
"#;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(CALLER, source)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let outcome = resolve_last(&analyzer, &fixture, CALLER, source, "Name");

    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert_eq!(
        outcome.definitions[0].fq_name().to_string(),
        "example.test/native/consumer.Result.Name",
        "{outcome:?}"
    );
}

#[test]
#[hardwon(
    "6c6570acd34a: a binder of a multi-value call's first result stayed Unknown (cli usages row 924)"
)]
fn go_native_point_resolves_first_result_of_multi_value_call_member() {
    let source = r#"package consumer

type Options struct{}
type CreateContext struct{}

func (c *CreateContext) Run() {}

func NewCreateContext(opts *Options) (*CreateContext, error) { return &CreateContext{}, nil }

func createRun(opts *Options) error {
	ctx, err := NewCreateContext(opts)
	if err != nil {
		return err
	}
	ctx.Run()
	return nil
}
"#;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file("consumer/create.go", source)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let start_byte = selector_field_start(source, "Run", 0);
    let outcome = resolve_at(
        &analyzer,
        &fixture,
        "consumer/create.go",
        source,
        start_byte,
        "Run",
    );
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert_eq!(
        outcome.definitions[0].fq_name().to_string(),
        "example.test/native/consumer.CreateContext.Run",
        "{outcome:?}"
    );
}

#[test]
#[hardwon(
    "a25945887125: a Go type-name site answered the named type natively where the incumbent answers no_type"
)]
fn go_native_type_name_site_answers_no_type_like_the_incumbent() {
    use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus;
    let source = "package consumer; import renamed \"example.test/native/provider\"; func f(values []renamed.Item) {}";
    let (fixture, analyzer) = fixture(source);
    let file = fixture.file(CALLER);
    let site = site(source);
    let result = resolve_go_type_bounded(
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
    assert_eq!(value.status, TypeLookupStatus::NoType, "{value:?}");
    assert!(value.types.is_empty(), "{value:?}");
    assert_eq!(value.diagnostics.len(), 1, "{value:?}");
    assert_eq!(
        value.diagnostics[0].kind, "go_no_supported_type",
        "{value:?}"
    );
    assert_eq!(
        value.diagnostics[0].message, "`Item` does not have a supported explicit Go type",
        "{value:?}"
    );
}

#[test]
#[hardwon("#18694: Go type-name projection discarded a selected binding stop")]
fn go_type_name_projection_keeps_selected_binding_stops() {
    use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus;
    use brokk_bifrost_analysis::analyzer::{EvaluationExecution, capture_query_reads};
    use brokk_bifrost_resolution::resolution::{ResolutionIncompleteReason, SemanticId};
    let source = "package consumer; import renamed \"example.test/native/provider\"; func f(values []renamed.Item) {}";
    let (fixture, analyzer) = fixture(source);
    let file = fixture.file(CALLER);
    let site = site(source);
    for (reason, stopped) in [
        (
            ResolutionIncompleteReason::ReceiverBudgetExhausted(SemanticId::for_test(
                "type budget",
            )),
            true,
        ),
        (
            ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test("type content")),
            false,
        ),
    ] {
        TEST_TYPE_BINDING_STOP.with(|slot| slot.set(Some(reason)));
        TEST_TYPE_BINDING_OBSERVATIONS.with(|count| count.set(0));
        let execution = Arc::new(EvaluationExecution::default());
        let _execution = execution.install();
        let (answer, receipt) = capture_query_reads(&analyzer, || {
            resolve_go_type_bounded(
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
            )
        });
        let BoundedResolution::Complete { value, .. } = answer else {
            panic!("type query must complete")
        };
        assert!(
            TEST_TYPE_BINDING_OBSERVATIONS.with(|count| count.get()) > 0,
            "selected answer must be found"
        );
        assert_eq!(
            value.status,
            TypeLookupStatus::NoType,
            "type-name projection must run: {value:?}"
        );
        assert!(
            value
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.kind == "go_no_supported_type")
        );
        assert_eq!(!execution.verdict().is_content(), stopped, "{value:?}");
        assert_eq!(receipt.publishable_keys().is_none(), stopped, "{value:?}");
        TEST_TYPE_BINDING_STOP.with(|slot| slot.set(None));
    }
}

#[test]
#[hardwon(
    "#5074: anonymous table row receivers had no source field bridge and local test owners had no projection"
)]
fn go_native_point_resolves_anonymous_table_rows_and_local_type_owners() {
    let source = r#"package consumer
 type Options struct{}
 func (*Options) Run() {}
 type Client struct{}
 func (*Client) Send() {}
 func TestCreate() {
     tests := []struct { opts *Options; ctx struct { Client *Client } }{}
     for _, tt := range tests {
         opts := tt.opts
         opts.Run()
         tt.ctx.Client.Send()
     }
     type localOptions struct { opts *Options }
     local := localOptions{}
     local.opts.Run()
 }
"#;
    let (fixture, analyzer) = fixture(source);
    for (start, needle, expected) in [
        (
            source.find("opts.Run").unwrap() + "opts.".len(),
            "Run",
            "example.test/native/consumer.Options.Run",
        ),
        (
            source.find("Client.Send").unwrap() + "Client.".len(),
            "Send",
            "example.test/native/consumer.Client.Send",
        ),
        (
            source.rfind("local.opts.Run").unwrap() + "local.opts.".len(),
            "Run",
            "example.test/native/consumer.Options.Run",
        ),
    ] {
        let outcome = resolve_at(&analyzer, &fixture, CALLER, source, start, needle);
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Resolved,
            "{outcome:#?}"
        );
        assert_eq!(outcome.definitions.len(), 1, "{outcome:#?}");
        assert_eq!(outcome.definitions[0].fq_name().to_string(), expected);
    }
    let owner = resolve_last(&analyzer, &fixture, CALLER, source, "localOptions");
    assert_eq!(owner.status, DefinitionLookupStatus::Resolved, "{owner:#?}");
    assert_eq!(owner.definitions.len(), 1, "{owner:#?}");
    assert_eq!(owner.definitions[0].identifier(), "localOptions");
}

#[test]
#[hardwon(
    "#6524: interface method names hid signature types; parenthesized conversions lost their type"
)]
fn go_native_interface_method_names_do_not_hide_signature_types() {
    let source = r#"package consumer
import vocabulary "example.test/native/provider"
type Result struct{}
type I interface {
    Result(Result) Result
    Item(vocabulary.Item) vocabulary.Item
}
type S struct { Result Result }
"#;
    let (fixture, analyzer) = fixture(source);
    for (needle, reference, expected_file, expected_name) in [
        ("Result) Result", "Result", CALLER, "Result"),
        ("Result\n", "Result", CALLER, "Result"),
        ("Item) vocabulary", "Item", PROVIDER, "Item"),
        ("Item\n", "Item", PROVIDER, "Item"),
        ("Result }", "Result", CALLER, "Result"),
    ] {
        let start = source.find(needle).unwrap();
        let outcome = resolve_at(&analyzer, &fixture, CALLER, source, start, reference);
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Resolved,
            "{needle}: {outcome:?}"
        );
        assert_eq!(outcome.definitions.len(), 1, "{needle}: {outcome:?}");
        assert_eq!(
            outcome.definitions[0].source(),
            &fixture.file(expected_file)
        );
        assert_eq!(outcome.definitions[0].terminal_name(), expected_name);
        if expected_name == "Result" {
            assert!(outcome.definitions[0].is_class(), "{needle}: {outcome:?}");
        }
    }
}

#[test]
#[hardwon(
    "#6524: interface method names hid signature types; parenthesized conversions lost their type"
)]
#[hardwon("#7517: retyped parenthesized Go callees retained invalid field receiver origins")]
fn go_native_parenthesized_conversions_preserve_type_targets() {
    let source = r#"package consumer
import vocabulary "example.test/native/provider"
type Result struct{}
func identity(value Result) Result { return value }
func use(value Result, imported vocabulary.Item) {
    localPointer := (*Result)(nil)
    importedPointer := (*vocabulary.Item)(nil)
    localValue := (Result)(value)
    importedValue := (vocabulary.Item)(imported)
    functionValue := (identity)(value)
    _, _, _, _, _ = localPointer, importedPointer, localValue, importedValue, functionValue
}
"#;
    let (fixture, analyzer) = fixture(source);
    for (needle, reference, expected_file, expected_name) in [
        ("Result)(nil)", "Result", CALLER, "Result"),
        ("Item)(nil)", "Item", PROVIDER, "Item"),
        ("Result)(value)", "Result", CALLER, "Result"),
        ("Item)(imported)", "Item", PROVIDER, "Item"),
        ("identity)(value)", "identity", CALLER, "identity"),
    ] {
        let start = source.find(needle).unwrap();
        let outcome = resolve_at(&analyzer, &fixture, CALLER, source, start, reference);
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Resolved,
            "{needle}: {outcome:?}"
        );
        assert_eq!(outcome.definitions.len(), 1, "{needle}: {outcome:?}");
        assert_eq!(
            outcome.definitions[0].source(),
            &fixture.file(expected_file)
        );
        assert_eq!(outcome.definitions[0].terminal_name(), expected_name);
        if expected_name == "Result" {
            assert!(outcome.definitions[0].is_class(), "{needle}: {outcome:?}");
        }
    }
    for (name, pointer, imported) in [
        ("localPointer", true, false),
        ("importedPointer", true, true),
        ("localValue", false, false),
        ("importedValue", false, true),
        ("functionValue", false, false),
    ] {
        let file = fixture.file(CALLER);
        let site = site_for(source, name);
        let result = resolve_go_type_bounded(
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
            panic!("{name}: {result:?}");
        };
        assert_eq!(value.types.len(), 1, "{name}: {value:?}");
        let expected_file = fixture.file(if imported { PROVIDER } else { CALLER });
        assert_eq!(value.types[0].definitions.len(), 1, "{name}: {value:?}");
        let target = &value.types[0].definitions[0];
        assert_eq!(target.source(), &expected_file, "{name}: {value:?}");
        assert_eq!(
            target.terminal_name(),
            if imported { "Item" } else { "Result" }
        );
        assert_eq!(
            value.types[0].fqn,
            format!("{}{}", if pointer { "*" } else { "" }, target.fq_name()),
            "{name}: {value:?}"
        );
    }
}

#[test]
#[hardwon(
    "#3794: one half-typed Go name panicked resolution lowering for every file in the workspace"
)]
fn go_native_missing_names_do_not_block_other_files() {
    const BROKEN: &str = "consumer/broken.go";
    let source = "package consumer\ntype Result struct{}\nvar use Result\n";
    for broken in [
        "func f(n int) { if ()(n) == 0 {} }",
        "func f(n any) { x := (*)(n); _ = x }",
        "func f(n any) { x, y := ()(n); _, _ = x, y }",
        "type S struct{ a Result }\nfunc f(n S) { (n.a.)() }",
        "type (\n\tT = \n)",
        "func f() {\ntype T = *\n}",
    ] {
        let broken = format!("package consumer\nvar other Result\n{broken}\n");
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/native\n\ngo 1.22\n")
            .file(CALLER, source)
            .file(BROKEN, broken.as_str())
            .build();
        let tree = brokk_bifrost_go::parse::parse_go(&broken).expect("Go tree");
        let parsed =
            brokk_bifrost_go::declarations::parse_go_file(&fixture.file(BROKEN), &broken, &tree);
        assert!(
            parsed
                .resolution_facts
                .gaps
                .iter()
                .any(|gap| gap.kind
                    == brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::MalformedSyntax),
            "the missing name stays a gap: {broken}"
        );
        let analyzer = GoAnalyzer::new(fixture.project_dyn());
        for (path, source, needle) in [
            (CALLER, source, "use Result"),
            (BROKEN, broken.as_str(), "other Result"),
        ] {
            let start = source.find(needle).unwrap() + needle.len() - "Result".len();
            let outcome = resolve_at(&analyzer, &fixture, path, source, start, "Result");
            // The half-typed file may report an incomplete binding of its own.
            if path == CALLER {
                assert_eq!(
                    outcome.status,
                    DefinitionLookupStatus::Resolved,
                    "{path} with {broken}: {outcome:?}"
                );
            }
            assert_eq!(outcome.definitions.len(), 1, "{broken}: {outcome:?}");
            assert_eq!(outcome.definitions[0].source(), &fixture.file(CALLER));
        }
    }
}

#[test]
#[hardwon(
    "#22701: a Go variadic parameter that was not last panicked lowering for every file in the workspace"
)]
fn go_native_nonfinal_variadics_do_not_block_other_files() {
    use brokk_bifrost_core::analyzer::resolution_facts::{ResolutionGapFact, ResolutionGapKind};
    const BROKEN: &str = "consumer/broken.go";
    let source = "package consumer\ntype Result struct{}\nvar use Result\n";
    // `bad` names every variadic parameter that is not the last of its list.
    // The unnamed form is from GOROOT
    // src/internal/types/testdata/check/issues0.go.
    let broken = r#"package consumer

func one(bad ...int, z float32) {}
func two(bad ...int, z ...int) {}
func unnamed(... /* bad */ int, ... /* bad */ int, int)
func generic[T any](bad ...T, z T) {}
func callback(run func(bad ...int, z float32)) {}

type Struct struct{ run func(bad ...int, z float32) }

func (Struct) method(bad ...int, z float32) {}

type Interface interface{ Method(bad ...int, z float32) }
type Function func(bad ...int, z float32)
type Alias = func(bad ...int, z float32)

var anonymous interface{ Method(bad ...int, z float32) }
var declared func(bad ...int, z float32)
var literal = func(bad ...int, z float32) {}

func local() { bound := func(bad ...int, z float32) {}; _ = bound }
"#;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(CALLER, source)
        .file(BROKEN, broken)
        .build();
    let tree = brokk_bifrost_go::parse::parse_go(broken).expect("Go tree");
    let facts = brokk_bifrost_go::declarations::parse_go_file(&fixture.file(BROKEN), broken, &tree)
        .resolution_facts;
    let (last, earlier): (Vec<&_>, Vec<&_>) =
        facts.callable_parameters.iter().partition(|parameter| {
            facts.callable_parameters.iter().all(|other| {
                other.callable != parameter.callable || other.ordinal <= parameter.ordinal
            })
        });
    assert_eq!(earlier.len(), broken.matches("bad").count(), "{earlier:?}");
    for parameter in earlier {
        assert!(!parameter.repeated, "{parameter:?}");
        assert!(
            facts.gaps.contains(&ResolutionGapFact::new(
                parameter.parameter,
                ResolutionGapKind::UnsupportedCallApplicability
            )),
            "the withdrawn claim leaves a gap: {parameter:?}"
        );
    }
    assert_eq!(
        last.iter().filter(|parameter| parameter.repeated).count(),
        1,
        "only `two` ends in a variadic parameter: {last:?}"
    );
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    let start = source.find("use Result").unwrap() + "use ".len();
    let outcome = resolve_at(&analyzer, &fixture, CALLER, source, start, "Result");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
    assert_eq!(outcome.definitions[0].source(), &fixture.file(CALLER));
}

#[test]
#[hardwon("#11688: a retained Go type endpoint lost the refused import's incomplete binding")]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn go_native_refused_import_keeps_type_and_call_obligations_on_repeated_points() {
    use brokk_bifrost_resolution::resolution::model::ResolutionCompletion;

    if !go_toolchain_available() {
        return;
    }
    type Case<'a> = (&'a str, &'a [&'a str], &'a [&'a str], Option<&'a str>);
    let cases: [Case<'_>; 8] = [
        (
            "package consumer\nimport renamed \"./store\"\nfunc use() { renamed.Present(); _ = renamed.Item{} }\n",
            &["go-import-incomplete", "go-package-incomplete"],
            &["Item", "Present"],
            None,
        ),
        (
            "package consumer\nimport _ \"strange\"\nvar Use provider.Item\n",
            &[],
            &["Item"],
            None,
        ),
        (
            "package consumer\nimport known \"strange\"\nvar Use provider.Item\n",
            &[],
            &["Item"],
            None,
        ),
        (
            "package consumer\nimport \"example.test/native/consumer/store\"\nvar Use provider.Item\n",
            &[],
            &["Item"],
            None,
        ),
        (
            "package consumer\nimport \"strange\"\nvar Use provider.Item\n",
            &["go-import-incomplete"],
            &["Item"],
            None,
        ),
        (
            "package consumer\nimport \"example.test/native/consumer/store\"\nvar Use provider.Item\n",
            &["go-import-incomplete"],
            &["Item"],
            Some("package provider\ntype Other struct{}\n"),
        ),
        (
            "package consumer\nimport \"strange\"\nfunc use() { provider := struct{}{}; _ = provider.Item }\n",
            &[],
            &["Item"],
            None,
        ),
        (
            "package consumer\nimport \"strange\"\nfunc use(provider struct{}) { _ = provider.Item }\n",
            &[],
            &["Item"],
            None,
        ),
    ];
    for (source, expected_gaps, expected_points, peer) in cases {
        let mut builder = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/native\n\ngo 1.22\n")
            .file(CALLER, source)
            .file(
                "consumer/store/store.go",
                "package vocabulary\nfunc Present() {}\ntype Item struct{}\n",
            );
        if let Some(peer) = peer {
            builder = builder.file("consumer/store/zz_peer.go", peer);
        }
        let fixture = builder.build();
        let config = AnalyzerConfig {
            go: GoAnalyzerConfig {
                dependency_discovery: GoDependencyDiscoveryConfig {
                    mode: GoDependencyDiscoveryMode::CuratedPackEvidence,
                    ..GoDependencyDiscoveryConfig::default()
                },
            },
            ..AnalyzerConfig::default()
        };
        let workspace = fixture.workspace_analyzer(config);
        let analyzer = workspace.analyzer();
        let prep = CancellationToken::new();
        let ready = analyzer.ensure_resolution_for_tool(&prep, &prep).unwrap();
        assert!(
            matches!(
                ready,
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
            ),
            "{ready:?}"
        );
        let file = fixture.file(CALLER);
        let cancellation = CancellationToken::default();
        let GoNativePointRequestOpen::Ready(mut request) = GoNativePointRequest::open_for_file(
            resolve_analyzer::<GoAnalyzer>(analyzer).unwrap(),
            &file,
            analyzer.semantic_model_overlay_read().published(),
            &cancellation,
        )
        .unwrap() else {
            panic!("refused imports still have a native caller context");
        };
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut pending = vec![tree.root_node()];
        let mut points = Vec::new();
        while let Some(node) = pending.pop() {
            let member = match node.kind() {
                "qualified_type" => node.child_by_field_name("name"),
                "selector_expression" => node.child_by_field_name("field"),
                _ => None,
            };
            if let Some(member) = member {
                let name = member.utf8_text(source.as_bytes()).unwrap();
                if matches!(name, "Item" | "Present") {
                    points.push((name, member));
                }
            }
            pending
                .extend((0..node.named_child_count()).filter_map(|index| node.named_child(index)));
        }
        // Type first: the initial read must preserve the obligation, before a
        // call query or any public legacy finisher could populate other state.
        points.sort_by_key(|(name, _)| *name);
        let names: Vec<_> = points.iter().map(|(name, _)| *name).collect();
        assert_eq!(names, expected_points);
        for repeat in 0..2 {
            for (name, node) in &points {
                let site = brokk_bifrost_analysis::analyzer::usages::common::build_reference_site(
                    CALLER.into(),
                    (*name).into(),
                    brokk_bifrost_core::analyzer::tree_walk::node_range(*node),
                    node.start_byte(),
                    node.end_byte(),
                );
                let (native, _) = request.resolve_definition_native(BoundedReceiverQuery {
                    analyzer,
                    file: &file,
                    source,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: Some(&cancellation),
                });
                let BoundedResolution::Complete {
                    value: (outcome, Some(evidence)),
                    ..
                } = native
                else {
                    panic!("native evidence missing for {name} repeat{repeat}");
                };
                assert!(
                    outcome.definitions.is_empty(),
                    "{name} repeat{repeat}: {outcome:?}"
                );
                assert!(
                    evidence.answer.binding().targets().is_empty(),
                    "{:?}",
                    evidence.answer
                );
                if expected_gaps.is_empty() {
                    // Known import names cannot bind this qualifier, and a
                    // complete local or parameter binding shadows unknown ones.
                    // Unrelated package errors do not weaken either proof.
                    assert_eq!(
                        evidence.answer.binding().completion(),
                        &ResolutionCompletion::Complete
                    );
                    assert_eq!(
                        evidence.answer.completion(),
                        &ResolutionCompletion::Complete
                    );
                    assert_eq!(outcome.status, DefinitionLookupStatus::NoDefinition);
                    assert!(outcome.diagnostics.is_empty(), "{outcome:?}");
                } else {
                    assert!(
                        matches!(
                            evidence.answer.binding().completion(),
                            ResolutionCompletion::Incomplete(_)
                        ),
                        "{name} repeat{repeat}: {:?}",
                        evidence.answer
                    );
                    assert!(
                        matches!(
                            evidence.answer.completion(),
                            ResolutionCompletion::Incomplete(_)
                        ),
                        "{name} repeat{repeat}: {:?}",
                        evidence.answer
                    );
                    assert_ne!(
                        outcome.status,
                        DefinitionLookupStatus::NoDefinition,
                        "{outcome:?}"
                    );
                    for kind in expected_gaps {
                        assert!(
                            outcome
                                .diagnostics
                                .iter()
                                .any(|diagnostic| diagnostic.kind == *kind),
                            "{name} repeat{repeat} lost {kind}: {outcome:?}"
                        );
                    }
                    assert!(
                        !outcome
                            .diagnostics
                            .iter()
                            .any(|diagnostic| diagnostic.kind == "go-external-member-unprovided"),
                        "an ineligible owner lookup must not invent an unprovided-owner reason: {outcome:?}"
                    );
                }
            }
        }
        if peer.is_some() {
            let context_id = request.files.get(CALLER).unwrap().context.demand.context_id;
            let inspection = request.concrete_operation_for_test();
            let (name, complete): (String, bool) = inspection.ready().inventory.connection()
                .query_row("SELECT package_name,complete FROM main.go_package_instances WHERE context_id=?1 AND tool_import_path='example.test/native/consumer/store' AND for_test=''", [context_id], |row| Ok((row.get(0)?, row.get(1)?))).unwrap();
            assert!(
                !name.is_empty() && !complete,
                "named incomplete provider: {name:?}, {complete}"
            );
        }
    }
}

#[test]
#[hardwon("#6482: superseding a bound interval must not certify an empty native answer")]
fn go_native_point_reports_superseded_interval_context() {
    let source = r#"package consumer; import renamed "example.test/native/provider"; var Value renamed.Item"#;
    let (fixture, analyzer) = fixture(source);
    let file = fixture.file(CALLER);
    let site = site(source);
    let query = BoundedReceiverQuery {
        analyzer: &analyzer,
        file: &file,
        source,
        tree: None,
        site: &site,
        budget: ReceiverAnalysisBudget::default(),
        cancellation: None,
    };
    let before = complete(resolve_go_definition_bounded(query, || {}));
    assert_eq!(
        before.status,
        DefinitionLookupStatus::Resolved,
        "{before:?}"
    );
    let cancellation = CancellationToken::new();
    let GoNativePointRequestOpen::Ready(mut empty_request) =
        GoNativePointRequest::open_for_file(&analyzer, query.file, None, &cancellation).unwrap()
    else {
        panic!("the zero-row request must bind the current context before supersession");
    };
    let snapshot = analyzer.selected_snapshot_for_test().unwrap();
    let profile = analyzer.context_profile_for_test().unwrap();
    let outcome = complete(resolve_go_definition_bounded(query, || {
        let store = analyzer.inner.analyzer_store();
        let context = store
            .selected_go_context(&snapshot, &profile)
            .unwrap()
            .unwrap();
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref()).conn.execute(move |conn| {
            assert_eq!(conn.execute("UPDATE go_context_publications SET valid_until=?2 WHERE context_id=?1 AND valid_until IS NULL", rusqlite::params![context.context_id, snapshot.revision]).unwrap(), 1);
        });
        assert!(
            analyzer
                .inner
                .analyzer_store()
                .selected_go_context(&snapshot, &profile)
                .unwrap()
                .is_none()
        );
    }));
    let empty = empty_request
        .operation
        .finish_native(
            Vec::<()>::new(),
            &brokk_bifrost_resolution::resolution::model::ResolutionCompletion::Complete,
            &cancellation,
        )
        .unwrap();
    assert!(matches!(empty, SelectedResolutionOperationOutcome::Stale(
        brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionStale::NativeContextPublication { .. }
    )), "a superseded context cannot publish an empty native result");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Unavailable,
        "{outcome:?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "native_stale"
                && diagnostic.message.contains("NativeContextPublication")),
        "{outcome:?}"
    );
}

#[test]
#[hardwon(
    "#6524: build-excluded methods entered deferred lookup and made an interface binding incomplete"
)]
#[hardwon("#6524: a build-excluded method kept promoted-field lookup incomplete")]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn go_native_point_excludes_nonparticipating_deferred_methods() {
    if !go_toolchain_available() {
        return;
    }
    let interface_source = r#"package consumer
import "sync"
var _ sync.Mutex
func shutdown(inner pluginClient) { inner.Shutdown() }
"#;
    let interface_declaration = "package consumer; type pluginClient interface { Shutdown() }";
    let interface_target = "example.test/native/consumer.pluginClient.Shutdown";
    for (source, declarations, implementation, member, expected) in [
        (
            interface_source,
            interface_declaration,
            "//go:build bifrost_c2_excluded\n\npackage consumer\ntype dynamicLibraryClient struct{}\nfunc (*dynamicLibraryClient) Shutdown() {}\n",
            "Shutdown",
            interface_target,
        ),
        (
            interface_source,
            interface_declaration,
            "//go:build cgo\n\npackage consumer\nimport \"C\"\ntype dynamicLibraryClient struct{}\nfunc (*dynamicLibraryClient) Shutdown() {}\n",
            "Shutdown",
            interface_target,
        ),
        (
            interface_source,
            interface_declaration,
            "package consumer\ntype dynamicLibraryClient struct{}\nfunc (*dynamicLibraryClient) Shutdown() {}\n",
            "Shutdown",
            interface_target,
        ),
        (
            "package consumer; func use(s Service) { _ = s.ID }",
            "package consumer; type C struct { ID string }; type B struct { C }; type A struct { ID string }; type Service struct { A; B }",
            "//go:build bifrost_c2_excluded\n\npackage consumer\nfunc (Service) ID() {}\n",
            "ID",
            "example.test/native/consumer.A.ID",
        ),
    ] {
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/native\n\ngo 1.22\n")
            .file("consumer/abi.go", declarations)
            .file(CALLER, source)
            .file("consumer/loader.go", implementation)
            .file("nested/go.mod", "module example.test/other\n\ngo 1.22\n")
            .file("nested/abi.go", "package other; type Other struct{}")
            .file(
                "nested/loader.go",
                "//go:build bifrost_c2_excluded\n\npackage other\nfunc (Other) Shutdown() {}\n",
            )
            .build();
        let config = AnalyzerConfig {
            go: GoAnalyzerConfig {
                dependency_discovery: GoDependencyDiscoveryConfig {
                    mode: GoDependencyDiscoveryMode::FullProduction,
                    ..GoDependencyDiscoveryConfig::default()
                },
            },
            ..AnalyzerConfig::default()
        };
        let workspace = fixture.workspace_analyzer(config.clone());
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let activation = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            evidence: Vec::new(),
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let cancellation = CancellationToken::default();
        let discovery = workspace.activate_dependency_packs(
            &config,
            &[DependencyPackEcosystem::Go],
            DependencyPackWorkspaceContext {
                catalog: &catalog,
                persistence: None,
                activation: &activation,
                limits: DependencyPackLimits::default(),
                cancellation: &cancellation,
            },
        );
        assert_go_discovery_completed(&discovery);
        let prep = CancellationToken::new();
        assert!(matches!(
            workspace
                .ensure_resolution_for_languages(&[Language::Go], &prep, &prep)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));

        let analyzer = workspace.analyzer();
        let prep = CancellationToken::new();
        let ready = analyzer.ensure_resolution_for_tool(&prep, &prep).unwrap();
        assert!(
            matches!(
                ready,
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
            ),
            "{ready:?}"
        );
        {
            use brokk_bifrost_resolution::resolution::SemanticId;
            let GoNativePointRequestOpen::Ready(request) = GoNativePointRequest::open_for_file(
                resolve_analyzer::<GoAnalyzer>(analyzer).unwrap(),
                &fixture.file(CALLER),
                None,
                &cancellation,
            )
            .unwrap() else {
                panic!("caller context must be ready");
            };
            let mount = request
                .operation
                .mount_table()
                .mount_for_path("go", "nested/loader.go")
                .unwrap()
                .unwrap();
            let inspection = request.concrete_operation_for_test();
            let connection = inspection.ready().inventory.connection();
            let key: u32 = connection.query_row(
                "SELECT s.semantic_key FROM main.resolution_semantic_sites s JOIN main.source_native_declaration_bridges b ON b.blob_id=s.blob_id AND b.source_site=s.source_site JOIN main.source_go_callables c ON c.blob_id=b.blob_id AND c.declaration_id=b.declaration_id JOIN temp.selected_resolution_mounts m ON m.blob_id=s.blob_id WHERE m.mount_ordinal=?1 AND s.semantic_role='definition' AND c.is_method=1 AND c.name='Shutdown'",
                [mount.ordinal().get()], |row| row.get(0),
            ).unwrap();
            let definition = SemanticId::local(mount.ordinal().get(), key);
            assert_eq!(
                request
                    .operation
                    .typed_source()
                    .deferred_member_participation(&[definition], None, &cancellation)
                    .unwrap(),
                Some(vec![false]),
                "an excluded method in another domain must not participate"
            );
            assert_eq!(
                request.operation.bound_go_context_publications().len(),
                2,
                "the candidate domain must be bound for finish rechecks"
            );
        }
        let file = fixture.file(CALLER);
        let point = site_for(source, member);
        let outcome = complete(resolve_go_definition_bounded(
            BoundedReceiverQuery {
                analyzer,
                file: &file,
                source,
                tree: None,
                site: &point,
                budget: ReceiverAnalysisBudget::default(),
                cancellation: Some(&cancellation),
            },
            || {},
        ));
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Resolved,
            "{expected}: {outcome:?}"
        );
        assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
        assert_eq!(
            outcome.definitions[0].fq_name().to_string(),
            expected,
            "{outcome:?}"
        );
    }
}

/// Declaration coordinates select their published static value slot.
#[test]
#[hardwon("#7509: Go declaration-name type queries omitted the published declaration value slot")]
fn go_native_type_answers_select_declaration_values_and_references() {
    use crate::analyzer::go::type_identity_proof::{ObservedCarrierType, go_observed_value_type};
    use brokk_bifrost_analysis::analyzer::semantic::ObservedValueType;
    use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus;
    let source = "package consumer\nfunc Source() string { return \"\" }\nfunc HasPrefix(p string) bool { return true }\nfunc run() { p := Source(); if HasPrefix(p) { return } }\n";
    let (fixture, analyzer) = fixture(source);
    let file = fixture.file(CALLER);
    let cancellation = CancellationToken::default();
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_go::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source, None).unwrap();
    let mut declaration = None;
    let mut reference = None;
    let mut pending = vec![tree.root_node()];
    while let Some(node) = pending.pop() {
        if node.kind() == "short_var_declaration" {
            declaration = node
                .child_by_field_name("left")
                .and_then(|left| left.named_child(0));
        }
        if node.kind() == "call_expression"
            && node
                .child_by_field_name("function")
                .is_some_and(|function| {
                    function.utf8_text(source.as_bytes()).unwrap() == "HasPrefix"
                })
        {
            reference =
                brokk_bifrost_core::analyzer::tree_walk::named_children_by_field(node, "arguments")
                    .first()
                    .copied();
        }
        pending.extend((0..node.named_child_count()).filter_map(|index| node.named_child(index)));
    }
    let GoNativePointRequestOpen::Ready(mut request) = GoNativePointRequest::open_for_file(
        &analyzer,
        &file,
        analyzer.inner.semantic_model_overlay(),
        &cancellation,
    )
    .unwrap() else {
        panic!("native context available");
    };
    for (label, node) in [
        ("declaration", declaration.unwrap()),
        ("reference", reference.unwrap()),
    ] {
        let site = ResolvedReferenceSite {
            path: CALLER.into(),
            text: "p".into(),
            range: Range {
                start_byte: node.start_byte(),
                end_byte: node.end_byte(),
                start_line: node.start_position().row,
                end_line: node.end_position().row,
            },
            focus_start_byte: node.start_byte(),
            focus_end_byte: node.end_byte(),
        };
        let mut native = None;
        let result = request.resolve_type_with_evidence(
            BoundedReceiverQuery {
                analyzer: &analyzer,
                file: &file,
                source,
                tree: Some(&tree),
                site: &site,
                budget: INTERACTIVE_TYPE_LOOKUP_BUDGET,
                cancellation: Some(&cancellation),
            },
            |answer| native = Some(go_observed_value_type(answer)),
        );
        let BoundedResolution::Complete { value: outcome, .. } = result else {
            panic!("bounded native query completes");
        };
        assert_eq!(
            outcome.status,
            TypeLookupStatus::Resolved,
            "{label}: {outcome:?}"
        );
        assert!(
            matches!(native, Some(ObservedCarrierType::Type(ObservedValueType::Named { canonical })) if canonical == "string"),
            "{label}: the selected native value slot proves the declared string type"
        );
    }
}

#[test]
#[hardwon("#7616: a call into a pack-modeled Go package published an empty Complete result type")]
fn go_native_modeled_package_results_retain_unindexed_external_frontier() {
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        CatalogOptions, CompilerOptions, SemanticModelActivationEvidence, SessionPackSource,
        SessionPackSourceKind, SourceFormat, acquire_active_semantic_models, compile_source,
    };
    use brokk_bifrost_resolution::resolution::model::ResolutionCompletion;

    // Test-only declaration authority. These signatures identify the external
    // package; native result types still require selected source declarations.
    let declarations = serde_json::json!({
        "schema_version": 8,
        "pack_id": "test.go-unindexed-results",
        "version": "0.1.0",
        "producer": {"name": "bifrost-engine-test", "version": "0.1.0"},
        "language": "go", "ecosystem": "go-stdlib",
        "compatibility": {"toolchains": []},
        "provenance": {"source": "https://pkg.go.dev/path/filepath", "revision": "go1.22"},
        "license": "BSD-3-Clause", "completeness": "partial",
        "safety": {"generated_code_only": false, "review_required": false},
        "shards": [{
            "id": "test.go-unindexed-results.shard",
            "activation": [{"configurations": ["test.go-unindexed-results"]}],
            "payload": {
                "kind": "declaration_facts",
                "types": [{
                    "id": "test.filepath", "name": "path/filepath", "type_kind": "module",
                    "visibility": "public", "aliases": ["filepath"],
                    "locator": {"kind": "artifact", "path": "path/filepath/test.go", "symbol": "path/filepath"}
                }],
                "members": [
                    {
                        "id": "test.filepath.rel", "owner": "test.filepath", "name": "Rel",
                        "member_kind": "function", "visibility": "public", "is_static": true,
                        "callable_family_complete": true,
                        "signature": {
                            "parameters": [
                                {"name": "base", "type": {"kind": "named", "name": "string"}},
                                {"name": "target", "type": {"kind": "named", "name": "string"}}
                            ],
                            "returns": {"kind": "tuple", "elements": [
                                {"kind": "named", "name": "string"}, {"kind": "named", "name": "error"}
                            ]}
                        },
                        "locator": {"kind": "artifact", "path": "path/filepath/test.go", "symbol": "path/filepath.Rel"}
                    },
                    {
                        "id": "test.filepath.base", "owner": "test.filepath", "name": "Base",
                        "member_kind": "function", "visibility": "public", "is_static": true,
                        "callable_family_complete": true,
                        "signature": {
                            "parameters": [{"name": "path", "type": {"kind": "named", "name": "string"}}],
                            "returns": {"kind": "named", "name": "string"}
                        },
                        "locator": {"kind": "artifact", "path": "path/filepath/test.go", "symbol": "path/filepath.Base"}
                    }
                ]
            }
        }]
    });
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&declarations).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    for modeled in [true, false] {
        let source = r#"package consumer
import "path/filepath"
func f(p string) {
    rel, err := filepath.Rel("/srv/", p)
    base := filepath.Base(p)
    _, _, _ = rel, err, base
}
"#;
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/native\n\ngo 1.22\n")
            .file(CALLER, source)
            .build();
        // This fixture selects source inventory explicitly: a host Go toolchain
        // must not add declaration authority for the unmodeled iteration.
        let mut config = AnalyzerConfig::default();
        config.go.dependency_discovery.mode = GoDependencyDiscoveryMode::Disabled;
        let workspace = fixture.workspace_analyzer(config);
        let cancellation = CancellationToken::default();
        if modeled {
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            catalog
                .register_session_pack(
                    &pack,
                    &SessionPackSource {
                        kind: SessionPackSourceKind::Embedded,
                        source_id: "test:go-unindexed-results".into(),
                    },
                )
                .unwrap();
            let activation = acquire_active_semantic_models(
                workspace.analyzer(),
                &catalog,
                None,
                &SemanticModelActivationRequest {
                    release_selection: Default::default(),
                    host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
                    approximate_standard_libraries: vec![],
                    bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
                    evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
                        language: "go".into(),
                        ecosystem: "go-stdlib".into(),
                        configuration: Some("test.go-unindexed-results".into()),
                        package: None,
                        module: None,
                        toolchain: None,
                        target: None,
                        production_input_digest: None,
                        verified_raw_artifacts: Vec::new(),
                    }],
                    controls: vec![],
                    limits: SemanticModelRuntimeLimits::default(),
                },
                &cancellation,
            );
            assert!(matches!(activation, brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelRuntimeOutcome::Ready { .. }), "{activation:?}");
        }
        let analyzer = workspace.analyzer();
        let prep = CancellationToken::new();
        let ready = analyzer.ensure_resolution_for_tool(&prep, &prep).unwrap();
        assert!(
            matches!(
                ready,
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
            ),
            "{ready:?}"
        );
        let file = fixture.file(CALLER);
        let GoNativePointRequestOpen::Ready(mut request) = GoNativePointRequest::open(
            resolve_analyzer::<GoAnalyzer>(analyzer).unwrap(),
            analyzer.semantic_model_overlay_read().published(),
            &cancellation,
        )
        .unwrap() else {
            panic!("native Go request must open")
        };
        for identifier in ["filepath", "rel", "err", "base"]
            .into_iter()
            .filter(|identifier| modeled || *identifier != "filepath")
        {
            let mut observed = false;
            let site = site_for(source, identifier);
            let outcome = request.resolve_type_with_evidence(
                BoundedReceiverQuery {
                    analyzer,
                    file: &file,
                    source,
                    tree: None,
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                },
                |native| {
                    observed = true;
                    if identifier == "filepath" {
                        assert_eq!(native.answer.binding().completion(), &ResolutionCompletion::Complete);
                        assert!(native.answer.projected_frontiers().iter().all(|frontier| frontier.completion() == &ResolutionCompletion::Complete));
                        return;
                    }
                    assert!(
                        !native.answer.projected_frontiers().is_empty(),
                        "{:?}",
                        native.answer
                    );
                    for frontier in native.answer.projected_frontiers() {
                        if modeled {
                            assert_eq!(frontier.completion(), &ResolutionCompletion::Complete,
                                "modeled={modeled} {identifier}: {frontier:?}");
                            assert!(!frontier.possible_values().is_empty(), "{frontier:?}");
                        } else {
                            assert!(matches!(frontier.completion(), ResolutionCompletion::Incomplete(_)),
                                "modeled={modeled} {identifier}: {frontier:?}");
                        }
                        assert!(
                            !frontier.unindexed_external().is_empty(),
                            "modeled={modeled} {identifier}: {frontier:?}"
                        );
                        if !modeled {
                            let ResolutionCompletion::Incomplete(reasons) = frontier.completion() else { unreachable!() };
                            assert!(reasons.iter().all(|reason| !matches!(reason,
                                brokk_bifrost_resolution::resolution::model::ResolutionIncompleteReason::OpenBoundary {
                                    status: brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus::ExternalDeclaredUnindexed, ..
                                }
                            )), "presumed-import reasons must retain their prior shape: {frontier:?}");
                        }
                        // The marker's provider/member fields are intentionally private.
                        let external = format!("{:?}", frontier.unindexed_external());
                        assert!(
                            external.contains("path/filepath") && external.contains("member: Some"),
                            "{external}"
                        );
                    }
                },
            );
            assert!(observed, "native evidence must be read: {outcome:?}");
        }
    }
}

#[test]
#[hardwon("#9163: a Go point republish between operation open and projection mixed model sets")]
fn go_point_answer_keeps_model_snapshot_after_republish() {
    let source = "package consumer\nimport \"sync\"\ntype Pool struct { once sync.Once }\nfunc (p *Pool) use() { p.once.Do(func() {}) }\n";
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(CALLER, source)
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let prep = CancellationToken::new();
    let ready = analyzer.ensure_resolution_for_tool(&prep, &prep).unwrap();
    assert!(
        matches!(
            ready,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{ready:?}"
    );
    let _catalog = activate_receiver_models_for_test(analyzer);
    let selected = analyzer
        .active_semantic_model_snapshot()
        .expect("activated models");
    let overlay = analyzer
        .semantic_model_overlay_read()
        .published()
        .expect("activated overlay");
    let expected_key = brokk_bifrost_analysis::analyzer::ReadKey::Models(
        brokk_bifrost_analysis::analyzer::semantic::StableDigest::sha256(
            selected.active_models().active_model_set_hash(),
        ),
    );
    let file = fixture.file(CALLER);
    let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(source).unwrap();
    let site = site_for(source, "Do");
    let baseline = complete_with_evidence(resolve_go_definition_with_evidence_bounded(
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
    let ledger = Arc::new(brokk_bifrost_analysis::analyzer::read_ledger::ReadLedger::new());
    let _ledger_scope = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
    let resolution = complete_with_evidence(resolve_go_definition_with_evidence_bounded(
        BoundedReceiverQuery {
            analyzer,
            file: &file,
            source,
            tree: Some(&tree),
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        || {
            assert!(workspace.invalidate_dependency_pack_state(&[DependencyPackEcosystem::Go]));
            assert!(Arc::ptr_eq(
                analyzer
                    .active_query_semantic_model_snapshot()
                    .expect("pinned selection")
                    .expect("active model snapshot")
                    .semantic_model_overlay()
                    .expect("pinned overlay"),
                &overlay
            ));
        },
    ));
    assert_eq!(
        resolution.outcome.resolved_reference_target(),
        Some("sync.Once.Do")
    );
    assert_eq!(resolution.outcome.status, baseline.outcome.status);
    assert_eq!(
        format!("{:?}", resolution.outcome.definitions),
        format!("{:?}", baseline.outcome.definitions)
    );
    assert_eq!(
        format!("{:?}", resolution.outcome.diagnostics),
        format!("{:?}", baseline.outcome.diagnostics)
    );
    let model_keys: Vec<_> = ledger
        .keys()
        .into_iter()
        .filter(|key| matches!(key, brokk_bifrost_analysis::analyzer::ReadKey::Models(_)))
        .collect();
    assert_eq!(model_keys, [expected_key]);
    drop(_ledger_scope);
    assert!(analyzer.semantic_model_overlay_read().published().is_none());
}

#[test]
#[hardwon(
    "#9224: G2 hierarchy and member-family provider entries read the selected model without pinning it"
)]
fn go_hierarchy_entries_preserve_outer_model_selection() {
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyOutcome;

    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/hierarchy\n\ngo 1.22\n")
        .file(
            CALLER,
            "package consumer\ntype Worker struct{}\nfunc (Worker) Run() {}\n",
        )
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let prep = CancellationToken::new();
    let ready = analyzer.ensure_resolution_for_tool(&prep, &prep).unwrap();
    assert!(
        matches!(
            ready,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{ready:?}"
    );
    let (_catalog, old_read) = activate_receiver_models_for_test_with_read(analyzer);
    let old_overlay = old_read
        .snapshot()
        .unwrap()
        .semantic_model_overlay()
        .cloned()
        .expect("first overlay");
    assert!(workspace.invalidate_dependency_pack_state(&[DependencyPackEcosystem::Go]));
    let (_catalog2, current_read) = activate_receiver_models_for_test_with_read(analyzer);
    let current = current_read
        .snapshot()
        .unwrap()
        .semantic_model_overlay()
        .cloned()
        .expect("second overlay");
    assert!(!Arc::ptr_eq(&old_overlay, &current));
    let go = resolve_analyzer::<GoAnalyzer>(analyzer).unwrap();
    let member = go
        .declarations(&fixture.file(CALLER))
        .into_iter()
        .find(|unit| {
            unit.is_function()
                && unit.identifier() == "Run"
                && unit.owner_identifier() == Some("Worker")
        })
        .unwrap();
    let owner = go
        .declarations(&fixture.file(CALLER))
        .into_iter()
        .find(|unit| unit.identifier() == "Worker")
        .unwrap();

    let _outer =
        AnalyzerQueryScope::with_semantic_model_activation_read(analyzer, old_read.clone());
    let family = super::super::native_hierarchy::member_family(go, &member, None);
    assert_eq!(
        family.outcome,
        MemberFamilyOutcome::Proven,
        "{member:?} {family:?}"
    );
    let mut hierarchy = None;
    super::super::native_hierarchy::with_native_query(go, Some(&owner), &mut |query| {
        hierarchy = Some(query.direct_ancestors(&owner));
    });
    assert!(hierarchy.unwrap().open.is_empty());
    assert!(
        AnalyzerQueryScope::with_compatible_semantic_model_input(
            analyzer,
            SemanticModelInput::Activation(current_read.clone()),
        )
        .is_err(),
        "a newer owner Read cannot replace the retained outer Read"
    );
    drop(_outer);

    let _compatible =
        AnalyzerQueryScope::with_semantic_model_activation_read(analyzer, current_read.clone());
    let _pin =
        AnalyzerQueryScope::pin_selected_model_snapshot(analyzer).expect("compatible selection");
    assert!(Arc::ptr_eq(
        &super::super::selected_go_model_overlay(analyzer).unwrap(),
        &current
    ));
    let mut hierarchy = None;
    super::super::native_hierarchy::with_native_query(go, Some(&owner), &mut |query| {
        hierarchy = Some(query.direct_ancestors(&owner));
    });
    assert!(hierarchy.is_some());
}

#[test]
#[hardwon(
    "#16295: conflicting Go model selections escaped native operational-failure classification"
)]
fn go_model_scope_preserves_outer_selection_and_lazy_receiver() {
    use brokk_bifrost_analysis::analyzer::languages::ReceiverRequest;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    use brokk_bifrost_analysis::analyzer::usages::common::is_native_operation_failure;
    use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus;
    let source = "package consumer\nimport \"sync\"\ntype Pool struct { once sync.Once }\nfunc (p *Pool) use() { p.once.Do(func() {}) }\n";
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(CALLER, source)
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let prep = CancellationToken::new();
    let ready = analyzer.ensure_resolution_for_tool(&prep, &prep).unwrap();
    assert!(
        matches!(
            ready,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{ready:?}"
    );
    let (_catalog, old_read) = activate_receiver_models_for_test_with_read(analyzer);
    let old_overlay = old_read
        .snapshot()
        .unwrap()
        .semantic_model_overlay()
        .cloned()
        .expect("first overlay");
    {
        let _none = AnalyzerQueryScope::with_semantic_model_activation_read(
            analyzer,
            SemanticModelActivationRead::for_test(None, SemanticModelOverlayStatus::NoModels),
        );
        let ledger = Arc::new(brokk_bifrost_analysis::analyzer::read_ledger::ReadLedger::new());
        let _ledger_scope = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
        assert!(
            AnalyzerQueryScope::pin_selected_model_snapshot(analyzer)
                .unwrap()
                .is_none()
        );
        assert!(super::super::selected_go_model_snapshot(analyzer).is_none());
        // Pinning and selecting record no model read.
        assert!(
            ledger
                .keys()
                .iter()
                .all(|key| !matches!(key, brokk_bifrost_analysis::analyzer::ReadKey::Models(_)))
        );
        // Reading the overlay records that no model set is active.
        assert!(analyzer.semantic_model_overlay_read().published().is_none());
        assert_eq!(
            ledger
                .keys()
                .into_iter()
                .filter(|key| matches!(key, brokk_bifrost_analysis::analyzer::ReadKey::Models(_)))
                .collect::<Vec<_>>(),
            vec![brokk_bifrost_analysis::analyzer::ReadKey::Models(
                brokk_bifrost_analysis::analyzer::i_analyzer::current_model_set_digest(None)
            )]
        );
    }
    {
        let _same =
            AnalyzerQueryScope::with_semantic_model_activation_read(analyzer, old_read.clone());
        let _inner = AnalyzerQueryScope::pin_selected_model_snapshot(analyzer)
            .expect("same overlay may nest");
        assert!(Arc::ptr_eq(
            &super::super::selected_go_model_overlay(analyzer).unwrap(),
            &old_overlay
        ));
    }
    assert!(workspace.invalidate_dependency_pack_state(&[DependencyPackEcosystem::Go]));
    let (_catalog2, new_read) = activate_receiver_models_for_test_with_read(analyzer);
    let new_overlay = new_read
        .snapshot()
        .unwrap()
        .semantic_model_overlay()
        .cloned()
        .expect("second overlay");
    assert!(!Arc::ptr_eq(&old_overlay, &new_overlay));
    assert_eq!(
        old_overlay.active_model_set_hash(),
        new_overlay.active_model_set_hash()
    );
    {
        let _old =
            AnalyzerQueryScope::with_semantic_model_activation_read(analyzer, old_read.clone());
        assert!(
            AnalyzerQueryScope::pin_selected_model_snapshot(analyzer)
                .unwrap()
                .is_none()
        );
        assert!(Arc::ptr_eq(
            &super::super::selected_go_model_overlay(analyzer).unwrap(),
            &old_overlay,
        ));
        assert!(
            AnalyzerQueryScope::with_compatible_semantic_model_input(
                analyzer,
                SemanticModelInput::Activation(new_read.clone()),
            )
            .is_err(),
            "a newer owner Read must refuse the old selected request"
        );
    }
    let go = resolve_analyzer::<GoAnalyzer>(analyzer).unwrap();
    let cancellation = CancellationToken::new();
    let semantic_model_input;
    let request;
    {
        let _scope = AnalyzerQueryScope::pin_selected_model_snapshot(analyzer).unwrap();
        semantic_model_input = SemanticModelInput::capture(analyzer);
        let GoNativePointRequestOpen::Ready(opened) = GoNativePointRequest::open(
            go,
            super::super::selected_go_model_overlay(analyzer),
            &cancellation,
        )
        .unwrap() else {
            panic!("selected receiver request");
        };
        request = opened;
    }
    let mut lazy = GoScopedReceiverRequest {
        analyzer,
        semantic_model_input,
        request,
    };
    assert!(workspace.invalidate_dependency_pack_state(&[DependencyPackEcosystem::Go]));
    let file = fixture.file(CALLER);
    let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(source).unwrap();
    let site = site_for(source, "Do");
    let query = BoundedReceiverQuery {
        analyzer,
        file: &file,
        source,
        tree: Some(&tree),
        site: &site,
        budget: ReceiverAnalysisBudget::default(),
        cancellation: None,
    };
    let answer = complete(ReceiverRequest::resolve_definition(&mut lazy, query));
    assert_eq!(answer.resolved_reference_target(), Some("sync.Once.Do"));
    let _old = AnalyzerQueryScope::with_semantic_model_activation_read(analyzer, old_read.clone());
    let refused = complete(ReceiverRequest::resolve_definition(&mut lazy, query));
    assert_eq!(refused.status, DefinitionLookupStatus::Unavailable);
    let refused_type = ReceiverRequest::resolve_type(&mut lazy, query);
    let BoundedResolution::Complete {
        value: refused_type,
        ..
    } = refused_type
    else {
        panic!("{refused_type:?}");
    };
    assert_eq!(refused_type.status, TypeLookupStatus::Unavailable);
    assert_eq!(refused.diagnostics.len(), 1, "{refused:?}");
    assert_eq!(refused_type.diagnostics.len(), 1, "{refused_type:?}");
    for (kind, message) in [
        (
            &refused.diagnostics[0].kind,
            &refused.diagnostics[0].message,
        ),
        (
            &refused_type.diagnostics[0].kind,
            &refused_type.diagnostics[0].message,
        ),
    ] {
        assert_eq!(kind, "native_stale");
        assert!(is_native_operation_failure(kind), "{kind}: {message}");
        assert!(message.contains("conflicts with the outer"), "{message}");
    }
}

#[test]
fn go_native_point_resolution_with_request_owned_jvm_model_and_no_analyzer_succeeds() {
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        CatalogOptions, CompilerOptions, FamilyOpen, SemanticModelActivationEvidence,
        SemanticModelActivationRequest, SemanticModelOverlay, SemanticModelRuntimeLimits,
        SemanticPackCatalog, SessionPackSource, SessionPackSourceKind, SourceFormat,
        acquire_active_semantic_models, compile_source,
    };
    use brokk_bifrost_core::retention_budget::RetentionBudget;
    use brokk_bifrost_store::analyzer::store::model_catalog::RefusingRowReaderSource;

    const CALLER: &str = "pkg/consumer.go";
    let go_declarations = serde_json::json!({
        "schema_version": 8,
        "pack_id": "test.go-with-jvm-refusing-source",
        "version": "0.1.0",
        "producer": {"name": "bifrost-engine-test", "version": "0.1.0"},
        "language": "go",
        "ecosystem": "go-stdlib",
        "compatibility": {"toolchains": []},
        "provenance": {"source": "https://pkg.go.dev/path/filepath", "revision": "go1.22"},
        "license": "BSD-3-Clause",
        "completeness": "partial",
        "safety": {"generated_code_only": false, "review_required": false},
        "shards": [{
            "id": "test.go-with-jvm-refusing-source.shard",
            "activation": [{"configurations": ["test.go-with-jvm-refusing-source"]}],
            "payload": {
                "kind": "declaration_facts",
                "types": [{
                    "id": "test.filepath", "name": "path/filepath", "type_kind": "module",
                    "visibility": "public", "aliases": ["filepath"],
                    "locator": {"kind": "artifact", "path": "path/filepath/test.go", "symbol": "path/filepath"}
                }],
                "members": [{
                    "id": "test.filepath.base", "owner": "test.filepath", "name": "Base",
                    "member_kind": "function", "visibility": "public", "is_static": true,
                    "callable_family_complete": true,
                    "signature": {
                        "parameters": [{"name": "path", "type": {"kind": "named", "name": "string"}}],
                        "returns": {"kind": "named", "name": "string"}
                    },
                    "locator": {"kind": "artifact", "path": "path/filepath/test.go", "symbol": "path/filepath.Base"}
                }]
            }
        }]
    });
    let java_declarations = serde_json::json!({
        "schema_version": 8,
        "pack_id": "test.java.request-owned-companion",
        "version": "0.1.0",
        "producer": {"name": "bifrost-engine-test", "version": "0.1.0"},
        "language": "java",
        "ecosystem": "maven",
        "compatibility": {"toolchains": []},
        "provenance": {"source": "test", "revision": "1"},
        "license": "Apache-2.0",
        "completeness": "partial",
        "safety": {"generated_code_only": false, "review_required": false},
        "shards": [{
            "id": "test.java.request-owned-companion.shard",
            "activation": [{"configurations": ["test.java-request-owned-companion"]}],
            "payload": {
                "kind": "declaration_facts",
                "types": [{
                    "id": "test.java.box", "name": "example.Box", "type_kind": "class",
                    "visibility": "public",
                    "locator": {"kind": "artifact", "path": "example/Box.class", "symbol": "example.Box"}
                }]
            }
        }]
    });
    let go_pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&go_declarations).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let java_pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&java_declarations).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let source = r#"package consumer
import "path/filepath"
func f(p string) {
    base := filepath.Base(p)
    _ = base
}
"#;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(CALLER, source)
        .build();
    let mut config = AnalyzerConfig::default();
    config.go.dependency_discovery.mode = GoDependencyDiscoveryMode::Disabled;
    let workspace = fixture.workspace_analyzer(config);
    let cancellation = CancellationToken::default();
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    catalog
        .register_session_pack(
            &go_pack,
            &SessionPackSource {
                kind: SessionPackSourceKind::Embedded,
                source_id: "test:go-with-jvm-refusing-source".into(),
            },
        )
        .unwrap();
    catalog
        .register_session_pack(
            &java_pack,
            &SessionPackSource {
                kind: SessionPackSourceKind::Embedded,
                source_id: "test:java-request-owned-companion".into(),
            },
        )
        .unwrap();
    let activation = acquire_active_semantic_models(
        workspace.analyzer(),
        &catalog,
        None,
        &SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation:
                brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            approximate_standard_libraries: vec![],
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            evidence: vec![
                SemanticModelActivationEvidence {
            authored_block: None,
                    language: "go".into(),
                    ecosystem: "go-stdlib".into(),
                    configuration: Some("test.go-with-jvm-refusing-source".into()),
                    package: None,
                    module: None,
                    toolchain: None,
                    target: None,
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                },
                SemanticModelActivationEvidence {
            authored_block: None,
                    language: "java".into(),
                    ecosystem: "maven".into(),
                    configuration: Some("test.java-request-owned-companion".into()),
                    package: None,
                    module: None,
                    toolchain: None,
                    target: None,
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                },
            ],
            controls: vec![],
            limits: SemanticModelRuntimeLimits::default(),
        },
        &cancellation,
    );
    let brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelRuntimeOutcome::Ready {
        active,
        ..
    } = activation
    else {
        panic!("expected Ready activation, got {activation:?}");
    };
    let mut active_with_refusing_jvm = (*active).clone();
    assert!(
        active_with_refusing_jvm
            .shards()
            .iter()
            .any(|shard| shard.request_owned()),
        "activation must include a request-owned JVM shard"
    );
    active_with_refusing_jvm
        .install_request_source(Some(Arc::new(RefusingRowReaderSource {
            reason: FamilyOpen::jvm("several JVM selection configurations"),
        })))
        .unwrap();
    let analyzer = workspace.analyzer();
    let prep = CancellationToken::new();
    let ready = analyzer.ensure_resolution_for_tool(&prep, &prep).unwrap();
    assert!(
        matches!(
            ready,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{ready:?}"
    );
    let overlay = Arc::new(
        SemanticModelOverlay::build(
            analyzer,
            &Arc::new(active_with_refusing_jvm),
            &cancellation,
            u64::MAX,
            &RetentionBudget::for_test_capacity(64 * 1024 * 1024),
        )
        .unwrap(),
    );
    let file = fixture.file(CALLER);
    let GoNativePointRequestOpen::Ready(mut request) = GoNativePointRequest::open(
        resolve_analyzer::<GoAnalyzer>(analyzer).unwrap(),
        Some(overlay),
        &cancellation,
    )
    .unwrap() else {
        panic!("native Go request must open");
    };
    let mut observed = false;
    let site = site_for(source, "base");
    let outcome = request.resolve_type_with_evidence(
        BoundedReceiverQuery {
            analyzer,
            file: &file,
            source,
            tree: None,
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        },
        |native| {
            observed = true;
            assert!(
                !native.answer.projected_frontiers().is_empty(),
                "{:?}",
                native.answer
            );
            for frontier in native.answer.projected_frontiers() {
                assert_eq!(
                    frontier.completion(),
                    &ResolutionCompletion::Complete,
                    "modeled Go base must stay complete: {frontier:?}"
                );
                assert!(!frontier.possible_values().is_empty(), "{frontier:?}");
            }
        },
    );
    assert!(
        observed,
        "Go native point resolution must complete without panicking: {outcome:?}"
    );
}

#[test]
#[hardwon("#12579: receiver overlay store failures escaped query completion")]
fn receiver_overlay_store_failure_is_not_reusable() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::capture_read_execution_cause;
    use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;
    use brokk_bifrost_analysis::analyzer::usages::common::{QueryMemoOwner, capture_memo_reads};

    for declaration in ["var x p.Item", "func use(x p.Item)"] {
        let source = if declaration.starts_with("var") {
            "package consumer\nimport p \"example.test/native/provider\"\nfunc use() { var x p.Item; x.Method() }\n"
        } else {
            "package consumer\nimport p \"example.test/native/provider\"\nfunc use(x p.Item) { x.Method() }\n"
        };
        for is_type in [false, true] {
            let fixture = InlineTestProject::with_language(Language::Go)
                .file("go.mod", "module example.test/native\n\ngo 1.22\n")
                .file(
                    PROVIDER,
                    "package vocabulary; type Item struct{}; func (Item) Method() int { return 1 }",
                )
                .file(CALLER, source)
                .build();
            let analyzer = GoAnalyzer::new(fixture.project_dyn());
            crate::analyzer::go::prepare_go_for_test(&analyzer);
            let file = fixture.file(CALLER);
            let cancellation = CancellationToken::default();
            let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(source).unwrap();
            let site = site_for(source, "Method");
            let store = analyzer.inner.analyzer_store();
            let concrete =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
            let scope = AnalyzerQueryScope::new(&analyzer);
            let GoNativePointRequestOpen::Ready(mut request) = GoNativePointRequest::open_for_file(
                &analyzer,
                &file,
                analyzer.inner.semantic_model_overlay(),
                &cancellation,
            )
            .unwrap() else {
                panic!("native request must open")
            };
            let before = concrete.go_receiver_slot_read_attempts_for_test();
            concrete.fail_next_go_receiver_slot_read_for_test();
            let ((answer, admission), cause) = capture_read_execution_cause(&analyzer, || {
                capture_memo_reads(QueryMemoOwner::ReceiverQuery, &analyzer, || {
                    let query = BoundedReceiverQuery {
                        analyzer: &analyzer,
                        file: &file,
                        source,
                        tree: Some(&tree),
                        site: &site,
                        budget: ReceiverAnalysisBudget::default(),
                        cancellation: Some(&cancellation),
                    };
                    if is_type {
                        let result = request.resolve_type(query);
                        match &result {
                            BoundedResolution::Complete { value, .. } => {
                                assert_eq!(value.status, TypeLookupStatus::Unavailable);
                                assert!(value.types.is_empty());
                            }
                            BoundedResolution::Unavailable {
                                reason: "native_store_error",
                                ..
                            } => {}
                            _ => panic!("{result:?}"),
                        }
                        format!("{result:?}")
                    } else {
                        let result = request.resolve_definition_with_evidence(query);
                        match &result {
                            BoundedResolution::Complete { value, .. } => {
                                assert_eq!(
                                    value.outcome.status,
                                    DefinitionLookupStatus::Unavailable
                                );
                                assert!(value.outcome.definitions.is_empty());
                            }
                            BoundedResolution::Unavailable {
                                reason: "native_store_error",
                                ..
                            } => {}
                            _ => panic!("{result:?}"),
                        }
                        format!("{result:?}")
                    }
                })
            });
            assert_eq!(
                concrete.go_receiver_slot_read_attempts_for_test(),
                before + 1,
                "{declaration} {is_type}: {answer}"
            );
            assert!(answer.contains("native_store_error"), "{answer}");
            assert_eq!(cause, Some(DerivationExecutionCause::Provider), "{answer}");
            assert!(admission.admitted().is_none(), "{answer}");
            assert!(matches!(
                scope.read_completion(),
                Err(brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StoreFailure(_))
            ));
            drop(request);
            use brokk_bifrost_analysis::analyzer::usages::get_definition::{
                DefinitionLookupRequest, resolve_definition_batch_with_source,
            };
            let point = DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(site.focus_start_byte),
                end_byte: Some(site.focus_end_byte),
            };
            let repeated = resolve_definition_batch_with_source(
                &analyzer,
                vec![point.clone(), point],
                file.clone(),
                Arc::from(source),
            );
            assert!(
                repeated
                    .iter()
                    .all(|value| value.status == DefinitionLookupStatus::Unavailable
                        && value.definitions.is_empty()),
                "{repeated:?}"
            );
            assert_eq!(
                concrete.go_receiver_slot_read_attempts_for_test(),
                before + 1,
                "failed request retried the read"
            );
            drop(scope);
            let _fresh = AnalyzerQueryScope::new(&analyzer);
            let GoNativePointRequestOpen::Ready(mut recovered) =
                GoNativePointRequest::open_for_file(
                    &analyzer,
                    &file,
                    analyzer.inner.semantic_model_overlay(),
                    &cancellation,
                )
                .unwrap()
            else {
                panic!("fresh request must open")
            };
            let query = BoundedReceiverQuery {
                analyzer: &analyzer,
                file: &file,
                source,
                tree: Some(&tree),
                site: &site,
                budget: ReceiverAnalysisBudget::default(),
                cancellation: Some(&cancellation),
            };
            if is_type {
                let BoundedResolution::Complete { value, .. } = recovered.resolve_type(query)
                else {
                    panic!("fresh type must complete")
                };
                assert_eq!(value.status, TypeLookupStatus::Resolved, "{value:?}");
                assert!(!value.types.is_empty());
            } else {
                let BoundedResolution::Complete { value, .. } =
                    recovered.resolve_definition_with_evidence(query)
                else {
                    panic!("fresh definition must complete")
                };
                assert_eq!(
                    value.outcome.status,
                    DefinitionLookupStatus::Resolved,
                    "{:?}",
                    value.outcome
                );
                assert!(!value.outcome.definitions.is_empty());
            }
            assert!(concrete.go_receiver_slot_read_attempts_for_test() > before + 1);
        }
    }
}

#[test]
#[hardwon("#17749: nested elided literal owner walks ignored receiver budgets")]
fn nested_elided_owner_walk_obeys_budget_and_cancellation() {
    use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;
    let source =
        "package p\nvar x = [][]Config{{{ClientAuth: 1}}}\nvar y = Named{{{ClientAuth: 2}}}";
    let tree = brokk_bifrost_go::parse::parse_go(source).unwrap();
    for text in ["ClientAuth: 1", "ClientAuth: 2"] {
        let start = source.find(text).unwrap();
        let key = tree
            .root_node()
            .descendant_for_byte_range(start, start + "ClientAuth".len())
            .unwrap();
        let tiny = ReceiverAnalysisBudget {
            max_hierarchy_order_work: 1,
            ..Default::default()
        };
        assert!(matches!(
            bounded_keyed_owner_type(key, tiny, None),
            BoundedResolution::Exceeded { .. }
        ));
        let cancelled = CancellationToken::default();
        cancelled.cancel();
        assert!(matches!(
            bounded_keyed_owner_type(key, ReceiverAnalysisBudget::default(), Some(&cancelled)),
            BoundedResolution::Cancelled { .. }
        ));
        let answer = bounded_keyed_owner_type(key, ReceiverAnalysisBudget::default(), None);
        match answer {
            BoundedResolution::Complete { value, work } => {
                assert_eq!(value.is_some(), text.ends_with('1'));
                assert!(work.hierarchy_order_steps > 1);
            }
            _ => panic!("expected completed structured walk"),
        }
    }
}

#[test]
#[hardwon("#21396: transitive test-world imports must follow the selected package instance")]
fn go_test_world_follows_transitive_recompiled_imports() {
    if !go_toolchain_available() {
        eprintln!("Go test-world discovery needs the Go toolchain");
        return;
    }
    let caller = "package dep_test\nimport (\"example.test/world/p\"; \"example.test/world/dep\")\ntype Witness struct { dep.T }\nfunc (Witness) Run() {}\nfunc probe() { p.Make().Seal() }\n";
    let q_caller =
        "package q_test\nimport \"example.test/world/p\"\nfunc probe() { _ = p.Make() }\n";
    let provider = "package p\nimport \"example.test/world/dep\"\ntype I interface { Seal(); Run() }\nfunc Make() dep.T { return dep.T{} }\n";
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/world\n\ngo 1.22\n")
        .file("dep/dep.go", "package dep\ntype T struct{}\n")
        .file("dep/extra_test.go", "package dep\nfunc (T) Seal() {}\n")
        .file(
            "dep/extra_windows_test.go",
            "package dep\nfunc (T) Seal() {}\n",
        )
        .file("p/p.go", provider)
        .file("dep/external_test.go", caller)
        .file("q/q.go", "package q\n")
        .file("q/q_test.go", q_caller)
        .build();
    let mut config = AnalyzerConfig::default();
    config.go.dependency_discovery.goos = Some("linux".into());
    config.go.dependency_discovery.goarch = Some("amd64".into());
    let analyzer = GoAnalyzer::new_with_config(fixture.project_dyn(), config);
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let context_id = crate::analyzer::go::activate_go_tool_context_for_test(&fixture, &analyzer);
    let make = resolve_last(&analyzer, &fixture, "dep/external_test.go", caller, "Make");
    assert_eq!(make.status, DefinitionLookupStatus::Resolved, "{make:?}");
    assert_eq!(make.definitions.len(), 1, "{make:?}");
    let production = resolve_last(&analyzer, &fixture, "p/p.go", provider, "T");
    assert_eq!(
        production.status,
        DefinitionLookupStatus::Resolved,
        "{production:?}"
    );
    for _ in 0..2 {
        let q = resolve_last(&analyzer, &fixture, "q/q_test.go", q_caller, "Make");
        assert_eq!(q.status, DefinitionLookupStatus::Resolved, "{q:?}");
        assert_eq!(q.definitions, make.definitions, "{q:?}");
        let answer = resolve_last(&analyzer, &fixture, "dep/external_test.go", caller, "Seal");
        assert_eq!(
            answer.status,
            DefinitionLookupStatus::Resolved,
            "{answer:?}"
        );
        assert_eq!(answer.definitions.len(), 1, "{answer:?}");
        assert_eq!(
            answer.definitions[0].fq_name().to_string(),
            "example.test/world/dep.T.Seal",
            "{answer:?}"
        );
        let again = resolve_last(&analyzer, &fixture, "p/p.go", provider, "T");
        assert_eq!(again.status, production.status, "{again:?}");
        assert_eq!(again.definitions, production.definitions, "{again:?}");
    }
    use brokk_bifrost_analysis::analyzer::resolution::fact_resolution::go_methods::GoMethodSatisfaction;
    assert_eq!(
        go_selected_type_proof(&analyzer, context_id, "Witness", "I"),
        Some(GoMethodSatisfaction::Satisfies)
    );
    let store = analyzer.inner.analyzer_store();
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
    store.conn.execute(move |conn| {
        let changed = conn.execute("UPDATE go_package_imports SET complete=0, target_package_id=NULL WHERE context_id=?1 AND source_spelling='example.test/world/dep' AND importer_package_id IN (SELECT package_id FROM go_package_instances WHERE context_id=?1 AND for_test='example.test/world/dep' AND package_name='p')", [context_id]).unwrap();
        assert_eq!(changed, 1, "the selected transitive test-world edge must exist");
    });
    assert_eq!(
        go_selected_type_proof(&analyzer, context_id, "Witness", "I"),
        Some(GoMethodSatisfaction::Satisfies),
        "the missing provider import is unrelated to this method proof"
    );
    {
        use brokk_bifrost_analysis::analyzer::resolution::go_external_authority::GoDeclaringPackage;
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
            SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
        };
        use brokk_bifrost_analysis::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome;
        use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage;
        let cancel = CancellationToken::new();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let SelectedResolutionOverlayInputsOutcome::Ready {
            masks,
            content_mounts,
        } = analyzer
            .inner
            .selected_resolution_overlay_inputs(&snapshots, &cancel)
            .unwrap()
        else {
            panic!("selected overlays")
        };
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let services =
            brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(
                &analyzer,
            );
        let input = SelectedResolutionOperationInput::new(
            analyzer.inner.project(),
            analyzer.inner.workspace_id(),
            &snapshots,
            &languages,
            &masks,
        )
        .with_content_mounts(content_mounts)
        .with_analyzer(&services);
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
            .open_selected_resolution_operation(input, &cancel)
            .unwrap()
        else {
            panic!("selected operation")
        };
        operation.initialize_go_base_profile(&analyzer.context_profile_for_test().unwrap());
        let world = operation
            .go_package_stage_unit_for_path(context_id, "dep/extra_test.go", &cancel)
            .unwrap()
            .unwrap()
            .world
            .unwrap();
        assert_eq!(
            operation
                .go_world_declaration_for_test(context_id, world, "q/q.go", &cancel)
                .unwrap(),
            Some((GoDeclaringPackage::UnattestedTestWorld, false)),
            "missing edge cannot prove absence"
        );
    }
    let open = resolve_last(&analyzer, &fixture, "dep/external_test.go", caller, "Seal");
    assert!(
        matches!(
            open.status,
            DefinitionLookupStatus::Incomplete | DefinitionLookupStatus::Unavailable
        ),
        "missing selected import edge must stay open: {open:?}"
    );
    store.conn.execute(move |conn| {
        let changed = conn.execute("UPDATE go_package_imports SET complete=0, target_package_id=NULL WHERE context_id=?1 AND source_spelling='example.test/world/dep' AND importer_package_id IN (SELECT package_id FROM go_package_instances WHERE context_id=?1 AND for_test='example.test/world/dep' AND package_name='dep_test')", [context_id]).unwrap();
        assert_eq!(changed, 1, "the receiver import edge must exist");
        // Raw fixture mutations must rotate the immutable prepared-context cache key.
        assert_eq!(conn.execute("UPDATE go_context_publications SET publication_digest=zeroblob(32) WHERE context_id=?1", [context_id]).unwrap(), 1);
    });
    let proof = go_selected_type_proof(&analyzer, context_id, "Witness", "I");
    assert!(
        matches!(proof, Some(GoMethodSatisfaction::Inconclusive(_)) | None),
        "the receiver's missing import must stay open: {proof:?}"
    );
}

#[test]
#[hardwon("#21396: foreign private members do not shadow the declaring package's promoted methods")]
fn go_test_world_foreign_private_shadow_and_field_collision() {
    if !go_toolchain_available() {
        return;
    }
    for private_member in ["func (T) seal() {}", ""] {
        let fields = if private_member.is_empty() {
            "p.B; seal int"
        } else {
            "p.B"
        };
        let source = format!(
            "package p_test\nimport p \"example.test/private/p\"\ntype T struct {{ {fields} }}\n{private_member}\nfunc (T) Run() {{}}\ntype OnlyOwn struct {{}}\nfunc (OnlyOwn) seal() {{}}\nfunc (OnlyOwn) Run() {{}}\nvar _ p.I = T{{}}\n"
        );
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/private\n\ngo 1.22\n")
            .file("p/p.go", "package p\ntype I interface { seal(); Run() }\ntype B struct{}\nfunc (B) seal() {}\n")
            .file("p/p_test.go", &source)
            .build();
        let analyzer = GoAnalyzer::new(fixture.project_dyn());
        crate::analyzer::go::prepare_go_for_test(&analyzer);
        let context_id =
            crate::analyzer::go::activate_go_tool_context_for_test(&fixture, &analyzer);
        use brokk_bifrost_analysis::analyzer::resolution::ResolutionTypeRef;
        use brokk_bifrost_analysis::analyzer::resolution::fact_resolution::go_methods::GoMethodSatisfaction;
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::GoHierarchyDefinitionMatch;
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
            SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
        };
        use brokk_bifrost_analysis::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome;
        use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage;
        use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
        let token = CancellationToken::new();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let SelectedResolutionOverlayInputsOutcome::Ready {
            masks,
            content_mounts,
        } = analyzer
            .inner
            .selected_resolution_overlay_inputs(&snapshots, &token)
            .unwrap()
        else {
            panic!("selected Go overlay inputs")
        };
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let services =
            brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(
                &analyzer,
            );
        let input = SelectedResolutionOperationInput::new(
            analyzer.inner.project(),
            analyzer.inner.workspace_id(),
            &snapshots,
            &languages,
            &masks,
        )
        .with_content_mounts(content_mounts)
        .with_analyzer(&services);
        let store = analyzer.inner.analyzer_store();
        let store =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
            .open_selected_resolution_operation(input, &token)
            .unwrap()
        else {
            panic!("selected Go operation")
        };
        operation.initialize_go_base_profile(&analyzer.context_profile_for_test().unwrap());
        let types = analyzer.get_all_declarations();
        let unit = |name: &str| {
            types
                .iter()
                .find(|unit| unit.is_class() && unit.identifier() == name)
                .unwrap()
        };
        let semantic = |name: &str| match operation
            .go_hierarchy_definition_match(unit(name), &token, &ResolutionSession::unbounded())
            .unwrap()
        {
            GoHierarchyDefinitionMatch::Found(id) => id,
            other => panic!("missing selected type {name}: {other:?}"),
        };
        let result = operation
            .go_selected_type_satisfaction_for_test(
                context_id,
                "xtest",
                ResolutionTypeRef::new(semantic("OnlyOwn"), 0),
                semantic("I"),
                &token,
                &ResolutionSession::unbounded(),
            )
            .unwrap();
        assert_eq!(
            result,
            Some(GoMethodSatisfaction::DoesNotSatisfy),
            "{result:?}"
        );
        let result = operation
            .go_selected_type_satisfaction_for_test(
                context_id,
                "xtest",
                ResolutionTypeRef::new(semantic("T"), 0),
                semantic("I"),
                &token,
                &ResolutionSession::unbounded(),
            )
            .unwrap();
        assert_eq!(result, Some(GoMethodSatisfaction::Satisfies), "{result:?}");
        for (owner, expected) in [("T", true), ("OnlyOwn", false)] {
            let target = analyzer
                .get_all_declarations()
                .into_iter()
                .find(|unit| {
                    unit.is_function()
                        && unit.identifier() == "Run"
                        && unit.owner_identifier() == Some(owner)
                })
                .expect("test receiver method");
            let family =
                crate::analyzer::go::native_hierarchy::member_family(&analyzer, &target, None);
            let found = family.edges.iter().any(|edge| {
                edge.target.identifier() == "Run" && edge.target.owner_identifier() == Some("I")
            });
            assert_eq!(
                found,
                expected,
                "owner={owner}, field_collision={}, family={family:?}",
                private_member.is_empty()
            );
        }
    }
}

fn go_selected_type_proof(
    analyzer: &GoAnalyzer,
    context_id: i64,
    receiver: &str,
    interface: &str,
) -> Option<
    brokk_bifrost_analysis::analyzer::resolution::fact_resolution::go_methods::GoMethodSatisfaction,
> {
    go_selected_type_proof_with_role(analyzer, context_id, receiver, interface, "xtest")
}

fn go_selected_type_proof_with_role(
    analyzer: &GoAnalyzer,
    context_id: i64,
    receiver: &str,
    interface: &str,
    source_role: &str,
) -> Option<
    brokk_bifrost_analysis::analyzer::resolution::fact_resolution::go_methods::GoMethodSatisfaction,
> {
    use brokk_bifrost_analysis::analyzer::resolution::ResolutionTypeRef;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::GoHierarchyDefinitionMatch;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome;
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage;
    use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
    let token = CancellationToken::new();
    let snapshots = analyzer.inner.selected_workspace_snapshots();
    let SelectedResolutionOverlayInputsOutcome::Ready {
        masks,
        content_mounts,
    } = analyzer
        .inner
        .selected_resolution_overlay_inputs(&snapshots, &token)
        .unwrap()
    else {
        panic!("selected Go overlay inputs")
    };
    let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
    let services =
        brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(analyzer);
    let input = SelectedResolutionOperationInput::new(
        analyzer.inner.project(),
        analyzer.inner.workspace_id(),
        &snapshots,
        &languages,
        &masks,
    )
    .with_content_mounts(content_mounts)
    .with_analyzer(&services);
    let store = analyzer.inner.analyzer_store();
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
    let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
        .open_selected_resolution_operation(input, &token)
        .unwrap()
    else {
        panic!("selected Go operation")
    };
    operation.initialize_go_base_profile(&analyzer.context_profile_for_test().unwrap());
    let types = analyzer.get_all_declarations();
    let unit = |name: &str| {
        types
            .iter()
            .find(|unit| unit.is_class() && unit.identifier() == name)
            .unwrap()
    };
    let semantic = |name: &str| match operation
        .go_hierarchy_definition_match(unit(name), &token, &ResolutionSession::unbounded())
        .unwrap()
    {
        GoHierarchyDefinitionMatch::Found(id) => id,
        other => panic!("missing selected type {name}: {other:?}"),
    };
    operation
        .go_selected_type_satisfaction_for_test(
            context_id,
            source_role,
            ResolutionTypeRef::new(semantic(receiver), 0),
            semantic(interface),
            &token,
            &ResolutionSession::unbounded(),
        )
        .unwrap()
}

#[test]
#[hardwon("#21396: source inventory does not attest a test world for interface satisfaction")]
#[expect(
    clippy::disallowed_methods,
    reason = "inspect the fixture's published Go context"
)]
fn go_source_inventory_test_world_satisfaction_remains_open() {
    use brokk_bifrost_analysis::analyzer::resolution::fact_resolution::go_methods::GoMethodSatisfaction;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/inventory\n\ngo 1.22\n")
        .file("p/p.go", "package p\ntype I interface { Run() }\n")
        .file(
            "p/p_test.go",
            "package p_test\ntype T struct{}\nfunc (T) Run() {}\n",
        )
        .build();
    let mut config = AnalyzerConfig::default();
    config.go.dependency_discovery.mode = GoDependencyDiscoveryMode::Disabled;
    let analyzer = GoAnalyzer::new_with_config(fixture.project_dyn(), config);
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let store = analyzer.inner.analyzer_store();
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
    let conn = store.read_conn().unwrap();
    let context_id: i64 = conn.query_row("SELECT DISTINCT context_id FROM go_package_instances WHERE provider_provenance='source_inventory' AND provider_kind='workspace'", [], |row| row.get(0)).expect("source-inventory publication");
    drop(conn);
    let proof = go_selected_type_proof(&analyzer, context_id, "T", "I");
    assert!(
        matches!(proof, Some(GoMethodSatisfaction::Inconclusive(_)) | None),
        "inventory alone cannot attest the test world: {proof:?}"
    );
}

#[test]
#[hardwon("#21396: an unrelated incomplete package must not invalidate production method proofs")]
fn go_production_world_ignores_unrelated_incomplete_package() {
    if !go_toolchain_available() {
        return;
    }
    use brokk_bifrost_analysis::analyzer::resolution::fact_resolution::go_methods::GoMethodSatisfaction;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/locality\n\ngo 1.22\n")
        .file("a/a.go", "package a\ntype I interface { seal(); Run() }\ntype T struct{}\nfunc (T) seal() {}\nfunc (T) Run() {}\ntype U struct{}\nfunc (U) Run() {}\n")
        .file("z/z.go", "package z\ntype Other struct{}\n")
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let context_id = crate::analyzer::go::activate_go_tool_context_for_test(&fixture, &analyzer);
    let store = analyzer.inner.analyzer_store();
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
    store.conn.execute(move |conn| {
        let changed = conn.execute("UPDATE go_package_instances SET complete=0 WHERE context_id=?1 AND tool_import_path='example.test/locality/z' AND for_test=''", [context_id]).unwrap();
        assert_eq!(changed, 1);
    });
    assert_eq!(
        go_selected_type_proof_with_role(&analyzer, context_id, "T", "I", "go"),
        Some(GoMethodSatisfaction::Satisfies)
    );
    assert_eq!(
        go_selected_type_proof_with_role(&analyzer, context_id, "U", "I", "go"),
        Some(GoMethodSatisfaction::DoesNotSatisfy)
    );
}

#[test]
#[hardwon(
    "#21396: production point preparation reuses its post-guard blueprint without traversing other packages"
)]
fn go_production_blueprint_reuse_avoids_world_traversal() {
    if !go_toolchain_available() {
        return;
    }
    use brokk_bifrost_analysis::analyzer::resolution::go_external_authority::{
        GoBuildWorld, GoDeclaringPackage,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::GoHierarchyDefinitionMatch;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome;
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage;
    use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/reuse\n\ngo 1.22\n")
        .file("a/a.go", "package a\nfunc Caller() { Provider() }\n")
        .file("a/peer.go", "package a\nfunc Provider() {}\n")
        .file("z/z.go", "package z\ntype Broken struct{}\n")
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let context_id = crate::analyzer::go::activate_go_tool_context_for_test(&fixture, &analyzer);
    let caller = analyzer
        .get_all_declarations()
        .into_iter()
        .find(|unit| unit.is_function() && unit.identifier() == "Caller")
        .expect("real Caller definition");
    let store = analyzer.inner.analyzer_store();
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
    store.conn.execute(move |conn| {
        assert_eq!(conn.execute("UPDATE go_package_instances SET complete=0 WHERE context_id=?1 AND tool_import_path='example.test/reuse/z' AND for_test=''", [context_id]).unwrap(), 1);
    });
    let cancellation = CancellationToken::new();
    let snapshots = analyzer.inner.selected_workspace_snapshots();
    let SelectedResolutionOverlayInputsOutcome::Ready {
        masks,
        content_mounts,
    } = analyzer
        .inner
        .selected_resolution_overlay_inputs(&snapshots, &cancellation)
        .unwrap()
    else {
        panic!("selected overlay");
    };
    let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
    let services =
        brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(&analyzer);
    let input = SelectedResolutionOperationInput::new(
        analyzer.inner.project(),
        analyzer.inner.workspace_id(),
        &snapshots,
        &languages,
        &masks,
    )
    .with_content_mounts(content_mounts.clone())
    .with_analyzer(&services);
    let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
        .open_selected_resolution_operation(input, &cancellation)
        .unwrap()
    else {
        panic!("selected operation");
    };
    operation.initialize_go_base_profile(&analyzer.context_profile_for_test().unwrap());
    operation.reset_go_world_traversal_reads_for_test();
    let first = operation
        .go_prepare_provider_for_test(context_id, "a/a.go", "a/peer.go", &cancellation)
        .unwrap()
        .expect("production blueprint");
    let state = operation
        .go_blueprint_state_for_test(context_id, "a/peer.go")
        .unwrap();
    assert_eq!(state.0, Some(first));
    let second = operation
        .go_prepare_provider_for_test(context_id, "a/a.go", "a/peer.go", &cancellation)
        .unwrap()
        .expect("warm production blueprint");
    assert_eq!(first, second);
    assert_eq!(
        state,
        operation
            .go_blueprint_state_for_test(context_id, "a/peer.go")
            .unwrap()
    );
    assert_eq!(operation.go_world_traversal_reads_for_test(), [0, 0, 0]);
    let (GoDeclaringPackage::Selected(package_id), _) = operation
        .go_world_declaration_for_test(
            context_id,
            GoBuildWorld::Production,
            "a/a.go",
            &cancellation,
        )
        .unwrap()
        .unwrap()
    else {
        panic!("the ordinary caller has a selected package")
    };
    let GoHierarchyDefinitionMatch::Found(caller_id) = operation
        .go_hierarchy_definition_match(&caller, &cancellation, &ResolutionSession::unbounded())
        .unwrap()
    else {
        panic!("selected Caller")
    };
    let (production, default) = operation
        .go_production_and_default_declaration_for_test(
            context_id,
            package_id,
            "a/a.go",
            caller_id,
            &cancellation,
        )
        .unwrap()
        .unwrap();
    assert!(
        matches!(production, GoDeclaringPackage::Selected(_)),
        "production={production:?}, default={default:?}"
    );
    assert_eq!(production, default);
    drop(operation);

    for conflict in [false, true] {
        store.conn.execute(move |conn| {
            if conflict {
                assert_eq!(conn.execute("UPDATE go_package_instances SET complete=1 WHERE context_id=?1 AND tool_import_path IN ('example.test/reuse/a','example.test/reuse/z') AND for_test=''", [context_id]).unwrap(), 2);
                assert_eq!(conn.execute("INSERT INTO go_package_files(package_id,source_role,rel_path) SELECT package_id,'go','a/a.go' FROM go_package_instances WHERE context_id=?1 AND tool_import_path='example.test/reuse/z' AND for_test=''", [context_id]).unwrap(), 1);
            } else {
                assert_eq!(conn.execute("UPDATE go_package_instances SET complete=0 WHERE context_id=?1 AND tool_import_path='example.test/reuse/a' AND for_test=''", [context_id]).unwrap(), 1);
            }
        });
        let input = SelectedResolutionOperationInput::new(
            analyzer.inner.project(),
            analyzer.inner.workspace_id(),
            &snapshots,
            &languages,
            &masks,
        )
        .with_content_mounts(content_mounts.clone())
        .with_analyzer(&services);
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("selected operation")
        };
        operation.initialize_go_base_profile(&analyzer.context_profile_for_test().unwrap());
        let GoHierarchyDefinitionMatch::Found(caller_id) = operation
            .go_hierarchy_definition_match(&caller, &cancellation, &ResolutionSession::unbounded())
            .unwrap()
        else {
            panic!("selected Caller")
        };
        assert_eq!(
            operation
                .go_production_and_default_declaration_for_test(
                    context_id,
                    package_id,
                    "a/a.go",
                    caller_id,
                    &cancellation
                )
                .unwrap(),
            Some((
                GoDeclaringPackage::Indeterminate,
                GoDeclaringPackage::Indeterminate
            )),
            "Production and no-world classification must agree for conflict={conflict}"
        );
    }
}

#[test]
#[hardwon("#21396: source-inventory test files stage without an invented build world")]
#[expect(
    clippy::disallowed_methods,
    reason = "inspect the fixture's published Go context"
)]
fn go_source_inventory_test_files_stage_without_world() {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome;
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/inventory-stage\n\ngo 1.22\n")
        .file("p/p.go", "package p\nfunc Base() {}\n")
        .file(
            "p/internal_test.go",
            "package p\nfunc internal() { Base() }\n",
        )
        .file(
            "p/external_test.go",
            "package p_test\nimport p \"example.test/inventory-stage/p\"\nfunc external() { p.Base() }\n",
        )
        .build();
    let mut config = AnalyzerConfig::default();
    config.go.dependency_discovery.mode = GoDependencyDiscoveryMode::Disabled;
    let analyzer = GoAnalyzer::new_with_config(fixture.project_dyn(), config);
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let internal = resolve_last(
        &analyzer,
        &fixture,
        "p/internal_test.go",
        "package p\nfunc internal() { Base() }\n",
        "Base",
    );
    assert_eq!(
        internal.status,
        DefinitionLookupStatus::Resolved,
        "{internal:?}"
    );
    let external = resolve_last(
        &analyzer,
        &fixture,
        "p/external_test.go",
        "package p_test\nimport p \"example.test/inventory-stage/p\"\nfunc external() { p.Base() }\n",
        "Base",
    );
    assert_eq!(
        external.status,
        DefinitionLookupStatus::Incomplete,
        "{external:?}"
    );
    assert_eq!(external.definitions.len(), 1, "{external:?}");
    assert_eq!(external.definitions[0].short_name(), "Base");
    let store = analyzer.inner.analyzer_store();
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
    let conn = store.read_conn().unwrap();
    let context_id: i64 = conn.query_row("SELECT DISTINCT context_id FROM go_package_instances WHERE provider_provenance='source_inventory' AND provider_kind='workspace'", [], |row| row.get(0)).unwrap();
    drop(conn);
    let cancellation = CancellationToken::new();
    let snapshots = analyzer.inner.selected_workspace_snapshots();
    let SelectedResolutionOverlayInputsOutcome::Ready {
        masks,
        content_mounts,
    } = analyzer
        .inner
        .selected_resolution_overlay_inputs(&snapshots, &cancellation)
        .unwrap()
    else {
        panic!("selected overlay");
    };
    let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
    let services =
        brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(&analyzer);
    let input = SelectedResolutionOperationInput::new(
        analyzer.inner.project(),
        analyzer.inner.workspace_id(),
        &snapshots,
        &languages,
        &masks,
    )
    .with_content_mounts(content_mounts)
    .with_analyzer(&services);
    let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
        .open_selected_resolution_operation(input, &cancellation)
        .unwrap()
    else {
        panic!("selected operation");
    };
    operation.initialize_go_base_profile(&analyzer.context_profile_for_test().unwrap());
    let before = operation
        .go_prepare_provider_for_test(context_id, "p/p.go", "p/p.go", &cancellation)
        .unwrap()
        .expect("production blueprint");
    operation.reset_go_import_batch_reads_for_test();
    assert!(
        operation
            .go_prefetch_import_inputs_for_test(
                context_id,
                &[
                    ("p/internal_test.go", "test"),
                    ("p/external_test.go", "xtest")
                ],
                &cancellation,
            )
            .unwrap()
    );
    assert_eq!(operation.go_import_batch_reads_for_test(), (1, 0));
    for (path, role) in [
        ("p/internal_test.go", "test"),
        ("p/external_test.go", "xtest"),
    ] {
        let unit = operation
            .go_package_stage_unit_for_path(context_id, path, &cancellation)
            .unwrap()
            .expect("inventory test stage");
        assert_eq!(unit.source_role, role);
        assert_eq!(unit.world, None);
        assert!(matches!(operation.go_file_import_context_with_role(context_id, path, role, &cancellation).unwrap(), brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoPreparedImportContextOutcome::Ready(_)));
    }
    assert_eq!(
        operation.go_import_batch_reads_for_test(),
        (1, 0),
        "partial test callers must use the prefetched inputs"
    );
    let after = operation
        .go_prepare_provider_for_test(context_id, "p/p.go", "p/p.go", &cancellation)
        .unwrap()
        .expect("warm production blueprint");
    assert_eq!(
        before, after,
        "partial inventory must not invalidate Production"
    );
}

#[test]
#[hardwon("#21396: ninth test world reuses its bounded world selection")]
fn go_ninth_test_world_is_reused() {
    if !go_toolchain_available() {
        return;
    }
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome;
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage;
    let mut builder = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/lru\n\ngo 1.22\n");
    for index in 0..9 {
        builder = builder
            .file(
                format!("p{index}/p.go"),
                format!("package p{index}\ntype T struct{{}}\n"),
            )
            .file(
                format!("p{index}/p_test.go"),
                format!("package p{index}\nfunc (T) TestMethod() {{}}\n"),
            );
    }
    let fixture = builder
        .file(
            "p8/other_test.go",
            "package p8\nfunc (T) OtherMethod() {}\n",
        )
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let context_id = crate::analyzer::go::activate_go_tool_context_for_test(&fixture, &analyzer);
    let cancellation = CancellationToken::new();
    let snapshots = analyzer.inner.selected_workspace_snapshots();
    let SelectedResolutionOverlayInputsOutcome::Ready {
        masks,
        content_mounts,
    } = analyzer
        .inner
        .selected_resolution_overlay_inputs(&snapshots, &cancellation)
        .unwrap()
    else {
        panic!("selected overlay");
    };
    let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
    let services =
        brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(&analyzer);
    let input = SelectedResolutionOperationInput::new(
        analyzer.inner.project(),
        analyzer.inner.workspace_id(),
        &snapshots,
        &languages,
        &masks,
    )
    .with_content_mounts(content_mounts.clone())
    .with_analyzer(&services);
    let store = analyzer.inner.analyzer_store();
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
    let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
        .open_selected_resolution_operation(input, &cancellation)
        .unwrap()
    else {
        panic!("selected operation");
    };
    operation.initialize_go_base_profile(&analyzer.context_profile_for_test().unwrap());
    for index in 0..8 {
        let path = format!("p{index}/p_test.go");
        assert!(
            operation
                .go_package_stage_unit_for_path(context_id, &path, &cancellation)
                .unwrap()
                .expect("test stage")
                .world
                .is_some()
        );
    }
    operation.reset_go_world_traversal_reads_for_test();
    for path in ["p8/p_test.go", "p8/other_test.go"] {
        assert!(
            operation
                .go_package_stage_unit_for_path(context_id, path, &cancellation)
                .unwrap()
                .expect("ninth test stage")
                .world
                .is_some()
        );
    }
    let counts = operation.go_world_traversal_reads_for_test();
    assert_eq!(
        counts[0], 1,
        "the ninth world must be built once: {counts:?}"
    );
    assert!(
        counts[1] > 0 && counts[2] > 0,
        "the test must traverse a real world: {counts:?}"
    );
    let world = operation
        .go_package_stage_unit_for_path(context_id, "p8/p_test.go", &cancellation)
        .unwrap()
        .unwrap()
        .world
        .unwrap();
    operation
        .go_exclude_scope_mount_for_test("p8/p.go")
        .unwrap();
    operation.reset_go_world_traversal_reads_for_test();
    for path in ["p8/p_test.go", "p8/other_test.go"] {
        let (declaring, complete) = operation
            .go_world_declaration_for_test(context_id, world, path, &cancellation)
            .unwrap()
            .expect("test world remains available");
        assert!(complete, "an omitted sibling is not an unplaced overlay");
        assert!(matches!(
            declaring,
            brokk_bifrost_analysis::analyzer::resolution::go_external_authority::GoDeclaringPackage::Selected(_)
        ));
    }
    assert_eq!(
        operation
            .go_world_package_sources_for_test(context_id, world, "p8/p_test.go", &cancellation)
            .unwrap(),
        Some(false),
        "an omitted scoped sibling withholds the all-members proof"
    );
    assert_eq!(
        operation.go_world_traversal_reads_for_test()[0],
        1,
        "the changed scope must rebuild and then reuse the ninth world"
    );
    drop(operation);
    store.conn.execute(move |conn| {
        let changed = conn.execute("UPDATE go_package_instances SET for_test='example.test/lru/missing' WHERE context_id=?1 AND for_test='example.test/lru/p8' AND package_name='p8'", [context_id]).unwrap();
        assert_eq!(changed, 1, "the test replacement must exist");
    });
    let input = SelectedResolutionOperationInput::new(
        analyzer.inner.project(),
        analyzer.inner.workspace_id(),
        &snapshots,
        &languages,
        &masks,
    )
    .with_content_mounts(content_mounts)
    .with_analyzer(&services);
    let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
        .open_selected_resolution_operation(input, &cancellation)
        .unwrap()
    else {
        panic!("reopened operation");
    };
    operation.initialize_go_base_profile(&analyzer.context_profile_for_test().unwrap());
    assert!(
        operation
            .go_package_stage_unit_for_path(context_id, "p8/p_test.go", &cancellation)
            .unwrap()
            .is_none(),
        "a broken ForTest anchor must not become an inventory test"
    );
}

#[test]
#[hardwon("#21396: unplaced Go overlays must open the selected test world")]
#[expect(
    clippy::disallowed_methods,
    reason = "inspect the published Go candidate"
)]
fn go_test_world_tracks_scoped_overlay_placement() {
    if !go_toolchain_available() {
        return;
    }
    use brokk_bifrost_analysis::analyzer::resolution::go_external_authority::GoDeclaringPackage;
    use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::GoHierarchyDefinitionMatch;
    use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::resolution_operation_tests_go_support::operation_fixture_support::{content_mount_request, parsed_operation_source_state};
    use brokk_bifrost_analysis::analyzer::store::resolution_publication::{ResolutionContentPublicationOutcome, SelectedResolutionOverlayInputsOutcome};
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::{SelectedResolutionLanguage, SelectedResolutionOverlayMask};
    use brokk_bifrost_analysis::analyzer::store::{AnalyzerStoreEngineExt, ConcreteAnalyzerStore};
    use brokk_bifrost_core::gitblob::BlobKey;
    use git2::{ObjectType, Oid};
    let baseline = "package p\ntype Candidate struct{}\nfunc (Candidate) Run() {}\n";
    let changed = "package p\nimport \"fmt\"\ntype Candidate struct{}\nfunc (Candidate) Run() { fmt.Println() }\n";
    let sibling = "package p\nfunc Added() {}\n";
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/overlay-world\n\ngo 1.22\n")
        .file("p/p.go", "package p\ntype T struct{}\n")
        .file("p/p_test.go", baseline)
        .file("p/peer_test.go", "package p\nfunc (T) Peer() {}\n")
        .file(
            "p/ignored.go",
            "//go:build windows\n\npackage p\nfunc Ignored() {}\n",
        )
        .file("q/q.go", "package q\nfunc Q() {}\n")
        .build();
    let mut config = AnalyzerConfig::default();
    config.go.dependency_discovery.goos = Some("linux".into());
    config.go.dependency_discovery.goarch = Some("amd64".into());
    let analyzer = GoAnalyzer::new_with_config(fixture.project_dyn(), config);
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let context_id = crate::analyzer::go::activate_go_tool_context_for_test(&fixture, &analyzer);
    let cancellation = CancellationToken::new();
    let snapshots = analyzer.inner.selected_workspace_snapshots();
    let SelectedResolutionOverlayInputsOutcome::Ready {
        masks,
        content_mounts,
    } = analyzer
        .inner
        .selected_resolution_overlay_inputs(&snapshots, &cancellation)
        .unwrap()
    else {
        panic!("selected overlays")
    };
    let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
    let services =
        brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(&analyzer);
    let store = analyzer.inner.analyzer_store();
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
    let input = SelectedResolutionOperationInput::new(
        analyzer.inner.project(),
        analyzer.inner.workspace_id(),
        &snapshots,
        &languages,
        &masks,
    )
    .with_content_mounts(content_mounts.clone())
    .with_analyzer(&services);
    let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
        .open_selected_resolution_operation(input, &cancellation)
        .unwrap()
    else {
        panic!("selected operation")
    };
    operation.initialize_go_base_profile(&analyzer.context_profile_for_test().unwrap());
    let world = operation
        .go_package_stage_unit_for_path(context_id, "p/peer_test.go", &cancellation)
        .unwrap()
        .unwrap()
        .world
        .unwrap();
    let declarations = analyzer.get_all_declarations();
    let mut candidates = Vec::new();
    for (owner, name) in [("Candidate", "Run"), ("T", "Peer")] {
        let unit = declarations
            .iter()
            .find(|unit| {
                unit.is_function()
                    && unit.identifier() == name
                    && unit.owner_identifier() == Some(owner)
            })
            .expect("real method candidate");
        let GoHierarchyDefinitionMatch::Found(candidate) = operation
            .go_hierarchy_definition_match(unit, &cancellation, &ResolutionSession::unbounded())
            .unwrap()
        else {
            panic!("selected method candidate")
        };
        candidates.push(candidate);
    }
    operation.reset_go_world_traversal_reads_for_test();
    for _ in 0..2 {
        assert_eq!(
            operation
                .go_world_candidate_sources_for_test(context_id, world, &candidates, &cancellation)
                .unwrap(),
            Some(vec![true, true])
        );
    }
    assert_eq!(operation.go_world_traversal_reads_for_test(), [0, 0, 0]);
    assert_eq!(operation.go_world_unplaced_reads_for_test(), 0);
    assert_eq!(operation.go_world_member_reads_for_test(), 0);
    for (path, expected) in [
        ("p/ignored.go", GoDeclaringPackage::Excluded),
        ("q/q.go", GoDeclaringPackage::Excluded),
    ] {
        let (declaring, complete) = operation
            .go_world_declaration_for_test(context_id, world, path, &cancellation)
            .unwrap()
            .unwrap();
        assert!(complete, "{path}");
        assert_eq!(declaring, expected, "{path}");
    }
    drop(operation);
    fixture.file("p/new.go").write(sibling).unwrap();
    for (path, source, expected_complete) in [
        ("p/p_test.go", baseline, true),
        ("p/p_test.go", changed, false),
        ("p/new.go", sibling, false),
    ] {
        let adapter = crate::analyzer::go::adapter::GoAdapter::default();
        let (state, _) = parsed_operation_source_state(fixture.root(), path, source, &adapter);
        let oid = Oid::hash_object(ObjectType::Blob, source.as_bytes()).unwrap();
        let snapshot = &snapshots["go"];
        let prepared = ConcreteAnalyzerStore::prepare_parsed_blob(
            &BlobKey::unvaried(oid, "go"),
            snapshot.generation,
            &adapter,
            state,
        )
        .unwrap();
        let ResolutionContentPublicationOutcome::Ready(published) = store
            .publish_selected_parsed_content(snapshot, path, prepared, &cancellation)
            .unwrap()
        else {
            panic!("publish {path}")
        };
        let witness = published.into_parts().0;
        let blob_id = witness.blob_id();
        let content = content_mount_request(witness, path, oid)
            .with_counterfactual_base_content_digest(
                brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(
                    if path == "p/new.go" {
                        sibling
                    } else {
                        baseline
                    }
                    .as_bytes(),
                ),
            );
        let mut scoped_masks: Vec<_> = masks
            .iter()
            .filter(|m| m.persisted_relative_path() != path)
            .cloned()
            .collect();
        scoped_masks.push(SelectedResolutionOverlayMask::replacement("go", path));
        let mut scoped_content: Vec<_> = content_mounts
            .iter()
            .filter(|m| m.persisted_relative_path() != path)
            .cloned()
            .collect();
        scoped_content.push(content);
        let input = SelectedResolutionOperationInput::new(
            analyzer.inner.project(),
            analyzer.inner.workspace_id(),
            &snapshots,
            &languages,
            &scoped_masks,
        )
        .with_content_mounts(scoped_content)
        .with_analyzer(&services);
        let selected_open = CancellationToken::new();
        let outcome = store
            .open_selected_resolution_operation(input, &selected_open)
            .unwrap();
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = outcome else {
            panic!("overlay operation {path}: {outcome:?}")
        };
        operation.initialize_go_base_profile(&analyzer.context_profile_for_test().unwrap());
        let (peer, complete) = operation
            .go_world_declaration_for_test(context_id, world, "p/peer_test.go", &cancellation)
            .unwrap()
            .unwrap();
        assert_eq!(complete, expected_complete, "{path}: {source}");
        assert_eq!(
            operation
                .go_world_package_sources_for_test(
                    context_id,
                    world,
                    "p/peer_test.go",
                    &cancellation
                )
                .unwrap(),
            Some(expected_complete),
            "an unplaced sibling must open package-member coverage"
        );
        if expected_complete {
            assert!(matches!(peer, GoDeclaringPackage::Selected(_)));
            let (selected, _) = operation
                .go_world_declaration_for_test(context_id, world, path, &cancellation)
                .unwrap()
                .unwrap();
            assert!(matches!(selected, GoDeclaringPackage::Selected(_)));
        } else {
            assert_eq!(peer, GoDeclaringPackage::UnattestedTestWorld);
            let (unplaced, _) = operation
                .go_world_declaration_for_test(context_id, world, path, &cancellation)
                .unwrap()
                .unwrap();
            assert_eq!(unplaced, GoDeclaringPackage::UnattestedTestWorld);
            if path == "p/p_test.go" {
                let conn = store.read_conn().unwrap();
                let key: u32 = conn.query_row("SELECT DISTINCT s.semantic_key FROM resolution_semantic_sites s JOIN source_native_declaration_bridges b ON b.blob_id=s.blob_id AND b.source_site=s.source_site JOIN source_go_callables c ON c.blob_id=b.blob_id AND c.declaration_id=b.declaration_id WHERE s.blob_id=?1 AND s.semantic_role='definition' AND c.name='Run' AND c.is_method=1", [blob_id], |row| row.get(0)).unwrap();
                drop(conn);
                let mount = operation
                    .mount_table()
                    .mount_for_path("go", path)
                    .unwrap()
                    .unwrap();
                let candidate = SemanticId::local(mount.ordinal().get(), key);
                assert_eq!(
                    operation
                        .go_world_candidate_proof_for_test(
                            context_id,
                            world,
                            path,
                            candidate,
                            &cancellation
                        )
                        .unwrap(),
                    Some((true, false)),
                    "an unplaced source keeps its deferred candidate and placement gap"
                );
            }
            assert!(
                operation
                    .go_package_stage_unit_for_path(context_id, path, &cancellation)
                    .unwrap()
                    .is_none()
            );
        }
        if expected_complete {
            let mount = operation
                .mount_table()
                .mount_for_path("go", path)
                .unwrap()
                .unwrap();
            assert!(
                operation
                    .go_transient_placement_for_test(mount.ordinal().get(), &cancellation)
                    .unwrap()
                    .is_some(),
                "control must read placed overlay"
            );
            let selected = operation.go_selected_read_cancellation_for_test();
            selected.cancel();
            let error = operation
                .go_transient_placement_for_test(mount.ordinal().get(), &cancellation)
                .expect_err("cancelled selected read");
            assert!(error.is_cancelled());
            assert!(!cancellation.is_cancelled());
        }
    }
}

#[test]
#[hardwon(
    "#23197: Go rename returned ok while an import binder or dot importer bound the new name"
)]
fn go_rename_checks_overlay_imports() {
    if !go_toolchain_available() {
        return;
    }
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_reverse_rows::GoReverseCandidateOutcome;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::resolution_operation_tests_go_support::operation_fixture_support::{content_mount_request, parsed_operation_source_state};
    use brokk_bifrost_analysis::analyzer::store::resolution_publication::{ResolutionContentPublicationOutcome, SelectedResolutionOverlayInputsOutcome};
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::{SelectedResolutionLanguage, SelectedResolutionOverlayMask};
    use brokk_bifrost_analysis::analyzer::store::{AnalyzerStoreEngineExt, ConcreteAnalyzerStore};
    use brokk_bifrost_core::gitblob::BlobKey;
    use git2::{ObjectType, Oid};
    let q = "package q\nimport . \"example.com/m/p\"\nvar _ = Other\n";
    let r = "package r\nfunc RR() {}\n";
    let explicit = "package p\nimport foo \"fmt\"\nvar _ = foo.Sprint\n";
    let default = "package p\nimport \"example.com/m/foo\"\nvar _ = foo.X\n";
    let clean = "func Clean() {}\n";
    let next = "func Next() {}\n";
    let binder = Some("import binder in p/b.go");
    for (path, header, addition, old, new, expected) in [
        ("q/q.go", q, clean, "Exported", "Next", None),
        (
            "q/q.go",
            q,
            next,
            "Exported",
            "Next",
            Some("overlay declaration in q/q.go"),
        ),
        ("p/b.go", explicit, clean, "Old", "foo", binder),
        ("p/b.go", default, clean, "Old", "foo", binder),
        (
            "p/new.go",
            "package p\n",
            clean,
            "Exported",
            "Next",
            Some("unplaced overlay imports"),
        ),
        (
            "r/new.go",
            "package r\n",
            clean,
            "helper",
            "Next",
            Some("unplaced overlay imports"),
        ),
        ("p/b.go", default, clean, "Exported", "Next", None),
        (
            "q/q2.go",
            "package q\n",
            next,
            "Exported",
            "Next",
            Some("overlay declaration in q/q2.go"),
        ),
        ("r/r.go", r, clean, "Exported", "Next", None),
        (
            "r/r.go",
            r,
            next,
            "Exported",
            "Next",
            Some("overlay declaration in r/r.go"),
        ),
        (
            "p/b.go",
            "package p\n",
            next,
            "Exported",
            "Next",
            Some("overlay declaration in p/b.go"),
        ),
        ("p/w_windows.go", explicit, clean, "Old", "foo", None),
        (
            "p/independent_test.go",
            "package p_test\n",
            next,
            "Old",
            "Next",
            None,
        ),
    ] {
        let replacement = !path.ends_with("/new.go");
        let source = format!("{header}{addition}");
        let source = source.as_str();
        let baseline = format!("{header}func Before() {{}}\n");
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/m\n\ngo 1.22\n")
            .file(
                "p/p.go",
                "package p\nfunc Exported() {}\nfunc Old() {}\nfunc Other() {}\nfunc helper() {}\n",
            )
            .file("foo/foo.go", "package foo\nconst X = 1\n");
        let fixture = if replacement {
            fixture.file(path, &baseline)
        } else {
            fixture
        };
        let fixture = match path {
            "q/q2.go" => fixture.file("q/q1.go", q),
            "r/r.go" => fixture.file(
                "p/dot.go",
                "package p\nimport . \"example.com/m/r\"\nvar _ = RR\n",
            ),
            _ => fixture,
        }
        .build();
        let mut config = AnalyzerConfig::default();
        config.go.dependency_discovery.goos = Some("linux".into());
        config.go.dependency_discovery.goarch = Some("amd64".into());
        let analyzer = GoAnalyzer::new_with_config(fixture.project_dyn(), config);
        crate::analyzer::go::prepare_go_for_test(&analyzer);
        let context_id =
            crate::analyzer::go::activate_go_tool_context_for_test(&fixture, &analyzer);
        let cancellation = CancellationToken::new();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let SelectedResolutionOverlayInputsOutcome::Ready {
            masks,
            content_mounts,
        } = analyzer
            .inner
            .selected_resolution_overlay_inputs(&snapshots, &cancellation)
            .unwrap()
        else {
            panic!("selected overlays")
        };
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let services =
            brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(
                &analyzer,
            );
        let store = analyzer.inner.analyzer_store();
        let store =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let declarations = analyzer.declarations(&fixture.file("p/p.go"));
        let profile = analyzer.native_context_base_profile().unwrap();
        if !replacement {
            fixture.file(path).write(source).unwrap();
        }
        let adapter = crate::analyzer::go::adapter::GoAdapter::default();
        let (state, _) = parsed_operation_source_state(fixture.root(), path, source, &adapter);
        let oid = Oid::hash_object(ObjectType::Blob, source.as_bytes()).unwrap();
        let snapshot = &snapshots["go"];
        let prepared = ConcreteAnalyzerStore::prepare_parsed_blob(
            &BlobKey::unvaried(oid, "go"),
            snapshot.generation,
            &adapter,
            state,
        )
        .unwrap();
        let ResolutionContentPublicationOutcome::Ready(published) = store
            .publish_selected_parsed_content(snapshot, path, prepared, &cancellation)
            .unwrap()
        else {
            panic!("publish {path}")
        };
        let witness = published.into_parts().0;
        let content = content_mount_request(witness, path, oid)
            .with_counterfactual_base_content_digest(
                brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(
                    if replacement { &baseline } else { source }.as_bytes(),
                ),
            );
        let mut scoped_masks: Vec<_> = masks
            .iter()
            .filter(|m| m.persisted_relative_path() != path)
            .cloned()
            .collect();
        scoped_masks.push(SelectedResolutionOverlayMask::replacement("go", path));
        let mut scoped_content: Vec<_> = content_mounts
            .iter()
            .filter(|m| m.persisted_relative_path() != path)
            .cloned()
            .collect();
        scoped_content.push(content);
        let input = SelectedResolutionOperationInput::new(
            analyzer.inner.project(),
            analyzer.inner.workspace_id(),
            &snapshots,
            &languages,
            &scoped_masks,
        )
        .with_content_mounts(scoped_content)
        .with_go_summaries_ready()
        .with_analyzer(&services);
        let selected_open = CancellationToken::new();
        let outcome = store
            .open_selected_resolution_operation(input, &selected_open)
            .unwrap();
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = outcome else {
            panic!("overlay operation {path}: {outcome:?}")
        };
        operation.initialize_go_base_profile(&profile);
        let mount = operation
            .mount_table()
            .mount_for_path("go", path)
            .unwrap()
            .unwrap();
        assert_eq!(
            operation
                .go_transient_placement_for_test(mount.ordinal().get(), &cancellation)
                .unwrap()
                .is_some(),
            replacement,
            "{path}"
        );
        let (_, digest) = operation
            .go_contexts_for_file(&profile, "p/p.go")
            .unwrap()
            .pop()
            .unwrap();
        let target = declarations
            .iter()
            .find(|unit| unit.identifier() == old)
            .unwrap();
        let GoReverseCandidateOutcome::Ready(candidates) = operation
            .go_reverse_candidate_sites(target, context_id, true, &digest, &cancellation)
            .unwrap()
        else {
            panic!("candidate inventory for {path}")
        };
        let conflict = operation
            .go_rename_conflict(
                &candidates.rename_context(),
                target,
                &[],
                &[],
                new,
                &cancellation,
            )
            .unwrap();
        match expected {
            Some(fragment) => assert!(
                conflict
                    .as_deref()
                    .is_some_and(|msg| msg.contains(fragment)),
                "{path}: {source}: {conflict:?}"
            ),
            None => assert_eq!(conflict, None, "{path}: {source}"),
        }
    }
}

#[test]
#[hardwon("#21396: import prefetch retains each caller's exact build-world authority")]
fn go_world_import_prefetch_batches_and_isolates_clones() {
    if !go_toolchain_available() {
        return;
    }
    use brokk_bifrost_analysis::analyzer::resolution::go_external_authority::GoBuildWorld;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoPreparedImportContextOutcome;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome;
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/prefetch\n\ngo 1.22\n")
        .file("dep/dep.go", "package dep\ntype T struct{}\n")
        .file("dep/extra_test.go", "package dep\nfunc (T) Extra() {}\n")
        .file("dep/external_test.go", "package dep_test\nimport (\"example.test/prefetch/p\"; \"example.test/prefetch/q\")\nfunc probe() { _ = p.Make(); _ = q.Make() }\n")
        .file("p/p.go", "package p\nimport \"example.test/prefetch/dep\"\nfunc Make() dep.T { return dep.T{} }\n")
        .file("q/q.go", "package q\nimport \"example.test/prefetch/dep\"\nfunc Make() dep.T { return dep.T{} }\n")
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let context_id = crate::analyzer::go::activate_go_tool_context_for_test(&fixture, &analyzer);
    let cancellation = CancellationToken::new();
    let snapshots = analyzer.inner.selected_workspace_snapshots();
    let SelectedResolutionOverlayInputsOutcome::Ready {
        masks,
        content_mounts,
    } = analyzer
        .inner
        .selected_resolution_overlay_inputs(&snapshots, &cancellation)
        .unwrap()
    else {
        panic!("selected overlay")
    };
    let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
    let services =
        brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(&analyzer);
    let input = SelectedResolutionOperationInput::new(
        analyzer.inner.project(),
        analyzer.inner.workspace_id(),
        &snapshots,
        &languages,
        &masks,
    )
    .with_content_mounts(content_mounts)
    .with_analyzer(&services);
    let store = analyzer.inner.analyzer_store();
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
    let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
        .open_selected_resolution_operation(input, &cancellation)
        .unwrap()
    else {
        panic!("selected operation")
    };
    operation.initialize_go_base_profile(&analyzer.context_profile_for_test().unwrap());
    let test_world = operation
        .go_package_stage_unit_for_path(context_id, "dep/external_test.go", &cancellation)
        .unwrap()
        .unwrap()
        .world
        .unwrap();
    let files = [("p/p.go", "go"), ("q/q.go", "go")];
    let mut providers = Vec::new();
    for world in [
        GoBuildWorld::Production,
        test_world,
        GoBuildWorld::Production,
    ] {
        operation.reset_go_import_batch_reads_for_test();
        if providers.is_empty() {
            assert!(
                operation
                    .go_prefetch_import_inputs_for_test(context_id, &files, &cancellation)
                    .unwrap()
            );
        } else {
            assert!(
                operation
                    .go_prefetch_import_inputs_in_world_for_test(
                        context_id,
                        world,
                        &files,
                        &cancellation
                    )
                    .unwrap()
            );
        }
        let expected = if providers.len() == 2 { (0, 0) } else { (1, 0) };
        assert_eq!(operation.go_import_batch_reads_for_test(), expected);
        let mut world_providers = Vec::new();
        for (path, role) in files {
            let GoPreparedImportContextOutcome::Ready(prepared) = operation
                .go_file_import_context_in_world_for_test(
                    context_id,
                    world,
                    path,
                    role,
                    &cancellation,
                )
                .unwrap()
            else {
                panic!("prepared {path}")
            };
            assert!(
                !prepared.demand.import_packages.is_empty(),
                "{path}: the import path must be exercised"
            );
            world_providers.push(*prepared.demand.import_packages.values().next().unwrap());
        }
        assert_eq!(
            operation.go_import_batch_reads_for_test(),
            expected,
            "per-file preparation must not reload singleton batches"
        );
        providers.push(world_providers);
    }
    assert_ne!(
        providers[0], providers[1],
        "ForTest clone must use its own import provider"
    );
    assert_eq!(
        providers[0], providers[2],
        "Production authority must survive test-world use"
    );
}

#[test]
#[hardwon("#23502: live Go caller resolved an unqualified call into a build-excluded file")]
fn live_go_calls_respect_selected_build() {
    use crate::analyzer::go::native_outgoing::GoNativeCallRelationProvider;
    use brokk_bifrost_analysis::analyzer::usages::call_relations::{
        CallRelationLimits, CallRelationProvider,
    };
    use brokk_bifrost_core::analyzer::usages::model::UsageProof;

    if !go_toolchain_available() {
        return;
    }
    let source = "package p\nimport . \"example.test/repro/q\"\nfunc use() { Helper(); DotFn(); DotGen(); Win(); Gen() }\n";
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/repro\n\ngo 1.22\n")
        .file("p/use.go", source)
        .file("p/helper.go", "package p\nfunc Helper() {}\n")
        .file(
            "p/gen.go",
            "//go:build ignore\n\npackage p\nfunc Gen() {}\n",
        )
        .file("p/w_windows.go", "package p\nfunc Win() {}\n")
        .file("q/live.go", "package q\nfunc DotFn() {}\n")
        .file(
            "q/gen.go",
            "//go:build ignore\n\npackage q\nfunc DotGen() {}\n",
        )
        .build();
    let mut config = AnalyzerConfig::default();
    config.go.dependency_discovery.goos = Some("linux".into());
    config.go.dependency_discovery.goarch = Some("amd64".into());
    let go = GoAnalyzer::new_with_config(fixture.project_dyn(), config);
    crate::analyzer::go::prepare_go_for_test(&go);
    crate::analyzer::go::activate_go_tool_context_for_test(&fixture, &go);
    let caller = go
        .declarations(&fixture.file("p/use.go"))
        .into_iter()
        .find(|unit| unit.identifier() == "use")
        .unwrap();
    let outgoing = GoNativeCallRelationProvider.outgoing(
        &go,
        &caller,
        CallRelationLimits {
            receiver_budget: Default::default(),
            max_files: 8,
            max_source_bytes: 32_768,
            max_candidates: 16,
        },
        None,
    );
    assert!(!outgoing.cancelled && !outgoing.truncated, "{outgoing:?}");
    for (name, path, included) in [
        ("Gen", "p/gen.go", false),
        ("Win", "p/w_windows.go", false),
        ("DotGen", "q/gen.go", false),
        ("Helper", "p/helper.go", true),
        ("DotFn", "q/live.go", true),
    ] {
        let target = fixture.file(path);
        let result = resolve_last(&go, &fixture, "p/use.go", source, name);
        assert_eq!(
            result.status == DefinitionLookupStatus::Resolved,
            included,
            "{name}: {result:?}"
        );
        assert_eq!(
            result
                .definitions
                .iter()
                .any(|unit| unit.source() == &target),
            included,
            "{name}: {result:?}"
        );
        assert_eq!(
            outgoing
                .sites
                .iter()
                .any(|site| site.proof == UsageProof::Proven && site.callee.source() == &target),
            included,
            "{name}: {outgoing:?}"
        );
    }
}

#[test]
#[hardwon("#21396: ignored Go callers lost their production package context")]
fn go_ignored_caller_resolves_without_entering_production_world() {
    if !go_toolchain_available() {
        return;
    }
    use brokk_bifrost_analysis::analyzer::resolution::go_external_authority::GoBuildWorld;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoPreparedImportContextOutcome;
    let ignored = "//go:build windows\n\npackage p\nfunc Ignored() {}\nfunc check() { Active() }\n";
    let production = "package p\nfunc Active() {}\nfunc prod() { Active(); Ignored() }\n";
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/ignored\n\ngo 1.22\n")
        .file("p/active.go", production)
        .file("p/ignored.go", ignored)
        .build();
    let mut config = AnalyzerConfig::default();
    config.go.dependency_discovery.goos = Some("linux".into());
    config.go.dependency_discovery.goarch = Some("amd64".into());
    let analyzer = GoAnalyzer::new_with_config(fixture.project_dyn(), config);
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    crate::analyzer::go::activate_go_tool_context_for_test(&fixture, &analyzer);
    let cancellation = CancellationToken::new();
    let GoNativePointRequestOpen::Ready(mut request) =
        GoNativePointRequest::open(&analyzer, None, &cancellation).unwrap()
    else {
        panic!("selected point operation");
    };
    let (operation, context_id) = request.oracle_for_test("p/active.go");
    let unit = operation
        .go_package_stage_unit_for_path(context_id, "p/ignored.go", &cancellation)
        .unwrap()
        .expect("ignored caller has a package");
    assert_eq!(unit.source_role, "ignored");
    assert_eq!(unit.world, None);
    operation.reset_go_import_batch_reads_for_test();
    assert!(
        operation
            .go_prefetch_import_inputs_for_test(
                context_id,
                &[("p/ignored.go", "ignored")],
                &cancellation
            )
            .unwrap()
    );
    assert_eq!(operation.go_import_batch_reads_for_test(), (1, 1));
    assert!(matches!(
        operation
            .go_file_import_context(context_id, "p/ignored.go", &cancellation)
            .unwrap(),
        GoPreparedImportContextOutcome::Ready(_)
    ));
    assert_eq!(
        operation.go_import_batch_reads_for_test(),
        (1, 1),
        "ignored caller must not reload a singleton"
    );
    let start = ignored.rfind("Active").unwrap();
    let targets = operation
        .go_resolve_reference_in_caller_for_test(
            context_id,
            "p/ignored.go",
            start,
            start + "Active".len(),
            &cancellation,
        )
        .unwrap()
        .expect("forward reference");
    let active_mount = operation
        .mount_table()
        .mount_for_path("go", "p/active.go")
        .unwrap()
        .expect("active source")
        .ordinal();
    assert!(
        targets
            .iter()
            .any(|target| target.ordinal() == Some(active_mount.get())),
        "active peer must resolve from ignored caller: {targets:?}"
    );
    assert!(matches!(
        operation
            .go_file_import_context_in_world_for_test(
                context_id,
                GoBuildWorld::Production,
                "p/ignored.go",
                "ignored",
                &cancellation
            )
            .unwrap(),
        GoPreparedImportContextOutcome::Unavailable
    ));
    let ignored_mount = operation
        .mount_table()
        .mount_for_path("go", "p/ignored.go")
        .unwrap()
        .unwrap()
        .ordinal();
    let position = production.rfind("Ignored").unwrap();
    let production_targets = operation
        .go_resolve_reference_in_caller_for_test(
            context_id,
            "p/active.go",
            position,
            position + "Ignored".len(),
            &cancellation,
        )
        .unwrap()
        .expect("production forward reference");
    assert!(
        production_targets
            .iter()
            .all(|target| target.ordinal() != Some(ignored_mount.get())),
        "production forward resolution leaked ignored declaration: {production_targets:?}"
    );
    drop(request);
    let active = analyzer
        .get_all_declarations()
        .into_iter()
        .find(|unit| unit.identifier() == "Active" && unit.is_function())
        .expect("active declaration");
    let crate::analyzer::go::selected_reverse::GoSelectedReverseOutcome::Ready(reverse) =
        crate::analyzer::go::selected_reverse::go_selected_inverse_for(
            &analyzer,
            &active,
            &cancellation,
        )
    else {
        panic!("selected reverse query must run");
    };
    assert!(
        !reverse.edges.iter().any(|edge| edge
            .site
            .file
            .rel_path()
            .to_string_lossy()
            .ends_with("ignored.go")),
        "ignored caller cannot enter production reverse candidates: {reverse:?}"
    );
}

#[test]
#[hardwon("#21396: unrelated test import failures must not poison a complete package method set")]
fn go_test_world_unrelated_import_failure_preserves_package_proof() {
    if !go_toolchain_available() {
        return;
    }
    use brokk_bifrost_analysis::analyzer::resolution::fact_resolution::go_methods::GoMethodSatisfaction;
    use brokk_bifrost_analysis::analyzer::resolution::go_external_authority::GoDeclaringPackage;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::GoHierarchyDefinitionMatch;
    use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/locality\n\ngo 1.22\n")
        .file("p/p.go", "package p\ntype Runner interface { Run() }\ntype Another struct{}\nfunc (Another) Run() {}\n")
        .file("p/p_test.go", "package p\ntype Impl struct{}\ntype Other struct{}\nfunc (Impl) Run() {}\n")
        .file("p/ext_test.go", "package p_test\nimport \"example.test/missing\"\ntype BrokenEmbed struct { missing.Base }\n")
        .file("q/q.go", "package q\nfunc Q() {}\n")
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let context_id = crate::analyzer::go::activate_go_tool_context_for_test(&fixture, &analyzer);
    let cancel = CancellationToken::new();
    let GoNativePointRequestOpen::Ready(mut request) =
        GoNativePointRequest::open(&analyzer, None, &cancel).unwrap()
    else {
        panic!("selected point operation")
    };
    let (operation, _) = request.oracle_for_test("p/p.go");
    let world = operation
        .go_package_stage_unit_for_path(context_id, "p/p_test.go", &cancel)
        .unwrap()
        .unwrap()
        .world
        .unwrap();
    let (selected, complete) = operation
        .go_world_declaration_for_test(context_id, world, "p/p.go", &cancel)
        .unwrap()
        .unwrap();
    assert!(!complete);
    assert!(
        matches!(selected, GoDeclaringPackage::Selected(_)),
        "{selected:?}"
    );
    assert_eq!(
        operation
            .go_world_declaration_for_test(context_id, world, "p/p_test.go", &cancel)
            .unwrap(),
        Some((selected, false))
    );
    assert_eq!(
        operation
            .go_world_declaration_for_test(context_id, world, "q/q.go", &cancel)
            .unwrap(),
        Some((GoDeclaringPackage::UnattestedTestWorld, false))
    );
    assert_eq!(
        operation
            .go_world_package_sources_for_test(context_id, world, "p/p.go", &cancel)
            .unwrap(),
        Some(true)
    );
    let method = analyzer
        .get_all_declarations()
        .into_iter()
        .find(|u| u.identifier() == "Run" && u.owner_identifier() == Some("Another"))
        .unwrap();
    let GoHierarchyDefinitionMatch::Found(candidate) = operation
        .go_hierarchy_definition_match(&method, &cancel, &ResolutionSession::unbounded())
        .unwrap()
    else {
        panic!("method candidate")
    };
    assert_eq!(
        operation
            .go_world_candidate_proof_for_test(context_id, world, "p/p.go", candidate, &cancel)
            .unwrap(),
        Some((true, true))
    );
    drop(request);
    assert_eq!(
        go_selected_type_proof_with_role(&analyzer, context_id, "Impl", "Runner", "test"),
        Some(GoMethodSatisfaction::Satisfies)
    );
    assert_eq!(
        go_selected_type_proof_with_role(&analyzer, context_id, "Other", "Runner", "test"),
        Some(GoMethodSatisfaction::DoesNotSatisfy)
    );
    assert!(matches!(
        go_selected_type_proof_with_role(&analyzer, context_id, "BrokenEmbed", "Runner", "xtest"),
        Some(GoMethodSatisfaction::Inconclusive(_))
    ));
    let store = analyzer.inner.analyzer_store();
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
    store.conn.execute(move |conn| {
        assert_eq!(conn.execute("UPDATE go_package_instances SET complete=0 WHERE context_id=?1 AND for_test='example.test/locality/p' AND package_name='p'", [context_id]).unwrap(), 1);
    });
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome;
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage;
    let snapshots = analyzer.inner.selected_workspace_snapshots();
    let SelectedResolutionOverlayInputsOutcome::Ready {
        masks,
        content_mounts,
    } = analyzer
        .inner
        .selected_resolution_overlay_inputs(&snapshots, &cancel)
        .unwrap()
    else {
        panic!("selected overlays")
    };
    let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
    let services =
        brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(&analyzer);
    let input = SelectedResolutionOperationInput::new(
        analyzer.inner.project(),
        analyzer.inner.workspace_id(),
        &snapshots,
        &languages,
        &masks,
    )
    .with_content_mounts(content_mounts)
    .with_analyzer(&services);
    let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
        .open_selected_resolution_operation(input, &cancel)
        .unwrap()
    else {
        panic!("selected operation")
    };
    operation.initialize_go_base_profile(&analyzer.context_profile_for_test().unwrap());
    assert_eq!(
        operation
            .go_world_declaration_for_test(context_id, world, "p/p.go", &cancel)
            .unwrap(),
        Some((GoDeclaringPackage::UnattestedTestWorld, false))
    );
    drop(operation);
    assert!(matches!(
        go_selected_type_proof_with_role(&analyzer, context_id, "Impl", "Runner", "test"),
        Some(GoMethodSatisfaction::Inconclusive(_))
    ));
}

#[test]
#[hardwon(
    "#21396: production declarations in another Go discovery domain lost their owning context"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "inspect published context IDs in the test fixture"
)]
fn go_production_world_uses_owning_module_context() {
    if !go_toolchain_available() {
        return;
    }
    use brokk_bifrost_analysis::analyzer::resolution::fact_resolution::go_methods::GoMethodSatisfaction;
    use brokk_bifrost_analysis::analyzer::resolution::go_external_authority::GoDeclaringPackage;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::GoHierarchyDefinitionMatch;
    use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("mod_a/go.mod", "module example.test/a\n\ngo 1.22\n")
        .file("mod_a/a.go", "package a\ntype Anchor struct{}\ntype Empty interface{}\n")
        .file("mod_b/go.mod", "module example.test/b\n\ngo 1.22\n")
        .file("mod_b/b.go", "package b\ntype Runner interface { Run() }\ntype Impl struct{}\ntype Other struct{}\nfunc (Impl) Run() {}\n")
        .file("mod_b/b_test.go", "package b\ntype TestOnly struct{}\n")
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let cancel = CancellationToken::new();
    let store = analyzer.inner.analyzer_store();
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
    let snapshot = analyzer.selected_snapshot_for_test().unwrap();
    let modules = [
        (
            std::path::PathBuf::from("mod_a/go.mod"),
            "module example.test/a\n\ngo 1.22\n".to_owned(),
        ),
        (
            std::path::PathBuf::from("mod_b/go.mod"),
            "module example.test/b\n\ngo 1.22\n".to_owned(),
        ),
    ];
    let domains =
        brokk_bifrost_go::package_discovery::go_discovery_domains(fixture.root(), &modules)
            .unwrap();
    assert_eq!(domains.len(), 2);
    for domain in &domains {
        use brokk_bifrost_analysis::analyzer::store::go_package_context::{
            GoInputObservationOutcome, profile_digest,
        };
        let GoInputObservationOutcome::Ready(before) = store
            .observe_go_context_inputs(&snapshot, analyzer.project(), &cancel)
            .unwrap()
        else {
            panic!("selected inputs")
        };
        let config = &analyzer.inner.analyzer_config().go;
        let environment = crate::analyzer::go::dependency_discovery::domain_environment(
            config,
            analyzer.project(),
            domain,
            &cancel,
        )
        .unwrap();
        let discovery = crate::analyzer::go::dependency_discovery::discover_domain(
            config,
            analyzer.project(),
            &brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits::default(),
            &cancel,
            domain,
            environment,
            None,
            None,
        )
        .canonical
        .expect("Go domain discovery");
        let profile = profile_digest(&discovery);
        let context = crate::test_support::publish_go_discovery_tail_for_test(
            &analyzer,
            store,
            analyzer.project(),
            fixture.root(),
            &snapshot,
            &before,
            profile,
            discovery,
            &cancel,
            "selected inputs",
            "Go publication",
        );
        let report = crate::test_support::reconcile_go_summaries_for_test(
            store, &snapshot, profile, context, &cancel,
        )
        .unwrap();
        assert!(report.failed.is_empty(), "{:?}", report.failed);
    }
    let (context_a, package_a, context_b, package_b) = {
        let conn = store.read_conn().unwrap();
        let context = |path: &str| {
            conn.query_row("SELECT context_id, package_id FROM go_package_instances WHERE tool_import_path=?1 AND for_test='' AND complete=1 ORDER BY context_id DESC LIMIT 1", [path], |row| Ok((row.get::<_, i64>(0)?,row.get::<_, i64>(1)?))).unwrap()
        };
        let (a, a_package) = context("example.test/a");
        let (b, b_package) = context("example.test/b");
        (a, a_package, b, b_package)
    };
    assert_ne!(context_a, context_b);
    let GoNativePointRequestOpen::Ready(mut request) =
        GoNativePointRequest::open(&analyzer, None, &cancel).unwrap()
    else {
        panic!("selected point operation")
    };
    let (operation, _) = request.oracle_for_test("mod_a/a.go");
    let declarations = analyzer.get_all_declarations();
    let id = |name: &str| {
        let unit = declarations
            .iter()
            .find(|u| u.is_class() && u.identifier() == name)
            .unwrap();
        let GoHierarchyDefinitionMatch::Found(id) = operation
            .go_hierarchy_definition_match(unit, &cancel, &ResolutionSession::unbounded())
            .unwrap()
        else {
            panic!("selected {name}")
        };
        id
    };
    let impl_id = id("Impl");
    let other_id = id("Other");
    let runner_id = id("Runner");
    let empty_id = id("Empty");
    let test_id = id("TestOnly");
    let (actual, _) = operation
        .go_production_and_default_declaration_for_test(
            context_a,
            package_a,
            "mod_b/b.go",
            impl_id,
            &cancel,
        )
        .unwrap()
        .unwrap();
    assert_eq!(actual, GoDeclaringPackage::Selected(package_b));
    let (test, _) = operation
        .go_production_and_default_declaration_for_test(
            context_a,
            package_a,
            "mod_b/b_test.go",
            test_id,
            &cancel,
        )
        .unwrap()
        .unwrap();
    assert_eq!(test, GoDeclaringPackage::Excluded);
    assert_eq!(
        operation
            .go_production_type_satisfaction_for_test(
                context_b,
                "mod_b/b.go",
                impl_id,
                runner_id,
                &cancel
            )
            .unwrap(),
        Some(GoMethodSatisfaction::Satisfies),
        "owning domain control"
    );
    assert_eq!(
        operation
            .go_production_type_satisfaction_for_test(
                context_a,
                "mod_a/a.go",
                impl_id,
                runner_id,
                &cancel
            )
            .unwrap(),
        Some(GoMethodSatisfaction::Satisfies),
        "nonempty interface proof uses the owning module"
    );
    assert_eq!(
        operation
            .go_production_type_satisfaction_for_test(
                context_a,
                "mod_a/a.go",
                other_id,
                runner_id,
                &cancel
            )
            .unwrap(),
        Some(GoMethodSatisfaction::DoesNotSatisfy),
        "a different type in the owning module lacks Run"
    );
    assert_eq!(
        operation
            .go_production_type_satisfaction_for_test(
                context_a,
                "mod_a/a.go",
                impl_id,
                empty_id,
                &cancel
            )
            .unwrap(),
        Some(GoMethodSatisfaction::Satisfies)
    );
    assert!(matches!(
        operation
            .go_production_type_satisfaction_for_test(
                context_a,
                "mod_a/a.go",
                test_id,
                empty_id,
                &cancel
            )
            .unwrap(),
        Some(GoMethodSatisfaction::Inconclusive(_))
    ));
    let members = operation
        .go_production_package_member_sources_for_test(context_a, impl_id, &cancel)
        .unwrap()
        .expect("complete owner package sources");
    assert!(
        members
            .iter()
            .any(|member| member.ordinal() == impl_id.ordinal())
    );
    drop(request);
    store.conn.execute(move |conn| { assert_eq!(conn.execute("UPDATE go_package_instances SET complete=0 WHERE context_id=?1 AND tool_import_path='example.test/b' AND for_test=''", [context_b]).unwrap(), 1); });
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome;
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage;
    let snapshots = analyzer.inner.selected_workspace_snapshots();
    let SelectedResolutionOverlayInputsOutcome::Ready {
        masks,
        content_mounts,
    } = analyzer
        .inner
        .selected_resolution_overlay_inputs(&snapshots, &cancel)
        .unwrap()
    else {
        panic!("selected overlays")
    };
    let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
    let services =
        brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(&analyzer);
    let input = SelectedResolutionOperationInput::new(
        analyzer.inner.project(),
        analyzer.inner.workspace_id(),
        &snapshots,
        &languages,
        &masks,
    )
    .with_content_mounts(content_mounts)
    .with_analyzer(&services);
    let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
        .open_selected_resolution_operation(input, &cancel)
        .unwrap()
    else {
        panic!("selected operation")
    };
    operation.initialize_go_base_profile(&analyzer.context_profile_for_test().unwrap());
    let (actual, _) = operation
        .go_production_and_default_declaration_for_test(
            context_a,
            package_a,
            "mod_b/b.go",
            impl_id,
            &cancel,
        )
        .unwrap()
        .unwrap();
    assert_eq!(actual, GoDeclaringPackage::Indeterminate);
    assert!(matches!(
        operation
            .go_production_type_satisfaction_for_test(
                context_a,
                "mod_a/a.go",
                impl_id,
                empty_id,
                &cancel
            )
            .unwrap(),
        Some(GoMethodSatisfaction::Inconclusive(_))
    ));
}

#[test]
#[hardwon("#21396: dot imports in a test world must use the selected caller package instance")]
fn go_test_world_dot_import_selects_recompiled_provider() {
    if !go_toolchain_available() {
        return;
    }
    use brokk_bifrost_analysis::analyzer::resolution::go_external_authority::GoBuildWorld;
    let dep = "package dep\nimport . \"example.test/dotworld/p\"\nfunc Use() { Extra() }\n";
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/dotworld\n\ngo 1.22\n")
        .file("p/p.go", "package p\nfunc Common() {}\n")
        .file("p/export_test.go", "package p\nfunc Extra() {}\n")
        .file(
            "p/external_test.go",
            "package p_test\nimport \"example.test/dotworld/dep\"\nfunc probe() { dep.Use() }\n",
        )
        .file("dep/dep.go", dep)
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let context_id = crate::analyzer::go::activate_go_tool_context_for_test(&fixture, &analyzer);
    let cancel = CancellationToken::new();
    let GoNativePointRequestOpen::Ready(mut request) =
        GoNativePointRequest::open(&analyzer, None, &cancel).unwrap()
    else {
        panic!("selected operation")
    };
    let (operation, _) = request.oracle_for_test("p/external_test.go");
    let world = operation
        .go_package_stage_unit_for_path(context_id, "p/external_test.go", &cancel)
        .unwrap()
        .unwrap()
        .world
        .unwrap();
    let start = dep.rfind("Extra").unwrap();
    let span = start..start + "Extra".len();
    let test_mount = operation
        .mount_table()
        .mount_for_path("go", "p/export_test.go")
        .unwrap()
        .unwrap()
        .ordinal()
        .get();
    let targets = operation
        .go_resolve_reference_in_world_for_test(
            context_id,
            world,
            "dep/dep.go",
            span.clone(),
            &cancel,
        )
        .unwrap()
        .expect("test-world reference");
    assert!(
        targets.iter().any(|id| id.ordinal() == Some(test_mount)),
        "test declaration must resolve: {targets:?}"
    );
    let targets = operation
        .go_resolve_reference_in_world_for_test(
            context_id,
            GoBuildWorld::Production,
            "dep/dep.go",
            span,
            &cancel,
        )
        .unwrap()
        .expect("production reference");
    assert!(
        targets.iter().all(|id| id.ordinal() != Some(test_mount)),
        "test declaration leaked into production: {targets:?}"
    );
}

#[test]
#[hardwon("#21396: source-less module dependencies cannot certify test-world exclusions")]
fn go_test_world_sourceless_module_keeps_exclusions_open() {
    if !go_toolchain_available() {
        return;
    }
    use brokk_bifrost_analysis::analyzer::resolution::go_external_authority::GoDeclaringPackage;
    for source_less_module in [false, true] {
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/closure\n\ngo 1.22\n")
            .file("p/p.go", "package p\nfunc P() {}\n")
            .file("p/p_test.go", "package p\nfunc helper() {}\n")
            .file(
                "p/external_test.go",
                "package p_test\nimport \"fmt\"\nfunc probe() { _ = fmt.Sprint(1) }\n",
            )
            .file("q/q.go", "package q\nfunc Q() {}\n")
            .build();
        let analyzer = GoAnalyzer::new(fixture.project_dyn());
        crate::analyzer::go::prepare_go_for_test(&analyzer);
        let context_id =
            crate::analyzer::go::activate_go_tool_context_for_test(&fixture, &analyzer);
        let store = analyzer.inner.analyzer_store();
        let store =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        store.conn.execute(move |conn| {
            let (package_id, role, complete): (i64, String, bool) = conn.query_row("SELECT package_id, provider_kind, complete FROM go_package_instances WHERE context_id=?1 AND tool_import_path='fmt' AND for_test=''", [context_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
            assert_eq!(role, "standard");
            assert!(complete);
            let imports: i64 = conn.query_row("SELECT count(*) FROM go_package_imports WHERE context_id=?1 AND importer_package_id=?2", [context_id,package_id], |r| r.get(0)).unwrap();
            assert_eq!(imports, 0);
            if source_less_module { assert_eq!(conn.execute("UPDATE go_package_instances SET provider_kind='module' WHERE package_id=?1", [package_id]).unwrap(),1); }
        });
        let cancel = CancellationToken::new();
        let GoNativePointRequestOpen::Ready(mut request) =
            GoNativePointRequest::open(&analyzer, None, &cancel).unwrap()
        else {
            panic!("selected operation")
        };
        let (operation, _) = request.oracle_for_test("p/external_test.go");
        let world = operation
            .go_package_stage_unit_for_path(context_id, "p/external_test.go", &cancel)
            .unwrap()
            .unwrap()
            .world
            .unwrap();
        let (selected, complete) = operation
            .go_world_declaration_for_test(context_id, world, "p/p.go", &cancel)
            .unwrap()
            .unwrap();
        assert!(
            matches!(selected, GoDeclaringPackage::Selected(_)),
            "{selected:?}"
        );
        assert_eq!(complete, !source_less_module);
        let (other, other_complete) = operation
            .go_world_declaration_for_test(context_id, world, "q/q.go", &cancel)
            .unwrap()
            .unwrap();
        assert_eq!(other_complete, !source_less_module);
        assert_eq!(
            other,
            if source_less_module {
                GoDeclaringPackage::UnattestedTestWorld
            } else {
                GoDeclaringPackage::Excluded
            }
        );
    }
}

#[test]
#[hardwon("#21396: an embedded predeclared scalar has no promoted error method")]
fn go_embedded_scalar_has_no_error_method_but_unknown_stays_open() {
    if !go_toolchain_available() {
        return;
    }
    use brokk_bifrost_analysis::analyzer::resolution::fact_resolution::go_methods::GoMethodSatisfaction;
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/embed\n\ngo 1.22\n")
        .file("p/p.go", "package p\nimport \"example.test/missing\"\ntype ErrorInterface interface { Error() string }\ntype EmbeddedBasic struct { int }\ntype EmbeddedUnknown struct { missing.Base }\n")
        .build();
    let analyzer = GoAnalyzer::new(fixture.project_dyn());
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    let context_id = crate::analyzer::go::activate_go_tool_context_for_test(&fixture, &analyzer);
    assert_eq!(
        go_selected_type_proof_with_role(
            &analyzer,
            context_id,
            "EmbeddedBasic",
            "ErrorInterface",
            "go"
        ),
        Some(GoMethodSatisfaction::DoesNotSatisfy)
    );
    assert!(matches!(
        go_selected_type_proof_with_role(
            &analyzer,
            context_id,
            "EmbeddedUnknown",
            "ErrorInterface",
            "go"
        ),
        Some(GoMethodSatisfaction::Inconclusive(_))
    ));
}

#[test]
#[hardwon(
    "#21396: a selected Go point request must not replay file contexts after its opening token is cancelled"
)]
fn go_point_file_context_observes_opening_and_call_tokens() {
    let source = "package consumer\n\nvar Item = 1\n";
    let (_fixture, analyzer) = fixture(source);
    let opening = CancellationToken::new();
    let call = CancellationToken::new();
    let GoNativePointRequestOpen::Ready(mut request) =
        GoNativePointRequest::open(&analyzer, None, &opening).unwrap()
    else {
        panic!("Go point request must open");
    };
    let GoPointContextRead::Ready(context) = request.file_context(CALLER, &call).unwrap() else {
        panic!("empty-import file must have a selected context");
    };
    assert!(context.selected_imports.is_empty());
    assert_eq!(request.files.len(), 1);
    assert_eq!(request.file_context_reads.len(), 1);
    let stopped_call = CancellationToken::new();
    stopped_call.cancel();
    assert!(matches!(
        request.file_context(CALLER, &stopped_call).unwrap(),
        GoPointContextRead::Cancelled
    ));
    assert!(!opening.is_cancelled());
    assert!(matches!(
        request.file_context(CALLER, &call).unwrap(),
        GoPointContextRead::Ready(_)
    ));
    opening.cancel();
    assert!(matches!(
        request.file_context(CALLER, &call).unwrap(),
        GoPointContextRead::Cancelled
    ));
    assert!(!call.is_cancelled());

    let second_opening = CancellationToken::new();
    let GoNativePointRequestOpen::Ready(mut cold) =
        GoNativePointRequest::open(&analyzer, None, &second_opening).unwrap()
    else {
        panic!("second Go point request must open");
    };
    second_opening.cancel();
    assert!(matches!(
        cold.file_context(CALLER, &call).unwrap(),
        GoPointContextRead::Cancelled
    ));
    assert!(cold.files.is_empty());
    assert!(cold.file_context_reads.is_empty());
    assert!(!call.is_cancelled());
}

#[test]
#[hardwon(
    "#21396: selected Go import cancellation must not admit a partial context or run the model fallback"
)]
fn go_point_selected_import_cancellation_before_witness_and_nested_pass() {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::{
        arm_go_import_cancel_for_test, go_import_cancel_hits_for_test,
        go_import_model_hits_for_test,
    };
    assert!(
        go_toolchain_available(),
        "the Go discovery fixture requires Go"
    );
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/imports\n\ngo 1.22\n")
        .file(
            CALLER,
            "package consumer\nimport \"strings\"\nvar _ = strings.TrimSpace\n",
        )
        .build();
    let config = AnalyzerConfig {
        go: GoAnalyzerConfig {
            dependency_discovery: GoDependencyDiscoveryConfig {
                mode: GoDependencyDiscoveryMode::FullProduction,
                ..GoDependencyDiscoveryConfig::default()
            },
        },
        ..AnalyzerConfig::default()
    };
    let workspace = fixture.workspace_analyzer(config.clone());
    let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
    let activation = SemanticModelActivationRequest {
        release_selection: Default::default(),
        host_activation:
            brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
        approximate_standard_libraries: Vec::new(),
        bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
        evidence: Vec::new(),
        controls: Vec::new(),
        limits: SemanticModelRuntimeLimits::default(),
    };
    let discovery_token = CancellationToken::new();
    let discovery = workspace.activate_dependency_packs(
        &config,
        &[DependencyPackEcosystem::Go],
        DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &activation,
            limits: DependencyPackLimits::default(),
            cancellation: &discovery_token,
        },
    );
    assert_go_discovery_completed(&discovery);
    let prep = CancellationToken::new();
    assert!(matches!(
        workspace
            .ensure_resolution_for_languages(&[Language::Go], &prep, &prep)
            .unwrap(),
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
    ));
    let analyzer = workspace.analyzer();
    let _catalog = activate_receiver_models_for_test(analyzer);
    let go = resolve_analyzer::<GoAnalyzer>(analyzer).expect("Go analyzer");
    let overlay = analyzer.semantic_model_overlay_read().published();
    assert!(
        overlay.is_some(),
        "the nested model pass needs an active overlay"
    );
    let live = CancellationToken::new();
    let open = CancellationToken::new();
    let GoNativePointRequestOpen::Ready(mut control) =
        GoNativePointRequest::open(go, overlay.clone(), &open).unwrap()
    else {
        panic!("control must open")
    };
    let GoPointContextRead::Ready(context) = control.file_context(CALLER, &live).unwrap() else {
        panic!("control context must load")
    };
    assert!(
        !context.selected_imports.is_empty(),
        "the fixture must actually read a source-less Go import"
    );
    drop(control);
    for stage in [1, 2] {
        let opening = CancellationToken::new();
        let GoNativePointRequestOpen::Ready(mut request) =
            GoNativePointRequest::open(go, overlay.clone(), &opening).unwrap()
        else {
            panic!("request must open")
        };
        arm_go_import_cancel_for_test(stage, opening.clone());
        assert!(
            matches!(
                request.file_context(CALLER, &live).unwrap(),
                GoPointContextRead::Cancelled
            ),
            "stage {stage}"
        );
        assert_eq!(
            go_import_cancel_hits_for_test(),
            1,
            "stage {stage} must hit its actual import boundary"
        );
        assert_eq!(
            go_import_model_hits_for_test(),
            0,
            "cancellation must precede model fallback"
        );
        assert!(opening.is_cancelled());
        assert!(!live.is_cancelled());
        assert!(request.files.is_empty());
        assert!(request.file_context_reads.is_empty());
    }
}

/// A workspace with published interiors and no Go unit summary, and the call
/// target of `helper()` before and after that preparation. The batch that
/// answers it is the one the selected-lines graph asks.
fn interiors_only_workspace() -> (
    BuiltInlineTestProject,
    brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
    [DefinitionLookupOutcome; 2],
) {
    use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest;
    use brokk_bifrost_analysis::analyzer::{QueryScope, ResolutionEnsureOutcome};

    let source = "package consumer\n\nfunc F() { helper() }\n";
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/native\n\ngo 1.22\n")
        .file(CALLER, source)
        .file(
            "consumer/helper.go",
            "package consumer\n\nfunc helper() {}\n",
        )
        .build();
    let mut config = AnalyzerConfig::default();
    config.go.dependency_discovery.mode = GoDependencyDiscoveryMode::Disabled;
    let workspace = fixture.workspace_analyzer(config);
    let analyzer = workspace.analyzer();
    let lookup = || {
        let start = source.find("helper").unwrap();
        let scope = AnalyzerQueryScope::new(analyzer);
        let mut outcomes =
            crate::analyzer::usages::get_definition::go::resolve_definition_call_target_batch(
                analyzer,
                scope.token(),
                vec![DefinitionLookupRequest {
                    file: fixture.file(CALLER),
                    line: None,
                    column: None,
                    start_byte: Some(start),
                    end_byte: Some(start + "helper".len()),
                }],
                fixture.file(CALLER),
                Arc::from(source),
                None,
                &mut Default::default(),
            );
        assert_eq!(outcomes.len(), 1);
        outcomes.remove(0).outcome
    };
    let unprepared = lookup();
    let token = CancellationToken::new();
    let go = resolve_analyzer::<GoAnalyzer>(analyzer).unwrap();
    let outcome = GoNativePointRequest::ensure_forward(go, &token, &token).unwrap();
    assert!(
        matches!(outcome, ResolutionEnsureOutcome::Ready(_)),
        "{outcome:?}"
    );
    let prepared = lookup();
    assert!(
        matches!(
            GoNativePointRequest::open(go, None, &token).unwrap(),
            GoNativePointRequestOpen::Unavailable {
                kind: "resolution_not_prepared",
                ..
            }
        ),
        "neither the preparation nor the lookup may build unit summaries"
    );
    (fixture, workspace, [unprepared, prepared])
}

#[test]
fn forward_call_target_needs_interiors_and_no_unit_summary() {
    let (_fixture, _workspace, [unprepared, prepared]) = interiors_only_workspace();
    assert_eq!(unprepared.status, DefinitionLookupStatus::Unavailable);
    assert!(unprepared.definitions.is_empty(), "{unprepared:?}");
    assert_eq!(
        unprepared.diagnostics[0].kind, "native_unavailable",
        "{unprepared:?}"
    );
    assert_eq!(
        prepared.status,
        DefinitionLookupStatus::Resolved,
        "{prepared:?}"
    );
    assert_eq!(prepared.definitions.len(), 1, "{prepared:?}");
    assert_eq!(
        prepared.definitions[0].fq_name(),
        "example.test/native/consumer.helper"
    );
}

#[test]
#[should_panic(expected = "runtime Go summary read without established readiness")]
fn forward_request_refuses_a_reverse_read() {
    let (fixture, workspace, _) = interiors_only_workspace();
    let go = resolve_analyzer::<GoAnalyzer>(workspace.analyzer()).unwrap();
    let file = fixture.file("consumer/helper.go");
    let token = CancellationToken::new();
    let GoNativePointRequestOpen::Ready(request) =
        GoNativePointRequest::open_forward_for_file(go, &file, None, &token).unwrap()
    else {
        panic!("a forward request needs only interiors");
    };
    let target = go.declarations(&file).into_iter().next().unwrap();
    let _candidates = request.reverse_candidates_for_test(&target, &token);
}

#[test]
fn local_binding_follows_go_implicit_block_scopes() {
    // `/*Uk*/` marks a use and `/*Bk*/` the binder it must resolve to; a use
    // whose key has no binder must resolve to no local binding at all.
    let cases = [
        // A receive `:=` binds in its clause body; a receive `=` does not bind.
        "select { case /*B1*/x := <-ch: _ = /*U1*/x }",
        "var /*B1*/x int; select { case x = <-ch: _ = /*U1*/x }",
        // The type-switch alias binds in each case body, not in its own value.
        "switch /*B1*/q := v.(type) { case int: _ = /*U1*/q; default: _ = /*U1*/q }",
        "switch q := /*U1*/q.(type) { case int: }",
        "var /*B1*/q any; switch q := /*U1*/q.(type) { case int: }",
        // A right-hand side never sees the binder it initializes.
        "/*B1*/x := 1; if /*B2*/x := /*U1*/x; c { _ = /*U2*/x }",
        "/*B1*/x := ch; select { case x := <-/*U1*/x: }",
        // Each if header is a block that reaches its else-if and else branches
        // and nothing after the chain.
        "/*B0*/x := 0; if /*B1*/x := 1; c { _ = /*U1*/x } else if /*B2*/y := 2; c { \
         _ = /*U1*/x; _ = /*U2*/y } else { _ = /*U1*/x; _ = /*U2*/y }; \
         _ = /*U0*/x; _ = /*U9*/y",
        // For, switch and if headers do not outlive their statement.
        "/*B0*/i := 5; for i := 0; i < 3; i++ { _ = i }; _ = /*U0*/i",
        "for i := 0; i < 3; i++ { }; _ = /*U9*/i",
        "/*B0*/z := 1; switch z := 2; { case c: _ = z }; _ = /*U0*/z",
        "if h := 1; c { }; _ = /*U9*/h",
        // A range `=` assigns and a range `:=` binds in the for statement.
        "var /*B0*/r int; for r = range s { _ = /*U0*/r }",
        "for _, /*B1*/r := range s { _ = /*U1*/r }; _ = /*U9*/r",
        // Clause bodies are blocks: a sibling clause and the code after the
        // switch or select see the outer variable only.
        "/*B0*/w := 1; switch n { case 1: /*B1*/w := 2; _ = /*U1*/w; case 2: _ = /*U0*/w }; \
         _ = /*U0*/w",
        "/*B0*/w := 1; select { case <-ch: /*B1*/w := 2; _ = /*U1*/w; default: _ = /*U0*/w }; \
         _ = /*U0*/w",
        "select { case <-ch: t := 2; _ = t; default: _ = /*U9*/t }",
        // A function literal parameter, variadic parameter or named result
        // shadows every binder outside the literal's body; locals declared in
        // the body still outrank it.
        "switch x := v.(type) { case int: _ = func(/*B1*/x int) { _ = /*U1*/x }; _ = x }",
        "select { case x := <-ch: _ = func(/*B1*/x int) { _ = /*U1*/x }; _ = x }",
        "x := 1; _ = func(/*B1*/x int) { _ = /*U1*/x }; _ = x",
        "x := 1; _ = func(/*B1*/x ...int) { _ = /*U1*/x }",
        "x := 1; _ = func() (/*B1*/x int) { _ = /*U1*/x; return }",
        "x := 1; _ = func(x int) { { /*B1*/x := 2; _ = /*U1*/x } }",
        "/*B0*/x := 1; _ = func(x int) { }; _ = /*U0*/x",
        "_ = func(x Outer) { _ = func() (/*B1*/x Inner) { _ = /*U1*/x.Tag; return } }",
        "_ = func(a, /*B1*/x int) { _ = /*U1*/x }",
        "_ = func(cb func(x Wrong)) { _ = /*U9*/x }",
        "/*B1*/x := 1; _ = func() { _ = /*U1*/x }",
    ];
    for body in cases {
        let marked =
            format!("package p\nfunc f(ch chan int, v any, c bool, s []int, n int) {{ {body} }}\n");
        let mut source = String::new();
        let mut uses = Vec::new();
        let mut binders = std::collections::HashMap::new();
        let mut rest = marked.as_str();
        while let Some(at) = rest.find("/*") {
            let marker = &rest[at..];
            let kind = marker.as_bytes().get(2).copied();
            let key = marker.as_bytes().get(3).copied();
            if let (Some(kind @ (b'U' | b'B')), Some(key), true) =
                (kind, key, marker[4..].starts_with("*/"))
            {
                source.push_str(&rest[..at]);
                if kind == b'U' {
                    uses.push((key, source.len()));
                } else {
                    binders.insert(key, source.len());
                }
                rest = &marker[6..];
            } else {
                source.push_str(&rest[..at + 2]);
                rest = &marker[2..];
            }
        }
        source.push_str(rest);
        let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(&source).unwrap();
        for (key, start) in uses {
            let length = source[start..]
                .find(|character: char| !character.is_alphanumeric())
                .unwrap();
            let identifier = tree
                .root_node()
                .descendant_for_byte_range(start, start + length)
                .unwrap();
            assert_eq!(identifier.kind(), "identifier", "{source}");
            let found = go_point_binding_for_identifier(identifier, identifier, &source)
                .map(|(binder, _)| binder.start_byte());
            assert_eq!(
                found,
                binders.get(&key).copied(),
                "use {} at byte {start} in {source}",
                key as char
            );
        }
    }
}

#[test]
fn receiver_anchor_uses_the_scope_of_the_initializer() {
    for ty in ["interface{ Make() R }", "Outer"] {
        let source = format!(
            "package p\nfunc f(x {ty}) {{ r := x.Make(); select {{ case x := <-ch: _ = x; _ = r.M() }} }}"
        );
        let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(&source).unwrap();
        let site = member_site(&source, "r", "M");
        let anchor = go_point_receiver_anchor(&site, &tree, &source).unwrap();
        if ty == "Outer" {
            assert_eq!(anchor.owner_type_name.as_deref(), Some("Outer"));
        } else {
            assert_eq!(
                anchor.binding.unwrap().declaration_start_byte,
                source.find("x interface").unwrap()
            );
        }
    }
}

#[test]
fn named_result_binds_without_a_declared_type() {
    let source =
        "package p\nfunc f() (out T) { type T struct{ Field int }; _ = out.Field; return }";
    let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(source).unwrap();
    let start = source.find("out.Field").unwrap();
    let identifier = tree
        .root_node()
        .descendant_for_byte_range(start, start + "out".len())
        .unwrap();
    let (binder, ty) =
        go_point_parameter_binding_for_identifier(identifier, identifier, source).unwrap();
    assert_eq!(binder.start_byte(), source.find("out T").unwrap());
    assert!(ty.is_none(), "{ty:?}");
    assert_eq!(
        go_point_expression_type_name(identifier, identifier, source),
        None
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22521: Go point requests reported missing context after cancellation"
)]
fn go_late_stop_point_missing_context() {
    use crate::analyzer::go::arm_cancel_at;
    let (project, go) = fixture("package caller\n");
    let file = project.file("missing.go");
    let token = CancellationToken::new();
    let open = || GoNativePointRequest::open_for_file(&go, &file, None, &token).unwrap();
    assert!(matches!(
        open(),
        GoNativePointRequestOpen::Unavailable {
            kind: "native_context_unavailable",
            ..
        }
    ));
    let guard = arm_cancel_at("bind_context", &token);
    let result = open();
    guard.assert_fired();
    assert!(matches!(result, GoNativePointRequestOpen::Cancelled));

    let opening = CancellationToken::new();
    let GoNativePointRequestOpen::Ready(request) =
        GoNativePointRequest::open(&go, None, &opening).unwrap()
    else {
        panic!("expected selected Go request")
    };
    let caller = CancellationToken::new();
    assert!(
        request
            .import_diagnostic_view(&file, &caller)
            .unwrap()
            .is_none()
    );
    let guard = arm_cancel_at("diagnostic_context", &opening);
    let result = request.import_diagnostic_view(&file, &caller);
    guard.assert_fired();
    assert!(matches!(result,Err(error) if error.is_cancelled()));
}

#[test]
#[hardwon(
    "#23506: an unconstrained Go caller resolved a build-constrained peer as complete in source inventory"
)]
fn go_source_inventory_constrained_peer() {
    use crate::analyzer::go::native_outgoing::GoNativeCallRelationProvider;
    use brokk_bifrost_analysis::analyzer::usages::call_relations::{
        CallRelationProvider, test_support::generous_limits,
    };
    use brokk_bifrost_core::analyzer::usages::model::UsageProof;

    let callers = [
        (
            "p/a.go",
            "package p\nfunc Caller(){ Plain(); Win(); Gen() }\n",
        ),
        (
            "q/q.go",
            "package q\nimport pkg \"example.test/m/p\"\nfunc Caller(){ pkg.Plain(); pkg.Win(); pkg.Gen() }\n",
        ),
        (
            "dot/d.go",
            "package dot\nimport . \"example.test/m/p\"\nfunc Caller(){ Plain(); Win(); Gen() }\n",
        ),
    ];
    let mut project = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/m\n\ngo 1.22\n")
        .file("p/b.go", "package p\nfunc Plain(){}\n")
        .file("p/a_windows.go", "package p\nfunc Win(){}\n")
        .file("p/gen.go", "//go:build ignore\n\npackage p\nfunc Gen(){}\n");
    for (path, source) in callers {
        project = project.file(path, source);
    }
    let fixture = project.build();
    let mut config = AnalyzerConfig::default();
    config.go.dependency_discovery.mode = GoDependencyDiscoveryMode::Disabled;
    let (go, _store) = crate::test_support::go_discovery_analyzer(fixture.project_dyn(), config);
    for (path, source) in callers {
        let file = fixture.file(path);
        let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(source).unwrap();
        let caller = go
            .declarations(&file)
            .into_iter()
            .find(|u| u.identifier() == "Caller")
            .unwrap();
        let outgoing = GoNativeCallRelationProvider.outgoing(&go, &caller, generous_limits(), None);
        assert_eq!(outgoing.sites.len(), 3, "{outgoing:?}");
        for (name, target, status, proof) in [
            (
                "Plain",
                "p/b.go",
                DefinitionLookupStatus::Resolved,
                UsageProof::Proven,
            ),
            (
                "Win",
                "p/a_windows.go",
                DefinitionLookupStatus::Incomplete,
                UsageProof::Unproven,
            ),
            (
                "Gen",
                "p/gen.go",
                DefinitionLookupStatus::Incomplete,
                UsageProof::Unproven,
            ),
        ] {
            let mut site = site_for(source, name);
            site.path = path.into();
            let answer = complete_with_evidence(resolve_go_definition_with_evidence_bounded(
                BoundedReceiverQuery {
                    analyzer: &go,
                    file: &file,
                    source,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                },
                || {},
            ));
            let native = answer.native_resolution.unwrap();
            assert_eq!(
                native.completion == ResolutionCompletion::Complete,
                proof == UsageProof::Proven,
                "{path} {name}: {:?}",
                answer.outcome
            );
            assert_eq!(answer.outcome.status, status, "{path} {name}");
            let [definition] = answer.outcome.definitions.as_slice() else {
                panic!("{path} {name}: {:?}", answer.outcome)
            };
            assert_eq!(definition.source(), &fixture.file(target));
            let call = outgoing
                .sites
                .iter()
                .find(|call| call.callee_range.start_byte == site.focus_start_byte)
                .unwrap();
            assert_eq!(&call.callee, definition);
            assert_eq!(call.proof, proof, "{path} {name}");
        }
    }
}

#[test]
#[hardwon(
    "#20492: an ignored Go caller saw every unrelated ignored file in its package and answered as complete"
)]
fn go_ignored_caller_sees_production_peers_and_itself_only() {
    if !go_toolchain_available() {
        return;
    }
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoPreparedImportContextOutcome;
    let active = "package p\nfunc Active() {}\nfunc prod() { Active(); Ignored(); Gen() }\n";
    let ignored = "//go:build windows\n\npackage p\nfunc Ignored() {}\nfunc check() { Active(); Ignored(); Gen() }\n";
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/ignored\n\ngo 1.22\n")
        .file("p/active.go", active)
        .file(
            "p/holder.go",
            "package p\ntype Holder struct { Field int }\n",
        )
        .file("p/ignored.go", ignored)
        .file(
            "p/gen.go",
            "//go:build ignore\n\npackage p\nfunc Gen() {}\n",
        )
        .file(
            "p/i_windows_test.go",
            "package p\nfunc internal() { Active() }\n",
        )
        .file(
            "p/e_windows_test.go",
            "package p_test\nimport \"example.test/ignored/p\"\nfunc external() { p.Active() }\n",
        )
        .build();
    let mut config = AnalyzerConfig::default();
    config.go.dependency_discovery.goos = Some("linux".into());
    config.go.dependency_discovery.goarch = Some("amd64".into());
    let analyzer = GoAnalyzer::new_with_config(fixture.project_dyn(), config);
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    crate::analyzer::go::activate_go_tool_context_for_test(&fixture, &analyzer);
    let cancellation = CancellationToken::new();
    let GoNativePointRequestOpen::Ready(mut request) =
        GoNativePointRequest::open(&analyzer, None, &cancellation).unwrap()
    else {
        panic!("selected point operation");
    };
    let (operation, context_id) = request.oracle_for_test("p/active.go");
    let mount = |path: &str| {
        operation
            .mount_table()
            .mount_for_path("go", path)
            .unwrap()
            .unwrap_or_else(|| panic!("{path} is mounted"))
            .ordinal()
            .get()
    };
    let (active_mount, ignored_mount, gen_mount) = (
        mount("p/active.go"),
        mount("p/ignored.go"),
        mount("p/gen.go"),
    );
    let resolve = |caller: &str, source: &str, name: &str| {
        let start = source.rfind(name).unwrap();
        operation
            .go_resolve_reference_in_caller_for_test(
                context_id,
                caller,
                start,
                start + name.len(),
                &cancellation,
            )
            .unwrap()
            .unwrap_or_default()
            .iter()
            .filter_map(|target| target.ordinal())
            .collect::<Vec<_>>()
    };
    for (path, role) in [
        ("p/ignored.go", "ignored"),
        ("p/gen.go", "ignored"),
        ("p/i_windows_test.go", "ignored"),
        ("p/e_windows_test.go", "ignored"),
    ] {
        let unit = operation
            .go_package_stage_unit_for_path(context_id, path, &cancellation)
            .unwrap();
        assert_eq!(
            unit.map(|unit| unit.source_role),
            (!path.ends_with("_test.go")).then(|| role.to_owned()),
            "{path}"
        );
    }
    assert_eq!(resolve("p/ignored.go", ignored, "Active"), [active_mount]);
    assert_eq!(resolve("p/ignored.go", ignored, "Ignored"), [ignored_mount]);
    assert_eq!(
        resolve("p/ignored.go", ignored, "Gen"),
        Vec::<u32>::new(),
        "an unrelated ignored file must not join an ignored caller's package"
    );
    assert_eq!(resolve("p/active.go", active, "Active"), [active_mount]);
    for name in ["Ignored", "Gen"] {
        let targets = resolve("p/active.go", active, name);
        assert!(
            !targets.contains(&ignored_mount) && !targets.contains(&gen_mount),
            "production caller resolved ignored {name}: {targets:?}"
        );
    }
    for path in ["p/i_windows_test.go", "p/e_windows_test.go"] {
        assert!(
            matches!(
                operation
                    .go_file_import_context(context_id, path, &cancellation)
                    .unwrap(),
                GoPreparedImportContextOutcome::Unavailable
            ),
            "{path}: an excluded test file cannot borrow the production package"
        );
    }
    let anchor = |caller: &str| {
        operation
            .go_point_receiver_type_anchor(
                context_id,
                caller,
                0,
                "Holder",
                "Field",
                "Run",
                &cancellation,
            )
            .unwrap()
    };
    assert!(anchor("p/active.go").is_some(), "production caller anchors");
    assert!(anchor("p/gen.go").is_none(), "ignored caller anchored");
    assert!(anchor("p/ignored.go").is_none(), "ignored caller anchored");
    for (path, complete) in [("p/active.go", true), ("p/ignored.go", false)] {
        let GoPreparedImportContextOutcome::Ready(prepared) = operation
            .go_file_import_context(context_id, path, &cancellation)
            .unwrap()
        else {
            panic!("{path}: prepared import context")
        };
        let completion = prepared.context.inventory_completion();
        assert_eq!(
            completion == &ResolutionCompletion::Complete,
            complete,
            "{path}: {completion:?}"
        );
    }
}

#[test]
#[hardwon(
    "#23564: an ignored-role Go hierarchy read admitted declarations from unrelated ignored files (go_type_supports reported Supported)"
)]
fn go_hierarchy_rejects_ignored_callers() {
    use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
    use brokk_bifrost_resolution::operation::go::{GoHierarchyDefinitionMatch, GoTypeSupport};
    if !go_toolchain_available() {
        return;
    }
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/ignored\n\ngo 1.22\n")
        .file(
            "p/active.go",
            "package p\ntype I interface{ Run() }\ntype A struct{}\nfunc (A) Run(){}\n",
        )
        .file(
            "p/win.go",
            "//go:build windows\n\npackage p\ntype W struct{}\nfunc (W) Run(){}\n",
        )
        .file(
            "p/gen.go",
            "//go:build ignore\n\npackage p\ntype G struct{}\nfunc (G) Run(){}\n",
        )
        .build();
    let mut config = AnalyzerConfig::default();
    config.go.dependency_discovery.goos = Some("linux".into());
    config.go.dependency_discovery.goarch = Some("amd64".into());
    let analyzer = GoAnalyzer::new_with_config(fixture.project_dyn(), config);
    crate::analyzer::go::prepare_go_for_test(&analyzer);
    crate::analyzer::go::activate_go_tool_context_for_test(&fixture, &analyzer);
    let token = CancellationToken::new();
    let paths = ["p/active.go", "p/win.go", "p/gen.go"];
    let units = paths
        .iter()
        .flat_map(|p| analyzer.declarations(&fixture.file(p)))
        .collect::<Vec<_>>();
    let GoNativePointRequestOpen::Ready(mut request) =
        GoNativePointRequest::open(&analyzer, None, &token).unwrap()
    else {
        panic!("selected point operation")
    };
    let (op, context) = request.oracle_for_test(paths[0]);
    let session = ResolutionSession::unbounded();
    let id = |name: &str| {
        let unit = units.iter().find(|u| u.short_name() == name).unwrap();
        match op
            .go_hierarchy_definition_match(unit, &token, &session)
            .unwrap()
        {
            GoHierarchyDefinitionMatch::Found(id) => id,
            other => panic!("{name}: {other:?}"),
        }
    };
    let reason = "Go hierarchy caller is excluded by the selected build";
    for (name, expected) in [
        ("W", GoTypeSupport::Unsupported),
        ("G", GoTypeSupport::Unsupported),
        ("A", GoTypeSupport::Supported),
    ] {
        let target = id(name);
        assert_eq!(
            op.go_type_supports(context, "go", target, &token).unwrap(),
            expected,
            "{name}"
        );
        assert_eq!(
            op.go_type_supports(context, "ignored", target, &token)
                .unwrap(),
            GoTypeSupport::Open,
            "{name}"
        );
    }
    let production = op
        .go_direct_subtypes(context, "go", id("I"), &token, &session)
        .unwrap();
    assert_eq!(production.open, [id("A")]);
    let sub = op
        .go_direct_subtypes(context, "ignored", id("I"), &token, &session)
        .unwrap();
    assert_eq!(sub.open_reasons, [reason]);
    assert!(sub.edges.is_empty() && sub.ambiguous.is_empty() && sub.open.is_empty());
    assert_eq!(
        op.go_forward_package_census(context, "ignored", None, &token, &session)
            .unwrap(),
        Some(reason)
    );
    let scan = op
        .go_forward_empty_interface_scan(context, "ignored", &token, &session)
        .unwrap();
    assert!(!scan.complete);
    assert_eq!(scan.open_reasons, [reason]);
    let parents = op
        .go_direct_supertypes_with_scan(context, "ignored", id("W"), &scan, &token, &session)
        .unwrap();
    assert!(parents.parents.is_empty() && !parents.forward_satisfaction_enumerated);
    assert_eq!(parents.open_reasons, [reason]);
    assert_eq!(parents.forward_open_reasons, [reason]);
    let family = op
        .visit_go_native_method_family(context, "ignored", id("I.Run"), &token, &session, |_, _| {
            panic!("published ignored family")
        })
        .unwrap();
    for direction in [family.implements, family.implemented_by] {
        assert!(direction.methods.is_empty());
        assert_eq!(direction.open_reasons, [reason]);
    }
}
