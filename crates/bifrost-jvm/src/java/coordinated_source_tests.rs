use brokk_bifrost_core::analyzer::model::StructuredImportPathKind;
use brokk_bifrost_core::analyzer::parsed_file::ParsedFile;
use brokk_bifrost_core::analyzer::resolution_facts::{
    BindingProjectionKind, ResolutionBinderKind, ResolutionGapFact, ResolutionGapKind,
    ResolutionIdentifierRole, ResolutionImportRouteKind, ResolutionNamespace, ResolutionScopeKind,
    ResolutionSiteKind, ResolutionTypeTransferKind,
};
use brokk_bifrost_core::analyzer::source_facts::{SourceDeclarationId, SourceOccurrenceProvenance};
use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;
use brokk_bifrost_core::analyzer::{ProjectFile, Range};
use tree_sitter::{Node, Tree};

use brokk_bifrost_test_macros::hardwon;

use super::declarations::parse_java_file;
use super::test_support::source_facts;

fn parse(source: &str) -> (ParsedFile, Tree) {
    let tree = super::declarations::parse_tree(source).expect("Java source parses");
    let file = ProjectFile::new(
        std::env::current_dir()
            .expect("current directory")
            .join("java-coordinated-source-tests"),
        "src/Fixture.java",
    );
    let parsed = parse_java_file(&file, source, &tree);
    (parsed, tree)
}

#[test]
#[hardwon(
    "#5701: a suppressed cast or qualified assignment orphaned an anonymous allocation result"
)]
fn suppressed_anonymous_allocations_publish_their_synthetic_body_identities() {
    let source = r#"
class Holder {
    Object value;
    void assign() {
        this.value = new Object() { int assigned() { return 1; } };
    }
    Object cast() {
        return (Runnable) new Runnable() { public void run() {} };
    }
}
"#;
    let (parsed, _tree) = parse(source);
    let facts = &parsed.resolution_facts;
    let synthetic_declarations = facts
        .identifiers
        .iter()
        .filter(|identifier| {
            identifier.role == ResolutionIdentifierRole::Declaration
                && identifier.namespace == ResolutionNamespace::Type
                && facts.names[identifier.name.index()]
                    .spelling
                    .starts_with("$anon$")
        })
        .collect::<Vec<_>>();
    assert_eq!(
        synthetic_declarations.len(),
        2,
        "a suppressed enclosing expression must still preserve each anonymous allocation identity: \
         {synthetic_declarations:?}"
    );
    for declaration in synthetic_declarations {
        let reference = facts
            .identifiers
            .iter()
            .find(|identifier| {
                identifier.role == ResolutionIdentifierRole::Reference
                    && identifier.namespace == ResolutionNamespace::Type
                    && identifier.name == declaration.name
                    && facts.reference_owners.iter().any(|owner| {
                        owner.reference == identifier.site && owner.owner == Some(declaration.site)
                    })
            })
            .unwrap_or_else(|| {
                panic!(
                    "anonymous allocation identity {:?} has no synthetic body reference",
                    declaration
                )
            });
        let identity = facts
            .binding_projections
            .iter()
            .find(|projection| {
                projection.reference == reference.site
                    && projection.kind == BindingProjectionKind::TargetTypeIdentity
            })
            .map(|projection| projection.output)
            .expect("anonymous allocation identity must bind a type slot");
        assert!(
            facts.type_transfers.iter().any(|transfer| {
                transfer.input == identity
                    && transfer.kind == ResolutionTypeTransferKind::Construction
            }),
            "anonymous allocation identity must supply the allocation result type"
        );
    }
}

fn named_node<'tree>(
    root: Node<'tree>,
    source: &str,
    kind: &str,
    name: &str,
    ordinal: usize,
) -> Node<'tree> {
    let matches = super::test_support::named_nodes(root, source, kind, name);
    *matches
        .get(ordinal)
        .unwrap_or_else(|| panic!("missing {kind} {name:?} occurrence {ordinal}"))
}

fn declaration_for_node(parsed: &ParsedFile, node: Node<'_>) -> SourceDeclarationId {
    super::test_support::source_declaration_for_node(
        parsed,
        node,
        parsed
            .source_declaration_units
            .iter()
            .map(|(declaration, _)| *declaration),
    )
}

fn assert_primary_declaration_span(parsed: &ParsedFile, node: Node<'_>) -> SourceDeclarationId {
    let declaration = declaration_for_node(parsed, node);
    let facts = source_facts(parsed);
    let row = facts.occurrences.declaration(declaration);
    let occurrence = facts.occurrences.occurrence(row.occurrence);
    assert_eq!(
        occurrence.provenance,
        SourceOccurrenceProvenance::PrimaryNode
    );
    assert_eq!(
        Range {
            start_byte: node.start_byte(),
            end_byte: node.end_byte(),
            start_line: node.start_position().row + 1,
            end_line: node.end_position().row + 1,
        },
        occurrence.range,
        "display declaration span must be the live AST node span"
    );
    declaration
}

fn assert_native_site_occurrences_are_dense(parsed: &ParsedFile) {
    let facts = source_facts(parsed);
    assert_eq!(
        facts.native_site_occurrences.len(),
        parsed.resolution_facts.sites.len(),
        "every native site has one canonical occurrence"
    );
    for (index, (site, occurrence_id)) in parsed
        .resolution_facts
        .sites
        .iter()
        .zip(&facts.native_site_occurrences)
        .enumerate()
    {
        assert_eq!(site.id.index(), index, "native site ids are dense");
        let occurrence = facts.occurrences.occurrence(*occurrence_id);
        assert_eq!(site.start_byte, occurrence.range.start_byte);
        assert_eq!(site.end_byte, occurrence.range.end_byte);
    }
}

#[test]
fn declarations_share_exact_source_ids_across_native_and_display_projections() {
    let source = r#"class Box {
    int first, second;
    Box() {}
    Box(int value) {}
    void run() {}
    void run(int value) {}
}
record Point(int x, String y) {}
enum Mode { FAST, SLOW { void custom() {} } }
"#;
    let (parsed, tree) = parse(source);
    let root = tree.root_node();
    let mut display_ids = Vec::new();
    for (kind, name, ordinal) in [
        ("class_declaration", "Box", 0),
        ("variable_declarator", "first", 0),
        ("variable_declarator", "second", 0),
        ("constructor_declaration", "Box", 0),
        ("constructor_declaration", "Box", 1),
        ("method_declaration", "run", 0),
        ("method_declaration", "run", 1),
        ("record_declaration", "Point", 0),
        ("formal_parameter", "x", 0),
        ("formal_parameter", "y", 0),
        ("enum_declaration", "Mode", 0),
        ("enum_constant", "FAST", 0),
        ("enum_constant", "SLOW", 0),
        ("method_declaration", "custom", 0),
    ] {
        let node = named_node(root, source, kind, name, ordinal);
        let record_header_formal = kind == "formal_parameter"
            && node
                .parent()
                .and_then(|list| list.parent())
                .is_some_and(|owner| owner.kind() == "record_declaration");
        display_ids.push((
            kind,
            name,
            assert_primary_declaration_span(&parsed, node),
            record_header_formal,
        ));
    }

    let facts = source_facts(&parsed);
    let native_ids = facts
        .native_declaration_sources
        .iter()
        .map(|(_, declaration)| *declaration)
        .collect::<std::collections::HashSet<_>>();
    // #6291: record headers now supply source-linked canonical formals.
    for (kind, name, declaration, record_header_formal) in &display_ids {
        let native_expected = *kind != "formal_parameter" || *record_header_formal;
        assert_eq!(
            native_ids.contains(declaration),
            native_expected,
            "native/display source-link expectation for {kind} {name}"
        );
    }
    assert_native_site_occurrences_are_dense(&parsed);
}

#[test]
#[hardwon("52fa45bf1e4f: local record components were counted as enclosing callable parameters")]
fn nested_class_callables_have_captured_parameter_shapes() {
    let source = "class Sample { Object f(int x) { if (x == 1) { record R(int component) {} class Local { int local(int value) { return value; } } return new Object() { int anonymous(int value) { return value; } }; } else { enum E { A { int enumBody(int value) { return value; } } } class Local { int local(int value) { return value; } } return E.A; } } }";
    let (parsed, _) = parse(source);

    // The record component belongs only to R's implicit canonical constructor.
    // The other five parameters belong to methods the native walk enters,
    // including local, anonymous, and enum-constant class bodies. In particular,
    // f keeps exactly its written parameter x, never the local record component.
    // The classes that write no constructor supply default constructors, which
    // have signatures of their own and no parameters.
    let facts = &parsed.resolution_facts;
    assert_eq!(
        facts
            .callable_signatures
            .iter()
            .filter(|signature| facts.sites[signature.callable.index()].kind
                == ResolutionSiteKind::CallableDeclaration)
            .count(),
        6 // Five written methods and R's implicit component accessor (JLS 8.10.3).
    );
    assert_eq!(facts.callable_parameters.len(), 6);
    let declaration = |spelling: &str, namespace| {
        facts
            .identifiers
            .iter()
            .find(|identifier| {
                identifier.role == ResolutionIdentifierRole::Declaration
                    && identifier.namespace == namespace
                    && facts.names[identifier.name.index()].spelling == spelling
            })
            .expect("named declaration")
            .site
    };
    let record = declaration("R", ResolutionNamespace::Type);
    let constructor = facts
        .member_owners
        .iter()
        .find(|member| {
            member.owner == record
                && facts.sites[member.member.index()].kind
                    == ResolutionSiteKind::ConstructorDeclaration
        })
        .expect("R has its implicit canonical constructor")
        .member;
    let parameters = |callable| {
        facts
            .callable_parameters
            .iter()
            .filter(move |parameter| parameter.callable == callable)
            .map(|parameter| parameter.parameter)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        parameters(constructor),
        vec![
            facts
                .binders
                .iter()
                .find(|binder| {
                    binder.kind == ResolutionBinderKind::Parameter
                        && facts.identifiers.iter().any(|identifier| {
                            identifier.site == binder.declaration
                                && facts.names[identifier.name.index()].spelling == "component"
                        })
                })
                .expect("the canonical formal has its own parameter binder")
                .declaration
        ]
    );
    assert_eq!(
        parameters(declaration("f", ResolutionNamespace::Callable)),
        vec![declaration("x", ResolutionNamespace::Value)]
    );
}

#[test]
fn package_identity_shares_structured_path_with_native_segments() {
    let source =
        "@Anno(value=) package p /* package */ . q; import p /* import */ . Target; class A {}";
    let (parsed, _) = parse(source);
    let (second_parse, _) = parse(source);
    assert_eq!(parsed.package_name, "p.q");
    assert_eq!(
        parsed.resolution_facts, second_parse.resolution_facts,
        "directive facts must remain deterministic"
    );
    assert_eq!(parsed.imports.len(), 1);
    assert_eq!(
        parsed.imports[0]
            .path
            .as_ref()
            .expect("structured import path")
            .segments,
        vec!["p", "Target"]
    );

    let facts = &parsed.resolution_facts;
    assert_eq!(facts.packages.len(), 1);
    let package = facts.packages[0];
    let package_declaration = package
        .declaration
        .expect("valid package path keeps its native declaration");
    let package_site = facts.sites[package_declaration.index()];
    assert_eq!(
        &source[package_site.start_byte..package_site.end_byte],
        "@Anno(value=) package p /* package */ . q;"
    );
    assert!(
        !facts.gaps.iter().any(|gap| gap.site == package_declaration
            && gap.kind == ResolutionGapKind::UnsupportedRoute)
    );
    assert_eq!(
        facts
            .package_segments
            .iter()
            .map(|segment| facts.name(segment.name))
            .collect::<Vec<_>>(),
        vec!["p", "q"]
    );

    assert_eq!(facts.import_routes.len(), 1);
    let route = facts.import_routes[0];
    assert_eq!(
        facts.name(route.bound_name.expect("single-type bound name")),
        "Target"
    );
    assert_eq!(
        facts
            .import_route_segments
            .iter()
            .map(|segment| (segment.ordinal, facts.name(segment.name)))
            .collect::<Vec<_>>(),
        vec![(0, "p"), (1, "Target")]
    );

    let annotation = facts
        .sites
        .iter()
        .find(|site| &source[site.start_byte..site.end_byte] == "@Anno(value=)")
        .expect("package annotation site");
    assert!(facts.gaps.contains(&ResolutionGapFact::new(
        annotation.id,
        ResolutionGapKind::MalformedSyntax
    )));
}

#[test]
fn recovered_package_header_keeps_complete_paths() {
    use super::imports::{JavaPackageHeader, classify_package_header, parse_package_syntax};

    for (source, expected_header, expected_package, expected_segments) in [
        (
            "package app\npublic class W {}",
            JavaPackageHeader::Valid,
            "app",
            vec!["app"],
        ),
        // A missing terminator followed by a top-level block is recovery.
        (
            "package a\n{ }",
            JavaPackageHeader::MalformedUnknown,
            "",
            vec![],
        ),
        (
            "package a\n/*comment*/ { }",
            JavaPackageHeader::MalformedUnknown,
            "",
            vec![],
        ),
        ("package app", JavaPackageHeader::Valid, "app", vec!["app"]),
        // The ERROR is after the complete `app.x` path; it does not alter it.
        (
            "package app.x junk; public class W {}",
            JavaPackageHeader::Valid,
            "app.x",
            vec!["app", "x"],
        ),
        (
            "package ${package}.x; public class W {}",
            JavaPackageHeader::MalformedUnknown,
            "",
            vec![],
        ),
        (
            "package ${package}; public class W {}",
            JavaPackageHeader::MalformedUnknown,
            "",
            vec![],
        ),
        (
            "package app.x.; public class W {}",
            JavaPackageHeader::MalformedUnknown,
            "",
            vec![],
        ),
        (
            "package app x.y; public class W {}",
            JavaPackageHeader::MalformedUnknown,
            "",
            vec![],
        ),
    ] {
        let (parsed, tree) = parse(source);
        let package = tree
            .root_node()
            .named_child(0)
            .expect("package declaration");
        assert_eq!(package.kind(), "package_declaration", "{source}");
        let syntax = parse_package_syntax(package, source);
        assert_eq!(
            classify_package_header(Some(&syntax)),
            expected_header,
            "{source}"
        );
        assert_eq!(parsed.package_name, expected_package, "{source}");
        let facts = &parsed.resolution_facts;
        assert_eq!(
            facts
                .package_segments
                .iter()
                .map(|segment| facts.name(segment.name))
                .collect::<Vec<_>>(),
            expected_segments,
            "{source}"
        );
        assert_eq!(
            facts.packages.len(),
            usize::from(expected_header == JavaPackageHeader::Valid),
            "{source}"
        );
        if expected_header == JavaPackageHeader::Valid {
            assert!(
                facts
                    .gaps
                    .iter()
                    .any(|gap| gap.kind == ResolutionGapKind::MalformedSyntax),
                "{source}"
            );
        }
    }
    // Recovery also constructs an inner package whose only path is the
    // misleading `x`, preceded by an ERROR covering the placeholder tail.
    let source = "package ${package}.x; public class W {}";
    let (_, tree) = parse(source);
    let block = tree.root_node().named_child(1).expect("recovered block");
    assert_eq!(block.kind(), "block");
    let inner = block.named_child(0).expect("recovered package");
    assert_eq!(inner.kind(), "package_declaration");
    let syntax = parse_package_syntax(inner, source);
    assert_eq!(syntax.segments.as_ref().unwrap()[0].1, "x");
    assert_eq!(
        classify_package_header(Some(&syntax)),
        JavaPackageHeader::MalformedUnknown
    );
    assert_eq!(classify_package_header(None), JavaPackageHeader::None);
}

#[test]
fn missing_package_terminator_preserves_path_before_top_level_error() {
    use super::imports::{JavaPackageHeader, classify_package_header, parse_package_syntax};

    for source in [
        "package app\n! @A class W {}\npublic class Z {}",
        "package app\n+ @A class W {}\n//comment\npublic class Z {}",
    ] {
        let (parsed, tree) = parse(source);
        let root = tree.root_node();
        let package = root.child(0).expect("package declaration");
        assert_eq!(package.kind(), "package_declaration", "{source}");
        let error = package.next_sibling().expect("independent top-level error");
        assert!(error.is_error(), "{source}: {root:?}");
        assert_eq!(
            classify_package_header(Some(&parse_package_syntax(package, source))),
            JavaPackageHeader::Valid,
            "{source}"
        );
        assert_eq!(parsed.package_name, "app", "{source}");
        assert!(
            parsed
                .top_level_declarations
                .iter()
                .any(|unit| unit.fq_name() == "app.Z"),
            "{source}"
        );
        let facts = &parsed.resolution_facts;
        assert_eq!(facts.packages.len(), 1, "{source}");
        assert_eq!(
            facts
                .package_segments
                .iter()
                .map(|segment| facts.name(segment.name))
                .collect::<Vec<_>>(),
            vec!["app"],
            "{source}"
        );
        assert!(
            facts.gaps.iter().any(|gap| {
                let site = facts.sites[gap.site.index()];
                gap.kind == ResolutionGapKind::MalformedSyntax
                    && site.start_byte == error.start_byte()
                    && site.end_byte == error.end_byte()
            }),
            "the top-level ERROR retains its syntax gap: {source}"
        );
    }
}

#[test]
fn late_and_malformed_package_admission_stays_native_only() {
    for (source, expected_package_name) in [
        ("; package p; class A {}", "p"),
        ("import q.Target; package late; class A {}", "late"),
        ("class A {} package after;", ""),
    ] {
        let (parsed, _) = parse(source);
        assert_eq!(parsed.package_name, expected_package_name);
        assert!(parsed.resolution_facts.package_segments.is_empty());
        assert!(parsed.resolution_facts.gaps.iter().any(|gap| {
            gap.kind == ResolutionGapKind::UnsupportedRoute
                && parsed.resolution_facts.sites[gap.site.index()].kind
                    == ResolutionSiteKind::PackageDeclaration
        }));
    }

    let (parsed, _) = parse("package broken.; class A {}");
    assert!(parsed.package_name.is_empty());
    assert!(parsed.resolution_facts.packages.is_empty());
    assert!(parsed.resolution_facts.gaps.iter().any(|gap| {
        gap.kind == ResolutionGapKind::UnsupportedRoute
            && parsed.resolution_facts.sites[gap.site.index()].kind
                == ResolutionSiteKind::PackageDeclaration
    }));
}

#[test]
fn imports_retain_each_generic_projection_across_native_prefix_gaps() {
    let source = r#"import java.util.*;
import static java.lang.Math.max;
import java.lang.String;
import broken.;
class C {}
import late.Valid;
import late.;
"#;
    let (parsed, _) = parse(source);
    let facts = source_facts(&parsed);
    assert_eq!(facts.imports.len(), 6);
    assert_eq!(facts.generic_imports.len(), 6);
    for (index, import_id) in facts.generic_imports.iter().enumerate() {
        assert_eq!(import_id.index(), index);
    }
    assert_eq!(parsed.imports.len(), 6);

    let wildcard = &facts.imports[0];
    assert!(wildcard.is_wildcard);
    assert!(wildcard.target.is_none());
    assert_eq!(
        wildcard.path.as_ref().and_then(|path| path.kind),
        Some(StructuredImportPathKind::Namespace)
    );
    assert!(parsed.imports[0].binder_span.is_none());

    let static_import = &facts.imports[1];
    assert!(!static_import.is_wildcard);
    assert!(static_import.target.is_some());
    assert_eq!(
        static_import.path.as_ref().and_then(|path| path.kind),
        Some(StructuredImportPathKind::StaticMember)
    );
    assert_eq!(parsed.imports[1].identifier.as_deref(), Some("max"));
    assert!(parsed.imports[1].binder_span.is_some());

    assert_eq!(parsed.imports[2].identifier.as_deref(), Some("String"));
    assert!(facts.imports[2].target.is_some());
    assert!(facts.imports[3].path.is_none());
    assert!(facts.imports[3].target.is_none());
    assert!(parsed.imports[3].path.is_none());
    assert_eq!(parsed.imports[3].raw_snippet, "import broken.;");
    assert!(parsed.imports[3].binder_span.is_none());
    assert_eq!(parsed.imports[4].identifier.as_deref(), Some("Valid"));
    assert!(facts.imports[4].path.is_some());
    assert!(facts.imports[5].path.is_none());
    assert!(parsed.imports[5].path.is_none());
    assert!(parsed.imports[5].binder_span.is_none());
    assert!(!facts.native_declaration_sources.is_empty());
    assert!(!parsed.source_declaration_units.is_empty());

    assert_eq!(
        parsed
            .resolution_facts
            .import_routes
            .iter()
            .map(|route| route.kind)
            .collect::<Vec<_>>(),
        vec![
            ResolutionImportRouteKind::TypeOnDemand,
            ResolutionImportRouteKind::SingleStatic,
            ResolutionImportRouteKind::SingleType,
        ]
    );
    let native_import_sites = parsed
        .resolution_facts
        .sites
        .iter()
        .filter(|site| site.kind == ResolutionSiteKind::ImportDeclaration)
        .collect::<Vec<_>>();
    assert_eq!(native_import_sites.len(), facts.imports.len());
    for (import, site) in facts.imports.iter().zip(native_import_sites) {
        assert_eq!(
            facts.native_site_occurrences[site.id.index()],
            import.declaration,
            "canonical and native import projections must share the declaration occurrence"
        );
    }
    let static_target = facts
        .occurrences
        .occurrence(static_import.target.expect("static import target"));
    assert_eq!(
        &source[static_target.range.start_byte..static_target.range.end_byte],
        "max"
    );

    let late_site = parsed
        .resolution_facts
        .sites
        .iter()
        .find(|site| {
            site.kind == ResolutionSiteKind::ImportDeclaration
                && &source[site.start_byte..site.end_byte] == "import late.Valid;"
        })
        .expect("late valid import native site");
    assert!(
        parsed
            .resolution_facts
            .gaps
            .iter()
            .any(|gap| gap.site == late_site.id && gap.kind == ResolutionGapKind::UnsupportedRoute)
    );
    let malformed_site = parsed
        .resolution_facts
        .sites
        .iter()
        .find(|site| {
            site.kind == ResolutionSiteKind::ImportDeclaration
                && &source[site.start_byte..site.end_byte] == "import broken.;"
        })
        .expect("malformed import native site");
    assert!(parsed.resolution_facts.gaps.iter().any(
        |gap| gap.site == malformed_site.id && gap.kind == ResolutionGapKind::UnsupportedRoute
    ));
    let late_malformed_site = parsed
        .resolution_facts
        .sites
        .iter()
        .find(|site| {
            site.kind == ResolutionSiteKind::ImportDeclaration
                && &source[site.start_byte..site.end_byte] == "import late.;"
        })
        .expect("late malformed import native site");
    assert!(
        parsed
            .resolution_facts
            .gaps
            .iter()
            .any(|gap| gap.site == late_malformed_site.id
                && gap.kind == ResolutionGapKind::UnsupportedRoute)
    );
}

#[test]
fn structural_descendants_and_references_survive_native_lambda_scope() {
    let source =
        "class A { Object f() { Object value = () -> { return hidden; }; return value; } }";
    let (parsed, _) = parse(source);
    let facts = source_facts(&parsed);
    let structural_ranges = facts
        .structural
        .nodes()
        .iter()
        .map(|node| {
            (
                node.kind,
                facts.occurrences.occurrence(node.occurrence).range,
            )
        })
        .collect::<Vec<_>>();
    assert!(structural_ranges.iter().any(|(kind, range)| {
        *kind == NormalizedKind::Lambda && source[range.start_byte..range.end_byte].contains("->")
    }));
    assert!(structural_ranges.iter().any(|(kind, range)| {
        *kind == NormalizedKind::Return
            && &source[range.start_byte..range.end_byte] == "return hidden;"
    }));

    let lambda = parsed
        .resolution_facts
        .sites
        .iter()
        .find(|site| {
            site.kind == ResolutionSiteKind::UnsupportedExpression
                && source[site.start_byte..site.end_byte].contains("->")
        })
        .expect("lambda expression value site");
    assert!(parsed.resolution_facts.scopes.iter().any(|scope| {
        scope.owner == Some(lambda.id) && scope.kind == ResolutionScopeKind::Executable
    }));
    assert!(
        parsed
            .resolution_facts
            .identifiers
            .iter()
            .any(|identifier| {
                identifier.role == ResolutionIdentifierRole::Reference
                    && parsed.resolution_facts.name(identifier.name) == "hidden"
            })
    );
    assert!(
        parsed
            .resolution_facts
            .reference_enumeration_gaps
            .iter()
            .all(|gap| gap.site != lambda.id)
    );
}
