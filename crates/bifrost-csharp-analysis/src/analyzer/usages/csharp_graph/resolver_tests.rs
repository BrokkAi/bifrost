//! Bounded hierarchy traversal and changed-source invalidation regressions for the C# graph resolver.

use crate::analyzer::usages::csharp_graph::csharp_graph_source;

use crate::analyzer::usages::csharp_graph::shared::CSharpAuthoritativeUsageBatch;

use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

use brokk_bifrost_core::analyzer::usages::model::FuzzyResult;

use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;

use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use crate::analyzer::CSharpAnalyzer;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::hash::HashSet;

use brokk_bifrost_analysis::test_support::AnalyzerFixture;
use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
use brokk_bifrost_csharp::graph::resolver::{
    compatible_receiver_type_names, nearest_member_candidates_for_owner_inner,
};
use std::fmt::Write;

fn type_definition(analyzer: &dyn IAnalyzer, fqn: &str) -> CodeUnit {
    analyzer
        .get_definitions(fqn)
        .into_iter()
        .find(CodeUnit::is_class)
        .unwrap_or_else(|| panic!("missing type {fqn}"))
}

fn deep_wide_hierarchy_source(depth: usize, width: usize) -> String {
    let mut source = String::from("namespace Demo;\n");
    for index in 0..width {
        writeln!(source, "public interface IWide{index} {{}}").expect("write interface");
    }
    source.push_str("public class Root { public void RootMethod() {} }\n");
    write!(source, "public class Level0 : Root").expect("write level zero");
    for index in 0..width {
        write!(source, ", IWide{index}").expect("write interface base");
    }
    source.push_str(" {}\n");
    for index in 1..=depth {
        writeln!(
            source,
            "public class Level{index} : Level{} {{}}",
            index - 1
        )
        .expect("write hierarchy level");
    }
    source
}

fn hierarchy_fixture() -> AnalyzerFixture {
    let source = deep_wide_hierarchy_source(12, 16);
    AnalyzerFixture::new_for_language(Language::CSharp, &[("Hierarchy.cs", &source)])
}

fn csharp_usage_sites(result: FuzzyResult, target: &CodeUnit) -> HashSet<(String, usize, usize)> {
    let FuzzyResult::Success {
        hits_by_overload,
        unproven_by_overload,
        ..
    } = result
    else {
        panic!("expected successful C# usage result, got {result:#?}");
    };
    hits_by_overload
        .get(target)
        .into_iter()
        .flatten()
        .chain(unproven_by_overload.get(target).into_iter().flatten())
        .map(|hit| {
            (
                hit.file.rel_path().to_string_lossy().into_owned(),
                hit.start_offset,
                hit.end_offset,
            )
        })
        .collect()
}

#[test]
fn bounded_receiver_hierarchy_stops_before_materializing_a_wide_walk() {
    let fixture = hierarchy_fixture();
    let analyzer = fixture.analyzer.analyzer();
    let csharp = resolve_analyzer::<CSharpAnalyzer>(analyzer).expect("C# analyzer");
    let leaf_fqn = "Demo.Level12".to_string();

    let complete_session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    let compatible = compatible_receiver_type_names(
        csharp,
        token,
        &csharp_graph_source(analyzer),
        std::slice::from_ref(&leaf_fqn),
        false,
        Some(&complete_session),
    );
    assert!(compatible.contains("Demo.Root"), "{compatible:#?}");
    assert!(compatible.contains("Demo.IWide15"), "{compatible:#?}");
    assert!(matches!(
        complete_session.finish(()),
        BoundedResolution::Complete { .. }
    ));

    let bounded_session =
        ResolutionSession::bounded_with_total_work(ReceiverAnalysisBudget::default(), 48, None);
    let compatible = compatible_receiver_type_names(
        csharp,
        token,
        &csharp_graph_source(analyzer),
        std::slice::from_ref(&leaf_fqn),
        false,
        Some(&bounded_session),
    );
    assert!(
        compatible.is_empty(),
        "terminal budget exhaustion must discard partial hierarchy evidence"
    );
    assert!(matches!(
        bounded_session.finish(()),
        BoundedResolution::Exceeded {
            limit: ReceiverBudgetLimit::TotalWork,
            work,
        } if work.charged_total() == 48
    ));
}

#[test]
fn bounded_member_hierarchy_observes_mid_walk_cancellation() {
    let fixture = hierarchy_fixture();
    let analyzer = fixture.analyzer.analyzer();
    let csharp = resolve_analyzer::<CSharpAnalyzer>(analyzer).expect("C# analyzer");
    let leaf = type_definition(analyzer, "Demo.Level12");

    let exact_session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    let members = nearest_member_candidates_for_owner_inner(
        &csharp_graph_source(analyzer),
        csharp,
        token,
        &leaf,
        "RootMethod",
        None,
        Some(0),
        false,
        Some(&exact_session),
    );
    assert!(
        matches!(members.as_slice(), [member] if member.fq_name() == "Demo.Root.RootMethod"),
        "{members:#?}"
    );
    assert!(matches!(
        exact_session.finish(()),
        BoundedResolution::Complete { .. }
    ));

    let cancelled_work = (16..512).step_by(8).find_map(|checks| {
        let cancellation = CancellationToken::cancel_after_checks_for_test(checks);
        let session =
            ResolutionSession::bounded(ReceiverAnalysisBudget::default(), Some(&cancellation));
        let members = nearest_member_candidates_for_owner_inner(
            &csharp_graph_source(analyzer),
            csharp,
            token,
            &leaf,
            "RootMethod",
            None,
            Some(0),
            false,
            Some(&session),
        );
        match session.finish(members) {
            BoundedResolution::Cancelled { work }
                if work.scope_nodes > 0 && work.summary_expansions >= 2 =>
            {
                Some(work)
            }
            _ => None,
        }
    });
    assert!(
        cancelled_work.is_some(),
        "expected deterministic cancellation after at least two hierarchy expansions"
    );
}

#[test]
fn csharp_inverse_scans_use_changed_source_in_revision_a_b_a() {
    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::model::ProjectFile;

    let disk = "class C { public void Target() {} public void Run() {} }";
    let dirty = "class C { public void Target() {} public void Run() { Target(); } }";
    let fixture = InlineTestProject::with_language(Language::CSharp)
        .file("Calls.cs", disk)
        .build();
    let file = ProjectFile::new(fixture.root(), "Calls.cs");
    let base = CSharpAnalyzer::from_project(fixture.project().clone());
    let roots = HashSet::from_iter([file.clone()]);
    for (source, expected_sites) in [(disk, 0), (dirty, 1), (disk, 0)] {
        file.write(source).expect("write the revision source");
        let analyzer = base.update_all();
        let target = analyzer
            .get_definitions("C.Target")
            .into_iter()
            .find(CodeUnit::is_function)
            .expect("target declaration");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let batch = CSharpAuthoritativeUsageBatch::new(&analyzer, scope.token(), &roots)
            .expect("C# authoritative batch");
        let result = batch
            .find_usages(std::slice::from_ref(&target), &roots, 100)
            .into_fuzzy_result();
        assert_eq!(csharp_usage_sites(result, &target).len(), expected_sites);
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#12160: review found an empty C# candidate reported as unavailable source"
)]
fn csharp_batch_scans_an_empty_candidate_as_empty() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
    use brokk_bifrost_core::analyzer::model::ProjectFile;

    let fixture = InlineTestProject::with_language(Language::CSharp)
        .file(
            "Calls.cs",
            "class C { public void Target() {} public void Run() { Target(); } }",
        )
        .file("Empty.cs", "")
        .build();
    let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
    let target = analyzer
        .get_definitions("C.Target")
        .into_iter()
        .find(CodeUnit::is_function)
        .expect("target declaration");
    let roots = HashSet::from_iter([
        ProjectFile::new(fixture.root(), "Calls.cs"),
        ProjectFile::new(fixture.root(), "Empty.cs"),
    ]);
    let scope = AnalyzerQueryScope::new(&analyzer);
    let batch = CSharpAuthoritativeUsageBatch::new(&analyzer, scope.token(), &roots)
        .expect("C# authoritative batch");
    let result = batch
        .find_usages(std::slice::from_ref(&target), &roots, 100)
        .into_fuzzy_result();
    assert!(
        matches!(result, FuzzyResult::Success { .. }),
        "an empty file has nothing to scan, so the answer stays complete: {result:?}"
    );
    assert_eq!(csharp_usage_sites(result, &target).len(), 1);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18162: C# authoritative grouped scans attributed every overload to the first target"
)]
fn csharp_batch_grouped_overloads_keep_separate_buckets() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
    use brokk_bifrost_core::analyzer::model::ProjectFile;

    let fixture = InlineTestProject::with_language(Language::CSharp)
        .file("Calls.cs", "class C { public void Target() {} public void Target(int x) {} } class D { void Run(C c) { c.Target(); c.Target(1); } }")
        .build();
    let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
    let mut targets: Vec<_> = analyzer
        .get_definitions("C.Target")
        .into_iter()
        .filter(CodeUnit::is_function)
        .collect();
    targets.sort();
    assert_eq!(targets.len(), 2);
    let roots = HashSet::from_iter([ProjectFile::new(fixture.root(), "Calls.cs")]);
    let scope = AnalyzerQueryScope::new(&analyzer);
    let batch =
        CSharpAuthoritativeUsageBatch::new(&analyzer, scope.token(), &roots).expect("C# batch");
    let singles: Vec<_> = targets
        .iter()
        .map(|target| {
            csharp_usage_sites(
                batch
                    .find_usages(std::slice::from_ref(target), &roots, 100)
                    .into_fuzzy_result(),
                target,
            )
        })
        .collect();
    assert!(singles.iter().all(|hits| hits.len() == 1));
    for order in [targets.clone(), targets.iter().cloned().rev().collect()] {
        for (target, expected) in targets.iter().zip(&singles) {
            let grouped = batch.find_usages(&order, &roots, 100).into_fuzzy_result();
            assert_eq!(&csharp_usage_sites(grouped, target), expected);
        }
    }
}
