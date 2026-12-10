use brokk_bifrost_analysis::analyzer::semantic::ids::DeclarationSegment;
use brokk_bifrost_analysis::analyzer::semantic::oracle::model::{
    AbstractObjectIdentity, OracleCallContext,
};
use brokk_bifrost_analysis::analyzer::semantic::provider::{SemanticBudget, SemanticRequest};
use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::common::WorkStager;
use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::heap::object_escape_status;
use brokk_bifrost_analysis::analyzer::semantic::{AllocationKind, EscapeStatus};
use brokk_bifrost_analysis::test_support::AnalyzerFixture;
use brokk_bifrost_core::analyzer::model::{Language, ProjectFile};
use brokk_bifrost_core::cancellation::CancellationToken;

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17640: object_escape_status ignored bound method values, so passing or returning b.set left b DoesNotEscape"
)]
fn bound_callable_escape() {
    // `direct_ping` and `deferred_ping` prove a synchronous call on the
    // receiver stays discharged, including a deferred copy of the receiver;
    // `spawned_ping` stays MayEscape because a detached call is never discharged.
    let source = r#"package main
type box struct { v string }
func (x *box) set(s string) { x.v = s }
func (x *box) ping() {}
func helper(f func(string), s string) { f(s) }
func pass(src string) { b := &box{}; helper(b.set, src) }
func returned() func(string) { b := &box{}; return b.set }
func closure(src string) { b := &box{}; f := b.set; func() { f(src) }() }
func direct_ping() { b := &box{}; b.ping() }
func spawned_ping() { b := &box{}; go b.ping() }
func deferred_ping() { b := &box{}; defer b.ping() }
"#;
    let cases = [
        ("pass", EscapeStatus::MayEscape),
        ("returned", EscapeStatus::MayEscape),
        ("closure", EscapeStatus::MayEscape),
        ("direct_ping", EscapeStatus::DoesNotEscape),
        ("spawned_ping", EscapeStatus::MayEscape),
        ("deferred_ping", EscapeStatus::DoesNotEscape),
    ];
    let path = "main.go";
    let fixture = AnalyzerFixture::new_for_language(Language::Go, &[(path, source)]);
    let file = ProjectFile::new(fixture.project_root(), path);
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = fixture
        .analyzer
        .materialize_program_semantics(&file, &mut SemanticRequest::new(&mut budget, &cancellation))
        .unwrap()
        .available_value()
        .cloned()
        .unwrap();
    for (name, expected) in cases {
        let sem = artifact
            .procedures()
            .iter()
            .find(|p| {
                p.locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(DeclarationSegment::name)
                    == Some(name)
            })
            .unwrap();
        let allocations: Vec<_> = sem
            .allocations()
            .iter()
            .filter(|a| a.kind == AllocationKind::Object)
            .collect();
        assert_eq!(allocations.len(), 1, "{name}");
        let handle = artifact
            .procedure_handle(sem.id())
            .unwrap()
            .allocation_handle(allocations[0].id)
            .unwrap();
        let identity = AbstractObjectIdentity::Allocation(handle);
        let oracle = fixture.analyzer.semantic_oracle_provider();
        let mut budget = SemanticBudget::default();
        let request = SemanticRequest::new(&mut budget, &cancellation);
        let mut staged = WorkStager::new(&request);
        let status = object_escape_status(
            &oracle,
            &identity,
            &OracleCallContext::empty(),
            &mut staged,
            &cancellation,
        )
        .unwrap_or_else(|_| panic!("escape query interrupted"));
        assert_eq!(status, expected, "{name}");
    }
}
