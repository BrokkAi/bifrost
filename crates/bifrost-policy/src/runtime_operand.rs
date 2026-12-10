//! Runtime argument positions and written operand identities are distinct.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};

use brokk_bifrost_analysis::analyzer::semantic::{
    ArgumentDomain, CallArgumentExpansion, CallableTarget, CallableTargetResolution,
    ExactProcedureIdentity, ProcedureHandle, SemanticCallArgument, SemanticCallSite,
    SemanticEffect, SemanticValueKind, ValueId,
};

pub(crate) use brokk_bifrost_analysis::analyzer::semantic::partial_flow::guard_bindings::UnknownWidthReason;

#[derive(Clone, Copy)]
pub(crate) enum OperandIndex {
    Runtime(usize),
    Written(usize),
}

/// Interpret a secondary indexed port relative to its selected binding row.
/// A matching formal names the row's written actual; other indices remain
/// ordinary runtime positions. None means the row's actual was not found.
pub(crate) fn secondary_operand_index(
    call: &brokk_bifrost_analysis::analyzer::semantic::CallSiteHandle,
    row: Option<&crate::selector_compiler::PolicySelectedCallBinding>,
    index: usize,
) -> Option<OperandIndex> {
    match row.filter(|row| row.formal_index == index) {
        Some(row) => crate::taint_policy::call_binding_operand_index(call, row)
            .map(|written| OperandIndex::Written(written as usize)),
        None => Some(OperandIndex::Runtime(index)),
    }
}

pub(crate) enum RuntimeOperand<'a> {
    Bound {
        written_index: usize,
        argument: &'a SemanticCallArgument,
    },
    UnknownWidth(UnknownWidthReason),
    Absent,
}

/// Request-local reachability from lone call results, stopping at storage reads.
#[derive(Default)]
pub(crate) struct OperandWidthIndex(RefCell<HashMap<ExactProcedureIdentity, HashSet<ValueId>>>);

impl OperandWidthIndex {
    fn contains(&self, procedure: &ProcedureHandle, value: ValueId) -> bool {
        let mut cache = self.0.borrow_mut();
        cache
            .entry(procedure.exact_identity())
            .or_insert_with(|| {
                let semantics = procedure.semantics();
                let mut loads = HashSet::new();
                for point in semantics.points() {
                    for event in &point.events {
                        if let SemanticEffect::MemoryLoad { result, .. } = event.effect {
                            loads.insert(result);
                        }
                    }
                }
                let expression = |value: ValueId| {
                    !loads.contains(&value)
                        && matches!(
                            &semantics.value(value).expect("validated flow value").kind,
                            SemanticValueKind::Temporary
                                | SemanticValueKind::Address
                                | SemanticValueKind::Callable
                                | SemanticValueKind::LanguageDefined(_)
                        )
                };
                let language = semantics.locator().language().language();
                let support =
                    brokk_bifrost_analysis::analyzer::languages::language_support(language);
                let mut outgoing: HashMap<ValueId, Vec<ValueId>> = HashMap::new();
                for point in semantics.points() {
                    for event in &point.events {
                        if let SemanticEffect::ValueFlow { source, target, .. } = event.effect
                            && expression(target)
                            && support.is_some_and(|support| {
                                support.is_result_list_preserving_flow(
                                    &event.effect,
                                    &point.events,
                                    &semantics.value(target).expect("validated flow value").kind,
                                )
                            })
                        {
                            outgoing.entry(source).or_default().push(target);
                        }
                    }
                }
                let mut reached = HashSet::new();
                let mut queue = VecDeque::new();
                for call in semantics.call_sites() {
                    let one_result = match call.declared_targets {
                        CallableTargetResolution::Proven(CallableTarget::Local(target)) => {
                            procedure
                                .artifact()
                                .procedure(target)
                                .and_then(|target| target.declared_result_classes())
                                .is_some_and(|results| results.len() == 1)
                        }
                        _ => false,
                    };
                    if !one_result
                        && let Some(result) = call.result
                        && reached.insert(result)
                    {
                        queue.push_back(result);
                    }
                }
                while let Some(source) = queue.pop_front() {
                    if let Some(targets) = outgoing.get(&source) {
                        for &target in targets {
                            if reached.insert(target) {
                                queue.push_back(target);
                            }
                        }
                    }
                }
                reached
            })
            .contains(&value)
    }
}

pub(crate) fn operand_at<'a>(
    width: &OperandWidthIndex,
    procedure: &ProcedureHandle,
    call: &'a SemanticCallSite,
    index: OperandIndex,
) -> RuntimeOperand<'a> {
    let position = match index {
        OperandIndex::Written(position) => {
            return call
                .arguments
                .get(position)
                .map_or(RuntimeOperand::Absent, |argument| RuntimeOperand::Bound {
                    written_index: position,
                    argument,
                });
        }
        OperandIndex::Runtime(position) => position,
    };
    let semantics = procedure.semantics();
    let language = semantics.locator().language().language();
    let support = brokk_bifrost_analysis::analyzer::languages::language_support(language);
    use brokk_bifrost_analysis::analyzer::semantic::{
        RuntimeArgument, RuntimeArgumentUnknownWidth, default_positional_width,
    };
    match call.runtime_argument(position, |argument, later| {
        support.map_or_else(
            || default_positional_width(argument, later),
            |support| support.positional_width(argument, later),
        )
    }) {
        RuntimeArgument::Bound {
            written_index,
            argument,
        } => {
            return RuntimeOperand::Bound {
                written_index,
                argument,
            };
        }
        RuntimeArgument::UnknownWidth(cause) => {
            return RuntimeOperand::UnknownWidth(match cause {
                RuntimeArgumentUnknownWidth::ExpandedOperand => {
                    UnknownWidthReason::EarlierExpandedOperand
                }
                RuntimeArgumentUnknownWidth::TrailingLambda => UnknownWidthReason::TrailingLambda,
            });
        }
        RuntimeArgument::Exhausted => {}
    }
    if !brokk_bifrost_analysis::analyzer::semantic::languages::language_knowledge(language)
        .is_some_and(|knowledge| knowledge.sole_call_argument_expands_results())
    {
        return RuntimeOperand::Absent;
    }
    let [argument] = call.arguments.as_ref() else {
        return RuntimeOperand::Absent;
    };
    if !matches!(
        argument.expansion,
        CallArgumentExpansion::Direct(ArgumentDomain::Positional)
    ) {
        return RuntimeOperand::Absent;
    }
    if width.contains(procedure, argument.value) {
        RuntimeOperand::UnknownWidth(UnknownWidthReason::SoleCallResult)
    } else {
        RuntimeOperand::Absent
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::semantic::{
        CancellationToken, SemanticBudget, SemanticRequest,
    };
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language};
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#18624: review rounds 2-3 found the width walk missed parentheses then over-followed scalar flows"
    )]
    fn go_result_list_flow_boundary() {
        // The two conservative overlaps cannot currently be constructed from
        // an unknown-width ordinary call: assertion payload proof only accepts
        // make/new calls (go/semantic.rs:1027-1131, 2386-2408), while exact
        // aggregate conversion requires a same-file one-result signature
        // (go/semantic.rs:9583-9601, 10364-10367, 11338-11366), which this
        // index excludes. If lowering emits either pattern for an unknown call,
        // it fails closed; see #18647.
        let cases = [
            ("bare", "sink(pair())", true),
            ("paren", "sink((pair()))", true),
            ("nested", "sink(((pair())))", true),
            ("defer", "defer sink((pair()))", true),
            ("go", "go sink((pair()))", true),
            ("arithmetic", "sink(pair()+1)", false),
            ("conversion", "sink(int(pair()))", false),
            ("index", "sink(pair()[0])", false),
            ("field", "sink(pair().field)", false),
        ];
        for (name, statement, unknown) in cases {
            let source = format!(
                "package sample\nfunc sink(args ...int) {{}}\nfunc run() {{ {statement} }}\n"
            );
            let project = crate::inline_project::InlineTestProject::with_language(Language::Go)
                .file("go.mod", "module example.com/test\ngo 1.22\n")
                .file("main.go", source)
                .file(
                    "sibling.go",
                    "package sample\nfunc pair() (int, int) { return 1, 2 }\n",
                )
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            let artifact = workspace
                .materialize_program_semantics(
                    &project.file("main.go"),
                    &mut SemanticRequest::new(
                        &mut SemanticBudget::default(),
                        &CancellationToken::default(),
                    ),
                )
                .unwrap()
                .available_value()
                .cloned()
                .unwrap();
            let row = artifact
                .procedures()
                .iter()
                .find(|p| {
                    p.locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|s| s.name())
                        == Some("run")
                })
                .unwrap();
            let procedure = artifact.procedure_handle(row.id()).unwrap();
            let call = procedure
                .semantics()
                .call_sites()
                .iter()
                .find(|call| call.arguments.len() == 1)
                .unwrap_or_else(|| panic!("{name}: missing sink"));
            let actual = operand_at(
                &OperandWidthIndex::default(),
                &procedure,
                call,
                OperandIndex::Runtime(1),
            );
            assert_eq!(
                matches!(actual, RuntimeOperand::UnknownWidth(_)),
                unknown,
                "{name}"
            );
            if !unknown {
                assert!(matches!(actual, RuntimeOperand::Absent), "{name}");
            }
        }
    }
}
