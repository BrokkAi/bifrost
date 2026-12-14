use super::is_false;
use super::{
    CodeQueryRange, GuardedPathAlternatives, GuardedPathCollapsedBranch, GuardedPathEvent,
    GuardedPathFeasibility, GuardedPathGuard, GuardedPathLoopSummary, GuardedPathMayPriorEvent,
    GuardedPathOpenFrontier, GuardedPathPriorEvent, GuardedPathProcedureRef,
    GuardedPathReachingDef, GuardedPathSiteRef,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CodeQueryContractCase {
    pub case_id: String,
    pub kind: ContractCaseKind,
    pub procedure: GuardedPathProcedureRef,
    pub exit: GuardedPathEvent,
    pub outcome: Option<ContractOutcome>,
    pub origin: ContractErrorOrigin,
    pub operands: Vec<ContractOperand>,
    pub guards: Vec<GuardedPathGuard>,
    pub collapsed_branches: Vec<GuardedPathCollapsedBranch>,
    pub may_prior: Vec<GuardedPathMayPriorEvent>,
    pub prior: Vec<GuardedPathPriorEvent>,
    pub alternatives: Vec<GuardedPathAlternatives>,
    pub route_count: u64,
    pub loops: Vec<GuardedPathLoopSummary>,
    pub feasibility: GuardedPathFeasibility,
    pub open: Vec<GuardedPathOpenFrontier>,
    pub complete: bool,
    /// The receiver or formal state places the outcome operands and the
    /// assertion predicate operands of this case read, at most
    /// `CONTRACT_PLACE_CAP`. A source that cannot be named is an `opaque` port
    /// entry. Branch conditions are not here: they are reported in `guards`.
    /// This is a lower bound of what the case reads, never a proof that
    /// nothing else is read.
    pub dependencies: Vec<ContractDependency>,
    /// A distinct dependency beyond `CONTRACT_PLACE_CAP` was met and left
    /// out. No count is given: the walk stops at the first one.
    #[serde(default, skip_serializing_if = "is_false")]
    #[schemars(default)]
    pub dependencies_truncated: bool,
    /// Writes to receiver or formal state observed on this case's route, at
    /// most `CONTRACT_PLACE_CAP`. Locals are not state. This is a lower bound,
    /// never a proof of absence: a call that receives state, a store through
    /// an alias or an unmodeled expansion can write more.
    pub writes: Vec<ContractStateWrite>,
    /// A distinct write beyond `CONTRACT_PLACE_CAP` was met and left out.
    #[serde(default, skip_serializing_if = "is_false")]
    #[schemars(default)]
    pub writes_truncated: bool,
}

/// The cap on dependencies and writes per case.
pub const CONTRACT_PLACE_CAP: usize = 32;
/// The cap on field segments in a place path.
pub const CONTRACT_PLACE_PATH_CAP: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
/// The root of a place: the receiver, a formal, or an `opaque` root that is
/// neither or whose chain could not be proven (two opaque ports are never the
/// same place).
pub enum ContractPort {
    Receiver,
    Formal { index: u32 },
    Opaque { site: Option<GuardedPathSiteRef> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ContractPlace {
    pub port: ContractPort,
    /// Field names from the port, at most `CONTRACT_PLACE_PATH_CAP`.
    pub path: Vec<String>,
}

impl ContractPlace {
    /// `self.mode`, `param0.exit_status`, or `<unresolved>`.
    pub fn display(&self) -> String {
        let root = match &self.port {
            ContractPort::Receiver => "self".to_owned(),
            ContractPort::Formal { index } => format!("param{index}"),
            ContractPort::Opaque { .. } => return "<unresolved>".to_owned(),
        };
        self.path
            .iter()
            .fold(root, |text, segment| format!("{text}.{segment}"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ContractDependency {
    pub role: ContractDependencyRole,
    pub place: ContractPlace,
    pub site: Option<GuardedPathSiteRef>,
    /// The index of the operand in the row's `operands`.
    pub via: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ContractStateWrite {
    pub place: ContractPlace,
    pub site: Option<GuardedPathSiteRef>,
    /// `must` only for a plain `=` store on the represented route outside a
    /// loop. `may` inside a folded alternative or a loop, and for every
    /// compound assignment (`+=`), which can be an overloaded operator.
    pub occurrence: ContractWriteOccurrence,
    /// The assignment operator from the syntax: `=` or a compound operator
    /// such as `+=`. `None` when the store is not a recognized assignment.
    pub operator: Option<String>,
    /// The right operand of the assignment as written, clipped; for `+=` it is
    /// the added operand, not the resulting value. `None` when unknown.
    pub value: Option<String>,
}

impl CodeQueryContractCase {
    /// The compact `reads:` and `writes:` lines shared by the MCP text and the
    /// REPL. They list only what was observed; an empty list has no line,
    /// because neither list proves an absence.
    pub fn state_lines(&self) -> Vec<String> {
        let mut reads: Vec<String> = Vec::new();
        for dependency in &self.dependencies {
            let text = dependency.place.display();
            if !reads.contains(&text) {
                reads.push(text);
            }
        }
        let writes: Vec<String> = self
            .writes
            .iter()
            .map(|write| {
                let mut text = write.place.display();
                if let Some(operator) = &write.operator {
                    text.push(' ');
                    text.push_str(operator);
                }
                if let Some(value) = &write.value {
                    text.push(' ');
                    text.push_str(value);
                }
                if write.occurrence == ContractWriteOccurrence::May {
                    text.push_str(" (may)");
                }
                text
            })
            .collect();
        let mut lines = Vec::new();
        let more = |truncated: bool| if truncated { " (+more)" } else { "" };
        if !reads.is_empty() {
            lines.push(format!(
                "reads: {}{}",
                reads.join(", "),
                more(self.dependencies_truncated)
            ));
        }
        if !writes.is_empty() {
            lines.push(format!(
                "writes: {}{}",
                writes.join(", "),
                more(self.writes_truncated)
            ));
        }
        lines
    }
}

impl CodeQueryContractCase {
    /// The fewest guards on any route represented by this case.
    pub fn guard_count(&self) -> u64 {
        let (low, _) =
            super::guarded_paths::arm_extent(&self.alternatives, &|arm| arm.guards.len() as u64);
        (self.guards.len() as u64).saturating_add(low)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ContractOutcome {
    pub written: String,
    pub constructor: ContractConstructor,
    /// Indexes into the row's operands.
    pub operands: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ContractConstructor {
    pub variant: ContractConstructorVariant,
    pub identity: ContractConstructorIdentity,
    pub written_callee: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ContractOperand {
    pub index: u32,
    pub parent: Option<u32>,
    pub position: u32,
    pub written: String,
    pub file: Option<String>,
    pub range: Option<CodeQueryRange>,
    pub projection: ContractOperandProjection,
    pub leaf: ContractOperandLeaf,
    pub formal_index: Option<u32>,
    pub base_binding: Option<String>,
    pub field_name: Option<String>,
    pub callee: Option<GuardedPathSiteRef>,
    pub reaching_defs: Vec<GuardedPathReachingDef>,
    pub flow: ContractOperandFlow,
    pub open_reason: Option<ContractOperandOpenReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ContractErrorOrigin {
    pub kind: ContractErrorOriginKind,
    pub macro_path: Option<String>,
    pub try_operand: Option<u32>,
    /// Indexes of assertion operands in the row-level operand list.
    pub predicate: Vec<u32>,
    pub conversion: ContractErrorConversion,
}

labeled_enum! { ContractDependencyRole { Outcome => "outcome", Predicate => "predicate" } }
labeled_enum! { ContractWriteOccurrence { Must => "must", May => "may" } }
labeled_enum! { ContractCaseKind { Return => "return", Error => "error", Panic => "panic", Undetermined => "undetermined" } }
labeled_enum! { ContractCaseKindFilter { Return => "return", Error => "error", Panic => "panic", All => "all" } }
labeled_enum! { ContractConstructorVariant { Ok => "ok", Err => "err", Some => "some", None => "none", Other => "other" } }
labeled_enum! { ContractConstructorIdentity { Exact => "exact", Unresolved => "unresolved" } }
labeled_enum! { ContractOperandProjection { None => "none", TrySuccess => "try_success" } }
labeled_enum! { ContractOperandLeaf { Literal => "literal", Parameter => "parameter", Receiver => "receiver", Field => "field", CallResult => "call_result", Constructed => "constructed", Binding => "binding", Opaque => "opaque" } }
labeled_enum! { ContractOperandFlow { Proven => "proven", Open => "open" } }
labeled_enum! { ContractOperandOpenReason {
    MacroOperandUnlowered => "macro_operand_unlowered", PredicateNotInGuards => "predicate_not_in_guards",
    MacroValue => "macro_value", MutableBinding => "mutable_binding", Converted => "converted",
    Deref => "deref", Operator => "operator", Index => "index", Reference => "reference",
    AggregateLiteral => "aggregate_literal", CallResultNotDescribed => "call_result_not_described",
    PatternBinder => "pattern_binder", Closure => "closure", Await => "await",
    OpaqueProducer => "opaque_producer", ReachingUnavailable => "reaching_unavailable",
    AlternativeDefinitions => "alternative_definitions", LoopCarried => "loop_carried",
    ResidualConversion => "residual_conversion", TryOperandUntraced => "try_operand_untraced",
    NestedTrySuccess => "nested_try_success"
} }
labeled_enum! { ContractErrorOriginKind { None => "none", ExplicitErr => "explicit_err", TryPropagation => "try_propagation", PanicMacro => "panic_macro", AssertMacro => "assert_macro", DebugAssertMacro => "debug_assert_macro", NeverReturningCall => "never_returning_call", UnclassifiedRaise => "unclassified_raise" } }
labeled_enum! { ContractErrorConversion { None => "none", OptionNone => "option_none", ResidualConversionUnmodeled => "residual_conversion_unmodeled" } }

#[cfg(any(test, feature = "test-support", feature = "query-result-fixtures"))]
pub fn contract_case_fixture() -> CodeQueryContractCase {
    let mut path = super::guarded_path_fixture();
    path.event.kind = super::GuardedPathEventKind::Return;
    path.event.raise_certainty = None;
    CodeQueryContractCase {
        case_id: "fixture-case".to_owned(),
        kind: ContractCaseKind::Return,
        procedure: path.procedure,
        exit: path.event,
        outcome: Some(ContractOutcome {
            written: "Ok(value)".to_owned(),
            constructor: ContractConstructor {
                variant: ContractConstructorVariant::Ok,
                identity: ContractConstructorIdentity::Exact,
                written_callee: Some("Ok".to_owned()),
            },
            operands: vec![0],
        }),
        origin: ContractErrorOrigin {
            kind: ContractErrorOriginKind::None,
            macro_path: None,
            try_operand: None,
            predicate: Vec::new(),
            conversion: ContractErrorConversion::None,
        },
        operands: vec![ContractOperand {
            index: 0,
            parent: None,
            position: 0,
            written: "value".to_owned(),
            file: Some("entry.rs".to_owned()),
            range: None,
            projection: ContractOperandProjection::None,
            leaf: ContractOperandLeaf::Parameter,
            formal_index: Some(0),
            base_binding: None,
            field_name: None,
            callee: None,
            reaching_defs: Vec::new(),
            flow: ContractOperandFlow::Proven,
            open_reason: None,
        }],
        guards: path.guards,
        collapsed_branches: path.collapsed_branches,
        may_prior: path.may_prior,
        prior: path.prior,
        alternatives: path.alternatives,
        route_count: path.route_count,
        loops: path.loops,
        feasibility: path.feasibility,
        open: path.open,
        complete: path.complete,
        dependencies: Vec::new(),
        dependencies_truncated: false,
        writes: Vec::new(),
        writes_truncated: false,
    }
}
