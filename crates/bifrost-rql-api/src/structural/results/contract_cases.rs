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

macro_rules! labeled_enum {
    ($name:ident { $($variant:ident => $label:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($variant),+ }
        impl $name {
            pub const LABELS: &'static [&'static str] = &[$($label),+];
            pub const fn label(self) -> &'static str {
                match self { $(Self::$variant => $label),+ }
            }
        }
    };
}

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
    }
}
