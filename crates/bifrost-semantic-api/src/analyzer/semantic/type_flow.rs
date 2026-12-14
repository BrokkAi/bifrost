use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnknownReason {
    RootParameter,
    SelfReceiver,
    VariadicParameter,
    UnresolvedCall,
    Truncated,
    UnmodeledLoad,
    Await,
    Capture,
    AmbiguousCallee,
    ExternalNotModeled,
    UnresolvedBase,
    DynamicAttributes,
    PackIncomplete,
    UncertainFlow,
    /// A class field may receive a value the workspace-wide syntactic slot
    /// summary could not classify, or a write/hierarchy boundary prevents the
    /// summary from proving it observed the whole slot.
    FieldSlotIncomplete,
    DynamicFieldWrite,
    /// The dataflow solver stopped before a fixed point
    /// (`SolverTermination::ExceededBudget`): any unreached sink may have
    /// been reached with more solver work.
    SolverBudget,
    /// The semantic-work budget was exhausted for this root: a provider
    /// outcome carried a typed `ExceededBudget` during discovery or the
    /// solve, or a bounded semantic resolution (a type lookup) reported it.
    SemanticBudget,
    /// No meeting reached the sink and the root's closure does not say why:
    /// the receiver's producing call is not covered by the closure, so the
    /// root's result is incomplete for coverage reasons. Never attached to a
    /// sink the closure's coverage can name (`UnresolvedCall`, `Truncated`).
    IncompleteRoot,
    /// One named class is useful positive evidence, but the adapter cannot
    /// prove that it exhausts the runtime class set.
    OpenTypeBound,
    /// The receiver is a real scalar value, but the class-set domain does not
    /// model a nominal member-bearing class for it.
    ScalarReceiver,
    /// The value is a class object; its member surface -- its metaclass's
    /// members plus the class's own class-level attributes -- is not modeled
    /// by the class-set domain.
    ClassObject,
    /// Class creation can install members the declaration does not show: a
    /// metaclass writes them, a class-header keyword configures the same
    /// machinery, or a decorator returns a different class. The declared
    /// hierarchy therefore does not bound the class's members. A receiver that
    /// is itself a class object carries the same remainder: its members are
    /// the attributes of whatever class it is.
    ClassCreation,
    /// A language guard was recognized structurally, but its class predicate
    /// is not modeled by the adapter. The class name identifies the predicate
    /// that remained unresolved.
    UnmodeledGuard {
        class: Box<str>,
    },
    /// The guard's condition is a call on this receiver whose callee the
    /// adapter cannot model. The developer's predicate states something about
    /// the receiver on both arms of the guard, and the class-set domain cannot
    /// say what, so neither arm's set is bounded. Unlike
    /// [`UnmodeledGuard`](Self::UnmodeledGuard), no class is named: the
    /// condition spelled a callable, not a class.
    /// Also covers an open receiver hierarchy at a reviewed normal-return
    /// refinement candidate whose selected implementation is unknown.
    UnmodeledPredicate,
}

impl UnknownReason {
    /// Stable reason family label. Named reasons intentionally keep the same
    /// family label; use [`Display`](fmt::Display) when the payload is needed.
    pub const fn label(&self) -> &'static str {
        match self {
            Self::RootParameter => "root_parameter",
            Self::SelfReceiver => "self_receiver",
            Self::VariadicParameter => "variadic_parameter",
            Self::UnresolvedCall => "unresolved_call",
            Self::Truncated => "truncated",
            Self::UnmodeledLoad => "unmodeled_load",
            Self::Await => "await",
            Self::Capture => "capture",
            Self::AmbiguousCallee => "ambiguous_callee",
            Self::ExternalNotModeled => "external_not_modeled",
            Self::UnresolvedBase => "unresolved_base",
            Self::DynamicAttributes => "dynamic_attributes",
            Self::PackIncomplete => "pack_incomplete",
            Self::UncertainFlow => "uncertain_flow",
            Self::FieldSlotIncomplete => "field_slot_incomplete",
            Self::DynamicFieldWrite => "dynamic_field_write",
            Self::SolverBudget => "solver_budget",
            Self::SemanticBudget => "semantic_budget",
            Self::IncompleteRoot => "incomplete_root",
            Self::OpenTypeBound => "open_type_bound",
            Self::ScalarReceiver => "scalar_receiver",
            Self::ClassObject => "class_object",
            Self::ClassCreation => "class_creation",
            Self::UnmodeledGuard { .. } => "unmodeled_guard",
            Self::UnmodeledPredicate => "unmodeled_predicate",
        }
    }

    /// Parse a persisted or diagnostic reason label, including the payload of
    /// a named unmodeled guard. This accepts only the structured reason
    /// format; it does not interpret source text.
    pub fn from_label(label: &str) -> Option<Self> {
        Some(match label {
            "root_parameter" => Self::RootParameter,
            "self_receiver" => Self::SelfReceiver,
            "variadic_parameter" => Self::VariadicParameter,
            "unresolved_call" => Self::UnresolvedCall,
            "truncated" => Self::Truncated,
            "unmodeled_load" => Self::UnmodeledLoad,
            "await" => Self::Await,
            "capture" => Self::Capture,
            "ambiguous_callee" => Self::AmbiguousCallee,
            "external_not_modeled" => Self::ExternalNotModeled,
            "unresolved_base" => Self::UnresolvedBase,
            "dynamic_attributes" => Self::DynamicAttributes,
            "pack_incomplete" => Self::PackIncomplete,
            "uncertain_flow" => Self::UncertainFlow,
            "field_slot_incomplete" => Self::FieldSlotIncomplete,
            "dynamic_field_write" => Self::DynamicFieldWrite,
            "solver_budget" => Self::SolverBudget,
            "semantic_budget" => Self::SemanticBudget,
            "incomplete_root" => Self::IncompleteRoot,
            "open_type_bound" => Self::OpenTypeBound,
            "scalar_receiver" => Self::ScalarReceiver,
            "class_object" => Self::ClassObject,
            "class_creation" => Self::ClassCreation,
            "unmodeled_predicate" => Self::UnmodeledPredicate,
            label => Self::UnmodeledGuard {
                class: label
                    .strip_prefix("unmodeled_guard:")
                    .filter(|class| !class.is_empty())?
                    .into(),
            },
        })
    }
}

impl fmt::Display for UnknownReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnmodeledGuard { class } => {
                write!(formatter, "{}:{class}", self.label())
            }
            _ => formatter.write_str(self.label()),
        }
    }
}
