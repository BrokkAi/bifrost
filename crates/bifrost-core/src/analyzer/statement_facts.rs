//! Language-neutral, source-local statement facts.

pub mod producer;

use super::Range;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatementFactKind {
    AllocaInLoop,
    ComplexBlock,
    ComplexCondition,
    EmptyBlock,
    LongSwitch,
    MissingCaseInSwitch,
    NestedIfStatements,
    MisleadingIndentation,
    NestedLoopsWithSameVariable,
    UseOfGoto,
}

impl StatementFactKind {
    pub const ALL: &[Self] = &[
        Self::AllocaInLoop,
        Self::ComplexBlock,
        Self::ComplexCondition,
        Self::EmptyBlock,
        Self::LongSwitch,
        Self::MissingCaseInSwitch,
        Self::NestedIfStatements,
        Self::MisleadingIndentation,
        Self::NestedLoopsWithSameVariable,
        Self::UseOfGoto,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::AllocaInLoop => "alloca-in-loop",
            Self::ComplexBlock => "complex-block",
            Self::ComplexCondition => "complex-condition",
            Self::EmptyBlock => "empty-block",
            Self::LongSwitch => "long-switch",
            Self::MissingCaseInSwitch => "missing-case-in-switch",
            Self::NestedIfStatements => "nested-if-statements",
            Self::MisleadingIndentation => "misleading-indentation",
            Self::NestedLoopsWithSameVariable => "nested-loops-with-same-variable",
            Self::UseOfGoto => "use-of-goto",
        }
    }

    pub const fn construct(self) -> &'static str {
        match self {
            Self::AllocaInLoop => "cpp_alloca_in_loop",
            Self::ComplexBlock => "cpp_complex_block",
            Self::ComplexCondition => "cpp_complex_condition",
            Self::EmptyBlock => "cpp_empty_block",
            Self::LongSwitch => "cpp_long_switch",
            Self::MissingCaseInSwitch => "cpp_missing_case_in_switch",
            Self::NestedIfStatements => "cpp_nested_if_statements",
            Self::MisleadingIndentation => "cpp_misleading_indentation",
            Self::NestedLoopsWithSameVariable => "cpp_nested_loops_with_same_variable",
            Self::UseOfGoto => "cpp_use_of_goto",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|kind| kind.label() == label)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatementFact {
    pub range: Range,
    pub kind: StatementFactKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionFact {
    pub range: Range,
    pub logical_operator_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopFact {
    pub range: Range,
    pub variable: Option<String>,
    pub body_statement_count: usize,
    pub tightly_bounded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchFact {
    pub range: Range,
    pub case_count: usize,
    pub default_present: bool,
    pub long_case: bool,
    pub missing_enum_case: bool,
    /// The analyzer could not establish the enum exhaustiveness relation.
    pub enum_proof_undecided: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchCaseFact {
    pub range: Range,
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelFact {
    pub range: Range,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GotoFact {
    pub range: Range,
    pub target: String,
    pub forward: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumFact {
    pub range: Range,
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumeratorFact {
    pub range: Range,
    pub enum_range: Range,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StatementFactRows {
    pub statements: Vec<StatementFact>,
    /// Owners whose conditional-compilation activation is unproven.
    pub undecided: Vec<StatementFact>,
    pub conditions: Vec<ConditionFact>,
    pub loops: Vec<LoopFact>,
    pub switches: Vec<SwitchFact>,
    pub switch_cases: Vec<SwitchCaseFact>,
    pub labels: Vec<LabelFact>,
    pub gotos: Vec<GotoFact>,
    pub enums: Vec<EnumFact>,
    pub enumerators: Vec<EnumeratorFact>,
    retention_charge: crate::retention_budget::LazyRetentionCharge,
}

impl crate::retention_budget::SelfCharged for StatementFactRows {
    fn allocation_charge(&self) -> &crate::retention_budget::AllocationCharge {
        self.retention_charge.allocation_charge()
    }
}

impl StatementFactRows {
    pub fn charge_to_budget(&self, budget: &crate::retention_budget::RetentionBudget) -> bool {
        self.retention_charge.ensure_charged(budget.owner_id(), || {
            crate::retention_budget::AllocationCharge::acquire(
                budget,
                self.estimated_retained_bytes(),
            )
        })
    }

    pub fn valid(&self) -> bool {
        let valid_range = |range: &Range| range.start_byte <= range.end_byte;
        self.statements.iter().all(|fact| valid_range(&fact.range))
            && self.undecided.iter().all(|fact| valid_range(&fact.range))
            && self.conditions.iter().all(|fact| valid_range(&fact.range))
            && self.loops.iter().all(|fact| valid_range(&fact.range))
            && self.switches.iter().all(|fact| valid_range(&fact.range))
            && self
                .switch_cases
                .iter()
                .all(|fact| valid_range(&fact.range))
            && self.labels.iter().all(|fact| valid_range(&fact.range))
            && self.gotos.iter().all(|fact| valid_range(&fact.range))
            && self.enums.iter().all(|fact| valid_range(&fact.range))
            && self.enumerators.iter().all(|fact| {
                valid_range(&fact.range)
                    && valid_range(&fact.enum_range)
                    && fact.enum_range.contains(&fact.range)
            })
    }

    pub fn estimated_retained_bytes(&self) -> usize {
        use crate::allocation_size::allocation_size;
        let mut bytes =
            allocation_size(std::mem::size_of::<Self>() + 2 * std::mem::size_of::<usize>())
                .saturating_add(allocation_size(
                    self.statements
                        .capacity()
                        .saturating_mul(std::mem::size_of::<StatementFact>()),
                ))
                .saturating_add(allocation_size(
                    self.undecided
                        .capacity()
                        .saturating_mul(std::mem::size_of::<StatementFact>()),
                ))
                .saturating_add(allocation_size(
                    self.conditions
                        .capacity()
                        .saturating_mul(std::mem::size_of::<ConditionFact>()),
                ))
                .saturating_add(allocation_size(
                    self.loops
                        .capacity()
                        .saturating_mul(std::mem::size_of::<LoopFact>()),
                ))
                .saturating_add(allocation_size(
                    self.switches
                        .capacity()
                        .saturating_mul(std::mem::size_of::<SwitchFact>()),
                ))
                .saturating_add(allocation_size(
                    self.switch_cases
                        .capacity()
                        .saturating_mul(std::mem::size_of::<SwitchCaseFact>()),
                ))
                .saturating_add(allocation_size(
                    self.labels
                        .capacity()
                        .saturating_mul(std::mem::size_of::<LabelFact>()),
                ))
                .saturating_add(allocation_size(
                    self.gotos
                        .capacity()
                        .saturating_mul(std::mem::size_of::<GotoFact>()),
                ))
                .saturating_add(allocation_size(
                    self.enums
                        .capacity()
                        .saturating_mul(std::mem::size_of::<EnumFact>()),
                ))
                .saturating_add(allocation_size(
                    self.enumerators
                        .capacity()
                        .saturating_mul(std::mem::size_of::<EnumeratorFact>()),
                ));
        for loop_fact in &self.loops {
            bytes = bytes.saturating_add(
                loop_fact
                    .variable
                    .as_ref()
                    .map_or(0, |s| allocation_size(s.capacity())),
            );
        }
        for case in &self.switch_cases {
            bytes = bytes.saturating_add(
                case.value
                    .as_ref()
                    .map_or(0, |s| allocation_size(s.capacity())),
            );
        }
        for label in &self.labels {
            bytes = bytes.saturating_add(allocation_size(label.name.capacity()));
        }
        for goto in &self.gotos {
            bytes = bytes.saturating_add(allocation_size(goto.target.capacity()));
        }
        for enumeration in &self.enums {
            bytes = bytes.saturating_add(
                enumeration
                    .name
                    .as_ref()
                    .map_or(0, |s| allocation_size(s.capacity())),
            );
        }
        for enumerator in &self.enumerators {
            bytes = bytes.saturating_add(allocation_size(enumerator.name.capacity()));
        }
        bytes
    }
}
