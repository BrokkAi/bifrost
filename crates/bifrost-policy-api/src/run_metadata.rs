//! Run metadata values.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum UnknownVerdict {
    /// Retain the findings, publish the inconclusive completion with its typed
    /// reasons, and let the batch exit unreliable. The fail-safe default.
    #[default]
    Abstain,
    /// Retain the same findings and the same inconclusive completion, mark the
    /// run so a reader knows its findings are unreliable, and let the batch
    /// exit on the findings alone.
    WarnUnreliable,
    /// Treat the blocked verdict as a gate failure at the policy's own
    /// severity, and say in a diagnostic which unknown caused it.
    FailClosed,
    /// Publish explicit may evidence as possible findings without discharging
    /// coverage obligations. Existing flow and taint publication is unchanged.
    TreatMayAsFinding,
}

impl UnknownVerdict {
    /// The one spelling this verdict has: authored source, canonical policy
    /// projection, and report JSON all use it.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Abstain => "abstain",
            Self::WarnUnreliable => "warn-unreliable",
            Self::FailClosed => "fail-closed",
            Self::TreatMayAsFinding => "treat-may-as-finding",
        }
    }
}

impl fmt::Display for UnknownVerdict {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

/// The engine that answers one compiled taint policy. The rule
/// `select_taint_engine` runs before any solve, and candidate mode rechecks
/// after adding store-write observation sinks. It
/// is not a fallback: a composition that cannot complete reports incomplete
/// and never restarts on the ICFG engine.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[doc(hidden)]
pub enum TaintEngine {
    Composition,
    Icfg { reason: Box<str> },
}

impl TaintEngine {
    /// The engine name the timing note prints.
    #[doc(hidden)]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Composition => "composition",
            Self::Icfg { .. } => "icfg",
        }
    }

    /// Why the ICFG engine answers, or `None` for the composition.
    #[doc(hidden)]
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Composition => None,
            Self::Icfg { reason } => Some(reason.as_ref()),
        }
    }

    /// The run output form: `composition`, or `icfg (<reason>)`.
    #[doc(hidden)]
    pub fn render(&self) -> String {
        match self.reason() {
            None => self.name().to_owned(),
            Some(reason) => format!("{} ({reason})", self.name()),
        }
    }
}

/// Serialize the optional authored verdict using its report spelling.
#[doc(hidden)]
pub fn serialize_unknown_verdict<S>(
    value: &Option<UnknownVerdict>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match value {
        Some(verdict) => serializer.serialize_str(verdict.label()),
        None => serializer.serialize_none(),
    }
}
