//! Bounded, typed evidence about undecided value-type barriers.

use brokk_bifrost_analysis::analyzer::semantic::{ValueTypeBarrierReason, ValueTypePredicate};
use serde::{Deserialize, Deserializer, Serialize};

use crate::{
    PolicySourceLocation, ReportValueError, validate_report_identifier, validate_report_prose,
};

const MAX_NOTES: usize = 64;
const MAX_NOTE_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValueTypeBarrierNote {
    barrier_id: String,
    predicate: ValueTypePredicate,
    reason: ValueTypeBarrierReason,
    location: PolicySourceLocation,
    mapping_kind: String,
    procedure: String,
    value_id: u32,
    phase: String,
    name: Option<String>,
}

impl ValueTypeBarrierNote {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn try_new(
        barrier_id: String,
        predicate: ValueTypePredicate,
        reason: ValueTypeBarrierReason,
        location: PolicySourceLocation,
        mapping_kind: String,
        procedure: String,
        value_id: u32,
        phase: String,
        name: Option<String>,
    ) -> Result<Self, ReportValueError> {
        let note = Self {
            barrier_id,
            predicate,
            reason,
            location,
            mapping_kind,
            procedure,
            value_id,
            phase,
            name,
        };
        note.validate()?;
        Ok(note)
    }

    pub fn barrier_id(&self) -> &str {
        &self.barrier_id
    }
    pub fn predicate(&self) -> ValueTypePredicate {
        self.predicate
    }
    pub fn location(&self) -> &PolicySourceLocation {
        &self.location
    }

    fn validate(&self) -> Result<(), ReportValueError> {
        validate_report_identifier(&self.barrier_id)?;
        validate_report_prose(&self.procedure)?;
        if self.procedure.len() > 256
            || !matches!(
                self.mapping_kind.as_str(),
                "exact" | "enclosing" | "synthetic"
            )
            || !matches!(self.phase.as_str(), "before_effects" | "after_effects")
        {
            return Err(ReportValueError::InvalidIdentifier);
        }
        if let Some(name) = &self.name {
            validate_report_prose(name)?;
            if name.len() > 256 {
                return Err(ReportValueError::ProseTooLong { max_bytes: 256 });
            }
        }
        Ok(())
    }

    pub fn message(&self) -> String {
        let region = self.location.region();
        let where_value = format!(
            "{}:{}:{}",
            self.location.path(),
            region.map_or(1, |region| region.start_line()),
            region.map_or(1, |region| region.start_column())
        );
        let value = self.name.as_deref().unwrap_or("value");
        let enclosing = if self.mapping_kind == "exact" {
            ""
        } else {
            " (enclosing location)"
        };
        let reason = match self.reason {
            ValueTypeBarrierReason::UnsupportedLanguage => "unsupported language",
            ValueTypeBarrierReason::UnknownType => "type is unknown",
            ValueTypeBarrierReason::AmbiguousType => "type is ambiguous",
            ValueTypeBarrierReason::IncompleteType => "type evidence is incomplete",
            ValueTypeBarrierReason::IncompleteEnumSurface => "enum variant inventory is incomplete",
            ValueTypeBarrierReason::UnavailableObservation => "value observation is unavailable",
            ValueTypeBarrierReason::OperationalStop {
                cause:
                    brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause::Budget,
            } => "lookup budget",
            ValueTypeBarrierReason::OperationalStop { .. } => "type proof stopped",
            ValueTypeBarrierReason::Cancelled => "type proof was cancelled",
        };
        let span = self
            .location
            .byte_span()
            .map(|span| format!(" [{}..{}]", span.start(), span.end()))
            .unwrap_or_default();
        format!(
            "Barrier {} ({:?}) undecided for {value} at {where_value}{span}{enclosing}, {} value {}: {reason}; flow retained.",
            self.barrier_id, self.predicate, self.procedure, self.value_id
        )
    }
}

impl ValueTypeBarrierNote {
    #[doc(hidden)]
    pub fn retained_size(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.barrier_id.len()
            + self.location.path().len()
            + self.mapping_kind.len()
            + self.procedure.len()
            + self.phase.len()
            + self.name.as_ref().map_or(0, String::len)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct ValueTypeBarrierNotes {
    entries: Vec<ValueTypeBarrierNote>,
    truncated: bool,
    omitted_lower_bound: u64,
}

impl ValueTypeBarrierNotes {
    #[doc(hidden)]
    pub fn omit_optional_detail(&mut self) -> bool {
        if self.entries.is_empty() {
            return false;
        }
        self.truncated = true;
        self.omitted_lower_bound = self
            .omitted_lower_bound
            .saturating_add(self.entries.len() as u64);
        self.entries = Vec::new();
        true
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && !self.truncated
    }
    pub fn entries(&self) -> &[ValueTypeBarrierNote] {
        &self.entries
    }
    pub fn omitted_lower_bound(&self) -> u64 {
        self.omitted_lower_bound
    }
    #[doc(hidden)]
    pub fn note_omitted(&mut self) {
        self.truncated = true;
        self.omitted_lower_bound = 1;
    }
    #[doc(hidden)]
    pub fn push(&mut self, note: ValueTypeBarrierNote) {
        if self.entries.contains(&note) {
            return;
        }
        let extra = note.retained_size();
        if self.entries.len() == MAX_NOTES
            || self.retained_size().saturating_add(extra) > MAX_NOTE_BYTES
        {
            self.note_omitted();
            return;
        }
        self.entries.push(note);
    }
    #[doc(hidden)]
    pub fn validate(&self) -> Result<(), ReportValueError> {
        if self.entries.len() > MAX_NOTES {
            return Err(ReportValueError::TooManyItems {
                field: "value_type_barrier_notes",
                max_items: MAX_NOTES,
            });
        }
        if self.retained_size() > MAX_NOTE_BYTES {
            return Err(ReportValueError::TooManyBytes {
                field: "value_type_barrier_notes",
                max_bytes: MAX_NOTE_BYTES as u64,
            });
        }
        if self.truncated != (self.omitted_lower_bound > 0) {
            return Err(ReportValueError::InconsistentTruncation {
                field: "value_type_barrier_notes",
            });
        }
        for (index, note) in self.entries.iter().enumerate() {
            note.validate()?;
            if self.entries[..index].contains(note) {
                return Err(ReportValueError::NonCanonicalSet {
                    field: "value_type_barrier_notes",
                });
            }
        }
        Ok(())
    }
}

impl ValueTypeBarrierNotes {
    #[doc(hidden)]
    pub fn retained_size(&self) -> usize {
        std::mem::size_of::<Self>()
            + self
                .entries
                .iter()
                .map(ValueTypeBarrierNote::retained_size)
                .sum::<usize>()
    }
}

impl<'de> Deserialize<'de> for ValueTypeBarrierNotes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            entries: Vec<ValueTypeBarrierNote>,
            truncated: bool,
            omitted_lower_bound: u64,
        }
        let wire = Wire::deserialize(deserializer)?;
        let notes = Self {
            entries: wire.entries,
            truncated: wire.truncated,
            omitted_lower_bound: wire.omitted_lower_bound,
        };
        notes.validate().map_err(serde::de::Error::custom)?;
        Ok(notes)
    }
}
