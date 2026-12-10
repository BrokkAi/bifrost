//! Bounded presentation paths for concise taint findings.

use crate::{
    PolicySourceLocation, RetainedSize, WitnessId, retained_extra, retained_size_with_extras,
};
use serde::Serialize;

const MAX_DISPLAY_LABEL_BYTES: usize = 160;
const TRUNCATED_LABEL_SUFFIX: &str = "...";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintDisplayStepKind {
    Source,
    Propagation,
    Call,
    Return,
    Sink,
}

impl TaintDisplayStepKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Propagation => "propagation",
            Self::Call => "call",
            Self::Return => "return",
            Self::Sink => "sink",
        }
    }

    pub const fn is_boundary(self) -> bool {
        matches!(self, Self::Call | Self::Return)
    }

    pub const fn information_rank(self) -> u8 {
        match self {
            Self::Source | Self::Sink => 4,
            Self::Call | Self::Return => 3,
            Self::Propagation => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct TaintDisplayStep {
    kind: TaintDisplayStepKind,
    location: PolicySourceLocation,
    label: String,
}

impl TaintDisplayStep {
    pub fn new(
        kind: TaintDisplayStepKind,
        location: PolicySourceLocation,
        label: impl AsRef<str>,
    ) -> Self {
        Self {
            kind,
            location,
            label: normalize_label(label.as_ref()),
        }
    }

    pub const fn kind(&self) -> TaintDisplayStepKind {
        self.kind
    }

    pub const fn location(&self) -> &PolicySourceLocation {
        &self.location
    }

    pub fn label(&self) -> &str {
        &self.label
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TaintDisplayPath {
    schema_version: u32,
    representative_witness_id: WitnessId,
    witness_ids: Vec<WitnessId>,
    steps: Vec<TaintDisplayStep>,
    canonical_incomplete: bool,
    omitted_meaningful_steps: u64,
    alternatives_truncated: bool,
    omitted_alternative_paths_lower_bound: u64,
    omitted_witnesses_lower_bound: u64,
}

#[derive(Debug, Clone, Default)]
pub struct TaintDisplayPathCache(Option<Box<TaintDisplayPath>>);

impl TaintDisplayPathCache {
    pub fn get(&self) -> Option<&TaintDisplayPath> {
        self.0.as_deref()
    }

    pub fn attach(&mut self, path: Option<TaintDisplayPath>) {
        debug_assert!(self.0.is_none());
        self.0 = path.map(Box::new);
    }

    pub const fn is_empty(&self) -> bool {
        self.0.is_none()
    }
}

impl Serialize for TaintDisplayPathCache {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self.get() {
            Some(path) => path.serialize(serializer),
            None => serializer.serialize_none(),
        }
    }
}

impl PartialEq for TaintDisplayPathCache {
    fn eq(&self, _other: &Self) -> bool {
        // Presentation data does not participate in canonical finding equality.
        true
    }
}

impl RetainedSize for TaintDisplayStep {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(
            self,
            [retained_extra(&self.location), self.label.capacity()],
        )
    }
}

impl RetainedSize for TaintDisplayPath {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(
            self,
            [
                retained_extra(&self.representative_witness_id),
                retained_extra(&self.witness_ids),
                retained_extra(&self.steps),
            ],
        )
    }
}

impl TaintDisplayPath {
    pub const SCHEMA_VERSION: u32 = 1;

    /// Construct a presentation path from the bounded projection.
    #[doc(hidden)]
    pub fn new(
        witness_id: WitnessId,
        steps: Vec<TaintDisplayStep>,
        canonical_incomplete: bool,
        omitted_meaningful_steps: u64,
    ) -> Self {
        Self {
            schema_version: Self::SCHEMA_VERSION,
            representative_witness_id: witness_id.clone(),
            witness_ids: vec![witness_id],
            steps,
            canonical_incomplete,
            omitted_meaningful_steps,
            alternatives_truncated: false,
            omitted_alternative_paths_lower_bound: 0,
            omitted_witnesses_lower_bound: 0,
        }
    }

    /// Attach the selected path's grouped witness and omission counts.
    #[doc(hidden)]
    pub fn set_selection(
        &mut self,
        mut witness_ids: Vec<WitnessId>,
        omitted_alternative_paths_lower_bound: u64,
        omitted_witnesses_lower_bound: u64,
    ) {
        witness_ids.sort();
        witness_ids.dedup();
        self.witness_ids = witness_ids;
        self.alternatives_truncated = omitted_witnesses_lower_bound > 0;
        self.omitted_alternative_paths_lower_bound = omitted_alternative_paths_lower_bound;
        self.omitted_witnesses_lower_bound = omitted_witnesses_lower_bound;
    }

    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    pub fn steps(&self) -> &[TaintDisplayStep] {
        &self.steps
    }

    pub const fn witness_id(&self) -> &WitnessId {
        &self.representative_witness_id
    }

    pub fn witness_ids(&self) -> &[WitnessId] {
        &self.witness_ids
    }

    pub const fn canonical_incomplete(&self) -> bool {
        self.canonical_incomplete
    }

    pub const fn omitted_meaningful_steps(&self) -> u64 {
        self.omitted_meaningful_steps
    }

    pub const fn alternatives_truncated(&self) -> bool {
        self.alternatives_truncated
    }

    pub const fn omitted_alternative_paths_lower_bound(&self) -> u64 {
        self.omitted_alternative_paths_lower_bound
    }

    pub const fn omitted_witnesses_lower_bound(&self) -> u64 {
        self.omitted_witnesses_lower_bound
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn for_test(
        steps: Vec<TaintDisplayStep>,
        canonical_incomplete: bool,
        omitted_meaningful_steps: u64,
    ) -> Self {
        let witness_id = WitnessId::try_new("test", "display").unwrap();
        Self {
            schema_version: Self::SCHEMA_VERSION,
            representative_witness_id: witness_id.clone(),
            witness_ids: vec![witness_id],
            steps,
            canonical_incomplete,
            omitted_meaningful_steps,
            alternatives_truncated: false,
            omitted_alternative_paths_lower_bound: 0,
            omitted_witnesses_lower_bound: 0,
        }
    }
}

fn normalize_label(label: &str) -> String {
    let mut normalized = String::new();
    let mut whitespace = false;
    for character in label.trim().chars() {
        if character.is_whitespace() {
            whitespace = !normalized.is_empty();
            continue;
        }
        if whitespace {
            normalized.push(' ');
            whitespace = false;
        }
        normalized.push(character);
    }
    if normalized.is_empty() {
        normalized.push('-');
    }
    if normalized.len() <= MAX_DISPLAY_LABEL_BYTES {
        return normalized;
    }
    let mut boundary = MAX_DISPLAY_LABEL_BYTES.saturating_sub(TRUNCATED_LABEL_SUFFIX.len());
    while !normalized.is_char_boundary(boundary) {
        boundary -= 1;
    }
    normalized.truncate(boundary);
    normalized.push_str(TRUNCATED_LABEL_SUFFIX);
    normalized
}
