use brokk_bifrost_core::analyzer::work_budget::{WorkBudgetShortfall, define_work_dimensions};
use std::fmt;

/// The exact physical language namespace used by the analyzer store. This is
/// intentionally distinct from semantic `Language`: adapters may publish more
/// than one physical projection for the same semantic language (for example
/// TypeScript/TSX and C/C++).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageLanguageKey(String);

impl StorageLanguageKey {
    /// Retain the exact key returned by a language adapter.
    pub fn from_adapter(key: &'static str) -> Self {
        Self(key.to_owned())
    }

    #[doc(hidden)]
    pub fn from_store(key: String) -> Self {
        Self(key)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

define_work_dimensions! {
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum SemanticBudgetDimension;
    /// Work performed or limits applied while materializing semantic facts.
    ///
    /// Deserializable because a reused policy evaluation unit replays the
    /// exact semantic charge its own work made, and that charge outlives the
    /// process that measured it.
    #[derive(
        Debug, Default, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
    )]
    #[serde(deny_unknown_fields)]
    pub struct SemanticWork;
    all: pub [16];
    SourceBytes => source_bytes = 16 * 1024 * 1024,
    Procedures => procedures = 10_000,
    Blocks => blocks = 100_000,
    ProgramPoints => program_points = 1_000_000,
    Values => values = 1_000_000,
    Allocations => allocations = 100_000,
    CallSites => call_sites = 100_000,
    MemoryLocations => memory_locations = 250_000,
    Captures => captures = 100_000,
    SourceMappings => source_mappings = 1_000_000,
    Evidence => evidence = 250_000,
    Gaps => gaps = 100_000,
    Events => events = 4_000_000,
    ControlEdges => control_edges = 2_000_000,
    NestedEntries => nested_entries = 8_000_000,
    OwnedTextBytes => owned_text_bytes = 32 * 1024 * 1024,
}

/// Public semantic budget categories used by diagnostics and extension
/// results. Internal ledger dimensions intentionally project onto this small,
/// stable vocabulary.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SemanticBudgetLane {
    Source,
    Rows,
    RetainedBytes,
    Files,
}

impl SemanticBudgetLane {
    pub const LABELS: &'static [&'static str] = &["source", "rows", "retained_bytes", "files"];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Rows => "rows",
            Self::RetainedBytes => "retained_bytes",
            Self::Files => "files",
        }
    }
}

impl SemanticBudgetDimension {
    pub const fn public_lane(self) -> SemanticBudgetLane {
        match self {
            Self::SourceBytes => SemanticBudgetLane::Source,
            Self::Procedures
            | Self::Blocks
            | Self::ProgramPoints
            | Self::Values
            | Self::Allocations
            | Self::CallSites
            | Self::MemoryLocations
            | Self::Captures
            | Self::SourceMappings
            | Self::Evidence
            | Self::Gaps
            | Self::Events
            | Self::ControlEdges
            | Self::NestedEntries => SemanticBudgetLane::Rows,
            Self::OwnedTextBytes => SemanticBudgetLane::RetainedBytes,
        }
    }
}

impl SemanticWork {
    /// Add work conservatively, using a uniformly maximal sentinel if any
    /// dimension overflows.
    pub fn conservative_add(self, other: Self) -> Self {
        self.checked_add(other)
            .unwrap_or_else(|| Self::uniform(usize::MAX))
    }

    pub const fn component_max(self, other: Self) -> Self {
        Self {
            source_bytes: if self.source_bytes > other.source_bytes {
                self.source_bytes
            } else {
                other.source_bytes
            },
            procedures: if self.procedures > other.procedures {
                self.procedures
            } else {
                other.procedures
            },
            blocks: if self.blocks > other.blocks {
                self.blocks
            } else {
                other.blocks
            },
            program_points: if self.program_points > other.program_points {
                self.program_points
            } else {
                other.program_points
            },
            values: if self.values > other.values {
                self.values
            } else {
                other.values
            },
            allocations: if self.allocations > other.allocations {
                self.allocations
            } else {
                other.allocations
            },
            call_sites: if self.call_sites > other.call_sites {
                self.call_sites
            } else {
                other.call_sites
            },
            memory_locations: if self.memory_locations > other.memory_locations {
                self.memory_locations
            } else {
                other.memory_locations
            },
            captures: if self.captures > other.captures {
                self.captures
            } else {
                other.captures
            },
            source_mappings: if self.source_mappings > other.source_mappings {
                self.source_mappings
            } else {
                other.source_mappings
            },
            evidence: if self.evidence > other.evidence {
                self.evidence
            } else {
                other.evidence
            },
            gaps: if self.gaps > other.gaps {
                self.gaps
            } else {
                other.gaps
            },
            events: if self.events > other.events {
                self.events
            } else {
                other.events
            },
            control_edges: if self.control_edges > other.control_edges {
                self.control_edges
            } else {
                other.control_edges
            },
            nested_entries: if self.nested_entries > other.nested_entries {
                self.nested_entries
            } else {
                other.nested_entries
            },
            owned_text_bytes: if self.owned_text_bytes > other.owned_text_bytes {
                self.owned_text_bytes
            } else {
                other.owned_text_bytes
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SemanticBudgetExceeded {
    dimension: SemanticBudgetDimension,
    limit: usize,
    attempted: usize,
}

impl SemanticBudgetExceeded {
    /// Rebuild a recorded exceedance, as the semantic IR row decoder does for
    /// a stored budget gap or publication outcome.
    #[doc(hidden)]
    pub const fn new(dimension: SemanticBudgetDimension, limit: usize, attempted: usize) -> Self {
        Self {
            dimension,
            limit,
            attempted,
        }
    }

    pub const fn dimension(self) -> SemanticBudgetDimension {
        self.dimension
    }

    pub const fn limit(self) -> usize {
        self.limit
    }

    /// A known minimum for SourceBytes: a capped reader may stop before it
    /// knows the full source length. Other dimensions report the attempted census.
    pub const fn attempted(self) -> usize {
        self.attempted
    }
}

impl fmt::Display for SemanticBudgetExceeded {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "semantic resident `{}` (`{}`) {} {}{} against limit {}",
            self.dimension.public_lane().label(),
            self.dimension.label(),
            if matches!(
                self.dimension,
                SemanticBudgetDimension::NestedEntries | SemanticBudgetDimension::OwnedTextBytes
            ) {
                "peak"
            } else {
                "attempted"
            },
            if self.dimension == SemanticBudgetDimension::SourceBytes {
                "at least "
            } else {
                ""
            },
            self.attempted,
            self.limit
        )
    }
}

impl std::error::Error for SemanticBudgetExceeded {}

impl From<WorkBudgetShortfall<SemanticBudgetDimension>> for SemanticBudgetExceeded {
    fn from(shortfall: WorkBudgetShortfall<SemanticBudgetDimension>) -> Self {
        Self {
            dimension: shortfall.dimension(),
            limit: shortfall.limit(),
            attempted: shortfall.attempted(),
        }
    }
}
