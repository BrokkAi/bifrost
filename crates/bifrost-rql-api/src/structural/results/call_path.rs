//! Portable static call-path certificates carried by call-reachability rows.

use super::{CodeQueryRange, DiagnosticExecutionCause};
use serde::{Deserialize, Serialize};

/// A portable exact source occurrence, independent of allocation and artifact handles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallPathLocation {
    pub rel_path: String,
    pub byte_span: std::ops::Range<usize>,
    pub display_range: CodeQueryRange,
}

/// The structured proof used to admit an edge; ordinary UsageProof alone is insufficient.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StaticCallProof {
    DirectDeclaration,
    NonvirtualReceiver,
    ExactExternalProcedure,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallPathSource {
    pub location: CallPathLocation,
    pub identity: String,
    pub expansion_origin: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallPathEdge {
    pub caller: String,
    pub call_site: CallPathLocation,
    pub static_target: String,
    pub proof: StaticCallProof,
    /// The closure the call is written in, when it sits in a closure nested in
    /// `caller`. The edge is then a conservative may-reach: the path does not
    /// prove that the closure is invoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_closure: Option<CallPathLocation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticCallPath {
    pub source: CallPathSource,
    pub primary_root: CallPathLocation,
    pub root_identity: String,
    /// Root outward, including the final selected sink call.
    pub edges: Vec<CallPathEdge>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CallPathGap {
    UnreadableOwner,
    UncertifiedDispatch,
    ExternalBodyUnavailable,
    MissingExpansionProvenance,
    RelationIncomplete,
    DepthBoundReached,
    ExecutionBudget,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CallPathCoverage {
    Complete,
    Incomplete(Vec<CallPathGap>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CallPathEvidence {
    pub paths: Vec<StaticCallPath>,
    pub coverage: CallPathCoverage,
    pub operational_causes: Vec<DiagnosticExecutionCause>,
    pub truncated: bool,
}

impl CallPathEvidence {
    pub fn add_operational_cause(&mut self, cause: DiagnosticExecutionCause) {
        if !self.operational_causes.contains(&cause) {
            self.operational_causes.push(cause);
            self.operational_causes.sort_unstable();
        }
    }

    pub fn add_gap(&mut self, gap: CallPathGap) {
        assert_ne!(
            gap,
            CallPathGap::DepthBoundReached,
            "depth requires caller provenance"
        );
        let cause = match gap {
            CallPathGap::Cancelled => DiagnosticExecutionCause::Cancelled,
            CallPathGap::ExecutionBudget => DiagnosticExecutionCause::Budget,
            _ => DiagnosticExecutionCause::Provider,
        };
        self.add_caused_gap(gap, cause);
    }

    pub fn add_caused_gap(&mut self, gap: CallPathGap, cause: DiagnosticExecutionCause) {
        assert_ne!(
            gap,
            CallPathGap::DepthBoundReached,
            "depth requires caller provenance"
        );
        self.add_operational_cause(cause);
        self.insert_gap(gap);
    }

    pub fn add_depth_bound(&mut self, caller_depth: std::num::NonZeroUsize) {
        assert!(caller_depth.get() > 0);
        self.insert_gap(CallPathGap::DepthBoundReached);
    }

    fn insert_gap(&mut self, gap: CallPathGap) {
        let CallPathCoverage::Incomplete(gaps) = &mut self.coverage else {
            self.coverage = CallPathCoverage::Incomplete(vec![gap]);
            return;
        };
        if !gaps.contains(&gap) {
            gaps.push(gap);
            gaps.sort_unstable();
        }
    }

    pub fn merge(&mut self, other: Self) {
        self.paths.extend(other.paths);
        for cause in other.operational_causes {
            self.add_operational_cause(cause);
        }
        self.truncated |= other.truncated;
        if let CallPathCoverage::Incomplete(gaps) = other.coverage {
            for gap in gaps {
                self.insert_gap(gap);
            }
        }
        self.canonicalize();
        // The source certificates already paid for their owned buffers. Do not
        // retain extra growth capacity introduced while combining set rows.
        self.paths.shrink_to_fit();
        self.operational_causes.shrink_to_fit();
        if let CallPathCoverage::Incomplete(gaps) = &mut self.coverage {
            gaps.shrink_to_fit();
        }
    }

    pub fn canonicalize(&mut self) {
        self.paths.sort_by_cached_key(|path| {
            (
                path.source.location.rel_path.clone(),
                path.source.location.byte_span.start,
                path.source.location.byte_span.end,
                path.source.expansion_origin.clone(),
                path.edges.last().map(|edge| {
                    (
                        edge.call_site.rel_path.clone(),
                        edge.call_site.byte_span.start,
                        edge.call_site.byte_span.end,
                        edge.static_target.clone(),
                    )
                }),
                path.edges
                    .iter()
                    .map(|edge| {
                        (
                            edge.caller.clone(),
                            edge.call_site.rel_path.clone(),
                            edge.call_site.byte_span.start,
                            edge.call_site.byte_span.end,
                            edge.static_target.clone(),
                        )
                    })
                    .collect::<Vec<_>>(),
            )
        });
        self.paths.dedup();
    }

    /// Validate both endpoints and every correlated edge on retained-unit hydration.
    pub fn validate(&self) -> bool {
        if self
            .operational_causes
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
            || (self.coverage == CallPathCoverage::Complete && !self.operational_causes.is_empty())
        {
            return false;
        }
        let valid_location = |location: &CallPathLocation| {
            !location.rel_path.is_empty()
                && !std::path::Path::new(&location.rel_path).is_absolute()
                && std::path::Path::new(&location.rel_path)
                    .components()
                    .all(|part| matches!(part, std::path::Component::Normal(_)))
                && location.byte_span.start < location.byte_span.end
                && location.display_range.start_line > 0
                && location.display_range.start_column > 0
                && location.display_range.end_column > 0
                && (location.display_range.end_line != location.display_range.start_line
                    || location.display_range.end_column >= location.display_range.start_column)
                && location.display_range.end_line >= location.display_range.start_line
        };
        !self.paths.is_empty()
            && self.paths.iter().all(|path| {
                valid_location(&path.source.location)
                    && valid_location(&path.primary_root)
                    && !path.source.identity.is_empty()
                    && !path.root_identity.is_empty()
                    && !path.edges.is_empty()
                    && path.edges.iter().all(|edge| {
                        valid_location(&edge.call_site)
                            && !edge.caller.is_empty()
                            && !edge.static_target.is_empty()
                            && edge.via_closure.as_ref().is_none_or(|closure| {
                                valid_location(closure)
                                    && closure.rel_path == edge.call_site.rel_path
                                    && closure.byte_span.start <= edge.call_site.byte_span.start
                                    && edge.call_site.byte_span.end <= closure.byte_span.end
                            })
                    })
                    && path.edges.first().is_some_and(|edge| {
                        edge.caller == path.root_identity
                            && edge.call_site.rel_path == path.primary_root.rel_path
                            && edge.call_site.byte_span.start >= path.primary_root.byte_span.start
                            && edge.call_site.byte_span.end <= path.primary_root.byte_span.end
                    })
                    && path
                        .edges
                        .windows(2)
                        .all(|edges| edges[0].static_target == edges[1].caller)
            })
    }

    /// Full owned allocations, including vector capacity and endpoint strings.
    pub fn retained_bytes(&self) -> usize {
        let location_heap = |location: &CallPathLocation| location.rel_path.capacity();
        let mut bytes = std::mem::size_of::<Self>()
            + self.paths.capacity() * std::mem::size_of::<StaticCallPath>();
        for path in &self.paths {
            bytes = bytes
                .saturating_add(location_heap(&path.source.location))
                .saturating_add(path.source.identity.capacity())
                .saturating_add(
                    path.source
                        .expansion_origin
                        .as_ref()
                        .map_or(0, String::capacity),
                )
                .saturating_add(location_heap(&path.primary_root))
                .saturating_add(path.root_identity.capacity())
                .saturating_add(path.edges.capacity() * std::mem::size_of::<CallPathEdge>());
            for edge in &path.edges {
                bytes = bytes
                    .saturating_add(edge.caller.capacity())
                    .saturating_add(edge.static_target.capacity())
                    .saturating_add(location_heap(&edge.call_site))
                    .saturating_add(edge.via_closure.as_ref().map_or(0, location_heap));
            }
        }
        if let CallPathCoverage::Incomplete(gaps) = &self.coverage {
            bytes = bytes.saturating_add(gaps.capacity() * std::mem::size_of::<CallPathGap>());
        }
        bytes.saturating_add(
            self.operational_causes.capacity() * std::mem::size_of::<DiagnosticExecutionCause>(),
        )
    }
}

impl<'de> Deserialize<'de> for CallPathEvidence {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            paths: Vec<StaticCallPath>,
            coverage: CallPathCoverage,
            operational_causes: Vec<DiagnosticExecutionCause>,
            truncated: bool,
        }
        let wire = Wire::deserialize(deserializer)?;
        let evidence = Self {
            paths: wire.paths,
            coverage: wire.coverage,
            operational_causes: wire.operational_causes,
            truncated: wire.truncated,
        };
        if !evidence.validate() {
            return Err(serde::de::Error::custom(
                "invalid static call-path certificate",
            ));
        }
        Ok(evidence)
    }
}
