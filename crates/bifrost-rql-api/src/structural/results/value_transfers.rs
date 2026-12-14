use super::{
    ContractPlace, GuardedPathAlternatives, GuardedPathCallFrame, GuardedPathCollapsedBranch,
    GuardedPathFeasibility, GuardedPathGuard, GuardedPathLoopSummary, GuardedPathOpenFrontier,
    GuardedPathProcedureRef, GuardedPathSiteRef,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// One value transfer: where a value at a selected port of a procedure comes
/// from (upstream) or goes to (downstream), with the ordered IR events that
/// carry it and the guards of the represented route they run on.
///
/// A row is one maximal origin of one operand of the selected port. When the
/// origin is not proven (`proof` is `open_prefix`) the transfers are the
/// proven prefix from the port toward it, and `open` says why it stops.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CodeQueryValueTransfer {
    pub transfer_id: String,
    pub procedure: GuardedPathProcedureRef,
    pub direction: ValueTransferDirection,
    pub port: ValueTransferPort,
    pub depth_requested: u8,
    pub selected_port: ValueTransferSelectedPort,
    pub source: ValueTransferEndpoint,
    pub sink: ValueTransferEndpoint,
    /// The transfers in execution order, from the source to the sink.
    pub transfers: Vec<ValueTransferStep>,
    /// The chain was longer than the transfer cap. Upstream keeps the sink end
    /// and opens the source; downstream keeps the source end and opens the sink.
    pub transfers_truncated: bool,
    pub guards: Vec<GuardedPathGuard>,
    pub collapsed_branches: Vec<GuardedPathCollapsedBranch>,
    pub alternatives: Vec<GuardedPathAlternatives>,
    pub route_count: u64,
    pub loops: Vec<GuardedPathLoopSummary>,
    pub feasibility: GuardedPathFeasibility,
    pub proof: ValueTransferProof,
    pub open: Vec<GuardedPathOpenFrontier>,
    pub complete: bool,
    /// The calls the chain crosses, outermost first: each names the call site,
    /// the callee entered and the bindings of its formals, and `depth` is its
    /// 1-based position in this list. Caller frames of a returned value come
    /// first, outermost caller first and the call into the seed last among
    /// them, followed by the frames of calls entered from there in crossing
    /// order. A guard or step belongs to the frame whose procedure its file
    /// and range lie in. Empty for a row that stays in the seed procedure.
    #[serde(default)]
    #[schemars(default)]
    pub call_frames: Vec<GuardedPathCallFrame>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ValueTransferSelectedPort {
    pub kind: ValueTransferSelectedPortKind,
    /// The IR site of the selected port.
    pub site: Option<GuardedPathSiteRef>,
    /// The port's operand as written, clipped.
    pub written_operand: String,
    /// The receiver or formal an `input` port names, or the receiver or formal
    /// field a write stores to, with its named field path. Absent for a local
    /// root, an index or an unproven place.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(default)]
    pub place: Option<ContractPlace>,
    /// The call of an `argument` or receiver port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(default)]
    pub callee: Option<GuardedPathSiteRef>,
    /// The argument index of an `argument` port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(default)]
    pub ordinal: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ValueTransferEndpoint {
    pub kind: ValueTransferEndpointKind,
    pub site: Option<GuardedPathSiteRef>,
    pub written_operand: Option<String>,
    /// The receiver or formal and the exact field path an `entry_value` or
    /// `input_field` source names. The field is the one read at the `read`
    /// transfer, not a proof of its value at entry: a store on the route can
    /// have changed it.
    pub place: Option<ContractPlace>,
    /// The call a `unknown_return` source takes its value from.
    pub callee: Option<GuardedPathSiteRef>,
    /// The argument index of an `argument` sink; with `callee`, the same call
    /// and index as the selected port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(default)]
    pub ordinal: Option<u32>,
    /// The origin lies beyond a call the requested depth does not enter.
    pub depth_boundary: bool,
    /// The index in the row's `open` of the frontier that stops this endpoint.
    pub open_index: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ValueTransferStep {
    pub tag: ValueTransferTag,
    pub site: Option<GuardedPathSiteRef>,
    /// The exact field path a `read` step reads from its base.
    pub path: Vec<String>,
}

impl CodeQueryValueTransfer {
    /// ` @file:line` for a site in a file other than the row's procedure's, and
    /// nothing for one in its own file, so same-file lines are unchanged.
    fn elsewhere(&self, site: Option<&GuardedPathSiteRef>) -> String {
        match site {
            Some(site) if site.file != self.procedure.file => match site.range {
                Some(range) => format!(" @{}:{}", site.file, range.start_line),
                None => format!(" @{}", site.file),
            },
            _ => String::new(),
        }
    }

    /// The compact lines shared by the MCP text and the REPL. They carry
    /// source text, so a renderer escapes each to one line.
    pub fn text_lines(&self) -> Vec<String> {
        let mut source = format!("source: {}", self.source.kind.label());
        if let Some(place) = &self.source.place {
            source.push(' ');
            source.push_str(&place.display());
        }
        if let Some(written) = &self.source.written_operand {
            source.push_str(&format!(" `{written}`"));
        }
        if self.source.depth_boundary {
            source.push_str(" (depth boundary)");
        }
        source.push_str(&self.elsewhere(self.source.site.as_ref()));
        source.push_str(&format!("; proof: {}", self.proof.label()));
        let mut lines = vec![
            format!(
                "port: {} `{}`",
                self.port.label(),
                self.selected_port.written_operand
            ),
            source,
        ];
        if self.direction == ValueTransferDirection::Downstream {
            let mut sink = format!("sink: {}", self.sink.kind.label());
            if let Some(place) = &self.sink.place {
                sink.push(' ');
                sink.push_str(&place.display());
            }
            if let Some(written) = &self.sink.written_operand {
                sink.push_str(&format!(" `{written}`"));
            }
            if self.sink.depth_boundary {
                sink.push_str(" (depth boundary)");
            }
            sink.push_str(&self.elsewhere(self.sink.site.as_ref()));
            lines.push(sink);
        }
        if !self.transfers.is_empty() {
            let steps: Vec<String> = self
                .transfers
                .iter()
                .map(|step| match step.site.as_ref() {
                    Some(site) => match site.range {
                        Some(range) if site.file != self.procedure.file => {
                            format!("{}@{}:{}", step.tag.label(), site.file, range.start_line)
                        }
                        Some(range) => format!("{}@{}", step.tag.label(), range.start_line),
                        None => step.tag.label().to_owned(),
                    },
                    None => step.tag.label().to_owned(),
                })
                .collect();
            let cut = if self.transfers_truncated {
                match self.direction {
                    ValueTransferDirection::Upstream => " (cut at the origin end)",
                    ValueTransferDirection::Downstream => " (cut at the sink end)",
                }
            } else {
                ""
            };
            lines.push(format!("transfers: {}{cut}", steps.join(" -> ")));
        }
        lines
    }

    /// The fewest guards on any route represented by this row.
    pub fn guard_count(&self) -> u64 {
        let (low, _) =
            super::guarded_paths::arm_extent(&self.alternatives, &|arm| arm.guards.len() as u64);
        (self.guards.len() as u64).saturating_add(low)
    }
}

labeled_enum! { ValueTransferDirection { Upstream => "upstream", Downstream => "downstream" } }
labeled_enum! { ValueTransferPort { Return => "return", Argument => "argument", Input => "input", Write => "write" } }
labeled_enum! { ValueTransferSelectedPortKind { Return => "return", Argument => "argument", Receiver => "receiver", Formal => "formal", ReceiverFormal => "receiver_formal", WriteLocal => "write_local", WriteField => "write_field", WriteIndex => "write_index" } }
labeled_enum! { ValueTransferTag { Bind => "bind", Read => "read", Construct => "construct", Store => "store", Project => "project", Transform => "transform", Argument => "argument", ActualFormal => "actual_formal", ReturnResult => "return_result" } }
labeled_enum! { ValueTransferEndpointKind { Literal => "literal", EntryValue => "entry_value", InputField => "input_field", UnknownReturn => "unknown_return", Recurrence => "recurrence", Open => "open", Returned => "returned", Argument => "argument", Assigned => "assigned", Stored => "stored", Formal => "formal", Read => "read", BranchTest => "branch_test", Transform => "transform", DepthBoundary => "depth_boundary", Killed => "killed" } }
labeled_enum! { ValueTransferProof { Closed => "closed", OpenPrefix => "open_prefix" } }

#[cfg(any(test, feature = "test-support", feature = "query-result-fixtures"))]
pub fn value_transfer_fixture() -> CodeQueryValueTransfer {
    let mut path = super::guarded_path_fixture();
    path.event.kind = super::GuardedPathEventKind::Return;
    path.event.raise_certainty = None;
    let site = GuardedPathSiteRef {
        file: "entry.rs".to_owned(),
        range: None,
        call_site_id: None,
        ast_id: None,
        snippet: Some("value".to_owned()),
    };
    CodeQueryValueTransfer {
        transfer_id: "fixture-transfer".to_owned(),
        procedure: path.procedure,
        direction: ValueTransferDirection::Upstream,
        port: ValueTransferPort::Return,
        depth_requested: 2,
        selected_port: ValueTransferSelectedPort {
            kind: ValueTransferSelectedPortKind::Return,
            site: Some(site.clone()),
            written_operand: "value".to_owned(),
            place: None,
            callee: None,
            ordinal: None,
        },
        source: ValueTransferEndpoint {
            kind: ValueTransferEndpointKind::EntryValue,
            site: Some(site.clone()),
            written_operand: Some("value".to_owned()),
            place: Some(ContractPlace {
                port: super::ContractPort::Formal { index: 0 },
                path: Vec::new(),
            }),
            callee: None,
            ordinal: None,
            depth_boundary: false,
            open_index: None,
        },
        sink: ValueTransferEndpoint {
            kind: ValueTransferEndpointKind::Returned,
            site: Some(site.clone()),
            written_operand: Some("value".to_owned()),
            place: None,
            callee: None,
            ordinal: None,
            depth_boundary: false,
            open_index: None,
        },
        transfers_truncated: false,
        transfers: vec![ValueTransferStep {
            tag: ValueTransferTag::Bind,
            site: Some(site),
            path: Vec::new(),
        }],
        guards: path.guards,
        collapsed_branches: path.collapsed_branches,
        alternatives: path.alternatives,
        route_count: path.route_count,
        loops: path.loops,
        feasibility: path.feasibility,
        proof: ValueTransferProof::Closed,
        open: path.open,
        complete: path.complete,
        call_frames: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn downstream_text_names_the_sink_and_cut_end() {
        let mut row = value_transfer_fixture();
        row.direction = ValueTransferDirection::Downstream;
        row.sink.kind = ValueTransferEndpointKind::DepthBoundary;
        row.sink.depth_boundary = true;
        row.transfers_truncated = true;
        let lines = row.text_lines();
        assert!(
            lines.iter().any(
                |line| line.contains("sink: depth_boundary") && line.contains("depth boundary")
            )
        );
        assert!(
            lines
                .iter()
                .any(|line| line.contains("cut at the sink end"))
        );
    }

    #[test]
    fn text_names_the_file_only_of_a_site_in_another_file() {
        let mut row = value_transfer_fixture();
        let own = row.procedure.file.clone();
        let step_line = |row: &CodeQueryValueTransfer| {
            row.text_lines()
                .into_iter()
                .find(|line| line.starts_with("transfers:"))
                .expect("a transfers line")
        };
        let range = crate::structural::results::CodeQueryRange {
            start_line: 7,
            start_column: 1,
            end_line: 7,
            end_column: 4,
        };
        for step in &mut row.transfers {
            let site = step.site.as_mut().expect("a step site");
            site.file = own.clone();
            site.range = Some(range);
        }
        row.source.site.as_mut().unwrap().range = Some(range);
        let same = step_line(&row);
        assert!(same.contains("@7") && !same.contains(&own), "{same}");
        row.transfers[0].site.as_mut().unwrap().file = "other.rs".to_owned();
        row.source.site.as_mut().unwrap().file = "other.rs".to_owned();
        let elsewhere = step_line(&row);
        assert!(elsewhere.contains("bind@other.rs:7"), "{elsewhere}");
        assert!(
            row.text_lines()
                .iter()
                .any(|line| line.starts_with("source:") && line.contains(" @other.rs:")),
            "{:?}",
            row.text_lines()
        );
    }
}
