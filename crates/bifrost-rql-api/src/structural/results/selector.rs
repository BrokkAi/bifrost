use super::{CodeQueryRange, QueryResult, QueryResultItem, QueryResultValue};
use serde::Serialize;

/// Live selected-row facts; these types never enter the persisted unit shape.
#[derive(Debug, Clone, Serialize)]
pub struct SelectorCallSiteFacts {
    pub proof: &'static str,
    pub completeness: &'static str,
    pub coverage: &'static str,
}
#[derive(Debug, Clone, Serialize)]
pub struct SelectorExpressionSiteFacts {
    /// Source bytes of the call this input is written in.
    pub call_byte_range: std::ops::Range<usize>,
    pub input_kind: &'static str,
    pub parameter_index: Option<usize>,
    pub parameter_name: Option<String>,
}
#[derive(Debug, Clone, Serialize)]
pub struct SelectorCallArgumentFacts {
    pub id: String,
    pub group_id: String,
    pub site_id: String,
    /// Source bytes of the call this argument is written in.
    pub call_byte_range: std::ops::Range<usize>,
    pub argument_index: usize,
}
#[derive(Debug, Clone, Serialize)]
pub struct SelectorCallBindingFacts {
    pub possible_runtime_target: bool,
    pub has_source_target: bool,
    pub workspace_declaration_proven: bool,
    pub id: String,
    pub site_id: String,
    pub site_ast_id: String,
    pub program_point_id: Option<String>,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    /// Source bytes of the whole call, also on a row that spans one actual.
    pub call_byte_range: std::ops::Range<usize>,
    pub group_id: Option<String>,
    pub argument_id: Option<String>,
    pub binding_id: Option<String>,
    pub path_identity: Option<String>,
    pub declared_target_id: Option<String>,
    pub semantic_target_id: Option<String>,
    pub target_origin: Option<&'static str>,
    pub dispatch_outcome: &'static str,
    pub dispatch_coverage: &'static str,
    pub dispatch_proof: Option<&'static str>,
    pub dispatch_completeness: Option<&'static str>,
    pub dispatch_target_count: usize,
    pub dispatch_targets_truncated: bool,
    pub selector_exact: bool,
    pub selector_proof: Option<&'static str>,
    pub selector_summary_id: Option<String>,
    pub selector_summary_model_id: Option<String>,
    pub selector_summary_pack_id: Option<String>,
    pub selector_summary_active_set_hash: Option<String>,
    pub selector_summary_pack_digest: Option<String>,
    pub selector_summary_pack_version: Option<String>,
    pub selector_summary_record_id: Option<String>,
    pub selector_summary_origin: Option<&'static str>,
    pub selector_summary_model_proof: Option<&'static str>,
    pub selector_summary_completeness: Option<&'static str>,
    pub selector_summary_producer: Option<String>,
    pub selector_summary_producer_version: Option<String>,
    pub signature_id: Option<String>,
    pub model_callable_id: Option<String>,
    pub formal_layout_id: Option<String>,
    pub model_id: Option<String>,
    pub receiver_type_id: Option<String>,
    pub pack_id: Option<String>,
    pub model_active_set_hash: Option<String>,
    pub model_pack_digest: Option<String>,
    pub model_pack_version: Option<String>,
    pub model_record_id: Option<String>,
    pub model_activation_status: Option<String>,
    pub model_activation_reason: Option<String>,
    pub model_activation_source_kind: Option<String>,
    pub model_activation_source_id: Option<String>,
    pub model_origin: Option<&'static str>,
    pub model_proof: Option<&'static str>,
    pub model_completeness: Option<&'static str>,
    pub model_ambiguous: Option<bool>,
    pub model_producer: Option<String>,
    pub model_producer_version: Option<String>,
    pub actual_index: Option<usize>,
    pub actual_name: Option<String>,
    pub formal_index: Option<usize>,
    pub formal_name: Option<String>,
    pub binding_kind: Option<&'static str>,
    pub conversion: Option<String>,
    pub conversion_status: &'static str,
    pub conversion_reason:
        Option<brokk_bifrost_analysis::analyzer::usages::call_conversion::ConversionUnknown>,
    pub mapping: &'static str,
    pub reason: Option<&'static str>,
    pub coverage: &'static str,
    pub actual_count: usize,
    pub bound_count: usize,
    pub terminal: bool,
}

pub type SelectorResultValue = QueryResultValue<
    Box<SelectorCallSiteFacts>,
    Box<SelectorExpressionSiteFacts>,
    Box<SelectorCallArgumentFacts>,
    Box<SelectorCallBindingFacts>,
>;
pub type SelectorResultItem = QueryResultItem<SelectorResultValue>;
pub type SelectorQueryResult = QueryResult<SelectorResultItem>;
