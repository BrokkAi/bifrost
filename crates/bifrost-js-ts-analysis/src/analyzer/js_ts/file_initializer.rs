//! JS/TS file-initializer barrier tables; the shared walk is in `bifrost-analysis/src/analyzer/languages.rs`.

use brokk_bifrost_core::analyzer::model::{CodeUnit, Language, ProjectFile, Range};
use brokk_bifrost_core::cancellation::CancellationToken;

const JAVASCRIPT_FILE_INITIALIZER_BARRIERS:
    brokk_bifrost_analysis::analyzer::languages::FileInitializerCallBarriers =
    brokk_bifrost_analysis::analyzer::languages::FileInitializerCallBarriers {
        kinds: &[
            "function_declaration",
            "function_expression",
            "generator_function_declaration",
            "generator_function",
            "arrow_function",
            "method_definition",
            "class",
            "class_declaration",
            "class_body",
            "class_static_block",
            "field_definition",
            "public_field_definition",
        ],
        additional_boundary: None,
        allow_anonymous_class_arguments: false,
        reject_first_class_callable: false,
        reject_defined_operands: false,
    };

const TYPESCRIPT_FILE_INITIALIZER_BARRIERS:
    brokk_bifrost_analysis::analyzer::languages::FileInitializerCallBarriers =
    brokk_bifrost_analysis::analyzer::languages::FileInitializerCallBarriers {
        kinds: &[
            "function_declaration",
            "function_signature",
            "function_expression",
            "generator_function_declaration",
            "generator_function",
            "arrow_function",
            "method_definition",
            "class",
            "class_declaration",
            "abstract_class_declaration",
            "class_body",
            "class_static_block",
            "field_definition",
            "public_field_definition",
            "module",
            "internal_module",
            "ambient_declaration",
            "interface_declaration",
            "type_alias_declaration",
            "type_annotation",
            "type_parameters",
            "type_parameter",
            "type_arguments",
            "abstract_method_signature",
            "method_signature",
            "property_signature",
        ],
        additional_boundary: None,
        allow_anonymous_class_arguments: false,
        reject_first_class_callable: false,
        reject_defined_operands: false,
    };

pub(super) fn allows_enclosing(file: &ProjectFile, enclosing: &CodeUnit) -> bool {
    enclosing.source() == file
        && (enclosing.is_file_scope() || enclosing.is_module() || enclosing.is_field())
}

pub(super) fn call_is_owned(
    language: Language,
    tree: &tree_sitter::Tree,
    call_range: Range,
    callee_range: Range,
    cancellation: Option<&CancellationToken>,
) -> bool {
    let barriers = match language {
        Language::JavaScript => JAVASCRIPT_FILE_INITIALIZER_BARRIERS,
        Language::TypeScript => TYPESCRIPT_FILE_INITIALIZER_BARRIERS,
        _ => return false,
    };
    brokk_bifrost_analysis::analyzer::languages::file_initializer_call_node_is_owned(
        language,
        tree,
        call_range,
        callee_range,
        barriers,
        cancellation,
    )
}
