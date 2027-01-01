//! Structured parsing helpers for Rust's standard formatting macro arguments.
//!
//! Operand metadata is projected from native macro fragments. Their owned
//! trees remain available to consumers that execute or expose the expressions.

use brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix;
use tree_sitter::Node;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustFormattingMacro {
    Format,
    FormatArgs,
    Print,
    Println,
    Eprint,
    Eprintln,
    Write,
    Writeln,
    Panic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustValueMacro {
    Assert,
    AssertEq,
    AssertNe,
    DebugAssert,
    DebugAssertEq,
    DebugAssertNe,
    Panic,
    Unreachable,
    Todo,
    Unimplemented,
    Dbg,
    Matches,
    Vec,
}

impl RustValueMacro {
    /// The constant embedded in assert_failed's assertion-kind slot.
    pub const fn assertion_kind(self) -> Option<&'static str> {
        match self {
            Self::AssertEq | Self::DebugAssertEq => Some("Eq"),
            Self::AssertNe | Self::DebugAssertNe => Some("Ne"),
            _ => None,
        }
    }
}

pub fn rust_value_macro(name: &str) -> Option<RustValueMacro> {
    match name {
        "assert" => Some(RustValueMacro::Assert),
        "assert_eq" => Some(RustValueMacro::AssertEq),
        "assert_ne" => Some(RustValueMacro::AssertNe),
        "debug_assert" => Some(RustValueMacro::DebugAssert),
        "debug_assert_eq" => Some(RustValueMacro::DebugAssertEq),
        "debug_assert_ne" => Some(RustValueMacro::DebugAssertNe),
        "panic" => Some(RustValueMacro::Panic),
        "unreachable" => Some(RustValueMacro::Unreachable),
        "todo" => Some(RustValueMacro::Todo),
        "unimplemented" => Some(RustValueMacro::Unimplemented),
        "dbg" => Some(RustValueMacro::Dbg),
        "matches" => Some(RustValueMacro::Matches),
        "vec" => Some(RustValueMacro::Vec),
        _ => None,
    }
}

/// The top-level separators of one invocation's argument token tree, read
/// from its direct `;` children and the parsed operand fragments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RustMacroOperandLayout {
    pub operands: usize,
    pub semicolons: usize,
    /// The only `;` lies between the first two operands and nothing but the
    /// closing delimiter follows the second.
    pub repeat: bool,
}

/// Operand positions where the standard expansion consumes an expression.
/// The caller must certify the written macro identity before relying on it.
/// Only `vec![elem; n]` may separate operands with a semicolon; any other
/// direct `;` or a layout below the macro's minimum operand count is a form
/// the standard macro cannot expand, so no slot is evaluated.
pub fn evaluated_macro_operand(member: &str, slot: usize, layout: RustMacroOperandLayout) -> bool {
    use RustValueMacro::*;
    let value = rust_value_macro(member);
    if layout.semicolons > 0
        && !(value == Some(Vec) && layout.semicolons == 1 && layout.repeat && layout.operands == 2)
    {
        return false;
    }
    if slot >= layout.operands {
        return false;
    }
    match value {
        Some(Assert | DebugAssert) => slot == 0,
        Some(Matches) => slot == 0 && (2..=3).contains(&layout.operands),
        Some(AssertEq | AssertNe | DebugAssertEq | DebugAssertNe) => {
            slot < 2 && layout.operands >= 2
        }
        Some(Dbg | Vec) => true,
        Some(Panic | Unreachable | Todo | Unimplemented) => slot > 0,
        None => rust_formatting_macro(member).is_some_and(|kind| match kind {
            RustFormattingMacro::Write => slot != 1 && layout.operands >= 2,
            RustFormattingMacro::Writeln => slot != 1,
            _ => slot > 0,
        }),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustVecMacroArguments {
    Elements(Vec<RustFormatMacroArgument>),
    Repeated(Box<RustVecMacroRepeatedArguments>),
}

impl RustVecMacroArguments {
    pub fn into_operands(self) -> Vec<RustFormatMacroArgument> {
        match self {
            Self::Elements(elements) => elements,
            Self::Repeated(repeated) => vec![repeated.element, repeated.count],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustVecMacroRepeatedArguments {
    pub element: RustFormatMacroArgument,
    pub count: RustFormatMacroArgument,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustLoggingMacro {
    Log,
}

/// Classify only reviewed, qualified logging macro names. Callers still have
/// to resolve the structured Rust path and reject a shadowed crate root.
pub fn rust_logging_macro(owner: &str, member: &str) -> Option<RustLoggingMacro> {
    match owner {
        "log"
            if matches!(
                member,
                "log" | "error" | "warn" | "info" | "debug" | "trace"
            ) =>
        {
            Some(RustLoggingMacro::Log)
        }
        _ => None,
    }
}

/// Runtime ports synthesized by standard formatting macros. Recognition here
/// describes syntax only; dispatch must still prove the macro's identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustMacroRuntimeArgument {
    Message { first_operand: usize },
    AssertionKind,
    BorrowedOperand(usize),
    OptionalMessage { first_operand: usize },
    DebugOperand,
    Synthetic,
    LogMessage,
    LogOperand(crate::macro_matcher::RustLogOperandRole),
    LogKeyValues,
}

/// Layouts whose runtime member is the function the macro's expansion
/// unconditionally calls when every written operand is a placeholder-free
/// literal (#13472). Only these may be certified as a proven external call
/// site; every other layout (`assert!`, `panic!`, `vec!`, `dbg!`, `write!`,
/// logging...) names a member the expansion does not always call, or expands
/// through edition- or form-dependent entry points, and keeps its refusal.
///
/// Basis, rust 1.99.1 std sources (`macro_rules!` in `std/src/macros.rs` and
/// `alloc/src/macros.rs`):
/// - `print!($($arg:tt)*)` => `$crate::io::_print(format_args!($($arg)*))`
/// - `println!()` => `print!("\n")`; `println!($($arg:tt)*)` =>
///   `$crate::io::_print(format_args_nl!($($arg)*))`
/// - `eprint!`/`eprintln!` identically with `$crate::io::_eprint`
/// - `format!($($arg:tt)*)` => `__export::must_use($crate::fmt::format(
///   format_args!($($arg)*)))`
///
/// `format_args!()` with no operand is a compile error, so `print!()`,
/// `eprint!()` and `format!()` are not valid; only `println!()` and
/// `eprintln!()` have a written empty form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustMacroLiteralLeaf {
    /// The format string operand must be written (`print!`, `eprint!`, `format!`).
    FormatStringRequired,
    /// The macro also has a valid empty form (`println!()`, `eprintln!()`).
    FormatStringOptional,
}

#[derive(Debug, Clone, Copy)]
pub struct RustMacroRuntimeLayout {
    pub owner: &'static str,
    pub member: &'static str,
    pub arguments: &'static [RustMacroRuntimeArgument],
    pub result_owner: Option<&'static str>,
    pub literal_leaf: Option<RustMacroLiteralLeaf>,
}

/// Call only with a proven owner for dispatch, or as a syntax candidate gate.
pub fn rust_macro_runtime_layout(owner: &str, member: &str) -> Option<RustMacroRuntimeLayout> {
    use RustMacroLiteralLeaf::{FormatStringOptional, FormatStringRequired};
    use RustMacroRuntimeArgument::*;
    let (owner, member, arguments, literal_leaf): (_, _, &'static [_], _) = match (owner, member) {
        ("std" | "alloc", "format") => {
            return Some(RustMacroRuntimeLayout {
                owner: "alloc.fmt",
                member: "format",
                arguments: &[Message { first_operand: 0 }],
                result_owner: Some("std.string.String"),
                literal_leaf: Some(FormatStringRequired),
            });
        }
        ("std", "print") => (
            "std.io.stdio",
            "_print",
            &[Message { first_operand: 0 }],
            Some(FormatStringRequired),
        ),
        ("std", "println") => (
            "std.io.stdio",
            "_print",
            &[Message { first_operand: 0 }],
            Some(FormatStringOptional),
        ),
        ("std", "eprint") => (
            "std.io.stdio",
            "_eprint",
            &[Message { first_operand: 0 }],
            Some(FormatStringRequired),
        ),
        ("std", "eprintln") => (
            "std.io.stdio",
            "_eprint",
            &[Message { first_operand: 0 }],
            Some(FormatStringOptional),
        ),
        ("std" | "core", "panic" | "todo" | "unimplemented" | "unreachable") => (
            "core.panicking",
            "panic_fmt",
            &[Message { first_operand: 0 }],
            None,
        ),
        ("std" | "core", "assert" | "debug_assert") => (
            "core.panicking",
            "panic_fmt",
            &[Message { first_operand: 1 }],
            None,
        ),
        ("std" | "core", "assert_eq" | "assert_ne" | "debug_assert_eq" | "debug_assert_ne") => (
            "core.panicking",
            "assert_failed",
            &[
                AssertionKind,
                BorrowedOperand(0),
                BorrowedOperand(1),
                OptionalMessage { first_operand: 2 },
            ],
            None,
        ),
        ("std" | "alloc", "vec") => ("alloc", "vec", &[], None),
        ("std", "dbg") => ("std.io.stdio", "_eprint", &[DebugOperand], None),
        (owner, member) if rust_logging_macro(owner, member).is_some() => (
            "log.__private_api",
            "log",
            &[
                Synthetic,
                LogMessage,
                LogOperand(crate::macro_matcher::RustLogOperandRole::Level),
                LogOperand(crate::macro_matcher::RustLogOperandRole::Target),
                LogKeyValues,
            ],
            None,
        ),
        _ => return None,
    };
    Some(RustMacroRuntimeLayout {
        owner,
        member,
        arguments,
        result_owner: None,
        literal_leaf,
    })
}

/// Standard models require the written and resolved macro names to agree.
/// The selected owner keeps renamed endpoints as source declarations; callers
/// retain the same-name boundary before consuming a standard-model result.
pub fn rust_standard_macro_written_name_matches(
    written_path: Node<'_>,
    source: &str,
    resolved_member: &str,
) -> bool {
    let Some(segments) = crate::graph_support::rust_path_segments(written_path) else {
        return false;
    };
    let Some(terminal) = segments.last() else {
        return false;
    };
    let written_member =
        strip_raw_identifier_prefix(crate::declarations::rust_node_text(*terminal, source));
    // Same-name qualified paths retain the shared baseline behavior.
    if written_member == resolved_member {
        return true;
    }
    false
}

/// Obtain a candidate layout from an AST path. Bare logging names use the log
/// grammar candidate with unresolved identity; other bare names use the prelude.
pub fn rust_macro_runtime_layout_for_path(
    path: Node<'_>,
    source: &str,
) -> Option<RustMacroRuntimeLayout> {
    use brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix;
    let segments = crate::graph_support::rust_path_segments(path)?;
    let member = strip_raw_identifier_prefix(crate::declarations::rust_node_text(
        *segments.last()?,
        source,
    ));
    let owner = match segments.as_slice() {
        [_] if rust_logging_macro("log", member).is_some() => "log",
        [_] => "std",
        [owner, _] => {
            strip_raw_identifier_prefix(crate::declarations::rust_node_text(*owner, source))
        }
        _ => return None,
    };
    rust_macro_runtime_layout(owner, member)
}

impl RustFormattingMacro {
    pub const fn has_writer_receiver(self) -> bool {
        matches!(self, Self::Write | Self::Writeln)
    }
}

/// Classify only the final AST path segment's formatting grammar candidate.
/// This is a parsing gate; macro identity is still resolved by query dispatch.
pub fn rust_formatting_macro(name: &str) -> Option<RustFormattingMacro> {
    match name {
        "format" => Some(RustFormattingMacro::Format),
        "format_args" => Some(RustFormattingMacro::FormatArgs),
        "print" => Some(RustFormattingMacro::Print),
        "println" => Some(RustFormattingMacro::Println),
        "eprint" => Some(RustFormattingMacro::Eprint),
        "eprintln" => Some(RustFormattingMacro::Eprintln),
        "write" => Some(RustFormattingMacro::Write),
        "writeln" => Some(RustFormattingMacro::Writeln),
        "panic" => Some(RustFormattingMacro::Panic),
        _ => None,
    }
}

fn node_text<'source>(source: &'source str, node: Node<'_>) -> Option<&'source str> {
    brokk_bifrost_core::analyzer::common::try_node_source_text(node, source)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustMacroCallCandidate {
    Formatting(RustFormattingMacro),
    Logging(RustLoggingMacro),
    Value(RustValueMacro),
    AddressOf,
}

/// The argument-layout decision consumed by executable macro lowering.
#[derive(Debug, Clone, Copy)]
pub struct RustMacroLoweringLayout {
    pub runtime: Option<RustMacroRuntimeLayout>,
    pub has_writer_receiver: bool,
}

/// Project exactly the runtime slots and separate receiver handling that the
/// lowerer applies after choosing this invocation's syntax candidate.
pub fn rust_macro_lowering_layout(
    path: Node<'_>,
    source: &str,
    candidate: RustMacroCallCandidate,
) -> RustMacroLoweringLayout {
    RustMacroLoweringLayout {
        runtime: rust_macro_runtime_layout_for_path(path, source),
        has_writer_receiver: matches!(candidate,
            RustMacroCallCandidate::Formatting(kind) if kind.has_writer_receiver()),
    }
}

/// Keep executable base lowering opaque for non-std qualified candidates.
pub fn rust_macro_call_candidate(path: Node<'_>, source: &str) -> Option<RustMacroCallCandidate> {
    let segments = crate::graph_support::rust_path_segments(path)?;
    // Intrinsic macros are not calls. Keep every spelling opaque in the base;
    // only their identity-admitted alternate can realize the intrinsic.
    if segments.last().is_some_and(|name| {
        matches!(
            strip_raw_identifier_prefix(node_text(source, *name).unwrap_or_default()),
            "matches" | "addr_of" | "addr_of_mut"
        )
    }) {
        return None;
    }
    if segments.len() == 1
        && rust_logging_macro(
            "log",
            strip_raw_identifier_prefix(node_text(source, segments[0])?),
        )
        .is_some()
    {
        return None;
    }
    // #10972: non-std qualified macro tokens remain opaque until identity admission.
    if let Some(owner) = segments.first().filter(|_| segments.len() > 1) {
        let owner = strip_raw_identifier_prefix(node_text(source, *owner)?);
        if !matches!(owner, "std" | "core" | "alloc") {
            return None;
        }
    }
    rust_macro_syntax_candidate(path, source)
}

/// Select argument grammar without asserting executable macro identity.
/// Guarded realization can use this selector while base lowering retains its
/// independent refusal boundary above (#10972).
pub fn rust_macro_syntax_candidate(path: Node<'_>, source: &str) -> Option<RustMacroCallCandidate> {
    let segments = crate::graph_support::rust_path_segments(path)?;
    let terminal = segments.last()?;
    let name = strip_raw_identifier_prefix(node_text(source, *terminal)?);
    if matches!(name, "addr_of" | "addr_of_mut") {
        return Some(RustMacroCallCandidate::AddressOf);
    }
    if rust_value_macro(name).is_some() && segments.len() > 1 {
        let owner = strip_raw_identifier_prefix(node_text(source, segments[0])?);
        if segments.len() != 2 || !matches!(owner, "std" | "core" | "alloc") {
            return None;
        }
    }
    if segments.len() == 1
        && let Some(logging) = rust_logging_macro("log", name)
    {
        return Some(RustMacroCallCandidate::Logging(logging));
    }
    if segments.len() == 2 {
        let owner = strip_raw_identifier_prefix(node_text(source, segments[0])?);
        if let Some(logging) = rust_logging_macro(owner, name) {
            return Some(RustMacroCallCandidate::Logging(logging));
        }
    }
    rust_formatting_macro(name)
        .map(RustMacroCallCandidate::Formatting)
        .or_else(|| rust_value_macro(name).map(RustMacroCallCandidate::Value))
}

/// Whether a macro whose identity the resolver proved is a std, core or alloc
/// macro whose expansion contains no items, under the selected standard
/// library. Local, shadowed, third-party (including the `log` crate) and
/// unresolved identities answer false.
///
/// This answers the same lexical-only question the reviewed standard-library
/// records state, shared by the Drop census (#13259), the shared Rust
/// relowering input (#13019 step 1b) and body macros from other crates
/// (#13219). Only a member whose reviewed record proves item freedom at the
/// selected revision answers true; anything else fails closed.
pub fn rust_std_macro_expands_to_no_items(
    identity: &crate::macro_matcher::StandardMacroIdentity,
    selected_stdlib_revision: &str,
) -> bool {
    matches!(
        crate::macro_matcher::standard_macro_lexical_effect(identity, selected_stdlib_revision),
        crate::macro_matcher::StandardMacroLexicalEffect::NoItemsIntroduced
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustFormatMacroArgument {
    /// Full source range of the written argument, including `name =` when it
    /// is a named formatting argument.
    pub range: tree_sitter::Range,
    /// Source range whose expression value is passed to the formatting macro.
    pub value_range: tree_sitter::Range,
    pub value_kind: &'static str,
    /// Name from the structured `name = expression` grammar, when present.
    pub name: Option<Box<str>>,
    pub role: Option<crate::macro_matcher::RustLogOperandRole>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustFormatMacroArgumentsError {
    MissingTokenTree,
    InvalidTokenTree,
    InvalidExpressionList,
}

/// Formatting metadata is projected from native operand fragments. No second
/// wrapper grammar or identifier-only interpretation of an expression exists.
pub fn rust_format_macro_arguments(
    invocation: Node<'_>,
    source: &str,
) -> Result<Vec<RustFormatMacroArgument>, RustFormatMacroArgumentsError> {
    let operands = crate::macro_matcher::parse_macro_operands(invocation, source)
        .ok_or(RustFormatMacroArgumentsError::InvalidExpressionList)?;
    Ok(macro_arguments_from_operands(invocation, source, &operands))
}

/// Whether a standard macro invocation is on the literal-leaf allowlist
/// ([`RustMacroLiteralLeaf`]) and its written operands cannot reach user code.
/// The layout comes from the macro path syntax only; callers must still hold a
/// proven standard identity for the invocation (#13472, census #22).
///
/// Only layouts with a `literal_leaf` entry qualify (`print!`, `println!`,
/// `eprint!`, `eprintln!`, `format!`). The operand list is read from the native
/// operand fragments, never from text, and must be exactly one format string:
/// plain (not byte or C), with a decoded text that has no placeholder (`{{` and
/// `}}` only), so no positional argument, named argument or implicit `{ident}`
/// capture can exist. The format string is required, except that `println!()`
/// and `eprintln!()` are valid empty. Separators and syntax errors are checked
/// against the token tree.
pub fn rust_standard_macro_has_only_literal_operands(invocation: Node<'_>, source: &str) -> bool {
    let Some(path) = invocation.child_by_field_name("macro") else {
        return false;
    };
    let Some(layout) = rust_macro_runtime_layout_for_path(path, source) else {
        return false;
    };
    // Only the allowlisted layouts, whose runtime member the expansion always
    // calls, are eligible.
    let Some(leaf) = layout.literal_leaf else {
        return false;
    };
    let Some(operands) = crate::macro_matcher::parse_macro_operands(invocation, source) else {
        return false;
    };
    let Some(token_tree) = crate::declarations::rust_macro_invocation_arguments(invocation) else {
        return false;
    };
    if token_tree.has_error() || token_tree.is_missing() {
        return false;
    }
    let (tokens, _) = crate::macro_matcher::interior_tokens(token_tree);
    let mut tokens = tokens
        .into_iter()
        .filter(|token| !token.is_extra())
        .peekable();
    for (index, operand) in operands.iter().enumerate() {
        if index > 0 && tokens.next().is_none_or(|token| token.kind() != ",") {
            return false;
        }
        let start = operand.binding.start_byte;
        let end = operand.binding.end_byte;
        if tokens
            .peek()
            .is_none_or(|token| token.start_byte() != start)
        {
            return false;
        }
        let mut last_end = start;
        while tokens.peek().is_some_and(|token| token.end_byte() <= end) {
            last_end = tokens.next().expect("peeked token").end_byte();
        }
        if last_end != end {
            return false;
        }
    }
    if let Some(token) = tokens.next()
        && (operands.is_empty() || token.kind() != "," || tokens.next().is_some())
    {
        return false;
    }
    let arguments = macro_arguments_from_operands(invocation, source, &operands);
    if arguments.iter().any(|argument| argument.name.is_some()) {
        return false;
    }
    // Every allowlisted layout writes its format string as the first operand and
    // nothing may follow it. Only the macros with a valid empty form may omit it.
    let accepted = match leaf {
        RustMacroLiteralLeaf::FormatStringRequired => 1..=1,
        RustMacroLiteralLeaf::FormatStringOptional => 0..=1,
    };
    if !accepted.contains(&operands.len()) {
        return false;
    }
    operands.iter().all(|operand| {
        let node = operand.node();
        !operand.tree.root_node().has_error()
            && !node.has_error()
            && is_plain_placeholder_free_format_string(node, source)
    })
}

fn is_plain_placeholder_free_format_string(node: Node<'_>, source: &str) -> bool {
    if !matches!(node.kind(), "string_literal" | "raw_string_literal") {
        return false;
    }
    // The decoder refuses byte and C strings, so only a plain literal remains.
    let Some(text) = crate::cargo_routes::rust_static_string_literal_with_ranges(node, source)
    else {
        return false;
    };
    let mut characters = text.value.chars().peekable();
    while let Some(character) = characters.next() {
        if matches!(character, '{' | '}') {
            if characters.peek() != Some(&character) {
                return false;
            }
            characters.next();
        }
    }
    true
}

/// The log grammar has an optional target prefix, an optional level (for
/// log!), and a required literal format string. Reject all other shapes.
pub fn rust_logging_format_operand(
    invocation: Node<'_>,
    source: &str,
    arguments: &[RustFormatMacroArgument],
) -> Option<usize> {
    let path = invocation.child_by_field_name("macro")?;
    let name = *crate::graph_support::rust_path_segments(path)?.last()?;
    let name = crate::declarations::rust_node_text(name, source);
    rust_logging_macro("log", name)?;
    arguments.iter().position(|argument| {
        argument.role == Some(crate::macro_matcher::RustLogOperandRole::Format)
            && matches!(argument.value_kind, "string_literal" | "raw_string_literal")
    })
}

pub fn rust_vec_macro_arguments(
    invocation: Node<'_>,
    source: &str,
) -> Result<RustVecMacroArguments, RustFormatMacroArgumentsError> {
    let arguments = rust_format_macro_arguments(invocation, source)?;
    let token_tree = crate::declarations::rust_macro_invocation_arguments(invocation)
        .ok_or(RustFormatMacroArgumentsError::MissingTokenTree)?;
    let (tokens, _) = crate::macro_matcher::interior_tokens(token_tree);
    if tokens.iter().any(|node| node.kind() == ";") {
        let mut arguments = arguments.into_iter();
        let element = arguments
            .next()
            .ok_or(RustFormatMacroArgumentsError::InvalidExpressionList)?;
        let count = arguments
            .next()
            .ok_or(RustFormatMacroArgumentsError::InvalidExpressionList)?;
        if arguments.next().is_some() {
            return Err(RustFormatMacroArgumentsError::InvalidExpressionList);
        }
        Ok(RustVecMacroArguments::Repeated(Box::new(
            RustVecMacroRepeatedArguments { element, count },
        )))
    } else {
        Ok(RustVecMacroArguments::Elements(arguments))
    }
}

/// Select formatting labels only after the format literal. An assignment in
/// an assertion condition, comparison, writer, or vec element stays an
/// executable assignment expression.
pub fn macro_arguments_from_operands(
    invocation: Node<'_>,
    source: &str,
    operands: &[crate::macro_matcher::ParsedMacroOperand],
) -> Vec<RustFormatMacroArgument> {
    let mut arguments = operands
        .iter()
        .map(|operand| {
            let node = operand.node();
            RustFormatMacroArgument {
                range: node.range(),
                value_range: node.range(),
                value_kind: node.kind(),
                name: None,
                role: operand.role,
            }
        })
        .collect::<Vec<_>>();
    if let Some(index) = rust_macro_format_operand(invocation, source, &arguments) {
        for (argument, operand) in arguments.iter_mut().zip(operands).skip(index + 1) {
            let (value, name) = macro_argument_value(operand.node(), source);
            argument.value_range = value.range();
            argument.value_kind = value.kind();
            argument.name = name;
        }
    }
    arguments
}

/// The shared runtime layout defines where a message begins; the grammar
/// candidate defines writer syntax for formatting helpers with no sink slot.
pub fn rust_macro_format_operand(
    invocation: Node<'_>,
    source: &str,
    arguments: &[RustFormatMacroArgument],
) -> Option<usize> {
    let path = invocation.child_by_field_name("macro")?;
    let layout = rust_macro_runtime_layout_for_path(path, source);
    let index = if layout.is_some_and(|layout| layout.owner == "log.__private_api") {
        return rust_logging_format_operand(invocation, source, arguments);
    } else if let Some(first_operand) = layout.and_then(|layout| {
        layout.arguments.iter().find_map(|role| match role {
            RustMacroRuntimeArgument::Message { first_operand }
            | RustMacroRuntimeArgument::OptionalMessage { first_operand } => Some(*first_operand),
            _ => None,
        })
    }) {
        first_operand
    } else {
        let name = crate::graph_support::rust_path_segments(path)?
            .last()
            .copied()?;
        usize::from(
            rust_formatting_macro(crate::declarations::rust_node_text(name, source))?
                .has_writer_receiver(),
        )
    };
    arguments
        .get(index)
        .filter(|argument| matches!(argument.value_kind, "string_literal" | "raw_string_literal"))
        .map(|_| index)
}

pub fn macro_argument_value<'tree>(
    argument: Node<'tree>,
    source: &str,
) -> (Node<'tree>, Option<Box<str>>) {
    if argument.kind() == "assignment_expression"
        && let Some(left) = argument.child_by_field_name("left")
        && left.kind() == "identifier"
        && let Some(right) = argument.child_by_field_name("right")
    {
        return (
            right,
            Some(
                brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                    crate::declarations::rust_node_text(left, source),
                )
                .into(),
            ),
        );
    }
    (argument, None)
}

/// Parse implicit captures from an admitted literal value using the format
/// grammar, and obtain executable identifier nodes via native fragments.
pub fn rust_format_capture_trees(
    literal: Node<'_>,
    source: &str,
    named: &[&str],
    admission: &mut dyn brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission,
) -> Result<
    Vec<brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxTree>,
    brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
> {
    use brokk_bifrost_core::analyzer::structural::spec::{ForestAdmission, forest_vec_bytes};
    let mut frame = ForestAdmission::new(admission);
    let text_slots = literal
        .byte_range()
        .len()
        .checked_mul(4)
        .ok_or_else(crate::macro_matcher::fragment_allocation_overflow)?
        .max(8);
    let range_slots = literal
        .named_child_count()
        .checked_mul(4)
        .ok_or_else(crate::macro_matcher::fragment_allocation_overflow)?
        .max(4);
    let text_allowance = forest_vec_bytes::<u8>(text_slots)?;
    let range_allowance =
        forest_vec_bytes::<(std::ops::Range<usize>, std::ops::Range<usize>)>(range_slots)?;
    frame.reserve(text_allowance)?;
    frame.reserve(range_allowance)?;
    let Some(text) = crate::cargo_routes::rust_static_string_literal_with_ranges(literal, source)
    else {
        return Ok(Vec::new());
    };
    let actual_text = forest_vec_bytes::<u8>(text.value.capacity())?;
    let actual_ranges = forest_vec_bytes::<(std::ops::Range<usize>, std::ops::Range<usize>)>(
        text.ranges.capacity(),
    )?;
    assert!(actual_text <= text_allowance && actual_ranges <= range_allowance);
    frame.release(text_allowance - actual_text);
    frame.release(range_allowance - actual_ranges);
    let format = match parse_rust_format_string_with_admission(&text.value, &mut Some(&mut frame)) {
        Ok(format) => format,
        Err(FormatParseStop::Syntax(_)) => return Ok(Vec::new()),
        Err(FormatParseStop::Memory(error)) => return Err(error),
    };
    let mut captures = Vec::new();
    for (reference, range) in format.references.iter().zip(format.reference_ranges.iter()) {
        let RustFormatArgumentReference::Name(name) = reference else {
            continue;
        };
        if named.contains(&name.as_ref()) {
            continue;
        }
        let Some((decoded, original)) = text
            .ranges
            .iter()
            .find(|(decoded, _)| decoded.start <= range.start && range.end <= decoded.end)
        else {
            continue;
        };
        let start_byte = original.start + range.start - decoded.start;
        let end_byte = original.start + range.end - decoded.start;
        let binding = crate::macro_matcher::MacroBinding {
            name: String::new(),
            fragment: crate::macro_matcher::MacroFragmentKind::Expr,
            start_byte,
            end_byte,
            repetition_path: Vec::new(),
            ident_role: None,
        };
        // Advance from the literal rather than counting lines over the whole
        // source prefix, which made each capture cost the file size.
        assert!(literal.start_byte() <= start_byte);
        let start_position = crate::macro_matcher::advance_point(
            literal.start_position(),
            &source[literal.start_byte()..start_byte],
        );
        let Some((tree, native)) = crate::macro_matcher::parse_bound_fragment_at_admitted(
            &binding,
            source,
            start_position,
            &mut frame,
        )?
        else {
            continue;
        };
        let Some(capture) = tree
            .root_node()
            .descendant_for_byte_range(start_byte, end_byte)
        else {
            drop(tree);
            frame.release(native);
            continue;
        };
        if tree.root_node().has_error() || !matches!(capture.kind(), "identifier" | "self") {
            drop(tree);
            frame.release(native);
            continue;
        }
        let range = capture.range();
        brokk_bifrost_core::analyzer::structural::spec::forest_vec_reserve(
            &mut captures,
            1,
            &mut frame,
        )?;
        captures.push(
            brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxTree {
                anchor: literal.id(),
                tree,
                range,
                wrapped_bytes: crate::macro_matcher::wrapped_fragment_len(
                    binding.fragment,
                    end_byte - start_byte,
                ),
            },
        );
    }
    let mut retained = forest_vec_bytes::<
        brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxTree,
    >(captures.capacity())?;
    for capture in &captures {
        retained = retained
            .checked_add(crate::macro_matcher::rust_fragment_retained_bytes(
                capture.wrapped_bytes,
            ))
            .ok_or_else(crate::macro_matcher::fragment_allocation_overflow)?;
    }
    drop(format);
    drop(text);
    frame.transfer(retained);
    Ok(captures)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustFormatArgumentReference {
    Implicit,
    Index(usize),
    Name(Box<str>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustFormatString {
    /// Every positional, named, and captured operand referenced by the format
    /// string, in source order. The first entry in each placeholder is its
    /// formatted value; following entries are dynamic width/precision values.
    pub references: Box<[RustFormatArgumentReference]>,
    pub reference_ranges: Box<[std::ops::Range<usize>]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RustFormatStringError {
    pub byte_offset: usize,
}

enum FormatParseStop {
    Syntax(RustFormatStringError),
    Memory(brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded),
}

impl From<RustFormatStringError> for FormatParseStop {
    fn from(error: RustFormatStringError) -> Self {
        Self::Syntax(error)
    }
}

fn reserve_format_vec<T>(
    vec: &mut Vec<T>,
    additional: usize,
    admission: &mut Option<
        &mut dyn brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission,
    >,
) -> Result<(), FormatParseStop> {
    if let Some(admission) = admission.as_deref_mut() {
        brokk_bifrost_core::analyzer::structural::spec::forest_vec_reserve(
            vec, additional, admission,
        )
        .map_err(FormatParseStop::Memory)
    } else {
        vec.reserve(additional);
        Ok(())
    }
}

fn format_exact_vec<T>(
    count: usize,
    admission: &mut Option<
        &mut dyn brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission,
    >,
) -> Result<Vec<T>, FormatParseStop> {
    let bytes = brokk_bifrost_core::analyzer::structural::spec::forest_vec_bytes::<T>(count)
        .map_err(FormatParseStop::Memory)?;
    if let Some(admission) = admission.as_deref_mut() {
        admission.reserve(bytes).map_err(FormatParseStop::Memory)?;
    }
    let mut vec = Vec::new();
    if vec.try_reserve_exact(count).is_err() {
        if let Some(admission) = admission.as_deref_mut() {
            admission.release(bytes);
        }
        return Err(FormatParseStop::Memory(
            crate::macro_matcher::fragment_allocation_overflow(),
        ));
    }
    assert_eq!(vec.capacity(), count, "format output allocation is exact");
    Ok(vec)
}

fn release_format_vec<T>(
    vec: Vec<T>,
    admission: &mut Option<
        &mut dyn brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission,
    >,
) {
    if let Some(admission) = admission.as_deref_mut() {
        let bytes =
            brokk_bifrost_core::analyzer::structural::spec::forest_vec_bytes::<T>(vec.capacity())
                .expect("admitted format vector fits");
        drop(vec);
        admission.release(bytes);
    }
}

/// Parse decoded contents of a Rust format string using the documented
/// `std::fmt` placeholder grammar. This validates placeholder and format-spec
/// syntax while returning the value, dynamic width, and dynamic precision
/// argument references needed by semantic lowering.
pub fn parse_rust_format_string(format: &str) -> Result<RustFormatString, RustFormatStringError> {
    match parse_rust_format_string_with_admission(format, &mut None) {
        Ok(format) => Ok(format),
        Err(FormatParseStop::Syntax(error)) => Err(error),
        Err(FormatParseStop::Memory(_)) => {
            unreachable!("unbounded format parsing has no memory admission")
        }
    }
}

fn parse_rust_format_string_with_admission(
    format: &str,
    admission: &mut Option<
        &mut dyn brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission,
    >,
) -> Result<RustFormatString, FormatParseStop> {
    let mut chars = Vec::new();
    reserve_format_vec(&mut chars, format.chars().count(), admission)?;
    chars.extend(format.chars());
    let mut cursor = 0;
    let mut references = Vec::new();
    let mut byte_offset = Vec::new();
    let offsets = chars.len().checked_add(1).ok_or_else(|| {
        FormatParseStop::Memory(crate::macro_matcher::fragment_allocation_overflow())
    })?;
    reserve_format_vec(&mut byte_offset, offsets, admission)?;
    let mut bytes = 0;
    for character in &chars {
        byte_offset.push(bytes);
        bytes += character.len_utf8();
    }
    byte_offset.push(bytes);
    while cursor < chars.len() {
        match chars[cursor] {
            '{' if chars.get(cursor + 1) == Some(&'{') => cursor += 2,
            '}' if chars.get(cursor + 1) == Some(&'}') => cursor += 2,
            '{' => {
                cursor += 1;
                parse_placeholder(
                    format,
                    &chars,
                    &byte_offset,
                    &mut cursor,
                    &mut references,
                    admission,
                )?;
            }
            '}' => return Err(format_error(&byte_offset, cursor).into()),
            _ => cursor += 1,
        }
    }
    let mut output = format_exact_vec(references.len(), admission)?;
    let mut ranges = format_exact_vec(references.len(), admission)?;
    let reference_bytes = brokk_bifrost_core::analyzer::structural::spec::forest_vec_bytes::<(
        RustFormatArgumentReference,
        std::ops::Range<usize>,
    )>(references.capacity())
    .map_err(FormatParseStop::Memory)?;
    for (reference, range) in references {
        output.push(reference);
        ranges.push(range);
    }
    if let Some(admission) = admission.as_deref_mut() {
        admission.release(reference_bytes);
    }
    release_format_vec(chars, admission);
    release_format_vec(byte_offset, admission);
    Ok(RustFormatString {
        references: output.into_boxed_slice(),
        reference_ranges: ranges.into_boxed_slice(),
    })
}

fn parse_placeholder(
    format: &str,
    chars: &[char],
    byte_offset: &[usize],
    cursor: &mut usize,
    references: &mut Vec<(RustFormatArgumentReference, std::ops::Range<usize>)>,
    admission: &mut Option<
        &mut dyn brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission,
    >,
) -> Result<(), FormatParseStop> {
    let start = *cursor;
    while *cursor < chars.len() && !matches!(chars[*cursor], ':' | '}') {
        *cursor += 1;
    }
    let argument = &chars[start..*cursor];
    push_argument_reference(format, argument, byte_offset, start, references, admission)?;
    if chars.get(*cursor) == Some(&':') {
        *cursor += 1;
        parse_format_spec(format, chars, byte_offset, cursor, references, admission)?;
    }
    if chars.get(*cursor) != Some(&'}') {
        return Err(format_error(byte_offset, *cursor).into());
    }
    *cursor += 1;
    Ok(())
}

fn parse_format_spec(
    format: &str,
    chars: &[char],
    byte_offset: &[usize],
    cursor: &mut usize,
    references: &mut Vec<(RustFormatArgumentReference, std::ops::Range<usize>)>,
    admission: &mut Option<
        &mut dyn brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission,
    >,
) -> Result<(), FormatParseStop> {
    let end = chars[*cursor..]
        .iter()
        .position(|character| *character == '}')
        .map(|offset| *cursor + offset)
        .ok_or_else(|| format_error(byte_offset, *cursor))?;
    let spec = &chars[*cursor..end];
    let mut index = 0;

    if spec.len() >= 2 && is_alignment(spec[1]) && !matches!(spec[0], '{' | '}') {
        index = 2;
    } else if spec
        .first()
        .is_some_and(|character| is_alignment(*character))
    {
        index = 1;
    }
    if spec
        .get(index)
        .is_some_and(|character| matches!(character, '+' | '-'))
    {
        index += 1;
    }
    if spec.get(index) == Some(&'#') {
        index += 1;
    }
    if spec.get(index) == Some(&'0') {
        index += 1;
    }

    let width_start = index;
    while spec
        .get(index)
        .is_some_and(|character| character.is_ascii_digit())
    {
        index += 1;
    }
    if spec.get(index) == Some(&'$') {
        push_argument_reference(
            format,
            &spec[width_start..index],
            byte_offset,
            *cursor + width_start,
            references,
            admission,
        )?;
        index += 1;
    } else if index == width_start
        && let Some(width_end) = named_dynamic_reference(spec, index)
    {
        push_argument_reference(
            format,
            &spec[index..width_end],
            byte_offset,
            *cursor + index,
            references,
            admission,
        )?;
        index = width_end + 1;
    }

    if spec.get(index) == Some(&'.') {
        index += 1;
        if spec.get(index) == Some(&'*') {
            reserve_format_vec(references, 1, admission)?;
            references.push((
                RustFormatArgumentReference::Implicit,
                byte_offset[*cursor + index]..byte_offset[*cursor + index + 1],
            ));
            index += 1;
        } else {
            let precision_start = index;
            while spec
                .get(index)
                .is_some_and(|character| character.is_ascii_digit())
            {
                index += 1;
            }
            if spec.get(index) == Some(&'$') {
                push_argument_reference(
                    format,
                    &spec[precision_start..index],
                    byte_offset,
                    *cursor + precision_start,
                    references,
                    admission,
                )?;
                index += 1;
            } else if let Some(precision_end) = named_dynamic_reference(spec, index) {
                push_argument_reference(
                    format,
                    &spec[index..precision_end],
                    byte_offset,
                    *cursor + index,
                    references,
                    admission,
                )?;
                index = precision_end + 1;
            } else if index == precision_start {
                return Err(format_error(byte_offset, *cursor + index).into());
            }
        }
    }

    if index < spec.len() {
        let type_spec = &spec[index..];
        let supported = [
            "?", "x?", "X?", "o?", "b?", "p", "b", "o", "x", "X", "e", "E",
        ];
        if !supported
            .iter()
            .any(|candidate| candidate.chars().eq(type_spec.iter().copied()))
        {
            return Err(format_error(byte_offset, *cursor + index).into());
        }
    }
    *cursor = end;
    Ok(())
}

fn named_dynamic_reference(spec: &[char], start: usize) -> Option<usize> {
    let mut end = start;
    let first = *spec.get(end)?;
    if !is_identifier_start(first) {
        return None;
    }
    end += 1;
    while spec
        .get(end)
        .is_some_and(|character| is_identifier_continue(*character))
    {
        end += 1;
    }
    (spec.get(end) == Some(&'$')).then_some(end)
}

fn push_argument_reference(
    format: &str,
    argument: &[char],
    byte_offset: &[usize],
    start: usize,
    references: &mut Vec<(RustFormatArgumentReference, std::ops::Range<usize>)>,
    admission: &mut Option<
        &mut dyn brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission,
    >,
) -> Result<(), FormatParseStop> {
    reserve_format_vec(references, 1, admission)?;
    if argument.is_empty() {
        references.push((
            RustFormatArgumentReference::Implicit,
            byte_offset[start]..byte_offset[start],
        ));
    } else if argument.iter().all(|character| character.is_ascii_digit()) {
        let digits = &format[byte_offset[start]..byte_offset[start + argument.len()]];
        let index = digits
            .parse()
            .map_err(|_| format_error(byte_offset, start))?;
        references.push((
            RustFormatArgumentReference::Index(index),
            byte_offset[start]..byte_offset[start + argument.len()],
        ));
    } else {
        let name = &format[byte_offset[start]..byte_offset[start + argument.len()]];
        if !is_identifier(name) {
            return Err(format_error(byte_offset, start).into());
        }
        if let Some(admission) = admission.as_deref_mut() {
            let bytes = brokk_bifrost_core::allocation_size::conservative_heap_bytes(name.len());
            if bytes == usize::MAX {
                return Err(FormatParseStop::Memory(
                    crate::macro_matcher::fragment_allocation_overflow(),
                ));
            }
            admission.reserve(bytes).map_err(FormatParseStop::Memory)?;
        }
        references.push((
            RustFormatArgumentReference::Name(name.into()),
            byte_offset[start]..byte_offset[start + argument.len()],
        ));
    }
    Ok(())
}

fn is_identifier(name: &str) -> bool {
    let mut characters = name.chars();
    name != "_"
        && characters.next().is_some_and(is_identifier_start)
        && characters.all(is_identifier_continue)
}

const fn is_alignment(character: char) -> bool {
    matches!(character, '<' | '^' | '>')
}

fn is_identifier_start(character: char) -> bool {
    character == '_' || character.is_alphabetic()
}

fn is_identifier_continue(character: char) -> bool {
    character == '_' || character.is_alphanumeric()
}

fn format_error(byte_offset: &[usize], character: usize) -> RustFormatStringError {
    RustFormatStringError {
        byte_offset: byte_offset
            .get(character)
            .copied()
            .unwrap_or_else(|| byte_offset.last().copied().unwrap_or_default()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tree_sitter::{Parser, Tree};

    fn parse_rust(source: &str) -> Tree {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("Rust grammar");
        parser.parse(source, None).expect("Rust tree")
    }

    fn string_literal<'tree>(root: Node<'tree>) -> Node<'tree> {
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            if matches!(node.kind(), "string_literal" | "raw_string_literal") {
                return node;
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        panic!("format string literal expected")
    }

    fn macro_invocation_named<'tree>(root: Node<'tree>, source: &str, name: &str) -> Node<'tree> {
        let mut pending = vec![root];
        let mut earliest = None;
        while let Some(node) = pending.pop() {
            if node.kind() == "macro_invocation"
                && node
                    .child_by_field_name("macro")
                    .and_then(|path| source.get(path.byte_range()))
                    .is_some_and(|path| path == name)
                && earliest.is_none_or(|found: Node<'_>| node.start_byte() < found.start_byte())
            {
                earliest = Some(node);
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        earliest.unwrap_or_else(|| panic!("expected {name}! invocation"))
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "3dc93c95f31f: quicksilver round 3 on brokk-bifrost-rust: format names admit raw identifiers and bare underscore"
    )]
    fn format_argument_names_follow_std_fmt_grammar() {
        // std::fmt uses IDENTIFIER_OR_KEYWORD, excluding a bare underscore.
        // The same argument production supplies values, widths and precisions.
        for (name, accepted) in [
            ("value", true),
            ("_value", true),
            ("__", true),
            ("type", true),
            ("self", true),
            ("r#value", false),
            ("r#type", false),
            ("_", false),
        ] {
            for format in [
                format!("{{{name}}}"),
                format!("{{:{name}$}}"),
                format!("{{:.{name}$}}"),
            ] {
                assert_eq!(
                    parse_rust_format_string(&format).is_ok(),
                    accepted,
                    "{format}"
                );
            }
        }
    }

    #[test]
    fn escaped_braces_are_literals_and_do_not_add_references() {
        let parsed = parse_rust_format_string("{{column}} = {name}").expect("valid format");
        assert_eq!(
            parsed.references.as_ref(),
            [RustFormatArgumentReference::Name("name".into())]
        );
    }

    #[test]
    fn implicit_positional_and_named_references_are_preserved_in_order() {
        let parsed = parse_rust_format_string("{} {2} {column}").expect("valid format");
        assert_eq!(
            parsed.references.as_ref(),
            [
                RustFormatArgumentReference::Implicit,
                RustFormatArgumentReference::Index(2),
                RustFormatArgumentReference::Name("column".into()),
            ]
        );
    }

    #[test]
    fn dynamic_width_and_precision_arguments_are_collected() {
        let parsed =
            parse_rust_format_string("{value:>width$.precision$}").expect("valid dynamic format");
        assert_eq!(
            parsed.references.as_ref(),
            [
                RustFormatArgumentReference::Name("value".into()),
                RustFormatArgumentReference::Name("width".into()),
                RustFormatArgumentReference::Name("precision".into()),
            ]
        );
        let implicit = parse_rust_format_string("{value:.*}").expect("implicit precision");
        assert_eq!(
            implicit.references.as_ref(),
            [
                RustFormatArgumentReference::Name("value".into()),
                RustFormatArgumentReference::Implicit,
            ]
        );
    }

    #[test]
    fn raw_string_literal_is_decoded_before_parsing() {
        let source = r##"const F: &str = r#"{{x}} {value:?}"#;"##;
        let tree = parse_rust(source);
        let literal = string_literal(tree.root_node());
        let decoded = crate::cargo_routes::rust_static_string_literal(literal, source)
            .expect("raw literal decode");
        let parsed = parse_rust_format_string(&decoded).expect("format string");
        assert_eq!(
            parsed.references.as_ref(),
            [RustFormatArgumentReference::Name("value".into())]
        );
    }

    #[test]
    fn malformed_braces_and_format_specs_are_incomplete() {
        for source in ["{value", "value}", "{value:.}", "{value:q}", "{bad-name}"] {
            assert!(
                parse_rust_format_string(source).is_err(),
                "expected malformed format string to fail: {source}"
            );
        }
    }

    #[test]
    fn macro_argument_parser_returns_original_ranges_and_named_values() {
        let source = "fn f() { format!(\"{} {label}\", value, label = other); }";
        let tree = parse_rust(source);
        let mut pending = vec![tree.root_node()];
        let invocation = loop {
            let node = pending.pop().expect("macro invocation");
            if node.kind() == "macro_invocation" {
                break node;
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        };
        let arguments = rust_format_macro_arguments(invocation, source).expect("args");
        assert_eq!(arguments.len(), 3);
        assert_eq!(
            &source[arguments[0].value_range.start_byte..arguments[0].value_range.end_byte],
            "\"{} {label}\""
        );
        assert_eq!(
            &source[arguments[1].value_range.start_byte..arguments[1].value_range.end_byte],
            "value"
        );
        assert_eq!(arguments[2].name.as_deref(), Some("label"));
        assert_eq!(
            &source[arguments[2].value_range.start_byte..arguments[2].value_range.end_byte],
            "other"
        );
    }

    #[test]
    fn value_macro_arguments_keep_scrutinee_and_vector_element_ranges() {
        let source = "fn f(input: Option<u8>, item: String) { let _ = matches!(input, Some(_)); let _ = vec![item; 2]; let _ = vec![item, item]; }";
        let tree = parse_rust(source);

        let repeated = macro_invocation_named(tree.root_node(), source, "vec");
        let repeated_arguments = rust_vec_macro_arguments(repeated, source).expect("repeat args");
        let RustVecMacroArguments::Repeated(repeated_arguments) = repeated_arguments else {
            panic!("vec! repetition syntax")
        };
        assert_eq!(
            &source[repeated_arguments.element.value_range.start_byte
                ..repeated_arguments.element.value_range.end_byte],
            "item"
        );
        assert_eq!(
            &source[repeated_arguments.count.value_range.start_byte
                ..repeated_arguments.count.value_range.end_byte],
            "2"
        );

        let list_source = "fn f(item: String) { let _ = vec![item, item]; }";
        let list_tree = parse_rust(list_source);
        let list = macro_invocation_named(list_tree.root_node(), list_source, "vec");
        let list_arguments = rust_vec_macro_arguments(list, list_source).expect("list args");
        let RustVecMacroArguments::Elements(elements) = list_arguments else {
            panic!("vec! list syntax")
        };
        assert_eq!(elements.len(), 2);
        for element in elements {
            assert_eq!(
                &list_source[element.value_range.start_byte..element.value_range.end_byte],
                "item"
            );
        }
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19605: each format capture counted newlines over the whole source prefix; advancing from the literal must give the same point"
    )]
    fn format_capture_points_match_source_prefix_points() {
        use brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission;
        struct Unbounded;
        impl EmbeddedSyntaxAdmission for Unbounded {
            fn reserve(
                &mut self,
                _bytes: usize,
            ) -> Result<(), brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded>
            {
                Ok(())
            }
            fn release(&mut self, _bytes: usize) {}
        }
        let body = "fn f(a: i32, b: i32) {\n    let s = \"\u{e9}\u{4e2d}\";\n    println!(\"{a}\");\n    println!(\"x\\\"{{}}{b}\");\n    println!(r#\"one\n  \"q\" {a} \u{e9} {b}\"#);\n    println!(\"\u{e9}{a}\\\n        {b}\");\n}\n";
        let large = format!("{}{body}", "// \u{4e2d}\u{e9} padding\n".repeat(2000));
        for (source, expected) in [
            (body.to_string(), 6),
            // CRLF line ends everywhere except after the string continuation,
            // which the literal decoder reads only before LF.
            (
                body.replace("\\\n", "\0")
                    .replace('\n', "\r\n")
                    .replace('\0', "\\\n"),
                6,
            ),
            (large, 6),
        ] {
            let tree = parse_rust(&source);
            let mut found = 0;
            let mut pending = vec![tree.root_node()];
            while let Some(node) = pending.pop() {
                if matches!(node.kind(), "string_literal" | "raw_string_literal") {
                    for capture in
                        rust_format_capture_trees(node, &source, &[], &mut Unbounded).unwrap()
                    {
                        let before = &source[..capture.range.start_byte];
                        let row = before.matches('\n').count();
                        let column = before
                            .rfind('\n')
                            .map_or(before.len(), |last| before.len() - last - 1);
                        assert_eq!(
                            capture.range.start_point,
                            tree_sitter::Point::new(row, column),
                            "{:?}",
                            &source[capture.range.start_byte..capture.range.end_byte]
                        );
                        found += 1;
                    }
                }
                let mut cursor = node.walk();
                pending.extend(node.named_children(&mut cursor));
            }
            assert_eq!(found, expected);
        }
    }
}

#[cfg(test)]
mod qs3_format_contract {
    use super::*;

    #[test]
    fn qs3_runtime_macro_grammar_boundary() {
        for (source, index, literal) in [
            (r#"fn f() { log::log!(level, "{x2}"); }"#, 1, "\"{x2}\""),
            (
                r#"fn f() { assert_eq!(left, right, "{x2}"); }"#,
                2,
                "\"{x2}\"",
            ),
            (r#"fn f() { write!(writer, "{x2}"); }"#, 1, "\"{x2}\""),
            (r#"fn f() { println!("{x2}"); }"#, 0, "\"{x2}\""),
        ] {
            let tree = crate::test_helpers::parse_rust(source);
            let mut pending = vec![tree.root_node()];
            let invocation = loop {
                let node = pending.pop().unwrap();
                if node.kind() == "macro_invocation" {
                    break node;
                }
                let mut cursor = node.walk();
                pending.extend(node.named_children(&mut cursor));
            };
            assert_eq!(
                invocation.child_by_field_name("macro").unwrap().kind(),
                if source.contains("log::") {
                    "scoped_identifier"
                } else {
                    "identifier"
                }
            );
            let arguments = rust_format_macro_arguments(invocation, source).unwrap();
            assert_eq!(
                rust_macro_format_operand(invocation, source, &arguments),
                Some(index),
                "{source}"
            );
            let span = arguments[index].value_range;
            assert_eq!(&source[span.start_byte..span.end_byte], literal);
        }
        // std::fmt's identifier grammar allows digits after the first character.
        let parsed = parse_rust_format_string("{x2:width3$.precision4$}").unwrap();
        assert_eq!(
            parsed.references.as_ref(),
            [
                RustFormatArgumentReference::Name("x2".into()),
                RustFormatArgumentReference::Name("width3".into()),
                RustFormatArgumentReference::Name("precision4".into())
            ]
        );
    }
}

#[cfg(test)]
mod literal_only_operand_tests {
    use super::*;

    fn classify(statement: &str) -> bool {
        let source = format!("fn f() {{ {statement} }}");
        let tree = crate::test_helpers::parse_rust(&source);
        let mut pending = vec![tree.root_node()];
        while let Some(node) = pending.pop() {
            if node.kind() == "macro_invocation" {
                return rust_standard_macro_has_only_literal_operands(node, &source);
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        panic!("no macro invocation in {statement}")
    }

    #[test]
    fn literal_only_operands_qualify() {
        for statement in [
            r#"println!("Hello, world!");"#,
            "println!();",
            r#"println!("{{}} escaped");"#,
            r#"println!(r"raw");"#,
            r#"println!("x",);"#,
            r#"println!(/* before */ "x" /* after */,);"#,
            r#"eprintln!("x");"#,
            r#"eprintln!("oops",);"#,
            "eprintln!();",
            r#"print!("x");"#,
            r#"eprint!("x");"#,
            r#"let _ = format!("x");"#,
            r#"let _ = format!("plain");"#,
            r#"let _ = alloc::format!("x");"#,
        ] {
            assert!(classify(statement), "{statement} qualifies");
        }
    }

    #[brokk_bifrost_test_macros::hardwon(
        "b5f466b0ae02: malformed standard macro separators were certified as literal leaves"
    )]
    #[test]
    fn any_other_operand_does_not_qualify() {
        for statement in [
            r#"println!("hello";);"#,
            r#"println!("a"; "b");"#,
            r#"println!("a",, );"#,
            r#"println!("hello" + );"#,
            r#"println!("hello" =>);"#,
            "assert!(true;);",
            "let _ = vec![1; 2,];",
            "let _ = vec![1; 2;];",
            r#"println!("{}", f());"#,
            r#"println!("{}", 1);"#,
            r#"let x = 1; println!("{x}");"#,
            r#"println!("{}");"#,
            r#"println!("lit", extra());"#,
            r#"println!("x", k = 1);"#,
            r#"println!("x", 1);"#,
            r#"println!(b"bytes");"#,
            r#"println!(c"c string");"#,
            "println!(5);",
            "println!(x);",
            "println!(,);",
            // Allowlisted macros need their format string, except println/eprintln.
            "let _ = format!();",
            "print!();",
            "eprint!();",
            r#"print!("x", 1);"#,
            r#"let _ = format!("x", 1);"#,
            // Layouts whose runtime member the expansion does not always call.
            "core::assert!(true);",
            r#"core::assert!(true, "message");"#,
            "assert!(!false);",
            "debug_assert!(true);",
            "assert_eq!(1, -2);",
            r#"assert_ne!('a', 'b', "msg");"#,
            r#"panic!("x");"#,
            r#"core::panic!("x");"#,
            "todo!();",
            "unimplemented!();",
            "unreachable!();",
            "let _ = vec![];",
            "let _ = vec![1, 2];",
            "let _ = vec![0u8; 4];",
            "dbg!(1);",
            "dbg!();",
            r#"write!(w, "x");"#,
            r#"writeln!(w, "x");"#,
            "core::assert!(f());",
            r#"core::assert!(f(), "msg");"#,
            r#"core::assert!(true, "{}", g());"#,
            "core::assert!();",
            "assert!(x == y);",
            "assert!(-x);",
            "dbg!(1, f());",
            "let _ = vec![f()];",
            "let _ = vec![0u8; n];",
            r#"log::info!("x");"#,
            r#"libc_print::libc_println!("x");"#,
        ] {
            assert!(!classify(statement), "{statement} does not qualify");
        }
    }
}
