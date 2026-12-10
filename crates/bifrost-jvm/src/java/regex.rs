//! Primary Java regex production. All nomination and binding walks use AST nodes.
use super::declarations::node_text as text;
use super::imports::visit_directive_path_segments;
use super::string_literal::DecodedLiteral;
#[cfg(test)]
use super::string_literal::decode;
use brokk_bifrost_core::analyzer::Range;
use brokk_bifrost_core::analyzer::structural::adapter_helpers::node_range;
use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;
use brokk_bifrost_core::analyzer::structural::regex::RegexFlags;
#[cfg(test)]
use brokk_bifrost_core::analyzer::structural::regex::{RegexParser, facts_to_embedded};
use brokk_bifrost_core::analyzer::structural::spec::EmbeddedLeafFact;
use tree_sitter::Node;

use super::regex_syntax::JavaRegexSyntax;

fn contains(scope: Node<'_>, site: Node<'_>) -> bool {
    scope.start_byte() <= site.start_byte() && site.end_byte() <= scope.end_byte()
}
fn ancestor<'t>(node: Node<'t>, kinds: &[&str]) -> Option<Node<'t>> {
    brokk_bifrost_core::analyzer::structural::adapter_helpers::nearest_ancestor(node, |kind| {
        kinds.contains(&kind)
    })
}

/// Return the scope in which a declaration can affect a name. Unknown pattern
/// binding forms deliberately use the enclosing callable, refusing certainty.
fn binding_scope(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "variable_declarator"
            if node.parent().is_some_and(|p| {
                matches!(p.kind(), "field_declaration" | "constant_declaration")
            }) =>
        {
            ancestor(
                node,
                &[
                    "class_body",
                    "interface_body",
                    "enum_body",
                    "annotation_type_body",
                ],
            )
        }
        "variable_declarator" => ancestor(
            node,
            &["block", "for_statement", "try_with_resources_statement"],
        ),
        "formal_parameter" | "spread_parameter" | "receiver_parameter" | "type_parameter" => {
            ancestor(
                node,
                &[
                    "lambda_expression",
                    "record_declaration",
                    "method_declaration",
                    "constructor_declaration",
                    "class_declaration",
                    "interface_declaration",
                ],
            )
        }
        "catch_formal_parameter" => ancestor(node, &["catch_clause"]),
        "resource" => ancestor(node, &["try_with_resources_statement"]),
        "enhanced_for_statement" => Some(node),
        "enum_constant" => ancestor(node, &["enum_body"]),
        "class_declaration"
        | "interface_declaration"
        | "enum_declaration"
        | "record_declaration"
        | "annotation_type_declaration" => node.parent(),
        "inferred_parameters" | "lambda_expression" => Some(node),
        "instanceof_expression" | "type_pattern" | "record_pattern_component" => {
            ancestor(node, &["method_declaration", "constructor_declaration"])
        }
        _ => None,
    }
}
fn binder_name(node: Node<'_>) -> Option<Node<'_>> {
    if let Some(name) = super::structural::java_pattern_binding_name(node) {
        return Some(name);
    }
    if node.kind() == "spread_parameter" {
        return super::declarations::spread_parameter_name(node);
    }
    if matches!(node.kind(), "type_parameter") {
        return super::graph_support::java_type_parameter_name_node(node);
    }
    node.child_by_field_name("name")
}
fn visible(node: Node<'_>, site: Node<'_>) -> bool {
    let Some(scope) = binding_scope(node) else {
        return false;
    };
    if !contains(scope, site) {
        return false;
    }
    if node.kind() == "resource"
        && let Some(resources) = ancestor(node, &["resource_specification"])
        && contains(resources, site)
        && node.end_byte() < site.start_byte()
    {
        return true;
    }
    if matches!(
        node.kind(),
        "formal_parameter"
            | "spread_parameter"
            | "catch_formal_parameter"
            | "resource"
            | "enhanced_for_statement"
    ) && let Some(name) = binder_name(node)
        && let Some(binding) = super::structural::java_binding_activation(name, node_range(scope))
    {
        return binding.activation.start_byte <= site.start_byte()
            && site.end_byte() <= binding.activation.end_byte;
    }
    if node.kind() == "variable_declarator"
        && node
            .parent()
            .is_some_and(|p| p.kind() == "local_variable_declaration")
    {
        return node.start_byte() < site.start_byte();
    }
    // A local class has source-order scope; member types have scope-wide scope.
    if matches!(node.kind(), "class_declaration" | "record_declaration") && scope.kind() == "block"
    {
        return node.start_byte() < site.start_byte();
    }
    true
}

fn lambda_binds(name: &str, mut site: Node<'_>, source: &str) -> bool {
    while let Some(parent) = site.parent() {
        if parent.kind() == "lambda_expression"
            && let Some(parameters) = parent.child_by_field_name("parameters")
        {
            if parameters.kind() == "identifier" && text(parameters, source) == name {
                return true;
            }
            if parameters.kind() == "inferred_parameters"
                && parameters
                    .named_children(&mut parameters.walk())
                    .any(|p| text(p, source) == name || text(p, source).contains('\\'))
            {
                return true;
            }
        }
        site = parent;
    }
    false
}

fn has_raw_supertype(node: Node<'_>, source: &str) -> bool {
    use brokk_bifrost_core::analyzer::tree_walk::{WalkControl, walk_named_tree_preorder};
    let mut found = false;
    let mut inspect = |root| {
        walk_named_tree_preorder(root, true, |child| match child.kind() {
            "type_arguments" | "annotation" | "marker_annotation" => WalkControl::SkipChildren,
            "type_identifier" | "scoped_type_identifier" => {
                found |= !text(child, source).trim().is_empty();
                WalkControl::SkipChildren
            }
            _ => WalkControl::Continue,
        });
    };
    if let Some(root) = node.child_by_field_name("superclass") {
        inspect(root);
    }
    if let Some(root) = node.child_by_field_name("interfaces") {
        inspect(root);
    }
    for child in node.named_children(&mut node.walk()) {
        if child.kind() == "extends_interfaces" {
            inspect(child);
        }
    }
    found
}

type DecodeLiteral = fn(
    &str,
    usize,
    &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
) -> Result<
    Result<DecodedLiteral, &'static str>,
    brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
>;
type ParseRegex = fn(
    &str,
    RegexFlags,
    bool,
    &JavaRegexSyntax,
    &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
) -> Result<
    Vec<brokk_bifrost_core::analyzer::structural::regex::Fact>,
    brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
>;

enum AdmittedRegexError {
    Reason(&'static str),
    Budget(brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded),
}

impl From<&'static str> for AdmittedRegexError {
    fn from(value: &'static str) -> Self {
        Self::Reason(value)
    }
}

impl From<brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded>
    for AdmittedRegexError
{
    fn from(value: brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded) -> Self {
        Self::Budget(value)
    }
}

struct FileContext<'t, 's> {
    source: &'s str,
    declarations: Vec<Node<'t>>,
    imported: bool,
    wildcard: bool,
    conflicting_import: bool,
    java_import: bool,
    static_wildcard: bool,
    recovered: bool,
}
impl<'t> FileContext<'t, '_> {
    fn binder(&self, object: Node<'t>, site: Node<'t>) -> Result<bool, &'static str> {
        // Walk the qualified receiver from right to left without a path buffer.
        let mut current = object;
        let mut reversed = [""; 4];
        let mut count = 0;
        loop {
            let token = if current.kind() == "field_access" {
                let Some(name) = current.child_by_field_name("field") else {
                    return Ok(false);
                };
                name
            } else {
                current
            };
            if token.kind() != "identifier" || count == reversed.len() {
                return Ok(false);
            }
            reversed[count] = text(token, self.source);
            count += 1;
            if current.kind() != "field_access" {
                break;
            }
            let mut cursor = current.walk();
            let Some(scope) = current
                .named_children(&mut cursor)
                .find(|n| n.id() != token.id())
            else {
                return Ok(false);
            };
            current = scope;
        }
        let name = match &reversed[..count] {
            ["Pattern"] if self.imported || self.wildcard => "Pattern",
            ["Pattern", "regex", "util", "java"] => "java",
            _ => return Ok(false),
        };
        if self.static_wildcard || (name == "java" && self.java_import) {
            return Err("java-imported-binding-not-settled");
        }
        if self.recovered {
            return Err("java-recovered-binding-scope");
        }
        if self.declarations.iter().any(|&decl| {
            visible(decl, site)
                && binder_name(decl).is_some_and(|n| {
                    text(n, self.source) == name || text(n, self.source).contains('\\')
                })
        }) {
            return Err("java-shadowed-pattern-binder");
        }
        if lambda_binds(name, site, self.source) {
            return Err("java-shadowed-pattern-binder");
        }
        let mut current = site;
        while let Some(parent) = current.parent() {
            // Inherited names cannot be ruled out by a same-file lexical scan.
            if parent.kind() == "object_creation_expression" {
                return Err("java-inherited-binding-not-settled");
            }
            if has_raw_supertype(parent, self.source) {
                return Err("java-inherited-binding-not-settled");
            }
            current = parent;
        }
        if name == "Pattern" && (!self.imported || self.conflicting_import) {
            return Err("java-pattern-import-not-certain");
        }
        Ok(true)
    }

    fn constant_admitted(
        &self,
        expression: Node<'t>,
        decode_literal: DecodeLiteral,
        admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<
        Result<DecodedLiteral, &'static str>,
        brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
    > {
        use brokk_bifrost_core::analyzer::structural::admission::{
            AdmissionFrame, reserve_vec, try_push,
        };
        let mut frame = AdmissionFrame::new(admission);
        let result = (|| -> Result<DecodedLiteral, AdmittedRegexError> {
            let mut pending = Vec::new();
            try_push(&mut pending, expression, &mut frame)?;
            let mut value = Vec::<u8>::new();
            let mut source_start = None;
            let mut chars = Vec::new();
            let mut steps = 0;
            while let Some(node) = pending.pop() {
                steps += 1;
                if steps > 4096 {
                    return Err("java-constant-expansion-budget".into());
                }
                match node.kind() {
                    "string_literal" => {
                        let decoded = decode_literal(
                            text(node, self.source),
                            node.start_byte(),
                            &mut frame,
                        )??;
                        source_start =
                            Some(source_start.map_or(decoded.source_start, |start: usize| {
                                start.min(decoded.source_start)
                            }));
                        reserve_vec(&mut value, decoded.value.len(), &mut frame)?;
                        value.extend_from_slice(decoded.value.as_bytes());
                        reserve_vec(&mut chars, decoded.chars.len(), &mut frame)?;
                        chars.extend(decoded.chars);
                        if chars.len() > 8192 {
                            return Err("java-pattern-budget".into());
                        }
                    }
                    "parenthesized_expression" => try_push(
                        &mut pending,
                        node.named_child(0).ok_or("java-invalid-constant")?,
                        &mut frame,
                    )?,
                    "binary_expression"
                        if node
                            .child_by_field_name("operator")
                            .is_some_and(|op| text(op, self.source) == "+") =>
                    {
                        try_push(
                            &mut pending,
                            node.child_by_field_name("right")
                                .ok_or("java-invalid-constant")?,
                            &mut frame,
                        )?;
                        try_push(
                            &mut pending,
                            node.child_by_field_name("left")
                                .ok_or("java-invalid-constant")?,
                            &mut frame,
                        )?;
                    }
                    "identifier" => {
                        let name = text(node, self.source);
                        if lambda_binds(name, node, self.source) {
                            return Err("java-nonconstant-pattern".into());
                        }
                        // Keep the first two candidates in stable scope-size order;
                        // only those can affect selection or ambiguity.
                        let mut first: Option<(Node<'_>, usize)> = None;
                        let mut second: Option<(Node<'_>, usize)> = None;
                        for declaration in self.declarations.iter().copied().filter(|&decl| {
                            visible(decl, node)
                                && binder_name(decl).is_some_and(|n| text(n, self.source) == name)
                        }) {
                            let size = binding_scope(declaration)
                                .map_or(usize::MAX, |scope| scope.end_byte() - scope.start_byte());
                            if first.is_none_or(|(_, best)| size < best) {
                                second = first;
                                first = Some((declaration, size));
                            } else if second.is_none_or(|(_, best)| size < best) {
                                second = Some((declaration, size));
                            }
                        }
                        let declaration = first.ok_or("java-dynamic-pattern")?.0;
                        if second.is_some_and(|(next, _)| {
                            binding_scope(next) == binding_scope(declaration)
                        }) {
                            return Err("java-ambiguous-constant".into());
                        }
                        let statement = declaration.parent().ok_or("java-dynamic-pattern")?;
                        if declaration.kind() != "variable_declarator"
                            || !matches!(
                                statement.kind(),
                                "local_variable_declaration"
                                    | "field_declaration"
                                    | "constant_declaration"
                            )
                        {
                            return Err("java-nonconstant-pattern".into());
                        }
                        let final_modifier = statement
                            .named_children(&mut statement.walk())
                            .find(|n| n.kind() == "modifiers")
                            .is_some_and(|modifiers| {
                                modifiers
                                    .children(&mut modifiers.walk())
                                    .any(|n| n.kind() == "final")
                            });
                        let string_type = statement.child_by_field_name("type").is_some_and(|ty| {
                            let mut current = ty;
                            let mut names = [""; 3];
                            let mut len = 0;
                            loop {
                                let name = match current.kind() {
                                    "scoped_identifier" => current.child_by_field_name("name"),
                                    "scoped_type_identifier" => {
                                        current.named_children(&mut current.walk()).last()
                                    }
                                    _ => Some(current),
                                };
                                let Some(name) = name else {
                                    return false;
                                };
                                if len == names.len() {
                                    return false;
                                }
                                names[len] = text(name, self.source);
                                len += 1;
                                if !matches!(
                                    current.kind(),
                                    "scoped_identifier" | "scoped_type_identifier"
                                ) {
                                    break;
                                }
                                let mut cursor = current.walk();
                                let Some(scope) = current
                                    .named_children(&mut cursor)
                                    .find(|child| child.id() != name.id())
                                else {
                                    return false;
                                };
                                current = scope;
                            }
                            matches!(&names[..len], ["String"] | ["String", "lang", "java"])
                                || (names[..len] == ["var"]
                                    && statement.kind() == "local_variable_declaration")
                        });
                        if (!final_modifier && statement.kind() != "constant_declaration")
                            || !string_type
                        {
                            return Err("java-nonconstant-pattern".into());
                        }
                        try_push(
                            &mut pending,
                            declaration
                                .child_by_field_name("value")
                                .ok_or("java-uninitialized-constant")?,
                            &mut frame,
                        )?;
                    }
                    _ => return Err("java-dynamic-pattern".into()),
                }
            }
            Ok(DecodedLiteral {
                value: String::from_utf8(value).expect("concatenated UTF-8 literals"),
                chars,
                source_start: source_start.unwrap_or(expression.start_byte()),
            })
        })();
        match result {
            Ok(value) => {
                frame.finish();
                Ok(Ok(value))
            }
            Err(AdmittedRegexError::Reason(reason)) => Ok(Err(reason)),
            Err(AdmittedRegexError::Budget(error)) => Err(error),
        }
    }

    #[cfg(test)]
    fn constant(&self, expression: Node<'t>) -> Result<DecodedLiteral, &'static str> {
        fn unbudgeted_decode(
            text: &str,
            offset: usize,
            _: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
        ) -> Result<
            Result<DecodedLiteral, &'static str>,
            brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
        > {
            Ok(decode(text, offset))
        }
        let mut admission =
            brokk_bifrost_core::analyzer::structural::admission::NoopStructuralAdmission;
        self.constant_admitted(expression, unbudgeted_decode, &mut admission)
            .expect("unbounded admission")
    }

    fn flags_admitted(
        &self,
        expression: Node<'t>,
        site: Node<'t>,
        flags: &mut RegexFlags,
        admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<
        Result<(), &'static str>,
        brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
    > {
        use brokk_bifrost_core::analyzer::structural::admission::{AdmissionFrame, try_push};
        let mut frame = AdmissionFrame::new(admission);
        let result = (|| -> Result<(), AdmittedRegexError> {
            let mut pending = Vec::new();
            try_push(&mut pending, expression, &mut frame)?;
            while let Some(node) = pending.pop() {
                if node.kind() == "parenthesized_expression" {
                    try_push(
                        &mut pending,
                        node.named_child(0).ok_or("java-unknown-regex-flags")?,
                        &mut frame,
                    )?;
                    continue;
                }
                if node.kind() == "binary_expression"
                    && node
                        .child_by_field_name("operator")
                        .is_some_and(|op| text(op, self.source) == "|")
                {
                    try_push(
                        &mut pending,
                        node.child_by_field_name("left")
                            .ok_or("java-unknown-regex-flags")?,
                        &mut frame,
                    )?;
                    try_push(
                        &mut pending,
                        node.child_by_field_name("right")
                            .ok_or("java-unknown-regex-flags")?,
                        &mut frame,
                    )?;
                    continue;
                }
                if node.kind() != "field_access"
                    || !self.binder(
                        node.child_by_field_name("object")
                            .ok_or("java-unknown-regex-flags")?,
                        site,
                    )?
                {
                    return Err("java-unknown-regex-flags".into());
                }
                match text(
                    node.child_by_field_name("field")
                        .ok_or("java-unknown-regex-flags")?,
                    self.source,
                ) {
                    "CASE_INSENSITIVE" => flags.ignorecase = true,
                    "COMMENTS" => flags.verbose = true,
                    "DOTALL" => flags.dotall = true,
                    "MULTILINE" => flags.multiline = true,
                    "UNIX_LINES" => flags.dialect_flags |= 1,
                    "UNICODE_CASE" => flags.dialect_flags |= 2,
                    "UNICODE_CHARACTER_CLASS" => flags.dialect_flags |= 6,
                    "LITERAL" | "CANON_EQ" => return Err("java-unmodeled-regex-flags".into()),
                    _ => return Err("java-unknown-regex-flags".into()),
                }
            }
            if flags.verbose && flags.dialect_flags & 1 != 0 {
                return Err("java-comments-unix-lines-not-modeled".into());
            }
            flags.ascii = flags.dialect_flags & 4 == 0;
            if flags.ignorecase && flags.dialect_flags & 2 != 0 {
                return Err("java-unicode-case-folding-not-modeled".into());
            }
            Ok(())
        })();
        match result {
            Ok(()) => Ok(Ok(())),
            Err(AdmittedRegexError::Reason(reason)) => Ok(Err(reason)),
            Err(AdmittedRegexError::Budget(error)) => Err(error),
        }
    }

    #[cfg(test)]
    fn flags(
        &self,
        expression: Node<'t>,
        site: Node<'t>,
        flags: &mut RegexFlags,
    ) -> Result<(), &'static str> {
        let mut admission =
            brokk_bifrost_core::analyzer::structural::admission::NoopStructuralAdmission;
        self.flags_admitted(expression, site, flags, &mut admission)
            .expect("unbounded admission")
    }
}
#[cfg(test)]
fn incomplete(node: Node<'_>, reason: &str) -> EmbeddedLeafFact {
    EmbeddedLeafFact {
        kind: NormalizedKind::RegexIncomplete,
        range: node_range(node),
        parent: None,
        construct: Some(reason.to_owned()),
        occurrence_role: None,
    }
}

#[cfg(test)]
pub(super) fn file_facts(anchor: Node<'_>, source: &str) -> Vec<EmbeddedLeafFact> {
    let mut root = anchor;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let mut context = FileContext {
        source,
        declarations: Vec::new(),
        imported: false,
        wildcard: false,
        conflicting_import: false,
        java_import: false,
        static_wildcard: false,
        recovered: false,
    };
    let mut calls = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        // The literal decoder owns the value grammar, including multiple-u
        // Unicode escapes that tree-sitter recovers inside a string node.
        // Recovery elsewhere can change lexical binding and refuses certainty.
        if (node.is_error() || node.is_missing()) && ancestor(node, &["string_literal"]).is_none() {
            context.recovered = true;
        }
        if node.kind() == "import_declaration" {
            let mut is_static = false;
            let mut is_wildcard = false;
            for child in node.children(&mut node.walk()) {
                is_static |= child.kind() == "static";
                is_wildcard |= child.kind() == "asterisk";
            }
            context.static_wildcard |= is_static && is_wildcard;
            let expected = ["java", "util", "regex", "Pattern"];
            let mut count = 0;
            let mut matches_prefix = true;
            let mut last = "";
            if visit_directive_path_segments(node, source, |_, name| {
                matches_prefix &= expected.get(count) == Some(&name);
                count += 1;
                last = name;
            }) {
                context.java_import |= !is_wildcard && last == "java";
                if !is_static && !is_wildcard && matches_prefix && count == 4 {
                    context.imported = true;
                } else if !is_wildcard && last == "Pattern" {
                    context.conflicting_import = true;
                }
                if !is_static && is_wildcard && matches_prefix && count == 3 {
                    context.wildcard = true;
                }
            }
        }
        if binding_scope(node).is_some() {
            context.declarations.push(node);
        }
        if node.kind() == "method_invocation" && contains(anchor, node) {
            calls.push(node);
        }
        stack.extend(node.children(&mut node.walk()));
    }
    calls.sort_by_key(Node::start_byte);
    let mut result = Vec::new();
    for call in calls {
        let Some(method) = call.child_by_field_name("name") else {
            continue;
        };
        if !matches!(text(method, source), "compile" | "matches") {
            continue;
        }
        let Some(object) = call.child_by_field_name("object") else {
            continue;
        };
        match context.binder(object, call) {
            Ok(false) => continue,
            Err(reason) => {
                result.push(incomplete(call, reason));
                continue;
            }
            Ok(true) => {}
        }
        let Some(arguments) = call.child_by_field_name("arguments") else {
            continue;
        };
        let args: Vec<_> = arguments
            .named_children(&mut arguments.walk())
            .filter(|n| !n.is_extra())
            .collect();
        let is_compile = text(method, source) == "compile";
        if args.is_empty() || args.len() > 2 || (!is_compile && args.len() != 2) {
            result.push(incomplete(call, "java-regex-call-arity"));
            continue;
        }
        let decoded = match context.constant(args[0]) {
            Ok(value) => value,
            Err(reason) => {
                result.push(incomplete(args[0], reason));
                continue;
            }
        };
        let mut flags = RegexFlags {
            dialect_flags: 0,
            dotall: false,
            multiline: false,
            ignorecase: false,
            ascii: true,
            verbose: false,
            complete: true,
        };
        if is_compile
            && args.len() == 2
            && let Err(reason) = context.flags(args[1], call, &mut flags)
        {
            result.push(incomplete(args[1], reason));
            continue;
        }
        let syntax = JavaRegexSyntax::default();
        let facts = RegexParser::new(&decoded.value, flags, false, &syntax).parse();
        // Java refusals publish only incompleteness. Once the dialect admits
        // a pattern, pass core's output unchanged, including its risk facts
        // together with any diagnostics (for example descending ranges).
        if let Some(reason) = syntax.refusal.get() {
            result.push(incomplete(args[0], reason));
            continue;
        }
        let source_range = Range {
            start_byte: decoded
                .chars
                .iter()
                .map(|c| c.source_start)
                .min()
                .unwrap_or(decoded.source_start),
            end_byte: decoded
                .chars
                .iter()
                .map(|c| c.source_end)
                .max()
                .unwrap_or(decoded.source_start),
            start_line: 1,
            end_line: 1,
        };
        let mut embedded = facts_to_embedded(facts, &decoded.chars, source_range, source);
        let base = result.len();
        for fact in &mut embedded {
            fact.parent = fact.parent.map(|id| id + base);
        }
        result.extend(embedded);
    }
    result
}

/// Stream Java regex facts with prospective admission for parser scratch.
pub(super) fn file_facts_admitted(
    anchor: Node<'_>,
    source: &str,
    sink: &mut brokk_bifrost_core::analyzer::structural::spec::EmbeddedLeafSink<'_>,
    mut base: usize,
    decode_literal: DecodeLiteral,
    parse: ParseRegex,
) -> Result<(), brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded> {
    use brokk_bifrost_core::analyzer::structural::admission::{try_box_str, try_push, vec_bytes};
    use brokk_bifrost_core::analyzer::structural::regex::facts_to_embedded_admitted;
    use brokk_bifrost_core::analyzer::structural::spec::EmbeddedLeafTemporary;
    fn push_incomplete(
        scratch: &mut EmbeddedLeafTemporary<'_, '_>,
        node: Node<'_>,
        reason: &str,
    ) -> Result<(), brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded> {
        let construct = try_box_str(reason, scratch)?.into_string();
        let bytes = vec_bytes::<u8>(construct.capacity())?;
        scratch.push_with_construct_charge(
            EmbeddedLeafFact {
                kind: NormalizedKind::RegexIncomplete,
                range: node_range(node),
                parent: None,
                construct: Some(construct),
                occurrence_role: None,
            },
            bytes,
        )
    }
    let mut scratch = sink.temporary(0)?;
    let mut root = anchor;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let mut context = FileContext {
        source,
        declarations: Vec::new(),
        imported: false,
        wildcard: false,
        conflicting_import: false,
        java_import: false,
        static_wildcard: false,
        recovered: false,
    };
    let mut calls = Vec::new();
    let mut stack = Vec::new();
    try_push(&mut stack, root, &mut scratch)?;
    while let Some(node) = stack.pop() {
        // The literal decoder owns the value grammar, including multiple-u
        // Unicode escapes that tree-sitter recovers inside a string node.
        // Recovery elsewhere can change lexical binding and refuses certainty.
        if (node.is_error() || node.is_missing()) && ancestor(node, &["string_literal"]).is_none() {
            context.recovered = true;
        }
        if node.kind() == "import_declaration" {
            let mut is_static = false;
            let mut is_wildcard = false;
            for child in node.children(&mut node.walk()) {
                is_static |= child.kind() == "static";
                is_wildcard |= child.kind() == "asterisk";
            }
            context.static_wildcard |= is_static && is_wildcard;
            let expected = ["java", "util", "regex", "Pattern"];
            let mut count = 0;
            let mut matches_prefix = true;
            let mut last = "";
            if visit_directive_path_segments(node, source, |_, name| {
                matches_prefix &= expected.get(count) == Some(&name);
                count += 1;
                last = name;
            }) {
                context.java_import |= !is_wildcard && last == "java";
                if !is_static && !is_wildcard && matches_prefix && count == 4 {
                    context.imported = true;
                } else if !is_wildcard && last == "Pattern" {
                    context.conflicting_import = true;
                }
                if !is_static && is_wildcard && matches_prefix && count == 3 {
                    context.wildcard = true;
                }
            }
        }
        if binding_scope(node).is_some() {
            try_push(&mut context.declarations, node, &mut scratch)?;
        }
        if node.kind() == "method_invocation" && contains(anchor, node) {
            let ordinal = calls.len();
            try_push(&mut calls, (node, ordinal), &mut scratch)?;
        }
        for child in node.children(&mut node.walk()) {
            try_push(&mut stack, child, &mut scratch)?;
        }
    }
    calls.sort_unstable_by_key(|(node, ordinal)| (node.start_byte(), *ordinal));
    for (call, _) in calls {
        let mut pattern_scratch = scratch.temporary(0)?;
        let Some(method) = call.child_by_field_name("name") else {
            continue;
        };
        if !matches!(text(method, source), "compile" | "matches") {
            continue;
        }
        let Some(object) = call.child_by_field_name("object") else {
            continue;
        };
        match context.binder(object, call) {
            Ok(false) => continue,
            Err(reason) => {
                push_incomplete(&mut pattern_scratch, call, reason)?;
                base += 1;
                continue;
            }
            Ok(true) => {}
        }
        let Some(arguments) = call.child_by_field_name("arguments") else {
            continue;
        };
        let mut args = Vec::new();
        for arg in arguments
            .named_children(&mut arguments.walk())
            .filter(|n| !n.is_extra())
        {
            try_push(&mut args, arg, &mut pattern_scratch)?;
        }
        let is_compile = text(method, source) == "compile";
        if args.is_empty() || args.len() > 2 || (!is_compile && args.len() != 2) {
            push_incomplete(&mut pattern_scratch, call, "java-regex-call-arity")?;
            base += 1;
            continue;
        }
        let decoded =
            match context.constant_admitted(args[0], decode_literal, &mut pattern_scratch)? {
                Ok(value) => value,
                Err(reason) => {
                    push_incomplete(&mut pattern_scratch, args[0], reason)?;
                    base += 1;
                    continue;
                }
            };
        let mut flags = RegexFlags {
            dialect_flags: 0,
            dotall: false,
            multiline: false,
            ignorecase: false,
            ascii: true,
            verbose: false,
            complete: true,
        };
        if is_compile
            && args.len() == 2
            && let Err(reason) =
                context.flags_admitted(args[1], call, &mut flags, &mut pattern_scratch)?
        {
            push_incomplete(&mut pattern_scratch, args[1], reason)?;
            base += 1;
            continue;
        }
        let syntax = JavaRegexSyntax::default();
        let facts = parse(&decoded.value, flags, false, &syntax, &mut pattern_scratch)?;
        // Java refusals publish only incompleteness. Once the dialect admits
        // a pattern, pass core's output unchanged, including its risk facts
        // together with any diagnostics (for example descending ranges).
        if let Some(reason) = syntax.refusal.get() {
            push_incomplete(&mut pattern_scratch, args[0], reason)?;
            base += 1;
            continue;
        }
        let source_range = Range {
            start_byte: decoded
                .chars
                .iter()
                .map(|c| c.source_start)
                .min()
                .unwrap_or(decoded.source_start),
            end_byte: decoded
                .chars
                .iter()
                .map(|c| c.source_end)
                .max()
                .unwrap_or(decoded.source_start),
            start_line: 1,
            end_line: 1,
        };
        let count = facts.len();
        facts_to_embedded_admitted(
            facts,
            &decoded.chars,
            source_range,
            source,
            base,
            &mut pattern_scratch,
        )?;
        base += count;
    }
    Ok(())
}

#[cfg(test)]
mod admission_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::structural::admission::{StructuralAdmission, vec_bytes};
    use brokk_bifrost_core::analyzer::structural::regex::Fact;
    use brokk_bifrost_core::analyzer::structural::spec::EmbeddedLeafSink;
    use brokk_bifrost_core::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};

    struct Budget {
        live: usize,
        limit: usize,
    }
    impl StructuralAdmission for Budget {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.limit - self.live {
                return Err(MemoryBudgetExceeded {
                    scope: MemoryBudgetScope::Request,
                    attempted_bytes: bytes,
                    live_bytes: self.live,
                    capacity_bytes: self.limit,
                });
            }
            self.live += bytes;
            Ok(())
        }
        fn release(&mut self, bytes: usize) {
            self.live -= bytes;
        }
    }

    fn test_decoder(
        text: &str,
        offset: usize,
        admission: &mut dyn StructuralAdmission,
    ) -> Result<Result<DecodedLiteral, &'static str>, MemoryBudgetExceeded> {
        super::super::string_literal::decode_with_admission(text, offset, admission)
    }

    fn test_parser(
        value: &str,
        flags: RegexFlags,
        scan: bool,
        syntax: &JavaRegexSyntax,
        admission: &mut dyn StructuralAdmission,
    ) -> Result<Vec<Fact>, MemoryBudgetExceeded> {
        RegexParser::parse_value_admitted(value, flags, scan, syntax, admission)
    }

    #[test]
    fn admitted_regex_stream_matches_and_releases_on_refusal() {
        let source = r#"import java.util.regex.Pattern;
class C { void f() { final String p = "a" + "b"; Pattern.compile(p, Pattern.DOTALL); Pattern.compile("x+"); } }"#;
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        let expected = file_facts(root, source);
        assert!(!expected.is_empty());
        let mut failures = 0;
        let mut successes = 0;
        for limit in [
            0,
            16,
            128,
            1024,
            4096,
            16384,
            65536,
            1024 * 1024,
            16 * 1024 * 1024,
            48 * 1024 * 1024,
        ] {
            let mut budget = Budget { live: 0, limit };
            {
                let mut sink = EmbeddedLeafSink::new(Some(&mut budget));
                if file_facts_admitted(root, source, &mut sink, 0, test_decoder, test_parser)
                    .is_ok()
                {
                    successes += 1;
                    let (actual, construct_bytes) = sink.finish_with_charges();
                    assert_eq!(actual, expected);
                    let bytes =
                        vec_bytes::<EmbeddedLeafFact>(actual.capacity()).unwrap() + construct_bytes;
                    drop(actual);
                    budget.release(bytes);
                } else {
                    failures += 1;
                }
            }
            assert_eq!(budget.live, 0, "limit {limit}");
        }
        assert!(failures > 0 && successes > 0);
        let class = root
            .named_children(&mut root.walk())
            .find(|node| node.kind() == "class_declaration")
            .unwrap();
        let mut budget = Budget {
            live: 0,
            limit: usize::MAX,
        };
        {
            use brokk_bifrost_core::analyzer::structural::spec::StructuralSpec;
            let mut sink = EmbeddedLeafSink::new(Some(&mut budget));
            super::super::structural::JAVA_STRUCTURAL_SPEC
                .embedded_leaf_facts(class, NormalizedKind::Class, source, None, &mut sink)
                .unwrap();
            let (actual, construct_bytes) = sink.finish_with_charges();
            assert_eq!(actual, expected);
            let bytes = vec_bytes::<EmbeddedLeafFact>(actual.capacity()).unwrap() + construct_bytes;
            drop(actual);
            budget.release(bytes);
        }
        assert_eq!(budget.live, 0);
    }
    #[test]
    fn admitted_java_syntax_hooks_refuse_and_release() {
        use brokk_bifrost_core::analyzer::structural::admission::AdmissionFrame;
        let flags = RegexFlags {
            dialect_flags: 0,
            dotall: false,
            multiline: false,
            ignorecase: false,
            ascii: true,
            verbose: false,
            complete: true,
        };
        let chars: Vec<char> = "?<name>".chars().collect();
        for limit in [0, 64, 512, 65536, 1024 * 1024] {
            let mut budget = Budget { live: 0, limit };
            {
                let mut frame = AdmissionFrame::new(&mut budget);
                let syntax = JavaRegexSyntax::default();
                let group = syntax.group_prefix_admitted(&chars, 0, &mut frame);
                if group.is_ok() {
                    let result = syntax.group_prefix_admitted(&chars, 0, &mut frame);
                    if result.is_ok() {
                        assert_eq!(syntax.refusal.get(), Some("java-duplicate-group-name"));
                    }
                    let value = syntax.wildcard_admitted(flags, &mut frame);
                    if let Ok(value) = value {
                        use brokk_bifrost_core::analyzer::structural::regex::RegexSyntax;
                        assert_eq!(value, JavaRegexSyntax::default().wildcard(flags));
                    }
                }
            }
            assert_eq!(budget.live, 0, "limit {limit}");
        }
    }
    #[test]
    fn admitted_java_escapes_match_and_refuse_without_leaks() {
        use brokk_bifrost_core::analyzer::structural::admission::AdmissionFrame;
        use brokk_bifrost_core::analyzer::structural::regex::{CaptureGroups, RegexSyntax};
        let flags = RegexFlags {
            dialect_flags: 0,
            dotall: false,
            multiline: false,
            ignorecase: false,
            ascii: true,
            verbose: false,
            complete: true,
        };
        let mut successes = 0;
        let mut refusals = 0;
        for spelling in [
            r"\d",
            r"\D",
            r"\p{Lower}",
            r"\P{Punct}",
            r"\H",
            r"\v",
            r"\u0041",
            r"\0377",
            r"\q",
            r"\+",
            r"\p{NoSuch}",
        ] {
            let chars: Vec<char> = spelling.chars().collect();
            let expected = JavaRegexSyntax::default().escape(
                &chars,
                0,
                false,
                flags,
                &CaptureGroups::default(),
            );
            for limit in [0, 16, 64, 256, 1024, 4096] {
                let mut budget = Budget { live: 0, limit };
                {
                    let mut frame = AdmissionFrame::new(&mut budget);
                    let syntax = JavaRegexSyntax::default();
                    match syntax.escape_admitted(
                        &chars,
                        0,
                        false,
                        flags,
                        &CaptureGroups::default(),
                        &mut frame,
                    ) {
                        Ok(actual) => {
                            successes += 1;
                            assert_eq!(
                                format!("{actual:?}"),
                                format!("{expected:?}"),
                                "{spelling}"
                            );
                        }
                        Err(_) => refusals += 1,
                    }
                }
                assert_eq!(budget.live, 0, "{spelling}, limit {limit}");
            }
        }
        assert!(successes > 0 && refusals > 0);
    }
    #[test]
    fn admitted_regex_stream_releases_on_unwind() {
        fn panic_parser(
            _: &str,
            _: RegexFlags,
            _: bool,
            _: &JavaRegexSyntax,
            admission: &mut dyn StructuralAdmission,
        ) -> Result<Vec<Fact>, MemoryBudgetExceeded> {
            admission.reserve(1024)?;
            panic!("test parser unwind");
        }
        let source =
            "import java.util.regex.Pattern; class C { void f() { Pattern.compile(\"a\"); } }";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut budget = Budget {
            live: 0,
            limit: 1024 * 1024,
        };
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut sink = EmbeddedLeafSink::new(Some(&mut budget));
            file_facts_admitted(
                tree.root_node(),
                source,
                &mut sink,
                0,
                test_decoder,
                panic_parser,
            )
            .unwrap();
        }));
        assert!(unwind.is_err());
        assert_eq!(budget.live, 0);
    }
}
