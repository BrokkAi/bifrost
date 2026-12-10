//! Query-local, per-file batches of Rust constructor and macro identities.

use super::*;
use brokk_bifrost_analysis::analyzer::i_analyzer::{
    RustStdReturnType, RustStdVariant, RustStdVariantAnswer, RustStdVariantRequest,
};
use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;
use brokk_bifrost_rust::macro_matcher::{StandardMacroIdentity, StandardMacroIdentityUnknown};
use std::collections::BTreeSet;
use std::ops::Range as ByteRange;

#[cfg(test)]
thread_local! {
    pub(super) static FILE_BATCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Default)]
pub(in crate::structural::search) struct FileIdentities {
    constructors: HashMap<(usize, usize), Option<RustStdVariant>>,
    return_types: HashMap<(usize, usize), RustStdReturnType>,
    macros: HashMap<(usize, usize), StandardMacroIdentity>,
    pub(super) variant_hook_available: bool,
}

fn key(range: &ByteRange<usize>) -> (usize, usize) {
    (range.start, range.end)
}

impl FileIdentities {
    pub(super) fn build(
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        file: &ProjectFile,
        syntax: &PreparedSyntaxTree,
        source: &str,
        cancellation: &CancellationToken,
    ) -> Option<Self> {
        #[cfg(test)]
        FILE_BATCHES.with(|count| count.set(count.get() + 1));
        let mut constructors = BTreeSet::new();
        let mut return_types = BTreeSet::new();
        let mut macros = BTreeSet::new();
        let mut stack = vec![syntax.tree().root_node()];
        while let Some(node) = stack.pop() {
            if cancellation.is_cancelled() {
                return None;
            }
            if matches!(
                node.kind(),
                "identifier"
                    | "scoped_identifier"
                    | "type_identifier"
                    | "scoped_type_identifier"
                    | "generic_function"
                    | "self"
            ) {
                constructors.insert(key(&node.byte_range()));
            }
            if matches!(node.kind(), "function_item" | "function_signature_item")
                && let Some(ty) = node.child_by_field_name("return_type")
            {
                return_types.insert(key(&ty.byte_range()));
            }
            if node.kind() == "macro_invocation" {
                macros.insert(key(&node.byte_range()));
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        let mut requests = Vec::with_capacity(constructors.len() + return_types.len());
        requests.extend(
            constructors
                .iter()
                .map(|&(start, end)| RustStdVariantRequest::ConstructorName(start..end)),
        );
        requests.extend(
            return_types
                .iter()
                .map(|&(start, end)| RustStdVariantRequest::ReturnType(start..end)),
        );
        let answers =
            analyzer.rust_std_variant_identities(analyzer, file, syntax, source, &requests, token);
        if cancellation.is_cancelled() {
            return None;
        }
        debug_assert!(
            answers
                .as_ref()
                .is_none_or(|answers| answers.len() == requests.len()),
            "variant identity batch returned the wrong number of answers"
        );
        let variant_hook_available = answers.is_some();
        let mut result = Self {
            variant_hook_available,
            ..Self::default()
        };
        let mut answers = answers.unwrap_or_default().into_iter();
        for request in requests {
            if cancellation.is_cancelled() {
                return None;
            }
            match request {
                RustStdVariantRequest::ConstructorName(range) => {
                    let answer = match answers.next() {
                        Some(RustStdVariantAnswer::ConstructorName(answer)) => answer,
                        _ => None,
                    };
                    result.constructors.insert(key(&range), answer);
                }
                RustStdVariantRequest::ReturnType(range) => {
                    let answer = match answers.next() {
                        Some(RustStdVariantAnswer::ReturnType(answer)) => answer,
                        _ => RustStdReturnType::Unknown,
                    };
                    result.return_types.insert(key(&range), answer);
                }
            }
        }
        let macro_ranges: Vec<_> = macros.iter().map(|&(start, end)| start..end).collect();
        let answers =
            analyzer.rust_standard_macro_identities(file, syntax, source, &macro_ranges, token);
        if cancellation.is_cancelled() {
            return None;
        }
        debug_assert!(
            answers
                .as_ref()
                .is_none_or(|answers| answers.len() == macro_ranges.len()),
            "macro identity batch returned the wrong number of answers"
        );
        let mut answers = answers.unwrap_or_default().into_iter();
        for range in macro_ranges {
            if cancellation.is_cancelled() {
                return None;
            }
            result.macros.insert(
                key(&range),
                answers.next().unwrap_or(StandardMacroIdentity::Unknown(
                    StandardMacroIdentityUnknown::Unresolved,
                )),
            );
        }
        Some(result)
    }

    pub(super) fn constructor(&self, range: &ByteRange<usize>) -> Option<RustStdVariant> {
        let answer = self.constructors.get(&key(range));
        debug_assert!(
            answer.is_some(),
            "constructor range missing from file identity batch: {range:?}"
        );
        answer.copied().flatten()
    }

    pub(super) fn return_type(&self, range: &ByteRange<usize>) -> RustStdReturnType {
        let answer = self.return_types.get(&key(range));
        debug_assert!(
            answer.is_some(),
            "return type range missing from file identity batch: {range:?}"
        );
        answer.copied().unwrap_or(RustStdReturnType::Unknown)
    }

    pub(super) fn macro_identity(&self, range: &ByteRange<usize>) -> StandardMacroIdentity {
        let answer = self.macros.get(&key(range));
        debug_assert!(
            answer.is_some(),
            "macro range missing from file identity batch: {range:?}"
        );
        answer.cloned().unwrap_or(StandardMacroIdentity::Unknown(
            StandardMacroIdentityUnknown::Unresolved,
        ))
    }

    pub(in crate::structural::search) fn retained_bytes(&self) -> usize {
        // Covers hash buckets and the owned strings in standard identities.
        256usize.saturating_add(
            self.constructors
                .capacity()
                .saturating_mul(96)
                .saturating_add(self.return_types.capacity().saturating_mul(96))
                .saturating_add(self.macros.capacity().saturating_mul(256))
                .saturating_add(
                    self.macros
                        .values()
                        .map(|identity| match identity {
                            StandardMacroIdentity::Standard { member, .. } => member.capacity(),
                            StandardMacroIdentity::SourceDefinition { file, .. } => {
                                file.as_os_str().len()
                            }
                            _ => 0,
                        })
                        .sum::<usize>(),
                ),
        )
    }
}
