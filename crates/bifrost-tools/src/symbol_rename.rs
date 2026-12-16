use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use tree_sitter::{Node, Tree};

use brokk_bifrost_analysis::analyzer::common::is_valid_rename_identifier;

use brokk_bifrost_core::analyzer::common::language_for_file;

use brokk_bifrost_analysis::analyzer::common::source_identifier_for_target;
use brokk_bifrost_analysis::analyzer::declaration_range::{
    DeclarationNameRangeContext, code_unit_declaration_name_range,
};

use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome;

use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest;

use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

use brokk_bifrost_core::analyzer::usages::reference_site::byte_offset_for_character_column;

use brokk_bifrost_analysis::analyzer::usages::get_definition::resolve_definition_batch_with_source;

use brokk_bifrost_analysis::analyzer::usages::finder::DEFAULT_MAX_FILES;

use brokk_bifrost_analysis::analyzer::usages::finder::DEFAULT_MAX_USAGES;

use brokk_bifrost_core::analyzer::usages::model::FuzzyResult;

use brokk_bifrost_analysis::analyzer::usages::finder::QueryResult;

use brokk_bifrost_analysis::analyzer::usages::finder::UsageFinder;

use brokk_bifrost_core::analyzer::usages::model::UsageHit;

use brokk_bifrost_core::analyzer::usages::model::UsageProof;

use brokk_bifrost_analysis::analyzer::usages::finder::UsageQueryCompletion;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::model::CodeUnitType;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::project::Project;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::text_utils::compute_line_starts;

use brokk_bifrost_core::text_utils::identifier_bounds_at;

use brokk_bifrost_core::text_utils::line_column_for_offset;

const RENAME_CONFIDENCE_THRESHOLD: f64 = 1.0;

pub use brokk_bifrost_analysis::analyzer::rename::MAX_RENAME_IDENTIFIER_BYTES;

pub use brokk_bifrost_analysis::analyzer::rename::RenameEdit;

pub use brokk_bifrost_analysis::analyzer::rename::RenameFailure;

pub use brokk_bifrost_analysis::analyzer::rename::RenameFileEdits;

pub use brokk_bifrost_analysis::analyzer::rename::RenameResult;

pub use brokk_bifrost_analysis::analyzer::rename::RenameSelection;

fn rename_usage_hits(query: QueryResult) -> Result<Vec<UsageHit>, RenameFailure> {
    if query.completion != UsageQueryCompletion::Complete
        || query.candidate_files_truncated
        || query.source_bytes_truncated
    {
        return Err(RenameFailure {
            kind: if query.completion == UsageQueryCompletion::Cancelled {
                "cancelled"
            } else if query.candidate_files_truncated
                || query.completion == UsageQueryCompletion::CandidateFilesBudgetExhausted
            {
                "too_many_files"
            } else {
                "incomplete_analysis"
            },
            message: format!(
                "rename requires complete usage execution: completion={:?}, candidate_files_truncated={}, source_bytes_truncated={}, result={:?}",
                query.completion,
                query.candidate_files_truncated,
                query.source_bytes_truncated,
                query.result,
            ),
        });
    }
    let hits = match query.result {
        FuzzyResult::Success {
            hits_by_overload,
            unproven_by_overload,
            unproven_total_by_overload,
        } => {
            if unproven_by_overload.values().any(|hits| !hits.is_empty())
                || unproven_total_by_overload.values().any(|total| *total != 0)
            {
                return Err(RenameFailure {
                    kind: "ambiguous",
                    message: format!(
                        "rename cannot omit uncertain references: hits_by_overload={hits_by_overload:?}, unproven_by_overload={unproven_by_overload:?}, unproven_total_by_overload={unproven_total_by_overload:?}",
                    ),
                });
            }
            hits_by_overload
                .into_values()
                .flatten()
                .filter(UsageHit::is_lsp_reference_site)
                .collect::<Vec<_>>()
        }
        result @ FuzzyResult::Incomplete { .. } => {
            return Err(RenameFailure {
                kind: "incomplete_analysis",
                message: format!("rename requires complete reference enumeration: {result:?}"),
            });
        }
        result @ FuzzyResult::Failure { .. } => {
            return Err(RenameFailure {
                kind: "not_found",
                message: format!("rename usages could not be resolved: {result:?}"),
            });
        }
        result @ FuzzyResult::TooManyCallsites { .. } => {
            return Err(RenameFailure {
                kind: "too_many_callsites",
                message: format!(
                    "rename target has too many call sites to edit safely: {result:?}"
                ),
            });
        }
    };
    if hits
        .iter()
        .any(|hit| hit.proof != UsageProof::Proven || hit.confidence < RENAME_CONFIDENCE_THRESHOLD)
    {
        return Err(RenameFailure {
            kind: "low_confidence",
            message: format!("rename requires proven high-confidence references: {hits:?}"),
        });
    }
    // An implied-by-syntax reference (convention site) has no editable
    // occurrence of the target name in its range. Refuse here, before the
    // edit loop's text search could edit an unrelated identifier inside
    // the anchor range. The reason is not stale_location: the location is
    // exactly right, it simply spells something else.
    if let Some(hit) = hits.iter().find(|hit| hit.spelling.is_implied()) {
        return Err(RenameFailure {
            kind: "implied_reference",
            message: format!(
                "rename cannot edit a reference implied by source syntax at `{}:{}`: its range does not spell the target name",
                hit.file.rel_path().display(),
                hit.line
            ),
        });
    }
    Ok(hits)
}

pub fn rename_symbol(
    analyzer: &dyn IAnalyzer,
    project: &dyn Project,
    file: ProjectFile,
    selection: RenameSelection,
    new_name: &str,
) -> Result<RenameResult, RenameFailure> {
    if let Err(stop) = crate::result_incomplete::ensure_resolution_outcome(analyzer, None) {
        let kind = match stop {
            crate::result_incomplete::ResolutionPrepStop::TimeBudget
            | crate::result_incomplete::ResolutionPrepStop::Cancelled => "cancelled",
            crate::result_incomplete::ResolutionPrepStop::Unavailable(_) => "incomplete_analysis",
        };
        return Err(RenameFailure {
            kind,
            message: stop.to_string(),
        });
    }
    let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(analyzer);
    let source = read_source(project, &file)?;
    let line_starts = compute_line_starts(&source);
    let cursor = rename_cursor_for_selection(file, source, line_starts, selection)?;
    let old_name = cursor.identifier.to_string();
    let cursor_language = language_for_file(&cursor.file);
    if is_backtick_identifier(&cursor.content[cursor.start..cursor.end])
        && let Some(failure) = escaped_identifier_refusal(cursor_language)
    {
        return Err(failure);
    }
    let target = resolve_rename_target(analyzer, cursor.as_ref())?;
    let mut cache = FileContentCache::default();
    let target_language = language_for_file(target.source());
    if let Some(failure) = escaped_identifier_refusal(target_language) {
        let quoted = if target_language == Language::Scala {
            is_backtick_identifier(target.identifier())
        } else {
            // Read through the cache the declaration edit uses, so the refusal
            // and the edit see the same bytes.
            let source = &cache.ensure(project, target.source())?.body;
            let range =
                code_unit_declaration_name_range(analyzer, target.source(), source, &target)
                    .ok_or_else(|| RenameFailure {
                        kind: "not_found",
                        message: format!(
                            "could not find identifier `{}` inside declaration range",
                            target.identifier()
                        ),
                    })?;
            let spelling = source
                .get(range.start_byte..range.end_byte)
                .ok_or_else(|| RenameFailure {
                    kind: "not_found",
                    message: "declaration identifier range is not valid UTF-8".to_string(),
                })?;
            is_backtick_identifier(spelling)
        };
        if quoted {
            return Err(failure);
        }
    }
    if !can_rename_target(&target) {
        return Err(RenameFailure {
            kind: "unsupported",
            message: unsupported_target_message(&target),
        });
    }
    if !can_rename_to(&target, new_name) {
        let message = if new_name.len() > MAX_RENAME_IDENTIFIER_BYTES {
            format!(
                "replacement identifier exceeds {MAX_RENAME_IDENTIFIER_BYTES} bytes for {:?}",
                language_for_file(target.source())
            )
        } else {
            format!(
                "`{new_name}` is not a valid identifier for {:?}",
                language_for_file(target.source())
            )
        };
        return Err(RenameFailure {
            kind: "invalid_name",
            message,
        });
    }

    if let Some(provider) = brokk_bifrost_analysis::analyzer::languages::language_support_for_hook(
        language_for_file(target.source()),
        "rename_provider",
    )
    .and_then(|support| support.rename_provider())
    {
        return provider.rename(analyzer, project, &target, new_name);
    }

    let query = UsageFinder::new().query(
        analyzer,
        std::slice::from_ref(&target),
        DEFAULT_MAX_FILES,
        DEFAULT_MAX_USAGES,
    );
    let hits = rename_usage_hits(query)?;

    let mut edits_by_file: HashMap<ProjectFile, Vec<EditCandidate>> = HashMap::new();

    for hit in hits {
        let (start, end) = {
            let entry = cache.ensure(project, &hit.file)?;
            if entry
                .body
                .get(hit.start_offset..hit.end_offset)
                .is_some_and(|text| identifiers_equal(&hit.file, text, &old_name))
            {
                (hit.start_offset, hit.end_offset)
            } else {
                identifier_in_hit(
                    entry,
                    &hit.file,
                    hit.start_offset,
                    hit.end_offset,
                    &old_name,
                )
                .unwrap_or((hit.start_offset, hit.end_offset))
            }
        };
        let edit = edit_for_byte_range(
            project, &mut cache, &hit.file, start, end, &old_name, new_name,
        )?;
        edits_by_file.entry(hit.file).or_default().push(edit);
    }

    let edit = declaration_edit(analyzer, project, &mut cache, &target, &old_name, new_name)?;
    edits_by_file
        .entry(target.source().clone())
        .or_default()
        .push(edit);

    let mut files = Vec::new();
    for (file, edits) in edits_by_file {
        let edits = prepare_file_edits(edits)?;
        if edits.is_empty() {
            continue;
        }
        files.push(RenameFileEdits {
            file,
            edits: edits
                .into_iter()
                .map(|edit| RenameEdit {
                    start_byte: edit.start_byte,
                    end_byte: edit.end_byte,
                    new_text: edit.new_text,
                })
                .collect(),
        });
    }
    files.sort_by(|left, right| left.file.rel_path().cmp(right.file.rel_path()));

    let result = RenameResult {
        target,
        old_name,
        files,
    };
    let incomplete = crate::result_incomplete::query_read_incomplete(&scope);
    if !incomplete.is_empty() {
        return Err(RenameFailure {
            kind: "incomplete_analysis",
            message: format!("rename requires complete structured evidence: {incomplete:?}"),
        });
    }
    Ok(result)
}

fn canonical_identifier<'a>(file: &ProjectFile, spelling: &'a str) -> &'a str {
    brokk_bifrost_analysis::analyzer::languages::language_knowledge(language_for_file(file))
        .map_or(spelling, |knowledge| {
            knowledge.canonical_identifier(spelling)
        })
}

fn identifiers_equal(file: &ProjectFile, left: &str, right: &str) -> bool {
    canonical_identifier(file, left) == canonical_identifier(file, right)
}

fn is_backtick_identifier(spelling: &str) -> bool {
    spelling.len() >= 2 && spelling.starts_with('`') && spelling.ends_with('`')
}

fn escaped_identifier_refusal(language: Language) -> Option<RenameFailure> {
    let (language, issue) = match language {
        Language::Kotlin => ("Kotlin", "#18829"),
        Language::Scala => ("Scala", "#18786"),
        _ => return None,
    };
    Some(RenameFailure {
        kind: "unsupported",
        message: format!(
            "{language} backtick identifier equivalence is not supported by rename; see {issue}"
        ),
    })
}

fn read_source(project: &dyn Project, file: &ProjectFile) -> Result<String, RenameFailure> {
    project.read_source(file).map_err(|err| RenameFailure {
        kind: "read_failed",
        message: format!("failed to read `{}`: {err}", file.rel_path().display()),
    })
}

fn rename_cursor_for_selection(
    file: ProjectFile,
    content: String,
    line_starts: Vec<usize>,
    selection: RenameSelection,
) -> Result<RenameCursor, RenameFailure> {
    let byte_offset = match selection {
        RenameSelection::ByteOffset(offset) => {
            validate_byte_point(&content, offset)?;
            offset
        }
        RenameSelection::LineColumn { line, column } => {
            if line == 0 || line > line_starts.len() {
                return Err(RenameFailure {
                    kind: "invalid_location",
                    message: format!(
                        "line {line} is outside 1..={} for this file",
                        line_starts.len()
                    ),
                });
            }
            if column == 0 {
                return Err(RenameFailure {
                    kind: "invalid_location",
                    message: "column must be 1-based".to_string(),
                });
            }
            let line_start = line_starts[line - 1];
            let line_end = line_starts.get(line).copied().unwrap_or(content.len());
            byte_offset_for_character_column(&content, line_start, line_end, line, column).map_err(
                |message| RenameFailure {
                    kind: "invalid_location",
                    message,
                },
            )?
        }
    };
    let language = language_for_file(&file);
    // Kotlin, Scala and C# escape whole identifiers (`name`, @name); take the
    // grammar's identifier leaf so the selection and edits cover the escape.
    let identifier_kinds: &[&str] = match language {
        Language::Kotlin => &["simple_identifier", "type_identifier"],
        Language::Scala => &["identifier", "type_identifier"],
        Language::CSharp => &["identifier"],
        _ => &[],
    };
    let ast_span = if !identifier_kinds.is_empty() && byte_offset < content.len() {
        brokk_bifrost_analysis::analyzer::usages::get_definition::parse_tree_for_language(
            &file, language, &content,
        )
        .and_then(|tree| {
            let node = tree
                .root_node()
                .named_descendant_for_byte_range(byte_offset, byte_offset + 1)?;
            (identifier_kinds.contains(&node.kind()) && node.named_child_count() == 0)
                .then_some((node.start_byte(), node.end_byte()))
        })
    } else {
        None
    };
    let (start, end) = match ast_span {
        Some(span) => span,
        None => {
            let (mut start, end) = identifier_bounds_at(&content, byte_offset, language)
                .ok_or_else(|| RenameFailure {
                    kind: "not_found",
                    message: "no identifier at rename location".to_string(),
                })?;
            // The shared scanner returns whole tokens, including prefixes that are not
            // part of the name rename edits: Rust's raw `r#`, the JavaScript and
            // TypeScript private `#`, and Ruby's `@`/`@@` variable sigils. Dropping
            // them keeps the selection the old ASCII scanner made, so a bare new name
            // cannot remove the prefix. JavaScript `$` is an ordinary name character.
            let token = &content[start..end];
            start += match language {
                Language::Rust if token.starts_with("r#") => 2,
                Language::JavaScript | Language::TypeScript if token.starts_with('#') => 1,
                Language::Ruby => token.bytes().take_while(|&byte| byte == b'@').count(),
                _ => 0,
            };
            if start == end {
                return Err(RenameFailure {
                    kind: "not_found",
                    message: "no identifier at rename location".to_string(),
                });
            }
            (start, end)
        }
    };
    let identifier = content.get(start..end).ok_or_else(|| RenameFailure {
        kind: "invalid_location",
        message: "identifier range is not valid UTF-8".to_string(),
    })?;
    let identifier = canonical_identifier(&file, identifier).to_string();

    Ok(RenameCursor {
        file,
        content,
        line_starts,
        start,
        end,
        identifier,
    })
}

fn validate_byte_point(content: &str, offset: usize) -> Result<(), RenameFailure> {
    if offset > content.len() {
        return Err(RenameFailure {
            kind: "invalid_location",
            message: "rename location is outside the file".to_string(),
        });
    }
    if !content.is_char_boundary(offset) {
        return Err(RenameFailure {
            kind: "invalid_location",
            message: "rename location does not align to a UTF-8 character boundary".to_string(),
        });
    }
    Ok(())
}

fn resolve_rename_target(
    analyzer: &dyn IAnalyzer,
    cursor: RenameCursorRef<'_>,
) -> Result<CodeUnit, RenameFailure> {
    if let Some(target) = declaration_target_at_span(analyzer, &cursor) {
        return Ok(target);
    }

    let mut outcomes = resolve_definition_batch_with_source(
        analyzer,
        vec![DefinitionLookupRequest {
            file: cursor.file.clone(),
            line: None,
            column: None,
            start_byte: Some(cursor.start),
            end_byte: Some(cursor.end),
        }],
        cursor.file.clone(),
        Arc::from(cursor.content),
    );
    let outcome = outcomes
        .pop()
        .expect("a one-request definition batch answers with one outcome");
    if outcome.status != DefinitionLookupStatus::Resolved {
        return Err(unresolved_definition_failure(&outcome));
    }
    // A local, parameter or other lexical binding resolves to exactly one
    // lexical definition and no workspace `CodeUnit`. Rename edits only
    // workspace declarations, so this is an unsupported target, not an
    // ambiguity: the definition answer at the same location is one binding.
    if let Some(lexical) = &outcome.lexical_definition {
        return Err(lexical_binding_failure(lexical));
    }
    if outcome.definitions.len() != 1 {
        return Err(RenameFailure {
            kind: "ambiguous",
            message: "rename location resolves to multiple definitions".to_string(),
        });
    }
    let target = outcome
        .definitions
        .into_iter()
        .next()
        .expect("definition count checked");
    if !identifiers_equal(
        cursor.file,
        source_identifier_for_target(&target),
        cursor.identifier,
    ) {
        return Err(RenameFailure {
            kind: "not_found",
            message: "resolved definition identifier does not match selected token".to_string(),
        });
    }
    // Rename edits the physical declaration and must prove the edit across
    // all its Cargo placements, even when this reference selects one.
    if target.has_multiple_rust_placements() {
        return Ok(target.physical_unit().clone());
    }
    Ok(target)
}

/// The rename failure for a location that resolves to one lexical binding.
fn lexical_binding_failure(
    lexical: &brokk_bifrost_analysis::analyzer::lexical_definitions::LexicalDefinition,
) -> RenameFailure {
    RenameFailure {
        kind: "unsupported",
        message: format!(
            "`{}` resolves to a {}; rename does not support lexical bindings yet",
            lexical.identifier,
            lexical.kind.label()
        ),
    }
}

/// The rename failure for a definition lookup that did not resolve.
///
/// The definition status contract says an exhausted budget, a cancellation and
/// an incomplete answer are not proven absence, so every one of them has to
/// arrive at the caller as itself. Collapsing them into `not_found` both lost
/// the reason and earned the caller the "move to an identifier token and
/// retry" advice that only a genuine miss deserves, which turned a budget
/// exhaustion into an invitation to hunt for a better token.
///
/// The failure therefore carries the status as its kind, in the same shape
/// `rename_usage_hits` already uses for cancelled and incomplete usage
/// execution, and the message carries the lookup's own diagnostics so the
/// reason survives the hand-off. `Ambiguous` is included by the same rule
/// rather than by exception: an ambiguous location has no unique authority to
/// rename, and `DefinitionLookupStatus::carries_definitions` already refuses
/// to let it stand in for one.
fn unresolved_definition_failure(outcome: &DefinitionLookupOutcome) -> RenameFailure {
    debug_assert_ne!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "a resolved lookup is not a rename failure"
    );
    RenameFailure {
        kind: outcome.status.as_str(),
        message: format!(
            "rename requires one resolved definition at the rename location: status={}, \
             definitions={:?}, diagnostics={:?}",
            outcome.status.as_str(),
            outcome.definitions,
            outcome.diagnostics,
        ),
    }
}

fn declaration_target_at_span(
    analyzer: &dyn IAnalyzer,
    cursor: &RenameCursorRef<'_>,
) -> Option<CodeUnit> {
    let context = DeclarationNameRangeContext::new(cursor.file, cursor.content.to_string());
    let declarations = analyzer.declarations(cursor.file);
    let mut matches = declarations
        .iter()
        .filter(|code_unit| {
            identifiers_equal(
                cursor.file,
                source_identifier_for_target(code_unit),
                cursor.identifier,
            )
        })
        .filter(|code_unit| {
            context
                .name_ranges(analyzer, code_unit)
                .iter()
                .any(|selection| {
                    selection.start_byte == cursor.start && selection.end_byte == cursor.end
                })
        });
    let first = matches.next()?;
    let Some(second) = matches.next() else {
        return Some(first.clone());
    };
    let physical = first.physical_unit();
    // One written declaration may participate in several Cargo targets.
    // The Rust shadow proof checks the rename in every selected profile.
    (second.physical_unit() == physical && matches.all(|unit| unit.physical_unit() == physical))
        .then(|| physical.clone())
}

struct RenameCursor {
    file: ProjectFile,
    content: String,
    line_starts: Vec<usize>,
    start: usize,
    end: usize,
    identifier: String,
}

impl RenameCursor {
    fn as_ref(&self) -> RenameCursorRef<'_> {
        RenameCursorRef {
            file: &self.file,
            content: &self.content,
            line_starts: &self.line_starts,
            start: self.start,
            end: self.end,
            identifier: &self.identifier,
        }
    }
}

struct RenameCursorRef<'a> {
    file: &'a ProjectFile,
    content: &'a str,
    #[allow(dead_code)]
    line_starts: &'a [usize],
    start: usize,
    end: usize,
    identifier: &'a str,
}

fn can_rename_target(target: &CodeUnit) -> bool {
    !is_file_coupled_java_class(target)
}

fn unsupported_target_message(target: &CodeUnit) -> String {
    if is_file_coupled_java_class(target) {
        format!(
            "`{}` is a Java class coupled to its filename; file rename edits are not supported yet",
            target.fq_name()
        )
    } else {
        format!("`{}` cannot be renamed", target.fq_name())
    }
}

fn is_file_coupled_java_class(target: &CodeUnit) -> bool {
    language_for_file(target.source()) == Language::Java
        && target.kind() == CodeUnitType::Class
        && target
            .source()
            .rel_path()
            .file_stem()
            .and_then(OsStr::to_str)
            .is_some_and(|stem| stem == target.identifier())
}

fn declaration_edit(
    analyzer: &dyn IAnalyzer,
    project: &dyn Project,
    cache: &mut FileContentCache,
    code_unit: &CodeUnit,
    old_name: &str,
    new_name: &str,
) -> Result<EditCandidate, RenameFailure> {
    let file = code_unit.source();
    let entry = cache.ensure(project, file)?;
    let selection = code_unit_declaration_name_range(analyzer, file, &entry.body, code_unit)
        .ok_or_else(|| RenameFailure {
            kind: "not_found",
            message: format!(
                "could not find identifier `{}` inside declaration range",
                code_unit.identifier()
            ),
        })?;
    edit_for_byte_range(
        project,
        cache,
        file,
        selection.start_byte,
        selection.end_byte,
        old_name,
        new_name,
    )
}

fn edit_for_byte_range(
    project: &dyn Project,
    cache: &mut FileContentCache,
    file: &ProjectFile,
    start_byte: usize,
    end_byte: usize,
    old_name: &str,
    new_name: &str,
) -> Result<EditCandidate, RenameFailure> {
    let entry = cache.ensure(project, file)?;
    if !entry
        .body
        .get(start_byte..end_byte)
        .is_some_and(|text| identifiers_equal(file, text, old_name))
    {
        let (line, column) = line_column_for_offset(&entry.body, &entry.line_starts, start_byte);
        return Err(RenameFailure {
            kind: "stale_location",
            message: format!(
                "expected `{old_name}` at `{}:{line}:{column}`",
                file.rel_path().display()
            ),
        });
    }
    Ok(EditCandidate {
        abs_path: file.abs_path(),
        start_byte,
        end_byte,
        new_text: new_name.to_string(),
    })
}

fn prepare_file_edits(mut edits: Vec<EditCandidate>) -> Result<Vec<EditCandidate>, RenameFailure> {
    edits.sort_by(|a, b| {
        a.start_byte
            .cmp(&b.start_byte)
            .then_with(|| a.end_byte.cmp(&b.end_byte))
            .then_with(|| a.abs_path.cmp(&b.abs_path))
    });
    edits.dedup_by(|a, b| a.start_byte == b.start_byte && a.end_byte == b.end_byte);
    for pair in edits.windows(2) {
        if pair[1].start_byte < pair[0].end_byte {
            return Err(RenameFailure {
                kind: "overlapping_edits",
                message: "rename produced overlapping edits".to_string(),
            });
        }
    }
    Ok(edits)
}

fn can_rename_to(target: &CodeUnit, name: &str) -> bool {
    if name.len() > MAX_RENAME_IDENTIFIER_BYTES {
        return false;
    }
    is_valid_rename_identifier(language_for_file(target.source()), name)
}

#[derive(Default)]
struct FileContentCache {
    by_path: HashMap<PathBuf, FileContent>,
}

impl FileContentCache {
    fn ensure(
        &mut self,
        project: &dyn Project,
        file: &ProjectFile,
    ) -> Result<&FileContent, RenameFailure> {
        let abs_path = file.abs_path();
        if !self.by_path.contains_key(&abs_path) {
            let body = project.read_source(file).map_err(|err| RenameFailure {
                kind: "read_failed",
                message: format!("failed to read `{}`: {err}", file.rel_path().display()),
            })?;
            let line_starts = compute_line_starts(&body);
            self.by_path.insert(
                abs_path.clone(),
                FileContent {
                    body,
                    line_starts,
                    tree: OnceLock::new(),
                },
            );
        }
        self.by_path.get(&abs_path).ok_or_else(|| RenameFailure {
            kind: "read_failed",
            message: format!("failed to cache `{}`", file.rel_path().display()),
        })
    }
}

struct FileContent {
    body: String,
    line_starts: Vec<usize>,
    tree: OnceLock<Option<Tree>>,
}

fn identifier_in_hit(
    entry: &FileContent,
    file: &ProjectFile,
    start: usize,
    end: usize,
    old_name: &str,
) -> Option<(usize, usize)> {
    let root = entry
        .tree
        .get_or_init(|| {
            brokk_bifrost_analysis::analyzer::usages::get_definition::parse_tree_for_language(
                file,
                language_for_file(file),
                &entry.body,
            )
        })
        .as_ref()?
        .root_node();
    let mut stack: Vec<Node<'_>> = vec![root];
    let mut found = None;
    while let Some(node) = stack.pop() {
        if node.end_byte() <= start || node.start_byte() >= end {
            continue;
        }
        if node.start_byte() >= start
            && node.end_byte() <= end
            && node.kind().contains("identifier")
            && entry
                .body
                .get(node.byte_range())
                .is_some_and(|text| identifiers_equal(file, text, old_name))
        {
            let range = (node.start_byte(), node.end_byte());
            if found.is_some_and(|previous| previous != range) {
                return None;
            }
            found = Some(range);
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push(child);
        }
    }
    found
}

#[derive(Debug)]
struct EditCandidate {
    abs_path: PathBuf,
    start_byte: usize,
    end_byte: usize,
    new_text: String,
}

#[cfg(test)]
mod tests {

    use crate::symbol_rename::*;
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;
    use brokk_bifrost_test_macros::hardwon;
    use std::collections::BTreeSet;

    fn usage_query(result: FuzzyResult, completion: UsageQueryCompletion) -> QueryResult {
        QueryResult {
            completion,
            candidate_files: Default::default(),
            candidate_files_truncated: false,
            candidate_files_budget_exhausted: false,
            source_bytes_truncated: false,
            scanned_source_bytes: 0,
            source_byte_refusal: None,
            unavailable_sources: Vec::new(),
            refused_sources: Vec::new(),
            candidate_files_sample: None,
            result,
            proof_authority: Default::default(),
            graph_failure: None,
            advisory_diagnostics: Vec::new(),
        }
    }

    #[test]
    #[hardwon("68e575a4e3c1: rename planning must reject incomplete or unproven references")]
    fn rename_requires_complete_execution_and_proven_reference_inventory() {
        let file = ProjectFile::new(std::env::temp_dir(), "target.rs");
        let target = CodeUnit::new(file.clone(), CodeUnitType::Function, "", "target");
        let proven = UsageHit::new(file.clone(), 0, 0, 6, target.clone(), 1.0, "target");
        let mut uncertain = UsageHit::new(file, 1, 10, 16, target.clone(), 1.0, "target");
        uncertain.proof = UsageProof::Unproven;
        for (candidates, total) in [
            (BTreeSet::from([uncertain.clone()]), 1),
            (BTreeSet::from([uncertain.clone().into_import()]), 0),
            (BTreeSet::new(), 1),
        ] {
            let result = FuzzyResult::Success {
                hits_by_overload: [(target.clone(), BTreeSet::from([proven.clone()]))]
                    .into_iter()
                    .collect(),
                unproven_by_overload: [(target.clone(), candidates)].into_iter().collect(),
                unproven_total_by_overload: [(target.clone(), total)].into_iter().collect(),
            };
            let failure =
                rename_usage_hits(usage_query(result, UsageQueryCompletion::Complete)).unwrap_err();
            assert_eq!(failure.kind, "ambiguous");
            assert!(failure.message.contains("unproven_total_by_overload"));
        }
        // Confidence alone does not certify a proof, even if a producer places
        // an uncertain hit in the nominally proven bucket.
        let result = FuzzyResult::success(target.clone(), BTreeSet::from([uncertain]));
        assert_eq!(
            rename_usage_hits(usage_query(result, UsageQueryCompletion::Complete))
                .unwrap_err()
                .kind,
            "low_confidence"
        );
        let result = FuzzyResult::success(target, BTreeSet::from([proven.clone()]));
        assert_eq!(
            rename_usage_hits(usage_query(result, UsageQueryCompletion::Complete)).unwrap(),
            vec![proven]
        );
        assert!(
            rename_usage_hits(usage_query(
                FuzzyResult::empty_success(),
                UsageQueryCompletion::Complete
            ))
            .unwrap()
            .is_empty()
        );
        for (completion, kind) in [
            (UsageQueryCompletion::Cancelled, "cancelled"),
            (
                UsageQueryCompletion::CandidateFilesBudgetExhausted,
                "too_many_files",
            ),
            (
                UsageQueryCompletion::SourceBytesBudgetExhausted,
                "incomplete_analysis",
            ),
        ] {
            assert_eq!(
                rename_usage_hits(usage_query(FuzzyResult::empty_success(), completion))
                    .unwrap_err()
                    .kind,
                kind
            );
        }
    }

    fn unresolved_outcome(status: DefinitionLookupStatus) -> DefinitionLookupOutcome {
        DefinitionLookupOutcome {
            selection_reason: None,
            selected_sites: Vec::new(),
            inventory_evidence: None,
            incomplete_evidence: None,
        modeled_definitions: Vec::new(),
            status,
            reference: None,
            definitions: Vec::new(),
            lexical_definition: None,
            diagnostics: vec![
                brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupDiagnostic {
                    claim: None,
                    kind: "receiver_budget_exhausted".to_string(),
                    message: "bounded resolution stopped at its scope-node budget".to_string(),
                },
            ],
        }
    }

    /// Every inconclusive definition status reaches the caller as itself.
    ///
    /// Exhaustion, cancellation and incompleteness are not proven absence, so
    /// none of them may arrive as `not_found`: that is the one kind the
    /// navigation surface answers with "move to an identifier token and
    /// retry", advice that is wrong for every status here.
    #[test]
    #[hardwon("8383e535963c: unresolved lookup status and diagnostics must survive rename refusal")]
    fn an_unresolved_definition_keeps_its_status_and_diagnostics() {
        for (status, kind) in [
            (
                DefinitionLookupStatus::ExceededBudget(ReceiverBudgetLimit::ResolutionRounds),
                "exceeded_budget",
            ),
            (DefinitionLookupStatus::Cancelled, "cancelled"),
            (DefinitionLookupStatus::Unavailable, "unavailable"),
            (DefinitionLookupStatus::Incomplete, "incomplete"),
            (DefinitionLookupStatus::Ambiguous, "ambiguous"),
            (DefinitionLookupStatus::NoDefinition, "no_definition"),
            (
                DefinitionLookupStatus::UnresolvableImportBoundary,
                "unresolvable_import_boundary",
            ),
            (DefinitionLookupStatus::NotFound, "not_found"),
        ] {
            let failure = unresolved_definition_failure(&unresolved_outcome(status));

            assert_eq!(failure.kind, kind, "status {status:?}");
            assert!(
                failure.message.contains(kind),
                "status {status:?} must name itself: {}",
                failure.message
            );
            assert!(
                failure
                    .message
                    .contains("bounded resolution stopped at its scope-node budget"),
                "status {status:?} must carry its diagnostics: {}",
                failure.message
            );
        }
    }

    /// An ambiguous location has no unique authority, so it is a refusal and
    /// never an edit, and it is not reported as an absence either.
    #[test]
    #[hardwon("8383e535963c: ambiguous definitions must not be reported as absent")]
    fn an_ambiguous_definition_refuses_the_rename_without_claiming_absence() {
        let failure =
            unresolved_definition_failure(&unresolved_outcome(DefinitionLookupStatus::Ambiguous));

        assert_eq!(failure.kind, "ambiguous");
        assert_ne!(failure.kind, "not_found");
    }

    /// JVM languages have no native rename provider, so production rename
    /// of Kotlin/Scala targets runs this legacy inventory gate. An implied
    /// hit (anchor spells some other token, e.g. the `b` in `a + b` or the
    /// receiver in `xs(0)`) must refuse here, before the edit loop's text
    /// search, and never as stale_location.
    #[test]
    fn rename_refuses_implied_hits_for_kotlin_and_scala_targets() {
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind;
        use brokk_bifrost_core::analyzer::usages::model::ReferenceSpelling;
        for (path, member, source, anchor) in [
            (
                "Main.kt",
                "plus",
                "val apply = new Foo; apply(0)",
                "apply(0)",
            ),
            (
                "Main.scala",
                "apply",
                "val apply = new Foo; apply(0)",
                "apply(0)",
            ),
            ("Main.scala", "apply", "xs(apply)", "(apply)"),
        ] {
            let file = ProjectFile::new(std::env::temp_dir(), path);
            let target = CodeUnit::new(file.clone(), CodeUnitType::Function, "p", member);
            let start = source.rfind(anchor).unwrap();
            let end = if anchor == "apply(0)" {
                start + 5
            } else {
                start + anchor.len()
            };
            let mut implied = UsageHit::new(file, 1, start, end, target.clone(), 1.0, source);
            implied.spelling =
                ReferenceSpelling::from_site_kind(ResolutionSiteKind::ConventionReference);
            let result = FuzzyResult::success(target, BTreeSet::from([implied]));
            let failure = rename_usage_hits(usage_query(result, UsageQueryCompletion::Complete))
                .expect_err("implied hit must refuse the rename");
            assert_eq!(failure.kind, "implied_reference", "{path}");
            assert_ne!(failure.kind, "stale_location", "{path}");
            assert!(
                failure.message.contains(path),
                "{path}: {}",
                failure.message
            );
        }
    }

    fn edit(start: u32, end: u32) -> EditCandidate {
        EditCandidate {
            abs_path: std::path::Path::new("/tmp/Test.java").to_path_buf(),
            start_byte: start as usize,
            end_byte: end as usize,
            new_text: "renamed".to_string(),
        }
    }

    #[test]
    fn prepare_file_edits_rejects_overlaps() {
        let err = prepare_file_edits(vec![edit(1, 4), edit(3, 6)]).unwrap_err();

        assert_eq!(err.kind, "overlapping_edits");
    }
}
