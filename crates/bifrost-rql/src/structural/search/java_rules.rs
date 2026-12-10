// Closed Java structural relations used by the CodeQL parity lane.
//
// These relations select declaration and identifier nodes from the Java AST,
// then join source fields to the shared `SignatureMetadata` rows. Names are
// classified only after the AST has selected a declaration name; no source
// text scan is used to locate syntax.
//
// Javadoc relations parse the selected leading block comment and join its
// structured tag facts to the corresponding Java declaration.

use crate::analyzer::common::language_for_file;
use crate::analyzer::usages::get_definition::{
    DefinitionLookupOutcome, DefinitionLookupRequest, DefinitionLookupStatus,
    parse_tree_for_language, resolve_definition_batch_with_source,
    resolve_definition_batch_with_source_within,
};
use crate::analyzer::{CodeUnit, IAnalyzer, Language, ProjectFile, Range};
use crate::cancellation::CancellationToken;
use crate::hash::HashMap;
use crate::query::JavaRule;
use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;
use brokk_bifrost_core::analyzer::model::SignatureMetadata;
use brokk_bifrost_core::analyzer::structural::resolution::{
    DeclaredVisibility, MethodFamilyRelation,
};
use brokk_bifrost_jvm::java::graph::return_type::java_type_name_components;
use brokk_bifrost_jvm::java::javadoc::{
    JavadocBlockFacts, JavadocTagKind, parse_block_comment, preceding_javadoc_comment,
};
use std::collections::BTreeSet;
use std::sync::Arc;
use tree_sitter::{Node, Tree};

use super::documentation_tags::{NamedTag, missing_tag, unknown_tag_ranges};
use super::field_metadata::{FieldSite, field_sites};
use super::language_rules::{
    LanguageRuleMatch, LanguageRuleMatches, ReferenceScanCharge, RuleReferenceScans, UndecidedSite,
    declaration_name_range,
};

const KNOWN_CHECKED_JDK_TYPES: &[&str] = &[
    "ClassNotFoundException",
    "CloneNotSupportedException",
    "DataFormatException",
    "ExecutionException",
    "FileNotFoundException",
    "GeneralSecurityException",
    "IllegalAccessException",
    "InstantiationException",
    "InterruptedException",
    "IOException",
    "InvocationTargetException",
    "MalformedURLException",
    "NoSuchFieldException",
    "NoSuchMethodException",
    "ParseException",
    "ReflectiveOperationException",
    "SQLException",
    "TimeoutException",
    "URISyntaxException",
    "UnsupportedEncodingException",
    "UnknownHostException",
];

const KNOWN_UNCHECKED_TYPES: &[&str] = &[
    "ArithmeticException",
    "ArrayIndexOutOfBoundsException",
    "ArrayStoreException",
    "Error",
    "AssertionError",
    "BootstrapMethodError",
    "ClassCastException",
    "ClassCircularityError",
    "ExceptionInInitializerError",
    "IllegalArgumentException",
    "IllegalMonitorStateException",
    "IllegalStateException",
    "IncompatibleClassChangeError",
    "IndexOutOfBoundsException",
    "InternalError",
    "LinkageError",
    "NoClassDefFoundError",
    "NoSuchFieldError",
    "NoSuchMethodError",
    "NullPointerException",
    "OutOfMemoryError",
    "RuntimeException",
    "SecurityException",
    "StackOverflowError",
    "ThreadDeath",
    "UnknownError",
    "UnsatisfiedLinkError",
    "UnsupportedOperationException",
    "VerifyError",
    "VirtualMachineError",
    "WrongMethodTypeException",
];

/// Return the exact structural spans selected by one closed Java relation.
pub(super) fn matches_for_file(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    rule: JavaRule,
    scans: &mut RuleReferenceScans<'_>,
    write_sites: &mut JavaWriteSites,
) -> LanguageRuleMatches {
    if language_for_file(file) != Language::Java {
        return LanguageRuleMatches::default();
    }
    let Some(tree) = parse_tree_for_language(file, Language::Java, source) else {
        return LanguageRuleMatches::default();
    };
    let fields = field_sites(analyzer, file);
    let mut undecided = Vec::new();
    if matches!(
        rule,
        JavaRule::InconsistentJavadocThrows
            | JavaRule::UnknownJavadocParameter
            | JavaRule::UndocumentedException
            | JavaRule::UndocumentedFunction
            | JavaRule::UndocumentedParameter
            | JavaRule::UndocumentedReturnValue
            | JavaRule::UndocumentedType
    ) {
        return LanguageRuleMatches::decided(
            javadoc_matches(analyzer, file, source, &tree, rule, &mut undecided),
            undecided,
            Language::Java.config_label(),
            rule.label(),
            file,
        );
    }
    if matches!(rule, JavaRule::ConstructorTypo | JavaRule::RawReturnType) {
        let matches = match rule {
            JavaRule::ConstructorTypo => constructor_typos(&tree, source, &mut undecided),
            JavaRule::RawReturnType => {
                raw_return_types(analyzer, file, source, &tree, &mut undecided)
            }

            _ => unreachable!(),
        };
        return LanguageRuleMatches::decided(
            matches,
            undecided,
            Language::Java.config_label(),
            rule.label(),
            file,
        );
    }
    let ranges = match rule {
        JavaRule::NonFinalImmutableField => non_final_immutable_fields(
            analyzer,
            file,
            &tree,
            source,
            &fields,
            scans,
            write_sites,
            &mut undecided,
        ),
        JavaRule::NonPrivateField => non_private_fields(&tree, source, &fields),
        JavaRule::MisnamedConstant => misnamed_constants(&tree, source, &fields),
        JavaRule::MisnamedVariable => misnamed_variables(&tree, source, &fields),
        JavaRule::UnderscoreIdentifier => named_declarations(&tree, source, "_"),
        JavaRule::EnumIdentifier => named_declarations(&tree, source, "enum"),

        JavaRule::RawConstructorInvocation => {
            raw_constructor_invocations(analyzer, file, source, &tree, &mut undecided)
        }

        JavaRule::RawVariable => raw_variables(analyzer, file, source, &tree, &mut undecided),
        JavaRule::TypeBoundExtendsFinal => {
            type_bounds_extending_final(analyzer, file, source, &tree, &mut undecided)
        }
        JavaRule::TypeVariableHidesType => {
            type_variables_hiding_types(analyzer, file, source, &tree, &mut undecided)
        }
        _ => unreachable!("Java Javadoc rules returned above"),
    };
    LanguageRuleMatches::decided(
        ranges.into_iter().map(LanguageRuleMatch::from).collect(),
        undecided,
        Language::Java.config_label(),
        rule.label(),
        file,
    )
}

/// Whether a Java relation holds at one site. `Undecided` carries the reason
/// the analyzer could not answer, which becomes an incomplete diagnostic
/// instead of a clean negative.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decision {
    Holds,
    Fails,
    Undecided(&'static str),
}

impl Decision {
    fn from_bool(holds: bool) -> Self {
        if holds { Self::Holds } else { Self::Fails }
    }

    /// Both relations must hold; `next` is consulted only when `self` does
    /// not already fail.
    fn and(self, next: impl FnOnce() -> Self) -> Self {
        match self {
            Self::Fails => Self::Fails,
            Self::Holds => next(),
            Self::Undecided(reason) => match next() {
                Self::Fails => Self::Fails,
                Self::Holds | Self::Undecided(_) => Self::Undecided(reason),
            },
        }
    }
}

fn record_decision(
    decision: Decision,
    range: Range,
    ranges: &mut Vec<Range>,
    undecided: &mut Vec<UndecidedSite>,
) {
    match decision {
        Decision::Holds => ranges.push(range),
        Decision::Fails => {}
        Decision::Undecided(reason) => undecided.push(UndecidedSite::at(range, reason)),
    }
}

fn record_named_match(
    node: Node<'_>,
    matches: &mut Vec<LanguageRuleMatch>,
    undecided: &mut Vec<UndecidedSite>,
) {
    let select = node_range(node);
    if let Some(report) = declaration_name_range(node) {
        matches.push(LanguageRuleMatch::anchored(select, report));
    } else {
        undecided.push(UndecidedSite::at(
            select,
            "declaration name is missing or malformed",
        ));
    }
}

fn javadoc_matches(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    rule: JavaRule,
    undecided: &mut Vec<UndecidedSite>,
) -> Vec<LanguageRuleMatch> {
    let sites = declaration_sites(analyzer, file);
    let source: Arc<str> = Arc::from(source.to_owned());
    let mut ranges = Vec::new();
    let mut tag_matches = Vec::new();
    for node in descendants(tree.root_node()) {
        match rule {
            JavaRule::UndocumentedType if is_type_declaration(node) => {
                match undocumented_type(analyzer, &sites, node, &source) {
                    Decision::Holds => record_named_match(node, &mut tag_matches, undecided),
                    Decision::Fails => {}
                    Decision::Undecided(reason) => undecided.push(UndecidedSite::at(node_range(node), reason)),
                }
            }
            JavaRule::UnknownJavadocParameter if is_type_declaration(node) => {
                tag_matches.extend(
                    unknown_type_parameter_tag(&sites, node, &source)
                        .into_iter()
                        .map(|report| LanguageRuleMatch {
                            selected_pattern_source: Default::default(),
                            select: node_range(node),
                            report,
                            heuristic: None,
                        }),
                );
            }
            JavaRule::UndocumentedParameter if is_parameter(node) => record_decision(
                undocumented_parameter(analyzer, &sites, node, &source),
                node_range(node),
                &mut ranges,
                undecided,
            ),
            JavaRule::UnknownJavadocParameter
            | JavaRule::UndocumentedException
            | JavaRule::UndocumentedFunction
            | JavaRule::UndocumentedReturnValue
            | JavaRule::InconsistentJavadocThrows
                if is_callable(node) =>
            {
                let select = node_range(node);
                match rule {
                    JavaRule::UnknownJavadocParameter => {
                        tag_matches.extend(
                            callable_unknown_parameter_tags(&sites, node, &source)
                                .into_iter()
                                .map(|report| LanguageRuleMatch {
                                    selected_pattern_source: Default::default(),
                                    select,
                                    report,
                                    heuristic: None,
                                }),
                        );
                    }
                    JavaRule::InconsistentJavadocThrows => {
                        let reports = callable_inconsistent_throws(
                            analyzer, &sites, node, &source, undecided,
                        );
                        tag_matches.extend(reports.into_iter().map(|report| LanguageRuleMatch {
                            selected_pattern_source: Default::default(),
                            select,
                            report,
                            heuristic: None,
                        }));
                    }
                    _ => match callable_rule_matches(analyzer, &sites, node, &source, rule) {
                        Decision::Holds => record_named_match(node, &mut tag_matches, undecided),
                        Decision::Fails => {}
                        Decision::Undecided(reason) => {
                            undecided.push(UndecidedSite::at(select, reason))
                        }
                    },
                }
            }
            _ => {}
        }
    }
    tag_matches.extend(ranges.into_iter().map(LanguageRuleMatch::from));
    tag_matches
}

#[derive(Clone)]
struct JavaFieldSite<'tree> {
    unit: CodeUnit,
    name: Node<'tree>,
    owner: Node<'tree>,
    metadata: SignatureMetadata,
    enum_constant: bool,
}
fn java_field_sites<'tree>(
    tree: &'tree Tree,
    source: &str,
    metadata_sites: &[FieldSite],
) -> Vec<JavaFieldSite<'tree>> {
    let mut fields = Vec::new();
    for node in descendants(tree.root_node()) {
        match node.kind() {
            "field_declaration" | "constant_declaration" => {
                for declarator in named_children(node)
                    .into_iter()
                    .filter(|child| child.kind() == "variable_declarator")
                {
                    let Some(name) = declarator.child_by_field_name("name") else {
                        continue;
                    };
                    let Some(owner) = enclosing_type(declarator) else {
                        continue;
                    };
                    // `int a, b;` may give both fields the declaration's range,
                    // so the declarator's name picks between them.
                    let named = node_text(source, name);
                    let Some(site) = site_for_node(metadata_sites, declarator, named)
                        .or_else(|| site_for_node(metadata_sites, node, named))
                    else {
                        continue;
                    };
                    fields.push(JavaFieldSite {
                        unit: site.unit.clone(),
                        metadata: site.metadata.clone(),
                        name,
                        owner,
                        enum_constant: false,
                    });
                }
            }
            "enum_constant" => {
                let Some(name) = node.child_by_field_name("name") else {
                    continue;
                };
                let Some(owner) = enclosing_type(node) else {
                    continue;
                };
                let Some(site) = site_for_node(metadata_sites, node, node_text(source, name))
                else {
                    continue;
                };
                fields.push(JavaFieldSite {
                    unit: site.unit.clone(),
                    metadata: site.metadata.clone(),
                    name,
                    owner,
                    enum_constant: true,
                });
            }
            _ => {}
        }
    }
    fields
}

fn site_for_node<'s>(
    metadata_sites: &'s [FieldSite],
    node: Node<'_>,
    name: Option<&str>,
) -> Option<&'s FieldSite> {
    metadata_sites.iter().find(|site| {
        site.range.start_byte == node.start_byte()
            && site.range.end_byte == node.end_byte()
            && name == Some(site.unit.identifier())
    })
}

#[allow(clippy::too_many_arguments)]
fn non_final_immutable_fields(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    tree: &Tree,
    source: &str,
    metadata_sites: &[FieldSite],
    scans: &mut RuleReferenceScans<'_>,
    write_sites: &mut JavaWriteSites,
    undecided: &mut Vec<UndecidedSite>,
) -> Vec<Range> {
    let candidates = java_field_sites(tree, source, metadata_sites)
        .into_iter()
        .filter(|field| !field.enum_constant)
        .filter(|field| !field.metadata.field_is_final())
        .filter(|field| is_immutable_type(&field.metadata))
        .collect::<Vec<_>>();
    // Per candidate: whether a write proved it mutable, else every write that
    // could not be decided, each with its own cause.
    let mut mutated = vec![false; candidates.len()];
    let mut unsettled: Vec<Vec<UndecidedSite>> = candidates.iter().map(|_| Vec::new()).collect();
    let units = candidates
        .iter()
        .map(|field| &field.unit)
        .collect::<Vec<_>>();
    let writes = later_writes(&candidates, tree.root_node(), source)
        .into_iter()
        .map(|(candidate, target)| (candidate, node_range(target)))
        .collect::<Vec<_>>();
    write_sites.resolve(
        analyzer,
        scans.cancellation,
        file,
        source,
        writes.iter().map(|(_, range)| *range),
    );
    for (candidate, range) in writes {
        write_sites.settle(
            analyzer,
            file,
            range,
            units[candidate],
            range,
            SAME_FILE_WRITE,
            &mut mutated[candidate],
            &mut unsettled[candidate],
        );
    }
    // A private field is visible only inside its top-level class, which is
    // this file. Any other field may be written from another file.
    let exposed = candidates
        .iter()
        .enumerate()
        .filter(|(index, field)| {
            !mutated[*index]
                && unsettled[*index].is_empty()
                && field.metadata.callable_declared_visibility()
                    != Some(DeclaredVisibility::Private)
        })
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    settle_writes_in_other_files(
        analyzer,
        file,
        source,
        &candidates,
        &exposed,
        scans,
        write_sites,
        &mut mutated,
        &mut unsettled,
    );
    let mut ranges = Vec::new();
    for ((field, mutated), unsettled) in candidates.iter().zip(mutated).zip(unsettled) {
        if mutated {
            continue;
        }
        if unsettled.is_empty() {
            ranges.push(node_range(field.name));
        } else {
            undecided.extend(unsettled);
        }
    }
    ranges
}

/// The write sites the Java field rules read, kept for one query so that a
/// file is read, parsed and charged once, and each written name resolved
/// once, however many declaring files ask about it.
#[derive(Default)]
pub(super) struct JavaWriteSites {
    files: HashMap<ProjectFile, FileWriteSites>,
    resolutions: HashMap<(ProjectFile, usize, usize), WriteResolution>,
}

enum FileWriteSites {
    /// Every assignment or update target of a Java file, with its spelling.
    Java(Vec<(String, Range)>),
    /// A file read but not parsed as Java (another JVM language, or a Java
    /// file with syntax errors), kept to tell which candidates it spells.
    NotJava(String),
    Unreadable,
}

struct WriteResolution {
    resolved: bool,
    definitions: Vec<CodeUnit>,
    stop: Option<DerivationExecutionCause>,
}

impl JavaWriteSites {
    fn is_resolved(&self, file: &ProjectFile, range: Range) -> bool {
        self.resolutions
            .contains_key(&(file.clone(), range.start_byte, range.end_byte))
    }

    /// Resolve the written names at `ranges` of `file` not resolved before,
    /// in one definition batch.
    fn resolve(
        &mut self,
        analyzer: &dyn IAnalyzer,
        cancellation: Option<&CancellationToken>,
        file: &ProjectFile,
        source: &str,
        ranges: impl IntoIterator<Item = Range>,
    ) {
        let pending = ranges
            .into_iter()
            .filter(|range| !self.is_resolved(file, *range))
            .collect::<BTreeSet<_>>();
        if pending.is_empty() {
            return;
        }
        let outcomes = resolve_definition_batch_with_source_within(
            analyzer,
            pending
                .iter()
                .map(|range| DefinitionLookupRequest {
                    file: file.clone(),
                    line: None,
                    column: None,
                    start_byte: Some(range.start_byte),
                    end_byte: Some(range.end_byte),
                })
                .collect(),
            file.clone(),
            Arc::from(source),
            cancellation.unwrap_or(&CancellationToken::default()),
        );
        assert_eq!(
            outcomes.len(),
            pending.len(),
            "one definition outcome per written name"
        );
        for (range, outcome) in pending.into_iter().zip(outcomes) {
            self.resolutions.insert(
                (file.clone(), range.start_byte, range.end_byte),
                WriteResolution {
                    resolved: outcome.status == DefinitionLookupStatus::Resolved,
                    stop: lookup_stop(&outcome),
                    definitions: outcome.definitions,
                },
            );
        }
    }

    /// Settle one resolved write of `file` at `range` against `unit`. A write
    /// resolved to the candidate alone proves it mutable; one resolved to other
    /// declarations only (a shadowing local or parameter, another object's
    /// field) is not the candidate's; anything else leaves the candidate
    /// undecided at `report`.
    #[allow(clippy::too_many_arguments)]
    fn settle(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        range: Range,
        unit: &CodeUnit,
        report: Range,
        reasons: WriteReasons,
        mutated: &mut bool,
        unsettled: &mut Vec<UndecidedSite>,
    ) {
        let resolution = self
            .resolutions
            .get(&(file.clone(), range.start_byte, range.end_byte))
            .expect("a write is resolved before it is settled");
        if resolution.resolved && resolution.definitions.as_slice() == std::slice::from_ref(unit) {
            *mutated = true;
            return;
        }
        if resolution.resolved && !resolution.definitions.contains(unit) {
            return;
        }
        let reason = if resolution.resolved {
            reasons.ambiguous
        } else {
            reasons.unresolved
        };
        unsettled.push(match resolution.stop {
            Some(cause) => {
                analyzer.mark_execution_dependent();
                UndecidedSite::stopped(report, reason, cause)
            }
            None => UndecidedSite::at(report, reason),
        });
    }

    /// Read, parse and charge the `files` not read before in this query. A
    /// refused or cancelled charge returns its stop and records nothing.
    fn read(
        &mut self,
        analyzer: &dyn IAnalyzer,
        files: &BTreeSet<ProjectFile>,
        scans: &mut RuleReferenceScans<'_>,
    ) -> Result<(), (&'static str, DerivationExecutionCause)> {
        let unread = files
            .iter()
            .filter(|file| !self.files.contains_key(*file))
            .collect::<Vec<_>>();
        if unread.is_empty() {
            return Ok(());
        }
        let Some((max_files, max_source_bytes)) = scans.remaining() else {
            return Err((
                "the query budget was spent before reading files that may write the field",
                DerivationExecutionCause::Budget,
            ));
        };
        let mut read = Vec::new();
        let mut source_bytes = 0usize;
        let mut examined = 0usize;
        for file in unread.into_iter().take(max_files.saturating_add(1)) {
            if scans
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                return Err((
                    "reading the files that may write the field was cancelled",
                    DerivationExecutionCause::Cancelled,
                ));
            }
            let text = analyzer.indexed_source(file);
            source_bytes = source_bytes.saturating_add(text.as_ref().map_or(0, String::len));
            if read.len() >= max_files || source_bytes > max_source_bytes {
                // Past an allowance: the charge refuses this batch, so record
                // the file without parsing it.
                read.push((file.clone(), FileWriteSites::Unreadable));
                break;
            }
            let sites = match text {
                None => FileWriteSites::Unreadable,
                Some(text) => match (language_for_file(file) == Language::Java)
                    .then(|| parse_tree_for_language(file, Language::Java, &text))
                    .flatten()
                {
                    // A tree the parser recovered may hide an assignment, so
                    // such a file only narrows by spelling, like another
                    // language's file.
                    Some(tree) if !tree.root_node().has_error() => FileWriteSites::Java(
                        write_targets(tree.root_node())
                            .filter_map(|(_, target)| {
                                Some((node_text(&text, target)?.to_owned(), node_range(target)))
                            })
                            .collect(),
                    ),
                    _ => FileWriteSites::NotJava(text),
                },
            };
            if let FileWriteSites::Java(sites) = &sites {
                examined = examined.saturating_add(sites.len());
            }
            read.push((file.clone(), sites));
        }
        match scans.charge(read.len(), source_bytes, examined) {
            ReferenceScanCharge::Charged => {
                self.files.extend(read);
                Ok(())
            }
            ReferenceScanCharge::Exhausted => Err((
                "reading the files that may write the field exceeded the query budget",
                DerivationExecutionCause::Budget,
            )),
            ReferenceScanCharge::Cancelled => Err((
                "reading the files that may write the field was cancelled",
                DerivationExecutionCause::Cancelled,
            )),
        }
    }
}

/// Reasons for a write that names a candidate but is not settled by a unique
/// resolution: one resolved among several declarations, one unresolved.
#[derive(Clone, Copy)]
struct WriteReasons {
    ambiguous: &'static str,
    unresolved: &'static str,
}

const SAME_FILE_WRITE: WriteReasons = WriteReasons {
    ambiguous: "a later write names this field among several declarations",
    unresolved: "a later write to a field of this name did not resolve",
};

const OTHER_FILE_WRITE: WriteReasons = WriteReasons {
    ambiguous: "a write in another file names this field among several declarations",
    unresolved: "a write in another file to a field of this name did not resolve",
};

/// Settle the writes to the `exposed` candidates from every other file that
/// may name them: the union of their usage candidate files. Each file's write
/// sites come from `write_sites`, so a file is read once per query; only the
/// sites that spell a candidate are resolved, and reads need no lookup. A
/// stop leaves every exposed candidate undecided with its cause. Sites in
/// other files are reported at the field's own name.
#[allow(clippy::too_many_arguments)]
fn settle_writes_in_other_files(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    candidates: &[JavaFieldSite<'_>],
    exposed: &[usize],
    scans: &mut RuleReferenceScans<'_>,
    write_sites: &mut JavaWriteSites,
    mutated: &mut [bool],
    unsettled: &mut [Vec<UndecidedSite>],
) {
    use crate::analyzer::DescendantIndexScope;
    use crate::analyzer::usages::candidates::find_java_field_candidates_in_language_within;
    if exposed.is_empty() {
        return;
    }
    let field_range = |index: usize| node_range(candidates[index].name);
    let stop_all = |unsettled: &mut [Vec<UndecidedSite>], (reason, cause)| {
        analyzer.mark_execution_dependent();
        for &index in exposed {
            unsettled[index].push(UndecidedSite::stopped(field_range(index), reason, cause));
        }
    };
    let uncancelled = CancellationToken::default();
    let cancellation = scans.cancellation.unwrap_or(&uncancelled);
    let scope = DescendantIndexScope::whole_workspace(cancellation);
    // Default usage discovery for every field at once, except that the files
    // of other JVM languages, which it would scan for each field's spelling,
    // are read once here for every field.
    let mut files = find_java_field_candidates_in_language_within(
        exposed.iter().map(|&index| &candidates[index].unit),
        analyzer,
        &scope,
    )
    .into_iter()
    .collect::<BTreeSet<_>>();
    let names = exposed
        .iter()
        .filter_map(|&index| node_text(source, candidates[index].name).map(|name| (index, name)))
        .collect::<Vec<_>>();
    let qualified = exposed
        .iter()
        .map(|&index| (index, candidates[index].unit.fq_name()))
        .collect::<HashMap<_, _>>();
    // Every file of the other JVM languages is read, once per query and
    // charged like a Java file. Scala and Kotlin can both write a public Java
    // field, Kotlin even without an import from the same package, so import
    // discovery cannot rule a file out. Deciding whether a file spells a
    // candidate needs its source, and no index answers that, so charging the
    // read is what keeps the work and the retained source inside the query
    // budget. A spent budget leaves the candidates undecided rather than
    // reported.
    for language in [Language::Scala, Language::Kotlin] {
        files.extend(analyzer.analyzed_files_for_language(language));
    }
    files.remove(file);
    if cancellation.is_cancelled() {
        return stop_all(
            unsettled,
            (
                "the search for files that may write the field was cancelled",
                DerivationExecutionCause::Cancelled,
            ),
        );
    }
    if let Err(stop) = write_sites.read(analyzer, &files, scans) {
        return stop_all(unsettled, stop);
    }
    for other in &files {
        if cancellation.is_cancelled() {
            return stop_all(
                unsettled,
                (
                    "resolving writes in files that may write the field was cancelled",
                    DerivationExecutionCause::Cancelled,
                ),
            );
        }
        let writes = match &write_sites.files[other] {
            FileWriteSites::Java(sites) => sites
                .iter()
                .flat_map(|(written, range)| {
                    names
                        .iter()
                        .filter(move |(_, name)| written == name)
                        .map(move |&(index, _)| (index, *range))
                })
                .collect::<Vec<_>>(),
            sites => {
                // An unreadable file names every candidate as far as is known;
                // a file in another language only the ones it spells, by
                // identifier or qualified name. The spelling narrows which
                // candidates stay open, nothing more.
                let text = match sites {
                    FileWriteSites::NotJava(text) => Some(text.as_str()),
                    _ => None,
                };
                for &(index, name) in &names {
                    if text.is_none_or(|text| {
                        text.contains(name) || text.contains(qualified[&index].as_str())
                    }) {
                        analyzer.mark_execution_dependent();
                        unsettled[index].push(UndecidedSite::stopped(
                            field_range(index),
                            "a file that may write the field could not be read as Java",
                            DerivationExecutionCause::Provider,
                        ));
                    }
                }
                continue;
            }
        };
        // Fetch the source again only for writes no earlier declaring file
        // has resolved; the memo already holds the others' resolutions.
        if writes
            .iter()
            .any(|(_, range)| !write_sites.is_resolved(other, *range))
        {
            let Some(text) = analyzer.indexed_source(other) else {
                return stop_all(
                    unsettled,
                    (
                        "a file that may write the field could not be read again",
                        DerivationExecutionCause::Provider,
                    ),
                );
            };
            write_sites.resolve(
                analyzer,
                Some(cancellation),
                other,
                &text,
                writes.iter().map(|(_, range)| *range),
            );
        }
        for (index, range) in writes {
            write_sites.settle(
                analyzer,
                other,
                range,
                &candidates[index].unit,
                field_range(index),
                OTHER_FILE_WRITE,
                &mut mutated[index],
                &mut unsettled[index],
            );
        }
    }
}

/// The operational stop behind an unresolved definition lookup, or `None`
/// when the lookup answered and the gap is in what it models.
fn lookup_stop(outcome: &DefinitionLookupOutcome) -> Option<DerivationExecutionCause> {
    match outcome.status {
        DefinitionLookupStatus::Cancelled => Some(DerivationExecutionCause::Cancelled),
        DefinitionLookupStatus::ExceededBudget(_) => Some(DerivationExecutionCause::Budget),
        DefinitionLookupStatus::Unavailable => Some(DerivationExecutionCause::Provider),
        DefinitionLookupStatus::Incomplete => outcome
            .incomplete_evidence
            .as_ref()
            .map_or(Some(DerivationExecutionCause::Provider), |evidence| {
                evidence.execution_cause()
            }),
        DefinitionLookupStatus::Resolved
        | DefinitionLookupStatus::NotAReference
        | DefinitionLookupStatus::NoDefinition
        | DefinitionLookupStatus::UnresolvableImportBoundary
        | DefinitionLookupStatus::Ambiguous
        | DefinitionLookupStatus::UnsupportedLanguage
        | DefinitionLookupStatus::InvalidLocation
        | DefinitionLookupStatus::NotFound => None,
    }
}

fn non_private_fields(tree: &Tree, source: &str, metadata_sites: &[FieldSite]) -> Vec<Range> {
    java_field_sites(tree, source, metadata_sites)
        .into_iter()
        .filter(|field| !field.enum_constant)
        .filter(|field| {
            field.metadata.callable_declared_visibility() != Some(DeclaredVisibility::Private)
        })
        .filter(|field| !(field.metadata.field_is_static() && field.metadata.field_is_final()))
        .filter(|field| !has_external_access(field, tree.root_node(), source))
        .map(|field| node_range(field.name))
        .collect()
}

fn misnamed_constants(tree: &Tree, source: &str, metadata_sites: &[FieldSite]) -> Vec<Range> {
    java_field_sites(tree, source, metadata_sites)
        .into_iter()
        .filter(|field| field.metadata.field_is_static() && field.metadata.field_is_final())
        .filter(|field| is_immutable_type(&field.metadata))
        .filter(|field| node_text(source, field.name) != Some("serialVersionUID"))
        .filter(|field| {
            node_text(source, field.name)
                .is_some_and(|name| name.chars().any(|character| character.is_ascii_lowercase()))
        })
        .map(|field| node_range(field.name))
        .collect()
}

fn misnamed_variables(tree: &Tree, source: &str, metadata_sites: &[FieldSite]) -> Vec<Range> {
    let mut ranges = Vec::new();
    for field in java_field_sites(tree, source, metadata_sites) {
        if field.metadata.field_is_static() && field.metadata.field_is_final() {
            continue;
        }
        if starts_uppercase(source, field.name) {
            ranges.push(node_range(field.name));
        }
    }
    for node in descendants(tree.root_node()) {
        let name = match node.kind() {
            "formal_parameter"
            | "spread_parameter"
            | "catch_formal_parameter"
            | "resource"
            | "type_pattern" => node.child_by_field_name("name"),
            "variable_declarator"
                if node
                    .parent()
                    .is_some_and(|parent| parent.kind() == "local_variable_declaration") =>
            {
                node.child_by_field_name("name")
            }
            _ => None,
        };
        if let Some(name) = name
            && starts_uppercase(source, name)
        {
            ranges.push(node_range(name));
        }
    }
    ranges
}

fn named_declarations(tree: &Tree, source: &str, wanted: &str) -> Vec<Range> {
    let mut ranges = Vec::new();
    for node in descendants(tree.root_node()) {
        if let Some(name) = declaration_name(node).or_else(|| recovered_method_name(node))
            && node_text(source, name) == Some(wanted)
        {
            ranges.push(node_range(name));
        }
    }
    for package in descendants(tree.root_node())
        .into_iter()
        .filter(|node| node.kind() == "package_declaration")
    {
        for node in descendants(package)
            .into_iter()
            .filter(|node| matches!(node.kind(), "identifier" | "type_identifier"))
        {
            if node_text(source, node) == Some(wanted) {
                ranges.push(node_range(node));
            }
        }
    }
    ranges
}

fn constructor_typos(
    tree: &Tree,
    source: &str,
    undecided: &mut Vec<UndecidedSite>,
) -> Vec<LanguageRuleMatch> {
    let mut matches = Vec::new();
    for method in descendants(tree.root_node())
        .into_iter()
        .filter(|node| node.kind() == "method_declaration")
    {
        let Some(owner) = enclosing_type(method) else {
            continue;
        };
        let Some(name) = method.child_by_field_name("name") else {
            undecided.push(UndecidedSite::at(
                node_range(method),
                "declaration name is missing or malformed",
            ));
            continue;
        };
        if declaration_name_range(method).is_none() {
            undecided.push(UndecidedSite::at(
                node_range(method),
                "declaration name is missing or malformed",
            ));
            continue;
        }
        let Some(owner_name) = owner.child_by_field_name("name") else {
            continue;
        };
        if node_text(source, name) == node_text(source, owner_name) {
            record_named_match(method, &mut matches, undecided);
        }
    }
    matches
}

fn declaration_name(node: Node<'_>) -> Option<Node<'_>> {
    let parent = node.parent()?;
    let is_declaration_head = matches!(
        parent.kind(),
        "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration"
            | "method_declaration"
            | "constructor_declaration"
            | "compact_constructor_declaration"
            | "annotation_type_element_declaration"
            | "enum_constant"
            | "type_parameter"
            | "formal_parameter"
            | "spread_parameter"
            | "catch_formal_parameter"
            | "resource"
            | "variable_declarator"
    );
    is_declaration_head
        .then(|| parent.child_by_field_name("name"))
        .flatten()
        .filter(|name| name.id() == node.id())
}

/// tree-sitter-java recovers a pre-Java-9 underscore method as an `ERROR`
/// containing its return type and `underscore_pattern`, followed by the body
/// block as the next class-body child. Preserve that grammar-backed relation
/// so the declaration rule can still select the method name.
fn recovered_method_name(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() != "underscore_pattern" {
        return None;
    }
    let error = node.parent()?;
    if error.kind() != "ERROR" {
        return None;
    }
    let class_body = error.parent()?;
    if class_body.kind() != "class_body" {
        return None;
    }
    let children = named_children(class_body);
    let error_index = children.iter().position(|child| child.id() == error.id())?;
    let next = children.get(error_index.saturating_add(1))?;
    (next.kind() == "block").then_some(node)
}

fn is_immutable_type(metadata: &SignatureMetadata) -> bool {
    let Some(type_text) = metadata.return_type_text() else {
        return false;
    };
    matches!(
        type_text.trim(),
        "boolean"
            | "byte"
            | "char"
            | "double"
            | "float"
            | "int"
            | "long"
            | "short"
            | "void"
            | "Boolean"
            | "Byte"
            | "Character"
            | "Double"
            | "Float"
            | "Integer"
            | "Long"
            | "Short"
            | "Void"
            | "String"
            | "java.lang.Boolean"
            | "java.lang.Byte"
            | "java.lang.Character"
            | "java.lang.Double"
            | "java.lang.Float"
            | "java.lang.Integer"
            | "java.lang.Long"
            | "java.lang.Short"
            | "java.lang.Void"
            | "java.lang.String"
    )
}

/// The writes outside initialization that name a candidate field: each is
/// the candidate's index and the written name token. A name match only selects
/// a write to resolve; it never decides that the write is the field's.
/// Assignments, compound assignments and `++`/`--` all write their target.
fn later_writes<'tree>(
    candidates: &[JavaFieldSite<'_>],
    root: Node<'tree>,
    source: &str,
) -> Vec<(usize, Node<'tree>)> {
    let mut writes = Vec::new();
    if candidates.is_empty() {
        return writes;
    }
    for (node, target_name) in write_targets(root) {
        let written = node_text(source, target_name);
        for (index, field) in candidates.iter().enumerate() {
            if written == node_text(source, field.name)
                && !is_initialization_context(node, field.owner)
            {
                writes.push((index, target_name));
            }
        }
    }
    writes
}

/// Every assignment or update in `root` with the name node it writes.
fn write_targets<'tree>(root: Node<'tree>) -> impl Iterator<Item = (Node<'tree>, Node<'tree>)> {
    descendants(root).into_iter().filter_map(|node| {
        let target = match node.kind() {
            "assignment_expression" => node.child_by_field_name("left"),
            "update_expression" => sole_operand(node),
            _ => None,
        }?;
        Some((node, assignment_target_name(target)?))
    })
}

fn is_initialization_context(node: Node<'_>, owner: Node<'_>) -> bool {
    let mut current = node.parent();
    while let Some(ancestor) = current {
        if enclosing_type(ancestor).is_some_and(|candidate| candidate.id() != owner.id()) {
            return false;
        }
        match ancestor.kind() {
            "constructor_declaration"
            | "compact_constructor_declaration"
            | "static_initializer" => {
                return true;
            }
            "lambda_expression" | "method_declaration" => return false,
            "block"
                if ancestor
                    .parent()
                    .is_some_and(|parent| parent.kind() == "class_body") =>
            {
                return true;
            }
            _ => {}
        }
        current = ancestor.parent();
    }
    false
}

fn has_external_access(field: &JavaFieldSite<'_>, root: Node<'_>, source: &str) -> bool {
    let Some(field_name) = node_text(source, field.name) else {
        return true;
    };
    for node in descendants(root) {
        if node.kind() != "identifier"
            || node.id() == field.name.id()
            || node_text(source, node) != Some(field_name)
        {
            continue;
        }
        if declaration_name(node).is_some() {
            continue;
        }
        if enclosing_type(node).is_some_and(|owner| owner.id() != field.owner.id()) {
            return true;
        }
    }
    false
}

fn assignment_target_name(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "identifier" => Some(node),
        "field_access" => node.child_by_field_name("field"),
        "parenthesized_expression" => sole_operand(node).and_then(assignment_target_name),
        _ => None,
    }
}

/// The one expression of an `update_expression` or `parenthesized_expression`.
/// The grammar gives both a single unlabeled child; any other named child is
/// a comment.
fn sole_operand(node: Node<'_>) -> Option<Node<'_>> {
    named_children(node)
        .into_iter()
        .find(|child| !child.is_extra())
}

fn starts_uppercase(source: &str, node: Node<'_>) -> bool {
    node_text(source, node).is_some_and(|name| {
        name.chars()
            .next()
            .is_some_and(|character| character.is_ascii_uppercase())
    })
}

fn enclosing_type(node: Node<'_>) -> Option<Node<'_>> {
    let mut current = Some(node);
    while let Some(candidate) = current {
        if matches!(
            candidate.kind(),
            "class_declaration"
                | "interface_declaration"
                | "enum_declaration"
                | "record_declaration"
                | "annotation_type_declaration"
        ) {
            return Some(candidate);
        }
        current = candidate.parent();
    }
    None
}

fn raw_constructor_invocations(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    undecided: &mut Vec<UndecidedSite>,
) -> Vec<Range> {
    let mut ranges = Vec::new();
    for node in descendants(tree.root_node()) {
        if node.kind() != "object_creation_expression" {
            continue;
        }
        let Some(named) = node.child_by_field_name("type").and_then(raw_named_type) else {
            continue;
        };
        record_decision(
            is_generic_declaration(analyzer, file, source, tree, named),
            node_range(node),
            &mut ranges,
            undecided,
        );
    }
    ranges
}

fn raw_return_types(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    undecided: &mut Vec<UndecidedSite>,
) -> Vec<LanguageRuleMatch> {
    let mut ranges = Vec::new();
    for method in descendants(tree.root_node()) {
        if method.kind() != "method_declaration" {
            continue;
        }
        let Some(named) = method.child_by_field_name("type").and_then(raw_named_type) else {
            continue;
        };
        let select = node_range(method);
        match is_generic_declaration(analyzer, file, source, tree, named) {
            Decision::Holds if !named.is_missing() && !named.is_error() && !named.has_error() => {
                ranges.push(LanguageRuleMatch::anchored(select, node_range(named)))
            }
            Decision::Holds => undecided.push(UndecidedSite::at(
                select,
                "return type is missing or malformed",
            )),
            Decision::Undecided(reason) => undecided.push(UndecidedSite::at(select, reason)),
            Decision::Fails => {}
        }
    }
    ranges
}

fn raw_variables(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    undecided: &mut Vec<UndecidedSite>,
) -> Vec<Range> {
    let mut ranges = Vec::new();
    for node in descendants(tree.root_node()) {
        match node.kind() {
            "formal_parameter" | "spread_parameter" => {
                let Some(named) = node.child_by_field_name("type").and_then(raw_named_type) else {
                    continue;
                };
                record_decision(
                    is_generic_declaration(analyzer, file, source, tree, named),
                    node_range(node),
                    &mut ranges,
                    undecided,
                );
            }
            "field_declaration" | "local_variable_declaration" => {
                let Some(named) = node.child_by_field_name("type").and_then(raw_named_type) else {
                    continue;
                };
                // Java's normalized structural surface currently emits a
                // variable declarator as an assignment only when it has an
                // initializer.  Keep the language relation exact to that
                // surface; uninitialized fields/locals remain unrepresented
                // until a declaration fact is added to the shared vocabulary.
                let declarators = direct_variable_declarators(node)
                    .into_iter()
                    .filter(|declarator| declarator.child_by_field_name("value").is_some())
                    .collect::<Vec<_>>();
                if declarators.is_empty() {
                    continue;
                }
                let decision = is_generic_declaration(analyzer, file, source, tree, named);
                for declarator in declarators {
                    record_decision(decision, node_range(declarator), &mut ranges, undecided);
                }
            }
            _ => {}
        }
    }
    ranges
}

fn type_bounds_extending_final(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    undecided: &mut Vec<UndecidedSite>,
) -> Vec<Range> {
    let mut ranges = Vec::new();
    for node in descendants(tree.root_node()) {
        if node.kind() == "type_parameter" {
            for bound in type_parameter_bounds(node) {
                record_decision(
                    bound_is_final(analyzer, file, source, tree, bound),
                    node_range(node),
                    &mut ranges,
                    undecided,
                );
            }
        } else if node.kind() == "wildcard" || node.kind() == "wildcard_type" {
            if !has_extends_operator(node) {
                continue;
            }
            let Some(bound) = node
                .child_by_field_name("bound")
                .or_else(|| named_children(node).into_iter().next())
            else {
                continue;
            };
            record_decision(
                bound_is_final(analyzer, file, source, tree, bound),
                node_range(node),
                &mut ranges,
                undecided,
            );
        }
    }
    ranges
}

fn type_variables_hiding_types(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    undecided: &mut Vec<UndecidedSite>,
) -> Vec<Range> {
    let mut ranges = Vec::new();
    for parameter in descendants(tree.root_node()) {
        if parameter.kind() != "type_parameter" {
            continue;
        }
        let Some(name_node) = parameter_name_node(parameter) else {
            continue;
        };
        let decision = match resolve_type_declaration(analyzer, file, source, tree, name_node) {
            // An import that names the type proves it is visible even when
            // its declaration is not indexed.
            TypeResolution::Known(_) | TypeResolution::NotIndexed(_) => Decision::Holds,
            TypeResolution::Absent => Decision::Fails,
            TypeResolution::Unknown(reason) => Decision::Undecided(reason),
        };
        record_decision(decision, node_range(parameter), &mut ranges, undecided);
    }
    ranges
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TypeResolution {
    Known(TypeDeclaration),
    /// An import or a qualified name names the type, but nothing indexed
    /// declares it.
    NotIndexed(&'static str),
    /// Every scope that can declare the name was searched and none does.
    Absent,
    Unknown(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TypeDeclaration {
    arity: Option<usize>,
    finality: Option<bool>,
}

fn is_generic_declaration(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    type_node: Node<'_>,
) -> Decision {
    if names_type_variable_in_scope(type_node, source) {
        return Decision::Fails;
    }
    match resolve_type_declaration(analyzer, file, source, tree, type_node) {
        TypeResolution::Known(TypeDeclaration {
            arity: Some(arity), ..
        }) => Decision::from_bool(arity > 0),
        TypeResolution::Known(TypeDeclaration { arity: None, .. }) => {
            Decision::Undecided("the type parameters of the declared type are not recorded")
        }
        TypeResolution::Absent => Decision::Undecided("no declaration of the type is visible"),
        TypeResolution::NotIndexed(reason) | TypeResolution::Unknown(reason) => {
            Decision::Undecided(reason)
        }
    }
}

fn bound_is_final(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    bound: Node<'_>,
) -> Decision {
    let Some(bound) = nominal_type_node(bound) else {
        return Decision::Fails;
    };
    if names_type_variable_in_scope(bound, source) {
        return Decision::Fails;
    }
    match resolve_type_declaration(analyzer, file, source, tree, bound) {
        TypeResolution::Known(TypeDeclaration {
            finality: Some(finality),
            ..
        }) => Decision::from_bool(finality),
        TypeResolution::Known(TypeDeclaration { finality: None, .. }) => {
            Decision::Undecided("the finality of the bound type is not recorded")
        }
        TypeResolution::Absent => {
            Decision::Undecided("no declaration of the bound type is visible")
        }
        TypeResolution::NotIndexed(reason) | TypeResolution::Unknown(reason) => {
            Decision::Undecided(reason)
        }
    }
}

/// Whether a simple type name refers to a type parameter declared by an
/// enclosing type or callable. Such a name is a type variable, never a raw or
/// final class type, so it needs no declaration lookup.
fn names_type_variable_in_scope(type_node: Node<'_>, source: &str) -> bool {
    if !matches!(type_node.kind(), "type_identifier" | "identifier") {
        return false;
    }
    let Some(name) = node_text(source, type_node) else {
        return false;
    };
    let mut current = type_node.parent();
    while let Some(ancestor) = current {
        let declares_name = named_children(ancestor)
            .into_iter()
            .filter(|child| child.kind() == "type_parameters")
            .flat_map(named_children)
            .filter(|parameter| parameter.kind() == "type_parameter")
            .filter_map(parameter_name_node)
            .any(|parameter| node_text(source, parameter) == Some(name));
        if declares_name {
            return true;
        }
        current = ancestor.parent();
    }
    false
}

/// Resolve a written Java type name to its declaration by the JLS scope
/// order: declarations in this file, single-type imports, the package, then
/// on-demand imports together with `java.lang`.
fn resolve_type_declaration(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    type_node: Node<'_>,
) -> TypeResolution {
    let Some(type_node) = nominal_type_node(type_node) else {
        return TypeResolution::Unknown("the type has no nominal name");
    };
    let Some(components) =
        type_name_components(type_node, source).filter(|parts| !parts.is_empty())
    else {
        return TypeResolution::Unknown("the type name has no identifier components");
    };

    let source_candidates = analyzer
        .get_declarations(file)
        .into_iter()
        .filter(|unit| unit.is_class())
        .filter(|unit| unit_name_matches(unit, &components))
        .collect::<Vec<_>>();
    match source_candidates.as_slice() {
        [] => {}
        [unit] => {
            return TypeResolution::Known(source_declaration_fact(
                analyzer, file, tree, source, unit,
            ));
        }
        _ => {
            return TypeResolution::Unknown(
                "more than one declaration in the file matches the type",
            );
        }
    }

    if components.len() > 1 {
        return match lookup_qualified_type(analyzer, file, tree, source, &components.join(".")) {
            TypeResolution::Absent => {
                TypeResolution::NotIndexed("the qualified type is not indexed")
            }
            resolved => resolved,
        };
    }
    let name = &components[0];
    let imports = java_imports(tree, source);
    let single_type = imports
        .iter()
        .filter(|import| !import.on_demand && import.components.last() == Some(name))
        .map(|import| import.components.join("."))
        .collect::<Vec<_>>();
    if !single_type.is_empty() {
        return match lookup_type_group(analyzer, file, tree, source, &single_type) {
            TypeResolution::Absent => {
                TypeResolution::NotIndexed("the imported type is not indexed")
            }
            resolved => resolved,
        };
    }
    let package = package_name(tree, source);
    let same_package = if package.is_empty() {
        name.clone()
    } else {
        format!("{package}.{name}")
    };
    match lookup_qualified_type(analyzer, file, tree, source, &same_package) {
        TypeResolution::Absent => {}
        resolved => return resolved,
    }
    let mut implicit = imports
        .iter()
        .filter(|import| import.on_demand && !import.is_static)
        .map(|import| format!("{}.{name}", import.components.join(".")))
        .collect::<Vec<_>>();
    implicit.push(format!("java.lang.{name}"));
    match lookup_type_group(analyzer, file, tree, source, &implicit) {
        TypeResolution::Absent if imports.iter().any(|import| import.on_demand) => {
            TypeResolution::Unknown("an on-demand import may declare the type")
        }
        TypeResolution::Absent if !java_lang_indexed(analyzer, file, tree, source) => {
            TypeResolution::Unknown("java.lang is not indexed, so it may declare the type")
        }
        resolved => resolved,
    }
}

/// Resolve names that share one scope level: more than one hit is an
/// ambiguity, not a choice.
fn lookup_type_group(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    tree: &Tree,
    source: &str,
    qualified_names: &[String],
) -> TypeResolution {
    let mut found = Vec::new();
    for qualified in qualified_names {
        match lookup_qualified_type(analyzer, file, tree, source, qualified) {
            TypeResolution::Known(fact) => found.push(fact),
            TypeResolution::Absent => {}
            unresolved @ (TypeResolution::NotIndexed(_) | TypeResolution::Unknown(_)) => {
                return unresolved;
            }
        }
    }
    match found.as_slice() {
        [] => TypeResolution::Absent,
        [fact] => TypeResolution::Known(*fact),
        _ => TypeResolution::Unknown("more than one visible declaration matches the type"),
    }
}

fn lookup_qualified_type(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    tree: &Tree,
    source: &str,
    qualified: &str,
) -> TypeResolution {
    let definitions = analyzer
        .definitions(qualified)
        .filter(|unit| unit.is_class())
        .collect::<Vec<_>>();
    match definitions.as_slice() {
        [] => {}
        [unit] => {
            return TypeResolution::Known(source_declaration_fact(
                analyzer, file, tree, source, unit,
            ));
        }
        _ => return TypeResolution::Unknown("more than one indexed declaration matches the type"),
    }
    let Some(models) = analyzer.active_semantic_models() else {
        return TypeResolution::Absent;
    };
    let mut matched = models.types_named(qualified);
    matched.records.retain(|record| {
        brokk_bifrost_core::analyzer::model::semantic_pack_realm(&record.shard.manifest.language)
            == "jvm"
    });
    if matches!(
        matched.disposition,
        crate::analyzer::semantic_model::SemanticModelMatchDisposition::Open(_)
    ) {
        return TypeResolution::Unknown("the semantic-model type lookup is open");
    }
    // A JDK pack's `java.*` declaration is proven knowledge no dependency can
    // replace, so only a gap that may change the platform withholds it. Any
    // other answer, a miss included, depends on the unknown dependency set.
    let jdk_proven = matches!(
        matched.records.as_slice(),
        [record] if record.shard.matched_evidence.ecosystem == "jdk"
            && qualified.starts_with("java.")
    );
    if let Some(snapshot) = analyzer.active_semantic_model_snapshot() {
        let Ok(gaps) = snapshot.jvm_dependency_gaps() else {
            return TypeResolution::Unknown("the JVM dependency selection is open");
        };
        if gaps
            .iter()
            .any(|gap| gap.may_change_jdk_types() || (gap.hides_dependencies() && !jdk_proven))
        {
            return TypeResolution::Unknown("the JVM dependency selection is incomplete");
        }
    }
    match matched.records.as_slice() {
        [] => TypeResolution::Absent,
        [matched] => TypeResolution::Known(model_type_declaration(matched)),
        _ => TypeResolution::Unknown("more than one semantic-model type matches the type"),
    }
}

// Interpret the legacy bit only under the selected producer's typed authority.
// Schema 43 splits JVM sealed (PermittedSubclasses) from class finality.
// Only older records may interpret a clear legacy bit as producer-read non-final.
fn model_type_declaration(
    matched: &crate::analyzer::semantic_model::ActivatedSemanticModelRecord<
        crate::analyzer::semantic_model::TypeFact,
    >,
) -> TypeDeclaration {
    use crate::analyzer::semantic_model::{ArtifactExtractionKind, Locator, TypeKind};

    let fact = &matched.record;
    let finality = if fact.is_final.is_some() {
        fact.is_final
    } else if matched.shard.manifest.schema_version
        >= crate::analyzer::semantic_model::CLASS_FINALITY_MIN_SCHEMA_VERSION
        || fact.is_sealed
    {
        None
    } else {
        match (
            matched.shard.extraction().map(|extraction| extraction.kind),
            &fact.locator,
            fact.type_kind,
        ) {
            (
                Some(ArtifactExtractionKind::JavaClassJar | ArtifactExtractionKind::JdkJmodSet),
                Locator::Artifact { .. },
                TypeKind::Class
                | TypeKind::Interface
                | TypeKind::Annotation
                | TypeKind::Record
                | TypeKind::Enum,
            ) => Some(false),
            (
                Some(ArtifactExtractionKind::JavaSourceJar | ArtifactExtractionKind::JdkSourceZip),
                Locator::Source { .. },
                TypeKind::Class | TypeKind::Interface,
            ) if matched.shard.manifest.language == "java" => Some(false),
            _ => None,
        }
    };
    TypeDeclaration {
        arity: Some(fact.type_parameters.len()),
        finality,
    }
}

/// Whether a lookup in `java.lang` can answer: without an indexed JDK or a
/// semantic model for it, a name absent elsewhere may still be a `java.lang`
/// type.
fn java_lang_indexed(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    tree: &Tree,
    source: &str,
) -> bool {
    matches!(
        lookup_qualified_type(analyzer, file, tree, source, "java.lang.Object"),
        TypeResolution::Known(_)
    )
}

/// Facts about a class declaration, read from its declaring file's syntax
/// tree, which is `tree` when the class is declared in `file`.
fn source_declaration_fact(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    tree: &Tree,
    source: &str,
    unit: &CodeUnit,
) -> TypeDeclaration {
    let metadata_arity = analyzer
        .signature_metadata(unit)
        .first()
        .filter(|entry| entry.type_parameters_recorded())
        .map(|entry| entry.type_parameters().len());
    let ranges = analyzer.ranges_of(unit);
    if unit.source() == file {
        return declaration_fact_in_tree(tree, source, unit, &ranges, metadata_arity);
    }
    let declaring = unit.source();
    let declaring_source = (language_for_file(declaring) == Language::Java)
        .then(|| analyzer.indexed_source(declaring))
        .flatten();
    let declaring_tree = declaring_source.as_deref().and_then(|declaring_source| {
        parse_tree_for_language(declaring, Language::Java, declaring_source)
    });
    match (declaring_source.as_deref(), declaring_tree.as_ref()) {
        (Some(declaring_source), Some(declaring_tree)) => declaration_fact_in_tree(
            declaring_tree,
            declaring_source,
            unit,
            &ranges,
            metadata_arity,
        ),
        _ => TypeDeclaration {
            arity: metadata_arity,
            finality: None,
        },
    }
}

fn declaration_fact_in_tree(
    tree: &Tree,
    source: &str,
    unit: &CodeUnit,
    ranges: &[Range],
    metadata_arity: Option<usize>,
) -> TypeDeclaration {
    let declaration_nodes = descendants(tree.root_node())
        .into_iter()
        .filter(|node| is_type_declaration_node(*node))
        .collect::<Vec<_>>();
    let declaration_node = declaration_nodes
        .iter()
        .copied()
        .find(|node| ranges.iter().any(|range| *range == node_range(*node)))
        .or_else(|| {
            let named = declaration_nodes
                .iter()
                .copied()
                .filter(|node| {
                    node.child_by_field_name("name")
                        .and_then(|name| java_owned_text(name, source))
                        .is_some_and(|name| name == unit.terminal_name())
                })
                .collect::<Vec<_>>();
            (named.len() == 1).then(|| named[0])
        });
    let arity = metadata_arity.or_else(|| declaration_node.map(declared_type_parameter_count));
    let finality = declaration_node.map(|node| declaration_is_final(node, source));
    TypeDeclaration { arity, finality }
}

fn raw_named_type(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "generic_type" => None,
        "array_type" => node.child_by_field_name("element").and_then(raw_named_type),
        "annotated_type" => last_named_child(node).and_then(raw_named_type),
        "type_identifier" | "identifier" | "scoped_type_identifier" | "scoped_identifier" => {
            Some(node)
        }
        _ => None,
    }
}

fn nominal_type_node(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "generic_type" => node.child_by_field_name("type"),
        "array_type" => node
            .child_by_field_name("element")
            .and_then(nominal_type_node),
        "annotated_type" => last_named_child(node).and_then(nominal_type_node),
        "type_identifier" | "identifier" | "scoped_type_identifier" | "scoped_identifier" => {
            Some(node)
        }
        _ => None,
    }
}

fn type_name_components(node: Node<'_>, source: &str) -> Option<Vec<String>> {
    match node.kind() {
        "identifier" | "type_identifier" => Some(vec![java_owned_text(node, source)?]),
        "scoped_identifier" | "scoped_type_identifier" => {
            let mut parts = Vec::new();
            let mut current = Some(node);
            let mut stack = Vec::new();
            while let Some(next) = current {
                if matches!(next.kind(), "identifier" | "type_identifier") {
                    stack.push(java_owned_text(next, source)?);
                    break;
                }
                let children = named_children(next);
                let name = children
                    .iter()
                    .rev()
                    .find(|child| matches!(child.kind(), "identifier" | "type_identifier"))
                    .copied();
                let scope = children
                    .iter()
                    .find(|child| {
                        matches!(child.kind(), "scoped_identifier" | "scoped_type_identifier")
                    })
                    .copied();
                if let Some(name) = name {
                    stack.push(java_owned_text(name, source)?);
                }
                current = scope;
            }
            stack.reverse();
            parts.extend(stack);
            (!parts.is_empty()).then_some(parts)
        }
        _ => None,
    }
}

fn unit_name_matches(unit: &brokk_bifrost_core::analyzer::CodeUnit, components: &[String]) -> bool {
    let segments = unit.fq_segment_texts();
    segments.ends_with(components)
}

struct JavaImport {
    components: Vec<String>,
    is_static: bool,
    on_demand: bool,
}

fn java_imports(tree: &Tree, source: &str) -> Vec<JavaImport> {
    descendants(tree.root_node())
        .into_iter()
        .filter(|node| node.kind() == "import_declaration")
        .filter_map(|node| {
            let mut cursor = node.walk();
            let tokens = node.children(&mut cursor).collect::<Vec<_>>();
            let path = tokens.iter().copied().find(|child| {
                matches!(
                    child.kind(),
                    "identifier"
                        | "type_identifier"
                        | "scoped_identifier"
                        | "scoped_type_identifier"
                )
            })?;
            Some(JavaImport {
                components: type_name_components(path, source)?,
                is_static: tokens.iter().any(|child| child.kind() == "static"),
                on_demand: tokens.iter().any(|child| child.kind() == "asterisk"),
            })
        })
        .collect()
}

fn package_name(tree: &Tree, source: &str) -> String {
    descendants(tree.root_node())
        .into_iter()
        .find(|node| node.kind() == "package_declaration")
        .and_then(|node| {
            named_children(node)
                .into_iter()
                .find_map(|child| type_name_components(child, source).map(|parts| parts.join(".")))
        })
        .unwrap_or_default()
}

fn type_parameter_bounds(node: Node<'_>) -> Vec<Node<'_>> {
    named_children(node)
        .into_iter()
        .find(|child| child.kind() == "type_bound")
        .map_or_else(Vec::new, named_children)
}

fn has_extends_operator(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .any(|child| child.kind() == "extends")
}

fn parameter_name_node(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("name").or_else(|| {
        named_children(node)
            .into_iter()
            .find(|child| child.kind() == "type_identifier")
    })
}

fn direct_variable_declarators(node: Node<'_>) -> Vec<Node<'_>> {
    descendants(node)
        .into_iter()
        .filter(|candidate| candidate.kind() == "variable_declarator")
        .filter(|candidate| {
            let mut current = candidate.parent();
            while let Some(parent) = current {
                if parent.id() == node.id() {
                    return true;
                }
                if matches!(
                    parent.kind(),
                    "field_declaration" | "local_variable_declaration"
                ) {
                    return false;
                }
                current = parent.parent();
            }
            false
        })
        .collect()
}

fn is_type_declaration_node(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration"
    )
}

fn declared_type_parameter_count(node: Node<'_>) -> usize {
    node.child_by_field_name("type_parameters")
        .map_or(0, |parameters| {
            named_children(parameters)
                .into_iter()
                .filter(|child| child.kind() == "type_parameter")
                .count()
        })
}

fn declaration_is_final(node: Node<'_>, source: &str) -> bool {
    if matches!(node.kind(), "enum_declaration" | "record_declaration") {
        return true;
    }
    let modifiers = node.child_by_field_name("modifiers").or_else(|| {
        named_children(node)
            .into_iter()
            .find(|child| child.kind() == "modifiers")
    });
    modifiers.is_some_and(|modifiers| {
        let mut cursor = modifiers.walk();
        modifiers.children(&mut cursor).any(|modifier| {
            modifier.kind() == "final"
                || java_owned_text(modifier, source).is_some_and(|text| text == "final")
        })
    })
}

fn java_owned_text(node: Node<'_>, source: &str) -> Option<String> {
    node.utf8_text(source.as_bytes()).ok().map(str::to_owned)
}

fn last_named_child(node: Node<'_>) -> Option<Node<'_>> {
    named_children(node).into_iter().last()
}

fn node_text<'a>(source: &'a str, node: Node<'_>) -> Option<&'a str> {
    source.get(node.start_byte()..node.end_byte())
}

fn descendants(root: Node<'_>) -> Vec<Node<'_>> {
    let mut pending = vec![root];
    let mut nodes = Vec::new();
    while let Some(node) = pending.pop() {
        nodes.push(node);
        pending.extend(named_children(node));
    }
    nodes
}

fn named_children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).collect()
}

fn node_range(node: Node<'_>) -> Range {
    Range {
        start_byte: node.start_byte(),
        end_byte: node.end_byte(),
        start_line: node.start_position().row.saturating_add(1),
        end_line: node.end_position().row.saturating_add(1),
    }
}

#[derive(Clone)]
struct DeclarationSite {
    range: Range,
    unit: CodeUnit,
    metadata: Vec<SignatureMetadata>,
}

fn declaration_sites(analyzer: &dyn IAnalyzer, file: &ProjectFile) -> Vec<DeclarationSite> {
    let mut sites = Vec::new();
    for unit in analyzer.get_declarations(file) {
        if !(unit.is_class() || unit.is_function()) {
            continue;
        }
        let metadata = analyzer.signature_metadata(&unit);
        for range in analyzer.ranges_of(&unit) {
            sites.push(DeclarationSite {
                range,
                unit: unit.clone(),
                metadata: metadata.clone(),
            });
        }
    }
    sites
}

fn site_for<'a>(sites: &'a [DeclarationSite], node: Node<'_>) -> Option<&'a DeclarationSite> {
    let range = node_range(node);
    sites.iter().find(|site| site.range == range)
}

fn missing_declaration_site(node: Node<'_>) -> Decision {
    Decision::Undecided(if declaration_name_range(node).is_none() {
        "declaration name is missing or malformed"
    } else {
        "declaration site is unavailable"
    })
}

fn undocumented_type(
    _analyzer: &dyn IAnalyzer,
    sites: &[DeclarationSite],
    node: Node<'_>,
    source: &str,
) -> Decision {
    let documented = match documentation(node, source) {
        None => true,
        Some(facts) if facts.complete => !facts.acceptable_text,
        Some(_) => false,
    };
    Decision::from_bool(documented).and(|| {
        let Some(site) = site_for(sites, node) else {
            return missing_declaration_site(node);
        };
        Decision::from_bool(is_public(site) && !is_generated(site, node, source))
    })
}

fn callable_rule_matches(
    analyzer: &dyn IAnalyzer,
    sites: &[DeclarationSite],
    callable: Node<'_>,
    source: &str,
    rule: JavaRule,
) -> Decision {
    let documented = match documentation(callable, source) {
        None => Decision::from_bool(rule == JavaRule::UndocumentedFunction),
        Some(documentation) if !documentation.complete => Decision::Fails,
        Some(documentation) => match rule {
            JavaRule::UndocumentedFunction => Decision::from_bool(!documentation.acceptable_text),
            JavaRule::UndocumentedReturnValue => Decision::from_bool(
                is_non_void_method(callable)
                    && !documentation.tags.iter().any(|tag| tag.kind == JavadocTagKind::Return && tag.acceptable),
            ),
            JavaRule::UndocumentedException => {
                let uncovered = uncovered_throws(callable, &documentation, source);
                if uncovered.is_empty() {
                    Decision::Fails
                } else {
                    match site_for(sites, callable) {
                        Some(site) => undocumented_exception(analyzer, site, &uncovered, source),
                        None => missing_declaration_site(callable),
                    }
                }
            }
            _ => Decision::Fails,
        },
    };
    documented.and(|| match site_for(sites, callable) {
        Some(site) => callable_is_eligible(analyzer, site, callable, source),
        None => missing_declaration_site(callable),
    })
}

fn undocumented_parameter(
    analyzer: &dyn IAnalyzer,
    sites: &[DeclarationSite],
    parameter: Node<'_>,
    source: &str,
) -> Decision {
    let Some(callable) = enclosing_callable(parameter) else {
        return Decision::Fails;
    };
    let Some(site) = site_for(sites, callable) else {
        return Decision::Fails;
    };
    let Some(documentation) = documentation(callable, source) else {
        return Decision::Fails;
    };
    if !documentation.complete {
        return Decision::Fails;
    }
    let Some(name) = parameter_name(parameter, source) else {
        return Decision::Fails;
    };
    let tags = documentation
        .tags
        .iter()
        .filter(|tag| tag.kind == JavadocTagKind::Param)
        .map(|tag| NamedTag {
            name: tag.name.as_deref(),
            acceptable: tag.acceptable,
            range: Some(javadoc_tag_range(callable, source, tag)),
        })
        .collect::<Vec<_>>();
    Decision::from_bool(missing_tag(&name, &tags))
        .and(|| callable_is_eligible(analyzer, site, callable, source))
}

fn callable_unknown_parameter_tags(
    sites: &[DeclarationSite],
    callable: Node<'_>,
    source: &str,
) -> Vec<Range> {
    let Some(site) = site_for(sites, callable) else {
        return Vec::new();
    };
    if site.unit.is_synthetic() {
        return Vec::new();
    }
    let Some(documentation) = documentation(callable, source) else {
        return Vec::new();
    };
    if !documentation.complete {
        return Vec::new();
    }
    let actual_parameters = parameter_names(callable, source);
    let type_parameters = type_parameter_names(callable, source);
    let tags = documentation
        .tags
        .iter()
        .filter(|tag| tag.kind == JavadocTagKind::Param)
        .map(|tag| NamedTag {
            name: tag.name.as_deref(),
            acceptable: tag.acceptable,
            range: Some(javadoc_tag_range(callable, source, tag)),
        })
        .collect::<Vec<_>>();
    let names = actual_parameters
        .into_iter()
        .chain(type_parameters)
        .collect::<Vec<_>>();
    unknown_tag_ranges(&tags, &names)
}

fn unknown_type_parameter_tag(
    sites: &[DeclarationSite],
    declaration: Node<'_>,
    source: &str,
) -> Vec<Range> {
    let Some(site) = site_for(sites, declaration) else {
        return Vec::new();
    };
    if site.unit.is_synthetic() {
        return Vec::new();
    }
    let Some(documentation) = documentation(declaration, source) else {
        return Vec::new();
    };
    if !documentation.complete {
        return Vec::new();
    }
    let mut valid = type_parameter_names(declaration, source);
    if declaration.kind() == "record_declaration" {
        valid.extend(parameter_names_from_field(declaration, source));
    }
    let tags = documentation
        .tags
        .iter()
        .filter(|tag| tag.kind == JavadocTagKind::Param)
        .map(|tag| NamedTag {
            name: tag.name.as_deref(),
            acceptable: tag.acceptable,
            range: Some(javadoc_tag_range(declaration, source, tag)),
        })
        .collect::<Vec<_>>();
    unknown_tag_ranges(&tags, &valid)
}

fn javadoc_tag_range(
    declaration: Node<'_>,
    source: &str,
    tag: &brokk_bifrost_jvm::java::javadoc::JavadocTagFact,
) -> Range {
    let comment = preceding_javadoc_comment(declaration, source)
        .expect("documentation tags belong to a preceding Javadoc comment");
    let offset = comment.start_byte();
    let start_byte = offset + tag.start_byte;
    let end_byte = offset + tag.end_byte;
    let line_at = |offset: usize| {
        comment.start_position().row
            + 1
            + source[comment.start_byte()..offset]
                .bytes()
                .filter(|byte| *byte == b'\n')
                .count()
    };
    Range {
        start_byte,
        end_byte,
        start_line: line_at(start_byte),
        end_line: line_at(end_byte),
    }
}

/// Declared exceptions that no acceptable `@throws`/`@exception` tag names.
/// This is syntax and Javadoc only, so it needs no declaration site.
fn uncovered_throws<'tree>(
    callable: Node<'tree>,
    documentation: &JavadocBlockFacts,
    source: &str,
) -> Vec<(Node<'tree>, String)> {
    declared_throws(callable, source)
        .into_iter()
        .filter(|(_, name)| {
            !documentation.tags.iter().any(|tag| {
                tag.kind == JavadocTagKind::Throws
                    && tag.acceptable
                    && type_terminal(name).is_some_and(|terminal| tag.terminal_name.as_deref() == Some(terminal))
            })
        })
        .collect()
}

fn undocumented_exception(
    analyzer: &dyn IAnalyzer,
    site: &DeclarationSite,
    uncovered: &[(Node<'_>, String)],
    source: &str,
) -> Decision {
    let mut unclassified = false;
    for (type_node, name) in uncovered {
        match exception_status(analyzer, site.unit.source(), source, *type_node, name) {
            ExceptionStatus::Checked => return Decision::Holds,
            ExceptionStatus::Unchecked => {}
            ExceptionStatus::Unknown => unclassified = true,
        }
    }
    if unclassified {
        Decision::Undecided(
            "an undocumented declared exception is not classified as checked or unchecked",
        )
    } else {
        Decision::Fails
    }
}

fn callable_inconsistent_throws(
    analyzer: &dyn IAnalyzer,
    sites: &[DeclarationSite],
    callable: Node<'_>,
    source: &str,
    undecided: &mut Vec<UndecidedSite>,
) -> Vec<Range> {
    let Some(site) = site_for(sites, callable) else {
        return Vec::new();
    };
    let Some(documentation) = documentation(callable, source) else {
        return Vec::new();
    };
    if !documentation.complete {
        return Vec::new();
    }
    let mut unresolved = None;
    let reported = inconsistent_throws(
        analyzer,
        site,
        callable,
        &documentation,
        source,
        &mut unresolved,
    );
    if reported.is_empty() && unresolved.is_none() {
        return Vec::new();
    }
    match callable_is_eligible(analyzer, site, callable, source) {
        Decision::Holds => {
            if let Some(reason) = unresolved {
                undecided.push(UndecidedSite::at(node_range(callable), reason));
            }
            reported
        }
        Decision::Fails => Vec::new(),
        Decision::Undecided(reason) => {
            undecided.push(UndecidedSite::at(
                node_range(callable),
                unresolved.unwrap_or(reason),
            ));
            Vec::new()
        }
    }
}

fn inconsistent_throws(
    analyzer: &dyn IAnalyzer,
    site: &DeclarationSite,
    callable: Node<'_>,
    documentation: &JavadocBlockFacts,
    source: &str,
    undecided: &mut Option<&'static str>,
) -> Vec<Range> {
    let declared = declared_throws(callable, source);
    let statuses = declared
        .iter()
        .map(|(type_node, name)| {
            let status = exception_status(analyzer, site.unit.source(), source, *type_node, name);
            (name.as_str(), status)
        })
        .collect::<Vec<_>>();
    let declares_checked = statuses
        .iter()
        .any(|(_, status)| *status == ExceptionStatus::Checked);
    let declares_unclassified = statuses
        .iter()
        .any(|(_, status)| *status == ExceptionStatus::Unknown);
    let mut reported = Vec::new();
    for tag in &documentation.tags {
        if tag.kind != JavadocTagKind::Throws {
            continue;
        }
        let Some(tag_name) = tag.terminal_name.as_deref() else {
            continue;
        };
        if known_unchecked(tag_name) {
            continue;
        }
        if !known_checked(tag_name) && !declares_checked {
            // The tagged type is neither a known JDK type nor comparable to
            // a declared checked exception, so its own classification
            // decides the relation and nothing here supplies it.
            undecided
                .get_or_insert("a documented exception is not classified as checked or unchecked");
            continue;
        }
        let consistent = statuses.iter().any(|(declared_name, status)| {
            *status == ExceptionStatus::Checked && type_names_possible(declared_name, tag_name)
        });
        if consistent {
            continue;
        }
        if declares_unclassified {
            undecided
                .get_or_insert("a declared exception is not classified as checked or unchecked");
            continue;
        }
        reported.push(javadoc_tag_range(callable, source, tag));
    }
    reported
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExceptionStatus {
    Checked,
    Unchecked,
    Unknown,
}

fn exception_status(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    type_node: Node<'_>,
    name: &str,
) -> ExceptionStatus {
    let Some(terminal) = type_terminal(name) else {
        return ExceptionStatus::Unknown;
    };
    if known_unchecked(terminal) {
        return ExceptionStatus::Unchecked;
    }
    if known_checked(terminal) {
        return ExceptionStatus::Checked;
    }

    let source: Arc<str> = Arc::from(source.to_owned());
    let Some(outcome) = resolve_definition_batch_with_source(
        analyzer,
        vec![DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(type_node.start_byte()),
            end_byte: Some(type_node.end_byte()),
        }],
        file.clone(),
        Arc::clone(&source),
    )
    .into_iter()
    .next() else {
        return ExceptionStatus::Unknown;
    };
    if outcome.status != DefinitionLookupStatus::Resolved || outcome.definitions.len() != 1 {
        return ExceptionStatus::Unknown;
    }
    let class = &outcome.definitions[0];
    if !class.is_class() {
        return ExceptionStatus::Unknown;
    }
    if known_unchecked(class.terminal_name()) {
        return ExceptionStatus::Unchecked;
    }
    let Some(provider) = analyzer.type_hierarchy_provider() else {
        return ExceptionStatus::Unknown;
    };
    let answer = provider.get_ancestors(class);
    if !answer.is_complete() {
        return ExceptionStatus::Unknown;
    }
    let ancestors = answer.definite();
    if ancestors
        .iter()
        .any(|ancestor| known_unchecked(ancestor.terminal_name()))
    {
        ExceptionStatus::Unchecked
    } else if ancestors
        .iter()
        .any(|ancestor| matches!(ancestor.terminal_name(), "Exception" | "Throwable"))
    {
        ExceptionStatus::Checked
    } else {
        ExceptionStatus::Unknown
    }
}

fn known_checked(name: &str) -> bool {
    name == "Exception" || name == "Throwable" || KNOWN_CHECKED_JDK_TYPES.contains(&name)
}

fn known_unchecked(name: &str) -> bool {
    KNOWN_UNCHECKED_TYPES.contains(&name)
}

fn type_names_possible(declared: &str, tagged: &str) -> bool {
    declared == tagged || declared == "Exception" || declared == "Throwable"
}

fn type_terminal(name: &str) -> Option<&str> {
    name.rsplit('.').next().filter(|name| !name.is_empty())
}

fn callable_is_eligible(
    analyzer: &dyn IAnalyzer,
    site: &DeclarationSite,
    callable: Node<'_>,
    source: &str,
) -> Decision {
    if !is_public(site) || is_generated(site, callable, source) {
        return Decision::Fails;
    }
    if is_getter_or_setter(callable, source) {
        return Decision::Fails;
    }
    let Some(provider) = analyzer.member_family_provider() else {
        return Decision::Undecided("no method-family provider can rule out an override");
    };
    let family = provider.member_family(&site.unit, None);
    if !family.ancestors.is_proven() {
        return Decision::Undecided(
            "the method family is not proven, so an override is not ruled out",
        );
    }
    Decision::from_bool(!family.edges.iter().any(|edge| {
        matches!(
            edge.relation,
            MethodFamilyRelation::Overrides | MethodFamilyRelation::Implements
        )
    }))
}

fn is_public(site: &DeclarationSite) -> bool {
    !site.metadata.is_empty()
        && site.metadata.iter().all(|metadata| {
            metadata.callable_declared_visibility() == Some(DeclaredVisibility::Public)
        })
}

fn is_generated(site: &DeclarationSite, node: Node<'_>, source: &str) -> bool {
    site.unit.is_synthetic()
        || descendants(node).into_iter().any(|candidate| {
            candidate.kind() == "annotation"
                && candidate
                    .child_by_field_name("name")
                    .and_then(|name| source.get(name.byte_range()))
                    .is_some_and(|name| {
                        matches!(
                            name.trim(),
                            "Generated"
                                | "javax.annotation.Generated"
                                | "javax.annotation.processing.Generated"
                                | "lombok.Generated"
                        )
                    })
        })
}

fn is_getter_or_setter(callable: Node<'_>, source: &str) -> bool {
    let Some(name) = callable
        .child_by_field_name("name")
        .and_then(|name| source.get(name.byte_range()))
    else {
        return false;
    };
    let parameters = parameter_names(callable, source);
    let returns_void = callable
        .child_by_field_name("type")
        .is_some_and(|return_type| return_type.kind() == "void_type");
    let getter = (name.strip_prefix("get").is_some_and(valid_accessor_suffix)
        || name.strip_prefix("is").is_some_and(valid_accessor_suffix))
        && parameters.is_empty()
        && !returns_void;
    let setter = name.strip_prefix("set").is_some_and(valid_accessor_suffix)
        && parameters.len() == 1
        && returns_void;
    getter || setter
}

fn valid_accessor_suffix(suffix: &str) -> bool {
    suffix.chars().next().is_some_and(char::is_uppercase)
}

fn documentation(node: Node<'_>, source: &str) -> Option<JavadocBlockFacts> {
    let comment = preceding_javadoc_comment(node, source)?;
    parse_block_comment(comment, source)
}

fn is_non_void_method(node: Node<'_>) -> bool {
    node.kind() == "method_declaration"
        && node
            .child_by_field_name("type")
            .is_some_and(|return_type| return_type.kind() != "void_type")
}

fn declared_throws<'tree>(callable: Node<'tree>, source: &str) -> Vec<(Node<'tree>, String)> {
    let mut result = Vec::new();
    let mut cursor = callable.walk();
    for child in callable.named_children(&mut cursor) {
        if child.kind() != "throws" {
            continue;
        }
        let mut types = child.walk();
        for type_node in child.named_children(&mut types) {
            if let Some(name) = java_type_name(type_node, source) {
                result.push((type_node, name));
            }
        }
    }
    result
}

fn java_type_name(node: Node<'_>, source: &str) -> Option<String> {
    java_type_name_components(node, source).and_then(|components| components.last().cloned())
}

fn parameter_names(callable: Node<'_>, source: &str) -> Vec<String> {
    parameter_nodes(callable)
        .into_iter()
        .filter_map(|parameter| parameter_name(parameter, source))
        .collect()
}

fn parameter_names_from_field(declaration: Node<'_>, source: &str) -> Vec<String> {
    let Some(parameters) = declaration.child_by_field_name("parameters") else {
        return Vec::new();
    };
    let mut cursor = parameters.walk();
    parameters
        .named_children(&mut cursor)
        .filter(|parameter| matches!(parameter.kind(), "formal_parameter" | "spread_parameter"))
        .filter_map(|parameter| parameter_name(parameter, source))
        .collect()
}

fn parameter_name(parameter: Node<'_>, source: &str) -> Option<String> {
    parameter
        .child_by_field_name("name")
        .or_else(|| {
            (parameter.kind() == "spread_parameter")
                .then(|| {
                    named_children(parameter)
                        .into_iter()
                        .find(|child| child.kind() == "variable_declarator")
                        .and_then(|declarator| declarator.child_by_field_name("name"))
                })
                .flatten()
        })
        .and_then(|name| source.get(name.byte_range()))
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}

fn parameter_nodes(callable: Node<'_>) -> Vec<Node<'_>> {
    let parameters = callable.child_by_field_name("parameters").or_else(|| {
        (callable.kind() == "compact_constructor_declaration")
            .then(|| {
                callable
                    .parent()?
                    .parent()?
                    .child_by_field_name("parameters")
            })
            .flatten()
    });
    parameters
        .into_iter()
        .flat_map(|parameters| {
            let mut cursor = parameters.walk();
            parameters
                .named_children(&mut cursor)
                .filter(|parameter| {
                    matches!(parameter.kind(), "formal_parameter" | "spread_parameter")
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

fn type_parameter_names(node: Node<'_>, source: &str) -> Vec<String> {
    let Some(parameters) = node.child_by_field_name("type_parameters") else {
        return Vec::new();
    };
    let mut cursor = parameters.walk();
    parameters
        .named_children(&mut cursor)
        .filter_map(|parameter| {
            parameter
                .child_by_field_name("name")
                .or_else(|| parameter.named_child(0))
                .and_then(|name| source.get(name.byte_range()))
                .map(|name| format!("<{}>", name.trim()))
        })
        .collect()
}

fn enclosing_callable(mut node: Node<'_>) -> Option<Node<'_>> {
    while let Some(parent) = node.parent() {
        if is_callable(parent) {
            return Some(parent);
        }
        node = parent;
    }
    None
}

fn is_callable(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "method_declaration" | "constructor_declaration" | "compact_constructor_declaration"
    )
}

fn is_parameter(node: Node<'_>) -> bool {
    matches!(node.kind(), "formal_parameter" | "spread_parameter")
}

fn is_type_declaration(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_jvm::java::declarations::parse_tree;

    #[test]
    fn java_tree_exposes_javadoc_as_the_preceding_block_comment() {
        let source = "/** Explains the type. */\npublic class Sample {\n    /** Explains the method. */\n    public String value() { return \"x\"; }\n}";
        let tree = parse_tree(source).expect("Java grammar");
        let class = descendants(tree.root_node())
            .into_iter()
            .find(|node| node.kind() == "class_declaration")
            .expect("class");
        let method = descendants(tree.root_node())
            .into_iter()
            .find(|node| node.kind() == "method_declaration")
            .expect("method");
        assert!(preceding_javadoc_comment(class, source).is_some());
        assert!(preceding_javadoc_comment(method, source).is_some());
        assert!(documentation(method, source).is_some_and(|facts| facts.complete));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15673: recovered declaration names must not produce body-wide findings"
    )]
    fn recovered_class_name_cannot_be_used_as_an_anchor() {
        let examples = [
            "public class { }",
            "public class extends Parent { }",
            "public class implements Runnable { }",
            "public class <T> { }",
            "public interface extends Runnable { }",
            "public class Outer { void () {} }",
        ];
        let trees = examples.map(|source| parse_tree(source).expect("Java grammar"));
        let node = trees
            .iter()
            .flat_map(|tree| descendants(tree.root_node()))
            .find(|node| {
                matches!(
                    node.kind(),
                    "class_declaration" | "interface_declaration" | "method_declaration"
                ) && declaration_name_range(*node).is_none()
            })
            .unwrap_or_else(|| {
                panic!(
                    "no recovered declaration: {:?}",
                    trees
                        .iter()
                        .map(|tree| tree.root_node().to_sexp())
                        .collect::<Vec<_>>()
                )
            });
        let mut matches = Vec::new();
        let mut undecided = Vec::new();
        record_named_match(node, &mut matches, &mut undecided);
        assert!(matches.is_empty());
        assert_eq!(undecided.len(), 1);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15673: a recovered Java name must not turn a decided negative into incompleteness"
    )]
    fn recovered_callable_name_only_requires_an_anchor_for_possible_matches() {
        use crate::analyzer::JavaAnalyzer;
        use crate::analyzer::Language;
        use super::super::tests::inline_project::InlineTestProject;

        let project = InlineTestProject::with_language(Language::Java)
            .file("Outer.java", "public class Outer {}")
            .build();
        let analyzer = JavaAnalyzer::from_project(project.project().clone());
        for (source, rule, expected) in [
            ("public class Outer { /** Explains. */ public void () {} }", JavaRule::UndocumentedFunction, false),
            ("public class Outer { private void () {} }", JavaRule::UndocumentedFunction, true),
            ("public class Outer { /** Explains. */ public void () {} }", JavaRule::UndocumentedReturnValue, false),
            ("public class Outer { public int () { return 1; } }", JavaRule::UndocumentedReturnValue, false),
            ("public class Outer { /** Explains. */ public int () { return 1; } }", JavaRule::UndocumentedReturnValue, true),
            ("public class Outer { /** Explains. */ public void () {} }", JavaRule::UndocumentedException, false),
            ("public class Outer { public void () {} }", JavaRule::UndocumentedFunction, true),
            ("/** Explains. */ public class extends Parent { }", JavaRule::UndocumentedType, false),
            ("public class extends Parent { }", JavaRule::UndocumentedType, true),
        ] {
            let tree = parse_tree(source).expect("Java grammar");
            let node = descendants(tree.root_node()).into_iter().find(|node| {
                (if rule == JavaRule::UndocumentedType { is_type_declaration(*node) } else { is_callable(*node) })
                    && (rule == JavaRule::UndocumentedType || declaration_name_range(*node).is_none())
            }).unwrap_or_else(|| panic!("no recovered declaration {source}: {}", tree.root_node().to_sexp()));
            let decision = if rule == JavaRule::UndocumentedType {
                undocumented_type(&analyzer, &[], node, source)
            } else {
                callable_rule_matches(&analyzer, &[], node, source, rule)
            };
            assert!(matches!(decision, Decision::Undecided(_)) == expected, "{source}: {decision:?}");
            assert!(!matches!(decision, Decision::Holds), "{source}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20105: recovered Java method with every throws documented stayed inconclusive without a declaration site"
    )]
    fn recovered_callable_with_covered_throws_needs_no_declaration_site() {
        use crate::analyzer::JavaAnalyzer;
        use crate::analyzer::Language;
        use super::super::tests::inline_project::InlineTestProject;

        let project = InlineTestProject::with_language(Language::Java)
            .file("Outer.java", "public class Outer {}")
            .build();
        let analyzer = JavaAnalyzer::from_project(project.project().clone());
        let covered = "/**\n * Explains it.\n * @throws IOException when failing */";
        for (doc, throws, expect_fails) in [
            (covered, "IOException", true),
            ("/**\n * Explains it.\n * @throws java.io.IOException when failing */", "IOException", true),
            (covered, "java.io.IOException", true),
            ("/**\n * Explains it.\n * @exception IOException when failing */", "IOException", true),
            ("/**\n * Explains it.\n * @throws IOException when failing\n * @throws MyEx when broken */", "IOException, MyEx", true),
            ("/**\n * Explains it.\n * @throws IOException */", "IOException", false),
            ("/**\n * Explains it.\n * @throws IOException no */", "IOException", false),
            ("/**\n * Explains it.\n * @throws FileNotFoundException when failing */", "IOException", false),
            ("/** Explains it. */", "IOException", false),
            (covered, "IOException, MyEx", false),
            ("/** {@inheritDoc} */", "IOException", false),
        ] {
            let source = format!("public class Outer {{ {doc} public void () throws {throws} {{}} }}");
            let tree = parse_tree(&source).expect("Java grammar");
            let node = descendants(tree.root_node())
                .into_iter()
                .find(|node| is_callable(*node) && declaration_name_range(*node).is_none())
                .unwrap_or_else(|| panic!("no recovered callable {source}: {}", tree.root_node().to_sexp()));
            let decision =
                callable_rule_matches(&analyzer, &[], node, &source, JavaRule::UndocumentedException);
            if expect_fails {
                assert!(matches!(decision, Decision::Fails), "{source}: {decision:?}");
            } else {
                assert!(matches!(decision, Decision::Undecided(_)), "{source}: {decision:?}");
            }
        }
    }
}
