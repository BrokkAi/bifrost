//! Request-scoped peer declarations in the Java type namespace.
use crate::analyzer::{kotlin::KotlinAnalyzer, scala::ScalaAnalyzer};
use brokk_bifrost_analysis::analyzer::{CodeUnit, IAnalyzer, Language, resolve_analyzer};
use brokk_bifrost_core::analyzer::capabilities::TypeAliasProvider;
use brokk_bifrost_core::analyzer::definition_lookup::BoundedDefinitionLookup;

use brokk_bifrost_core::analyzer::model::{ImportInfo, ProjectFile};
use brokk_bifrost_jvm::java::graph_support::JavaTypeName;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

#[derive(Clone, Default)]
pub(crate) struct JavaTypeNameLog(Rc<RefCell<JavaTypeNameLogState>>);

#[derive(Default)]
pub(crate) struct JavaTypeNameLogState {
    pub(crate) enabled: bool,
    pub(crate) initialized: bool,
    pub(crate) names: HashSet<(ProjectFile, Vec<String>, bool)>,
    pub(crate) imports: HashMap<ProjectFile, Vec<ImportInfo>>,
}

impl JavaTypeNameLog {
    pub(crate) fn disabled() -> Self {
        let log = Self::default();
        log.0.borrow_mut().initialized = true;
        log
    }

    pub(crate) fn activate(&self, analyzer: &dyn IAnalyzer) {
        let mut state = self.0.borrow_mut();
        if !state.initialized {
            state.initialized = true;
            state.enabled = needed(analyzer);
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.0.borrow().enabled
    }

    pub(crate) fn record(
        &self,
        file: &ProjectFile,
        name: &JavaTypeName,
        static_member: bool,
        imports: impl FnOnce() -> Vec<ImportInfo>,
    ) {
        let mut state = self.0.borrow_mut();
        debug_assert!(state.initialized);
        if !state.enabled {
            return;
        }
        state.imports.entry(file.clone()).or_insert_with(imports);
        let mut parts = vec![name.first().to_owned()];
        parts.extend_from_slice(name.rest());
        state.names.insert((file.clone(), parts, static_member));
    }

    pub(crate) fn record_supertypes(
        &self,
        java: &crate::analyzer::java::JavaAnalyzer,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        unit: &CodeUnit,
    ) {
        use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;
        use brokk_bifrost_jvm::java::graph_support::{JavaSource, normalize_java_type_text};
        if !self.enabled() {
            return;
        }
        for raw in java.raw_supertypes_of(unit) {
            if let Some(name) =
                JavaTypeName::from_normalized_spelling(normalize_java_type_text(&raw))
            {
                self.record(unit.source(), &name, false, || {
                    java.import_info_of(token, unit.source())
                });
            }
        }
    }

    pub(crate) fn state(&self) -> std::cell::Ref<'_, JavaTypeNameLogState> {
        self.0.borrow()
    }
}

pub(crate) fn eligible(unit: &CodeUnit, name: &str, aliases: &dyn TypeAliasProvider) -> bool {
    unit.is_class()
        && !unit.is_synthetic()
        && unit.fq_name() == name
        && !aliases.is_type_alias(unit)
}

pub(crate) fn needed(analyzer: &dyn IAnalyzer) -> bool {
    use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::ForwardQueryProvider;
    brokk_bifrost_analysis::analyzer::i_analyzer::read_attribution_records_reads(|| {
        analyzer.read_ledger_attached()
    }) || resolve_analyzer::<ScalaAnalyzer>(analyzer)
        .is_some_and(ForwardQueryProvider::forward_definition_sources_may_exist)
        || resolve_analyzer::<KotlinAnalyzer>(analyzer)
            .is_some_and(ForwardQueryProvider::forward_definition_sources_may_exist)
}

/// Returns the peer types that can affect the recorded questions. No Java
/// resolution-session budget is charged for this independent batch.
pub(crate) fn decide(
    log: &JavaTypeNameLog,
    analyzer: &dyn IAnalyzer,
    lookup: &dyn BoundedDefinitionLookup,
) -> Result<Vec<String>, ()> {
    use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::ForwardQueryProvider;
    use brokk_bifrost_analysis::analyzer::i_analyzer::read_attribution_records_reads;
    use brokk_bifrost_analysis::analyzer::read_ledger::{IndexFamily, ReadKey};
    use brokk_bifrost_core::analyzer::fq_name::segment_interner;
    use brokk_bifrost_core::analyzer::model::StructuredImportPathKind;

    let state = log.state();
    if !state.enabled || state.names.is_empty() {
        return Ok(Vec::new());
    }
    let mut identifiers = HashSet::new();
    let mut simple = HashSet::new();
    let mut heads: HashMap<&ProjectFile, (HashSet<&str>, HashSet<&str>)> = HashMap::new();
    let mut trie: HashMap<(u32, &str), u32> = HashMap::new();
    let mut next = 1u32;
    fn insert_path<'a>(
        segments: &'a [String],
        end: usize,
        identifiers: &mut HashSet<&'a str>,
        trie: &mut HashMap<(u32, &'a str), u32>,
        next: &mut u32,
    ) {
        let mut parent = 0u32;
        for segment in &segments[..end] {
            identifiers.insert(segment.as_str());
            parent = *trie.entry((parent, segment.as_str())).or_insert_with(|| {
                let id = *next;
                *next += 1;
                id
            });
        }
    }
    for (file, parts, static_member) in &state.names {
        let entry = heads.entry(file).or_default();
        if *static_member {
            entry.1.insert(parts[0].as_str());
        } else {
            entry.0.insert(parts[0].as_str());
            simple.insert(parts[0].as_str());
            if parts.len() > 1 {
                insert_path(parts, parts.len(), &mut identifiers, &mut trie, &mut next);
            }
        }
    }
    for (file, imports) in &state.imports {
        let Some((type_heads, static_heads)) = heads.get(file) else {
            continue;
        };
        for import in imports {
            let Some(path) = &import.path else { continue };
            let is_static = path.kind == Some(StructuredImportPathKind::StaticMember);
            let relevant = if import.is_wildcard {
                !type_heads.is_empty() || (is_static && !static_heads.is_empty())
            } else {
                path.segments.last().is_some_and(|last| {
                    type_heads.contains(last.as_str())
                        || (is_static && static_heads.contains(last.as_str()))
                })
            };
            if relevant {
                let end = if import.is_wildcard {
                    path.segments.len()
                } else {
                    path.segments.len().saturating_sub(1)
                };
                insert_path(&path.segments, end, &mut identifiers, &mut trie, &mut next);
            }
        }
    }
    identifiers.extend(simple.iter().copied());
    let mut identifiers: Vec<String> = identifiers.into_iter().map(str::to_owned).collect();
    identifiers.sort();
    if read_attribution_records_reads(|| analyzer.read_ledger_attached()) {
        for name in &identifiers {
            analyzer.record_read(ReadKey::index(IndexFamily::DefinitionIdentifier, name));
            analyzer.record_read(ReadKey::index(
                IndexFamily::DefinitionIdentifier,
                format!("{name}$"),
            ));
        }
    }
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    for language in [Language::Scala, Language::Kotlin] {
        let aliases: Option<&dyn TypeAliasProvider> = match language {
            Language::Scala => resolve_analyzer::<ScalaAnalyzer>(analyzer)
                .filter(|a| ForwardQueryProvider::forward_definition_sources_may_exist(*a))
                .map(|a| a as &dyn TypeAliasProvider),
            Language::Kotlin => resolve_analyzer::<KotlinAnalyzer>(analyzer)
                .filter(|a| ForwardQueryProvider::forward_definition_sources_may_exist(*a))
                .map(|a| a as &dyn TypeAliasProvider),
            _ => unreachable!(),
        };
        let Some(aliases) = aliases else { continue };
        let units = lookup
            .identifiers_in_language(language, &identifiers)
            .map_err(|_| ())?;
        for unit in units {
            if !unit.is_class() || unit.is_synthetic() || aliases.is_type_alias(&unit) {
                continue;
            }
            let ident = unit.identifier();
            let is_simple = simple.contains(ident)
                || (language == Language::Scala
                    && ident
                        .strip_suffix('$')
                        .is_some_and(|name| simple.contains(name)));
            let segments = unit.fq().segments();
            let mut parent = 0u32;
            let mut matched = true;
            for (index, segment) in segments.iter().enumerate() {
                let value = segment_interner().resolve(*segment).0;
                let child = trie.get(&(parent, value)).copied().or_else(|| {
                    (language == Language::Scala && index + 1 == segments.len())
                        .then(|| {
                            value
                                .strip_suffix('$')
                                .and_then(|name| trie.get(&(parent, name)).copied())
                        })
                        .flatten()
                });
                match child {
                    Some(child) => parent = child,
                    None => {
                        matched = false;
                        break;
                    }
                }
            }
            if (is_simple || (matched && !segments.is_empty())) && seen.insert(unit.fq_name()) {
                found.push(unit.fq_name());
            }
        }
    }
    Ok(found)
}
