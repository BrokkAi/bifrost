use brokk_bifrost::policy::{RelationDomainSchema, relation_domain_schema};
use brokk_bifrost::rql::kinds::{ALL_KINDS, ALL_ROLES, Role};
use brokk_bifrost::rql::{
    CodeQuery, CodeQueryExecutionMode, CodeQueryMatch, CodeQueryPlan, CodeQueryPlanSource,
    CodeQueryResult, CodeQueryResultValue, Pattern, RuneIrLanguage, RuneIrLimits, RuneIrSelection,
    StringPredicate, render_guarded_conditions, render_guarded_path_details, render_source_rune_ir,
};
use brokk_bifrost::{Language, SearchToolsService};
use brokk_bifrost_rql::schema::ALL_RQL_FORMS;
use nu_ansi_term::{Color, Style};
use reedline::{
    ColumnarMenu, Completer, DefaultHinter, DefaultPrompt, Emacs, FileBackedHistory, Highlighter,
    History, HistoryItem, HistoryItemId, HistorySessionId, KeyCode, KeyModifiers, MenuBuilder,
    Reedline, ReedlineEvent, ReedlineMenu, SearchQuery, Signal, Span as ReedlineSpan, StyledText,
    Suggestion, ValidationResult, Validator, default_emacs_keybindings,
};
use serde_json::Value;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext;
use brokk_bifrost_policy::{escape_single_line, push_terminal_safe_char};

const COMMANDS: &[MetadataEntry] = &[
    MetadataEntry::new(":help", "Show commands and S-expression examples."),
    MetadataEntry::new(
        ":doc",
        "Show documentation for a command, kind, role, wrapper, example, or row domain.",
    ),
    MetadataEntry::new(":examples", "List named example queries."),
    MetadataEntry::new(":example", "Load a named example into the current query."),
    MetadataEntry::new(":kinds", "List normalized structural kinds."),
    MetadataEntry::new(":roles", "List structural role fields."),
    MetadataEntry::new(":languages", "List language filter labels."),
    MetadataEntry::new(
        ":ir",
        "Capture source through :end and print its Rune IR plus starter RQL.",
    ),
    MetadataEntry::new(":json", "Print the current query as canonical JSON."),
    MetadataEntry::new(
        ":validate",
        "Validate the current query without running it.",
    ),
    MetadataEntry::new(":run", "Run the current query through query_code."),
    MetadataEntry::new(":clear", "Clear the current query."),
    MetadataEntry::new(":quit", "Exit the REPL."),
];

const LANGUAGE_TOPICS: &[MetadataEntry] = &[MetadataEntry::new(
    "comments",
    "Use ; at a token boundary for a comment through the next newline; RQL has no block comments.",
)];

const EXAMPLES: &[Example] = &[
    Example::new(
        "calls",
        "Calls to a named callee with the first positional argument captured.",
        r#"(call :callee (name "eval") :args [(capture "arg")])"#,
    ),
    Example::new(
        "imports",
        "Imports of a specific module.",
        r#"(import :module (name "os"))"#,
    ),
    Example::new(
        "decorators",
        "Classes decorated with a specific annotation/decorator.",
        r#"(class :decorators [(name "Controller")])"#,
    ),
    Example::new(
        "scoped",
        "Calls scoped by path, language, and limit.",
        r#"(where "src/**/*.py" (language python (limit 25 (call :callee (name "eval")))))"#,
    ),
    Example::new(
        "inside",
        "Calls inside a named function.",
        r#"(inside (function :name "handler") (call :callee (name "eval")))"#,
    ),
    Example::new(
        "hierarchy-members",
        "Members declared by every indexed transitive subtype of a named type.",
        r#"(members (subtypes :transitive true (enclosing-decl (class :name "Service"))))"#,
    ),
];

const CTRL_C_QUIT_HINT: &str = "Press Ctrl+C again to quit...";

#[derive(Debug, Clone, Copy)]
struct MetadataEntry {
    name: &'static str,
    doc: &'static str,
}

impl MetadataEntry {
    const fn new(name: &'static str, doc: &'static str) -> Self {
        Self { name, doc }
    }
}

#[derive(Debug, Clone, Copy)]
struct Example {
    name: &'static str,
    doc: &'static str,
    query: &'static str,
}

impl Example {
    const fn new(name: &'static str, doc: &'static str, query: &'static str) -> Self {
        Self { name, doc, query }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReplFlow {
    Continue,
    Quit,
}

#[derive(Debug, Default)]
struct CtrlCQuitGuard {
    pending: bool,
}

impl CtrlCQuitGuard {
    fn reset(&mut self) {
        self.pending = false;
    }

    fn record_ctrl_c(&mut self) -> ReplFlow {
        if self.pending {
            ReplFlow::Quit
        } else {
            self.pending = true;
            ReplFlow::Continue
        }
    }
}

pub struct ReplSession {
    current_query: Option<Value>,
    rune_ir_capture: Option<RuneIrCapture>,
    rune_ir_capture_mode: Arc<AtomicBool>,
    use_color: bool,
}

struct RuneIrCapture {
    language: RuneIrLanguage,
    source: String,
    has_lines: bool,
}

impl ReplSession {
    pub fn new() -> Self {
        Self::with_color(false)
    }

    fn with_color(use_color: bool) -> Self {
        Self::with_capture_mode(use_color, Arc::new(AtomicBool::new(false)))
    }

    fn with_capture_mode(use_color: bool, rune_ir_capture_mode: Arc<AtomicBool>) -> Self {
        Self {
            current_query: None,
            rune_ir_capture: None,
            rune_ir_capture_mode,
            use_color,
        }
    }

    pub fn process_line(
        &mut self,
        line: &str,
        service: Option<&SearchToolsService>,
    ) -> (ReplFlow, String) {
        if self.rune_ir_capture.is_some() {
            return self.process_rune_ir_line(line);
        }
        let line = line.trim();
        if line.is_empty() {
            return (ReplFlow::Continue, String::new());
        }
        if line.starts_with(':') {
            return self.process_command(line, service);
        }
        match parse_query_input(line) {
            Ok(value) => {
                self.current_query = Some(value.clone());
                (ReplFlow::Continue, loaded_query_text(&value))
            }
            Err(error) => (
                ReplFlow::Continue,
                format!("error: {}", sanitize_terminal_text(&error)),
            ),
        }
    }

    fn process_command(
        &mut self,
        line: &str,
        service: Option<&SearchToolsService>,
    ) -> (ReplFlow, String) {
        let mut parts = line.split_whitespace();
        let command = parts.next().unwrap_or_default();
        let rest = parts.collect::<Vec<_>>().join(" ");
        match command {
            ":help" => (ReplFlow::Continue, help_text()),
            ":doc" => (ReplFlow::Continue, doc_text(rest.trim())),
            ":examples" => (ReplFlow::Continue, examples_text()),
            ":example" => match example_by_name(rest.trim()) {
                Some(example) => match parse_query_input(example.query) {
                    Ok(value) => {
                        self.current_query = Some(value);
                        (
                            ReplFlow::Continue,
                            format!(
                                "Loaded example `{}`: {}\n{}",
                                example.name, example.doc, example.query
                            ),
                        )
                    }
                    Err(error) => (ReplFlow::Continue, format!("error: {error}")),
                },
                None => (
                    ReplFlow::Continue,
                    format!(
                        "unknown example `{}`\n\n{}",
                        sanitize_terminal_text(rest.trim()),
                        examples_text()
                    ),
                ),
            },
            ":kinds" => (ReplFlow::Continue, kinds_text()),
            ":roles" => (ReplFlow::Continue, roles_text()),
            ":languages" => (ReplFlow::Continue, languages_text()),
            ":ir" => self.start_rune_ir_capture(rest.trim()),
            ":json" => match self.current_query.as_ref() {
                Some(value) => (ReplFlow::Continue, canonical_json_text(value)),
                None => (ReplFlow::Continue, "No current query.".to_string()),
            },
            ":validate" => match self.current_query.as_ref() {
                Some(value) => match CodeQuery::from_json(value) {
                    Ok(_) => (ReplFlow::Continue, "Query is valid.".to_string()),
                    Err(error) => (
                        ReplFlow::Continue,
                        format!("error: {}", sanitize_terminal_text(&error.to_string())),
                    ),
                },
                None => (ReplFlow::Continue, "No current query.".to_string()),
            },
            ":run" => match (self.current_query.as_ref(), service) {
                (Some(value), Some(service)) => (
                    ReplFlow::Continue,
                    run_query(service, value, self.use_color),
                ),
                (Some(_), None) => (
                    ReplFlow::Continue,
                    "No search service is attached to this REPL session.".to_string(),
                ),
                (None, _) => (ReplFlow::Continue, "No current query.".to_string()),
            },
            ":clear" => {
                self.current_query = None;
                (ReplFlow::Continue, "Query cleared.".to_string())
            }
            ":quit" | ":exit" => (ReplFlow::Quit, "bye".to_string()),
            other => (
                ReplFlow::Continue,
                format!(
                    "unknown command `{}`\n\n{}",
                    sanitize_terminal_text(other),
                    help_text()
                ),
            ),
        }
    }

    fn start_rune_ir_capture(&mut self, label: &str) -> (ReplFlow, String) {
        if label.is_empty() {
            return (
                ReplFlow::Continue,
                "usage: :ir <language>; finish source input with :end".to_string(),
            );
        }
        let Some(language) = RuneIrLanguage::from_config_label(label) else {
            return (
                ReplFlow::Continue,
                format!(
                    "unsupported Rune IR language `{}`; use :languages to list supported labels",
                    sanitize_terminal_text(label)
                ),
            );
        };
        self.rune_ir_capture = Some(RuneIrCapture {
            language,
            source: String::new(),
            has_lines: false,
        });
        self.rune_ir_capture_mode.store(true, Ordering::Relaxed);
        (
            ReplFlow::Continue,
            format!(
                "Capturing {} source for Rune IR. Enter :end on its own line to render.",
                language.config_label()
            ),
        )
    }

    fn process_rune_ir_line(&mut self, line: &str) -> (ReplFlow, String) {
        if line.trim() != ":end" {
            let input_limit = RuneIrLimits::default().max_input_bytes;
            let capture = self
                .rune_ir_capture
                .as_mut()
                .expect("capture checked above");
            let separator_bytes = usize::from(capture.has_lines);
            if capture
                .source
                .len()
                .saturating_add(separator_bytes)
                .saturating_add(line.len())
                > input_limit
            {
                self.rune_ir_capture = None;
                self.rune_ir_capture_mode.store(false, Ordering::Relaxed);
                return (
                    ReplFlow::Continue,
                    format!(
                        "error: Rune IR source exceeds the {input_limit}-byte input limit; capture cancelled"
                    ),
                );
            }
            if capture.has_lines {
                capture.source.push('\n');
            }
            capture.source.push_str(line);
            capture.has_lines = true;
            return (ReplFlow::Continue, String::new());
        }

        let capture = self.rune_ir_capture.take().expect("capture checked above");
        self.rune_ir_capture_mode.store(false, Ordering::Relaxed);
        let result = render_source_rune_ir(
            capture.language,
            &capture.source,
            RuneIrSelection::WholeSource,
            RuneIrLimits::default(),
        );
        let output = match result {
            Ok(rendered) => {
                let rune_ir = sanitize_terminal_document(rendered.rune_ir.trim_end());
                let starter_rql = sanitize_terminal_text(&rendered.starter_rql);
                format!(
                    "Rune IR ({}):\n{rune_ir}\nStarter RQL:\n{starter_rql}",
                    capture.language.config_label()
                )
            }
            Err(error) => format!("error: {}", sanitize_terminal_text(&error.to_string())),
        };
        (ReplFlow::Continue, output)
    }

    fn is_capturing_rune_ir(&self) -> bool {
        self.rune_ir_capture.is_some()
    }
}

impl Default for ReplSession {
    fn default() -> Self {
        Self::new()
    }
}

pub fn run_code_query_repl(root: PathBuf, host: Arc<HostActivationContext>) -> Result<(), String> {
    let canonical_root = root
        .canonicalize()
        .map_err(|err| format!("Failed to resolve project root {}: {err}", root.display()))?;
    if io::stdin().is_terminal() {
        let mut service = LazySearchService::watching(canonical_root, host);
        run_interactive(&mut service)
    } else {
        let mut service = LazySearchService::scripted(canonical_root, host);
        run_scripted(&mut service)
    }
}

struct LazySearchService {
    root: PathBuf,
    initialize: fn(PathBuf, Arc<HostActivationContext>) -> Result<SearchToolsService, String>,
    host: Arc<HostActivationContext>,
    service: Option<SearchToolsService>,
}

impl LazySearchService {
    fn watching(root: PathBuf, host: Arc<HostActivationContext>) -> Self {
        Self {
            root,
            host,
            service: None,
            initialize: SearchToolsService::new_with_host_activation_context,
        }
    }

    fn scripted(root: PathBuf, host: Arc<HostActivationContext>) -> Self {
        Self {
            root,
            host,
            // Piped input defines the complete lifetime of this process. There
            // is no later edit for a filesystem watcher to observe, and native
            // watcher teardown can otherwise delay process exit after :quit.
            initialize: SearchToolsService::new_manual_persisted_with_host_activation_context,
            service: None,
        }
    }

    fn get_or_init(&mut self) -> Result<&SearchToolsService, String> {
        if self.service.is_none() {
            self.service = Some((self.initialize)(
                self.root.clone(),
                Arc::clone(&self.host),
            )?);
        }
        Ok(self.service.as_ref().expect("service initialized"))
    }
}

fn run_interactive(service: &mut LazySearchService) -> Result<(), String> {
    let rune_ir_capture_mode = Arc::new(AtomicBool::new(false));
    let mut line_editor = configured_reedline(Arc::clone(&rune_ir_capture_mode));
    let prompt = DefaultPrompt::default();
    let mut session = ReplSession::with_capture_mode(should_colorize_repl(), rune_ir_capture_mode);
    let mut ctrl_c_quit = CtrlCQuitGuard::default();
    println!("{}", welcome_text());
    loop {
        match line_editor.read_line(&prompt) {
            Ok(Signal::Success(line)) => {
                ctrl_c_quit.reset();
                let (flow, output) = process_line_with_lazy_service(&mut session, &line, service)?;
                if !output.is_empty() {
                    println!("{output}");
                }
                if flow == ReplFlow::Quit {
                    return Ok(());
                }
            }
            Ok(Signal::CtrlD) => return Ok(()),
            Ok(Signal::CtrlC) => {
                if ctrl_c_quit.record_ctrl_c() == ReplFlow::Quit {
                    println!("bye");
                    return Ok(());
                }
                println!("{CTRL_C_QUIT_HINT}");
            }
            Ok(Signal::ExternalBreak(_)) => return Ok(()),
            Err(error) => return Err(format!("REPL input failed: {error}")),
            _ => {}
        }
    }
}

fn run_scripted(service: &mut LazySearchService) -> Result<(), String> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut session = ReplSession::new();
    let mut pending_query = String::new();
    for line in stdin.lock().lines() {
        let line = line.map_err(|err| format!("Failed to read REPL input: {err}"))?;
        if session.is_capturing_rune_ir() {
            let (flow, output) = process_line_with_lazy_service(&mut session, &line, service)?;
            if !output.is_empty() {
                writeln!(stdout, "{output}")
                    .map_err(|err| format!("Failed to write output: {err}"))?;
            }
            if flow == ReplFlow::Quit {
                break;
            }
            continue;
        }
        let Some(input) = accumulate_scripted_input(&mut pending_query, &line) else {
            continue;
        };
        let (flow, output) = process_line_with_lazy_service(&mut session, &input, service)?;
        if !output.is_empty() {
            writeln!(stdout, "{output}").map_err(|err| format!("Failed to write output: {err}"))?;
        }
        if flow == ReplFlow::Quit {
            break;
        }
    }
    if !pending_query.trim().is_empty() {
        let (flow, output) =
            process_line_with_lazy_service(&mut session, pending_query.trim(), service)?;
        if !output.is_empty() {
            writeln!(stdout, "{output}").map_err(|err| format!("Failed to write output: {err}"))?;
        }
        if flow == ReplFlow::Quit {
            return Ok(());
        }
    }
    Ok(())
}

fn process_line_with_lazy_service(
    session: &mut ReplSession,
    line: &str,
    service: &mut LazySearchService,
) -> Result<(ReplFlow, String), String> {
    if !session.is_capturing_rune_ir() && line.trim_start().starts_with(":run") {
        let service = service.get_or_init()?;
        Ok(session.process_line(line, Some(service)))
    } else {
        Ok(session.process_line(line, None))
    }
}

fn accumulate_scripted_input(pending_query: &mut String, line: &str) -> Option<String> {
    if pending_query.is_empty() && line.trim_start().starts_with(':') {
        return Some(line.to_string());
    }
    if !pending_query.is_empty() {
        pending_query.push('\n');
    }
    pending_query.push_str(line);
    if balanced_delimiters(pending_query) {
        Some(std::mem::take(pending_query))
    } else {
        None
    }
}

fn configured_reedline(rune_ir_capture_mode: Arc<AtomicBool>) -> Reedline {
    let history_capture_mode = Arc::clone(&rune_ir_capture_mode);
    let mut keybindings = default_emacs_keybindings();
    keybindings.add_binding(
        KeyModifiers::NONE,
        KeyCode::Tab,
        ReedlineEvent::UntilFound(vec![
            ReedlineEvent::Menu("completion_menu".to_string()),
            ReedlineEvent::MenuNext,
        ]),
    );
    let completion_menu = Box::new(ColumnarMenu::default().with_name("completion_menu"));
    let mut editor = Reedline::create()
        .with_completer(Box::new(ReplCompleter::new()))
        .with_menu(ReedlineMenu::EngineCompleter(completion_menu))
        .with_edit_mode(Box::new(Emacs::new(keybindings)))
        .with_highlighter(Box::new(ReplHighlighter))
        .with_validator(Box::new(ReplValidator {
            rune_ir_capture_mode,
        }))
        .with_hinter(Box::new(DefaultHinter::default()));
    if let Some(path) = prepare_history_path()
        && let Ok(history) = FileBackedHistory::with_file(1000, path)
    {
        editor = editor.with_history(Box::new(CaptureFilteringHistory::new(
            history,
            history_capture_mode,
        )));
    }
    editor
}

struct CaptureFilteringHistory {
    inner: FileBackedHistory,
    rune_ir_capture_mode: Arc<AtomicBool>,
}

impl CaptureFilteringHistory {
    fn new(inner: FileBackedHistory, rune_ir_capture_mode: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            rune_ir_capture_mode,
        }
    }
}

impl History for CaptureFilteringHistory {
    fn save(&mut self, mut item: HistoryItem) -> reedline::Result<HistoryItem> {
        if self.rune_ir_capture_mode.load(Ordering::Relaxed) {
            item.id = None;
            return Ok(item);
        }
        self.inner.save(item)
    }

    fn load(&self, id: HistoryItemId) -> reedline::Result<HistoryItem> {
        self.inner.load(id)
    }

    fn count(&self, query: SearchQuery) -> reedline::Result<i64> {
        self.inner.count(query)
    }

    fn search(&self, query: SearchQuery) -> reedline::Result<Vec<HistoryItem>> {
        self.inner.search(query)
    }

    fn update(
        &mut self,
        id: HistoryItemId,
        updater: &dyn Fn(HistoryItem) -> HistoryItem,
    ) -> reedline::Result<()> {
        self.inner.update(id, updater)
    }

    fn clear(&mut self) -> reedline::Result<()> {
        self.inner.clear()
    }

    fn delete(&mut self, id: HistoryItemId) -> reedline::Result<()> {
        self.inner.delete(id)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.inner.sync()
    }

    fn session(&self) -> Option<HistorySessionId> {
        self.inner.session()
    }
}

fn history_path() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .map(|home| home.join(".bifrost_code_query_repl_history"))
}

fn prepare_history_path() -> Option<PathBuf> {
    let path = history_path()?;
    if path
        .symlink_metadata()
        .is_ok_and(|metadata| metadata.file_type().is_symlink())
    {
        return None;
    }
    if ensure_private_history_file(&path).is_err() {
        return None;
    }
    Some(path)
}

fn ensure_private_history_file(path: &PathBuf) -> io::Result<()> {
    if !path.exists() {
        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(path)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
    }
    #[cfg(not(unix))]
    {
        Ok(())
    }
}

fn parse_query_input(line: &str) -> Result<Value, String> {
    CodeQuery::from_sexp(line).map(|query| query.to_canonical_json())
}

fn should_colorize_repl() -> bool {
    super::stdout_supports_color()
}

fn loaded_query_text(value: &Value) -> String {
    match CodeQuery::from_json(value) {
        Ok(query) => format!(
            "Loaded {}.\nUse :run to execute it, or :json to inspect canonical JSON.",
            query_summary_text(&query)
        ),
        Err(error) => format!("error: {}", sanitize_terminal_text(&error.to_string())),
    }
}

fn canonical_json_text(value: &Value) -> String {
    match CodeQuery::from_json(value) {
        Ok(query) => serde_json::to_string_pretty(&query.to_canonical_json())
            .unwrap_or_else(|error| format!("error: failed to render canonical JSON: {error}")),
        Err(error) => format!("error: {}", sanitize_terminal_text(&error.to_string())),
    }
}

fn query_summary_text(query: &CodeQuery) -> String {
    let mut parts = vec![plan_summary_text(&query.plan)];
    parts.push(format!("limit {}", query.limit));
    parts.push(format!("detail {}", query.result_detail.label()));
    parts.push(format!("mode {}", query.execution_mode.label()));
    parts.join("; ")
}

/// The `where`/`languages` prefix every non-structural seed summarises the same
/// way, so the three seeds do not drift apart in the REPL banner.
fn path_scope_summary(scope: &brokk_bifrost::rql::QueryPathScope) -> String {
    scope
        .groups()
        .iter()
        .map(|group| {
            group
                .iter()
                .map(|glob| format!("\"{}\"", sanitize_terminal_text(glob.as_str())))
                .collect::<Vec<_>>()
                .join(", ")
        })
        .collect::<Vec<_>>()
        .join(" and ")
}

fn environment_seed_scope_summary(
    where_globs: &brokk_bifrost::rql::QueryPathScope,
    languages: &[brokk_bifrost::analyzer::Language],
) -> Vec<String> {
    let mut parts = Vec::new();
    if !where_globs.is_empty() {
        let globs = path_scope_summary(where_globs);
        parts.push(format!("where {globs}"));
    }
    if !languages.is_empty() {
        let labels = languages
            .iter()
            .map(|language| language.config_label())
            .collect::<Vec<_>>()
            .join(", ");
        parts.push(format!("language {labels}"));
    }
    parts
}

fn plan_summary_text(plan: &CodeQueryPlan) -> String {
    let mut parts = match &plan.source {
        CodeQueryPlanSource::Seed(seed) => {
            let mut parts = vec![format!("{} query", pattern_summary(&seed.root))];
            if !seed.where_globs.is_empty() {
                let globs = path_scope_summary(&seed.where_globs);
                parts.push(format!("where {globs}"));
            }
            if !seed.languages.is_empty() {
                let languages = seed
                    .languages
                    .iter()
                    .map(|language| language.config_label())
                    .collect::<Vec<_>>()
                    .join(", ");
                parts.push(format!("language {languages}"));
            }
            if let Some(pattern) = &seed.inside {
                parts.push(format!("inside {}", pattern_summary(pattern)));
            }
            if let Some(pattern) = &seed.inside_decl {
                parts.push(format!("inside-decl {}", pattern_summary(pattern)));
            }
            if let Some(pattern) = &seed.not_inside {
                parts.push(format!("not inside {}", pattern_summary(pattern)));
            }
            parts
        }
        CodeQueryPlanSource::Occurrences(seed) => {
            let mut parts = vec!["occurrence query".to_string()];
            if !seed.where_globs.is_empty() {
                let globs = path_scope_summary(&seed.where_globs);
                parts.push(format!("where {globs}"));
            }
            if !seed.languages.is_empty() {
                let languages = seed
                    .languages
                    .iter()
                    .map(|language| language.config_label())
                    .collect::<Vec<_>>()
                    .join(", ");
                parts.push(format!("language {languages}"));
            }
            for (label, values) in [
                (
                    "class",
                    seed.filter
                        .classes
                        .iter()
                        .map(|value| value.label())
                        .collect::<Vec<_>>(),
                ),
                (
                    "role",
                    seed.filter
                        .roles
                        .iter()
                        .map(|value| value.label())
                        .collect::<Vec<_>>(),
                ),
                (
                    "namespace",
                    seed.filter
                        .namespaces
                        .iter()
                        .map(|value| value.label())
                        .collect::<Vec<_>>(),
                ),
            ] {
                if !values.is_empty() {
                    parts.push(format!("{label} {}", values.join(", ")));
                }
            }
            parts
        }
        CodeQueryPlanSource::Scopes(seed) => {
            let mut parts = vec!["lexical scope query".to_string()];
            parts.extend(environment_seed_scope_summary(
                &seed.where_globs,
                &seed.languages,
            ));
            if !seed.filter.kinds.is_empty() {
                parts.push(format!(
                    "kind {}",
                    seed.filter
                        .kinds
                        .iter()
                        .map(|kind| kind.label())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            parts
        }
        CodeQueryPlanSource::Paths(seed) => {
            let mut parts = vec!["qualified path query".to_string()];
            parts.extend(environment_seed_scope_summary(
                &seed.where_globs,
                &seed.languages,
            ));
            if let Some(minimum) = seed.filter.min_segments {
                parts.push(format!("min-segments {minimum}"));
            }
            parts
        }
        CodeQueryPlanSource::Bindings(seed) => {
            let mut parts = vec!["binding query".to_string()];
            parts.extend(environment_seed_scope_summary(
                &seed.where_globs,
                &seed.languages,
            ));
            if !seed.filter.kinds.is_empty() {
                parts.push(format!(
                    "kind {}",
                    seed.filter
                        .kinds
                        .iter()
                        .map(|kind| kind.label())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if !seed.filter.names.is_empty() {
                parts.push(format!("name {}", seed.filter.names.join(", ")));
            }
            if !seed.filter.hoisting.is_empty() {
                parts.push(format!(
                    "hoisting {}",
                    seed.filter
                        .hoisting
                        .iter()
                        .map(|class| class.label())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            parts
        }
        CodeQueryPlanSource::GenerationSites(seed) => {
            let mut parts = vec!["generation-site query".to_string()];
            parts.extend(environment_seed_scope_summary(
                &seed.where_globs,
                &seed.languages,
            ));
            if !seed.filter.kinds.is_empty() {
                parts.push(format!(
                    "kind {}",
                    seed.filter
                        .kinds
                        .iter()
                        .map(|kind| kind.label())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if !seed.filter.inputs.is_empty() {
                parts.push(format!(
                    "input {}",
                    seed.filter
                        .inputs
                        .iter()
                        .map(|input| input.label())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            parts
        }
        CodeQueryPlanSource::Exports(seed) => {
            let mut parts = vec!["export query".to_string()];
            parts.extend(environment_seed_scope_summary(
                &seed.where_globs,
                &seed.languages,
            ));
            if !seed.filter.forms.is_empty() {
                parts.push(format!(
                    "form {}",
                    seed.filter
                        .forms
                        .iter()
                        .map(|form| form.label())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if !seed.filter.names.is_empty() {
                parts.push(format!("name {}", seed.filter.names.join(", ")));
            }
            parts
        }
        CodeQueryPlanSource::DependencyEvidence(seed) => {
            let mut parts = vec!["dependency evidence query".to_string()];
            if !seed.where_globs.is_empty() {
                parts.push(format!("where {}", path_scope_summary(&seed.where_globs)));
            }
            for (label, values) in [
                ("ecosystem", &seed.filter.ecosystems),
                ("package", &seed.filter.packages),
                ("kind", &seed.filter.kinds),
                ("version", &seed.filter.exact_versions),
                ("version range", &seed.filter.version_ranges),
                ("source", &seed.filter.sources),
                ("member", &seed.filter.declared_by),
                ("scope", &seed.filter.scopes),
            ] {
                if !values.is_empty() {
                    parts.push(format!("{label} {}", values.join(", ")));
                }
            }
            parts
        }
        CodeQueryPlanSource::ConfigurationFacts(seed) => {
            let mut parts = vec!["configuration facts query".to_string()];
            if !seed.where_globs.is_empty() {
                parts.push(format!("where {}", path_scope_summary(&seed.where_globs)));
            }
            if !seed.filter.formats.is_empty() {
                parts.push(format!(
                    "format {}",
                    seed.filter
                        .formats
                        .iter()
                        .map(|format| format.label())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            parts
        }
        CodeQueryPlanSource::Set { op, branches } => {
            vec![format!("{} of {} queries", op.label(), branches.len())]
        }
        CodeQueryPlanSource::CallReachability(relation) => vec![format!(
            "call reachability: sources {{{}}}, sinks {{{}}}, depth {}",
            plan_summary_text(&relation.sources),
            plan_summary_text(&relation.sinks),
            relation
                .depth
                .map_or_else(|| "unbounded".to_owned(), |depth| depth.to_string())
        )],
        CodeQueryPlanSource::Correlate(correlation) => vec![format!(
            "correlate by {}: code {{{}}} with configuration {{{}}}",
            correlation.relation.label(),
            plan_summary_text(&correlation.code),
            plan_summary_text(&correlation.configuration)
        )],
        CodeQueryPlanSource::RequireBoth(requirement) => vec![format!(
            "require both code {{{}}} and configuration {{{}}}",
            plan_summary_text(&requirement.code),
            plan_summary_text(&requirement.configuration)
        )],
        CodeQueryPlanSource::Join(join) => vec![format!(
            "{} join on {} = {}: left {{{}}}, right {{{}}}",
            join.kind.label(),
            join.on[0],
            join.on[1],
            plan_summary_text(&join.left),
            plan_summary_text(&join.right)
        )],
    };
    if !plan.steps.is_empty() {
        parts.push(format!(
            "steps {}",
            plan.steps
                .iter()
                .map(|step| step.label())
                .collect::<Vec<_>>()
                .join(" -> ")
        ));
    }
    parts.join("; ")
}

fn pattern_summary(pattern: &Pattern) -> String {
    let mut parts = Vec::new();
    if pattern.kinds.is_empty() {
        parts.push("structural".to_string());
    } else {
        parts.push(
            pattern
                .kinds
                .iter()
                .map(|kind| kind.label())
                .collect::<Vec<_>>()
                .join("|"),
        );
    }
    if let Some(predicate) = &pattern.name {
        parts.push(predicate_summary("name", predicate));
    }
    if let Some(predicate) = &pattern.text {
        parts.push(predicate_summary("text", predicate));
    }
    if let Some(capture) = &pattern.capture {
        parts.push(format!("capture \"{}\"", sanitize_terminal_text(capture)));
    }
    if !pattern.not_kinds.is_empty() {
        parts.push(format!(
            "not {}",
            pattern
                .not_kinds
                .iter()
                .map(|kind| kind.label())
                .collect::<Vec<_>>()
                .join("|")
        ));
    }
    parts.join(" ")
}

fn predicate_summary(field: &str, predicate: &StringPredicate) -> String {
    match predicate {
        StringPredicate::Exact(value) => {
            format!("{field} \"{}\"", sanitize_terminal_text(value))
        }
        StringPredicate::Regex(regex) => {
            format!("{field} /{}/", sanitize_terminal_text(regex.as_str()))
        }
    }
}

fn run_query(service: &SearchToolsService, value: &Value, use_color: bool) -> String {
    let cancellation = brokk_bifrost::CancellationToken::new();
    let signals = match super::cli_progress::QuerySignals::for_repl(cancellation.clone()) {
        Ok(signals) => signals,
        Err(error) => return format!("error: {error}"),
    };
    let response = service.query_code_result_with_cancellation(value.clone(), Some(&cancellation));
    // The token is no longer read once the service returns: release the
    // handlers before formatting, so a signal that arrives while the result is
    // rendered takes the late-signal path instead of cancelling an unused token.
    drop(signals);
    match response {
        Ok(response) => match response.mode() {
            CodeQueryExecutionMode::Results => render_code_query_repl_output(
                response
                    .result()
                    .expect("results mode has an ordinary result"),
                use_color,
            ),
            CodeQueryExecutionMode::Explain => format!(
                "CodeQuery explain (planning only):\n{}",
                response
                    .render_report_pretty()
                    .expect("explain mode has a structured report")
            ),
            CodeQueryExecutionMode::Profile => {
                let mut rendered = render_code_query_repl_output(
                    response
                        .result()
                        .expect("profile mode has an ordinary result"),
                    use_color,
                );
                rendered.push_str("\nCodeQuery profile report:\n");
                rendered.push_str(
                    &response
                        .render_report_pretty()
                        .expect("profile mode has a structured report"),
                );
                rendered.push('\n');
                rendered
            }
        },
        Err(error) => format!("error: {}", sanitize_terminal_text(&error.to_string())),
    }
}

fn render_code_query_repl_output(output: &CodeQueryResult, use_color: bool) -> String {
    let mut out = String::new();
    if output.results.is_empty() {
        out.push_str("No query results.\n");
    } else {
        out.push_str(&format!("{}\n", output.result_count_line()));
        for result in &output.results {
            out.push('\n');
            match &result.value {
                CodeQueryResultValue::Pair { value } => {
                    let left = serde_json::to_string(&value.left).expect("left row serializes");
                    let right = serde_json::to_string(&value.right).expect("right row serializes");
                    out.push_str(&format!(
                        "[pair] left={} right={}\n",
                        sanitize_terminal_text(&left),
                        sanitize_terminal_text(&right)
                    ));
                }
                CodeQueryResultValue::StructuralMatch { value } => {
                    render_code_query_match(&mut out, value, use_color);
                }
                CodeQueryResultValue::Directive { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let directive = sanitize_terminal_text(&value.directive);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} (scope={})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "directive:", use_color),
                        paint(Style::new().bold(), &directive, use_color),
                        value.scope,
                    ));
                }
                CodeQueryResultValue::CppExpression { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "cpp expression:", use_color),
                        paint(Style::new().bold(), value.kind, use_color),
                    ));
                }
                CodeQueryResultValue::Declaration { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let name = sanitize_terminal_text(&value.fq_name);
                    out.push_str(&format!(
                        "{}:{}-{}\n  {} {}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.start_line,
                        value.end_line,
                        paint(Style::new().fg(Color::Blue), "declaration:", use_color),
                        paint(Style::new().bold(), &name, use_color)
                    ));
                }
                CodeQueryResultValue::Procedure { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let id = sanitize_terminal_text(&value.id);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} {} (proof={}; completeness={})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "procedure:", use_color),
                        value.procedure_kind,
                        paint(Style::new().bold(), &id, use_color),
                        value.evidence.proof.label(),
                        value.evidence.completeness.label(),
                    ));
                }
                CodeQueryResultValue::ProgramPoint { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let id = sanitize_terminal_text(&value.id);
                    let boundary = value
                        .boundary
                        .map_or("interior", |boundary| boundary.label());
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} {} (proof={}; completeness={}; {} event{})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "program point:", use_color),
                        boundary,
                        paint(Style::new().bold(), &id, use_color),
                        value.evidence.proof.label(),
                        value.evidence.completeness.label(),
                        value.event_count,
                        if value.event_count == 1 { "" } else { "s" },
                    ));
                }
                CodeQueryResultValue::ControlEdge { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let source = sanitize_terminal_text(&value.source.id);
                    let target = sanitize_terminal_text(&value.target.id);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} {} -> {} (proof={}; completeness={})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "control edge:", use_color),
                        value.edge_kind,
                        paint(Style::new().bold(), &source, use_color),
                        paint(Style::new().bold(), &target, use_color),
                        value.evidence.proof.label(),
                        value.evidence.completeness.label(),
                    ));
                }
                CodeQueryResultValue::TypestateFinding { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let id = sanitize_terminal_text(&value.id);
                    let protocol_ref = sanitize_terminal_text(&value.protocol_ref);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} {} ({:?})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "typestate finding:",
                            use_color
                        ),
                        protocol_ref,
                        paint(Style::new().bold(), &id, use_color),
                        value.certainty,
                    ));
                }
                CodeQueryResultValue::TypestateWitness { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let id = sanitize_terminal_text(&value.id);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} ({} step{}{})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "typestate witness:",
                            use_color
                        ),
                        paint(Style::new().bold(), &id, use_color),
                        value.steps.len(),
                        if value.steps.len() == 1 { "" } else { "s" },
                        if value.truncated { "; truncated" } else { "" },
                    ));
                }
                CodeQueryResultValue::ClassSetRow { value } => {
                    let path = sanitize_terminal_text(&value.file);
                    let member = sanitize_terminal_text(&value.member);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} <- {} ({})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "class set:", use_color),
                        paint(Style::new().bold(), &member, use_color),
                        value.class.as_deref().unwrap_or(&value.origin),
                        value.status,
                    ));
                }
                CodeQueryResultValue::AbsentMemberFinding { value } => {
                    let path = sanitize_terminal_text(&value.file);
                    let class = sanitize_terminal_text(&value.class);
                    let member = sanitize_terminal_text(&value.member);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} has no member `{}` (from {}:{}; caller {}; witness {} step{})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "absent member:",
                            use_color
                        ),
                        paint(Style::new().bold(), &class, use_color),
                        member,
                        value.origin_file,
                        value.origin_range.start_line,
                        value.caller,
                        value.witness_steps,
                        if value.witness_steps == 1 { "" } else { "s" },
                    ));
                }
                CodeQueryResultValue::AbsentMemberWitness { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} ({} steps; {})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "absent member witness:",
                            use_color
                        ),
                        sanitize_terminal_text(&value.finding_id),
                        value.steps.len(),
                        value.witness_status.as_str(),
                    ));
                    if let Some(reason) = &value.unavailable_reason {
                        out.push_str(&format!("  {}\n", sanitize_terminal_text(reason)));
                    }
                    for step in &value.steps {
                        out.push_str(&format!(
                            "  {:?}: {}:{}:{}",
                            step.kind,
                            sanitize_terminal_text(&step.source.path),
                            step.source.range.start_line,
                            step.source.range.start_column,
                        ));
                        if let Some(target) = &step.target {
                            out.push_str(&format!(
                                " -> {}:{}:{}",
                                sanitize_terminal_text(&target.path),
                                target.range.start_line,
                                target.range.start_column,
                            ));
                        }
                        out.push('\n');
                    }
                }
                CodeQueryResultValue::FlowEndpoint { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let id = sanitize_terminal_text(&value.id);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} ({:?}; {:?}; {}{})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "flow endpoint:", use_color),
                        paint(Style::new().bold(), &id, use_color),
                        value.reachability,
                        value.certainty,
                        value.status.label(),
                        if value.ambiguous { "; ambiguous" } else { "" },
                    ));
                }
                CodeQueryResultValue::FlowWitness { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let id = sanitize_terminal_text(&value.id);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} ({} step{}{})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "flow witness:", use_color),
                        paint(Style::new().bold(), &id, use_color),
                        value.steps.len(),
                        if value.steps.len() == 1 { "" } else { "s" },
                        if value.truncated { "; truncated" } else { "" },
                    ));
                }
                CodeQueryResultValue::TaintFinding { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let id = sanitize_terminal_text(&value.id);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} ({} label{}; {} origin{}; {} witness{})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "taint finding:", use_color),
                        paint(Style::new().bold(), &id, use_color),
                        value.reached_labels.len(),
                        if value.reached_labels.len() == 1 {
                            ""
                        } else {
                            "s"
                        },
                        value.origins.len(),
                        if value.origins.len() == 1 { "" } else { "s" },
                        value.witnesses.len(),
                        if value.witnesses.len() == 1 { "" } else { "es" },
                    ));
                }
                CodeQueryResultValue::File { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}\n  {} {}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        paint(Style::new().fg(Color::Blue), "language:", use_color),
                        value.language
                    ));
                }
                CodeQueryResultValue::ReferenceSite { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let target = sanitize_terminal_text(&value.target.fq_name);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} ({})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "reference:", use_color),
                        paint(Style::new().bold(), &target, use_color),
                        value.proof
                    ));
                }
                CodeQueryResultValue::CallSite { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let caller = sanitize_terminal_text(&value.caller.fq_name);
                    let callee = sanitize_terminal_text(value.callee.as_ref().map_or(
                        value.target_fq_name.as_deref().unwrap_or("<unresolved>"),
                        |callee| callee.fq_name.as_str(),
                    ));
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} -> {} ({})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "call:", use_color),
                        paint(Style::new().bold(), &caller, use_color),
                        paint(Style::new().bold(), &callee, use_color),
                        value.proof
                    ));
                }
                CodeQueryResultValue::ExpressionSite { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let text = sanitize_terminal_text(&value.text);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} `{}` ({})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "call input:", use_color),
                        text,
                        value.input_kind
                    ));
                }
                CodeQueryResultValue::JsxAttributeValue { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let text = sanitize_terminal_text(&value.text);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} `{}` ({}; {})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "JSX attribute value:",
                            use_color
                        ),
                        text,
                        value.element_identity,
                        value.coverage
                    ));
                }
                CodeQueryResultValue::FieldWriteValue { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let text = sanitize_terminal_text(&value.text);
                    let member = sanitize_terminal_text(&value.member_target.fq_name);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} `{}` -> {} ({}; {})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "field write value:",
                            use_color
                        ),
                        text,
                        member,
                        value.proof,
                        value.coverage,
                    ));
                }
                CodeQueryResultValue::RuntimeKeyedReadValue { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let text = sanitize_terminal_text(&value.text);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} `{}` ({}; {}; {})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "keyed read value:", use_color),
                        text,
                        value.outcome,
                        value.proof,
                        value.completeness,
                    ));
                }
                CodeQueryResultValue::ReceiverAnalysis { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let text = sanitize_terminal_text(&value.text);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} `{}` ({})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "receiver analysis:",
                            use_color
                        ),
                        text,
                        value.outcome
                    ));
                    for detail in value.render_detail_lines() {
                        out.push_str(&format!("  {}\n", sanitize_terminal_text(&detail)));
                    }
                }
                CodeQueryResultValue::MemberTargetAnalysis { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} target{} ({}; {})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.receiver_range.start_line,
                        value.receiver_range.start_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "member target analysis:",
                            use_color
                        ),
                        value.member_targets.len(),
                        if value.member_targets.len() == 1 {
                            ""
                        } else {
                            "s"
                        },
                        value.outcome,
                        value.coverage,
                    ));
                }
                CodeQueryResultValue::MemberSelection { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let member = sanitize_terminal_text(&value.member);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} `{}` {} ({}; {} selected of {} candidate{})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "member selection:", use_color),
                        member,
                        value.outcome,
                        value.coverage,
                        value.selected_count,
                        value.candidate_count,
                        if value.candidate_count == 1 { "" } else { "s" },
                    ));
                }
                CodeQueryResultValue::CandidateHop { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let from = value
                        .from
                        .as_ref()
                        .map(|unit| sanitize_terminal_text(&unit.fq_name))
                        .unwrap_or_else(|| "<unlocatable>".to_string());
                    let to = value
                        .to
                        .as_ref()
                        .map(|unit| sanitize_terminal_text(&unit.fq_name))
                        .unwrap_or_else(|| "<unlocatable>".to_string());
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} hop {}: {} -> {} ({})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "candidate hop:", use_color),
                        value.hop,
                        from,
                        to,
                        value.relation,
                    ));
                }
                CodeQueryResultValue::DispatchOutcome { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {}; coverage {}; calls {}; targets {}{}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "dispatch outcome:", use_color),
                        value.outcome,
                        value.coverage,
                        value.call_site_count,
                        value.target_count,
                        if value.targets_truncated {
                            " (truncated)"
                        } else {
                            ""
                        },
                    ));
                }
                CodeQueryResultValue::DispatchTarget { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let target = value.target_declaration.as_ref().map_or_else(
                        || sanitize_terminal_text(&value.target_path),
                        |unit| sanitize_terminal_text(&unit.fq_name),
                    );
                    out.push_str(&format!(
                        "{}\n  {} #{} {} -> {} ({}; {}; coverage {})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        paint(Style::new().fg(Color::Blue), "dispatch target:", use_color),
                        value.ordinal,
                        value.boundary_kind.unwrap_or("candidate"),
                        target,
                        value.dispatch,
                        value.proof,
                        value.coverage,
                    ));
                }
                CodeQueryResultValue::MemberFamily { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {}{}; {}; coverage {}; overrides {}; implements {}; overridden_by {}; implemented_by {}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "member family:", use_color),
                        value.outcome,
                        value
                            .reason
                            .map(|reason| format!(" ({reason})"))
                            .unwrap_or_default(),
                        value.capability,
                        value.coverage,
                        value.overrides_count,
                        value.implements_count,
                        value.overridden_by_count,
                        value.implemented_by_count,
                    ));
                }
                CodeQueryResultValue::MemberFamilyEdge { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let source = value.source.as_ref().map_or_else(
                        || sanitize_terminal_text(&value.member_id),
                        |unit| sanitize_terminal_text(&unit.fq_name),
                    );
                    let target = value.target.as_ref().map_or_else(
                        || sanitize_terminal_text(&value.target_id),
                        |unit| sanitize_terminal_text(&unit.fq_name),
                    );
                    out.push_str(&format!(
                        "{}\n  {} #{} {} {} {} (depth {}; {}; coverage {})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        paint(Style::new().fg(Color::Blue), "family edge:", use_color),
                        value.ordinal,
                        source,
                        value.relation,
                        target,
                        value.hierarchy_depth,
                        value.proof,
                        value.coverage,
                    ));
                }
                CodeQueryResultValue::PythonHierarchyFact { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let root = value.root.as_ref().map_or_else(
                        || sanitize_terminal_text(&value.root_id),
                        |declaration| sanitize_terminal_text(&declaration.fq_name),
                    );
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} {}: {} (coverage {})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "Python hierarchy:", use_color),
                        value.fact_kind,
                        root,
                        value.outcome,
                        value.coverage,
                    ));
                    if let Some(reason) = value.reason {
                        out.push_str(&format!("  reason: {reason}\n"));
                    }
                    if let Some(ordinal) = value.ordinal {
                        out.push_str(&format!("  ordinal: {ordinal}\n"));
                    }
                    if let Some(base) = &value.base_spelling {
                        out.push_str(&format!(
                            "  base: {} ({})\n",
                            sanitize_terminal_text(base),
                            value.base_resolution.unwrap_or("unresolved")
                        ));
                    }
                    if let Some(member) = &value.member_name {
                        let owner = value
                            .owner
                            .as_ref()
                            .map_or("unknown owner", |owner| owner.display_name());
                        out.push_str(&format!(
                            "  member: {} on {} at MRO rank {:?}\n",
                            sanitize_terminal_text(member),
                            sanitize_terminal_text(owner),
                            value.mro_rank,
                        ));
                    }
                    if let Some(target) = &value.target {
                        out.push_str(&format!(
                            "  target: {}\n",
                            sanitize_terminal_text(target.display_name())
                        ));
                    }
                }
                CodeQueryResultValue::ReceiverOutcome { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let site_id = sanitize_terminal_text(&value.site_id);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} {} ({}; {} candidate{})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "receiver outcome:", use_color),
                        value.analysis_kind,
                        value.outcome,
                        value.coverage,
                        value.candidate_count,
                        if value.candidate_count == 1 { "" } else { "s" },
                    ));
                    out.push_str(&format!("  site {site_id}\n"));
                    if let Some(reason) = value.reason {
                        out.push_str(&format!("  reason: {reason}\n"));
                    }
                    if let Some(limit) = value.limit {
                        out.push_str(&format!("  limit: {limit}\n"));
                    }
                    if let Some(unsupported) = value.semantic_unsupported {
                        out.push_str(&format!("  semantic unsupported: {unsupported}\n"));
                    }
                }
                CodeQueryResultValue::ReceiverEvidence { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let site_id = sanitize_terminal_text(&value.site_id);
                    out.push_str(&format!(
                        "{}\n  {} {} #{} ({}; {})\n  site {}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        paint(
                            Style::new().fg(Color::Blue),
                            "receiver evidence:",
                            use_color
                        ),
                        value.evidence_kind,
                        value.ordinal,
                        value.proof,
                        value.completeness,
                        site_id,
                    ));
                    if let Some(declaration) = &value.declaration_fq_name {
                        out.push_str(&format!(
                            "  declaration: {}\n",
                            sanitize_terminal_text(declaration)
                        ));
                    }
                    if let Some(factory_id) = &value.factory_id {
                        out.push_str(&format!(
                            "  factory: {}\n",
                            sanitize_terminal_text(factory_id)
                        ));
                    }
                }
                CodeQueryResultValue::PointsToCandidate { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let site_id = sanitize_terminal_text(&value.site_id);
                    let object_id = value
                        .object_id
                        .as_deref()
                        .map(sanitize_terminal_text)
                        .unwrap_or_else(|| "none".to_string());
                    let program_point_id = value
                        .program_point_id
                        .as_deref()
                        .map(sanitize_terminal_text)
                        .unwrap_or_else(|| "unmapped".to_string());
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} #{} (object {}; cardinality {}; proof {}; completeness {}; coverage {})\n  site {}; point {}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "points-to candidate:",
                            use_color
                        ),
                        value.candidate_index,
                        object_id,
                        value.object_cardinality.unwrap_or("unknown"),
                        value.proof,
                        value.completeness,
                        value.coverage,
                        site_id,
                        program_point_id,
                    ));
                }
                CodeQueryResultValue::CallShape { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let site_id = sanitize_terminal_text(&value.site_id);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} ({}; {} group{})\n  site {}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "call shape:", use_color),
                        value.call_kind,
                        value.coverage,
                        value.group_count,
                        if value.group_count == 1 { "" } else { "s" },
                        site_id,
                    ));
                }
                CodeQueryResultValue::CallResult { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} #{} value={} ({}; {})\n  call {}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "call result:", use_color),
                        value.ordinal,
                        value.value_id,
                        value.proof,
                        value.completeness,
                        sanitize_terminal_text(&value.call_id),
                    ));
                }
                CodeQueryResultValue::CallArgumentGroup { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let site_id = sanitize_terminal_text(&value.site_id);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} #{} {} ({} argument{})\n  site {}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "argument group:", use_color),
                        value.group_index,
                        value.kind,
                        value.argument_count,
                        if value.argument_count == 1 { "" } else { "s" },
                        site_id,
                    ));
                }
                CodeQueryResultValue::CallArgument { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let group_id = sanitize_terminal_text(&value.group_id);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} #{}{}{}\n  group {}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "argument:", use_color),
                        value.argument_index,
                        value
                            .name
                            .as_deref()
                            .map(|name| format!(" name={}", sanitize_terminal_text(name)))
                            .unwrap_or_default(),
                        if value.spread { " spread" } else { "" },
                        group_id,
                    ));
                }
                CodeQueryResultValue::CallBinding { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let site_id = sanitize_terminal_text(&value.site_id);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} {}{}{}\n  site {}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "call binding:", use_color),
                        value.binding_kind.unwrap_or("terminal"),
                        value.mapping,
                        value
                            .formal_name
                            .as_deref()
                            .map(|name| format!(" formal={}", sanitize_terminal_text(name)))
                            .unwrap_or_default(),
                        value
                            .reason
                            .map(|reason| format!(" reason={reason}"))
                            .unwrap_or_default(),
                        site_id,
                    ));
                }
                CodeQueryResultValue::CallEffect { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let site_id = sanitize_terminal_text(&value.site_id);
                    let effect = value
                        .effect_id
                        .as_deref()
                        .map(sanitize_terminal_text)
                        .unwrap_or_else(|| "no declared effect".to_owned());
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} {} {}{}\n  site {}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "call effect:", use_color),
                        effect,
                        value.derivation,
                        value.coverage,
                        value
                            .certainty
                            .map(|certainty| format!(" {certainty}"))
                            .unwrap_or_default(),
                        site_id,
                    ));
                }
                CodeQueryResultValue::CallResultObligation { value } => {
                    out.push_str(&format!(
                        "{}:{}:{}\n  result obligation: {} {} ({})\n  site {}\n",
                        sanitize_terminal_text(&value.path),
                        value.range.start_line,
                        value.range.start_column,
                        value.obligation_kind.unwrap_or("unavailable"),
                        value.result_use,
                        value.coverage,
                        sanitize_terminal_text(&value.site_id),
                    ));
                }
                CodeQueryResultValue::CallResultContract { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let site_id = sanitize_terminal_text(&value.site_id);
                    let contract = match (
                        value.result_ordinal,
                        value.condition_result_ordinal,
                        value.predicate,
                    ) {
                        (Some(result), Some(condition), Some(predicate)) => {
                            format!("result #{result} requires result #{condition} {predicate}")
                        }
                        _ => "no declared result contract".to_owned(),
                    };
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} ({})\n  site {}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "call result contract:",
                            use_color
                        ),
                        contract,
                        value.coverage,
                        site_id,
                    ));
                }
                CodeQueryResultValue::ResultSubjectUse { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&paint(
                        Style::new().fg(Color::Cyan).bold(),
                        &path,
                        use_color,
                    ));
                    if let Some(range) = value.receiver_range {
                        out.push_str(&format!(":{}:{}", range.start_line, range.start_column));
                    }
                    out.push_str(&format!(
                        "\n  result subject use: {} [proof={}; completeness={}]\n  subject {}\n",
                        value.outcome.label(),
                        value.proof,
                        value.completeness,
                        sanitize_terminal_text(value.subject_id.as_deref().unwrap_or("unproven")),
                    ));
                    if let Some(reason) = value.reason {
                        out.push_str(&format!("  reason {}\n", sanitize_terminal_text(reason)));
                    }
                }
                CodeQueryResultValue::ResultContractUse { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let operation =
                        sanitize_terminal_text(value.member.as_deref().unwrap_or(value.use_kind));
                    let acquisition_id = sanitize_terminal_text(&value.acquisition_id);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} [{}; {}; {}; {}]\n  acquisition {}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "result contract use:",
                            use_color
                        ),
                        paint(Style::new().bold(), &operation, use_color),
                        value.timing,
                        value.applicability,
                        value.guard,
                        value.coverage,
                        acquisition_id,
                    ));
                }
                CodeQueryResultValue::ResultContractFailureUse { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let acquisition_id = sanitize_terminal_text(&value.acquisition_id);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} [{}; {}; {}]\n  acquisition {}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "result contract failure use:",
                            use_color
                        ),
                        value.consumer,
                        value.failure_provenance,
                        value.proof,
                        value.coverage,
                        acquisition_id,
                    ));
                }
                CodeQueryResultValue::NilnessOperation { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} {} [{}; {}; {}]\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "nilness operation:",
                            use_color
                        ),
                        value.use_kind,
                        value.fact,
                        value.origin,
                        value.proof,
                        value.coverage,
                    ));
                }
                CodeQueryResultValue::SwitchCoverage { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} {} [{}; {}]\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "switch coverage:", use_color),
                        value.kind,
                        value.verdict,
                        value.proof,
                        value.reason.unwrap_or(value.selector_domain),
                    ));
                }
                CodeQueryResultValue::AssignmentRelation { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} {} [{}; {}; {}]\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "assignment relation:",
                            use_color
                        ),
                        value.relation_kind,
                        value.storage_kind,
                        value.verdict,
                        value.proof,
                        value.reason.unwrap_or(value.coverage),
                    ));
                }
                CodeQueryResultValue::BranchRelation { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} {} [{}; {}]\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "branch relation:", use_color),
                        value.relation,
                        value.verdict,
                        value.orientation.unwrap_or("unspecified"),
                        value.reason.unwrap_or("complete"),
                    ));
                }
                CodeQueryResultValue::ValueTransfer { value } => {
                    let site = value.selected_port.site.as_ref();
                    let path =
                        sanitize_terminal_text(site.map_or("<unknown location>", |s| &s.file));
                    out.push_str(&paint(
                        Style::new().fg(Color::Cyan).bold(),
                        &path,
                        use_color,
                    ));
                    if let Some(range) = site.and_then(|site| site.range) {
                        out.push_str(&format!(":{}:{}", range.start_line, range.start_column));
                    }
                    out.push_str(&format!(
                        "\n  {} {} {} [{}; {}]\n",
                        paint(Style::new().fg(Color::Blue), "value transfer:", use_color),
                        value.direction.label(),
                        value.port.label(),
                        if value.complete {
                            "complete"
                        } else {
                            "partial"
                        },
                        value.feasibility.label()
                    ));
                    for line in value.text_lines() {
                        out.push_str(&format!("    {}\n", sanitize_terminal_text(&line)));
                    }
                    let mut conditions = String::new();
                    render_guarded_conditions(
                        &mut conditions,
                        &value.guards,
                        &value.alternatives,
                        &|text| sanitize_terminal_text(text).into(),
                    );
                    for line in conditions.lines() {
                        out.push_str(&format!("  {line}\n"));
                    }
                }
                CodeQueryResultValue::ContractCase { value } => {
                    let path = sanitize_terminal_text(
                        value.exit.file.as_deref().unwrap_or("<unknown location>"),
                    );
                    out.push_str(&paint(
                        Style::new().fg(Color::Cyan).bold(),
                        &path,
                        use_color,
                    ));
                    if let Some(range) = value.exit.range {
                        out.push_str(&format!(":{}:{}", range.start_line, range.start_column));
                    }
                    out.push_str(&format!(
                        "\n  {} {} [{}; {}]\n",
                        paint(Style::new().fg(Color::Blue), "contract case:", use_color),
                        value.kind.label(),
                        if value.complete {
                            "complete"
                        } else {
                            "partial"
                        },
                        value.feasibility.label()
                    ));
                    if let Some(outcome) = &value.outcome {
                        out.push_str(&format!(
                            "    outcome: {} [{}; {}]\n",
                            sanitize_terminal_text(&outcome.written),
                            outcome.constructor.variant.label(),
                            outcome.constructor.identity.label(),
                        ));
                    } else {
                        out.push_str("    outcome: none\n");
                    }
                    for operand in &value.operands {
                        let flow = match operand.open_reason {
                            Some(reason) if operand.flow.label() == "open" => {
                                format!("open:{}", reason.label())
                            }
                            _ => operand.flow.label().to_owned(),
                        };
                        out.push_str(&format!(
                            "    operand {}: {} [{}; {}]\n",
                            operand.index,
                            sanitize_terminal_text(&operand.written),
                            operand.leaf.label(),
                            flow,
                        ));
                    }
                    out.push_str(&format!("    origin: {}", value.origin.kind.label()));
                    if let Some(path) = &value.origin.macro_path {
                        out.push_str(&format!(" macro_path={}", sanitize_terminal_text(path)));
                    }
                    if let Some(index) = value.origin.try_operand {
                        out.push_str(&format!(" try_operand={index}"));
                    }
                    if !value.origin.predicate.is_empty() {
                        out.push_str(&format!(" predicate={:?}", value.origin.predicate));
                    }
                    out.push('\n');
                    for line in value.state_lines() {
                        out.push_str(&format!("    {}\n", sanitize_terminal_text(&line)));
                    }
                    // Shared guards and the folded arms' route-specific guards, in
                    // the guarded-path form, indented under this row's details.
                    let mut conditions = String::new();
                    render_guarded_conditions(
                        &mut conditions,
                        &value.guards,
                        &value.alternatives,
                        &|text| sanitize_terminal_text(text).into(),
                    );
                    for line in conditions.lines() {
                        out.push_str(&format!("  {line}\n"));
                    }
                    let mut open = value
                        .open
                        .iter()
                        .map(|frontier| {
                            serde_json::to_value(frontier.kind)
                                .expect("open kind serializes")
                                .as_str()
                                .expect("open kind is a string")
                                .to_owned()
                        })
                        .collect::<Vec<_>>();
                    open.sort_unstable();
                    open.dedup();
                    out.push_str(&format!("    open: [{}]\n", open.join(", ")));
                }
                CodeQueryResultValue::GuardedPath { value } => {
                    let path = sanitize_terminal_text(
                        value.event.file.as_deref().unwrap_or("<unknown location>"),
                    );
                    out.push_str(&paint(
                        Style::new().fg(Color::Cyan).bold(),
                        &path,
                        use_color,
                    ));
                    if let Some(range) = value.event.range {
                        out.push_str(&format!(":{}:{}", range.start_line, range.start_column));
                    }
                    out.push_str(&format!(
                        "\n  {} {} {} [{}; {}]\n",
                        paint(Style::new().fg(Color::Blue), "guarded path:", use_color),
                        value.direction.label(),
                        value.event.kind.label(),
                        if value.complete {
                            "complete"
                        } else {
                            "partial"
                        },
                        value.feasibility.label(),
                    ));
                    render_guarded_path_details(&mut out, value, &|text| {
                        sanitize_terminal_text(text).into()
                    });
                }
                CodeQueryResultValue::LoopRelation { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} [{}]\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "loop relation:", use_color),
                        value.loop_kind,
                        value.verdict,
                    ));
                }
                CodeQueryResultValue::FailureHandlerState { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} [{}; {}]\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "failure handler:", use_color),
                        value.verdict,
                        value.proof,
                        value.reason.unwrap_or(value.coverage),
                    ));
                }
                CodeQueryResultValue::StatementReachability { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} [{}]\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "statement reachability:",
                            use_color
                        ),
                        value.statement_kind,
                        value.verdict,
                    ));
                }
                CodeQueryResultValue::PendingCleanupFlow { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let source = sanitize_terminal_text(&value.source.id);
                    let target = sanitize_terminal_text(&value.target.id);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} {} {} -> {} [{}; {}; {}]{}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "pending cleanup flow:",
                            use_color
                        ),
                        value.cleanup_kind,
                        value.pending_kind,
                        paint(Style::new().bold(), &source, use_color),
                        paint(Style::new().bold(), &target, use_color),
                        value.verdict,
                        value.proof,
                        value.coverage,
                        value
                            .reason
                            .as_ref()
                            .map_or_else(String::new, |reason| format!("; {reason}")),
                    ));
                }
                CodeQueryResultValue::DetachedTaskTransfer { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} {} [{}; {}]\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "detached task transfer:",
                            use_color
                        ),
                        value.role,
                        value.proof,
                        value.coverage,
                        value.reason.unwrap_or(value.timing),
                    ));
                }
                CodeQueryResultValue::ProcedureEffect { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let name = sanitize_terminal_text(&value.procedure_name);
                    let effect = value
                        .effect_id
                        .as_deref()
                        .map(sanitize_terminal_text)
                        .unwrap_or_else(|| "no declared effect".to_owned());
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} {} {} {}{}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "procedure effect:", use_color),
                        paint(Style::new().bold(), &name, use_color),
                        effect,
                        value.derivation,
                        value.coverage,
                        value
                            .witness_chain
                            .as_deref()
                            .map(|chain| format!("\n  witness {}", sanitize_terminal_text(chain)))
                            .unwrap_or_default(),
                    ));
                }
                CodeQueryResultValue::OverloadSelection { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} considered={} applicable={} inapplicable={} unknown={}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "overload selection:", use_color),
                        value.resolution,
                        value.considered_count,
                        value.applicable_count,
                        value.inapplicable_count,
                        value.unknown_count,
                    ));
                }
                CodeQueryResultValue::CallableApplicability { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} #{} {}{}{}{}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "callable applicability:",
                            use_color
                        ),
                        value.ordinal,
                        value.verdict,
                        value
                            .reason
                            .map(|reason| format!(" {reason}"))
                            .unwrap_or_default(),
                        value
                            .tier
                            .map(|tier| format!(" tier={tier}"))
                            .unwrap_or_default(),
                        if value.selected { " selected" } else { "" },
                    ));
                }
                CodeQueryResultValue::LiteralOccurrence { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let identity = value
                        .identity
                        .as_deref()
                        .map(sanitize_terminal_text)
                        .unwrap_or_else(|| "incomplete".to_owned());
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {}={} (coverage={}; trivial={})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "literal occurrence:",
                            use_color
                        ),
                        value.kind,
                        identity,
                        value.coverage,
                        value.trivial,
                    ));
                }
                CodeQueryResultValue::CallableSignature { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let fq_name = sanitize_terminal_text(&value.declaration.fq_name);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} [{}; {}] arity={} generics={}{}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "callable signature:",
                            use_color
                        ),
                        fq_name,
                        value.role,
                        value.coverage,
                        match (value.required_arity, value.total_arity) {
                            (Some(required), Some(total)) if required == total =>
                                format!("{total}"),
                            (Some(required), Some(total)) => format!("{required}..{total}"),
                            _ => "unrecorded".to_owned(),
                        },
                        value.generic_arity,
                        value
                            .receiver_contract
                            .map(|contract| format!(" receiver={contract}"))
                            .unwrap_or_default(),
                    ));
                }
                CodeQueryResultValue::CallableMetrics { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let fq_name = sanitize_terminal_text(&value.declaration.fq_name);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} [{}; {}] nesting={} complexity={} span={}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "callable metrics:", use_color),
                        fq_name,
                        value.language,
                        value.coverage,
                        value
                            .max_nesting
                            .map_or_else(|| "unknown".to_owned(), |metric| metric.to_string()),
                        value
                            .cognitive_complexity
                            .map_or_else(|| "unknown".to_owned(), |metric| metric.to_string()),
                        value
                            .owned_body_span_lines
                            .map_or_else(|| "unknown".to_owned(), |metric| metric.to_string()),
                    ));
                }
                CodeQueryResultValue::SignatureParameter { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let label = sanitize_terminal_text(&value.label);
                    let signature_id = sanitize_terminal_text(&value.signature_id);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} #{} {}{}\n  signature {}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "parameter:", use_color),
                        value.parameter_index,
                        label,
                        value
                            .declared_type
                            .as_deref()
                            .map(|declared| format!(" type={}", sanitize_terminal_text(declared)))
                            .unwrap_or_default(),
                        signature_id,
                    ));
                }
                CodeQueryResultValue::DecoratedParameter { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let parameter_id = sanitize_terminal_text(&value.parameter_id);
                    let decorator_id = value
                        .decorator_id
                        .as_deref()
                        .map(sanitize_terminal_text)
                        .unwrap_or_else(|| "unknown".to_owned());
                    let decorator_name = sanitize_terminal_text(&value.decorator_name);
                    let owner_id = value
                        .owner_id
                        .as_deref()
                        .map(sanitize_terminal_text)
                        .unwrap_or_else(|| "unknown".to_owned());
                    let procedure_id = value
                        .procedure_id
                        .as_deref()
                        .map(sanitize_terminal_text)
                        .unwrap_or_else(|| "unknown".to_owned());
                    let value_id = value
                        .value_id
                        .as_deref()
                        .map(sanitize_terminal_text)
                        .unwrap_or_else(|| "unknown".to_owned());
                    let ordinal = value
                        .parameter_ordinal
                        .map_or_else(|| "unknown".to_owned(), |ordinal| ordinal.to_string());
                    let port_id = value
                        .port_id
                        .as_deref()
                        .map(sanitize_terminal_text)
                        .unwrap_or_else(|| "unknown".to_owned());
                    let local_name = value
                        .local_name
                        .as_deref()
                        .map(sanitize_terminal_text)
                        .unwrap_or_else(|| "unknown".to_owned());
                    let imported_name = value
                        .imported_name
                        .as_deref()
                        .map(sanitize_terminal_text)
                        .unwrap_or_else(|| "unknown".to_owned());
                    let module = value
                        .module
                        .as_deref()
                        .map(sanitize_terminal_text)
                        .unwrap_or_else(|| "unknown".to_owned());
                    let reason = value
                        .reason
                        .as_deref()
                        .map(|reason| format!(" reason={}", sanitize_terminal_text(reason)))
                        .unwrap_or_default();
                    out.push_str(&format!(
                        "{}:{}:{}-{}:{}\n  {} {} decorator={} at {}:{}-{}:{}\n  owner={} procedure={} value={} ordinal={} port={} module={} imported={} local={} binding={} boundary={} completion={} coverage={} terminal={}{}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        value.range.end_line,
                        value.range.end_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "decorated parameter:",
                            use_color,
                        ),
                        paint(Style::new().bold(), &parameter_id, use_color),
                        decorator_name,
                        value.decorator_range.start_line,
                        value.decorator_range.start_column,
                        value.decorator_range.end_line,
                        value.decorator_range.end_column,
                        owner_id,
                        procedure_id,
                        value_id,
                        ordinal,
                        port_id,
                        module,
                        imported_name,
                        local_name,
                        value.binding_status,
                        value.boundary,
                        value.completion,
                        value.coverage,
                        value.terminal,
                        reason,
                    ));
                    out.push_str(&format!("  decorator id={}\n", decorator_id));
                }
                CodeQueryResultValue::Occurrence { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let spelling = sanitize_terminal_text(
                        value
                            .decoded_spelling
                            .as_deref()
                            .unwrap_or(&value.raw_spelling),
                    );
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} `{}` ({}; {}; {})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "occurrence:", use_color),
                        paint(Style::new().bold(), &spelling, use_color),
                        value.class,
                        value.role,
                        value.namespace,
                    ));
                    for detail in value.target.render_detail_lines() {
                        out.push_str(&format!("  {}\n", sanitize_terminal_text(&detail)));
                    }
                }
                CodeQueryResultValue::LexicalScope { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} #{} ({})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "lexical scope:", use_color),
                        value.index,
                        value.kind.unwrap_or("file"),
                    ));
                    if let Some(parent) = value.parent_index {
                        out.push_str(&format!("  inside scope #{parent}\n"));
                    }
                }
                CodeQueryResultValue::Binding { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let name = sanitize_terminal_text(&value.name);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} `{}` ({}; {}){}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "binding:", use_color),
                        paint(Style::new().bold(), &name, use_color),
                        value.kind,
                        value.hoisting,
                        if value.shadowed { " shadowed" } else { "" },
                    ));
                    out.push_str(&format!(
                        "  declared in scope #{}\n",
                        value.declaring_scope_index
                    ));
                }
                CodeQueryResultValue::ResolutionCandidate { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let name = sanitize_terminal_text(value.candidate.name());
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} `{}` ({}; {}; {})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "candidate:", use_color),
                        paint(Style::new().bold(), &name, use_color),
                        value.tier.unwrap_or("unattributed"),
                        value.outcome,
                        value.candidate.label(),
                    ));
                    if let Some(reason) = value.rejection_reason {
                        out.push_str(&format!("  rejected: {reason}\n"));
                    }
                    out.push_str(&format!(
                        "  boundary {}, trace {}\n",
                        value.boundary, value.trace_completeness
                    ));
                }
                CodeQueryResultValue::GenerationSite { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} ({}) generates {} declaration(s)\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "generation site:", use_color),
                        value.kind,
                        value.input,
                        value.generated_count,
                    ));
                    for generated in &value.generated {
                        let name = sanitize_terminal_text(&generated.fq_name);
                        out.push_str(&format!(
                            "  -> {name} (named at line {})\n",
                            generated.argument_range.start_line
                        ));
                    }
                }
                CodeQueryResultValue::Export { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let name = sanitize_terminal_text(&value.exported_name);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} ({})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "export:", use_color),
                        paint(Style::new().bold(), &name, use_color),
                        value.form,
                    ));
                    if let Some(target) = &value.target_fq_name {
                        let target = sanitize_terminal_text(target);
                        out.push_str(&format!("  -> {target}\n"));
                    }
                }
                CodeQueryResultValue::DeclarationState { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let name = sanitize_terminal_text(&value.fq_name);
                    out.push_str(&format!(
                        "{}\n  {} {} ({}; {})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        paint(
                            Style::new().fg(Color::Blue),
                            "declaration state:",
                            use_color
                        ),
                        paint(Style::new().bold(), &name, use_color),
                        value.unit_kind,
                        value.origin,
                    ));
                    if value.declaration_only {
                        out.push_str("  declaration-only\n");
                    }
                    if value.config_gated {
                        out.push_str("  config-gated\n");
                    }
                }
                CodeQueryResultValue::ReferenceEdge { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let target = sanitize_terminal_text(&value.target.fq_name);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} -> {} ({}; {}; {})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "edge:", use_color),
                        paint(Style::new().bold(), &target, use_color),
                        value.provenance,
                        value.proof,
                        value.usage_kind,
                    ));
                    out.push_str(&format!(
                        "  kind known={:?}, undecided={:?}, site {}, relation {}, generation {}\n",
                        value.reference_facets.known,
                        value.reference_facets.undecided,
                        value.site_class,
                        value.owner_relation,
                        value.generation,
                    ));
                }
                CodeQueryResultValue::QualifiedPath { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} segments\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "qualified path:", use_color),
                        value.segment_count,
                    ));
                }
                CodeQueryResultValue::PathSegment { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let text = sanitize_terminal_text(&value.text);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} #{} `{}`\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "path segment:", use_color),
                        value.ordinal,
                        paint(Style::new().bold(), &text, use_color),
                    ));
                    if let Some(status) = value.resolution_status {
                        out.push_str(&format!("  resolves: {status}\n"));
                    }
                }
                CodeQueryResultValue::StateEvent { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} {}{}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "state event:", use_color),
                        paint(Style::new().bold(), value.event_class, use_color),
                        value.subject,
                        match &value.member {
                            Some(member) => format!(".{}", sanitize_terminal_text(member)),
                            None => String::new(),
                        },
                    ));
                    out.push_str(&format!(
                        "  point {}, {}\n",
                        value.program_point, value.completeness
                    ));
                }
                CodeQueryResultValue::BindingInitializerCall { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} ({})\n  establishment {}, site_ast_id {}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "binding initializer call",
                            use_color
                        ),
                        value.initializer_role,
                        sanitize_terminal_text(&value.establishment_event_id),
                        sanitize_terminal_text(&value.site_ast_id),
                    ));
                }
                CodeQueryResultValue::FieldWrite { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} ({}, {})\n  in {}, strong update {}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "field write:", use_color),
                        sanitize_terminal_text(&value.member_fq_name),
                        value.proof,
                        value.completeness,
                        sanitize_terminal_text(&value.enclosing),
                        value.strong_update,
                    ));
                }
                CodeQueryResultValue::FieldRead { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} ({}, {})\n  in {}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "field read:", use_color),
                        sanitize_terminal_text(&value.member_fq_name),
                        value.proof,
                        value.completeness,
                        sanitize_terminal_text(&value.enclosing),
                    ));
                }
                CodeQueryResultValue::RewritePath { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} ({}) {}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "rewrite path:", use_color),
                        paint(Style::new().bold(), value.outcome, use_color),
                        value.domain,
                        sanitize_terminal_text(&value.origin_specifier),
                    ));
                    out.push_str(&format!(
                        "  {} of {} steps\n",
                        value.step_count, value.declared_bound
                    ));
                    if !value.witness.is_empty() {
                        out.push_str(&format!(
                            "  cycle witness: {}\n",
                            sanitize_terminal_text(&value.witness.join(" -> "))
                        ));
                    }
                }
                CodeQueryResultValue::SourceSet { value } => {
                    let path = sanitize_terminal_text(&value.build_file);
                    let name = sanitize_terminal_text(&value.name);
                    out.push_str(&format!(
                        "{}\n  {} {} ({})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        paint(Style::new().fg(Color::Blue), "source set:", use_color),
                        paint(Style::new().bold(), &name, use_color),
                        value.completeness,
                    ));
                }
                CodeQueryResultValue::BuildTarget { value } => {
                    let path = sanitize_terminal_text(&value.build_file);
                    let name = sanitize_terminal_text(&value.name);
                    out.push_str(&format!(
                        "{}\n  {} {} ({})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        paint(Style::new().fg(Color::Blue), "build target:", use_color),
                        paint(Style::new().bold(), &name, use_color),
                        value.completeness,
                    ));
                }
                CodeQueryResultValue::FileTargetOwnership { value } => {
                    out.push_str(&format!(
                        "{}\n  {} {}\n",
                        paint(
                            Style::new().fg(Color::Cyan).bold(),
                            &sanitize_terminal_text(&value.path),
                            use_color
                        ),
                        paint(Style::new().fg(Color::Blue), "file target:", use_color),
                        sanitize_terminal_text(&value.target_id),
                    ));
                }
                CodeQueryResultValue::BuildConfiguration { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let constraint = value
                        .constraint
                        .as_deref()
                        .map(sanitize_terminal_text)
                        .unwrap_or_else(|| "none".into());
                    out.push_str(&format!(
                        "{}\n  {} {}/{} {} (constraint {}; os {}, arch {})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        paint(
                            Style::new().fg(Color::Blue),
                            "build configuration:",
                            use_color
                        ),
                        sanitize_terminal_text(value.os.as_deref().unwrap_or("?")),
                        sanitize_terminal_text(value.arch.as_deref().unwrap_or("?")),
                        paint(Style::new().bold(), value.file_status, use_color),
                        constraint,
                        value.os_values.as_deref().unwrap_or(value.os_scope),
                        value.arch_values.as_deref().unwrap_or(value.arch_scope),
                    ));
                }
                CodeQueryResultValue::TopologyEdge { value } => {
                    let path = sanitize_terminal_text(&value.build_file);
                    let from = sanitize_terminal_text(&value.from_name);
                    let to = sanitize_terminal_text(&value.to_name);
                    out.push_str(&format!(
                        "{}\n  {} {} -> {} ({}, {})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        paint(Style::new().fg(Color::Blue), "topology edge:", use_color),
                        paint(Style::new().bold(), &from, use_color),
                        paint(Style::new().bold(), &to, use_color),
                        value.scope,
                        value.completeness,
                    ));
                }
                CodeQueryResultValue::ControlRelation { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} ({}, {})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "control relation:", use_color),
                        paint(Style::new().bold(), value.relation, use_color),
                        value.certainty,
                        value.exit_partition,
                    ));
                    out.push_str(&format!(
                        "  point {} -> point {}, {}\n",
                        value.source.range.start_line,
                        value.target.range.start_line,
                        value.completeness
                    ));
                }
                CodeQueryResultValue::LockHeld { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  lock: {} {} ({})\n",
                        path,
                        value.range.start_line,
                        value.range.start_column,
                        value.hold,
                        value.mode,
                        value.completeness
                    ));
                    out.push_str(&format!(
                        "  identity: {}\n",
                        sanitize_terminal_text(&value.lock.identity.display_identity())
                    ));
                    if let Some(cause) = &value.cause {
                        out.push_str(&format!(
                            "  cause {}\n",
                            sanitize_terminal_text(cause.kind.as_str())
                        ));
                    }
                }
                CodeQueryResultValue::Guard { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "guard:", use_color),
                        paint(Style::new().bold(), value.predicate, use_color),
                    ));
                    out.push_str(&format!(
                        "  true edge {}, false edge {} ({}, {})\n",
                        value.true_edge_id.as_deref().unwrap_or("none"),
                        value.false_edge_id.as_deref().unwrap_or("none"),
                        value.proof,
                        value.completeness,
                    ));
                }
                CodeQueryResultValue::DependencyEvidence { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}..{}\n  dependency: {} {} {} version={} source={} member={} scope={}\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.start_byte, value.end_byte,
                        sanitize_terminal_text(&value.ecosystem), sanitize_terminal_text(&value.package),
                        sanitize_terminal_text(&value.evidence_kind),
                        sanitize_terminal_text(value.exact_version.as_deref().or(value.version_requirement.as_deref()).unwrap_or("unresolved")),
                        sanitize_terminal_text(value.source.as_deref().unwrap_or("unspecified")),
                        sanitize_terminal_text(value.declared_by.as_deref().unwrap_or("unassociated")),
                        sanitize_terminal_text(&value.scope),
                    ));
                }
                CodeQueryResultValue::ConfigurationFact { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} {} ({}, {})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(
                            Style::new().fg(Color::Blue),
                            "configuration fact:",
                            use_color
                        ),
                        value.node_kind,
                        paint(Style::new().bold(), &value.route, use_color),
                        value.format,
                        value.completeness,
                    ));
                }
                CodeQueryResultValue::PythonRuleFact { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} (outcome={}; proof={}; completeness={})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "Python rule fact:", use_color),
                        paint(Style::new().bold(), value.relation, use_color),
                        value.outcome,
                        value.proof,
                        value.completeness,
                    ));
                    if let Some(reason) = &value.reason {
                        out.push_str(&format!("  reason: {}\n", sanitize_terminal_text(reason)));
                    }
                }
                CodeQueryResultValue::RustMarkerImpl { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let parameter = value.parameter.as_deref().map(sanitize_terminal_text);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} (parameter={:?}; stored={}; send_bound={}; sync_bound={}; completeness={})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "Rust marker impl:", use_color),
                        value.trait_kind, parameter, value.stored,
                        value.has_send_bound, value.has_sync_bound, value.completeness,
                    ));
                }
                CodeQueryResultValue::RustPointerFinding { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} (origin={}; access={}; cause={}; strength={}; bounds={}; proof={}; completeness={})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "Rust pointer finding:", use_color),
                        paint(Style::new().bold(), value.relation, use_color),
                        sanitize_terminal_text(&value.origin_id),
                        value.access_kind,
                        value.invalidation_cause.unwrap_or("none"),
                        value.strength,
                        value.bounds,
                        value.proof,
                        value.completeness,
                    ));
                    if let Some(reason) = &value.reason {
                        out.push_str(&format!("  reason: {}\n", sanitize_terminal_text(reason)));
                    }
                }
                CodeQueryResultValue::CrossDomain { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    let anchor = value.range.map_or(path.clone(), |range| {
                        format!("{path}:{}:{}", range.start_line, range.start_column)
                    });
                    out.push_str(&format!(
                        "{}\n  {} {} {}",
                        paint(Style::new().fg(Color::Cyan).bold(), &anchor, use_color),
                        paint(Style::new().fg(Color::Blue), "cross-domain:", use_color),
                        value.operator,
                        value.domain,
                    ));
                    if let Some(relation) = value.relation {
                        out.push_str(&format!(" {relation}"));
                    }
                    if let Some(binding) = value.binding {
                        out.push_str(&format!(" ({binding})"));
                    }
                    if let Some(key) = &value.key {
                        out.push_str(&format!(
                            " key {}",
                            paint(Style::new().bold(), &sanitize_terminal_text(key), use_color)
                        ));
                    }
                    if let Some(configuration) = &value.configuration {
                        out.push_str(&format!(
                            " -> {}:{}:{}",
                            sanitize_terminal_text(&configuration.path),
                            configuration.range.start_line,
                            configuration.range.start_column
                        ));
                    }
                    out.push('\n');
                }
                CodeQueryResultValue::FlowRelation { value } => {
                    let path = sanitize_terminal_text(&value.path);
                    out.push_str(&format!(
                        "{}:{}:{}\n  {} {} ({})\n",
                        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
                        value.range.start_line,
                        value.range.start_column,
                        paint(Style::new().fg(Color::Blue), "flow relation:", use_color),
                        paint(Style::new().bold(), value.relation, use_color),
                        value.certainty,
                    ));
                    out.push_str(&format!(
                        "  {} -> {}, {}\n",
                        value.source.event_class, value.target.event_class, value.completeness
                    ));
                }
            }
            if let Some(summary) = result.provenance_summary() {
                out.push_str(&format!("  {summary}\n"));
            }
        }
    }

    if let Some(status) = output.depth_bound_status {
        out.push_str(status.answer_text());
        out.push('\n');
    }

    for diagnostic in &output.diagnostics {
        let label = format!("{}:", diagnostic.presentation_label());
        out.push_str(&format!(
            "{} {}\n",
            paint(Style::new().fg(Color::Yellow), &label, use_color),
            sanitize_terminal_text(diagnostic.message())
        ));
    }
    out
}

fn render_code_query_match(out: &mut String, matched: &CodeQueryMatch, use_color: bool) {
    let path = sanitize_terminal_text(&matched.path);
    let kind = sanitize_terminal_text(matched.kind);
    let text = sanitize_terminal_text(&matched.text);
    let lines = matched.line_span_label();

    out.push_str(&format!(
        "{}:{}\n",
        paint(Style::new().fg(Color::Cyan).bold(), &path, use_color),
        paint(Style::new().fg(Color::Purple), &lines, use_color)
    ));
    out.push_str(&format!(
        "  {} {}\n",
        paint(Style::new().fg(Color::Blue), "kind:", use_color),
        paint(Style::new().fg(Color::Yellow), &kind, use_color)
    ));
    if let Some(enclosing) = &matched.enclosing_symbol {
        let enclosing = sanitize_terminal_text(enclosing);
        out.push_str(&format!(
            "  {} {}\n",
            paint(Style::new().fg(Color::Blue), "symbol:", use_color),
            paint(Style::new().bold(), &enclosing, use_color)
        ));
    }
    out.push_str(&format!(
        "  {} {}\n",
        paint(Style::new().fg(Color::Blue), "code:", use_color),
        paint(
            Style::new().fg(Color::Green),
            &format!("`{text}`"),
            use_color
        )
    ));

    for capture in &matched.captures {
        let name = sanitize_terminal_text(&capture.name);
        let capture_text = sanitize_terminal_text(&capture.text);
        out.push_str(&format!(
            "  {} {} = {} {}\n",
            paint(Style::new().fg(Color::Blue), "capture:", use_color),
            paint(
                Style::new().fg(Color::Purple),
                &format!("${name}"),
                use_color
            ),
            paint(
                Style::new().fg(Color::Green),
                &format!("`{capture_text}`"),
                use_color
            ),
            paint(
                Style::new().dimmed(),
                &format!("line {}", capture.start_line),
                use_color
            )
        ));
    }
}

fn sanitize_terminal_text(text: &str) -> String {
    escape_single_line(text)
}

fn sanitize_terminal_document(text: &str) -> String {
    let mut sanitized = String::with_capacity(text.len());
    for ch in text.chars() {
        push_terminal_safe_char(&mut sanitized, ch, true);
    }
    sanitized
}

fn paint(style: Style, text: &str, use_color: bool) -> String {
    if use_color {
        style.paint(text).to_string()
    } else {
        text.to_string()
    }
}

fn welcome_text() -> String {
    "Bifrost code-query REPL. Type :help for commands. S-expressions are the human query syntax."
        .to_string()
}

fn help_text() -> String {
    let mut lines = vec![
        "Commands:".to_string(),
        "  :help                  Show this help.".to_string(),
        "  :doc <name>            Show docs for commands, kinds, roles, wrappers, examples, or \
row domains."
            .to_string(),
        "  :examples              List named examples.".to_string(),
        "  :example <name>        Load a named example.".to_string(),
        "  :kinds | :roles        List query vocabulary.".to_string(),
        "  :languages             List language labels.".to_string(),
        "  :ir <language>         Capture source through :end and print Rune IR plus starter RQL."
            .to_string(),
        "  :json                  Print canonical JSON for the current query.".to_string(),
        "  :validate              Validate the current query.".to_string(),
        "  :run                   Execute the current query.".to_string(),
        "  :clear | :quit         Clear query or exit.".to_string(),
        String::new(),
        "S-expression examples:".to_string(),
    ];
    lines.extend(
        EXAMPLES
            .iter()
            .map(|example| format!("  {:<10} {}  {}", example.name, example.query, example.doc)),
    );
    lines.push(String::new());
    lines.push(
        "Author queries in RQL; use :json to generate canonical JSON for machine clients."
            .to_string(),
    );
    lines.join("\n")
}

fn examples_text() -> String {
    EXAMPLES
        .iter()
        .map(|example| format!("{:<10} {} — {}", example.name, example.query, example.doc))
        .collect::<Vec<_>>()
        .join("\n")
}

fn kinds_text() -> String {
    ALL_KINDS
        .iter()
        .map(|kind| kind.label())
        .collect::<Vec<_>>()
        .join("\n")
}

fn roles_text() -> String {
    ALL_ROLES
        .iter()
        .map(|role| format!(":{:<12} {}", role.label(), role.description()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The labels the query `languages` axis accepts: each analyzable language's
/// config label, then the `tsx` and `jsx` extension spellings. The C dialect
/// label `cpp-c` is an artifact dialect, not an axis value (the axis would
/// have to widen it to all of C++), so it is not listed here.
fn query_language_labels() -> Vec<&'static str> {
    Language::ANALYZABLE
        .iter()
        .map(|language| language.config_label())
        .chain(["tsx", "jsx"])
        .collect()
}

fn languages_text() -> String {
    query_language_labels().join("\n")
}

fn doc_text(name: &str) -> String {
    if name.is_empty() {
        return "usage: :doc <name>".to_string();
    }
    let normalized = name.trim_start_matches(':');
    // A row domain shares its label with the query vocabulary that produces it
    // (`occurrence` is an RQL form, `declaration` is also a structural kind),
    // and the two answer different questions: the vocabulary is what a query
    // writes, the domain is what a relational policy binds. Print both rather
    // than letting either shadow the other.
    let row_domain = relation_domain_schema(normalized).map(|domain| row_domain_text(&domain));
    match (query_vocabulary_text(name, normalized), row_domain) {
        (Some(vocabulary), Some(domain)) => format!("{vocabulary}\n\n{domain}"),
        (Some(vocabulary), None) => vocabulary,
        (None, Some(domain)) => domain,
        (None, None) => format!("No docs for `{name}`."),
    }
}

/// The command, topic, form, example, kind, role, or language label `name`
/// addresses, in the order a shorter spelling defers to a more specific one.
fn query_vocabulary_text(name: &str, normalized: &str) -> Option<String> {
    if let Some(command) = COMMANDS.iter().find(|entry| entry.name == name) {
        return Some(format!("{} — {}", command.name, command.doc));
    }
    if let Some(topic) = LANGUAGE_TOPICS
        .iter()
        .find(|entry| entry.name == normalized)
    {
        return Some(format!("{} — {}", topic.name, topic.doc));
    }
    if let Some(form) = ALL_RQL_FORMS
        .iter()
        .find(|form| form.labels().contains(&normalized))
    {
        return Some(format!(
            "{} — {}\n{}",
            form.label(),
            form.description(),
            form.signature()
        ));
    }
    if let Some(example) = example_by_name(normalized) {
        return Some(format!(
            "{} — {}\n{}",
            example.name, example.doc, example.query
        ));
    }
    if let Some(kind) = ALL_KINDS.iter().find(|kind| kind.label() == normalized) {
        return Some(format!(
            "{} — {} Subtype parent: {}",
            kind.label(),
            kind.description(),
            kind.parent().map_or("none", |parent| parent.label())
        ));
    }
    if let Some(role) = Role::from_label(normalized) {
        return Some(format!(
            ":{} — {}\n:{} {}",
            role.label(),
            role.description(),
            role.label(),
            role.signature()
        ));
    }
    if normalized == "tsx" {
        return Some(
            "tsx — Rune IR parser label for TypeScript source containing JSX.".to_string(),
        );
    }
    if Language::ANALYZABLE
        .iter()
        .any(|language| language.config_label() == normalized)
    {
        return Some(format!(
            "{normalized} — language filter label for query_code."
        ));
    }
    None
}

/// Render one published row domain: the columns a relational policy may bind
/// and the expansions admitted from it.
///
/// The projection comes from `bifrost_relation_schema/v1`, the same catalog
/// `bifrost --list-row-schemas` prints and the same table the policy validator
/// enforces, so this view cannot drift from the rule.
fn row_domain_text(domain: &RelationDomainSchema) -> String {
    let mut text = format!(
        "{} — row domain for relational policy bindings",
        domain.domain
    );
    for field in &domain.fields {
        text.push_str(&format!("\n{}: {}", field.name, field.scalar_type));
        if field.nullable {
            text.push_str(" (nullable)");
        }
        if field.stable_join_key {
            text.push_str(" (join key)");
        }
        if let Some(values) = field.values {
            text.push_str(&format!("\n  values: {}", values.join(", ")));
        }
        if let Some(reason) = field.unenumerable_reason {
            text.push_str(&format!("\n  values: not enumerable ({reason})"));
        }
    }
    for expansion in &domain.expansions {
        text.push_str(&format!(
            "\nexpansions: {} -> {}",
            expansion.step, expansion.result_domain
        ));
    }
    text
}

fn example_by_name(name: &str) -> Option<&'static Example> {
    EXAMPLES.iter().find(|example| example.name == name)
}

#[derive(Clone)]
struct ReplCompleter {
    entries: Vec<CompletionEntry>,
}

#[derive(Clone)]
struct CompletionEntry {
    value: String,
    description: String,
}

impl ReplCompleter {
    fn new() -> Self {
        let mut entries = Vec::new();
        entries.extend(COMMANDS.iter().map(|entry| CompletionEntry {
            value: entry.name.to_string(),
            description: entry.doc.to_string(),
        }));
        entries.extend(LANGUAGE_TOPICS.iter().map(|entry| CompletionEntry {
            value: entry.name.to_string(),
            description: entry.doc.to_string(),
        }));
        entries.extend(ALL_RQL_FORMS.iter().flat_map(|form| {
            form.labels().iter().map(|label| CompletionEntry {
                value: (*label).to_string(),
                description: form.description().to_string(),
            })
        }));
        entries.extend(ALL_KINDS.iter().map(|kind| CompletionEntry {
            value: kind.label().to_string(),
            description: kind.description().to_string(),
        }));
        entries.extend(ALL_ROLES.iter().map(|role| CompletionEntry {
            value: format!(":{}", role.label()),
            description: role.description().to_string(),
        }));
        entries.extend(
            query_language_labels()
                .into_iter()
                .map(|label| CompletionEntry {
                    value: label.to_string(),
                    description: if label == "tsx" {
                        "Language filter label for TypeScript source containing JSX".to_string()
                    } else {
                        "language filter label".to_string()
                    },
                }),
        );
        entries.extend(EXAMPLES.iter().map(|example| CompletionEntry {
            value: example.name.to_string(),
            description: example.doc.to_string(),
        }));
        Self { entries }
    }
}

impl Completer for ReplCompleter {
    fn complete(&mut self, line: &str, pos: usize) -> Vec<Suggestion> {
        let (start, prefix) = completion_prefix(line, pos);
        self.entries
            .iter()
            .filter(|entry| entry.value.starts_with(prefix))
            .map(|entry| Suggestion {
                value: entry.value.clone(),
                description: Some(entry.description.clone()),
                span: ReedlineSpan::new(start, pos),
                append_whitespace: !entry.value.starts_with(':'),
                ..Suggestion::default()
            })
            .collect()
    }
}

fn completion_prefix(line: &str, pos: usize) -> (usize, &str) {
    let pos = pos.min(line.len());
    let mut start = pos;
    for (index, ch) in line[..pos].char_indices().rev() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '/' | ':') {
            start = index;
        } else {
            break;
        }
    }
    (start, &line[start..pos])
}

struct ReplValidator {
    rune_ir_capture_mode: Arc<AtomicBool>,
}

impl Validator for ReplValidator {
    fn validate(&self, line: &str) -> ValidationResult {
        if self.rune_ir_capture_mode.load(Ordering::Relaxed) || balanced_delimiters(line) {
            ValidationResult::Complete
        } else {
            ValidationResult::Incomplete
        }
    }
}

struct ReplHighlighter;

impl Highlighter for ReplHighlighter {
    fn highlight(&self, line: &str, _cursor: usize) -> StyledText {
        let mut styled = StyledText::new();
        if line.starts_with(':') {
            styled.push((Style::new().fg(Color::Cyan), line.to_string()));
        } else {
            styled.push((Style::new().fg(Color::Green), line.to_string()));
        }
        styled
    }
}

fn balanced_delimiters(line: &str) -> bool {
    let mut parens = 0isize;
    let mut brackets = 0isize;
    let mut in_string = false;
    let mut escaped = false;
    for ch in line.chars() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '(' => parens += 1,
            ')' => parens -= 1,
            '[' => brackets += 1,
            ']' => brackets -= 1,
            _ => {}
        }
        if parens < 0 || brackets < 0 {
            return true;
        }
    }
    !in_string && parens == 0 && brackets == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost::rql::CodeQueryResultItem;

    #[test]
    fn code_query_repl_keeps_json_as_generated_output_only() {
        let mut session = ReplSession::new();
        session.process_line("(call)", None);
        let (_, generated) = session.process_line(":json", None);
        let canonical: Value = serde_json::from_str(&generated).expect("generated JSON");
        let decoded = CodeQuery::from_json(&canonical).expect("machine decoding");
        assert_eq!(decoded.to_canonical_json(), canonical);
        let (_, rejected) = session.process_line(&generated, None);
        assert!(rejected.starts_with("error:"), "{rejected}");
        let (_, retained) = session.process_line(":json", None);
        assert_eq!(
            retained, generated,
            "invalid source must not replace the current query"
        );
    }

    #[test]
    fn code_query_repl_sanitizes_loaded_query_summary() {
        let mut session = ReplSession::new();
        let (_flow, output) =
            session.process_line(r#"(function :name "\u001b]52;c;secret\u0007")"#, None);
        assert!(!output.contains('\u{1b}'), "{output:?}");
        assert!(!output.contains('\u{07}'), "{output:?}");
        assert!(output.contains("\\x1b"), "{output}");
        assert!(output.contains("\\x07"), "{output}");
    }

    #[test]
    fn code_query_repl_runs_explain_and_profile_modes() {
        let temp = tempfile::tempdir().expect("temp dir");
        fs::write(temp.path().join("app.py"), "class App:\n    pass\n").expect("write source");
        let service = SearchToolsService::new(temp.path().to_path_buf()).expect("search service");
        let mut session = ReplSession::new();

        let (_, loaded) = session.process_line("(explain (class :name \"App\"))", None);
        assert!(loaded.contains("mode explain"), "{loaded}");
        let (_, canonical) = session.process_line(":json", None);
        assert!(
            canonical.contains("\"execution_mode\": \"explain\""),
            "{canonical}"
        );
        let (_, explain) = session.process_line(":run", Some(&service));
        assert!(explain.contains("planning only"), "{explain}");
        assert!(
            explain.contains("bifrost_code_query_explain/v1"),
            "{explain}"
        );

        session.process_line("(profile (class :name \"App\"))", None);
        let (_, profile) = session.process_line(":run", Some(&service));
        assert!(profile.contains("class App"), "{profile}");
        assert!(profile.contains("CodeQuery profile report:"), "{profile}");
        assert!(profile.contains("\"result\""), "{profile}");
        assert!(profile.contains("\"cache_layers\""), "{profile}");
        assert!(profile.contains("\"operators\""), "{profile}");
        assert!(profile.contains("\"peak_concurrency\": 1"), "{profile}");
    }

    /// `:doc <row-domain>` reads the published relation catalog, so a policy
    /// author can name a row domain's columns, its enum values, and the
    /// expansions admitted from it without leaving the REPL (issue #2517).
    #[test]
    fn code_query_repl_documents_row_domains() {
        let group = doc_text("call_argument_group");
        assert!(group.contains("row domain"), "{group}");
        assert!(group.contains("argument_count: integer"), "{group}");
        assert!(group.contains("site_id: stable_id (join key)"), "{group}");
        assert!(group.contains("values: "), "{group}");
        let argument = doc_text("call_argument");
        assert!(argument.contains("name: string (nullable)"), "{argument}");
        let occurrence = doc_text("occurrence");
        assert!(
            occurrence.contains("expansions: member_selection -> member_selection"),
            "{occurrence}"
        );
        // `occurrence` is an RQL form label and `declaration` a structural kind;
        // both are also row domains, and neither answer may shadow the other.
        assert!(
            occurrence.contains("Seed classified identifier occurrences"),
            "{occurrence}"
        );
        let declaration = doc_text("declaration");
        assert!(
            declaration.contains("Match any declaration"),
            "{declaration}"
        );
        assert!(declaration.contains("fq_name: string"), "{declaration}");
    }

    #[test]
    fn rune_ir_terminal_output_escapes_directional_controls() {
        let mut session = ReplSession::new();
        session.process_line(":ir rust", None);
        session.process_line("fn f() { let value = \"safe\u{202e}evil\"; }", None);

        let (_, output) = session.process_line(":end", None);
        assert!(!output.contains('\u{202e}'), "{output:?}");
        assert!(output.contains("\\u{202e}"), "{output:?}");
    }

    #[test]
    fn rune_ir_source_lines_are_excluded_from_history() {
        let capture_mode = Arc::new(AtomicBool::new(false));
        let inner = FileBackedHistory::new(10).unwrap();
        let mut history = CaptureFilteringHistory::new(inner, Arc::clone(&capture_mode));
        history
            .save(HistoryItem::from_command_line(":ir rust"))
            .unwrap();
        capture_mode.store(true, Ordering::Relaxed);
        history
            .save(HistoryItem::from_command_line("let token = \"secret\";"))
            .unwrap();

        let entries = history
            .search(SearchQuery::everything(
                reedline::SearchDirection::Forward,
                None,
            ))
            .unwrap();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].command_line, ":ir rust");
    }

    #[test]
    fn rune_ir_capture_treats_colon_commands_as_source_until_end() {
        let mut session = ReplSession::new();
        session.process_line(":ir python", None);
        session.process_line(":run", None);
        assert!(session.is_capturing_rune_ir());
        let (_, output) = session.process_line(":end", None);
        assert!(!output.contains("No search service"), "{output}");
    }

    #[test]
    fn rune_ir_capture_does_not_initialize_lazy_search_service() {
        let mut session = ReplSession::new();
        let mut service = LazySearchService::scripted(
            PathBuf::from("unused"),
            HostActivationContext::library_none(),
        );
        process_line_with_lazy_service(&mut session, ":ir rust", &mut service).unwrap();
        process_line_with_lazy_service(&mut session, "fn demo() {}", &mut service).unwrap();
        let (_, output) =
            process_line_with_lazy_service(&mut session, ":end", &mut service).unwrap();
        assert!(output.contains("Rune IR (rust):"), "{output}");
        assert!(service.service.is_none());
    }

    #[test]
    fn rune_ir_capture_rejects_oversized_input_and_resets() {
        let mut session = ReplSession::new();
        session.process_line(":ir rust", None);
        let oversized = "x".repeat(RuneIrLimits::default().max_input_bytes + 1);
        let (_, output) = session.process_line(&oversized, None);

        assert!(output.contains("input limit"), "{output}");
        assert!(output.contains("capture cancelled"), "{output}");
        assert!(!session.is_capturing_rune_ir());
        assert!(!session.rune_ir_capture_mode.load(Ordering::Relaxed));
    }

    #[test]
    fn rune_ir_capture_bypasses_query_delimiter_validation() {
        let capture_mode = Arc::new(AtomicBool::new(false));
        let validator = ReplValidator {
            rune_ir_capture_mode: Arc::clone(&capture_mode),
        };
        let mut session = ReplSession::with_capture_mode(false, capture_mode);

        assert!(matches!(
            validator.validate("fn broken("),
            ValidationResult::Incomplete
        ));
        session.process_line(":ir rust", None);
        assert!(matches!(
            validator.validate("fn broken("),
            ValidationResult::Complete
        ));
        session.process_line("fn broken(", None);
        assert!(matches!(
            validator.validate(":end"),
            ValidationResult::Complete
        ));
        let (_, output) = session.process_line(":end", None);
        assert!(!session.is_capturing_rune_ir());
        assert!(
            !output.is_empty(),
            "capture should finish with a result or actionable error"
        );
    }

    #[test]
    fn code_query_repl_examples_all_parse() {
        for example in EXAMPLES {
            let canonical = parse_query_input(example.query)
                .unwrap_or_else(|error| panic!("example `{}` should parse: {error}", example.name));
            let decoded = CodeQuery::from_json(&canonical).expect("generated machine JSON");
            assert_eq!(decoded.to_canonical_json(), canonical, "{}", example.name);
        }
    }

    #[test]
    fn code_query_repl_ctrl_c_quits_only_after_second_consecutive_signal() {
        let mut guard = CtrlCQuitGuard::default();
        assert_eq!(guard.record_ctrl_c(), ReplFlow::Continue);
        guard.reset();
        assert_eq!(guard.record_ctrl_c(), ReplFlow::Continue);
        assert_eq!(guard.record_ctrl_c(), ReplFlow::Quit);
    }

    #[test]
    fn code_query_repl_renders_contract_case_details() {
        use brokk_bifrost::rql::{
            CodeQueryContractCase, ContractDependency, ContractDependencyRole, ContractOperandFlow,
            ContractOperandOpenReason, ContractPlace, ContractPort, ContractStateWrite,
            ContractWriteOccurrence, GuardedPathAlternatives, GuardedPathArm, GuardedPathGuard,
            GuardedPathGuardKind, GuardedPathOpenFrontier, GuardedPathOpenKind,
        };
        // A snapshot of the first `rql-contract-cases/rust-exit-family` result
        // row. The bin is a public file, so it cannot include the private test
        // fixture; the assertions below still render this real row.
        const ROW: &str = r#"{"alternatives":[],"dependencies":[],"writes":[],"collapsed_branches":[],"complete":true,"exit":{"async_mode":null,"cfg_gate":null,"containing_invocation":null,"exit_or_panic_origin":null,"file":"src/lib.rs","kind":"return","operands":["return Err(e)"],"raise_certainty":null,"range":{"end_column":52,"end_line":9,"start_column":39,"start_line":9},"target_or_place":null},"feasibility":"constant_proven","guards":[],"kind":"error","loops":[],"may_prior":[],"open":[],"operands":[{"base_binding":null,"callee":null,"field_name":null,"file":"src/lib.rs","flow":"proven","formal_index":0,"index":0,"leaf":"parameter","open_reason":null,"parent":null,"position":0,"projection":"none","range":{"end_column":51,"end_line":9,"start_column":50,"start_line":9},"reaching_defs":[],"written":"e"}],"origin":{"conversion":"none","kind":"explicit_err","macro_path":null,"predicate":[],"try_operand":null},"outcome":{"constructor":{"identity":"exact","variant":"err","written_callee":"Err"},"operands":[0],"written":"Err(e)"},"prior":[{"file":"src/lib.rs","kind":"call","ordering":"always_before_on_represented_graph","range":{"end_column":52,"end_line":9,"start_column":46,"start_line":9},"target_or_place":"Err"}],"procedure":{"file":"src/lib.rs","name":"case_err","range":{"end_column":55,"end_line":9,"start_column":1,"start_line":9}},"result_type":"contract_case","route_count":1}"#;
        let mut row: serde_json::Value = serde_json::from_str(ROW).expect("contract case row");
        row["case_id"] = "test-case".into();
        let mut case: CodeQueryContractCase = serde_json::from_value(row).unwrap();
        let mut operand = case.operands[0].clone();
        operand.index = 1;
        operand.written = "compute()".into();
        operand.flow = ContractOperandFlow::Open;
        operand.open_reason = Some(ContractOperandOpenReason::CallResultNotDescribed);
        case.operands.push(operand);
        let guard =
            |kind, polarity, normalized: Option<&str>, pattern: Option<&str>| GuardedPathGuard {
                file: None,
                range: None,
                kind,
                polarity,
                normalized: normalized.map(Into::into),
                pattern_span: None,
                pattern_text: pattern.map(Into::into),
                prior_arms_unselected: vec![],
                prior_arm_guards_possible: vec![],
                reaching_defs: vec![],
                avoids_early_exit: None,
            };
        case.guards = vec![guard(
            GuardedPathGuardKind::Condition,
            Some(false),
            Some("ready"),
            None,
        )];
        // Route-specific guards live in the folded arms; a match arm's
        // condition is its pattern, with no normalized text.
        let arm = |pattern| GuardedPathArm {
            guards: vec![guard(
                GuardedPathGuardKind::MatchArmSelected,
                Some(true),
                None,
                Some(pattern),
            )],
            alternatives: vec![],
            events: vec![],
            collapsed_branches: vec![],
            held: vec![],
        };
        case.alternatives = vec![GuardedPathAlternatives {
            file: None,
            branch: case.exit.range.unwrap(),
            join: None,
            after_guard: 1,
            arms: vec![arm("Some(v)"), arm("None")],
        }];
        case.origin.macro_path = Some("assert".into());
        case.origin.try_operand = Some(1);
        case.origin.predicate = vec![0, 1];
        let frontier = GuardedPathOpenFrontier {
            kind: GuardedPathOpenKind::ExitOperandOpen,
            file: None,
            range: None,
            detail: String::new(),
        };
        case.open = vec![frontier.clone(), frontier];
        case.complete = false;
        let place = |index: Option<u32>, field: &str| ContractPlace {
            port: index.map_or(ContractPort::Receiver, |index| ContractPort::Formal {
                index,
            }),
            path: vec![field.to_owned()],
        };
        case.dependencies = vec![ContractDependency {
            role: ContractDependencyRole::Outcome,
            place: place(Some(0), "exit_status"),
            site: None,
            via: 0,
        }];
        case.writes = vec![ContractStateWrite {
            place: place(None, "uncertain"),
            site: None,
            occurrence: ContractWriteOccurrence::May,
            operator: Some("=".into()),
            value: Some("true".into()),
        }];
        let result = CodeQueryResult {
            results: vec![CodeQueryResultItem {
                value: CodeQueryResultValue::ContractCase {
                    value: Box::new(case),
                },
                provenance: vec![],
                provenance_truncated: false,
                row_projection: vec![],
            }],
            ..Default::default()
        };
        let output = render_code_query_repl_output(&result, false);
        assert!(
            output.contains("contract case: error [partial; constant_proven]"),
            "{output}"
        );
        assert!(output.contains("outcome: Err(e) [err; exact]"), "{output}");
        assert!(output.contains("reads: param0.exit_status"), "{output}");
        assert!(
            output.contains("writes: self.uncertain = true (may)"),
            "{output}"
        );
        assert!(
            output.contains("operand 0: e [parameter; proven]"),
            "{output}"
        );
        assert!(
            output.contains("operand 1: compute() [parameter; open:call_result_not_described]"),
            "{output}"
        );
        assert!(
            output
                .contains("origin: explicit_err macro_path=assert try_operand=1 predicate=[0, 1]"),
            "{output}"
        );
        assert!(
            output.contains("    guards:\n      condition false at <unknown location> `ready`\n"),
            "{output}"
        );
        assert!(output.contains("    alternatives:\n"), "{output}");
        assert!(output.contains(" after_guard 1 (2 arms)\n"), "{output}");
        assert!(output.contains("pattern `Some(v)`"), "{output}");
        assert!(output.contains("pattern `None`"), "{output}");
        assert!(output.contains("open: [exit_operand_open]"), "{output}");
    }

    #[test]
    fn code_query_repl_sanitizes_terminal_control_sequences() {
        let matched = CodeQueryMatch {
            ast_id: Some("test-ast-id".to_string()),
            path: "src/\u{1b}]52;c;secret\u{07}.rs".to_string(),
            language: "rust",
            kind: "function",
            start_line: 1,
            end_line: 1,
            text: "fn demo() {}\u{1b}[2J".to_string(),
            id: None,
            relations: None,
            node_range: None,
            decorated_range: None,
            decorator_ranges: Vec::new(),
            captures: Vec::new(),
            enclosing_symbol: None,
            python_import: None,
            heuristic: None,
        };
        let output = render_code_query_repl_output(
            &CodeQueryResult {
                session_subset: None,
                depth_bound_status: None,
                results: vec![CodeQueryResultItem {
                    value: CodeQueryResultValue::StructuralMatch {
                        value: matched.clone(),
                    },
                    provenance: Vec::new(),
                    provenance_truncated: false,
                    row_projection: Vec::new(),
                }],
                truncated: false,
                diagnostics: Vec::new().into(),
            },
            false,
        );

        assert!(!output.contains('\u{1b}'), "{output:?}");
        assert!(!output.contains('\u{07}'), "{output:?}");
        assert!(output.contains("\\x1b"), "{output}");
        assert!(output.contains("\\x07"), "{output}");
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "93df5f3cf606: interactive RQL text omitted answer-level depth completion"
    )]
    fn repl_depth_status_uses_shared_answer_line() {
        let result = CodeQueryResult {
            depth_bound_status: Some(brokk_bifrost::rql::DepthBoundStatus::Unknown),
            ..Default::default()
        };
        for color in [false, true] {
            assert_eq!(
                render_code_query_repl_output(&result, color),
                result.render_text()
            );
        }
    }
}
