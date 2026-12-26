// jemalloc is the binary's global allocator wherever it builds (every target
// except MSVC and Android, which keep the system allocator). The allocator's
// Android build requires libgcc, absent from modern LLVM-based NDKs.
// Measured on the whole tract
// usage graph (2026-09-25, lane a2, #2771): at matched host load, about 20
// percent less wall and CPU than the system allocator, peak RSS unchanged
// (1.27 to 1.28 GiB against 1.29 to 1.31 GiB). Replies were byte-equal on the
// whole graph and the rooted generated-file graph, and equal on 800 point
// requests apart from process-local SegmentId numbers in diagnostics.
// Evidence: /mnt/optane/lane-receipts/bifrost-sg-a2/alloc/report.txt.
#[cfg(not(any(target_env = "msvc", target_os = "android")))]
#[global_allocator]
static GLOBAL_ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// These callbacks are installed before any of the libraries initialize. Keep
// them in the executable: an embedding process must retain its own allocators.
#[cfg(not(any(target_env = "msvc", target_os = "android")))]
fn install_c_allocators() {
    use std::ffi::{c_char, c_int, c_void};
    use tikv_jemalloc_sys as je;

    let (mut major, mut minor, mut revision) = (0, 0, 0);
    // SAFETY: all three pointers refer to writable integers.
    let result = unsafe { libgit2_sys::git_libgit2_version(&mut major, &mut minor, &mut revision) };
    assert_eq!(result, 0, "failed to query libgit2 version");
    assert_eq!(
        (major, minor),
        (1, 9),
        "recheck GitAllocator against git2/sys/alloc.h for this libgit2 version"
    );

    unsafe extern "C" fn sqlite_malloc(size: c_int) -> *mut c_void {
        unsafe { je::malloc(size as usize) }
    }
    unsafe extern "C" fn sqlite_realloc(ptr: *mut c_void, size: c_int) -> *mut c_void {
        unsafe { je::realloc(ptr, size as usize) }
    }
    unsafe extern "C" fn sqlite_size(ptr: *mut c_void) -> c_int {
        unsafe { je::malloc_usable_size(ptr) }.min(c_int::MAX as usize) as c_int
    }
    unsafe extern "C" fn sqlite_roundup(size: c_int) -> c_int {
        debug_assert!(size > 0);
        // SQLite allocates and reallocates exactly the returned size, so it must
        // never be smaller than the request. nallocx returns 0 when no size class
        // holds the request, and its class may exceed c_int; keep the request then.
        let rounded = unsafe { je::nallocx(size as usize, 0) };
        match c_int::try_from(rounded) {
            Ok(rounded) if rounded >= size => rounded,
            _ => size,
        }
    }
    unsafe extern "C" fn sqlite_init(_: *mut c_void) -> c_int {
        0
    }
    unsafe extern "C" fn sqlite_shutdown(_: *mut c_void) {}
    unsafe extern "C" fn git_malloc(size: usize, _: *const c_char, _: c_int) -> *mut c_void {
        unsafe { je::malloc(size) }
    }
    unsafe extern "C" fn git_realloc(
        ptr: *mut c_void,
        size: usize,
        _: *const c_char,
        _: c_int,
    ) -> *mut c_void {
        unsafe { je::realloc(ptr, size) }
    }
    // tree-sitter's parser dereferences what its allocator returns without a
    // null check, because its default callbacks abort on failure. Keep that
    // contract: a failed nonzero allocation aborts with Rust's allocation-failure
    // report, which does not allocate.
    fn tree_sitter_allocation_failed(size: usize) -> ! {
        std::alloc::handle_alloc_error(
            std::alloc::Layout::from_size_align(size, 1).unwrap_or(std::alloc::Layout::new::<u8>()),
        )
    }
    unsafe extern "C" fn tree_sitter_malloc(size: usize) -> *mut c_void {
        let result = unsafe { je::malloc(size) };
        if size > 0 && result.is_null() {
            tree_sitter_allocation_failed(size);
        }
        result
    }
    unsafe extern "C" fn tree_sitter_calloc(count: usize, size: usize) -> *mut c_void {
        let result = unsafe { je::calloc(count, size) };
        if count > 0 && result.is_null() {
            tree_sitter_allocation_failed(count.saturating_mul(size));
        }
        result
    }
    unsafe extern "C" fn tree_sitter_realloc(ptr: *mut c_void, size: usize) -> *mut c_void {
        let result = unsafe { je::realloc(ptr, size) };
        if size > 0 && result.is_null() {
            tree_sitter_allocation_failed(size);
        }
        result
    }
    // libgit2's git_allocator is not exposed by libgit2-sys; this matches
    // git2/sys/alloc.h from the linked library.
    #[repr(C)]
    struct GitAllocator {
        malloc: unsafe extern "C" fn(usize, *const c_char, c_int) -> *mut c_void,
        realloc: unsafe extern "C" fn(*mut c_void, usize, *const c_char, c_int) -> *mut c_void,
        free: unsafe extern "C" fn(*mut c_void),
    }
    let sqlite = rusqlite::ffi::sqlite3_mem_methods {
        xMalloc: Some(sqlite_malloc),
        xFree: Some(je::free),
        xRealloc: Some(sqlite_realloc),
        xSize: Some(sqlite_size),
        xRoundup: Some(sqlite_roundup),
        xInit: Some(sqlite_init),
        xShutdown: Some(sqlite_shutdown),
        pAppData: std::ptr::null_mut(),
    };
    let git = GitAllocator {
        malloc: git_malloc,
        realloc: git_realloc,
        free: je::free,
    };
    // SAFETY: main is single-threaded here, before library initialization; the
    // libraries copy these tables, and their callbacks remain valid for the process.
    unsafe {
        assert_eq!(
            rusqlite::ffi::sqlite3_config(rusqlite::ffi::SQLITE_CONFIG_MALLOC, &sqlite),
            rusqlite::ffi::SQLITE_OK,
            "SQLite allocator configuration failed"
        );
        tree_sitter::set_allocator(
            Some(tree_sitter_malloc),
            Some(tree_sitter_calloc),
            Some(tree_sitter_realloc),
            Some(je::free),
        );
        assert_eq!(
            libgit2_sys::git_libgit2_opts(libgit2_sys::GIT_OPT_SET_ALLOCATOR as c_int, &git),
            0,
            "libgit2 allocator configuration failed"
        );
    }
}

// jemalloc 5.x `MALLCTL_ARENAS_ALL` (`jemalloc/include/jemalloc/jemalloc_macros.h.in`);
// `tikv-jemalloc-sys` 0.7 binds `mallctl*` without re-exporting the C macro.
#[cfg(not(any(target_env = "msvc", target_os = "android")))]
const JEMALLOC_MALLCTL_ARENAS_ALL: usize = 4096;

#[cfg(not(any(target_env = "msvc", target_os = "android")))]
fn purge_jemalloc_arenas() -> bool {
    // Flush the calling thread's tcache first so recently freed small blocks
    // return to their arenas before purging. Ignore errors (such as ENOENT or
    // EFAULT when tcache is disabled or unavailable on this thread).
    // SAFETY: `thread.tcache.flush` takes no input or output buffers.
    unsafe {
        let _ = tikv_jemalloc_sys::mallctl(
            c"thread.tcache.flush".as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
        );
    }
    // Resolve `arena.0.purge` to its MIB and substitute `MALLCTL_ARENAS_ALL`
    // into slot 1 so every arena purges dirty and muzzy pages in one call.
    let mut mib = [0usize; 3];
    let mut mib_len = mib.len();
    // SAFETY: `arena.0.purge` is a NUL-terminated static C string and `mib`
    // has capacity `mib_len`.
    let lookup = unsafe {
        tikv_jemalloc_sys::mallctlnametomib(
            c"arena.0.purge".as_ptr(),
            mib.as_mut_ptr(),
            &mut mib_len,
        )
    };
    if lookup != 0 || mib_len < 2 {
        return false;
    }
    mib[1] = JEMALLOC_MALLCTL_ARENAS_ALL;
    // SAFETY: `mib[..mib_len]` was resolved for `arena.<i>.purge`, slot 1 is
    // `MALLCTL_ARENAS_ALL`, and `purge` takes no input or output buffers.
    let purged = unsafe {
        tikv_jemalloc_sys::mallctlbymib(
            mib.as_ptr(),
            mib_len,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
        )
    };
    purged == 0
}

use brokk_bifrost_analysis::analyzer::semantic_model::{
    HostActivationContext, VerifiedFirstPartyReleaseInventory,
};
use std::env;
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use chrono::{Datelike, Utc};
use sha2::{Digest, Sha256};
#[path = "bifrost/cli_progress.rs"]
mod cli_progress;
#[path = "bifrost/code_query_repl.rs"]
mod code_query_repl;

#[cfg(unix)]
use brokk_bifrost::CancellationToken;
use brokk_bifrost::ToolOutput;
use brokk_bifrost::mcp_common::McpRenderOptions;
use brokk_bifrost::mcp_install::install_mcp_hosts;
use brokk_bifrost::mcp_registry::{
    resolve_server_spec, resolve_server_spec_for_render_options, searchtools_toolset_order,
    single_shot_only_tool_descriptors,
};
use brokk_bifrost::policy::{
    BuiltInPolicyCatalogManifest, BuiltInPolicySelection, BuiltInPolicySelectionRecord,
    BuiltInRejectionNotice, ExplanationCandidate, ExplanationGeneration, ExplanationLimits,
    ExplanationTarget, FlowExplanationCandidate, HumanRenderColor, HumanRenderDetail,
    HumanRenderOptions, MAX_RQLP_SOURCE_BYTES, NearMissCandidates, POLICY_EXIT_CLEAN,
    POLICY_EXIT_UNRELIABLE, PolicyActivation, PolicyBaselineDocument, PolicyBaselineOptions,
    PolicyBaselineSource, PolicyBatchOutcome, PolicyEvaluationDate, PolicyEvaluationInput,
    PolicyEvaluationOptions, PolicyExecutionStage, PolicyFailOn, PolicyFindingId,
    PolicyOnInconclusive, PolicyRangeRequest, PolicyRenderError, PolicyScopeOptions,
    PolicyScopeSource, PolicySourceIdentity, PolicySourceIdentityResolution,
    PolicySuppressionOptions, PolicySuppressionSource, SarifToolIdentity, built_in_policy_catalog,
    escape_terminal_text, evaluate_policy_inputs_with_host_activation_context,
    explain_policy_inputs_with_host_activation_context, policy_bundles, policy_source_identity,
    rank_policy_near_misses_with_host_activation_context, relation_schema_catalog,
    write_policy_human, write_policy_json, write_policy_sarif_for_outcome,
};
use brokk_bifrost::rmcp_host::{
    NamedWorkspace, run_named_workspace_stdio_server_with_host_activation_context,
    run_stdio_server_with_host_activation_context,
};
use brokk_bifrost::scoped_project::{
    ScopedProjectOptions, create_cli_tool_service_with_options, create_scoped_service_with_options,
};
use brokk_bifrost::searchtools_render::RenderOptions;
use brokk_bifrost::tool_arguments::normalize_tool_arguments_for_cli;
use code_query_repl::run_code_query_repl;
use serde_json::{Value, json};
use tempfile::NamedTempFile;

/// What `--lsp` and `--server lsp` now answer. The LSP server left this
/// repository in #2771; an editor that still launches `bifrost --lsp` gets one
/// plain sentence rather than a silent start.
const LSP_SERVER_MOVED: &str = "the LSP server has moved out of this repository";

enum CliRunResult {
    Complete,
    Exit(u8),
    PolicyStatus(u8),
}

struct CliRunError {
    message: String,
    policy_invocation: bool,
}

/// A listing flag answers a question about a shipped catalog instead of
/// running a gate, so it refuses every option that selects or shapes an
/// evaluation, and the listings refuse each other: two catalogs on one stdout
/// would be neither document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicyListing {
    Policies,
    RowSchemas,
}

impl PolicyListing {
    const fn flag(self) -> &'static str {
        match self {
            Self::Policies => "--list-policies",
            Self::RowSchemas => "--list-row-schemas",
        }
    }
}

/// Record the one listing this invocation asks for.
fn select_listing(
    current: &mut Option<PolicyListing>,
    requested: PolicyListing,
) -> Result<(), String> {
    match *current {
        Some(existing) if existing == requested => {
            Err(format!("{} may only be provided once", requested.flag()))
        }
        Some(existing) => Err(format!(
            "{} cannot be combined with {}",
            requested.flag(),
            existing.flag()
        )),
        None => {
            *current = Some(requested);
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicyOutputFormat {
    Human,
    Json,
    Sarif,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicyColorMode {
    Auto,
    Always,
    Never,
}

/// Stdout for informational output: version, help, catalog listings and
/// summaries whose exit status does not depend on the reader receiving them.
/// A reader that closes the pipe early, as `bifrost --version | head -1`
/// does, has taken all the output it wanted, so a broken pipe discards the
/// rest instead of failing the command or panicking in `println!` (#17339).
/// Rust ignores SIGPIPE, so Unix reports EPIPE here and Windows reports its
/// closed-pipe errors as the same kind. Every other write error still
/// reaches the caller.
///
/// A report whose exit status describes the report itself (a policy report,
/// an explanation, a dispatched tool result, a pack admission outcome) uses
/// [`report_stdout`] instead, so a lost report fails the command (#17689).
struct CliStdout(io::StdoutLock<'static>);

fn cli_stdout() -> CliStdout {
    CliStdout(io::stdout().lock())
}

impl Write for CliStdout {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.0.write(buf) {
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(buf.len()),
            result => result,
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.0.flush() {
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            result => result,
        }
    }
}

/// Stdout for a machine report whose exit status describes the report. Every
/// write error, a broken pipe included, reaches the caller, which reports it
/// as an output failure: a reader that lost the report must not receive a
/// status claiming the report arrived. See [`CliStdout`] for the other case.
fn report_stdout() -> io::StdoutLock<'static> {
    io::stdout().lock()
}

/// `print!` through [`CliStdout`]; any other write error panics as `print!` does.
fn print_cli(args: std::fmt::Arguments<'_>) {
    if let Err(error) = cli_stdout().write_fmt(args) {
        panic!("failed printing to stdout: {error}");
    }
}

macro_rules! out {
    ($($arg:tt)*) => {
        print_cli(format_args!($($arg)*))
    };
}

macro_rules! outln {
    ($($arg:tt)*) => {
        print_cli(format_args!("{}\n", format_args!($($arg)*)))
    };
}

fn main() -> ExitCode {
    #[cfg(not(any(target_env = "msvc", target_os = "android")))]
    install_c_allocators();
    if let Err(message) = brokk_bifrost::rmcp_host::configure_execution_memory_limits() {
        eprintln!("{}", escape_terminal_text(&message));
        return ExitCode::FAILURE;
    }
    // Match the cfg of GLOBAL_ALLOCATOR above; Cargo features alone cannot
    // establish which allocator an embedding binary or test harness selected.
    #[cfg(not(any(target_env = "msvc", target_os = "android")))]
    {
        brokk_bifrost_analysis::allocation_size::install_allocation_estimator(|bytes| {
            // nallocx queries a size class without allocating or requiring a pointer.
            unsafe { tikv_jemalloc_sys::nallocx(bytes, 0) }
        });
        brokk_bifrost_analysis::heap_release::register_rust_heap_purger(purge_jemalloc_arenas);
    }
    let args = env::args().skip(1).collect::<Vec<_>>();
    let result = match parse_host_approval_invocation(args) {
        Err(error) => Err(error),
        Ok((args, selection)) => {
            if let Some(result) = run_portable_runtime_command(&args) {
                result.map_err(|message| CliRunError {
                    message,
                    policy_invocation: false,
                })
            } else {
                brokk_bifrost::ensure_global_rayon_pool();
                // The CLI process owns one retention budget for every analyzer it builds.
                let retention_budget =
                    brokk_bifrost_analysis::retention_budget::RetentionBudget::new(
                        brokk_bifrost_analysis::AnalyzerConfig::default().retention_budget_bytes(),
                    );
                // Windows gives the main thread a 1 MiB stack, Linux 8 MiB. RQL
                // policy lowering recurses once per query nesting level with large
                // frames, and overflowed on Windows (#4573). Run with the Linux
                // size so every platform has the same headroom.
                let run = std::thread::Builder::new()
                    .name("bifrost-cli".into())
                    .stack_size(brokk_bifrost_runtime::POLICY_HOST_STACK_BYTES)
                    .spawn(move || run_selected(args, &retention_budget, &selection))
                    .expect("spawn the CLI thread")
                    .join();
                match run {
                    Ok(result) => result,
                    Err(payload) => {
                        // The panic hook has already printed the panic and its
                        // location. Say what that means for this run, and exit
                        // with the status of a panicking Rust program, which
                        // no reported outcome uses.
                        let panic =
                            brokk_bifrost::panic_report::AttributedPanic::from_payload(payload);
                        let subject = match (&panic.file, &panic.policy_id) {
                            (Some(file), _) => format!(" while analyzing {file}"),
                            (None, Some(policy)) => format!(" while evaluating policy {policy}"),
                            (None, None) => String::new(),
                        };
                        // An assertion failure has several lines; this report is one.
                        let message = panic.message.lines().map(str::trim).collect::<Vec<_>>();
                        let line = format!(
                            "bifrost: internal error{subject}: {}. The run stopped and no report was written.",
                            message.join("; ")
                        );
                        eprintln!("{}", escape_terminal_text(&line));
                        return ExitCode::from(101);
                    }
                }
            }
        }
    };
    // A one-shot run has no MCP request boundary to close, so this is the only
    // place the reader seam's counts can be made complete. Both instruments do
    // nothing unless their variable names an output file.
    brokk_bifrost::seam_profile::write_totals();
    brokk_bifrost::cache_db::sql_profile::flush();
    match result {
        Ok(CliRunResult::Complete) => ExitCode::SUCCESS,
        Ok(CliRunResult::Exit(status)) => ExitCode::from(status),
        Ok(CliRunResult::PolicyStatus(status)) => ExitCode::from(status),
        Err(err) => {
            eprintln!("{}", escape_terminal_text(&err.message));
            if err.policy_invocation {
                ExitCode::from(POLICY_EXIT_UNRELIABLE)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

/// Only process argv can select host authority. Neither repository data nor a
/// tool's JSON arguments can construct this launch input.
#[derive(Debug, Default)]
struct HostApprovalSelection {
    override_input: Option<(PathBuf, String)>,
}

impl HostApprovalSelection {
    fn parse(args: Vec<String>) -> Result<(Vec<String>, Self), String> {
        let mut remaining = Vec::with_capacity(args.len());
        let mut path = None;
        let mut digest = None;
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--pack-approval-inventory" => {
                    let value = args
                        .next()
                        .filter(|v| !v.starts_with("--"))
                        .ok_or("--pack-approval-inventory requires an absolute path")?;
                    if path.replace(PathBuf::from(value)).is_some() {
                        return Err("--pack-approval-inventory may only be provided once".into());
                    }
                }
                "--pack-approval-inventory-sha256" => {
                    let value = args
                        .next()
                        .filter(|v| !v.starts_with("--"))
                        .ok_or("--pack-approval-inventory-sha256 requires a digest")?;
                    if digest.replace(value).is_some() {
                        return Err(
                            "--pack-approval-inventory-sha256 may only be provided once".into()
                        );
                    }
                }
                _ if arg.starts_with("--pack-approval-") => {
                    return Err(format!("Unknown host approval argument: {arg}"));
                }
                _ => remaining.push(arg),
            }
        }
        let override_input = match (path, digest) {
            (None, None) => None,
            (Some(path), Some(digest)) => Some((path, digest)),
            _ => return Err("--pack-approval-inventory and --pack-approval-inventory-sha256 must be supplied together".into()),
        };
        Ok((remaining, Self { override_input }))
    }

    fn build(
        &self,
        budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    ) -> Result<Arc<HostActivationContext>, String> {
        let inventory = match &self.override_input {
            Some((path, digest)) => {
                VerifiedFirstPartyReleaseInventory::load_host_pinned_unbound(path, digest)?
            }
            None => VerifiedFirstPartyReleaseInventory::compiled_default()?,
        };
        HostActivationContext::from_inventory_with_acquisition(
            inventory,
            budget,
            brokk_bifrost::open_packs::acquisition_report,
        )
    }
}

fn host_approval_witness(host: &HostActivationContext) -> String {
    let metadata = host
        .metadata()
        .expect("CLI launch always selects an inventory");
    format!("pack-approval-inventory source={} sha256={} approval_identity={}",
        match metadata.source {
            brokk_bifrost_analysis::analyzer::semantic_model::FirstPartyApprovalInventorySource::CompiledDefault => "compiled_default",
            brokk_bifrost_analysis::analyzer::semantic_model::FirstPartyApprovalInventorySource::HostOverride => "host_override",
            brokk_bifrost_analysis::analyzer::semantic_model::FirstPartyApprovalInventorySource::LibraryNone => "library_none",
        }, metadata.inventory_sha256, metadata.approval_identity)
}

fn install_semantic_model_packs_for_process() -> Result<(), String> {
    brokk_bifrost::install_bifrost_semantic_model_packs().map_err(|error| error.to_string())
}

/// The one place that decides an entry point activates semantic packs from the
/// open-pack release: every such entry point acquires before it installs the
/// semantic-model bootstrap, so a query never runs against a pack-less session
/// that acquisition would have filled. One-shot commands acquire before they
/// run; the MCP server acquires in the background and waits at the consumer
/// (see `open_packs`).
fn acquire_open_packs_and_install_semantic_model_packs() -> Result<(), String> {
    brokk_bifrost::open_packs::acquire_open_packs()?;
    install_semantic_model_packs_for_process()
}

/// Whether a `--tool` invocation consumes semantic packs or the open policy
/// packs. Structural tools (`get_symbol_sources`, `search_symbols`, listings)
/// and unknown names stay free of acquisition and its network request.
fn tool_activates_open_packs(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "query_code" | "flow_query" | "run_policy" | "explain_policy"
    )
}

/// Reject a tool invocation whose arguments the CLI can refuse on their own,
/// before any open-pack acquisition: the project root, workspace path
/// arguments, and `query_file` containment.
fn validate_one_shot_tool_arguments(
    root: &Path,
    tool_name: &str,
    tool_args: &Value,
) -> Result<(), String> {
    let canonical_root = root
        .canonicalize()
        .map_err(|error| format!("Failed to resolve project root {}: {error}", root.display()))?;
    normalize_tool_arguments_for_cli(tool_name, tool_args.clone(), &canonical_root)?;
    Ok(())
}

/// Keep argument errors on the invocation's exit contract, before authority
/// parsing can reject them. Host options are global and precede subcommands too.
fn parse_host_approval_invocation(
    args: Vec<String>,
) -> Result<(Vec<String>, HostApprovalSelection), CliRunError> {
    let mut dispatch_args = Vec::new();
    let mut remaining = args.iter().peekable();
    while let Some(argument) = remaining.next() {
        if matches!(
            argument.as_str(),
            "--pack-approval-inventory" | "--pack-approval-inventory-sha256"
        ) {
            if remaining
                .peek()
                .is_some_and(|value| !value.starts_with("--"))
            {
                let _ = remaining.next();
            }
        } else {
            dispatch_args.push(argument.clone());
        }
    }
    let policy_invocation = dispatch_args.first().map(String::as_str) == Some("scan")
        || has_policy_syntax(&dispatch_args);
    HostApprovalSelection::parse(args).map_err(|message| CliRunError {
        message,
        policy_invocation,
    })
}

#[cfg(test)]
fn run(
    args: impl Iterator<Item = String>,
    retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
) -> Result<CliRunResult, CliRunError> {
    let (args, selection) = parse_host_approval_invocation(args.collect())?;
    run_selected(args, retention_budget, &selection)
}

fn run_selected(
    args: Vec<String>,
    retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    selection: &HostApprovalSelection,
) -> Result<CliRunResult, CliRunError> {
    let _product_entry = brokk_bifrost_analysis::analyzer::enter_product_entry();
    if let Some(result) = run_portable_runtime_command(&args) {
        return result.map_err(|message| CliRunError {
            message,
            policy_invocation: false,
        });
    }
    // `scan` is a subcommand, recognized only in the first position so the
    // flag surface stays untouched: everywhere else the word remains an
    // unknown argument exactly as before the subcommand existed.
    if args.first().map(String::as_str) == Some("scan") {
        return run_scan(args.into_iter().skip(1), retention_budget, selection).map_err(
            |message| {
                CliRunError {
                    message,
                    // A scan failure reports through the policy exit contract: its
                    // run is a policy evaluation, so its errors are unreliable runs.
                    policy_invocation: true,
                }
            },
        );
    }
    let policy_invocation = has_policy_syntax(&args);
    run_inner(
        args.into_iter(),
        policy_invocation,
        retention_budget,
        selection,
    )
    .map_err(|message| CliRunError {
        message,
        policy_invocation,
    })
}

enum PortableRuntimeCommand {
    PackEngineProfile,
    PreparePackApprovalInventory,
    InstallSemanticPacks,
    PolicySourceIdentity,
    PrepareOpenPacks,
    PackAdmission,
}

impl PortableRuntimeCommand {
    fn from_args(args: &[String]) -> Option<Self> {
        match args.first()?.as_str() {
            "pack-engine-profile" => Some(Self::PackEngineProfile),
            "prepare-pack-approval-inventory" => Some(Self::PreparePackApprovalInventory),
            "install-semantic-packs" => Some(Self::InstallSemanticPacks),
            "policy-source-identity" => Some(Self::PolicySourceIdentity),
            "prepare-open-packs" => Some(Self::PrepareOpenPacks),
            "pack-admission" => Some(Self::PackAdmission),
            _ => None,
        }
    }
}

fn run_portable_runtime_command(args: &[String]) -> Option<Result<CliRunResult, String>> {
    let result = match PortableRuntimeCommand::from_args(args)? {
        PortableRuntimeCommand::PackEngineProfile => {
            if args.len() != 1 {
                Err("pack-engine-profile takes no arguments".to_owned())
            } else {
                outln!("{}", brokk_bifrost::open_pack_engine_profile());
                Ok(CliRunResult::Complete)
            }
        }
        PortableRuntimeCommand::PreparePackApprovalInventory => {
            run_prepare_pack_approval_inventory(&args[1..])
        }
        PortableRuntimeCommand::InstallSemanticPacks => {
            if args.len() != 3 || args[1].is_empty() || args[2].is_empty() {
                Err("usage: bifrost install-semantic-packs BUNDLE_DIR CACHE_ROOT".to_owned())
            } else {
                install_semantic_packs(Path::new(&args[1]), Path::new(&args[2]))
            }
        }
        PortableRuntimeCommand::PolicySourceIdentity => {
            run_policy_source_identity_command(&args[1..])
        }
        PortableRuntimeCommand::PrepareOpenPacks => match run_prepare_open_packs(&args[1..]) {
            Ok(result) => Ok(result),
            Err(message) => {
                eprintln!("{}", escape_terminal_text(&message));
                Ok(CliRunResult::Exit(2))
            }
        },
        PortableRuntimeCommand::PackAdmission => match run_pack_admission(&args[1..]) {
            Ok(result) => Ok(result),
            Err(message) => {
                eprintln!("{}", escape_terminal_text(&message));
                Ok(CliRunResult::Exit(2))
            }
        },
    };
    Some(result)
}

fn run_prepare_pack_approval_inventory(args: &[String]) -> Result<CliRunResult, String> {
    use brokk_bifrost::analyzer::semantic_model::FirstPartyReleaseChannel;
    let mut values = std::collections::HashMap::new();
    for pair in args.chunks(2) {
        if pair.len() != 2
            || !matches!(
                pair[0].as_str(),
                "--archive" | "--archive-sha256" | "--channel" | "--release-tag" | "--output"
            )
            || pair[1].is_empty()
            || values.insert(pair[0].as_str(), pair[1].as_str()).is_some()
        {
            return Err("usage: bifrost prepare-pack-approval-inventory --archive PATH --archive-sha256 HEX --channel public-semantic-packs|private-semantic-packs|engine-semantic-packs --release-tag TAG --output PATH".into());
        }
    }
    let get = |key| {
        values
            .get(key)
            .copied()
            .ok_or_else(|| format!("missing {key}"))
    };
    let channel = match get("--channel")? {
        "public-semantic-packs" => FirstPartyReleaseChannel::PublicSemanticPacks,
        "private-semantic-packs" => FirstPartyReleaseChannel::PrivateSemanticPacks,
        "engine-semantic-packs" => FirstPartyReleaseChannel::EngineSemanticPacks,
        _ => return Err("unrecognized official first-party release channel".into()),
    };
    let inventory =
        brokk_bifrost::semantic_packs::approval::prepare_first_party_approval_inventory(
            Path::new(get("--archive")?),
            get("--archive-sha256")?,
            channel,
            get("--release-tag")?,
        )?;
    let output = Path::new(get("--output")?);
    let digest = brokk_bifrost::semantic_packs::approval::write_first_party_approval_inventory(
        output, &inventory,
    )?;
    outln!(
        "{}",
        json!({"inventory_path": output, "inventory_sha256": digest})
    );
    Ok(CliRunResult::Complete)
}

fn run_policy_source_identity_command(args: &[String]) -> Result<CliRunResult, String> {
    let output = policy_source_identity_json(args)?;
    outln!("{output}");
    Ok(CliRunResult::Complete)
}

fn policy_source_identity_json(args: &[String]) -> Result<Value, String> {
    if args.len() != 2 {
        return Err("usage: bifrost policy-source-identity SOURCE_ID POLICY_FILE".to_owned());
    }
    let source_id = PolicySourceIdentity::new(&args[0]);
    let source = read_bounded_policy_source(Path::new(&args[1]))?;
    let report = policy_source_identity(source_id, &source).map_err(|error| {
        format!(
            "cannot compute policy source identity for `{}`: {error}",
            args[0]
        )
    })?;
    let resolved = match &report.analyzer_free {
        PolicySourceIdentityResolution::Available { semantic_hash } => json!({
            "status": "available",
            "semantic_hash": semantic_hash.to_string(),
        }),
        PolicySourceIdentityResolution::WorkspaceRequired {
            diagnostic_code,
            message,
        } => json!({
            "status": "workspace-required",
            "diagnostic_code": diagnostic_code,
            "message": message,
        }),
    };
    Ok(json!({
        "format": "bifrost_policy_source_identity/v1",
        "source_id": report.source_identity.as_str(),
        "policy_file": args[1],
        "source_sha256": brokk_bifrost_analysis::analyzer::canonical_hash::lower_hex_string(&Sha256::digest(&source).into()),
        "authored_hash": report.authored_hash.to_string(),
        "resolved": resolved,
        "provenance": {
            "source_sha256": "raw-policy-file-bytes",
            "authored_hash": "PolicyRegistry::register_policy_bytes_deferred",
            "resolved": "PolicyRegistry::register_policy_bytes",
        },
        "engine_version": brokk_bifrost::BIFROST_VERSION,
        "build_identity": brokk_bifrost::BIFROST_BUILD_IDENTITY,
    }))
}

fn read_bounded_policy_source(path: &Path) -> Result<Vec<u8>, String> {
    let file = fs::File::open(path)
        .map_err(|error| format!("cannot read policy source `{}`: {error}", path.display()))?;
    let mut source = Vec::new();
    file.take((MAX_RQLP_SOURCE_BYTES + 1) as u64)
        .read_to_end(&mut source)
        .map_err(|error| format!("cannot read policy source `{}`: {error}", path.display()))?;
    if source.len() > MAX_RQLP_SOURCE_BYTES {
        return Err(format!(
            "policy source `{}` exceeds the {}-byte limit",
            path.display(),
            MAX_RQLP_SOURCE_BYTES
        ));
    }
    Ok(source)
}

fn run_prepare_open_packs(args: &[String]) -> Result<CliRunResult, String> {
    let mut cache_dir = None;
    let mut receipt_path = None;
    let mut env_path = None;
    let mut request_path = None;
    let mut identity_only = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--identity-only" if !identity_only => identity_only = true,
            "--cache-dir" => {
                if cache_dir.is_some() || args.get(index + 1).is_none_or(String::is_empty) {
                    return Err(
                        "--cache-dir requires one nonempty path and may appear once".to_owned()
                    );
                }
                index += 1;
                cache_dir = Some(PathBuf::from(&args[index]));
            }
            "--receipt-path" => {
                if receipt_path.is_some() || args.get(index + 1).is_none_or(String::is_empty) {
                    return Err(
                        "--receipt-path requires one nonempty path and may appear once".to_owned(),
                    );
                }
                index += 1;
                receipt_path = Some(PathBuf::from(&args[index]));
            }
            "--env-path" => {
                if env_path.is_some() || args.get(index + 1).is_none_or(String::is_empty) {
                    return Err(
                        "--env-path requires one nonempty path and may appear once".to_owned()
                    );
                }
                index += 1;
                env_path = Some(PathBuf::from(&args[index]));
            }
            "--request-path" => {
                if request_path.is_some() || args.get(index + 1).is_none_or(String::is_empty) {
                    return Err(
                        "--request-path requires one nonempty path and may appear once".to_owned(),
                    );
                }
                index += 1;
                request_path = Some(PathBuf::from(&args[index]));
            }
            option => return Err(format!("unknown prepare-open-packs option: {option}")),
        }
        index += 1;
    }
    if identity_only && request_path.is_some() {
        return Err("--request-path cannot be combined with --identity-only".to_owned());
    }
    let Some(cache_dir) = cache_dir else {
        return Err("usage: bifrost prepare-open-packs --cache-dir DIR --receipt-path FILE --env-path FILE [--request-path FILE] [--identity-only]".to_owned());
    };
    let profile = brokk_bifrost::open_pack_engine_profile();
    if identity_only {
        if receipt_path.is_some() || env_path.is_some() {
            return Err(
                "--identity-only cannot be combined with receipt or environment outputs".to_owned(),
            );
        }
        let identity =
            brokk_bifrost_semantic_packs::download::open_packs_cache_identity(&profile, &cache_dir)
                .map_err(|error| format!("cannot compute open-pack cache identity: {error}"))?;
        outln!("{identity}");
        return Ok(CliRunResult::Complete);
    }
    let receipt_path = receipt_path
        .ok_or_else(|| "--receipt-path is required unless --identity-only is used".to_owned())?;
    let env_path = env_path
        .ok_or_else(|| "--env-path is required unless --identity-only is used".to_owned())?;
    if receipt_path == env_path {
        return Err("receipt and environment output paths must differ".to_owned());
    }
    if request_path
        .as_ref()
        .is_some_and(|request| request == &receipt_path || request == &env_path)
    {
        return Err("request and output paths must differ".to_owned());
    }
    remove_prepare_output(&receipt_path)?;
    remove_prepare_output(&env_path)?;
    let executable_sha256 = executable_sha256()?;
    let request_result = pack_command_request(request_path.as_deref())?;
    let (request, selection_result) = match request_result {
        Ok(request) => {
            let selection = brokk_bifrost_semantic_packs::download::prepare_pack_request_at(
                &profile,
                &request,
                Some(cache_dir.as_path()),
            );
            (Some(request), selection)
        }
        Err(error) => (None, Err(error)),
    };
    let selected = selection_result.as_ref().ok().cloned();
    let mut outcome = brokk_bifrost_semantic_packs::download::acquisition_outcome(
        &profile,
        request.as_ref(),
        selection_result,
    );
    outcome["engine"]["executable_sha256"] = json!(executable_sha256);
    let is_selected = outcome["status"] == "selected";
    let outcome_bytes = serde_json::to_vec_pretty(&outcome)
        .map_err(|error| format!("cannot encode pack acquisition outcome: {error}"))?;

    if is_selected {
        let selection = selected
            .as_ref()
            .expect("selected acquisition outcome has selected roots");
        let mut environment = json!({
            "BIFROST_SEMANTIC_PACK_CACHE_ROOT": selection.semantic_cache_root.to_string_lossy(),
        });
        // Hosts and workflows pin this document's exact keys for catalog
        // releases, so it keeps the deprecated name until the v0.15.0 cutover.
        if let Some(policy_root) = selection.policy_pack_root.as_ref() {
            environment["BIFROST_OPEN_POLICY_PACK_ROOT"] = json!(policy_root.to_string_lossy());
        }
        if let Some(bundle_root) = selection.policy_bundle_root.as_ref() {
            environment[brokk_bifrost::policy::POLICY_BUNDLE_ROOT_ENV] =
                json!(bundle_root.to_string_lossy());
        }
        if let Some(bundle_root) = selection.semantic_bundle_root.as_ref() {
            environment["BIFROST_OPEN_SEMANTIC_PACK_BUNDLE"] = json!(bundle_root.to_string_lossy());
        }
        let environment = serde_json::to_vec_pretty(&environment)
            .map_err(|error| format!("cannot encode selected pack environment: {error}"))?;
        write_prepare_output(&env_path, &environment)?;
    }
    if let Err(message) = write_prepare_output(&receipt_path, &outcome_bytes) {
        if is_selected && let Err(cleanup_error) = remove_prepare_output(&env_path) {
            return Err(format!(
                "{message}; cannot remove environment output after outcome write failure: {cleanup_error}"
            ));
        }
        return Err(message);
    }

    if is_selected {
        let selection = selected.expect("selected acquisition outcome has selected roots");
        outln!("Verified open-pack selection {}", selection.selection_id);
        Ok(CliRunResult::Exit(0))
    } else {
        let failure_class = outcome["failure"]["class"]
            .as_str()
            .expect("failed acquisition outcome has a failure class");
        let failure_message = outcome["failure"]["message"]
            .as_str()
            .expect("failed acquisition outcome has a failure message");
        outln!("Open-pack acquisition failed: {failure_class} ({failure_message})");
        Ok(CliRunResult::Exit(1))
    }
}

/// Print the outcome of selecting a request's releases without acquiring them:
/// exit 0 when the engine admits one, 1 with the typed failure otherwise.
/// Without `--request-path`, the request is the one `prepare-open-packs`
/// derives from `PACK_SOURCE`, or the public default.
fn run_pack_admission(args: &[String]) -> Result<CliRunResult, String> {
    let usage = "usage: bifrost pack-admission --cache-dir DIR [--request-path FILE]";
    let (cache_dir, request_path) = match args {
        [cache_flag, cache_dir] if cache_flag == "--cache-dir" => (cache_dir, None),
        [cache_flag, cache_dir, request_flag, request_path]
            if cache_flag == "--cache-dir" && request_flag == "--request-path" =>
        {
            (cache_dir, Some(request_path))
        }
        _ => return Err(usage.to_owned()),
    };
    if cache_dir.is_empty() || request_path.is_some_and(String::is_empty) {
        return Err(usage.to_owned());
    }
    let profile = brokk_bifrost::open_pack_engine_profile();
    let request = pack_command_request(request_path.map(Path::new))?;
    let result = match &request {
        Ok(request) => brokk_bifrost_semantic_packs::download::admit_pack_request_at(
            &profile,
            request,
            Path::new(cache_dir),
        ),
        Err(error) => Err(error.clone()),
    };
    let mut outcome = brokk_bifrost_semantic_packs::download::admission_outcome(
        &profile,
        request.as_ref().ok(),
        result,
    );
    outcome["engine"]["executable_sha256"] = json!(executable_sha256()?);
    let admitted = outcome["status"] == "admitted";
    let encoded = serde_json::to_string_pretty(&outcome)
        .map_err(|error| format!("cannot encode pack admission outcome: {error}"))?;
    let mut stdout = report_stdout();
    writeln!(stdout, "{encoded}")
        .and_then(|()| stdout.flush())
        .map_err(|error| format!("pack admission outcome output failed: {error}"))?;
    Ok(CliRunResult::Exit(if admitted { 0 } else { 1 }))
}

/// The request a pack command acts on: the `--request-path` file, otherwise the
/// one `PACK_SOURCE` selects or the public default. A file that cannot be read
/// is a usage error; a request error is the command's typed outcome.
fn pack_command_request(
    request_path: Option<&Path>,
) -> Result<
    Result<
        brokk_bifrost_semantic_packs::download::PackRequest,
        brokk_bifrost_semantic_packs::download::OpenPackError,
    >,
    String,
> {
    Ok(match request_path {
        Some(_) if env::var_os("PACK_SOURCE").is_some_and(|value| !value.is_empty()) => Err(
            brokk_bifrost_semantic_packs::download::OpenPackError::Configuration(
                "PACK_SOURCE cannot be combined with --request-path".to_owned(),
            ),
        ),
        Some(path) => {
            let request_bytes = fs::read(path).map_err(|error| {
                format!("cannot read request file `{}`: {error}", path.display())
            })?;
            brokk_bifrost_semantic_packs::download::parse_pack_request(&request_bytes)
        }
        None => brokk_bifrost_semantic_packs::download::default_pack_request(),
    })
}

fn sha256_reader(mut reader: impl Read) -> io::Result<[u8; 32]> {
    let mut hasher = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buffer = vec![0; 256 * 1024];
    loop {
        let bytes_read = reader.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }
    Ok(hasher
        .finish()
        .as_ref()
        .try_into()
        .expect("SHA-256 digest length"))
}

fn executable_sha256() -> Result<String, String> {
    let path = env::current_exe().map_err(|error| format!("cannot locate executable: {error}"))?;
    let executable = fs::File::open(&path)
        .map_err(|error| format!("cannot read executable `{}`: {error}", path.display()))?;
    let digest = sha256_reader(executable)
        .map_err(|error| format!("cannot hash executable `{}`: {error}", path.display()))?;
    Ok(brokk_bifrost_analysis::analyzer::canonical_hash::lower_hex_string(&digest))
}

#[cfg(test)]
#[test]
fn sha256_reader_matches_sha2() {
    for size in [0, 123, 2 * 256 * 1024, 1024 * 1024 + 123] {
        let input: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let expected: [u8; 32] = Sha256::digest(&input).into();
        assert_eq!(
            sha256_reader(input.as_slice()).unwrap(),
            expected,
            "size {size}"
        );
    }
}

fn remove_prepare_output(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => fs::remove_file(path).map_err(|error| {
            format!(
                "cannot clear stale prepare output `{}`: {error}",
                path.display()
            )
        }),
        Ok(_) => Err(format!(
            "prepare output path `{}` is not a regular file",
            path.display()
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "cannot inspect prepare output `{}`: {error}",
            path.display()
        )),
    }
}

fn write_prepare_output(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|error| format!("cannot create prepare output directory: {error}"))?;
    let mut output = NamedTempFile::new_in(parent)
        .map_err(|error| format!("cannot create prepare output temporary file: {error}"))?;
    output
        .write_all(bytes)
        .map_err(|error| format!("cannot write prepare output temporary file: {error}"))?;
    output.persist(path).map_err(|error| {
        format!(
            "cannot write prepare output `{}`: {}",
            path.display(),
            error.error
        )
    })?;
    Ok(())
}

fn install_semantic_packs(bundle_dir: &Path, cache_root: &Path) -> Result<CliRunResult, String> {
    use brokk_bifrost::analyzer::semantic_model::{
        CATALOG_SCHEMA_VERSION, CatalogOpenMode, CatalogOptions, SemanticPackCatalog,
    };

    let cache_root = if cache_root.is_absolute() {
        cache_root.to_path_buf()
    } else {
        env::current_dir()
            .map_err(|error| format!("cannot resolve the current directory: {error}"))?
            .join(cache_root)
    };
    let catalog_root = cache_root.join(format!("semantic-pack-catalog.v{CATALOG_SCHEMA_VERSION}"));
    let catalog = SemanticPackCatalog::open(
        &catalog_root,
        CatalogOpenMode::ReadWrite,
        CatalogOptions::default(),
    )
    .map_err(|error| {
        format!(
            "cannot open semantic-pack catalog `{}`: {error}",
            catalog_root.display()
        )
    })?;
    let installations =
        brokk_bifrost::semantic_packs::release_bundle::install_release_bundle(bundle_dir, &catalog)
            .map_err(|error| {
                format!(
                    "cannot install semantic-pack bundle `{}`: {error}",
                    bundle_dir.display()
                )
            })?;
    if installations.is_empty() {
        return Err(format!(
            "semantic-pack bundle `{}` installed no compatible packs",
            bundle_dir.display()
        ));
    }
    let output = json!({
        "catalog_root": catalog_root,
        "installed": installations.iter().map(|installation| json!({
            "pack_id": installation.pack_id,
            "pack_version": installation.pack_version,
            "manifest_digest": installation.manifest_digest,
        })).collect::<Vec<_>>(),
    });
    outln!("{output}");
    Ok(CliRunResult::Complete)
}

fn has_policy_syntax(args: &[String]) -> bool {
    if PortableRuntimeCommand::from_args(args).is_some() {
        return false;
    }
    let mut index = 0;
    while index < args.len() {
        let argument = args[index].as_str();
        if matches!(
            argument,
            "--policy"
                | "--no-builtin-policies"
                | "--policy-file"
                | "--policy-pack"
                | "--policy-category"
                | "--policy-id"
                | "--exclude-policy-id"
                | "--list-policies"
                | "--list-row-schemas"
                | "--format"
                | "--fail-on"
                | "--on-inconclusive"
                | "--suppressions-file"
                | "--scope-file"
                | "--inline-suppression-prefix"
                | "--baseline-file"
                | "--accept-current"
                | "--evaluation-date"
                | "--diff-base"
                | "--diff-scoped"
                | "--no-incremental"
                | "--policy-timings"
                | "--policy-cost-hints"
                | "--policy-deadlines-ms"
                | "--output"
                | "--color"
                | "--verbose"
                | "--require-explicit-schema-versions"
                | "--explain-finding"
                | "--explain-candidate"
                | "--explain-candidate-source"
                | "--explain-near-misses"
                | "--explain-generation"
        ) {
            return true;
        }

        index += 1;
        if option_requires_value(argument) && index < args.len() {
            index += 1;
        }
    }
    false
}

fn option_requires_value(argument: &str) -> bool {
    matches!(
        argument,
        "--root"
            | "--workspace"
            | "--mcp"
            | "--server"
            | "--tool"
            | "--args"
            | "--diff-snapshot-object-dir"
            | "--query-file"
            | "--sources"
            | "--policy-file"
            | "--policy-pack"
            | "--policy-category"
            | "--policy-id"
            | "--exclude-policy-id"
            | "--format"
            | "--fail-on"
            | "--on-inconclusive"
            | "--suppressions-file"
            | "--scope-file"
            | "--inline-suppression-prefix"
            | "--baseline-file"
            | "--evaluation-date"
            | "--diff-base"
            | "--policy-cost-hints"
            | "--policy-deadlines-ms"
            | "--output"
            | "--color"
            | "--explain-finding"
            | "--explain-candidate"
            | "--explain-candidate-source"
            | "--explain-near-misses"
            | "--explain-generation"
    )
}

/// One `--explain-candidate` or `--explain-candidate-source` value:
/// `PATH:BYTE_START` or `PATH:BYTE_START-BYTE_END`. `flag` names the option
/// in every error.
///
/// The separator is the *last* colon before the offset, so a Windows-style
/// drive letter or a path containing a colon still parses. The offsets are
/// bytes, not lines or columns, because that is the domain key the explanation
/// library takes and inventing a second one would need a source read.
fn parse_explain_position(flag: &str, value: &str) -> Result<(String, u64, Option<u64>), String> {
    let (path, span) = value
        .rsplit_once(':')
        .ok_or_else(|| format!("Invalid {flag} `{value}`: expected PATH:BYTE_START[-BYTE_END]"))?;
    if path.is_empty() {
        return Err(format!("Invalid {flag} `{value}`: empty path"));
    }
    let parse_offset = |text: &str| -> Result<u64, String> {
        text.parse::<u64>()
            .map_err(|error| format!("Invalid {flag} byte offset `{text}` in `{value}`: {error}"))
    };
    match span.split_once('-') {
        Some((start, end)) => Ok((
            path.to_string(),
            parse_offset(start)?,
            Some(parse_offset(end)?),
        )),
        None => Ok((path.to_string(), parse_offset(span)?, None)),
    }
}

fn run_inner(
    mut args: impl Iterator<Item = String>,
    policy_invocation: bool,
    retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    selection: &HostApprovalSelection,
) -> Result<CliRunResult, String> {
    let mut root =
        env::current_dir().map_err(|err| format!("Failed to get current directory: {err}"))?;
    let mut root_explicit = false;
    let mut install = false;
    let mut named_workspaces = Vec::new();
    let mut mcp_mode: Option<String> = None;
    let mut run_repl = false;
    let mut tool_name: Option<String> = None;
    let mut tool_args = json!({});
    let mut tool_args_seen = false;
    let mut tool_sources = Vec::new();
    let mut without_project_build = false;
    let mut diff_snapshot_object_dir: Option<PathBuf> = None;
    let mut query_file: Option<String> = None;
    let mut workspace_scaled_limits = false;
    let mut render_options = McpRenderOptions::default();
    let mut no_line_numbers_seen = false;
    let mut policy_files = Vec::new();
    let mut policy_selection = BuiltInPolicySelection::default();
    let mut policy_flag = false;
    let mut no_builtin_policies = false;
    let mut listing: Option<PolicyListing> = None;
    let mut policy_format = PolicyOutputFormat::Human;
    let mut policy_format_seen = false;
    let mut policy_fail_on = PolicyFailOn::Warning;
    let mut policy_fail_on_seen = false;
    let mut policy_on_inconclusive = PolicyOnInconclusive::default();
    let mut policy_on_inconclusive_seen = false;
    let mut policy_suppressions = PolicySuppressionOptions::default();
    let mut policy_suppressions_seen = false;
    let mut policy_scope = PolicyScopeOptions::default();
    let mut policy_scope_seen = false;
    let mut policy_inline_suppressions = None;
    let mut policy_inline_suppressions_seen = false;
    let mut policy_baseline = PolicyBaselineOptions::default();
    let mut policy_baseline_seen = false;
    let mut accept_current = false;
    let mut policy_evaluation_date = None;
    let mut policy_diff_base: Option<String> = None;
    // Reuse is on by default; the switch exists to take it away for a run that
    // needs to compare against the full dual-snapshot evaluation.
    let mut policy_incremental = true;
    // Scope taint sink procedures to changed hunks from the diff base.
    let mut policy_diff_scoped = false;
    let mut policy_timings = false;
    let mut policy_cost_hints = None;
    let mut policy_deadlines = None;
    let mut policy_output: Option<PathBuf> = None;
    let mut policy_verbose = false;
    let mut policy_verbose_seen = false;
    let mut policy_color = PolicyColorMode::Auto;
    let mut policy_color_seen = false;
    let mut require_explicit_schema_versions = false;
    let mut explain_finding: Option<String> = None;
    let mut explain_candidate: Option<(String, u64, Option<u64>)> = None;
    let mut explain_candidate_source: Option<(String, u64, Option<u64>)> = None;
    let mut explain_generation: Option<ExplanationGeneration> = None;
    let mut explain_near_misses: Option<usize> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--install" => {
                if install {
                    return Err("--install may only be provided once".to_string());
                }
                install = true;
            }
            "--root" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--root requires a path".to_string())?;
                root = value.into();
                root_explicit = true;
            }
            "--workspace" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--workspace requires NAME=PATH".to_string())?;
                let (name, path) = value.split_once('=').ok_or_else(|| {
                    "--workspace requires NAME=PATH with a non-empty name and path".to_string()
                })?;
                if name.is_empty() || path.is_empty() {
                    return Err(
                        "--workspace requires NAME=PATH with a non-empty name and path".to_string(),
                    );
                }
                named_workspaces.push(NamedWorkspace::new(name.to_string(), path.into()));
            }
            "--mcp" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--mcp requires a toolset expression".to_string())?;
                mcp_mode = Some(value);
            }
            "--lsp" => {
                return Err(LSP_SERVER_MOVED.to_string());
            }
            "--repl" => {
                run_repl = true;
            }
            // DEPRECATED: superseded by `--mcp <toolsets>`. Kept as a
            // backwards-compatible alias and intentionally undocumented in
            // --help. `--server <value>` maps to `--mcp <value>`; `--server lsp`
            // fails, because the LSP server moved out of this repository.
            "--server" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--server requires a mode".to_string())?;
                eprintln!("bifrost: --server is deprecated; use --mcp <toolsets>");
                if value == "lsp" {
                    return Err(LSP_SERVER_MOVED.to_string());
                }
                mcp_mode = Some(value);
            }
            "--tool" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--tool requires a name".to_string())?;
                if tool_name.replace(value).is_some() {
                    return Err("--tool may only be provided once".to_string());
                }
            }
            "--args" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--args requires inline JSON".to_string())?;
                tool_args = serde_json::from_str(&value)
                    .map_err(|err| format!("--args must be valid JSON: {err}"))?;
                tool_args_seen = true;
            }
            "--diff-snapshot-object-dir" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--diff-snapshot-object-dir requires a path".to_string())?;
                diff_snapshot_object_dir = Some(value.into());
            }
            "--query-file" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--query-file requires a path".to_string())?;
                if query_file.replace(value).is_some() {
                    return Err("--query-file may only be provided once".to_string());
                }
            }
            "--hosted-resident" => {
                // The hosted service's resident server (#15007): fixed for the
                // process before any MCP service is constructed.
                brokk_bifrost::rmcp_host::enable_hosted_resident()?;
            }
            "--workspace-scaled-limits" => {
                if workspace_scaled_limits {
                    return Err("--workspace-scaled-limits may only be provided once".to_string());
                }
                workspace_scaled_limits = true;
            }
            "--without-project-build" => without_project_build = true,
            "--sources" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--sources requires a path".to_string())?;
                tool_sources.push(value);
            }
            "--policy" => {
                if policy_flag {
                    return Err("--policy may only be provided once".to_string());
                }
                policy_flag = true;
            }
            "--no-builtin-policies" => {
                if no_builtin_policies {
                    return Err("--no-builtin-policies may only be provided once".to_string());
                }
                no_builtin_policies = true;
            }
            "--policy-file" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--policy-file requires a path".to_string())?;
                policy_files.push(PathBuf::from(value));
            }
            "--policy-pack" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--policy-pack requires an id".to_string())?;
                policy_selection.packs.push(value);
            }
            "--policy-category" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--policy-category requires a category".to_string())?;
                policy_selection.categories.push(value);
            }
            "--policy-id" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--policy-id requires an id".to_string())?;
                policy_selection.policy_ids.push(value);
            }
            "--exclude-policy-id" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--exclude-policy-id requires an id".to_string())?;
                policy_selection.excluded_policy_ids.push(value);
            }
            "--list-policies" => select_listing(&mut listing, PolicyListing::Policies)?,
            "--list-row-schemas" => select_listing(&mut listing, PolicyListing::RowSchemas)?,
            "--explain-finding" => {
                let value = args.next().ok_or_else(|| {
                    "--explain-finding requires a finding id as run_policy reports it".to_string()
                })?;
                if explain_finding.is_some() {
                    return Err("--explain-finding may only be provided once".to_string());
                }
                explain_finding = Some(value);
            }
            "--explain-candidate" => {
                let value = args.next().ok_or_else(|| {
                    "--explain-candidate requires PATH:BYTE_START[-BYTE_END]".to_string()
                })?;
                if explain_candidate.is_some() {
                    return Err("--explain-candidate may only be provided once".to_string());
                }
                explain_candidate = Some(parse_explain_position("--explain-candidate", &value)?);
            }
            "--explain-candidate-source" => {
                let value = args.next().ok_or_else(|| {
                    "--explain-candidate-source requires PATH:BYTE_START[-BYTE_END]".to_string()
                })?;
                if explain_candidate_source.is_some() {
                    return Err("--explain-candidate-source may only be provided once".to_string());
                }
                explain_candidate_source = Some(parse_explain_position(
                    "--explain-candidate-source",
                    &value,
                )?);
            }
            "--explain-generation" => {
                let value = args.next().ok_or_else(|| {
                    "--explain-generation requires the workspace generation an explanation reports"
                        .to_string()
                })?;
                if explain_generation.is_some() {
                    return Err("--explain-generation may only be provided once".to_string());
                }
                explain_generation =
                    Some(value.parse::<ExplanationGeneration>().map_err(|error| {
                        format!("Invalid --explain-generation `{value}`: {error}")
                    })?);
            }
            "--explain-near-misses" => {
                let value = args.next().ok_or_else(|| {
                    format!(
                        "--explain-near-misses requires how many ranked subjects to retain, \
                         between 1 and {MAX_EXPLAIN_NEAR_MISSES}"
                    )
                })?;
                if explain_near_misses.is_some() {
                    return Err("--explain-near-misses may only be provided once".to_string());
                }
                explain_near_misses = Some(parse_explain_near_misses(&value)?);
            }
            "--format" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--format requires human, json, or sarif".to_string())?;
                if policy_format_seen {
                    return Err("--format may only be provided once".to_string());
                }
                policy_format = parse_policy_format(&value)?;
                policy_format_seen = true;
            }
            "--fail-on" => {
                let value = args.next().ok_or_else(|| {
                    "--fail-on requires never, finding, note, warning, or error".to_string()
                })?;
                if policy_fail_on_seen {
                    return Err("--fail-on may only be provided once".to_string());
                }
                policy_fail_on = parse_policy_fail_on(&value)?;
                policy_fail_on_seen = true;
            }
            "--on-inconclusive" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--on-inconclusive requires pass or unreliable".to_string())?;
                if policy_on_inconclusive_seen {
                    return Err("--on-inconclusive may only be provided once".to_string());
                }
                policy_on_inconclusive = parse_policy_on_inconclusive(&value)?;
                policy_on_inconclusive_seen = true;
            }
            "--suppressions-file" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--suppressions-file requires a path".to_string())?;
                if policy_suppressions_seen {
                    return Err("--suppressions-file may only be provided once".to_string());
                }
                let source = PolicySuppressionSource::explicit_portable(&value)
                    .map_err(|error| format!("Invalid --suppressions-file path: {error}"))?;
                policy_suppressions = PolicySuppressionOptions::new(source);
                policy_suppressions_seen = true;
            }
            "--scope-file" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--scope-file requires a path".to_string())?;
                if policy_scope_seen {
                    return Err("--scope-file may only be provided once".to_string());
                }
                let source = PolicyScopeSource::explicit_portable(&value)
                    .map_err(|error| format!("Invalid --scope-file path: {error}"))?;
                policy_scope = PolicyScopeOptions::new(source);
                policy_scope_seen = true;
            }
            "--inline-suppression-prefix" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--inline-suppression-prefix requires a word".to_string())?;
                if policy_inline_suppressions_seen {
                    return Err("--inline-suppression-prefix may only be provided once".to_string());
                }
                policy_inline_suppressions = Some(value);
                policy_inline_suppressions_seen = true;
            }
            "--baseline-file" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--baseline-file requires a path".to_string())?;
                if policy_baseline_seen {
                    return Err("--baseline-file may only be provided once".to_string());
                }
                let source = PolicyBaselineSource::explicit_portable(&value)
                    .map_err(|error| format!("Invalid --baseline-file path: {error}"))?;
                policy_baseline = PolicyBaselineOptions::new(source);
                policy_baseline_seen = true;
            }
            "--accept-current" => {
                if accept_current {
                    return Err("--accept-current may only be provided once".to_string());
                }
                accept_current = true;
            }
            "--no-incremental" => {
                if !policy_incremental {
                    return Err("--no-incremental may only be provided once".to_string());
                }
                policy_incremental = false;
            }
            "--policy-cost-hints" => {
                if policy_cost_hints.is_some() {
                    return Err("--policy-cost-hints may only be provided once".to_string());
                }
                let path = args
                    .next()
                    .ok_or_else(|| "--policy-cost-hints requires a path".to_string())?;
                let bytes = std::fs::read(Path::new(&path)).map_err(|error| {
                    format!("failed to read --policy-cost-hints {path}: {error}")
                })?;
                policy_cost_hints = Some(
                    serde_json::from_slice::<brokk_bifrost::policy::PolicyCostHints>(&bytes)
                        .map_err(|error| format!("Invalid --policy-cost-hints {path}: {error}"))?,
                );
            }
            "--policy-deadlines-ms" => {
                if policy_deadlines.is_some() {
                    return Err("--policy-deadlines-ms may only be provided once".to_string());
                }
                let path = args
                    .next()
                    .ok_or_else(|| "--policy-deadlines-ms requires a path".to_string())?;
                let bytes = std::fs::read(Path::new(&path)).map_err(|error| {
                    format!("failed to read --policy-deadlines-ms {path}: {error}")
                })?;
                policy_deadlines = Some(
                    serde_json::from_slice::<brokk_bifrost::policy::PolicyDeadlines>(&bytes)
                        .map_err(|error| {
                            format!("Invalid --policy-deadlines-ms {path}: {error}")
                        })?,
                );
            }
            "--policy-timings" => {
                if policy_timings {
                    return Err("--policy-timings may only be provided once".to_string());
                }
                policy_timings = true;
            }
            "--evaluation-date" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--evaluation-date requires YYYY-MM-DD".to_string())?;
                if policy_evaluation_date.is_some() {
                    return Err("--evaluation-date may only be provided once".to_string());
                }
                policy_evaluation_date =
                    Some(value.parse::<PolicyEvaluationDate>().map_err(|error| {
                        format!("Invalid --evaluation-date value: {value}. {error}.")
                    })?);
            }
            "--diff-base" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--diff-base requires a git revision".to_string())?;
                if policy_diff_base.replace(value).is_some() {
                    return Err("--diff-base may only be provided once".to_string());
                }
            }
            "--diff-scoped" => {
                if policy_diff_scoped {
                    return Err("--diff-scoped may only be provided once".to_string());
                }
                policy_diff_scoped = true;
            }
            "--output" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--output requires a path".to_string())?;
                if policy_output.replace(PathBuf::from(value)).is_some() {
                    return Err("--output may only be provided once".to_string());
                }
            }
            "--verbose" => {
                if policy_verbose_seen {
                    return Err("--verbose may only be provided once".to_string());
                }
                policy_verbose = true;
                policy_verbose_seen = true;
            }
            "--color" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--color requires auto, always, or never".to_string())?;
                if policy_color_seen {
                    return Err("--color may only be provided once".to_string());
                }
                policy_color = parse_policy_color(&value)?;
                policy_color_seen = true;
            }
            "--require-explicit-schema-versions" => {
                require_explicit_schema_versions = true;
            }
            "--no-line-numbers" => {
                no_line_numbers_seen = true;
                render_options.render_line_numbers = false;
            }
            "--help" | "-h" => {
                // Optional positional topic: `--help <tool>` shows that tool's
                // description and parameters. Ignore a following flag.
                let topic = args.next().filter(|a| !a.starts_with('-'));
                return print_help(topic.as_deref()).map(|()| CliRunResult::Complete);
            }
            "--version" | "-V" => {
                let host = selection.build(retention_budget)?;
                outln!("bifrost {}", env!("CARGO_PKG_VERSION"));
                outln!("{}", host_approval_witness(&host));
                // The shipped policy catalog is part of the behavior a version
                // names, so a catalog change must surface here as a version
                // event rather than a silent behavior change. The first line
                // keeps its exact historical shape for existing parsers.
                let catalog = built_in_policy_catalog().map_err(|error| error.to_string())?;
                for line in builtin_pack_witness_lines(catalog.document(), catalog.digest()) {
                    outln!("{line}");
                }
                return Ok(CliRunResult::Complete);
            }
            "--build-identity" => {
                outln!("{}", brokk_bifrost::BIFROST_BUILD_IDENTITY);
                return Ok(CliRunResult::Complete);
            }
            other => {
                return Err(format!("Unknown argument: {other}"));
            }
        }
    }

    if without_project_build
        && tool_name.is_none()
        && (!policy_invocation || tool_sources.is_empty())
    {
        return Err(
            "--without-project-build requires --tool or a policy run with --sources".into(),
        );
    }

    if !named_workspaces.is_empty() {
        if root_explicit {
            return Err("--workspace cannot be combined with --root".to_string());
        }
        if mcp_mode.is_none() {
            return Err("--workspace requires --mcp".to_string());
        }
        if diff_snapshot_object_dir.is_some() {
            return Err("--diff-snapshot-object-dir is not available with --workspace".to_string());
        }
    }

    let host = selection.build(retention_budget)?;

    if policy_invocation {
        if query_file.is_some()
            || tool_name.is_some()
            || tool_args_seen
            || run_repl
            || mcp_mode.is_some()
            || no_line_numbers_seen
            || diff_snapshot_object_dir.is_some()
            || workspace_scaled_limits
            || install
        {
            return Err(
                "policy options cannot be combined with --install, --query-file, --tool, --args, --mcp, --repl, --no-line-numbers, --workspace-scaled-limits, or --diff-snapshot-object-dir"
                    .to_string(),
            );
        }
        if let Some(listing) = listing {
            let flag = listing.flag();
            if explain_finding.is_some()
                || explain_candidate.is_some()
                || explain_candidate_source.is_some()
                || explain_near_misses.is_some()
                || explain_generation.is_some()
            {
                return Err(format!(
                    "{flag} cannot be combined with --explain-finding, --explain-candidate, --explain-candidate-source, --explain-near-misses, or --explain-generation"
                ));
            }
            if !policy_files.is_empty()
                || !policy_selection.is_empty()
                || policy_flag
                || no_builtin_policies
                || policy_format_seen
                || policy_fail_on_seen
                || policy_on_inconclusive_seen
                || policy_suppressions_seen
                || policy_scope_seen
                || policy_inline_suppressions_seen
                || policy_baseline_seen
                || accept_current
                || policy_evaluation_date.is_some()
                || policy_diff_base.is_some()
                || !policy_incremental
                || policy_timings
                || policy_cost_hints.is_some()
                || policy_deadlines.is_some()
                || policy_output.is_some()
                || policy_verbose_seen
                || policy_color_seen
                || require_explicit_schema_versions
                || !tool_sources.is_empty()
            {
                return Err(format!(
                    "{flag} cannot be combined with policy selection or evaluation options"
                ));
            }
            let encoded = match listing {
                PolicyListing::Policies => {
                    let catalog = built_in_policy_catalog().map_err(|error| error.to_string())?;
                    serde_json::to_string_pretty(catalog.document()).map_err(|error| {
                        format!("failed to serialize built-in policy catalog: {error}")
                    })?
                }
                PolicyListing::RowSchemas => {
                    serde_json::to_string_pretty(&relation_schema_catalog()).map_err(|error| {
                        format!("failed to serialize relation schema catalog: {error}")
                    })?
                }
            };
            outln!("{encoded}");
            return Ok(CliRunResult::Complete);
        }
        if no_builtin_policies {
            if !policy_selection.is_empty() {
                return Err(
                    "--no-builtin-policies cannot be combined with --policy-pack, --policy-category, --policy-id, or --exclude-policy-id"
                        .to_string(),
                );
            }
            if policy_files.is_empty() {
                return Err("--no-builtin-policies requires at least one --policy-file".to_string());
            }
        }
        if policy_format != PolicyOutputFormat::Human && (policy_verbose_seen || policy_color_seen)
        {
            return Err("--verbose and --color are only valid with --format human".to_string());
        }
        if accept_current {
            // Findings are the expected input of an acceptance run, so a
            // gating threshold is meaningless; and a baseline is defined by a
            // full run, never by a diff classification.
            if policy_fail_on_seen {
                return Err("--accept-current cannot be combined with --fail-on".to_string());
            }
            if policy_diff_base.is_some() {
                return Err("--accept-current cannot be combined with --diff-base".to_string());
            }
            policy_fail_on = PolicyFailOn::Never;
        }
        if policy_diff_scoped && policy_diff_base.is_none() {
            return Err("--diff-scoped requires --diff-base REV".to_string());
        }
        if policy_diff_scoped && !policy_incremental {
            return Err("--diff-scoped cannot be combined with --no-incremental".to_string());
        }
        let explain_mode = explanation_mode(
            explain_finding,
            explain_candidate,
            explain_candidate_source,
            explain_near_misses,
        )?;
        if explain_mode.is_none() && explain_generation.is_some() {
            return Err(
                "--explain-generation requires --explain-finding, --explain-candidate, or --explain-near-misses"
                    .to_string(),
            );
        }
        if explain_mode.is_some() {
            // An explanation is a query about one policy, not a gate over a
            // workspace, so every option that shapes a gate is refused rather
            // than silently ignored.
            if policy_format_seen
                || policy_fail_on_seen
                || policy_on_inconclusive_seen
                || policy_suppressions_seen
                || policy_scope_seen
                || policy_inline_suppressions_seen
                || policy_baseline_seen
                || accept_current
                || policy_evaluation_date.is_some()
                || policy_diff_base.is_some()
                || policy_timings
                || policy_cost_hints.is_some()
                || policy_deadlines.is_some()
                || policy_verbose_seen
                || policy_color_seen
                || !tool_sources.is_empty()
            {
                return Err(
                    "--explain-finding, --explain-candidate, and --explain-near-misses cannot be combined with --format, --fail-on, --on-inconclusive, --suppressions-file, --scope-file, --inline-suppression-prefix, --baseline-file, --accept-current, --evaluation-date, --diff-base, --policy-timings, --policy-cost-hints, --policy-deadlines-ms, --verbose, --color, or --sources"
                        .to_string(),
                );
            }
        }
        // An explicit selection of any kind replaces the zero-configuration
        // default; --no-builtin-policies asserts a controlled run stays free
        // of shipped policies even when no explicit input survived.
        let mut use_builtin_default =
            policy_files.is_empty() && policy_selection.is_empty() && !no_builtin_policies;
        if use_builtin_default && explain_mode.is_some() {
            // An explanation is about exactly one policy, so the multi-policy
            // shipped catalog can never be its implicit subject.
            return Err(
                "policy explanation requires an explicit --policy-file or built-in policy selector"
                    .to_string(),
            );
        }
        acquire_open_packs_and_install_semantic_model_packs()?;
        // Policy-bundle entries run only when named by ID; they never widen a
        // default, pack, or category selection.
        let bundle_inputs = policy_bundles()
            .and_then(|bundles| bundles.take_selected(&mut policy_selection))
            .map_err(|error| error.to_string())?;
        if !bundle_inputs.is_empty() {
            use_builtin_default = false;
        }
        let (mut policy_inputs, builtin_selection, builtin_pack_rejections) =
            if use_builtin_default || !policy_selection.is_empty() {
                let catalog = built_in_policy_catalog().map_err(|error| error.to_string())?;
                if use_builtin_default {
                    refuse_default_run_without_runnable_policies(catalog.document())?;
                }
                let effective_selection = if use_builtin_default {
                    BuiltInPolicySelection {
                        packs: catalog
                            .document()
                            .packs
                            .iter()
                            .map(|pack| pack.id.clone())
                            .collect(),
                        ..BuiltInPolicySelection::default()
                    }
                } else {
                    policy_selection
                };
                let selected = catalog
                    .select(&effective_selection)
                    .map_err(|error| error.to_string())?;
                // A run with no built-in selector ran no built-in policy, so it has no
                // built-in selection to record.
                let builtin_selection = (!effective_selection.is_empty()).then(|| {
                    BuiltInPolicySelectionRecord::new(
                        catalog,
                        &selected,
                        &effective_selection.excluded_policy_ids,
                    )
                });
                let policy_inputs = selected
                    .into_iter()
                    .map(PolicyEvaluationInput::selected_builtin)
                    .collect::<Vec<_>>();
                let builtin_pack_rejections = if effective_selection.is_empty() {
                    Vec::new()
                } else {
                    catalog.rejection_notices(&effective_selection)
                };
                (policy_inputs, builtin_selection, builtin_pack_rejections)
            } else {
                (Vec::new(), None, Vec::new())
            };
        policy_inputs.extend(bundle_inputs);
        policy_inputs.extend(
            policy_files
                .into_iter()
                .map(PolicyEvaluationInput::workspace_file),
        );
        if let Some(mode) = explain_mode {
            let status = match mode {
                ExplanationMode::Explanation(target) => run_policy_explain_mode_with_host(
                    &root,
                    &policy_inputs,
                    &target,
                    explain_generation,
                    policy_output,
                    retention_budget,
                    &host,
                ),
                ExplanationMode::NearMiss(max_candidates) => run_policy_near_miss_mode_with_host(
                    &root,
                    &policy_inputs,
                    max_candidates,
                    explain_generation,
                    policy_output,
                    retention_budget,
                    &host,
                ),
            };
            return Ok(CliRunResult::PolicyStatus(status));
        }
        let status = run_policy_mode(
            PolicyModeRequest {
                root,
                format: policy_format,
                fail_on: policy_fail_on,
                on_inconclusive: policy_on_inconclusive,
                evaluation_date: policy_evaluation_date,
                suppressions: policy_suppressions,
                scope: policy_scope,
                inline_suppressions: policy_inline_suppressions,
                baseline: policy_baseline,
                accept_current,
                diff_base: policy_diff_base,
                diff_scoped: policy_diff_scoped,
                incremental: policy_incremental,
                policy_timings,
                policy_cost_hints: policy_cost_hints.unwrap_or_default(),
                policy_deadlines: policy_deadlines.unwrap_or_default(),
                output: policy_output,
                verbose: policy_verbose,
                color: policy_color,
                require_explicit_schema_versions,
                sources: tool_sources,
                without_project_build,
                builtin_selection,
                builtin_pack_rejections,
            },
            &policy_inputs,
            retention_budget,
            &host,
        );
        return Ok(CliRunResult::PolicyStatus(status));
    }

    if install {
        if root_explicit
            || !named_workspaces.is_empty()
            || mcp_mode.is_some()
            || run_repl
            || tool_name.is_some()
            || tool_args_seen
            || !tool_sources.is_empty()
            || diff_snapshot_object_dir.is_some()
            || query_file.is_some()
            || no_line_numbers_seen
            || workspace_scaled_limits
        {
            return Err("--install cannot be combined with other options".to_string());
        }
        install_mcp_hosts()?;
        return Ok(CliRunResult::Complete);
    }

    if let Some(query_file) = query_file {
        if tool_name.is_some()
            || tool_args_seen
            || run_repl
            || mcp_mode.is_some()
            || diff_snapshot_object_dir.is_some()
        {
            return Err(
                "--query-file cannot be combined with --tool, --args, --mcp, --repl, or --diff-snapshot-object-dir"
                    .to_string(),
            );
        }
        if !tool_sources.is_empty() {
            return Err("--query-file cannot be combined with --sources".to_string());
        }
        let query_args = json!({ "query_file": query_file });
        // Validation and acquisition refusals keep the structured `isError`
        // output `run_tool` gives every other `--query-file` failure, with
        // validation still preceding acquisition.
        if let Err(failure) = validate_one_shot_tool_arguments(&root, "query_code", &query_args)
            .and_then(|()| acquire_open_packs_and_install_semantic_model_packs())
        {
            return Err(report_tool_failure(failure));
        }
        return run_tool(
            root,
            "query_code",
            query_args,
            ToolSourceScope {
                sources: &[],
                options: ScopedProjectOptions::default()
                    .with_host_activation_context(Arc::clone(&host)),
            },
            render_options,
            None,
            workspace_scaled_limits,
        )
        .map(|()| CliRunResult::Complete);
    }

    if workspace_scaled_limits {
        return Err("--workspace-scaled-limits requires --query-file".to_string());
    }

    if let Some(tool_name) = tool_name {
        if run_repl || mcp_mode.is_some() {
            return Err("--tool cannot be combined with --mcp or --repl".to_string());
        }
        let diff_snapshot_object_dir = diff_snapshot_object_dir
            .map(validate_diff_snapshot_object_dir)
            .transpose()?;
        validate_one_shot_tool_arguments(&root, &tool_name, &tool_args)?;
        if tool_activates_open_packs(&tool_name) {
            acquire_open_packs_and_install_semantic_model_packs()?;
        } else {
            install_semantic_model_packs_for_process()?;
        }
        return run_tool(
            root,
            &tool_name,
            tool_args,
            ToolSourceScope {
                sources: &tool_sources,
                options: ScopedProjectOptions {
                    without_project_build,
                    host_activation: Arc::clone(&host),
                },
            },
            render_options,
            diff_snapshot_object_dir,
            false,
        )
        .map(|()| CliRunResult::Complete);
    }

    if !tool_sources.is_empty() {
        return Err("--sources may only be used with --tool".to_string());
    }

    if run_repl && mcp_mode.is_some() {
        return Err("--repl cannot be combined with --mcp".to_string());
    }

    if !root_explicit && mcp_mode.is_none() {
        eprintln!(
            "bifrost: no --root supplied, using current directory: {}",
            escape_terminal_text(root.to_string_lossy().as_ref())
        );
    }

    if run_repl {
        if diff_snapshot_object_dir.is_some() {
            return Err("--diff-snapshot-object-dir is only valid with --tool or MCP server mode; it cannot be combined with --repl".to_string());
        }
        acquire_open_packs_and_install_semantic_model_packs()?;
        return run_code_query_repl(root, Arc::clone(&host)).map(|()| CliRunResult::Complete);
    }

    let mode = mcp_mode.as_deref().unwrap_or("searchtools");
    // The no-argument compatibility mode still analyzes cwd. An explicit MCP
    // launch without a root starts unbound so package-local command cwd never
    // becomes analyzer scope.
    let initial_root = if !named_workspaces.is_empty() {
        None
    } else if root_explicit || mcp_mode.is_none() {
        Some(root)
    } else {
        None
    };
    let spec = resolve_server_spec_for_render_options(mode, render_options)?;
    let diff_snapshot_object_dir = diff_snapshot_object_dir
        .map(validate_diff_snapshot_object_dir)
        .transpose()?;
    // The transport answers `initialize` and `tools/list` without waiting
    // for the network; consumers of the packs wait for, or report, the
    // acquisition instead (#11030).
    brokk_bifrost::open_packs::start_open_pack_acquisition()?;
    install_semantic_model_packs_for_process()?;
    if named_workspaces.is_empty() {
        run_stdio_server_with_host_activation_context(
            initial_root,
            render_options,
            &spec,
            diff_snapshot_object_dir,
            brokk_bifrost::BIFROST_BUILD_IDENTITY,
            Arc::clone(&host),
        )
    } else {
        run_named_workspace_stdio_server_with_host_activation_context(
            named_workspaces,
            render_options,
            &spec,
            brokk_bifrost::BIFROST_BUILD_IDENTITY,
            Arc::clone(&host),
        )
    }
    .map(|()| CliRunResult::Complete)
}

/// The `bifrost scan [PATH]` subcommand: the zero-configuration
/// shipped-product entry point (issue #2882).
///
/// A scan activates every built-in policy pack the build ships against one
/// project path -- no `--policy-file`, no selectors -- and witnesses the
/// activated pack set on stderr in the same line shape `--version` prints, so
/// an external evaluation can record exactly which shipped catalog decided.
/// The subcommand is additive: the flag-based policy surface, which
/// benchmark-controlled runs configure explicitly, is untouched.
///
/// An empty catalog is unreliable unless the user disabled acquisition.
fn run_scan(
    mut args: impl Iterator<Item = String>,
    retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    approval_selection: &HostApprovalSelection,
) -> Result<CliRunResult, String> {
    let mut path: Option<PathBuf> = None;
    let mut list_builtin = false;
    let mut format = PolicyOutputFormat::Human;
    let mut format_seen = false;
    let mut fail_on = PolicyFailOn::Warning;
    let mut fail_on_seen = false;
    let mut evaluation_date = None;
    let mut incremental = true;
    let mut output: Option<PathBuf> = None;
    let mut verbose = false;
    let mut color = PolicyColorMode::Auto;
    let mut color_seen = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--list-builtin-policies" => {
                if list_builtin {
                    return Err("--list-builtin-policies may only be provided once".to_string());
                }
                list_builtin = true;
            }
            "--format" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--format requires human, json, or sarif".to_string())?;
                if format_seen {
                    return Err("--format may only be provided once".to_string());
                }
                format = parse_policy_format(&value)?;
                format_seen = true;
            }
            "--fail-on" => {
                let value = args.next().ok_or_else(|| {
                    "--fail-on requires never, finding, note, warning, or error".to_string()
                })?;
                if fail_on_seen {
                    return Err("--fail-on may only be provided once".to_string());
                }
                fail_on = parse_policy_fail_on(&value)?;
                fail_on_seen = true;
            }
            "--evaluation-date" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--evaluation-date requires YYYY-MM-DD".to_string())?;
                if evaluation_date.is_some() {
                    return Err("--evaluation-date may only be provided once".to_string());
                }
                evaluation_date = Some(value.parse::<PolicyEvaluationDate>().map_err(|error| {
                    format!("Invalid --evaluation-date value: {value}. {error}.")
                })?);
            }
            "--no-incremental" => {
                if !incremental {
                    return Err("--no-incremental may only be provided once".to_string());
                }
                incremental = false;
            }
            "--output" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--output requires a path".to_string())?;
                if output.replace(PathBuf::from(value)).is_some() {
                    return Err("--output may only be provided once".to_string());
                }
            }
            "--verbose" => {
                if verbose {
                    return Err("--verbose may only be provided once".to_string());
                }
                verbose = true;
            }
            "--color" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--color requires auto, always, or never".to_string())?;
                if color_seen {
                    return Err("--color may only be provided once".to_string());
                }
                color = parse_policy_color(&value)?;
                color_seen = true;
            }
            "--help" | "-h" => {
                print_scan_help();
                return Ok(CliRunResult::Complete);
            }
            positional if !positional.starts_with('-') => {
                if path.replace(PathBuf::from(positional)).is_some() {
                    return Err("scan accepts at most one project path".to_string());
                }
            }
            other => {
                return Err(format!(
                    "Unknown scan argument: {other}. Run `bifrost scan --help` for the scan options."
                ));
            }
        }
    }

    if list_builtin {
        // A listing answers what ships without running anything, so it
        // refuses every option that would shape a run -- the same discipline
        // the top-level catalog listings follow.
        if path.is_some()
            || format_seen
            || fail_on_seen
            || evaluation_date.is_some()
            || !incremental
            || output.is_some()
            || verbose
            || color_seen
        {
            return Err(
                "--list-builtin-policies cannot be combined with a project path or evaluation options"
                    .to_string(),
            );
        }
        let catalog = built_in_policy_catalog().map_err(|error| error.to_string())?;
        let encoded = serde_json::to_string_pretty(catalog.document())
            .map_err(|error| format!("failed to serialize built-in policy catalog: {error}"))?;
        outln!("{encoded}");
        return Ok(CliRunResult::Complete);
    }

    if format != PolicyOutputFormat::Human && (verbose || color_seen) {
        return Err("--verbose and --color are only valid with --format human".to_string());
    }

    let root = match path {
        Some(path) => path,
        None => {
            let current = env::current_dir()
                .map_err(|error| format!("Failed to get current directory: {error}"))?;
            eprintln!(
                "bifrost scan: no project path supplied, scanning current directory: {}",
                escape_terminal_text(current.to_string_lossy().as_ref())
            );
            current
        }
    };
    if !root.is_dir() {
        return Err(format!("scan path is not a directory: {}", root.display()));
    }

    let rules = match resolve_scan_rules() {
        Ok(rules) => rules,
        Err(outcome) => {
            return Ok(CliRunResult::PolicyStatus(
                outcome.report(format, output.as_deref()),
            ));
        }
    };
    let host = approval_selection.build(retention_budget)?;
    eprintln!("{}", host_approval_witness(&host));
    let status = run_policy_mode(
        PolicyModeRequest {
            root,
            format,
            fail_on,
            on_inconclusive: PolicyOnInconclusive::default(),
            evaluation_date,
            suppressions: PolicySuppressionOptions::default(),
            scope: PolicyScopeOptions::default(),
            inline_suppressions: None,
            baseline: PolicyBaselineOptions::default(),
            accept_current: false,
            diff_base: None,
            diff_scoped: false,
            incremental,
            policy_timings: false,
            policy_cost_hints: Default::default(),
            policy_deadlines: Default::default(),
            output,
            verbose,
            color,
            require_explicit_schema_versions: false,
            builtin_selection: Some(rules.selection),
            builtin_pack_rejections: rules.rejections,
            sources: Vec::new(),
            without_project_build: false,
        },
        &rules.inputs,
        retention_budget,
        &host,
    );
    Ok(CliRunResult::PolicyStatus(status))
}

/// The pack-identity witness lines shared by `--version` and `scan`: one
/// `builtin-policy-pack <id>@<version> policies=<count>` line per shipped
/// pack, then the catalog digest. One shape on both surfaces, so a parser of
/// either cannot drift from the other and a shipped-catalog change is the
/// same visible event everywhere.
fn builtin_pack_witness_lines(
    document: &BuiltInPolicyCatalogManifest,
    digest: &str,
) -> Vec<String> {
    let mut lines = Vec::with_capacity(document.packs.len() + 1);
    for pack in &document.packs {
        lines.push(format!(
            "builtin-policy-pack {}@{} policies={}",
            pack.id,
            pack.version,
            pack.policies.len()
        ));
    }
    for rejected in &document.rejected_packs {
        lines.push(format!(
            "builtin-policy-pack-rejected {} reason={}: {}",
            escape_terminal_text(&rejected.pack),
            rejected.reason.label(),
            escape_terminal_text(&rejected.message)
        ));
    }
    for rejected in &document.rejected_policies {
        lines.push(format!(
            "builtin-policy-rejected {}/{} reason={}: {}",
            escape_terminal_text(&rejected.pack),
            escape_terminal_text(&rejected.id),
            rejected.reason.label(),
            escape_terminal_text(&rejected.message)
        ));
    }
    lines.push(format!("builtin-policy-catalog sha256={digest}"));
    lines
}

/// Refuse a default run when the loaded packs hold no policy a default
/// selection runs but the catalog rejected a pack or policy that may have:
/// the run would evaluate nothing, and its selection error would not say
/// why (#10941).
fn refuse_default_run_without_runnable_policies(
    document: &BuiltInPolicyCatalogManifest,
) -> Result<(), String> {
    let runnable = document
        .packs
        .iter()
        .flat_map(|pack| pack.policies.iter())
        .any(|policy| policy.activation == PolicyActivation::Default);
    let lost = document
        .rejected_packs
        .iter()
        .filter(|rejected| rejected.reason.may_lose_policies())
        .map(ToString::to_string)
        .chain(document.rejected_policies.iter().map(ToString::to_string))
        .collect::<Vec<_>>();
    if !runnable && !lost.is_empty() {
        return Err(format!(
            "the built-in policy catalog loaded no policy a default run selects and rejected {}",
            lost.join("; ")
        ));
    }
    Ok(())
}

struct ScanRules {
    selection: BuiltInPolicySelectionRecord,
    rejections: Vec<BuiltInRejectionNotice>,
    inputs: Vec<PolicyEvaluationInput>,
}

fn resolve_scan_rules() -> Result<ScanRules, UnevaluatedScan> {
    acquire_open_packs_and_install_semantic_model_packs().map_err(UnevaluatedScan::unavailable)?;
    let catalog = built_in_policy_catalog().map_err(UnevaluatedScan::unavailable)?;
    let document = catalog.document();
    for line in builtin_pack_witness_lines(document, catalog.digest()) {
        eprintln!("{line}");
    }
    refuse_default_run_without_runnable_policies(document).map_err(UnevaluatedScan::unavailable)?;
    if document.packs.is_empty() {
        return Err(UnevaluatedScan::empty_catalog());
    }
    let selection = BuiltInPolicySelection {
        packs: document.packs.iter().map(|pack| pack.id.clone()).collect(),
        ..BuiltInPolicySelection::default()
    };
    let selected = catalog
        .select(&selection)
        .map_err(|error| UnevaluatedScan::Unavailable {
            reason: "no-default-policies".to_owned(),
            detail: error.to_string(),
        })?;
    eprintln!("{}", scan_activation_summary(document, selected.len()));
    Ok(ScanRules {
        selection: BuiltInPolicySelectionRecord::new(catalog, &selected, &[]),
        rejections: catalog.rejection_notices(&selection),
        inputs: selected
            .into_iter()
            .map(PolicyEvaluationInput::selected_builtin)
            .collect(),
    })
}

enum UnevaluatedScan {
    OptOut,
    Unavailable { reason: String, detail: String },
}

impl UnevaluatedScan {
    fn unavailable(error: impl ToString) -> Self {
        Self::Unavailable {
            reason: "unavailable".to_owned(),
            detail: error.to_string(),
        }
    }

    fn empty_catalog() -> Self {
        use brokk_bifrost::open_packs::{acquisition_miss_detail, acquisition_report};
        use brokk_bifrost_analysis::analyzer::semantic_model::OpenPackAcquisition;

        // Disabling acquisition does not disable explicit policy roots.
        let configured = brokk_bifrost_policy::policy_pack_roots_from_env()
            .expect("the loaded catalog validated the policy root variables")
            .is_some();
        let empty_roots = "the configured policy roots supplied no rule packs";
        let detail = match acquisition_report() {
            _ if configured => empty_roots,
            OpenPackAcquisition::Disabled => return Self::OptOut,
            OpenPackAcquisition::ExplicitSemanticBundle => {
                "an explicit semantic bundle replaced acquisition and no policy packs were supplied"
            }
            OpenPackAcquisition::PolicyRootsWithoutSemanticBundle => empty_roots,
            OpenPackAcquisition::SelectedEmpty { reason } => {
                if let Some(message) = acquisition_miss_detail() {
                    eprintln!(
                        "bifrost scan: Set BIFROST_POLICY_PACK_ROOT to a directory of rule packs."
                    );
                    return Self::Unavailable {
                        reason,
                        detail: message.to_owned(),
                    };
                }
                "the selected release supplied no policy packs"
            }
            OpenPackAcquisition::Selected => "the selected release supplied no policy packs",
            OpenPackAcquisition::NotReported => "the host did not report open-pack acquisition",
            OpenPackAcquisition::Pending => {
                return Self::Unavailable {
                    reason: "pending".to_owned(),
                    detail: "open-pack acquisition is still running".to_owned(),
                };
            }
            OpenPackAcquisition::Failed { message } => return Self::unavailable(message),
        };
        Self::Unavailable {
            reason: "no-active-rule-packs".to_owned(),
            detail: detail.to_owned(),
        }
    }

    fn report(self, format: PolicyOutputFormat, output: Option<&Path>) -> u8 {
        let (reason, detail, mut status) = match &self {
            Self::OptOut => (
                "no-active-rule-packs",
                "open-pack acquisition is disabled by BIFROST_OPEN_PACKS_DISABLE",
                POLICY_EXIT_CLEAN,
            ),
            Self::Unavailable { reason, detail } => {
                (reason.as_str(), detail.as_str(), POLICY_EXIT_UNRELIABLE)
            }
        };
        if matches!(format, PolicyOutputFormat::Json) {
            let mut report = serde_json::json!({
                "schema_version": 1,
                "status": "not-evaluated",
                "reason": reason,
                "findings": [],
            });
            if matches!(self, Self::Unavailable { .. }) {
                report["detail"] = detail.into();
            }
            if let Err(error) = write_json_document(&report.to_string(), output, "report") {
                eprintln!(
                    "bifrost: policy report output failed: {}",
                    escape_terminal_text(&error)
                );
                status = POLICY_EXIT_UNRELIABLE;
            }
        }
        eprintln!(
            "bifrost scan: no rules were evaluated ({reason}): {}",
            escape_terminal_text(detail)
        );
        status
    }
}

/// `evaluated` is the size of the scan's own selection: opt-in
/// policies that only a `--policy-id` names are shipped but not evaluated.
fn scan_activation_summary(document: &BuiltInPolicyCatalogManifest, evaluated: usize) -> String {
    let shipped: usize = document.packs.iter().map(|pack| pack.policies.len()).sum();
    format!(
        "bifrost scan: activated {} built-in policy packs ({shipped} policies shipped, {evaluated} evaluated)",
        document.packs.len(),
    )
}

fn print_scan_help() {
    outln!(
        "bifrost scan {} — evaluate the host-supplied policy catalog on a project.",
        env!("CARGO_PKG_VERSION")
    );
    let body = r#"
USAGE:
    bifrost scan [PATH] [OPTIONS]
    bifrost scan --list-builtin-policies

    PATH is the project root to scan (default: current directory).

    A scan activates the complete host-supplied policy catalog -- no --policy-file,
    no selectors -- and prints the activated pack identities, versions, and
    the catalog SHA-256 to stderr before the report, in the same line shape
    `bifrost --version` prints. Exit status follows the policy contract:
    0 clean, 1 findings at or above the --fail-on threshold, 2 unreliable.
    The core engine ships no rules. A host acquires verified rules from bifrost-packs.
    With no active rule packs, the scan exits 2. It exits 0 in this case only
    if you set BIFROST_OPEN_PACKS_DISABLE=1 and supplied no policy pack roots.

OPTIONS:
    --list-builtin-policies
                           Print the shipped built-in policy catalog as JSON and exit
                           without scanning anything. Cannot be combined with a project
                           path or evaluation options.
    --format FORMAT        Report output: human, json, or sarif (default: human)
    --fail-on THRESHOLD    Finding threshold: never, finding, note, warning, or error
                           (default: warning; finding includes unrated findings)
    --evaluation-date YYYY-MM-DD
                           Evaluate suppression expiration on this UTC date (default: today)
    --no-incremental       Evaluate in full without policy-unit cache access
    --output PATH          Atomically write the report to PATH instead of stdout
    --verbose              Include complete evidence and rule details in human output
    --color MODE           Human output color: auto, always, or never (default: auto)
    -h, --help             Show this help

EXAMPLES:
    # The shipped product, out of the box:
    bifrost scan /path/to/project

    # Machine-readable report with the pack witness on stderr:
    bifrost scan /path/to/project --format json

    # Discover what ships without running anything:
    bifrost scan --list-builtin-policies

For explicit policy selection, suppressions, baselines, and diff gating, use
the policy options on the flag surface: see `bifrost --help`.
"#;
    out!("{body}");
}

fn validate_diff_snapshot_object_dir(path: PathBuf) -> Result<PathBuf, String> {
    let path = path.canonicalize().map_err(|err| {
        format!(
            "Failed to resolve --diff-snapshot-object-dir {}: {err}",
            path.display()
        )
    })?;
    if !path.is_dir() {
        return Err(format!(
            "--diff-snapshot-object-dir must name a directory: {}",
            path.display()
        ));
    }
    Ok(path)
}

fn parse_policy_format(value: &str) -> Result<PolicyOutputFormat, String> {
    match value {
        "human" => Ok(PolicyOutputFormat::Human),
        "json" => Ok(PolicyOutputFormat::Json),
        "sarif" => Ok(PolicyOutputFormat::Sarif),
        other => Err(format!(
            "Invalid --format value: {other}. Expected human, json, or sarif."
        )),
    }
}

fn parse_policy_fail_on(value: &str) -> Result<PolicyFailOn, String> {
    match value {
        "never" => Ok(PolicyFailOn::Never),
        "finding" => Ok(PolicyFailOn::Finding),
        "note" => Ok(PolicyFailOn::Note),
        "warning" => Ok(PolicyFailOn::Warning),
        "error" => Ok(PolicyFailOn::Error),
        other => Err(format!(
            "Invalid --fail-on value: {other}. Expected never, finding, note, warning, or error."
        )),
    }
}

fn parse_policy_on_inconclusive(value: &str) -> Result<PolicyOnInconclusive, String> {
    match value {
        "pass" => Ok(PolicyOnInconclusive::Pass),
        "unreliable" => Ok(PolicyOnInconclusive::Unreliable),
        other => Err(format!(
            "Invalid --on-inconclusive value: {other}. Expected pass or unreliable."
        )),
    }
}

fn parse_policy_color(value: &str) -> Result<PolicyColorMode, String> {
    match value {
        "auto" => Ok(PolicyColorMode::Auto),
        "always" => Ok(PolicyColorMode::Always),
        "never" => Ok(PolicyColorMode::Never),
        other => Err(format!(
            "Invalid --color value: {other}. Expected auto, always, or never."
        )),
    }
}

/// The largest ranking `--explain-near-misses` will retain. The same ceiling
/// the MCP tool's input schema publishes, so the two surfaces cannot drift.
const MAX_EXPLAIN_NEAR_MISSES: usize = 64;

/// One `--explain-near-misses` value: how many ranked subjects to retain.
fn parse_explain_near_misses(value: &str) -> Result<usize, String> {
    let parsed = value
        .parse::<usize>()
        .map_err(|error| format!("Invalid --explain-near-misses count `{value}`: {error}"))?;
    if parsed == 0 || parsed > MAX_EXPLAIN_NEAR_MISSES {
        return Err(format!(
            "Invalid --explain-near-misses count `{value}`: expected between 1 and \
             {MAX_EXPLAIN_NEAR_MISSES}"
        ));
    }
    Ok(parsed)
}

/// Which explanation question the invocation asked.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ExplanationMode {
    /// Why, or why-not, about one exact subject.
    Explanation(ExplanationTarget),
    /// Which subjects came closest, retaining at most this many.
    NearMiss(usize),
}

/// Resolve the three explanation flags into at most one question.
///
/// The questions exclude each other: a request carrying two would have two
/// answers, and this is stated at parse time rather than at evaluation time so
/// a mistyped invocation fails before a workspace is built.
fn explanation_mode(
    finding: Option<String>,
    candidate: Option<(String, u64, Option<u64>)>,
    candidate_source: Option<(String, u64, Option<u64>)>,
    near_misses: Option<usize>,
) -> Result<Option<ExplanationMode>, String> {
    if candidate_source.is_some() && candidate.is_none() {
        return Err(
            "--explain-candidate-source is the source half of a flow or taint candidate and \
             requires --explain-candidate"
                .to_string(),
        );
    }
    let asked = usize::from(finding.is_some())
        + usize::from(candidate.is_some())
        + usize::from(near_misses.is_some());
    if asked > 1 {
        return Err(
            "--explain-finding, --explain-candidate, and --explain-near-misses exclude each other"
                .to_string(),
        );
    }
    if let Some(finding) = finding {
        let parsed = finding
            .parse::<PolicyFindingId>()
            .map_err(|error| format!("Invalid --explain-finding id `{finding}`: {error}"))?;
        return Ok(Some(ExplanationMode::Explanation(
            ExplanationTarget::Finding(parsed),
        )));
    }
    let position = |flag: &str, (path, byte_start, byte_end): (String, u64, Option<u64>)| {
        match byte_end {
            Some(byte_end) => ExplanationCandidate::in_range(&path, byte_start, byte_end),
            None => ExplanationCandidate::at_offset(&path, byte_start),
        }
        .map_err(|error| format!("Invalid {flag}: {error}"))
    };
    if let Some(candidate) = candidate {
        let observation = position("--explain-candidate", candidate)?;
        let target = match candidate_source {
            Some(source) => ExplanationTarget::FlowCandidate(FlowExplanationCandidate::new(
                position("--explain-candidate-source", source)?,
                observation,
            )),
            None => ExplanationTarget::Candidate(observation),
        };
        return Ok(Some(ExplanationMode::Explanation(target)));
    }
    Ok(near_misses.map(ExplanationMode::NearMiss))
}

/// Print one bounded policy explanation as JSON.
///
/// # Exit status
///
/// An explanation is a query about a policy, not a gate over a workspace, so a
/// produced explanation always exits `0` -- including when its outcome is
/// `failed` or `unknown`, which are answers rather than verdicts. Only a
/// failure to produce one at all (an unloadable policy, a selection that is
/// not exactly one policy, a family with no adapter, an unknown finding
/// identity, or an output write failure) exits `POLICY_EXIT_UNRELIABLE`.
#[cfg(test)]
fn run_policy_explain_mode(
    root: &Path,
    policy_inputs: &[PolicyEvaluationInput],
    target: &ExplanationTarget,
    generation: Option<ExplanationGeneration>,
    output: Option<PathBuf>,
    retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
) -> u8 {
    run_policy_explain_mode_with_host(
        root,
        policy_inputs,
        target,
        generation,
        output,
        retention_budget,
        &HostActivationContext::library_none(),
    )
}

fn run_policy_explain_mode_with_host(
    root: &Path,
    policy_inputs: &[PolicyEvaluationInput],
    target: &ExplanationTarget,
    generation: Option<ExplanationGeneration>,
    output: Option<PathBuf>,
    retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    host: &Arc<HostActivationContext>,
) -> u8 {
    let explanation = match explain_policy_inputs_with_host_activation_context(
        root,
        policy_inputs,
        target,
        generation,
        &ExplanationLimits::default(),
        retention_budget,
        host,
    ) {
        Ok(explanation) => explanation,
        Err(error) => return policy_explanation_failure("explanation", error),
    };
    write_explanation_json(&explanation.to_json(), output)
}

/// Print one bounded near-miss ranking as JSON.
///
/// # Enumeration
///
/// The CLI form always asks for the seed-scoped search, because a shell
/// invocation that already knew the exact positions it wanted measured would
/// have used `--explain-candidate` on each of them. The search is bounded by
/// the policy's own kind, language and path pruning, and a policy whose seed
/// declares no such scope is refused rather than scanned.
///
/// # Exit status
///
/// A ranking is a query about a policy, not a gate, so a produced ranking
/// always exits `0` -- including an empty one, which is the answer "nothing in
/// the policy's own scope came close" rather than a failure. Only a failure to
/// produce one at all exits `POLICY_EXIT_UNRELIABLE`, exactly as the two
/// explanation flags behave.
#[cfg(test)]
fn run_policy_near_miss_mode(
    root: &Path,
    policy_inputs: &[PolicyEvaluationInput],
    max_candidates: usize,
    generation: Option<ExplanationGeneration>,
    output: Option<PathBuf>,
    retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
) -> u8 {
    run_policy_near_miss_mode_with_host(
        root,
        policy_inputs,
        max_candidates,
        generation,
        output,
        retention_budget,
        &HostActivationContext::library_none(),
    )
}

fn run_policy_near_miss_mode_with_host(
    root: &Path,
    policy_inputs: &[PolicyEvaluationInput],
    max_candidates: usize,
    generation: Option<ExplanationGeneration>,
    output: Option<PathBuf>,
    retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    host: &Arc<HostActivationContext>,
) -> u8 {
    let ranking = match rank_policy_near_misses_with_host_activation_context(
        root,
        policy_inputs,
        &NearMissCandidates::PolicySeedSearch,
        generation,
        &ExplanationLimits::default().with_max_near_miss_candidates(max_candidates),
        retention_budget,
        host,
    ) {
        Ok(ranking) => ranking,
        Err(error) => return policy_explanation_failure("near-miss ranking", error),
    };
    write_explanation_json(&ranking.to_json(), output)
}

fn policy_explanation_failure(operation: &str, error: impl std::fmt::Display) -> u8 {
    eprintln!(
        "bifrost: policy {operation} failed: {}",
        escape_terminal_text(&error.to_string())
    );
    POLICY_EXIT_UNRELIABLE
}

/// Emit one explanation or ranking document, to a file or to stdout.
fn write_explanation_json(encoded: &str, output: Option<PathBuf>) -> u8 {
    let written = write_json_document(encoded, output.as_deref(), "explanation");
    if let Err(error) = written {
        eprintln!(
            "bifrost: policy explanation output failed: {}",
            escape_terminal_text(&error)
        );
        return POLICY_EXIT_UNRELIABLE;
    }
    POLICY_EXIT_CLEAN
}

fn write_json_document(
    encoded: &str,
    output: Option<&Path>,
    description: &str,
) -> Result<(), String> {
    match output {
        Some(path) => write_json_output_file(path, encoded, description),
        None => {
            let mut stdout = report_stdout();
            writeln!(stdout, "{encoded}")
                .and_then(|()| stdout.flush())
                .map_err(|error| error.to_string())
        }
    }
}

/// Atomically replace the destination with one JSON document.
fn write_json_output_file(
    destination: &Path,
    encoded: &str,
    description: &str,
) -> Result<(), String> {
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temporary = NamedTempFile::new_in(parent).map_err(|error| {
        format!(
            "failed to create a temporary output beside {}: {error}",
            destination.display()
        )
    })?;
    temporary
        .write_all(encoded.as_bytes())
        .and_then(|()| temporary.write_all(b"\n"))
        .and_then(|()| temporary.flush())
        .and_then(|()| temporary.as_file().sync_all())
        .map_err(|error| {
            format!(
                "failed to write the temporary {description} for {}: {error}",
                destination.display()
            )
        })?;
    temporary
        .into_temp_path()
        .persist(destination)
        .map_err(|error| {
            format!(
                "failed to atomically replace {}: {error}",
                destination.display()
            )
        })
}

/// Resolved policy-mode invocation state, beyond the policy inputs themselves.
struct PolicyModeRequest {
    root: PathBuf,
    format: PolicyOutputFormat,
    fail_on: PolicyFailOn,
    on_inconclusive: PolicyOnInconclusive,
    evaluation_date: Option<PolicyEvaluationDate>,
    suppressions: PolicySuppressionOptions,
    scope: PolicyScopeOptions,
    inline_suppressions: Option<String>,
    baseline: PolicyBaselineOptions,
    accept_current: bool,
    diff_base: Option<String>,
    diff_scoped: bool,
    incremental: bool,
    policy_timings: bool,
    policy_cost_hints: brokk_bifrost::policy::PolicyCostHints,
    policy_deadlines: brokk_bifrost::policy::PolicyDeadlines,
    output: Option<PathBuf>,
    verbose: bool,
    color: PolicyColorMode,
    require_explicit_schema_versions: bool,
    sources: Vec<String>,
    without_project_build: bool,
    builtin_selection: Option<BuiltInPolicySelectionRecord>,
    builtin_pack_rejections: Vec<BuiltInRejectionNotice>,
}

fn run_policy_mode(
    request: PolicyModeRequest,
    policy_inputs: &[PolicyEvaluationInput],
    retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    host: &Arc<HostActivationContext>,
) -> u8 {
    let _sql_scope = brokk_bifrost::cache_db::sql_profile::request_scope("run_policy");
    let (cancellation, progress) = cli_progress::start();
    let _phase = cancellation.enter_phase("evaluating policies");
    let evaluation_date = match request.evaluation_date {
        Some(date) => date,
        None => {
            let today = Utc::now().date_naive();
            match PolicyEvaluationDate::from_ymd(today.year(), today.month(), today.day()) {
                Ok(date) => date,
                Err(error) => {
                    eprintln!(
                        "bifrost: failed to determine the policy evaluation date: {}",
                        escape_terminal_text(&error.to_string())
                    );
                    return POLICY_EXIT_UNRELIABLE;
                }
            }
        }
    };
    let mut options =
        PolicyEvaluationOptions::with_suppressions(evaluation_date, request.suppressions.clone())
            .with_scope(request.scope.clone())
            .with_baseline(request.baseline.clone())
            .with_required_schema_versions(request.require_explicit_schema_versions)
            .with_fail_on(request.fail_on)
            .with_on_inconclusive(request.on_inconclusive)
            .with_incremental(request.incremental)
            .with_policy_timings(request.policy_timings)
            .with_policy_cost_hints(request.policy_cost_hints.clone())
            .with_policy_deadlines(request.policy_deadlines.clone());
    if let Some(revision) = request.diff_base.clone() {
        options = options.with_diff_base(revision);
    }
    if request.diff_scoped {
        options = options.with_range(PolicyRangeRequest::DiffBase);
    }
    if let Some(selection) = &request.builtin_selection {
        options = options.with_builtin_selection(selection.clone());
    }
    options = options.with_builtin_pack_rejections(request.builtin_pack_rejections.clone());
    let (sources, options) = match brokk_bifrost_mcp::scoped_project::prepare_policy_source_request(
        &request.root,
        &request.sources,
        request.inline_suppressions.as_deref(),
        options,
    ) {
        Ok(prepared) => prepared,
        Err(error) => {
            eprintln!(
                "bifrost: invalid policy request: {}",
                escape_terminal_text(&error)
            );
            return POLICY_EXIT_UNRELIABLE;
        }
    };
    let evaluation = if sources.is_empty() {
        evaluate_policy_inputs_with_host_activation_context(
            &request.root,
            policy_inputs,
            &options,
            &cancellation,
            retention_budget,
            host,
        )
        .map_err(|error| error.to_string())
    } else {
        create_scoped_service_with_options(
            request.root.clone(),
            &sources,
            None,
            ScopedProjectOptions {
                without_project_build: request.without_project_build,
                host_activation: Arc::clone(host),
            },
        )
        .and_then(|service| {
            service.evaluate_policy_inputs(&request.root, policy_inputs, &options, &cancellation)
        })
    };
    drop(progress);
    let outcome = match evaluation {
        Ok(outcome) => outcome,
        Err(error) => {
            eprintln!(
                "bifrost: policy evaluation failed: {}",
                escape_terminal_text(&error.to_string())
            );
            return POLICY_EXIT_UNRELIABLE;
        }
    };
    if brokk_bifrost::profiling::enabled() {
        for timing in outcome.stage_attribution() {
            brokk_bifrost::profiling::duration(
                format!("policy.stage.{:?}", timing.stage()),
                std::time::Duration::from_millis(timing.elapsed_ms()),
            );
        }
    }
    if request.accept_current {
        // Only a clean status (reliable, exhaustive, nothing gating under the
        // forced fail-on Never) may define a baseline; an unreliable run is
        // refused and nothing is written.
        if outcome.exit_status() == POLICY_EXIT_CLEAN {
            if let Err(error) = write_accepted_baseline(&request, &outcome, evaluation_date) {
                eprintln!(
                    "bifrost: baseline write failed: {}",
                    escape_terminal_text(&error)
                );
                return POLICY_EXIT_UNRELIABLE;
            }
        } else {
            eprintln!(
                "bifrost: the policy run was not reliable and exhaustive; no baseline was written"
            );
        }
    }
    if request.policy_timings {
        let base_timing_included = outcome
            .stage_attribution()
            .iter()
            .any(|timing| timing.stage() == PolicyExecutionStage::DiffBase);
        let policy_work_scope = if request.diff_base.is_some() {
            "head"
        } else {
            "workspace"
        };
        eprintln!(
            "bifrost: policy stage timings {}",
            json!({
                "kind": "bifrost.policy-stage-timings",
                "schema_version": 1,
                "scope": if base_timing_included { "base_and_head" } else { policy_work_scope },
                "base_timing_included": base_timing_included,
                "policy_work_scope": policy_work_scope,
                "stages": outcome.stage_attribution(),
            })
        );
    }
    let output_path = request.output.as_deref();
    let human_options = HumanRenderOptions::new(
        if request.verbose {
            HumanRenderDetail::Verbose
        } else {
            HumanRenderDetail::Concise
        },
        resolve_policy_color(request.color, output_path.is_none()),
    );
    let status = outcome.exit_status();
    let write_result = match output_path {
        Some(path) => write_policy_output_file(path, request.format, &human_options, &outcome),
        None => write_policy_stdout(request.format, &human_options, &outcome),
    };
    if let Err(error) = write_result {
        eprintln!(
            "bifrost: policy report output failed: {}",
            escape_terminal_text(&error)
        );
        return POLICY_EXIT_UNRELIABLE;
    }
    if status == POLICY_EXIT_UNRELIABLE {
        eprintln!(
            "bifrost: policy evaluation was incomplete or invalid; see the emitted report for details"
        );
    }
    status
}

/// Build the baseline document from one clean run's report and atomically
/// replace the configured baseline file beneath the analyzed root.
fn write_accepted_baseline(
    request: &PolicyModeRequest,
    outcome: &PolicyBatchOutcome,
    accepted_at: PolicyEvaluationDate,
) -> Result<(), String> {
    let (document, weak_excluded) = PolicyBaselineDocument::from_completed_report(
        outcome.report(),
        "Bulk baseline acceptance of existing findings via --accept-current",
        None,
        accepted_at,
    )
    .map_err(|error| format!("failed to build the baseline document: {error}"))?;
    let relative = request.baseline.source().relative_path();
    let destination = request.root.join(relative);
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|error| format!("failed to create {}: {error}", parent.display()))?;
    let mut temporary = NamedTempFile::new_in(parent).map_err(|error| {
        format!(
            "failed to create a temporary baseline beside {}: {error}",
            destination.display()
        )
    })?;
    temporary
        .write_all(document.to_canonical_json().as_bytes())
        .and_then(|()| temporary.flush())
        .map_err(|error| {
            format!(
                "failed to write the temporary baseline for {}: {error}",
                destination.display()
            )
        })?;
    temporary.as_file().sync_all().map_err(|error| {
        format!(
            "failed to sync the temporary baseline for {}: {error}",
            destination.display()
        )
    })?;
    temporary
        .into_temp_path()
        .persist(&destination)
        .map_err(|error| {
            format!(
                "failed to atomically replace {}: {error}",
                destination.display()
            )
        })?;
    eprintln!(
        "bifrost: baseline accepted {} findings into {} ({} weak-identity findings excluded)",
        document.entry_count(),
        escape_terminal_text(relative),
        weak_excluded,
    );
    Ok(())
}

fn resolve_policy_color(mode: PolicyColorMode, writing_stdout: bool) -> HumanRenderColor {
    match mode {
        PolicyColorMode::Always => HumanRenderColor::Ansi,
        PolicyColorMode::Never => HumanRenderColor::Plain,
        PolicyColorMode::Auto if writing_stdout && stdout_supports_color() => {
            HumanRenderColor::Ansi
        }
        PolicyColorMode::Auto => HumanRenderColor::Plain,
    }
}

fn stdout_supports_color() -> bool {
    auto_color_enabled(
        io::stdout().is_terminal(),
        env::var_os("NO_COLOR").is_some(),
        terminal_supports_ansi(),
    )
}

const fn auto_color_enabled(
    is_terminal: bool,
    no_color_present: bool,
    ansi_supported: bool,
) -> bool {
    is_terminal && !no_color_present && ansi_supported
}

#[cfg(unix)]
const fn terminal_supports_ansi() -> bool {
    true
}

#[cfg(windows)]
const fn terminal_supports_ansi() -> bool {
    // Do not assume that a Windows console has virtual-terminal processing
    // enabled. `--color always` remains the explicit opt-in for ANSI-capable
    // terminals; auto mode chooses the safe plain representation.
    false
}

fn write_policy_stdout(
    format: PolicyOutputFormat,
    human_options: &HumanRenderOptions,
    outcome: &PolicyBatchOutcome,
) -> Result<(), String> {
    // Buffer the bounded encoding before touching stdout so size/serialization
    // failures cannot emit a partial machine document and remain stderr-only.
    let mut encoded = Vec::new();
    render_policy_report(format, human_options, outcome, &mut encoded)
        .map_err(|error| error.to_string())?;
    let mut stdout = report_stdout();
    stdout
        .write_all(&encoded)
        .and_then(|()| stdout.flush())
        .map_err(|error| error.to_string())
}

fn write_policy_output_file(
    destination: &Path,
    format: PolicyOutputFormat,
    human_options: &HumanRenderOptions,
    outcome: &PolicyBatchOutcome,
) -> Result<(), String> {
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temporary = NamedTempFile::new_in(parent).map_err(|error| {
        format!(
            "failed to create a temporary output beside {}: {error}",
            destination.display()
        )
    })?;
    render_policy_report(format, human_options, outcome, &mut temporary)
        .map_err(|error| error.to_string())?;
    temporary.flush().map_err(|error| {
        format!(
            "failed to flush temporary output for {}: {error}",
            destination.display()
        )
    })?;
    temporary.as_file().sync_all().map_err(|error| {
        format!(
            "failed to sync temporary output for {}: {error}",
            destination.display()
        )
    })?;
    let temporary_path = temporary.into_temp_path();
    temporary_path.persist(destination).map_err(|error| {
        format!(
            "failed to atomically replace {}: {error}",
            destination.display()
        )
    })
}

fn render_policy_report<W: Write>(
    format: PolicyOutputFormat,
    human_options: &HumanRenderOptions,
    outcome: &PolicyBatchOutcome,
    output: W,
) -> Result<u64, PolicyRenderError> {
    let max_serialized_bytes = outcome.max_serialized_report_bytes();
    match format {
        PolicyOutputFormat::Human => write_policy_human(
            outcome.report(),
            human_options,
            output,
            max_serialized_bytes,
        ),
        PolicyOutputFormat::Json => {
            write_policy_json(outcome.report(), output, max_serialized_bytes)
        }
        PolicyOutputFormat::Sarif => {
            write_policy_sarif_for_outcome(outcome, &SarifToolIdentity::default(), output)
        }
    }
}

/// Cancel this one-shot run, and eventually exit, when the parent process
/// dies — public issue #11.
///
/// The npm launcher forwards catchable signals, but a kill-on-drop SIGKILL of
/// the launcher delivers nothing here and orphans this process mid-analysis:
/// observed as a native `analyze_diff` burning a full core for over an hour
/// after its caller timed out. Reparenting is the reliable, signal-free
/// indicator of parent death on Unix, so poll it. Stdin EOF is not usable as
/// the signal because a detached caller may hand this process `/dev/null`.
/// After cancelling, allow a bounded grace for the cooperative walks to
/// unwind, then exit: an orphaned one-shot has no reader left for its stdout.
#[cfg(unix)]
fn spawn_orphan_watchdog(cancellation: CancellationToken) {
    let initial_parent = unsafe { libc::getppid() };
    std::thread::Builder::new()
        .name("orphan-watchdog".into())
        .spawn(move || {
            loop {
                std::thread::sleep(std::time::Duration::from_secs(2));
                if unsafe { libc::getppid() } != initial_parent {
                    eprintln!("bifrost: parent process exited; cancelling one-shot tool run");
                    cancellation.cancel();
                    std::thread::sleep(std::time::Duration::from_secs(20));
                    eprintln!("bifrost: exiting after the orphaned-run grace period");
                    std::process::exit(3);
                }
            }
        })
        .expect("spawn orphan watchdog");
}

/// Answer one tool call, on stdout, whatever happens to the analysis.
///
/// Analysis runs on threads this call does not own -- one build thread per
/// language, a rayon pool under each of them -- and an assertion that fires on
/// one of those workers unwinds all the way out of `main`. The process then
/// exits with the panic's status and writes nothing to the channel the tool
/// contract answers on, so a caller reading stdout sees an empty document with
/// no statement of failure (issue #2771). Report the panic here instead: the
/// message reaches stderr and a structured failure reaches stdout, and the
/// exit status is the ordinary CLI failure. Nothing is hidden -- the process
/// panic hook has already printed the original panic and its location, and the
/// reported message repeats it.
///
/// Every dispatched tool call therefore writes exactly one JSON result:
/// `isError: false` with the tool's structured content, or `isError: true`
/// with the failure. Argument validation that happens before dispatch keeps
/// reporting on stderr alone.
#[derive(Clone)]
struct ToolSourceScope<'a> {
    sources: &'a [String],
    options: ScopedProjectOptions,
}

fn run_tool(
    root: PathBuf,
    tool_name: &str,
    tool_args: Value,
    tool_sources: ToolSourceScope<'_>,
    render_options: McpRenderOptions,
    diff_snapshot_object_dir: Option<PathBuf>,
    workspace_scaled_limits: bool,
) -> Result<(), String> {
    let dispatched =
        brokk_bifrost::panic_report::report_panics(format!("--tool {tool_name}"), || {
            run_dispatched_tool(
                root,
                tool_name,
                tool_args,
                tool_sources,
                render_options,
                diff_snapshot_object_dir,
                workspace_scaled_limits,
            )
        });
    let failure = match dispatched {
        Ok(Ok(())) => return Ok(()),
        Ok(Err(failure)) => failure,
        Err(panic) => panic.to_string(),
    };
    Err(report_tool_failure(failure))
}

/// Print the structured `isError` object a failed one-shot tool run reports on
/// stdout, and hand the failure back for the exit path.
fn tool_failure_json(failure: &str) -> String {
    serde_json::to_string(&json!({ "isError": true, "error": failure }))
        .expect("an object of two strings serializes")
}

fn report_tool_failure(failure: String) -> String {
    outln!("{}", tool_failure_json(&failure));
    failure
}

fn format_service_tool_error(error: brokk_bifrost_mcp::SearchToolsServiceError) -> String {
    match error.workspace_incomplete_reason() {
        Some(reason) => format!("{reason}: {error}"),
        None => error.to_string(),
    }
}

fn run_dispatched_tool(
    root: PathBuf,
    tool_name: &str,
    tool_args: Value,
    tool_sources: ToolSourceScope<'_>,
    render_options: McpRenderOptions,
    diff_snapshot_object_dir: Option<PathBuf>,
    workspace_scaled_limits: bool,
) -> Result<(), String> {
    let (cancellation, progress) = cli_progress::start();
    let _phase = cancellation.enter_phase(format!("executing {tool_name}"));
    let canonical_root = root
        .canonicalize()
        .map_err(|err| format!("Failed to resolve project root {}: {err}", root.display()))?;
    let (arguments, overlays) =
        normalize_tool_arguments_for_cli(tool_name, tool_args, &canonical_root)?;
    let service = create_cli_tool_service_with_options(
        canonical_root,
        tool_name,
        &arguments,
        tool_sources.sources,
        overlays,
        tool_sources.options,
    )?;
    let service = match diff_snapshot_object_dir {
        Some(dir) => service.with_diff_snapshot_object_dir(dir),
        None => service,
    };
    // The one-shot CLI is the trusted host of its own query file, so it may
    // grant the audited workspace's budget. An MCP client never can.
    let service = if workspace_scaled_limits {
        service.with_workspace_scaled_query_limits()
    } else {
        service
    };
    #[cfg(unix)]
    spawn_orphan_watchdog(cancellation.clone());
    let output = {
        // These dispatch branches execute RQL or policy with this token.
        // Other tools retain normal signal termination, including while the
        // service is initialized and while their output is rendered.
        let signals = if matches!(
            tool_name,
            "query_code" | "flow_query" | "run_policy" | "explain_policy"
        ) {
            Some(cli_progress::QuerySignals::new(cancellation.clone())?)
        } else {
            None
        };
        let output = service.call_tool_output_with_cancellation(
            tool_name,
            arguments,
            RenderOptions {
                render_line_numbers: render_options.render_line_numbers,
            },
            Some(&cancellation),
        );
        drop(signals);
        output
    };
    drop(progress);
    let output = output.map_err(format_service_tool_error)?;

    write_dispatched_tool_output(&mut report_stdout(), &output)
}

/// Borrow admitted query payloads through the final write without making a
/// retained Value, display string, or encoded JSON copy.
fn write_dispatched_tool_output(
    writer: &mut impl Write,
    output: &ToolOutput,
) -> Result<(), String> {
    #[derive(serde::Serialize)]
    struct Envelope<'a, T> {
        #[serde(rename = "isError")]
        is_error: bool,
        #[serde(rename = "structuredContent", skip_serializing_if = "Option::is_none")]
        structured_content: Option<&'a T>,
        #[serde(skip_serializing_if = "Option::is_none")]
        content: Option<[TextBlock<'a>; 1]>,
    }

    #[derive(serde::Serialize)]
    struct TextBlock<'a> {
        #[serde(rename = "type")]
        kind: &'static str,
        text: &'a str,
    }

    // Mirror the MCP shape. A structured result omits the text content, which
    // would only repeat it, so CLI stdout stays machine-only; a text-only
    // result (the `lsp` tool) has no structured form, so its text is the
    // payload.
    let result = match output {
        ToolOutput::QueryResponse(response) => serde_json::to_writer(
            &mut *writer,
            &Envelope {
                is_error: false,
                structured_content: Some(response.as_ref()),
                content: None,
            },
        ),
        ToolOutput::Structured { structured, .. } => serde_json::to_writer(
            &mut *writer,
            &Envelope {
                is_error: false,
                structured_content: Some(structured),
                content: None,
            },
        ),
        ToolOutput::Text(text) => serde_json::to_writer(
            &mut *writer,
            &Envelope::<Value> {
                is_error: false,
                structured_content: None,
                content: Some([TextBlock { kind: "text", text }]),
            },
        ),
    };
    result.map_err(|err| format!("Failed to serialize tool result: {err}"))?;
    writer
        .write_all(b"\n")
        .map_err(|err| format!("Failed to write tool result newline: {err}"))?;
    writer
        .flush()
        .map_err(|err| format!("Failed to flush tool result: {err}"))
}

fn print_help(topic: Option<&str>) -> Result<(), String> {
    match topic {
        Some(name) => print_tool_help(name),
        None => {
            print_general_help();
            Ok(())
        }
    }
}

fn print_general_help() {
    outln!(
        "bifrost {} — Tree-sitter-backed code analyzer with an MCP server over stdio and one-shot CLI modes.",
        env!("CARGO_PKG_VERSION")
    );
    // Static sections, printed via variables so the JSON braces in the examples
    // stay literal. The toolset → tool-name listing between them is generated
    // from the registry so it never drifts.
    let top = r#"
USAGE:
    bifrost scan [PATH]        Evaluate host-supplied policy packs on a project with host
                               configuration, witnessing the activated pack set on stderr.
                               Run `bifrost scan --help` for the scan options.
    bifrost                  Run an MCP server over stdio (default: --mcp searchtools)
    bifrost --mcp TOOLSETS     Run an MCP server over stdio (e.g. --mcp core)
    bifrost --repl             Run the interactive code-query REPL
    bifrost --tool NAME        Run a single tool once, print JSON result, and exit
    bifrost --query-file PATH  Run a .rql or .json code query once, print JSON result, and exit
    bifrost --install          Register brokk with installed coding hosts and exit
    bifrost pack-engine-profile Print the portable pack-consumer profile as JSON
    bifrost policy-source-identity SOURCE_ID POLICY_FILE
                               Print production policy authoring identities without a workspace
                               or built-in/open pack catalog
    bifrost prepare-open-packs --cache-dir DIR --receipt-path FILE --env-path FILE
                               Select packs and write a typed outcome; accepts --request-path FILE
    bifrost prepare-pack-approval-inventory --archive PATH --archive-sha256 HEX --channel CHANNEL --release-tag TAG --output PATH
                               Verify an official release and write host approval inventory
    bifrost install-semantic-packs BUNDLE_DIR CACHE_ROOT
                               Verify and install a native semantic-pack bundle
    bifrost --policy           Evaluate host-supplied policy packs on the project and exit
    bifrost --policy-file PATH Evaluate workspace or built-in static-analysis policies and exit
    bifrost --list-policies    Print the built-in policy catalog and exit
    bifrost --list-row-schemas Print the row-relation field catalog and exit
    bifrost --version | --help [TOOL]

OPTIONS:
    --install              Register a user-scoped brokk MCP server with Codex, Claude Code,
                           OpenCode, Kimi Code, Hermes, and Oh My Pi. This option does not
                           install host applications, skills, instructions, or Pi extensions.
    --root DIR             Project root to analyze (default: current directory; with --mcp
                           and no --root, the server starts with no workspace and waits for
                           the client to supply one)
    --workspace NAME=PATH  Named project root for MCP mode; repeat as needed.
                           Cannot be combined with --root. Requires --mcp.
                           Root and nested .bifrostignore files exclude matching tracked or
                           untracked files from code intelligence, but not file-level tools.
    --diff-snapshot-object-dir DIR
                           Trusted Git objects directory for immutable diff-tool endpoints;
                           valid only with --tool and MCP server modes.
    --args JSON            Inline JSON arguments for --tool, e.g. '{"patterns":["MyClass"]}'.
                           File path arguments may use <commit-ish>:<path> in --tool mode.
                           Optional; omission supplies {}, which suits get_active_workspace and
                           the default diff-tool worktree comparison.
    --query-file PATH      Run a workspace-relative .rql or .json CodeQuery directly.
    --workspace-scaled-limits
                           Run --query-file with the source-volume-scaled execution limits
                           policy evaluation uses, instead of the interactive defaults. Only
                           for a host that trusts its own query file: it is a CLI option, not
                           a field the query document can set.
    --sources PATH         Restrict one-shot --tool or policy workspace construction to selected
                           files, directories, or globs. Repeatable. Explicit sources override
                           .bifrostignore.
    --without-project-build
                           Discover JVM dependencies only from selected sources instead of
                           their project build. Applies to --tool and scoped policy runs.
                           Revision scopes currently remain subset-only (#12427); this flag
                           is a no-op for them until full revision build authority exists.
    --policy               Enter policy mode explicitly. A policy invocation with no
                           --policy-file and no built-in selector evaluates every built-in
                           policy pack; any explicit selection replaces that default.
    --no-builtin-policies  Refuse the built-in default: evaluate only explicit --policy-file
                           inputs. Requires at least one --policy-file and cannot be combined
                           with --policy-pack, --policy-category, --policy-id, or
                           --exclude-policy-id.
    --policy-file PATH     Evaluate a workspace-relative .rqlp policy. Repeatable.
    --policy-pack ID       Evaluate every built-in policy in a pack. Repeatable.
    --policy-category NAME Evaluate built-in policies in a category. Repeatable.
    --policy-id ID         Evaluate one built-in policy by stable id. Repeatable.
                           Repeating one selector widens it; combining different
                           selectors narrows: --policy-pack P --policy-id I runs I
                           only, and errors when I is not in P.
    --exclude-policy-id ID Skip one built-in policy by stable id after the selectors above
                           resolve. Repeatable. Needs a pack, category, or id selector; the id
                           must be selected, and at least one policy must remain.
    --list-policies        Print the deterministic built-in policy catalog as JSON
    --list-row-schemas     Print the deterministic bifrost_relation_schema/v1 catalog as JSON:
                           every row domain a relational policy may bind, each field's scalar
                           type, nullability, join-key status, and enum values, and the
                           expansions admitted from the domain. The REPL's :doc <row-domain>
                           prints one domain of the same catalog.
    --format FORMAT        Policy output: human, json, or sarif (default: human)
    --verbose              Include complete evidence, provenance, and rule details in human output
    --color MODE           Human output color: auto, always, or never (default: auto)
    --fail-on THRESHOLD    Policy finding threshold: never, finding, note, warning, or error
                           (default: warning; finding includes unrated findings)
    --on-inconclusive MODE What a run whose verdict is inconclusive, and whose policy declares
                           no on-unknown handling, does to the exit status: pass (default)
                           reports it and exits 0 when no finding gates; unreliable exits 2.
                           A policy's on-unknown warn-unreliable or fail-closed outranks it
    --suppressions-file PATH
                           Load accepted findings from this workspace-relative JSON file
                           instead of the three default files, which are read in this order
                           when present: .bifrost/suppressions.json,
                           .bifrost/suppressions.private.json, .bifrost/suppressions.local.json
    --scope-file PATH      Load directory acceptance and root exclusions from a workspace-relative JSON file
                           (default: .bifrost/policy-scope.json)
    --inline-suppression-prefix WORD
                           Accept findings with `// WORD: ignore[policy.id, ...] -- reason`
                           comments instead of `// bifrost: ignore ...`
    --baseline-file PATH   Load bulk-accepted finding identities from this workspace-relative
                           JSON file (default: .bifrost/baseline.json)
    --accept-current       Run the selected policies and write the baseline document accepting
                           every current strong unclaimed finding, then exit 0. An unreliable
                           run refuses to define a baseline and exits 2 without writing. An
                           orphaned suppression (a reviewed record that no longer matches any
                           finding) exits 1 without writing.
                           Cannot be combined with --fail-on or --diff-base
    --evaluation-date YYYY-MM-DD
                           Evaluate suppression expiration on this UTC date (default: today)
    --diff-base REV        Also evaluate the committed content of this git revision, classify
                           each finding as new or persisting against it, and fail only on new
                           findings. REV is any revision git rev-parse accepts; pass the pull
                           request's merge base in CI. An unresolvable base is unreliable (exit 2)
    --diff-scoped          With --diff-base, bind the taint composition's sinks only in procedures
                           overlapping a changed hunk. The run names the examined procedure
                           ranges; an empty result claims nothing about sinks outside them.
                           Requires --diff-base; cannot be combined with --no-incremental
    --no-incremental       Evaluate every policy in full without reading or publishing policy
                           units in this repository's analyzer cache. By default full scans publish
                           complete units and diff scans reuse only verified units; this switch
                           compares against full evaluation when diagnosing a difference
    --policy-cost-hints PATH
                           Read a JSON object of policy id to expected milliseconds and start
                           the longest policies first; policies without a hint start before
                           them. Only the start order changes, never the report
    --policy-deadlines-ms PATH
                           Read a JSON object of policy id to milliseconds (at least 1) and stop
                           each listed policy when the run has spent that long on it. The time
                           covers preparing the policy and evaluating it; time it waits for a
                           worker is not counted. A policy that reaches its deadline ends
                           inconclusive with reason rule_deadline_exceeded while the other
                           policies keep running
    --policy-timings       Include each policy's evaluation elapsed time in its report work metrics
    --require-explicit-schema-versions
                           Reject inferred policy and RQL schema versions
    --explain-finding ID   Explain why the selected policy's run produced the finding with this
                           stable id, and print the bounded explanation JSON. The selection must
                           resolve to exactly one policy
    --explain-candidate PATH:BYTE_START[-BYTE_END]
                           Explain why the selected policy did not report this exact position,
                           and print the bounded explanation JSON. Nothing is scanned for: the
                           position you pass is the one explained. For a flow or taint policy
                           this is the observation (sink) position
    --explain-candidate-source PATH:BYTE_START[-BYTE_END]
                           With --explain-candidate, for a flow or taint policy only: the origin
                           (source) position the tracked value enters at. The answer runs the
                           production solver over only the analysis regions that bind both
                           positions
    --explain-near-misses N
                           Rank the N subjects that came closest to satisfying the selected
                           policy, and print the bounded ranking JSON. Each entry says how many
                           of the policy's own declared predicates it missed and names the first
                           one it failed. Candidates come from the policy's own seed scope --
                           its kind union, language filter and path globs -- so a policy whose
                           seed declares no such scope is refused rather than scanned; the
                           repository is never walked
    --explain-generation HEX
                           Answer only if the workspace still has this generation, and otherwise
                           exit 2 with a stated mismatch instead of explaining a different
                           workspace. The value is the workspace_generation field every
                           explanation and ranking prints, so read one answer, then pin it on
                           every later question about the same report
                           The three question flags are queries, not gates: a produced answer
                           exits 0 even when its outcome is failed or unknown and even when a
                           ranking is empty, and only a failure to produce one exits 2. They
                           exclude each other, and none can be combined with --format,
                           --fail-on, --suppressions-file, --scope-file,
                           --inline-suppression-prefix, --baseline-file, --accept-current,
                           --evaluation-date, --diff-base, --policy-timings,
                           --policy-cost-hints, --policy-deadlines-ms, --verbose, --color, or
                           --sources
    --output PATH          Atomically write policy output to PATH instead of stdout
    --no-line-numbers      Render source output without leading line numbers
    -h, --help [TOOL]      Show this help, or a single tool's description and parameters
    --pack-approval-inventory PATH
                          Replace the compiled host approval inventory (absolute, outside root)
    --pack-approval-inventory-sha256 HEX
                          Required SHA-256 pin for the opened inventory snapshot
    -V, --version          Show version and effective pack approval inventory
        --build-identity   Show the exact embedded source identity and exit

MCP TOOLSETS (--mcp):
    searchtools   every toolset below except lsp
    core          symbol + workspace + diff (the set agents typically connect to)
"#;
    out!("{top}");

    // `lsp` is selected by name only, so it is not in `searchtools`.
    for toolset in searchtools_toolset_order()
        .iter()
        .copied()
        .chain(std::iter::once("lsp"))
    {
        let Ok(spec) = resolve_server_spec(toolset) else {
            continue;
        };
        let descriptors = brokk_bifrost::rmcp_host::mcp_tool_descriptors(&spec.tool_descriptors);
        let names: Vec<&str> = descriptors
            .iter()
            .filter_map(|descriptor| descriptor.get("name").and_then(Value::as_str))
            .collect();
        if !names.is_empty() {
            print_toolset_line(toolset, &names);
        }
    }

    let bottom = r#"    Combine toolsets with '|', e.g. --mcp symbol|workspace
    Run `bifrost --help <tool>` for a tool's description and parameters.
    classify_test_files is programmatic-only: no toolset above exposes it to MCP
    agents, but `bifrost --tool classify_test_files` and the Rust/Python API still
    run it.

EXAMPLES:
    # MCP server from the current directory, using the compatibility searchtools set:
    bifrost

    # MCP server an agent connects to (core toolset), speaking MCP over stdio:
    bifrost --root /path/to/project --mcp core

    # One server with two fixed named workspaces:
    bifrost --workspace api=/src/api --workspace ui=/src/ui --mcp core

    # One-shot: run a single tool and print its JSON result, then exit:
    bifrost --root /path/to/project --tool search_symbols --args '{"patterns":["MyClass"]}'

    # Run a saved RQL or JSON code query (current directory is the default root):
    bifrost --query-file queries/audit.rql

    # Evaluate two policy roots together and emit one canonical JSON report:
    bifrost --root /path/to/project --policy-file policies/security.rqlp --policy-file policies/correctness.rqlp --evaluation-date 2026-07-27 --format json

    # Iterate on one policy against a small source subset:
    bifrost --root /path/to/project --policy-file policies/security.rqlp --sources src/auth --sources 'tests/auth/**/*.rs'

    # Evaluate every built-in policy pack with zero configuration:
    bifrost --root /path/to/project --policy

    # Discover the row domains, fields, and expansions a relational policy may bind:
    bifrost --list-row-schemas

    # Discover and run the built-in code-smell pack:
    bifrost --list-policies
    bifrost --root /path/to/project --policy-pack bifrost.code-smells --evaluation-date 2026-07-28 --format json

    # Human code-query exploration with S-expressions, completion, docs, and history:
    bifrost --root /path/to/project --repl

    # One-shot against a subset workspace built from a directory and a glob:
    bifrost --root /path/to/project --tool get_symbol_sources --sources src --sources 'tests/**/*.rs' --args '{"symbols":["src/main.rs"]}'

The MCP server speaks its protocol over stdio (no network port). The workspace index is built
in the background: the server is ready immediately and the first request waits for indexing.
"#;
    out!("{bottom}");
}

#[cfg(test)]
mod host_approval_cli_tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<(Vec<String>, HostApprovalSelection), String> {
        HostApprovalSelection::parse(args.iter().map(|value| (*value).into()).collect())
    }

    #[test]
    fn approval_pair_is_removed_before_all_subcommand_dispatch() {
        let (args, selection) = parse(&[
            "--pack-approval-inventory",
            "/host/inventory.json",
            "scan",
            "fixture",
            "--pack-approval-inventory-sha256",
            "pin",
        ])
        .unwrap();
        assert_eq!(args, ["scan", "fixture"]);
        assert_eq!(
            selection.override_input,
            Some((PathBuf::from("/host/inventory.json"), "pin".into()))
        );
        // Portable, source-only and help commands do not load irrelevant
        // inventory input. Analysis and version paths must call build().
        let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
        assert!(selection.build(&budget).is_err());
        assert!(matches!(
            run(
                [
                    "pack-engine-profile",
                    "--pack-approval-inventory",
                    "/host/not-present",
                    "--pack-approval-inventory-sha256",
                    "unused"
                ]
                .into_iter()
                .map(str::to_owned),
                &budget
            ),
            Ok(CliRunResult::Complete)
        ));
    }

    #[test]
    fn approval_pair_rejects_partial_duplicate_and_unknown_authority() {
        for args in [
            vec!["--pack-approval-inventory", "a"],
            vec!["--pack-approval-inventory-sha256", "a"],
            vec!["--pack-approval-inventory", "--version"],
            vec!["--pack-approval-inventory-sha256"],
            vec![
                "--pack-approval-inventory",
                "a",
                "--pack-approval-inventory",
                "b",
                "--pack-approval-inventory-sha256",
                "c",
            ],
            vec![
                "--pack-approval-inventory",
                "a",
                "--pack-approval-inventory-sha256",
                "b",
                "--pack-approval-inventory-sha256",
                "c",
            ],
            vec!["--pack-approval-disable"],
        ] {
            assert!(parse(&args).is_err(), "{args:?}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14134: approval argument errors lost the policy unreliable-run exit contract"
    )]
    fn approval_argument_errors_keep_the_policy_contract_in_the_test_entrypoint() {
        let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
        for prefix in [vec!["scan", "."], vec!["--policy-file", "test.rqlp"]] {
            let args = prefix.into_iter().chain(["--pack-approval-disable"]);
            assert!(matches!(
                run(args.map(str::to_owned), &budget),
                Err(CliRunError {
                    policy_invocation: true,
                    ..
                })
            ));
        }
    }

    #[test]
    fn official_cli_defaults_to_verified_inventory_and_override_replaces_it() {
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            FirstPartyApprovalInventorySource, FirstPartyReleaseInventoryDocument,
        };
        let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
        let (_, selection) = parse(&[]).unwrap();
        let default = selection.build(&budget).unwrap();
        assert_eq!(
            default.metadata().unwrap().source,
            FirstPartyApprovalInventorySource::CompiledDefault
        );
        assert!(host_approval_witness(&default).contains("source=compiled_default"));
        let host = tempfile::tempdir().unwrap();
        let path = host.path().canonicalize().unwrap().join("inventory.json");
        let bytes =
            serde_json::to_vec(&FirstPartyReleaseInventoryDocument::new(Vec::new()).unwrap())
                .unwrap();
        fs::write(&path, &bytes).unwrap();
        let pin =
            brokk_bifrost_analysis::analyzer::semantic_model::artifact::content_digest(&bytes);
        let selection = HostApprovalSelection {
            override_input: Some((path, pin.clone())),
        };
        let replacement = selection.build(&budget).unwrap();
        assert_eq!(
            replacement.metadata().unwrap().source,
            FirstPartyApprovalInventorySource::HostOverride
        );
        assert!(host_approval_witness(&replacement).contains(&format!("sha256={pin}")));
        assert_ne!(default.identity(), replacement.identity());
    }
}

#[cfg(test)]
mod portable_runtime_cli_tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use tempfile::tempdir;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15862: --tool query_code and flow_query ran without open packs because only run_policy acquired them"
    )]
    fn only_semantic_pack_tools_require_open_pack_acquisition() {
        for tool in ["query_code", "flow_query", "run_policy", "explain_policy"] {
            assert!(tool_activates_open_packs(tool), "{tool}");
        }
        for tool in [
            "get_symbol_sources",
            "search_symbols",
            "list_policies",
            "not_a_tool",
        ] {
            assert!(!tool_activates_open_packs(tool), "{tool}");
        }
    }

    #[test]
    fn one_shot_argument_errors_are_reported_before_open_pack_acquisition() {
        let workspace = tempdir().expect("workspace");
        let missing_root = workspace.path().join("missing");
        let error = validate_one_shot_tool_arguments(
            &missing_root,
            "query_code",
            &json!({ "query_file": "q.rql" }),
        )
        .expect_err("a missing project root is refused");
        assert!(error.contains("Failed to resolve project root"), "{error}");

        let error = validate_one_shot_tool_arguments(
            workspace.path(),
            "query_code",
            &json!({ "query_file": "" }),
        )
        .expect_err("an empty query file is refused");
        assert!(error.contains("empty"), "{error}");

        validate_one_shot_tool_arguments(
            workspace.path(),
            "query_code",
            &json!({ "query_file": "q.rql" }),
        )
        .expect("a workspace-relative query file is valid");
    }

    #[test]
    fn policy_source_identity_refuses_a_source_over_the_bounded_read_limit() {
        let fixture = tempdir().expect("temporary policy identity fixture");
        let policy = fixture.path().join("oversized.rqlp");
        fs::write(&policy, vec![b'x'; MAX_RQLP_SOURCE_BYTES + 1]).expect("write oversized source");
        let args = vec![
            String::from("test.oversized"),
            policy.to_string_lossy().into_owned(),
        ];

        let error = policy_source_identity_json(&args)
            .expect_err("the bounded reader must refuse an oversized source");
        assert!(error.contains("exceeds the 262144-byte limit"), "{error}");
    }

    fn authored_release_bundle(root: &Path) -> PathBuf {
        let mut authored: Value = serde_json::from_slice(include_bytes!(
            "../../crates/bifrost-analysis/testdata/semantic-model-packs/declarations-v1.json"
        ))
        .expect("parse authored semantic-model fixture");
        authored["compatibility"]["toolchains"][0]["requirement"] =
            Value::String(">=17.0.0, <22.0.0".to_owned());
        authored["shards"][0]["activation"][0]["package"]["version"] =
            Value::String("=1.2.0".to_owned());
        let authored = serde_json::to_vec(&authored).expect("serialize authored fixture");
        let artifact_path = root.join("authored.json");
        let spec_path = root.join("spec.json");
        fs::write(&artifact_path, &authored).expect("write authored semantic-model fixture");
        fs::write(root.join("NOTICE.txt"), "portable runtime fixture notice\n")
            .expect("write fixture notice");

        let activation = json!([{
            "package": {
                "name": "com.acme:widget",
                "version": "=1.2.0"
            },
            "targets": ["jvm"],
            "configurations": ["release"]
        }]);
        let compatibility = json!({
            "bifrost": ">=0.8.0, <1.0.0",
            "toolchains": [{ "name": "jdk", "requirement": ">=17.0.0, <22.0.0" }]
        });
        let provenance = json!({
            "source": "https://repo.example/acme/widget-1.2.0.jar",
            "revision": "sha256:example"
        });
        let safety = json!({
            "generated_code_only": false,
            "review_required": false
        });
        let digest = Sha256::digest(authored)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let spec = json!({
            "schema_version": 1,
            "pack_id": "acme.widget",
            "pack_version": "1.2.0",
            "ecosystem": "maven",
            "kind": { "artifact_kind": "authored_semantic_model" },
            "artifact": {
                "file_name": "authored.json",
                "sha256": digest,
                "url": "https://repo.example/acme/authored.json",
                "container": null
            },
            "compatibility": compatibility,
            "activation": activation,
            "provenance": provenance,
            "license": "Apache-2.0",
            "safety": safety,
            "notices": ["NOTICE.txt"],
            "measurement_activation": {
                "package": {
                    "name": "com.acme:widget",
                    "version": "=1.2.0"
                },
                "toolchain": { "name": "jdk", "version": "=21.0.0" },
                "targets": ["jvm"],
                "configurations": ["release"]
            },
            "measurement_queries": [{
                "kind": "type",
                "name": "com.acme.Widget"
            }]
        });
        fs::write(
            &spec_path,
            serde_json::to_vec_pretty(&spec).expect("serialize pinned spec"),
        )
        .expect("write pinned spec");

        let bundle_root = root.join("bundle");
        brokk_bifrost::semantic_packs::release_bundle::generate_release_bundle(
            &bundle_root,
            &[brokk_bifrost::semantic_packs::release_bundle::BundleInput {
                spec_path,
                artifact_path,
            }],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .expect("generate native release bundle");
        bundle_root
    }

    fn approval_archive(bundle: &Path, output: &Path) -> String {
        let file = fs::File::create(output).unwrap();
        let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
        let mut tar = tar::Builder::new(encoder);
        tar.append_dir_all("bifrost-semantic-packs", bundle)
            .unwrap();
        tar.into_inner().unwrap().finish().unwrap();
        brokk_bifrost_analysis::analyzer::canonical_hash::lower_hex_string(
            &Sha256::digest(fs::read(output).unwrap()).into(),
        )
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14345: a raw symlinked TMPDIR root tripped the host approval symlink rejection"
    )]
    fn approval_inventory_verifies_release_membership_without_trusting_pack_names() {
        if !brokk_bifrost_core::analyzer::project::rerun_test_with_symlinked_tempdir(
            "portable_runtime_cli_tests::approval_inventory_verifies_release_membership_without_trusting_pack_names",
            "BIFROST_ISSUE_14345_APPROVAL_INVENTORY_CLI_CHILD",
        ) {
            return;
        }
        use brokk_bifrost::analyzer::semantic_model::{
            CompiledPackManifest, VerifiedFirstPartyReleaseInventory,
        };
        let fixture = tempdir().unwrap();
        // macOS configures TMPDIR under /var, a symlink to /private/var. The
        // host approval loader rejects any symlink component (#14345), so the
        // archive, output and repository paths use the canonical temp root.
        let root = fixture.path().canonicalize().unwrap();
        let bundle = authored_release_bundle(&root);
        let archive = root.join("official-fixture.tar.gz");
        let pin = approval_archive(&bundle, &archive);
        let output = root.join("approval.json");
        let args = vec![
            "--archive".into(),
            archive.display().to_string(),
            "--archive-sha256".into(),
            pin,
            "--channel".into(),
            "public-semantic-packs".into(),
            "--release-tag".into(),
            "packs/v0.0.0-test-only".into(),
            "--output".into(),
            output.display().to_string(),
        ];
        // The test host explicitly authenticates this tiny synthetic archive;
        // it is not a production catalog or a second shipped pack.
        assert!(matches!(
            run_prepare_pack_approval_inventory(&args).unwrap(),
            CliRunResult::Complete
        ));
        let digest = brokk_bifrost_analysis::analyzer::canonical_hash::lower_hex_string(
            &Sha256::digest(fs::read(&output).unwrap()).into(),
        );
        let repo = root.join("customer");
        fs::create_dir(&repo).unwrap();
        let inventory =
            VerifiedFirstPartyReleaseInventory::load_host_pinned(&output, &digest, &repo).unwrap();
        let index: serde_json::Value =
            serde_json::from_slice(&fs::read(bundle.join("index.json")).unwrap()).unwrap();
        let path = index["packs"][0]["manifest"]["path"].as_str().unwrap();
        let mut manifest: CompiledPackManifest =
            serde_json::from_slice(&fs::read(bundle.join(path)).unwrap()).unwrap();
        assert_eq!(manifest.pack_id, "acme.widget");
        assert!(inventory.covers_validated_manifest(&manifest));
        let identical_copy = manifest.clone();
        assert!(inventory.covers_validated_manifest(&identical_copy));
        manifest.pack_id = "bifrost.rust-stdlib".into();
        manifest.content_sha256 =
            brokk_bifrost::analyzer::semantic_model::artifact::manifest_content_digest(&manifest)
                .unwrap();
        assert!(!inventory.covers_validated_manifest(&manifest));
        manifest = identical_copy;
        manifest.shards[0].stored_sha256 = "a".repeat(64);
        assert!(!inventory.covers_validated_manifest(&manifest));
        assert!(!repo.join(".bifrost").exists());
    }

    #[test]
    fn approval_inventory_rejects_corrupt_bundle_even_under_a_matching_archive_pin() {
        let fixture = tempdir().unwrap();
        let bundle = authored_release_bundle(fixture.path());
        let index: serde_json::Value =
            serde_json::from_slice(&fs::read(bundle.join("index.json")).unwrap()).unwrap();
        let path = index["packs"][0]["shards"][0]["asset"]["path"]
            .as_str()
            .unwrap();
        fs::write(bundle.join(path), b"swapped payload").unwrap();
        let archive = fixture.path().join("corrupt.tar.gz");
        let pin = approval_archive(&bundle, &archive);
        let output = fixture.path().join("approval.json");
        let error = brokk_bifrost::semantic_packs::approval::prepare_first_party_approval_inventory(
            &archive, &pin,
            brokk_bifrost::analyzer::semantic_model::FirstPartyReleaseChannel::PublicSemanticPacks,
            "packs/v0.0.0-test-only",
        ).unwrap_err();
        assert!(
            error.contains("verify first-party release bundle"),
            "{error}"
        );
        assert!(!output.exists());
    }

    #[test]
    fn install_semantic_packs_installs_a_generated_authored_bundle() {
        let fixture = tempdir().expect("temporary install fixture");
        let bundle = authored_release_bundle(fixture.path());
        let cache_root = fixture.path().join("cache");
        let result = install_semantic_packs(&bundle, &cache_root).expect("install bundle");
        assert!(matches!(result, CliRunResult::Complete));

        let catalog_root = cache_root.join(format!(
            "semantic-pack-catalog.v{}",
            brokk_bifrost::analyzer::semantic_model::CATALOG_SCHEMA_VERSION
        ));
        assert!(catalog_root.is_dir(), "versioned catalog root exists");
    }
}

/// Print `    <toolset>   name, name, ...`, wrapping the comma-separated names
/// with a hanging indent aligned under the first name.
fn print_toolset_line(toolset: &str, names: &[&str]) {
    const LABEL_WIDTH: usize = 14;
    const WRAP: usize = 96;
    let indent = " ".repeat(4 + LABEL_WIDTH);
    let mut line = format!("    {toolset:<LABEL_WIDTH$}");
    for (i, name) in names.iter().enumerate() {
        if i == 0 {
            line.push_str(name);
        } else if line.chars().count() + 2 + name.chars().count() > WRAP {
            line.push(',');
            outln!("{line}");
            line = format!("{indent}{name}");
        } else {
            line.push_str(", ");
            line.push_str(name);
        }
    }
    outln!("{line}");
}

fn print_tool_help(name: &str) -> Result<(), String> {
    // `searchtools` advertises every agent-facing tool, so it is the primary
    // lookup surface. A handful of tools are programmatic-only and never in
    // an MCP toolset (`classify_test_files`, issue #1116); their descriptors
    // live in `single_shot_only_tool_descriptors` instead, so `--help
    // classify_test_files` and `--tool classify_test_files` still document
    // and run it even though no `--mcp` mode exposes it.
    let spec = resolve_server_spec("searchtools")?;
    let native = spec
        .tool_descriptors
        .iter()
        .cloned()
        .chain(resolve_server_spec("lsp")?.tool_descriptors)
        .chain(single_shot_only_tool_descriptors())
        .find(|descriptor| descriptor.get("name").and_then(Value::as_str) == Some(name));
    let (descriptor, mcp_only) = if let Some(descriptor) = native {
        (descriptor, false)
    } else {
        let descriptor = brokk_bifrost::rmcp_host::mcp_tool_descriptors(&spec.tool_descriptors)
            .into_iter()
            .find(|descriptor| descriptor.get("name").and_then(Value::as_str) == Some(name))
            .ok_or_else(|| {
                format!("unknown tool: {name}; run `bifrost --help` to list available tools")
            })?;
        (descriptor, true)
    };

    match toolset_of(name) {
        Some(toolset) => outln!("{name}  (toolset: {toolset})"),
        None => outln!("{name}"),
    }
    if mcp_only {
        outln!("\nMCP-only tool; cannot run with --tool.");
    }
    if let Some(description) = descriptor.get("description").and_then(Value::as_str) {
        outln!("\n{description}");
    }

    let schema = descriptor.get("inputSchema");
    let properties = schema
        .and_then(|schema| schema.get("properties"))
        .and_then(Value::as_object);
    let required: std::collections::HashSet<&str> = schema
        .and_then(|schema| schema.get("required"))
        .and_then(Value::as_array)
        .map(|values| values.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    match properties {
        Some(properties) if !properties.is_empty() => {
            outln!("\nPARAMETERS:");
            for (param, param_schema) in properties {
                let summary = param_summary(param_schema, required.contains(param.as_str()));
                outln!("    {param}  ({summary})");
                if let Some(description) = param_schema.get("description").and_then(Value::as_str) {
                    // A parameter whose schema documents a generated vocabulary
                    // -- `query_code`'s `steps` carries the RQL step reference,
                    // one line per step -- keeps that shape here instead of
                    // collapsing onto one unreadable line.
                    for line in description.lines() {
                        outln!("        {line}");
                    }
                }
            }
        }
        _ => outln!("\nPARAMETERS: none"),
    }
    Ok(())
}

/// A human-readable type/constraint summary for one parameter, built entirely
/// from its JSON-Schema, e.g. `array of strings, required` or
/// `integer, optional, default 20, minimum 1`.
fn param_summary(schema: &Value, required: bool) -> String {
    let mut parts = vec![type_phrase(schema)];
    parts.push(if required { "required" } else { "optional" }.to_string());
    if let Some(default) = schema.get("default") {
        parts.push(format!("default {}", scalar(default)));
    }
    if let Some(minimum) = schema.get("minimum") {
        parts.push(format!("minimum {}", scalar(minimum)));
    }
    if let Some(maximum) = schema.get("maximum") {
        parts.push(format!("maximum {}", scalar(maximum)));
    }
    if let Some(min_items) = schema.get("minItems") {
        parts.push(format!("min items {}", scalar(min_items)));
    }
    if let Some(values) = schema.get("enum").and_then(Value::as_array) {
        let rendered: Vec<String> = values.iter().map(scalar).collect();
        parts.push(format!("one of: {}", rendered.join(", ")));
    }
    parts.join(", ")
}

/// The base type phrase, naming the element type for arrays (`array of strings`)
/// and collapsing `anyOf`/untyped schemas to `value`.
fn type_phrase(schema: &Value) -> String {
    match schema.get("type").and_then(Value::as_str) {
        Some("array") => {
            let items = schema.get("items").map(array_item_noun).unwrap_or("items");
            format!("array of {items}")
        }
        Some(other) => other.to_string(),
        None => "value".to_string(),
    }
}

/// Plural noun for an array's element type; `items` when the element schema is
/// a composite (e.g. `anyOf`) with no single `type`.
fn array_item_noun(items: &Value) -> &'static str {
    match items.get("type").and_then(Value::as_str) {
        Some("string") => "strings",
        Some("integer") => "integers",
        Some("number") => "numbers",
        Some("boolean") => "booleans",
        Some("object") => "objects",
        Some("array") => "arrays",
        _ => "items",
    }
}

/// Render a scalar schema value (default/min/max/enum) without JSON quoting.
fn scalar(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        Value::Null => "null".to_string(),
        other => other.to_string(),
    }
}

/// The first toolset (in registry order) that advertises `name`, for the
/// tool-detail header.
fn toolset_of(name: &str) -> Option<&'static str> {
    searchtools_toolset_order()
        .iter()
        .copied()
        .chain(std::iter::once("lsp"))
        .find(|toolset| {
            resolve_server_spec(toolset).is_ok_and(|spec| {
                brokk_bifrost::rmcp_host::mcp_tool_descriptors(&spec.tool_descriptors)
                    .iter()
                    .any(|descriptor| descriptor.get("name").and_then(Value::as_str) == Some(name))
            })
        })
}

/// Flag-level coverage for the three policy explanation flags (issue 2439
/// slice 3, issue 2500).
///
/// These exercise parsing and the mutual-exclusion discipline without building
/// a workspace: every case here is decided before any analyzer exists, which is
/// exactly the property that makes a mistyped invocation cheap.
#[cfg(test)]
mod policy_explain_cli_tests {
    use super::{
        ExplanationMode, ExplanationTarget, MAX_EXPLAIN_NEAR_MISSES, explanation_mode,
        has_policy_syntax, parse_explain_near_misses, parse_explain_position, run,
    };

    fn run_error(args: &[&str]) -> String {
        match run(
            args.iter().map(|argument| (*argument).to_string()),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        ) {
            Err(error) => {
                assert!(error.policy_invocation, "{args:?} is a policy invocation");
                error.message
            }
            Ok(_) => panic!("expected {args:?} to fail"),
        }
    }

    #[test]
    fn a_candidate_parses_a_point_and_a_range() {
        assert_eq!(
            parse_explain_position("--explain-candidate", "src/app.ts:42")
                .expect("a point candidate"),
            (String::from("src/app.ts"), 42, None)
        );
        assert_eq!(
            parse_explain_position("--explain-candidate", "src/app.ts:42-50")
                .expect("a range candidate"),
            (String::from("src/app.ts"), 42, Some(50))
        );
        // The separator is the last colon, so a path containing one survives.
        assert_eq!(
            parse_explain_position("--explain-candidate", "a:b/app.ts:7")
                .expect("a colon in the path"),
            (String::from("a:b/app.ts"), 7, None)
        );
        assert!(parse_explain_position("--explain-candidate", "src/app.ts").is_err());
        assert!(parse_explain_position("--explain-candidate", "src/app.ts:notanumber").is_err());
        assert!(parse_explain_position("--explain-candidate", ":7").is_err());
    }

    #[test]
    fn a_near_miss_count_is_bounded_on_both_sides() {
        assert_eq!(parse_explain_near_misses("5").expect("a count"), 5);
        assert_eq!(
            parse_explain_near_misses(&MAX_EXPLAIN_NEAR_MISSES.to_string()).expect("the ceiling"),
            MAX_EXPLAIN_NEAR_MISSES
        );
        for rejected in [
            "0",
            &(MAX_EXPLAIN_NEAR_MISSES + 1).to_string(),
            "-1",
            "many",
        ] {
            assert!(
                parse_explain_near_misses(rejected).is_err(),
                "{rejected} is not a ranking size"
            );
        }
    }

    #[test]
    fn a_mode_refuses_more_than_one_question_and_validates_each_one() {
        assert_eq!(
            explanation_mode(None, None, None, None).expect("no question"),
            None
        );
        for (finding, candidate, near_misses) in [
            (
                Some("0".repeat(64)),
                Some((String::from("app.ts"), 0, None)),
                None,
            ),
            (Some("0".repeat(64)), None, Some(4)),
            (None, Some((String::from("app.ts"), 0, None)), Some(4)),
        ] {
            assert_eq!(
                explanation_mode(finding, candidate, None, near_misses)
                    .expect_err("two questions have two answers"),
                "--explain-finding, --explain-candidate, and --explain-near-misses exclude each \
                 other"
            );
        }
        assert!(matches!(
            explanation_mode(Some("0".repeat(64)), None, None, None).expect("a valid identity"),
            Some(ExplanationMode::Explanation(ExplanationTarget::Finding(_)))
        ));
        assert!(
            explanation_mode(Some(String::from("nope")), None, None, None)
                .expect_err("a finding id is a lowercase sha-256")
                .contains("Invalid --explain-finding")
        );
        assert!(matches!(
            explanation_mode(None, Some((String::from("app.ts"), 3, Some(9))), None, None)
                .expect("a valid candidate"),
            Some(ExplanationMode::Explanation(ExplanationTarget::Candidate(
                _
            )))
        ));
        assert_eq!(
            explanation_mode(None, None, None, Some(7)).expect("a valid ranking size"),
            Some(ExplanationMode::NearMiss(7))
        );
        // A path outside the workspace and a reversed range are both refused.
        assert!(
            explanation_mode(
                None,
                Some((String::from("../outside.ts"), 0, None)),
                None,
                None
            )
            .expect_err("a candidate stays inside the workspace")
            .contains("Invalid --explain-candidate")
        );
        assert!(
            explanation_mode(None, Some((String::from("app.ts"), 9, Some(4))), None, None)
                .expect_err("a range does not end before it starts")
                .contains("exceeds end")
        );
        // A flow or taint candidate is the observation plus its source; the
        // source alone is not a question, and each half is validated.
        assert!(matches!(
            explanation_mode(
                None,
                Some((String::from("app.ts"), 30, Some(40))),
                Some((String::from("app.ts"), 3, Some(9))),
                None
            )
            .expect("a valid flow candidate"),
            Some(ExplanationMode::Explanation(
                ExplanationTarget::FlowCandidate(_)
            ))
        ));
        assert!(
            explanation_mode(None, None, Some((String::from("app.ts"), 3, None)), None)
                .expect_err("a source is half of a candidate")
                .contains("requires --explain-candidate")
        );
        assert!(
            explanation_mode(
                None,
                Some((String::from("app.ts"), 0, None)),
                Some((String::from("../outside.ts"), 0, None)),
                None
            )
            .expect_err("a source stays inside the workspace")
            .contains("Invalid --explain-candidate-source")
        );
    }

    /// Issue 3207 item 1 on the CLI. The pin is one flag over all three
    /// questions, it is refused without one, and a spelling that is not a
    /// generation fails at parse time rather than after a workspace build.
    #[test]
    fn the_workspace_generation_pin_is_validated_before_any_workspace_is_built() {
        let message = run_error(&["--policy-file", "policies/p.rqlp", "--explain-generation"]);
        assert!(
            message.contains("--explain-generation requires"),
            "{message}"
        );

        let message = run_error(&[
            "--policy-file",
            "policies/p.rqlp",
            "--explain-candidate",
            "app.ts:0",
            "--explain-generation",
            "not-a-generation",
        ]);
        assert!(
            message.contains("Invalid --explain-generation"),
            "{message}"
        );

        let message = run_error(&[
            "--policy-file",
            "policies/p.rqlp",
            "--explain-candidate",
            "app.ts:0",
            "--explain-generation",
            &"0".repeat(64),
            "--explain-generation",
            &"1".repeat(64),
        ]);
        assert_eq!(message, "--explain-generation may only be provided once");

        // A pin with no question has nothing to pin.
        let message = run_error(&[
            "--policy-file",
            "policies/p.rqlp",
            "--explain-generation",
            &"0".repeat(64),
        ]);
        assert!(
            message.contains("--explain-generation requires --explain-finding"),
            "{message}"
        );

        // And it is policy syntax, so it reaches policy mode at all.
        assert!(has_policy_syntax(&[
            "--explain-generation".to_string(),
            "0".repeat(64)
        ]));
    }
}

/// Exit-status coverage for policy explanation mode.
///
/// The workspace-level CLI suite exercises the flags end to end; these two
/// cases pin the documented exit contract itself, which is the part a caller
/// scripts against.
#[cfg(test)]
mod policy_explain_exit_status_tests {
    use super::{
        ExplanationCandidate, ExplanationGeneration, ExplanationTarget, POLICY_EXIT_CLEAN,
        POLICY_EXIT_UNRELIABLE, PolicyEvaluationInput, run_policy_explain_mode,
        run_policy_near_miss_mode,
    };
    use serde_json::Value;

    const POLICY: &str = r#"(policy
  :id "test.cli.explain"
  :name "Widget"
  :message "Widget is reported"
  :severity warning
  :analysis (analysis :type match :selector (rql (class :name "Widget"))))"#;

    fn workspace() -> tempfile::TempDir {
        let temp = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            temp.path().join("Widget.java"),
            "class Widget {\n  int render() { return 1; }\n}\n",
        )
        .expect("write source");
        std::fs::create_dir_all(temp.path().join("policies")).expect("policy directory");
        std::fs::write(temp.path().join("policies/explain.rqlp"), POLICY).expect("write policy");
        temp
    }

    #[test]
    fn a_produced_explanation_exits_clean_and_writes_the_versioned_json() {
        let temp = workspace();
        let root = temp.path().canonicalize().expect("canonical root");
        let destination = root.join("explanation.json");
        // A candidate the selector definitely drops: the outcome is `failed`,
        // and a failed answer is still an answer, so the status stays 0.
        let candidate =
            ExplanationCandidate::at_offset("Widget.java", 0).expect("a workspace candidate");
        let status = run_policy_explain_mode(
            &root,
            &[PolicyEvaluationInput::workspace_file(
                "policies/explain.rqlp",
            )],
            &ExplanationTarget::Candidate(candidate),
            None,
            Some(destination.clone()),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        );
        assert_eq!(status, POLICY_EXIT_CLEAN);

        let written = std::fs::read_to_string(&destination).expect("the explanation was written");
        let value: Value = serde_json::from_str(&written).expect("the explanation is JSON");
        assert_eq!(
            value["format"],
            brokk_bifrost::policy::POLICY_EXPLANATION_FORMAT
        );
        assert_eq!(value["question"], "why_not");
        assert_eq!(value["policy_id"], "test.cli.explain");

        // The answer states the workspace it is about, and pinning that same
        // value answers again while any other value exits 2 (issue 3207).
        let generation = value["workspace_generation"]
            .as_str()
            .unwrap_or_else(|| panic!("every answer states its generation: {value}"))
            .parse::<ExplanationGeneration>()
            .expect("the printed generation round-trips");
        let candidate =
            ExplanationCandidate::at_offset("Widget.java", 0).expect("a workspace candidate");
        assert_eq!(
            run_policy_explain_mode(
                &root,
                &[PolicyEvaluationInput::workspace_file(
                    "policies/explain.rqlp",
                )],
                &ExplanationTarget::Candidate(candidate.clone()),
                Some(generation),
                None,
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            ),
            POLICY_EXIT_CLEAN
        );
        assert_eq!(
            run_policy_explain_mode(
                &root,
                &[PolicyEvaluationInput::workspace_file(
                    "policies/explain.rqlp",
                )],
                &ExplanationTarget::Candidate(candidate),
                Some(
                    "0".repeat(64)
                        .parse::<ExplanationGeneration>()
                        .expect("a well-formed generation")
                ),
                None,
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            ),
            POLICY_EXIT_UNRELIABLE,
            "a workspace that moved is a failure to answer, not an answer"
        );
    }

    #[test]
    fn a_failure_to_produce_an_explanation_exits_unreliable() {
        let temp = workspace();
        let root = temp.path().canonicalize().expect("canonical root");
        let candidate =
            ExplanationCandidate::at_offset("Widget.java", 0).expect("a workspace candidate");
        let status = run_policy_explain_mode(
            &root,
            &[PolicyEvaluationInput::workspace_file(
                "policies/absent.rqlp",
            )],
            &ExplanationTarget::Candidate(candidate),
            None,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        );
        assert_eq!(status, POLICY_EXIT_UNRELIABLE);
    }

    #[test]
    fn a_produced_ranking_exits_clean_and_writes_the_versioned_json() {
        let temp = workspace();
        let root = temp.path().canonicalize().expect("canonical root");
        let destination = root.join("near-misses.json");
        let status = run_policy_near_miss_mode(
            &root,
            &[PolicyEvaluationInput::workspace_file(
                "policies/explain.rqlp",
            )],
            4,
            None,
            Some(destination.clone()),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        );
        assert_eq!(status, POLICY_EXIT_CLEAN);

        let written = std::fs::read_to_string(&destination).expect("the ranking was written");
        let value: Value = serde_json::from_str(&written).expect("the ranking is JSON");
        assert_eq!(
            value["format"],
            brokk_bifrost::policy::POLICY_NEAR_MISS_FORMAT
        );
        assert_eq!(value["question"], "near_miss");
        assert_eq!(value["policy_id"], "test.cli.explain");
        assert_eq!(
            value["conjuncts"],
            serde_json::json!(["scope", "root.name"])
        );
        // The fixture holds one class, which the selector selects, so the
        // ranking holds exactly that subject at distance 0.
        assert_eq!(value["entries"][0]["unsatisfied_conjuncts"], 0);
        assert_eq!(value["entries"][0]["outcome"], "satisfied");
    }

    #[test]
    fn a_failure_to_produce_a_ranking_exits_unreliable() {
        let temp = workspace();
        let root = temp.path().canonicalize().expect("canonical root");
        let status = run_policy_near_miss_mode(
            &root,
            &[PolicyEvaluationInput::workspace_file(
                "policies/absent.rqlp",
            )],
            4,
            None,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        );
        assert_eq!(status, POLICY_EXIT_UNRELIABLE);
    }
}

#[cfg(test)]
mod dispatched_output_tests {
    use super::*;
    use brokk_bifrost::rql::{CodeQueryResponse, CodeQueryResult};
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::Arc;

    fn rust_resolution_error_fixture() -> tempfile::TempDir {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("src")).unwrap();
        std::fs::write(
            temp.path().join("Cargo.toml"),
            "[package]\nname='cli_wait'\nversion='0.1.0'\nedition='2021'\n",
        )
        .unwrap();
        std::fs::write(temp.path().join("src/lib.rs"), "pub struct Marker;\n").unwrap();
        temp
    }

    fn assert_cli_tool_refusal(error: brokk_bifrost_mcp::SearchToolsServiceError, reason: &str) {
        assert_eq!(
            error.workspace_incomplete_reason(),
            Some(reason),
            "{error:?}"
        );
        let formatted = format_service_tool_error(error);
        assert!(formatted.starts_with(&format!("{reason}: ")), "{formatted}");
        let envelope: serde_json::Value =
            serde_json::from_str(&tool_failure_json(&formatted)).unwrap();
        assert_eq!(envelope["isError"], true);
        assert_eq!(envelope["error"], formatted);
    }

    #[test]
    fn cli_read_only_resolution_refusal_preserves_reason() {
        const CHILD: &str = "BIFROST_CLI_READ_ONLY_REFUSAL_TEST";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "dispatched_output_tests::cli_read_only_resolution_refusal_preserves_reason",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env_remove(brokk_bifrost_core::hosted_resident::ENV)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            return;
        }
        brokk_bifrost_core::hosted_resident::configure(true).unwrap();
        let temp = rust_resolution_error_fixture();
        let service = brokk_bifrost_mcp::SearchToolsService::new_deferred_manual_with_host_activation_context_and_semantic_tool_advertisement(
            temp.path().to_path_buf(), HostActivationContext::library_none(), false, false,
        ).unwrap();
        let error = service
            .call_tool_value("search_symbols", json!({"patterns":["Marker"]}))
            .unwrap_err();
        assert_cli_tool_refusal(error, "resolution_not_prepared");
        for operation in ["documentSymbol", "workspaceSymbol"] {
            let error = service.call_tool_value("lsp", json!({"operation":operation,"filePath":"src/lib.rs","line":1,"character":1,"query":"Marker"})).unwrap_err();
            assert_cli_tool_refusal(error, "resolution_not_prepared");
        }
    }

    #[test]
    fn cli_still_preparing_resolution_refusal_preserves_reason() {
        use brokk_bifrost_analysis::analyzer::resolution_backfill::test_gate;
        use std::sync::{Mutex, mpsc};
        for (tool, args) in [
            ("list_symbols", json!({"file_patterns":["src/lib.rs"]})),
            ("search_symbols", json!({"patterns":["Marker"]})),
        ] {
            let temp = rust_resolution_error_fixture();
            let service = brokk_bifrost_mcp::SearchToolsService::new_manual_ephemeral(
                temp.path().to_path_buf(),
            )
            .unwrap();
            let workspace = service.analyzer_snapshot().unwrap();
            let store = workspace.store().unwrap().clone();
            let (started_tx, started_rx) = mpsc::sync_channel(1);
            let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);
            let release_rx = Mutex::new(release_rx);
            let _gate = test_gate::pause(&store, move || {
                started_tx.send(()).unwrap();
                release_rx.lock().unwrap().recv().unwrap();
            });
            let wait = brokk_bifrost_core::CancellationToken::new()
                .with_timeout(std::time::Duration::from_millis(500));
            let result = service.call_tool_output_with_cancellation(
                tool,
                args,
                Default::default(),
                Some(&wait),
            );
            let started = started_rx.recv_timeout(std::time::Duration::from_secs(10));
            if started.is_ok() {
                release_tx.send(()).unwrap();
            }
            assert!(started.is_ok(), "resolution worker never reached its gate");
            assert_cli_tool_refusal(result.unwrap_err(), "resolution_still_preparing");
        }
    }

    #[test]
    fn cli_lsp_still_preparing_refusal_preserves_reason() {
        use brokk_bifrost_analysis::analyzer::resolution_backfill::test_gate;
        use std::sync::{Mutex, mpsc};
        let temp = rust_resolution_error_fixture();
        let service =
            brokk_bifrost_mcp::SearchToolsService::new_manual_ephemeral(temp.path().to_path_buf())
                .unwrap();
        let workspace = service.analyzer_snapshot().unwrap();
        let store = workspace.store().unwrap().clone();
        let (started_tx, started_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);
        let release_rx = Mutex::new(release_rx);
        let _gate = test_gate::pause(&store, move || {
            started_tx.send(()).unwrap();
            release_rx.lock().unwrap().recv().unwrap();
        });
        let wait = brokk_bifrost_core::CancellationToken::new()
            .with_timeout(std::time::Duration::from_millis(500));
        let result = service.call_tool_output_with_cancellation(
            "lsp",
            json!({"operation":"documentSymbol","filePath":"src/lib.rs","line":1,"character":1}),
            Default::default(),
            Some(&wait),
        );
        let started = started_rx.recv_timeout(std::time::Duration::from_secs(10));
        if started.is_ok() {
            release_tx.send(()).unwrap();
        }
        assert!(started.is_ok(), "resolution worker never reached its gate");
        assert_cli_tool_refusal(result.unwrap_err(), "resolution_still_preparing");
    }

    #[test]
    #[hardwon("#14068: CLI query output erased shared backing before the final write")]
    fn typed_query_clone_keeps_backing_through_newline_and_flush() {
        use brokk_bifrost::rql::{
            CodeQueryCallShapeArgument, CodeQueryRange, CodeQueryResultItem, CodeQueryResultValue,
        };
        use brokk_bifrost::{AnalyzerConfig, FilesystemProject, ProjectFile, WorkspaceAnalyzer};
        use brokk_bifrost_analysis::retention_budget::RetentionBudget;
        use brokk_bifrost_tools::site_context::{
            KnownValue, KnownValueView, SiteAdmission, SiteContext, SiteLocation, SiteLocationView,
            SiteRole, SiteValue, SiteValueView, view,
        };

        struct Writer<'a> {
            owner: &'a RetentionBudget,
            charged: u64,
            bytes: Vec<u8>,
            flushed: bool,
        }
        impl Write for Writer<'_> {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                assert_eq!(self.owner.accounted_bytes(), self.charged);
                self.bytes.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                assert_eq!(self.owner.accounted_bytes(), self.charged);
                assert_eq!(self.bytes.last(), Some(&b'\n'));
                self.flushed = true;
                Ok(())
            }
        }

        // Use the actual workspace owner, without another pool or capacity.
        // The empty workspace keeps unrelated analyzer allocations stable;
        // the real site wire constructor supplies the nonempty admitted row.
        let root = tempfile::tempdir().unwrap();
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(FilesystemProject::new(root.path()).unwrap()),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let owner = workspace.retention_budget();
        let baseline = owner.accounted_bytes();
        let raw = "\"\"\"line\n\"quoted\"\n\"\"\"";
        let decoded = "line\n\"quoted\"\n";
        let context = SiteContext {
            site: SiteLocation::Source {
                path: ProjectFile::new(root.path(), "argument.py"),
                byte_range: 0..raw.len(),
                start_line: 1,
                start_column: 1,
                end_line: 3,
                end_column: 4,
                text: raw.to_owned(),
            },
            role: SiteRole::Argument {
                index: 0,
                name: None,
            },
            value: SiteValue::Known(KnownValue::Str(decoded.to_owned())),
        };
        let site = view(&context, &SiteAdmission::new(Some(owner))).unwrap();
        drop(context);
        let SiteLocationView::Source { text, .. } = &site.site else {
            panic!("source text must be admitted");
        };
        let extracted_text = text.clone();
        let SiteValueView::Known {
            value: KnownValueView::Str { value },
        } = &site.value
        else {
            panic!("decoded string must remain exact");
        };
        let extracted_value = value.clone();
        let charged = owner.accounted_bytes();
        assert!(charged > baseline + (raw.len() + decoded.len()) as u64);
        let row = CodeQueryResultItem {
            value: CodeQueryResultValue::CallArgument {
                value: Box::new(CodeQueryCallShapeArgument {
                    id: "argument:0".to_owned(),
                    group_id: "group:0".to_owned(),
                    site_id: "call:0".to_owned(),
                    path: "argument.py".to_owned(),
                    range: CodeQueryRange {
                        start_line: 1,
                        start_column: 1,
                        end_line: 3,
                        end_column: 4,
                    },
                    argument_index: 0,
                    name: None,
                    literal_value: Some(extracted_value.clone()),
                    spread: false,
                    site,
                }),
            },
            provenance: Vec::new(),
            provenance_truncated: false,
            row_projection: Vec::new(),
        };
        let extracted_row = row.clone();
        let CodeQueryResultValue::CallArgument { value } = &extracted_row.value else {
            panic!("argument row remains typed");
        };
        let SiteLocationView::Source { text, .. } = &value.site.site else {
            panic!("source remains present in extracted row");
        };
        assert_eq!(text.as_ptr(), extracted_text.as_ptr());
        let flat = value.literal_value.as_ref().unwrap();
        assert_eq!(flat.as_ref(), decoded);
        assert_eq!(flat.as_ptr(), extracted_value.as_ptr());
        assert_eq!(
            value.site.value.known_str().unwrap().as_ptr(),
            flat.as_ptr()
        );
        assert_eq!(owner.accounted_bytes(), charged);

        let response = Arc::new(CodeQueryResponse::Results(CodeQueryResult {
            results: vec![row],
            ..Default::default()
        }));
        let response_weak = Arc::downgrade(&response);
        let output = ToolOutput::QueryResponse(response);
        let cloned = output.clone();
        let (ToolOutput::QueryResponse(original), ToolOutput::QueryResponse(shared)) =
            (&output, &cloned)
        else {
            panic!("query response remains typed");
        };
        assert!(Arc::ptr_eq(original, shared));
        drop(output);
        let mut writer = Writer {
            owner,
            charged,
            bytes: Vec::new(),
            flushed: false,
        };
        write_dispatched_tool_output(&mut writer, &cloned).expect("write admitted query");
        assert!(writer.flushed);
        let wire = std::mem::take(&mut writer.bytes);
        drop(writer);
        assert_eq!(wire.last(), Some(&b'\n'));
        let payload: Value = serde_json::from_slice(&wire).unwrap();
        assert_eq!(payload["isError"], false);
        assert_eq!(payload["structuredContent"]["truncated"], false);
        let rows = payload["structuredContent"]["results"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row["result_type"], "call_argument");
        assert_eq!(row["site"]["site"]["text"], raw);
        assert_eq!(row["site"]["value"]["value"]["value"], decoded);
        assert!(
            row.get("literal_value").is_none(),
            "flat literal stays internal"
        );

        drop(cloned);
        assert!(response_weak.upgrade().is_none());
        assert_eq!(
            owner.accounted_bytes(),
            charged,
            "extracted row owns all site backing"
        );
        drop(extracted_row);
        let leaves_charged = owner.accounted_bytes();
        assert!(
            leaves_charged < charged,
            "row-only path backing is released"
        );
        assert!(leaves_charged > baseline);
        let last_text = extracted_text.clone();
        let last_value = extracted_value.clone();
        assert_eq!(last_text.as_ptr(), extracted_text.as_ptr());
        assert_eq!(last_value.as_ptr(), extracted_value.as_ptr());
        drop(extracted_text);
        drop(extracted_value);
        assert_eq!(owner.accounted_bytes(), leaves_charged);
        assert_eq!(last_text.as_ref(), raw);
        assert_eq!(last_value.as_ref(), decoded);
        drop(last_text);
        assert!(owner.accounted_bytes() < leaves_charged);
        assert!(
            owner.accounted_bytes() > baseline,
            "decoded backing still lives"
        );
        drop(last_value);
        assert_eq!(owner.accounted_bytes(), baseline, "exact final-leaf refund");
    }

    #[test]
    #[hardwon("#14068: CLI final writes did not propagate newline and flush failures")]
    fn output_writer_reports_serialization_newline_and_flush_errors() {
        struct FailingWriter {
            fail_at: usize,
            written: usize,
            flush_fails: bool,
        }
        impl Write for FailingWriter {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if self.written >= self.fail_at {
                    return Err(io::Error::other("output refused"));
                }
                let count = bytes.len().min(self.fail_at - self.written);
                self.written += count;
                Ok(count)
            }
            fn flush(&mut self) -> io::Result<()> {
                if self.flush_fails {
                    Err(io::Error::other("flush refused"))
                } else {
                    Ok(())
                }
            }
        }
        let output = ToolOutput::QueryResponse(Arc::new(CodeQueryResponse::Results(
            CodeQueryResult::default(),
        )));
        let mut wire = Vec::new();
        write_dispatched_tool_output(&mut wire, &output).unwrap();
        for (fail_at, flush_fails, expected) in [
            (0, false, "Failed to serialize tool result"),
            (wire.len() - 1, false, "Failed to write tool result newline"),
            (usize::MAX, true, "Failed to flush tool result"),
        ] {
            let error = write_dispatched_tool_output(
                &mut FailingWriter {
                    fail_at,
                    written: 0,
                    flush_fails,
                },
                &output,
            )
            .unwrap_err();
            assert!(error.contains(expected), "{error}");
        }
    }
}
