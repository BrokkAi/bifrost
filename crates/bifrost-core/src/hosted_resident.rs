//! Whether this process serves one resident workspace for the hosted service
//! (#15007).
//!
//! The hosted runner keeps one MCP server per workspace store and drives it
//! with a serial client: it runs a check's read tools, then moves the workspace
//! forward with an explicit writer. In that mode no background work may
//! publish store state that a running read can observe. The pre-ready build
//! waits for semantic-pack activation and its answer-input warms, writers run
//! the activation and warms they cause before they return, and post-ready
//! triggers wait for the next writer.
//!
//! # Retirement after a panic
//!
//! The server keeps cross-request state in memory (analyzer caches, flow
//! summaries, lease windows, budget ledgers) and an unwind can leave any of it
//! half-updated, so no panic inside a hosted-resident process is recovered
//! (#15242). The process retires instead, in this order:
//!
//! 1. The request that observed the panic gets one JSON-RPC error with code
//!    -32603 and a typed `data` object: `kind` is `policy_panicked` (with the
//!    `policy_id`) when the evaluator attributed the panic to a policy and
//!    `request_panicked` otherwise, `message` is the panic message bounded to
//!    the 4096-byte diagnostic allowance, and `panics_caught` is 1.
//! 2. The engine logs the same policy id and message once at error level.
//! 3. Once that reply has been written and flushed to stdout, the process
//!    exits with [`RETIRED_EXIT_CODE`]. A panic observed on a background
//!    thread, where no reply is owed, exits at once.
//!
//! Only the first panic owns the retirement ([`claim_retirement`]); a later one
//! is logged as an additional panic and neither replies nor exits.
//!
//! From the moment a panic is caught the server admits no new request (the
//! handler refuses it) and writes nothing but the retirement reply, so neither
//! a refused request nor one already in flight gets a reply. Requests already in
//! flight are never partially served: they die with the process, and are not
//! drained. The
//! client must start a new server when it sees exit code 70 or end of file, and
//! may resend the requests it lost. The log line goes to stderr, which
//! launchers may discard, so the typed reply is the durable signal. Outside this
//! mode a panic propagates unchanged: the CLI exits 101, which the hosted
//! runner's batch bisection depends on.
//!
//! The mode is an explicit host opt-in, `--hosted-resident` or
//! `BIFROST_HOSTED_RESIDENT=1`. It is never inferred from manual updates or a
//! disabled file watcher: embedded and one-shot hosts use those too and keep
//! their background behavior.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

/// The environment opt-in: `1`/`on`/`true` enables, `0`/`off`/`false` or unset
/// disables, anything else is a launch error.
pub const ENV: &str = "BIFROST_HOSTED_RESIDENT";

static ENABLED: OnceLock<bool> = OnceLock::new();

fn parse(value: Option<&std::ffi::OsStr>) -> Result<bool, String> {
    let Some(value) = value else {
        return Ok(false);
    };
    match value.to_str() {
        Some("1" | "on" | "true") => Ok(true),
        Some("0" | "off" | "false") => Ok(false),
        _ => Err(format!(
            "{ENV} must be 1/on/true or 0/off/false, got {value:?}"
        )),
    }
}

/// Fix the process's mode at launch from the launch option and the
/// environment; either enables it. The first call fixes the mode, so a later
/// call may confirm it but cannot enable it once it was fixed off.
pub fn configure(launch_option: bool) -> Result<bool, String> {
    let requested = launch_option || parse(std::env::var_os(ENV).as_deref())?;
    let configured = *ENABLED.get_or_init(|| requested);
    if requested && !configured {
        return Err("hosted resident mode was requested after it was fixed off".to_owned());
    }
    Ok(configured)
}

/// The mode fixed at launch; false for hosts that never configure it.
pub fn enabled() -> bool {
    ENABLED.get().copied().unwrap_or(false)
}

/// Set by the first panic caught in a hosted-resident process.
static RETIRING: AtomicBool = AtomicBool::new(false);

/// Claim the retirement. True only for the first caller of the process, which
/// then owns it: its reply is the one that is written and its flush (or its own
/// exit, for a panic with no reply owed) ends the process. Every later caller
/// gets false and must only log, never exit: an exit from a non-owner could
/// drop the owner's typed reply before it is sent. Call it at the moment the
/// panic is caught, before anything else.
pub fn claim_retirement() -> bool {
    !RETIRING.swap(true, Ordering::AcqRel)
}

/// Whether a panic has been caught, so that the process admits no new request
/// and writes nothing but the owner's retirement reply.
pub fn retiring() -> bool {
    RETIRING.load(Ordering::Acquire)
}

/// The exit code of a retired process: `EX_SOFTWARE` from `sysexits.h`. It is
/// distinct from the 101 a panic that unwinds out of `main` produces, which
/// the hosted runner's CLI batching bisects on.
pub const RETIRED_EXIT_CODE: i32 = 70;

/// For a worker that turns a caught panic into an error for its own request:
/// in hosted-resident mode, keep unwinding instead, so the panic reaches the
/// request boundary and retires the server there (a resident server may not
/// keep serving over state an unwind touched). Elsewhere it returns the
/// payload for the caller to report as before.
pub fn rethrow_if_enabled(payload: Box<dyn std::any::Any + Send>) -> Box<dyn std::any::Any + Send> {
    if enabled() {
        std::panic::resume_unwind(payload)
    }
    payload
}

/// End the process as a retired hosted-resident server. The caller has already
/// logged why and, when a request is owed a reply, written and flushed it.
pub fn exit_retired() -> ! {
    std::process::exit(RETIRED_EXIT_CODE)
}
