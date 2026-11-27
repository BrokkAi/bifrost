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
//! The mode is an explicit host opt-in, `--hosted-resident` or
//! `BIFROST_HOSTED_RESIDENT=1`. It is never inferred from manual updates or a
//! disabled file watcher: embedded and one-shot hosts use those too and keep
//! their background behavior.

use std::sync::OnceLock;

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
