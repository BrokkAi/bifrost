use std::cell::Cell;
use std::env;
use std::ffi::OsStr;
use std::io::Write;
use std::time::{Duration, Instant};

thread_local! {
    static DEPTH: Cell<usize> = const { Cell::new(0) };
}

/// Emit one complete `[bifrost-timing]` line with a single `write_all`.
///
/// The CLI progress watcher writes to a cloned stderr descriptor without
/// Rust's stderr lock (`src/bin/bifrost/cli_progress.rs`), so a line assembled
/// from several `eprintln!` format pieces can be split by a progress line.
/// Emitting the formatted line in one write keeps each report on its own line.
/// The caller supplies the line without its trailing newline.
pub fn emit_line(line: impl AsRef<str>) {
    write_line(&mut std::io::stderr().lock(), line.as_ref()).expect("failed printing to stderr");
}

fn write_line(output: &mut impl Write, line: &str) -> std::io::Result<()> {
    let mut buffer = String::with_capacity(line.len() + 1);
    buffer.push_str(line);
    buffer.push('\n');
    output.write_all(buffer.as_bytes())
}

pub struct Scope {
    label: Option<String>,
    start: Option<Instant>,
}

impl Scope {
    pub fn new(label: impl Into<String>) -> Self {
        if enabled() {
            let label = label.into();
            DEPTH.with(|depth| {
                let indent = "  ".repeat(depth.get());
                emit_line(format!("[bifrost-timing] {indent}BEGIN {label}"));
                depth.set(depth.get() + 1);
            });
            Self {
                label: Some(label),
                start: Some(Instant::now()),
            }
        } else {
            Self {
                label: None,
                start: None,
            }
        }
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        let (Some(label), Some(start)) = (&self.label, self.start) else {
            return;
        };
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        DEPTH.with(|depth| {
            let next = depth.get().saturating_sub(1);
            depth.set(next);
            let indent = "  ".repeat(next);
            emit_line(format!(
                "[bifrost-timing] {indent}END {label} ({elapsed_ms:.1} ms)"
            ));
        });
    }
}

pub fn scope(label: impl Into<String>) -> Scope {
    Scope::new(label)
}

/// [`scope`] for a label that costs something to build.
///
/// The label closure runs only when timing is on, so a disabled call is one
/// predictable branch with no allocation. Call sites inside per-candidate loops
/// must use this form; `scope` builds its label before the flag is consulted.
pub fn scope_with(label: impl FnOnce() -> String) -> Scope {
    if enabled() {
        Scope::new(label())
    } else {
        Scope {
            label: None,
            start: None,
        }
    }
}

pub fn enabled() -> bool {
    // Read once: the flag is set in the process environment at spawn and
    // never toggled at run time, and `scope` sits on per-candidate hot paths
    // where a per-call `env::var_os` (a global env lock) is measurable.
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    static KEY: &str = "BIFROST_TIMING";
    *ENABLED.get_or_init(|| timing_enabled(env::var_os(KEY).as_deref()))
}

/// Whether `BIFROST_TIMING` asks for span tracing.
///
/// Presence used to be the whole test, so `BIFROST_TIMING=0` turned tracing
/// *on*. The D4 measurement harness set it to `0` expecting silence and paid
/// 247k span events for the run. An off-switch spelling must switch the
/// feature off; anything else a caller writes is a request to turn it on.
fn timing_enabled(value: Option<&OsStr>) -> bool {
    let Some(value) = value else {
        return false;
    };
    // A non-UTF-8 value is not one of the off spellings, so it reads as on.
    let Some(value) = value.to_str() else {
        return true;
    };
    !matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "" | "0" | "false" | "off"
    )
}

/// Whether the named counters are on: `BIFROST_COUNTERS` is set to anything but
/// an off spelling (see [`timing_enabled`]: empty, 0, false, off) AND
/// `BIFROST_SQL_PROFILE` is set, because the request record of the SQL profile
/// is the only output. Read once per process. A disabled call site costs one
/// `OnceLock` read.
pub fn counters_enabled() -> bool {
    #[cfg(test)]
    if FORCE_COUNTERS.load(std::sync::atomic::Ordering::Relaxed) {
        return true;
    }
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        timing_enabled(env::var_os("BIFROST_COUNTERS").as_deref())
            && env::var_os(crate::cache_db::sql_profile::PROFILE_PATH_ENV).is_some()
    })
}

/// The test seam for [`counters_enabled`], whose environment read is kept for
/// the process.
#[cfg(test)]
pub(crate) static FORCE_COUNTERS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// One named counter. Declare it with [`profile_count!`]; it registers itself
/// on its first counted event and never takes a lock after that.
pub struct CounterSite {
    name: &'static str,
    value: std::sync::atomic::AtomicU64,
    registered: std::sync::Once,
}

static COUNTER_SITES: std::sync::Mutex<Vec<&'static CounterSite>> =
    std::sync::Mutex::new(Vec::new());

impl CounterSite {
    pub const fn new(name: &'static str) -> Self {
        Self {
            name,
            value: std::sync::atomic::AtomicU64::new(0),
            registered: std::sync::Once::new(),
        }
    }

    pub fn add(&'static self, count: u64) {
        if !counters_enabled() {
            return;
        }
        self.registered.call_once(|| {
            COUNTER_SITES
                .lock()
                .expect("counter registry poisoned")
                .push(self);
        });
        self.value
            .fetch_add(count, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Add `$n` to the process-wide counter `$name` (a `&'static str`, dotted).
/// Profiling only: never an input to an answer, admission or identity.
#[macro_export]
macro_rules! profile_count {
    ($name:expr, $n:expr) => {{
        static SITE: $crate::profiling::CounterSite = $crate::profiling::CounterSite::new($name);
        SITE.add($n);
    }};
}

/// Add `count` to the counter `<prefix>.<label>`, for a counter family whose
/// label is picked at run time from a closed set of static labels, such as a
/// lookup kind's stable label. While counters are on, each event takes one
/// lock; each distinct name allocates one site once. Profiling only.
pub fn profile_count_labeled(prefix: &'static str, label: &'static str, count: u64) {
    type LabeledSite = (&'static str, &'static str, &'static CounterSite);
    static SITES: std::sync::Mutex<Vec<LabeledSite>> = std::sync::Mutex::new(Vec::new());
    if !counters_enabled() {
        return;
    }
    let site = {
        let mut sites = SITES.lock().expect("labeled counter registry poisoned");
        match sites
            .iter()
            .find(|(site_prefix, site_label, _)| *site_prefix == prefix && *site_label == label)
        {
            Some((_, _, site)) => *site,
            None => {
                let name: &'static str = Box::leak(format!("{prefix}.{label}").into_boxed_str());
                let site: &'static CounterSite = Box::leak(Box::new(CounterSite::new(name)));
                sites.push((prefix, label, site));
                site
            }
        }
    };
    site.add(count);
}

/// Every counter's current total, summed over the sites that share a name.
/// `None` when counters are off.
pub fn counters_snapshot() -> Option<std::collections::HashMap<&'static str, u64>> {
    if !counters_enabled() {
        return None;
    }
    let mut totals = std::collections::HashMap::new();
    for site in COUNTER_SITES
        .lock()
        .expect("counter registry poisoned")
        .iter()
    {
        *totals.entry(site.name).or_insert(0) +=
            site.value.load(std::sync::atomic::Ordering::Relaxed);
    }
    Some(totals)
}

/// The nonzero growth of every counter between two [`counters_snapshot`]s.
pub fn counters_delta(
    before: &std::collections::HashMap<&'static str, u64>,
    after: &std::collections::HashMap<&'static str, u64>,
) -> std::collections::BTreeMap<&'static str, u64> {
    after
        .iter()
        .filter_map(|(&name, &total)| {
            let delta = total - before.get(name).copied().unwrap_or(0);
            (delta > 0).then_some((name, delta))
        })
        .collect()
}

pub fn note(label: impl AsRef<str>) {
    if !enabled() {
        return;
    }
    DEPTH.with(|depth| {
        let indent = "  ".repeat(depth.get());
        emit_line(format!("[bifrost-timing] {indent}NOTE {}", label.as_ref()));
    });
}

/// [`note`] for a label that costs something to build. See [`scope_with`].
pub fn note_with(label: impl FnOnce() -> String) {
    if !enabled() {
        return;
    }
    note(label());
}

/// Whether the process asked for view-move diagnostics.
///
/// `BIFROST_VIEW_TRACE` is separate from `BIFROST_TIMING`: trace lines are
/// emitted only when a workspace view moves or a JVM reader derives against
/// it, so a functional test can enable them without paying for every timing
/// span. An off spelling follows `timing_enabled`.
pub fn view_trace_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| timing_enabled(std::env::var_os("BIFROST_VIEW_TRACE").as_deref()))
}

/// One `[bifrost-view]` line, when [`view_trace_enabled`] is true.
///
/// The label closure runs only when enabled. `eprintln!` is deliberate: a
/// diagnostic must not panic when the parent has already closed stderr.
pub fn view_trace(label: impl FnOnce() -> String) {
    if view_trace_enabled() {
        eprintln!("[bifrost-view] {}", label());
    }
}

/// Report owner-wide occupancy when this boundary finishes. Disabled timing
/// does not enumerate regions, settle maintenance, or format diagnostics.
/// Concurrent requests share these observations and cumulative counters. Region
/// rows are local; the process-required account is shared across independent
/// owners, so adding owner reports does not give physical memory usage.
pub fn retention_scope<'a>(
    budget: &'a crate::retention_budget::RetentionBudget,
    boundary: &'static str,
    operation: &'a str,
) -> RetentionScope<'a> {
    RetentionScope {
        budget: enabled().then_some(budget),
        boundary,
        operation,
    }
}

pub struct RetentionScope<'a> {
    budget: Option<&'a crate::retention_budget::RetentionBudget>,
    boundary: &'static str,
    operation: &'a str,
}

impl Drop for RetentionScope<'_> {
    fn drop(&mut self) {
        let Some(budget) = self.budget else {
            return;
        };
        // Ensure the process interner has bound its required account before
        // settling and sampling this owner. The disabled path returns above.
        let interner = crate::analyzer::fq_name::segment_interner().snapshot();
        let snapshot = budget.snapshot();
        let owner = snapshot.owner_id;
        let sample = snapshot.sample_sequence;
        let budget_process_owner = snapshot.process_required_owner_id;
        let process_owner = crate::retention_budget::ProcessRequiredMemory::global().owner_id();
        let boundary = self.boundary;
        let operation = self.operation;
        for region in &snapshot.regions {
            let stats = region.stats;
            note_with(|| {
                format!(
                    "retention_region owner={owner} sample={sample} boundary={boundary} operation={operation} region={} namespace={} entries={} accounted_bytes={} deferred_bytes={} evictions={} refused_admissions={}",
                    region.name,
                    region.namespace,
                    stats.entries,
                    stats.accounted_bytes,
                    stats.deferred_bytes,
                    stats.evictions,
                    stats.refused_admissions,
                )
            });
        }
        note_with(|| {
            format!(
                "retention_total owner={owner} sample={sample} boundary={boundary} operation={operation} capacity_bytes={} local_retained_bytes={} process_required_owner={budget_process_owner} process_required_bytes={} occupied_bytes={} over_capacity_bytes={}",
                snapshot.capacity_bytes,
                snapshot.accounted_bytes,
                snapshot.process_required_bytes,
                snapshot.occupied_bytes,
                snapshot
                    .occupied_bytes
                    .saturating_sub(snapshot.capacity_bytes),
            )
        });
        // This estimate belongs to the global process owner. Production budgets
        // include that owner in occupancy; an isolated test owner may differ.
        // Samples can differ after settlement or concurrent insertion; neither
        // is an allocator measurement or a sum across service owners.
        note_with(|| {
            format!(
                "fq_name_interner owner={owner} sample={sample} boundary={boundary} operation={operation} scope=process process_required_owner={process_owner} accounting=process_required entries={} unique_texts={} text_bytes={} estimated_retained_bytes={}",
                interner.entries,
                interner.unique_texts,
                interner.text_bytes,
                interner.estimated_retained_bytes,
            )
        });
    }
}

/// Cumulative CPU time consumed by the calling thread, for profiling samples.
/// Callers should sample only when profiling is enabled.
#[cfg(unix)]
pub fn thread_cpu_time() -> Duration {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: time is writable and the clock measures the current thread.
    let status = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) };
    assert_eq!(
        status,
        0,
        "thread CPU clock: {}",
        std::io::Error::last_os_error()
    );
    Duration::new(
        time.tv_sec
            .try_into()
            .expect("thread CPU seconds are nonnegative"),
        time.tv_nsec
            .try_into()
            .expect("thread CPU nanoseconds fit u32"),
    )
}

/// Cumulative kernel and user CPU time consumed by the calling thread.
/// Callers should sample only when profiling is enabled.
#[cfg(windows)]
pub fn thread_cpu_time() -> Duration {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{GetCurrentThread, GetThreadTimes};

    let empty = || FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut creation, mut exit, mut kernel, mut user) = (empty(), empty(), empty(), empty());
    // SAFETY: the pseudo-handle names this thread and all four outputs are writable.
    let status = unsafe {
        GetThreadTimes(
            GetCurrentThread(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    assert_ne!(
        status,
        0,
        "thread CPU clock: {}",
        std::io::Error::last_os_error()
    );
    let ticks =
        |time: FILETIME| (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
    let ticks = ticks(kernel)
        .checked_add(ticks(user))
        .expect("thread CPU ticks fit u64");
    Duration::new(ticks / 10_000_000, ((ticks % 10_000_000) * 100) as u32)
}

pub fn duration(label: impl AsRef<str>, duration: Duration) {
    if !enabled() {
        return;
    }
    let elapsed_ms = duration.as_secs_f64() * 1000.0;
    DEPTH.with(|depth| {
        let indent = "  ".repeat(depth.get());
        emit_line(format!(
            "[bifrost-timing] {indent}DURATION {} ({elapsed_ms:.1} ms)",
            label.as_ref()
        ));
    });
}

/// Timing-only provenance for the first read that prevents unit reuse.
/// This is diagnostic metadata, never an input to admission or identity.
#[derive(Clone, Debug)]
pub struct ReadRefusal {
    pub kind: &'static str,
    pub reason: String,
    pub origin: &'static std::panic::Location<'static>,
}

type RefusalSlot = std::thread::LocalKey<std::cell::RefCell<Option<ReadRefusal>>>;
thread_local! {
    static READ_REFUSAL: std::cell::RefCell<Option<ReadRefusal>> = const { std::cell::RefCell::new(None) };
    static EXECUTION_READ_REFUSAL: std::cell::RefCell<Option<ReadRefusal>> = const { std::cell::RefCell::new(None) };
}

pub struct ReadRefusalScope {
    previous: Option<Option<ReadRefusal>>,
    slot: &'static RefusalSlot,
    // Restoring thread-local state must happen on the recording thread.
    _thread_bound: std::marker::PhantomData<*mut ()>,
}
impl Drop for ReadRefusalScope {
    fn drop(&mut self) {
        if let Some(previous) = self.previous.take() {
            self.slot.with(|slot| *slot.borrow_mut() = previous);
        }
    }
}

fn refusal_scope(slot: &'static RefusalSlot, refusal: Option<ReadRefusal>) -> ReadRefusalScope {
    let previous =
        (enabled() && refusal.is_some()).then(|| slot.with(|slot| slot.replace(refusal)));
    ReadRefusalScope {
        previous,
        slot,
        _thread_bound: std::marker::PhantomData,
    }
}

/// Carry the first refusing read through synchronous recording and receipt replay.
pub fn read_refusal_scope(refusal: Option<ReadRefusal>) -> ReadRefusalScope {
    refusal_scope(&READ_REFUSAL, refusal)
}

/// Keep execution provenance separate when a resolver subsumes input reads.
pub fn read_execution_refusal_scope(refusal: Option<ReadRefusal>) -> ReadRefusalScope {
    refusal_scope(&EXECUTION_READ_REFUSAL, refusal)
}

#[track_caller]
pub fn current_read_refusal(kind: &'static str) -> Option<ReadRefusal> {
    if !enabled() {
        return None;
    }
    let origin = std::panic::Location::caller();
    Some(
        READ_REFUSAL
            .with(|slot| slot.borrow().clone())
            .unwrap_or_else(|| ReadRefusal {
                kind,
                reason: kind.to_owned(),
                origin,
            }),
    )
}

#[track_caller]
pub fn current_execution_read_refusal() -> Option<ReadRefusal> {
    if !enabled() {
        return None;
    }
    let origin = std::panic::Location::caller();
    Some(
        EXECUTION_READ_REFUSAL
            .with(|slot| slot.borrow().clone())
            .or_else(|| {
                READ_REFUSAL
                    .with(|slot| slot.borrow().clone())
                    .filter(|reason| reason.kind == "execution_dependent")
            })
            .unwrap_or_else(|| ReadRefusal {
                kind: "execution_dependent",
                reason: "execution_dependent".to_owned(),
                origin,
            }),
    )
}

#[cfg(test)]
mod tests {
    use super::{timing_enabled, write_line};
    use brokk_bifrost_test_macros::hardwon;
    use std::ffi::OsStr;

    #[derive(Default)]
    struct RecordingWriter {
        writes: Vec<Vec<u8>>,
    }

    impl std::io::Write for RecordingWriter {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.writes.push(buffer.to_vec());
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// #14891: the CLI progress watcher shares fd 2 without the stderr lock,
    /// so a note emitted in format pieces could be split between `NOTE` and
    /// its label. A timing line must reach the descriptor whole.
    #[test]
    #[hardwon("#14891: a progress line split a BIFROST_TIMING note between its prefix and label")]
    fn a_timing_line_reaches_the_descriptor_in_one_write() {
        let mut writer = RecordingWriter::default();
        write_line(
            &mut writer,
            "[bifrost-timing] NOTE policy.units published=9",
        )
        .expect("recording writer accepts the line");
        assert_eq!(
            writer.writes,
            vec![b"[bifrost-timing] NOTE policy.units published=9\n".to_vec()]
        );
    }

    /// The D4 harness footgun: presence-not-value parsing read `0` as on and
    /// charged the measured run 247k span events.
    #[test]
    #[hardwon("3d821165ed15: BIFROST_TIMING=0 enabled profiling and added 247k span events")]
    fn an_off_spelling_switches_timing_off() {
        for value in ["", "0", "false", "off", " off ", "OFF", "False"] {
            assert!(
                !timing_enabled(Some(OsStr::new(value))),
                "`{value}` must read as off"
            );
        }
    }

    #[test]
    #[hardwon("3d821165ed15: unrecognized timing values must still enable tracing")]
    fn any_other_value_switches_timing_on() {
        for value in ["1", "true", "on", "yes", "2", "spans"] {
            assert!(
                timing_enabled(Some(OsStr::new(value))),
                "`{value}` must read as on"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("3d821165ed15: non-UTF-8 timing values must not be mistaken for unset")]
    fn a_non_utf8_value_is_not_an_off_spelling() {
        use std::os::unix::ffi::OsStrExt;

        assert!(timing_enabled(Some(OsStr::from_bytes(&[0xff]))));
    }
}
