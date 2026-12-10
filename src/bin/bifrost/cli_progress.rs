//! Delayed stderr progress for CLI hosts. MCP uses its own notification channel.

use std::io::Write;
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use brokk_bifrost::CancellationToken;
use brokk_bifrost::policy::escape_terminal_text;

// Below two seconds silence is harmless, and fast calls keep quiet stderr.
const FIRST_NOTICE: Duration = Duration::from_secs(2);
// One unchanged phase never looks hung; half an hour prints about thirty lines.
const STILL_NOTICE: Duration = Duration::from_secs(60);
const POLL_INTERVAL: Duration = Duration::from_millis(250);
// Allow final display without delaying a result for a reader that never drains stderr.
// This bounds exit latency; it is not a delivery guarantee.
const FINAL_DRAIN_WAIT: Duration = Duration::from_millis(200);

#[derive(Default)]
struct State {
    pending: Option<String>,
    dropped: usize,
    last_phase: Option<String>,
    finished: Option<Instant>,
}

type SharedState = Arc<(Mutex<State>, Condvar)>;

pub(super) struct CliProgress {
    state: SharedState,
    watcher: Option<JoinHandle<()>>,
    done: mpsc::Receiver<()>,
}

/// The sink only records phases; its watcher never holds Rust's stderr lock.
pub(super) fn start() -> (CancellationToken, Option<CliProgress>) {
    match clone_stderr() {
        Ok(output) => {
            let (token, progress) = start_with_output(output, Instant::now());
            (token, Some(progress))
        }
        // Progress is display-only. If the output cannot be cloned, keep the
        // host token but do not start a watcher.
        Err(_) => (CancellationToken::new(), None),
    }
}

fn clone_stderr() -> std::io::Result<std::fs::File> {
    // A blocked File write never holds Rust's process-wide stderr lock.
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        std::io::stderr()
            .as_fd()
            .try_clone_to_owned()
            .map(Into::into)
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle;
        std::io::stderr()
            .as_handle()
            .try_clone_to_owned()
            .map(Into::into)
    }
}

fn start_with_output(
    output: impl Write + Send + 'static,
    started: Instant,
) -> (CancellationToken, CliProgress) {
    let state = Arc::new((Mutex::new(State::default()), Condvar::new()));
    let sink_state = Arc::clone(&state);
    let cancellation = CancellationToken::new().with_phase_sink(move |phase| {
        let mut state = sink_state.0.lock().expect("CLI progress lock poisoned");
        if state.last_phase.as_deref() != Some(phase) {
            if state.pending.replace(phase.to_owned()).is_some() {
                state.dropped += 1;
            }
            state.last_phase = Some(phase.to_owned());
        }
    });
    let watcher_state = Arc::clone(&state);
    let (done_tx, done) = mpsc::channel();
    let watcher = std::thread::Builder::new()
        .name("cli-progress".to_owned())
        .spawn(move || {
            // A closed or broken progress stream disables display only.
            // Do not report the error back through that same stream.
            watch(Arc::clone(&watcher_state), started, output).unwrap_or(());
            if done_tx.send(()).is_err() {
                // The host timed out and detached this display thread.
                assert!(
                    watcher_state
                        .0
                        .lock()
                        .expect("CLI progress lock poisoned")
                        .finished
                        .is_some()
                );
            }
        })
        .expect("start CLI progress watcher");
    (
        cancellation,
        CliProgress {
            state,
            watcher: Some(watcher),
            done,
        },
    )
}

fn watch(shared: SharedState, started: Instant, mut output: impl Write) -> std::io::Result<()> {
    let mut previous = None;
    let mut last_notice = started;
    let mut dropped = 0;
    loop {
        let state = shared.0.lock().expect("CLI progress lock poisoned");
        let (mut state, _) = shared
            .1
            .wait_timeout_while(state, POLL_INTERVAL, |state| state.finished.is_none())
            .expect("CLI progress wait poisoned");
        let finished = state.finished.is_some();
        let elapsed = state
            .finished
            .unwrap_or_else(Instant::now)
            .duration_since(started);
        if elapsed < FIRST_NOTICE {
            if finished {
                return Ok(());
            }
            continue;
        }
        let waiting_for_lock = state.last_phase.as_deref().is_some_and(is_build_lock_wait);
        let phase = state.pending.take();
        dropped += std::mem::take(&mut state.dropped);
        drop(state);
        // cache_gc::wait_for_lock already writes its own delayed stderr
        // notices (#13147), even when that build's token carries this sink.
        if let Some(phase) = phase
            && !is_build_lock_wait(&phase)
            && (previous.as_ref() != Some(&phase) || dropped > 0)
        {
            report_dropped(&mut output, &mut dropped, started)?;
            output.write_all(
                format!(
                    "bifrost: [{:.1}s] {}\n",
                    started.elapsed().as_secs_f64(),
                    escape_terminal_text(&phase)
                )
                .as_bytes(),
            )?;
            previous = Some(phase);
            last_notice = Instant::now();
        }
        if !waiting_for_lock
            && last_notice.elapsed() >= STILL_NOTICE
            && let Some(phase) = &previous
        {
            report_dropped(&mut output, &mut dropped, started)?;
            output.write_all(
                format!(
                    "bifrost: [{:.1}s] still {}\n",
                    started.elapsed().as_secs_f64(),
                    escape_terminal_text(phase)
                )
                .as_bytes(),
            )?;
            last_notice = Instant::now();
        }
        if finished {
            return Ok(());
        }
    }
}

fn report_dropped(
    output: &mut impl Write,
    dropped: &mut usize,
    started: Instant,
) -> std::io::Result<()> {
    if *dropped > 0 {
        output.write_all(
            format!(
                "bifrost: [{:.1}s] ({} earlier phases not shown)\n",
                started.elapsed().as_secs_f64(),
                std::mem::take(dropped)
            )
            .as_bytes(),
        )?;
    }
    Ok(())
}

fn is_build_lock_wait(phase: &str) -> bool {
    phase.starts_with("waiting for the analyzer cache build lock")
}

impl Drop for CliProgress {
    fn drop(&mut self) {
        self.state
            .0
            .lock()
            .expect("CLI progress lock poisoned")
            .finished = Some(Instant::now());
        self.state.1.notify_one();
        let watcher = self
            .watcher
            .take()
            .expect("CLI progress watcher is stopped once");
        match self.done.recv_timeout(FINAL_DRAIN_WAIT) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                // A display-thread failure must not change the result.
                watcher.join().unwrap_or(());
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // A caller may wait for stdout without reading stderr. Only
                // this display thread may remain blocked; exit ends it and
                // discards any unprinted phases.
                drop(watcher);
            }
        }
    }
}

// Windows keeps its default Ctrl-C/process termination behavior. Unix handlers
// belong only to the active query; reedline owns Ctrl-C between queries.
/// The one word through which the query guard and the signal handler hand a
/// signal to each other (#16036).
///
/// A process-directed signal runs the handler on any thread that does not
/// block it, so the handler can still be running, or about to run, when the
/// guard is torn down. Both sides therefore update this word with a single
/// read-modify-write, and the word decides who owns a signal:
///
/// - bits 0..8: the first signal number recorded for the query, 0 if none;
/// - bits 8..16: the latest later signal number, 0 if none. A second signal
///   always escalates;
/// - [`TORN_DOWN`]: set by teardown, after the dispositions are restored.
///
/// A handler whose update lands before teardown's leaves its signal in the
/// word, and teardown reads it from the value its own update returned. A
/// handler whose update lands after teardown's sees [`TORN_DOWN`] and gives
/// the signal back to the restored disposition. There is no third case, so
/// no signal is lost and none is handled twice, however late a handler runs.
#[cfg(unix)]
static QUERY_SIGNAL: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(TORN_DOWN);

/// Set while no query guard is live, which is also the initial state.
#[cfg(unix)]
const TORN_DOWN: u32 = 1 << 31;

/// Whether a SIGINT that arrives after the query finished terminates the
/// process. The one-shot CLI does; the REPL keeps its prompt. Read by the
/// handler, so it is a static; set before the handlers are installed.
#[cfg(unix)]
static LATE_SIGINT_TERMINATES: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);

#[cfg(unix)]
fn first_signal(state: u32) -> libc::c_int {
    (state & 0xff) as libc::c_int
}

#[cfg(unix)]
fn later_signal(state: u32) -> libc::c_int {
    ((state >> 8) & 0xff) as libc::c_int
}

/// Async-signal-safe: atomics, `raise` and nothing else.
#[cfg(unix)]
extern "C" fn query_signal(signal: libc::c_int) {
    use std::sync::atomic::Ordering;
    #[cfg(test)]
    tests::pause_handler_before_update();
    let mut current = QUERY_SIGNAL.load(Ordering::SeqCst);
    loop {
        if current & TORN_DOWN != 0 {
            // Teardown has finished and restored the dispositions, so it no
            // longer reads this word, and this signal is ours to hand on.
            // If the word records a first signal, this guard's query already
            // saw one, so this is a later signal and, as in Drop, a later
            // signal always escalates: terminate by signal even in the REPL,
            // whose restored disposition may not be the default. Otherwise
            // the query is simply over and the signal gets the late-signal
            // treatment: the REPL keeps its prompt on SIGINT, and any other
            // signal is raised again under the restored disposition. The
            // signal is blocked while this handler runs (SA_NODEFER is not
            // set), so the raise stays pending and is delivered on return.
            if first_signal(current) != 0 {
                default_and_raise(signal);
            } else if signal != libc::SIGINT || LATE_SIGINT_TERMINATES.load(Ordering::SeqCst) {
                unsafe { libc::raise(signal) };
            }
            return;
        }
        let next = if first_signal(current) == 0 {
            current | signal as u32
        } else {
            (current & !(0xff << 8)) | ((signal as u32) << 8)
        };
        match QUERY_SIGNAL.compare_exchange(current, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return,
            Err(actual) => current = actual,
        }
    }
}

/// Restore the default disposition of `signal` and raise it. Async-signal-safe:
/// two system calls and no allocation. Returns whether both succeeded.
#[cfg(unix)]
fn default_and_raise(signal: libc::c_int) -> bool {
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = libc::SIG_DFL;
    unsafe { libc::sigemptyset(&mut action.sa_mask) };
    unsafe {
        libc::sigaction(signal, &action, std::ptr::null_mut()) == 0 && libc::raise(signal) == 0
    }
}

#[cfg(unix)]
fn terminate_by_signal(signal: libc::c_int) {
    assert!(default_and_raise(signal));
}

pub(super) struct QuerySignals {
    #[cfg(unix)]
    token: CancellationToken,
    #[cfg(unix)]
    late_sigint_terminates: bool,
    #[cfg(unix)]
    previous: [libc::sigaction; 2],
    /// Signals that were ignored when the guard was created. The guard never
    /// installs a handler for these, so it never reads, resets or restores
    /// them (#16036).
    #[cfg(unix)]
    ignored: [bool; 2],
    #[cfg(unix)]
    stop: std::sync::mpsc::Sender<()>,
    #[cfg(unix)]
    watcher: Option<JoinHandle<()>>,
}

impl QuerySignals {
    /// The REPL keeps its prompt when SIGINT arrives after the query finished.
    pub(super) fn for_repl(token: CancellationToken) -> Result<Self, String> {
        Self::install(token, false)
    }

    pub(super) fn new(token: CancellationToken) -> Result<Self, String> {
        Self::install(token, true)
    }

    fn install(token: CancellationToken, late_sigint_terminates: bool) -> Result<Self, String> {
        #[cfg(unix)]
        {
            use std::sync::atomic::Ordering;
            // One query guard is live at a time: the previous one tore down.
            LATE_SIGINT_TERMINATES.store(late_sigint_terminates, Ordering::SeqCst);
            assert!(
                QUERY_SIGNAL.swap(0, Ordering::SeqCst) & TORN_DOWN != 0,
                "a query signal guard is already live"
            );
            // A signal that is ignored on entry (a background job started by a
            // non-interactive shell, a nohup-style launcher) is the parent's
            // choice that this signal must not act on the process. Installing
            // a handler would override it, and a late handler's raise() would
            // then be discarded by the restored SIG_IGN while the live path
            // terminates through SIG_DFL, so the two paths would disagree.
            // The guard leaves such a signal alone, so neither the handler
            // nor Drop ever sees it (POSIX convention for background jobs).
            // The signals' state is read and then replaced below, one thread
            // at a time: install runs only while no other guard is live.
            let mut ignored = [false; 2];
            for (index, signal) in [libc::SIGINT, libc::SIGTERM].into_iter().enumerate() {
                let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
                assert_eq!(
                    unsafe { libc::sigaction(signal, std::ptr::null(), &mut current) },
                    0
                );
                ignored[index] = current.sa_sigaction == libc::SIG_IGN;
            }
            // SA_RESETHAND makes the next occurrence terminate by signal even
            // before the polling thread runs. The poller resets both signals,
            // so switching from SIGINT to SIGTERM also terminates immediately.
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = query_signal as *const () as usize;
            action.sa_flags = libc::SA_RESETHAND;
            unsafe { libc::sigemptyset(&mut action.sa_mask) };
            let mut previous: [libc::sigaction; 2] = unsafe { std::mem::zeroed() };
            for (index, signal) in [libc::SIGINT, libc::SIGTERM].into_iter().enumerate() {
                if ignored[index] {
                    continue;
                }
                if unsafe { libc::sigaction(signal, &action, &mut previous[index]) } != 0 {
                    let error = std::io::Error::last_os_error();
                    if index == 1 && !ignored[0] {
                        assert_eq!(
                            unsafe {
                                libc::sigaction(libc::SIGINT, &previous[0], std::ptr::null_mut())
                            },
                            0
                        );
                    }
                    QUERY_SIGNAL.store(TORN_DOWN, Ordering::SeqCst);
                    return Err(format!("install query signal handler: {error}"));
                }
            }
            let (stop, receiver) = mpsc::channel();
            let mut guard = Self {
                token: token.clone(),
                late_sigint_terminates,
                previous,
                ignored,
                stop,
                watcher: None,
            };
            guard.watcher = Some(
                std::thread::Builder::new()
                    .name("query-signals".into())
                    .spawn(move || {
                        loop {
                            if first_signal(QUERY_SIGNAL.load(Ordering::SeqCst)) != 0 {
                                token.cancel();
                                let mut default: libc::sigaction = unsafe { std::mem::zeroed() };
                                default.sa_sigaction = libc::SIG_DFL;
                                unsafe { libc::sigemptyset(&mut default.sa_mask) };
                                for (signal, ignored) in
                                    [libc::SIGINT, libc::SIGTERM].into_iter().zip(ignored)
                                {
                                    if ignored {
                                        continue;
                                    }
                                    assert_eq!(
                                        unsafe {
                                            libc::sigaction(signal, &default, std::ptr::null_mut())
                                        },
                                        0
                                    );
                                }
                                let later = later_signal(QUERY_SIGNAL.load(Ordering::SeqCst));
                                if later != 0 {
                                    assert_eq!(unsafe { libc::raise(later) }, 0);
                                }
                                return;
                            }
                            match receiver.recv_timeout(Duration::from_millis(10)) {
                                Err(mpsc::RecvTimeoutError::Timeout) => {}
                                _ => return,
                            }
                        }
                    })
                    .map_err(|error| format!("start query signal watcher: {error}"))?,
            );
            Ok(guard)
        }
        #[cfg(not(unix))]
        {
            let _ = (token, late_sigint_terminates);
            Ok(Self {})
        }
    }
}

impl Drop for QuerySignals {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            // A watcher which already observed cancellation has exited.
            self.stop.send(()).unwrap_or(());
            let joined = self.watcher.take().map(JoinHandle::join);
            for ((signal, previous), ignored) in [libc::SIGINT, libc::SIGTERM]
                .into_iter()
                .zip(&self.previous)
                .zip(self.ignored)
            {
                if ignored {
                    continue;
                }
                assert_eq!(
                    unsafe { libc::sigaction(signal, previous, std::ptr::null_mut()) },
                    0
                );
            }
            // Teardown takes ownership of the word, after the dispositions
            // are restored. The value this update returns is every signal a
            // handler recorded before it; a handler that updates later sees
            // TORN_DOWN and gives its signal to the restored disposition
            // itself, so nothing here waits for a handler.
            let state = QUERY_SIGNAL.fetch_or(TORN_DOWN, std::sync::atomic::Ordering::SeqCst);
            #[cfg(test)]
            tests::teardown_has_updated_state();
            let (first, later) = (first_signal(state), later_signal(state));
            // A later signal always escalates: it raced the watcher's switch
            // to default dispositions, whether or not the work acknowledged
            // the first one.
            if later != 0 {
                terminate_by_signal(later);
            }
            if first != 0
                && !self.token.cancellation_acknowledged()
                && (first != libc::SIGINT || self.late_sigint_terminates)
            {
                terminate_by_signal(first);
            }
            if let Some(joined) = joined {
                joined.expect("query signal watcher panicked");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    // Test seam for #16036. A handler armed here pauses before it updates the
    // shared word, on a thread other than the one tearing the query down,
    // until teardown has updated the word.
    #[cfg(unix)]
    static PAUSE_HANDLER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    #[cfg(unix)]
    static HANDLER_PAUSED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    #[cfg(unix)]
    static TEARDOWN_UPDATED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    #[cfg(unix)]
    pub(super) fn pause_handler_before_update() {
        use std::sync::atomic::Ordering;
        if PAUSE_HANDLER.swap(false, Ordering::SeqCst) {
            HANDLER_PAUSED.store(true, Ordering::SeqCst);
            while !TEARDOWN_UPDATED.load(Ordering::SeqCst) {
                std::hint::spin_loop();
            }
        }
    }

    #[cfg(unix)]
    pub(super) fn teardown_has_updated_state() {
        TEARDOWN_UPDATED.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(unix)]
    fn wait_for(what: &str, condition: impl Fn() -> bool) {
        let started = Instant::now();
        while !condition() {
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "timed out waiting for {what}"
            );
            std::thread::yield_now();
        }
    }

    /// Child half of the two tests below. A real SIGTERM enters the handler on
    /// a thread other than this one, which blocks it. `before_teardown`: the
    /// handler updates the word, then this thread tears the query down.
    /// `after_teardown`: the handler is paused before its update until teardown
    /// has updated the word.
    #[cfg(unix)]
    #[test]
    fn late_signal_child() {
        use std::sync::atomic::Ordering;
        let Ok(ordering) = std::env::var("BIFROST_TEST_LATE_SIGNAL_CHILD") else {
            return;
        };
        let token = CancellationToken::new();
        // Block SIGTERM here before installing the guard: this thread and the
        // watcher thread it spawns (which inherits the mask) then never take
        // it, so the kernel delivers it to the process's first thread.
        let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut mask);
            libc::sigaddset(&mut mask, libc::SIGTERM);
            assert_eq!(
                libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()),
                0
            );
        }
        let signals = QuerySignals::new(token.clone()).unwrap();
        PAUSE_HANDLER.store(ordering == "after_teardown", Ordering::SeqCst);
        assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGTERM) }, 0);
        if ordering == "after_teardown" {
            wait_for("the handler to pause", || {
                HANDLER_PAUSED.load(Ordering::SeqCst)
            });
            assert_eq!(first_signal(QUERY_SIGNAL.load(Ordering::SeqCst)), 0);
        } else {
            wait_for("the handler to record its signal", || {
                first_signal(QUERY_SIGNAL.load(Ordering::SeqCst)) != 0
            });
        }
        assert!(!token.cancellation_acknowledged());
        unsafe {
            assert_eq!(
                libc::pthread_sigmask(libc::SIG_UNBLOCK, &mask, std::ptr::null_mut()),
                0
            );
        }
        drop(signals);
        if ordering == "after_teardown" {
            // Teardown found no signal. The paused handler now sees the word
            // torn down and raises its signal again under the restored
            // disposition, which terminates this process on its return.
            wait_for("the re-raised SIGTERM", || false);
        }
        unreachable!("the SIGTERM was lost");
    }

    /// Child half of `later_signal_after_teardown_still_escalates`. A REPL
    /// guard sees SIGTERM, which the work observes. A SIGINT then enters the
    /// handler on another thread but pauses before its update until teardown
    /// has set TORN_DOWN. The word still records the SIGTERM, so the SIGINT
    /// is a later signal and must terminate the process by SIGINT even though
    /// a late SIGINT alone keeps the REPL prompt.
    #[cfg(unix)]
    #[test]
    fn later_signal_child() {
        use std::sync::atomic::Ordering;
        if std::env::var_os("BIFROST_TEST_LATER_SIGNAL_CHILD").is_none() {
            return;
        }
        let token = CancellationToken::new();
        // Both signals are blocked on this thread and the watcher it spawns,
        // so the kernel delivers them to the process's first thread, where
        // the SIGTERM handler nests inside the paused SIGINT handler.
        let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut mask);
            libc::sigaddset(&mut mask, libc::SIGINT);
            libc::sigaddset(&mut mask, libc::SIGTERM);
            assert_eq!(
                libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()),
                0
            );
        }
        let signals = QuerySignals::for_repl(token.clone()).unwrap();
        PAUSE_HANDLER.store(true, Ordering::SeqCst);
        assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGINT) }, 0);
        wait_for("the SIGINT handler to pause", || {
            HANDLER_PAUSED.load(Ordering::SeqCst)
        });
        assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGTERM) }, 0);
        // The watcher cancels the token for the SIGTERM; the work observes it.
        wait_for("the work to observe the SIGTERM", || token.is_cancelled());
        assert_eq!(
            first_signal(QUERY_SIGNAL.load(Ordering::SeqCst)),
            libc::SIGTERM
        );
        drop(signals);
        // Teardown found only an observed first signal. The resumed SIGINT
        // handler sees the word torn down with a first signal recorded and
        // terminates this process by SIGINT on its return.
        std::thread::sleep(Duration::from_secs(5));
        std::process::exit(0);
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#16036: a later signal resumed after teardown was dropped by the REPL late-SIGINT policy"
    )]
    fn later_signal_after_teardown_still_escalates() {
        use std::os::unix::process::ExitStatusExt;
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "cli_progress::tests::later_signal_child",
                "--nocapture",
            ])
            .env("BIFROST_TEST_LATER_SIGNAL_CHILD", "1")
            .output()
            .unwrap();
        assert_eq!(output.status.signal(), Some(libc::SIGINT), "{output:?}");
    }

    /// Child half of `ignored_signal_is_left_alone`. The process starts with
    /// SIGINT ignored, as a background job of a non-interactive shell does.
    #[cfg(unix)]
    #[test]
    fn ignored_signal_child() {
        use std::sync::atomic::Ordering;
        if std::env::var_os("BIFROST_TEST_IGNORED_SIGNAL_CHILD").is_none() {
            return;
        }
        fn disposition(signal: libc::c_int) -> usize {
            let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
            assert_eq!(
                unsafe { libc::sigaction(signal, std::ptr::null(), &mut current) },
                0
            );
            current.sa_sigaction
        }
        assert_ne!(
            unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) },
            libc::SIG_ERR
        );
        let token = CancellationToken::new();
        let signals = QuerySignals::new(token.clone()).unwrap();
        // SIGINT stays ignored while the guard is live, and SIGTERM is still
        // handled by it.
        assert_eq!(disposition(libc::SIGINT), libc::SIG_IGN);
        assert_eq!(
            disposition(libc::SIGTERM),
            query_signal as *const () as usize
        );
        // The kernel discards an ignored signal when it is sent, so the
        // handler cannot have run and nothing was recorded or cancelled.
        assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGINT) }, 0);
        assert_eq!(QUERY_SIGNAL.load(Ordering::SeqCst), 0);
        assert!(!token.is_cancelled());
        drop(signals);
        // Teardown leaves the parent's choice in place, and a late SIGINT is
        // still discarded.
        assert_eq!(disposition(libc::SIGINT), libc::SIG_IGN);
        assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGINT) }, 0);
        assert!(!token.cancellation_observed());
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#16036: a guard installed a handler over a signal the parent ignored, so a late raise was discarded while the live path terminated"
    )]
    fn ignored_signal_is_left_alone() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "cli_progress::tests::ignored_signal_child",
                "--nocapture",
            ])
            .env("BIFROST_TEST_IGNORED_SIGNAL_CHILD", "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }

    #[cfg(unix)]
    fn late_signal_child_status(ordering: &str) -> std::process::ExitStatus {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "cli_progress::tests::late_signal_child",
                "--nocapture",
            ])
            .env("BIFROST_TEST_LATE_SIGNAL_CHILD", ordering)
            .output()
            .unwrap();
        assert!(
            output
                .stderr
                .windows(9)
                .all(|window| window != b"timed out"),
            "{output:?}"
        );
        output.status
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#16036: a signal handler that ran after teardown read the marker lost its signal")]
    fn handler_updating_after_teardown_hands_its_signal_back() {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            late_signal_child_status("after_teardown").signal(),
            Some(libc::SIGTERM)
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#16036: a signal handler that ran before teardown must stay owned by teardown")]
    fn handler_updating_before_teardown_is_terminated_by_teardown() {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            late_signal_child_status("before_teardown").signal(),
            Some(libc::SIGTERM)
        );
    }

    struct BlockedOutput {
        entered: mpsc::SyncSender<()>,
        never: mpsc::Receiver<()>,
        _keep_channel_open: mpsc::Sender<()>,
    }

    impl Write for BlockedOutput {
        fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
            self.entered
                .send(())
                .expect("test waits for the blocked write");
            self.never
                .recv()
                .expect("the test never signals this channel");
            unreachable!("the progress output remains blocked until process exit")
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn completed_calls_before_first_notice_keep_stderr_quiet() {
        let started = Instant::now();
        let state = State {
            pending: Some("quick operation".to_owned()),
            finished: Some(started + FIRST_NOTICE - Duration::from_nanos(1)),
            ..State::default()
        };
        let shared = Arc::new((Mutex::new(state), Condvar::new()));
        let mut output = Vec::new();
        watch(shared, started, &mut output).expect("quiet progress output");
        assert!(output.is_empty());
    }

    #[test]
    #[hardwon("#13216: an unread stderr pipe could hang the CLI before it printed its result")]
    fn blocked_output_retains_only_the_latest_phase_and_does_not_delay_the_result() {
        let (entered_tx, entered) = mpsc::sync_channel(1);
        let (keep_open, never) = mpsc::channel();
        let (token, progress) = start_with_output(
            BlockedOutput {
                entered: entered_tx,
                never,
                _keep_channel_open: keep_open,
            },
            Instant::now() - Duration::from_secs(3),
        );
        let phase = token.enter_phase("initial phase");
        entered
            .recv_timeout(Duration::from_secs(5))
            .expect("watcher reached the blocked output");
        // The watcher cannot drain while blocked. Every later update replaces
        // the one pending phase, independent of test-thread scheduling.
        let updates = 128;
        for index in 0..updates {
            phase.update(format!("pending phase {index}"));
        }
        {
            let state = progress.state.0.lock().expect("CLI progress lock");
            assert_eq!(
                state.pending,
                Some(format!("pending phase {}", updates - 1))
            );
            assert_eq!(state.dropped, updates - 1);
        }
        let (finished_tx, finished) = mpsc::channel();
        let finisher = std::thread::spawn(move || {
            drop(progress);
            finished_tx.send(()).expect("test waits for bounded finish");
        });
        finished
            .recv_timeout(FINAL_DRAIN_WAIT + Duration::from_secs(1))
            .expect("an unread progress output must not delay the result");
        finisher.join().expect("progress finisher panicked");
    }
    struct BrokenOutput(mpsc::SyncSender<()>);

    impl Write for BrokenOutput {
        fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
            self.0.send(()).expect("test waits for the failed write");
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    #[hardwon("#13216: a closed progress pipe aborted the command before its result")]
    fn broken_output_stops_display_without_failing_the_result() {
        let (entered_tx, entered) = mpsc::sync_channel(1);
        let (token, progress) = start_with_output(
            BrokenOutput(entered_tx),
            Instant::now() - Duration::from_secs(3),
        );
        let phase = token.enter_phase("running the policy");
        entered
            .recv_timeout(Duration::from_secs(5))
            .expect("watcher attempted progress output");
        progress
            .done
            .recv_timeout(Duration::from_secs(1))
            .expect("a broken output stops the watcher normally");
        // Analysis may continue after display fails; retain only its newest phase.
        let updates = 128;
        for index in 0..updates {
            phase.update(format!("later phase {index}"));
        }
        {
            let state = progress.state.0.lock().expect("CLI progress lock");
            assert_eq!(state.pending, Some(format!("later phase {}", updates - 1)));
            assert_eq!(state.dropped, updates - 1);
        }
        drop(progress);
    }
    #[test]
    #[hardwon("#13216: a restored phase hid overwritten CLI progress")]
    fn restored_phase_reports_overwritten_work_before_repeating_its_text() {
        struct RecordingOutput {
            writes: mpsc::Sender<String>,
            resume: Option<mpsc::Receiver<()>>,
        }
        impl Write for RecordingOutput {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.writes
                    .send(String::from_utf8(bytes.to_vec()).expect("UTF-8 progress"))
                    .expect("test reads progress");
                if let Some(resume) = self.resume.take() {
                    resume.recv().expect("test releases the first write");
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let (writes_tx, writes) = mpsc::channel();
        let (resume, resume_rx) = mpsc::channel();
        let (token, progress) = start_with_output(
            RecordingOutput {
                writes: writes_tx,
                resume: Some(resume_rx),
            },
            Instant::now() - Duration::from_secs(3),
        );
        let phase = token.enter_phase("A");
        assert!(
            writes
                .recv_timeout(Duration::from_secs(5))
                .expect("first phase")
                .ends_with("] A\n")
        );
        phase.update("B");
        phase.update("A");
        {
            let state = progress.state.0.lock().expect("CLI progress lock");
            assert_eq!(state.pending.as_deref(), Some("A"));
            assert_eq!(state.dropped, 1);
        }
        resume.send(()).expect("release the printed phase");
        drop(progress);
        assert!(
            writes
                .recv_timeout(Duration::from_secs(1))
                .expect("omission notice")
                .ends_with("] (1 earlier phases not shown)\n")
        );
        assert!(
            writes
                .recv_timeout(Duration::from_secs(1))
                .expect("restored phase")
                .ends_with("] A\n")
        );
        assert!(
            writes.try_recv().is_err(),
            "only the newest phase is printed"
        );
    }
}
