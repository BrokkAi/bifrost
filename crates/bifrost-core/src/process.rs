use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const READER_GRACE: Duration = Duration::from_secs(1);
#[cfg(unix)]
const SPAWN_RETRIES: usize = 5;
#[cfg(unix)]
const SPAWN_RETRY_DELAY: Duration = Duration::from_millis(10);

pub struct BoundedProcessRequest {
    pub program: OsString,
    pub args: Vec<OsString>,
    pub env: Vec<(OsString, OsString)>,
    pub clear_env: bool,
    pub cwd: PathBuf,
    pub stdin: Option<Vec<u8>>,
    pub timeout: Duration,
    pub stdout_limit: usize,
    pub stderr_limit: usize,
    pub description: String,
}

#[derive(Debug)]
pub struct BoundedProcessOutput<Stdout = Vec<u8>> {
    pub status: ExitStatus,
    pub stdout: Stdout,
    pub stderr: Vec<u8>,
    pub stdin_broken_pipe: bool,
}

pub fn run_bounded_process(
    request: &BoundedProcessRequest,
    is_cancelled: impl Fn() -> bool,
) -> Result<BoundedProcessOutput, String> {
    let stdout_limit = request.stdout_limit;
    run_bounded_process_with_stdout(request, is_cancelled, move |stdout| {
        read_pipe_limited(stdout, stdout_limit)
    })
}

/// [`run_bounded_process`] with a caller-supplied stdout consumer, for output
/// too large to buffer that the caller folds as it streams.
///
/// `read_stdout` runs on its own thread while the process runs and owns the
/// bound on what it retains; `request.stdout_limit` is not applied. The
/// timeout, cancellation, process-tree termination and stderr limit are the
/// same as [`run_bounded_process`]. A consumer that returns early closes the
/// pipe, so a child still writing fails rather than blocking.
pub fn run_bounded_process_with_stdout<Stdout: Send + 'static>(
    request: &BoundedProcessRequest,
    is_cancelled: impl Fn() -> bool,
    read_stdout: impl FnOnce(ChildStdout) -> Result<Stdout, String> + Send + 'static,
) -> Result<BoundedProcessOutput<Stdout>, String> {
    if is_cancelled() {
        return Err(format!("{} was cancelled", request.description));
    }
    let mut child = spawn_process(request)?;
    let stdin_writer = match request.stdin.as_ref() {
        Some(input) => {
            let stdin = child
                .take_stdin()
                .ok_or_else(|| format!("failed to open stdin for {}", request.description))?;
            Some(spawn_stdin_writer(stdin, input.clone()))
        }
        None => None,
    };
    let stdout = child
        .take_stdout()
        .ok_or_else(|| format!("failed to open stdout for {}", request.description))?;
    let stderr = child
        .take_stderr()
        .ok_or_else(|| format!("failed to open stderr for {}", request.description))?;
    let stdout_reader = thread::spawn(move || read_stdout(stdout));
    let stderr_limit = request.stderr_limit;
    let stderr_reader = thread::spawn(move || read_pipe_limited(stderr, stderr_limit));
    let status = wait_for_process(&mut child, request, &is_cancelled);

    // Always join all pipe workers. Callers may hold concurrency or lifecycle
    // guards around this function, and no inherited process handle may outlive
    // those guards.
    let stdout = collect_pipe("stdout", stdout_reader, request, &mut child);
    let stderr = collect_pipe("stderr", stderr_reader, request, &mut child);
    let stdin_result = stdin_writer.map(|worker| collect_stdin_writer(worker, &mut child));
    let status = status?;
    let stdout = stdout?;
    let stderr = stderr?;
    let stdin_broken_pipe = matches!(&stdin_result, Some(Err(error)) if error.is_broken_pipe());
    if let Some(Err(error)) = stdin_result
        && (status.success() || !error.is_broken_pipe())
    {
        return Err(error.message(request));
    }
    Ok(BoundedProcessOutput {
        status,
        stdout,
        stderr,
        stdin_broken_pipe,
    })
}

/// A spawned child together with the process tree it owns.
///
/// Windows gives every process its own handle table, and `CreateProcessW`
/// duplicates every inheritable handle into the new process unless the caller
/// passes an explicit handle list. Rust's std marks the child ends of the
/// pipes it creates as inheritable and passes no handle list, so a process
/// this value spawned hands whatever inheritable handle it holds to every
/// process *it* spawns in turn. Killing the direct child therefore does not
/// close a pipe whose write end a descendant inherited, and a reader waiting
/// for end-of-file waits forever (#5377).
///
/// This value closes that gap by making the direct child the root of a tree it
/// owns: on Windows the child is created suspended, assigned to a job object
/// with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, and resumed, so every descendant
/// stays in the job; on Unix the child leads its own process group, so
/// every descendant shares its process group. [`Self::terminate_tree_and_wait`]
/// then kills the whole tree, and callers may join pipe readers afterwards:
/// no writer survives the termination.
///
/// Descendants stay in the tree unless they break away themselves
/// (`CREATE_BREAKAWAY_FROM_JOB` on Windows, `setsid` or `setpgid` on Unix).
/// On Unix the child keeps the parent's session and controlling terminal; it
/// does not call `setsid`. A tool opening `/dev/tty` can therefore block on a
/// prompt until the bounded timeout kills it, where `setsid` made it fail at
/// once. Descendants that need to break away must do so themselves.
pub struct OwnedProcess {
    child: Child,
    #[cfg(windows)]
    job: WindowsJob,
}

impl OwnedProcess {
    /// Spawn `command` as the root of a process tree this value owns.
    ///
    /// `command` must not set `creation_flags` on Windows; the suspended
    /// start and job assignment are what keeps descendants in the tree.
    pub fn spawn(command: &mut Command) -> std::io::Result<Self> {
        #[cfg(windows)]
        {
            Self::spawn_windows(command)
        }
        #[cfg(not(windows))]
        {
            configure_process(command);
            command.spawn().map(Self::new)
        }
    }

    #[cfg(not(windows))]
    fn new(child: Child) -> Self {
        Self { child }
    }

    /// The child's stdin, or `None` unless the command asked for a pipe.
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child.stdin.take()
    }

    /// The child's stdout, or `None` unless the command asked for a pipe.
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.stdout.take()
    }

    /// The child's stderr, or `None` unless the command asked for a pipe.
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.stderr.take()
    }

    /// The direct child's exit status once it has exited.
    ///
    /// On Windows this reports `None` while any process of the owned tree is
    /// still running, so a caller that polls it cannot observe "finished"
    /// before the tree has drained.
    pub fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        let status = self.child.try_wait()?;
        #[cfg(windows)]
        if status.is_some() && !self.job.try_wait()? {
            return Ok(None);
        }
        Ok(status)
    }

    /// Reap the direct child, and on Windows wait for the whole owned tree.
    pub fn wait(&mut self) -> std::io::Result<ExitStatus> {
        let status = self.child.wait()?;
        #[cfg(windows)]
        self.job.wait()?;
        Ok(status)
    }

    /// Kill every process of the owned tree, not only the direct child.
    #[cfg(windows)]
    pub fn terminate(&mut self) -> std::io::Result<()> {
        self.job.terminate()
    }

    /// Kill every process of the owned tree, not only the direct child.
    #[cfg(unix)]
    pub fn terminate(&mut self) -> std::io::Result<()> {
        // A process group can outlive its leader. Only std's guarded kill may
        // target the direct pid, since wait() may already have reaped it.
        unsafe { libc::kill(-(self.child.id() as libc::pid_t), libc::SIGKILL) };
        match self.child.kill() {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// Kill every process of the owned tree, not only the direct child.
    #[cfg(all(not(unix), not(windows)))]
    pub fn terminate(&mut self) -> std::io::Result<()> {
        self.child.kill()
    }

    /// Whether a process of the owned tree may still be running.
    ///
    /// Once no such process remains, nothing the tree spawned holds the end of
    /// a pipe that the caller's workers read or write, so those workers are
    /// bound to finish. Only a probe that proves the tree empty answers
    /// `false`; on Unix the unreaped direct child still counts as running.
    #[cfg(unix)]
    fn tree_may_be_running(&self) -> bool {
        // The child leads its own process group, so signal 0 to the group
        // probes whether any member remains.
        let probe = unsafe { libc::kill(-(self.child.id() as libc::pid_t), 0) };
        probe == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
    }

    /// Whether a process of the owned tree may still be running.
    #[cfg(windows)]
    fn tree_may_be_running(&self) -> bool {
        !matches!(self.job.try_wait(), Ok(true))
    }

    /// Whether a process of the owned tree may still be running.
    #[cfg(all(not(unix), not(windows)))]
    fn tree_may_be_running(&mut self) -> bool {
        !matches!(self.child.try_wait(), Ok(Some(_)))
    }

    /// Terminate the owned tree and reap it, reporting what could not be done.
    pub fn terminate_tree_and_wait(&mut self) -> Result<(), String> {
        let terminate = self.terminate();
        let wait = self.wait();
        match (terminate, wait) {
            (Ok(()), Ok(_)) => Ok(()),
            (Err(terminate), Ok(_)) => Err(format!("termination failed: {terminate}")),
            (Ok(()), Err(wait)) => Err(format!("group wait failed: {wait}")),
            (Err(terminate), Err(wait)) => Err(format!(
                "termination failed: {terminate}; group wait failed: {wait}"
            )),
        }
    }
}

#[cfg(windows)]
impl Drop for OwnedProcess {
    fn drop(&mut self) {
        let _ = self.job.terminate();
        let _ = self.child.wait();
        let _ = self.job.wait();
    }
}

#[cfg(windows)]
impl OwnedProcess {
    fn spawn_windows(command: &mut Command) -> std::io::Result<Self> {
        use std::os::windows::{io::AsRawHandle, process::CommandExt};
        use windows_sys::Win32::System::Threading::CREATE_SUSPENDED;

        let job = WindowsJob::new()?;
        command.creation_flags(CREATE_SUSPENDED);
        let mut child = command.spawn()?;
        let process = child.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
        if let Err(err) = job.assign(process) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
        if let Err(err) = resume_process(process) {
            let _ = job.terminate();
            let _ = child.wait();
            let _ = job.wait();
            return Err(err);
        }
        Ok(Self { child, job })
    }
}

fn spawn_process(request: &BoundedProcessRequest) -> Result<OwnedProcess, String> {
    #[cfg(unix)]
    {
        for attempt in 0..=SPAWN_RETRIES {
            match spawn_process_once(request) {
                Ok(child) => return Ok(child),
                Err(err) if is_text_file_busy(&err) && attempt < SPAWN_RETRIES => {
                    thread::sleep(SPAWN_RETRY_DELAY);
                }
                Err(err) => return Err(format_spawn_error(request, err)),
            }
        }
        unreachable!("bounded process spawn retry loop must return");
    }

    #[cfg(not(unix))]
    {
        spawn_process_once(request).map_err(|err| format_spawn_error(request, err))
    }
}

fn spawn_process_once(request: &BoundedProcessRequest) -> std::io::Result<OwnedProcess> {
    let mut builder = Command::new(&request.program);
    #[cfg(unix)]
    let inherit_path = request.clear_env
        && request
            .env
            .iter()
            .rev()
            .find(|(key, _)| key == "PATH")
            .map(|(_, value)| value)
            == std::env::var_os("PATH").as_ref();
    #[cfg(not(unix))]
    let inherit_path = false;
    if inherit_path {
        // Leaving PATH untouched permits std to use posix_spawnp for bare names.
        // Remove all other non-allowlisted inherited variables at spawn time.
        // Enumeration and std's environment capture are separate: this relies on
        // no runtime environment mutation (set_var is unsafe with other threads).
        // A concurrently added variable could otherwise reach the child, unlike
        // the env_clear path.
        for (key, _) in std::env::vars_os() {
            if key != "PATH" && !request.env.iter().any(|(allowed, _)| *allowed == key) {
                builder.env_remove(key);
            }
        }
    } else if request.clear_env {
        builder.env_clear();
    }
    builder
        .args(&request.args)
        .envs(
            request
                .env
                .iter()
                .filter(|(key, _)| !inherit_path || key != "PATH")
                .cloned(),
        )
        .current_dir(&request.cwd)
        .stdin(if request.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let result = OwnedProcess::spawn(&mut builder);
    #[cfg(unix)]
    if inherit_path
        && result
            .as_ref()
            .is_err_and(|err| err.raw_os_error() == Some(libc::ENOEXEC))
    {
        // execvp falls back to /bin/sh for executable files without a shebang;
        // posix_spawnp does not. Retry using the original execvp path.
        let mut fallback = Command::new(&request.program);
        fallback
            .env_clear()
            .args(&request.args)
            .envs(request.env.iter().cloned())
            .current_dir(&request.cwd)
            .stdin(if request.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        return OwnedProcess::spawn(&mut fallback);
    }
    result
}

fn format_spawn_error(request: &BoundedProcessRequest, err: std::io::Error) -> String {
    format!(
        "failed to start {} in {}: {err}",
        request.description,
        request.cwd.display()
    )
}

#[cfg(unix)]
fn wait_for_process(
    child: &mut OwnedProcess,
    request: &BoundedProcessRequest,
    is_cancelled: &impl Fn() -> bool,
) -> Result<ExitStatus, String> {
    use std::sync::mpsc::{self, RecvTimeoutError};

    let started = Instant::now();
    let pid = child.child.id();
    // The worker observes exit without reaping. The controller retains the
    // Child and keeps its pid reserved until termination and joining finish.
    let result = thread::scope(|scope| {
        let (sender, receiver) = mpsc::sync_channel(1);
        let worker = scope.spawn(move || {
            let status = observe_process_exit(pid);
            sender
                .send(status)
                .expect("process wait controller is alive");
        });
        let result = loop {
            if is_cancelled() {
                break Err(format!("{} was cancelled", request.description));
            }
            let remaining = request.timeout.saturating_sub(started.elapsed());
            match receiver.recv_timeout(remaining.min(Duration::from_millis(10))) {
                Ok(status) => {
                    break status.map_err(|err| {
                        format!("failed to wait for {} group: {err}", request.description)
                    });
                }
                Err(RecvTimeoutError::Timeout) if started.elapsed() >= request.timeout => {
                    break Err(format!(
                        "{} timed out after {}",
                        request.description,
                        format_duration(request.timeout)
                    ));
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    break Err(format!("{} wait worker disconnected", request.description));
                }
            }
        };
        let result = result.map_err(|error| {
            let cleanup = child
                .terminate()
                .map_err(|err| format!("termination failed: {err}"));
            format!("{error}{}", cleanup_error_suffix(cleanup))
        });
        // Keep the receiver alive until the worker has sent its result, even
        // when cancellation or the deadline wins the race with completion.
        match worker.join() {
            Ok(()) => result,
            Err(_) => Err(format!("{} wait worker panicked", request.description)),
        }
    });
    // No signal to the direct pid can race with this reap: the worker has
    // joined and any cancellation/deadline termination already happened.
    let status = child
        .wait()
        .map_err(|err| format!("failed to wait for {} group: {err}", request.description));
    match result {
        Ok(()) => status,
        Err(error) => Err(format!(
            "{error}{}",
            cleanup_error_suffix(status.map(|_| ()))
        )),
    }
}

#[cfg(not(unix))]
fn wait_for_process(
    child: &mut OwnedProcess,
    request: &BoundedProcessRequest,
    is_cancelled: &impl Fn() -> bool,
) -> Result<ExitStatus, String> {
    let started = Instant::now();
    loop {
        if is_cancelled() {
            let cleanup = child.terminate_tree_and_wait();
            return Err(format!(
                "{} was cancelled{}",
                request.description,
                cleanup_error_suffix(cleanup)
            ));
        }
        match child.try_wait() {
            Ok(Some(_)) => {
                return child.wait().map_err(|err| {
                    format!("failed to wait for {} group: {err}", request.description)
                });
            }
            Ok(None) if started.elapsed() >= request.timeout => {
                let cleanup = child.terminate_tree_and_wait();
                return Err(format!(
                    "{} timed out after {}{}",
                    request.description,
                    format_duration(request.timeout),
                    cleanup_error_suffix(cleanup)
                ));
            }
            Ok(None) => thread::sleep(Duration::from_millis(10)),
            Err(err) => {
                let cleanup = child.terminate_tree_and_wait();
                return Err(format!(
                    "failed to poll {}: {err}{}",
                    request.description,
                    cleanup_error_suffix(cleanup)
                ));
            }
        }
    }
}

fn cleanup_error_suffix(cleanup: Result<(), String>) -> String {
    cleanup
        .err()
        .map(|err| format!(" (cleanup error: {err})"))
        .unwrap_or_default()
}

type PipeReadResult = Result<Vec<u8>, String>;
type StdinWriteResult = std::io::Result<()>;

enum StdinWriteFailure {
    TimedOut { cleanup: Result<(), String> },
    Write(std::io::Error),
    Panicked,
}

impl StdinWriteFailure {
    fn is_broken_pipe(&self) -> bool {
        matches!(self, Self::Write(error) if error.kind() == std::io::ErrorKind::BrokenPipe)
    }

    fn message(self, request: &BoundedProcessRequest) -> String {
        match self {
            Self::TimedOut { cleanup } => format!(
                "{} did not finish reading stdin{}",
                request.description,
                cleanup_error_suffix(cleanup)
            ),
            Self::Write(error) => {
                format!("failed to write stdin for {}: {error}", request.description)
            }
            Self::Panicked => format!("{} stdin writer panicked", request.description),
        }
    }
}

fn spawn_stdin_writer(
    mut stdin: impl Write + Send + 'static,
    input: Vec<u8>,
) -> JoinHandle<StdinWriteResult> {
    thread::spawn(move || stdin.write_all(&input))
}

fn collect_stdin_writer(
    worker: JoinHandle<StdinWriteResult>,
    child: &mut OwnedProcess,
) -> Result<(), StdinWriteFailure> {
    let timed_out = worker_outlived_grace(&worker, child);
    let cleanup = timed_out.then(|| child.terminate_tree_and_wait());
    let joined = worker.join();
    // A writer still blocked at the deadline fails with a broken pipe once
    // the cleanup kills the reader, so the timeout decides the outcome.
    if let Some(cleanup) = cleanup {
        return Err(StdinWriteFailure::TimedOut { cleanup });
    }
    match joined {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(StdinWriteFailure::Write(error)),
        Err(_) => Err(StdinWriteFailure::Panicked),
    }
}

fn collect_pipe<T>(
    name: &str,
    worker: JoinHandle<Result<T, String>>,
    request: &BoundedProcessRequest,
    child: &mut OwnedProcess,
) -> Result<T, String> {
    let timed_out = worker_outlived_grace(&worker, child);
    let cleanup = timed_out.then(|| child.terminate_tree_and_wait());
    match worker.join() {
        Ok(Ok(bytes)) if !timed_out => Ok(bytes),
        Ok(Ok(_)) => Err(format!(
            "{} did not close {name}{}",
            request.description,
            cleanup_error_suffix(cleanup.expect("timeout cleanup must exist"))
        )),
        Ok(Err(err)) => Err(format!(
            "failed to read {} {name}: {err}",
            request.description
        )),
        Err(_) => Err(format!("{} {name} reader panicked", request.description)),
    }
}

/// Whether `worker` is still running after the grace while a process of the
/// owned tree survives to hold the other end of its pipe. A worker that is
/// only late to be scheduled, as under a fully loaded test run, finishes on
/// its own once the tree is gone, so it is joined rather than failing a child
/// that succeeded (#7981).
fn worker_outlived_grace<T>(worker: &JoinHandle<T>, child: &mut OwnedProcess) -> bool {
    !worker_finished_within(worker, READER_GRACE) && child.tree_may_be_running()
}

fn worker_finished_within<T>(worker: &JoinHandle<T>, timeout: Duration) -> bool {
    let started = Instant::now();
    while !worker.is_finished() && started.elapsed() < timeout {
        thread::sleep(Duration::from_millis(10));
    }
    worker.is_finished()
}

pub fn read_limited(mut reader: impl Read, limit: usize) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let mut exceeded = false;
    let mut buf = [0; 8192];
    loop {
        let read = reader.read(&mut buf).map_err(|err| err.to_string())?;
        if read == 0 {
            return if exceeded {
                Err(format!("output exceeded {limit} bytes"))
            } else {
                Ok(bytes)
            };
        }
        if exceeded || bytes.len().saturating_add(read) > limit {
            exceeded = true;
        } else {
            bytes.extend_from_slice(&buf[..read]);
        }
    }
}

fn read_pipe_limited(pipe: impl Read, limit: usize) -> PipeReadResult {
    read_limited(pipe, limit)
}

fn format_duration(duration: Duration) -> String {
    if duration.as_secs() > 0 {
        format!("{} seconds", duration.as_secs())
    } else {
        format!("{} milliseconds", duration.as_millis())
    }
}

#[cfg(unix)]
fn is_text_file_busy(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(libc::ETXTBSY)
}

#[cfg(unix)]
fn configure_process(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    // Unlike a pre-exec closure, this preserves std's posix_spawn fast path.
    command.process_group(0);
}

#[cfg(all(not(unix), not(windows)))]
fn configure_process(_command: &mut Command) {}

#[cfg(unix)]
fn observe_process_exit(pid: u32) -> std::io::Result<()> {
    loop {
        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::uninit();
        // WNOWAIT leaves the child unreaped, reserving its pid until the
        // controller has finished signalling the process tree.
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                info.as_mut_ptr(),
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if result == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::ECHILD) => return Ok(()),
            _ => return Err(error),
        }
    }
}

#[cfg(windows)]
struct WindowsJob(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl WindowsJob {
    fn new() -> std::io::Result<Self> {
        use std::mem::size_of;
        use std::ptr;
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        };

        let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if handle.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let job = Self(handle);
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let configured = unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                &limits as *const _ as *const _,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if configured == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(job)
    }

    fn assign(&self, process: windows_sys::Win32::Foundation::HANDLE) -> std::io::Result<()> {
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        if unsafe { AssignProcessToJobObject(self.0, process) } == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn terminate(&self) -> std::io::Result<()> {
        use windows_sys::Win32::System::JobObjects::TerminateJobObject;
        if unsafe { TerminateJobObject(self.0, 1) } == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn wait(&self) -> std::io::Result<()> {
        while !self.try_wait()? {
            thread::sleep(Duration::from_millis(1));
        }
        Ok(())
    }

    fn try_wait(&self) -> std::io::Result<bool> {
        use std::mem::size_of;
        use windows_sys::Win32::System::JobObjects::{
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JobObjectBasicAccountingInformation,
            QueryInformationJobObject,
        };
        let mut accounting = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        let queried = unsafe {
            QueryInformationJobObject(
                self.0,
                JobObjectBasicAccountingInformation,
                &mut accounting as *mut _ as *mut _,
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                std::ptr::null_mut(),
            )
        };
        if queried == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(accounting.ActiveProcesses == 0)
        }
    }
}

#[cfg(windows)]
impl Drop for WindowsJob {
    fn drop(&mut self) {
        close_windows_handle(self.0);
    }
}

#[cfg(windows)]
fn close_windows_handle(handle: windows_sys::Win32::Foundation::HANDLE) {
    use windows_sys::Win32::Foundation::CloseHandle;
    unsafe { CloseHandle(handle) };
}

#[cfg(windows)]
fn resume_process(process: windows_sys::Win32::Foundation::HANDLE) -> std::io::Result<()> {
    use std::mem::size_of;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessId, OpenThread, ResumeThread, THREAD_SUSPEND_RESUME,
    };

    let process_id = unsafe { GetProcessId(process) };
    if process_id == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    let snapshot = WindowsHandle(snapshot);
    let mut entry = THREADENTRY32 {
        dwSize: size_of::<THREADENTRY32>() as u32,
        ..THREADENTRY32::default()
    };
    if unsafe { Thread32First(snapshot.0, &mut entry) } == 0 {
        return Err(std::io::Error::last_os_error());
    }

    let mut resumed = false;
    loop {
        if entry.th32OwnerProcessID == process_id {
            let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID) };
            if thread.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            let thread = WindowsHandle(thread);
            if unsafe { ResumeThread(thread.0) } == u32::MAX {
                return Err(std::io::Error::last_os_error());
            }
            resumed = true;
        }
        if unsafe { Thread32Next(snapshot.0, &mut entry) } == 0 {
            break;
        }
    }
    if resumed {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "process primary thread was not found",
        ))
    }
}

#[cfg(windows)]
struct WindowsHandle(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for WindowsHandle {
    fn drop(&mut self) {
        close_windows_handle(self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    const HELPER_ROLE: &str = "BIFROST_BOUNDED_PROCESS_HELPER_ROLE";
    const HELPER_MARKER: &str = "BIFROST_BOUNDED_PROCESS_HELPER_MARKER";

    /// How long the helper's grandchild keeps writing heartbeats unless
    /// cleanup kills it. An escaped descendant holds the inherited pipe ends,
    /// so the pipe workers cannot finish until it exits; the bound keeps a
    /// test that exposes such a descendant from waiting forever.
    const HELPER_HEARTBEAT_LIFETIME: Duration = Duration::from_secs(10);
    const HELPER_HEARTBEAT_INTERVAL: Duration = Duration::from_millis(10);
    /// The slack a correctly cleaned-up descendant gets after the controller
    /// observed cancellation or the deadline. Termination is asynchronous, and
    /// a loaded runner can deschedule the controller between observing the
    /// trigger and terminating the tree, so only later heartbeats prove
    /// survival.
    const CLEANUP_GRACE_MILLIS: u64 = 2_000;

    fn unix_millis(time: SystemTime) -> u64 {
        u64::try_from(
            time.duration_since(UNIX_EPOCH)
                .expect("test timestamps are after the Unix epoch")
                .as_millis(),
        )
        .expect("Unix milliseconds fit in u64")
    }

    fn heartbeats_after(marker: &std::path::Path, threshold: u64) -> Vec<u64> {
        let contents = match std::fs::read_to_string(marker) {
            Ok(contents) => contents,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
            Err(error) => panic!(
                "failed to read descendant heartbeats at {}: {error}",
                marker.display()
            ),
        };
        contents
            .lines()
            .filter_map(|line| line.trim().parse().ok())
            .filter(|timestamp| *timestamp > threshold)
            .collect()
    }

    fn has_heartbeat(marker: &std::path::Path) -> bool {
        !heartbeats_after(marker, 0).is_empty()
    }

    fn assert_no_heartbeats_after(
        marker: &std::path::Path,
        trigger: &str,
        observed: u64,
        error: &str,
    ) {
        let threshold = observed + CLEANUP_GRACE_MILLIS;
        let late = heartbeats_after(marker, threshold);
        assert!(
            late.is_empty(),
            "descendant survived {trigger} cleanup: heartbeats at {late:?} followed the \
             trigger at {observed} by more than {CLEANUP_GRACE_MILLIS} ms; cleanup \
             returned {error:?}"
        );
    }

    #[test]
    fn bounded_process_timeout_cleans_up_descendants() {
        let temporary = tempfile::tempdir().unwrap();
        let marker = temporary.path().join("descendant-heartbeats");
        let mut request = descendant_request(temporary.path(), &marker);
        request.timeout = Duration::from_millis(100);
        // A lower bound for the deadline `run_bounded_process` enforces; it
        // starts its own clock after spawning, so this is conservative.
        let deadline = unix_millis(SystemTime::now())
            + u64::try_from(request.timeout.as_millis()).expect("timeout fits in u64");
        let error = run_bounded_process(&request, || false).unwrap_err();
        assert!(error.contains("timed out"), "{error}");
        assert_no_heartbeats_after(&marker, "timeout", deadline, &error);
    }

    #[test]
    fn bounded_process_cancellation_cleans_up_descendants() {
        let temporary = tempfile::tempdir().unwrap();
        let marker = temporary.path().join("descendant-heartbeats");
        let ready = temporary.path().join("descendant-ready");
        let request = cancellation_request(temporary.path(), &marker, &ready);
        let (error, observed) = run_cancellation_after(&request, &ready, Duration::from_millis(50));
        assert!(error.contains("was cancelled"), "{error}");
        assert!(
            ready.exists(),
            "descendant must have started before cancellation"
        );
        assert!(
            has_heartbeat(&marker),
            "the helper must record a heartbeat before readiness exists"
        );
        assert_no_heartbeats_after(&marker, "cancellation", observed, &error);
    }

    /// A loaded runner can deschedule the controller past the point where the
    /// descendant would have written a timed marker. Cancellation observed that
    /// late must not be mistaken for an escape: the descendant was still alive
    /// before termination was requested, so heartbeats up to the observation
    /// are expected.
    #[test]
    fn bounded_process_cancellation_observed_late_is_not_an_escape() {
        let temporary = tempfile::tempdir().unwrap();
        let marker = temporary.path().join("descendant-heartbeats");
        let ready = temporary.path().join("descendant-ready");
        let request = cancellation_request(temporary.path(), &marker, &ready);
        let (error, observed) =
            run_cancellation_after(&request, &ready, Duration::from_millis(700));
        assert!(error.contains("was cancelled"), "{error}");
        assert!(
            ready.exists(),
            "descendant must have started before cancellation"
        );
        assert!(
            has_heartbeat(&marker),
            "the helper must record a heartbeat before readiness exists"
        );
        assert_no_heartbeats_after(&marker, "cancellation", observed, &error);
    }

    fn cancellation_request(
        directory: &std::path::Path,
        marker: &std::path::Path,
        ready: &std::path::Path,
    ) -> BoundedProcessRequest {
        let mut request = descendant_request(directory, marker);
        request.env.push((
            OsString::from("BIFROST_BOUNDED_PROCESS_HELPER_READY"),
            ready.as_os_str().to_os_string(),
        ));
        request
    }

    /// Runs `request` until cancellation, which the test requests `delay`
    /// after the helper starts, and reports when the controller observed it.
    fn run_cancellation_after(
        request: &BoundedProcessRequest,
        ready: &std::path::Path,
        delay: Duration,
    ) -> (String, u64) {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

        let cancelled = AtomicBool::new(false);
        let observed_millis = AtomicU64::new(0);
        let error = thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(delay);
                cancelled.store(true, Ordering::Relaxed);
            });
            run_bounded_process(request, || {
                let cancel_now = cancelled.load(Ordering::Relaxed) && ready.exists();
                if cancel_now && observed_millis.load(Ordering::Relaxed) == 0 {
                    observed_millis.store(unix_millis(SystemTime::now()), Ordering::Relaxed);
                }
                cancel_now
            })
            .unwrap_err()
        });
        let observed = observed_millis.load(Ordering::Relaxed);
        assert!(observed > 0, "the cancellation must have been observed");
        (error, observed)
    }

    fn descendant_request(
        directory: &std::path::Path,
        marker: &std::path::Path,
    ) -> BoundedProcessRequest {
        let executable = std::env::current_exe().unwrap();
        BoundedProcessRequest {
            program: executable.into_os_string(),
            args: vec![
                OsString::from("--exact"),
                OsString::from("process::tests::bounded_process_descendant_helper"),
                OsString::from("--nocapture"),
            ],
            env: vec![
                (OsString::from(HELPER_ROLE), OsString::from("parent")),
                (
                    OsString::from(HELPER_MARKER),
                    marker.as_os_str().to_os_string(),
                ),
            ],
            clear_env: false,
            cwd: directory.to_path_buf(),
            stdin: None,
            timeout: Duration::from_secs(30),
            stdout_limit: 64 * 1024,
            stderr_limit: 64 * 1024,
            description: "bounded process cleanup test".to_string(),
        }
    }

    #[test]
    fn bounded_process_descendant_helper() {
        match std::env::var(HELPER_ROLE).ok().as_deref() {
            Some("parent") => {
                let executable = std::env::current_exe().unwrap();
                let mut child = Command::new(executable)
                    .args([
                        "--exact",
                        "process::tests::bounded_process_descendant_helper",
                        "--nocapture",
                    ])
                    .env(HELPER_ROLE, "child")
                    .spawn()
                    .unwrap();
                loop {
                    let _ = child.try_wait();
                    thread::sleep(Duration::from_millis(50));
                }
            }
            Some("child") => {
                let marker = std::env::var_os(HELPER_MARKER).unwrap();
                let mut marker = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(marker)
                    .unwrap();
                let deadline = Instant::now() + HELPER_HEARTBEAT_LIFETIME;
                // The first heartbeat precedes readiness, so a test that
                // observed readiness is guaranteed to have a recorded
                // heartbeat proving this channel worked.
                writeln!(marker, "{}", unix_millis(SystemTime::now())).unwrap();
                if let Some(ready) = std::env::var_os("BIFROST_BOUNDED_PROCESS_HELPER_READY") {
                    std::fs::write(ready, b"running").unwrap();
                }
                while Instant::now() < deadline {
                    writeln!(marker, "{}", unix_millis(SystemTime::now())).unwrap();
                    thread::sleep(HELPER_HEARTBEAT_INTERVAL);
                }
            }
            _ => {}
        }
    }

    // Real-process tests for the Unix process tree. The Windows job-object
    // paths are not compiled on Unix.
    #[cfg(unix)]
    mod unix {
        use super::*;
        use brokk_bifrost_test_macros::hardwon;
        use std::io::BufRead;
        use std::path::Path;
        use std::process::Stdio;

        /// A payload far larger than a pipe buffer (64 KiB on Linux), so a
        /// writer to a child that never reads must block or fail.
        const LARGE_PAYLOAD: usize = 1 << 20;

        fn shell_request(
            script: &str,
            stdin: Option<Vec<u8>>,
            cwd: &Path,
        ) -> BoundedProcessRequest {
            BoundedProcessRequest {
                program: OsString::from("sh"),
                args: vec![OsString::from("-c"), OsString::from(script)],
                env: Vec::new(),
                clear_env: false,
                cwd: cwd.to_path_buf(),
                stdin,
                timeout: Duration::from_secs(30),
                stdout_limit: 1 << 20,
                stderr_limit: 1 << 20,
                description: "shell test child".to_string(),
            }
        }

        fn spawn_shell(script: &str, stdin: Stdio) -> OwnedProcess {
            OwnedProcess::spawn(
                Command::new("sh")
                    .args(["-c", script])
                    .stdin(stdin)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null()),
            )
            .unwrap()
        }

        /// Spawn a shell whose background `sleep` is a grandchild, and return
        /// the shell with the grandchild's pid.
        fn spawn_with_grandchild() -> (OwnedProcess, libc::pid_t) {
            let mut process = spawn_shell("sleep 60 & echo $!; wait", Stdio::null());
            let stdout = process.take_stdout().unwrap();
            let mut line = String::new();
            std::io::BufReader::new(stdout)
                .read_line(&mut line)
                .unwrap();
            let pid: libc::pid_t = line.trim().parse().unwrap();
            assert!(process_is_alive(pid), "grandchild {pid} must start alive");
            (process, pid)
        }

        fn process_is_alive(pid: libc::pid_t) -> bool {
            if unsafe { libc::kill(pid, 0) } != 0 {
                return false;
            }
            // A killed orphan stays a zombie until its new parent reaps it,
            // and a container without a reaper never does. A zombie is dead.
            match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                Ok(stat) => !stat
                    .rsplit_once(')')
                    .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')),
                Err(_) => true,
            }
        }

        fn dies_within(pid: libc::pid_t, bound: Duration) -> bool {
            let started = Instant::now();
            while process_is_alive(pid) {
                if started.elapsed() >= bound {
                    return false;
                }
                thread::sleep(Duration::from_millis(10));
            }
            true
        }

        /// The environment `env` prints for `clear_env` with one explicit
        /// variable, one `NAME=value` line per entry.
        fn printed_environment(clear_env: bool) -> Vec<String> {
            let temporary = tempfile::tempdir().unwrap();
            let request = BoundedProcessRequest {
                program: OsString::from("/usr/bin/env"),
                args: Vec::new(),
                env: vec![(
                    OsString::from("BIFROST_BOUNDED_PROCESS_ENV_PROBE"),
                    OsString::from("1"),
                )],
                clear_env,
                ..shell_request("", None, temporary.path())
            };
            let output = run_bounded_process(&request, || false).unwrap();
            assert!(output.status.success(), "{output:?}");
            String::from_utf8(output.stdout)
                .unwrap()
                .lines()
                .map(str::to_string)
                .collect()
        }

        #[test]
        fn clear_env_passes_only_the_explicit_environment() {
            assert_eq!(
                printed_environment(true),
                ["BIFROST_BOUNDED_PROCESS_ENV_PROBE=1"]
            );

            let inherited = printed_environment(false);
            assert!(
                inherited.contains(&"BIFROST_BOUNDED_PROCESS_ENV_PROBE=1".to_string()),
                "{inherited:?}"
            );
            let path = std::env::var("PATH").expect("the test runner has a PATH");
            assert!(inherited.contains(&format!("PATH={path}")), "{inherited:?}");
        }

        #[test]
        #[hardwon("#16197: clearing and restoring PATH forced fork for hardened Git")]
        fn hardened_environment_preserves_only_allowlisted_values() {
            const MARKER: &str = "BIFROST_ENV_TEST_MODE";
            if let Ok(mode) = std::env::var(MARKER) {
                let temporary = tempfile::tempdir().unwrap();
                let mut env = vec![(OsString::from("ALLOWED"), OsString::from("value"))];
                match mode.as_str() {
                    "inherited" => env.push(("PATH".into(), std::env::var_os("PATH").unwrap())),
                    "override" => env.push(("PATH".into(), "/override".into())),
                    "missing" => assert!(std::env::var_os("PATH").is_none()),
                    _ => panic!("unexpected mode"),
                }
                let request = BoundedProcessRequest {
                    program: "/usr/bin/env".into(),
                    args: vec![],
                    env,
                    clear_env: true,
                    ..shell_request("", None, temporary.path())
                };
                let output = run_bounded_process(&request, || false).unwrap();
                assert!(output.status.success());
                let mut actual: Vec<_> = String::from_utf8(output.stdout)
                    .unwrap()
                    .lines()
                    .map(str::to_owned)
                    .collect();
                actual.sort();
                let mut expected = vec!["ALLOWED=value".to_owned()];
                if mode == "inherited" {
                    expected.push(format!("PATH={}", std::env::var("PATH").unwrap()));
                }
                if mode == "override" {
                    expected.push("PATH=/override".to_owned());
                }
                expected.sort();
                assert_eq!(actual, expected);
                return;
            }
            for mode in ["inherited", "override", "missing"] {
                let mut command = Command::new(std::env::current_exe().unwrap());
                command.arg("--exact").arg("process::tests::unix::hardened_environment_preserves_only_allowlisted_values")
                    .env(MARKER, mode)
                    .env("GIT_DIR", "hostile").env("GIT_WORK_TREE", "hostile")
                    .env("GIT_CONFIG_GLOBAL", "hostile").env("GIT_SSH_COMMAND", "hostile")
                    .env("LD_PRELOAD", "").env("BIFROST_TEST_LEAK", "hostile");
                if mode == "missing" {
                    command.env_remove("PATH");
                } else {
                    command.env("PATH", "/usr/bin:/bin");
                }
                assert!(command.status().unwrap().success(), "mode {mode}");
            }
        }

        // glibc's execvp runs a shebangless executable through /bin/sh and its
        // posix_spawnp does not; musl's execvp has no such fallback.
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        #[test]
        #[hardwon("#16197: posix_spawnp must retain execvp's shebangless script fallback")]
        fn inherited_path_runs_shebangless_executable() {
            use std::os::unix::fs::PermissionsExt;

            const MARKER: &str = "BIFROST_SHEBANGLESS_CHILD";
            if std::env::var_os(MARKER).is_some() {
                let temporary = tempfile::tempdir().unwrap();
                let request = BoundedProcessRequest {
                    program: "bifrost-shebangless-test".into(),
                    args: vec![],
                    env: vec![("PATH".into(), std::env::var_os("PATH").unwrap())],
                    clear_env: true,
                    ..shell_request("", None, temporary.path())
                };
                let output = run_bounded_process(&request, || false).unwrap();
                assert!(output.status.success(), "{output:?}");
                assert_eq!(output.stdout, b"shebangless-ok\n");
                return;
            }
            let temporary = tempfile::tempdir().unwrap();
            let script = temporary.path().join("bifrost-shebangless-test");
            std::fs::write(&script, "printf 'shebangless-ok\\n'\n").unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
            let status = Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg("process::tests::unix::inherited_path_runs_shebangless_executable")
                .env(MARKER, "1")
                .env("PATH", temporary.path())
                .status()
                .unwrap();
            assert!(status.success());
        }

        #[test]
        #[hardwon("#16197: preserving inherited PATH must allow bare-name posix_spawnp")]
        fn inherited_path_avoids_fork() {
            #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
            eprintln!("skipped: fork detection is specific to Linux glibc");
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            {
                use std::sync::atomic::{AtomicUsize, Ordering};
                static FORKS: AtomicUsize = AtomicUsize::new(0);
                unsafe extern "C" fn before_fork() {
                    FORKS.fetch_add(1, Ordering::Relaxed);
                }
                const MARKER: &str = "BIFROST_FORK_PROBE_CHILD";
                if std::env::var_os(MARKER).is_none() {
                    let status = Command::new(std::env::current_exe().unwrap())
                        .arg("--exact")
                        .arg("process::tests::unix::inherited_path_avoids_fork")
                        .env(MARKER, "1")
                        .env("PATH", "/usr/bin:/bin")
                        .status()
                        .unwrap();
                    assert!(status.success());
                    return;
                }
                if unsafe {
                    libc::dlsym(
                        libc::RTLD_DEFAULT,
                        c"posix_spawn_file_actions_addchdir_np".as_ptr(),
                    )
                }
                .is_null()
                {
                    eprintln!("skipped: glibc posix_spawn addchdir is unavailable");
                    return;
                }
                assert_eq!(
                    unsafe { libc::pthread_atfork(Some(before_fork), None, None) },
                    0
                );
                let temporary = tempfile::tempdir().unwrap();
                let path = std::env::var_os("PATH").unwrap();
                let request = BoundedProcessRequest {
                    program: "true".into(),
                    args: vec![],
                    env: vec![("PATH".into(), path.clone())],
                    clear_env: true,
                    ..shell_request("", None, temporary.path())
                };
                let before = FORKS.load(Ordering::Relaxed);
                assert!(
                    run_bounded_process(&request, || false)
                        .unwrap()
                        .status
                        .success()
                );
                assert_eq!(
                    FORKS.load(Ordering::Relaxed),
                    before,
                    "fast path called fork"
                );

                let mut old = Command::new("true");
                old.env_clear()
                    .env("PATH", path)
                    .current_dir(temporary.path());
                let mut child = OwnedProcess::spawn(&mut old).unwrap();
                assert!(child.wait().unwrap().success());
                assert!(
                    FORKS.load(Ordering::Relaxed) > before,
                    "positive control did not call fork"
                );
            }
        }

        #[test]
        #[hardwon(
            "#7002: the bounded runner's pre_exec setsid forced an ordinary fork and 10 ms polling, doubling Gson dead_code_smells wall time"
        )]
        fn bounded_child_uses_a_process_group_and_not_a_pre_exec_hook() {
            let mut process = spawn_shell("exit 0", Stdio::null());
            let pid = process.child.id() as libc::pid_t;
            // The child may already have exited, but it stays unreaped until wait().
            assert_eq!(unsafe { libc::getsid(pid) }, unsafe { libc::getsid(0) });
            assert_eq!(unsafe { libc::getpgid(pid) }, pid);
            assert_ne!(unsafe { libc::getpgid(0) }, pid);
            process.wait().unwrap();

            let temporary = tempfile::tempdir().unwrap();
            let output =
                run_bounded_process(&shell_request("exit 0", None, temporary.path()), || false)
                    .unwrap();
            assert!(output.status.success());
        }

        #[test]
        fn streamed_stdout_skips_the_byte_limit_and_an_early_return_ends_the_writer() {
            let temporary = tempfile::tempdir().unwrap();
            let mut request = shell_request("head -c 1048576 /dev/zero", None, temporary.path());
            request.stdout_limit = 1;
            let output = run_bounded_process_with_stdout(
                &request,
                || false,
                |mut stdout| {
                    std::io::copy(&mut stdout, &mut std::io::sink()).map_err(|e| e.to_string())
                },
            )
            .unwrap();
            assert!(output.status.success(), "{output:?}");
            assert_eq!(output.stdout, 1 << 20);

            // `yes` writes until its pipe closes; a consumer that stops early
            // must end it rather than leave it blocked until the timeout.
            let request = shell_request("exec yes", None, temporary.path());
            let started = Instant::now();
            let output = run_bounded_process_with_stdout(
                &request,
                || false,
                |stdout| {
                    let mut line = String::new();
                    std::io::BufReader::new(stdout)
                        .read_line(&mut line)
                        .map_err(|e| e.to_string())?;
                    Ok(line)
                },
            )
            .unwrap();
            assert_eq!(output.stdout, "y\n");
            assert!(!output.status.success(), "{output:?}");
            assert!(started.elapsed() < Duration::from_secs(10));
        }

        #[test]
        fn terminate_tree_and_wait_kills_the_grandchild() {
            let (mut process, grandchild) = spawn_with_grandchild();
            process.terminate_tree_and_wait().unwrap();
            assert!(
                dies_within(grandchild, Duration::from_secs(5)),
                "grandchild {grandchild} survived terminate_tree_and_wait"
            );
        }

        #[test]
        fn terminate_on_an_exited_child_succeeds() {
            let mut process = spawn_shell("exit 0", Stdio::null());
            assert!(process.wait().unwrap().success());
            process.terminate().unwrap();
            process.terminate().unwrap();
            process.terminate_tree_and_wait().unwrap();
        }

        #[test]
        fn large_stdin_to_a_child_that_exits_unread_is_a_broken_pipe() {
            let temporary = tempfile::tempdir().unwrap();
            let mut process = spawn_shell("exit 0", Stdio::piped());
            let stdin = process.take_stdin().unwrap();
            let worker = spawn_stdin_writer(stdin, vec![b'x'; LARGE_PAYLOAD]);
            let failure = collect_stdin_writer(worker, &mut process)
                .expect_err("an unread large payload must fail");
            assert!(failure.is_broken_pipe());
            assert!(matches!(failure, StdinWriteFailure::Write(_)));
            let message = failure.message(&shell_request("exit 0", None, temporary.path()));
            assert!(
                message.contains("failed to write stdin for shell test child"),
                "{message}"
            );
            process.wait().unwrap();
        }

        #[test]
        fn run_bounded_process_reports_unread_stdin_only_when_the_child_succeeded() {
            let temporary = tempfile::tempdir().unwrap();
            let payload = vec![b'x'; LARGE_PAYLOAD];

            let error = run_bounded_process(
                &shell_request("exit 0", Some(payload.clone()), temporary.path()),
                || false,
            )
            .unwrap_err();
            assert!(error.contains("failed to write stdin"), "{error}");

            // A child that fails without reading its input is the child's failure, not ours.
            let output = run_bounded_process(
                &shell_request("exit 3", Some(payload), temporary.path()),
                || false,
            )
            .unwrap();
            assert_eq!(output.status.code(), Some(3));
        }

        /// Block a writer on a child that sleeps without reading, and collect it.
        /// Returns the failure, the elapsed time and whether the child survived.
        fn collect_writer_blocked_on_a_sleeping_child() -> (StdinWriteFailure, Duration, bool) {
            let mut process = spawn_shell("sleep 60", Stdio::piped());
            let pid = process.child.id() as libc::pid_t;
            let stdin = process.take_stdin().unwrap();
            let worker = spawn_stdin_writer(stdin, vec![b'x'; LARGE_PAYLOAD]);
            let started = Instant::now();
            let failure = collect_stdin_writer(worker, &mut process)
                .expect_err("a writer blocked on a sleeping child must fail");
            (failure, started.elapsed(), process_is_alive(pid))
        }

        #[test]
        #[hardwon("7fc8ced1d0e0: a stdin writer that timed out was reported as a broken pipe")]
        fn stdin_writer_blocked_on_a_stuck_child_fails_after_the_grace_and_kills_it() {
            let (failure, elapsed, child_alive) = collect_writer_blocked_on_a_sleeping_child();
            // The cleanup kills the reader, so the blocked write ends with a
            // broken pipe; the timeout must still be what is reported.
            assert!(
                matches!(failure, StdinWriteFailure::TimedOut { cleanup: Ok(()) }),
                "broken_pipe={}",
                failure.is_broken_pipe()
            );
            assert!(elapsed >= READER_GRACE, "gave up after only {elapsed:?}");
            assert!(elapsed < READER_GRACE * 5, "took {elapsed:?}");
            assert!(!child_alive, "timeout must terminate the child");
        }

        #[test]
        #[hardwon("#7981: a pipe reader scheduled after the grace failed a child that had exited")]
        fn a_reader_finishing_after_the_grace_is_joined_once_the_tree_has_exited() {
            let temporary = tempfile::tempdir().unwrap();
            let request = shell_request("exit 0", None, temporary.path());
            let mut process = spawn_shell("exit 0", Stdio::null());
            assert!(process.wait().unwrap().success());
            // Stands in for a reader that load kept off the CPU past the grace.
            let worker = thread::spawn(|| -> PipeReadResult {
                thread::sleep(READER_GRACE * 2);
                Ok(b"late".to_vec())
            });
            assert_eq!(
                collect_pipe("stderr", worker, &request, &mut process),
                Ok(b"late".to_vec())
            );

            // A descendant that still holds the pipe is a leak, not a late reader.
            let started = Instant::now();
            let error = run_bounded_process(
                &shell_request("sleep 60 & echo $!", None, temporary.path()),
                || false,
            )
            .unwrap_err();
            assert_eq!(error, "shell test child did not close stdout");
            assert!(
                started.elapsed() < READER_GRACE * 5,
                "took {:?}",
                started.elapsed()
            );
        }

        #[test]
        fn stdin_writer_panic_is_reported_without_a_broken_pipe() {
            let temporary = tempfile::tempdir().unwrap();
            let mut process = spawn_shell("exit 0", Stdio::null());
            // resume_unwind unwinds without running the panic hook, so the test log stays quiet.
            let worker = thread::spawn(|| -> StdinWriteResult {
                std::panic::resume_unwind(Box::new("stdin writer test panic"))
            });
            let failure = collect_stdin_writer(worker, &mut process)
                .expect_err("a panicked writer must fail");
            assert!(!failure.is_broken_pipe());
            let message = failure.message(&shell_request("exit 0", None, temporary.path()));
            assert_eq!(message, "shell test child stdin writer panicked");
            process.wait().unwrap();
        }

        #[test]
        fn spawn_failures_name_the_command_and_directory() {
            let temporary = tempfile::tempdir().unwrap();
            let mut request = shell_request("exit 0", None, temporary.path());
            request.program = OsString::from("bifrost-no-such-program-for-process-test");
            let error = run_bounded_process(&request, || false).unwrap_err();
            assert!(
                error.contains("failed to start shell test child"),
                "{error}"
            );
            assert!(
                error.contains(&temporary.path().display().to_string()),
                "{error}"
            );
            assert!(error.contains("No such file or directory"), "{error}");
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn a_text_file_busy_spawn_is_retried_then_reported() {
            use std::os::unix::fs::OpenOptionsExt;

            let temporary = tempfile::tempdir().unwrap();
            let script = temporary.path().join("busy.sh");
            // Linux refuses to exec a file that any process holds open for writing.
            let mut writer = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o755)
                .open(&script)
                .unwrap();
            writer.write_all(b"#!/bin/sh\nexit 0\n").unwrap();

            let mut request = shell_request("exit 0", None, temporary.path());
            request.program = script.clone().into_os_string();
            request.args = Vec::new();
            let started = Instant::now();
            let error = run_bounded_process(&request, || false).unwrap_err();
            assert!(error.contains("Text file busy"), "{error}");
            assert!(
                started.elapsed() >= SPAWN_RETRY_DELAY * SPAWN_RETRIES as u32,
                "ETXTBSY must be retried {SPAWN_RETRIES} times before it is reported: {:?}",
                started.elapsed()
            );

            drop(writer);
            let output = run_bounded_process(&request, || false).unwrap();
            assert!(output.status.success());
        }
    }

    #[cfg(unix)]
    mod stdin_roundtrip_properties {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(16))]

            /// `cat` is the identity function on bytes, so whatever the
            /// concurrent stdin writer sends must come back on stdout. Payloads
            /// straddle the 64 KiB pipe buffer to force writer and readers to overlap.
            #[test]
            fn stdin_reaches_the_child_intact(
                payload in prop_oneof![
                    prop::collection::vec(any::<u8>(), 0..512),
                    prop::collection::vec(any::<u8>(), 60_000..200_000),
                ],
            ) {
                let temporary = tempfile::tempdir().unwrap();
                let request = BoundedProcessRequest {
                    program: OsString::from("cat"),
                    args: Vec::new(),
                    env: Vec::new(),
                    clear_env: false,
                    cwd: temporary.path().to_path_buf(),
                    stdin: Some(payload.clone()),
                    timeout: Duration::from_secs(30),
                    stdout_limit: 1 << 20,
                    stderr_limit: 1 << 20,
                    description: "cat round trip".to_string(),
                };
                let output = run_bounded_process(&request, || false).unwrap();
                prop_assert!(output.status.success());
                prop_assert_eq!(output.stdout, payload);
            }
        }
    }
}
