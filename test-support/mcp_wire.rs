use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::process::{Child, ChildStderr};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

/// The server's stderr, drained on its own thread from the moment the server
/// starts. A pipe holds about 64 KiB; a server that logs more than that (for
/// example every span under `BIFROST_TIMING=1`) blocks on its next write, and
/// a client that only reads stdout then waits forever for a reply the server
/// can no longer produce. The drained bytes are kept for the failure message,
/// and [`DrainedStderr::text_so_far`] shows them while the server still runs.
pub struct DrainedStderr {
    drain: Option<JoinHandle<()>>,
    drained: Arc<Mutex<Vec<u8>>>,
    captured: Cursor<Vec<u8>>,
}

impl DrainedStderr {
    pub fn spawn(mut stderr: ChildStderr) -> Self {
        let drained = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&drained);
        let drain = std::thread::spawn(move || {
            let mut chunk = [0u8; 8192];
            loop {
                let read = stderr.read(&mut chunk).expect("read the server's stderr");
                if read == 0 {
                    return;
                }
                sink.lock()
                    .expect("stderr capture lock poisoned")
                    .extend_from_slice(&chunk[..read]);
            }
        });
        Self {
            drain: Some(drain),
            drained,
            captured: Cursor::new(Vec::new()),
        }
    }

    /// Everything the server has written to stderr so far.
    pub fn text_so_far(&self) -> String {
        String::from_utf8_lossy(&self.drained.lock().expect("stderr capture lock poisoned"))
            .into_owned()
    }

    pub fn wait_for(&self, needle: &str, timeout: std::time::Duration) {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            let text = self.text_so_far();
            if text.contains(needle) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        panic!(
            "timed out waiting for stderr {needle:?}; full stderr:\n{}",
            self.text_so_far()
        );
    }
}

impl Read for DrainedStderr {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if let Some(drain) = self.drain.take() {
            drain.join().expect("the stderr drain thread panicked");
            self.captured = Cursor::new(
                self.drained
                    .lock()
                    .expect("stderr capture lock poisoned")
                    .clone(),
            );
        }
        self.captured.read(buffer)
    }
}

impl Drop for DrainedStderr {
    fn drop(&mut self) {
        let text = self.text_so_far();
        let trace = text
            .lines()
            .filter(|line| line.contains("[bifrost-view]"))
            .collect::<Vec<_>>()
            .join("\n");
        if !trace.is_empty() {
            eprintln!("server view trace:\n{trace}");
        }
    }
}

pub fn write_line(stdin: &mut impl Write, payload: Value) {
    writeln!(stdin, "{payload}").expect("write MCP request");
    stdin.flush().expect("flush MCP request");
}

pub fn read_line(reader: &mut impl BufRead, stderr: &mut impl Read) -> Value {
    let mut line = String::new();
    let bytes = reader.read_line(&mut line).expect("read MCP response");
    if bytes == 0 {
        let mut error = String::new();
        stderr
            .read_to_string(&mut error)
            .expect("read MCP server stderr");
        panic!("MCP server closed before responding; stderr:\n{error}");
    }
    serde_json::from_str(&line).expect("valid MCP JSON response")
}

pub fn round_trip_json_line(
    stdin: &mut impl Write,
    reader: &mut impl BufRead,
    stderr: &mut impl Read,
    payload: Value,
) -> Value {
    write_line(stdin, payload);
    read_line(reader, stderr)
}

/// Functional tests retry initial preparation explicitly; contract tests use
/// round_trip_json_line to observe the first response unchanged.
pub fn round_trip_when_ready(
    stdin: &mut impl Write,
    reader: &mut impl BufRead,
    stderr: &mut impl Read,
    payload: Value,
) -> Value {
    round_trip_when_ready_with_watchdog(
        stdin,
        reader,
        stderr,
        payload,
        std::time::Duration::from_secs(120),
    )
}

/// [`round_trip_when_ready`] with a caller-supplied watchdog for setup that
/// deliberately builds a large fixture. The default stays a hang detector for
/// ordinary fixtures.
pub fn round_trip_when_ready_with_watchdog(
    stdin: &mut impl Write,
    reader: &mut impl BufRead,
    stderr: &mut impl Read,
    payload: Value,
    watchdog: std::time::Duration,
) -> Value {
    let deadline = std::time::Instant::now() + watchdog;
    loop {
        let response = round_trip_json_line(stdin, reader, stderr, payload.clone());
        let incomplete = &response["result"]["_meta"]["io.bifrost/incomplete"];
        let has_reason = |expected: &str| {
            incomplete["completion"]["reasons"]
                .as_array()
                .is_some_and(|reasons| reasons.iter().any(|reason| reason == expected))
        };
        let preparing =
            incomplete["stage"] == "workspace_readiness" && has_reason("workspace_not_ready");
        let probing = payload["params"]["name"] == "get_active_workspace";
        let status = &response["result"]["structuredContent"];
        let analyzer_pending =
            status["analyzer_ready"] == false && status["workspace_build"]["status"] != "failed";
        let probe_busy = incomplete["stage"] == "workspace_activation" && has_reason("busy");
        let retry = preparing || probing && (analyzer_pending || probe_busy);
        if !retry {
            return response;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "workspace never became ready within {watchdog:?}: {response}"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

pub fn tool_call_request(id: i64, name: &str, arguments: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    })
}

pub fn call_mcp_tool(
    child: &mut Child,
    client_name: &str,
    initialize_id: u64,
    request_id: u64,
    tool_name: &str,
    arguments: Value,
) -> Value {
    let mut stdin = child.stdin.take().expect("MCP stdin");
    let stdout = child.stdout.take().expect("MCP stdout");
    let mut stderr = DrainedStderr::spawn(child.stderr.take().expect("MCP stderr"));
    let mut reader = BufReader::new(stdout);

    let initialize = round_trip_json_line(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": initialize_id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": client_name, "version": "0.1.0" }
            }
        }),
    );
    assert_eq!(initialize["result"]["protocolVersion"], "2025-11-25");
    write_line(
        &mut stdin,
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    );

    round_trip_when_ready(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments
            }
        }),
    )
}

/// Discover a stateless server while declaring the MCP Tasks extension.
pub fn discover_tasks_server(
    stdin: &mut impl Write,
    reader: &mut impl BufRead,
    stderr: &mut impl Read,
) -> Value {
    round_trip_json_line(
        stdin,
        reader,
        stderr,
        json!({
            "jsonrpc": "2.0",
            "id": 0,
            "method": "server/discover",
            "params": { "_meta": super::mcp_server::stateless_tasks_meta() }
        }),
    )
}

/// Poll `tasks/get` until the task reaches a terminal status, returning the
/// terminal response. Polls faster than the advertised interval because this
/// is a test, not a considerate client.
pub fn poll_task_until_terminal(
    stdin: &mut impl Write,
    reader: &mut impl BufRead,
    stderr: &mut impl Read,
    task_id: &str,
    first_id: i64,
) -> Value {
    let give_up_at = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut id = first_id;
    loop {
        let response = round_trip_json_line(
            stdin,
            reader,
            stderr,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tasks/get",
                "params": { "taskId": task_id, "_meta": super::mcp_server::stateless_tasks_meta() }
            }),
        );
        let status = response["result"]["status"]
            .as_str()
            .unwrap_or_else(|| panic!("tasks/get must report a status: {response}"));
        if matches!(status, "completed" | "failed" | "cancelled") {
            return response;
        }
        assert!(
            std::time::Instant::now() < give_up_at,
            "task never settled: {response}"
        );
        id += 1;
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    #[hardwon("#6291: an MCP test client deadlocked once server stderr passed 64 KiB")]
    fn mcp_client_drains_stderr_before_response() {
        const CHILD_ENV: &str = "BIFROST_TEST_MCP_STDERR_CHILD";
        const READY: &str = "mcp-stderr-child-ready";
        const STDERR_BYTES: usize = 256 * 1024;
        if std::env::var_os(CHILD_ENV).is_some() {
            let mut stdout = std::io::stdout().lock();
            writeln!(stdout, "{READY}").unwrap();
            stdout.flush().unwrap();
            let mut request = String::new();
            std::io::stdin().read_line(&mut request).unwrap();
            let request: Value = serde_json::from_str(&request).unwrap();
            let mut stderr = std::io::stderr().lock();
            stderr.write_all(&vec![b'x'; STDERR_BYTES]).unwrap();
            stderr.flush().unwrap();
            writeln!(
                stdout,
                "{}",
                json!({"id": request["id"], "result": "ready"})
            )
            .unwrap();
            stdout.flush().unwrap();
            std::process::exit(0);
        }

        // Reuse this executable as a portable child; the marker separates the
        // libtest preamble from the child's one-line JSON protocol.
        let full_name = concat!(module_path!(), "::mcp_client_drains_stderr_before_response");
        let (_, test_name) = full_name.split_once("::").unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test_name, "--nocapture"])
            .env(CHILD_ENV, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stderr = DrainedStderr::spawn(child.stderr.take().unwrap());
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let mut stdin = child.stdin.take().unwrap();
        loop {
            let mut line = String::new();
            assert_ne!(
                reader.read_line(&mut line).unwrap(),
                0,
                "child reached its protocol"
            );
            if line.trim() == READY {
                break;
            }
        }
        let (sent, received) = mpsc::channel();
        let response_reader = std::thread::spawn(move || {
            let response = round_trip_json_line(
                &mut stdin,
                &mut reader,
                &mut stderr,
                json!({"id": 1, "method": "test"}),
            );
            let mut captured = Vec::new();
            stderr.read_to_end(&mut captured).unwrap();
            sent.send((response, captured)).unwrap();
        });
        let response = received.recv_timeout(Duration::from_secs(10));
        if response.is_err() {
            child
                .kill()
                .expect("stop a child blocked on its stderr pipe");
        }
        let status = child.wait().unwrap();
        response_reader
            .join()
            .expect("MCP response reader panicked");
        assert!(status.success(), "stderr-writing child failed: {status}");
        let (response, captured) = response.expect("response arrived before stderr could deadlock");
        assert_eq!(response, json!({"id": 1, "result": "ready"}));
        assert_eq!(captured, vec![b'x'; STDERR_BYTES]);
    }
}
