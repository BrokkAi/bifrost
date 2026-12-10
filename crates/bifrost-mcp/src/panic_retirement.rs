//! Retire a hosted-resident server after a panic (#15242).
//!
//! The contract is in [`brokk_bifrost_core::hosted_resident`]. This module is
//! its MCP half: it turns a panic observed while handling a request into the
//! typed error reply, and makes the process exit only after that reply has been
//! written and flushed to the transport.
//!
//! The exit cannot happen where the panic is observed, because the reply is not
//! written there: the handler returns the error to `rmcp`, which serializes it
//! and calls `Transport::send` on its own task. [`RetireAfterReplyTransport`]
//! is the outermost transport wrapper, so the future it returns resolves only
//! after every inner layer finished `send`. For stdio that is
//! `FramedWrite::send`, which flushes the codec buffer into `tokio::io::Stdout`
//! and then flushes it, and tokio completes that flush on the blocking pool
//! before it resolves. The wrapper exits when that future resolves, so the
//! reply bytes have been handed to the pipe first.
//!
//! A panic observed where no reply is owed (a background worker thread) calls
//! [`retire_background`] and exits at once. Only the first panic of the process
//! owns the retirement (see `mark_retiring`): a later one is logged as an
//! additional panic and neither writes a reply nor exits, so the owner's reply
//! is the one that goes out. Outside hosted-resident mode every
//! entry point here is a no-op and the panic keeps its old handling.

use brokk_bifrost_core::bounded_output::bounded_diagnostic_items;
use brokk_bifrost_core::hosted_resident;
use brokk_bifrost_core::panic_report::{PolicyPanic, panic_payload_message};
use rmcp::RoleServer;
use rmcp::model::{ClientNotification, ClientRequest, ErrorData, JsonRpcMessage, ServerResult};
use rmcp::service::{
    NotificationContext, RequestContext, RxJsonRpcMessage, Service, TxJsonRpcMessage,
};
use rmcp::transport::Transport;
use serde_json::{Value, json};
use std::any::Any;
use std::borrow::Cow;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

/// `data.kind` of an error whose panic carried a [`PolicyPanic`].
pub const POLICY_PANICKED_KIND: &str = "policy_panicked";
/// `data.kind` of an error for any other panic.
pub const REQUEST_PANICKED_KIND: &str = "request_panicked";
/// `data.kind` of the refusal the handler gives a request that arrives while
/// the server retires. The transport drops that reply (only the retirement
/// reply is written), so the kind documents the refusal for logs and tests. It
/// carries no `panics_caught`, so it never triggers an exit of its own.
pub const SERVER_RETIRING_KIND: &str = "server_retiring";

// The process-wide retiring flag and the owner claim live in
// `hosted_resident` so crates below this one can take part. From the moment a
// panic is caught the process admits no new request and writes nothing but the
// owner's retirement reply: a request already in flight may still run until the
// exit, but it is never partially served and its reply, computed after the
// panic over untrusted state, is dropped.
use hosted_resident::claim_retirement as mark_retiring;
use hosted_resident::retiring;

/// A panic caught while another panic already owns the retirement. It is
/// logged so it is not lost, but it is not a second retirement event.
fn log_additional_panic(context: &str, policy_id: Option<&str>, message: &str) {
    tracing::error!(
        context,
        policy_id = policy_id.unwrap_or(""),
        message,
        "additional panic while retiring"
    );
}

/// Longest the process waits for the retirement reply to leave before exiting
/// anyway. The reply is normally written within milliseconds; this bounds the
/// cases where it never is: the client cancelled the request and `rmcp` dropped
/// the response, or the client stopped reading its pipe.
const REPLY_GRACE: Duration = Duration::from_secs(10);

/// Message chunk size, so a very long panic message keeps a prefix under the
/// whole-item rule of the bounded diagnostic formatter.
const MESSAGE_CHUNK_BYTES: usize = 512;

fn bounded_message(message: &str) -> String {
    let mut chunks = Vec::new();
    let mut start = 0;
    for (index, character) in message.char_indices() {
        if index + character.len_utf8() - start > MESSAGE_CHUNK_BYTES {
            chunks.push(&message[start..index]);
            start = index;
        }
    }
    chunks.push(&message[start..]);
    bounded_diagnostic_items(
        format_args!("{message}"),
        format_args!("panic message"),
        chunks.iter(),
    )
    .into_string()
}

fn attribution(payload: &(dyn Any + Send)) -> (Option<&str>, String) {
    match payload.downcast_ref::<PolicyPanic>() {
        Some(policy) => (Some(policy.policy_id.as_str()), policy.message.clone()),
        None => (None, panic_payload_message(payload)),
    }
}

fn log_retirement(context: &str, policy_id: Option<&str>, message: &str) {
    tracing::error!(
        context,
        policy_id = policy_id.unwrap_or(""),
        message,
        "hosted-resident server retiring after a panic"
    );
}

/// The reply for a request that observed a panic, in hosted-resident mode,
/// for a panic caught right here: the caller becomes the owner of the
/// retirement if it is the first panic. The caller has checked
/// [`hosted_resident::enabled`].
pub fn retiring_error(context: &str, payload: &(dyn Any + Send)) -> ErrorData {
    debug_assert!(hosted_resident::enabled());
    retirement_reply(context, payload, mark_retiring())
}

/// The reply for a request whose panic was caught earlier, where `owner` says
/// whether that catch was the first. The owner gets the typed retirement reply
/// (the only message the transport writes once the server is retiring; its
/// flush ends the process, and a backstop thread ends it if the reply is never
/// delivered). Anyone else gets a plain refusal without `panics_caught`, which
/// the transport drops, and an "additional panic" log line.
fn retirement_reply(context: &str, payload: &(dyn Any + Send), owner: bool) -> ErrorData {
    let (policy_id, message) = attribution(payload);
    if !owner {
        log_additional_panic(context, policy_id, &message);
        return server_retiring_error();
    }
    log_retirement(context, policy_id, &message);
    let mut data = json!({
        "kind": if policy_id.is_some() { POLICY_PANICKED_KIND } else { REQUEST_PANICKED_KIND },
        "message": bounded_message(&message),
        "panics_caught": 1,
    });
    if let Some(policy_id) = policy_id {
        data["policy_id"] = Value::from(policy_id);
    }
    // A named thread rather than a runtime task: it must run even when the
    // runtime's workers are all occupied by the work that panicked.
    std::thread::Builder::new()
        .name("bifrost-retirement-backstop".to_owned())
        .spawn(|| {
            std::thread::sleep(REPLY_GRACE);
            tracing::error!("the retirement reply was not delivered; exiting without it");
            hosted_resident::exit_retired()
        })
        .expect("the retirement backstop thread must start");
    ErrorData::internal_error(
        format!("{context} panicked; the hosted-resident server is retiring"),
        Some(data),
    )
}

fn server_retiring_error() -> ErrorData {
    // No `panics_caught`: this reply must not trigger an exit of its own.
    ErrorData::internal_error(
        "the hosted-resident server is retiring",
        Some(json!({ "kind": SERVER_RETIRING_KIND })),
    )
}

/// Whether `error` is the owner's retirement reply. A caller that would
/// replace a request's error with another must keep this one: the transport
/// writes nothing else once the server retires.
pub fn is_retirement_error(error: &ErrorData) -> bool {
    error
        .data
        .as_ref()
        .is_some_and(|data| data.get("panics_caught").is_some())
}

/// Whether `message` is the reply [`retiring_error`] produced.
fn is_retirement_reply(message: &TxJsonRpcMessage<RoleServer>) -> bool {
    matches!(message, JsonRpcMessage::Error(error) if is_retirement_error(&error.error))
}

/// The panic of a `spawn_blocking` closure that [`catch_blocking`] caught, and
/// the obligation to act on it.
///
/// A request that stops waiting (cancelled, or past its deadline) drops the
/// `JoinHandle` while the closure keeps running, so a panic raised later would
/// sit unobserved in the detached task and a hosted server would keep serving
/// over state the unwind left behind. The closure therefore catches the panic
/// and returns this token as its output. A caller that still awaits the handle
/// consumes the token with [`UnhandledPanic::take`]. A token nobody consumes
/// retires the process when it is dropped: tokio drops the output of a task
/// whose handle is gone when the task completes
/// (`Harness::complete`, `!snapshot.is_join_interested()` ->
/// `drop_future_or_output`, tokio 1.53.1 `runtime/task/harness.rs`), and drops
/// an already-completed output when the handle is dropped
/// (`Harness::drop_join_handle_slow`, same file). Both swallow a *panicking*
/// drop, which is why retirement is an exit and not a panic.
///
/// Outside hosted-resident mode dropping the token does nothing, so a detached
/// panic stays unobserved apart from the panic hook, as before.
#[must_use = "an unconsumed UnhandledPanic retires a hosted-resident server"]
pub struct UnhandledPanic {
    context: &'static str,
    payload: Option<Box<dyn Any + Send>>,
    /// Whether this catch was the first panic of a hosted-resident server, so
    /// it owns the retirement. Always false outside the mode. The server was
    /// already marked retiring when the panic was caught, not when the token is
    /// consumed: the awaiting side may run late, and until it does the server
    /// must not admit requests or write answers over the state the unwind
    /// touched.
    owner: bool,
}

impl UnhandledPanic {
    /// The panic payload and whether it owns the retirement, for a caller that
    /// reports it to its own client.
    pub fn take(mut self) -> (Box<dyn Any + Send>, bool) {
        let payload = self
            .payload
            .take()
            .expect("an UnhandledPanic is consumed once");
        (payload, self.owner)
    }
}

impl Drop for UnhandledPanic {
    fn drop(&mut self) {
        if let Some(payload) = self.payload.take()
            && hosted_resident::enabled()
        {
            retire_as(self.context, payload.as_ref(), self.owner);
        }
    }
}

/// Run a `spawn_blocking` closure's work, returning a panic as an
/// [`UnhandledPanic`] instead of unwinding into the detached task.
pub fn catch_blocking<T>(
    context: &'static str,
    work: impl FnOnce() -> T,
) -> Result<T, UnhandledPanic> {
    // Unwind-safe: hosted mode retires the process before any state the work
    // touched is read again, and elsewhere tokio would have caught the same
    // unwind at the task boundary, so nothing new observes it.
    catch_unwind(AssertUnwindSafe(work)).map_err(|payload| UnhandledPanic {
        context,
        payload: Some(payload),
        // Fence first: nothing else runs before the server stops admitting.
        owner: hosted_resident::enabled() && mark_retiring(),
    })
}

/// The panic of a `spawn_blocking` request the caller awaited, as the error
/// reply for that request: the typed retirement reply in hosted-resident mode,
/// otherwise the reported message on stderr and as the internal error.
fn awaited_panic_error(context: &str, panic: UnhandledPanic) -> ErrorData {
    let (payload, owner) = panic.take();
    if hosted_resident::enabled() {
        return retirement_reply(context, payload.as_ref(), owner);
    }
    let message = brokk_bifrost_core::panic_report::reported_panic(context, payload).to_string();
    eprintln!("{message}");
    ErrorData::internal_error(message, None)
}

/// Settle the `JoinHandle` of a request closure built on [`catch_blocking`].
/// `joined` is the handle's output; an `Err` of the outer layer is a task the
/// runtime cancelled, since the closure itself never unwinds.
pub fn awaited<T>(
    context: &'static str,
    joined: Result<Result<T, UnhandledPanic>, tokio::task::JoinError>,
) -> Result<T, ErrorData> {
    match joined {
        Ok(Ok(output)) => Ok(output),
        Ok(Err(panic)) => Err(awaited_panic_error(context, panic)),
        // A closure built on `catch_blocking` never unwinds into the task, so
        // this is a panic the catch did not cover (a bug). It is still a panic
        // in a hosted server: claim the retirement and answer as for any other.
        Err(error) if hosted_resident::enabled() && error.is_panic() => {
            Err(retiring_error(context, error.into_panic().as_ref()))
        }
        Err(error) => Err(ErrorData::internal_error(
            format!("{context} panicked: {error}"),
            None,
        )),
    }
}

/// [`awaited`] for a task whose request already returned its task handle. No
/// reply is in flight to carry a typed error (the client reads the failure
/// later, if it polls at all), so a hosted-resident panic exits at once. Outside
/// the mode the task fails with the panic's message, as before.
pub fn awaited_in_task<T>(
    context: &'static str,
    joined: Result<Result<T, UnhandledPanic>, tokio::task::JoinError>,
) -> Result<T, ErrorData> {
    match joined {
        Ok(Ok(output)) => Ok(output),
        Ok(Err(panic)) => {
            let (payload, owner) = panic.take();
            if hosted_resident::enabled() {
                retire_as(context, payload.as_ref(), owner);
            }
            Err(ErrorData::internal_error(
                format!(
                    "{context} panicked: {}",
                    panic_payload_message(payload.as_ref())
                ),
                None,
            ))
        }
        Err(error) => {
            if hosted_resident::enabled() && error.is_panic() {
                // An uncovered panic, as in `awaited`: claim and retire.
                retire_background(context, error.into_panic().as_ref());
                return Err(ErrorData::internal_error(
                    format!("{context} panicked"),
                    None,
                ));
            }
            Err(ErrorData::internal_error(
                format!("{context} panicked: {error}"),
                None,
            ))
        }
    }
}

/// Act on a panic caught where no reply is owed. The owner of the retirement
/// exits at once. A later panic only logs and returns: the exit then comes from
/// the owner's reply flush or from its backstop, and exiting here would
/// suppress that reply. (It does not park the thread: it may be one of the two
/// runtime workers, and parking it could stall the very write that ends the
/// process.)
fn retire_as(context: &str, payload: &(dyn Any + Send), owner: bool) {
    let (policy_id, message) = attribution(payload);
    if owner {
        log_retirement(context, policy_id, &message);
        hosted_resident::exit_retired();
    }
    log_additional_panic(context, policy_id, &message);
}

/// A panic caught on a thread that owes no reply: in hosted-resident mode, fence
/// the server and retire (see [`retire_as`]). Elsewhere it does nothing, and the
/// caller keeps the reporting it had.
pub fn retire_background(context: &str, payload: &(dyn Any + Send)) {
    if hosted_resident::enabled() {
        retire_as(context, payload, mark_retiring());
    }
}

/// Retire from a background thread that unwinds without a caught payload, for
/// threads nobody joins. Dropped during unwinding it retires like
/// [`retire_background`]; dropped normally it does nothing.
pub struct RetireIfPanicking(pub &'static str);

impl Drop for RetireIfPanicking {
    fn drop(&mut self) {
        if std::thread::panicking() && hosted_resident::enabled() {
            let owner = mark_retiring();
            let message = "the thread panicked; see the panic hook output";
            if owner {
                log_retirement(self.0, None, message);
                hosted_resident::exit_retired();
            }
            log_additional_panic(self.0, None, message);
        }
    }
}

/// Exit once the retirement reply has been sent. See the module docs for why
/// this is after the flush.
pub struct RetireAfterReplyTransport<T> {
    inner: T,
}

impl<T> RetireAfterReplyTransport<T> {
    pub fn new(inner: T) -> Self {
        Self { inner }
    }
}

impl<T> Transport<RoleServer> for RetireAfterReplyTransport<T>
where
    T: Transport<RoleServer> + Send,
{
    type Error = T::Error;

    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleServer>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        let retire = is_retirement_reply(&item);
        // Responses, notifications and progress computed after the panic are
        // not written: the client must learn only that the server retired,
        // never an answer derived from untrusted state.
        let send = if !retire && retiring() {
            None
        } else {
            Some(self.inner.send(item))
        };
        async move {
            let Some(send) = send else {
                return Ok(());
            };
            // Even a failed write retires: the client is gone and the state is
            // still not trustworthy.
            let result = send.await;
            if retire {
                hosted_resident::exit_retired();
            }
            result
        }
    }

    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleServer>> {
        self.inner.receive().await
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.inner.close()
    }
}

/// The innermost transport layer, directly around the stdio transport: once
/// the server is retiring it writes nothing but the retirement reply.
///
/// [`RetireAfterReplyTransport`] checks before a message is handed down, but a
/// reply that passed that check can still queue on
/// `ResponseTimingTransport`'s delivery lock while the panic starts. This layer
/// checks again when the write actually starts. The inner `send` future of the
/// stdio transport is lazy (it takes the writer and writes only when polled),
/// and `ResponseTimingTransport` polls it only after it holds its delivery
/// lock, so the check below runs after the lock is held, immediately before the
/// bytes are written.
pub struct DropWhileRetiringTransport<T> {
    inner: T,
}

impl<T> DropWhileRetiringTransport<T> {
    pub fn new(inner: T) -> Self {
        Self { inner }
    }
}

impl<T> Transport<RoleServer> for DropWhileRetiringTransport<T>
where
    T: Transport<RoleServer> + Send,
{
    type Error = T::Error;

    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleServer>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        let retire = is_retirement_reply(&item);
        let send = self.inner.send(item);
        async move {
            if !retire && retiring() {
                return Ok(());
            }
            send.await
        }
    }

    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleServer>> {
        self.inner.receive().await
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.inner.close()
    }
}

/// A future that reports a panic from its polls instead of unwinding.
struct CatchUnwind<F>(Pin<Box<F>>);

impl<F: Future> Future for CatchUnwind<F> {
    type Output = Result<F::Output, Box<dyn Any + Send>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Unwind-safe: a panicked future is never polled again, and the caller
        // retires the process before any state it touched is read.
        match catch_unwind(AssertUnwindSafe(|| self.0.as_mut().poll(cx))) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(output)) => Poll::Ready(Ok(output)),
            Err(payload) => Poll::Ready(Err(payload)),
        }
    }
}

/// Wraps the MCP service so that, in hosted-resident mode, a panic in any
/// handler future becomes the typed retirement reply instead of silently ending
/// the task `rmcp` runs it on (which would leave the client waiting forever and
/// the server serving on). Outside the mode it delegates untouched.
pub struct RetireOnPanic<S>(pub S);

impl<S: Service<RoleServer>> Service<RoleServer> for RetireOnPanic<S> {
    async fn handle_request(
        &self,
        request: ClientRequest,
        context: RequestContext<RoleServer>,
    ) -> Result<ServerResult, ErrorData> {
        if !hosted_resident::enabled() {
            return self.0.handle_request(request, context).await;
        }
        if retiring() {
            return Err(server_retiring_error());
        }
        match CatchUnwind(Box::pin(self.0.handle_request(request, context))).await {
            Ok(result) => result,
            Err(payload) => Err(retiring_error("MCP request", payload.as_ref())),
        }
    }

    async fn handle_notification(
        &self,
        notification: ClientNotification,
        context: NotificationContext<RoleServer>,
    ) -> Result<(), ErrorData> {
        if !hosted_resident::enabled() {
            return self.0.handle_notification(notification, context).await;
        }
        if retiring() {
            return Ok(());
        }
        match CatchUnwind(Box::pin(self.0.handle_notification(notification, context))).await {
            Ok(result) => result,
            Err(payload) => {
                retire_background("MCP notification", payload.as_ref());
                Ok(())
            }
        }
    }

    fn get_info(&self) -> <RoleServer as rmcp::service::ServiceRole>::Info {
        self.0.get_info()
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [rmcp::model::ProtocolVersion]> {
        self.0.supported_protocol_versions()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    const CHILD: &str = "BIFROST_TEST_UNCONSUMED_PANIC_CHILD";
    const TEST: &str =
        "panic_retirement::tests::an_unconsumed_panic_token_retires_only_a_hosted_server";

    #[test]
    #[hardwon("#15242: a panic in a request task detached by cancellation never reached a caller")]
    fn an_unconsumed_panic_token_retires_only_a_hosted_server() {
        if std::env::var_os(CHILD).is_some() {
            hosted_resident::configure(true).expect("configure hosted mode");
            // Two panics race: the first catch owns the retirement, the second
            // is only logged and must not end the process before the owner's
            // reply could be written.
            let owner = catch_blocking("owner", || panic!("owner panic")).unwrap_err();
            let other = catch_blocking("other", || panic!("other panic")).unwrap_err();
            drop(other);
            println!("non-owner survived");
            // The detached task's output is dropped by the runtime; do the same.
            drop(owner);
            panic!("a hosted server must have exited before this point");
        }

        // Outside the mode the drop is inert and the payload is still there.
        let token = catch_blocking("parent", || panic!("parent panic")).unwrap_err();
        let (payload, owner) = token.take();
        assert_eq!(panic_payload_message(payload.as_ref()), "parent panic");
        assert!(!owner);
        drop(catch_blocking("parent", || panic!("unobserved")).unwrap_err());

        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", TEST, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .expect("run the hosted child");
        assert_eq!(
            output.status.code(),
            Some(hosted_resident::RETIRED_EXIT_CODE)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("non-owner survived"),
            "a non-owner must not end the process: {output:?}"
        );
    }
}
