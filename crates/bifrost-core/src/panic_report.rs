//! Turn a panic that crossed a thread or task boundary into a reported error.
//!
//! Analysis runs on threads the caller does not own: one build thread per
//! language, a rayon pool per language adapter, background index warms. A panic
//! on one of those threads is a failure of the request that started the work,
//! and the request must say so. The two ways that goes wrong are both silent:
//! a join whose `Err` payload is dropped ("index build thread panicked" with no
//! message), and a process that unwinds out of `main` with nothing on the
//! contract's own output channel.
//!
//! The helpers here keep the panic's own message. [`reported_panic`] wraps a
//! payload a join already produced; [`report_panics`] runs work that may panic
//! and returns the same report instead of unwinding. Neither hides the panic:
//! the process panic hook has already written the original message and location
//! to stderr, and the returned error names the boundary that observed it.

use crate::analyzer::ProjectFile;
use crate::path_utils::rel_path_string;
use std::any::Any;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

/// The payload of a panic that says what was being analyzed when it happened.
///
/// It crosses worker, flight and request boundaries unchanged, so the boundary
/// that finally reports the panic can name the file and the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributedPanic {
    pub policy_id: Option<String>,
    /// Workspace-relative path with `/` separators.
    pub file: Option<String>,
    /// The panic's own message.
    pub message: String,
}

impl AttributedPanic {
    /// Take the attribution a payload already has, or start with none.
    pub fn from_payload(payload: Box<dyn Any + Send>) -> Self {
        match payload.downcast::<Self>() {
            Ok(attributed) => *attributed,
            Err(payload) => Self {
                policy_id: None,
                file: None,
                message: panic_payload_message(payload.as_ref()),
            },
        }
    }

    /// The panic's message and its file, for a report that has a separate
    /// field for the policy.
    pub fn message_with_file(&self) -> String {
        match &self.file {
            Some(file) => format!("{} (while analyzing `{file}`)", self.message),
            None => self.message.clone(),
        }
    }
}

impl fmt::Display for AttributedPanic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(policy_id) = &self.policy_id {
            write!(formatter, "policy `{policy_id}` panicked: ")?;
        }
        formatter.write_str(&self.message_with_file())
    }
}

/// What a panic is attributed to.
#[derive(Debug, Clone, Copy)]
pub enum PanicSubject<'a> {
    Policy(&'a str),
    File(&'a ProjectFile),
}

/// Run `work`. If it panics, add `subject` to the panic and let it continue.
///
/// The innermost subject of each kind wins, because it is the closest to the
/// failure. The payload is re-raised at once, so nothing observes the state the
/// unwind left behind, and `resume_unwind` does not run the panic hook again.
pub fn attribute_panics<T>(subject: PanicSubject<'_>, work: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(work)).unwrap_or_else(|payload| {
        let mut panic = AttributedPanic::from_payload(payload);
        match subject {
            PanicSubject::Policy(policy_id) => {
                panic.policy_id.get_or_insert_with(|| policy_id.to_owned());
            }
            PanicSubject::File(file) => {
                panic.file.get_or_insert_with(|| rel_path_string(file));
            }
        }
        resume_unwind(Box::new(panic))
    })
}

/// A panic observed at a boundary, with the panic's own message preserved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportedPanic {
    context: String,
    message: String,
}

impl ReportedPanic {
    /// What the boundary was doing, for example `index build thread`.
    pub fn context(&self) -> &str {
        &self.context
    }

    /// The panic's own message.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for ReportedPanic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} panicked: {}", self.context, self.message)
    }
}

impl std::error::Error for ReportedPanic {}

/// The message a panic payload carries.
///
/// `panic!` produces a `&'static str` payload for a literal and a `String` for
/// a formatted message. [`AttributedPanic`] adds the file and the policy;
/// other typed payloads have no message to show.
pub fn panic_payload_message(payload: &(dyn Any + Send)) -> String {
    if let Some(attributed) = payload.downcast_ref::<AttributedPanic>() {
        attributed.to_string()
    } else if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_string()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

/// Report the payload a join or a `catch_unwind` produced.
pub fn reported_panic(context: impl Into<String>, payload: Box<dyn Any + Send>) -> ReportedPanic {
    ReportedPanic {
        context: context.into(),
        message: panic_payload_message(payload.as_ref()),
    }
}

/// Run `work`, converting a panic into a [`ReportedPanic`] that names
/// `context` and carries the panic's message.
///
/// For a boundary that must report a failure rather than unwind through its
/// caller: a one-shot CLI that owes its caller an answer on stdout, an MCP
/// request that owes its client a result. Callers that can simply propagate
/// should propagate; `std::panic::resume_unwind` keeps the original payload and
/// is the right tool wherever the panic can continue upward.
pub fn report_panics<T>(
    context: impl Into<String>,
    work: impl FnOnce() -> T,
) -> Result<T, ReportedPanic> {
    catch_unwind(AssertUnwindSafe(work)).map_err(|payload| reported_panic(context, payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("877482cd4cc7: a worker panic crossing the report boundary lost its message")]
    fn a_panicking_task_is_reported_with_its_own_message() {
        let reported = report_panics("analysis worker", || {
            panic!("placement boundary gap must name a root scope: site 1743");
        })
        .expect_err("a panicking task must be reported as a failure");

        assert_eq!(reported.context(), "analysis worker");
        assert_eq!(
            reported.message(),
            "placement boundary gap must name a root scope: site 1743"
        );
        assert_eq!(
            reported.to_string(),
            "analysis worker panicked: placement boundary gap must name a root scope: site 1743"
        );
    }

    #[test]
    #[hardwon("877482cd4cc7: a joined worker panic lost the builder's message")]
    fn a_joined_thread_panic_keeps_the_workers_message() {
        let worker = std::thread::spawn(|| panic!("injected worker panic {}", 7));
        let payload = worker.join().expect_err("the worker panics");

        let reported = reported_panic("index build thread", payload);

        assert_eq!(reported.message(), "injected worker panic 7");
        assert_eq!(
            reported.to_string(),
            "index build thread panicked: injected worker panic 7"
        );
    }

    #[test]
    #[hardwon("#2359: non-string panic payloads were reported without a useful message")]
    fn a_payload_without_a_message_is_named_as_such() {
        let reported = report_panics("analysis worker", || std::panic::panic_any(7u32))
            .expect_err("a panicking task must be reported as a failure");

        assert_eq!(reported.message(), "non-string panic payload");
    }

    #[test]
    fn nested_attribution_keeps_the_innermost_subject_of_each_kind() {
        let root = std::env::temp_dir();
        let inner = ProjectFile::new(root.clone(), "src/inner.rs");
        let outer = ProjectFile::new(root, "src/outer.rs");
        let payload = catch_unwind(AssertUnwindSafe(|| {
            attribute_panics(PanicSubject::Policy("outer"), || {
                attribute_panics(PanicSubject::Policy("inner"), || {
                    attribute_panics(PanicSubject::File(&outer), || {
                        attribute_panics(PanicSubject::File(&inner), || panic!("deep {}", 7))
                    })
                })
            })
        }))
        .expect_err("attribution must not stop the panic");

        assert_eq!(
            panic_payload_message(payload.as_ref()),
            "policy `inner` panicked: deep 7 (while analyzing `src/inner.rs`)"
        );
        assert_eq!(
            AttributedPanic::from_payload(payload),
            AttributedPanic {
                policy_id: Some("inner".to_owned()),
                file: Some("src/inner.rs".to_owned()),
                message: "deep 7".to_owned(),
            }
        );
    }
}
