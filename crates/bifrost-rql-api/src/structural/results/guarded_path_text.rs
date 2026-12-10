//! Text form of a guarded-path row, shared by every text surface (the generic
//! result text and the REPL) so distinct paths to one event read differently.

use super::{
    CodeQueryGuardedPath, CodeQueryRange, GuardedPathAlternatives, GuardedPathArm,
    GuardedPathCollapsedBranch, GuardedPathGuard, GuardedPathMayPriorEvent,
};
use std::borrow::Cow;

/// Renders the guarded-path fields that distinguish paths to one event, using
/// the JSON field names. Empty fields are omitted and vectors keep row order.
/// Every line is indented two spaces; the caller prints the header line.
/// `escape` is applied to every piece of text taken from the row (file names,
/// source text, details), so a terminal can neutralize control characters
/// while a plain-text surface passes text through unchanged.
pub fn render_guarded_path_details(
    out: &mut String,
    value: &CodeQueryGuardedPath,
    escape: &dyn Fn(&str) -> Cow<'_, str>,
) {
    let text = Text { escape };
    text.event(out, value);
    text.section(
        out,
        "collapsed_branches",
        &value.collapsed_branches,
        |branch| text.collapsed(branch),
    );
    text.section(out, "guards", &value.guards, |guard| text.guard(guard));
    text.section(out, "calls", &value.calls, |frame| {
        let mut line = format!(
            "{} {} -> {} [{}]",
            frame.depth,
            text.site(Some(&frame.call_site.file), frame.call_site.range),
            text.esc(&frame.callee.name),
            frame.async_mode.label(),
        );
        for binding in &frame.bindings {
            line.push_str(&format!(
                " {}={}",
                text.esc(&binding.formal),
                binding
                    .actual
                    .as_deref()
                    .map_or(Cow::Borrowed("?"), text.escape),
            ));
        }
        line
    });
    text.section(out, "prior", &value.prior, |prior| {
        format!(
            "{} {} {}{} [{}]",
            prior.kind.label(),
            text.site(prior.file.as_deref(), prior.range),
            text.esc(prior.target_or_place.as_deref().unwrap_or("?")),
            prior
                .scc_id
                .map_or_else(String::new, |scc| format!(" scc {scc}")),
            json_label(&prior.ordering),
        )
    });
    text.section(out, "may_prior", &value.may_prior, |event| {
        text.event_line(event)
    });
    text.alternatives(out, &value.alternatives);
    match value.route_count {
        0 | 1 => {}
        u64::MAX => out.push_str(&format!("  route_count: at least {}\n", u64::MAX)),
        count => out.push_str(&format!("  route_count: {count}\n")),
    }
    text.section(out, "held", &value.held, |held| {
        let mut line = format!(
            "{} acquired at {} [{}; {}]",
            text.esc(held.binding_name.as_deref().unwrap_or(&held.place_id)),
            text.site(Some(&held.acquired_at.file), held.acquired_at.range),
            json_label(&held.status),
            json_label(&held.proof_basis),
        );
        if let Some(detail) = &held.detail {
            line.push_str(&format!(" {}", text.esc(detail)));
        }
        line
    });
    out.push_str(&format!(
        "  continuation: {} [{}]",
        value.continuation.kind.label(),
        if value.continuation.complete {
            "complete"
        } else {
            "partial"
        },
    ));
    if value.continuation.file.is_some() || value.continuation.range.is_some() {
        out.push_str(&format!(
            " at {}",
            text.site(value.continuation.file.as_deref(), value.continuation.range)
        ));
    }
    if let Some(detail) = &value.continuation.detail {
        out.push_str(&format!(" {}", text.esc(detail)));
    }
    out.push('\n');
    text.section(out, "open", &value.open, |open| {
        format!(
            "{} at {} {}",
            json_label(&open.kind),
            text.site(open.file.as_deref(), open.range),
            text.esc(&open.detail),
        )
    });
}

/// Renders a route condition: the shared `guards` conjunction and the folded
/// `alternatives`, whose arms carry the route-specific guards, in the same
/// form as `render_guarded_path_details`. Other row kinds that carry these
/// fields (contract cases) use it so their conditions read the same way.
pub fn render_guarded_conditions(
    out: &mut String,
    guards: &[GuardedPathGuard],
    alternatives: &[GuardedPathAlternatives],
    escape: &dyn Fn(&str) -> Cow<'_, str>,
) {
    let text = Text { escape };
    text.section(out, "guards", guards, |guard| text.guard(guard));
    text.alternatives(out, alternatives);
}

/// The serialized name of a field-less enum, so the text uses the JSON names.
fn json_label(value: &impl serde::Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(label)) => label,
        other => panic!("guarded path enum must serialize as a string: {other:?}"),
    }
}

struct Text<'a> {
    escape: &'a dyn Fn(&str) -> Cow<'_, str>,
}

impl Text<'_> {
    fn esc(&self, text: &str) -> String {
        (self.escape)(text).into_owned()
    }

    fn site(&self, file: Option<&str>, range: Option<CodeQueryRange>) -> String {
        let mut text = self.esc(file.unwrap_or("<unknown location>"));
        if let Some(range) = range {
            text.push_str(&format!(":{}:{}", range.start_line, range.start_column));
        }
        text
    }

    fn guard(&self, guard: &GuardedPathGuard) -> String {
        let mut line = json_label(&guard.kind);
        if let Some(polarity) = guard.polarity {
            line.push_str(&format!(" {polarity}"));
        }
        line.push_str(&format!(
            " at {}",
            self.site(guard.file.as_deref(), guard.range)
        ));
        if let Some(normalized) = &guard.normalized {
            line.push_str(&format!(" `{}`", self.esc(normalized)));
        }
        if let Some(pattern) = &guard.pattern_text {
            line.push_str(&format!(" pattern `{}`", self.esc(pattern)));
        }
        line
    }

    fn event_line(&self, event: &GuardedPathMayPriorEvent) -> String {
        format!(
            "{} {} {}",
            event.kind.label(),
            self.site(event.file.as_deref(), event.range),
            self.esc(event.target_or_place.as_deref().unwrap_or("?")),
        )
    }

    fn collapsed(&self, branch: &GuardedPathCollapsedBranch) -> String {
        self.site(branch.file.as_deref(), Some(branch.range))
    }

    fn section<T>(&self, out: &mut String, name: &str, rows: &[T], line: impl Fn(&T) -> String) {
        if rows.is_empty() {
            return;
        }
        out.push_str(&format!("  {name}:\n"));
        for row in rows {
            out.push_str(&format!("    {}\n", line(row)));
        }
    }

    /// The guarded event's own fields, omitting the ones it does not carry.
    fn event(&self, out: &mut String, value: &CodeQueryGuardedPath) {
        let event = &value.event;
        let mut fields = Vec::new();
        if let Some(target) = &event.target_or_place {
            fields.push(format!("target={}", self.esc(target)));
        }
        if !event.operands.is_empty() {
            let operands: Vec<_> = event.operands.iter().map(|o| self.esc(o)).collect();
            fields.push(format!("operands=[{}]", operands.join(", ")));
        }
        if let Some(mode) = &event.async_mode {
            fields.push(format!("async_mode={}", mode.label()));
        }
        if let Some(certainty) = &event.raise_certainty {
            fields.push(format!("raise_certainty={}", certainty.label()));
        }
        if let Some(gate) = &event.cfg_gate {
            fields.push(format!("cfg_gate={}", self.esc(gate)));
        }
        if let Some(origin) = &event.exit_or_panic_origin {
            fields.push(format!("exit_or_panic_origin={}", self.esc(origin)));
        }
        if !fields.is_empty() {
            out.push_str(&format!("  event: {}\n", fields.join(" ")));
        }
    }

    /// Walks folded decisions with an explicit stack so nesting depth cannot
    /// overflow the call stack. Arms print in row order.
    fn alternatives(&self, out: &mut String, alternatives: &[GuardedPathAlternatives]) {
        enum Item<'a> {
            Decision(&'a GuardedPathAlternatives, usize),
            Arm(&'a GuardedPathArm, usize, usize),
        }
        if alternatives.is_empty() {
            return;
        }
        out.push_str("  alternatives:\n");
        let mut stack: Vec<Item> = alternatives
            .iter()
            .rev()
            .map(|decision| Item::Decision(decision, 4))
            .collect();
        while let Some(item) = stack.pop() {
            match item {
                Item::Decision(decision, indent) => {
                    out.push_str(&format!(
                        "{:indent$}branch {}",
                        "",
                        self.site(decision.file.as_deref(), Some(decision.branch)),
                    ));
                    if let Some(join) = decision.join {
                        out.push_str(&format!(
                            " join {}",
                            self.site(decision.file.as_deref(), Some(join))
                        ));
                    }
                    out.push_str(&format!(
                        " after_guard {} ({} arms)\n",
                        decision.after_guard,
                        decision.arms.len()
                    ));
                    for (number, arm) in decision.arms.iter().enumerate().rev() {
                        stack.push(Item::Arm(arm, number + 1, indent + 2));
                    }
                }
                Item::Arm(arm, number, indent) => {
                    out.push_str(&format!("{:indent$}arm {number}:\n", ""));
                    let inner = indent + 2;
                    for guard in &arm.guards {
                        out.push_str(&format!("{:inner$}guard {}\n", "", self.guard(guard)));
                    }
                    for event in &arm.events {
                        out.push_str(&format!("{:inner$}event {}\n", "", self.event_line(event)));
                    }
                    for branch in &arm.collapsed_branches {
                        out.push_str(&format!(
                            "{:inner$}collapsed {}\n",
                            "",
                            self.collapsed(branch)
                        ));
                    }
                    for decision in arm.alternatives.iter().rev() {
                        stack.push(Item::Decision(decision, inner));
                    }
                }
            }
        }
    }
}
