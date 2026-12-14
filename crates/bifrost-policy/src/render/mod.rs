//! Bounded renderers for the canonical policy report document.
//!
//! Renderers in this module deliberately accept only [`PolicyReportDocument`].
//! Query rows and adapter-owned solver values must first pass through the
//! evaluator and report builder, which keeps all output formats on the same
//! canonical contract.

mod human;
#[cfg(test)]
mod human_contract_tests;
#[cfg(test)]
mod human_final_contract_tests;
mod sarif;
#[cfg(test)]
mod sarif_contract_tests;

use std::fmt;
use std::io::{self, Write};

use serde::Serialize;
use serde_json::error::Category;
use serde_json::ser::{CharEscape, Formatter};

use super::PolicyReportDocument;

pub use brokk_bifrost_policy_api::{
    EscapedTerminalText, escape_single_line, escape_terminal_text, is_bidi_control,
    push_terminal_safe_char,
};
pub use human::{HumanRenderColor, HumanRenderDetail, HumanRenderOptions, write_policy_human};
pub use sarif::{SarifToolIdentity, write_policy_sarif, write_policy_sarif_for_outcome};

/// A policy report could not be rendered or written.
#[derive(Debug)]
pub enum PolicyRenderError {
    /// The report uses a schema version this renderer does not implement.
    UnsupportedSchemaVersion { actual: u32 },
    /// The next encoded write would exceed the configured output bound.
    SerializedReportLimit { max_serialized_bytes: usize },
    /// A canonical model value could not be encoded.
    Serialization(serde_json::Error),
    /// A renderer observed a relationship forbidden by canonical construction.
    InvalidCanonicalReport { detail: &'static str },
    /// The destination rejected an otherwise valid encoded report.
    Output(io::Error),
}

impl fmt::Display for PolicyRenderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { actual } => write!(
                formatter,
                "policy report schema version {actual} is not supported by this renderer"
            ),
            Self::SerializedReportLimit {
                max_serialized_bytes,
            } => write!(
                formatter,
                "serialized policy report exceeds the {max_serialized_bytes}-byte output limit"
            ),
            Self::Serialization(error) => {
                write!(formatter, "policy report encoding failed: {error}")
            }
            Self::InvalidCanonicalReport { detail } => {
                write!(formatter, "invalid canonical policy report: {detail}")
            }
            Self::Output(error) => write!(formatter, "policy report output failed: {error}"),
        }
    }
}

impl std::error::Error for PolicyRenderError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Serialization(error) => Some(error),
            Self::Output(error) => Some(error),
            Self::UnsupportedSchemaVersion { .. }
            | Self::SerializedReportLimit { .. }
            | Self::InvalidCanonicalReport { .. } => None,
        }
    }
}

/// Write the exact canonical report model as compact, deterministic JSON.
///
/// Control and bidirectional-control characters are always represented with
/// explicit `\\uXXXX` escapes. Serialization streams directly into the
/// bounded destination and never materializes a `serde_json::Value` or an
/// encoded report string.
pub fn write_policy_json<W: Write>(
    report: &PolicyReportDocument,
    output: W,
    max_serialized_bytes: usize,
) -> Result<u64, PolicyRenderError> {
    ensure_supported_schema(report)?;
    write_canonical_json(report, output, max_serialized_bytes)
}

pub(crate) fn write_canonical_json<T: Serialize, W: Write>(
    value: &T,
    output: W,
    max_serialized_bytes: usize,
) -> Result<u64, PolicyRenderError> {
    let mut output = BoundedWriter::new(output, max_serialized_bytes);
    let serialized = {
        let mut serializer =
            serde_json::Serializer::with_formatter(&mut output, CanonicalJsonFormatter);
        value.serialize(&mut serializer)
    };
    if let Err(error) = serialized {
        if output.limit_exceeded() {
            return Err(PolicyRenderError::SerializedReportLimit {
                max_serialized_bytes,
            });
        }
        return Err(map_json_error(error));
    }
    output.flush().map_err(map_io_error)?;
    Ok(output.bytes_written())
}

pub(crate) fn ensure_supported_schema(
    report: &PolicyReportDocument,
) -> Result<(), PolicyRenderError> {
    if report.schema_version() != PolicyReportDocument::SCHEMA_VERSION {
        return Err(PolicyRenderError::UnsupportedSchemaVersion {
            actual: report.schema_version(),
        });
    }
    Ok(())
}

/// A writer that refuses an entire next write before it can cross its bound.
///
/// The byte count is the encoded byte count seen by the destination. In
/// particular, JSON and SARIF count bytes after string escaping.
pub(crate) struct BoundedWriter<W> {
    inner: W,
    max_serialized_bytes: usize,
    bytes_written: usize,
    limit_exceeded: bool,
}

impl<W> BoundedWriter<W> {
    pub(crate) const fn new(inner: W, max_serialized_bytes: usize) -> Self {
        Self {
            inner,
            max_serialized_bytes,
            bytes_written: 0,
            limit_exceeded: false,
        }
    }

    pub(crate) fn bytes_written(&self) -> u64 {
        u64::try_from(self.bytes_written).unwrap_or(u64::MAX)
    }

    pub(crate) const fn limit_exceeded(&self) -> bool {
        self.limit_exceeded
    }

    fn preflight(&mut self, byte_count: usize) -> io::Result<usize> {
        match self
            .bytes_written
            .checked_add(byte_count)
            .filter(|next| *next <= self.max_serialized_bytes)
        {
            Some(next) => Ok(next),
            None => {
                self.limit_exceeded = true;
                Err(serialized_limit_error(self.max_serialized_bytes))
            }
        }
    }
}

impl<W: Write> Write for BoundedWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let next = self.preflight(bytes.len())?;
        let written = self.inner.write(bytes)?;
        debug_assert!(written <= bytes.len());
        self.bytes_written = if written == bytes.len() {
            next
        } else {
            self.bytes_written.saturating_add(written)
        };
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.preflight(bytes.len())?;
        let mut remaining = bytes;
        while !remaining.is_empty() {
            match self.inner.write(remaining) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(written) => {
                    self.bytes_written = self.bytes_written.saturating_add(written);
                    remaining = &remaining[written..];
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
struct SerializedLimitMarker {
    max_serialized_bytes: usize,
}

impl fmt::Display for SerializedLimitMarker {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "serialized report exceeds {} bytes",
            self.max_serialized_bytes
        )
    }
}

impl std::error::Error for SerializedLimitMarker {}

fn serialized_limit_error(max_serialized_bytes: usize) -> io::Error {
    io::Error::other(SerializedLimitMarker {
        max_serialized_bytes,
    })
}

pub(crate) fn map_io_error(error: io::Error) -> PolicyRenderError {
    if let Some(marker) = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<SerializedLimitMarker>())
    {
        PolicyRenderError::SerializedReportLimit {
            max_serialized_bytes: marker.max_serialized_bytes,
        }
    } else {
        PolicyRenderError::Output(error)
    }
}

fn map_json_error(error: serde_json::Error) -> PolicyRenderError {
    if error.classify() == Category::Io {
        PolicyRenderError::Output(error.into())
    } else {
        PolicyRenderError::Serialization(error)
    }
}

/// Compact JSON with explicit escapes for every terminal-control character.
pub(crate) struct CanonicalJsonFormatter;

impl Formatter for CanonicalJsonFormatter {
    fn write_string_fragment<W>(&mut self, writer: &mut W, fragment: &str) -> io::Result<()>
    where
        W: ?Sized + Write,
    {
        let mut run_start = 0;
        for (index, character) in fragment.char_indices() {
            if should_escape_text_character(character) {
                writer.write_all(&fragment.as_bytes()[run_start..index])?;
                write_json_unicode_escape(writer, character)?;
                run_start = index + character.len_utf8();
            }
        }
        writer.write_all(&fragment.as_bytes()[run_start..])
    }

    fn write_char_escape<W>(&mut self, writer: &mut W, escape: CharEscape) -> io::Result<()>
    where
        W: ?Sized + Write,
    {
        match escape {
            CharEscape::Quote => writer.write_all(br#"\""#),
            CharEscape::ReverseSolidus => writer.write_all(br#"\\"#),
            CharEscape::Solidus => writer.write_all(br#"\/"#),
            CharEscape::Backspace => writer.write_all(br"\u0008"),
            CharEscape::FormFeed => writer.write_all(br"\u000C"),
            CharEscape::LineFeed => writer.write_all(br"\u000A"),
            CharEscape::CarriageReturn => writer.write_all(br"\u000D"),
            CharEscape::Tab => writer.write_all(br"\u0009"),
            CharEscape::AsciiControl(byte) => write_json_u16_escape(writer, u16::from(byte)),
        }
    }
}

fn write_json_unicode_escape<W: Write + ?Sized>(writer: &mut W, character: char) -> io::Result<()> {
    let value = u16::try_from(u32::from(character))
        .expect("escaped control and bidi characters are in the BMP");
    write_json_u16_escape(writer, value)
}

fn write_json_u16_escape<W: Write + ?Sized>(writer: &mut W, value: u16) -> io::Result<()> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let bytes = [
        b'\\',
        b'u',
        HEX[usize::from((value >> 12) & 0xF)],
        HEX[usize::from((value >> 8) & 0xF)],
        HEX[usize::from((value >> 4) & 0xF)],
        HEX[usize::from(value & 0xF)],
    ];
    writer.write_all(&bytes)
}

pub(crate) fn should_escape_text_character(character: char) -> bool {
    character.is_control() || is_bidi_control(character)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::{
        CatalogRegistryLimits, DefaultPolicyEvaluator, PolicyBudget, PolicyEvaluationContext,
        PolicyEvaluator, PolicyRegistry, PolicyRegistryLimits, PolicyReportDiagnostic,
        PolicyReportDiagnosticCode, PolicyRuleDescriptor, PolicyRunCompletion,
        PolicySelectionProvenance, PolicySourceIdentity, TaintCatalogRegistry,
        UnavailablePolicyCapability,
    };
    use brokk_bifrost_analysis::CancellationToken;
    use brokk_bifrost_analysis::analyzer::{Language, ProjectFile, TestProject};
    use brokk_bifrost_js_ts_analysis::TypescriptAnalyzer;
    use brokk_bifrost_test_macros::hardwon;

    fn evaluated_report(
        policy_source: &str,
        source: &str,
        cancellation: Option<&CancellationToken>,
    ) -> PolicyReportDocument {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical root");
        ProjectFile::new(root.clone(), "app.ts")
            .write(source)
            .expect("write source");
        let analyzer =
            TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));

        let catalogs = Arc::new(TaintCatalogRegistry::new_without_workspace(
            CatalogRegistryLimits::default(),
        ));
        let mut registry =
            PolicyRegistry::new_without_workspace(catalogs, PolicyRegistryLimits::default());
        registry
            .register_policy_bytes(
                PolicySourceIdentity::new("test:render-policy"),
                policy_source.as_bytes(),
            )
            .expect("valid policy");
        let policy = registry.policies().next().expect("one policy");
        let descriptor = PolicyRuleDescriptor::from_loaded(policy);
        let run = DefaultPolicyEvaluator::new()
            .evaluate(
                policy,
                &PolicyEvaluationContext {
                    acceptance_hint: None,
                    analyzer: &analyzer,
                    workspace: None,
                    flow_state: &brokk_bifrost_flow::FlowWorkspaceState::new(),
                    root_memo: None,
                    cancellation,
                    cvss_overlays: &[],
                    organizational_risk: &[],
                    incremental: None,
                    identifier_typos: None,
                },
                &mut PolicyBudget::default(),
            )
            .expect("policy evaluation");
        PolicyReportDocument::try_new(vec![descriptor], vec![run], Vec::new(), false, 0, None)
            .expect("canonical report")
    }

    const MATCHING_POLICY: &str = r#"(policy
      :schema-version 1
      :id "test.render"
      :name "Render"
      :message "Avoid target"
      :severity warning
      :analysis (analysis :type match :selector
        (rql :schema-version 1 (language typescript (function :name "target")))))"#;

    fn report_with_run_completion(completion: PolicyRunCompletion) -> PolicyReportDocument {
        crate::test_support::report_with_run_completion(
            "test:render-completion",
            MATCHING_POLICY,
            completion,
        )
    }

    #[test]
    fn gap_sites_render_in_json_human_and_sarif() {
        use brokk_bifrost_policy_api::{InconclusiveScope, PolicyGapLocation, PolicyGapSite};
        let reason = brokk_bifrost_policy_api::PolicyIncompleteReason::PartialDiscovery;
        let items = vec![
            PolicyGapSite::Run {
                reason,
                cause: "unplaced".into(),
                occurrences: 1,
            },
            PolicyGapSite::Site {
                reason,
                file: "src/é.rs".into(),
                location: Some(PolicyGapLocation {
                    callable: Some("C.f".into()),
                    start_line: Some(2),
                    end_line: Some(3),
                }),
                cause: "missing".into(),
                occurrences: 2,
            },
        ];
        let completion = PolicyRunCompletion::inconclusive_with_gap_sites(
            vec![reason],
            InconclusiveScope::Run,
            items,
            4,
        )
        .unwrap();
        let report = report_with_run_completion(completion);
        let mut json = Vec::new();
        write_policy_json(&report, &mut json, usize::MAX).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&json).unwrap();
        let gap = &json["runs"][0]["completion"]["gap_sites"];
        assert_eq!(gap["omitted_count"], 4);
        assert_eq!(gap["items"][1]["occurrences"], 2);
        let mut human = Vec::new();
        write_policy_human(
            &report,
            &HumanRenderOptions::default(),
            &mut human,
            usize::MAX,
        )
        .unwrap();
        let human = String::from_utf8(human).unwrap();
        assert!(human.contains("src/é.rs:2-3 [C.f]: partial_discovery: missing x2"));
        assert!(human.contains("... and 4 more gap observations omitted"));
        let mut sarif = Vec::new();
        write_policy_sarif(
            &report,
            &SarifToolIdentity::default(),
            &mut sarif,
            usize::MAX,
        )
        .unwrap();
        let sarif = String::from_utf8(sarif).unwrap();
        assert_eq!(sarif.matches("\"omitted_count\":4").count(), 2);
    }

    /// The `ProvenBySummary` tier (#1916) must stay distinct and visible in both
    /// renderers, never collapsed into `complete`.
    #[test]
    #[hardwon(
        "#1916: summary-proven policy runs must remain visibly non-exhaustive in human and SARIF reports"
    )]
    fn issue_1916_proven_by_summary_renders_distinctly_in_human_and_sarif() {
        let report = report_with_run_completion(PolicyRunCompletion::ProvenBySummary);

        let mut human = Vec::new();
        write_policy_human(
            &report,
            &HumanRenderOptions::default(),
            &mut human,
            usize::MAX,
        )
        .unwrap();
        let human = String::from_utf8(human).unwrap();
        assert!(
            human.contains("proven by summary (precise via authored models, not exhaustive"),
            "the per-run line must name the tier:\n{human}"
        );
        assert!(
            human.starts_with("0 findings | Analysis incomplete\n\nFindings\n"),
            "the report header must preserve non-exhaustive analysis:\n{human}"
        );
        assert!(
            human.contains("\nAnalysis warnings\n  test.render: proven by summary"),
            "the analysis warning must identify the summary-backed run:\n{human}"
        );
        assert!(
            !human.contains("Analysis complete"),
            "a summary-backed run must not be presented as exhaustive:\n{human}"
        );

        let mut sarif = Vec::new();
        write_policy_sarif(
            &report,
            &SarifToolIdentity::default(),
            &mut sarif,
            usize::MAX,
        )
        .unwrap();
        let sarif = String::from_utf8(sarif).unwrap();
        assert!(
            sarif.contains("BIFROST_POLICY_PROVEN_BY_SUMMARY"),
            "SARIF must emit a distinct completion notification:\n{sarif}"
        );
        assert!(
            sarif.contains("\"executionSuccessful\":true"),
            "a reliable summary-backed run reports a successful invocation:\n{sarif}"
        );
        assert!(
            !sarif.contains("authoredArmClosures"),
            "a synthetic run with no recorded closure must omit the property:\n{sarif}"
        );
    }

    #[test]
    fn capability_gated_policy_renders_as_not_run_in_human_and_sarif() {
        let report = report_with_run_completion(PolicyRunCompletion::NotRun {
            unavailable_capabilities: vec![UnavailablePolicyCapability {
                label: "python-declaration-models".to_owned(),
                reason: "the active semantic snapshot does not publish a complete Python declaration surface"
                    .to_owned(),
            }],
            selected_by: PolicySelectionProvenance::ExplicitPolicyId,
        });

        let mut concise = Vec::new();
        write_policy_human(
            &report,
            &HumanRenderOptions::default(),
            &mut concise,
            usize::MAX,
        )
        .unwrap();
        let concise = String::from_utf8(concise).unwrap();
        assert!(
            concise.contains("Policies not run\npolicy test.render (Render): not run"),
            "{concise}"
        );
        assert!(concise.contains("python-declaration-models:"), "{concise}");
        assert!(
            concise.contains("Analysis warnings\n  None."),
            "not-run belongs in its own section, not the warning section:\n{concise}"
        );

        let mut human = Vec::new();
        write_policy_human(
            &report,
            &HumanRenderOptions::new(HumanRenderDetail::Verbose, HumanRenderColor::Plain),
            &mut human,
            usize::MAX,
        )
        .unwrap();
        let human = String::from_utf8(human).unwrap();
        assert!(
            human.contains("Policies not run\npolicy test.render (Render): not run"),
            "{human}"
        );
        assert!(human.contains("1 not-run policy run"), "{human}");
        assert!(human.contains("selected by explicit policy ID"), "{human}");
        assert!(human.contains("python-declaration-models:"), "{human}");
        assert!(
            !human.contains("Analysis warnings\n  test.render:"),
            "{human}"
        );

        let mut sarif = Vec::new();
        write_policy_sarif(
            &report,
            &SarifToolIdentity::default(),
            &mut sarif,
            usize::MAX,
        )
        .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&sarif).unwrap();
        let notification = value["runs"][0]["invocations"][0]["toolExecutionNotifications"]
            .as_array()
            .expect("execution notifications")
            .iter()
            .find(|notification| notification["descriptor"]["id"] == "BIFROST_POLICY_NOT_RUN")
            .expect("not-run notification");
        assert_eq!(notification["level"], "note", "{notification}");
        assert_eq!(
            notification["properties"]["bifrost.completion"]["type"], "not_run",
            "{notification}"
        );
    }

    #[test]
    #[hardwon(
        "92fd71e09f01: rendered policy output lost the identity of the authored summary that closed a dispatch arm"
    )]
    fn authored_arm_closure_renders_in_human_and_sarif() {
        use crate::{PolicyAnalysisType, PolicyRun, PolicyWorkReport};

        let catalogs = Arc::new(TaintCatalogRegistry::new_without_workspace(
            CatalogRegistryLimits::default(),
        ));
        let mut registry =
            PolicyRegistry::new_without_workspace(catalogs, PolicyRegistryLimits::default());
        registry
            .register_policy_bytes(
                PolicySourceIdentity::new("test:render-authored-arm-closure"),
                MATCHING_POLICY.as_bytes(),
            )
            .expect("valid policy");
        let policy = registry.policies().next().expect("one policy");
        let descriptor = PolicyRuleDescriptor::from_loaded(policy);
        let mut run = PolicyRun::try_new(
            None,
            policy.definition().metadata.id.clone(),
            policy.semantic_hash(),
            PolicyAnalysisType::Match,
            PolicyRunCompletion::ProvenBySummary,
            Vec::new(),
            Vec::new(),
            false,
            PolicyWorkReport::default(),
            &PolicyBudget::default(),
        )
        .expect("synthetic run");
        run.set_authored_arm_closures(vec![
            crate::AuthoredArmClosureEvidence::try_new(
                "test.pack#summary.decode",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                1,
            )
            .unwrap(),
        ]);
        let report =
            PolicyReportDocument::try_new(vec![descriptor], vec![run], Vec::new(), false, 0, None)
                .expect("report with authored-arm-closure evidence");

        let mut human = Vec::new();
        write_policy_human(
            &report,
            &HumanRenderOptions::default(),
            &mut human,
            usize::MAX,
        )
        .unwrap();
        let human = String::from_utf8(human).unwrap();
        assert!(
            human.contains("authored arm closure model test.pack#summary.decode"),
            "human output must name the authored claim:\n{human}"
        );

        let mut sarif = Vec::new();
        write_policy_sarif(
            &report,
            &SarifToolIdentity::default(),
            &mut sarif,
            usize::MAX,
        )
        .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&sarif).unwrap();
        let closures = &value["runs"][0]["invocations"][0]["toolExecutionNotifications"]
            .as_array()
            .expect("completion notifications")
            .iter()
            .find(|notification| {
                notification["descriptor"]["id"] == "BIFROST_POLICY_PROVEN_BY_SUMMARY"
            })
            .expect("proven-by-summary notification")["properties"]["bifrost.authoredArmClosures"];
        assert_eq!(closures[0]["model"], "test.pack#summary.decode", "{value}");
        assert_eq!(closures[0]["contract_version"], 1, "{value}");
    }

    fn diagnostic_report(source: &str) -> PolicyReportDocument {
        let diagnostic = PolicyReportDiagnostic::try_new(
            PolicyReportDiagnosticCode::PolicyLoadFailed,
            super::super::PolicyDiagnosticSeverity::Error,
            "load failed",
            Some(PolicySourceIdentity::new(source)),
            None,
            Vec::new(),
            crate::RelatedLocationOmissions::Known(0),
        )
        .unwrap();
        PolicyReportDocument::try_new(Vec::new(), Vec::new(), vec![diagnostic], false, 0, None)
            .unwrap()
    }

    #[test]
    fn canonical_formatter_escapes_controls_and_bidi_without_touching_unicode_text() {
        #[derive(Serialize)]
        struct Text<'a> {
            value: &'a str,
        }

        let mut output = Vec::new();
        let mut serializer =
            serde_json::Serializer::with_formatter(&mut output, CanonicalJsonFormatter);
        Text {
            value: "line\n\t\u{001B}\u{007F}\u{0085}\u{202E}\u{2066} café",
        }
        .serialize(&mut serializer)
        .unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            r#"{"value":"line\u000A\u0009\u001B\u007F\u0085\u202E\u2066 café"}"#
        );
    }
    #[test]
    fn canonical_json_is_deterministic_and_the_exact_encoded_size_is_the_bound() {
        let report = evaluated_report(
            MATCHING_POLICY,
            "export function target() { return 1; }\n",
            None,
        );
        let mut first = Vec::new();
        let exact = write_policy_json(&report, &mut first, usize::MAX).unwrap();
        let mut second = Vec::new();
        assert_eq!(
            write_policy_json(&report, &mut second, usize::MAX).unwrap(),
            exact
        );
        assert_eq!(first, second);
        assert_eq!(usize::try_from(exact).unwrap(), first.len());
        assert!(
            first.starts_with(
                format!(
                    r#"{{"schema_version":{},"evaluation":{{"#,
                    PolicyReportDocument::SCHEMA_VERSION
                )
                .as_bytes()
            )
        );

        let limit = first.len() - 1;
        let mut bounded = Vec::new();
        let error = write_policy_json(&report, &mut bounded, limit).unwrap_err();
        assert!(
            matches!(
                &error,
                PolicyRenderError::SerializedReportLimit {
                    max_serialized_bytes
                } if *max_serialized_bytes == limit
            ),
            "unexpected limit error: {error:?}"
        );
        assert!(bounded.len() <= limit);
    }
    #[test]
    fn canonical_json_escapes_workspace_control_text_after_encoding() {
        let report = diagnostic_report("workspace:bad\n\u{001B}\u{007F}\u{0085}\u{202E}\u{2066}");
        let mut output = Vec::new();
        write_policy_json(&report, &mut output, usize::MAX).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains(r#"workspace:bad\u000A\u001B\u007F\u0085\u202E\u2066"#));
        assert!(!output.contains('\n'));
        assert!(!output.contains('\u{001B}'));
    }

    #[test]
    fn human_output_escapes_report_source_text_and_respects_its_encoded_bound() {
        let report = diagnostic_report("workspace:bad\n\u{001B}[31m\u{202E}\u{2066}");
        let mut exact = Vec::new();
        let bytes = write_policy_human(
            &report,
            &HumanRenderOptions::default(),
            &mut exact,
            usize::MAX,
        )
        .unwrap();
        let rendered = String::from_utf8(exact).unwrap();
        assert!(rendered.contains(r#"workspace:bad\u{A}\u{1B}[31m\u{202E}\u{2066}"#));
        assert!(!rendered.contains('\u{001B}'));
        assert_eq!(usize::try_from(bytes).unwrap(), rendered.len());

        let limit = rendered.len() - 1;
        let mut bounded = Vec::new();
        assert!(matches!(
            write_policy_human(
                &report,
                &HumanRenderOptions::default(),
                &mut bounded,
                limit,
            ),
            Err(PolicyRenderError::SerializedReportLimit {
                max_serialized_bytes
            }) if max_serialized_bytes == limit
        ));
        assert!(bounded.len() <= limit);
    }
}
