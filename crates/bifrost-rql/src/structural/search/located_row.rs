//! Pipeline values for the rows that describe one exit of a procedure:
//! contract cases and value transfers. A row carries the file its evidence
//! belongs to and the byte span of its exit, whatever the row type.

use super::*;

/// What a located row says about itself. Everything else a pipeline value
/// needs is the same for every such row.
pub(super) trait LocatedRowKind {
    const DOMAIN: DetailedCodeQueryDomain;
    /// The workspace-relative file of the exit, when it has one.
    fn exit_file(&self) -> Option<&str>;
    fn exit_range(&self) -> Option<CodeQueryRange>;
    fn key(&self) -> DetailedCodeQueryKey;
    fn result_ref(&self) -> CodeQueryResultRef;
}

#[derive(Clone, Debug)]
pub(super) struct LocatedRow<R> {
    pub(super) row: R,
    // A procedure file identifies the evidence owner when no event location exists.
    pub(super) procedure_file: ProjectFile,
    pub(super) event_location: Option<(ProjectFile, Option<std::ops::Range<usize>>)>,
}

pub(super) type ContractCaseValue = LocatedRow<CodeQueryContractCase>;
pub(super) type ValueTransferValue = LocatedRow<CodeQueryValueTransfer>;

impl LocatedRowKind for CodeQueryContractCase {
    const DOMAIN: DetailedCodeQueryDomain = DetailedCodeQueryDomain::ContractCase;

    fn exit_file(&self) -> Option<&str> {
        self.exit.file.as_deref()
    }

    fn exit_range(&self) -> Option<CodeQueryRange> {
        self.exit.range
    }

    fn key(&self) -> DetailedCodeQueryKey {
        DetailedCodeQueryKey::ContractCase {
            case_id: self.case_id.clone(),
        }
    }

    fn result_ref(&self) -> CodeQueryResultRef {
        CodeQueryResultRef::ContractCase {
            case_id: self.case_id.clone(),
            path: self.exit.file.clone(),
            range: self.exit.range,
            kind: self.kind,
        }
    }
}

impl LocatedRowKind for CodeQueryValueTransfer {
    const DOMAIN: DetailedCodeQueryDomain = DetailedCodeQueryDomain::ValueTransfer;

    fn exit_file(&self) -> Option<&str> {
        self.selected_port
            .site
            .as_ref()
            .map(|site| site.file.as_str())
    }

    fn exit_range(&self) -> Option<CodeQueryRange> {
        self.selected_port.site.as_ref().and_then(|site| site.range)
    }

    fn key(&self) -> DetailedCodeQueryKey {
        DetailedCodeQueryKey::ValueTransfer {
            transfer_id: self.transfer_id.clone(),
        }
    }

    fn result_ref(&self) -> CodeQueryResultRef {
        CodeQueryResultRef::ValueTransfer {
            transfer_id: self.transfer_id.clone(),
            path: self.exit_file().map(str::to_owned),
            range: self.exit_range(),
            port: self.port,
        }
    }
}

impl<R: LocatedRowKind> LocatedRow<R> {
    pub(super) fn event_file(&self) -> Option<&ProjectFile> {
        let path = self.row.exit_file()?;
        let (file, _) = self
            .event_location
            .as_ref()
            .expect("an exit with a file carries its ProjectFile");
        debug_assert_eq!(path, rel_path_string(file));
        Some(file)
    }

    pub(super) fn source_file(&self) -> &ProjectFile {
        self.event_file().unwrap_or(&self.procedure_file)
    }

    fn byte_span(&self) -> Option<std::ops::Range<usize>> {
        self.event_location
            .as_ref()
            .and_then(|(_, span)| span.clone())
    }

    pub(super) fn result_ref(&self) -> CodeQueryResultRef {
        self.row.result_ref()
    }

    pub(super) fn detailed_evidence(
        &self,
        result_index: usize,
        source: Option<&str>,
    ) -> DetailedCodeQueryEvidence {
        let byte_span = self.byte_span();
        DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: R::DOMAIN,
            key: self.row.key(),
            file: self.source_file().clone(),
            source_slice_sha256: source
                .zip(byte_span.as_ref())
                .and_then(|(source, span)| source_slice_sha256(source, span)),
            byte_span,
            source_occurrence: None,
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            runtime_keyed_read: None,
        }
    }

    pub(super) fn detailed_provenance(
        &self,
        analyzer: &dyn IAnalyzer,
        cache: &PipelineRenderCache,
    ) -> DetailedCodeQueryProvenanceRefEvidence {
        let byte_span = self.byte_span();
        DetailedCodeQueryProvenanceRefEvidence {
            domain: R::DOMAIN,
            key: self.row.key(),
            file: self.source_file().clone(),
            source_slice_sha256: byte_span.as_ref().and_then(|span| {
                cached_source_slice_sha256(analyzer, cache, self.source_file(), span)
            }),
            byte_span,
            display_range: self.row.exit_range(),
            identities: DetailedCodeQueryProvenanceIdentities::None,
        }
    }
}
