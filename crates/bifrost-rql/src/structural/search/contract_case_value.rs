use super::*;

#[derive(Clone, Debug)]
pub(super) struct ContractCaseValue {
    pub(super) row: CodeQueryContractCase,
    // A procedure file identifies the evidence owner when no event location exists.
    pub(super) procedure_file: ProjectFile,
    pub(super) event_location: Option<(ProjectFile, Option<std::ops::Range<usize>>)>,
}

impl ContractCaseValue {
    pub(super) fn event_file(&self) -> Option<&ProjectFile> {
        let path = self.row.exit.file.as_deref()?;
        let (file, _) = self
            .event_location
            .as_ref()
            .expect("contract-case exit with a file carries its ProjectFile");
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

    fn key(&self) -> DetailedCodeQueryKey {
        DetailedCodeQueryKey::ContractCase {
            case_id: self.row.case_id.clone(),
        }
    }

    pub(super) fn result_ref(&self) -> CodeQueryResultRef {
        CodeQueryResultRef::ContractCase {
            case_id: self.row.case_id.clone(),
            path: self.row.exit.file.clone(),
            range: self.row.exit.range,
            kind: self.row.kind,
        }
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
            domain: DetailedCodeQueryDomain::ContractCase,
            key: self.key(),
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
            domain: DetailedCodeQueryDomain::ContractCase,
            key: self.key(),
            file: self.source_file().clone(),
            source_slice_sha256: byte_span.as_ref().and_then(|span| {
                cached_source_slice_sha256(analyzer, cache, self.source_file(), span)
            }),
            byte_span,
            display_range: self.row.exit.range,
            identities: DetailedCodeQueryProvenanceIdentities::None,
        }
    }
}
