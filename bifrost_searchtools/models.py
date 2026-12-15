from __future__ import annotations

from dataclasses import MISSING, dataclass, field
from enum import StrEnum
from typing import Any, ClassVar, Literal, cast, get_args


CodeQueryExecutionMode = Literal["results", "explain", "profile"]
MostRelevantFilesRankingModeValue = Literal[
    "cascade", "history_imports", "usage_graph", "usage_graph_exact"
]
MostRelevantFilesIncompleteReasonValue = Literal[
    "cancelled", "time_budget", "usage_graph_incomplete", "history_unavailable",
    "usage_graph_incomplete_and_history_unavailable", "import_neighbourhood_incomplete",
    "import_neighbourhood_incomplete_and_history_unavailable",
    "history_partial", "usage_graph_incomplete_and_history_partial",
    "import_neighbourhood_incomplete_and_history_partial",
]
SymbolSourcesIncompleteReasonValue = Literal["cancelled", "inside_unclosed_construct", "read_incomplete", "source_unavailable"]
DefinitionLookupIncompleteReasonValue = Literal[
    "cancelled",
    "time_budget",
    "resolution_budget",
    "analysis_failure",
    "semantic_models_pending",
    "structure_unavailable",
    "navigation_targets",
]
TooBroadMatchValue = Literal["files", "declarations"]
TestFileKindValue = Literal["test", "test_support", "production", "ambiguous"]
FileGraphCompletionValue = Literal["complete", "incomplete"]
BlastRadiusBaseRecoveryValue = Literal["not_needed", "complete", "cancelled"]
BlastRadiusIncompleteReasonValue = Literal[
    "target_graph_cancelled",
    "base_graph_cancelled",
    "compilation_scope_unresolved",
    "unresolved_changed_paths",
    "unresolved_base_paths",
]
BlastRadiusCallableChangeValue = Literal[
    "edited", "introduced", "deleted", "moved", "signature_changed"
]
BlastRadiusScopeKindValue = Literal["file", "directory"]
MissingTestsModeValue = Literal[
    "file_imports_then_exact_usages", "file_graph_narrowed_binding_reachability"
]
MissingTestsIncompleteReasonValue = Literal[
    "target_graph_cancelled",
    "compilation_scope_unresolved",
    "unresolved_changed_path",
    "changed_function_unresolved",
    "usage_cancelled",
    "usage_time_budget",
    "usage_candidate_files",
    "usage_source_bytes",
    "usage_callsites",
    "usage_response_budget",
    "usage_resolution_candidates",
    "usage_target_not_found",
    "usage_target_ambiguous",
    "usage_analysis_failure",
    "usage_analysis_incomplete",
    "test_status_unknown_outside_scoped_diff_image",
    "unproven_references",
    "usage_site_without_enclosing_declaration",
    "unresolved_changed_target",
    "open_binding_frontier",
    "unsupported_binding_boundary",
    "unproven_binding_edge",
    "reference_graph_cancelled",
    "reference_graph_stale",
]
CyclomaticComplexityChangeValue = Literal["introduced", "edited"]
DiffCallEdgeScopeValue = Literal["changed_lines", "changed_files", "omit"]
CallAnalysisStatusValue = Literal["complete", "incomplete", "omitted"]
_CODE_QUERY_EXECUTION_MODES = get_args(CodeQueryExecutionMode)
_MOST_RELEVANT_FILES_RANKING_MODES = get_args(MostRelevantFilesRankingModeValue)
_MOST_RELEVANT_FILES_INCOMPLETE_REASONS = get_args(MostRelevantFilesIncompleteReasonValue)
_SYMBOL_SOURCES_INCOMPLETE_REASONS = get_args(SymbolSourcesIncompleteReasonValue)
_DEFINITION_LOOKUP_INCOMPLETE_REASONS = get_args(DefinitionLookupIncompleteReasonValue)
_TOO_BROAD_MATCH_KINDS = get_args(TooBroadMatchValue)
_TEST_FILE_KINDS = get_args(TestFileKindValue)
_FILE_GRAPH_COMPLETIONS = get_args(FileGraphCompletionValue)
_BLAST_RADIUS_BASE_RECOVERIES = get_args(BlastRadiusBaseRecoveryValue)
_BLAST_RADIUS_INCOMPLETE_REASONS = get_args(BlastRadiusIncompleteReasonValue)
_BLAST_RADIUS_CALLABLE_CHANGES = get_args(BlastRadiusCallableChangeValue)
_BLAST_RADIUS_SCOPE_KINDS = get_args(BlastRadiusScopeKindValue)
_MISSING_TESTS_MODES = get_args(MissingTestsModeValue)
_MISSING_TESTS_INCOMPLETE_REASONS = get_args(MissingTestsIncompleteReasonValue)
_CYCLOMATIC_COMPLEXITY_CHANGES = get_args(CyclomaticComplexityChangeValue)
_DIFF_CALL_EDGE_SCOPES = get_args(DiffCallEdgeScopeValue)
_CALL_ANALYSIS_STATUSES = get_args(CallAnalysisStatusValue)
_MISSING = object()


def _strict_bool(data: dict, key: str, default: object = _MISSING) -> bool:
    value = data[key] if default is _MISSING else data.get(key, default)
    if type(value) is not bool:
        raise TypeError(f"{key} must be a boolean")
    return value


def _nullable_bool(data: dict, key: str) -> bool | None:
    value = data[key]
    if value is None:
        return None
    return _strict_bool(data, key)


def _strict_nonnegative_int(data: dict, key: str) -> int:
    value = data[key]
    if type(value) is not int or value < 0:
        raise TypeError(f"{key} must be a non-negative integer")
    return value


def _strict_int(data: dict, key: str) -> int:
    value = data[key]
    if type(value) is not int:
        raise TypeError(f"{key} must be an integer")
    return value


def _strict_list(data: dict, key: str, default: object = _MISSING) -> list[Any]:
    value = data[key] if default is _MISSING else data.get(key, default)
    if not isinstance(value, list):
        raise TypeError(f"{key} must be a list")
    return value


def _strict_string_list(data: dict, key: str) -> list[str]:
    values = _strict_list(data, key)
    if any(not isinstance(value, str) for value in values):
        raise TypeError(f"{key} must contain only strings")
    return values


def _code_query_execution_mode(value: Any) -> CodeQueryExecutionMode | None:
    if value is None:
        return None
    if value not in _CODE_QUERY_EXECUTION_MODES:
        expected = ", ".join(repr(mode) for mode in _CODE_QUERY_EXECUTION_MODES)
        raise ValueError(f"execution_mode must be one of {expected}, got {value!r}")
    return cast(CodeQueryExecutionMode, value)


def _most_relevant_files_ranking_mode(value: Any) -> MostRelevantFilesRankingModeValue:
    if value not in _MOST_RELEVANT_FILES_RANKING_MODES:
        expected = ", ".join(repr(mode) for mode in _MOST_RELEVANT_FILES_RANKING_MODES)
        raise ValueError(f"ranking_mode_used must be one of {expected}, got {value!r}")
    return cast(MostRelevantFilesRankingModeValue, value)


def _most_relevant_files_incomplete_reason(
    value: Any,
) -> MostRelevantFilesIncompleteReasonValue | None:
    if value is None:
        return None
    return cast(
        MostRelevantFilesIncompleteReasonValue,
        _closed_value(
            value,
            _MOST_RELEVANT_FILES_INCOMPLETE_REASONS,
            "incomplete_reason",
        ),
    )


def _definition_lookup_incomplete_reason(
    value: Any,
) -> DefinitionLookupIncompleteReasonValue | None:
    if value is None:
        return None
    return cast(
        DefinitionLookupIncompleteReasonValue,
        _closed_value(value, _DEFINITION_LOOKUP_INCOMPLETE_REASONS, "incomplete_reason"),
    )


def _symbol_sources_incomplete_reason(value: Any) -> SymbolSourcesIncompleteReasonValue:
    return cast(
        SymbolSourcesIncompleteReasonValue,
        _closed_value(value, _SYMBOL_SOURCES_INCOMPLETE_REASONS, "reason"),
    )


def _test_file_kind(value: Any) -> TestFileKindValue:
    if value not in _TEST_FILE_KINDS:
        expected = ", ".join(repr(kind) for kind in _TEST_FILE_KINDS)
        raise ValueError(f"test must be one of {expected}, got {value!r}")
    return cast(TestFileKindValue, value)


def _closed_value(value: Any, allowed: tuple[Any, ...], field_name: str) -> Any:
    if value not in allowed:
        expected = ", ".join(repr(item) for item in allowed)
        raise ValueError(f"{field_name} must be one of {expected}, got {value!r}")
    return value


def _render_numbered_block(text: str, start_line: int) -> str:
    return "\n".join(
        f"{start_line + index}: {line}" for index, line in enumerate(text.splitlines())
    )


def _render_block(text: str, start_line: int, render_line_numbers: bool) -> str:
    if not render_line_numbers:
        return text
    return _render_numbered_block(text, start_line)


def _render_path_range(
    path: str, start_line: int, end_line: int, render_line_numbers: bool
) -> str:
    if render_line_numbers:
        return f"{path}:{start_line}..{end_line}"
    return path


def _render_witness(
    path: str,
    location: CodeQueryRange,
    witness_kind: str,
    step_count: int,
    truncated: bool,
    reference: str,
) -> str:
    suffix = "; truncated" if truncated else ""
    return (
        f"{path}:{location.start_line}:{location.start_column} "
        f"[{witness_kind} witness; {step_count} steps{suffix}; {reference}]"
    )


def _render_call_summary(
    path: str,
    location: CodeQueryRange,
    label: str,
    subject: str,
    callee_symbol: str | None,
    metric: str,
    reason: str | None,
) -> str:
    header = (
        f"{path}:{location.start_line}:{location.start_column} "
        f"[{label}] {subject}"
    )
    detail = f"  {callee_symbol or 'unmodeled callee'}, {metric}"
    if reason is not None:
        detail += f", reason {reason}"
    return f"{header}\n{detail}"


def _render_symbol_result_sections(
    blocks: list[str],
    not_found: list[str],
    ambiguous: list[Any],
    empty_text: str,
    trailing_blocks: list[str] | None = None,
) -> str:
    rendered_blocks = list(blocks)
    if not_found:
        rendered_blocks.append(f"Not found: {', '.join(not_found)}")
    rendered_blocks.extend(item.render_text() for item in ambiguous)
    if trailing_blocks:
        rendered_blocks.extend(trailing_blocks)
    return "\n\n".join(rendered_blocks) if rendered_blocks else empty_text


def _render_file_search_results(
    rendered_text: str | None,
    files: list[Any],
    truncated: bool,
    total_files: int,
    empty_text: str,
) -> str:
    if rendered_text is not None:
        return rendered_text
    blocks = [file.render_text() for file in files]
    if not blocks:
        return empty_text
    text = "\n\n".join(blocks)
    if truncated:
        text += (
            f"\n\nResults truncated: showing {len(files)} of {total_files} "
            "files selected by recent activity when available. "
            "Results are displayed alphabetically."
        )
    return text


def _render_ambiguity(subject: str, matches: list[str]) -> str:
    return f"Ambiguous {subject}: {', '.join(matches)}"


@dataclass(frozen=True)
class SearchSymbolHit:
    symbol: str
    signature: str
    line: int
    render_line_numbers: bool = True

    @classmethod
    def from_dict(cls, data: dict, render_line_numbers: bool = True) -> SearchSymbolHit:
        return cls(
            symbol=data["symbol"],
            signature=data["signature"],
            line=int(data["line"]),
            render_line_numbers=render_line_numbers,
        )

    def render_text(self) -> str:
        if self.render_line_numbers and self.line > 0:
            return f"{self.line}: {self.signature}"
        return self.signature


@dataclass(frozen=True)
class SearchSymbolsFile:
    path: str
    loc: int
    classes: list[SearchSymbolHit]
    functions: list[SearchSymbolHit]
    fields: list[SearchSymbolHit]
    modules: list[SearchSymbolHit]
    render_line_numbers: bool = True

    @classmethod
    def from_dict(
        cls, data: dict, render_line_numbers: bool = True
    ) -> SearchSymbolsFile:
        return cls(
            path=data["path"],
            loc=data["loc"],
            classes=[
                SearchSymbolHit.from_dict(item, render_line_numbers)
                for item in data["classes"]
            ],
            functions=[
                SearchSymbolHit.from_dict(item, render_line_numbers)
                for item in data["functions"]
            ],
            fields=[
                SearchSymbolHit.from_dict(item, render_line_numbers)
                for item in data["fields"]
            ],
            modules=[
                SearchSymbolHit.from_dict(item, render_line_numbers)
                for item in data["modules"]
            ],
            render_line_numbers=render_line_numbers,
        )

    def render_text(self) -> str:
        lines = [f"{self.path} ({self.loc} lines)"]
        if self.classes:
            lines.extend(
                [
                    "  classes:",
                    *[f"    {hit.render_text()}" for hit in self.classes],
                ]
            )
        if self.functions:
            lines.extend(
                [
                    "  functions:",
                    *[f"    {hit.render_text()}" for hit in self.functions],
                ]
            )
        if self.fields:
            lines.extend(
                [
                    "  fields:",
                    *[f"    {hit.render_text()}" for hit in self.fields],
                ]
            )
        if self.modules:
            lines.extend(
                [
                    "  modules:",
                    *[f"    {hit.render_text()}" for hit in self.modules],
                ]
            )
        return "\n".join(lines)


@dataclass(frozen=True)
class SessionSubset:
    """How many files a scoped session covers.

    Present on a cross-file result only when the session was built over an
    explicitly named subset of the workspace -- ``Session(root, sources=[...])``,
    the CLI ``--sources`` flag, or their git-revision forms. ``None`` means the
    session covers the whole workspace, so a negative answer is a
    whole-workspace negative.
    """

    files: int

    @classmethod
    def from_dict(cls, data: dict) -> SessionSubset:
        return cls(files=int(data["files"]))

    def render_text(self) -> str:
        return f"session scope: {self.files} file(s)"


def _session_subset(data: dict) -> SessionSubset | None:
    subset = data.get("session_subset")
    return SessionSubset.from_dict(subset) if subset is not None else None


@dataclass(frozen=True)
class SearchSymbolsResult:
    patterns: list[str]
    truncated: bool
    total_files: int
    files: list[SearchSymbolsFile]
    session_subset: SessionSubset | None = None
    render_line_numbers: bool = True
    rendered_text: str | None = None

    @classmethod
    def from_dict(
        cls, data: dict, render_line_numbers: bool = True, rendered_text: str | None = None
    ) -> SearchSymbolsResult:
        return cls(
            patterns=list(data["patterns"]),
            truncated=bool(data["truncated"]),
            total_files=int(data.get("total_files", len(data["files"]))),
            files=[
                SearchSymbolsFile.from_dict(item, render_line_numbers)
                for item in data["files"]
            ],
            session_subset=_session_subset(data),
            render_line_numbers=render_line_numbers,
            rendered_text=rendered_text,
        )

    @property
    def count(self) -> int:
        return len(self.files)

    def render_text(self) -> str:
        return _render_file_search_results(
            self.rendered_text,
            self.files,
            self.truncated,
            self.total_files,
            "No matching symbols found.",
        )


@dataclass(frozen=True)
class CodeQueryRange:
    start_line: int
    start_column: int
    end_line: int
    end_column: int

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryRange:
        return cls(
            start_line=int(data["start_line"]),
            start_column=int(data["start_column"]),
            end_line=int(data["end_line"]),
            end_column=int(data["end_column"]),
        )


@dataclass(frozen=True)
class CodeQueryCapture:
    name: str
    text: str
    start_line: int
    range: CodeQueryRange | None = None
    kind: str | None = None

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryCapture:
        return cls(
            name=data["name"],
            text=data["text"],
            start_line=int(data["start_line"]),
            range=CodeQueryRange.from_dict(data["range"]) if "range" in data else None,
            kind=data.get("kind"),
        )

    def render_text(self) -> str:
        return f"${self.name} = `{self.text}` (line {self.start_line})"


@dataclass(frozen=True)
class CodeQueryReferenceFacets:
    known: list[str]
    undecided: list[str]

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryReferenceFacets:
        return cls(list(data["known"]), list(data["undecided"]))


@dataclass(frozen=True)
class CodeQueryResultRef:
    result_type: str
    path: str
    kind: str | None = None
    fq_name: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    id: str | None = None
    node_range: CodeQueryRange | None = None
    range: CodeQueryRange | None = None
    target_fq_name: str | None = None
    target_id: str | None = None
    proof: str | None = None
    reference_facets: CodeQueryReferenceFacets | None = None
    caller_fq_name: str | None = None
    callee_fq_name: str | None = None
    input_kind: str | None = None
    parameter_index: int | None = None
    parameter_name: str | None = None
    procedure_id: str | None = None
    procedure_kind: str | None = None
    boundary: str | None = None
    edge_kind: str | None = None
    source_id: str | None = None
    analysis_kind: str | None = None
    outcome: str | None = None
    capture: str | None = None
    protocol_ref: str | None = None
    finding_id: str | None = None

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryResultRef:
        return cls(
            result_type=data["result_type"],
            path=data["path"],
            kind=data.get("kind"),
            fq_name=data.get("fq_name"),
            start_line=int(data["start_line"]) if "start_line" in data else None,
            end_line=int(data["end_line"]) if "end_line" in data else None,
            id=data.get("id"),
            node_range=CodeQueryRange.from_dict(data["node_range"])
            if "node_range" in data
            else None,
            range=CodeQueryRange.from_dict(data["range"])
            if "range" in data
            else None,
            target_fq_name=data.get("target_fq_name"),
            target_id=data.get("target_id"),
            proof=data.get("proof"),
            reference_facets=CodeQueryReferenceFacets.from_dict(data["reference_facets"])
            if "reference_facets" in data else None,
            caller_fq_name=data.get("caller_fq_name"),
            callee_fq_name=data.get("callee_fq_name"),
            input_kind=data.get("input_kind"),
            parameter_index=int(data["parameter_index"])
            if "parameter_index" in data
            else None,
            parameter_name=data.get("parameter_name"),
            procedure_id=data.get("procedure_id"),
            procedure_kind=data.get("procedure_kind"),
            boundary=data.get("boundary"),
            edge_kind=data.get("edge_kind"),
            source_id=data.get("source_id"),
            analysis_kind=data.get("analysis_kind"),
            outcome=data.get("outcome"),
            capture=data.get("capture"),
            protocol_ref=data.get("protocol_ref"),
            finding_id=data.get("finding_id"),
        )


@dataclass(frozen=True)
class CodeQueryProvenanceStep:
    op: str
    result: CodeQueryResultRef
    via: CodeQueryResultRef | None = None

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryProvenanceStep:
        return cls(
            op=data["op"],
            result=CodeQueryResultRef.from_dict(data["result"]),
            via=CodeQueryResultRef.from_dict(data["via"]) if "via" in data else None,
        )


@dataclass(frozen=True)
class CodeQueryProvenance:
    seed: CodeQueryResultRef
    steps: list[CodeQueryProvenanceStep]
    branch: list[int] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryProvenance:
        return cls(
            seed=CodeQueryResultRef.from_dict(data["seed"]),
            steps=[
                CodeQueryProvenanceStep.from_dict(item)
                for item in data.get("steps", [])
            ],
            branch=[int(index) for index in data.get("branch", [])],
        )


def _query_provenance(data: dict) -> list[CodeQueryProvenance]:
    return [CodeQueryProvenance.from_dict(item) for item in data.get("provenance", [])]


def _query_source_location_fields(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "path": data["path"],
        "language": data["language"],
        "range": CodeQueryRange.from_dict(data["range"]),
    }


def _query_record_location_fields(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": data["id"],
        **_query_source_location_fields(data),
        "start_byte": data["start_byte"],
        "end_byte": data["end_byte"],
    }


def _query_ast_record_location_fields(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": data["id"],
        "ast_id": data["ast_id"],
        **_query_source_location_fields(data),
        "start_byte": data["start_byte"],
        "end_byte": data["end_byte"],
    }


def _query_provenance_fields(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "provenance": _query_provenance(data),
        "provenance_truncated": bool(data.get("provenance_truncated", False)),
    }


def _result_contract_site_fields(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": data["id"],
        "acquisition_id": data["acquisition_id"],
        "acquisition_site_id": data["acquisition_site_id"],
        "acquisition_site_ast_id": data["acquisition_site_ast_id"],
        **_query_source_location_fields(data),
        **_query_provenance_fields(data),
    }


def _receiver_dispatch_outcome_fields(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": data["id"],
        "site_id": data["site_id"],
        **_query_source_location_fields(data),
        "outcome": data["outcome"],
        "coverage": data["coverage"],
        "site_ast_id": data.get("site_ast_id"),
        "semantic_unsupported": data.get("semantic_unsupported"),
        **_query_provenance_fields(data),
    }


def _query_analysis_fields(data: dict[str, Any]) -> dict[str, Any]:
    return {
        **_query_source_location_fields(data),
        "text": data["text"],
        "input_kind": data["input_kind"],
        "outcome": data["outcome"],
        "capture": data.get("capture"),
        "reason": data.get("reason"),
        "limit": data.get("limit"),
        **_query_provenance_fields(data),
    }


def _query_declaration_line_fields(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "path": data["path"],
        "language": data["language"],
        "kind": data["kind"],
        "start_line": int(data["start_line"]),
        "end_line": int(data["end_line"]),
        **_query_provenance_fields(data),
    }


def _bounded_witness_fields(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "witness_index": _strict_nonnegative_int(data, "witness_index"),
        "evidence": CodeQuerySemanticEvidence.from_dict(data["evidence"]),
        "steps": tuple(
            CodeQueryFlowWitnessStep.from_dict(step)
            for step in _strict_list(data, "steps")
        ),
        "retained_bytes": _strict_nonnegative_int(data, "retained_bytes"),
        "omitted_steps_lower_bound": _strict_nonnegative_int(
            data, "omitted_steps_lower_bound"
        ),
        "truncated": _strict_bool(data, "truncated", False),
        "alternatives_truncated": _strict_bool(
            data, "alternatives_truncated", False
        ),
        "retention_truncated": _strict_bool(data, "retention_truncated", False),
    }


def _typestate_context_fields(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "subject": CodeQueryTypestateSubject.from_dict(data["subject"]),
        "uncertainty": tuple(
            CodeQueryTypestateUncertainty(value)
            for value in _strict_list(data, "uncertainty", [])
        ),
        "abstained": _strict_bool(data, "abstained", False),
        **_query_provenance_fields(data),
    }


def _query_reference_site_fields(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "target": CodeQueryDeclaration.from_dict(data["target"]),
        "enclosing_declaration": CodeQueryDeclaration.from_dict(
            data["enclosing_declaration"]
        )
        if "enclosing_declaration" in data
        else None,
        "usage_kind": data["usage_kind"],
        "proof": data["proof"],
        "reference_facets": CodeQueryReferenceFacets.from_dict(data["reference_facets"]),
    }


def _optional_range(data: dict, key: str) -> CodeQueryRange | None:
    value = data.get(key)
    return CodeQueryRange.from_dict(value) if value is not None else None


def _optional_declaration(data: dict, key: str) -> CodeQueryDeclaration | None:
    value = data.get(key)
    return CodeQueryDeclaration.from_dict(value) if value is not None else None


@dataclass(frozen=True)
class CodeQueryMatch:
    path: str
    language: str
    kind: str
    start_line: int
    end_line: int
    text: str
    captures: list[CodeQueryCapture]
    id: str | None = None
    node_range: CodeQueryRange | None = None
    decorated_range: CodeQueryRange | None = None
    decorator_ranges: list[CodeQueryRange] = field(default_factory=list)
    enclosing_symbol: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryMatch:
        return cls(
            **_query_declaration_line_fields(data),
            text=data["text"],
            captures=[
                CodeQueryCapture.from_dict(item) for item in data.get("captures", [])
            ],
            id=data.get("id"),
            node_range=CodeQueryRange.from_dict(data["node_range"])
            if "node_range" in data
            else None,
            decorated_range=CodeQueryRange.from_dict(data["decorated_range"])
            if "decorated_range" in data
            else None,
            decorator_ranges=[
                CodeQueryRange.from_dict(item)
                for item in data.get("decorator_ranges", [])
            ],
            enclosing_symbol=data.get("enclosing_symbol"),
        )

    def render_text(self) -> str:
        if self.start_line == self.end_line:
            lines = str(self.start_line)
        else:
            lines = f"{self.start_line}-{self.end_line}"
        rendered = f"{self.path}:{lines} [{self.kind}] `{self.text}`"
        if self.enclosing_symbol is not None:
            rendered += f" in {self.enclosing_symbol}"
        if self.captures:
            rendered += "\n" + "\n".join(
                f"  {capture.render_text()}" for capture in self.captures
            )
        return rendered


@dataclass(frozen=True)
class CodeQueryDeclaration:
    path: str
    language: str
    kind: str
    fq_name: str
    start_line: int
    end_line: int
    signature: str | None = None
    id: str | None = None
    site_id: str | None = None
    node_range: CodeQueryRange | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryDeclaration:
        return cls(
            **_query_declaration_line_fields(data),
            fq_name=data["fq_name"],
            signature=data.get("signature"),
            id=data.get("id"),
            site_id=data.get("site_id"),
            node_range=CodeQueryRange.from_dict(data["node_range"])
            if "node_range" in data
            else None,
        )

    def render_text(self) -> str:
        lines = (
            str(self.start_line)
            if self.start_line == self.end_line
            else f"{self.start_line}-{self.end_line}"
        )
        rendered = f"{self.path}:{lines} [{self.kind}] {self.fq_name}"
        if self.signature is not None:
            rendered += f" `{self.signature}`"
        return rendered


class CodeQuerySemanticProof(StrEnum):
    PROVEN = "proven"
    UNPROVEN = "unproven"


class CodeQuerySemanticCompleteness(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"


class CodeQueryProgramPointBoundary(StrEnum):
    ENTRY = "entry"
    NORMAL_EXIT = "normal_exit"
    EXCEPTIONAL_EXIT = "exceptional_exit"


@dataclass(frozen=True)
class CodeQuerySemanticEvidence:
    proof: CodeQuerySemanticProof
    completeness: CodeQuerySemanticCompleteness
    reason: str | None = None

    @classmethod
    def from_dict(cls, data: dict) -> CodeQuerySemanticEvidence:
        return cls(
            proof=CodeQuerySemanticProof(data["proof"]),
            completeness=CodeQuerySemanticCompleteness(data["completeness"]),
            reason=data.get("reason"),
        )


def _render_evidence_location(
    path: str,
    location: CodeQueryRange,
    evidence: CodeQuerySemanticEvidence,
    description: str,
) -> str:
    return (
        f"{path}:{location.start_line}:{location.start_column} "
        f"[{description}; proof={evidence.proof.value}; "
        f"completeness={evidence.completeness.value}]"
    )


@dataclass(frozen=True)
class CodeQueryProgramPointRef:
    id: str
    procedure_id: str
    path: str
    range: CodeQueryRange
    boundary: CodeQueryProgramPointBoundary | None = None

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryProgramPointRef:
        return cls(
            id=data["id"],
            procedure_id=data["procedure_id"],
            path=data["path"],
            range=CodeQueryRange.from_dict(data["range"]),
            boundary=(
                CodeQueryProgramPointBoundary(data["boundary"])
                if data.get("boundary") is not None
                else None
            ),
        )


@dataclass(frozen=True)
class CodeQueryProcedure:
    id: str
    artifact_id: str
    path: str
    language: str
    procedure_kind: str
    range: CodeQueryRange
    evidence: CodeQuerySemanticEvidence
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryProcedure:
        return cls(
            id=data["id"],
            artifact_id=data["artifact_id"],
            **_query_source_location_fields(data),
            procedure_kind=data["procedure_kind"],
            evidence=CodeQuerySemanticEvidence.from_dict(data["evidence"]),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        return _render_evidence_location(
            self.path,
            self.range,
            self.evidence,
            f"procedure; {self.procedure_kind}",
        )


@dataclass(frozen=True)
class CodeQueryProgramPoint:
    id: str
    procedure_id: str
    path: str
    language: str
    range: CodeQueryRange
    boundary: CodeQueryProgramPointBoundary | None
    event_count: int
    evidence: CodeQuerySemanticEvidence
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryProgramPoint:
        return cls(
            id=data["id"],
            procedure_id=data["procedure_id"],
            **_query_source_location_fields(data),
            boundary=(
                CodeQueryProgramPointBoundary(data["boundary"])
                if data.get("boundary") is not None
                else None
            ),
            event_count=int(data["event_count"]),
            evidence=CodeQuerySemanticEvidence.from_dict(data["evidence"]),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        boundary = self.boundary.value if self.boundary is not None else "ordinary"
        return _render_evidence_location(
            self.path,
            self.range,
            self.evidence,
            f"program point; {boundary}; {self.event_count} events",
        )


@dataclass(frozen=True)
class CodeQueryControlEdge:
    id: str
    procedure_id: str
    path: str
    language: str
    range: CodeQueryRange
    edge_kind: str
    source: CodeQueryProgramPointRef
    target: CodeQueryProgramPointRef
    evidence: CodeQuerySemanticEvidence
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryControlEdge:
        return cls(
            id=data["id"],
            procedure_id=data["procedure_id"],
            **_query_source_location_fields(data),
            edge_kind=data["edge_kind"],
            source=CodeQueryProgramPointRef.from_dict(data["source"]),
            target=CodeQueryProgramPointRef.from_dict(data["target"]),
            evidence=CodeQuerySemanticEvidence.from_dict(data["evidence"]),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        return (
            _render_evidence_location(
                self.path,
                self.range,
                self.evidence,
                f"control edge; {self.edge_kind}",
            )
            + f" {self.source.id} -> {self.target.id}"
        )


@dataclass(frozen=True)
class CodeQueryTypestateSubject:
    class_name: str
    identity: str

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryTypestateSubject:
        return cls(class_name=data["class"], identity=data["identity"])


class CodeQueryTypestateFindingKindType(StrEnum):
    ERROR_TRANSITION = "error_transition"
    TERMINAL_EXPECTATION = "terminal_expectation"


@dataclass(frozen=True)
class CodeQueryTypestateFindingKind:
    type: CodeQueryTypestateFindingKindType
    event: str | None = None
    from_state: str | None = None
    to_state: str | None = None
    expectation: str | None = None
    actual_states: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryTypestateFindingKind:
        kind = CodeQueryTypestateFindingKindType(data["type"])
        if kind is CodeQueryTypestateFindingKindType.ERROR_TRANSITION:
            return cls(
                type=kind,
                event=data["event"],
                from_state=data["from_state"],
                to_state=data["to_state"],
            )
        return cls(
            type=kind,
            expectation=data["expectation"],
            actual_states=tuple(_strict_string_list(data, "actual_states")),
        )

    def render_text(self) -> str:
        if self.type is CodeQueryTypestateFindingKindType.ERROR_TRANSITION:
            return f"{self.event}: {self.from_state} -> {self.to_state}"
        return f"{self.expectation}: actual {', '.join(self.actual_states)}"


class CodeQueryTypestateCertainty(StrEnum):
    MAY = "may"
    MUST = "must"
    INCONCLUSIVE = "inconclusive"


class CodeQueryTypestateUncertainty(StrEnum):
    AMBIGUOUS_DISPATCH = "ambiguous_dispatch"
    UNKNOWN_CALL = "unknown_call"
    EXTERNAL_CALL = "external_call"
    ESCAPE = "escape"
    INCOMPLETE_ANALYSIS = "incomplete_analysis"
    UNMATCHED_EVENT = "unmatched_event"


@dataclass(frozen=True)
class CodeQueryTypestateFinding:
    id: str
    protocol_ref: str
    protocol_hash: str
    binding_plan_hash: str
    subject: CodeQueryTypestateSubject
    finding_kind: CodeQueryTypestateFindingKind
    certainty: CodeQueryTypestateCertainty
    path: str
    language: str
    range: CodeQueryRange
    path_proven: bool
    path_complete: bool
    analysis_complete: bool
    retained_witnesses: int
    omitted_witnesses: int
    uncertainty: tuple[CodeQueryTypestateUncertainty, ...] = ()
    abstained: bool = False
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryTypestateFinding:
        return cls(
            id=data["id"],
            protocol_ref=data["protocol_ref"],
            protocol_hash=data["protocol_hash"],
            binding_plan_hash=data["binding_plan_hash"],
            finding_kind=CodeQueryTypestateFindingKind.from_dict(data["finding_kind"]),
            certainty=CodeQueryTypestateCertainty(data["certainty"]),
            **_query_source_location_fields(data),
            path_proven=_strict_bool(data, "path_proven"),
            path_complete=_strict_bool(data, "path_complete"),
            analysis_complete=_strict_bool(data, "analysis_complete"),
            retained_witnesses=_strict_nonnegative_int(data, "retained_witnesses"),
            omitted_witnesses=_strict_nonnegative_int(data, "omitted_witnesses"),
            **_typestate_context_fields(data),
        )

    def render_text(self) -> str:
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[typestate finding; {self.certainty}; {self.protocol_ref}] "
            f"{self.finding_kind.render_text()}"
        )


class CodeQueryTypestateWitnessStepKindType(StrEnum):
    SEED = "seed"
    EDGE = "edge"
    END_SUMMARY_GAP = "end_summary_gap"


@dataclass(frozen=True)
class CodeQueryTypestateWitnessStepKind:
    type: CodeQueryTypestateWitnessStepKindType
    edge_kind: str | None = None
    return_kind: str | None = None

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryTypestateWitnessStepKind:
        kind = CodeQueryTypestateWitnessStepKindType(data["type"])
        if kind is CodeQueryTypestateWitnessStepKindType.EDGE:
            return cls(type=kind, edge_kind=data["edge_kind"])
        if kind is CodeQueryTypestateWitnessStepKindType.END_SUMMARY_GAP:
            return cls(type=kind, return_kind=data["return_kind"])
        return cls(type=kind)


def _witness_step_fields(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "kind": CodeQueryTypestateWitnessStepKind.from_dict(data["kind"]),
        "source": CodeQuerySourceSite.from_dict(data["source"]),
        "evidence": CodeQuerySemanticEvidence.from_dict(data["evidence"]),
        "target": (
            CodeQuerySourceSite.from_dict(data["target"])
            if "target" in data
            else None
        ),
        "origin": (
            CodeQuerySourceSite.from_dict(data["origin"])
            if "origin" in data
            else None
        ),
    }


@dataclass(frozen=True)
class CodeQueryTypestateWitnessStep:
    kind: CodeQueryTypestateWitnessStepKind
    source: CodeQuerySourceSite
    evidence: CodeQuerySemanticEvidence
    target: CodeQuerySourceSite | None = None
    origin: CodeQuerySourceSite | None = None

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryTypestateWitnessStep:
        return cls(**_witness_step_fields(data))


@dataclass(frozen=True)
class CodeQueryTypestateWitness:
    id: str
    finding_id: str
    protocol_ref: str
    protocol_hash: str
    binding_plan_hash: str
    subject: CodeQueryTypestateSubject
    witness_index: int
    path: str
    language: str
    range: CodeQueryRange
    evidence: CodeQuerySemanticEvidence
    steps: tuple[CodeQueryTypestateWitnessStep, ...]
    retained_bytes: int
    omitted_steps_lower_bound: int
    observed_state: str | None = None
    uncertainty: tuple[CodeQueryTypestateUncertainty, ...] = ()
    abstained: bool = False
    truncated: bool = False
    alternatives_truncated: bool = False
    retention_truncated: bool = False
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryTypestateWitness:
        return cls(
            id=data["id"],
            finding_id=data["finding_id"],
            protocol_ref=data["protocol_ref"],
            protocol_hash=data["protocol_hash"],
            binding_plan_hash=data["binding_plan_hash"],
            observed_state=data.get("observed_state"),
            **_query_source_location_fields(data),
            witness_index=_strict_nonnegative_int(data, "witness_index"),
            evidence=CodeQuerySemanticEvidence.from_dict(data["evidence"]),
            **_typestate_context_fields(data),
            steps=tuple(
                CodeQueryTypestateWitnessStep.from_dict(step)
                for step in _strict_list(data, "steps")
            ),
            retained_bytes=_strict_nonnegative_int(data, "retained_bytes"),
            truncated=_strict_bool(data, "truncated", False),
            omitted_steps_lower_bound=_strict_nonnegative_int(
                data, "omitted_steps_lower_bound"
            ),
            alternatives_truncated=_strict_bool(
                data, "alternatives_truncated", False
            ),
            retention_truncated=_strict_bool(data, "retention_truncated", False),
        )

    def render_text(self) -> str:
        return _render_witness(
            self.path,
            self.range,
            "typestate",
            len(self.steps),
            self.truncated,
            self.protocol_ref,
        )


class CodeQueryFlowReachability(StrEnum):
    REACHED = "reached"
    NOT_REACHED = "not_reached"
    INCONCLUSIVE = "inconclusive"


class CodeQueryFlowCertainty(StrEnum):
    EXACT = "exact"
    MAY = "may"


class CodeQueryFlowStatus(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    AMBIGUOUS = "ambiguous"
    UNKNOWN = "unknown"
    UNPROVEN = "unproven"
    UNSUPPORTED = "unsupported"
    SEMANTIC_BUDGET_EXHAUSTED = "semantic_budget_exhausted"
    SOLVER_BUDGET_EXHAUSTED = "solver_budget_exhausted"
    SEMANTIC_CANCELLED = "semantic_cancelled"
    SOLVER_CANCELLED = "solver_cancelled"
    QUERY_CANCELLED = "query_cancelled"


@dataclass(frozen=True)
class CodeQueryFlowEvent:
    id: str
    site: CodeQueryFlowSymbolSite
    path: str
    range: CodeQueryRange
    phase: str
    ordinal: int
    carrier: CodeQueryFlowCarrierSymbol

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryFlowEvent:
        return cls(
            id=data["id"],
            site=CodeQueryFlowSymbolSite.from_dict(data["site"]),
            path=data["path"],
            range=CodeQueryRange.from_dict(data["range"]),
            phase=data["phase"],
            ordinal=_strict_nonnegative_int(data, "ordinal"),
            carrier=CodeQueryFlowCarrierSymbol.from_dict(data["carrier"]),
        )


CodeQueryFlowPortKind = Literal[
    "receiver", "parameter", "normal_return", "exceptional_return", "capture"
]


@dataclass(frozen=True)
class CodeQueryFlowDeclarationSegment:
    kind: str
    name: str | None
    start_byte: int
    end_byte: int
    occurrence: int
    sibling_ordinal: int

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryFlowDeclarationSegment:
        return cls(
            kind=data["kind"],
            name=data.get("name"),
            start_byte=_strict_nonnegative_int(data, "start_byte"),
            end_byte=_strict_nonnegative_int(data, "end_byte"),
            occurrence=_strict_nonnegative_int(data, "occurrence"),
            sibling_ordinal=_strict_nonnegative_int(data, "sibling_ordinal"),
        )


@dataclass(frozen=True)
class CodeQueryFlowSymbolSite:
    id: str
    path: str
    language: str
    declaration: tuple[CodeQueryFlowDeclarationSegment, ...]
    role: str
    start_byte: int
    end_byte: int
    occurrence: int
    range: CodeQueryRange

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryFlowSymbolSite:
        return cls(
            id=data["id"],
            path=data["path"],
            language=data["language"],
            declaration=tuple(
                CodeQueryFlowDeclarationSegment.from_dict(segment)
                for segment in _strict_list(data, "declaration")
            ),
            role=data["role"],
            start_byte=_strict_nonnegative_int(data, "start_byte"),
            end_byte=_strict_nonnegative_int(data, "end_byte"),
            occurrence=_strict_nonnegative_int(data, "occurrence"),
            range=CodeQueryRange.from_dict(data["range"]),
        )


@dataclass(frozen=True)
class CodeQueryFlowPortSymbol:
    kind: CodeQueryFlowPortKind
    ordinal: int | None = None
    slot: int | None = None

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryFlowPortSymbol:
        kind = data.get("kind")
        if kind == "parameter":
            return cls(kind=kind, ordinal=_strict_nonnegative_int(data, "ordinal"))
        if kind == "capture":
            return cls(kind=kind, slot=_strict_nonnegative_int(data, "slot"))
        if kind in {"receiver", "normal_return", "exceptional_return"}:
            return cls(kind=cast(CodeQueryFlowPortKind, kind))
        raise ValueError(f"unknown value-flow port kind: {kind!r}")


CodeQueryFlowSelectorKind = Literal["field", "exact_index", "any_index"]


@dataclass(frozen=True)
class CodeQueryFlowSelectorSymbol:
    kind: CodeQueryFlowSelectorKind
    field: CodeQueryFlowSymbolSite | None = None
    index: CodeQueryFlowCarrierSymbol | None = None

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryFlowSelectorSymbol:
        kind = data.get("kind")
        if kind == "field":
            return cls(kind=kind, field=CodeQueryFlowSymbolSite.from_dict(data["field"]))
        if kind == "exact_index":
            return cls(kind=kind, index=CodeQueryFlowCarrierSymbol.from_dict(data["index"]))
        if kind == "any_index":
            return cls(kind=kind)
        raise ValueError(f"unknown value-flow selector kind: {kind!r}")


CodeQueryFlowCarrierKind = Literal[
    "value", "port", "allocation", "call_result", "scoped_root", "location"
]


@dataclass(frozen=True)
class CodeQueryFlowCarrierSymbol:
    kind: CodeQueryFlowCarrierKind
    id: str
    site: CodeQueryFlowSymbolSite | None = None
    role: str | None = None
    ordinal: int | None = None
    procedure: CodeQueryFlowSymbolSite | None = None
    port: CodeQueryFlowPortSymbol | None = None
    call: CodeQueryFlowSymbolSite | None = None
    result: CodeQueryFlowCarrierSymbol | None = None
    callee: CodeQueryFlowSymbolSite | None = None
    root_kind: str | None = None
    root: CodeQueryFlowCarrierSymbol | None = None
    selectors: tuple[CodeQueryFlowSelectorSymbol, ...] = ()
    exact: bool | None = None

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryFlowCarrierSymbol:
        kind = data.get("kind")
        common = {"kind": kind, "id": data["id"]}
        if kind == "value":
            ordinal = data.get("ordinal")
            if ordinal is not None:
                ordinal = _strict_nonnegative_int(data, "ordinal")
            return cls(
                **common,
                site=CodeQueryFlowSymbolSite.from_dict(data["site"]),
                role=data["role"],
                ordinal=ordinal,
            )
        if kind == "port":
            return cls(
                **common,
                procedure=CodeQueryFlowSymbolSite.from_dict(data["procedure"]),
                port=CodeQueryFlowPortSymbol.from_dict(data["port"]),
            )
        if kind == "allocation":
            return cls(
                **common, site=CodeQueryFlowSymbolSite.from_dict(data["site"])
            )
        if kind == "call_result":
            return cls(
                **common,
                call=CodeQueryFlowSymbolSite.from_dict(data["call"]),
                result=cls.from_dict(data["result"]),
                callee=CodeQueryFlowSymbolSite.from_dict(data["callee"]),
            )
        if kind == "scoped_root":
            return cls(
                **common,
                root_kind=data["root_kind"],
                site=CodeQueryFlowSymbolSite.from_dict(data["site"]),
            )
        if kind == "location":
            return cls(
                **common,
                root=cls.from_dict(data["root"]),
                selectors=tuple(
                    CodeQueryFlowSelectorSymbol.from_dict(selector)
                    for selector in _strict_list(data, "selectors")
                ),
                exact=_strict_bool(data, "exact"),
            )
        raise ValueError(f"unknown value-flow carrier kind: {kind!r}")


CodeQueryFlowFactKind = Literal["zero", "carrier", "meeting"]


@dataclass(frozen=True)
class CodeQueryFlowFactSymbol:
    kind: CodeQueryFlowFactKind
    source: CodeQueryFlowEvent | None = None
    carrier: CodeQueryFlowCarrierSymbol | None = None
    sink: CodeQueryFlowEvent | None = None
    uncertain: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryFlowFactSymbol:
        kind = data.get("kind")
        if kind == "zero":
            return cls(kind=kind)
        if kind == "carrier":
            return cls(
                kind=kind,
                source=CodeQueryFlowEvent.from_dict(data["source"]),
                carrier=CodeQueryFlowCarrierSymbol.from_dict(data["carrier"]),
                uncertain=_strict_bool(data, "uncertain", False),
            )
        if kind == "meeting":
            return cls(
                kind=kind,
                source=CodeQueryFlowEvent.from_dict(data["source"]),
                sink=CodeQueryFlowEvent.from_dict(data["sink"]),
                uncertain=_strict_bool(data, "uncertain", False),
            )
        raise ValueError(f"unknown value-flow fact kind: {kind!r}")


@dataclass(frozen=True)
class CodeQueryFlowEndpoint:
    id: str
    plan_ref: str
    sink: CodeQueryFlowEvent
    reachability: CodeQueryFlowReachability
    ambiguous: bool
    status: CodeQueryFlowStatus
    path: str
    language: str
    range: CodeQueryRange
    retained_witnesses: int
    omitted_witnesses: int
    reason: str | None = None
    source: CodeQueryFlowEvent | None = None
    certainty: CodeQueryFlowCertainty | None = None
    path_qualities: tuple[CodeQuerySemanticEvidence, ...] = ()
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryFlowEndpoint:
        certainty = data.get("certainty")
        return cls(
            id=data["id"],
            plan_ref=data["plan_ref"],
            source=(
                CodeQueryFlowEvent.from_dict(data["source"])
                if data.get("source") is not None
                else None
            ),
            sink=CodeQueryFlowEvent.from_dict(data["sink"]),
            reachability=CodeQueryFlowReachability(data["reachability"]),
            certainty=(
                CodeQueryFlowCertainty(certainty) if certainty is not None else None
            ),
            ambiguous=_strict_bool(data, "ambiguous", False),
            status=CodeQueryFlowStatus(data["status"]),
            reason=data.get("reason"),
            path=data["path"],
            language=data["language"],
            range=CodeQueryRange.from_dict(data["range"]),
            path_qualities=tuple(
                CodeQuerySemanticEvidence.from_dict(value)
                for value in _strict_list(data, "path_qualities", [])
            ),
            retained_witnesses=_strict_nonnegative_int(data, "retained_witnesses"),
            omitted_witnesses=_strict_nonnegative_int(data, "omitted_witnesses"),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        certainty = self.certainty.value if self.certainty is not None else "n/a"
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[flow endpoint; {self.reachability}; {certainty}; {self.status.value}]"
        )


@dataclass(frozen=True)
class CodeQueryFlowWitnessStep:
    kind: CodeQueryTypestateWitnessStepKind
    source: CodeQuerySourceSite
    evidence: CodeQuerySemanticEvidence
    target: CodeQuerySourceSite | None = None
    origin: CodeQuerySourceSite | None = None
    boundary: str | None = None
    source_symbol: CodeQueryFlowSymbolSite | None = None
    target_symbol: CodeQueryFlowSymbolSite | None = None
    origin_symbol: CodeQueryFlowSymbolSite | None = None
    input: CodeQueryFlowFactSymbol | None = None
    output: CodeQueryFlowFactSymbol | None = None

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryFlowWitnessStep:
        return cls(
            **_witness_step_fields(data),
            boundary=data.get("boundary"),
            source_symbol=(
                CodeQueryFlowSymbolSite.from_dict(data["source_symbol"])
                if "source_symbol" in data
                else None
            ),
            target_symbol=(
                CodeQueryFlowSymbolSite.from_dict(data["target_symbol"])
                if "target_symbol" in data
                else None
            ),
            origin_symbol=(
                CodeQueryFlowSymbolSite.from_dict(data["origin_symbol"])
                if "origin_symbol" in data
                else None
            ),
            input=(
                CodeQueryFlowFactSymbol.from_dict(data["input"])
                if "input" in data
                else None
            ),
            output=(
                CodeQueryFlowFactSymbol.from_dict(data["output"])
                if "output" in data
                else None
            ),
        )


@dataclass(frozen=True)
class CodeQueryFlowWitness:
    id: str
    endpoint_id: str
    plan_ref: str
    witness_index: int
    path: str
    language: str
    range: CodeQueryRange
    evidence: CodeQuerySemanticEvidence
    steps: tuple[CodeQueryFlowWitnessStep, ...]
    retained_bytes: int
    omitted_steps_lower_bound: int
    truncated: bool = False
    alternatives_truncated: bool = False
    retention_truncated: bool = False
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryFlowWitness:
        return cls(
            id=data["id"],
            endpoint_id=data["endpoint_id"],
            plan_ref=data["plan_ref"],
            **_query_source_location_fields(data),
            **_bounded_witness_fields(data),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        return _render_witness(
            self.path,
            self.range,
            "flow",
            len(self.steps),
            self.truncated,
            self.plan_ref,
        )


class CodeQueryAbsentMemberWitnessStatus(StrEnum):
    AVAILABLE = "available"
    TRUNCATED = "truncated"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class CodeQueryAbsentMemberWitness:
    """Bounded evidence for one proven absent-member finding.

    The finding remains independently proven when witness reconstruction or
    projection is unavailable. ``witness_status`` makes that sidecar state
    explicit instead of treating an empty step list as a complete path.
    """

    id: str
    finding_id: str
    witness_index: int
    path: str
    language: str
    range: CodeQueryRange
    evidence: CodeQuerySemanticEvidence
    steps: tuple[CodeQueryFlowWitnessStep, ...]
    retained_bytes: int
    omitted_steps_lower_bound: int
    truncated: bool
    alternatives_truncated: bool
    retention_truncated: bool
    witness_status: CodeQueryAbsentMemberWitnessStatus
    unavailable_reason: str | None = None

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryAbsentMemberWitness:
        return cls(
            id=data["id"],
            finding_id=data["finding_id"],
            **_query_source_location_fields(data),
            **_bounded_witness_fields(data),
            witness_status=CodeQueryAbsentMemberWitnessStatus(data["witness_status"]),
            unavailable_reason=data.get("unavailable_reason"),
        )

    def render_text(self) -> str:
        suffix = f"; {self.witness_status.value}"
        if (
            self.truncated
            and self.witness_status is not CodeQueryAbsentMemberWitnessStatus.TRUNCATED
        ):
            suffix += "; truncated"
        if self.unavailable_reason is not None:
            suffix += f"; {self.unavailable_reason}"
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[absent member witness; {len(self.steps)} steps{suffix}; "
            f"finding {self.finding_id}]"
        )


class CodeQueryClassSetStatus(StrEnum):
    KNOWN = "known"
    PARTIAL = "partial"
    NO_INFORMATION = "no_information"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class CodeQueryClassSetRow:
    id: str
    file: str
    range: CodeQueryRange
    member: str
    class_name: str | None
    origin: str
    status: CodeQueryClassSetStatus
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryClassSetRow:
        return cls(
            id=data["id"],
            file=data["file"],
            range=CodeQueryRange.from_dict(data["range"]),
            member=data["member"],
            class_name=data.get("class"),
            origin=data["origin"],
            status=CodeQueryClassSetStatus(data["status"]),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        source = self.class_name if self.class_name is not None else self.origin
        return (
            f"{self.file}:{self.range.start_line}:{self.range.start_column} "
            f"[class set; {self.status}] {self.member} <- {source}"
        )


@dataclass(frozen=True)
class CodeQueryAbsentMemberFinding:
    id: str
    file: str
    range: CodeQueryRange
    member: str
    class_name: str
    origin_file: str
    origin_range: CodeQueryRange
    caller: str
    witness_steps: int
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryAbsentMemberFinding:
        return cls(
            id=data["id"],
            file=data["file"],
            range=CodeQueryRange.from_dict(data["range"]),
            member=data["member"],
            class_name=data["class"],
            origin_file=data["origin_file"],
            origin_range=CodeQueryRange.from_dict(data["origin_range"]),
            caller=data["caller"],
            witness_steps=_strict_nonnegative_int(data, "witness_steps"),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        return (
            f"{self.file}:{self.range.start_line}:{self.range.start_column} "
            f"[absent member] {self.class_name} has no member `{self.member}` "
            f"(from {self.origin_file}:{self.origin_range.start_line}:"
            f"{self.origin_range.start_column}; caller {self.caller}; "
            f"witness {self.witness_steps} steps)"
        )


@dataclass(frozen=True)
class CodeQueryTaintOrigin:
    id: str
    event_id: str
    labels: tuple[str, ...]
    site: CodeQuerySourceSite

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryTaintOrigin:
        return cls(
            id=data["id"],
            event_id=data["event_id"],
            labels=tuple(_strict_list(data, "labels")),
            site=CodeQuerySourceSite.from_dict(data["site"]),
        )


@dataclass(frozen=True)
class CodeQueryTaintWitness:
    id: str
    finding_id: str
    witness_index: int
    path: str
    language: str
    range: CodeQueryRange
    evidence: CodeQuerySemanticEvidence
    steps: tuple[CodeQueryFlowWitnessStep, ...]
    retained_bytes: int
    omitted_steps_lower_bound: int
    truncated: bool = False
    alternatives_truncated: bool = False
    retention_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryTaintWitness:
        return cls(
            id=data["id"],
            finding_id=data["finding_id"],
            **_query_source_location_fields(data),
            **_bounded_witness_fields(data),
        )


@dataclass(frozen=True)
class CodeQueryTaintFinding:
    id: str
    path: str
    language: str
    range: CodeQueryRange
    sink_event_id: str
    sink: CodeQuerySourceSite
    reached_labels: tuple[str, ...]
    origins: tuple[CodeQueryTaintOrigin, ...]
    witnesses: tuple[CodeQueryTaintWitness, ...]
    evidence: CodeQuerySemanticEvidence
    origins_truncated: bool = False
    witnesses_truncated: bool = False
    ambiguous: bool = False
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryTaintFinding:
        return cls(
            id=data["id"],
            path=data["path"],
            language=data["language"],
            range=CodeQueryRange.from_dict(data["range"]),
            sink_event_id=data["sink_event_id"],
            sink=CodeQuerySourceSite.from_dict(data["sink"]),
            reached_labels=tuple(_strict_list(data, "reached_labels")),
            origins=tuple(
                CodeQueryTaintOrigin.from_dict(origin)
                for origin in _strict_list(data, "origins")
            ),
            witnesses=tuple(
                CodeQueryTaintWitness.from_dict(witness)
                for witness in _strict_list(data, "witnesses")
            ),
            evidence=CodeQuerySemanticEvidence.from_dict(data["evidence"]),
            origins_truncated=_strict_bool(data, "origins_truncated", False),
            witnesses_truncated=_strict_bool(data, "witnesses_truncated", False),
            ambiguous=_strict_bool(data, "ambiguous", False),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        return (
            f"{self.sink.path}:{self.sink.range.start_line}:"
            f"{self.sink.range.start_column} [taint finding; "
            f"{len(self.reached_labels)} labels; {len(self.origins)} origins]"
        )


@dataclass(frozen=True)
class CodeQueryFile:
    """One workspace file, with the package or module clause it belongs to.

    ``package_fq`` and ``package_syntactic`` appear and disappear together.
    ``package_syntactic`` is ``True`` when the language spells the package in
    the source and ``False`` when it is derived from the file's path; both
    being absent means no package could be named at all, which is not the same
    as "the file is in the root package".
    """

    path: str
    language: str
    package_fq: str | None = None
    package_syntactic: bool | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryFile:
        return cls(
            path=data["path"],
            language=data["language"],
            package_fq=data.get("package_fq"),
            package_syntactic=data.get("package_syntactic"),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        header = f"{self.path} [file; {self.language}]"
        if self.package_fq is not None:
            origin = "syntactic" if self.package_syntactic else "path-derived"
            header += f" in {self.package_fq} ({origin})"
        return header


@dataclass(frozen=True)
class CodeQueryReferenceSite:
    path: str
    language: str
    range: CodeQueryRange
    target: CodeQueryDeclaration
    enclosing_declaration: CodeQueryDeclaration | None
    usage_kind: str
    proof: str
    reference_facets: CodeQueryReferenceFacets
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryReferenceSite:
        return cls(
            **_query_source_location_fields(data),
            **_query_reference_site_fields(data),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[reference; {self.usage_kind}; {self.proof}] -> {self.target.fq_name}"
        )


@dataclass(frozen=True)
class CodeQueryCallArgument:
    range: CodeQueryRange
    name: str | None = None
    position: int | None = None
    formal_index: int | None = None
    formal_name: str | None = None
    variadic: bool = False
    spread: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryCallArgument:
        return cls(
            range=CodeQueryRange.from_dict(data["range"]),
            name=data.get("name"),
            position=int(data["position"]) if "position" in data else None,
            formal_index=int(data["formal_index"])
            if "formal_index" in data
            else None,
            formal_name=data.get("formal_name"),
            variadic=bool(data.get("variadic", False)),
            spread=bool(data.get("spread", False)),
        )


@dataclass(frozen=True)
class CodeQueryCallSite:
    path: str
    language: str
    range: CodeQueryRange
    callee_range: CodeQueryRange
    caller: CodeQueryDeclaration
    callee: CodeQueryDeclaration
    call_kind: str
    proof: str
    receiver: CodeQueryRange | None = None
    arguments: list[CodeQueryCallArgument] = field(default_factory=list)
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryCallSite:
        return cls(
            **_query_source_location_fields(data),
            callee_range=CodeQueryRange.from_dict(data["callee_range"]),
            caller=CodeQueryDeclaration.from_dict(data["caller"]),
            callee=CodeQueryDeclaration.from_dict(data["callee"]),
            call_kind=data["call_kind"],
            proof=data["proof"],
            receiver=CodeQueryRange.from_dict(data["receiver"])
            if "receiver" in data
            else None,
            arguments=[
                CodeQueryCallArgument.from_dict(item)
                for item in data.get("arguments", [])
            ],
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[call; {self.call_kind}; {self.proof}] "
            f"{self.caller.fq_name} -> {self.callee.fq_name}"
        )


@dataclass(frozen=True)
class CodeQueryExpressionSite:
    path: str
    language: str
    range: CodeQueryRange
    text: str
    input_kind: str
    caller_fq_name: str
    callee_fq_name: str
    call_range: CodeQueryRange
    parameter_index: int | None = None
    parameter_name: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryExpressionSite:
        return cls(
            path=data["path"],
            language=data["language"],
            range=CodeQueryRange.from_dict(data["range"]),
            text=data["text"],
            input_kind=data["input_kind"],
            caller_fq_name=data["caller_fq_name"],
            callee_fq_name=data["callee_fq_name"],
            call_range=CodeQueryRange.from_dict(data["call_range"]),
            parameter_index=int(data["parameter_index"])
            if "parameter_index" in data
            else None,
            parameter_name=data.get("parameter_name"),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[call input; {self.input_kind}] `{self.text}` -> {self.callee_fq_name}"
        )


@dataclass(frozen=True)
class CodeQuerySourceSite:
    path: str
    range: CodeQueryRange

    @classmethod
    def from_dict(cls, data: dict) -> CodeQuerySourceSite:
        return cls(path=data["path"], range=CodeQueryRange.from_dict(data["range"]))


@dataclass(frozen=True)
class CodeQueryReceiverValue:
    receiver_value_kind: str
    declaration: CodeQueryDeclaration | None = None
    type_declaration: CodeQueryDeclaration | None = None
    allocation_site: CodeQuerySourceSite | None = None
    factory: CodeQueryDeclaration | None = None
    returned_value: CodeQueryReceiverValue | None = None

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryReceiverValue:
        return cls(
            receiver_value_kind=data["receiver_value_kind"],
            declaration=(
                CodeQueryDeclaration.from_dict(data["declaration"])
                if "declaration" in data
                else None
            ),
            type_declaration=(
                CodeQueryDeclaration.from_dict(data["type_declaration"])
                if "type_declaration" in data
                else None
            ),
            allocation_site=(
                CodeQuerySourceSite.from_dict(data["allocation_site"])
                if "allocation_site" in data
                else None
            ),
            factory=(
                CodeQueryDeclaration.from_dict(data["factory"])
                if "factory" in data
                else None
            ),
            returned_value=(
                CodeQueryReceiverValue.from_dict(data["returned_value"])
                if "returned_value" in data
                else None
            ),
        )

    def render_text(self) -> str:
        if self.receiver_value_kind == "allocation_site":
            assert self.type_declaration is not None
            assert self.allocation_site is not None
            site = self.allocation_site
            return (
                f"allocation {self.type_declaration.fq_name} at "
                f"{site.path}:{site.range.start_line}:{site.range.start_column}"
            )
        labels = {
            "instance_type": "instance",
            "class_or_static_object": "class/static",
            "module_or_export_object": "module/export",
            "current_receiver": "current receiver",
        }
        if self.receiver_value_kind in labels:
            assert self.declaration is not None
            return f"{labels[self.receiver_value_kind]} {self.declaration.fq_name}"
        if self.receiver_value_kind == "factory_return":
            assert self.factory is not None
            assert self.returned_value is not None
            return (
                f"factory {self.factory.fq_name} -> "
                f"{self.returned_value.render_text()}"
            )
        return self.receiver_value_kind


@dataclass(frozen=True)
class CodeQueryReceiverAnalysis:
    analysis_kind: str
    path: str
    language: str
    range: CodeQueryRange
    text: str
    input_kind: str
    outcome: str
    capture: str | None = None
    values: list[CodeQueryReceiverValue] = field(default_factory=list)
    member_targets: list[CodeQueryDeclaration] = field(default_factory=list)
    reason: str | None = None
    limit: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryReceiverAnalysis:
        return cls(
            analysis_kind=data["analysis_kind"],
            **_query_analysis_fields(data),
            values=[
                CodeQueryReceiverValue.from_dict(item)
                for item in data.get("values", [])
            ],
            member_targets=[
                CodeQueryDeclaration.from_dict(item)
                for item in data.get("member_targets", [])
            ],
        )

    def render_text(self) -> str:
        lines = [
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[receiver analysis; {self.analysis_kind}; {self.outcome}] `{self.text}`"
        ]
        lines.extend(f"  value -> {value.render_text()}" for value in self.values)
        lines.extend(
            f"  member -> {target.fq_name}" for target in self.member_targets
        )
        if self.reason is not None:
            lines.append(f"  reason -> {self.reason}")
        if self.limit is not None:
            lines.append(f"  limit -> {self.limit}")
        return "\n".join(lines)


@dataclass(frozen=True)
class CodeQueryOccurrenceTarget:
    """What a reference-class occurrence resolves to.

    ``target_kind`` is always present: a non-reference row is ``none`` and a
    reference row never is, so an empty target is never ambiguous between
    "nothing to resolve" and "resolution was skipped".
    """

    target_kind: str
    id: str | None = None
    fq_name: str | None = None
    semantic_model: dict | None = None
    units: list[CodeQueryDeclaration] = field(default_factory=list)
    name: str | None = None
    kind: str | None = None
    range: CodeQueryRange | None = None
    status: str | None = None

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryOccurrenceTarget:
        range_data = data.get("range")
        return cls(
            target_kind=data["target_kind"],
            id=data.get("id"),
            fq_name=data.get("fq_name"),
            semantic_model=data.get("semantic_model"),
            units=[
                CodeQueryDeclaration.from_dict(item) for item in data.get("units", [])
            ],
            name=data.get("name"),
            kind=data.get("kind"),
            range=CodeQueryRange.from_dict(range_data) if range_data else None,
            status=data.get("status"),
        )

    def render_text(self) -> list[str]:
        if self.target_kind == "resolved":
            return [f"-> {unit.fq_name} [{unit.kind}] {unit.path}" for unit in self.units]
        if self.target_kind == "modeled_external":
            return [f"-> {self.fq_name} [{self.kind}] (modeled external)"]
        if self.target_kind == "lexical":
            line = self.range.start_line if self.range else 0
            return [f"-> lexical binder `{self.name}` [{self.kind}] at line {line}"]
        if self.target_kind == "unresolved":
            return [f"-> unresolved ({self.status})"]
        return []


@dataclass(frozen=True)
class CodeQueryOccurrence:
    """One classified identifier position.

    ``ast_id`` is the content-scoped identity of the underlying AST node and is
    equal to the ``ast_id`` a structural capture over the same node reports.
    That string equality is the correlation join; do not compare ranges or
    spellings instead. ``id`` additionally distinguishes the role.
    """

    id: str
    ast_id: str
    path: str
    language: str
    occurrence_class: str
    role: str
    namespace: str
    range: CodeQueryRange
    start_byte: int
    end_byte: int
    raw_spelling: str
    target: CodeQueryOccurrenceTarget
    enclosing_symbol: str | None = None
    decoded_spelling: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryOccurrence:
        return cls(
            id=data["id"],
            ast_id=data["ast_id"],
            path=data["path"],
            language=data["language"],
            occurrence_class=data["class"],
            role=data["role"],
            namespace=data["namespace"],
            range=CodeQueryRange.from_dict(data["range"]),
            start_byte=data["start_byte"],
            end_byte=data["end_byte"],
            raw_spelling=data["raw_spelling"],
            target=CodeQueryOccurrenceTarget.from_dict(data["target"]),
            enclosing_symbol=data.get("enclosing_symbol"),
            decoded_spelling=data.get("decoded_spelling"),
            **_query_provenance_fields(data),
        )

    @property
    def effective_spelling(self) -> str:
        """The spelling to compare against a declared name."""
        return self.decoded_spelling or self.raw_spelling

    def render_text(self) -> str:
        header = (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[occurrence; {self.occurrence_class}; {self.role}; {self.namespace}] "
            f"`{self.raw_spelling}`"
        )
        if self.decoded_spelling is not None:
            header += f" (decodes to `{self.decoded_spelling}`)"
        if self.enclosing_symbol is not None:
            header += f" in {self.enclosing_symbol}"
        return "\n".join([header, *(f"  {line}" for line in self.target.render_text())])


@dataclass(frozen=True)
class CodeQueryLexicalScope:
    """One lexical scope of a file.

    ``ast_id`` is absent for exactly one scope per file: the synthesized
    whole-file scope, which no grammar gives an AST node. Every other scope
    joins with a structural capture over the same node by ``ast_id`` equality.
    """

    id: str
    path: str
    language: str
    index: int
    range: CodeQueryRange
    start_byte: int
    end_byte: int
    ast_id: str | None = None
    kind: str | None = None
    parent_index: int | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryLexicalScope:
        return cls(
            id=data["id"],
            path=data["path"],
            language=data["language"],
            index=data["index"],
            range=CodeQueryRange.from_dict(data["range"]),
            start_byte=data["start_byte"],
            end_byte=data["end_byte"],
            ast_id=data.get("ast_id"),
            kind=data.get("kind"),
            parent_index=data.get("parent_index"),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        header = (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[lexical_scope #{self.index}; {self.kind or 'file'}]"
        )
        if self.parent_index is not None:
            return f"{header}\n  inside scope #{self.parent_index}"
        return header


@dataclass(frozen=True)
class CodeQueryImportBinder:
    """What an import binder contributes, as far as the adapter can state it.

    ``target_segments`` is empty when the adapter records no parser-derived
    import path. That is a stated gap, not a claim that the import has no
    target.
    """

    local_name: str
    target_segments: list[str]
    wildcard: bool
    boundary: str
    alias: str | None = None
    wildcard_ambiguous: bool | None = None

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryImportBinder:
        return cls(
            local_name=data["local_name"],
            target_segments=list(data.get("target_segments", [])),
            wildcard=bool(data["wildcard"]),
            boundary=data["boundary"],
            alias=data.get("alias"),
            wildcard_ambiguous=data.get("wildcard_ambiguous"),
        )


@dataclass(frozen=True)
class CodeQueryBinding:
    """One name a lexical scope introduces.

    ``ast_id`` is absent when the binder's local name is not spelled by a
    classified token, which is how a wildcard import and an adapter without a
    structured import path surface. ``shadowed`` is ``True`` only for rows a
    ``binding_of`` step with ``include_shadowed`` emitted as losers.
    ``reached_from_ast_id`` is present exactly on rows a ``binding_of``
    step produced and names the occurrence the row is the binding of,
    so a correlated consumer can join the answer back to its own capture.
    """

    id: str
    path: str
    language: str
    name: str
    kind: str
    hoisting: str
    namespace: str
    range: CodeQueryRange
    start_byte: int
    end_byte: int
    activation_start_byte: int
    activation_end_byte: int
    declaring_scope_index: int
    source_order: int
    visibility: str
    ast_id: str | None = None
    import_binder: CodeQueryImportBinder | None = None
    shadowed: bool = False
    reached_from_ast_id: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryBinding:
        import_data = data.get("import")
        return cls(
            id=data["id"],
            path=data["path"],
            language=data["language"],
            name=data["name"],
            kind=data["kind"],
            hoisting=data["hoisting"],
            namespace=data["namespace"],
            range=CodeQueryRange.from_dict(data["range"]),
            start_byte=data["start_byte"],
            end_byte=data["end_byte"],
            activation_start_byte=data["activation_start_byte"],
            activation_end_byte=data["activation_end_byte"],
            declaring_scope_index=data["declaring_scope_index"],
            source_order=data["source_order"],
            visibility=data["visibility"],
            ast_id=data.get("ast_id"),
            import_binder=(
                CodeQueryImportBinder.from_dict(import_data) if import_data else None
            ),
            shadowed=bool(data.get("shadowed", False)),
            reached_from_ast_id=data.get("reached_from_ast_id"),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        suffix = " (shadowed)" if self.shadowed else ""
        header = (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[binding; {self.kind}; {self.hoisting}] `{self.name}`{suffix}"
        )
        detail = (
            f"  declared in scope #{self.declaring_scope_index}, "
            f"active over bytes {self.activation_start_byte}.."
            f"{self.activation_end_byte}"
        )
        return f"{header}\n{detail}"


@dataclass(frozen=True)
class CodeQueryCandidateRef:
    """What a resolution candidate points at.

    Only ``unit`` carries a workspace declaration for ``candidate_target``.
    A modeled candidate instead carries its pack-declared symbol ID and
    mandatory defining provider; its name is presentation only.
    """

    candidate_kind: str
    name: str
    provider: dict[str, str] | None = None
    symbol_id: str | None = None
    unit: CodeQueryDeclaration | None = None
    kind: str | None = None
    range: CodeQueryRange | None = None
    path: str | None = None
    ast_id: str | None = None

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryCandidateRef:
        candidate_kind = data["candidate_kind"]
        unit = data.get("unit")
        range_data = data.get("range")
        return cls(
            candidate_kind=candidate_kind,
            name=(
                CodeQueryDeclaration.from_dict(unit).fq_name
                if unit
                else data.get("name", "")
            ),
            unit=CodeQueryDeclaration.from_dict(unit) if unit else None,
            kind=data.get("kind"),
            range=CodeQueryRange.from_dict(range_data) if range_data else None,
            path=data.get("path"),
            ast_id=data.get("ast_id"),
            provider=data["provider"] if candidate_kind == "modeled" else None,
            symbol_id=data["symbol_id"] if candidate_kind == "modeled" else None,
        )


@dataclass(frozen=True)
class CodeQueryResolutionCandidate:
    """One candidate the resolver considered for one reference.

    ``tier`` is ``None`` when the recording seam could not name a precedence
    tier. That is *unattributed*, never "the weakest tier": a policy comparing
    tiers must treat it as inconclusive. ``trace_completeness`` of
    ``selection_only`` likewise means an absent rejection row says nothing.
    """

    id: str
    ast_id: str
    path: str
    language: str
    range: CodeQueryRange
    start_byte: int
    end_byte: int
    ordinal: int
    outcome: str
    boundary: str
    visibility: str
    trace_completeness: str
    candidate: CodeQueryCandidateRef
    tier: str | None = None
    rejection_reason: str | None = None
    external_target: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryResolutionCandidate:
        return cls(
            **_query_ast_record_location_fields(data),
            ordinal=data["ordinal"],
            outcome=data["outcome"],
            boundary=data["boundary"],
            visibility=data["visibility"],
            trace_completeness=data["trace_completeness"],
            candidate=CodeQueryCandidateRef.from_dict(data["candidate"]),
            tier=data.get("tier"),
            rejection_reason=data.get("rejection_reason"),
            external_target=data.get("external_target"),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        header = (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[resolution_candidate; {self.tier or 'unattributed'}; {self.outcome}] "
            f"{self.candidate.candidate_kind} `{self.candidate.name}`"
        )
        lines = [header]
        if self.rejection_reason is not None:
            lines.append(f"  rejected: {self.rejection_reason}")
        lines.append(
            f"  boundary {self.boundary}, trace {self.trace_completeness}"
        )
        return "\n".join(lines)


@dataclass(frozen=True)
class CodeQueryReferenceEdge:
    """One canonical reference edge from a use site to a target declaration.

    The row shape is the same whichever producer derived it, and
    ``provenance`` says which one did: ``forward`` for the resolver's own
    resolved targets of one token, ``inverse`` for the sites the usage index
    enumerates for one declaration. Every classification a parity comparison
    depends on is an explicit field, never inferred from counts.

    ``ast_id`` is absent when the producer cannot address the site token as a
    facts-arena node; where it is present, string equality with a capture's or
    an occurrence's ``ast_id`` is the correlation join.
    ``enclosing_declaration`` is absent when no indexed declaration encloses
    the site. ``reference_facets`` separates proven and undecided kinds.
    ``generation`` is the workspace generation the edge was derived in; a
    comparison must refuse to relate rows from two generations.

    ``provenance_direction`` is the wire's ``edge_provenance`` key: the
    producer that derived the row, renamed on the wire so the result item's
    branch-trace ``provenance`` list cannot shadow it under full detail.
    """

    id: str
    path: str
    language: str
    range: CodeQueryRange
    start_byte: int
    end_byte: int
    target: CodeQueryDeclaration
    proof: str
    usage_kind: str
    site_class: str
    owner_relation: str
    provenance_direction: str
    generation: int
    reference_facets: CodeQueryReferenceFacets
    ast_id: str | None = None
    enclosing_declaration: CodeQueryDeclaration | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryReferenceEdge:
        return cls(
            **_query_record_location_fields(data),
            **_query_reference_site_fields(data),
            site_class=data["site_class"],
            owner_relation=data["owner_relation"],
            provenance_direction=data["edge_provenance"],
            generation=int(data["generation"]),
            ast_id=data.get("ast_id"),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        header = (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[reference_edge; {self.provenance_direction or 'unstated'}; {self.proof}; "
            f"{self.usage_kind}] -> {self.target.fq_name} [{self.target.kind}]"
        )
        detail = (
            f"  facets known={self.reference_facets.known}, undecided={self.reference_facets.undecided}, "
            f"site {self.site_class}, relation {self.owner_relation}, "
            f"generation {self.generation}"
        )
        return f"{header}\n{detail}"


def _query_state_event_fields(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": data["id"],
        "path": data["path"],
        "range": CodeQueryRange.from_dict(data["range"]),
        "event_class": data["event_class"],
        "subject": data["subject"],
        "program_point": int(data["program_point"]),
        "ast_id": data.get("ast_id"),
        "member": data.get("member"),
    }


@dataclass(frozen=True)
class CodeQueryStateEventRef:
    """One end of a flow relation, rendered inline on the relation row (#1480)."""

    id: str
    path: str
    range: CodeQueryRange
    event_class: str
    subject: str
    program_point: int
    ast_id: str | None = None
    member: str | None = None

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryStateEventRef:
        return cls(**_query_state_event_fields(data))


@dataclass(frozen=True)
class CodeQueryStateEvent:
    """One flow-sensitive state event: an establishment, kill, or read (#1480).

    The event is anchored to ``program_point`` of the control-flow graph
    ``procedure_id`` names, and derived from the production semantic IR alone.
    Source order and containment are never evidence for a state event.

    ``subject`` is ``binding`` or ``property``; ``member`` is present only for a
    property subject. ``subject_value`` is the lowered value the subject is
    identified by, so two events of one subject inside one procedure carry the
    same number.

    ``completeness`` is ``complete`` exactly when the derivation answered this
    row's own axis, and ``uncovered_axes`` names every axis it left uncovered.
    A ``partial`` row is not a weaker event: it says the row *set* may be
    missing members, which the response's diagnostics also report.
    """

    id: str
    procedure_id: str
    path: str
    language: str
    range: CodeQueryRange
    start_byte: int
    end_byte: int
    event_class: str
    subject: str
    subject_value: int
    program_point: int
    value: int
    completeness: str
    generation: int
    ast_id: str | None = None
    member: str | None = None
    uncovered_axes: list[str] = field(default_factory=list)
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryStateEvent:
        return cls(
            **_query_state_event_fields(data),
            procedure_id=data["procedure_id"],
            language=data["language"],
            start_byte=data["start_byte"],
            end_byte=data["end_byte"],
            subject_value=int(data["subject_value"]),
            value=int(data["value"]),
            completeness=data["completeness"],
            generation=int(data["generation"]),
            uncovered_axes=list(data.get("uncovered_axes", [])),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        subject = self.subject + (f".{self.member}" if self.member else "")
        header = (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[state_event; {self.event_class}; {subject}]"
        )
        detail = (
            f"  point {self.program_point}, value {self.value}, "
            f"{self.completeness}, generation {self.generation}"
        )
        lines = [header, detail]
        if self.uncovered_axes:
            lines.append(f"  uncovered axes: {', '.join(self.uncovered_axes)}")
        return "\n".join(lines)


def _query_relation_identity_fields(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": data["id"],
        "procedure_id": data["procedure_id"],
        **_query_source_location_fields(data),
        "relation": data["relation"],
        "certainty": data["certainty"],
    }


def _query_relation_completion_fields(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "completeness": data["completeness"],
        "generation": int(data["generation"]),
    }


@dataclass(frozen=True)
class CodeQueryFlowRelation:
    """One flow relation between two state events of one procedure (#1480).

    ``source`` is always the establishment or kill end and ``target`` the read
    end. ``relation`` is ``reaching``, ``dominates``, or ``same_evaluation``;
    ``certainty`` is ``exact`` when the relation holds on every path and ``may``
    otherwise.

    The row carries no subject of its own: a ``same_evaluation`` row
    legitimately relates two different subjects, such as a property write to a
    binding read.
    """

    id: str
    procedure_id: str
    path: str
    language: str
    range: CodeQueryRange
    relation: str
    certainty: str
    source: CodeQueryStateEventRef
    target: CodeQueryStateEventRef
    completeness: str
    generation: int
    uncovered_axes: list[str] = field(default_factory=list)
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryFlowRelation:
        return cls(
            **_query_relation_identity_fields(data),
            source=CodeQueryStateEventRef.from_dict(data["source"]),
            target=CodeQueryStateEventRef.from_dict(data["target"]),
            **_query_relation_completion_fields(data),
            uncovered_axes=list(data.get("uncovered_axes", [])),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        header = (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[flow_relation; {self.relation}; {self.certainty}] "
            f"{self.source.event_class} -> {self.target.event_class}"
        )
        detail = (
            f"  source {self.source.path}:{self.source.range.start_line} "
            f"point {self.source.program_point}, "
            f"target {self.target.path}:{self.target.range.start_line} "
            f"point {self.target.program_point}"
        )
        lines = [header, detail, f"  {self.completeness}, generation {self.generation}"]
        if self.uncovered_axes:
            lines.append(f"  uncovered axes: {', '.join(self.uncovered_axes)}")
        return "\n".join(lines)


@dataclass(frozen=True)
class CodeQueryRewriteStep:
    """One step of a bounded rewrite chase (#1480).

    ``state_key`` is the *semantic* state the cycle check keys on, which is not
    the rewritten object: the object usually grows every hop and can never
    repeat, so keying on it would never detect a cycle. ``rule`` names which
    rewrite fired, so a step sequence reads as a derivation.
    """

    state_key: str
    input: str
    output: str
    rule: str

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryRewriteStep:
        return cls(
            state_key=data["state_key"],
            input=data["input"],
            output=data["output"],
            rule=data["rule"],
        )


@dataclass(frozen=True)
class CodeQueryRewritePath:
    """One bounded chase through one declared finite rewrite domain (#1480).

    ``declared_bound`` is the size of the finite state space the domain walks,
    named by the chase itself rather than an arbitrary cap, and ``steps`` is the
    ordered derivation that bound governs.

    The three outcomes mean different things. ``converged`` carries
    ``fixed_point``. ``cycle`` carries ``witness``, the ordered state sequence
    whose last element repeats its first and closes the loop -- a concrete
    counterexample. ``exceeded_budget`` carries only ``explored``: it is absence
    of evidence, never a proven cycle and never a clean convergence.
    """

    id: str
    path: str
    language: str
    range: CodeQueryRange
    start_byte: int
    end_byte: int
    domain: str
    origin_specifier: str
    declared_bound: int
    step_count: int
    outcome: str
    completeness: str
    generation: int
    steps: list[CodeQueryRewriteStep] = field(default_factory=list)
    fixed_point: str | None = None
    witness: list[str] = field(default_factory=list)
    explored: int | None = None
    uncovered_domains: list[str] = field(default_factory=list)
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryRewritePath:
        return cls(
            id=data["id"],
            path=data["path"],
            language=data["language"],
            range=CodeQueryRange.from_dict(data["range"]),
            start_byte=int(data["start_byte"]),
            end_byte=int(data["end_byte"]),
            domain=data["domain"],
            origin_specifier=data["origin_specifier"],
            declared_bound=int(data["declared_bound"]),
            step_count=int(data["step_count"]),
            outcome=data["outcome"],
            completeness=data["completeness"],
            generation=int(data["generation"]),
            steps=[CodeQueryRewriteStep.from_dict(step) for step in data.get("steps", [])],
            fixed_point=data.get("fixed_point"),
            witness=list(data.get("witness", [])),
            explored=data.get("explored"),
            uncovered_domains=list(data.get("uncovered_domains", [])),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        header = (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[rewrite_path; {self.domain}; {self.outcome}] {self.origin_specifier}"
        )
        lines = [
            header,
            f"  {self.step_count} of {self.declared_bound} steps, generation {self.generation}",
        ]
        for step in self.steps:
            lines.append(f"  [{step.state_key}] {step.input} -> {step.output} ({step.rule})")
        if self.fixed_point is not None:
            lines.append(f"  fixed point: {self.fixed_point}")
        if self.witness:
            lines.append(f"  cycle witness: {' -> '.join(self.witness)}")
        if self.explored is not None:
            lines.append(f"  explored {self.explored} steps before the bound")
        if self.uncovered_domains:
            lines.append(f"  uncovered domains: {', '.join(self.uncovered_domains)}")
        return "\n".join(lines)


@dataclass(frozen=True)
class CodeQueryQualifiedPath:
    """One qualified-path chain: a linear sequence of segments (#1475).

    ``ast_id`` is the terminal segment token's AST identity, the equijoin key
    with captures and occurrence rows over the same token.
    """

    id: str
    ast_id: str
    path: str
    language: str
    range: CodeQueryRange
    start_byte: int
    end_byte: int
    segment_count: int
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryQualifiedPath:
        return cls(
            **_query_ast_record_location_fields(data),
            segment_count=data["segment_count"],
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[qualified_path; {self.segment_count} segments]"
        )


@dataclass(frozen=True)
class CodeQueryPathSegment:
    """One segment of one qualified path (#1475).

    ``ast_id`` is absent for a segment whose token is not a fact (Rust's
    ``crate``/``self``/``super`` path keywords): its position in the path is
    real, its structural identity is genuinely absent. ``namespace`` is absent
    when neither the adapter's classification nor resolution states one --
    never a guessed value. ``resolution_status`` is absent when resolution was
    not derived, which is different from "nothing considered".
    """

    id: str
    path: str
    language: str
    range: CodeQueryRange
    start_byte: int
    end_byte: int
    path_ast_id: str
    ordinal: int
    text: str
    ast_id: str | None = None
    namespace: str | None = None
    generic_arity: int | None = None
    resolution_status: str | None = None
    target_count: int | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryPathSegment:
        return cls(
            **_query_record_location_fields(data),
            path_ast_id=data["path_ast_id"],
            ordinal=data["ordinal"],
            text=data["text"],
            ast_id=data.get("ast_id"),
            namespace=data.get("namespace"),
            generic_arity=data.get("generic_arity"),
            resolution_status=data.get("resolution_status"),
            target_count=data.get("target_count"),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        header = (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[path_segment #{self.ordinal}] `{self.text}`"
        )
        details = []
        if self.namespace is not None:
            details.append(f"namespace {self.namespace}")
        if self.generic_arity is not None:
            details.append(f"{self.generic_arity} generic args")
        if self.resolution_status is not None:
            suffix = ""
            if self.target_count:
                suffix = f" ({self.target_count} target(s))"
            details.append(f"resolves: {self.resolution_status}{suffix}")
        if details:
            return "\n".join([header, *(f"  {line}" for line in details)])
        return header


@dataclass(frozen=True)
class CodeQueryGeneratedDeclaration:
    """One declaration a generation site materialized, with the literal
    naming argument that produced it."""

    fq_name: str
    argument_start_byte: int
    argument_end_byte: int
    argument_range: CodeQueryRange

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryGeneratedDeclaration:
        return cls(
            fq_name=data["fq_name"],
            argument_start_byte=data["argument_start_byte"],
            argument_end_byte=data["argument_end_byte"],
            argument_range=CodeQueryRange.from_dict(data["argument_range"]),
        )


@dataclass(frozen=True)
class CodeQueryGenerationSite:
    """One construct that materializes declarations.

    ``input`` is ``literal`` when ``generated`` is the exact set, and
    ``dynamic`` when the site generates declarations the analyzer cannot
    name, so the set is explicitly not the whole answer.
    """

    id: str
    path: str
    language: str
    range: CodeQueryRange
    start_byte: int
    end_byte: int
    kind: str
    input: str
    generated_count: int
    generated: list[CodeQueryGeneratedDeclaration]
    ast_id: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryGenerationSite:
        return cls(
            **_query_record_location_fields(data),
            kind=data["kind"],
            input=data["input"],
            generated_count=data["generated_count"],
            generated=[
                CodeQueryGeneratedDeclaration.from_dict(entry)
                for entry in data.get("generated", [])
            ],
            ast_id=data.get("ast_id"),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        header = (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[generation_site {self.kind}; {self.input}] "
            f"generates {self.generated_count} declaration(s)"
        )
        lines = [header]
        lines.extend(f"  -> {entry.fq_name}" for entry in self.generated)
        return "\n".join(lines)


@dataclass(frozen=True)
class CodeQueryExport:
    """One export declaration."""

    id: str
    path: str
    language: str
    range: CodeQueryRange
    start_byte: int
    end_byte: int
    form: str
    exported_name: str
    ast_id: str | None = None
    target_fq_name: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryExport:
        return cls(
            **_query_record_location_fields(data),
            form=data["form"],
            exported_name=data["exported_name"],
            ast_id=data.get("ast_id"),
            target_fq_name=data.get("target_fq_name"),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        header = (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[export {self.form}] {self.exported_name}"
        )
        if self.target_fq_name is not None:
            return f"{header} -> {self.target_fq_name}"
        return header


@dataclass(frozen=True)
class CodeQueryDeclarationState:
    """The state of one declaration: where it came from and what it must not
    be mistaken for."""

    id: str
    path: str
    language: str
    fq_name: str
    unit_kind: str
    origin: str
    declaration_only: bool
    config_gated: bool
    ast_id: str | None = None
    range: CodeQueryRange | None = None
    start_byte: int | None = None
    end_byte: int | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryDeclarationState:
        range_data = data.get("range")
        return cls(
            id=data["id"],
            path=data["path"],
            language=data["language"],
            fq_name=data["fq_name"],
            unit_kind=data["unit_kind"],
            origin=data["origin"],
            declaration_only=bool(data["declaration_only"]),
            config_gated=bool(data["config_gated"]),
            ast_id=data.get("ast_id"),
            range=CodeQueryRange.from_dict(range_data) if range_data else None,
            start_byte=data.get("start_byte"),
            end_byte=data.get("end_byte"),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        header = (
            f"{self.path} [declaration_state {self.origin}] "
            f"{self.fq_name} ({self.unit_kind})"
        )
        flags = []
        if self.declaration_only:
            flags.append("declaration-only")
        if self.config_gated:
            flags.append("config-gated")
        if flags:
            return f"{header} {' '.join(flags)}"
        return header


@dataclass(frozen=True)
class CodeQueryJsxAttributeValue:
    """One exact operand projected from a JSX attribute.

    ``range`` and ``ast_id`` belong to the normalized operand, not to the
    enclosing attribute, which is what makes the row usable as a policy sink
    subject. ``coverage`` states whether the projection saw the whole
    attribute; ``reason`` says why when it did not.
    """

    id: str
    ast_id: str
    path: str
    language: str
    range: CodeQueryRange
    text: str
    element_identity: str
    attribute_kind: str
    coverage: str
    element_name: str | None = None
    attribute_name: str | None = None
    property_name: str | None = None
    reason: str | None = None
    component: CodeQueryDeclaration | None = None
    attribute_target: CodeQueryDeclaration | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryJsxAttributeValue:
        return cls(
            id=data["id"],
            ast_id=data["ast_id"],
            **_query_source_location_fields(data),
            text=data["text"],
            element_identity=data["element_identity"],
            attribute_kind=data["attribute_kind"],
            coverage=data["coverage"],
            element_name=data.get("element_name"),
            attribute_name=data.get("attribute_name"),
            property_name=data.get("property_name"),
            reason=data.get("reason"),
            component=_optional_declaration(data, "component"),
            attribute_target=_optional_declaration(data, "attribute_target"),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        attribute = self.attribute_name or self.attribute_kind
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[jsx attribute value; {self.element_identity}; {self.coverage}] "
            f"{self.element_name or 'unnamed'}.{attribute} = `{self.text}`"
        )


@dataclass(frozen=True)
class CodeQueryMemberTarget:
    """One member a member-target analysis resolved to.

    The declaration fields are absent when the workspace indexes no
    declaration for the member, which is why ``name``, ``fq_name`` and
    ``kind`` are the only guaranteed identity.

    The row's ``semantic_model`` and ``receiver_semantic_model`` provenance
    objects are not mirrored here, the same choice
    :class:`CodeQueryDeclaration` makes: model provenance is a nested
    document rather than a row field, and ``model_id``/``pack_id`` on the
    evidence rows carry the identities a policy joins on.
    """

    id: str
    name: str
    fq_name: str
    kind: str
    member_form: str | None = None
    trivial_property: bool | None = None
    path: str | None = None
    language: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    signature: str | None = None
    node_range: CodeQueryRange | None = None
    receiver_id: str | None = None
    receiver_fq_name: str | None = None
    receiver_kind: str | None = None
    receiver_declaration: CodeQueryDeclaration | None = None
    receiver_proof: str | None = None
    receiver_binding_path: str | None = None
    receiver_binding_range: CodeQueryRange | None = None
    declaration: CodeQueryDeclaration | None = None

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryMemberTarget:
        return cls(
            id=data["id"],
            name=data["name"],
            fq_name=data["fq_name"],
            kind=data["kind"],
            member_form=data.get("member_form"),
            trivial_property=data.get("trivial_property"),
            path=data.get("path"),
            language=data.get("language"),
            start_line=_optional_int(data, "start_line"),
            end_line=_optional_int(data, "end_line"),
            signature=data.get("signature"),
            node_range=_optional_range(data, "node_range"),
            receiver_id=data.get("receiver_id"),
            receiver_fq_name=data.get("receiver_fq_name"),
            receiver_kind=data.get("receiver_kind"),
            receiver_declaration=_optional_declaration(data, "receiver_declaration"),
            receiver_proof=data.get("receiver_proof"),
            receiver_binding_path=data.get("receiver_binding_path"),
            receiver_binding_range=_optional_range(data, "receiver_binding_range"),
            declaration=_optional_declaration(data, "declaration"),
        )

    def render_text(self) -> str:
        rendered = f"{self.fq_name} [{self.kind}]"
        if self.receiver_fq_name is not None:
            rendered += f" on {self.receiver_fq_name}"
        return rendered


@dataclass(frozen=True)
class CodeQueryMemberTargetAnalysis:
    """One analyzed member-access site and the members it resolved to.

    ``coverage`` is the axis a policy must read before treating
    ``member_targets`` as the complete member set.
    """

    site_id: str
    path: str
    language: str
    range: CodeQueryRange
    text: str
    input_kind: str
    outcome: str
    coverage: str
    site_ast_id: str | None = None
    member_range: CodeQueryRange | None = None
    capture: str | None = None
    member_targets: list[CodeQueryMemberTarget] = field(default_factory=list)
    reason: str | None = None
    limit: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryMemberTargetAnalysis:
        return cls(
            site_id=data["site_id"],
            **_query_analysis_fields(data),
            coverage=data["coverage"],
            site_ast_id=data.get("site_ast_id"),
            member_range=_optional_range(data, "member_range"),
            member_targets=[
                CodeQueryMemberTarget.from_dict(item)
                for item in data.get("member_targets", [])
            ],
        )

    def render_text(self) -> str:
        lines = [
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[member target analysis; {self.outcome}; {self.coverage}] `{self.text}`"
        ]
        lines.extend(f"  member -> {target.render_text()}" for target in self.member_targets)
        if self.reason is not None:
            lines.append(f"  reason -> {self.reason}")
        if self.limit is not None:
            lines.append(f"  limit -> {self.limit}")
        return "\n".join(lines)


@dataclass(frozen=True)
class CodeQueryReceiverOutcome:
    """The mandatory terminal row for one analyzed receiver or member site.

    The row exists even when the site resolved to nothing, and ``coverage``
    states whether that emptiness is exhaustive. Reading ``candidate_count``
    without ``coverage`` turns an unknown site into a proven-empty one.
    """

    id: str
    site_id: str
    path: str
    language: str
    range: CodeQueryRange
    analysis_kind: str
    outcome: str
    coverage: str
    candidate_count: int
    candidates_truncated: bool
    setup_nodes: int
    summary_expansions: int
    scope_nodes: int
    site_ast_id: str | None = None
    reason: str | None = None
    limit: str | None = None
    semantic_unsupported: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryReceiverOutcome:
        return cls(
            **_receiver_dispatch_outcome_fields(data),
            analysis_kind=data["analysis_kind"],
            candidate_count=int(data["candidate_count"]),
            candidates_truncated=bool(data["candidates_truncated"]),
            setup_nodes=int(data["setup_nodes"]),
            summary_expansions=int(data["summary_expansions"]),
            scope_nodes=int(data["scope_nodes"]),
            reason=data.get("reason"),
            limit=data.get("limit"),
        )

    def render_text(self) -> str:
        header = (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[receiver outcome; {self.analysis_kind}; {self.outcome}; {self.coverage}] "
            f"{self.candidate_count} candidate"
            f"{'' if self.candidate_count == 1 else 's'}"
        )
        if self.candidates_truncated:
            header += " (truncated)"
        details = []
        if self.reason is not None:
            details.append(f"reason {self.reason}")
        if self.limit is not None:
            details.append(f"limit {self.limit}")
        if self.semantic_unsupported is not None:
            details.append(f"unsupported {self.semantic_unsupported}")
        if details:
            return f"{header}\n  {', '.join(details)}"
        return header


@dataclass(frozen=True)
class CodeQueryReceiverEvidence:
    """One typed receiver value retained for a site.

    Evidence rows are meaningful only beside their site's
    ``receiver_outcome`` row: an empty evidence set alone never proves an
    empty value set. Factory chains are parent-linked through
    ``parent_evidence_id`` rather than nested.
    """

    id: str
    site_id: str
    path: str
    range: CodeQueryRange
    ordinal: int
    chain_hop: int
    evidence_kind: str
    proof: str
    completeness: str
    site_ast_id: str | None = None
    parent_evidence_id: str | None = None
    declaration_id: str | None = None
    declaration_fq_name: str | None = None
    declaration_kind: str | None = None
    model_id: str | None = None
    pack_id: str | None = None
    factory_id: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryReceiverEvidence:
        return cls(
            id=data["id"],
            site_id=data["site_id"],
            path=data["path"],
            range=CodeQueryRange.from_dict(data["range"]),
            ordinal=int(data["ordinal"]),
            chain_hop=int(data["chain_hop"]),
            evidence_kind=data["evidence_kind"],
            proof=data["proof"],
            completeness=data["completeness"],
            site_ast_id=data.get("site_ast_id"),
            parent_evidence_id=data.get("parent_evidence_id"),
            declaration_id=data.get("declaration_id"),
            declaration_fq_name=data.get("declaration_fq_name"),
            declaration_kind=data.get("declaration_kind"),
            model_id=data.get("model_id"),
            pack_id=data.get("pack_id"),
            factory_id=data.get("factory_id"),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        target = self.declaration_fq_name or self.model_id or "unresolved"
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[receiver evidence; {self.evidence_kind}; {self.proof}/{self.completeness}] "
            f"#{self.ordinal} hop {self.chain_hop} -> {target}"
        )


@dataclass(frozen=True)
class CodeQueryFieldWriteValue:
    """The exact value written by one proven static-member assignment.

    ``range`` and ``text`` belong to the right-hand operand, so the row is
    the ``matched-value`` subject; the other ranges retain the write relation
    without changing that.
    """

    id: str
    write_site_id: str
    assignment_ast_id: str
    left_ast_id: str
    receiver_ast_id: str
    member_ast_id: str
    rhs_ast_id: str
    path: str
    language: str
    range: CodeQueryRange
    text: str
    assignment_range: CodeQueryRange
    receiver_range: CodeQueryRange
    member_range: CodeQueryRange
    receiver_identity_id: str
    member_target_id: str
    member_target: CodeQueryMemberTarget
    proof: str
    completeness: str
    coverage: str
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryFieldWriteValue:
        return cls(
            id=data["id"],
            write_site_id=data["write_site_id"],
            assignment_ast_id=data["assignment_ast_id"],
            left_ast_id=data["left_ast_id"],
            receiver_ast_id=data["receiver_ast_id"],
            member_ast_id=data["member_ast_id"],
            rhs_ast_id=data["rhs_ast_id"],
            path=data["path"],
            language=data["language"],
            range=CodeQueryRange.from_dict(data["range"]),
            text=data["text"],
            assignment_range=CodeQueryRange.from_dict(data["assignment_range"]),
            receiver_range=CodeQueryRange.from_dict(data["receiver_range"]),
            member_range=CodeQueryRange.from_dict(data["member_range"]),
            receiver_identity_id=data["receiver_identity_id"],
            member_target_id=data["member_target_id"],
            member_target=CodeQueryMemberTarget.from_dict(data["member_target"]),
            proof=data["proof"],
            completeness=data["completeness"],
            coverage=data["coverage"],
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[field write value; {self.proof}/{self.completeness}; {self.coverage}] "
            f"{self.member_target.fq_name} = `{self.text}`"
        )


@dataclass(frozen=True)
class CodeQueryRuntimeKeyedReadValue:
    """One activation-aware runtime keyed read and its proof state.

    Endpoint rows carry the exact runtime observation. Terminal rows retain
    the typed exclusion or incompleteness evidence when no endpoint can be
    published.
    """

    id: str
    path: str
    language: str
    range: CodeQueryRange
    text: str
    runtime: str
    global_name: str
    container: str
    key_kind: str
    source_origin: str
    outcome: str
    proof: str
    completeness: str
    conclusive_exclusion: bool
    terminal: bool
    property: str | None = None
    index: int | None = None
    active_model_set_hash: str | None = None
    refinement_identity: str | None = None
    exposure_id: str | None = None
    behavior_id: str | None = None
    limitations: list[str] = field(default_factory=list)
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryRuntimeKeyedReadValue:
        return cls(
            id=data["id"],
            path=data["path"],
            language=data["language"],
            range=CodeQueryRange.from_dict(data["range"]),
            text=data["text"],
            runtime=data["runtime"],
            global_name=data["global"],
            container=data["container"],
            key_kind=data["key_kind"],
            source_origin=data["source_origin"],
            outcome=data["outcome"],
            proof=data["proof"],
            completeness=data["completeness"],
            conclusive_exclusion=bool(data["conclusive_exclusion"]),
            terminal=bool(data["terminal"]),
            property=data.get("property"),
            index=_optional_int(data, "index"),
            active_model_set_hash=data.get("active_model_set_hash"),
            refinement_identity=data.get("refinement_identity"),
            exposure_id=data.get("exposure_id"),
            behavior_id=data.get("behavior_id"),
            limitations=list(data.get("limitations", [])),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        key = self.property if self.property is not None else self.index
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[keyed read value; {self.outcome}; {self.proof}/{self.completeness}] "
            f"{self.runtime}.{self.global_name}.{self.container}[{key}]"
        )


@dataclass(frozen=True)
class CodeQueryCallShape:
    """The mandatory structured outcome row for one exact call site.

    Group and argument rows may be empty; ``coverage`` is what says how much
    of the shape the analyzer could see.
    """

    id: str
    site_id: str
    site_ast_id: str
    path: str
    language: str
    range: CodeQueryRange
    call_kind: str
    coverage: str
    group_count: int
    argument_count: int
    callee_range: CodeQueryRange | None = None
    callee_name: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryCallShape:
        return cls(
            id=data["id"],
            site_id=data["site_id"],
            site_ast_id=data["site_ast_id"],
            **_query_source_location_fields(data),
            call_kind=data["call_kind"],
            coverage=data["coverage"],
            group_count=int(data["group_count"]),
            argument_count=int(data["argument_count"]),
            callee_range=_optional_range(data, "callee_range"),
            callee_name=data.get("callee_name"),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[call shape; {self.call_kind}; {self.coverage}] "
            f"{self.callee_name or 'unnamed'} "
            f"({self.group_count} group"
            f"{'' if self.group_count == 1 else 's'}, "
            f"{self.argument_count} argument"
            f"{'' if self.argument_count == 1 else 's'})"
        )


@dataclass(frozen=True)
class CodeQueryCallArgumentGroup:
    """One ordered argument-list group of a call shape."""

    id: str
    site_id: str
    path: str
    range: CodeQueryRange
    group_index: int
    kind: str
    argument_count: int
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryCallArgumentGroup:
        return cls(
            id=data["id"],
            site_id=data["site_id"],
            path=data["path"],
            range=CodeQueryRange.from_dict(data["range"]),
            group_index=int(data["group_index"]),
            kind=data["kind"],
            argument_count=int(data["argument_count"]),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[argument group; {self.kind}] #{self.group_index} "
            f"{self.argument_count} argument"
            f"{'' if self.argument_count == 1 else 's'}"
        )


@dataclass(frozen=True)
class CodeQueryCallShapeArgument:
    """One ordered argument inside one argument-list group.

    This is the ``call_argument`` row of the call-shape family. It is not the
    same shape as :class:`CodeQueryCallArgument`, which travels inline on a
    ``call_site`` row.
    """

    id: str
    group_id: str
    site_id: str
    path: str
    range: CodeQueryRange
    argument_index: int
    spread: bool
    name: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryCallShapeArgument:
        return cls(
            id=data["id"],
            group_id=data["group_id"],
            site_id=data["site_id"],
            path=data["path"],
            range=CodeQueryRange.from_dict(data["range"]),
            argument_index=int(data["argument_index"]),
            spread=bool(data["spread"]),
            name=data.get("name"),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        name = f" {self.name}" if self.name is not None else ""
        spread = " spread" if self.spread else ""
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[argument] #{self.argument_index}{name}{spread}"
        )


@dataclass(frozen=True)
class CodeQueryCallBinding:
    """One normalized actual-to-formal binding of one exact call site.

    ``site_id``, ``group_id`` and ``argument_id`` are call-shape identities,
    so a policy reaches "the actual passed to formal `timeout`" by joining
    ids rather than by comparing ranges or callee text. ``terminal`` marks
    the row that states the call's status when no pair could be produced, so
    an empty binding set is never a claim that the call binds nothing.
    """

    id: str
    site_id: str
    site_ast_id: str
    path: str
    language: str
    range: CodeQueryRange
    dispatch_outcome: str
    dispatch_coverage: str
    dispatch_target_count: int
    dispatch_targets_truncated: bool
    selector_exact: bool
    mapping: str
    coverage: str
    actual_count: int
    bound_count: int
    terminal: bool
    group_id: str | None = None
    argument_id: str | None = None
    target: CodeQueryDeclaration | None = None
    semantic_target_id: str | None = None
    target_origin: str | None = None
    dispatch_proof: str | None = None
    dispatch_completeness: str | None = None
    selector_proof: str | None = None
    selector_summary_id: str | None = None
    selector_summary_model_id: str | None = None
    selector_summary_pack_id: str | None = None
    selector_summary_active_set_hash: str | None = None
    selector_summary_pack_digest: str | None = None
    selector_summary_pack_version: str | None = None
    selector_summary_record_id: str | None = None
    selector_summary_origin: str | None = None
    selector_summary_model_proof: str | None = None
    selector_summary_completeness: str | None = None
    selector_summary_producer: str | None = None
    selector_summary_producer_version: str | None = None
    signature_id: str | None = None
    model_callable_id: str | None = None
    formal_layout_id: str | None = None
    model_id: str | None = None
    receiver_type_id: str | None = None
    pack_id: str | None = None
    model_active_set_hash: str | None = None
    model_pack_digest: str | None = None
    model_pack_version: str | None = None
    model_record_id: str | None = None
    model_activation_status: str | None = None
    model_activation_reason: str | None = None
    model_activation_source_kind: str | None = None
    model_activation_source_id: str | None = None
    model_origin: str | None = None
    model_proof: str | None = None
    model_completeness: str | None = None
    model_ambiguous: bool | None = None
    model_producer: str | None = None
    model_producer_version: str | None = None
    actual_index: int | None = None
    actual_name: str | None = None
    formal_index: int | None = None
    formal_name: str | None = None
    binding_kind: str | None = None
    conversion: str | None = None
    reason: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryCallBinding:
        model_ambiguous = data.get("model_ambiguous")
        return cls(
            id=data["id"],
            site_id=data["site_id"],
            site_ast_id=data["site_ast_id"],
            path=data["path"],
            language=data["language"],
            range=CodeQueryRange.from_dict(data["range"]),
            dispatch_outcome=data["dispatch_outcome"],
            dispatch_coverage=data["dispatch_coverage"],
            dispatch_target_count=int(data["dispatch_target_count"]),
            dispatch_targets_truncated=bool(data["dispatch_targets_truncated"]),
            selector_exact=bool(data["selector_exact"]),
            mapping=data["mapping"],
            coverage=data["coverage"],
            actual_count=int(data["actual_count"]),
            bound_count=int(data["bound_count"]),
            terminal=bool(data["terminal"]),
            group_id=data.get("group_id"),
            argument_id=data.get("argument_id"),
            target=_optional_declaration(data, "target"),
            semantic_target_id=data.get("semantic_target_id"),
            target_origin=data.get("target_origin"),
            dispatch_proof=data.get("dispatch_proof"),
            dispatch_completeness=data.get("dispatch_completeness"),
            selector_proof=data.get("selector_proof"),
            selector_summary_id=data.get("selector_summary_id"),
            selector_summary_model_id=data.get("selector_summary_model_id"),
            selector_summary_pack_id=data.get("selector_summary_pack_id"),
            selector_summary_active_set_hash=data.get(
                "selector_summary_active_set_hash"
            ),
            selector_summary_pack_digest=data.get("selector_summary_pack_digest"),
            selector_summary_pack_version=data.get("selector_summary_pack_version"),
            selector_summary_record_id=data.get("selector_summary_record_id"),
            selector_summary_origin=data.get("selector_summary_origin"),
            selector_summary_model_proof=data.get("selector_summary_model_proof"),
            selector_summary_completeness=data.get("selector_summary_completeness"),
            selector_summary_producer=data.get("selector_summary_producer"),
            selector_summary_producer_version=data.get(
                "selector_summary_producer_version"
            ),
            signature_id=data.get("signature_id"),
            model_callable_id=data.get("model_callable_id"),
            formal_layout_id=data.get("formal_layout_id"),
            model_id=data.get("model_id"),
            receiver_type_id=data.get("receiver_type_id"),
            pack_id=data.get("pack_id"),
            model_active_set_hash=data.get("model_active_set_hash"),
            model_pack_digest=data.get("model_pack_digest"),
            model_pack_version=data.get("model_pack_version"),
            model_record_id=data.get("model_record_id"),
            model_activation_status=data.get("model_activation_status"),
            model_activation_reason=data.get("model_activation_reason"),
            model_activation_source_kind=data.get("model_activation_source_kind"),
            model_activation_source_id=data.get("model_activation_source_id"),
            model_origin=data.get("model_origin"),
            model_proof=data.get("model_proof"),
            model_completeness=data.get("model_completeness"),
            model_ambiguous=None if model_ambiguous is None else bool(model_ambiguous),
            model_producer=data.get("model_producer"),
            model_producer_version=data.get("model_producer_version"),
            actual_index=_optional_int(data, "actual_index"),
            actual_name=data.get("actual_name"),
            formal_index=_optional_int(data, "formal_index"),
            formal_name=data.get("formal_name"),
            binding_kind=data.get("binding_kind"),
            conversion=data.get("conversion"),
            reason=data.get("reason"),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        if self.terminal:
            subject = "terminal"
        else:
            actual = self.actual_name or (
                "#" + str(self.actual_index) if self.actual_index is not None else "?"
            )
            subject = f"{actual} -> {self.formal_name or '?'}"
        header = (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[call binding; {self.mapping}; {self.coverage}] {subject}"
        )
        detail = (
            f"  dispatch {self.dispatch_outcome}/{self.dispatch_coverage}, "
            f"{self.bound_count} of {self.actual_count} bound"
        )
        if self.reason is not None:
            detail += f", reason {self.reason}"
        return f"{header}\n{detail}"


@dataclass(frozen=True)
class CodeQueryCallEffect:
    """One source-derived direct effect of one exact call site.

    Nothing here is read off source text: ``proof`` and ``coverage`` are the
    dispatch oracle's own words, and the effect itself is what an activated
    semantic-model pack declares for the callee. ``terminal`` marks the row
    that states the site's status when no declaration applies.
    """

    id: str
    site_id: str
    site_ast_id: str
    path: str
    language: str
    range: CodeQueryRange
    classification: str
    derivation: str
    coverage: str
    arm_count: int
    modeled_arm_count: int
    terminal: bool
    target_id: str | None = None
    callee: CodeQueryDeclaration | None = None
    callee_symbol: str | None = None
    effect_id: str | None = None
    timing: str | None = None
    execution_timing: str | None = None
    certainty: str | None = None
    proof: str | None = None
    reason: str | None = None
    pack_id: str | None = None
    model_id: str | None = None
    summary_id: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryCallEffect:
        return cls(
            id=data["id"],
            site_id=data["site_id"],
            site_ast_id=data["site_ast_id"],
            **_query_source_location_fields(data),
            classification=data["classification"],
            derivation=data["derivation"],
            coverage=data["coverage"],
            arm_count=int(data["arm_count"]),
            modeled_arm_count=int(data["modeled_arm_count"]),
            terminal=bool(data["terminal"]),
            target_id=data.get("target_id"),
            callee=_optional_declaration(data, "callee"),
            callee_symbol=data.get("callee_symbol"),
            effect_id=data.get("effect_id"),
            timing=data.get("timing"),
            execution_timing=data.get("execution_timing"),
            certainty=data.get("certainty"),
            proof=data.get("proof"),
            reason=data.get("reason"),
            pack_id=data.get("pack_id"),
            model_id=data.get("model_id"),
            summary_id=data.get("summary_id"),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        subject = self.effect_id or "terminal"
        metric = (
            f"{self.modeled_arm_count} of {self.arm_count} arm"
            f"{'' if self.arm_count == 1 else 's'} modeled"
        )
        return _render_call_summary(
            self.path,
            self.range,
            f"call effect; {self.derivation}; {self.coverage}",
            subject,
            self.callee_symbol,
            metric,
            self.reason,
        )


@dataclass(frozen=True)
class CodeQueryCallResult:
    """One typed result value produced by one exact call site."""

    id: str
    site_id: str
    site_ast_id: str
    call_id: str
    procedure_id: str
    point_id: str
    path: str
    language: str
    range: CodeQueryRange
    ordinal: int
    value_id: int
    proof: str
    completeness: str
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryCallResult:
        return cls(
            id=data["id"],
            site_id=data["site_id"],
            site_ast_id=data["site_ast_id"],
            call_id=data["call_id"],
            procedure_id=data["procedure_id"],
            point_id=data["point_id"],
            **_query_source_location_fields(data),
            ordinal=int(data["ordinal"]),
            value_id=int(data["value_id"]),
            proof=data["proof"],
            completeness=data["completeness"],
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[call result; {self.proof}/{self.completeness}] "
            f"#{self.ordinal} value {self.value_id}"
        )


@dataclass(frozen=True)
class CodeQueryCallResultContract:
    """One reviewed condition a normal call result must satisfy before use.

    At least one row exists per call shape; ``terminal`` marks the row that
    states why no contract was established. ``use_validation_coverage`` says
    whether ``result_use_count`` and ``unguarded_result_use_count`` are exact
    or a lower bound.
    """

    id: str
    site_id: str
    site_ast_id: str
    path: str
    language: str
    range: CodeQueryRange
    coverage: str
    arm_count: int
    modeled_arm_count: int
    terminal: bool
    success_guard_count: int
    fresh_allocation: bool
    member_contract_count: int
    target_id: str | None = None
    callee: CodeQueryDeclaration | None = None
    callee_symbol: str | None = None
    result_ordinal: int | None = None
    condition_result_ordinal: int | None = None
    predicate: str | None = None
    result_success_predicate: str | None = None
    proof: str | None = None
    reason: str | None = None
    pack_id: str | None = None
    model_id: str | None = None
    summary_id: str | None = None
    result_use_count: int | None = None
    unguarded_result_use_count: int | None = None
    use_validation: str | None = None
    use_validation_coverage: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryCallResultContract:
        return cls(
            id=data["id"],
            site_id=data["site_id"],
            site_ast_id=data["site_ast_id"],
            **_query_source_location_fields(data),
            coverage=data["coverage"],
            arm_count=int(data["arm_count"]),
            modeled_arm_count=int(data["modeled_arm_count"]),
            terminal=bool(data["terminal"]),
            success_guard_count=int(data["success_guard_count"]),
            fresh_allocation=bool(data["fresh_allocation"]),
            member_contract_count=int(data["member_contract_count"]),
            target_id=data.get("target_id"),
            callee=_optional_declaration(data, "callee"),
            callee_symbol=data.get("callee_symbol"),
            result_ordinal=_optional_int(data, "result_ordinal"),
            condition_result_ordinal=_optional_int(data, "condition_result_ordinal"),
            predicate=data.get("predicate"),
            result_success_predicate=data.get("result_success_predicate"),
            proof=data.get("proof"),
            reason=data.get("reason"),
            pack_id=data.get("pack_id"),
            model_id=data.get("model_id"),
            summary_id=data.get("summary_id"),
            result_use_count=_optional_int(data, "result_use_count"),
            unguarded_result_use_count=_optional_int(
                data, "unguarded_result_use_count"
            ),
            use_validation=data.get("use_validation"),
            use_validation_coverage=data.get("use_validation_coverage"),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        subject = self.predicate or "terminal"
        metric = (
            f"{self.success_guard_count} success guard"
            f"{'' if self.success_guard_count == 1 else 's'}"
        )
        return _render_call_summary(
            self.path,
            self.range,
            f"call result contract; {self.coverage}",
            subject,
            self.callee_symbol,
            metric,
            self.reason,
        )


@dataclass(frozen=True)
class CodeQueryResultContractUse:
    """One exact operation on a protected result, anchored at the operation.

    The acquisition identities join the row back to its
    ``call_result_contract`` row without comparing ranges.
    """

    id: str
    acquisition_id: str
    acquisition_site_id: str
    acquisition_site_ast_id: str
    operation_point_id: str
    path: str
    language: str
    range: CodeQueryRange
    result_ordinal: int
    use_kind: str
    timing: str
    applicability: str
    guard: str
    coverage: str
    operation_site_id: str | None = None
    operation_site_ast_id: str | None = None
    ast_id: str | None = None
    condition_result_ordinal: int | None = None
    acquisition_predicate: str | None = None
    result_success_predicate: str | None = None
    required_predicate: str | None = None
    member: str | None = None
    parameter_count: int | None = None
    parameter_ordinal: int | None = None
    pack_id: str | None = None
    model_id: str | None = None
    summary_id: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryResultContractUse:
        return cls(
            **_result_contract_site_fields(data),
            operation_point_id=data["operation_point_id"],
            result_ordinal=int(data["result_ordinal"]),
            use_kind=data["use_kind"],
            timing=data["timing"],
            applicability=data["applicability"],
            guard=data["guard"],
            coverage=data["coverage"],
            operation_site_id=data.get("operation_site_id"),
            operation_site_ast_id=data.get("operation_site_ast_id"),
            ast_id=data.get("ast_id"),
            condition_result_ordinal=_optional_int(data, "condition_result_ordinal"),
            acquisition_predicate=data.get("acquisition_predicate"),
            result_success_predicate=data.get("result_success_predicate"),
            required_predicate=data.get("required_predicate"),
            member=data.get("member"),
            parameter_count=_optional_int(data, "parameter_count"),
            parameter_ordinal=_optional_int(data, "parameter_ordinal"),
            pack_id=data.get("pack_id"),
            model_id=data.get("model_id"),
            summary_id=data.get("summary_id"),
        )

    def render_text(self) -> str:
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[result contract use; {self.use_kind}; {self.guard}; {self.coverage}] "
            f"result #{self.result_ordinal} {self.applicability} ({self.timing})"
        )


@dataclass(frozen=True)
class CodeQueryResultContractFailureUse:
    """One consumption of a value established only on a contract's failure edge."""

    id: str
    acquisition_id: str
    acquisition_site_id: str
    acquisition_site_ast_id: str
    procedure_id: str
    condition_result_ordinal: int
    consumer_point_id: str
    path: str
    language: str
    range: CodeQueryRange
    operand_value_id: int
    failure_provenance: str
    consumer: str
    proof: str
    coverage: str
    condition_value_id: int | None = None
    failure_edge_id: str | None = None
    consumer_call_id: str | None = None
    consumer_site_id: str | None = None
    consumer_site_ast_id: str | None = None
    ast_id: str | None = None
    binding_value_id: int | None = None
    establishment_point_id: str | None = None
    establishment_value_id: int | None = None
    argument_ordinal: int | None = None
    pack_id: str | None = None
    model_id: str | None = None
    summary_id: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryResultContractFailureUse:
        return cls(
            **_result_contract_site_fields(data),
            procedure_id=data["procedure_id"],
            condition_result_ordinal=int(data["condition_result_ordinal"]),
            consumer_point_id=data["consumer_point_id"],
            operand_value_id=int(data["operand_value_id"]),
            failure_provenance=data["failure_provenance"],
            consumer=data["consumer"],
            proof=data["proof"],
            coverage=data["coverage"],
            condition_value_id=_optional_int(data, "condition_value_id"),
            failure_edge_id=data.get("failure_edge_id"),
            consumer_call_id=data.get("consumer_call_id"),
            consumer_site_id=data.get("consumer_site_id"),
            consumer_site_ast_id=data.get("consumer_site_ast_id"),
            ast_id=data.get("ast_id"),
            binding_value_id=_optional_int(data, "binding_value_id"),
            establishment_point_id=data.get("establishment_point_id"),
            establishment_value_id=_optional_int(data, "establishment_value_id"),
            argument_ordinal=_optional_int(data, "argument_ordinal"),
            pack_id=data.get("pack_id"),
            model_id=data.get("model_id"),
            summary_id=data.get("summary_id"),
        )

    def render_text(self) -> str:
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[result contract failure use; {self.consumer}; {self.proof}; "
            f"{self.coverage}] condition #{self.condition_result_ordinal} "
            f"via {self.failure_provenance}"
        )


@dataclass(frozen=True)
class CodeQueryNilnessOperation:
    """One operation on a value whose nilness the flow analysis decided."""

    id: str
    procedure_id: str
    operation_point_id: str
    subject_value_id: int
    path: str
    language: str
    range: CodeQueryRange
    use_kind: str
    fact: str
    origin: str
    proof: str
    certainty: str
    coverage: str
    ast_id: str | None = None
    reason: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryNilnessOperation:
        return cls(
            id=data["id"],
            procedure_id=data["procedure_id"],
            operation_point_id=data["operation_point_id"],
            subject_value_id=int(data["subject_value_id"]),
            path=data["path"],
            language=data["language"],
            range=CodeQueryRange.from_dict(data["range"]),
            use_kind=data["use_kind"],
            fact=data["fact"],
            origin=data["origin"],
            proof=data["proof"],
            certainty=data["certainty"],
            coverage=data["coverage"],
            ast_id=data.get("ast_id"),
            reason=data.get("reason"),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        rendered = (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[nilness operation; {self.use_kind}; {self.fact}; {self.proof}/"
            f"{self.coverage}; {self.certainty}] origin {self.origin}"
        )
        if self.reason is not None:
            rendered += f", reason {self.reason}"
        return rendered


@dataclass(frozen=True)
class CodeQuerySwitchCoverage:
    """One switch and whether its cases exhaust the selector's domain."""

    id: str
    procedure_id: str
    switch_fact_id: int
    path: str
    language: str
    range: CodeQueryRange
    kind: str
    selector_domain: str
    case_count: int
    has_true_case: bool
    has_false_case: bool
    default_present: bool
    verdict: str
    proof: str
    ast_id: str | None = None
    selector_value_id: int | None = None
    reason: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQuerySwitchCoverage:
        return cls(
            id=data["id"],
            procedure_id=data["procedure_id"],
            switch_fact_id=int(data["switch_fact_id"]),
            path=data["path"],
            language=data["language"],
            range=CodeQueryRange.from_dict(data["range"]),
            kind=data["kind"],
            selector_domain=data["selector_domain"],
            case_count=int(data["case_count"]),
            has_true_case=bool(data["has_true_case"]),
            has_false_case=bool(data["has_false_case"]),
            default_present=bool(data["default_present"]),
            verdict=data["verdict"],
            proof=data["proof"],
            ast_id=data.get("ast_id"),
            selector_value_id=_optional_int(data, "selector_value_id"),
            reason=data.get("reason"),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        rendered = (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[switch coverage; {self.kind}; {self.verdict}; {self.proof}] "
            f"{self.case_count} case"
            f"{'' if self.case_count == 1 else 's'} over {self.selector_domain}"
        )
        if self.default_present:
            rendered += " with default"
        if self.reason is not None:
            rendered += f", reason {self.reason}"
        return rendered


@dataclass(frozen=True)
class CodeQueryDetachedTaskTransfer:
    """One value transferred into or out of a detached task."""

    id: str
    procedure_id: str
    call_id: str
    call_point_id: str
    path: str
    language: str
    range: CodeQueryRange
    role: str
    value_id: str
    timing: str
    proof: str
    coverage: str
    ast_id: str | None = None
    ordinal: int | None = None
    object_id: str | None = None
    object_cardinality: str | None = None
    reason: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryDetachedTaskTransfer:
        return cls(
            id=data["id"],
            procedure_id=data["procedure_id"],
            call_id=data["call_id"],
            call_point_id=data["call_point_id"],
            path=data["path"],
            language=data["language"],
            range=CodeQueryRange.from_dict(data["range"]),
            role=data["role"],
            value_id=data["value_id"],
            timing=data["timing"],
            proof=data["proof"],
            coverage=data["coverage"],
            ast_id=data.get("ast_id"),
            ordinal=_optional_int(data, "ordinal"),
            object_id=data.get("object_id"),
            object_cardinality=data.get("object_cardinality"),
            reason=data.get("reason"),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        rendered = (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[detached task transfer; {self.role}; {self.timing}; "
            f"{self.proof}/{self.coverage}] value {self.value_id}"
        )
        if self.object_id is not None:
            rendered += f" object {self.object_id} ({self.object_cardinality})"
        if self.reason is not None:
            rendered += f", reason {self.reason}"
        return rendered


@dataclass(frozen=True)
class CodeQueryProcedureEffect:
    """One effect attributed to a procedure, directly or transitively.

    ``witness_available`` says whether the attribution can be replayed; a
    ``terminal`` row states why no effect was attributed at all.
    """

    id: str
    procedure_id: str
    site_id: str
    procedure_name: str
    path: str
    language: str
    range: CodeQueryRange
    derivation: str
    coverage: str
    witness_available: bool
    witness_steps: int
    witness_truncated: bool
    terminal: bool
    effect_id: str | None = None
    classification: str | None = None
    certainty: str | None = None
    timing: str | None = None
    execution_timing: str | None = None
    depth: int | None = None
    reason: str | None = None
    witness_site_id: str | None = None
    witness_effect_site_id: str | None = None
    witness_chain: str | None = None
    pack_id: str | None = None
    model_id: str | None = None
    summary_id: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryProcedureEffect:
        return cls(
            id=data["id"],
            procedure_id=data["procedure_id"],
            site_id=data["site_id"],
            procedure_name=data["procedure_name"],
            path=data["path"],
            language=data["language"],
            range=CodeQueryRange.from_dict(data["range"]),
            derivation=data["derivation"],
            coverage=data["coverage"],
            witness_available=bool(data["witness_available"]),
            witness_steps=int(data["witness_steps"]),
            witness_truncated=bool(data["witness_truncated"]),
            terminal=bool(data["terminal"]),
            effect_id=data.get("effect_id"),
            classification=data.get("classification"),
            certainty=data.get("certainty"),
            timing=data.get("timing"),
            execution_timing=data.get("execution_timing"),
            depth=_optional_int(data, "depth"),
            reason=data.get("reason"),
            witness_site_id=data.get("witness_site_id"),
            witness_effect_site_id=data.get("witness_effect_site_id"),
            witness_chain=data.get("witness_chain"),
            pack_id=data.get("pack_id"),
            model_id=data.get("model_id"),
            summary_id=data.get("summary_id"),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        subject = self.effect_id or "terminal"
        header = (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[procedure effect; {self.derivation}; {self.coverage}] "
            f"{self.procedure_name} -> {subject}"
        )
        detail = f"  witness {'available' if self.witness_available else 'absent'}"
        if self.witness_available:
            detail += f", {self.witness_steps} step"
            detail += "" if self.witness_steps == 1 else "s"
            if self.witness_truncated:
                detail += " (truncated)"
        if self.reason is not None:
            detail += f", reason {self.reason}"
        return f"{header}\n{detail}"


@dataclass(frozen=True)
class CodeQueryCallableSignature:
    """One published parameter list of one callable declaration.

    ``coverage`` states how much of the declared shape the analyzer read; an
    absent ``required_arity`` is unrecorded, never zero.
    """

    id: str
    site_id: str
    path: str
    language: str
    range: CodeQueryRange
    declaration: CodeQueryDeclaration
    ordinal: int
    coverage: str
    role: str
    repeated: bool
    generic_arity: int
    declaration_only: bool
    parameter_count: int
    label: str | None = None
    required_arity: int | None = None
    total_arity: int | None = None
    receiver_contract: str | None = None
    return_type: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryCallableSignature:
        return cls(
            id=data["id"],
            site_id=data["site_id"],
            path=data["path"],
            language=data["language"],
            range=CodeQueryRange.from_dict(data["range"]),
            declaration=CodeQueryDeclaration.from_dict(data["declaration"]),
            ordinal=int(data["ordinal"]),
            coverage=data["coverage"],
            role=data["role"],
            repeated=bool(data["repeated"]),
            generic_arity=int(data["generic_arity"]),
            declaration_only=bool(data["declaration_only"]),
            parameter_count=int(data["parameter_count"]),
            label=data.get("label"),
            required_arity=_optional_int(data, "required_arity"),
            total_arity=_optional_int(data, "total_arity"),
            receiver_contract=data.get("receiver_contract"),
            return_type=data.get("return_type"),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        arity = (
            f"{self.required_arity}..{self.total_arity}"
            if self.required_arity is not None or self.total_arity is not None
            else "unrecorded arity"
        )
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[callable signature; {self.role}; {self.coverage}] "
            f"{self.declaration.fq_name} #{self.ordinal} {arity}, "
            f"{self.parameter_count} parameter"
            f"{'' if self.parameter_count == 1 else 's'}"
        )


@dataclass(frozen=True)
class CodeQuerySignatureParameter:
    """One declared parameter of one callable signature."""

    id: str
    signature_id: str
    path: str
    range: CodeQueryRange
    parameter_index: int
    label: str
    label_start_byte: int
    label_end_byte: int
    declared_type: str | None = None
    optional: bool | None = None
    repeated: bool | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQuerySignatureParameter:
        optional = data.get("optional")
        repeated = data.get("repeated")
        return cls(
            id=data["id"],
            signature_id=data["signature_id"],
            path=data["path"],
            range=CodeQueryRange.from_dict(data["range"]),
            parameter_index=int(data["parameter_index"]),
            label=data["label"],
            label_start_byte=int(data["label_start_byte"]),
            label_end_byte=int(data["label_end_byte"]),
            declared_type=data.get("declared_type"),
            optional=None if optional is None else bool(optional),
            repeated=None if repeated is None else bool(repeated),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        declared = f": {self.declared_type}" if self.declared_type is not None else ""
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[parameter] #{self.parameter_index} {self.label}{declared}"
        )


@dataclass(frozen=True)
class CodeQueryDecoratedParameter:
    """One parameter and the decorator that annotates it.

    ``binding_status`` and ``completion`` are separate axes: a bound
    decorator whose module nobody resolved is still an incomplete answer.
    """

    id: str
    parameter_id: str
    path: str
    language: str
    range: CodeQueryRange
    decorator_range: CodeQueryRange
    decorator_name: str
    binding_status: str
    boundary: str
    completion: str
    coverage: str
    terminal: bool
    decorator_id: str | None = None
    owner_id: str | None = None
    procedure_id: str | None = None
    value_id: str | None = None
    parameter_ordinal: int | None = None
    port_id: str | None = None
    local_name: str | None = None
    imported_name: str | None = None
    module: str | None = None
    reason: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryDecoratedParameter:
        return cls(
            id=data["id"],
            parameter_id=data["parameter_id"],
            path=data["path"],
            language=data["language"],
            range=CodeQueryRange.from_dict(data["range"]),
            decorator_range=CodeQueryRange.from_dict(data["decorator_range"]),
            decorator_name=data["decorator_name"],
            binding_status=data["binding_status"],
            boundary=data["boundary"],
            completion=data["completion"],
            coverage=data["coverage"],
            terminal=bool(data["terminal"]),
            decorator_id=data.get("decorator_id"),
            owner_id=data.get("owner_id"),
            procedure_id=data.get("procedure_id"),
            value_id=data.get("value_id"),
            parameter_ordinal=_optional_int(data, "parameter_ordinal"),
            port_id=data.get("port_id"),
            local_name=data.get("local_name"),
            imported_name=data.get("imported_name"),
            module=data.get("module"),
            reason=data.get("reason"),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        rendered = (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[decorated parameter; {self.binding_status}; {self.completion}; "
            f"{self.coverage}] @{self.decorator_name}"
        )
        if self.local_name is not None:
            rendered += f" on {self.local_name}"
        if self.module is not None:
            rendered += f" from {self.module}"
        if self.reason is not None:
            rendered += f", reason {self.reason}"
        return rendered


@dataclass(frozen=True)
class CodeQueryCallableApplicability:
    """One candidate the resolver considered for one call site.

    ``selected`` and ``verdict`` are independent: a selected candidate with
    an ``unknown`` verdict means the seam bound something no applicability
    check measured. A refused overload keeps its row and its typed reason.
    """

    id: str
    site_ast_id: str
    path: str
    language: str
    range: CodeQueryRange
    ordinal: int
    verdict: str
    selected: bool
    candidate: CodeQueryCandidateRef
    reason: str | None = None
    tier: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryCallableApplicability:
        return cls(
            id=data["id"],
            site_ast_id=data["site_ast_id"],
            **_query_source_location_fields(data),
            ordinal=int(data["ordinal"]),
            verdict=data["verdict"],
            selected=bool(data["selected"]),
            candidate=CodeQueryCandidateRef.from_dict(data["candidate"]),
            reason=data.get("reason"),
            tier=data.get("tier"),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        rendered = (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[callable applicability; {self.verdict}"
            f"{'; selected' if self.selected else ''}] "
            f"#{self.ordinal} {self.candidate.name}"
        )
        if self.tier is not None:
            rendered += f" (tier {self.tier})"
        if self.reason is not None:
            rendered += f", reason {self.reason}"
        return rendered


@dataclass(frozen=True)
class CodeQueryOverloadSelection:
    """The mandatory overload-selection summary for one reference occurrence.

    ``resolution`` is computed from the verdict counts alone: zero applicable
    candidates stay ``unresolved`` and several equal winners stay
    ``ambiguous``. ``supported`` is false when the language reports no
    callable axis at all, which forces ``unknown_shape``.
    """

    id: str
    site_ast_id: str
    path: str
    language: str
    range: CodeQueryRange
    resolution: str
    supported: bool
    considered_count: int
    applicable_count: int
    inapplicable_count: int
    unknown_count: int
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryOverloadSelection:
        return cls(
            id=data["id"],
            site_ast_id=data["site_ast_id"],
            **_query_source_location_fields(data),
            resolution=data["resolution"],
            supported=bool(data["supported"]),
            considered_count=int(data["considered_count"]),
            applicable_count=int(data["applicable_count"]),
            inapplicable_count=int(data["inapplicable_count"]),
            unknown_count=int(data["unknown_count"]),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[overload selection; {self.resolution}"
            f"{'' if self.supported else '; unsupported'}] "
            f"{self.applicable_count} applicable, "
            f"{self.inapplicable_count} inapplicable, "
            f"{self.unknown_count} unknown of {self.considered_count} considered"
        )


@dataclass(frozen=True)
class CodeQueryMemberSelection:
    """The mandatory member-selection summary for one reference occurrence.

    The row exists even when the file records no resolver trace, which is
    what keeps an empty candidate relation from reading as a proven-empty
    selection: ``trace_completeness`` of ``absent`` with ``coverage`` of
    ``unsupported`` says the language records no trace at all.
    """

    id: str
    site_ast_id: str
    path: str
    language: str
    range: CodeQueryRange
    member: str
    role: str
    outcome: str
    selected_count: int
    candidate_count: int
    trace_completeness: str
    coverage: str
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryMemberSelection:
        return cls(
            id=data["id"],
            site_ast_id=data["site_ast_id"],
            **_query_source_location_fields(data),
            member=data["member"],
            role=data["role"],
            outcome=data["outcome"],
            selected_count=int(data["selected_count"]),
            candidate_count=int(data["candidate_count"]),
            trace_completeness=data["trace_completeness"],
            coverage=data["coverage"],
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[member selection; {self.role}; {self.outcome}; "
            f"{self.trace_completeness}/{self.coverage}] {self.member} "
            f"{self.selected_count} selected of {self.candidate_count} candidate"
            f"{'' if self.candidate_count == 1 else 's'}"
        )


@dataclass(frozen=True)
class CodeQueryDispatchOutcome:
    """The mandatory terminal row for one bounded-dispatch site.

    Target rows may be empty, and this row states the semantic outcome that
    produced that emptiness. ``coverage`` is ``exhaustive`` only when the
    oracle itself reported exhaustive coverage.
    """

    id: str
    site_id: str
    path: str
    language: str
    range: CodeQueryRange
    outcome: str
    coverage: str
    call_site_count: int
    target_count: int
    targets_truncated: bool
    site_ast_id: str | None = None
    semantic_unsupported: str | None = None
    exceeded_limit: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryDispatchOutcome:
        return cls(
            **_receiver_dispatch_outcome_fields(data),
            call_site_count=int(data["call_site_count"]),
            target_count=int(data["target_count"]),
            targets_truncated=bool(data["targets_truncated"]),
            exceeded_limit=data.get("exceeded_limit"),
        )

    def render_text(self) -> str:
        rendered = (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[dispatch outcome; {self.outcome}; {self.coverage}] "
            f"{self.target_count} target"
            f"{'' if self.target_count == 1 else 's'} "
            f"from {self.call_site_count} call site"
            f"{'' if self.call_site_count == 1 else 's'}"
        )
        if self.targets_truncated:
            rendered += " (truncated)"
        if self.semantic_unsupported is not None:
            rendered += f", unsupported {self.semantic_unsupported}"
        if self.exceeded_limit is not None:
            rendered += f", exceeded {self.exceeded_limit}"
        return rendered


@dataclass(frozen=True)
class CodeQueryDispatchTarget:
    """One bounded dispatch arm of one call site.

    ``dispatch`` is the honest conjunction of ``proof``, ``completeness`` and
    the site's ``coverage``; it is ``proven_dispatch`` only for a proven,
    complete arm inside an exhaustive set. A row with a ``boundary_kind`` is
    a boundary the oracle named a target for, not a materialized candidate.
    """

    id: str
    site_id: str
    path: str
    ordinal: int
    target_id: str
    target_path: str
    proof: str
    completeness: str
    coverage: str
    dispatch: str
    site_ast_id: str | None = None
    target_declaration: CodeQueryDeclaration | None = None
    boundary_kind: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryDispatchTarget:
        return cls(
            id=data["id"],
            site_id=data["site_id"],
            path=data["path"],
            ordinal=int(data["ordinal"]),
            target_id=data["target_id"],
            target_path=data["target_path"],
            proof=data["proof"],
            completeness=data["completeness"],
            coverage=data["coverage"],
            dispatch=data["dispatch"],
            site_ast_id=data.get("site_ast_id"),
            target_declaration=_optional_declaration(data, "target_declaration"),
            boundary_kind=data.get("boundary_kind"),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        target = (
            self.target_declaration.fq_name
            if self.target_declaration is not None
            else self.target_path
        )
        rendered = (
            f"{self.path} [dispatch target; {self.dispatch}; "
            f"{self.proof}/{self.completeness}; {self.coverage}] "
            f"#{self.ordinal} -> {target}"
        )
        if self.boundary_kind is not None:
            rendered += f" (boundary {self.boundary_kind})"
        return rendered


@dataclass(frozen=True)
class CodeQueryMemberFamily:
    """The mandatory terminal row for one member's canonical method family.

    Edge rows may be empty, and ``outcome`` says why: ``no_family`` is a
    member the language excludes outright, while ``incomplete`` and
    ``unsupported`` are honest failures that carry no ``family_id``.
    """

    id: str
    member_id: str
    path: str
    language: str
    range: CodeQueryRange
    outcome: str
    capability: str
    coverage: str
    overrides_count: int
    implements_count: int
    overridden_by_count: int
    implemented_by_count: int
    edge_count: int
    root_count: int
    member: CodeQueryDeclaration | None = None
    reason: str | None = None
    family_id: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryMemberFamily:
        return cls(
            id=data["id"],
            member_id=data["member_id"],
            path=data["path"],
            language=data["language"],
            range=CodeQueryRange.from_dict(data["range"]),
            outcome=data["outcome"],
            capability=data["capability"],
            coverage=data["coverage"],
            overrides_count=int(data["overrides_count"]),
            implements_count=int(data["implements_count"]),
            overridden_by_count=int(data["overridden_by_count"]),
            implemented_by_count=int(data["implemented_by_count"]),
            edge_count=int(data["edge_count"]),
            root_count=int(data["root_count"]),
            member=_optional_declaration(data, "member"),
            reason=data.get("reason"),
            family_id=data.get("family_id"),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        subject = self.member.fq_name if self.member is not None else self.member_id
        rendered = (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[member family; {self.outcome}; {self.capability}; {self.coverage}] "
            f"{subject} {self.edge_count} edge"
            f"{'' if self.edge_count == 1 else 's'}"
        )
        if self.reason is not None:
            rendered += f", reason {self.reason}"
        return rendered


@dataclass(frozen=True)
class CodeQueryMemberFamilyEdge:
    """One typed edge of one member's method family.

    Inverse rows (``overridden_by``, ``implemented_by``) are the bounded
    inversion of the forward edges, never an independent resolution, so the
    same two declarations appear from either end with the relation reversed.
    """

    id: str
    member_id: str
    path: str
    range: CodeQueryRange
    ordinal: int
    target_id: str
    relation: str
    hierarchy_depth: int
    proof: str
    completeness: str
    coverage: str
    source: CodeQueryDeclaration | None = None
    target: CodeQueryDeclaration | None = None
    family_id: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryMemberFamilyEdge:
        return cls(
            id=data["id"],
            member_id=data["member_id"],
            path=data["path"],
            range=CodeQueryRange.from_dict(data["range"]),
            ordinal=int(data["ordinal"]),
            target_id=data["target_id"],
            relation=data["relation"],
            hierarchy_depth=int(data["hierarchy_depth"]),
            proof=data["proof"],
            completeness=data["completeness"],
            coverage=data["coverage"],
            source=_optional_declaration(data, "source"),
            target=_optional_declaration(data, "target"),
            family_id=data.get("family_id"),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        source = self.source.fq_name if self.source is not None else self.member_id
        target = self.target.fq_name if self.target is not None else self.target_id
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[family edge; {self.relation}; {self.proof}/"
            f"{self.completeness}; {self.coverage}] "
            f"#{self.ordinal} {source} -> {target} (depth {self.hierarchy_depth})"
        )


@dataclass(frozen=True)
class CodeQueryCandidateHop:
    """One hop of the route that produced one resolution candidate.

    ``source`` and ``target`` carry the wire's ``from`` and ``to`` keys,
    which cannot be Python attribute names.
    """

    id: str
    candidate_id: str
    ast_id: str
    path: str
    language: str
    range: CodeQueryRange
    start_byte: int
    end_byte: int
    hop: int
    relation: str
    source: CodeQueryDeclaration | None = None
    target: CodeQueryDeclaration | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryCandidateHop:
        return cls(
            id=data["id"],
            candidate_id=data["candidate_id"],
            ast_id=data["ast_id"],
            path=data["path"],
            language=data["language"],
            range=CodeQueryRange.from_dict(data["range"]),
            start_byte=int(data["start_byte"]),
            end_byte=int(data["end_byte"]),
            hop=int(data["hop"]),
            relation=data["relation"],
            source=_optional_declaration(data, "from"),
            target=_optional_declaration(data, "to"),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        source = self.source.fq_name if self.source is not None else "unresolved"
        target = self.target.fq_name if self.target is not None else "unresolved"
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[candidate_hop; {self.relation}] #{self.hop} {source} -> {target}"
        )


@dataclass(frozen=True)
class CodeQueryControlRelation:
    """One derived control relation between two program points.

    ``completeness`` and ``uncovered_relations`` are what say whether an
    absent relation is a proven absence: an incomplete derivation names the
    relations it could not decide.
    """

    id: str
    procedure_id: str
    path: str
    language: str
    range: CodeQueryRange
    relation: str
    certainty: str
    exit_partition: str
    source: CodeQueryProgramPointRef
    target: CodeQueryProgramPointRef
    completeness: str
    generation: int
    controlling_edge_id: str | None = None
    uncovered_relations: list[str] = field(default_factory=list)
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryControlRelation:
        return cls(
            **_query_relation_identity_fields(data),
            exit_partition=data["exit_partition"],
            source=CodeQueryProgramPointRef.from_dict(data["source"]),
            target=CodeQueryProgramPointRef.from_dict(data["target"]),
            **_query_relation_completion_fields(data),
            controlling_edge_id=data.get("controlling_edge_id"),
            uncovered_relations=list(data.get("uncovered_relations", [])),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        rendered = (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[control_relation; {self.relation}; {self.certainty}; "
            f"{self.completeness}] {self.source.id} -> {self.target.id} "
            f"({self.exit_partition})"
        )
        if self.uncovered_relations:
            rendered += f", uncovered {', '.join(self.uncovered_relations)}"
        return rendered


@dataclass(frozen=True)
class CodeQueryGuard:
    """One normalized branch condition and the edges it selects."""

    id: str
    procedure_id: str
    path: str
    language: str
    range: CodeQueryRange
    point: CodeQueryProgramPointRef
    predicate: str
    proof: str
    completeness: str
    constant: bool | None = None
    null_on_true: bool | None = None
    null_target_id: str | None = None
    equality_negated: bool | None = None
    constant_value: int | None = None
    opaque_digest: int | None = None
    subject_value: int | None = None
    true_edge_id: str | None = None
    true_target_id: str | None = None
    false_edge_id: str | None = None
    false_target_id: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryGuard:
        constant = data.get("constant")
        null_on_true = data.get("null_on_true")
        equality_negated = data.get("equality_negated")
        return cls(
            id=data["id"],
            procedure_id=data["procedure_id"],
            path=data["path"],
            language=data["language"],
            range=CodeQueryRange.from_dict(data["range"]),
            point=CodeQueryProgramPointRef.from_dict(data["point"]),
            predicate=data["predicate"],
            proof=data["proof"],
            completeness=data["completeness"],
            constant=None if constant is None else bool(constant),
            null_on_true=None if null_on_true is None else bool(null_on_true),
            null_target_id=data.get("null_target_id"),
            equality_negated=(
                None if equality_negated is None else bool(equality_negated)
            ),
            constant_value=_optional_int(data, "constant_value"),
            opaque_digest=_optional_int(data, "opaque_digest"),
            subject_value=_optional_int(data, "subject_value"),
            true_edge_id=data.get("true_edge_id"),
            true_target_id=data.get("true_target_id"),
            false_edge_id=data.get("false_edge_id"),
            false_target_id=data.get("false_target_id"),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[guard; {self.predicate}; {self.proof}/{self.completeness}] "
            f"at {self.point.id}"
        )


@dataclass(frozen=True)
class CodeQuerySourceSet:
    """One compilation input set the build declares.

    The row's existence is the statement "the build says this file compiles
    here"; a file no build file claims produces a diagnostic, never a row
    derived from its path. ``build_file`` is the anchor because the build
    file is what makes the claim true.
    """

    id: str
    name: str
    build_file: str
    completeness: str
    target_id: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQuerySourceSet:
        return cls(
            id=data["id"],
            name=data["name"],
            build_file=data["build_file"],
            completeness=data["completeness"],
            target_id=data.get("target_id"),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        rendered = (
            f"{self.build_file} [source_set; {self.completeness}] {self.name}"
        )
        if self.target_id is not None:
            rendered += f" -> target {self.target_id}"
        return rendered


@dataclass(frozen=True)
class CodeQueryBuildTarget:
    """One artifact the build declares."""

    id: str
    name: str
    build_file: str
    completeness: str
    build_project_id: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryBuildTarget:
        return cls(
            id=data["id"],
            name=data["name"],
            build_file=data["build_file"],
            completeness=data["completeness"],
            build_project_id=data.get("build_project_id"),
            **_query_provenance_fields(data),
        )

    def render_text(self) -> str:
        rendered = (
            f"{self.build_file} [build_target; {self.completeness}] {self.name}"
        )
        if self.build_project_id is not None:
            rendered += f" in project {self.build_project_id}"
        return rendered


@dataclass(frozen=True)
class CodeQueryTopologyEdge:
    """One dependency the build declares between two targets.

    ``from_id`` and ``to_id`` are ``build_target`` row ids, so an
    architecture rule relates two targets by id equality rather than by
    comparing names read out of two different places. An absent ``to_id``
    means the depended-on coordinate is not a declared target here.
    """

    id: str
    from_id: str
    from_name: str
    to_name: str
    scope: str
    build_file: str
    completeness: str
    to_id: str | None = None
    provenance: list[CodeQueryProvenance] = field(default_factory=list)
    provenance_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryTopologyEdge:
        return cls(
            id=data["id"],
            from_id=data["from_id"],
            from_name=data["from_name"],
            to_name=data["to_name"],
            scope=data["scope"],
            build_file=data["build_file"],
            completeness=data["completeness"],
            to_id=data.get("to_id"),
            provenance=_query_provenance(data),
            provenance_truncated=bool(data.get("provenance_truncated", False)),
        )

    def render_text(self) -> str:
        return (
            f"{self.build_file} [topology_edge; {self.scope}; {self.completeness}] "
            f"{self.from_name} -> {self.to_name}"
        )


@dataclass(frozen=True)
class CodeQueryConfigurationFact:
    """One authored fact from a configuration document."""

    id: str
    fact_id: str
    path: str
    directory: str
    format: str
    node_kind: str
    provenance: str
    completeness: str
    route: str
    ordinal: int
    range: CodeQueryRange
    start_byte: int
    end_byte: int
    parent_id: str | None = None
    value_id: str | None = None
    role: str | None = None
    scalar_kind: str | None = None
    key: str | None = None
    occurrence: int | None = None
    index: int | None = None

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryConfigurationFact:
        return cls(
            id=data["id"],
            fact_id=data["fact_id"],
            path=data["path"],
            directory=data["directory"],
            format=data["format"],
            node_kind=data["node_kind"],
            provenance=data["fact_provenance"],
            completeness=data["completeness"],
            route=data["route"],
            ordinal=_strict_nonnegative_int(data, "ordinal"),
            range=CodeQueryRange.from_dict(data["range"]),
            start_byte=_strict_nonnegative_int(data, "start_byte"),
            end_byte=_strict_nonnegative_int(data, "end_byte"),
            parent_id=data.get("parent_id"),
            value_id=data.get("value_id"),
            role=data.get("role"),
            scalar_kind=data.get("scalar_kind"),
            key=data.get("key"),
            occurrence=_optional_int(data, "occurrence"),
            index=_optional_int(data, "index"),
        )

    def render_text(self) -> str:
        key = self.key if self.key is not None else "<document>"
        return (
            f"{self.path}:{self.range.start_line}:{self.range.start_column} "
            f"[configuration; {self.format} {self.node_kind}.{key}] {self.route}"
        )


@dataclass(frozen=True)
class CodeQueryCrossDomain:
    """One row of a registered cross-domain operator.

    ``domain`` discriminates the row. A ``correlated`` row carries one code row
    and one configuration fact that ``relation`` proved related, with the
    ``key`` that related them and a ``binding`` of ``unique`` or ``ambiguous``.
    A ``code`` or ``configuration`` row carries one contributing input row of a
    satisfied ``require_both`` and relates it to nothing. ``code`` references the
    code row by its own ``result_type``, location, and identity fields;
    ``configuration`` is the whole authored fact.
    """

    id: str
    operator: str
    domain: str
    path: str
    range: CodeQueryRange | None = None
    relation: str | None = None
    binding: str | None = None
    key: str | None = None
    code_id: str | None = None
    code_path: str | None = None
    code: CodeQueryResultRef | None = None
    configuration_id: str | None = None
    configuration_path: str | None = None
    configuration: CodeQueryConfigurationFact | None = None

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryCrossDomain:
        code = data.get("code")
        configuration = data.get("configuration")
        anchor = data.get("range")
        return cls(
            id=data["id"],
            operator=data["operator"],
            domain=data["domain"],
            path=data["path"],
            range=CodeQueryRange.from_dict(anchor) if anchor is not None else None,
            relation=data.get("relation"),
            binding=data.get("binding"),
            key=data.get("key"),
            code_id=data.get("code_id"),
            code_path=data.get("code_path"),
            code=CodeQueryResultRef.from_dict(code) if code is not None else None,
            configuration_id=data.get("configuration_id"),
            configuration_path=data.get("configuration_path"),
            configuration=(
                CodeQueryConfigurationFact.from_dict(configuration)
                if configuration is not None
                else None
            ),
        )

    def render_text(self) -> str:
        anchor = self.path
        if self.range is not None:
            anchor = f"{anchor}:{self.range.start_line}:{self.range.start_column}"
        label = " ".join(
            part
            for part in (self.operator, self.domain, self.relation, self.binding)
            if part is not None
        )
        text = f"{anchor} [cross_domain; {label}]"
        if self.key is not None:
            text += f" key {self.key!r}"
        if self.configuration is not None:
            text += (
                f" -> {self.configuration.path}:{self.configuration.range.start_line}:"
                f"{self.configuration.range.start_column} {self.configuration.route}"
            )
        return text


CodeQueryResultItem = (
    CodeQueryMatch
    | CodeQueryDeclaration
    | CodeQueryProcedure
    | CodeQueryProgramPoint
    | CodeQueryControlEdge
    | CodeQueryTypestateFinding
    | CodeQueryTypestateWitness
    | CodeQueryFlowEndpoint
    | CodeQueryFlowWitness
    | CodeQueryAbsentMemberWitness
    | CodeQueryClassSetRow
    | CodeQueryAbsentMemberFinding
    | CodeQueryTaintFinding
    | CodeQueryFile
    | CodeQueryReferenceSite
    | CodeQueryCallSite
    | CodeQueryExpressionSite
    | CodeQueryJsxAttributeValue
    | CodeQueryReceiverAnalysis
    | CodeQueryMemberTargetAnalysis
    | CodeQueryReceiverOutcome
    | CodeQueryReceiverEvidence
    | CodeQueryFieldWriteValue
    | CodeQueryRuntimeKeyedReadValue
    | CodeQueryCallShape
    | CodeQueryCallResult
    | CodeQueryCallArgumentGroup
    | CodeQueryCallShapeArgument
    | CodeQueryCallBinding
    | CodeQueryCallEffect
    | CodeQueryCallResultContract
    | CodeQueryResultContractUse
    | CodeQueryResultContractFailureUse
    | CodeQueryNilnessOperation
    | CodeQuerySwitchCoverage
    | CodeQueryDetachedTaskTransfer
    | CodeQueryProcedureEffect
    | CodeQueryCallableSignature
    | CodeQuerySignatureParameter
    | CodeQueryDecoratedParameter
    | CodeQueryCallableApplicability
    | CodeQueryOverloadSelection
    | CodeQueryMemberSelection
    | CodeQueryDispatchOutcome
    | CodeQueryDispatchTarget
    | CodeQueryMemberFamily
    | CodeQueryMemberFamilyEdge
    | CodeQueryOccurrence
    | CodeQueryLexicalScope
    | CodeQueryBinding
    | CodeQueryResolutionCandidate
    | CodeQueryCandidateHop
    | CodeQueryGenerationSite
    | CodeQueryExport
    | CodeQueryDeclarationState
    | CodeQueryReferenceEdge
    | CodeQueryStateEvent
    | CodeQueryFlowRelation
    | CodeQueryControlRelation
    | CodeQueryGuard
    | CodeQueryRewritePath
    | CodeQueryQualifiedPath
    | CodeQueryPathSegment
    | CodeQuerySourceSet
    | CodeQueryBuildTarget
    | CodeQueryTopologyEdge
    | CodeQueryConfigurationFact
    | CodeQueryCrossDomain
)

_CODE_QUERY_RESULT_ITEM_TYPES = {
    "structural_match": CodeQueryMatch,
    "declaration": CodeQueryDeclaration,
    "procedure": CodeQueryProcedure,
    "program_point": CodeQueryProgramPoint,
    "control_edge": CodeQueryControlEdge,
    "typestate_finding": CodeQueryTypestateFinding,
    "typestate_witness": CodeQueryTypestateWitness,
    "flow_endpoint": CodeQueryFlowEndpoint,
    "flow_witness": CodeQueryFlowWitness,
    "absent_member_witness": CodeQueryAbsentMemberWitness,
    "class_set_row": CodeQueryClassSetRow,
    "absent_member_finding": CodeQueryAbsentMemberFinding,
    "taint_finding": CodeQueryTaintFinding,
    "file": CodeQueryFile,
    "reference_site": CodeQueryReferenceSite,
    "call_site": CodeQueryCallSite,
    "expression_site": CodeQueryExpressionSite,
    "jsx_attribute_value": CodeQueryJsxAttributeValue,
    "receiver_analysis": CodeQueryReceiverAnalysis,
    "member_target_analysis": CodeQueryMemberTargetAnalysis,
    "receiver_outcome": CodeQueryReceiverOutcome,
    "receiver_evidence": CodeQueryReceiverEvidence,
    "field_write_value": CodeQueryFieldWriteValue,
    "keyed_read_value": CodeQueryRuntimeKeyedReadValue,
    "call_shape": CodeQueryCallShape,
    "call_result": CodeQueryCallResult,
    "call_argument_group": CodeQueryCallArgumentGroup,
    "call_argument": CodeQueryCallShapeArgument,
    "call_binding": CodeQueryCallBinding,
    "call_effect": CodeQueryCallEffect,
    "call_result_contract": CodeQueryCallResultContract,
    "result_contract_use": CodeQueryResultContractUse,
    "result_contract_failure_use": CodeQueryResultContractFailureUse,
    "nilness_operation": CodeQueryNilnessOperation,
    "switch_coverage": CodeQuerySwitchCoverage,
    "detached_task_transfer": CodeQueryDetachedTaskTransfer,
    "procedure_effect": CodeQueryProcedureEffect,
    "callable_signature": CodeQueryCallableSignature,
    "signature_parameter": CodeQuerySignatureParameter,
    "decorated_parameter": CodeQueryDecoratedParameter,
    "callable_applicability": CodeQueryCallableApplicability,
    "overload_selection": CodeQueryOverloadSelection,
    "member_selection": CodeQueryMemberSelection,
    "dispatch_outcome": CodeQueryDispatchOutcome,
    "dispatch_target": CodeQueryDispatchTarget,
    "member_family": CodeQueryMemberFamily,
    "member_family_edge": CodeQueryMemberFamilyEdge,
    "occurrence": CodeQueryOccurrence,
    "lexical_scope": CodeQueryLexicalScope,
    "binding": CodeQueryBinding,
    "resolution_candidate": CodeQueryResolutionCandidate,
    "candidate_hop": CodeQueryCandidateHop,
    "generation_site": CodeQueryGenerationSite,
    "export": CodeQueryExport,
    "declaration_state": CodeQueryDeclarationState,
    "reference_edge": CodeQueryReferenceEdge,
    "state_event": CodeQueryStateEvent,
    "flow_relation": CodeQueryFlowRelation,
    "control_relation": CodeQueryControlRelation,
    "guard": CodeQueryGuard,
    "rewrite_path": CodeQueryRewritePath,
    "qualified_path": CodeQueryQualifiedPath,
    "path_segment": CodeQueryPathSegment,
    "source_set": CodeQuerySourceSet,
    "build_target": CodeQueryBuildTarget,
    "topology_edge": CodeQueryTopologyEdge,
    "configuration_fact": CodeQueryConfigurationFact,
    "cross_domain": CodeQueryCrossDomain,
}


def _code_query_result_item(data: dict) -> CodeQueryResultItem:
    result_type = data.get("result_type")
    item_type = (
        _CODE_QUERY_RESULT_ITEM_TYPES.get(result_type)
        if isinstance(result_type, str)
        else None
    )
    if item_type is None:
        raise ValueError(f"unknown code query result_type: {result_type!r}")
    return item_type.from_dict(data)


class CodeQueryDiagnosticCode(StrEnum):
    INVALID_PLAN = "invalid_plan"
    CANCELLED = "cancelled"
    UNSUPPORTED_STRUCTURAL_FEATURE = "unsupported_structural_feature"
    STRUCTURAL_ROLE_COVERAGE_INCOMPLETE = "structural_role_coverage_incomplete"
    MISSING_STRUCTURAL_ADAPTER = "missing_structural_adapter"
    SOURCE_ADMISSION_REFUSED = "source_admission_refused"
    RECOVERED_SYNTAX_INCOMPLETE = "recovered_syntax_incomplete"
    UNSUPPORTED_IMPORT_ANALYSIS = "unsupported_import_analysis"
    HIERARCHY_INCOMPLETE = "hierarchy_incomplete"
    SEMANTIC_RESULTS_OMITTED = "semantic_results_omitted"
    SEMANTIC_WORKSPACE_REQUIRED = "semantic_workspace_required"
    NO_ENCLOSING_PROCEDURE = "no_enclosing_procedure"
    SEMANTIC_CAPABILITY_UNSUPPORTED = "semantic_capability_unsupported"
    SEMANTIC_ANALYSIS_PARTIAL = "semantic_analysis_partial"
    TYPE_FLOW_WITNESS_TRUNCATED = "type_flow_witness_truncated"
    TYPE_FLOW_WITNESS_UNAVAILABLE = "type_flow_witness_unavailable"
    DERIVED_CACHE_REBUILT = "derived_cache_rebuilt"
    CALL_BINDING_DISPATCH_PARTIAL = "call_binding_dispatch_partial"
    CALL_BINDING_SELECTOR_REJECTED = "call_binding_selector_rejected"
    SEMANTIC_BUDGET_EXHAUSTED = "semantic_budget_exhausted"
    SEMANTIC_PROVIDER_FAILED = "semantic_provider_failed"
    SEMANTIC_PACK_ACQUISITION_PENDING = "semantic_pack_acquisition_pending"
    SEMANTIC_PACK_ACTIVATION_FAILED = "semantic_pack_activation_failed"
    WORKSPACE_SEMANTIC_MODELS_NOT_LOADED = "workspace_semantic_models_not_loaded"
    UNRESOLVED_PROTOCOL_REFERENCE = "unresolved_protocol_reference"
    TYPESTATE_REGISTRATION_STALE = "typestate_registration_stale"
    TYPESTATE_HANDLE_STALE = "typestate_handle_stale"
    TYPESTATE_ROOT_MISMATCH = "typestate_root_mismatch"
    TYPESTATE_CAPABILITY_UNSUPPORTED = "typestate_capability_unsupported"
    TYPESTATE_ANALYSIS_PARTIAL = "typestate_analysis_partial"
    TYPESTATE_PROVIDER_FAILED = "typestate_provider_failed"
    TYPESTATE_BINDING_PLAN_BUDGET_EXHAUSTED = "typestate_binding_plan_budget_exhausted"
    TYPESTATE_SOLVER_BUDGET_EXHAUSTED = "typestate_solver_budget_exhausted"
    TYPESTATE_FINDING_BUDGET_EXHAUSTED = "typestate_finding_budget_exhausted"
    TYPESTATE_WITNESS_TRUNCATED = "typestate_witness_truncated"
    UNRESOLVED_VALUE_FLOW_PLAN_REFERENCE = "unresolved_value_flow_plan_reference"
    VALUE_FLOW_REGISTRATION_STALE = "value_flow_registration_stale"
    VALUE_FLOW_HANDLE_STALE = "value_flow_handle_stale"
    VALUE_FLOW_ROOT_MISMATCH = "value_flow_root_mismatch"
    VALUE_FLOW_CAPABILITY_UNSUPPORTED = "value_flow_capability_unsupported"
    VALUE_FLOW_ANALYSIS_PARTIAL = "value_flow_analysis_partial"
    VALUE_FLOW_PROVIDER_FAILED = "value_flow_provider_failed"
    VALUE_FLOW_SOLVER_BUDGET_EXHAUSTED = "value_flow_solver_budget_exhausted"
    VALUE_FLOW_WITNESS_TRUNCATED = "value_flow_witness_truncated"
    UNRESOLVED_TAINT_RESULT_REFERENCE = "unresolved_taint_result_reference"
    TAINT_REGISTRATION_STALE = "taint_registration_stale"
    TAINT_HANDLE_STALE = "taint_handle_stale"
    TAINT_ROOT_MISMATCH = "taint_root_mismatch"
    TAINT_PLAN_REPORT_MISMATCH = "taint_plan_report_mismatch"
    TAINT_PROJECTION_FAILED = "taint_projection_failed"
    TAINT_FINDING_TRUNCATED = "taint_finding_truncated"
    RECEIVER_ANALYSIS_PARTIAL = "receiver_analysis_partial"
    RECEIVER_ANALYSIS_FAILED = "receiver_analysis_failed"
    CALL_RELATION_BUDGET_EXHAUSTED = "call_relation_budget_exhausted"
    CALL_RELATION_PARSE_FAILED = "call_relation_parse_failed"
    CALL_RELATION_CANDIDATES_OMITTED = "call_relation_candidates_omitted"
    CALL_RELATION_TARGETS_AMBIGUOUS = "call_relation_targets_ambiguous"
    CALL_RELATION_CANDIDATE_LIMIT = "call_relation_candidate_limit"
    CALL_RELATION_ANALYSIS_FAILED = "call_relation_analysis_failed"
    RENDERED_CAPTURES_TRUNCATED = "rendered_captures_truncated"
    REFERENCE_SOURCE_BYTES_TRUNCATED = "reference_source_bytes_truncated"
    REFERENCE_CANDIDATE_FILES_TRUNCATED = "reference_candidate_files_truncated"
    REFERENCE_CANDIDATES_OMITTED = "reference_candidates_omitted"
    REFERENCE_TARGETS_AMBIGUOUS = "reference_targets_ambiguous"
    REFERENCE_CALLSITE_LIMIT = "reference_callsite_limit"
    REFERENCE_ANALYSIS_FAILED = "reference_analysis_failed"
    REFERENCE_KIND_UNDECIDED = "reference_kind_undecided"
    ENCLOSING_PATTERN_UNDECIDED = "enclosing_pattern_undecided"
    QUALIFYING_TYPE_UNRESOLVED = "qualifying_type_unresolved"
    POLICY_DECLARED_PROVEN_SUBSET = "policy_declared_proven_subset"
    IDENTICAL_CAPTURES_OPEN = "identical_captures_open"
    ROW_PREDICATE_UNDECIDED = "row_predicate_undecided"
    MEMBER_FORM_UNDECIDED = "member_form_undecided"
    USES_PARSER_UNSUPPORTED = "uses_parser_unsupported"
    USES_CANDIDATE_LIMIT = "uses_candidate_limit"
    USES_TARGETS_AMBIGUOUS = "uses_targets_ambiguous"
    USES_CANDIDATE_UNAVAILABLE = "uses_candidate_unavailable"
    USES_CANDIDATE_INCOMPLETE = "uses_candidate_incomplete"
    USES_CANDIDATE_UNRESOLVED = "uses_candidate_unresolved"
    USES_REFERENCE_PROJECTION_MISSING = "uses_reference_projection_missing"
    USES_DEFINITION_PROJECTION_MISSING = "uses_definition_projection_missing"
    USES_INVERSE_UNCONFIRMED = "uses_inverse_unconfirmed"
    USES_INDEXED_SOURCE_UNAVAILABLE = "uses_indexed_source_unavailable"
    USES_TARGET_RANGE_UNAVAILABLE = "uses_target_range_unavailable"
    EXECUTION_BUDGET_EXHAUSTED = "execution_budget_exhausted"
    RESOLUTION_BUDGET_EXHAUSTED = "resolution_budget_exhausted"
    PIPELINE_BUDGET_EXHAUSTED = "pipeline_budget_exhausted"
    EXECUTION_MEMORY_BUDGET_EXHAUSTED = "execution_memory_budget_exhausted"
    IMPORT_GRAPH_BUDGET_EXHAUSTED = "import_graph_budget_exhausted"
    OCCURRENCE_ROLE_UNSUPPORTED = "occurrence_role_unsupported"
    OCCURRENCE_RESOLUTION_INCOMPLETE = "occurrence_resolution_incomplete"
    OCCURRENCE_ROW_BUDGET_EXHAUSTED = "occurrence_row_budget_exhausted"
    ENVIRONMENT_AXIS_UNSUPPORTED = "environment_axis_unsupported"
    MATERIALIZATION_AXIS_UNSUPPORTED = "materialization_axis_unsupported"
    MATERIALIZATION_DERIVATION_INCOMPLETE = "materialization_derivation_incomplete"
    MATERIALIZATION_ROW_BUDGET_EXHAUSTED = "materialization_row_budget_exhausted"
    ENVIRONMENT_DERIVATION_INCOMPLETE = "environment_derivation_incomplete"
    ENVIRONMENT_ROW_BUDGET_EXHAUSTED = "environment_row_budget_exhausted"
    RESOLUTION_TRACE_INCOMPLETE = "resolution_trace_incomplete"
    EDGE_AXIS_UNSUPPORTED = "edge_axis_unsupported"
    EDGE_DERIVATION_INCOMPLETE = "edge_derivation_incomplete"
    FLOW_STATE_AXIS_UNSUPPORTED = "flow_state_axis_unsupported"
    FLOW_STATE_DERIVATION_INCOMPLETE = "flow_state_derivation_incomplete"
    REWRITE_DOMAIN_UNSUPPORTED = "rewrite_domain_unsupported"
    REWRITE_PATH_DERIVATION_INCOMPLETE = "rewrite_path_derivation_incomplete"
    CONTROL_RELATION_DERIVATION_INCOMPLETE = "control_relation_derivation_incomplete"
    CONTROL_RELATION_EXIT_PARTITION_PARTIAL = "control_relation_exit_partition_partial"
    TOPOLOGY_DERIVATION_INCOMPLETE = "topology_derivation_incomplete"
    TOPOLOGY_OWNERSHIP_AMBIGUOUS = "topology_ownership_ambiguous"
    IDENTITY_AXIS_UNSUPPORTED = "identity_axis_unsupported"
    PATH_DERIVATION_INCOMPLETE = "path_derivation_incomplete"
    EFFECT_DERIVATION_INCOMPLETE = "effect_derivation_incomplete"
    RESULT_CONTRACT_DERIVATION_INCOMPLETE = "result_contract_derivation_incomplete"
    EFFECT_BUDGET_EXHAUSTED = "effect_budget_exhausted"
    CALL_SHAPE_COVERAGE_INCOMPLETE = "call_shape_coverage_incomplete"
    JSX_PROJECTION_INCOMPLETE = "jsx_projection_incomplete"
    CROSS_DOMAIN_BINDING_UNPROVEN = "cross_domain_binding_unproven"
    CROSS_DOMAIN_KEY_UNSUPPORTED = "cross_domain_key_unsupported"
    CROSS_DOMAIN_DOCUMENT_INCOMPLETE = "cross_domain_document_incomplete"
    CROSS_DOMAIN_CORRELATION_AMBIGUOUS = "cross_domain_correlation_ambiguous"
    RESULT_LIMIT_REACHED = "result_limit_reached"
    BROAD_QUERY = "broad_query"
    DYNAMIC_IMPORT_TARGET = "dynamic_import_target"
    MODEL_TYPE_ID_CONFLICT = "model_type_id_conflict"
    PRESENTATION_ROWS_REFUSED = "presentation_rows_refused"
    PRESENTATION_OWNER_UNAVAILABLE = "presentation_owner_unavailable"
    STEP_PRODUCED_NO_ROWS = "step_produced_no_rows"
    ENVIRONMENT_BOUNDED_WORK_LIMIT = "environment_bounded_work_limit"
    PYTHON_HIERARCHY_DERIVATION_INCOMPLETE = "python_hierarchy_derivation_incomplete"
    BRANCH_RELATION_DERIVATION_INCOMPLETE = "branch_relation_derivation_incomplete"
    LOOP_RELATION_DERIVATION_INCOMPLETE = "loop_relation_derivation_incomplete"
    FAILURE_HANDLER_DERIVATION_INCOMPLETE = "failure_handler_derivation_incomplete"
    STATEMENT_REACHABILITY_DERIVATION_INCOMPLETE = "statement_reachability_derivation_incomplete"
    PENDING_CLEANUP_FLOW_DERIVATION_INCOMPLETE = "pending_cleanup_flow_derivation_incomplete"
    RESULT_OBLIGATION_DERIVATION_INCOMPLETE = "result_obligation_derivation_incomplete"
    KIND_EXCLUDED_NAME = "kind_excluded_name"
    WHERE_PATTERN_MATCHED_NO_FILES = "where_pattern_matched_no_files"
    SEMANTIC_IR_STILL_PREPARING = "semantic_ir_still_preparing"
    SEMANTIC_IR_NOT_PREPARED = "semantic_ir_not_prepared"


class CodeQueryDiagnosticImpact(StrEnum):
    ADVISORY = "advisory"
    DECLARED_NON_EXHAUSTIVE = "declared_non_exhaustive"
    INCOMPLETE = "incomplete"
    INVALID = "invalid"


class CodeQueryCompletionKind(StrEnum):
    COMPLETE = "complete"
    PROVEN_SUBSET = "proven_subset"
    INCOMPLETE = "incomplete"
    CANCELLED = "cancelled"
    INVALID = "invalid"


@dataclass(frozen=True)
class CodeQueryCompletion:
    kind: CodeQueryCompletionKind
    codes: tuple[CodeQueryDiagnosticCode, ...] = ()


@dataclass(frozen=True)
class CodeQueryDiagnostic:
    code: CodeQueryDiagnosticCode
    impact: CodeQueryDiagnosticImpact
    language: str
    message: str
    branch: list[int] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict) -> CodeQueryDiagnostic:
        return cls(
            code=CodeQueryDiagnosticCode(data["code"]),
            impact=CodeQueryDiagnosticImpact(data["impact"]),
            language=data["language"],
            message=data["message"],
            branch=[int(index) for index in data.get("branch", [])],
        )

    def render_text(self) -> str:
        branch = f" [branch {'.'.join(map(str, self.branch))}]" if self.branch else ""
        return f"{self.impact.value} [{self.code.value}]{branch}: {self.message}"


@dataclass(frozen=True)
class CodeQueryResult:
    results: list[CodeQueryResultItem]
    truncated: bool
    diagnostics: list[CodeQueryDiagnostic] = field(default_factory=list)
    session_subset: SessionSubset | None = None
    rendered_text: str | None = None

    @classmethod
    def from_dict(cls, data: dict, rendered_text: str | None = None) -> CodeQueryResult:
        return cls(
            results=[
                _code_query_result_item(item) for item in data.get("results", [])
            ],
            truncated=bool(data["truncated"]),
            diagnostics=[
                CodeQueryDiagnostic.from_dict(item)
                for item in data.get("diagnostics", [])
            ],
            session_subset=_session_subset(data),
            rendered_text=rendered_text,
        )

    @property
    def count(self) -> int:
        return len(self.results)

    @property
    def completion(self) -> CodeQueryCompletion:
        """Derive whether this result can support a complete negative claim.

        The order mirrors the Rust ``code_query_completion``: invalid, then
        cancelled, then incomplete, then the declared-non-exhaustive subset.
        ``PROVEN_SUBSET`` is a complete answer over a domain the producer
        declared narrower than the whole workspace, which is why it is not
        ``INCOMPLETE`` and not ``COMPLETE``.
        """
        invalid = self._codes_with_impact(CodeQueryDiagnosticImpact.INVALID)
        if invalid:
            return CodeQueryCompletion(CodeQueryCompletionKind.INVALID, invalid)
        if any(
            diagnostic.code is CodeQueryDiagnosticCode.CANCELLED
            for diagnostic in self.diagnostics
        ):
            return CodeQueryCompletion(CodeQueryCompletionKind.CANCELLED)
        incomplete = self._codes_with_impact(CodeQueryDiagnosticImpact.INCOMPLETE)
        if self.truncated or incomplete:
            return CodeQueryCompletion(CodeQueryCompletionKind.INCOMPLETE, incomplete)
        declared_non_exhaustive = self._codes_with_impact(
            CodeQueryDiagnosticImpact.DECLARED_NON_EXHAUSTIVE
        )
        if declared_non_exhaustive:
            return CodeQueryCompletion(
                CodeQueryCompletionKind.PROVEN_SUBSET, declared_non_exhaustive
            )
        return CodeQueryCompletion(CodeQueryCompletionKind.COMPLETE)

    def _codes_with_impact(
        self, impact: CodeQueryDiagnosticImpact
    ) -> tuple[CodeQueryDiagnosticCode, ...]:
        codes = {
            diagnostic.code
            for diagnostic in self.diagnostics
            if diagnostic.impact is impact
        }
        # Generated enum order mirrors Rust's declaration order (Ord).
        return tuple(code for code in CodeQueryDiagnosticCode if code in codes)

    def render_text(self) -> str:
        if self.rendered_text is not None:
            return self.rendered_text
        if self.results:
            suffix = " (truncated; refine the query or raise limit)" if self.truncated else ""
            lines = [
                f"{len(self.results)} result{'s' if len(self.results) != 1 else ''}{suffix}",
                "",
            ]
            lines.extend(result.render_text() for result in self.results)
        else:
            lines = ["No query results."]
        lines.extend(diagnostic.render_text() for diagnostic in self.diagnostics)
        return "\n".join(lines).strip()


def _extra_fields(data: dict[str, Any], known: set[str]) -> dict[str, Any]:
    return {key: value for key, value in data.items() if key not in known}


def _optional_int(data: dict[str, Any], key: str) -> int | None:
    value = data.get(key)
    return int(value) if value is not None else None


@dataclass(frozen=True)
class CodeQueryParsedQuery:
    """The normalized query accepted by the planner.

    ``source_kind`` and ``source`` preserve the typed query-plan root while the
    common root controls and structural seed scope remain directly accessible.
    ``extra`` intentionally retains future normalized fields without making the
    top-level explain response untyped.
    """

    schema_version: int | None
    source_kind: str | None
    source: Any | None
    steps: list[dict[str, Any]] = field(default_factory=list)
    where: list[str] = field(default_factory=list)
    languages: list[str] = field(default_factory=list)
    inside: dict[str, Any] | None = None
    inside_decl: dict[str, Any] | None = None
    not_inside: dict[str, Any] | None = None
    limit: int | None = None
    result_detail: str | None = None
    execution_mode: CodeQueryExecutionMode | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQueryParsedQuery:
        source_kind = next(
            (
                candidate
                for candidate in ("match", "union", "intersect", "except", "join")
                if candidate in data
            ),
            data.get("source_kind"),
        )
        source = data.get(source_kind) if source_kind is not None else data.get("source")
        known = {
            "schema_version",
            "source_kind",
            "source",
            "match",
            "union",
            "intersect",
            "except",
            "steps",
            "where",
            "languages",
            "inside",
            "inside_decl",
            "not_inside",
            "limit",
            "result_detail",
            "execution_mode",
        }
        return cls(
            schema_version=_optional_int(data, "schema_version"),
            source_kind=str(source_kind) if source_kind is not None else None,
            source=source,
            steps=[dict(step) for step in data.get("steps", [])],
            where=[str(path) for path in data.get("where", [])],
            languages=[str(language) for language in data.get("languages", [])],
            inside=dict(data["inside"]) if data.get("inside") is not None else None,
            inside_decl=(
                dict(data["inside_decl"])
                if data.get("inside_decl") is not None
                else None
            ),
            not_inside=(
                dict(data["not_inside"])
                if data.get("not_inside") is not None
                else None
            ),
            limit=_optional_int(data, "limit"),
            result_detail=data.get("result_detail"),
            execution_mode=_code_query_execution_mode(data.get("execution_mode")),
            extra=_extra_fields(data, known),
        )


@dataclass(frozen=True)
class CodeQueryLogicalOperation:
    kind: CodeQueryLogicalOperationKind
    seed: CodeQueryParsedQuery | None = None
    step: dict[str, Any] | None = None
    set_operator: str | None = None
    count: int | None = None
    final_in_authored_suffix: bool | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQueryLogicalOperation:
        kind = CodeQueryLogicalOperationKind(data["kind"])
        seed = data.get("seed")
        step = data.get("step")
        known = {
            "kind",
            "seed",
            "step",
            "op",
            "count",
            "final_in_authored_suffix",
        }
        return cls(
            kind=kind,
            seed=(
                CodeQueryParsedQuery.from_dict(dict(seed))
                if isinstance(seed, dict)
                else None
            ),
            step=dict(step) if isinstance(step, dict) else None,
            set_operator=str(data["op"]) if data.get("op") is not None else None,
            count=_optional_int(data, "count"),
            final_in_authored_suffix=(
                bool(data["final_in_authored_suffix"])
                if data.get("final_in_authored_suffix") is not None
                else None
            ),
            extra=_extra_fields(data, known),
        )


class CodeQueryLogicalOperationKind(StrEnum):
    SEED = "seed"
    STEP = "step"
    SET = "set"
    LIMIT = "limit"


@dataclass(frozen=True)
class CodeQueryLogicalNode:
    id: int
    operation: CodeQueryLogicalOperation
    output_kind: str
    dependencies: list[int] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQueryLogicalNode:
        return cls(
            id=int(data["id"]),
            operation=CodeQueryLogicalOperation.from_dict(data["operation"]),
            output_kind=str(data["output_kind"]),
            dependencies=[int(node) for node in data.get("dependencies", [])],
        )


@dataclass(frozen=True)
class CodeQueryLogicalPlan:
    root: int
    nodes: list[CodeQueryLogicalNode]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQueryLogicalPlan:
        return cls(
            root=int(data["root"]),
            nodes=[
                CodeQueryLogicalNode.from_dict(node)
                for node in data.get("nodes", [])
            ],
        )


@dataclass(frozen=True)
class CodeQuerySemanticRequest:
    procedures: bool
    program_points: bool
    control_edges: bool
    typestate: bool = False

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQuerySemanticRequest:
        return cls(
            procedures=bool(data["procedures"]),
            program_points=bool(data["program_points"]),
            control_edges=bool(data["control_edges"]),
            typestate=bool(data.get("typestate", False)),
        )


@dataclass(frozen=True)
class CodeQueryPhysicalNode:
    id: int
    logical_node: int
    operator: CodeQueryPhysicalOperator
    output_kind: str
    dependencies: list[int] = field(default_factory=list)
    semantic_request: CodeQuerySemanticRequest | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQueryPhysicalNode:
        known = {
            "id",
            "logical_node",
            "operator",
            "output_kind",
            "dependencies",
            "semantic_request",
        }
        return cls(
            id=int(data["id"]),
            logical_node=int(data["logical_node"]),
            operator=CodeQueryPhysicalOperator(data["operator"]),
            output_kind=str(data["output_kind"]),
            dependencies=[int(node) for node in data.get("dependencies", [])],
            semantic_request=(
                CodeQuerySemanticRequest.from_dict(data["semantic_request"])
                if data.get("semantic_request") is not None
                else None
            ),
            extra=_extra_fields(data, known),
        )


class CodeQueryPhysicalOperator(StrEnum):
    SEED_SCAN = "seed_scan"
    PIPELINE_STEP = "pipeline_step"
    SEQUENTIAL_UNION = "sequential_union"
    PARALLEL_UNION = "parallel_union"
    SEQUENTIAL_INTERSECTION = "sequential_intersection"
    SEQUENTIAL_EXCEPT = "sequential_except"
    LIMIT = "limit"


@dataclass(frozen=True)
class CodeQueryPhysicalPlan:
    root: int
    nodes: list[CodeQueryPhysicalNode]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQueryPhysicalPlan:
        return cls(
            root=int(data["root"]),
            nodes=[
                CodeQueryPhysicalNode.from_dict(node)
                for node in data.get("nodes", [])
            ],
        )


@dataclass(frozen=True)
class CodeQueryExplainScheduling:
    policy: CodeQuerySchedulingPolicy
    selected: CodeQuerySelectedScheduling
    max_concurrency: int
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQueryExplainScheduling:
        known = {"policy", "selected", "max_concurrency"}
        return cls(
            policy=CodeQuerySchedulingPolicy(data["policy"]),
            selected=CodeQuerySelectedScheduling(data["selected"]),
            max_concurrency=int(data["max_concurrency"]),
            extra=_extra_fields(data, known),
        )


class CodeQuerySchedulingPolicy(StrEnum):
    AUTO = "auto"


class CodeQuerySelectedScheduling(StrEnum):
    SEQUENTIAL = "sequential"
    PARALLEL = "parallel"


@dataclass(frozen=True)
class CodeQueryExplain:
    FORMAT: ClassVar[str] = "bifrost_code_query_explain/v1"

    format: str
    query_schema_version: int
    parsed_query: CodeQueryParsedQuery
    logical_plan: CodeQueryLogicalPlan
    physical_plan: CodeQueryPhysicalPlan
    scheduling: CodeQueryExplainScheduling
    rendered_text: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(
        cls, data: dict[str, Any], rendered_text: str | None = None
    ) -> CodeQueryExplain:
        if data.get("format") != cls.FORMAT:
            raise ValueError(f"unsupported code-query explain format: {data.get('format')!r}")
        known = {
            "format",
            "query_schema_version",
            "parsed_query",
            "logical_plan",
            "physical_plan",
            "scheduling",
        }
        return cls(
            format=cls.FORMAT,
            query_schema_version=int(data["query_schema_version"]),
            parsed_query=CodeQueryParsedQuery.from_dict(data["parsed_query"]),
            logical_plan=CodeQueryLogicalPlan.from_dict(data["logical_plan"]),
            physical_plan=CodeQueryPhysicalPlan.from_dict(data["physical_plan"]),
            scheduling=CodeQueryExplainScheduling.from_dict(data["scheduling"]),
            rendered_text=rendered_text,
            extra=_extra_fields(data, known),
        )

    def render_text(self) -> str:
        if self.rendered_text is not None:
            return self.rendered_text
        return (
            f"Code query plan: {len(self.logical_plan.nodes)} logical node(s), "
            f"{len(self.physical_plan.nodes)} physical node(s); "
            f"selected {self.scheduling.selected}."
        )


@dataclass(frozen=True)
class CodeQueryProfileTimings:
    planning: int
    execution: int
    rendering: int
    total: int

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQueryProfileTimings:
        return cls(
            planning=int(data.get("planning", 0)),
            execution=int(data.get("execution", 0)),
            rendering=int(data.get("rendering", 0)),
            total=int(data.get("total", 0)),
        )


@dataclass(frozen=True)
class CodeQueryTypestateWork:
    solves: int = 0
    cache_hits: int = 0
    summary_hits: int = 0
    summary_misses: int = 0
    summary_rejections: int = 0
    summary_evictions: int = 0
    summary_recomputations: int = 0
    reached_rows: int = 0
    findings: int = 0
    omitted_findings: int = 0
    witnesses: int = 0
    omitted_witnesses: int = 0
    witness_steps: int = 0
    witness_bytes: int = 0
    fixed_point_solves: int = 0
    cancelled_solves: int = 0
    budget_exhausted_solves: int = 0
    failed_solves: int = 0
    finding_budget_exhausted: bool = False

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQueryTypestateWork:
        return cls(
            solves=int(data.get("solves", 0)),
            cache_hits=int(data.get("cache_hits", 0)),
            summary_hits=int(data.get("summary_hits", 0)),
            summary_misses=int(data.get("summary_misses", 0)),
            summary_rejections=int(data.get("summary_rejections", 0)),
            summary_evictions=int(data.get("summary_evictions", 0)),
            summary_recomputations=int(data.get("summary_recomputations", 0)),
            reached_rows=int(data.get("reached_rows", 0)),
            findings=int(data.get("findings", 0)),
            omitted_findings=int(data.get("omitted_findings", 0)),
            witnesses=int(data.get("witnesses", 0)),
            omitted_witnesses=int(data.get("omitted_witnesses", 0)),
            witness_steps=int(data.get("witness_steps", 0)),
            witness_bytes=int(data.get("witness_bytes", 0)),
            fixed_point_solves=int(data.get("fixed_point_solves", 0)),
            cancelled_solves=int(data.get("cancelled_solves", 0)),
            budget_exhausted_solves=int(data.get("budget_exhausted_solves", 0)),
            failed_solves=int(data.get("failed_solves", 0)),
            finding_budget_exhausted=bool(data.get("finding_budget_exhausted", False)),
        )


@dataclass(frozen=True)
class CodeQueryValueFlowWork:
    solves: int = 0
    cache_hits: int = 0
    reached_rows: int = 0
    meetings: int = 0
    sink_outcomes: int = 0
    omitted_endpoints: int = 0
    witnesses: int = 0
    omitted_witnesses: int = 0
    witness_expansions: int = 0
    witness_steps: int = 0
    witness_bytes: int = 0
    fixed_point_solves: int = 0
    cancelled_solves: int = 0
    budget_exhausted_solves: int = 0
    failed_solves: int = 0
    endpoint_truncated: bool = False
    witness_truncated: bool = False

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQueryValueFlowWork:
        numeric = {
            "solves",
            "cache_hits",
            "reached_rows",
            "meetings",
            "sink_outcomes",
            "omitted_endpoints",
            "witnesses",
            "omitted_witnesses",
            "witness_expansions",
            "witness_steps",
            "witness_bytes",
            "fixed_point_solves",
            "cancelled_solves",
            "budget_exhausted_solves",
            "failed_solves",
        }
        return cls(
            **{key: int(data.get(key, 0)) for key in numeric},
            endpoint_truncated=bool(data.get("endpoint_truncated", False)),
            witness_truncated=bool(data.get("witness_truncated", False)),
        )


@dataclass(frozen=True)
class CodeQueryTypeFlowWork:
    root_memo_hits: int = 0
    root_memo_solver_work: dict[str, int] = field(default_factory=dict)
    root_memo_semantic_work: dict[str, int] = field(default_factory=dict)
    field_slot_builds: int = 0
    field_slot_memory_hits: int = 0
    field_slot_persistence_hits: int = 0
    field_slot_persistence_misses: int = 0
    field_slot_persistence_rejections: int = 0
    field_slot_publications: int = 0
    root_result_persistence_hits: int = 0
    root_result_persistence_misses: int = 0
    root_result_persistence_rejections: int = 0
    root_result_store_failures: int = 0
    root_result_publications: int = 0
    solves: int = 0
    cache_hits: int = 0
    snapshot_cache_hits: int = 0
    snapshot_cache_misses: int = 0
    dispatch_cache_hits: int = 0
    dispatch_cache_misses: int = 0
    binding_cache_hits: int = 0
    binding_cache_misses: int = 0
    summary_cache_hits: int = 0
    summary_cache_misses: int = 0
    root_summary_cache_hits: int = 0
    root_summary_observation_rejections: int = 0
    published_summaries: int = 0
    solver_attempts: int = 0
    class_set_rows: int = 0
    finding_rows: int = 0
    witnesses: int = 0
    omitted_witnesses: int = 0
    witness_expansions: int = 0
    witness_steps: int = 0
    witness_bytes: int = 0
    incomplete_roots: int = 0
    failed_solves: int = 0
    witness_truncated: bool = False
    summary_profile: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQueryTypeFlowWork:
        numeric = {
            "root_memo_hits",
            "field_slot_builds",
            "field_slot_memory_hits",
            "field_slot_persistence_hits",
            "field_slot_persistence_misses",
            "field_slot_persistence_rejections",
            "field_slot_publications",
            "root_result_persistence_hits",
            "root_result_persistence_misses",
            "root_result_persistence_rejections",
            "root_result_store_failures",
            "root_result_publications",
            "solves",
            "cache_hits",
            "snapshot_cache_hits",
            "snapshot_cache_misses",
            "dispatch_cache_hits",
            "dispatch_cache_misses",
            "binding_cache_hits",
            "binding_cache_misses",
            "summary_cache_hits",
            "summary_cache_misses",
            "root_summary_cache_hits",
            "root_summary_observation_rejections",
            "published_summaries",
            "solver_attempts",
            "class_set_rows",
            "finding_rows",
            "witnesses",
            "omitted_witnesses",
            "witness_expansions",
            "witness_steps",
            "witness_bytes",
            "incomplete_roots",
            "failed_solves",
        }
        summary_profile = data.get("summary_profile", {})
        if not isinstance(summary_profile, dict):
            raise TypeError("summary_profile must be an object")
        attributed = {}
        for key in ("root_memo_solver_work", "root_memo_semantic_work"):
            work = data.get(key, {})
            if not isinstance(work, dict):
                raise TypeError(f"{key} must be an object")
            attributed[key] = {name: int(value) for name, value in work.items()}
        return cls(
            **{key: int(data.get(key, 0)) for key in numeric},
            **attributed,
            witness_truncated=bool(data.get("witness_truncated", False)),
            summary_profile=dict(summary_profile),
        )


@dataclass(frozen=True)
class CodeQueryEffectWork:
    acquisitions: int = 0
    source_acquisitions: int = 0
    source_bytes: int = 0
    request_hits: int = 0
    acquired_procedures: int = 0
    acquired_edges: int = 0
    scc_node_visits: int = 0
    scc_edge_visits: int = 0
    scc_components: int = 0
    propagation_rounds: int = 0
    propagation_node_visits: int = 0
    propagation_edge_visits: int = 0
    inherited_effect_candidates: int = 0
    coverage_rounds: int = 0
    coverage_edge_visits: int = 0
    projected_rows: int = 0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQueryEffectWork:
        return cls(
            acquisitions=int(data.get("acquisitions", 0)),
            source_acquisitions=int(data.get("source_acquisitions", 0)),
            source_bytes=int(data.get("source_bytes", 0)),
            request_hits=int(data.get("request_hits", 0)),
            acquired_procedures=int(data.get("acquired_procedures", 0)),
            acquired_edges=int(data.get("acquired_edges", 0)),
            scc_node_visits=int(data.get("scc_node_visits", 0)),
            scc_edge_visits=int(data.get("scc_edge_visits", 0)),
            scc_components=int(data.get("scc_components", 0)),
            propagation_rounds=int(data.get("propagation_rounds", 0)),
            propagation_node_visits=int(data.get("propagation_node_visits", 0)),
            propagation_edge_visits=int(data.get("propagation_edge_visits", 0)),
            inherited_effect_candidates=int(data.get("inherited_effect_candidates", 0)),
            coverage_rounds=int(data.get("coverage_rounds", 0)),
            coverage_edge_visits=int(data.get("coverage_edge_visits", 0)),
            projected_rows=int(data.get("projected_rows", 0)),
        )


@dataclass(frozen=True)
class CodeQuerySemanticWork:
    materialization_attempts: int = 0
    unique_materialized_files: int = 0
    request_cache_hits: int = 0
    source_bytes: int = 0
    procedures: int = 0
    program_points: int = 0
    control_edges: int = 0
    retained_bytes: int = 0
    traversal_steps: int = 0
    budget_exhausted: bool = False
    typestate: CodeQueryTypestateWork = field(default_factory=CodeQueryTypestateWork)
    value_flow: CodeQueryValueFlowWork = field(default_factory=CodeQueryValueFlowWork)
    type_flow: CodeQueryTypeFlowWork = field(default_factory=CodeQueryTypeFlowWork)
    effects: CodeQueryEffectWork = field(default_factory=CodeQueryEffectWork)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQuerySemanticWork:
        return cls(
            materialization_attempts=int(data.get("materialization_attempts", 0)),
            unique_materialized_files=int(data.get("unique_materialized_files", 0)),
            request_cache_hits=int(data.get("request_cache_hits", 0)),
            source_bytes=int(data.get("source_bytes", 0)),
            procedures=int(data.get("procedures", 0)),
            program_points=int(data.get("program_points", 0)),
            control_edges=int(data.get("control_edges", 0)),
            retained_bytes=int(data.get("retained_bytes", 0)),
            traversal_steps=int(data.get("traversal_steps", 0)),
            budget_exhausted=bool(data.get("budget_exhausted", False)),
            typestate=CodeQueryTypestateWork.from_dict(data.get("typestate", {})),
            value_flow=CodeQueryValueFlowWork.from_dict(data.get("value_flow", {})),
            type_flow=CodeQueryTypeFlowWork.from_dict(data.get("type_flow", {})),
            effects=CodeQueryEffectWork.from_dict(data.get("effects", {})),
        )


@dataclass(frozen=True)
class CodeQueryProfileWork:
    scanned_files: int = 0
    scanned_source_bytes: int = 0
    fact_nodes: int = 0
    pipeline_rows: int = 0
    examined_references: int = 0
    provenance_steps: int = 0
    import_files_resolved: int = 0
    import_edges_resolved: int = 0
    semantic: CodeQuerySemanticWork = field(default_factory=CodeQuerySemanticWork)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQueryProfileWork:
        return cls(
            scanned_files=int(data.get("scanned_files", 0)),
            scanned_source_bytes=int(data.get("scanned_source_bytes", 0)),
            fact_nodes=int(data.get("fact_nodes", 0)),
            pipeline_rows=int(data.get("pipeline_rows", 0)),
            examined_references=int(data.get("examined_references", 0)),
            provenance_steps=int(data.get("provenance_steps", 0)),
            import_files_resolved=int(data.get("import_files_resolved", 0)),
            import_edges_resolved=int(data.get("import_edges_resolved", 0)),
            semantic=CodeQuerySemanticWork.from_dict(data.get("semantic", {})),
        )


class CodeQueryCacheMetricsKind(StrEnum):
    COMPLETE_VALUE = "complete_value"
    STRUCTURAL_FACTS = "structural_facts"


def _cache_counter_fields(
    data: dict[str, Any], counters: set[str]
) -> dict[str, Any]:
    return {
        "kind": CodeQueryCacheMetricsKind(data["kind"]),
        **{key: int(data.get(key, 0)) for key in counters},
        "extra": _extra_fields(data, {"kind", *counters}),
    }


@dataclass(frozen=True)
class CodeQueryProfileCacheCounters:
    kind: CodeQueryCacheMetricsKind = CodeQueryCacheMetricsKind.COMPLETE_VALUE
    lookups: int = 0
    hits: int = 0
    misses: int = 0
    builds: int = 0
    waits: int = 0
    wait_ns: int = 0
    complete_hits: int = 0
    incomplete_hits: int = 0
    complete_builds: int = 0
    incomplete_builds: int = 0
    unknown_outcomes: int = 0
    replayed_items: int = 0
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQueryProfileCacheCounters:
        counters = {
            "lookups",
            "hits",
            "misses",
            "builds",
            "waits",
            "wait_ns",
            "complete_hits",
            "incomplete_hits",
            "complete_builds",
            "incomplete_builds",
            "unknown_outcomes",
            "replayed_items",
        }
        return cls(**_cache_counter_fields(data, counters))


@dataclass(frozen=True)
class CodeQueryDerivedLayerCacheCounters(CodeQueryProfileCacheCounters):
    cancelled: int = 0
    unavailable: int = 0
    over_budget: int = 0
    fallbacks: int = 0
    build_files: int = 0
    build_edges: int = 0
    build_ns: int = 0
    retained_bytes: int = 0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQueryDerivedLayerCacheCounters:
        common = {
            "lookups",
            "hits",
            "misses",
            "builds",
            "waits",
            "wait_ns",
            "complete_hits",
            "incomplete_hits",
            "complete_builds",
            "incomplete_builds",
            "unknown_outcomes",
            "replayed_items",
        }
        derived = {
            "cancelled",
            "unavailable",
            "over_budget",
            "fallbacks",
            "build_files",
            "build_edges",
            "build_ns",
            "retained_bytes",
        }
        counters = common | derived
        return cls(**_cache_counter_fields(data, counters))


@dataclass(frozen=True)
class CodeQueryStructuralFactsCacheCounters:
    kind: CodeQueryCacheMetricsKind = CodeQueryCacheMetricsKind.STRUCTURAL_FACTS
    lookups: int = 0
    memory_hits: int = 0
    persisted_hydrations: int = 0
    extractions: int = 0
    unavailable: int = 0
    unknown_outcomes: int = 0
    replayed_files: int = 0
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(
        cls, data: dict[str, Any]
    ) -> CodeQueryStructuralFactsCacheCounters:
        counters = {
            "lookups",
            "memory_hits",
            "persisted_hydrations",
            "extractions",
            "unavailable",
            "unknown_outcomes",
            "replayed_files",
        }
        return cls(**_cache_counter_fields(data, counters))


CodeQueryCacheMetrics = (
    CodeQueryProfileCacheCounters
    | CodeQueryDerivedLayerCacheCounters
    | CodeQueryStructuralFactsCacheCounters
)


class CodeQueryCacheLayerKind(StrEnum):
    SEED_RESULT = "seed_result"
    SEED_STRUCTURAL_FACTS = "seed_structural_facts"
    INBOUND_REFERENCE = "inbound_reference"
    OUTBOUND_REFERENCE = "outbound_reference"
    INCOMING_CALL = "incoming_call"
    OUTGOING_CALL = "outgoing_call"
    IMPORT_FORWARD = "import_forward"
    IMPORT_REVERSE = "import_reverse"
    DIRECT_IMPORT_TOPOLOGY = "direct_import_topology"


@dataclass(frozen=True)
class CodeQueryProfileCacheLayer:
    layer: CodeQueryCacheLayerKind
    metrics: CodeQueryCacheMetrics
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQueryProfileCacheLayer:
        layer = CodeQueryCacheLayerKind(data["layer"])
        metrics_data = data.get("metrics")
        if not isinstance(metrics_data, dict):
            raise ValueError("cache layer metrics must be a nested object")
        metrics_kind = CodeQueryCacheMetricsKind(metrics_data.get("kind"))
        expected_kind = (
            CodeQueryCacheMetricsKind.STRUCTURAL_FACTS
            if layer is CodeQueryCacheLayerKind.SEED_STRUCTURAL_FACTS
            else CodeQueryCacheMetricsKind.COMPLETE_VALUE
        )
        if metrics_kind is not expected_kind:
            raise ValueError(
                f"cache layer {layer.value!r} requires metrics kind "
                f"{expected_kind.value!r}, got {metrics_kind.value!r}"
            )
        metrics: CodeQueryCacheMetrics
        if metrics_kind is CodeQueryCacheMetricsKind.STRUCTURAL_FACTS:
            metrics = CodeQueryStructuralFactsCacheCounters.from_dict(metrics_data)
        elif layer is CodeQueryCacheLayerKind.DIRECT_IMPORT_TOPOLOGY:
            metrics = CodeQueryDerivedLayerCacheCounters.from_dict(metrics_data)
        else:
            metrics = CodeQueryProfileCacheCounters.from_dict(metrics_data)
        return cls(
            layer=layer,
            metrics=metrics,
            extra=_extra_fields(data, {"layer", "metrics"}),
        )


def _code_query_cache_layers(
    data: dict[str, Any],
) -> list[CodeQueryProfileCacheLayer]:
    if "cache_layers" not in data:
        raise ValueError("cache_layers is required")
    value = data["cache_layers"]
    if not isinstance(value, list):
        raise ValueError("cache_layers must be a list")
    layers: list[CodeQueryProfileCacheLayer] = []
    for index, layer in enumerate(value):
        if not isinstance(layer, dict):
            raise ValueError(f"cache_layers[{index}] must be an object")
        try:
            layers.append(CodeQueryProfileCacheLayer.from_dict(layer))
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError(f"invalid cache_layers[{index}]: {error}") from error
    return layers


@dataclass(frozen=True)
class CodeQueryBoundedDispatchProfile:
    worker_limit: int = 0
    workers_spawned: int = 0
    tasks_enqueued: int = 0
    tasks_started: int = 0
    tasks_completed: int = 0
    tasks_observed_cancelled_before_start: int = 0
    queue_wait_ns: int = 0
    budget_wait_ns: int = 0
    coordinator_wait_ns: int = 0
    dispatch_overhead_ns: int = 0
    peak_concurrency: int = 0
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQueryBoundedDispatchProfile:
        fields = {
            "worker_limit",
            "workers_spawned",
            "tasks_enqueued",
            "tasks_started",
            "tasks_completed",
            "tasks_observed_cancelled_before_start",
            "queue_wait_ns",
            "budget_wait_ns",
            "coordinator_wait_ns",
            "dispatch_overhead_ns",
            "peak_concurrency",
        }
        return cls(
            **{key: int(data.get(key, 0)) for key in fields},
            extra=_extra_fields(data, fields),
        )


@dataclass(frozen=True)
class CodeQueryProfileScheduling:
    peak_concurrency: int
    bounded_dispatch: CodeQueryBoundedDispatchProfile | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQueryProfileScheduling:
        bounded_dispatch = data.get("bounded_dispatch")
        return cls(
            peak_concurrency=int(data.get("peak_concurrency", 0)),
            bounded_dispatch=(
                CodeQueryBoundedDispatchProfile.from_dict(bounded_dispatch)
                if isinstance(bounded_dispatch, dict)
                else None
            ),
            extra=_extra_fields(data, {"peak_concurrency", "bounded_dispatch"}),
        )


@dataclass(frozen=True)
class CodeQueryOperatorTimings:
    elapsed: int = 0
    total: int = 0
    dependency_execution: int = 0
    dependency_wait: int = 0
    merge: int = 0
    scheduling_overhead: int = 0
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQueryOperatorTimings:
        fields = {
            "elapsed",
            "total",
            "dependency_execution",
            "dependency_wait",
            "merge",
            "scheduling_overhead",
        }
        return cls(
            **{key: int(data.get(key, 0)) for key in fields},
            extra=_extra_fields(data, fields),
        )


@dataclass(frozen=True)
class CodeQueryOperatorObservation:
    node: int
    branch: list[int]
    operator: CodeQueryPhysicalOperator
    disposition: CodeQueryOperatorDisposition
    timings_ns: CodeQueryOperatorTimings
    input_rows: int
    rows_visited: int
    relation_expansions: int
    rows_discarded: int | None
    output_rows: int
    temporary_capacity_bytes_lower_bound: int
    work: CodeQueryProfileWork
    cache_layers: list[CodeQueryProfileCacheLayer]
    terminations: list[CodeQueryOperatorTermination]
    operator_truncated: bool
    result_truncated: bool
    result_cancelled: bool
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQueryOperatorObservation:
        known = {
            "node",
            "branch",
            "operator",
            "disposition",
            "timings_ns",
            "input_rows",
            "rows_visited",
            "relation_expansions",
            "rows_discarded",
            "temporary_capacity_bytes_lower_bound",
            "work",
            "cache_layers",
            "terminations",
            "output_rows",
            "operator_truncated",
            "result_truncated",
            "result_cancelled",
        }
        return cls(
            node=int(data["node"]),
            branch=[int(index) for index in data.get("branch", [])],
            operator=CodeQueryPhysicalOperator(data["operator"]),
            disposition=CodeQueryOperatorDisposition(data["disposition"]),
            timings_ns=CodeQueryOperatorTimings.from_dict(data["timings_ns"]),
            input_rows=int(data.get("input_rows", 0)),
            rows_visited=int(data.get("rows_visited", 0)),
            relation_expansions=int(data.get("relation_expansions", 0)),
            rows_discarded=_optional_int(data, "rows_discarded"),
            output_rows=int(data.get("output_rows", 0)),
            temporary_capacity_bytes_lower_bound=int(
                data.get("temporary_capacity_bytes_lower_bound", 0)
            ),
            work=CodeQueryProfileWork.from_dict(data.get("work", {})),
            cache_layers=_code_query_cache_layers(data),
            terminations=[
                CodeQueryOperatorTermination(reason)
                for reason in data.get("terminations", [])
            ],
            operator_truncated=bool(data.get("operator_truncated", False)),
            result_truncated=bool(data.get("result_truncated", False)),
            result_cancelled=bool(data.get("result_cancelled", False)),
            extra=_extra_fields(data, known),
        )


class CodeQueryOperatorDisposition(StrEnum):
    COMPLETED = "completed"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"


class CodeQueryOperatorTermination(StrEnum):
    CANCELLATION_BEFORE_WORK = "cancellation_before_work"
    CANCELLATION_DURING_WORK = "cancellation_during_work"
    DEPENDENCY_CANCELLED = "dependency_cancelled"
    DEPENDENCY_PIPELINE_HALTED = "dependency_pipeline_halted"
    TERMINAL_CAP = "terminal_cap"
    RESULT_LIMIT = "result_limit"
    EXECUTION_BUDGET = "execution_budget"
    PIPELINE_BUDGET = "pipeline_budget"
    IMPORT_GRAPH_BUDGET = "import_graph_budget"
    ANALYSIS_LIMIT = "analysis_limit"
    UNSUPPORTED_ANALYSIS = "unsupported_analysis"
    ANALYSIS_INCOMPLETE = "analysis_incomplete"


@dataclass(frozen=True)
class CodeQueryAccessPathTermProfile:
    label: str
    candidate_facts: int

    @classmethod
    def from_dict(
        cls, data: dict[str, Any]
    ) -> CodeQueryAccessPathTermProfile:
        return cls(
            label=str(data["label"]),
            candidate_facts=int(data["candidate_facts"]),
        )


@dataclass(frozen=True)
class CodeQueryAccessPathProfile:
    selected: str
    representation_version: int
    estimated_provider_files: int
    scoped_files: int
    scoped_fact_nodes: int
    admitted_fact_nodes: int
    candidate_files: int
    candidate_facts: int
    selected_terms: list[CodeQueryAccessPathTermProfile]
    source_verification_required: bool
    cache_ready_lookups: int
    materialized_files: int
    materialized_fact_nodes: int
    inspected_source_bytes: int
    examined_fact_nodes: int
    index_lookups: int
    index_hits: int
    index_misses: int
    index_builds: int
    index_waits: int
    index_wait_ns: int
    index_cancelled: int
    index_unavailable: int
    index_over_budget: int
    scan_fallbacks: int
    index_build_files: int
    index_build_source_bytes: int
    index_build_fact_nodes: int
    index_build_facts_bytes: int
    index_build_ns: int
    retained_bytes: int
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeQueryAccessPathProfile:
        known = {
            "selected",
            "representation_version",
            "estimated_provider_files",
            "scoped_files",
            "scoped_fact_nodes",
            "admitted_fact_nodes",
            "candidate_files",
            "candidate_facts",
            "selected_terms",
            "source_verification_required",
            "cache_ready_lookups",
            "materialized_files",
            "materialized_fact_nodes",
            "inspected_source_bytes",
            "examined_fact_nodes",
            "index_lookups",
            "index_hits",
            "index_misses",
            "index_builds",
            "index_waits",
            "index_wait_ns",
            "index_cancelled",
            "index_unavailable",
            "index_over_budget",
            "scan_fallbacks",
            "index_build_files",
            "index_build_source_bytes",
            "index_build_fact_nodes",
            "index_build_facts_bytes",
            "index_build_ns",
            "retained_bytes",
        }
        return cls(
            selected=str(data.get("selected", "scan_only")),
            representation_version=int(data.get("representation_version", 0)),
            estimated_provider_files=int(data.get("estimated_provider_files", 0)),
            scoped_files=int(data.get("scoped_files", 0)),
            scoped_fact_nodes=int(data.get("scoped_fact_nodes", 0)),
            admitted_fact_nodes=int(data.get("admitted_fact_nodes", 0)),
            candidate_files=int(data.get("candidate_files", 0)),
            candidate_facts=int(data.get("candidate_facts", 0)),
            selected_terms=[
                CodeQueryAccessPathTermProfile.from_dict(term)
                for term in data.get("selected_terms", [])
            ],
            source_verification_required=bool(
                data.get("source_verification_required", False)
            ),
            cache_ready_lookups=int(data.get("cache_ready_lookups", 0)),
            materialized_files=int(data.get("materialized_files", 0)),
            materialized_fact_nodes=int(data.get("materialized_fact_nodes", 0)),
            inspected_source_bytes=int(data.get("inspected_source_bytes", 0)),
            examined_fact_nodes=int(data.get("examined_fact_nodes", 0)),
            index_lookups=int(data.get("index_lookups", 0)),
            index_hits=int(data.get("index_hits", 0)),
            index_misses=int(data.get("index_misses", 0)),
            index_builds=int(data.get("index_builds", 0)),
            index_waits=int(data.get("index_waits", 0)),
            index_wait_ns=int(data.get("index_wait_ns", 0)),
            index_cancelled=int(data.get("index_cancelled", 0)),
            index_unavailable=int(data.get("index_unavailable", 0)),
            index_over_budget=int(data.get("index_over_budget", 0)),
            scan_fallbacks=int(data.get("scan_fallbacks", 0)),
            index_build_files=int(data.get("index_build_files", 0)),
            index_build_source_bytes=int(data.get("index_build_source_bytes", 0)),
            index_build_fact_nodes=int(data.get("index_build_fact_nodes", 0)),
            index_build_facts_bytes=int(data.get("index_build_facts_bytes", 0)),
            index_build_ns=int(data.get("index_build_ns", 0)),
            retained_bytes=int(data.get("retained_bytes", 0)),
            extra=_extra_fields(data, known),
        )


@dataclass(frozen=True)
class CodeQueryProfile:
    FORMAT: ClassVar[str] = "bifrost_code_query_profile/v2"

    format: str
    result: CodeQueryResult
    explain: CodeQueryExplain
    timings_ns: CodeQueryProfileTimings
    work: CodeQueryProfileWork
    cache_layers: list[CodeQueryProfileCacheLayer]
    access_path: CodeQueryAccessPathProfile
    scheduling: CodeQueryProfileScheduling
    operators: list[CodeQueryOperatorObservation]
    rendered_text: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(
        cls, data: dict[str, Any], rendered_text: str | None = None
    ) -> CodeQueryProfile:
        if data.get("format") != cls.FORMAT:
            raise ValueError(f"unsupported code-query profile format: {data.get('format')!r}")
        known = {
            "format",
            "result",
            "explain",
            "timings_ns",
            "work",
            "cache_layers",
            "access_path",
            "scheduling",
            "operators",
        }
        return cls(
            format=cls.FORMAT,
            result=CodeQueryResult.from_dict(data["result"]),
            explain=CodeQueryExplain.from_dict(data["explain"]),
            timings_ns=CodeQueryProfileTimings.from_dict(data.get("timings_ns", {})),
            work=CodeQueryProfileWork.from_dict(data.get("work", {})),
            cache_layers=_code_query_cache_layers(data),
            access_path=CodeQueryAccessPathProfile.from_dict(data["access_path"]),
            scheduling=CodeQueryProfileScheduling.from_dict(
                data.get("scheduling", {})
            ),
            operators=[
                CodeQueryOperatorObservation.from_dict(operator)
                for operator in data.get("operators", [])
            ],
            rendered_text=rendered_text,
            extra=_extra_fields(data, known),
        )

    def render_text(self) -> str:
        if self.rendered_text is not None:
            return self.rendered_text
        return (
            f"{self.result.render_text()}\n\n"
            f"Profile: {len(self.operators)} operator(s), "
            f"{self.timings_ns.total} ns total, "
            f"peak concurrency {self.scheduling.peak_concurrency}."
        )


CodeQueryResponse = CodeQueryResult | CodeQueryExplain | CodeQueryProfile


def parse_code_query_response(
    data: dict[str, Any], rendered_text: str | None = None
) -> CodeQueryResponse:
    format_name = data.get("format")
    if format_name is None:
        return CodeQueryResult.from_dict(data, rendered_text=rendered_text)
    if format_name == CodeQueryExplain.FORMAT:
        return CodeQueryExplain.from_dict(data, rendered_text=rendered_text)
    if format_name == CodeQueryProfile.FORMAT:
        return CodeQueryProfile.from_dict(data, rendered_text=rendered_text)
    raise ValueError(f"unsupported code-query response format: {format_name!r}")


@dataclass(frozen=True)
class SymbolLocation:
    symbol: str
    path: str
    loc: int
    start_line: int
    end_line: int
    render_line_numbers: bool = True

    @classmethod
    def from_dict(cls, data: dict, render_line_numbers: bool = True) -> SymbolLocation:
        return cls(
            symbol=data["symbol"],
            path=data["path"],
            loc=data["loc"],
            start_line=data["start_line"],
            end_line=data["end_line"],
            render_line_numbers=render_line_numbers,
        )

    def render_text(self) -> str:
        location = _render_path_range(
            self.path,
            self.start_line,
            self.end_line,
            self.render_line_numbers,
        )
        return f"{self.symbol}: {location}"


@dataclass(frozen=True)
class SymbolLocationsResult:
    locations: list[SymbolLocation]
    not_found: list[str]
    render_line_numbers: bool = True
    rendered_text: str | None = None

    @classmethod
    def from_dict(
        cls, data: dict, render_line_numbers: bool = True, rendered_text: str | None = None
    ) -> SymbolLocationsResult:
        return cls(
            locations=[
                SymbolLocation.from_dict(item, render_line_numbers)
                for item in data["locations"]
            ],
            not_found=list(data["not_found"]),
            render_line_numbers=render_line_numbers,
            rendered_text=rendered_text,
        )

    @property
    def count(self) -> int:
        return len(self.locations)

    def render_text(self) -> str:
        if self.rendered_text is not None:
            return self.rendered_text
        lines = [location.render_text() for location in self.locations]
        if self.not_found:
            lines.append(f"Not found: {', '.join(self.not_found)}")
        return "\n".join(lines) if lines else "No matching symbols found."


@dataclass(frozen=True)
class SymbolAncestors:
    symbol: str
    ancestors: list[str]
    complete: bool = True
    incomplete_reasons: list[str] = field(default_factory=list)
    alternatives: list[list[str]] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict) -> SymbolAncestors:
        return cls(
            symbol=data["symbol"],
            ancestors=list(data["ancestors"]),
            complete=data.get("complete", True),
            incomplete_reasons=list(data.get("incomplete_reasons", [])),
            alternatives=[list(group) for group in data.get("alternatives", [])],
        )

    def render_text(self) -> str:
        if not self.ancestors and self.complete:
            return f"{self.symbol}: <none>"
        lines = [self.symbol, *[f"  - {ancestor}" for ancestor in self.ancestors]]
        if not self.complete:
            if self.incomplete_reasons:
                lines.append("Incomplete: " + ", ".join(self.incomplete_reasons))
            lines.extend("One of: " + " | ".join(group) for group in self.alternatives)
        return "\n".join(lines)


@dataclass(frozen=True)
class SymbolAncestorsResult:
    ancestors: list[SymbolAncestors]
    not_found: list[str]
    ambiguous: list[AmbiguousSymbol]
    rendered_text: str | None = None

    @classmethod
    def from_dict(
        cls, data: dict, rendered_text: str | None = None
    ) -> SymbolAncestorsResult:
        return cls(
            ancestors=[SymbolAncestors.from_dict(item) for item in data["ancestors"]],
            not_found=list(data["not_found"]),
            ambiguous=[AmbiguousSymbol.from_dict(item) for item in data.get("ambiguous", [])],
            rendered_text=rendered_text,
        )

    @property
    def count(self) -> int:
        return len(self.ancestors)

    def render_text(self) -> str:
        if self.rendered_text is not None:
            return self.rendered_text
        blocks = [item.render_text() for item in self.ancestors]
        return _render_symbol_result_sections(
            blocks,
            self.not_found,
            self.ambiguous,
            "No matching ancestors found.",
        )


@dataclass(frozen=True)
class AmbiguousSymbol:
    target: str
    matches: list[str]

    @classmethod
    def from_dict(cls, data: dict) -> AmbiguousSymbol:
        return cls(target=data["target"], matches=list(data["matches"]))

    def render_text(self) -> str:
        return _render_ambiguity(self.target, self.matches)


@dataclass(frozen=True)
class DefinitionDiagnostic:
    kind: str
    message: str

    @classmethod
    def from_dict(cls, data: dict) -> DefinitionDiagnostic:
        return cls(kind=data["kind"], message=data["message"])

    def render_text(self) -> str:
        return f"{self.kind}: {self.message}"


class NavigationOperation(StrEnum):
    DECLARATION = "declaration"
    DEFINITION = "definition"


@dataclass(frozen=True)
class DefinitionCandidate:
    name: str
    fqn: str | None
    path: str
    start_line: int
    start_column: int | None
    end_line: int
    end_column: int | None
    kind: str
    signature: str | None
    language: str

    @classmethod
    def from_dict(cls, data: dict) -> DefinitionCandidate:
        return cls(
            name=data["name"],
            fqn=data.get("fqn"),
            path=data["path"],
            start_line=int(data["start_line"]),
            start_column=(
                int(data["start_column"])
                if data.get("start_column") is not None
                else None
            ),
            end_line=int(data["end_line"]),
            end_column=(
                int(data["end_column"])
                if data.get("end_column") is not None
                else None
            ),
            kind=data["kind"],
            signature=data.get("signature"),
            language=data["language"],
        )

    def render_text(self) -> str:
        if self.start_column is not None and self.end_column is not None:
            location = (
                f"{self.path}:{self.start_line}:{self.start_column}-"
                f"{self.end_line}:{self.end_column}"
            )
        else:
            location = f"{self.path}:{self.start_line}..{self.end_line}"
        signature = f" {self.signature}" if self.signature else ""
        return (
            f"{self.fqn or self.name} ({self.kind}, {self.language}) "
            f"at {location}{signature}"
        )


@dataclass(frozen=True)
class DefinitionReferenceSite:
    path: str
    target: str

    @classmethod
    def from_dict(cls, data: dict) -> DefinitionReferenceSite:
        return cls(path=data["path"], target=data["target"])


def _lookup_fields(data: dict, result_key: str) -> dict[str, Any]:
    # Rust omits `complete` when true and `incomplete_reason` when absent.
    return {
        "query": dict(data["query"]),
        "status": data["status"],
        "complete": bool(data.get("complete", True)),
        "incomplete_reason": _definition_lookup_incomplete_reason(
            data.get("incomplete_reason")
        ),
        result_key: [
            DefinitionCandidate.from_dict(item)
            for item in data.get(result_key, [])
        ],
        "diagnostics": [
            DefinitionDiagnostic.from_dict(item)
            for item in data.get("diagnostics", [])
        ],
    }


def _lookup_operation_reference_fields(data: dict) -> dict[str, Any]:
    return {
        "operation": NavigationOperation(data["operation"]),
        "reference": (
            DefinitionReferenceSite.from_dict(data["reference"])
            if data.get("reference") is not None
            else None
        ),
    }


def _render_lookup_result(
    status: str,
    entries: list[Any],
    diagnostics: list[DefinitionDiagnostic],
    operation: str | None = None,
    reference: DefinitionReferenceSite | None = None,
) -> str:
    lines = [f"operation: {operation}"] if operation is not None else []
    lines.append(f"status: {status}")
    if reference is not None:
        lines.append(f"reference: {reference.path} -> {reference.target}")
    lines.extend(entry.render_text() for entry in entries)
    lines.extend(diagnostic.render_text() for diagnostic in diagnostics)
    return "\n".join(lines)


@dataclass(frozen=True)
class DefinitionLookupResult:
    query: dict
    operation: NavigationOperation
    status: str
    reference: DefinitionReferenceSite | None
    definitions: list[DefinitionCandidate]
    diagnostics: list[DefinitionDiagnostic]
    complete: bool = True
    incomplete_reason: DefinitionLookupIncompleteReasonValue | None = None

    @classmethod
    def from_dict(cls, data: dict) -> DefinitionLookupResult:
        return cls(
            **_lookup_fields(data, "definitions"),
            **_lookup_operation_reference_fields(data),
        )

    def render_text(self) -> str:
        return _render_lookup_result(
            self.status,
            self.definitions,
            self.diagnostics,
            operation=self.operation.value,
            reference=self.reference,
        )


@dataclass(frozen=True)
class DeclarationLookupResult:
    query: dict
    operation: NavigationOperation
    status: str
    reference: DefinitionReferenceSite | None
    declarations: list[DefinitionCandidate]
    diagnostics: list[DefinitionDiagnostic]
    complete: bool = True
    incomplete_reason: DefinitionLookupIncompleteReasonValue | None = None

    @classmethod
    def from_dict(cls, data: dict) -> DeclarationLookupResult:
        return cls(
            **_lookup_fields(data, "declarations"),
            **_lookup_operation_reference_fields(data),
        )

    def render_text(self) -> str:
        return _render_lookup_result(
            self.status,
            self.declarations,
            self.diagnostics,
            operation=self.operation.value,
            reference=self.reference,
        )


@dataclass(frozen=True)
class TypeLookupCandidate:
    fqn: str
    kind: str | None
    language: str | None
    definitions: list[DefinitionCandidate]

    @classmethod
    def from_dict(cls, data: dict) -> TypeLookupCandidate:
        return cls(
            fqn=data["fqn"],
            kind=data.get("kind"),
            language=data.get("language"),
            definitions=[
                DefinitionCandidate.from_dict(item)
                for item in data.get("definitions", [])
            ],
        )

    def render_text(self) -> str:
        details = ", ".join(
            part for part in [self.kind, self.language] if part is not None
        )
        suffix = f" ({details})" if details else ""
        lines = [f"{self.fqn}{suffix}"]
        lines.extend(definition.render_text() for definition in self.definitions)
        return "\n".join(lines)


@dataclass(frozen=True)
class TypeLookupResult:
    query: dict
    status: str
    reference: DefinitionReferenceSite | None
    types: list[TypeLookupCandidate]
    diagnostics: list[DefinitionDiagnostic]

    @classmethod
    def from_dict(cls, data: dict) -> TypeLookupResult:
        return cls(
            query=dict(data["query"]),
            status=data["status"],
            reference=(
                DefinitionReferenceSite.from_dict(data["reference"])
                if data.get("reference") is not None
                else None
            ),
            types=[
                TypeLookupCandidate.from_dict(item) for item in data.get("types", [])
            ],
            diagnostics=[
                DefinitionDiagnostic.from_dict(item)
                for item in data.get("diagnostics", [])
            ],
        )

    def render_text(self) -> str:
        return _render_lookup_result(
            self.status,
            self.types,
            self.diagnostics,
            reference=self.reference,
        )


@dataclass(frozen=True)
class RenameSymbolTarget:
    symbol: str
    kind: str
    path: str

    @classmethod
    def from_dict(cls, data: dict) -> RenameSymbolTarget:
        return cls(symbol=data["symbol"], kind=data["kind"], path=data["path"])

    def render_text(self) -> str:
        return f"{self.symbol} ({self.kind}) at {self.path}"


@dataclass(frozen=True)
class RenameTextEdit:
    old_text: str
    start_line: int
    start_column: int
    end_line: int
    end_column: int
    new_text: str

    @classmethod
    def from_dict(cls, data: dict) -> RenameTextEdit:
        return cls(
            old_text=data["old_text"],
            start_line=int(data["start_line"]),
            start_column=int(data["start_column"]),
            end_line=int(data["end_line"]),
            end_column=int(data["end_column"]),
            new_text=data["new_text"],
        )

    def render_text(self) -> str:
        return (
            f"{self.start_line}:{self.start_column}-{self.end_line}:{self.end_column} "
            f"{self.old_text} -> {self.new_text}"
        )


@dataclass(frozen=True)
class RenameFileEdits:
    path: str
    edits: list[RenameTextEdit]

    @classmethod
    def from_dict(cls, data: dict) -> RenameFileEdits:
        return cls(
            path=data["path"],
            edits=[RenameTextEdit.from_dict(item) for item in data.get("edits", [])],
        )

    def render_text(self) -> str:
        lines = [self.path]
        lines.extend(f"  {edit.render_text()}" for edit in self.edits)
        return "\n".join(lines)


@dataclass(frozen=True)
class RenameSymbolResult:
    query: dict
    status: str
    target: RenameSymbolTarget | None
    old_name: str | None
    edits: list[RenameFileEdits]
    diagnostics: list[DefinitionDiagnostic]

    @classmethod
    def from_dict(cls, data: dict) -> RenameSymbolResult:
        return cls(
            query=dict(data["query"]),
            status=data["status"],
            target=(
                RenameSymbolTarget.from_dict(data["target"])
                if data.get("target") is not None
                else None
            ),
            old_name=data.get("old_name"),
            edits=[RenameFileEdits.from_dict(item) for item in data.get("edits", [])],
            diagnostics=[
                DefinitionDiagnostic.from_dict(item)
                for item in data.get("diagnostics", [])
            ],
        )

    def render_text(self) -> str:
        lines = [f"status: {self.status}"]
        if self.target is not None:
            lines.append(f"target: {self.target.render_text()}")
        if self.old_name is not None:
            lines.append(f"old_name: {self.old_name}")
        lines.extend(file_edits.render_text() for file_edits in self.edits)
        lines.extend(diagnostic.render_text() for diagnostic in self.diagnostics)
        return "\n".join(lines)


@dataclass(frozen=True)
class DefinitionByReferenceLookupResult:
    query: dict
    status: str
    definitions: list[DefinitionCandidate]
    diagnostics: list[DefinitionDiagnostic]
    complete: bool = True
    incomplete_reason: DefinitionLookupIncompleteReasonValue | None = None

    @classmethod
    def from_dict(cls, data: dict) -> DefinitionByReferenceLookupResult:
        return cls(
            **_lookup_fields(data, "definitions"),
        )

    def render_text(self) -> str:
        return _render_lookup_result(self.status, self.definitions, self.diagnostics)


@dataclass(frozen=True)
class SummaryElement:
    path: str
    symbol: str
    kind: str
    start_line: int
    end_line: int
    text: str
    parent_symbol: str | None = None
    render_line_numbers: bool = True

    @classmethod
    def from_dict(cls, data: dict, render_line_numbers: bool = True) -> SummaryElement:
        return cls(
            path=data["path"],
            symbol=data["symbol"],
            kind=data["kind"],
            start_line=data["start_line"],
            end_line=data["end_line"],
            text=data["text"],
            parent_symbol=data.get("parent_symbol"),
            render_line_numbers=render_line_numbers,
        )

    def render_text(self) -> str:
        lines = self.text.splitlines()
        if not lines:
            return ""
        if not self.render_line_numbers:
            return self.text
        if self.start_line == self.end_line:
            prefix = f"{self.start_line}: {lines[0]}"
        else:
            prefix = f"{self.start_line}..{self.end_line}: {lines[0]}"
        return "\n".join([prefix, *lines[1:]])


@dataclass(frozen=True)
class SummaryBlock:
    label: str
    path: str
    preamble: str
    elements: list[SummaryElement]
    render_line_numbers: bool = True

    @classmethod
    def from_dict(cls, data: dict, render_line_numbers: bool = True) -> SummaryBlock:
        return cls(
            label=data["label"],
            path=data["path"],
            preamble=data.get("preamble", ""),
            elements=[
                SummaryElement.from_dict(item, render_line_numbers)
                for item in data["elements"]
            ],
            render_line_numbers=render_line_numbers,
        )

    def render_text(self) -> str:
        blocks: list[str] = [self.path]
        rendered_elements = [
            element.render_text() for element in self.elements if element.text
        ]
        blocks.extend(rendered_elements)
        return "\n".join(blocks).strip()


class ContainerKind(StrEnum):
    DIRECTORY = "directory"
    PACKAGE = "package"


@dataclass(frozen=True)
class DirectoryListingEntry:
    kind: ClassVar[str] = "directory"
    name: str
    path: str

    def render_text(self, _render_line_numbers: bool = True) -> str:
        return f"[directory] {self.path}"


@dataclass(frozen=True)
class FileListingEntry:
    kind: ClassVar[str] = "file"
    name: str
    path: str

    def render_text(self, _render_line_numbers: bool = True) -> str:
        return f"[file] {self.path}"


@dataclass(frozen=True)
class PackageListingEntry:
    kind: ClassVar[str] = "package"
    name: str
    qualified_name: str
    languages: list[str]

    def render_text(self, _render_line_numbers: bool = True) -> str:
        suffix = f"; {', '.join(self.languages)}" if self.languages else ""
        return f"[package{suffix}] {self.qualified_name}"


@dataclass(frozen=True)
class TypeListingEntry:
    kind: ClassVar[str] = "type"
    name: str
    symbol: str
    language: str
    path: str
    start_line: int
    end_line: int

    def render_text(self, render_line_numbers: bool = True) -> str:
        location = _render_path_range(
            self.path,
            self.start_line,
            self.end_line,
            render_line_numbers,
        )
        return f"[type; {self.language}] {self.symbol}: {location}"


ContainerListingEntry = (
    DirectoryListingEntry
    | FileListingEntry
    | PackageListingEntry
    | TypeListingEntry
)


def _container_listing_entry_from_dict(data: dict) -> ContainerListingEntry:
    kind = data["kind"]
    if kind == "directory":
        return DirectoryListingEntry(name=data["name"], path=data["path"])
    if kind == "file":
        return FileListingEntry(name=data["name"], path=data["path"])
    if kind == "package":
        return PackageListingEntry(
            name=data["name"],
            qualified_name=data["qualified_name"],
            languages=list(data.get("languages", [])),
        )
    if kind == "type":
        return TypeListingEntry(
            name=data["name"],
            symbol=data["symbol"],
            language=data["language"],
            path=data["path"],
            start_line=int(data["start_line"]),
            end_line=int(data["end_line"]),
        )
    raise ValueError(f"unknown container listing entry kind: {kind}")


@dataclass(frozen=True)
class ContainerListing:
    target: str
    kind: ContainerKind
    languages: list[str]
    entries: list[ContainerListingEntry]
    total_entries: int
    truncated: bool
    render_line_numbers: bool = True

    @classmethod
    def from_dict(
        cls, data: dict, render_line_numbers: bool = True
    ) -> ContainerListing:
        return cls(
            target=data["target"],
            kind=ContainerKind(data["kind"]),
            languages=list(data.get("languages", [])),
            entries=[
                _container_listing_entry_from_dict(item)
                for item in data.get("entries", [])
            ],
            total_entries=int(data.get("total_entries", len(data.get("entries", [])))),
            truncated=bool(data.get("truncated", False)),
            render_line_numbers=render_line_numbers,
        )

    def render_text(self) -> str:
        label = "Directory" if self.kind is ContainerKind.DIRECTORY else "Package"
        suffix = f" ({', '.join(self.languages)})" if self.languages else ""
        lines = [f"{label} {self.target}{suffix}"]
        lines.extend(
            entry.render_text(self.render_line_numbers) for entry in self.entries
        )
        if not self.entries:
            lines.append("(empty)")
        if self.truncated:
            lines.append(
                f"[showing {len(self.entries)} of {self.total_entries} entries]"
            )
        return "\n".join(lines)


@dataclass(frozen=True)
class TooBroadScope:
    """A request target the engine skipped because it matched too much.

    ``matched_kind`` is ``files`` for a path or glob target over the per-target
    file cap, and ``declarations`` for a symbol selector over the resolution cap.
    """

    target: str
    matched: int
    cap: int
    matched_kind: TooBroadMatchValue
    sample: list[str]
    note: str

    @classmethod
    def from_dict(cls, data: dict) -> TooBroadScope:
        return cls(
            target=data["target"],
            matched=int(data["matched"]),
            cap=int(data["cap"]),
            matched_kind=cast(
                TooBroadMatchValue,
                _closed_value(data["matched_kind"], _TOO_BROAD_MATCH_KINDS, "matched_kind"),
            ),
            sample=list(data.get("sample", [])),
            note=data["note"],
        )

    def render_text(self) -> str:
        if self.matched_kind == "files":
            summary = (
                f"Too broad: target {self.target} matched {self.matched} files, "
                f"over the {self.cap} file limit for one target, so it was skipped."
            )
            return "\n".join(
                [summary, f"Sample of the match: {', '.join(self.sample)}", self.note]
            )
        summary = (
            f"Too broad: target {self.target} matched {self.matched} declarations, "
            f"over the {self.cap}-declaration resolution limit for one selector, "
            "so no candidate list was produced."
        )
        return "\n".join([summary, self.note])


@dataclass(frozen=True)
class SymbolSummariesResult:
    summaries: list[SummaryBlock]
    listings: list[ContainerListing]
    compact_symbols: SkimFilesResult | None
    not_found: list[str]
    ambiguous: list[AmbiguousSymbol]
    ambiguous_paths: list[AmbiguousPath] = field(default_factory=list)
    too_broad: list[TooBroadScope] = field(default_factory=list)
    render_line_numbers: bool = True
    rendered_text: str | None = None
    complete: bool = True
    incomplete_reason: str | None = None

    @classmethod
    def from_dict(
        cls, data: dict, render_line_numbers: bool = True, rendered_text: str | None = None
    ) -> SymbolSummariesResult:
        compact = (
            SkimFilesResult.from_dict(data["compact_symbols"], render_line_numbers)
            if data.get("compact_symbols") is not None
            else None
        )
        complete = bool(data.get("complete", True))
        reason = data.get("incomplete_reason")
        if compact is not None:
            complete = complete and compact.complete
            if reason is None:
                reason = compact.incomplete_reason
        return cls(
            summaries=[
                SummaryBlock.from_dict(item, render_line_numbers)
                for item in data["summaries"]
            ],
            listings=[
                ContainerListing.from_dict(item, render_line_numbers)
                for item in data.get("listings", [])
            ],
            compact_symbols=compact,
            not_found=list(data["not_found"]),
            ambiguous=[
                AmbiguousSymbol.from_dict(item) for item in data.get("ambiguous", [])
            ],
            ambiguous_paths=_ambiguous_paths(data),
            too_broad=[TooBroadScope.from_dict(item) for item in data.get("too_broad", [])],
            render_line_numbers=render_line_numbers,
            rendered_text=rendered_text,
            complete=complete,
            incomplete_reason=reason,
        )

    @property
    def count(self) -> int:
        compact_count = self.compact_symbols.count if self.compact_symbols is not None else 0
        listing_count = sum(len(listing.entries) for listing in self.listings)
        return len(self.summaries) + listing_count + compact_count

    def render_text(self) -> str:
        if self.rendered_text is not None:
            rendered = self.rendered_text
        else:
            blocks = [summary.render_text() for summary in self.summaries]
            blocks.extend(listing.render_text() for listing in self.listings)
            if self.compact_symbols is not None:
                blocks.append(_render_file_search_results(
                    self.compact_symbols.rendered_text,
                    self.compact_symbols.files,
                    self.compact_symbols.truncated,
                    self.compact_symbols.total_files,
                    "No matching files found.",
                ))
            rendered = _render_symbol_result_sections(
                blocks,
                self.not_found,
                [*self.ambiguous, *self.ambiguous_paths],
                "No matching summaries found.",
                [scope.render_text() for scope in self.too_broad],
            )
        if self.complete:
            return rendered
        last_lines = rendered.rstrip().splitlines()[-1:]
        if last_lines and last_lines[0].startswith("Incomplete:"):
            return rendered
        notices = {
            "cancelled": "summary lookup was cancelled before all selectors reached a verdict",
            "time_budget": "summary lookup exceeded its time budget",
            "structure_unavailable": "indexed syntax was unavailable",
            "semantic_models_pending": "semantic models selected but not published",
            "semantic_evidence_unavailable": "structured semantic evidence was unavailable",
            "artifact_unavailable": "a required artifact was unavailable",
            "semantic_evidence_gap": "structured semantic evidence was incomplete",
            "store_failure": "indexed reads failed",
            "internal_invariant": "an internal engine error stopped summary lookup",
            "source_unavailable": "source content was unavailable",
        }
        notice = notices.get(self.incomplete_reason, "summary lookup was incomplete")
        if rendered == "No matching summaries found.":
            return f"Incomplete: {notice}."
        return f"{rendered}\n\nIncomplete: {notice}."


FileSummariesResult = SymbolSummariesResult


@dataclass(frozen=True)
class SourceBlock:
    label: str
    path: str
    start_line: int
    end_line: int
    text: str
    render_line_numbers: bool = True

    @classmethod
    def from_dict(cls, data: dict, render_line_numbers: bool = True) -> SourceBlock:
        return cls(
            label=data["label"],
            path=data["path"],
            start_line=data["start_line"],
            end_line=data["end_line"],
            text=data["text"],
            render_line_numbers=render_line_numbers,
        )

    def render_text(self) -> str:
        location = _render_path_range(
            self.path,
            self.start_line,
            self.end_line,
            self.render_line_numbers,
        )
        header = f"{self.label} ({location})"
        return "\n".join(
            [header, _render_block(self.text, self.start_line, self.render_line_numbers)]
        )


@dataclass(frozen=True)
class SymbolSourcesIncomplete:
    """A requested source target whose lookup stopped before a verdict."""

    target: str
    reason: SymbolSourcesIncompleteReasonValue
    detail: str | None = None

    @classmethod
    def from_dict(cls, data: dict) -> SymbolSourcesIncomplete:
        return cls(
            target=data["target"],
            reason=_symbol_sources_incomplete_reason(data["reason"]),
            detail=data.get("detail"),
        )

    def render_text(self) -> str:
        return f"{self.target} ({self.detail or self.reason})"


@dataclass(frozen=True)
class SymbolSourcesResult:
    sources: list[SourceBlock]
    not_found: list[str]
    ambiguous: list[AmbiguousSymbol]
    complete: bool = True
    incomplete: list[SymbolSourcesIncomplete] = field(default_factory=list)
    render_line_numbers: bool = True
    rendered_text: str | None = None

    @classmethod
    def from_dict(
        cls, data: dict, render_line_numbers: bool = True, rendered_text: str | None = None
    ) -> SymbolSourcesResult:
        return cls(
            sources=[
                SourceBlock.from_dict(item, render_line_numbers)
                for item in data["sources"]
            ],
            not_found=list(data["not_found"]),
            ambiguous=[
                AmbiguousSymbol.from_dict(item) for item in data.get("ambiguous", [])
            ],
            # These fields were added after the original source lookup result;
            # absent fields therefore describe the old, complete response.
            complete=_strict_bool(data, "complete", True),
            incomplete=[
                SymbolSourcesIncomplete.from_dict(item)
                for item in _strict_list(data, "incomplete", [])
            ],
            render_line_numbers=render_line_numbers,
            rendered_text=rendered_text,
        )

    @property
    def count(self) -> int:
        return len(self.sources)

    def render_text(self) -> str:
        if self.rendered_text is not None:
            return self.rendered_text
        blocks = [source.render_text() for source in self.sources]
        trailing_blocks = []
        if self.incomplete:
            trailing_blocks.append(
                "Incomplete: "
                + ", ".join(item.render_text() for item in self.incomplete)
            )
        empty_text = (
            "Incomplete source lookup."
            if not self.complete
            else "No matching sources found."
        )
        return _render_symbol_result_sections(
            blocks,
            self.not_found,
            self.ambiguous,
            empty_text,
            trailing_blocks,
        )


@dataclass(frozen=True)
class ScanUsagesResult:
    structured: dict
    rendered_text: str | None = None

    @classmethod
    def from_dict(
        cls,
        data: dict,
        rendered_text: str | None = None,
    ) -> ScanUsagesResult:
        return cls(structured=data, rendered_text=rendered_text)

    def render_text(self) -> str:
        if self.rendered_text is not None:
            return self.rendered_text
        tool_name = _scan_usages_tool_name(self.structured)
        usages = self.structured.get("usages", [])
        blocks: list[str] = []
        for usage in usages:
            symbol = str(usage.get("symbol", "<unknown>"))
            total_hits = int(usage.get("total_hits", 0))
            lines = [f"{symbol}: {total_hits} usage(s)"]
            note = usage.get("note")
            if note:
                lines.append(f"  note: {note}")
            elif total_hits == 0 and usage.get("verified_absent"):
                lines.append(
                    "  note: resolved symbol; no external usage sites found under current filters."
                )
            if usage.get("candidate_files_truncated"):
                lines.append(
                    f"  note: candidate file set was truncated; re-call {tool_name} with narrower paths."
                )
            if usage.get("definition_sites_excluded") is not None:
                lines.append(
                    f"  note: {usage['definition_sites_excluded']} definition-site hit(s) were excluded from external usages."
                )
            if usage.get("files_truncated") is not None:
                lines.append(
                    f"  note: {usage['files_truncated']} file group(s) omitted from rendered output; re-call with narrower paths for detail."
                )
            for file_group in usage.get("files", []):
                path = str(file_group.get("path", "<unknown>"))
                lines.append(path)
                _append_usage_hits(lines, file_group, "  ")
            unproven_files = usage.get("unproven_files", [])
            if unproven_files:
                lines.append("unproven matches:")
                for file_group in unproven_files:
                    path = str(file_group.get("path", "<unknown>"))
                    lines.append(f"  {path}")
                    _append_usage_hits(lines, file_group, "    ")
            blocks.append("\n".join(lines))
        not_found = self.structured.get("not_found", [])
        if not_found:
            blocks.append(
                "## Not found\n\n"
                + "\n".join(
                    f"- `{item.get('input', '<unknown>')}`"
                    + (f": {item['note']}" if item.get("note") else "")
                    for item in not_found
                )
            )
        failures = self.structured.get("failures", [])
        if failures:
            lines = ["## Usage analysis failures", ""]
            for failure in failures:
                line = (
                    f"- `{failure.get('symbol', '<unknown>')}`: "
                    f"{failure.get('reason', '<no reason>')} "
                    f"({failure.get('reason_kind', '<unknown>')})"
                )
                if failure.get("hint"):
                    line += f"; {failure['hint']}"
                if failure.get("candidate_files_truncated"):
                    line += "; candidate file set was truncated"
                lines.append(line)
            blocks.append("\n".join(lines))
        ambiguous = self.structured.get("ambiguous", [])
        if ambiguous:
            lines = [
                "## Ambiguous usage symbols",
                "",
                "| Target | Matches | Note |",
                "| --- | --- | --- |",
            ]
            for item in ambiguous:
                matches = ", ".join(item.get("candidate_targets", []))
                note = item.get(
                    "note",
                    (
                        "Ambiguous; re-call scan_usages_by_location with a refined "
                        "line/column target from candidate_details."
                        if tool_name == "scan_usages_by_location"
                        else "Ambiguous; re-call scan_usages_by_reference with one "
                        "symbolic selector from candidate_targets."
                    ),
                )
                lines.append(
                    f"| `{item.get('symbol', '<unknown>')}` | {matches} | {note} |"
                )
            blocks.append("\n".join(lines))
        too_many = self.structured.get("too_many_callsites", [])
        if too_many:
            lines = ["## Too many callsites", ""]
            for item in too_many:
                note = item.get(
                    "note",
                    f"Re-call {tool_name} with narrower paths to reduce the scan scope.",
                )
                lines.append(
                    f"- `{item.get('symbol', '<unknown>')}`: {item.get('total_callsites', '?')} "
                    f"callsites exceeded limit {item.get('limit', '?')}; {note}"
                )
            blocks.append("\n".join(lines))
        if not blocks:
            warnings = self.structured.get("summary", {}).get("warnings", [])
            if warnings:
                return "## Warnings\n\n" + "\n".join(
                    f"- {warning}" for warning in warnings
                )
            return "No usages found."
        return "\n\n".join(blocks)


def _scan_usages_tool_name(structured: dict) -> str:
    for result in structured.get("results", []):
        if result.get("input_kind") == "target":
            return "scan_usages_by_location"
    return "scan_usages_by_reference"


def _append_usage_hits(lines: list[str], file_group: dict, prefix: str) -> None:
    hits = file_group.get("hits", [])
    if not hits and file_group.get("hit_count") is not None:
        lines.append(f"{prefix}{file_group['hit_count']} hit(s)")
        return
    for hit in hits:
        line = hit.get("line_range") or hit.get("line")
        enclosing = hit.get("enclosing")
        if (
            hit.get("line") is not None
            and hit.get("column") is not None
            and hit.get("end_line") is not None
            and hit.get("end_column") is not None
        ):
            location = (
                f"{prefix}line {hit['line']}:{hit['column']}-"
                f"{hit['end_line']}:{hit['end_column']}"
            )
        else:
            location = f"{prefix}line {line}" if line is not None else f"{prefix}hit"
        if enclosing:
            location += f" in {enclosing}"
        if hit.get("hit_count") is not None:
            location += f" ({hit['hit_count']} hit(s))"
        if float(hit.get("confidence", 1.0)) < 1.0:
            location += f" [confidence {float(hit['confidence']):.2f}]"
        lines.append(location)
        snippet = str(hit.get("snippet", "")).rstrip()
        if snippet:
            lines.extend(f"{prefix}  {snippet_line}" for snippet_line in snippet.splitlines())


@dataclass(frozen=True)
class SkimFile:
    path: str
    loc: int
    lines: list[str]
    render_line_numbers: bool = True

    @classmethod
    def from_dict(cls, data: dict, render_line_numbers: bool = True) -> SkimFile:
        return cls(
            path=data["path"],
            loc=data["loc"],
            lines=list(data["lines"]),
            render_line_numbers=render_line_numbers,
        )

    def render_text(self) -> str:
        return "\n".join([f"{self.path} ({self.loc} lines)", *self.lines])


@dataclass(frozen=True)
class ClassifyTestFilesResult:
    classifications: dict[str, dict[str, Any]]
    complete: bool
    incomplete_reason: str | None = None


@dataclass(frozen=True)
class SkimFilesResult:
    truncated: bool
    total_files: int
    files: list[SkimFile]
    complete: bool
    incomplete_reason: str | None = None
    render_line_numbers: bool = True
    rendered_text: str | None = None

    @classmethod
    def from_dict(
        cls, data: dict, render_line_numbers: bool = True, rendered_text: str | None = None
    ) -> SkimFilesResult:
        return cls(
            truncated=bool(data["truncated"]),
            total_files=int(data.get("total_files", len(data["files"]))),
            files=[
                SkimFile.from_dict(item, render_line_numbers)
                for item in data["files"]
            ],
            # Current servers always send `complete`. A server that predates
            # the field omits it; decode that as incomplete (fail closed) so
            # the outline still decodes but is never reported complete.
            complete=bool(data.get("complete", False)),
            incomplete_reason=data.get("incomplete_reason"),
            render_line_numbers=render_line_numbers,
            rendered_text=rendered_text,
        )

    @property
    def count(self) -> int:
        return len(self.files)

    def render_text(self) -> str:
        rendered = _render_file_search_results(
            self.rendered_text,
            self.files,
            self.truncated,
            self.total_files,
            "No matching files found.",
        )
        # A current server's rendered text already ends with its own
        # `Incomplete:` line; text from a server that predates the field
        # does not, so add the notice whenever it is missing.
        if self.complete:
            return rendered
        last_lines = rendered.rstrip().splitlines()[-1:]
        if last_lines and last_lines[0].startswith("Incomplete:"):
            return rendered
        return f"{rendered}\n\nIncomplete: {self.incomplete_reason or 'the answer was incomplete'}."


@dataclass(frozen=True)
class MostRelevantFile:
    """A ranked file and the test verdict the caller filters on.

    Ranking applies no test policy of its own (issue #1575): a project without
    a src/main convention can never report "production", so the caller decides
    which kinds to keep.
    """

    path: str
    test: TestFileKindValue

    @classmethod
    def from_dict(cls, data: dict) -> MostRelevantFile:
        return cls(path=data["path"], test=_test_file_kind(data["test"]))


@dataclass(frozen=True)
class MostRelevantFilesResult:
    files: list[MostRelevantFile]
    not_found: list[str]
    duplicates: list[str]
    complete: bool = True
    ranking_mode_used: MostRelevantFilesRankingModeValue = "cascade"
    incomplete_reason: MostRelevantFilesIncompleteReasonValue | None = None
    session_subset: SessionSubset | None = None
    render_line_numbers: bool = True
    rendered_text: str | None = None

    @classmethod
    def from_dict(
        cls, data: dict, render_line_numbers: bool = True, rendered_text: str | None = None
    ) -> MostRelevantFilesResult:
        return cls(
            files=[MostRelevantFile.from_dict(item) for item in data["files"]],
            not_found=list(data["not_found"]),
            duplicates=list(data.get("duplicates", [])),
            complete=_strict_bool(data, "complete", True),
            ranking_mode_used=_most_relevant_files_ranking_mode(
                data.get("ranking_mode_used", "cascade")
            ),
            incomplete_reason=_most_relevant_files_incomplete_reason(
                data.get("incomplete_reason")
            ),
            session_subset=_session_subset(data),
            render_line_numbers=render_line_numbers,
            rendered_text=rendered_text,
        )

    @property
    def count(self) -> int:
        return len(self.files)

    def render_text(self) -> str:
        if self.rendered_text is not None:
            return self.rendered_text
        if not self.files and not self.not_found and not self.duplicates and self.complete:
            return "No related files found."

        lines = [f"{file.path} [{file.test}]" for file in self.files]
        if self.not_found:
            lines.append(f"Not found: {', '.join(self.not_found)}")
        if self.duplicates:
            lines.append(f"Duplicate seeds: {', '.join(self.duplicates)}")
        if not self.complete:
            partial_reasons = {
                "history_partial": "commit-history ranking used partial history because a boundary commit could not be diffed",
                "usage_graph_incomplete_and_history_partial": "the usage graph could not certify a complete edge inventory and commit-history ranking used partial history",
                "import_neighbourhood_incomplete_and_history_partial": "the reverse-import neighbourhood could not be certified complete and commit-history ranking used partial history",
            }
            if self.incomplete_reason in partial_reasons:
                lines.extend(["", f"Incomplete: {partial_reasons[self.incomplete_reason]}."])
                return "\n".join(lines).lstrip("\n")
            reason = {
                "time_budget": "the usage-graph ranking exceeded its time budget",
                "cancelled": "the usage-graph ranking was cancelled",
            }.get(self.incomplete_reason, "the requested ranking did not complete")
            lines.extend(
                [
                    "",
                    f"Incomplete: {reason}; returned deterministic history/import ranking instead.",
                ]
            )
        return "\n".join(lines)


@dataclass(frozen=True)
class UsageGraphNode:
    """A class or function definition in the workspace usage graph.

    Node identity is ``(language, fqn)``: ``fqn`` matches the fully qualified
    names returned by ``search_symbols``, and ``language`` is the ecosystem it
    belongs to (e.g. ``"python"``, ``"go"``, ``"rust"``, with JavaScript and
    TypeScript sharing ``"js_ts"``), so a name shared across
    languages stays as distinct nodes. For file-scoped ecosystems
    (JavaScript/TypeScript) ``path`` also participates in identity, so two files
    exporting the same name remain distinct nodes that share ``fqn``.
    """

    fqn: str
    language: str
    path: str
    start_line: int
    kind: str
    signature: str | None = None

    @classmethod
    def from_dict(cls, data: dict) -> UsageGraphNode:
        return cls(
            fqn=data["fqn"],
            language=data["language"],
            path=data["path"],
            start_line=data["start_line"],
            kind=data["kind"],
            signature=data.get("signature"),
        )


@dataclass(frozen=True)
class UsageGraphCallSite:
    """One concrete reference site behind a :class:`UsageGraphEdge`.

    ``path`` is workspace-relative and ``line`` is 1-based, matching the
    ``line`` of a scan-usages hit and a node's ``start_line``.
    """

    path: str
    line: int

    @classmethod
    def from_dict(cls, data: dict) -> UsageGraphCallSite:
        return cls(path=data["path"], line=data["line"])


def _call_edge_weight(data: dict[str, Any]) -> int:
    return int(data["weight"])


@dataclass(frozen=True)
class UsageGraphEdge:
    """A weighted caller -> callee reference edge.

    ``from_fqn`` is the enclosing definition of the reference and ``to_fqn`` is
    the symbol being referenced; both endpoints are nodes in ``language``'s
    ecosystem. ``weight`` is the number of distinct ``(file, line, caller)``
    reference sites (two references to the same callee on one line count once).
    (The JSON keys are ``from``/``to``, renamed here because ``from`` is a
    Python keyword.)

    ``sites`` lists those reference locations (``{path, line}``), one per
    distinct ``(file, line, caller)`` site, so ``len(sites) == weight``.
    """

    from_fqn: str
    to_fqn: str
    language: str
    weight: int
    sites: list[UsageGraphCallSite] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict) -> UsageGraphEdge:
        return cls(
            from_fqn=data["from"],
            to_fqn=data["to"],
            language=data["language"],
            weight=_call_edge_weight(data),
            sites=[
                UsageGraphCallSite.from_dict(item)
                for item in data.get("sites", [])
            ],
        )


def _callsite_limit_fields(data: dict[str, Any]) -> dict[str, int]:
    return {
        "total_callsites": int(data["total_callsites"]),
        "limit": int(data["limit"]),
    }


@dataclass(frozen=True)
class UsageGraphTruncatedSymbol:
    """A symbol whose call sites exceeded the analyzer's enumeration guardrail.

    It still appears in ``nodes``; only its inbound edges are omitted.
    """

    fqn: str
    language: str
    total_callsites: int
    limit: int

    @classmethod
    def from_dict(cls, data: dict) -> UsageGraphTruncatedSymbol:
        return cls(
            fqn=data["fqn"],
            language=data["language"],
            **_callsite_limit_fields(data),
        )


@dataclass(frozen=True)
class UsageGraphScopeObligation:
    """An assumption bounding graph completeness, not an incompleteness reason."""

    code: str
    message: str

    @classmethod
    def from_dict(cls, data: dict) -> UsageGraphScopeObligation:
        return cls(code=data["code"], message=data["message"])


@dataclass(frozen=True)
class UsageGraphCSharpCompilation:
    """One selected C# project or loose compilation in a usage graph."""

    project_path: str | None
    configuration: str
    target_framework: str | None
    defined_symbols: list[str]
    closed: bool
    open_reason: str | None = None

    @classmethod
    def from_dict(cls, data: dict) -> UsageGraphCSharpCompilation:
        return cls(
            project_path=data["project_path"],
            configuration=data["configuration"],
            target_framework=data["target_framework"],
            defined_symbols=data["defined_symbols"],
            closed=data["closed"],
            open_reason=data.get("open_reason"),
        )



@dataclass(frozen=True)
class UsageGraphResult:
    """The whole-workspace resolved usage graph.

    Feed ``nodes`` and ``edges`` straight into a graph library (e.g. build a
    ``networkx.DiGraph`` and run ``pagerank``) to rank symbols for a code map.
    """

    nodes: list[UsageGraphNode]
    edges: list[UsageGraphEdge]
    truncated_symbols: list[UsageGraphTruncatedSymbol]
    scope_obligations: list[UsageGraphScopeObligation] = field(default_factory=list)
    session_subset: SessionSubset | None = None
    csharp_compilations: list[UsageGraphCSharpCompilation] = field(default_factory=list)
    rendered_text: str | None = None

    @classmethod
    def from_dict(
        cls, data: dict, rendered_text: str | None = None
    ) -> UsageGraphResult:
        return cls(
            nodes=[UsageGraphNode.from_dict(item) for item in data.get("nodes", [])],
            edges=[UsageGraphEdge.from_dict(item) for item in data.get("edges", [])],
            truncated_symbols=[
                UsageGraphTruncatedSymbol.from_dict(item)
                for item in data.get("truncated_symbols", [])
            ],
            scope_obligations=[
                UsageGraphScopeObligation.from_dict(item)
                for item in data.get("scope_obligations", [])
            ],
            session_subset=_session_subset(data),
            csharp_compilations=[
                UsageGraphCSharpCompilation.from_dict(item)
                for item in data.get("csharp_compilations", [])
            ],
            rendered_text=rendered_text,
        )

    def render_text(self) -> str:
        if self.rendered_text is not None:
            return self.rendered_text
        summary = f"{len(self.nodes)} nodes, {len(self.edges)} edges"
        if self.truncated_symbols:
            summary += f", {len(self.truncated_symbols)} truncated"
        return summary


@dataclass(frozen=True)
class DiffEndpoints:
    """Resolved diff endpoints.

    Each field is a full commit hash, or the literal ``"worktree"`` when that
    endpoint is the uncommitted working tree.
    """

    base: str
    target: str

    @classmethod
    def from_dict(cls, data: dict) -> DiffEndpoints:
        return cls(base=data["base"], target=data["target"])


@dataclass(frozen=True)
class CyclomaticComplexitySummary:
    introduced: int
    edited: int
    increased: int
    decreased: int
    unchanged: int

    @classmethod
    def from_dict(cls, data: dict) -> CyclomaticComplexitySummary:
        result = cls(
            introduced=_strict_nonnegative_int(data, "introduced"),
            edited=_strict_nonnegative_int(data, "edited"),
            increased=_strict_nonnegative_int(data, "increased"),
            decreased=_strict_nonnegative_int(data, "decreased"),
            unchanged=_strict_nonnegative_int(data, "unchanged"),
        )
        if result.edited != result.increased + result.decreased + result.unchanged:
            raise ValueError(
                "edited must equal increased + decreased + unchanged"
            )
        return result


@dataclass(frozen=True)
class CyclomaticComplexityFunction:
    fqn: str
    name: str
    signature: str
    path: str
    start_line: int
    end_line: int
    language: str
    is_test: bool | None
    complexity: int

    @classmethod
    def from_dict(cls, data: dict) -> CyclomaticComplexityFunction:
        return cls(
            fqn=data["fqn"],
            name=data["name"],
            signature=data["signature"],
            path=data["path"],
            start_line=_strict_nonnegative_int(data, "start_line"),
            end_line=_strict_nonnegative_int(data, "end_line"),
            language=data["language"],
            is_test=_nullable_bool(data, "is_test"),
            complexity=_strict_nonnegative_int(data, "complexity"),
        )


@dataclass(frozen=True)
class CyclomaticComplexityChange:
    change: CyclomaticComplexityChangeValue
    before: CyclomaticComplexityFunction | None
    after: CyclomaticComplexityFunction
    delta: int | None

    @classmethod
    def from_dict(cls, data: dict) -> CyclomaticComplexityChange:
        change = cast(
            CyclomaticComplexityChangeValue,
            _closed_value(
                data["change"], _CYCLOMATIC_COMPLEXITY_CHANGES, "change"
            ),
        )
        before = (
            CyclomaticComplexityFunction.from_dict(data["before"])
            if data.get("before") is not None
            else None
        )
        delta = _strict_int(data, "delta") if data.get("delta") is not None else None
        if change == "introduced" and (before is not None or delta is not None):
            raise ValueError("introduced functions must omit before and delta")
        if change == "edited" and (before is None or delta is None):
            raise ValueError("edited functions require before and delta")
        return cls(
            change=change,
            before=before,
            after=CyclomaticComplexityFunction.from_dict(data["after"]),
            delta=delta,
        )


@dataclass(frozen=True)
class CyclomaticComplexityAnalysis:
    paths_outside_analysis: list[str]
    unresolved_changed_paths: list[str]

    @classmethod
    def from_dict(cls, data: dict) -> CyclomaticComplexityAnalysis:
        return cls(
            paths_outside_analysis=_strict_string_list(
                data, "paths_outside_analysis"
            ),
            unresolved_changed_paths=_strict_string_list(
                data, "unresolved_changed_paths"
            ),
        )


@dataclass(frozen=True)
class CyclomaticComplexityDiffResult:
    endpoints: DiffEndpoints
    summary: CyclomaticComplexitySummary
    functions: list[CyclomaticComplexityChange]
    analysis: CyclomaticComplexityAnalysis
    rendered_text: str | None = None

    @classmethod
    def from_dict(
        cls, data: dict, rendered_text: str | None = None
    ) -> CyclomaticComplexityDiffResult:
        return cls(
            endpoints=DiffEndpoints.from_dict(data["endpoints"]),
            summary=CyclomaticComplexitySummary.from_dict(data["summary"]),
            functions=[
                CyclomaticComplexityChange.from_dict(item)
                for item in _strict_list(data, "functions")
            ],
            analysis=CyclomaticComplexityAnalysis.from_dict(data["analysis"]),
            rendered_text=rendered_text,
        )

    def render_text(self) -> str:
        if self.rendered_text is not None:
            return self.rendered_text
        lines = [
            "Cyclomatic complexity changes",
            f"Endpoints: {self.endpoints.base} -> {self.endpoints.target}",
            f"Introduced functions: {self.summary.introduced}",
            "Edited functions: "
            f"{self.summary.edited} ({self.summary.increased} increased, "
            f"{self.summary.decreased} decreased, {self.summary.unchanged} unchanged)",
        ]
        for function in self.functions:
            if function.change == "introduced":
                lines.append(
                    f"{function.after.fqn}: introduced with complexity "
                    f"{function.after.complexity}"
                )
            else:
                assert function.before is not None and function.delta is not None
                lines.append(
                    f"{function.after.fqn}: {function.before.complexity} -> "
                    f"{function.after.complexity} ({function.delta:+d})"
                )
        return "\n".join(lines)


@dataclass(frozen=True)
class BlastRadiusAnalysis:
    mode: Literal["file_imports"]
    graph_completion: FileGraphCompletionValue
    base_recovery: BlastRadiusBaseRecoveryValue
    reached_test_file_count: int
    paths_outside_file_graph: list[str]
    analyzer_changed_test_paths: list[str]
    unresolved_changed_paths: list[str]
    unavailable_removed_test_count: int
    incomplete_reasons: list[BlastRadiusIncompleteReasonValue]

    @classmethod
    def from_dict(cls, data: dict) -> BlastRadiusAnalysis:
        mode = _closed_value(data["mode"], ("file_imports",), "mode")
        graph_completion = _closed_value(
            data["graph_completion"], _FILE_GRAPH_COMPLETIONS, "graph_completion"
        )
        base_recovery = _closed_value(
            data["base_recovery"], _BLAST_RADIUS_BASE_RECOVERIES, "base_recovery"
        )
        reasons = [
            _closed_value(value, _BLAST_RADIUS_INCOMPLETE_REASONS, "incomplete_reasons")
            for value in _strict_string_list(data, "incomplete_reasons")
        ]
        return cls(
            mode=cast(Literal["file_imports"], mode),
            graph_completion=cast(FileGraphCompletionValue, graph_completion),
            base_recovery=cast(BlastRadiusBaseRecoveryValue, base_recovery),
            reached_test_file_count=_strict_nonnegative_int(
                data, "reached_test_file_count"
            ),
            paths_outside_file_graph=_strict_string_list(
                data, "paths_outside_file_graph"
            ),
            analyzer_changed_test_paths=_strict_string_list(
                data, "analyzer_changed_test_paths"
            ),
            unresolved_changed_paths=_strict_string_list(
                data, "unresolved_changed_paths"
            ),
            unavailable_removed_test_count=_strict_nonnegative_int(
                data, "unavailable_removed_test_count"
            ),
            incomplete_reasons=cast(list[BlastRadiusIncompleteReasonValue], reasons),
        )


@dataclass(frozen=True)
class BlastRadiusCallableSymbol:
    """One changed declaration and whether it sits in test context.

    ``in_test_context`` includes structurally attributed test regions and
    language-recognized test-tree paths. It does not claim that the declaration
    is an individually runnable test or that its file is a ``TestScope``.
    """

    fqn: str
    name: str
    kind: str
    signature: str
    path: str
    start_line: int
    end_line: int
    language: str
    in_test_context: bool | None

    @classmethod
    def from_dict(cls, data: dict) -> BlastRadiusCallableSymbol:
        return cls(
            fqn=data["fqn"],
            name=data["name"],
            kind=data["kind"],
            signature=data.get("signature", ""),
            path=data["path"],
            start_line=int(data["start_line"]),
            end_line=int(data["end_line"]),
            language=data["language"],
            in_test_context=_nullable_bool(data, "in_test_context"),
        )


@dataclass(frozen=True)
class ChangedCallable:
    before: BlastRadiusCallableSymbol | None
    after: BlastRadiusCallableSymbol | None
    changes: list[BlastRadiusCallableChangeValue]

    @classmethod
    def from_dict(cls, data: dict) -> ChangedCallable:
        changes = [
            _closed_value(value, _BLAST_RADIUS_CALLABLE_CHANGES, "changes")
            for value in _strict_string_list(data, "changes")
        ]
        return cls(
            before=(
                BlastRadiusCallableSymbol.from_dict(data["before"])
                if data.get("before") is not None
                else None
            ),
            after=(
                BlastRadiusCallableSymbol.from_dict(data["after"])
                if data.get("after") is not None
                else None
            ),
            changes=cast(list[BlastRadiusCallableChangeValue], changes),
        )


@dataclass(frozen=True)
class TestScope:
    path: str
    kind: BlastRadiusScopeKindValue
    reached_file_count: int
    covered_analyzable_file_count: int
    minimum_dependency_distance: int
    maximum_dependency_distance: int
    sample_reached_files: list[str]

    @classmethod
    def from_dict(cls, data: dict) -> TestScope:
        return cls(
            path=data["path"],
            kind=cast(
                BlastRadiusScopeKindValue,
                _closed_value(data["kind"], _BLAST_RADIUS_SCOPE_KINDS, "kind"),
            ),
            reached_file_count=_strict_nonnegative_int(data, "reached_file_count"),
            covered_analyzable_file_count=_strict_nonnegative_int(
                data, "covered_analyzable_file_count"
            ),
            minimum_dependency_distance=_strict_nonnegative_int(
                data, "minimum_dependency_distance"
            ),
            maximum_dependency_distance=_strict_nonnegative_int(
                data, "maximum_dependency_distance"
            ),
            sample_reached_files=_strict_string_list(data, "sample_reached_files"),
        )


@dataclass(frozen=True)
class BlastRadiusResult:
    """Structured file-dependency evidence for test files reached by the graph.

    This is not an individual method-call graph or runtime coverage report.
    """

    endpoints: DiffEndpoints
    analysis: BlastRadiusAnalysis
    changed_callables: list[ChangedCallable]
    test_scopes: list[TestScope]
    rendered_text: str | None = None

    @classmethod
    def from_dict(
        cls, data: dict, rendered_text: str | None = None
    ) -> BlastRadiusResult:
        return cls(
            endpoints=DiffEndpoints.from_dict(data["endpoints"]),
            analysis=BlastRadiusAnalysis.from_dict(data["analysis"]),
            changed_callables=[
                ChangedCallable.from_dict(item)
                for item in _strict_list(data, "changed_callables")
            ],
            test_scopes=[
                TestScope.from_dict(item) for item in _strict_list(data, "test_scopes")
            ],
            rendered_text=rendered_text,
        )

    def render_text(self) -> str:
        if self.rendered_text is not None:
            return self.rendered_text
        lines = [
            "Test blast radius (structured file-dependency evidence)",
            "This is not a method call graph or runtime coverage report.",
            f"Endpoints: {self.endpoints.base} -> {self.endpoints.target}",
            f"File-graph completion: {self.analysis.graph_completion}",
            "Test files reached through structured file dependencies: "
            f"{self.analysis.reached_test_file_count}",
        ]
        if self.analysis.paths_outside_file_graph:
            paths = ", ".join(self.analysis.paths_outside_file_graph)
            lines.append(f"Changed paths outside the file graph: {paths}")
            lines.append(
                "These paths may require build, data, or workflow validation "
                "that this graph cannot infer."
            )
        if self.analysis.analyzer_changed_test_paths:
            paths = ", ".join(self.analysis.analyzer_changed_test_paths)
            lines.append(
                "Changed target files structurally classified as tests: " + paths
            )
        if not self.test_scopes:
            lines.append(
                "No test files were reached through structured file dependencies."
            )
        lines.extend(f"- {scope.path} ({scope.kind})" for scope in self.test_scopes)
        return "\n".join(lines)


@dataclass(frozen=True)
class MissingTestsAnalysis:
    mode: MissingTestsModeValue
    file_graph_completion: FileGraphCompletionValue
    exact_usage_completion: FileGraphCompletionValue
    candidate_function_count: int
    reached_function_count: int
    missing_function_count: int
    indeterminate_function_count: int
    paths_outside_file_graph: list[str]
    unresolved_changed_paths: list[str]
    incomplete_reasons: list[MissingTestsIncompleteReasonValue]

    @classmethod
    def from_dict(cls, data: dict) -> MissingTestsAnalysis:
        mode = _closed_value(data["mode"], _MISSING_TESTS_MODES, "mode")
        file_graph_completion = _closed_value(
            data["file_graph_completion"],
            _FILE_GRAPH_COMPLETIONS,
            "file_graph_completion",
        )
        exact_usage_completion = _closed_value(
            data["exact_usage_completion"],
            _FILE_GRAPH_COMPLETIONS,
            "exact_usage_completion",
        )
        reasons = [
            _closed_value(
                value,
                _MISSING_TESTS_INCOMPLETE_REASONS,
                "incomplete_reasons",
            )
            for value in _strict_string_list(data, "incomplete_reasons")
        ]
        result = cls(
            mode=cast(MissingTestsModeValue, mode),
            file_graph_completion=cast(
                FileGraphCompletionValue, file_graph_completion
            ),
            exact_usage_completion=cast(
                FileGraphCompletionValue, exact_usage_completion
            ),
            candidate_function_count=_strict_nonnegative_int(
                data, "candidate_function_count"
            ),
            reached_function_count=_strict_nonnegative_int(
                data, "reached_function_count"
            ),
            missing_function_count=_strict_nonnegative_int(
                data, "missing_function_count"
            ),
            indeterminate_function_count=_strict_nonnegative_int(
                data, "indeterminate_function_count"
            ),
            paths_outside_file_graph=_strict_string_list(
                data, "paths_outside_file_graph"
            ),
            unresolved_changed_paths=_strict_string_list(
                data, "unresolved_changed_paths"
            ),
            incomplete_reasons=cast(
                list[MissingTestsIncompleteReasonValue], reasons
            ),
        )
        if result.candidate_function_count != (
            result.reached_function_count
            + result.missing_function_count
            + result.indeterminate_function_count
        ):
            raise ValueError(
                "candidate_function_count must equal reached + missing + indeterminate"
            )
        return result


@dataclass(frozen=True)
class MissingTestFunction:
    before: BlastRadiusCallableSymbol | None
    after: BlastRadiusCallableSymbol
    changes: list[BlastRadiusCallableChangeValue]
    incomplete_reasons: list[MissingTestsIncompleteReasonValue]

    @classmethod
    def from_dict(cls, data: dict) -> MissingTestFunction:
        changes = [
            _closed_value(value, _BLAST_RADIUS_CALLABLE_CHANGES, "changes")
            for value in _strict_string_list(data, "changes")
        ]
        if not any(
            change in ("edited", "introduced", "signature_changed")
            for change in changes
        ):
            raise ValueError("missing-test functions require an actionable change")
        reasons = [
            _closed_value(
                value,
                _MISSING_TESTS_INCOMPLETE_REASONS,
                "incomplete_reasons",
            )
            for value in _strict_string_list(
                {"incomplete_reasons": data.get("incomplete_reasons", [])},
                "incomplete_reasons",
            )
        ]
        return cls(
            before=(
                BlastRadiusCallableSymbol.from_dict(data["before"])
                if data.get("before") is not None
                else None
            ),
            after=BlastRadiusCallableSymbol.from_dict(data["after"]),
            changes=cast(list[BlastRadiusCallableChangeValue], changes),
            incomplete_reasons=cast(
                list[MissingTestsIncompleteReasonValue], reasons
            ),
        )


@dataclass(frozen=True)
class MissingTestsResult:
    """Changed functions without a complete static call path from tests."""

    endpoints: DiffEndpoints
    analysis: MissingTestsAnalysis
    missing_functions: list[MissingTestFunction]
    indeterminate_functions: list[MissingTestFunction]
    rendered_text: str | None = None

    @classmethod
    def from_dict(
        cls, data: dict, rendered_text: str | None = None
    ) -> MissingTestsResult:
        return cls(
            endpoints=DiffEndpoints.from_dict(data["endpoints"]),
            analysis=MissingTestsAnalysis.from_dict(data["analysis"]),
            missing_functions=[
                MissingTestFunction.from_dict(item)
                for item in _strict_list(data, "missing_functions")
            ],
            indeterminate_functions=[
                MissingTestFunction.from_dict(item)
                for item in _strict_list(data, "indeterminate_functions")
            ],
            rendered_text=rendered_text,
        )

    def render_text(self) -> str:
        if self.rendered_text is not None:
            return self.rendered_text
        if self.analysis.mode == "file_graph_narrowed_binding_reachability":
            heading = "Missing-test candidates (canonical binding reachability)"
            description = (
                "The file graph schedules the search; proven canonical binding edges "
                "determine reachability. This is not runtime coverage."
            )
        else:
            heading = "Missing-test candidates (bounded structured usage evidence)"
            description = (
                "The file graph narrows the search; exact static usage paths determine "
                "reachability. This is not runtime coverage."
            )
        lines = [
            heading,
            description,
            f"Endpoints: {self.endpoints.base} -> {self.endpoints.target}",
            "Candidates: "
            f"{self.analysis.candidate_function_count} "
            f"({self.analysis.reached_function_count} reached, "
            f"{self.analysis.missing_function_count} missing, "
            f"{self.analysis.indeterminate_function_count} indeterminate)",
        ]
        lines.extend(
            f"- {function.after.fqn} ({function.after.path})"
            for function in self.missing_functions
        )
        lines.extend(
            f"- {function.after.fqn} (indeterminate: "
            f"{', '.join(function.incomplete_reasons)})"
            for function in self.indeterminate_functions
        )
        return "\n".join(lines)


@dataclass(frozen=True)
class FileChange:
    """One file's entry in a diff.

    ``status`` is one of ``added``, ``deleted``, ``modified``, ``renamed``,
    ``copied``, ``typechange``, ``conflicted`` or ``unknown``. ``insertions``
    and ``deletions`` follow ``git diff --numstat``; binary content has no line
    hunks, so ``is_binary`` is True and both counts are 0.
    """

    old_path: str | None
    path: str | None
    status: str
    insertions: int
    deletions: int
    is_binary: bool
    is_test: bool
    is_parseable: bool

    @classmethod
    def from_dict(cls, data: dict) -> FileChange:
        return cls(
            old_path=data.get("old_path"),
            path=data.get("path"),
            status=data["status"],
            insertions=int(data["insertions"]),
            deletions=int(data["deletions"]),
            is_binary=bool(data["is_binary"]),
            is_test=bool(data["is_test"]),
            is_parseable=bool(data["is_parseable"]),
        )


@dataclass(frozen=True)
class CommitSymbol:
    fqn: str
    name: str
    kind: str
    signature: str
    path: str
    start_line: int
    end_line: int
    language: str
    is_test: bool | None

    @classmethod
    def from_dict(cls, data: dict) -> CommitSymbol:
        return cls(
            fqn=data["fqn"],
            name=data["name"],
            kind=data["kind"],
            signature=data.get("signature", ""),
            path=data["path"],
            start_line=int(data["start_line"]),
            end_line=int(data["end_line"]),
            language=data["language"],
            is_test=_nullable_bool(data, "is_test"),
        )


def _commit_symbol_pair_fields(data: dict[str, Any]) -> dict[str, CommitSymbol]:
    return {
        "before": CommitSymbol.from_dict(data["before"]),
        "after": CommitSymbol.from_dict(data["after"]),
    }


def _callee_change_fields(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "to_fqn": data["to"],
        "language": data["language"],
        "weight": _call_edge_weight(data),
        "sites": [
            UsageGraphCallSite.from_dict(item) for item in data.get("sites", [])
        ],
    }


@dataclass(frozen=True)
class CalleeChange:
    """One outgoing call edge a patch symbol gained or lost.

    This is :class:`CallEdgeChange` without ``from_fqn`` and ``change``: the
    caller is the record holding the list, and the direction is which of the
    record's lists it lands in.
    """

    to_fqn: str
    language: str
    weight: int
    sites: list[UsageGraphCallSite]

    @classmethod
    def from_dict(cls, data: dict) -> CalleeChange:
        return cls(**_callee_change_fields(data))


def _callee_change_list_fields(data: dict[str, Any]) -> dict[str, list[CalleeChange]]:
    return {
        "added_calls": [
            CalleeChange.from_dict(item) for item in data.get("added_calls", [])
        ],
        "removed_calls": [
            CalleeChange.from_dict(item) for item in data.get("removed_calls", [])
        ],
    }


@dataclass(frozen=True)
class EditedSymbolPair:
    """A symbol present at both endpoints that some hunk touched.

    The two line lists say how: an empty ``touched_old_lines`` means the hunk
    only inserted, an empty ``touched_new_lines`` means it only deleted, and
    both non-empty means it replaced. At least one is always non-empty.
    """

    before: CommitSymbol
    after: CommitSymbol
    touched_old_lines: list[int]
    touched_new_lines: list[int]
    added_calls: list[CalleeChange]
    removed_calls: list[CalleeChange]

    @classmethod
    def from_dict(cls, data: dict) -> EditedSymbolPair:
        return cls(
            **_commit_symbol_pair_fields(data),
            touched_old_lines=[int(item) for item in data.get("touched_old_lines", [])],
            touched_new_lines=[int(item) for item in data.get("touched_new_lines", [])],
            **_callee_change_list_fields(data),
        )


@dataclass(frozen=True)
class IntroducedSymbol:
    """A symbol the postimage has and the preimage does not."""

    after: CommitSymbol
    touched_new_lines: list[int]
    calls: list[CalleeChange]
    """Everything the new symbol calls; a symbol the preimage lacks can only add edges."""

    @classmethod
    def from_dict(cls, data: dict) -> IntroducedSymbol:
        return cls(
            after=CommitSymbol.from_dict(data["after"]),
            touched_new_lines=[int(item) for item in data.get("touched_new_lines", [])],
            calls=[CalleeChange.from_dict(item) for item in data.get("calls", [])],
        )


@dataclass(frozen=True)
class DeletedSymbol:
    """A symbol the preimage has and the postimage does not."""

    before: CommitSymbol
    touched_old_lines: list[int]
    called: list[CalleeChange]
    """Everything the symbol used to call; the mirror of :attr:`IntroducedSymbol.calls`."""

    @classmethod
    def from_dict(cls, data: dict) -> DeletedSymbol:
        return cls(
            before=CommitSymbol.from_dict(data["before"]),
            touched_old_lines=[int(item) for item in data.get("touched_old_lines", [])],
            called=[CalleeChange.from_dict(item) for item in data.get("called", [])],
        )


@dataclass(frozen=True)
class MovedSymbol:
    """A symbol both endpoints hold at a different location, or under a
    different fully-qualified name because its file moved.

    A pure move reports both call lists empty: the preimage graph is compared
    under the postimage names, so relocating a symbol is not a call-edge change.
    """

    before: CommitSymbol
    after: CommitSymbol
    added_calls: list[CalleeChange]
    removed_calls: list[CalleeChange]

    @classmethod
    def from_dict(cls, data: dict) -> MovedSymbol:
        return cls(
            **_commit_symbol_pair_fields(data),
            **_callee_change_list_fields(data),
        )


@dataclass(frozen=True)
class SignatureChange:
    before: CommitSymbol
    after: CommitSymbol

    @classmethod
    def from_dict(cls, data: dict) -> SignatureChange:
        return cls(
            **_commit_symbol_pair_fields(data),
        )


@dataclass(frozen=True)
class PatchSymbols:
    """Symbol-level effects, partitioned by which endpoints hold the symbol.

    A symbol appears in at most one of ``edited``, ``introduced`` and
    ``deleted``. ``moved`` and ``signature_changes`` describe matched symbols
    independently of whether a hunk touched them.
    """

    edited: list[EditedSymbolPair]
    introduced: list[IntroducedSymbol]
    deleted: list[DeletedSymbol]
    moved: list[MovedSymbol]
    signature_changes: list[SignatureChange]

    @classmethod
    def from_dict(cls, data: dict) -> PatchSymbols:
        return cls(
            edited=[EditedSymbolPair.from_dict(item) for item in data.get("edited", [])],
            introduced=[IntroducedSymbol.from_dict(item) for item in data.get("introduced", [])],
            deleted=[DeletedSymbol.from_dict(item) for item in data.get("deleted", [])],
            moved=[MovedSymbol.from_dict(item) for item in data.get("moved", [])],
            signature_changes=[
                SignatureChange.from_dict(item) for item in data.get("signature_changes", [])
            ],
        )


@dataclass(frozen=True)
class ImportChange:
    path: str
    added: list[str]
    removed: list[str]

    @classmethod
    def from_dict(cls, data: dict) -> ImportChange:
        return cls(
            path=data["path"],
            added=list(data.get("added", [])),
            removed=list(data.get("removed", [])),
        )


@dataclass(frozen=True)
class CallEdgeChange:
    """A call edge the patch added or removed whose caller is no patch symbol."""

    change: str
    from_fqn: str
    to_fqn: str
    language: str
    weight: int
    sites: list[UsageGraphCallSite]

    @classmethod
    def from_dict(cls, data: dict) -> CallEdgeChange:
        return cls(
            change=data["change"],
            from_fqn=data["from"],
            **_callee_change_fields(data),
        )


@dataclass(frozen=True)
class LargeCallsiteSymbol:
    fqn: str
    language: str
    total_callsites: int
    limit: int

    @classmethod
    def from_dict(cls, data: dict) -> LargeCallsiteSymbol:
        return cls(
            fqn=data["fqn"],
            language=data["language"],
            **_callsite_limit_fields(data),
        )


@dataclass(frozen=True)
class CallAnalysisIncompleteReason:
    code: str
    message: str

    @classmethod
    def from_dict(cls, data: dict) -> CallAnalysisIncompleteReason:
        code = data["code"]
        message = data["message"]
        if type(code) is not str or type(message) is not str:
            raise TypeError("call-analysis incomplete reasons require string code and message")
        return cls(code=code, message=message)


@dataclass(frozen=True)
class CallAnalysisEndpoint:
    complete: bool
    incomplete_reasons: list[CallAnalysisIncompleteReason]

    @classmethod
    def from_dict(cls, data: dict) -> CallAnalysisEndpoint:
        reasons = _strict_list(data, "incomplete_reasons")
        if any(not isinstance(item, dict) for item in reasons):
            raise TypeError("incomplete_reasons must contain objects")
        return cls(
            complete=_strict_bool(data, "complete"),
            incomplete_reasons=[
                CallAnalysisIncompleteReason.from_dict(item) for item in reasons
            ],
        )


@dataclass(frozen=True)
class CallAnalysis:
    scope: DiffCallEdgeScopeValue
    status: CallAnalysisStatusValue
    base: CallAnalysisEndpoint | None
    target: CallAnalysisEndpoint | None

    @classmethod
    def from_dict(cls, data: dict) -> CallAnalysis:
        scope = _closed_value(data["scope"], _DIFF_CALL_EDGE_SCOPES, "scope")
        status = _closed_value(
            data["status"], _CALL_ANALYSIS_STATUSES, "status"
        )
        base_data = data.get("base")
        target_data = data.get("target")
        for name, value in (("base", base_data), ("target", target_data)):
            if value is not None and not isinstance(value, dict):
                raise TypeError(f"call_analysis.{name} must be an object or null")
        base = CallAnalysisEndpoint.from_dict(base_data) if base_data is not None else None
        target = (
            CallAnalysisEndpoint.from_dict(target_data)
            if target_data is not None
            else None
        )
        if scope == "omit" or status == "omitted":
            if scope != "omit" or status != "omitted":
                raise ValueError("omitted call analysis must use scope 'omit'")
            if base is not None or target is not None:
                raise ValueError("omitted call analysis must omit endpoint records")
            return cls(
                scope=cast(DiffCallEdgeScopeValue, scope),
                status=cast(CallAnalysisStatusValue, status),
                base=None,
                target=None,
            )
        if base is None or target is None:
            raise ValueError("non-omitted call analysis requires base and target records")
        endpoints = (("base", base), ("target", target))
        for name, endpoint in endpoints:
            if endpoint.complete and endpoint.incomplete_reasons:
                raise ValueError(
                    f"complete call-analysis {name} endpoint cannot have incomplete reasons"
                )
            if not endpoint.complete and not endpoint.incomplete_reasons:
                raise ValueError(
                    f"incomplete call-analysis {name} endpoint requires incomplete reasons"
                )
        if status == "complete" and (
            not base.complete or not target.complete
        ):
            raise ValueError("complete call analysis requires complete base and target endpoints")
        if status == "incomplete" and base.complete and target.complete:
            raise ValueError(
                "incomplete call analysis requires an incomplete base or target endpoint"
            )
        return cls(
            scope=cast(DiffCallEdgeScopeValue, scope),
            status=cast(CallAnalysisStatusValue, status),
            base=base,
            target=target,
        )


@dataclass(frozen=True)
class DiffAnalysisResult:
    endpoints: DiffEndpoints
    file_changes: list[FileChange]
    patch_symbols: PatchSymbols
    dependency_symbols: list[CommitSymbol]
    import_changes: list[ImportChange]
    unattributed_call_edge_changes: list[CallEdgeChange]
    """Call-edge changes left over after every patch symbol took the edges it calls."""

    large_callsite_symbols: list[LargeCallsiteSymbol]
    call_analysis: CallAnalysis

    @classmethod
    def from_dict(cls, data: dict) -> DiffAnalysisResult:
        return cls(
            endpoints=DiffEndpoints.from_dict(data["endpoints"]),
            file_changes=[FileChange.from_dict(item) for item in data.get("file_changes", [])],
            patch_symbols=PatchSymbols.from_dict(data["patch_symbols"]),
            dependency_symbols=[
                CommitSymbol.from_dict(item) for item in data.get("dependency_symbols", [])
            ],
            import_changes=[ImportChange.from_dict(item) for item in data.get("import_changes", [])],
            unattributed_call_edge_changes=[
                CallEdgeChange.from_dict(item)
                for item in data.get("unattributed_call_edge_changes", [])
            ],
            large_callsite_symbols=[
                LargeCallsiteSymbol.from_dict(item)
                for item in data.get("large_callsite_symbols", [])
            ],
            call_analysis=CallAnalysis.from_dict(data["call_analysis"]),
        )


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AmbiguousPath:
    """A path input that resolved to more than one workspace file.

    The file, structured-data, and code-quality tools report these instead of
    guessing which file a non-unique path meant.
    """

    input: str
    matches: list[str]

    @classmethod
    def from_dict(cls, data: dict) -> AmbiguousPath:
        return cls(input=data["input"], matches=list(data["matches"]))

    def render_text(self) -> str:
        return _render_ambiguity(self.input, self.matches)


def _ambiguous_paths(data: dict) -> list[AmbiguousPath]:
    # Rust omits ambiguous_paths entirely when empty (skip_serializing_if).
    return [AmbiguousPath.from_dict(item) for item in data.get("ambiguous_paths", [])]


@dataclass(frozen=True)
class AnalyzerOwnedPath:
    """A path input in the analyzer-owned namespace.

    The analyzer reserves git metadata, generated state (caches, pack
    catalogs) and store files, so these paths are never read as workspace
    source, whether or not they exist. ``class_name`` is the wire ``class``
    value: ``git_metadata``, ``generated_state`` or ``store_file``.
    """

    input: str
    class_name: str

    @classmethod
    def from_dict(cls, data: dict) -> AnalyzerOwnedPath:
        return cls(input=data["input"], class_name=data["class"])

    def render_text(self) -> str:
        return f"{self.input}: analyzer-owned ({self.class_name})"


def _analyzer_owned_paths(data: dict) -> list[AnalyzerOwnedPath]:
    # Rust omits analyzer_owned_paths entirely when empty (skip_serializing_if).
    return [
        AnalyzerOwnedPath.from_dict(item) for item in data.get("analyzer_owned_paths", [])
    ]


# ---------------------------------------------------------------------------
# Workspace lifecycle
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RefreshResult:
    """Index metrics returned by ``refresh``."""

    languages: list[str]
    analyzed_files: int
    declarations: int

    @classmethod
    def from_dict(cls, data: dict) -> RefreshResult:
        return cls(
            languages=list(data.get("languages", [])),
            analyzed_files=int(data["analyzed_files"]),
            declarations=int(data["declarations"]),
        )

    def render_text(self) -> str:
        languages = ", ".join(self.languages) if self.languages else "none"
        return (
            f"{self.analyzed_files} files, {self.declarations} declarations "
            f"({languages})"
        )


@dataclass(frozen=True)
class UpdatePathsResult:
    """Scopes applied by ``update_paths``: an at-least list, not parsed coverage."""

    applied_paths: list[str]

    @classmethod
    def from_dict(cls, data: dict) -> UpdatePathsResult:
        return cls(applied_paths=list(data["applied_paths"]))

    def render_text(self) -> str:
        return "\n".join(self.applied_paths)


@dataclass(frozen=True)
class WorkspaceResult:
    """The active workspace root (``activate_workspace`` / ``get_active_workspace``)."""

    workspace_path: str
    session_subset: SessionSubset | None = None

    @classmethod
    def from_dict(cls, data: dict) -> WorkspaceResult:
        return cls(
            workspace_path=data["workspace_path"],
            session_subset=_session_subset(data),
        )

    def render_text(self) -> str:
        if self.session_subset is None:
            return self.workspace_path
        return f"{self.workspace_path} ({self.session_subset.render_text()})"


# ---------------------------------------------------------------------------
# File tools
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FileContent:
    path: str
    content: str
    truncated: bool
    total_lines: int | None = None
    head_lines: int | None = None
    tail_lines: int | None = None

    @classmethod
    def from_dict(cls, data: dict) -> FileContent:
        return cls(
            path=data["path"],
            content=data["content"],
            truncated=bool(data.get("truncated", False)),
            total_lines=data.get("total_lines"),
            head_lines=data.get("head_lines"),
            tail_lines=data.get("tail_lines"),
        )


@dataclass(frozen=True)
class GetFileContentsResult:
    files: list[FileContent]
    not_found: list[str]
    complete: bool
    incomplete_reasons: list[str] = field(default_factory=list)
    ambiguous_paths: list[AmbiguousPath] = field(default_factory=list)
    analyzer_owned_paths: list[AnalyzerOwnedPath] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict) -> GetFileContentsResult:
        return cls(
            files=[FileContent.from_dict(item) for item in data.get("files", [])],
            not_found=list(data.get("not_found", [])),
            # Older servers omit completion; fail closed.
            complete=bool(data.get("complete", False)),
            incomplete_reasons=list(data.get("incomplete_reasons", [])),
            ambiguous_paths=_ambiguous_paths(data),
            analyzer_owned_paths=_analyzer_owned_paths(data),
        )

    @property
    def count(self) -> int:
        return len(self.files)


@dataclass(frozen=True)
class LineMatch:
    line: int
    text: str
    before: list[str]
    after: list[str]

    @classmethod
    def from_dict(cls, data: dict) -> LineMatch:
        return cls(
            line=int(data["line"]),
            text=data["text"],
            before=list(data.get("before", [])),
            after=list(data.get("after", [])),
        )


@dataclass(frozen=True)
class FileMatchGroup:
    path: str
    matches: list[LineMatch]
    truncated: bool

    @classmethod
    def from_dict(cls, data: dict) -> FileMatchGroup:
        return cls(
            path=data["path"],
            matches=[LineMatch.from_dict(item) for item in data.get("matches", [])],
            truncated=bool(data.get("truncated", False)),
        )


@dataclass(frozen=True)
class SearchFileContentsResult:
    matches: list[FileMatchGroup]
    truncated: bool
    invalid_patterns: list[str]
    ambiguous_paths: list[AmbiguousPath] = field(default_factory=list)
    unmatched_paths: list[str] = field(default_factory=list)
    analyzer_owned_paths: list[AnalyzerOwnedPath] = field(default_factory=list)
    incomplete_reasons: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict) -> SearchFileContentsResult:
        return cls(
            matches=[
                FileMatchGroup.from_dict(item) for item in data.get("matches", [])
            ],
            truncated=bool(data.get("truncated", False)),
            invalid_patterns=list(data.get("invalid_patterns", [])),
            ambiguous_paths=_ambiguous_paths(data),
            unmatched_paths=list(data.get("unmatched_paths", [])),
            analyzer_owned_paths=_analyzer_owned_paths(data),
            incomplete_reasons=list(data.get("incomplete_reasons", [])),
        )

    @property
    def count(self) -> int:
        return len(self.matches)


@dataclass(frozen=True)
class FindFilesContainingResult:
    files: list[str]
    truncated: bool
    invalid_patterns: list[str]
    incomplete_reasons: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict) -> FindFilesContainingResult:
        return cls(
            files=list(data.get("files", [])),
            truncated=bool(data.get("truncated", False)),
            invalid_patterns=list(data.get("invalid_patterns", [])),
            incomplete_reasons=list(data.get("incomplete_reasons", [])),
        )

    @property
    def count(self) -> int:
        return len(self.files)


@dataclass(frozen=True)
class JqFileResult:
    path: str
    matches: list[str]
    truncated: bool
    error: str | None = None

    @classmethod
    def from_dict(cls, data: dict) -> JqFileResult:
        return cls(
            path=data["path"],
            matches=list(data.get("matches", [])),
            truncated=bool(data.get("truncated", False)),
            error=data.get("error"),
        )


@dataclass(frozen=True)
class XmlSkimElement:
    tag: str
    depth: int
    attribute_count: int

    @classmethod
    def from_dict(cls, data: dict) -> XmlSkimElement:
        return cls(
            tag=data["tag"],
            depth=int(data["depth"]),
            attribute_count=int(data["attribute_count"]),
        )


@dataclass(frozen=True)
class XmlSkimFile:
    path: str
    elements: list[XmlSkimElement]
    error: str | None = None

    @classmethod
    def from_dict(cls, data: dict) -> XmlSkimFile:
        return cls(
            path=data["path"],
            elements=[
                XmlSkimElement.from_dict(item) for item in data.get("elements", [])
            ],
            error=data.get("error"),
        )


@dataclass(frozen=True)
class XmlSelectFile:
    path: str
    matches: list[str]
    error: str | None = None

    @classmethod
    def from_dict(cls, data: dict) -> XmlSelectFile:
        return cls(
            path=data["path"],
            matches=list(data.get("matches", [])),
            error=data.get("error"),
        )


@dataclass(frozen=True)
class CodeQualityReport:
    """Result of a code-quality (slopcop) tool.

    The Rust analyzers render their own report text, surfaced verbatim as
    ``report``. ``truncated`` is omitted by the git-backed tools and defaults to
    ``False``; ``ambiguous_paths`` is present only for the file-based tools.
    """

    report: str
    truncated: bool = False
    ambiguous_paths: list[AmbiguousPath] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict) -> CodeQualityReport:
        return cls(
            report=data["report"],
            truncated=bool(data.get("truncated", False)),
            ambiguous_paths=_ambiguous_paths(data),
        )

    def render_text(self) -> str:
        return self.report

    def __str__(self) -> str:
        return self.render_text()


# Query-result wire models are generated from the Rust serialization schema.
# Keep presentation methods handwritten by attaching the existing renderers to
# the generated data classes; fields, enums, defaults, and decoding all come
# from the producer contract.
from . import _generated_query_models as _generated_query_models  # noqa: E402
from ._generated_query_models import OmissionCount, OmissionExactness  # noqa: E402

_legacy_query_models = dict(globals())
for _generated_name in dir(_generated_query_models):
    if not _generated_name.startswith("CodeQuery"):
        continue
    _generated_type = getattr(_generated_query_models, _generated_name)
    _legacy_type = _legacy_query_models.get(_generated_name)
    if isinstance(_generated_type, type) and isinstance(_legacy_type, type):
        if hasattr(_legacy_type, "render_text"):
            setattr(_generated_type, "render_text", _legacy_type.render_text)
    globals()[_generated_name] = _generated_type

_query_result_compatibility_names = {
    "CodeQueryMatch": "CodeQueryStructuralMatch",
    "CodeQueryRuntimeKeyedReadValue": "CodeQueryKeyedReadValue",
    "CodeQueryCallShapeArgument": "CodeQueryCallArgument2",
}
for _public_name, _generated_name in _query_result_compatibility_names.items():
    _generated_type = getattr(_generated_query_models, _generated_name)
    _legacy_type = _legacy_query_models[_public_name]
    if hasattr(_legacy_type, "render_text"):
        setattr(_generated_type, "render_text", _legacy_type.render_text)
    globals()[_public_name] = _generated_type


def _constant_property(value):
    return property(lambda _self, _value=value: _value)


for _union_name, (_tag_name, _tagged_variants) in (
    _generated_query_models.TAGGED_UNION_VARIANTS.items()
):
    _legacy_union_type = _legacy_query_models.get(_union_name)
    for _tag_value, _variant_type in _tagged_variants.items():
        setattr(_variant_type, _tag_name, _constant_property(_tag_value))
        if isinstance(_legacy_union_type, type):
            for _field_name, _legacy_field in getattr(
                _legacy_union_type, "__dataclass_fields__", {}
            ).items():
                if _field_name in getattr(_variant_type, "__dataclass_fields__", {}):
                    continue
                if _legacy_field.default is not MISSING:
                    setattr(
                        _variant_type,
                        _field_name,
                        _constant_property(_legacy_field.default),
                    )
                elif _legacy_field.default_factory is not MISSING:
                    setattr(
                        _variant_type,
                        _field_name,
                        property(
                            lambda _self, _factory=_legacy_field.default_factory: _factory()
                        ),
                    )
        if isinstance(_legacy_union_type, type) and hasattr(
            _legacy_union_type, "render_text"
        ):
            setattr(_variant_type, "render_text", _legacy_union_type.render_text)


for _union_name in (
    "CodeQueryFlowWitnessStepKind",
    "CodeQueryTypestateWitnessStepKind",
):
    _tag_name, _tagged_variants = _generated_query_models.TAGGED_UNION_VARIANTS[
        _union_name
    ]
    for _tag_value, _variant_type in _tagged_variants.items():
        setattr(
            _variant_type,
            _tag_name,
            _constant_property(CodeQueryTypestateWitnessStepKindType(_tag_value)),
        )

_tag_name, _tagged_variants = _generated_query_models.TAGGED_UNION_VARIANTS[
    "CodeQueryTypestateFindingKind"
]
for _tag_value, _variant_type in _tagged_variants.items():
    setattr(
        _variant_type,
        _tag_name,
        _constant_property(CodeQueryTypestateFindingKindType(_tag_value)),
    )

setattr(
    _tagged_variants["error_transition"],
    "render_text",
    lambda self: f"{self.event}: {self.from_state} -> {self.to_state}",
)
setattr(
    _tagged_variants["terminal_expectation"],
    "render_text",
    lambda self: f"{self.expectation}: actual {', '.join(self.actual_states)}",
)
setattr(
    _generated_query_models.CodeQueryClassSetRow,
    "class_name",
    property(lambda self: self.class_),
)
setattr(
    _generated_query_models.CodeQueryAbsentMemberFinding,
    "class_name",
    property(lambda self: self.class_),
)
setattr(
    _generated_query_models.CodeQueryOccurrence,
    "occurrence_class",
    property(lambda self: self.class_),
)
setattr(
    _generated_query_models.CodeQueryOccurrence,
    "effective_spelling",
    property(lambda self: self.decoded_spelling or self.raw_spelling),
)
setattr(
    _generated_query_models.CodeQueryBinding,
    "import_binder",
    property(lambda self: self.import_),
)
setattr(
    _generated_query_models.CodeQueryReferenceEdge,
    "provenance_direction",
    property(lambda self: self.edge_provenance),
)
# The generated variant numbers are positional, so adding a candidate kind
# renumbers them; an earlier kind's ordinal then names a shape that carries no
# workspace declaration. Resolve the declaration-bearing shape from the
# generator's published tag map instead of a fixed ordinal.
_code_query_candidate_ref_variants = _generated_query_models.TAGGED_UNION_VARIANTS[
    "CodeQueryCandidateRef"
][1]
setattr(
    _code_query_candidate_ref_variants["unit"],
    "name",
    property(lambda self: self.unit.fq_name),
)
setattr(
    _generated_query_models.CodeQueryTypestateSubject,
    "class_name",
    property(lambda self: self.class_),
)

_generated_subset = _generated_query_models.SubsetCoverage
setattr(_generated_subset, "render_text", _legacy_query_models["SessionSubset"].render_text)
SessionSubset = _generated_subset  # noqa: F811

def _render_lock_held(row: CodeQueryLockHeld) -> str:
    identity = row.lock.identity
    root = identity.root
    name = ".".join([root.name, *identity.path]) if root else "unknown identity"
    rendered = (
        f"{row.path}:{row.range.start_line}:{row.range.start_column} "
        f"[lock held; {row.hold}; {row.mode}; {row.completeness}] {name}"
    )
    if identity.unknown_cause is not None:
        rendered += f"; identity: {identity.unknown_cause}"
    if row.cause is not None:
        rendered += f"; cause: {row.cause.kind}"
        if row.cause.detail is not None:
            rendered += f" ({row.cause.detail})"
    return rendered


def _render_directive(row) -> str:
    return (
        f"{row.path}:{row.range.start_line}:{row.range.start_column} "
        f"[directive; {row.scope}; {row.directive}]"
    )


setattr(_generated_query_models.CodeQueryDirective, "render_text", _render_directive)


def _render_file_target_ownership(row) -> str:
    return f"{row.path} [file_target_ownership] target {row.target_id} project {row.build_project_id} build {row.build_file}"


setattr(_generated_query_models.CodeQueryFileTargetOwnership, "render_text", _render_file_target_ownership)

setattr(_generated_query_models.CodeQueryLockHeld, "render_text", _render_lock_held)

_CODE_QUERY_RESULT_ITEM_TYPES = (
    _generated_query_models.CODE_QUERY_RESULT_ITEM_TYPES
)


def _render_pair(self) -> str:
    return f"[pair] left=({self.left.render_text()}) right=({self.right.render_text()})"


setattr(_generated_query_models.CodeQueryPair, "render_text", _render_pair)
_result_item_type_iterator = iter(_CODE_QUERY_RESULT_ITEM_TYPES.values())
CodeQueryResultItem = next(_result_item_type_iterator)
for _result_item_type in _result_item_type_iterator:
    CodeQueryResultItem |= _result_item_type

_GeneratedCodeQueryResult = _generated_query_models.CodeQueryResult
_LegacyCodeQueryResult = _legacy_query_models["CodeQueryResult"]


@dataclass(frozen=True)
class CodeQueryResult(_GeneratedCodeQueryResult):
    rendered_text: str | None = None

    @classmethod
    def from_dict(
        cls, data: dict, rendered_text: str | None = None
    ) -> CodeQueryResult:
        decoded = _GeneratedCodeQueryResult.from_dict(data)
        return cls(
            diagnostics=decoded.diagnostics,
            results=decoded.results,
            session_subset=decoded.session_subset,
            truncated=decoded.truncated,
            depth_bound_status=decoded.depth_bound_status,
            rendered_text=rendered_text,
        )

    count = _LegacyCodeQueryResult.count
    completion = _LegacyCodeQueryResult.completion
    _codes_with_impact = _LegacyCodeQueryResult._codes_with_impact
    render_text = _LegacyCodeQueryResult.render_text
