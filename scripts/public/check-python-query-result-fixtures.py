#!/usr/bin/env python3

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPOSITORY_ROOT))

import bifrost_searchtools.models as models


def _decode_result_item(row: dict) -> object:
    return models._generated_query_models.CodeQueryResultItem.from_dict(row)


def _assert_result_item_rejected(row: dict, description: str) -> None:
    try:
        _decode_result_item(row)
    except models._generated_query_models.DecoderError:
        return
    raise AssertionError(f"Python accepted invalid query-result {description}")


def _check_decorated_parameter_contract(decorated_raw: dict, decorated: object) -> None:
    # These checks cover the public wire decoder, not analyzer resolution proof.
    if decorated.annotation_status is None or decorated.annotation_status.value != "resolved":
        raise AssertionError("the Java annotation status did not survive Python decoding")
    if decorated.annotation_type is None:
        raise AssertionError("the Java annotation declaration did not survive Python decoding")
    if (
        decorated.annotation_type.id != "fixture-annotation-trace-marker"
        or decorated.annotation_type.fq_name != "fixture.annotations.TraceMarker"
        or decorated.annotation_type.kind != "annotation_type_declaration"
    ):
        raise AssertionError("the Java annotation declaration identity changed during decoding")
    if (
        decorated.annotation_fq_name != "fixture.annotations.TraceMarker"
        or decorated.annotation_route != "source_declaration"
    ):
        raise AssertionError("the Java annotation route did not survive Python decoding")

    invalid_route = dict(decorated_raw)
    invalid_route["annotation_route"] = "guessed"
    _assert_result_item_rejected(invalid_route, "route enum value")

    without_annotation_fields = dict(decorated_raw)
    without_annotation_fields.pop("annotation_type")
    without_annotation_fields.pop("annotation_status")
    decoded_without_fields = _decode_result_item(without_annotation_fields)
    if (
        decoded_without_fields.annotation_type is not None
        or decoded_without_fields.annotation_status is not None
    ):
        raise AssertionError("missing optional annotation fields did not decode as absent")

    with_null_annotation_fields = dict(decorated_raw)
    with_null_annotation_fields["annotation_type"] = None
    with_null_annotation_fields["annotation_status"] = None
    decoded_null_fields = _decode_result_item(with_null_annotation_fields)
    if (
        decoded_null_fields.annotation_type is not None
        or decoded_null_fields.annotation_status is not None
    ):
        raise AssertionError("null optional annotation fields did not decode as absent")

    invalid_enum = dict(decorated_raw)
    invalid_enum["annotation_status"] = "resolved_like"
    _assert_result_item_rejected(invalid_enum, "enum value")

    wrong_declaration_identity_type = dict(decorated_raw)
    wrong_declaration_identity_type["annotation_type"] = dict(
        decorated_raw["annotation_type"], fq_name=17
    )
    _assert_result_item_rejected(wrong_declaration_identity_type, "declaration identity type")

    wrong_declaration_shape = dict(decorated_raw)
    wrong_declaration_shape["annotation_type"] = "fixture.annotations.TraceMarker"
    _assert_result_item_rejected(wrong_declaration_shape, "declaration object type")


def _check_python_hierarchy_contract(hierarchy: object) -> None:
    # These are wire premises, not a catalog activation or member-absence proof.
    if (
        hierarchy.fact_kind != "mro"
        or hierarchy.outcome != "complete"
        or hierarchy.coverage != "complete"
        or hierarchy.mro_rank != 1
        or hierarchy.member_name is not None
    ):
        raise AssertionError("the modeled hierarchy topology/coverage changed during decoding")
    if (
        hierarchy.root is None
        or hierarchy.root.id != hierarchy.root_id
        or hierarchy.root.fq_name != "fixture.FixtureDict"
        or hierarchy.root.path != "fixture.py"
        or hierarchy.root.semantic_model is not None
    ):
        raise AssertionError("the hierarchy source root did not survive decoding")
    endpoint = hierarchy.declaration
    if (
        endpoint is None
        or endpoint.kind != "external_class"
        or endpoint.canonical_symbol_id != "fixture-builtins-dict"
        or endpoint.qualified_name != "builtins.dict"
        or hierarchy.declaration_id != endpoint.canonical_symbol_id
        or hasattr(endpoint, "declaration")
    ):
        raise AssertionError("the external hierarchy endpoint acquired a source declaration")
    claims = hierarchy.ancestry_basis.claims
    expected = [
        ("builtins.dict", "fixture-builtins-dict", ["builtins.object"]),
        ("builtins.object", "fixture-builtins-object", []),
    ]
    if len(claims) != len(expected):
        raise AssertionError("the nonempty ancestry basis or explicit empty root was lost")
    for claim, (name, symbol_id, base_names) in zip(claims, expected):
        if (
            claim.class_ is None
            or claim.class_.qualified_name != name
            or claim.class_.symbol_id != symbol_id
            or claim.declared_class != claim.class_
            or [base.qualified_name if base else None for base in claim.bases] != base_names
            or [base.name for base in claim.declared_bases] != base_names
            or any(
                base.kind != "named" or base.arguments or base.nullable
                for base in claim.declared_bases
            )
            or any(base.symbol_id != "fixture-builtins-object" for base in claim.bases)
        ):
            raise AssertionError("the ordered canonical/declared runtime ancestry changed")
        provenance = claim.provenance
        activation = provenance.activation
        evidence = activation.matched_evidence
        if (
            provenance.record_id != symbol_id
            or provenance.pack_id != "test-only-python-runtime-bases"
            or provenance.pack_version != "0.0.0"
            or provenance.producer != "query-result-fixtures"
            or provenance.producer_version != "1"
            or provenance.rule_id is not None
            or provenance.active_model_set_hash != "1" * 64
            or provenance.pack_digest != "2" * 64
            or provenance.origin.value != "declarative_model"
            or provenance.proof.value != "pack_fact"
            or provenance.completeness.value != "partial"
            or provenance.ambiguous
            or activation.status != "active"
            or activation.reason != "explicit test-only wire fixture"
            or activation.source_kind != "ephemeral_workspace"
            or activation.source_id != "fixture-python-runtime-bases"
            or evidence.language != "python"
            or evidence.ecosystem != "python"
            or evidence.toolchain is None
            or evidence.toolchain.name != "CPython"
            or evidence.toolchain.version != "3.13.5"
            or evidence.artifact_sha256 is not None
        ):
            raise AssertionError("the partial model/activation provenance was lost or strengthened")


def _check_pointer_source_contract(pointer_raw: dict) -> None:
    # #11267: source evidence and omission exactness must survive Rust/Python transport.
    pointer = _decode_result_item(pointer_raw)
    if ([(span.path, span.start_byte, span.end_byte) for span in pointer.source_ranges]
            != [("source.rs", 4, 8)]
            or pointer.source_ranges_omitted.count != 1
            or pointer.source_ranges_omitted.exactness.value != "lower_bound"):
        raise AssertionError("pointer source evidence or omission exactness was lost")
    for invalid_count in (-1, True):
        invalid = dict(pointer_raw, source_ranges_omitted={"count": invalid_count, "exactness": "exact"})
        try:
            _decode_result_item(invalid)
        except models._generated_query_models.DecoderError:
            pass
        else:
            raise AssertionError("Python accepted an invalid pointer omission count")
    invalid = dict(pointer_raw, source_ranges_omitted={"count": 1, "exactness": "guessed"})
    try:
        _decode_result_item(invalid)
    except models._generated_query_models.DecoderError:
        pass
    else:
        raise AssertionError("Python accepted an unknown pointer omission guarantee")



def _check_collapsed_branch_contract(raw: dict) -> None:
    branch_range = {
        "start_line": 1,
        "start_column": 2,
        "end_line": 1,
        "end_column": 3,
    }
    with_branches = dict(raw)
    with_branches["collapsed_branches"] = [
        {"file": "src/a.rs", "range": branch_range},
        {"file": "src/b.rs", "range": branch_range},
        {"file": None, "range": branch_range},
    ]
    decoded = _decode_result_item(with_branches)
    if [branch.file for branch in decoded.collapsed_branches] != [
        "src/a.rs", "src/b.rs", None
    ]:
        raise AssertionError("collapsed branch source files did not survive Python decoding")
    if any(branch.range.start_column != 2 for branch in decoded.collapsed_branches):
        raise AssertionError("collapsed branch ranges did not survive Python decoding")
    without_branches = dict(raw)
    without_branches.pop("collapsed_branches", None)
    if _decode_result_item(without_branches).collapsed_branches:
        raise AssertionError("absent collapsed branches did not default to an empty list")


def _check_may_prior_contract(raw: dict) -> None:
    with_calls = dict(raw)
    with_calls["may_prior"] = [
        {"kind": "call", "file": "src/a.rs", "range": None, "target_or_place": "check_b"},
    ]
    decoded = _decode_result_item(with_calls)
    if [call.target_or_place for call in decoded.may_prior] != ["check_b"]:
        raise AssertionError("may_prior calls did not survive Python decoding")
    if [call.file for call in decoded.may_prior] != ["src/a.rs"]:
        raise AssertionError("may_prior source files did not survive Python decoding")
    without_calls = dict(raw)
    without_calls.pop("may_prior", None)
    if _decode_result_item(without_calls).may_prior:
        raise AssertionError("absent may_prior did not default to an empty list")


def _check_arm_held_contract(raw: dict) -> None:
    decoded = _decode_result_item(raw)
    arms = decoded.alternatives[0].arms
    if len(arms) != 2 or len(arms[0].held) != 1 or arms[1].held:
        raise AssertionError("arm-local held entries did not survive Python decoding")
    held = arms[0].held[0]
    if held.place_id != "fixture-guard" or held.status.value != "proven":
        raise AssertionError("arm-held identity or status did not survive Python decoding")


def main() -> None:
    document = json.load(sys.stdin)
    decoded = models.CodeQueryResult.from_dict(document)

    raw_by_type = {row["result_type"]: row for row in document["results"]}
    expected_types = set(models._CODE_QUERY_RESULT_ITEM_TYPES)
    if set(raw_by_type) != expected_types:
        raise AssertionError(
            f"Rust fixture result types differ from Python decoders: "
            f"{set(raw_by_type) ^ expected_types}"
        )
    if len(decoded.results) != len(expected_types):
        raise AssertionError("Python did not decode exactly one instance of every result type")
    directive = next(row for row in decoded.results if isinstance(row, models.CodeQueryDirective))
    if (directive.directive, directive.scope, directive.enclosing_callable_ast_id) != (
        "use server", "function", "fixture-callable"
    ):
        raise AssertionError("directive spelling, scope, or callable identity did not survive decoding")
    if "directive; function; use server" not in directive.render_text():
        raise AssertionError("directive text rendering did not preserve its content")

    pair = next(row for row in decoded.results if isinstance(row, models.CodeQueryPair))
    if not isinstance(pair.left, models.CodeQueryPair) or not isinstance(pair.left.left, models.CodeQueryFile):
        raise AssertionError("nested Rust pair sides were not decoded recursively")

    nested = pair.right
    occurrence_tags = set()
    while isinstance(nested, models.CodeQueryPair):
        if not isinstance(nested.left, models.CodeQueryOccurrence):
            raise AssertionError("occurrence variant fixture did not decode")
        occurrence_tags.add(nested.left.target.target_kind)
        nested = nested.right
    if occurrence_tags != {"none", "resolved", "lexical", "unresolved", "not_derived"}:
        raise AssertionError(f"missing occurrence variants: {occurrence_tags}")

    structural_match = decoded.results[0]
    if structural_match.captures != []:
        raise AssertionError("omitted captures did not receive their Python default")
    if structural_match.provenance != [] or structural_match.provenance_truncated:
        raise AssertionError("omitted result provenance did not receive its Python defaults")

    flow_witness_raw = raw_by_type["flow_witness"]
    flow_witness = next(
        result
        for result in decoded.results
        if isinstance(result, models.CodeQueryFlowWitness)
    )
    if [step.summary_fingerprint for step in flow_witness.steps] != [
        "fixture-selected-summary",
        None,
    ]:
        raise AssertionError("selected and absent summary provenance did not survive decoding")
    if "summary_fingerprint" in flow_witness_raw["steps"][1]:
        raise AssertionError("an absent summary fingerprint reached the witness wire row")

    decorated_raw = raw_by_type["decorated_parameter"]
    decorated = next(
        result
        for result in decoded.results
        if isinstance(result, models.CodeQueryDecoratedParameter)
    )
    _check_decorated_parameter_contract(decorated_raw, decorated)

    hierarchy = next(
        result
        for result in decoded.results
        if isinstance(result, models.CodeQueryPythonHierarchyFact)
    )
    _check_python_hierarchy_contract(hierarchy)

    occurrence = _decode_result_item(raw_by_type["occurrence"])
    target = occurrence.target
    if (target.target_kind != "modeled_external" or target.id != "fixture-symbol"
            or target.fq_name != "fixture.External" or target.kind.value != "class"
            or target.semantic_model.pack_id != "test-only-python-runtime-bases"
            or target.semantic_model.pack_version != "0.0.0"
            or target.semantic_model.activation.source_id != "fixture-python-runtime-bases"):
        raise AssertionError("modeled external occurrence lost identity or provenance")

    _check_pointer_source_contract(raw_by_type["rust_pointer_finding"])
    lock = _decode_result_item(raw_by_type["lock_held"])
    if (lock.completeness != "incomplete" or lock.hold != "unknown"
            or lock.lock.identity.root.kind != "local-binding"
            or lock.lock.identity.root.name != "holder"
            or lock.cause.kind != "guard_moved_into_call"
            or "guard_moved_into_call" not in lock.render_text()):
        raise AssertionError("lock identity, cause, or completeness changed during decoding")
    for field in ("mode", "hold"):
        invalid = copy.deepcopy(raw_by_type["lock_held"])
        invalid[field] = "not_a_lock_value"
        _assert_result_item_rejected(invalid, f"lock {field}")
    invalid_root = copy.deepcopy(raw_by_type["lock_held"])
    invalid_root["lock"]["identity"]["root"]["kind"] = "unresolved"
    _assert_result_item_rejected(invalid_root, "lock root kind")
    invalid_identity = copy.deepcopy(raw_by_type["lock_held"])
    invalid_identity["lock"]["identity"]["unknown_cause"] = "unrecognized"
    _assert_result_item_rejected(invalid_identity, "lock identity cause")
    invalid_cause = copy.deepcopy(raw_by_type["lock_held"])
    invalid_cause["cause"]["kind"] = "unrecognized"
    _assert_result_item_rejected(invalid_cause, "lock hold cause")

    _check_collapsed_branch_contract(raw_by_type["guarded_path"])
    _check_may_prior_contract(raw_by_type["guarded_path"])
    _check_arm_held_contract(raw_by_type["guarded_path"])

    handler_raw = raw_by_type["failure_handler_state"]
    handler = _decode_result_item(handler_raw)
    if handler.selection.value != "other" or handler.try_has_else.value != "not_applicable":
        raise AssertionError("failure-handler facts did not survive Python decoding")
    for field in ("selection", "try_has_else"):
        unknown = _decode_result_item(dict(handler_raw, **{field: "unknown"}))
        if getattr(unknown, field).value != "unknown":
            raise AssertionError(f"failure handler {field} unknown did not survive decoding")
        for invalid_value in (None, "not_a_handler_fact"):
            invalid = dict(handler_raw, **{field: invalid_value})
            _assert_result_item_rejected(invalid, f"failure handler {field}")
        missing = dict(handler_raw)
        missing.pop(field)
        _assert_result_item_rejected(missing, f"missing failure handler {field}")

    configuration = raw_by_type["configuration_fact"]
    if "fact_provenance" not in configuration:
        raise AssertionError("configuration facts did not serialize fact_provenance")
    if "provenance" in configuration:
        raise AssertionError("omitted result provenance unexpectedly reached the wire")

    # Regression from 01836c5619fe: flattened obligation and trace provenance
    # previously used the same wire key with incompatible value types.
    obligation_raw = raw_by_type["call_result_obligation"]
    obligation = _decode_result_item(obligation_raw)
    if obligation.obligation_provenance != "native_go_error":
        raise AssertionError("obligation provenance did not survive Python decoding")
    if len(obligation.provenance) != 1 or obligation.provenance[0].seed.path != "main.go":
        raise AssertionError("query trace provenance did not survive Python decoding")

    if len(decoded.diagnostics) != 1:
        raise AssertionError("the Rust diagnostic fixture was not decoded")
    diagnostic = decoded.diagnostics[0]
    if diagnostic.code.value != "invalid_plan" or diagnostic.impact.value != "invalid":
        raise AssertionError("the Rust diagnostic vocabulary did not survive Python decoding")

    for union_name in (
        "CodeQueryFlowPortSymbol",
        "CodeQueryFlowSelectorSymbol",
        "CodeQueryFlowCarrierSymbol",
        "CodeQueryFlowFactSymbol",
        "CodeQueryFlowWitnessStepKind",
        "CodeQueryTypestateWitnessStepKind",
        "CodeQueryTypestateFindingKind",
    ):
        tag_name, tagged_variants = models._generated_query_models.TAGGED_UNION_VARIANTS[
            union_name
        ]
        for tag_value, variant_type in tagged_variants.items():
            instance = object.__new__(variant_type)
            if getattr(instance, tag_name) != tag_value:
                raise AssertionError(
                    f"{union_name} compatibility tag {tag_value!r} was attached to "
                    f"the wrong generated variant"
                )


if __name__ == "__main__":
    main()
