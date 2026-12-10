"""Regenerate small, explicitly synthetic compiler archives for #12213 tests."""
import copy
import io
import json
import lzma
from pathlib import Path
import tarfile

root = Path(__file__).resolve().parent
sources = root.parent / "rustdoc-contract"
for scenario in ("verified", "ambiguous"):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.GNU_FORMAT) as archive:
        def append(name, data):
            member = tarfile.TarInfo("dist/" + name)
            member.mode = 0o644
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))

        append("version", b"1.0.0 (000000000 2026-08-23)")
        append("git-commit-hash", b"0" * 40)
        append("components", b"rust-docs-json-preview\n")
        for name in ("core", "alloc", "std"):
            doc = json.loads((sources / (name + ".json")).read_bytes())
            doc["crate_version"] = None
            if name == "alloc":
                impl = doc["index"]["51"]["inner"]["impl"]
                impl["blanket_impl"] = None
                impl["generics"] = {"params": [], "where_predicates": []}
                impl["for"] = {"resolved_path": {"path": "Box", "id": 50, "args": None}}
                impl["items"] = [999001]
                doc["index"]["999001"] = {
                    "id": 999001, "crate_id": 0, "name": "Target", "span": None,
                    "visibility": "public", "docs": None, "links": {}, "attrs": [],
                    "deprecation": None, "inner": {"assoc_type": {
                        "generics": {"params": [], "where_predicates": []},
                        "bounds": [], "type": {"primitive": "u8"}}},
                }
                parameters = doc["index"]["50"]["inner"]["struct"]["generics"]["params"]
                def bound(item_id, name, modifier="none"):
                    return {"trait_bound": {"trait": {"path": name, "id": item_id, "args": None},
                            "generic_params": [], "modifier": modifier}}
                parameters[0]["kind"]["type"]["bounds"] = [bound(101, "Sized", "maybe")]
                parameters[1]["kind"]["type"]["bounds"] = [bound(999002, "Allocator")]
                bounds = copy.deepcopy(doc["index"]["50"])
                bounds["id"] = 999005
                bounds["name"] = "Bounds"
                bounds["inner"]["struct"]["impls"] = []
                parameters = bounds["inner"]["struct"]["generics"]["params"]
                bad = copy.deepcopy(parameters[1])
                bad["name"] = "B"
                bad["kind"]["type"]["bounds"] = [bound(999099, "Missing")]
                parameters.append(bad)
                inferred = copy.deepcopy(parameters[1])
                inferred["name"] = "C"
                inferred_bound = bound(100, "Traverse")
                inferred_bound["trait_bound"]["trait"]["args"] = {
                    "angle_bracketed": {"args": [{"type": "infer"}], "constraints": []}}
                inferred["kind"]["type"]["bounds"] = [inferred_bound]
                parameters.append(inferred)
                def with_args(item_id, name, args, constraints=None):
                    result = bound(item_id, name)
                    result["trait_bound"]["trait"]["args"] = {
                        "angle_bracketed": {"args": args, "constraints": constraints or []}}
                    return result
                nested = {"resolved_path": {"path": "Box", "id": 50,
                          "args": {"angle_bracketed": {"args": [{"lifetime": "'static"}], "constraints": []}}}}
                cases = [
                    ("D", with_args(100, "Traverse", [{"lifetime": "'static"}])),
                    ("E", with_args(100, "Traverse", [{"type": nested}])),
                    ("F", with_args(100, "Traverse", [], [{"name": "Item", "args": None,
                        "binding": {"equality": {"type": nested}}}])),
                ]
                higher = bound(100, "Traverse")
                higher["trait_bound"]["generic_params"] = [{"name": "'b", "kind": {"lifetime": {"outlives": []}}}]
                cases.append(("G", higher))
                nested_fn = {"resolved_path": {"path": "Traverse", "id": 100,
                             "args": {"parenthesized": {"inputs": [{"primitive": "u8"}], "output": None}}}}
                cases.append(("H", with_args(100, "Traverse", [{"type": nested_fn}])))
                for param_name, param_bound in cases:
                    param = copy.deepcopy(parameters[1])
                    param["name"] = param_name
                    param["kind"]["type"]["bounds"] = [param_bound]
                    parameters.append(param)
                parameters[1]["kind"]["type"]["bounds"].append({"outlives": "'a"})
                parameters.append({"name": "'a", "kind": {"lifetime": {"outlives": []}}})
                doc["index"]["999005"] = bounds
                doc["paths"]["999005"] = {"crate_id": 0, "path": ["alloc", "bounds", "Bounds"], "kind": "struct"}
                doc["index"][str(doc["root"])]["inner"]["module"]["items"].append(999005)
                doc["paths"]["999002"] = {"crate_id": 1, "path": ["core", "alloc", "Allocator"], "kind": "trait"}
                vec = copy.deepcopy(doc["index"]["50"])
                vec["id"] = 999003
                vec["name"] = "Vec"
                vec["inner"]["struct"]["impls"] = []
                vec_params = vec["inner"]["struct"]["generics"]["params"]
                vec_params[0]["name"] = "T"
                vec_params[0]["kind"]["type"]["bounds"] = []
                vec_params[1]["kind"]["type"]["bounds"] = []
                vec["inner"]["struct"]["generics"]["where_predicates"] = [
                    {"bound_predicate": {"type": {"generic": "A"},
                     "bounds": [bound(999002, "Allocator")], "generic_params": []}}]
                vec["inner"]["struct"]["generics"]["params"] = vec_params[:2]
                doc["index"]["999003"] = vec
                doc["paths"]["999003"] = {"crate_id": 0, "path": ["alloc", "vec", "Vec"], "kind": "struct"}
                doc["index"][str(doc["root"])]["inner"]["module"]["items"].append(999003)
            if name == "core":
                sized = copy.deepcopy(doc["index"]["3"])
                sized["id"] = 999000
                sized["name"] = "Sized"
                sized["inner"]["trait"].update({"items": [], "generics": {"params": [], "where_predicates": []}, "bounds": [], "implementations": []})
                doc["index"]["999000"] = sized
                doc["paths"]["999000"] = {"crate_id": 0, "path": ["core", "marker", "Sized"], "kind": "trait"}
                doc["index"][str(doc["root"])]["inner"]["module"]["items"].append(999000)
                allocator = copy.deepcopy(sized)
                allocator["id"] = 999002
                allocator["name"] = "Allocator"
                doc["index"]["999002"] = allocator
                doc["paths"]["999002"] = {"crate_id": 0, "path": ["core", "alloc", "Allocator"], "kind": "trait"}
                doc["index"][str(doc["root"])]["inner"]["module"]["items"].append(999002)
                example = copy.deepcopy(sized)
                example["id"] = 999004
                example["name"] = "Example"
                parameter = {"name": "T", "kind": {"type": {"bounds": [{"trait_bound": {
                    "trait": {"path": "Traverse", "id": 3, "args": {"angle_bracketed": {
                        "args": [{"type": {"generic": "Self"}}], "constraints": []}}},
                    "generic_params": [], "modifier": "none"}}], "default": None, "is_synthetic": False}}}
                sibling = copy.deepcopy(parameter)
                sibling["name"] = "U"
                sibling["kind"]["type"]["bounds"] = []
                example["inner"]["trait"]["generics"]["params"] = [parameter, sibling]
                doc["index"]["999004"] = example
                doc["paths"]["999004"] = {"crate_id": 0, "path": ["core", "Example"], "kind": "trait"}
                doc["index"][str(doc["root"])]["inner"]["module"]["items"].append(999004)
            if name == "core" and scenario == "ambiguous":
                key, summary = next((k, v) for k, v in doc["paths"].items() if v["path"] == ["core", "Traverse"])
                item = copy.deepcopy(doc["index"][key])
                item["id"] = 999999
                doc["index"]["999999"] = item
                doc["paths"]["999999"] = summary
            append("rust-docs-json-preview/share/doc/rust/json/" + name + ".json",
                   json.dumps(doc, separators=(",", ":")).encode())
    (root / (scenario + ".tar.xz")).write_bytes(lzma.compress(output.getvalue(), preset=0))
