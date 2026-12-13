"""
Schema tests for every OSCAL document OpenFRAMP writes.

Each generator's output is checked against NIST's official OSCAL 1.1.3 JSON
schema (schemas/oscal_complete_schema-1.1.3.json), so a change that breaks
OSCAL conformance fails CI instead of shipping.

Run: python -m pytest tests/ -v
"""

import glob
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for sub in ("tools", "ssp-parser", "oscal"):
    sys.path.insert(0, os.path.join(ROOT, sub))

from validate_oscal import summarize, validate  # noqa: E402
from ssp_to_oscal import build_oscal_ssp, normalize_control_id  # noqa: E402
import scanner  # noqa: E402
import generate_ar  # noqa: E402


def assert_valid(document):
    errors = validate(document)
    assert not errors, f"{len(errors)} OSCAL schema errors:\n" + "\n".join(summarize(errors))


def load(path):
    with open(os.path.join(ROOT, path)) as f:
        return json.load(f)


# ── The validator itself ──

def test_validator_rejects_bad_control_id():
    """Guard against a validator that passes everything."""
    ssp = load("ssp-parser/mock-oscal-ssp.json")
    ssp["system-security-plan"]["control-implementation"]["implemented-requirements"][0]["control-id"] = "ac-2(1)"
    assert any("control-id" in path for path, _ in validate(ssp))


def test_validator_rejects_statements_as_object():
    ssp = load("ssp-parser/mock-oscal-ssp.json")
    req = next(r for r in ssp["system-security-plan"]["control-implementation"]["implemented-requirements"] if r.get("statements"))
    req["statements"] = {s["statement-id"]: s for s in req["statements"]}
    assert validate(ssp)


# ── Control ids ──

@pytest.mark.parametrize("label,expected", [
    ("AC-2", "ac-2"),
    ("AC-2(1)", "ac-2.1"),
    ("AC-2 (12)", "ac-2.12"),
    ("ac-02", "ac-2"),
    ("SC-7(5)", "sc-7.5"),
])
def test_normalize_control_id(label, expected):
    assert normalize_control_id(label) == expected
    assert scanner.oscal_control_id(label) == expected


# ── System security plans ──

@pytest.mark.parametrize("path", [
    "ssp-parser/oscal-ssp.json",
    "ssp-parser/mock-oscal-ssp.json",
    "oscal/oscal-ssp.json",
])
def test_committed_ssp_is_valid(path):
    assert_valid(load(path))


@pytest.mark.parametrize("path", [
    "ssp-parser/ssp-parsed.json",
    "ssp-parser/mock-parsed.json",
    "oscal/ssp-parsed.json",
])
def test_generated_ssp_is_valid(path):
    assert_valid(build_oscal_ssp(load(path)))


def test_ssp_from_mock_docx_is_valid():
    """End to end: Word SSP, through the parser, to schema-valid OSCAL."""
    from ssp_parser import build_output, parse_appendix_a, parse_main_ssp

    main = parse_main_ssp(os.path.join(ROOT, "ssp-parser", "mock-ssp-main.docx"))
    controls = parse_appendix_a(os.path.join(ROOT, "ssp-parser", "mock-ssp-appendix-a.docx"))
    ssp = build_oscal_ssp(build_output(main, controls))
    assert_valid(ssp)
    ids = [r["control-id"] for r in ssp["system-security-plan"]["control-implementation"]["implemented-requirements"]]
    assert ids and all("(" not in i for i in ids)


def test_ssp_with_blank_contacts_is_valid():
    """The blank FedRAMP template has contacts with empty names."""
    parsed = load("ssp-parser/mock-parsed.json")
    parsed["contacts"] = [{"role": "System Owner", "name": ""}, {"role": "", "name": ""}]
    parsed["system_information"]["fedramp_package_id"] = ""
    assert_valid(build_oscal_ssp(parsed))


# ── Assessment results ──

def _synthetic_scan(catalog):
    """Shape of scanner.main()'s per-check results, cycling through fail,
    pass, and "no resources found" so every branch is exercised."""
    results = []
    i = 0
    for control in catalog["controls"]:
        for check in control["checks"]:
            mode = i % 3
            i += 1
            results.append({
                "control_id": control["control_id"],
                "control_title": control["title"],
                "check_id": check["check_id"],
                "check_description": check.get("description", ""),
                "severity": check.get("severity", "medium"),
                "fedramp_20x_ksi": check.get("fedramp_20x_ksi", []),
                "deny": [f"HIGH: {check['check_id']} failed"] if mode == 0 else [],
                "pass": [f"PASS: {check['check_id']} passed"] if mode == 1 else [],
            })
    return results


@pytest.mark.parametrize("path", sorted(glob.glob(os.path.join(ROOT, "catalog", "*.json"))))
def test_scanner_assessment_results_are_valid(path):
    catalog = scanner.load_catalog(path)
    ar = scanner.build_oscal(_synthetic_scan(catalog), catalog)
    assert_valid(ar)

    doc = ar["assessment-results"]
    resource_ids = {r["uuid"] for r in doc["back-matter"]["resources"]}
    assert doc["import-ap"]["href"].lstrip("#") in resource_ids
    for result in doc["results"]:
        reviewed = result["reviewed-controls"]["control-selections"][0]["include-controls"][0]["control-id"]
        for finding in result.get("findings", []):
            assert finding["target"]["target-id"] == f"{reviewed}_obj"


def test_opa_engine_assessment_results_are_valid():
    results = [
        {"title": "S3 public access", "description": "d", "control_id": "ac-3",
         "findings": {"deny": ["bucket b1 is public"], "pass": []},
         "scan_data": {"rows": [{"name": "b1", "block_public_acls": None,
                                 "config": {"rules": [1, 2]}, "notes": "two\nlines "}]}},
        {"title": "IAM MFA", "description": "d", "control_id": "ia-2",
         "findings": {"deny": [], "pass": []}, "scan_data": {"rows": []}},
        {"title": "Security groups", "description": "d", "control_id": "sc-7",
         "findings": {"deny": [], "pass": ["no open groups"]},
         "scan_data": {"rows": [{"group_id": "sg-1"}]}},
    ]
    assert_valid(generate_ar.build_oscal(results))
