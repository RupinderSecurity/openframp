"""Builds a synthetic OpenFRAMP Assessment Results file for testing the viewer.

It calls OpenFRAMP's real build_oscal() from oscal/scanner.py, so the output has exactly
the shape the scanner emits, but every pass and fail is invented from a hash of the
check id. No cloud account is scanned and no real resource names appear.

Usage: python3 -I viewer/scripts/make-openframp-sample.py <catalog.json> <out.json>
"""
import hashlib
import json
import os
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO, "oscal"))
from scanner import build_oscal, load_catalog  # noqa: E402


def outcome(check_id):
    h = int(hashlib.sha256(check_id.encode()).hexdigest(), 16)
    return ("fail" if h % 3 == 0 else "pass"), (h % 3) + 1


def main(catalog_path, out_path):
    catalog = load_catalog(catalog_path)
    results = []
    for control in catalog["controls"]:
        for check in control["checks"]:
            kind, n = outcome(check["check_id"])
            sev = check.get("severity", "medium").upper()
            desc = check.get("description", "")
            names = [f"example-{check.get('resource_type', 'resource').split('_')[-1]}-{i}" for i in range(1, n + 1)]
            results.append({
                "control_id": control["control_id"],
                "control_title": control["title"],
                "check_id": check["check_id"],
                "check_description": desc,
                "severity": check.get("severity", "medium"),
                "fedramp_20x_ksi": check.get("fedramp_20x_ksi", []),
                "remediation": check.get("remediation", ""),
                "deny": [f"{sev}: {desc}: {nm}" for nm in names] if kind == "fail" else [],
                "pass": [f"PASS: {desc}: {nm}" for nm in names] if kind == "pass" else [],
            })
    ar = build_oscal(results, catalog)
    ar["assessment-results"]["metadata"]["title"] += " (synthetic sample, no real account)"
    with open(out_path, "w") as f:
        json.dump(ar, f, indent=2)
    print(f"Wrote {len(results)} results to {out_path}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
