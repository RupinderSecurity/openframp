"""Trims the NIST SP 800-53 Rev 5 OSCAL catalog (about 10 MB) down to the controls the
bundled samples reference, so the repo does not carry the full file.

Usage: python3 -I viewer/scripts/make-catalog-subset.py <full-catalog.json> <out.json> <sample.json>...
The full catalog comes from usnistgov/oscal-content (nist.gov/SP800-53/rev5/json/).
"""
import json
import re
import sys


def control_ids_in(doc):
    ids = set()
    text = json.dumps(doc)
    for m in re.finditer(r'"(?:control-id|target-id|value)":\s*"([A-Za-z]{2}-\d+(?:[.(]\d+\)?)?)', text):
        raw = m.group(1).lower().replace("(", ".").replace(")", "")
        ids.add(raw)
        ids.add(raw.split(".")[0])
    return ids


def trim_controls(controls, keep):
    out = []
    for c in controls:
        if c["id"] in keep:
            c = dict(c)
            if "controls" in c:
                kids = trim_controls(c["controls"], keep)
                if kids:
                    c["controls"] = kids
                else:
                    del c["controls"]
            out.append(c)
    return out


def main(full_path, out_path, samples):
    keep = set()
    for s in samples:
        keep |= control_ids_in(json.load(open(s)))
    cat = json.load(open(full_path))
    groups = []
    for g in cat["catalog"]["groups"]:
        ctrls = trim_controls(g.get("controls", []), keep)
        if ctrls:
            g = dict(g)
            g["controls"] = ctrls
            groups.append(g)
    cat["catalog"]["groups"] = groups
    cat["catalog"]["metadata"]["remarks"] = (
        "Subset of the NIST SP 800-53 Rev 5 catalog, trimmed to the controls referenced by the "
        "OpenFRAMP viewer samples. Source: usnistgov/oscal-content. Load the full catalog for real use."
    )
    cat["catalog"].pop("back-matter", None)
    json.dump(cat, open(out_path, "w"), indent=1)
    n = sum(1 for _ in re.finditer(r'"class": "SP800-53(-enhancement)?"', json.dumps(cat)))
    print(f"Kept {n} controls in {len(groups)} families -> {out_path}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3:])
