#!/usr/bin/env python3
"""
Validate OSCAL JSON documents against NIST's OSCAL 1.1.3 JSON schema.

The schema uses Unicode property escapes (\\p{L}, \\p{N}) in its patterns, which
Python's built-in re module does not support, so patterns are checked with the
third-party `regex` module instead.

Usage:
    python3 tools/validate_oscal.py FILE [FILE ...]

Exit code is 0 when every file is valid, 1 otherwise.
"""

import json
import os
import sys
from collections import Counter

import regex
from jsonschema import Draft7Validator, FormatChecker, validators
from jsonschema.exceptions import ValidationError

SCHEMA_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "schemas",
    "oscal_complete_schema-1.1.3.json",
)

MODELS = (
    "catalog",
    "profile",
    "component-definition",
    "system-security-plan",
    "assessment-plan",
    "assessment-results",
    "plan-of-action-and-milestones",
)

_validators = {}


def _unicode_pattern(validator, pattern, instance, schema):
    if isinstance(instance, str) and not regex.search(pattern, instance):
        yield ValidationError(f"{instance!r} does not match {pattern!r}")


_OscalValidator = validators.extend(Draft7Validator, {"pattern": _unicode_pattern})


def _validator_for(model):
    if model not in _validators:
        with open(SCHEMA_PATH) as f:
            schema = json.load(f)
        index = next(
            i for i, branch in enumerate(schema["oneOf"]) if model in branch["required"]
        )
        # Validate against the one root branch for this model, so errors are
        # reported for that model instead of as a single failed oneOf.
        rooted = dict(schema)
        rooted.pop("oneOf")
        rooted["$ref"] = f"#/oneOf/{index}"
        rooted["oneOf"] = schema["oneOf"]
        _validators[model] = _OscalValidator(rooted, format_checker=FormatChecker())
    return _validators[model]


def detect_model(document):
    found = [m for m in MODELS if isinstance(document, dict) and m in document]
    if len(found) != 1:
        raise ValueError("not a single OSCAL document (expected one root model key)")
    return found[0]


def validate(document):
    """Return a list of (json_path, message) for every schema error. Empty means valid."""
    model = detect_model(document)
    validator = _validator_for(model)
    errors = []
    for error in validator.iter_errors(document):
        path = "/" + "/".join(str(p) for p in error.absolute_path)
        if error.validator == "type":
            message = f"must be of type {error.validator_value}"
        else:
            message = error.message
        errors.append((path, message))
    return sorted(errors)


def summarize(errors, limit=10):
    """Group errors by message shape so 300 copies of one bug read as one line."""
    def shape(item):
        path, message = item
        generic_path = regex.sub(r"/\d+", "/*", path)
        return f"{generic_path}: {message[:160]}"
    counts = Counter(shape(e) for e in errors)
    return [f"{n:>5}  {s}" for s, n in counts.most_common(limit)]


def main(argv):
    if not argv:
        print(__doc__.strip())
        return 2
    ok = True
    for path in argv:
        with open(path) as f:
            document = json.load(f)
        errors = validate(document)
        if errors:
            ok = False
            print(f"FAIL  {path}: {len(errors)} schema errors")
            for line in summarize(errors):
                print(f"      {line}")
        else:
            print(f"ok    {path} ({detect_model(document)})")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
