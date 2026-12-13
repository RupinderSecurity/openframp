# OpenFRAMP OSCAL Viewer

A browser-only viewer that follows each control through four OSCAL documents:

1. **Requirement**: the control text from a catalog, with parameters filled in from the SSP where it sets them.
2. **Claim**: what the System Security Plan says is implemented, by statement and by component.
3. **Evidence**: what assessment results found, including OpenFRAMP's per-check results and FedRAMP 20x KSI references.
4. **Remediation**: POA&M items tied to that control.

It then points out where those disagree: an SSP that says "implemented" while the evidence is failing, failing evidence with no POA&M item, assessed controls with no SSP statement, and controls outside the loaded baseline.

Every file is also checked against the NIST OSCAL JSON schema (1.1.3), with the errors grouped so that 600 repeats of one mistake read as one line.

## Why a separate viewer when `web/` exists

`web/` is the scanner's dashboard: a Flask app that runs scans and shows OpenFRAMP's own results. This viewer answers a different question, "does the SSP match the evidence?", and works on OSCAL from any tool, including files an assessor receives. It needs no server and no Python, so it can be handed to someone as a folder of static files.

Generic OSCAL rendering already exists in the open-source Easy Dynamics viewer. This project does not try to replace it; it focuses on traceability and validation across documents.

## Privacy

Files you open are read in the browser with the File API. Nothing is uploaded. The built page carries a Content Security Policy that blocks requests to any other site, and the schema validators are compiled at build time, so the page needs no `eval`.

## Run it

Requires Node 22 or later.

```
cd viewer
npm install
npm run dev        # http://localhost:5173
```

Build static files and serve them:

```
npm run build      # output in viewer/dist
npm run preview
```

`dist/` can be served by any static web server. Opening `dist/index.html` straight from disk does not work, because browsers block module scripts on `file://`.

## Try it

Use **Load OpenFRAMP sample** or **Load NIST examples** on the start screen, or drop your own files. To view a real scan, open the `oscal/assessment-results-*.json` files that `scan.sh` writes, together with an SSP and a catalog.

For full control text, open the complete NIST SP 800-53 Rev 5 catalog from [usnistgov/oscal-content](https://github.com/usnistgov/oscal-content/tree/main/nist.gov/SP800-53/rev5/json). The bundled catalog is a subset.

## Tests

```
npm test
```

Covers control id handling, schema validation of the NIST examples and OpenFRAMP output, the cross-document join, and a server-side render of every view against both sample sets. CI runs the tests and the build in the `viewer` job.

## What the first version does not do yet

- Resolve profiles that select controls by pattern or `include-all` (with-ids profiles work).
- Read OSCAL XML or YAML (JSON only).
- Show component definitions and assessment plans beyond schema validation.
- Export a report.

## Layout

```
viewer/
  schema/oscal_complete_schema.json   NIST OSCAL 1.1.3 JSON schema
  scripts/compile-schema.mjs          precompiles the schema into validators (runs before dev, build, test)
  scripts/make-openframp-sample.py    builds synthetic OpenFRAMP results with the real build_oscal()
  scripts/make-catalog-subset.py      trims the 800-53 catalog for the samples
  public/samples/                     sample files, see public/samples/README.md
  src/oscal/                          parsing, validation and the control join (no React)
  src/components/                     views
  test/                               Vitest tests
```
