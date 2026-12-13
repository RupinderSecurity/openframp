# Sample files

| File | Source |
| --- | --- |
| `nist-ssp-example.json` | NIST `examples/ssp/json/ssp-example.json` |
| `nist-ar-example.json` | NIST `examples/ar/json/ifa_assessment-results-example.json` |
| `nist-poam-example.json` | NIST `examples/poam/json/ifa_plan-of-action-and-milestones.json` |
| `nist-800-53r5-moderate-profile.json` | NIST SP 800-53 Rev 5 Moderate baseline profile |
| `nist-800-53r5-catalog-subset.json` | NIST SP 800-53 Rev 5 catalog, trimmed by `scripts/make-catalog-subset.py` |
| `openframp-ssp-mock.json` | Copy of `ssp-parser/mock-oscal-ssp.json` (fictional NovaCrest system) |
| `openframp-ar-aws-synthetic.json` | `scripts/make-openframp-sample.py` on `catalog/fedramp-moderate-aws.json` |
| `openframp-ar-azure-synthetic.json` | `scripts/make-openframp-sample.py` on `catalog/fedramp-moderate-azure.json` |

NIST files come from [usnistgov/oscal-content](https://github.com/usnistgov/oscal-content) and are US government works.

The OpenFRAMP results are synthetic: they have the exact shape `oscal/scanner.py` emits, but every pass and fail is made up and no cloud account was scanned.

The OpenFRAMP files are regenerated from the current scanner and SSP generator, and pass the NIST OSCAL 1.1.3 schema. To refresh them, copy `ssp-parser/mock-oscal-ssp.json` and rerun `scripts/make-openframp-sample.py` for each catalog.
