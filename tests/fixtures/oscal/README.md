# OSCAL test fixtures

The official NIST OSCAL 1.1.3 JSON Schemas, vendored so OSCAL export tests
validate offline without downloading a schema during CI.

| File | Document | Source | SHA-256 |
| --- | --- | --- | --- |
| `oscal_assessment-results_schema.json` | assessment-results | <https://github.com/usnistgov/OSCAL/releases/download/v1.1.3/oscal_assessment-results_schema.json> | `d9e34757f0c12aff61f52b821f0b8f83ba0ba75b3a149a202b08ba82f82bc4c3` |
| `oscal_assessment-plan_schema.json` | assessment-plan | <https://github.com/usnistgov/OSCAL/releases/download/v1.1.3/oscal_assessment-plan_schema.json> | `0850be91252390dde740a98fd2f0fc504cd0ba66fe8940c2b6242b7aa2fb36eb` |
| `oscal_poam_schema.json` | plan-of-action-and-milestones | <https://github.com/usnistgov/OSCAL/releases/download/v1.1.3/oscal_poam_schema.json> | `e404043fef9cc6108c0e895932f513043d54f28457b4eb02e74dc0cff1215e16` |

All three schemas are unmodified. The test helper substitutes an ASCII
approximation for `TokenDatatype`'s `\p{L}`/`\p{N}` regex classes because
Python's `re` module does not support Unicode property escapes; all other
constraints are validated as published.

NIST OSCAL is a U.S. government work in the public domain.
