# OSCAL test fixture

`oscal_assessment-results_schema.json` is the official NIST OSCAL 1.1.3
Assessment Results JSON Schema, vendored so OSCAL export tests validate
offline without downloading a schema during CI.

- Source: <https://github.com/usnistgov/OSCAL/releases/download/v1.1.3/oscal_assessment-results_schema.json>
- Version: OSCAL 1.1.3
- SHA-256: `d9e34757f0c12aff61f52b821f0b8f83ba0ba75b3a149a202b08ba82f82bc4c3`

The schema is unmodified. The test helper substitutes an ASCII approximation
for `TokenDatatype`'s `\p{L}`/`\p{N}` regex classes because Python's `re`
module does not support Unicode property escapes; all other constraints are
validated as published.

NIST OSCAL is a U.S. government work in the public domain.
