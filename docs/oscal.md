# OSCAL Assessment Results Export

PagerWesi can export a findings report as an **OSCAL 1.1.3 assessment-results**
document in JSON. The export maps accepted findings to OSCAL observations,
findings, risks, and remediation recommendations so GRC, evidence, and
continuous-monitoring tooling can ingest PagerWesi output without a custom
parser.

The export is read-only and works with the existing audit-only default. It does
not call cloud APIs or change any target state.

## Usage

```bash
# Provider audit plus OSCAL evidence
pagerwesi aws --export-oscal reports/aws-oscal.json

# Unified core-cloud audit; the normal report is written alongside the OSCAL file
pagerwesi all --format json --output reports/unified.json \
  --export-oscal reports/oscal.json

# Convert a saved JSON report (or an OS script --output file)
pagerwesi report --input findings.json --export-oscal reports/oscal.json

# Point import-ap at the assessment plan used by your GRC process
pagerwesi aws --export-oscal reports/aws-oscal.json \
  --oscal-plan-href https://example.invalid/oscal/assessment-plan.json
```

`--export-oscal` writes the document to the given path and can be combined with
`--format`, `--output`, `--plan-manifest`, and the other report options. The
normal report is still emitted as before. Exit codes are unchanged.

## Document shape

The top-level JSON object is an OSCAL document wrapper:

```json
{
  "assessment-results": {
    "uuid": "...",
    "metadata": { "oscal-version": "1.1.3", "..." : "..." },
    "import-ap": { "href": "urn:pagerwesi:assessment-plan:aws" },
    "results": [
      {
        "uuid": "...",
        "title": "PagerWesi aws assessment results",
        "start": "2026-12-24T10:30:00Z",
        "end": "2026-12-24T10:30:00Z",
        "reviewed-controls": {},
        "observations": [],
        "findings": [],
        "risks": []
      }
    ]
  }
}
```

Each audit run produces one result. The result contains one observation per
evaluated finding, one OSCAL finding per evaluated control, and one risk per
non-satisfied result. Risks carry a remediation recommendation only when the
PagerWesi finding includes remediation text.

### Status mapping

| PagerWesi status | OSCAL objective state | OSCAL reason | Observation type | Risk |
| --- | --- | --- | --- | --- |
| `pass` | `satisfied` | `pass` | `control-objective` | none |
| `fail` | `not-satisfied` | `fail` | `finding` | open |
| `error` | `not-satisfied` | `other` | `finding` | open |
| `manual` | `not-satisfied` | `other` | `finding` | open |
| `skip` | not represented | — | not represented | none |

`skip` results are omitted from `observations`, `findings`, `risks`, and
`reviewed-controls` because OSCAL objective status only expresses
`satisfied` or `not-satisfied`. The skip count is preserved in the result
property `pagerwesi-skipped`, and the original PagerWesi JSON report keeps the
`skip` row. Operators who need a not-applicable representation can map those
rows downstream from the JSON report.

### Field mapping

| PagerWesi finding | OSCAL destination |
| --- | --- |
| `control_id` | `finding.target.target-id` (type `objective-id`), observation/finding/risk property `pagerwesi-control-id`, and reviewed-controls `control-id` |
| `title` | Observation title, OSCAL finding title (`<control>: <title>`), risk title |
| `status` | `finding.target.status` (state and reason), property `pagerwesi-status` |
| `severity` | Finding, observation, and risk property `pagerwesi-severity` |
| `resource` | Finding, observation, and risk property `pagerwesi-resource` |
| `evidence` | Observation description, finding description, risk statement |
| `remediation` | Risk remediation with `lifecycle: recommendation` when non-empty |
| `benchmark` | Finding, observation, and target property `pagerwesi-benchmark`; metadata and result properties |
| `changed` / `planned` / `before` / `after` | Not mapped to OSCAL; use the PagerWesi JSON report or plan/change manifests |

Control registry metadata is used for `target.title` (intent), `target.type`,
`pagerwesi-apply-behavior`, and framework properties (`nist-csf`,
`iso-27001`, `cis`). Custom controls that are not in the registry fall back to
the finding title and resource, and omit framework properties.

### Identifiers

IDs are deterministic UUIDv5 values so repeated exports of the same assessment
keep stable identifiers even as findings are added or reordered:

| Record | Derived from |
| --- | --- |
| Finding and observation | `control_id`, `resource`, and an occurrence counter for duplicate pairs |
| Risk and remediation | The finding UUID |
| Result and document | Provider, export timestamp, and a fingerprint of the finding set |

Changing the export timestamp changes the result and document UUIDs but keeps
the finding, observation, risk, and remediation UUIDs stable. The risk and
remediation UUIDs remain stable across runs for the same finding.

### Reviewed controls and import-ap

`reviewed-controls.control-selections` lists every evaluated control ID in
sorted order. The IDs are PagerWesi project controls (for example
`AWS-S3-001`); they are not references into an imported OSCAL catalog.

OSCAL requires `import-ap`. PagerWesi does not generate an assessment plan, so
the default href is the placeholder
`urn:pagerwesi:assessment-plan:<provider>`. Set `--oscal-plan-href` to the
assessment-plan URL used by your organization before relying on the reference
in a GRC pipeline.

## Validation

The test suite validates generated documents against the official NIST OSCAL
1.1.3 Assessment Results JSON Schema, vendored at
[`tests/fixtures/oscal/oscal_assessment-results_schema.json`](../tests/fixtures/oscal/oscal_assessment-results_schema.json)
with provenance documented in that directory. Tests also check referential
integrity (finding-to-observation and finding-to-risk references), UUID
uniqueness, deterministic IDs, status mapping, whitespace normalization, and
the CLI paths for provider audits, `all`, and `report`.

The vendored `TokenDatatype` regex uses `\p{L}`/`\p{N}`, which Python's `re`
module does not support. The test helper substitutes an ASCII approximation for
that one pattern; every other schema constraint is validated as published.

## Limitations and assumptions

- **Project baselines, not certification.** Controls and framework mappings are
  informative. They are not a claim of CIS, ISO 27001, or NIST certification.
- **Assessment results only.** The exporter emits OSCAL assessment-results. It
  does not generate an assessment-plan, system security plan, component
  definition, POA&M, or signed document.
- **Placeholder plan reference.** The default `import-ap.href` is a URN
  placeholder; override it with `--oscal-plan-href`.
- **Evidence is text.** Observations carry the PagerWesi evidence string.
  External evidence files, content hashes, screenshots, and attachments are not
  emitted; use the PagerWesi JSON report when raw evidence fidelity matters.
- **Whitespace is normalized.** Evidence, titles, and remediation text are
  collapsed to single-line strings to satisfy OSCAL string constraints. Review
  the JSON report if line breaks are significant.
- **Risk state is always open.** Risks are created for `fail`, `error`, and
  `manual` results with status `open`. PagerWesi does not track triage,
  acceptance, or closure; update the OSCAL document in your GRC workflow.
- **Errors and manual checks are risks.** `error` and `manual` results map to
  `not-satisfied` with reason `other`; they are not silently treated as pass.
- **Skipped checks are omitted.** See the status mapping above.
- **One result per export.** Agent mode, scheduled runs, and multi-account AWS
  audits produce separate exports; the exporter does not merge history.
- **Timestamps are export-time.** PagerWesi findings do not carry collection
  timestamps, so `start`, `end`, `collected`, `last-modified`, and
  `created_at` semantics come from export time.
- **Provider inference.** `pagerwesi report` derives the provider label from
  control ID prefixes; mixed or unknown findings use `all` or `unknown`.
  Explicit provider commands use the provider name.
- **Shared `security-findings` bundle.** The separate
  [security-findings](https://github.com/wahidhendrawan/security-findings)
  project provides a v0.1 adapter that maps PagerWesi JSON reports to the
  shared findings/evidence bundle. This OSCAL export is independent of that
  bundle.

Reports contain resource identifiers and posture details. Treat exported OSCAL
documents as sensitive evidence.
