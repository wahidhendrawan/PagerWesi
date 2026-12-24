# OSCAL Exports

PagerWesi can export a findings report as three **OSCAL 1.1.3** JSON documents:

| Document | CLI flag | Purpose |
| --- | --- | --- |
| `assessment-results` | `--export-oscal` | Map accepted findings to observations, findings, open risks, and remediation recommendations |
| `assessment-plan` | `--export-oscal-plan` | Record the planned control scope, assessment platform, and one task per control |
| `plan-of-action-and-milestones` (POA&M) | `--export-oscal-poam` | Turn non-satisfied findings into tracked POA&M items with owners-to-be and remediation guidance |

The exports are read-only and work with the existing audit-only default. They do
not call cloud APIs, change any target state, or alter exit codes.

## Usage

```bash
# Provider audit plus all three OSCAL documents
pagerwesi aws --export-oscal reports/aws-oscal.json \
  --export-oscal-plan reports/aws-oscal-plan.json \
  --export-oscal-poam reports/aws-oscal-poam.json

# Point results at the plan you generated
pagerwesi aws --export-oscal reports/aws-oscal.json \
  --oscal-plan-href reports/aws-oscal-plan.json

# Unified core-cloud audit; the normal report is written alongside the OSCAL files
pagerwesi all --format json --output reports/unified.json \
  --export-oscal reports/oscal.json \
  --export-oscal-plan reports/oscal-plan.json \
  --export-oscal-poam reports/oscal-poam.json

# Convert a saved JSON report (or an OS script --output file)
pagerwesi report --input findings.json \
  --export-oscal reports/oscal.json \
  --export-oscal-plan reports/oscal-plan.json \
  --export-oscal-poam reports/oscal-poam.json
```

The export flags can be combined with `--format`, `--output`, `--plan-manifest`,
and the other report options. The normal report is still emitted as before. The
flags are rejected with `--agent` mode, matching the existing `--export-oscal`
restriction.

`--oscal-plan-href` sets the `import-ap` reference in `assessment-results`.
`--oscal-ssp-href` sets the `import-ssp` reference in `assessment-plan` and the
POA&M. Each defaults to a URN placeholder (`urn:pagerwesi:assessment-plan:<provider>`
and `urn:pagerwesi:ssp:<provider>`). Replace them with real document URLs, or with
the relative path of the generated file, before relying on the reference in a GRC
pipeline.

When `--export-oscal-poam` is requested but the run has no non-satisfied findings,
no POA&M file is written. PagerWesi prints
`[!] OSCAL POA&M not written: no non-satisfied findings to track; ...` to stderr
and leaves the exit code unchanged. OSCAL requires at least one `poam-item`, so
writing an empty POA&M would produce a schema-invalid document.

## Assessment results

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

## Assessment plan

`--export-oscal-plan` writes an `assessment-plan` for the control scope in the
findings:

- `reviewed-controls.control-selections` lists every control that appears in the
  findings, **including** `skip` results, because those controls were in scope
  even though no objective result was produced. Controls are sorted.
- `tasks` contains one `action` task per control (`Assess <control>: <intent>`),
  with properties for the control ID, provider, benchmark, apply behavior, and
  framework mappings. Tasks have no schedule or owner; assign those in your GRC
  workflow.
- `assessment-assets.assessment-platforms` declares PagerWesi as the tool
  platform.
- `import-ssp.href` is the `--oscal-ssp-href` value or the
  `urn:pagerwesi:ssp:<provider>` placeholder.
- `metadata` properties record the provider, tool, tool version, benchmark, and
  `pagerwesi-planned-controls` count.

The plan is derived from a findings set, not from the full control registry. A
run with no findings produces a valid plan with an empty control selection and
no tasks. A `skip`-only run produces a plan that lists the skipped control as
planned scope.

## POA&M

`--export-oscal-poam` writes a `plan-of-action-and-milestones` document for the
open items:

- Only non-satisfied results (`fail`, `error`, `manual`) are included. One
  `poam-item` is created per open finding; each item references its finding,
  observation, and open risk.
- `observations`, `findings`, and `risks` contain only the open records. Their
  UUIDs are the same as in the assessment-results export, so a finding, its
  evidence, its risk, and its remediation link across documents.
- Each item's `origins` declares the PagerWesi `assessment-platform` defined in
  `local-definitions.assessment-assets`.
- Item properties (`pagerwesi-status`, `pagerwesi-severity`,
  `pagerwesi-control-id`, `pagerwesi-resource`, `pagerwesi-provider`,
  `pagerwesi-benchmark`, framework mappings) are copied from the finding.
- The item description combines the risk description with the evidence text
  when evidence is present.
- `import-ssp.href` is the `--oscal-ssp-href` value or the
  `urn:pagerwesi:ssp:<provider>` placeholder.
- `metadata` properties record the provider, tool, tool version, benchmark,
  `pagerwesi-poam-items`, and the fail/error/manual/skip counts.

PagerWesi does not track triage, owners, due dates, milestones, risk acceptance,
or closure. Every risk status is `open`; update the document in your GRC
workflow. There is no history: each export reflects the current findings only.

## Identifiers

IDs are deterministic UUIDv5 values so repeated exports of the same assessment
keep stable identifiers even as findings are added or reordered:

| Record | Derived from |
| --- | --- |
| Finding and observation | `control_id`, `resource`, and an occurrence counter for duplicate pairs |
| Risk and remediation | The finding UUID |
| POA&M item | The finding UUID |
| Plan task | `control_id` and provider |
| Assessment platform | A fixed PagerWesi namespace value |
| Result and assessment-results document | Provider, export timestamp, and a fingerprint of the finding set |
| Assessment-plan document | Provider, export timestamp, and a fingerprint of the planned control IDs |
| POA&M document | Provider, export timestamp, and a fingerprint of the open findings |

Changing the export timestamp changes the result, plan, and POA&M document UUIDs
but keeps finding, observation, risk, remediation, POA&M item, task, and
platform UUIDs stable. Reordering findings does not change finding-level UUIDs.

## Reviewed controls and import references

`reviewed-controls.control-selections` lists evaluated control IDs in sorted
order in the results, and all in-scope control IDs in the plan. The IDs are
PagerWesi project controls (for example `AWS-S3-001`); they are not references
into an imported OSCAL catalog.

OSCAL requires `import-ap` in assessment-results and `import-ssp` in the plan
and POA&M. PagerWesi does not emit a system security plan, so the default
`import-ssp.href` is the placeholder `urn:pagerwesi:ssp:<provider>`. PagerWesi
now emits an assessment plan, but it does not know the URL where you publish it;
set `--oscal-plan-href` to the plan URL (or the generated file's relative path)
before relying on `import-ap` in a GRC pipeline.

## Validation

The test suite validates generated documents against the official NIST OSCAL
1.1.3 JSON Schemas, vendored under [`tests/fixtures/oscal/`](../tests/fixtures/oscal/):

- `oscal_assessment-results_schema.json` for `--export-oscal`
- `oscal_assessment-plan_schema.json` for `--export-oscal-plan`
- `oscal_poam_schema.json` for `--export-oscal-poam`

Tests also check referential integrity (finding-to-observation,
finding-to-risk, POA&M-item-to-finding/observation/risk, and platform-origin
references), UUID uniqueness, deterministic IDs, cross-document UUID
consistency, status mapping, whitespace normalization, POA&M omission when no
open items exist, and the CLI paths for provider audits, `all`, and `report`.

The vendored `TokenDatatype` regex uses `\p{L}`/`\p{N}`, which Python's `re`
module does not support. The test helper substitutes an ASCII approximation for
that one pattern; every other schema constraint is validated as published.

## Limitations and assumptions

- **Project baselines, not certification.** Controls and framework mappings are
  informative. They are not a claim of CIS, ISO 27001, or NIST certification.
- **Three documents, no SSP or signed evidence.** The exporter emits
  assessment-results, assessment-plan, and POA&M. It does not generate a system
  security plan, component definition, catalog, or signed document.
- **Placeholder references.** The default `import-ap.href` and `import-ssp.href`
  are URN placeholders; override them with `--oscal-plan-href` and
  `--oscal-ssp-href`.
- **Plan scope comes from findings.** The plan lists the controls present in the
  findings set, not every control in the PagerWesi registry. A filtered or
  partial audit produces a correspondingly partial plan.
- **POA&M only for open items.** Pass and skip results do not produce POA&M
  items, and a run with no non-satisfied findings writes no POA&M file. Risks
  are always `open`; PagerWesi does not track triage, acceptance, or closure.
- **Evidence is text.** Observations carry the PagerWesi evidence string.
  External evidence files, content hashes, screenshots, and attachments are not
  emitted; use the PagerWesi JSON report when raw evidence fidelity matters.
- **Whitespace is normalized.** Evidence, titles, and remediation text are
  collapsed to single-line strings to satisfy OSCAL string constraints. Review
  the JSON report if line breaks are significant.
- **Errors and manual checks are risks.** `error` and `manual` results map to
  `not-satisfied` with reason `other`; they are not silently treated as pass,
  and they become POA&M items.
- **Skipped checks are omitted from results.** See the status mapping above.
  The plan still lists skipped controls as planned scope.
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
  project defines a v0.1 findings/evidence bundle. PagerWesi can also export
  that bundle natively with `--export-security-findings`; see
  [security-findings.md](security-findings.md). The OSCAL exporters are
  independent of that bundle.

Reports contain resource identifiers and posture details. Treat exported OSCAL
documents as sensitive evidence.
