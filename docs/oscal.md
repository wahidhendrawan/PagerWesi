# OSCAL Exports

PagerWesi can export a findings report as three **OSCAL 1.1.3** JSON documents:

| Document | CLI flag | Purpose |
| --- | --- | --- |
| `assessment-results` | `--export-oscal` | Map accepted findings to observations, findings, open risks, evidence attachments, and remediation recommendations |
| `assessment-plan` | `--export-oscal-plan` | Record the planned control scope (the full registry by default), assessment platform, and one task per control |
| `plan-of-action-and-milestones` (POA&M) | `--export-oscal-poam` | Turn non-satisfied findings and closed lifecycle records into tracked POA&M items with status, owners, deadlines, milestones, history, and closure |

The exports are read-only and work with the existing audit-only default. They do
not call cloud APIs, change any target state, or alter exit codes.

Two optional sidecar inputs enrich the exports:

| Input | CLI flag | Applies to |
| --- | --- | --- |
| Evidence manifest | `--oscal-evidence-manifest PATH` | `assessment-results` and POA&M observations |
| POA&M lifecycle | `--oscal-poam-lifecycle PATH` | POA&M items, risks, and remediation milestones |

## Usage

```bash
# Provider audit plus all three OSCAL documents
pagerwesi aws --export-oscal reports/aws-oscal.json \
  --export-oscal-plan reports/aws-oscal-plan.json \
  --export-oscal-poam reports/aws-oscal-poam.json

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

# Findings-only plan scope (the pre-0.11 behaviour)
pagerwesi aws --export-oscal-plan reports/aws-oscal-plan.json \
  --oscal-plan-scope findings

# Evidence attachments and POA&M lifecycle state
pagerwesi report --input findings.json \
  --oscal-evidence-manifest evidence/manifest.yml \
  --oscal-poam-lifecycle evidence/poam-lifecycle.yml \
  --export-oscal reports/oscal.json \
  --export-oscal-poam reports/oscal-poam.json
```

The export flags can be combined with `--format`, `--output`, `--control`,
`--plan-manifest`, and the other report options. The normal report is still
emitted as before. The flags are rejected with `--agent` mode, matching the
existing `--export-oscal` restriction.

When `--export-oscal-plan` is requested, the planned scope defaults to the full
PagerWesi control registry for the assessed provider (plus any controls present
in the findings). Use `--oscal-plan-scope findings` for the previous
findings-only plan, or `--control` to plan an explicit subset. See
[Assessment plan](#assessment-plan).

`--oscal-plan-href` sets the `import-ap` reference in `assessment-results`.
`--oscal-ssp-href` sets the `import-ssp` reference in `assessment-plan` and the
POA&M. When the results and plan are written in the same run and
`--oscal-plan-href` is not supplied, `import-ap.href` is set automatically to
the relative, percent-encoded POSIX path from the results file to the plan file
(for example `aws-oscal-plan.json` or `../plans/aws%20oscal-plan.json`). If only
results are exported, or an explicit href is supplied, that value is used
verbatim and the default is the URN placeholder
`urn:pagerwesi:assessment-plan:<provider>`. The `import-ssp` default remains
`urn:pagerwesi:ssp:<provider>` because PagerWesi does not emit a system security
plan. Explicit hrefs must be ASCII URI references without whitespace, quotes, or
backslashes; invalid values fail with exit code 2 before any OSCAL file is
written.

When `--export-oscal-poam` is requested but the run has no non-satisfied findings
and no closed lifecycle records, no POA&M file is written. PagerWesi prints
`[!] OSCAL POA&M not written: no non-satisfied findings to track and no closed
lifecycle records; ...` to stderr and leaves the exit code unchanged. OSCAL
requires at least one `poam-item`, so writing an empty POA&M would produce a
schema-invalid document.

## Assessment results

Each audit run produces one result. The result contains one observation per
evaluated finding, one OSCAL finding per evaluated control, and one risk per
non-satisfied result (plus any satisfied finding closed through the lifecycle
file when exporting a POA&M). Risks carry a remediation response only when the
PagerWesi finding includes remediation text, or when lifecycle milestones or
closure details supply one.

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
| `evidence` | Observation description, finding description, risk statement; SHA-256 of the normalized text in observation property `pagerwesi-evidence-text-sha256` |
| `remediation` | Risk remediation response with `lifecycle: recommendation` when non-empty |
| `benchmark` | Finding, observation, and target property `pagerwesi-benchmark`; metadata and result properties |
| `changed` / `planned` / `before` / `after` | Not mapped to OSCAL; use the PagerWesi JSON report or plan/change manifests |

Control registry metadata is used for `target.title` (intent), `target.type`,
`pagerwesi-apply-behavior`, and framework properties (`nist-csf`,
`iso-27001`, `cis`). Custom controls that are not in the registry fall back to
the finding title and resource, and omit framework properties. Duplicate
control/resource pairs get an occurrence counter; records after the first carry
a `pagerwesi-occurrence` property.

## Evidence attachments, hashes, and signatures

`--oscal-evidence-manifest PATH` loads a YAML or JSON manifest (`version: 1`)
that attaches evidence files to finding observations:

```yaml
version: 1
attachments:
  - control_id: AWS-S3-001
    resource: "aws:account:123456789012"
    occurrence: 1                    # optional, 1-based; default 1
    title: "S3 account public access block response"
    description: "Raw S3 account public access block settings returned by AWS."
    path: evidence/aws-s3-001.json   # local file; embedded as base64
    href: "https://example.test/evidence/aws-s3-001.json"  # optional external copy
    media_type: application/json
    sha256: "239b0c118fd69b127c4de1f5e26624d32f47779dce19524ce7242701f2ab6795"  # optional check
    signature:
      algorithm: Ed25519
      path: evidence/aws-s3-001.sig  # PagerWesi base64-encodes the raw bytes
      key_id: "kms://alias/pagerwesi-evidence"
      signed_at: 2026-12-24T10:00:00Z
      signer: "Security team"
```

- **Matching.** Attachments match a non-skipped finding by `control_id`,
  `resource`, and `occurrence`. The occurrence counts non-skipped findings in
  input order for the same control/resource pair; the first occurrence is `1`.
  An attachment that matches no evaluated finding is an error, as is an
  attachment for a skipped finding.
- **Content and hash.** `path` is resolved relative to the manifest file (or
  used as an absolute path), embedded in the OSCAL document as
  `base64` content, and hashed with SHA-256. `size` comes from the file.
  `sha256` is optional; when supplied with `path`, PagerWesi verifies it matches
  and fails on a mismatch. Files must be non-empty and at most 10 MiB.
- **External copy.** `href` records an external URL in `rlinks` (along with a
  `SHA-256` hash when known). An attachment may use `path`, `href`, or both.
  Href-only attachments may provide `sha256` to record a known digest.
- **Signatures.** PagerWesi records the supplied detached signature metadata;
  it does not create keys, sign evidence, or verify signatures. Put a base64
  signature token in `value`, or point `path` at a signature file (at most 1
  MiB) and PagerWesi stores its base64 encoding. `signed_at` must be an RFC 3339
  timestamp with a UTC offset.

The export emits one `back-matter` resource per attachment:

- `base64` with a Token-safe `filename`, `media-type`, and content when `path`
  is present; the original file name is kept in the resource title.
- `rlinks` with `href`, `media-type`, and OSCAL `hashes` when `href` is present.
- Properties: `pagerwesi-evidence-control-id`, `pagerwesi-evidence-resource`,
  `pagerwesi-evidence-media-type`, `pagerwesi-evidence-sha256`,
  `pagerwesi-evidence-size`, and `pagerwesi-signature-algorithm`,
  `pagerwesi-signature-value`, `pagerwesi-signature-key-id`,
  `pagerwesi-signature-signed-at`, `pagerwesi-signature-signer` when supplied.

Each matching observation gets a `relevant-evidence` entry whose `href` is
`#<resource-uuid>` and whose description and properties repeat the hash, size,
media type, and signature metadata for direct consumption. In
`assessment-results`, attachments for every evaluated finding are included.
In a POA&M, only resources referenced by included observations are emitted, so
evidence attached to a satisfied finding is not carried into a POA&M unless
that finding is included through a closed lifecycle record.

The manifest is optional and observational: it never changes finding status,
exit codes, or audit behaviour. The manifest file itself may be up to 5 MiB.

## Assessment plan

`--export-oscal-plan` writes an `assessment-plan` whose scope comes from the
PagerWesi control registry by default:

- `reviewed-controls.control-selections` lists every control in the registry for
  the assessed provider, plus any controls (including custom controls) that
  appear in the findings. Controls are sorted. For `pagerwesi all` this is the
  full registry; for a provider command it is that provider's controls.
- `--oscal-plan-scope findings` restores the older findings-only scope. The
  `skip` results still count as planned scope in that mode.
- `--control ID` (or `planned_controls` on the Python API) narrows the scope to
  the explicit selection plus any controls present in the findings. The metadata
  property `pagerwesi-plan-scope` records `registry`, `findings`, or `explicit`.
- `tasks` contains one `action` task per control (`Assess <control>: <intent>`),
  with properties for the control ID, provider, benchmark, apply behavior,
  framework mappings, and `pagerwesi-observed` (`true` when the control appears
  in the findings, `false` for registry-only planned work). Tasks have no
  schedule or owner; assign those in your GRC workflow.
- `assessment-assets.assessment-platforms` declares PagerWesi as the tool
  platform.
- `import-ssp.href` is the `--oscal-ssp-href` value or the
  `urn:pagerwesi:ssp:<provider>` placeholder.
- `metadata` properties record the provider, tool, tool version, benchmark,
  `pagerwesi-planned-controls`, `pagerwesi-observed-controls`, and
  `pagerwesi-plan-scope`.

A run with no findings still produces a valid plan: the full registry scope for
a known provider, or an empty scope when the provider is unknown and the scope
is `findings`. A `skip`-only findings set lists the skipped control as observed
scope in findings mode and as observed alongside the registry in registry mode.

## POA&M

`--export-oscal-poam` writes a `plan-of-action-and-milestones` document for open
items and closed lifecycle records:

- Non-satisfied results (`fail`, `error`, `manual`) become POA&M items. A
  satisfied finding is also included when the lifecycle file marks it `closed`,
  which records closure after a passing retest.
- `observations`, `findings`, and `risks` contain only the included records.
  Their UUIDs are the same as in the assessment-results export, so a finding,
  its evidence, its risk, and its remediation link across documents.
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
  `pagerwesi-poam-items`, `pagerwesi-poam-closed`,
  `pagerwesi-poam-milestones`, and the fail/error/manual/skip counts.

### Lifecycle file

`--oscal-poam-lifecycle PATH` loads a YAML or JSON file (`version: 1`) keyed by
`control_id`, `resource`, and optional 1-based `occurrence`:

```yaml
version: 1
items:
  - control_id: AWS-S3-001
    resource: "aws:account:123456789012"
    status: remediating            # default open
    deadline: 2027-02-15T00:00:00Z # optional risk deadline
    owner: "Platform team"         # optional property
    milestones:
      - title: Enable account-level S3 public access block
        description: Apply all four settings.
        due_date: 2027-01-15T00:00:00Z
        status: in-progress        # open (default), in-progress, completed
      - title: Verify with retest
        due_date: 2027-02-01T00:00:00Z
        status: completed
        completed_at: 2027-02-01T09:00:00Z
    history:
      - at: 2027-01-05T08:00:00Z
        status: investigating
        note: "Assigned to platform team"
        actor: "security@example.test"
  - control_id: AWS-S3-004
    resource: "arn:aws:s3:::demo"
    status: closed
    closure:
      closed_at: 2027-01-20T10:00:00Z
      reason: "Retest passed; bucket block public access enabled"
      evidence: "https://example.test/retests/43"
      verified_by: "Security team"
```

Lifecycle fields map to native OSCAL risk and remediation content:

| Lifecycle field | OSCAL destination |
| --- | --- |
| `status` | `risk.status` (`open`, `investigating`, `remediating`, `deviation-requested`, `deviation-approved`, `closed`) and `pagerwesi-lifecycle-status` on the item and risk |
| `owner` | `pagerwesi-owner` property on the item and risk |
| `deadline` | `risk.deadline` and `pagerwesi-deadline` property on the item and risk |
| `milestones` | `risk.remediations[].tasks[]` with `type: milestone`, optional `timing.on-date` from `due_date`, `pagerwesi-milestone-status`, and `pagerwesi-milestone-completed-at` when supplied |
| `history` | `risk.risk-log.entries[]` with `status-change`, `start`/`end`, an optional `pagerwesi-actor` property, and `note` as the description |
| `closure` | Risk `status: closed`, remediation `lifecycle: completed`, and a final `risk-log` entry (`Closure recorded`) carrying the reason, `pagerwesi-closure-evidence`, and `pagerwesi-closure-verified-by` |

Remediation response lifecycle maps from the lifecycle status when a response is
emitted: `open` (or no lifecycle entry) uses `recommendation`, in-progress
statuses use `planned`, and `closed` uses `completed`. When the finding has no
remediation text, a response is still created if milestones or closure details
supply a description. A response is emitted whenever the finding has
remediation text, milestones, or closure details.

Every lifecycle entry must match a non-skipped finding. A lifecycle entry for a
satisfied finding is only valid when it is `closed`; a `closed` status requires
a closure block with `closed_at` and `reason`, and `completed_at` on a milestone
requires status `completed`. Timestamps in the lifecycle file must be RFC 3339
with a UTC offset. Entries without a lifecycle record stay `open` with no
owner, deadline, milestones, or history, preserving the previous export.

PagerWesi does not invent lifecycle data. If you want status history, milestones,
or closure recorded, supply them in the lifecycle file; PagerWesi does not store
state between runs or merge prior exports. Each export reflects the supplied
findings and lifecycle file.

## Identifiers

IDs are deterministic UUIDv5 values so repeated exports of the same assessment
keep stable identifiers even as findings are added or reordered:

| Record | Derived from |
| --- | --- |
| Finding and observation | `control_id`, `resource`, and an occurrence counter for duplicate pairs |
| Risk and remediation | The finding UUID |
| Evidence resource | Control, resource, occurrence, manifest position, and SHA-256 (or href) |
| POA&M item | The finding UUID |
| Risk-log history entry | Finding UUID and history index |
| Risk-log closure entry | Finding UUID and `closure` |
| Milestone task | Finding UUID, milestone index, and title |
| Plan task | `control_id` and provider |
| Assessment platform | A fixed PagerWesi namespace value |
| Result and assessment-results document | Provider, export timestamp, and a fingerprint of the findings and evidence manifest |
| Assessment-plan document | Provider, export timestamp, and a fingerprint of the plan scope label and planned control IDs |
| POA&M document | Provider, export timestamp, and a fingerprint of the findings, evidence manifest, and lifecycle file |

Changing the export timestamp changes the result, plan, and POA&M document UUIDs
but keeps finding, observation, risk, remediation, POA&M item, task, evidence,
risk-log, milestone, and platform UUIDs stable. Reordering findings does not
change finding-level UUIDs.

## Reviewed controls and import references

`reviewed-controls.control-selections` lists evaluated control IDs in sorted
order in the results, and the planned control IDs in the plan (the provider
registry, plus findings controls, or the explicit filter). The IDs are PagerWesi
project controls (for example `AWS-S3-001`); they are not references into an
imported OSCAL catalog.

OSCAL requires `import-ap` in assessment-results and `import-ssp` in the plan
and POA&M. PagerWesi does not emit a system security plan, so the default
`import-ssp.href` is the placeholder `urn:pagerwesi:ssp:<provider>`. When
assessment-results and assessment-plan are written together, `import-ap.href`
is wired to the relative path of the generated plan; otherwise set
`--oscal-plan-href` to the plan URL (or the generated file's relative path)
before relying on `import-ap` in a GRC pipeline. Set `--oscal-ssp-href` when
your organization has a real SSP document.

## Validation

The test suite validates generated documents against the official NIST OSCAL
1.1.3 JSON Schemas, vendored under [`tests/fixtures/oscal/`](../tests/fixtures/oscal/):

- `oscal_assessment-results_schema.json` for `--export-oscal`
- `oscal_assessment-plan_schema.json` for `--export-oscal-plan`
- `oscal_poam_schema.json` for `--export-oscal-poam`

Tests also check referential integrity (finding-to-observation,
finding-to-risk, POA&M-item-to-finding/observation/risk, evidence
`relevant-evidence` to `back-matter` resources, and platform-origin
references), UUID uniqueness, deterministic IDs, cross-document UUID
consistency, status mapping, whitespace normalization, plan scope selection,
evidence hashing and signatures, lifecycle status/milestone/history/closure
mapping, POA&M omission when no open or closed items exist, auto-linked and
overridden import references, and the CLI paths for provider audits, `all`,
`report`, `--control`, and sidecar inputs.

The vendored `TokenDatatype` regex uses `\p{L}`/`\p{N}`, which Python's `re`
module does not support. The test helper substitutes an ASCII approximation for
that one pattern; every other schema constraint is validated as published.

## Limitations and assumptions

- **Project baselines, not certification.** Controls and framework mappings are
  informative. They are not a claim of CIS, ISO 27001, or NIST certification.
- **Three documents, no SSP.** The exporter emits assessment-results,
  assessment-plan, and POA&M. It does not generate a system security plan,
  component definition, catalog, or catalog import. `import-ap.href` is
  auto-linked when the plan is co-exported; `import-ssp.href` remains a
  placeholder unless `--oscal-ssp-href` is supplied.
- **Signatures are recorded, not verified.** Evidence manifests may carry
  detached signature metadata, and PagerWesi preserves it in OSCAL properties,
  but it does not generate keys, sign artifacts, or validate signatures. Verify
  detached signatures out of band with the key identified by `key_id`.
- **Evidence limits and encoding.** Evidence files must be non-empty and at most
  10 MiB each; signature files at most 1 MiB; manifest and lifecycle files at
  most 5 MiB. Content is embedded as base64 (inflating JSON size), hashes use
  SHA-256, and embedded file names are normalized to OSCAL token syntax while the
  original name remains in the resource title. Evidence is text-or-binary
  attachment content; PagerWesi does not render or transform it.
- **Evidence must match evaluated findings.** An attachment that matches no
  non-skipped finding fails the export instead of being silently dropped, and
  skipped findings cannot carry evidence. In a POA&M, attachments for satisfied
  findings outside a closed lifecycle record are omitted.
- **Plan scope is a registry snapshot.** The default plan lists every registry
  control for the provider, so a filtered or partial audit of a provider still
  produces the provider's full planned scope unless `--oscal-plan-scope findings`
  or `--control` is used. Registry-only tasks are marked
  `pagerwesi-observed: false`.
- **Lifecycle state is operator-supplied.** PagerWesi does not track triage,
  acceptance, owners, or closure on its own, does not store prior exports, and
  does not merge history. Closed items require a lifecycle file; an export with
  no open findings and no closed lifecycle record writes no POA&M file.
- **Whitespace is normalized.** Evidence, titles, and remediation text are
  collapsed to single-line strings to satisfy OSCAL string constraints. Sidecar
  timestamps must carry a UTC offset and are normalized to `Z`.
- **Errors and manual checks are risks.** `error` and `manual` results map to
  `not-satisfied` with reason `other`; they are not silently treated as pass,
  and they become POA&M items.
- **Skipped checks are omitted from results.** See the status mapping above.
  The plan lists skipped controls as planned scope when findings mode is used,
  and as observed registry findings in registry mode.
- **One result per export.** Agent mode, scheduled runs, and multi-account AWS
  audits produce separate exports; the exporter does not merge history.
- **Timestamps are export-time.** PagerWesi findings do not carry collection
  timestamps, so `start`, `end`, `collected`, `last-modified`, and
  `created_at` semantics come from export time. Lifecycle timestamps come from
  the supplied file.
- **Provider inference.** `pagerwesi report` derives the provider label from
  control ID prefixes; mixed or unknown findings use `all` or `unknown`.
  Explicit provider commands use the provider name. Registry plan scope is
  derived from the inferred provider.
- **Shared `security-findings` bundle.** The separate
  [security-findings](https://github.com/wahidhendrawan/security-findings)
  project defines a v0.1 findings/evidence bundle. PagerWesi can also export
  that bundle natively with `--export-security-findings`; see
  [security-findings.md](security-findings.md). The OSCAL exporters are
  independent of that bundle.

Reports and evidence attachments contain resource identifiers and posture
details. Treat exported OSCAL documents as sensitive evidence.
