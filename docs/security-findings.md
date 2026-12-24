# Native `security-findings` v0.1 Export

PagerWesi can export audit findings as a native **security-findings v0.1** bundle
with `--export-security-findings`. The bundle follows the shared
[finding, evidence, and bundle schemas](https://github.com/wahidhendrawan/security-findings)
so one consumer can ingest PagerWesi output alongside other portfolio tools.

The export is read-only, works with the existing audit-only default, does not
call cloud APIs, and does not change exit codes.

## Usage

```bash
# Native bundle from a provider audit
pagerwesi aws --export-security-findings reports/aws-findings.bundle.json

# Unified core-cloud audit; the normal report is written alongside the bundle
pagerwesi all --format json --output reports/unified.json \
  --export-security-findings reports/unified.findings.bundle.json

# Convert a saved JSON report (or an OS script --output file)
pagerwesi report --input findings.json \
  --export-security-findings reports/findings.bundle.json
```

`--export-security-findings` can be combined with `--format`, `--output`,
`--export-oscal`, and the other report options. It is rejected with `--agent`
mode. `pagerwesi report` accepts both `--format json` reports and the bare
finding lists written by the OS scripts.

## What is included

`fail`, `error`, and `manual` results become findings with status `open`. `pass`
and `skip` results are not findings; they are counted in the bundle's
`attributes.filter` and, when available, `attributes.report_summary`.

| PagerWesi `status` | Finding `status` | Included? | Evidence `kind` | Original kept in |
| --- | --- | --- | --- | --- |
| `fail` | `open` | yes | `match` | `attributes.source_status` |
| `error` | `open` | yes | `log` | `attributes.source_status` |
| `manual` | `open` | yes | `log` | `attributes.source_status` |
| `pass` | — | no | — | excluded count + `report_summary` |
| `skip` | — | no | — | excluded count + `report_summary` |

`error` means the check could not be evaluated and `manual` means it needs a
human; both are open items, so they are included rather than silently dropped.
An unknown status or severity is an error (nothing is guessed).

## Field mapping

| PagerWesi field | Shared field |
| --- | --- |
| `control_id` | `identifiers.control_id`, finding ID prefix |
| `title` | `title` |
| `status` | `status` (table above), `attributes.source_status` |
| `severity` | `severity` (validated against the shared five-level scale) |
| `resource` | `asset` (table below) and `evidence.reference` (verbatim) |
| `evidence` | evidence `content`, `summary`, `hash`, `size_bytes`; `summary` falls back to an explicit "no evidence text was recorded" line, with no `content`/`hash`/`size_bytes` |
| `remediation` | `remediation`; omitted when empty |
| `benchmark` | `attributes.benchmark` (also evidence `metadata.benchmark`) |
| `changed`, `planned`, `before`, `after` | `attributes.*` |
| any other key in a mapping input | `attributes.source_extra` (kept, not dropped) |
| report `summary` (or the CLI's computed summary) | `bundle.attributes.report_summary` |
| — | `bundle.attributes.filter` (included/excluded statuses and counts) |
| — | `bundle.attributes.timestamp_source` (`adapter_clock` or `option`) |

A `Finding` object always supplies `benchmark`, `changed`, `planned`, `before`,
and `after`, so those attributes are present for CLI exports. A mapping that
omits a field leaves the corresponding attribute out instead of inventing a
default.

### Asset mapping

| Resource shape | `asset` |
| --- | --- |
| `<path>:<line>` (for example `src/config.py:12`) or `SECRETS-*` file resources | `{type: "file", id: "<path>", location: "line <n>"}` |
| `aws:account:<id>` | `{type: "account", id: "aws:account:<id>"}` |
| `arn:*`, `//*`, `projects/*`, `/projects/*`, `subscriptions/*`, `/subscriptions/*` | `{type: "cloud_resource", id: <verbatim>}` |
| `cluster/*`, `k8s:*` | `{type: "kubernetes_resource", id: <verbatim>}` |
| `host:*` (OS scripts) | `{type: "host", id: <verbatim>}` |
| anything else (`docker:*`, `network:*`, `provider:*`, …) | `{type: "resource", id: <verbatim>}` |

A `SECRETS-*` resource without a file-looking path (for example
`secrets:/tmp/not-a-dir`) is kept as a `resource` rather than guessed as a file.

### Category

`SECRETS-*` controls map to `secret`; every other control maps to
`configuration`. PagerWesi audits cloud, container, Kubernetes, IaC, and network
configuration and compliance controls.

### Timestamps and tool version

PagerWesi JSON reports carry neither a generated-at timestamp nor a tool version,
so the native exporter uses export time for `created_at`, `collected_at`, and
`generated_at`, and records `attributes.timestamp_source` as `adapter_clock`. It
sets `source.version` to the running PagerWesi version.

## IDs and duplicates

IDs are deterministic and readable:

| Record | Format | Hash input |
| --- | --- | --- |
| Finding | `pagerwesi:<control_id>:<12 hex>` | `control_id`, `resource` |
| Evidence | `ev:<16 hex>` | the finding ID |

IDs do not contain timestamps, counters, severity, or evidence text, so
re-scanning the same asset keeps the same identity. A changed resource produces a
new ID, as it should.

When the same control/resource pair appears more than once in one bundle, the
first finding keeps the base ID and later findings get a `:2`, `:3`, … suffix, and
the evidence ID is derived from the final finding ID. This keeps finding and
evidence IDs unique inside the bundle while remaining deterministic for the same
input order. The upstream PagerWesi adapter does not add the suffix; for reports
without duplicate control/resource pairs the native bundle is identical to the
adapter output.

## Validation

The test suite validates bundles against the vendored security-findings v0.1
schemas under [`tests/fixtures/security-findings/`](../tests/fixtures/security-findings/):
each bundle against `bundle.schema.json`, each finding against
`finding.schema.json`, and each evidence record against `evidence.schema.json`.
Tests also check referential integrity (evidence IDs exist, `finding_id` agrees,
every evidence record is referenced, IDs are unique, summary counters match),
deterministic IDs, timestamps, asset mapping, empty evidence, duplicate
control/resource handling, CLI paths for provider audits, `all`, and `report`, and
byte-for-byte parity with the reference adapter output for the fixture report.

## Relationship to the separate adapter

The [security-findings](https://github.com/wahidhendrawan/security-findings)
project ships `adapters/pagerwesi.py`, which maps saved PagerWesi JSON reports to
the same v0.1 format. The native exporter implements the same mapping so you can
produce the bundle in one command without installing the adapter. For reports
without duplicate control/resource pairs, both paths produce the same bundle
contents; the native path additionally records the running tool version and
handles duplicate control/resource pairs with a `:2` suffix.

## Limitations and assumptions

- **Schema v0.1 is pre-1.0.** The shared format may change before 1.0. PagerWesi
  pins the schema version in the bundle (`schema_version: "0.1"`).
- **Only PagerWesi fields are mapped.** Unknown fields are kept in
  `attributes.source_extra`; they are never promoted to shared fields.
- **Limits are enforced, not truncated.** Values longer than the v0.1 limits
  (control ID 128, title 512, resource 1024, evidence/remediation 8192,
  benchmark 256 characters) raise an export error. PagerWesi does not silently
  truncate evidence.
- **No timestamp per finding.** PagerWesi findings carry no collection time, so
  all records use the export time.
- **Human/tool lifecycle is not tracked.** Every included finding is `open`;
  triage, acceptance, closure, and false-positive state belong to the downstream
  system.
- **Fail/error/manual all become `open`.** The original status is preserved in
  `attributes.source_status` so consumers can distinguish a failed check from a
  check that could not be evaluated or needs a human.
- **Pass and skip are not findings.** Use `attributes.filter` and the original
  JSON report for coverage information.
- **Sensitive evidence.** Evidence content is copied verbatim (and hashed); treat
  bundles as sensitive. PagerWesi log redaction does not rewrite evidence text.
- **One bundle per run.** Agent mode, scheduled runs, and multi-account AWS
  audits produce separate bundles; there is no history merge.
