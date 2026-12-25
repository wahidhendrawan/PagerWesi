import base64
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import jsonschema
import pytest

from cloud.control_registry import CONTROL_METADATA
from cloud.core import Finding, Severity, Status
from cloud.coverage import provider_for_control
from cloud.main import main
from cloud.oscal import (
    DEFAULT_PLAN_HREF,
    DEFAULT_SSP_HREF,
    OSCAL_VERSION,
    NoPOAMItemsError,
    OSCALInputError,
    PoamLifecycleItem,
    assessment_plan,
    assessment_results,
    export_oscal,
    export_oscal_plan,
    export_oscal_poam,
    load_evidence_manifest,
    load_poam_lifecycle,
    plan_of_action_and_milestones,
)

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = (
    ROOT / "tests" / "fixtures" / "oscal" / "oscal_assessment-results_schema.json"
)
PLAN_SCHEMA_PATH = (
    ROOT / "tests" / "fixtures" / "oscal" / "oscal_assessment-plan_schema.json"
)
POAM_SCHEMA_PATH = (
    ROOT / "tests" / "fixtures" / "oscal" / "oscal_poam_schema.json"
)
FIXED_TIME = datetime(2026, 12, 24, 10, 30, tzinfo=timezone.utc)
UUID_PATTERN = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[45][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)


def _oscal_schema(schema_path: Path = SCHEMA_PATH) -> dict:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    # Python's re does not support \p{L}/\p{N}; approximate TokenDatatype as ASCII.
    schema["definitions"]["TokenDatatype"]["pattern"] = (
        r"^([A-Za-z]|_)([A-Za-z]|[0-9]|[.\-_])*$"
    )
    return schema


def _validate(document: dict, schema_path: Path = SCHEMA_PATH) -> None:
    errors = sorted(
        jsonschema.Draft7Validator(_oscal_schema(schema_path)).iter_errors(document),
        key=lambda error: list(error.absolute_path),
    )
    assert errors == [], [
        f"{'.'.join(str(part) for part in error.absolute_path)}: {error.message}"
        for error in errors
    ]


def sample_findings() -> list[Finding]:
    return [
        Finding(
            "AWS-S3-001",
            "Account-level S3 public access is blocked",
            Status.FAIL,
            Severity.HIGH,
            "aws:account:123456789012",
            '{"BlockPublicAcls": false}',
            "Enable all four account-level S3 Public Access Block settings.",
        ),
        Finding(
            "AWS-S3-004",
            "Bucket-level public access is blocked",
            Status.PASS,
            Severity.HIGH,
            "arn:aws:s3:::demo",
            '{"BlockPublicAcls": true}',
            "Enable all four bucket-level S3 Public Access Block settings.",
        ),
        Finding(
            "GCP-IAM-002",
            "No user-managed service-account keys",
            Status.ERROR,
            Severity.HIGH,
            "projects/demo",
            "permission denied",
            "Remove user-managed service-account keys.",
        ),
        Finding(
            "GCP-SEC-001",
            "Review Security Command Center posture",
            Status.MANUAL,
            Severity.MEDIUM,
            "projects/demo",
            "organization-level review required",
            "Review Security Command Center posture with the security team.",
        ),
        Finding(
            "LINUX-SSH-001",
            "SSH root login is disabled",
            Status.SKIP,
            Severity.HIGH,
            "host:web1",
            "SSH server is not installed",
            "",
        ),
    ]


def _props(record: dict) -> dict[str, str]:
    return {item["name"]: item["value"] for item in record["props"]}


def _result(document: dict) -> dict:
    return document["assessment-results"]["results"][0]


def _all_uuids(document: dict) -> list[str]:
    assessment = document["assessment-results"]
    result = _result(document)
    values = [assessment["uuid"], result["uuid"]]
    for collection in ("observations", "findings", "risks"):
        for item in result.get(collection, []):
            values.append(item["uuid"])
            for remediation in item.get("remediations", []):
                values.append(remediation["uuid"])
    return values


def _collect_uuids(node: object) -> list[str]:
    if isinstance(node, dict):
        values: list[str] = []
        for key, value in node.items():
            if key == "uuid" and isinstance(value, str):
                values.append(value)
            else:
                values.extend(_collect_uuids(value))
        return values
    if isinstance(node, list):
        values = []
        for item in node:
            values.extend(_collect_uuids(item))
        return values
    return []


def _plan(document: dict) -> dict:
    return document["assessment-plan"]


def _poam(document: dict) -> dict:
    return document["plan-of-action-and-milestones"]


def _registry_controls(provider: str) -> list[str]:
    return sorted(
        control_id
        for control_id in CONTROL_METADATA
        if provider == "all" or provider_for_control(control_id) == provider
    )


def _write_yaml(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    return path


def _write_evidence_fixture(
    tmp_path: Path,
    *,
    content: bytes = b'{"BlockPublicAcls": false}\n',
    signature: bytes = b"detached-signature",
    extra: str = "",
) -> tuple[Path, Path, str]:
    evidence = tmp_path / "evidence" / "aws-s3-001.json"
    evidence.parent.mkdir(parents=True, exist_ok=True)
    evidence.write_bytes(content)
    signature_path = tmp_path / "evidence" / "aws-s3-001.sig"
    signature_path.write_bytes(signature)
    manifest = _write_yaml(
        tmp_path / "evidence.yml",
        f"""version: 1
attachments:
  - control_id: AWS-S3-001
    resource: "aws:account:123456789012"
    title: "S3 public access block response"
    description: "Raw S3 account public access block response"
    path: evidence/aws-s3-001.json
    href: "https://example.test/evidence/aws-s3-001.json"
    media_type: application/json
    signature:
      algorithm: Ed25519
      path: evidence/aws-s3-001.sig
      key_id: "kms://alias/pagerwesi-evidence"
      signed_at: 2026-12-24T10:00:00Z
      signer: "Security team"
{extra}""",
    )
    return manifest, evidence, hashlib.sha256(content).hexdigest()


def _write_lifecycle_fixture(tmp_path: Path, content: str) -> Path:
    return _write_yaml(tmp_path / "lifecycle.yml", content)


def test_oscal_export_validates_against_official_schema():
    document = json.loads(
        export_oscal(sample_findings(), provider="all", generated_at=FIXED_TIME)
    )

    _validate(document)
    assert set(document) == {"assessment-results"}

    assessment = document["assessment-results"]
    metadata = assessment["metadata"]
    assert metadata["oscal-version"] == OSCAL_VERSION == "1.1.3"
    assert metadata["last-modified"] == "2026-12-24T10:30:00Z"
    assert _props(metadata)["pagerwesi-tool"] == "PagerWesi"
    assert _props(metadata)["pagerwesi-provider"] == "all"

    result = _result(document)
    result_props = _props(result)
    assert result_props["pagerwesi-controls-evaluated"] == "4"
    assert result_props["pagerwesi-pass"] == "1"
    assert result_props["pagerwesi-fail"] == "1"
    assert result_props["pagerwesi-error"] == "1"
    assert result_props["pagerwesi-manual"] == "1"
    assert result_props["pagerwesi-skipped"] == "1"
    assert result["start"] == result["end"] == "2026-12-24T10:30:00Z"

    assert len(result["observations"]) == 4
    assert len(result["findings"]) == 4
    assert len(result["risks"]) == 3

    targets = {
        finding["target"]["target-id"]: finding["target"]["status"]
        for finding in result["findings"]
    }
    assert targets == {
        "AWS-S3-001": {"state": "not-satisfied", "reason": "fail"},
        "AWS-S3-004": {"state": "satisfied", "reason": "pass"},
        "GCP-IAM-002": {"state": "not-satisfied", "reason": "other"},
        "GCP-SEC-001": {"state": "not-satisfied", "reason": "other"},
    }

    reviewed = result["reviewed-controls"]["control-selections"][0]["include-controls"]
    assert [item["control-id"] for item in reviewed] == [
        "AWS-S3-001",
        "AWS-S3-004",
        "GCP-IAM-002",
        "GCP-SEC-001",
    ]
    assert "LINUX-SSH-001" not in targets


def test_oscal_references_are_internally_consistent():
    document = json.loads(
        export_oscal(sample_findings(), provider="all", generated_at=FIXED_TIME)
    )
    _validate(document)
    result = _result(document)

    observation_ids = {item["uuid"] for item in result["observations"]}
    risk_ids = {item["uuid"] for item in result["risks"]}
    for finding in result["findings"]:
        related = [item["observation-uuid"] for item in finding["related-observations"]]
        assert related and set(related) <= observation_ids
        if finding["target"]["status"]["state"] == "not-satisfied":
            related_risks = [item["risk-uuid"] for item in finding["related-risks"]]
            assert related_risks and set(related_risks) <= risk_ids
    for risk in result["risks"]:
        related = [item["observation-uuid"] for item in risk["related-observations"]]
        assert related and set(related) <= observation_ids
        assert risk["status"] == "open"
        assert risk["remediations"][0]["lifecycle"] == "recommendation"
    for observation in result["observations"]:
        assert observation["methods"] == ["TEST"]
        assert observation["collected"] == "2026-12-24T10:30:00Z"

    uuids = _all_uuids(document)
    assert len(uuids) == len(set(uuids))
    assert all(UUID_PATTERN.match(value) for value in uuids)


def test_oscal_props_include_framework_mappings_and_target_metadata():
    document = json.loads(
        export_oscal(sample_findings(), provider="all", generated_at=FIXED_TIME)
    )
    _validate(document)
    result = _result(document)
    finding = next(
        item for item in result["findings"] if item["target"]["target-id"] == "AWS-S3-001"
    )
    finding_props = _props(finding)
    assert finding_props["pagerwesi-status"] == "fail"
    assert finding_props["pagerwesi-severity"] == "high"
    assert finding_props["nist-csf"] == "PR.DS"
    assert finding_props["pagerwesi-benchmark"] == "Project baseline v1"

    target_props = _props(finding["target"])
    assert target_props["pagerwesi-apply-behavior"] == "Enables all four settings"
    assert "iso-27001" in target_props


def test_oscal_risk_remediation_omitted_when_finding_has_no_remediation():
    finding = Finding(
        "AWS-S3-002",
        "Reject public ACL grants",
        Status.FAIL,
        Severity.HIGH,
        "arn:aws:s3:::demo",
        "public ACL present",
        "",
    )
    document = json.loads(
        export_oscal([finding], provider="aws", generated_at=FIXED_TIME)
    )
    _validate(document)
    risk = _result(document)["risks"][0]
    assert "remediations" not in risk


def test_oscal_import_ap_default_and_override():
    default = json.loads(
        export_oscal(sample_findings()[:2], provider="aws", generated_at=FIXED_TIME)
    )
    _validate(default)
    assert default["assessment-results"]["import-ap"]["href"] == (
        DEFAULT_PLAN_HREF.format(provider="aws")
    )

    override = json.loads(
        export_oscal(
            sample_findings()[:2],
            provider="aws",
            plan_href="https://example.test/oscal/assessment-plan.json",
            generated_at=FIXED_TIME,
        )
    )
    _validate(override)
    assert override["assessment-results"]["import-ap"]["href"] == (
        "https://example.test/oscal/assessment-plan.json"
    )


def test_oscal_provider_inference():
    aws_only = [
        Finding(
            "AWS-S3-001",
            "Account-level S3 public access is blocked",
            Status.PASS,
            Severity.HIGH,
            "aws:account:123456789012",
            "enabled",
        )
    ]
    assert assessment_results(aws_only, generated_at=FIXED_TIME)["metadata"]["title"] == (
        "PagerWesi assessment results (aws)"
    )
    mixed = assessment_results(sample_findings(), generated_at=FIXED_TIME)
    assert mixed["metadata"]["title"] == "PagerWesi assessment results (all)"
    empty = assessment_results([], generated_at=FIXED_TIME)
    assert empty["metadata"]["title"] == "PagerWesi assessment results (unknown)"


def test_oscal_export_is_deterministic_for_same_inputs():
    first = export_oscal(sample_findings(), provider="all", generated_at=FIXED_TIME)
    second = export_oscal(sample_findings(), provider="all", generated_at=FIXED_TIME)
    assert first == second

    later = export_oscal(
        sample_findings(),
        provider="all",
        generated_at=datetime(2026, 12, 25, 10, 30, tzinfo=timezone.utc),
    )
    first_doc = json.loads(first)
    later_doc = json.loads(later)
    assert first_doc["assessment-results"]["uuid"] != later_doc["assessment-results"]["uuid"]
    first_finding_ids = [
        item["uuid"] for item in _result(first_doc)["findings"]
    ]
    later_finding_ids = [
        item["uuid"] for item in _result(later_doc)["findings"]
    ]
    assert first_finding_ids == later_finding_ids


def test_oscal_duplicate_control_resource_gets_unique_uuids():
    duplicate = Finding(
        "AWS-S3-004",
        "Bucket-level public access is blocked",
        Status.FAIL,
        Severity.HIGH,
        "arn:aws:s3:::demo",
        "public access enabled",
        "Enable all four bucket-level settings.",
    )
    document = json.loads(
        export_oscal([duplicate, duplicate], provider="aws", generated_at=FIXED_TIME)
    )
    _validate(document)
    uuids = _all_uuids(document)
    assert len(uuids) == len(set(uuids))
    assert len(_result(document)["findings"]) == 2


@pytest.mark.parametrize("findings", [[], [sample_findings()[-1]]])
def test_oscal_empty_or_skip_only_findings_are_valid(findings):
    document = json.loads(
        export_oscal(findings, provider="aws", generated_at=FIXED_TIME)
    )
    _validate(document)
    result = _result(document)
    assert "observations" not in result
    assert "findings" not in result
    assert "risks" not in result
    assert "include-controls" not in result["reviewed-controls"]["control-selections"][0]
    assert "No controls" in result["reviewed-controls"]["description"]


def test_oscal_normalizes_whitespace_in_strings():
    finding = Finding(
        "AWS-S3-001",
        "  Account-level   S3 public access\nis blocked  ",
        Status.FAIL,
        Severity.HIGH,
        "aws:account:123456789012",
        '{"BlockPublicAcls": false,\n "RestrictPublicBuckets": false}',
        "Enable all four settings.\nThen re-run the audit.",
    )
    document = json.loads(
        export_oscal([finding], provider="aws", generated_at=FIXED_TIME)
    )
    _validate(document)
    result = _result(document)
    observation = result["observations"][0]
    assert "\n" not in observation["description"]
    assert "  " not in observation["description"]
    assert result["risks"][0]["remediations"][0]["description"] == (
        "Enable all four settings. Then re-run the audit."
    )


def test_oscal_rejects_unsupported_status():
    broken = {
        "control_id": "AWS-S3-001",
        "title": "broken",
        "status": "bogus",
        "severity": "high",
        "resource": "r",
        "evidence": "e",
    }
    with pytest.raises(ValueError, match="Unsupported finding status"):
        assessment_results([broken], generated_at=FIXED_TIME)


def test_export_oscal_cli_for_report_command(tmp_path):
    report = tmp_path / "findings.json"
    report.write_text(
        json.dumps(
            [
                finding.to_dict() for finding in sample_findings()
            ]
        ),
        encoding="utf-8",
    )
    output = tmp_path / "evidence" / "oscal.json"
    assert (
        main(
            [
                "report",
                "--input",
                str(report),
                "--export-oscal",
                str(output),
                "--oscal-plan-href",
                "https://example.test/plan.json",
            ]
        )
        == 2
    )
    document = json.loads(output.read_text(encoding="utf-8"))
    _validate(document)
    assert _props(_result(document))["pagerwesi-provider"] == "all"
    assert document["assessment-results"]["import-ap"]["href"] == (
        "https://example.test/plan.json"
    )


def test_export_oscal_cli_for_provider(tmp_path, capsys):
    module = MagicMock()
    module.CONTROL_IDS = {"AWS-S3-001"}
    module.run_audit.return_value = [
        Finding(
            "AWS-S3-001",
            "Account-level S3 public access is blocked",
            Status.FAIL,
            Severity.HIGH,
            "aws:account:123456789012",
            '{"BlockPublicAcls": false}',
            "Enable all four settings.",
        )
    ]
    output = tmp_path / "aws-oscal.json"
    with patch("cloud.main.load_provider", return_value=module):
        assert main(["aws", "--format", "json", "--export-oscal", str(output)]) == 1
    capsys.readouterr()
    document = json.loads(output.read_text(encoding="utf-8"))
    _validate(document)
    assert document["assessment-results"]["metadata"]["title"] == (
        "PagerWesi assessment results (aws)"
    )
    assert document["assessment-results"]["import-ap"]["href"] == (
        DEFAULT_PLAN_HREF.format(provider="aws")
    )


def test_export_oscal_cli_for_all_provider(tmp_path):
    modules = {}
    for provider in ("aws", "azure", "gcp", "k8s"):
        module = MagicMock()
        module.run_audit.return_value = [
            Finding(
                "AWS-S3-001",
                "Account-level S3 public access is blocked",
                Status.PASS,
                Severity.HIGH,
                "aws:account:123456789012",
                "enabled",
            )
        ]
        modules[provider] = module

    output = tmp_path / "all-oscal.json"
    with patch("cloud.main.load_provider", side_effect=lambda name: modules[name]):
        assert main(["all", "--format", "json", "--export-oscal", str(output)]) == 0
    document = json.loads(output.read_text(encoding="utf-8"))
    _validate(document)
    assert document["assessment-results"]["metadata"]["title"] == (
        "PagerWesi assessment results (all)"
    )
    assert len(_result(document)["findings"]) == 4


def test_export_oscal_cli_rejected_in_agent_mode(tmp_path, capsys):
    assert main(["aws", "--agent", "--export-oscal", str(tmp_path / "oscal.json")]) == 2
    assert "--agent" in capsys.readouterr().err


def test_oscal_plan_validates_against_official_schema():
    document = json.loads(
        export_oscal_plan(sample_findings(), provider="all", generated_at=FIXED_TIME)
    )

    _validate(document, PLAN_SCHEMA_PATH)
    assert set(document) == {"assessment-plan"}
    plan = _plan(document)
    metadata = plan["metadata"]
    assert metadata["oscal-version"] == OSCAL_VERSION == "1.1.3"
    assert metadata["last-modified"] == "2026-12-24T10:30:00Z"
    assert metadata["title"] == "PagerWesi assessment plan (all)"
    metadata_props = _props(metadata)
    assert metadata_props["pagerwesi-tool"] == "PagerWesi"
    assert metadata_props["pagerwesi-provider"] == "all"
    assert metadata_props["pagerwesi-planned-controls"] == str(len(CONTROL_METADATA))
    assert metadata_props["pagerwesi-observed-controls"] == "5"
    assert metadata_props["pagerwesi-plan-scope"] == "registry"

    assert plan["import-ssp"]["href"] == DEFAULT_SSP_HREF.format(provider="all")
    reviewed = plan["reviewed-controls"]["control-selections"][0]["include-controls"]
    assert [item["control-id"] for item in reviewed] == _registry_controls("all")

    platforms = plan["assessment-assets"]["assessment-platforms"]
    assert len(platforms) == 1
    assert platforms[0]["title"] == "PagerWesi"
    assert _props(platforms[0])["pagerwesi-tool-version"] == "0.10.1"
    assert UUID_PATTERN.match(platforms[0]["uuid"])

    assert len(plan["tasks"]) == len(CONTROL_METADATA)
    tasks = {_props(task)["pagerwesi-control-id"]: task for task in plan["tasks"]}
    assert sorted(tasks) == [item["control-id"] for item in reviewed]
    s3_task = tasks["AWS-S3-001"]
    assert s3_task["type"] == "action"
    assert s3_task["title"].startswith("Assess AWS-S3-001:")
    assert "AWS-S3-001" in s3_task["description"]
    assert _props(s3_task)["pagerwesi-apply-behavior"] == "Enables all four settings"
    assert _props(s3_task)["nist-csf"] == "PR.DS"
    assert "iso-27001" in _props(s3_task)
    assert _props(s3_task)["pagerwesi-observed"] == "true"
    registry_only = tasks["AWS-S3-002"]
    assert _props(registry_only)["pagerwesi-observed"] == "false"
    assert registry_only["title"].startswith("Assess AWS-S3-002:")
    assert _props(registry_only)["pagerwesi-apply-behavior"] == "Report only"

    uuids = _collect_uuids(document)
    assert len(uuids) == len(set(uuids))
    assert all(UUID_PATTERN.match(value) for value in uuids)


def test_oscal_plan_empty_and_skip_only_findings_are_valid():
    empty_findings = json.loads(
        export_oscal_plan(
            [], provider="aws", generated_at=FIXED_TIME, scope="findings"
        )
    )
    _validate(empty_findings, PLAN_SCHEMA_PATH)
    plan = _plan(empty_findings)
    assert plan["metadata"]["title"] == "PagerWesi assessment plan (aws)"
    assert _props(plan["metadata"])["pagerwesi-planned-controls"] == "0"
    assert _props(plan["metadata"])["pagerwesi-plan-scope"] == "findings"
    assert "include-controls" not in plan["reviewed-controls"]["control-selections"][0]
    assert "tasks" not in plan

    empty_registry = json.loads(
        export_oscal_plan([], provider="aws", generated_at=FIXED_TIME)
    )
    _validate(empty_registry, PLAN_SCHEMA_PATH)
    registry_plan = _plan(empty_registry)
    aws_controls = _registry_controls("aws")
    assert _props(registry_plan["metadata"])["pagerwesi-planned-controls"] == str(
        len(aws_controls)
    )
    assert _props(registry_plan["metadata"])["pagerwesi-plan-scope"] == "registry"
    assert [
        item["control-id"]
        for item in registry_plan["reviewed-controls"]["control-selections"][0][
            "include-controls"
        ]
    ] == aws_controls
    assert len(registry_plan["tasks"]) == len(aws_controls)
    assert all(
        _props(task)["pagerwesi-observed"] == "false"
        for task in registry_plan["tasks"]
    )

    skipped = json.loads(
        export_oscal_plan(
            [sample_findings()[-1]],
            provider="aws",
            generated_at=FIXED_TIME,
            scope="findings",
        )
    )
    _validate(skipped, PLAN_SCHEMA_PATH)
    assert _props(_plan(skipped)["metadata"])["pagerwesi-planned-controls"] == "1"
    assert _plan(skipped)["tasks"][0]["title"].startswith("Assess LINUX-SSH-001:")
    assert _props(_plan(skipped)["tasks"][0])["pagerwesi-observed"] == "true"

    skipped_registry = json.loads(
        export_oscal_plan(
            [sample_findings()[-1]], provider="aws", generated_at=FIXED_TIME
        )
    )
    _validate(skipped_registry, PLAN_SCHEMA_PATH)
    assert _props(_plan(skipped_registry)["metadata"])[
        "pagerwesi-planned-controls"
    ] == str(len(aws_controls) + 1)
    assert _props(_plan(skipped_registry)["metadata"])[
        "pagerwesi-observed-controls"
    ] == "1"


def test_oscal_plan_scope_registry_findings_explicit_and_custom():
    aws_only = [
        Finding(
            "AWS-S3-001",
            "Account-level S3 public access is blocked",
            Status.PASS,
            Severity.HIGH,
            "aws:account:123456789012",
            "enabled",
        )
    ]
    registry = assessment_plan(aws_only, provider="aws", generated_at=FIXED_TIME)
    assert _props(registry["metadata"])["pagerwesi-plan-scope"] == "registry"
    assert _props(registry["metadata"])["pagerwesi-planned-controls"] == str(
        len(_registry_controls("aws"))
    )

    findings_only = assessment_plan(
        aws_only,
        provider="aws",
        generated_at=FIXED_TIME,
        scope="findings",
    )
    assert _props(findings_only["metadata"])["pagerwesi-plan-scope"] == "findings"
    assert [
        item["control-id"]
        for item in findings_only["reviewed-controls"]["control-selections"][0][
            "include-controls"
        ]
    ] == ["AWS-S3-001"]

    explicit = assessment_plan(
        aws_only,
        provider="aws",
        generated_at=FIXED_TIME,
        planned_controls=["AWS-S3-001", "AWS-S3-002"],
    )
    assert _props(explicit["metadata"])["pagerwesi-plan-scope"] == "explicit"
    assert [
        item["control-id"]
        for item in explicit["reviewed-controls"]["control-selections"][0][
            "include-controls"
        ]
    ] == ["AWS-S3-001", "AWS-S3-002"]
    tasks = {_props(task)["pagerwesi-control-id"]: task for task in explicit["tasks"]}
    assert _props(tasks["AWS-S3-001"])["pagerwesi-observed"] == "true"
    assert _props(tasks["AWS-S3-002"])["pagerwesi-observed"] == "false"

    custom = Finding(
        "CUSTOM-001",
        "Manual review required",
        Status.FAIL,
        Severity.LOW,
        "host:web1",
        "review required",
        benchmark="Custom baseline",
    )
    with_custom = assessment_plan(
        [custom], provider="aws", generated_at=FIXED_TIME, scope="findings"
    )
    assert [
        item["control-id"]
        for item in with_custom["reviewed-controls"]["control-selections"][0][
            "include-controls"
        ]
    ] == ["CUSTOM-001"]
    unknown = assessment_plan([custom], generated_at=FIXED_TIME)
    assert _props(unknown["metadata"])["pagerwesi-plan-scope"] == "registry"
    assert _props(unknown["metadata"])["pagerwesi-planned-controls"] == "1"


def test_oscal_plan_scope_changes_document_uuid():
    findings = sample_findings()
    registry = assessment_plan(findings, provider="all", generated_at=FIXED_TIME)
    findings_only = assessment_plan(
        findings, provider="all", generated_at=FIXED_TIME, scope="findings"
    )
    assert registry["uuid"] != findings_only["uuid"]
    task_ids = {
        _props(task)["pagerwesi-control-id"]: task["uuid"]
        for task in registry["tasks"]
    }
    assert [
        task["uuid"] for task in findings_only["tasks"]
    ] == [task_ids[_props(task)["pagerwesi-control-id"]] for task in findings_only["tasks"]]


def test_oscal_plan_ssp_href_and_stable_task_identity():
    first = json.loads(
        export_oscal_plan(
            sample_findings(),
            provider="all",
            ssp_href="https://example.test/ssp.json",
            generated_at=FIXED_TIME,
        )
    )
    later = json.loads(
        export_oscal_plan(
            sample_findings(),
            provider="all",
            ssp_href="https://example.test/ssp.json",
            generated_at=datetime(2026, 12, 25, 10, 30, tzinfo=timezone.utc),
        )
    )
    _validate(first, PLAN_SCHEMA_PATH)
    _validate(later, PLAN_SCHEMA_PATH)
    assert _plan(first)["import-ssp"]["href"] == "https://example.test/ssp.json"
    assert _plan(first)["uuid"] != _plan(later)["uuid"]
    assert [task["uuid"] for task in _plan(first)["tasks"]] == [
        task["uuid"] for task in _plan(later)["tasks"]
    ]
    first_platform = _plan(first)["assessment-assets"]["assessment-platforms"][0]
    later_platform = _plan(later)["assessment-assets"]["assessment-platforms"][0]
    assert first_platform["uuid"] == later_platform["uuid"]


def test_oscal_plan_provider_inference():
    aws_only = [
        Finding(
            "AWS-S3-001",
            "Account-level S3 public access is blocked",
            Status.PASS,
            Severity.HIGH,
            "aws:account:123456789012",
            "enabled",
        )
    ]
    plan = assessment_plan(aws_only, generated_at=FIXED_TIME)
    assert plan["metadata"]["title"] == "PagerWesi assessment plan (aws)"
    assert plan["import-ssp"]["href"] == DEFAULT_SSP_HREF.format(provider="aws")


def test_oscal_poam_validates_against_official_schema():
    document = json.loads(
        export_oscal_poam(sample_findings(), provider="all", generated_at=FIXED_TIME)
    )

    _validate(document, POAM_SCHEMA_PATH)
    assert set(document) == {"plan-of-action-and-milestones"}
    poam = _poam(document)
    metadata = poam["metadata"]
    assert metadata["oscal-version"] == OSCAL_VERSION == "1.1.3"
    assert metadata["last-modified"] == "2026-12-24T10:30:00Z"
    assert metadata["title"] == "PagerWesi plan of action and milestones (all)"
    metadata_props = _props(metadata)
    assert metadata_props["pagerwesi-tool"] == "PagerWesi"
    assert metadata_props["pagerwesi-provider"] == "all"
    assert metadata_props["pagerwesi-poam-items"] == "3"
    assert metadata_props["pagerwesi-fail"] == "1"
    assert metadata_props["pagerwesi-error"] == "1"
    assert metadata_props["pagerwesi-manual"] == "1"
    assert metadata_props["pagerwesi-skipped"] == "1"

    assert poam["import-ssp"]["href"] == DEFAULT_SSP_HREF.format(provider="all")
    assert len(poam["observations"]) == 3
    assert len(poam["findings"]) == 3
    assert len(poam["risks"]) == 3
    assert len(poam["poam-items"]) == 3

    finding_ids = {finding["uuid"] for finding in poam["findings"]}
    observation_ids = {item["uuid"] for item in poam["observations"]}
    risk_ids = {risk["uuid"] for risk in poam["risks"]}
    platform = poam["local-definitions"]["assessment-assets"][
        "assessment-platforms"
    ][0]
    assert platform["title"] == "PagerWesi"

    item_controls = []
    for item in poam["poam-items"]:
        props = _props(item)
        item_controls.append(props["pagerwesi-control-id"])
        related_findings = [
            ref["finding-uuid"] for ref in item["related-findings"]
        ]
        related_observations = [
            ref["observation-uuid"] for ref in item["related-observations"]
        ]
        related_risks = [ref["risk-uuid"] for ref in item["related-risks"]]
        assert set(related_findings) <= finding_ids
        assert set(related_observations) <= observation_ids
        assert set(related_risks) <= risk_ids
        actor = item["origins"][0]["actors"][0]
        assert actor == {
            "type": "assessment-platform",
            "actor-uuid": platform["uuid"],
        }
        assert item["description"]
        assert item["title"].startswith(f"{props['pagerwesi-control-id']}:")
    assert item_controls == ["AWS-S3-001", "GCP-IAM-002", "GCP-SEC-001"]

    failed = poam["poam-items"][0]
    assert "FAIL finding" in failed["description"]
    assert "Evidence: " in failed["description"]
    assert _props(failed)["pagerwesi-severity"] == "high"

    uuids = _collect_uuids(document)
    assert len(uuids) == len(set(uuids))
    assert all(UUID_PATTERN.match(value) for value in uuids)


def test_oscal_poam_refs_share_uuids_with_assessment_results():
    results = json.loads(
        export_oscal(sample_findings(), provider="all", generated_at=FIXED_TIME)
    )
    poam = json.loads(
        export_oscal_poam(sample_findings(), provider="all", generated_at=FIXED_TIME)
    )
    _validate(results)
    _validate(poam, POAM_SCHEMA_PATH)
    result = _result(results)
    result_findings = {
        item["uuid"]: item
        for item in result["findings"]
        if item["target"]["status"]["state"] == "not-satisfied"
    }
    open_observation_uuids = {
        ref["observation-uuid"]
        for item in result_findings.values()
        for ref in item["related-observations"]
    }
    result_observations = {
        item["uuid"]: item
        for item in result["observations"]
        if item["uuid"] in open_observation_uuids
    }
    result_risks = {item["uuid"]: item for item in result["risks"]}

    assert {item["uuid"] for item in _poam(poam)["findings"]} == set(result_findings)
    assert {item["uuid"] for item in _poam(poam)["observations"]} == set(
        result_observations
    )
    assert {item["uuid"] for item in _poam(poam)["risks"]} == set(result_risks)
    for finding in _poam(poam)["findings"]:
        assert finding == result_findings[finding["uuid"]]
    for observation in _poam(poam)["observations"]:
        assert observation == result_observations[observation["uuid"]]
    for risk in _poam(poam)["risks"]:
        assert risk == result_risks[risk["uuid"]]
    content_controls = {
        _props(item)["pagerwesi-control-id"] for item in _poam(poam)["findings"]
    }
    assert content_controls == {"AWS-S3-001", "GCP-IAM-002", "GCP-SEC-001"}


def test_oscal_poam_requires_at_least_one_open_item():
    with pytest.raises(NoPOAMItemsError, match="no non-satisfied findings"):
        plan_of_action_and_milestones(
            sample_findings()[1:2], provider="aws", generated_at=FIXED_TIME
        )
    with pytest.raises(NoPOAMItemsError, match="no non-satisfied findings"):
        plan_of_action_and_milestones([], provider="aws", generated_at=FIXED_TIME)


def test_oscal_poam_is_deterministic_and_ssp_override():
    first = export_oscal_poam(
        sample_findings(), provider="all", generated_at=FIXED_TIME
    )
    second = export_oscal_poam(
        sample_findings(), provider="all", generated_at=FIXED_TIME
    )
    assert first == second

    later = json.loads(
        export_oscal_poam(
            sample_findings(),
            provider="all",
            ssp_href="https://example.test/ssp.json",
            generated_at=datetime(2026, 12, 25, 10, 30, tzinfo=timezone.utc),
        )
    )
    first_doc = json.loads(first)
    assert _poam(first_doc)["uuid"] != _poam(later)["uuid"]
    assert _poam(later)["import-ssp"]["href"] == "https://example.test/ssp.json"
    assert [item["uuid"] for item in _poam(first_doc)["poam-items"]] == [
        item["uuid"] for item in _poam(later)["poam-items"]
    ]
    assert [item["uuid"] for item in _poam(first_doc)["findings"]] == [
        item["uuid"] for item in _poam(later)["findings"]
    ]
    assert _poam(first_doc)["poam-items"][0]["uuid"] == _collect_uuids(
        _poam(first_doc)["poam-items"][0]
    )[0]


def test_export_oscal_cli_writes_results_plan_and_poam_for_report(tmp_path):
    report = tmp_path / "findings.json"
    report.write_text(
        json.dumps([finding.to_dict() for finding in sample_findings()]),
        encoding="utf-8",
    )
    results_path = tmp_path / "evidence" / "results.json"
    plan_path = tmp_path / "evidence" / "plan.json"
    poam_path = tmp_path / "evidence" / "poam.json"
    assert (
        main(
            [
                "report",
                "--input",
                str(report),
                "--export-oscal",
                str(results_path),
                "--export-oscal-plan",
                str(plan_path),
                "--export-oscal-poam",
                str(poam_path),
                "--oscal-plan-href",
                "https://example.test/plan.json",
                "--oscal-ssp-href",
                "https://example.test/ssp.json",
            ]
        )
        == 2
    )
    results = json.loads(results_path.read_text(encoding="utf-8"))
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    poam = json.loads(poam_path.read_text(encoding="utf-8"))
    _validate(results)
    _validate(plan, PLAN_SCHEMA_PATH)
    _validate(poam, POAM_SCHEMA_PATH)
    assert results["assessment-results"]["import-ap"]["href"] == (
        "https://example.test/plan.json"
    )
    assert _plan(plan)["import-ssp"]["href"] == "https://example.test/ssp.json"
    assert _poam(poam)["import-ssp"]["href"] == "https://example.test/ssp.json"
    assert _props(_result(results))["pagerwesi-provider"] == "all"
    assert _props(plan["assessment-plan"]["metadata"])["pagerwesi-provider"] == "all"
    assert _props(poam["plan-of-action-and-milestones"]["metadata"])[
        "pagerwesi-provider"
    ] == "all"


def test_export_oscal_cli_writes_plan_and_poam_for_provider(tmp_path, capsys):
    module = MagicMock()
    module.CONTROL_IDS = {"AWS-S3-001"}
    module.run_audit.return_value = [
        Finding(
            "AWS-S3-001",
            "Account-level S3 public access is blocked",
            Status.FAIL,
            Severity.HIGH,
            "aws:account:123456789012",
            '{"BlockPublicAcls": false}',
            "Enable all four settings.",
        )
    ]
    plan_path = tmp_path / "plan.json"
    poam_path = tmp_path / "poam.json"
    results_path = tmp_path / "results.json"
    with patch("cloud.main.load_provider", return_value=module):
        assert (
            main(
                [
                    "aws",
                    "--format",
                    "json",
                    "--export-oscal",
                    str(results_path),
                    "--export-oscal-plan",
                    str(plan_path),
                    "--export-oscal-poam",
                    str(poam_path),
                ]
            )
            == 1
        )
    capsys.readouterr()
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    poam = json.loads(poam_path.read_text(encoding="utf-8"))
    results = json.loads(results_path.read_text(encoding="utf-8"))
    _validate(plan, PLAN_SCHEMA_PATH)
    _validate(poam, POAM_SCHEMA_PATH)
    assert _plan(plan)["metadata"]["title"] == "PagerWesi assessment plan (aws)"
    assert [
        item["control-id"]
        for item in _plan(plan)["reviewed-controls"]["control-selections"][0][
            "include-controls"
        ]
    ] == _registry_controls("aws")
    assert _props(_plan(plan)["metadata"])["pagerwesi-plan-scope"] == "registry"
    assert (
        results["assessment-results"]["import-ap"]["href"] == "plan.json"
    )
    assert _poam(poam)["metadata"]["title"] == (
        "PagerWesi plan of action and milestones (aws)"
    )
    item = _poam(poam)["poam-items"][0]
    assert "FAIL finding" in item["description"]


def test_export_oscal_cli_skips_poam_when_no_open_findings(tmp_path, capsys):
    finding = Finding(
        "AWS-S3-001",
        "Account-level S3 public access is blocked",
        Status.PASS,
        Severity.HIGH,
        "aws:account:123456789012",
        "enabled",
    )
    module = MagicMock()
    module.CONTROL_IDS = {"AWS-S3-001"}
    module.run_audit.return_value = [finding]
    plan_path = tmp_path / "plan.json"
    poam_path = tmp_path / "poam.json"
    with patch("cloud.main.load_provider", return_value=module):
        assert (
            main(
                [
                    "aws",
                    "--format",
                    "json",
                    "--export-oscal-plan",
                    str(plan_path),
                    "--export-oscal-poam",
                    str(poam_path),
                ]
            )
            == 0
        )
    captured = capsys.readouterr()
    assert "OSCAL POA&M not written" in captured.err
    assert plan_path.exists()
    assert not poam_path.exists()
    _validate(json.loads(plan_path.read_text(encoding="utf-8")), PLAN_SCHEMA_PATH)


@pytest.mark.parametrize(
    "flag",
    [
        "--export-oscal-plan",
        "--export-oscal-poam",
        "--export-security-findings",
    ],
)
def test_new_exports_cli_rejected_in_agent_mode(tmp_path, capsys, flag):
    assert main(["aws", "--agent", flag, str(tmp_path / "export.json")]) == 2
    assert "--agent" in capsys.readouterr().err


def test_oscal_poam_maps_manual_and_error_findings_without_evidence():
    findings = [
        Finding(
            "CUSTOM-001",
            "Manual review required",
            Status.MANUAL,
            Severity.LOW,
            "host:web1",
            "",
            "",
            benchmark="Custom baseline",
        ),
        Finding(
            "CUSTOM-002",
            "Check could not run",
            Status.ERROR,
            Severity.MEDIUM,
            "host:web2",
            "",
            "Grant read access and re-run.",
            benchmark="Custom baseline",
        ),
    ]
    document = json.loads(
        export_oscal_poam(findings, provider="custom", generated_at=FIXED_TIME)
    )
    _validate(document, POAM_SCHEMA_PATH)
    poam = _poam(document)
    assert len(poam["poam-items"]) == 2
    for item in poam["poam-items"]:
        assert "Evidence" not in item["description"]
        assert item["description"].startswith(("MANUAL finding", "ERROR finding"))
    assert "remediations" not in poam["risks"][0]
    remediation = poam["risks"][1]["remediations"][0]
    assert remediation["lifecycle"] == "recommendation"
    assert remediation["description"] == "Grant read access and re-run."
    assert _props(poam["poam-items"][0])["pagerwesi-benchmark"] == "Custom baseline"


LIFECYCLE_YAML = """version: 1
items:
  - control_id: AWS-S3-001
    resource: "aws:account:123456789012"
    status: remediating
    deadline: 2027-02-15T00:00:00Z
    owner: "Platform team"
    milestones:
      - title: Enable account-level S3 public access block
        description: Apply all four settings.
        due_date: 2027-01-15T00:00:00Z
        status: in-progress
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
    deadline: 2027-01-31T00:00:00Z
    owner: "Platform team"
    milestones:
      - title: Enable bucket-level S3 public access block
        due_date: 2027-01-15T00:00:00Z
        status: completed
        completed_at: 2027-01-14T09:00:00Z
    history:
      - at: 2027-01-05T08:00:00Z
        status: investigating
        note: "Assigned to platform team"
    closure:
      closed_at: 2027-01-20T10:00:00Z
      reason: "Retest passed; bucket block public access enabled"
      evidence: "https://example.test/retests/43"
      verified_by: "Security team"
  - control_id: GCP-IAM-002
    resource: "projects/demo"
    status: deviation-requested
    deadline: 2027-03-01T00:00:00Z
    owner: "Cloud team"
"""


def test_evidence_manifest_attaches_back_matter_hash_and_signature(tmp_path):
    manifest_path, evidence_path, expected_sha = _write_evidence_fixture(tmp_path)
    manifest = load_evidence_manifest(manifest_path)
    assert len(manifest.attachments) == 1
    attachment = manifest.attachments[0]
    assert attachment.control_id == "AWS-S3-001"
    assert attachment.resource == "aws:account:123456789012"
    assert attachment.occurrence == 1
    assert attachment.sha256 == expected_sha
    assert attachment.size == evidence_path.stat().st_size
    assert attachment.content == evidence_path.read_bytes()
    assert attachment.filename == "aws-s3-001.json"
    assert attachment.href == "https://example.test/evidence/aws-s3-001.json"
    assert attachment.signature is not None
    assert attachment.signature.algorithm == "Ed25519"
    assert base64.b64decode(attachment.signature.value) == b"detached-signature"
    assert attachment.signature.signed_at == "2026-12-24T10:00:00Z"

    document = json.loads(
        export_oscal(
            sample_findings(),
            provider="all",
            generated_at=FIXED_TIME,
            evidence_manifest=manifest,
        )
    )
    _validate(document)
    assessment = document["assessment-results"]
    resources = assessment["back-matter"]["resources"]
    assert len(resources) == 1
    resource = resources[0]
    resource_props = _props(resource)
    assert resource_props["pagerwesi-evidence-control-id"] == "AWS-S3-001"
    assert resource_props["pagerwesi-evidence-resource"] == "aws:account:123456789012"
    assert resource_props["pagerwesi-evidence-sha256"] == expected_sha
    assert resource_props["pagerwesi-evidence-size"] == str(
        evidence_path.stat().st_size
    )
    assert resource_props["pagerwesi-evidence-media-type"] == "application/json"
    assert resource_props["pagerwesi-signature-algorithm"] == "Ed25519"
    assert resource_props["pagerwesi-signature-value"] == attachment.signature.value
    assert resource_props["pagerwesi-signature-key-id"] == (
        "kms://alias/pagerwesi-evidence"
    )
    assert resource_props["pagerwesi-signature-signer"] == "Security team"
    assert base64.b64decode(resource["base64"]["value"]) == evidence_path.read_bytes()
    assert resource["base64"]["filename"] == "aws-s3-001.json"
    assert resource["base64"]["media-type"] == "application/json"
    assert resource["rlinks"] == [
        {
            "href": "https://example.test/evidence/aws-s3-001.json",
            "media-type": "application/json",
            "hashes": [{"algorithm": "SHA-256", "value": expected_sha}],
        }
    ]

    result = _result(document)
    observation = next(
        item
        for item in result["observations"]
        if _props(item)["pagerwesi-control-id"] == "AWS-S3-001"
    )
    assert _props(observation)["pagerwesi-evidence-text-sha256"] == hashlib.sha256(
        sample_findings()[0].evidence.encode("utf-8")
    ).hexdigest()
    relevant = observation["relevant-evidence"]
    assert len(relevant) == 1
    assert relevant[0]["href"] == f"#{resource['uuid']}"
    assert relevant[0]["description"] == "Raw S3 account public access block response"
    assert _props(relevant[0])["pagerwesi-evidence-sha256"] == expected_sha
    assert _props(relevant[0])["pagerwesi-signature-algorithm"] == "Ed25519"
    other = next(
        item
        for item in result["observations"]
        if _props(item)["pagerwesi-control-id"] == "AWS-S3-004"
    )
    assert "relevant-evidence" not in other

    poam = json.loads(
        export_oscal_poam(
            sample_findings(),
            provider="all",
            generated_at=FIXED_TIME,
            evidence_manifest=manifest,
        )
    )
    _validate(poam, POAM_SCHEMA_PATH)
    poam_document = _poam(poam)
    assert poam_document["back-matter"]["resources"][0]["uuid"] == resource["uuid"]
    poam_observation = next(
        item
        for item in poam_document["observations"]
        if _props(item)["pagerwesi-control-id"] == "AWS-S3-001"
    )
    assert poam_observation["relevant-evidence"] == relevant

    again = json.loads(
        export_oscal(
            sample_findings(),
            provider="all",
            generated_at=FIXED_TIME,
            evidence_manifest=manifest,
        )
    )
    assert again == document
    without_evidence = json.loads(
        export_oscal(sample_findings(), provider="all", generated_at=FIXED_TIME)
    )
    assert document["assessment-results"]["uuid"] != (
        without_evidence["assessment-results"]["uuid"]
    )
    assert _result(without_evidence)["observations"][0]["props"] == (
        _result(document)["observations"][0]["props"]
    )


def test_evidence_manifest_href_only_and_inline_signature(tmp_path):
    external_hash = hashlib.sha256(b"external evidence").hexdigest()
    manifest_path = _write_yaml(
        tmp_path / "evidence.yml",
        f"""version: 1
attachments:
  - control_id: GCP-IAM-002
    resource: "projects/demo"
    description: "Cloud IAM key inventory"
    href: "https://example.test/evidence/gcp-iam.json"
    media_type: application/json
    sha256: "{external_hash}"
    signature:
      algorithm: RS256
      value: c2ln
      key_id: "key-1"
      signed_at: 2026-12-24T09:00:00Z
  - control_id: GCP-SEC-001
    resource: "projects/demo"
    href: "https://example.test/evidence/gcp-scc.json"
""",
    )
    manifest = load_evidence_manifest(manifest_path)
    assert len(manifest.attachments) == 2
    first, second = manifest.attachments
    assert first.content is None and first.size is None
    assert first.sha256 == external_hash
    assert first.signature is not None and first.signature.value == "c2ln"
    assert first.signature.signed_at == "2026-12-24T09:00:00Z"
    assert second.content is None and second.sha256 == ""

    document = json.loads(
        export_oscal(
            sample_findings(),
            provider="all",
            generated_at=FIXED_TIME,
            evidence_manifest=manifest,
        )
    )
    _validate(document)
    resources = {
        _props(resource)["pagerwesi-evidence-control-id"]: resource
        for resource in document["assessment-results"]["back-matter"]["resources"]
    }
    assert set(resources) == {"GCP-IAM-002", "GCP-SEC-001"}
    iam = resources["GCP-IAM-002"]
    assert "base64" not in iam
    assert iam["rlinks"] == [
        {
            "href": "https://example.test/evidence/gcp-iam.json",
            "media-type": "application/json",
            "hashes": [{"algorithm": "SHA-256", "value": external_hash}],
        }
    ]
    assert _props(iam)["pagerwesi-signature-algorithm"] == "RS256"
    assert _props(iam)["pagerwesi-signature-value"] == "c2ln"
    assert _props(iam)["pagerwesi-evidence-sha256"] == external_hash
    scc = resources["GCP-SEC-001"]
    assert "base64" not in scc
    assert "hashes" not in scc["rlinks"][0]
    assert "pagerwesi-signature-algorithm" not in _props(scc)
    assert scc["description"] == "Evidence attachment for GCP-SEC-001 on projects/demo."

    poam = json.loads(
        export_oscal_poam(
            sample_findings(),
            provider="all",
            generated_at=FIXED_TIME,
            evidence_manifest=manifest,
        )
    )
    _validate(poam, POAM_SCHEMA_PATH)
    poam_resources = _poam(poam)["back-matter"]["resources"]
    assert {_props(resource)["pagerwesi-evidence-control-id"] for resource in poam_resources} == {
        "GCP-IAM-002",
        "GCP-SEC-001",
    }


def test_evidence_manifest_matches_occurrence_for_duplicate_findings(tmp_path):
    evidence = tmp_path / "duplicate.json"
    evidence.write_text('{"public": true}', encoding="utf-8")
    manifest_path = _write_yaml(
        tmp_path / "evidence.yml",
        """version: 1
attachments:
  - control_id: AWS-S3-004
    resource: "arn:aws:s3:::demo"
    occurrence: 2
    path: duplicate.json
""",
    )
    duplicate = Finding(
        "AWS-S3-004",
        "Bucket-level public access is blocked",
        Status.FAIL,
        Severity.HIGH,
        "arn:aws:s3:::demo",
        "public access enabled",
        "Enable all four bucket-level settings.",
    )
    document = json.loads(
        export_oscal(
            [duplicate, duplicate],
            provider="aws",
            generated_at=FIXED_TIME,
            evidence_manifest=load_evidence_manifest(manifest_path),
        )
    )
    _validate(document)
    result = _result(document)
    first, second = result["observations"]
    assert "relevant-evidence" not in first
    assert len(second["relevant-evidence"]) == 1
    assert "pagerwesi-occurrence" not in _props(first)
    assert _props(second)["pagerwesi-occurrence"] == "2"
    assert _props(second)["pagerwesi-evidence-text-sha256"] == hashlib.sha256(
        b"public access enabled"
    ).hexdigest()
    assert len(result["findings"]) == 2
    resource_uuid = document["assessment-results"]["back-matter"]["resources"][0][
        "uuid"
    ]
    assert _collect_uuids(document).count(resource_uuid) == 1


def test_evidence_manifest_sanitizes_token_filename(tmp_path):
    evidence = tmp_path / "01 report (final).json"
    evidence.write_text("{}", encoding="utf-8")
    manifest_path = _write_yaml(
        tmp_path / "evidence.yml",
        """version: 1
attachments:
  - control_id: AWS-S3-001
    resource: "aws:account:123456789012"
    path: "01 report (final).json"
""",
    )
    document = json.loads(
        export_oscal(
            sample_findings(),
            provider="all",
            generated_at=FIXED_TIME,
            evidence_manifest=load_evidence_manifest(manifest_path),
        )
    )
    _validate(document)
    resource = document["assessment-results"]["back-matter"]["resources"][0]
    assert resource["base64"]["filename"] == "evidence-01-report-final-.json"[:100]
    assert re.match(r"^[A-Za-z_][A-Za-z0-9._-]*$", resource["base64"]["filename"])
    assert resource["title"] == "AWS-S3-001 evidence: 01 report (final).json"


@pytest.mark.parametrize(
    ("content", "match"),
    [
        ("version: 2\nattachments: []\n", "must declare version: 1"),
        ("version: 1\nattachments: []\n", "non-empty list"),
        (
            "version: 1\nattachments:\n  - control_id: AWS-S3-001\n"
            "    resource: r\n",
            "at least one of 'path' or 'href'",
        ),
        (
            "version: 1\nattachments:\n  - control_id: AWS-S3-001\n"
            "    resource: r\n    path: missing.json\n",
            "cannot read evidence file",
        ),
        (
            "version: 1\nattachments:\n  - control_id: AWS-S3-001\n"
            "    resource: r\n    href: 'https://example.test/a b'\n",
            "must be an ASCII URI",
        ),
        (
            "version: 1\nattachments:\n  - control_id: AWS-S3-001\n"
            "    resource: r\n    href: https://example.test/a\n    sha256: nothex\n",
            "64 hexadecimal",
        ),
        (
            "version: 1\nattachments:\n  - control_id: AWS-S3-001\n"
            "    resource: r\n    href: https://example.test/a\n    extra: nope\n",
            "unsupported key",
        ),
        (
            "version: 1\nattachments:\n  - control_id: AWS-S3-001\n"
            "    resource: r\n    path: empty.json\n",
            "is empty",
        ),
        (
            "version: 1\nattachments:\n  - control_id: AWS-S3-001\n"
            "    resource: r\n    path: data.json\n    sha256: \""
            + "0" * 64
            + "\"\n",
            "does not match",
        ),
        (
            "version: 1\nattachments:\n  - control_id: AWS-S3-001\n"
            "    resource: r\n    path: data.json\n    occurrence: 0\n",
            "positive integer",
        ),
        (
            "version: 1\nattachments:\n  - control_id: AWS-S3-001\n"
            "    resource: r\n    path: data.json\n    signature:\n"
            "      algorithm: Ed25519\n      value: bad value\n",
            "single-line base64",
        ),
        (
            "version: 1\nattachments:\n  - control_id: AWS-S3-001\n"
            "    resource: r\n    path: data.json\n    signature:\n"
            "      algorithm: Ed25519\n",
            "exactly one of 'value' or 'path'",
        ),
    ],
)
def test_evidence_manifest_load_errors(tmp_path, content, match):
    (tmp_path / "data.json").write_bytes(b"data")
    (tmp_path / "empty.json").write_bytes(b"")
    manifest_path = _write_yaml(tmp_path / "evidence.yml", content)
    with pytest.raises(OSCALInputError, match=match):
        load_evidence_manifest(manifest_path)


def test_evidence_manifest_unmatched_attachment_errors(tmp_path):
    (tmp_path / "evidence.json").write_text("{}", encoding="utf-8")
    missing = _write_yaml(
        tmp_path / "missing.yml",
        """version: 1
attachments:
  - control_id: AWS-S3-999
    resource: "arn:aws:s3:::missing"
    path: evidence.json
""",
    )
    with pytest.raises(OSCALInputError, match="does not match any evaluated finding"):
        export_oscal(
            sample_findings(),
            provider="all",
            generated_at=FIXED_TIME,
            evidence_manifest=load_evidence_manifest(missing),
        )
    skipped = _write_yaml(
        tmp_path / "skipped.yml",
        """version: 1
attachments:
  - control_id: LINUX-SSH-001
    resource: "host:web1"
    path: evidence.json
""",
    )
    with pytest.raises(OSCALInputError, match="does not match any evaluated finding"):
        export_oscal(
            sample_findings(),
            provider="all",
            generated_at=FIXED_TIME,
            evidence_manifest=load_evidence_manifest(skipped),
        )
    with pytest.raises(OSCALInputError, match="does not match any evaluated finding"):
        export_oscal_poam(
            sample_findings(),
            provider="all",
            generated_at=FIXED_TIME,
            evidence_manifest=load_evidence_manifest(missing),
        )


def test_poam_lifecycle_status_milestones_history_and_closure(tmp_path):
    lifecycle_path = _write_lifecycle_fixture(tmp_path, LIFECYCLE_YAML)
    lifecycle = load_poam_lifecycle(lifecycle_path)
    assert sorted(lifecycle) == [
        ("AWS-S3-001", "aws:account:123456789012", 1),
        ("AWS-S3-004", "arn:aws:s3:::demo", 1),
        ("GCP-IAM-002", "projects/demo", 1),
    ]
    s3 = lifecycle[("AWS-S3-001", "aws:account:123456789012", 1)]
    assert s3.status == "remediating"
    assert s3.deadline == "2027-02-15T00:00:00Z"
    assert s3.owner == "Platform team"
    assert [milestone.status for milestone in s3.milestones] == [
        "in-progress",
        "completed",
    ]
    assert s3.milestones[0].due_date == "2027-01-15T00:00:00Z"
    assert s3.milestones[1].completed_at == "2027-02-01T09:00:00Z"
    assert len(s3.history) == 1
    assert s3.history[0].status == "investigating"
    assert s3.history[0].actor == "security@example.test"
    closed = lifecycle[("AWS-S3-004", "arn:aws:s3:::demo", 1)]
    assert closed.closure is not None
    assert closed.closure.closed_at == "2027-01-20T10:00:00Z"
    assert closed.closure.verified_by == "Security team"

    document = json.loads(
        export_oscal_poam(
            sample_findings(),
            provider="all",
            generated_at=FIXED_TIME,
            lifecycle=lifecycle,
        )
    )
    _validate(document, POAM_SCHEMA_PATH)
    poam = _poam(document)
    metadata = _props(poam["metadata"])
    assert metadata["pagerwesi-poam-items"] == "4"
    assert metadata["pagerwesi-poam-closed"] == "1"
    assert metadata["pagerwesi-poam-milestones"] == "3"

    items = {
        _props(item)["pagerwesi-control-id"]: item for item in poam["poam-items"]
    }
    assert sorted(items) == ["AWS-S3-001", "AWS-S3-004", "GCP-IAM-002", "GCP-SEC-001"]
    assert _props(items["AWS-S3-001"])["pagerwesi-lifecycle-status"] == "remediating"
    assert _props(items["AWS-S3-001"])["pagerwesi-owner"] == "Platform team"
    assert _props(items["AWS-S3-001"])["pagerwesi-deadline"] == (
        "2027-02-15T00:00:00Z"
    )
    assert "FAIL finding" in items["AWS-S3-001"]["description"]
    assert "Evidence: " in items["AWS-S3-001"]["description"]
    assert _props(items["AWS-S3-004"])["pagerwesi-status"] == "pass"
    assert _props(items["AWS-S3-004"])["pagerwesi-lifecycle-status"] == "closed"
    assert items["AWS-S3-004"]["description"].startswith("Closed finding for ")
    assert _props(items["GCP-IAM-002"])["pagerwesi-lifecycle-status"] == (
        "deviation-requested"
    )
    assert _props(items["GCP-IAM-002"])["pagerwesi-owner"] == "Cloud team"
    assert "pagerwesi-lifecycle-status" not in _props(items["GCP-SEC-001"])

    risks = {
        _props(risk)["pagerwesi-control-id"]: risk for risk in poam["risks"]
    }
    assert risks["AWS-S3-001"]["status"] == "remediating"
    assert risks["AWS-S3-001"]["deadline"] == "2027-02-15T00:00:00Z"
    assert _props(risks["AWS-S3-001"])["pagerwesi-owner"] == "Platform team"
    remediation = risks["AWS-S3-001"]["remediations"][0]
    assert remediation["lifecycle"] == "planned"
    assert remediation["description"] == (
        "Enable all four account-level S3 Public Access Block settings."
    )
    tasks = remediation["tasks"]
    assert [task["title"] for task in tasks] == [
        "Enable account-level S3 public access block",
        "Verify with retest",
    ]
    assert all(task["type"] == "milestone" for task in tasks)
    assert tasks[0]["timing"] == {"on-date": {"date": "2027-01-15T00:00:00Z"}}
    assert tasks[0]["description"] == "Apply all four settings."
    assert _props(tasks[0])["pagerwesi-milestone-status"] == "in-progress"
    assert _props(tasks[1])["pagerwesi-milestone-status"] == "completed"
    assert _props(tasks[1])["pagerwesi-milestone-completed-at"] == (
        "2027-02-01T09:00:00Z"
    )
    log_entries = risks["AWS-S3-001"]["risk-log"]["entries"]
    assert len(log_entries) == 1
    assert log_entries[0]["title"] == "POA&M status: investigating"
    assert log_entries[0]["status-change"] == "investigating"
    assert log_entries[0]["start"] == log_entries[0]["end"] == (
        "2027-01-05T08:00:00Z"
    )
    assert _props(log_entries[0])["pagerwesi-actor"] == "security@example.test"

    assert risks["AWS-S3-004"]["status"] == "closed"
    assert risks["AWS-S3-004"]["deadline"] == "2027-01-31T00:00:00Z"
    assert _props(risks["AWS-S3-004"])["pagerwesi-status"] == "pass"
    assert risks["AWS-S3-004"]["remediations"][0]["lifecycle"] == "completed"
    assert len(risks["AWS-S3-004"]["remediations"][0]["tasks"]) == 1
    closed_log = risks["AWS-S3-004"]["risk-log"]["entries"]
    assert [entry["status-change"] for entry in closed_log] == [
        "investigating",
        "closed",
    ]
    closure_entry = closed_log[1]
    assert closure_entry["title"] == "Closure recorded"
    assert closure_entry["description"] == (
        "Retest passed; bucket block public access enabled"
    )
    assert closure_entry["start"] == closure_entry["end"] == "2027-01-20T10:00:00Z"
    assert _props(closure_entry)["pagerwesi-closure-evidence"] == (
        "https://example.test/retests/43"
    )
    assert _props(closure_entry)["pagerwesi-closure-verified-by"] == "Security team"

    assert risks["GCP-IAM-002"]["status"] == "deviation-requested"
    assert risks["GCP-IAM-002"]["remediations"][0]["lifecycle"] == "planned"
    assert "tasks" not in risks["GCP-IAM-002"]["remediations"][0]
    assert "risk-log" not in risks["GCP-IAM-002"]
    assert risks["GCP-SEC-001"]["status"] == "open"
    assert risks["GCP-SEC-001"]["remediations"][0]["lifecycle"] == "recommendation"

    uuids = _collect_uuids(document)
    assert len(uuids) == len(set(uuids))
    assert all(UUID_PATTERN.match(value) for value in uuids)

    results = json.loads(
        export_oscal(sample_findings(), provider="all", generated_at=FIXED_TIME)
    )
    result_observations = {
        observation["uuid"]: observation
        for observation in _result(results)["observations"]
    }
    for observation in poam["observations"]:
        assert observation == result_observations[observation["uuid"]]
    result_findings = {
        finding["uuid"]: finding for finding in _result(results)["findings"]
    }
    for finding in poam["findings"]:
        expected = result_findings[finding["uuid"]]
        if _props(finding)["pagerwesi-control-id"] == "AWS-S3-004":
            assert set(finding) - set(expected) == {"related-risks"}
            assert {
                key: value for key, value in finding.items() if key != "related-risks"
            } == expected
        else:
            assert finding == expected
    assert not any(
        _props(risk)["pagerwesi-control-id"] == "AWS-S3-004"
        for risk in _result(results)["risks"]
    )


def test_poam_lifecycle_closed_satisfied_finding_only(tmp_path):
    pass_only = [sample_findings()[1]]
    with pytest.raises(NoPOAMItemsError, match="no non-satisfied findings"):
        export_oscal_poam(pass_only, provider="aws", generated_at=FIXED_TIME)

    lifecycle_path = _write_lifecycle_fixture(
        tmp_path,
        """version: 1
items:
  - control_id: AWS-S3-004
    resource: "arn:aws:s3:::demo"
    status: closed
    closure:
      closed_at: 2027-01-20T10:00:00Z
      reason: "Retest passed"
""",
    )
    document = json.loads(
        export_oscal_poam(
            pass_only,
            provider="aws",
            generated_at=FIXED_TIME,
            lifecycle=load_poam_lifecycle(lifecycle_path),
        )
    )
    _validate(document, POAM_SCHEMA_PATH)
    poam = _poam(document)
    assert len(poam["poam-items"]) == 1
    assert _props(poam["metadata"])["pagerwesi-poam-items"] == "1"
    assert _props(poam["metadata"])["pagerwesi-poam-closed"] == "1"
    finding = poam["findings"][0]
    assert finding["target"]["status"]["state"] == "satisfied"
    risk = poam["risks"][0]
    assert risk["status"] == "closed"
    assert risk["description"].startswith("Closed finding for ")
    assert risk["remediations"][0]["lifecycle"] == "completed"
    assert risk["remediations"][0]["description"] == (
        "Enable all four bucket-level S3 Public Access Block settings."
    )
    closure_entry = risk["risk-log"]["entries"][-1]
    assert closure_entry["status-change"] == "closed"
    assert closure_entry["description"] == "Retest passed"
    item = poam["poam-items"][0]
    assert _props(item)["pagerwesi-status"] == "pass"
    assert _props(item)["pagerwesi-lifecycle-status"] == "closed"


def test_poam_lifecycle_milestone_and_closure_descriptions_without_remediation(
    tmp_path,
):
    findings = [
        Finding(
            "CUSTOM-001",
            "Manual review required",
            Status.FAIL,
            Severity.MEDIUM,
            "host:web1",
            "",
            "",
            benchmark="Custom baseline",
        ),
        Finding(
            "CUSTOM-002",
            "Check could not run",
            Status.MANUAL,
            Severity.LOW,
            "host:web2",
            "",
            "",
            benchmark="Custom baseline",
        ),
    ]
    lifecycle_path = _write_lifecycle_fixture(
        tmp_path,
        """version: 1
items:
  - control_id: CUSTOM-001
    resource: "host:web1"
    status: remediating
    milestones:
      - title: Schedule review
        due_date: 2027-01-15T00:00:00Z
  - control_id: CUSTOM-002
    resource: "host:web2"
    status: closed
    closure:
      closed_at: 2027-02-01T00:00:00Z
      reason: "Manually verified and closed"
""",
    )
    document = json.loads(
        export_oscal_poam(
            findings,
            provider="custom",
            generated_at=FIXED_TIME,
            lifecycle=load_poam_lifecycle(lifecycle_path),
        )
    )
    _validate(document, POAM_SCHEMA_PATH)
    risks = {_props(risk)["pagerwesi-control-id"]: risk for risk in _poam(document)["risks"]}
    first = risks["CUSTOM-001"]["remediations"][0]
    assert first["lifecycle"] == "planned"
    assert first["description"] == (
        "Track remediation milestones for CUSTOM-001 on host:web1."
    )
    assert first["tasks"][0]["title"] == "Schedule review"
    assert "description" not in first["tasks"][0]
    second = risks["CUSTOM-002"]["remediations"][0]
    assert second["lifecycle"] == "completed"
    assert second["description"] == "Manually verified and closed"


@pytest.mark.parametrize(
    ("content", "match"),
    [
        ("version: 2\nitems: []\n", "must declare version: 1"),
        ("version: 1\nitems: []\n", "non-empty list"),
        (
            "version: 1\nitems:\n  - control_id: AWS-S3-001\n    resource: r\n"
            "    status: bogus\n",
            "must be one of",
        ),
        (
            "version: 1\nitems:\n  - control_id: AWS-S3-001\n    resource: r\n"
            "    status: closed\n",
            "requires a 'closure' block",
        ),
        (
            "version: 1\nitems:\n  - control_id: AWS-S3-001\n    resource: r\n"
            "    status: remediating\n    closure:\n"
            "      closed_at: 2027-01-20T10:00:00Z\n      reason: done\n",
            "requires status 'closed'",
        ),
        (
            "version: 1\nitems:\n  - control_id: AWS-S3-001\n    resource: r\n"
            "    closure:\n      closed_at: 2027-01-20T10:00:00Z\n",
            "'reason' is required",
        ),
        (
            "version: 1\nitems:\n  - control_id: AWS-S3-001\n    resource: r\n"
            "    deadline: 2027-01-20T10:00:00\n",
            "must include a UTC offset",
        ),
        (
            "version: 1\nitems:\n  - control_id: AWS-S3-001\n    resource: r\n"
            "    extra: nope\n",
            "unsupported key",
        ),
        (
            "version: 1\nitems:\n  - control_id: AWS-S3-001\n    resource: r\n"
            "    milestones:\n      - title: Step\n        status: done\n",
            "must be one of",
        ),
        (
            "version: 1\nitems:\n  - control_id: AWS-S3-001\n    resource: r\n"
            "    milestones:\n      - title: Step\n        status: open\n"
            "        completed_at: 2027-01-01T00:00:00Z\n",
            "requires status 'completed'",
        ),
        (
            "version: 1\nitems:\n  - control_id: AWS-S3-001\n    resource: r\n"
            "    history:\n      - status: investigating\n",
            "'at' is required",
        ),
        (
            "version: 1\nitems:\n  - control_id: AWS-S3-001\n    resource: r\n"
            "  - control_id: AWS-S3-001\n    resource: r\n",
            "duplicate lifecycle entry",
        ),
        (
            "version: 1\nitems:\n  - resource: r\n",
            "'control_id' is required",
        ),
    ],
)
def test_poam_lifecycle_load_errors(tmp_path, content, match):
    lifecycle_path = _write_lifecycle_fixture(tmp_path, content)
    with pytest.raises(OSCALInputError, match=match):
        load_poam_lifecycle(lifecycle_path)


def test_poam_lifecycle_export_errors(tmp_path):
    def _lifecycle(text: str) -> dict:
        path = _write_lifecycle_fixture(tmp_path, text)
        return load_poam_lifecycle(path)

    unmatched = _lifecycle(
        """version: 1
items:
  - control_id: AWS-S3-999
    resource: "arn:aws:s3:::missing"
"""
    )
    with pytest.raises(OSCALInputError, match="does not match any evaluated finding"):
        export_oscal_poam(
            sample_findings(), provider="all", generated_at=FIXED_TIME, lifecycle=unmatched
        )

    skipped = _lifecycle(
        """version: 1
items:
  - control_id: LINUX-SSH-001
    resource: "host:web1"
"""
    )
    with pytest.raises(OSCALInputError, match="does not match any evaluated finding"):
        export_oscal_poam(
            sample_findings(), provider="all", generated_at=FIXED_TIME, lifecycle=skipped
        )

    pass_non_closed = _lifecycle(
        """version: 1
items:
  - control_id: AWS-S3-004
    resource: "arn:aws:s3:::demo"
    status: remediating
"""
    )
    with pytest.raises(OSCALInputError, match="but the finding passed"):
        export_oscal_poam(
            sample_findings(),
            provider="all",
            generated_at=FIXED_TIME,
            lifecycle=pass_non_closed,
        )

    closed_without_closure = {
        ("AWS-S3-001", "aws:account:123456789012", 1): PoamLifecycleItem(
            control_id="AWS-S3-001",
            resource="aws:account:123456789012",
            occurrence=1,
            status="closed",
        )
    }
    with pytest.raises(OSCALInputError, match="has no closure details"):
        export_oscal_poam(
            sample_findings(),
            provider="all",
            generated_at=FIXED_TIME,
            lifecycle=closed_without_closure,
        )


def test_poam_lifecycle_deterministic_and_fingerprint(tmp_path):
    lifecycle_path = _write_lifecycle_fixture(tmp_path, LIFECYCLE_YAML)
    lifecycle = load_poam_lifecycle(lifecycle_path)
    first = export_oscal_poam(
        sample_findings(), provider="all", generated_at=FIXED_TIME, lifecycle=lifecycle
    )
    second = export_oscal_poam(
        sample_findings(), provider="all", generated_at=FIXED_TIME, lifecycle=lifecycle
    )
    assert first == second

    changed = dict(lifecycle)
    key = ("GCP-IAM-002", "projects/demo", 1)
    changed[key] = PoamLifecycleItem(
        control_id="GCP-IAM-002",
        resource="projects/demo",
        occurrence=1,
        status="investigating",
        owner="Cloud team",
    )
    third = json.loads(
        export_oscal_poam(
            sample_findings(), provider="all", generated_at=FIXED_TIME, lifecycle=changed
        )
    )
    first_doc = json.loads(first)
    assert _poam(first_doc)["uuid"] != _poam(third)["uuid"]
    assert [item["uuid"] for item in _poam(first_doc)["poam-items"]] == [
        item["uuid"] for item in _poam(third)["poam-items"]
    ]
    assert [finding["uuid"] for finding in _poam(first_doc)["findings"]] == [
        finding["uuid"] for finding in _poam(third)["findings"]
    ]

    later = json.loads(
        export_oscal_poam(
            sample_findings(),
            provider="all",
            generated_at=datetime(2026, 12, 25, 10, 30, tzinfo=timezone.utc),
            lifecycle=lifecycle,
        )
    )
    assert _poam(first_doc)["uuid"] != _poam(later)["uuid"]
    assert [item["uuid"] for item in _poam(first_doc)["poam-items"]] == [
        item["uuid"] for item in _poam(later)["poam-items"]
    ]


def test_oscal_evidence_and_lifecycle_cli(tmp_path, capsys):
    report = tmp_path / "findings.json"
    report.write_text(
        json.dumps([finding.to_dict() for finding in sample_findings()]),
        encoding="utf-8",
    )
    manifest_path, _, _ = _write_evidence_fixture(tmp_path)
    lifecycle_path = _write_lifecycle_fixture(tmp_path, LIFECYCLE_YAML)
    results_path = tmp_path / "out" / "results.json"
    plan_path = tmp_path / "out" / "plan.json"
    poam_path = tmp_path / "out" / "poam.json"

    assert (
        main(
            [
                "report",
                "--input",
                str(report),
                "--export-oscal",
                str(results_path),
                "--export-oscal-plan",
                str(plan_path),
                "--export-oscal-poam",
                str(poam_path),
                "--oscal-evidence-manifest",
                str(manifest_path),
                "--oscal-poam-lifecycle",
                str(lifecycle_path),
            ]
        )
        == 2
    )
    capsys.readouterr()
    results = json.loads(results_path.read_text(encoding="utf-8"))
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    poam = json.loads(poam_path.read_text(encoding="utf-8"))
    _validate(results)
    _validate(plan, PLAN_SCHEMA_PATH)
    _validate(poam, POAM_SCHEMA_PATH)
    assert results["assessment-results"]["import-ap"]["href"] == "plan.json"
    assert results["assessment-results"]["back-matter"]["resources"]
    assert _props(_result(results)["observations"][0])[
        "pagerwesi-evidence-text-sha256"
    ]
    assert _props(_plan(plan)["metadata"])["pagerwesi-plan-scope"] == "registry"
    assert _props(_poam(poam)["metadata"])["pagerwesi-poam-closed"] == "1"


def test_oscal_sidecar_cli_validation_errors(tmp_path, capsys):
    report = tmp_path / "findings.json"
    report.write_text(
        json.dumps([finding.to_dict() for finding in sample_findings()]),
        encoding="utf-8",
    )
    manifest_path, _, _ = _write_evidence_fixture(tmp_path)
    lifecycle_path = _write_lifecycle_fixture(tmp_path, LIFECYCLE_YAML)

    assert main(
        [
            "report",
            "--input",
            str(report),
            "--export-oscal",
            str(tmp_path / "results.json"),
            "--oscal-plan-scope",
            "registry",
            "--oscal-poam-lifecycle",
            str(lifecycle_path),
        ]
    ) == 2
    assert "--oscal-poam-lifecycle requires --export-oscal-poam" in (
        capsys.readouterr().err
    )

    assert main(
        [
            "report",
            "--input",
            str(report),
            "--export-oscal-plan",
            str(tmp_path / "plan.json"),
            "--oscal-evidence-manifest",
            str(manifest_path),
        ]
    ) == 2
    assert "--oscal-evidence-manifest requires --export-oscal or --export-oscal-poam" in (
        capsys.readouterr().err
    )

    invalid_manifest = tmp_path / "bad-manifest.yml"
    invalid_manifest.write_text("version: 1\nattachments: []\n", encoding="utf-8")
    results_path = tmp_path / "results-invalid.json"
    assert main(
        [
            "report",
            "--input",
            str(report),
            "--export-oscal",
            str(results_path),
            "--oscal-evidence-manifest",
            str(invalid_manifest),
        ]
    ) == 2
    assert "non-empty list" in capsys.readouterr().err
    assert not results_path.exists()

    invalid_lifecycle = tmp_path / "bad-lifecycle.yml"
    invalid_lifecycle.write_text("version: 1\nitems: []\n", encoding="utf-8")
    poam_path = tmp_path / "poam-invalid.json"
    assert main(
        [
            "report",
            "--input",
            str(report),
            "--export-oscal-poam",
            str(poam_path),
            "--oscal-poam-lifecycle",
            str(invalid_lifecycle),
        ]
    ) == 2
    assert "non-empty list" in capsys.readouterr().err
    assert not poam_path.exists()


def test_export_oscal_cli_plan_scope_and_control_filter(tmp_path):
    module = MagicMock()
    module.CONTROL_IDS = {"AWS-S3-001", "AWS-S3-002"}
    module.run_audit.return_value = [
        Finding(
            "AWS-S3-001",
            "Account-level S3 public access is blocked",
            Status.FAIL,
            Severity.HIGH,
            "aws:account:123456789012",
            '{"BlockPublicAcls": false}',
            "Enable all four settings.",
        )
    ]
    plan_path = tmp_path / "plan.json"
    with patch("cloud.main.load_provider", return_value=module):
        assert (
            main(
                [
                    "aws",
                    "--format",
                    "json",
                    "--export-oscal-plan",
                    str(plan_path),
                    "--oscal-plan-scope",
                    "findings",
                ]
            )
            == 1
        )
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    _validate(plan, PLAN_SCHEMA_PATH)
    assert _props(_plan(plan)["metadata"])["pagerwesi-plan-scope"] == "findings"
    assert _props(_plan(plan)["metadata"])["pagerwesi-planned-controls"] == "1"

    filtered_path = tmp_path / "filtered-plan.json"
    with patch("cloud.main.load_provider", return_value=module):
        assert (
            main(
                [
                    "aws",
                    "--format",
                    "json",
                    "--control",
                    "AWS-S3-001",
                    "--export-oscal-plan",
                    str(filtered_path),
                ]
            )
            == 1
        )
    filtered = json.loads(filtered_path.read_text(encoding="utf-8"))
    _validate(filtered, PLAN_SCHEMA_PATH)
    assert _props(_plan(filtered)["metadata"])["pagerwesi-plan-scope"] == "explicit"
    assert _props(_plan(filtered)["metadata"])["pagerwesi-planned-controls"] == "1"
    assert [
        item["control-id"]
        for item in _plan(filtered)["reviewed-controls"]["control-selections"][0][
            "include-controls"
        ]
    ] == ["AWS-S3-001"]


def test_import_links_auto_link_relative_and_percent_encoded(tmp_path, capsys):
    report = tmp_path / "findings.json"
    report.write_text(
        json.dumps([finding.to_dict() for finding in sample_findings()]),
        encoding="utf-8",
    )
    results_path = tmp_path / "out" / "results.json"
    plan_path = tmp_path / "plans" / "aws plan.json"
    assert (
        main(
            [
                "report",
                "--input",
                str(report),
                "--export-oscal",
                str(results_path),
                "--export-oscal-plan",
                str(plan_path),
            ]
        )
        == 2
    )
    capsys.readouterr()
    results = json.loads(results_path.read_text(encoding="utf-8"))
    _validate(results)
    assert results["assessment-results"]["import-ap"]["href"] == (
        "../plans/aws%20plan.json"
    )

    same_dir_results = tmp_path / "same" / "results.json"
    same_dir_plan = tmp_path / "same" / "plan.json"
    assert (
        main(
            [
                "report",
                "--input",
                str(report),
                "--export-oscal",
                str(same_dir_results),
                "--export-oscal-plan",
                str(same_dir_plan),
            ]
        )
        == 2
    )
    same_dir = json.loads(same_dir_results.read_text(encoding="utf-8"))
    assert same_dir["assessment-results"]["import-ap"]["href"] == "plan.json"

    override_results = tmp_path / "override" / "results.json"
    override_plan = tmp_path / "override" / "plan.json"
    assert (
        main(
            [
                "report",
                "--input",
                str(report),
                "--export-oscal",
                str(override_results),
                "--export-oscal-plan",
                str(override_plan),
                "--oscal-plan-href",
                "https://example.test/assessment-plan.json",
            ]
        )
        == 2
    )
    override = json.loads(override_results.read_text(encoding="utf-8"))
    assert override["assessment-results"]["import-ap"]["href"] == (
        "https://example.test/assessment-plan.json"
    )

    results_only = tmp_path / "only" / "results.json"
    assert (
        main(
            [
                "report",
                "--input",
                str(report),
                "--export-oscal",
                str(results_only),
            ]
        )
        == 2
    )
    only = json.loads(results_only.read_text(encoding="utf-8"))
    assert only["assessment-results"]["import-ap"]["href"] == (
        DEFAULT_PLAN_HREF.format(provider="all")
    )


def test_import_links_reject_invalid_hrefs(tmp_path, capsys):
    with pytest.raises(OSCALInputError, match="must be an ASCII URI"):
        assessment_results(
            sample_findings(),
            provider="all",
            plan_href="https://example.test/plan json",
            generated_at=FIXED_TIME,
        )
    with pytest.raises(OSCALInputError, match="must be an ASCII URI"):
        assessment_plan(
            sample_findings(),
            provider="all",
            ssp_href="bad\nhref",
            generated_at=FIXED_TIME,
        )
    with pytest.raises(OSCALInputError, match="must be an ASCII URI"):
        plan_of_action_and_milestones(
            sample_findings(),
            provider="all",
            ssp_href="bad\\href",
            generated_at=FIXED_TIME,
        )
    fallback = assessment_results(
        sample_findings(), provider="all", plan_href="   ", generated_at=FIXED_TIME
    )
    assert fallback["import-ap"]["href"] == DEFAULT_PLAN_HREF.format(provider="all")

    report = tmp_path / "findings.json"
    report.write_text(
        json.dumps([finding.to_dict() for finding in sample_findings()]),
        encoding="utf-8",
    )
    bad_results = tmp_path / "bad-results.json"
    assert (
        main(
            [
                "report",
                "--input",
                str(report),
                "--export-oscal",
                str(bad_results),
                "--oscal-plan-href",
                "https://example.test/plan json",
            ]
        )
        == 2
    )
    assert "must be an ASCII URI" in capsys.readouterr().err
    assert not bad_results.exists()

    bad_plan = tmp_path / "bad-plan.json"
    assert (
        main(
            [
                "report",
                "--input",
                str(report),
                "--export-oscal-plan",
                str(bad_plan),
                "--oscal-ssp-href",
                "https://example.test/ssp json",
            ]
        )
        == 2
    )
    assert "must be an ASCII URI" in capsys.readouterr().err
    assert not bad_plan.exists()


def test_export_paths_must_be_distinct(tmp_path, capsys):
    report = tmp_path / "findings.json"
    report.write_text(
        json.dumps([finding.to_dict() for finding in sample_findings()]),
        encoding="utf-8",
    )
    shared = tmp_path / "shared.json"
    assert (
        main(
            [
                "report",
                "--input",
                str(report),
                "--export-oscal",
                str(shared),
                "--export-oscal-plan",
                str(shared),
            ]
        )
        == 2
    )
    assert "distinct files" in capsys.readouterr().err
    assert not shared.exists()


def test_oscal_rejects_unknown_plan_scope():
    with pytest.raises(ValueError, match="Unsupported assessment-plan scope"):
        assessment_plan(sample_findings(), provider="all", scope="everything")


def test_oscal_invalid_lifecycle_leaves_no_partial_outputs(tmp_path, capsys):
    report = tmp_path / "findings.json"
    report.write_text(
        json.dumps([finding.to_dict() for finding in sample_findings()]),
        encoding="utf-8",
    )
    lifecycle_path = _write_lifecycle_fixture(
        tmp_path,
        """version: 1
items:
  - control_id: AWS-S3-004
    resource: "arn:aws:s3:::demo"
    status: remediating
""",
    )
    out = tmp_path / "out"
    results_path = out / "results.json"
    plan_path = out / "plan.json"
    poam_path = out / "poam.json"
    assert (
        main(
            [
                "report",
                "--input",
                str(report),
                "--export-oscal",
                str(results_path),
                "--export-oscal-plan",
                str(plan_path),
                "--export-oscal-poam",
                str(poam_path),
                "--oscal-poam-lifecycle",
                str(lifecycle_path),
            ]
        )
        == 2
    )
    assert "but the finding passed" in capsys.readouterr().err
    assert not results_path.exists()
    assert not plan_path.exists()
    assert not poam_path.exists()
