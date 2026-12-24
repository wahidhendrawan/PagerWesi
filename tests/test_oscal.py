import json
import re
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import jsonschema
import pytest

from cloud.core import Finding, Severity, Status
from cloud.main import main
from cloud.oscal import (
    DEFAULT_PLAN_HREF,
    OSCAL_VERSION,
    assessment_results,
    export_oscal,
)

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = (
    ROOT / "tests" / "fixtures" / "oscal" / "oscal_assessment-results_schema.json"
)
FIXED_TIME = datetime(2026, 12, 24, 10, 30, tzinfo=timezone.utc)
UUID_PATTERN = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[45][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)


def _oscal_schema() -> dict:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    # Python's re does not support \p{L}/\p{N}; approximate TokenDatatype as ASCII.
    schema["definitions"]["TokenDatatype"]["pattern"] = (
        r"^([A-Za-z]|_)([A-Za-z]|[0-9]|[.\-_])*$"
    )
    return schema


def _validate(document: dict) -> None:
    errors = sorted(
        jsonschema.Draft7Validator(_oscal_schema()).iter_errors(document),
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
