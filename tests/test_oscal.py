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
    DEFAULT_SSP_HREF,
    OSCAL_VERSION,
    NoPOAMItemsError,
    assessment_plan,
    assessment_results,
    export_oscal,
    export_oscal_plan,
    export_oscal_poam,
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
    assert metadata_props["pagerwesi-planned-controls"] == "5"

    assert plan["import-ssp"]["href"] == DEFAULT_SSP_HREF.format(provider="all")
    reviewed = plan["reviewed-controls"]["control-selections"][0]["include-controls"]
    assert [item["control-id"] for item in reviewed] == [
        "AWS-S3-001",
        "AWS-S3-004",
        "GCP-IAM-002",
        "GCP-SEC-001",
        "LINUX-SSH-001",
    ]

    platforms = plan["assessment-assets"]["assessment-platforms"]
    assert len(platforms) == 1
    assert platforms[0]["title"] == "PagerWesi"
    assert _props(platforms[0])["pagerwesi-tool-version"] == "0.10.1"
    assert UUID_PATTERN.match(platforms[0]["uuid"])

    assert len(plan["tasks"]) == 5
    tasks = {_props(task)["pagerwesi-control-id"]: task for task in plan["tasks"]}
    assert sorted(tasks) == [item["control-id"] for item in reviewed]
    s3_task = tasks["AWS-S3-001"]
    assert s3_task["type"] == "action"
    assert s3_task["title"].startswith("Assess AWS-S3-001:")
    assert "AWS-S3-001" in s3_task["description"]
    assert _props(s3_task)["pagerwesi-apply-behavior"] == "Enables all four settings"
    assert _props(s3_task)["nist-csf"] == "PR.DS"
    assert "iso-27001" in _props(s3_task)

    uuids = _collect_uuids(document)
    assert len(uuids) == len(set(uuids))
    assert all(UUID_PATTERN.match(value) for value in uuids)


def test_oscal_plan_empty_and_skip_only_findings_are_valid():
    empty = json.loads(export_oscal_plan([], provider="aws", generated_at=FIXED_TIME))
    _validate(empty, PLAN_SCHEMA_PATH)
    plan = _plan(empty)
    assert plan["metadata"]["title"] == "PagerWesi assessment plan (aws)"
    assert _props(plan["metadata"])["pagerwesi-planned-controls"] == "0"
    assert "include-controls" not in plan["reviewed-controls"]["control-selections"][0]
    assert "tasks" not in plan

    skipped = json.loads(
        export_oscal_plan(
            [sample_findings()[-1]], provider="aws", generated_at=FIXED_TIME
        )
    )
    _validate(skipped, PLAN_SCHEMA_PATH)
    assert _props(_plan(skipped)["metadata"])["pagerwesi-planned-controls"] == "1"
    assert _plan(skipped)["tasks"][0]["title"].startswith("Assess LINUX-SSH-001:")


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
    _validate(plan, PLAN_SCHEMA_PATH)
    _validate(poam, POAM_SCHEMA_PATH)
    assert _plan(plan)["metadata"]["title"] == "PagerWesi assessment plan (aws)"
    assert [
        item["control-id"]
        for item in _plan(plan)["reviewed-controls"]["control-selections"][0][
            "include-controls"
        ]
    ] == ["AWS-S3-001"]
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
