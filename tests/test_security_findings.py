import json
import re
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from cloud.core import Finding, Severity, Status, summarize
from cloud.main import main
from cloud.security_findings import (
    SecurityFindingsError,
    asset_for,
    convert,
    export_security_findings,
)
from cloud.version import __version__

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "security-findings"
FIXED_NOW = "2026-12-24T00:00:00Z"
FIXED_TIME = datetime(2026, 12, 24, 0, 0, tzinfo=timezone.utc)
TIMESTAMP_PATTERN = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$"
)


def _validators() -> dict[str, Draft202012Validator]:
    schemas = {
        name: json.loads((FIXTURE_DIR / f"{name}.schema.json").read_text(encoding="utf-8"))
        for name in ("finding", "evidence", "bundle")
    }
    registry = Registry().with_resources(
        [
            (schema["$id"], Resource.from_contents(schema))
            for schema in schemas.values()
        ]
    )
    return {
        name: Draft202012Validator(
            schema, registry=registry, format_checker=FormatChecker()
        )
        for name, schema in schemas.items()
    }


def _validate_bundle(bundle: dict) -> None:
    validators = _validators()
    errors = sorted(
        validators["bundle"].iter_errors(bundle),
        key=lambda error: [str(part) for part in error.absolute_path],
    )
    assert errors == [], [error.message for error in errors]
    for finding in bundle["findings"]:
        assert list(validators["finding"].iter_errors(finding)) == []
    for evidence in bundle["evidence"]:
        assert list(validators["evidence"].iter_errors(evidence)) == []

    finding_ids = [finding["id"] for finding in bundle["findings"]]
    evidence_ids = [evidence["id"] for evidence in bundle["evidence"]]
    assert len(finding_ids) == len(set(finding_ids))
    assert len(evidence_ids) == len(set(evidence_ids))
    assert set(evidence_ids) == {
        evidence_id
        for finding in bundle["findings"]
        for evidence_id in finding["evidence"]
    }
    findings_by_id = {finding["id"]: finding for finding in bundle["findings"]}
    for evidence in bundle["evidence"]:
        assert evidence["finding_id"] in findings_by_id
        assert evidence["id"] in findings_by_id[evidence["finding_id"]]["evidence"]

    summary = bundle["summary"]
    assert summary["total"] == len(bundle["findings"])
    assert sum(summary["by_status"].values()) == summary["total"]
    assert sum(summary["by_severity"].values()) == summary["total"]
    for finding in bundle["findings"]:
        assert summary["by_status"][finding["status"]] >= 1
        assert summary["by_severity"][finding["severity"]] >= 1


def sample_findings() -> list[Finding]:
    return [
        Finding(
            "SECRETS-001",
            "Hardcoded secret detected",
            Status.FAIL,
            Severity.CRITICAL,
            "/repo/src/config.py:12",
            "pattern=GitHub Token (redacted)",
            "Remove hardcoded secret; use environment variables.",
            changed=False,
            planned=True,
            before={"secret": True},
            after={"secret": False},
        ),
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
            "",
        ),
        Finding(
            "K8S-RBAC-001",
            "Cluster-admin bindings are limited",
            Status.FAIL,
            Severity.HIGH,
            "cluster/namespaces",
            "cluster-admin bound to system:anonymous",
            "Remove cluster-admin from anonymous users.",
        ),
        Finding(
            "DOCKER-DAEMON-001",
            "Docker daemon TLS enabled",
            Status.PASS,
            Severity.HIGH,
            "docker:daemon",
            "tls_enabled=true",
            "Enable TLS on the Docker daemon with --tlsverify.",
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


def _by_control(bundle: dict) -> dict[str, dict]:
    return {
        finding["identifiers"]["control_id"]: finding
        for finding in bundle["findings"]
    }


def test_native_export_matches_reference_adapter_bundle():
    report = json.loads(
        (FIXTURE_DIR / "pagerwesi-report.json").read_text(encoding="utf-8")
    )
    expected = json.loads(
        (FIXTURE_DIR / "expected-bundle.json").read_text(encoding="utf-8")
    )
    native = convert(report, generated_at=FIXED_NOW, tool_version="0.10.1")

    assert native == expected
    _validate_bundle(native)
    assert export_security_findings(
        report, generated_at=FIXED_NOW, tool_version="0.10.1"
    ) == json.dumps(expected, indent=2, ensure_ascii=False) + "\n"


def test_native_export_maps_finding_objects_to_v01():
    findings = sample_findings()
    bundle = convert(
        findings,
        generated_at=FIXED_NOW,
        report_summary=summarize(findings),
    )
    _validate_bundle(bundle)

    assert bundle["schema_version"] == "0.1"
    assert bundle["generated_at"] == FIXED_NOW
    assert bundle["source"] == {
        "tool": "PagerWesi",
        "version": __version__,
        "url": "https://github.com/wahidhendrawan/PagerWesi",
    }
    assert bundle["attributes"]["timestamp_source"] == "option"
    assert bundle["attributes"]["report_summary"] == summarize(findings)
    assert bundle["attributes"]["filter"] == {
        "included_source_statuses": ["fail", "error", "manual"],
        "excluded_source_statuses": {"pass": 2, "skip": 1},
    }
    assert [finding["identifiers"]["control_id"] for finding in bundle["findings"]] == [
        "SECRETS-001",
        "AWS-S3-001",
        "GCP-IAM-002",
        "GCP-SEC-001",
        "K8S-RBAC-001",
    ]
    assert all(finding["status"] == "open" for finding in bundle["findings"])
    assert bundle["summary"] == {
        "total": 5,
        "by_status": {
            "open": 5,
            "triaged": 0,
            "in_progress": 0,
            "resolved": 0,
            "accepted": 0,
            "false_positive": 0,
        },
        "by_severity": {
            "info": 0,
            "low": 0,
            "medium": 1,
            "high": 3,
            "critical": 1,
        },
    }

    controls = _by_control(bundle)
    secret = controls["SECRETS-001"]
    assert secret["category"] == "secret"
    assert secret["asset"] == {
        "type": "file",
        "id": "/repo/src/config.py",
        "location": "line 12",
    }
    assert secret["identifiers"] == {"control_id": "SECRETS-001"}
    assert secret["attributes"] == {
        "source_status": "fail",
        "benchmark": "Project baseline v1",
        "changed": False,
        "planned": True,
        "before": {"secret": True},
        "after": {"secret": False},
    }
    assert secret["evidence"] == [bundle["evidence"][0]["id"]]
    evidence = bundle["evidence"][0]
    assert evidence["kind"] == "match"
    assert evidence["content"] == "pattern=GitHub Token (redacted)"
    assert evidence["reference"] == "/repo/src/config.py:12"
    assert evidence["summary"] == (
        "SECRETS-001: pattern=GitHub Token (redacted)"
    )
    assert evidence["hash"].startswith("sha256:")
    assert evidence["size_bytes"] == len(evidence["content"].encode("utf-8"))
    assert evidence["metadata"] == {
        "control_id": "SECRETS-001",
        "source_status": "fail",
        "benchmark": "Project baseline v1",
    }

    account = controls["AWS-S3-001"]
    assert account["category"] == "configuration"
    assert account["asset"] == {
        "type": "account",
        "id": "aws:account:123456789012",
    }
    assert account["remediation"] == (
        "Enable all four account-level S3 Public Access Block settings."
    )
    assert bundle["evidence"][1]["kind"] == "match"

    error = controls["GCP-IAM-002"]
    assert error["asset"] == {"type": "cloud_resource", "id": "projects/demo"}
    error_evidence = next(
        record for record in bundle["evidence"] if error["evidence"] == [record["id"]]
    )
    assert error_evidence["kind"] == "log"
    assert error_evidence["content"] == "permission denied"

    manual = controls["GCP-SEC-001"]
    assert "remediation" not in manual
    manual_evidence = next(
        record for record in bundle["evidence"] if manual["evidence"] == [record["id"]]
    )
    assert manual_evidence["kind"] == "log"
    assert manual_evidence["content"] == "organization-level review required"

    k8s = controls["K8S-RBAC-001"]
    assert k8s["asset"] == {
        "type": "kubernetes_resource",
        "id": "cluster/namespaces",
    }


@pytest.mark.parametrize(
    ("resource", "control_id", "expected"),
    [
        (
            "src/config.py:3",
            "SECRETS-001",
            {"type": "file", "id": "src/config.py", "location": "line 3"},
        ),
        ("src/config.py", "SECRETS-001", {"type": "file", "id": "src/config.py"}),
        (
            "secrets:/tmp/not-a-dir",
            "SECRETS-001",
            {"type": "resource", "id": "secrets:/tmp/not-a-dir"},
        ),
        (
            "arn:aws:s3:::example-bucket",
            "AWS-S3-001",
            {"type": "cloud_resource", "id": "arn:aws:s3:::example-bucket"},
        ),
        (
            "//storage.googleapis.com/example-assets",
            "GCP-STORAGE-001",
            {"type": "cloud_resource", "id": "//storage.googleapis.com/example-assets"},
        ),
        (
            "aws:account:123456789012",
            "AWS-IAM-001",
            {"type": "account", "id": "aws:account:123456789012"},
        ),
        (
            "cluster/namespaces",
            "K8S-NET-001",
            {"type": "kubernetes_resource", "id": "cluster/namespaces"},
        ),
        (
            "k8s:cluster",
            "K8S-RBAC-001",
            {"type": "kubernetes_resource", "id": "k8s:cluster"},
        ),
        (
            "host:workstation-01",
            "LINUX-FW-001",
            {"type": "host", "id": "host:workstation-01"},
        ),
        (
            "docker:daemon",
            "DOCKER-DAEMON-001",
            {"type": "resource", "id": "docker:daemon"},
        ),
    ],
)
def test_native_export_asset_mapping(resource, control_id, expected):
    assert asset_for(resource, control_id) == expected


def test_native_export_duplicate_control_resource_gets_unique_stable_ids():
    duplicate = Finding(
        "SECRETS-001",
        "Hardcoded secret detected",
        Status.FAIL,
        Severity.CRITICAL,
        "src/config.py:1",
        "pattern=AWS Access Key (redacted)",
        "Remove it.",
    )
    bundle = convert([duplicate, duplicate], generated_at=FIXED_NOW)
    _validate_bundle(bundle)

    first_id, second_id = [finding["id"] for finding in bundle["findings"]]
    assert first_id.startswith("pagerwesi:SECRETS-001:")
    assert second_id == f"{first_id}:2"
    assert bundle["findings"][0]["evidence"] != bundle["findings"][1]["evidence"]
    assert bundle["evidence"][0]["finding_id"] == first_id
    assert bundle["evidence"][1]["finding_id"] == second_id

    again = convert([duplicate, duplicate], generated_at="2027-01-01T00:00:00Z")
    assert [finding["id"] for finding in again["findings"]] == [
        first_id,
        second_id,
    ]


def test_native_export_dict_input_keeps_extras_and_handles_empty_evidence():
    report = {
        "findings": [
            {
                "control_id": "CUSTOM-001",
                "title": "Custom control needs a human look",
                "status": "MANUAL",
                "severity": "LOW",
                "resource": "host:demo-01",
                "evidence": "",
                "remediation": "",
                "owner": "platform-team",
                "ticket": 42,
            }
        ]
    }
    bundle = convert(
        report,
        generated_at="2027-01-01T12:30:00+07:00",
        tool_version=None,
    )
    _validate_bundle(bundle)

    assert bundle["generated_at"] == "2027-01-01T05:30:00Z"
    assert bundle["attributes"]["timestamp_source"] == "option"
    assert "report_summary" not in bundle["attributes"]
    assert bundle["source"] == {
        "tool": "PagerWesi",
        "url": "https://github.com/wahidhendrawan/PagerWesi",
    }
    finding = bundle["findings"][0]
    assert "remediation" not in finding
    assert finding["attributes"] == {
        "source_status": "manual",
        "source_extra": {"owner": "platform-team", "ticket": 42},
    }
    evidence = bundle["evidence"][0]
    assert evidence["kind"] == "log"
    assert evidence["summary"] == (
        "CUSTOM-001: no evidence text was recorded by PagerWesi"
    )
    assert "content" not in evidence
    assert "hash" not in evidence
    assert "size_bytes" not in evidence


def test_native_export_accepts_bare_list_and_empty_reports():
    finding = {
        "control_id": "LINUX-FW-001",
        "title": "Host firewall is active",
        "status": "fail",
        "severity": "high",
        "resource": "host:workstation-01",
        "evidence": "ufw",
        "remediation": "Enable ufw or firewalld.",
    }
    bundle = convert([finding], generated_at=FIXED_NOW)
    _validate_bundle(bundle)
    assert "report_summary" not in bundle["attributes"]
    assert bundle["findings"][0]["attributes"] == {"source_status": "fail"}

    empty = convert([], generated_at=FIXED_NOW)
    _validate_bundle(empty)
    assert empty["findings"] == []
    assert empty["evidence"] == []
    assert empty["summary"]["total"] == 0
    assert empty["attributes"]["filter"]["excluded_source_statuses"] == {
        "pass": 0,
        "skip": 0,
    }

    no_open = convert(
        {
            "findings": [
                {
                    "control_id": "AWS-IAM-001",
                    "title": "Root account MFA is enabled",
                    "status": "pass",
                    "severity": "critical",
                    "resource": "aws:account:123456789012",
                    "evidence": "AccountMFAEnabled=1",
                }
            ],
            "summary": {"pass": 1, "fail": 0, "error": 0, "skip": 0, "manual": 0},
        },
        generated_at=FIXED_NOW,
    )
    _validate_bundle(no_open)
    assert no_open["findings"] == []
    assert no_open["attributes"]["report_summary"] == {
        "pass": 1,
        "fail": 0,
        "error": 0,
        "skip": 0,
        "manual": 0,
    }
    assert no_open["attributes"]["filter"]["excluded_source_statuses"] == {
        "pass": 1,
        "skip": 0,
    }


def test_native_export_default_timestamp_is_utc_adapter_clock():
    bundle = convert([])
    assert TIMESTAMP_PATTERN.match(bundle["generated_at"])
    assert bundle["attributes"]["timestamp_source"] == "adapter_clock"

    fixed = convert([], generated_at=FIXED_TIME)
    assert fixed["generated_at"] == FIXED_NOW
    assert fixed["attributes"]["timestamp_source"] == "option"


def test_native_export_status_and_severity_are_case_insensitive():
    bundle = convert(
        [
            {
                "control_id": "CUSTOM-001",
                "title": "Upper-case enum values",
                "status": "FAIL",
                "severity": "HIGH",
                "resource": "host:demo-01",
                "evidence": "something",
            }
        ],
        generated_at=FIXED_NOW,
    )
    _validate_bundle(bundle)
    assert bundle["findings"][0]["status"] == "open"
    assert bundle["findings"][0]["severity"] == "high"
    assert bundle["findings"][0]["attributes"]["source_status"] == "fail"


@pytest.mark.parametrize(
    ("finding", "message"),
    [
        (
            {
                "control_id": "CUSTOM-001",
                "title": "broken",
                "status": "bogus",
                "severity": "high",
                "resource": "r",
            },
            "unsupported status",
        ),
        (
            {
                "control_id": "CUSTOM-001",
                "title": "broken",
                "status": "fail",
                "severity": "urgent",
                "resource": "r",
            },
            "unsupported severity",
        ),
        (
            {
                "control_id": "CUSTOM-001",
                "status": "fail",
                "severity": "high",
                "resource": "r",
            },
            "missing required field 'title'",
        ),
        (
            {
                "control_id": "CUSTOM-001",
                "title": "x" * 513,
                "status": "fail",
                "severity": "high",
                "resource": "r",
            },
            "longer than 512",
        ),
        (
            {
                "control_id": "CUSTOM-001",
                "title": "broken",
                "status": "fail",
                "severity": "high",
                "resource": "r",
                "evidence": "x" * 8193,
            },
            "longer than 8192",
        ),
        (
            {
                "control_id": "CUSTOM-001",
                "title": "broken",
                "status": "fail",
                "severity": "high",
                "resource": "r",
                "changed": "yes",
            },
            "must be a boolean",
        ),
    ],
)
def test_native_export_rejects_invalid_values(finding, message):
    with pytest.raises(SecurityFindingsError, match=message):
        convert([finding], generated_at=FIXED_NOW)


def test_native_export_rejects_invalid_timestamp_and_tool_version():
    with pytest.raises(SecurityFindingsError, match="must include a UTC offset"):
        convert([], generated_at="2026-12-24T00:00:00")
    with pytest.raises(SecurityFindingsError, match="RFC 3339"):
        convert([], generated_at="not-a-timestamp")
    with pytest.raises(SecurityFindingsError, match="non-empty string"):
        convert([], generated_at=FIXED_NOW, tool_version="")
    with pytest.raises(SecurityFindingsError, match="expected an object"):
        convert({"findings": "not-a-list"}, generated_at=FIXED_NOW)


def test_export_security_findings_cli_for_report_command(tmp_path):
    findings = sample_findings()
    report = tmp_path / "findings.json"
    report.write_text(
        json.dumps([finding.to_dict() for finding in findings]),
        encoding="utf-8",
    )
    output = tmp_path / "evidence" / "security-findings.json"
    assert (
        main(["report", "--input", str(report), "--export-security-findings", str(output)])
        == 2
    )
    bundle = json.loads(output.read_text(encoding="utf-8"))
    _validate_bundle(bundle)

    assert bundle["source"]["version"] == __version__
    assert TIMESTAMP_PATTERN.match(bundle["generated_at"])
    assert bundle["attributes"]["timestamp_source"] == "adapter_clock"
    assert bundle["attributes"]["report_summary"] == summarize(findings)
    assert bundle["attributes"]["filter"]["excluded_source_statuses"] == {
        "pass": 2,
        "skip": 1,
    }
    assert [f["identifiers"]["control_id"] for f in bundle["findings"]] == [
        "SECRETS-001",
        "AWS-S3-001",
        "GCP-IAM-002",
        "GCP-SEC-001",
        "K8S-RBAC-001",
    ]


def test_export_security_findings_cli_for_provider(tmp_path, capsys):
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
    output = tmp_path / "aws" / "findings.bundle.json"
    with patch("cloud.main.load_provider", return_value=module):
        assert (
            main(
                [
                    "aws",
                    "--format",
                    "json",
                    "--export-security-findings",
                    str(output),
                ]
            )
            == 1
        )
    capsys.readouterr()
    bundle = json.loads(output.read_text(encoding="utf-8"))
    _validate_bundle(bundle)
    assert bundle["findings"][0]["identifiers"] == {"control_id": "AWS-S3-001"}
    assert bundle["attributes"]["report_summary"] == {
        "pass": 0,
        "fail": 1,
        "error": 0,
        "skip": 0,
        "manual": 0,
    }


def test_export_security_findings_cli_for_all_provider(tmp_path):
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
    modules = {
        provider: module for provider in ("aws", "azure", "gcp", "k8s")
    }
    output = tmp_path / "all-bundle.json"
    with patch("cloud.main.load_provider", side_effect=lambda name: modules[name]):
        assert (
            main(
                [
                    "all",
                    "--format",
                    "json",
                    "--export-security-findings",
                    str(output),
                ]
            )
            == 0
        )
    bundle = json.loads(output.read_text(encoding="utf-8"))
    _validate_bundle(bundle)
    assert bundle["findings"] == []
    assert bundle["attributes"]["filter"]["excluded_source_statuses"] == {
        "pass": 4,
        "skip": 0,
    }


def test_export_security_findings_cli_rejected_in_agent_mode(tmp_path, capsys):
    assert (
        main(
            [
                "aws",
                "--agent",
                "--export-security-findings",
                str(tmp_path / "bundle.json"),
            ]
        )
        == 2
    )
    assert "--agent" in capsys.readouterr().err
