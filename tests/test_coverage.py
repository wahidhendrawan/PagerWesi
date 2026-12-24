import csv
import io
import json
from pathlib import Path

from cloud.control_registry import CONTROL_METADATA
from cloud.coverage import (
    PROVIDER_ORDER,
    PROVIDER_SPECS,
    coverage_csv,
    coverage_json,
    coverage_markdown,
    coverage_matrix,
    provider_for_control,
)
from cloud.main import main

ROOT = Path(__file__).resolve().parents[1]


def _by_id(matrix: dict) -> dict[str, dict]:
    return {control["control_id"]: control for control in matrix["controls"]}


def test_coverage_matrix_covers_every_registered_control():
    matrix = coverage_matrix()
    controls = _by_id(matrix)
    assert list(controls) == list(CONTROL_METADATA)
    assert matrix["audit_only_default"] is True
    assert matrix["schema_version"] == "1.0"
    assert matrix["totals"]["controls"] == len(CONTROL_METADATA)
    assert matrix["totals"]["audit"] == len(CONTROL_METADATA)
    assert set(matrix["providers"]) == set(PROVIDER_ORDER)
    assert "unknown" not in matrix["providers"]
    for control in matrix["controls"]:
        assert control["provider"] == provider_for_control(control["control_id"])
        assert control["target"]
        assert control["intent"]
        assert control["apply_behavior"]
        assert control["rollback"] in {"supported", "manual", "none"}
        assert set(control["playbooks"]) <= {"terraform", "cloudformation"}


def test_coverage_totals_match_control_rows():
    matrix = coverage_matrix()
    totals = matrix["totals"]
    controls = matrix["controls"]
    assert totals["plan"] == sum(control["plan"] for control in controls)
    assert totals["apply"] == sum(control["apply"] for control in controls)
    assert totals["rollback_supported"] == sum(
        control["rollback"] == "supported" for control in controls
    )
    assert totals["rollback_manual"] == sum(
        control["rollback"] == "manual" for control in controls
    )
    assert totals["playbooks"]["terraform"] == sum(
        "terraform" in control["playbooks"] for control in controls
    )
    assert totals["playbooks"]["cloudformation"] == sum(
        "cloudformation" in control["playbooks"] for control in controls
    )


def test_provider_summary_matches_control_rows():
    matrix = coverage_matrix()
    for name, provider in matrix["providers"].items():
        controls = [
            control
            for control in matrix["controls"]
            if control["provider"] == name
        ]
        assert provider["controls"] == len(controls)
        assert provider["plan_controls"] == sum(control["plan"] for control in controls)
        assert provider["apply_controls"] == sum(control["apply"] for control in controls)
        rollback = provider["rollback_controls"]
        assert rollback["supported"] == sum(
            control["rollback"] == "supported" for control in controls
        )
        assert rollback["manual"] == sum(
            control["rollback"] == "manual" for control in controls
        )
        assert provider["modes"]
        assert provider["entry_point"]
        assert provider["notes"]


def test_known_remediation_capabilities():
    controls = _by_id(coverage_matrix())

    aws_public = controls["AWS-S3-001"]
    assert aws_public["plan"] is True
    assert aws_public["apply"] is True
    assert aws_public["rollback"] == "supported"
    assert aws_public["playbooks"] == ["terraform", "cloudformation"]

    aws_versioning = controls["AWS-S3-006"]
    assert aws_versioning["apply"] is True
    assert aws_versioning["rollback"] == "manual"

    aws_report_only = controls["AWS-S3-002"]
    assert aws_report_only["plan"] is False
    assert aws_report_only["apply"] is False
    assert aws_report_only["rollback"] == "none"
    assert aws_report_only["playbooks"] == []

    azure = controls["AZURE-STORAGE-001"]
    assert azure["plan"] is True
    assert azure["apply"] is False
    assert azure["rollback"] == "none"

    gcp = controls["GCP-SEC-001"]
    assert gcp["plan"] is True
    assert gcp["apply"] is False

    k8s = controls["K8S-NET-001"]
    assert k8s["plan"] is True
    assert k8s["apply"] is False

    docker = controls["DOCKER-DAEMON-001"]
    assert docker["plan"] is False
    assert docker["apply"] is False

    linux_ssh = controls["LINUX-SSH-001"]
    assert linux_ssh["plan"] is True
    assert linux_ssh["apply"] is True
    assert linux_ssh["rollback"] == "supported"

    linux_firewall = controls["LINUX-FW-001"]
    assert linux_firewall["rollback"] == "manual"

    macos_disk = controls["MACOS-DISK-001"]
    assert macos_disk["plan"] is True
    assert macos_disk["apply"] is False

    freebsd_patch = controls["FBSD-PATCH-001"]
    assert freebsd_patch["plan"] is True
    assert freebsd_patch["apply"] is False

    alpine_rootfs = controls["ALPINE-FS-001"]
    assert alpine_rootfs["plan"] is True
    assert alpine_rootfs["apply"] is False

    terraform = controls["TF-SEC-001"]
    assert terraform["plan"] is False
    assert terraform["apply"] is False
    assert terraform["playbooks"] == []


def test_provider_specs_cover_registry():
    for name in PROVIDER_ORDER:
        assert name in PROVIDER_SPECS
        assert PROVIDER_SPECS[name].name == name
        assert PROVIDER_SPECS[name].modes


def test_framework_coverage_counts_are_consistent():
    matrix = coverage_matrix()
    coverage = matrix["framework_coverage"]
    assert set(coverage) == {"nist_csf", "iso_27001", "cis"}
    assert sum(coverage["nist_csf"].values()) >= len(matrix["controls"])
    assert sum(coverage["iso_27001"].values()) >= len(matrix["controls"])
    assert sum(coverage["cis"].values()) == len(matrix["controls"])
    for counts in coverage.values():
        for reference, count in counts.items():
            assert reference
            assert count >= 1


def test_markdown_report_contains_expected_sections():
    markdown = coverage_markdown()
    assert markdown.startswith("# Coverage and Remediation Matrix")
    assert "## Totals" in markdown
    assert "## Provider Coverage" in markdown
    assert "## Remediation Matrix" in markdown
    assert "## Framework Mapping Coverage" in markdown
    assert "## Scope Notes" in markdown
    assert "| AWS | `pagerwesi aws` | audit, plan, apply, rollback | 23 | 7 | 7 |" in markdown
    assert (
        "| AWS-S3-001 | aws | Block public S3 access at account level "
        "| yes | yes | supported |"
    ) in markdown
    assert "| GCP-STORAGE-001 | gcp |" in markdown
    assert "| LINUX-SSH-001 | linux |" in markdown


def test_committed_coverage_doc_is_in_sync():
    committed = (ROOT / "docs" / "coverage.md").read_text(encoding="utf-8")
    assert committed == coverage_markdown()


def test_json_and_csv_renderings_match_matrix():
    matrix = coverage_matrix()
    assert json.loads(coverage_json()) == matrix

    rows = list(csv.DictReader(io.StringIO(coverage_csv())))
    assert len(rows) == len(matrix["controls"])
    first = rows[0]
    assert first["control_id"] == matrix["controls"][0]["control_id"]
    assert set(first) == {
        "control_id",
        "provider",
        "target",
        "intent",
        "apply_behavior",
        "plan",
        "apply",
        "rollback",
        "playbooks",
        "nist_csf",
        "iso_27001",
        "cis",
    }
    aws_s3 = next(row for row in rows if row["control_id"] == "AWS-S3-001")
    assert aws_s3["plan"] == "yes"
    assert aws_s3["apply"] == "yes"
    assert aws_s3["rollback"] == "supported"
    assert aws_s3["playbooks"] == "terraform;cloudformation"
    assert aws_s3["nist_csf"] == "PR.DS"


def test_coverage_cli_json_and_csv(tmp_path, capsys):
    json_path = tmp_path / "coverage.json"
    assert main(["coverage", "--format", "json", "--output", str(json_path)]) == 0
    assert json.loads(json_path.read_text(encoding="utf-8")) == coverage_matrix()

    csv_path = tmp_path / "coverage.csv"
    assert main(["coverage", "--format", "csv", "--output", str(csv_path)]) == 0
    parsed = list(csv.DictReader(io.StringIO(csv_path.read_text(encoding="utf-8"))))
    assert len(parsed) == len(CONTROL_METADATA)

    assert main(["coverage"]) == 0
    assert "Coverage and Remediation Matrix" in capsys.readouterr().out

    markdown_path = tmp_path / "coverage.md"
    assert main(["coverage", "--format", "markdown", "--output", str(markdown_path)]) == 0
    assert markdown_path.read_text(encoding="utf-8") == coverage_markdown()


def test_coverage_cli_rejects_unsupported_options(capsys):
    assert main(["coverage", "--format", "html"]) == 2
    assert main(["coverage", "--mode", "apply"]) == 2
    assert main(["coverage", "validate"]) == 2
    assert main(["aws", "--format", "markdown"]) == 2
    assert "coverage" in capsys.readouterr().err
