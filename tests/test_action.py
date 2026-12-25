import os
import subprocess
from pathlib import Path

import pytest
import yaml

ACTION = Path(__file__).resolve().parent.parent / "action" / "action.yml"


def _steps() -> list[dict]:
    return yaml.safe_load(ACTION.read_text(encoding="utf-8"))["runs"]["steps"]


def _run_audit_step(tmp_path: Path, **env: str) -> tuple[subprocess.CompletedProcess, Path]:
    script = next(step["run"] for step in _steps() if step.get("id") == "audit")
    stub = tmp_path / "pagerwesi" / "bin" / "pagerwesi"
    stub.parent.mkdir(parents=True)
    stub.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$@" > "$RUNNER_TEMP/argv"\nexit "${STUB_EXIT:-0}"\n',
        encoding="utf-8",
    )
    stub.chmod(0o755)
    output = tmp_path / "github_output"
    output.touch()
    defaults = {
        "PROVIDER": "secrets",
        "SCAN_PATH": "",
        "ENDPOINTS": "",
        "FORMAT": "text",
        "EXPORT_OSCAL": "",
        "EXPORT_OSCAL_PLAN": "",
        "EXPORT_OSCAL_POAM": "",
        "OSCAL_PLAN_SCOPE": "registry",
        "OSCAL_EVIDENCE_MANIFEST": "",
        "OSCAL_POAM_LIFECYCLE": "",
        "OSCAL_PLAN_HREF": "",
        "OSCAL_SSP_HREF": "",
        "LOG_LEVEL": "info",
    }
    result = subprocess.run(
        # Same flags GitHub uses for `shell: bash`.
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
        cwd=tmp_path,
        env={**os.environ, "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(output),
             **defaults, **env},
        capture_output=True,
        text=True,
        check=False,
    )
    return result, output


def test_action_inputs_never_interpolated_into_shell():
    steps = _steps()
    assert all("${{" not in step.get("run", "") for step in steps)
    install = next(step["run"] for step in steps if step["name"] == "Install PagerWesi")
    assert '"$GITHUB_ACTION_PATH/..' in install


def test_action_passes_hostile_input_as_one_argument(tmp_path):
    hostile = "$(touch pwned); `touch pwned2`"
    result, output = _run_audit_step(tmp_path, SCAN_PATH=hostile, FORMAT="json")

    assert result.returncode == 0, result.stderr
    assert not (tmp_path / "pwned").exists() and not (tmp_path / "pwned2").exists()
    argv = (tmp_path / "argv").read_text(encoding="utf-8").splitlines()
    assert argv == ["secrets", "--format", "json", "--output", "pagerwesi-report.json",
                    "--log-level", "info", "--path", hostile, "--oscal-plan-scope",
                    "registry"]
    assert output.read_text(encoding="utf-8") == "report=pagerwesi-report.json\n"


def test_action_rejects_unknown_format_before_writing_outputs(tmp_path):
    result, output = _run_audit_step(tmp_path, FORMAT="json\nreport=/etc/passwd")

    assert result.returncode == 2
    assert output.read_text(encoding="utf-8") == ""
    assert not (tmp_path / "argv").exists()


def test_action_passes_optional_oscal_exports_to_cli(tmp_path):
    result, output = _run_audit_step(
        tmp_path,
        FORMAT="json",
        EXPORT_OSCAL="reports/oscal-results.json",
        EXPORT_OSCAL_PLAN="reports/oscal-plan.json",
        EXPORT_OSCAL_POAM="reports/oscal-poam.json",
        OSCAL_PLAN_HREF="https://example.test/assessment-plan.json",
        OSCAL_SSP_HREF="https://example.test/ssp.json",
    )

    assert result.returncode == 0, result.stderr
    argv = (tmp_path / "argv").read_text(encoding="utf-8").splitlines()
    assert argv == [
        "secrets",
        "--format",
        "json",
        "--output",
        "pagerwesi-report.json",
        "--log-level",
        "info",
        "--export-oscal",
        "reports/oscal-results.json",
        "--export-oscal-plan",
        "reports/oscal-plan.json",
        "--export-oscal-poam",
        "reports/oscal-poam.json",
        "--oscal-plan-href",
        "https://example.test/assessment-plan.json",
        "--oscal-ssp-href",
        "https://example.test/ssp.json",
        "--oscal-plan-scope",
        "registry",
    ]
    assert output.read_text(encoding="utf-8").splitlines() == [
        "report=pagerwesi-report.json",
        "oscal=reports/oscal-results.json",
        "oscal_plan=reports/oscal-plan.json",
        "oscal_poam=reports/oscal-poam.json",
    ]


def test_action_passes_oscal_sidecars_and_plan_scope_to_cli(tmp_path):
    result, output = _run_audit_step(
        tmp_path,
        FORMAT="json",
        EXPORT_OSCAL="oscal.json",
        EXPORT_OSCAL_PLAN="oscal-plan.json",
        EXPORT_OSCAL_POAM="oscal-poam.json",
        OSCAL_PLAN_SCOPE="findings",
        OSCAL_EVIDENCE_MANIFEST="evidence/manifest.yml",
        OSCAL_POAM_LIFECYCLE="evidence/lifecycle.yml",
    )

    assert result.returncode == 0, result.stderr
    argv = (tmp_path / "argv").read_text(encoding="utf-8").splitlines()
    assert argv == [
        "secrets",
        "--format",
        "json",
        "--output",
        "pagerwesi-report.json",
        "--log-level",
        "info",
        "--export-oscal",
        "oscal.json",
        "--export-oscal-plan",
        "oscal-plan.json",
        "--export-oscal-poam",
        "oscal-poam.json",
        "--oscal-plan-scope",
        "findings",
        "--oscal-evidence-manifest",
        "evidence/manifest.yml",
        "--oscal-poam-lifecycle",
        "evidence/lifecycle.yml",
    ]


def test_action_passes_hostile_oscal_path_as_one_argument(tmp_path):
    hostile = "reports/$(touch pwned); `touch pwned2`.json"
    result, output = _run_audit_step(tmp_path, EXPORT_OSCAL=hostile)

    assert result.returncode == 0, result.stderr
    assert not (tmp_path / "pwned").exists()
    assert not (tmp_path / "pwned2").exists()
    argv = (tmp_path / "argv").read_text(encoding="utf-8").splitlines()
    index = argv.index("--export-oscal")
    assert argv[index : index + 2] == ["--export-oscal", hostile]
    assert argv[-2:] == ["--oscal-plan-scope", "registry"]
    assert output.read_text(encoding="utf-8").splitlines() == [
        "report=pagerwesi-report.txt",
        f"oscal={hostile}",
    ]


def test_action_publishes_oscal_outputs_even_when_audit_finds_failures(tmp_path):
    result, output = _run_audit_step(
        tmp_path,
        FORMAT="json",
        EXPORT_OSCAL="oscal.json",
        EXPORT_OSCAL_PLAN="oscal-plan.json",
        EXPORT_OSCAL_POAM="oscal-poam.json",
        STUB_EXIT="1",
    )

    assert result.returncode == 1
    assert output.read_text(encoding="utf-8").splitlines() == [
        "report=pagerwesi-report.json",
        "oscal=oscal.json",
        "oscal_plan=oscal-plan.json",
        "oscal_poam=oscal-poam.json",
    ]


@pytest.mark.parametrize(
    "env_name",
    ["EXPORT_OSCAL", "EXPORT_OSCAL_PLAN", "EXPORT_OSCAL_POAM"],
)
def test_action_rejects_newline_in_oscal_export_paths(tmp_path, env_name):
    result, output = _run_audit_step(
        tmp_path, **{env_name: "oscal.json\nreport=/etc/passwd"}
    )

    assert result.returncode == 2
    assert "must not contain newlines" in result.stdout + result.stderr
    assert output.read_text(encoding="utf-8") == ""
    assert not (tmp_path / "argv").exists()


def test_action_declares_oscal_inputs_outputs_and_uploads():
    action = yaml.safe_load(ACTION.read_text(encoding="utf-8"))
    for name in (
        "export-oscal",
        "export-oscal-plan",
        "export-oscal-poam",
        "oscal-plan-scope",
        "oscal-evidence-manifest",
        "oscal-poam-lifecycle",
        "oscal-plan-href",
        "oscal-ssp-href",
    ):
        assert name in action["inputs"]
    for name in ("oscal", "oscal_plan", "oscal_poam"):
        assert name in action["outputs"]
    uploads = {
        step["name"]: step
        for step in action["runs"]["steps"]
        if "upload-artifact" in step.get("uses", "")
    }
    assert "pagerwesi-audit-report" in {step["with"]["name"] for step in uploads.values()}
    assert "pagerwesi-oscal-results" in {
        step["with"]["name"] for step in uploads.values()
    }
    assert "pagerwesi-oscal-plan" in {step["with"]["name"] for step in uploads.values()}
    assert "pagerwesi-oscal-poam" in {step["with"]["name"] for step in uploads.values()}
