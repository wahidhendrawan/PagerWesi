"""Coverage and remediation capability matrix derived from the control registry.

The matrix is intentionally static: it describes what the repository can do
today (audit, non-mutating plan, controlled apply, rollback, and generated
remediation playbooks). It never calls a cloud provider or mutates anything.

Rendering is deterministic so ``scripts/generate_control_docs.py`` can keep
``docs/coverage.md`` in sync and CI can detect drift.
"""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass
from typing import Any

from cloud.control_registry import CONTROL_METADATA
from cloud.providers.aws.rollback import ROLLBACK_CONTROLS as AWS_ROLLBACK_CONTROLS
from cloud.remediation import (
    CLOUDFORMATION_PLAYBOOK_CONTROLS,
    TERRAFORM_PLAYBOOK_CONTROLS,
)

SCHEMA_VERSION = "1.0"
SOURCE = "cloud/control_registry.py"


@dataclass(frozen=True)
class ProviderSpec:
    """How a provider is entered and which CLI modes it exposes."""

    name: str
    label: str
    entry_point: str
    modes: tuple[str, ...]
    notes: str = ""


PROVIDER_ORDER: tuple[str, ...] = (
    "aws",
    "azure",
    "gcp",
    "k8s",
    "docker",
    "secrets",
    "terraform",
    "network",
    "linux",
    "macos",
    "windows",
    "freebsd",
    "alpine",
)

PREFIX_TO_PROVIDER: dict[str, str] = {
    "AWS": "aws",
    "AZURE": "azure",
    "GCP": "gcp",
    "K8S": "k8s",
    "DOCKER": "docker",
    "SECRETS": "secrets",
    "TF": "terraform",
    "NET": "network",
    "LINUX": "linux",
    "MACOS": "macos",
    "WINDOWS": "windows",
    "FBSD": "freebsd",
    "ALPINE": "alpine",
}

PROVIDER_SPECS: dict[str, ProviderSpec] = {
    "aws": ProviderSpec(
        "aws",
        "AWS",
        "pagerwesi aws",
        ("audit", "plan", "apply", "rollback"),
        "Apply and rollback cover only the controls marked in the remediation matrix; the "
        "remaining checks are report-only. Rollback restores values recorded in the change "
        "manifest.",
    ),
    "azure": ProviderSpec(
        "azure",
        "Azure",
        "pagerwesi azure",
        ("audit", "plan"),
        "Plan mode is non-mutating. Apply mode is not available for Azure.",
    ),
    "gcp": ProviderSpec(
        "gcp",
        "GCP",
        "pagerwesi gcp",
        ("audit", "plan"),
        "Plan mode is non-mutating. Apply mode is not available for GCP.",
    ),
    "k8s": ProviderSpec(
        "k8s",
        "Kubernetes",
        "pagerwesi k8s",
        ("audit", "plan"),
        "Plan mode is non-mutating. Apply mode is not available for Kubernetes.",
    ),
    "docker": ProviderSpec(
        "docker",
        "Docker",
        "pagerwesi docker",
        ("audit",),
        "Report-only local scanner; apply is not available.",
    ),
    "secrets": ProviderSpec(
        "secrets",
        "Secrets",
        "pagerwesi secrets --path PATH",
        ("audit",),
        "Report-only source-tree scanner; apply is not available.",
    ),
    "terraform": ProviderSpec(
        "terraform",
        "Terraform plan",
        "pagerwesi terraform --path PLAN.json",
        ("audit",),
        "Report-only plan review; apply is not available.",
    ),
    "network": ProviderSpec(
        "network",
        "Network / TLS",
        "pagerwesi network --endpoints HOST:PORT",
        ("audit",),
        "Report-only endpoint scanner; apply is not available.",
    ),
    "linux": ProviderSpec(
        "linux",
        "Linux",
        "linux/harden.sh --mode audit",
        ("audit", "plan", "apply"),
        "Apply mode creates a timestamped backup; rollback restores SSH configuration only. "
        "Firewall and package state require platform-native recovery.",
    ),
    "macos": ProviderSpec(
        "macos",
        "macOS",
        "macos/harden.sh --mode audit",
        ("audit", "plan", "apply"),
        "FileVault remains manual because recovery-key escrow must be controlled by the "
        "operator.",
    ),
    "windows": ProviderSpec(
        "windows",
        "Windows",
        "windows/harden.ps1 -Mode Audit",
        ("audit", "plan", "apply"),
        "Apply mode uses PowerShell ShouldProcess and requires Administrator privileges.",
    ),
    "freebsd": ProviderSpec(
        "freebsd",
        "FreeBSD",
        "freebsd/harden.sh --mode audit",
        ("audit", "plan", "apply"),
        "Security patch installation remains a manual operation.",
    ),
    "alpine": ProviderSpec(
        "alpine",
        "Alpine",
        "alpine/harden.sh --mode audit",
        ("audit", "plan", "apply"),
        "Read-only root filesystem and shell-account checks are report-only.",
    ),
}

# Controls for which AWS plan mode emits before/after evidence and apply mode
# can change state. Must stay aligned with cloud/providers/aws/baseline.py and
# cloud/providers/aws/services.py.
_AWS_MUTATING_CONTROLS = frozenset(
    {
        "AWS-S3-001",
        "AWS-S3-004",
        "AWS-S3-005",
        "AWS-S3-006",
        "AWS-EBS-001",
        "AWS-IAM-002",
        "AWS-VPC-001",
    }
)

# Providers whose plan mode annotates every failing control with a
# non-mutating before/after recommendation.
_ALL_CONTROLS_PLAN_PROVIDERS = frozenset(
    {"azure", "gcp", "k8s", "linux", "macos", "windows", "freebsd", "alpine"}
)

# Apply mode coverage by provider. OS entries mirror the script modes.
APPLY_CONTROLS: dict[str, frozenset[str]] = {
    "aws": _AWS_MUTATING_CONTROLS,
    "linux": frozenset(
        {"LINUX-FW-001", "LINUX-SSH-001", "LINUX-SSH-002", "LINUX-PATCH-001"}
    ),
    "macos": frozenset(
        {
            "MACOS-FW-001",
            "MACOS-GK-001",
            "MACOS-PATCH-001",
            "MACOS-AUTH-001",
        }
    ),
    "windows": frozenset(
        {
            "WINDOWS-FW-001",
            "WINDOWS-SMB-001",
            "WINDOWS-AUTH-001",
            "WINDOWS-AUDIT-001",
        }
    ),
    "freebsd": frozenset({"FBSD-FW-001", "FBSD-SSH-001", "FBSD-SSH-002"}),
    "alpine": frozenset({"ALPINE-USER-001", "ALPINE-PKG-001"}),
}

# Rollback support. AWS values come from the rollback implementation; Linux
# rollback restores only the timestamped sshd_config backup.
ROLLBACK_CAPABILITIES: dict[str, dict[str, str]] = {
    "aws": dict(AWS_ROLLBACK_CONTROLS),
    "linux": {
        "LINUX-SSH-001": "supported",
        "LINUX-SSH-002": "supported",
        "LINUX-FW-001": "manual",
        "LINUX-PATCH-001": "manual",
    },
}

PLAYBOOK_CAPABILITIES: dict[str, frozenset[str]] = {
    "terraform": TERRAFORM_PLAYBOOK_CONTROLS,
    "cloudformation": CLOUDFORMATION_PLAYBOOK_CONTROLS,
}

_PLAYBOOK_ORDER = ("terraform", "cloudformation")
_VALID_ROLLBACK = frozenset({"supported", "manual", "none"})


def provider_for_control(control_id: str) -> str:
    """Return the provider name that owns a control ID."""
    prefix = control_id.split("-", 1)[0]
    return PREFIX_TO_PROVIDER.get(prefix, "unknown")


def _supports_plan(provider: str, control_id: str) -> bool:
    if provider in _ALL_CONTROLS_PLAN_PROVIDERS:
        return True
    return control_id in _AWS_MUTATING_CONTROLS


def _playbooks_for(control_id: str) -> list[str]:
    return [
        name
        for name in _PLAYBOOK_ORDER
        if control_id in PLAYBOOK_CAPABILITIES[name]
    ]


def _rollback_for(provider: str, control_id: str) -> str:
    value = ROLLBACK_CAPABILITIES.get(provider, {}).get(control_id, "none")
    if value not in _VALID_ROLLBACK:  # pragma: no cover - defensive
        raise ValueError(f"Unsupported rollback capability {value!r} for {control_id}")
    return value


def _control_entry(control_id: str) -> dict[str, Any]:
    metadata = CONTROL_METADATA[control_id]
    provider = provider_for_control(control_id)
    return {
        "control_id": control_id,
        "provider": provider,
        "target": metadata.target,
        "intent": metadata.intent,
        "apply_behavior": metadata.apply_behavior,
        "plan": _supports_plan(provider, control_id),
        "apply": control_id in APPLY_CONTROLS.get(provider, frozenset()),
        "rollback": _rollback_for(provider, control_id),
        "playbooks": _playbooks_for(control_id),
        "frameworks": {
            "nist_csf": list(metadata.nist_csf),
            "iso_27001": list(metadata.iso_27001),
            "cis": metadata.cis,
        },
    }


def _provider_entry(
    name: str, controls: list[dict[str, Any]]
) -> dict[str, Any]:
    spec = PROVIDER_SPECS.get(name)
    rollback_counts = {"supported": 0, "manual": 0}
    for control in controls:
        if control["rollback"] in rollback_counts:
            rollback_counts[control["rollback"]] += 1
    playbook_counts = {
        fmt: sum(fmt in control["playbooks"] for control in controls)
        for fmt in _PLAYBOOK_ORDER
    }
    nist = sorted({ref for control in controls for ref in control["frameworks"]["nist_csf"]})
    iso = sorted(
        {ref for control in controls for ref in control["frameworks"]["iso_27001"]}
    )
    cis = sorted(
        {
            control["frameworks"]["cis"]
            for control in controls
            if control["frameworks"]["cis"]
        }
    )
    return {
        "label": spec.label if spec else name.title(),
        "entry_point": spec.entry_point if spec else "n/a",
        "modes": list(spec.modes) if spec else ["audit"],
        "notes": spec.notes if spec else "Unmapped control prefix; update cloud/coverage.py.",
        "controls": len(controls),
        "plan_controls": sum(control["plan"] for control in controls),
        "apply_controls": sum(control["apply"] for control in controls),
        "rollback_controls": rollback_counts,
        "playbook_controls": playbook_counts,
        "frameworks": {"nist_csf": nist, "iso_27001": iso, "cis": cis},
    }


def _framework_coverage(controls: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    coverage: dict[str, dict[str, int]] = {
        "nist_csf": {},
        "iso_27001": {},
        "cis": {},
    }
    for control in controls:
        frameworks = control["frameworks"]
        for ref in frameworks["nist_csf"]:
            coverage["nist_csf"][ref] = coverage["nist_csf"].get(ref, 0) + 1
        for ref in frameworks["iso_27001"]:
            coverage["iso_27001"][ref] = coverage["iso_27001"].get(ref, 0) + 1
        cis = frameworks["cis"]
        if cis:
            coverage["cis"][cis] = coverage["cis"].get(cis, 0) + 1
    return {
        framework: dict(sorted(values.items()))
        for framework, values in coverage.items()
    }


def coverage_matrix() -> dict[str, Any]:
    """Return the deterministic coverage and remediation matrix."""
    controls = [
        _control_entry(control_id) for control_id in CONTROL_METADATA
    ]
    providers = {
        name: _provider_entry(
            name, [control for control in controls if control["provider"] == name]
        )
        for name in PROVIDER_ORDER
    }
    unknown = sorted({control["provider"] for control in controls} - set(providers))
    for name in unknown:
        providers[name] = _provider_entry(
            name, [control for control in controls if control["provider"] == name]
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "source": SOURCE,
        "audit_only_default": True,
        "totals": {
            "controls": len(controls),
            "audit": len(controls),
            "plan": sum(control["plan"] for control in controls),
            "apply": sum(control["apply"] for control in controls),
            "rollback_supported": sum(
                control["rollback"] == "supported" for control in controls
            ),
            "rollback_manual": sum(control["rollback"] == "manual" for control in controls),
            "playbooks": {
                fmt: sum(fmt in control["playbooks"] for control in controls)
                for fmt in _PLAYBOOK_ORDER
            },
        },
        "providers": providers,
        "framework_coverage": _framework_coverage(controls),
        "controls": controls,
    }


def _yes_no(value: bool) -> str:
    return "yes" if value else "no"


def coverage_markdown(matrix: dict[str, Any] | None = None) -> str:
    """Render the coverage matrix as a Markdown report."""
    matrix = matrix or coverage_matrix()
    totals = matrix["totals"]
    lines = [
        "# Coverage and Remediation Matrix",
        "",
        "Generated from `cloud/control_registry.py` and the provider capability declarations in",
        "`cloud/coverage.py`. Regenerate with `python scripts/generate_control_docs.py`.",
        "",
        "The matrix describes what this repository can do today. Every entry point defaults to",
        "audit-only; plan mode is non-mutating, and apply/rollback require explicit confirmation.",
        "",
        "## Totals",
        "",
        f"- Controls: **{totals['controls']}**",
        f"- Audited by default: **{totals['audit']}**",
        f"- Plan-capable: **{totals['plan']}**",
        f"- Apply-capable: **{totals['apply']}**",
        f"- Rollback: **{totals['rollback_supported']}** supported, "
        f"**{totals['rollback_manual']}** manual",
        "- Playbook templates: "
        + ", ".join(
            f"**{count}** {fmt}"
            for fmt, count in totals["playbooks"].items()
        ),
        "",
        "## Provider Coverage",
        "",
        "| Provider | Entry point | Modes | Controls | Plan | Apply "
        "| Rollback (supported / manual) | Playbooks (Terraform / CloudFormation) |",
        "|---|---|---|---:|---:|---:|---:|---:|",
    ]
    for provider in matrix["providers"].values():
        rollback = provider["rollback_controls"]
        playbooks = provider["playbook_controls"]
        lines.append(
            f"| {provider['label']} | `{provider['entry_point']}` "
            f"| {', '.join(provider['modes'])} | {provider['controls']} "
            f"| {provider['plan_controls']} | {provider['apply_controls']} "
            f"| {rollback['supported']} / {rollback['manual']} "
            f"| {playbooks['terraform']} / {playbooks['cloudformation']} |"
        )
    lines.extend(
        [
            "",
            "## Remediation Matrix",
            "",
            "| Control | Provider | Intent | Plan | Apply | Rollback | Playbooks |",
            "|---|---|---|---|---|---|---|",
        ]
    )
    for control in matrix["controls"]:
        playbooks = ", ".join(control["playbooks"]) or "-"
        lines.append(
            f"| {control['control_id']} | {control['provider']} "
            f"| {control['intent']} | {_yes_no(control['plan'])} "
            f"| {_yes_no(control['apply'])} | {control['rollback']} "
            f"| {playbooks} |"
        )
    lines.extend(
        [
            "",
            "## Framework Mapping Coverage",
            "",
            "Mappings are informative and must be validated against the exact licensed benchmark",
            "and organizational scope before being used as compliance evidence.",
            "",
            "| Framework | Reference counts |",
            "|---|---|",
        ]
    )
    for framework, label in (
        ("nist_csf", "NIST CSF 2.0"),
        ("iso_27001", "ISO/IEC 27001:2022 Annex A"),
        ("cis", "CIS benchmark families"),
    ):
        values = matrix["framework_coverage"].get(framework, {})
        rendered = ", ".join(f"{ref} ({count})" for ref, count in values.items()) or "-"
        lines.append(f"| {label} | {rendered} |")
    lines.extend(
        [
            "",
            "## Scope Notes",
            "",
            "- **Audit** is always the default and requires least-privilege read access.",
            "- **Plan** emits before/after recommendations without calling mutation APIs.",
            "- **Apply** is limited to the controls marked `yes`; it requires `--yes` and review",
            "  in a disposable environment first.",
            "- **Rollback** is supported only where a manifest or backup can restore state.",
            "  `manual` means the operator must recover the setting with platform tools.",
            "- **Playbooks** are best-effort templates generated from plan/change manifests; "
            "review them before applying.",
            "- Framework relationships are informative only and are not certification.",
        ]
    )
    for provider in matrix["providers"].values():
        if provider["notes"]:
            lines.append(f"- **{provider['label']}**: {provider['notes']}")
    return "\n".join(lines) + "\n"


def coverage_json(matrix: dict[str, Any] | None = None) -> str:
    """Render the coverage matrix as JSON."""
    matrix = matrix or coverage_matrix()
    return json.dumps(matrix, indent=2) + "\n"


_CSV_FIELDS = (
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
)


def coverage_csv(matrix: dict[str, Any] | None = None) -> str:
    """Render the coverage matrix as CSV, one row per control."""
    matrix = matrix or coverage_matrix()
    stream = io.StringIO()
    writer = csv.DictWriter(stream, fieldnames=_CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for control in matrix["controls"]:
        frameworks = control["frameworks"]
        writer.writerow(
            {
                "control_id": control["control_id"],
                "provider": control["provider"],
                "target": control["target"],
                "intent": control["intent"],
                "apply_behavior": control["apply_behavior"],
                "plan": _yes_no(control["plan"]),
                "apply": _yes_no(control["apply"]),
                "rollback": control["rollback"],
                "playbooks": ";".join(control["playbooks"]),
                "nist_csf": ";".join(frameworks["nist_csf"]),
                "iso_27001": ";".join(frameworks["iso_27001"]),
                "cis": frameworks["cis"],
            }
        )
    return stream.getvalue()
