"""Export PagerWesi findings as an OSCAL 1.1.3 assessment-results document.

The exporter maps each audited control to an OSCAL observation and finding.
Non-satisfied results (``fail``, ``error``, and ``manual``) also produce an
OSCAL risk with a recommended remediation when the finding carries one.
``skip`` results are not represented because OSCAL's objective status only
expresses ``satisfied`` or ``not-satisfied``; ``pass`` results become
``satisfied`` findings so the evidence covers the full evaluated scope.

Identifiers are deterministic UUIDv5 values derived from the control ID and
resource, so repeated exports of the same assessment keep stable IDs. The
document is only as trustworthy as the findings it maps: PagerWesi controls
are project baselines, and the default ``import-ap`` reference is a URN
placeholder until an operator supplies a real assessment-plan URL.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Any

from cloud.control_registry import CONTROL_METADATA
from cloud.coverage import provider_for_control
from cloud.finding_utils import (
    finding_control_id,
    finding_value,
    normalized_severity,
    normalized_status,
)
from cloud.version import __version__

OSCAL_VERSION = "1.1.3"
DEFAULT_PLAN_HREF = "urn:pagerwesi:assessment-plan:{provider}"
_NAMESPACE = uuid.uuid5(
    uuid.NAMESPACE_URL, "https://github.com/wahidhendrawan/PagerWesi/oscal"
)

# PagerWesi status -> (OSCAL objective state, OSCAL objective reason).
_STATUS_MAP: dict[str, tuple[str, str]] = {
    "pass": ("satisfied", "pass"),
    "fail": ("not-satisfied", "fail"),
    "error": ("not-satisfied", "other"),
    "manual": ("not-satisfied", "other"),
}
_SKIPPED_STATUS = "skip"
_FRAMEWORK_LABELS = (
    ("nist_csf", "nist-csf"),
    ("iso_27001", "iso-27001"),
)


def _clean(value: Any, fallback: str) -> str:
    """Collapse whitespace so values satisfy OSCAL's StringDatatype pattern."""
    text = " ".join(str(value if value is not None else "").split())
    return text or fallback


def _timestamp(moment: datetime | None) -> str:
    current = moment or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    current = current.astimezone(timezone.utc).replace(microsecond=0)
    return current.isoformat().replace("+00:00", "Z")


def _uuid(kind: str, *parts: str) -> str:
    return str(uuid.uuid5(_NAMESPACE, "|".join((kind, *parts))))


def _resolve_provider(provider: str | None, findings: Sequence[Any]) -> str:
    if provider and provider.strip():
        return _clean(provider, "unknown")
    names = {
        provider_for_control(finding_control_id(finding)) for finding in findings
    }
    names.discard("unknown")
    if len(names) == 1:
        return next(iter(names))
    return "all" if names else "unknown"


def _status_of(finding: Any) -> str:
    status = normalized_status(finding)
    if status == _SKIPPED_STATUS or status in _STATUS_MAP:
        return status
    raise ValueError(f"Unsupported finding status for OSCAL export: {status!r}")


def _frameworks_for(control_id: str) -> list[tuple[str, str]]:
    metadata = CONTROL_METADATA.get(control_id)
    if metadata is None:
        return []
    frameworks = [
        (label, ref)
        for attribute, label in _FRAMEWORK_LABELS
        for ref in getattr(metadata, attribute)
    ]
    if metadata.cis:
        frameworks.append(("cis", metadata.cis))
    return frameworks


def _framework_props(control_id: str) -> list[dict[str, str]]:
    return [
        {"name": name, "value": _clean(value, "unknown")}
        for name, value in _frameworks_for(control_id)
    ]


def _props(*pairs: tuple[str, Any]) -> list[dict[str, str]]:
    return [
        {"name": name, "value": _clean(value, "none")}
        for name, value in pairs
    ]


def _fingerprint(findings: Sequence[Any]) -> str:
    material = [
        [
            finding_control_id(finding),
            str(finding_value(finding, "resource", "")),
            normalized_status(finding),
            normalized_severity(finding),
            str(finding_value(finding, "evidence", "")),
        ]
        for finding in findings
    ]
    return hashlib.sha256(
        json.dumps(material, ensure_ascii=False).encode("utf-8")
    ).hexdigest()


def assessment_results(
    findings: Sequence[Any],
    *,
    provider: str | None = None,
    plan_href: str | None = None,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """Build the inner OSCAL ``assessment-results`` object."""
    items = list(findings)
    provider_name = _resolve_provider(provider, items)
    timestamp = _timestamp(generated_at)
    href = _clean(
        plan_href or DEFAULT_PLAN_HREF.format(provider=provider_name),
        DEFAULT_PLAN_HREF.format(provider="unknown"),
    )

    benchmarks = sorted(
        {
            _clean(finding_value(finding, "benchmark", ""), "")
            for finding in items
        }
        - {""}
    )
    benchmark_label = ", ".join(benchmarks) if benchmarks else "Project baseline v1"

    fingerprint = _fingerprint(items)
    observations: list[dict[str, Any]] = []
    oscal_findings: list[dict[str, Any]] = []
    risks: list[dict[str, Any]] = []
    counts = {"pass": 0, "fail": 0, "error": 0, "manual": 0, "skip": 0}
    evaluated: set[str] = set()
    seen: dict[tuple[str, str], int] = {}

    for finding in items:
        status = _status_of(finding)
        counts[status] += 1
        if status == _SKIPPED_STATUS:
            continue

        control_id = _clean(finding_control_id(finding), "unknown")
        title = _clean(finding_value(finding, "title", ""), control_id)
        resource = _clean(finding_value(finding, "resource", ""), "unknown")
        evidence = _clean(finding_value(finding, "evidence", ""), "")
        remediation = _clean(finding_value(finding, "remediation", ""), "")
        severity = _clean(normalized_severity(finding), "info")
        benchmark = _clean(
            finding_value(finding, "benchmark", ""), "Project baseline v1"
        )
        metadata = CONTROL_METADATA.get(control_id)
        target_name = _clean(
            metadata.target if metadata else resource, resource
        )
        intent = _clean(
            metadata.intent if metadata else title, "Control objective assessed by PagerWesi"
        )
        apply_behavior = metadata.apply_behavior if metadata else "Report only"
        evaluated.add(control_id)

        occurrence_key = (control_id, resource)
        occurrence = seen.get(occurrence_key, 0)
        seen[occurrence_key] = occurrence + 1
        occurrence_part = str(occurrence) if occurrence else ""
        finding_uuid = _uuid("finding", control_id, resource, occurrence_part)
        observation_uuid = _uuid("observation", finding_uuid)
        risk_uuid = _uuid("risk", finding_uuid)

        status_props = _props(
            ("pagerwesi-status", status),
            ("pagerwesi-severity", severity),
            ("pagerwesi-control-id", control_id),
            ("pagerwesi-resource", resource),
            ("pagerwesi-provider", provider_name),
        )
        observation: dict[str, Any] = {
            "uuid": observation_uuid,
            "title": f"{control_id}: {title}",
            "description": evidence
            or f"{control_id} returned status {status} for {resource}.",
            "props": status_props,
            "methods": ["TEST"],
            "types": ["control-objective"] if status == "pass" else ["finding"],
            "collected": timestamp,
        }
        observations.append(observation)

        state, reason = _STATUS_MAP[status]
        target: dict[str, Any] = {
            "type": "objective-id",
            "target-id": control_id,
            "title": title,
            "description": intent,
            "props": _props(
                ("pagerwesi-benchmark", benchmark),
                ("pagerwesi-apply-behavior", apply_behavior),
            )
            + _framework_props(control_id),
            "status": {"state": state, "reason": reason},
        }
        finding_record: dict[str, Any] = {
            "uuid": finding_uuid,
            "title": f"{control_id}: {title}",
            "description": evidence or f"{control_id} returned status {status}.",
            "props": _props(
                ("pagerwesi-status", status),
                ("pagerwesi-severity", severity),
                ("pagerwesi-control-id", control_id),
                ("pagerwesi-resource", resource),
                ("pagerwesi-provider", provider_name),
                ("pagerwesi-benchmark", benchmark),
            )
            + _framework_props(control_id),
            "target": target,
            "related-observations": [{"observation-uuid": observation_uuid}],
        }

        if status != "pass":
            risk: dict[str, Any] = {
                "uuid": risk_uuid,
                "title": f"{control_id}: {title}",
                "description": f"{status.upper()} finding for {resource} on {target_name}.",
                "statement": evidence
                or f"The objective for {control_id} is not satisfied for {resource}.",
                "props": _props(
                    ("pagerwesi-status", status),
                    ("pagerwesi-severity", severity),
                    ("pagerwesi-control-id", control_id),
                    ("pagerwesi-resource", resource),
                ),
                "status": "open",
                "related-observations": [{"observation-uuid": observation_uuid}],
            }
            if remediation:
                risk["remediations"] = [
                    {
                        "uuid": _uuid("remediation", risk_uuid),
                        "lifecycle": "recommendation",
                        "title": f"Remediate {control_id}",
                        "description": remediation,
                        "props": _props(
                            ("pagerwesi-apply-behavior", apply_behavior)
                        ),
                    }
                ]
            risks.append(risk)
            finding_record["related-risks"] = [{"risk-uuid": risk_uuid}]

        oscal_findings.append(finding_record)

    if evaluated:
        reviewed_controls: dict[str, Any] = {
            "description": (
                f"Controls evaluated by PagerWesi for {provider_name}; "
                "project baseline v1, not a licensed benchmark certification."
            ),
            "control-selections": [
                {
                    "description": "Controls with a pass, fail, error, or manual result.",
                    "include-controls": [
                        {"control-id": control_id} for control_id in sorted(evaluated)
                    ],
                }
            ],
        }
    else:
        reviewed_controls = {
            "description": "No controls were evaluated in this run.",
            "control-selections": [
                {"description": "No controls with an objective result."}
            ],
        }

    result_uuid = _uuid(
        "result",
        provider_name,
        timestamp,
        fingerprint,
    )
    result: dict[str, Any] = {
        "uuid": result_uuid,
        "title": f"PagerWesi {provider_name} assessment results",
        "description": (
            "Security baseline assessment generated from PagerWesi findings. "
            "Review the accompanying findings report for raw evidence and context."
        ),
        "start": timestamp,
        "end": timestamp,
        "props": _props(
            ("pagerwesi-provider", provider_name),
            ("pagerwesi-benchmark", benchmark_label),
            ("pagerwesi-controls-evaluated", len(evaluated)),
            ("pagerwesi-pass", counts["pass"]),
            ("pagerwesi-fail", counts["fail"]),
            ("pagerwesi-error", counts["error"]),
            ("pagerwesi-manual", counts["manual"]),
            ("pagerwesi-skipped", counts["skip"]),
        ),
        "reviewed-controls": reviewed_controls,
    }
    if observations:
        result["observations"] = observations
    if oscal_findings:
        result["findings"] = oscal_findings
    if risks:
        result["risks"] = risks

    metadata_record: dict[str, Any] = {
        "title": f"PagerWesi assessment results ({provider_name})",
        "last-modified": timestamp,
        "version": __version__,
        "oscal-version": OSCAL_VERSION,
        "props": _props(
            ("pagerwesi-provider", provider_name),
            ("pagerwesi-tool", "PagerWesi"),
            ("pagerwesi-tool-version", __version__),
            ("pagerwesi-benchmark", benchmark_label),
        ),
    }

    return {
        "uuid": _uuid("assessment-results", provider_name, timestamp, fingerprint),
        "metadata": metadata_record,
        "import-ap": {
            "href": href,
            "remarks": (
                "PagerWesi does not emit an assessment plan. Set --oscal-plan-href to the "
                "assessment-plan URL used by your GRC process, or treat this reference as "
                "the PagerWesi baseline definition."
            ),
        },
        "results": [result],
    }


def export_oscal(
    findings: Sequence[Any],
    *,
    provider: str | None = None,
    plan_href: str | None = None,
    generated_at: datetime | None = None,
) -> str:
    """Render a complete OSCAL assessment-results document as JSON text."""
    document = {
        "assessment-results": assessment_results(
            findings,
            provider=provider,
            plan_href=plan_href,
            generated_at=generated_at,
        )
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def finding_provider_label(finding: Any) -> str:
    """Provider label for a single finding; exposed for report/CLI callers."""
    return provider_for_control(finding_control_id(finding))
