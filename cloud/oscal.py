"""Export PagerWesi findings as OSCAL 1.1.3 documents.

Three documents are supported:

* ``assessment-results`` - one observation per evaluated finding, one OSCAL
  finding per evaluated control, and an open risk with a remediation
  recommendation for every non-satisfied result (``fail``, ``error``,
  ``manual``). ``skip`` results are not represented because OSCAL objective
  status only expresses ``satisfied`` or ``not-satisfied``.
* ``assessment-plan`` - the planned control scope, the assessment platform, and
  one task per control, so the results can point ``import-ap`` at a real plan.
* ``plan-of-action-and-milestones`` - the open findings, observations, and
  risks above turned into POA&M items with one item per non-satisfied control.

Identifiers are deterministic UUIDv5 values derived from the control ID and
resource, so repeated exports of the same assessment keep stable IDs across
documents. PagerWesi controls are project baselines; the default ``import-ap``
and ``import-ssp`` references are URN placeholders until an operator supplies
real document URLs.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Mapping, Sequence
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
DEFAULT_SSP_HREF = "urn:pagerwesi:ssp:{provider}"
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
_OPEN_STATUSES = frozenset({"fail", "error", "manual"})
_FRAMEWORK_LABELS = (
    ("nist_csf", "nist-csf"),
    ("iso_27001", "iso-27001"),
)
_IMPORT_AP_REMARKS = (
    "Set --oscal-plan-href to the assessment-plan URL used by your GRC process "
    "(for example the document written by --export-oscal-plan), or treat this "
    "reference as the PagerWesi baseline definition."
)
_IMPORT_SSP_REMARKS = (
    "PagerWesi does not emit a system security plan. Set --oscal-ssp-href to the "
    "SSP URL used by your organization, or treat this reference as the PagerWesi "
    "baseline definition."
)


class NoPOAMItemsError(ValueError):
    """Raised when a POA&M export has no non-satisfied finding to track."""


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


def _prop_value(props: Sequence[Mapping[str, str]], name: str, fallback: str) -> str:
    for item in props:
        if item.get("name") == name:
            return str(item.get("value", fallback))
    return fallback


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


def _benchmark_label(findings: Sequence[Any]) -> str:
    benchmarks = sorted(
        {
            _clean(finding_value(finding, "benchmark", ""), "")
            for finding in findings
        }
        - {""}
    )
    return ", ".join(benchmarks) if benchmarks else "Project baseline v1"


def _assessment_platform() -> dict[str, Any]:
    """The assessment platform shared by the plan and POA&M documents."""
    return {
        "uuid": _uuid("assessment-platform", "pagerwesi"),
        "title": "PagerWesi",
        "props": _props(
            ("pagerwesi-tool", "PagerWesi"),
            ("pagerwesi-tool-version", __version__),
        ),
    }


def _ssp_href(ssp_href: str | None, provider_name: str) -> str:
    return _clean(
        ssp_href or DEFAULT_SSP_HREF.format(provider=provider_name),
        DEFAULT_SSP_HREF.format(provider="unknown"),
    )


def _records(
    items: list[Any], *, provider_name: str, timestamp: str
) -> dict[str, Any]:
    """Map findings to OSCAL observations, findings, and open risks."""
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
            metadata.intent if metadata else title,
            "Control objective assessed by PagerWesi",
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

    return {
        "observations": observations,
        "findings": oscal_findings,
        "risks": risks,
        "counts": counts,
        "evaluated": evaluated,
    }


def _reviewed_controls(
    control_ids: Sequence[str], *, provider_name: str, benchmark_label: str
) -> dict[str, Any]:
    ordered = sorted(set(control_ids))
    if not ordered:
        return {
            "description": "No controls were evaluated in this run.",
            "control-selections": [
                {"description": "No controls with an objective result."}
            ],
        }
    return {
        "description": (
            f"Controls evaluated by PagerWesi for {provider_name}; "
            "project baseline v1, not a licensed benchmark certification."
        ),
        "control-selections": [
            {
                "description": "Controls with a pass, fail, error, or manual result.",
                "props": _props(
                    ("pagerwesi-provider", provider_name),
                    ("pagerwesi-benchmark", benchmark_label),
                ),
                "include-controls": [
                    {"control-id": control_id} for control_id in ordered
                ],
            }
        ],
    }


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
    benchmark_label = _benchmark_label(items)
    fingerprint = _fingerprint(items)
    records = _records(items, provider_name=provider_name, timestamp=timestamp)
    observations = records["observations"]
    oscal_findings = records["findings"]
    risks = records["risks"]
    counts = records["counts"]
    evaluated = records["evaluated"]

    reviewed_controls = _reviewed_controls(
        list(evaluated), provider_name=provider_name, benchmark_label=benchmark_label
    )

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
            "remarks": _IMPORT_AP_REMARKS,
        },
        "results": [result],
    }


def assessment_plan(
    findings: Sequence[Any],
    *,
    provider: str | None = None,
    ssp_href: str | None = None,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """Build the inner OSCAL ``assessment-plan`` object.

    The planned scope is every control that appears in the findings, including
    controls reported as ``skip``, because those controls were part of the audit
    scope even when no objective result was produced.
    """
    items = list(findings)
    provider_name = _resolve_provider(provider, items)
    timestamp = _timestamp(generated_at)
    benchmark_label = _benchmark_label(items)
    controls = sorted(
        {_clean(finding_control_id(finding), "unknown") for finding in items}
    )
    scope_fingerprint = hashlib.sha256(
        json.dumps(controls, ensure_ascii=False).encode("utf-8")
    ).hexdigest()

    tasks: list[dict[str, Any]] = []
    for control_id in controls:
        metadata = CONTROL_METADATA.get(control_id)
        intent = _clean(
            metadata.intent if metadata else control_id,
            "Control objective assessed by PagerWesi",
        )
        target_name = _clean(
            metadata.target if metadata else "the in-scope resources",
            "the in-scope resources",
        )
        apply_behavior = metadata.apply_behavior if metadata else "Report only"
        tasks.append(
            {
                "uuid": _uuid("task", control_id, provider_name),
                "type": "action",
                "title": f"Assess {control_id}: {intent}",
                "description": (
                    f"Run PagerWesi control {control_id} against {target_name} and "
                    f"record evidence for {benchmark_label}."
                ),
                "props": _props(
                    ("pagerwesi-control-id", control_id),
                    ("pagerwesi-provider", provider_name),
                    ("pagerwesi-benchmark", benchmark_label),
                    ("pagerwesi-apply-behavior", apply_behavior),
                )
                + _framework_props(control_id),
            }
        )

    if controls:
        control_selection: dict[str, Any] = {
            "description": (
                f"Controls in scope for the PagerWesi {provider_name} baseline "
                "assessment, including controls that produced no objective result."
            ),
            "props": _props(
                ("pagerwesi-provider", provider_name),
                ("pagerwesi-benchmark", benchmark_label),
            ),
            "include-controls": [
                {"control-id": control_id} for control_id in controls
            ],
        }
    else:
        control_selection = {"description": "No controls in scope."}

    plan: dict[str, Any] = {
        "uuid": _uuid(
            "assessment-plan", provider_name, timestamp, scope_fingerprint
        ),
        "metadata": {
            "title": f"PagerWesi assessment plan ({provider_name})",
            "last-modified": timestamp,
            "version": __version__,
            "oscal-version": OSCAL_VERSION,
            "props": _props(
                ("pagerwesi-provider", provider_name),
                ("pagerwesi-tool", "PagerWesi"),
                ("pagerwesi-tool-version", __version__),
                ("pagerwesi-benchmark", benchmark_label),
                ("pagerwesi-planned-controls", len(controls)),
            ),
        },
        "import-ssp": {
            "href": _ssp_href(ssp_href, provider_name),
            "remarks": _IMPORT_SSP_REMARKS,
        },
        "reviewed-controls": {
            "description": (
                f"Controls planned for assessment by PagerWesi for {provider_name}; "
                "project baseline v1, not a licensed benchmark certification."
            ),
            "control-selections": [control_selection],
        },
        "assessment-assets": {
            "assessment-platforms": [_assessment_platform()],
        },
    }
    if tasks:
        plan["tasks"] = tasks
    return plan


def plan_of_action_and_milestones(
    findings: Sequence[Any],
    *,
    provider: str | None = None,
    ssp_href: str | None = None,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """Build the inner OSCAL ``plan-of-action-and-milestones`` object.

    Only non-satisfied results (``fail``, ``error``, ``manual``) become POA&M
    items; each item references the finding, observation, and open risk with the
    same UUIDs used by the assessment-results export. OSCAL requires at least
    one ``poam-item``, so an export with no open items raises
    :class:`NoPOAMItemsError` instead of writing a schema-invalid document.
    """
    items = list(findings)
    provider_name = _resolve_provider(provider, items)
    timestamp = _timestamp(generated_at)
    benchmark_label = _benchmark_label(items)
    records = _records(items, provider_name=provider_name, timestamp=timestamp)
    counts = records["counts"]

    observations_by_uuid = {
        observation["uuid"]: observation for observation in records["observations"]
    }
    risks_by_uuid = {risk["uuid"]: risk for risk in records["risks"]}
    open_findings = [
        finding
        for finding in records["findings"]
        if finding["target"]["status"]["state"] == "not-satisfied"
    ]
    if not open_findings:
        raise NoPOAMItemsError(
            "no non-satisfied findings to track; an OSCAL POA&M requires at least "
            "one poam-item"
        )

    platform = _assessment_platform()
    poam_observations: list[dict[str, Any]] = []
    poam_findings: list[dict[str, Any]] = []
    poam_risks: list[dict[str, Any]] = []
    poam_items: list[dict[str, Any]] = []
    for finding in open_findings:
        observation_uuid = finding["related-observations"][0]["observation-uuid"]
        risk_uuid = finding["related-risks"][0]["risk-uuid"]
        observation = observations_by_uuid[observation_uuid]
        risk = risks_by_uuid[risk_uuid]
        control_id = _prop_value(finding["props"], "pagerwesi-control-id", "unknown")
        status = _prop_value(finding["props"], "pagerwesi-status", "fail")
        resource = _prop_value(finding["props"], "pagerwesi-resource", "unknown")
        description = risk["description"]
        default_observation = f"{control_id} returned status {status} for {resource}."
        if observation["description"] and observation["description"] != default_observation:
            description = f"{description} Evidence: {observation['description']}"

        poam_observations.append(observation)
        poam_findings.append(finding)
        poam_risks.append(risk)
        poam_items.append(
            {
                "uuid": _uuid("poam-item", finding["uuid"]),
                "title": finding["title"],
                "description": description,
                "props": list(finding["props"]),
                "origins": [
                    {
                        "actors": [
                            {
                                "type": "assessment-platform",
                                "actor-uuid": platform["uuid"],
                            }
                        ]
                    }
                ],
                "related-findings": [{"finding-uuid": finding["uuid"]}],
                "related-observations": [
                    {"observation-uuid": observation_uuid}
                ],
                "related-risks": [{"risk-uuid": risk_uuid}],
            }
        )

    open_items = [
        item for item in items if _status_of(item) in _OPEN_STATUSES
    ]
    fingerprint = _fingerprint(open_items)
    document: dict[str, Any] = {
        "uuid": _uuid(
            "plan-of-action-and-milestones",
            provider_name,
            timestamp,
            fingerprint,
        ),
        "metadata": {
            "title": f"PagerWesi plan of action and milestones ({provider_name})",
            "last-modified": timestamp,
            "version": __version__,
            "oscal-version": OSCAL_VERSION,
            "props": _props(
                ("pagerwesi-provider", provider_name),
                ("pagerwesi-tool", "PagerWesi"),
                ("pagerwesi-tool-version", __version__),
                ("pagerwesi-benchmark", benchmark_label),
                ("pagerwesi-poam-items", len(poam_items)),
                ("pagerwesi-fail", counts["fail"]),
                ("pagerwesi-error", counts["error"]),
                ("pagerwesi-manual", counts["manual"]),
                ("pagerwesi-skipped", counts["skip"]),
            ),
        },
        "import-ssp": {
            "href": _ssp_href(ssp_href, provider_name),
            "remarks": _IMPORT_SSP_REMARKS,
        },
        "local-definitions": {
            "assessment-assets": {
                "assessment-platforms": [platform],
            }
        },
        "observations": poam_observations,
        "findings": poam_findings,
        "risks": poam_risks,
        "poam-items": poam_items,
    }
    return document


def _render(document: Mapping[str, Any]) -> str:
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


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
    return _render(document)


def export_oscal_plan(
    findings: Sequence[Any],
    *,
    provider: str | None = None,
    ssp_href: str | None = None,
    generated_at: datetime | None = None,
) -> str:
    """Render a complete OSCAL assessment-plan document as JSON text."""
    document = {
        "assessment-plan": assessment_plan(
            findings,
            provider=provider,
            ssp_href=ssp_href,
            generated_at=generated_at,
        )
    }
    return _render(document)


def export_oscal_poam(
    findings: Sequence[Any],
    *,
    provider: str | None = None,
    ssp_href: str | None = None,
    generated_at: datetime | None = None,
) -> str:
    """Render a complete OSCAL POA&M document as JSON text."""
    document = {
        "plan-of-action-and-milestones": plan_of_action_and_milestones(
            findings,
            provider=provider,
            ssp_href=ssp_href,
            generated_at=generated_at,
        )
    }
    return _render(document)


def finding_provider_label(finding: Any) -> str:
    """Provider label for a single finding; exposed for report/CLI callers."""
    return provider_for_control(finding_control_id(finding))
