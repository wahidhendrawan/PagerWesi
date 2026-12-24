"""Export PagerWesi findings as a native security-findings v0.1 bundle.

The bundle follows the shared ``security-findings`` v0.1 schemas for findings,
evidence, and the bundle envelope: ``fail``, ``error``, and ``manual`` results
become open findings with one evidence record each; ``pass`` and ``skip``
results are excluded and counted in ``attributes.filter`` and
``attributes.report_summary``. The mapping matches the PagerWesi v0.1 adapter
so consumers get the same IDs, hashes, and fields from either path.

Values are only transformed, never invented: an empty remediation is omitted,
an empty evidence string produces an evidence record without content, and a
value outside the v0.1 limits raises :class:`SecurityFindingsError` instead of
being silently truncated. Duplicate control/resource pairs get a ``:2``, ``:3``
suffix so every finding ID stays unique and deterministic.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from cloud.finding_utils import (
    finding_value,
    normalized_severity,
    normalized_status,
)
from cloud.version import __version__

SCHEMA_VERSION = "0.1"
TOOL = "PagerWesi"
TOOL_URL = "https://github.com/wahidhendrawan/PagerWesi"
SEVERITIES = ("info", "low", "medium", "high", "critical")
STATUSES = (
    "open",
    "triaged",
    "in_progress",
    "resolved",
    "accepted",
    "false_positive",
)
INCLUDED_STATUSES = ("fail", "error", "manual")
STATUS_MAP = {"fail": "open", "error": "open", "manual": "open"}
EXCLUDED_STATUSES = ("pass", "skip")
KNOWN_FIELDS = frozenset(
    {
        "control_id",
        "title",
        "status",
        "severity",
        "resource",
        "evidence",
        "remediation",
        "benchmark",
        "changed",
        "planned",
        "before",
        "after",
    }
)
_EVIDENCE_SUMMARY_LIMIT = 500

_FILE_LINE = re.compile(r"^(?P<path>.+):(?P<line>[0-9]+)$")
_MISSING = object()


class SecurityFindingsError(ValueError):
    """Raised when a finding cannot be mapped without guessing or truncating."""


def _stable_digest(*parts: object, length: int = 12) -> str:
    payload = "\x00".join(str(part) for part in parts).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:length]


def _id_component(text: str) -> str:
    cleaned = "".join(
        char if char.isalnum() or char in "._-" else "-" for char in text
    ).strip("-.")
    return cleaned or "item"


def _sha256_prefixed(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _one_line(text: str, limit: int = _EVIDENCE_SUMMARY_LIMIT) -> str:
    flattened = " ".join(text.split())
    if len(flattened) <= limit:
        return flattened
    return flattened[: limit - 3].rstrip() + "..."


def _normalize_timestamp(value: Any, *, field: str = "generated_at") -> str:
    if isinstance(value, datetime):
        current = value
        if current.tzinfo is None:
            raise SecurityFindingsError(f"{field} must include a UTC offset")
        return current.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if not isinstance(value, str) or not value.strip():
        raise SecurityFindingsError(f"{field} must be a non-empty RFC 3339 timestamp")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise SecurityFindingsError(
            f"{field} is not an RFC 3339 timestamp: {value!r}"
        ) from exc
    if parsed.tzinfo is None:
        raise SecurityFindingsError(f"{field} must include a UTC offset: {value!r}")
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    )


def _has_field(finding: Any, key: str) -> bool:
    if isinstance(finding, Mapping):
        return key in finding
    return hasattr(finding, key)


def _require_text(
    finding: Any,
    key: str,
    *,
    where: str,
    max_length: int,
) -> str:
    value = finding_value(finding, key, _MISSING)
    if value is _MISSING:
        raise SecurityFindingsError(f"{where}: missing required field '{key}'")
    if not isinstance(value, str):
        raise SecurityFindingsError(
            f"{where}: '{key}' must be a string, got {type(value).__name__}"
        )
    if not value.strip():
        raise SecurityFindingsError(f"{where}: '{key}' must not be empty")
    if len(value) > max_length:
        raise SecurityFindingsError(
            f"{where}: '{key}' is longer than {max_length} characters"
        )
    return value


def _optional_text(
    finding: Any,
    key: str,
    *,
    where: str,
    max_length: int,
) -> str | None:
    value = finding_value(finding, key, None)
    if value is None:
        return None
    if not isinstance(value, str):
        raise SecurityFindingsError(
            f"{where}: '{key}' must be a string, got {type(value).__name__}"
        )
    if len(value) > max_length:
        raise SecurityFindingsError(
            f"{where}: '{key}' is longer than {max_length} characters"
        )
    return value


def _optional_bool(finding: Any, key: str, *, where: str) -> bool | None:
    value = finding_value(finding, key, None)
    if value is None:
        return None
    if not isinstance(value, bool):
        raise SecurityFindingsError(
            f"{where}: '{key}' must be a boolean, got {type(value).__name__}"
        )
    return value


def _file_line(resource: str) -> tuple[str, int] | None:
    """Split '<path>:<line>' when the left side looks like a path, not 'aws:account:123'."""
    match = _FILE_LINE.match(resource)
    if match is None:
        return None
    path = match.group("path")
    if "/" not in path and "\\" not in path and "." not in path:
        return None
    return path, int(match.group("line"))


def asset_for(resource: str, control_id: str) -> dict[str, str]:
    """Map a PagerWesi resource string to the shared asset object."""
    located = _file_line(resource)
    if located is not None:
        path, line = located
        return {"type": "file", "id": path, "location": f"line {line}"}
    if control_id.startswith("SECRETS-") and not resource.startswith("secrets:"):
        return {"type": "file", "id": resource}
    if resource.startswith("aws:account:"):
        return {"type": "account", "id": resource}
    if resource.startswith(
        ("arn:", "//", "projects/", "/projects/", "subscriptions/", "/subscriptions/")
    ):
        return {"type": "cloud_resource", "id": resource}
    if resource.startswith(("cluster/", "k8s:")):
        return {"type": "kubernetes_resource", "id": resource}
    if resource.startswith("host:"):
        return {"type": "host", "id": resource}
    return {"type": "resource", "id": resource}


def _items(report: Any) -> tuple[list[Any], Mapping[str, Any] | None]:
    if isinstance(report, Mapping):
        items = report.get("findings")
        if not isinstance(items, list):
            raise SecurityFindingsError(
                "expected an object with a 'findings' list, or a list of findings"
            )
        summary = report.get("summary")
        if summary is not None and not isinstance(summary, Mapping):
            raise SecurityFindingsError("report 'summary' must be an object when present")
        return list(items), summary
    if isinstance(report, (str, bytes)) or not isinstance(report, Sequence):
        raise SecurityFindingsError(
            "expected an object with a 'findings' list, or a list of findings"
        )
    return list(report), None


def _evidence_for(
    *,
    finding_id: str,
    control_id: str,
    status: str,
    asset: Mapping[str, str],
    resource: str,
    evidence_text: str | None,
    benchmark: str | None,
    timestamp: str,
) -> dict[str, Any]:
    evidence_id = "ev:" + _stable_digest(finding_id, length=16)
    if evidence_text:
        summary = _one_line(f"{control_id}: {evidence_text}")
    else:
        summary = _one_line(
            f"{control_id}: no evidence text was recorded by PagerWesi"
        )
    record: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "id": evidence_id,
        "finding_id": finding_id,
        "kind": "match" if status == "fail" else "log",
        "source_tool": TOOL,
        "collected_at": timestamp,
        "summary": summary,
    }
    if evidence_text:
        record["content"] = evidence_text
    record["asset"] = dict(asset)
    record["reference"] = resource
    if evidence_text:
        record["hash"] = _sha256_prefixed(evidence_text)
        record["size_bytes"] = len(evidence_text.encode("utf-8"))
    metadata: dict[str, Any] = {"control_id": control_id, "source_status": status}
    if benchmark is not None:
        metadata["benchmark"] = benchmark
    record["metadata"] = metadata
    return record


def _summarize(findings: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    by_status = {status: 0 for status in STATUSES}
    by_severity = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        by_status[finding["status"]] += 1
        by_severity[finding["severity"]] += 1
    return {"total": len(findings), "by_status": by_status, "by_severity": by_severity}


def _source(tool_version: str | None) -> dict[str, str]:
    if tool_version is not None:
        if not isinstance(tool_version, str) or not tool_version.strip():
            raise SecurityFindingsError("tool_version must be a non-empty string")
        tool_version = tool_version.strip()
    source: dict[str, str] = {"tool": TOOL}
    if tool_version:
        source["version"] = tool_version
    source["url"] = TOOL_URL
    return source


def convert(
    report: Any,
    *,
    generated_at: str | datetime | None = None,
    tool_version: str | None = __version__,
    report_summary: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Convert PagerWesi findings (or a JSON report) into a v0.1 bundle."""
    if generated_at is None:
        timestamp = _utc_now()
        timestamp_source = "adapter_clock"
    else:
        timestamp = _normalize_timestamp(generated_at)
        timestamp_source = "option"
    source = _source(tool_version)
    items, raw_summary = _items(report)
    if report_summary is not None:
        raw_summary = report_summary

    findings: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = []
    excluded = {status: 0 for status in EXCLUDED_STATUSES}
    id_counts: dict[str, int] = {}

    for index, item in enumerate(items):
        where = f"finding[{index}]"
        if not isinstance(item, Mapping) and not _has_field(item, "control_id"):
            raise SecurityFindingsError(f"{where}: must be an object")
        control_id = _require_text(item, "control_id", where=where, max_length=128)
        title = _require_text(item, "title", where=where, max_length=512)
        status_raw = normalized_status(item)
        severity_raw = normalized_severity(item)
        resource = _require_text(item, "resource", where=where, max_length=1024)

        status = status_raw.strip().lower()
        severity = severity_raw.strip().lower()
        if severity not in SEVERITIES:
            raise SecurityFindingsError(
                f"{where}: unsupported severity {severity_raw!r}; expected one of "
                f"{', '.join(SEVERITIES)}"
            )
        if status in EXCLUDED_STATUSES:
            excluded[status] += 1
            continue
        if status not in STATUS_MAP:
            raise SecurityFindingsError(
                f"{where}: unsupported status {status_raw!r}; expected fail, error, "
                "manual, pass, or skip"
            )

        evidence_text = _optional_text(
            item, "evidence", where=where, max_length=8192
        )
        if evidence_text == "":
            evidence_text = None
        remediation = _optional_text(
            item, "remediation", where=where, max_length=8192
        )
        if remediation == "":
            remediation = None
        benchmark = _optional_text(item, "benchmark", where=where, max_length=256)
        changed = _optional_bool(item, "changed", where=where)
        planned = _optional_bool(item, "planned", where=where)

        asset = asset_for(resource, control_id)
        base_id = (
            f"pagerwesi:{_id_component(control_id)}:"
            f"{_stable_digest(control_id, resource)}"
        )
        occurrence = id_counts.get(base_id, 0) + 1
        id_counts[base_id] = occurrence
        finding_id = base_id if occurrence == 1 else f"{base_id}:{occurrence}"
        evidence_record = _evidence_for(
            finding_id=finding_id,
            control_id=control_id,
            status=status,
            asset=asset,
            resource=resource,
            evidence_text=evidence_text,
            benchmark=benchmark,
            timestamp=timestamp,
        )
        attributes: dict[str, Any] = {"source_status": status}
        if benchmark is not None:
            attributes["benchmark"] = benchmark
        if changed is not None:
            attributes["changed"] = changed
        if planned is not None:
            attributes["planned"] = planned
        if _has_field(item, "before"):
            attributes["before"] = finding_value(item, "before")
        if _has_field(item, "after"):
            attributes["after"] = finding_value(item, "after")
        if isinstance(item, Mapping):
            extra = {
                key: value for key, value in item.items() if key not in KNOWN_FIELDS
            }
            if extra:
                attributes["source_extra"] = extra

        category = "secret" if control_id.startswith("SECRETS-") else "configuration"
        finding: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "id": finding_id,
            "source": dict(source),
            "title": title,
            "severity": severity,
            "status": STATUS_MAP[status],
            "category": category,
            "created_at": timestamp,
            "asset": asset,
            "identifiers": {"control_id": control_id},
            "evidence": [evidence_record["id"]],
        }
        if remediation is not None:
            finding["remediation"] = remediation
        finding["attributes"] = attributes

        findings.append(finding)
        evidence.append(evidence_record)

    attributes_out: dict[str, Any] = {}
    if raw_summary is not None:
        attributes_out["report_summary"] = dict(raw_summary)
    attributes_out["filter"] = {
        "included_source_statuses": list(INCLUDED_STATUSES),
        "excluded_source_statuses": {
            "pass": excluded["pass"],
            "skip": excluded["skip"],
        },
    }
    attributes_out["timestamp_source"] = timestamp_source

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": timestamp,
        "source": source,
        "findings": findings,
        "evidence": evidence,
        "summary": _summarize(findings),
        "attributes": attributes_out,
    }


def export_security_findings(
    findings: Any,
    *,
    generated_at: str | datetime | None = None,
    tool_version: str | None = __version__,
    report_summary: Mapping[str, Any] | None = None,
) -> str:
    """Render a complete security-findings v0.1 bundle as JSON text."""
    bundle = convert(
        findings,
        generated_at=generated_at,
        tool_version=tool_version,
        report_summary=report_summary,
    )
    return json.dumps(bundle, indent=2, ensure_ascii=False) + "\n"
