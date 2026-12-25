"""Export PagerWesi findings as OSCAL 1.1.3 documents.

Three documents are supported:

* ``assessment-results`` - one observation per evaluated finding, one OSCAL
  finding per evaluated control, and an open risk with a remediation
  recommendation for every non-satisfied result (``fail``, ``error``,
  ``manual``). ``skip`` results are not represented because OSCAL objective
  status only expresses ``satisfied`` or ``not-satisfied``.
* ``assessment-plan`` - the planned control scope, the assessment platform, and
  one task per control. By default the scope is every control in the PagerWesi
  control registry for the assessed provider, so the results can point
  ``import-ap`` at a real plan.
* ``plan-of-action-and-milestones`` - the findings, observations, and risks
  above turned into POA&M items with one item per non-satisfied control, plus
  any satisfied finding whose POA&M lifecycle record is closed.

Optional sidecar inputs add evidence attachments (embedded content, SHA-256
digests, and detached signature metadata) through ``back-matter`` resources and
POA&M lifecycle state (status, owner, deadline, milestones, history, and
closure) through risk fields and remediation tasks. Those inputs describe what
the operator supplied; PagerWesi does not validate signatures or invent
lifecycle history.

Identifiers are deterministic UUIDv5 values derived from the control ID and
resource, so repeated exports of the same assessment keep stable IDs across
documents. PagerWesi controls are project baselines; the default ``import-ap``
and ``import-ssp`` references are URN placeholders until an operator supplies
real document URLs or exports the plan and results together.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml  # type: ignore[import-untyped]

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
_PLAN_SCOPES = frozenset({"registry", "findings"})
_LIFECYCLE_STATUSES = (
    "open",
    "investigating",
    "remediating",
    "deviation-requested",
    "deviation-approved",
    "closed",
)
_MILESTONE_STATUSES = ("open", "in-progress", "completed")
_MAX_EVIDENCE_BYTES = 10 * 1024 * 1024
_MAX_SIGNATURE_BYTES = 1024 * 1024
_MAX_SIDECAR_BYTES = 5 * 1024 * 1024
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_BASE64_RE = re.compile(r"^[0-9A-Za-z+/]+={0,2}$")
_TOKEN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]*$")
_TOKEN_CHARS_RE = re.compile(r"[A-Za-z0-9._-]")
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


class OSCALInputError(ValueError):
    """Raised when an OSCAL evidence or lifecycle input is invalid."""


@dataclass(frozen=True)
class EvidenceSignature:
    """Detached signature metadata supplied for an evidence attachment."""

    algorithm: str
    value: str
    key_id: str = ""
    signed_at: str = ""
    signer: str = ""


@dataclass(frozen=True)
class EvidenceAttachment:
    """One evidence artifact attached to a finding observation."""

    control_id: str
    resource: str
    occurrence: int
    description: str
    title: str
    media_type: str
    filename: str = ""
    href: str = ""
    sha256: str = ""
    size: int | None = None
    content: bytes | None = None
    signature: EvidenceSignature | None = None


@dataclass(frozen=True)
class EvidenceManifest:
    """Evidence attachments loaded from a YAML or JSON manifest."""

    attachments: tuple[EvidenceAttachment, ...]


@dataclass(frozen=True)
class PoamMilestone:
    """A milestone tracked on a POA&M item."""

    title: str
    description: str = ""
    due_date: str = ""
    status: str = "open"
    completed_at: str = ""


@dataclass(frozen=True)
class PoamHistoryEntry:
    """A POA&M status-history entry supplied by the operator."""

    at: str
    status: str
    note: str = ""
    title: str = ""
    actor: str = ""


@dataclass(frozen=True)
class PoamClosure:
    """Closure details for a POA&M item."""

    closed_at: str
    reason: str
    evidence: str = ""
    verified_by: str = ""


@dataclass(frozen=True)
class PoamLifecycleItem:
    """POA&M lifecycle state for one finding."""

    control_id: str
    resource: str
    occurrence: int
    status: str = "open"
    deadline: str = ""
    owner: str = ""
    milestones: tuple[PoamMilestone, ...] = ()
    history: tuple[PoamHistoryEntry, ...] = ()
    closure: PoamClosure | None = None


LifecycleKey = tuple[str, str, int]


_ATTACHMENT_KEYS = frozenset(
    {
        "control_id",
        "resource",
        "occurrence",
        "title",
        "description",
        "path",
        "href",
        "media_type",
        "sha256",
        "signature",
    }
)
_SIGNATURE_KEYS = frozenset({"algorithm", "value", "path", "key_id", "signed_at", "signer"})
_LIFECYCLE_ITEM_KEYS = frozenset(
    {
        "control_id",
        "resource",
        "occurrence",
        "status",
        "deadline",
        "owner",
        "milestones",
        "history",
        "closure",
    }
)
_MILESTONE_KEYS = frozenset({"title", "description", "due_date", "status", "completed_at"})
_HISTORY_KEYS = frozenset({"at", "status", "note", "title", "actor"})
_CLOSURE_KEYS = frozenset({"closed_at", "reason", "evidence", "verified_by"})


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


def _sidecar_error(where: str, message: str) -> OSCALInputError:
    return OSCALInputError(f"{where}: {message}")


def _check_keys(
    mapping: Mapping[Any, Any], allowed: frozenset[str], where: str
) -> None:
    unknown = sorted(str(key) for key in mapping if str(key) not in allowed)
    if unknown:
        raise _sidecar_error(where, "unsupported key(s): " + ", ".join(unknown))


def _sidecar_document(
    path: str | os.PathLike[str], *, label: str
) -> tuple[Path, dict[str, Any]]:
    file_path = Path(path).expanduser()
    try:
        raw = file_path.read_bytes()
    except OSError as exc:
        raise OSCALInputError(f"cannot read {label} {file_path}: {exc}") from exc
    if len(raw) > _MAX_SIDECAR_BYTES:
        raise OSCALInputError(
            f"{label} {file_path} is larger than {_MAX_SIDECAR_BYTES} bytes"
        )
    try:
        document = yaml.safe_load(raw.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise OSCALInputError(
            f"{label} {file_path} is not valid YAML or JSON: {exc}"
        ) from exc
    if not isinstance(document, Mapping):
        raise OSCALInputError(f"{label} {file_path} must be a YAML or JSON mapping")
    version = document.get("version")
    if isinstance(version, bool) or version != 1:
        raise OSCALInputError(f"{label} {file_path} must declare version: 1")
    return file_path.resolve(), dict(document)


def _sidecar_text(
    mapping: Mapping[Any, Any],
    key: str,
    *,
    where: str,
    required: bool = False,
    default: str = "",
) -> str:
    value = mapping.get(key)
    if value is None:
        if required:
            raise _sidecar_error(where, f"{key!r} is required")
        return default
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise _sidecar_error(where, f"{key!r} must be a string")
    text = " ".join(str(value).split())
    if not text:
        if required:
            raise _sidecar_error(where, f"{key!r} must not be empty")
        return default
    return text


def _sidecar_raw_text(
    mapping: Mapping[Any, Any],
    key: str,
    *,
    where: str,
    required: bool = False,
) -> str:
    value = mapping.get(key)
    if value is None:
        if required:
            raise _sidecar_error(where, f"{key!r} is required")
        return ""
    if not isinstance(value, str):
        raise _sidecar_error(where, f"{key!r} must be a string")
    text = value.strip()
    if not text:
        if required:
            raise _sidecar_error(where, f"{key!r} must not be empty")
        return ""
    return text


def _sidecar_count(
    mapping: Mapping[Any, Any], key: str, *, where: str, default: int
) -> int:
    value = mapping.get(key)
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise _sidecar_error(where, f"{key!r} must be a positive integer")
    return value


def _parse_sidecar_timestamp(value: Any, *, field: str) -> str:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError as exc:
            raise OSCALInputError(
                f"{field} is not an RFC 3339 timestamp: {value!r}"
            ) from exc
    else:
        raise OSCALInputError(f"{field} must be an RFC 3339 timestamp")
    if parsed.tzinfo is None:
        raise OSCALInputError(f"{field} must include a UTC offset")
    return _timestamp(parsed)


def _optional_sidecar_timestamp(
    mapping: Mapping[Any, Any], key: str, *, where: str
) -> str:
    value = mapping.get(key)
    if value is None:
        return ""
    return _parse_sidecar_timestamp(value, field=f"{where}.{key}")


def _href(value: str | None, fallback: str, *, field: str) -> str:
    """Normalize an OSCAL href and reject values that are not URI references."""
    text = (value or "").strip() or fallback
    if not text:
        raise OSCALInputError(f"{field} must not be empty")
    invalid = any(
        ord(char) < 0x21 or ord(char) > 0x7E or char in {'"', "\\"} for char in text
    )
    if invalid:
        raise OSCALInputError(
            f"{field} must be an ASCII URI or relative reference without whitespace, "
            f"quotes, or backslashes: {value!r}"
        )
    return text


def _token_filename(name: str) -> str:
    """Return a TokenDatatype-safe file name for ``base64.filename``."""
    cleaned = "".join(
        char if _TOKEN_CHARS_RE.fullmatch(char) else "-" for char in name
    )
    cleaned = re.sub(r"-{2,}", "-", cleaned).strip("-.")
    if not cleaned:
        cleaned = "evidence"
    if not _TOKEN_RE.match(cleaned):
        cleaned = f"evidence-{cleaned}"
    return cleaned[:100].rstrip("-.") or "evidence"


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_bounded_file(
    base_dir: Path,
    raw_path: str,
    *,
    where: str,
    label: str,
    max_bytes: int,
) -> tuple[bytes, Path]:
    candidate = Path(raw_path).expanduser()
    if not candidate.is_absolute():
        candidate = base_dir / candidate
    try:
        data = candidate.read_bytes()
    except OSError as exc:
        raise _sidecar_error(where, f"cannot read {label} {candidate}: {exc}") from exc
    if not data:
        raise _sidecar_error(where, f"{label} {candidate} is empty")
    if len(data) > max_bytes:
        raise _sidecar_error(
            where, f"{label} {candidate} is larger than {max_bytes} bytes"
        )
    return data, candidate


def _load_signature(
    raw: Any, *, where: str, base_dir: Path
) -> EvidenceSignature | None:
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        raise _sidecar_error(where, "must be a mapping")
    _check_keys(raw, _SIGNATURE_KEYS, where)
    algorithm = _sidecar_text(raw, "algorithm", where=where, required=True)
    raw_value = _sidecar_raw_text(raw, "value", where=where)
    raw_path = _sidecar_raw_text(raw, "path", where=where)
    if bool(raw_value) == bool(raw_path):
        raise _sidecar_error(where, "exactly one of 'value' or 'path' is required")
    if raw_path:
        data, _ = _read_bounded_file(
            base_dir,
            raw_path,
            where=where,
            label="signature file",
            max_bytes=_MAX_SIGNATURE_BYTES,
        )
        value = base64.b64encode(data).decode("ascii")
    else:
        if not _BASE64_RE.fullmatch(raw_value):
            raise _sidecar_error(
                where,
                "'value' must be a single-line base64 signature; use 'path' for "
                "binary or armored signature files",
            )
        value = raw_value
    return EvidenceSignature(
        algorithm=algorithm,
        value=value,
        key_id=_sidecar_text(raw, "key_id", where=where),
        signed_at=_optional_sidecar_timestamp(raw, "signed_at", where=where),
        signer=_sidecar_text(raw, "signer", where=where),
    )


def load_evidence_manifest(path: str | os.PathLike[str]) -> EvidenceManifest:
    """Load evidence attachments from a YAML or JSON manifest (``version: 1``).

    Each attachment matches a finding by control ID, resource, and optional
    1-based occurrence. ``path`` embeds the file as base64 with a SHA-256
    digest; ``href`` points at an external copy and carries OSCAL ``hashes``.
    An optional detached ``signature`` is recorded as metadata properties.
    """
    file_path, document = _sidecar_document(path, label="OSCAL evidence manifest")
    _check_keys(
        document,
        frozenset({"version", "attachments"}),
        f"evidence manifest {file_path}",
    )
    raw_attachments = document.get("attachments")
    if not isinstance(raw_attachments, list) or not raw_attachments:
        raise OSCALInputError(
            f"evidence manifest {file_path}: 'attachments' must be a non-empty list"
        )
    base_dir = file_path.parent
    attachments: list[EvidenceAttachment] = []
    for index, raw in enumerate(raw_attachments, start=1):
        where = f"evidence manifest attachments[{index}]"
        if not isinstance(raw, Mapping):
            raise _sidecar_error(where, "must be a mapping")
        _check_keys(raw, _ATTACHMENT_KEYS, where)
        control_id = _sidecar_text(raw, "control_id", where=where, required=True)
        resource = _sidecar_text(raw, "resource", where=where, required=True)
        occurrence = _sidecar_count(raw, "occurrence", where=where, default=1)
        raw_path = _sidecar_raw_text(raw, "path", where=where)
        href = _sidecar_raw_text(raw, "href", where=where)
        if href:
            href = _href(href, "", field=f"{where}.href")
        if not raw_path and not href:
            raise _sidecar_error(where, "at least one of 'path' or 'href' is required")
        media_type = _sidecar_text(
            raw, "media_type", where=where, default="application/octet-stream"
        )
        expected_sha = _sidecar_raw_text(raw, "sha256", where=where).lower()
        if expected_sha and not _SHA256_RE.fullmatch(expected_sha):
            raise _sidecar_error(where, "'sha256' must be 64 hexadecimal characters")
        content: bytes | None = None
        size: int | None = None
        sha256 = expected_sha
        source_name = ""
        if raw_path:
            content, source_path = _read_bounded_file(
                base_dir,
                raw_path,
                where=where,
                label="evidence file",
                max_bytes=_MAX_EVIDENCE_BYTES,
            )
            size = len(content)
            computed = _sha256_hex(content)
            if expected_sha and expected_sha != computed:
                raise _sidecar_error(
                    where,
                    f"'sha256' does not match {raw_path!r}: expected {expected_sha}, "
                    f"computed {computed}",
                )
            sha256 = computed
            source_name = source_path.name
        else:
            source_name = Path(urlsplit(href).path).name or "evidence"
        title = _sidecar_text(raw, "title", where=where)
        if not title:
            title = f"{control_id} evidence: {source_name or 'attachment'}"
        description = _sidecar_text(raw, "description", where=where)
        if not description:
            description = f"Evidence attachment for {control_id} on {resource}."
        attachments.append(
            EvidenceAttachment(
                control_id=control_id,
                resource=resource,
                occurrence=occurrence,
                description=description,
                title=title,
                media_type=media_type,
                filename=_token_filename(source_name or "evidence"),
                href=href,
                sha256=sha256,
                size=size,
                content=content,
                signature=_load_signature(
                    raw.get("signature"), where=f"{where}.signature", base_dir=base_dir
                ),
            )
        )
    return EvidenceManifest(attachments=tuple(attachments))


def _load_milestones(raw: Any, *, where: str) -> tuple[PoamMilestone, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not raw:
        raise _sidecar_error(where, "must be a non-empty list")
    milestones: list[PoamMilestone] = []
    for index, entry in enumerate(raw, start=1):
        item_where = f"{where}[{index}]"
        if not isinstance(entry, Mapping):
            raise _sidecar_error(item_where, "must be a mapping")
        _check_keys(entry, _MILESTONE_KEYS, item_where)
        status = _sidecar_text(entry, "status", where=item_where, default="open").lower()
        if status not in _MILESTONE_STATUSES:
            raise _sidecar_error(
                item_where,
                f"'status' must be one of: {', '.join(_MILESTONE_STATUSES)}",
            )
        completed_at = _optional_sidecar_timestamp(
            entry, "completed_at", where=item_where
        )
        if completed_at and status != "completed":
            raise _sidecar_error(
                item_where, "'completed_at' requires status 'completed'"
            )
        milestones.append(
            PoamMilestone(
                title=_sidecar_text(entry, "title", where=item_where, required=True),
                description=_sidecar_text(entry, "description", where=item_where),
                due_date=_optional_sidecar_timestamp(
                    entry, "due_date", where=item_where
                ),
                status=status,
                completed_at=completed_at,
            )
        )
    return tuple(milestones)


def _load_history(raw: Any, *, where: str) -> tuple[PoamHistoryEntry, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not raw:
        raise _sidecar_error(where, "must be a non-empty list")
    entries: list[PoamHistoryEntry] = []
    for index, entry in enumerate(raw, start=1):
        item_where = f"{where}[{index}]"
        if not isinstance(entry, Mapping):
            raise _sidecar_error(item_where, "must be a mapping")
        _check_keys(entry, _HISTORY_KEYS, item_where)
        at_raw = entry.get("at")
        if at_raw is None:
            raise _sidecar_error(item_where, "'at' is required")
        status = _sidecar_text(entry, "status", where=item_where, required=True).lower()
        if status not in _LIFECYCLE_STATUSES:
            raise _sidecar_error(
                item_where,
                f"'status' must be one of: {', '.join(_LIFECYCLE_STATUSES)}",
            )
        entries.append(
            PoamHistoryEntry(
                at=_parse_sidecar_timestamp(at_raw, field=f"{item_where}.at"),
                status=status,
                note=_sidecar_text(entry, "note", where=item_where),
                title=_sidecar_text(entry, "title", where=item_where),
                actor=_sidecar_text(entry, "actor", where=item_where),
            )
        )
    return tuple(entries)


def _load_closure(raw: Any, *, where: str) -> PoamClosure | None:
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        raise _sidecar_error(where, "must be a mapping")
    _check_keys(raw, _CLOSURE_KEYS, where)
    closed_at_raw = raw.get("closed_at")
    if closed_at_raw is None:
        raise _sidecar_error(where, "'closed_at' is required")
    return PoamClosure(
        closed_at=_parse_sidecar_timestamp(
            closed_at_raw, field=f"{where}.closed_at"
        ),
        reason=_sidecar_text(raw, "reason", where=where, required=True),
        evidence=_sidecar_text(raw, "evidence", where=where),
        verified_by=_sidecar_text(raw, "verified_by", where=where),
    )


def load_poam_lifecycle(
    path: str | os.PathLike[str],
) -> dict[LifecycleKey, PoamLifecycleItem]:
    """Load POA&M lifecycle records from a YAML or JSON file (``version: 1``)."""
    file_path, document = _sidecar_document(path, label="OSCAL POA&M lifecycle file")
    _check_keys(
        document,
        frozenset({"version", "items"}),
        f"POA&M lifecycle file {file_path}",
    )
    raw_items = document.get("items")
    if not isinstance(raw_items, list) or not raw_items:
        raise OSCALInputError(
            f"POA&M lifecycle file {file_path}: 'items' must be a non-empty list"
        )
    lifecycle: dict[LifecycleKey, PoamLifecycleItem] = {}
    for index, raw in enumerate(raw_items, start=1):
        where = f"POA&M lifecycle items[{index}]"
        if not isinstance(raw, Mapping):
            raise _sidecar_error(where, "must be a mapping")
        _check_keys(raw, _LIFECYCLE_ITEM_KEYS, where)
        control_id = _sidecar_text(raw, "control_id", where=where, required=True)
        resource = _sidecar_text(raw, "resource", where=where, required=True)
        occurrence = _sidecar_count(raw, "occurrence", where=where, default=1)
        key = (control_id, resource, occurrence)
        if key in lifecycle:
            raise _sidecar_error(
                where,
                f"duplicate lifecycle entry for {control_id} on {resource} "
                f"(occurrence {occurrence})",
            )
        closure = _load_closure(raw.get("closure"), where=f"{where}.closure")
        status = _sidecar_text(raw, "status", where=where).lower()
        if not status:
            status = "closed" if closure is not None else "open"
        if status not in _LIFECYCLE_STATUSES:
            raise _sidecar_error(
                where, f"'status' must be one of: {', '.join(_LIFECYCLE_STATUSES)}"
            )
        if status == "closed" and closure is None:
            raise _sidecar_error(
                where, "status 'closed' requires a 'closure' block with closed_at and reason"
            )
        if status != "closed" and closure is not None:
            raise _sidecar_error(where, "a 'closure' block requires status 'closed'")
        lifecycle[key] = PoamLifecycleItem(
            control_id=control_id,
            resource=resource,
            occurrence=occurrence,
            status=status,
            deadline=_optional_sidecar_timestamp(raw, "deadline", where=where),
            owner=_sidecar_text(raw, "owner", where=where),
            milestones=_load_milestones(
                raw.get("milestones"), where=f"{where}.milestones"
            ),
            history=_load_history(raw.get("history"), where=f"{where}.history"),
            closure=closure,
        )
    return lifecycle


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


def _fingerprint(findings: Sequence[Any], extra: Sequence[Any] | None = None) -> str:
    material: list[Any] = [
        [
            finding_control_id(finding),
            str(finding_value(finding, "resource", "")),
            normalized_status(finding),
            normalized_severity(finding),
            str(finding_value(finding, "evidence", "")),
        ]
        for finding in findings
    ]
    if extra:
        material.append(["sidecar", list(extra)])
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
    return _href(
        ssp_href,
        DEFAULT_SSP_HREF.format(provider=provider_name),
        field="--oscal-ssp-href",
    )


def _plan_href(plan_href: str | None, provider_name: str) -> str:
    return _href(
        plan_href,
        DEFAULT_PLAN_HREF.format(provider=provider_name),
        field="--oscal-plan-href",
    )


def _registry_controls(provider_name: str) -> set[str]:
    """Control IDs in the PagerWesi registry for a provider label."""
    if provider_name == "all":
        return set(CONTROL_METADATA)
    if provider_name == "unknown":
        return set()
    return {
        control_id
        for control_id in CONTROL_METADATA
        if provider_for_control(control_id) == provider_name
    }


def _signature_pairs(signature: EvidenceSignature) -> list[tuple[str, str]]:
    pairs = [
        ("pagerwesi-signature-algorithm", signature.algorithm),
        ("pagerwesi-signature-value", signature.value),
    ]
    if signature.key_id:
        pairs.append(("pagerwesi-signature-key-id", signature.key_id))
    if signature.signed_at:
        pairs.append(("pagerwesi-signature-signed-at", signature.signed_at))
    if signature.signer:
        pairs.append(("pagerwesi-signature-signer", signature.signer))
    return pairs


def _evidence_resource(
    attachment: EvidenceAttachment, index: int
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build a back-matter resource and its ``relevant-evidence`` pointer."""
    resource_uuid = _uuid(
        "evidence",
        attachment.control_id,
        attachment.resource,
        str(attachment.occurrence),
        str(index),
        attachment.sha256 or attachment.href,
    )
    shared_pairs: list[tuple[str, str]] = [
        ("pagerwesi-evidence-control-id", attachment.control_id),
        ("pagerwesi-evidence-resource", attachment.resource),
        ("pagerwesi-evidence-media-type", attachment.media_type),
    ]
    if attachment.sha256:
        shared_pairs.append(("pagerwesi-evidence-sha256", attachment.sha256))
    if attachment.size is not None:
        shared_pairs.append(("pagerwesi-evidence-size", str(attachment.size)))
    if attachment.signature is not None:
        shared_pairs.extend(_signature_pairs(attachment.signature))

    resource: dict[str, Any] = {
        "uuid": resource_uuid,
        "title": attachment.title,
        "description": attachment.description,
        "props": _props(*shared_pairs),
    }
    if attachment.content is not None:
        resource["base64"] = {
            "filename": attachment.filename,
            "media-type": attachment.media_type,
            "value": base64.b64encode(attachment.content).decode("ascii"),
        }
    if attachment.href:
        rlink: dict[str, Any] = {
            "href": attachment.href,
            "media-type": attachment.media_type,
        }
        if attachment.sha256:
            rlink["hashes"] = [{"algorithm": "SHA-256", "value": attachment.sha256}]
        resource["rlinks"] = [rlink]
    relevant = {
        "href": f"#{resource_uuid}",
        "description": attachment.description,
        "props": _props(*shared_pairs),
    }
    return resource, relevant


def _prepare_evidence(
    manifest: EvidenceManifest | None,
) -> dict[LifecycleKey, list[tuple[dict[str, Any], dict[str, Any]]]]:
    if manifest is None:
        return {}
    prepared: dict[LifecycleKey, list[tuple[dict[str, Any], dict[str, Any]]]] = {}
    for index, attachment in enumerate(manifest.attachments):
        resource, relevant = _evidence_resource(attachment, index)
        key = (attachment.control_id, attachment.resource, attachment.occurrence)
        prepared.setdefault(key, []).append((resource, relevant))
    return prepared


def _evidence_fingerprint(manifest: EvidenceManifest) -> list[Any]:
    return [
        [
            attachment.control_id,
            attachment.resource,
            attachment.occurrence,
            attachment.title,
            attachment.description,
            attachment.media_type,
            attachment.filename,
            attachment.href,
            attachment.sha256,
            attachment.size,
            None
            if attachment.signature is None
            else [
                attachment.signature.algorithm,
                attachment.signature.value,
                attachment.signature.key_id,
                attachment.signature.signed_at,
                attachment.signature.signer,
            ],
        ]
        for attachment in manifest.attachments
    ]


def _lifecycle_fingerprint(
    lifecycle: Mapping[LifecycleKey, PoamLifecycleItem] | None,
) -> list[Any]:
    if not lifecycle:
        return []
    material: list[Any] = []
    for key in sorted(lifecycle):
        item = lifecycle[key]
        material.append(
            [
                list(key),
                item.status,
                item.deadline,
                item.owner,
                [
                    [
                        milestone.title,
                        milestone.description,
                        milestone.due_date,
                        milestone.status,
                        milestone.completed_at,
                    ]
                    for milestone in item.milestones
                ],
                [
                    [
                        entry.at,
                        entry.status,
                        entry.note,
                        entry.title,
                        entry.actor,
                    ]
                    for entry in item.history
                ],
                None
                if item.closure is None
                else [
                    item.closure.closed_at,
                    item.closure.reason,
                    item.closure.evidence,
                    item.closure.verified_by,
                ],
            ]
        )
    return material


def _lifecycle_pairs(item: PoamLifecycleItem | None) -> list[tuple[str, str]]:
    if item is None:
        return []
    pairs = [("pagerwesi-lifecycle-status", item.status)]
    if item.owner:
        pairs.append(("pagerwesi-owner", item.owner))
    if item.deadline:
        pairs.append(("pagerwesi-deadline", item.deadline))
    return pairs


def _milestone_tasks(
    finding_uuid: str, item: PoamLifecycleItem
) -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    for index, milestone in enumerate(item.milestones):
        pairs = [("pagerwesi-milestone-status", milestone.status)]
        if milestone.completed_at:
            pairs.append(
                ("pagerwesi-milestone-completed-at", milestone.completed_at)
            )
        task: dict[str, Any] = {
            "uuid": _uuid("milestone", finding_uuid, str(index), milestone.title),
            "type": "milestone",
            "title": milestone.title,
            "props": _props(*pairs),
        }
        if milestone.description:
            task["description"] = milestone.description
        if milestone.due_date:
            task["timing"] = {"on-date": {"date": milestone.due_date}}
        tasks.append(task)
    return tasks


def _risk_log_entries(
    finding_uuid: str, item: PoamLifecycleItem | None
) -> list[dict[str, Any]]:
    if item is None:
        return []
    entries: list[dict[str, Any]] = []
    for index, entry in enumerate(item.history):
        log_entry: dict[str, Any] = {
            "uuid": _uuid("risk-log", finding_uuid, "history", str(index)),
            "title": entry.title or f"POA&M status: {entry.status}",
            "description": entry.note or f"Status set to {entry.status}.",
            "start": entry.at,
            "end": entry.at,
            "status-change": entry.status,
        }
        if entry.actor:
            log_entry["props"] = _props(("pagerwesi-actor", entry.actor))
        entries.append(log_entry)
    if item.closure is not None:
        closure = item.closure
        pairs: list[tuple[str, str]] = []
        if closure.verified_by:
            pairs.append(("pagerwesi-closure-verified-by", closure.verified_by))
        if closure.evidence:
            pairs.append(("pagerwesi-closure-evidence", closure.evidence))
        log_entry = {
            "uuid": _uuid("risk-log", finding_uuid, "closure"),
            "title": "Closure recorded",
            "description": closure.reason,
            "start": closure.closed_at,
            "end": closure.closed_at,
            "status-change": "closed",
        }
        if pairs:
            log_entry["props"] = _props(*pairs)
        entries.append(log_entry)
    return entries


def _records(
    items: list[Any],
    *,
    provider_name: str,
    timestamp: str,
    evidence_by_key: Mapping[LifecycleKey, Sequence[tuple[dict[str, Any], dict[str, Any]]]]
    | None = None,
    lifecycle: Mapping[LifecycleKey, PoamLifecycleItem] | None = None,
) -> dict[str, Any]:
    """Map findings to OSCAL observations, findings, and open risks."""
    observations: list[dict[str, Any]] = []
    oscal_findings: list[dict[str, Any]] = []
    risks: list[dict[str, Any]] = []
    resources: list[dict[str, Any]] = []
    counts = {"pass": 0, "fail": 0, "error": 0, "manual": 0, "skip": 0}
    evaluated: set[str] = set()
    seen: dict[tuple[str, str], int] = {}
    lifecycle_by_finding: dict[str, PoamLifecycleItem] = {}
    matched_evidence: set[LifecycleKey] = set()
    matched_lifecycle: set[LifecycleKey] = set()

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
        evidence_key: LifecycleKey = (control_id, resource, occurrence + 1)
        lifecycle_item = lifecycle.get(evidence_key) if lifecycle else None
        if lifecycle_item is not None:
            matched_lifecycle.add(evidence_key)
            lifecycle_by_finding[finding_uuid] = lifecycle_item
            if (
                lifecycle_item.status == "closed"
                and lifecycle_item.closure is None
            ):
                raise OSCALInputError(
                    f"POA&M lifecycle entry for {control_id} on {resource} is "
                    "'closed' but has no closure details"
                )
            if status == "pass" and lifecycle_item.status != "closed":
                raise OSCALInputError(
                    f"POA&M lifecycle entry for {control_id} on {resource} is "
                    f"{lifecycle_item.status!r} but the finding passed; only closed "
                    "entries can be recorded for satisfied findings"
                )

        status_pairs: list[tuple[str, str]] = [
            ("pagerwesi-status", status),
            ("pagerwesi-severity", severity),
            ("pagerwesi-control-id", control_id),
            ("pagerwesi-resource", resource),
            ("pagerwesi-provider", provider_name),
        ]
        finding_pairs: list[tuple[str, str]] = [
            ("pagerwesi-status", status),
            ("pagerwesi-severity", severity),
            ("pagerwesi-control-id", control_id),
            ("pagerwesi-resource", resource),
            ("pagerwesi-provider", provider_name),
            ("pagerwesi-benchmark", benchmark),
        ]
        target_pairs: list[tuple[str, str]] = [
            ("pagerwesi-benchmark", benchmark),
            ("pagerwesi-apply-behavior", apply_behavior),
        ]
        risk_pairs: list[tuple[str, str]] = [
            ("pagerwesi-status", status),
            ("pagerwesi-severity", severity),
            ("pagerwesi-control-id", control_id),
            ("pagerwesi-resource", resource),
        ]
        if occurrence:
            status_pairs.append(("pagerwesi-occurrence", str(occurrence + 1)))
            finding_pairs.append(("pagerwesi-occurrence", str(occurrence + 1)))
            target_pairs.append(("pagerwesi-occurrence", str(occurrence + 1)))
            risk_pairs.append(("pagerwesi-occurrence", str(occurrence + 1)))

        observation: dict[str, Any] = {
            "uuid": observation_uuid,
            "title": f"{control_id}: {title}",
            "description": evidence
            or f"{control_id} returned status {status} for {resource}.",
            "props": _props(
                *status_pairs,
                (
                    "pagerwesi-evidence-text-sha256",
                    _sha256_hex(evidence.encode("utf-8")),
                ),
            ),
            "methods": ["TEST"],
            "types": ["control-objective"] if status == "pass" else ["finding"],
            "collected": timestamp,
        }
        evidence_resources = (
            evidence_by_key.get(evidence_key, ()) if evidence_by_key else ()
        )
        relevant: list[dict[str, Any]] = []
        for resource_record, relevant_entry in evidence_resources:
            resources.append(resource_record)
            relevant.append(relevant_entry)
        if relevant:
            observation["relevant-evidence"] = relevant
            matched_evidence.add(evidence_key)
        observations.append(observation)

        state, reason = _STATUS_MAP[status]
        target: dict[str, Any] = {
            "type": "objective-id",
            "target-id": control_id,
            "title": title,
            "description": intent,
            "props": _props(*target_pairs) + _framework_props(control_id),
            "status": {"state": state, "reason": reason},
        }
        finding_record: dict[str, Any] = {
            "uuid": finding_uuid,
            "title": f"{control_id}: {title}",
            "description": evidence or f"{control_id} returned status {status}.",
            "props": _props(*finding_pairs) + _framework_props(control_id),
            "target": target,
            "related-observations": [{"observation-uuid": observation_uuid}],
        }

        closed_satisfied = (
            status == "pass"
            and lifecycle_item is not None
            and lifecycle_item.status == "closed"
        )
        if status != "pass" or closed_satisfied:
            risk_status = (
                lifecycle_item.status if lifecycle_item is not None else "open"
            )
            risk_pairs.extend(_lifecycle_pairs(lifecycle_item))
            if status == "pass":
                risk_description = f"Closed finding for {resource} on {target_name}."
                risk_statement = evidence or (
                    f"The objective for {control_id} is satisfied for {resource}; "
                    "closure recorded."
                )
            else:
                risk_description = (
                    f"{status.upper()} finding for {resource} on {target_name}."
                )
                risk_statement = evidence or (
                    f"The objective for {control_id} is not satisfied for {resource}."
                )
            risk: dict[str, Any] = {
                "uuid": risk_uuid,
                "title": f"{control_id}: {title}",
                "description": risk_description,
                "statement": risk_statement,
                "props": _props(*risk_pairs),
                "status": risk_status,
                "related-observations": [{"observation-uuid": observation_uuid}],
            }
            if lifecycle_item is not None and lifecycle_item.deadline:
                risk["deadline"] = lifecycle_item.deadline
            milestones = lifecycle_item.milestones if lifecycle_item else ()
            closure = lifecycle_item.closure if lifecycle_item else None
            if remediation or milestones or closure:
                response_lifecycle = "recommendation"
                if lifecycle_item is not None:
                    if lifecycle_item.status == "closed":
                        response_lifecycle = "completed"
                    elif lifecycle_item.status != "open":
                        response_lifecycle = "planned"
                if remediation:
                    response_description = remediation
                elif milestones:
                    response_description = (
                        f"Track remediation milestones for {control_id} on {resource}."
                    )
                else:
                    response_description = (
                        closure.reason
                        if closure is not None
                        else f"Remediate {control_id} on {resource}."
                    )
                response: dict[str, Any] = {
                    "uuid": _uuid("remediation", risk_uuid),
                    "lifecycle": response_lifecycle,
                    "title": f"Remediate {control_id}",
                    "description": response_description,
                    "props": _props(
                        ("pagerwesi-apply-behavior", apply_behavior)
                    ),
                }
                if lifecycle_item is not None and lifecycle_item.milestones:
                    response["tasks"] = _milestone_tasks(finding_uuid, lifecycle_item)
                risk["remediations"] = [response]
            risk_log = _risk_log_entries(finding_uuid, lifecycle_item)
            if risk_log:
                risk["risk-log"] = {"entries": risk_log}
            risks.append(risk)
            finding_record["related-risks"] = [{"risk-uuid": risk_uuid}]

        oscal_findings.append(finding_record)

    return {
        "observations": observations,
        "findings": oscal_findings,
        "risks": risks,
        "resources": resources,
        "counts": counts,
        "evaluated": evaluated,
        "lifecycle_by_finding": lifecycle_by_finding,
        "matched_evidence": matched_evidence,
        "matched_lifecycle": matched_lifecycle,
    }


def _ensure_matched(
    expected: set[LifecycleKey],
    matched: set[LifecycleKey],
    *,
    label: str,
    hint: str,
) -> None:
    missing = sorted(expected - matched)
    if not missing:
        return
    control_id, resource, occurrence = missing[0]
    suffix = f" (and {len(missing) - 1} more)" if len(missing) > 1 else ""
    raise OSCALInputError(
        f"{label} for {control_id} on {resource} (occurrence {occurrence}) does "
        f"not match any evaluated finding{suffix}; {hint}"
    )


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
    evidence_manifest: EvidenceManifest | None = None,
) -> dict[str, Any]:
    """Build the inner OSCAL ``assessment-results`` object."""
    items = list(findings)
    provider_name = _resolve_provider(provider, items)
    timestamp = _timestamp(generated_at)
    href = _plan_href(plan_href, provider_name)
    benchmark_label = _benchmark_label(items)
    evidence = _prepare_evidence(evidence_manifest)
    fingerprint = _fingerprint(
        items,
        extra=[_evidence_fingerprint(evidence_manifest)]
        if evidence_manifest is not None
        else None,
    )
    records = _records(
        items,
        provider_name=provider_name,
        timestamp=timestamp,
        evidence_by_key=evidence,
    )
    _ensure_matched(
        set(evidence),
        records["matched_evidence"],
        label="evidence attachment",
        hint=(
            "check control_id, resource, and occurrence, and include the finding "
            "in the exported findings set"
        ),
    )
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

    document: dict[str, Any] = {
        "uuid": _uuid("assessment-results", provider_name, timestamp, fingerprint),
        "metadata": metadata_record,
        "import-ap": {
            "href": href,
            "remarks": _IMPORT_AP_REMARKS,
        },
        "results": [result],
    }
    if records["resources"]:
        document["back-matter"] = {"resources": records["resources"]}
    return document


def assessment_plan(
    findings: Sequence[Any],
    *,
    provider: str | None = None,
    ssp_href: str | None = None,
    generated_at: datetime | None = None,
    scope: str = "registry",
    planned_controls: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Build the inner OSCAL ``assessment-plan`` object.

    By default the planned scope is every control in the PagerWesi registry for
    the assessed provider, plus any controls (including custom ones) that appear
    in the findings. ``scope="findings"`` restores the findings-only scope, and
    ``planned_controls`` narrows the scope to an explicit control filter.
    """
    if scope not in _PLAN_SCOPES:
        raise ValueError(f"Unsupported assessment-plan scope: {scope!r}")
    items = list(findings)
    provider_name = _resolve_provider(provider, items)
    timestamp = _timestamp(generated_at)
    benchmark_label = _benchmark_label(items)
    finding_controls = {
        _clean(finding_control_id(finding), "unknown") for finding in items
    }
    registry_controls = _registry_controls(provider_name)
    if planned_controls is not None:
        scope_label = "explicit"
        controls = sorted(
            {
                _clean(control_id, "unknown") for control_id in planned_controls
            }
            | finding_controls
        )
    elif scope == "registry":
        scope_label = "registry"
        controls = sorted(registry_controls | finding_controls)
    else:
        scope_label = "findings"
        controls = sorted(finding_controls)
    scope_fingerprint = hashlib.sha256(
        json.dumps(
            {"scope": scope_label, "controls": controls}, ensure_ascii=False
        ).encode("utf-8")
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
                    (
                        "pagerwesi-observed",
                        "true" if control_id in finding_controls else "false",
                    ),
                )
                + _framework_props(control_id),
            }
        )

    if controls:
        if scope_label == "registry":
            scope_description = (
                f"All {len(registry_controls)} controls in the PagerWesi "
                f"{provider_name} registry plus any additional controls present "
                "in the findings."
            )
        elif scope_label == "explicit":
            scope_description = (
                "Controls selected by the control filter plus any controls "
                "present in the findings."
            )
        else:
            scope_description = (
                "Controls present in the findings, including controls that "
                "produced no objective result."
            )
        control_selection: dict[str, Any] = {
            "description": (
                f"Controls in scope for the PagerWesi {provider_name} baseline "
                f"assessment. {scope_description}"
            ),
            "props": _props(
                ("pagerwesi-provider", provider_name),
                ("pagerwesi-benchmark", benchmark_label),
                ("pagerwesi-plan-scope", scope_label),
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
                ("pagerwesi-observed-controls", len(finding_controls)),
                ("pagerwesi-plan-scope", scope_label),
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
    lifecycle: Mapping[LifecycleKey, PoamLifecycleItem] | None = None,
    evidence_manifest: EvidenceManifest | None = None,
) -> dict[str, Any]:
    """Build the inner OSCAL ``plan-of-action-and-milestones`` object.

    Non-satisfied results (``fail``, ``error``, ``manual``) become POA&M items,
    along with satisfied findings whose lifecycle record is closed. Each item
    references the finding, observation, and risk with the same UUIDs used by
    the assessment-results export. ``lifecycle`` applies status, owner,
    deadline, milestones, history, and closure to the matching items.

    OSCAL requires at least one ``poam-item``, so an export with no open and no
    closed items raises :class:`NoPOAMItemsError` instead of writing a
    schema-invalid document.
    """
    items = list(findings)
    provider_name = _resolve_provider(provider, items)
    timestamp = _timestamp(generated_at)
    benchmark_label = _benchmark_label(items)
    evidence = _prepare_evidence(evidence_manifest)
    records = _records(
        items,
        provider_name=provider_name,
        timestamp=timestamp,
        evidence_by_key=evidence,
        lifecycle=lifecycle,
    )
    _ensure_matched(
        set(evidence),
        records["matched_evidence"],
        label="evidence attachment",
        hint=(
            "check control_id, resource, and occurrence, and include the finding "
            "in the exported findings set"
        ),
    )
    if lifecycle is not None:
        _ensure_matched(
            set(lifecycle),
            records["matched_lifecycle"],
            label="POA&M lifecycle entry",
            hint=(
                "check control_id, resource, and occurrence; only non-skipped "
                "findings can carry POA&M lifecycle data"
            ),
        )
    counts = records["counts"]
    lifecycle_by_finding = records["lifecycle_by_finding"]

    observations_by_uuid = {
        observation["uuid"]: observation for observation in records["observations"]
    }
    risks_by_uuid = {risk["uuid"]: risk for risk in records["risks"]}
    resources_by_uuid = {
        resource["uuid"]: resource for resource in records["resources"]
    }
    included_findings: list[dict[str, Any]] = []
    for finding in records["findings"]:
        lifecycle_item = lifecycle_by_finding.get(finding["uuid"])
        if finding["target"]["status"]["state"] == "not-satisfied":
            included_findings.append(finding)
        elif lifecycle_item is not None and lifecycle_item.status == "closed":
            included_findings.append(finding)
    if not included_findings:
        raise NoPOAMItemsError(
            "no non-satisfied findings to track and no closed lifecycle records; "
            "an OSCAL POA&M requires at least one poam-item"
        )

    platform = _assessment_platform()
    poam_observations: list[dict[str, Any]] = []
    poam_findings: list[dict[str, Any]] = []
    poam_risks: list[dict[str, Any]] = []
    poam_items: list[dict[str, Any]] = []
    selected_resource_ids: set[str] = set()
    selected_resources: list[dict[str, Any]] = []
    milestone_count = 0
    for finding in included_findings:
        observation_uuid = finding["related-observations"][0]["observation-uuid"]
        risk_uuid = finding["related-risks"][0]["risk-uuid"]
        observation = observations_by_uuid[observation_uuid]
        risk = risks_by_uuid[risk_uuid]
        lifecycle_item = lifecycle_by_finding.get(finding["uuid"])
        control_id = _prop_value(finding["props"], "pagerwesi-control-id", "unknown")
        status = _prop_value(finding["props"], "pagerwesi-status", "fail")
        resource = _prop_value(finding["props"], "pagerwesi-resource", "unknown")
        description = risk["description"]
        default_observation = f"{control_id} returned status {status} for {resource}."
        if observation["description"] and observation["description"] != default_observation:
            description = f"{description} Evidence: {observation['description']}"

        item_props = list(finding["props"])
        if lifecycle_item is not None:
            item_props.extend(_props(*_lifecycle_pairs(lifecycle_item)))
            milestone_count += len(lifecycle_item.milestones)

        poam_observations.append(observation)
        poam_findings.append(finding)
        poam_risks.append(risk)
        poam_items.append(
            {
                "uuid": _uuid("poam-item", finding["uuid"]),
                "title": finding["title"],
                "description": description,
                "props": item_props,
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
        for relevant in observation.get("relevant-evidence", []):
            resource_uuid = str(relevant.get("href", "")).lstrip("#")
            if not resource_uuid or resource_uuid in selected_resource_ids:
                continue
            resource_record = resources_by_uuid.get(resource_uuid)
            if resource_record is not None:
                selected_resource_ids.add(resource_uuid)
                selected_resources.append(resource_record)

    extra: list[Any] = []
    if evidence_manifest is not None:
        extra.append(_evidence_fingerprint(evidence_manifest))
    if lifecycle is not None:
        extra.append(_lifecycle_fingerprint(lifecycle))
    fingerprint = _fingerprint(items, extra=extra or None)
    closed_items = sum(
        1
        for item in poam_items
        if _prop_value(item["props"], "pagerwesi-lifecycle-status", "open")
        == "closed"
    )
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
                ("pagerwesi-poam-closed", closed_items),
                ("pagerwesi-poam-milestones", milestone_count),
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
    if selected_resources:
        document["back-matter"] = {"resources": selected_resources}
    return document


def _render(document: Mapping[str, Any]) -> str:
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def export_oscal(
    findings: Sequence[Any],
    *,
    provider: str | None = None,
    plan_href: str | None = None,
    generated_at: datetime | None = None,
    evidence_manifest: EvidenceManifest | None = None,
) -> str:
    """Render a complete OSCAL assessment-results document as JSON text."""
    document = {
        "assessment-results": assessment_results(
            findings,
            provider=provider,
            plan_href=plan_href,
            generated_at=generated_at,
            evidence_manifest=evidence_manifest,
        )
    }
    return _render(document)


def export_oscal_plan(
    findings: Sequence[Any],
    *,
    provider: str | None = None,
    ssp_href: str | None = None,
    generated_at: datetime | None = None,
    scope: str = "registry",
    planned_controls: Sequence[str] | None = None,
) -> str:
    """Render a complete OSCAL assessment-plan document as JSON text."""
    document = {
        "assessment-plan": assessment_plan(
            findings,
            provider=provider,
            ssp_href=ssp_href,
            generated_at=generated_at,
            scope=scope,
            planned_controls=planned_controls,
        )
    }
    return _render(document)


def export_oscal_poam(
    findings: Sequence[Any],
    *,
    provider: str | None = None,
    ssp_href: str | None = None,
    generated_at: datetime | None = None,
    lifecycle: Mapping[LifecycleKey, PoamLifecycleItem] | None = None,
    evidence_manifest: EvidenceManifest | None = None,
) -> str:
    """Render a complete OSCAL POA&M document as JSON text."""
    document = {
        "plan-of-action-and-milestones": plan_of_action_and_milestones(
            findings,
            provider=provider,
            ssp_href=ssp_href,
            generated_at=generated_at,
            lifecycle=lifecycle,
            evidence_manifest=evidence_manifest,
        )
    }
    return _render(document)


def finding_provider_label(finding: Any) -> str:
    """Provider label for a single finding; exposed for report/CLI callers."""
    return provider_for_control(finding_control_id(finding))
