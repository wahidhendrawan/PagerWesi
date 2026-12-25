from __future__ import annotations

import argparse
import importlib
import json
import os
import sys
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import TextIO
from urllib.parse import quote

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cloud.core import (
    Finding,
    change_manifest,
    exit_code,
    load_findings,
    plan_manifest,
    render_json,
    render_sarif,
    render_text,
    summarize,
)
from cloud.html_report import render_html
from cloud.logging_config import get_logger
from cloud.oscal import (
    EvidenceManifest,
    LifecycleKey,
    NoPOAMItemsError,
    OSCALInputError,
    PoamLifecycleItem,
    export_oscal,
    export_oscal_plan,
    export_oscal_poam,
    load_evidence_manifest,
    load_poam_lifecycle,
)
from cloud.policy import load_policy
from cloud.providers import PROVIDERS

logger = get_logger("main")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit cloud resources against a security baseline"
    )
    parser.add_argument(
        "provider",
        choices=[
            "aws", "azure", "gcp", "k8s", "docker",
            "secrets", "terraform", "network", "all", "policy", "report", "coverage",
        ],
    )
    parser.add_argument(
        "--input", type=Path,
        help="Findings JSON for 'report': a --format json report or an OS script --output file",
    )
    parser.add_argument("policy_action", nargs="?", choices=["validate"])
    parser.add_argument("--mode", choices=["audit", "plan", "apply", "rollback"], default="audit")
    parser.add_argument(
        "--format",
        choices=["text", "json", "sarif", "html", "markdown", "csv"],
        default="text",
    )
    parser.add_argument("--output", type=Path, help="Write the report to a file")
    parser.add_argument(
        "--control", action="append", default=[], help="Run one control ID; repeatable"
    )
    parser.add_argument(
        "--custom-controls", type=Path, help="YAML file with custom control definitions"
    )
    parser.add_argument(
        "--generate-playbook", type=Path,
        help="Generate remediation playbook from a plan/change manifest",
    )
    parser.add_argument(
        "--playbook-format", choices=["terraform", "cloudformation"],
        default="terraform",
    )
    parser.add_argument("--profile", help="AWS named profile")
    parser.add_argument(
        "--profiles",
        help="Comma-separated AWS named profiles for multi-account audit; overrides --profile",
    )
    parser.add_argument(
        "--organization-role",
        help="Discover active AWS Organization accounts and assume this role in each account",
    )
    parser.add_argument("--external-id", help="External ID used with --organization-role")
    parser.add_argument("--region", help="Cloud region override")
    parser.add_argument(
        "--regions",
        help="Comma-separated AWS regions for regional controls; overrides --region",
    )
    parser.add_argument("--workers", type=int, default=8, help="Maximum parallel checks")
    parser.add_argument("--policy", type=Path, help="Validated YAML policy overrides")
    parser.add_argument(
        "--change-manifest",
        type=Path,
        help="Write apply-mode change evidence to a JSON file",
    )
    parser.add_argument(
        "--plan-manifest",
        type=Path,
        help="Write plan-mode before/after evidence to a JSON file",
    )
    parser.add_argument(
        "--rollback-manifest",
        type=Path,
        help="Restore supported AWS settings from an apply-mode change manifest",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Acknowledge changes when --mode apply or rollback is used",
    )
    parser.add_argument("--exceptions", type=Path, help="YAML exceptions/waivers file")
    parser.add_argument("--notify", type=Path, help="YAML webhook notification config")
    parser.add_argument(
        "--export-compliance", choices=["soc2", "pci"],
        help="Export compliance evidence for a framework",
    )
    parser.add_argument(
        "--export-oscal", type=Path,
        help="Write an OSCAL 1.1.3 assessment-results JSON document to this path",
    )
    parser.add_argument(
        "--export-oscal-plan", type=Path,
        help="Write an OSCAL 1.1.3 assessment-plan JSON document to this path",
    )
    parser.add_argument(
        "--export-oscal-poam", type=Path,
        help="Write an OSCAL 1.1.3 plan-of-action-and-milestones JSON document to this "
        "path; skipped when there are no non-satisfied findings",
    )
    parser.add_argument(
        "--oscal-plan-href",
        help="Assessment-plan reference for the OSCAL import-ap href "
        "(default: urn:pagerwesi:assessment-plan:<provider>)",
    )
    parser.add_argument(
        "--oscal-ssp-href",
        help="System security plan reference for the OSCAL assessment-plan and POA&M "
        "import-ssp href (default: urn:pagerwesi:ssp:<provider>)",
    )
    parser.add_argument(
        "--oscal-plan-scope",
        choices=["registry", "findings"],
        default="registry",
        help="Assessment-plan scope: the full control registry (default) or only the "
        "controls present in the findings",
    )
    parser.add_argument(
        "--oscal-evidence-manifest",
        type=Path,
        help="YAML/JSON evidence manifest with attachments, SHA-256 digests, and detached "
        "signatures for OSCAL assessment-results and POA&M observations",
    )
    parser.add_argument(
        "--oscal-poam-lifecycle",
        type=Path,
        help="YAML/JSON POA&M lifecycle file (status, owner, deadline, milestones, history, "
        "closure) applied to the OSCAL POA&M export",
    )
    parser.add_argument(
        "--export-security-findings", type=Path,
        help="Write a native security-findings v0.1 bundle JSON document to this path",
    )
    parser.add_argument(
        "--agent", action="store_true", help="Run in agent/daemon mode"
    )
    parser.add_argument("--interval", type=int, default=300, help="Agent poll interval (seconds)")
    parser.add_argument(
        "--watch-providers",
        help="Comma-separated provider list for agent mode; defaults to aws,azure,gcp,k8s",
    )
    parser.add_argument(
        "--generate-dashboard", type=Path,
        help="Generate static HTML dashboard site to directory",
    )
    parser.add_argument(
        "--endpoints", help="Comma-separated host:port for network scanner"
    )
    parser.add_argument("--path", type=Path, help="Path to scan (secrets/terraform)")
    parser.add_argument(
        "--log-level",
        choices=["debug", "info", "warning", "error"],
        default="info",
        help="Logging verbosity level",
    )
    parser.add_argument(
        "--log-json",
        action="store_true",
        help="Use JSON structured log output",
    )
    parser.add_argument(
        "--log-file",
        type=Path,
        help="Write logs to file with rotation",
    )
    return parser


def load_provider(name: str):
    try:
        return importlib.import_module(PROVIDERS[name])
    except ModuleNotFoundError as exc:
        expected = {f"cloud.{name}_harden", name + "_harden"}
        if exc.name in expected:
            raise RuntimeError(f"Provider module cloud.{name}_harden is not installed") from exc
        raise RuntimeError(f"A dependency required by {name} is missing: {exc.name}") from exc


def write_report(findings: list[Finding], report_format: str, stream: TextIO) -> None:
    renderers = {
        "text": render_text,
        "json": render_json,
        "sarif": render_sarif,
        "html": render_html,
    }
    renderers[report_format](findings, stream)


def _relative_href(target: Path, source: Path) -> str:
    """Return a relative, percent-encoded URI reference from source to target."""
    target_path = target.expanduser().resolve()
    source_dir = source.expanduser().resolve().parent
    try:
        relative = os.path.relpath(target_path, source_dir)
    except ValueError:  # pragma: no cover - different drives on Windows
        return target_path.as_uri()
    return quote(Path(relative).as_posix(), safe="/")


def _load_oscal_inputs(
    args: argparse.Namespace,
) -> tuple[
    EvidenceManifest | None,
    dict[LifecycleKey, PoamLifecycleItem] | None,
]:
    if args.oscal_poam_lifecycle is not None and args.export_oscal_poam is None:
        raise ValueError("--oscal-poam-lifecycle requires --export-oscal-poam")
    if args.oscal_evidence_manifest is not None and not (
        args.export_oscal or args.export_oscal_poam
    ):
        raise ValueError(
            "--oscal-evidence-manifest requires --export-oscal or --export-oscal-poam"
        )
    evidence_manifest = (
        load_evidence_manifest(args.oscal_evidence_manifest)
        if args.oscal_evidence_manifest is not None
        else None
    )
    poam_lifecycle = (
        load_poam_lifecycle(args.oscal_poam_lifecycle)
        if args.oscal_poam_lifecycle is not None
        else None
    )
    return evidence_manifest, poam_lifecycle


def write_oscal(
    findings: list[Finding],
    export_path: Path | None,
    provider: str | None,
    plan_href: str | None,
    *,
    plan_path: Path | None = None,
    poam_path: Path | None = None,
    ssp_href: str | None = None,
    plan_scope: str = "registry",
    planned_controls: Sequence[str] | None = None,
    evidence_manifest: EvidenceManifest | None = None,
    poam_lifecycle: dict[LifecycleKey, PoamLifecycleItem] | None = None,
) -> None:
    outputs = [
        path for path in (export_path, plan_path, poam_path) if path is not None
    ]
    resolved = [path.expanduser().resolve() for path in outputs]
    if len(set(resolved)) != len(resolved):
        raise OSCALInputError("OSCAL export paths must point to distinct files")

    generated_at = datetime.now(timezone.utc)
    effective_plan_href = plan_href
    if not effective_plan_href and export_path is not None and plan_path is not None:
        effective_plan_href = _relative_href(plan_path, export_path)
    planned = list(planned_controls) if planned_controls else None

    rendered_results: str | None = None
    if export_path is not None:
        rendered_results = export_oscal(
            findings,
            provider=provider,
            plan_href=effective_plan_href,
            generated_at=generated_at,
            evidence_manifest=evidence_manifest,
        )
    rendered_plan: str | None = None
    if plan_path is not None:
        rendered_plan = export_oscal_plan(
            findings,
            provider=provider,
            ssp_href=ssp_href,
            generated_at=generated_at,
            scope=plan_scope,
            planned_controls=planned,
        )
    rendered_poam: str | None = None
    if poam_path is not None:
        try:
            rendered_poam = export_oscal_poam(
                findings,
                provider=provider,
                ssp_href=ssp_href,
                generated_at=generated_at,
                lifecycle=poam_lifecycle,
                evidence_manifest=evidence_manifest,
            )
        except NoPOAMItemsError as exc:
            print(f"[!] OSCAL POA&M not written: {exc}", file=sys.stderr)

    for path, rendered in (
        (export_path, rendered_results),
        (plan_path, rendered_plan),
        (poam_path, rendered_poam),
    ):
        if path is None or rendered is None:
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(rendered, encoding="utf-8")


def _export_oscal(
    args: argparse.Namespace,
    findings: list[Finding],
    provider: str | None,
    *,
    evidence_manifest: EvidenceManifest | None,
    poam_lifecycle: dict[LifecycleKey, PoamLifecycleItem] | None,
    planned_controls: Sequence[str] | None = None,
) -> int | None:
    try:
        write_oscal(
            findings,
            args.export_oscal,
            provider,
            args.oscal_plan_href,
            plan_path=args.export_oscal_plan,
            poam_path=args.export_oscal_poam,
            ssp_href=args.oscal_ssp_href,
            plan_scope=args.oscal_plan_scope,
            planned_controls=planned_controls,
            evidence_manifest=evidence_manifest,
            poam_lifecycle=poam_lifecycle,
        )
    except OSCALInputError as exc:
        print(f"[x] {exc}", file=sys.stderr)
        return 2
    return None


def write_security_findings(
    findings: list[Finding], export_path: Path | None
) -> None:
    if export_path is None:
        return
    from cloud.security_findings import export_security_findings

    export_path.parent.mkdir(parents=True, exist_ok=True)
    export_path.write_text(
        export_security_findings(
            findings, report_summary=summarize(findings)
        ),
        encoding="utf-8",
    )


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    # Configure logging based on CLI args
    from cloud.logging_config import configure_logging
    configure_logging(
        level=getattr(args, "log_level", "info").upper(),
        json_output=getattr(args, "log_json", False),
        log_file=str(args.log_file) if getattr(args, "log_file", None) else None,
    )

    try:
        evidence_manifest, poam_lifecycle = _load_oscal_inputs(args)
    except (OSError, ValueError) as exc:
        print(f"[x] {exc}", file=sys.stderr)
        return 2

    if args.provider == "coverage":
        if args.policy_action:
            print("[x] coverage does not accept policy subcommands", file=sys.stderr)
            return 2
        if args.mode != "audit":
            print("[x] coverage is informational; --mode is not supported", file=sys.stderr)
            return 2
        from cloud.coverage import coverage_csv, coverage_json, coverage_markdown

        coverage_renderers = {
            "text": coverage_markdown,
            "markdown": coverage_markdown,
            "json": coverage_json,
            "csv": coverage_csv,
        }
        if args.format not in coverage_renderers:
            print(
                f"[x] --format {args.format} is not supported by coverage; "
                "use text, markdown, json, or csv",
                file=sys.stderr,
            )
            return 2
        rendered = coverage_renderers[args.format]()
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        return 0
    if args.format in {"markdown", "csv"}:
        print(
            "[x] --format markdown/csv is only supported by the coverage command",
            file=sys.stderr,
        )
        return 2
    if args.provider == "policy":
        if args.policy_action != "validate" or not args.policy:
            print("[x] usage: pagerwesi policy validate --policy PATH", file=sys.stderr)
            return 2
        try:
            load_policy(args.policy)
        except Exception as exc:
            print(f"[x] policy invalid: {exc}", file=sys.stderr)
            return 2
        print(f"[+] policy valid: {args.policy}")
        return 0
    if args.policy_action:
        print("[x] policy subcommands are only valid with provider 'policy'", file=sys.stderr)
        return 2
    if args.provider == "report":
        if not args.input:
            print(
                "[x] usage: pagerwesi report --input FINDINGS.json [--format html] [--output FILE]",
                file=sys.stderr,
            )
            return 2
        try:
            saved = load_findings(args.input)
        except (OSError, ValueError) as exc:
            print(f"[x] cannot load findings: {exc}", file=sys.stderr)
            return 2
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            with args.output.open("w", encoding="utf-8") as stream:
                write_report(saved, args.format, stream)
        else:
            write_report(saved, args.format, sys.stdout)
        error = _export_oscal(
            args,
            saved,
            None,
            evidence_manifest=evidence_manifest,
            poam_lifecycle=poam_lifecycle,
        )
        if error is not None:
            return error
        write_security_findings(saved, args.export_security_findings)
        return exit_code(saved)
    if args.agent:
        if any(
            (
                args.export_oscal,
                args.export_oscal_plan,
                args.export_oscal_poam,
                args.export_security_findings,
            )
        ):
            print(
                "[x] OSCAL and security-findings exports are not supported with --agent",
                file=sys.stderr,
            )
            return 2
        from cloud.agent import run_agent
        return run_agent(args)
    if args.generate_playbook:
        from cloud.remediation import generate_playbook
        output = generate_playbook(args.generate_playbook, args.playbook_format)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(output, encoding="utf-8")
        else:
            sys.stdout.write(output)
        return 0
    if args.mode in {"apply", "rollback"} and not args.yes:
        print(f"[x] --mode {args.mode} requires --yes", file=sys.stderr)
        return 2
    if args.change_manifest and args.mode != "apply":
        print("[x] --change-manifest requires --mode apply", file=sys.stderr)
        return 2
    if args.plan_manifest and args.mode != "plan":
        print("[x] --plan-manifest requires --mode plan", file=sys.stderr)
        return 2
    if (args.mode == "rollback") != bool(args.rollback_manifest):
        print("[x] --mode rollback requires --rollback-manifest and vice versa", file=sys.stderr)
        return 2
    if args.mode == "rollback" and args.provider != "aws":
        print("[x] rollback is currently supported for AWS only", file=sys.stderr)
        return 2
    if args.mode == "apply" and args.provider in {"azure", "gcp"}:
        print(
            f"[x] apply mode is not yet supported for {args.provider}; use --mode plan",
            file=sys.stderr,
        )
        return 2

    if args.provider == "all":
        if args.mode in {"apply", "rollback"}:
            print(
                "[x] --mode apply/rollback is not supported with"
                " provider 'all'",
                file=sys.stderr,
            )
            return 2
        args.policy = load_policy(args.policy)
        findings: list[Finding] = []

        # Use concurrent runner for parallel provider execution
        from cloud.concurrent_runner import ConcurrentRunner, ProviderTask

        runner = ConcurrentRunner(max_workers=min(args.workers, 4))
        tasks: list[ProviderTask] = []
        for prov in ("aws", "azure", "gcp", "k8s"):
            try:
                module = load_provider(prov)
                tasks.append(ProviderTask(
                    name=prov,
                    audit_fn=module.run_audit,
                    args=args,
                ))
            except RuntimeError as exc:
                logger.warning("Skipping %s: %s", prov, exc)

        if tasks:
            results = runner.run_providers(tasks)
            for result in results:
                findings.extend(result.findings)
        else:
            logger.warning("No providers available for 'all' audit")

        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            with args.output.open("w", encoding="utf-8") as stream:
                write_report(findings, args.format, stream)
        else:
            write_report(findings, args.format, sys.stdout)
        if args.plan_manifest:
            args.plan_manifest.parent.mkdir(parents=True, exist_ok=True)
            args.plan_manifest.write_text(
                json.dumps(
                    plan_manifest("all", findings), indent=2
                )
                + "\n",
                encoding="utf-8",
            )
        error = _export_oscal(
            args,
            findings,
            "all",
            evidence_manifest=evidence_manifest,
            poam_lifecycle=poam_lifecycle,
            planned_controls=args.control or None,
        )
        if error is not None:
            return error
        write_security_findings(findings, args.export_security_findings)
        return exit_code(findings)

    try:
        args.policy = load_policy(args.policy)
        if args.mode == "rollback":
            import boto3

            from cloud.providers.aws.rollback import rollback_manifest

            session = boto3.Session(profile_name=args.profile, region_name=args.region)
            findings = rollback_manifest(session, args.rollback_manifest)
        else:
            module = load_provider(args.provider)
            supported: set[str] = getattr(module, "CONTROL_IDS", set())
            unknown = sorted(set(args.control) - set(supported))
            if unknown:
                raise ValueError(f"Unknown control ID(s) for {args.provider}: {', '.join(unknown)}")
            findings = module.run_audit(args)
        if not isinstance(findings, list):
            raise TypeError("provider run_audit() must return a list of Finding objects")
    except Exception as exc:
        print(f"[x] {exc}", file=sys.stderr)
        return 2

    if args.custom_controls:
        from cloud.custom_controls import run_custom_controls
        try:
            findings.extend(run_custom_controls(args.custom_controls, args))
        except Exception as exc:
            print(f"[!] custom controls error: {exc}", file=sys.stderr)

    if args.exceptions:
        from cloud.exceptions import apply_exceptions, load_exceptions
        try:
            exceptions = load_exceptions(args.exceptions)
            findings = apply_exceptions(findings, exceptions)
        except Exception as exc:
            print(f"[!] exceptions error: {exc}", file=sys.stderr)

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("w", encoding="utf-8") as stream:
            write_report(findings, args.format, stream)
    else:
        write_report(findings, args.format, sys.stdout)
    if args.export_compliance:
        from cloud.compliance import export_evidence
        evidence = export_evidence(findings, args.export_compliance)
        if args.output:
            (args.output.parent / f"{args.export_compliance}-evidence.json").write_text(
                evidence, encoding="utf-8"
            )
        else:
            sys.stdout.write(evidence)
    error = _export_oscal(
        args,
        findings,
        args.provider,
        evidence_manifest=evidence_manifest,
        poam_lifecycle=poam_lifecycle,
        planned_controls=args.control or None,
    )
    if error is not None:
        return error
    write_security_findings(findings, args.export_security_findings)
    if args.generate_dashboard:
        from cloud.dashboard_gen import generate_dashboard
        generate_dashboard(
            [f.to_dict() for f in findings], str(args.generate_dashboard)
        )
        print(f"[+] dashboard: {args.generate_dashboard}/index.html")
    if args.notify:
        import yaml as _yaml

        from cloud.webhooks import notify
        try:
            cfg = _yaml.safe_load(args.notify.read_text(encoding="utf-8"))
            notify(cfg, findings)
        except Exception as exc:
            print(f"[!] notify error: {exc}", file=sys.stderr)
    if args.change_manifest:
        args.change_manifest.parent.mkdir(parents=True, exist_ok=True)
        args.change_manifest.write_text(
            json.dumps(change_manifest(args.provider, findings), indent=2) + "\n",
            encoding="utf-8",
        )
    if args.plan_manifest:
        args.plan_manifest.parent.mkdir(parents=True, exist_ok=True)
        args.plan_manifest.write_text(
            json.dumps(plan_manifest(args.provider, findings), indent=2) + "\n",
            encoding="utf-8",
        )
    code = exit_code(findings)
    if args.mode == "rollback" and any(item.status.value == "manual" for item in findings):
        return max(code, 1)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
