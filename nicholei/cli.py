"""Command line interface. Flag names follow nuclei where an equivalent exists."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

from . import __version__
from .config import load_config, migrate_legacy_home, nicholei_home
from .coverage import coverage_notes as compute_coverage_notes
from .engine import Engine, Options
from .models import SEVERITIES, normalize_severity
from .output import (BANNER, Logger, Printer, enable_windows_ansi, print_summary, supports_color,
                     write_json, write_markdown)
from .sources import open_source
from .target import Target
from .template import (BUNDLED_TEMPLATES, BUNDLED_WORKFLOWS, Filters, Template, load_all,
                       resolve_workflow, select_templates)
from .toolmgr import ToolError, ToolManager


def _csv(values: list[str] | None) -> list[str]:
    out: list[str] = []
    for v in values or []:
        out.extend(x.strip() for x in v.split(",") if x.strip())
    return out


def _kv(values: list[str] | None, flag: str) -> dict[str, str]:
    out = {}
    for v in values or []:
        if "=" not in v:
            raise SystemExit(f"{flag} expects key=value, got {v!r}")
        k, val = v.split("=", 1)
        out[k.strip()] = val
    return out


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="nicholei",
        description="Template-driven mobile application vulnerability scanner (nuclei for mobile pentesting). "
                    "Installs the tools it needs and runs MobSF itself when no report is given.",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  nicholei -a app.apk                       # everything: MobSF scan, templates, GapiChecker, live checks
  nicholei -a app.apk -me report.md -sresp evidence/
  nicholei --ipa app-decrypted.ipa -me report.md    # iOS: MobSF + Info.plist / Mach-O / provisioning checks
  nicholei --ipa app.ipa --mobsf-mode off           # iOS file-based checks only (no MobSF)
  nicholei -r mobsf_report.json -d ./jadx_out
  nicholei -install                         # pre-install every tool (and the MobSF image if needed)
  nicholei -tools                           # tool / MobSF status
  nicholei -id google-api-key-unrestricted -var google_api_key=AIza...
  nicholei -tl""",
    )
    g = p.add_argument_group("target")
    g.add_argument("-a", "--app", "--apk", "--ipa", dest="app",
                   help="APK/AAB/XAPK or IPA to scan (MobSF is run automatically if needed). "
                        "IPAs must be decrypted (not an App Store FairPlay copy) for binary analysis")
    g.add_argument("-r", "--report", help="existing MobSF JSON report (skips MobSF)")
    g.add_argument("-d", "--dir", help="decompiled app directory (jadx / apktool / unzipped IPA)")
    g.add_argument("--mobsf-url", help="use an existing MobSF server instead of starting one")
    g.add_argument("--mobsf-key", help="API key for --mobsf-url (or MOBSF_API_KEY env var)")
    g.add_argument("--mobsf-mode", choices=("auto", "local", "docker", "off"),
                   help="how to run MobSF when no report is given (default auto: local install, else docker)")
    g.add_argument("--mobsf-image", help="MobSF docker image (default opensecurity/mobile-security-framework-mobsf:latest)")
    g.add_argument("--mobsf-bin", metavar="PATH", help="local MobSF launcher to use (default: auto-detect, e.g. Exegol's)")
    g.add_argument("--mobsf-keep", action="store_true", help="leave the auto-started MobSF running afterwards")
    g.add_argument("--hash", help="MD5 of an app already scanned on --mobsf-url")
    g.add_argument("--rescan", action="store_true", help="ignore the report cache and re-run MobSF")
    g.add_argument("--save-report", metavar="FILE", help="also save the MobSF report to FILE")

    g = p.add_argument_group("templates")
    g.add_argument("-t", "--templates", action="append", metavar="PATH",
                   help="template file or directory (repeatable; default: bundled templates)")
    g.add_argument("-w", "--workflows", action="append", metavar="PATH", help="workflow file or directory (repeatable)")
    g.add_argument("-tags", "--tags", action="append", help="run templates with these tags (comma separated)")
    g.add_argument("-etags", "--exclude-tags", action="append", help="exclude templates with these tags")
    g.add_argument("-id", "--template-id", action="append", help="run templates with these ids (globs allowed)")
    g.add_argument("-eid", "--exclude-id", action="append", help="exclude template ids (globs allowed)")
    g.add_argument("-pt", "--protocol", action="append", help="only templates using these protocols (mobsf,file,exec,http)")
    g.add_argument("-s", "--severity", action="append",
                   help=f"only report findings with these severities ({','.join(SEVERITIES)})")
    g.add_argument("-tl", "--list", action="store_true", help="list templates and exit")
    g.add_argument("-validate", "--validate", action="store_true", help="validate templates and exit")

    g = p.add_argument_group("tools")
    g.add_argument("-install", "--install-tools", nargs="*", metavar="TOOL",
                   help="install managed tools (all if none given) plus MobSF's runtime, then exit")
    g.add_argument("-update-tools", "--update-tools", action="store_true", help="reinstall managed tools")
    g.add_argument("-tools", "--list-tools", action="store_true", help="show managed tools and MobSF status")
    g.add_argument("--no-install", action="store_true", help="never install tools automatically")
    g.add_argument("--tool", action="append", metavar="NAME=PATH",
                   help="use your own copy of a tool, e.g. gapichecker=/opt/tools/GapiChecker/gmaps.rb")
    g.add_argument("--home", help="nicholei home for tools, report cache, logs (default ~/.nicholei, or NICHOLEI_HOME)")
    g.add_argument("--config", help="config file (default ./nicholei.yaml, <home>/config.yaml, ~/.config/nicholei/config.yaml)")

    g = p.add_argument_group("execution")
    g.add_argument("-var", "--var", action="append", metavar="KEY=VALUE",
                   help="set a variable, e.g. -var google_api_key=AIza... (repeatable)")
    g.add_argument("--no-chain", action="store_true", help="do not auto-add templates that produce required variables")
    g.add_argument("--no-exec", action="store_true", help="disable exec templates (external tools)")
    g.add_argument("--offline", action="store_true", help="disable http templates (no network validation)")
    g.add_argument("-proxy", "--proxy", help="HTTP proxy for http templates and the MobSF API (e.g. Burp)")
    g.add_argument("-k", "--insecure", action="store_true", help="do not verify TLS certificates")
    g.add_argument("-timeout", "--timeout", type=int, default=15, help="HTTP timeout in seconds (default 15)")
    g.add_argument("--max-combinations", type=int, default=25,
                   help="max runs of one template with different chained inputs (default 25)")

    g = p.add_argument_group("output")
    g.add_argument("-o", "--output", help="write findings to file (text, or JSONL with -j)")
    g.add_argument("-j", "--jsonl", action="store_true", help="JSON lines output")
    g.add_argument("-je", "--json-export", metavar="FILE", help="export findings as a JSON array")
    g.add_argument("-me", "--markdown-export", metavar="FILE", help="export a Markdown report")
    g.add_argument("-sresp", "--store-resp", metavar="DIR",
                   help="store raw external-tool output and HTTP exchanges as evidence under DIR/<template-id>/")
    g.add_argument("-silent", "--silent", action="store_true", help="only print findings")
    g.add_argument("-v", "--verbose", action="store_true", help="verbose output (skipped templates, all locations)")
    g.add_argument("-debug", "--debug", action="store_true", help="debug output")
    g.add_argument("-nc", "--no-color", action="store_true", help="disable colors")
    g.add_argument("-version", "--version", action="version", version=f"nicholei {__version__}")
    return p


def _workflow_path(value: str) -> Path:
    """Accept a path, or the name of a bundled workflow (``-w google-api-key``)."""
    p = Path(value)
    if p.exists():
        return p
    for cand in (BUNDLED_WORKFLOWS / value, BUNDLED_WORKFLOWS / f"{value}.yaml"):
        if cand.exists():
            return cand
    return p


def _table(rows: list[tuple], headers: tuple) -> None:
    widths = [max(len(str(r[i])) for r in rows + [headers]) for i in range(len(headers))]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    print(fmt.format(*headers))
    for r in rows:
        print(fmt.format(*r))


def list_templates(templates: list[Template]) -> None:
    rows = sorted((t.id, t.severity, ",".join(t.protocols), ",".join(t.platforms) or "any",
                   ",".join(t.requires) or "-", ",".join(sorted(t.produces)) or "-", ",".join(t.tools) or "-")
                  for t in templates)
    _table(rows, ("ID", "SEVERITY", "PROTOCOLS", "PLATFORM", "REQUIRES", "PRODUCES", "TOOLS"))


def _md5(path: str) -> str:
    h = hashlib.md5()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    enable_windows_ansi()
    color = not args.no_color and supports_color(sys.stdout)
    level = "debug" if args.debug else "verbose" if args.verbose else "silent" if args.silent else "info"
    log = Logger(level, color=not args.no_color and supports_color(sys.stderr))
    home = nicholei_home(args.home)
    migrated = migrate_legacy_home(home, explicit=bool(args.home or os.environ.get("NICHOLEI_HOME")))

    try:
        config = load_config(args.config, home)
    except (OSError, ValueError) as e:
        log.error(str(e))
        return 2
    if level != "silent":
        print(BANNER.format(v=__version__), file=sys.stderr)
    if migrated:
        log.info(migrated)

    # ---------------------------------------------------------------- templates
    template_roots = [Path(t) for t in (args.templates or [])]
    if not template_roots:
        env_dir = os.environ.get("NICHOLEI_TEMPLATES")
        template_roots = [Path(env_dir)] if env_dir else [BUNDLED_TEMPLATES]
    try:
        loaded = load_all(template_roots)
        wf_loaded = load_all([_workflow_path(w) for w in args.workflows]) if args.workflows else None
    except FileNotFoundError as e:
        log.error(str(e))
        return 2
    for path, err in loaded.errors + (wf_loaded.errors if wf_loaded else []):
        log.error(f"{path}: {err}")
    workflows = list(loaded.workflows) + (wf_loaded.workflows if wf_loaded else [])
    by_path = {t.path.resolve(): t for t in loaded.templates}
    if workflows and BUNDLED_TEMPLATES not in template_roots:
        for t in load_all([BUNDLED_TEMPLATES]).templates:
            by_path.setdefault(t.path.resolve(), t)
    wf_errors = [e for wf in workflows for e in resolve_workflow(wf, template_roots, by_path)]
    for e in wf_errors:
        log.error(e)

    if args.validate:
        n_err = len(loaded.errors) + len(wf_errors) + (len(wf_loaded.errors) if wf_loaded else 0)
        log.info(f"validated {len(loaded.templates)} template(s), {len(workflows)} workflow(s): {n_err} error(s)")
        return 1 if n_err else 0
    if args.list:
        list_templates(loaded.templates)
        return 0

    # ---------------------------------------------------------------- tools & MobSF runtime
    mobsf_cfg = config.get("mobsf") or {}
    tools = ToolManager(home, _kv(args.tool, "--tool"), config.get("tools") or {},
                        auto_install=not args.no_install, log=log)
    from .mobsf_service import DEFAULT_IMAGE, MobSFService, MobSFServiceError

    mobsf_mode = args.mobsf_mode or mobsf_cfg.get("mode") or "auto"
    mobsf_image = args.mobsf_image or mobsf_cfg.get("image") or DEFAULT_IMAGE

    def new_service() -> MobSFService:
        return MobSFService(mode=mobsf_mode, image=mobsf_image, home=home, log=log, keep=args.mobsf_keep,
                            local_binary=args.mobsf_bin or mobsf_cfg.get("bin"))

    if args.list_tools:
        rows = [(s["tool"], s["state"], s["detail"]) for s in (tools.status(n) for n in sorted(tools.manifests))]
        try:
            provider, detail = new_service().plan() if mobsf_mode != "off" else ("off", "-")
            rows.append(("mobsf", provider, detail))
        except MobSFServiceError as e:
            rows.append(("mobsf", "unavailable", str(e)))
        _table(rows, ("TOOL", "STATE", "DETAIL"))
        return 0
    if args.install_tools is not None or args.update_tools:
        wanted = args.install_tools or sorted(tools.manifests)
        rc = 0
        for name in wanted:
            try:
                tools.install(name, force=args.update_tools)
                ok, msg = tools.check(name)
                log.info(f"{name}: {'ok' if ok else 'self-check failed: ' + msg}")
                rc |= 0 if ok else 1
            except ToolError as e:
                log.error(str(e))
                rc = 1
        if not args.install_tools and mobsf_mode != "off":  # full install also prepares MobSF
            try:
                log.info(f"MobSF runtime ready ({new_service().prepare()})")
            except MobSFServiceError as e:
                log.warn(f"MobSF: {e}")
        return rc

    # ---------------------------------------------------------------- selection
    user_vars = _kv(args.var, "-var")
    filters = Filters(tags=_csv(args.tags), exclude_tags=_csv(args.exclude_tags), ids=_csv(args.template_id),
                      exclude_ids=_csv(args.exclude_id), protocols=_csv(args.protocol))
    explicit_workflows = bool(args.workflows) and not (args.tags or args.template_id or args.templates)
    # target variables are unknown until the report is loaded; requirements they satisfy are re-checked at run time
    if explicit_workflows:
        templates, added = [], []
    else:
        templates, added = select_templates(loaded.templates, filters, set(user_vars) | set(Target().variables()),
                                            with_dependencies=not args.no_chain)
    wf_templates = [s.template for wf in workflows for s in _walk(wf.steps) if s.template]
    needs_mobsf = any("mobsf" in t.protocols for t in templates + wf_templates)

    # ---------------------------------------------------------------- target
    report, report_source, files = None, None, None
    for path in (args.dir, args.app):
        if path and files is None:
            try:
                files = open_source(path)
            except (OSError, ValueError) as e:
                log.error(str(e))
                return 2
    if args.report:
        try:
            with open(args.report, encoding="utf-8") as fh:
                report = json.load(fh)
            report_source = args.report
        except (OSError, ValueError) as e:
            log.error(f"cannot read MobSF report {args.report}: {e}")
            return 2
    elif needs_mobsf and (args.app or args.hash) and mobsf_mode != "off":
        from .mobsf_api import MobSFClient, MobSFError

        cache = home / "reports" / f"{_md5(args.app) if args.app else args.hash}.json"
        if cache.is_file() and not args.rescan:
            report = json.loads(cache.read_text(encoding="utf-8"))
            report_source = f"cache:{cache}"
            log.info(f"using cached MobSF report {cache} (--rescan to refresh)")
        else:
            service = None
            try:
                mobsf_url = args.mobsf_url or mobsf_cfg.get("url")
                if mobsf_url:
                    key = args.mobsf_key or os.environ.get("MOBSF_API_KEY") or mobsf_cfg.get("api_key")
                else:
                    service = new_service()
                    mobsf_url, key = service.start()
                client = MobSFClient(mobsf_url, key, verify=not args.insecure, proxy=args.proxy, log=log)
                report = client.fetch_report(app=args.app, hash_=args.hash, rescan=args.rescan)
                report_source = mobsf_url if not service else f"mobsf-{service.provider}"
            except (MobSFError, MobSFServiceError) as e:
                log.error(f"MobSF: {e}")
                return 2
            except KeyboardInterrupt:
                log.warn("interrupted")
                return 130
            finally:
                if service:
                    service.stop()
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.write_text(json.dumps(report), encoding="utf-8")
            log.verbose(f"cached MobSF report at {cache}")
        if args.save_report:
            with open(args.save_report, "w", encoding="utf-8") as fh:
                json.dump(report, fh, indent=2)
            log.info(f"saved MobSF report to {args.save_report}")
    elif needs_mobsf and args.app and mobsf_mode == "off":
        log.warn("MobSF disabled (--mobsf-mode off): mobsf templates will be skipped")
    if report is not None and not isinstance(report, dict):
        log.error("MobSF report must be a JSON object")
        return 2
    if report is None and files is None and not args.var:
        log.error("no target: give an app (-a), a MobSF report (-r) or a decompiled dir (-d)")
        return 2
    target = Target(report=report, files=files, report_source=report_source)
    coverage_notes = compute_coverage_notes(target)
    for note in coverage_notes:
        log.warn(f"coverage: {note}")
    if target.platform:
        templates = [t for t in templates if not t.platforms or target.platform in t.platforms]
    try:
        severities = [normalize_severity(s) for s in _csv(args.severity)]
    except ValueError as e:
        log.error(str(e))
        return 2

    http_cfg = config.get("http") or {}
    options = Options(no_exec=args.no_exec, offline=args.offline, proxy=args.proxy or http_cfg.get("proxy"),
                      insecure=args.insecure or bool(http_cfg.get("insecure")), timeout=args.timeout,
                      max_combinations=args.max_combinations, store_resp=args.store_resp, user_vars=user_vars)

    out_fh = open(args.output, "w", encoding="utf-8") if args.output else None
    printer = Printer(color, jsonl=args.jsonl, verbose=args.verbose, out_file=out_fh, severities=severities)
    log.info(f"target: {target.name} [{target.platform or 'unknown platform'}] ({target.describe()})")
    added_ids = {t.id for t in added}
    log.info(f"templates: {sum(1 for t in templates if t.id not in added_ids)} selected"
             + (f" (+{len(added)} dependencies: {', '.join(t.id for t in added)})" if added else "")
             + (f", workflows: {len(workflows)}" if args.workflows else ""))

    engine = Engine(target, options, tools, log, on_finding=printer)
    try:
        findings = engine.run(templates, workflows if args.workflows else [])
    except KeyboardInterrupt:
        log.warn("interrupted, writing partial results")
        findings = engine.findings
    finally:
        if out_fh:
            out_fh.close()

    reported = [f for f in findings if printer.wanted(f)]
    if args.json_export:
        write_json(args.json_export, reported)
        log.info(f"JSON export: {args.json_export}")
    if args.markdown_export:
        write_markdown(args.markdown_export, reported, target, engine.stats, coverage_notes)
        log.info(f"Markdown report: {args.markdown_export}")
    print_summary(log, reported, engine.stats, log.color)
    return 0


def _walk(steps):
    for s in steps:
        yield s
        yield from _walk(s.subtemplates)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
