"""Console output (nuclei-like), JSON / JSONL export and a Markdown report."""

from __future__ import annotations

import json
import os
import sys
from collections import Counter
from typing import IO, Any

from . import __version__
from .models import SEVERITIES, SEVERITY_RANK, Finding

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
SEV_COLOR = {
    "info": "\033[94m",      # blue
    "low": "\033[92m",       # green
    "medium": "\033[93m",    # yellow
    "high": "\033[38;5;208m",  # orange
    "critical": "\033[91m",  # red
}
TAG_COLOR = "\033[92m"
PROTO_COLOR = "\033[96m"


def enable_windows_ansi() -> None:
    if os.name == "nt":
        os.system("")  # enables VT100 processing on Windows 10+ consoles


def supports_color(stream: IO) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return hasattr(stream, "isatty") and stream.isatty()


BANNER = r"""
        _      _          _       _
  _ _  (_) __ | |_   ___ | | ___ (_)
 | ' \ | |/ _|| ' \ / _ \| |/ -_)| |
 |_||_||_|\__||_||_|\___/|_|\___||_|   v{v}
   template-driven mobile app pentesting
"""


class Logger:
    """nuclei-style ``[INF]`` / ``[WRN]`` logging to stderr."""

    def __init__(self, level: str = "info", color: bool = True, stream: IO | None = None):
        self.level = level  # silent | info | verbose | debug
        self.color = color
        self.stream = stream or sys.stderr

    def _emit(self, tag: str, color: str, msg: str):
        prefix = f"{color}[{tag}]{RESET}" if self.color else f"[{tag}]"
        print(f"{prefix} {msg}", file=self.stream, flush=True)

    def info(self, msg):
        if self.level != "silent":
            self._emit("INF", "\033[94m", msg)

    def verbose(self, msg):
        if self.level in ("verbose", "debug"):
            self._emit("VER", "\033[95m", msg)

    def debug(self, msg):
        if self.level == "debug":
            self._emit("DBG", DIM, msg)

    def warn(self, msg):
        if self.level != "silent":
            self._emit("WRN", "\033[93m", msg)

    def error(self, msg):
        self._emit("ERR", "\033[91m", msg)


def _trim(values: list[str], limit: int = 4, width: int = 80) -> str:
    shown = [v if len(v) <= width else v[: width - 3] + "..." for v in values[:limit]]
    more = f" +{len(values) - limit} more" if len(values) > limit else ""
    return ",".join(shown) + more


def format_line(f: Finding, color: bool, show_location: bool = True) -> str:
    def c(code: str, text: str) -> str:
        return f"{code}{text}{RESET}" if color else text

    parts = [
        c(TAG_COLOR, f"[{f.display_id}]"),
        c(PROTO_COLOR, f"[{','.join(f.protocols)}]"),
        c(BOLD + SEV_COLOR.get(f.severity, ""), f"[{f.severity}]"),
        f.target,
    ]
    if show_location and f.locations:
        loc = f.locations[0] + (f" (+{len(f.locations) - 1})" if len(f.locations) > 1 else "")
        parts.append(c(DIM, f"@ {loc}"))
    extracted = [f"{k}={_trim(v)}" for k, v in f.extracted.items()]
    if f.values:
        extracted.append(_trim(f.values))
    if extracted:
        parts.append(c(BOLD, "[" + "] [".join(extracted) + "]"))
    if f.inputs:
        parts.append(c(DIM, "<" + ", ".join(f"{k}={_trim([v], 1, 48)}" for k, v in f.inputs.items()) + ">"))
    return " ".join(parts)


class Printer:
    def __init__(self, color: bool, jsonl: bool = False, verbose: bool = False,
                 out_file: IO | None = None, severities: list[str] | None = None):
        self.color = color
        self.jsonl = jsonl
        self.verbose = verbose
        self.out_file = out_file
        self.severities = set(severities or [])

    def wanted(self, f: Finding) -> bool:
        return not self.severities or f.severity in self.severities

    def __call__(self, f: Finding) -> None:
        if not self.wanted(f):
            return
        if self.jsonl:
            print(json.dumps(f.to_dict(), ensure_ascii=False), flush=True)
        else:
            print(format_line(f, self.color), flush=True)
            if self.verbose:
                for loc in f.locations[1:]:
                    print(f"    {DIM if self.color else ''}@ {loc}{RESET if self.color else ''}", flush=True)
        if self.out_file:
            line = json.dumps(f.to_dict(), ensure_ascii=False) if self.jsonl else format_line(f, False)
            self.out_file.write(line + "\n")
            self.out_file.flush()


def summary_counts(findings: list[Finding]) -> Counter:
    return Counter(f.severity for f in findings)


def print_summary(log: Logger, findings: list[Finding], stats, color: bool) -> None:
    counts = summary_counts(findings)
    parts = []
    for s in reversed(SEVERITIES):
        if counts.get(s):
            txt = f"{s}: {counts[s]}"
            parts.append(f"{SEV_COLOR[s]}{txt}{RESET}" if color else txt)
    log.info(f"scan finished: {len(findings)} finding(s)" + (f" ({', '.join(parts)})" if parts else ""))
    if stats.skipped:
        log.info(f"{len(stats.skipped)} template(s) did not run (use -v for reasons)")
        for tid, why in stats.skipped.items():
            log.verbose(f"  {tid}: {why}")


def write_json(path: str, findings: list[Finding]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump([f.to_dict() for f in findings], fh, indent=2, ensure_ascii=False)


def _md_escape(s: Any) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def _as_list(v: Any) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def write_markdown(path: str, findings: list[Finding], target, stats, coverage_notes: list[str] | None = None) -> None:
    findings = sorted(findings, key=lambda f: (-SEVERITY_RANK[f.severity], f.template_id))
    counts = summary_counts(findings)
    tv = target.variables()
    out: list[str] = [f"# Nicholei report - {target.name}", ""]
    out += ["| Field | Value |", "|---|---|"]
    for label, key in (("Package / bundle", "package_name"), ("App name", "app_name"), ("Version", "version_name"),
                       ("Platform", "platform"), ("Min SDK", "min_sdk"), ("Target SDK", "target_sdk"),
                       ("Min iOS", "min_os_version"),
                       ("MD5", "md5")):
        if tv.get(key):
            out.append(f"| {label} | `{_md_escape(tv[key])}` |")
    out.append(f"| Inputs | {_md_escape(target.describe())} |")
    out.append(f"| Scanner | nicholei {__version__} |")
    if coverage_notes:
        out += ["", "> **Coverage warning** - parts of the analysis did not run, so missing findings in these "
                    "areas do not mean the app is clean:", ">"]
        out += [f"> - {_md_escape(n)}" for n in coverage_notes]
    out += ["", "## Summary", "", "| Severity | Count |", "|---|---|"]
    for s in reversed(SEVERITIES):
        out.append(f"| {s.capitalize()} | {counts.get(s, 0)} |")
    out += ["", "| # | Severity | Finding | Template |", "|---|---|---|---|"]
    for i, f in enumerate(findings, 1):
        title = f.name + (f" ({f.matcher_name})" if f.matcher_name else "")
        out.append(f"| {i} | {f.severity.capitalize()} | {_md_escape(title)} | `{f.template_id}` |")
    out.append("")

    for i, f in enumerate(findings, 1):
        info = f.info
        out += [f"## {i}. {f.name}" + (f" - {f.matcher_name}" if f.matcher_name else ""), ""]
        out.append(f"**Severity:** {f.severity.capitalize()}  ")
        out.append(f"**Template:** `{f.template_id}` ({', '.join(f.protocols)})  ")
        cls = info.get("classification") or {}
        if cls:
            out.append("**Classification:** " + ", ".join(f"{k}: {v}" for k, v in cls.items()) + "  ")
        out.append("")
        if info.get("description"):
            out += ["### Description", "", str(info["description"]).strip(), ""]
        if info.get("impact"):
            out += ["### Impact", "", str(info["impact"]).strip(), ""]
        if f.inputs:
            out += ["### Input", ""] + [f"- `{k}` = `{v}`" for k, v in f.inputs.items()] + [""]
        if f.extracted or f.values:
            out += ["### Extracted", ""]
            for k, vals in f.extracted.items():
                out.append(f"- **{k}**: " + ", ".join(f"`{v}`" for v in vals))
            if f.values:
                out.append("- " + ", ".join(f"`{v}`" for v in f.values))
            out.append("")
        if f.locations:
            out += ["### Locations", ""] + [f"- `{loc}`" for loc in f.locations] + [""]
        if f.evidence:
            out += ["### Evidence", "", "```"]
            for ev in f.evidence:
                out.append(f"[{ev['location']}] {ev['snippet']}")
            out += ["```", ""]
        if info.get("remediation"):
            out += ["### Remediation", "", str(info["remediation"]).strip(), ""]
        refs = _as_list(info.get("reference"))
        if refs:
            out += ["### References", ""] + [f"- {r}" for r in refs] + [""]

    if stats.skipped:
        out += ["## Templates not executed", "", "| Template | Reason |", "|---|---|"]
        out += [f"| `{tid}` | {_md_escape(why)} |" for tid, why in stats.skipped.items()]
        out.append("")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out))
