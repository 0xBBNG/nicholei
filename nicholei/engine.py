"""Execution engine: runs templates against a target and chains extracted values.

Chaining ("dataflow") model
---------------------------
* Every named extractor publishes its values, e.g. ``google_api_key``.
* A template that declares ``requires: [google_api_key]`` runs once per value
  (cartesian product when it requires several variables), with the value
  available as ``{{google_api_key}}``.
* Rounds repeat until no new (template, inputs) combination appears, so chains
  of any depth work without writing a workflow. Explicit nuclei-style workflows
  (``workflows:`` files) are also supported and only descend into subtemplates
  when the parent template matched.
"""

from __future__ import annotations

import hashlib
import itertools
import re
import traceback
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from . import __version__, dsl
from .models import SEVERITY_RANK, Finding, MatchResult
from .protocols import SkipBlock
from .target import Target
from .template import Template, Workflow, WorkflowStep

MAX_ROUNDS = 10
MAX_EVIDENCE = 25


@dataclass
class Options:
    no_exec: bool = False
    offline: bool = False
    proxy: str | None = None
    insecure: bool = False
    timeout: int = 15
    max_combinations: int = 25
    store_resp: str | None = None
    user_vars: dict[str, str] = field(default_factory=dict)


@dataclass
class Context:
    target: Target
    variables: dict[str, Any]
    options: Options
    tools: Any
    log: Any
    engine: "Engine"
    template_id: str = ""
    inputs: dict[str, str] = field(default_factory=dict)

    @property
    def http(self):
        return self.engine.http_session()

    def store_response(self, name: str, content: str) -> str | None:
        """Persist raw tool output / HTTP exchanges as evidence (``-sresp DIR``)."""
        if not self.options.store_resp:
            return None
        tag = hashlib.sha1(repr(sorted(self.inputs.items())).encode()).hexdigest()[:8] if self.inputs else "noinput"
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", name)
        path = Path(self.options.store_resp) / self.template_id / f"{tag}-{safe}"
        path.parent.mkdir(parents=True, exist_ok=True)
        mode = "a" if path.exists() else "w"
        with open(path, mode, encoding="utf-8") as fh:
            if mode == "a":
                fh.write("\n\n" + "=" * 80 + "\n\n")
            if self.inputs:
                fh.write("# inputs: " + ", ".join(f"{k}={v}" for k, v in self.inputs.items()) + "\n")
            fh.write(content)
        return str(path)


@dataclass
class Stats:
    runs: int = 0
    matched_runs: int = 0
    skipped: dict[str, str] = field(default_factory=OrderedDict)
    errors: list[str] = field(default_factory=list)


class Engine:
    def __init__(self, target: Target, options: Options, tools: Any, log,
                 on_finding: Callable[[Finding], None] | None = None):
        self.target = target
        self.options = options
        self.tools = tools
        self.log = log
        self.on_finding = on_finding or (lambda f: None)
        self.global_vars: dict[str, Any] = {**target.variables(), **options.user_vars}
        self.findings: list[Finding] = []
        self.stats = Stats()
        self._runs: dict[tuple, tuple[dict[str, list[str]], bool]] = {}
        self._session = None
        self._warned_combo: set[str] = set()

    # ------------------------------------------------------------------ http
    def http_session(self):
        if self._session is None:
            import requests
            import urllib3

            s = requests.Session()
            s.headers["User-Agent"] = f"nicholei/{__version__}"
            s.verify = not self.options.insecure
            if self.options.insecure:
                urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            if self.options.proxy:
                s.proxies = {"http": self.options.proxy, "https": self.options.proxy}
            self._session = s
        return self._session

    # ------------------------------------------------------------------ public API
    def run(self, templates: list[Template], workflows: list[Workflow] | None = None) -> list[Finding]:
        if templates:
            self.run_chain(templates)
        for wf in workflows or []:
            self.log.info(f"running workflow {wf.id}")
            for step in wf.steps:
                self._run_step(step, {})
        for t in templates:
            if not any(k[0] == t.id for k in self._runs) and t.id not in self.stats.skipped:
                missing = [r for r in t.requires if not self._has_var(r, {})]
                self.stats.skipped[t.id] = f"requires {', '.join(missing)} (not found in this app)"
        return self.findings

    def run_chain(self, templates: list[Template]) -> None:
        values: dict[str, list[str]] = {}
        for _round in range(MAX_ROUNDS):
            progressed = False
            for t in templates:
                for combo in self._combos(t, values):
                    key = (t.id, tuple(sorted(combo.items())))
                    if key in self._runs:
                        continue
                    progressed = True
                    produced, _matched = self.run_template(t, combo)
                    for name, vals in produced.items():
                        bucket = values.setdefault(name, [])
                        bucket.extend(v for v in vals if v not in bucket)
            if not progressed:
                return
        self.log.warn(f"stopped chaining after {MAX_ROUNDS} rounds (cyclic template dependencies?)")

    # ------------------------------------------------------------------ workflows
    def _run_step(self, step: WorkflowStep, values: dict[str, list[str]]) -> None:
        t = step.template
        if t is None:
            return
        if self.target.platform and t.platforms and self.target.platform not in t.platforms:
            return
        for combo in self._combos(t, values):
            produced, matched = self.run_template(t, combo)
            if not matched:
                continue
            child = {k: list(v) for k, v in values.items()}
            for name, vals in produced.items():
                bucket = child.setdefault(name, [])
                bucket.extend(v for v in vals if v not in bucket)
            for sub in step.subtemplates:
                self._run_step(sub, child)

    # ------------------------------------------------------------------ helpers
    def _has_var(self, name: str, values: dict[str, list[str]]) -> bool:
        if values.get(name):
            return True
        v = self.global_vars.get(name)
        return v not in (None, "", [], {})

    def _combos(self, t: Template, values: dict[str, list[str]]) -> list[dict[str, str]]:
        if not t.requires:
            return [{}]
        options = []
        for req in t.requires:
            if req in self.options.user_vars:
                options.append([self.options.user_vars[req]])
            elif values.get(req):
                options.append(values[req])
            elif self._has_var(req, {}):
                options.append([dsl.to_text(self.global_vars[req])])
            else:
                return []
        combos = [dict(zip(t.requires, c)) for c in itertools.product(*options)]
        if len(combos) > self.options.max_combinations:
            if t.id not in self._warned_combo:
                self._warned_combo.add(t.id)
                self.log.warn(f"[{t.id}] {len(combos)} input combinations, limiting to "
                              f"{self.options.max_combinations} (--max-combinations)")
            combos = combos[: self.options.max_combinations]
        return combos

    def run_template(self, t: Template, inputs: dict[str, str]) -> tuple[dict[str, list[str]], bool]:
        key = (t.id, tuple(sorted(inputs.items())))
        if key in self._runs:
            return self._runs[key]

        variables = {**self.global_vars, **inputs}
        for name, value in t.variables.items():
            if name in self.options.user_vars:  # -var overrides template defaults (e.g. thresholds)
                continue
            try:
                variables[name] = dsl.interpolate(value, variables, strict=False)
            except dsl.DSLError as e:
                self.log.warn(f"[{t.id}] variable {name}: {e}")
        ctx = Context(self.target, variables, self.options, self.tools, self.log, self,
                      template_id=t.id, inputs=dict(inputs))

        label = t.id + (" (" + ", ".join(f"{k}={_short(v)}" for k, v in inputs.items()) + ")" if inputs else "")
        results: list[MatchResult] = []
        ran = False
        reasons = []
        for block in t.blocks:
            try:
                results.extend(block.execute(ctx, t.severity))
                ran = True
            except SkipBlock as e:
                reasons.append(f"{block.protocol}: {e}")
            except Exception as e:  # never let one template kill the scan
                msg = f"[{label}] {block.protocol} block failed: {e}"
                self.stats.errors.append(msg)
                self.log.error(msg)
                self.log.debug(traceback.format_exc())
                reasons.append(f"{block.protocol}: error")
        if not ran:
            why = "; ".join(reasons)
            if self.stats.skipped.get(t.id) != why:
                self.log.verbose(f"[{label}] skipped: {why}")
            self.stats.skipped.setdefault(t.id, why)
        else:
            self.stats.runs += 1
            for r in reasons:
                self.log.debug(f"[{label}] block skipped: {r}")

        findings = self._group(t, results, inputs)
        for f in findings:
            self.findings.append(f)
            self.on_finding(f)
        if findings:
            self.stats.matched_runs += 1

        produced: dict[str, list[str]] = {}
        for r in results:
            for name, vals in r.extracted.items():
                bucket = produced.setdefault(name, [])
                bucket.extend(v for v in vals if v not in bucket)
        outcome = (produced, bool(results))
        self._runs[key] = outcome
        return outcome

    def _group(self, t: Template, results: list[MatchResult], inputs: dict[str, str]) -> list[Finding]:
        groups: "OrderedDict[tuple, Finding]" = OrderedDict()
        for r in results:
            gk = (r.matcher_name, r.severity)
            f = groups.get(gk)
            if f is None:
                f = Finding(template_id=t.id, template_path=str(t.path), name=t.name, severity=r.severity,
                            matcher_name=r.matcher_name, target=self.target.name, info=t.public_info(),
                            inputs=dict(inputs))
                groups[gk] = f
            if r.protocol not in f.protocols:
                f.protocols.append(r.protocol)
            if r.location not in f.locations:
                f.locations.append(r.location)
            for name, vals in r.extracted.items():
                if name in r.internal:
                    continue
                bucket = f.extracted.setdefault(name, [])
                bucket.extend(v for v in vals if v not in bucket)
            f.values.extend(v for v in r.values if v not in f.values)
            if len(f.evidence) < MAX_EVIDENCE and r.evidence:
                f.evidence.append({"location": r.location, "snippet": r.evidence})
        return sorted(groups.values(), key=lambda f: -SEVERITY_RANK[f.severity])


def _short(v: str, n: int = 24) -> str:
    return v if len(v) <= n else v[: n - 3] + "..."
