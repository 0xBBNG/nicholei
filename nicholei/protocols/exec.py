"""``exec:`` protocol - run an external tool and match on its output.

This is how nicholei plugs existing tools (GapiChecker, keyhacks scripts, ...) into
the template pipeline. Example::

    exec:
      - tool: gapichecker        # managed tool (nicholei/tools/gapichecker.yaml): installed on
                                 # first use, command supplied by the tool manager
        args: []                 # extra argv appended to the tool's command
        stdin: "{{google_api_key}}\\n"
        timeout: 300
        split: '(?m)^(?=\\d+\\.\\s+APIKey\\s)'      # one event per output record
        matchers:
          - type: word
            words: ["Vulnerable =>"]

Unmanaged tools can still be called directly with ``command: [...]`` (``tool: {name, paths}`` then
fills ``{{tool_path}}``).

Safety: the command is always executed without a shell. Each argv element is
interpolated on its own, so values extracted from an untrusted app can never
inject extra arguments or shell syntax.

Parts: ``stdout``, ``stderr``, ``exit_code`` and, when ``split`` is set, ``record``.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
from dataclasses import dataclass, field

from .. import dsl
from ..matchers import TemplateError, as_list
from ..models import Event
from ..toolmgr import ToolError
from .base import Block, SkipBlock

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[()][0-9A-Za-z]")


@dataclass
class ToolSpec:
    name: str
    paths: list[str] = field(default_factory=list)
    install: str = ""


def _decode(data) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", "replace")
    return data


class ExecBlock(Block):
    protocol = "exec"
    evidence_from_event = True  # the tool's own output record is the best evidence

    def parse(self, spec):
        cmd = spec.get("command")
        if isinstance(cmd, str):
            cmd = shlex.split(cmd)
        # managed tool: `tool: name` without `command` -> nicholei installs it and supplies the command
        self.command = [str(c) for c in cmd] if cmd else None
        args = spec.get("args") or []
        self.args = shlex.split(args) if isinstance(args, str) else [str(a) for a in args]
        if self.command is None and not spec.get("tool"):
            raise TemplateError("exec block requires 'command' or a managed 'tool'")
        self.stdin = spec.get("stdin")
        self.env = {str(k): str(v) for k, v in (spec.get("env") or {}).items()}
        self.cwd = spec.get("cwd")
        try:
            self.timeout = int(spec.get("timeout", 300))
        except (TypeError, ValueError):
            raise TemplateError("exec timeout must be an integer (seconds)") from None
        self.strip_ansi = bool(spec.get("strip-ansi", True))
        self.split = None
        if spec.get("split"):
            try:
                self.split = re.compile(str(spec["split"]))
            except re.error as e:
                raise TemplateError(f"invalid split regex: {e}") from None
        self.default_part = "record" if self.split else "stdout"

        tool = spec.get("tool")
        if isinstance(tool, str):
            self.tool = ToolSpec(tool)
        elif isinstance(tool, dict):
            if not tool.get("name"):
                raise TemplateError("exec tool requires a name")
            self.tool = ToolSpec(str(tool["name"]), [str(p) for p in as_list(tool.get("paths"))],
                                 str(tool.get("install", "")))
        elif tool is None:
            self.tool = None
        else:
            raise TemplateError("exec 'tool' must be a name or a mapping")

        for value in (self.command, self.args, self.stdin, self.env, self.cwd):
            for expr in dsl.placeholder_exprs(value):
                try:
                    dsl.compile_expr(expr)
                except dsl.DSLError as e:
                    raise TemplateError(str(e)) from None

    @property
    def tool_name(self) -> str | None:
        return self.tool.name if self.tool else None

    def describe(self, event):
        return event.text(self.default_part)

    def events(self, ctx):
        if ctx.options.no_exec:
            raise SkipBlock("exec protocol disabled (--no-exec)")
        scope = dict(ctx.variables)
        tool_env: dict[str, str] = {}
        prefix: list[str] = []
        if self.command is None:
            # managed tool (installed on first use)
            try:
                prefix, tool_env = ctx.tools.command(self.tool.name)
            except ToolError as e:
                raise SkipBlock(str(e)) from None
            label = self.tool.name
        else:
            label = os.path.basename(self.command[0])
            if self.tool:
                path = ctx.tools.resolve(self.tool.name, self.tool.paths)
                if not path:
                    hint = f" Install: {self.tool.install}" if self.tool.install else ""
                    raise SkipBlock(f"tool '{self.tool.name}' not found; pass --tool {self.tool.name}=/path/to/it.{hint}")
                scope["tool_path"] = path
                scope["tool_dir"] = os.path.dirname(path)
                label = self.tool.name
        try:
            argv = list(prefix) + [dsl.interpolate(a, scope) for a in (self.command or [])] \
                + [dsl.interpolate(a, scope) for a in self.args]
            stdin = dsl.interpolate(self.stdin, scope) if self.stdin is not None else None
            extra_env = {**tool_env, **dsl.interpolate(self.env, scope)}
            env = {**os.environ, **extra_env} if extra_env else None
            cwd = dsl.interpolate(self.cwd, scope) if self.cwd else None
        except dsl.Unresolved as e:
            raise SkipBlock(f"unresolved variable {{{{{e.args[0]}}}}}") from None

        exe = shutil.which(argv[0]) or (argv[0] if os.path.isfile(argv[0]) else None)
        if not exe:
            raise SkipBlock(f"executable not found on PATH: {argv[0]}")
        argv[0] = exe
        ctx.log.debug(f"exec: {shlex.join(argv)}")

        try:
            proc = subprocess.run(
                argv, input=stdin, capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=self.timeout, cwd=cwd, env=env, shell=False,
            )
            out, err, code = proc.stdout or "", proc.stderr or "", proc.returncode
        except subprocess.TimeoutExpired as e:
            ctx.log.warn(f"{label}: timed out after {self.timeout}s, matching on partial output")
            out, err, code = _decode(e.stdout), _decode(e.stderr), None
        except OSError as e:
            raise SkipBlock(f"failed to run {argv[0]}: {e}") from None

        if self.strip_ansi:
            out, err = ANSI_RE.sub("", out), ANSI_RE.sub("", err)
        stored = ctx.store_response(f"{label}.txt", "\n".join([
            f"$ {shlex.join(argv)}" + (f" <<< {stdin!r}" if stdin is not None else ""),
            f"# exit code: {code}", "", "## stdout", out, "", "## stderr", err]))
        if stored:
            ctx.log.verbose(f"{label}: raw output stored in {stored}")
        # silence is not success: a crashed tool must not look like a clean result
        if code not in (0, None):
            ctx.log.warn(f"{label}: exited with code {code}: {err.strip()[-300:] or out.strip()[-300:]}")

        base = {"stdout": out, "stderr": err, "exit_code": code}
        if not self.split:
            if not out.strip():
                ctx.log.warn(f"{label}: produced no output")
            yield Event(location=label, parts=base, vars={"exit_code": code})
            return
        n_records = sum(1 for _ in self.split.finditer(out))
        if n_records == 0:
            ctx.log.warn(f"{label}: no output records matched the template's split pattern "
                         f"(tool failed or its output format changed); stdout starts: {out.strip()[:200]!r}")
        else:
            ctx.log.verbose(f"{label}: parsed {n_records} output record(s)")
        records = [r.strip() for r in self.split.split(out) if r.strip()]
        for i, record in enumerate(records, 1):
            first = record.splitlines()[0].strip()
            loc = f"{label}: {first[:100]}" if first else f"{label}#{i}"
            yield Event(location=loc, parts={**base, "record": record}, vars={"exit_code": code, "record_index": i})
