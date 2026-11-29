"""Managed external tools: install on demand, pin versions, hand exec templates a ready command.

A tool is described by a YAML manifest (``nicholei/tools/<id>.yaml``)::

    id: gapichecker
    version: <pinned commit>
    methods:                       # first method whose requirements are met wins
      - id: native
        requires: [ruby, gem]
        install:                   # steps: download (verified + extracted) | run (argv, no shell)
          - download: {url: ..., strip-components: 1, verify: {gmaps.rb: <sha256>}}
          - run: [gem, install, --install-dir, "{{dir}}/gems", httparty]
        env: {GEM_HOME: "{{dir}}/gems"}
        command: [ruby, "{{dir}}/gmaps.rb"]
        check: [ruby, -e, "require 'httparty'"]

Installs live in ``$NICHOLEI_HOME/tools/<id>/`` (default ``~/.nicholei``). A JSON record written
after the last successful step marks the install as complete; a version bump in the manifest makes
nicholei reinstall the tool automatically.

Resolution order for a tool: ``--tool name=path`` / ``NICHOLEI_TOOL_<NAME>`` / config ``tools:``
override -> existing managed install -> automatic install (unless ``--no-install``).
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from . import dsl

BUNDLED_TOOLS = Path(__file__).resolve().parent / "tools"
RECORD = ".nicholei-tool.json"
LEGACY_RECORD = ".mobnuclei-tool.json"  # written by the tool under its former name
INTERPRETERS = {".rb": ["ruby"], ".py": [sys.executable], ".jar": ["java", "-jar"], ".sh": ["bash"],
                ".js": ["node"], ".pl": ["perl"]}


class ToolError(Exception):
    """A tool cannot be installed or run."""


@dataclass
class Method:
    id: str
    requires: list[str]
    install: list[dict]
    command: list[str]
    env: dict[str, str] = field(default_factory=dict)
    check: list[str] | None = None


@dataclass
class ToolManifest:
    id: str
    name: str
    version: str
    description: str
    homepage: str
    methods: list[Method]
    path: Path
    fingerprint: str = ""  # hash of the parsed manifest: any change -> reinstall

    def is_current(self, record: dict | None) -> bool:
        return (bool(record) and record.get("version") == self.version
                and record.get("fingerprint") == self.fingerprint)


def load_manifest(path: Path) -> ToolManifest:
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not data.get("id") or not data.get("methods"):
        raise ToolError(f"{path}: tool manifest needs 'id' and 'methods'")
    methods = []
    for m in data["methods"]:
        if not m.get("id") or not m.get("command"):
            raise ToolError(f"{path}: every method needs 'id' and 'command'")
        methods.append(Method(id=str(m["id"]), requires=[str(r) for r in m.get("requires") or []],
                              install=list(m.get("install") or []), command=[str(c) for c in m["command"]],
                              env={str(k): str(v) for k, v in (m.get("env") or {}).items()},
                              check=[str(c) for c in m["check"]] if m.get("check") else None))
    return ToolManifest(id=str(data["id"]), name=str(data.get("name", data["id"])), version=str(data.get("version", "")),
                        description=str(data.get("description", "")), homepage=str(data.get("homepage", "")),
                        methods=methods, path=path,
                        fingerprint=hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest())


def command_for_path(path: str) -> list[str]:
    """Build a command for a user-supplied tool path, picking the interpreter from the extension."""
    suffix = Path(path).suffix.lower()
    return [*INTERPRETERS.get(suffix, []), path]


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_target(root: Path, member: str, strip: int) -> Path | None:
    parts = [p for p in PurePosixPath(member.replace("\\", "/")).parts if p not in ("", ".")]
    parts = parts[strip:]
    if not parts:
        return None
    if any(p == ".." for p in parts) or PurePosixPath(parts[0]).is_absolute() or ":" in parts[0]:
        raise ToolError(f"refusing unsafe archive path {member!r}")
    target = (root / Path(*parts)).resolve()
    if root.resolve() not in target.parents and target != root.resolve():
        raise ToolError(f"refusing archive path outside install dir: {member!r}")
    return target


class ToolManager:
    def __init__(self, home: Path, overrides: dict[str, str] | None = None,
                 configured: dict[str, str] | None = None, auto_install: bool = True, log=None,
                 manifest_dirs: list[Path] | None = None):
        self.home = Path(home)
        self.tools_dir = self.home / "tools"
        self.overrides = {k.lower(): v for k, v in (overrides or {}).items()}
        self.configured = {str(k).lower(): str(v) for k, v in (configured or {}).items()}
        self.auto_install = auto_install
        self.log = log
        self.manifests: dict[str, ToolManifest] = {}
        # bundled manifests first; user manifests in <home>/tools.d/ add tools or override bundled ones
        for d in manifest_dirs or [BUNDLED_TOOLS, self.home / "tools.d"]:
            for p in sorted(Path(d).glob("*.y*ml")):
                m = load_manifest(p)
                self.manifests[m.id] = m
        self._docker_ok: bool | None = None
        self._ready: dict[str, tuple[list[str], dict[str, str]]] = {}
        self._failed: dict[str, str] = {}

    # ------------------------------------------------------------------ helpers
    def _info(self, msg):
        if self.log:
            self.log.info(msg)

    def _verbose(self, msg):
        if self.log:
            self.log.verbose(msg)

    def tool_dir(self, name: str) -> Path:
        return self.tools_dir / name

    def _vars(self, name: str) -> dict[str, Any]:
        getuid = getattr(os, "getuid", None)
        getgid = getattr(os, "getgid", None)
        return {"dir": str(self.tool_dir(name).resolve()), "home": str(self.home.resolve()),
                "python": sys.executable, "os": sys.platform,
                "uid": getuid() if getuid else 0, "gid": getgid() if getgid else 0}

    def _render(self, name: str, value):
        return dsl.interpolate(value, self._vars(name))

    def requirement_met(self, req: str) -> bool:
        if req == "docker":
            if self._docker_ok is None:
                self._docker_ok = bool(shutil.which("docker")) and subprocess.run(
                    ["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True, timeout=30,
                ).returncode == 0
            return self._docker_ok
        return shutil.which(req) is not None

    def choose_method(self, manifest: ToolManifest) -> Method:
        for m in manifest.methods:
            if all(self.requirement_met(r) for r in m.requires):
                return m
        options = " or ".join("+".join(m.requires) or m.id for m in manifest.methods)
        raise ToolError(f"{manifest.id}: no install method available on this host (needs {options})")

    def record(self, name: str) -> dict | None:
        p = self.tool_dir(name) / RECORD
        legacy = self.tool_dir(name) / LEGACY_RECORD
        if not p.exists() and legacy.exists():  # installed before the rename: adopt the record
            try:
                legacy.rename(p)
            except OSError:
                p = legacy
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def override(self, name: str) -> str | None:
        key = name.lower()
        env = os.environ.get("NICHOLEI_TOOL_" + key.upper().replace("-", "_"))
        return self.overrides.get(key) or env or self.configured.get(key)

    # ------------------------------------------------------------------ public API
    def status(self, name: str) -> dict[str, Any]:
        ov = self.override(name)
        if ov:
            return {"tool": name, "state": "override", "detail": ov}
        m = self.manifests.get(name)
        if m is None:
            return {"tool": name, "state": "unknown", "detail": "no manifest"}
        rec = self.record(name)
        if m.is_current(rec):
            return {"tool": name, "state": "installed", "detail": f"{rec.get('method')} @ {self.tool_dir(name)}"}
        if rec:
            return {"tool": name, "state": "outdated", "detail": "manifest changed since install; reinstalled on next use"}
        try:
            method = self.choose_method(m)
            return {"tool": name, "state": "missing", "detail": f"will install via {method.id}"}
        except ToolError as e:
            return {"tool": name, "state": "unavailable", "detail": str(e)}

    def command(self, name: str) -> tuple[list[str], dict[str, str]]:
        """Return ``(argv_prefix, env)`` for a tool, installing it first if needed."""
        if name in self._ready:
            return self._ready[name]
        if name in self._failed:
            raise ToolError(self._failed[name])
        try:
            result = self._command(name)
        except ToolError as e:
            self._failed[name] = str(e)
            raise
        self._ready[name] = result
        return result

    def _command(self, name: str) -> tuple[list[str], dict[str, str]]:
        ov = self.override(name)
        if ov:
            path = Path(os.path.expandvars(os.path.expanduser(ov)))
            if not path.exists():
                raise ToolError(f"{name}: configured path does not exist: {ov}")
            return command_for_path(str(path.resolve())), {}
        manifest = self.manifests.get(name)
        if manifest is None:
            raise ToolError(f"unknown tool {name!r} (no manifest in {BUNDLED_TOOLS}); use --tool {name}=PATH")
        rec = self.record(name)
        if not manifest.is_current(rec):
            if not self.auto_install:
                state = "outdated" if rec else "not installed"
                raise ToolError(f"{name} is {state}; run `nicholei -install {name}` (or drop --no-install)")
            self.install(name)
            rec = self.record(name)
        method = next((m for m in manifest.methods if m.id == rec.get("method")), None)
        if method is None:
            raise ToolError(f"{name}: installed with unknown method {rec.get('method')!r}; reinstall with -update-tools")
        return self._render(name, method.command), self._render(name, method.env)

    def install(self, name: str, force: bool = False) -> dict:
        manifest = self.manifests.get(name)
        if manifest is None:
            raise ToolError(f"unknown tool {name!r}")
        rec = self.record(name)
        if manifest.is_current(rec) and not force:
            return rec
        method = self.choose_method(manifest)
        target = self.tool_dir(name)
        self._info(f"installing {manifest.name} ({manifest.version[:12]}) via {method.id} into {target}")
        if target.exists():
            shutil.rmtree(target)
        target.mkdir(parents=True)
        try:
            for i, step in enumerate(method.install, 1):
                if "download" in step:
                    self._download(name, step["download"])
                elif "run" in step:
                    self._run(name, step["run"], method)
                else:
                    raise ToolError(f"{manifest.path}: unknown install step {list(step)}")
        except Exception as e:
            shutil.rmtree(target, ignore_errors=True)
            raise ToolError(f"installing {name} failed: {e}") from None
        rec = {"id": name, "version": manifest.version, "fingerprint": manifest.fingerprint, "method": method.id,
               "installed_at": _dt.datetime.now().astimezone().isoformat(timespec="seconds")}
        (target / RECORD).write_text(json.dumps(rec, indent=2), encoding="utf-8")
        self._ready.pop(name, None)
        self._failed.pop(name, None)
        if method.check:
            ok, msg = self.check(name)
            if not ok:
                shutil.rmtree(target, ignore_errors=True)
                raise ToolError(f"{name} installed but its self-check failed: {msg}")
        self._info(f"{manifest.name} ready")
        return rec

    def check(self, name: str) -> tuple[bool, str]:
        manifest = self.manifests.get(name)
        rec = self.record(name)
        if not manifest or not rec:
            return False, "not installed"
        method = next((m for m in manifest.methods if m.id == rec.get("method")), None)
        if not method or not method.check:
            return True, "no self-check defined"
        argv = self._render(name, method.check)
        env = {**os.environ, **self._render(name, method.env)}
        try:
            p = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=300,
                               cwd=self.tool_dir(name))
        except (OSError, subprocess.TimeoutExpired) as e:
            return False, str(e)
        out = (p.stderr or p.stdout or "").strip()
        return p.returncode == 0, out[-300:] if p.returncode else "ok"

    # ------------------------------------------------------------------ install steps
    def _download(self, name: str, spec: dict) -> None:
        url = self._render(name, spec["url"])
        dest = self.tool_dir(name) / spec.get("dest", ".")
        strip = int(spec.get("strip-components", 0))
        self._verbose(f"downloading {url}")
        with urllib.request.urlopen(url, timeout=int(spec.get("timeout", 120))) as resp:
            data = resp.read()
        kind = spec.get("extract") or ("zip" if url.lower().endswith(".zip") else
                                       "tar" if any(url.lower().endswith(s) for s in (".tar.gz", ".tgz", ".tar.xz", ".tar"))
                                       else "none")
        dest.mkdir(parents=True, exist_ok=True)
        if kind == "zip":
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist():
                    target = _safe_target(dest, info.filename, strip)
                    if target is None or info.is_dir():
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(zf.read(info))
        elif kind == "tar":
            with tarfile.open(fileobj=io.BytesIO(data)) as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    target = _safe_target(dest, member.name, strip)
                    if target is None:
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(tf.extractfile(member).read())
        else:
            out = dest / (spec.get("filename") or Path(url.split("?")[0]).name)
            out.write_bytes(data)
        for rel, expected in (spec.get("verify") or {}).items():
            path = dest / rel
            if not path.is_file():
                raise ToolError(f"verification failed: {rel} missing from download")
            actual = _sha256(path)
            if actual.lower() != str(expected).lower():
                raise ToolError(f"verification failed for {rel}: sha256 {actual} != pinned {expected}")
            self._verbose(f"verified {rel} sha256 {actual[:16]}...")

    def _run(self, name: str, argv: list, method: Method) -> None:
        argv = [str(a) for a in self._render(name, argv)]
        exe = shutil.which(argv[0])
        if not exe:
            raise ToolError(f"install step needs {argv[0]!r} on PATH")
        argv[0] = exe
        self._verbose("running " + " ".join(argv))
        env = {**os.environ, **self._render(name, method.env)}
        p = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace",
                           cwd=self.tool_dir(name), env=env, timeout=1800)
        if p.returncode != 0:
            raise ToolError(f"`{' '.join(argv[:4])} ...` exited {p.returncode}: {(p.stderr or p.stdout).strip()[-400:]}")

    # ------------------------------------------------------------------ legacy path lookup
    def resolve(self, name: str, default_paths: list[str] | None = None) -> str | None:
        """Plain path lookup for templates that use ``command`` + ``{{tool_path}}``."""
        ov = self.override(name)
        candidates = [ov] if ov else list(default_paths or [])
        for c in candidates:
            p = Path(os.path.expandvars(os.path.expanduser(c)))
            if p.exists():
                return str(p.resolve())
        return None
