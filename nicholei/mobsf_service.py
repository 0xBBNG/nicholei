"""Run MobSF on demand so `nicholei -a app.apk` works without a pre-existing MobSF server.

Providers (``--mobsf-mode``):
  * ``local``  - an installed MobSF (``mobsf`` on PATH, Exegol's /opt/tools/MobSF, ...) started as a
                 child process on a free localhost port
  * ``docker`` - the official image, published on 127.0.0.1 only
  * ``auto``   - local if found, otherwise docker (default)

Every run gets a random API key (passed through ``MOBSF_API_KEY``) and the service is stopped when
the scan ends unless ``--mobsf-keep`` is given. Reports are cached per APK hash by the caller, so
MobSF is only started when a new app (or ``--rescan``) needs analysing.
"""

from __future__ import annotations

import datetime as _dt
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

DEFAULT_IMAGE = "opensecurity/mobile-security-framework-mobsf:latest"
LOCAL_CANDIDATES = [
    "/opt/tools/MobSF/venv/bin/mobsf",            # Exegol
    "~/Mobile-Security-Framework-MobSF/venv/bin/mobsf",
    "~/.nicholei/tools/mobsf/venv/bin/mobsf",
]
READY_TIMEOUT = 900
STALL_SECONDS = 120


class MobSFServiceError(RuntimeError):
    pass


class MobSFStalled(MobSFServiceError):
    """MobSF is running but neither answering nor logging anything."""


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def find_local_mobsf(extra: str | None = None) -> str | None:
    for c in ([extra] if extra else []) + [shutil.which("mobsf")] + LOCAL_CANDIDATES:
        if not c:
            continue
        p = Path(os.path.expanduser(c))
        if p.is_file() and (os.access(p, os.X_OK) or p.suffix.lower() == ".py"):
            return str(p)
    return None


def docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True,
                              timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def image_present(image: str) -> bool:
    return subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode == 0


class MobSFService:
    def __init__(self, mode: str = "auto", image: str = DEFAULT_IMAGE, home: Path | None = None, log=None,
                 keep: bool = False, local_binary: str | None = None):
        self.mode = mode
        self.image = image
        self.home = Path(home or Path.home() / ".nicholei")
        self.log = log
        self.keep = keep
        self.local_binary = local_binary
        self.url: str | None = None
        self.api_key = secrets.token_hex(32)
        self.provider: str | None = None
        self._proc: subprocess.Popen | None = None
        self._container: str | None = None
        self._logfile: Path | None = None
        self._logfh = None

    # ------------------------------------------------------------------ discovery
    def plan(self) -> tuple[str, str]:
        """Return (provider, detail) without starting anything."""
        if self.mode in ("auto", "local"):
            local = find_local_mobsf(self.local_binary)
            if local:
                return "local", local
            if self.mode == "local":
                raise MobSFServiceError("no local MobSF installation found (looked for `mobsf` on PATH and "
                                        + ", ".join(LOCAL_CANDIDATES) + ")")
        if self.mode in ("auto", "docker"):
            if docker_available():
                return "docker", self.image
            raise MobSFServiceError("MobSF is needed but there is no local MobSF install and Docker is not "
                                    "available; give a report (-r), a server (--mobsf-url) or install Docker")
        raise MobSFServiceError(f"unknown MobSF mode {self.mode!r}")

    def prepare(self) -> str:
        """Make sure the chosen provider is ready to start (pull the docker image). Returns a description."""
        provider, detail = self.plan()
        if provider == "docker" and not image_present(detail):
            self._log("info", f"pulling MobSF image {detail} (first run only, roughly 0.7-1 GB compressed)")
            p = subprocess.run(["docker", "pull", detail])
            if p.returncode != 0:
                raise MobSFServiceError(f"docker pull {detail} failed")
        return f"{provider}: {detail}"

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> tuple[str, str]:
        provider, detail = self.plan()
        self.provider = provider
        for attempt in (1, 2):
            self._launch(provider, detail)
            try:
                self._wait_ready()
                return self.url, self.api_key
            except MobSFStalled as e:
                self._terminate()
                if attempt == 2:
                    raise MobSFServiceError(f"MobSF hung during startup twice: {e}\n{self._tail()}") from None
                # MobSF's first run starts a JADX download thread and then forks its gunicorn worker;
                # if the fork lands mid-download the worker can deadlock. A restart skips first-run setup.
                self._log("warn", f"MobSF stopped responding during startup ({e}); restarting it once")
        raise MobSFServiceError("unreachable")  # pragma: no cover

    def _launch(self, provider: str, detail: str) -> None:
        port = free_port()
        self.url = f"http://127.0.0.1:{port}"
        logs = self.home / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        self._logfile = logs / f"mobsf-{provider}-{_dt.datetime.now():%Y%m%d-%H%M%S}-{port}.log"
        env = {**os.environ, "MOBSF_API_KEY": self.api_key}
        if provider == "local":
            from .toolmgr import command_for_path

            binary = Path(detail)
            cwd = binary.parents[2] if binary.parent.name == "bin" and binary.parents[1].name == "venv" else binary.parent
            self._log("info", f"starting local MobSF ({binary}) on {self.url}")
            self._logfh = open(self._logfile, "w", encoding="utf-8", errors="replace")
            kwargs = {"start_new_session": True} if os.name != "nt" else \
                {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}
            self._proc = subprocess.Popen(command_for_path(str(binary)) + [f"127.0.0.1:{port}"], cwd=cwd, env=env,
                                          stdout=self._logfh, stderr=subprocess.STDOUT, **kwargs)
        else:
            self.prepare()
            self._container = f"nicholei-mobsf-{secrets.token_hex(4)}"
            self._log("info", f"starting MobSF container {self._container} ({detail}) on {self.url}")
            p = subprocess.run(["docker", "run", "-d", "--rm", "--name", self._container,
                                "-p", f"127.0.0.1:{port}:8000", "-e", f"MOBSF_API_KEY={self.api_key}", detail],
                               capture_output=True, text=True)
            if p.returncode != 0:
                raise MobSFServiceError(f"docker run failed: {p.stderr.strip()[-400:]}")

    def _alive(self) -> bool:
        if self._proc is not None:
            return self._proc.poll() is None
        if self._container:
            p = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", self._container],
                               capture_output=True, text=True)
            return p.returncode == 0 and p.stdout.strip() == "true"
        return False

    def _tail(self, n: int = 20) -> str:
        if self._container:
            p = subprocess.run(["docker", "logs", "--tail", str(n), self._container], capture_output=True,
                               text=True, errors="replace")
            return (p.stdout + p.stderr).strip()
        try:
            lines = self._logfile.read_text(encoding="utf-8", errors="replace").replace("\r", "\n").splitlines()
            return "\n".join(l for l in lines if l.strip() and "[####" not in l)[-2000:]
        except OSError:
            return ""

    def _log_size(self) -> int | None:
        if self._container:
            p = subprocess.run(["docker", "logs", self._container], capture_output=True)
            return len(p.stdout) + len(p.stderr) if p.returncode == 0 else None
        try:
            return self._logfile.stat().st_size if self._logfile else None
        except OSError:
            return None

    def _wait_ready(self) -> None:
        import requests

        self._log("info", "waiting for MobSF to become ready (the first start can take a few minutes)")
        deadline = time.time() + READY_TIMEOUT
        last = ""
        last_size, last_change = None, time.time()
        while time.time() < deadline:
            if not self._alive():
                raise MobSFServiceError(f"MobSF exited during startup:\n{self._tail()}")
            try:
                r = requests.get(f"{self.url}/api/v1/scans", headers={"Authorization": self.api_key}, timeout=5)
                if r.status_code == 200:
                    self._log("info", f"MobSF ready at {self.url}")
                    return
                last = f"HTTP {r.status_code}"
            except requests.RequestException as e:
                last = type(e).__name__
            # a slow first start keeps writing to its log (migrations, JADX download progress);
            # not answering *and* a silent log means the server is stuck, not slow
            size = self._log_size()
            if size != last_size:
                last_size, last_change = size, time.time()
            elif time.time() - last_change > STALL_SECONDS:
                raise MobSFStalled(f"no response ({last}) and no log output for {STALL_SECONDS}s")
            time.sleep(3)
        self._terminate()
        raise MobSFServiceError(f"MobSF did not become ready within {READY_TIMEOUT}s ({last})")

    def stop(self) -> None:
        if self.keep and self.url:
            self._log("info", f"leaving MobSF running at {self.url} (API key: {self.api_key})"
                      + (f", container {self._container}" if self._container else ""))
            return
        self._terminate()

    def _terminate(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            try:
                if os.name != "nt":
                    os.killpg(self._proc.pid, signal.SIGTERM)
                else:
                    self._proc.terminate()
                self._proc.wait(timeout=30)
            except (ProcessLookupError, subprocess.TimeoutExpired, PermissionError):
                try:
                    if os.name != "nt":
                        os.killpg(self._proc.pid, signal.SIGKILL)
                    else:
                        self._proc.kill()
                except (ProcessLookupError, PermissionError):
                    pass
            self._log("verbose", "local MobSF stopped")
        if self._logfh is not None:
            self._logfh.close()
            self._logfh = None
        if self._container:
            subprocess.run(["docker", "stop", self._container], capture_output=True)
            self._log("verbose", f"container {self._container} stopped")
            self._container = None
        self._proc = None

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()
        return False

    def _log(self, level: str, msg: str):
        if self.log:
            getattr(self.log, level)(msg)
        elif level != "verbose":
            print(msg, file=sys.stderr)
