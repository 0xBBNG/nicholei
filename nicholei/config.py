"""Config file + nicholei home directory.

Config lookup order: ``--config FILE``, ``./nicholei.yaml``, ``$NICHOLEI_HOME/config.yaml``,
``~/.config/nicholei/config.yaml``::

    tools:                       # optional overrides; otherwise tools are installed automatically
      gapichecker: /opt/tools/GapiChecker/gmaps.rb
    mobsf:
      url: http://127.0.0.1:8000   # use an existing server instead of starting one
      api_key: <key>
      mode: auto                   # auto | local | docker | off
      image: opensecurity/mobile-security-framework-mobsf:latest
    http:
      proxy: http://127.0.0.1:8080
      insecure: true

The home directory (``--home`` / ``NICHOLEI_HOME``, default ``~/.nicholei``) holds managed tools,
the MobSF report cache and service logs.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml


LEGACY_HOME = Path("~/.mobnuclei")  # the tool's former name


def nicholei_home(value: str | None = None) -> Path:
    return Path(value or os.environ.get("NICHOLEI_HOME") or "~/.nicholei").expanduser()


def migrate_legacy_home(home: Path, explicit: bool) -> str | None:
    """Move ~/.mobnuclei (installed tools, report cache, logs) to the default home once.

    Only for the default location, and only when the new folder does not exist yet, so nothing is
    ever overwritten. Returns a message describing what happened, if anything.
    """
    legacy = LEGACY_HOME.expanduser()
    if explicit or home.exists() or not legacy.is_dir():
        return None
    try:
        legacy.rename(home)
    except OSError as e:
        return f"could not move {legacy} to {home} ({e}); move it manually to keep installed tools and cached reports"
    return f"moved {legacy} to {home} (tool renamed from mobnuclei to nicholei)"


def load_config(path: str | None = None, home: Path | None = None) -> dict[str, Any]:
    candidates = [Path(path)] if path else [Path("nicholei.yaml"), (home or nicholei_home()) / "config.yaml",
                                            Path("~/.config/nicholei/config.yaml")]
    for c in candidates:
        c = c.expanduser()
        if c.is_file():
            with open(c, encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
            if not isinstance(data, dict):
                raise ValueError(f"config {c} must be a YAML mapping")
            data["_path"] = str(c)
            return data
    if path:
        raise FileNotFoundError(f"config file not found: {path}")
    return {}
