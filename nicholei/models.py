from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


def normalize_severity(value: Any) -> str:
    s = str(value or "").strip().lower()
    aliases = {"informational": "info", "warning": "medium", "moderate": "medium", "crit": "critical"}
    s = aliases.get(s, s)
    if s not in SEVERITY_RANK:
        raise ValueError(f"invalid severity {value!r} (expected one of {', '.join(SEVERITIES)})")
    return s


class Event:
    """One unit of data a protocol hands to matchers: a report element, a file, a tool record, an HTTP response."""

    __slots__ = ("location", "parts", "vars", "_text")

    def __init__(self, location: str, parts: dict[str, Any], vars: dict[str, Any] | None = None):
        self.location = location
        self.parts = parts
        self.vars = vars or {}
        self._text: dict[str, str] = {}

    def text(self, part: str) -> str:
        from .dsl import to_text

        cached = self._text.get(part)
        if cached is not None:
            return cached
        if part in self.parts:
            value = to_text(self.parts[part])
        elif part == "all":
            value = "\n".join(to_text(v) for v in self.parts.values() if isinstance(v, (str, bytes)))
        else:
            value = to_text(self.vars.get(part))
        self._text[part] = value
        return value


@dataclass
class MatchResult:
    protocol: str
    location: str
    severity: str
    matcher_name: str | None
    extracted: dict[str, list[str]] = field(default_factory=dict)
    internal: set[str] = field(default_factory=set)
    values: list[str] = field(default_factory=list)
    evidence: str = ""


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).astimezone().isoformat(timespec="seconds")


@dataclass
class Finding:
    template_id: str
    template_path: str
    name: str
    severity: str
    matcher_name: str | None
    target: str
    info: dict[str, Any]
    inputs: dict[str, str] = field(default_factory=dict)
    protocols: list[str] = field(default_factory=list)
    locations: list[str] = field(default_factory=list)
    extracted: dict[str, list[str]] = field(default_factory=dict)
    values: list[str] = field(default_factory=list)
    evidence: list[dict[str, str]] = field(default_factory=list)
    timestamp: str = field(default_factory=_now)

    @property
    def rank(self) -> int:
        return SEVERITY_RANK[self.severity]

    @property
    def display_id(self) -> str:
        return f"{self.template_id}:{self.matcher_name}" if self.matcher_name else self.template_id

    def to_dict(self) -> dict[str, Any]:
        return {
            "template-id": self.template_id,
            "template-path": self.template_path,
            "matcher-name": self.matcher_name,
            "name": self.name,
            "severity": self.severity,
            "target": self.target,
            "protocols": self.protocols,
            "inputs": self.inputs,
            "locations": self.locations,
            "extracted": self.extracted,
            "extracted-values": self.values,
            "evidence": self.evidence,
            "info": self.info,
            "timestamp": self.timestamp,
        }
