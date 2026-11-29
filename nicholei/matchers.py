"""nuclei-style matchers: word, regex, dsl, status, size."""

from __future__ import annotations

import re
from typing import Any, Mapping

from . import dsl
from .models import Event, normalize_severity

MATCHER_TYPES = ("word", "regex", "dsl", "status", "size")


class TemplateError(Exception):
    """A template (or one of its blocks) is malformed."""


def as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _condition(spec: Mapping, key: str = "condition") -> str:
    cond = str(spec.get(key, "or")).lower()
    if cond not in ("and", "or"):
        raise TemplateError(f"{key} must be 'and' or 'or', got {cond!r}")
    return cond


def _snippet(text: str, limit: int = 300) -> str:
    text = text.strip()
    return text if len(text) <= limit else text[:limit] + "..."


class Matcher:
    def __init__(self, spec: Mapping, default_part: str):
        if not isinstance(spec, Mapping):
            raise TemplateError("each matcher must be a mapping")
        self.type = str(spec.get("type", "")).lower()
        if self.type not in MATCHER_TYPES:
            raise TemplateError(f"unknown matcher type {spec.get('type')!r} (expected {', '.join(MATCHER_TYPES)})")
        self.name = spec.get("name")
        self.part = spec.get("part", default_part)
        self.condition = _condition(spec)
        self.negative = bool(spec.get("negative", False))
        self.case_insensitive = bool(spec.get("case-insensitive", False))
        self.severity = None
        if spec.get("severity") is not None:
            try:
                self.severity = normalize_severity(spec["severity"])
            except ValueError as e:
                raise TemplateError(str(e)) from None

        if self.type == "word":
            self.words = [str(w) for w in as_list(spec.get("words"))]
            if not self.words:
                raise TemplateError("word matcher requires 'words'")
        elif self.type == "regex":
            flags = re.IGNORECASE if self.case_insensitive else 0
            self.patterns = []
            for p in as_list(spec.get("regex")):
                try:
                    self.patterns.append(re.compile(str(p), flags))
                except re.error as e:
                    raise TemplateError(f"invalid regex {p!r}: {e}") from None
            if not self.patterns:
                raise TemplateError("regex matcher requires 'regex'")
        elif self.type == "dsl":
            self.exprs = [str(e) for e in as_list(spec.get("dsl"))]
            if not self.exprs:
                raise TemplateError("dsl matcher requires 'dsl'")
            for e in self.exprs:
                try:
                    dsl.compile_expr(e)
                except dsl.DSLError as err:
                    raise TemplateError(str(err)) from None
        elif self.type == "status":
            try:
                self.status = [int(s) for s in as_list(spec.get("status"))]
            except (TypeError, ValueError):
                raise TemplateError("status matcher requires integer 'status' values") from None
            if not self.status:
                raise TemplateError("status matcher requires 'status'")
        elif self.type == "size":
            try:
                self.size = [int(s) for s in as_list(spec.get("size"))]
            except (TypeError, ValueError):
                raise TemplateError("size matcher requires integer 'size' values") from None

    def _combine(self, results: list[bool]) -> bool:
        return all(results) if self.condition == "and" else any(results)

    def _match(self, event: Event, scope: Mapping[str, Any]) -> tuple[bool, list[str]]:
        if self.type == "status":
            code = scope.get("status_code")
            return (code in self.status, [f"status {code}"] if code in self.status else [])
        if self.type == "dsl":
            hits = []
            results = []
            for e in self.exprs:
                ok = dsl.truthy(dsl.evaluate(e, scope))
                results.append(ok)
                if ok:
                    hits.append(e)
                elif self.condition == "and":
                    return False, []
            return self._combine(results), []

        text = event.text(self.part)
        if self.type == "size":
            return len(text) in self.size, []
        if self.type == "word":
            hay = text.lower() if self.case_insensitive else text
            results, hits = [], []
            for w in self.words:
                if dsl.has_placeholders(w):
                    w = dsl.interpolate(w, scope, strict=False)
                needle = w.lower() if self.case_insensitive else w
                ok = needle in hay
                results.append(ok)
                if ok:
                    hits.append(w)
                elif self.condition == "and":
                    return False, []
            return self._combine(results), hits
        # regex
        results, hits = [], []
        for p in self.patterns:
            m = p.search(text)
            results.append(m is not None)
            if m:
                hits.append(_snippet(m.group(0)))
            elif self.condition == "and":
                return False, []
        return self._combine(results), hits

    def match(self, event: Event, scope: Mapping[str, Any]) -> tuple[bool, list[str]]:
        ok, hits = self._match(event, scope)
        if self.negative:
            return (not ok), []
        return ok, hits
