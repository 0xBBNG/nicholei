"""nuclei-style extractors: regex, json, dsl.

Named extractors are the glue between templates: every value extracted under
``name: google_api_key`` becomes the ``{{google_api_key}}`` variable for templates
that declare ``requires: [google_api_key]``.
"""

from __future__ import annotations

import json
import re
from typing import Any, Mapping

from . import dsl, jpath
from .matchers import TemplateError, as_list
from .models import Event

EXTRACTOR_TYPES = ("regex", "json", "dsl")
MAX_VALUES = 1000


class Extractor:
    def __init__(self, spec: Mapping, default_part: str):
        if not isinstance(spec, Mapping):
            raise TemplateError("each extractor must be a mapping")
        self.type = str(spec.get("type", "")).lower()
        if self.type not in EXTRACTOR_TYPES:
            raise TemplateError(f"unknown extractor type {spec.get('type')!r} (expected {', '.join(EXTRACTOR_TYPES)})")
        self.name = spec.get("name")
        if self.name is not None and not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", str(self.name)):
            raise TemplateError(f"extractor name {self.name!r} must be a valid identifier")
        self.part = spec.get("part", default_part)
        self.internal = bool(spec.get("internal", False))
        # optional: only attach these values to results of the named matcher (useful with match-all)
        self.matcher = spec.get("matcher")
        if self.internal and not self.name:
            raise TemplateError("internal extractors need a name")

        if self.type == "regex":
            flags = re.IGNORECASE if spec.get("case-insensitive") else 0
            self.group = spec.get("group", 0)
            self.patterns = []
            for p in as_list(spec.get("regex")):
                try:
                    self.patterns.append(re.compile(str(p), flags))
                except re.error as e:
                    raise TemplateError(f"invalid regex {p!r}: {e}") from None
            if not self.patterns:
                raise TemplateError("regex extractor requires 'regex'")
        elif self.type == "json":
            self.paths = [str(p) for p in as_list(spec.get("json"))]
            if not self.paths:
                raise TemplateError("json extractor requires 'json' paths")
            for p in self.paths:
                try:
                    jpath.parse(p)
                except ValueError as e:
                    raise TemplateError(str(e)) from None
        else:
            self.exprs = [str(e) for e in as_list(spec.get("dsl"))]
            if not self.exprs:
                raise TemplateError("dsl extractor requires 'dsl'")
            for e in self.exprs:
                try:
                    dsl.compile_expr(e)
                except dsl.DSLError as err:
                    raise TemplateError(str(err)) from None

    def extract(self, event: Event, scope: Mapping[str, Any]) -> list[str]:
        out: dict[str, None] = {}

        def add(v: Any):
            if v is None or v == "" or v == [] or v == {} or v is False:
                return
            if len(out) < MAX_VALUES:
                out[dsl.to_text(v).strip()] = None

        if self.type == "regex":
            text = event.text(self.part)
            for p in self.patterns:
                for m in p.finditer(text):
                    try:
                        add(m.group(self.group))
                    except IndexError:
                        add(m.group(0))
        elif self.type == "json":
            # part may name an event part (item, body, stdout...) or any scope variable (e.g. report)
            if self.part in event.parts:
                data = event.parts[self.part]
            else:
                data = event.vars.get(self.part, scope.get(self.part))
            if isinstance(data, (str, bytes)):
                try:
                    data = json.loads(data)
                except ValueError:
                    data = None
            for p in self.paths:
                for _loc, _key, v in jpath.select(data, p):
                    if isinstance(v, list) and all(not isinstance(x, (dict, list)) for x in v):
                        for x in v:
                            add(x)
                    else:
                        add(v)
        else:
            for e in self.exprs:
                v = dsl.evaluate(e, scope)
                if isinstance(v, (list, tuple)):
                    for x in v:
                        add(x)
                else:
                    add(v)
        return [v for v in out if v]
