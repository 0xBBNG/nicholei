"""``mobsf:`` protocol - match against elements of a MobSF JSON report.

Example::

    mobsf:
      - select:
          - manifest_analysis.manifest_findings[*]   # MobSF >= 3.x
          - manifest_analysis[*]                     # legacy list format
        matchers:
          - type: dsl
            dsl: ['item.rule == "app_is_debuggable"']

Each selected element is one event. Parts / variables available to matchers:
``item`` (the element), ``key`` (its dict key or list index), and globally ``report``.
"""

from __future__ import annotations

import re

from .. import jpath
from ..matchers import TemplateError, as_list
from ..models import Event
from .base import Block, SkipBlock


class MobSFBlock(Block):
    protocol = "mobsf"
    default_part = "item"

    def parse(self, spec):
        self.selects = [str(s) for s in as_list(spec.get("select", "$"))]
        for s in self.selects:
            try:
                jpath.parse(s)
            except ValueError as e:
                raise TemplateError(str(e)) from None

    def describe(self, event):
        item = event.parts.get("item")
        key = event.vars.get("key")
        text = None
        if isinstance(item, dict):
            meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            for value in (meta.get("description"), item.get("detailed_desc"), item.get("name"), item.get("title"),
                          item.get("issue"), item.get("finding"), item.get("description")):
                if value:
                    text = str(value)
                    break
        elif isinstance(item, list) and all(isinstance(x, str) for x in item):
            text = " - ".join(reversed(item)) if len(item) == 3 else ", ".join(item)  # cert findings
        elif isinstance(item, str):
            text = item
        if text is None:
            return super().describe(event)
        text = re.sub(r"<[^>]+>", " ", text)
        text = re.sub(r"\s+", " ", text).strip()
        return f"{key}: {text}" if isinstance(key, str) and key and key not in text else text

    def events(self, ctx):
        report = ctx.target.report
        if report is None:
            raise SkipBlock("no MobSF report (use -r report.json or --mobsf-url)")
        for path in self.selects:
            for loc, key, value in jpath.select(report, path):
                yield Event(location=f"mobsf:{loc}", parts={"item": value}, vars={"key": key})
