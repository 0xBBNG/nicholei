from __future__ import annotations

from typing import TYPE_CHECKING, Any, Iterable, Mapping

from .. import dsl
from ..extractors import Extractor
from ..matchers import Matcher, TemplateError, _snippet
from ..models import SEVERITY_RANK, Event, MatchResult

if TYPE_CHECKING:  # pragma: no cover
    from ..engine import Context


class SkipBlock(Exception):
    """The block cannot run for this target (missing input, tool not installed, protocol disabled...)."""


class Block:
    """One request block of a template (``mobsf:``, ``file:``, ``exec:``, ``http:`` list entry)."""

    protocol = ""
    default_part = ""
    evidence_from_event = False  # True: evidence is describe(event) even when regex/word hits exist

    def __init__(self, spec: Mapping[str, Any]):
        if not isinstance(spec, Mapping):
            raise TemplateError(f"{self.protocol} block must be a mapping")
        self.spec = spec
        self.parse(spec)
        self.condition = str(spec.get("matchers-condition", "or")).lower()
        if self.condition not in ("and", "or"):
            raise TemplateError("matchers-condition must be 'and' or 'or'")
        self.matchers = [Matcher(m, self.default_part) for m in (spec.get("matchers") or [])]
        self.extractors = [Extractor(e, self.default_part) for e in (spec.get("extractors") or [])]
        if not self.matchers and not self.extractors:
            raise TemplateError(f"{self.protocol} block needs at least one matcher or extractor")
        self.stop_at_first_match = bool(spec.get("stop-at-first-match", False))
        self.match_all = bool(spec.get("match-all", False))

    # -- subclass API --------------------------------------------------------
    def parse(self, spec: Mapping[str, Any]) -> None:
        """Read protocol specific keys. Called before matchers are built."""

    def events(self, ctx: "Context") -> Iterable[Event]:
        raise NotImplementedError

    def describe(self, event: Event) -> str:
        """Evidence text used when no word/regex matcher captured a snippet."""
        return event.text(self.default_part) if self.default_part else ""

    # -- generic evaluation --------------------------------------------------
    @property
    def produces(self) -> set[str]:
        return {e.name for e in self.extractors if e.name}

    def execute(self, ctx: "Context", default_severity: str) -> list[MatchResult]:
        results = []
        for event in self.events(ctx):
            matched = self.evaluate(event, ctx, default_severity)
            if matched:
                results.extend(matched)
                if self.stop_at_first_match:
                    break
        return results

    def evaluate(self, event: Event, ctx: "Context", default_severity: str) -> list[MatchResult]:
        """Return the results for one event.

        By default the most severe matching matcher names the result (one result per event). With
        ``match-all: true`` every matching named matcher yields its own result - used when one item
        can have several independent problems (e.g. a library missing both canary and RELRO).
        """
        scope = {**ctx.variables, **event.parts, **event.vars}

        positives: list[tuple[str, Any]] = []  # (severity, matcher) for each matching non-negative matcher
        hits_by_matcher: dict[int, list[str]] = {}
        if self.matchers:
            outcomes = []
            for m in self.matchers:
                try:
                    ok, matched = m.match(event, scope)
                except dsl.DSLError as e:
                    ctx.log.debug(f"dsl error at {event.location}: {e}")
                    ok, matched = False, []
                outcomes.append(ok)
                if ok and not m.negative:
                    hits_by_matcher[id(m)] = matched
                    positives.append((m.severity or default_severity, m))
                if not ok and self.condition == "and":
                    return []
            passed = all(outcomes) if self.condition == "and" else any(outcomes)
            if not passed:
                return []

        extracted: dict[str, list[str]] = {}
        internal: set[str] = set()
        values: list[str] = []
        per_extractor: list[tuple[Any, list[str]]] = []
        for ex in self.extractors:
            try:
                vals = ex.extract(event, scope)
            except dsl.DSLError as e:
                ctx.log.debug(f"extractor error at {event.location}: {e}")
                continue
            if not vals:
                continue
            per_extractor.append((ex, vals))
            if ex.name:
                bucket = extracted.setdefault(ex.name, [])
                bucket.extend(v for v in vals if v not in bucket)
                if ex.internal:
                    internal.add(ex.name)
            else:
                values.extend(v for v in vals if v not in values)

        if not self.matchers and not (extracted or values):
            return []

        def extracted_for(matcher) -> tuple[dict[str, list[str]], list[str]]:
            """Values of extractors bound to this matcher (``matcher: name``) or to none."""
            if not any(ex.matcher for ex, _ in per_extractor):
                return extracted, values
            name = matcher.name if matcher is not None else None
            ex_map: dict[str, list[str]] = {}
            vals_out: list[str] = []
            for ex, vals in per_extractor:
                if ex.matcher and ex.matcher != name:
                    continue
                if ex.name:
                    bucket = ex_map.setdefault(ex.name, [])
                    bucket.extend(v for v in vals if v not in bucket)
                else:
                    vals_out.extend(v for v in vals if v not in vals_out)
            return ex_map, vals_out

        if self.match_all and positives:
            chosen = list({(sev, m.name): (sev, m) for sev, m in positives}.values())
        elif positives:
            chosen = [max(positives, key=lambda p: SEVERITY_RANK[p[0]])]  # first wins on ties
        else:
            chosen = [(default_severity, None)]

        results = []
        for severity, matcher in chosen:
            m_extracted, m_values = extracted_for(matcher)
            hits = hits_by_matcher.get(id(matcher), []) if self.match_all else \
                [h for hs in hits_by_matcher.values() for h in hs]
            if hits and not self.evidence_from_event:
                evidence = " | ".join(dict.fromkeys(hits))
            else:
                evidence = self.describe(event)
                if not evidence:
                    evidence = ", ".join(m_values or [v for vs in m_extracted.values() for v in vs])
            results.append(MatchResult(
                protocol=self.protocol,
                location=event.location,
                severity=severity,
                matcher_name=matcher.name if matcher is not None else None,
                extracted=m_extracted,
                internal=internal,
                values=m_values,
                evidence=_snippet(evidence, 500),
            ))
        return results
