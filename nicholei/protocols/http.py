"""``http:`` protocol - live verification of values found in the app (Firebase DBs, cloud keys, backends).

Example::

    http:
      - method: GET
        url: ["{{firebase_url}}/.json?shallow=true"]
        matchers-condition: and
        matchers:
          - type: status
            status: [200]
          - type: word
            words: ["Permission denied"]
            negative: true

Parts: ``body``, ``header``, ``all``, ``status_code``, ``url``. DSL variables also get
``content_length`` and ``content_type``.
"""

from __future__ import annotations

from .. import dsl
from ..matchers import TemplateError, as_list
from ..models import Event
from .base import Block, SkipBlock

MAX_BODY = 2 * 1024 * 1024


class HTTPBlock(Block):
    protocol = "http"
    default_part = "body"

    def parse(self, spec):
        self.method = str(spec.get("method", "GET")).upper()
        self.urls = [str(u) for u in as_list(spec.get("url") or spec.get("path"))]
        if not self.urls:
            raise TemplateError("http block requires 'url'")
        self.headers = {str(k): str(v) for k, v in (spec.get("headers") or {}).items()}
        self.body = spec.get("body")
        self.redirects = bool(spec.get("redirects", spec.get("follow-redirects", False)))
        try:
            self.timeout = int(spec["timeout"]) if spec.get("timeout") else None
        except (TypeError, ValueError):
            raise TemplateError("http timeout must be an integer (seconds)") from None
        for value in (self.urls, self.headers, self.body):
            for expr in dsl.placeholder_exprs(value):
                try:
                    dsl.compile_expr(expr)
                except dsl.DSLError as e:
                    raise TemplateError(str(e)) from None

    def describe(self, event):
        return f"HTTP {event.parts.get('status_code')} {event.parts.get('url')}"

    def events(self, ctx):
        if ctx.options.offline:
            raise SkipBlock("http protocol disabled (--offline)")
        import requests  # imported lazily so offline scans don't need it

        scope = dict(ctx.variables)
        for raw in self.urls:
            try:
                url = dsl.interpolate(raw, scope)
                headers = dsl.interpolate(self.headers, scope)
                body = dsl.interpolate(self.body, scope) if self.body is not None else None
            except dsl.Unresolved as e:
                raise SkipBlock(f"unresolved variable {{{{{e.args[0]}}}}}") from None
            if not url.lower().startswith(("http://", "https://")):
                ctx.log.warn(f"skipping non-http url {url!r}")
                continue
            try:
                r = ctx.http.request(self.method, url, headers=headers, data=body,
                                     allow_redirects=self.redirects,
                                     timeout=self.timeout or ctx.options.timeout, stream=True)
                raw_body = r.raw.read(MAX_BODY, decode_content=True) if r.raw else b""
                r.close()
            except requests.RequestException as e:
                ctx.log.warn(f"http request failed {url}: {e}")
                continue
            text = raw_body.decode(r.encoding or "utf-8", "replace")
            header = f"HTTP/1.1 {r.status_code} {r.reason}\n" + "\n".join(f"{k}: {v}" for k, v in r.headers.items())
            req_line = f"{self.method} {url}\n" + "\n".join(f"{k}: {v}" for k, v in headers.items())
            ctx.store_response("http.txt", f"{req_line}\n\n{body or ''}\n\n----\n\n{header}\n\n{text}")
            yield Event(
                location=url,
                parts={"body": text, "header": header, "all": f"{header}\n\n{text}",
                       "status_code": r.status_code, "url": url},
                vars={"content_length": len(raw_body), "content_type": r.headers.get("content-type", "")},
            )
