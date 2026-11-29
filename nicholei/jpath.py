"""Minimal path selector for MobSF JSON reports.

Syntax (a pragmatic subset of JSONPath)::

    $                                   the whole report
    min_sdk                             a top-level key
    manifest_analysis.manifest_findings[*]   every element of a list
    code_analysis.findings.*            every value of a dict (key is exposed as ``key``)
    permissions['android.permission.CAMERA']  quoted keys for names with dots/dashes
    secrets[0]                          list index (negative indexes allowed)

``select`` returns ``(concrete_path, key, value)`` tuples so findings can point at
the exact element that matched.
"""

from __future__ import annotations

import functools
import re
from typing import Any

_TOKEN_RE = re.compile(
    r"""\s*(?:
        \.?\s*(?P<name>[^.\[\]\s'"]+)
      | \[\s*(?P<index>\*|-?\d+|'[^']*'|"[^"]*")\s*\]
    )""",
    re.VERBOSE,
)
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_\-]*$")


@functools.lru_cache(maxsize=1024)
def parse(path: str) -> tuple:
    path = (path or "").strip()
    if path.startswith("$"):
        path = path[1:]
    tokens = []
    pos = 0
    while pos < len(path):
        m = _TOKEN_RE.match(path, pos)
        if not m or m.end() == pos:
            raise ValueError(f"invalid path {path!r} near position {pos}")
        name, index = m.group("name"), m.group("index")
        if name is not None:
            tokens.append(("*",) if name == "*" else ("key", name))
        elif index == "*":
            tokens.append(("*",))
        elif index[0] in "'\"":
            tokens.append(("key", index[1:-1]))
        else:
            tokens.append(("idx", int(index)))
        pos = m.end()
    return tuple(tokens)


def _join(prefix: str, key: Any) -> str:
    if isinstance(key, int):
        return f"{prefix}[{key}]"
    if _IDENT_RE.match(str(key)):
        return f"{prefix}.{key}" if prefix else str(key)
    return f"{prefix}['{key}']"


def select(data: Any, path: str) -> list[tuple[str, Any, Any]]:
    current: list[tuple[str, Any, Any]] = [("", None, data)]
    for tok in parse(path):
        nxt = []
        for loc, _key, value in current:
            if tok[0] == "*":
                if isinstance(value, dict):
                    nxt.extend((_join(loc, k), k, v) for k, v in value.items())
                elif isinstance(value, list):
                    nxt.extend((_join(loc, i), i, v) for i, v in enumerate(value))
            elif tok[0] == "key":
                if isinstance(value, dict) and tok[1] in value:
                    nxt.append((_join(loc, tok[1]), tok[1], value[tok[1]]))
            else:  # idx
                idx = tok[1]
                if isinstance(value, list) and -len(value) <= idx < len(value):
                    nxt.append((_join(loc, idx), idx, value[idx]))
        current = nxt
    return [(loc or "$", key, value) for loc, key, value in current]


def get(data: Any, path: str, default: Any = None) -> Any:
    found = select(data, path)
    return found[0][2] if found else default
