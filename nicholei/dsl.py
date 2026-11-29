"""A tiny, sandboxed expression language.

Used by ``dsl`` matchers/extractors and by ``{{ ... }}`` interpolation in templates.
Both Python-style and nuclei-style operators are accepted::

    item.rule == "vulnerable_os_version" || regex("(?i)unpatched", item.title)
    status_code == 200 && !contains(body, "Permission denied")
    int(report.min_sdk) < 29 and "debuggable" in item.title

Only a whitelisted subset of Python syntax is evaluated (no attribute access on
objects, no dunders, no arbitrary calls). Unknown variables resolve to ``None``.
Dict members can be read with ``item.key`` or ``item["key-with-dash"]``.
"""

from __future__ import annotations

import ast
import base64
import functools
import hashlib
import json
import operator
import re
import urllib.parse
import warnings
from typing import Any, Mapping

MAX_EXPR_LEN = 4000
MAX_STR_REPEAT = 100_000


class DSLError(ValueError):
    """Raised when an expression is invalid or fails to evaluate."""


class Unresolved(LookupError):
    """Raised by :func:`interpolate` when a ``{{ }}`` expression evaluates to nothing."""


# --------------------------------------------------------------------------- helpers

def to_text(value: Any) -> str:
    """Render any value the way matchers see it."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, ensure_ascii=False, default=str)
    return str(value)


def to_number(value: Any):
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return value
    s = to_text(value).strip()
    if not s:
        return None
    try:
        return int(s, 0) if s.lower().startswith(("0x", "0o", "0b")) else int(s)
    except ValueError:
        try:
            return float(s)
        except ValueError:
            return None


def _to_int(value: Any):
    n = to_number(value)
    return None if n is None else int(n)


def _contains(haystack: Any, needle: Any) -> bool:
    if haystack is None:
        return False
    if isinstance(haystack, (list, tuple, set, dict)):
        if needle in haystack:
            return True
        # allow "21" in [21] style comparisons
        text = to_text(needle)
        return any(to_text(x) == text for x in haystack)
    return to_text(needle) in to_text(haystack)


def _regex(pattern: str, value: Any) -> bool:
    return re.search(pattern, to_text(value)) is not None


def _regex_find(pattern: str, value: Any, group: Any = 0):
    m = re.search(pattern, to_text(value))
    if not m:
        return None
    try:
        return m.group(group)
    except IndexError:
        return None


def _regex_all(pattern: str, value: Any, group: Any = 0) -> list:
    out = []
    for m in re.finditer(pattern, to_text(value)):
        try:
            v = m.group(group)
        except IndexError:
            v = m.group(0)
        if v is not None:
            out.append(v)
    return out


def _len(value: Any) -> int:
    if value is None:
        return 0
    if isinstance(value, (str, bytes, list, tuple, dict, set)):
        return len(value)
    return len(to_text(value))


def _default(value: Any, fallback: Any):
    return fallback if value in (None, "", [], {}) else value


def _from_json(value: Any):
    try:
        return json.loads(to_text(value))
    except ValueError:
        return None


FUNCTIONS: dict[str, Any] = {
    # types / conversion
    "len": _len,
    "int": _to_int,
    "to_number": to_number,
    "str": to_text,
    "to_string": to_text,
    "to_json": lambda v: json.dumps(v, ensure_ascii=False, default=str),
    "from_json": _from_json,
    "default": _default,
    # strings
    "lower": lambda v: to_text(v).lower(),
    "upper": lambda v: to_text(v).upper(),
    "trim": lambda v: to_text(v).strip(),
    "replace": lambda v, old, new: to_text(v).replace(to_text(old), to_text(new)),
    "split": lambda v, sep=",": to_text(v).split(to_text(sep)),
    "join": lambda sep, items: to_text(sep).join(to_text(i) for i in (items or [])),
    "contains": _contains,
    "contains_any": lambda h, *needles: any(_contains(h, n) for n in needles),
    "contains_all": lambda h, *needles: all(_contains(h, n) for n in needles),
    "starts_with": lambda v, *p: to_text(v).startswith(tuple(to_text(x) for x in p)),
    "ends_with": lambda v, *p: to_text(v).endswith(tuple(to_text(x) for x in p)),
    "startswith": lambda v, *p: to_text(v).startswith(tuple(to_text(x) for x in p)),
    "endswith": lambda v, *p: to_text(v).endswith(tuple(to_text(x) for x in p)),
    # regex
    "regex": _regex,
    "regex_find": _regex_find,
    "regex_all": _regex_all,
    # encoding / hashing
    "url_encode": lambda v: urllib.parse.quote(to_text(v), safe=""),
    "url_decode": lambda v: urllib.parse.unquote(to_text(v)),
    "base64": lambda v: base64.b64encode(to_text(v).encode()).decode(),
    "base64_decode": lambda v: base64.b64decode(to_text(v) + "===").decode("utf-8", "replace"),
    "md5": lambda v: hashlib.md5(to_text(v).encode()).hexdigest(),
    "sha1": lambda v: hashlib.sha1(to_text(v).encode()).hexdigest(),
    "sha256": lambda v: hashlib.sha256(to_text(v).encode()).hexdigest(),
    # collections
    "min": lambda *a: min(a[0] if len(a) == 1 else a),
    "max": lambda *a: max(a[0] if len(a) == 1 else a),
    "unique": lambda items: list(dict.fromkeys(items or [])),
    "keys": lambda d: list(d.keys()) if isinstance(d, dict) else [],
    "head": lambda items, n=10: list(items or [])[: int(n)],
    # pluck(list, key): item[key] for dict items, the item itself otherwise (mixed report shapes)
    "pluck": lambda items, key: [i.get(key) if isinstance(i, dict) else i for i in (items or [])
                                 if not isinstance(i, dict) or i.get(key) is not None],
    "values": lambda d: list(d.values()) if isinstance(d, dict) else [],
}

_CONSTANTS = {"true": True, "false": False, "null": None, "nil": None,
              "True": True, "False": False, "None": None}

# --------------------------------------------------------------------------- parsing

_OP_RE = re.compile(r'''("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|(&&|\|\||!(?!=))''')
_STRING_RE = re.compile(r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*\'''')
# escapes whose Python meaning differs from the regex one: \b (backspace vs word boundary) and
# \1-\7 (octal character vs backreference). Other escapes (\s, \d, \., \n...) behave the same.
_RISKY_ESCAPE = re.compile(r"(?<!\\)(?:\\\\)*\\([b1-7])")


def _translate(expr: str) -> str:
    """Convert nuclei-style ``&&``, ``||`` and ``!`` to Python, leaving string literals alone."""
    def repl(m: re.Match) -> str:
        if m.group(1):
            return m.group(1)
        return {"&&": " and ", "||": " or ", "!": " not "}[m.group(2)]
    return _OP_RE.sub(repl, expr)


_ALLOWED_NODES = (
    ast.Expression, ast.BoolOp, ast.And, ast.Or, ast.UnaryOp, ast.Not, ast.USub, ast.UAdd,
    ast.BinOp, ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod,
    ast.Compare, ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn,
    ast.Name, ast.Load, ast.Constant, ast.Attribute, ast.Subscript, ast.Call,
    ast.List, ast.Tuple, ast.IfExp,
)


@functools.lru_cache(maxsize=4096)
def compile_expr(expr: str) -> ast.Expression:
    """Parse and validate an expression. Raises :class:`DSLError` on anything unsafe."""
    if not isinstance(expr, str) or not expr.strip():
        raise DSLError("empty expression")
    if len(expr) > MAX_EXPR_LEN:
        raise DSLError("expression too long")
    src = _translate(expr.strip()).strip()
    for lit in _STRING_RE.finditer(src):
        bad = _RISKY_ESCAPE.search(lit.group(0)[1:-1])
        if bad:
            raise DSLError(f"string {lit.group(0)[:60]!r} contains \\{bad.group(1)}, which Python reads as a "
                           f"control character, not a regex escape; write \\\\{bad.group(1)} in {expr!r}")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # invalid escape sequences in regex literals
            tree = ast.parse(src, mode="eval")
    except SyntaxError as e:
        raise DSLError(f"syntax error in {expr!r}: {e.msg}") from None
    for node in ast.walk(tree):
        if not isinstance(node, _ALLOWED_NODES):
            raise DSLError(f"unsupported syntax {type(node).__name__} in {expr!r}")
        if isinstance(node, ast.Attribute) and node.attr.startswith("_"):
            raise DSLError(f"private attribute access is not allowed in {expr!r}")
        if isinstance(node, ast.Call):
            if not isinstance(node.func, ast.Name) or node.func.id not in FUNCTIONS:
                name = getattr(node.func, "id", type(node.func).__name__)
                raise DSLError(f"unknown function {name!r} in {expr!r}")
            if node.keywords:
                raise DSLError(f"keyword arguments are not supported in {expr!r}")
    return tree


# --------------------------------------------------------------------------- evaluation

def _member(base: Any, key: Any):
    if base is None:
        return None
    if isinstance(base, Mapping):
        if key in base:
            return base[key]
        return base.get(str(key)) if not isinstance(key, str) else None
    if isinstance(base, (list, tuple, str)):
        idx = to_number(key)
        if isinstance(idx, int) and -len(base) <= idx < len(base):
            return base[idx]
    return None


def _coerce(a: Any, b: Any):
    """Let "21" compare against 21 the way template authors expect."""
    num = (int, float)
    if isinstance(a, num) and not isinstance(a, bool) and isinstance(b, str):
        nb = to_number(b)
        if nb is not None:
            return a, nb
    if isinstance(b, num) and not isinstance(b, bool) and isinstance(a, str):
        na = to_number(a)
        if na is not None:
            return na, b
    return a, b


def _safe_mul(a, b):
    if isinstance(a, (str, list)) and isinstance(b, int) and b * len(a) > MAX_STR_REPEAT:
        raise DSLError("repetition too large")
    if isinstance(b, (str, list)) and isinstance(a, int) and a * len(b) > MAX_STR_REPEAT:
        raise DSLError("repetition too large")
    return operator.mul(a, b)


_BINOPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: _safe_mul,
           ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod}

_CMPOPS = {
    ast.Eq: operator.eq, ast.NotEq: operator.ne,
    ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge,
    ast.In: lambda a, b: _contains(b, a), ast.NotIn: lambda a, b: not _contains(b, a),
}


class _Evaluator:
    def __init__(self, scope: Mapping[str, Any]):
        self.scope = scope

    def eval(self, node: ast.AST):
        meth = getattr(self, "_" + type(node).__name__, None)
        if meth is None:  # pragma: no cover - compile_expr already validated
            raise DSLError(f"unsupported syntax {type(node).__name__}")
        return meth(node)

    def _Expression(self, n):
        return self.eval(n.body)

    def _Constant(self, n):
        return n.value

    def _Name(self, n):
        if n.id in _CONSTANTS:
            return _CONSTANTS[n.id]
        return self.scope.get(n.id)

    def _Attribute(self, n):
        return _member(self.eval(n.value), n.attr)

    def _Subscript(self, n):
        return _member(self.eval(n.value), self.eval(n.slice))

    def _List(self, n):
        return [self.eval(e) for e in n.elts]

    _Tuple = _List

    def _IfExp(self, n):
        return self.eval(n.body) if self.eval(n.test) else self.eval(n.orelse)

    def _BoolOp(self, n):
        if isinstance(n.op, ast.And):
            result = True
            for v in n.values:
                result = self.eval(v)
                if not result:
                    return result
            return result
        result = False
        for v in n.values:
            result = self.eval(v)
            if result:
                return result
        return result

    def _UnaryOp(self, n):
        v = self.eval(n.operand)
        if isinstance(n.op, ast.Not):
            return not v
        num = to_number(v)
        if num is None:
            return None
        return -num if isinstance(n.op, ast.USub) else +num

    def _BinOp(self, n):
        a, b = self.eval(n.left), self.eval(n.right)
        if a is None or b is None:
            return None
        if isinstance(n.op, ast.Add) and (isinstance(a, str) or isinstance(b, str)):
            return to_text(a) + to_text(b)
        a, b = _coerce(a, b)
        try:
            return _BINOPS[type(n.op)](a, b)
        except (TypeError, ZeroDivisionError, OverflowError):
            return None

    def _Compare(self, n):
        left = self.eval(n.left)
        for op, comp in zip(n.ops, n.comparators):
            right = self.eval(comp)
            a, b = _coerce(left, right)
            try:
                ok = _CMPOPS[type(op)](a, b)
            except TypeError:
                ok = False
            if not ok:
                return False
            left = right
        return True

    def _Call(self, n):
        fn = FUNCTIONS[n.func.id]
        args = [self.eval(a) for a in n.args]
        try:
            return fn(*args)
        except DSLError:
            raise
        except re.error as e:
            raise DSLError(f"{n.func.id}(): invalid regex: {e}") from None
        except Exception as e:  # function misuse - surface as a DSL error
            raise DSLError(f"{n.func.id}(): {e}") from None


def evaluate(expr: str, scope: Mapping[str, Any]):
    """Evaluate ``expr`` against ``scope`` (variable name -> value)."""
    return _Evaluator(scope).eval(compile_expr(expr))


def truthy(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() not in ("", "false", "0", "null", "none")
    return bool(value)


# --------------------------------------------------------------------------- interpolation

_INTERP_RE = re.compile(r"\{\{\s*(.+?)\s*\}\}")


def has_placeholders(value: Any) -> bool:
    return isinstance(value, str) and "{{" in value


def interpolate(value: Any, scope: Mapping[str, Any], strict: bool = True):
    """Replace every ``{{ expr }}`` inside strings (recursing into lists/dicts).

    With ``strict`` an expression that evaluates to None/"" raises :class:`Unresolved`,
    which callers use to skip a request whose inputs are missing.
    """
    if isinstance(value, str):
        if "{{" not in value:
            return value

        def repl(m: re.Match) -> str:
            v = evaluate(m.group(1), scope)
            if v is None or v == "":
                if strict:
                    raise Unresolved(m.group(1))
                return m.group(0)
            return to_text(v)

        return _INTERP_RE.sub(repl, value)
    if isinstance(value, list):
        return [interpolate(v, scope, strict) for v in value]
    if isinstance(value, dict):
        return {k: interpolate(v, scope, strict) for k, v in value.items()}
    return value


def placeholder_exprs(value: Any) -> list[str]:
    """Return the expressions used inside ``{{ }}`` (for load-time validation)."""
    if isinstance(value, str):
        return _INTERP_RE.findall(value)
    if isinstance(value, list):
        return [e for v in value for e in placeholder_exprs(v)]
    if isinstance(value, dict):
        return [e for v in value.values() for e in placeholder_exprs(v)]
    return []
