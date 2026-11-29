"""Template and workflow loading/validation."""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from . import dsl
from .matchers import TemplateError, as_list
from .models import normalize_severity
from .protocols import PROTOCOLS, Block

PACKAGE_DIR = Path(__file__).resolve().parent
BUNDLED_TEMPLATES = PACKAGE_DIR / "templates"
BUNDLED_WORKFLOWS = PACKAGE_DIR / "workflows"
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]*$")
PLATFORMS = ("android", "ios")
VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _split_csv(value: Any) -> list[str]:
    out = []
    for v in as_list(value):
        out.extend(x.strip() for x in str(v).split(",") if x.strip())
    return out


@dataclass
class Template:
    id: str
    path: Path
    info: dict[str, Any]
    severity: str
    tags: list[str]
    platforms: list[str]
    requires: list[str]
    variables: dict[str, Any]
    blocks: list[Block]

    @property
    def name(self) -> str:
        return str(self.info.get("name", self.id))

    @property
    def produces(self) -> set[str]:
        out: set[str] = set()
        for b in self.blocks:
            out |= b.produces
        return out

    @property
    def protocols(self) -> list[str]:
        return list(dict.fromkeys(b.protocol for b in self.blocks))

    @property
    def tools(self) -> list[str]:
        """Managed tools this template's exec blocks rely on."""
        return list(dict.fromkeys(b.tool_name for b in self.blocks
                                  if getattr(b, "tool_name", None) and getattr(b, "command", "x") is None))

    def public_info(self) -> dict[str, Any]:
        keys = ("name", "author", "severity", "description", "impact", "remediation", "reference",
                "classification", "tags", "platform", "metadata")
        return {k: self.info[k] for k in keys if k in self.info}


@dataclass
class WorkflowStep:
    ref: str
    subtemplates: list["WorkflowStep"] = field(default_factory=list)
    template: Template | None = None


@dataclass
class Workflow:
    id: str
    path: Path
    info: dict[str, Any]
    steps: list[WorkflowStep]


def read_yaml(path: Path) -> Any:
    try:
        with open(path, encoding="utf-8") as fh:
            return yaml.safe_load(fh)
    except yaml.YAMLError as e:
        raise TemplateError(f"invalid YAML: {e}") from None


def _parse_template(path: Path, data: dict) -> Template:
    tid = data.get("id")
    if not tid or not ID_RE.match(str(tid)):
        raise TemplateError("missing or invalid 'id' (lowercase letters, digits, '-', '_', '.')")
    info = data.get("info")
    if not isinstance(info, dict) or not info.get("name"):
        raise TemplateError("'info.name' is required")
    try:
        severity = normalize_severity(info.get("severity", "info"))
    except ValueError as e:
        raise TemplateError(str(e)) from None
    info = {**info, "severity": severity}
    tags = _split_csv(info.get("tags"))
    platforms = [p.lower() for p in _split_csv(info.get("platform"))]
    for p in platforms:
        if p not in PLATFORMS:
            raise TemplateError(f"unknown platform {p!r} (expected {', '.join(PLATFORMS)})")
    requires = _split_csv(data.get("requires"))
    for r in requires:
        if not VAR_RE.match(r):
            raise TemplateError(f"invalid variable name in requires: {r!r}")
    variables = data.get("variables") or {}
    if not isinstance(variables, dict):
        raise TemplateError("'variables' must be a mapping")

    blocks: list[Block] = []
    for proto, cls in PROTOCOLS.items():
        if proto not in data:
            continue
        specs = data[proto]
        if isinstance(specs, dict):
            specs = [specs]
        if not isinstance(specs, list) or not specs:
            raise TemplateError(f"'{proto}' must be a list of request blocks")
        for i, spec in enumerate(specs):
            try:
                blocks.append(cls(spec))
            except TemplateError as e:
                raise TemplateError(f"{proto}[{i}]: {e}") from None
    if not blocks:
        raise TemplateError(f"no protocol block found (expected one of: {', '.join(PROTOCOLS)})")
    return Template(id=str(tid), path=path, info=info, severity=severity, tags=tags,
                    platforms=platforms, requires=requires, variables=variables, blocks=blocks)


def _parse_steps(items: Any, where: str) -> list[WorkflowStep]:
    if not isinstance(items, list) or not items:
        raise TemplateError(f"{where} must be a non-empty list")
    steps = []
    for i, item in enumerate(items):
        if not isinstance(item, dict) or not item.get("template"):
            raise TemplateError(f"{where}[{i}] requires 'template'")
        subs = _parse_steps(item["subtemplates"], f"{where}[{i}].subtemplates") if item.get("subtemplates") else []
        steps.append(WorkflowStep(ref=str(item["template"]), subtemplates=subs))
    return steps


def load_file(path: Path) -> Template | Workflow:
    data = read_yaml(path)
    if not isinstance(data, dict):
        raise TemplateError("template must be a YAML mapping")
    if "workflows" in data:
        wid = data.get("id")
        if not wid or not ID_RE.match(str(wid)):
            raise TemplateError("missing or invalid workflow 'id'")
        return Workflow(id=str(wid), path=path, info=data.get("info") or {},
                        steps=_parse_steps(data["workflows"], "workflows"))
    return _parse_template(path, data)


def discover(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for p in paths:
        p = Path(p).expanduser()
        if p.is_dir():
            files.extend(sorted(x for x in p.rglob("*") if x.suffix.lower() in (".yaml", ".yml") and x.is_file()))
        elif p.is_file():
            files.append(p)
        else:
            raise FileNotFoundError(f"template path not found: {p}")
    return list(dict.fromkeys(f.resolve() for f in files))


@dataclass
class LoadResult:
    templates: list[Template] = field(default_factory=list)
    workflows: list[Workflow] = field(default_factory=list)
    errors: list[tuple[Path, str]] = field(default_factory=list)


def load_all(paths: list[Path]) -> LoadResult:
    res = LoadResult()
    seen: dict[str, Path] = {}
    for f in discover(paths):
        try:
            obj = load_file(f)
        except (TemplateError, OSError) as e:
            res.errors.append((f, str(e)))
            continue
        if isinstance(obj, Workflow):
            res.workflows.append(obj)
            continue
        if obj.id in seen:
            res.errors.append((f, f"duplicate template id {obj.id!r} (also in {seen[obj.id]})"))
            continue
        seen[obj.id] = f
        res.templates.append(obj)
    return res


def resolve_workflow(wf: Workflow, roots: list[Path], by_path: dict[Path, Template]) -> list[str]:
    """Attach Template objects to workflow steps. Returns a list of errors."""
    errors: list[str] = []

    def find(ref: str) -> Template | None:
        candidates = [wf.path.parent / ref] + [Path(r) / ref for r in roots] + [BUNDLED_TEMPLATES / ref]
        for c in candidates:
            c = c.resolve()
            if c in by_path:
                return by_path[c]
            if c.is_file():
                try:
                    obj = load_file(c)
                except TemplateError as e:
                    errors.append(f"{ref}: {e}")
                    return None
                if isinstance(obj, Template):
                    by_path[c] = obj
                    return obj
        # allow referencing by template id
        for t in by_path.values():
            if t.id == ref:
                return t
        return None

    def walk(steps: list[WorkflowStep]):
        for s in steps:
            s.template = find(s.ref)
            if s.template is None:
                errors.append(f"workflow {wf.id}: cannot resolve template {s.ref!r}")
            walk(s.subtemplates)

    walk(wf.steps)
    return errors


@dataclass
class Filters:
    tags: list[str] = field(default_factory=list)
    exclude_tags: list[str] = field(default_factory=list)
    ids: list[str] = field(default_factory=list)
    exclude_ids: list[str] = field(default_factory=list)
    protocols: list[str] = field(default_factory=list)

    def excluded(self, t: Template) -> bool:
        if any(tag in t.tags for tag in self.exclude_tags):
            return True
        return any(fnmatch.fnmatch(t.id, pat) for pat in self.exclude_ids)

    def included(self, t: Template) -> bool:
        if self.excluded(t):
            return False
        if self.tags and not any(tag in t.tags for tag in self.tags):
            return False
        if self.ids and not any(fnmatch.fnmatch(t.id, pat) for pat in self.ids):
            return False
        if self.protocols and not any(p in self.protocols for p in t.protocols):
            return False
        return True


def select_templates(all_templates: list[Template], filters: Filters, available_vars: set[str],
                     with_dependencies: bool = True) -> tuple[list[Template], list[Template]]:
    """Apply filters, then pull in producer templates for any unmet ``requires``.

    Returns ``(selected, auto_added_dependencies)``.
    """
    selected = [t for t in all_templates if filters.included(t)]
    added: list[Template] = []
    if not with_dependencies:
        return selected, added
    producers: dict[str, list[Template]] = {}
    for t in all_templates:
        for name in t.produces:
            producers.setdefault(name, []).append(t)
    queue = [t for t in selected]
    while queue:
        t = queue.pop()
        for req in t.requires:
            have = req in available_vars or any(req in s.produces for s in selected)
            if have:
                continue
            for p in producers.get(req, []):
                if p not in selected and not filters.excluded(p):
                    selected.append(p)
                    added.append(p)
                    queue.append(p)
    return selected, added


def validate_placeholders(t: Template) -> None:
    for name, value in t.variables.items():
        for expr in dsl.placeholder_exprs(value):
            dsl.compile_expr(expr)
