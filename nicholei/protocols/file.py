"""``file:`` protocol - regex/word matching over every file of an APK/IPA or a decompiled tree.

Example::

    file:
      - extensions: [xml, json, smali, java, dex, plist]   # or "all" (default)
        exclude: ["*/test/*"]
        max-size: 20MB
        extractors:
          - type: regex
            name: google_api_key
            regex: ['AIza[0-9A-Za-z_\\-]{35}']

Parts: ``content`` (decoded file content), ``path`` (relative path).
"""

from __future__ import annotations

import fnmatch
import re
from pathlib import PurePosixPath

from .. import macho as macho_mod
from ..matchers import TemplateError, as_list
from ..models import Event
from .base import Block, SkipBlock

DEFAULT_EXCLUDES = [
    "*.png", "*.jpg", "*.jpeg", "*.gif", "*.webp", "*.bmp", "*.ico", "*.heic",
    "*.ttf", "*.otf", "*.woff", "*.woff2",
    "*.mp3", "*.mp4", "*.m4a", "*.ogg", "*.wav", "*.webm", "*.aac", "*.flac",
    "*.car", "*/_CodeSignature/*", "META-INF/*.SF", "META-INF/*.RSA", "META-INF/*.EC",
]


def parse_size(value) -> int:
    if isinstance(value, int):
        return value
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([kmg]?b?)?\s*", str(value), re.IGNORECASE)
    if not m:
        raise TemplateError(f"invalid size {value!r}")
    mult = {"": 1, "b": 1, "k": 1024, "kb": 1024, "m": 1024**2, "mb": 1024**2, "g": 1024**3, "gb": 1024**3}
    return int(float(m.group(1)) * mult[(m.group(2) or "").lower()])


class FileBlock(Block):
    protocol = "file"
    default_part = "content"

    def parse(self, spec):
        exts = [str(e).lower().lstrip(".") for e in as_list(spec.get("extensions", "all"))]
        self.all_extensions = not exts or any(e in ("all", "*") for e in exts)
        self.extensions = set(exts)
        self.exclude = [str(e) for e in as_list(spec.get("exclude"))]
        if spec.get("default-excludes", True):
            self.exclude += DEFAULT_EXCLUDES
        self.max_size = parse_size(spec.get("max-size", "20MB"))
        # macho: true -> only Mach-O binaries, any size; matchers get a parsed `macho` dict
        self.macho = bool(spec.get("macho", False))

    def _wanted(self, rel: str, size: int) -> bool:
        name = rel.split("!/")[-1]
        if self.macho:
            # Mach-O executables/dylibs have no extension or .dylib; the magic number is checked later
            suffix = PurePosixPath(name).suffix.lower()
            if suffix not in ("", ".dylib") and not re.search(r"\.(?:app|framework|appex)/[^/.]+$", name):
                return False
        elif size > self.max_size:
            return False
        if not self.all_extensions:
            suffix = PurePosixPath(name).suffix.lower().lstrip(".")
            if suffix not in self.extensions and PurePosixPath(name).name.lower() not in self.extensions:
                return False
        return not any(fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel, pat) for pat in self.exclude)

    def describe(self, event):
        return ""  # never dump whole files as evidence; matched snippets / extracted values are used instead

    def events(self, ctx):
        src = ctx.target.files
        if src is None:
            raise SkipBlock("no files to scan (use -a app.apk/.ipa or -d decompiled_dir)")
        for rel, size in src.entries():
            if not self._wanted(rel, size):
                continue
            if self.macho:
                try:
                    if size < 28 or not macho_mod.is_macho(src.read_prefix(rel, 4)):
                        continue
                    info = src.macho_info(rel)
                except Exception as e:
                    ctx.log.debug(f"cannot parse {rel}: {e}")
                    continue
                if not info:
                    continue
                content = src.read_text(rel) if size <= self.max_size else ""
                yield Event(location=rel, parts={"content": content, "path": rel, "macho": info},
                            vars={"macho": info})
                continue
            try:
                content = src.read_text(rel)
            except Exception as e:  # unreadable entry - keep scanning the rest
                ctx.log.debug(f"cannot read {rel}: {e}")
                continue
            yield Event(location=rel, parts={"content": content, "path": rel})
