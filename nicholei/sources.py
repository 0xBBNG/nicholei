"""File sources for the ``file:`` protocol: a decompiled directory or an app archive (APK/IPA/AAB/XAPK)."""

from __future__ import annotations

import io
import os
import plistlib
import re
import zipfile
from pathlib import Path, PurePosixPath
from typing import IO, Iterator

from . import macho

NESTED_ARCHIVES = (".apk",)  # XAPK / APKS bundles contain split APKs
MAX_NESTED_BYTES = 512 * 1024 * 1024
TEXT_CACHE_BUDGET = 256 * 1024 * 1024
# main app bundle inside an IPA (Payload/X.app/) or an unzipped/extracted tree (X.app/ or Payload/X.app/)
APP_PLIST_RE = re.compile(r"^(?:.*/)?(?:Payload/)?[^/]+\.app/Info\.plist$")


def decode(data: bytes) -> str:
    # binary plists (most Info.plist files inside an IPA) become XML so templates can match keys
    if data[:6] == b"bplist":
        try:
            return plistlib.dumps(plistlib.loads(data), fmt=plistlib.FMT_XML).decode("utf-8")
        except Exception:
            pass
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        # latin-1 maps bytes 1:1, so ASCII secrets inside binaries (dex, arsc, so, Mach-O) stay matchable
        return data.decode("latin-1")


class FileSource:
    description = ""

    def __init__(self):
        self._entries: list[tuple[str, int]] | None = None
        self._cache: dict[str, str] = {}
        self._cache_size = 0
        self._macho: dict[str, dict | None] = {}
        self._app: dict | None | bool = False  # False = not computed yet

    def entries(self) -> list[tuple[str, int]]:
        if self._entries is None:
            self._entries = sorted(self._list())
        return self._entries

    def read_text(self, rel: str) -> str:
        cached = self._cache.get(rel)
        if cached is not None:
            return cached
        text = decode(self._read(rel))
        if self._cache_size + len(text) <= TEXT_CACHE_BUDGET:
            self._cache[rel] = text
            self._cache_size += len(text)
        return text

    def read_bytes(self, rel: str) -> bytes:
        return self._read(rel)

    def read_prefix(self, rel: str, size: int = 4) -> bytes:
        with self.open(rel) as fh:
            return fh.read(size)

    def contains(self, rel: str) -> bool:
        return any(name == rel for name, _ in self.entries())

    # -- iOS helpers -----------------------------------------------------------
    def macho_info(self, rel: str) -> dict | None:
        """Mach-O checksec-style facts for ``rel`` (None if it is not a Mach-O). Cached."""
        if rel not in self._macho:
            try:
                self._macho[rel] = macho.parse(lambda: self.open(rel))
            except Exception:
                self._macho[rel] = None
        return self._macho[rel]

    def ios_app(self) -> dict | None:
        """Locate the main app bundle: its Info.plist, folder and executable. Cached."""
        if self._app is not False:
            return self._app  # type: ignore[return-value]
        self._app = None
        plists = sorted((n for n, _ in self.entries() if APP_PLIST_RE.match(n) and ".app/" not in
                         n.split(".app/", 1)[1]), key=lambda n: (n.count("/"), n))
        for plist_path in plists:
            try:
                data = plistlib.loads(self._read(plist_path))
            except Exception:
                continue
            app_dir = plist_path[: -len("Info.plist")]
            exe = data.get("CFBundleExecutable") or PurePosixPath(app_dir.rstrip("/")).stem
            self._app = {
                "info_plist": plist_path,
                "app_dir": app_dir.rstrip("/"),
                "executable": f"{app_dir}{exe}",
                "bundle_id": data.get("CFBundleIdentifier", ""),
                "min_os": str(data.get("MinimumOSVersion", "")),
                "app_name": data.get("CFBundleDisplayName") or data.get("CFBundleName") or "",
            }
            break
        return self._app

    # -- subclass API ----------------------------------------------------------
    def open(self, rel: str) -> IO[bytes]:  # pragma: no cover - abstract
        raise NotImplementedError

    def _list(self) -> Iterator[tuple[str, int]]:  # pragma: no cover - abstract
        raise NotImplementedError

    def _read(self, rel: str) -> bytes:  # pragma: no cover - abstract
        raise NotImplementedError


class DirSource(FileSource):
    def __init__(self, root: str | os.PathLike):
        super().__init__()
        self.root = Path(root).resolve()
        if not self.root.is_dir():
            raise FileNotFoundError(f"not a directory: {root}")
        self.description = f"dir:{self.root}"

    def _list(self):
        for dirpath, _dirs, files in os.walk(self.root):
            for f in files:
                p = Path(dirpath) / f
                if p.is_symlink():
                    continue
                try:
                    size = p.stat().st_size
                except OSError:
                    continue
                yield p.relative_to(self.root).as_posix(), size

    def _read(self, rel):
        return (self.root / rel).read_bytes()

    def open(self, rel):
        return open(self.root / rel, "rb")


class ZipSource(FileSource):
    def __init__(self, path: str | os.PathLike):
        super().__init__()
        self.path = Path(path).resolve()
        if not zipfile.is_zipfile(self.path):
            raise ValueError(f"not a zip-based app archive: {path}")
        self.zf = zipfile.ZipFile(self.path)
        self.nested: dict[str, zipfile.ZipFile] = {}
        self.description = f"archive:{self.path.name}"

    def _list(self):
        for info in self.zf.infolist():
            if info.is_dir():
                continue
            yield info.filename, info.file_size
            if info.filename.lower().endswith(NESTED_ARCHIVES) and info.file_size <= MAX_NESTED_BYTES:
                try:
                    inner = zipfile.ZipFile(io.BytesIO(self.zf.read(info)))
                except (zipfile.BadZipFile, OSError):
                    continue
                self.nested[info.filename] = inner
                for sub in inner.infolist():
                    if not sub.is_dir():
                        yield f"{info.filename}!/{sub.filename}", sub.file_size

    def _read(self, rel):
        if "!/" in rel:
            outer, inner = rel.split("!/", 1)
            return self.nested[outer].read(inner)
        return self.zf.read(rel)

    def open(self, rel):
        if "!/" in rel:
            outer, inner = rel.split("!/", 1)
            return self.nested[outer].open(inner)
        return self.zf.open(rel)


def open_source(path: str | os.PathLike) -> FileSource:
    p = Path(path)
    if p.is_dir():
        return DirSource(p)
    if p.is_file():
        return ZipSource(p)
    raise FileNotFoundError(f"no such file or directory: {path}")
