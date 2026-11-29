"""The app under test: a MobSF report and/or a set of files (APK/IPA or decompiled tree)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .sources import FileSource, ZipSource

ANDROID_EXT = (".apk", ".aab", ".xapk", ".apks", ".apkm", ".jar")
IOS_EXT = (".ipa",)


class Target:
    def __init__(self, report: dict | None = None, files: FileSource | None = None,
                 report_source: str | None = None):
        self.report = report
        self.files = files
        self.report_source = report_source
        self.platform = self._detect_platform()

    def _detect_platform(self) -> str | None:
        r = self.report or {}
        fname = str(r.get("file_name", "")).lower()
        if r.get("bundle_id") or fname.endswith(IOS_EXT):
            return "ios"
        if r.get("package_name") or fname.endswith(ANDROID_EXT):
            return "android"
        if self.files is not None:
            names = [n for n, _ in self.files.entries()[:5000]]
            if any(n == "AndroidManifest.xml" or n.endswith("/AndroidManifest.xml") or n == "classes.dex" for n in names):
                return "android"
            if any(n.startswith("Payload/") or n.endswith("Info.plist") for n in names):
                return "ios"
            if isinstance(self.files, ZipSource):
                suffix = self.files.path.suffix.lower()
                if suffix in ANDROID_EXT:
                    return "android"
                if suffix in IOS_EXT:
                    return "ios"
        return None

    @property
    def ios_app(self) -> dict:
        """Main app bundle of an IPA / extracted .app (Info.plist, executable...), or {}."""
        if self.platform != "ios" or self.files is None:
            return {}
        return self.files.ios_app() or {}

    @property
    def name(self) -> str:
        r = self.report or {}
        ident = r.get("package_name") or r.get("bundle_id") or self.ios_app.get("bundle_id") \
            or r.get("app_name") or r.get("file_name")
        if ident:
            return str(ident)
        if isinstance(self.files, ZipSource):
            return self.files.path.name
        if self.files is not None:
            return getattr(self.files, "root", Path("files")).name
        return "unknown-target"

    def variables(self) -> dict[str, Any]:
        r = self.report or {}
        app = self.ios_app
        v = {
            "target": self.name,
            "platform": self.platform or "",
            "report": self.report,
            "package_name": r.get("package_name") or r.get("bundle_id") or app.get("bundle_id", ""),
            "bundle_id": r.get("bundle_id") or app.get("bundle_id", ""),
            "app_name": r.get("app_name") or app.get("app_name", ""),
            "file_name": r.get("file_name", ""),
            "version_name": r.get("version_name") or r.get("app_version") or "",
            "version_code": r.get("version_code") or r.get("build") or "",
            "min_sdk": r.get("min_sdk", ""),
            "target_sdk": r.get("target_sdk", ""),
            "min_os_version": r.get("min_os_version") or app.get("min_os", ""),
            "md5": r.get("md5", ""),
            "sha256": r.get("sha256", ""),
            # iOS bundle layout (file templates use these to target the main app, not frameworks)
            "ios_info_plist": app.get("info_plist", ""),
            "ios_executable": app.get("executable", ""),
            "ios_app_dir": app.get("app_dir", ""),
        }
        return v

    def describe(self) -> str:
        parts = []
        if self.report_source:
            parts.append(f"mobsf:{self.report_source}")
        if self.files is not None:
            parts.append(self.files.description)
        return ", ".join(parts) or "none"
