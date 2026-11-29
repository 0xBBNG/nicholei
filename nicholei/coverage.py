"""Scan-health checks: tell the user when the input is incomplete instead of implying "no findings".

MobSF records every analysis step in ``logs[]``; a failed step (e.g. JADX refusing to run) leaves
whole report sections empty, which would otherwise look like a clean app. For iOS, an App Store
copy of an IPA has a FairPlay-encrypted executable, so its code, strings and symbols are unreadable.
"""

from __future__ import annotations

from typing import Any

FAIRPLAY_NOTE = ("the app executable {path}is FairPlay-encrypted (App Store copy): binary analysis, strings "
                 "and secrets inside the executable are not readable. Decrypt it on a jailbroken device "
                 "(e.g. frida-ios-dump, bagbak, flexdecrypt) and scan the decrypted IPA.")


def report_coverage_notes(report: dict[str, Any] | None) -> list[str]:
    if not isinstance(report, dict):
        return []
    notes: list[str] = []
    for entry in report.get("logs") or []:
        if isinstance(entry, dict) and entry.get("exception"):
            notes.append(f"MobSF step failed: {entry.get('status', '?')} ({entry['exception']})")
    is_android = bool(report.get("package_name"))
    code = (report.get("code_analysis") or {}).get("findings")
    if is_android and isinstance(code, dict) and not code:
        notes.append("MobSF code analysis returned no results: code-level checks (crypto, TLS, WebView, storage, "
                     "resilience) have no input. Re-scan with a working MobSF (e.g. --mobsf-mode docker --rescan).")
    encrypted = ((report.get("macho_analysis") or {}).get("encrypted") or {})
    if isinstance(encrypted, dict) and encrypted.get("is_encrypted") is True:
        notes.append(FAIRPLAY_NOTE.format(path=""))
    return list(dict.fromkeys(notes))


def coverage_notes(target) -> list[str]:
    """All coverage warnings for a target (MobSF report + files)."""
    notes = report_coverage_notes(target.report)
    exe = target.ios_app.get("executable") if target.platform == "ios" else None
    if exe and target.files is not None:
        info = target.files.macho_info(exe)
        if info and info.get("encrypted"):
            notes.append(FAIRPLAY_NOTE.format(path=f"({exe}) "))
        elif info is None:
            notes.append(f"the app executable {exe} was not found or is not a Mach-O binary; "
                         "binary checks did not run")
    # keep one FairPlay message even when both MobSF and the local parser report it
    seen_fairplay = False
    out = []
    for n in notes:
        if "FairPlay" in n:
            if seen_fairplay:
                continue
            seen_fairplay = True
        out.append(n)
    return out
