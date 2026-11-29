"""Minimal Mach-O inspection (stdlib only) for IPA scanning without MobSF.

Mirrors MobSF's checksec logic (StaticAnalyzer/views/common/binary/macho.py):
  * pie            - MH_PIE header flag
  * stack_canary   - imports both ___stack_chk_fail and ___stack_chk_guard
  * arc            - imports _objc_release or _swift_release
  * encrypted      - LC_ENCRYPTION_INFO(_64) with cryptid != 0 (FairPlay / App Store copy)
  * rpath          - LC_RPATH present
plus min_os (LC_BUILD_VERSION / LC_VERSION_MIN_IPHONEOS) and get_task_allow (development entitlement
embedded in the code signature).

Symbol names are found by scanning the raw bytes: the string table lives in __LINKEDIT, which
FairPlay does not encrypt, so this also works on encrypted binaries.
"""

from __future__ import annotations

import re
import struct
from typing import IO, Callable

# magic read as a big-endian uint32 -> (struct byte order of the file, 64-bit). iOS arm64 binaries are
# little-endian, i.e. bytes CF FA ED FE on disk.
THIN = {0xFEEDFACE: (">", False), 0xCEFAEDFE: ("<", False), 0xFEEDFACF: (">", True), 0xCFFAEDFE: ("<", True)}
FAT = {0xCAFEBABE: False, 0xCAFEBABF: True}  # fat headers are always big-endian
CPU = {7: "x86", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64", 0x0200000C: "arm64_32"}
FILETYPE = {1: "object", 2: "execute", 6: "dylib", 7: "dylinker", 8: "bundle"}

LC_CODE_SIGNATURE = 0x1D
LC_ENCRYPTION_INFO = 0x21
LC_VERSION_MIN_IPHONEOS = 0x25
LC_ENCRYPTION_INFO_64 = 0x2C
LC_BUILD_VERSION = 0x32
LC_RPATH = 0x8000001C
MH_PIE = 0x200000
MH_ALLOW_STACK_EXECUTION = 0x20000

_SYMBOLS = {
    "stack_chk_fail": re.compile(rb"(?<![A-Za-z0-9_$])___stack_chk_fail\x00"),
    "stack_chk_guard": re.compile(rb"(?<![A-Za-z0-9_$])___stack_chk_guard\x00"),
    "objc_release": re.compile(rb"(?<![A-Za-z0-9_$])_objc_release\x00"),
    "swift_release": re.compile(rb"(?<![A-Za-z0-9_$])_swift_release\x00"),
    "get_task_allow": re.compile(rb"<key>get-task-allow</key>\s*<true\s*/>"),
}
_OVERLAP = 128
_CHUNK = 1 << 20


def is_macho(head: bytes) -> bool:
    if len(head) < 4:
        return False
    magic = struct.unpack(">I", head[:4])[0]
    return magic in THIN or magic in FAT


def _version(v: int) -> str:
    major, minor, patch = v >> 16, (v >> 8) & 0xFF, v & 0xFF
    return f"{major}.{minor}" + (f".{patch}" if patch else "")


def _parse_thin(data: bytes) -> dict | None:
    if len(data) < 28:
        return None
    magic = struct.unpack(">I", data[:4])[0]
    if magic not in THIN:
        return None
    end, is64 = THIN[magic]
    cputype, _sub, filetype, ncmds, sizeofcmds, flags = struct.unpack(end + "iiIIII", data[4:28])
    off = 32 if is64 else 28
    info = {
        "arch": CPU.get(cputype, hex(cputype & 0xFFFFFFFF)),
        "bits": 64 if is64 else 32,
        "filetype": FILETYPE.get(filetype, str(filetype)),
        "pie": bool(flags & MH_PIE),
        "allow_stack_execution": bool(flags & MH_ALLOW_STACK_EXECUTION),
        "has_encryption_info": False,
        "encrypted": False,
        "rpath": False,
        "code_signature": False,
        "min_os": None,
        "load_commands_complete": len(data) >= off + sizeofcmds,
    }
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack(end + "II", data[off:off + 8])
        if cmdsize < 8:
            break
        body = data[off + 8: off + cmdsize]
        if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and len(body) >= 12:
            _cryptoff, _cryptsize, cryptid = struct.unpack(end + "III", body[:12])
            info["has_encryption_info"] = True
            info["encrypted"] = info["encrypted"] or cryptid != 0
        elif cmd == LC_RPATH:
            info["rpath"] = True
        elif cmd == LC_CODE_SIGNATURE:
            info["code_signature"] = True
        elif cmd == LC_VERSION_MIN_IPHONEOS and len(body) >= 4 and not info["min_os"]:
            info["min_os"] = _version(struct.unpack(end + "I", body[:4])[0])
        elif cmd == LC_BUILD_VERSION and len(body) >= 8 and not info["min_os"]:
            _platform, minos = struct.unpack(end + "II", body[:8])
            info["min_os"] = _version(minos)
        off += cmdsize
    return info


def parse(open_stream: Callable[[], IO[bytes]], header_bytes: int = 256 * 1024) -> dict | None:
    """Inspect a Mach-O (thin or fat). ``open_stream`` returns a fresh binary file object."""
    with open_stream() as fh:
        head = fh.read(header_bytes)
    if not is_macho(head):
        return None
    magic = struct.unpack(">I", head[:4])[0]
    archs: list[str] = []
    if magic in FAT:
        is64 = FAT[magic]
        nfat = struct.unpack(">I", head[4:8])[0]
        entry, fmt = (32, ">iiQQII") if is64 else (20, ">iiIII")
        slices = []
        for i in range(min(nfat, 32)):
            raw = head[8 + i * entry: 8 + (i + 1) * entry]
            if len(raw) < entry:
                break
            cputype, _sub, offset, size = struct.unpack(fmt, raw)[:4]
            slices.append((cputype, offset, size))
            archs.append(CPU.get(cputype, hex(cputype & 0xFFFFFFFF)))
        if not slices:
            return None
        # analyse the arm64 slice when present (what devices run), otherwise the first one
        cputype, offset, _size = next((s for s in slices if s[0] == 0x0100000C), slices[0])
        with open_stream() as fh:
            fh.seek(offset)
            data = fh.read(header_bytes)
        info = _parse_thin(data)
    else:
        info = _parse_thin(head)
        if info and not info["load_commands_complete"]:
            with open_stream() as fh:
                info = _parse_thin(fh.read(8 * 1024 * 1024)) or info
    if info is None:
        return None
    info["archs"] = archs or [info["arch"]]
    info["fat"] = bool(archs)

    # one streaming pass for imported symbol names and embedded entitlements
    found = {k: False for k in _SYMBOLS}
    tail = b""
    with open_stream() as fh:
        while True:
            chunk = fh.read(_CHUNK)
            if not chunk:
                break
            window = tail + chunk
            for name, rx in _SYMBOLS.items():
                if not found[name] and rx.search(window):
                    found[name] = True
            if all(found.values()):
                break
            tail = window[-_OVERLAP:]
    info["stack_canary"] = found["stack_chk_fail"] and found["stack_chk_guard"]
    info["arc"] = found["objc_release"] or found["swift_release"]
    info["get_task_allow"] = found["get_task_allow"]
    info.pop("load_commands_complete", None)
    return info
