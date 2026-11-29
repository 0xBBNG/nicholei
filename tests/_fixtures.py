"""Fake credentials for the tests, assembled at runtime.

The repository never contains a literal secret-shaped string, so secret scanners and GitHub push
protection stay quiet. Fixture files hold placeholders (@@NAME@@) that ``materialize()`` replaces
in a temporary copy.
"""

import atexit
import shutil
import tempfile
from pathlib import Path

SOURCE = Path(__file__).resolve().parent / "fixtures"

GOOGLE_KEY_1 = "AIza" + "SyFAKE-nicholei-test-key-0000000001"
GOOGLE_KEY_2 = "AIza" + "SyFAKE-nicholei-test-key-0000000002"
PLACEHOLDERS = {"@@FAKE_GOOGLE_KEY_1@@": GOOGLE_KEY_1, "@@FAKE_GOOGLE_KEY_2@@": GOOGLE_KEY_2}
TEXT_SUFFIXES = {".json", ".xml", ".txt", ".py", ".yaml", ".plist"}

_materialized: Path | None = None


def materialize() -> Path:
    """Copy tests/fixtures to a temp dir with placeholders filled in (once per test run)."""
    global _materialized
    if _materialized is None:
        root = Path(tempfile.mkdtemp(prefix="nicholei-fixtures-"))
        atexit.register(shutil.rmtree, root, True)
        dest = root / "fixtures"
        shutil.copytree(SOURCE, dest, ignore=shutil.ignore_patterns("__pycache__"))
        for p in dest.rglob("*"):
            if p.is_file() and p.suffix in TEXT_SUFFIXES:
                text = p.read_text(encoding="utf-8")
                for key, value in PLACEHOLDERS.items():
                    text = text.replace(key, value)
                p.write_text(text, encoding="utf-8")
        _materialized = dest
    return _materialized
