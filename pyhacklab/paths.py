"""Where things live on disk.

Code, content and practice data live in the project folder. Your own
files (workspace, progress, lab settings) live in the "home" folder,
which is also the project folder unless PYHACKLAB_HOME is set.
"""

import os
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = PACKAGE_DIR.parent
CONTENT_DIR = PACKAGE_DIR / "content"
STARTERS = CONTENT_DIR / "starters"
SOLUTIONS = CONTENT_DIR / "solutions"
DATA = PROJECT_ROOT / "data"
REPORTS = PROJECT_ROOT / "reports"


def home() -> Path:
    return Path(os.environ.get("PYHACKLAB_HOME", PROJECT_ROOT)).resolve()


def workspace() -> Path:
    return home() / "workspace"


def progress_file() -> Path:
    return home() / "progress.json"


def lab_file() -> Path:
    return home() / "lab.json"


def atomic_write(path: Path, text: str) -> None:
    """Write a file so a crash mid-write never leaves it half-written."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)
