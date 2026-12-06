"""Progress saved to progress.json, so you can stop and resume anywhere."""

from __future__ import annotations

import json
import shutil
from datetime import datetime
from pathlib import Path

from . import paths

VERSION = 1


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")


class Progress:
    def __init__(self, path: Path | None = None):
        self.path = path or paths.progress_file()
        self.warning = ""
        self.data = self._load()

    def _blank(self) -> dict:
        return {"version": VERSION, "started": _now(), "current": None,
                "done": {}, "hints": {}, "quiz": {}}

    def _load(self) -> dict:
        if not self.path.exists():
            return self._blank()
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("not a JSON object")
        except (OSError, ValueError) as err:
            backup = self.path.with_suffix(".json.broken")
            shutil.copyfile(self.path, backup)
            self.warning = f"progress.json was unreadable ({err}); saved a copy as {backup.name} and started fresh."
            return self._blank()
        blank = self._blank()
        for key, value in blank.items():
            data.setdefault(key, value)
        return data

    def save(self) -> None:
        paths.atomic_write(self.path, json.dumps(self.data, indent=2) + "\n")

    # ---- queries
    def is_done(self, step_id: str) -> bool:
        return step_id in self.data["done"]

    def hint_level(self, step_id: str) -> int:
        return int(self.data["hints"].get(step_id, 0))

    @property
    def current(self) -> str | None:
        return self.data.get("current")

    def count_done(self, ids) -> int:
        return sum(1 for i in ids if self.is_done(i))

    # ---- updates (each one saves)
    def set_current(self, step_id: str) -> None:
        self.data["current"] = step_id
        self.save()

    def set_hint_level(self, step_id: str, level: int) -> None:
        self.data["hints"][step_id] = level
        self.save()

    def mark_done(self, step_id: str, **info) -> None:
        entry = self.data["done"].get(step_id, {})
        entry.update({"when": _now(), "hints_used": self.hint_level(step_id), **info})
        self.data["done"][step_id] = entry
        self.save()

    def record_quiz(self, step_id: str, score: int, total: int) -> None:
        best = self.data["quiz"].get(step_id, {}).get("best", -1)
        self.data["quiz"][step_id] = {"best": max(best, score), "last": score, "of": total, "when": _now()}
        self.save()

    def reset(self) -> None:
        self.data = self._blank()
        self.save()
