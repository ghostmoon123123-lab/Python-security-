"""App side of running learner code: start the harness, read the result."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from . import paths, safety
from .model import Mission


def workspace_path(mission: Mission) -> Path:
    return paths.workspace() / mission.file


def starter_path(mission: Mission) -> Path:
    return paths.STARTERS / mission.file


def solution_path(mission: Mission) -> Path:
    return paths.SOLUTIONS / mission.file


def ensure_workspace_file(mission: Mission) -> Path:
    """Copy the starter into workspace/ the first time. Never overwrite."""
    dest = workspace_path(mission)
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(starter_path(mission), dest)
    return dest


def reset_workspace_file(mission: Mission) -> Path:
    dest = workspace_path(mission)
    if dest.exists():
        backup = dest.with_suffix(".py.bak")
        shutil.copyfile(dest, backup)
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(starter_path(mission), dest)
    return dest


def _env() -> dict:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    root = str(paths.PROJECT_ROOT)
    env["PYTHONPATH"] = root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    # lab traffic must never detour through a proxy
    bypass = ["localhost", "127.0.0.1", "::1"]
    net = safety.lab_network()
    if net is not None:
        bypass.append(str(net))
    for key in ("NO_PROXY", "no_proxy"):
        env[key] = ",".join(bypass + ([env[key]] if env.get(key) else []))
    return env


def run(step, mode: str, target: str | None = None, file: Path | None = None) -> dict:
    """Run a step's check/example/vm in a fresh Python process."""
    timeout = getattr(step, "vm_timeout", 120) if mode == "vm" else getattr(step, "timeout", 20)
    if file is None and isinstance(step, Mission) and mode != "example":
        file = workspace_path(step)
    with tempfile.TemporaryDirectory(prefix="pyhack-run-") as tmp:
        spec_path = Path(tmp) / "spec.json"
        result_path = Path(tmp) / "result.json"
        spec = {
            "step": step.id,
            "mode": mode,
            "file": str(file) if file else None,
            "target": target,
            "minilab": bool(getattr(step, "minilab", False)) and mode != "vm",
            "result_path": str(result_path),
        }
        spec_path.write_text(json.dumps(spec), encoding="utf-8")
        try:
            proc = subprocess.run(
                [sys.executable, "-m", "pyhacklab.harness", str(spec_path)],
                cwd=paths.PROJECT_ROOT,
                env=_env(),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            return {"timeout": timeout}
        if not result_path.exists():
            return {"internal_error": (proc.stderr or proc.stdout or "no output")[-3000:]}
        return json.loads(result_path.read_text(encoding="utf-8"))
