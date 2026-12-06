"""Runs learner code in its own process, with the safety net on.

The app starts:  python -m pyhacklab.harness SPEC.json
and reads the result JSON this writes. A crash or infinite loop in
learner code can't take the app down, and a timeout just kills this.
"""

from __future__ import annotations

import json
import os
import sys
import traceback
from pathlib import Path

from . import guard, minilab, paths, safety
from .tester import Abort, Tester


def run(spec: dict) -> dict:
    from . import content  # lesson definitions (no network or file access on import)

    os.chdir(paths.PROJECT_ROOT)
    paths.REPORTS.mkdir(exist_ok=True)
    guard.install(safety.lab_network())

    step = content.get(spec["step"])
    mode = spec["mode"]
    tester = Tester(Path(spec["file"]) if spec.get("file") else None)
    lab = None
    try:
        if spec.get("minilab"):
            lab = minilab.MiniLab().start()
        if mode == "check":
            step.check(tester)
        elif mode == "vm":
            target = safety.check_target(spec["target"])
            step.vm(tester, target)
        elif mode == "example":
            code = compile(step.example_code, "<example>", "exec")
            tester._run(lambda: exec(code, {"__name__": "__main__"}))
        else:
            raise ValueError(f"unknown mode {mode}")
    except Abort:
        pass
    except safety.TargetRefused as err:
        tester.error = {"type": "Target refused", "msg": str(err), "line": None, "code": "",
                        "tip": "Set your VM's IP in Lab settings ([l] on the home screen)."}
    except guard.LabSafetyError as err:
        tester._record(err)
    except RuntimeError as err:  # e.g. mini-lab can't start
        tester.error = {"type": "Lab problem", "msg": str(err), "line": None, "code": "", "tip": ""}
    finally:
        tester.cleanup()
        if lab is not None:
            lab.stop()

    result = tester.result()
    result["blocked"] = list(guard.blocked)
    return result


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    spec = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    out = Path(spec["result_path"])
    try:
        result = run(spec)
    except Exception:  # a bug in PyHack Lab itself, not in learner code
        result = {"internal_error": traceback.format_exc()}
    paths.atomic_write(out, json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
