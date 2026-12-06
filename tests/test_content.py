"""Every lesson is well-formed, every answer passes, every starter doesn't."""

import shutil

import pytest

from pyhacklab import content, runner
from pyhacklab.model import Drill, Mission, Quiz

MISSIONS = [s for s in content.STEPS if isinstance(s, Mission)]


def test_ids_unique_and_ordered():
    ids = [s.id for s in content.STEPS]
    assert len(ids) == len(set(ids))
    assert [u.number for u in content.UNITS] == list(range(1, 8))


@pytest.mark.parametrize("m", MISSIONS, ids=lambda m: m.id)
def test_mission_shape(m):
    assert runner.starter_path(m).exists() and runner.solution_path(m).exists()
    for path in (runner.starter_path(m), runner.solution_path(m)):
        compile(path.read_text(), str(path), "exec")
    assert 2 <= len(m.example) <= 11, "examples stay short"
    assert 1 <= len(m.task) <= 4, "tasks stay short"
    assert len(m.why) <= 160 and len(m.hints) == 2 and all(m.hints)
    assert (m.vm is None) == (not m.vm_note)


def test_drills_and_quizzes_valid():
    for step in content.STEPS:
        if isinstance(step, Drill):
            assert bool(step.choices) != bool(step.answer_lines)
            if step.choices:
                assert 0 <= step.answer < len(step.choices) <= 4
            else:
                assert max(step.answer_lines) <= len(step.code.splitlines())
        if isinstance(step, Quiz):
            assert 3 <= len(step.questions) <= 5
            for q in step.questions:
                assert 0 <= q.answer < len(q.choices) <= 4


def _check_with(m, source_path):
    dest = runner.workspace_path(m)
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source_path, dest)
    return runner.run(m, "check")


@pytest.mark.parametrize("m", MISSIONS, ids=lambda m: m.id)
def test_solution_passes(m, home):
    res = _check_with(m, runner.solution_path(m))
    failed = [c for c in res.get("checks", []) if not c["ok"]]
    assert res.get("passed"), (failed, res.get("error"), res.get("internal_error"), res.get("timeout"))


@pytest.mark.parametrize("m", MISSIONS, ids=lambda m: m.id)
def test_starter_fails(m, home):
    res = _check_with(m, runner.starter_path(m))
    assert not res.get("passed")
    assert "internal_error" not in res and "timeout" not in res


@pytest.mark.parametrize("m", MISSIONS, ids=lambda m: m.id)
def test_example_runs(m, home):
    res = runner.run(m, "example")
    assert res.get("error") is None and "internal_error" not in res, res
    assert res["stdout"].strip(), "examples should show something"
