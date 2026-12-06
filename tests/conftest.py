import pytest


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A throwaway PyHack Lab home (workspace, progress, lab.json)."""
    monkeypatch.setenv("PYHACKLAB_HOME", str(tmp_path))
    return tmp_path
