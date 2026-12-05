"""Task ids start again at task-0001 when DocuTraceX restarts: a run saved under an id the case already has
gets a folder of its own instead of overwriting the earlier run."""
from __future__ import annotations

import json
import time

from docutracex.config import settings
from docutracex.dynamic import queue
from docutracex.storage import CasePaths


def _out(tool_elapsed: float) -> dict:
    return {"state": "done", "kind": "pe", "distro": "dtx-run-x", "image": {"sha256": "ab" * 32}, "error": "",
            "stderr": "", "log": [], "warnings": [],
            "result": {"tool": "speakeasy", "elapsed": tool_elapsed, "report": {"runs": []}}}


def test_same_task_id_twice_keeps_both_runs(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "cases_dir", tmp_path / "cases")
    paths = CasePaths("case1")
    paths.root.mkdir(parents=True)
    first = queue.save(paths, "task-0001", "original/x.exe", _out(1.0))
    time.sleep(1.1)
    second = queue.save(paths, "task-0001", "original/x.exe", _out(2.0))           # after a restart
    assert first.name == "task-0001" and second.name.startswith("task-0001-") and second != first
    assert json.loads((first / "run.json").read_text())["result"]["elapsed"] == 1.0   # not overwritten
    doc = json.loads((second / "run.json").read_text())
    assert doc["run_id"] == second.name and doc["result"]["elapsed"] == 2.0
    third = queue.save(paths, "task-0010", "original/x.exe", _out(3.0))
    assert third.name == "task-0010"
    listed = [r["run_id"] for r in queue.listing("case1")]
    assert listed == [first.name, second.name, third.name]                          # by when they finished
