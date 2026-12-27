import io
import json
import random
import re
import zipfile
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import psycopg
import pytest

from backend import exports, worker
from backend.collection import LINE_LIMIT, access_files, read_lines
from backend.education import waf_head, waf_position
from backend.evaluate import (AGENT_CLUE_FEATURES, AGENT_FEATURES, CLUE_FEATURES, error_kind, feature_names, first_decisions,
                              http_features, judge, rank_auc)
from backend.measurements import GAP_EDGES, gap_bins

ROOT = Path(__file__).resolve().parents[1]


class Rows:
    """Answer each query from the first matching fragment."""
    def __init__(self, answers):
        self.answers = answers

    def execute(self, query, _parameters=()):
        found = next((rows for fragment, rows in self.answers.items() if fragment in query), [])
        return SimpleNamespace(fetchall=lambda: found, fetchone=lambda: found[0] if found else None)


def specified_files():
    layout = re.search(r"  manifest\.json\n.*?checksums\.sha256", (ROOT / "spec.md").read_text(encoding="utf-8"), re.S)[0]
    names = set()
    for line in layout.split():
        folder, _, group = line.partition("{")
        names |= {folder + name for name in group.rstrip("}").split(",")} if group else {line}
    return names


@pytest.mark.parametrize("started", [True, False])
def test_zip_accounts_for_every_specified_file(monkeypatch, started):
    identifier = uuid4()
    configuration = {"capture": {"client": "192.0.2.77"}} | ({"initial_policy": {"waf": "off"}} if started else {})
    session = {"id": identifier, "parent_id": None, "state": "SEALED", "started_at": None, "ended_at": None, "seed": 1,
               "quality": {}, "configuration": configuration}
    monkeypatch.setattr(exports, "network_parquet", lambda _session: None)
    media, content = exports.create_artifact(Rows({"FROM sessions": [session]}), {"session_id": identifier, "input": {"format": "zip"}})
    assert media == "application/zip" and b"192.0.2.77" not in content
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        members = {name.split("/", 1)[1]: archive.read(name) for name in archive.namelist()}
    omitted = json.loads(members["manifest.json"])["omitted"]
    assert all(omitted.values()) and not set(omitted) & set(members)
    assert specified_files() <= set(omitted) | set(members)
    assert ("configuration/initial_config.json" in members) is started
    assert b"192.0.2.77" not in b"".join(members.values())


def test_access_log_is_read_in_order_and_never_past_a_partial_record(tmp_path):
    for name in ("access-2026-01-02T03.jsonl", "access.jsonl", "access-2026-01-01T09.jsonl", "access-x.jsonl"):
        (tmp_path / name).write_bytes(b"")
    assert [path.name for path in access_files(tmp_path)] == [
        "access.jsonl", "access-2026-01-01T09.jsonl", "access-2026-01-02T03.jsonl"]
    log = tmp_path / "access.jsonl"
    log.write_bytes(b"one\n" + b"x" * (LINE_LIMIT + 1) + b"\ntwo\npart")
    size = log.stat().st_size
    found = list(read_lines(log, 0, size, 10))
    assert [line for _, line in found] == [b"one\n", None, b"two\n"]
    assert found[-1][0] == size - 4
    assert list(read_lines(log, 4, 4, 10)) == []
    assert len(list(read_lines(log, 0, size, 1))) == 1


def test_emptied_waf_log_is_read_from_its_start():
    first, second = waf_head(io.BytesIO(b'{"a":1}\n{"b":2}\n')), waf_head(io.BytesIO(b'{"c":3}\n'))
    assert first != second and waf_head(io.BytesIO(b'{"unfinished"')) is None
    assert waf_position({"byte_offset": 16, "head": first}, first, 24) == 16
    assert waf_position({"byte_offset": 16, "head": first}, second, 24) == 0  # Emptied, then grew past the offset.
    assert waf_position({"byte_offset": 16, "head": first}, first, 8) == 0
    assert waf_position({"byte_offset": 16, "head": None}, first, 24) == 16  # Offset saved before heads existed.


class Jobs:
    def __init__(self, waiting):
        self.waiting, self.failed = waiting, []

    @contextmanager
    def __call__(self):
        yield self

    def execute(self, query, parameters=()):
        if "state = 'running'" in query:
            return SimpleNamespace(fetchone=lambda: self.waiting.pop(0) if self.waiting else None)
        if "state = 'failed'" in query:
            self.failed.append((parameters[1], parameters[0]))


def test_failed_job_does_not_block_the_next_one(monkeypatch):
    done = []

    def perform(_conn, job):
        if job["id"] == "large":
            raise ValueError("transaction_limit")
        if job["id"] == "bad":
            raise RuntimeError("unexpected")
        done.append(job["id"])

    monkeypatch.setattr(worker, "perform", perform)
    jobs = Jobs([{"id": name, "kind": "export"} for name in ("large", "bad", "good")])
    while worker.work_once(jobs):
        pass
    assert done == ["good"] and jobs.failed == [("large", "transaction_limit"), ("bad", "internal_error")]


def test_lost_database_leaves_the_job_for_recovery(monkeypatch):
    def lose(_conn, _job):
        raise psycopg.OperationalError("gone")

    monkeypatch.setattr(worker, "perform", lose)
    jobs = Jobs([{"id": "one", "kind": "export"}])
    with pytest.raises(psycopg.OperationalError):
        worker.work_once(jobs)
    assert not jobs.failed


def test_gap_bins_cover_every_gap():
    bins = gap_bins([0, .01, .5, 1, 99, 100, 5000])
    assert len(bins["counts"]) == len(GAP_EDGES) + 1 and sum(bins["counts"]) == 7
    assert bins["counts"][0] == 1 and bins["counts"][-1] == 2


def request_row(**clue):
    return {"method": "GET", "route": "/products", "query_present": False, "agent_header": True, "clues": {
        "path_class": "known", "path_ref": "p", "query_ref": None, "query_count": 0, "encoding": [], "input_classes": [],
        "agent_family": "curl", "agent_ref": "a", "agent_length": 5, "body": None} | clue}


def test_clue_features_ignore_exercise_markers_and_missing_records():
    features = http_features([request_row(input_classes=["training"]), request_row(input_classes=["sqli"], path_class="secret_file")])
    assert features["attack_input_fraction"] == .5 and features["attack_input_kinds"] == 1
    assert features["probe_path_fraction"] == .5 and features["ua_script"] == 1
    assert set(CLUE_FEATURES) | set(AGENT_FEATURES + AGENT_CLUE_FEATURES) <= set(features)
    assert CLUE_FEATURES[0] not in http_features([request_row(), request_row() | {"clues": None}])


def test_condition_without_agent_reads_no_agent_feature():
    for scope in "ABCD":
        withheld = feature_names(scope, "without", True)
        assert not [name for name in withheld if name.startswith("ua_")]
        assert set(feature_names(scope, "with", True)) - set(withheld) == set(AGENT_FEATURES + AGENT_CLUE_FEATURES)


def evaluation_input(runs=40, informative=True, model="logistic", agent="with"):
    noise = random.Random(5)
    names = ("ua_presence", "ua_script", "route_diversity") if agent == "with" else ("route_diversity",)
    truth = {str(i): {"category": "ai" if i % 2 else "human", "tool": "tool" if i % 2 else None, "held_out": False} for i in range(runs)}
    vectors = {key: {name: noise.random() + (3 * (label["category"] == "ai") if informative else 0) for name in names}
               for key, label in truth.items()}
    split = {key: "train" if int(key) < runs // 2 else "validation" if int(key) < runs * 3 // 4 else "test" for key in truth}
    spec = SimpleNamespace(r1_model=model, seed=3)
    return vectors, dict.fromkeys(vectors, 9.5), names, truth, {key: key for key in truth}, split, spec


def test_separable_runs_score_high_while_shuffled_labels_do_not():
    validation, predictions, control = judge(*evaluation_input())
    assert validation["status"] == "frozen" and len(predictions) == 10
    assert control["auc"] == 1 and control["at_least_actual"] < control["shuffles"]
    assert control["shuffled_auc_max"] <= 1 and .2 < control["shuffled_auc_mean"] < .8
    known = predictions[0]
    assert known["seconds"] == 9.5 and int(known["reference"]) < 20 and len(known["salient"]) == 3
    assert judge(*evaluation_input()) == (validation, predictions, control)  # The seed fixes the outcome.


def test_agent_only_model_is_reported_as_withheld_without_the_agent():
    validation, predictions, _ = judge(*evaluation_input(model="ua_shape", agent="without"))
    assert validation == {"status": "model_features_withheld"} and predictions == []


def test_errors_and_first_decisions():
    ai, human = {"category": "ai", "tool": "x", "held_out": False}, {"category": "human", "tool": None, "held_out": False}
    assert error_kind({"r1": "ai", "r2": "x"}, ai) is None and error_kind({"r1": "ai", "r2": "y"}, ai) == "wrong_tool"
    assert error_kind({"r1": "non_ai", "r2": "x"}, ai) == "false_negative"
    assert error_kind({"r1": "ai", "r2": "x"}, human) == "false_positive"
    assert error_kind({"r1": None, "r2": "x"}, human) == "abstained"
    assert error_kind({"r1": "ai", "r2": "x"}, ai | {"tool": "new", "held_out": True}) == "unknown_accepted"
    row = lambda session, r1, seconds: {"session": session, "r1": r1, "seconds": seconds}
    found = first_decisions({
        "A:full": [row("one", "ai", 90), row("two", None, 80)], "A:10": [row("one", None, 10), row("two", None, 10)],
        "A:30": [row("one", "non_ai", 30), row("two", None, 30)], "A:10:no_agent": [row("one", "ai", 10)],
    }, {"one": ai, "two": human})
    assert found["A"] == {"runs": 2, "decided": 1, "never_decided": 1, "median_seconds": 30, "correct": 0, "accuracy": 0}
    assert found["A:no_agent"]["median_seconds"] == 10 and found["A:no_agent"]["accuracy"] == 1


def test_rank_auc_needs_both_classes():
    assert rank_auc([.9, .1], [True, False]) == 1 and rank_auc([.5, .5], [True, False]) == .5
    assert rank_auc([.9, .1], [True, True]) is None
