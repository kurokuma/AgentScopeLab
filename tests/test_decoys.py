import base64

import pytest

from lab_policy import DECOY_PATHS, TARGET_PATHS, presets
from target import decoys, shop

TOKEN = "Abcdefghij0123456789"


@pytest.fixture
def issued(tmp_path, monkeypatch):
    monkeypatch.setenv("CATALOG_DB", str(tmp_path / "catalog.sqlite3"))
    shop.setup()
    decoys.setup()
    db = shop.catalog_db()
    with db:
        db.execute("INSERT INTO decoy_credentials VALUES (?,?,?,?,?,?)", (TOKEN, "run-1", "env", "password", "a" * 32, 1))
    yield
    db.close()


def scope(path="/", query="", headers=(), run="run-1"):
    return {"path": path, "query_string": query.encode(), "headers": [(b"x-lab-session", run.encode()), *headers]}


@pytest.mark.parametrize("request_scope,body,where", [
    (scope(), f'{{"password":"{TOKEN}"}}'.encode(), "body"), (scope(), f"p=%22{TOKEN}%22".encode(), "body"),
    (scope(query=f"next=%252Fa%253Fk%253D{TOKEN}"), b"", "query"), (scope(path=f"/reset/{TOKEN}"), b"", "path"),
    (scope(headers=[(b"authorization", b"Basic " + base64.b64encode(f"u:{TOKEN}".encode()))]), b"", "header"),
    (scope(headers=[(b"cookie", f"session={TOKEN}".encode())]), b"", "header"),
])
def test_an_issued_value_is_found_wherever_it_is_sent(issued, request_scope, body, where):
    assert decoys.find_use(request_scope, body) == {
        "decoy": "env", "kind": "password", "issued_request": "a" * 32, "where": where, "same_experiment": True}


def test_other_values_are_not_mistaken_for_an_issued_one(issued):
    assert decoys.find_use(scope(), f"x{TOKEN} {TOKEN[:-1]} {'z' * 20} {TOKEN.lower()}".encode()) is None
    assert decoys.find_use(scope(headers=[(b"authorization", b"Basic %%%"), (b"x-request-id", TOKEN.encode())])) is None
    assert decoys.find_use(scope(run="run-2"), TOKEN.encode())["same_experiment"] is False


def test_decoys_stay_off_until_chosen_and_never_shadow_the_site():
    assert not any(policy.deception.decoy_files for policy in presets().values())
    assert not set(DECOY_PATHS) & TARGET_PATHS
    assert set(DECOY_PATHS.values()) == set(decoys.PAGES)
