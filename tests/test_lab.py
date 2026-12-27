import json
from types import SimpleNamespace

import pytest

import lab


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.setattr(lab, "ROOT", tmp_path)
    monkeypatch.setattr(lab, "ENV", tmp_path / ".env")
    monkeypatch.setattr(lab, "LOCAL", tmp_path / ".local")
    (tmp_path / ".local").mkdir()
    return tmp_path


@pytest.mark.parametrize("value,expected", [
    ("127.0.0.1/32", True), ("172.27.0.1/32", True), ("192.168.48.1/32", True),
    ("192.0.2.20/32", False), ("192.168.2.0/24", False), ("192.168.2.50/32", False), ("172.32.0.1/32", False), ("", False),
])
def test_only_docker_addresses_are_replaced(value, expected):
    assert lab.replaceable(value) is expected


def test_the_refused_address_of_this_computer_is_allowed(folder, monkeypatch):
    lab.ENV.write_text("LAB_ORIGIN=https://127.0.0.1:3000\nTARGET_ALLOW=127.0.0.1/32\nADMIN_ALLOW=127.0.0.1/32\nPOSTGRES_PASSWORD=a=b\n")
    asked, launched = [], []
    monkeypatch.setattr(lab, "visit", lambda port, path, tls: asked.append(path) or 403)
    monkeypatch.setattr(lab, "launch", lambda: launched.append(True))
    def logs(*arguments):
        other = '{"peer":"203.0.113.9","path":"/lab-check-else"}\n'  # Somebody else's refused request.
        return other + (f'{{"peer":"172.20.0.1","path":"{asked[-1]}"}}' if "ingress" in arguments
                        else f'access forbidden by rule, client: 172.21.0.1, server: _, request: "GET {asked[-1]}"')
    monkeypatch.setattr(lab, "compose", logs)
    lab.allow_this_computer({8080: 8080, 3443: 3000})
    assert lab.settings() == {"LAB_ORIGIN": "https://127.0.0.1:3000", "TARGET_ALLOW": "172.20.0.1/32",
                              "ADMIN_ALLOW": "172.21.0.1/32", "POSTGRES_PASSWORD": "a=b"}
    assert launched == [True]


def test_a_chosen_range_is_never_replaced(folder, monkeypatch):
    text = "TARGET_ALLOW=192.0.2.20/32\nADMIN_ALLOW=192.0.2.30/32\n"
    lab.ENV.write_text(text)
    monkeypatch.setattr(lab, "visit", lambda *_: 403)
    monkeypatch.setattr(lab, "compose", lambda *_: "")
    with pytest.raises(lab.Failure, match="TARGET_ALLOW"):
        lab.allow_this_computer({8080: 8080, 3443: 3000})
    assert lab.ENV.read_text() == text


def test_a_second_copy_does_not_take_over_the_first(folder, monkeypatch):
    projects = [{"Name": "agentscope-lab", "ConfigFiles": str(folder / "compose.yaml")}]
    monkeypatch.setattr(lab, "capture", lambda *_: json.dumps(projects))
    lab.own_project("agentscope-lab")
    projects[0]["ConfigFiles"] = str(folder / "elsewhere" / "compose.yaml")
    lab.own_project("agentscope-lab")  # The folder was moved here: nothing is left at the old place.
    (folder / "elsewhere").mkdir()
    (folder / "elsewhere" / "compose.yaml").touch()
    with pytest.raises(lab.Failure, match="別のフォルダー"):
        lab.own_project("agentscope-lab")


@pytest.mark.parametrize("active,stops", [("0", False), ("1", True)])
def test_a_running_experiment_is_not_interrupted(monkeypatch, active, stops):
    monkeypatch.setattr(lab, "compose", lambda *arguments, **_: active if arguments[0] == "exec" else "postgres\napi")
    if stops:
        with pytest.raises(lab.Failure, match="記録中"):
            lab.idle()
    else:
        lab.idle()


def test_old_records_without_their_settings_are_left_alone(folder, monkeypatch):
    lab.LOCAL.rmdir()
    monkeypatch.setattr(lab, "check_docker", lambda: None)
    monkeypatch.setattr(lab, "own_project", lambda name: None)
    monkeypatch.setattr(lab, "capture", lambda *_: "agentscope-lab_postgres_data")
    monkeypatch.delenv("COMPOSE_PROJECT_NAME", raising=False)
    with pytest.raises(lab.Failure, match="記録が Docker に残っています"):
        lab.setup(SimpleNamespace(lan=None))
    assert not lab.ENV.exists()
