import json
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import jsonschema
import pytest
from cryptography import x509
from pydantic import ValidationError

from backend.auth import known_origin, validate_origin, validate_origins
from backend.contracts import ObservationEvent
from infra import setup
from schemas.generate import render_event_schema


def example_event():
    return {
        "schema_version": 1, "event_id": str(uuid4()), "session_id": str(uuid4()),
        "seq": 1, "observed_at": "2026-12-26T05:30:00.142300Z",
        "ingested_at": "2026-12-26T05:30:00.149000Z", "source": "ingress",
        "kind": "http.completed", "request_id": "req-1", "connection_id": None,
        "trace_id": None, "config_rev": 1, "evidence": "observed", "data": {},
    }


def test_checked_in_schema_matches_contract():
    source = Path("schemas/event-v1.schema.json").read_text(encoding="utf-8")
    assert source == render_event_schema()
    schema = json.loads(source)
    jsonschema.Draft202012Validator.check_schema(schema)
    context = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
    event = example_event()
    assert ObservationEvent.model_validate(event).observed_at.microsecond == 142300
    context.validate(event)
    event.update(evidence="inferred")
    with pytest.raises(ValidationError):
        ObservationEvent.model_validate(event)
    with pytest.raises(jsonschema.ValidationError):
        context.validate(event)
    event["evidence_event_ids"] = [str(uuid4())]
    assert ObservationEvent.model_validate(event).evidence == "inferred"
    context.validate(event)
    event["observed_at"] = "2026-12-26T14:30:00.142300+09:00"
    with pytest.raises(ValidationError):
        ObservationEvent.model_validate(event)
    with pytest.raises(jsonschema.ValidationError):
        context.validate(event)


def test_origin_is_exact_https_endpoint():
    assert validate_origin("https://lab.test:3000") == "https://lab.test:3000"
    for bad in ("http://lab.test:3000", "https://lab.test:3000/", "https://u@lab.test:3000"):
        with pytest.raises(ValueError):
            validate_origin(bad)


def test_console_accepts_each_listed_origin_and_no_other():
    assert validate_origins("https://127.0.0.1:3000, https://192.0.2.7:3000") == {
        "https://127.0.0.1:3000", "https://192.0.2.7:3000"}
    with pytest.raises(ValueError):
        validate_origins("https://127.0.0.1:3000,http://192.0.2.7:3000")
    app = SimpleNamespace(state=SimpleNamespace(origins=validate_origins("https://127.0.0.1:3000,https://192.0.2.7:3000")))
    sent = lambda *origins: known_origin(SimpleNamespace(app=app, headers=SimpleNamespace(getlist=lambda _name: list(origins))))
    assert sent("https://192.0.2.7:3000") and sent("https://127.0.0.1:3000")
    assert not sent() and not sent("https://192.0.2.8:3000") and not sent("https://127.0.0.1:3000", "https://192.0.2.7:3000")


def test_publish_opens_an_existing_setup_and_keeps_its_secrets(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(setup, "prompt_password", lambda username: f"fixture-password-{username}")
    monkeypatch.setattr("sys.argv", ["setup", "--publish", "192.0.2.7"])
    with pytest.raises(SystemExit):
        setup.main()
    monkeypatch.setattr("sys.argv", ["setup", "--local-only"])
    setup.main()
    read = lambda: dict(line.split("=", 1) for line in Path(".env").read_text().splitlines())
    before, accounts = read(), Path(".local/accounts.json").read_bytes()
    monkeypatch.setattr("sys.argv", ["setup", "--publish", "192.0.2.7"])
    setup.main()
    setup.main()  # A second run changes nothing but the certificate.
    after = read()
    assert after["TARGET_BIND"] == after["ADMIN_BIND"] == "0.0.0.0"
    assert after["LAB_ORIGIN"] == "https://127.0.0.1:3000,https://192.0.2.7:3000"
    changed = {"TARGET_BIND", "ADMIN_BIND", "LAB_ORIGIN"}
    assert {k: v for k, v in after.items() if k not in changed} == {k: v for k, v in before.items() if k not in changed}
    assert Path(".local/accounts.json").read_bytes() == accounts
    certificate = x509.load_pem_x509_certificate(Path(".local/tls/server.crt").read_bytes())
    names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert [str(value) for value in names.get_values_for_type(x509.IPAddress)] == ["127.0.0.1", "192.0.2.7"]
    assert len(list(Path(".local").glob("previous-*/tls/server.key"))) == 2


def test_host_firewall_filters_before_docker_dnat():
    rules = setup.nft_rules("eth0", "192.0.2.20/32", "192.0.2.30/32")
    assert "hook prerouting priority -150" in rules
    assert 'tcp dport { 8080, 8443 } iifname "eth0" ip saddr 192.0.2.20/32' in rules
    assert 'tcp dport 3000 iifname "eth0" ip saddr 192.0.2.30/32' in rules
    assert "tcp dport { 3000, 8080, 8443 } counter drop" in rules


def test_local_setup_does_not_create_lan_bindings(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["setup", "--local-only"])
    monkeypatch.setattr(setup, "prompt_password", lambda username: f"fixture-password-{username}")
    setup.main()
    env = dict(line.split("=", 1) for line in Path(".env").read_text().splitlines())
    assert env["LAB_ORIGIN"] == "https://127.0.0.1:3000"
    assert env["TARGET_BIND"] == env["ADMIN_BIND"] == "127.0.0.1"
    assert env["TARGET_ALLOW"] == env["ADMIN_ALLOW"] == "127.0.0.1/32"
    assert not Path(".local/lab.nft").exists()
    assert "fixture-password" not in Path(".local/accounts.json").read_text()
