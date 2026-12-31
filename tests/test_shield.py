import time

import pytest
from fastapi.testclient import TestClient

from cybershield import system
from cybershield.api import create_app
from cybershield.engine import Shield


@pytest.fixture
def shield(tmp_path):
    s = Shield(tmp_path / "data", demo_dir=tmp_path / "demo")
    yield s
    s.stop()


def test_attack_detect_quarantine_recover(shield):
    shield.make_demo()
    original = (shield.folder / "notes_1.txt").read_bytes()
    time.sleep(1)
    (shield.folder / "notes_2.txt").write_text("an ordinary edit\n")
    time.sleep(1)
    assert shield.evaluate() is None
    time.sleep(10)
    shield.simulate()
    time.sleep(2)
    incident = shield.evaluate()
    assert incident["score"] >= 70
    assert shield.quarantine() == 9
    restored, failed = shield.recover()
    assert not failed and len(restored) == 9
    assert (shield.folder / "notes_1.txt").read_bytes() == original


def test_backups_are_encrypted_and_tamper_evident(shield):
    shield.make_demo()
    blob = shield.manifest["notes_1.txt"]["hash"]
    assert b"Practice note" not in (shield.store.blobs / blob).read_bytes()
    (shield.store.blobs / blob).write_bytes(b"tampered")
    with pytest.raises(Exception):
        shield.store.get_blob(blob)


def test_paths_are_confined(shield, tmp_path):
    shield.make_demo()
    with pytest.raises(ValueError):
        shield.safe("../outside.txt")
    with pytest.raises(ValueError):
        shield.validate(tmp_path / "data")


def test_simulation_refuses_real_folders(shield, tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (real / "notes_1.txt").write_text("keep me")
    shield.protect(real)
    with pytest.raises(ValueError):
        shield.simulate()
    assert (real / "notes_1.txt").read_text() == "keep me"


def test_api_needs_token_and_right_host(shield, tmp_path):
    client = TestClient(create_app(shield, "secret", 8000, tmp_path / "none"), base_url="http://127.0.0.1:8000")
    assert client.get("/api/status").status_code == 401
    assert client.get("/api/status", headers={"x-shield-token": "wrong"}).status_code == 401
    good = {"x-shield-token": "secret"}
    assert client.get("/api/status", headers=good).status_code == 200
    assert client.get("/api/status", headers={**good, "host": "evil.example"}).status_code == 400


def test_link_checker():
    assert system.check_url("http://192.168.1.5/login/verify")["risk"] >= 60
    assert system.check_url("https://example.com")["risk"] == 0


def test_resolve_during_activity_does_not_hang(shield):
    shield.make_demo()
    shield.simulate()
    time.sleep(1)
    assert shield.evaluate()
    shield.recover()
    for i in range(50):
        (shield.folder / f"busy_{i}.txt").write_text("x")
    shield.resolve()
    assert shield.incident is None
