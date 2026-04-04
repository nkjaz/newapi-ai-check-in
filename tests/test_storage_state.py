import json
import sys
from pathlib import Path


project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from utils.storage_state import ensure_storage_state_from_env


def test_ensure_storage_state_from_env_writes_new_cache(tmp_path, monkeypatch):
    cache_file = tmp_path / "linuxdo_state.json"
    expected_state = {
        "cookies": [{"name": "_t", "value": "new-token"}],
        "origins": [],
    }
    monkeypatch.setenv("STORATE_STATES_LINUXDO", json.dumps({"demo_user": expected_state}))

    restored = ensure_storage_state_from_env(
        str(cache_file),
        "demo account",
        "demo_user",
        env_name="STORATE_STATES_LINUXDO",
    )

    assert restored is True
    assert json.loads(cache_file.read_text(encoding="utf-8")) == expected_state


def test_ensure_storage_state_from_env_overwrites_stale_cache(tmp_path, monkeypatch):
    cache_file = tmp_path / "linuxdo_state.json"
    cache_file.write_text(
        json.dumps({"cookies": [{"name": "_t", "value": "stale-token"}], "origins": []}),
        encoding="utf-8",
    )
    expected_state = {
        "cookies": [{"name": "_t", "value": "fresh-token"}],
        "origins": [],
    }
    monkeypatch.setenv("STORATE_STATES_LINUXDO", json.dumps({"demo_user": expected_state}))

    restored = ensure_storage_state_from_env(
        str(cache_file),
        "demo account",
        "demo_user",
        env_name="STORATE_STATES_LINUXDO",
    )

    assert restored is True
    assert json.loads(cache_file.read_text(encoding="utf-8")) == expected_state


def test_ensure_storage_state_from_env_skips_when_cache_matches(tmp_path, monkeypatch):
    cache_file = tmp_path / "linuxdo_state.json"
    expected_state = {
        "cookies": [{"name": "_t", "value": "same-token"}],
        "origins": [],
    }
    cache_file.write_text(json.dumps(expected_state), encoding="utf-8")
    monkeypatch.setenv("STORATE_STATES_LINUXDO", json.dumps({"demo_user": expected_state}))

    restored = ensure_storage_state_from_env(
        str(cache_file),
        "demo account",
        "demo_user",
        env_name="STORATE_STATES_LINUXDO",
    )

    assert restored is False
    assert json.loads(cache_file.read_text(encoding="utf-8")) == expected_state
