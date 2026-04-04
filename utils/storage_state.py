#!/usr/bin/env python3
"""
storage state 相关工具
"""

import json
import os


def _load_storage_state_from_env(account_name: str, username: str, env_name: str) -> dict | None:
    """从环境变量读取指定账号的 storage state。"""
    storage_states_str = os.getenv(env_name, "")
    if not storage_states_str:
        print(f"⚠️ {account_name}: Skip restoring storage state because {env_name} is empty or not set")
        return None

    try:
        storage_states = json.loads(storage_states_str)
    except json.JSONDecodeError as exc:
        print(f"⚠️ {account_name}: Failed to parse {env_name}: {exc}")
        return None

    if not isinstance(storage_states, dict):
        print(f"⚠️ {account_name}: {env_name} must be a JSON object")
        return None

    storage_state_data = storage_states.get(username)
    if storage_state_data is None:
        print(f"⚠️ {account_name}: Skip restoring storage state because '{username}' was not found in {env_name}")
        return None

    if isinstance(storage_state_data, str):
        try:
            storage_state_data = json.loads(storage_state_data)
        except json.JSONDecodeError as exc:
            print(f"⚠️ {account_name}: Storage state '{username}' is not valid JSON: {exc}")
            return None

    if not isinstance(storage_state_data, dict):
        print(f"⚠️ {account_name}: Storage state '{username}' must be a JSON object")
        return None

    return storage_state_data


def _load_existing_storage_state(cache_file_path: str, account_name: str) -> dict | None:
    """读取已有缓存文件，用于判断是否需要覆盖。"""
    if not os.path.exists(cache_file_path):
        return None

    try:
        with open(cache_file_path, "r", encoding="utf-8") as file:
            existing_storage_state = json.load(file)
    except json.JSONDecodeError as exc:
        print(f"⚠️ {account_name}: Existing storage state is invalid JSON, will overwrite it: {exc}")
        return None
    except OSError as exc:
        print(f"⚠️ {account_name}: Failed to read existing storage state, will overwrite it: {exc}")
        return None

    if not isinstance(existing_storage_state, dict):
        print(f"⚠️ {account_name}: Existing storage state is not a JSON object, will overwrite it")
        return None

    return existing_storage_state


def ensure_storage_state_from_env(
    cache_file_path: str,
    account_name: str,
    username: str,
    env_name: str = "STORATE_STATES",
) -> bool:
    """从环境变量恢复 storage state；当 secret 更新时覆盖旧缓存。"""
    if not cache_file_path:
        print(f"⚠️ {account_name}: Skip restoring storage state because cache_file_path is empty")
        return False

    storage_state_data = _load_storage_state_from_env(account_name, username, env_name)
    if storage_state_data is None:
        return False

    existing_storage_state = _load_existing_storage_state(cache_file_path, account_name)
    if existing_storage_state == storage_state_data:
        print(f"ℹ️ {account_name}: Skip restoring storage state because cache file already matches {env_name}")
        return False

    if existing_storage_state is not None:
        print(f"ℹ️ {account_name}: Existing cache differs from {env_name}, overwriting: {cache_file_path}")

    cache_dir = os.path.dirname(cache_file_path)
    if cache_dir:
        os.makedirs(cache_dir, exist_ok=True)

    with open(cache_file_path, "w", encoding="utf-8") as file:
        json.dump(storage_state_data, file, ensure_ascii=False, indent=2)

    print(f"ℹ️ {account_name}: Restored storage state from {env_name} -> {username}")
    return True
