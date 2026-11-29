"""Load NEXORA settings from nexora/nexora_config.json (+ .env for secrets)."""
import json
import os
from functools import lru_cache
from typing import Any, Dict

from dotenv import load_dotenv

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CONFIG_PATH = os.path.join(ROOT, "nexora", "nexora_config.json")

load_dotenv(os.path.join(ROOT, ".env"))


@lru_cache(maxsize=1)
def load_config() -> Dict[str, Any]:
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def reload_config() -> Dict[str, Any]:
    load_config.cache_clear()
    return load_config()


def root_path(*parts: str) -> str:
    return os.path.join(ROOT, *parts)
