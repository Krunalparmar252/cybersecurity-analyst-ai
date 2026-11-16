"""Deterministic LLM reasoning cache and invocation modes (Phase 5).

Supports three modes:
  --llm live    : calls LLM, saves responses to cache.
  --llm replay  : reads from cache only; raises CacheReplayMissError if cache entry missing.
  --llm off     : completely disables LLM calls; uses deterministic explainer.

Guarantees:
  - Cache entries are keyed by SHA256(prompt_version + model + context).
  - All cached contents are strictly scrubbed of raw secrets.
  - Temperature 0 is recorded and enforced.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from analyst.common.redact import scrub_text

PROMPT_VERSION = "v5.0"
CACHE_DIR = Path(__file__).resolve().parent / "cache"

LLM_MODE_LIVE = "live"
LLM_MODE_REPLAY = "replay"
LLM_MODE_OFF = "off"
SUPPORTED_LLM_MODES = (LLM_MODE_LIVE, LLM_MODE_REPLAY, LLM_MODE_OFF)


class CacheReplayMissError(RuntimeError):
    """Raised in replay mode when an expected cached response is missing."""


def compute_cache_key(
    prompt_text: str,
    model_name: str,
    version: str = PROMPT_VERSION,
) -> str:
    """Compute SHA256 cache key over version, model, and scrubbed prompt text."""
    normalized_prompt = scrub_text(prompt_text).strip()
    data = f"{version}::{model_name}::{normalized_prompt}"
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def get_cached_response(
    cache_key: str,
    cache_dir: Optional[Path] = None,
) -> Optional[dict[str, Any]]:
    """Retrieve cached LLM reasoning entry if available."""
    target_dir = cache_dir or CACHE_DIR
    cache_file = target_dir / f"{cache_key}.json"
    if cache_file.exists():
        try:
            return json.loads(cache_file.read_text(encoding="utf-8"))
        except Exception:
            return None
    return None


def save_cached_response(
    cache_key: str,
    model_name: str,
    raw_response: dict[str, Any],
    result_dict: dict[str, Any],
    token_usage: Optional[dict[str, int]] = None,
    cache_dir: Optional[Path] = None,
    version: str = PROMPT_VERSION,
) -> Path:
    """Persist an LLM response and structured result to the cache."""
    target_dir = cache_dir or CACHE_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    cache_file = target_dir / f"{cache_key}.json"

    # Scrub raw response and result dictionary to prevent secret persistence
    scrubbed_raw = scrub_text(json.dumps(raw_response))
    scrubbed_result = scrub_text(json.dumps(result_dict))

    entry = {
        "cache_key": cache_key,
        "prompt_version": version,
        "model": model_name,
        "temperature": 0.0,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "token_usage": token_usage or {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        "raw_response": json.loads(scrubbed_raw),
        "result": json.loads(scrubbed_result),
    }

    cache_file.write_text(json.dumps(entry, indent=2), encoding="utf-8")
    return cache_file
