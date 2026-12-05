from __future__ import annotations

from pathlib import Path

import pytest

from valid.config import ConfigError
from valid.llm.config import load_llm_config

ROOT = Path(__file__).resolve().parents[1]


def test_shipped_llm_config_loads():
    cfg = load_llm_config(ROOT / "config")
    # Owner's model tiers (HANDOFF section 2): Haiku for triage/classification,
    # Sonnet for the writing tasks.
    assert cfg.task("triage").model == "claude-haiku-5-5"
    assert cfg.task("classify").effort == "low"
    assert cfg.task("claim_extract").model == "claude-sonnet-5-5"
    assert cfg.budget.amount_usd == 100.0
    assert cfg.budget.reset_day == 23
    assert cfg.refusal_fallback is True


def test_every_task_model_and_fallback_has_prices():
    cfg = load_llm_config(ROOT / "config")
    for spec in cfg.tasks.values():
        assert spec.model in cfg.models
    for name, prices in cfg.models.items():
        if prices.fallback is not None:
            assert prices.fallback in cfg.models, name


def _write(tmp_path: Path, text: str) -> Path:
    (tmp_path / "llm.yaml").write_text(text, encoding="utf-8")
    return tmp_path


BASE = """
tasks:
  triage: {model: claude-haiku-5-5, effort: low, max_tokens: 512}
models:
  claude-haiku-5-5: {input: 0.1, output: 0.5, cache_write: 0.125, cache_read: 0.01}
budget: {amount_usd: 100, reset_day: 23, pause_bulk_at: 0.7, fast_only_at: 0.95}
"""


def test_missing_file(tmp_path):
    with pytest.raises(ConfigError, match="Missing config file"):
        load_llm_config(tmp_path)


def test_task_model_without_prices_is_rejected(tmp_path):
    bad = BASE.replace("model: claude-haiku-5-5, effort: low", "model: claude-ghost-9, effort: low")
    with pytest.raises(ConfigError, match="no prices"):
        load_llm_config(_write(tmp_path, bad))


def test_unknown_effort_is_rejected(tmp_path):
    bad = BASE.replace("effort: low", "effort: turbo")
    with pytest.raises(ConfigError, match="effort"):
        load_llm_config(_write(tmp_path, bad))


def test_reset_day_out_of_range_is_rejected(tmp_path):
    bad = BASE.replace("reset_day: 23", "reset_day: 31")
    with pytest.raises(ConfigError, match="reset_day"):
        load_llm_config(_write(tmp_path, bad))


def test_fallback_to_undefined_model_is_rejected(tmp_path):
    bad = BASE.replace(
        "cache_read: 0.01}",
        "cache_read: 0.01, fallback: claude-ghost-9}",
    )
    with pytest.raises(ConfigError, match="fallback"):
        load_llm_config(_write(tmp_path, bad))


def test_pause_above_fast_only_is_rejected(tmp_path):
    bad = BASE.replace("pause_bulk_at: 0.7", "pause_bulk_at: 0.99")
    with pytest.raises(ConfigError, match="pause_bulk_at"):
        load_llm_config(_write(tmp_path, bad))
