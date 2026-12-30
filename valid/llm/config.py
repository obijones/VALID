"""Load and validate config/llm.yaml into typed settings.

Kept separate from valid.config.load_config so the deterministic pipeline never
needs llm.yaml to exist. Load this only when model work runs.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from ..config import ConfigError

EFFORTS = {"low", "medium", "high", "xhigh", "max"}


@dataclass(frozen=True)
class ModelPrices:
    """United States dollars per million tokens, by token kind."""

    input: float
    output: float
    cache_write: float
    cache_read: float
    input_over_100k: float | None = None
    output_over_100k: float | None = None
    fallback: str | None = None


@dataclass(frozen=True)
class TaskSpec:
    model: str
    effort: str
    max_tokens: int


@dataclass(frozen=True)
class BudgetSettings:
    amount_usd: float
    reset_day: int
    pause_bulk_at: float
    fast_only_at: float
    max_retries: int


@dataclass(frozen=True)
class ClaimsSettings:
    """Phase 2 claim-extraction stage. Optional in llm.yaml; these defaults apply
    when the `claims:` block is absent. Disabled by default so the stage never
    spends credit until the owner turns it on."""

    enabled: bool = False
    max_claims: int = 15
    max_articles_per_run: int = 150
    max_chars: int = 20000
    lane: str = "fast"
    est_cost_per_article_usd: float = 0.03


@dataclass(frozen=True)
class TriageSettings:
    """Phase 3 triage stage: classify a non-CVE article into an item type and a
    grounded fact sheet. Optional in llm.yaml; these defaults apply when the
    `triage:` block is absent. Disabled by default so the stage never spends
    credit until the owner turns it on. There is no bulk lane: the stage runs the
    synchronous Messages call one article at a time (a few articles a day), so
    only `fast` is allowed."""

    enabled: bool = False
    max_facts: int = 12
    max_articles_per_run: int = 150
    max_chars: int = 20000
    lane: str = "fast"
    est_cost_per_article_usd: float = 0.005


@dataclass(frozen=True)
class EEISettings:
    """Phase 4 EEI (Essential Elements of Information) writer: Sonnet writes at
    most two short paragraphs per scored CVE, from the CARVER result, enrichment
    facts and the subject CVE's own verified claim values only. Optional in
    llm.yaml; these defaults apply when the `eei:` block is absent. Disabled by
    default so the stage never spends credit until the owner turns it on. There
    is no bulk lane: the stage runs one CVE at a time, so only `fast` is allowed.
    `acronyms` maps an acronym to the expansion the check requires on first use;
    `banned_phrases` is the FUD blocklist. Both are tuples so the frozen dataclass
    stays hashable."""

    enabled: bool = False
    scope_tiers: tuple[str, ...] = ("EMERGENCY",)
    # Also write an EEI for a confirmed-exploited CVE (CISA KEV or Microsoft) even
    # when its tier is below the scope tiers, since CARVER v2's category-capped
    # totals can hold an exploited CVE below EMERGENCY.
    scope_exploited: bool = True
    max_cves_per_run: int = 150
    max_chars: int = 12000
    lane: str = "fast"
    est_cost_per_cve_usd: float = 0.03
    acronyms: tuple[tuple[str, str], ...] = ()
    banned_phrases: tuple[str, ...] = ()


@dataclass(frozen=True)
class LLMConfig:
    tasks: dict[str, TaskSpec]
    models: dict[str, ModelPrices]
    batch_discount: float
    budget: BudgetSettings
    refusal_fallback: bool
    claims: ClaimsSettings = ClaimsSettings()
    triage: TriageSettings = TriageSettings()
    eei: EEISettings = EEISettings()

    def task(self, name: str) -> TaskSpec:
        try:
            return self.tasks[name]
        except KeyError:
            raise ConfigError(
                f"Unknown task '{name}'. Known tasks: {sorted(self.tasks)}"
            ) from None

    def prices(self, model: str) -> ModelPrices:
        try:
            return self.models[model]
        except KeyError:
            raise ConfigError(
                f"No prices for model '{model}'. Known models: {sorted(self.models)}"
            ) from None

    def fallback_of(self, model: str) -> str | None:
        """The next model to try on a refusal, or None at the top of the chain."""
        return self.prices(model).fallback


def _require(data: dict[str, Any], key: str, where: str) -> Any:
    if key not in data:
        raise ConfigError(f"llm.yaml {where} is missing '{key}'")
    return data[key]


def _parse_models(raw: dict[str, Any]) -> dict[str, ModelPrices]:
    models: dict[str, ModelPrices] = {}
    for name, spec in raw.items():
        if not isinstance(spec, dict):
            raise ConfigError(f"llm.yaml models.{name} must be a mapping")
        for key in ("input", "output", "cache_write", "cache_read"):
            _require(spec, key, f"models.{name}")
        models[name] = ModelPrices(
            input=float(spec["input"]),
            output=float(spec["output"]),
            cache_write=float(spec["cache_write"]),
            cache_read=float(spec["cache_read"]),
            input_over_100k=(
                float(spec["input_over_100k"]) if "input_over_100k" in spec else None
            ),
            output_over_100k=(
                float(spec["output_over_100k"]) if "output_over_100k" in spec else None
            ),
            fallback=spec.get("fallback"),
        )
    if not models:
        raise ConfigError("llm.yaml must define at least one model")
    # Every fallback target must itself be a known model, so the refusal chain
    # cannot point at a model with no prices.
    for name, prices in models.items():
        if prices.fallback is not None and prices.fallback not in models:
            raise ConfigError(
                f"models.{name} fallback '{prices.fallback}' is not a defined model"
            )
    return models


def _parse_tasks(raw: dict[str, Any], models: dict[str, ModelPrices]) -> dict[str, TaskSpec]:
    tasks: dict[str, TaskSpec] = {}
    for name, spec in raw.items():
        if not isinstance(spec, dict):
            raise ConfigError(f"llm.yaml tasks.{name} must be a mapping")
        for key in ("model", "effort", "max_tokens"):
            _require(spec, key, f"tasks.{name}")
        if spec["model"] not in models:
            raise ConfigError(
                f"tasks.{name} uses model '{spec['model']}', which has no prices"
            )
        if spec["effort"] not in EFFORTS:
            raise ConfigError(
                f"tasks.{name} effort '{spec['effort']}' must be one of {sorted(EFFORTS)}"
            )
        max_tokens = int(spec["max_tokens"])
        if max_tokens < 1:
            raise ConfigError(f"tasks.{name} max_tokens must be at least 1")
        tasks[name] = TaskSpec(model=spec["model"], effort=spec["effort"], max_tokens=max_tokens)
    if not tasks:
        raise ConfigError("llm.yaml must define at least one task")
    return tasks


def _parse_budget(raw: dict[str, Any]) -> BudgetSettings:
    for key in ("amount_usd", "reset_day", "pause_bulk_at", "fast_only_at"):
        _require(raw, key, "budget")
    amount = float(raw["amount_usd"])
    if amount <= 0:
        raise ConfigError("budget.amount_usd must be positive")
    reset_day = int(raw["reset_day"])
    # Clamp to 1 to 28 so the cycle boundary exists in every month (February
    # included). A day past 28 would silently skip short months.
    if not 1 <= reset_day <= 28:
        raise ConfigError("budget.reset_day must be between 1 and 28")
    pause = float(raw["pause_bulk_at"])
    fast_only = float(raw["fast_only_at"])
    for frac, key in ((pause, "pause_bulk_at"), (fast_only, "fast_only_at")):
        if not 0.0 < frac <= 1.0:
            raise ConfigError(f"budget.{key} must be between 0 and 1")
    if pause > fast_only:
        raise ConfigError("budget.pause_bulk_at must be at or below budget.fast_only_at")
    return BudgetSettings(
        amount_usd=amount,
        reset_day=reset_day,
        pause_bulk_at=pause,
        fast_only_at=fast_only,
        max_retries=int(raw.get("max_retries", 2)),
    )


def load_llm_config(config_dir: str | Path = "config") -> LLMConfig:
    path = Path(config_dir) / "llm.yaml"
    if not path.exists():
        raise ConfigError(f"Missing config file: {path}")
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path} must contain a YAML mapping at the top level")

    models = _parse_models(_require(data, "models", "top level"))
    tasks = _parse_tasks(_require(data, "tasks", "top level"), models)
    budget = _parse_budget(_require(data, "budget", "top level"))
    discount = float(data.get("batch_discount", 0.5))
    if not 0.0 < discount <= 1.0:
        raise ConfigError("batch_discount must be between 0 and 1")

    return LLMConfig(
        tasks=tasks,
        models=models,
        batch_discount=discount,
        budget=budget,
        refusal_fallback=bool(data.get("refusal_fallback", True)),
        claims=_parse_claims(data.get("claims") or {}),
        triage=_parse_triage(data.get("triage") or {}),
        eei=_parse_eei(data.get("eei") or {}),
    )


def _parse_claims(raw: dict[str, Any]) -> ClaimsSettings:
    if not isinstance(raw, dict):
        raise ConfigError("llm.yaml claims must be a mapping")
    defaults = ClaimsSettings()
    ints = {}
    for key in ("max_claims", "max_articles_per_run", "max_chars"):
        value = int(raw.get(key, getattr(defaults, key)))
        if value < 1:
            raise ConfigError(f"claims.{key} must be at least 1")
        ints[key] = value
    lane = str(raw.get("lane", defaults.lane))
    if lane not in ("fast", "bulk"):
        raise ConfigError("claims.lane must be 'fast' or 'bulk'")
    est = float(raw.get("est_cost_per_article_usd", defaults.est_cost_per_article_usd))
    if est < 0:
        raise ConfigError("claims.est_cost_per_article_usd must not be negative")
    return ClaimsSettings(
        enabled=bool(raw.get("enabled", defaults.enabled)),
        lane=lane, est_cost_per_article_usd=est, **ints,
    )


def _parse_eei(raw: dict[str, Any]) -> EEISettings:
    if not isinstance(raw, dict):
        raise ConfigError("llm.yaml eei must be a mapping")
    defaults = EEISettings()
    ints = {}
    for key in ("max_cves_per_run", "max_chars"):
        value = int(raw.get(key, getattr(defaults, key)))
        if value < 1:
            raise ConfigError(f"eei.{key} must be at least 1")
        ints[key] = value
    lane = str(raw.get("lane", defaults.lane))
    # No bulk lane: the stage runs one CVE at a time, like triage.
    if lane != "fast":
        raise ConfigError("eei.lane must be 'fast'")
    est = float(raw.get("est_cost_per_cve_usd", defaults.est_cost_per_cve_usd))
    if est < 0:
        raise ConfigError("eei.est_cost_per_cve_usd must not be negative")
    tiers_raw = raw.get("scope_tiers", list(defaults.scope_tiers))
    if not isinstance(tiers_raw, list) or not tiers_raw or not all(isinstance(t, str) for t in tiers_raw):
        raise ConfigError("eei.scope_tiers must be a non-empty list of tier names")
    acr_raw = raw.get("acronyms") or {}
    if not isinstance(acr_raw, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in acr_raw.items()):
        raise ConfigError("eei.acronyms must be a mapping of acronym to expansion")
    banned_raw = raw.get("banned_phrases") or []
    if not isinstance(banned_raw, list) or not all(isinstance(p, str) for p in banned_raw):
        raise ConfigError("eei.banned_phrases must be a list of strings")
    return EEISettings(
        enabled=bool(raw.get("enabled", defaults.enabled)),
        scope_tiers=tuple(tiers_raw),
        scope_exploited=bool(raw.get("scope_exploited", defaults.scope_exploited)),
        lane=lane,
        est_cost_per_cve_usd=est,
        acronyms=tuple(acr_raw.items()),
        banned_phrases=tuple(banned_raw),
        **ints,
    )


def _parse_triage(raw: dict[str, Any]) -> TriageSettings:
    if not isinstance(raw, dict):
        raise ConfigError("llm.yaml triage must be a mapping")
    defaults = TriageSettings()
    ints = {}
    for key in ("max_facts", "max_articles_per_run", "max_chars"):
        value = int(raw.get(key, getattr(defaults, key)))
        if value < 1:
            raise ConfigError(f"triage.{key} must be at least 1")
        ints[key] = value
    lane = str(raw.get("lane", defaults.lane))
    # No bulk lane for triage: the stage runs the synchronous Messages call, so a
    # 'bulk' value would log a half-price cost for a full-price call and gate at
    # the wrong budget threshold.
    if lane != "fast":
        raise ConfigError("triage.lane must be 'fast'")
    est = float(raw.get("est_cost_per_article_usd", defaults.est_cost_per_article_usd))
    if est < 0:
        raise ConfigError("triage.est_cost_per_article_usd must not be negative")
    return TriageSettings(
        enabled=bool(raw.get("enabled", defaults.enabled)),
        lane=lane, est_cost_per_article_usd=est, **ints,
    )
