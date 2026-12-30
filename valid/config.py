"""Load the YAML configuration files."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

VALID_SOURCE_TYPES = {"rss", "kev", "msrc"}


class ConfigError(ValueError):
    pass


@dataclass
class Config:
    sources: dict[str, Any]
    criticality: dict[str, Any]
    rubric: dict[str, Any]
    config_dir: Path
    alerts: dict[str, Any] = field(default_factory=dict)

    @property
    def defaults(self) -> dict[str, Any]:
        return self.sources.get("defaults", {})

    def enabled_sources(self, only: str | None = None) -> list[dict[str, Any]]:
        out = []
        for src in self.sources.get("sources", []):
            if only and src["id"] != only:
                continue
            if only or src.get("enabled", False):
                out.append(src)
        if only and not out:
            raise ConfigError(f"No source with id '{only}' in sources.yaml")
        return out


def _load_yaml(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise ConfigError(f"Missing config file: {path}")
    with path.open("r", encoding="utf-8") as fh:
        try:
            data = yaml.safe_load(fh) or {}
        except yaml.YAMLError as exc:
            # A bad indent while tuning is the likeliest config typo. Surface it as
            # a ConfigError so the callers that guard on ConfigError (the report and
            # triage stages) keep running rather than crashing on a raw YAMLError.
            raise ConfigError(f"{path} is not valid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path} must contain a YAML mapping at the top level")
    return data


def validate_sources(data: dict[str, Any]) -> None:
    seen = set()
    for i, src in enumerate(data.get("sources", [])):
        for key in ("id", "name", "type", "url"):
            if not src.get(key):
                raise ConfigError(f"sources[{i}] is missing '{key}'")
        if src["id"] in seen:
            raise ConfigError(f"Duplicate source id '{src['id']}'")
        seen.add(src["id"])
        if src["type"] not in VALID_SOURCE_TYPES:
            raise ConfigError(
                f"Source '{src['id']}' has unknown type '{src['type']}'. "
                f"Known types: {sorted(VALID_SOURCE_TYPES)}"
            )
        opts = src.get("options") or {}
        kw = opts.get("relevance_keywords")
        if kw is not None:
            if opts.get("cve_only"):
                raise ConfigError(
                    f"Source '{src['id']}' sets both cve_only and relevance_keywords; "
                    "use one (relevance_keywords admits cyber posts without a CVE)")
            if not isinstance(kw, list) or not kw or not all(
                    isinstance(k, str) and k.strip() for k in kw):
                raise ConfigError(
                    f"Source '{src['id']}' relevance_keywords must be a non-empty list "
                    "of non-empty strings")


_TIER_CONDITION_KEYS = {"kev_listed", "min_criticality", "min_effect", "min_total"}


def validate_alerts(data: dict[str, Any], tier_names: set[str]) -> None:
    """Validate the optional alerts.yaml. A misspelled trigger tier ('Act Now')
    or security mode ('tls') would otherwise silently mean no alert ever fires,
    with no error. Only non-identifying settings live here; addresses and the
    password are environment-only, so there is nothing to validate for them."""
    if not data:
        return
    for t in data.get("trigger_tiers") or []:
        if t not in tier_names:
            raise ConfigError(
                f"alerts.yaml trigger_tiers '{t}' is not a tier in carver_rubric.yaml "
                f"(have: {', '.join(sorted(tier_names))})")
    security = data.get("security", "starttls")
    if security not in ("starttls", "ssl"):
        raise ConfigError("alerts.yaml security must be 'starttls' or 'ssl'")
    if not isinstance(data.get("port", 587), int):
        raise ConfigError("alerts.yaml port must be an integer")


def validate_rubric(data: dict[str, Any]) -> None:
    """Validate the CARVER tier rules. An unknown or misspelled condition key
    (`min_efect` for `min_effect`, say) is rejected here: otherwise
    `_condition_met` would silently ignore it, so `{kev_listed: true, min_efect: 9}`
    would collapse to `{kev_listed: true}` and send every KEV item to the top tier."""
    tiers = data.get("tiers")
    if not isinstance(tiers, list) or not tiers:
        raise ConfigError("carver_rubric.yaml needs a non-empty 'tiers' list")
    for tier in tiers:
        name = tier.get("name")
        if not name:
            raise ConfigError("carver_rubric.yaml has a tier with no name")
        if "when" in tier and "when_any" in tier:
            raise ConfigError(f"Tier '{name}' has both 'when' and 'when_any'; use one")
        conds = tier["when_any"] if "when_any" in tier else [tier.get("when") or {}]
        if "when_any" in tier and not isinstance(tier["when_any"], list):
            raise ConfigError(f"Tier '{name}' when_any must be a list of conditions")
        for cond in conds:
            if not isinstance(cond, dict):
                raise ConfigError(f"Tier '{name}' has a non-mapping condition")
            unknown = set(cond) - _TIER_CONDITION_KEYS
            if unknown:
                raise ConfigError(
                    f"Tier '{name}' condition has unknown key(s) {sorted(unknown)}. "
                    f"Known keys: {sorted(_TIER_CONDITION_KEYS)}"
                )
            for key in ("min_criticality", "min_effect", "min_total"):
                if key in cond and not isinstance(cond[key], int):
                    raise ConfigError(f"Tier '{name}' {key} must be an integer")


def validate_criticality(data: dict[str, Any]) -> None:
    if data.get("score_point", "mid") not in {"low", "mid", "high"}:
        raise ConfigError("criticality.yaml score_point must be low, mid, or high")
    names = set()
    for cat in data.get("categories", []):
        for key in ("name", "criticality_low", "criticality_high", "recognizability",
                    "accessibility", "keywords"):
            if key not in cat:
                raise ConfigError(f"Category {cat.get('name', '?')} is missing '{key}'")
        # criticality_low/high and recognizability stay on the 1 to 10 role scale
        # (shared with non-CVE item scoring); the CARVER v2 scorer maps them to 1 to 5.
        if not 1 <= cat["criticality_low"] <= cat["criticality_high"] <= 10:
            raise ConfigError(f"Category {cat['name']} needs 1 <= low <= high <= 10")
        if not 1 <= cat["recognizability"] <= 10:
            raise ConfigError(f"Category {cat['name']} needs 1 <= recognizability <= 10")
        # accessibility is the CARVER v2 exposure value, already on the 1 to 5 scale.
        if not 1 <= cat["accessibility"] <= 5:
            raise ConfigError(f"Category {cat['name']} needs 1 <= accessibility <= 5")
        names.add(cat["name"])
    un = data.get("unclassified", {})
    for key in ("criticality", "recognizability"):
        if not 1 <= un.get(key, 0) <= 10:
            raise ConfigError(f"criticality.yaml unclassified needs 1 <= {key} <= 10")
    if not 1 <= un.get("accessibility", 0) <= 5:
        raise ConfigError("criticality.yaml unclassified needs 1 <= accessibility <= 5")
    for cve, cat_name in (data.get("overrides") or {}).items():
        if cat_name not in names:
            raise ConfigError(f"Override for {cve} names unknown category '{cat_name}'")


# The score tables in item_rubrics.yaml, as (section path, row-list key) pairs.
# Each row needs a name and an integer score in 1 to 10.
_ITEM_RUBRIC_TABLES = (
    ("vendor_breach", "role_extra"),
    ("vendor_breach", "data_sensitivity"),
    ("malware_campaign", "targets"),
    ("social_engineering", "functions"),
)


def _pos_int_1_10(x: Any) -> bool:
    # A YAML bool is an int subclass, so `score: true` would pass a bare int
    # check as 1; exclude it explicitly.
    return isinstance(x, int) and not isinstance(x, bool) and 1 <= x <= 10


# The non-CVE scoring tables that must be present and non-empty (a key typo like
# `target:` for `targets:` would otherwise validate and silently leave every
# item of that type unclassified). role_extra is optional, so it is not here.
_ITEM_RUBRIC_REQUIRED = (
    ("vendor_breach", "data_sensitivity"),
    ("malware_campaign", "targets"),
    ("social_engineering", "functions"),
)


def validate_item_rubrics(data: dict[str, Any], criticality_names: set[str]) -> None:
    """Validate the non-CVE role rubrics. `criticality_names` are the category
    names from criticality.yaml: a vendor_breach role_extra row must not reuse
    one, so the scorer's "item-only row, else criticality category" resolution is
    never ambiguous and the two files cannot drift into a silent name clash."""
    label = data.get("assumption_label")
    if not isinstance(label, str) or not label.strip():
        raise ConfigError("item_rubrics.yaml needs a non-empty assumption_label")
    for section, key in _ITEM_RUBRIC_REQUIRED:
        if not (data.get(section) or {}).get(key):
            raise ConfigError(f"item_rubrics.yaml needs a non-empty {section}.{key} table")
    for section, key in _ITEM_RUBRIC_TABLES:
        rows = (data.get(section) or {}).get(key) or []
        seen: set[str] = set()
        for row in rows:
            name = row.get("name")
            if not name:
                raise ConfigError(f"item_rubrics {section}.{key} has a row with no name")
            if name in seen:
                raise ConfigError(f"item_rubrics {section}.{key} repeats row '{name}'")
            seen.add(name)
            if not _pos_int_1_10(row.get("score")):
                raise ConfigError(f"item_rubrics {section}.{key} row '{name}' needs a score in 1 to 10")
    # Compare case-folded, matching how the scorer resolves a category, so a
    # case-variant role_extra row cannot pass here and then silently shadow a
    # criticality category at score time (role_extra is resolved first).
    crit_folded = {n.casefold() for n in criticality_names}
    for row in (data.get("vendor_breach") or {}).get("role_extra") or []:
        if row["name"].casefold() in crit_folded:
            raise ConfigError(
                f"item_rubrics vendor_breach.role_extra '{row['name']}' collides with a "
                f"criticality.yaml category; give the item-only row a distinct name"
            )


def load_criticality(config_dir: str | Path) -> dict[str, Any]:
    """Load and validate criticality.yaml on its own, without the rest of the
    config. Used by the triage stage, which needs the category table to build
    the prompt's category guide but not sources or the CARVER rubric."""
    data = _load_yaml(Path(config_dir) / "criticality.yaml")
    validate_criticality(data)
    return data


def load_item_rubrics(
    config_dir: str | Path, criticality: dict[str, Any]
) -> dict[str, Any]:
    """Load and validate config/item_rubrics.yaml, on its own. Kept OUT of
    load_config (like llm.yaml): the deterministic CVE stages never need it, and
    a typo while tuning the rubric must not fail the whole run at config load and
    lose the CVE report. The future non-CVE scoring stage calls this inside its
    own best-effort guard, as triage does."""
    data = _load_yaml(Path(config_dir) / "item_rubrics.yaml")
    validate_item_rubrics(data, {c["name"] for c in criticality.get("categories", [])})
    return data


def load_config(config_dir: str | Path = "config") -> Config:
    config_dir = Path(config_dir)
    sources = _load_yaml(config_dir / "sources.yaml")
    criticality = _load_yaml(config_dir / "criticality.yaml")
    rubric = _load_yaml(config_dir / "carver_rubric.yaml")
    validate_sources(sources)
    validate_criticality(criticality)
    validate_rubric(rubric)
    # alerts.yaml is optional: absent means alerting is off. It holds only
    # non-identifying settings; addresses and the password come from the
    # environment (see valid/alert.py), never from committed config.
    alerts_path = config_dir / "alerts.yaml"
    alerts = _load_yaml(alerts_path) if alerts_path.exists() else {}
    validate_alerts(alerts, {t["name"] for t in rubric.get("tiers", [])})
    return Config(sources=sources, criticality=criticality, rubric=rubric,
                  config_dir=config_dir, alerts=alerts)
