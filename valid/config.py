"""Load the YAML configuration files."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

VALID_SOURCE_TYPES = {"rss", "kev"}


class ConfigError(ValueError):
    pass


@dataclass
class Config:
    sources: dict[str, Any]
    criticality: dict[str, Any]
    rubric: dict[str, Any]
    config_dir: Path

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
        data = yaml.safe_load(fh) or {}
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


def validate_criticality(data: dict[str, Any]) -> None:
    if data.get("score_point", "mid") not in {"low", "mid", "high"}:
        raise ConfigError("criticality.yaml score_point must be low, mid, or high")
    names = set()
    for cat in data.get("categories", []):
        for key in ("name", "criticality_low", "criticality_high", "recognizability", "keywords"):
            if key not in cat:
                raise ConfigError(f"Category {cat.get('name', '?')} is missing '{key}'")
        if not 1 <= cat["criticality_low"] <= cat["criticality_high"] <= 10:
            raise ConfigError(f"Category {cat['name']} needs 1 <= low <= high <= 10")
        names.add(cat["name"])
    for cve, cat_name in (data.get("overrides") or {}).items():
        if cat_name not in names:
            raise ConfigError(f"Override for {cve} names unknown category '{cat_name}'")


def load_config(config_dir: str | Path = "config") -> Config:
    config_dir = Path(config_dir)
    sources = _load_yaml(config_dir / "sources.yaml")
    criticality = _load_yaml(config_dir / "criticality.yaml")
    rubric = _load_yaml(config_dir / "carver_rubric.yaml")
    validate_sources(sources)
    validate_criticality(criticality)
    return Config(sources=sources, criticality=criticality, rubric=rubric, config_dir=config_dir)
