"""Load frozen prompt text from config/prompts.

Prompts live in files, not code, so the owner can tune them without a code
change, and so the client can cache a stable system prompt. Kept out of the
deterministic pipeline's config loader: read only when model work runs.
"""

from __future__ import annotations

from pathlib import Path

from ..config import ConfigError


def load_prompt(name: str, config_dir: str | Path = "config") -> str:
    path = Path(config_dir) / "prompts" / f"{name}.md"
    if not path.exists():
        raise ConfigError(f"Missing prompt file: {path}")
    return path.read_text(encoding="utf-8").strip()
