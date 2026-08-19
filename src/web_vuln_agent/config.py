"""Lightweight runtime configuration and .env loader."""

from __future__ import annotations

import os
from pathlib import Path


def load_dotenv_file(env_path: Path | None = None, *, override: bool = False) -> dict[str, str]:
    """Load KEY=VALUE pairs from a local .env file into os.environ.

    Existing shell environment variables take precedence unless override=True.
    """
    path = env_path or Path.cwd() / ".env"
    if not path.is_file():
        return {}

    loaded: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if not key or not value:
            continue
        if override or key not in os.environ or not os.environ[key]:
            os.environ[key] = value
            loaded[key] = value
    return loaded
