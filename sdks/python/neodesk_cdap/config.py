"""Bridge config keys the formats standard renamed: a duration names its
unit, so *_sec is *_seconds. A config that still has an old key is
refused, not read with a default in its place."""

from __future__ import annotations

from typing import Any

RENAMED_KEYS = {
    "heartbeat_sec": "heartbeat_seconds",
    "timeout_sec": "timeout_seconds",
    "poll_interval_sec": "poll_interval_seconds",
    "reconnect_sec": "reconnect_seconds",
}


def renamed_key(cfg: Any) -> str | None:
    """The first old key of cfg at any depth as a message that names the
    new key, None when it has none."""
    if isinstance(cfg, dict):
        for key, value in cfg.items():
            if key in RENAMED_KEYS:
                return f"{key} is now named {RENAMED_KEYS[key]}"
            found = renamed_key(value)
            if found:
                return found
    elif isinstance(cfg, list):
        for value in cfg:
            found = renamed_key(value)
            if found:
                return found
    return None
