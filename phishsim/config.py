"""Layer configuration: loading, defaults and validation.

A configuration is a JSON file describing five defense layers::

    email_filter         gateway rules (DMARC/SPF enforcement, blocked
                         extensions, URL reputation, content score threshold)
    user_training        training level (none / basic / advanced) or explicit
                         click / report rates
    application_control  allow-listing: blocks executables, scripts, macros...
    antivirus            endpoint detection rate
    segmentation         chance that network segmentation contains an intruder

Any field left out takes the default below, so a minimal file can be just
``{"name": "x", "user_training": {"level": "advanced"}}``.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

# Click/compliance probability for an *average* phishing lure, and how
# strongly the user reacts to visible red flags (0 = ignores them, 1 = always
# notices).  Values are rounded from public phishing-simulation benchmarks
# (untrained baseline ~30 %, falling to ~5 % after sustained training) and
# are meant to be edited.
TRAINING_LEVELS = {
    "none":     {"click_rate": 0.30, "cue_sensitivity": 0.30, "report_rate": 0.05},
    "basic":    {"click_rate": 0.15, "cue_sensitivity": 0.60, "report_rate": 0.25},
    "advanced": {"click_rate": 0.05, "cue_sensitivity": 0.85, "report_rate": 0.60},
}

DEFAULTS = {
    "name": "Unnamed configuration",
    "description": "",
    "organisation": {"name": "", "domains": []},
    "email_filter": {
        "enabled": True,
        "reject_dmarc_fail": True,
        "dmarc_enforcement_rate": 0.70,   # share of spoofed domains with p=reject/quarantine
        "quarantine_spf_fail": True,
        "spf_fail_catch_rate": 0.50,
        "blocked_extensions": [".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".vbs", ".js"],
        "scan_inside_archives": False,
        "url_reputation_catch_rate": 0.30,   # new phishing domains are rarely listed yet
        "content_score_threshold": 70,       # gateway's own score threshold
        "content_catch_rate": 0.50,
    },
    "user_training": {"level": "none"},
    "application_control": {
        "enabled": True,
        "block_executables": True,
        "block_scripts": False,
        "block_macros": False,
        "block_containers": False,
        "block_rate": 0.95,
    },
    "antivirus": {
        "enabled": True,
        "detection_rate": 0.60,
        # multiplier per payload type (scripts/macros are easier to obfuscate)
        "payload_modifiers": {"executable": 1.0, "script": 0.8, "macro": 0.75,
                              "container": 0.7, "archive": 0.6},
    },
    "segmentation": {"enabled": True, "containment_rate": 0.40},
}


class ConfigError(ValueError):
    pass


def _merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def _check_prob(cfg: dict, path: str) -> None:
    node = cfg
    *parents, leaf = path.split(".")
    for p in parents:
        node = node[p]
    v = node.get(leaf)
    if v is None:
        return
    if not isinstance(v, (int, float)) or not 0 <= v <= 1:
        raise ConfigError(f"{path} must be a probability between 0 and 1 (got {v!r})")


def resolve(raw: dict) -> dict:
    cfg = _merge(DEFAULTS, raw)
    ut = cfg["user_training"]
    level = str(ut.get("level", "none")).lower()
    if level not in TRAINING_LEVELS:
        raise ConfigError(f"user_training.level must be one of {sorted(TRAINING_LEVELS)}")
    for k, v in TRAINING_LEVELS[level].items():
        ut.setdefault(k, v)
        if ut[k] is None:
            ut[k] = v
    ut["level"] = level
    for p in ["email_filter.dmarc_enforcement_rate", "email_filter.spf_fail_catch_rate",
              "email_filter.url_reputation_catch_rate", "email_filter.content_catch_rate",
              "user_training.click_rate", "user_training.cue_sensitivity",
              "user_training.report_rate", "application_control.block_rate",
              "antivirus.detection_rate", "segmentation.containment_rate"]:
        _check_prob(cfg, p)
    cfg["email_filter"]["blocked_extensions"] = [
        x.lower() if x.startswith(".") else "." + x.lower()
        for x in cfg["email_filter"]["blocked_extensions"]]
    return cfg


def load_config(path: str | Path) -> dict:
    path = Path(path)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{path}: invalid JSON ({exc})") from exc
    cfg = resolve(raw)
    cfg["_path"] = str(path)
    return cfg
