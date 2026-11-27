"""Monte Carlo simulation of layered defenses.

For every phishing email the attack is replayed ``runs`` times (default
10,000).  In each run the attack meets the layers in order and each layer
that applies to the attack gets one random chance to stop it:

    1. Email filter          all vectors
    2. User                  all vectors (clicks / opens / complies?)
    3. Application control   malware only (is the payload allowed to run?)
    4. Antivirus             malware only
    5. Segmentation          malware and credential theft (lateral movement)

An attack that is not stopped by any layer "passes all layers"
(compromise).  The exact pass-through probability is the product of the
per-layer pass probabilities; it is also computed analytically so the Monte
Carlo estimate can be checked.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field

from .analyzer import Analysis

LAYERS = ["Email filter", "User", "Application control", "Antivirus", "Segmentation"]
PASSED = "Passed all layers"

MALWARE_VECTORS = {"malware_attachment", "malware_link"}

# Inner payload assumed for an archive whose contents are not described
ARCHIVE_INNER = "executable"


@dataclass
class LayerStep:
    layer: str
    applies: bool
    stop_prob: float
    reason: str
    sub_rules: list[tuple[str, float]] = field(default_factory=list)  # filter only


@dataclass
class EmailSimResult:
    file: str
    subject: str
    vector: str
    payload: str
    score: int
    runs: int
    steps: list[LayerStep]
    stops: dict[str, int]
    filter_rule_stops: dict[str, int]
    reported: int

    @property
    def passed(self) -> int:
        return self.stops[PASSED]

    @property
    def pass_rate(self) -> float:
        return self.passed / self.runs

    @property
    def analytic_pass(self) -> float:
        return math.prod(1 - s.stop_prob for s in self.steps if s.applies)

    @property
    def ci95(self) -> float:
        p = self.pass_rate
        return 1.96 * math.sqrt(p * (1 - p) / self.runs)


@dataclass
class ConfigSimResult:
    config_name: str
    config: dict
    runs: int
    emails: list[EmailSimResult]

    @property
    def total_runs(self) -> int:
        return self.runs * len(self.emails)

    @property
    def stops(self) -> dict[str, int]:
        out = {k: 0 for k in LAYERS + [PASSED]}
        for e in self.emails:
            for k, v in e.stops.items():
                out[k] += v
        return out

    @property
    def pass_rate(self) -> float:
        return self.stops[PASSED] / self.total_runs if self.total_runs else 0.0

    @property
    def analytic_pass(self) -> float:
        return sum(e.analytic_pass for e in self.emails) / len(self.emails) if self.emails else 0.0

    @property
    def reported(self) -> int:
        return sum(e.reported for e in self.emails)

    def by_vector(self) -> dict[str, float]:
        groups: dict[str, list[float]] = {}
        for e in self.emails:
            groups.setdefault(e.vector, []).append(e.pass_rate)
        return {k: sum(v) / len(v) for k, v in groups.items()}


# --------------------------------------------------------------------------
def build_steps(a: Analysis, cfg: dict) -> list[LayerStep]:
    """Per-layer stop probabilities for one email under one configuration."""
    e = a.email
    steps: list[LayerStep] = []
    payload = ARCHIVE_INNER if a.payload == "archive" else a.payload
    is_malware = a.vector in MALWARE_VECTORS

    # 1. Email filter -----------------------------------------------------
    f = cfg["email_filter"]
    rules: list[tuple[str, float]] = []
    if f["enabled"]:
        if f["reject_dmarc_fail"] and e.auth.dmarc == "fail":
            rules.append(("DMARC reject", f["dmarc_enforcement_rate"]))
        if f["quarantine_spf_fail"] and e.auth.spf in ("fail", "softfail"):
            rules.append(("SPF quarantine", f["spf_fail_catch_rate"]))
        blocked = set(f["blocked_extensions"])
        for att in e.attachments:
            exts = set(att.extensions)
            if exts & blocked or (a.payload == "archive" and f["scan_inside_archives"]
                                  and ".exe" in blocked):
                rules.append((f"Blocked attachment {att.name}", 1.0))
                break
        if e.links and f["url_reputation_catch_rate"] > 0:
            rules.append(("URL reputation", f["url_reputation_catch_rate"]))
        if a.score >= f["content_score_threshold"]:
            rules.append((f"Content score >= {f['content_score_threshold']}", f["content_catch_rate"]))
    p_filter = 1 - math.prod(1 - p for _, p in rules)
    steps.append(LayerStep("Email filter", f["enabled"], p_filter,
                           ", ".join(n for n, _ in rules) or "no filter rule matches", rules))

    # 2. User ---------------------------------------------------------------
    u = cfg["user_training"]
    vis = a.visibility
    p_engage = u["click_rate"] * (1 + (0.5 - vis) * 2 * u["cue_sensitivity"])
    p_engage = min(0.95, max(0.002, p_engage))
    action = {"credential": "enters credentials", "bec": "complies with the request",
              "malware_attachment": "opens the attachment",
              "malware_link": "downloads and runs the file"}.get(a.vector, "engages")
    steps.append(LayerStep("User", True, 1 - p_engage,
                           f"training={u['level']}, red-flag visibility={vis:.2f}, "
                           f"P(user {action})={p_engage:.3f}"))

    # 3. Application control ---------------------------------------------
    ac = cfg["application_control"]
    flag = {"executable": "block_executables", "script": "block_scripts",
            "macro": "block_macros", "container": "block_containers"}.get(payload)
    applies = bool(ac["enabled"] and is_malware)
    p_ac = ac["block_rate"] if applies and flag and ac.get(flag) else 0.0
    steps.append(LayerStep("Application control", applies, p_ac,
                           "not applicable (no code runs)" if not is_malware else
                           f"{payload} payload, {flag}={ac.get(flag)}"))

    # 4. Antivirus ----------------------------------------------------------
    av = cfg["antivirus"]
    applies = bool(av["enabled"] and is_malware)
    mod = av.get("payload_modifiers", {}).get(a.payload, 1.0)
    p_av = min(1.0, av["detection_rate"] * mod) if applies else 0.0
    steps.append(LayerStep("Antivirus", applies, p_av,
                           "not applicable (no file executed)" if not is_malware else
                           f"detection {av['detection_rate']:.2f} x {mod:.2f} ({a.payload})"))

    # 5. Segmentation ------------------------------------------------------
    sg = cfg["segmentation"]
    applies = bool(sg["enabled"] and (is_malware or a.vector == "credential"))
    steps.append(LayerStep("Segmentation", applies,
                           sg["containment_rate"] if applies else 0.0,
                           "not applicable (fraud needs no network access)" if a.vector == "bec"
                           else f"containment {sg['containment_rate']:.2f}"))
    return steps


def simulate_email(a: Analysis, cfg: dict, runs: int = 10_000,
                   rng: random.Random | None = None) -> EmailSimResult:
    rng = rng or random.Random()
    steps = build_steps(a, cfg)
    stops = {k: 0 for k in LAYERS + [PASSED]}
    filter_stops: dict[str, int] = {}
    report_rate = cfg["user_training"]["report_rate"]
    reported = 0
    rand = rng.random

    for _ in range(runs):
        for step in steps:
            if not step.applies:
                continue
            if step.sub_rules:            # email filter: which rule caught it?
                caught = next((n for n, p in step.sub_rules if rand() < p), None)
                if caught:
                    stops[step.layer] += 1
                    filter_stops[caught] = filter_stops.get(caught, 0) + 1
                    break
                continue
            if rand() < step.stop_prob:
                stops[step.layer] += 1
                if step.layer == "User" and rand() < report_rate:
                    reported += 1
                break
        else:
            stops[PASSED] += 1

    return EmailSimResult(a.email.name, a.email.subject, a.vector, a.payload, a.score,
                          runs, steps, stops, filter_stops, reported)


def simulate(analyses: list[Analysis], cfg: dict, runs: int = 10_000,
             seed: int | None = 42) -> ConfigSimResult:
    """Simulate every email in ``analyses`` (caller passes phishing only)."""
    rng = random.Random(seed)
    results = [simulate_email(a, cfg, runs, rng) for a in analyses]
    return ConfigSimResult(cfg.get("name", "config"), cfg, runs, results)
