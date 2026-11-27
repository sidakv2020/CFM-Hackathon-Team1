"""Reports: terminal text, self-contained HTML dashboard, optional PNG charts."""

from __future__ import annotations

import datetime as _dt
import json
from pathlib import Path

from .analyzer import PHISHING_THRESHOLD, Analysis
from .simulator import LAYERS, PASSED, ConfigSimResult

# Validated categorical order (blue, orange, aqua, yellow, violet) for the five
# layers; "passed all layers" is a compromise, so it takes the critical status
# colour and always carries a label.
LAYER_COLORS_LIGHT = ["#257de0", "#f47230", "#00b894", "#f2a600", "#6a4ce2", "#dc3c3d"]
LAYER_COLORS_DARK = ["#338ced", "#e76624", "#00a888", "#d28e05", "#9887ef", "#dc3c3d"]
SERIES_LIGHT = ["#257de0", "#f47230", "#00b894"]


# ----------------------------------------------------------------- helpers
def pct(x: float, digits: int = 2) -> str:
    return f"{x * 100:.{digits}f}%"


def evaluate(analyses: list[Analysis], labels: dict[str, str]) -> dict:
    tp = fp = tn = fn = 0
    rows = []
    for a in analyses:
        truth = labels.get(a.email.name)
        pred = "phishing" if a.is_phishing else "genuine"
        if truth is None:
            continue
        ok = truth == pred
        if truth == "phishing":
            tp += ok
            fn += not ok
        else:
            tn += ok
            fp += not ok
        rows.append((a, truth, pred, ok))
    total = tp + tn + fp + fn
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn, "total": total,
        "correct": tp + tn,
        "accuracy": (tp + tn) / total if total else 0.0,
        "precision": tp / (tp + fp) if tp + fp else 0.0,
        "recall": tp / (tp + fn) if tp + fn else 0.0,
        "rows": rows,
    }


def bar(fraction: float, width: int = 40, char: str = "█") -> str:
    n = round(max(0.0, min(1.0, fraction)) * width)
    return char * n + "·" * (width - n)


# ------------------------------------------------------------ text output
def format_analysis(a: Analysis, verbose: bool = True) -> str:
    e = a.email
    lines = [
        f"┌─ {e.name}  |  {e.subject[:70]}",
        f"│ From     : {e.from_name} <{e.from_addr}>" + (f"   Reply-To: {e.reply_to}" if e.reply_to else ""),
        f"│ Auth     : SPF={e.auth.spf}  DKIM={e.auth.dkim}  DMARC={e.auth.dmarc}",
        f"│ Links    : {len(e.links)}   Attachments: "
        + (", ".join(f"{x.name} ({x.content_type})" for x in e.attachments) or "none"),
        f"│ RISK     : {a.score:3d}/100  [{bar(a.score / 100, 30)}]  {a.verdict}  ({a.risk_level})",
    ]
    if a.lookalike_of:
        lines.append(f"│ Domain similarity: {a.domain_similarity:.2f} to {a.lookalike_of}")
    if a.is_phishing:
        lines.append(f"│ Attack vector: {a.vector} (payload: {a.payload}),  "
                     f"red-flag visibility for users: {a.visibility:.2f}")
    if verbose:
        lines.append("│ Evidence:")
        for ev in sorted(a.evidence, key=lambda x: -x.points):
            lines.append(f"│   {ev.points:+4d}  {ev.rule:<28} {ev.detail}")
        lines.append("│ Advice:")
        for tip in a.advice:
            lines.append(f"│   • {tip}")
    lines.append("└" + "─" * 78)
    return "\n".join(lines)


def format_evaluation(ev: dict) -> str:
    out = ["", "CLASSIFICATION RESULTS (threshold: score >= %d = phishing)" % PHISHING_THRESHOLD,
           f"{'File':<14}{'Score':>6}  {'Predicted':<10}{'Actual':<10}  Result  Subject",
           "-" * 96]
    for a, truth, pred, ok in ev["rows"]:
        out.append(f"{a.email.name:<14}{a.score:>6}  {pred:<10}{truth:<10}  "
                   f"{'OK  ' if ok else 'MISS'}    {a.email.subject[:44]}")
    out += ["-" * 96,
            f"Correct: {ev['correct']}/{ev['total']}  accuracy={pct(ev['accuracy'], 1)}  "
            f"precision={pct(ev['precision'], 1)}  recall={pct(ev['recall'], 1)}",
            f"Confusion matrix: TP={ev['tp']} FN={ev['fn']} | FP={ev['fp']} TN={ev['tn']}",
            f"Core target (>= 18/20): {'MET' if ev['correct'] >= 18 else 'NOT MET'}"]
    return "\n".join(out)


def format_simulation(r: ConfigSimResult, per_email: bool = True) -> str:
    out = ["", f"SIMULATION: {r.config_name}  ({r.runs:,} runs x {len(r.emails)} phishing emails)",
           f"  training={r.config['user_training']['level']}  "
           f"AV={r.config['antivirus']['detection_rate']:.2f}  "
           f"segmentation={r.config['segmentation']['containment_rate']:.2f}"]
    if per_email:
        short = {"Email filter": "Filter", "User": "User", "Application control": "App ctrl",
                 "Antivirus": "Antivirus", "Segmentation": "Segment."}
        out.append(f"  {'Email':<14}{'Vector':<20}" + "".join(f"{short[l]:>12}" for l in LAYERS)
                   + f"{'PASS (MC)':>11}{'exact':>9}")
        for e in r.emails:
            out.append(f"  {e.file:<14}{e.vector:<20}"
                       + "".join(f"{e.stops[l] / e.runs:>12.2%}" for l in LAYERS)
                       + f"{e.pass_rate:>11.2%}{e.analytic_pass:>9.2%}")
    out.append("  Where attacks stop:")
    stops = r.stops
    for layer in LAYERS + [PASSED]:
        frac = stops[layer] / r.total_runs
        out.append(f"    {layer:<20} {bar(frac)} {frac:7.2%}")
    out.append(f"  => Chance an attack passes ALL layers: {pct(r.pass_rate, 3)} "
               f"(exact {pct(r.analytic_pass, 3)}); user reports: {r.reported:,}")
    return "\n".join(out)


def format_comparison(results: list[ConfigSimResult]) -> str:
    out = ["", "CONFIGURATION COMPARISON - chance an attack passes all layers"]
    head = f"  {'Email':<14}{'Vector':<20}" + "".join(f"{r.config_name[:22]:>24}" for r in results)
    out += [head, "  " + "-" * (len(head) - 2)]
    for i, e in enumerate(results[0].emails):
        out.append(f"  {e.file:<14}{e.vector:<20}"
                   + "".join(f"{r.emails[i].pass_rate:>24.2%}" for r in results))
    out.append("  " + "-" * (len(head) - 2))
    out.append(f"  {'ALL PHISHING':<34}" + "".join(f"{r.pass_rate:>24.3%}" for r in results))
    base = results[0].pass_rate
    for r in results[1:]:
        if r.pass_rate > 0:
            out.append(f"  {r.config_name}: {base / r.pass_rate:.1f}x fewer successful attacks than "
                       f"{results[0].config_name} ({pct(base, 2)} -> {pct(r.pass_rate, 2)}); "
                       f"per 1,000 phishing emails: {base * 1000:.1f} -> {r.pass_rate * 1000:.1f} compromises")
    return "\n".join(out)


# ------------------------------------------------------------ HTML report
def _survivors(r: ConfigSimResult) -> list[float]:
    """Share of attacks still active before layer 1 and after each layer."""
    total, stops, alive, out = r.total_runs, r.stops, r.total_runs, [1.0]
    for layer in LAYERS:
        alive -= stops[layer]
        out.append(alive / total)
    return out


def _analysis_json(a: Analysis, truth: str | None) -> dict:
    e = a.email
    d = a.to_dict()
    d.update({
        "truth": truth,
        "predicted": "phishing" if a.is_phishing else "genuine",
        "reply_to": e.reply_to, "return_path": e.return_path,
        "auth": {"spf": e.auth.spf, "dkim": e.auth.dkim, "dmarc": e.auth.dmarc},
        "links": [{"href": l.href, "text": l.text} for l in e.links],
        "attachments": [{"name": x.name, "type": x.content_type} for x in e.attachments],
        "body": e.text[:1500],
    })
    return d


def build_report_data(analyses: list[Analysis], labels: dict[str, str],
                      results: list[ConfigSimResult]) -> dict:
    ev = evaluate(analyses, labels)
    return {
        "generated": _dt.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "threshold": PHISHING_THRESHOLD,
        "layers": LAYERS, "passed": PASSED,
        "evaluation": {k: v for k, v in ev.items() if k != "rows"},
        "emails": [_analysis_json(a, labels.get(a.email.name)) for a in analyses],
        "configs": [{
            "name": r.config_name,
            "description": r.config.get("description", ""),
            "training": r.config["user_training"]["level"],
            "runs": r.runs,
            "pass_rate": r.pass_rate,
            "analytic": r.analytic_pass,
            "reported": r.reported,
            "stops": r.stops,
            "survivors": _survivors(r),
            "by_vector": r.by_vector(),
            "emails": [{
                "file": e.file, "subject": e.subject, "vector": e.vector, "score": e.score,
                "pass_rate": e.pass_rate, "analytic": e.analytic_pass, "ci95": e.ci95,
                "stops": e.stops, "filter_rules": e.filter_rule_stops,
                "steps": [{"layer": s.layer, "applies": s.applies, "stop": s.stop_prob,
                           "reason": s.reason} for s in e.steps],
            } for e in r.emails],
        } for r in results],
    }


def html_report(data: dict) -> str:
    payload = json.dumps(data).replace("</", "<\\/")
    tpl = (Path(__file__).parent / "templates" / "dashboard.html").read_text(encoding="utf-8")
    return tpl.replace("/*__DATA__*/null", payload)


# ------------------------------------------------------------- PNG charts
def png_charts(results: list[ConfigSimResult], out_dir: Path) -> list[Path]:
    """Static charts for slides (needs matplotlib; skipped if missing)."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return []
    out_dir.mkdir(parents=True, exist_ok=True)
    files = []
    plt.rcParams.update({"font.family": "sans-serif", "font.size": 10,
                         "axes.spines.top": False, "axes.spines.right": False,
                         "axes.edgecolor": "#c2c2c2", "axes.labelcolor": "#666666",
                         "xtick.color": "#666666", "ytick.color": "#666666"})

    # 1. Where attacks stop (100% horizontal segmented bars)
    fig, ax = plt.subplots(figsize=(10, 1.2 + 0.9 * len(results)))
    names = [r.config_name for r in results][::-1]
    for row, r in enumerate(results[::-1]):
        left = 0.0
        for i, layer in enumerate(LAYERS + [PASSED]):
            w = r.stops[layer] / r.total_runs
            if w <= 0:
                continue
            ax.barh(row, w, left=left, height=0.5, color=LAYER_COLORS_LIGHT[i],
                    edgecolor="white", linewidth=2, label=layer if row == 0 else None)
            if w > 0.045:
                ink = "#0b0b0b" if LAYER_COLORS_LIGHT[i] == "#f2a600" else "white"
                ax.text(left + 0.008, row, f"{w:.0%}" if w >= 0.1 else f"{w:.1%}",
                        va="center", ha="left", color=ink, fontsize=9, fontweight="bold")
            left += w
    ax.set_yticks(range(len(names)), names)
    ax.set_xlim(0, 1)
    ax.xaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
    ax.set_title("Where attacks stop (share of all simulated attacks)", loc="left",
                 color="#191919", fontsize=12)
    ax.legend(ncol=6, loc="upper center", bbox_to_anchor=(0.5, -0.25), frameon=False, fontsize=9)
    fig.tight_layout()
    p = out_dir / "where_attacks_stop.png"
    fig.savefig(p, dpi=160)
    plt.close(fig)
    files.append(p)

    # 2. Attacks still active after each layer
    fig, ax = plt.subplots(figsize=(9, 4.2))
    xs = ["Delivered"] + [f"after\n{l}" for l in LAYERS]
    for i, r in enumerate(results):
        ys = _survivors(r)
        ax.plot(range(len(xs)), ys, color=SERIES_LIGHT[i % 3], lw=2, marker="o", ms=5,
                label=r.config_name)
        ax.annotate(f"{ys[-1]:.2%}", (len(xs) - 1, ys[-1]), textcoords="offset points",
                    xytext=(8, 0), va="center", color="#191919", fontsize=9)
    ax.set_yscale("log")
    ax.set_xticks(range(len(xs)), xs, fontsize=8)
    ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0, decimals=1))
    ax.grid(axis="y", color="#e7e7e7", lw=1)
    ax.set_title("Attacks still active after each layer (log scale)", loc="left",
                 color="#191919", fontsize=12)
    ax.legend(frameon=False)
    fig.tight_layout()
    p = out_dir / "attack_funnel.png"
    fig.savefig(p, dpi=160)
    plt.close(fig)
    files.append(p)

    # 3. Per-email pass-through, grouped bars
    emails = results[0].emails
    order = sorted(range(len(emails)), key=lambda i: results[0].emails[i].pass_rate)
    fig, ax = plt.subplots(figsize=(9, 0.45 * len(emails) + 1.2))
    h = 0.7 / len(results)
    ax.set_axisbelow(True)
    for j, r in enumerate(results):       # first config on top within each group
        ax.barh([k + (len(results) - 1 - j) * h for k in range(len(order))],
                [r.emails[i].pass_rate for i in order],
                height=h * 0.85, color=SERIES_LIGHT[j % 3], label=r.config_name)
    ax.set_yticks([k + h * (len(results) - 1) / 2 for k in range(len(order))],
                  [f"{emails[i].file}  ({emails[i].vector})" for i in order], fontsize=8)
    ax.xaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
    ax.grid(axis="x", color="#e7e7e7", lw=1)
    ax.set_title("Chance each phishing email passes all layers", loc="left",
                 color="#191919", fontsize=12)
    ax.legend(frameon=False, loc="lower right")
    fig.tight_layout()
    p = out_dir / "per_email_pass_through.png"
    fig.savefig(p, dpi=160)
    plt.close(fig)
    files.append(p)
    return files


def write_json(data: dict, path: Path) -> None:
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
