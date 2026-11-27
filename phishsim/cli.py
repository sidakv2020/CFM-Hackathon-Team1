"""Command line interface.

    python -m phishsim analyze   data/emails/email_01.eml      # risk score, evidence, advice
    python -m phishsim evaluate                                # accuracy on the 20 test emails
    python -m phishsim simulate  -c data/configs/trained.json  # Monte Carlo for one config
    python -m phishsim compare                                 # untrained vs trained
    python -m phishsim report                                  # HTML dashboard + PNG + JSON
    python -m phishsim quiz                                    # awareness quiz
    python -m phishsim similarity paypa1.com rnicrosoft.com    # domain similarity score
    python -m phishsim spamassassin                            # side-by-side with SpamAssassin
    python -m phishsim demo                                    # everything, for the presentation
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import webbrowser
from pathlib import Path

from . import report, spamassassin
from .analyzer import Analyzer, Analysis
from .config import ConfigError, load_config
from .domains import DEFAULT_BRANDS, lookalike_check
from .parser import parse_email_file
from .quiz import run_quiz
from .simulator import simulate

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
DEFAULT_EMAILS = DATA / "emails"
DEFAULT_LABELS = DATA / "labels.csv"
DEFAULT_CONFIGS = [DATA / "configs" / "untrained.json", DATA / "configs" / "trained.json"]
DEFAULT_OUT = ROOT / "reports"
GOPHISH_DIR = ROOT / "gophish-v0.12.1-linux-64bit"


# ---------------------------------------------------------------- helpers
def email_files(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            files += sorted(x for x in p.iterdir() if x.suffix.lower() in (".eml", ".txt", ".msg"))
        elif p.exists():
            files.append(p)
        else:
            raise SystemExit(f"error: {p} not found")
    if not files:
        raise SystemExit("error: no email files found")
    return files


def load_labels(path: Path | None) -> dict[str, str]:
    if not path or not Path(path).exists():
        return {}
    with open(path, newline="", encoding="utf-8") as fh:
        return {r["file"].strip(): r["label"].strip().lower() for r in csv.DictReader(fh)}


def make_analyzer(cfg: dict | None) -> Analyzer:
    org = (cfg or {}).get("organisation", {})
    return Analyzer(org.get("domains", []), org.get("name", ""))


def load_configs(paths: list[str] | None) -> list[dict]:
    try:
        return [load_config(p) for p in (paths or DEFAULT_CONFIGS)]
    except (ConfigError, OSError) as exc:
        raise SystemExit(f"error: {exc}")


def analyze_all(files: list[Path], analyzer: Analyzer) -> list[Analysis]:
    return [analyzer.analyze(parse_email_file(f)) for f in files]


def phishing_only(analyses: list[Analysis], labels: dict[str, str], use_labels: bool) -> list[Analysis]:
    """Emails to simulate: ground-truth phishing if labels are given, else detected phishing."""
    if use_labels and labels:
        return [a for a in analyses if labels.get(a.email.name) == "phishing"]
    return [a for a in analyses if a.is_phishing]


# --------------------------------------------------------------- commands
def cmd_analyze(args) -> int:
    cfg = load_configs([args.config])[0] if args.config else load_configs(None)[0]
    analyses = analyze_all(email_files(args.paths), make_analyzer(cfg))
    if args.json:
        print(json.dumps([a.to_dict() for a in analyses], indent=2))
    else:
        for a in analyses:
            print(report.format_analysis(a, verbose=not args.brief))
    return 0


def cmd_evaluate(args) -> int:
    cfg = load_configs(None)[0]
    analyses = analyze_all(email_files([args.emails]), make_analyzer(cfg))
    labels = load_labels(Path(args.labels))
    if not labels:
        raise SystemExit(f"error: no labels in {args.labels}")
    ev = report.evaluate(analyses, labels)
    print(report.format_evaluation(ev))
    return 0 if ev["correct"] >= 18 else 1


def _simulate_configs(args, cfgs: list[dict]):
    analyses = analyze_all(email_files([args.emails]), make_analyzer(cfgs[0]))
    labels = load_labels(Path(args.labels))
    phish = phishing_only(analyses, labels, not args.detected)
    if not phish:
        raise SystemExit("error: no phishing emails to simulate")
    results = [simulate(phish, c, runs=args.runs, seed=args.seed) for c in cfgs]
    return analyses, labels, results


def cmd_simulate(args) -> int:
    cfgs = load_configs([args.config] if args.config else None)
    _, _, results = _simulate_configs(args, cfgs[:1])
    print(report.format_simulation(results[0], per_email=not args.brief))
    return 0


def cmd_compare(args) -> int:
    cfgs = load_configs(args.configs)
    if len(cfgs) < 2:
        raise SystemExit("error: give at least two configurations")
    _, _, results = _simulate_configs(args, cfgs)
    for r in results:
        print(report.format_simulation(r, per_email=False))
    print(report.format_comparison(results))
    return 0


def cmd_report(args) -> int:
    cfgs = load_configs(args.configs)
    analyses, labels, results = _simulate_configs(args, cfgs)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    data = report.build_report_data(analyses, labels, results)
    if getattr(args, "spamassassin", False):
        if spamassassin.available():
            print("Scoring emails with SpamAssassin (local tests only)...")
            data["spamassassin"] = {"threshold": spamassassin.SA_THRESHOLD,
                                    "scores": _sa_scores(email_files([args.emails]))}
        else:
            print("SpamAssassin not installed - comparison column skipped")
    html_path = out / "dashboard.html"
    html_path.write_text(report.html_report(data), encoding="utf-8")
    report.write_json(data, out / "results.json")
    pngs = [] if args.no_png else report.png_charts(results, out / "charts")
    print(f"Dashboard : {html_path}")
    print(f"JSON      : {out / 'results.json'}")
    for p in pngs:
        print(f"Chart     : {p}")
    if not pngs and not args.no_png:
        print("(matplotlib not installed - PNG charts skipped; the HTML dashboard has its own charts)")
    if args.open:
        webbrowser.open(html_path.resolve().as_uri())
    return 0


def cmd_quiz(args) -> int:
    cfg = load_configs(None)[0]
    analyses = analyze_all(email_files([args.emails]), make_analyzer(cfg))
    labels = load_labels(Path(args.labels))
    run_quiz(analyses, labels, n=args.n, seed=args.seed)
    return 0


def cmd_similarity(args) -> int:
    cfg = load_configs(None)[0]
    brands = cfg["organisation"]["domains"] + DEFAULT_BRANDS
    print(f"{'Domain':<34}{'Score':>7}  {'Imitates':<20}Technique")
    for d in args.domains:
        r = lookalike_check(d, brands)
        print(f"{d:<34}{r.score:>7.2f}  {r.brand or '-':<20}{r.technique or 'no imitation found'}")
    return 0


def cmd_spamassassin(args) -> int:
    if not spamassassin.available():
        print("SpamAssassin is not installed. Install it to compare, e.g.:\n"
              "  sudo apt install spamassassin      (Debian/Ubuntu)\n"
              "then run:  python -m phishsim spamassassin")
        return 2
    cfg = load_configs(None)[0]
    files = email_files([args.emails])
    labels = load_labels(Path(args.labels))
    analyzer = make_analyzer(cfg)
    sa_ok = ps_ok = 0
    print(f"{'File':<14}{'Actual':<10}{'PhishSim':>9}{'SA score':>10}  SA rules")
    for f in files:
        a = analyzer.analyze(parse_email_file(f))
        s, rules = spamassassin.score_file(f)
        truth = labels.get(f.name, "?")
        sa_pred = "phishing" if s is not None and s >= spamassassin.SA_THRESHOLD else "genuine"
        sa_ok += sa_pred == truth
        ps_ok += ("phishing" if a.is_phishing else "genuine") == truth
        print(f"{f.name:<14}{truth:<10}{a.score:>9}{(f'{s:.1f}' if s is not None else 'n/a'):>10}  "
              + ",".join(rules[:6]))
    print(f"\nCorrect: PhishSim {ps_ok}/{len(files)}  |  SpamAssassin (>= {spamassassin.SA_THRESHOLD}) {sa_ok}/{len(files)}")
    print("SpamAssassin scores each email; only PhishSim then models how the defense layers combine.")
    return 0


def _sa_scores(files: list[Path]) -> dict:
    out = {}
    for f in files:
        s, rules = spamassassin.score_file(f)
        out[f.name] = {"score": s, "rules": rules}
    return out


# ---------------------------------------------------------------- GoPhish
def _api(args):
    from .gophish import GoPhishAPI
    from .gophish import api_key_from_db
    key = args.api_key or os.environ.get("GOPHISH_API_KEY") or api_key_from_db(Path(args.db))
    if not key:
        raise SystemExit("error: give --api-key or set GOPHISH_API_KEY "
                         "(GoPhish admin UI -> Account Settings -> API Key)")
    if not (args.api_key or os.environ.get("GOPHISH_API_KEY")):
        print(f"(using the admin API key from {args.db})")
    return GoPhishAPI(key, args.url)


def cmd_gophish_sink(args) -> int:
    from .gophish import smtp_sink
    cfg = load_configs(None)[0]
    analyzer = make_analyzer(cfg)
    print(f"PhishSim SMTP sink listening on {args.host}:{args.port} (receive-only, nothing is delivered)")
    print(f"Saving campaign emails to {Path(args.out).resolve()}")
    print("GoPhish Sending Profile -> Host: "
          f"{args.host}:{args.port}, no username/password. Ctrl+C to stop.\n")

    def on_message(path, frm, rcpt):
        a = analyzer.analyze(parse_email_file(path))
        print(f"[captured] {path.name}  to={','.join(rcpt)}  score={a.score}  {a.verdict}"
              f"  vector={a.vector}  visibility={a.visibility:.2f}")
        for link in a.email.links[:3]:
            print(f"           tracked link: {link.href}")

    n = smtp_sink(args.host, args.port, args.out, on_message, args.max)
    print(f"\nStopped. {n or 'All'} message(s) captured in {args.out}. "
          f"Triage them with:  python3 -m phishsim analyze {args.out}")
    return 0


def cmd_gophish_provision(args) -> int:
    from .gophish import provision_lab
    print(f"Provisioning GoPhish lab objects at {args.url} (sending profile -> {args.sink})")
    try:
        res = provision_lab(_api(args), sink=args.sink, phish_url=args.phish_url, launch=args.launch)
    except RuntimeError as exc:
        raise SystemExit(f"error: {exc}")
    if not args.launch:
        print("\nNext: start the sink (python3 -m phishsim gophish sink), then launch a campaign in the "
              "GoPhish UI with these objects, or rerun with --launch.")
    elif res["campaign"]:
        print("\nEmails go to the PhishSim sink only. Open a captured email's link to record a click; "
              f"then: python3 -m phishsim gophish calibrate --campaign {res['campaign'].get('id')}")
    return 0


def cmd_gophish_campaigns(args) -> int:
    from .gophish import wilson
    try:
        camps = _api(args).campaign_summaries()
    except RuntimeError as exc:
        raise SystemExit(f"error: {exc}")
    if not camps:
        print("No campaigns yet. Create one in the GoPhish admin UI first.")
        return 0
    print(f"{'ID':>4}  {'Name':<30}{'Status':<14}{'Sent':>6}{'Clicked':>9}{'Submitted':>11}{'Reported':>10}  Click 95% CI")
    for c in camps:
        st = c.get("stats", {})
        sent, clk = st.get("sent", 0), st.get("clicked", 0)
        lo, hi = wilson(clk, sent)
        print(f"{c['id']:>4}  {c['name'][:29]:<30}{c.get('status', ''):<14}{sent:>6}{clk:>9}"
              f"{st.get('submitted_data', 0):>11}{st.get('email_reported', 0):>10}  {lo:.0%}-{hi:.0%}")
    return 0


def cmd_gophish_calibrate(args) -> int:
    from .gophish import calibrate, load_results_csv
    try:
        if args.csv:
            stats = load_results_csv(args.csv)
        elif args.campaign is not None:
            stats = _api(args).campaign_stats(args.campaign)
        else:
            raise SystemExit("error: give --campaign ID (API) or --csv results.csv (GoPhish export)")
    except (RuntimeError, ValueError, OSError) as exc:
        raise SystemExit(f"error: {exc}")
    base = load_configs([args.base])[0]
    vis = None
    if args.template:
        vis = make_analyzer(base).analyze(parse_email_file(args.template)).visibility
    try:
        raw = calibrate(stats, base, metric=args.metric, lure_visibility=vis)
    except ValueError as exc:
        raise SystemExit(f"error: {exc}")
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(raw, indent=2), encoding="utf-8")
    u = raw["user_training"]
    src = u["source"]
    print(f"Campaign '{stats.name}': sent {stats.sent}, opened {stats.opened}, clicked {stats.clicked}, "
          f"submitted {stats.submitted}, reported {stats.reported}")
    rate = src["click_rate" if args.metric == "clicked" else "submit_rate"]
    print(f"Measured {args.metric} rate {rate:.1%} "
          f"(95% CI {src['ci95'][0]:.1%}-{src['ci95'][1]:.1%}); report rate {u['report_rate']:.1%}")
    if vis is not None:
        print(f"Template red-flag visibility {vis:.2f} -> average-lure click rate {u['click_rate']:.1%}")
    print(f"Closest training level: {u['level']} (cue sensitivity {u['cue_sensitivity']})")
    print(f"Wrote {out}\nCompare it:  python3 -m phishsim compare {DEFAULT_CONFIGS[0]} {out}")
    if stats.sent < 30:
        print("Note: fewer than 30 recipients - the confidence interval is wide; treat as indicative.")
    return 0


def cmd_demo(args) -> int:
    print("=" * 80 + "\n STEP 1 - Triage of a single phishing email\n" + "=" * 80)
    cfgs = load_configs(None)
    analyzer = make_analyzer(cfgs[0])
    print(report.format_analysis(analyzer.analyze(parse_email_file(DEFAULT_EMAILS / "email_01.eml"))))
    print("\n" + "=" * 80 + "\n STEP 2 - Classification of the 20 test emails\n" + "=" * 80)
    analyses = analyze_all(email_files([str(DEFAULT_EMAILS)]), analyzer)
    labels = load_labels(DEFAULT_LABELS)
    print(report.format_evaluation(report.evaluate(analyses, labels)))
    print("\n" + "=" * 80 + "\n STEP 3 - Layer simulation, untrained vs trained\n" + "=" * 80)
    phish = phishing_only(analyses, labels, True)
    results = [simulate(phish, c, runs=args.runs, seed=args.seed) for c in cfgs]
    for r in results:
        print(report.format_simulation(r))
    print(report.format_comparison(results))
    print("\n" + "=" * 80 + "\n STEP 4 - Domain similarity\n" + "=" * 80)
    args.domains = ["paypa1-security.com", "micros0ft-support.com", "veridian-labs.com",
                    "xn--ntflix-3of.com", "paypal.com.account-verify.ru", "github.com"]
    cmd_similarity(args)
    print("\n" + "=" * 80 + "\n STEP 5 - Dashboard\n" + "=" * 80)
    args.configs, args.out, args.no_png, args.detected = None, str(DEFAULT_OUT), False, False
    args.spamassassin = spamassassin.available()
    args.emails, args.labels = str(DEFAULT_EMAILS), str(DEFAULT_LABELS)
    return cmd_report(args)


# ------------------------------------------------------------------ main
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="phishsim",
                                description="Phishing Triage and Layered Defense Simulator")
    sub = p.add_subparsers(dest="cmd", required=True)

    def sim_opts(sp):
        sp.add_argument("--emails", default=str(DEFAULT_EMAILS), help="email file or folder")
        sp.add_argument("--labels", default=str(DEFAULT_LABELS), help="CSV with file,label")
        sp.add_argument("--runs", type=int, default=10_000, help="Monte Carlo runs per email")
        sp.add_argument("--seed", type=int, default=42, help="random seed (reproducible)")
        sp.add_argument("--detected", action="store_true",
                        help="simulate emails PhishSim flags as phishing instead of labelled ones")

    s = sub.add_parser("analyze", help="score emails and show evidence + advice")
    s.add_argument("paths", nargs="+", help="email files or folders")
    s.add_argument("-c", "--config", help="layer config (for organisation domains)")
    s.add_argument("--json", action="store_true")
    s.add_argument("--brief", action="store_true")
    s.set_defaults(func=cmd_analyze)

    s = sub.add_parser("evaluate", help="accuracy against labelled test emails")
    s.add_argument("--emails", default=str(DEFAULT_EMAILS))
    s.add_argument("--labels", default=str(DEFAULT_LABELS))
    s.set_defaults(func=cmd_evaluate)

    s = sub.add_parser("simulate", help="Monte Carlo simulation for one configuration")
    s.add_argument("-c", "--config")
    s.add_argument("--brief", action="store_true")
    sim_opts(s)
    s.set_defaults(func=cmd_simulate)

    s = sub.add_parser("compare", help="compare two or more configurations")
    s.add_argument("configs", nargs="*", help="config files (default: untrained + trained)")
    sim_opts(s)
    s.set_defaults(func=cmd_compare)

    s = sub.add_parser("report", help="write the HTML dashboard, JSON and PNG charts")
    s.add_argument("configs", nargs="*", help="config files (default: untrained + trained)")
    s.add_argument("-o", "--out", default=str(DEFAULT_OUT))
    s.add_argument("--no-png", action="store_true")
    s.add_argument("--open", action="store_true", help="open the dashboard in a browser")
    s.add_argument("--spamassassin", action="store_true",
                   help="add SpamAssassin scores to the dashboard (needs spamassassin installed)")
    sim_opts(s)
    s.set_defaults(func=cmd_report)

    g = sub.add_parser("gophish", help="GoPhish integration: SMTP sink, campaign results, calibration")
    gsub = g.add_subparsers(dest="gcmd", required=True)

    def api_opts(sp):
        sp.add_argument("--api-key", help="GoPhish API key (or env GOPHISH_API_KEY)")
        sp.add_argument("--url", default="https://127.0.0.1:3333", help="GoPhish admin URL")
        sp.add_argument("--db", default=str(GOPHISH_DIR / "gophish.db"),
                        help="local gophish.db to read the API key from if none is given")

    s = gsub.add_parser("sink", help="receive-only SMTP server that saves GoPhish emails as .eml")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=2525)
    s.add_argument("--out", default=str(DATA / "gophish_inbox"))
    s.add_argument("--max", type=int, help="stop after this many messages")
    s.set_defaults(func=cmd_gophish_sink)

    s = gsub.add_parser("provision", help="create the lab sending profile, template, page and group")
    api_opts(s)
    s.add_argument("--sink", default="127.0.0.1:2525", help="SMTP host:port GoPhish sends to")
    s.add_argument("--phish-url", default="http://127.0.0.1:8888", help="GoPhish phishing server URL")
    s.add_argument("--launch", action="store_true", help="also create and launch a campaign")
    s.set_defaults(func=cmd_gophish_provision)

    s = gsub.add_parser("campaigns", help="list GoPhish campaigns and their results")
    api_opts(s)
    s.set_defaults(func=cmd_gophish_campaigns)

    s = gsub.add_parser("calibrate", help="build a layer config from measured campaign results")
    api_opts(s)
    s.add_argument("--campaign", type=int, help="campaign ID (via the API)")
    s.add_argument("--csv", help="GoPhish results 'Export CSV' file (no API needed)")
    s.add_argument("--metric", choices=["clicked", "submitted"], default="clicked",
                   help="which event counts as falling for the lure")
    s.add_argument("--template", help="a captured .eml of the campaign email (adjusts for how obvious it was)")
    s.add_argument("--base", default=str(DEFAULT_CONFIGS[0]), help="config to copy the other layers from")
    s.add_argument("-o", "--out", default=str(DATA / "configs" / "gophish_measured.json"))
    s.set_defaults(func=cmd_gophish_calibrate)

    s = sub.add_parser("quiz", help="interactive awareness quiz")
    s.add_argument("--emails", default=str(DEFAULT_EMAILS))
    s.add_argument("--labels", default=str(DEFAULT_LABELS))
    s.add_argument("-n", type=int, default=10, help="number of questions")
    s.add_argument("--seed", type=int)
    s.set_defaults(func=cmd_quiz)

    s = sub.add_parser("similarity", help="domain similarity score against protected brands")
    s.add_argument("domains", nargs="+")
    s.set_defaults(func=cmd_similarity)

    s = sub.add_parser("spamassassin", help="compare with a local SpamAssassin install")
    s.add_argument("--emails", default=str(DEFAULT_EMAILS))
    s.add_argument("--labels", default=str(DEFAULT_LABELS))
    s.set_defaults(func=cmd_spamassassin)

    s = sub.add_parser("demo", help="run the full demo (presentation script)")
    s.add_argument("--runs", type=int, default=10_000)
    s.add_argument("--seed", type=int, default=42)
    s.add_argument("--open", action="store_true")
    s.set_defaults(func=cmd_demo)
    return p


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except (ValueError, OSError):
            pass
    args = build_parser().parse_args(argv)
    return args.func(args)
