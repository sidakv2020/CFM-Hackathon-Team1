"""Terminal quiz mode: the user classifies emails, then sees the evidence."""

from __future__ import annotations

import random
import textwrap

from .analyzer import Analysis


def _render(a: Analysis, show_urls: bool) -> str:
    e = a.email
    out = [f"From    : {e.from_name} <{e.from_addr}>"]
    if e.reply_to:
        out.append(f"Reply-To: {e.reply_to}")
    out.append(f"Subject : {e.subject}")
    out.append("-" * 70)
    body = "\n".join(textwrap.fill(p, 70) for p in e.text.split("\n") if p.strip())
    out.append(body[:1200])
    if e.links:
        out.append("")
        for i, l in enumerate(e.links, 1):
            shown = l.text or l.href
            out.append(f"  [link {i}] {shown}" + (f"\n           -> real address: {l.href}" if show_urls else ""))
    for att in e.attachments:
        out.append(f"  [attachment] {att.name}")
    return "\n".join(out)


def run_quiz(analyses: list[Analysis], labels: dict[str, str], n: int = 10,
             seed: int | None = None, input_fn=input, print_fn=print) -> tuple[int, int]:
    pool = [a for a in analyses if a.email.name in labels]
    rng = random.Random(seed)
    rng.shuffle(pool)
    pool = pool[:n]
    score = 0
    print_fn("\n=== PHISHING AWARENESS QUIZ ===")
    print_fn("For each email answer  p = phishing,  g = genuine,  h = hover (show real link addresses),  q = quit\n")
    for i, a in enumerate(pool, 1):
        truth = labels[a.email.name]
        print_fn(f"\n--- Email {i}/{len(pool)} " + "-" * 50)
        print_fn(_render(a, show_urls=False))
        while True:
            ans = input_fn("\nYour answer [p/g/h/q]: ").strip().lower()
            if ans == "h":
                print_fn(_render(a, show_urls=True))
                continue
            if ans in ("p", "g", "q"):
                break
        if ans == "q":
            pool = pool[: i - 1]
            break
        guess = "phishing" if ans == "p" else "genuine"
        ok = guess == truth
        score += ok
        print_fn(("  CORRECT" if ok else "  WRONG") + f" - this email is {truth.upper()} "
                 f"(PhishSim risk score {a.score}/100)")
        for ev in sorted((x for x in a.evidence if x.points > 0), key=lambda x: -x.points)[:4]:
            print_fn(f"    * {ev.detail}")
        if len(a.advice) > 1:
            print_fn(f"  Tip: {a.advice[1]}")
    total = len(pool)
    if total:
        print_fn(f"\nFinal score: {score}/{total} ({score / total:.0%})")
        if score / total >= 0.9:
            print_fn("Excellent: you are a strong human layer.")
        elif score / total >= 0.7:
            print_fn("Good. Look-alike domains and Reply-To tricks are the usual misses.")
        else:
            print_fn("Keep practising: hover over links, read sender domains letter by letter, distrust urgency.")
    return score, total
