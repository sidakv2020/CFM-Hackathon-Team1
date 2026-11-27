# PhishSim: 10-minute presentation outline and viva preparation

Numbers below come from `python3 -m phishsim demo` (seed 42, 10,000 runs per email).
Charts for the slides are in `reports/charts/` after running `python3 -m phishsim report`.

## Slide plan (10 slides, about 1 minute each)

| # | Slide | Content | Show |
|---|---|---|---|
| 1 | Title | PhishSim: Phishing Triage and Layered Defense Simulator. Team, problem 18 | |
| 2 | Problem | Phishing is the top initial-access vector. SpamAssassin scores one email but does not show how defense layers combine; GoPhish runs campaigns but does not model the layers. We do both: per-email triage, then a simulation of the layers | |
| 3 | Architecture | `.eml` → parser → analyzer (score, evidence, advice, vector, visibility) → simulator (10,000 runs × 5 layers) → dashboard | Diagram in README §3 |
| 4 | Triage demo | `python3 -m phishsim analyze data/emails/email_01.eml`: look-alike sender, link text `www.paypal.com` but real host `paypal.com.account-verify.ru`, score 100, advice | Terminal |
| 5 | Domain similarity (stretch) | `python3 -m phishsim similarity ...`: digit substitution 0.88, inserted hyphen 0.92, IDN homoglyph 0.97 | Terminal |
| 6 | Accuracy vs SpamAssassin | `python3 -m phishsim evaluate`: **20/20**, TP 12, TN 8, FP 0, FN 0. SpamAssassin on the same emails: 12/20, missing 8 phishing (CEO scam 1.0, own-domain look-alike 0.1, IDN 3.5). Hard genuine cases: urgent IT notice, Mailchimp envelope sender, vendor mentioning bank details | Terminal / dashboard SpamAssassin column |
| 7 | Layer model | Five layers and when each applies. User model: P(click) = base × (1 + (0.5 − visibility) × 2 × sensitivity) | README §3.3 table |
| 8 | Where attacks stop | Stacked bar: untrained 5.81 % pass all layers vs trained 0.91 % (**6.4×**) | `where_attacks_stop.png` |
| 9 | Insight | Attack funnel + per-email chart. BEC (28 % → 4 %) and our own-domain look-alike (15 % → 3 %) beat technology; only people stop them. Hardened config C: 0.50 % | `attack_funnel.png`, `per_email_pass_through.png` |
| 9b | GoPhish loop (optional, 1 min) | `./scripts/start_lab.sh`, `gophish provision --launch`: the sink captures and scores the campaign emails; click one link; `gophish calibrate` → the measured users feed the simulation. "GoPhish runs the campaign; PhishSim tells you what that click rate means for the whole defense stack" | Terminal + GoPhish UI |
| 10 | Dashboard + quiz, conclusion | Live: open `reports/dashboard.html`, click a triage row, play 2 quiz questions. Conclusion: awareness and layered defense multiply each other | Browser |

## Live demo script (about 3 minutes inside slides 4–10)

```bash
python3 -m phishsim analyze data/emails/email_01.eml
python3 -m phishsim evaluate
python3 -m phishsim compare
python3 -m phishsim report --open
python3 -m phishsim quiz -n 3
```

## Likely viva questions

**Why a rule-based score instead of machine learning?**
With 20 samples a trained model would overfit and could not explain itself. Rules
give evidence the user can act on ("Reply-To differs"), which the problem
statement asks for. Weights follow SpamAssassin practice: strong technical
indicators (DMARC fail, executable attachment, look-alike domain) count 20–40;
soft language cues count 6–14.

**How does the look-alike detection work?**
Take the registrable domain (eTLD+1). Fold homoglyphs (0→o, 1→l, rn→m, Cyrillic
е→e), decode punycode, then compare with each protected brand using normalised
Levenshtein similarity. Also check for the brand as a token (`dhl-parcel-...`)
and the brand inside a subdomain (`paypal.com.evil.ru`).

**Why does email_09 pass SPF/DKIM/DMARC and still get flagged?**
The attacker registered `veridian-labs.com` and set up authentication for it.
Authentication proves who sent the email, not that the sender is trustworthy.
The look-alike rules (35 + 30) outweigh the −10 trust credit.

**Why is the Gmail CEO email phishing but the Gmail photo email genuine?**
Authentication passing for gmail.com gets no trust credit, because anyone can
open a Gmail account. The CEO email adds role impersonation (a free-mail account
claiming "CEO, Veridian Labs") plus gift cards, secrecy and urgency, giving 45.
The photo email has only `FREEMAIL_SENDER` (3).

**How is the Monte Carlo result validated?**
The layers are independent Bernoulli trials, so the exact pass probability is the
product of (1 − stop probability) over the applicable layers. A unit test checks
that the 10,000-run estimate is within 4 standard errors of it. The 95 %
confidence half-width at p = 5 % with N = 10,000 is about ±0.43 percentage points.

**Why do antivirus and app control not stop credential phishing?**
No code runs on the endpoint: the user types a password into a web page. Only
the filter, the user and segmentation (limiting what the stolen login can reach)
apply. For BEC only the filter and the user apply. That is the core argument for
awareness training.

**Where do the probabilities come from?**
They are explicit, editable assumptions in JSON. The training levels are rounded
from public phishing-simulation benchmarks (about 30 % untrained click rate,
about 5 % after a year of training). The tool's value is in *comparing*
configurations, and the inputs can be replaced with an organisation's own
metrics.

**Limitations?**
Layers are assumed independent (in reality, failures are correlated). The weights
are not learned from data. The public-suffix list is short. Domain age and
reputation are not looked up live.

**How does GoPhish fit in?**
GoPhish measures behaviour: who clicked, submitted or reported in a campaign.
PhishSim turns that measurement into the user layer (click_rate, report_rate)
and shows its effect on the whole defense stack. Everything stays on localhost:
emails go to PhishSim's receive-only SMTP sink, and the landing page never
stores passwords.

**Why does SpamAssassin miss 8 phishing emails?**
Its rules target spam (bulk-mail patterns, HTML tricks, DNS blocklists). It
has no brand look-alike check and no link-text-vs-URL check, and it does not
weigh a free-mail account claiming to be the CEO. Look-alike domains with valid
SPF/DKIM/DMARC look clean to it. We ran it with `-L` (local tests only), so
network blocklists were off. Those blocklists help with known-bad senders, but
not with newly registered look-alike domains.
