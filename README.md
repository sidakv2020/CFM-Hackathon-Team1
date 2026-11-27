# PhishSim: Phishing Triage and Layered Defense Simulator

**Team 1, Problem 18 · Cyber Forensics and Malware Hackathon**

PhishSim analyzes phishing emails and then estimates how well a set of defense
layers would stop them. For every email it gives a **risk score, the evidence
behind it and advice for the user**. It then replays each phishing email
**10,000 times** against five layers (email filter → user → application control
→ antivirus → segmentation). The result is the **chance that an attack passes all
layers, before and after user training**, plus charts of where attacks stop.

> **Result on the provided test set:** 20 of 20 emails classified correctly
> (12 phishing, 8 genuine). The chance a phishing email passes every layer falls
> from **5.81 %** for untrained users to **0.91 %** for trained users, **6.4× fewer
> compromises**, with identical technical controls.

---

## 1. Requirements coverage

| Requirement (from the problem statement) | Where it is implemented |
|---|---|
| Input: email files as text, attachments by name and type only | `phishsim/parser.py`, `data/emails/*.eml` |
| Input: layer configuration (filter rules, training level, app control, AV rate, segmentation) | `phishsim/config.py`, `data/configs/*.json` |
| Output: risk score + evidence per email | `phishsim analyze`, triage table in the dashboard |
| Output: user advice | `Analyzer._advice()`, shown in the CLI, dashboard and quiz |
| Output: chance an attack passes all layers, before and after training | `phishsim compare`, dashboard hero and tiles |
| Header checks: sender vs Reply-To, authentication results | `REPLYTO_MISMATCH`, `RETURN_PATH_MISMATCH`, `SPF_*`, `DKIM_*`, `DMARC_FAIL`, display-name rules |
| Link checks: look-alike domains, link text vs real address | `LINK_LOOKALIKE_DOMAIN`, `LINK_TEXT_MISMATCH`, `LINK_IP_ADDRESS`, `LINK_PUNYCODE`, ... |
| Simulation of the layers per phishing email (10,000 runs) | `phishsim/simulator.py` |
| Chart of where attacks stop | Dashboard "Where attacks stop" + `reports/charts/where_attacks_stop.png` |
| Comparison of two configurations (untrained vs trained) | `phishsim compare`, `data/configs/untrained.json` vs `trained.json` |
| Core target: ≥ 18/20 correct, pass-through for two configs | `phishsim evaluate` → 20/20; `phishsim compare` |
| Stretch: domain similarity score | `phishsim/domains.py`, `phishsim similarity <domain>` |
| Stretch: quiz mode for users | `phishsim quiz` (terminal) and the Quiz section of the dashboard |
| Comparison with SpamAssassin | `phishsim spamassassin` and `report --spamassassin`: SpamAssassin gets 12/20 on the same emails, PhishSim 20/20 (§6) |
| Comparison with GoPhish | GoPhish *runs* the campaign; PhishSim captures its emails, triages them, and turns the measured click and report rates into the user layer (`phishsim gophish ...`, [docs/GOPHISH.md](docs/GOPHISH.md)) |

---

## 2. Quick start

Requires **Python 3.9 or newer**. The core tool uses only the Python standard
library. `matplotlib` is optional and only used for the PNG charts for slides.

```bash
cd CFM-Hackathon-Team1
python3 -m venv .venv && source .venv/bin/activate     # optional
pip install -r requirements.txt                         # optional: matplotlib only

python3 -m phishsim demo          # the whole demo: triage, accuracy, simulation, dashboard
```

Then open `reports/dashboard.html` in a browser (or add `--open`).

### All commands

| Command | What it does |
|---|---|
| `python3 -m phishsim analyze data/emails/email_01.eml` | Risk score, evidence and advice for one email (or a folder). `--json` for machine output, `--brief` for a summary |
| `python3 -m phishsim evaluate` | Classifies the 20 test emails, prints the confusion matrix and checks the ≥ 18/20 target |
| `python3 -m phishsim simulate -c data/configs/trained.json` | 10,000-run Monte Carlo for one configuration, per email and in total |
| `python3 -m phishsim compare` | Untrained vs trained (or any configs: `compare a.json b.json c.json`) |
| `python3 -m phishsim report [configs...] [--open]` | Writes `reports/dashboard.html`, `reports/results.json`, `reports/charts/*.png` |
| `python3 -m phishsim quiz -n 10` | Interactive awareness quiz in the terminal (`h` shows the real link addresses) |
| `python3 -m phishsim similarity paypa1.com rnicrosoft.com` | Domain similarity score against protected brands |
| `python3 -m phishsim spamassassin` | Side-by-side with SpamAssassin's scores (`sudo apt install spamassassin`) |
| `python3 -m phishsim report --spamassassin` | Dashboard with a SpamAssassin column and accuracy tile (the `demo` command adds it automatically when SpamAssassin is installed) |
| `./scripts/start_lab.sh` | Starts GoPhish and the PhishSim SMTP sink (localhost only) |
| `python3 -m phishsim gophish provision --launch` | Creates the lab sending profile, template, landing page and fictional group in GoPhish, and launches a campaign |
| `python3 -m phishsim gophish sink` | Receive-only SMTP server: saves GoPhish emails to `data/gophish_inbox/` and scores each one |
| `python3 -m phishsim gophish campaigns` | Lists campaigns with sent / clicked / submitted / reported counts |
| `python3 -m phishsim gophish calibrate --campaign 1` | Builds `data/configs/gophish_measured.json` from measured results (or `--csv` for GoPhish's CSV export) |
| `python3 -m unittest -v` | Runs the 23 unit tests |

Common options: `--runs 10000`, `--seed 42` (results are reproducible), and
`--detected`, which simulates the emails PhishSim *detects* as phishing instead
of the labelled ones.

To see the full defense-in-depth effect, add the optional third configuration:

```bash
python3 -m phishsim report data/configs/untrained.json data/configs/trained.json \
        data/configs/extra/trained_hardened.json --open
```

---

## 3. How it works

```
 .eml text ──► parser ──► analyzer ──► risk score, evidence, advice, attack vector, visibility
                                              │
 layer config (JSON) ─────────────────────────┤
                                              ▼
                                  simulator (10,000 runs / email)
                                              │
                         text report · HTML dashboard · PNG charts · JSON
```

### 3.1 Triage (analyzer)

A rule engine in the style of SpamAssassin: each rule that fires adds points and a
human-readable explanation. Score = sum of points, clamped to 0–100.
**Score ≥ 40 → phishing**, 20–39 → suspicious, < 20 → likely genuine.

| Group | Rules (points) |
|---|---|
| Authentication | `SPF_FAIL` (15), `SPF_SOFTFAIL` (8), `DKIM_FAIL` (10), `DMARC_FAIL` (20), `AUTH_RESULTS_MISSING` (5), `AUTH_ALL_PASS` (−10, no credit for free-mail domains) |
| Header | `REPLYTO_MISMATCH` (15), `REPLYTO_FREEMAIL` (10), `RETURN_PATH_MISMATCH` (5), `FROM_LOOKALIKE_DOMAIN` (35), `DISPLAY_NAME_BRAND_MISMATCH` (20), `DISPLAY_NAME_ADDR_SPOOF` (20), `FREEMAIL_ROLE_IMPERSONATION` (15) |
| Links | `LINK_TEXT_MISMATCH` (25), `LINK_LOOKALIKE_DOMAIN` (30), `LINK_IP_ADDRESS` (20), `LINK_USERINFO_TRICK` (20), `LINK_FILE_DOWNLOAD` (20), `LINK_PUNYCODE` (15), `LINK_SHORTENER` (10), `LINK_SUSPICIOUS_TLD` (8), `ACTION_LINK_OFFSITE` (6), `LINK_INSECURE_LOGIN` (5) |
| Attachments | `ATTACH_EXECUTABLE` (40), `ATTACH_SCRIPT` (40), `ATTACH_CONTAINER` ISO/IMG/LNK (30), `ATTACH_MACRO_DOC` (25), `ATTACH_HTML` (25), `ATTACH_TYPE_MISMATCH` (25), `ATTACH_DOUBLE_EXTENSION` (20), `ATTACH_ENCRYPTED_ARCHIVE` (15), `ATTACH_ARCHIVE` (10), `ATTACH_LEGACY_OFFICE` (10) |
| Content | `FINANCIAL_REQUEST` (14), `CREDENTIAL_REQUEST` (12), `PRIZE_LURE` (10), `URGENCY` (8), `THREAT` (8), `SECRECY` (8), `GENERIC_GREETING` (6) |

The analyzer also works out:

* **Attack vector**: `credential` (fake login page), `malware_attachment`,
  `malware_link` or `bec` (business email compromise: no link or file, just a
  request for money or gift cards). This decides which layers can stop the attack.
* **Payload**: executable / script / macro / container / archive.
* **Red-flag visibility (0–1)**: how noticeable the cues are to a normal user.
  Each rule has a *salience* (an `.exe` attachment is 1.0; a Reply-To mismatch
  is 0.3 because you only see it when you press Reply). Look-alike domains get
  a salience from their similarity: the closer the copy, the harder it is to spot.

### 3.2 Domain similarity score (stretch goal)

`domains.lookalike_check()` compares a host with the protected brands (a built-in
list plus the organisation's own domains from the config) and returns a score in
0–1 and the technique used:

| Technique | Example | Score |
|---|---|---|
| IDN / Unicode homoglyph | `xn--ntflix-3of.com` (Cyrillic е) | 0.97 |
| Inserted hyphen / typo-squat | `veridian-labs.com` vs `veridianlabs.com` | 0.92 (normalised Levenshtein) |
| Brand spelled with look-alike characters | `paypa1-security.com`, `micros0ft-support.com` | 0.88 |
| Brand placed in a subdomain | `paypal.com.account-verify.ru` | 0.88 |
| Brand used as a word in another domain | `dhl-parcel-tracking.top` | 0.85 |

Homoglyph folding handles digits (`0→o`, `1→l`), multi-letter tricks (`rn→m`,
`vv→w`) and Cyrillic/Greek look-alikes. Known legitimate infrastructure domains
(`amazonses.com`, `microsoftonline.com`, ...) are allow-listed.

### 3.3 Layer simulation

For each phishing email and configuration the attack is replayed *N* = 10,000
times. The layers act in order, and each layer that applies to the attack gets one
random chance to stop it:

| Layer | Applies to | Stop probability |
|---|---|---|
| Email filter | all | 1 − Π(1 − pᵢ) over matching rules: DMARC reject, SPF quarantine, blocked extension (1.0), URL reputation, content score ≥ threshold |
| User | all | 1 − P(engage), with P(engage) = click_rate × (1 + (0.5 − visibility) × 2 × cue_sensitivity) |
| Application control | malware | block_rate if the policy blocks that payload type, else 0 |
| Antivirus | malware | detection_rate × payload modifier (macros and scripts are easier to hide) |
| Segmentation | malware and credential theft | containment_rate (fraud needs no network access, so not BEC) |

Training levels (editable in the config): `none` click 30 % / cue sensitivity 0.30;
`basic` 15 % / 0.60; `advanced` 5 % / 0.85. These are rounded from published
phishing-simulation benchmarks: about 30 % of untrained staff click, falling to
about 5 % after sustained training.

The **exact** pass-through, Π(1 − stopₗ) over the applicable layers, is computed
next to the Monte Carlo estimate. A unit test checks that they agree within the
95 % confidence interval.

### 3.4 Why awareness and layered defense work together

* **BEC (email_04)** has no link or file, so application control, antivirus and
  segmentation cannot stop it. Only the filter and the **user** can. It passes
  28 % of the time with untrained users and 4 % with trained users.
* **The look-alike of our own domain (email_09)** passes SPF, DKIM and DMARC
  because the attacker owns that domain. The filter misses it 72 % of the time,
  so the human layer is decisive.
* **Malware attachments** are caught by several layers in series (blocked
  extensions, app control, AV), so even untrained users rarely lead to a
  compromise.
* No single layer is enough. Multiplying several imperfect layers gives a small
  pass-through, and training improves the one layer that every attack must pass.

---

## 4. Input formats

### Email files (`data/emails/*.eml`)

Standard RFC 5322 text: headers, a blank line, then the body (plain text, HTML or
MIME multipart). Attachments are **described only by name and type**, in any of
three ways:

```
Content-Disposition: attachment; filename="INV-88213.docm"   (MIME part, empty body)
X-Attachment: invoice.zip; type=application/zip              (header)
[Attachment: Scan_0042.pdf.exe (application/x-msdownload)]   (line in the body)
```

The authentication result comes from the receiving server's
`Authentication-Results:` header (`spf=`, `dkim=`, `dmarc=`), or from `Received-SPF:`.

### Labels (`data/labels.csv`)

`file,label,scenario`, where label is `phishing` or `genuine`.

### Layer configuration (`data/configs/*.json`)

```json
{
  "name": "B - Trained users",
  "organisation": {"name": "Veridian Labs", "domains": ["veridianlabs.com"]},
  "email_filter": {
    "reject_dmarc_fail": true, "dmarc_enforcement_rate": 0.70,
    "quarantine_spf_fail": true, "spf_fail_catch_rate": 0.50,
    "blocked_extensions": [".exe", ".scr", ".js", ".vbs"],
    "scan_inside_archives": false,
    "url_reputation_catch_rate": 0.30,
    "content_score_threshold": 70, "content_catch_rate": 0.50
  },
  "user_training": {"level": "advanced"},
  "application_control": {"block_executables": true, "block_macros": false,
                          "block_scripts": false, "block_containers": false, "block_rate": 0.95},
  "antivirus": {"detection_rate": 0.60},
  "segmentation": {"containment_rate": 0.40}
}
```

Any field you leave out takes its default (see `phishsim/config.py`).
`user_training` can override `click_rate`, `cue_sensitivity` and `report_rate`
directly. All probabilities are checked to lie between 0 and 1.

---

## 5. Test data

20 synthetic emails for a fictional organisation, *Veridian Labs*
(`veridianlabs.com`). See `data/labels.csv` for the scenario of each email.

| Phishing (12) | Genuine (8) |
|---|---|
| PayPal look-alike with link-text mismatch · Microsoft 365 `micros0ft` · CEO gift-card BEC from Gmail · macro invoice with Reply-To to Outlook · DHL `.zip` download · payroll phish from `veridian-labs.com` (passes all authentication) · spoofed scanner with `.pdf.exe` · FedEx password-protected archive · Netflix IDN homoglyph · mailbox quota with IP link · DocuSign HTML attachment · SBI KYC with DMARC fail | GitHub password reset · internal IT notice saying "urgent" · Mailchimp newsletter (envelope sender differs) · Amazon.in shipping · vendor PDF invoice mentioning bank details · friend's Google Photos link from Gmail · LinkedIn message · colleague's meeting move with `.ics` and "ASAP" |

Several genuine emails are deliberately hard: they contain urgency words,
financial words, a free-mail sender, or an envelope sender from a third party.
This tests for false positives.

Two configuration files are provided: `untrained.json` and `trained.json`. They
are identical except for `user_training.level`. The optional
`extra/trained_hardened.json` adds macro, script and ISO blocking, archive
scanning, stronger AV and tighter segmentation.

---

## 6. Results (seed 42, 10,000 runs per email)

```
Correct: 20/20  accuracy=100.0%  precision=100.0%  recall=100.0%
Confusion matrix: TP=12 FN=0 | FP=0 TN=8

                              A - Untrained   B - Trained   C - Trained + hardened (optional)
Stopped by email filter            63.8 %        63.8 %        85.1 %
Stopped by user                    25.8 %        34.6 %        14.1 %
Passed ALL layers                   5.81 %        0.91 %        0.50 %
Per 1,000 phishing emails          58.1          9.1           5.0   compromises
```
B vs A: **6.4× fewer** compromises from training alone. C vs A: **11.7× fewer**.
The BEC email (about 4 % in both B and C) shows the limit of technical hardening:
only people stop it.

### Comparison with SpamAssassin 4.0.2 (`spamassassin -t -L`, default threshold 5.0)

| | Correct | Phishing missed | False alarms |
|---|---|---|---|
| **PhishSim** | **20/20** | 0 | 0 |
| SpamAssassin | 12/20 | 8 | 0 |

SpamAssassin misses the phishing emails whose signals are *semantic* rather than
spam-like: the Gmail CEO gift-card scam (1.0), the own-domain look-alike that
passes DMARC (0.1), Microsoft `micros0ft` (4.5), PayPal (4.6), the macro invoice
with a free-mail Reply-To (4.6), FedEx (4.4), Netflix IDN (3.5) and the DocuSign
HTML attachment (2.4). It has no brand look-alike check and no link-text-vs-URL
check, and it gives nothing extra for a free-mail sender posing as an executive.
It also stops at a score. PhishSim goes on to estimate whether the defense layers
behind the filter would stop each attack.

### GoPhish lab run (localhost)

GoPhish campaign → 8 emails captured by the PhishSim sink (nothing delivered),
each scored **80 / PHISHING** (look-alike sender `veridianlabs-support.com`,
credential request, urgency). With 2 of 8 users clicking (25 %, 95 % CI 7–59 %),
`calibrate` maps the users to the *none* training level, and the simulation gives
a pass-through of 5.43 %, close to the 5.81 % untrained benchmark. See
[docs/GOPHISH.md](docs/GOPHISH.md).

Generated outputs (`python3 -m phishsim report`):

* `reports/dashboard.html`: a self-contained interactive dashboard (no internet
  needed) with headline numbers, a "where attacks stop" chart, an attack funnel,
  per-email pass-through, a layer-by-layer table, a triage table with evidence and
  advice, a quiz, and light and dark themes
* `reports/charts/*.png`: three charts for slides
* `reports/results.json`: all numbers, for further analysis

---

## 7. Project structure

```
phishsim/
  parser.py        email text -> headers, auth results, links (text + href), attachments
  domains.py       registrable domain, homoglyph folding, Levenshtein, look-alike score
  analyzer.py      rules -> score, verdict, evidence, advice, vector, visibility
  config.py        layer config defaults + validation, training-level table
  simulator.py     per-layer stop probabilities, Monte Carlo, exact pass-through
  report.py        terminal tables, HTML dashboard data, matplotlib PNGs
  templates/dashboard.html   dashboard template (vanilla JS + inline SVG)
  quiz.py          terminal quiz
  spamassassin.py  optional SpamAssassin comparison
  gophish.py       GoPhish API client, SMTP sink, CSV import, calibration, lab provisioning
  cli.py           argparse front-end (python -m phishsim ...)
scripts/start_lab.sh   starts GoPhish + SMTP sink (localhost only)
gophish-v0.12.1-linux-64bit/   GoPhish release (binary, DB and keys are git-ignored)
data/
  emails/          20 test emails (.eml)
  labels.csv       ground truth
  configs/         untrained.json, trained.json, extra/trained_hardened.json
tests/             unittest suite (23 tests)
docs/PRESENTATION.md   10-minute talk outline and viva preparation
docs/GOPHISH.md        GoPhish lab setup and calibration workflow
```

---

## 8. Open-source software used

| Library / tool | Licence | Used for |
|---|---|---|
| Python 3 standard library (`email`, `html.parser`, `urllib`, `random`, `argparse`, `csv`, `json`, `unittest`, `unicodedata`) | PSF License | Everything in the core tool |
| [matplotlib](https://matplotlib.org) (optional) | PSF-based Matplotlib License | PNG charts for the slides |
| [Apache SpamAssassin](https://spamassassin.apache.org) 4.0.2 (optional, via apt) | Apache 2.0 | Score comparison (`phishsim spamassassin`) |
| [GoPhish](https://getgophish.com) v0.12.1 (optional) | MIT | Running the awareness campaign whose results calibrate the user layer |

The HTML dashboard uses no external libraries, fonts or network requests.
Its charts are drawn as inline SVG with plain JavaScript.

## 9. Safety and compliance

* Only synthetic sample data. Attachments exist **only as names and types**;
  there is no executable content and no real malware. Link domains in the
  samples are illustrative only. **Do not visit them**; the tool never does.
* The tool only reads text. It never opens links, downloads files or contacts
  remote servers, so it is safe to run outside a VM. (Running SpamAssassin in
  `-L` mode is local only.)
* No personal or confidential data is used. Names and the organisation are fictional.

## 10. Limitations and future work

* Rule weights and layer probabilities are explicit assumptions. They are easy to
  edit in JSON, but they are not measured from a real organisation.
* Layers are modelled as independent. In practice a filter and a user may miss
  the same well-crafted email (correlated failures).
* The public-suffix handling is a short built-in list. The full Public Suffix
  List would be more accurate.
* Possible extensions: live DNS/WHOIS domain-age lookups, ML-based content
  scoring, a sensitivity analysis (tornado chart) per layer parameter.
