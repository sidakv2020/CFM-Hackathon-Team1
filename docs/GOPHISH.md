# GoPhish + PhishSim lab

The problem statement says *"GoPhish only runs campaigns"*. PhishSim uses GoPhish
for exactly that: a campaign **measures** how real users behave, and PhishSim
uses the measurement as the user layer when it simulates the whole defense stack.

```
GoPhish campaign ──SMTP──► PhishSim sink (127.0.0.1:2525) ──► data/gophish_inbox/*.eml ──► phishsim analyze
      │                                                                     (risk score, evidence)
      └── clicks / submissions / reports ──► phishsim gophish calibrate ──► data/configs/gophish_measured.json
                                                                                     │
                                                         phishsim compare untrained.json gophish_measured.json
```

Everything runs on **127.0.0.1**. Emails are captured by the sink and **never
delivered**, the targets are fictional, and the landing page records *that* a
form was submitted but never stores passwords (`capture_passwords: false`).

## 1. One-time setup

GoPhish v0.12.1 (MIT licence) is in `gophish-v0.12.1-linux-64bit/`. It is a Go
binary, not a Python package, so it lives outside the virtual environment.

1. `config.json` is set so both servers listen on localhost only:
   * admin UI: `127.0.0.1:3333` (HTTPS, self-signed certificate)
   * phishing server: `127.0.0.1:8888` (changed from `0.0.0.0:8888`, which exposed it to the network)
2. The first run prints a one-time admin password in the terminal. Log in at
   `https://127.0.0.1:3333` as `admin` and change it. (Already done on this machine.)
   If the password is lost, stop GoPhish, delete `gophish.db` and start it again
   to get a new one. This erases all campaigns.

## 2. Start the lab

```bash
./scripts/start_lab.sh          # starts GoPhish + the PhishSim SMTP sink; Ctrl+C stops both
```

or by hand, in two terminals:

```bash
cd gophish-v0.12.1-linux-64bit && ./gophish
python3 -m phishsim gophish sink            # 127.0.0.1:2525 -> data/gophish_inbox/
```

## 3. Create the lab objects and launch a campaign

```bash
python3 -m phishsim gophish provision --launch
```

This creates, through the GoPhish API (skipping any that already exist):

| GoPhish object | Name | Content |
|---|---|---|
| Sending profile | PhishSim lab - local sink | SMTP `127.0.0.1:2525`, from `helpdesk@veridianlabs-support.com` (look-alike of `veridianlabs.com`) |
| Email template | PhishSim lab - mailbox quota | "Mailbox quota exceeded" lure with `{{.URL}}` and `{{.Tracker}}` |
| Landing page | PhishSim lab - webmail login | Fake webmail sign-in page; captures submissions, **not** passwords |
| Group | PhishSim lab - Veridian staff (fictional) | 8 fictional `@veridianlabs.com` users |
| Campaign (`--launch`) | PhishSim lab - mailbox quota *date* | URL `http://127.0.0.1:8888` |

The API key is read from the local `gophish.db`. You can pass `--api-key KEY` or
set `GOPHISH_API_KEY` instead (GoPhish UI → Account Settings).

The sink prints each captured email with its PhishSim score and tracked link:

```
[captured] gophish_...eml  to=priya.sharma@veridianlabs.com  score=80  PHISHING  vector=credential  visibility=0.68
           tracked link: http://127.0.0.1:8888?rid=dAfXPiO
```

## 4. Run the exercise

For the demo, team members act as the users:

* **Click**: open a tracked link from the sink output in the browser. GoPhish records *Clicked Link*.
* **Submit**: enter anything into the fake login form. GoPhish records *Submitted Data*.
* **Report**: mark the result as reported in the GoPhish UI (or set up GoPhish's IMAP report monitor).

Watch the results live in the GoPhish dashboard, or with:

```bash
python3 -m phishsim gophish campaigns
```

```
  ID  Name                          Status          Sent  Clicked  Submitted  Reported  Click 95% CI
   1  PhishSim lab - mailbox quota  In progress        8        2          1         0  7%-59%
```

## 5. Feed the results into the simulation

```bash
# from the API ...
python3 -m phishsim gophish calibrate --campaign 1 --template data/gophish_inbox/<one captured email>.eml
# ... or from GoPhish's "Export CSV" (Results) file, no API needed
python3 -m phishsim gophish calibrate --csv results.csv

python3 -m phishsim compare data/configs/untrained.json data/configs/trained.json data/configs/gophish_measured.json
```

`calibrate` writes `data/configs/gophish_measured.json`. The other layers are
copied from `untrained.json` (change this with `--base`), and the user layer is
set as follows:

* `click_rate`: the measured click rate (`--metric submitted` uses submissions instead).
  If you pass `--template`, the rate is adjusted for how obvious that lure was
  (its red-flag visibility), so it carries over to the other emails.
* `report_rate`: the measured report rate.
* `cue_sensitivity`: taken from the training level whose benchmark click rate
  is closest to the measured one.
* A 95 % Wilson confidence interval is printed and stored. With 8 recipients it
  is very wide (7–59 % for 2/8), so treat small lab campaigns as illustrative.

Captured campaign emails can also be triaged like any other email:

```bash
python3 -m phishsim analyze data/gophish_inbox
```

## 6. Reset

* Start a fresh campaign: `python3 -m phishsim gophish provision --launch` (the objects are reused).
* Clear captured emails: `rm data/gophish_inbox/*.eml`
* Remove the lab objects: delete them in the GoPhish UI (Campaigns, Users & Groups,
  Email Templates, Landing Pages, Sending Profiles).

## Notes

* In the lab, the phishing URL is `http://127.0.0.1:8888`, so PhishSim also fires
  `LINK_IP_ADDRESS` on these emails. Against a real (authorised) deployment with a
  domain name, the look-alike and content rules remain.
* Only run campaigns against people who have agreed to take part, as part of an
  authorised awareness programme.
