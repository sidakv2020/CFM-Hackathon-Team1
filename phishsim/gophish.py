"""GoPhish integration.

GoPhish (https://getgophish.com) runs phishing-awareness *campaigns*: it sends
template emails and records who opens, clicks, submits data or reports.  It
does not model how defense layers combine.  PhishSim connects the two:

1. ``smtp_sink``  - a local, receive-only SMTP server.  Point GoPhish's
   *Sending Profile* at it (127.0.0.1:2525) and every campaign email is saved
   as a .eml file instead of being delivered, so nothing leaves the machine.
   The captured emails can be triaged with ``phishsim analyze``.

2. ``fetch_*`` / ``load_results_csv`` - read a campaign's measured results,
   either from the GoPhish REST API or from its "Export CSV" file.

3. ``calibrate`` - turn the measured click / report rates into the user layer
   of a PhishSim configuration, so the simulation uses *your* users' real
   behaviour instead of benchmark numbers.
"""

from __future__ import annotations

import asyncio
import copy
import csv
import datetime as _dt
import json
import math
import re
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from .config import TRAINING_LEVELS

DEFAULT_API = "https://127.0.0.1:3333"


# --------------------------------------------------------------- results
@dataclass
class CampaignStats:
    name: str
    total: int
    sent: int
    opened: int
    clicked: int
    submitted: int
    reported: int
    errors: int = 0

    def rate(self, n: int) -> float:
        return n / self.sent if self.sent else 0.0

    def to_dict(self) -> dict:
        return {**self.__dict__,
                "open_rate": self.rate(self.opened), "click_rate": self.rate(self.clicked),
                "submit_rate": self.rate(self.submitted), "report_rate": self.rate(self.reported)}


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95 % Wilson score interval - honest error bars for small campaigns."""
    if n == 0:
        return 0.0, 1.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


# GoPhish result statuses, in funnel order
_SENT_STATES = {"email sent", "email opened", "clicked link", "submitted data", "email reported"}
_OPENED = {"email opened", "clicked link", "submitted data"}
_CLICKED = {"clicked link", "submitted data"}


def load_results_csv(path: str | Path, name: str | None = None) -> CampaignStats:
    """Parse GoPhish's campaign 'Export CSV' (Results) file."""
    rows = list(csv.DictReader(open(path, newline="", encoding="utf-8-sig")))
    if not rows or "status" not in rows[0]:
        raise ValueError(f"{path}: not a GoPhish results export (no 'status' column)")
    st = [r["status"].strip().lower() for r in rows]
    rep = [str(r.get("reported", "")).strip().lower() in ("true", "1", "yes") for r in rows]
    return CampaignStats(
        name=name or Path(path).stem, total=len(rows),
        sent=sum(s in _SENT_STATES for s in st),
        opened=sum(s in _OPENED for s in st),
        clicked=sum(s in _CLICKED for s in st),
        submitted=sum(s == "submitted data" for s in st),
        reported=sum(rep) or sum(s == "email reported" for s in st),
        errors=sum(s == "error" for s in st))


class GoPhishAPI:
    """Minimal read-only client for the GoPhish admin API."""

    def __init__(self, api_key: str, base_url: str = DEFAULT_API, verify_tls: bool | None = None):
        self.key = api_key
        self.base = base_url.rstrip("/")
        local = re.match(r"https?://(127\.0\.0\.1|localhost)(:|/|$)", self.base) is not None
        # GoPhish ships a self-signed admin certificate; only skip verification on localhost
        verify = (not local) if verify_tls is None else verify_tls
        self.ctx = ssl.create_default_context()
        if not verify:
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE

    def get(self, path: str, body: dict | None = None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data,
                                     method="POST" if data is not None else "GET",
                                     headers={"Authorization": f"Bearer {self.key}",
                                              "Accept": "application/json",
                                              "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=15) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:200]
            raise RuntimeError(f"GoPhish API {path}: HTTP {exc.code} "
                               f"({'check the API key' if exc.code == 401 else detail or exc.reason})") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"cannot reach GoPhish at {self.base} ({exc.reason}). Is it running?") from exc

    def campaign_summaries(self) -> list[dict]:
        return self.get("/api/campaigns/summary").get("campaigns", []) or []

    def campaign_stats(self, campaign_id: int) -> CampaignStats:
        s = self.get(f"/api/campaigns/{campaign_id}/summary")
        st = s.get("stats", {})
        return CampaignStats(name=s.get("name", f"campaign {campaign_id}"),
                             total=st.get("total", 0), sent=st.get("sent", 0),
                             opened=st.get("opened", 0), clicked=st.get("clicked", 0),
                             submitted=st.get("submitted_data", 0),
                             reported=st.get("email_reported", 0), errors=st.get("error", 0))


def api_key_from_db(db_path: str | Path) -> str | None:
    """Read the admin API key from a *local* gophish.db (lab convenience)."""
    import sqlite3
    p = Path(db_path)
    if not p.exists():
        return None
    with sqlite3.connect(f"file:{p}?mode=ro", uri=True) as con:
        row = con.execute("select api_key from users where username='admin'").fetchone() \
            or con.execute("select api_key from users order by id limit 1").fetchone()
    return row[0] if row else None


# ------------------------------------------------------------- provision
LAB_PREFIX = "PhishSim lab"

LAB_TEMPLATE_HTML = """<html><body>
<p>Dear {{.FirstName}},</p>
<p>Your mailbox has reached 99% of its storage limit. Incoming messages are on hold
and will be returned to the sender within 24 hours.</p>
<p>To restore your mailbox, sign in to verify your account and request extra quota:</p>
<p><a href="{{.URL}}">Restore mailbox</a></p>
<p>IT Helpdesk<br>Veridian Labs</p>
{{.Tracker}}
</body></html>"""

LAB_PAGE_HTML = """<html><head><title>Veridian Labs - Sign in</title></head>
<body style="font-family:sans-serif;max-width:360px;margin:60px auto">
<h2>Veridian Labs Webmail</h2>
<form method="post">
  <p><input name="username" placeholder="Email" style="width:100%"></p>
  <p><input name="password" type="password" placeholder="Password" style="width:100%"></p>
  <p><button type="submit">Sign in</button></p>
</form>
<p style="color:#666;font-size:12px">PhishSim training lab - this is a simulated phishing page.
Passwords are never stored.</p>
</body></html>"""

LAB_TARGETS = [("Priya", "Sharma", "Analyst"), ("Karan", "Malhotra", "SOC Lead"),
               ("Ananya", "Iyer", "Accounts Payable"), ("Rahul", "Mehta", "CEO"),
               ("Meera", "Nair", "Finance"), ("Vikram", "Rao", "Engineer"),
               ("Sara", "Thomas", "HR"), ("Arjun", "Das", "IT Support")]


def provision_lab(api: GoPhishAPI, sink: str = "127.0.0.1:2525",
                  phish_url: str = "http://127.0.0.1:8888", launch: bool = False,
                  log=print) -> dict:
    """Create (idempotently) the GoPhish objects for a local PhishSim lab."""
    names = {k: f"{LAB_PREFIX} - {v}" for k, v in
             {"smtp": "local sink", "template": "mailbox quota", "page": "webmail login",
              "group": "Veridian staff (fictional)", "campaign": "mailbox quota"}.items()}

    def ensure(kind: str, path: str, body: dict):
        existing = {o["name"]: o for o in (api.get(path) or [])}
        if body["name"] in existing:
            log(f"  exists   {kind:<9} '{body['name']}'")
            return existing[body["name"]]
        obj = api.get(path, body)
        log(f"  created  {kind:<9} '{body['name']}'")
        return obj

    ensure("sending", "/api/smtp/", {
        "name": names["smtp"], "interface_type": "SMTP", "host": sink,
        "from_address": "IT Helpdesk <helpdesk@veridianlabs-support.com>",
        "ignore_cert_errors": True, "headers": []})
    ensure("template", "/api/templates/", {
        "name": names["template"], "subject": "Mailbox quota exceeded (99%) - action required",
        "html": LAB_TEMPLATE_HTML, "text": "", "attachments": []})
    ensure("page", "/api/pages/", {
        "name": names["page"], "html": LAB_PAGE_HTML, "capture_credentials": True,
        "capture_passwords": False, "redirect_url": ""})
    ensure("group", "/api/groups/", {
        "name": names["group"],
        "targets": [{"first_name": f, "last_name": l, "position": pos,
                     "email": f"{f.lower()}.{l.lower()}@veridianlabs.com"} for f, l, pos in LAB_TARGETS]})
    result = {"names": names, "campaign": None}
    if launch:
        camp = api.get("/api/campaigns/", {
            "name": f"{names['campaign']} {_dt.datetime.now():%Y-%m-%d %H:%M}",
            "template": {"name": names["template"]}, "page": {"name": names["page"]},
            "smtp": {"name": names["smtp"]}, "url": phish_url,
            "groups": [{"name": names["group"]}]})
        result["campaign"] = camp
        log(f"  launched campaign '{camp.get('name')}' (id {camp.get('id')})")
    return result


# ------------------------------------------------------------- calibrate
def calibrate(stats: CampaignStats, base_cfg: dict, metric: str = "clicked",
              lure_visibility: float | None = None) -> dict:
    """Return a raw config dict whose user layer reflects the measured campaign.

    ``metric``: which GoPhish event counts as "the user fell for it" -
    ``clicked`` (default) or ``submitted`` (credentials typed in).

    The simulator models P(engage) = click_rate * (1 + (0.5 - visibility) * 2 * s)
    for an email with red-flag visibility ``visibility``.  If the campaign's
    template was analysed (``lure_visibility``), the measured rate is
    converted back to the rate for an *average* lure so it transfers to the
    other emails.
    """
    if stats.sent == 0:
        raise ValueError("campaign has no sent emails yet")
    k = stats.submitted if metric == "submitted" else stats.clicked
    measured = k / stats.sent
    report_rate = stats.reported / stats.sent

    # pick the training level whose benchmark click rate is closest -> cue sensitivity
    level = min(TRAINING_LEVELS, key=lambda lv: abs(TRAINING_LEVELS[lv]["click_rate"] - measured))
    sens = TRAINING_LEVELS[level]["cue_sensitivity"]
    base_rate = measured
    if lure_visibility is not None:
        base_rate = measured / max(0.05, 1 + (0.5 - lure_visibility) * 2 * sens)
    base_rate = min(0.95, max(0.001, base_rate))

    lo, hi = wilson(k, stats.sent)
    cfg = copy.deepcopy({k2: v for k2, v in base_cfg.items() if not k2.startswith("_")})
    cfg["name"] = f"GoPhish-measured users ({stats.name})"
    cfg["description"] = (
        f"User layer calibrated from GoPhish campaign '{stats.name}' on "
        f"{_dt.date.today().isoformat()}: {k}/{stats.sent} {metric} "
        f"({measured:.1%}, 95% CI {lo:.1%}-{hi:.1%}), {stats.reported} reported. "
        "Other layers copied from the base configuration.")
    cfg["user_training"] = {
        "level": level,
        "click_rate": round(base_rate, 4),
        "cue_sensitivity": sens,
        "report_rate": round(report_rate, 4),
        "source": {"gophish_campaign": stats.name, "metric": metric, **stats.to_dict(),
                   "ci95": [round(lo, 4), round(hi, 4)],
                   "lure_visibility": lure_visibility},
    }
    return cfg


# ------------------------------------------------------------- SMTP sink
class _SinkProtocol(asyncio.Protocol):
    def __init__(self, out_dir: Path, on_message) -> None:
        self.out_dir, self.on_message = out_dir, on_message
        self.buf = b""
        self.data_mode = False
        self.lines: list[bytes] = []
        self.mail_from, self.rcpt = "", []

    def connection_made(self, transport):
        self.t = transport
        self.reply("220 phishsim-sink ESMTP (receive-only, nothing is delivered)")

    def reply(self, line: str) -> None:
        self.t.write(line.encode() + b"\r\n")

    def data_received(self, data: bytes) -> None:
        self.buf += data
        while b"\n" in self.buf:
            line, self.buf = self.buf.split(b"\n", 1)
            line = line.rstrip(b"\r")
            if self.data_mode:
                if line == b".":
                    self.data_mode = False
                    self._save()
                    self.reply("250 2.0.0 OK: captured")
                else:
                    self.lines.append(line[1:] if line.startswith(b"..") else line)
                continue
            self._command(line.decode("utf-8", "replace"))

    def _command(self, line: str) -> None:
        verb = line.split(" ", 1)[0].upper()
        if verb == "EHLO":
            self.t.write(b"250-phishsim-sink\r\n250-8BITMIME\r\n250-SIZE 26214400\r\n250 OK\r\n")
        elif verb == "HELO":
            self.reply("250 phishsim-sink")
        elif verb == "MAIL":
            self.mail_from, self.rcpt = line[10:].strip(" <>"), []
            self.reply("250 2.1.0 OK")
        elif verb == "RCPT":
            self.rcpt.append(line[8:].strip(" <>"))
            self.reply("250 2.1.5 OK")
        elif verb == "DATA":
            self.data_mode, self.lines = True, []
            self.reply("354 End data with <CR><LF>.<CR><LF>")
        elif verb == "AUTH":
            self.reply("235 2.7.0 Authentication accepted (sink ignores credentials)")
        elif verb in ("RSET", "NOOP"):
            self.reply("250 OK")
        elif verb == "QUIT":
            self.reply("221 Bye")
            self.t.close()
        else:
            self.reply("502 5.5.2 Command not implemented")

    def _save(self) -> None:
        now = _dt.datetime.now()
        stamp = now.strftime("%Y%m%d-%H%M%S-%f")
        header = (f"X-PhishSim-Captured: {now.isoformat(timespec='seconds')}\r\n"
                  f"X-PhishSim-Envelope-From: {self.mail_from}\r\n"
                  f"X-PhishSim-Envelope-To: {', '.join(self.rcpt)}\r\n").encode()
        raw = header + b"\r\n".join(self.lines) + b"\r\n"
        path = self.out_dir / f"gophish_{stamp}.eml"
        path.write_bytes(raw)
        self.on_message(path, self.mail_from, self.rcpt)


async def _serve(host: str, port: int, out_dir: Path, on_message, max_messages: int | None):
    loop = asyncio.get_running_loop()
    done = loop.create_future()
    count = 0

    def handle(path, frm, rcpt):
        nonlocal count
        count += 1
        on_message(path, frm, rcpt)
        if max_messages and count >= max_messages and not done.done():
            done.set_result(count)

    server = await loop.create_server(lambda: _SinkProtocol(out_dir, handle), host, port)
    async with server:
        if max_messages:
            await done
        else:
            await server.serve_forever()
    return count


def smtp_sink(host: str = "127.0.0.1", port: int = 2525, out_dir: str | Path = "data/gophish_inbox",
              on_message=None, max_messages: int | None = None) -> int:
    """Run the receive-only SMTP server until Ctrl+C (or ``max_messages``)."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    on_message = on_message or (lambda p, f, r: None)
    try:
        return asyncio.run(_serve(host, port, out, on_message, max_messages))
    except KeyboardInterrupt:
        return 0
