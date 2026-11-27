"""Rule-based phishing triage.

Every rule that fires adds an :class:`Evidence` item with a weight (points).
The risk score is the clamped sum (0-100).  Rule names follow the
SpamAssassin convention (UPPER_CASE) so results can be compared directly.

Besides the score, the analyzer infers the *attack vector* and *payload*
(credential harvest, malware attachment, BEC...), which the simulator needs
to decide which defense layers apply, and how *visible* the red flags are to
an ordinary user (which drives the user-layer model).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .domains import (DEFAULT_BRANDS, FREEMAIL_DOMAINS, SUSPICIOUS_TLDS,
                      URL_SHORTENERS, decode_idna, is_ip, label_of,
                      lookalike_check, registrable_domain, tld)
from .parser import ParsedEmail

PHISHING_THRESHOLD = 40      # score >= threshold  -> classified as phishing
SUSPICIOUS_THRESHOLD = 20    # 20..39 -> "suspicious" (still classified genuine)
VISIBILITY_FULL = 70         # salience-weighted points that make an email "obvious"

# How noticeable each cue is to an ordinary user reading the email without
# tools (0 = invisible, 1 = hard to miss).  Points x salience feeds the
# user-layer model in the simulator.  Look-alike domains get a salience
# computed from their similarity score (closer imitation = harder to spot).
SALIENCE = {
    "REPLYTO_MISMATCH": 0.3,             # only visible when pressing Reply
    "DISPLAY_NAME_ADDR_SPOOF": 0.6,
    "DISPLAY_NAME_BRAND_MISMATCH": 0.6,
    "FREEMAIL_ROLE_IMPERSONATION": 0.8,
    "LINK_TEXT_MISMATCH": 0.5,           # needs a hover
    "LINK_IP_ADDRESS": 0.6,
    "LINK_SHORTENER": 0.6,
    "ATTACH_EXECUTABLE": 1.0,
    "ATTACH_SCRIPT": 0.8,
    "ATTACH_MACRO_DOC": 0.5,
    "ATTACH_CONTAINER": 0.5,
    "ATTACH_DOUBLE_EXTENSION": 0.3,      # Windows hides known extensions
    "ATTACH_ENCRYPTED_ARCHIVE": 0.8,
    "URGENCY": 1.0, "THREAT": 1.0, "CREDENTIAL_REQUEST": 1.0,
    "FINANCIAL_REQUEST": 1.0, "SECRECY": 1.0, "GENERIC_GREETING": 1.0,
    "PRIZE_LURE": 1.0,
}


def lookalike_salience(similarity: float) -> float:
    """paypal-secure.com (0.85) ~0.45; veridian-labs.com (0.92) ~0.24; IDN (0.97) 0.1."""
    return round(min(0.8, max(0.1, (1 - similarity) * 3)), 2)

EXECUTABLE_EXT = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".msi", ".dll",
                  ".jar", ".cpl", ".appx"}
SCRIPT_EXT = {".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh", ".ps1", ".hta"}
MACRO_EXT = {".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".xlsb"}
LEGACY_OFFICE_EXT = {".doc", ".xls", ".ppt"}
CONTAINER_EXT = {".iso", ".img", ".vhd", ".vhdx", ".lnk"}
HTML_EXT = {".htm", ".html", ".shtml", ".xhtml", ".svg"}
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".gz", ".tar", ".ace", ".cab"}
DOCUMENT_EXT = {".pdf", ".docx", ".xlsx", ".pptx", ".txt", ".csv", ".png",
                ".jpg", ".jpeg", ".gif", ".ics"}
DOWNLOAD_EXT = EXECUTABLE_EXT | SCRIPT_EXT | MACRO_EXT | CONTAINER_EXT | ARCHIVE_EXT

# Declared MIME types that contradict a "harmless" extension
DANGEROUS_MIME = ("x-msdownload", "x-msdos-program", "x-executable", "x-dosexec",
                  "javascript", "x-sh", "vbscript", "hta", "macroenabled")

KEYWORDS = {
    "URGENCY": (8, ["urgent", "immediately", "within 24 hours", "within 12 hours",
                    "act now", "asap", "as soon as possible", "final notice",
                    "last warning", "expires today", "right away", "today only"]),
    "THREAT": (8, ["suspended", "will be locked", "has been locked", "disabled",
                   "terminated", "legal action", "unusual activity",
                   "unauthorized", "unauthorised", "permanently deleted",
                   "penalty", "arrest"]),
    "CREDENTIAL_REQUEST": (12, ["verify your account", "verify your identity",
                                "confirm your password", "confirm your identity",
                                "update your payment", "re-enter your",
                                "validate your", "sign in to verify",
                                "login to restore", "log in to restore",
                                "enter your password", "confirm your credentials",
                                "update your billing", "reactivate your"]),
    "FINANCIAL_REQUEST": (14, ["wire transfer", "gift card", "gift cards",
                               "bank details", "banking details", "change of bank",
                               "new bank account", "payment details",
                               "itunes card", "google play card", "send the codes",
                               "process a payment", "outstanding invoice"]),
    "SECRECY": (8, ["keep this confidential", "keep this between us",
                    "don't tell", "do not tell", "i'm in a meeting",
                    "i am in a meeting", "can't talk", "cannot talk",
                    "do not call", "don't call"]),
    "GENERIC_GREETING": (6, ["dear customer", "dear user", "dear account holder",
                             "dear valued", "dear client", "hello user",
                             "dear member", "dear sir/madam", "dear email user"]),
    "PRIZE_LURE": (10, ["you have won", "you've won", "lottery", "claim your reward",
                        "claim your prize", "selected as a winner", "free iphone"]),
}

ROLE_WORDS = ["ceo", "cfo", "director", "president", "managing", "hr ",
              "human resources", "payroll", "it support", "it helpdesk",
              "helpdesk", "help desk", "administrator", "admin", "finance",
              "accounts", "security team"]

ACTION_LINK_WORDS = ["verify", "confirm", "login", "log in", "sign in", "update",
                     "unlock", "restore", "validate", "secure your", "review",
                     "click here", "open document", "view document", "download"]

DOMAIN_IN_TEXT_RE = re.compile(
    r"(?i)\b(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:/\S*)?\b")


@dataclass
class Evidence:
    rule: str
    category: str        # auth | header | link | attachment | content | trust
    points: int
    detail: str
    salience: float = -1.0  # 0..1 how noticeable to a user; -1 = use SALIENCE table


@dataclass
class Analysis:
    email: ParsedEmail
    evidence: list[Evidence] = field(default_factory=list)
    vector: str = "none"          # credential | malware_attachment | malware_link | bec | none
    payload: str = "none"         # executable | script | macro | container | archive | none
    domain_similarity: float = 0.0
    lookalike_of: str = ""
    advice: list[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        return max(0, min(100, sum(e.points for e in self.evidence)))

    @property
    def is_phishing(self) -> bool:
        return self.score >= PHISHING_THRESHOLD

    @property
    def verdict(self) -> str:
        if self.score >= PHISHING_THRESHOLD:
            return "PHISHING"
        if self.score >= SUSPICIOUS_THRESHOLD:
            return "SUSPICIOUS"
        return "LIKELY GENUINE"

    @property
    def risk_level(self) -> str:
        s = self.score
        return "Critical" if s >= 75 else "High" if s >= 40 else "Medium" if s >= 20 else "Low"

    @property
    def visibility(self) -> float:
        """0..1 - how many red flags a user could notice without tools."""
        pts = sum(e.points * e.salience for e in self.evidence if e.points > 0)
        return min(1.0, pts / VISIBILITY_FULL)

    def fired(self, rule: str) -> bool:
        return any(e.rule == rule for e in self.evidence)

    def to_dict(self) -> dict:
        return {
            "file": self.email.name,
            "subject": self.email.subject,
            "from": f"{self.email.from_name} <{self.email.from_addr}>",
            "score": self.score,
            "verdict": self.verdict,
            "risk_level": self.risk_level,
            "vector": self.vector,
            "payload": self.payload,
            "domain_similarity": self.domain_similarity,
            "lookalike_of": self.lookalike_of,
            "visibility": round(self.visibility, 2),
            "evidence": [e.__dict__ for e in self.evidence],
            "advice": self.advice,
        }


class Analyzer:
    def __init__(self, protected_domains: list[str] | None = None,
                 org_name: str = "") -> None:
        self.org_domains = [registrable_domain(d) for d in (protected_domains or [])]
        self.brands = self.org_domains + DEFAULT_BRANDS
        self.org_name = org_name.lower()
        self.brand_labels: dict[str, set[str]] = {}
        for b in self.brands:
            if len(label_of(b)) >= 4:
                self.brand_labels.setdefault(label_of(b), set()).add(registrable_domain(b))

    # ------------------------------------------------------------------ API
    def analyze(self, email: ParsedEmail) -> Analysis:
        a = Analysis(email=email)
        self._auth_checks(email, a)
        self._header_checks(email, a)
        self._link_checks(email, a)
        self._attachment_checks(email, a)
        self._content_checks(email, a)
        for ev in a.evidence:
            if ev.salience < 0:
                ev.salience = SALIENCE.get(ev.rule, 0.0)
        self._infer_vector(email, a)
        a.advice = self._advice(a)
        return a

    # --------------------------------------------------------------- checks
    def _auth_checks(self, e: ParsedEmail, a: Analysis) -> None:
        auth = e.auth
        add = a.evidence.append
        if not auth.present:
            add(Evidence("AUTH_RESULTS_MISSING", "auth", 5,
                         "No Authentication-Results header: SPF/DKIM/DMARC unknown"))
            return
        if auth.spf in ("fail", "permerror"):
            add(Evidence("SPF_FAIL", "auth", 15,
                         f"SPF={auth.spf}: sending server is not authorised for {e.return_path_domain or e.from_domain}"))
        elif auth.spf == "softfail":
            add(Evidence("SPF_SOFTFAIL", "auth", 8, "SPF=softfail: sender IP not clearly authorised"))
        elif auth.spf in ("none", "neutral"):
            add(Evidence("SPF_NONE", "auth", 4, f"SPF={auth.spf}: domain publishes no usable SPF policy"))
        if auth.dkim in ("fail", "permerror"):
            add(Evidence("DKIM_FAIL", "auth", 10, "DKIM signature failed: message altered or forged"))
        elif auth.dkim == "none":
            add(Evidence("DKIM_NONE", "auth", 3, "Message is not DKIM-signed"))
        if auth.dmarc == "fail":
            add(Evidence("DMARC_FAIL", "auth", 20,
                         f"DMARC=fail: From domain {e.from_domain} is not aligned with an authenticated domain"))
        if auth.spf == "pass" and auth.dkim == "pass" and auth.dmarc == "pass":
            if registrable_domain(e.from_domain) in FREEMAIL_DOMAINS:
                add(Evidence("AUTH_PASS_FREEMAIL", "trust", 0,
                             f"Authentication passes, but {e.from_domain} is open to anyone "
                             "(no trust credit)"))
            else:
                add(Evidence("AUTH_ALL_PASS", "trust", -10,
                             f"SPF, DKIM and DMARC all pass for {e.from_domain}"))

    def _header_checks(self, e: ParsedEmail, a: Analysis) -> None:
        add = a.evidence.append
        from_reg = registrable_domain(e.from_domain)

        # Sender vs Reply-To
        if e.reply_to and registrable_domain(e.reply_to_domain) != from_reg:
            add(Evidence("REPLYTO_MISMATCH", "header", 15,
                         f"Reply-To ({e.reply_to}) differs from sender domain ({e.from_domain}); replies go elsewhere"))
            if e.reply_to_domain in FREEMAIL_DOMAINS and from_reg not in FREEMAIL_DOMAINS:
                add(Evidence("REPLYTO_FREEMAIL", "header", 10,
                             f"Replies are redirected to a free webmail account ({e.reply_to_domain})"))

        # Return-Path (envelope) vs From - only meaningful when DMARC did not pass
        if (e.return_path and registrable_domain(e.return_path_domain) != from_reg
                and e.auth.dmarc != "pass"):
            add(Evidence("RETURN_PATH_MISMATCH", "header", 5,
                         f"Envelope sender {e.return_path_domain} differs from From domain {e.from_domain}"))

        # Look-alike sender domain
        look = lookalike_check(e.from_domain, self.brands)
        if look.is_lookalike:
            add(Evidence("FROM_LOOKALIKE_DOMAIN", "header", 35,
                         f"Sender domain {e.from_domain} imitates {look.brand}: {look.technique} "
                         f"(similarity {look.score:.2f})", lookalike_salience(look.score)))
            self._note_similarity(a, look.score, look.brand)

        # Display name claims a brand the address does not belong to
        dname = e.from_name.lower()
        embedded = re.search(r"[\w.+-]+@([\w-]+\.[\w.-]+)", dname)
        if embedded and registrable_domain(embedded.group(1)) != from_reg:
            add(Evidence("DISPLAY_NAME_ADDR_SPOOF", "header", 20,
                         f"Display name shows address @{embedded.group(1)} but real sender is {e.from_addr}"))
        else:
            for blabel, bdoms in self.brand_labels.items():
                if re.search(rf"\b{re.escape(blabel)}\b", dname) and from_reg not in bdoms \
                        and not look.is_lookalike:
                    add(Evidence("DISPLAY_NAME_BRAND_MISMATCH", "header", 20,
                                 f"Display name '{e.from_name}' claims to be {blabel.title()} "
                                 f"({', '.join(sorted(bdoms))}) but sender is {e.from_domain}"))
                    break

        # Free-mail sender posing as an executive / internal role
        if from_reg in FREEMAIL_DOMAINS:
            role = next((r.strip() for r in ROLE_WORDS if r in dname + " "), None)
            org_hit = self.org_name and self.org_name in (dname + " " + e.text.lower()[:400])
            if role or org_hit:
                add(Evidence("FREEMAIL_ROLE_IMPERSONATION", "header", 15,
                             f"Free webmail account ({e.from_domain}) used by someone claiming to be "
                             f"'{e.from_name or role}'"))
            else:
                add(Evidence("FREEMAIL_SENDER", "header", 3, f"Sent from free webmail ({e.from_domain})"))

    def _link_checks(self, e: ParsedEmail, a: Analysis) -> None:
        add = a.evidence.append
        from_reg = registrable_domain(e.from_domain)
        fired: set[str] = set()

        def once(ev: Evidence) -> None:
            if ev.rule not in fired:
                fired.add(ev.rule)
                add(ev)

        for link in e.links:
            host, reg = link.host, link.domain
            # Visible text vs real destination
            m = DOMAIN_IN_TEXT_RE.search(link.text or "")
            if m:
                shown = registrable_domain(m.group(1))
                if shown and shown != reg and "." in shown:
                    once(Evidence("LINK_TEXT_MISMATCH", "link", 25,
                                  f"Link text shows '{m.group(1)}' but actually opens {host}"))
            if is_ip(host):
                once(Evidence("LINK_IP_ADDRESS", "link", 20, f"Link points to a raw IP address ({host})"))
                continue
            if "@" in (link.href.split("//", 1)[-1].split("/", 1)[0]):
                once(Evidence("LINK_USERINFO_TRICK", "link", 20,
                              f"URL uses the user@host trick to hide the real host ({host})"))
            if "xn--" in host:
                once(Evidence("LINK_PUNYCODE", "link", 15,
                              f"Internationalised (punycode) domain {host} -> {decode_idna(host)}"))
            if reg in URL_SHORTENERS:
                once(Evidence("LINK_SHORTENER", "link", 10, f"URL shortener hides destination ({host})"))
            if tld(host) in SUSPICIOUS_TLDS and reg != from_reg:
                once(Evidence("LINK_SUSPICIOUS_TLD", "link", 8, f"Link uses high-abuse TLD .{tld(host)} ({host})"))
            look = lookalike_check(host, self.brands)
            if look.is_lookalike:
                once(Evidence("LINK_LOOKALIKE_DOMAIN", "link", 30,
                              f"Link domain {host} imitates {look.brand}: {look.technique} "
                              f"(similarity {look.score:.2f})",
                              lookalike_salience(look.score) * 0.5))   # hidden behind link text
                self._note_similarity(a, look.score, look.brand)
            path = link.href.lower().split("?", 1)[0]
            if any(path.endswith(x) for x in DOWNLOAD_EXT):
                once(Evidence("LINK_FILE_DOWNLOAD", "link", 20,
                              f"Link downloads a risky file type ({path.rsplit('/', 1)[-1]})"))
            text = (link.text or "").lower()
            if (any(w in text for w in ACTION_LINK_WORDS) and reg != from_reg
                    and lookalike_check(host, self.brands).score != 1.0):
                once(Evidence("ACTION_LINK_OFFSITE", "link", 6,
                              f"Call-to-action link '{link.text}' leads off the sender's domain to {reg}"))
            if link.scheme == "http" and re.search(r"login|signin|verify|account|secure|password", link.href, re.I):
                once(Evidence("LINK_INSECURE_LOGIN", "link", 5, f"Login-style page served over plain HTTP ({host})"))

    def _attachment_checks(self, e: ParsedEmail, a: Analysis) -> None:
        add = a.evidence.append
        body = e.text.lower()
        for att in e.attachments:
            exts, ext, ctype = att.extensions, att.ext, att.content_type.lower()
            if len(exts) >= 2 and exts[-2] in DOCUMENT_EXT and ext not in DOCUMENT_EXT:
                add(Evidence("ATTACH_DOUBLE_EXTENSION", "attachment", 20,
                             f"'{att.name}' hides its real type behind a double extension"))
            if ext in EXECUTABLE_EXT:
                add(Evidence("ATTACH_EXECUTABLE", "attachment", 40, f"Executable attachment '{att.name}'"))
            elif ext in SCRIPT_EXT:
                add(Evidence("ATTACH_SCRIPT", "attachment", 40, f"Script attachment '{att.name}'"))
            elif ext in MACRO_EXT:
                add(Evidence("ATTACH_MACRO_DOC", "attachment", 25,
                             f"Macro-enabled Office document '{att.name}'"))
            elif ext in LEGACY_OFFICE_EXT:
                add(Evidence("ATTACH_LEGACY_OFFICE", "attachment", 10,
                             f"Legacy Office format '{att.name}' can carry macros"))
            elif ext in CONTAINER_EXT:
                add(Evidence("ATTACH_CONTAINER", "attachment", 30,
                             f"Disk image / shortcut '{att.name}' (used to bypass Mark-of-the-Web)"))
            elif ext in HTML_EXT:
                add(Evidence("ATTACH_HTML", "attachment", 25,
                             f"HTML attachment '{att.name}' often opens a fake login page"))
            elif ext in ARCHIVE_EXT:
                add(Evidence("ATTACH_ARCHIVE", "attachment", 10, f"Archive attachment '{att.name}'"))
                if "password" in body:
                    add(Evidence("ATTACH_ENCRYPTED_ARCHIVE", "attachment", 15,
                                 "Body gives a password for the archive (defeats antivirus scanning)"))
            if ext in DOCUMENT_EXT and any(t in ctype for t in DANGEROUS_MIME):
                add(Evidence("ATTACH_TYPE_MISMATCH", "attachment", 25,
                             f"'{att.name}' is declared as {att.content_type}, not a document"))

    def _content_checks(self, e: ParsedEmail, a: Analysis) -> None:
        text = f"{e.subject}\n{e.text}".lower()
        text = re.sub(r"\s+", " ", text.replace("’", "'"))
        for rule, (pts, words) in KEYWORDS.items():
            hits = [w for w in words if w in text]
            if hits:
                a.evidence.append(Evidence(rule, "content", pts,
                                           "Phrases: " + ", ".join(f"'{h}'" for h in hits[:3])))

    # ------------------------------------------------------------- helpers
    @staticmethod
    def _note_similarity(a: Analysis, score: float, brand: str) -> None:
        if score > a.domain_similarity:
            a.domain_similarity, a.lookalike_of = score, brand

    @staticmethod
    def _infer_vector(e: ParsedEmail, a: Analysis) -> None:
        exts = {att.ext for att in e.attachments}
        if exts & EXECUTABLE_EXT:
            a.vector, a.payload = "malware_attachment", "executable"
        elif exts & SCRIPT_EXT:
            a.vector, a.payload = "malware_attachment", "script"
        elif exts & CONTAINER_EXT:
            a.vector, a.payload = "malware_attachment", "container"
        elif exts & (MACRO_EXT | LEGACY_OFFICE_EXT):
            a.vector, a.payload = "malware_attachment", "macro"
        elif exts & ARCHIVE_EXT:
            a.vector, a.payload = "malware_attachment", "archive"
        elif a.fired("LINK_FILE_DOWNLOAD"):
            a.vector, a.payload = "malware_link", "executable"
        elif exts & HTML_EXT or e.links:
            a.vector, a.payload = "credential", "none"
        elif a.fired("FINANCIAL_REQUEST") or a.fired("REPLYTO_MISMATCH") \
                or a.fired("FREEMAIL_ROLE_IMPERSONATION"):
            a.vector, a.payload = "bec", "none"
        else:
            a.vector, a.payload = "none", "none"

    @staticmethod
    def _advice(a: Analysis) -> list[str]:
        tips: list[str] = []
        r = a.fired
        if a.is_phishing:
            tips.append("Do not click links, open attachments or reply. Report it with the "
                        "'Report Phishing' button or forward it to the security team.")
        elif a.verdict == "SUSPICIOUS":
            tips.append("Treat with caution: confirm with the sender through a known channel before acting.")
        else:
            tips.append("No strong phishing indicators. Still verify any unexpected request for money or passwords.")
        if r("REPLYTO_MISMATCH"):
            tips.append("Replies would go to a different address than the sender. Start a new "
                        "message to the person's known address instead of pressing Reply.")
        if r("FROM_LOOKALIKE_DOMAIN") or r("LINK_LOOKALIKE_DOMAIN"):
            tips.append(f"Read the domain letter by letter: it imitates {a.lookalike_of}. "
                        "Type the real address yourself or use a bookmark.")
        if r("LINK_TEXT_MISMATCH") or r("LINK_SHORTENER") or r("LINK_IP_ADDRESS"):
            tips.append("Hover over (or long-press) links to see the real destination before clicking.")
        if r("CREDENTIAL_REQUEST") or a.vector == "credential" and a.is_phishing:
            tips.append("Never enter your password from an email link. Legitimate services never ask you to 'verify' by email.")
        if r("FINANCIAL_REQUEST") or r("FREEMAIL_ROLE_IMPERSONATION"):
            tips.append("Payment, bank-detail or gift-card requests must be confirmed by phone with a known number.")
        if a.payload in ("executable", "script", "container") and a.vector == "malware_attachment":
            tips.append("Executable, script and disk-image attachments are almost never legitimate. Do not open them.")
        if a.payload == "macro":
            tips.append("Never click 'Enable Content' or 'Enable Macros' on documents received by email.")
        if r("ATTACH_ENCRYPTED_ARCHIVE"):
            tips.append("Password-protected archives are used to hide malware from scanners.")
        if r("DMARC_FAIL") or r("SPF_FAIL"):
            tips.append("Authentication failed: the message did not really come from the domain it claims.")
        if r("URGENCY") or r("THREAT"):
            tips.append("Urgency and threats are pressure tactics. Slow down and check before acting.")
        return tips


def analyze_file(path, analyzer: Analyzer | None = None) -> Analysis:
    from .parser import parse_email_file
    return (analyzer or Analyzer()).analyze(parse_email_file(path))
