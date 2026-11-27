"""Parse an email stored as text into a structured :class:`ParsedEmail`.

Accepted input
--------------
* RFC 5322 text: headers, blank line, body (plain text or HTML, or MIME
  multipart).  Standard library :mod:`email` does the heavy lifting.
* Attachments are *described only by name and type* (no payload).  Three
  notations are understood:

    1. A MIME part with ``Content-Disposition: attachment; filename="x.pdf"``
       (body of the part may be empty).
    2. A header ``X-Attachment: invoice.zip; type=application/zip``
    3. A line in the body ``[Attachment: invoice.zip (application/zip)]``
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import policy
from email.parser import Parser
from email.utils import getaddresses, parseaddr
from html import unescape
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

from .domains import normalize_host, registrable_domain

URL_RE = re.compile(r"""(?i)\b((?:https?://|www\.)[^\s<>"'\)\]]+)""")
ATTACH_LINE_RE = re.compile(
    r"(?im)^\s*\[?\s*attachment\s*:\s*(?P<name>[^\(\];\n]+?)\s*"
    r"(?:\((?P<type>[^)\n]+)\)|;\s*type\s*=\s*(?P<type2>[^\]\n]+))?\s*\]?\s*$")


@dataclass
class Link:
    href: str
    text: str            # visible text ("" for bare URLs)
    host: str
    scheme: str

    @property
    def domain(self) -> str:
        return registrable_domain(self.host)


@dataclass
class Attachment:
    name: str
    content_type: str

    @property
    def extensions(self) -> list[str]:
        parts = self.name.lower().rsplit("/", 1)[-1].split(".")
        return ["." + p.strip() for p in parts[1:]]

    @property
    def ext(self) -> str:
        exts = self.extensions
        return exts[-1] if exts else ""


@dataclass
class AuthResults:
    spf: str = "none"
    dkim: str = "none"
    dmarc: str = "none"
    present: bool = False
    raw: str = ""


@dataclass
class ParsedEmail:
    path: str
    subject: str
    from_name: str
    from_addr: str
    reply_to: str
    return_path: str
    to: list[str]
    date: str
    auth: AuthResults
    headers: dict[str, list[str]]
    text: str                       # visible body text (HTML stripped)
    links: list[Link] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    is_html: bool = False

    @property
    def from_domain(self) -> str:
        return _addr_domain(self.from_addr)

    @property
    def reply_to_domain(self) -> str:
        return _addr_domain(self.reply_to)

    @property
    def return_path_domain(self) -> str:
        return _addr_domain(self.return_path)

    @property
    def name(self) -> str:
        return Path(self.path).name


def _addr_domain(addr: str) -> str:
    if "@" not in addr:
        return ""
    return normalize_host(addr.rsplit("@", 1)[1].strip(">"))


class _HTMLExtractor(HTMLParser):
    """Collect anchors (href + visible text) and visible text from HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.anchors: list[tuple[str, str]] = []
        self.text: list[str] = []
        self._href: str | None = None
        self._buf: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._buf = []
        elif tag in ("br", "p", "div", "tr", "li"):
            self.text.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        elif tag == "a" and self._href is not None:
            self.anchors.append((self._href, " ".join("".join(self._buf).split())))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._href is not None:
            self._buf.append(data)


def _make_link(href: str, text: str) -> Link | None:
    href = unescape(href.strip())
    if not href or href.startswith(("mailto:", "tel:", "#", "cid:")):
        return None
    if href.lower().startswith("www."):
        href = "http://" + href
    parts = urlsplit(href)
    if parts.scheme not in ("http", "https"):
        return None
    host = parts.hostname or ""
    return Link(href=href, text=text, host=normalize_host(host), scheme=parts.scheme)


def parse_auth_results(values: list[str], received_spf: list[str]) -> AuthResults:
    res = AuthResults()
    raw = " ".join(values)
    res.raw = raw
    for key in ("spf", "dkim", "dmarc"):
        m = re.search(rf"(?i)\b{key}\s*=\s*([a-z]+)", raw)
        if m:
            setattr(res, key, m.group(1).lower())
            res.present = True
    if res.spf == "none" and received_spf:
        m = re.match(r"(?i)\s*([a-z]+)", received_spf[0])
        if m:
            res.spf = m.group(1).lower()
            res.present = True
    return res


def parse_email_text(raw: str, path: str = "<string>") -> ParsedEmail:
    msg = Parser(policy=policy.default).parsestr(raw)

    headers: dict[str, list[str]] = {}
    for k, v in msg.items():
        headers.setdefault(k.lower(), []).append(str(v))

    def first(name: str) -> str:
        return headers.get(name.lower(), [""])[0]

    from_name, from_addr = parseaddr(first("From"))
    _, reply_to = parseaddr(first("Reply-To"))
    _, return_path = parseaddr(first("Return-Path"))
    to = [a for _, a in getaddresses(headers.get("to", [])) if a]

    texts: list[str] = []
    anchors: list[tuple[str, str]] = []
    attachments: list[Attachment] = []
    is_html = False

    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disp = part.get_content_disposition()
        if filename or disp == "attachment":
            attachments.append(Attachment(filename or "unnamed", part.get_content_type()))
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except (LookupError, KeyError, AssertionError):
            content = part.get_payload(decode=False) or ""
        if not isinstance(content, str):
            continue
        if ctype == "text/html" or re.search(r"(?i)<(html|body|a\s|p>|div)", content):
            is_html = True
            ex = _HTMLExtractor()
            ex.feed(content)
            anchors.extend(ex.anchors)
            texts.append("".join(ex.text))
        elif ctype.startswith("text/"):
            texts.append(content)

    text = "\n".join(texts)

    # Attachment descriptors in headers / body lines
    for h in headers.get("x-attachment", []):
        name, _, rest = h.partition(";")
        m = re.search(r"type\s*=\s*(\S+)", rest)
        attachments.append(Attachment(name.strip(), m.group(1) if m else "unknown"))
    for m in ATTACH_LINE_RE.finditer(text):
        attachments.append(Attachment(m.group("name").strip(),
                                      (m.group("type") or m.group("type2") or "unknown").strip()))
    text = ATTACH_LINE_RE.sub("", text)

    links: list[Link] = []
    seen = set()
    for href, atext in anchors:
        link = _make_link(href, atext)
        if link:
            links.append(link)
            seen.add(link.href)
    for m in URL_RE.finditer(text):
        url = m.group(1).rstrip(".,;:!?")
        link = _make_link(url, "")
        if link and link.href not in seen:
            links.append(link)
            seen.add(link.href)

    return ParsedEmail(
        path=path,
        subject=str(msg.get("Subject", "")),
        from_name=from_name,
        from_addr=from_addr.lower(),
        reply_to=reply_to.lower(),
        return_path=return_path.lower(),
        to=to,
        date=first("Date"),
        auth=parse_auth_results(headers.get("authentication-results", []),
                                headers.get("received-spf", [])),
        headers=headers,
        text=re.sub(r"\n[ \t]*(\n[ \t]*)+", "\n\n", text).strip(),
        links=links,
        attachments=attachments,
        is_html=is_html,
    )


def parse_email_file(path: str | Path) -> ParsedEmail:
    path = Path(path)
    return parse_email_text(path.read_text(encoding="utf-8", errors="replace"), str(path))
