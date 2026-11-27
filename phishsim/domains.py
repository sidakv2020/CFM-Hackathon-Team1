"""Domain helpers: registrable-domain extraction, homoglyph folding and a
look-alike (domain similarity) score against a list of protected brands."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass

# Small built-in list of two-level public suffixes (enough for the test set and
# common cases; a full Public Suffix List could be dropped in here).
MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "co.in", "ac.in", "gov.in", "org.in",
    "net.in", "com.au", "net.au", "org.au", "co.jp", "co.nz", "com.br", "com.cn",
    "co.za", "com.sg", "com.mx",
}

# Brands that phishers commonly imitate.  The organisation's own domains are
# added at runtime from the layer configuration (``protected_domains``).
DEFAULT_BRANDS = [
    "paypal.com", "microsoft.com", "office.com", "office365.com", "outlook.com",
    "live.com", "apple.com", "icloud.com", "amazon.com", "amazon.in",
    "amazon.co.uk", "amazon.de", "google.com", "google.co.in", "flipkart.com",
    "paytm.com",
    "gmail.com", "netflix.com", "dhl.com", "fedex.com", "ups.com",
    "linkedin.com", "facebook.com", "instagram.com", "docusign.com",
    "dropbox.com", "adobe.com", "chase.com", "wellsfargo.com",
    "bankofamerica.com", "github.com", "zoom.us", "sbi.co.in", "hdfcbank.com",
    "icicibank.com", "irs.gov", "incometax.gov.in", "wetransfer.com",
]

# Legitimate domains that contain a brand name and would otherwise trip the
# "brand embedded" heuristic (cloud / CDN / sign-in infrastructure, ESPs).
KNOWN_GOOD_DOMAINS = {
    "amazonaws.com", "amazonses.com", "microsoftonline.com", "sharepoint.com",
    "googleusercontent.com", "googleapis.com", "gstatic.com", "paypalobjects.com",
    "appleid.apple.com", "linkedin.com", "licdn.com", "githubusercontent.com",
    "mailchimp.com", "mcsv.net", "sendgrid.net", "zoom.us", "office.net",
}

FREEMAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in", "outlook.com",
    "hotmail.com", "live.com", "aol.com", "proton.me", "protonmail.com",
    "gmx.com", "gmx.net", "mail.com", "icloud.com", "yandex.com", "zoho.com",
    "rediffmail.com",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc",
}

SUSPICIOUS_TLDS = {
    "ru", "xyz", "top", "zip", "mov", "click", "link", "work", "support",
    "cam", "rest", "gq", "tk", "ml", "cf", "ga", "buzz", "country", "kim",
    "info", "live", "online", "site", "icu", "cn",
}

# Characters commonly substituted for Latin letters.  Multi-character
# substitutions (rn -> m) are handled separately.
_HOMOGLYPHS = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    "$": "s", "@": "a", "!": "i", "|": "l",
    # Cyrillic / Greek look-alikes
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l",
    "ο": "o", "α": "a", "ν": "v", "τ": "t", "ι": "i", "κ": "k",
}
_MULTI_HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("cl", "d"), ("nn", "m")]


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def normalize_host(host: str) -> str:
    host = (host or "").strip().lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    return host


def decode_idna(host: str) -> str:
    """Return the Unicode form of a punycode host (xn--...), or the host."""
    try:
        if "xn--" in host:
            return host.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        pass
    return host


def registrable_domain(host: str) -> str:
    """Approximate eTLD+1: ``login.paypal.com.evil.ru`` -> ``evil.ru``."""
    host = normalize_host(host)
    if not host or is_ip(host):
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    if ".".join(parts[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def tld(host: str) -> str:
    host = normalize_host(host)
    return host.rsplit(".", 1)[-1] if "." in host else ""


def label_of(domain: str) -> str:
    """Brand label of a registrable domain: ``paypal.co.uk`` -> ``paypal``."""
    reg = registrable_domain(domain)
    return reg.split(".")[0]


def fold_homoglyphs(text: str) -> str:
    text = unicodedata.normalize("NFKC", text.lower())
    text = "".join(_HOMOGLYPHS.get(ch, ch) for ch in text)
    for src, dst in _MULTI_HOMOGLYPHS:
        text = text.replace(src, dst)
    return text


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def similarity(a: str, b: str) -> float:
    """Normalised Levenshtein similarity in [0, 1]."""
    if not a and not b:
        return 1.0
    return 1.0 - levenshtein(a, b) / max(len(a), len(b))


@dataclass
class LookalikeResult:
    host: str
    brand: str          # protected domain it imitates ("" if none)
    score: float        # 0..1 domain similarity score
    technique: str      # human readable explanation

    @property
    def is_lookalike(self) -> bool:
        return bool(self.brand)


def lookalike_check(host: str, brands: list[str] | None = None,
                    threshold: float = 0.75,
                    trusted: set[str] | None = None) -> LookalikeResult:
    """Decide whether ``host`` imitates one of ``brands``.

    Techniques detected:
      * exact brand (or brand subdomain) -> legitimate, score 1.0, no flag
      * homoglyph / digit substitution   (paypa1.com, rnicrosoft.com, IDN)
      * small edit distance / typo-squat (amazom.com, micros0ft-support)
      * brand used as a token            (paypal-secure-login.com)
      * brand inside a subdomain         (paypal.com.account-verify.ru)
      * same label, different TLD        (dhl.co instead of dhl.com)
    """
    brands = brands if brands is not None else DEFAULT_BRANDS
    host = normalize_host(host)
    if not host or is_ip(host):
        return LookalikeResult(host, "", 0.0, "")
    uhost = decode_idna(host)
    reg = registrable_domain(uhost)
    label = label_of(uhost)
    if reg in KNOWN_GOOD_DOMAINS or (trusted and reg in trusted):
        return LookalikeResult(host, "", 1.0, "known legitimate domain")

    best = LookalikeResult(host, "", 0.0, "")
    best_raw = 0.0
    for brand in brands:
        b_reg = registrable_domain(brand)
        b_label = label_of(b_reg)
        if reg == b_reg:
            return LookalikeResult(host, "", 1.0, "exact match of a trusted domain")
        if len(b_label) < 3:
            continue

        candidates: list[tuple[float, str]] = []
        folded = fold_homoglyphs(label)
        if folded == b_label and label != b_label:
            kind = "IDN/Unicode homoglyph" if uhost != host or not label.isascii() \
                else "character substitution"
            candidates.append((0.97, f"{kind} ('{label}' reads as '{b_label}')"))
        elif label == b_label:
            candidates.append((0.90, f"same name '{b_label}' on a different domain ending ({reg})"))

        sim = max(similarity(label, b_label), similarity(folded, b_label))
        if sim >= threshold and label != b_label and folded != b_label:
            how = "hyphen/character inserted" if label.replace("-", "") == b_label \
                else "typo-squat"
            candidates.append((sim, f"{how}: '{label}' vs '{b_label}'"))

        tokens = re.split(r"[-_.]", folded)
        raw_tokens = re.split(r"[-_.]", label)
        if b_label in tokens and label != b_label:
            subst = b_label not in raw_tokens
            candidates.append((0.88 if subst else 0.85,
                               f"brand '{b_label}' {'spelled with look-alike characters ' if subst else ''}"
                               f"inside '{reg}'"))
        elif len(b_label) >= 5 and b_label in folded and label != b_label:
            candidates.append((0.80, f"brand '{b_label}' embedded in '{reg}'"))
        else:
            for tok in tokens:
                if len(tok) >= 4 and tok != b_label and similarity(tok, b_label) >= 0.8:
                    candidates.append((0.8, f"token '{tok}' imitates '{b_label}'"))
                    break

        sub = uhost[: -len(reg)].rstrip(".") if uhost.endswith(reg) else ""
        if sub and (b_reg in sub or b_label in re.split(r"[-_.]", fold_homoglyphs(sub))):
            candidates.append((0.88, f"'{b_reg}' placed in the subdomain of {reg}"))

        for score, why in candidates:
            # strict '>' keeps the earliest brand on ties (list order = priority)
            if score > best_raw:
                best_raw = score
                best = LookalikeResult(host, b_reg, round(score, 2), why)
    return best
