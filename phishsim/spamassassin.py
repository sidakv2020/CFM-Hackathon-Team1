"""Optional comparison with Apache SpamAssassin.

SpamAssassin is not required.  If the ``spamassassin`` binary is installed
(``sudo apt install spamassassin``), each email is scored with
``spamassassin -t -L`` (test mode, local tests only, no network lookups) and
the score is shown next to PhishSim's.  SpamAssassin's default spam threshold
is 5.0.

The point of the comparison (from the problem statement): SpamAssassin says
*how spammy one email is*, but not how the defense layers combine.  PhishSim
adds the layer model on top of the per-email score.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

SA_THRESHOLD = 5.0


def available() -> bool:
    return shutil.which("spamassassin") is not None


def score_file(path: str | Path, timeout: int = 60) -> tuple[float | None, list[str]]:
    """Return (score, rule names) for one email, or (None, []) on failure."""
    try:
        proc = subprocess.run(["spamassassin", "-t", "-L"], input=Path(path).read_bytes(),
                              capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None, []
    out = proc.stdout.decode("utf-8", "replace")
    m = re.search(r"X-Spam-Status:\s*\w+,\s*score=(-?[\d.]+)", out)
    rules_m = re.search(r"tests=([^\n]+(?:\n\s+[^\n]+)*)", out)
    rules = []
    if rules_m:
        rules = [r.strip() for r in re.split(r"[,\s]+", rules_m.group(1)) if r.strip() and "=" not in r]
    return (float(m.group(1)) if m else None), rules
