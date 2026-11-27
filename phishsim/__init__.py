"""PhishSim - Phishing Triage and Layered Defense Simulator.

Modules
-------
parser        Parse raw email text (headers, body, links, attachment descriptors).
domains       Domain utilities: registrable domain, homoglyphs, similarity score.
analyzer      Rule-based triage engine -> risk score, verdict, evidence, advice.
config        Load and validate layer configuration files.
simulator     Monte Carlo simulation of the defense layers per phishing email.
report        Text and self-contained HTML dashboard (SVG charts + quiz).
quiz          Interactive awareness quiz in the terminal.
spamassassin  Optional side-by-side comparison with a local SpamAssassin.
cli           Command line entry point (``python -m phishsim``).
"""

__version__ = "1.0.0"
