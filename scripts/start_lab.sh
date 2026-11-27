#!/usr/bin/env bash
# Start the local phishing-awareness lab: GoPhish + PhishSim SMTP sink.
# Everything listens on 127.0.0.1 only; campaign emails are captured, never delivered.
# Stop with Ctrl+C (both processes are stopped).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GP_DIR="${GOPHISH_DIR:-$ROOT/gophish-v0.12.1-linux-64bit}"
PY="${PYTHON:-python3}"
[ -x "$ROOT/.venv/bin/python" ] && PY="$ROOT/.venv/bin/python"

if [ ! -x "$GP_DIR/gophish" ]; then
  echo "GoPhish binary not found in $GP_DIR (set GOPHISH_DIR)"; exit 1
fi
if grep -q '"0.0.0.0:' "$GP_DIR/config.json"; then
  echo "WARNING: $GP_DIR/config.json listens on 0.0.0.0 (all interfaces). For the lab, use 127.0.0.1."
fi

cleanup() { kill "${GP_PID:-}" "${SINK_PID:-}" 2>/dev/null || true; }
trap cleanup EXIT INT TERM

mkdir -p "$ROOT/reports"
( cd "$GP_DIR" && ./gophish ) > "$ROOT/reports/gophish.log" 2>&1 &
GP_PID=$!
( cd "$ROOT" && "$PY" -u -m phishsim gophish sink ) &
SINK_PID=$!

echo "GoPhish admin : https://127.0.0.1:3333   (log: reports/gophish.log)"
echo "Phish server  : http://127.0.0.1:8888"
echo "SMTP sink     : 127.0.0.1:2525 -> data/gophish_inbox/"
echo "First time? In another terminal run:  $PY -m phishsim gophish provision --launch"
wait
