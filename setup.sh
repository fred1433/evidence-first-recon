#!/usr/bin/env bash
# Installs the pinned Python dependencies and ZAP 2.17.0 (needs Java 17+). Python 3.11 or 3.12.
set -euo pipefail
cd "$(dirname "$0")"
PY="${PYTHON:-python3.12}"
"$PY" -m venv .venv
# BBOT 3.1.0 builds blasthttp from source; on macOS it needs OpenSSL headers from Homebrew.
if command -v brew >/dev/null 2>&1 && [ -z "${OPENSSL_DIR:-}" ]; then export OPENSSL_DIR="$(brew --prefix openssl@3)"; fi
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q -e ".[test]"
if [ ! -f .tools/ZAP_2.17.0/zap-2.17.0.jar ]; then
  mkdir -p .tools
  curl -sSL -o .tools/zap.zip https://github.com/zaproxy/zaproxy/releases/download/v2.17.0/ZAP_2.17.0_Crossplatform.zip
  (cd .tools && unzip -q zap.zip && rm zap.zip)
fi
echo "ready: .venv/bin/efr replay runs/published"
