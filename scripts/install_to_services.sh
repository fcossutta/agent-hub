#!/usr/bin/env bash
# Copy agent-hub to ~/Services/agent-hub (launchd jobs hang on TCC in ~/Documents). Loads nothing.
set -euo pipefail
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DST="${HOME}/Services/agent-hub"
mkdir -p "$DST" "$DST/work" "${HOME}/.agent-hub"
chmod 700 "${HOME}/.agent-hub"
rsync -a --delete --exclude '__pycache__' --exclude '*.pyc' --exclude 'work/' --exclude '.git/' --exclude '.gitignore' "$SRC/" "$DST/"
chmod +x "$DST/bin/agent-hub"
echo "Installed to $DST"
