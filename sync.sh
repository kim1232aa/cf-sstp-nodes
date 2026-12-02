#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if [[ -f entries.conf ]]; then
  set -a
  # shellcheck disable=SC1091
  source entries.conf
  set +a
fi

python3 ./generate.py

if git status --porcelain -- nodes.txt | grep -q .; then
  count=$(wc -l < nodes.txt)
  git add nodes.txt summary.json
  git commit -m "chore: update nodes (${count} alive)"
  git push origin main
else
  echo "[ok] nodes.txt unchanged; skip push"
fi
