#!/usr/bin/env bash
# End-to-end: build a CodeQL database over the labeled corpus, run the PQC
# misuse query pack, and score precision/recall.
#
# Requires the CodeQL CLI on PATH (https://github.com/github/codeql-action
# releases -> codeql-bundle) and a JDK 24 + BouncyCastle 1.85 in the local
# Maven repository.
set -euo pipefail
cd "$(dirname "$0")/.."

codeql database create corpus-db --language=java --build-mode=none \
  --overwrite --source-root=corpus

codeql database analyze corpus-db queries/ \
  --format=csv --output=results/alerts.csv --rerun

python3 scripts/score.py
