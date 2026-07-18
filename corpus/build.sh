#!/usr/bin/env bash
# Compiles the labeled misuse corpus for CodeQL database extraction.
set -euo pipefail
cd "$(dirname "$0")"
BC=$(find "$HOME/.m2/repository/org/bouncycastle" -name 'bcprov-jdk18on-*.jar' | head -1)
mkdir -p build
javac -cp "$BC" -d build $(find src -name '*.java')
