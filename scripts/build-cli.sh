#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.local/bin:$HOME/.moon/bin:$PATH"
moon build --target native --release
install -Dm755 _build/native/release/build/cmd/csaf_check/csaf_check.exe _build/bin/csaf-check
