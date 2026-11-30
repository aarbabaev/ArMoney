#!/usr/bin/env bash
set -euo pipefail
test -f scripts/prepare-replica-process.py
exec python3 -B scripts/prepare-replica-process.py
