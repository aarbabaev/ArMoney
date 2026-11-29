#!/usr/bin/env bash
set -euo pipefail
# This is a manual proof, never an Actions job or a host-daemon selector.
[[ -z "${GITHUB_ACTIONS:-}" && "${SSO_PROOF_CUSTODY_FILE:-}" == /work/sso-proof-custody.json ]] || { echo 'Manual owned SSO context required' >&2; exit 1; }
[[ "${SSO_PROOF_MODE:-Baseline}" == Baseline || "${SSO_PROOF_MODE:-Baseline}" == Packaged || "${SSO_PROOF_MODE:-Baseline}" == Historical ]] || exit 1
python3 -B sso-service/provider/rpc-acceptance/manual-custody.py --initial-empty
exec python3 -B sso-service/provider/rpc-acceptance/build-manual.py
