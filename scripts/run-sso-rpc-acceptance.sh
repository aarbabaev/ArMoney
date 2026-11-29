#!/usr/bin/env bash
# Root-owned fresh disposable CI only. Inputs are non-secret root build receipts and a checked driver distribution.
set -Eeuo pipefail
checkpoint=admission
diagnosed=false
early_exit() {
  local result=$?
  if [[ "$result" != 0 && "$diagnosed" == false ]]; then
    printf '{"phase":"rpc_acceptance_wrapper","status":"not_verified","checkpoint":"%s","category":"command_failed"}\n' "$checkpoint"
  fi
}
trap early_exit EXIT
failure() {
  local result=$?
  trap - ERR
  diagnosed=true
  printf '{"phase":"rpc_acceptance_wrapper","status":"not_verified","checkpoint":"%s","category":"command_failed"}\n' "$checkpoint"
  exit "$result"
}
trap failure ERR
[[ ( "$#" == 2 || ( "$#" == 3 && ( "$3" == --packaged || "$3" == --historical ) ) ) && "${CI:-}" == true ]] || { echo 'Isolated execution, root image receipts and driver distribution required' >&2; exit 1; }
[[ -z "${DOCKER_CONTEXT:-}" && -z "${COMPOSE_FILE:-}" ]] || { echo 'Docker/Compose overrides forbidden' >&2; exit 1; }
if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
  [[ -z "${SSO_PROOF_CUSTODY_FILE:-}" ]] || { echo 'Ambiguous execution custody' >&2; exit 1; }
  bash scripts/check-local-ci.sh
else
  [[ -z "${GITHUB_ACTIONS:-}" && "${SSO_PROOF_CUSTODY_FILE:-}" == /work/sso-proof-custody.json ]] || { echo 'Owned manual custody required' >&2; exit 1; }
  python3 -B sso-service/provider/rpc-acceptance/manual-custody.py
fi
mode="${SSO_PROOF_MODE:-Baseline}"
[[ "$mode" == Baseline || "$mode" == Packaged || "$mode" == Historical ]] || exit 1
[[ ( "$mode" == Baseline && "$#" == 2 ) || ( "$mode" == Packaged && "$#" == 3 && "$3" == --packaged ) || ( "$mode" == Historical && "$#" == 3 && "$3" == --historical ) ]] || exit 1
generation_flags=(); acceptance_flags=()
if [[ "$mode" == Packaged ]]; then generation_flags=(--packaged-tls); acceptance_flags=(--packaged); fi
if [[ "$mode" == Historical ]]; then generation_flags=(--historical); acceptance_flags=(--historical); fi
checkpoint=bundle_directory
bundle="$(mktemp -d /tmp/armoney-rpc-ci.XXXXXXXX)"
cleanup() {
  result=$?
  trap - EXIT ERR
  if ! python3 - "$bundle" <<'PY'
import os, pathlib, shutil, stat, sys
path = pathlib.Path(sys.argv[1])
info = path.lstat()
assert path.parent == pathlib.Path('/tmp') and path.name.startswith('armoney-rpc-ci.')
assert path.resolve() == path and stat.S_ISDIR(info.st_mode) and not path.is_symlink()
assert info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700
shutil.rmtree(path)
PY
  then
    printf '%s\n' '{"phase":"rpc_acceptance_wrapper","status":"not_verified","checkpoint":"cleanup","category":"cleanup_failed"}'
    result=1
  fi
  exit "$result"
}
trap cleanup EXIT
checkpoint=generation
python3 -B sso-service/provider/rpc-acceptance/generate-fixture.py --images "$1" --directory "$bundle" --distribution "$2" "${generation_flags[@]}"
checkpoint=acceptance
python3 -B sso-service/provider/rpc-acceptance/run-acceptance.py --manifest "$bundle/manifest.json" "${acceptance_flags[@]}"
checkpoint=complete
