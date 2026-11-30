#!/usr/bin/env bash
# Linux/OpenSSL/JDK prerequisite. Offline generation only; no Docker or network calls.
set +x
set -Eeuo pipefail
umask 077
[[ $# == 1 && "$1" == /* ]] || { echo 'Provide one absolute external credentials directory' >&2; exit 2; }
for tool in openssl keytool realpath stat; do
  command -v "$tool" >/dev/null || { echo 'OpenSSL, JDK keytool and realpath are required' >&2; exit 1; }
done
[[ "$(id -u)" == 0 || "$(id -u)" == 1000 ]] || { echo 'Generate as uid 1000 or root; provision each actual runtime UID separately' >&2; exit 1; }
repository=$(cd "$(dirname "$0")/../.." && pwd -P)
destination=$(realpath -m -- "$1")
[[ "$destination" == "$1" && "$destination" != / ]] || { echo 'Provide a canonical absolute destination without dot components or symlinks' >&2; exit 1; }
[[ "$destination" != *$'\n'* && "$destination" != *$'\r'* && "$destination" != *"'"* ]] || { echo 'Destination is not safe for the external env file' >&2; exit 1; }
case "$destination/" in "$repository/"*) echo 'Credentials must be outside the repository' >&2; exit 1 ;; esac
ancestor="$destination"
while [[ "$ancestor" != / ]]; do
  [[ ! -L "$ancestor" ]] || { echo 'Symlink destinations and ancestors are not allowed' >&2; exit 1; }
  ancestor=$(dirname -- "$ancestor")
done
[[ ! -e "$destination" && ! -L "$destination" ]] || { echo 'Refusing to replace an existing destination' >&2; exit 1; }
[[ -d "$(dirname -- "$destination")" ]] || { echo 'The external parent directory must already exist' >&2; exit 1; }
parent=$(dirname -- "$destination")
[[ "$(stat -c %a -- "$parent")" == 700 && "$(stat -c %u -- "$parent")" == "$(id -u)" ]] || { echo 'External parent must already be mode 0700 and owned by the generator principal' >&2; exit 1; }
mkdir -m 700 -- "$destination"
trap 'status=$?; echo "Credential generation incomplete; external directory retained for owner review; do not overwrite it" >&2; exit "$status"' ERR
mkdir -m 700 -- "$destination/ca" "$destination/secrets"
ca="$destination/ca"
secrets="$destination/secrets"
quiet_openssl() { openssl "$@" >/dev/null 2>&1; }
quiet_keytool() { keytool "$@" >/dev/null 2>&1; }
random_password() { openssl rand -hex 32 | tr -d '\n'; }
random_password > "$ca/password"
random_password > "$secrets/keystore-password"
random_password > "$secrets/truststore-password"
[[ "$(cat "$secrets/keystore-password")" != "$(cat "$secrets/truststore-password")" ]]
quiet_openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -aes-256-cbc \
  -pass "file:$ca/password" -out "$ca/ca.key"
quiet_openssl req -new -x509 -key "$ca/ca.key" -passin "file:$ca/password" \
  -sha256 -days 365 -subj '/CN=ArMoney Replicated Private RPC CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' -out "$ca/ca.crt"

# Fourteen distinct replica keys plus singleton SSO. Primaries retain their
# compatibility DNS identity as an additional exact SAN.
for role in gateway-g1 gateway-g2 auth-a auth-b user-a user-b wallet-a wallet-b payment-a payment-b ledger-a ledger-b assistant-a assistant-b sso-service; do
  alias="$role"
  case "$role" in
    gateway-g1) alias="$role,DNS:app-gateway" ;;
    auth-a) alias="$role,DNS:auth-service" ;;
    user-a) alias="$role,DNS:user-service" ;;
    wallet-a) alias="$role,DNS:wallet-service" ;;
    payment-a) alias="$role,DNS:payment-service" ;;
    ledger-a) alias="$role,DNS:ledger-service" ;;
    assistant-a) alias="$role,DNS:ai-assistant-service" ;;
  esac
  directory="$destination/$role"
  mkdir -m 700 -- "$directory"
  quiet_openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -aes-256-cbc \
    -pass "file:$ca/password" -out "$ca/$role.key"
  quiet_openssl req -new -key "$ca/$role.key" -passin "file:$ca/password" -subj "/CN=$role" -out "$ca/$role.csr"
  printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
    'extendedKeyUsage=serverAuth,clientAuth' "subjectAltName=DNS:$alias" > "$ca/$role.ext"
  quiet_openssl x509 -req -in "$ca/$role.csr" -CA "$ca/ca.crt" -CAkey "$ca/ca.key" \
    -passin "file:$ca/password" -CAserial "$ca/serial" -CAcreateserial -sha256 -days 90 \
    -extfile "$ca/$role.ext" -out "$directory/certificate.crt"
  quiet_openssl pkcs12 -export -inkey "$ca/$role.key" -passin "file:$ca/password" \
    -in "$directory/certificate.crt" -certfile "$ca/ca.crt" -name "$role" \
    -out "$directory/keystore.p12" -passout "file:$secrets/keystore-password"
  quiet_keytool -importcert -noprompt -alias private-rpc-ca -storetype PKCS12 \
    -keystore "$directory/truststore.p12" -storepass:file "$secrets/truststore-password" -file "$ca/ca.crt"
  rm -- "$ca/$role.key" "$ca/$role.csr"
done
{
  printf "RPC_TLS_DIR='%s'\n" "$destination"
  printf 'RPC_TLS_KEYSTORE_PASSWORD=%s\n' "$(cat "$secrets/keystore-password")"
  printf 'RPC_TLS_TRUSTSTORE_PASSWORD=%s\n' "$(cat "$secrets/truststore-password")"
} > "$destination/passwords.env"
# Every generated file is private; the CA remains offline, never a runtime mount.
find "$destination" -type f -exec chmod 600 {} +
if [[ "$(id -u)" == 0 ]]; then chown -R 1000:1000 -- "$destination"; fi
trap - ERR
echo 'Replicated private RPC credentials generated externally; keep ca/ offline and provision each intended runtime file reader'
