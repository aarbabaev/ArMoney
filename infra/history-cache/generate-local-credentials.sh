#!/usr/bin/env bash
# Linux/OpenSSL/JDK prerequisite. Creates external credentials only; no network or Docker calls.
set +x
set -Eeuo pipefail
umask 077
[[ $# == 1 && "$1" == /* ]] || { echo 'Provide one absolute external credentials directory' >&2; exit 2; }
for tool in openssl keytool realpath; do
  command -v "$tool" >/dev/null || { echo 'OpenSSL, JDK keytool and realpath are required' >&2; exit 1; }
done
[[ "$(id -u)" == 0 || "$(id -u)" == 1000 ]] || { echo 'Generate as uid 1000 or root for the pinned Redis image user' >&2; exit 1; }
repository=$(cd "$(dirname "$0")/../.." && pwd -P)
destination=$(realpath -m -- "$1")
[[ "$destination" == "$1" && "$destination" != / ]] || { echo 'Provide a canonical absolute destination without dot components or symlinks' >&2; exit 1; }
case "$destination/" in "$repository/"*) echo 'Credentials must be outside the repository' >&2; exit 1 ;; esac
ancestor="$destination"
while [[ "$ancestor" != / ]]; do
  [[ ! -L "$ancestor" ]] || { echo 'Symlink destinations and ancestors are not allowed' >&2; exit 1; }
  ancestor=$(dirname -- "$ancestor")
done
[[ ! -e "$destination" && ! -L "$destination" ]] || { echo 'Refusing to replace an existing destination' >&2; exit 1; }
[[ -d "$(dirname -- "$destination")" ]] || { echo 'The external parent directory must already exist' >&2; exit 1; }
mkdir -m 700 -- "$destination"
trap 'status=$?; echo "Credential generation incomplete; external directory retained for owner review; do not overwrite it" >&2; exit "$status"' ERR
mkdir -m 700 -- "$destination/ca" "$destination/tls" "$destination/secrets"
ca="$destination/ca"
tls="$destination/tls"
secrets="$destination/secrets"
quiet_openssl() { openssl "$@" >/dev/null 2>&1; }
quiet_keytool() { keytool "$@" >/dev/null 2>&1; }
random_password() { openssl rand -hex 32 | tr -d '\n'; }
random_password > "$ca/password"
random_password > "$secrets/app-password"
random_password > "$secrets/observer-password"
random_password > "$secrets/store-password"

# The encrypted CA key and its password remain separate from all runtime mounts.
quiet_openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -aes-256-cbc \
  -pass "file:$ca/password" -out "$ca/ca.key"
quiet_openssl req -new -x509 -key "$ca/ca.key" -passin "file:$ca/password" \
  -sha256 -days 3650 -subj '/CN=ArMoney Local History Cache CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' -out "$ca/ca.crt"
cp -- "$ca/ca.crt" "$tls/ca.crt"

issue_leaf() {
  local name="$1" usage="$2" key="$3" certificate="$4"
  quiet_openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$key"
  quiet_openssl req -new -key "$key" -subj "/CN=$name" -out "$ca/$name.csr"
  {
    printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' "extendedKeyUsage=$usage"
    if [[ "$usage" == serverAuth ]]; then
      printf '%s\n' 'subjectAltName=DNS:history-cache,DNS:localhost,IP:127.0.0.1'
    fi
  } > "$ca/$name.ext"
  quiet_openssl x509 -req -in "$ca/$name.csr" -CA "$ca/ca.crt" -CAkey "$ca/ca.key" \
    -passin "file:$ca/password" -CAserial "$ca/serial" -CAcreateserial -sha256 -days 90 \
    -extfile "$ca/$name.ext" -out "$certificate"
}
issue_leaf history-cache serverAuth "$tls/server.key" "$tls/server.crt"
issue_leaf payment-history clientAuth "$ca/client.key" "$ca/client.crt"
issue_leaf cache-observer clientAuth "$tls/observer.key" "$tls/observer.crt"
quiet_openssl pkcs12 -export -inkey "$ca/client.key" -in "$ca/client.crt" -certfile "$tls/ca.crt" \
  -name payment-history -out "$tls/client.p12" -passout "file:$secrets/store-password"
quiet_keytool -importcert -noprompt -alias history-cache-ca -storetype PKCS12 \
  -keystore "$tls/truststore.p12" -storepass:file "$secrets/store-password" -file "$tls/ca.crt"
rm -- "$ca/client.key"

# Password files contain no newline, so the digest covers exactly the runtime password bytes.
app_hash=$(openssl dgst -sha256 -r "$secrets/app-password" | cut -d ' ' -f 1)
observer_hash=$(openssl dgst -sha256 -r "$secrets/observer-password" | cut -d ' ' -f 1)
[[ "$app_hash" =~ ^[a-f0-9]{64}$ && "$observer_hash" =~ ^[a-f0-9]{64}$ ]]
{
  printf '%s\n' 'user default reset off'
  printf 'user payment-history reset on #%s ~armoney:payment-history:v1:* -@all +auth +get +set +del +ping +hello\n' "$app_hash"
  printf 'user cache-observer reset on #%s -@all +auth +ping +info\n' "$observer_hash"
} > "$secrets/users.acl"
unset app_hash observer_hash

# Never broaden permissions. Payment's separate non-root identity needs explicit host provisioning.
if [[ "$(id -u)" == 0 ]]; then chown -R 1000:1000 -- "$destination"; fi
trap - ERR
echo 'Credentials generated externally; keep ca/ offline and provision intended non-root file readers'
