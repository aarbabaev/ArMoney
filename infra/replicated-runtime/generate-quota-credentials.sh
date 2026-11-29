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
  -sha256 -days 365 -subj '/CN=ArMoney Dedicated Admission CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' -out "$ca/ca.crt"

for role in redis-quota gateway-g1 gateway-g2 initializer observer; do
  directory="$destination/$role"
  mkdir -m 700 -- "$directory"
  quiet_openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -aes-256-cbc \
    -pass "file:$ca/password" -out "$ca/$role.key"
  quiet_openssl req -new -key "$ca/$role.key" -passin "file:$ca/password" -subj "/CN=$role" -out "$ca/$role.csr"
  usage=clientAuth
  [[ "$role" != redis-quota ]] || usage=serverAuth
  printf '%s\n' 'basicConstraints=critical,CA:FALSE'  'keyUsage=critical,digitalSignature' \
    "extendedKeyUsage=$usage" "subjectAltName=DNS:$role" > "$ca/$role.ext"
  quiet_openssl x509 -req -in "$ca/$role.csr" -CA "$ca/ca.crt" -CAkey "$ca/ca.key" \
    -passin "file:$ca/password" -CAserial "$ca/serial" -CAcreateserial -sha256 -days 90 \
    -extfile "$ca/$role.ext" -out "$directory/certificate.crt"
  quiet_openssl pkcs12 -export -inkey "$ca/$role.key" -passin "file:$ca/password" \
    -in "$directory/certificate.crt" -certfile "$ca/ca.crt" -name "$role" \
    -out "$directory/keystore.p12" -passout "file:$secrets/keystore-password"
  quiet_keytool -importcert -noprompt -alias quota-ca -storetype PKCS12 \
    -keystore "$directory/truststore.p12" -storepass:file "$secrets/truststore-password" -file "$ca/ca.crt"
  # Redis/OpenSSL consumers need PEM keys. The offline encrypted CA key
  # stays under ca/ and is never mounted into a runtime container.
  quiet_openssl pkey -in "$ca/$role.key" -passin "file:$ca/password" -out "$directory/key.pem"
  cp -- "$ca/ca.crt" "$directory/ca.crt"
  rm -- "$ca/$role.key" "$ca/$role.csr"

done
# Independent ACL passwords; never shared with RPC, purpose or history keys.
for role in gateway-g1 gateway-g2 initializer observer; do
  random_password > "$secrets/$role-password"
done
openssl rand -base64 32 | tr -d '\n' > "$secrets/owner-hmac"
# Password hashes avoid plaintext passwords in the server ACL file.
{ 
  echo 'user default off'
  for role in gateway-g1 gateway-g2; do
    hash=$(openssl dgst -sha256 -r "$secrets/$role-password" | cut -d ' ' -f 1)
    printf 'user %s on #%s ~armoney:quota:v1:* -@all +auth +evalsha +time +hmget +hlen +pttl +type +hset +hincrby +del +script|exists\n' "$role" "$hash"
  done
  hash=$(openssl dgst -sha256 -r "$secrets/initializer-password" | cut -d ' ' -f 1)
  printf 'user initializer on #%s ~armoney:quota:v1:* -@all +auth +evalsha +time +dbsize +exists +type +hmget +hlen +pttl +hset +script|load +script|exists\n' "$hash"
  hash=$(openssl dgst -sha256 -r "$secrets/observer-password" | cut -d ' ' -f 1)
  printf 'user observer on #%s ~armoney:quota:v1:* -@all +auth +time +hmget +hlen +pttl +type +script|exists\n' "$hash"
} > "$destination/users.acl"
# Every generated file is private; the CA remains offline, never a runtime mount.
find "$destination" -type f -exec chmod 600 {} +
if [[ "$(id -u)" == 0 ]]; then chown -R 1000:1000 -- "$destination"; fi
trap - ERR
echo 'Dedicated admission credentials generated externally; keep ca/ offline and provision each intended runtime file reader'
