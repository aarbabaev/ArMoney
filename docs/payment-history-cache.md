# Optional payment history cache

The cache projects participant-visible payment history. It never owns balances,
payment completion, client idempotency, Saga/outbox state or recovery decisions.
PostgreSQL remains necessary for every cache-eligible request. See
[ADR 0064](adr/0064-optional-payment-history-cache.md) for consistency and measured
tradeoffs. The normal deployment omits `compose.history-cache.yaml` and leaves the
cache disabled.

## Deployment prerequisites

Only an authorized orchestrator may operate the persistent stack. The commands
below describe configuration; this guide does not grant deployment permission.
Provision certificate and secret directories **outside the repository and Docker
build context**. Do not put keys, ACL password hashes, PKCS12 files or real secrets
into `.env.example`, Git, images or evidence output.

The optional overlay requires `HISTORY_CACHE_TLS_DIR` and
`HISTORY_CACHE_SECRETS_DIR`, even when `PAYMENT_HISTORY_CACHE_ENABLED=false`,
because the mounts are explicit. Including the overlay defines a Redis service;
the flag controls Payment cache use. Omit the overlay to avoid provisioning Redis
entirely. Never use `down --volumes` to disable this feature.

Before the first cache deployment, integrate and apply payment migrations V6 and
V7 together with V8 in their normal ascending Flyway order. V8 backfills owner
generations and installs transactional insert/terminal-transition triggers; it
does not rewrite payment values or mappings. The cache development checkout's
V1–V5/V8 set is not a safe reason to deploy ahead of reserved V6/V7.

## External PKI and files

A local credential generator is supplied for a Linux environment with Bash,
OpenSSL and JDK `keytool`. It has no Docker or network operations. Run it as root
or UID 1000 against a new canonical absolute directory outside this checkout,
under an existing private parent. Existing destinations, symlinks and dot-component
paths are rejected. For example, after the operator provisions the private parent:

```bash
bash infra/history-cache/generate-local-credentials.sh /srv/armoney-private/history-cache
```

The directory must not already exist. The generator uses `umask 077`, writes
passwords only to private files, and passes password-file references to OpenSSL
and keytool. It creates `ca/`, `tls/` and `secrets/`; configure the overlay with
the latter two directories. `ca/` holds the encrypted local CA private key and
its separate password and must remain offline and unmounted. Leaves have 90-day
validity and independent server, application-client and observer keys. The
truststore is a Java PKCS12 trusted-certificate entry, with no private key.
Root generation assigns ownership to UID/GID 1000 for Redis; separately provision
the intended Payment file readers without broadening access to everyone.

Generation failure retains an incomplete external directory for owner review.
The script never overwrites it or silently removes it; select a new destination
after reviewing/removing the failed fixture through a separately authorized
operation. Do not run the generator over a production credential directory.
Alternatively, issue the same file contract with an existing private PKI. The CA
must have valid CA/key-signing constraints, leaves must be within validity, and
the chain must be trusted. Never mount any CA private key into a runtime container.

| File in TLS directory | Required contents and consumer |
| --- | --- |
| `ca.crt` | PEM trusted CA/intermediate bundle for Redis client authentication and the observer's server verification; no private key |
| `server.crt` | PEM server leaf and chain, server-auth usage, DNS SAN `history-cache`; include loopback IP SAN `127.0.0.1` for the local health endpoint |
| `server.key` | Matching unattended PEM private key, readable only by Redis's runtime identity and authorized provisioning actors |
| `client.p12` | PKCS12 Payment client private key, client-auth leaf and chain |
| `truststore.p12` | PKCS12 trust anchors for the server chain; no private key |
| `observer.crt` / `observer.key` | Separate client-auth leaf/chain and matching private key for local health checks |

The Java client enforces full certificate-chain and hostname verification for
`history-cache`. An IP address, alternate hostname or untrusted CA is not a
plaintext fallback. Use a new valid server certificate when changing its name.
The Redis listener is TLS-only (`port 0`, `tls-port 6379`) and requires client
certificates. The health script connects locally with its own certificate and
requires an exact `PONG`; Payment readiness does not use that probe.

| File in secrets directory | Required contents |
| --- | --- |
| `app-password` | Independent high-entropy application ACL password |
| `observer-password` | Different independent high-entropy observer ACL password |
| `store-password` | Password protecting both supplied PKCS12 files in this overlay |
| `users.acl` | Redis ACL file matching the users and password hashes below |

Provision raw passwords through secret files. For ACL entries, compute the
Redis-compatible SHA-256 password hash offline over the exact password bytes,
excluding a file's trailing newline. Do not print credentials or hashes in
validation logs. `#APP_SHA256` and `#OBSERVER_SHA256` below are placeholders for
`#` followed by the corresponding 64 lowercase hexadecimal hash; this template
is not a working credential file.

```text
user default reset off
user payment-history reset on #APP_SHA256 ~armoney:payment-history:v1:* -@all +auth +get +set +del +ping +hello
user cache-observer reset on #OBSERVER_SHA256 -@all +auth +ping +info
```

The application issues GET, SET with an expiry, and DEL for rejected entries.
The generated role also allows PING and HELLO for connection/protocol diagnostics;
it has no EVAL, scripting, CONFIG, INFO, key scan, transaction or pub/sub permission.
The observer allows AUTH, PING and INFO only, with no key access. INFO is private
operator diagnostic data, not a financial read or authority. Do not
grant the privileged test fixture's inspector identity to runtime containers.
The application key prefix is exactly `armoney:payment-history:v1:`. Remaining
components bind owner UUID, committed generation, legacy/keyset mode, limit and
decoded timestamp/UUID boundary. Complete keys and values are HMAC authenticated
before parsing, using an internal-key cache-specific purpose. Redis data is
private financial data: HMAC is not encryption.

Restrict external directory ACLs to authorized provisioning actors. Redis runs
as UID/GID `1000:1000`; Payment runs as the image's non-root `bank` user. Set host
file ownership/access so each intended container can read only its mounted
files. File-backed Compose secrets do not guarantee host ownership/mode changes.
On Windows, verify the Docker engine's file-sharing and NTFS permissions rather
than assuming Unix mode bits enforce confidentiality. Do not solve access errors
by making private files world-readable. Read-only mounts and `create_host_path:
false` prevent silently creating absent bind paths, but do not establish correct
permissions or certificate contents.

## Configuration and readiness

Set the three non-secret deployment variables in a private environment file:

```text
PAYMENT_HISTORY_CACHE_ENABLED=true
HISTORY_CACHE_TLS_DIR=<absolute external TLS directory>
HISTORY_CACHE_SECRETS_DIR=<absolute external secrets directory>
```

To render the explicit base and overlay without applying them:

```powershell
docker compose --env-file <private-environment-file> -f compose.yaml -f compose.history-cache.yaml config --quiet
```

Use `--quiet`; rendered environment output can contain unrelated service secrets.
Rendering validates interpolation and the Compose model, not mounted files, TLS,
ACL authentication, permissions, container health or migrations. Any later
deployment or runtime acceptance must remain within the owner's authorization.
Do not add the user's local override to disposable evidence runs.

The overlay supplies these Payment settings:

| Setting suffix under `PAYMENT_HISTORY_REDIS_` | Overlay value |
| --- | --- |
| `HOST` / `PORT` / `USERNAME` | `history-cache` / `6379` / `payment-history` |
| `PASSWORD_FILE` | `/run/secrets/history-cache-app-password` |
| `CA_STORE_PATH` / `CLIENT_STORE_PATH` | `/run/history-cache/truststore.p12` / `/run/history-cache/client.p12` |
| `CA_STORE_PASSWORD_FILE` / `CLIENT_STORE_PASSWORD_FILE` | `/run/secrets/history-cache-store-password` |

Non-Compose callers can use the corresponding direct password variables instead
of `_FILE`, but cannot set both forms. Enabled mode requires valid local trust and
client material; malformed local configuration fails startup. Redis availability
itself is not required to construct the client. There is no plaintext mode and
no TLS-verification bypass.

The Redis service has no published host port and is attached only to its private
internal network. Payment joins that network and the existing bank network.
There is no Redis `depends_on` readiness gate for Payment. Health readiness
remains a database check; history falls back to PostgreSQL on cache failure,
and transfers/recovery do not call Redis.

## Bounds, failures and rotation

Redis uses a 64 MiB `maxmemory` budget and `allkeys-lru` eviction, a 128 MiB
container limit, 64 client connections, no persistent volume, and disabled RDB
and AOF. Entries expire after 30 seconds without sliding refresh. The application
accepts at most 101 rows and 512 KiB per encoded entry. That byte check occurs
after Jedis receives a bulk reply, so it does not prevent a larger transport
allocation from an untrusted Redis peer.

The client pool is eight connections with a 10 ms pool wait, 100 ms connection
and socket timeouts, and no command retries. Fixed-size coordination uses 64
lock stripes, eight fill permits and a 150 ms stripe wait. A one-second circuit
bypasses repeated cache failures. DNS resolution and multiple destination
addresses are outside a single socket timeout; these settings are not a strict
whole-request deadline. The existing HTTP/client limits still apply.

Insertions and terminal transitions invalidate both owners through committed
PostgreSQL generations, even while Redis is offline. Rollback also rolls back
the generation. Stale fills remain under old generation keys until eviction or
expiry; subsequent reads cannot address them. A Redis restart loses projections
and causes ordinary misses. Database failure is not hidden by cached data.

Renew certificates before expiry using the external PKI. Coordinate file and
ACL/password replacement, then perform authorized service restarts as needed
to close old pooled TLS sessions and load new credentials. Do not disable
verification to work around a rotation error. Internal key rotation invalidates
old cache signatures; its broader service-key effects require normal coordination.
After a database restore that can rewind generation values, discard the disposable
Redis cache before re-enabling reads; do not assume generations survived a restore.

To disable Payment caching, set the flag false and perform the authorized Payment
reconfiguration. Runtime cache counters then remain absent. Removing the overlay
and its standalone Redis service is a separate authorized operation; retain all
banking database resources and migrations. No cache rollback requires changing
payments, balances or ledger records.

## Telemetry and measurement

The authenticated private metrics endpoint exports cumulative process-local
counters, without owner/key labels or Redis probes:

| Counter | Meaning |
| --- | --- |
| `armoney_history_cache_reads_total` | Eligible read attempts after a successful authoritative generation lookup |
| `armoney_history_cache_hits_total` | Validated cache hits, including a coalesced reader served after its initial miss |
| `armoney_history_cache_misses_total` | Initial lookups that did not produce a valid cached projection |
| `armoney_history_cache_fallbacks_total` | Read attempts bypassing cache work because of unavailability/coordination bounds, or encountering a cache-write failure; counted at most once per read |
| `armoney_history_cache_corruptions_total` | Entries rejected by integrity, format or visibility validation |

Hit ratio is `hits / reads`. **Do not use `hits / (hits + misses)`**: coalesced
readers can count in both hits and initial misses. Counter snapshots do not
decrease during a process lifetime; process restart resets their source. Disabled
cache counters are missing, rather than healthy zeroes. No Redis memory metric
is exported by the application. The observer can inspect private INFO diagnostics
without key access; benchmark memory inspection uses a separate privileged
identity in disposable test fixtures only.

The reproducible benchmark uses 20 owners and 20,000 synthetic read fixtures,
timestamp ties, three endpoint modes, 80% traffic on eight hot owners, a fixed
seed of 400040, 300 warmup requests and 2,000 measured requests per run, with
three repetitions at one and eight clients. Its raw artifacts are:

- Original pre-cache run: `payment-service/build/reports/history-cache-benchmark-uncached.json`.
- Paired comparison: `payment-service/build/reports/history-cache-benchmark-comparison.json`.
- Test XML: `payment-service/build/test-results/integrationTest/`.

The preserved pre-cache artifact SHA-256 is
`6948c42d7adf9ff08973cf11e8fd28e1cd960b42470237676d6c8dc7b82b8e79`.
The latest paired module-check run observed cached p95 2.423–3.3365 ms and p99
2.6875–4.1444 ms, versus uncached 3.4926–6.2635 ms and 3.9041–9.5254 ms.
An earlier run had one first-page p99 regression at eight clients, 5.748 ms versus
5.556 ms. Local timings vary; they do not establish a production latency guarantee.

Each uncached run executed 2,000 history SELECTs. Cached runs executed 3, then 0
history SELECTs and **2,000 generation SELECTs every run**. Thus steady-state
database query count remains one per request while expensive history reads fall.
The first run hit 1,997/2,000 reads, then all 2,000; no benchmark fallback or
corruption was observed. Sixty keys used 2,595,384–2,719,336 Redis bytes, with a
2,749,872-byte peak including server overhead. The benchmark did not cause
evictions; a separate integration case forces LRU eviction and TTL expiry.

The latest checks passed 272 Payment tests and 48 platform-runtime tests without
skips. Real isolated PostgreSQL/mTLS Redis tests cover owner isolation, creation
and terminal invalidation on both instances, rollback, bounded opposite-direction
writers, slow-fill races, corrupt/copied/oversized entries, cursor validation on
hits, eviction, expiry, outage, restart and invalid TLS/credentials. Synthetic
history statuses do not establish ledger movement or balances. On Docker restart,
the disposable fixture rediscovers reassigned host ports when recreating clients;
no fixed host-port workaround is installed in runtime configuration.

The generator's offline guard suite can be run without usable credentials or
network access:

```bash
python3 scripts/test-history-cache-credentials.py
```

It uses failing crypto stubs to verify rejected paths/UIDs, preservation and
incomplete-directory behavior. It does not establish valid certificate generation,
PKCS12 interoperability, ACL loading or runtime acceptance. The symlink case
requires native symlink creation support; missing privilege is a blocked/failing
prerequisite, not a skipped check. On this Windows host, eight guard cases passed
and the native symlink case was blocked by that privilege. The same suite then
passed all nine cases in WSL, including real Linux symlinks, without skips.
Actual OpenSSL/keytool generation then passed in an isolated helper pinned to
image ID `sha256:7cf4aea277ca4c4710b769b39aa91dac34d51c313cfddc0065d76acc718b7460`.
It ran as UID 1000, without network, added capabilities, a Docker socket or private
host mounts; generated credentials existed only in its private `/proof` tmpfs.
Checks verified 0700 directories/0600 files and ownership, the separate encrypted
CA, exact TLS layout, independent password files and ACL hashes/roles, 90-day
leaves with intended-only EKUs, all three server SANs, rejected wrong hostname
and certificate purpose, matching keys, a Java trusted-certificate-only truststore,
the client private-key entry with its CA chain, and unchanged files after a
refused second generation. Captured inspection output was not printed; only
sanitized assertions were retained. The container exited and its generated keys
were discarded. This developer proof does not establish Redis ACL loading,
actual server/client TLS handshakes, deployment file access or independent review.

Independent review, exact-head CI and disposable Compose acceptance
remain required before delivery. A rendered Compose file is not evidence that
an external certificate bundle works under the production container identities.

For that disposable runtime acceptance, verify the **actual external** ACL file,
certificates and non-root file access, not just the test fixture's credentials:

- Payment's role may GET/SET/DEL only keys under the exact history prefix; a
  foreign prefix and INFO, CONFIG, EVAL, SCAN and ACL administration are denied;
  PING and HELLO are the only additional connection diagnostics.
- The observer may authenticate, PING and INFO, but cannot GET, SET, CONFIG or
  administer ACLs. The default user is off; wrong credentials fail.
- The server rejects plaintext and missing/untrusted client certificates. The
  Payment client rejects a hostname mismatch or untrusted server chain.
- Health succeeds only for an authenticated `PONG`. An authentication error must
  fail health even when a CLI command happens to return exit code zero.
- With the owning database available, Redis loss does not change Payment
  readiness or command/recovery behavior; history uses database fallback, and
  restart rebuilds projections without restoring obsolete generations.

Record outcomes without password/hash/key/certificate contents or customer data.
No cache memory setting or these functional checks establishes a strict Java heap
bound for a bulk reply received before its application size check.

Disposable operational gate
---------------------------

The orchestrator may run `scripts/history-cache-operational.py` after independent
review. Under the serialized build lease, use JDK 21 to compile
`:payment-service:compileTestJava :payment-service:installDist`. Package only
`HistoryCacheOperationalProbe.class` and its own inner classes in `probe/probe.jar`,
with the normal checked Payment runtime JARs in `lib/`. Never package the test
output directory or Saga/funding fixtures. Freeze the committed revision, the
gate's source hashes and every archive entry in the strict manifest.

The CLI requires an explicitly reviewed local Docker context and daemon ID,
the approved helper image ID, archive/manifest paths and SHA-256 values, the
committed revision and a new external receipt path. It rejects remote contexts
before daemon requests and refuses existing resources. Generated credentials
stay in fresh private volumes; readers use UID 1000 and separate 0600 files.
The trusted setup helper has only CHOWN/DAC_OVERRIDE; application and probe
readers have no added capabilities. No host ports, banking database, financial
funding, network package installation or application Docker socket is used.

The gate exercises Redis TLS/ACL behavior and the actual Payment TLS/Jedis/cache
adapter, including expiration, health and restart. It permits at most two running
containers, limits Redis to 128 MiB and the helper to 256 MiB, and bounds each
command to 120 seconds. A passing receipt establishes only disposable cache
operations. It does not establish financial workflows, Windows bind-mount
permissions, database generation correctness or production readiness. Keep
failed receipts and closed setup diagnostics; any assertion or cleanup residue
fails the gate. Source review and offline tests are not runtime success.
