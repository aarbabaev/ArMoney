# Disposable Saga acceptance (#32/#33)

Status: source harness under review; no runtime PASS is recorded here. The four
core paths and full boundary orchestration are implemented in
`scripts/saga-smoke.py`; the complete #33 boundary
matrix is source-wired but requires built, audited separate acceptance artifacts
and actual isolated execution. `--suite full` fails before fixture mutation when
its artifact specification is absent or invalid. Core success
must not close #33 or establish deployment readiness.

## Isolation and root-job contract

The Kafka CI job invokes `scripts/run-saga-ci.sh` after the existing isolated
daemon check and Kafka transport/restore acceptance. The entrypoint requires a
clean exact checkout, builds the normal distributions and excluded fixture JARs,
and packages only those distributions with pinned JRE tooling. PostgreSQL, curl,
JRE and network-fault tooling use explicit approved repository digests, inspected
before adoption. Markers, packaging contexts and reports remain outside the
checkout. Sanitized reports are retained under `/artifacts/saga-ci/`; this source
wiring does not assert that a full run has passed. Payment, Ledger and shared
runtime production changes select the Kafka acceptance job.

The entrypoint has a two-hour outer acceptance timeout with sixty seconds for
graceful guarded cleanup before forced termination. Timeout or cancellation
always fails and records `cleanup_verified=false`; custody metadata is retained
before execution so interrupted runs remain diagnosable. A forcibly terminated
process can leave owned disposable resources for diagnosis. Never use blanket resource deletion
to bypass inventory checks. The isolated CI controller removes its own daemon
and workspace after the job; the persistent user daemon is never its target.

The delayed-result case waits for the original command's broker publication
before stopping Payment handlers. It establishes delayed result consumption and
eventual reconciliation, but does not independently prove an observed concurrent
event-versus-lookup race. That remains a separate acceptance gap.

Only the root-owned disposable GitHub DinD job executes this financial fixture.
The script requires `CI=true`, `ARMONEY_DISPOSABLE_CI=true`, the exact checked-out
`GITHUB_WORKSPACE` under `/work`, no local Compose overrides or `.env`, and
`DOCKER_HOST=unix:///run/inner-docker/docker.sock` with no Docker context. Every
Docker command explicitly selects that socket; there is no host/default-daemon
fallback. It builds no images and touches no persistent user stack.

Root creates a fresh UUID `N`, prebuilds the current service artifacts and records
their immutable local image IDs. User/Wallet/Payment/Ledger images must carry
`io.armoney.saga.source-revision=<checked-out SHA>`; the marker SHA must equal
`git rev-parse HEAD`, with an empty tracked/untracked working-tree status. The marker is a new regular, non-linked JSON file under
`/work`, at most 8 KiB, containing exactly:

```json
{
  "version": 1,
  "project": "armoney-saga-test-<N>",
  "kafka_project": "armoney-kafka-test-<N>",
  "bank_network": "armoney-saga-test-<N>_bank",
  "kafka_network": "armoney-kafka-test-<N>_kafka",
  "docker_host": "unix:///run/inner-docker/docker.sock",
  "daemon_id": "<actual inner docker info ID>",
  "source_revision": "<40 lowercase hex>",
  "images": {
    "user": "sha256:<64 hex>", "wallet": "sha256:<64 hex>",
    "payment": "sha256:<64 hex>", "ledger": "sha256:<64 hex>",
    "postgres": "sha256:<64 hex>", "curl": "sha256:<64 hex>",
    "netadmin": "sha256:<64 hex>"
  }
}
```

The shown placeholders are documentation, not runnable pins. Root records PostgreSQL/curl tooling by immutable ID too. The `netadmin` ID
must inspect with RepoDigest `docker@sha256:3f3c01aaaebf7cce837356b688b7c059a4749f10bd7660dec7c58fc454a283f0`
(the root-approved Docker 29.8.1 DinD tooling image); its daemon entrypoint is never run. Example invocation:

```sh
python3 -B scripts/saga-smoke.py --self-test
python3 -B scripts/saga-smoke.py --project "armoney-saga-test-$N" \
  --fixture-marker "/work/saga-marker-$N.json" --suite core
```

Both projects must be absent by label and reserved name before adoption. Kafka
uses the existing credential generator, PKCS12 stores, format/start/topic tools,
three controllers/brokers, TLS hostname verification, RF3/minISR2 and exact
Payment/Ledger ACLs from `compose.kafka.yaml`. The bank file supplies four fresh
databases, User/Wallet and two Payment/two Ledger processes sharing their owning
databases and the existing handler consumer groups. Only those four handlers may
bridge to the private Kafka network; no bank or broker host ports are published.
Applications run as UID/GID 1000 so the generated owner-only TLS files remain
readable without relaxing their permissions.

The Saga runner validates the union of both inventories, immutable image/container
IDs, Compose source, labels, mounts, network membership and private credentials
paths. Kafka-only guards remain unchanged. Cleanup first removes admitted bank
containers/volumes/network, then runs Kafka's existing guarded cleanup. Unknown
resources fail closed instead of being deleted. Secrets and raw SQL/Kafka output
stay out of logs. No unconditional Compose `down --volumes` is an escape hatch.

## Four core paths

1. Real private Payment HTTP admission → persisted Kafka command → real Ledger
   inbox/post/result outbox → Kafka result → Payment terminal/notifications.
   Baseline requires `result_event_id`, so reconciliation alone cannot pass it.
2. Insufficient funds produces retained Ledger rejection, no transfer and one
   requester notification. It cannot become success through a transport retry.
3. Concurrent identical requester keys across both Payment instances converge
   on one payment; changed payload returns 409. Publish the actual retained
   command bytes again with the Payment TLS principal, wait for committed group
   offsets to catch up and verify one transfer/result/notification set. This is
   duplicate-delivery evidence, not proof that an ACK was lost.
4. Stop all brokers, accept durable PENDING, kill one Payment and one Ledger
   process, then restore brokers while leaving that pair down. Require actual
   one-member groups and recovery through the surviving handlers. Restart the
   killed pair and require two-member groups again.

Synthetic profiles and wallets are created through their real HTTP adapters.
The sole funding SQL inserts a clearing account and immutable balanced transfer,
following the existing CI-only ledger fixture. No balance overwrite, mocked
posting or fabricated terminal state is allowed. Check transfer uniqueness,
materialized balances against `postings`, zero global posting sum, Kafka payment
mode/Saga identity and exact notification cardinality. Email is disabled; this
does not claim email-delivery acceptance or public gateway/auth acceptance.

The core report records nearest-rank p95/p99 admission/terminal times, sample
count, observed consumer-group lag and outage-to-terminal recovery time. The
current load model is sequential HTTP probe containers, whose startup/inspection
overhead is included; it is not a production throughput benchmark. No latency or
recovery SLA is invented. Reproducible concurrent load belongs to full #33.

## Opaque-TLS network ACK-loss case

`--suite network-ack` runs core first, then stops Payment B and warms every
command partition through A alone. One admitted helper uses the root-pinned
DinD tooling image with its daemon entrypoint replaced by a bounded `sh` sleep;
only `iptables` is executed inside it. Its sole capability is NET_ADMIN with
ALL dropped, no-new-privileges, read-only root, no host bind/socket/device/ports,
and exactly `container:<frozen Payment A ID>` network mode. A tmpfs overlays the
image-declared `/var/lib/docker`; no daemon or anonymous Docker-data volume starts.
Each firewall operation rechecks the helper and its owned, running Payment peer.

The rule drops only inbound TCP source port 9092, tagged by this run UUID. It does
not inspect/decrypt TLS or change certificates, hostname verification, broker ACLs
or producer bytes. Install intent is recorded before the exec; if that response
is lost, cleanup reobserves and deletes only the exact UUID-tagged rule when
present, and verifies absence before helper teardown. No broad flush is used.
Before restoration require the real Ledger inbox, transfer
and result outbox, Payment's original command still unpublished with a deferred
lease, and a positive drop counter. Payment B stays stopped to exclude another
relay. Remove the exact rule in `finally` **before** any namespace teardown, then
resume B and require same event/hash, eventual publish mark, one transfer and
one notification set. No claim of precise ACK loss is made without this evidence.
An ownership mismatch aborts before iptables; unknown resources are not cleaned.

## Full boundary matrix and artifact contract

Root approved separate service `src/sagaAcceptance/java` launcher artifacts;
normal distributions must exclude these classes/JARs. Production constructors
use package-private observers with default no-op behavior, no public debug
endpoints and no production fault environment switch. Root/owners must audit
normal JAR absence before execution. The launchers wrap the real service-owned
Kafka adapter, never a replacement financial implementation.

CLI for the owner-supplied fully qualified Payment/Ledger acceptance Main:

```text
java -cp <fixture-JAR>:<normal-installDist-lib/*> <owner-acceptance-Main>
  --phase consumed|published --marker <absolute-owned-path>
  --hold-ms 30000 --max-run-seconds 120
```

For full execution, root builds each owner's `sagaAcceptanceJar` and normal
`installDist`/isolation checks under the serialized build lease. Supply
`--suite full --fixture-spec /work/<new-spec>.json` with this exact schema:

```json
{"version":1,"source_revision":"<same SHA>","artifacts":{
  "payment":{"path":"/work/<checkout>/payment-service/build/libs/<name>-saga-acceptance.jar","sha256":"<64 hex>"},
  "ledger":{"path":"/work/<checkout>/ledger-service/build/libs/<name>-saga-acceptance.jar","sha256":"<64 hex>"}
}}
```

The runner validates SHA/path/size/class ownership and inspects the actual normal
installDist JARs for launcher absence, then copies each fixture JAR to its new
owned runtime directory. Full fault-profile sidecars mount only that JAR read-only,
the dedicated TLS principal read-only and the new marker directory read/write;
normal handlers for that responsibility are stopped, not silently reconfigured.
Payment HTTP admission happens before its normal handlers stop; the fixture runs
only real Kafka recovery against that retained command. Normal images are not
replaced by fixture builds. A marker from an unrelated record cannot pass the
known retained payload-hash check.

Both `CI=true` and `ARMONEY_SAGA_ACCEPTANCE_ISOLATED=true` are required. Unknown
arguments fail; hold range is 1..120000 ms, run range 1..300 seconds. Marker parent
is an owned volume with no symlinks. Markers contain exactly `phase`, `topic`, `partition`, `offset`, `hash`, `pid`
(the PID is a positive integer), never key/body/account/contact/credential data. Boundary
timeout exits nonzero rather than silently advancing. Only a root-created
zero-length regular `<marker>.release` with the same owner in the same protected
parent permits an explicit observer return. The post-conditional-mark witness is
`<marker>.ack-attempted`, with the same six fields, created only after the real
mark method returns. No release watcher/file logic is present in production.

| Required case | Evidence required before PASS |
| --- | --- |
| Ledger and Payment consumed boundary | Hold after actual DB return, before offset commit. Match marker hash to retained event; verify durable DB effect and committed group offset ≤ record offset. Kill exact admitted process; surviving handler replays safely and advances offset past the record. |
| Ledger and Payment published boundary | Hold after actual producer future ACK, before local outbox mark. Verify broker metadata and still-unmarked outbox, kill process, reclaim fenced lease and republish original bytes. One financial/terminal effect. This is the application ACK window, not network ACK loss. |
| Broker network ACK loss | The `network-ack` case above must pass in actual isolated CI: broker acceptance plus deferred/unpublished original command and dropped broker responses, same-ID recovery and no double debit. No manual replay substitute or TLS bypass. |
| Delayed/lost result versus reconciliation | Retained command/result evidence, unchanged IDs, PENDING while uncertain and one terminal transaction when event/lookup race. |
| Concurrent relays/stale leases/rebalance | Two actual instances/groups; wait the real outbox lease (30 seconds for Payment, 60 seconds for Ledger), observe a peer claim with a different token and publish mark, explicitly release the old observer, require its post-mark-attempt witness and unchanged event/hash/publish timestamp. An AFTER UPDATE audit copies only this event�s lease/attempt/publish metadata; remove it in finally before load. Offset never skips an unfinished prefix; duplicate result cannot duplicate notifications. |
| Repeatable multi-instance load/recovery | Admit 32 distinct payments from four funded synthetic owners with concurrency eight while brokers are stopped; kill one handler pair, recover with the survivors, record p95/p99, lag and recovery interval, and reconcile every accepted payment/journal. Fault-inclusive times and probe overhead are labelled; no SLA or production throughput claim. |

Also retain the Saga contract's malformed/conflicting/oversized/unauthorized
record, rollback, quorum-confirmation, incident-fence and transport rollback
acceptance gates. Service database tests and Kafka infrastructure checks provide
their scoped evidence; they do not replace real cross-service failure acceptance.
Root integrates workflow selection/artifact retention only after script review;
no workflow or persistent Compose file is changed by this harness slice.

The boundary harness holds observers for at most 120 seconds. Stale-publisher
cases allow 75 seconds for natural lease expiry (the production ledger lease
remains 60 seconds), then 20 seconds for a peer acknowledgement and 10 seconds
for explicit release and the stale-attempt witness, leaving a 15-second margin.
No lease timestamp is shortened or updated by fixture SQL. Ownership uses the
effective numeric Linux UID from `/proc/self/status` and the parent's nofollow
`unix:uid`; it does not require a passwd entry or `user.name`. Missing or malformed
process UID data and unavailable Unix attributes fail closed.

Only the stale Payment published-boundary case keeps both admitted Ledger
processes stopped after durable admission, before brokers and the fixture resume.
They remain unavailable through natural lease expiry, peer publication, stale
ACK release and audit stability. This prevents a concurrent confirmed-missing
lookup from legitimately requeuing the same command while the publisher is held.
Both Ledger processes are restored in failure-safe cleanup before terminal and
financial reconciliation checks. Other boundaries and the separate delayed-result
reconciliation case retain their original topology and assertions. No production
SQL, lease timestamp, event identity or wait budget changes. Fresh complete Saga
acceptance remains required for this fixture isolation.

The isolated artifacts also contain a dependency-free ownership regression main,
`com.arman.bank.paymentservice.infrastructure.SagaAcceptanceOwnershipRegression`
(and the equivalent `ledgerservice` class). Run each with `--linux` in the owned
Linux CI fixture image as numeric UID 1000 without a passwd entry, using the
fixture JAR as the classpath. This mode requires that actual UID and unmapped
account, sets `user.name` to `?`, accepts an owned parent, and rejects foreign
ownership, parent and ancestor symlinks, and replacement of an accepted parent
with a symlink to a foreign-owned directory. With no arguments it runs only
portable UID parsing checks; that does not establish Linux filesystem coverage.

Marker parents must remain trusted and quiescent under the disposable CI root's
control. Ownership and symlink checks occur before operations; they do not pin a
directory descriptor or file identity across check/create/write. The replacement
regression replaces the parent before validation and does not prove resistance
to concurrent filesystem replacement.
