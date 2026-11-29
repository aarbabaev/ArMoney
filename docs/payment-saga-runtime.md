# Optional Payment/Ledger Kafka runtime

`compose.payment-saga.yaml` connects the existing Payment and Ledger applications
to an already provisioned Kafka cluster. This is source wiring, not a deployment
or acceptance result. Before owner-authorized use, require green required CI on
the exact integrated source revision, independent financial/security review and
the complete disposable [Saga acceptance](saga-acceptance.md) proof. Manual proof
does not establish GitHub CI success. Workers must not operate the persistent stack.

## Prerequisites and scope

Apply the normal append-only migrations in ascending order. Payment includes
V6 Kafka Saga state, V7 transaction SMS outbox and V8 history cache versions;
Ledger includes V4 Kafka command inbox/result outbox. Do not cherry-pick a later
migration into an older binary or reset Flyway history. Preserve existing database
identities, bank network, Compose project and data volumes.

The separately operated [Kafka cluster](kafka-operations.md) must already have
its TLS listeners, topics, replication/minimum ISR and application ACLs. By
default its project is `armoney-kafka-local` and its existing network is
`armoney-kafka-local_kafka`. Set `PAYMENT_SAGA_KAFKA_NETWORK` to the exact existing
network name when different. `PAYMENT_SAGA_KAFKA_BOOTSTRAP_SERVERS` defaults to
the three broker DNS names on port 9092. Names must match broker certificate SANs.
This overlay creates no cluster, formats no broker data and publishes no ports.
Only Payment and Ledger join the Kafka network; both retain the bank network.

Set `KAFKA_SECRETS_DIR` to an absolute private directory visible to the Docker
daemon, using the existing generator layout. Payment receives only
`payment/{keystore.p12,truststore.p12,password}`; Ledger receives only the
corresponding `ledger/` files. Each file is mounted individually, read-only, with
automatic host-path creation disabled. Never mount the parent credentials tree,
admin identity or CA signing material. Payment may write commands/outcomes and
read results using `payment-ledger-result-v1`; Ledger may read commands using
`ledger-transfer-v1` and write results. Both require their existing IdempotentWrite
ACL. TLS hostname verification and PKCS12 validation remain application enforced.

This overlay runs these two application containers as UID/GID 1000 to read the
generator's private files. All other credentials they read, including private RPC
TLS files when that overlay is selected, must also be provisioned for this UID.
Database containers and database volume ownership are unchanged. A fixed shell
entrypoint checks the generated password's bounded base64url form, exports the
three Kafka password variables inside the container and replaces itself with
`/opt/service/bin/start-service`. It does not evaluate the password as shell code.
Passwords stay out of Compose interpolation, command arguments and rendered config;
the application process environment still contains them. Protect container/daemon
access and never collect process environments in diagnostics.

## Admission, recovery and readiness

Selecting this overlay configures Payment's transport and starts recovery of
existing Kafka payments even though `PAYMENT_KAFKA_SAGA_ENABLED` defaults to
`false`. That flag controls admission of new payments only. With admission off,
new payments retain the existing synchronous posting path. Private RPC lookups
can remain selected by their separate configuration; this overlay adds no RPC
PostTransfer operation. Ledger's `LEDGER_KAFKA_ENABLED` defaults to `true` when
this overlay is explicitly selected, allowing retained commands to complete.

`PAYMENT_SAGA_RECOVERY_FENCED` and `LEDGER_RECOVERY_FENCED` both default to `false`
to retain ordinary HTTP readiness. During an incident or restore, set both to
`true` under owner control and restart both owners; these are startup fences,
not live toggles. Fences prevent their financial recovery/mutation paths and make
readiness fail. Admission off alone is not a recovery fence. Fencing only Payment
leaves Ledger able to consume retained commands; fencing only Ledger leaves
Payment able to dispatch. Do not use an asymmetric fence as a safe restore plan.

Before enabling admission, verify both unfenced owners, broker TLS/ACLs and
readiness, then explicitly set `PAYMENT_KAFKA_SAGA_ENABLED=true`. Never infer money
movement from readiness. Retain evidence of completed postings and unknown or
pending outcomes using the durable payment IDs and ledger confirmation.

## Drain, rollback and backup

To stop new Saga admission, return its admission flag to `false` while preserving
the configured transport and unfenced recovery long enough to drain/reconcile
existing commands, inboxes and outboxes. Unknown outcomes remain pending until
ledger confirmation; do not resubmit with a new identity or manufacture success.
Do not remove this overlay or broker credentials while Kafka rows remain pending:
Payment refuses an unfenced startup with pending Kafka work and no transport.

For suspected data loss, coordinate both fences before any restore or replay.
Kafka replication is not a financial backup. Preserve the PostgreSQL data,
outbox/inbox state, cluster identity, all broker/controller volumes and encrypted
credentials, and follow the reviewed [cold backup/restore procedure](kafka-operations.md).
Restore only into explicitly validated isolated resources; reconcile database and
broker horizons before separately reviewed unfencing/restarts. Never rename or
delete existing resources as an overlay change, and never run fixture funding on
the persistent stack. The [Saga contract](kafka-saga-contract.md) describes retained
message and idempotency boundaries; this wiring does not close its operational
proof requirements.
