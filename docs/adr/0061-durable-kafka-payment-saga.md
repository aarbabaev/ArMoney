# ADR 0061: Durable Kafka payment transport

Status: implemented candidate; integrated broker/failure acceptance and deployment
remain release gates. This implements the service-owned portion of ADR 0022.

## Decision

Payment pins each new payment to HTTP or Kafka at durable admission. Existing
rows stay HTTP, including unresolved historical rows; an old worker cannot claim
Kafka work. New Kafka admission atomically commits the payment, Saga and immutable
command bytes. Client keys remain requester-scoped and payload-sensitive. Disabling
new Kafka admission does not disable recovery of previously accepted Kafka work.

Ledger handles a validated command in one PostgreSQL transaction: existing atomic
balanced posting, inbox deduplication and original result outbox. Debit and credit
are never separate Saga steps. The result relay repeats the existing configured
durable replication confirmation before every publication, including after restart.
The original result bytes/event identity remain stable when a command is replayed.

Payment applies only a matching authoritative result, with full requester,
accounts, amount, correlation and causation checks. Its terminal transition,
inbox, in-app/email work and terminal fact outbox commit together. A transport
timeout, broker acknowledgement or notification failure cannot establish financial
completion or trigger a refund. Same-ID authoritative reconciliation preserves
uncertain outcomes and fenced versions/leases.

Service-local Kafka adapters use the versioned wire contract and independently
pinned Kafka clients. Generated/shared business classes are not introduced.
Transport is private mutual TLS using existing PKCS12 service profiles, fixed
topics/groups and exact ACLs. Consumers handle partition prefixes serially and
commit offsets only after durable handling or quarantine. Invalid records retain
only hashes and closed metadata, never arbitrary bodies, keys or contact details.
Replay comes from original durable producer intent, not a raw quarantine editor.

## Recovery and configuration

`PAYMENT_KAFKA_SAGA_ENABLED=false` and `LEDGER_KAFKA_ENABLED=false` are defaults.
Payment recovery runs whenever its Kafka transport is configured, independently
of the new-admission flag. Startup must not silently strand existing Kafka work
when transport configuration is removed.

For a suspected database restore behind acknowledged commits, operators set both
`PAYMENT_SAGA_RECOVERY_FENCED=true` and `LEDGER_RECOVERY_FENCED=true` before restart.
The coordinated fence stops new financial writes, HTTP/Kafka dispatch, consumption
and automatic reconciliation; readiness is false. Read-only operator evidence
remains available. It is a startup configuration fence, not an automatic distributed
incident detector. Resume requires a consistent reconciled recovery point and
independent verification, never a guess that absent history means no prior debit.

Inbox/result identities and original outbox bytes are retained; this increment
adds no purge or arbitrary replay API. Operators must monitor database growth and
quarantine/attention state. Broker retention is not the deduplication authority.
An older binary unaware of transport ownership must not resume financial workers
after Kafka payments have been admitted.

## Verification boundaries

Real PostgreSQL tests cover rollback, concurrent spending and requester-key
deduplication, immutable results, stale leases, restart reconstruction, durable
insufficient funds and confirmation-before-publication. Shared wire fixtures test
both service serializers/parsers without cross-service class dependencies.

The separate CI-only acceptance artifacts introduce bounded process crash markers
around actual consumer/producer boundaries. They are excluded from normal JARs,
distributions and runtime classpaths; no production debug endpoint or environment
switch enables them. An application crash after broker acknowledgement is not
claimed as a lost broker network acknowledgement. Real broker, offset, rebalance,
process restart and multi-instance acceptance must be recorded separately before
this candidate is treated as ready. No user-stack funding or fault injection is
authorized by a test fixture.
