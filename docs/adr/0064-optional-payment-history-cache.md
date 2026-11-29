# ADR 0064 — Optional payment history cache

Status: Implemented in source; integrated review and deployment acceptance pending.

## Context

Issue #40 authorizes an optional Redis exception to the bootstrap stack for
participant-scoped payment history reads. It does not authorize Redis as a money,
command, Saga, outbox, recovery, notification or client-idempotency authority.
PostgreSQL remains authoritative for payment visibility and state; ledger
confirmation remains necessary before completion.

## Decision

Cache only legacy `GET /v1/payments` and keyset `GET /v1/payments/page`
projections. Existing authentication, signed cursor validation, participant
visibility, deterministic `created_at DESC, id DESC` ordering and HTTP shapes
remain unchanged. Notifications, single-payment reads and command paths bypass
the cache. The cache is disabled by default.

V8 adds a payment-owned owner/generation table. An insertion with a resolved
recipient and an actual `PENDING` to terminal transition advance both participants
in the same database transaction. Owner UUID ordering is consistent across
writers. Replay, lease/backoff updates and rolled-back writes do not advance the
committed generation. Existing participants are backfilled without altering
their payments. Integrate reserved payment V6 and V7 before the first V8 deployment;
do not deploy the cache-only V1–V5/V8 development checkout ahead of those migrations.

Every eligible history read first queries the committed PostgreSQL generation.
Redis keys include schema version, owner, generation, legacy/keyset mode, row
limit and decoded cursor boundary. A slow fill writes only its captured generation
key. A later committed generation makes that old key unreachable, even if Redis
was unavailable during the write. A read overlapping a commit may linearize at
its earlier generation read. Redis holds no authoritative invalidation counter,
and database writes make no Redis call.

The complete key and serialized projection are HMAC authenticated with the existing
internal key and a separate cache-purpose prefix. Verify the signature before
parsing financial data, then validate schema, size, row count, participant
visibility, status, ordering and cursor bounds. Key rotation discards cache
use through ordinary misses. HMAC provides integrity, not encryption: Redis
contains private financial history projections.

Use Jedis 8.0.2 and the reviewed Redis 8.10.3 Alpine image digest. Redis is private,
TLS-only, mutually authenticated and protected by separate application/observer
ACL credentials. The Java client requires external PKCS12 trust and client stores
and full server hostname verification. No CA private key is mounted. No Redis
host port, persistent data volume, RDB or AOF is configured. The optional overlay
has no Redis dependency in Payment readiness or startup ordering.

Entries have a 30-second non-sliding TTL. Redis uses 64 MiB `maxmemory` with
`allkeys-lru`; its container memory limit is 128 MiB. Application coordination
uses 64 fixed lock stripes, eight fill permits and a 150 ms bounded stripe wait.
The owned client pool has eight connections, a 10 ms pool wait, 100 ms connection
and socket timeouts, and no command retry. A one-second circuit reduces repeated
cache failures. Cache misses, contention, corruption, timeouts and outages use
the owning database; no substitute financial result is constructed.

## Evidence and consequences

The original pre-cache benchmark on base `201fdef` was measured before cache
implementation and remains preserved separately. A fixed synthetic read workload
uses 20 owners, 20,000 payment rows, timestamp ties, legacy/first/cursor pages,
80% hot-owner traffic, 300 warmups and 2,000 measured requests, three repetitions
at one and eight clients. These status fixtures do not prove ledger posting.

The latest module-check comparison measured cached p95 of 2.423–3.3365 ms and
p99 of 2.6875–4.1444 ms, versus paired uncached ranges of 3.4926–6.2635 ms and
3.9041–9.5254 ms. Cached runs made 3, then 0 history SELECTs per 2,000 requests,
but **all cached runs still made 2,000 PostgreSQL generation SELECTs**. This
reduces expensive history work, not the steady-state database query count.
The first cached run served 1,997 hits and subsequent runs 2,000; all had zero
fallbacks/corruptions and 60 keys. Redis used 2,595,384–2,719,336 bytes, including
its own overhead, with a 2,749,872-byte peak.

Latency is environment-dependent. An earlier focused comparison had a first-page
p99 regression at eight clients (5.748 ms cached versus 5.556 ms uncached).
These local results are not a production performance guarantee or a reason to
enable the cache by default.

Payment module checks passed 204 unit and 68 integration tests; platform checks
passed 31 unit and 17 integration tests, without skips. Isolated real PostgreSQL
and mTLS Redis cases cover two instances, both participant generations, rollback,
opposite-direction writers, stale fills, corrupt/copied/oversized entries, cursor
validation on hits, expiry, eviction, outages, restart and TLS failures. A cold
eight-reader case observed eight reads, seven hits and one source history query.
Private metrics export reads, hits, initial lookup misses, fallback reads and
corruptions without Redis probes or customer labels. Hits and misses may overlap
for coalesced reads; hit ratio uses reads as its denominator.

Operational PKI/ACL provisioning is external. A guarded Linux local generator
creates private CA, runtime TLS and secret directories without network or Docker
operations. Nine offline guard cases passed on Linux, and actual OpenSSL/JDK
generation, certificate-purpose/hostname checks, private permissions and Java
PKCS12 entries passed in a network-isolated UID-1000 helper with tmpfs-only
credentials. This developer proof does not establish live Redis TLS handshakes
or external role permissions; those require independent runtime verification.
Compose rendering does not establish certificate correctness, non-root file
permissions or runtime readiness. Disposable Compose acceptance, independent
review and exact-head CI remain separate delivery gates. Jedis checks the 512 KiB
entry limit after receiving a bulk value, so it is not a pre-allocation transport
limit. The private Redis boundary and memory limits remain material safeguards.

See [the operations guide](../payment-history-cache.md) for the exact secret,
certificate, ACL, telemetry and rollback contract.
