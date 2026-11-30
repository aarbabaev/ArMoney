# ADR 0062: Private synchronous RPC and readiness contract

Status: #25 implementation candidate based on `201fdef`; private core wire
libraries, technical mTLS transport, all five core service servers and Gateway
callers are implemented. Named purpose-credential policies, User/Auth migration
servers, Assistant/Gateway transport and provider observation adapters have
scoped local checks. Their final integration remains pending; default callers
remain HTTP. Dedicated enrollment/proof/code-intent servers and provider callers
have scoped local checks. Auth outbound adapters and the #34 discovery/replicated
runtime are implemented opt-in candidates; their integrated runtime acceptance,
required CI and deployment remain pending. See
[ADR 0066](0066-replicated-gateway-admission-and-readiness.md) for the replicated
topology and its limits.

## Decision and ownership

Public clients retain HTTP, OpenAPI, JSON, cookies/bearers and existing error
bodies. Add unary private gRPC adapters around service-owned application ports;
do not execute the Kafka payment Saga as a blocking RPC chain. Ledger posting,
quorum confirmation, stable payment IDs and reconciliation remain governed by
[the Saga contract](../kafka-saga-contract.md) and #32.

The destination owner owns each versioned schema and generated API artifact,
under `rpc-contracts/{auth,user,wallet,payment,ledger}/`. These artifacts
contain wire types/stubs only, not shared business entities or implementation
classes. Domain code remains JDK-only; adapters translate and validate generated
types. Root owns module/build wiring and technical lifecycle plumbing. The
candidate pins grpc-java 1.85.0, protobuf 3.25.9 and protobuf Gradle plugin 0.9.5.

`INTERNAL_GRPC_ENABLED=false` keeps the private server disabled;
`INTERNAL_RPC_TRANSPORT=http` retains existing callers. Either opt-in requires
readable PKCS12 key/trust stores through `RPC_TLS_*` settings. Transport requires
mutual TLS, hostname verification and the existing bounded service credential;
it does not establish separate authorization roles for compromised peers sharing
that credential. Fixed service-specific `*_GRPC_TARGET=host:port` values are
required for enabled callers, with no HTTP fallback after dispatch. No private
listener is published to the host. The implementation limits requests to 4 KiB,
responses to 128 KiB, metadata to 16 KiB and concurrent handlers to sixteen.
An admitted call retains its capacity until synchronous adapter work and its
terminal listener cleanup return, including after transport cancellation or a
deadline. Closing the transport alone does not free a still-executing handler.
Bearer metadata permits the existing 8,192-character provider token plus its
seven-character prefix. Synthetic TLS test fixtures are excluded from normal
runtime artifacts.

Initial methods mirror profile/recipient operations, wallet operations, payment
admission/history/notifications, Auth session/email authority and ledger account/
balance/confirmed-result reads. Service owners freeze concrete messages and
per-method HTTP parity tests before code. Auth/User migration and non-OIDC custom
SSO bridges are separate versioned extensions: retain dedicated credentials,
primary bindings and proof/publication semantics from the [inventory](../internal-call-inventory.md).
Standard OIDC token, introspection, JWKS and browser endpoints stay HTTP. Embedding
a gRPC stack in Keycloak requires separate provider dependency/lifecycle review.

## Public HTTP parity

This matrix freezes existing gateway behavior, not a generic gRPC-status mapping.
Business replies use typed success/rejection alternatives; transport status never
asserts a financial outcome. Public error bodies and headers remain unchanged.

| Existing condition | HTTP behavior to preserve |
| --- | --- |
| Protected route: missing/malformed bearer or Auth `/me` returns 401 | 401 `invalid_credentials`. |
| Protected route: Auth `/me` non-200 other than 401, malformed identity, transport failure | 503 `service_unavailable`; never trust partial identity. |
| Protected downstream business response | Pass 200, 400, 404, 409, 413, 429 and existing JSON. Pass 202 only for POST wallet/payment admission. Other statuses, including downstream service-auth 401/403, become 503. |
| Protected proxy capacity / downstream throttling | Local 429 with `Retry-After: 1`; accepted downstream 429 uses `Retry-After: 60`. |
| Protected input rejection | Body >4,096 bytes gives 413; body on body-free routes, invalid payment key, JSON type or page/UUID syntax gives 400. |
| AuthProxy register/login/SSO/me/logout | Preserve current Auth route status/body, including body-free 204, and upstream `Retry-After`; transport/interruption gives 503 `auth_unavailable`. Local attempt/capacity limits remain 429 with 60/1 seconds respectively. |

Source: `ProtectedProxy.forward/forwardPage` and `AuthProxy.forward`. AuthProxy
currently passes Auth statuses through; do not silently change that behavior to
the protected-business proxy's allowlist. A typed invalid-session reply may cause
public 401; an RPC credential/peer-authentication failure must not be mistaken for
that reply. Registration/browser/custom bridge routes retain their own status
contracts; this matrix does not authorize normalizing their errors.

## Identity, bounds and uncertain writes

Discard client-supplied service/identity metadata. Gateway supplies only the
owner and permitted identity attributes obtained from current Auth validation;
resource authorization stays with the destination. Dedicated projection,
migration, proof and assistant credentials remain distinct. Credentials belong
in bounded private RPC metadata, never payload logs; metadata is not evidence of
independent service identity merely because it contains a producer/owner name.
Freeze TLS, peer identity and credential provisioning before enabling transport;
existing shared-key HTTP does not establish compromised-peer isolation.

Validate canonical UUIDs, explicit presence, bounded strings/pages and signed
`int64` integer AED fils. Reject unknown enum values and absent security fields;
do not default missing verification booleans to trusted false/true semantics.
Allow additive optional protobuf fields, reserve removed field numbers, and
require compatibility fixtures. No generated type becomes a domain entity.

Every RPC receives `min(caller remaining budget, existing adapter limit)` and
propagates cancellation. Gateway protected calls retain 5 s Auth validation then
8 s business calls (20 s payment POST), 4 KiB request/128 KiB response and sixteen
slots; these are not a newly promised global end-to-end budget. Payment admission
retains one 15 s resolution budget with calls at most 6 s remaining; wallet-ledger
retains 5 s requests and 4 KiB replies. Smaller bridge/email/assistant bounds stay
method-specific. Configure explicit message/metadata limits rather than adopting
larger library defaults; include remaining-budget and oversized-reply tests.

No automatic mutation retries, hedging, or HTTP fallback after possible dispatch.
Timeout/cancellation does not prove rollback. Existing durable recovery may replay
the same authorized command ID/requester/payload; transport rollout cannot invent
a new payment, wallet or migration operation. Unknown financial results stay
pending and reconcile through the owning contract.

## PKCS12 key-password configuration

When `RPC_TLS_KEY_PASSWORD` is absent, the transport uses the configured keystore
password for its private-key entry. An explicitly empty or blank value remains
invalid; an explicit distinct key password is honored. This is a technical
PKCS12 default, not permission to reuse service or purpose credentials. Auth's
existing duplicate business-credential inventory is unchanged. Keep truststore
and keystore password environment values distinct where that inventory applies,
and omit the optional key-password variable for a same-password PKCS12 store.
Focused actual mTLS tests cover omitted, explicit distinct and incorrect key
passwords; full enabled Auth/provider startup remains an integrated gate.

## Saga integration and recovery fences

Payment reconciliation selects the typed Ledger confirmed-result adapter through
an application lookup port when RPC transport is enabled. Only an explicit
confirmed-result absence permits the absent branch; authentication, transport or
malformed replies remain unknown failures. There is no HTTP fallback or posting
RPC. Persisted HTTP-mode payments retain their existing HTTP posting recovery.

The same owner recovery fence applies to HTTP and RPC mutation entry points:
Ledger account creation and new Payment admission are blocked, while scoped
reads and exact durable payment replay remain available. Saga relays and email
dispatch share the Payment fence. The private payment rejection is
`RECOVERY_FENCED` (additive enum value 13); Gateway preserves its existing public
503 `service_unavailable` response.

## #33/#34 topology and readiness

Keep HTTP 8080; reserve private gRPC 9090 per container, with no private-service
host port publication. Start with validated explicit endpoint lists and service
DNS, not an unselected registry product. #34 must freeze resolver refresh bounds,
probe deadlines, draining/removal and shutdown before multi-endpoint activation.
Discovery does not authenticate endpoints. Zero ready endpoints fails closed;
stale discovery must not silently send new work to an unhealthy instance.

Liveness stays local. Owner readiness means the instance can serve its assigned
contract; distinguish listener/lifecycle, owning database and required resources
without circular whole-system peer probes. Serve the same owner predicate through
HTTP readiness and private gRPC health. Do not claim gateway readiness proves a
payment/provider workflow or claim broker outage requires dropping durable intent.

Balance ordinary business calls across healthy instances. Preserve explicitly
primary-pinned Auth/User migration authority. Assistant callbacks must reach the
gateway that created the turn-local capability; minimal rollout uses origin/sticky
turn routing. Shared Redis capabilities require a separate reviewed contract.
Process replicas and same-host balancing are not PostgreSQL HA or host failover.

## Delivery and acceptance

#32 first freezes Saga ownership, outbox/inbox and reconciliation adapters. #33
then verifies at least two handler instances against their shared owning DB and
one consumer group per responsibility: concurrent fenced relays, crash/rebalance,
broker outage/restart, delayed/duplicate delivery, no double debit/lost intent/
false completion and eventual journal-reconciled recovery. Measure reproducible
p95/p99 and recovery lag without inventing targets. #34 depends on that evidence.

Lease service schemas/server/caller adapters to their respective owners; root
owns shared build/runtime, Compose/edge and architecture docs. Independent QA and
security verify HTTP parity, owner spoofing/revocation, cross-owner denial,
deadline/size/capacity limits, replica removal during uncertain writes, sticky
assistant callbacks and mixed-version compatibility. Run applicable real-DB,
Kafka, full checks and isolated Compose acceptance; mocks do not prove financial
or failover correctness. No issue is Done merely because this plan is recorded.
