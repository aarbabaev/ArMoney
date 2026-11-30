# Private RPC wire contracts

These destination-owned wire artifacts support the private RPC candidate for #25. It does not enable
gRPC listeners, change any public HTTP route, or complete transport migration.
Each destination owns its `armoney.<owner>.v1` schema and generated Java API.
There are no dependencies on service implementations, domains or shared business
models. Generated Java and descriptors remain build output and are not committed.

The standalone build uses the repository Gradle wrapper with `-p rpc-contracts`.
Its eight leaf projects are also included by the application root build. They
are libraries and must not receive application main classes or platform-runtime
dependencies. The parent project is only a build container.

Pinned generation/runtime API dependencies follow the upstream tagged
[gRPC Java 1.85.0 example](https://github.com/grpc/grpc-java/blob/v1.85.0/examples/build.gradle):
gRPC Java/BOM/protoc-gen-grpc-java 1.85.0, protobuf-java/protoc 3.25.9,
and [protobuf Gradle plugin 0.9.5](https://plugins.gradle.org/plugin/com.google.protobuf/0.9.5).
No transport implementation is included in these API artifacts.

The historical-login notification extension adds two notice-only services:
`AuthHistoricalNoticeRpc.RegisterCandidate` and
`SsoHistoricalNoticeRpc.ObserveHistoricalNoticeContact`. Their per-method bounds
are 8192-byte requests, 4096-byte responses and four seconds, with independent
purpose credentials. A candidate is not an identity link, banking proof, session
or delivery acknowledgement. Existing SSO observation methods and JWT/introspection
formats are unchanged. See [ADR 0067](../docs/adr/0067-historical-login-notice-capture.md).

## Adapter requirements

The generated protobuf parser is not an authorization or input validator. Before
calling application ports, adapters must validate required presence, bounds,
canonical UUIDs and recognized nonzero enums. Unknown enum numbers survive
decoding and must be rejected. All nonnullable scalar fields require presence;
nullable exceptions are Auth identity/contact email, User profile phone,
Wallet pending ledger account ID, Payment rejection reason, notification read
time and next-page cursor. Page limit is absent only for the existing default 50;
present limits must be 1 through 100. Empty RPC request messages are intentional
for body-free operations. An unset reply oneof is malformed, never success.

Money is signed `int64` integer AED fils. Amounts must be positive; balances must
be nonnegative. A currency enum outside AED is invalid. Profiles preserve explicit
`phone_verified=false`; contacts preserve explicit `verified=false`. Absence never
supplies a security decision. Optional strings representing nullable HTTP fields
map absence to JSON null. Timestamps preserve the existing ISO-8601 Instant text
and precision. No protobuf type enters a domain package.

Authenticated metadata carries service credentials, verified requester/context,
and bearer credentials for Auth session/provider-token methods. Password/email
login inputs use typed payload fields. Lookup subject IDs in GetEmailContact and
FindWallet are explicit targets, never requester authority. Destination adapters
retain resource authorization and distinct credential purposes. Never log raw
protobuf requests or replies: generated `toString()` exposes secrets and personal
data. Metadata and payload are not safe for general request logging.

Preserve the HTTP ingress parser and its duplicate/unknown-field, size and query
syntax checks before constructing typed requests. The wire format cannot recover
whether a client sent invalid JSON, duplicate fields, leading-zero limits or a
body on a body-free route. Preserve existing capacity limits, deadlines, response
caps and cancellation in transport adapters. No automatic mutation retries,
hedging or HTTP fallback after possible dispatch. An RPC transport failure never
asserts registration, posting or payment success; unknown financial results stay
pending for owning durable recovery.

## Typed rejection parity

Rejection codes describe these exact existing HTTP status/error pairs. They do
not carry arbitrary status integers, error strings or JSON. Missing/unknown
codes are malformed replies. Authentication of the RPC peer itself fails at the
transport boundary; it must not be translated into an invalid user session.

| Owner | Code | HTTP status / JSON `error` |
| --- | --- | --- |
| All | INVALID_REQUEST | 400 / invalid_request |
| All | BAD_REQUEST_REJECTED | 400 / request_rejected |
| All | NOT_FOUND_REJECTED | 404 / request_rejected |
| All | PAYLOAD_TOO_LARGE_REJECTED | 413 / request_rejected |
| All | SERVICE_UNAVAILABLE | 503 / service_unavailable |
| Auth | INVALID_CREDENTIALS | 401 / invalid_credentials |
| Auth | UNAUTHORIZED_REJECTED | 401 / request_rejected |
| Auth | REGISTRATION_CONFLICT | 409 / registration_conflict |
| Auth | TOO_MANY_ATTEMPTS | 429 / too_many_attempts; Retry-After 900 |
| Auth | SERVER_BUSY | 429 / server_busy; Retry-After 1 |
| User, Wallet | CONFLICT_REJECTED | 409 / request_rejected |
| User | REGISTRATION_PHONE_CONFLICT | 409 / registration_phone_conflict |
| User | LOOKUP_LIMIT_EXCEEDED | 429 / lookup_limit_exceeded; Retry-After 60 |
| Auth SMS contact | SMS_CONTACT_NOT_FOUND | 404 / sms_contact_not_found |
| Auth SMS contact | SMS_CONTACT_UNVERIFIED | 409 / sms_contact_unverified |
| Payment | NOT_FOUND | 404 / not_found |
| Payment | INVALID_PAGE_REQUEST | 400 / invalid_page_request |
| Payment, Ledger | IDEMPOTENCY_CONFLICT | 409 / idempotency_conflict |
| Payment | RECIPIENT_CHANGED | 409 / recipient_changed |
| Payment | WALLET_INELIGIBLE | 409 / wallet_ineligible |
| Payment | LEGACY_PAYMENT_UNAVAILABLE | 409 / legacy_payment_unavailable |
| Payment | INVALID_MAPPING | 503 / invalid_mapping |
| Payment admission | RECOVERY_FENCED | Private 503 / recovery_fenced; public Gateway 503 / service_unavailable |

Method adapters must allow only their actual outcomes; this owner-level union
does not invent new rejections for every method. The optional retry delay is
required exactly where listed and absent otherwise. Gateway local rejection,
capacity and upstream-status policies remain outside these schemas. In
particular, protected proxy downstream 429 uses its existing conservative 60
seconds, while AuthProxy preserves the Auth delay.

Registration success maps to 202 `registration_processed`; logout/registration
phone success maps to body-free 204. Auth session and identity replies retain
their existing JSON fields. Wallet OpenWallet alone maps ACTIVE/PENDING to 202;
its directory reads remain 200. Payment admission maps PENDING to 202 and terminal
replay to 200; reads remain 200. Confirmed ledger results may contain a stored
financial rejection and still map the existing GET to 200. No uncertain result
may be constructed as POSTED.

## Implementation and acceptance boundaries

These wire artifacts contain no service implementation. The integration candidate
adds destination-owned core and Auth/User migration, projection and SSO bridge
adapters, private mTLS transport, authenticated health, bounded deadlines and
metadata, plus Gateway/Assistant Java and .NET adapters. Dedicated purpose keys
and explicit migration-primary targets remain separate from core credentials.
Auth outbound callers and the SMS contact method have scoped local checks;
Payment notification-contact callers are under integrated verification.

Scoped serialization, transport and database checks do not establish packaged
provider startup, cross-process compatibility, a verified rollout or whole-issue
completion. Integrated CI, actual private runtime acceptance and independent
review remain gates. Readiness-aware pools and replicated routing under #34 are
planned until #33's actual multi-handler recovery acceptance succeeds.

Ledger financial posting is deliberately absent: new financial execution uses
Kafka Saga commands. Persisted HTTP-mode payments retain their compatibility
recovery path. Standard OIDC token, introspection, JWKS and browser endpoints
stay HTTP. Technical operational probes and external SMTP/provider protocols do
not become business RPC authority.

Additive optional fields are permitted. Never reuse a removed field number or
enum value; reserve both names and numbers when removing published members.
Contract tests pin unary method surfaces, scalar presence and wire behavior;
they prove serialization only, not financial correctness or runtime security.
