# ADR 0067: Historical interactive login notification capture

Status: implemented candidate; integrated validation and deployment pending. This does
not activate notification capture, change historical admission or establish #37
completion. It extends the managed-only scope of [ADR 0060](0060-managed-login-email-notifications.md).

## Context

Historical SSO remains an active authentication path. Enabling managed banking
to obtain notices would deny unmigrated users. Token email claims and Auth's
cached contact cannot establish a current verified notification recipient.
Adding the complete notice evidence to JWTs can also exceed the existing Auth
and Gateway token limits. Those limits and existing token contracts are retained.

## Decision

For explicitly selected historical bank clients, a separate default-off provider
policy captures a genuine password interaction and its immutable event/contact
commitment. After validating an original authorization code, it registers an
ownerless candidate with Auth before returning the access token. The new
`AuthHistoricalNoticeRpc.RegisterCandidate` uses a distinct purpose credential,
mTLS, fixed primary and bounded request/response/deadline policies. It adds no
JWT or introspection fields, banking proof, identity association, session or
notification outbox entry. An unacknowledged selected interactive candidate
fails code issuance safely; SMTP is never called during authentication.

A supported grant factory wraps Keycloak's stock authorization-code processing
without replacing validation, consumption or token generation. Its read-only
prepeek binds the server-side original code; after stock success, a request-local
completion marker must match that exact decision. Removing the client-policy
executor after issuance therefore cannot silently return selected tokens without
the required candidate acknowledgement. Failure discards and closes the original
response before a fixed, noncacheable 503. OFF returns the literal stock grant.
This adds a ninth strictly inventoried SPI descriptor; native and unselected
redirects retain stock behavior. Actual packaged factory-resolution and
policy-removal regressions remain activation gates.

Auth continues genuine token introspection and its existing exact owner mapping.
It matches standard issuer, subject, client, provider session and original token
ID to the stored candidate. Accepted banking session and recoverable notice
intent commit in the same Auth transaction. Repeated exchanges and different
original token IDs for the same bound interaction deduplicate by event; refresh,
cookie reuse and excluded migration/native flows do not create historical
interactive candidates. An orphan candidate cannot authorize a login or send.

The minimal intent retains a provider-sealed recovery locator and immutable
commitments, independently of Auth's derived recipient encryption. Encryption
or later SMTP failure must not erase a committed eligible event. A failure to
commit the minimal intent prevents a successful session transaction. Disabled
capture is distinct from an enabled capture incident and makes no coverage claim.

Before every send or retry, `SsoHistoricalNoticeRpc.ObserveHistoricalNoticeContact`
authenticates its separate purpose and reads the current provider user. It binds
a fresh request nonce, exact event and sealed commitment, requires the same
currently verified recipient and enabled source, and returns an observation valid
for at most five seconds. Auth also rechecks its owner/source/security state and
lease. Prepared work retains the original observation and lease deadlines. A final
admission check after rendering rejects expired or replaced leases before SMTP
starts, including time spent waiting for a database commit acknowledgement.
It never promotes token/cache contact into current recipient authority.
Ordinary logout or session expiry does not invalidate an already committed login
event; security or contact revocation remains a separate delivery constraint.

## Bounds and consequences

Initial candidates have a 600-second admission window with five seconds of clock
skew. Activated work has a 24-hour recovery bound; seven-day deduplication records
outlive admissible initial replays. Terminal work erases its sealed locator.
Provider previous keys remain available for at least seven days plus skew after
their last mint. No raw token, password, OTP or plaintext recipient is stored in
the minimal intent. Local password accounts without independently verified email
have an explicit no-verified-recipient exclusion, never a guessed destination.

The current-contact check has a bounded race before SMTP, including contact
change and return to the same address; it is not a linearizable contact history.
SMTP ambiguous acknowledgement can still duplicate delivery. New methods require
actual generated-message size tests within 8192-byte requests and 4096-byte
responses, without increasing existing transport or token limits.

Activation requires real PostgreSQL atomicity/recovery/concurrency tests, actual
provider code/refresh/reuse and purpose isolation, fresh contact and key rotation
checks, verified STARTTLS delivery/recovery, independent review, exact-head CI
and preserved-data deployment evidence. Source contract approval is none of these.
