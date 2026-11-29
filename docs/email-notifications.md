# Transactional email notifications

Payment-service owns the email outbox and its background dispatcher. A terminal
payment, in-app notification and email event commit together. Mailtrap outages
cannot turn a completed transfer into a rejection or remove its in-app message.

```mermaid
sequenceDiagram
    participant W as Payment worker
    participant L as Ledger
    participant DB as Payment database
    participant E as Email worker
    participant A as Auth service
    participant U as User service
    participant M as Mailtrap
    W->>L: Post or recover original payment ID
    L-->>W: Authoritative result
    W->>DB: Commit payment, notification and email outbox
    E->>DB: Claim due event with fenced lease
    alt No frozen destination
        E->>A: Resolve outbox owner email with service key
        A-->>E: Authoritative email and verification flag
        opt Valid non-null email
            E->>U: GET own profile with service key and outbox owner identity
            U-->>E: Optional owner-matched display name
            E->>DB: Freeze email, verification and optional name under lease
        end
    else Frozen destination exists
        DB-->>E: Reuse frozen email, verification and name
    end
    alt Eligible recipient and successful snapshot freeze or reuse
        E->>M: Submit message outside database transaction
        M-->>E: Acceptance or failure
        E->>DB: Record acceptance, retry or terminal outcome
    else Missing email or ineligible sending recipient
        E->>DB: Record skipped outcome without provider send
    end
```

## Events and recipients

| Event | Recipient |
| --- | --- |
| PAYMENT_COMPLETED | Sender |
| PAYMENT_RECEIVED | Recipient of a completed transfer |
| PAYMENT_REJECTED | Sender only |

Messages contain the event, payment ID and exact AED amount. They do not expose the
counterparty's email or full phone number. Only newly completed/rejected payments
enqueue email; migration does not email historical transactions. Existing in-app
notification APIs and mobile screens are unchanged.

Messages use equivalent HTML/plain text content. An optional owner profile display
name personalizes the greeting; missing or invalid names use `Hello,`. This is
user-supplied presentation data, not a verified legal or full name. HTML text is
escaped, and no external images, tracking pixels or remote fonts are included.

## Configure Mailtrap

Keep credentials in your ignored local `.env`, never in source, screenshots or
logs. Only payment-service receives Mailtrap delivery credentials.

### Sandbox SMTP

Select SMTP to use the username/password from your Sandbox inbox SMTP Integration
page. API tokens and inbox IDs are not required for this transport.

```dotenv
EMAIL_DELIVERY_ENABLED=true
MAILTRAP_MODE=sandbox
MAILTRAP_TRANSPORT=smtp
MAILTRAP_SMTP_HOST=sandbox.smtp.mailtrap.io
MAILTRAP_SMTP_PORT=2525
MAILTRAP_SMTP_USERNAME=<Sandbox SMTP username>
MAILTRAP_SMTP_PASSWORD=<Sandbox SMTP password>
MAILTRAP_FROM_EMAIL=notifications@example.com
MAILTRAP_FROM_NAME=ArMoney
```

SMTP is restricted to the Sandbox hostname and STARTTLS ports 25, 587 or 2525.
STARTTLS, certificate validation and hostname verification are mandatory before
authentication. Port 465 (implicit TLS) and real Sending over SMTP are not supported.
No arbitrary SMTP host or TLS bypass is exposed. SMTP acceptance still means provider
acceptance, not mailbox delivery; ambiguous connection failures can produce duplicates.
The same durable outbox, frozen recipient/mode and retry limits apply.

### HTTP API (existing transport)

`MAILTRAP_TRANSPORT=api` is the default for existing installations.

```dotenv
EMAIL_DELIVERY_ENABLED=true
MAILTRAP_MODE=sandbox
MAILTRAP_TRANSPORT=api
MAILTRAP_API_TOKEN=<Mailtrap API token>
MAILTRAP_INBOX_ID=<numeric Sandbox inbox ID>
MAILTRAP_FROM_EMAIL=notifications@example.com
MAILTRAP_FROM_NAME=ArMoney
```

Sandbox captures mail in Mailtrap rather than delivering it to recipients. Obtain
the token and inbox ID from your Sandbox API integration page. For real delivery,
use `MAILTRAP_MODE=sending`, an Email Sending API token and an approved sender on a
Mailtrap-verified sending domain. The inbox ID is then unused. No arbitrary provider
endpoint or TLS bypass is configurable. See the official
[Mailtrap API documentation](https://docs.mailtrap.io/developers).

Compose sets `AUTH_BASE_URL=http://auth-service:8080`. For a local IDEA launch,
configure the auth origin and internal service key alongside the payment database.
Deploy auth-service before enabling the dispatcher. Recreate payment-service with
the same complete Compose file list used by your installation to load changed
environment variables; a container restart alone does not update its environment.

With delivery disabled, events remain queued. Enabling delivery can send that
backlog, including events created while credentials were unavailable. Inspect it
before switching from Sandbox to real Sending. Do not clear financial records or
modify terminal payment states to retry an email.

## Contact trust

The private auth endpoint `/v1/internal/identities/{id}/email` requires the internal
service key and is not exposed through gateway. Local password registration emails
are unverified. For SSO, validated introspection refreshes a separate email contact
and its verification flag; it does not change login credentials or link accounts.
Missing claims clear stale provider contact on the next successful exchange.
Existing SSO users need to sign in again before a contact can be captured.

Sandbox can use an unverified address because it does not deliver to it. Real
Sending skips unverified or missing addresses. Email verification enrolment is
not implemented here; do not fabricate verification to enable real delivery.
Provider contact changes are observed at SSO exchange, not continuously. A selected
destination is frozen for retries; operators must account for that snapshot when
handling address revocation and delayed delivery.

For personalization, payment-service calls `USER_BASE_URL` + `/v1/users/me` with
`X-Service-Key` and `X-Identity-Id` from the claimed outbox owner. Auth remains
authoritative for the email address; profile contact fields cannot redirect mail.
The profile must match the requested owner and provide a nonempty stripped name
of at most 100 Unicode code points without ISO control characters. The request
timeout is 3 seconds. Unavailable or invalid profile data yields a neutral greeting;
interruption propagates. The email, verification and optional name, including a
null fallback, freeze together before send and remain unchanged on retries.
Existing names are not backfilled. SMTP/API calls occur outside database
transactions; provider acceptance does not determine the financial outcome.

## Recorded payment styling rollout

The [October 15 rollout checkpoint](https://github.com/aarbabaev/ArMoney/issues/47#issuecomment-6191496123)
records deployed payment styling merge
`6ab2bddb34d16832103fc757febcaf422d733d33`, successful V5 migration and preserved
existing financial data. One sandbox notice was SMTP-accepted; another became
`DEAD/provider_rejected` after attempt 1. Its original cause remains UNKNOWN.
The [later reviewer checkpoint](https://github.com/aarbabaev/ArMoney/issues/47#issuecomment-6192770636)
records receipt-backed diagnostic deployment
`a3be1ed1de7f69ce08b756d02b83e70ba8a9094e` with readiness HTTP 200 and preserved
rows/environment, without new financial/mail probes or historical requeue.
These are recorded operator/reviewer receipts, not a fresh live verification.
SMTP acceptance does not confirm mailbox rendering. Confirmed rendering and
separate auth login/registration styling acceptance remain outstanding in that
checkpoint; issue47 is not completed by the payment rollout.

## Reliability and operational limits

Network calls never hold a payment database transaction. Expired leases allow
recovery after restart; stale workers cannot acknowledge another worker's claim.
Transient errors use bounded backoff. Permanent failures and exhausted attempts
remain inspectable rather than disappearing. Stored error codes contain no provider
body, token or full recipient address.

A successful provider response records acceptance, not proof that the user's
mailbox received the email. A lost response or process crash after provider
acceptance can cause duplicate emails on retry. Event uniqueness prevents duplicate
outbox rows but cannot provide exactly-once delivery across PostgreSQL and Mailtrap.
There are no delivery webhooks, bounce processing or automatic retention in this
slice. Never run financial funding fixtures against a persistent installation.

Inspect delivery status in payment-db without listing recipient addresses:

```sql
SELECT status, error_code, count(*)
FROM email_outbox
GROUP BY status, error_code
ORDER BY status, error_code;

SELECT count(*) AS due_events, min(created_at) AS oldest_event
FROM email_outbox
WHERE status = 'PENDING' AND next_attempt_at <= clock_timestamp();
```

`SENT` means provider acceptance; `SKIPPED` records an ineligible recipient;
`DEAD` records a permanent error or exhausted retries. The dispatcher does not
silently requeue terminal rows. Correct configuration/contact failures before
considering an operator-reviewed replay, and consider possible prior acceptance.
There is no public retry/admin API. Do not print outbox rows containing addresses
into logs or issue descriptions. A row's delivery mode is pinned when first claimed;
switching configuration must not turn an existing Sandbox retry into real mail.

## Registration verification presentation

The Auth registration verification email renderer supplies a plain-text part followed by an HTML alternative using the existing Mailtrap Sandbox SMTP transport. It accepts only a six-digit code and uses a generic greeting; it does not infer a profile or legal name before identity verification. SMS content is unchanged. This source change retains the existing default-off delivery gate. Sixty focused renderer/transport/SMTP tests and thirteen isolated SMTP/TLS/PostgreSQL acceptance tests passed. Full Auth checks passed 633 tests across 37 suites with no failures, errors or skips. Exact-head CI and runtime/mailbox rendering remain unverified, and it does not add or activate login notification persistence or workers.

The paragraph above records the original registration-template increment. The
current integration adds the separate managed-login producer described below;
its delivery PR records fresh tests and deployment evidence.

## Managed interactive login presentation and delivery

See [ADR 0060](adr/0060-managed-login-email-notifications.md).
`AUTH_LOGIN_NOTIFICATIONS_ENABLED=false` is the default. Enabling it requires
the existing managed banking key ring and Mailtrap Sandbox SMTP credentials.
This switch gates capture and dispatch together; it does not enable OTP, change
authentication factors or backfill historical login events.

Only a newly accepted managed bank-native interactive login captures a notice,
atomically with its session and trusted event consumption. Ordinary validation,
refresh, reused/replayed events, failed login and migration-purpose authentication
do not produce mail. A later genuine bank-native login by a migrated owner can
qualify. Historical unmanaged paths without interactive evidence remain outside
this producer's scope.

The separate historical extension in
[ADR 0067](adr/0067-historical-login-notice-capture.md) is an implementation candidate;
it is not deployed or accepted evidence for those paths. It uses a durable,
ownerless provider-event candidate and genuine Auth session activation without
adding JWT claims or enabling managed cutover. Recipient authority comes from a
fresh event-bound provider contact check before every delivery attempt. Accounts
without independently verified email cannot receive guessed-address notices.

Auth supplies the verified recipient and checks current local contact/authority
and originating event/source eligibility before delivery. Ordinary logout or
session expiry does not erase a committed successful-login event. Stale work is retired,
never redirected to a new address. An optional owner-matched User profile display
name is presentation only; malformed/unavailable data falls back to a generic
greeting. Registration and provider verification use generic greetings because
verified legal names are not available at that stage.

The login message contains genuine UTC event time, equivalent HTML/plain content
and a safe sign-in description. No password, token, OTP, invented IP/location or
device, tracking pixel or remote image is included. Encrypted delivery payloads,
fenced retries and privacy expiry are separate from login success. Retain key
versions needed by pending work during rotation. Terminal outcomes erase delivery
payloads immediately; the worker expires pending payloads after 24 hours and
cleans seven-day pseudonymous deduplication tombstones. Stopping or disabling the
worker delays physical cleanup, since no autonomous database timer runs it.
Use normal operational key rotation to bound encryption volume; random 96-bit
nonces are not claimed globally unique over a key's lifetime. SMTP ambiguity can duplicate
delivery; a pre-send contact check cannot prevent a contact change immediately
after the check. An SMTP outage cannot undo an already committed login.

## Historical login notice candidate

The separate historical path preserves existing account admission. Activation
is pending exact-head provider/Auth/SMTP acceptance and deployment. It does not
require managed cutover, change JWTs or verify an existing email by migration.
An account without independently verified email has a durable exclusion.

Auth uses `AUTH_HISTORICAL_LOGIN_NOTIFICATIONS_ENABLED` and an exact
`AUTH_HISTORICAL_NOTICE_SOURCES` issuer/client/redirect list. Its independent
derived-payload key ring uses `AUTH_HISTORICAL_NOTICE_CURRENT_KEY_ID` and
`AUTH_HISTORICAL_NOTICE_CURRENT_KEY`, with an optional complete previous pair.
Requested capture remains active when the derived ring is temporarily missing;
minimal intents survive in pending encryption until recovery or privacy expiry.
Flag OFF is different from an enabled delivery incident.

The provider uses `ARMONEY_HISTORICAL_LOGIN_NOTICE_ENABLED` and
`ARMONEY_HISTORICAL_NOTICE_SOURCES`, including exact `LEGACY_STOCK` purpose.
Its separate `ARMONEY_NOTICE_CONTACT_CURRENT_KEY_ID/CURRENT_KEY` and optional
previous pair seal notice-only recovery locators. Keep these keys separate from
Auth encryption, code intent and transport credentials. Retain previous provider
keys for seven days plus clock skew after their last mint. Provision all values
outside version control; no secret value belongs in realm exports or evidence.

Candidate writes use `SSO_TO_AUTH_NOTICE_CANDIDATE_KEY`; current contact reads use
`AUTH_TO_SSO_NOTICE_CONTACT_KEY`. Both require private mTLS and fixed destinations.
The owned client profile/policy is `armoney-historical-notice`, with the existing
`armoney-code-intent-confirmation` executor and a stock-grant completion guard.
Install and read back only the owned entries before enabling their selected
sources; preserve other realm, client, SMTP and policy configuration. Outstanding
codes require a controlled drain during activation or rollback. Missing required
completion returns a fixed 503 rather than silently omitting a notice.

The worker rechecks the current provider user and exact event commitment before
each attempt, with a fresh nonce and at most a five-second observation lease.
It never redirects an old event to a replacement address or treats an old token
email as current authority. Ordinary logout/expiry does not erase a committed
successful event; separate owner/source/security revocation still constrains
delivery. The pre-SMTP race and ambiguous-ack duplication limits remain.

Unactivated candidates lose their locator after the initial 600-second window
plus skew and retain bounded pseudonymous deduplication evidence. Activated work
has a 24-hour recovery bound; terminal payloads/locators are erased and seven-day
tombstones eventually expire. Cleanup needs the running primary worker; disabling
it does not create an autonomous database cleanup timer. Run the separate
ten-case Historical proof and independent checks before claiming this path ready.

The packaged Keycloak `armoney` email theme separately styles stock verification
email without changing its generated action link or expiration. Activation needs
a sparse realm update setting only `emailTheme` to `armoney`, followed by readback;
do not import/reset a realm or replace SMTP configuration for this styling edit.
It does not create a new-login notification.
