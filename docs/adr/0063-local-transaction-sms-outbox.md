# ADR 0063: Local transaction SMS delivery

Status: implementation candidate for #38; not deployed. V7 follows the separately
integrated Saga V6 migration. Required CI and integrated acceptance remain gates.

## Decision

Payment owns an SMS intent in the same transaction as its terminal state and
in-app/email intents. Confirmed completion creates sender and recipient notices;
rejection creates only a sender notice. A channel error cannot undo a confirmed
transfer. Intent identity is unique by owner, payment, notification type and SMS
channel. No new provider or real SMS transport exists.

An independent worker claims fenced thirty-second leases, with at most eight
attempts and bounded backoff. The six-hour absolute deadline survives restart and
is shorter than the sandbox's twenty-four-hour deduplication retention. Stable
intent IDs and identical request payloads reconcile an uncertain acknowledgement
by exact replay. A cleared sandbox tombstone terminates delivery without resend.
This is bounded deduplication, not an unlimited exactly-once guarantee.

Auth exposes the current verified canonical phone through a private service-key
contact lookup. Durable verification evidence is separate from expired login
admission/replay deadlines; current suspension, stale proof and revoked authority
fail closed. User profile projections and payment recipient input are not contact
authority. A lookup cannot atomically prevent a later contact mutation.

Before first dispatch, Payment pins the positive int64 contact version and SHA-256
canonical-phone digest. Subsequent attempts resolve current authority again and
skip changed versions or digests rather than retargeting the same intent. No raw
phone or message is stored in the Payment outbox. The digest is sensitive,
guessable metadata, not encryption. Every terminal path atomically clears both
contact version and digest; only pending delivery retains the pin. Stable UUID
deduplication and financial metadata remain. Clearing live columns does not erase
older WAL or backups; restrict database and backup access. Current
identity-source classification is immutable. Future source/contact transitions
must preserve the version contract before enabling delivery through that flow.

## Operations and limits

`TRANSACTION_SMS_ENABLED=false` disables the worker by default. Terminal intents
are still durable; enabling delivery can process unexpired queued intents. This
flag is not a purge or historical backfill. The worker needs the private sandbox
origin, its sender token, Auth origin and existing internal service key. Sender
and reader roles remain distinct; Payment never receives the reader token. The
local sender role may also serve OTP producers and is not per-service isolation.

The worker records SENT, SKIPPED or DEAD and closed error categories. Failure
states are operational evidence, never a payment outcome. `OUTBOX_BACKLOG`
aggregates email and SMS pending work; inspect each table for channel diagnosis.
No automatic retry creates a new intent after deadline/exhaustion. Shared service
credentials remain a local trust limitation, not compromised-peer isolation.

Saga recovery fencing must also stop SMS dispatch during coordinated recovery.
No intent/channel migration may dispatch the same terminal notification twice.
Independent QA/security and sandbox outage/restart acceptance must verify the
integrated revision before release.
