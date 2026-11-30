# Transaction SMS operations

Status: #38 source candidate; no verified local deployment yet. The transport
captures messages only in the [local sandbox](sms-sandbox.md).

Configure Payment with `TRANSACTION_SMS_ENABLED=true`,
`TRANSACTION_SMS_BASE_URL=http://sms-sandbox:8080`,
`TRANSACTION_SMS_SEND_TOKEN` mapped to the sandbox sender role, `AUTH_BASE_URL`
and `INTERNAL_AUTH_KEY`. Keep credentials in the existing private environment,
not source or logs. The sandbox reader token must never enter Payment.
The optional private network must let Payment reach both Auth and the sandbox;
no public SMS-provider address is accepted.

Use the optional `compose.transaction-sms.yaml` overlay together with
`compose.yaml` and `compose.sms.yaml`. It connects only Payment to the existing
private sandbox network and maps the sender role; it preserves existing database
and sandbox volume names. The delivery flag still defaults to false. This source
configuration is not evidence that the integrated stack has been deployed.

Completion notifies sender and recipient; rejection notifies only the sender.
Missing/unverified contact is SKIPPED; unavailable Auth/sandbox retries within the
fixed deadline. Contacts are pinned before dispatch and changed contacts are
skipped. Message text contains an integer-formatted AED amount, outcome and safe
payment reference. It contains no names or counterparty phone.

Intents persist even while the worker is disabled. Enabling can deliver queued
intents younger than six hours. Eight attempts, exhausted backoff or the absolute
deadline end in DEAD. A sandbox-cleared key ends in SKIPPED rather than recreating
the message. Do not manually reset terminal state, change IDs or replay old keys
after retention; that can duplicate a captured message.

Use the owning Payment database for restricted operational inspection:

```sql
SELECT id, payment_id, type, status, attempts, error_code, created_at, deadline_at
FROM sms_outbox
WHERE status IN ('PENDING', 'DEAD')
ORDER BY created_at, id;
```

Do not export contact digests, phone numbers, message bodies or credentials.
The pending contact pin is cleared on SENT, SKIPPED and DEAD, including expired
or exhausted cleanup. Stable intent/event metadata remains for deduplication.
The digest is sensitive and guessable while pending; it is not encrypted contact
storage, and live-column clearing does not erase older WAL or snapshots. Protect
snapshots accordingly. Existing identity and
banking-session policy remains authoritative and unchanged by contact lookup.

During coordinated Saga recovery, fence SMS workers with other Payment recovery
workers. A delivery failure cannot change confirmed balances or payment status.
Readiness alone does not establish delivery; acceptance requires actual sandbox
acknowledgements, same-key recovery, contact-isolation negatives and independent
review on the deployed revision.
