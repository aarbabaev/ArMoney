"""Pure reducer for Root-collected disposable Auth/Mailtrap evidence; no I/O or transport.

Root must collect complete owner-scoped DB inventories and complete dedicated-inbox
inventories, never a selected 'latest' row. Private inputs stay in memory. Returned
objects contain only counts, booleans and SHA-256 identifiers. This reducer does not
attest that a caller actually queried production processes or Mailtrap.
"""
import hashlib
import html
import re
from datetime import datetime, timezone


class Rejected(ValueError):
    def __init__(self):
        super().__init__('login_email_evidence_rejected')


def require(value):
    if not value:
        raise Rejected()


def digest(value):
    require(type(value) is str and 0 < len(value) <= 4096)
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def instant(value):
    require(type(value) is str and len(value) <= 40)
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
        require(parsed.tzinfo is not None and parsed.utcoffset().total_seconds() == 0)
        return parsed
    except (ValueError, AttributeError):
        raise Rejected() from None


def fields(value, names):
    require(type(value) is dict and set(value) == set(names.split()))


def inventory(value):
    require(type(value) is list and len(value) <= 32)
    return value


def reduce_snapshot(raw):
    """Input contract: complete inventories, raw private values, UTC timestamps.

    session.token_hash is the actual persisted token hash, not a bearer token.
    Mail bodies are provider-fetched decoded MIME alternatives; Root supplies all
    dedicated inbox messages and IDs, including the initial baseline. No message
    body, email, owner UUID, event UUID or session hash is returned verbatim.
    """
    fields(raw, 'version isolated complete owner email window_start window_end events sessions consumptions notices messages baseline_message_ids')
    require(type(raw['version']) is int and raw['version'] == 1
            and raw['isolated'] is True and raw['complete'] is True)
    owner, email = raw['owner'], raw['email']
    require(owner is None or type(owner) is str and re.fullmatch(r'[0-9a-f-]{36}', owner))
    require(type(email) is str and re.fullmatch(r'[a-z0-9._+-]+@[a-z0-9.-]+\.(test|invalid)', email))
    start, end = instant(raw['window_start']), instant(raw['window_end'])
    require(0 <= (end-start).total_seconds() <= 600)
    events, sessions, consumed, notices, messages = [inventory(raw[k]) for k in
        ('events', 'sessions', 'consumptions', 'notices', 'messages')]
    require(owner is not None or not any((events, sessions, consumed, notices)))
    baseline = inventory(raw['baseline_message_ids'])
    require(all(type(x) is str and 0 < len(x) <= 256 for x in baseline) and len(set(baseline)) == len(baseline))
    event_map = {}
    for event in events:
        fields(event, 'issuer event_id owner occurred_at interactive eligible verified_email')
        require(event['owner'] == owner and event['interactive'] is True and event['eligible'] is True
                and event['verified_email'] == email)
        key = (event['issuer'], event['event_id'])
        require(key not in event_map and type(key[0]) is str and key[0].startswith('https://')
                and type(key[1]) is str and re.fullmatch(r'[0-9a-f-]{36}', key[1]))
        require(start <= instant(event['occurred_at']) <= end)
        event_map[key] = event
    for rows, names in ((sessions, 'issuer event_id owner token_hash'),
                        (consumed, 'issuer event_id owner')):
        seen = set()
        for row in rows:
            fields(row, names)
            key = (row['issuer'], row['event_id'])
            require(row['owner'] == owner and key in event_map and key not in seen)
            seen.add(key)
            if rows is sessions:
                require(type(row['token_hash']) is str and re.fullmatch('[0-9a-f]{64}', row['token_hash']))
    ids, notice_keys = set(), set()
    for row in notices:
        fields(row, 'id issuer event_id owner occurred_at state attempts ciphertext_bytes lease_present')
        key = (row['issuer'], row['event_id'])
        require(row['owner'] == owner and key in event_map and key not in notice_keys)
        notice_keys.add(key)
        require(type(row['id']) is str and row['id'] not in ids)
        ids.add(row['id'])
        require(instant(row['occurred_at']) == instant(event_map[key]['occurred_at']))
        require(row['state'] in ('PENDING', 'LEASED', 'SENT', 'DEAD', 'EXPIRED', 'SKIPPED'))
        require(type(row['attempts']) is int and 0 <= row['attempts'] <= 5
                and type(row['ciphertext_bytes']) is int and type(row['lease_present']) is bool)
        require((row['state'] == 'LEASED') == row['lease_present'])
        require(16 <= row['ciphertext_bytes'] <= 4096 if row['state'] in ('PENDING', 'LEASED')
                else row['ciphertext_bytes'] == 0)
    mail_ids, new = set(), []
    for message in messages:
        fields(message, 'id recipient subject text html received_at')
        identifier = message['id']
        require(type(identifier) is str and 0 < len(identifier) <= 256 and identifier not in mail_ids)
        mail_ids.add(identifier)
        if identifier in baseline:
            continue
        require(start <= instant(message['received_at']) <= end and message['recipient'] == email)
        for name in ('subject', 'text', 'html'):
            require(type(message[name]) is str and 0 < len(message[name]) <= 65536)
        new.append(message)
    require(set(baseline) <= mail_ids)
    # Only this dedicated login run may add mail; registration capture is local.
    rendered = False
    if len(new) == 1 and len(notices) == 1:
        event_time = instant(notices[0]['occurred_at']).astimezone(timezone.utc)
        # LoginEmail uses ISO_INSTANT (no fractional part for whole seconds).
        stamp = event_time.strftime('%Y-%m-%dT%H:%M:%S')
        if event_time.microsecond:
            stamp += '.' + (f'{event_time.microsecond:06d}'[:3] if event_time.microsecond % 1000 == 0
                            else f'{event_time.microsecond:06d}')
        stamp += 'Z'
        message = new[0]
        greeting = message['text'].split('\n', 1)[0]
        warning = 'If you did not sign in, review your account security.'
        safety = 'Never share your password or verification codes.'
        expected = (greeting + '\n\nA successful sign-in to your ArMoney account occurred at '
                    + stamp + ' (UTC).\n' + warning + ' ' + safety)
        rendered = (message['subject'] == 'ArMoney successful sign-in' and message['text'] == expected
                    and greeting.startswith('Hello,') and greeting.endswith(',')
                    and html.escape(greeting, quote=True).replace('&#x27;', '&#39;') in message['html']
                    and stamp + ' (UTC)' in message['html'] and warning in message['html'] and safety in message['html']
                    and not re.search(r'(?i)(https?://|<script|<img|<iframe|onerror\s*=|onclick\s*=)', message['html']))
    row = notices[0] if len(notices) == 1 else None
    return {'version': 1, 'owner_hash': digest(owner) if owner is not None else None,
            'event_hashes': sorted(digest(e['event_id']) for e in events),
            'session_hashes': sorted(digest(s['token_hash']) for s in sessions),
            'consumptions': len(consumed), 'notices': len(notices), 'new_messages': len(new),
            'notice_hash': digest(row['id']) if row else None,
            'pending_encrypted': bool(row and row['state'] == 'PENDING' and row['attempts'] >= 1 and row['ciphertext_bytes'] >= 16),
            'sent_erased': bool(row and row['state'] == 'SENT' and row['ciphertext_bytes'] == 0 and not row['lease_present']),
            'rendered': rendered}
