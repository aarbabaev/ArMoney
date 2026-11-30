-- No historical delivery backfill. V6 is reserved for the separately integrated Saga.
CREATE TABLE sms_outbox (
 id UUID PRIMARY KEY, owner_id UUID NOT NULL, payment_id UUID NOT NULL REFERENCES payments(id),
 type VARCHAR(20) NOT NULL CHECK(type IN ('PAYMENT_COMPLETED','PAYMENT_REJECTED','PAYMENT_RECEIVED')),
 channel VARCHAR(3) NOT NULL DEFAULT 'SMS' CHECK(channel='SMS'),
 amount_minor BIGINT NOT NULL CHECK(amount_minor>0),
 status VARCHAR(12) NOT NULL DEFAULT 'PENDING' CHECK(status IN ('PENDING','SENT','SKIPPED','DEAD')),
 contact_version BIGINT CHECK(contact_version>0),
 contact_hash VARCHAR(64) CHECK(contact_hash ~ '^[0-9a-f]{64}$'),
 CHECK((contact_version IS NULL)=(contact_hash IS NULL)),
 CHECK(status='PENDING' OR (contact_version IS NULL AND contact_hash IS NULL)),
 attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 8),
 next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
 lease_token UUID, lease_until TIMESTAMPTZ, error_code VARCHAR(40),
 created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
 deadline_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP + interval '6 hours',
 updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(owner_id,payment_id,type,channel),
 FOREIGN KEY(owner_id,payment_id,type) REFERENCES notifications(owner_id,payment_id,type),
 CHECK((lease_token IS NULL)=(lease_until IS NULL)),
 CHECK(deadline_at=created_at+interval '6 hours')
);
CREATE INDEX sms_outbox_ready ON sms_outbox(next_attempt_at,created_at,id) WHERE status='PENDING';
CREATE FUNCTION preserve_sms_intent() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 IF ROW(NEW.id,NEW.owner_id,NEW.payment_id,NEW.type,NEW.channel,NEW.amount_minor,NEW.created_at,NEW.deadline_at)
 IS DISTINCT FROM ROW(OLD.id,OLD.owner_id,OLD.payment_id,OLD.type,OLD.channel,OLD.amount_minor,OLD.created_at,OLD.deadline_at)
 THEN RAISE EXCEPTION 'SMS intent is immutable'; END IF;
 -- Pending retries keep their original pin; terminalization erases both fields.
 IF OLD.status='PENDING' AND NEW.status='PENDING' AND OLD.contact_version IS NOT NULL
 AND ROW(NEW.contact_version,NEW.contact_hash) IS DISTINCT FROM ROW(OLD.contact_version,OLD.contact_hash)
 THEN RAISE EXCEPTION 'Pending SMS contact pin is immutable'; END IF;
 IF OLD.status='PENDING' AND NEW.status='SENT' AND OLD.contact_version IS NULL
 THEN RAISE EXCEPTION 'SMS acceptance requires a pinned contact'; END IF;
 IF OLD.status<>'PENDING' AND NEW IS DISTINCT FROM OLD
 THEN RAISE EXCEPTION 'SMS terminal result is immutable'; END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER immutable_sms_intent BEFORE UPDATE ON sms_outbox FOR EACH ROW EXECUTE FUNCTION preserve_sms_intent();
