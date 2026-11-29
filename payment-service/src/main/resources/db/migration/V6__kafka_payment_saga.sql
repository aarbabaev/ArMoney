ALTER TABLE payments ADD COLUMN transport_mode VARCHAR(5) NOT NULL DEFAULT 'HTTP' CHECK (transport_mode IN ('HTTP','KAFKA'));
CREATE FUNCTION preserve_payment_transport() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.transport_mode IS DISTINCT FROM OLD.transport_mode THEN RAISE EXCEPTION 'Payment transport is immutable'; END IF;
 RETURN NEW;
END; $$;
CREATE TRIGGER immutable_payment_transport BEFORE UPDATE ON payments FOR EACH ROW EXECUTE FUNCTION preserve_payment_transport();

CREATE TABLE payment_sagas (
 payment_id UUID PRIMARY KEY REFERENCES payments(id), saga_id UUID NOT NULL UNIQUE,
 contract_version INTEGER NOT NULL DEFAULT 1 CHECK(contract_version = 1),
 command_event_id UUID NOT NULL UNIQUE, correlation_id UUID NOT NULL, admission_id UUID NOT NULL,
 result_event_id UUID, evidence_id UUID,
 state VARCHAR(20) NOT NULL CHECK(state IN ('WAITING_LEDGER','RECONCILING','COMPLETED','REJECTED')),
 state_version BIGINT NOT NULL DEFAULT 1 CHECK(state_version > 0),
 attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
 next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP + interval '30 seconds',
 response_due_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP + interval '30 seconds',
 attention_due_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP + interval '15 minutes',
 attention_required BOOLEAN NOT NULL DEFAULT false,
 lease_token UUID, lease_until TIMESTAMPTZ, last_error VARCHAR(48),
 CHECK(saga_id = payment_id), CHECK((lease_token IS NULL) = (lease_until IS NULL))
);
CREATE INDEX saga_recovery ON payment_sagas(next_attempt_at) WHERE state IN ('WAITING_LEDGER','RECONCILING');
CREATE TABLE payment_message_outbox (
 event_id UUID PRIMARY KEY, payment_id UUID NOT NULL REFERENCES payments(id),
 topic VARCHAR(100) NOT NULL CHECK(topic IN ('armoney.ledger.transfer.commands.v1','armoney.payment.outcomes.v1')),
 message_type VARCHAR(32) NOT NULL CHECK(message_type IN ('PostTransfer','PaymentCompleted','PaymentRejected')),
 payload BYTEA NOT NULL CHECK(octet_length(payload) BETWEEN 1 AND 16384), payload_hash CHAR(64) NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP, published_at TIMESTAMPTZ,
 next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP, attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
 lease_token UUID, lease_until TIMESTAMPTZ, CHECK((lease_token IS NULL) = (lease_until IS NULL)),
 UNIQUE(payment_id,message_type)
);
CREATE INDEX payment_message_delivery ON payment_message_outbox(next_attempt_at) WHERE published_at IS NULL;
CREATE TABLE payment_message_inbox (
 handler VARCHAR(48) NOT NULL, event_id UUID NOT NULL, payment_id UUID NOT NULL, payload_hash CHAR(64) NOT NULL,
 disposition VARCHAR(24) NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY(handler,event_id)
);
-- Quarantine retains only bounded identity/hash metadata, never arbitrary producer bodies/contact data.
CREATE TABLE payment_message_quarantine (
 id UUID PRIMARY KEY, source_topic VARCHAR(100) NOT NULL, source_partition INTEGER NOT NULL,
 source_offset BIGINT NOT NULL, payload_hash CHAR(64) NOT NULL, reason VARCHAR(48) NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(source_topic,source_partition,source_offset,payload_hash,reason)
);
CREATE FUNCTION preserve_payment_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'Message identity retention required'; END IF;
 IF TG_TABLE_NAME = 'payment_message_outbox' THEN
  IF (NEW.event_id,NEW.payment_id,NEW.topic,NEW.message_type,NEW.payload,NEW.payload_hash,NEW.created_at)
    IS DISTINCT FROM (OLD.event_id,OLD.payment_id,OLD.topic,OLD.message_type,OLD.payload,OLD.payload_hash,OLD.created_at)
    THEN RAISE EXCEPTION 'Outbox event is immutable'; END IF;
 ELSE RAISE EXCEPTION 'Inbox identity is immutable';
 END IF;
 RETURN NEW;
END; $$;
CREATE TRIGGER immutable_payment_outbox BEFORE UPDATE OR DELETE ON payment_message_outbox FOR EACH ROW EXECUTE FUNCTION preserve_payment_event();
CREATE TRIGGER immutable_payment_inbox BEFORE UPDATE OR DELETE ON payment_message_inbox FOR EACH ROW EXECUTE FUNCTION preserve_payment_event();
CREATE FUNCTION preserve_saga_identity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (NEW.payment_id,NEW.saga_id,NEW.contract_version,NEW.command_event_id,NEW.correlation_id,NEW.admission_id)
  IS DISTINCT FROM (OLD.payment_id,OLD.saga_id,OLD.contract_version,OLD.command_event_id,OLD.correlation_id,OLD.admission_id)
  THEN RAISE EXCEPTION 'Saga identity is immutable'; END IF;
 IF OLD.state IN ('COMPLETED','REJECTED') AND NEW IS DISTINCT FROM OLD THEN RAISE EXCEPTION 'Terminal Saga is immutable'; END IF;
 RETURN NEW;
END; $$;
CREATE TRIGGER immutable_saga_identity BEFORE UPDATE ON payment_sagas FOR EACH ROW EXECUTE FUNCTION preserve_saga_identity();
