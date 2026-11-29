-- Additive transport state; the existing immutable transfer result remains authoritative.
CREATE TABLE ledger_command_inbox (
    event_id UUID PRIMARY KEY,
    payment_id UUID NOT NULL REFERENCES transfer_requests(payment_id),
    payload_hash VARCHAR(64) NOT NULL CHECK (length(payload_hash) = 64),
    disposition VARCHAR(16) NOT NULL DEFAULT 'HANDLED' CHECK (disposition = 'HANDLED'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE ledger_result_outbox (
    event_id UUID PRIMARY KEY,
    payment_id UUID NOT NULL UNIQUE REFERENCES transfer_requests(payment_id),
    record_key VARCHAR(36) NOT NULL,
    event_bytes BYTEA NOT NULL CHECK (octet_length(event_bytes) <= 16384),
    payload_hash VARCHAR(64) NOT NULL CHECK (length(payload_hash) = 64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    delivered_at TIMESTAMPTZ,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    attempts BIGINT NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    lease_token UUID,
    lease_until TIMESTAMPTZ,
    CHECK ((lease_token IS NULL) = (lease_until IS NULL))
);
CREATE INDEX ledger_result_pending ON ledger_result_outbox(next_attempt_at) WHERE delivered_at IS NULL;
CREATE TABLE ledger_command_quarantine (
    topic VARCHAR(80) NOT NULL CHECK (topic IN ('armoney.ledger.transfer.commands.v1', 'unsupported')),
    partition_id INTEGER NOT NULL,
    record_offset BIGINT NOT NULL,
    -- Invalid bodies may contain secrets/PII. Keep only hash and closed metadata; replay uses producer intent.
    payload_hash VARCHAR(64) NOT NULL CHECK (length(payload_hash) = 64),
    reason VARCHAR(32) NOT NULL CHECK (reason IN ('INVALID_COMMAND', 'EVENT_CONFLICT', 'PAYMENT_CONFLICT')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY(topic, partition_id, record_offset)
);
CREATE FUNCTION preserve_ledger_event() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP <> 'UPDATE' THEN RAISE EXCEPTION 'Ledger transport identity is immutable'; END IF;
    IF (NEW.event_id, NEW.payment_id, NEW.record_key, NEW.event_bytes, NEW.payload_hash, NEW.created_at)
       IS DISTINCT FROM (OLD.event_id, OLD.payment_id, OLD.record_key, OLD.event_bytes, OLD.payload_hash, OLD.created_at)
       THEN RAISE EXCEPTION 'Ledger result event is immutable'; END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER ledger_result_identity BEFORE UPDATE OR DELETE ON ledger_result_outbox
FOR EACH ROW EXECUTE FUNCTION preserve_ledger_event();
CREATE TRIGGER ledger_result_no_truncate BEFORE TRUNCATE ON ledger_result_outbox
FOR EACH STATEMENT EXECUTE FUNCTION reject_transfer_mutation();
CREATE TRIGGER ledger_inbox_immutable BEFORE UPDATE OR DELETE ON ledger_command_inbox
FOR EACH ROW EXECUTE FUNCTION reject_transfer_mutation();
CREATE TRIGGER ledger_inbox_no_truncate BEFORE TRUNCATE ON ledger_command_inbox
FOR EACH STATEMENT EXECUTE FUNCTION reject_transfer_mutation();
