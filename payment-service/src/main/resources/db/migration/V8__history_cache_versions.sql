-- Disposable Redis projections are addressed by a generation committed with the payment.
-- No Redis connection is required to create, reconcile or finish a payment.
CREATE TABLE payment_history_versions (
    owner_id UUID PRIMARY KEY,
    generation BIGINT NOT NULL CHECK (generation > 0)
);

INSERT INTO payment_history_versions(owner_id, generation)
SELECT owner_id, 1 FROM (
    SELECT requester_id AS owner_id FROM payments WHERE recipient_id IS NOT NULL
    UNION
    SELECT recipient_id AS owner_id FROM payments WHERE recipient_id IS NOT NULL
) participants;

CREATE FUNCTION advance_payment_history_versions() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE participant UUID;
BEGIN
    IF NEW.recipient_id IS NULL THEN RETURN NEW; END IF;
    IF TG_OP = 'UPDATE' THEN
        IF OLD.status <> 'PENDING' OR NEW.status NOT IN ('COMPLETED', 'REJECTED') THEN
            RETURN NEW;
        END IF;
    END IF;
    -- Consistent UUID order prevents opposite-direction payments taking owner locks in reverse order.
    FOR participant IN
        SELECT DISTINCT owner_id FROM unnest(ARRAY[NEW.requester_id, NEW.recipient_id]) AS owners(owner_id)
        ORDER BY owner_id
    LOOP
        INSERT INTO payment_history_versions(owner_id, generation) VALUES (participant, 1)
        ON CONFLICT(owner_id) DO UPDATE
            SET generation = payment_history_versions.generation + 1;
    END LOOP;
    RETURN NEW;
END;
$$;

CREATE TRIGGER payment_history_insert AFTER INSERT ON payments
    FOR EACH ROW EXECUTE FUNCTION advance_payment_history_versions();
CREATE TRIGGER payment_history_terminal AFTER UPDATE OF status ON payments
    FOR EACH ROW WHEN (OLD.status IS DISTINCT FROM NEW.status)
    EXECUTE FUNCTION advance_payment_history_versions();
