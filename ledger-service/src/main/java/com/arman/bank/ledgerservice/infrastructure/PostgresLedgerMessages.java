package com.arman.bank.ledgerservice.infrastructure;

import com.arman.bank.runtime.Database;
import com.arman.bank.ledgerservice.application.LedgerConflict;
import java.time.*;
import java.util.*;

/** Inbox, posting and immutable outgoing result share one PostgreSQL transaction. */
public final class PostgresLedgerMessages {
    private final Database db;
    private final PostgresLedger ledger;
    private final LedgerRecoveryFence recovery;
    public record Delivery(UUID eventId, UUID token, String key, byte[] bytes) {}
    private static final class EventConflict extends RuntimeException {}
    public PostgresLedgerMessages(Database db) { this(db, new LedgerRecoveryFence(false)); }
    public PostgresLedgerMessages(Database db, LedgerRecoveryFence recovery) {
        this.db = db; this.recovery = recovery; this.ledger = new PostgresLedger(db, null, recovery);
    }

    /** Returning means durable handling/quarantine; throwing means the offset must not advance. */
    public void handle(String topic, int partition, long offset, String key, byte[] bytes) {
        recovery.requireUnfenced();
        LedgerMessage.Command command;
        try {
            if (!LedgerMessage.COMMAND_TOPIC.equals(topic)) throw new IllegalArgumentException();
            command = LedgerMessage.command(key, bytes);
        } catch (IllegalArgumentException invalid) { quarantine(topic, partition, offset, bytes, "INVALID_COMMAND"); return; }
        String hash = LedgerMessage.hash(bytes);
        try {
            db.transaction(sql -> {
                var previous = sql.fetchOne("select payload_hash from ledger_command_inbox where event_id = ?", command.eventId());
                if (previous != null && !hash.equals(previous.get(0, String.class))) throw new EventConflict();
                // The immutable payment reservation serializes different event IDs for the same command.
                var result = ledger.post(sql, command.requester(), command.transfer());
                sql.execute("insert into ledger_command_inbox(event_id,payment_id,payload_hash) values (?,?,?) on conflict(event_id) do nothing",
                    command.eventId(), command.transfer().paymentId(), hash);
                var identity = sql.fetchOne("select payload_hash from ledger_command_inbox where event_id = ?", command.eventId());
                if (!hash.equals(identity.get(0, String.class))) throw new EventConflict();
                UUID event = UUID.randomUUID();
                byte[] resultBytes = LedgerMessage.result(command, result, event, Instant.now());
                sql.execute("""
                    insert into ledger_result_outbox(event_id,payment_id,record_key,event_bytes,payload_hash)
                    values (?,?,?,?,?) on conflict(payment_id) do nothing
                    """, event, command.transfer().paymentId(), command.transfer().paymentId().toString(), resultBytes, LedgerMessage.hash(resultBytes));
                // A duplicate repairs a lost result with the original event ID and identical bytes.
                // Revoke an in-flight lease so its late ACK cannot swallow this replay request.
                sql.execute("update ledger_result_outbox set delivered_at = null, next_attempt_at = current_timestamp, lease_token = null, lease_until = null where payment_id = ?",
                    command.transfer().paymentId());
                return null;
            });
        } catch (EventConflict conflict) { quarantine(topic, partition, offset, bytes, "EVENT_CONFLICT"); }
        catch (LedgerConflict conflict) { quarantine(topic, partition, offset, bytes, "PAYMENT_CONFLICT"); }
    }

    private void quarantine(String topic, int partition, long offset, byte[] bytes, String reason) {
        // Do not retain attacker-controlled body, key or topic text in operational evidence.
        String safeTopic = LedgerMessage.COMMAND_TOPIC.equals(topic) ? LedgerMessage.COMMAND_TOPIC : "unsupported";
        db.transaction(sql -> {
            sql.execute("""
                insert into ledger_command_quarantine(topic,partition_id,record_offset,payload_hash,reason)
                values (?,?,?,?,?) on conflict(topic,partition_id,record_offset) do nothing
                """, safeTopic, partition, offset, LedgerMessage.hash(bytes), reason);
            return null;
        });
        System.err.println("ledger Kafka command quarantined: " + reason);
    }

    public Optional<Delivery> claim() {
        recovery.requireUnfenced();
        return db.transaction(sql -> {
            var row = sql.fetchOne("""
                select event_id,record_key,event_bytes from ledger_result_outbox
                where delivered_at is null and next_attempt_at <= current_timestamp
                and (lease_until is null or lease_until <= current_timestamp)
                order by created_at,event_id limit 1 for update skip locked
                """);
            if (row == null) return Optional.empty();
            UUID event = row.get("event_id", UUID.class), token = UUID.randomUUID();
            sql.execute("update ledger_result_outbox set lease_token=?, lease_until=current_timestamp + interval '60 seconds', attempts=attempts+1 where event_id=?", token, event);
            return Optional.of(new Delivery(event, token, row.get("record_key", String.class), row.get("event_bytes", byte[].class)));
        });
    }

    public boolean acknowledge(Delivery delivery) {
        recovery.requireUnfenced();
        return db.transaction(sql -> sql.execute("""
            update ledger_result_outbox set delivered_at=current_timestamp, lease_token=null, lease_until=null
            where event_id=? and lease_token=? and lease_until > current_timestamp
            """, delivery.eventId(), delivery.token()) == 1);
    }

    public void retry(Delivery delivery) {
        recovery.requireUnfenced();
        db.transaction(sql -> {
            sql.execute("""
                update ledger_result_outbox set lease_token=null, lease_until=null, next_attempt_at=current_timestamp + interval '5 seconds'
                where event_id=? and lease_token=? and lease_until > current_timestamp
                """, delivery.eventId(), delivery.token());
            return null;
        });
    }
}
