package com.arman.bank.paymentservice.infrastructure;

import com.arman.bank.runtime.Database;
import java.util.Objects;
import java.util.UUID;
import java.util.function.ToLongFunction;

/** Read the committed authority on every lookup; Redis never owns invalidation state. */
public final class PostgresHistoryVersion implements ToLongFunction<UUID> {
    private final Database db;
    public PostgresHistoryVersion(Database db) { this.db = Objects.requireNonNull(db); }
    @Override public long applyAsLong(UUID owner) {
        return db.transaction(sql -> sql.fetchOne("select coalesce((select generation from payment_history_versions where owner_id = ?), 0)",
                owner).get(0, Long.class));
    }
}
