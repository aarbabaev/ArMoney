package com.arman.bank.authservice.infrastructure;

import java.util.Map;
import java.util.Objects;

/** Deployment-selected maintenance ownership, independent of request authority configuration.
 * Both roles use the same owning PostgreSQL primary and authority material. No automatic promotion. */
public enum AuthReplicaRole {
    PRIMARY, SECONDARY;

    public static AuthReplicaRole from(Map<String, String> environment) {
        return switch (environment.getOrDefault("AUTH_REPLICA_ROLE", "primary")) {
            case "primary" -> PRIMARY;
            case "secondary" -> SECONDARY;
            default -> throw new IllegalArgumentException("Invalid AUTH_REPLICA_ROLE");
        };
    }

    /** Invoke only after successful HTTP startup. Resource construction and close remain unconditional. */
    public void startBackgroundWorkers(Runnable... starts) {
        Objects.requireNonNull(starts);
        for (var start : starts) Objects.requireNonNull(start);
        if (this == PRIMARY) for (var start : starts) start.run();
    }
}
