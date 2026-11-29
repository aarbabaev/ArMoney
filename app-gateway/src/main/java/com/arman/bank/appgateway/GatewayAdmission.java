package com.arman.bank.appgateway;

import java.time.Clock;
import java.util.UUID;

/** Technical admission only. An unavailable decision never grants authority. */
interface GatewayAdmission extends AutoCloseable {
    enum Decision { ALLOW, EXHAUSTED, UNAVAILABLE }
    Decision authAttempt();
    Decision assistant(UUID verifiedOwner);
    default boolean ready() { return true; }
    @Override default void close() {}

    static GatewayAdmission local(Clock clock) {
        return new GatewayAdmission() {
            private final AssistantRateLimit owners = new AssistantRateLimit(clock);
            private long minute;
            private int attempts;
            public synchronized Decision authAttempt() {
                long current = clock.instant().getEpochSecond() / 60;
                if (current != minute) { minute = current; attempts = 0; }
                if (attempts >= 60) return Decision.EXHAUSTED;
                attempts++; return Decision.ALLOW;
            }
            public Decision assistant(UUID owner) { return owners.allow(owner) ? Decision.ALLOW : Decision.EXHAUSTED; }
            public void close() { owners.clear(); }
        };
    }
}
