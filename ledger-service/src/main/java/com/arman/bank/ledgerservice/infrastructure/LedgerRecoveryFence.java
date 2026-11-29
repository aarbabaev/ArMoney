package com.arman.bank.ledgerservice.infrastructure;

import java.util.Map;

/** Startup-only incident fence. Unfencing requires operator reconciliation and an independently verified restart. */
public record LedgerRecoveryFence(boolean fenced) {
    public static LedgerRecoveryFence from(Map<String, String> env) {
        String value = env.getOrDefault("LEDGER_RECOVERY_FENCED", "false");
        if (!value.equals("true") && !value.equals("false")) throw new IllegalArgumentException("Invalid LEDGER_RECOVERY_FENCED");
        return new LedgerRecoveryFence(Boolean.parseBoolean(value));
    }
    public void requireUnfenced() {
        if (fenced) throw new IllegalStateException("Ledger recovery fenced; independent incident reconciliation required");
    }
}
