package com.arman.bank.userservice.infrastructure;

import java.util.concurrent.Semaphore;

/** One admission gate shared by the HTTP and RPC adapters for a purpose. */
final class UserBridgeAdmission {
    private final Semaphore slots = new Semaphore(16);
    private final int perMinute;
    private int attempts;
    private long window = System.nanoTime();
    UserBridgeAdmission(int perMinute) { this.perMinute = perMinute; }
    boolean acquire() { return slots.tryAcquire(); }
    void release() { slots.release(); }
    synchronized boolean admit() {
        if (perMinute == 0) return true;
        long now = System.nanoTime();
        if (now - window >= 60_000_000_000L) { window = now; attempts = 0; }
        if (attempts >= perMinute) return false;
        attempts++; return true;
    }
}
