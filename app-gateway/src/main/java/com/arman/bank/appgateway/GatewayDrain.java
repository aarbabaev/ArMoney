package com.arman.bank.appgateway;

import com.arman.bank.runtime.InternalHttp;
import io.javalin.config.JavalinConfig;
import java.time.Duration;
import java.util.Map;

/** Stop new public work; keep only preexisting, locally validated callback handles usable. */
final class GatewayDrain {
    private boolean draining;
    private int active;
    private final Runnable stopTurns;
    GatewayDrain() { this(() -> {}); }
    GatewayDrain(Runnable stopTurns) { this.stopTurns = java.util.Objects.requireNonNull(stopTurns); }
    synchronized boolean draining() { return draining; }
    synchronized int active() { return active; }
    synchronized void begin() { stopTurns.run(); draining = true; notifyAll(); }
    void configure(JavalinConfig config) {
        config.routes.before(ctx -> {
            String path = ctx.path();
            if (!(path.startsWith("/v1/") || path.equals("/migration") || path.startsWith("/migration/"))) return;
            boolean callback = ctx.method().name().equals("GET") && (path.equals("/v1/internal/assistant/wallets")
                || path.equals("/v1/internal/assistant/payments/page") || path.matches("/v1/internal/assistant/wallets/[0-9a-fA-F-]{36}/balance"));
            if (callback) return; // Existing handler still authenticates purpose, handle, owner, expiry and budget.
            synchronized (this) {
                if (draining) {
                    InternalHttp.reply(ctx, 503, Map.of("error", "service_unavailable"));
                    ctx.header("Cache-Control", "no-store"); ctx.skipRemainingHandlers(); return;
                }
                active++; ctx.attribute("gateway-drain-active", true);
            }
        });
        config.routes.after(ctx -> {
            if (Boolean.TRUE.equals(ctx.attribute("gateway-drain-active"))) {
                ctx.attribute("gateway-drain-active", false);
                synchronized (this) { active--; notifyAll(); }
            }
        });
    }
    boolean await(Duration grace) {
        long deadline = System.nanoTime() + grace.toNanos();
        synchronized (this) {
            while (active > 0) {
                long remaining = deadline - System.nanoTime(); if (remaining <= 0) return false;
                try { java.util.concurrent.TimeUnit.NANOSECONDS.timedWait(this, remaining); }
                catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); return false; }
            }
            return true;
        }
    }
}
