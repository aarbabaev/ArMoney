package com.arman.bank.runtime;

import com.arman.bank.runtime.rpc.RpcPoolSnapshot;
import io.javalin.config.JavalinConfig;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.function.Supplier;

/** Opt-in private, bounded transport diagnostics. Never a public proxy route. */
public final class RpcPoolDiagnosticsHttp {
    private RpcPoolDiagnosticsHttp() {}
    public static void configure(JavalinConfig config, String key, Supplier<Map<String, RpcPoolSnapshot>> snapshots) {
        if (key == null || key.length() < 32 || key.length() > 256 || key.chars().anyMatch(c -> c <= 32 || c >= 127))
            throw new IllegalArgumentException("Metrics service key must have 32 to 256 characters");
        Objects.requireNonNull(config); Objects.requireNonNull(snapshots);
        byte[] expected = key.getBytes(StandardCharsets.UTF_8);
        config.routes.get("/internal/rpc-pools", ctx -> {
            ctx.header("Cache-Control", "no-store");
            String supplied = ctx.header("X-Service-Key");
            if (supplied == null || supplied.length() > 256 || !MessageDigest.isEqual(expected, supplied.getBytes(StandardCharsets.UTF_8))) {
                ctx.status(401).contentType("application/json").result("{\"error\":\"request_rejected\"}"); return;
            }
            try {
                Map<String, RpcPoolSnapshot> suppliedPools = Objects.requireNonNull(snapshots.get());
                if (suppliedPools.size() > 8) throw new IllegalStateException();
                Map<String, RpcPoolSnapshot> pools = new TreeMap<>();
                for (var entry : suppliedPools.entrySet()) {
                    if (pools.size() >= 8 || entry.getKey() == null || !entry.getKey().matches("[a-z][a-z0-9_]{0,31}")) throw new IllegalStateException();
                    pools.put(entry.getKey(), Objects.requireNonNull(entry.getValue()));
                }
                // Serialize completely before committing a response, so supplier/serialization failures expose no partial snapshot.
                String json = ctx.jsonMapper().toJsonString(Map.of("pools", Map.copyOf(pools)), Map.class);
                ctx.contentType("application/json").result(json);
            } catch (RuntimeException unavailable) {
                ctx.status(503).contentType("application/json").result("{\"error\":\"dependency_unavailable\"}");
            }
        });
    }
}
