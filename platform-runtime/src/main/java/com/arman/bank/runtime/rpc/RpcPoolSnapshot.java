package com.arman.bank.runtime.rpc;

import java.util.List;
import java.util.Objects;

/** Bounded process-local transport observations; attempts do not establish server execution. */
public record RpcPoolSnapshot(String mode, List<Endpoint> endpoints) {
    public RpcPoolSnapshot {
        if (!"balanced".equals(mode) && !"single_unobserved".equals(mode)) throw new IllegalArgumentException("Invalid RPC pool mode");
        endpoints = List.copyOf(Objects.requireNonNull(endpoints));
        if (endpoints.size() > 8 || (mode.equals("single_unobserved") && !endpoints.isEmpty()))
            throw new IllegalArgumentException("Invalid RPC pool snapshot size");
    }
    public record Endpoint(String authority, boolean eligible, long lastSuccessAgeMs, long started_attempts, long failed_attempts) {
        public Endpoint {
            RpcEndpoint.parse(authority);
            if (lastSuccessAgeMs < -1 || started_attempts < 0 || failed_attempts < 0 || failed_attempts > started_attempts)
                throw new IllegalArgumentException("Invalid RPC pool observation");
        }
    }
}
