package com.arman.bank.runtime.rpc;

import java.util.*;

/** Static, deployment-owned core membership. Purpose destinations never use this configuration. */
final class RpcPoolConfiguration {
    static boolean enabled(Map<String, String> env) {
        String value = env.getOrDefault("INTERNAL_RPC_BALANCING_ENABLED", "false");
        if (!value.equals("true") && !value.equals("false"))
            throw new IllegalArgumentException("INTERNAL_RPC_BALANCING_ENABLED must be true or false");
        return value.equals("true");
    }
    static List<RpcEndpoint> endpoints(Map<String, String> env, String singular) {
        if (singular == null || !singular.matches("[A-Z][A-Z0-9_]*_GRPC_TARGET"))
            throw new IllegalArgumentException("Invalid private RPC target setting");
        String value = env.get(singular + "S");
        if (value == null || value.length() > 2048) throw new IllegalArgumentException("Missing or invalid " + singular + "S");
        String[] values = value.split(",", -1);
        if (values.length < 1 || values.length > 8) throw new IllegalArgumentException("Private RPC pool requires one to eight endpoints");
        List<RpcEndpoint> result = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (String address : values) {
            RpcEndpoint endpoint = RpcEndpoint.parse(address);
            if (!seen.add(endpoint.host().toLowerCase(Locale.ROOT) + ":" + endpoint.port()))
                throw new IllegalArgumentException("Duplicate private RPC pool endpoint");
            result.add(endpoint);
        }
        return List.copyOf(result);
    }
}
