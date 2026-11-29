package com.arman.bank.runtime.rpc;

import io.grpc.Context;
import io.grpc.Status;
import java.util.Map;

/** Server-derived purpose writer and explicitly admitted opaque context only. */
public final class RpcPrincipal {
    static final Context.Key<RpcPrincipal> CURRENT = Context.key("armoney-private-rpc-purpose");
    private final String writer;
    private final Map<String, String> context;
    RpcPrincipal(String writer, Map<String, String> context) { this.writer = writer; this.context = Map.copyOf(context); }
    private static RpcPrincipal current() {
        RpcPrincipal value = CURRENT.get();
        if (value == null) throw Status.UNAUTHENTICATED.withDescription("Purpose authentication required").asRuntimeException();
        return value;
    }
    public static String requireWriter() { return current().writer; }
    public static String requireContext(String name) {
        String value = current().context.get(name);
        if (value == null) throw Status.UNAUTHENTICATED.withDescription("Purpose context required").asRuntimeException();
        return value;
    }
    @Override public String toString() { return "RpcPrincipal[REDACTED]"; }
}
