package com.arman.bank.runtime.rpc;

import io.grpc.Context;
import io.grpc.Status;
import java.util.Optional;
import java.util.UUID;

/** Populated only after both mTLS and the private service key have succeeded. */
public final class RpcIdentity {
    static final Context.Key<RpcIdentity> CURRENT = Context.key("armoney-private-rpc-identity");
    private final UUID requester;
    private final String email, authorization;
    RpcIdentity(UUID requester, String email, String authorization) {
        this.requester = requester; this.email = email; this.authorization = authorization;
    }
    private static RpcIdentity current() {
        RpcIdentity identity = CURRENT.get();
        if (identity == null) throw Status.UNAUTHENTICATED.withDescription("Private RPC authentication required").asRuntimeException();
        return identity;
    }
    public static UUID requireRequester() {
        UUID requester = current().requester;
        if (requester == null) throw Status.UNAUTHENTICATED.withDescription("Verified requester required").asRuntimeException();
        return requester;
    }
    public static Optional<String> emailHint() { return Optional.ofNullable(current().email); }
    public static Optional<String> authorization() { return Optional.ofNullable(current().authorization); }
    @Override public String toString() { return "RpcIdentity[REDACTED]"; }
}
