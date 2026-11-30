package com.arman.bank.runtime.rpc;

import io.grpc.Metadata;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.UUID;

final class RpcMetadata {
    static final Metadata.Key<String> KEY = key("x-service-key");
    static final Metadata.Key<String> OWNER = key("x-identity-id");
    static final Metadata.Key<String> EMAIL = key("x-identity-email");
    static final Metadata.Key<String> AUTHORIZATION = key("authorization");
    private RpcMetadata() {}
    private static Metadata.Key<String> key(String name) { return Metadata.Key.of(name, Metadata.ASCII_STRING_MARSHALLER); }
    static RpcIdentity authenticate(Metadata headers, byte[] expected) {
        String supplied = single(headers, KEY, 256);
        if (supplied == null || !MessageDigest.isEqual(expected, supplied.getBytes(StandardCharsets.UTF_8)))
            throw new IllegalArgumentException("Invalid private credentials");
        String owner = single(headers, OWNER, 36), email = single(headers, EMAIL, 254);
        String authorization = single(headers, AUTHORIZATION, 8199);
        UUID requester = null;
        if (owner != null) {
            requester = UUID.fromString(owner);
            if (!requester.toString().equalsIgnoreCase(owner)) throw new IllegalArgumentException("Invalid requester");
        }
        return new RpcIdentity(requester, email, authorization);
    }
    static String single(Metadata metadata, Metadata.Key<String> key, int maximum) {
        Iterable<String> values = metadata.getAll(key);
        if (values == null) return null;
        var iterator = values.iterator();
        if (!iterator.hasNext()) return null;
        String value = iterator.next();
        if (iterator.hasNext() || value.isBlank() || value.length() > maximum
                || value.chars().anyMatch(c -> c < 32 || c > 126))
            throw new IllegalArgumentException("Invalid private metadata");
        return value;
    }
}
