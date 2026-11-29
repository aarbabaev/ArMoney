package com.arman.bank.runtime.rpc;

import java.time.Duration;

/** Configured credential for exactly one destination method; never client input. */
public final class RpcClientMethodPolicy {
    private final String header, credential;
    private final int requestBytes, responseBytes;
    private final Duration cap;
    private RpcClientMethodPolicy(String header, String credential, int request, int response, Duration cap) {
        RpcMethodPolicy.validateBounds(request, response, cap);
        if (header == null || !header.matches("[a-z][a-z0-9-]{0,63}") || !RpcMethodPolicy.credentialHeader(header))
            throw RpcMethodPolicy.invalid();
        if (header.equals("x-service-key")) RpcMethodPolicy.validateKey(credential);
        else RpcMethodPolicy.validatePurposeKey(credential);
        this.header = header; this.credential = credential; this.requestBytes = request; this.responseBytes = response; this.cap = cap;
    }
    public static RpcClientMethodPolicy purpose(String header, String credential, int request, int response, Duration cap) {
        if (header == null || header.equals("x-service-key")) throw RpcMethodPolicy.invalid();
        return new RpcClientMethodPolicy(header, credential, request, response, cap);
    }
    static RpcClientMethodPolicy core(String key) {
        return new RpcClientMethodPolicy("x-service-key", key, 4096, 131072, Duration.ofSeconds(20));
    }
    String header() { return header; }
    String credential() { return credential; }
    int requestBytes() { return requestBytes; }
    int responseBytes() { return responseBytes; }
    Duration cap() { return cap; }
    @Override public String toString() { return "RpcClientMethodPolicy[credential=REDACTED]"; }
}
