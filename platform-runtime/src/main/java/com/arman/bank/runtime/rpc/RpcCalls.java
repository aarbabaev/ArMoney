package com.arman.bank.runtime.rpc;

import io.grpc.Context;
import io.grpc.Deadline;
import io.grpc.Metadata;
import io.grpc.Status;
import io.grpc.stub.AbstractStub;
import io.grpc.stub.MetadataUtils;
import java.time.Duration;
import java.util.UUID;
import java.util.Map;
import java.util.concurrent.TimeUnit;

public final class RpcCalls {
    private RpcCalls() {}
    /** Existing adapter cap is always an upper bound; caller cancellation is inherited. */
    public static <S extends AbstractStub<S>> S bounded(S stub, Duration adapterCap) {
        return bounded(stub, adapterCap, 20);
    }
    /** Only explicit purpose-method channel policies may extend the default to 30 seconds. */
    public static <S extends AbstractStub<S>> S boundedPurpose(S stub, Duration adapterCap) {
        return bounded(stub, adapterCap, 30);
    }
    private static <S extends AbstractStub<S>> S bounded(S stub, Duration adapterCap, int maximumSeconds) {
        if (adapterCap == null || adapterCap.isNegative() || adapterCap.isZero()
                || adapterCap.compareTo(Duration.ofSeconds(maximumSeconds)) > 0)
            throw new IllegalArgumentException("Invalid RPC adapter cap");
        long nanos = adapterCap.toNanos();
        Deadline parent = Context.current().getDeadline(), existing = stub.getCallOptions().getDeadline();
        if (parent != null) nanos = Math.min(nanos, parent.timeRemaining(TimeUnit.NANOSECONDS));
        if (existing != null) nanos = Math.min(nanos, existing.timeRemaining(TimeUnit.NANOSECONDS));
        if (Context.current().isCancelled() || nanos <= 0)
            throw Status.DEADLINE_EXCEEDED.withDescription("Private RPC deadline expired").asRuntimeException();
        return stub.withDeadlineAfter(nanos, TimeUnit.NANOSECONDS);
    }
    /** Only trusted service code supplies these attributes after validating public ingress. */
    public static <S extends AbstractStub<S>> S withContext(S stub, UUID requester, String verifiedEmail, String authorization) {
        Metadata metadata = new Metadata();
        if (requester != null) metadata.put(RpcMetadata.OWNER, requester.toString());
        if (verifiedEmail != null) metadata.put(RpcMetadata.EMAIL, verifiedEmail);
        if (authorization != null) metadata.put(RpcMetadata.AUTHORIZATION, authorization);
        RpcMetadata.single(metadata, RpcMetadata.EMAIL, 254);
        RpcMetadata.single(metadata, RpcMetadata.AUTHORIZATION, 8199);
        return stub.withInterceptors(MetadataUtils.newAttachHeadersInterceptor(metadata));
    }
    /** Opaque fields are required/limited independently by the destination's exact method policy. */
    public static <S extends AbstractStub<S>> S withPurposeContext(S stub, Map<String, String> fields) {
        Metadata metadata = new Metadata();
        fields.forEach((name, value) -> {
            if (name == null || !name.matches("[a-z][a-z0-9-]{0,63}") || RpcMethodPolicy.credentialHeader(name)
                    || name.equals("authorization") || name.startsWith("x-identity-")) throw RpcMethodPolicy.invalid();
            var key = Metadata.Key.of(name, Metadata.ASCII_STRING_MARSHALLER);
            if (value == null) throw RpcMethodPolicy.invalid();
            metadata.put(key, value); RpcMetadata.single(metadata, key, 8199);
        });
        return stub.withInterceptors(MetadataUtils.newAttachHeadersInterceptor(metadata));
    }
}
