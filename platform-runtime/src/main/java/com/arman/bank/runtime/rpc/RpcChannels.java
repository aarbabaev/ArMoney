package com.arman.bank.runtime.rpc;

import io.grpc.*;
import io.grpc.netty.shaded.io.grpc.netty.NettyChannelBuilder;
import java.io.IOException;
import java.util.Objects;
import java.util.Map;
import java.util.function.Function;
import java.util.concurrent.TimeUnit;

/** Own one reusable authenticated channel per configured destination. */
public final class RpcChannels implements AutoCloseable {
    private final ManagedChannel channel;
    private RpcChannels(ManagedChannel channel) { this.channel = channel; }
    public static RpcChannels open(RpcConfiguration configuration, RpcEndpoint endpoint) throws IOException {
        RpcClientMethodPolicy core = RpcClientMethodPolicy.core(configuration.serviceKey());
        return open(configuration, endpoint, method -> core, RpcLimits.RESPONSE_BYTES);
    }
    /** Ordinary core destination; opt-in static membership never applies to purpose channels. */
    public static RpcChannels openCore(RpcConfiguration configuration, Map<String, String> env,
            String singularTargetName, String exactHealthServiceName) throws IOException {
        if (!RpcPoolConfiguration.enabled(env)) return open(configuration, RpcEndpoint.parse(env.get(singularTargetName)));
        var endpoints = RpcPoolConfiguration.endpoints(env, singularTargetName);
        var channels = new java.util.ArrayList<ManagedChannel>();
        try {
            for (RpcEndpoint endpoint : endpoints) channels.add(open(configuration, endpoint).channel());
            return new RpcChannels(new RpcEndpointPool(channels, endpoints, exactHealthServiceName));
        } catch (IOException | RuntimeException failure) {
            channels.forEach(ManagedChannel::shutdownNow);
            throw failure;
        }
    }
    /** Pool readiness is exact-service authenticated health; singleton behavior remains unchanged. */
    public boolean ready() { return channel instanceof RpcEndpointPool pool ? pool.ready() : !channel.isShutdown(); }
    public RpcPoolSnapshot snapshot() { return channel instanceof RpcEndpointPool pool ? pool.snapshot() : new RpcPoolSnapshot("single_unobserved", java.util.List.of()); }
    /** Exact method allowlist. No shared service key is read, required or attached. */
    public static RpcChannels openPurpose(RpcConfiguration configuration, RpcEndpoint endpoint,
            Map<String, RpcClientMethodPolicy> methodPolicies) throws IOException {
        RpcMethodPolicy.validateMethods(methodPolicies);
        Map<String, RpcClientMethodPolicy> policies = Map.copyOf(methodPolicies);
        return open(configuration, endpoint, policies::get,
            policies.values().stream().mapToInt(RpcClientMethodPolicy::responseBytes).max().orElseThrow());
    }
    private static RpcChannels open(RpcConfiguration configuration, RpcEndpoint endpoint,
            Function<String, RpcClientMethodPolicy> policies, int responseMaximum) throws IOException {
        Objects.requireNonNull(configuration); Objects.requireNonNull(endpoint);
        if (!configuration.outboundEnabled()) throw new IllegalStateException("Private outbound RPC is disabled");
        try {
            var channel = NettyChannelBuilder.forAddress(endpoint.host(), endpoint.port())
                .sslContext(RpcTls.client(configuration)).disableRetry()
                .maxInboundMessageSize(responseMaximum)
                .maxInboundMetadataSize(RpcLimits.METADATA_BYTES)
                .intercept(new ClientInterceptor() {
                    @Override public <Q, A> ClientCall<Q, A> interceptCall(MethodDescriptor<Q, A> method,
                            CallOptions options, Channel next) {
                        RpcClientMethodPolicy policy = policies.apply(method.getFullMethodName());
                        if (policy == null) return rejected(Status.UNAUTHENTICATED.withDescription("Private RPC method is not permitted"));
                        var bounded = options.withDeadlineAfter(policy.cap().toNanos(), TimeUnit.NANOSECONDS);
                        if (options.getDeadline() != null && options.getDeadline().isBefore(bounded.getDeadline())) bounded = options;
                        ClientCall<Q, A> delegate = next.newCall(method, bounded);
                        return new ForwardingClientCall.SimpleForwardingClientCall<>(delegate) {
                            private volatile boolean rejected;
                            private String rejectionDescription = "Private RPC request exceeds limit";
                            @Override public void start(Listener<A> listener, Metadata headers) {
                                try {
                                    RpcMethodPolicy.rejectOtherCredentials(headers, policy.header());
                                    var key = Metadata.Key.of(policy.header(), Metadata.ASCII_STRING_MARSHALLER);
                                    // Credentials come only from this configured channel, never a second interceptor.
                                    if (headers.containsKey(key)) throw RpcMethodPolicy.invalid();
                                    if (!policy.header().equals("x-service-key") && (headers.containsKey(RpcMetadata.OWNER)
                                            || headers.containsKey(RpcMetadata.EMAIL) || headers.containsKey(RpcMetadata.AUTHORIZATION)))
                                        throw RpcMethodPolicy.invalid();
                                    headers.put(key, policy.credential());
                                } catch (IllegalArgumentException invalid) {
                                    rejected = true;
                                    listener.onClose(Status.UNAUTHENTICATED.withDescription("Private RPC metadata rejected"), new Metadata());
                                    return;
                                }
                                super.start(new ForwardingClientCallListener.SimpleForwardingClientCallListener<A>(listener) {
                                    @Override public void onClose(Status status, Metadata trailers) {
                                        super.onClose(rejected ? Status.RESOURCE_EXHAUSTED
                                            .withDescription(rejectionDescription) : status, trailers);
                                    }
                                    @Override public void onMessage(A message) {
                                        if (!RpcLimits.fits(method.getResponseMarshaller(), message, policy.responseBytes())) {
                                            rejectionDescription = "Private RPC response exceeds limit";
                                            rejected = true;
                                            RpcChannels.cancelResponse(delegate); return;
                                        }
                                        super.onMessage(message);
                                    }
                                }, headers);
                            }
                            @Override public void sendMessage(Q message) {
                                if (rejected) return;
                                if (!RpcLimits.fits(method.getRequestMarshaller(), message, policy.requestBytes())) {
                                    rejected = true; super.cancel("Private RPC request exceeds limit", null); return;
                                }
                                if (!rejected) super.sendMessage(message);
                            }
                            @Override public void halfClose() { if (!rejected) super.halfClose(); }
                            @Override public void request(int count) { if (!rejected) super.request(count); }
                            @Override public void cancel(String message, Throwable cause) { if (!rejected) super.cancel(message, cause); }
                        };
                    }
                }).build();
            return new RpcChannels(channel);
        } catch (Exception failure) { throw new IOException("Private RPC channel initialization failed"); }
    }
    public ManagedChannel channel() { return channel; }
    private static void cancelResponse(ClientCall<?, ?> call) { call.cancel("Private RPC response exceeds limit", null); }
    static <Q, A> ClientCall<Q, A> rejected(Status status) {
        return new ClientCall<>() {
            @Override public void start(Listener<A> listener, Metadata headers) { listener.onClose(status, new Metadata()); }
            @Override public void request(int count) {}
            @Override public void cancel(String message, Throwable cause) {}
            @Override public void halfClose() {}
            @Override public void sendMessage(Q value) {}
        };
    }
    @Override public void close() {
        channel.shutdown();
        try {
            if (!channel.awaitTermination(5, TimeUnit.SECONDS)) {
                channel.shutdownNow(); channel.awaitTermination(5, TimeUnit.SECONDS);
            }
        } catch (InterruptedException interrupted) { channel.shutdownNow(); Thread.currentThread().interrupt(); }
    }
}
