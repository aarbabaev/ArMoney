package com.arman.bank.runtime.rpc;

import io.grpc.*;
import io.grpc.health.v1.HealthCheckResponse;
import io.grpc.health.v1.HealthGrpc;
import io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder;
import io.grpc.stub.ServerCalls;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;
import javax.net.ssl.SSLSession;

/** Owns only the private transport lifecycle; destinations supply their adapters. */
public final class RpcServerHost implements AutoCloseable {
    private final Server server;
    private final ScheduledExecutorService timer;
    private final BooleanSupplier readiness;
    private final AtomicBoolean closed;
    private RpcServerHost(Server server, ScheduledExecutorService timer, BooleanSupplier readiness, AtomicBoolean closed) {
        this.server = server; this.timer = timer; this.readiness = readiness; this.closed = closed;
    }

    public static RpcServerHost start(RpcConfiguration configuration, BooleanSupplier readiness,
            List<BindableService> services) throws IOException {
        if (!configuration.enabled()) return new RpcServerHost(null, null, readiness, new AtomicBoolean());
        Map<String, RpcMethodPolicy> policies = new HashMap<>();
        RpcMethodPolicy core = RpcMethodPolicy.core(configuration.serviceKey());
        for (BindableService service : services) for (ServerMethodDefinition<?, ?> method : service.bindService().getMethods())
            policies.put(method.getMethodDescriptor().getFullMethodName(), core);
        policies.put(HealthGrpc.getCheckMethod().getFullMethodName(), core);
        return start(configuration, readiness, services, policies);
    }

    /** Every bound method and Health.Check must have an explicit credential policy. */
    public static RpcServerHost start(RpcConfiguration configuration, BooleanSupplier readiness,
            List<BindableService> services, Map<String, RpcMethodPolicy> methodPolicies) throws IOException {
        Objects.requireNonNull(configuration); Objects.requireNonNull(readiness); Objects.requireNonNull(services);
        if (!configuration.enabled()) return new RpcServerHost(null, null, readiness, new AtomicBoolean());
        RpcMethodPolicy.validateMethods(methodPolicies);
        Map<String, RpcMethodPolicy> policies = Map.copyOf(methodPolicies);
        Set<String> bound = new HashSet<>();
        for (BindableService service : services) for (ServerMethodDefinition<?, ?> method : service.bindService().getMethods()) {
            if (method.getMethodDescriptor().getType() != MethodDescriptor.MethodType.UNARY) throw RpcMethodPolicy.invalid();
            bound.add(method.getMethodDescriptor().getFullMethodName());
        }
        bound.add(HealthGrpc.getCheckMethod().getFullMethodName());
        if (!bound.equals(policies.keySet())) throw RpcMethodPolicy.invalid();
        Map<String, String> credentialPurposes = new HashMap<>();
        for (RpcMethodPolicy policy : policies.values()) policy.writers().forEach((writer, keys) -> {
            for (String key : keys) {
                String purpose = policy.header() + ":" + writer;
                String prior = credentialPurposes.putIfAbsent(key, purpose);
                if (prior != null && !prior.equals(purpose)) throw RpcMethodPolicy.invalid();
            }
        });
        var timer = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread thread = new Thread(r, "private-rpc-deadlines"); thread.setDaemon(true); return thread;
        });
        try {
            var builder = NettyServerBuilder.forAddress(new InetSocketAddress(configuration.bindAddress(), configuration.port()))
                .sslContext(RpcTls.server(configuration))
                .maxInboundMessageSize(policies.values().stream().mapToInt(RpcMethodPolicy::requestBytes).max().orElseThrow())
                .maxInboundMetadataSize(RpcLimits.METADATA_BYTES)
                .intercept(new Guard(policies, timer));
            for (BindableService service : services) builder.addService(Objects.requireNonNull(service));
            AtomicBoolean closing = new AtomicBoolean();
            builder.addService(ServerServiceDefinition.builder(HealthGrpc.SERVICE_NAME)
                .addMethod(HealthGrpc.getCheckMethod(), ServerCalls.asyncUnaryCall((request, observer) -> {
                    if (!request.getService().isEmpty() && services.stream().noneMatch(service ->
                            service.bindService().getServiceDescriptor().getName().equals(request.getService()))) {
                        observer.onError(Status.NOT_FOUND.withDescription("Unknown private service").asRuntimeException()); return;
                    }
                    boolean ready = !closing.get() && ownerReady(readiness);
                    observer.onNext(HealthCheckResponse.newBuilder().setStatus(ready
                        ? HealthCheckResponse.ServingStatus.SERVING : HealthCheckResponse.ServingStatus.NOT_SERVING).build());
                    observer.onCompleted();
                })).build());
            return new RpcServerHost(builder.build().start(), timer, readiness, closing);
        } catch (Exception failure) {
            timer.shutdownNow();
            throw new IOException("Private RPC startup failed");
        }
    }

    private static boolean ownerReady(BooleanSupplier readiness) {
        try { return readiness.getAsBoolean(); } catch (RuntimeException unavailable) { return false; }
    }
    public int port() { return server == null ? -1 : server.getPort(); }
    public boolean isReady() {
        if (server == null) return !closed.get();
        return !closed.get() && !server.isShutdown() && !server.isTerminated() && ownerReady(readiness);
    }
    @Override public void close() {
        if (!closed.compareAndSet(false, true)) return;
        if (server == null) return;
        server.shutdown();
        try {
            if (!server.awaitTermination(5, TimeUnit.SECONDS)) {
                server.shutdownNow(); server.awaitTermination(5, TimeUnit.SECONDS);
            }
        } catch (InterruptedException interrupted) {
            server.shutdownNow(); Thread.currentThread().interrupt();
        } finally { timer.shutdownNow(); }
    }

    private static final class Guard implements ServerInterceptor {
        private final Map<String, RpcMethodPolicy> policies;
        private final ScheduledExecutorService timer;
        private final Semaphore permits = new Semaphore(RpcLimits.CAPACITY);
        Guard(Map<String, RpcMethodPolicy> policies, ScheduledExecutorService timer) { this.policies = policies; this.timer = timer; }
        @Override public <Q, A> ServerCall.Listener<Q> interceptCall(ServerCall<Q, A> call, Metadata headers,
                ServerCallHandler<Q, A> next) {
            final RpcIdentity identity;
            final RpcPrincipal principal;
            final RpcMethodPolicy policy;
            try {
                policy = policies.get(call.getMethodDescriptor().getFullMethodName());
                if (policy == null) throw RpcMethodPolicy.invalid();
                SSLSession session = call.getAttributes().get(Grpc.TRANSPORT_ATTR_SSL_SESSION);
                if (session == null || session.getPeerCertificates().length == 0) throw new IllegalArgumentException();
                principal = policy.authenticate(headers);
                identity = policy.core() ? RpcMetadata.authenticate(headers,
                    policy.writers().get("core").getFirst().getBytes(StandardCharsets.US_ASCII)) : null;
            } catch (Exception invalid) {
                call.close(Status.UNAUTHENTICATED.withDescription("Private RPC authentication required"), new Metadata());
                return new ServerCall.Listener<>() {};
            }
            if (call.getMethodDescriptor().getType() != MethodDescriptor.MethodType.UNARY) {
                call.close(Status.UNIMPLEMENTED.withDescription("Unary private RPC required"), new Metadata());
                return new ServerCall.Listener<>() {};
            }
            if (!permits.tryAcquire()) {
                call.close(Status.RESOURCE_EXHAUSTED.withDescription("Private RPC capacity exhausted"), new Metadata());
                return new ServerCall.Listener<>() {};
            }
            // startCall itself may execute adapter work before returning a listener.
            var capacity = new CallCapacity(permits);
            var context = Context.current().withValue(RpcIdentity.CURRENT, identity)
                .withValue(RpcPrincipal.CURRENT, policy.core() ? null : principal)
                .withDeadlineAfter(policy.cap().toNanos(), TimeUnit.NANOSECONDS, timer);
            ServerCall<Q, A> guarded = new ForwardingServerCall.SimpleForwardingServerCall<>(call) {
                @Override public void close(Status status, Metadata trailers) {
                    if (capacity.finish()) {
                        try {
                            Status safe = status;
                            if (status.getCode() == Status.Code.UNKNOWN || status.getCode() == Status.Code.INTERNAL)
                                safe = Status.INTERNAL.withDescription("Private RPC failed");
                            super.close(safe, trailers);
                        } finally { context.cancel(null); }
                    }
                }
                @Override public void sendMessage(A message) {
                    if (capacity.finished()) return;
                    if (!RpcLimits.fits(call.getMethodDescriptor().getResponseMarshaller(), message, policy.responseBytes())) {
                        close(Status.RESOURCE_EXHAUSTED.withDescription("Private RPC response exceeds limit"), new Metadata()); return;
                    }
                    super.sendMessage(message);
                }
            };
            context.addListener(cancelled -> {
                if (!capacity.finished()) guarded.close(Status.DEADLINE_EXCEEDED.withDescription("Private RPC deadline expired"), new Metadata());
            }, Runnable::run);
            boolean listenerCreated = false;
            try {
                var listener = Contexts.interceptCall(context, guarded, headers, next);
                listenerCreated = true;
                return new ForwardingServerCallListener.SimpleForwardingServerCallListener<>(listener) {
                    private void invoke(Runnable action) { invoke(action, false); }
                    private void invoke(Runnable action, boolean terminal) {
                        if (!(terminal ? capacity.enterTerminal() : capacity.enter())) return;
                        try {
                            action.run();
                        }
                        catch (RuntimeException unexpected) {
                            Status status = Status.fromThrowable(unexpected);
                            guarded.close(status.getCode() == Status.Code.UNKNOWN ? Status.INTERNAL
                                : Status.fromCode(status.getCode()).withDescription("Private RPC rejected"), new Metadata());
                        } finally {
                            if (terminal) context.cancel(null);
                            capacity.exit();
                        }
                    }
                    @Override public void onMessage(Q message) {
                        if (capacity.finished()) return;
                        if (!RpcLimits.fits(call.getMethodDescriptor().getRequestMarshaller(), message, policy.requestBytes())) {
                            guarded.close(Status.RESOURCE_EXHAUSTED.withDescription("Private RPC request exceeds limit"), new Metadata()); return;
                        }
                        invoke(() -> super.onMessage(message));
                    }
                    @Override public void onHalfClose() { invoke(super::onHalfClose); }
                    @Override public void onReady() { invoke(super::onReady); }
                    @Override public void onCancel() {
                        invoke(super::onCancel, true);
                    }
                    @Override public void onComplete() {
                        invoke(super::onComplete, true);
                    }
                };
            } catch (RuntimeException unexpected) {
                guarded.close(Status.INTERNAL.withDescription("Private RPC failed"), new Metadata());
                return new ServerCall.Listener<>() {};
            } finally {
                if (!listenerCreated) capacity.abandonListener();
                capacity.exit();
            }
        }
    }

    /** Closure and callback admission share a lock; executing work retains its permit. */
    private static final class CallCapacity {
        private final Semaphore permits;
        private int executing = 1;
        private boolean finished;
        private boolean terminalSeen;
        private boolean released;
        CallCapacity(Semaphore permits) { this.permits = permits; }
        synchronized boolean enter() {
            if (finished) return false;
            executing++;
            return true;
        }
        synchronized boolean finished() { return finished; }
        // gRPC delivers exactly one terminal event to a returned listener. It
        // must still reach application cleanup after the response/deadline close.
        synchronized boolean enterTerminal() {
            if (terminalSeen) return false;
            terminalSeen = true;
            finished = true;
            executing++;
            return true;
        }
        // A failed startCall returned no listener to receive a terminal event.
        synchronized void abandonListener() { finished = true; terminalSeen = true; }
        synchronized boolean finish() {
            if (finished) return false;
            finished = true;
            releaseIfIdle();
            return true;
        }
        synchronized void exit() { executing--; releaseIfIdle(); }
        private void releaseIfIdle() {
            if (finished && terminalSeen && executing == 0 && !released) {
                released = true;
                permits.release();
            }
        }
    }
}
