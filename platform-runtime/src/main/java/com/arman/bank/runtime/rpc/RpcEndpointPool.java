package com.arman.bank.runtime.rpc;

import io.grpc.*;
import io.grpc.health.v1.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

/** One endpoint per call. Health affects future calls only, never replays an uncertain command. */
final class RpcEndpointPool extends ManagedChannel {
    private static final long TTL = TimeUnit.SECONDS.toNanos(5);
    private final List<Entry> entries;
    private final String service;
    private final AtomicLong cursor = new AtomicLong();
    private final AtomicBoolean closed = new AtomicBoolean();
    private final ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor(r -> daemon(r, "rpc-pool-timer"));
    private final ThreadPoolExecutor probes = new ThreadPoolExecutor(2, 2, 0, TimeUnit.SECONDS,
        new ArrayBlockingQueue<>(8), r -> daemon(r, "rpc-pool-probe"), new ThreadPoolExecutor.AbortPolicy());

    RpcEndpointPool(List<ManagedChannel> channels, List<RpcEndpoint> endpoints, String service) {
        if (service == null || !service.matches("[A-Za-z][A-Za-z0-9_.]*") || service.length() > 256)
            throw new IllegalArgumentException("Exact private RPC health service is required");
        this.service = service;
        if (channels.size() != endpoints.size() || channels.isEmpty() || channels.size() > 8) throw new IllegalArgumentException("Invalid RPC pool size");
        var members = new ArrayList<Entry>();
        for (int i = 0; i < channels.size(); i++) members.add(new Entry(channels.get(i), endpoints.get(i)));
        this.entries = List.copyOf(members);
        timer.scheduleWithFixedDelay(this::probe, 0, 2, TimeUnit.SECONDS);
    }
    private static Thread daemon(Runnable task, String name) { Thread t = new Thread(task, name); t.setDaemon(true); return t; }
    private static final class Entry {
        final ManagedChannel channel;
        final AtomicBoolean probing = new AtomicBoolean();
        volatile long success;
        volatile long lastSuccess;
        final String authority;
        final AtomicLong started = new AtomicLong(), failed = new AtomicLong();
        Entry(ManagedChannel channel, RpcEndpoint endpoint) { this.channel = channel; this.authority = endpoint.host() + ":" + endpoint.port(); }
        boolean eligible(long now) { long last = success; return last != 0 && now - last < TTL; }
    }
    private void probe() {
        if (closed.get()) return;
        for (Entry entry : entries) if (entry.probing.compareAndSet(false, true)) {
            try { probes.execute(() -> {
                try {
                    var response = HealthGrpc.newBlockingStub(entry.channel).withDeadlineAfter(1, TimeUnit.SECONDS)
                        .check(HealthCheckRequest.newBuilder().setService(service).build());
                    entry.success = !closed.get() && response.getStatus() == HealthCheckResponse.ServingStatus.SERVING ? System.nanoTime() : 0;
                    if (entry.success != 0) entry.lastSuccess = entry.success;
                } catch (RuntimeException failure) { entry.success = 0; }
                finally { entry.probing.set(false); }
            }); } catch (RejectedExecutionException rejected) { entry.success = 0; entry.probing.set(false); }
        }
    }
    boolean ready() { return !closed.get() && entries.stream().anyMatch(e -> e.eligible(System.nanoTime())); }
    RpcPoolSnapshot snapshot() {
        long now = System.nanoTime();
        return new RpcPoolSnapshot("balanced", entries.stream().map(e -> {
            long failed = e.failed.get();
            long started = e.started.get();
            long last = e.lastSuccess;
            return new RpcPoolSnapshot.Endpoint(e.authority, !closed.get() && e.eligible(now),
                last == 0 ? -1 : Math.max(0, TimeUnit.NANOSECONDS.toMillis(now - last)), started, failed);
        }).toList());
    }
    @Override public <Q,A> ClientCall<Q,A> newCall(MethodDescriptor<Q,A> method, CallOptions options) {
        List<Entry> eligible = closed.get() ? List.of() : entries.stream().filter(e -> e.eligible(System.nanoTime())).toList();
        if (eligible.isEmpty()) return RpcChannels.rejected(Status.UNAVAILABLE.withDescription("No ready private RPC endpoint"));
        Entry selected = eligible.get((int) Math.floorMod(cursor.getAndIncrement(), (long) eligible.size()));
        ClientCall<Q,A> call = selected.channel.newCall(method, options);
        return new ForwardingClientCall.SimpleForwardingClientCall<>(call) {
            private boolean rejected;
            private final AtomicBoolean started = new AtomicBoolean(), completed = new AtomicBoolean();
            @Override public void start(Listener<A> listener, Metadata headers) {
                if (!started.compareAndSet(false, true)) throw new IllegalStateException("RPC call already started");
                if (closed.get() || !selected.eligible(System.nanoTime())) {
                    rejected = true; listener.onClose(Status.UNAVAILABLE.withDescription("Private RPC endpoint readiness expired"), new Metadata()); return;
                }
                selected.started.incrementAndGet();
                super.start(new ForwardingClientCallListener.SimpleForwardingClientCallListener<A>(listener) {
                    @Override public void onClose(Status status, Metadata trailers) {
                        if (!status.isOk() && completed.compareAndSet(false, true)) selected.failed.incrementAndGet();
                        if (status.getCode() == Status.Code.UNAVAILABLE || status.getCode() == Status.Code.DEADLINE_EXCEEDED) selected.success = 0;
                        super.onClose(status, trailers);
                    }
                }, headers);
            }
            @Override public void request(int count) { if (!rejected) super.request(count); }
            @Override public void sendMessage(Q value) { if (!rejected) super.sendMessage(value); }
            @Override public void halfClose() { if (!rejected) super.halfClose(); }
            @Override public void cancel(String message, Throwable cause) { if (!rejected) super.cancel(message, cause); }
        };
    }
    @Override public String authority() { return "static-private-rpc-pool"; }
    @Override public ManagedChannel shutdown() {
        if (closed.compareAndSet(false, true)) { timer.shutdownNow(); probes.shutdownNow(); entries.forEach(e -> e.channel.shutdown()); }
        return this;
    }
    @Override public ManagedChannel shutdownNow() { shutdown(); entries.forEach(e -> e.channel.shutdownNow()); return this; }
    @Override public boolean isShutdown() { return closed.get(); }
    @Override public boolean isTerminated() { return closed.get() && timer.isTerminated() && probes.isTerminated() && entries.stream().allMatch(e -> e.channel.isTerminated()); }
    @Override public boolean awaitTermination(long timeout, TimeUnit unit) throws InterruptedException {
        long deadline = System.nanoTime() + unit.toNanos(timeout);
        for (Entry entry : entries) if (!entry.channel.awaitTermination(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS)) return false;
        if (!probes.awaitTermination(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS)) return false;
        return timer.awaitTermination(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
    }
}
