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

    RpcEndpointPool(List<ManagedChannel> channels, String service) {
        if (service == null || !service.matches("[A-Za-z][A-Za-z0-9_.]*") || service.length() > 256)
            throw new IllegalArgumentException("Exact private RPC health service is required");
        this.service = service;
        this.entries = channels.stream().map(Entry::new).toList();
        timer.scheduleWithFixedDelay(this::probe, 0, 2, TimeUnit.SECONDS);
    }
    private static Thread daemon(Runnable task, String name) { Thread t = new Thread(task, name); t.setDaemon(true); return t; }
    private static final class Entry {
        final ManagedChannel channel;
        final AtomicBoolean probing = new AtomicBoolean();
        volatile long success;
        Entry(ManagedChannel channel) { this.channel = channel; }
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
                } catch (RuntimeException failure) { entry.success = 0; }
                finally { entry.probing.set(false); }
            }); } catch (RejectedExecutionException rejected) { entry.success = 0; entry.probing.set(false); }
        }
    }
    boolean ready() { return !closed.get() && entries.stream().anyMatch(e -> e.eligible(System.nanoTime())); }
    @Override public <Q,A> ClientCall<Q,A> newCall(MethodDescriptor<Q,A> method, CallOptions options) {
        List<Entry> eligible = closed.get() ? List.of() : entries.stream().filter(e -> e.eligible(System.nanoTime())).toList();
        if (eligible.isEmpty()) return RpcChannels.rejected(Status.UNAVAILABLE.withDescription("No ready private RPC endpoint"));
        Entry selected = eligible.get((int) Math.floorMod(cursor.getAndIncrement(), (long) eligible.size()));
        ClientCall<Q,A> call = selected.channel.newCall(method, options);
        return new ForwardingClientCall.SimpleForwardingClientCall<>(call) {
            private boolean rejected;
            @Override public void start(Listener<A> listener, Metadata headers) {
                if (closed.get() || !selected.eligible(System.nanoTime())) {
                    rejected = true; listener.onClose(Status.UNAVAILABLE.withDescription("Private RPC endpoint readiness expired"), new Metadata()); return;
                }
                super.start(new ForwardingClientCallListener.SimpleForwardingClientCallListener<A>(listener) {
                    @Override public void onClose(Status status, Metadata trailers) {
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
