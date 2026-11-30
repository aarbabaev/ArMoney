package com.arman.bank.appgateway;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

/** One command per admission on an exclusively leased, preauthenticated TLS connection.
 * All unknown outcomes deny; only background workers dial/verify, never a request. */
final class RedisGatewayAdmission implements GatewayAdmission {
    static final String META = "armoney:quota:v1:meta", STATE = "armoney:quota:v1:state", OWNERS = "armoney:quota:v1:owners";
    static final long MAX_TIME = 4_102_444_800_000_000L;
    static final long BUDGET_NANOS = TimeUnit.MILLISECONDS.toNanos(100);
    private final GatewayQuotaConfiguration config;
    private final String sha;
    private final ArrayBlockingQueue<Connection> ready = new ArrayBlockingQueue<>(2);
    private final Set<Connection> connections = ConcurrentHashMap.newKeySet();
    private final AtomicInteger allocated = new AtomicInteger();
    private final Semaphore pending = new Semaphore(8);
    private final AtomicBoolean closed = new AtomicBoolean();
    private final AtomicLong healthyAt = new AtomicLong();
    private final ThreadPoolExecutor io = new ThreadPoolExecutor(2, 2, 0, TimeUnit.MILLISECONDS,
        new ArrayBlockingQueue<>(2), factory("quota-command"), new ThreadPoolExecutor.AbortPolicy());
    private final ScheduledExecutorService dial = Executors.newScheduledThreadPool(2, factory("quota-maintenance"));
    private final ScheduledExecutorService timer = deadlines();

    static GatewayAdmission open(Map<String,String> env, Clock clock) {
        var configuration = GatewayQuotaConfiguration.from(env);
        return configuration.enabled ? new RedisGatewayAdmission(configuration) : GatewayAdmission.local(clock);
    }
    RedisGatewayAdmission(GatewayQuotaConfiguration config) {
        this.config = config; this.sha = scriptSha();
        // Two bounded workers; a stuck native resolver cannot create more threads/work.
        for (int i = 0; i < 2; i++) dial.scheduleWithFixedDelay(this::maintain, 0, 250, TimeUnit.MILLISECONDS);
    }
    private static ThreadFactory factory(String name) { return r -> Thread.ofPlatform().daemon(true).name(name).unstarted(r); }
    private static ScheduledExecutorService deadlines() {
        var executor = new ScheduledThreadPoolExecutor(1, factory("quota-deadline"));
        executor.setRemoveOnCancelPolicy(true); return executor;
    }
    static byte[] script() {
        try (var in = RedisGatewayAdmission.class.getResourceAsStream("/quota/v1/gate.lua")) {
            if (in == null) throw new IOException(); return in.readAllBytes();
        } catch (Exception failure) { throw new IllegalStateException("Quota script unavailable"); }
    }
    static String scriptSha() {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-1").digest(script())); }
        catch (Exception failure) { throw new IllegalStateException("Quota script unavailable"); }
    }
    public Decision authAttempt() { return gate("AUTH", ""); }
    public Decision assistant(UUID verifiedOwner) {
        Objects.requireNonNull(verifiedOwner);
        return gate("ASSISTANT", ownerDigest(verifiedOwner));
    }
    String ownerDigest(UUID owner) {
        try {
            var mac = Mac.getInstance("HmacSHA256"); mac.init(new SecretKeySpec(config.ownerKey, "HmacSHA256"));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(
                ("armoney-gateway-quota-owner-v1\n" + owner).getBytes(StandardCharsets.US_ASCII)));
        } catch (Exception failure) { throw new IllegalStateException("Quota owner digest unavailable"); }
    }
    private Decision gate(String operation, String owner) {
        final long deadline = System.nanoTime() + BUDGET_NANOS; // Before permits and ready-queue wait.
        Decision result = gateWithin(operation, owner, deadline);
        return System.nanoTime() >= deadline ? Decision.UNAVAILABLE : result;
    }
    private Decision gateWithin(String operation, String owner, long deadline) {
        if (closed.get() || !pending.tryAcquire()) return Decision.UNAVAILABLE;
        Connection connection = null;
        Future<Object> result = null;
        ScheduledFuture<?> timeout = null;
        boolean reusable = false;
        try {
            connection = ready.poll(Math.max(0, Math.min(TimeUnit.MILLISECONDS.toNanos(5), deadline - System.nanoTime())), TimeUnit.NANOSECONDS);
            if (connection == null || closed.get() || connection.dead.get() || System.nanoTime() >= deadline) return Decision.UNAVAILABLE;
            final Connection leased = connection;
            timeout = timer.schedule(leased::abort, Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
            result = io.submit(() -> leased.command("EVALSHA", sha, "3", META, STATE, OWNERS, operation, owner, sha));
            Object raw = result.get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
            if (System.nanoTime() >= deadline || leased.dead.get() || !(raw instanceof List<?> values) || values.size() != 3) return Decision.UNAVAILABLE;
            long decision = QuotaResp.number(values.get(0), -1, 1);
            long now = QuotaResp.number(values.get(1), 0, MAX_TIME), minute = QuotaResp.number(values.get(2), 0, MAX_TIME / 60_000_000);
            if (minute != now / 60_000_000 || decision == -1) return Decision.UNAVAILABLE;
            // No late ALLOW is observable; a timed-out socket is never reused.
            if (System.nanoTime() >= deadline || leased.dead.get() || closed.get()) return Decision.UNAVAILABLE;
            healthyAt.set(System.nanoTime()); reusable = true;
            return decision == 1 ? Decision.ALLOW : Decision.EXHAUSTED;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt(); return Decision.UNAVAILABLE;
        } catch (Exception failure) { return Decision.UNAVAILABLE; }
        finally {
            if (timeout != null) timeout.cancel(false);
            if (result != null && !result.isDone()) result.cancel(true);
            io.purge();
            if (connection != null) {
                if (!reusable || connection.dead.get() || closed.get() || !ready.offer(connection)) retire(connection);
            }
            pending.release();
        }
    }
    private void maintain() {
        if (closed.get()) return;
        Connection connection = ready.poll();
        if (connection == null) {
            int count = allocated.get();
            if (count >= 2 || !allocated.compareAndSet(count, count + 1)) return;
            connection = new Connection(); connections.add(connection);
        }
        final Connection owned = connection;
        long deadline = System.nanoTime() + BUDGET_NANOS;
        ScheduledFuture<?> timeout = null;
        boolean valid = false;
        try {
            timeout = timer.schedule(owned::abort, BUDGET_NANOS, TimeUnit.NANOSECONDS);
            if (owned.tls == null) owned.connect(deadline);
            verify(owned);
            valid = System.nanoTime() < deadline && !owned.dead.get() && !closed.get();
            if (valid) healthyAt.set(System.nanoTime());
        } catch (Exception failure) { /* Fail closed; no credentials/provider exception is retained. */ }
        finally {
            if (timeout != null) timeout.cancel(false);
            if (!valid || owned.dead.get() || closed.get() || !ready.offer(owned)) retire(owned);
        }
    }
    private void verify(Connection connection) throws IOException {
        if (!"hash".equals(connection.command("TYPE", META)) || !"hash".equals(connection.command("TYPE", STATE))) throw unavailable();
        String ownerType = string(connection.command("TYPE", OWNERS));
        if (!ownerType.equals("hash") && !ownerType.equals("none")) throw unavailable();
        for (var key : List.of(META, STATE)) if (QuotaResp.number(connection.command("PTTL", key), -2, -1) != -1) throw unavailable();
        if (QuotaResp.number(connection.command("PTTL", OWNERS), -2, -1) != (ownerType.equals("none") ? -2 : -1)) throw unavailable();
        if (QuotaResp.number(connection.command("HLEN", META), 0, 4096) != 4 || QuotaResp.number(connection.command("HLEN", STATE), 0, 4096) != 5) throw unavailable();
        var meta = array(connection.command("HMGET", META, "protocol", "boot_id", "script_sha1", "not_before_us"), 4);
        if (!"1".equals(meta.get(0)) || !string(meta.get(1)).matches("[0-9a-f]{32}") || !sha.equals(meta.get(2))) throw unavailable();
        long notBefore = QuotaResp.decimal(meta.get(3), MAX_TIME);
        var time = array(connection.command("TIME"), 2);
        long now = QuotaResp.decimal(time.get(0), MAX_TIME / 1_000_000) * 1_000_000 + QuotaResp.decimal(time.get(1), 999999);
        var state = array(connection.command("HMGET", STATE, "phase", "window", "last_us", "auth_count", "owner_count"), 5);
        long minute = QuotaResp.decimal(state.get(1), MAX_TIME / 60_000_000), last = QuotaResp.decimal(state.get(2), MAX_TIME);
        long owners = QuotaResp.decimal(state.get(4), 4096); QuotaResp.decimal(state.get(3), 60);
        if (!"ACTIVE".equals(state.get(0)) || now < notBefore || now < last || last / 60_000_000 != minute
                || QuotaResp.number(connection.command("HLEN", OWNERS), 0, 4096) != owners) throw unavailable();
        var exists = array(connection.command("SCRIPT", "EXISTS", sha), 1);
        if (QuotaResp.number(exists.get(0), 0, 1) != 1) throw unavailable();
    }
    private static String string(Object value) throws IOException { if (!(value instanceof String s)) throw unavailable(); return s; }
    private static List<?> array(Object value, int size) throws IOException { if (!(value instanceof List<?> a) || a.size() != size) throw unavailable(); return a; }
    private static IOException unavailable() { return new IOException("Quota authority unavailable"); }
    private void retire(Connection connection) {
        connection.abort();
        if (connections.remove(connection)) allocated.decrementAndGet();
    }
    public boolean ready() { return !closed.get() && !connections.isEmpty() && healthyAt.get() != 0 && System.nanoTime() - healthyAt.get() < TimeUnit.SECONDS.toNanos(5); }
    @Override public void close() {
        if (!closed.compareAndSet(false, true)) return;
        ready.clear(); connections.forEach(Connection::abort); connections.clear();
        dial.shutdownNow(); io.shutdownNow(); timer.shutdownNow();
        // Native DNS may ignore interruption; worker counts stay fixed/daemon and requests never wait for it.
        for (var executor : List.of(dial, io, timer)) {
            try { executor.awaitTermination(100, TimeUnit.MILLISECONDS); }
            catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); break; }
        }
        Arrays.fill(config.ownerKey, (byte)0);
    }
    private final class Connection {
        final AtomicBoolean dead = new AtomicBoolean();
        final Socket tcp = new Socket();
        volatile SSLSocket tls;
        private InputStream input;
        private OutputStream output;
        void connect(long deadline) throws IOException {
            InetAddress[] addresses = InetAddress.getAllByName(config.host); // Background only, never a gate caller.
            if (addresses.length == 0 || dead.get() || System.nanoTime() >= deadline) throw unavailable();
            tcp.connect(new InetSocketAddress(addresses[0], config.port), millis(deadline));
            tcp.setSoTimeout(millis(deadline)); tcp.setTcpNoDelay(true);
            if (dead.get()) throw unavailable();
            tls = (SSLSocket) config.tls.getSocketFactory().createSocket(tcp, config.host, config.port, true);
            var parameters = tls.getSSLParameters(); parameters.setEndpointIdentificationAlgorithm("HTTPS");
            parameters.setProtocols(new String[]{"TLSv1.3", "TLSv1.2"}); tls.setSSLParameters(parameters); tls.startHandshake();
            if (dead.get() || System.nanoTime() >= deadline) throw unavailable();
            input = tls.getInputStream(); output = tls.getOutputStream();
            if (!"OK".equals(command("AUTH", config.username, config.password))) throw unavailable();
        }
        Object command(String... values) throws IOException {
            if (dead.get()) throw unavailable();
            tcp.setSoTimeout(100); // Absolute watchdog is authoritative across all command phases.
            QuotaResp.write(output, values); return QuotaResp.read(input);
        }
        void abort() {
            if (!dead.compareAndSet(false, true)) return;
            // Close the underlying TCP socket, avoiding TLS close-notify/write-lock waits on the watchdog.
            try { tcp.close(); } catch (IOException ignored) {}
        }
        private int millis(long deadline) throws IOException {
            long nanos = deadline - System.nanoTime(); if (nanos <= 0) throw unavailable();
            return (int)Math.max(1, Math.min(100, TimeUnit.NANOSECONDS.toMillis(nanos)));
        }
    }
}
