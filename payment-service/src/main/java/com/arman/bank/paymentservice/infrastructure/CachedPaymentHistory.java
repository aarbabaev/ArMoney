package com.arman.bank.paymentservice.infrastructure;

import com.arman.bank.paymentservice.application.*;
import com.arman.bank.paymentservice.domain.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.*;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Disposable signed history projections. Command replay, single-payment lookup and workers bypass this adapter. */
public final class CachedPaymentHistory implements PaymentHistory {
    public interface Entries {
        byte[] get(String key);
        void put(String key, byte[] value);
        void remove(String key);
    }
    public static final int MAX_ENTRY_BYTES = 512 * 1024;
    public static final String NAMESPACE = "armoney:payment-history:v1:";
    private static final byte[] PURPOSE = "ArMoney history cache v1\0".getBytes(StandardCharsets.UTF_8);
    private static final int SIGNATURE_BYTES = 32;
    private final PaymentHistory source;
    private final ToLongFunction<UUID> versions;
    private final Entries entries;
    private final SecretKeySpec signingKey;
    // Fixed-size coordination: arbitrary cursor/owner input cannot grow a local key/lock map.
    private final ReentrantLock[] stripes = new ReentrantLock[64];
    private final Semaphore fills = new Semaphore(8);
    private final AtomicLong unavailableUntil = new AtomicLong();
    private final LongAdder reads = new LongAdder(), hits = new LongAdder(), misses = new LongAdder(), fallbacks = new LongAdder(), corruptions = new LongAdder();

    public CachedPaymentHistory(PaymentHistory source, ToLongFunction<UUID> versions, Entries entries, String signingKey) {
        this.source = Objects.requireNonNull(source);
        this.versions = Objects.requireNonNull(versions);
        this.entries = Objects.requireNonNull(entries);
        if (signingKey == null || signingKey.length() < 32) throw new IllegalArgumentException("History signing key must have at least 32 characters");
        this.signingKey = new SecretKeySpec(signingKey.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
        Arrays.setAll(stripes, ignored -> new ReentrantLock());
    }
    @Override public List<Payment> history(UUID owner) { return read(owner, null, 100, false); }
    @Override public List<Payment> historyPage(UUID owner, PagePosition before, int limit) {
        if (limit < 1 || limit > 101) throw new IllegalArgumentException("Invalid page limit");
        if (before != null && (before.id() == null || before.createdAt() == null || before.createdAt().getNano() % 1000 != 0))
            throw new IllegalArgumentException("Invalid page position");
        return read(owner, before, limit, true);
    }
    private List<Payment> read(UUID owner, PagePosition before, int limit, boolean paged) {
        Objects.requireNonNull(owner);
        // An indexed PostgreSQL read on EVERY request: a committed write cannot be hidden by missed Redis invalidation.
        long generation = versions.applyAsLong(owner);
        if (generation < 0) throw new IllegalStateException("Invalid history generation");
        reads.increment();
        String key = key(owner, generation, before, limit, paged);
        Supplier<List<Payment>> load = () -> List.copyOf(paged ? source.historyPage(owner, before, limit) : source.history(owner));
        if (unavailable()) { fallbacks.increment(); return load.get(); }
        List<Payment> cached = lookup(key, owner, before, limit);
        if (cached != null) { hits.increment(); return cached; }
        misses.increment();
        if (unavailable()) { fallbacks.increment(); return load.get(); }
        ReentrantLock stripe = stripes[(key.hashCode() & Integer.MAX_VALUE) % stripes.length];
        boolean locked;
        try { locked = stripe.tryLock(150, TimeUnit.MILLISECONDS); }
        catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            fallbacks.increment();
            return load.get();
        }
        if (!locked) { fallbacks.increment(); return load.get(); }
        try {
            if (unavailable()) { fallbacks.increment(); return load.get(); }
            cached = lookup(key, owner, before, limit);
            if (cached != null) { hits.increment(); return cached; }
            if (unavailable() || !fills.tryAcquire()) { fallbacks.increment(); return load.get(); }
            try {
                List<Payment> rows = load.get();
                // This may race a newer commit. Only the captured OLD generation is written, never the newer key.
                if (validRows(rows, owner, before, limit)) {
                    byte[] encoded = encode(key, rows);
                    if (encoded.length <= MAX_ENTRY_BYTES) {
                        try { entries.put(key, encoded); }
                        catch (RuntimeException unavailable) { failedCache(); fallbacks.increment(); }
                    }
                }
                return rows;
            } finally { fills.release(); }
        } finally { stripe.unlock(); }
    }
    public static String key(UUID owner, long generation, PagePosition before, int limit, boolean paged) {
        return NAMESPACE + owner + ":" + generation + ":" + (paged ? "page" : "legacy") + ":" + limit + ":"
                + (before == null ? "first" : before.createdAt().getEpochSecond() + ":" + before.createdAt().getNano() + ":" + before.id());
    }
    private List<Payment> lookup(String key, UUID owner, PagePosition before, int limit) {
        byte[] encoded;
        try { encoded = entries.get(key); }
        catch (RuntimeException unavailable) { failedCache(); return null; }
        if (encoded == null) return null;
        try {
            var rows = decode(key, encoded);
            if (!validRows(rows, owner, before, limit)) throw new IOException("Invalid history projection");
            return rows;
        } catch (IOException | GeneralSecurityException | IllegalArgumentException invalid) {
            corruptions.increment();
            try { entries.remove(key); }
            catch (RuntimeException unavailable) { failedCache(); }
            return null;
        }
    }
    private boolean unavailable() {
        long until = unavailableUntil.get();
        return until != 0 && System.nanoTime() - until < 0;
    }
    private void failedCache() {
        unavailableUntil.set(System.nanoTime() + TimeUnit.SECONDS.toNanos(1));
    }
    public Map<String, Long> observations() {
        return Map.of("reads", reads.sum(), "hits", hits.sum(), "misses", misses.sum(), "fallbacks", fallbacks.sum(), "corruptions", corruptions.sum());
    }
    private byte[] encode(String key, List<Payment> rows) {
        try {
            var buffer = new ByteArrayOutputStream();
            try (var data = new DataOutputStream(buffer)) {
                data.writeInt(1);
                data.writeInt(rows.size());
                for (Payment p : rows) {
                    uuid(data, p.id()); uuid(data, p.requesterId()); uuid(data, p.request().sourceWalletId());
                    uuid(data, p.request().recipientId()); data.writeUTF(p.request().recipientPhone());
                    data.writeUTF(p.request().currency()); data.writeLong(p.request().amountMinor());
                    uuid(data, p.destinationWalletId()); uuid(data, p.debitAccountId()); uuid(data, p.creditAccountId());
                    data.writeUTF(p.requestHash()); data.writeUTF(p.status());
                    data.writeBoolean(p.rejectionReason() != null);
                    if (p.rejectionReason() != null) data.writeUTF(p.rejectionReason());
                    time(data, p.createdAt()); time(data, p.updatedAt());
                }
            }
            byte[] payload = buffer.toByteArray(), signature = sign(key, payload);
            var result = new ByteArrayOutputStream(payload.length + SIGNATURE_BYTES);
            result.write(signature); result.write(payload);
            return result.toByteArray();
        } catch (IOException | GeneralSecurityException failure) { throw new IllegalStateException("History encoding unavailable"); }
    }
    private List<Payment> decode(String key, byte[] encoded) throws IOException, GeneralSecurityException {
        if (encoded.length < SIGNATURE_BYTES + 8 || encoded.length > MAX_ENTRY_BYTES) throw new IOException("Invalid cache length");
        byte[] payload = Arrays.copyOfRange(encoded, SIGNATURE_BYTES, encoded.length);
        // Authenticate complete key/schema/payload before parsing any financial data.
        if (!MessageDigest.isEqual(Arrays.copyOf(encoded, SIGNATURE_BYTES), sign(key, payload))) throw new IOException("Invalid cache signature");
        try (var data = new DataInputStream(new ByteArrayInputStream(payload))) {
            if (data.readInt() != 1) throw new IOException("Unknown cache schema");
            int count = data.readInt();
            if (count < 0 || count > 101) throw new IOException("Invalid cache row count");
            var rows = new ArrayList<Payment>(count);
            for (int i = 0; i < count; i++) {
                UUID id = uuid(data), requester = uuid(data), sourceWallet = uuid(data), recipient = uuid(data);
                var request = new PaymentRequest(sourceWallet, recipient, data.readUTF(), data.readUTF(), data.readLong());
                UUID destination = uuid(data), debit = uuid(data), credit = uuid(data);
                String hash = data.readUTF(), status = data.readUTF(), reason = data.readBoolean() ? data.readUTF() : null;
                rows.add(new Payment(id, requester, request, destination, debit, credit, hash, status, reason, time(data), time(data)));
            }
            if (data.available() != 0) throw new IOException("Trailing cache payload");
            return List.copyOf(rows);
        }
    }
    private byte[] sign(String key, byte[] payload) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256"); mac.init(signingKey); mac.update(PURPOSE);
        mac.update(key.getBytes(StandardCharsets.UTF_8)); mac.update((byte) 0);
        return mac.doFinal(payload);
    }
    private static boolean validRows(List<Payment> rows, UUID owner, PagePosition before, int limit) {
        if (rows.size() > limit) return false;
        PagePosition previous = before;
        for (Payment p : rows) {
            if (p == null || p.id() == null || p.requesterId() == null || p.request() == null
                    || p.destinationWalletId() == null || p.debitAccountId() == null || p.creditAccountId() == null
                    || p.createdAt() == null || p.updatedAt() == null || p.createdAt().getNano() % 1000 != 0
                    || p.requestHash() == null || !p.requestHash().matches("[a-f0-9]{64}")
                    || p.requesterId().equals(p.request().recipientId())
                    || p.request().sourceWalletId().equals(p.destinationWalletId()) || p.debitAccountId().equals(p.creditAccountId())
                    || p.status() == null || !Set.of("PENDING", "COMPLETED", "REJECTED").contains(p.status())) return false;
            if (p.status().equals("REJECTED")) {
                if (p.rejectionReason() == null || !Set.of("INSUFFICIENT_FUNDS", "INVALID_ACCOUNT", "BALANCE_LIMIT").contains(p.rejectionReason())) return false;
            } else if (p.rejectionReason() != null) return false;
            if (!owner.equals(p.requesterId()) && !(owner.equals(p.request().recipientId()) && p.status().equals("COMPLETED"))) return false;
            var position = new PagePosition(p.createdAt(), p.id());
            if (previous != null && compare(position, previous) >= 0) return false;
            previous = position;
        }
        return true;
    }
    private static int compare(PagePosition left, PagePosition right) {
        int time = left.createdAt().compareTo(right.createdAt());
        if (time != 0) return time;
        int most = Long.compareUnsigned(left.id().getMostSignificantBits(), right.id().getMostSignificantBits());
        return most != 0 ? most : Long.compareUnsigned(left.id().getLeastSignificantBits(), right.id().getLeastSignificantBits());
    }
    private static void uuid(DataOutputStream out, UUID id) throws IOException { out.writeLong(id.getMostSignificantBits()); out.writeLong(id.getLeastSignificantBits()); }
    private static UUID uuid(DataInputStream in) throws IOException { return new UUID(in.readLong(), in.readLong()); }
    private static void time(DataOutputStream out, Instant time) throws IOException { out.writeLong(time.getEpochSecond()); out.writeInt(time.getNano()); }
    private static Instant time(DataInputStream in) throws IOException {
        long seconds = in.readLong(); int nanos = in.readInt();
        if (nanos < 0 || nanos >= 1_000_000_000 || nanos % 1000 != 0 || seconds < -62135596800L || seconds > 253402300799L)
            throw new IOException("Invalid cache timestamp");
        return Instant.ofEpochSecond(seconds, nanos);
    }
}
