package com.arman.bank.ledgerservice.infrastructure;

import com.arman.bank.runtime.Database;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

/** Disposable CI process only. Its artifact is excluded from the normal application distribution. */
public final class LedgerSagaAcceptanceMain {
    private LedgerSagaAcceptanceMain() {}
    public static void main(String[] args) throws Exception {
        var env = System.getenv();
        if (!"true".equals(env.get("CI")) || !"true".equals(env.get("ARMONEY_SAGA_ACCEPTANCE_ISOLATED")))
            throw new IllegalStateException("Explicit isolated CI acceptance gates required");
        var options = options(args);
        var marker = Path.of(required(options, "--marker"));
        if (!marker.isAbsolute() || !marker.equals(marker.normalize())) throw new IllegalArgumentException("Absolute normalized marker required");
        ownedParent(marker);
        var release = marker.resolveSibling(marker.getFileName() + ".release");
        var witness = marker.resolveSibling(marker.getFileName() + ".ack-attempted");
        ownedParent(release); ownedParent(witness);
        String phase = required(options, "--phase");
        if (!Set.of("consumed", "published").contains(phase)) throw new IllegalArgumentException("Invalid phase");
        int hold = bounded(options.getOrDefault("--hold-ms", "30000"), 1, 120000);
        int run = bounded(options.getOrDefault("--max-run-seconds", "120"), 1, 300);
        var recovery = LedgerRecoveryFence.from(env); recovery.requireUnfenced();
        var markerWritten = new AtomicBoolean();
        var released = new AtomicBoolean();
        var blockedHash = new java.util.concurrent.atomic.AtomicReference<String>();
        var observer = new LedgerKafka.Observer() {
            @Override public void afterHandle(String topic, int partition, long offset, String hash) {
                boundary("consumed", topic, partition, offset, hash);
            }
            @Override public void afterPublishAck(String topic, int partition, long offset, String hash) {
                boundary("published", topic, partition, offset, hash);
            }
            @Override public void afterOutboxMark(String topic, int partition, long offset, String hash) {
                if (!"published".equals(phase) || !released.get() || !hash.equals(blockedHash.get())) return;
                try { writeMarker(witness, "published", topic, partition, offset, hash); }
                catch (Exception failed) { Runtime.getRuntime().halt(71); }
            }
            private void boundary(String current, String topic, int partition, long offset, String hash) {
                if (!phase.equals(current) || !markerWritten.compareAndSet(false, true)) return;
                try {
                    blockedHash.set(hash);
                    writeMarker(marker, current, topic, partition, offset, hash);
                    long until = System.nanoTime() + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(hold);
                    while (System.nanoTime() < until) {
                        if (Files.exists(release, LinkOption.NOFOLLOW_LINKS)) {
                            verifyParent(release);
                            if (!Files.isRegularFile(release, LinkOption.NOFOLLOW_LINKS) || Files.size(release) != 0
                                || !Files.getOwner(marker, LinkOption.NOFOLLOW_LINKS).equals(Files.getOwner(release, LinkOption.NOFOLLOW_LINKS)))
                                throw new IllegalArgumentException("Invalid acceptance release file");
                            released.set(true); return;
                        }
                        Thread.sleep(20);
                    }
                    // A missed harness kill must never advance the blocked boundary and create a false crash test.
                    Runtime.getRuntime().halt(70);
                } catch (Exception failed) { Runtime.getRuntime().halt(71); }
            }
        };
        long deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(run);
        try (var db = new Database(required(env, "DB_URL"), required(env, "DB_USER"), required(env, "DB_PASSWORD"));
             var reads = new LedgerReads(db, env.getOrDefault("LEDGER_READ_DB_URLS", ""), required(env, "DB_USER"), required(env, "DB_PASSWORD"),
                 Boolean.parseBoolean(env.getOrDefault("LEDGER_REQUIRE_SYNC_CONFIRMATION", "false")));
             var kafka = new LedgerKafka(env, new PostgresLedgerMessages(db, recovery), reads::confirmDurable, observer)) {
            kafka.start();
            while (System.nanoTime() < deadline) Thread.sleep(100);
            Runtime.getRuntime().halt(72);
        }
    }
    private static Map<String, String> options(String[] args) {
        var values = new HashMap<String, String>();
        for (int i = 0; i < args.length; i += 2) {
            if (!Set.of("--phase", "--marker", "--hold-ms", "--max-run-seconds").contains(args[i])
                || i + 1 >= args.length || values.putIfAbsent(args[i], args[i + 1]) != null)
                throw new IllegalArgumentException("Unknown, duplicate or incomplete acceptance argument");
        }
        return values;
    }
    private static int bounded(String value, int min, int max) {
        int parsed = Integer.parseInt(value);
        if (parsed < min || parsed > max) throw new IllegalArgumentException("Acceptance bound exceeded");
        return parsed;
    }
    private static String required(Map<String, String> values, String name) {
        String value = values.get(name);
        if (value == null || value.isBlank()) throw new IllegalArgumentException("Missing " + name);
        return value;
    }
    private static void ownedParent(Path marker) throws java.io.IOException {
        verifyParent(marker);
        if (Files.exists(marker, LinkOption.NOFOLLOW_LINKS)) throw new IllegalArgumentException("Marker must not exist");
    }
    private static void verifyParent(Path marker) throws java.io.IOException {
        Path parent = marker.getParent();
        SagaAcceptanceOwnership.requireParent(parent);
    }
    private static void writeMarker(Path marker, String phase, String topic, int partition, long offset, String hash) throws java.io.IOException {
        // Exactly six bounded fields from actual transport metadata, never bodies or record keys.
        if (!Set.of("consumed", "published").contains(phase)
            || !Set.of(LedgerMessage.COMMAND_TOPIC, LedgerMessage.RESULT_TOPIC).contains(topic)
            || partition < 0 || offset < 0 || !hash.matches("[0-9a-f]{64}") || ProcessHandle.current().pid() <= 0)
            throw new IllegalArgumentException("Invalid marker metadata");
        String record = "{\"phase\":\"" + phase + "\",\"topic\":\"" + topic + "\",\"partition\":" + partition
            + ",\"offset\":" + offset + ",\"hash\":\"" + hash + "\",\"pid\":" + ProcessHandle.current().pid() + "}\n";
        if (record.getBytes(StandardCharsets.UTF_8).length > 512) throw new IllegalArgumentException("Marker too large");
        ownedParent(marker);
        try { Files.createFile(marker, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))); }
        catch (UnsupportedOperationException unsupported) { Files.createFile(marker); }
        Files.writeString(marker, record, StandardCharsets.UTF_8, StandardOpenOption.WRITE);
    }
}
