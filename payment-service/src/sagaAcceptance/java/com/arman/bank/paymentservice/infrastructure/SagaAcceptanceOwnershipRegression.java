package com.arman.bank.paymentservice.infrastructure;

import java.nio.file.Files;
import java.nio.file.Path;

/** Standalone, dependency-free regression. --linux requires a numeric UID 1000 runner. */
public final class SagaAcceptanceOwnershipRegression {
    public static void main(String[] args) throws Exception {
        System.setProperty("user.name", "?");
        equal(1000, SagaAcceptanceOwnership.effectiveUid("Name:\ttest\nUid:\t0\t1000\t0\t1000\n"));
        equal(4294967295L, SagaAcceptanceOwnership.effectiveUid("Uid: 0 4294967295 0 0"));
        for (String invalid : new String[] {"", "Uid: 1000 1000", "Uid: 0 -1 0 0", "Uid: 0 4294967296 0 0",
                "Uid: 0 1000 0 x", "Uid: 0 1000 0 0\nUid: 0 1000 0 0"})
            denied(() -> SagaAcceptanceOwnership.effectiveUid(invalid));
        if (args.length == 1 && args[0].equals("--linux")) {
            equal(1000, SagaAcceptanceOwnership.effectiveUid(Files.readString(Path.of("/proc/self/status"))));
            try (var accounts = Files.lines(Path.of("/etc/passwd"))) {
                if (accounts.map(line -> line.split(":"))
                        .anyMatch(fields -> fields.length > 2 && fields[2].equals("1000")))
                    throw new AssertionError("Regression requires UID 1000 without a passwd entry");
            }
            Path root = Files.createTempDirectory("saga-uid-regression-");
            Path owned = Files.createDirectory(root.resolve("owned"));
            Path link = root.resolve("link");
            try {
                SagaAcceptanceOwnership.requireParent(owned);
                denied(() -> SagaAcceptanceOwnership.requireParent(Path.of("/proc")));
                Files.createSymbolicLink(link, owned);
                denied(() -> SagaAcceptanceOwnership.requireParent(link));
                Path child = Files.createDirectory(owned.resolve("child"));
                denied(() -> SagaAcceptanceOwnership.requireParent(link.resolve("child")));
                Files.delete(child);
                Files.delete(owned);
                // Replace a previously accepted parent with an attacker-selected foreign target.
                Files.createSymbolicLink(owned, Path.of("/proc"));
                denied(() -> SagaAcceptanceOwnership.requireParent(owned));
                Files.delete(owned);
            } finally {
                Files.deleteIfExists(link);
                Files.deleteIfExists(owned);
                Files.deleteIfExists(root);
            }
            System.out.println("PASS: numeric UID 1000 ownership, foreign owner, symlink, ancestor and replaced parent");
        } else if (args.length != 0) throw new IllegalArgumentException("Expected --linux or no arguments");
        else System.out.println("PASS: effective UID parser; Linux filesystem checks require --linux");
    }
    private static void equal(long expected, long actual) {
        if (expected != actual) throw new AssertionError("Effective UID mismatch");
    }
    private static void denied(Checked check) throws Exception {
        try { check.run(); } catch (IllegalArgumentException expected) { return; }
        throw new AssertionError("Unsafe ownership input accepted");
    }
    @FunctionalInterface private interface Checked { void run() throws Exception; }
}