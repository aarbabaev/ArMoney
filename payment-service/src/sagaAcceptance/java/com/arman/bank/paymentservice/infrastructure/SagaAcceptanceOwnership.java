package com.arman.bank.paymentservice.infrastructure;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;

/** Linux-only fixture ownership gate; no account-name or passwd dependency. */
final class SagaAcceptanceOwnership {
    private SagaAcceptanceOwnership() {}

    static void requireParent(Path parent) throws IOException {
        if (parent == null || !Files.isDirectory(parent, LinkOption.NOFOLLOW_LINKS))
            throw new IllegalArgumentException("Existing marker parent required");
        for (Path path = parent; path != null; path = path.getParent())
            if (Files.isSymbolicLink(path)) throw new IllegalArgumentException("Symlink marker parent forbidden");
        // /proc reports real, effective, saved and filesystem UID, in that order.
        // UnixSystem.getUid() reports real UID, so cannot establish this check.
        long effectiveUid = effectiveUid(Files.readString(Path.of("/proc/self/status")));
        Object owner = Files.getAttribute(parent, "unix:uid", LinkOption.NOFOLLOW_LINKS);
        if (!(owner instanceof Number uid) || Integer.toUnsignedLong(uid.intValue()) != effectiveUid)
            throw new IllegalArgumentException("Marker parent must be process-owned");
    }

    static long effectiveUid(String status) {
        String[] lines = status.lines().filter(line -> line.startsWith("Uid:")).toArray(String[]::new);
        if (lines.length != 1) throw new IllegalArgumentException("Effective UID unavailable");
        String[] fields = lines[0].trim().split("\\s+");
        if (fields.length != 5) throw new IllegalArgumentException("Invalid process UID record");
        for (int i = 1; i < fields.length; i++) {
            if (!fields[i].matches("[0-9]{1,10}") || Long.parseLong(fields[i]) > 0xffffffffL)
                throw new IllegalArgumentException("Invalid process UID");
        }
        return Long.parseLong(fields[2]);
    }
}