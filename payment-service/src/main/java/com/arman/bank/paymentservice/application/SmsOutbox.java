package com.arman.bank.paymentservice.application;
import java.util.*;
public interface SmsOutbox {
    record Claim(UUID id, UUID ownerId, UUID paymentId, String type, long amountMinor,
                 UUID token, int attempts, Long contactVersion, String contactHash) { @Override public String toString() { return "SmsClaim[redacted]"; } }
    Optional<Claim> claim();
    boolean pin(Claim claim, long contactVersion, String contactHash);
    boolean finish(Claim claim, String status, String code);
    void retry(Claim claim, String code);
}
