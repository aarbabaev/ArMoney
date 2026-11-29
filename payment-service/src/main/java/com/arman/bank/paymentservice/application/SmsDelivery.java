package com.arman.bank.paymentservice.application;
import java.util.UUID;
/** Auth owns current verified contact authority; no profile or client phone fallback. */
public interface SmsDelivery {
    record Contact(UUID identityId, String phone, long version) {
        public Contact { if(identityId==null || phone==null || !phone.matches("\\+9715[024568][0-9]{7}") || version<1) throw new IllegalArgumentException("Invalid verified contact"); }
        @Override public String toString() { return "SmsContact[redacted]"; }
}
    /** Digest avoids storing a second cleartext phone; it is not encryption. */
    static String phoneHash(Contact c) {
        try { return java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
            .digest(c.phone().getBytes(java.nio.charset.StandardCharsets.UTF_8))); }
        catch(java.security.NoSuchAlgorithmException impossible) { throw new IllegalStateException("SHA-256 unavailable"); }
    }
    enum Result { ACCEPTED, TOMBSTONED, PERMANENT_FAILURE, RETRY }
    /** Empty means missing or unverified. Unavailability must throw. */
    java.util.Optional<Contact> contact(UUID owner) throws Exception;
    Result send(SmsOutbox.Claim claim, Contact contact) throws Exception;
}
