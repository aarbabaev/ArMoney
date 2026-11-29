package com.arman.bank.authservice.application;

import java.util.UUID;

/** Current Auth-owned verified notification contact, never a banking/session grant. */
public interface SmsContacts {
    Contact current(UUID identityId);
    record Contact(UUID identityId, String phoneNumber, long contactVersion) {
        public Contact {
            if (identityId == null || phoneNumber == null || !phoneNumber.matches("\\+9715[024568][0-9]{7}") || contactVersion <= 0)
                throw new IllegalArgumentException("Invalid verified SMS contact");
        }
        @Override public String toString() { return "SmsContact[redacted]"; }
    }
    enum Error { NOT_FOUND, UNVERIFIED, UNAVAILABLE }
    final class Failure extends RuntimeException {
        private final Error error;
        public Failure(Error error) { super("SMS contact lookup rejected"); this.error = java.util.Objects.requireNonNull(error); }
        public Error error() { return error; }
    }
}
