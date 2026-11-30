package com.arman.bank.paymentservice.application;
import java.util.UUID;
/** Resolves Auth-owned email authority and optional presentation without sending mail. */
@FunctionalInterface
public interface EmailRecipientLookup {
    EmailDelivery.Recipient recipient(UUID owner) throws Exception;
}
