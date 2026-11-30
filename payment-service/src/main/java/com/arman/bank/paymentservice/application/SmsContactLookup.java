package com.arman.bank.paymentservice.application;
import java.util.Optional;
import java.util.UUID;
/** Empty is an explicit missing/unverified contact; unknown dependency outcomes throw. */
@FunctionalInterface
public interface SmsContactLookup {
    Optional<SmsDelivery.Contact> contact(UUID owner) throws Exception;
}
