package com.arman.bank.paymentservice.application;

import com.arman.bank.paymentservice.domain.Payment;
import java.util.Optional;

/** Authoritative ledger result read for recovery; never posts a financial command. */
@FunctionalInterface
public interface PaymentResultLookup {
    /**
     * Empty means the ledger explicitly confirmed absence for this payment ID.
     * Unavailable, unauthorized, malformed or mismatched responses throw; they never
     * authorize command republication or report a financial outcome.
     */
    Optional<PaymentPeers.Outcome> lookup(Payment payment) throws Exception;
}
