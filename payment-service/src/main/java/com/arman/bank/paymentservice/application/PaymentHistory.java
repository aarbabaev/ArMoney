package com.arman.bank.paymentservice.application;

import com.arman.bank.paymentservice.domain.Payment;
import java.util.List;
import java.util.UUID;

/** Participant-scoped history projections, never command or balance authority. */
public interface PaymentHistory {
    List<Payment> history(UUID owner);
    List<Payment> historyPage(UUID owner, PagePosition before, int limit);
}
