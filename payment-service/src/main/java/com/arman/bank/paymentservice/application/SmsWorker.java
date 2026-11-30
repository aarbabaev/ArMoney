package com.arman.bank.paymentservice.application;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
/** Independent SMS channel. Network calls run outside terminal payment transactions. */
public final class SmsWorker implements AutoCloseable {
    private final SmsOutbox store;
    private final SmsDelivery delivery;
    private final AtomicBoolean closed = new AtomicBoolean();
    private final ScheduledExecutorService executor = Executors.newSingleThreadScheduledExecutor(r -> new Thread(r,"sms-delivery"));
    public SmsWorker(SmsOutbox store, SmsDelivery delivery) { this.store=store; this.delivery=delivery; }
    public void start() { executor.scheduleWithFixedDelay(this::tick,0,1000,TimeUnit.MILLISECONDS); }
    public void tick() {
        if(closed.get()) return;
        try {
            var candidate=store.claim(); if(candidate.isEmpty()) return;
            var c=candidate.get();
            try {
                var contact=delivery.contact(c.ownerId());
                if(contact.isEmpty()) { store.finish(c,"SKIPPED","contact_unavailable"); return; }
                var current=contact.get();
                if(!c.ownerId().equals(current.identityId())) { store.retry(c,"invalid_contact"); return; }
                if(c.contactVersion()!=null && (c.contactVersion()!=current.version() || !SmsDelivery.phoneHash(current).equals(c.contactHash()))) { store.finish(c,"SKIPPED","contact_changed"); return; }
                // Pin before every dispatch also checks lease/deadline and fences stale workers.
                if(!store.pin(c,current.version(),SmsDelivery.phoneHash(current))) return;
                switch(delivery.send(c,current)) {
                    case ACCEPTED -> store.finish(c,"SENT",null);
                    case TOMBSTONED -> store.finish(c,"SKIPPED","sandbox_tombstone");
                    case PERMANENT_FAILURE -> store.finish(c,"DEAD","sandbox_rejected");
                    case RETRY -> store.retry(c,"sandbox_unavailable");
                }
            } catch(InterruptedException interrupted) { Thread.currentThread().interrupt(); }
              catch(Exception unavailable) { store.retry(c,"dependency_unavailable"); }
        } catch(Exception unavailable) { System.err.println("SMS delivery deferred: dependency unavailable"); }
    }
    @Override public void close() {
        closed.set(true); executor.shutdownNow();
        try { if(!executor.awaitTermination(10,TimeUnit.SECONDS)) throw new IllegalStateException("SMS worker did not stop"); }
        catch(InterruptedException interrupted) { Thread.currentThread().interrupt(); throw new IllegalStateException("SMS shutdown interrupted"); }
    }
}
