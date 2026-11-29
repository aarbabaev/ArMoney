package com.arman.bank.paymentservice.infrastructure;

import com.arman.bank.paymentservice.application.PaymentPeers;
import com.arman.bank.paymentservice.domain.Payment;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.kafka.clients.consumer.*;
import org.apache.kafka.clients.producer.*;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.errors.WakeupException;

/** Single-record processing preserves the committed prefix on each assigned partition. */
public final class KafkaPaymentSaga implements AutoCloseable {
    @FunctionalInterface public interface Lookup { Optional<PaymentPeers.Outcome> lookup(Payment payment) throws Exception; }
    interface Observer {
        Observer NOOP = new Observer() {};
        default void afterResultHandled(String topic,int partition,long offset,String hash) {}
        default void afterCommandAcknowledged(String topic,int partition,long offset,String hash) {}
        default void afterDeliveryAttempt(String topic,int partition,long offset,String hash) {}
    }
    private final PostgresPaymentSaga store;
    private final Lookup lookup;
    private final Observer observer;
    private final KafkaProducer<String,byte[]> producer;
    private final KafkaConsumer<String,byte[]> consumer;
    private final AtomicBoolean closed=new AtomicBoolean();
    private final AtomicBoolean started=new AtomicBoolean();
    private long nextAttentionCheck=System.nanoTime();
    private final ExecutorService receiver=Executors.newSingleThreadExecutor(r -> new Thread(r,"payment-saga-results"));
    private final ScheduledExecutorService relay=Executors.newSingleThreadScheduledExecutor(r -> new Thread(r,"payment-saga-relay"));
    private final ScheduledExecutorService recovery=Executors.newSingleThreadScheduledExecutor(r -> new Thread(r,"payment-saga-reconcile"));
    public KafkaPaymentSaga(PostgresPaymentSaga store,Lookup lookup,SagaConfiguration config) {
        this(store,lookup,config,Observer.NOOP);
    }
    KafkaPaymentSaga(PostgresPaymentSaga store,Lookup lookup,SagaConfiguration config,Observer observer) {
        this.store=store;this.lookup=lookup;this.observer=Objects.requireNonNull(observer);
        producer=new KafkaProducer<>(config.producer());
        try { consumer=new KafkaConsumer<>(config.consumer()); }
        catch(RuntimeException e) { producer.close(Duration.ofSeconds(2)); throw e; }
    }
    public void start() {
        if(closed.get() || !started.compareAndSet(false,true)) throw new IllegalStateException("Saga worker already started or closed");
        receiver.submit(this::consume);
        relay.scheduleWithFixedDelay(this::publish,0,250,TimeUnit.MILLISECONDS);
        recovery.scheduleWithFixedDelay(this::reconcile,0,1,TimeUnit.SECONDS);
    }
    private void consume() {
        try {
            consumer.subscribe(List.of(SagaMessages.RESULTS));
            while(!closed.get()) {
                try {
                    var records=consumer.poll(Duration.ofMillis(500));
                    for(var r:records) {
                        store.receive(r.topic(),r.partition(),r.offset(),r.key(),r.value());
                        observer.afterResultHandled(r.topic(),r.partition(),r.offset(),SagaMessages.hash(r.value()));
                        consumer.commitSync(Map.of(new TopicPartition(r.topic(),r.partition()),new OffsetAndMetadata(r.offset()+1)),Duration.ofSeconds(6));
                    }
                } catch(WakeupException wakeup) { if(!closed.get()) throw wakeup; }
                catch(Exception failure) {
                    // Never advance over a handler whose transaction failed, including uncertain commit.
                    // Rejoin with the durable committed prefix instead of processing the next polled record.
                    consumer.unsubscribe(); consumer.subscribe(List.of(SagaMessages.RESULTS));
                    System.err.println("Payment Saga result deferred: dependency unavailable");
                }
            }
        } finally { consumer.close(Duration.ofSeconds(6)); }
    }
    public void publish() {
        if(closed.get()) return;
        try {
            var candidate=store.claimDelivery(); if(candidate.isEmpty()) return; var d=candidate.get();
            try {
                var ack=producer.send(new ProducerRecord<>(d.topic(),d.paymentId().toString(),d.bytes())).get(6,TimeUnit.SECONDS);
                boolean command=SagaMessages.COMMANDS.equals(d.topic());
                String hash=command?SagaMessages.hash(d.bytes()):null;
                if(command) observer.afterCommandAcknowledged(ack.topic(),ack.partition(),ack.offset(),hash);
                store.delivered(d);
                if(command) observer.afterDeliveryAttempt(ack.topic(),ack.partition(),ack.offset(),hash);
            } catch(InterruptedException e) { Thread.currentThread().interrupt(); }
            catch(Exception e) { store.deferDelivery(d); }
        } catch(Exception e) { System.err.println("Payment Saga publish deferred: dependency unavailable"); }
    }
    public void reconcile() {
        if(closed.get()) return;
        try {
            long now=System.nanoTime();
            if (now>=nextAttentionCheck) {
                nextAttentionCheck=now+TimeUnit.MINUTES.toNanos(1);
                if(store.attentionRequired()) System.err.println("Payment Saga attention required: unresolved or quarantined work");
            }
            var candidate=store.claimRecovery(); if(candidate.isEmpty()) return; var c=candidate.get();
            try { var found=lookup.lookup(c.payment()); store.reconcile(c,found.orElse(null),found.isEmpty()); }
            catch(InterruptedException e) { Thread.currentThread().interrupt(); }
            catch(Exception e) { store.reconcile(c,null,false); }
        } catch(Exception e) { System.err.println("Payment Saga reconciliation deferred: dependency unavailable"); }
    }
    @Override public void close() {
        if(!closed.compareAndSet(false,true)) return;
        consumer.wakeup(); relay.shutdownNow(); recovery.shutdownNow(); receiver.shutdown();
        try {
            if(!receiver.awaitTermination(15,TimeUnit.SECONDS) || !relay.awaitTermination(10,TimeUnit.SECONDS) || !recovery.awaitTermination(10,TimeUnit.SECONDS))
                throw new IllegalStateException("Saga workers did not stop");
        } catch(InterruptedException e) { Thread.currentThread().interrupt(); throw new IllegalStateException("Saga shutdown interrupted",e); }
        finally {
            try { if(!started.get()) consumer.close(Duration.ofSeconds(6)); }
            finally { producer.close(Duration.ofSeconds(6)); }
        }
    }
}
