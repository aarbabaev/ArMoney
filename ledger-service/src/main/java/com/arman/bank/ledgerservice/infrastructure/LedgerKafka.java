package com.arman.bank.ledgerservice.infrastructure;

import org.apache.kafka.clients.consumer.*;
import org.apache.kafka.clients.producer.*;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.errors.WakeupException;
import org.apache.kafka.common.serialization.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Consumer;

/** Service-owned transport. One consumer thread handles each partition prefix serially. */
public final class LedgerKafka implements AutoCloseable {
    private final PostgresLedgerMessages messages;
    private final Runnable confirmation;
    private final Observer observer;
    interface Observer {
        Observer NOOP = new Observer() {};
        default void afterHandle(String topic, int partition, long offset, String hash) {}
        default void afterPublishAck(String topic, int partition, long offset, String hash) {}
        default void afterOutboxMark(String topic, int partition, long offset, String hash) {}
    }
    private final KafkaConsumer<String, byte[]> consumer;
    private final KafkaProducer<String, byte[]> producer;
    private final ExecutorService workers = Executors.newFixedThreadPool(2);
    private volatile boolean running = true;
    private boolean started;
    private boolean closed;

    public LedgerKafka(Map<String, String> env, PostgresLedgerMessages messages, Runnable confirmation) {
        this(env, messages, confirmation, Observer.NOOP);
    }
    LedgerKafka(Map<String, String> env, PostgresLedgerMessages messages, Runnable confirmation, Observer observer) {
        this.messages = messages; this.confirmation = confirmation;
        this.observer = Objects.requireNonNull(observer);
        var properties = properties(env);
        var consumerProperties = new Properties(); consumerProperties.putAll(properties);
        consumerProperties.put("group.id", "ledger-transfer-v1");
        consumerProperties.put("enable.auto.commit", "false");
        consumerProperties.put("auto.offset.reset", "earliest");
        consumerProperties.put("max.poll.records", "1");
        consumerProperties.put("allow.auto.create.topics", "false");
        consumerProperties.put("key.deserializer", StringDeserializer.class.getName());
        consumerProperties.put("value.deserializer", ByteArrayDeserializer.class.getName());
        var producerProperties = new Properties(); producerProperties.putAll(properties);
        producerProperties.put("key.serializer", StringSerializer.class.getName());
        producerProperties.put("value.serializer", ByteArraySerializer.class.getName());
        producerProperties.put("enable.idempotence", "true"); producerProperties.put("acks", "all");
        producerProperties.put("max.in.flight.requests.per.connection", "5");
        producerProperties.put("request.timeout.ms", "10000");
        producerProperties.put("delivery.timeout.ms", "30000");
        producerProperties.put("max.block.ms", "10000");
        consumer = new KafkaConsumer<>(consumerProperties);
        KafkaProducer<String, byte[]> created;
        try { created = new KafkaProducer<>(producerProperties); }
        catch (RuntimeException failure) { consumer.close(Duration.ofSeconds(5)); workers.shutdownNow(); throw failure; }
        producer = created;
    }

    public static boolean enabled(Map<String, String> env) {
        String flag = env.getOrDefault("LEDGER_KAFKA_ENABLED", "false");
        if (!flag.equals("true") && !flag.equals("false")) throw new IllegalArgumentException("Invalid LEDGER_KAFKA_ENABLED");
        return Boolean.parseBoolean(flag);
    }

    public static Properties properties(Map<String, String> env) {
        var properties = new Properties();
        properties.put("bootstrap.servers", required(env, "KAFKA_BOOTSTRAP_SERVERS"));
        properties.put("security.protocol", "SSL");
        properties.put("ssl.truststore.type", "PKCS12"); properties.put("ssl.keystore.type", "PKCS12");
        properties.put("ssl.endpoint.identification.algorithm", "https");
        properties.put("ssl.truststore.location", required(env, "KAFKA_SSL_TRUSTSTORE_LOCATION"));
        properties.put("ssl.truststore.password", required(env, "KAFKA_SSL_TRUSTSTORE_PASSWORD"));
        properties.put("ssl.keystore.location", required(env, "KAFKA_SSL_KEYSTORE_LOCATION"));
        properties.put("ssl.keystore.password", required(env, "KAFKA_SSL_KEYSTORE_PASSWORD"));
        properties.put("ssl.key.password", required(env, "KAFKA_SSL_KEY_PASSWORD"));
        return properties;
    }
    private static String required(Map<String, String> env, String name) {
        String value = env.get(name);
        if (value == null || value.isBlank()) throw new IllegalArgumentException("Missing " + name);
        return value;
    }

    public synchronized void start() {
        if (started || closed) throw new IllegalStateException("Kafka worker already started or closed");
        started = true; workers.submit(this::consume); workers.submit(this::relay);
    }
    private void consume() {
        try {
            consumer.subscribe(List.of(LedgerMessage.COMMAND_TOPIC));
            while (running) {
                try {
                    for (var record : consumer.poll(Duration.ofSeconds(1))) {
                        // DB handling is synchronous. No later offset advances past an unfinished record.
                        try { messages.handle(record.topic(), record.partition(), record.offset(), record.key(), record.value()); }
                        catch (RuntimeException unavailable) {
                            consumer.seek(new TopicPartition(record.topic(), record.partition()), record.offset());
                            pause(); continue;
                        }
                        observer.afterHandle(record.topic(), record.partition(), record.offset(), LedgerMessage.hash(record.value()));
                        consumer.commitSync(Map.of(new TopicPartition(record.topic(), record.partition()),
                            new OffsetAndMetadata(record.offset() + 1)), Duration.ofSeconds(5));
                    }
                } catch (WakeupException wakeup) { if (running) throw wakeup; }
                catch (RuntimeException unavailable) {
                    // A failed commit/rebalance may redeliver a handled record. Inbox deduplication is authoritative.
                    System.err.println("ledger Kafka consumer unavailable"); pause();
                }
            }
        } finally { consumer.close(Duration.ofSeconds(5)); }
    }

    private void relay() {
        while (running) {
            try {
                var delivery = messages.claim();
                if (delivery.isEmpty()) { pause(); continue; }
                RecordMetadata[] published = new RecordMetadata[1];
                relayOne(messages, confirmation, delivery.get(), value -> {
                    try {
                        var metadata = producer.send(new ProducerRecord<>(LedgerMessage.RESULT_TOPIC, value.key(), value.bytes())).get(35, TimeUnit.SECONDS);
                        published[0] = metadata;
                        observer.afterPublishAck(metadata.topic(), metadata.partition(), metadata.offset(), LedgerMessage.hash(value.bytes()));
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt(); throw new IllegalStateException("PUBLISH_INTERRUPTED");
                    } catch (ExecutionException | TimeoutException unavailable) { throw new IllegalStateException("PUBLISH_UNCERTAIN"); }
                }, () -> {
                    var metadata = published[0];
                    observer.afterOutboxMark(metadata.topic(), metadata.partition(), metadata.offset(), LedgerMessage.hash(delivery.get().bytes()));
                });
            } catch (RuntimeException unavailable) { System.err.println("ledger Kafka result relay unavailable"); pause(); }
        }
    }

    /** The confirmation is deliberately re-run for every publish, including locally committed/replayed results. */
    public static void relayOne(PostgresLedgerMessages messages, Runnable confirmation,
            PostgresLedgerMessages.Delivery delivery, Consumer<PostgresLedgerMessages.Delivery> publish) {
        relayOne(messages, confirmation, delivery, publish, () -> {});
    }
    private static void relayOne(PostgresLedgerMessages messages, Runnable confirmation,
            PostgresLedgerMessages.Delivery delivery, Consumer<PostgresLedgerMessages.Delivery> publish, Runnable afterMark) {
        try { confirmation.run(); publish.accept(delivery); messages.acknowledge(delivery); afterMark.run(); }
        catch (RuntimeException unavailable) { messages.retry(delivery); throw unavailable; }
    }
    private void pause() {
        try { Thread.sleep(1000); }
        catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); running = false; }
    }
    @Override public synchronized void close() {
        if (closed) return;
        closed = true;
        running = false;
        if (started) consumer.wakeup();
        else consumer.close(Duration.ofSeconds(5));
        workers.shutdown();
        try { if (!workers.awaitTermination(45, TimeUnit.SECONDS)) workers.shutdownNow(); }
        catch (InterruptedException interrupted) { workers.shutdownNow(); Thread.currentThread().interrupt(); }
        producer.close(Duration.ofSeconds(5));
    }
}
