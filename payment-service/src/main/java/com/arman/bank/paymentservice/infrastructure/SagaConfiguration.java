package com.arman.bank.paymentservice.infrastructure;

import java.util.*;
import java.nio.file.*;

/** TLS only. Admission and recovery switches deliberately have distinct lifetimes. */
public final class SagaConfiguration {
    public final boolean admission;
    public final boolean configured;
    public final boolean recoveryFenced;
    private final Properties properties = new Properties();
    public SagaConfiguration(Map<String,String> env) {
        String fence=env.getOrDefault("PAYMENT_SAGA_RECOVERY_FENCED","false");
        if(!Set.of("true","false").contains(fence)) throw new IllegalArgumentException("Invalid PAYMENT_SAGA_RECOVERY_FENCED");
        recoveryFenced=Boolean.parseBoolean(fence);
        String enabled=env.getOrDefault("PAYMENT_KAFKA_SAGA_ENABLED","false");
        if(!Set.of("true","false").contains(enabled)) throw new IllegalArgumentException("Invalid PAYMENT_KAFKA_SAGA_ENABLED");
        admission=Boolean.parseBoolean(enabled);
        configured=env.containsKey("KAFKA_BOOTSTRAP_SERVERS");
        if(admission && !configured && !recoveryFenced) throw new IllegalArgumentException("Kafka admission requires transport");
        if(!configured) return;
        properties.setProperty("bootstrap.servers",required(env,"KAFKA_BOOTSTRAP_SERVERS"));
        properties.setProperty("security.protocol","SSL");
        properties.setProperty("ssl.endpoint.identification.algorithm","https");
        properties.setProperty("ssl.truststore.type","PKCS12"); properties.setProperty("ssl.keystore.type","PKCS12");
        path(env,"KAFKA_SSL_TRUSTSTORE_LOCATION","ssl.truststore.location");
        path(env,"KAFKA_SSL_KEYSTORE_LOCATION","ssl.keystore.location");
        properties.setProperty("ssl.truststore.password",required(env,"KAFKA_SSL_TRUSTSTORE_PASSWORD"));
        properties.setProperty("ssl.keystore.password",required(env,"KAFKA_SSL_KEYSTORE_PASSWORD"));
        properties.setProperty("ssl.key.password",required(env,"KAFKA_SSL_KEY_PASSWORD"));
    }
    private void path(Map<String,String> env,String name,String property) {
        String value=required(env,name); if(!Files.isRegularFile(Path.of(value))) throw new IllegalArgumentException("Missing Kafka TLS file: "+name);
        properties.setProperty(property,value);
    }
    private static String required(Map<String,String> env,String name) {
        var value=env.get(name); if(value==null||value.isBlank()) throw new IllegalArgumentException("Missing Kafka setting: "+name); return value;
    }
    public Properties producer() {
        Properties p=new Properties(); p.putAll(properties);
        p.setProperty("key.serializer","org.apache.kafka.common.serialization.StringSerializer");
        p.setProperty("value.serializer","org.apache.kafka.common.serialization.ByteArraySerializer");
        p.setProperty("enable.idempotence","true"); p.setProperty("acks","all"); p.setProperty("retries","2147483647");
        p.setProperty("max.in.flight.requests.per.connection","5"); p.setProperty("max.block.ms","6000");
        p.setProperty("request.timeout.ms","5000"); p.setProperty("delivery.timeout.ms","6000"); p.setProperty("linger.ms","0");
        p.setProperty("max.request.size","20000"); p.setProperty("buffer.memory","1048576");
        return p;
    }
    public Properties consumer() {
        Properties p=new Properties(); p.putAll(properties);
        p.setProperty("key.deserializer","org.apache.kafka.common.serialization.StringDeserializer");
        p.setProperty("value.deserializer","org.apache.kafka.common.serialization.ByteArrayDeserializer");
        p.setProperty("group.id","payment-ledger-result-v1"); p.setProperty("enable.auto.commit","false");
        p.setProperty("auto.offset.reset","earliest"); p.setProperty("max.poll.records","1");
        p.setProperty("max.partition.fetch.bytes","65536"); p.setProperty("fetch.max.bytes","65536");
        p.setProperty("default.api.timeout.ms","6000"); p.setProperty("request.timeout.ms","6000");
        return p;
    }
}
