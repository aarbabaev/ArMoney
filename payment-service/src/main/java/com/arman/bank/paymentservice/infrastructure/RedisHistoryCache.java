package com.arman.bank.paymentservice.infrastructure;

import java.nio.charset.StandardCharsets;
import java.util.Objects;
import redis.clients.jedis.RedisClient;
import redis.clients.jedis.params.SetParams;

/** One bounded GET/SET/DEL command per operation, without retries or Redis authority. */
public final class RedisHistoryCache implements CachedPaymentHistory.Entries, AutoCloseable {
    public static final int TTL_SECONDS = 30;
    private final RedisClient client;
    public RedisHistoryCache(RedisClient client) { this.client = Objects.requireNonNull(client); }
    @Override public byte[] get(String key) { return client.get(key.getBytes(StandardCharsets.UTF_8)); }
    @Override public void put(String key, byte[] value) {
        if (value.length > CachedPaymentHistory.MAX_ENTRY_BYTES) return;
        client.set(key.getBytes(StandardCharsets.UTF_8), value, SetParams.setParams().ex(TTL_SECONDS));
    }
    @Override public void remove(String key) { client.del(key.getBytes(StandardCharsets.UTF_8)); }
    @Override public void close() { client.close(); }
}
