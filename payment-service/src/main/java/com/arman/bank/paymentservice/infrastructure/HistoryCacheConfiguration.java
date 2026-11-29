package com.arman.bank.paymentservice.infrastructure;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import redis.clients.jedis.*;

/** Optional, explicit authenticated TLS configuration; disabled mode ignores Redis settings. */
public final class HistoryCacheConfiguration {
    private static final String PREFIX = "PAYMENT_HISTORY_REDIS_";
    private final Map<String, String> env;
    public final boolean enabled;
    public HistoryCacheConfiguration(Map<String, String> environment) {
        env = Map.copyOf(environment);
        String flag = env.getOrDefault("PAYMENT_HISTORY_CACHE_ENABLED", "false");
        if (!flag.equals("true") && !flag.equals("false")) throw invalid("PAYMENT_HISTORY_CACHE_ENABLED");
        enabled = flag.equals("true");
    }
    public RedisClient createClient() {
        if (!enabled) throw new IllegalStateException("History cache is disabled");
        String host = required("HOST");
        if (!host.matches("[A-Za-z0-9.-]{1,253}")) throw invalid(PREFIX + "HOST");
        int port;
        try {
            port = Integer.parseInt(env.getOrDefault(PREFIX + "PORT", "6379"));
            if (port < 1 || port > 65535) throw new NumberFormatException();
        } catch (NumberFormatException badPort) { throw invalid(PREFIX + "PORT"); }
        try {
            var ssl = SslOptions.builder().keyStoreType("PKCS12").trustStoreType("PKCS12")
                    .truststore(Path.of(required("CA_STORE_PATH")).toFile(), secret("CA_STORE_PASSWORD").toCharArray())
                    .keystore(Path.of(required("CLIENT_STORE_PATH")).toFile(), secret("CLIENT_STORE_PASSWORD").toCharArray())
                    .sslVerifyMode(SslVerifyMode.FULL).build();
            // Validate local key/trust material before serving requests, without requiring Redis availability.
            ssl.createSslContext();
            var clientConfig = DefaultJedisClientConfig.builder().user(required("USERNAME")).password(secret("PASSWORD"))
                    .connectionTimeoutMillis(100).socketTimeoutMillis(100)
                    .clientSetInfoConfig(ClientSetInfoConfig.DISABLED).serverDefaultProtocol()
                    .sslOptions(ssl).build();
            var pool = new ConnectionPoolConfig();
            pool.setMaxTotal(8);
            pool.setMaxIdle(8);
            pool.setMinIdle(0);
            pool.setMaxWait(java.time.Duration.ofMillis(10));
            pool.setBlockWhenExhausted(true);
            pool.setTestWhileIdle(false);
            pool.setTestOnBorrow(false);
            pool.setTestOnReturn(false);
            pool.setJmxEnabled(false);
            return RedisClient.builder().hostAndPort(host, port).clientConfig(clientConfig).poolConfig(pool).build();
        } catch (Exception badConfiguration) {
            // Never retain provider exceptions that could include credentials or certificate paths.
            throw new IllegalArgumentException("Invalid history cache TLS or credentials configuration");
        }
    }
    private String required(String suffix) {
        String value = env.get(PREFIX + suffix);
        if (value == null || value.isBlank()) throw invalid(PREFIX + suffix);
        return value;
    }
    private String secret(String suffix) {
        String direct = env.get(PREFIX + suffix), file = env.get(PREFIX + suffix + "_FILE");
        if (direct != null && file != null) throw invalid(PREFIX + suffix);
        if (file == null) return required(suffix);
        try {
            Path path = Path.of(file);
            if (Files.size(path) > 4096) throw invalid(PREFIX + suffix);
            String value = Files.readString(path).stripTrailing();
            if (value.isBlank()) throw invalid(PREFIX + suffix);
            return value;
        } catch (Exception invalidSecret) { throw invalid(PREFIX + suffix); }
    }
    private static IllegalArgumentException invalid(String name) {
        return new IllegalArgumentException("Missing or invalid " + name);
    }
}
