package com.arman.bank.paymentservice;

import com.arman.bank.paymentservice.infrastructure.HistoryCacheConfiguration;
import com.arman.bank.paymentservice.infrastructure.RedisHistoryCache;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import redis.clients.jedis.RedisClient;

/** Disposable cache transport proof only: no database, identity or money APIs. */
public final class HistoryCacheOperationalProbe {
    private static final Path CONFIG = Path.of("/credentials/probe.properties");
    private static final String PREFIX = "PAYMENT_HISTORY_REDIS_";
    private static final String KEY = "armoney:payment-history:v1:synthetic-java-opaque";
    private static final Set<String> KEYS = Set.of("password", "storePassword", "client", "trust", "wrongTrust", "stranger", "emptyClient");

    public static void main(String[] args) {
        try {
            check(args.length == 0);
            check("1000".equals(Files.getAttribute(CONFIG, "unix:uid").toString()));
            privateFile(CONFIG);
            var properties = new Properties();
            try (var reader = Files.newBufferedReader(CONFIG)) { properties.load(reader); }
            check(properties.stringPropertyNames().equals(KEYS));
            var paths = new HashMap<String, String>();
            for (String key : KEYS) {
                Path path = Path.of(properties.getProperty(key));
                check(path.getParent().equals(CONFIG.getParent()));
                privateFile(path);
                paths.put(key, path.toString());
            }
            Map<String, String> env = configuration(paths);
            try (RedisClient client = new HistoryCacheConfiguration(env).createClient()) {
                RedisHistoryCache cache = new RedisHistoryCache(client);
                check("PONG".equals(client.ping()));
                byte[] value = "opaque-java-fixture".getBytes(StandardCharsets.UTF_8);
                cache.put(KEY, value);
                check(java.util.Arrays.equals(value, cache.get(KEY)));
                denied(() -> client.get("forbidden:synthetic-java"));
                denied(client::flushAll);
                // Production ACL deliberately denies PTTL, so verify rejection rather than broaden it.
                denied(() -> client.pttl(KEY));
                Thread.sleep(31_000);
                check(cache.get(KEY) == null);
                cache.put(KEY, value);
                cache.remove(KEY);
                check(cache.get(KEY) == null);
                cache.put("armoney:payment-history:v1:synthetic-opaque:restart", value);
            }
            negative(env, "HOST", "invalid.synthetic");
            negative(env, "CA_STORE_PATH", paths.get("wrongTrust"));
            negative(env, "CLIENT_STORE_PATH", paths.get("stranger"));
            negative(env, "CLIENT_STORE_PATH", paths.get("emptyClient"));
            var wrongPassword = new HashMap<>(env);
            wrongPassword.remove(PREFIX + "PASSWORD_FILE");
            wrongPassword.put(PREFIX + "PASSWORD", "synthetic-wrong-password");
            fails(wrongPassword);
            System.out.println("{\"java_jedis_transport\":true,\"java_adapter_set_get_del\":true,\"java_ttl_30_expiry\":true,\"java_tls_negative_cases\":4,\"java_acl_denials\":true,\"java_wrong_password_denied\":true}");
        } catch (Throwable failure) {
            // Provider exceptions can include material paths or authentication details.
            System.err.println("History cache Java operational proof failed");
            System.exit(1);
        }
    }

    private static void privateFile(Path path) throws Exception {
        check(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS));
        check(Files.size(path) > 0 && Files.size(path) <= 65_536);
        check(Files.getPosixFilePermissions(path).equals(PosixFilePermissions.fromString("rw-------")));
        check("1000".equals(Files.getAttribute(path, "unix:uid").toString()));
    }

    private static Map<String, String> configuration(Map<String, String> paths) {
        var env = new HashMap<String, String>();
        env.put("PAYMENT_HISTORY_CACHE_ENABLED", "true");
        env.put(PREFIX + "HOST", "history-cache");
        env.put(PREFIX + "USERNAME", "payment-history");
        env.put(PREFIX + "PASSWORD_FILE", paths.get("password"));
        env.put(PREFIX + "CA_STORE_PATH", paths.get("trust"));
        env.put(PREFIX + "CLIENT_STORE_PATH", paths.get("client"));
        env.put(PREFIX + "CA_STORE_PASSWORD_FILE", paths.get("storePassword"));
        env.put(PREFIX + "CLIENT_STORE_PASSWORD_FILE", paths.get("storePassword"));
        return env;
    }

    private static void negative(Map<String, String> env, String key, String value) {
        var changed = new HashMap<>(env);
        changed.put(PREFIX + key, value);
        fails(changed);
    }

    private static void fails(Map<String, String> env) {
        boolean failed = false;
        try (RedisClient client = new HistoryCacheConfiguration(env).createClient()) { client.ping(); }
        catch (RuntimeException expected) { failed = true; }
        check(failed);
    }

    private static void denied(Runnable operation) {
        boolean denied = false;
        try { operation.run(); }
        catch (RuntimeException expected) {
            denied = expected.getMessage() != null && expected.getMessage().startsWith("NOPERM");
        }
        check(denied);
    }

    private static void check(boolean condition) {
        if (!condition) throw new IllegalStateException("Operational assertion failed");
    }
}
