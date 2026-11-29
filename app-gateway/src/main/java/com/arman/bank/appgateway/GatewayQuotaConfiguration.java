package com.arman.bank.appgateway;

import javax.net.ssl.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;

/** Explicit opt-in. Secret values and provider exceptions never enter diagnostics. */
final class GatewayQuotaConfiguration {
    static final String PREFIX = "GATEWAY_QUOTA_REDIS_";
    final boolean enabled;
    final String host, username, password;
    final int port;
    final SSLContext tls;
    final byte[] ownerKey;
    private GatewayQuotaConfiguration() { enabled = false; host = username = password = null; port = 0; tls = null; ownerKey = null; }
    private GatewayQuotaConfiguration(Map<String,String> env) throws Exception {
        enabled = true;
        host = required(env, PREFIX + "HOST");
        if (host.length() > 253 || !host.matches("[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?") || host.contains("..")) throw invalid();
        for (var label : host.split("\\.")) if (label.length() > 63 || label.startsWith("-") || label.endsWith("-")) throw invalid();
        String portText = required(env, PREFIX + "PORT");
        if (!portText.matches("[1-9][0-9]{0,4}")) throw invalid();
        port = Integer.parseInt(portText); if (port > 65535) throw invalid();
        username = required(env, PREFIX + "USERNAME");
        if (!username.matches("[A-Za-z0-9_-]{1,64}")) throw invalid();
        password = secret(env, PREFIX + "PASSWORD_FILE");
        if (!password.matches("[!-~]{32,256}")) throw invalid();
        String encoded = secret(env, "GATEWAY_QUOTA_OWNER_HMAC_KEY_FILE");
        ownerKey = Base64.getDecoder().decode(encoded);
        if (ownerKey.length != 32 || !Base64.getEncoder().encodeToString(ownerKey).equals(encoded)) throw invalid();
        var trust = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(Path.of(required(env, PREFIX + "TLS_TRUSTSTORE_LOCATION")))) {
            trust.load(in, secret(env, PREFIX + "TLS_TRUSTSTORE_PASSWORD_FILE").toCharArray());
        }
        var keys = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(Path.of(required(env, PREFIX + "TLS_KEYSTORE_LOCATION")))) {
            keys.load(in, secret(env, PREFIX + "TLS_KEYSTORE_PASSWORD_FILE").toCharArray());
        }
        int keyCount = 0;
        for (var aliases = keys.aliases(); aliases.hasMoreElements();) {
            var alias = aliases.nextElement();
            if (keys.isKeyEntry(alias)) {
                keyCount++;
                if (!(keys.getCertificate(alias) instanceof java.security.cert.X509Certificate certificate)) throw invalid();
                certificate.checkValidity();
            }
        }
        if (keyCount != 1 || trust.size() == 0) throw invalid();
        for (var aliases = trust.aliases(); aliases.hasMoreElements();) if (trust.isKeyEntry(aliases.nextElement())) throw invalid();
        var managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        managers.init(keys, secret(env, PREFIX + "TLS_KEY_PASSWORD_FILE").toCharArray());
        var roots = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()); roots.init(trust);
        tls = SSLContext.getInstance("TLS"); tls.init(managers.getKeyManagers(), roots.getTrustManagers(), null);
    }
    static GatewayQuotaConfiguration from(Map<String,String> env) {
        boolean enabled = flag(env, PREFIX + "ENABLED"), replicated = flag(env, "GATEWAY_REPLICATED");
        if (replicated && (!enabled || !required(env, "GATEWAY_INSTANCE_ID").matches("[A-Za-z0-9_-]{1,64}"))) throw invalid();
        if (!enabled) return new GatewayQuotaConfiguration();
        try { return new GatewayQuotaConfiguration(env); }
        catch (Exception failure) { throw invalid(); }
    }
    private static boolean flag(Map<String,String> env, String name) {
        String value = env.getOrDefault(name, "false");
        if (!value.equals("true") && !value.equals("false")) throw invalid();
        return value.equals("true");
    }
    private static String required(Map<String,String> env, String key) {
        String value = env.get(key); if (value == null || value.isBlank() || value.length() > 4096) throw invalid(); return value;
    }
    private static String secret(Map<String,String> env, String key) {
        try {
            Path path = Path.of(required(env, key));
            if (Files.size(path) > 4096) throw invalid();
            String value = Files.readString(path).stripTrailing();
            if (value.isBlank()) throw invalid(); return value;
        } catch (Exception failure) { throw invalid(); }
    }
    private static IllegalArgumentException invalid() { return new IllegalArgumentException("Invalid Gateway quota configuration"); }
    @Override public String toString() { return "GatewayQuotaConfiguration[enabled=" + enabled + ", credentials=REDACTED]"; }
}
