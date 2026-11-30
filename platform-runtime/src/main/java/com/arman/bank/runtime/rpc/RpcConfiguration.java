package com.arman.bank.runtime.rpc;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/** Technical TLS configuration only. Never include secret material in diagnostics. */
public final class RpcConfiguration {
    private final boolean enabled, outboundEnabled;
    private final String bindAddress;
    private final int port;
    private final String serviceKey;
    private final Path truststore, keystore;
    private final String truststorePassword, keystorePassword, keyPassword;

    private RpcConfiguration(boolean enabled, boolean outboundEnabled, String bindAddress, int port, String serviceKey, Path truststore,
            String truststorePassword, Path keystore, String keystorePassword, String keyPassword) {
        this.enabled = enabled; this.outboundEnabled = outboundEnabled; this.bindAddress = bindAddress; this.port = port; this.serviceKey = serviceKey;
        this.truststore = truststore; this.truststorePassword = truststorePassword;
        this.keystore = keystore; this.keystorePassword = keystorePassword; this.keyPassword = keyPassword;
    }

    public static RpcConfiguration from(Map<String, String> environment) {
        return parse(environment, false);
    }
    /** Purpose-only listeners/channels never read or require the shared business key. */
    public static RpcConfiguration fromPurpose(Map<String, String> environment) {
        return parse(environment, true);
    }
    private static RpcConfiguration parse(Map<String, String> environment, boolean purposeOnly) {
        String enabled = environment.getOrDefault("INTERNAL_GRPC_ENABLED", "false");
        if (!enabled.equals("true") && !enabled.equals("false"))
            throw new IllegalArgumentException("INTERNAL_GRPC_ENABLED must be true or false");
        String transport = environment.getOrDefault("INTERNAL_RPC_TRANSPORT", "http");
        if (!transport.equals("http") && !transport.equals("grpc")) throw new IllegalArgumentException("Invalid INTERNAL_RPC_TRANSPORT");
        if (enabled.equals("false") && transport.equals("http")) return new RpcConfiguration(false, false, "0.0.0.0", 9090, null, null, null, null, null, null);
        String bindAddress = environment.getOrDefault("INTERNAL_GRPC_BIND_ADDRESS", "0.0.0.0");
        new RpcEndpoint(bindAddress, 9090);
        String portText = environment.getOrDefault("INTERNAL_GRPC_PORT", "9090");
        if (!portText.matches("[1-9][0-9]{0,4}")) throw new IllegalArgumentException("Invalid INTERNAL_GRPC_PORT");
        int port = Integer.parseInt(portText);
        if (port > 65535) throw new IllegalArgumentException("Invalid INTERNAL_GRPC_PORT");
        String serviceKey = purposeOnly ? null : required(environment, "INTERNAL_AUTH_KEY");
        if (!purposeOnly && (serviceKey.length() < 32 || serviceKey.length() > 256 || !serviceKey.matches("[!-~]+")))
            throw new IllegalArgumentException("Invalid INTERNAL_AUTH_KEY");
        String keystorePassword = required(environment, "RPC_TLS_KEYSTORE_PASSWORD");
        String keyPassword = environment.containsKey("RPC_TLS_KEY_PASSWORD")
            ? required(environment, "RPC_TLS_KEY_PASSWORD") : keystorePassword;
        return new RpcConfiguration(enabled.equals("true"), transport.equals("grpc"), bindAddress, port, serviceKey,
            store(environment, "RPC_TLS_TRUSTSTORE_LOCATION"), required(environment, "RPC_TLS_TRUSTSTORE_PASSWORD"),
            store(environment, "RPC_TLS_KEYSTORE_LOCATION"), keystorePassword, keyPassword);
    }

    private static String required(Map<String, String> environment, String name) {
        String value = environment.get(name);
        if (value == null || value.isBlank() || value.length() > 4096)
            throw new IllegalArgumentException("Missing or invalid " + name);
        return value;
    }

    private static Path store(Map<String, String> environment, String name) {
        Path path = Path.of(required(environment, name)).toAbsolutePath().normalize();
        if (!Files.isRegularFile(path) || !Files.isReadable(path))
            throw new IllegalArgumentException("Missing or unreadable " + name);
        return path;
    }

    public boolean enabled() { return enabled; }
    public boolean outboundEnabled() { return outboundEnabled; }
    public String bindAddress() { return bindAddress; }
    public int port() { return port; }
    String serviceKey() {
        requireEnabled();
        if (serviceKey == null) throw new IllegalStateException("Shared RPC credentials are not configured");
        return serviceKey;
    }
    Path truststore() { requireEnabled(); return truststore; }
    Path keystore() { requireEnabled(); return keystore; }
    char[] truststorePassword() { requireEnabled(); return truststorePassword.toCharArray(); }
    char[] keystorePassword() { requireEnabled(); return keystorePassword.toCharArray(); }
    char[] keyPassword() { requireEnabled(); return keyPassword.toCharArray(); }
    void requireEnabled() { if (!enabled && !outboundEnabled) throw new IllegalStateException("Private RPC is disabled"); }
    @Override public String toString() { return "RpcConfiguration[enabled=" + enabled + ", outboundEnabled=" + outboundEnabled + ", port=" + port + ", credentials=REDACTED]"; }
}
