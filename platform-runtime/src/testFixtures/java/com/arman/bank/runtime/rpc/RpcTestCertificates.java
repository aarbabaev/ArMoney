package com.arman.bank.runtime.rpc;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/** Synthetic certificates for real ephemeral RPC tests; never production material. */
public final class RpcTestCertificates implements AutoCloseable {
    public static final String SERVICE_KEY = "rpc-test-service-key-01234567890123456789";
    private static final String PASSWORD = "rpc-test-only-pass";
    public static final String DISTINCT_KEY_PASSWORD = "rpc-distinct-key-fixture-pass";
    private final Path directory;

    public RpcTestCertificates() throws IOException {
        directory = Files.createTempDirectory("armoney-rpc-test-").toAbsolutePath().normalize();
        try {
            for (String name : List.of("server", "client", "stranger")) {
                keytool("-genkeypair", "-alias", name, "-keyalg", "RSA", "-keysize", "2048",
                    "-validity", "2", "-dname", "CN=" + name, "-ext", "SAN=dns:localhost",
                    "-storetype", "PKCS12", "-keystore", directory.resolve(name + ".p12").toString(),
                    "-storepass", PASSWORD, "-keypass", PASSWORD, "-noprompt");
            }
            for (String name : List.of("server", "client")) {
                keytool("-exportcert", "-alias", name, "-keystore", directory.resolve(name + ".p12").toString(),
                    "-storepass", PASSWORD, "-file", directory.resolve(name + ".cer").toString());
                keytool("-importcert", "-alias", name, "-file", directory.resolve(name + ".cer").toString(),
                    "-storetype", "PKCS12", "-keystore", directory.resolve("trust.p12").toString(),
                    "-storepass", PASSWORD, "-noprompt");
            }
            // keytool may ignore distinct PKCS12 key passwords. Use the JDK API
            // so this fixture proves an actually distinct private-key password.
            try {
                KeyStore original = KeyStore.getInstance("PKCS12");
                try (var input = Files.newInputStream(directory.resolve("client.p12"))) {
                    original.load(input, PASSWORD.toCharArray());
                }
                KeyStore distinct = KeyStore.getInstance("PKCS12");
                distinct.load(null, PASSWORD.toCharArray());
                distinct.setKeyEntry("client", original.getKey("client", PASSWORD.toCharArray()),
                    DISTINCT_KEY_PASSWORD.toCharArray(), original.getCertificateChain("client"));
                try (var output = Files.newOutputStream(directory.resolve("client-distinct.p12"))) {
                    distinct.store(output, PASSWORD.toCharArray());
                }
            } catch (java.security.GeneralSecurityException failure) {
                throw new IOException("Synthetic distinct-password RPC store generation failed");
            }
        } catch (IOException failure) {
            close(); throw failure;
        }
    }

    public RpcConfiguration config(String storeName) { return config(storeName, Map.of()); }
    public RpcConfiguration config(String storeName, Map<String, String> overrides) {
        return RpcConfiguration.from(environment(storeName, overrides));
    }
    public Map<String, String> environment(String storeName, Map<String, String> overrides) {
        String filename = switch (storeName) {
            case "server", "server.p12" -> "server.p12";
            case "client", "client.p12" -> "client.p12";
            case "client-distinct", "client-distinct.p12" -> "client-distinct.p12";
            case "untrusted", "stranger.p12" -> "stranger.p12";
            case "no-client-key", "trust.p12" -> "trust.p12";
            default -> throw new IllegalArgumentException("Unknown synthetic RPC store");
        };
        Map<String, String> environment = new HashMap<>();
        environment.put("INTERNAL_GRPC_ENABLED", "true");
        environment.put("INTERNAL_RPC_TRANSPORT", "grpc");
        environment.put("INTERNAL_GRPC_BIND_ADDRESS", "127.0.0.1");
        environment.put("INTERNAL_AUTH_KEY", SERVICE_KEY);
        environment.put("RPC_TLS_TRUSTSTORE_LOCATION", directory.resolve("trust.p12").toString());
        environment.put("RPC_TLS_TRUSTSTORE_PASSWORD", PASSWORD);
        environment.put("RPC_TLS_KEYSTORE_LOCATION", directory.resolve(filename).toString());
        environment.put("RPC_TLS_KEYSTORE_PASSWORD", PASSWORD);
        environment.put("RPC_TLS_KEY_PASSWORD", PASSWORD);
        environment.putAll(overrides);
        return environment;
    }
    public static int availablePort() throws IOException {
        try (var socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) { return socket.getLocalPort(); }
    }

    private void keytool(String... arguments) throws IOException {
        String binary = System.getProperty("os.name").startsWith("Windows") ? "keytool.exe" : "keytool";
        List<String> command = new ArrayList<>();
        command.add(Path.of(System.getProperty("java.home"), "bin", binary).toString());
        command.addAll(List.of(arguments));
        Process process = new ProcessBuilder(command).redirectErrorStream(true)
            .redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
        try {
            if (!process.waitFor(30, TimeUnit.SECONDS) || process.exitValue() != 0)
                throw new IOException("Synthetic RPC certificate generation failed");
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt(); throw new IOException("Synthetic RPC certificate generation interrupted");
        } finally { if (process.isAlive()) process.destroyForcibly(); }
    }

    @Override public void close() throws IOException {
        // walk does not follow links; every generated file is inside this new owned directory.
        if (!Files.exists(directory)) return;
        try (var paths = Files.walk(directory)) {
            for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
                if (!path.toAbsolutePath().normalize().startsWith(directory)) throw new IOException("Invalid fixture cleanup path");
                Files.deleteIfExists(path);
            }
        }
    }
    @Override public String toString() { return "RpcTestCertificates[synthetic, REDACTED]"; }
}
