package com.arman.bank.sso.acceptance;

import javax.net.ssl.*;
import java.net.*;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.*;

/** Actual JSSE handshake against the packaged listener; no configurable destinations. */
public final class PackagedTlsProbeMain {
    enum Mode { TRUSTED, MISSING_CLIENT_CERT, UNTRUSTED_CLIENT_CERT, WRONG_HOSTNAME }
    record Settings(Mode mode, String trustPassword, String keyPassword) {
        @Override public String toString() { return "PackagedTlsSettings[REDACTED]"; }
    }
    static void require(boolean condition) { if (!condition) throw refused(); }
    static IllegalArgumentException refused() { return new IllegalArgumentException("Packaged TLS probe refused"); }
    static Settings parse(Properties properties) {
        require(properties.stringPropertyNames().equals(Set.of("mode", "trust_password", "key_password")));
        Mode mode = Mode.valueOf(properties.getProperty("mode"));
        for (String key : List.of("trust_password", "key_password"))
            require(properties.getProperty(key).matches("[0-9a-f]{64}"));
        return new Settings(mode, properties.getProperty("trust_password"), properties.getProperty("key_password"));
    }
    static void privateFile(Path file) throws Exception {
        require(!Files.isSymbolicLink(file) && Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)
            && Files.size(file) > 0 && Files.size(file) <= 65536
            && Files.getPosixFilePermissions(file).equals(PosixFilePermissions.fromString("rw-------"))
            && Files.getOwner(file).equals(Files.getOwner(file.getParent())));
    }
    static Settings load(String[] args, Map<String,String> environment) throws Exception {
        require(args.length == 1 && args[0].equals("/run/armoney-rpc/packaged-tls.properties")
            && "true".equals(environment.get("CI")) && "true".equals(environment.get("ARMONEY_DISPOSABLE_CI")));
        Path file = Path.of(args[0]);
        require(file.getParent().toRealPath().equals(file.getParent()));
        privateFile(file);
        Properties properties = new Properties() {
            @Override public synchronized Object put(Object key, Object value) {
                require(!containsKey(key)); return super.put(key, value);
            }
        };
        try (var reader = Files.newBufferedReader(file)) { properties.load(reader); }
        return parse(properties);
    }
    static KeyStore store(Path path, String password) throws Exception {
        privateFile(path);
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (var input = Files.newInputStream(path)) { store.load(input, password.toCharArray()); }
        return store;
    }
    static SSLContext context(Settings settings) throws Exception {
        KeyStore trust = store(Path.of("/run/armoney-rpc/trust.p12"), settings.trustPassword());
        var trustFactory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trustFactory.init(trust);
        KeyManager[] managers = new KeyManager[0];
        if (settings.mode() != Mode.MISSING_CLIENT_CERT) {
            KeyStore keys = store(Path.of("/run/armoney-rpc/key.p12"), settings.keyPassword());
            var leaf = (X509Certificate) keys.getCertificate("fixture-key");
            require(leaf != null); leaf.checkValidity();
            require(leaf.getExtendedKeyUsage() != null && leaf.getExtendedKeyUsage().contains("1.3.6.1.5.5.7.3.2"));
            if (settings.mode() == Mode.UNTRUSTED_CLIENT_CERT) {
                // Reject a mislabeled negative fixture before opening any socket.
                var chain = keys.getCertificateChain("fixture-key"); require(chain != null && chain.length > 0);
                for (var aliases = trust.aliases(); aliases.hasMoreElements();) {
                    var authority = trust.getCertificate(aliases.nextElement());
                    for (var cert : chain) require(!cert.equals(authority));
                    boolean signed = false;
                    try { leaf.verify(authority.getPublicKey()); signed = true; }
                    catch (java.security.GeneralSecurityException expected) { /* distinct synthetic issuer */ }
                    require(!signed);
                }
            }
            var keyFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            keyFactory.init(keys, settings.keyPassword().toCharArray()); managers = keyFactory.getKeyManagers();
        }
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(managers, trustFactory.getTrustManagers(), null);
        return context;
    }
    static SSLParameters parameters(Mode mode) {
        var parameters = new SSLParameters();
        // TLS 1.2 completes client authentication within the handshake, avoiding
        // TLS 1.3's deferred server alert being mistaken for accepted client auth.
        parameters.setProtocols(new String[]{"TLSv1.2"});
        parameters.setApplicationProtocols(new String[]{"h2"});
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        parameters.setServerNames(List.of(new SNIHostName(mode == Mode.WRONG_HOSTNAME ? "fixture.invalid" : "sso-service")));
        return parameters;
    }
    static String probe(Settings settings) throws Exception {
        SSLContext context = context(settings); // Configuration failures never count as rejection.
        try (var connected = new Socket()) {
            connected.connect(new InetSocketAddress("sso-service", 9090), 4000);
            String hostname = settings.mode() == Mode.WRONG_HOSTNAME ? "fixture.invalid" : "sso-service";
            try (var socket = (SSLSocket) context.getSocketFactory().createSocket(connected, hostname, 9090, true)) {
                socket.setSoTimeout(4000); socket.setSSLParameters(parameters(settings.mode()));
                try { socket.startHandshake(); }
                catch (SSLHandshakeException rejected) {
                    require(settings.mode() != Mode.TRUSTED); return "rejected";
                }
                require(settings.mode() == Mode.TRUSTED && socket.getApplicationProtocol().equals("h2"));
                return "accepted";
            }
        }
    }
    static String receipt(Mode mode, String status) {
        require(status.equals(mode == Mode.TRUSTED ? "accepted" : "rejected"));
        return "{\"phase\":\"packaged_tls\",\"mode\":\"" + mode.name() + "\",\"status\":\"" + status + "\"}";
    }
    public static void main(String[] args) {
        int result = 1;
        try {
            Settings settings = load(args, System.getenv());
            System.out.println(receipt(settings.mode(), probe(settings))); result = 0;
        } catch (Exception unavailable) {
            System.out.println("{\"phase\":\"packaged_tls\",\"status\":\"not_verified\"}");
        }
        System.exit(result);
    }
}
