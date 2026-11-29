package com.arman.bank.runtime.rpc;

import io.grpc.netty.shaded.io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.shaded.io.netty.handler.ssl.ClientAuth;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslContext;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslContextBuilder;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslProvider;
import java.nio.file.Files;
import java.security.KeyStore;
import java.util.Arrays;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.TrustManagerFactory;

final class RpcTls {
    private RpcTls() {}
    static SslContext server(RpcConfiguration config) throws Exception {
        return GrpcSslContexts.configure(SslContextBuilder.forServer(keys(config)), SslProvider.JDK)
            .trustManager(trust(config)).clientAuth(ClientAuth.REQUIRE).build();
    }
    static SslContext client(RpcConfiguration config) throws Exception {
        // Netty's gRPC TLS negotiator enables HTTPS endpoint identification using
        // the configured channel authority; no overrideAuthority/trust-all path.
        return GrpcSslContexts.configure(SslContextBuilder.forClient(), SslProvider.JDK)
            .keyManager(keys(config)).trustManager(trust(config)).build();
    }
    private static KeyManagerFactory keys(RpcConfiguration config) throws Exception {
        char[] password = config.keystorePassword(), keyPassword = config.keyPassword();
        try {
            KeyStore store = KeyStore.getInstance("PKCS12");
            try (var input = Files.newInputStream(config.keystore())) { store.load(input, password); }
            var factory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            factory.init(store, keyPassword); return factory;
        } finally { Arrays.fill(password, '\0'); Arrays.fill(keyPassword, '\0'); }
    }
    private static TrustManagerFactory trust(RpcConfiguration config) throws Exception {
        char[] password = config.truststorePassword();
        try {
            KeyStore store = KeyStore.getInstance("PKCS12");
            try (var input = Files.newInputStream(config.truststore())) { store.load(input, password); }
            var factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            factory.init(store); return factory;
        } finally { Arrays.fill(password, '\0'); }
    }
}
