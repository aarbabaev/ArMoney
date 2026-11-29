package com.arman.bank.sso.acceptance;

import com.arman.bank.runtime.rpc.*;
import io.grpc.*;
import io.grpc.health.v1.*;
import io.grpc.netty.shaded.io.grpc.netty.NettyChannelBuilder;
import io.grpc.netty.shaded.io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslContextBuilder;
import io.grpc.stub.MetadataUtils;
import java.net.*;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.*;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.*;

/** Technical loopback proof only; no realm, database, token or business service exists here. */
public final class FixturePkiProof {
    private static String stage="FILES";
    private static void require(boolean valid){if(!valid)throw DriverSettings.refused();}
    private static KeyStore load(Path file,String password)throws Exception{require(Files.getPosixFilePermissions(file).equals(PosixFilePermissions.fromString("rw-------")));
        var store=KeyStore.getInstance("PKCS12");try(var input=Files.newInputStream(file)){store.load(input,password.toCharArray());}return store;}
    static void verify(Path config)throws Exception{
        Path root=config.getParent();require(root.toRealPath().equals(root)&&Files.getPosixFilePermissions(root).equals(PosixFilePermissions.fromString("rwx------")));
        var properties=new Properties();try(var input=Files.newBufferedReader(config)){properties.load(input);}
        var ca=load(root.resolve("ca.p12"),properties.getProperty("ca_password"));var issuer=(X509Certificate)ca.getCertificate("fixture-ca");issuer.checkValidity();
        Set<String> publicKeys=new HashSet<>();
        stage="CERTIFICATES";
        for(String role:FixtureKeyStores.ROLES){
            var keys=load(root.resolve(role+"-key.p12"),properties.getProperty(role+".store_password"));
            var trust=load(root.resolve(role+"-trust.p12"),properties.getProperty(role+".trust_password"));
            require(keys.isKeyEntry("fixture-key")&&keys.isCertificateEntry("fixture-ca")&&trust.size()==1&&trust.isCertificateEntry("fixture-ca")&&!trust.isKeyEntry("fixture-ca"));
            var leaf=(X509Certificate)keys.getCertificate("fixture-key");leaf.checkValidity();leaf.verify(issuer.getPublicKey());
            require(publicKeys.add(Base64.getEncoder().encodeToString(leaf.getPublicKey().getEncoded())));
            String dns=role.equals("edge")?"fixture.local":role;
            require(leaf.getSubjectAlternativeNames().stream().anyMatch(value->Integer.valueOf(2).equals(value.getFirst())&&dns.equals(value.get(1))));
            require(leaf.getExtendedKeyUsage().containsAll(List.of("1.3.6.1.5.5.7.3.1","1.3.6.1.5.5.7.3.2")));
        }
        int port;try(var socket=new java.net.ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))){port=socket.getLocalPort();}
        Map<String,String> environment=new HashMap<>();
        environment.put("INTERNAL_GRPC_ENABLED","true");environment.put("INTERNAL_RPC_TRANSPORT","grpc");environment.put("INTERNAL_GRPC_BIND_ADDRESS","127.0.0.1");environment.put("INTERNAL_GRPC_PORT",Integer.toString(port));
        environment.put("RPC_TLS_TRUSTSTORE_LOCATION",root.resolve("sso-service-trust.p12").toString());environment.put("RPC_TLS_KEYSTORE_LOCATION",root.resolve("sso-service-key.p12").toString());
        environment.put("RPC_TLS_TRUSTSTORE_PASSWORD",properties.getProperty("sso-service.trust_password"));environment.put("RPC_TLS_KEYSTORE_PASSWORD",properties.getProperty("sso-service.store_password"));
        // Deliberate absence exercises the actual shared store/key-entry fallback.
        require(!environment.containsKey("RPC_TLS_KEY_PASSWORD"));
        String credential="synthetic-pki-health-purpose-key-1234567890";
        var policy=RpcMethodPolicy.purpose("x-armoney-auth-status-key",Map.of("technical-fixture",List.of(credential)),12288,12288,Duration.ofSeconds(4));
        stage="SERVER";
        try(var server=RpcServerHost.start(RpcConfiguration.fromPurpose(environment),()->true,List.of(),Map.of(HealthGrpc.getCheckMethod().getFullMethodName(),policy))){
            var keys=KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());keys.init(load(root.resolve("rpc-probe-key.p12"),properties.getProperty("rpc-probe.store_password")),properties.getProperty("rpc-probe.store_password").toCharArray());
            var trust=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());trust.init(load(root.resolve("rpc-probe-trust.p12"),properties.getProperty("rpc-probe.trust_password")));
            stage="CHANNEL";
            var tls=GrpcSslContexts.forClient().keyManager(keys).trustManager(trust).build();
            var channel=NettyChannelBuilder.forAddress("127.0.0.1",server.port()).overrideAuthority("sso-service").sslContext(tls).disableRetry().build();
            try{
                var metadata=new Metadata();metadata.put(Metadata.Key.of("x-armoney-auth-status-key",Metadata.ASCII_STRING_MARSHALLER),credential);
                var stub=HealthGrpc.newBlockingStub(channel).withInterceptors(MetadataUtils.newAttachHeadersInterceptor(metadata)).withDeadlineAfter(4,TimeUnit.SECONDS);
                stage="HEALTH";
                require(stub.check(HealthCheckRequest.getDefaultInstance()).getStatus()==HealthCheckResponse.ServingStatus.SERVING);
            }finally{channel.shutdownNow();require(channel.awaitTermination(5,TimeUnit.SECONDS));}
        }
        stage="RUNTIME_COPY";
        Path runtime=root.resolve("runtime-copy");Files.createDirectory(runtime);Files.setPosixFilePermissions(runtime,PosixFilePermissions.fromString("rwx------"));
        for(String file:List.of("sso-service-key.p12","sso-service-trust.p12","rpc-probe-key.p12","rpc-probe-trust.p12","ca.crt"))Files.copy(root.resolve(file),runtime.resolve(file));
        require(!Files.exists(runtime.resolve("ca.p12"))&&!Files.exists(runtime.resolve(".pki.properties")));
    }
    public static void main(String[] args){int result=1;try{require(args.length==1);verify(Path.of(args[0]));System.out.println("PASS: SYNTHETIC_PKI_PERMISSIONS_SAN_EKU_TRUST_FALLBACK_MUTUAL_TLS_NO_CA_PRIVATE_COPY");result=0;}
        catch(Exception failed){String category=failed instanceof io.grpc.StatusRuntimeException?"GRPC_"+io.grpc.Status.fromThrowable(failed).getCode().name():failed instanceof java.io.IOException?"IO":failed instanceof java.security.GeneralSecurityException?"CRYPTO":"CONTRACT";System.out.println("FAIL: SYNTHETIC_PKI_"+stage+"_"+category);}System.exit(result);}
}
