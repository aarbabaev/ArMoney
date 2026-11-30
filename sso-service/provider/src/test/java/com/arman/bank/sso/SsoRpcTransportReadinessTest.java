package com.arman.bank.sso;

import com.arman.bank.runtime.rpc.*;
import io.grpc.*;
import io.grpc.health.v1.HealthGrpc;
import io.grpc.netty.shaded.io.grpc.netty.*;
import io.grpc.netty.shaded.io.netty.handler.ssl.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import javax.net.ssl.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import static org.junit.jupiter.api.Assertions.*;

final class SsoRpcTransportReadinessTest {
    @TempDir Path directory;
    static final String PASSWORD="synthetic-transport-password";
    @Test void onlyReadyStateOnTheSameLiveChannelIsReady(){
        assertTrue(SsoRpcResources.transportReady(null));
        for(var state:ConnectivityState.values()){
            var channel=new StateChannel(state);
            assertEquals(state==ConnectivityState.READY,SsoRpcResources.transportReady(channel));
            assertTrue(channel.requested);assertEquals(1,channel.stateCalls);assertEquals(0,channel.calls);
        }
        var channel=new StateChannel(ConnectivityState.READY);channel.shutdown=true;
        assertFalse(SsoRpcResources.transportReady(channel));assertEquals(0,channel.stateCalls);
        channel=new StateChannel(ConnectivityState.READY);channel.terminated=true;
        assertFalse(SsoRpcResources.transportReady(channel));assertEquals(0,channel.stateCalls);
        channel=new StateChannel(ConnectivityState.READY);channel.failure=true;
        assertFalse(SsoRpcResources.transportReady(channel));assertEquals(0,channel.calls);
    }
    @Test void realMutualTlsSameChannelBecomesUnreadyAndRecoversAfterServerRestart()throws Exception{
        certificates();int port;
        try(var socket=new java.net.ServerSocket(0,0,InetAddress.getLoopbackAddress())){port=socket.getLocalPort();}
        Server server=start(port);
        try(var channels=channel("localhost",port,"client")){
            var original=channels.channel();await(()->SsoRpcResources.transportReady(original));
            server.shutdownNow();assertTrue(server.awaitTermination(5,TimeUnit.SECONDS));
            await(()->!SsoRpcResources.transportReady(original));
            server=start(port);
            await(()->SsoRpcResources.transportReady(original));assertSame(original,channels.channel());
        }finally{server.shutdownNow();assertTrue(server.awaitTermination(5,TimeUnit.SECONDS));}
    }
    @Test void wrongHostnameAndUntrustedClientNeverBecomeReady()throws Exception{
        certificates();Server server=start(0);
        try(var wrongHost=channel("127.0.0.1",server.getPort(),"client");var untrusted=channel("localhost",server.getPort(),"foreign")){
            long end=System.nanoTime()+TimeUnit.SECONDS.toNanos(3);
            do{assertFalse(SsoRpcResources.transportReady(wrongHost.channel()));assertFalse(SsoRpcResources.transportReady(untrusted.channel()));Thread.sleep(20);}while(System.nanoTime()<end);
        }finally{server.shutdownNow();assertTrue(server.awaitTermination(5,TimeUnit.SECONDS));}
    }
    void await(BooleanSupplier predicate)throws Exception{
        long end=System.nanoTime()+TimeUnit.SECONDS.toNanos(20);
        while(!predicate.getAsBoolean()){assertTrue(System.nanoTime()<end,"Technical channel state did not converge");Thread.sleep(20);}
    }
    RpcChannels channel(String host,int port,String role)throws Exception{
        var values=new HashMap<String,String>();values.put("INTERNAL_RPC_TRANSPORT","grpc");values.put("INTERNAL_GRPC_ENABLED","false");
        values.put("RPC_TLS_KEYSTORE_LOCATION",directory.resolve(role+".p12").toString());values.put("RPC_TLS_KEYSTORE_PASSWORD",PASSWORD);
        values.put("RPC_TLS_TRUSTSTORE_LOCATION",directory.resolve("trust.p12").toString());values.put("RPC_TLS_TRUSTSTORE_PASSWORD",PASSWORD);
        return RpcChannels.openPurpose(RpcConfiguration.fromPurpose(values),RpcEndpoint.parse(host+":"+port),Map.of(HealthGrpc.getCheckMethod().getFullMethodName(),RpcClientMethodPolicy.purpose("x-armoney-auth-status-key","synthetic-purpose-credential-1234567890",12288,12288,Duration.ofSeconds(4))));
    }
    Server start(int port)throws Exception{
        var store=store("server.p12");var keys=KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());keys.init(store,PASSWORD.toCharArray());
        var trust=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());trust.init(store("trust.p12"));
        var tls=GrpcSslContexts.configure(SslContextBuilder.forServer(keys),SslProvider.JDK).trustManager(trust).clientAuth(ClientAuth.REQUIRE).build();
        return NettyServerBuilder.forAddress(new InetSocketAddress(InetAddress.getLoopbackAddress(),port)).sslContext(tls).build().start();
    }
    KeyStore store(String name)throws Exception{var store=KeyStore.getInstance("PKCS12");try(var input=Files.newInputStream(directory.resolve(name))){store.load(input,PASSWORD.toCharArray());}return store;}
    void certificates()throws Exception{
        for(String role:List.of("server","client","foreign")){
            keytool("-genkeypair","-alias",role,"-dname","CN="+role,"-keyalg","RSA","-keysize","2048","-validity","2","-storetype","PKCS12","-keystore",directory.resolve(role+".p12").toString(),"-storepass",PASSWORD,"-keypass",PASSWORD,"-ext","SAN=dns:localhost","-ext","EKU="+(role.equals("server")?"serverAuth":"clientAuth"));
            keytool("-exportcert","-alias",role,"-keystore",directory.resolve(role+".p12").toString(),"-storepass",PASSWORD,"-file",directory.resolve(role+".cer").toString());
        }
        for(String role:List.of("server","client"))keytool("-importcert","-noprompt","-alias",role,"-file",directory.resolve(role+".cer").toString(),"-keystore",directory.resolve("trust.p12").toString(),"-storetype","PKCS12","-storepass",PASSWORD);
    }
    void keytool(String...arguments)throws Exception{
        var command=new ArrayList<String>();command.add(Path.of(System.getProperty("java.home"),"bin",System.getProperty("os.name").startsWith("Windows")?"keytool.exe":"keytool").toString());command.addAll(List.of(arguments));
        var process=new ProcessBuilder(command).redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start();
        try{assertTrue(process.waitFor(20,TimeUnit.SECONDS),"Synthetic certificate helper timed out");assertEquals(0,process.exitValue(),"Synthetic certificate helper failed");}finally{if(process.isAlive())process.destroyForcibly();}
    }
    static final class StateChannel extends ManagedChannel{
        final ConnectivityState state;boolean shutdown,terminated,failure,requested;int stateCalls,calls;
        StateChannel(ConnectivityState state){this.state=state;}
        @Override public ConnectivityState getState(boolean request){requested=request;stateCalls++;if(failure)throw new IllegalStateException("PRIVATE_CANARY");return state;}
        @Override public ManagedChannel shutdown(){shutdown=true;return this;}
        @Override public ManagedChannel shutdownNow(){shutdown=true;terminated=true;return this;}
        @Override public boolean isShutdown(){return shutdown;}
        @Override public boolean isTerminated(){return terminated;}
        @Override public boolean awaitTermination(long value,TimeUnit unit){return terminated;}
        @Override public <Q,A> ClientCall<Q,A> newCall(MethodDescriptor<Q,A> method,CallOptions options){calls++;throw new AssertionError("Business call forbidden");}
        @Override public String authority(){return "synthetic.invalid";}
    }
}
