package com.arman.bank.sso;

import org.junit.jupiter.api.Test;
import java.net.URLClassLoader;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.zip.ZipFile;
import static org.junit.jupiter.api.Assertions.*;

/** Actual shaded artifact discovery/construction only: no TLS, RPC or business proof. */
class ShadedGrpcDiscoveryTest {
    private static final String PREFIX="com.arman.bank.sso.privategrpc.io.grpc.";
    private static final Map<String,Set<String>> EXPECTED=Map.of(
        "NameResolverProvider",Set.of(PREFIX+"internal.DnsNameResolverProvider",PREFIX+"netty.shaded.io.grpc.netty.UdsNameResolverProvider"),
        "LoadBalancerProvider",Set.of(PREFIX+"internal.PickFirstLoadBalancerProvider",PREFIX+"protobuf.services.internal.HealthCheckingRoundRobinLoadBalancerProvider",PREFIX+"util.SecretRoundRobinLoadBalancerProvider$Provider",PREFIX+"util.OutlierDetectionLoadBalancerProvider",PREFIX+"util.RandomSubsettingLoadBalancerProvider"),
        "ManagedChannelProvider",Set.of(PREFIX+"netty.shaded.io.grpc.netty.NettyChannelProvider",PREFIX+"netty.shaded.io.grpc.netty.UdsNettyChannelProvider"),
        "ServerProvider",Set.of(PREFIX+"netty.shaded.io.grpc.netty.NettyServerProvider"));
    private static Path archive(){String property=System.getProperty("armoney.shaded.provider.jar");assertNotNull(property,"Gradle must supply the actual shadowJar");Path path=Path.of(property);assertTrue(path.isAbsolute());assertTrue(Files.isRegularFile(path,LinkOption.NOFOLLOW_LINKS));assertFalse(Files.isSymbolicLink(path));return path;}
    @Test void actualArchiveContainsExactPinnedRelocatedDiscoveryUnions()throws Exception{
        try(var zip=new ZipFile(archive().toFile())){
            var physical=new HashMap<String,Integer>();var inventories=new HashMap<String,Set<String>>();
            for(var entries=zip.entries();entries.hasMoreElements();){var entry=entries.nextElement();if(entry.isDirectory()||!entry.getName().startsWith("META-INF/services/"))continue;
                String name=entry.getName().substring("META-INF/services/".length());assertFalse(name.startsWith("io.grpc."),"Original gRPC descriptor namespace must not escape relocation");
                if(!name.startsWith(PREFIX))continue;String suffix=name.substring(PREFIX.length());assertTrue(EXPECTED.containsKey(suffix),"Unexpected private gRPC discovery descriptor");physical.merge(suffix,1,Integer::sum);
                List<String> lines;try(var input=zip.getInputStream(entry)){lines=new String(input.readAllBytes(),java.nio.charset.StandardCharsets.UTF_8).lines().map(String::strip).filter(v->!v.isEmpty()).toList();}
                assertEquals(lines.size(),new HashSet<>(lines).size(),"Duplicate service provider implementation");assertTrue(lines.stream().allMatch(v->v.startsWith(PREFIX)),"Unrelocated implementation must not escape");inventories.put(suffix,new HashSet<>(lines));
            }
            assertEquals(EXPECTED.keySet(),physical.keySet());assertTrue(physical.values().stream().allMatch(v->v==1),"Duplicate physical service descriptor");assertEquals(EXPECTED,inventories);
        }
    }
    @Test void isolatedArtifactDiscoversDnsAndPickFirstAndClosesIdleConcreteChannel()throws Exception{
        ClassLoader previous=Thread.currentThread().getContextClassLoader();
        try(var loader=new URLClassLoader(new java.net.URL[]{archive().toUri().toURL()},ClassLoader.getPlatformClassLoader())){
            Thread.currentThread().setContextClassLoader(loader);
            Class<?> registry=loader.loadClass(PREFIX+"NameResolverRegistry");assertSame(loader,registry.getClassLoader());Object names=registry.getMethod("getDefaultRegistry").invoke(null);assertEquals("dns",registry.getMethod("getDefaultScheme").invoke(names));
            Class<?> balancers=loader.loadClass(PREFIX+"LoadBalancerRegistry");Object policies=balancers.getMethod("getDefaultRegistry").invoke(null);assertNotNull(balancers.getMethod("getProvider",String.class).invoke(policies,"pick_first"));
            Class<?> type=loader.loadClass(PREFIX+"netty.shaded.io.grpc.netty.NettyChannelBuilder");Class<?> channelType=loader.loadClass(PREFIX+"ManagedChannel");Object channel=null;
            try{
                Object builder=type.getMethod("forAddress",String.class,int.class).invoke(null,"localhost",1);builder=type.getMethod("usePlaintext").invoke(builder);channel=type.getMethod("build").invoke(builder);
                // false never requests a connection. No stub, call or request exists.
                assertEquals("IDLE",((Enum<?>)channelType.getMethod("getState",boolean.class).invoke(channel,false)).name());
            }finally{
                if(channel!=null){channelType.getMethod("shutdownNow").invoke(channel);assertEquals(Boolean.TRUE,channelType.getMethod("awaitTermination",long.class,TimeUnit.class).invoke(channel,5L,TimeUnit.SECONDS));}
            }
        }finally{Thread.currentThread().setContextClassLoader(previous);}
    }
}
