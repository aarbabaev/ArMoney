package com.arman.bank.sso.acceptance;

import com.arman.bank.rpc.sso.v1.*;
import com.arman.bank.runtime.rpc.*;
import io.grpc.*;
import io.grpc.health.v1.*;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

/** Fixed private targets and enum-only receipts. Never prints exceptions or remote messages. */
public final class RpcAcceptanceMain {
    private static void require(boolean condition){if(!condition)throw DriverSettings.refused();}
    private static void rejected(Runnable operation,Status.Code expected){
        try{operation.run();throw DriverSettings.refused();}catch(StatusRuntimeException actual){require(actual.getStatus().getCode()==expected);}
    }
    static int probe(DriverSettings settings)throws Exception{
        int cases=0;
        try(var channel=RpcPeer.openSso(settings,settings.get("AUTH_TO_SSO_STATUS_KEY"))){
            var health=RpcCalls.boundedPurpose(HealthGrpc.newBlockingStub(channel.channel()),Duration.ofSeconds(4));
            require(health.check(HealthCheckRequest.newBuilder().setService(SsoObservationsRpcGrpc.SERVICE_NAME).build()).getStatus()==HealthCheckResponse.ServingStatus.SERVING);cases++;
            var stub=RpcCalls.boundedPurpose(SsoObservationsRpcGrpc.newBlockingStub(channel.channel()),Duration.ofSeconds(4));
            rejected(()->stub.observeEnrollment(EnrollmentBinding.getDefaultInstance()),Status.Code.INVALID_ARGUMENT);cases++;
            rejected(()->stub.observeCodeSession(SessionBinding.getDefaultInstance()),Status.Code.INVALID_ARGUMENT);cases++;
            rejected(()->stub.observeMigrationReadiness(MigrationRequest.getDefaultInstance()),Status.Code.INVALID_ARGUMENT);cases++;
        }
        String key=settings.get("AUTH_TO_SSO_STATUS_KEY");String wrong=(key.charAt(0)=='X'?"Y":"X")+key.substring(1);
        try(var channel=RpcPeer.openSso(settings,wrong)){
            var stub=RpcCalls.boundedPurpose(SsoObservationsRpcGrpc.newBlockingStub(channel.channel()),Duration.ofSeconds(4));
            rejected(()->stub.observeEnrollment(EnrollmentBinding.getDefaultInstance()),Status.Code.UNAUTHENTICATED);cases++;
        }
        return cases;
    }
    static long fixtureRemaining(long started,long now,long budget){
        if(budget<=0||budget>TimeUnit.SECONDS.toNanos(900))throw DriverSettings.refused();
        return Math.max(0,budget-Math.max(0,now-started));
    }
    static long packagedRemaining(long started,long now,int seconds){
        if(seconds!=900&&seconds!=2100)throw DriverSettings.refused();
        return Math.max(0,TimeUnit.SECONDS.toNanos(seconds)-Math.max(0,now-started));
    }
    public static void main(String[] args){
        long started=System.nanoTime();
        int result=1;
        try{
            if(args.length!=1)throw DriverSettings.refused();var settings=DriverSettings.load(Path.of(args[0]),System.getenv());
            if(settings.mode().equals("probe")){
                int cases=probe(settings);System.out.println("{\"phase\":\"sso_rpc_transport_probe\",\"status\":\"scoped_passed\",\"cases\":"+cases+"}");result=0;
            }else{
                try(var peer=new RpcPeer(settings)){
                    Thread hook=new Thread(peer::close,"rpc-acceptance-shutdown");Runtime.getRuntime().addShutdownHook(hook);
                    try{System.out.println("{\"phase\":\"sso_rpc_peer\",\"status\":\"started\"}");new java.util.concurrent.CountDownLatch(1).await(packagedRemaining(started,System.nanoTime(),settings.lifetimeSeconds()),TimeUnit.NANOSECONDS);}
                    finally{Runtime.getRuntime().removeShutdownHook(hook);}
                }
                // A peer lifetime alone never constitutes a successful authority/acceptance result.
            }
        }catch(Exception unavailable){System.out.println("{\"phase\":\"sso_rpc_acceptance\",\"status\":\"not_verified\"}");}
        System.exit(result);
    }
}
