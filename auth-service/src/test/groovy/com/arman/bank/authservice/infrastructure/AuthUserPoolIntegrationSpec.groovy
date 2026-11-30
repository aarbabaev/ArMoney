package com.arman.bank.authservice.infrastructure

import com.arman.bank.authservice.application.AuthFailure
import com.arman.bank.rpc.user.v1.*
import com.arman.bank.runtime.rpc.*
import io.grpc.stub.StreamObserver
import spock.lang.Shared
import spock.lang.Specification
import java.util.concurrent.atomic.AtomicInteger

/** Transport configuration evidence only; database session correctness is tested separately. */
class AuthUserPoolIntegrationSpec extends Specification {
    @Shared RpcTestCertificates certificates
    RpcServerHost host
    AtomicInteger calls=new AtomicInteger()
    def setupSpec(){certificates=new RpcTestCertificates()}
    def cleanupSpec(){certificates.close()}
    def setup(){
        def counter=calls
        def core=new UserRpcGrpc.UserRpcImplBase(){
            void registerPhone(PhoneRequest request,StreamObserver<EmptyReply> observer){
                counter.incrementAndGet();observer.onNext(EmptyReply.newBuilder().setSuccess(Empty.defaultInstance).build());observer.onCompleted()
            }
        }
        host=RpcServerHost.start(certificates.config('server',[INTERNAL_GRPC_PORT:RpcTestCertificates.availablePort().toString()]),{true},[core])
    }
    def cleanup(){host?.close()}
    def environment(Map overrides=[:]){
        certificates.environment('client',[INTERNAL_RPC_BALANCING_ENABLED:'true',USER_GRPC_TARGETS:'localhost:'+host.port(),USER_GRPC_TARGET:'invalid-ignored',USER_PRIMARY_GRPC_TARGET:'localhost:'+RpcTestCertificates.availablePort()]+overrides)
    }
    def 'ordinary profiles use plural targets without legacy origin or singular match'(){
        given:
        def profile=new HttpRegistrationProfiles(URI.create('http://legacy-origin.invalid'),RpcTestCertificates.SERVICE_KEY,environment())
        when:
        // Health membership is established asynchronously; retry fixture registration only, never a session command.
        long deadline=System.nanoTime()+java.util.concurrent.TimeUnit.SECONDS.toNanos(8)
        boolean processed=false
        while(!processed&&System.nanoTime()<deadline){
            try{profile.provision(UUID.randomUUID(),'+971501234567');processed=true}
            catch(AuthFailure unavailable){Thread.sleep(50)}
        }
        then:processed;calls.get()==1
        cleanup:profile?.close()
    }
    def 'disabled balancing preserves legacy origin matching'(){
        when:new HttpRegistrationProfiles(URI.create('http://legacy-origin.invalid'),RpcTestCertificates.SERVICE_KEY,
            environment([INTERNAL_RPC_BALANCING_ENABLED:'false',USER_GRPC_TARGET:'localhost:'+host.port()]))
        then:thrown(IllegalArgumentException)
        calls.get()==0
    }
    def 'pinned primary constructor never falls back to ordinary pool when primary is down'(){
        given:
        def settings=AuthOutboundSettings.from(environment())
        def primary=new GrpcUserCore(settings,settings.primary(URI.create('http://localhost')),RpcTestCertificates.SERVICE_KEY)
        when:primary.provision(UUID.randomUUID(),'+971501234567')
        then:thrown(AuthFailure)
        calls.get()==0
        cleanup:primary?.close()
    }
}
