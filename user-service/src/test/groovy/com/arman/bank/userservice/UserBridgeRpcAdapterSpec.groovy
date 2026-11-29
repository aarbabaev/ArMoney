package com.arman.bank.runtime.rpc

import com.arman.bank.rpc.user.bridges.v1.*
import com.arman.bank.userservice.application.*
import com.arman.bank.userservice.domain.VerificationProjection
import com.arman.bank.userservice.infrastructure.*
import io.grpc.Context
import io.grpc.stub.StreamObserver
import spock.lang.Specification
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class UserBridgeRpcAdapterSpec extends Specification {
    def call(Object adapter,String method,Object request) {
        def result=[:]
        def observer=[onNext:{result.reply=it},onError:{result.error=it},onCompleted:{result.done=true}] as StreamObserver
        Context.current().withValue(RpcPrincipal.CURRENT,new RpcPrincipal('auth.writer',[:])).run { adapter."$method"(request,observer) }
        result
    }
    def 'projection typed errors preserve status body pairs and Retry-After'() {
        given:
        VerificationProjectionStore store=Mock()
        def bindings=new UserBridgeBindings(new VerificationProjectionConfiguration(true,['auth.writer':'projection-synthetic-only-key-12345678']),store,
            MigrationBaselineConfiguration.from([:]),null,LiveUserRevisionConfiguration.from([:]),null)
        def owner=UUID.randomUUID();def op=UUID.randomUUID()
        def hash=VerificationProjection.hash(op,owner,0,1,'+971501234567',1,1L)
        def request=ProjectionCommand.newBuilder().setOperationId(op.toString()).setIdentityId(owner.toString()).setExpectedVersion(0).setVersion(1)
            .setCanonicalPhone('+971501234567').setPhoneContactVersion(1).setVerificationEpoch(1L).setPayloadHash(hash).build()
        store.admit('auth.writer') >> true
        store.commit('auth.writer',_,_) >> { throw new VerificationProjectionStore.Rejected(status) }
        when:
        def response=call(bindings.services().first(),'projectVerification',request)
        then:
        response.done
        response.reply.rejection.code == code
        response.reply.rejection.hasRetryAfterSeconds() == (status==429)
        where:
        status | code
        400 | BridgeRejectionCode.MALFORMED
        401 | BridgeRejectionCode.PROJECTION_CREDENTIAL_REJECTED
        409 | BridgeRejectionCode.CONFLICT
        410 | BridgeRejectionCode.EXPIRED_OPERATION
        429 | BridgeRejectionCode.CAPACITY
        503 | BridgeRejectionCode.UNAVAILABLE
    }
    def 'migration explicit rejection remains distinct from malformed and current conflict'() {
        given:
        MigrationBaselineStore store=Mock()
        def config=new MigrationBaselineConfiguration(true,['auth.writer':['stage-synthetic-purpose-key-123456789']],['auth.writer':['publish-synthetic-purpose-key-1234567']],new URI('http://auth-primary:8080'),'decision-synthetic-purpose-key-123456')
        def bindings=new UserBridgeBindings(VerificationProjectionConfiguration.from([:]),null,config,store,LiveUserRevisionConfiguration.from([:]),null)
        def request=PublicationCommand.newBuilder().setMigrationId(UUID.randomUUID().toString()).setDecisionId(UUID.randomUUID().toString())
            .setStageOperationId(UUID.randomUUID().toString()).setCommandId(UUID.randomUUID().toString()).setPayloadHash('a'*64).build()
        store.result('auth.writer',_) >> { throw new MigrationBaselineStore.Rejected(status) }
        when:
        def response=call(bindings.services().first(),'getPublicationResult',request)
        then:
        response.reply.rejection.code == code
        response.reply.rejection.hasRetryAfterSeconds() == (status==429)
        where:
        status | code
        400 | BridgeRejectionCode.REJECTED
        401 | BridgeRejectionCode.CREDENTIAL_REJECTED
        409 | BridgeRejectionCode.MIGRATION_CONFLICT
        423 | BridgeRejectionCode.LOCKED
        429 | BridgeRejectionCode.MIGRATION_CAPACITY
        503 | BridgeRejectionCode.UNAVAILABLE
    }
    def 'disabled purpose flags bind no adapter or policy and require no store'() {
        when:
        def bindings=new UserBridgeBindings(VerificationProjectionConfiguration.from([:]),null,MigrationBaselineConfiguration.from([:]),null,LiveUserRevisionConfiguration.from([:]),null)
        then:
        bindings.services().empty
        bindings.policies().isEmpty()
        bindings.currentRoutes()==null
    }
    def 'projection store receives original caller budget rather than a fresh four seconds'() {
        given:
        VerificationProjectionStore store=Mock()
        def bindings=new UserBridgeBindings(new VerificationProjectionConfiguration(true,['auth.writer':'projection-synthetic-only-key-12345678']),store,
            MigrationBaselineConfiguration.from([:]),null,LiveUserRevisionConfiguration.from([:]),null)
        def owner=UUID.randomUUID();def op=UUID.randomUUID()
        def hash=VerificationProjection.hash(op,owner,0,1,'+971501234567',1,1L)
        def request=ProjectionCommand.newBuilder().setOperationId(op.toString()).setIdentityId(owner.toString()).setExpectedVersion(0).setVersion(1)
            .setCanonicalPhone('+971501234567').setPhoneContactVersion(1).setVerificationEpoch(1L).setPayloadHash(hash).build()
        def timer=Executors.newSingleThreadScheduledExecutor()
        def context=Context.current().withDeadlineAfter(500,TimeUnit.MILLISECONDS,timer)
        def response
        when:
        context.run { response=this.call(bindings.services().first(),'projectVerification',request) }
        then:
        1 * store.admit('auth.writer') >> true
        1 * store.commit('auth.writer',_,_) >> { writer,command,long started ->
            long elapsed=System.nanoTime()-started
            assert elapsed>=3_400_000_000L && elapsed<4_000_000_000L
            command.ack()
        }
        response.done && response.reply.hasSuccess()
        cleanup:
        context.close();timer.shutdownNow()
    }
}
