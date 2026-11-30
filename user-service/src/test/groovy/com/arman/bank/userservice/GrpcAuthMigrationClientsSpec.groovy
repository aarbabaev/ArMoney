package com.arman.bank.userservice

import com.arman.bank.rpc.auth.v1.*
import com.arman.bank.runtime.rpc.*
import com.arman.bank.userservice.application.*
import com.arman.bank.userservice.domain.LiveUserRevision
import com.arman.bank.userservice.domain.MigrationPublicationEvidence
import com.arman.bank.userservice.infrastructure.*
import io.grpc.Context
import com.sun.net.httpserver.HttpServer
import io.grpc.Status
import io.grpc.health.v1.HealthGrpc
import io.grpc.stub.StreamObserver
import spock.lang.Shared
import spock.lang.Specification
import java.time.Duration
import java.util.concurrent.*
import java.util.concurrent.atomic.AtomicInteger

/** Actual Netty mTLS client contract checks; synthetic Auth peer is not Auth-domain acceptance. */
class GrpcAuthMigrationClientsSpec extends Specification {
    @Shared RpcTestCertificates certificates
    static final String DECISION='user-to-auth-synthetic-decision-key-12345'
    static final String MUTATION='user-to-auth-synthetic-mutation-key-12345'
    RpcServerHost server
    HttpServer httpTrap
    AtomicInteger httpCalls=new AtomicInteger()
    Map<String,String> environment
    GrpcPrimaryMigrationDecisionClient reads
    GrpcUserMutationSuspension mutation
    Closure decisionHandler,evidenceHandler,mutationHandler
    AtomicInteger decisionCalls=new AtomicInteger(),evidenceCalls=new AtomicInteger(),mutationCalls=new AtomicInteger()
    def stage=com.arman.bank.userservice.domain.MigrationBaseline.stage(MigrationBaselineSpec.stage())
    def command=com.arman.bank.userservice.domain.MigrationBaseline.tuple([migration_id:stage.text('migration_id'),decision_id:UUID.randomUUID().toString(),stage_operation_id:stage.text('stage_operation_id'),command_id:UUID.randomUUID().toString(),payload_hash:stage.text('payload_hash')])

    def setupSpec() { certificates=new RpcTestCertificates() }
    def cleanupSpec() { certificates?.close() }
    def setup() {
        decisionHandler={ request,observer -> observer.onNext(MigrationDecisionReply.newBuilder().setDecision(validDecision()).build());observer.onCompleted() }
        evidenceHandler={ request,observer -> observer.onNext(MigrationEvidenceReply.newBuilder().setEvidence(validEvidence()).build());observer.onCompleted() }
        mutationHandler={ request,observer -> observer.onNext(MigrationMutationReply.newBuilder().setMutation(MigrationMutationResult.newBuilder()
            .setProtocolVersion(request.protocolVersion).setOperationId(request.operationId).setIdentityId(request.identityId)
            .setPayloadHash(request.payloadHash).setOutcome(MigrationMutationOutcome.MUTATION_NOT_MIG).setRecordedAtUs(1L)).build());observer.onCompleted() }
        def self=this
        def service=new AuthMigrationRpcGrpc.AuthMigrationRpcImplBase() {
            @Override void getDecision(MigrationDecisionRequest request,StreamObserver<MigrationDecisionReply> observer) {self.decisionCalls.incrementAndGet();self.decisionHandler(request,observer)}
            @Override void getPublicationEvidence(MigrationEvidenceRequest request,StreamObserver<MigrationEvidenceReply> observer) {self.evidenceCalls.incrementAndGet();self.evidenceHandler(request,observer)}
            @Override void suspendUserMutation(MigrationMutationRequest request,StreamObserver<MigrationMutationReply> observer) {self.mutationCalls.incrementAndGet();self.mutationHandler(request,observer)}
        }
        def decisionPolicy=RpcMethodPolicy.purpose('x-armoney-migration-decision-key',[user:[DECISION]],12288,12288,Duration.ofSeconds(4))
        def mutationPolicy=RpcMethodPolicy.purpose('x-armoney-migration-user-mutation-key',[user:[MUTATION]],4096,4096,Duration.ofSeconds(4))
        server=RpcServerHost.start(certificates.config('server',[INTERNAL_GRPC_PORT:RpcTestCertificates.availablePort().toString()]),{true},[service],[
            (AuthMigrationRpcGrpc.getGetDecisionMethod().fullMethodName):decisionPolicy,
            (AuthMigrationRpcGrpc.getGetPublicationEvidenceMethod().fullMethodName):decisionPolicy,
            (AuthMigrationRpcGrpc.getSuspendUserMutationMethod().fullMethodName):mutationPolicy,
            (HealthGrpc.getCheckMethod().fullMethodName):decisionPolicy])
        httpTrap=HttpServer.create(new InetSocketAddress('127.0.0.1',0),0)
        httpTrap.createContext('/') { exchange ->
            httpCalls.incrementAndGet()
            exchange.sendResponseHeaders(503,-1)
            exchange.close()
        }
        httpTrap.start()
        environment=new HashMap(certificates.environment('client',[:]))
        environment.remove('INTERNAL_AUTH_KEY') // Purpose clients must not require or attach a shared business key.
        environment.AUTH_PRIMARY_GRPC_TARGET="localhost:${server.port()}".toString()
        reads=new GrpcPrimaryMigrationDecisionClient(new MigrationBaselineConfiguration(true,[auth:['synthetic-stage-purpose-key-at-least-32']],[auth:['synthetic-publication-purpose-key-at-least-32']],new URI("http://localhost:${httpTrap.address.port}"),DECISION),environment)
        mutation=new GrpcUserMutationSuspension(new LiveUserRevisionConfiguration(true,[auth:['synthetic-current-purpose-key-at-least-32']],new URI('http://localhost:8080'),'user',MUTATION),environment)
    }
    def cleanup() { mutation?.close();reads?.close();server?.close();httpTrap?.stop(0) }
    def validDecision() {
        MigrationDecision.newBuilder().setDecisionId(command.text('decision_id')).setMigrationId(stage.text('migration_id'))
            .setStageOperationId(stage.text('stage_operation_id')).setPayloadHash(stage.text('payload_hash'))
            .setState(MigrationPublicationState.PUBLICATION_AUTHORIZED).build()
    }
    Map evidenceFields() {
        def fields=[protocol_version:1L,migration_id:stage.text('migration_id'),decision_id:command.text('decision_id'),stage_operation_id:stage.text('stage_operation_id'),identity_id:stage.text('identity_id'),
            baseline_hash:'b'*64,stage_ack_hash:'c'*64,email_contact_version:stage.number('email_contact_version'),email_digest:stage.text('email_digest'),email_receipt_id:UUID.randomUUID().toString(),
            email_receipt_generation:1L,phone_receipt_id:UUID.randomUUID().toString(),phone_receipt_generation:1L,policy_version:stage.number('policy_version'),payload_hash:stage.text('payload_hash'),state:'PUBLICATION_AUTHORIZED']
        def order=new ArrayList(MigrationPublicationEvidence.FIELDS);order.remove('receipt_snapshot_hash');order.remove('state')
        fields.receipt_snapshot_hash=com.arman.bank.userservice.domain.MigrationBaseline.hash('armoney-legacy-migration-receipts-v1',order,fields)
        fields
    }
    def validEvidence() {
        def builder=MigrationEvidence.newBuilder()
        evidenceFields().each { key,value ->
            def field=builder.descriptorForType.findFieldByName(key)
            builder.setField(field,key=='state'?field.enumType.findValueByName('PUBLICATION_AUTHORIZED'):value)
        }
        builder.build()
    }
    Map request() {
        def c=LiveUserRevisionSpec.command()
        LiveUserRevision.suspension('user',c.operationId(),c.identityId(),null,null,LiveUserRevision.projection(c))
    }

    def 'purpose-only clients validate real typed decision evidence hash and mutation nulls'() {
        expect:
        reads.decision(stage).decision_id==command.text('decision_id')
        reads.evidence(stage,command).fields().payload_hash==stage.text('payload_hash')
        mutation.suspend('user',request(),System.nanoTime()).outcome=='NOT_MIG'
        decisionCalls.get()==1 && evidenceCalls.get()==1 && mutationCalls.get()==1
    }
    def 'wire #failure.code on #method maps to 503 without redispatch or HTTP fallback'() {
        given:
        decisionHandler={ request,observer -> observer.onError(failure.asRuntimeException()) }
        evidenceHandler=decisionHandler
        when:
        primaryRead(method)
        then:
        def rejected=thrown(MigrationBaselineStore.Rejected)
        rejected.status()==503
        decisionCalls.get()==(method=='decision'?1:0)
        evidenceCalls.get()==(method=='evidence'?1:0)
        mutationCalls.get()==0
        httpCalls.get()==0
        where:
        [method,failure] << [['decision','evidence'],[Status.UNAVAILABLE,Status.DEADLINE_EXCEEDED]].combinations()
    }

    def 'expired original request budget prevents dispatch for #method'() {
        when:
        primaryRead(method,System.nanoTime()-4_000_000_000L)
        then:
        def rejected=thrown(MigrationBaselineStore.Rejected)
        rejected.status()==503
        decisionCalls.get()==0
        evidenceCalls.get()==0
        httpCalls.get()==0
        where:
        method << ['decision','evidence']
    }

    def 'wrong purpose credential cannot grant authority for #method'() {
        given:
        reads.close()
        reads=new GrpcPrimaryMigrationDecisionClient(new MigrationBaselineConfiguration(true,
            [auth:['synthetic-stage-purpose-key-at-least-32']],[auth:['synthetic-publication-purpose-key-at-least-32']],
            new URI("http://localhost:${httpTrap.address.port}"),'wrong-synthetic-decision-key-at-least-32'),environment)
        when:
        primaryRead(method)
        then:
        def rejected=thrown(MigrationBaselineStore.Rejected)
        rejected.status()==503
        decisionCalls.get()==0
        evidenceCalls.get()==0
        httpCalls.get()==0
        where:
        method << ['decision','evidence']
    }

    def 'hanging #method read respects cap and remaining original budget after #elapsed nanoseconds'() {
        given:
        // Warm TLS before the timing assertion; subsequent handlers deliberately never reply.
        reads.decision(stage)
        decisionCalls.set(0)
        def entered=new CountDownLatch(1)
        def cancelled=new CountDownLatch(1)
        decisionHandler={ request,observer ->
            Context.current().addListener({ ignored -> cancelled.countDown() } as Context.CancellationListener,
                { runnable -> runnable.run() } as Executor)
            entered.countDown()
        }
        evidenceHandler=decisionHandler
        long invoked=System.nanoTime()
        long original=invoked-elapsed
        when:
        primaryRead(method,original)
        then:
        def rejected=thrown(MigrationBaselineStore.Rejected)
        rejected.status()==503
        long duration=System.nanoTime()-invoked
        entered.await(1,TimeUnit.SECONDS)
        cancelled.await(1,TimeUnit.SECONDS)
        // A fresh request caps at three seconds; an aged request has only one second left.
        duration>=minimum && duration<maximum
        decisionCalls.get()==(method=='decision'?1:0)
        evidenceCalls.get()==(method=='evidence'?1:0)
        httpCalls.get()==0
        where:
        method     | elapsed        | minimum        | maximum
        'decision' | 0L             | 2_500_000_000L | 3_800_000_000L
        'evidence' | 0L             | 2_500_000_000L | 3_800_000_000L
        'decision' | 3_000_000_000L | 500_000_000L   | 2_500_000_000L
        'evidence' | 3_000_000_000L | 500_000_000L   | 2_500_000_000L
    }

    private Object primaryRead(String method,long started=System.nanoTime()) {
        method=='decision'?reads.decision(stage,started):reads.evidence(stage,command,started)
    }

    def 'absent unknown enum wrong echo and typed rejection never establish decision authority'() {
        given:
        decisionHandler={ request,observer -> observer.onNext(reply);observer.onCompleted() }
        when:
        reads.decision(stage)
        then:
        def rejected=thrown(MigrationBaselineStore.Rejected)
        rejected.status()==503
        decisionCalls.get()==1
        where:
        reply << [MigrationDecisionReply.defaultInstance,
            MigrationDecisionReply.newBuilder().setDecision(MigrationDecision.defaultInstance).build(),
            MigrationDecisionReply.newBuilder().setDecision(MigrationDecision.newBuilder().setDecisionId(UUID.randomUUID().toString()).setMigrationId(UUID.randomUUID().toString())
                .setStageOperationId(UUID.randomUUID().toString()).setPayloadHash('a'*64).setStateValue(99)).build(),
            MigrationDecisionReply.newBuilder().setRejection(MigrationRejection.newBuilder().setCode(MigrationRejectionCode.MIGRATION_CONFLICT)).build()]
    }
    def 'corrupt receipt hash never becomes publication evidence'() {
        given:
        evidenceHandler={ request,observer -> observer.onNext(MigrationEvidenceReply.newBuilder().setEvidence(validEvidence().toBuilder().setReceiptSnapshotHash('0'*64)).build());observer.onCompleted() }
        when:
        reads.evidence(stage,command)
        then:
        thrown(MigrationBaselineStore.Rejected)
        evidenceCalls.get()==1
    }
    def 'valid-looking foreign decision and evidence echoes remain unavailable'() {
        given:
        decisionHandler={ request,observer -> observer.onNext(MigrationDecisionReply.newBuilder().setDecision(validDecision().toBuilder().setMigrationId(UUID.randomUUID().toString())).build());observer.onCompleted() }
        when:
        reads.decision(stage)
        then:
        thrown(MigrationBaselineStore.Rejected)
        when:
        evidenceHandler={ request,observer -> observer.onNext(MigrationEvidenceReply.newBuilder().setEvidence(validEvidence().toBuilder().setIdentityId(UUID.randomUUID().toString())).build());observer.onCompleted() }
        reads.evidence(stage,command)
        then:
        thrown(MigrationBaselineStore.Rejected)
    }
    def 'malformed mutation outcomes and echoes never establish a classification'() {
        given:
        mutationHandler={ request,observer ->
            def result=MigrationMutationResult.newBuilder().setProtocolVersion(1L).setOperationId(request.operationId).setIdentityId(request.identityId)
                .setPayloadHash(request.payloadHash).setOutcome(MigrationMutationOutcome.MUTATION_NOT_MIG).setRecordedAtUs(1L)
            switch(mode) {
                case 'missing':result.clearOutcome();break
                case 'unknown':result.setOutcomeValue(99);break
                case 'owner':result.setIdentityId(UUID.randomUUID().toString());break
                case 'hash':result.setPayloadHash('0'*64);break
                case 'binding':result.setBinding(MigrationBinding.defaultInstance);break
                case 'suspended':result.setOutcome(MigrationMutationOutcome.MUTATION_SUSPENDED);break
            }
            observer.onNext(MigrationMutationReply.newBuilder().setMutation(result).build());observer.onCompleted()
        }
        when:
        mutation.suspend('user',request(),System.nanoTime())
        then:
        thrown(LiveUserCurrentStore.Rejected)
        mutationCalls.get()==1
        where:
        mode << ['missing','unknown','owner','hash','binding','suspended']
    }
    def 'MIG suspension preserves explicit false before state and exact baseline binding'() {
        given:
        def c=LiveUserRevisionSpec.command()
        def baseline=[migration_id:UUID.randomUUID().toString(),decision_id:UUID.randomUUID().toString(),publication_revision:1L,final_ack_hash:'a'*64]
        def before=[profile_id:UUID.randomUUID().toString(),shard_id:'primary',baseline_generation:1L,contact_mutation_revision:0L,projection_present:false,projection_revision:null,phone_contact_version:null,verification_epoch:null]
        def input=LiveUserRevision.suspension('user',c.operationId(),c.identityId(),baseline,before,LiveUserRevision.projection(c))
        mutationHandler={ request,observer ->
            assert request.hasBaseline() && request.hasBefore() && request.before.hasProjectionPresent() && !request.before.projectionPresent
            assert !request.before.hasProjectionRevision() && !request.before.hasPhoneContactVersion() && !request.before.hasVerificationEpoch()
            def binding=MigrationBinding.newBuilder().setSourceKind(MigrationBindingSource.BINDING_MIG).setMigrationId(baseline.migration_id)
                .setDecisionId(baseline.decision_id).setClassificationGeneration(1L).setPreviousEpoch(1L).setPreviousSourceRevision(1L).setResultingEpoch(2L).setResultingSourceRevision(2L)
            observer.onNext(MigrationMutationReply.newBuilder().setMutation(MigrationMutationResult.newBuilder().setProtocolVersion(1L).setOperationId(request.operationId)
                .setIdentityId(request.identityId).setPayloadHash(request.payloadHash).setOutcome(MigrationMutationOutcome.MUTATION_SUSPENDED).setBinding(binding).setRecordedAtUs(1L)).build());observer.onCompleted()
        }
        when:
        def result=mutation.suspend('user',input,System.nanoTime())
        then:
        result.outcome=='SUSPENDED'
        result.binding.migration_id==baseline.migration_id
        result.binding.decision_id==baseline.decision_id
    }
    def 'lost mutation response preserves original operation on explicit recovery and never fabricates NOT_MIG'() {
        given:
        def original=request();def seen=[]
        mutationHandler={ request,observer ->
            seen<<request.operationId
            if(seen.size()==1)observer.onError(Status.UNAVAILABLE.asRuntimeException())
            else {observer.onNext(MigrationMutationReply.newBuilder().setMutation(MigrationMutationResult.newBuilder().setProtocolVersion(1L).setOperationId(request.operationId)
                .setIdentityId(request.identityId).setPayloadHash(request.payloadHash).setOutcome(MigrationMutationOutcome.MUTATION_NOT_MIG).setRecordedAtUs(1L)).build());observer.onCompleted()}
        }
        when:
        mutation.suspend('user',original,System.nanoTime())
        then:
        thrown(LiveUserCurrentStore.Rejected)
        mutationCalls.get()==1
        when:
        def recovered=mutation.suspend('user',original,System.nanoTime())
        then:
        recovered.operation_id==original.operation_id
        seen==[original.operation_id,original.operation_id]
        mutationCalls.get()==2
    }
    def 'original remaining budget and cancelled context prevent a fresh dispatch'() {
        given:
        def context=Context.current().withCancellation();context.cancel(null)
        when:
        context.run { reads.decision(stage) }
        then:
        thrown(MigrationBaselineStore.Rejected)
        decisionCalls.get()==0
        when:
        mutation.suspend('user',request(),System.nanoTime()-4_000_000_000L)
        then:
        thrown(LiveUserCurrentStore.Rejected)
        mutationCalls.get()==0
        cleanup:
        context.close()
    }
    def 'decision and evidence calls share the original four second budget'() {
        given:
        long started=System.nanoTime()
        decisionHandler={ request,observer -> Thread.sleep(2100);observer.onNext(MigrationDecisionReply.newBuilder().setDecision(validDecision()).build());observer.onCompleted() }
        evidenceHandler={ request,observer -> Thread.sleep(2200);observer.onNext(MigrationEvidenceReply.newBuilder().setEvidence(validEvidence()).build());observer.onCompleted() }
        when:
        reads.decision(stage,started)
        reads.evidence(stage,command,started)
        then:
        thrown(MigrationBaselineStore.Rejected)
        System.nanoTime()-started<4_800_000_000L
        decisionCalls.get()==1 && evidenceCalls.get()==1
    }
}
