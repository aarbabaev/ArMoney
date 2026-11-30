package com.arman.bank.runtime.rpc

import com.arman.bank.authservice.application.LegacyMigrationFinalizationStore
import com.arman.bank.authservice.domain.LegacyMigrationFinalization as F
import com.arman.bank.authservice.domain.LiveUserRevision as L
import com.arman.bank.authservice.infrastructure.*
import com.arman.bank.rpc.auth.v1.*
import io.grpc.Context
import io.grpc.Status
import io.grpc.stub.StreamObserver
import spock.lang.Specification

class AuthMigrationRpcSpec extends Specification {
    static final String KEY='synthetic-decision-credential-01234567890123456789'
    LegacyMigrationFinalizationStore store=Mock()
    def routes=new LegacyMigrationFinalizationRoutes(store,KEY,true)
    def adapter=new AuthMigrationRpcAdapter(routes,'decision-writer',KEY,null,null,null)
    def migration=UUID.randomUUID().toString(),stage=UUID.randomUUID().toString(),command=UUID.randomUUID().toString(),decision=UUID.randomUUID().toString()
    def query(){ MigrationDecisionRequest.newBuilder().setMigrationId(migration).setStageOperationId(stage).setCommandId(command).setPayloadHash('a'*64).build() }
    def invokeRpc(String method,Object request,String writer='decision-writer') {
        def result=[:]
        def observer=[onNext:{result.reply=it},onError:{result.error=it},onCompleted:{result.done=true}] as StreamObserver
        def context=writer==null?Context.current():Context.current().withValue(RpcPrincipal.CURRENT,new RpcPrincipal(writer,[:]))
        context.run { adapter."$method"(request,observer) }
        result
    }
    def 'dedicated principal writer must match before application access'() {
        when:
        def result=invokeRpc('getDecision',query(),writer)
        then:
        Status.fromThrowable(result.error).code==Status.Code.UNAUTHENTICATED
        0 * store._
        where:
        writer << [null,'other-purpose','core']
    }
    def 'decision retains canonical state and exact query values'() {
        when:
        def result=invokeRpc('getDecision',query())
        then:
        1 * store.decision({it.migrationId().toString()==migration && it.commandId().toString()==command}) >>
            new F.Decision([decision_id:decision,migration_id:migration,stage_operation_id:stage,payload_hash:'a'*64,state:'COMPLETED'])
        result.reply.decision.state==MigrationPublicationState.PUBLICATION_COMPLETED
        AuthMigrationWire.decision(result.reply.decision).fields().state=='COMPLETED'
        result.done
    }
    def 'missing required query fields and shortened UUID never reach owner port'() {
        when:
        def missing=invokeRpc('getDecision',MigrationDecisionRequest.defaultInstance)
        def bad=invokeRpc('getDecision',query().toBuilder().setMigrationId('1-1-1-1-1').build())
        then:
        missing.reply.rejection.code==MigrationRejectionCode.MIGRATION_BAD_INPUT
        bad.reply.rejection.code==MigrationRejectionCode.MIGRATION_BAD_INPUT
        0 * store._
    }
    def 'read application rejections preserve every status distinction and retry presence'() {
        given:
        store.decision(_) >> {throw new F.Failure(error)}
        when:
        def rejection=invokeRpc('getDecision',query()).reply.rejection
        then:
        rejection.code==code
        rejection.hasRetryAfterSeconds()==(error==F.Error.RATE_LIMITED)
        if(rejection.hasRetryAfterSeconds())assert rejection.retryAfterSeconds==60
        where:
        error                | code
        F.Error.BAD_INPUT     | MigrationRejectionCode.MIGRATION_BAD_INPUT
        F.Error.UNAUTHORIZED  | MigrationRejectionCode.MIGRATION_UNAUTHORIZED
        F.Error.CONFLICT      | MigrationRejectionCode.MIGRATION_CONFLICT
        F.Error.RATE_LIMITED  | MigrationRejectionCode.MIGRATION_RATE_LIMITED
        F.Error.UNAVAILABLE   | MigrationRejectionCode.MIGRATION_UNAVAILABLE
    }
    def 'publication evidence preserves exact field order values and original receipt hash'() {
        given:
        def values=new LinkedHashMap()
        F.EVIDENCE.each {key-> values[key]=key.endsWith('_id')?UUID.randomUUID().toString():key in ['protocol_version','email_contact_version','email_receipt_generation','phone_receipt_generation','policy_version']?1L:key=='state'?'PUBLICATION_AUTHORIZED':'a'*64 }
        values.receipt_snapshot_hash=F.receiptHash(values)
        def canonical=new F.Evidence(values)
        when:
        def decoded=AuthMigrationWire.evidence(AuthMigrationWire.evidence(canonical))
        then:
        decoded.fields()==canonical.fields()
        decoded.fields().keySet().toList()==F.EVIDENCE
        when:
        AuthMigrationWire.evidence(AuthMigrationWire.evidence(canonical).toBuilder().setPhoneReceiptGeneration(2).build())
        then:
        thrown(F.Failure)
    }
    def 'nullable mutation fields retain original typed hash bytes and zero values'() {
        given:
        def input=L.suspension('user-writer',UUID.randomUUID(),UUID.randomUUID(),null,null,
            [expected_version:0L,version:1L,phone_contact_version:1L,verification_epoch:1L,projection_payload_hash:'a'*64])
        when:
        def wire=AuthMigrationWire.mutation('user-writer',input)
        def decoded=AuthMigrationWire.mutation('user-writer',wire)
        then:
        !wire.hasBaseline() && !wire.hasBefore() && wire.hasAfter()
        wire.after.hasExpectedVersion() && wire.after.expectedVersion==0
        decoded==input
        decoded.keySet().toList()==L.SUSPEND
        when:
        AuthMigrationWire.mutation('different-writer',wire)
        then:
        thrown(IllegalArgumentException)
    }
    def 'projection false must remain explicit and nullable tuple cross fields are enforced'() {
        given:
        def before=[profile_id:UUID.randomUUID().toString(),shard_id:'primary',baseline_generation:0L,contact_mutation_revision:0L,
            projection_present:false,projection_revision:null,phone_contact_version:null,verification_epoch:null]
        def input=L.suspension('user-writer',UUID.randomUUID(),UUID.randomUUID(),null,before,
            [expected_version:0L,version:1L,phone_contact_version:1L,verification_epoch:1L,projection_payload_hash:'a'*64])
        def wire=AuthMigrationWire.mutation('user-writer',input)
        expect:
        wire.before.hasProjectionPresent() && !wire.before.projectionPresent
        AuthMigrationWire.mutation('user-writer',wire)==input
        when:
        AuthMigrationWire.mutation('user-writer',wire.toBuilder().setBefore(wire.before.toBuilder().clearProjectionPresent()).build())
        then:
        thrown(F.Failure)
    }
    def 'unknown publication enum is rejected rather than becoming authorized'() {
        when:
        AuthMigrationWire.decision(MigrationDecision.newBuilder().setDecisionId(decision).setMigrationId(migration).setStageOperationId(stage)
            .setPayloadHash('a'*64).setStateValue(127).build())
        then:
        thrown(F.Failure)
    }
    def 'disabled mutation is absent from binding and core methods are never assigned purpose authority'() {
        expect:
        adapter.bindService().methods*.methodDescriptor*.fullMethodName.toSet()==adapter.policies().keySet()
        adapter.policies().size()==2
        !adapter.policies().containsKey(AuthMigrationRpcGrpc.getSuspendUserMutationMethod().fullMethodName)
    }
    def 'HTTP and RPC readback share the same 120 attempt budget'() {
        given:
        def server=io.javalin.Javalin.create(routes::configure).start(0)
        def client=java.net.http.HttpClient.newHttpClient()
        when:
        120.times { assert this.invokeRpc('getDecision',MigrationDecisionRequest.defaultInstance).reply.rejection.code==MigrationRejectionCode.MIGRATION_BAD_INPUT }
        def response=client.send(java.net.http.HttpRequest.newBuilder(URI.create('http://localhost:'+server.port()+LegacyMigrationFinalizationRoutes.PREFIX+'decision'))
            .header(LegacyMigrationFinalizationRoutes.HEADER,KEY).header('Content-Type','application/json')
            .POST(java.net.http.HttpRequest.BodyPublishers.ofString('{}')).build(),java.net.http.HttpResponse.BodyHandlers.ofString())
        then:
        response.statusCode()==429
        response.headers().firstValue('Retry-After').orElse('')=='60'
        invokeRpc('getDecision',query()).reply.rejection.code==MigrationRejectionCode.MIGRATION_RATE_LIMITED
        cleanup:
        client?.close();server?.stop()
    }
}
