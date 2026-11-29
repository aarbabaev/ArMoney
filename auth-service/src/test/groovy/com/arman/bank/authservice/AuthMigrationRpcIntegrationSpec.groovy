package com.arman.bank.authservice.infrastructure

import com.arman.bank.authservice.application.*
import com.arman.bank.authservice.domain.LegacyMigrationFinalization as F
import com.arman.bank.authservice.domain.LiveUserRevision as L
import com.arman.bank.rpc.auth.v1.*
import com.arman.bank.runtime.rpc.*
import com.google.protobuf.ByteString
import com.google.protobuf.UnknownFieldSet
import io.grpc.Status
import io.grpc.StatusRuntimeException
import spock.lang.Shared
import spock.lang.Specification
import java.time.Duration

/** Real Netty mTLS and actual migrated owning PostgreSQL mutation/replay semantics.
 * Readback store is an explicit synthetic port fixture; it does not prove real migration FINAL/HMAC evidence. */
class AuthMigrationRpcIntegrationSpec extends Specification {
    static final String DECISION_KEY='synthetic-decision-key-01234567890123456789'
    static final String MUTATION_KEY='synthetic-mutation-key-01234567890123456789'
    @Shared RpcTestCertificates certificates
    BankingEligibilityGrantIntegrationSpec fixture
    RpcServerHost host
    RpcChannels channel
    def command
    Map input
    def decisionId=UUID.randomUUID().toString(),migration=UUID.randomUUID().toString(),stage=UUID.randomUUID().toString()
    def evidence
    def setupSpec(){certificates=new RpcTestCertificates()}
    def cleanupSpec(){certificates?.close()}
    def setup(){
        fixture=new BankingEligibilityGrantIntegrationSpec()
        // A manually borrowed specification helper is not initialized by the Spock runner.
        fixture.grantsEnabled=true
        fixture.flow=new com.arman.bank.authservice.domain.IdentityVerification.Flow(fixture.ISSUER,'new-subject','armoney-web','root','tab',
            Base64.urlEncoder.withoutPadding().encodeToString(([3]*32) as byte[]))
        fixture.setup();fixture.complete()
        command=fixture.projections.claim(fixture.WRITER).orElseThrow().command()
        input=L.suspension('user-writer',command.operationId(),command.identityId(),null,null,
            [expected_version:(long)command.expectedVersion(),version:(long)command.version(),phone_contact_version:(long)command.phoneContactVersion(),verification_epoch:command.verificationEpoch(),projection_payload_hash:command.payloadHash()])
        def data=new LinkedHashMap()
        F.EVIDENCE.each {key->data[key]=key.endsWith('_id')?UUID.randomUUID().toString():key in ['protocol_version','email_contact_version','email_receipt_generation','phone_receipt_generation','policy_version']?1L:key=='state'?'PUBLICATION_AUTHORIZED':'a'*64}
        data.migration_id=migration;data.decision_id=decisionId;data.stage_operation_id=stage
        data.receipt_snapshot_hash=F.receiptHash(data);evidence=new F.Evidence(data)
        def store=Stub(LegacyMigrationFinalizationStore){
            decision(_) >> new F.Decision([decision_id:decisionId,migration_id:migration,stage_operation_id:stage,payload_hash:'a'*64,state:'PUBLICATION_AUTHORIZED'])
            evidence(_) >> evidence
        }
        def decisions=new LegacyMigrationFinalizationRoutes(store,DECISION_KEY,true)
        def configuration=new MigrationUserRevisionConfiguration(true,URI.create('http://user-service:8080'),'auth-writer',
            'synthetic-current-key-01234567890123456789',null,'user-writer',MUTATION_KEY)
        def mutations=new MigrationUserMutationRoutes(configuration,new PostgresMigrationUserMutationStore(fixture.database,fixture.projections,
            fixture.WRITER,new LegacyMigrationManagedProofCrypto('one',[one:([19]*32) as byte[]])))
        def adapter=new AuthMigrationRpcAdapter(decisions,'decision-writer',DECISION_KEY,mutations,'user-writer',MUTATION_KEY)
        def policies=new HashMap(adapter.policies())
        policies[io.grpc.health.v1.HealthGrpc.getCheckMethod().fullMethodName]=RpcMethodPolicy.core(RpcTestCertificates.SERVICE_KEY)
        host=RpcServerHost.start(certificates.config('server',[INTERNAL_GRPC_PORT:RpcTestCertificates.availablePort().toString()]),fixture.database::ready,[adapter],policies)
        channel=open()
    }
    def cleanup(){channel?.close();host?.close();fixture?.cleanup()}
    RpcChannels open(String decisionKey=DECISION_KEY,String mutationKey=MUTATION_KEY){
        RpcChannels.openPurpose(certificates.config('client'),new RpcEndpoint('localhost',host.port()),[
            (AuthMigrationRpcGrpc.getGetDecisionMethod().fullMethodName):RpcClientMethodPolicy.purpose('x-armoney-migration-decision-key',decisionKey,12288,12288,Duration.ofSeconds(3)),
            (AuthMigrationRpcGrpc.getGetPublicationEvidenceMethod().fullMethodName):RpcClientMethodPolicy.purpose('x-armoney-migration-decision-key',decisionKey,12288,12288,Duration.ofSeconds(3)),
            (AuthMigrationRpcGrpc.getSuspendUserMutationMethod().fullMethodName):RpcClientMethodPolicy.purpose('x-armoney-migration-user-mutation-key',mutationKey,4096,4096,Duration.ofSeconds(4))])
    }
    def stub(RpcChannels connection=channel){AuthMigrationRpcGrpc.newBlockingStub(connection.channel())}
    def query(){MigrationDecisionRequest.newBuilder().setMigrationId(migration).setStageOperationId(stage).setCommandId(UUID.randomUUID().toString()).setPayloadHash('a'*64).build()}
    def wire(){AuthMigrationWire.mutation('user-writer',input)}
    def 'typed readbacks retain valid evidence while actual mutation records one immutable replay'(){
        when:
        def decision=stub().getDecision(query()).decision
        def proof=stub().getPublicationEvidence(MigrationEvidenceRequest.newBuilder().setMigrationId(migration).setDecisionId(decisionId).setStageOperationId(stage)
            .setCommandId(UUID.randomUUID().toString()).setPayloadHash('a'*64).build()).evidence
        def first=stub().suspendUserMutation(wire())
        def replay=stub().suspendUserMutation(wire())
        then:
        decision.state==MigrationPublicationState.PUBLICATION_AUTHORIZED
        AuthMigrationWire.evidence(proof).fields()==evidence.fields()
        first.mutation.outcome==MigrationMutationOutcome.MUTATION_NOT_MIG
        !first.mutation.hasBinding()
        replay==first
        AuthMigrationWire.mutationResult(input,first.mutation).payload_hash==input.payload_hash
        fixture.database.transaction {it.fetchOne('select count(*) from auth_user_mutation_receipts').get(0,Long)}==1
    }
    def 'same operation payload changes conflict and wrong mapped writer hash rejects without second receipt'(){
        given:
        assert stub().suspendUserMutation(wire()).hasMutation()
        def changed=L.suspension('user-writer',command.operationId(),command.identityId(),null,null,
            [expected_version:(long)command.expectedVersion(),version:(long)command.version(),phone_contact_version:2L,verification_epoch:command.verificationEpoch(),projection_payload_hash:command.payloadHash()])
        expect:
        stub().suspendUserMutation(AuthMigrationWire.mutation('user-writer',changed)).rejection.code==MigrationRejectionCode.MIGRATION_CONFLICT
        when:
        def forged=L.suspension('attacker',command.operationId(),command.identityId(),null,null,L.object(input.after,false))
        def reply=stub().suspendUserMutation(AuthMigrationWire.mutation('attacker',forged))
        then:
        reply.rejection.code==MigrationRejectionCode.MIGRATION_BAD_INPUT
        !reply.rejection.hasRetryAfterSeconds()
        fixture.database.transaction {it.fetchOne('select count(*) from auth_user_mutation_receipts').get(0,Long)}==1
    }
    def 'core credential and other purpose credential never authenticate readback'(){
        given:
        def wrong=open(key)
        when:
        stub(wrong).getDecision(query())
        then:
        def failure=thrown(StatusRuntimeException)
        failure.status.code==Status.Code.UNAUTHENTICATED
        cleanup:
        wrong?.close()
        where:
        key << [RpcTestCertificates.SERVICE_KEY,MUTATION_KEY]
    }
    def 'purpose transport rejects spoofed requester metadata'(){
        when:
        RpcCalls.withContext(stub(),UUID.randomUUID(),null,null).getDecision(query())
        then:
        def failure=thrown(StatusRuntimeException)
        failure.status.code==Status.Code.UNAUTHENTICATED
    }
    def 'named 12KiB read policy accepts additive data above4KiB but mutation remains4KiB'(){
        given:
        def extra=UnknownFieldSet.newBuilder().addField(100,UnknownFieldSet.Field.newBuilder().addLengthDelimited(ByteString.copyFrom(new byte[4200])).build()).build()
        expect:
        stub().getDecision(query().toBuilder().setUnknownFields(extra).build()).hasDecision()
        when:
        stub().suspendUserMutation(wire().toBuilder().setUnknownFields(extra).build())
        then:
        def failure=thrown(StatusRuntimeException)
        failure.status.code==Status.Code.RESOURCE_EXHAUSTED
        fixture.database.transaction {it.fetchOne('select count(*) from auth_user_mutation_receipts').get(0,Long)}==0
    }
}
