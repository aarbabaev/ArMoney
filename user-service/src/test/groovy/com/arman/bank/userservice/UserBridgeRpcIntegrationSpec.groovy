package com.arman.bank.userservice

import com.arman.bank.rpc.user.bridges.v1.*
import com.arman.bank.runtime.rpc.*
import com.arman.bank.runtime.ServiceRuntime
import com.arman.bank.userservice.application.*
import com.arman.bank.userservice.domain.*
import com.arman.bank.userservice.infrastructure.*
import io.grpc.Status
import io.grpc.StatusRuntimeException
import io.grpc.health.v1.HealthGrpc
import spock.lang.Shared
import spock.lang.Specification
import java.time.Duration
import java.net.http.*

/** Real mTLS + User-owned PostgreSQL. Synthetic Auth evidence is not cross-service acceptance. */
class UserBridgeRpcIntegrationSpec extends Specification {
    @Shared RpcTestCertificates certificates
    static final String PROJECTION = 'synthetic-projection-purpose-key-12345'
    static final String STAGE = 'synthetic-stage-purpose-key-1234567890'
    static final String PUBLICATION = 'synthetic-publication-purpose-key-1234'
    static final String CURRENT = 'synthetic-current-purpose-key-12345678'
    LiveUserFixture f
    RpcServerHost server
    RpcChannels client, core
    UserBridgeBindings bindings

    def setupSpec() { certificates = new RpcTestCertificates() }
    def cleanupSpec() { certificates?.close() }
    def setup() {
        f = new LiveUserFixture()
        def projection = new VerificationProjectionConfiguration(true, [auth: PROJECTION])
        def migration = new MigrationBaselineConfiguration(true, [auth:[STAGE]], [auth:[PUBLICATION]], new URI('http://auth-primary:8080'), 'synthetic-decision-purpose-key-1234567')
        def live = new LiveUserRevisionConfiguration(true, [auth:[CURRENT]], new URI('http://auth-primary:8080'), 'user', 'synthetic-mutation-purpose-key-1234567')
        bindings = new UserBridgeBindings(projection, new PostgresVerificationProjectionStore(f.database), migration, f.migrations, live, new PostgresLiveUserCurrentStore(f.database))
        def policies = new HashMap(bindings.policies())
        policies[HealthGrpc.getCheckMethod().fullMethodName] = RpcMethodPolicy.core(RpcTestCertificates.SERVICE_KEY)
        server = RpcServerHost.start(certificates.config('server', [INTERNAL_GRPC_PORT:RpcTestCertificates.availablePort().toString()]), {true}, bindings.services(), policies)
        client = purpose()
        core = RpcChannels.open(certificates.config('client'), new RpcEndpoint('localhost',server.port()))
    }
    def cleanup() { client?.close(); core?.close(); server?.close(); f?.close() }
    RpcChannels purpose(String stageKey = STAGE) {
        def methods = [:]
        methods[UserVerificationRpcGrpc.getProjectVerificationMethod().fullMethodName] = RpcClientMethodPolicy.purpose('x-armoney-verification-projection-key',PROJECTION,12288,12288,Duration.ofSeconds(4))
        methods[UserMigrationRpcGrpc.getStageMethod().fullMethodName] = RpcClientMethodPolicy.purpose('x-armoney-migration-stage-key',stageKey,12288,12288,Duration.ofSeconds(4))
        [UserMigrationRpcGrpc.getPublishMethod(),UserMigrationRpcGrpc.getGetPublicationResultMethod(),UserMigrationRpcGrpc.getResolveMethod()].each { methods[it.fullMethodName] = RpcClientMethodPolicy.purpose('x-armoney-migration-publication-key',PUBLICATION,12288,12288,Duration.ofSeconds(4)) }
        methods[UserCurrentRpcGrpc.getGetCurrentUserRevisionMethod().fullMethodName] = RpcClientMethodPolicy.purpose('x-armoney-migration-user-current-key',CURRENT,4096,4096,Duration.ofSeconds(4))
        RpcChannels.openPurpose(RpcConfiguration.fromPurpose(certificates.environment('client',[:])),new RpcEndpoint('localhost',server.port()),methods)
    }
    static def wire(Class type, Map fields) {
        def builder=type.newBuilder()
        fields.each { key,value ->
            if(value!=null) {
                def field=builder.descriptorForType.findFieldByName(key)
                builder.setField(field,field.javaType==com.google.protobuf.Descriptors.FieldDescriptor.JavaType.LONG ? ((Number)value).longValue() : value)
            }
        }
        builder.build()
    }
    def projection() { UserVerificationRpcGrpc.newBlockingStub(client.channel()) }
    def migration() { UserMigrationRpcGrpc.newBlockingStub(client.channel()) }
    def current() { UserCurrentRpcGrpc.newBlockingStub(client.channel()) }

    def 'real projection preserves canonical hash replay conflict and explicit presence'() {
        given:
        def c=LiveUserRevisionSpec.command(UUID.randomUUID())
        def request=ProjectionCommand.newBuilder().setOperationId(c.operationId().toString()).setIdentityId(c.identityId().toString())
            .setExpectedVersion(c.expectedVersion()).setVersion(c.version()).setCanonicalPhone(c.canonicalPhone())
            .setPhoneContactVersion(c.phoneContactVersion()).setVerificationEpoch(c.verificationEpoch()).setPayloadHash(c.payloadHash()).build()
        when:
        def first=projection().projectVerification(request)
        def second=projection().projectVerification(request)
        then:
        first == second
        first.success.payloadHash == c.payloadHash()
        first.success.version == c.version()
        f.count('verification_projection_operations') == 1
        projection().projectVerification(request.toBuilder().clearExpectedVersion().build()).rejection.code == BridgeRejectionCode.MALFORMED
        projection().projectVerification(request.toBuilder().setPayloadHash('0'*64).build()).rejection.code == BridgeRejectionCode.MALFORMED
    }

    def 'core and crossed purpose credentials cannot access migration even with well formed TLS'() {
        when:
        UserMigrationRpcGrpc.newBlockingStub(core.channel()).stage(StageCommand.defaultInstance)
        then:
        def coreFailure=thrown(StatusRuntimeException)
        coreFailure.status.code == Status.Code.UNAUTHENTICATED
        when:
        def crossed=purpose(PUBLICATION)
        try { UserMigrationRpcGrpc.newBlockingStub(crossed.channel()).stage(StageCommand.defaultInstance) } finally { crossed.close() }
        then:
        def crossedFailure=thrown(StatusRuntimeException)
        crossedFailure.status.code == Status.Code.UNAUTHENTICATED
    }

    def 'all migration methods retain canonical witnesses replay and actual release then current revision'() {
        given:
        def owner=UUID.randomUUID()
        f.profiles.registerPhone(owner,'+971501234567')
        def profile=f.profiles.save(new Profile(UUID.randomUUID(),owner,'Synthetic'))
        def command=MigrationBaselineSpec.stage(owner,profile.id())
        when:
        def stage=migration().stage(wire(StageCommand,command)).success
        then:
        stage.hasProjectionPresent() && !stage.projectionPresent
        !stage.hasProjectionRevision() && !stage.hasPhoneContactVersion() && !stage.hasVerificationEpoch()
        migration().stage(wire(StageCommand,command)).success == stage
        stage.payloadHash == command.payload_hash
        when:
        def tuple=[migration_id:command.migration_id,decision_id:UUID.randomUUID().toString(),stage_operation_id:command.stage_operation_id,command_id:UUID.randomUUID().toString(),payload_hash:command.payload_hash]
        f.decision=[decision_id:tuple.decision_id,migration_id:tuple.migration_id,stage_operation_id:tuple.stage_operation_id,payload_hash:tuple.payload_hash,state:'PUBLICATION_AUTHORIZED']
        f.proof=[protocol_version:1L,migration_id:tuple.migration_id,decision_id:tuple.decision_id,stage_operation_id:tuple.stage_operation_id,identity_id:owner.toString(),baseline_hash:stage.baselineHash,stage_ack_hash:stage.stageAckHash,email_contact_version:command.email_contact_version,email_digest:command.email_digest,email_receipt_id:UUID.randomUUID().toString(),email_receipt_generation:1L,phone_receipt_id:UUID.randomUUID().toString(),phone_receipt_generation:1L,policy_version:command.policy_version,payload_hash:command.payload_hash,state:'PUBLICATION_AUTHORIZED']
        def order=new ArrayList(MigrationPublicationEvidence.FIELDS);order.remove('receipt_snapshot_hash');order.remove('state')
        f.proof.receipt_snapshot_hash=MigrationBaseline.hash('armoney-legacy-migration-receipts-v1',order,f.proof)
        def published=migration().publish(wire(PublicationCommand,tuple)).success
        then:
        published.finalAckHash == migration().getPublicationResult(wire(PublicationCommand,tuple)).success.finalAckHash
        migration().publish(wire(PublicationCommand,tuple)).success == published
        when:
        f.decision.state='COMPLETED'
        def resolved=migration().resolve(wire(PublicationCommand,tuple)).success
        def baseline=[migration_id:tuple.migration_id,decision_id:tuple.decision_id,publication_revision:published.publicationRevision,final_ack_hash:published.finalAckHash]
        def request=LiveUserRevisionSpec.currentRequest(owner,baseline)
        // The existing fixture's writer matches the server-mapped auth writer.
        def fields=new LinkedHashMap(request);fields.remove('payload_hash');request=new LinkedHashMap(request)
        request.payload_hash=LiveUserRevision.hash('current-request',LiveUserRevision.withWriter('auth',fields))
        def observed=current().getCurrentUserRevision(wire(CurrentCommand,request)).success
        then:
        resolved.state == ResolutionState.RELEASED_AFTER_COMPLETION
        observed.status == CurrentStatus.CURRENT
        observed.current.profileId == profile.id().toString()
        observed.current.hasProjectionPresent() && !observed.current.projectionPresent
        !observed.current.hasProjectionRevision()
        observed.payloadHash == request.payload_hash
        f.profiles.find(owner).orElseThrow().phoneVerified()
    }

    def 'migration missing fields invalid hash and absent current presence retain typed errors'() {
        expect:
        migration().stage(StageCommand.defaultInstance).rejection.code == BridgeRejectionCode.MALFORMED
        migration().stage(wire(StageCommand,MigrationBaselineSpec.stage()+[payload_hash:'0'*64])).rejection.code == BridgeRejectionCode.MALFORMED
        migration().publish(PublicationCommand.defaultInstance).rejection.code == BridgeRejectionCode.MALFORMED
        current().getCurrentUserRevision(CurrentCommand.defaultInstance).rejection.code == BridgeRejectionCode.REJECTED
    }

    def 'HTTP and RPC migration attempts share one existing rate budget'() {
        given:
        def projectionConfig=new VerificationProjectionConfiguration(true,[auth:PROJECTION])
        def migrationConfig=new MigrationBaselineConfiguration(true,[auth:[STAGE]],[auth:[PUBLICATION]],new URI('http://auth-primary:8080'),'synthetic-decision-purpose-key-1234567')
        def routes=new ProfileRoutes(new ProfileService(f.profiles),RpcTestCertificates.SERVICE_KEY,
            projectionConfig,new PostgresVerificationProjectionStore(f.database),migrationConfig,f.migrations,bindings)
        def http=ServiceRuntime.start('user-service',0,null,routes::configure)
        def httpClient=HttpClient.newHttpClient()
        def request=HttpRequest.newBuilder(new URI("http://localhost:${http.port()}"+MigrationBaselineRoutes.PREFIX+'user-stage'))
            .timeout(Duration.ofSeconds(4)).header('Content-Type','application/json').header(MigrationBaselineRoutes.STAGE_HEADER,STAGE)
            .POST(HttpRequest.BodyPublishers.ofString('{}')).build()
        expect:
        httpClient.send(request,HttpResponse.BodyHandlers.ofString()).statusCode()==400
        (1..119).every { migration().stage(StageCommand.defaultInstance).rejection.code==BridgeRejectionCode.MALFORMED }
        when:
        def limited=httpClient.send(request,HttpResponse.BodyHandlers.ofString())
        then:
        limited.statusCode()==429
        limited.headers().firstValue('Retry-After').orElseThrow()=='60'
        limited.body()=='{"error":"rejected"}'
        migration().stage(StageCommand.defaultInstance).rejection.code==BridgeRejectionCode.MIGRATION_CAPACITY
        cleanup:
        httpClient?.close();http?.close()
    }
}
