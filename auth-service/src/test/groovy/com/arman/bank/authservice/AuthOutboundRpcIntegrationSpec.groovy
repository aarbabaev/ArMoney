package com.arman.bank.authservice.infrastructure

import com.arman.bank.authservice.application.*
import com.arman.bank.authservice.domain.*
import com.arman.bank.authservice.domain.LegacyMigrationOtp as O
import com.arman.bank.authservice.domain.VerificationProjection as V
import com.arman.bank.rpc.user.v1.*
import com.arman.bank.rpc.user.bridges.v1.*
import com.arman.bank.rpc.sso.v1.*
import com.arman.bank.runtime.rpc.*
import io.grpc.stub.StreamObserver
import spock.lang.Shared
import spock.lang.Specification
import java.time.*
import java.util.concurrent.TimeUnit

/** Actual Netty/mTLS transport and strict typed client parity with synthetic destination handlers.
 * No User PostgreSQL migration, real Keycloak observation or completed migration is claimed here. */
class AuthOutboundRpcIntegrationSpec extends Specification {
    @Shared RpcTestCertificates certificates
    RpcServerHost host
    static final String PROJECTION='synthetic-projection-key-01234567890123456789'
    static final String STAGE='synthetic-stage-key-01234567890123456789'
    static final String PUBLICATION='synthetic-publication-key-01234567890123456789'
    static final String CURRENT='synthetic-current-key-01234567890123456789'
    static final String STATUS='s'*512
    UUID owner=UUID.randomUUID(),profileId=UUID.randomUUID()
    boolean conflict=false,badOwner=false,badAck=false,negative=false,omitFlag=false
    long delayMillis=0
    def calls=new java.util.concurrent.CopyOnWriteArrayList<String>()
    def setupSpec(){certificates=new RpcTestCertificates()}
    def cleanupSpec(){certificates?.close()}
    static void reply(StreamObserver observer,Object value){observer.onNext(value);observer.onCompleted()}
    def setup(){
        def spec=this
        def core=new UserRpcGrpc.UserRpcImplBase(){
            void registerPhone(PhoneRequest request,StreamObserver observer){spec.calls.add('registration');reply(observer,spec.conflict?
                EmptyReply.newBuilder().setRejection(Rejection.newBuilder().setCode(RejectionCode.REGISTRATION_PHONE_CONFLICT)).build():EmptyReply.newBuilder().setSuccess(Empty.defaultInstance).build())}
            void getProfile(Empty request,StreamObserver observer){spec.calls.add('profile');reply(observer,ProfileReply.newBuilder().setProfile(Profile.newBuilder().setId(spec.profileId.toString())
                .setIdentityId((spec.badOwner?UUID.randomUUID():spec.owner).toString()).setDisplayName('Synthetic Owner').setPhoneNumber('+971501234567').setPhoneVerified(false)).build())}
        }
        def projection=new UserVerificationRpcGrpc.UserVerificationRpcImplBase(){
            void projectVerification(ProjectionCommand request,StreamObserver observer){spec.calls.add('projection');reply(observer,ProjectionReply.newBuilder().setSuccess(ProjectionAck.newBuilder()
                .setOperationId(request.operationId).setIdentityId(request.identityId).setVersion(request.version).setPhoneContactVersion(request.phoneContactVersion).setVerificationEpoch(request.verificationEpoch)
                .setPayloadHash(spec.badAck?'b'*64:request.payloadHash)).build())}
        }
        def migration=new UserMigrationRpcGrpc.UserMigrationRpcImplBase(){
            void stage(StageCommand request,StreamObserver observer){
                spec.calls.add('stage');def fields=[protocol_version:1L,migration_id:request.migrationId,stage_operation_id:request.stageOperationId,identity_id:request.identityId,profile_id:request.profileId,
                    baseline_generation:17L,contact_mutation_revision:0L,projection_present:false,projection_revision:null,phone_contact_version:null,verification_epoch:null,email_contact_version:request.emailContactVersion,
                    email_digest:request.emailDigest,baseline_hash:'b'*64,authorization_deadline:request.authorizationDeadline,payload_hash:request.payloadHash]
                fields.stage_ack_hash=O.hash('armoney-user-migration-stage-ack-v1',O.ACK[0..-2],fields)
                reply(observer,StageReply.newBuilder().setSuccess((StageAck)GrpcUserBridges.encode(StageAck.newBuilder(),fields,O.ACK)).build())
            }
            void publish(PublicationCommand request,StreamObserver observer){spec.calls.add('publish');reply(observer,spec.publicationReply(request))}
            void getPublicationResult(PublicationCommand request,StreamObserver observer){spec.calls.add('result');reply(observer,spec.publicationReply(request))}
            void resolve(PublicationCommand request,StreamObserver observer){spec.calls.add('resolve');reply(observer,ResolveReply.newBuilder().setSuccess(ResolveResult.newBuilder().setMigrationId(request.migrationId).setDecisionId(request.decisionId).setState(ResolutionState.RELEASED_AFTER_COMPLETION)).build())}
        }
        def current=new UserCurrentRpcGrpc.UserCurrentRpcImplBase(){
            void getCurrentUserRevision(CurrentCommand request,StreamObserver observer){
                spec.calls.add('current');if(spec.delayMillis)Thread.sleep(spec.delayMillis)
                def result=CurrentResult.newBuilder().setProtocolVersion(request.protocolVersion).setOperationId(request.operationId).setIdentityId(request.identityId).setPayloadHash(request.payloadHash)
                    .setMigrationId(request.migrationId).setDecisionId(request.decisionId).setClassificationGeneration(request.classificationGeneration).setAuthEpoch(request.authEpoch).setAuthSourceRevision(request.authSourceRevision)
                    .setStatus(CurrentStatus.CURRENT).setObservedAtUs(0).setCurrent(UserRevision.newBuilder().setProfileId(spec.profileId.toString()).setShardId('primary').setBaselineGeneration(1).setContactMutationRevision(0).setProjectionPresent(false))
                reply(observer,CurrentReply.newBuilder().setSuccess(result).build())
            }
        }
        def provider=new SsoObservationsRpcGrpc.SsoObservationsRpcImplBase(){
            void observeEnrollment(EnrollmentBinding request,StreamObserver observer){spec.calls.add('enrollment');def result=EnrollmentFacts.newBuilder().setBinding(request).setUsername('+971501234567').setEmail('synthetic@example.test')
                .setPhoneNumber('+971501234567').setEnabled(!spec.negative).setAuthenticationSessionActive(!spec.negative).setAuthenticationSessionExpiresAt(Instant.now().plusSeconds(120).toString());if(spec.omitFlag)result.clearEnabled();reply(observer,result.build())}
            void observeCodeSession(SessionBinding request,StreamObserver observer){spec.calls.add('code-session');reply(observer,spec.facts(request))}
            void observeMigrationReadiness(MigrationRequest request,StreamObserver observer){spec.calls.add('readiness');reply(observer,MigrationFacts.newBuilder().setProtocolVersion(2).setPurpose(request.purpose).setOriginalRedirectUri(request.originalRedirectUri)
                .setFacts(spec.facts(request.binding)).setProviderEmailVerified(!spec.negative).build())}
        }
        def services=[core,projection,migration,current,provider]
        def policies=[:]
        core.bindService().methods.each{policies[it.methodDescriptor.fullMethodName]=RpcMethodPolicy.core(RpcTestCertificates.SERVICE_KEY)}
        policies[io.grpc.health.v1.HealthGrpc.getCheckMethod().fullMethodName]=RpcMethodPolicy.core(RpcTestCertificates.SERVICE_KEY)
        policies[UserVerificationRpcGrpc.getProjectVerificationMethod().fullMethodName]=purpose('x-armoney-verification-projection-key',PROJECTION)
        policies[UserMigrationRpcGrpc.getStageMethod().fullMethodName]=purpose('x-armoney-migration-stage-key',STAGE)
        [UserMigrationRpcGrpc.getPublishMethod(),UserMigrationRpcGrpc.getGetPublicationResultMethod(),UserMigrationRpcGrpc.getResolveMethod()].each{policies[it.fullMethodName]=purpose('x-armoney-migration-publication-key',PUBLICATION)}
        policies[UserCurrentRpcGrpc.getGetCurrentUserRevisionMethod().fullMethodName]=RpcMethodPolicy.purpose('x-armoney-migration-user-current-key',[auth:[CURRENT]],4096,4096,Duration.ofSeconds(4))
        [SsoObservationsRpcGrpc.getObserveEnrollmentMethod(),SsoObservationsRpcGrpc.getObserveCodeSessionMethod(),SsoObservationsRpcGrpc.getObserveMigrationReadinessMethod()].each{policies[it.fullMethodName]=purpose('x-armoney-auth-status-key',STATUS)}
        host=RpcServerHost.start(certificates.config('server',[INTERNAL_GRPC_PORT:RpcTestCertificates.availablePort().toString()]),{true},services,policies)
    }
    def cleanup(){host?.close()}
    static RpcMethodPolicy purpose(String header,String key){RpcMethodPolicy.purpose(header,[auth:[key]],12288,12288,Duration.ofSeconds(4))}
    def environment(Map extra=[:]){certificates.environment('client',[USER_GRPC_TARGET:'localhost:'+host.port(),USER_PRIMARY_GRPC_TARGET:'localhost:'+host.port(),SSO_GRPC_TARGET:'localhost:'+host.port()]+extra)}
    def settings(Map extra=[:]){AuthOutboundSettings.from(environment(extra))}
    static URI origin(){URI.create('https://localhost')}
    def publicationReply(PublicationCommand request){
        def fields=new LinkedHashMap();PostgresMigrationFinalAckStore.FINAL.each{field->fields[field]=field in ['protocol_version','baseline_generation','publication_revision','email_contact_version','email_receipt_generation','phone_receipt_generation']?1L:field=='contact_mutation_revision'?0L:field.endsWith('_id')?UUID.randomUUID().toString():'a'*64}
        fields.migration_id=request.migrationId;fields.decision_id=request.decisionId;fields.stage_operation_id=request.stageOperationId;fields.command_id=request.commandId;fields.payload_hash=request.payloadHash
        PublicationReply.newBuilder().setSuccess((PublicationAck)GrpcUserBridges.encode(PublicationAck.newBuilder(),fields,PostgresMigrationFinalAckStore.FINAL)).build()
    }
    def facts(SessionBinding binding){
        def result=CodeSessionFacts.newBuilder().setBinding(binding).setUsername('+971501234567').setEmail(NullableText.newBuilder().setNullValue(true)).setPhoneNumber(NullableText.newBuilder().setNullValue(true))
            .setEnabled(!negative).setUserSessionActive(!negative).setClientSessionActive(true).setObservedAt('2030-01-01T00:00:00Z').setValidUntil('2030-01-01T00:00:05Z')
        if(omitFlag)result.clearUserSessionActive();result.build()
    }
    def 'core registration and optional display name preserve owner conflict interruption and close behavior'(){
        given:
        def registration=new HttpRegistrationProfiles(origin(),RpcTestCertificates.SERVICE_KEY,environment())
        def notice=new HttpLoginNotificationProfiles(origin(),RpcTestCertificates.SERVICE_KEY,settings())
        when:
        registration.provision(owner,'+971501234567')
        then:
        notice.displayName(owner)=='Synthetic Owner'
        when:
        conflict=true;registration.provision(owner,'+971501234567')
        then:
        def rejected=thrown(AuthFailure);rejected.kind()==AuthFailure.Kind.CONFLICT
        when:
        badOwner=true
        then:
        notice.displayName(owner)==null
        when:
        notice.close()
        then:
        notice.displayName(owner)==null
        cleanup:
        registration?.close();notice?.close()
    }
    def 'projection canonical request and full ACK binding retain uncertainty as retry'(){
        given:
        def transport=new HttpVerificationProjection(origin(),PROJECTION,settings())
        def command=V.create(UUID.randomUUID(),owner,0,1,'+971501234567',1,1)
        def claim=new V.Claim('auth',command,HttpVerificationProjection.body(command),UUID.randomUUID(),Instant.now().plusSeconds(20),Instant.now().plusSeconds(30),0)
        expect:
        transport.send(claim).outcome()==V.Outcome.ACK
        when:
        badAck=true
        then:
        transport.send(claim).outcome()==V.Outcome.RETRY
        cleanup:
        transport?.close()
    }
    def 'migration profile preflight and stage use explicit primary even when generic target is unavailable'(){
        given:
        def adapter=new HttpLegacyMigrationStage(origin(),RpcTestCertificates.SERVICE_KEY,STAGE,Clock.systemUTC(),settings([USER_GRPC_TARGET:'localhost:1']))
        def now=Instant.now();def seed=new O.Seed(UUID.randomUUID(),UUID.randomUUID(),UUID.randomUUID(),UUID.randomUUID(),owner,'+971501234567',7L,'a'*64,1L,now,now.plusSeconds(900),now.plusSeconds(75))
        when:
        def exchange=adapter.stage(seed)
        then:
        exchange.request().profile_id==profileId.toString()
        exchange.request().identity_id==owner.toString()
        profileId!=owner
        !exchange.acknowledgement().projection_present
        exchange.acknowledgement().projection_revision==null
        calls.containsAll(['profile','stage'])
        cleanup:
        adapter?.close()
    }
    def 'publication result resolution and current keep exact typed correlation and nullable revision'(){
        given:
        def migration=GrpcUserBridges.publication(settings(),origin(),PUBLICATION)
        def current=GrpcUserBridges.current(settings(),origin(),CURRENT)
        def tuple=[migration_id:UUID.randomUUID().toString(),decision_id:UUID.randomUUID().toString(),stage_operation_id:UUID.randomUUID().toString(),command_id:UUID.randomUUID().toString(),payload_hash:'a'*64]
        def query=LiveUserRevision.current('auth',UUID.randomUUID(),owner,UUID.fromString(tuple.migration_id),UUID.fromString(tuple.decision_id),1,1,1)
        when:
        def published=migration.publication('user-publish',tuple,Duration.ofSeconds(4))
        def result=migration.publication('user-publication-result',tuple,Duration.ofSeconds(4))
        def resolved=migration.publication('user-resolve',tuple,Duration.ofSeconds(4))
        def observed=LiveUserRevision.currentResponse(query,current.current(query,Duration.ofSeconds(4)))
        then:
        published.payload_hash==tuple.payload_hash&&result.decision_id==tuple.decision_id
        resolved==[migration_id:tuple.migration_id,decision_id:tuple.decision_id,state:'RELEASED_AFTER_COMPLETION']
        observed.current.projection_present==false&&observed.current.verification_epoch==null
        cleanup:
        migration?.close();current?.close()
    }
    def 'provider three typed calls accept 512 purpose key and preserve negative status versus positive admission'(){
        given:
        def adapter=new GrpcSsoObservations(settings(),origin(),STATUS)
        def issuer='https://issuer.example/realm'
        def flow=new IdentityVerification.Flow(issuer,'subject','client','root','tab',Base64.urlEncoder.withoutPadding().encodeToString(([3]*32) as byte[]))
        def policy=IdentityVerification.Policy.defaults([issuer] as Set,['client'] as Set,['auth'] as Set)
        def binding=new LoginProof.Binding(issuer,'subject','client','session')
        def request=new MigrationProviderReadinessPort.Request(MigrationProviderReadinessPort.Purpose.MIGRATION_MANAGED,'https://bank.example/migration/callback',binding)
        expect:
        adapter.enrollment(flow,Instant.now(),policy,false).enabled()
        adapter.code(binding,Instant.now(),Duration.ofSeconds(4)).email()==null
        adapter.readiness(request,Instant.now(),Duration.ofSeconds(4)).providerEmailVerified()
        when:
        negative=true
        then:
        !adapter.enrollment(flow,Instant.now(),policy,true).enabled()
        !adapter.code(binding,Instant.now(),Duration.ofSeconds(4)).enabled()
        !adapter.readiness(request,Instant.now(),Duration.ofSeconds(4)).providerEmailVerified()
        when:
        adapter.enrollment(flow,Instant.now(),policy,false)
        then:
        thrown(Verification.Failure)
        when:
        omitFlag=true;adapter.code(binding,Instant.now(),Duration.ofSeconds(4))
        then:
        thrown(LoginProof.Failure)
        cleanup:
        adapter?.close()
    }
    def 'remaining budget expiration is unavailable and never refreshes into a new four seconds'(){
        given:
        def current=GrpcUserBridges.current(settings(),origin(),CURRENT)
        def query=LiveUserRevision.current('auth',UUID.randomUUID(),owner,UUID.randomUUID(),UUID.randomUUID(),1,1,1)
        delayMillis=300
        when:
        long start=System.nanoTime();current.current(query,Duration.ofMillis(30))
        then:
        thrown(RuntimeException)
        System.nanoTime()-start<TimeUnit.SECONDS.toNanos(2)
        cleanup:
        current?.close()
    }
}
