package com.arman.bank.authservice.infrastructure

import com.arman.bank.authservice.application.*
import com.arman.bank.authservice.domain.IdentityVerification.*
import com.arman.bank.authservice.domain.Verification
import com.arman.bank.authservice.domain.Verification.Purpose
import com.arman.bank.authservice.domain.VerificationProjection as P
import com.arman.bank.authservice.infrastructure.*
import com.arman.bank.runtime.Database
import org.testcontainers.containers.PostgreSQLContainer
import spock.lang.Specification
import java.time.*
import java.util.concurrent.*

/** Real typed mTLS, owning PostgreSQL OTP/registration grants and C2 proof persistence. Provider facts and delivery ACKs are synthetic; no actual Keycloak, carrier or financial success claim. */
class AuthSsoRpcIntegrationSpec extends Specification {
    static final String WRITER='sso-provider'
    static final String ISSUER='https://issuer.example/realm'
    static final String PHONE='+971501234567'
    static final String EMAIL='fixture@example.test'
    boolean grantsEnabled=true
    com.sun.net.httpserver.HttpServer httpServer
    HttpVerificationObservations httpTransport
    java.util.concurrent.ExecutorService httpExecutor
    boolean providerEnabled=true, providerActive=true
    def httpRequests=new java.util.concurrent.CopyOnWriteArrayList()
    PostgreSQLContainer postgres
    Database database
    VerificationCrypto crypto
    PostgresIdentityVerificationStore authority
    PostgresVerificationProjectionStore projections
    Flow flow=new Flow(ISSUER,'new-subject','armoney-web','root','tab',Base64.urlEncoder.withoutPadding().encodeToString(([3]*32) as byte[]))
    def setup(){
        postgres=new PostgreSQLContainer('postgres:17.6-alpine');postgres.start()
        database=new Database(postgres.jdbcUrl,postgres.username,postgres.password)
        crypto=new VerificationCrypto('test',[test:([11]*32) as byte[]],[test:([22]*32) as byte[]])
        wire();startRpc()
    }
    def cleanup(){channel?.close();host?.close();httpTransport?.close();httpServer?.stop(0);httpExecutor?.shutdownNow();database?.close();postgres?.stop()}
    void wire(){
        def reader=new PostgresIdentityVerificationStore(database,crypto,([41]*32) as byte[],policy(),null)
        projections=new PostgresVerificationProjectionStore(database,P.Policy.defaults([WRITER] as Set),([42]*32) as byte[],
            { sql -> { UUID identity,Instant now -> reader.projectionAuthorityInTransaction(sql,identity,now) } as VerificationProjectionStore.AuthorityPort })
        authority=new PostgresIdentityVerificationStore(database,crypto,([41]*32) as byte[],policy(),projections,WRITER,grantsEnabled)
    }
    static Policy policy(){Policy.defaults([ISSUER] as Set,['armoney-web'] as Set,[WRITER] as Set)}
    def observed(Closure operation,String email=EMAIL){
        def started=authority.admit(WRITER,flow)
        def observation=new Observation(flow,PHONE,email,PHONE,true,true,started.plusSeconds(600),started)
        operation.call(observation,started)
    }
    def enroll(String email=EMAIL){observed({o,t->authority.enroll(WRITER,new Enrollment(UUID.randomUUID(),flow,PHONE,email),o,t)},email)}
    def open(UUID enrollment,Purpose purpose,int version=1,String email=EMAIL){
        def challenge=observed({o,t->authority.issue(WRITER,new Issue(UUID.randomUUID(),enrollment,flow,purpose,version),o,t)},email)
        assert challenge.error()==null
        def delivery=new PostgresVerificationStore(database,crypto)
        def lease=delivery.claimDelivery().orElseThrow()
        def payload=crypto.decrypt(lease.encrypted(),enrollment,lease.challengeId(),purpose,version)
        assert delivery.finishDelivery(lease.deliveryId(),lease.fence(),true)
        new Consume(UUID.randomUUID(),enrollment,challenge.challengeId(),flow,purpose,version,payload.code())
    }
    def consume(Consume command,String email=EMAIL){observed({o,t->authority.consume(WRITER,command,o,t)},email)}
    def prepare(UUID enrollment){observed({o,t->authority.prepare(WRITER,UUID.randomUUID(),enrollment,flow,o,t)})}
    def row(String table){database.transaction{it.fetchOne('select * from '+table)?.intoMap()}}
    long count(String table){database.transaction{it.fetchOne('select count(*) from '+table).get(0,Long)}}
    void execute(String query,Object...args){database.transaction{it.execute(query,args)}}
    static P.Result ack(P.Claim claim){def c=claim.command();new P.Result(P.Outcome.ACK,new P.Ack(c.operationId(),c.identityId(),c.version(),c.phoneContactVersion(),c.verificationEpoch(),c.payloadHash()))}
    def complete(){
        def enrolled=enroll()
        consume(open(enrolled.enrollmentId(),Purpose.REGISTRATION_EMAIL))
        consume(open(enrolled.enrollmentId(),Purpose.REGISTRATION_PHONE))
        enrolled
    }
    def projected(){
        def enrolled=complete()
        def claim=projections.claim(WRITER).orElseThrow()
        assert authority.attach(WRITER,claim,ack(claim))
        enrolled
    }
    def status(UUID enrollment,String email=EMAIL){observed({o,t->authority.status(WRITER,enrollment,flow,o,t)},email)}
    @spock.lang.Shared com.arman.bank.runtime.rpc.RpcTestCertificates certificates
    com.arman.bank.runtime.rpc.RpcServerHost host
    com.arman.bank.runtime.rpc.RpcChannels channel
    static final String BRIDGE='synthetic-sso-bridge-01234567890123456789'
    static final String WRITE='synthetic-sso-write-01234567890123456789'
    static final String RESOLVE='synthetic-sso-resolve-01234567890123456789'
    static final String LOOKUP='synthetic-sso-lookup-01234567890123456789'
    static final String CONFIRM='synthetic-sso-confirm-01234567890123456789'
    PostgresCodeIntentStore intentStore
    boolean confirmationActive=true
    def setupSpec(){certificates=new com.arman.bank.runtime.rpc.RpcTestCertificates()}
    def cleanupSpec(){certificates?.close()}
    def proofPolicy(){com.arman.bank.authservice.domain.LoginProof.Policy.defaults([ISSUER] as Set,['armoney-web'] as Set,['fixture-v1'] as Set,[WRITER] as Set)}
    void startRpc(){
        def scope=new CodeIntentPairScopes('[{"issuer":"'+ISSUER+'","client_id":"armoney-web"}]','[]')
        def observer={binding,start->new Observation(binding,PHONE,EMAIL,PHONE,true,true,start.plusSeconds(600),start)} as IdentityVerificationStore.Observations
        def verification=new VerificationRoutes(new IdentityVerificationService(authority,observer,policy()),BRIDGE)
        def proofs=new PostgresLoginProofStore(database,proofPolicy(),([51]*32) as byte[],{sql->{binding,now->throw new com.arman.bank.authservice.domain.LoginProof.Failure(com.arman.bank.authservice.domain.LoginProof.Error.UNAVAILABLE)} as LoginProofStore.EligibilityPort})
        intentStore=new PostgresCodeIntentStore(database,proofPolicy(),new CodeIntentRetentionKeys('retention-v1',['retention-v1':Base64.encoder.encodeToString(([61]*32) as byte[])]),
            new CodeIntentDetailCrypto('aead-v1',['aead-v1':Base64.encoder.encodeToString(([62]*32) as byte[])],[] as Set))
        intentStore.cleanup()
        def selected=new PostgresCodeIntentKeyLookupStore(database,proofPolicy(),scope,new CodeIntentRetentionKeys('retention-v1',['retention-v1':Base64.encoder.encodeToString(([61]*32) as byte[])]))
        def confirmations=new PostgresCodeConfirmationStore(database,intentStore,proofs,proofPolicy())
        def confirmer=new CodeConfirmationService(confirmations,{binding,start->
            def now=Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
            new com.arman.bank.authservice.domain.CodeConfirmation.Facts(binding,PHONE,EMAIL,PHONE,confirmationActive,true,true,now,now.plusSeconds(5))
        } as CodeConfirmationObservations)
        def adapter=new AuthSsoRpcAdapter(verification,new LoginProofRoutes(proofs,proofPolicy(),WRITER,WRITE,RESOLVE),new CodeIntentRoutes(intentStore,proofPolicy(),WRITER,WRITE),
            new CodeIntentKeyLookupRoutes(selected,proofPolicy(),scope,WRITER,LOOKUP),new CodeConfirmationRoutes(confirmer,proofPolicy(),scope,WRITER,CONFIRM))
        def policies=new HashMap(adapter.policies());policies[io.grpc.health.v1.HealthGrpc.getCheckMethod().fullMethodName]=com.arman.bank.runtime.rpc.RpcMethodPolicy.core(com.arman.bank.runtime.rpc.RpcTestCertificates.SERVICE_KEY)
        host=com.arman.bank.runtime.rpc.RpcServerHost.start(certificates.config('server',[INTERNAL_GRPC_PORT:com.arman.bank.runtime.rpc.RpcTestCertificates.availablePort().toString()]),database::ready,[adapter],policies)
        channel=open()
    }
    def open(String resolveCredential=RESOLVE){
        def map=[:]
        def descriptor=com.arman.bank.rpc.auth.v1.AuthSsoRpcGrpc.serviceDescriptor
        descriptor.methods.each{method->
            String name=method.bareMethodName
            String header,key
            if(name in ['Enroll','EnrollmentStatus','IssueChallenge','ConsumeChallenge']){header='x-armoney-sso-bridge-key';key=BRIDGE}
            else if(name in ['WriteLoginProof','StageCodeIntent']){header='x-armoney-login-proof-write-key';key=WRITE}
            else if(name=='ResolveLoginProof'){header='x-armoney-login-proof-resolve-key';key=resolveCredential}
            else if(name=='LookupCodeIntentKey'){header='x-armoney-code-intent-lookup-key';key=LOOKUP}
            else {header='x-armoney-login-proof-confirm-key';key=CONFIRM}
            map[method.fullMethodName]=com.arman.bank.runtime.rpc.RpcClientMethodPolicy.purpose(header,key,12288,12288,Duration.ofSeconds(4))
        }
        com.arman.bank.runtime.rpc.RpcChannels.openPurpose(certificates.config('client'),new com.arman.bank.runtime.rpc.RpcEndpoint('localhost',host.port()),map)
    }
    def stub(def connection=channel){com.arman.bank.rpc.auth.v1.AuthSsoRpcGrpc.newBlockingStub(connection.channel())}
    def binding(){com.arman.bank.rpc.auth.v1.AuthSsoEnrollmentBinding.newBuilder().setIssuer(ISSUER).setSubject(flow.subject()).setClientId(flow.clientId())
        .setProviderRootSessionId(flow.rootSessionId()).setProviderTabId(flow.tabId()).setAuthenticationSessionId(flow.authenticationSessionId()).build()}
    def proofWrite(){
        def now=Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        com.arman.bank.rpc.auth.v1.AuthSsoProofWrite.newBuilder().setCommandId(UUID.randomUUID().toString()).setCodeDigest('a'*64).setCodeKeyId('fixture-v1')
            .setIssuer(ISSUER).setSubject(flow.subject()).setClientId('armoney-web').setUserSessionId('user-session').setAuthenticationSessionId(flow.authenticationSessionId())
            .setIssuedAt(now.toString()).setExpiresAt(now.plusSeconds(120).toString()).setKind(com.arman.bank.rpc.auth.v1.AuthSsoProofKind.SSO_INTERACTIVE)
            .setEventId(AuthSsoWire.nullable(UUID.randomUUID().toString())).setPasswordAuthenticatedAt(AuthSsoWire.nullable(now.toString())).build()
    }
    def resolve(){com.arman.bank.rpc.auth.v1.AuthSsoProofResolve.newBuilder().setCodeDigest('a'*64).setCodeKeyId('fixture-v1').setIssuer(ISSUER)
        .setSubject(flow.subject()).setClientId('armoney-web').setUserSessionId('user-session').build()}
    def keyLookup(){com.arman.bank.rpc.auth.v1.AuthSsoLookupRequest.newBuilder().setIssuer(ISSUER).setSubject(flow.subject()).setClientId('armoney-web').setUserSessionId('user-session')
        .addCandidates(com.arman.bank.rpc.auth.v1.AuthSsoKeyCandidate.newBuilder().setCodeKeyId('fixture-v1').setCodeDigest('a'*64)).build()}
    UUID enrolledThroughRpc(){
        def start=stub().enroll(com.arman.bank.rpc.auth.v1.AuthSsoEnrollRequest.newBuilder().setBinding(binding()).setCommandId(UUID.randomUUID().toString()).setPhoneNumber(PHONE).setEmail(EMAIL).build())
        assert start.hasEnrollment()
        UUID id=UUID.fromString(start.enrollment.enrollmentId)
        assert stub().enrollmentStatus(com.arman.bank.rpc.auth.v1.AuthSsoStatusRequest.newBuilder().setBinding(binding()).setEnrollmentId(id.toString()).build()).enrollment.state==com.arman.bank.rpc.auth.v1.AuthSsoEnrollmentState.SSO_PENDING_CONTACTS
        [Purpose.REGISTRATION_EMAIL,Purpose.REGISTRATION_PHONE].each{purpose->
            def wirePurpose=purpose==Purpose.REGISTRATION_EMAIL?com.arman.bank.rpc.auth.v1.AuthSsoPurpose.SSO_REGISTRATION_EMAIL:com.arman.bank.rpc.auth.v1.AuthSsoPurpose.SSO_REGISTRATION_PHONE
            def challenge=stub().issueChallenge(com.arman.bank.rpc.auth.v1.AuthSsoIssueRequest.newBuilder().setBinding(binding()).setEnrollmentId(id.toString()).setCommandId(UUID.randomUUID().toString()).setPurpose(wirePurpose).setContactVersion(1).build())
            assert challenge.hasChallenge()
            def delivery=new PostgresVerificationStore(database,crypto)
            def lease=delivery.claimDelivery().orElseThrow()
            def code=crypto.decrypt(lease.encrypted(),id,lease.challengeId(),purpose,1)
            assert delivery.finishDelivery(lease.deliveryId(),lease.fence(),true) // Synthetic delivery acknowledgement; actual owning OTP consume below.
            def receipt=stub().consumeChallenge(com.arman.bank.rpc.auth.v1.AuthSsoConsumeRequest.newBuilder().setBinding(binding()).setEnrollmentId(id.toString()).setCommandId(UUID.randomUUID().toString()).setPurpose(wirePurpose).setContactVersion(1)
                .setChallengeId(challenge.challenge.challengeId).setCode(code.code()).build())
            assert receipt.hasReceipt()&&receipt.receipt.contactVersion==1
        }
        def claim=projections.claim(WRITER).orElseThrow();assert authority.attach(WRITER,claim,ack(claim))
        assert stub().enrollmentStatus(com.arman.bank.rpc.auth.v1.AuthSsoStatusRequest.newBuilder().setBinding(binding()).setEnrollmentId(id.toString()).build()).enrollment.state==com.arman.bank.rpc.auth.v1.AuthSsoEnrollmentState.SSO_PROJECTED
        id
    }
    def 'nine real mTLS methods preserve actual OTP receipt grant stage key confirmation and proof resolution'(){
        given:
        enrolledThroughRpc()
        def input=proofWrite()
        expect:
        stub().writeLoginProof(input).rejection.code==com.arman.bank.rpc.auth.v1.AuthSsoRejectionCode.SSO_UNAVAILABLE // Existing positive legacy supplier remains disabled.
        stub().resolveLoginProof(resolve()).rejection.code==com.arman.bank.rpc.auth.v1.AuthSsoRejectionCode.SSO_PROOF_MISSING
        when:
        def first=stub().stageCodeIntent(input)
        def repeated=stub().stageCodeIntent(input)
        def key=stub().lookupCodeIntentKey(keyLookup())
        def confirmed=stub().confirmCodeIntent(resolve())
        def resolved=stub().resolveLoginProof(resolve())
        then:
        first.hasIntent()&&first==repeated
        key.selected.codeKeyId=='fixture-v1'
        confirmed.hasProof()&&confirmed.proof.loginNoticeEligible&&confirmed.proof.hasLoginNoticeEligible()
        resolved.proof==confirmed.proof
        database.transaction{it.fetchOne('select count(*) from sso_code_intents').get(0,Long)}==1
        database.transaction{it.fetchOne('select count(*) from sso_login_proofs').get(0,Long)}==1
    }
    def 'negative provider facts commit suspension before typed conflict response'(){
        given:
        enrolledThroughRpc();assert stub().stageCodeIntent(proofWrite()).hasIntent()
        confirmationActive=false
        when:
        def result=stub().confirmCodeIntent(resolve())
        then:
        result.rejection.code==com.arman.bank.rpc.auth.v1.AuthSsoRejectionCode.SSO_CONFLICT
        row('verification_authorities').state=='SUSPENDED'
        database.transaction{it.fetchOne('select count(*) from sso_login_proofs').get(0,Long)}==0
    }
    def 'wrong purpose keys and requester headers never become explicit proof absence'(){
        given:
        def wrong=open(WRITE)
        when:
        stub(wrong).resolveLoginProof(resolve())
        then:
        def failure=thrown(io.grpc.StatusRuntimeException)
        failure.status.code==io.grpc.Status.Code.UNAUTHENTICATED
        when:
        com.arman.bank.runtime.rpc.RpcCalls.withContext(stub(),UUID.randomUUID(),null,null).resolveLoginProof(resolve())
        then:
        def spoofed=thrown(io.grpc.StatusRuntimeException)
        spoofed.status.code==io.grpc.Status.Code.UNAUTHENTICATED
        cleanup:
        wrong?.close()
    }
    def 'original cancelled request budget blocks existing PG scope before stage mutation or remote work'(){
        given:
        def context=io.grpc.Context.current().withCancellation()
        when:
        context.run{
            try(def budget=AuthSsoRpcBudget.begin()){
                intentStore.inRequest(WRITER){request->context.cancel(null);request.stage(AuthSsoWire.write(proofWrite()))}
            }
        }
        then:
        thrown(com.arman.bank.authservice.domain.LoginProof.Failure)
        database.transaction{it.fetchOne('select count(*) from sso_code_intents').get(0,Long)}==0
    }
}
