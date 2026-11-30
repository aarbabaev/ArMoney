package com.arman.bank.authservice

import com.arman.bank.authservice.application.*
import com.arman.bank.authservice.infrastructure.*
import com.arman.bank.rpc.auth.v1.*
import com.arman.bank.runtime.Database
import com.arman.bank.runtime.rpc.*
import org.testcontainers.containers.PostgreSQLContainer
import spock.lang.Shared
import spock.lang.Specification
import java.time.*

/** Actual typed mTLS calls with an isolated migrated owning database. */
class AuthRpcIntegrationSpec extends Specification {
    @Shared RpcTestCertificates certificates
    PostgreSQLContainer postgres
    Database database
    RpcServerHost host
    RpcChannels channel
    def setupSpec() { certificates = new RpcTestCertificates() }
    def cleanupSpec() { certificates?.close() }
    def setup() {
        postgres = new PostgreSQLContainer('postgres:17.6-alpine'); postgres.start()
        database = new Database(postgres.jdbcUrl, postgres.username, postgres.password)
        def service = new AuthService(new PostgresAuthStore(database), new Argon2Passwords(), Clock.systemUTC(),
            { UUID id, String phone -> } as RegistrationProfiles)
        def provider = { String token -> new SsoTokens.Principal('https://synthetic.test', token, '+971501234568', 'sso@example.test', true, true) } as SsoTokens
        def contacts = new PostgresSmsContacts(database,null)
        def routes = new AuthRoutes(service, RpcTestCertificates.SERVICE_KEY, provider,contacts)
        host = RpcServerHost.start(certificates.config('server', [INTERNAL_GRPC_PORT: RpcTestCertificates.availablePort().toString()]),
            database::ready, [new AuthRpcAdapter(service, provider, routes,contacts)])
        channel = RpcChannels.open(certificates.config('client'), new RpcEndpoint('localhost', host.port()))
    }
    def cleanup() { channel?.close(); host?.close(); database?.close(); postgres?.stop() }
    def stub(String authorization = null, UUID spoofed = null) {
        RpcCalls.bounded(RpcCalls.withContext(AuthRpcGrpc.newBlockingStub(channel.channel()), spoofed, null, authorization), Duration.ofSeconds(5))
    }
    def 'six wire methods retain session authority digest persistence revocation and verified email'() {
        given:
        def register = RegisterRequest.newBuilder().setEmail('synthetic@example.test').setPassword('synthetic password 123').setPhoneNumber('+971501234567').build()
        expect:
        stub().register(register).resultCase == RegistrationReply.ResultCase.PROCESSED
        when:
        def session = stub().login(LoginRequest.newBuilder().setEmail(register.email).setPassword(register.password).build()).session
        def identity = stub('Bearer ' + session.accessToken, UUID.randomUUID()).validateSession(Empty.defaultInstance).identity
        then:
        UUID.fromString(identity.id)
        session.expiresIn == 1800
        session.tokenType == 'Bearer'
        identity.email == register.email
        stub().getEmailContact(EmailContactRequest.newBuilder().setTargetIdentityId(identity.id).build()).contact.hasVerified()
        when:
        def ssoSession = stub('Bearer provider.token').exchangeSso(Empty.defaultInstance).session
        def ssoIdentity = stub('Bearer ' + ssoSession.accessToken).validateSession(Empty.defaultInstance).identity
        def contact = stub().getEmailContact(EmailContactRequest.newBuilder().setTargetIdentityId(ssoIdentity.id).build()).contact
        then:
        contact.hasVerified() && contact.verified
        contact.email == 'sso@example.test'
        stub('Bearer ' + session.accessToken).logout(Empty.defaultInstance).resultCase == EmptyReply.ResultCase.SUCCESS
        stub('Bearer ' + session.accessToken).validateSession(Empty.defaultInstance).rejection.code == RejectionCode.INVALID_CREDENTIALS
        stub().validateSession(Empty.defaultInstance).rejection.code == RejectionCode.INVALID_CREDENTIALS
        stub().login(LoginRequest.newBuilder().setEmail('unknown@example.test').setPassword(register.password).build()).rejection.code == RejectionCode.INVALID_CREDENTIALS
    }
    UUID verifiedSmsOwner(){
        def fixture=new SmsContactIntegrationSpec()
        fixture.database=database;fixture.grantsEnabled=true
        fixture.crypto=new VerificationCrypto('test',[test:([11]*32) as byte[]],[test:([22]*32) as byte[]])
        fixture.flow=new com.arman.bank.authservice.domain.IdentityVerification.Flow(fixture.ISSUER,'sms-subject','armoney-web','root','tab',Base64.urlEncoder.withoutPadding().encodeToString(([3]*32) as byte[]))
        fixture.wire();fixture.eligible()
    }
    def 'typed SMS contact uses genuine owning PG verification and denies unverified missing or revoked authority'(){
        given:
        UUID owner=verifiedSmsOwner()
        UUID legacy=UUID.randomUUID()
        database.transaction{it.execute('insert into identities(id,registration_phone) values(?,?)',legacy,'+971501234569')}
        when:
        def reply=stub(null,UUID.randomUUID()).getSmsContact(SmsContactRequest.newBuilder().setTargetIdentityId(owner.toString()).build())
        then:
        reply.hasContact()
        reply.contact.identityId==owner.toString()
        reply.contact.phoneNumber=='+971501234567'
        reply.contact.hasPhoneVerified()&&reply.contact.phoneVerified
        reply.contact.hasContactVersion()&&reply.contact.contactVersion==1
        stub().getSmsContact(SmsContactRequest.newBuilder().setTargetIdentityId(legacy.toString()).build()).rejection.code==RejectionCode.SMS_CONTACT_UNVERIFIED
        stub().getSmsContact(SmsContactRequest.newBuilder().setTargetIdentityId(UUID.randomUUID().toString()).build()).rejection.code==RejectionCode.SMS_CONTACT_NOT_FOUND
        when:
        new PostgresAuthStore(database).revokeOwnerSessions(owner)
        def denied=stub().getSmsContact(SmsContactRequest.newBuilder().setTargetIdentityId(owner.toString()).build())
        then:
        !denied.hasContact()&&denied.rejection.code==RejectionCode.SMS_CONTACT_UNVERIFIED
        !denied.rejection.hasRetryAfterSeconds()
    }
    def 'typed SMS peer failures remain transport denial rather than missing contact'(){
        given:
        def badCore=RpcChannels.open(certificates.config('client',[INTERNAL_AUTH_KEY:'synthetic-wrong-core-key-01234567890123456789']),new RpcEndpoint('localhost',host.port()))
        def wrongPurpose=RpcChannels.openPurpose(certificates.config('client'),new RpcEndpoint('localhost',host.port()),[
            (AuthRpcGrpc.getGetSmsContactMethod().fullMethodName):RpcClientMethodPolicy.purpose('x-armoney-login-proof-resolve-key','synthetic-other-purpose-key-01234567890123456789',4096,131072,Duration.ofSeconds(5))])
        def request=SmsContactRequest.newBuilder().setTargetIdentityId(UUID.randomUUID().toString()).build()
        when:
        AuthRpcGrpc.newBlockingStub(badCore.channel()).getSmsContact(request)
        then:
        def core=thrown(io.grpc.StatusRuntimeException)
        core.status.code==io.grpc.Status.Code.UNAUTHENTICATED
        when:
        AuthRpcGrpc.newBlockingStub(wrongPurpose.channel()).getSmsContact(request)
        then:
        def purpose=thrown(io.grpc.StatusRuntimeException)
        purpose.status.code==io.grpc.Status.Code.UNAUTHENTICATED
        cleanup:
        badCore?.close();wrongPurpose?.close()
    }
}
