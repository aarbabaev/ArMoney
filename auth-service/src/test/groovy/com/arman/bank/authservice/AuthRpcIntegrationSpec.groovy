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
        def routes = new AuthRoutes(service, RpcTestCertificates.SERVICE_KEY, provider)
        host = RpcServerHost.start(certificates.config('server', [INTERNAL_GRPC_PORT: RpcTestCertificates.availablePort().toString()]),
            database::ready, [new AuthRpcAdapter(service, provider, routes)])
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
}
