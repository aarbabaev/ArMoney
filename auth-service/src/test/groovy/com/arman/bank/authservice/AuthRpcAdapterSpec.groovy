package com.arman.bank.runtime.rpc

import com.arman.bank.authservice.application.*
import com.arman.bank.authservice.infrastructure.*
import com.arman.bank.authservice.domain.Identity
import com.arman.bank.rpc.auth.v1.*
import io.grpc.Context
import io.grpc.stub.StreamObserver
import spock.lang.Specification
import java.time.*

class AuthRpcAdapterSpec extends Specification {
    AuthStore store = Mock()
    PasswordHasher passwords = Mock()
    SsoTokens provider = Mock()
    RegistrationProfiles profiles = Mock()
    def now = Instant.parse('2026-11-01T00:00:00Z')
    def service = new AuthService(store, passwords, Clock.fixed(now, ZoneOffset.UTC), profiles)
    def routes = new AuthRoutes(service, 'synthetic-service-key-01234567890123456789', provider)
    def adapter = new AuthRpcAdapter(service, provider, routes)
    UUID owner = UUID.randomUUID()
    String token = 'a' * 43
    def call(String method, Object request, String authorization = null) {
        def result = [:]
        def observer = [onNext: { result.reply = it }, onError: { result.error = it }, onCompleted: { result.complete = true }] as StreamObserver
        Context.current().withValue(RpcIdentity.CURRENT, new RpcIdentity(UUID.randomUUID(), null, authorization)).run {
            adapter."$method"(request, observer)
        }
        result
    }
    def loginRequest() { LoginRequest.newBuilder().setEmail('synthetic@example.test').setPassword('synthetic password 123').build() }

    def useValidationDiagnostics(List<String> lines, boolean throwFromLogger=false) {
        def type=Class.forName('com.arman.bank.authservice.infrastructure.AuthValidationFailureDiagnostics')
        def factory=type.getDeclaredConstructor(java.util.function.LongSupplier,java.util.function.Consumer);factory.accessible=true
        def diagnostics=factory.newInstance({0L} as java.util.function.LongSupplier,{String line->
            if(throwFromLogger)throw new IllegalStateException('PRIVATE_CANARY')
            lines.add(line)
        } as java.util.function.Consumer)
        def constructor=AuthRpcAdapter.getDeclaredConstructor(AuthService,SsoTokens,AuthRoutes,SmsContacts,type);constructor.accessible=true
        adapter=constructor.newInstance(service,provider,routes,{id->null} as SmsContacts,diagnostics)
    }
    def 'only existing unavailable validate replies emit direct fixed category and keep identical proto'(){
        given:
        def lines=[];useValidationDiagnostics(lines)
        store.findSession(_,_) >> {throw failure}
        when:def result=call('validateSession',Empty.defaultInstance,'Bearer '+token)
        then:
        result.reply==IdentityReply.newBuilder().setRejection(Rejection.newBuilder().setCode(RejectionCode.SERVICE_UNAVAILABLE)).build()
        !result.containsKey('error')
        lines==['AUTH_VALIDATE_FAILURE '+category]
        where:
        failure | category
        new com.arman.bank.authservice.domain.LoginProof.Failure(com.arman.bank.authservice.domain.LoginProof.Error.RATE_LIMITED) | 'LOGIN_RATE_LIMITED'
        new com.arman.bank.authservice.domain.LoginProof.Failure(com.arman.bank.authservice.domain.LoginProof.Error.UNAVAILABLE) | 'LOGIN_OTHER_UNAVAILABLE'
        new AuthFailure(AuthFailure.Kind.UNAVAILABLE) | 'AUTH_UNAVAILABLE'
        new IllegalStateException('PRIVATE_CANARY') | 'OTHER_UNAVAILABLE'
    }
    def 'logger failure keeps unavailable proto and transport exception identity unchanged'(){
        given:
        def lines=[];useValidationDiagnostics(lines,true)
        store.findSession(_,_) >> {throw failure}
        when:def result=call('validateSession',Empty.defaultInstance,'Bearer '+token)
        then:
        transport ? result.error.is(failure) : result.reply.rejection.code==RejectionCode.SERVICE_UNAVAILABLE
        lines.empty
        where:
        failure | transport
        new com.arman.bank.authservice.domain.LoginProof.Failure(com.arman.bank.authservice.domain.LoginProof.Error.RATE_LIMITED) | false
        io.grpc.Status.UNAVAILABLE.asRuntimeException() | true
    }
    def 'validate success non503 rejections and other methods never emit unavailable diagnostics'(){
        given:
        def lines=[];useValidationDiagnostics(lines)
        store.findSession(_,_) >> {throw new AuthFailure(kind)}
        when:def reply=call('validateSession',Empty.defaultInstance,'Bearer '+token).reply
        then:reply.rejection.code==code;lines.empty
        where:
        kind | code
        AuthFailure.Kind.UNAUTHORIZED | RejectionCode.INVALID_CREDENTIALS
        AuthFailure.Kind.BAD_INPUT | RejectionCode.INVALID_REQUEST
        AuthFailure.Kind.RATE_LIMITED | RejectionCode.TOO_MANY_ATTEMPTS
    }
    def 'successful validate and failed login remain outside unavailable telemetry'(){
        given:
        def lines=[];useValidationDiagnostics(lines)
        store.findSession(_,_) >> Optional.of(new Identity(owner,null))
        store.allowAttempt(_,_) >> {throw new AuthFailure(AuthFailure.Kind.UNAVAILABLE)}
        expect:
        call('validateSession',Empty.defaultInstance,'Bearer '+token).reply.identity.id==owner.toString()
        call('login',loginRequest()).reply.rejection.code==RejectionCode.SERVICE_UNAVAILABLE
        lines.empty
    }
    def 'login keeps unknown user indistinguishable and always verifies a hash'() {
        given:
        store.allowAttempt(_, now) >> true
        store.findByEmail(_) >> Optional.empty()
        when:
        def reply = call('login', loginRequest()).reply
        then:
        1 * passwords.verify('synthetic password 123', _) >> true
        reply.rejection.code == RejectionCode.INVALID_CREDENTIALS
        !reply.rejection.hasRetryAfterSeconds()
        0 * store.saveSession(*_)
    }
    def 'login persists only a digest and returns the original session contract'() {
        given:
        store.allowAttempt(_, now) >> true
        store.findByEmail(_) >> Optional.of(new AuthStore.Credentials(new Identity(owner, 'synthetic@example.test'), 'synthetic-hash'))
        passwords.verify(_, _) >> true
        when:
        def reply = call('login', loginRequest()).reply
        then:
        1 * store.saveSession({ it ==~ /[0-9a-f]{64}/ }, owner, now, now.plusSeconds(1800))
        reply.session.accessToken.size() == 43
        reply.session.tokenType == 'Bearer'
        reply.session.expiresIn == 1800
        reply.session.expiresAt == now.plusSeconds(1800).toString()
    }
    def 'rate limits and shared hash capacity retain distinct retries'() {
        given:
        store.allowAttempt(_, _) >> false
        expect:
        call('login', loginRequest()).reply.rejection.retryAfterSeconds == 900
        when:
        def gate = AuthRoutes.getDeclaredMethod('hashingSlots'); gate.accessible = true
        def semaphore = gate.invoke(routes)
        semaphore.acquire(2)
        def reply = call('login', loginRequest()).reply
        then:
        reply.rejection.code == RejectionCode.SERVER_BUSY
        reply.rejection.retryAfterSeconds == 1
        cleanup:
        semaphore?.release(2)
    }
    def 'validate uses session authority rather than metadata requester and preserves nullable managed email'() {
        given:
        store.findSession(AuthService.digest(token), now) >> Optional.of(new Identity(owner, null))
        expect:
        call('validateSession', Empty.defaultInstance, 'Bearer ' + token).reply.identity.id == owner.toString()
        !call('validateSession', Empty.defaultInstance, 'Bearer ' + token).reply.identity.hasEmail()
        call('validateSession', Empty.defaultInstance).reply.rejection.code == RejectionCode.INVALID_CREDENTIALS
    }
    def 'logout is body free success and revokes the digest'() {
        when:
        def reply = call('logout', Empty.defaultInstance, 'Bearer ' + token).reply
        then:
        1 * store.revoke(AuthService.digest(token))
        reply.resultCase == EmptyReply.ResultCase.SUCCESS
    }
    def 'contact presence and not found are explicit and invalid uuid is rejected'() {
        given:
        store.emailContact(owner) >> Optional.of(new AuthStore.EmailContact(null, false))
        store.emailContact({ it != owner }) >> Optional.empty()
        expect:
        def contact = call('getEmailContact', EmailContactRequest.newBuilder().setTargetIdentityId(owner.toString()).build()).reply.contact
        contact.hasVerified() && !contact.verified && !contact.hasEmail()
        call('getEmailContact', EmailContactRequest.newBuilder().setTargetIdentityId(UUID.randomUUID().toString()).build()).reply.rejection.code == RejectionCode.NOT_FOUND_REJECTED
        call('getEmailContact', EmailContactRequest.defaultInstance).reply.rejection.code == RejectionCode.INVALID_REQUEST
    }
    def 'registration processed preserves accepted result'() {
        given:
        store.allowAttempt(_, _) >> true
        store.register(_, _) >> { Identity identity, String hash -> identity }
        expect:
        call('register', RegisterRequest.newBuilder().setEmail('synthetic@example.test').setPassword('synthetic password 123')
            .setPhoneNumber('+971501234567').build()).reply.resultCase == RegistrationReply.ResultCase.PROCESSED
    }
    def 'provider exchange uses metadata token and existing provider application port'() {
        given:
        def principal = new SsoTokens.Principal('https://synthetic.test', 'subject', null, null, false, false)
        provider.verify('provider.token') >> principal
        store.externalIdentity(principal) >> new Identity(owner, null)
        expect:
        call('exchangeSso', Empty.defaultInstance, 'Bearer provider.token').reply.session.tokenType == 'Bearer'
        call('exchangeSso', Empty.defaultInstance).reply.rejection.code == RejectionCode.INVALID_REQUEST
    }
    def 'absent credentials and typed application failures preserve rejection distinctions'() {
        expect:
        call('login', LoginRequest.defaultInstance).reply.rejection.code == RejectionCode.INVALID_REQUEST
        when:
        store.allowAttempt(_, _) >> { throw new AuthFailure(kind) }
        def reply = call('login', loginRequest()).reply
        then:
        reply.rejection.code == code
        where:
        kind                         | code
        AuthFailure.Kind.CONFLICT    | RejectionCode.REGISTRATION_CONFLICT
        AuthFailure.Kind.UNAVAILABLE | RejectionCode.SERVICE_UNAVAILABLE
        AuthFailure.Kind.BAD_INPUT   | RejectionCode.INVALID_REQUEST
    }
    def 'SMS lookup uses target rather than metadata requester and preserves positive version precision'(){
        given:
        SmsContacts contacts=Mock()
        adapter=new AuthRpcAdapter(service,provider,routes,contacts)
        long version=9007199254740993L
        when:
        def result=call('getSmsContact',SmsContactRequest.newBuilder().setTargetIdentityId(owner.toString()).build())
        then:
        1 * contacts.current(owner) >> new SmsContacts.Contact(owner,'+971501234567',version)
        result.reply.hasContact()&&!result.reply.hasRejection()
        result.reply.contact.identityId==owner.toString()
        result.reply.contact.phoneNumber=='+971501234567'
        result.reply.contact.hasPhoneVerified()&&result.reply.contact.phoneVerified
        result.reply.contact.hasContactVersion()&&result.reply.contact.contactVersion==version
    }
    def 'SMS missing unverified and unavailable remain separate and never false contact success'(){
        given:
        def failure=new SmsContacts.Failure(error)
        SmsContacts contacts=Stub()
        contacts.current(_) >> {throw failure}
        adapter=new AuthRpcAdapter(service,provider,routes,contacts)
        when:
        def result=call('getSmsContact',SmsContactRequest.newBuilder().setTargetIdentityId(owner.toString()).build()).reply
        then:
        !result.hasContact()&&result.hasRejection()
        result.rejection.code==code
        !result.rejection.hasRetryAfterSeconds()
        where:
        error                         | code
        SmsContacts.Error.NOT_FOUND   | RejectionCode.SMS_CONTACT_NOT_FOUND
        SmsContacts.Error.UNVERIFIED  | RejectionCode.SMS_CONTACT_UNVERIFIED
        SmsContacts.Error.UNAVAILABLE | RejectionCode.SERVICE_UNAVAILABLE
    }
    def 'SMS omitted authority constructor is fail closed and mismatched contact owner is unavailable'(){
        expect:
        call('getSmsContact',SmsContactRequest.newBuilder().setTargetIdentityId(owner.toString()).build()).reply.rejection.code==RejectionCode.SERVICE_UNAVAILABLE
        when:
        SmsContacts contacts=Stub()
        contacts.current(_) >> new SmsContacts.Contact(UUID.randomUUID(),'+971501234567',1)
        adapter=new AuthRpcAdapter(service,provider,routes,contacts)
        def result=call('getSmsContact',SmsContactRequest.newBuilder().setTargetIdentityId(owner.toString()).build()).reply
        then:
        !result.hasContact()&&result.rejection.code==RejectionCode.SERVICE_UNAVAILABLE
    }
    def 'SMS rejects absent shorthand and noncanonical upper-case UUID before contact authority'(){
        given:
        SmsContacts contacts=Mock()
        adapter=new AuthRpcAdapter(service,provider,routes,contacts)
        when:
        def request=target==null?SmsContactRequest.defaultInstance:SmsContactRequest.newBuilder().setTargetIdentityId(target).build()
        def result=call('getSmsContact',request).reply
        then:
        result.rejection.code==RejectionCode.INVALID_REQUEST
        0 * contacts._
        where:
        target << [null,'1-1-1-1-1','AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA']
    }
}
