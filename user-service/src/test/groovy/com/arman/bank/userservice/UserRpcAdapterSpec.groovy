package com.arman.bank.runtime.rpc

import com.arman.bank.rpc.user.v1.*
import com.arman.bank.userservice.application.*
import com.arman.bank.userservice.infrastructure.UserRpcAdapter
import io.grpc.Context
import io.grpc.Status
import io.grpc.stub.StreamObserver
import spock.lang.Specification

class UserRpcAdapterSpec extends Specification {
    UUID owner = UUID.randomUUID()
    UUID profileId = UUID.randomUUID()
    ProfileStore store = Mock()
    def adapter = new UserRpcAdapter(new ProfileService(store))

    def call(String method, Object request, boolean authenticated = true) {
        def result = [:]
        def observer = [onNext: { result.reply = it }, onError: { result.error = it }, onCompleted: { result.complete = true }] as StreamObserver
        def context = authenticated ? Context.current().withValue(RpcIdentity.CURRENT,
            new RpcIdentity(owner, 'synthetic@example.test', null)) : Context.current()
        context.run { adapter."$method"(request, observer) }
        result
    }

    def 'save uses only verified requester and email hint and preserves profile identity and absent phone'() {
        when:
        def result = call('saveProfile', SaveProfileRequest.newBuilder().setDisplayName(' Synthetic ').build())
        then:
        1 * store.save({ it.identityId() == this.owner && it.displayName() == 'Synthetic' }, 'synthetic@example.test') >>
            new com.arman.bank.userservice.domain.Profile(profileId, owner, 'Synthetic')
        result.complete
        result.reply.profile.id == profileId.toString()
        result.reply.profile.identityId == owner.toString()
        result.reply.profile.hasPhoneVerified()
        !result.reply.profile.phoneVerified
        !result.reply.profile.hasPhoneNumber()
    }

    def 'all methods require verified identity before invoking application ports'() {
        when:
        def result = call(method, request, false)
        then:
        Status.fromThrowable(result.error).code == Status.Code.UNAUTHENTICATED
        !result.complete
        0 * store._
        where:
        method << ['registerPhone', 'getProfile', 'saveProfile', 'changePhone', 'resolvePhone']
        request << [PhoneRequest.defaultInstance, Empty.defaultInstance, SaveProfileRequest.defaultInstance,
                    PhoneRequest.defaultInstance, PhoneRequest.defaultInstance]
    }

    def 'presence and domain validation retain separate HTTP rejection pairs'() {
        expect:
        call('saveProfile', SaveProfileRequest.defaultInstance).reply.rejection.code == RejectionCode.BAD_REQUEST_REJECTED
        call('saveProfile', SaveProfileRequest.newBuilder().setDisplayName(' ').build()).reply.rejection.code == RejectionCode.INVALID_REQUEST
        call('registerPhone', PhoneRequest.defaultInstance).reply.rejection.code == RejectionCode.BAD_REQUEST_REJECTED
        call('registerPhone', PhoneRequest.newBuilder().setPhoneNumber('0501234567').build()).reply.rejection.code == RejectionCode.INVALID_REQUEST
    }

    def 'missing profile and recipient retain typed 404 responses'() {
        given:
        store.find(owner) >> Optional.empty()
        store.resolvePhone(owner, '+971501234567') >> Optional.empty()
        expect:
        call('getProfile', Empty.defaultInstance).reply.rejection.code == RejectionCode.NOT_FOUND_REJECTED
        call('resolvePhone', PhoneRequest.newBuilder().setPhoneNumber('+971501234567').build()).reply.rejection.code == RejectionCode.NOT_FOUND_REJECTED
    }

    def 'registration success is body-free success and leaves phone verification to the application authority'() {
        when:
        def result = call('registerPhone', PhoneRequest.newBuilder().setPhoneNumber('+971501234567').build())
        then:
        1 * store.registerPhone(owner, '+971501234567')
        result.reply.resultCase == EmptyReply.ResultCase.SUCCESS
        result.complete
        0 * store._
    }

    def 'registration business and dependency failures preserve distinct typed outcomes'() {
        given:
        store.registerPhone(owner, '+971501234567') >> { throw failure }
        when:
        def result = call('registerPhone', PhoneRequest.newBuilder().setPhoneNumber('+971501234567').build())
        then:
        result.reply.rejection.code == code
        result.reply.rejection.hasRetryAfterSeconds() == retry
        if (retry) assert result.reply.rejection.retryAfterSeconds == 60
        where:
        failure                                    | code                                             | retry
        new RegistrationConflict()                 | RejectionCode.REGISTRATION_PHONE_CONFLICT         | false
        new LookupLimitExceeded()                  | RejectionCode.LOOKUP_LIMIT_EXCEEDED               | true
        new MigrationBaselineStore.Rejected(423)    | RejectionCode.MIGRATION_LOCKED_REJECTED            | false
        new MigrationBaselineStore.Rejected(409)    | RejectionCode.MIGRATION_CONFLICT_REJECTED          | false
        new MigrationBaselineStore.Rejected(429)    | RejectionCode.MIGRATION_LIMIT_REJECTED             | true
        new MigrationBaselineStore.Rejected(503)    | RejectionCode.MIGRATION_UNAVAILABLE                | false
        new IllegalStateException('synthetic')      | RejectionCode.SERVICE_UNAVAILABLE                 | false
    }

    def 'phone change and recipient resolution retain the application-selected identity and phone state'() {
        given:
        def recipient = UUID.randomUUID()
        def profile = new com.arman.bank.userservice.domain.Profile(profileId, owner, 'Owner', '+971501234567', false)
        def target = new com.arman.bank.userservice.domain.Profile(UUID.randomUUID(), recipient, 'Recipient', '+971501234568', true)
        when:
        def changed = call('changePhone', PhoneRequest.newBuilder().setPhoneNumber('+971501234567').build())
        def resolved = call('resolvePhone', PhoneRequest.newBuilder().setPhoneNumber('+971501234568').build())
        then:
        1 * store.changePhone(owner, '+971501234567') >> Optional.of(profile)
        1 * store.resolvePhone(owner, '+971501234568') >> Optional.of(target)
        changed.reply.profile.identityId == owner.toString()
        !changed.reply.profile.phoneVerified
        resolved.reply.recipient.identityId == recipient.toString()
        resolved.reply.recipient.displayName == 'Recipient'
        resolved.reply.recipient.phoneNumber == '+971501234568'
    }

    def 'cancelled calls never enter a profile port'() {
        given:
        def context = Context.current().withCancellation()
        context.cancel(null)
        def result
        when:
        context.run { result = this.call('getProfile', Empty.defaultInstance) }
        then:
        Status.fromThrowable(result.error).code == Status.Code.CANCELLED
        0 * store._
        cleanup:
        context.close()
    }
}
