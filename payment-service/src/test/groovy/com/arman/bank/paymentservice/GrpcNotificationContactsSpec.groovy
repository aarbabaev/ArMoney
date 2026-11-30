package com.arman.bank.paymentservice

import com.arman.bank.paymentservice.application.*
import com.arman.bank.paymentservice.infrastructure.GrpcNotificationContacts
import com.arman.bank.rpc.auth.v1.*
import com.arman.bank.rpc.user.v1.UserRpcGrpc
import com.arman.bank.runtime.rpc.*
import io.grpc.stub.StreamObserver
import spock.lang.Shared
import spock.lang.Specification
import java.util.concurrent.TimeUnit

/** Real core mTLS typed contact reads; synthetic contacts never establish actual delivery. */
class GrpcNotificationContactsSpec extends Specification {
    @Shared RpcTestCertificates certificates
    RpcServerHost host
    GrpcNotificationContacts contacts
    UUID owner = UUID.fromString('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa')
    def setupSpec() { certificates = new RpcTestCertificates() }
    def cleanupSpec() { certificates?.close() }
    def cleanup() { contacts?.close(); host?.close() }
    def connect(AuthRpcGrpc.AuthRpcImplBase auth, io.grpc.BindableService user = null) {
        host = RpcServerHost.start(certificates.config('server.p12', [INTERNAL_GRPC_PORT: RpcTestCertificates.availablePort().toString()]),
            { true }, user == null ? [auth] : [auth, user])
        def endpoint = new RpcEndpoint('localhost', host.port())
        contacts = new GrpcNotificationContacts(certificates.config('client.p12'), endpoint, user == null ? null : endpoint)
    }
    def 'SMS contact uses core requester context and bounded deadline and preserves current version'() {
        given:
        def identity = owner
        connect(new AuthRpcGrpc.AuthRpcImplBase() {
            @Override void getSmsContact(SmsContactRequest r, StreamObserver<SmsContactReply> o) {
                assert r.targetIdentityId == identity.toString()
                assert RpcIdentity.requireRequester() == identity
                long remaining = io.grpc.Context.current().getDeadline().timeRemaining(TimeUnit.MILLISECONDS)
                assert remaining > 0 && remaining <= 4000
                o.onNext(SmsContactReply.newBuilder().setContact(SmsContact.newBuilder().setIdentityId(identity.toString())
                    .setPhoneNumber('+971501234567').setPhoneVerified(true).setContactVersion(Long.MAX_VALUE)).build()); o.onCompleted()
            }
        })
        expect:
        ((SmsContactLookup) contacts).contact(owner).get() == new SmsDelivery.Contact(owner, '+971501234567', Long.MAX_VALUE)
    }
    def 'SMS success must contain complete matching verified canonical contact'() {
        given:
        def identity = owner
        def scenario = invalid
        connect(new AuthRpcGrpc.AuthRpcImplBase() {
            @Override void getSmsContact(SmsContactRequest r, StreamObserver<SmsContactReply> o) {
                def b = SmsContact.newBuilder().setIdentityId(identity.toString()).setPhoneNumber('+971501234567')
                    .setPhoneVerified(true).setContactVersion(4)
                switch (scenario) {
                    case 'missing identity': b.clearIdentityId(); break
                    case 'foreign identity': b.setIdentityId(UUID.randomUUID().toString()); break
                    case 'short UUID': b.setIdentityId('1-1-1-1-1'); break
                    case 'uppercase UUID': b.setIdentityId(identity.toString().toUpperCase()); break
                    case 'missing phone': b.clearPhoneNumber(); break
                    case 'invalid phone': b.setPhoneNumber('0501234567'); break
                    case 'missing verified': b.clearPhoneVerified(); break
                    case 'unverified': b.setPhoneVerified(false); break
                    case 'missing version': b.clearContactVersion(); break
                    case 'zero version': b.setContactVersion(0); break
                    case 'negative version': b.setContactVersion(-1); break
                }
                o.onNext(SmsContactReply.newBuilder().setContact(b).build()); o.onCompleted()
            }
        })
        when:
        contacts.contact(owner)
        then:
        thrown(IOException)
        where:
        invalid << ['missing identity','foreign identity','short UUID','uppercase UUID','missing phone','invalid phone',
            'missing verified','unverified','missing version','zero version','negative version']
    }
    def 'only the two bare SMS absence codes permit skipped contact'() {
        given:
        def code = rejection
        def retry = retrySeconds
        connect(new AuthRpcGrpc.AuthRpcImplBase() {
            @Override void getSmsContact(SmsContactRequest r, StreamObserver<SmsContactReply> o) {
                def b = Rejection.newBuilder().setCode(code)
                if (retry != null) b.setRetryAfterSeconds(retry)
                o.onNext(SmsContactReply.newBuilder().setRejection(b).build()); o.onCompleted()
            }
        })
        when:
        def found
        def failure
        try { found = contacts.contact(owner) } catch (Exception e) { failure = e }
        then:
        if (absent) { assert failure == null; assert found.empty }
        else { assert failure instanceof IOException }
        where:
        rejection | retrySeconds | absent
        RejectionCode.SMS_CONTACT_NOT_FOUND | null | true
        RejectionCode.SMS_CONTACT_UNVERIFIED | null | true
        RejectionCode.SMS_CONTACT_NOT_FOUND | 0 | false
        RejectionCode.SMS_CONTACT_NOT_FOUND | 20 | false
        RejectionCode.SMS_CONTACT_NOT_FOUND | -1 | false
        RejectionCode.SMS_CONTACT_UNVERIFIED | 0 | false
        RejectionCode.SMS_CONTACT_UNVERIFIED | 20 | false
        RejectionCode.SMS_CONTACT_UNVERIFIED | -1 | false
        RejectionCode.NOT_FOUND_REJECTED | null | false
        RejectionCode.SERVICE_UNAVAILABLE | null | false
        RejectionCode.UNAUTHORIZED_REJECTED | null | false
        RejectionCode.REJECTION_CODE_UNSPECIFIED | null | false
    }
    def 'email verified value remains explicit and profile is optional presentation only'() {
        given:
        def identity = owner
        def isVerified = verified
        connect(new AuthRpcGrpc.AuthRpcImplBase() {
            @Override void getEmailContact(EmailContactRequest r, StreamObserver<EmailContactReply> o) {
                assert r.targetIdentityId == identity.toString()
                assert RpcIdentity.requireRequester() == identity
                long remaining = io.grpc.Context.current().getDeadline().timeRemaining(TimeUnit.MILLISECONDS)
                assert remaining > 0 && remaining <= 5000
                o.onNext(EmailContactReply.newBuilder().setContact(EmailContact.newBuilder().setEmail('owner@example.test')
                    .setVerified(isVerified)).build()); o.onCompleted()
            }
        }, new UserRpcGrpc.UserRpcImplBase() {
            @Override void getProfile(com.arman.bank.rpc.user.v1.Empty r, StreamObserver<com.arman.bank.rpc.user.v1.ProfileReply> o) {
                assert RpcIdentity.requireRequester() == identity
                long remaining = io.grpc.Context.current().getDeadline().timeRemaining(TimeUnit.MILLISECONDS)
                assert remaining > 0 && remaining <= 3000
                o.onError(io.grpc.Status.UNAVAILABLE.asRuntimeException())
            }
        })
        expect:
        ((EmailRecipientLookup) contacts).recipient(owner) == new EmailDelivery.Recipient('owner@example.test', verified, null)
        where:
        verified << [true, false]
    }
    def 'email rejects malformed contact and accepts only bare recognized not found'() {
        given:
        def scenario = response
        connect(new AuthRpcGrpc.AuthRpcImplBase() {
            @Override void getEmailContact(EmailContactRequest r, StreamObserver<EmailContactReply> o) {
                def b = EmailContactReply.newBuilder()
                switch (scenario) {
                    case 'missing email': b.setContact(EmailContact.newBuilder().setVerified(false)); break
                    case 'missing verified': b.setContact(EmailContact.newBuilder().setEmail('owner@example.test')); break
                    case 'invalid email': b.setContact(EmailContact.newBuilder().setEmail('bad').setVerified(true)); break
                    case 'not found': b.setRejection(Rejection.newBuilder().setCode(RejectionCode.NOT_FOUND_REJECTED)); break
                    case 'retry zero': b.setRejection(Rejection.newBuilder().setCode(RejectionCode.NOT_FOUND_REJECTED).setRetryAfterSeconds(0)); break
                    case 'retry positive': b.setRejection(Rejection.newBuilder().setCode(RejectionCode.NOT_FOUND_REJECTED).setRetryAfterSeconds(20)); break
                    case 'retry negative': b.setRejection(Rejection.newBuilder().setCode(RejectionCode.NOT_FOUND_REJECTED).setRetryAfterSeconds(-1)); break
                    case 'unknown': b.setRejection(Rejection.newBuilder().setCodeValue(999)); break
                    case 'unauthorized': b.setRejection(Rejection.newBuilder().setCode(RejectionCode.UNAUTHORIZED_REJECTED)); break
                }
                o.onNext(b.build()); o.onCompleted()
            }
        })
        when:
        def recipient
        def failure
        try { recipient = contacts.recipient(owner) } catch (Exception e) { failure = e }
        then:
        if (missing) { assert failure == null; assert recipient == new EmailDelivery.Recipient(null, false) }
        else { assert failure instanceof IOException }
        where:
        response | missing
        'missing email' | true
        'not found' | true
        'missing verified' | false
        'invalid email' | false
        'retry zero' | false
        'retry positive' | false
        'retry negative' | false
        'unknown' | false
        'unauthorized' | false
        'empty' | false
    }
    def 'SMS malformed or unavailable result remains unknown without automatic retry'() {
        given:
        def scenario = response
        int calls = 0
        connect(new AuthRpcGrpc.AuthRpcImplBase() {
            @Override void getSmsContact(SmsContactRequest r, StreamObserver<SmsContactReply> o) {
                calls++
                if (scenario == 'unavailable') { o.onError(io.grpc.Status.UNAVAILABLE.asRuntimeException()); return }
                def b = SmsContactReply.newBuilder()
                if (scenario == 'unknown') b.setRejection(Rejection.newBuilder().setCodeValue(999))
                if (scenario == 'missing code') b.setRejection(Rejection.defaultInstance)
                o.onNext(b.build()); o.onCompleted()
            }
        })
        when:
        contacts.contact(owner)
        then:
        thrown(IOException)
        calls == 1
        where:
        response << ['empty', 'unknown', 'missing code', 'unavailable']
    }
    def 'profile name must belong to owner and remain presentation while Auth email stays authoritative'() {
        given:
        def identity = owner
        def scenario = profileCase
        connect(new AuthRpcGrpc.AuthRpcImplBase() {
            @Override void getEmailContact(EmailContactRequest r, StreamObserver<EmailContactReply> o) {
                o.onNext(EmailContactReply.newBuilder().setContact(EmailContact.newBuilder().setEmail('owner@example.test').setVerified(true)).build()); o.onCompleted()
            }
        }, new UserRpcGrpc.UserRpcImplBase() {
            @Override void getProfile(com.arman.bank.rpc.user.v1.Empty r, StreamObserver<com.arman.bank.rpc.user.v1.ProfileReply> o) {
                def b = com.arman.bank.rpc.user.v1.Profile.newBuilder().setIdentityId(identity.toString()).setDisplayName(' Synthetic ')
                switch (scenario) {
                    case 'foreign': b.setIdentityId(UUID.randomUUID().toString()); break
                    case 'missing identity': b.clearIdentityId(); break
                    case 'uppercase identity': b.setIdentityId(identity.toString().toUpperCase()); break
                    case 'control': b.setDisplayName('Unsafe\nName'); break
                    case 'empty': b.setDisplayName('  '); break
                    case 'oversize': b.setDisplayName('a' * 101); break
                }
                o.onNext(com.arman.bank.rpc.user.v1.ProfileReply.newBuilder().setProfile(b).build()); o.onCompleted()
            }
        })
        expect:
        contacts.recipient(owner) == new EmailDelivery.Recipient('owner@example.test', true, profileCase == 'valid' ? 'Synthetic' : null)
        where:
        profileCase << ['valid', 'foreign', 'missing identity', 'uppercase identity', 'control', 'empty', 'oversize']
    }
    def 'caller deadline caps SMS read and caller interruption never initiates contact lookup'() {
        given:
        int calls = 0
        connect(new AuthRpcGrpc.AuthRpcImplBase() {
            @Override void getSmsContact(SmsContactRequest r, StreamObserver<SmsContactReply> o) {
                calls++
                assert io.grpc.Context.current().getDeadline().timeRemaining(TimeUnit.MILLISECONDS) <= 1500
                o.onNext(SmsContactReply.newBuilder().setRejection(Rejection.newBuilder().setCode(RejectionCode.SMS_CONTACT_NOT_FOUND)).build()); o.onCompleted()
            }
        })
        def scheduler = java.util.concurrent.Executors.newSingleThreadScheduledExecutor()
        def context = io.grpc.Context.current().withDeadlineAfter(1500, TimeUnit.MILLISECONDS, scheduler)
        when:
        def identity = owner
        def found = context.call({ contacts.contact(identity) } as java.util.concurrent.Callable)
        then:
        found.empty
        calls == 1
        when:
        Thread.currentThread().interrupt()
        contacts.contact(owner)
        then:
        thrown(InterruptedException)
        Thread.currentThread().isInterrupted()
        calls == 1
        cleanup:
        Thread.interrupted()
        context?.close()
        scheduler?.shutdownNow()
    }
    static com.google.protobuf.UnknownFieldSet oversizedUnknownFields() {
        com.google.protobuf.UnknownFieldSet.newBuilder().addField(100,
            com.google.protobuf.UnknownFieldSet.Field.newBuilder().addLengthDelimited(
                com.google.protobuf.ByteString.copyFrom(new byte[9000])).build()).build()
    }
    def 'contact reply exceeding existing HTTP bound stays unavailable even with otherwise valid known fields'() {
        given:
        def identity = owner
        def placement = unknownPlacement
        int calls = 0
        connect(new AuthRpcGrpc.AuthRpcImplBase() {
            @Override void getEmailContact(EmailContactRequest r, StreamObserver<EmailContactReply> o) {
                calls++
                def contact = EmailContact.newBuilder().setEmail('owner@example.test').setVerified(true)
                def reply = EmailContactReply.newBuilder()
                if (placement == 'contact') contact.setUnknownFields(GrpcNotificationContactsSpec.oversizedUnknownFields())
                else reply.setUnknownFields(GrpcNotificationContactsSpec.oversizedUnknownFields())
                def wire = reply.setContact(contact).build()
                assert wire.serializedSize > 8192
                o.onNext(wire); o.onCompleted()
            }
            @Override void getSmsContact(SmsContactRequest r, StreamObserver<SmsContactReply> o) {
                calls++
                def contact = SmsContact.newBuilder().setIdentityId(identity.toString()).setPhoneNumber('+971501234567')
                    .setPhoneVerified(true).setContactVersion(4)
                def reply = SmsContactReply.newBuilder()
                if (placement == 'contact') contact.setUnknownFields(GrpcNotificationContactsSpec.oversizedUnknownFields())
                else reply.setUnknownFields(GrpcNotificationContactsSpec.oversizedUnknownFields())
                def wire = reply.setContact(contact).build()
                assert wire.serializedSize > 8192
                o.onNext(wire); o.onCompleted()
            }
        })
        when:
        if (channel == 'email') contacts.recipient(owner)
        else contacts.contact(owner)
        then:
        thrown(IOException)
        calls == 1
        where:
        [channel, unknownPlacement] << [['email', 'sms'], ['contact', 'envelope']].combinations()
    }
    def 'oversized optional profile reply keeps authoritative email and drops only presentation'() {
        given:
        def identity = owner
        def placement = unknownPlacement
        int authCalls = 0
        int profileCalls = 0
        connect(new AuthRpcGrpc.AuthRpcImplBase() {
            @Override void getEmailContact(EmailContactRequest r, StreamObserver<EmailContactReply> o) {
                authCalls++
                o.onNext(EmailContactReply.newBuilder().setContact(EmailContact.newBuilder()
                    .setEmail('owner@example.test').setVerified(true)).build()); o.onCompleted()
            }
        }, new UserRpcGrpc.UserRpcImplBase() {
            @Override void getProfile(com.arman.bank.rpc.user.v1.Empty r, StreamObserver<com.arman.bank.rpc.user.v1.ProfileReply> o) {
                profileCalls++
                def profile = com.arman.bank.rpc.user.v1.Profile.newBuilder().setIdentityId(identity.toString()).setDisplayName('Synthetic')
                def reply = com.arman.bank.rpc.user.v1.ProfileReply.newBuilder()
                if (placement == 'profile') profile.setUnknownFields(GrpcNotificationContactsSpec.oversizedUnknownFields())
                else reply.setUnknownFields(GrpcNotificationContactsSpec.oversizedUnknownFields())
                def wire = reply.setProfile(profile).build()
                assert wire.serializedSize > 8192
                o.onNext(wire); o.onCompleted()
            }
        })
        expect:
        contacts.recipient(owner) == new EmailDelivery.Recipient('owner@example.test', true, null)
        authCalls == 1
        profileCalls == 1
        where:
        unknownPlacement << ['profile', 'envelope']
    }
}
