package com.arman.bank.rpc.auth.v1

import com.google.protobuf.Descriptors
import spock.lang.Specification

class AuthContractSpec extends Specification {
    def "v1 compatibility fixture preserves explicit value and an additive unknown field"() {
        given:
        // Frozen v1 field tag/value followed by an unknown field 100, value 1.
        byte[] fixture = java.util.HexFormat.of().parseHex('1000a00601')
        when:
        def decoded = EmailContact.parseFrom(fixture)
        then:
        decoded.with { hasVerified() && !verified }
        decoded.unknownFields.hasField(100)
        decoded.toByteArray() == fixture
    }

    def "versioned unary surface contains only frozen owner methods"() {
        given:
        def descriptor = AuthContract.descriptor
        assert descriptor.services.size() == 1
        def service = descriptor.services.first()
        expect:
        descriptor.package == 'armoney.auth.v1'
        descriptor.dependencies.empty
        service.methods*.name == ['Register', 'Login', 'ExchangeSso', 'ValidateSession', 'Logout', 'GetEmailContact', 'GetSmsContact']
        service.methods.every { !it.clientStreaming && !it.serverStreaming }
    }

    def "every scalar retains explicit presence and enums reserve zero"() {
        expect:
        AuthContract.descriptor.messageTypes.every { message ->
            message.fields.findAll { !it.repeated && it.javaType != Descriptors.FieldDescriptor.JavaType.MESSAGE }
                .every { it.hasPresence() }
        }
        AuthContract.descriptor.enumTypes.every { type ->
            type.values.first().number == 0 && type.values.first().name.endsWith('UNSPECIFIED')
        }
    }

    def "unset outcome differs from a typed business rejection"() {
        when:
        def rejection = Rejection.newBuilder().setCode(RejectionCode.INVALID_REQUEST).build()
        def reply = IdentityReply.parseFrom(IdentityReply.newBuilder().setRejection(rejection).build().toByteArray())
        then:
        IdentityReply.defaultInstance.resultCase == IdentityReply.ResultCase.RESULT_NOT_SET
        reply.resultCase == IdentityReply.ResultCase.REJECTION
        reply.rejection.hasCode()
        reply.rejection.code == RejectionCode.INVALID_REQUEST
        !reply.rejection.hasRetryAfterSeconds()
    }

    def "verification false remains present and nullable email remains absent"() {
        when:
        def contact = EmailContact.parseFrom(EmailContact.newBuilder().setVerified(false).build().toByteArray())
        then:
        contact.hasVerified()
        !contact.verified
        !contact.hasEmail()
        !EmailContact.defaultInstance.hasVerified()
    }

    def "legacy session request uses typed credentials and no client identity field"() {
        expect:
        LoginRequest.descriptor.fields*.name == ['email', 'password']
        !LoginRequest.defaultInstance.hasPassword()
        LoginRequest.parseFrom(LoginRequest.newBuilder().setPassword("").build().toByteArray()).hasPassword()
    }

    def 'SMS contact retains explicit verification and full positive int64 precision'(){
        given:
        long version=9007199254740993L
        when:
        def value=SmsContact.parseFrom(SmsContact.newBuilder().setIdentityId('11111111-1111-1111-1111-111111111111')
            .setPhoneNumber('+971501234567').setPhoneVerified(true).setContactVersion(version).build().toByteArray())
        then:
        value.hasPhoneVerified()&&value.phoneVerified
        value.hasContactVersion()&&value.contactVersion==version
        !SmsContact.defaultInstance.hasPhoneVerified()
        SmsContact.newBuilder().setPhoneVerified(false).build().hasPhoneVerified()
        RejectionCode.SMS_CONTACT_NOT_FOUND.number==11
        RejectionCode.SMS_CONTACT_UNVERIFIED.number==12
        SmsContactRequest.descriptor.fields*.name==['target_identity_id']
        SmsContactReply.defaultInstance.resultCase==SmsContactReply.ResultCase.RESULT_NOT_SET
    }
}
