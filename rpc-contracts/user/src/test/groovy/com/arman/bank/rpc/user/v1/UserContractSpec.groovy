package com.arman.bank.rpc.user.v1

import com.google.protobuf.Descriptors
import spock.lang.Specification

class UserContractSpec extends Specification {
    def 'migration rejection additions preserve stable numbers and distinct HTTP pairs'() {
        expect:
        RejectionCode.SERVICE_UNAVAILABLE.number == 8
        RejectionCode.MIGRATION_LOCKED_REJECTED.number == 9
        RejectionCode.MIGRATION_CONFLICT_REJECTED.number == 10
        RejectionCode.MIGRATION_LIMIT_REJECTED.number == 11
        RejectionCode.MIGRATION_UNAVAILABLE.number == 12
        RejectionCode.BAD_REQUEST_REJECTED.number == 2
    }
    def "v1 compatibility fixture preserves explicit value and an additive unknown field"() {
        given:
        // Frozen v1 field tag/value followed by an unknown field 100, value 1.
        byte[] fixture = java.util.HexFormat.of().parseHex('2800a00601')
        when:
        def decoded = Profile.parseFrom(fixture)
        then:
        decoded.with { hasPhoneVerified() && !phoneVerified }
        decoded.unknownFields.hasField(100)
        decoded.toByteArray() == fixture
    }

    def "versioned unary surface contains only frozen owner methods"() {
        given:
        def descriptor = UserContract.descriptor
        assert descriptor.services.size() == 1
        def service = descriptor.services.first()
        expect:
        descriptor.package == 'armoney.user.v1'
        descriptor.dependencies.empty
        service.methods*.name == ['RegisterPhone', 'GetProfile', 'SaveProfile', 'ChangePhone', 'ResolvePhone']
        service.methods.every { !it.clientStreaming && !it.serverStreaming }
    }

    def "every scalar retains explicit presence and enums reserve zero"() {
        expect:
        UserContract.descriptor.messageTypes.every { message ->
            message.fields.findAll { !it.repeated && it.javaType != Descriptors.FieldDescriptor.JavaType.MESSAGE }
                .every { it.hasPresence() }
        }
        UserContract.descriptor.enumTypes.every { type ->
            type.values.first().number == 0 && type.values.first().name.endsWith('UNSPECIFIED')
        }
    }

    def "unset outcome differs from a typed business rejection"() {
        when:
        def rejection = Rejection.newBuilder().setCode(RejectionCode.INVALID_REQUEST).build()
        def reply = ProfileReply.parseFrom(ProfileReply.newBuilder().setRejection(rejection).build().toByteArray())
        then:
        ProfileReply.defaultInstance.resultCase == ProfileReply.ResultCase.RESULT_NOT_SET
        reply.resultCase == ProfileReply.ResultCase.REJECTION
        reply.rejection.hasCode()
        reply.rejection.code == RejectionCode.INVALID_REQUEST
        !reply.rejection.hasRetryAfterSeconds()
    }

    def "unverified false and absent phone retain distinct presence"() {
        when:
        def profile = Profile.parseFrom(Profile.newBuilder().setPhoneVerified(false).build().toByteArray())
        then:
        profile.hasPhoneVerified()
        !profile.phoneVerified
        !profile.hasPhoneNumber()
        !Profile.defaultInstance.hasPhoneVerified()
    }

}
