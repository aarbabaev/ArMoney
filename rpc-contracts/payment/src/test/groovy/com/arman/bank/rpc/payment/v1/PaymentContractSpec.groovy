package com.arman.bank.rpc.payment.v1

import com.google.protobuf.Descriptors
import spock.lang.Specification

class PaymentContractSpec extends Specification {
    def "v1 compatibility fixture preserves explicit value and an additive unknown field"() {
        given:
        // Frozen v1 field tag/value followed by an unknown field 100, value 1.
        byte[] fixture = java.util.HexFormat.of().parseHex('2801a00601')
        when:
        def decoded = SubmitPaymentRequest.parseFrom(fixture)
        then:
        decoded.with { hasAmountMinor() && amountMinor == 1 }
        decoded.unknownFields.hasField(100)
        decoded.toByteArray() == fixture
    }

    def "versioned unary surface contains only frozen owner methods"() {
        given:
        def descriptor = PaymentContract.descriptor
        assert descriptor.services.size() == 1
        def service = descriptor.services.first()
        expect:
        descriptor.package == 'armoney.payment.v1'
        descriptor.dependencies.empty
        service.methods*.name == ['SubmitPayment', 'GetPayment', 'ListPayments', 'PagePayments', 'ListNotifications', 'PageNotifications', 'ReadNotification']
        service.methods.every { !it.clientStreaming && !it.serverStreaming }
    }

    def "every scalar retains explicit presence and enums reserve zero"() {
        expect:
        PaymentContract.descriptor.messageTypes.every { message ->
            message.fields.findAll { !it.repeated && it.javaType != Descriptors.FieldDescriptor.JavaType.MESSAGE }
                .every { it.hasPresence() }
        }
        PaymentContract.descriptor.enumTypes.every { type ->
            type.values.first().number == 0 && type.values.first().name.endsWith('UNSPECIFIED')
        }
    }

    def "unset outcome differs from a typed business rejection"() {
        when:
        def rejection = Rejection.newBuilder().setCode(RejectionCode.INVALID_REQUEST).build()
        def reply = PaymentReply.parseFrom(PaymentReply.newBuilder().setRejection(rejection).build().toByteArray())
        then:
        PaymentReply.defaultInstance.resultCase == PaymentReply.ResultCase.RESULT_NOT_SET
        reply.resultCase == PaymentReply.ResultCase.REJECTION
        reply.rejection.hasCode()
        reply.rejection.code == RejectionCode.INVALID_REQUEST
        !reply.rejection.hasRetryAfterSeconds()
    }

    def "integer fils survive signed long boundary without floating conversion"() {
        given:
        def request = SubmitPaymentRequest.newBuilder().setCurrency(Currency.AED).setAmountMinor(Long.MAX_VALUE).build()
        when:
        def restored = SubmitPaymentRequest.parseFrom(request.toByteArray())
        then:
        restored.hasAmountMinor()
        restored.amountMinor == Long.MAX_VALUE
        restored.currency == Currency.AED
    }

    def "unknown enum numbers stay distinguishable from supported currency"() {
        when:
        def restored = SubmitPaymentRequest.parseFrom([0x20, 0x63] as byte[])
        then:
        restored.hasCurrency()
        restored.currency == Currency.UNRECOGNIZED
        restored.currencyValue == 99
    }

    def "page absence does not collapse into explicit invalid zero or blank cursor"() {
        expect:
        !PageRequest.defaultInstance.hasLimit()
        !PageRequest.defaultInstance.hasCursor()
        PageRequest.parseFrom(PageRequest.newBuilder().setLimit(0).setCursor("").build().toByteArray()).with {
            hasLimit() && limit == 0 && hasCursor() && cursor == ""
        }
    }

    def "additive recovery fence code retains published enum numbers and a typed rejection fixture"() {
        given:
        // Rejection code field 1 = 13, with additive unknown field 100.
        byte[] fixture = java.util.HexFormat.of().parseHex('080da00601')
        when:
        def rejection = Rejection.parseFrom(fixture)
        def reply = PaymentReply.parseFrom(PaymentReply.newBuilder().setRejection(rejection).build().toByteArray())
        then:
        RejectionCode.RECOVERY_FENCED.number == 13
        RejectionCode.SERVICE_UNAVAILABLE.number == 12
        RejectionCode.INVALID_MAPPING.number == 11
        RejectionCode.IDEMPOTENCY_CONFLICT.number == 7
        rejection.hasCode() && rejection.code == RejectionCode.RECOVERY_FENCED
        !rejection.hasRetryAfterSeconds()
        rejection.unknownFields.hasField(100)
        rejection.toByteArray() == fixture
        reply.hasRejection() && !reply.hasPayment()
        reply.rejection.codeValue == 13
    }

}
