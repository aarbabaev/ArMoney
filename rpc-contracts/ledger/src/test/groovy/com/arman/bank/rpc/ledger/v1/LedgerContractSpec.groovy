package com.arman.bank.rpc.ledger.v1

import com.google.protobuf.Descriptors
import spock.lang.Specification

class LedgerContractSpec extends Specification {
    def "v1 compatibility fixture preserves explicit value and an additive unknown field"() {
        given:
        // Frozen v1 field tag/value followed by an unknown field 100, value 1.
        byte[] fixture = java.util.HexFormat.of().parseHex('3001a00601')
        when:
        def decoded = ConfirmedResult.parseFrom(fixture)
        then:
        decoded.with { hasOutcome() && outcome == TransferOutcome.POSTED }
        decoded.unknownFields.hasField(100)
        decoded.toByteArray() == fixture
    }

    def "versioned unary surface contains only frozen owner methods"() {
        given:
        def descriptor = LedgerContract.descriptor
        assert descriptor.services.size() == 1
        def service = descriptor.services.first()
        expect:
        descriptor.package == 'armoney.ledger.v1'
        descriptor.dependencies.empty
        service.methods*.name == ['OpenAccount', 'GetAccount', 'GetConfirmedResult']
        service.methods.every { !it.clientStreaming && !it.serverStreaming }
    }

    def "every scalar retains explicit presence and enums reserve zero"() {
        expect:
        LedgerContract.descriptor.messageTypes.every { message ->
            message.fields.findAll { !it.repeated && it.javaType != Descriptors.FieldDescriptor.JavaType.MESSAGE }
                .every { it.hasPresence() }
        }
        LedgerContract.descriptor.enumTypes.every { type ->
            type.values.first().number == 0 && type.values.first().name.endsWith('UNSPECIFIED')
        }
    }

    def "unset outcome differs from a typed business rejection"() {
        when:
        def rejection = Rejection.newBuilder().setCode(RejectionCode.INVALID_REQUEST).build()
        def reply = AccountReply.parseFrom(AccountReply.newBuilder().setRejection(rejection).build().toByteArray())
        then:
        AccountReply.defaultInstance.resultCase == AccountReply.ResultCase.RESULT_NOT_SET
        reply.resultCase == AccountReply.ResultCase.REJECTION
        reply.rejection.hasCode()
        reply.rejection.code == RejectionCode.INVALID_REQUEST
        !reply.rejection.hasRetryAfterSeconds()
    }

    def "confirmed result keeps exact integer fils and never defaults to POSTED"() {
        when:
        def result = ConfirmedResult.parseFrom(ConfirmedResult.newBuilder()
            .setAmountMinor(Long.MAX_VALUE).setOutcome(TransferOutcome.POSTED).build().toByteArray())
        then:
        result.amountMinor == Long.MAX_VALUE
        result.hasOutcome()
        result.outcome == TransferOutcome.POSTED
        !ConfirmedResult.defaultInstance.hasOutcome()
        ConfirmedResult.defaultInstance.outcome == TransferOutcome.TRANSFER_OUTCOME_UNSPECIFIED
    }

}
