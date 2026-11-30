package com.arman.bank.rpc.wallet.v1

import com.google.protobuf.Descriptors
import spock.lang.Specification

class WalletContractSpec extends Specification {
    def "v1 compatibility fixture preserves explicit value and an additive unknown field"() {
        given:
        // Frozen v1 field tag/value followed by an unknown field 100, value 1.
        byte[] fixture = java.util.HexFormat.of().parseHex('1800a00601')
        when:
        def decoded = Balance.parseFrom(fixture)
        then:
        decoded.with { hasBalanceMinor() && balanceMinor == 0 }
        decoded.unknownFields.hasField(100)
        decoded.toByteArray() == fixture
    }

    def "versioned unary surface contains only frozen owner methods"() {
        given:
        def descriptor = WalletContract.descriptor
        assert descriptor.services.size() == 1
        def service = descriptor.services.first()
        expect:
        descriptor.package == 'armoney.wallet.v1'
        descriptor.dependencies.empty
        service.methods*.name == ['OpenWallet', 'ListWallets', 'GetWallet', 'FindWallet', 'GetBalance']
        service.methods.every { !it.clientStreaming && !it.serverStreaming }
    }

    def "every scalar retains explicit presence and enums reserve zero"() {
        expect:
        WalletContract.descriptor.messageTypes.every { message ->
            message.fields.findAll { !it.repeated && it.javaType != Descriptors.FieldDescriptor.JavaType.MESSAGE }
                .every { it.hasPresence() }
        }
        WalletContract.descriptor.enumTypes.every { type ->
            type.values.first().number == 0 && type.values.first().name.endsWith('UNSPECIFIED')
        }
    }

    def "unset outcome differs from a typed business rejection"() {
        when:
        def rejection = Rejection.newBuilder().setCode(RejectionCode.INVALID_REQUEST).build()
        def reply = WalletReply.parseFrom(WalletReply.newBuilder().setRejection(rejection).build().toByteArray())
        then:
        WalletReply.defaultInstance.resultCase == WalletReply.ResultCase.RESULT_NOT_SET
        reply.resultCase == WalletReply.ResultCase.REJECTION
        reply.rejection.hasCode()
        reply.rejection.code == RejectionCode.INVALID_REQUEST
        !reply.rejection.hasRetryAfterSeconds()
    }

    def "zero balance is present while pending mapping remains absent"() {
        expect:
        !Balance.defaultInstance.hasBalanceMinor()
        Balance.parseFrom(Balance.newBuilder().setBalanceMinor(0).build().toByteArray()).hasBalanceMinor()
        !Wallet.newBuilder().setProvisioningStatus(ProvisioningStatus.PENDING).build().hasLedgerAccountId()
    }

}
