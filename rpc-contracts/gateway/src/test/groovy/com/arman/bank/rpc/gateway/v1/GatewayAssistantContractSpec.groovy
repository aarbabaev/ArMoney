package com.arman.bank.rpc.gateway.v1

import com.google.protobuf.Descriptors
import spock.lang.Specification

class GatewayAssistantContractSpec extends Specification {
    def 'frozen callback surface contains only three unary projected reads'() {
        expect:
        GatewayAssistantContract.descriptor.package == 'armoney.gateway.v1'
        GatewayAssistantContract.descriptor.options.csharpNamespace == 'ArMoney.Gateway.Rpc.V1'
        GatewayAssistantContract.descriptor.services.first().methods*.name == ['ListWallets', 'GetBalance', 'ReadPaymentHistory']
        GatewayAssistantContract.descriptor.services.first().methods.every { !it.clientStreaming && !it.serverStreaming }
        BalanceRequest.descriptor.fields*.name == ['wallet_id']
        Empty.descriptor.fields.empty
        Wallet.descriptor.fields*.name == ['id', 'currency', 'status', 'provisioning_status']
        Payment.descriptor.fields*.name == ['id', 'created_at', 'currency', 'amount_minor', 'direction', 'status']
    }
    def 'explicit zero fils and additive unknown field survive frozen binary fixture'() {
        given: byte[] fixture = HexFormat.of().parseHex('1800a00601')
        when: def balance = Balance.parseFrom(fixture)
        then:
        balance.hasBalanceMinor() && balance.balanceMinor == 0
        balance.unknownFields.hasField(100)
        balance.toByteArray() == fixture
        !Balance.defaultInstance.hasBalanceMinor()
    }
    def 'all scalar fields preserve presence and enums reserve unspecified zero'() {
        expect:
        GatewayAssistantContract.descriptor.messageTypes.every { message ->
            message.fields.findAll { !it.repeated && it.javaType != Descriptors.FieldDescriptor.JavaType.MESSAGE }.every { it.hasPresence() }
        }
        GatewayAssistantContract.descriptor.enumTypes.every { it.values.first().number == 0 && it.values.first().name.endsWith('UNSPECIFIED') }
    }
    def 'typed rejection and success differ from absent result and history cursor remains nullable'() {
        expect:
        WalletsReply.defaultInstance.resultCase == WalletsReply.ResultCase.RESULT_NOT_SET
        WalletsReply.newBuilder().setWallets(Wallets.defaultInstance).build().hasWallets()
        WalletsReply.newBuilder().setRejection(Rejection.newBuilder().setCode(RejectionCode.INVALID_DELEGATION)).build().rejection.codeValue == 2
        !History.defaultInstance.hasNextCursor()
    }
}
