package com.arman.bank.rpc.assistant.v1

import com.google.protobuf.Descriptors
import spock.lang.Specification

class AssistantContractSpec extends Specification {
    def 'frozen Respond surface has no caller authority or transport payload tunnel'() {
        expect:
        AssistantContract.descriptor.package == 'armoney.assistant.v1'
        AssistantContract.descriptor.options.csharpNamespace == 'ArMoney.Assistant.Rpc.V1'
        AssistantContract.descriptor.services.first().methods*.name == ['Respond']
        AssistantContract.descriptor.services.first().methods.every { !it.clientStreaming && !it.serverStreaming }
        RespondRequest.descriptor.fields*.name == ['message']
        Answer.descriptor.fields*.name == ['reply', 'outcome', 'citations', 'facts', 'provenance']
    }
    def 'empty wallet wrapper differs from null facts and explicit zero fils survives wire'() {
        given:
        def facts = Facts.parseFrom(Facts.newBuilder().setWallets(WalletFacts.defaultInstance).build().toByteArray())
        byte[] fixture = HexFormat.of().parseHex('1800a00601')
        when: def wallet = Wallet.parseFrom(fixture)
        then:
        facts.hasWallets() && facts.wallets.walletsCount == 0
        !Facts.defaultInstance.hasWallets()
        !facts.hasLastTransaction()
        wallet.hasBalanceMinor() && wallet.balanceMinor == 0
        wallet.unknownFields.hasField(100)
        wallet.toByteArray() == fixture
    }
    def 'all scalar fields preserve presence and enum unknown values cannot acquire business defaults'() {
        expect:
        AssistantContract.descriptor.messageTypes.every { message ->
            message.fields.findAll { !it.repeated && it.javaType != Descriptors.FieldDescriptor.JavaType.MESSAGE }.every { it.hasPresence() }
        }
        AssistantContract.descriptor.enumTypes.every { it.values.first().number == 0 && it.values.first().name.endsWith('UNSPECIFIED') }
        Answer.newBuilder().setOutcomeValue(99).build().outcome == Outcome.UNRECOGNIZED
        RespondReply.defaultInstance.resultCase == RespondReply.ResultCase.RESULT_NOT_SET
    }
}
