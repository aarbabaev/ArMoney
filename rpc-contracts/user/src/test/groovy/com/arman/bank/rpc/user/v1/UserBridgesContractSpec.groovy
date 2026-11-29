package com.arman.bank.rpc.user.v1

import com.arman.bank.rpc.user.bridges.v1.*
import com.google.protobuf.Descriptors
import spock.lang.Specification

class UserBridgesContractSpec extends Specification {
    def 'purpose surface has six unary methods and no business imports or generic tunnel fields'() {
        given:
        def contract = UserBridgesContract.descriptor
        expect:
        contract.package == 'armoney.user.bridges.v1'
        contract.dependencies.empty
        contract.services*.methods.flatten()*.name == ['ProjectVerification','Stage','Publish','GetPublicationResult','Resolve','GetCurrentUserRevision']
        contract.services*.methods.flatten().every { !it.clientStreaming && !it.serverStreaming }
        contract.messageTypes*.fields.flatten().every { !it.mapField && !it.repeated && it.type != Descriptors.FieldDescriptor.Type.BYTES }
        contract.messageTypes*.fields.flatten().findAll { it.javaType != Descriptors.FieldDescriptor.JavaType.MESSAGE }.every { it.hasPresence() }
    }
    def 'zero expected version and additive unknown values retain explicit presence'() {
        given:
        byte[] fixture = java.util.HexFormat.of().parseHex('1800a00601')
        when:
        def decoded = ProjectionCommand.parseFrom(fixture)
        then:
        decoded.hasExpectedVersion() && decoded.expectedVersion == 0
        !decoded.hasVersion()
        decoded.unknownFields.hasField(100)
        decoded.toByteArray() == fixture
    }
    def 'nullable witness is absent independently of explicit false projection presence'() {
        when:
        def ack = StageAck.newBuilder().setProjectionPresent(false).build()
        then:
        ack.hasProjectionPresent() && !ack.projectionPresent
        !ack.hasProjectionRevision() && !ack.hasPhoneContactVersion() && !ack.hasVerificationEpoch()
        StageReply.defaultInstance.resultCase == StageReply.ResultCase.RESULT_NOT_SET
        BridgeRejectionCode.MALFORMED != BridgeRejectionCode.REJECTED
        BridgeRejectionCode.CONFLICT != BridgeRejectionCode.MIGRATION_CONFLICT
        BridgeRejectionCode.CAPACITY != BridgeRejectionCode.MIGRATION_CAPACITY
    }
}
