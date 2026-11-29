package com.arman.bank.rpc.auth.v1

import com.google.protobuf.Descriptors
import spock.lang.Specification

class AuthMigrationContractSpec extends Specification {
    def 'frozen unary methods have explicit typed payloads without arbitrary maps or JSON tunnels'() {
        expect:
        AuthMigrationContract.descriptor.services.size()==1
        AuthMigrationContract.descriptor.services.first().methods*.name == ['GetDecision','GetPublicationEvidence','SuspendUserMutation']
        AuthMigrationContract.descriptor.services.first().methods.every { !it.clientStreaming && !it.serverStreaming }
        AuthMigrationContract.descriptor.messageTypes.every { message ->
            message.fields.every { !it.mapField && !it.repeated && it.type != Descriptors.FieldDescriptor.Type.BYTES }
        }
    }
    def 'all scalars preserve presence and enum zero is never business authority'() {
        expect:
        AuthMigrationContract.descriptor.messageTypes.every { message -> message.fields.every { it.hasPresence() } }
        AuthMigrationContract.descriptor.enumTypes.every { it.values.first().number==0 && it.values.first().name.endsWith('UNSPECIFIED') }
        !MigrationMutationRequest.defaultInstance.hasBaseline()
        !MigrationMutationRequest.defaultInstance.hasBefore()
        !MigrationMutationRequest.defaultInstance.hasAfter()
        !MigrationMutationReply.defaultInstance.hasMutation()
        !MigrationMutationReply.defaultInstance.hasRejection()
    }
    def 'additive compatibility retains explicit false and unknown fields'() {
        given:
        byte[] fixture=HexFormat.of().parseHex('2800a00601')
        when:
        def value=MigrationBefore.parseFrom(fixture)
        then:
        value.hasProjectionPresent() && !value.projectionPresent
        value.unknownFields.hasField(100)
        value.toByteArray()==fixture
    }
    def 'publication and suspension enums retain frozen numbers and request has no writer authority'() {
        expect:
        MigrationPublicationState.PUBLICATION_AUTHORIZED.number==1
        MigrationPublicationState.PUBLICATION_COMPLETED.number==2
        MigrationMutationOutcome.MUTATION_NOT_MIG.number==1
        MigrationMutationOutcome.MUTATION_SUSPENDED.number==2
        MigrationMutationRequest.descriptor.fields*.name == ['protocol_version','operation_id','identity_id','baseline','before','after','payload_hash']
    }
}
