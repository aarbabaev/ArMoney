package com.arman.bank.rpc.sso.v1

import com.google.protobuf.ByteString
import com.google.protobuf.Descriptors
import spock.lang.Specification

class SsoHistoricalNoticeContractSpec extends Specification {
    def 'contact service is independently typed and preserves every field number'(){
        expect:
        SsoHistoricalNoticeContract.descriptor.services*.name==['SsoHistoricalNoticeRpc']
        SsoHistoricalNoticeContract.descriptor.services.first().methods*.name==['ObserveHistoricalNoticeContact']
        SsoHistoricalNoticeContract.descriptor.services.first().methods.every{!it.clientStreaming&&!it.serverStreaming}
        HistoricalNoticeContactRequest.descriptor.fields*.number==(1..9).toList()
        HistoricalNoticeContactRequest.descriptor.fields*.name==['version','request_nonce','issuer','event_id','authenticated_at','contact_key_id','binding_digest','recipient_commitment','recovery_locator']
        HistoricalNoticeContactResponse.descriptor.fields*.number==(1..9).toList()
        SsoHistoricalNoticeContract.descriptor.messageTypes.every{m->m.fields.every{!it.mapField&&!it.repeated&&(it.type==Descriptors.FieldDescriptor.Type.BYTES||it.hasPresence())}}
        SsoContract.descriptor.services.first().methods.size()==3
    }
    def 'absent or unknown outcome never implies verified contact'(){
        expect:
        !HistoricalNoticeContactResponse.defaultInstance.hasVerified()
        !HistoricalNoticeContactResponse.defaultInstance.hasRejected()
        !VerifiedHistoricalNoticeContact.defaultInstance.hasVerified()
        HistoricalNoticeContactRejectionCode.values().findAll{it!=HistoricalNoticeContactRejectionCode.UNRECOGNIZED}*.number==(0..9).toList()
    }
    def 'actual maximal generated protobuf request and reply fit original method caps'(){
        given:
        def request=HistoricalNoticeContactRequest.newBuilder().setVersion(1)
            .setRequestNonce('00000000-0000-4000-8000-000000000001').setIssuer('é'*256)
            .setEventId('00000000-0000-4000-8000-000000000002').setAuthenticatedAt('2026-11-29T00:00:00Z')
            .setContactKeyId('k'*32).setBindingDigest(ByteString.copyFrom(new byte[32]))
            .setRecipientCommitment(ByteString.copyFrom(new byte[32])).setRecoveryLocator(ByteString.copyFrom(new byte[4096])).build()
        def reply=HistoricalNoticeContactResponse.newBuilder().setRequestNonce(request.requestNonce).setIssuer(request.issuer)
            .setEventId(request.eventId).setAuthenticatedAt(request.authenticatedAt).setContactKeyId(request.contactKeyId)
            .setBindingDigest(request.bindingDigest).setRecipientCommitment(request.recipientCommitment)
            .setVerified(VerifiedHistoricalNoticeContact.newBuilder().setCanonicalEmail('e'*254).setVerified(true)
                .setObservedAt('2026-11-29T00:00:00Z').setValidUntil('2026-11-29T00:00:05Z')).build()
        expect:
        request.serializedSize<=8192
        reply.serializedSize<=4096
        HistoricalNoticeContactRequest.parseFrom(request.toByteArray())==request
        HistoricalNoticeContactResponse.parseFrom(reply.toByteArray())==reply
    }
}
