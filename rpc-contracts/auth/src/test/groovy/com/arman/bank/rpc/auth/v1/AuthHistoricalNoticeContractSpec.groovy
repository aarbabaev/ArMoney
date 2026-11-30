package com.arman.bank.rpc.auth.v1

import com.google.protobuf.ByteString
import com.google.protobuf.Descriptors
import spock.lang.Specification

class AuthHistoricalNoticeContractSpec extends Specification {
    def 'notice ingress is a typed unary service with frozen field numbers'(){
        expect:
        AuthHistoricalNoticeContract.descriptor.services*.name==['AuthHistoricalNoticeRpc']
        AuthHistoricalNoticeContract.descriptor.services.first().methods*.name==['RegisterCandidate']
        AuthHistoricalNoticeContract.descriptor.services.first().methods.every{!it.clientStreaming&&!it.serverStreaming}
        RegisterHistoricalNoticeCandidateRequest.descriptor.fields*.name==['version','issuer','subject','client_id','provider_session_id','original_token_jti','token_issued_at','token_expires_at','event_id','authenticated_at','original_redirect_uri','contact_key_id','contact_eligible','recipient_commitment','binding_digest','recovery_locator']
        RegisterHistoricalNoticeCandidateRequest.descriptor.fields*.number==(1..16).toList()
        AuthHistoricalNoticeContract.descriptor.messageTypes.every{m->m.fields.every{!it.mapField&&!it.repeated&&(it.type==Descriptors.FieldDescriptor.Type.BYTES||it.hasPresence())}}
    }
    def 'false eligibility has presence and absent outcomes cannot imply durable ACK'(){
        expect:
        !RegisterHistoricalNoticeCandidateRequest.defaultInstance.hasContactEligible()
        RegisterHistoricalNoticeCandidateRequest.newBuilder().setContactEligible(false).build().hasContactEligible()
        !RegisterHistoricalNoticeCandidateResponse.defaultInstance.hasAck()
        !RegisterHistoricalNoticeCandidateResponse.defaultInstance.hasRejected()
        HistoricalNoticeCandidateRejectionCode.HISTORICAL_NOTICE_CANDIDATE_REJECTION_UNSPECIFIED.number==0
        HistoricalNoticeCandidateRejectionCode.values().findAll{it!=HistoricalNoticeCandidateRejectionCode.UNRECOGNIZED}*.number==(0..6).toList()
    }
    def 'actual protobuf maximum candidate and ACK fit method caps without raising existing limits'(){
        given:
        def request=RegisterHistoricalNoticeCandidateRequest.newBuilder().setVersion(1)
            .setIssuer('i'*512).setSubject('s'*255).setClientId('c'*128).setProviderSessionId('u'*255)
            .setOriginalTokenJti('j'*255).setTokenIssuedAt(Long.MAX_VALUE-1).setTokenExpiresAt(Long.MAX_VALUE)
            .setEventId('00000000-0000-4000-8000-000000000001').setAuthenticatedAt('2026-11-29T00:00:00Z')
            .setOriginalRedirectUri('r'*2048).setContactKeyId('k'*32).setContactEligible(true)
            .setRecipientCommitment(ByteString.copyFrom(new byte[32])).setBindingDigest(ByteString.copyFrom(new byte[32]))
            .setRecoveryLocator(ByteString.copyFrom(new byte[4096])).build()
        def ack=HistoricalNoticeCandidateAck.newBuilder().setVersion(1).setEventId(request.eventId)
            .setTokenIdHash(ByteString.copyFrom(new byte[32])).setCandidatePayloadHash(ByteString.copyFrom(new byte[32]))
            .setBindingDigest(request.bindingDigest).setContactKeyId(request.contactKeyId)
            .setRecipientCommitment(request.recipientCommitment).setEventCaptureDeadline('2026-11-29T00:10:00Z').build()
        def signedMaximum=request.toBuilder().setTokenIssuedAt(Long.MIN_VALUE).setTokenExpiresAt(Long.MIN_VALUE+1).build()
        expect:
        request.serializedSize<=8192
        signedMaximum.serializedSize>request.serializedSize
        signedMaximum.serializedSize<=8192
        RegisterHistoricalNoticeCandidateResponse.newBuilder().setAck(ack).build().serializedSize<=4096
        RegisterHistoricalNoticeCandidateRequest.parseFrom(request.toByteArray())==request
    }
}
