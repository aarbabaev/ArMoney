package com.arman.bank.sso;

import com.arman.bank.rpc.auth.v1.*;
import com.google.protobuf.ByteString;
import java.security.MessageDigest;

/** Strict durable ACK validation. A candidate is never a banking proof. */
final class HistoricalNoticeCandidate {
    static RegisterHistoricalNoticeCandidateRequest request(HistoricalNoticeCrypto.Snapshot s,String jti,long issued,long expires){
        HistoricalNoticeCrypto.text(jti,255);HistoricalNoticeCrypto.require(expires>issued);var b=s.binding();
        var request=RegisterHistoricalNoticeCandidateRequest.newBuilder().setVersion(1).setIssuer(b.issuer()).setSubject(b.subject()).setClientId(b.client()).setProviderSessionId(b.session()).setOriginalTokenJti(jti).setTokenIssuedAt(issued).setTokenExpiresAt(expires).setEventId(b.event().toString()).setAuthenticatedAt(b.authenticated().toString()).setOriginalRedirectUri(b.redirect()).setContactKeyId(s.key()).setContactEligible(s.eligible()).setRecipientCommitment(ByteString.copyFrom(s.commitment())).setBindingDigest(ByteString.copyFrom(HistoricalNoticeCrypto.sha(HistoricalNoticeCrypto.transcript(b)))).setRecoveryLocator(ByteString.copyFrom(s.locator())).build();HistoricalNoticeCrypto.require(request.getSerializedSize()<=8192);return request;
    }
    static void acknowledge(RegisterHistoricalNoticeCandidateResponse reply,HistoricalNoticeCrypto.Snapshot s,String jti,long issued,long expires){
        HistoricalNoticeCrypto.require(reply!=null&&reply.getSerializedSize()<=4096&&reply.getUnknownFields().asMap().isEmpty()&&reply.hasAck());var ack=reply.getAck();
        HistoricalNoticeCrypto.require(ack.getUnknownFields().asMap().isEmpty()&&ack.hasVersion()&&ack.getVersion()==1&&ack.hasEventId()&&ack.getEventId().equals(s.binding().event().toString())&&ack.hasContactKeyId()&&ack.getContactKeyId().equals(s.key())&&ack.hasEventCaptureDeadline()&&ack.getEventCaptureDeadline().equals(s.binding().authenticated().plusSeconds(600).toString())&&MessageDigest.isEqual(ack.getTokenIdHash().toByteArray(),HistoricalNoticeCrypto.tokenHash(jti))&&MessageDigest.isEqual(ack.getCandidatePayloadHash().toByteArray(),HistoricalNoticeCrypto.payload(s,jti,issued,expires))&&MessageDigest.isEqual(ack.getBindingDigest().toByteArray(),HistoricalNoticeCrypto.sha(HistoricalNoticeCrypto.transcript(s.binding())))&&MessageDigest.isEqual(ack.getRecipientCommitment().toByteArray(),s.commitment()));
    }
}
