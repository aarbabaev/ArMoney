package com.arman.bank.authservice.infrastructure;

import com.arman.bank.authservice.application.*;
import com.arman.bank.rpc.sso.v1.*;
import com.arman.bank.runtime.rpc.*;
import com.google.protobuf.ByteString;
import java.security.MessageDigest;
import java.time.*;
import java.util.*;

/** Fixed purpose destination, fresh nonce per attempt; no contact cache or transport fallback. */
public final class GrpcHistoricalNoticeContacts implements HistoricalNoticeContacts {
    private final RpcChannels channel;private final Clock clock;private volatile boolean closed;
    public GrpcHistoricalNoticeContacts(HistoricalNoticeConfiguration settings){this(settings,Clock.systemUTC());}
    GrpcHistoricalNoticeContacts(HistoricalNoticeConfiguration settings,Clock clock){
        this.clock=Objects.requireNonNull(clock);
        var policy=RpcClientMethodPolicy.purpose("x-armoney-notice-contact-key",settings.contactKey,8192,4096,Duration.ofSeconds(4));
        try{channel=RpcChannels.openPurpose(settings.outbound.transport,settings.outbound.sso(settings.provider),Map.of(SsoHistoricalNoticeRpcGrpc.getObserveHistoricalNoticeContactMethod().getFullMethodName(),policy));}
        catch(Exception failed){throw unavailable();}
    }
    @Override public Observation observe(Query query,Duration remaining){
        if(closed||Thread.currentThread().isInterrupted()||remaining==null||remaining.isNegative()||remaining.isZero()||remaining.compareTo(Duration.ofSeconds(4))>0)throw unavailable();
        try{
            var request=HistoricalNoticeContactRequest.newBuilder().setVersion(1).setRequestNonce(query.nonce().toString()).setIssuer(query.issuer())
                .setEventId(query.event().toString()).setAuthenticatedAt(query.authenticated().toString()).setContactKeyId(query.key())
                .setBindingDigest(ByteString.copyFrom(query.binding())).setRecipientCommitment(ByteString.copyFrom(query.commitment())).setRecoveryLocator(ByteString.copyFrom(query.locator())).build();
            var response=RpcCalls.boundedPurpose(SsoHistoricalNoticeRpcGrpc.newBlockingStub(channel.channel()),remaining).observeHistoricalNoticeContact(request);
            if(closed||!response.getUnknownFields().asMap().isEmpty()||!response.hasRequestNonce()||!response.getRequestNonce().equals(request.getRequestNonce())
                ||!response.hasIssuer()||!response.getIssuer().equals(request.getIssuer())||!response.hasEventId()||!response.getEventId().equals(request.getEventId())
                ||!response.hasAuthenticatedAt()||!response.getAuthenticatedAt().equals(request.getAuthenticatedAt())||!response.hasContactKeyId()||!response.getContactKeyId().equals(request.getContactKeyId())
                ||!MessageDigest.isEqual(response.getBindingDigest().toByteArray(),query.binding())||!MessageDigest.isEqual(response.getRecipientCommitment().toByteArray(),query.commitment()))throw unavailable();
            if(response.hasRejected()){
                var rejected=response.getRejected();if(!rejected.getUnknownFields().asMap().isEmpty()||!rejected.hasCode()||rejected.getCodeValue()<1||rejected.getCodeValue()>9)throw unavailable();
                return new Observation(null,null,null,Rejection.valueOf(rejected.getCode().name()));
            }
            if(!response.hasVerified())throw unavailable();var verified=response.getVerified();
            if(!verified.getUnknownFields().asMap().isEmpty()||!verified.hasCanonicalEmail()||!verified.hasVerified()||!verified.getVerified()||!verified.hasObservedAt()||!verified.hasValidUntil())throw unavailable();
            String email=verified.getCanonicalEmail();
            if(!EmailConfiguration.validEmail(email)||!email.equals(AuthService.normalizeEmail(email)))throw unavailable();
            Instant observed=HistoricalNoticeCandidate.time(verified.getObservedAt()),until=HistoricalNoticeCandidate.time(verified.getValidUntil()),now=clock.instant();
            if(observed.isAfter(now.plusSeconds(5))||until.isBefore(now)||!until.isAfter(observed)||until.isAfter(observed.plusSeconds(5))||until.isAfter(query.authenticated().plusSeconds(86405)))throw unavailable();
            return new Observation(email,observed,until,null);
        }catch(RuntimeException rejected){throw unavailable();}
    }
    private static IllegalStateException unavailable(){return new IllegalStateException("Historical notice contact unavailable");}
    @Override public synchronized void close(){if(closed)return;closed=true;channel.close();}
}
