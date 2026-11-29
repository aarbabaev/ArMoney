package com.arman.bank.sso;

import com.arman.bank.rpc.sso.v1.*;
import com.google.protobuf.ByteString;
import io.grpc.*;
import io.grpc.stub.StreamObserver;
import org.keycloak.models.*;
import org.keycloak.models.utils.KeycloakModelUtils;
import java.security.MessageDigest;
import java.time.*;
import java.util.concurrent.Executor;
import static com.arman.bank.rpc.sso.v1.HistoricalNoticeContactRejectionCode.*;

/** Current UserModel lookup by sealed subject only; logout/expiry is not revocation. */
final class HistoricalNoticeContactRpc extends SsoHistoricalNoticeRpcGrpc.SsoHistoricalNoticeRpcImplBase {
    private final KeycloakSessionFactory factory;private final Executor executor;private final HistoricalNoticeConfiguration config;private final Clock clock;
    HistoricalNoticeContactRpc(KeycloakSessionFactory factory,Executor executor,HistoricalNoticeConfiguration config,Clock clock){this.factory=factory;this.executor=executor;this.config=config;this.clock=clock;}
    static HistoricalNoticeCrypto.Snapshot validate(HistoricalNoticeContactRequest request,HistoricalNoticeConfiguration config){
        HistoricalNoticeCrypto.require(request.getSerializedSize()<=8192&&request.getUnknownFields().asMap().isEmpty()&&request.hasVersion()&&request.getVersion()==1&&request.hasRequestNonce()&&request.hasIssuer()&&request.hasEventId()&&request.hasAuthenticatedAt()&&request.hasContactKeyId()&&request.getBindingDigest().size()==32&&request.getRecipientCommitment().size()==32&&request.getRecoveryLocator().size()>0&&request.getRecoveryLocator().size()<=4096);
        HistoricalNoticeCrypto.uuid(request.getRequestNonce());HistoricalNoticeCrypto.uuid(request.getEventId());HistoricalNoticeCrypto.instant(request.getAuthenticatedAt());HistoricalNoticeCrypto.text(request.getIssuer(),512);HistoricalNoticeCrypto.require(request.getContactKeyId().matches("[A-Za-z0-9_-]{1,32}"));
        var snapshot=config.crypto.open(request.getRecoveryLocator().toByteArray());var b=snapshot.binding();HistoricalNoticeCrypto.require(request.getIssuer().equals(b.issuer())&&request.getEventId().equals(b.event().toString())&&request.getAuthenticatedAt().equals(b.authenticated().toString())&&request.getContactKeyId().equals(snapshot.key())&&MessageDigest.isEqual(request.getBindingDigest().toByteArray(),HistoricalNoticeCrypto.sha(HistoricalNoticeCrypto.transcript(b)))&&MessageDigest.isEqual(request.getRecipientCommitment().toByteArray(),snapshot.commitment()));return snapshot;
    }
    static HistoricalNoticeContactResponse observe(KeycloakSession session,HistoricalNoticeContactRequest request,HistoricalNoticeCrypto.Snapshot snapshot,HistoricalNoticeConfiguration config,Instant now){
        var reply=HistoricalNoticeContactResponse.newBuilder().setRequestNonce(request.getRequestNonce()).setIssuer(request.getIssuer()).setEventId(request.getEventId()).setAuthenticatedAt(request.getAuthenticatedAt()).setContactKeyId(request.getContactKeyId()).setBindingDigest(request.getBindingDigest()).setRecipientCommitment(request.getRecipientCommitment());
        var b=snapshot.binding();HistoricalNoticeCrypto.require(!b.authenticated().isAfter(now.plusSeconds(5)));HistoricalNoticeContactRejectionCode rejected=null;
        if(now.isAfter(b.authenticated().plusSeconds(86405)))rejected=EVENT_EXPIRED;
        else if(!config.selected(b.issuer(),b.client(),b.redirect()))rejected=SOURCE_DISABLED;
        else if(!snapshot.eligible())rejected=INELIGIBLE_AT_EVENT;
        else{
            RealmModel realm=session.realms().getRealmByName("armoney");if(realm==null)throw new IllegalStateException("Historical contact unavailable");session.getContext().setRealm(realm);
            var client=realm.getClientByClientId(b.client());
            if(!realm.isEnabled()||client==null||!client.isEnabled()||!client.isPublicClient()||!client.isStandardFlowEnabled()||!client.getRedirectUris().contains(b.redirect()))rejected=SOURCE_DISABLED;
            else{var user=session.users().getUserById(realm,b.subject());
                if(user==null)rejected=SUBJECT_MISSING;else if(!user.isEnabled())rejected=SUBJECT_DISABLED;
                else{String email=user.getEmail();if(email==null||email.isEmpty())rejected=CONTACT_MISSING;else if(!EnrollmentObservation.canonicalEmail(email))rejected=CONTACT_INVALID;else if(!user.isEmailVerified())rejected=CONTACT_UNVERIFIED;
                    else if(!MessageDigest.isEqual(snapshot.commitment(),config.crypto.commitment(snapshot.key(),b,true,email)))rejected=CONTACT_CHANGED_OR_BINDING_MISMATCH;
                    else{Instant until=now.plusSeconds(5);if(until.isAfter(b.authenticated().plusSeconds(86405)))until=b.authenticated().plusSeconds(86405);if(!until.isAfter(now))rejected=EVENT_EXPIRED;else reply.setVerified(VerifiedHistoricalNoticeContact.newBuilder().setCanonicalEmail(email).setVerified(true).setObservedAt(now.toString()).setValidUntil(until.toString()));}
                }
            }
        }
        if(rejected!=null)reply.setRejected(HistoricalNoticeContactRejection.newBuilder().setCode(rejected));var result=reply.build();HistoricalNoticeCrypto.require(result.getSerializedSize()<=4096);return result;
    }
    @Override public void observeHistoricalNoticeContact(HistoricalNoticeContactRequest request,StreamObserver<HistoricalNoticeContactResponse> response){
        final HistoricalNoticeCrypto.Snapshot snapshot;
        try{snapshot=validate(request,config);}catch(HistoricalNoticeCrypto.Unavailable unavailable){response.onError(Status.UNAVAILABLE.withDescription("Contact unavailable").asRuntimeException());return;}catch(RuntimeException invalid){response.onError(Status.INVALID_ARGUMENT.withDescription("Invalid contact request").asRuntimeException());return;}
        Context context=Context.current();
        try{executor.execute(context.wrap(()->{if(context.isCancelled())return;try{var result=KeycloakModelUtils.runJobInTransactionWithResult(factory,session->observe(session,request,snapshot,config,Instant.ofEpochSecond(clock.instant().getEpochSecond())));if(!context.isCancelled()){response.onNext(result);response.onCompleted();}}catch(RuntimeException unavailable){if(!context.isCancelled())response.onError(Status.UNAVAILABLE.withDescription("Contact unavailable").asRuntimeException());}}));}
        catch(java.util.concurrent.RejectedExecutionException full){response.onError(Status.RESOURCE_EXHAUSTED.withDescription("Contact capacity unavailable").asRuntimeException());}
    }
}
