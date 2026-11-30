package com.arman.bank.authservice.infrastructure;

import com.arman.bank.authservice.application.HistoricalNoticeCandidate;
import com.arman.bank.rpc.auth.v1.*;
import com.arman.bank.runtime.rpc.*;
import io.grpc.*;
import io.grpc.stub.*;
import java.time.*;
import java.util.*;

/** Purpose-only ownerless candidate registration. No public HTTP route or banking grant. */
public final class AuthHistoricalNoticeRpcAdapter implements BindableService {
    private final java.util.function.BiFunction<HistoricalNoticeCandidate,Duration,HistoricalNoticeCandidateAck> register;
    private final Map<String,RpcMethodPolicy> policies;
    public AuthHistoricalNoticeRpcAdapter(PostgresHistoricalLoginNoticeIntents intents,HistoricalNoticeConfiguration config){
        this(Objects.requireNonNull(intents)::register,config);
    }
    AuthHistoricalNoticeRpcAdapter(java.util.function.BiFunction<HistoricalNoticeCandidate,Duration,HistoricalNoticeCandidateAck> register,HistoricalNoticeConfiguration config){
        this.register=Objects.requireNonNull(register);if(!config.enabled)throw new IllegalArgumentException("Historical notice RPC disabled");
        policies=Map.of(AuthHistoricalNoticeRpcGrpc.getRegisterCandidateMethod().getFullMethodName(),RpcMethodPolicy.purpose(
            "x-armoney-historical-notice-candidate-key",Map.of("sso-notice",List.of(config.candidateKey)),8192,4096,Duration.ofSeconds(4)));
    }
    public Map<String,RpcMethodPolicy> policies(){return policies;}
    @Override public ServerServiceDefinition bindService(){return ServerServiceDefinition.builder(AuthHistoricalNoticeRpcGrpc.SERVICE_NAME).addMethod(AuthHistoricalNoticeRpcGrpc.getRegisterCandidateMethod(),ServerCalls.asyncUnaryCall(this::registerCandidate)).build();}
    public void registerCandidate(RegisterHistoricalNoticeCandidateRequest request,StreamObserver<RegisterHistoricalNoticeCandidateResponse> observer){
        try{
            if(!"sso-notice".equals(RpcPrincipal.requireWriter()))throw Status.UNAUTHENTICATED.asRuntimeException();
            if(Context.current().isCancelled())throw Status.CANCELLED.asRuntimeException();
            long remaining=Context.current().getDeadline()==null?4_000_000_000L:Math.min(4_000_000_000L,Context.current().getDeadline().timeRemaining(java.util.concurrent.TimeUnit.NANOSECONDS));
            if(remaining<=0)throw Status.DEADLINE_EXCEEDED.asRuntimeException();
            var candidate=parse(request);var ack=register.apply(candidate,Duration.ofNanos(remaining));
            if(Context.current().isCancelled())throw Status.CANCELLED.asRuntimeException();
            observer.onNext(RegisterHistoricalNoticeCandidateResponse.newBuilder().setAck(ack).build());observer.onCompleted();
        }catch(PostgresHistoricalLoginNoticeIntents.Rejected rejected){observer.onNext(RegisterHistoricalNoticeCandidateResponse.newBuilder().setRejected(HistoricalNoticeCandidateRejection.newBuilder().setCode(rejected.code)).build());observer.onCompleted();}
        catch(StatusRuntimeException transport){observer.onError(transport);}
        catch(IllegalArgumentException malformed){observer.onError(Status.INVALID_ARGUMENT.asRuntimeException());}
        catch(RuntimeException unavailable){observer.onError(Context.current().isCancelled()?Status.CANCELLED.asRuntimeException():Status.UNAVAILABLE.asRuntimeException());}
    }
    static HistoricalNoticeCandidate parse(RegisterHistoricalNoticeCandidateRequest r){
        if(!r.getUnknownFields().asMap().isEmpty()||!r.hasVersion()||r.getVersion()!=1||!r.hasIssuer()||!r.hasSubject()||!r.hasClientId()||!r.hasProviderSessionId()
            ||!r.hasOriginalTokenJti()||!r.hasTokenIssuedAt()||!r.hasTokenExpiresAt()||!r.hasEventId()||!r.hasAuthenticatedAt()||!r.hasOriginalRedirectUri()||!r.hasContactKeyId()||!r.hasContactEligible())throw new IllegalArgumentException("Historical notice request rejected");
        try{return new HistoricalNoticeCandidate(r.getIssuer(),r.getSubject(),r.getClientId(),r.getProviderSessionId(),r.getOriginalTokenJti(),Instant.ofEpochSecond(r.getTokenIssuedAt()),Instant.ofEpochSecond(r.getTokenExpiresAt()),HistoricalNoticeCandidate.uuid(r.getEventId()),HistoricalNoticeCandidate.time(r.getAuthenticatedAt()),r.getOriginalRedirectUri(),r.getContactKeyId(),r.getContactEligible(),r.getRecipientCommitment().toByteArray(),r.getBindingDigest().toByteArray(),r.getRecoveryLocator().toByteArray());}
        catch(RuntimeException malformed){throw new IllegalArgumentException("Historical notice request rejected");}
    }
}
