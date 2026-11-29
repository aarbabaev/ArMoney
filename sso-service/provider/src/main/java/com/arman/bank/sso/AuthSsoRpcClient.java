package com.arman.bank.sso;

import com.arman.bank.rpc.auth.v1.*;
import com.arman.bank.runtime.rpc.RpcCalls;
import com.fasterxml.jackson.databind.JsonNode;
import com.google.common.util.concurrent.ListenableFuture;
import io.grpc.Channel;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Function;

/** Reusable typed adapter. No retries or HTTP fallback; failures contain no peer details. */
final class AuthSsoRpcClient implements AutoCloseable {
    private final AuthSsoRpcGrpc.AuthSsoRpcFutureStub stub;
    private final Semaphore capacity=new Semaphore(16);
    private final Set<Future<?>> pending=ConcurrentHashMap.newKeySet();
    private volatile boolean closed;
    AuthSsoRpcClient(Channel channel){stub=AuthSsoRpcGrpc.newFutureStub(channel);}
    JsonNode enrollment(String path,Map<String,Object> fields){
        try(var deadline=InvocationDeadline.start()){
            String[] parts=path.split("/");
            if(path.equals("/internal/enrollments")){
                var r=await(deadline,s->s.enroll(AuthSsoWire.enroll(fields)));
                if(r.hasRejection())rejectEnrollment(r.getRejection());if(!r.hasEnrollment())throw new Bridge.Unavailable();return AuthSsoWire.enrollment(r.getEnrollment());
            }
            if(parts.length==5&&parts[4].equals("status")){
                var r=await(deadline,s->s.enrollmentStatus(AuthSsoWire.status(parts[3],fields)));
                if(r.hasRejection())rejectEnrollment(r.getRejection());if(!r.hasEnrollment())throw new Bridge.Unavailable();return AuthSsoWire.enrollment(r.getEnrollment());
            }
            if(parts.length==5&&parts[4].equals("challenges")){
                var r=await(deadline,s->s.issueChallenge(AuthSsoWire.issue(parts[3],fields)));
                if(r.hasRejection())rejectEnrollment(r.getRejection());if(!r.hasChallenge())throw new Bridge.Unavailable();return AuthSsoWire.challenge(r.getChallenge());
            }
            if(parts.length==7&&parts[4].equals("challenges")&&parts[6].equals("consume")){
                var r=await(deadline,s->s.consumeChallenge(AuthSsoWire.consume(parts[3],parts[5],fields)));
                if(r.hasRejection())rejectEnrollment(r.getRejection());if(!r.hasReceipt())throw new Bridge.Unavailable();return AuthSsoWire.receipt(r.getReceipt());
            }
            throw new Bridge.Unavailable();
        }catch(Bridge.Rejected|Bridge.Unavailable known){throw known;}
        catch(RuntimeException unavailable){throw new Bridge.Unavailable();}
    }
    JsonNode proof(String suffix,Map<String,Object> fields,InvocationDeadline deadline){
        try{
            if(suffix.isEmpty()){
                var request=AuthSsoWire.write(fields);var r=await(deadline,s->s.writeLoginProof(request));
                if(r.hasRejection()){AuthSsoWire.rejection(r.getRejection());throw new ProofClient.Failure();}
                if(!r.hasProof())throw new ProofClient.Failure();
                var ack=r.getProof();if(!ack.hasSnapshot()||!ack.getCodeKeyId().equals(request.getCodeKeyId())||!ack.getSnapshot().getEventId().equals(request.getEventId())
                    ||ack.getSnapshot().getKind()!=request.getKind()||!ack.getSnapshot().getIssuedAt().equals(request.getIssuedAt())||!ack.getSnapshot().getExpiresAt().equals(request.getExpiresAt()))throw new ProofClient.Failure();
                return AuthSsoWire.written(ack);
            }
            if(!suffix.equals("/resolve"))throw new ProofClient.Failure();
            var r=await(deadline,s->s.resolveLoginProof(AuthSsoWire.resolve(fields)));
            if(r.hasRejection()){
                if(AuthSsoWire.rejection(r.getRejection())==AuthSsoRejectionCode.SSO_PROOF_MISSING)throw new Missing();
                throw new ProofClient.Failure();
            }
            if(!r.hasProof())throw new ProofClient.Failure();return AuthSsoWire.proof(r.getProof());
        }catch(Missing absent){throw absent;}catch(RuntimeException unavailable){throw new ProofClient.Failure();}
    }
    JsonNode codeIntent(CodeIntentHttp.Operation operation,Map<String,Object> fields,InvocationDeadline deadline){
        try{return switch(operation){
            case STAGE->{var request=AuthSsoWire.write(fields);var r=await(deadline,s->s.stageCodeIntent(request));if(r.hasRejection()){AuthSsoWire.rejection(r.getRejection());throw new CodeIntentHttp.Failure();}
                if(!r.hasIntent())throw new CodeIntentHttp.Failure();var ack=r.getIntent();
                if(!ack.getCodeKeyId().equals(request.getCodeKeyId())||!ack.getIssuedAt().equals(request.getIssuedAt())||!ack.getExpiresAt().equals(request.getExpiresAt()))throw new CodeIntentHttp.Failure();yield AuthSsoWire.intent(ack);}
            case KEY->{var request=AuthSsoWire.lookup(fields);var r=await(deadline,s->s.lookupCodeIntentKey(request));if(r.hasRejection()){AuthSsoWire.rejection(r.getRejection());throw new CodeIntentHttp.Failure();}
                if(!r.hasSelected()||request.getCandidatesList().stream().noneMatch(candidate->candidate.getCodeKeyId().equals(r.getSelected().getCodeKeyId())))throw new CodeIntentHttp.Failure();yield AuthSsoWire.selected(r.getSelected());}
            case CONFIRM->{var r=await(deadline,s->s.confirmCodeIntent(AuthSsoWire.resolve(fields)));if(r.hasRejection()){AuthSsoWire.rejection(r.getRejection());throw new CodeIntentHttp.Failure();}
                if(!r.hasProof())throw new CodeIntentHttp.Failure();yield AuthSsoWire.proof(r.getProof());}
        };}catch(RuntimeException unavailable){deadline.cancelOwnedExchange();throw new CodeIntentHttp.Failure();}
    }
    private static void rejectEnrollment(AuthSsoRejection rejection){
        var code=AuthSsoWire.rejection(rejection);
        if(code==AuthSsoRejectionCode.SSO_CONFLICT||code==AuthSsoRejectionCode.SSO_RATE_LIMITED)throw new Bridge.Rejected();
        throw new Bridge.Unavailable();
    }
    private <T> T await(InvocationDeadline deadline,Function<AuthSsoRpcGrpc.AuthSsoRpcFutureStub,ListenableFuture<T>> dispatch){
        if(closed||!capacity.tryAcquire())throw new Failure();
        ListenableFuture<T> future=null;InvocationDeadline.Registration registration=null;boolean complete=false;
        try{
            deadline.requireOpen();if(closed)throw new Failure();
            var bounded=RpcCalls.boundedPurpose(stub,deadline.remaining());
            future=dispatch.apply(bounded);pending.add(future);if(closed)future.cancel(true);
            registration=deadline.registerExchange(future);
            T reply=future.get(deadline.remaining().toNanos(),TimeUnit.NANOSECONDS);
            deadline.requireOpen();if(closed)throw new Failure();complete=true;return reply;
        }catch(InterruptedException interrupted){Thread.currentThread().interrupt();throw new Failure();}
        catch(Exception unavailable){throw new Failure();}
        finally{
            if(!complete){deadline.cancelOwnedExchange();if(future!=null)future.cancel(true);}
            if(registration!=null)registration.close();if(future!=null)pending.remove(future);capacity.release();
        }
    }
    @Override public void close(){closed=true;pending.forEach(future->future.cancel(true));}
    static final class Missing extends RuntimeException{Missing(){super("Login proof absent");}}
    private static final class Failure extends RuntimeException{Failure(){super("Auth SSO unavailable");}}
}
