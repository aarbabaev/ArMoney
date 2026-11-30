package com.arman.bank.authservice.infrastructure;

import com.arman.bank.authservice.domain.LoginProof;
import com.arman.bank.authservice.domain.Verification;
import com.arman.bank.authservice.domain.CodeIntentKeyLookup;
import com.arman.bank.rpc.auth.v1.*;
import com.arman.bank.runtime.rpc.RpcMethodPolicy;
import com.arman.bank.runtime.rpc.RpcPrincipal;
import io.grpc.*;
import io.grpc.stub.ServerCalls;
import io.grpc.stub.StreamObserver;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.*;
import java.util.function.*;

/** Only explicitly composed, enabled provider bridges. No peer metadata becomes banking authority. */
public final class AuthSsoRpcAdapter implements BindableService {
    private enum Family { ENROLLMENT, WRITE, RESOLVE, STAGE, LOOKUP, CONFIRM }
    private final VerificationRoutes verification;
    private final LoginProofRoutes proofs;
    private final CodeIntentRoutes stage;
    private final CodeIntentKeyLookupRoutes lookup;
    private final CodeConfirmationRoutes confirmation;
    private final Map<String,RpcMethodPolicy> policies;
    public AuthSsoRpcAdapter(VerificationRoutes verification,LoginProofRoutes proofs,CodeIntentRoutes stage,
            CodeIntentKeyLookupRoutes lookup,CodeConfirmationRoutes confirmation){
        this.verification=verification;this.proofs=proofs;this.stage=stage;this.lookup=lookup;this.confirmation=confirmation;
        var methods=new LinkedHashMap<String,RpcMethodPolicy>();
        if(verification!=null){
            if(!verification.rpcEnabled())throw new IllegalArgumentException("Legacy enrollment RPC is unavailable");
            for(var method:List.of(AuthSsoRpcGrpc.getEnrollMethod(),AuthSsoRpcGrpc.getEnrollmentStatusMethod(),AuthSsoRpcGrpc.getIssueChallengeMethod(),AuthSsoRpcGrpc.getConsumeChallengeMethod()))
                methods.put(method.getFullMethodName(),verification.rpcPolicy());
        }
        if(proofs!=null){methods.put(AuthSsoRpcGrpc.getWriteLoginProofMethod().getFullMethodName(),proofs.rpcPolicy(true));methods.put(AuthSsoRpcGrpc.getResolveLoginProofMethod().getFullMethodName(),proofs.rpcPolicy(false));}
        if(stage!=null)methods.put(AuthSsoRpcGrpc.getStageCodeIntentMethod().getFullMethodName(),stage.rpcPolicy());
        if(lookup!=null)methods.put(AuthSsoRpcGrpc.getLookupCodeIntentKeyMethod().getFullMethodName(),lookup.rpcPolicy());
        if(confirmation!=null)methods.put(AuthSsoRpcGrpc.getConfirmCodeIntentMethod().getFullMethodName(),confirmation.rpcPolicy());
        if(methods.isEmpty())throw new IllegalArgumentException("No SSO RPC methods enabled");policies=Map.copyOf(methods);
    }
    public static Optional<AuthSsoRpcAdapter> configured(VerificationRoutes verification,LoginProofRoutes proofs,CodeConfirmationResources confirmation){
        if(verification==null&&proofs==null&&confirmation==null)return Optional.empty();
        return Optional.of(new AuthSsoRpcAdapter(verification,proofs,confirmation==null?null:confirmation.rpcStage(),
            confirmation==null?null:confirmation.rpcLookup(),confirmation==null?null:confirmation.rpcConfirmation()));
    }
    static RpcMethodPolicy policy(String header,String writer,byte[] credential){return RpcMethodPolicy.purpose(header,Map.of(writer,List.of(new String(credential,StandardCharsets.US_ASCII))),12288,12288,Duration.ofSeconds(4));}
    public Map<String,RpcMethodPolicy> policies(){return policies;}
    @Override public ServerServiceDefinition bindService(){
        var service=ServerServiceDefinition.builder(AuthSsoRpcGrpc.SERVICE_NAME);
        if(verification!=null)service.addMethod(AuthSsoRpcGrpc.getEnrollMethod(),ServerCalls.asyncUnaryCall(this::enroll))
            .addMethod(AuthSsoRpcGrpc.getEnrollmentStatusMethod(),ServerCalls.asyncUnaryCall(this::enrollmentStatus))
            .addMethod(AuthSsoRpcGrpc.getIssueChallengeMethod(),ServerCalls.asyncUnaryCall(this::issueChallenge))
            .addMethod(AuthSsoRpcGrpc.getConsumeChallengeMethod(),ServerCalls.asyncUnaryCall(this::consumeChallenge));
        if(proofs!=null)service.addMethod(AuthSsoRpcGrpc.getWriteLoginProofMethod(),ServerCalls.asyncUnaryCall(this::writeLoginProof))
            .addMethod(AuthSsoRpcGrpc.getResolveLoginProofMethod(),ServerCalls.asyncUnaryCall(this::resolveLoginProof));
        if(stage!=null)service.addMethod(AuthSsoRpcGrpc.getStageCodeIntentMethod(),ServerCalls.asyncUnaryCall(this::stageCodeIntent));
        if(lookup!=null)service.addMethod(AuthSsoRpcGrpc.getLookupCodeIntentKeyMethod(),ServerCalls.asyncUnaryCall(this::lookupCodeIntentKey));
        if(confirmation!=null)service.addMethod(AuthSsoRpcGrpc.getConfirmCodeIntentMethod(),ServerCalls.asyncUnaryCall(this::confirmCodeIntent));
        return service.build();
    }
    public void enroll(AuthSsoEnrollRequest request,StreamObserver<AuthSsoEnrollmentReply> observer){invoke(observer,"sso-provider",Family.ENROLLMENT,()->
        AuthSsoEnrollmentReply.newBuilder().setEnrollment(AuthSsoWire.enrollment(verification.rpcEnroll(RpcPrincipal.requireWriter(),AuthSsoWire.enroll(request)))).build(),
        r->AuthSsoEnrollmentReply.newBuilder().setRejection(r).build());}
    public void enrollmentStatus(AuthSsoStatusRequest request,StreamObserver<AuthSsoEnrollmentReply> observer){invoke(observer,"sso-provider",Family.ENROLLMENT,()->{
        AuthSsoWire.require(request.hasBinding());return AuthSsoEnrollmentReply.newBuilder().setEnrollment(AuthSsoWire.enrollment(verification.rpcStatus(
            RpcPrincipal.requireWriter(),AuthSsoWire.uuid(request,"enrollment_id"),AuthSsoWire.flow(request.getBinding())))).build();
        },r->AuthSsoEnrollmentReply.newBuilder().setRejection(r).build());}
    public void issueChallenge(AuthSsoIssueRequest request,StreamObserver<AuthSsoChallengeReply> observer){invoke(observer,"sso-provider",Family.ENROLLMENT,()->
        AuthSsoChallengeReply.newBuilder().setChallenge(AuthSsoWire.challenge(verification.rpcIssue(RpcPrincipal.requireWriter(),AuthSsoWire.issue(request)))).build(),
        r->AuthSsoChallengeReply.newBuilder().setRejection(r).build());}
    public void consumeChallenge(AuthSsoConsumeRequest request,StreamObserver<AuthSsoReceiptReply> observer){invoke(observer,"sso-provider",Family.ENROLLMENT,()->
        AuthSsoReceiptReply.newBuilder().setReceipt(AuthSsoWire.receipt(verification.rpcConsume(RpcPrincipal.requireWriter(),AuthSsoWire.consume(request)))).build(),
        r->AuthSsoReceiptReply.newBuilder().setRejection(r).build());}
    public void writeLoginProof(AuthSsoProofWrite request,StreamObserver<AuthSsoWriteProofReply> observer){invoke(observer,proofs==null?null:proofs.rpcWriter(),Family.WRITE,()->
        AuthSsoWriteProofReply.newBuilder().setProof(AuthSsoWire.written(proofs.rpcWrite(RpcPrincipal.requireWriter(),()->AuthSsoWire.write(request)))).build(),
        r->AuthSsoWriteProofReply.newBuilder().setRejection(r).build());}
    public void resolveLoginProof(AuthSsoProofResolve request,StreamObserver<AuthSsoProofReply> observer){invoke(observer,proofs==null?null:proofs.rpcWriter(),Family.RESOLVE,()->
        AuthSsoProofReply.newBuilder().setProof(AuthSsoWire.snapshot(proofs.rpcResolve(RpcPrincipal.requireWriter(),()->AuthSsoWire.resolve(request)))).build(),
        r->AuthSsoProofReply.newBuilder().setRejection(r).build());}
    public void stageCodeIntent(AuthSsoProofWrite request,StreamObserver<AuthSsoIntentReply> observer){invoke(observer,stage==null?null:stage.rpcWriter(),Family.STAGE,()->
        AuthSsoIntentReply.newBuilder().setIntent(AuthSsoWire.intent(stage.rpcStage(RpcPrincipal.requireWriter(),()->AuthSsoWire.write(request)))).build(),
        r->AuthSsoIntentReply.newBuilder().setRejection(r).build());}
    public void lookupCodeIntentKey(AuthSsoLookupRequest request,StreamObserver<AuthSsoLookupReply> observer){invoke(observer,lookup==null?null:lookup.rpcWriter(),Family.LOOKUP,()->
        AuthSsoLookupReply.newBuilder().setSelected(AuthSsoSelectedKey.newBuilder().setCodeKeyId(lookup.rpcLookup(RpcPrincipal.requireWriter(),()->AuthSsoWire.lookup(request)).codeKeyId())).build(),
        r->AuthSsoLookupReply.newBuilder().setRejection(r).build());}
    public void confirmCodeIntent(AuthSsoProofResolve request,StreamObserver<AuthSsoProofReply> observer){invoke(observer,confirmation==null?null:confirmation.rpcWriter(),Family.CONFIRM,()->{
        var result=confirmation.rpcConfirm(RpcPrincipal.requireWriter(),()->AuthSsoWire.resolve(request));
        if(result.deniedCommitted())return AuthSsoProofReply.newBuilder().setRejection(AuthSsoRejection.newBuilder().setCode(AuthSsoRejectionCode.SSO_CONFLICT)).build();
        return AuthSsoProofReply.newBuilder().setProof(AuthSsoWire.snapshot(result.snapshot())).build();
        },r->AuthSsoProofReply.newBuilder().setRejection(r).build());}
    private static <T>void invoke(StreamObserver<T> observer,String writer,Family family,Supplier<T> action,Function<AuthSsoRejection,T> rejected){
        T result;
        try{
            if(writer==null||!writer.equals(RpcPrincipal.requireWriter()))throw Status.UNAUTHENTICATED.asRuntimeException();
            try(var budget=AuthSsoRpcBudget.begin()){AuthSsoRpcBudget.check();result=action.get();AuthSsoRpcBudget.check();}
        }catch(StatusRuntimeException transport){observer.onError(transport);return;}
        catch(RuntimeException failure){result=rejected.apply(rejection(failure,family));}
        if(Context.current().isCancelled()){observer.onError(Status.CANCELLED.asRuntimeException());return;}
        observer.onNext(result);observer.onCompleted();
    }
    private static AuthSsoRejection rejection(RuntimeException failure,Family family){
        var code=family==Family.ENROLLMENT?AuthSsoRejectionCode.SSO_VERIFICATION_INTERNAL_UNAVAILABLE:AuthSsoRejectionCode.SSO_UNAVAILABLE;
        if(failure instanceof Verification.Failure f)code=switch(f.error()){
            case BAD_INPUT->AuthSsoRejectionCode.SSO_BAD_INPUT;case BINDING->AuthSsoRejectionCode.SSO_UNAUTHORIZED;
            case CONFLICT->AuthSsoRejectionCode.SSO_CONFLICT;case RATE_LIMITED->AuthSsoRejectionCode.SSO_RATE_LIMITED;
            case UNAVAILABLE->AuthSsoRejectionCode.SSO_VERIFICATION_DOMAIN_UNAVAILABLE;
        };
        else if(failure instanceof LoginProof.Failure f)code=switch(f.error()){
            case BAD_INPUT->AuthSsoRejectionCode.SSO_BAD_INPUT;case UNAUTHORIZED->AuthSsoRejectionCode.SSO_UNAUTHORIZED;
            case CONFLICT->AuthSsoRejectionCode.SSO_CONFLICT;case EXPIRED->AuthSsoRejectionCode.SSO_EXPIRED;
            case MISSING->family==Family.RESOLVE?AuthSsoRejectionCode.SSO_PROOF_MISSING:family==Family.CONFIRM?AuthSsoRejectionCode.SSO_CONFIRMATION_MISSING:AuthSsoRejectionCode.SSO_UNAVAILABLE;
            case RATE_LIMITED->AuthSsoRejectionCode.SSO_RATE_LIMITED;case UNAVAILABLE->family==Family.ENROLLMENT?AuthSsoRejectionCode.SSO_VERIFICATION_INTERNAL_UNAVAILABLE:AuthSsoRejectionCode.SSO_UNAVAILABLE;
        };
        else if(failure instanceof CodeIntentKeyLookup.Failure f)code=switch(f.error()){
            case BAD_INPUT->AuthSsoRejectionCode.SSO_BAD_INPUT;case UNAUTHORIZED->AuthSsoRejectionCode.SSO_UNAUTHORIZED;
            case CONFLICT->AuthSsoRejectionCode.SSO_CONFLICT;case MISSING->AuthSsoRejectionCode.SSO_INTENT_MISSING;
            case RATE_LIMITED->AuthSsoRejectionCode.SSO_RATE_LIMITED;case UNAVAILABLE->AuthSsoRejectionCode.SSO_UNAVAILABLE;
        };
        var reply=AuthSsoRejection.newBuilder().setCode(code);if(code==AuthSsoRejectionCode.SSO_RATE_LIMITED)reply.setRetryAfterSeconds(60);return reply.build();
    }
    @Override public String toString(){return "AuthSsoRpcAdapter[redacted]";}
}
