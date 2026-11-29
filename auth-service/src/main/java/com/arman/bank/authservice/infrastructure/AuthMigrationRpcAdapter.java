package com.arman.bank.authservice.infrastructure;

import com.arman.bank.authservice.domain.LegacyMigrationFinalization;
import com.arman.bank.authservice.domain.LoginProof;
import com.arman.bank.rpc.auth.v1.*;
import com.arman.bank.runtime.rpc.RpcMethodPolicy;
import com.arman.bank.runtime.rpc.RpcPrincipal;
import io.grpc.*;
import io.grpc.stub.ServerCalls;
import io.grpc.stub.StreamObserver;
import java.time.Duration;
import java.util.*;
import java.util.function.*;

/** Optional purpose-authenticated adapters over the same HTTP-owned admission and request scopes. */
public final class AuthMigrationRpcAdapter implements BindableService {
    private final LegacyMigrationFinalizationRoutes decisions;
    private final MigrationUserMutationRoutes mutations;
    private final String decisionWriter,mutationWriter;
    private final Map<String,RpcMethodPolicy> policies;
    public AuthMigrationRpcAdapter(LegacyMigrationFinalizationRoutes decisions,String decisionWriter,String decisionKey,
            MigrationUserMutationRoutes mutations,String mutationWriter,String mutationKey){
        this.decisions=Objects.requireNonNull(decisions);
        if(!decisions.enabled())throw new IllegalArgumentException("Migration RPC disabled");
        this.decisionWriter=Objects.requireNonNull(decisionWriter);this.mutations=mutations;this.mutationWriter=mutationWriter;
        var methods=new LinkedHashMap<String,RpcMethodPolicy>();
        var reads=RpcMethodPolicy.purpose("x-armoney-migration-decision-key",Map.of(decisionWriter,List.of(decisionKey)),12288,12288,Duration.ofSeconds(4));
        methods.put(AuthMigrationRpcGrpc.getGetDecisionMethod().getFullMethodName(),reads);
        methods.put(AuthMigrationRpcGrpc.getGetPublicationEvidenceMethod().getFullMethodName(),reads);
        if(mutations!=null){
            if(!mutations.enabled())throw new IllegalArgumentException("Mutation RPC disabled");
            methods.put(AuthMigrationRpcGrpc.getSuspendUserMutationMethod().getFullMethodName(),RpcMethodPolicy.purpose(
                "x-armoney-migration-user-mutation-key",Map.of(mutationWriter,List.of(mutationKey)),4096,4096,Duration.ofSeconds(4)));
        }else if(mutationWriter!=null||mutationKey!=null)throw new IllegalArgumentException("Unexpected mutation RPC settings");
        policies=Map.copyOf(methods);
    }
    public static AuthMigrationRpcAdapter configured(LegacyMigrationFinalizationRoutes decisions,LegacyMigrationConfiguration configuration,
            MigrationUserMutationRoutes mutations,MigrationUserRevisionConfiguration revision){
        if(!configuration.enabled||!Objects.requireNonNull(revision).enabled()&&mutations!=null)
            throw new IllegalArgumentException("Migration RPC dependencies unavailable");
        return new AuthMigrationRpcAdapter(decisions,configuration.actor,configuration.decisionKey,mutations,
            mutations==null?null:revision.mutationWriter(),mutations==null?null:revision.mutationKey());
    }
    public Map<String,RpcMethodPolicy> policies(){return policies;}
    @Override public ServerServiceDefinition bindService(){
        var builder=ServerServiceDefinition.builder(AuthMigrationRpcGrpc.SERVICE_NAME)
            .addMethod(AuthMigrationRpcGrpc.getGetDecisionMethod(),ServerCalls.asyncUnaryCall(this::getDecision))
            .addMethod(AuthMigrationRpcGrpc.getGetPublicationEvidenceMethod(),ServerCalls.asyncUnaryCall(this::getPublicationEvidence));
        if(mutations!=null)builder.addMethod(AuthMigrationRpcGrpc.getSuspendUserMutationMethod(),ServerCalls.asyncUnaryCall(this::suspendUserMutation));
        return builder.build();
    }
    public void getDecision(MigrationDecisionRequest request,StreamObserver<MigrationDecisionReply> observer){
        invoke(observer,decisionWriter,true,()->{
            var result=decisions.rpcDecision(()->AuthMigrationWire.decisionQuery(request));
            try{return MigrationDecisionReply.newBuilder().setDecision(AuthMigrationWire.decision(result)).build();}
            catch(RuntimeException invalid){throw new LegacyMigrationFinalization.Failure(LegacyMigrationFinalization.Error.UNAVAILABLE);}
        },r->MigrationDecisionReply.newBuilder().setRejection(r).build());
    }
    public void getPublicationEvidence(MigrationEvidenceRequest request,StreamObserver<MigrationEvidenceReply> observer){
        invoke(observer,decisionWriter,true,()->{
            var result=decisions.rpcEvidence(()->AuthMigrationWire.evidenceQuery(request));
            try{return MigrationEvidenceReply.newBuilder().setEvidence(AuthMigrationWire.evidence(result)).build();}
            catch(RuntimeException invalid){throw new LegacyMigrationFinalization.Failure(LegacyMigrationFinalization.Error.UNAVAILABLE);}
        },r->MigrationEvidenceReply.newBuilder().setRejection(r).build());
    }
    public void suspendUserMutation(MigrationMutationRequest request,StreamObserver<MigrationMutationReply> observer){
        long started=System.nanoTime();
        invoke(observer,mutationWriter,false,()->{
            if(mutations==null)throw Status.UNIMPLEMENTED.asRuntimeException();
            var input=new java.util.concurrent.atomic.AtomicReference<Map<String,Object>>();
            var result=mutations.suspendRpc(RpcPrincipal.requireWriter(),()->{
                var decoded=AuthMigrationWire.mutation(RpcPrincipal.requireWriter(),request);input.set(decoded);return decoded;
            },started);
            try{return MigrationMutationReply.newBuilder().setMutation(AuthMigrationWire.mutationResult(input.get(),result)).build();}
            catch(RuntimeException invalid){throw new PostgresMigrationUserMutationStore.Rejected(503);}
        },r->MigrationMutationReply.newBuilder().setRejection(r).build());
    }
    private static <T>void invoke(StreamObserver<T> observer,String writer,boolean read,Supplier<T> action,Function<MigrationRejection,T> rejected){
        if(Context.current().isCancelled()){observer.onError(Status.CANCELLED.asRuntimeException());return;}
        final T result;
        try{
            if(!Objects.equals(writer,RpcPrincipal.requireWriter()))throw Status.UNAUTHENTICATED.asRuntimeException();
            result=action.get();
        }catch(StatusRuntimeException transport){observer.onError(transport);return;}
        catch(RuntimeException failure){
            if(Context.current().isCancelled()){observer.onError(Status.CANCELLED.asRuntimeException());return;}
            observer.onNext(rejected.apply(rejection(failure,read)));observer.onCompleted();return;
        }
        if(Context.current().isCancelled()){observer.onError(Status.CANCELLED.asRuntimeException());return;}
        observer.onNext(result);observer.onCompleted();
    }
    private static MigrationRejection rejection(RuntimeException failure,boolean read){
        MigrationRejectionCode code=MigrationRejectionCode.MIGRATION_UNAVAILABLE;
        if(failure instanceof LegacyMigrationFinalization.Failure f)code=switch(f.error()){
            case BAD_INPUT->MigrationRejectionCode.MIGRATION_BAD_INPUT;case UNAUTHORIZED->MigrationRejectionCode.MIGRATION_UNAUTHORIZED;
            case CONFLICT->MigrationRejectionCode.MIGRATION_CONFLICT;case RATE_LIMITED->MigrationRejectionCode.MIGRATION_RATE_LIMITED;
            case UNAVAILABLE->MigrationRejectionCode.MIGRATION_UNAVAILABLE;
        };
        else if(failure instanceof PostgresMigrationUserMutationStore.Rejected f)code=switch(f.status()){
            case 400->MigrationRejectionCode.MIGRATION_BAD_INPUT;case 401->MigrationRejectionCode.MIGRATION_UNAUTHORIZED;
            case 409->MigrationRejectionCode.MIGRATION_CONFLICT;case 429->MigrationRejectionCode.MIGRATION_RATE_LIMITED;
            default->MigrationRejectionCode.MIGRATION_UNAVAILABLE;
        };
        else if(failure instanceof LoginProof.Failure f)code=f.error()==LoginProof.Error.RATE_LIMITED?MigrationRejectionCode.MIGRATION_RATE_LIMITED:
            f.error()==LoginProof.Error.BAD_INPUT?MigrationRejectionCode.MIGRATION_BAD_INPUT:MigrationRejectionCode.MIGRATION_UNAVAILABLE;
        var reply=MigrationRejection.newBuilder().setCode(code);
        if(read&&code==MigrationRejectionCode.MIGRATION_RATE_LIMITED)reply.setRetryAfterSeconds(60);
        return reply.build();
    }
    @Override public String toString(){return "AuthMigrationRpcAdapter[redacted]";}
}
