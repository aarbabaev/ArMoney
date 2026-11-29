package com.arman.bank.userservice.infrastructure;

import com.arman.bank.rpc.user.bridges.v1.*;
import com.arman.bank.runtime.rpc.RpcPrincipal;
import com.arman.bank.userservice.application.*;
import com.arman.bank.userservice.domain.*;
import io.grpc.Context;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.StreamObserver;
import java.util.*;
import java.util.function.*;
import java.util.concurrent.TimeUnit;

/** Purpose credentials authorize protocol writers, never ordinary profile access. */
final class UserBridgeRpcAdapters {
    private UserBridgeRpcAdapters() {}
    static final class Projection extends UserVerificationRpcGrpc.UserVerificationRpcImplBase {
        private final VerificationProjectionStore store; private final UserBridgeAdmission gate;
        Projection(VerificationProjectionStore store,UserBridgeAdmission gate) {this.store=Objects.requireNonNull(store);this.gate=gate;}
        @Override public void projectVerification(ProjectionCommand request,StreamObserver<ProjectionReply> observer) {
            long started=ingressStarted();
            invoke(observer,gate,429,() -> {
                String writer=RpcPrincipal.requireWriter();
                if(!store.admit(writer)) throw new VerificationProjectionStore.Rejected(429);
                return ProjectionReply.newBuilder().setSuccess(UserBridgeWire.projectionAck(
                    store.commit(writer,UserBridgeWire.projection(request),started))).build();
            },failure -> projectionFailure(failure), rejection -> ProjectionReply.newBuilder().setRejection(rejection).build());
        }
    }
    static final class Migration extends UserMigrationRpcGrpc.UserMigrationRpcImplBase {
        private final MigrationBaselineStore store; private final UserBridgeAdmission gate;
        Migration(MigrationBaselineStore store,UserBridgeAdmission gate) {this.store=Objects.requireNonNull(store);this.gate=gate;}
        @Override public void stage(StageCommand request,StreamObserver<StageReply> observer) {
            invoke(observer,gate,429,() -> StageReply.newBuilder().setSuccess(UserBridgeWire.stageAck(
                store.stage(RpcPrincipal.requireWriter(),MigrationBaseline.stage(UserBridgeWire.fields(request))))).build(),
                UserBridgeRpcAdapters::migrationFailure,rejection -> StageReply.newBuilder().setRejection(rejection).build());
        }
        @Override public void publish(PublicationCommand request,StreamObserver<PublicationReply> observer) { publication(request,observer,true); }
        @Override public void getPublicationResult(PublicationCommand request,StreamObserver<PublicationReply> observer) { publication(request,observer,false); }
        private void publication(PublicationCommand request,StreamObserver<PublicationReply> observer,boolean publish) {
            invoke(observer,gate,429,() -> {
                String writer=RpcPrincipal.requireWriter();var command=MigrationBaseline.tuple(UserBridgeWire.fields(request));
                return PublicationReply.newBuilder().setSuccess(UserBridgeWire.publicationAck(publish?store.publish(writer,command):store.result(writer,command))).build();
            },UserBridgeRpcAdapters::migrationFailure,rejection -> PublicationReply.newBuilder().setRejection(rejection).build());
        }
        @Override public void resolve(PublicationCommand request,StreamObserver<ResolveReply> observer) {
            invoke(observer,gate,429,() -> ResolveReply.newBuilder().setSuccess(UserBridgeWire.resolveResult(
                store.resolve(RpcPrincipal.requireWriter(),MigrationBaseline.tuple(UserBridgeWire.fields(request))))).build(),
                UserBridgeRpcAdapters::migrationFailure,rejection -> ResolveReply.newBuilder().setRejection(rejection).build());
        }
    }
    static final class Current extends UserCurrentRpcGrpc.UserCurrentRpcImplBase {
        private final LiveUserCurrentStore store;private final UserBridgeAdmission gate;
        Current(LiveUserCurrentStore store,UserBridgeAdmission gate) {this.store=Objects.requireNonNull(store);this.gate=gate;}
        @Override public void getCurrentUserRevision(CurrentCommand request,StreamObserver<CurrentReply> observer) {
            long started=ingressStarted();
            invoke(observer,gate,503,() -> {
                String writer=RpcPrincipal.requireWriter();var command=LiveUserRevision.currentRequest(writer,UserBridgeWire.fields(request));
                var reply=CurrentReply.newBuilder().setSuccess(UserBridgeWire.currentResult(store.current(writer,command))).build();
                HttpUserMutationSuspension.remaining(started);return reply;
            },UserBridgeRpcAdapters::currentFailure,rejection -> CurrentReply.newBuilder().setRejection(rejection).build());
        }
    }
    private static BridgeRejection reject(BridgeRejectionCode code) {
        var value=BridgeRejection.newBuilder().setCode(code);
        if(code==BridgeRejectionCode.CAPACITY||code==BridgeRejectionCode.MIGRATION_CAPACITY)value.setRetryAfterSeconds(60);
        return value.build();
    }
    /** Preserve the authenticated transport/caller deadline through the store's original-clock seam. */
    private static long ingressStarted() {
        long now=System.nanoTime();
        var deadline=Context.current().getDeadline();
        if(deadline==null)return now;
        long remaining=Math.max(0L,Math.min(4_000_000_000L,deadline.timeRemaining(TimeUnit.NANOSECONDS)));
        return now-(4_000_000_000L-remaining);
    }
    private static BridgeRejection projectionFailure(RuntimeException failure) {
        int status=failure instanceof Capacity value?value.status:failure instanceof VerificationProjectionStore.Rejected value?value.status():failure instanceof IllegalArgumentException?400:503;
        return reject(switch(status){case 400->BridgeRejectionCode.MALFORMED;case 401->BridgeRejectionCode.PROJECTION_CREDENTIAL_REJECTED;
            case 409->BridgeRejectionCode.CONFLICT;case 410->BridgeRejectionCode.EXPIRED_OPERATION;case 429->BridgeRejectionCode.CAPACITY;default->BridgeRejectionCode.UNAVAILABLE;});
    }
    private static BridgeRejection migrationFailure(RuntimeException failure) {
        if(failure instanceof IllegalArgumentException||failure instanceof ArithmeticException)return reject(BridgeRejectionCode.MALFORMED);
        int status=failure instanceof Capacity value?value.status:failure instanceof MigrationBaselineStore.Rejected value?value.status():503;
        return reject(switch(status){case 400->BridgeRejectionCode.REJECTED;case 401->BridgeRejectionCode.CREDENTIAL_REJECTED;
            case 409->BridgeRejectionCode.MIGRATION_CONFLICT;case 423->BridgeRejectionCode.LOCKED;case 429->BridgeRejectionCode.MIGRATION_CAPACITY;default->BridgeRejectionCode.UNAVAILABLE;});
    }
    private static BridgeRejection currentFailure(RuntimeException failure) {
        int status=failure instanceof Capacity value?value.status:failure instanceof LiveUserCurrentStore.Rejected value?value.status():failure instanceof IllegalArgumentException||failure instanceof ArithmeticException?400:503;
        return reject(switch(status){case 400->BridgeRejectionCode.REJECTED;case 401->BridgeRejectionCode.CREDENTIAL_REJECTED;case 409->BridgeRejectionCode.CONFLICT;default->BridgeRejectionCode.UNAVAILABLE;});
    }
    private static <T> void invoke(StreamObserver<T> observer,UserBridgeAdmission gate,int capacityStatus,Supplier<T> operation,
            Function<RuntimeException,BridgeRejection> errors,Function<BridgeRejection,T> rejected) {
        boolean acquired=false;T response;
        try {
            RpcPrincipal.requireWriter(); // Authentication precedes admission or parsing.
            if(Context.current().isCancelled())throw Status.CANCELLED.asRuntimeException();
            if(Context.current().getDeadline()!=null&&Context.current().getDeadline().isExpired())throw Status.DEADLINE_EXCEEDED.asRuntimeException();
            acquired=gate.acquire();
            if(!acquired||!gate.admit()) {
                throw new Capacity(capacityStatus);
            }
            response=operation.get();
        } catch(StatusRuntimeException invalid) {observer.onError(invalid);return;}
        catch(RuntimeException failure) {response=rejected.apply(errors.apply(failure));}
        finally {if(acquired)gate.release();}
        observer.onNext(response);observer.onCompleted();
    }
    private static final class Capacity extends RuntimeException {
        private final int status;
        Capacity(int status) { this.status=status; }
    }
}
