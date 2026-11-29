package com.arman.bank.userservice.infrastructure;

import com.arman.bank.runtime.rpc.*;
import com.arman.bank.rpc.auth.v1.AuthMigrationRpcGrpc;
import com.arman.bank.userservice.application.*;
import com.arman.bank.userservice.domain.MigrationBaseline;
import com.arman.bank.userservice.domain.MigrationPublicationEvidence;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/** Single configured Auth primary; failed dispatch is never retried or sent over HTTP. */
public final class GrpcPrimaryMigrationDecisionClient implements MigrationDecisionPort,MigrationPublicationEvidencePort,AutoCloseable {
    private final RpcChannels channel;private final Semaphore slots=new Semaphore(8);private volatile boolean closed;
    public GrpcPrimaryMigrationDecisionClient(MigrationBaselineConfiguration configuration,Map<String,String> environment) throws java.io.IOException {
        if(!configuration.enabled())throw new IllegalArgumentException("Migration disabled");
        var policy=RpcClientMethodPolicy.purpose("x-armoney-migration-decision-key",configuration.decisionKey(),12288,12288,Duration.ofSeconds(3));
        channel=RpcChannels.openPurpose(RpcConfiguration.fromPurpose(environment),UserAuthRpcTarget.require(environment,configuration.authPrimary()),Map.of(
            AuthMigrationRpcGrpc.getGetDecisionMethod().getFullMethodName(),policy,
            AuthMigrationRpcGrpc.getGetPublicationEvidenceMethod().getFullMethodName(),policy));
    }
    @Override public Map<String,Object> decision(MigrationBaseline.Value stage) {return decision(stage,UserAuthRpcBudget.originalStarted());}
    @Override public Map<String,Object> decision(MigrationBaseline.Value stage,long started) {
        if(closed||!slots.tryAcquire())throw unavailable();
        try {
            var request=UserAuthMigrationWire.decisionRequest(stage);
            var response=stub(started).getDecision(request);
            UserAuthRpcBudget.remaining(started,3_000_000_000L);
            if(!response.hasDecision())throw unavailable();
            return UserAuthMigrationWire.decision(response.getDecision(),stage);
        } catch(RuntimeException failure) {throw unavailable();} finally {slots.release();}
    }
    @Override public MigrationPublicationEvidence evidence(MigrationBaseline.Value stage,MigrationBaseline.Value command) {return evidence(stage,command,UserAuthRpcBudget.originalStarted());}
    @Override public MigrationPublicationEvidence evidence(MigrationBaseline.Value stage,MigrationBaseline.Value command,long started) {
        if(closed||!slots.tryAcquire())throw unavailable();
        try {
            var response=stub(started).getPublicationEvidence(UserAuthMigrationWire.evidenceRequest(stage,command));
            UserAuthRpcBudget.remaining(started,3_000_000_000L);
            if(!response.hasEvidence())throw unavailable();
            return UserAuthMigrationWire.evidence(response.getEvidence(),stage,command);
        } catch(RuntimeException failure) {throw unavailable();} finally {slots.release();}
    }
    private AuthMigrationRpcGrpc.AuthMigrationRpcBlockingStub stub(long started) {
        return AuthMigrationRpcGrpc.newBlockingStub(channel.channel()).withDeadlineAfter(UserAuthRpcBudget.remaining(started,3_000_000_000L),TimeUnit.NANOSECONDS);
    }
    private static MigrationBaselineStore.Rejected unavailable() {return new MigrationBaselineStore.Rejected(503);}
    @Override public void close() {closed=true;channel.close();}
    @Override public String toString() {return "GrpcPrimaryMigrationDecisionClient[credentials=redacted]";}
}
