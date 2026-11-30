package com.arman.bank.userservice.infrastructure;

import com.arman.bank.runtime.rpc.*;
import com.arman.bank.rpc.auth.v1.AuthMigrationRpcGrpc;
import com.arman.bank.userservice.application.*;
import com.arman.bank.userservice.domain.LiveUserRevision;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/** Replays only the original caller operation; uncertain Auth mutation remains unavailable. */
public final class GrpcUserMutationSuspension implements UserMutationSuspensionPort,AutoCloseable {
    private final RpcChannels channel;private final String writer;private final Semaphore slots=new Semaphore(16);private volatile boolean closed;
    public GrpcUserMutationSuspension(LiveUserRevisionConfiguration configuration,Map<String,String> environment) throws java.io.IOException {
        if(!configuration.enabled())throw new IllegalArgumentException("Live User disabled");writer=configuration.mutationWriter();
        var policy=RpcClientMethodPolicy.purpose("x-armoney-migration-user-mutation-key",configuration.mutationKey(),4096,4096,Duration.ofSeconds(4));
        channel=RpcChannels.openPurpose(RpcConfiguration.fromPurpose(environment),UserAuthRpcTarget.require(environment,configuration.authOrigin()),
            Map.of(AuthMigrationRpcGrpc.getSuspendUserMutationMethod().getFullMethodName(),policy));
    }
    @Override public Map<String,Object> suspend(String suppliedWriter,Map<String,Object> input,long started) {
        if(closed||!writer.equals(suppliedWriter)||!slots.tryAcquire())throw unavailable();
        try {
            var request=LiveUserRevision.suspensionRequest(writer,input);
            var response=AuthMigrationRpcGrpc.newBlockingStub(channel.channel())
                .withDeadlineAfter(UserAuthRpcBudget.remaining(started,4_000_000_000L),TimeUnit.NANOSECONDS)
                .suspendUserMutation(UserAuthMigrationWire.mutation(writer,request));
            UserAuthRpcBudget.remaining(started,4_000_000_000L);
            if(!response.hasMutation())throw unavailable();
            return UserAuthMigrationWire.mutationResponse(request,response.getMutation());
        } catch(RuntimeException failure) {throw unavailable();} finally {slots.release();}
    }
    private static LiveUserCurrentStore.Rejected unavailable() {return new LiveUserCurrentStore.Rejected(503);}
    @Override public void close() {closed=true;channel.close();}
    @Override public String toString() {return "GrpcUserMutationSuspension[credentials=redacted]";}
}
