package com.arman.bank.authservice.infrastructure;

import com.arman.bank.authservice.application.AuthFailure;
import com.arman.bank.rpc.user.v1.*;
import com.arman.bank.runtime.rpc.*;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.Semaphore;

/** Reusable owner-scoped core User channel. Profile names are presentation, never recipient authority. */
final class GrpcUserCore implements AutoCloseable {
    private final RpcChannels channel;
    private final Semaphore registrationSlots=new Semaphore(16);
    private volatile boolean closed;
    GrpcUserCore(AuthOutboundSettings settings,RpcEndpoint target,String key){
        settings.coreKey(key);try{channel=RpcChannels.open(settings.transport,target);}catch(Exception unavailable){throw new IllegalArgumentException("User RPC initialization failed");}
    }
    /** Ordinary profile traffic only. Migration continues using the explicit singleton constructor. */
    static GrpcUserCore ordinary(AuthOutboundSettings settings,java.net.URI origin,String key){
        settings.coreKey(key);
        String balancing=settings.environment.getOrDefault("INTERNAL_RPC_BALANCING_ENABLED","false");
        if(!balancing.equals("true")) {
            if(!balancing.equals("false"))throw new IllegalArgumentException("Invalid RPC balancing selection");
            return new GrpcUserCore(settings,settings.user(origin),key);
        }
        try{return new GrpcUserCore(RpcChannels.openCore(settings.transport,settings.environment,"USER_GRPC_TARGET",UserRpcGrpc.SERVICE_NAME));}
        catch(Exception unavailable){throw new IllegalArgumentException("User RPC initialization failed");}
    }
    private GrpcUserCore(RpcChannels channel){this.channel=channel;}
    private UserRpcGrpc.UserRpcBlockingStub stub(UUID owner,Duration budget){
        if(closed||Thread.currentThread().isInterrupted())throw new IllegalStateException("User RPC unavailable");
        return RpcCalls.bounded(RpcCalls.withContext(UserRpcGrpc.newBlockingStub(channel.channel()),owner,null,null),budget);
    }
    void provision(UUID identity,String phone){
        if(!registrationSlots.tryAcquire())throw new AuthFailure(AuthFailure.Kind.UNAVAILABLE);
        try{
            var reply=stub(identity,Duration.ofSeconds(3)).registerPhone(PhoneRequest.newBuilder().setPhoneNumber(phone).build());
            if(reply.hasSuccess()&&reply.getSuccess().getSerializedSize()==0)return;
            if(reply.hasRejection()&&reply.getRejection().hasCode())switch(reply.getRejection().getCode()){
                case CONFLICT_REJECTED,REGISTRATION_PHONE_CONFLICT,MIGRATION_CONFLICT_REJECTED->throw new AuthFailure(AuthFailure.Kind.CONFLICT);
                default->{}
            }
            throw new AuthFailure(AuthFailure.Kind.UNAVAILABLE);
        }catch(AuthFailure failure){throw failure;}
        catch(RuntimeException failure){if(Status.fromThrowable(failure).getCode()==Status.Code.CANCELLED&&Thread.currentThread().isInterrupted())Thread.currentThread().interrupt();throw new AuthFailure(AuthFailure.Kind.UNAVAILABLE);}
        finally{registrationSlots.release();}
    }
    Profile profile(UUID owner,Duration budget){
        var reply=stub(owner,budget).getProfile(Empty.getDefaultInstance());
        if(!reply.hasProfile()){
            if(reply.hasRejection()&&reply.getRejection().hasCode())throw new Rejected(switch(reply.getRejection().getCode()){
                case CONFLICT_REJECTED,REGISTRATION_PHONE_CONFLICT,MIGRATION_CONFLICT_REJECTED->409;case MIGRATION_LOCKED_REJECTED->423;
                case LOOKUP_LIMIT_EXCEEDED,MIGRATION_LIMIT_REJECTED->429;default->503;});
            throw new IllegalStateException("User profile unavailable");
        }
        if(reply.getSerializedSize()>16384)throw new IllegalStateException("User profile unavailable");
        var profile=reply.getProfile();
        if(!profile.hasIdentityId()||!owner.toString().equalsIgnoreCase(profile.getIdentityId()))throw new IllegalStateException("User profile unavailable");
        return profile;
    }
    String displayName(UUID owner)throws InterruptedException{
        if(owner==null||closed)return null;if(Thread.currentThread().isInterrupted())throw new InterruptedException();
        try{var result=profile(owner,Duration.ofSeconds(3));return !closed&&result.hasDisplayName()?LoginEmail.name(result.getDisplayName()):null;}
        catch(RuntimeException unavailable){if(Thread.currentThread().isInterrupted()){Thread.currentThread().interrupt();throw new InterruptedException();}return null;}
    }
    @Override public void close(){closed=true;channel.close();}
    static final class Rejected extends RuntimeException {final int status;Rejected(int status){super("User profile rejected");this.status=status;}}
    @Override public String toString(){return "GrpcUserCore[redacted]";}
}
