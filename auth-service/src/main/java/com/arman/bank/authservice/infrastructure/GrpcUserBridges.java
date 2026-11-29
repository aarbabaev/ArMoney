package com.arman.bank.authservice.infrastructure;

import com.arman.bank.authservice.domain.LegacyMigrationOtp;
import com.arman.bank.authservice.domain.LiveUserRevision;
import com.arman.bank.rpc.user.bridges.v1.*;
import com.arman.bank.runtime.rpc.*;
import com.google.protobuf.Message;
import com.google.protobuf.Descriptors;
import java.net.URI;
import java.time.Duration;
import java.util.*;

/** Fixed purpose channel. Canonical domain values/hashes are translated, never protobuf bytes hashed. */
final class GrpcUserBridges implements AutoCloseable {
    private final RpcChannels channel;
    private volatile boolean closed;
    private GrpcUserBridges(AuthOutboundSettings settings,RpcEndpoint endpoint,Map<String,RpcClientMethodPolicy> methods){
        try{channel=RpcChannels.openPurpose(settings.transport,endpoint,methods);}catch(Exception unavailable){throw new IllegalArgumentException("User purpose RPC initialization failed");}
    }
    static GrpcUserBridges projection(AuthOutboundSettings settings,URI origin,String credential){return new GrpcUserBridges(settings,settings.user(origin),Map.of(
        UserVerificationRpcGrpc.getProjectVerificationMethod().getFullMethodName(),policy("x-armoney-verification-projection-key",credential,12288)));}
    static GrpcUserBridges stage(AuthOutboundSettings settings,URI origin,String credential){return new GrpcUserBridges(settings,settings.primary(origin),Map.of(
        UserMigrationRpcGrpc.getStageMethod().getFullMethodName(),policy("x-armoney-migration-stage-key",credential,12288)));}
    static GrpcUserBridges publication(AuthOutboundSettings settings,URI origin,String credential){
        var methods=new HashMap<String,RpcClientMethodPolicy>();var policy=policy("x-armoney-migration-publication-key",credential,12288);
        for(var method:List.of(UserMigrationRpcGrpc.getPublishMethod(),UserMigrationRpcGrpc.getGetPublicationResultMethod()))methods.put(method.getFullMethodName(),policy);
        methods.put(UserMigrationRpcGrpc.getResolveMethod().getFullMethodName(),RpcClientMethodPolicy.purpose("x-armoney-migration-publication-key",credential,12288,4096,Duration.ofSeconds(4)));
        return new GrpcUserBridges(settings,settings.primary(origin),methods);
    }
    static GrpcUserBridges current(AuthOutboundSettings settings,URI origin,String credential){return new GrpcUserBridges(settings,settings.primary(origin),Map.of(
        UserCurrentRpcGrpc.getGetCurrentUserRevisionMethod().getFullMethodName(),policy("x-armoney-migration-user-current-key",credential,4096)));}
    private static RpcClientMethodPolicy policy(String header,String key,int bytes){return RpcClientMethodPolicy.purpose(header,key,bytes,bytes,Duration.ofSeconds(4));}
    private void check(){if(closed||Thread.currentThread().isInterrupted())throw new IllegalStateException("User purpose RPC unavailable");}
    ProjectionReply project(ProjectionCommand command,Duration budget){check();return RpcCalls.boundedPurpose(UserVerificationRpcGrpc.newBlockingStub(channel.channel()),budget).projectVerification(command);}
    Map<String,Object> stage(Map<String,Object> input,Duration budget){
        check();var command=(StageCommand)encode(StageCommand.newBuilder(),input,LegacyMigrationOtp.REQUEST);
        var reply=RpcCalls.boundedPurpose(UserMigrationRpcGrpc.newBlockingStub(channel.channel()),budget).stage(command);
        if(!reply.hasSuccess())throw rejected(reply.hasRejection()?reply.getRejection():null);
        return decode(reply.getSuccess(),LegacyMigrationOtp.ACK,Set.of("projection_revision","phone_contact_version","verification_epoch"));
    }
    Map<String,Object> publication(String operation,Map<String,Object> input,Duration budget){
        check();var command=(PublicationCommand)encode(PublicationCommand.newBuilder(),input,List.of("migration_id","decision_id","stage_operation_id","command_id","payload_hash"));
        var stub=RpcCalls.boundedPurpose(UserMigrationRpcGrpc.newBlockingStub(channel.channel()),budget);
        if(operation.equals("user-resolve")){
            var reply=stub.resolve(command);if(!reply.hasSuccess())throw rejected(reply.hasRejection()?reply.getRejection():null);
            return decode(reply.getSuccess(),List.of("migration_id","decision_id","state"),Set.of());
        }
        var reply=switch(operation){case "user-publish"->stub.publish(command);case "user-publication-result"->stub.getPublicationResult(command);default->throw new IllegalArgumentException("Unknown User publication operation");};
        if(!reply.hasSuccess())throw rejected(reply.hasRejection()?reply.getRejection():null);
        return decode(reply.getSuccess(),PostgresMigrationFinalAckStore.FINAL,Set.of());
    }
    Map<String,Object> current(Map<String,Object> input,Duration budget){
        check();var command=(CurrentCommand)encode(CurrentCommand.newBuilder(),input,LiveUserRevision.CURRENT);
        var reply=RpcCalls.boundedPurpose(UserCurrentRpcGrpc.newBlockingStub(channel.channel()),budget).getCurrentUserRevision(command);
        if(!reply.hasSuccess())throw new IllegalStateException("User current unavailable");
        return decode(reply.getSuccess(),LiveUserRevision.CURRENT_RESPONSE,Set.of());
    }
    static final class Rejected extends RuntimeException {final int status;Rejected(int status){super("User purpose RPC rejected");this.status=status;}}
    private static Rejected rejected(BridgeRejection value){
        if(value==null||!value.hasCode())return new Rejected(503);
        return new Rejected(switch(value.getCode()){
            case MALFORMED,REJECTED->400;case PROJECTION_CREDENTIAL_REJECTED,CREDENTIAL_REJECTED->401;
            case CONFLICT,MIGRATION_CONFLICT->409;case EXPIRED_OPERATION->410;case LOCKED->423;case CAPACITY,MIGRATION_CAPACITY->429;default->503;
        });
    }
    static Map<String,Object> decode(Message value,List<String> fields,Set<String> nullable){
        var result=new LinkedHashMap<String,Object>();
        for(String name:fields){var field=value.getDescriptorForType().findFieldByName(name);if(field==null)throw invalid();
            if(!value.hasField(field)){if(!nullable.contains(name))throw invalid();result.put(name,null);continue;}
            Object item=value.getField(field);
            if(field.getJavaType()==Descriptors.FieldDescriptor.JavaType.MESSAGE)item=decode((Message)item,LiveUserRevision.USER,Set.of("projection_revision","phone_contact_version","verification_epoch"));
            else if(field.getJavaType()==Descriptors.FieldDescriptor.JavaType.ENUM)item=switch(((Descriptors.EnumValueDescriptor)item).getName()){
                case "CURRENT"->"CURRENT";case "ABORTED"->"ABORTED";case "RELEASED_AFTER_COMPLETION"->"RELEASED_AFTER_COMPLETION";default->throw invalid();};
            result.put(name,item);
        }return result;
    }
    static Message encode(Message.Builder builder,Map<String,Object> values,List<String> fields){
        if(values.size()!=fields.size()||!values.keySet().equals(new HashSet<>(fields)))throw invalid();
        for(String name:fields){Object item=values.get(name);if(item==null)continue;var field=builder.getDescriptorForType().findFieldByName(name);if(field==null)throw invalid();
            if(field.getJavaType()==Descriptors.FieldDescriptor.JavaType.LONG)item=((Number)item).longValue();
            else if(field.getJavaType()==Descriptors.FieldDescriptor.JavaType.INT)item=((Number)item).intValue();
            builder.setField(field,item);
        }return builder.build();
    }
    private static IllegalStateException invalid(){return new IllegalStateException("User RPC reply invalid");}
    @Override public void close(){closed=true;channel.close();}
    @Override public String toString(){return "GrpcUserBridges[redacted]";}
}
