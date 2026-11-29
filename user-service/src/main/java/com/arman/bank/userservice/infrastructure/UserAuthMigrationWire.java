package com.arman.bank.userservice.infrastructure;

import com.arman.bank.rpc.auth.v1.*;
import com.arman.bank.userservice.domain.LiveUserRevision;
import com.arman.bank.userservice.domain.MigrationPublicationEvidence;
import com.arman.bank.userservice.domain.MigrationBaseline;
import com.google.protobuf.Message;
import com.google.protobuf.Descriptors;
import java.util.*;

/** Service-owned mapping to User's canonical evidence maps, never JSON or protobuf hashes. */
final class UserAuthMigrationWire {
    private UserAuthMigrationWire() {}
    static MigrationDecisionRequest decisionRequest(MigrationBaseline.Value stage) {
        for(String key:List.of("migration_id","stage_operation_id","decision_command_id"))stage.id(key);
        MigrationBaseline.digest(stage.text("payload_hash"));
        return MigrationDecisionRequest.newBuilder().setMigrationId(stage.text("migration_id"))
            .setStageOperationId(stage.text("stage_operation_id")).setCommandId(stage.text("decision_command_id"))
            .setPayloadHash(stage.text("payload_hash")).build();
    }
    static MigrationEvidenceRequest evidenceRequest(MigrationBaseline.Value stage,MigrationBaseline.Value command) {
        var read=decisionRequest(stage);MigrationBaseline.tuple(command.fields());
        for(String key:List.of("migration_id","stage_operation_id","payload_hash"))echo(command.fields(),key,stage.fields());
        return MigrationEvidenceRequest.newBuilder().setMigrationId(read.getMigrationId()).setStageOperationId(read.getStageOperationId())
            .setCommandId(read.getCommandId()).setPayloadHash(read.getPayloadHash()).setDecisionId(command.text("decision_id")).build();
    }
    static Map<String,Object> decision(MigrationDecision value,MigrationBaseline.Value stage) {
        var fields=decode(value,List.of("decision_id","migration_id","stage_operation_id","payload_hash","state"),Set.of());
        for(String key:List.of("decision_id","migration_id","stage_operation_id"))MigrationBaseline.uuid(fields.get(key));
        MigrationBaseline.digest(fields.get("payload_hash"));
        for(String key:List.of("migration_id","stage_operation_id","payload_hash"))echo(fields,key,stage.fields());
        return Collections.unmodifiableMap(fields);
    }
    static MigrationPublicationEvidence evidence(MigrationEvidence value,MigrationBaseline.Value stage,MigrationBaseline.Value command) {
        var fields=decode(value,MigrationPublicationEvidence.FIELDS,Set.of());
        var evidence=new MigrationPublicationEvidence(fields);
        for(String key:List.of("migration_id","stage_operation_id","identity_id","email_digest","payload_hash"))echo(fields,key,stage.fields());
        echo(fields,"decision_id",command.fields());
        for(String key:List.of("email_contact_version","policy_version"))
            if(((Number)fields.get(key)).longValue()!=stage.number(key))throw bad();
        return evidence;
    }
    static MigrationMutationRequest mutation(String writer,Map<String,Object> input) {
        return (MigrationMutationRequest)encode(MigrationMutationRequest.newBuilder(),LiveUserRevision.suspensionRequest(writer,input),LiveUserRevision.SUSPEND);
    }
    static Map<String,Object> mutationResponse(Map<String,Object> request,MigrationMutationResult value) {
        return LiveUserRevision.suspensionResponse(request,decode(value,LiveUserRevision.RESPONSE,Set.of("binding")));
    }
    private static void echo(Map<String,Object> actual,String key,Map<String,Object> expected) {if(!Objects.equals(actual.get(key),expected.get(key)))throw bad();}
    private static LinkedHashMap<String,Object> decode(Message input,List<String> fields,Set<String> nullable) {
        var result=new LinkedHashMap<String,Object>();
        for(String key:fields) {
            var field=input.getDescriptorForType().findFieldByName(key);
            if(field==null)throw bad();
            if(!input.hasField(field)) {if(!nullable.contains(key))throw bad();result.put(key,null);continue;}
            Object value=input.getField(field);
            if(field.getJavaType()==Descriptors.FieldDescriptor.JavaType.MESSAGE) {
                value=switch(field.getMessageType().getName()) {
                    case "MigrationBinding"->decode((Message)value,LiveUserRevision.BINDING,Set.of());
                    default->throw bad();
                };
            } else if(field.getJavaType()==Descriptors.FieldDescriptor.JavaType.ENUM) {
                value=switch(((Descriptors.EnumValueDescriptor)value).getName()) {
                    case "PUBLICATION_AUTHORIZED"->"PUBLICATION_AUTHORIZED";
                    case "PUBLICATION_COMPLETED"->"COMPLETED";
                    case "MUTATION_NOT_MIG"->"NOT_MIG";
                    case "MUTATION_SUSPENDED"->"SUSPENDED";
                    case "BINDING_MIG"->"MIG";
                    default->throw bad();
                };
            }
            result.put(key,value);
        }
        return result;
    }
    private static Message encode(Message.Builder builder,Map<String,Object> input,List<String> fields) {
        LiveUserRevision.ordered(input,fields);
        for(String key:fields) {
            Object value=input.get(key);if(value==null)continue;
            var field=builder.getDescriptorForType().findFieldByName(key);if(field==null)throw bad();
            if(field.getJavaType()==Descriptors.FieldDescriptor.JavaType.MESSAGE) {
                var child=LiveUserRevision.object(value,false);
                value=switch(field.getMessageType().getName()) {
                    case "MigrationBaseline"->encode(com.arman.bank.rpc.auth.v1.MigrationBaseline.newBuilder(),child,LiveUserRevision.BASELINE);
                    case "MigrationBefore"->encode(MigrationBefore.newBuilder(),child,LiveUserRevision.USER);
                    case "MigrationAfter"->encode(MigrationAfter.newBuilder(),child,LiveUserRevision.AFTER);
                    default->throw bad();
                };
            } else if(field.getJavaType()==Descriptors.FieldDescriptor.JavaType.LONG)value=((Number)value).longValue();
            builder.setField(field,value);
        }
        return builder.build();
    }
    private static IllegalArgumentException bad() {return new IllegalArgumentException("Auth migration evidence rejected");}
}
