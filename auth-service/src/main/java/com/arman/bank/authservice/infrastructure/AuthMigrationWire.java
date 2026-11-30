package com.arman.bank.authservice.infrastructure;

import com.arman.bank.authservice.domain.LegacyMigrationFinalization;
import com.arman.bank.authservice.domain.LiveUserRevision;
import com.arman.bank.rpc.auth.v1.*;
import com.google.protobuf.Descriptors;
import com.google.protobuf.Message;
import java.util.*;

/** Explicit typed wire/domain translation. Maps exist only in the owner's canonical domain, never on the wire. */
public final class AuthMigrationWire {
    private AuthMigrationWire() {}
    static LegacyMigrationFinalization.DecisionQuery decisionQuery(MigrationDecisionRequest request) {
        var m=decode(request,LegacyMigrationFinalization.DECISION_QUERY,Set.of());
        return new LegacyMigrationFinalization.DecisionQuery(LegacyMigrationFinalization.uuid(m.get("migration_id")),
            LegacyMigrationFinalization.uuid(m.get("stage_operation_id")),LegacyMigrationFinalization.uuid(m.get("command_id")),(String)m.get("payload_hash"));
    }
    static LegacyMigrationFinalization.EvidenceQuery evidenceQuery(MigrationEvidenceRequest request) {
        var m=decode(request,LegacyMigrationFinalization.EVIDENCE_QUERY,Set.of());
        return new LegacyMigrationFinalization.EvidenceQuery(LegacyMigrationFinalization.uuid(m.get("migration_id")),
            LegacyMigrationFinalization.uuid(m.get("decision_id")),LegacyMigrationFinalization.uuid(m.get("stage_operation_id")),
            LegacyMigrationFinalization.uuid(m.get("command_id")),(String)m.get("payload_hash"));
    }
    public static MigrationDecision decision(LegacyMigrationFinalization.Decision result) {
        return (MigrationDecision)encode(MigrationDecision.newBuilder(),new LegacyMigrationFinalization.Decision(result.fields()).fields(),LegacyMigrationFinalization.DECISION);
    }
    public static LegacyMigrationFinalization.Decision decision(MigrationDecision result) {
        return new LegacyMigrationFinalization.Decision(decode(result,LegacyMigrationFinalization.DECISION,Set.of()));
    }
    public static MigrationEvidence evidence(LegacyMigrationFinalization.Evidence result) {
        return (MigrationEvidence)encode(MigrationEvidence.newBuilder(),new LegacyMigrationFinalization.Evidence(result.fields()).fields(),LegacyMigrationFinalization.EVIDENCE);
    }
    public static LegacyMigrationFinalization.Evidence evidence(MigrationEvidence result) {
        return new LegacyMigrationFinalization.Evidence(decode(result,LegacyMigrationFinalization.EVIDENCE,Set.of()));
    }
    public static Map<String,Object> mutation(String writer,MigrationMutationRequest request) {
        return LiveUserRevision.suspensionRequest(writer,decode(request,LiveUserRevision.SUSPEND,Set.of("baseline","before")));
    }
    public static MigrationMutationRequest mutation(String writer,Map<String,Object> request) {
        return (MigrationMutationRequest)encode(MigrationMutationRequest.newBuilder(),LiveUserRevision.suspensionRequest(writer,request),LiveUserRevision.SUSPEND);
    }
    public static MigrationMutationResult mutationResult(Map<String,Object> request,Map<String,Object> result) {
        return (MigrationMutationResult)encode(MigrationMutationResult.newBuilder(),LiveUserRevision.suspensionResponse(request,result),LiveUserRevision.RESPONSE);
    }
    public static Map<String,Object> mutationResult(Map<String,Object> request,MigrationMutationResult result) {
        return LiveUserRevision.suspensionResponse(request,decode(result,LiveUserRevision.RESPONSE,Set.of("binding")));
    }
    private static Map<String,Object> decode(Message input,List<String> fields,Set<String> nullable) {
        var result=new LinkedHashMap<String,Object>();
        for(String key:fields) {
            var field=input.getDescriptorForType().findFieldByName(key);
            if(field==null)throw bad();
            if(!input.hasField(field)) {
                if(!nullable.contains(key))throw bad();
                result.put(key,null);continue;
            }
            Object value=input.getField(field);
            if(field.getJavaType()==Descriptors.FieldDescriptor.JavaType.MESSAGE) {
                Message child=(Message)value;
                value=switch(field.getMessageType().getName()) {
                    case "MigrationBaseline" -> decode(child,LiveUserRevision.BASELINE,Set.of());
                    case "MigrationBefore" -> decode(child,LiveUserRevision.USER,Set.of("projection_revision","phone_contact_version","verification_epoch"));
                    case "MigrationAfter" -> decode(child,LiveUserRevision.AFTER,Set.of());
                    case "MigrationBinding" -> decode(child,LiveUserRevision.BINDING,Set.of());
                    default -> throw bad();
                };
            } else if(field.getJavaType()==Descriptors.FieldDescriptor.JavaType.ENUM) {
                value=switch(((Descriptors.EnumValueDescriptor)value).getName()) {
                    case "PUBLICATION_AUTHORIZED" -> "PUBLICATION_AUTHORIZED";
                    case "PUBLICATION_COMPLETED" -> "COMPLETED";
                    case "MUTATION_NOT_MIG" -> "NOT_MIG";
                    case "MUTATION_SUSPENDED" -> "SUSPENDED";
                    case "BINDING_MIG" -> "MIG";
                    default -> throw bad();
                };
            }
            result.put(key,value);
        }
        return result;
    }
    @SuppressWarnings("unchecked")
    private static Message encode(Message.Builder builder,Map<String,Object> values,List<String> fields) {
        if(values.size()!=fields.size()||!values.keySet().equals(new HashSet<>(fields)))throw bad();
        for(String key:fields) {
            Object value=values.get(key);if(value==null)continue;
            var field=builder.getDescriptorForType().findFieldByName(key);if(field==null)throw bad();
            if(field.getJavaType()==Descriptors.FieldDescriptor.JavaType.MESSAGE) {
                List<String> nested=switch(field.getMessageType().getName()) {
                    case "MigrationBaseline" -> LiveUserRevision.BASELINE;
                    case "MigrationBefore" -> LiveUserRevision.USER;
                    case "MigrationAfter" -> LiveUserRevision.AFTER;
                    case "MigrationBinding" -> LiveUserRevision.BINDING;
                    default -> throw bad();
                };
                value=encode(builder.newBuilderForField(field),(Map<String,Object>)value,nested);
            } else if(field.getJavaType()==Descriptors.FieldDescriptor.JavaType.ENUM) {
                String name=switch((String)value) {
                    case "PUBLICATION_AUTHORIZED" -> "PUBLICATION_AUTHORIZED";
                    case "COMPLETED" -> "PUBLICATION_COMPLETED";
                    case "NOT_MIG" -> "MUTATION_NOT_MIG";
                    case "SUSPENDED" -> "MUTATION_SUSPENDED";
                    case "MIG" -> "BINDING_MIG";
                    default -> throw bad();
                };
                value=field.getEnumType().findValueByName(name);if(value==null)throw bad();
            } else if(field.getJavaType()==Descriptors.FieldDescriptor.JavaType.LONG) value=((Number)value).longValue();
            builder.setField(field,value);
        }
        return builder.build();
    }
    private static LegacyMigrationFinalization.Failure bad(){return new LegacyMigrationFinalization.Failure(LegacyMigrationFinalization.Error.BAD_INPUT);}
}
