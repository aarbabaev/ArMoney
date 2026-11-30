package com.arman.bank.userservice.infrastructure;

import com.arman.bank.rpc.user.bridges.v1.*;
import com.arman.bank.userservice.domain.*;
import java.util.*;

/** Explicit wire/domain translation. Existing canonical domain hashes remain authoritative. */
final class UserBridgeWire {
 private UserBridgeWire() {}
 private static void required(boolean present) { if (!present) throw new IllegalArgumentException("Bridge field required"); }
 static Map<String,Object> fields(StageCommand value) {
 var fields=new LinkedHashMap<String,Object>();
 required(value.hasProtocolVersion()); fields.put("protocol_version",value.getProtocolVersion());
 required(value.hasMigrationId()); fields.put("migration_id",value.getMigrationId());
 required(value.hasStageOperationId()); fields.put("stage_operation_id",value.getStageOperationId());
 required(value.hasCommandId()); fields.put("command_id",value.getCommandId());
 required(value.hasDecisionCommandId()); fields.put("decision_command_id",value.getDecisionCommandId());
 required(value.hasIdentityId()); fields.put("identity_id",value.getIdentityId());
 required(value.hasProfileId()); fields.put("profile_id",value.getProfileId());
 required(value.hasCanonicalPhone()); fields.put("canonical_phone",value.getCanonicalPhone());
 required(value.hasEmailContactVersion()); fields.put("email_contact_version",value.getEmailContactVersion());
 required(value.hasEmailDigest()); fields.put("email_digest",value.getEmailDigest());
 required(value.hasPolicyVersion()); fields.put("policy_version",value.getPolicyVersion());
 required(value.hasCreatedAt()); fields.put("created_at",value.getCreatedAt());
 required(value.hasAuthorizationDeadline()); fields.put("authorization_deadline",value.getAuthorizationDeadline());
 required(value.hasPayloadHash()); fields.put("payload_hash",value.getPayloadHash());
 return fields;
 }
 static Map<String,Object> fields(PublicationCommand value) {
 var fields=new LinkedHashMap<String,Object>();
 required(value.hasMigrationId()); fields.put("migration_id",value.getMigrationId());
 required(value.hasDecisionId()); fields.put("decision_id",value.getDecisionId());
 required(value.hasStageOperationId()); fields.put("stage_operation_id",value.getStageOperationId());
 required(value.hasCommandId()); fields.put("command_id",value.getCommandId());
 required(value.hasPayloadHash()); fields.put("payload_hash",value.getPayloadHash());
 return fields;
 }
 static Map<String,Object> fields(CurrentCommand value) {
 var fields=new LinkedHashMap<String,Object>();
 required(value.hasProtocolVersion()); fields.put("protocol_version",value.getProtocolVersion());
 required(value.hasOperationId()); fields.put("operation_id",value.getOperationId());
 required(value.hasIdentityId()); fields.put("identity_id",value.getIdentityId());
 required(value.hasMigrationId()); fields.put("migration_id",value.getMigrationId());
 required(value.hasDecisionId()); fields.put("decision_id",value.getDecisionId());
 required(value.hasClassificationGeneration()); fields.put("classification_generation",value.getClassificationGeneration());
 required(value.hasAuthEpoch()); fields.put("auth_epoch",value.getAuthEpoch());
 required(value.hasAuthSourceRevision()); fields.put("auth_source_revision",value.getAuthSourceRevision());
 required(value.hasPayloadHash()); fields.put("payload_hash",value.getPayloadHash());
 return fields;
 }
 static VerificationProjection projection(ProjectionCommand value) {
 required(value.hasOperationId()&&value.hasIdentityId()&&value.hasExpectedVersion()&&value.hasVersion()
  &&value.hasCanonicalPhone()&&value.hasPhoneContactVersion()&&value.hasVerificationEpoch()&&value.hasPayloadHash());
 return new VerificationProjection(canonicalUuid(value.getOperationId()),canonicalUuid(value.getIdentityId()),
 value.getExpectedVersion(),value.getVersion(),value.getCanonicalPhone(),value.getPhoneContactVersion(),value.getVerificationEpoch(),value.getPayloadHash());
 }
 private static UUID canonicalUuid(String value) { var uuid=UUID.fromString(value); if(!uuid.toString().equals(value))throw new IllegalArgumentException(); return uuid; }
 static ProjectionAck projectionAck(VerificationProjection.Ack value) {
 return ProjectionAck.newBuilder().setOperationId(value.operationId().toString()).setIdentityId(value.identityId().toString())
 .setVersion(value.version()).setPhoneContactVersion(value.phoneContactVersion()).setVerificationEpoch(value.verificationEpoch()).setPayloadHash(value.payloadHash()).build();
 }
 static StageAck stageAck(Map<String,Object> fields) {
 if(!fields.keySet().equals(Set.of("protocol_version","migration_id","stage_operation_id","identity_id","profile_id","baseline_generation","contact_mutation_revision","projection_present","projection_revision","phone_contact_version","verification_epoch","email_contact_version","email_digest","baseline_hash","authorization_deadline","payload_hash","stage_ack_hash")))throw new IllegalStateException("Bridge result fields rejected");
 var result=StageAck.newBuilder();
 result.setProtocolVersion(integer(fields.get("protocol_version")));
 result.setMigrationId(text(fields.get("migration_id")));
 result.setStageOperationId(text(fields.get("stage_operation_id")));
 result.setIdentityId(text(fields.get("identity_id")));
 result.setProfileId(text(fields.get("profile_id")));
 result.setBaselineGeneration(integer(fields.get("baseline_generation")));
 result.setContactMutationRevision(integer(fields.get("contact_mutation_revision")));
 result.setProjectionPresent(bool(fields.get("projection_present")));
 if(fields.get("projection_revision")!=null) { result.setProjectionRevision(integer(fields.get("projection_revision"))); }
 if(fields.get("phone_contact_version")!=null) { result.setPhoneContactVersion(integer(fields.get("phone_contact_version"))); }
 if(fields.get("verification_epoch")!=null) { result.setVerificationEpoch(integer(fields.get("verification_epoch"))); }
 result.setEmailContactVersion(integer(fields.get("email_contact_version")));
 result.setEmailDigest(text(fields.get("email_digest")));
 result.setBaselineHash(text(fields.get("baseline_hash")));
 result.setAuthorizationDeadline(integer(fields.get("authorization_deadline")));
 result.setPayloadHash(text(fields.get("payload_hash")));
 result.setStageAckHash(text(fields.get("stage_ack_hash")));
 if(result.getProjectionPresent() != (result.hasProjectionRevision()&&result.hasPhoneContactVersion()&&result.hasVerificationEpoch()) || !result.getProjectionPresent() && (result.hasProjectionRevision()||result.hasPhoneContactVersion()||result.hasVerificationEpoch())) throw new IllegalStateException("Bridge projection presence rejected");
 return result.build();
 }
 static PublicationAck publicationAck(Map<String,Object> fields) {
 if(!fields.keySet().equals(Set.of("protocol_version","migration_id","decision_id","stage_operation_id","command_id","identity_id","profile_id","baseline_generation","contact_mutation_revision","baseline_hash","stage_ack_hash","publication_revision","email_contact_version","email_receipt_id","email_receipt_generation","phone_receipt_id","phone_receipt_generation","receipt_snapshot_hash","payload_hash","final_ack_hash")))throw new IllegalStateException("Bridge result fields rejected");
 var result=PublicationAck.newBuilder();
 result.setProtocolVersion(integer(fields.get("protocol_version")));
 result.setMigrationId(text(fields.get("migration_id")));
 result.setDecisionId(text(fields.get("decision_id")));
 result.setStageOperationId(text(fields.get("stage_operation_id")));
 result.setCommandId(text(fields.get("command_id")));
 result.setIdentityId(text(fields.get("identity_id")));
 result.setProfileId(text(fields.get("profile_id")));
 result.setBaselineGeneration(integer(fields.get("baseline_generation")));
 result.setContactMutationRevision(integer(fields.get("contact_mutation_revision")));
 result.setBaselineHash(text(fields.get("baseline_hash")));
 result.setStageAckHash(text(fields.get("stage_ack_hash")));
 result.setPublicationRevision(integer(fields.get("publication_revision")));
 result.setEmailContactVersion(integer(fields.get("email_contact_version")));
 result.setEmailReceiptId(text(fields.get("email_receipt_id")));
 result.setEmailReceiptGeneration(integer(fields.get("email_receipt_generation")));
 result.setPhoneReceiptId(text(fields.get("phone_receipt_id")));
 result.setPhoneReceiptGeneration(integer(fields.get("phone_receipt_generation")));
 result.setReceiptSnapshotHash(text(fields.get("receipt_snapshot_hash")));
 result.setPayloadHash(text(fields.get("payload_hash")));
 result.setFinalAckHash(text(fields.get("final_ack_hash")));
 return result.build();
 }
 static UserRevision userRevision(Map<String,Object> fields) {
 if(!fields.keySet().equals(Set.of("profile_id","shard_id","baseline_generation","contact_mutation_revision","projection_present","projection_revision","phone_contact_version","verification_epoch")))throw new IllegalStateException("Bridge result fields rejected");
 fields=LiveUserRevision.user(fields);
 var result=UserRevision.newBuilder();
 result.setProfileId(text(fields.get("profile_id")));
 result.setShardId(text(fields.get("shard_id")));
 result.setBaselineGeneration(integer(fields.get("baseline_generation")));
 result.setContactMutationRevision(integer(fields.get("contact_mutation_revision")));
 result.setProjectionPresent(bool(fields.get("projection_present")));
 if(fields.get("projection_revision")!=null) { result.setProjectionRevision(integer(fields.get("projection_revision"))); }
 if(fields.get("phone_contact_version")!=null) { result.setPhoneContactVersion(integer(fields.get("phone_contact_version"))); }
 if(fields.get("verification_epoch")!=null) { result.setVerificationEpoch(integer(fields.get("verification_epoch"))); }
 return result.build();
 }
 static CurrentResult currentResult(Map<String,Object> fields) {
 if(!fields.keySet().equals(Set.of("protocol_version","operation_id","identity_id","payload_hash","migration_id","decision_id","classification_generation","auth_epoch","auth_source_revision","status","current","observed_at_us")))throw new IllegalStateException("Bridge result fields rejected");
 var result=CurrentResult.newBuilder();
 result.setProtocolVersion(integer(fields.get("protocol_version")));
 result.setOperationId(text(fields.get("operation_id")));
 result.setIdentityId(text(fields.get("identity_id")));
 result.setPayloadHash(text(fields.get("payload_hash")));
 result.setMigrationId(text(fields.get("migration_id")));
 result.setDecisionId(text(fields.get("decision_id")));
 result.setClassificationGeneration(integer(fields.get("classification_generation")));
 result.setAuthEpoch(integer(fields.get("auth_epoch")));
 result.setAuthSourceRevision(integer(fields.get("auth_source_revision")));
 result.setStatus(currentStatus(fields.get("status")));
 result.setCurrent(userRevision(LiveUserRevision.object(fields.get("current"),false)));
 result.setObservedAtUs(integer(fields.get("observed_at_us")));
 return result.build();
 }
 static ResolveResult resolveResult(Map<String,Object> fields) {
 if(!fields.keySet().equals(Set.of("migration_id","decision_id","state")))throw new IllegalStateException("Bridge result fields rejected");
 var result=ResolveResult.newBuilder();
 result.setMigrationId(text(fields.get("migration_id")));
 result.setDecisionId(text(fields.get("decision_id")));
 result.setState(resolutionState(fields.get("state")));
 return result.build();
 }
 private static String text(Object value) {if(!(value instanceof String text))throw new IllegalStateException("Bridge string rejected");return text;}
 private static long integer(Object value) {if(!(value instanceof Long||value instanceof Integer))throw new IllegalStateException("Bridge integer rejected");return ((Number)value).longValue();}
 private static boolean bool(Object value) {if(!(value instanceof Boolean flag))throw new IllegalStateException("Bridge boolean rejected");return flag;}
 private static CurrentStatus currentStatus(Object value) {if(!"CURRENT".equals(value))throw new IllegalStateException("Bridge status rejected");return CurrentStatus.CURRENT;}
 private static ResolutionState resolutionState(Object value) {return switch(text(value)){case "ABORTED"->ResolutionState.ABORTED;case "RELEASED_AFTER_COMPLETION"->ResolutionState.RELEASED_AFTER_COMPLETION;default->throw new IllegalStateException("Bridge state rejected");};}
}
