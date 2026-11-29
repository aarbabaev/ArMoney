package com.arman.bank.authservice.infrastructure;

import com.arman.bank.authservice.domain.IdentityVerification;
import com.arman.bank.authservice.domain.LoginProof;
import com.arman.bank.authservice.domain.CodeIntent;
import com.arman.bank.authservice.domain.CodeIntentKeyLookup;
import com.arman.bank.authservice.domain.Verification;
import com.arman.bank.rpc.auth.v1.*;
import com.google.protobuf.Message;
import java.time.Instant;
import java.util.*;

/** Typed bridge values only. Never serialize request messages to logs or JSON. */
public final class AuthSsoWire {
    private AuthSsoWire(){}
    static IdentityVerification.Flow flow(AuthSsoEnrollmentBinding value){
        return new IdentityVerification.Flow(text(value,"issuer"),text(value,"subject"),text(value,"client_id"),
            text(value,"provider_root_session_id"),text(value,"provider_tab_id"),text(value,"authentication_session_id"));
    }
    static IdentityVerification.Enrollment enroll(AuthSsoEnrollRequest request){
        require(request.hasBinding());return new IdentityVerification.Enrollment(uuid(request,"command_id"),flow(request.getBinding()),text(request,"phone_number"),text(request,"email"));
    }
    static IdentityVerification.Issue issue(AuthSsoIssueRequest request){
        require(request.hasBinding()&&request.hasPurpose()&&request.hasContactVersion());
        return new IdentityVerification.Issue(uuid(request,"command_id"),uuid(request,"enrollment_id"),flow(request.getBinding()),purpose(request.getPurpose()),request.getContactVersion());
    }
    static IdentityVerification.Consume consume(AuthSsoConsumeRequest request){
        require(request.hasBinding()&&request.hasPurpose()&&request.hasContactVersion());
        return new IdentityVerification.Consume(uuid(request,"command_id"),uuid(request,"enrollment_id"),uuid(request,"challenge_id"),flow(request.getBinding()),
            purpose(request.getPurpose()),request.getContactVersion(),text(request,"code"));
    }
    static Verification.Purpose purpose(AuthSsoPurpose value){return switch(value){
        case SSO_REGISTRATION_EMAIL->Verification.Purpose.REGISTRATION_EMAIL;case SSO_REGISTRATION_PHONE->Verification.Purpose.REGISTRATION_PHONE;default->throw bad();};}
    public static LoginProof.Write write(AuthSsoProofWrite request){
        require(request.hasKind()&&request.hasEventId()&&request.hasPasswordAuthenticatedAt());
        String event=nullable(request.getEventId()),password=nullable(request.getPasswordAuthenticatedAt());
        return new LoginProof.Write(uuid(request,"command_id"),text(request,"code_digest"),text(request,"code_key_id"),text(request,"issuer"),
            text(request,"subject"),text(request,"client_id"),text(request,"user_session_id"),text(request,"authentication_session_id"),
            seconds(text(request,"issued_at")),seconds(text(request,"expires_at")),kind(request.getKind()),event==null?null:uuid(event),password==null?null:seconds(password));
    }
    public static LoginProof.Resolve resolve(AuthSsoProofResolve request){return new LoginProof.Resolve(text(request,"code_digest"),text(request,"code_key_id"),
        text(request,"issuer"),text(request,"subject"),text(request,"client_id"),text(request,"user_session_id"));}
    static CodeIntentKeyLookup.Input lookup(AuthSsoLookupRequest request){
        require(request.getCandidatesCount()>=1&&request.getCandidatesCount()<=2);var candidates=new ArrayList<CodeIntentKeyLookup.Candidate>();
        for(var candidate:request.getCandidatesList())candidates.add(new CodeIntentKeyLookup.Candidate(text(candidate,"code_key_id"),text(candidate,"code_digest")));
        return new CodeIntentKeyLookup.Input(text(request,"issuer"),text(request,"subject"),text(request,"client_id"),text(request,"user_session_id"),candidates);
    }
    static AuthSsoEnrollment enrollment(Map<String,Object> value){
        var state=switch((String)value.get("state")){
            case "PENDING_CONTACTS"->AuthSsoEnrollmentState.SSO_PENDING_CONTACTS;case "PROJECTION_PENDING"->AuthSsoEnrollmentState.SSO_PROJECTION_PENDING;
            case "PROJECTED"->AuthSsoEnrollmentState.SSO_PROJECTED;case "SUSPENDED"->AuthSsoEnrollmentState.SSO_SUSPENDED;
            case "BLOCKED_MIGRATION"->AuthSsoEnrollmentState.SSO_BLOCKED_MIGRATION;default->throw unavailable();};
        return AuthSsoEnrollment.newBuilder().setEnrollmentId(value.get("enrollment_id").toString()).setVersion((Integer)value.get("version"))
            .setState(state).setEmailContactVersion((Integer)value.get("email_contact_version")).setPhoneContactVersion((Integer)value.get("phone_contact_version"))
            .setEmailVerified((Boolean)value.get("email_verified")).setPhoneVerified((Boolean)value.get("phone_verified")).build();
    }
    static AuthSsoChallenge challenge(Map<String,Object> value){
        require("PENDING_DELIVERY".equals(value.get("state")));
        return AuthSsoChallenge.newBuilder().setChallengeId(value.get("challenge_id").toString()).setState(AuthSsoChallengeState.SSO_PENDING_DELIVERY)
            .setExpiresAt(nullable((String)value.get("expires_at"))).setResendAt(nullable((String)value.get("resend_at")))
            .setAttemptsRemaining((Integer)value.get("attempts_remaining")).build();
    }
    static AuthSsoReceipt receipt(Map<String,Object> value){
        require("CONSUMED".equals(value.get("state")));
        return AuthSsoReceipt.newBuilder().setReceiptId(value.get("receipt_id").toString()).setContactVersion((Integer)value.get("contact_version"))
            .setState(AuthSsoReceiptState.SSO_CONSUMED).build();
    }
    static AuthSsoProofSnapshot snapshot(LoginProof.Snapshot value){return AuthSsoProofSnapshot.newBuilder().setProofId(value.proofId().toString())
        .setEventId(nullable(value.eventId()==null?null:value.eventId().toString())).setKind(kind(value.kind())).setLoginNoticeEligible(value.loginNoticeEligible())
        .setIssuedAt(value.issuedAt().toString()).setExpiresAt(value.expiresAt().toString()).build();}
    static AuthSsoWrittenProof written(LoginProof.Snapshot value){return AuthSsoWrittenProof.newBuilder().setSnapshot(snapshot(value)).setCodeKeyId(value.codeKeyId()).setState(AuthSsoProofState.SSO_RECORDED).build();}
    static AuthSsoIntent intent(CodeIntent.Snapshot value){return AuthSsoIntent.newBuilder().setIntentId(value.intentId().toString()).setCodeKeyId(value.codeKeyId())
        .setState(AuthSsoIntentState.SSO_STAGED).setIssuedAt(value.issuedAt().toString()).setExpiresAt(value.expiresAt().toString()).build();}
    static AuthSsoProofKind kind(LoginProof.Kind value){return switch(value){case INTERACTIVE->AuthSsoProofKind.SSO_INTERACTIVE;case REUSE->AuthSsoProofKind.SSO_REUSE;};}
    static LoginProof.Kind kind(AuthSsoProofKind value){return switch(value){case SSO_INTERACTIVE->LoginProof.Kind.INTERACTIVE;case SSO_REUSE->LoginProof.Kind.REUSE;default->throw bad();};}
    public static AuthSsoNullableText nullable(String value){return value==null?AuthSsoNullableText.newBuilder().setNullValue(true).build():AuthSsoNullableText.newBuilder().setText(value).build();}
    public static String nullable(AuthSsoNullableText value){return switch(value.getValueCase()){
        case TEXT->value.getText();case NULL_VALUE->{require(value.getNullValue());yield null;}default->throw bad();};}
    static UUID uuid(Message value,String field){return uuid(text(value,field));}
    static UUID uuid(String value){require(value!=null&&value.matches("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"));return UUID.fromString(value);}
    static String text(Message value,String name){var field=value.getDescriptorForType().findFieldByName(name);require(field!=null&&value.hasField(field));return (String)value.getField(field);}
    static Instant seconds(String value){
        require(value.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"));
        try{var time=Instant.parse(value);require(time.toString().equals(value));return time;}catch(java.time.DateTimeException invalid){throw bad();}
    }
    static void require(boolean present){if(!present)throw bad();}
    private static LoginProof.Failure bad(){return new LoginProof.Failure(LoginProof.Error.BAD_INPUT);}
    private static LoginProof.Failure unavailable(){return new LoginProof.Failure(LoginProof.Error.UNAVAILABLE);}
}
