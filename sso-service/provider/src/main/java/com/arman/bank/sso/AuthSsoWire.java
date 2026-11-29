package com.arman.bank.sso;

import com.arman.bank.rpc.auth.v1.*;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.keycloak.util.JsonSerialization;
import java.util.*;

/** Explicit typed wire conversion. Local compatibility objects never cross the RPC boundary. */
final class AuthSsoWire {
    private static final Set<String> BINDING=Set.of("issuer","subject","client_id","provider_root_session_id","provider_tab_id","authentication_session_id");
    static AuthSsoEnrollmentBinding binding(Map<String,Object> fields){
        var node=JsonSerialization.mapper.<ObjectNode>valueToTree(fields);
        var context=JsonSerialization.mapper.createObjectNode();for(String name:BINDING)context.set(name,node.get(name));
        var b=EnrollmentObservation.parse(context);
        return AuthSsoEnrollmentBinding.newBuilder().setIssuer(b.issuer()).setSubject(b.subject()).setClientId(b.clientId())
            .setProviderRootSessionId(b.rootId()).setProviderTabId(b.tabId()).setAuthenticationSessionId(b.digest()).build();
    }
    static AuthSsoEnrollRequest enroll(Map<String,Object> f){
        exact(f,"command_id","phone_number","email");String phone=text(f,"phone_number"),email=text(f,"email");
        require(EnrollmentObservation.canonicalPhone(phone)&&EnrollmentObservation.canonicalEmail(email));
        return AuthSsoEnrollRequest.newBuilder().setBinding(binding(f)).setCommandId(uuid(text(f,"command_id"))).setPhoneNumber(phone).setEmail(email).build();
    }
    static AuthSsoStatusRequest status(String id,Map<String,Object> f){exact(f);return AuthSsoStatusRequest.newBuilder().setBinding(binding(f)).setEnrollmentId(uuid(id)).build();}
    static AuthSsoIssueRequest issue(String id,Map<String,Object> f){
        exact(f,"command_id","purpose","contact_version");return AuthSsoIssueRequest.newBuilder().setBinding(binding(f)).setEnrollmentId(uuid(id))
            .setCommandId(uuid(text(f,"command_id"))).setPurpose(purpose(text(f,"purpose"))).setContactVersion(version(f)).build();
    }
    static AuthSsoConsumeRequest consume(String id,String challenge,Map<String,Object> f){
        exact(f,"command_id","purpose","contact_version","code");String code=text(f,"code");require(code.matches("[0-9]{6}"));
        return AuthSsoConsumeRequest.newBuilder().setBinding(binding(f)).setEnrollmentId(uuid(id)).setCommandId(uuid(text(f,"command_id")))
            .setPurpose(purpose(text(f,"purpose"))).setContactVersion(version(f)).setChallengeId(uuid(challenge)).setCode(code).build();
    }
    static AuthSsoProofWrite write(Map<String,Object> fields){
        var w=LoginProof.write(JsonSerialization.mapper.valueToTree(fields));var b=w.binding();
        return AuthSsoProofWrite.newBuilder().setCommandId(w.command().toString()).setCodeDigest(w.digest()).setCodeKeyId(w.keyId())
            .setIssuer(b.issuer()).setSubject(b.subject()).setClientId(b.client()).setUserSessionId(b.session()).setAuthenticationSessionId(w.authenticationSession())
            .setIssuedAt(w.issued().toString()).setExpiresAt(w.expires().toString()).setKind(kind(w.kind()))
            .setEventId(nullable(w.event()==null?null:w.event().toString())).setPasswordAuthenticatedAt(nullable(w.passwordTime()==null?null:w.passwordTime().toString())).build();
    }
    static AuthSsoProofResolve resolve(Map<String,Object> fields){
        require(fields.keySet().equals(Set.of("issuer","subject","client_id","user_session_id","code_digest","code_key_id")));
        var b=new LoginProof.Binding(text(fields,"issuer"),text(fields,"subject"),text(fields,"client_id"),text(fields,"user_session_id"));
        String digest=text(fields,"code_digest"),key=text(fields,"code_key_id");LoginProof.digest(digest,key);
        return AuthSsoProofResolve.newBuilder().setIssuer(b.issuer()).setSubject(b.subject()).setClientId(b.client()).setUserSessionId(b.session())
            .setCodeDigest(digest).setCodeKeyId(key).build();
    }
    static AuthSsoLookupRequest lookup(Map<String,Object> fields){
        require(fields.keySet().equals(Set.of("issuer","subject","client_id","user_session_id","candidates")));
        var b=new LoginProof.Binding(text(fields,"issuer"),text(fields,"subject"),text(fields,"client_id"),text(fields,"user_session_id"));
        var out=AuthSsoLookupRequest.newBuilder().setIssuer(b.issuer()).setSubject(b.subject()).setClientId(b.client()).setUserSessionId(b.session());
        require(fields.get("candidates") instanceof List<?>);var candidates=(List<?>)fields.get("candidates");require(candidates.size()>0&&candidates.size()<=2);
        var ids=new HashSet<String>();var digests=new HashSet<String>();
        for(Object candidate:candidates){require(candidate instanceof Map<?,?>);var c=(Map<?,?>)candidate;require(c.keySet().equals(Set.of("code_key_id","code_digest")));
            require(c.get("code_key_id") instanceof String&&c.get("code_digest") instanceof String);String key=(String)c.get("code_key_id"),digest=(String)c.get("code_digest");
            LoginProof.digest(digest,key);require(ids.add(key)&&digests.add(digest));out.addCandidates(AuthSsoKeyCandidate.newBuilder().setCodeKeyId(key).setCodeDigest(digest));}
        return out.build();
    }
    static ObjectNode enrollment(AuthSsoEnrollment value){
        require(value.hasEnrollmentId()&&value.hasVersion()&&value.hasState()&&value.hasEmailContactVersion()&&value.hasPhoneContactVersion()&&value.hasEmailVerified()&&value.hasPhoneVerified());
        String state=switch(value.getState()){
            case SSO_PENDING_CONTACTS->"PENDING_CONTACTS";case SSO_PROJECTION_PENDING->"PROJECTION_PENDING";case SSO_PROJECTED->"PROJECTED";
            case SSO_SUSPENDED->"SUSPENDED";case SSO_BLOCKED_MIGRATION->"BLOCKED_MIGRATION";default->throw invalid();};
        var out=object();out.put("enrollment_id",uuid(value.getEnrollmentId()));out.put("version",value.getVersion());out.put("state",state);
        out.put("email_contact_version",value.getEmailContactVersion());out.put("phone_contact_version",value.getPhoneContactVersion());
        out.put("email_verified",value.getEmailVerified());out.put("phone_verified",value.getPhoneVerified());EnrollmentObservation.enrollment(out);return out;
    }
    static ObjectNode challenge(AuthSsoChallenge value){
        require(value.hasChallengeId()&&value.hasState()&&value.getState()==AuthSsoChallengeState.SSO_PENDING_DELIVERY&&value.hasExpiresAt()&&value.hasResendAt()&&value.hasAttemptsRemaining()&&value.getAttemptsRemaining()>=0);
        var out=object();out.put("challenge_id",uuid(value.getChallengeId()));out.put("state","PENDING_DELIVERY");
        putNullable(out,"expires_at",value.getExpiresAt());putNullable(out,"resend_at",value.getResendAt());
        for(String name:List.of("expires_at","resend_at"))if(!out.get(name).isNull())timestamp(out.get(name).textValue());
        out.put("attempts_remaining",value.getAttemptsRemaining());return out;
    }
    static ObjectNode receipt(AuthSsoReceipt value){
        require(value.hasReceiptId()&&value.hasContactVersion()&&value.getContactVersion()>0&&value.hasState()&&value.getState()==AuthSsoReceiptState.SSO_CONSUMED);
        var out=object();out.put("receipt_id",uuid(value.getReceiptId()));out.put("contact_version",value.getContactVersion());out.put("state","CONSUMED");return out;
    }
    static ObjectNode proof(AuthSsoProofSnapshot value){
        require(value.hasProofId()&&value.hasEventId()&&value.hasKind()&&value.hasLoginNoticeEligible()&&value.hasIssuedAt()&&value.hasExpiresAt());
        var out=object();out.put("proof_id",uuid(value.getProofId()));putNullable(out,"event_id",value.getEventId());out.put("kind",kind(value.getKind()));
        out.put("login_notice_eligible",value.getLoginNoticeEligible());out.put("issued_at",value.getIssuedAt());out.put("expires_at",value.getExpiresAt());
        LoginProof.snapshot(out,false,null);return out;
    }
    static ObjectNode written(AuthSsoWrittenProof value){
        require(value.hasSnapshot()&&value.hasCodeKeyId()&&value.getCodeKeyId().matches("[A-Za-z0-9_-]{1,32}")&&value.hasState()&&value.getState()==AuthSsoProofState.SSO_RECORDED);
        var out=proof(value.getSnapshot());out.put("code_key_id",value.getCodeKeyId());out.put("state","RECORDED");return out;
    }
    static ObjectNode intent(AuthSsoIntent value){
        require(value.hasIntentId()&&value.hasCodeKeyId()&&value.getCodeKeyId().matches("[A-Za-z0-9_-]{1,32}")&&value.hasState()&&value.getState()==AuthSsoIntentState.SSO_STAGED&&value.hasIssuedAt()&&value.hasExpiresAt());
        var issued=LoginProof.time(value.getIssuedAt());var expires=LoginProof.time(value.getExpiresAt());require(expires.isAfter(issued)&&!expires.isAfter(issued.plusSeconds(120)));
        var out=object();out.put("intent_id",uuid(value.getIntentId()));out.put("code_key_id",value.getCodeKeyId());out.put("state","STAGED");out.put("issued_at",value.getIssuedAt());out.put("expires_at",value.getExpiresAt());return out;
    }
    static ObjectNode selected(AuthSsoSelectedKey value){require(value.hasCodeKeyId()&&value.getCodeKeyId().matches("[A-Za-z0-9_-]{1,32}"));var out=object();out.put("code_key_id",value.getCodeKeyId());return out;}
    static AuthSsoRejectionCode rejection(AuthSsoRejection value){require(value.hasCode()&&value.getCode()!=AuthSsoRejectionCode.AUTH_SSO_REJECTION_CODE_UNSPECIFIED&&value.getCode()!=AuthSsoRejectionCode.UNRECOGNIZED);
        if(value.hasRetryAfterSeconds())require(value.getRetryAfterSeconds()==60&&value.getCode()==AuthSsoRejectionCode.SSO_RATE_LIMITED);return value.getCode();}
    private static AuthSsoPurpose purpose(String value){return switch(value){case "REGISTRATION_EMAIL"->AuthSsoPurpose.SSO_REGISTRATION_EMAIL;case "REGISTRATION_PHONE"->AuthSsoPurpose.SSO_REGISTRATION_PHONE;default->throw invalid();};}
    private static AuthSsoProofKind kind(String value){return switch(value){case "interactive"->AuthSsoProofKind.SSO_INTERACTIVE;case "reuse"->AuthSsoProofKind.SSO_REUSE;default->throw invalid();};}
    private static String kind(AuthSsoProofKind value){return switch(value){case SSO_INTERACTIVE->"interactive";case SSO_REUSE->"reuse";default->throw invalid();};}
    private static AuthSsoNullableText nullable(String value){return value==null?AuthSsoNullableText.newBuilder().setNullValue(true).build():AuthSsoNullableText.newBuilder().setText(value).build();}
    private static void putNullable(ObjectNode out,String name,AuthSsoNullableText value){switch(value.getValueCase()){case TEXT->out.put(name,value.getText());case NULL_VALUE->{require(value.getNullValue());out.putNull(name);}default->throw invalid();}}
    private static int version(Map<String,Object> f){require(f.get("contact_version") instanceof Integer&&(Integer)f.get("contact_version")>0);return (Integer)f.get("contact_version");}
    private static String text(Map<String,Object> fields,String name){require(fields.get(name) instanceof String);return (String)fields.get(name);}
    private static void exact(Map<String,Object> fields,String... extra){var expected=new HashSet<>(BINDING);expected.addAll(List.of(extra));require(expected.equals(fields.keySet()));}
    private static String uuid(String value){return LoginProof.uuid(value).toString();}
    private static void timestamp(String value){require(java.time.Instant.parse(value).toString().equals(value));}
    private static ObjectNode object(){return JsonSerialization.mapper.createObjectNode();}
    private static void require(boolean valid){if(!valid)throw invalid();}
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("Invalid Auth SSO message");}
    private AuthSsoWire(){}
}
