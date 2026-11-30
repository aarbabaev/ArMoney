package com.arman.bank.sso;

import com.arman.bank.rpc.sso.v1.*;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.keycloak.util.JsonSerialization;

/** Local codecs reuse the existing observation validators; no JSON is carried over RPC. */
final class SsoObservationWire {
    static ObjectNode enrollment(EnrollmentBinding value) {
        require(value.hasIssuer()&&value.hasSubject()&&value.hasClientId()&&value.hasProviderRootSessionId()
            &&value.hasProviderTabId()&&value.hasAuthenticationSessionId());
        var out=object();out.put("issuer",value.getIssuer());out.put("subject",value.getSubject());out.put("client_id",value.getClientId());
        out.put("provider_root_session_id",value.getProviderRootSessionId());out.put("provider_tab_id",value.getProviderTabId());
        out.put("authentication_session_id",value.getAuthenticationSessionId());return out;
    }
    static ObjectNode session(com.arman.bank.rpc.sso.v1.SessionBinding value) {
        require(value.hasIssuer()&&value.hasSubject()&&value.hasClientId()&&value.hasUserSessionId());
        var out=object();out.put("issuer",value.getIssuer());out.put("subject",value.getSubject());out.put("client_id",value.getClientId());
        out.put("user_session_id",value.getUserSessionId());return out;
    }
    static ObjectNode migration(MigrationRequest value) {
        require(value.hasProtocolVersion()&&value.hasPurpose()&&value.hasOriginalRedirectUri()&&value.hasBinding()
            &&(value.getPurpose()==MigrationPurpose.MIGRATION_ACCOUNT||value.getPurpose()==MigrationPurpose.MIGRATION_MANAGED));
        var out=session(value.getBinding());out.put("protocol_version",value.getProtocolVersion());
        out.put("purpose",value.getPurpose().name());out.put("original_redirect_uri",value.getOriginalRedirectUri());return out;
    }
    static EnrollmentFacts enrollmentFacts(java.util.Map<String,Object> value) {
        return enrollmentFacts(JsonSerialization.mapper.<JsonNode>valueToTree(value));
    }
    static EnrollmentFacts enrollmentFacts(JsonNode value) {
        var binding=EnrollmentBinding.newBuilder().setIssuer(text(value,"issuer")).setSubject(text(value,"subject"))
            .setClientId(text(value,"client_id")).setProviderRootSessionId(text(value,"provider_root_session_id"))
            .setProviderTabId(text(value,"provider_tab_id")).setAuthenticationSessionId(text(value,"authentication_session_id"));
        return EnrollmentFacts.newBuilder().setBinding(binding).setUsername(text(value,"username")).setEmail(text(value,"email"))
            .setPhoneNumber(text(value,"phone_number")).setEnabled(flag(value,"enabled"))
            .setAuthenticationSessionActive(flag(value,"authentication_session_active"))
            .setAuthenticationSessionExpiresAt(text(value,"authentication_session_expires_at")).build();
    }
    static CodeSessionFacts sessionFacts(JsonNode value) {
        var binding=com.arman.bank.rpc.sso.v1.SessionBinding.newBuilder().setIssuer(text(value,"issuer"))
            .setSubject(text(value,"subject")).setClientId(text(value,"client_id")).setUserSessionId(text(value,"user_session_id"));
        return CodeSessionFacts.newBuilder().setBinding(binding).setUsername(text(value,"username"))
            .setEmail(nullable(value,"email")).setPhoneNumber(nullable(value,"phone_number"))
            .setEnabled(flag(value,"enabled")).setUserSessionActive(flag(value,"user_session_active"))
            .setClientSessionActive(flag(value,"client_session_active")).setObservedAt(text(value,"observed_at"))
            .setValidUntil(text(value,"valid_until")).build();
    }
    static MigrationFacts migrationFacts(JsonNode value) {
        require(value.path("protocol_version").isInt()&&value.path("protocol_version").intValue()==2);
        return MigrationFacts.newBuilder().setProtocolVersion(2).setPurpose(MigrationPurpose.valueOf(text(value,"purpose")))
            .setOriginalRedirectUri(text(value,"original_redirect_uri")).setFacts(sessionFacts(value.path("facts")))
            .setProviderEmailVerified(flag(value,"provider_email_verified")).build();
    }
    private static NullableText nullable(JsonNode value,String name) {
        require(value.has(name));return value.get(name).isNull()?NullableText.newBuilder().setNullValue(true).build()
            :NullableText.newBuilder().setText(text(value,name)).build();
    }
    private static String text(JsonNode value,String name){require(value.path(name).isTextual());return value.get(name).textValue();}
    private static boolean flag(JsonNode value,String name){require(value.path(name).isBoolean());return value.get(name).booleanValue();}
    private static ObjectNode object(){return JsonSerialization.mapper.createObjectNode();}
    private static void require(boolean valid){if(!valid)throw new IllegalArgumentException("Invalid observation message");}
    private SsoObservationWire(){}
}
