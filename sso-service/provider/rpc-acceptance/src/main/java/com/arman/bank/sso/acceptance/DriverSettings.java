package com.arman.bank.sso.acceptance;

import com.arman.bank.rpc.auth.v1.AuthSsoRpcGrpc;
import com.arman.bank.runtime.rpc.*;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.*;

/** Disposable configuration only. Credentials and captured messages never enter diagnostics. */
final class DriverSettings {
    private static final Set<String> KEYS=Set.of("mode","fixture_profile","INTERNAL_GRPC_ENABLED","INTERNAL_RPC_TRANSPORT","INTERNAL_GRPC_BIND_ADDRESS","INTERNAL_GRPC_PORT",
        "RPC_TLS_TRUSTSTORE_LOCATION","RPC_TLS_TRUSTSTORE_PASSWORD","RPC_TLS_KEYSTORE_LOCATION","RPC_TLS_KEYSTORE_PASSWORD","RPC_TLS_KEY_PASSWORD",
        "AUTH_BACKEND_TARGET","AUTH_SECONDARY_TARGET","MIGRATION_DECISION_KEY","INTERNAL_AUTH_KEY","SSO_TARGET","SSO_VERIFICATION_BRIDGE_KEY","SSO_LOGIN_PROOF_WRITE_KEY","SSO_LOGIN_PROOF_RESOLVE_KEY",
        "SSO_CODE_INTENT_LOOKUP_KEY","SSO_LOGIN_PROOF_CONFIRM_KEY","AUTH_TO_SSO_STATUS_KEY","CONTROL_KEY");
    private final Map<String,String> values;
    DriverSettings(Map<String,String> values){
        if(!KEYS.containsAll(values.keySet())||!Set.of("peer","probe","packaged-peer").contains(values.get("mode")))throw refused();
        if(values.get("mode").equals("packaged-peer")&&!values.getOrDefault("fixture_profile","sso").equals("sso"))throw refused();
        if(values.get("mode").equals("probe")&&(values.containsKey("INTERNAL_AUTH_KEY")||values.containsKey("AUTH_SECONDARY_TARGET")||values.containsKey("MIGRATION_DECISION_KEY")))throw refused();
        if(!Set.of("sso","replica").contains(values.getOrDefault("fixture_profile","sso")))throw refused();
        this.values=Map.copyOf(values);
        if(!get("SSO_TARGET").equals("sso-service:9090"))throw refused();
        if(peer()&&!get("AUTH_BACKEND_TARGET").equals(values.getOrDefault("fixture_profile","sso").equals("replica")?"auth-service:9090":"auth-backend:9090"))throw refused();
        if(peer()){if(!get("AUTH_SECONDARY_TARGET").equals(values.getOrDefault("fixture_profile","sso").equals("replica")?"auth-b:9090":"auth-secondary:9090"))throw refused();credential(get("INTERNAL_AUTH_KEY"));if(get("INTERNAL_AUTH_KEY").length()>256)throw refused();}
        for(String key:List.of("AUTH_TO_SSO_STATUS_KEY","CONTROL_KEY"))credential(get(key));
        var secrets=new HashSet<String>();for(String key:List.of("INTERNAL_AUTH_KEY","MIGRATION_DECISION_KEY","AUTH_TO_SSO_STATUS_KEY","CONTROL_KEY","SSO_VERIFICATION_BRIDGE_KEY","SSO_LOGIN_PROOF_WRITE_KEY","SSO_LOGIN_PROOF_RESOLVE_KEY","SSO_CODE_INTENT_LOOKUP_KEY","SSO_LOGIN_PROOF_CONFIRM_KEY")){
            if(values.containsKey(key)){credential(get(key));if(!secrets.add(get(key)))throw refused();}
        }
        if(peer())for(String key:List.of("SSO_VERIFICATION_BRIDGE_KEY","SSO_LOGIN_PROOF_WRITE_KEY","SSO_LOGIN_PROOF_RESOLVE_KEY","SSO_CODE_INTENT_LOOKUP_KEY","SSO_LOGIN_PROOF_CONFIRM_KEY"))credential(get(key));
    }
    static DriverSettings load(Path path,Map<String,String> environment)throws Exception{
        if(!"true".equals(environment.get("CI"))||!"true".equals(environment.get("ARMONEY_DISPOSABLE_CI"))
            ||!path.isAbsolute()||!path.getParent().equals(Path.of("/run/armoney-rpc"))||!Set.of("peer.properties","probe.properties").contains(path.getFileName().toString())
            ||Files.isSymbolicLink(path)||!Files.isRegularFile(path,LinkOption.NOFOLLOW_LINKS)||Files.size(path)>16384
            ||!Files.getPosixFilePermissions(path).equals(PosixFilePermissions.fromString("rw-------")))throw refused();
        var properties=new Properties(){@Override public synchronized Object put(Object key,Object value){if(containsKey(key))throw refused();return super.put(key,value);}};
        try(var reader=Files.newBufferedReader(path,java.nio.charset.StandardCharsets.UTF_8)){properties.load(reader);}
        var values=new HashMap<String,String>();for(String key:properties.stringPropertyNames())values.put(key,properties.getProperty(key));return new DriverSettings(values);
    }
    String get(String name){String value=values.get(name);if(value==null||value.isBlank())throw refused();return value;}
    String mode(){return get("mode");}
    boolean peer(){return !mode().equals("probe");}
    int lifetimeSeconds(){return mode().equals("packaged-peer")?2100:900;}
    RpcConfiguration transport(){return RpcConfiguration.fromPurpose(values);}
    RpcConfiguration coreTransport(){return RpcConfiguration.from(values);}
    Map<String,RpcClientMethodPolicy> authClientPolicies(){var out=new HashMap<String,RpcClientMethodPolicy>();
        credentials().forEach((method,pair)->out.put(AuthSsoRpcGrpc.SERVICE_NAME+"/"+method,RpcClientMethodPolicy.purpose(pair.get(0),pair.get(1),12288,12288,Duration.ofSeconds(4))));return Map.copyOf(out);}
    Map<String,RpcMethodPolicy> authServerPolicies(){var out=new HashMap<String,RpcMethodPolicy>();
        credentials().forEach((method,pair)->out.put(AuthSsoRpcGrpc.SERVICE_NAME+"/"+method,RpcMethodPolicy.purpose(pair.get(0),Map.of("sso",List.of(pair.get(1))),12288,12288,Duration.ofSeconds(4))));
        out.put(io.grpc.health.v1.HealthGrpc.getCheckMethod().getFullMethodName(),RpcMethodPolicy.purpose("x-armoney-auth-status-key",Map.of("controller",List.of(get("AUTH_TO_SSO_STATUS_KEY"))),12288,12288,Duration.ofSeconds(4)));return Map.copyOf(out);}
    private Map<String,List<String>> credentials(){var out=new LinkedHashMap<String,List<String>>();
        for(String method:List.of("Enroll","EnrollmentStatus","IssueChallenge","ConsumeChallenge"))out.put(method,List.of("x-armoney-sso-bridge-key",get("SSO_VERIFICATION_BRIDGE_KEY")));
        for(String method:List.of("WriteLoginProof","StageCodeIntent"))out.put(method,List.of("x-armoney-login-proof-write-key",get("SSO_LOGIN_PROOF_WRITE_KEY")));
        out.put("ResolveLoginProof",List.of("x-armoney-login-proof-resolve-key",get("SSO_LOGIN_PROOF_RESOLVE_KEY")));
        out.put("LookupCodeIntentKey",List.of("x-armoney-code-intent-lookup-key",get("SSO_CODE_INTENT_LOOKUP_KEY")));
        out.put("ConfirmCodeIntent",List.of("x-armoney-login-proof-confirm-key",get("SSO_LOGIN_PROOF_CONFIRM_KEY")));return out;}
    static void credential(String value){if(value==null||!value.matches("[!-~]{32,512}"))throw refused();}
    static IllegalArgumentException refused(){return new IllegalArgumentException("Acceptance configuration refused");}
    @Override public String toString(){return "DriverSettings[REDACTED]";}
}
