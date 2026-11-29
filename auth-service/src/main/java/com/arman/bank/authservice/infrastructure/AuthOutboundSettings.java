package com.arman.bank.authservice.infrastructure;

import com.arman.bank.runtime.rpc.*;
import java.net.URI;
import java.util.Map;

/** Explicit outbound selection. Migration never falls back to a general service target. */
final class AuthOutboundSettings {
    final RpcConfiguration transport;
    final Map<String,String> environment;
    private final String user,primary,sso,coreKey;
    private AuthOutboundSettings(Map<String,String> environment){
        // Preserve unrelated null values for their owning configuration validators.
        // Map.copyOf rejects the entire aggregate before those validators can fail generically.
        this.environment=java.util.Collections.unmodifiableMap(new java.util.HashMap<>(environment));
        for(String name:java.util.List.of("INTERNAL_GRPC_ENABLED","INTERNAL_RPC_TRANSPORT","INTERNAL_GRPC_BIND_ADDRESS",
                "INTERNAL_GRPC_PORT","INTERNAL_AUTH_KEY","RPC_TLS_TRUSTSTORE_LOCATION","RPC_TLS_TRUSTSTORE_PASSWORD",
                "RPC_TLS_KEYSTORE_LOCATION","RPC_TLS_KEYSTORE_PASSWORD","RPC_TLS_KEY_PASSWORD","INTERNAL_RPC_BALANCING_ENABLED"))
            if(this.environment.containsKey(name)&&this.environment.get(name)==null)
                throw new IllegalArgumentException("Invalid Auth RPC configuration");
        transport=RpcConfiguration.from(this.environment);user=this.environment.get("USER_GRPC_TARGET");primary=this.environment.get("USER_PRIMARY_GRPC_TARGET");sso=this.environment.get("SSO_GRPC_TARGET");coreKey=this.environment.get("INTERNAL_AUTH_KEY");
    }
    static AuthOutboundSettings from(Map<String,String> environment){return new AuthOutboundSettings(environment);}
    boolean selected(){return transport.outboundEnabled();}
    RpcEndpoint user(URI origin){return matching(user,origin,"User RPC target must match configured User origin");}
    RpcEndpoint primary(URI origin){return matching(primary,origin,"User RPC primary must match configured primary origin");}
    RpcEndpoint sso(URI origin){return matching(sso,origin,"SSO RPC target must match configured provider origin");}
    private static RpcEndpoint matching(String target,URI origin,String message){
        var endpoint=RpcEndpoint.parse(target);
        if(origin==null||origin.getHost()==null||!origin.getHost().equalsIgnoreCase(endpoint.host()))throw new IllegalArgumentException(message);
        return endpoint;
    }
    void coreKey(String supplied){if(coreKey==null||supplied==null||!java.security.MessageDigest.isEqual(coreKey.getBytes(java.nio.charset.StandardCharsets.UTF_8),supplied.getBytes(java.nio.charset.StandardCharsets.UTF_8)))throw new IllegalArgumentException("RPC core credential mismatch");}
    @Override public String toString(){return "AuthOutboundSettings[redacted]";}
}
