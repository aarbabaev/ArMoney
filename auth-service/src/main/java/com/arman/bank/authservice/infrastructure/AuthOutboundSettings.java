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
        this.environment=Map.copyOf(environment);
        transport=RpcConfiguration.from(environment);user=environment.get("USER_GRPC_TARGET");primary=environment.get("USER_PRIMARY_GRPC_TARGET");sso=environment.get("SSO_GRPC_TARGET");coreKey=environment.get("INTERNAL_AUTH_KEY");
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
