package com.arman.bank.userservice.infrastructure;

import com.arman.bank.runtime.rpc.RpcEndpoint;
import java.net.URI;
import java.util.Map;

/** A dedicated single endpoint bound to the already configured Auth primary host. */
public final class UserAuthRpcTarget {
    private UserAuthRpcTarget() {}
    public static RpcEndpoint require(Map<String,String> environment,URI primary) {
        var endpoint=RpcEndpoint.parse(environment.get("AUTH_PRIMARY_GRPC_TARGET"));
        if(primary==null||primary.getHost()==null||!primary.getHost().equalsIgnoreCase(endpoint.host()))
            throw new IllegalArgumentException("Auth RPC must use the configured primary host");
        return endpoint;
    }
    public static void validatePrimaries(MigrationBaselineConfiguration migration,LiveUserRevisionConfiguration live) {
        if(migration.enabled()&&live.enabled()&&!migration.authPrimary().getHost().equalsIgnoreCase(live.authOrigin().getHost()))
            throw new IllegalArgumentException("Auth primary hosts must match");
    }
    public static boolean selected(Map<String,String> environment) {
        String transport=environment.getOrDefault("INTERNAL_RPC_TRANSPORT","http");
        if(!transport.equals("http")&&!transport.equals("grpc"))throw new IllegalArgumentException("Invalid INTERNAL_RPC_TRANSPORT");
        return transport.equals("grpc");
    }
}
