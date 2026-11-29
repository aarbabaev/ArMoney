package com.arman.bank.sso;

import org.keycloak.Config;
import org.keycloak.models.*;
import org.keycloak.models.utils.PostMigrationEvent;
import org.keycloak.services.resource.*;

public final class StatusResourceFactory implements RealmResourceProviderFactory {
    private SsoRpcResources.Settings settings;
    private SsoRpcResources rpc;
    private boolean closed;
    public StatusResourceFactory(){}
    StatusResourceFactory(SsoRpcResources.Settings settings){this.settings=settings;}
    @Override public RealmResourceProvider create(KeycloakSession session) {
        return new RealmResourceProvider() {
            @Override public Object getResource() { return new StatusResource(session,StatusResourceFactory.this::rpcReady); }
            @Override public void close() { }
        };
    }
    @Override public String getId() { return "armoney-status"; }
    @Override public void init(Config.Scope config) { settings=SsoRpcResources.Settings.from(SsoRpcResources.environment()); }
    @Override public void postInit(KeycloakSessionFactory factory) {
        // PostMigrationEvent is emitted by runtime bootstrap, not provider augmentation.
        factory.register(event->{if(event instanceof PostMigrationEvent migration&&migration.getFactory()==factory)start(factory);});
    }
    synchronized void start(KeycloakSessionFactory factory){
        if(closed||rpc!=null||settings==null||!settings.transport().enabled()&&!settings.hasClient())return;
        try{rpc=SsoRpcResources.start(settings,factory);}
        catch(Exception failure){throw startupUnavailable(failure);}
    }
    static RuntimeException startupUnavailable(Exception failure){
        if(failure instanceof SsoRpcResources.StartupException safe)return safe;
        return new IllegalStateException("SSO private observation startup unavailable");
    }
    synchronized boolean rpcReady(){return !closed&&settings!=null&&(!settings.transport().enabled()&&!settings.hasClient()||rpc!=null&&rpc.ready());}
    synchronized SsoRpcResources resources(){if(closed||rpc==null)throw new IllegalStateException("SSO RPC resources unavailable");return rpc;}
    static StatusResourceFactory owner(KeycloakSessionFactory factory){
        var owner=factory.getProviderFactory(RealmResourceProvider.class,"armoney-status");
        if(!(owner instanceof StatusResourceFactory actual))throw new IllegalStateException("SSO RPC owner unavailable");return actual;
    }
    @Override public synchronized void close() {if(closed)return;closed=true;if(rpc!=null)rpc.close();}
}
