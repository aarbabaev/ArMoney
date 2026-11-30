package com.arman.bank.sso;

import com.arman.bank.rpc.sso.v1.SsoObservationsRpcGrpc;
import com.arman.bank.rpc.auth.v1.AuthSsoRpcGrpc;
import com.arman.bank.runtime.rpc.*;
import io.grpc.health.v1.HealthGrpc;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.utils.KeycloakModelUtils;
import java.net.URI;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;

/** Factory-owned optional listener and client. No global business credential is ever read. */
final class SsoRpcResources implements AutoCloseable {
    enum StartupStage { ACTIVE_ORIGIN_VALIDATE,OUTBOUND_CHANNEL_OPEN,MODEL_PREPARE,WORKER_POOL,SERVER_OPEN }
    enum StartupFailureClass { ILLEGAL_ARGUMENT,ILLEGAL_STATE,NULL_POINTER,UNSUPPORTED_OPERATION,REJECTED_EXECUTION,
        CONTEXT_NOT_ACTIVE,SECURITY,IO,MODEL,PERSISTENCE,UNKNOWN }
    /** This exception deliberately cannot retain a cause, suppressed values or a stack trace. */
    static final class StartupException extends RuntimeException {
        private final StartupStage stage;
        private final StartupFailureClass failureClass;
        StartupException(StartupStage stage,StartupFailureClass failureClass){
            super("ARMONEY_SSO_RPC_STARTUP stage="+java.util.Objects.requireNonNull(stage).name()+
                " class="+java.util.Objects.requireNonNull(failureClass).name(),null,false,false);
            this.stage=stage;this.failureClass=failureClass;
        }
        StartupStage stage(){return stage;}
        StartupFailureClass failureClass(){return failureClass;}
    }
    static StartupException startupFailure(StartupStage stage,Throwable failure){
        // Inspect type only. Do not consult message, cause, suppressed exceptions or toString.
        StartupFailureClass type;
        if(failure instanceof IllegalArgumentException)type=StartupFailureClass.ILLEGAL_ARGUMENT;
        else if(failure instanceof NullPointerException)type=StartupFailureClass.NULL_POINTER;
        else if(failure instanceof UnsupportedOperationException)type=StartupFailureClass.UNSUPPORTED_OPERATION;
        else if(failure instanceof java.util.concurrent.RejectedExecutionException)type=StartupFailureClass.REJECTED_EXECUTION;
        else if(failure instanceof SecurityException)type=StartupFailureClass.SECURITY;
        else if(failure instanceof java.io.IOException)type=StartupFailureClass.IO;
        else if(failure!=null&&failure.getClass().getName().equals("jakarta.enterprise.context.ContextNotActiveException"))type=StartupFailureClass.CONTEXT_NOT_ACTIVE;
        else if(failure!=null&&failure.getClass().getName().equals("org.keycloak.models.ModelException"))type=StartupFailureClass.MODEL;
        else if(failure!=null&&failure.getClass().getName().equals("jakarta.persistence.PersistenceException"))type=StartupFailureClass.PERSISTENCE;
        else if(failure instanceof IllegalStateException)type=StartupFailureClass.ILLEGAL_STATE;
        else type=StartupFailureClass.UNKNOWN;
        return new StartupException(stage,type);
    }
    record Settings(RpcConfiguration transport,String issuer,String statusKey,String bindingKey,boolean enrollment,boolean codeSession,
                    Map<String,String> outbound,HistoricalNoticeConfiguration notice){
        Settings(RpcConfiguration transport,String issuer,String statusKey,String bindingKey,boolean enrollment,boolean codeSession,Map<String,String> outbound){this(transport,issuer,statusKey,bindingKey,enrollment,codeSession,outbound,HistoricalNoticeConfiguration.off());}
        Settings(RpcConfiguration transport,String issuer,String statusKey,String bindingKey,boolean enrollment,boolean codeSession){
            this(transport,issuer,statusKey,bindingKey,enrollment,codeSession,Map.of());
        }
        Settings{outbound=Map.copyOf(outbound);}
        @Override public String toString(){return "SsoRpcSettings[REDACTED]";}
        boolean hasClient(){return transport.outboundEnabled()&&!outbound.isEmpty();}
        static Settings from(Map<String,String> environment){
            var notice=HistoricalNoticeConfiguration.from(environment);
            boolean listener="true".equals(environment.get("INTERNAL_GRPC_ENABLED"));
            boolean selected="grpc".equals(environment.get("INTERNAL_RPC_TRANSPORT"));
            boolean enrollment="true".equals(environment.get("ARMONEY_VERIFICATION_ENABLED"));
            boolean code="true".equals(environment.get("ARMONEY_LOGIN_PROOF_ENABLED"));
            Map<String,String> transportEnvironment=new HashMap<>();
            for(String name:List.of("INTERNAL_GRPC_ENABLED","INTERNAL_RPC_TRANSPORT","INTERNAL_GRPC_BIND_ADDRESS","INTERNAL_GRPC_PORT",
                "RPC_TLS_TRUSTSTORE_LOCATION","RPC_TLS_TRUSTSTORE_PASSWORD","RPC_TLS_KEYSTORE_LOCATION","RPC_TLS_KEYSTORE_PASSWORD","RPC_TLS_KEY_PASSWORD")){
                String value=environment.get(name);if(value!=null)transportEnvironment.put(name,value);
            }
            if(selected&&!enrollment&&!code&&!notice.enabled)transportEnvironment.put("INTERNAL_RPC_TRANSPORT","http");
            var transport=RpcConfiguration.fromPurpose(transportEnvironment);
            if(!transport.enabled()&&!transport.outboundEnabled())return new Settings(transport,null,null,null,false,false);
            String issuer=null,key=null,binding=null;
            boolean codeSession=false;
            if(listener){
                issuer=environment.getOrDefault("ARMONEY_SSO_RPC_ISSUER",notice.issuer);
                try{var uri=URI.create(issuer);if(!"https".equals(uri.getScheme())||uri.getHost()==null||uri.getUserInfo()!=null
                    ||uri.getQuery()!=null||uri.getFragment()!=null||!"/sso/realms/armoney".equals(uri.getPath())||issuer.length()>512)throw new IllegalArgumentException();}
                catch(RuntimeException invalid){throw new IllegalArgumentException("Invalid SSO RPC issuer");}
                key=environment.get("AUTH_TO_SSO_STATUS_KEY");if(!notice.enabled||key!=null||enrollment||"true".equals(environment.get("ARMONEY_CODE_SESSION_OBSERVATION_ENABLED")))credential(key,512);
                enrollment=flag(environment,"ARMONEY_VERIFICATION_ENABLED");codeSession=flag(environment,"ARMONEY_CODE_SESSION_OBSERVATION_ENABLED");
                binding=enrollment?environment.get("ARMONEY_PROVIDER_BINDING_KEY"):null;if(enrollment)credential(binding,512);
                if(binding!=null&&binding.equals(key))throw new IllegalArgumentException("Distinct observation credentials required");
            }
            Map<String,String> outbound=new HashMap<>();
            if(transport.outboundEnabled()&&(enrollment||code)){
                String origin=environment.get("ARMONEY_AUTH_BRIDGE_URL");
                try{
                    URI base=URI.create(origin);Bridge.validate(base,enrollment?environment.get("SSO_VERIFICATION_BRIDGE_KEY"):environment.get("SSO_LOGIN_PROOF_WRITE_KEY"));
                    RpcEndpoint target=RpcEndpoint.parse(environment.get("AUTH_PRIMARY_GRPC_TARGET"));
                    if(!target.host().equals(base.getHost()))throw new IllegalArgumentException();
                    outbound.put("AUTH_PRIMARY_GRPC_TARGET",environment.get("AUTH_PRIMARY_GRPC_TARGET"));outbound.put("ARMONEY_AUTH_BRIDGE_URL",origin);
                }catch(RuntimeException invalid){throw new IllegalArgumentException("Invalid Auth primary RPC target");}
                if(enrollment){String value=environment.get("SSO_VERIFICATION_BRIDGE_KEY");credential(value,512);outbound.put("SSO_VERIFICATION_BRIDGE_KEY",value);}
                if(code){for(String name:List.of("SSO_LOGIN_PROOF_WRITE_KEY","SSO_CODE_INTENT_LOOKUP_KEY","SSO_LOGIN_PROOF_CONFIRM_KEY")){
                    String value=environment.get(name);credential(value,256);outbound.put(name,value);}
                    if(environment.containsKey("SSO_LOGIN_PROOF_RESOLVE_KEY")){String value=environment.get("SSO_LOGIN_PROOF_RESOLVE_KEY");credential(value,256);outbound.put("SSO_LOGIN_PROOF_RESOLVE_KEY",value);}
                }
            }
            if(notice.enabled)outbound.put("AUTH_PRIMARY_GRPC_TARGET",notice.target);
            return new Settings(transport,issuer,key,binding,enrollment,codeSession,outbound,notice);
        }
        private static boolean flag(Map<String,String> environment,String name){String value=environment.getOrDefault(name,"false");
            if(!value.equals("true")&&!value.equals("false"))throw new IllegalArgumentException("Invalid observation mode");return value.equals("true");}
        private static void credential(String value,int maximum){if(value==null||value.length()<32||value.length()>maximum||!value.matches("[!-~]+"))throw new IllegalArgumentException("Invalid observation credential");}
    }
    static Map<String,String> environment(){
        Map<String,String> result=new HashMap<>();
        for(String name:List.of("INTERNAL_GRPC_ENABLED","INTERNAL_RPC_TRANSPORT","INTERNAL_GRPC_BIND_ADDRESS","INTERNAL_GRPC_PORT",
            "RPC_TLS_TRUSTSTORE_LOCATION","RPC_TLS_TRUSTSTORE_PASSWORD","RPC_TLS_KEYSTORE_LOCATION","RPC_TLS_KEYSTORE_PASSWORD",
            "RPC_TLS_KEY_PASSWORD","ARMONEY_SSO_RPC_ISSUER","AUTH_TO_SSO_STATUS_KEY","ARMONEY_PROVIDER_BINDING_KEY",
            "ARMONEY_VERIFICATION_ENABLED","ARMONEY_CODE_SESSION_OBSERVATION_ENABLED","ARMONEY_LOGIN_PROOF_ENABLED",
            "AUTH_PRIMARY_GRPC_TARGET","ARMONEY_AUTH_BRIDGE_URL","SSO_VERIFICATION_BRIDGE_KEY","SSO_LOGIN_PROOF_WRITE_KEY",
            "SSO_LOGIN_PROOF_RESOLVE_KEY","SSO_CODE_INTENT_LOOKUP_KEY","SSO_LOGIN_PROOF_CONFIRM_KEY",
            "SSO_ISSUER","ARMONEY_HISTORICAL_LOGIN_NOTICE_ENABLED","ARMONEY_HISTORICAL_NOTICE_SOURCES",
            "SSO_TO_AUTH_NOTICE_CANDIDATE_KEY","AUTH_TO_SSO_NOTICE_CONTACT_KEY",
            "ARMONEY_NOTICE_CONTACT_CURRENT_KEY_ID","ARMONEY_NOTICE_CONTACT_CURRENT_KEY","ARMONEY_NOTICE_CONTACT_PREVIOUS_KEY_ID","ARMONEY_NOTICE_CONTACT_PREVIOUS_KEY",
            "ARMONEY_CODE_INTENT_CODE_HMAC_KEYS")){
            String value=System.getenv(name);if(value!=null)result.put(name,value);
        }return result;
    }
    private final ExecutorService workers;
    private final RpcServerHost server;
    private final RpcChannels channel;
    private final AuthSsoRpcClient client;
    private final Settings settings;
    private final HistoricalNoticeClient noticeClient;
    private volatile boolean closed;
    private SsoRpcResources(Settings settings,ExecutorService workers,RpcServerHost server,RpcChannels channel,AuthSsoRpcClient client){
        this.settings=settings;this.workers=workers;this.server=server;this.channel=channel;this.client=client;this.noticeClient=settings.notice().enabled?new HistoricalNoticeClient(channel.channel()):null;
    }
    static SsoRpcResources start(Settings settings,KeycloakSessionFactory factory)throws java.io.IOException{
        if(!settings.transport().enabled()&&!settings.hasClient())throw new IllegalStateException("SSO RPC disabled");
        ExecutorService workers=null;RpcServerHost server=null;RpcChannels channel=null;AuthSsoRpcClient client=null;
        StartupStage stage=StartupStage.ACTIVE_ORIGIN_VALIDATE;
        try{
            if(settings.hasClient()){
                validateActiveOrigin(settings,factory);
                stage=StartupStage.OUTBOUND_CHANNEL_OPEN;
                channel=RpcChannels.openPurpose(settings.transport(),RpcEndpoint.parse(settings.outbound().get("AUTH_PRIMARY_GRPC_TARGET")),clientPolicies(settings));
                client=new AuthSsoRpcClient(channel.channel());
            }
            final RpcChannels ownedChannel=channel;
            if(settings.transport().enabled()){
                stage=StartupStage.MODEL_PREPARE;
                KeycloakModelUtils.runJobInTransaction(factory,session->{SsoObservationRpc.prepare(session,settings.issuer());if(settings.notice().enabled)HistoricalNoticeFlow.profile(session);});
                stage=StartupStage.WORKER_POOL;
                var pool=new ThreadPoolExecutor(4,4,0,TimeUnit.SECONDS,new ArrayBlockingQueue<>(16),r->{
                    var thread=new Thread(r,"sso-private-observation");thread.setDaemon(true);return thread;},new ThreadPoolExecutor.AbortPolicy());workers=pool;
                var policy=settings.statusKey()!=null?RpcMethodPolicy.purpose("x-armoney-auth-status-key",Map.of("auth",List.of(settings.statusKey())),12288,12288,Duration.ofSeconds(4)):RpcMethodPolicy.purpose("x-armoney-notice-contact-key",Map.of("auth-notice",List.of(settings.notice().contactKey)),8192,4096,Duration.ofSeconds(4));
                Map<String,RpcMethodPolicy> policies=new HashMap<>();
                if(settings.statusKey()!=null)for(String method:List.of("ObserveEnrollment","ObserveCodeSession","ObserveMigrationReadiness"))policies.put(SsoObservationsRpcGrpc.SERVICE_NAME+"/"+method,policy);
                policies.put(HealthGrpc.getCheckMethod().getFullMethodName(),policy);
                var services=new ArrayList<io.grpc.BindableService>();if(settings.statusKey()!=null)services.add(new SsoObservationRpc(factory,pool,settings));
                if(settings.notice().enabled){services.add(new HistoricalNoticeContactRpc(factory,pool,settings.notice(),java.time.Clock.systemUTC()));policies.put(com.arman.bank.rpc.sso.v1.SsoHistoricalNoticeRpcGrpc.getObserveHistoricalNoticeContactMethod().getFullMethodName(),RpcMethodPolicy.purpose("x-armoney-notice-contact-key",Map.of("auth-notice",List.of(settings.notice().contactKey)),8192,4096,Duration.ofSeconds(4)));}
                stage=StartupStage.SERVER_OPEN;
                server=RpcServerHost.start(settings.transport(),()->!pool.isShutdown()&&channelReady(ownedChannel)&&modelReady(factory,settings.issuer()),services,policies);
            }
            return new SsoRpcResources(settings,workers,server,channel,client);
        }catch(RuntimeException|java.io.IOException failure){
            var safe=startupFailure(stage,failure);
            try{if(client!=null)client.close();if(server!=null)server.close();if(workers!=null)workers.shutdownNow();if(channel!=null)channel.close();}
            finally{throw safe;}
        }
    }
    private static void validateActiveOrigin(Settings settings,KeycloakSessionFactory factory){
        if(settings.outbound().containsKey("SSO_CODE_INTENT_LOOKUP_KEY")){
            var owner=factory.getProviderFactory(org.keycloak.protocol.LoginProtocol.class,"openid-connect");
            if(!(owner instanceof CodeIntentLoginProtocolFactory actual))throw new IllegalArgumentException("Code-intent owner unavailable");
            var configured=actual.configuration();
            if(!configured.enabled()||!Objects.equals(configured.environment().get("ARMONEY_AUTH_BRIDGE_URL"),settings.outbound().get("ARMONEY_AUTH_BRIDGE_URL")))throw new IllegalArgumentException("Conflicting active Auth origins");
        }
    }
    static Map<String,RpcClientMethodPolicy> clientPolicies(Settings settings){
        var result=new HashMap<String,RpcClientMethodPolicy>();var values=settings.outbound();
        if(values.containsKey("SSO_VERIFICATION_BRIDGE_KEY"))for(String method:List.of("Enroll","EnrollmentStatus","IssueChallenge","ConsumeChallenge"))
            policy(result,method,"x-armoney-sso-bridge-key",values.get("SSO_VERIFICATION_BRIDGE_KEY"));
        if(values.containsKey("SSO_LOGIN_PROOF_WRITE_KEY")){
            policy(result,"StageCodeIntent","x-armoney-login-proof-write-key",values.get("SSO_LOGIN_PROOF_WRITE_KEY"));
            policy(result,"LookupCodeIntentKey","x-armoney-code-intent-lookup-key",values.get("SSO_CODE_INTENT_LOOKUP_KEY"));
            policy(result,"ConfirmCodeIntent","x-armoney-login-proof-confirm-key",values.get("SSO_LOGIN_PROOF_CONFIRM_KEY"));
            if(values.containsKey("SSO_LOGIN_PROOF_RESOLVE_KEY")){
                policy(result,"WriteLoginProof","x-armoney-login-proof-write-key",values.get("SSO_LOGIN_PROOF_WRITE_KEY"));
                policy(result,"ResolveLoginProof","x-armoney-login-proof-resolve-key",values.get("SSO_LOGIN_PROOF_RESOLVE_KEY"));
            }
        }if(settings.notice().enabled)result.put(com.arman.bank.rpc.auth.v1.AuthHistoricalNoticeRpcGrpc.getRegisterCandidateMethod().getFullMethodName(),RpcClientMethodPolicy.purpose("x-armoney-historical-notice-candidate-key",settings.notice().candidateKey,8192,4096,Duration.ofSeconds(4)));return Map.copyOf(result);
    }
    private static void policy(Map<String,RpcClientMethodPolicy> out,String method,String header,String key){out.put(AuthSsoRpcGrpc.SERVICE_NAME+"/"+method,RpcClientMethodPolicy.purpose(header,key,12288,12288,Duration.ofSeconds(4)));}
    HistoricalNoticeClient noticeClient(){if(closed||noticeClient==null)throw new IllegalStateException("Notice unavailable");return noticeClient;}
    AuthSsoRpcClient client(){if(closed||client==null)throw new IllegalStateException("Auth SSO RPC unavailable");return client;}
    Bridge bridge(){return new Bridge(URI.create(settings.outbound().get("ARMONEY_AUTH_BRIDGE_URL")),settings.outbound().get("SSO_VERIFICATION_BRIDGE_KEY"),client()::enrollment);}
    private static boolean modelReady(KeycloakSessionFactory factory,String issuer){try{KeycloakModelUtils.runJobInTransaction(factory,session->SsoObservationRpc.prepare(session,issuer));return true;}catch(RuntimeException unavailable){return false;}}
    private static boolean channelReady(RpcChannels channel){return transportReady(channel==null?null:channel.channel());}
    static boolean transportReady(io.grpc.ManagedChannel channel){
        if(channel==null)return true;
        try{return !channel.isShutdown()&&!channel.isTerminated()&&channel.getState(true)==io.grpc.ConnectivityState.READY;}
        catch(RuntimeException unavailable){return false;}
    }
    boolean ready(){return !closed&&channelReady(channel)&&(server==null||!workers.isShutdown()&&server.isReady());}
    @Override public void close(){closed=true;try{if(noticeClient!=null)noticeClient.close();if(client!=null)client.close();if(server!=null)server.close();}finally{
        if(workers!=null){workers.shutdownNow();try{workers.awaitTermination(5,TimeUnit.SECONDS);}catch(InterruptedException interrupted){Thread.currentThread().interrupt();}}
        if(channel!=null)channel.close();
    }}
}
