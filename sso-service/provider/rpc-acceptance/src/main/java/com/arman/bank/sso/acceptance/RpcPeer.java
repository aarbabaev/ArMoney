package com.arman.bank.sso.acceptance;

import com.arman.bank.rpc.auth.v1.*;
import com.arman.bank.rpc.sso.v1.*;
import com.arman.bank.runtime.rpc.*;
import com.google.common.util.concurrent.*;
import com.sun.net.httpserver.*;
import io.grpc.*;
import io.grpc.stub.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

/** Private typed forwarding peer. Only actual Auth replies can establish successful authority. */
final class RpcPeer implements BindableService,AutoCloseable {
    private final DriverSettings settings;
    private final RpcChannels auth,sso;
    private final ScheduledThreadPoolExecutor timer=new ScheduledThreadPoolExecutor(1);
    private final Set<ListenableFuture<?>> pending=ConcurrentHashMap.newKeySet();
    private final Map<String,AtomicInteger> delays=new ConcurrentHashMap<>(),attempts=new ConcurrentHashMap<>(),sent=new ConcurrentHashMap<>(),discarded=new ConcurrentHashMap<>();
    private final Map<String,AtomicLong> budgets=new ConcurrentHashMap<>();
    private final Set<String> armed=ConcurrentHashMap.newKeySet();
    private final AtomicInteger total=new AtomicInteger(),enrollmentProbes=new AtomicInteger(),sessionProbes=new AtomicInteger();
    private volatile EnrollmentCapture enrollment;
    private volatile com.arman.bank.rpc.sso.v1.SessionBinding session;
    private final PackagedCapture packaged=new PackagedCapture();
    private RpcServerHost host;
    private HttpServer control;
    private ExecutorService controls;
    private final AtomicBoolean managedStarted=new AtomicBoolean();
    private volatile String ordinaryWitness;
    private volatile MigrationWitness migrationWitness;
    private record MigrationWitness(String migration,String stage,String command,String hash,String decision,String baseline,String ack,String owner){@Override public String toString(){return "MigrationWitness[REDACTED]";}}
    private volatile boolean closed;
    private record EnrollmentCapture(EnrollmentBinding binding,String email,String phone){@Override public String toString(){return "EnrollmentCapture[REDACTED]";}}
    RpcPeer(DriverSettings settings)throws Exception{
        this.settings=settings;timer.setRemoveOnCancelPolicy(true);
        RpcChannels upstream=null,provider=null;
        try{
            upstream=RpcChannels.openPurpose(settings.transport(),RpcEndpoint.parse(settings.get("AUTH_BACKEND_TARGET")),settings.authClientPolicies());
            provider=openSso(settings,settings.get("AUTH_TO_SSO_STATUS_KEY"));auth=upstream;sso=provider;
            host=RpcServerHost.start(settings.transport(),()->!closed,List.of(this),settings.authServerPolicies());
            control=HttpServer.create(new InetSocketAddress("0.0.0.0",9091),16);
            controls=new ThreadPoolExecutor(2,2,0,TimeUnit.SECONDS,new ArrayBlockingQueue<>(16),r->{var t=new Thread(r,"rpc-acceptance-control");t.setDaemon(true);return t;},new ThreadPoolExecutor.AbortPolicy());
            control.setExecutor(controls);control.createContext("/control",this::control);control.start();
        }catch(Exception failure){if(control!=null)control.stop(0);if(controls!=null)controls.shutdownNow();if(host!=null)host.close();if(provider!=null)provider.close();if(upstream!=null)upstream.close();timer.shutdownNow();throw new IllegalStateException("Acceptance peer unavailable");}
    }
    static RpcChannels openSso(DriverSettings settings,String credential)throws Exception{
        var policy=RpcClientMethodPolicy.purpose("x-armoney-auth-status-key",credential,12288,12288,Duration.ofSeconds(4));
        var policies=new HashMap<String,RpcClientMethodPolicy>();for(String name:List.of("ObserveEnrollment","ObserveCodeSession","ObserveMigrationReadiness"))policies.put(SsoObservationsRpcGrpc.SERVICE_NAME+"/"+name,policy);
        policies.put(io.grpc.health.v1.HealthGrpc.getCheckMethod().getFullMethodName(),policy);
        return RpcChannels.openPurpose(settings.transport(),RpcEndpoint.parse(settings.get("SSO_TARGET")),policies);
    }
    @Override public ServerServiceDefinition bindService(){
        var builder=ServerServiceDefinition.builder(AuthSsoRpcGrpc.SERVICE_NAME);
        for(var descriptor:AuthSsoRpcGrpc.getServiceDescriptor().getMethods())bind(builder,descriptor);
        return builder.build();
    }
    private <Q,A> void bind(ServerServiceDefinition.Builder builder,MethodDescriptor<Q,A> descriptor){
        builder.addMethod(descriptor,ServerCalls.asyncUnaryCall((request,response)->forward(descriptor,request,response)));
    }
    private <Q,A> void forward(MethodDescriptor<Q,A> method,Q request,StreamObserver<A> response){
        String name=method.getBareMethodName();Context context=Context.current();
        if(closed||total.incrementAndGet()>512){response.onError(Status.RESOURCE_EXHAUSTED.asRuntimeException());return;}
        attempts.computeIfAbsent(name,k->new AtomicInteger()).incrementAndGet();
        long remaining=context.getDeadline()==null?4_000_000_000L:Math.min(4_000_000_000L,context.getDeadline().timeRemaining(TimeUnit.NANOSECONDS));
        budgets.computeIfAbsent(name,k->new AtomicLong()).set(Math.max(0,remaining/1_000_000L));
        if(remaining<=0){response.onError(Status.DEADLINE_EXCEEDED.asRuntimeException());return;}
        capture(request);
        if(request instanceof AuthSsoEnrollRequest){try{observeEnrollment();}catch(RuntimeException unavailable){response.onError(Status.UNAVAILABLE.asRuntimeException());return;}}
        int delay=delays.computeIfAbsent(name,k->new AtomicInteger()).getAndSet(0);
        var future=ClientCalls.futureUnaryCall(auth.channel().newCall(method,CallOptions.DEFAULT.withDeadlineAfter(remaining,TimeUnit.NANOSECONDS)),request);
        pending.add(future);context.addListener(ignored->future.cancel(true),Runnable::run);
        Futures.addCallback(future,new FutureCallback<A>(){
            @Override public void onSuccess(A actualReply){
                pending.remove(future);
                Runnable deliver=context.wrap(()->{
                    if(closed||context.isCancelled()){discarded.computeIfAbsent(name,k->new AtomicInteger()).incrementAndGet();return;}
                    if(request instanceof AuthSsoProofWrite proof&&actualReply instanceof AuthSsoWriteProofReply ack
                        &&ack.hasProof()&&ack.getProof().hasState()&&ack.getProof().getState()==AuthSsoProofState.SSO_RECORDED)
                        packaged.record(sessionBinding(proof));
                    sent.computeIfAbsent(name,k->new AtomicInteger()).incrementAndGet();response.onNext(actualReply);response.onCompleted();
                });
                try{var scheduled=timer.schedule(deliver,delay,TimeUnit.MILLISECONDS);context.addListener(ignored->{if(scheduled.cancel(false))discarded.computeIfAbsent(name,k->new AtomicInteger()).incrementAndGet();},Runnable::run);}
                catch(RejectedExecutionException closing){if(!context.isCancelled())response.onError(Status.UNAVAILABLE.asRuntimeException());}
            }
            @Override public void onFailure(Throwable failure){pending.remove(future);if(!context.isCancelled())response.onError(Status.fromCode(Status.fromThrowable(failure).getCode()).asRuntimeException());}
        },MoreExecutors.directExecutor());
    }
    private void capture(Object request){
        if(request instanceof AuthSsoEnrollRequest value&&value.hasBinding()){
            var b=value.getBinding();enrollment=new EnrollmentCapture(EnrollmentBinding.newBuilder().setIssuer(b.getIssuer()).setSubject(b.getSubject()).setClientId(b.getClientId())
                .setProviderRootSessionId(b.getProviderRootSessionId()).setProviderTabId(b.getProviderTabId()).setAuthenticationSessionId(b.getAuthenticationSessionId()).build(),value.getEmail(),value.getPhoneNumber());
        }
        if(request instanceof AuthSsoProofWrite value)session=com.arman.bank.rpc.sso.v1.SessionBinding.newBuilder().setIssuer(value.getIssuer()).setSubject(value.getSubject())
            .setClientId(value.getClientId()).setUserSessionId(value.getUserSessionId()).build();
    }
    private static com.arman.bank.rpc.sso.v1.SessionBinding sessionBinding(AuthSsoProofWrite value){
        return com.arman.bank.rpc.sso.v1.SessionBinding.newBuilder().setIssuer(value.getIssuer()).setSubject(value.getSubject())
            .setClientId(value.getClientId()).setUserSessionId(value.getUserSessionId()).build();
    }
    static final class PackagedCapture {
        private boolean attempted,armed;
        private com.arman.bank.rpc.sso.v1.SessionBinding binding;
        synchronized void arm(){if(attempted)throw DriverSettings.refused();attempted=true;armed=true;}
        synchronized void record(com.arman.bank.rpc.sso.v1.SessionBinding value){if(armed){binding=value;armed=false;}}
        synchronized com.arman.bank.rpc.sso.v1.SessionBinding binding(){if(binding==null)throw DriverSettings.refused();return binding;}
        @Override public String toString(){return "PackagedSessionCapture[REDACTED]";}
    }
    static String bindingTag(String key,com.arman.bank.rpc.sso.v1.SessionBinding value){
        try{
            var mac=Mac.getInstance("HmacSHA256");mac.init(new SecretKeySpec(key.getBytes(StandardCharsets.US_ASCII),"HmacSHA256"));
            mac.update("armoney-packaged-session-v1\n".getBytes(StandardCharsets.US_ASCII));
            for(String text:List.of(value.getIssuer(),value.getSubject(),value.getUserSessionId())){
                byte[] bytes=text.getBytes(StandardCharsets.UTF_8);mac.update(ByteBuffer.allocate(4).putInt(bytes.length).array());mac.update(bytes);
            }
            return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal());
        }catch(java.security.GeneralSecurityException unavailable){throw DriverSettings.refused();}
    }
    private String packagedObservation(){
        var captured=packaged.binding();String state;
        try{
            var facts=stub().observeCodeSession(captured);
            if(!facts.hasBinding()||!facts.getBinding().equals(captured)||!facts.hasEnabled()||!facts.getEnabled()
                ||!facts.hasUserSessionActive()||!facts.getUserSessionActive()||!facts.hasClientSessionActive()||!facts.getClientSessionActive()
                ||!facts.hasObservedAt()||!facts.hasValidUntil()||!Instant.parse(facts.getValidUntil()).isAfter(Instant.parse(facts.getObservedAt())))throw DriverSettings.refused();
            state="ACTIVE";
        }catch(StatusRuntimeException unavailable){
            if(!observationRejected(unavailable))throw unavailable;
            state="REJECTED_UNAVAILABLE";
        }
        return "{\"state\":\""+state+"\",\"binding_tag\":\""+bindingTag(settings.get("CONTROL_KEY"),captured)+"\"}";
    }
    static boolean observationRejected(StatusRuntimeException failure){
        return failure.getStatus().getCode()==Status.Code.UNAVAILABLE&&"Observation unavailable".equals(failure.getStatus().getDescription());
    }
    void arm(String operation,int milliseconds){
        String method=switch(operation){case "stage"->"StageCodeIntent";case "lookup"->"LookupCodeIntentKey";case "confirm"->"ConfirmCodeIntent";default->throw DriverSettings.refused();};
        if(milliseconds<1||milliseconds>3900||!armed.add(method))throw DriverSettings.refused();delays.computeIfAbsent(method,k->new AtomicInteger()).set(milliseconds);
    }
    private SsoObservationsRpcGrpc.SsoObservationsRpcBlockingStub stub(){return RpcCalls.boundedPurpose(SsoObservationsRpcGrpc.newBlockingStub(sso.channel()),Duration.ofSeconds(4));}
    private void observeEnrollment(){
        var captured=enrollment;if(captured==null)throw DriverSettings.refused();var facts=stub().observeEnrollment(captured.binding());
        if(!facts.hasBinding()||!facts.getBinding().equals(captured.binding())||!facts.hasEnabled()||!facts.getEnabled()||!facts.hasAuthenticationSessionActive()||!facts.getAuthenticationSessionActive()
            ||!facts.hasEmail()||!facts.getEmail().equals(captured.email())||!facts.hasPhoneNumber()||!facts.getPhoneNumber().equals(captured.phone())
            ||!facts.hasAuthenticationSessionExpiresAt()||!Instant.now().isBefore(Instant.parse(facts.getAuthenticationSessionExpiresAt())))throw DriverSettings.refused();
        enrollmentProbes.incrementAndGet();
    }
    private void observeSession(){
        var captured=session;if(captured==null)throw DriverSettings.refused();var facts=stub().observeCodeSession(captured);
        if(!facts.hasBinding()||!facts.getBinding().equals(captured)||!facts.hasEnabled()||!facts.getEnabled()||!facts.hasUserSessionActive()||!facts.getUserSessionActive()
            ||!facts.hasClientSessionActive()||!facts.getClientSessionActive()||!facts.hasObservedAt()||!facts.hasValidUntil()
            ||!Instant.parse(facts.getValidUntil()).isAfter(Instant.parse(facts.getObservedAt())))throw DriverSettings.refused();sessionProbes.incrementAndGet();
    }
    private void control(HttpExchange exchange){
        try{
            var supplied=exchange.getRequestHeaders().get("X-ArMoney-Rpc-Control-Key");
            if(supplied==null||supplied.size()!=1||supplied.getFirst().length()>512||!MessageDigest.isEqual(supplied.getFirst().getBytes(StandardCharsets.US_ASCII),settings.get("CONTROL_KEY").getBytes(StandardCharsets.US_ASCII))){reply(exchange,401,"{}");return;}
            if(exchange.getRequestURI().getRawQuery()!=null||exchange.getRequestHeaders().containsKey("Transfer-Encoding")){reply(exchange,400,"{}");return;}
            if(List.of("/control/managed-session","/control/retain-ordinary-session","/control/migration-readback").contains(exchange.getRequestURI().getPath())){
                if(!exchange.getRequestMethod().equals("POST")){reply(exchange,400,"{}");return;}
                var lengths=exchange.getRequestHeaders().get("Content-Length");
                if(lengths==null||lengths.size()!=1||!lengths.getFirst().matches("[1-9][0-9]{0,4}")){reply(exchange,400,"{}");return;}
                int size=Integer.parseInt(lengths.getFirst());if(size>12288){reply(exchange,400,"{}");return;}
                byte[] bytes=exchange.getRequestBody().readNBytes(size+1);
                if(bytes.length!=size){reply(exchange,400,"{}");return;}
                String content=new String(bytes,StandardCharsets.US_ASCII);
                String operation=exchange.getRequestURI().getPath();
                if(operation.equals("/control/migration-readback")){migrationPositive(content);reply(exchange,200,"{\"state\":\"purpose_reads_verified\"}");return;}
                String token=managedToken(content);
                if(operation.equals("/control/retain-ordinary-session")){retainOrdinary(token);reply(exchange,200,"{\"state\":\"ordinary_session_retained\"}");return;}
                managedSession(token);reply(exchange,200,"{\"cases\":[\"managed_session_cross_node_validation\",\"verified_registration_sms_contact\",\"managed_logout_cross_node_revocation\"]}");return;
            }
            var requestLength=exchange.getRequestHeaders().get("Content-Length");
            if(requestLength!=null&&(requestLength.size()!=1||!requestLength.getFirst().equals("0"))){reply(exchange,400,"{}");return;}
            String path=exchange.getRequestURI().getPath();
            if(exchange.getRequestMethod().equals("GET")&&path.equals("/control/state")){reply(exchange,200,state());return;}
            var length=exchange.getRequestHeaders().get("Content-Length");
            if(!exchange.getRequestMethod().equals("POST")||length==null||length.size()!=1||!length.getFirst().equals("0")){reply(exchange,400,"{}");return;}
            if(path.startsWith("/control/packaged-")){
                if(!settings.mode().equals("packaged-peer")){reply(exchange,404,"{}");return;}
                if(path.equals("/control/packaged-arm-session")){packaged.arm();reply(exchange,200,"{\"state\":\"capture_armed\"}");return;}
                if(path.equals("/control/packaged-observe-session")){reply(exchange,200,packagedObservation());return;}
                if(path.equals("/control/packaged-health")){
                    var health=RpcCalls.boundedPurpose(io.grpc.health.v1.HealthGrpc.newBlockingStub(sso.channel()),Duration.ofSeconds(4));
                    if(health.check(io.grpc.health.v1.HealthCheckRequest.newBuilder().setService(SsoObservationsRpcGrpc.SERVICE_NAME).build()).getStatus()!=io.grpc.health.v1.HealthCheckResponse.ServingStatus.SERVING)throw DriverSettings.refused();
                    reply(exchange,200,"{\"serving\":true}");return;
                }
                if(path.equals("/control/packaged-positive-control")){
                    var current=session;if(current==null||current.equals(packaged.binding()))throw DriverSettings.refused();
                    observeSession();
                    var health=RpcCalls.boundedPurpose(io.grpc.health.v1.HealthGrpc.newBlockingStub(sso.channel()),Duration.ofSeconds(4));
                    if(health.check(io.grpc.health.v1.HealthCheckRequest.newBuilder().setService(SsoObservationsRpcGrpc.SERVICE_NAME).build()).getStatus()!=io.grpc.health.v1.HealthCheckResponse.ServingStatus.SERVING)throw DriverSettings.refused();
                    reply(exchange,200,"{\"state\":\"ACTIVE\",\"binding_tag\":\""+bindingTag(settings.get("CONTROL_KEY"),current)+"\"}");return;
                }
                reply(exchange,404,"{}");return;
            }
            if(path.equals("/control/migration-outage")){migrationOutage();reply(exchange,200,"{\"state\":\"pinned_outage_verified\"}");return;}
            if(path.equals("/control/observe-enrollment"))observeEnrollment();
            else if(path.equals("/control/observe-session"))observeSession();
            else if(path.matches("/control/arm/(stage|lookup|confirm)/[1-9][0-9]{0,3}")){var parts=path.split("/");arm(parts[3],Integer.parseInt(parts[4]));}
            else {reply(exchange,404,"{}");return;}
            reply(exchange,200,state());
        }catch(OutageFailure failure){try{reply(exchange,503,failure.document());}catch(Exception ignored){exchange.close();}}
        catch(Exception unavailable){try{reply(exchange,503,"{}");}catch(Exception ignored){exchange.close();}}
    }
    static String managedToken(String raw){
        // Closed one-field JSON: no escapes, duplicates, unknown keys or whitespace variants.
        String prefix="{\"provider_token\":\"",suffix="\"}";
        if(!raw.startsWith(prefix)||!raw.endsWith(suffix)||raw.length()>12288)throw DriverSettings.refused();
        String token=raw.substring(prefix.length(),raw.length()-suffix.length());
        if(!token.matches("[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+"))throw DriverSettings.refused();
        return token;
    }
    private void managedSession(String providerToken)throws Exception{
        var expected=enrollment;requireManaged(expected!=null&&managedStarted.compareAndSet(false,true));
        try(var primary=RpcChannels.open(settings.coreTransport(),RpcEndpoint.parse(settings.get("AUTH_BACKEND_TARGET")));
            var secondary=RpcChannels.open(settings.coreTransport(),RpcEndpoint.parse(settings.get("AUTH_SECONDARY_TARGET")))){
            var a=AuthRpcGrpc.newBlockingStub(primary.channel());
            var b=AuthRpcGrpc.newBlockingStub(secondary.channel());
            var bank=RpcCalls.withContext(RpcCalls.bounded(a,Duration.ofSeconds(4)),null,null,"Bearer "+providerToken).exchangeSso(com.arman.bank.rpc.auth.v1.Empty.getDefaultInstance());
            requireManaged(bank.hasSession()&&bank.getSession().hasAccessToken()&&bank.getSession().getAccessToken().matches("[A-Za-z0-9_-]{43}"));
            String bearer="Bearer "+bank.getSession().getAccessToken();
            var identity=RpcCalls.withContext(RpcCalls.bounded(b,Duration.ofSeconds(4)),null,null,bearer).validateSession(com.arman.bank.rpc.auth.v1.Empty.getDefaultInstance());
            requireManaged(identity.hasIdentity()&&identity.getIdentity().hasId());
            String owner=identity.getIdentity().getId();java.util.UUID.fromString(owner);
            var contact=RpcCalls.bounded(a,Duration.ofSeconds(4)).getSmsContact(SmsContactRequest.newBuilder().setTargetIdentityId(owner).build());
            requireManaged(contact.hasContact()&&contact.getContact().hasIdentityId()&&contact.getContact().getIdentityId().equals(owner)
                &&contact.getContact().hasPhoneNumber()&&contact.getContact().getPhoneNumber().equals(expected.phone())
                &&contact.getContact().hasPhoneVerified()&&contact.getContact().getPhoneVerified()
                &&contact.getContact().hasContactVersion()&&contact.getContact().getContactVersion()>0);
            var logout=RpcCalls.withContext(RpcCalls.bounded(b,Duration.ofSeconds(4)),null,null,bearer).logout(com.arman.bank.rpc.auth.v1.Empty.getDefaultInstance());
            requireManaged(logout.hasSuccess());
            var denied=RpcCalls.withContext(RpcCalls.bounded(a,Duration.ofSeconds(4)),null,null,bearer).validateSession(com.arman.bank.rpc.auth.v1.Empty.getDefaultInstance());
            requireManaged(denied.hasRejection()&&denied.getRejection().hasCode()&&denied.getRejection().getCode()==RejectionCode.INVALID_CREDENTIALS);
        }
    }
    private static void requireManaged(boolean value){if(!value)throw DriverSettings.refused();}
    private synchronized void retainOrdinary(String token)throws Exception{
        requireManaged(ordinaryWitness==null);
        try(var channel=RpcChannels.open(settings.coreTransport(),RpcEndpoint.parse(settings.get("AUTH_BACKEND_TARGET")))){
            var stub=RpcCalls.withContext(RpcCalls.bounded(AuthRpcGrpc.newBlockingStub(channel.channel()),Duration.ofSeconds(4)),null,null,"Bearer "+token);
            var reply=stub.exchangeSso(com.arman.bank.rpc.auth.v1.Empty.getDefaultInstance());
            requireManaged(reply.hasSession()&&reply.getSession().hasAccessToken()&&reply.getSession().getAccessToken().matches("[A-Za-z0-9_-]{43}"));
            ordinaryWitness=reply.getSession().getAccessToken();
        }
        ordinaryHealthy();
    }
    private void ordinaryHealthy()throws Exception{
        requireManaged(ordinaryWitness!=null);
        try(var channel=RpcChannels.open(settings.coreTransport(),RpcEndpoint.parse(settings.get("AUTH_SECONDARY_TARGET")))){
            var reply=RpcCalls.withContext(RpcCalls.bounded(AuthRpcGrpc.newBlockingStub(channel.channel()),Duration.ofSeconds(4)),null,null,"Bearer "+ordinaryWitness).validateSession(com.arman.bank.rpc.auth.v1.Empty.getDefaultInstance());
            requireManaged(reply.hasIdentity()&&reply.getIdentity().hasId());
        }
    }
    static Map<String,String> migrationInput(String raw){
        var keys=List.of("migration_id","stage_operation_id","command_id","payload_hash","decision_id","baseline_hash","stage_ack_hash","identity_id");
        StringBuilder pattern=new StringBuilder("\\{");
        for(int i=0;i<keys.size();i++){
            if(i>0)pattern.append(',');
            pattern.append(java.util.regex.Pattern.quote("\""+keys.get(i)+"\":\"")).append("([a-f0-9-]{1,64})").append(java.util.regex.Pattern.quote("\""));
        }
        pattern.append("\\}");var matcher=java.util.regex.Pattern.compile(pattern.toString()).matcher(raw);requireManaged(matcher.matches());
        var values=new LinkedHashMap<String,String>();for(int i=0;i<keys.size();i++){
            String key=keys.get(i),value=matcher.group(i+1);
            if(key.endsWith("hash"))requireManaged(value.matches("[a-f0-9]{64}"));
            else requireManaged(UUID.fromString(value).toString().equals(value)&&!UUID.fromString(value).equals(new UUID(0,0)));
            values.put(key,value);
        }return Map.copyOf(values);
    }
    private RpcChannels migrationChannel()throws Exception{
        var policy=RpcClientMethodPolicy.purpose("x-armoney-migration-decision-key",settings.get("MIGRATION_DECISION_KEY"),12288,12288,Duration.ofSeconds(3));
        return RpcChannels.openPurpose(settings.transport(),RpcEndpoint.parse(settings.get("AUTH_BACKEND_TARGET")),Map.of(
            AuthMigrationRpcGrpc.getGetDecisionMethod().getFullMethodName(),policy,AuthMigrationRpcGrpc.getGetPublicationEvidenceMethod().getFullMethodName(),policy));
    }
    private MigrationDecisionRequest decisionRequest(MigrationWitness w){return MigrationDecisionRequest.newBuilder().setMigrationId(w.migration()).setStageOperationId(w.stage()).setCommandId(w.command()).setPayloadHash(w.hash()).build();}
    private MigrationEvidenceRequest evidenceRequest(MigrationWitness w){return MigrationEvidenceRequest.newBuilder().setMigrationId(w.migration()).setStageOperationId(w.stage()).setCommandId(w.command()).setPayloadHash(w.hash()).setDecisionId(w.decision()).build();}
    private synchronized void migrationPositive(String raw)throws Exception{
        requireManaged(migrationWitness==null);var v=migrationInput(raw);
        var w=new MigrationWitness(v.get("migration_id"),v.get("stage_operation_id"),v.get("command_id"),v.get("payload_hash"),v.get("decision_id"),v.get("baseline_hash"),v.get("stage_ack_hash"),v.get("identity_id"));
        try(var channel=migrationChannel()){
            var stub=AuthMigrationRpcGrpc.newBlockingStub(channel.channel());
            var decision=RpcCalls.boundedPurpose(stub,Duration.ofSeconds(3)).getDecision(decisionRequest(w));
            requireManaged(decision.hasDecision());var d=decision.getDecision();
            requireManaged(d.hasDecisionId()&&d.getDecisionId().equals(w.decision())&&d.hasMigrationId()&&d.getMigrationId().equals(w.migration())&&d.hasStageOperationId()&&d.getStageOperationId().equals(w.stage())&&d.hasPayloadHash()&&d.getPayloadHash().equals(w.hash())&&d.hasState()&&d.getState()==MigrationPublicationState.PUBLICATION_AUTHORIZED);
            var evidence=RpcCalls.boundedPurpose(stub,Duration.ofSeconds(3)).getPublicationEvidence(evidenceRequest(w));
            requireManaged(evidence.hasEvidence());var e=evidence.getEvidence();
            requireManaged(e.hasProtocolVersion()&&e.getProtocolVersion()==1&&e.hasDecisionId()&&e.getDecisionId().equals(w.decision())&&e.hasMigrationId()&&e.getMigrationId().equals(w.migration())&&e.hasStageOperationId()&&e.getStageOperationId().equals(w.stage())&&e.hasIdentityId()&&e.getIdentityId().equals(w.owner())&&e.hasPayloadHash()&&e.getPayloadHash().equals(w.hash())&&e.hasBaselineHash()&&e.getBaselineHash().equals(w.baseline())&&e.hasStageAckHash()&&e.getStageAckHash().equals(w.ack())&&e.hasState()&&e.getState()==MigrationPublicationState.PUBLICATION_AUTHORIZED);
            requireManaged(e.hasEmailContactVersion()&&e.getEmailContactVersion()>0&&e.hasEmailDigest()&&e.getEmailDigest().matches("[a-f0-9]{64}")
                &&e.hasEmailReceiptId()&&UUID.fromString(e.getEmailReceiptId()).toString().equals(e.getEmailReceiptId())&&e.hasEmailReceiptGeneration()&&e.getEmailReceiptGeneration()>0
                &&e.hasPhoneReceiptId()&&UUID.fromString(e.getPhoneReceiptId()).toString().equals(e.getPhoneReceiptId())&&e.hasPhoneReceiptGeneration()&&e.getPhoneReceiptGeneration()>0
                &&e.hasReceiptSnapshotHash()&&e.getReceiptSnapshotHash().matches("[a-f0-9]{64}")&&e.hasPolicyVersion()&&e.getPolicyVersion()>0);
        }
        migrationWitness=w;
    }
    enum OutageStep { CONTEXT,ORDINARY_BEFORE,CHANNEL_OPEN,DECISION,EVIDENCE,CHANNEL_CLOSE,ORDINARY_AFTER }
    static final class OutageFailure extends RuntimeException {
        private final OutageStep step;private final String code;
        OutageFailure(OutageStep step,Exception failure){
            super("Purpose outage witness failed",null,false,false);this.step=Objects.requireNonNull(step);
            code=failure instanceof StatusRuntimeException grpc?grpc.getStatus().getCode().name():
                failure instanceof StatusException grpc?grpc.getStatus().getCode().name():"LOCAL_CHECK";
        }
        String document(){return "{\"diagnostic\":\"PURPOSE_OUTAGE_V1\",\"step\":\""+step.name()+"\",\"grpc_code\":\""+code+"\"}";}
    }
    // Only the physical-primary-stop witness uses this transport classification.
    // Each call retains its existing 3s cap within the original request anchor.
    static boolean stoppedPrimaryTransportFailure(Status.Code code){
        return code==Status.Code.UNAVAILABLE||code==Status.Code.DEADLINE_EXCEEDED;
    }
    private synchronized void migrationOutage()throws Exception{
        OutageStep step=OutageStep.CONTEXT;
        try{
            var w=migrationWitness;requireManaged(w!=null);step=OutageStep.ORDINARY_BEFORE;ordinaryHealthy();
            step=OutageStep.CHANNEL_OPEN;
            try(var channel=migrationChannel()){
                var stub=AuthMigrationRpcGrpc.newBlockingStub(channel.channel());
                step=OutageStep.DECISION;
                try{RpcCalls.boundedPurpose(stub,Duration.ofSeconds(3)).getDecision(decisionRequest(w));throw DriverSettings.refused();}catch(StatusRuntimeException error){if(!stoppedPrimaryTransportFailure(error.getStatus().getCode()))throw error;}
                step=OutageStep.EVIDENCE;
                try{RpcCalls.boundedPurpose(stub,Duration.ofSeconds(3)).getPublicationEvidence(evidenceRequest(w));throw DriverSettings.refused();}catch(StatusRuntimeException error){if(!stoppedPrimaryTransportFailure(error.getStatus().getCode()))throw error;}
                step=OutageStep.CHANNEL_CLOSE;
            }
            step=OutageStep.ORDINARY_AFTER;ordinaryHealthy();
        }catch(Exception failure){throw new OutageFailure(step,failure);}
    }
    private String state(){
        var out=new StringBuilder("{\"captured_enrollment\":").append(enrollment!=null).append(",\"captured_session\":").append(session!=null)
            .append(",\"enrollment_probes\":").append(enrollmentProbes.get()).append(",\"session_probes\":").append(sessionProbes.get()).append(",\"methods\":{");
        boolean first=true;for(String name:List.of("Enroll","EnrollmentStatus","IssueChallenge","ConsumeChallenge","WriteLoginProof","ResolveLoginProof","StageCodeIntent","LookupCodeIntentKey","ConfirmCodeIntent")){
            if(!first)out.append(',');first=false;out.append('"').append(name).append("\":{\"attempts\":").append(attempts.getOrDefault(name,new AtomicInteger()).get())
                .append(",\"sent\":").append(sent.getOrDefault(name,new AtomicInteger()).get()).append(",\"discarded\":").append(discarded.getOrDefault(name,new AtomicInteger()).get())
                .append(",\"admitted_budget_ms\":").append(budgets.getOrDefault(name,new AtomicLong()).get()).append('}');
        }return out.append("}}").toString();
    }
    private static void reply(HttpExchange exchange,int status,String body)throws Exception{byte[] bytes=body.getBytes(StandardCharsets.US_ASCII);exchange.getResponseHeaders().set("Content-Type","application/json");exchange.getResponseHeaders().set("Cache-Control","no-store");exchange.sendResponseHeaders(status,bytes.length);try(var stream=exchange.getResponseBody()){stream.write(bytes);}finally{exchange.close();}}
    @Override public synchronized void close(){if(closed)return;closed=true;if(control!=null)control.stop(0);if(controls!=null)controls.shutdownNow();if(host!=null)host.close();pending.forEach(future->future.cancel(true));timer.shutdownNow();sso.close();auth.close();enrollment=null;session=null;ordinaryWitness=null;migrationWitness=null;}
}
