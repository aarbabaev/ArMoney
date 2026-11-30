package com.arman.bank.authservice.infrastructure;

import com.fasterxml.jackson.databind.*;
import io.javalin.Javalin;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;

/** Disposable test artifact only. Never registered by AuthMain.
 * Baseline v2 capabilities describe PREFIX only. Optional NOTICE_PATH is an independent
 * v1 read-only evidence namespace, explicitly enabled by the isolated test launcher. */
public final class ProductionProviderAcceptanceController implements AutoCloseable {
    static final String PREFIX="/fixture/production-provider/", HEADER="X-ArMoney-Production-Acceptance-Key";
    static final List<String> OPERATIONS=List.of("capabilities","outcomes","read_delivery","remove_policy","restore_policy");
    static final ObjectMapper JSON=new ObjectMapper().enable(com.fasterxml.jackson.core.JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
        .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    static final class Rejected extends RuntimeException {
        final int status;
        Rejected(int status){super("production_acceptance_rejected");this.status=status;}
    }
    static final class Deadline {
        private final long end=System.nanoTime()+TimeUnit.SECONDS.toNanos(4);
        long remaining(){long left=end-System.nanoTime();if(left<=0||Thread.currentThread().isInterrupted())throw new Rejected(503);return left;}
        long millis(){return Math.max(1,TimeUnit.NANOSECONDS.toMillis(remaining()));}
    }
    interface Operations {
        default void observeDelivery(String purpose,ReadObservation observation) {}
        default Map<String,?> delivery(String purpose,Deadline deadline,ReadObservation observation) throws Exception {return delivery(purpose,deadline);}
        default Map<String,?> notices(Deadline deadline){throw new Rejected(503);}
        Map<String,?> delivery(String purpose,Deadline deadline) throws Exception;
        Map<String,?> outcomes(Deadline deadline) throws Exception;
        void removePolicy(Deadline deadline) throws Exception;
        void restorePolicy(Deadline deadline) throws Exception;
    }
    enum ReadStage { ADMISSION,DB_ACCEPTANCE,CAPTURE,METADATA,FENCE,READY,CLOSED }
    enum ReadFailureKind { DEADLINE,INTERRUPTED,SQL_OR_UNAVAILABLE,OTHER }
    enum WorkerState { NOT_CLAIMED,CLAIMED,VALIDATED,TRANSPORT_REJECTED,TRANSPORT_ACK,RECEIVE_REJECTED,CAPTURED,FINISH_REJECTED,ACCEPTED,BLOCKED }
    enum SmtpHealth { HEALTHY,FAILED_BEFORE_ACK,FAILED_AFTER_ACK,CLOSED }
    enum ChallengeState { UNOBSERVED,ENROLLMENT_MISSING,NONE,PENDING_DELIVERY,OPEN,CONSUMED,SUPERSEDED,LOCKED,DELIVERY_FAILED,EXPIRED,UNKNOWN }
    enum OutboxState { UNOBSERVED,NONE,PENDING,LEASED,RETRY_WAIT,ACCEPTED,FAILED,EXPIRED,UNKNOWN }
    enum AttemptBucket { UNOBSERVED,NONE,ZERO,NONZERO,UNKNOWN }
    record DbFacts(ChallengeState challenge,OutboxState outbox,AttemptBucket attempts) {
        static DbFacts unobserved(){return new DbFacts(ChallengeState.UNOBSERVED,OutboxState.UNOBSERVED,AttemptBucket.UNOBSERVED);}
        static DbFacts unknown(){return new DbFacts(ChallengeState.UNKNOWN,OutboxState.UNKNOWN,AttemptBucket.UNKNOWN);}
    }
    record ReadFacts(WorkerState worker,SmtpHealth smtp) {}
    record ReadSnapshot(ReadStage stage,ReadFailureKind kind,ReadFacts facts,String purpose,DbFacts database) {
        Map<String,?> body(){return Map.of("diagnostic","NATIVE_DELIVERY_READ_V3","read_stage",stage.name(),"failure_kind",kind.name(),"worker_state",facts.worker().name(),"smtp_health",facts.smtp().name(),"read_purpose",purpose,"challenge_state",database.challenge().name(),"outbox_state",database.outbox().name(),"attempt_bucket",database.attempts().name());}
    }
    /** One admitted request only; never shared between targets or worker attempts. */
    static final class ReadObservation {
        private ReadStage stage=ReadStage.ADMISSION;
        private ReadSnapshot failure;
        private final String purpose;
        private DbFacts database=DbFacts.unobserved();
        ReadObservation(String purpose){if(purpose==null||!Set.of("REGISTRATION_EMAIL","REGISTRATION_PHONE").contains(purpose))throw new Rejected(400);this.purpose=purpose;}
        synchronized void database(DbFacts value){if(failure==null)database=Objects.requireNonNull(value);}
        private java.util.function.Supplier<ReadFacts> facts=()->new ReadFacts(WorkerState.NOT_CLAIMED,SmtpHealth.HEALTHY);
        synchronized void facts(java.util.function.Supplier<ReadFacts> value){if(failure==null)facts=Objects.requireNonNull(value);}
        synchronized void stage(ReadStage value){if(failure==null)stage=Objects.requireNonNull(value);}
        synchronized ReadSnapshot fail(ReadFailureKind kind){if(failure==null)failure=new ReadSnapshot(stage,kind,facts.get(),purpose,database);return failure;}
    }
    static final class ReadFailure extends RuntimeException {
        final ReadSnapshot snapshot;
        ReadFailure(ReadSnapshot snapshot){super("native_delivery_read_unavailable");this.snapshot=snapshot;}
    }
    interface MigrationOperations {
        default Map<String,?> bind(Map<String,String> context,Deadline deadline){throw new Rejected(503);}
        Map<String,?> delivery(String purpose,UUID issue,Deadline deadline) throws Exception;
        Map<String,?> journal(Deadline deadline) throws Exception;
        default Map<String,?> deliveryDiagnostic(){return null;}
        void closeDelivery();
        default void closeDelivery(Deadline deadline){deadline.remaining();closeDelivery();deadline.remaining();}
    }
    interface HistoricalOperations {
        Map<String,?> bind(Map<String,String> context,Deadline deadline);
        Map<String,?> observe(Map<String,String> context,Deadline deadline);
        Map<String,?> snapshot(Deadline deadline);
    }
    private MigrationOperations migration;
    private HistoricalOperations historical;
    private java.util.function.BooleanSupplier historicalPhaseOpen=()->true;
    private boolean loginNoticeEvidence;
    static final String NOTICE_PATH="/fixture/login-notice/v1/outcomes";
    void enableLoginNoticeEvidence(){if(listener!=null||migration!=null)throw new Rejected(503);loginNoticeEvidence=true;}
    private String route(String operation){return switch(operation){case "historical_bind"->"/fixture/historical-login-notice/v1/bind";case "historical_observe"->"/fixture/historical-login-notice/v1/observe-token";case "historical_outcomes"->"/fixture/historical-login-notice/v1/outcomes";case "notice_outcomes"->NOTICE_PATH;default->PREFIX+operation;};}

    private List<String> supported(){if(historical!=null)return List.of("historical_bind","historical_observe","historical_outcomes");return migration==null?(loginNoticeEvidence?java.util.stream.Stream.concat(OPERATIONS.stream(),java.util.stream.Stream.of("notice_outcomes")).toList():OPERATIONS):List.of("capabilities","bind_migration_context","migration_read_delivery","migration_journal","close_migration_delivery");}
    void enableHistoricalEvidence(HistoricalOperations operations){enableHistoricalEvidence(operations,()->true);}
    void enableHistoricalEvidence(HistoricalOperations operations,java.util.function.BooleanSupplier phaseOpen){if(listener!=null||migration!=null||loginNoticeEvidence||historical!=null)throw new Rejected(503);historical=Objects.requireNonNull(operations);historicalPhaseOpen=Objects.requireNonNull(phaseOpen);}
    ProductionProviderAcceptanceController(String key,String username,MigrationOperations migration){
        this(key,username,new Operations(){
            public Map<String,?> delivery(String p,Deadline d){throw new Rejected(503);}
            public Map<String,?> outcomes(Deadline d){throw new Rejected(503);}
            public void removePolicy(Deadline d){throw new Rejected(503);}
            public void restorePolicy(Deadline d){throw new Rejected(503);}
        });this.migration=Objects.requireNonNull(migration);
    }
    private final byte[] key;
    private final String username;
    private final Operations operations;
    private final Map<String,Operations> nativeTargets;
    private final Semaphore controls=new Semaphore(16);
    private final ThreadPoolExecutor executor=new ThreadPoolExecutor(0,16,10,TimeUnit.SECONDS,new SynchronousQueue<>(),
        Thread.ofPlatform().daemon(true).name("production-acceptance-control-",0).factory(),new ThreadPoolExecutor.AbortPolicy());
    private final AtomicBoolean closed=new AtomicBoolean();
    private double credits=20;
    private long refilled=System.nanoTime();
    private int requests;
    private Javalin listener;
    ProductionProviderAcceptanceController(String key,String username,Operations operations){this(key,username,operations,Map.of(username,operations));}
    ProductionProviderAcceptanceController(String key,String username,Operations operations,Map<String,Operations> nativeTargets){
        this.key=LoginProofRoutes.credential(key);this.username=Objects.requireNonNull(username);this.operations=Objects.requireNonNull(operations);
        if(nativeTargets==null||nativeTargets.isEmpty()||nativeTargets.size()>2||!nativeTargets.containsKey(username)||nativeTargets.entrySet().stream().anyMatch(e->e.getKey()==null||!e.getKey().matches("\\+9715[024568][0-9]{7}")||e.getValue()==null))throw new Rejected(503);
        this.nativeTargets=Map.copyOf(nativeTargets);
        if(!username.matches("\\+9715[024568][0-9]{7}"))throw new Rejected(503);
    }
    void start(String host,int port){
        if(closed.get()||listener!=null)throw new Rejected(503);
        listener=Javalin.create(config->{
            config.http.maxRequestSize=2048;
            config.routes.before(ctx->{ctx.header("Cache-Control","no-store");
                if(!"POST".equals(ctx.req().getMethod())||supported().stream().noneMatch(op->ctx.path().equals(route(op))))
                    throw new io.javalin.http.HttpResponseException(404,"");});
            config.routes.exception(Exception.class,(error,ctx)->ctx.status(error instanceof io.javalin.http.HttpResponseException e&&e.getStatus()==404?404:503).result(""));
            for(String operation:supported())config.routes.post(route(operation),ctx->{
                boolean acquired=false,migrationReadAuthorized=false;Future<Map<String,?>> pending=null;byte[] bytes=null;ReadObservation nativeRead=null;
                try{
                    CodeIntentHttp.authenticate(ctx,HEADER,key); // Must precede body reads and work admission.
                    if(historical!=null&&!historicalPhaseOpen.getAsBoolean())throw new Rejected(503);
                    Deadline deadline=new Deadline();
                    if(closed.get()||!controls.tryAcquire())throw new Rejected(429);acquired=true;admit();
                    if(!ctx.queryParamMap().isEmpty())throw new Rejected(400);
                    var types=Collections.list(ctx.req().getHeaders("Content-Type"));
                    if(types.size()!=1||!types.getFirst().matches("(?i)application/json(?:\\s*;\\s*charset=utf-8)?"))throw new Rejected(400);
                    try(var bodyDeadline=LoginProofBodyDeadline.begin(ctx.req())){bytes=bodyDeadline.read(ctx.req().getInputStream(),2049);}
                    if(bytes.length>2048)throw new Rejected(400);
                    JsonNode body;
                    try{body=JSON.readTree(ProductionProviderAcceptanceTransport.strictUtf8(bytes));}catch(Exception invalid){throw new Rejected(400);}
                    Set<String> fields=switch(operation){case "historical_bind"->Set.of("issuer","client_id","subject");case "historical_observe"->Set.of("issuer","client_id","subject","sid","jti");case "read_delivery"->Set.of("username","purpose");case "migration_read_delivery"->Set.of("username","purpose","issue_command_id");case "bind_migration_context"->Set.of("owner_id","profile_id","email","phone");case "outcomes","notice_outcomes"->Set.of("username");default->Set.of();};
                    CodeIntentHttp.exact(body,fields);
                    if(fields.contains("username")&&(!body.path("username").isTextual()||!(migration!=null?username.equals(body.path("username").textValue()):nativeTargets.containsKey(body.path("username").textValue()))))throw new Rejected(400);
                    Operations selected=fields.contains("username")&&migration==null?nativeTargets.get(body.path("username").textValue()):operations;
                    String purpose=fields.contains("purpose")?body.path("purpose").asText(""):"";
                    if(fields.contains("purpose")&&(!body.path("purpose").isTextual()||!(operation.equals("migration_read_delivery")?Set.of("LEGACY_MIGRATION_EMAIL","LEGACY_MIGRATION_PHONE"):Set.of("REGISTRATION_EMAIL","REGISTRATION_PHONE")).contains(purpose)))throw new Rejected(400);
                    Map<String,String> context=new LinkedHashMap<>();
                    if(operation.equals("bind_migration_context")||operation.equals("historical_bind")||operation.equals("historical_observe"))for(String field:fields){if(!body.path(field).isTextual())throw new Rejected(400);context.put(field,body.path(field).textValue());}
                    UUID issue=operation.equals("migration_read_delivery")?ProductionProviderAcceptanceTransport.uuid(body.path("issue_command_id").asText("")):null;
                    migrationReadAuthorized=operation.equals("migration_read_delivery");
                    if(operation.equals("read_delivery")){nativeRead=new ReadObservation(purpose);selected.observeDelivery(purpose,nativeRead);}
                    ReadObservation readObservation=nativeRead;
                    pending=executor.submit(()->{deadline.remaining();return switch(operation){
                        case "capabilities"->Map.of("version",migration==null?2:3,"production_provider_only",true,"operations",migration==null?OPERATIONS:supported());
                        case "read_delivery"->selected.delivery(purpose,deadline,readObservation);
                        case "bind_migration_context"->migration.bind(Collections.unmodifiableMap(context),deadline);
                        case "migration_read_delivery"->migration.delivery(purpose,issue,deadline);
                        case "migration_journal"->migration.journal(deadline);
                        case "close_migration_delivery"->{migration.closeDelivery(deadline);yield Map.of("state","closed");}
                        case "outcomes"->outcomes(selected.outcomes(deadline));
                        case "notice_outcomes"->noticeOutcomes(selected.notices(deadline));
                        case "historical_bind"->historical.bind(Collections.unmodifiableMap(context),deadline);
                        case "historical_observe"->historical.observe(Collections.unmodifiableMap(context),deadline);
                        case "historical_outcomes"->historicalOutcomes(historical.snapshot(deadline));
                        case "remove_policy"->{operations.removePolicy(deadline);yield Map.of("state","disabled");}
                        case "restore_policy"->{operations.restorePolicy(deadline);yield Map.of("state","restored");}
                        default->throw new Rejected(404);
                    };});
                    Map<String,?> result=pending.get(deadline.remaining(),TimeUnit.NANOSECONDS);deadline.remaining();
                    if(historical!=null&&!historicalPhaseOpen.getAsBoolean())throw new Rejected(503);
                    CodeIntentHttp.reply(ctx,200,result);
                }catch(Rejected rejected){if(rejected.status==503&&nativeRead!=null)CodeIntentHttp.reply(ctx,503,nativeRead.fail(Thread.currentThread().isInterrupted()?ReadFailureKind.INTERRUPTED:ReadFailureKind.DEADLINE).body());else if(rejected.status==503)unavailable(ctx,migrationReadAuthorized);else ctx.status(rejected.status).result("");}
                catch(com.arman.bank.authservice.domain.LoginProof.Failure rejected){int status=CodeIntentHttp.status(rejected.error());if(status==503)unavailable(ctx,migrationReadAuthorized);else ctx.status(status).result("");}
                catch(Exception unavailable){if(nativeRead!=null){Throwable cause=unavailable instanceof ExecutionException?unavailable.getCause():unavailable;ReadSnapshot snapshot=cause instanceof ReadFailure failure?failure.snapshot:nativeRead.fail(cause instanceof TimeoutException?ReadFailureKind.DEADLINE:cause instanceof InterruptedException?ReadFailureKind.INTERRUPTED:ReadFailureKind.OTHER);CodeIntentHttp.reply(ctx,503,snapshot.body());}else unavailable(ctx,migrationReadAuthorized);}
                finally{if(pending!=null)pending.cancel(true);if(bytes!=null)Arrays.fill(bytes,(byte)0);if(acquired)controls.release();}
            });
        });
        try{listener.start(host,port);}catch(RuntimeException failure){close();throw new Rejected(503);}
    }
    private synchronized void admit(){long now=System.nanoTime();credits=Math.min(20,credits+(now-refilled)/1_000_000_000.0*2);refilled=now;
        if(credits<1||requests>=512)throw new Rejected(429);credits--;requests++;}
    private void unavailable(io.javalin.http.Context ctx,boolean migrationReadAuthorized){
        if(migrationReadAuthorized&&migration!=null)try{var facts=migrationDiagnostic(migration.deliveryDiagnostic());if(facts!=null){CodeIntentHttp.reply(ctx,503,facts);return;}}catch(RuntimeException ignored){/* Never expose an arbitrary diagnostic payload. */}
        ctx.status(503).result("");
    }
    static Map<String,?> migrationDiagnostic(Map<String,?> value){
        if(value==null)return null;
        if(!value.keySet().equals(Set.of("diagnostic","phase","reason","outbox_state","claim_count","validated_count","send_count","capture_count","finish_count","accepted_fence_count"))||!"MIGRATION_DELIVERY_V1".equals(value.get("diagnostic")))throw new Rejected(503);
        if(!(value.get("phase") instanceof String phase)||!(value.get("reason") instanceof String reason)||!(value.get("outbox_state") instanceof String state))throw new Rejected(503);
        try{ProductionProviderAcceptanceMigration.DeliveryPhase.valueOf(phase);ProductionProviderAcceptanceMigration.DeliveryReason.valueOf(reason);}catch(IllegalArgumentException invalid){throw new Rejected(503);}
        if(!ProductionProviderAcceptanceMigration.OUTBOX_STATES.contains(state))throw new Rejected(503);
        for(String key:List.of("claim_count","validated_count","send_count","capture_count","finish_count","accepted_fence_count"))if(!(value.get(key) instanceof Integer count)||count<0||count>64)throw new Rejected(503);
        return Map.copyOf(value);
    }
    private static Map<String,?> noticeOutcomes(Map<String,?> result){
        if(result==null||!result.keySet().equals(Set.of("intent_count","sent_count","pending_count","trusted_event_count")))throw new Rejected(503);
        for(Object value:result.values())if(!(value instanceof Integer count)||count<0||count>64)throw new Rejected(503);
        return Collections.unmodifiableMap(new LinkedHashMap<>(result));
    }
    private static Map<String,?> historicalOutcomes(Map<String,?> result){
        if(result==null||!result.keySet().equals(Set.of("candidate_count","intent_count","pending_count","sent_count","excluded_count","session_count")))throw new Rejected(503);
        for(Object value:result.values())if(!(value instanceof Integer count)||count<0||count>64)throw new Rejected(503);
        int intents=(Integer)result.get("intent_count"),pending=(Integer)result.get("pending_count"),sent=(Integer)result.get("sent_count"),excluded=(Integer)result.get("excluded_count");
        if(pending+sent+excluded>intents)throw new Rejected(503);
        return Collections.unmodifiableMap(new LinkedHashMap<>(result));
    }
    private static Map<String,?> outcomes(Map<String,?> result){
        if(result==null||!result.keySet().equals(Set.of("registration_active","projection_acknowledged","bank_session_count","confirmed_event_ids"))
            ||!(result.get("registration_active") instanceof Boolean)||!(result.get("projection_acknowledged") instanceof Boolean)
            ||!(result.get("bank_session_count") instanceof Integer count)||count<0||!(result.get("confirmed_event_ids") instanceof List<?> events))throw new Rejected(503);
        var output=new LinkedHashMap<String,Object>(result);output.put("confirmed_event_ids",ProductionProviderAcceptanceEvidence.confirmedEventIds(events));
        return Collections.unmodifiableMap(output);
    }
    int port(){if(listener==null)throw new Rejected(503);return listener.port();}
    @Override public void close(){if(!closed.compareAndSet(false,true))return;try{if(listener!=null)listener.stop();}finally{executor.shutdownNow();Arrays.fill(key,(byte)0);}}
    @Override public String toString(){return "ProductionProviderAcceptanceController[redacted]";}
}
