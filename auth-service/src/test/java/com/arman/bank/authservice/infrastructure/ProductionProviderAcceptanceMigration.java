package com.arman.bank.authservice.infrastructure;

import com.arman.bank.runtime.Database;

import java.net.URI;
import java.net.http.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import static com.arman.bank.authservice.infrastructure.ProductionProviderAcceptanceController.*;

/** Disposable-only genuine migration delivery and private retained evidence. No authority creation.
 * Root runs both Main replicas SECONDARY while this delivery owner runs; closes it before primary restoration. */
final class ProductionProviderAcceptanceMigration implements MigrationOperations,AutoCloseable {
    /** One immutable authenticated context binding. No caller may select a scope per read/send. */
    static final class Binding implements MigrationOperations,AutoCloseable {
        private final Database database;
        private final Map<String,String> env;
        private volatile boolean attempted,closed;
        private volatile ProductionProviderAcceptanceMigration current;
        Binding(Database database,Map<String,String> env){this.database=Objects.requireNonNull(database);this.env=Map.copyOf(env);}
        @Override public synchronized Map<String,?> bind(Map<String,String> context,Deadline deadline){
            if(attempted||closed)throw new Rejected(503);attempted=true;deadline.remaining();
            if(context==null||!context.keySet().equals(Set.of("owner_id","profile_id","email","phone")))throw new Rejected(400);
            UUID owner=ProductionProviderAcceptanceTransport.uuid(context.get("owner_id")),profile=ProductionProviderAcceptanceTransport.uuid(context.get("profile_id"));
            if(owner.equals(new UUID(0,0))||profile.equals(new UUID(0,0))||!Objects.equals(env.get("AUTH_PRODUCTION_ACCEPTANCE_USERNAME"),context.get("phone"))
                ||!Objects.equals(env.get("AUTH_PRODUCTION_ACCEPTANCE_EMAIL"),context.get("email")))throw new Rejected(503);
            var scoped=new HashMap<>(env);scoped.put("AUTH_PRODUCTION_ACCEPTANCE_MIGRATION_OWNER_ID",owner.toString());
            scoped.put("AUTH_PRODUCTION_ACCEPTANCE_MIGRATION_PROFILE_ID",profile.toString());scoped.put("AUTH_PRODUCTION_ACCEPTANCE_MIGRATION_EMAIL",context.get("email"));
            ProductionProviderAcceptanceMigration found=null;
            try{found=new ProductionProviderAcceptanceMigration(database,scoped);deadline.remaining();found.start();deadline.remaining();current=found;return Map.of("state","bound");}
            catch(Exception failure){if(found!=null)found.close();throw new Rejected(503);}
        }
        private synchronized ProductionProviderAcceptanceMigration current(){if(closed||current==null)throw new Rejected(503);return current;}
        @Override public Map<String,?> delivery(String p,UUID issue,Deadline d){return current().delivery(p,issue,d);}
        @Override public Map<String,?> journal(Deadline d){return current().journal(d);}
        @Override public Map<String,?> deliveryDiagnostic(){var found=current;return found==null?emptyDiagnostic(closed?DeliveryPhase.CLOSED:DeliveryPhase.UNBOUND):found.deliveryDiagnostic();}
        @Override public void closeDelivery(){current().closeDelivery();}
        @Override public synchronized void close(){if(closed)return;closed=true;if(current!=null)current.close();}
        @Override public String toString(){return "MigrationBinding[redacted]";}
    }
    private final Database database;
    private final UUID owner,profile;
    private final String email,phone,readToken;
    private final ProductionProviderAcceptanceEvidence reads;
    private final ProductionProviderAcceptanceTransport.LocalSmtp smtp;
    private final VerificationDeliveryTransport transport;
    private final HttpClient reader;
    private final LegacyMigrationDeliveryWorker worker;
    private final LegacyMigrationManagedProofCrypto proof;
    private final List<AutoCloseable> resources=new ArrayList<>();
    private final AtomicBoolean closed=new AtomicBoolean(),deliveryClosed=new AtomicBoolean();
    private volatile Thread workerThread;
    private final Map<UUID,Capture> captures=new LinkedHashMap<>();
    private final Set<UUID> accepted=new HashSet<>();
    enum DeliveryPhase { UNBOUND,CLOSED,IDLE,EXPIRE,CLAIM,CLAIM_EMPTY,CLAIMED,VALIDATE,VALIDATED,METADATA,SEND,RECEIVE,CAPTURED,FINISH,ACCEPTED }
    enum DeliveryReason { NONE,EXPIRE_FAILED,CLAIM_FAILED,VALIDATE_FAILED,VALIDATE_REJECTED,METADATA_REJECTED,DESTINATION_REJECTED,CAPTURE_LIMIT,SEND_REJECTED,RECEIVE_REJECTED,UNSENT_FINISH,FINISH_REJECTED }
    static final Set<String> OUTBOX_STATES=Set.of("NONE","PENDING","LEASED","ACCEPTED","RETRY_WAIT","FAILED","EXPIRED","OTHER");
    private volatile DeliveryPhase deliveryPhase=DeliveryPhase.IDLE;
    private volatile String lastOutboxState="NONE";
    private final AtomicReference<DeliveryReason> deliveryReason=new AtomicReference<>(DeliveryReason.NONE);
    private final AtomicInteger claimCount=new AtomicInteger(),validatedCount=new AtomicInteger(),sendCount=new AtomicInteger(),captureCount=new AtomicInteger(),finishCount=new AtomicInteger(),acceptedFenceCount=new AtomicInteger();
    private static void count(AtomicInteger value){value.updateAndGet(n->Math.min(64,n+1));}
    private boolean failed(DeliveryReason reason){deliveryReason.compareAndSet(DeliveryReason.NONE,reason);return false;}
    static Map<String,?> emptyDiagnostic(DeliveryPhase phase){return diagnostic(phase,DeliveryReason.NONE,"NONE",0,0,0,0,0,0);}
    private static Map<String,?> diagnostic(DeliveryPhase phase,DeliveryReason reason,String state,int claims,int validated,int sends,int captures,int finishes,int fences){
        return Map.of("diagnostic","MIGRATION_DELIVERY_V1","phase",phase.name(),"reason",reason.name(),"outbox_state",state,
            "claim_count",claims,"validated_count",validated,"send_count",sends,"capture_count",captures,"finish_count",finishes,"accepted_fence_count",fences);
    }
    @Override public Map<String,?> deliveryDiagnostic(){return diagnostic(closed.get()||deliveryClosed.get()?DeliveryPhase.CLOSED:deliveryPhase,deliveryReason.get(),lastOutboxState,claimCount.get(),validatedCount.get(),sendCount.get(),captureCount.get(),finishCount.get(),acceptedFenceCount.get());}
    private record Capture(UUID issue,UUID challenge,UUID fence,String purpose,String code){
        @Override public String toString(){return "MigrationTransportCapture[redacted]";}
    }
    ProductionProviderAcceptanceMigration(Database database,Map<String,String> env) throws Exception {
        this.database=Objects.requireNonNull(database);
        owner=ProductionProviderAcceptanceTransport.uuid(required(env,"AUTH_PRODUCTION_ACCEPTANCE_MIGRATION_OWNER_ID"));
        profile=ProductionProviderAcceptanceTransport.uuid(required(env,"AUTH_PRODUCTION_ACCEPTANCE_MIGRATION_PROFILE_ID"));
        email=required(env,"AUTH_PRODUCTION_ACCEPTANCE_MIGRATION_EMAIL");phone=required(env,"AUTH_PRODUCTION_ACCEPTANCE_USERNAME");
        if(owner.equals(new UUID(0,0))||profile.equals(new UUID(0,0)))throw new Rejected(503);
        reads=new ProductionProviderAcceptanceEvidence(database,required(env,"SSO_ISSUER"),phone,email);
        var c=LegacyMigrationConfiguration.from(env,Map.of());if(!c.enabled)throw new Rejected(503);
        readToken=required(env,"SMS_SANDBOX_READ_TOKEN");if(!readToken.matches("[A-Za-z0-9_-]{32,128}")||readToken.equals(c.smsKey))throw new Rejected(503);
        proof=new LegacyMigrationManagedProofCrypto(c.proofId,c.proof());
        reader=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(1)).followRedirects(HttpClient.Redirect.NEVER).build();resources.add(reader::shutdownNow);
        try{
            baseline(new Deadline());
            var readiness=HttpMigrationProviderReadiness.openMigration(c.observation,c.outbound);resources.add(readiness);
            var provider=new LegacyMigrationManagedProviderClient(c.managed,Clock.systemUTC(),readiness);resources.add(provider);
            var custody=new LegacyMigrationCrypto(c.encryptionId,c.encryption(),c.digestId,c.digests());
            var crypto=new LegacyMigrationOtpCrypto(c.otpId,c.otpHmac(),c.otpEncryption());
            var settings=new PostgresLegacyMigrationManagedProofStore.Settings(c.actor,c.managed.issuer().toString(),c.managed.clientId(),c.managed.redirect().toString());
            MigrationBindingSqlPort binding=new PostgresLegacyMigrationManagedProofStore(database,custody,proof,provider,readiness,settings,true);
            var outbox=new PostgresLegacyMigrationOtpStore(database,custody,crypto,c.actor,true,binding);
            smtp=new ProductionProviderAcceptanceTransport.LocalSmtp(c.email.smtpUsername,c.email.smtpPassword,ProductionProviderAcceptanceTransport.OtpPurpose.MIGRATION_EMAIL);resources.add(smtp);smtp.recipient(email);
            var mail=new MailtrapSmtp(c.email,"localhost",smtp.port(),smtp.clientTls.getSocketFactory(),3000);
            transport=new VerificationDeliveryTransport(mail::send,c.smsOrigin,c.smsKey,false);resources.add(transport::close);
            var sender=new LegacyMigrationDeliveryTransport(transport);
            worker=new LegacyMigrationDeliveryWorker(new LegacyMigrationDeliveryWorker.Claims(){
                public void expirePayloads(){workerThread=Thread.currentThread();deliveryPhase=DeliveryPhase.EXPIRE;try{outbox.expirePayloads();}catch(RuntimeException failure){failed(DeliveryReason.EXPIRE_FAILED);throw failure;}}
                public Optional<PostgresLegacyMigrationOtpStore.DeliveryLease> claimDelivery(){deliveryPhase=DeliveryPhase.CLAIM;count(claimCount);try{var lease=outbox.claimDelivery();deliveryPhase=lease.isPresent()?DeliveryPhase.CLAIMED:DeliveryPhase.CLAIM_EMPTY;return lease;}catch(RuntimeException failure){failed(DeliveryReason.CLAIM_FAILED);throw failure;}}
                public Optional<Instant> validateDeliveryDeadline(PostgresLegacyMigrationOtpStore.DeliveryLease lease){deliveryPhase=DeliveryPhase.VALIDATE;try{var deadline=outbox.validateDeliveryDeadline(lease);if(deadline.isPresent()){count(validatedCount);deliveryPhase=DeliveryPhase.VALIDATED;}else failed(DeliveryReason.VALIDATE_REJECTED);return deadline;}catch(RuntimeException failure){failed(DeliveryReason.VALIDATE_FAILED);throw failure;}}
                public boolean finishDelivery(UUID id,UUID fence,boolean sent){
                    deliveryPhase=DeliveryPhase.FINISH;count(finishCount);boolean finished;
                    try{finished=outbox.finishDelivery(id,fence,sent);}catch(RuntimeException failure){failed(DeliveryReason.FINISH_REJECTED);throw failure;}
                    if(!finished)failed(DeliveryReason.FINISH_REJECTED);else if(!sent)failed(DeliveryReason.UNSENT_FINISH);
                    synchronized(captures){var capture=captures.get(id);if(finished&&sent&&capture!=null&&capture.fence().equals(fence)){if(accepted.add(fence))count(acceptedFenceCount);deliveryPhase=DeliveryPhase.ACCEPTED;lastOutboxState="ACCEPTED";}}
                    return finished;
                }
            },crypto,(lease,payload)->{
                if(closed.get()||deliveryClosed.get())return false;
                deliveryPhase=DeliveryPhase.METADATA;Map<String,Object> metadata;
                try{metadata=metadata(lease.deliveryId(),null,new Deadline());}catch(RuntimeException failure){failed(DeliveryReason.METADATA_REJECTED);throw failure;}
                String purpose=metadata.get("purpose").toString();
                if(!purpose.equals(lease.envelope().purpose().name())||!payload.destination().equals(purpose.equals("EMAIL")?email:phone))return failed(DeliveryReason.DESTINATION_REJECTED);
                synchronized(captures){if(captures.size()>=4||captures.containsKey(lease.deliveryId()))return failed(DeliveryReason.CAPTURE_LIMIT);}
                deliveryPhase=DeliveryPhase.SEND;count(sendCount);if(!sender.send(lease,payload))return failed(DeliveryReason.SEND_REJECTED);
                try{
                    deliveryPhase=DeliveryPhase.RECEIVE;String code=purpose.equals("EMAIL")?smtp.code(email):smsCode(lease.deliveryId(),new Deadline());
                    // Only actual received message digits are retained. Payload code is not an evidence API.
                    if(!code.equals(payload.code())||closed.get())return failed(DeliveryReason.RECEIVE_REJECTED);
                    synchronized(captures){boolean added=captures.putIfAbsent(lease.deliveryId(),new Capture((UUID)metadata.get("issue"),lease.envelope().challengeId(),lease.fence(),purpose,code))==null;if(added){count(captureCount);deliveryPhase=DeliveryPhase.CAPTURED;}return added;}
                }catch(InterruptedException interrupted){Thread.currentThread().interrupt();throw interrupted;}
                catch(Exception unavailable){return failed(DeliveryReason.RECEIVE_REJECTED);}
            },Clock.systemUTC());resources.add(worker);
        }catch(Exception|Error failure){closeAll();throw new Rejected(503);}
    }
    static String required(Map<String,String> env,String key){return ProductionProviderAcceptanceTransport.required(env,key);}
    void start(){if(closed.get()||deliveryClosed.get())throw new Rejected(503);worker.start();}
    private void baseline(Deadline deadline){reads.read(deadline,sql->{
        var rows=sql.fetch("select id from identities where id=? and email=? and registration_phone=? and password_hash is not null",owner,email,phone);
        if(rows.size()!=1||sql.fetchOne("select identity_id from managed_registration_principals where identity_id=? union all select identity_id from managed_identity_sources where identity_id=?",owner,owner)!=null)throw new Rejected(503);
        if(sql.fetchOne("select count(*) from sessions where identity_id=? and expires_at>clock_timestamp()",owner).get(0,Integer.class)<1)throw new Rejected(503);
        return null;
    });}
    private Map<String,Object> metadata(UUID delivery,UUID issue,Deadline deadline){return reads.read(deadline,sql->{
        var rows=sql.fetch("""
            select d.id,d.fence,d.state,c.id as challenge,c.purpose,k.command_id as issue
            from legacy_migration_otp_outbox d join legacy_migration_otp_challenges c on c.id=d.challenge_id
            join legacy_migration_intents i on i.id=d.migration_id
            join legacy_migration_otp_stage_acks a on a.migration_id=i.id
            join legacy_migration_otp_commands k on k.migration_id=i.id and cast(k.result_json as jsonb)->>'challenge'=cast(c.id as text)
            join legacy_migration_browser_commands b on b.command_id=k.command_id and b.purpose in('EMAIL_ISSUE','PHONE_ISSUE')
            where i.identity_id=? and a.profile_id=? and d.id=? and d.expires_at>clock_timestamp() and i.authorization_deadline>clock_timestamp()
            """,owner,profile,delivery);
        if(rows.size()!=1)throw new Rejected(503);var row=rows.getFirst();
        String state=row.get("state",String.class);lastOutboxState=OUTBOX_STATES.contains(state)?state:"OTHER";
        if(issue!=null&&!issue.equals(row.get("issue",UUID.class)))throw new Rejected(503);
        return Map.of("issue",row.get("issue",UUID.class),"purpose",row.get("purpose",String.class),"challenge",row.get("challenge",UUID.class),"state",row.get("state",String.class));
    });}
    @Override public Map<String,?> delivery(String purpose,UUID issue,Deadline deadline){
        if(!Set.of("LEGACY_MIGRATION_EMAIL","LEGACY_MIGRATION_PHONE").contains(purpose)||issue==null)throw new Rejected(400);
        while(true){
            deadline.remaining();if(closed.get()||deliveryClosed.get())throw new Rejected(503);
            synchronized(captures){for(var entry:captures.entrySet()){
                var capture=entry.getValue();if(!capture.issue().equals(issue)||!purpose.equals("LEGACY_MIGRATION_"+capture.purpose())||!accepted.contains(capture.fence()))continue;
                var current=metadata(entry.getKey(),issue,deadline);
                if(!"ACCEPTED".equals(current.get("state"))||!capture.challenge().equals(current.get("challenge")))throw new Rejected(503);
                return Map.of("code",capture.code(),"issue_command_id",issue.toString(),"purpose",purpose);
            }}
            try{TimeUnit.NANOSECONDS.sleep(Math.min(TimeUnit.MILLISECONDS.toNanos(25),deadline.remaining()));}
            catch(InterruptedException interrupted){Thread.currentThread().interrupt();throw new Rejected(503);}
        }
    }
    private String smsCode(UUID delivery,Deadline deadline) throws Exception {
        var bytes=new ProductionProviderAcceptanceTransport.Bytes(65536);byte[] raw=null;
        var pending=reader.sendAsync(HttpRequest.newBuilder(URI.create("http://sms-sandbox:8080/api/messages?purpose=LEGACY_MIGRATION_PHONE"))
            .timeout(Duration.ofNanos(deadline.remaining())).header("Authorization","Bearer "+readToken).GET().build(),ignored->bytes);
        try{
            var response=pending.get(deadline.remaining(),TimeUnit.NANOSECONDS);raw=response.body();
            if(response.statusCode()!=200||!response.headers().firstValue("Content-Type").orElse("").split(";",2)[0].strip().equalsIgnoreCase("application/json"))throw new Rejected(503);
            var array=JSON.readTree(ProductionProviderAcceptanceTransport.strictUtf8(raw));if(!array.isArray()||array.size()!=1)throw new Rejected(503);
            var message=array.get(0);CodeIntentHttp.exact(message,Set.of("id","destination","text","purpose","createdAt"));
            if(!message.path("createdAt").isIntegralNumber()||!message.path("createdAt").canConvertToLong()||message.path("text").asText().length()>4096)throw new Rejected(503);
            if(!delivery.toString().equals(message.path("id").asText())||!phone.equals(message.path("destination").asText())||!"LEGACY_MIGRATION_PHONE".equals(message.path("purpose").asText()))throw new Rejected(503);
            return ProductionProviderAcceptanceTransport.otp(message.path("text").asText(),ProductionProviderAcceptanceTransport.OtpPurpose.MIGRATION_PHONE);
        }finally{pending.cancel(true);bytes.cancel();if(raw!=null)Arrays.fill(raw,(byte)0);}
    }
    @Override public Map<String,?> journal(Deadline deadline){return reads.read(deadline,sql->{
        var rows=sql.fetch("""
            select i.id,s.stage_operation_id,s.command_id,s.decision_command_id,s.created_at,s.intent_deadline,
             a.ack_json,j.decision_id from legacy_migration_intents i
            join legacy_migration_otp_stages s on s.migration_id=i.id
            join legacy_migration_otp_stage_acks a on a.migration_id=i.id
            join legacy_migration_publication_decisions j on j.migration_id=i.id
            where i.identity_id=? and a.profile_id=?
            """,owner,profile);
        if(rows.size()!=1)throw new Rejected(503);var row=rows.getFirst();
        var journal=PostgresLegacyMigrationFinalizationStore.requireHistoricalJournal(sql,row.get("id",UUID.class),proof);
        if(!owner.equals(journal.get("identity_id")))throw new Rejected(503);
        try{
            Map<String,Object> ack=JSON.readValue(row.get("ack_json",String.class),new com.fasterxml.jackson.core.type.TypeReference<LinkedHashMap<String,Object>>(){});
            var stage=new LinkedHashMap<String,Object>();stage.put("protocol_version",1);stage.put("migration_id",row.get("id",UUID.class).toString());
            for(String key:List.of("stage_operation_id","command_id","decision_command_id"))stage.put(key,row.get(key,UUID.class).toString());
            stage.put("identity_id",owner.toString());stage.put("profile_id",profile.toString());stage.put("canonical_phone",phone);
            stage.put("email_contact_version",ack.get("email_contact_version"));stage.put("email_digest",ack.get("email_digest"));stage.put("policy_version",journal.get("policy_version"));
            stage.put("created_at",row.get("created_at",OffsetDateTime.class).toInstant().toEpochMilli());stage.put("authorization_deadline",row.get("intent_deadline",OffsetDateTime.class).toInstant().toEpochMilli());stage.put("payload_hash",ack.get("payload_hash"));
            return Map.of("stage_request",stage,"stage_ack",ack,"decision_id",row.get("decision_id",UUID.class).toString());
        }catch(Exception invalid){throw new Rejected(503);}
    });}
    @Override public void closeDelivery(){deliveryClosed.set(true);worker.close();var thread=workerThread;if(thread!=null&&thread.isAlive())throw new Rejected(503);}
    private void closeAll(){boolean failed=false;for(int i=resources.size()-1;i>=0;i--)try{resources.get(i).close();}catch(Exception unavailable){failed=true;}if(failed)throw new Rejected(503);}
    @Override public void close(){if(!closed.compareAndSet(false,true))return;try{closeDelivery();}finally{closeAll();synchronized(captures){captures.clear();accepted.clear();}}}
    @Override public String toString(){return "ProductionProviderAcceptanceMigration[redacted]";}
}
