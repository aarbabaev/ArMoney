package com.arman.bank.authservice.infrastructure;

import com.arman.bank.authservice.application.*;
import com.arman.bank.authservice.application.NotificationDelivery.Result;
import com.arman.bank.rpc.auth.v1.*;
import com.arman.bank.runtime.Database;
import org.jooq.DSLContext;
import org.jooq.Record;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.*;
import java.util.*;

/** Owning PostgreSQL event/alias registration and recoverable session activation. */
public final class PostgresHistoricalLoginNoticeIntents {
    public static final class Rejected extends RuntimeException {
        final HistoricalNoticeCandidateRejectionCode code;
        Rejected(HistoricalNoticeCandidateRejectionCode code){super("Historical notice candidate rejected",null,false,false);this.code=code;}
    }
    record Pending(UUID id,UUID lease,UUID owner,HistoricalNoticeContacts.Query query){@Override public String toString(){return "HistoricalNoticePending[REDACTED]";}}
    @FunctionalInterface interface PayloadEncryption {LoginNotificationCrypto.Encrypted encrypt(LoginNotificationCrypto.Context context,LoginNotificationCrypto.Payload payload);}
    private final Database database;private final HistoricalNoticeConfiguration config;private final LoginNotificationCrypto crypto;
    private final PayloadEncryption encryption;
    public PostgresHistoricalLoginNoticeIntents(Database database,HistoricalNoticeConfiguration config){this(database,config,null);}
    PostgresHistoricalLoginNoticeIntents(Database database,HistoricalNoticeConfiguration config,PayloadEncryption encryption){this.database=Objects.requireNonNull(database);this.config=Objects.requireNonNull(config);if(!config.enabled)throw unavailable();crypto=config.keys==null?null:new LoginNotificationCrypto(config.keys);this.encryption=encryption==null?(context,payload)->{if(crypto==null)throw unavailable();return crypto.encrypt(context,payload);}:encryption;}
    public HistoricalNoticeCandidateAck register(HistoricalNoticeCandidate c){
        return register(c,Duration.ofSeconds(4));
    }
    HistoricalNoticeCandidateAck register(HistoricalNoticeCandidate c,Duration remaining){
        if(remaining==null||remaining.isNegative()||remaining.isZero()||remaining.compareTo(Duration.ofSeconds(4))>0)throw unavailable();
        long end=System.nanoTime()+remaining.toNanos();
        if(!config.allows(c))throw rejected(HistoricalNoticeCandidateRejectionCode.SOURCE_NOT_ALLOWED);
        return database.transaction(sql->{
            requestBudget(sql,end);
            Instant now=now(sql);
            if(c.authenticated().isAfter(now.plusSeconds(5)))throw rejected(HistoricalNoticeCandidateRejectionCode.EVENT_IN_FUTURE);
            if(now.isAfter(c.captureDeadline().plusSeconds(5)))throw rejected(HistoricalNoticeCandidateRejectionCode.EVENT_EXPIRED);
            if(c.tokenIssued().isAfter(now.plusSeconds(5))||!c.tokenExpires().isAfter(now)||c.authenticated().isAfter(c.tokenIssued().plusSeconds(5)))throw rejected(HistoricalNoticeCandidateRejectionCode.TOKEN_WINDOW_INVALID);
            // One bounded registration section prevents count/admission races, never remote I/O.
            requestBudget(sql,end);
            sql.fetch("select pg_advisory_xact_lock(370037001)");
            requestBudget(sql,end);
            Record event=sql.fetchOne("select * from historical_login_notice_events where source_kind='HISTORICAL_SSO' and issuer=? and event_id=? for update",c.issuer(),c.event());
            if(event==null){
                requestBudget(sql,end);
                if(sql.fetchOne("select count(*) from historical_login_notice_events").get(0,Long.class)>=100000L)throw unavailable();
                UUID id=UUID.randomUUID();
                requestBudget(sql,end);
                sql.execute("""
                    insert into historical_login_notice_events(id,source_kind,issuer,client_id,original_redirect_uri,event_id,authenticated_at,provider_key_id,eligible,binding_digest,recipient_commitment,recovery_locator,created_at,capture_deadline,delivery_deadline,tombstone_until,state)
                    values(?,'HISTORICAL_SSO',?,?,?,?,cast(? as timestamptz),?,?,?,?,?,cast(? as timestamptz),cast(? as timestamptz),cast(? as timestamptz),cast(? as timestamptz),'CANDIDATE')
                    """,id,c.issuer(),c.client(),c.redirect(),c.event(),c.authenticated().toString(),c.key(),c.eligible(),c.binding(),c.commitment(),c.locator(),now.toString(),c.captureDeadline().toString(),c.deliveryDeadline().toString(),now.plusSeconds(604800).toString());
                requestBudget(sql,end);event=sql.fetchOne("select * from historical_login_notice_events where id=? for update",id);
            }
            requestBudget(sql,end);
            if(!same(event,"binding_digest",c.binding())||!same(event,"recipient_commitment",c.commitment())||!Objects.equals(event.get("provider_key_id"),c.key())||!Objects.equals(event.get("eligible"),c.eligible())||!time(event,"authenticated_at").equals(c.authenticated()))throw rejected(HistoricalNoticeCandidateRejectionCode.EVENT_BINDING_CONFLICT);
            Record alias=sql.fetchOne("select * from historical_login_notice_token_aliases where issuer=? and client_id=? and token_id_hash=?",c.issuer(),c.client(),c.tokenHash());
            if(alias!=null){if(!event.get("id").equals(alias.get("event_row_id"))||!same(alias,"candidate_payload_hash",c.payloadHash()))throw rejected(HistoricalNoticeCandidateRejectionCode.CANDIDATE_CONFLICT);}
            else {
                requestBudget(sql,end);
                if(sql.fetchOne("select count(*) from historical_login_notice_token_aliases").get(0,Long.class)>=200000L)throw unavailable();
                requestBudget(sql,end);
                sql.execute("insert into historical_login_notice_token_aliases values(?,?,?,?,cast(? as timestamptz),cast(? as timestamptz),?)",c.issuer(),c.client(),c.tokenHash(),event.get("id"),c.tokenIssued().toString(),c.tokenExpires().toString(),c.payloadHash());
            }
            requestBudget(sql,end);
            return HistoricalNoticeCandidateAck.newBuilder().setVersion(1).setEventId(c.event().toString())
                .setTokenIdHash(com.google.protobuf.ByteString.copyFrom(c.tokenHash())).setCandidatePayloadHash(com.google.protobuf.ByteString.copyFrom(c.payloadHash()))
                .setBindingDigest(com.google.protobuf.ByteString.copyFrom(c.binding())).setContactKeyId(c.key()).setRecipientCommitment(com.google.protobuf.ByteString.copyFrom(c.commitment())).setEventCaptureDeadline(c.captureDeadline().toString()).build();
        });
    }
    private static void requestBudget(DSLContext sql,long end){
        long left=end-System.nanoTime();if(left<=0||Thread.currentThread().isInterrupted())throw unavailable();
        String milliseconds=Long.toString(Math.max(1,java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(left)));
        sql.fetchOne("select set_config('statement_timeout',?,true),set_config('lock_timeout',?,true)",milliseconds,milliseconds);
        if(System.nanoTime()>=end)throw unavailable();
    }
    /** Caller owns the real session transaction and has already taken the owner/admission lock. */
    void activate(DSLContext sql,UUID owner,SsoTokens.Principal principal){
        if(principal==null){localExclusion(sql,owner);return;}
        var context=principal.tokenContext();
        if(context.clientId().status()!=SsoTokens.MetadataStatus.PRESENT_VALID_FORMAT||context.tokenId().status()!=SsoTokens.MetadataStatus.PRESENT_VALID_FORMAT)return;
        Record alias=sql.fetchOne("select * from historical_login_notice_token_aliases where issuer=? and client_id=? and token_id_hash=?",principal.issuer(),context.clientId().value(),HistoricalNoticeCandidate.tokenHash(context.tokenId().value()));
        if(alias==null)return;
        // Once an alias matches, incomplete required evidence is an infrastructure failure,
        // never a successful known-event session with silently absent durable capture.
        if(context.sessionId().status()!=SsoTokens.MetadataStatus.PRESENT_VALID_FORMAT||context.historicalTimes().issuedAt().status()!=SsoTokens.MetadataStatus.PRESENT_VALID_FORMAT
            ||context.historicalTimes().expiresAt().status()!=SsoTokens.MetadataStatus.PRESENT_VALID_FORMAT)throw unavailable();
        Instant tokenIssued=context.historicalTimes().issuedAt().value(),tokenExpires=context.historicalTimes().expiresAt().value(),checked=now(sql);
        if(tokenIssued.isAfter(checked.plusSeconds(5))||!tokenExpires.isAfter(checked)||!tokenIssued.isBefore(tokenExpires))throw unavailable();
        Record event=sql.fetchOne("select * from historical_login_notice_events where id=? for update",alias.get("event_row_id"));if(event==null)throw unavailable();
        byte[] actual=HistoricalNoticeCandidate.binding(principal.issuer(),principal.subject(),context.clientId().value(),context.sessionId().value(),event.get("original_redirect_uri",String.class),event.get("event_id",UUID.class),time(event,"authenticated_at"));
        if(!same(event,"binding_digest",actual)||!time(alias,"token_issued_at").equals(tokenIssued)||!time(alias,"token_expires_at").equals(tokenExpires))throw new AuthFailure(AuthFailure.Kind.UNAUTHORIZED);
        if(!config.sources.contains(new HistoricalNoticeConfiguration.Source(principal.issuer(),context.clientId().value(),event.get("original_redirect_uri",String.class))))throw unavailable();
        if(event.get("identity_id")!=null){if(!owner.equals(event.get("identity_id")))throw new AuthFailure(AuthFailure.Kind.UNAUTHORIZED);return;}
        if(now(sql).isAfter(time(event,"capture_deadline").plusSeconds(5)))return;
        var generation=generations(sql,owner);
        Record association=sql.fetchOne("select * from legacy_auth_association_generations where issuer=? and subject=? and identity_id=? and active for update",principal.issuer(),principal.subject(),owner);
        if(association==null||sql.fetchOne("select identity_id from external_identities where issuer=? and subject=? and identity_id=?",principal.issuer(),principal.subject(),owner)==null)throw unavailable();
        boolean eligible=Boolean.TRUE.equals(event.get("eligible"));
        sql.execute("""
            update historical_login_notice_events set identity_id=?,owner_generation=?,credential_generation=?,association_generation=?,association_digest=?,state=?,reason=?,recovery_locator=case when ? then recovery_locator else null end where id=?
            """,owner,generation.get("owner_generation"),generation.get("credential_generation"),association.get("generation"),associationDigest(principal.issuer(),principal.subject()),eligible?"PENDING":"SUPPRESSED",eligible?null:"NO_VERIFIED_EMAIL",eligible,event.get("id"));
    }
    private void localExclusion(DSLContext sql,UUID owner){
        Instant now=now(sql),at=now.truncatedTo(java.time.temporal.ChronoUnit.SECONDS);var generation=generations(sql,owner);
        UUID id=UUID.randomUUID();byte[] digest=associationDigest("urn:armoney:auth:local-login:v1",id.toString());
        sql.execute("""
            insert into historical_login_notice_events(id,source_kind,issuer,client_id,original_redirect_uri,event_id,authenticated_at,eligible,binding_digest,recipient_commitment,created_at,capture_deadline,delivery_deadline,tombstone_until,identity_id,owner_generation,credential_generation,state,reason)
            values(?,'HISTORICAL_LOCAL','urn:armoney:auth:local-login:v1','local','',?,cast(? as timestamptz),false,?,?,cast(? as timestamptz),cast(? as timestamptz),cast(? as timestamptz),cast(? as timestamptz),?,?,?,'SUPPRESSED','NO_VERIFIED_EMAIL')
            """,id,id,at.toString(),digest,digest,now.toString(),at.plusSeconds(600).toString(),at.plusSeconds(86405).toString(),now.plusSeconds(604800).toString(),owner,generation.get("owner_generation"),generation.get("credential_generation"));
    }
    Optional<Pending> claim(){return database.transaction(sql->{
        cleanup(sql);
        Record row=sql.fetchOne("""
            select e.* from historical_login_notice_events e left join login_notification_outbox o on o.historical_intent_id=e.id
            where e.identity_id is not null and e.eligible and ((e.state='PENDING' and e.next_attempt_at<=clock_timestamp()) or (e.state='LEASED' and e.leased_until<=clock_timestamp()))
            and e.delivery_deadline>clock_timestamp() and (o.id is null or (o.state='PENDING' and o.next_attempt_at<=clock_timestamp()) or (o.state='LEASED' and o.leased_until<=clock_timestamp()))
            order by e.next_attempt_at,e.id for update of e skip locked limit 1
            """);
        if(row==null)return Optional.empty();UUID lease=UUID.randomUUID();
        sql.execute("update historical_login_notice_events set state='LEASED',lease_id=?,leased_until=clock_timestamp()+interval '60 seconds',attempts=attempts+1 where id=?",lease,row.get("id"));
        return Optional.of(new Pending(row.get("id",UUID.class),lease,row.get("identity_id",UUID.class),query(row)));
    });}
    Optional<PostgresLoginNotificationOutbox.Claim> prepare(Pending pending,HistoricalNoticeContacts.Observation observation,String name){return database.transaction(sql->{
        PostgresVerificationProjectionStore.lockControls(sql);PostgresLegacyMigrationStore.lockOwner(sql,pending.owner());
        Record event=leased(sql,pending);if(event==null)return Optional.empty();
        if(!localCurrent(sql,event)){suppress(sql,event,"SECURITY_REVOKED");return Optional.empty();}
        if(!observation.matched()){suppress(sql,event,observation.rejected().name());return Optional.empty();}
        if(observation.until().isBefore(now(sql)))throw unavailable();
        Record existing=sql.fetchOne("select * from login_notification_outbox where historical_intent_id=? for update",pending.id());
        String display=name==null?null:LoginEmail.name(name);String issuer=outboxIssuer(event.get("issuer",String.class));
        UUID outboxId;int attempts;
        if(existing==null){
            if(config.keys==null)throw unavailable();
            outboxId=UUID.randomUUID();String key=config.keys.currentId();
            // Derived ciphertext keeps the original durable event's retention clock, not a new one.
            Instant created=time(event,"created_at"),expires=Collections.min(List.of(time(event,"delivery_deadline"),created.plusSeconds(86400)));
            if(!expires.isAfter(now(sql))){terminal(sql,event,"EXPIRED","EVENT_EXPIRED");return Optional.empty();}
            var context=new LoginNotificationCrypto.Context(outboxId,issuer,event.get("event_id",UUID.class),pending.owner(),key,event.get("binding_digest",byte[].class),time(event,"authenticated_at"));
            var encrypted=encryption.encrypt(context,new LoginNotificationCrypto.Payload(HexFormat.of().formatHex(event.get("binding_digest",byte[].class)),observation.email(),display));
            // V24 expiry max is based on this creation; original event deadline is stricter.
            sql.execute("""
                insert into login_notification_outbox(id,issuer,event_id,identity_id,key_id,authority_stamp,occurred_at,created_at,expires_at,tombstone_until,state,attempts,next_attempt_at,lease_id,leased_until,profile_frozen,capture_nonce,nonce,ciphertext,source_kind,historical_intent_id)
                values(?,?,?,?,?,?,cast(? as timestamptz),cast(? as timestamptz),cast(? as timestamptz),cast(? as timestamptz),'LEASED',1,clock_timestamp(),?,clock_timestamp()+interval '60 seconds',true,?,?,?,'HISTORICAL_SSO',?)
                """,outboxId,issuer,event.get("event_id"),pending.owner(),key,event.get("binding_digest"),time(event,"authenticated_at").toString(),created.toString(),expires.toString(),created.plusSeconds(604800).toString(),pending.lease(),encrypted.nonce(),encrypted.nonce(),encrypted.ciphertext(),pending.id());
            attempts=1;
        }else{
            if(!Set.of("PENDING","LEASED").contains(existing.get("state",String.class))||existing.get("attempts",Integer.class)>=5){suppress(sql,event,"DELIVERY_EXHAUSTED");return Optional.empty();}
            if(!time(existing,"expires_at").isAfter(now(sql))){suppress(sql,event,"EVENT_EXPIRED");return Optional.empty();}
            var context=new LoginNotificationCrypto.Context(existing.get("id",UUID.class),issuer,event.get("event_id",UUID.class),pending.owner(),existing.get("key_id",String.class),existing.get("authority_stamp",byte[].class),time(existing,"occurred_at"));
            if(crypto==null)throw unavailable();var payload=crypto.decrypt(context,existing.get("nonce",byte[].class),existing.get("ciphertext",byte[].class));
            if(!payload.recipient().equals(observation.email()))throw unavailable();display=payload.displayName();outboxId=existing.get("id",UUID.class);attempts=existing.get("attempts",Integer.class)+1;
            sql.execute("update login_notification_outbox set state='LEASED',lease_id=?,leased_until=clock_timestamp()+interval '60 seconds',attempts=attempts+1 where id=?",pending.lease(),outboxId);
        }
        if(observation.until().isBefore(now(sql)))throw unavailable();
        return Optional.of(new PostgresLoginNotificationOutbox.Claim(outboxId,pending.lease(),pending.owner(),observation.email(),time(event,"authenticated_at"),attempts,true,display));
    });}
    record Prepared(Pending pending,PostgresLoginNotificationOutbox.Claim claim,Instant observationUntil,Instant leaseUntil){
        @Override public String toString(){return "HistoricalNoticePrepared[REDACTED]";}
    }
    Optional<Prepared> prepareDelivery(Pending pending,HistoricalNoticeContacts.Observation observation,String name){
        var claim=prepare(pending,observation,name);if(claim.isEmpty())return Optional.empty();
        return database.transaction(sql->{
            Record event=leased(sql,pending);if(event==null)return Optional.empty();
            Record outbox=sql.fetchOne("select * from login_notification_outbox where id=? and historical_intent_id=? and state='LEASED' and lease_id=? and leased_until>clock_timestamp() for update",claim.get().id(),pending.id(),claim.get().lease());
            if(outbox==null)return Optional.empty();
            Instant deadline=Collections.min(List.of(time(event,"leased_until"),time(event,"delivery_deadline"),time(outbox,"leased_until"),time(outbox,"expires_at")));
            return Optional.of(new Prepared(pending,claim.get(),observation.until(),deadline));
        });
    }
    // Called after rendering, immediately before the SMTP transport. The DB check cannot
    // make an external network effect atomic; the remaining TOCTOU is explicitly bounded.
    Result send(Prepared prepared,LoginNotificationWorker.Sender sender)throws InterruptedException{
        return send(prepared,sender,System::nanoTime);
    }
    Result send(Prepared prepared,LoginNotificationWorker.Sender sender,java.util.function.LongSupplier monotonic)throws InterruptedException{
        long started=monotonic.getAsLong();
        long remainingNanos=database.transaction(sql->{
            PostgresVerificationProjectionStore.lockControls(sql);PostgresLegacyMigrationStore.lockOwner(sql,prepared.pending().owner());
            Record event=leased(sql,prepared.pending());if(event==null||!localCurrent(sql,event))return 0L;
            Record outbox=sql.fetchOne("select id from login_notification_outbox where id=? and historical_intent_id=? and state='LEASED' and lease_id=? and leased_until>clock_timestamp() and expires_at>clock_timestamp() for update",prepared.claim().id(),prepared.pending().id(),prepared.claim().lease());
            Instant checked=now(sql);
            if(outbox==null)return 0L;
            Instant until=prepared.observationUntil().isBefore(prepared.leaseUntil())?prepared.observationUntil():prepared.leaseUntil();
            return checked.isBefore(until)?Duration.between(checked,until).toNanos():0L;
        });
        // Anchor BEFORE the transaction and subtract all elapsed time, including commit
        // acknowledgement delay. This conservatively understates the DB-clock remainder.
        long elapsed=monotonic.getAsLong()-started;
        return remainingNanos>0&&elapsed>=0&&elapsed<remainingNanos?sender.send(prepared.claim()):Result.TRANSIENT_FAILURE;
    }
    void finish(Pending pending,PostgresLoginNotificationOutbox.Claim claim,Result result){database.transaction(sql->{
        Record event=leased(sql,pending);if(event==null)return null;
        Record outbox=sql.fetchOne("select * from login_notification_outbox where id=? and historical_intent_id=? and state='LEASED' and lease_id=? and leased_until>clock_timestamp() for update",claim.id(),pending.id(),claim.lease());if(outbox==null)return null;
        String state=result==Result.ACCEPTED?"SENT":result==Result.PERMANENT_FAILURE||outbox.get("attempts",Integer.class)>=5?"DEAD":"PENDING";
        if(!state.equals("PENDING")){
            sql.execute("update login_notification_outbox set state=?,ciphertext=null,lease_id=null,leased_until=null where id=?",state,claim.id());
            terminal(sql,event,state.equals("SENT")?"SENT":"SUPPRESSED",state.equals("SENT")?"SMTP_ACCEPTED":"DELIVERY_FAILED");
        }else{
            long delay=Math.min(900,5L<<Math.min(7,outbox.get("attempts",Integer.class)-1));
            sql.execute("update login_notification_outbox set state='PENDING',lease_id=null,leased_until=null,next_attempt_at=clock_timestamp()+(? * interval '1 second') where id=?",delay,claim.id());retry(sql,event,delay);
        }
        return null;
    });}
    void retry(Pending pending){database.transaction(sql->{Record event=leased(sql,pending);if(event!=null)retry(sql,event,Math.min(900,5L<<Math.min(7,event.get("attempts",Integer.class)-1)));return null;});}
    private void retry(DSLContext sql,Record event,long seconds){sql.execute("update historical_login_notice_events set state='PENDING',reason='RECOVERY_PENDING',lease_id=null,leased_until=null,next_attempt_at=clock_timestamp()+(? * interval '1 second') where id=?",seconds,event.get("id"));}
    private Record leased(DSLContext sql,Pending pending){return sql.fetchOne("select * from historical_login_notice_events where id=? and identity_id=? and state='LEASED' and lease_id=? and leased_until>clock_timestamp() and delivery_deadline>clock_timestamp() for update",pending.id(),pending.owner(),pending.lease());}
    private boolean localCurrent(DSLContext sql,Record event){
        UUID owner=event.get("identity_id",UUID.class);Record generation=sql.fetchOne("select * from legacy_auth_generations where identity_id=?",owner);
        if(generation==null||!Objects.equals(generation.get("owner_generation"),event.get("owner_generation"))||!Objects.equals(generation.get("credential_generation"),event.get("credential_generation")))return false;
        if(sql.fetchOne("select identity_id from managed_registration_principals where identity_id=? union all select identity_id from managed_identity_sources where identity_id=?",owner,owner)!=null)return false;
        for(Record row:sql.fetch("select a.subject,a.generation from legacy_auth_association_generations a join external_identities x on x.issuer=a.issuer and x.subject=a.subject and x.identity_id=a.identity_id where a.issuer=? and a.identity_id=? and a.active",event.get("issuer"),owner))
            if(Objects.equals(row.get("generation"),event.get("association_generation"))&&same(event,"association_digest",associationDigest(event.get("issuer",String.class),row.get("subject",String.class))))return true;
        return false;
    }
    private static Record generations(DSLContext sql,UUID owner){Record row=sql.fetchOne("select * from legacy_auth_generations where identity_id=? for update",owner);if(row==null)throw unavailable();return row;}
    private void suppress(DSLContext sql,Record event,String reason){
        sql.execute("update login_notification_outbox set state='SKIPPED',ciphertext=null,lease_id=null,leased_until=null where historical_intent_id=? and state in ('PENDING','LEASED')",event.get("id"));terminal(sql,event,"SUPPRESSED",reason);
    }
    private void terminal(DSLContext sql,Record event,String state,String reason){sql.execute("update historical_login_notice_events set state=?,reason=?,recovery_locator=null,lease_id=null,leased_until=null where id=?",state,reason,event.get("id"));}
    private void cleanup(DSLContext sql){
        for(Record event:sql.fetch("select * from historical_login_notice_events where state='CANDIDATE' and capture_deadline+interval '5 seconds'<clock_timestamp() order by capture_deadline for update skip locked limit 100"))
            terminal(sql,event,"EXPIRED","ORPHAN_EXPIRED");
        for(Record event:sql.fetch("select * from historical_login_notice_events where identity_id is not null and state in ('PENDING','LEASED') and delivery_deadline<=clock_timestamp() order by delivery_deadline for update skip locked limit 100")){
            sql.execute("update login_notification_outbox set state='EXPIRED',ciphertext=null,lease_id=null,leased_until=null where historical_intent_id=? and state in ('PENDING','LEASED')",event.get("id"));terminal(sql,event,"EXPIRED","EVENT_EXPIRED");
        }
        // Delete only bounded, unreferenced expired candidate/terminal groups.
        for(Record event:sql.fetch("select id from historical_login_notice_events where state in ('SENT','SUPPRESSED','EXPIRED') and tombstone_until<clock_timestamp() order by created_at for update skip locked limit 100")){
            sql.execute("delete from login_notification_outbox where historical_intent_id=? and tombstone_until<=clock_timestamp() and state in ('SENT','DEAD','SKIPPED','EXPIRED')",event.get("id"));
            if(sql.fetchOne("select id from login_notification_outbox where historical_intent_id=?",event.get("id"))==null){sql.execute("delete from historical_login_notice_token_aliases where event_row_id=?",event.get("id"));sql.execute("delete from historical_login_notice_events where id=?",event.get("id"));}
        }
    }
    private static HistoricalNoticeContacts.Query query(Record row){return new HistoricalNoticeContacts.Query(UUID.randomUUID(),row.get("issuer",String.class),row.get("event_id",UUID.class),time(row,"authenticated_at"),row.get("provider_key_id",String.class),row.get("binding_digest",byte[].class),row.get("recipient_commitment",byte[].class),row.get("recovery_locator",byte[].class));}
    private static byte[] associationDigest(String issuer,String subject){return HistoricalNoticeCandidate.binding(issuer,subject,"association","association","association",new UUID(0,0),Instant.EPOCH);}
    private static String outboxIssuer(String issuer){return "urn:armoney:notice:historical-sso:v1:"+HexFormat.of().formatHex(associationDigest(issuer,"issuer"));}
    private static boolean same(Record row,String name,byte[] expected){byte[] value=row.get(name,byte[].class);return value!=null&&MessageDigest.isEqual(value,expected);}
    private static Instant time(Record row,String name){return row.get(name,OffsetDateTime.class).toInstant();}
    private static Instant now(DSLContext sql){return sql.fetchOne("select clock_timestamp()").get(0,OffsetDateTime.class).toInstant();}
    private static Rejected rejected(HistoricalNoticeCandidateRejectionCode code){return new Rejected(code);}
    private static IllegalStateException unavailable(){return new IllegalStateException("Historical notice persistence unavailable");}
}
