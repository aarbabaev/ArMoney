package com.arman.bank.authservice.infrastructure;

import com.arman.bank.authservice.application.HistoricalNoticeCandidate;
import com.arman.bank.runtime.Database;
import org.jooq.DSLContext;
import org.jooq.Record;
import java.security.MessageDigest;
import java.time.*;
import java.util.*;
import static com.arman.bank.authservice.infrastructure.ProductionProviderAcceptanceController.*;

/** Test artifact only: immutable private scope and read-only counts, never AuthMain routes. */
final class ProductionProviderAcceptanceHistorical implements HistoricalOperations {
    private final Database database;private final String expectedIssuer;
    private String issuer,client,subject;private final Set<UUID> events=new HashSet<>();
    ProductionProviderAcceptanceHistorical(Database database,String issuer){this.database=Objects.requireNonNull(database);this.expectedIssuer=Objects.requireNonNull(issuer);}
    private <T>T read(Deadline deadline,java.util.function.Function<DSLContext,T> work){
        deadline.remaining();return database.transaction(sql->{
            sql.execute("set transaction isolation level repeatable read, read only");
            sql.fetchOne("select set_config('statement_timeout',?,true),set_config('lock_timeout',?,true)",Long.toString(Math.min(500,deadline.millis())),Long.toString(Math.min(500,deadline.millis())));
            T result=work.apply(sql);deadline.remaining();return result;
        });
    }
    @Override public synchronized Map<String,?> bind(Map<String,String> context,Deadline deadline){
        if(issuer!=null||!context.keySet().equals(Set.of("issuer","client_id","subject")))throw new Rejected(503);
        String proposedIssuer=context.get("issuer"),proposedClient=context.get("client_id"),proposedSubject=context.get("subject");
        if(!expectedIssuer.equals(proposedIssuer)||!Set.of("armoney-ios","armoney-android","armoney-web").contains(proposedClient))throw new Rejected(400);
        try{HistoricalNoticeCandidate.uuid(proposedSubject);}catch(RuntimeException invalid){throw new Rejected(400);}
        read(deadline,sql->{
            if(sql.fetchOne("select exists(select 1 from historical_login_notice_events) or exists(select 1 from historical_login_notice_token_aliases) or exists(select 1 from login_notification_outbox where source_kind='HISTORICAL_SSO')").get(0,Boolean.class))throw new Rejected(503);
            return null;
        });
        issuer=proposedIssuer;client=proposedClient;subject=proposedSubject;return Map.of("state","bound");
    }
    @Override public synchronized Map<String,?> observe(Map<String,String> context,Deadline deadline){
        requireBound();if(!context.keySet().equals(Set.of("issuer","client_id","subject","sid","jti")))throw new Rejected(400);
        if(!issuer.equals(context.get("issuer"))||!client.equals(context.get("client_id"))||!subject.equals(context.get("subject")))throw new Rejected(400);
        try{HistoricalNoticeCandidate.text(context.get("sid"),255);HistoricalNoticeCandidate.text(context.get("jti"),255);}catch(RuntimeException invalid){throw new Rejected(400);}
        UUID found=read(deadline,sql->{
            Record row=sql.fetchOne("""
                select e.id,e.original_redirect_uri,e.event_id,e.authenticated_at,e.binding_digest from historical_login_notice_token_aliases a
                join historical_login_notice_events e on e.id=a.event_row_id
                where a.issuer=? and a.client_id=? and a.token_id_hash=? and e.source_kind='HISTORICAL_SSO'
                """,issuer,client,HistoricalNoticeCandidate.tokenHash(context.get("jti")));
            if(row==null)return null;
            byte[] actual=HistoricalNoticeCandidate.binding(issuer,subject,client,context.get("sid"),row.get("original_redirect_uri",String.class),row.get("event_id",UUID.class),row.get("authenticated_at",OffsetDateTime.class).toInstant());
            if(!MessageDigest.isEqual(actual,row.get("binding_digest",byte[].class)))throw new Rejected(503);
            return row.get("id",UUID.class);
        });
        if(found!=null){if(!events.contains(found)&&events.size()>=16)throw new Rejected(503);events.add(found);}
        return Map.of("candidate",found!=null);
    }
    @Override public synchronized Map<String,?> snapshot(Deadline deadline){
        requireBound();return read(deadline,sql->{
            var aliases=sql.fetch("select event_row_id from historical_login_notice_token_aliases where issuer=? and client_id=? limit 65",issuer,client);
            if(aliases.size()>64||aliases.stream().anyMatch(row->!events.contains(row.get("event_row_id",UUID.class))))throw new Rejected(503);
            var rows=sql.fetch("select id,identity_id,state,reason from historical_login_notice_events where source_kind='HISTORICAL_SSO' and issuer=? and client_id=? limit 65",issuer,client);
            if(rows.size()>64||rows.stream().anyMatch(row->!events.contains(row.get("id",UUID.class))))throw new Rejected(503);
            int intents=0,pending=0,sent=0,excluded=0;
            for(Record row:rows){if(row.get("identity_id")==null)continue;intents++;String state=row.get("state",String.class);
                if(Set.of("PENDING","LEASED").contains(state))pending++;else if(state.equals("SENT"))sent++;
                else if(state.equals("SUPPRESSED")&&Set.of("NO_VERIFIED_EMAIL","INELIGIBLE_AT_EVENT","CONTACT_CHANGED_OR_BINDING_MISMATCH","CONTACT_UNVERIFIED","CONTACT_MISSING","CONTACT_INVALID","SUBJECT_DISABLED","SUBJECT_MISSING","SOURCE_DISABLED","SECURITY_REVOKED").contains(row.get("reason",String.class)))excluded++;
            }
            int sessions=sql.fetchOne("select count(*) from sessions s join external_identities x on x.identity_id=s.identity_id where x.issuer=? and x.subject=?",issuer,subject).get(0,Integer.class);
            if(sessions>64)throw new Rejected(503);
            return Map.of("candidate_count",aliases.size(),"intent_count",intents,"pending_count",pending,"sent_count",sent,"excluded_count",excluded,"session_count",sessions);
        });
    }
    private void requireBound(){if(issuer==null)throw new Rejected(503);}
    @Override public String toString(){return "HistoricalAcceptanceScope[REDACTED]";}
}
