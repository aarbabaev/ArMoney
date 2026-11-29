package com.arman.bank.paymentservice.infrastructure;

import com.arman.bank.paymentservice.application.PaymentPeers;
import com.arman.bank.paymentservice.domain.Payment;
import com.arman.bank.runtime.Database;
import java.util.*;
import org.jooq.DSLContext;

/** Every durable handler has exactly one local transaction, with no network I/O. */
public final class PostgresPaymentSaga {
    private static final String HANDLER = "payment-ledger-result-v1";
    private final Database db;
    public PostgresPaymentSaga(Database db) { this.db = db; }
    public record Delivery(UUID eventId, UUID paymentId, String topic, byte[] bytes, UUID token, int attempts) {}
    public record Recovery(Payment payment, UUID token, long version, int attempts) {}
    static void accept(DSLContext sql, Payment p) {
        UUID command=UUID.randomUUID(), correlation=UUID.randomUUID(), admission=UUID.randomUUID();
        sql.execute("insert into payment_sagas(payment_id,saga_id,command_event_id,correlation_id,admission_id,state) values (?,?,?,?,?,'WAITING_LEDGER')",
                p.id(),p.id(),command,correlation,admission);
        enqueue(sql,p.id(),command,SagaMessages.COMMANDS,"PostTransfer",SagaMessages.command(p,command,correlation,admission));
    }
    private static void enqueue(DSLContext sql, UUID payment, UUID event, String topic, String type, byte[] bytes) {
        sql.execute("insert into payment_message_outbox(event_id,payment_id,topic,message_type,payload,payload_hash) values (?,?,?,?,?,?)",
                event,payment,topic,type,bytes,SagaMessages.hash(bytes));
    }
    public boolean pending() { return db.transaction(sql -> sql.fetchOne("""
        select exists(select 1 from payment_sagas where state in ('WAITING_LEDGER','RECONCILING'))
          or exists(select 1 from payment_message_outbox where published_at is null) as pending
        """).get("pending",Boolean.class)); }
    /** Bounded aggregate alert evidence, no financial or contact payloads. */
    public boolean attentionRequired() {
        return db.transaction(sql -> sql.fetchOne("""
            select exists(select 1 from payment_sagas where state in ('WAITING_LEDGER','RECONCILING') and attention_due_at<=clock_timestamp())
              or exists(select 1 from payment_message_quarantine) as attention
            """).get("attention",Boolean.class));
    }
    public Optional<Delivery> claimDelivery() {
        return db.transaction(sql -> {
            var r=sql.fetchOne("""
                select * from payment_message_outbox where published_at is null and next_attempt_at <= clock_timestamp()
                and (lease_until is null or lease_until <= clock_timestamp()) order by next_attempt_at,created_at,event_id for update skip locked limit 1
                """);
            if(r==null) return Optional.empty();
            UUID token=UUID.randomUUID(); UUID id=r.get("event_id",UUID.class);
            sql.execute("update payment_message_outbox set lease_token=?,lease_until=clock_timestamp()+interval '30 seconds',attempts=least(attempts,999999)+1 where event_id=?",token,id);
            return Optional.of(new Delivery(id,r.get("payment_id",UUID.class),r.get("topic",String.class),r.get("payload",byte[].class),token,r.get("attempts",Integer.class)+1));
        });
    }
    public void delivered(Delivery d) {
        db.transaction(sql -> sql.execute("""
            update payment_message_outbox set published_at=clock_timestamp(),lease_token=null,lease_until=null
            where event_id=? and lease_token=? and lease_until>clock_timestamp()
            """,d.eventId(),d.token()));
    }
    public void deferDelivery(Delivery d) {
        db.transaction(sql -> sql.execute("""
            update payment_message_outbox set lease_token=null,lease_until=null,next_attempt_at=clock_timestamp()+(? * interval '1 second')
            where event_id=? and lease_token=? and lease_until>clock_timestamp()
            """,delay(d.attempts()),d.eventId(),d.token()));
    }
    private static int delay(int attempts) { int max=Math.min(60,1<<Math.min(6,Math.max(0,attempts-1))); return java.util.concurrent.ThreadLocalRandom.current().nextInt(Math.max(1,max/2),max+1); }
    public void receive(String topic,int partition,long offset,String key,byte[] bytes) {
        final SagaMessages.Result result;
        if (!SagaMessages.RESULTS.equals(topic)) { quarantine(topic,partition,offset,bytes,"unexpected_topic"); return; }
        try { result=SagaMessages.result(key,bytes); }
        catch(IllegalArgumentException bad) { quarantine(topic,partition,offset,bytes,"invalid_ledger_event"); return; }
        String hash=SagaMessages.hash(bytes);
        db.transaction(sql -> {
            // Serializes payment event/reconciliation races; absent IDs are durably quarantined.
            var saga=sql.fetchOne("select * from payment_sagas where payment_id=? for update",result.paymentId());
            var prior=sql.fetchOne("select * from payment_message_inbox where handler=? and event_id=?",HANDLER,result.eventId());
            if(prior!=null) {
                if(!hash.equals(prior.get("payload_hash",String.class)) || !result.paymentId().equals(prior.get("payment_id",UUID.class)))
                    quarantine(sql,topic,partition,offset,hash,"event_identity_conflict");
                return null;
            }
            if(saga==null) {
                inbox(sql,result,hash,"QUARANTINED");
                quarantine(sql,topic,partition,offset,hash,"unknown_payment"); return null;
            }
            var p=PostgresPayments.payment(sql.fetchOne("select * from payments where id=?",result.paymentId()));
            if(!matches(p,result) || !saga.get("correlation_id",UUID.class).equals(result.correlationId()) || !saga.get("command_event_id",UUID.class).equals(result.causationId())) {
                inbox(sql,result,hash,"QUARANTINED");
                quarantine(sql,topic,partition,offset,hash,"result_command_conflict"); return null;
            }
            if(!"PENDING".equals(p.status()) && !sameOutcome(p,result.outcome())) {
                inbox(sql,result,hash,"QUARANTINED");
                quarantine(sql,topic,partition,offset,hash,"contradictory_result"); return null;
            }
            inbox(sql,result,hash,"APPLIED");
            if("PENDING".equals(p.status())) terminal(sql,p,saga,result.outcome(),result.eventId(),false);
            return null;
        });
    }
    private static void inbox(DSLContext sql,SagaMessages.Result r,String hash,String disposition) {
        sql.execute("insert into payment_message_inbox(handler,event_id,payment_id,payload_hash,disposition) values (?,?,?,?,?)",HANDLER,r.eventId(),r.paymentId(),hash,disposition);
    }
    private static boolean matches(Payment p,SagaMessages.Result r) {
        return p.requesterId().equals(r.requesterId()) && p.debitAccountId().equals(r.debitId()) && p.creditAccountId().equals(r.creditId())
                && p.request().amountMinor()==r.amount() && "AED".equals(p.request().currency());
    }
    private static boolean sameOutcome(Payment p,PaymentPeers.Outcome outcome) {
        return outcome==PaymentPeers.Outcome.POSTED ? "COMPLETED".equals(p.status()) : "REJECTED".equals(p.status()) && outcome.name().equals(p.rejectionReason());
    }
    private static void terminal(DSLContext sql,Payment p,org.jooq.Record saga,PaymentPeers.Outcome outcome,UUID evidence,boolean reconciliation) {
        String status=outcome==PaymentPeers.Outcome.POSTED ? "COMPLETED" : "REJECTED";
        var row=sql.fetchOne("""
            update payments set status=?,rejection_reason=?,updated_at=clock_timestamp() where id=? and status='PENDING' and transport_mode='KAFKA' returning *
            """,status,outcome==PaymentPeers.Outcome.POSTED?null:outcome.name(),p.id());
        if(row==null) throw new IllegalStateException("saga_state_conflict");
        sql.execute("""
            update payment_sagas set state=?,state_version=state_version+1,result_event_id=?,evidence_id=?,lease_token=null,lease_until=null,last_error=null where payment_id=? and state_version=?
            """,status,reconciliation?null:evidence,reconciliation?evidence:null,p.id(),saga.get("state_version",Long.class));
        var done=PostgresPayments.payment(row);
        PostgresPayments.notify(sql,done.requesterId(),done,status.equals("COMPLETED")?"PAYMENT_COMPLETED":"PAYMENT_REJECTED");
        if(status.equals("COMPLETED")) PostgresPayments.notify(sql,done.request().recipientId(),done,"PAYMENT_RECEIVED");
        UUID fact=UUID.randomUUID();
        enqueue(sql,p.id(),fact,SagaMessages.OUTCOMES,status.equals("COMPLETED")?"PaymentCompleted":"PaymentRejected",
                SagaMessages.terminal(done,fact,saga.get("correlation_id",UUID.class),evidence));
    }
    public Optional<Recovery> claimRecovery() {
        return db.transaction(sql -> {
            var r=sql.fetchOne("""
                select * from payment_sagas where state in ('WAITING_LEDGER','RECONCILING') and next_attempt_at<=clock_timestamp()
                and (lease_until is null or lease_until<=clock_timestamp()) order by next_attempt_at,payment_id for update skip locked limit 1
                """);
            if(r==null) return Optional.empty();
            UUID id=r.get("payment_id",UUID.class),token=UUID.randomUUID();
            sql.execute("""
                update payment_sagas set state='RECONCILING',state_version=state_version+1,attempts=least(attempts,999999)+1,
                attention_required=(attention_due_at<=clock_timestamp()),lease_token=?,lease_until=clock_timestamp()+interval '30 seconds' where payment_id=?
                """,token,id);
            return Optional.of(new Recovery(PostgresPayments.payment(sql.fetchOne("select * from payments where id=?",id)),token,r.get("state_version",Long.class)+1,r.get("attempts",Integer.class)+1));
        });
    }
    public void reconcile(Recovery claim,PaymentPeers.Outcome outcome,boolean missing) {
        db.transaction(sql -> {
            var saga=sql.fetchOne("""
                select * from payment_sagas where payment_id=? and lease_token=? and lease_until>clock_timestamp() and state_version=? and state='RECONCILING' for update
                """,claim.payment().id(),claim.token(),claim.version());
            if(saga==null) return null;
            if(outcome!=null) terminal(sql,claim.payment(),saga,outcome,UUID.randomUUID(),true);
            else {
                if(missing) sql.execute("update payment_message_outbox set published_at=null,next_attempt_at=clock_timestamp(),lease_token=null,lease_until=null where event_id=?",saga.get("command_event_id",UUID.class));
                sql.execute("""
                    update payment_sagas set lease_token=null,lease_until=null,next_attempt_at=clock_timestamp()+(? * interval '1 second'),last_error=? where payment_id=?
                    """,delay(claim.attempts()),missing?"result_missing":"lookup_unavailable",claim.payment().id());
            }
            return null;
        });
    }
    private void quarantine(String topic,int partition,long offset,byte[] bytes,String reason) { db.transaction(sql -> { quarantine(sql,topic,partition,offset,SagaMessages.hash(bytes),reason); return null; }); }
    private static void quarantine(DSLContext sql,String topic,int partition,long offset,String hash,String reason) {
        sql.execute("insert into payment_message_quarantine(id,source_topic,source_partition,source_offset,payload_hash,reason) values (?,?,?,?,?,?) on conflict do nothing",
                UUID.randomUUID(),topic,partition,offset,hash,reason);
    }
}
