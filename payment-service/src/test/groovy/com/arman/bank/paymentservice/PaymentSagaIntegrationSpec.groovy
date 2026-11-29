package com.arman.bank.paymentservice

import com.arman.bank.paymentservice.application.*
import com.arman.bank.paymentservice.domain.*
import com.arman.bank.paymentservice.infrastructure.*
import com.arman.bank.runtime.*
import org.testcontainers.containers.PostgreSQLContainer
import spock.lang.*
import java.util.concurrent.*

/** Real payment DB proves orchestration only; ledger money movement needs integrated acceptance. */
class PaymentSagaIntegrationSpec extends Specification {
    @Shared PostgreSQLContainer pg
    @Shared Database db
    PostgresPayments payments
    PostgresPaymentSaga sagas
    UUID alice=UUID.randomUUID(),bob=UUID.randomUUID()
    PaymentRequest request=new PaymentRequest(UUID.randomUUID(),bob,'+971501234567','AED',125L)
    PaymentPeers.Mapping mapping=new PaymentPeers.Mapping(UUID.randomUUID(),UUID.randomUUID(),UUID.randomUUID())
    def setupSpec() { pg=new PostgreSQLContainer('postgres:17.6-alpine');pg.start();db=new Database(pg.jdbcUrl,pg.username,pg.password) }
    def cleanupSpec() { db?.close();pg?.stop() }
    def setup() {
        db.transaction { it.execute('truncate payment_message_quarantine,payment_message_inbox,payment_message_outbox,payment_sagas,email_outbox,notifications,payments') }
        payments=new PostgresPayments(db,true);sagas=new PostgresPaymentSaga(db)
    }
    long count(String table) { db.transaction { it.fetchOne('select count(*) from '+table).get(0,Long) } }
    def accept(String key='saga') { payments.create(alice,key,request,mapping) }
    byte[] result(Payment p,String outcome='POSTED',UUID event=UUID.randomUUID()) {
        def command=db.transaction { it.fetchOne("select payload from payment_message_outbox where payment_id=? and message_type='PostTransfer'",p.id()).get('payload',byte[]) }
        def m=InternalHttp.JSON.readValue(command,Map)
        m.causation_id=m.event_id;m.event_id=event.toString();m.producer='ledger-service';m.message_type='TransferResult';m.payload.outcome=outcome
        InternalHttp.JSON.writeValueAsBytes(m)
    }
    def receive(Payment p,byte[] bytes,long offset=0) { sagas.receive(SagaMessages.RESULTS,0,offset,p.id().toString(),bytes) }
    def due(Payment p) { db.transaction { it.execute("update payment_sagas set next_attempt_at=clock_timestamp()-interval '1 second',lease_until=case when lease_token is null then null else clock_timestamp()-interval '1 second' end where payment_id=?",p.id()) } }
    def 'concurrent identical submissions atomically retain one saga original command and requester key'() {
        given:
        def pool=Executors.newFixedThreadPool(6)
        when:
        def all=(1..6).collect { pool.submit({accept()} as Callable) }.collect { it.get(10,TimeUnit.SECONDS) }
        then:
        all*.id().toSet().size()==1
        count('payments')==1;count('payment_sagas')==1;count('payment_message_outbox')==1
        new PostgresPayments(db).claim().empty
        payments.findKey(alice,'saga',request).get().id()==all.first().id()
        when:
        payments.create(alice,'saga',new PaymentRequest(request.sourceWalletId(),bob,request.recipientPhone(),'AED',126L),mapping)
        then:
        thrown(PaymentFailure)
        cleanup:
        pool.shutdownNow();pool.awaitTermination(5,TimeUnit.SECONDS)
    }
    def 'acceptance failure after payment insertion rolls back entire intent'() {
        given:
        db.transaction { it.execute("CREATE FUNCTION fail_saga() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''synthetic''; END'"); it.execute('CREATE TRIGGER reject_saga BEFORE INSERT ON payment_message_outbox FOR EACH ROW EXECUTE FUNCTION fail_saga()') }
        when:
        accept()
        then:
        thrown(org.jooq.exception.DataAccessException)
        count('payments')==0;count('payment_sagas')==0;count('payment_message_outbox')==0
        cleanup:
        db.transaction { it.execute('DROP TRIGGER IF EXISTS reject_saga ON payment_message_outbox');it.execute('DROP FUNCTION IF EXISTS fail_saga()') }
    }
    def 'result terminal transaction and notifications roll back then redelivery converges once'() {
        given:
        def p=accept();def bytes=result(p)
        db.transaction { it.execute("CREATE FUNCTION fail_saga() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''synthetic''; END'"); it.execute('CREATE TRIGGER reject_saga BEFORE INSERT ON notifications FOR EACH ROW EXECUTE FUNCTION fail_saga()') }
        when:
        receive(p,bytes)
        then:
        thrown(org.jooq.exception.DataAccessException)
        payments.visible(alice,p.id()).get().status()=='PENDING'
        count('payment_message_inbox')==0;count('notifications')==0;count('email_outbox')==0
        when:
        db.transaction { it.execute('DROP TRIGGER reject_saga ON notifications');it.execute('DROP FUNCTION fail_saga()') }
        receive(p,bytes);receive(p,bytes,1);receive(p,result(p),2)
        then:
        payments.visible(alice,p.id()).get().status()=='COMPLETED'
        count('notifications')==2;count('email_outbox')==2;count('payment_message_outbox')==2
        cleanup:
        db.transaction { it.execute('DROP TRIGGER IF EXISTS reject_saga ON notifications');it.execute('DROP FUNCTION IF EXISTS fail_saga()') }
    }
    def 'unknown mismatched and contradictory results quarantine without false financial completion'() {
        given:
        def p=accept();def bytes=result(p)
        def changed=InternalHttp.JSON.readValue(bytes,Map);changed.payload.amount_minor=126;changed.event_id=UUID.randomUUID().toString()
        when:
        receive(p,InternalHttp.JSON.writeValueAsBytes(changed))
        then:
        count('payment_message_quarantine')==1
        payments.visible(alice,p.id()).get().status()=='PENDING'
        when:
        receive(p,bytes,1)
        receive(p,result(p,'INSUFFICIENT_FUNDS'),2)
        changed=InternalHttp.JSON.readValue(bytes,Map);changed.payload.outcome='BALANCE_LIMIT'
        receive(p,InternalHttp.JSON.writeValueAsBytes(changed),3)
        then:
        payments.visible(alice,p.id()).get().status()=='COMPLETED'
        count('payment_message_quarantine')==3
        count('notifications')==2
    }
    def 'lost publish ack and expired lease retry identical bytes while stale ack cannot finish newer claim'() {
        given:
        def p=accept();def old=sagas.claimDelivery().get()
        when:
        db.transaction { it.execute("update payment_message_outbox set lease_until=clock_timestamp()-interval '1 second' where event_id=?",old.eventId()) }
        def fresh=new PostgresPaymentSaga(db).claimDelivery().get()
        sagas.delivered(old)
        then:
        fresh.eventId()==old.eventId();Arrays.equals(fresh.bytes(),old.bytes())
        db.transaction { it.fetchOne('select published_at from payment_message_outbox where event_id=?',old.eventId()).get('published_at') }==null
        when:
        sagas.delivered(fresh);due(p)
        def recovery=sagas.claimRecovery().get();sagas.reconcile(recovery,null,true)
        then:
        sagas.claimDelivery().get().eventId()==old.eventId()
        payments.visible(alice,p.id()).get().status()=='PENDING'
    }
    def 'reconciliation race fences stale worker and late event agrees with authoritative rejection'() {
        given:
        def p=accept();due(p);def stale=sagas.claimRecovery().get();due(p)
        def current=new PostgresPaymentSaga(db).claimRecovery().get()
        when:
        sagas.reconcile(stale,PaymentPeers.Outcome.POSTED,false)
        then:
        payments.visible(alice,p.id()).get().status()=='PENDING'
        when:
        sagas.reconcile(current,PaymentPeers.Outcome.INSUFFICIENT_FUNDS,false)
        receive(p,result(p,'INSUFFICIENT_FUNDS'))
        receive(p,result(p,'POSTED'),1)
        then:
        payments.visible(alice,p.id()).get().rejectionReason()=='INSUFFICIENT_FUNDS'
        count('notifications')==1;count('email_outbox')==1;count('payment_message_quarantine')==1
    }
    def 'database enforces outbox bytes transport and terminal saga immutability'() {
        given:
        def p=accept()
        when:
        db.transaction { it.execute("update payment_message_outbox set payload=? where payment_id=?",'tampered'.bytes,p.id()) }
        then:
        thrown(org.jooq.exception.DataAccessException)
        when:
        db.transaction { it.execute("update payments set transport_mode='HTTP' where id=?",p.id()) }
        then:
        thrown(org.jooq.exception.DataAccessException)
        when:
        receive(p,result(p))
        db.transaction { it.execute("update payment_sagas set state='RECONCILING' where payment_id=?",p.id()) }
        then:
        thrown(org.jooq.exception.DataAccessException)
    }
    def 'recovery fence permits durable idempotent reads and rejects new intent before admission'() {
        given:
        def p=accept()
        def peers=Mock(PaymentPeers)
        def service=new PaymentService(payments,peers,true)
        expect:
        service.submit(alice,'saga',request).id()==p.id()
        when:
        service.submit(alice,'new-key',request)
        then:
        def e=thrown(PaymentFailure)
        e.status()==503;e.code()=='recovery_fenced'
        count('payments')==1
        0 * peers._
    }
}
