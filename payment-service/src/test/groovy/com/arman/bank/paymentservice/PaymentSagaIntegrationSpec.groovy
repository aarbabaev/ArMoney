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
        db.transaction { it.execute('truncate payment_message_quarantine,payment_message_inbox,payment_message_outbox,payment_sagas,sms_outbox,email_outbox,notifications,payments,payment_history_versions') }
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
    def 'concurrent event and reconciliation commit one retained rejection transaction'() {
        given:
        def p=accept();due(p)
        def eventStore=new PostgresPaymentSaga(db)
        def recoveryStore=new PostgresPaymentSaga(db)
        def recovery=recoveryStore.claimRecovery().get()
        UUID eventId=UUID.randomUUID()
        byte[] bytes=result(p,'INSUFFICIENT_FUNDS',eventId)
        def command=db.transaction { it.fetchOne("select event_id,payload_hash from payment_message_outbox where payment_id=? and message_type='PostTransfer'",p.id()).intoMap() }
        def ready=new CountDownLatch(2)
        def start=new CountDownLatch(1)
        def pool=Executors.newFixedThreadPool(2)

        when:
        def event=pool.submit({
            ready.countDown()
            assert start.await(5,TimeUnit.SECONDS)
            eventStore.receive(SagaMessages.RESULTS,0,0,p.id().toString(),bytes)
            return true
        } as Callable<Boolean>)
        def reconciliation=pool.submit({
            ready.countDown()
            assert start.await(5,TimeUnit.SECONDS)
            recoveryStore.reconcile(recovery,PaymentPeers.Outcome.INSUFFICIENT_FUNDS,false)
            return true
        } as Callable<Boolean>)
        assert ready.await(5,TimeUnit.SECONDS)
        start.countDown()
        assert event.get(10,TimeUnit.SECONDS)
        assert reconciliation.get(10,TimeUnit.SECONDS)

        then:
        payments.visible(alice,p.id()).get().status()=='REJECTED'
        payments.visible(alice,p.id()).get().rejectionReason()=='INSUFFICIENT_FUNDS'
        payments.visible(bob,p.id()).empty
        count('notifications')==1;count('email_outbox')==1
        count('payment_message_outbox')==2;count('payment_message_inbox')==1
        count('payment_message_quarantine')==0
        db.transaction { sql ->
            def saga=sql.fetchOne('select * from payment_sagas where payment_id=?',p.id())
            saga.get('state',String)=='REJECTED' && saga.get('lease_token')==null &&
                ((saga.get('result_event_id',UUID)==eventId && saga.get('evidence_id')==null) ||
                 (saga.get('result_event_id')==null && saga.get('evidence_id',UUID)!=null))
        }
        db.transaction { sql ->
            ['notifications','email_outbox'].every { table ->
                def row=sql.fetchOne('select * from '+table)
                row.get('owner_id',UUID)==alice && row.get('payment_id',UUID)==p.id() &&
                    row.get('type',String)=='PAYMENT_REJECTED' && row.get('amount_minor',Long)==125L
            }
        }
        db.transaction { sql ->
            def inbox=sql.fetchOne('select * from payment_message_inbox')
            inbox.get('event_id',UUID)==eventId && inbox.get('payment_id',UUID)==p.id() &&
                inbox.get('payload_hash',String)==SagaMessages.hash(bytes) && inbox.get('disposition',String)=='APPLIED'
        }
        db.transaction { sql ->
            def fact=sql.fetchOne("select * from payment_message_outbox where message_type='PaymentRejected'")
            def payload=InternalHttp.JSON.readValue(fact.get('payload',byte[]),Map)
            fact.get('payment_id',UUID)==p.id() && payload.payment_id==p.id().toString() &&
                payload.payload.requester_id==alice.toString() && payload.payload.recipient_id==bob.toString() &&
                payload.payload.rejection_reason=='INSUFFICIENT_FUNDS'
        }

        when:
        def retainedSaga=db.transaction { it.fetchOne('select * from payment_sagas where payment_id=?',p.id()).intoMap() }
        def retainedFact=db.transaction { it.fetchOne("select event_id,payload_hash from payment_message_outbox where payment_id=? and message_type='PaymentRejected'",p.id()).intoMap() }
        // The original recovery claim is now stale whichever transaction won.
        recoveryStore.reconcile(recovery,PaymentPeers.Outcome.INSUFFICIENT_FUNDS,false)
        recoveryStore.reconcile(recovery,null,true)
        eventStore.receive(SagaMessages.RESULTS,0,1,p.id().toString(),bytes)

        then:
        recoveryStore.claimRecovery().empty
        payments.visible(alice,p.id()).get().status()=='REJECTED'
        payments.visible(alice,p.id()).get().rejectionReason()=='INSUFFICIENT_FUNDS'
        db.transaction { it.fetchOne('select * from payment_sagas where payment_id=?',p.id()).intoMap() }==retainedSaga
        db.transaction { it.fetchOne("select event_id,payload_hash from payment_message_outbox where payment_id=? and message_type='PostTransfer'",p.id()).intoMap() }==command
        db.transaction { it.fetchOne("select event_id,payload_hash from payment_message_outbox where payment_id=? and message_type='PaymentRejected'",p.id()).intoMap() }==retainedFact
        count('notifications')==1;count('email_outbox')==1
        count('payment_message_outbox')==2;count('payment_message_inbox')==1
        count('payment_message_quarantine')==0

        cleanup:
        start?.countDown()
        pool?.shutdownNow()
        if(pool!=null) assert pool.awaitTermination(5,TimeUnit.SECONDS)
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
    def 'SMS capture failure rolls back Saga terminal state and redelivery creates one intent'() {
        given:
        def p=accept()
        def bytes=result(p,'INSUFFICIENT_FUNDS')
        def versions=new PostgresHistoryVersion(db)
        assert versions.applyAsLong(alice)==1L
        assert versions.applyAsLong(bob)==1L
        db.transaction {
            it.execute("CREATE FUNCTION fail_saga_sms() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''synthetic SMS capture failure''; END'")
            it.execute('CREATE TRIGGER reject_saga_sms BEFORE INSERT ON sms_outbox FOR EACH ROW EXECUTE FUNCTION fail_saga_sms()')
        }
        when:
        receive(p,bytes)
        then:
        thrown(org.jooq.exception.DataAccessException)
        payments.visible(alice,p.id()).get().status()=='PENDING'
        count('sms_outbox')==0
        count('email_outbox')==0
        count('notifications')==0
        count('payment_message_inbox')==0
        count('payment_message_outbox')==1
        versions.applyAsLong(alice)==1L
        versions.applyAsLong(bob)==1L
        when:
        db.transaction { it.execute('DROP TRIGGER reject_saga_sms ON sms_outbox');it.execute('DROP FUNCTION fail_saga_sms()') }
        receive(p,bytes)
        receive(p,bytes,1)
        then:
        payments.visible(alice,p.id()).get().status()=='REJECTED'
        count('sms_outbox')==1
        versions.applyAsLong(alice)==2L
        versions.applyAsLong(bob)==2L
        count('email_outbox')==1
        count('notifications')==1
        count('payment_message_outbox')==2
        db.transaction { it.fetchOne('select owner_id,type from sms_outbox').get('owner_id',UUID) }==alice
        cleanup:
        db.transaction { it.execute('DROP TRIGGER IF EXISTS reject_saga_sms ON sms_outbox');it.execute('DROP FUNCTION IF EXISTS fail_saga_sms()') }
    }
}
