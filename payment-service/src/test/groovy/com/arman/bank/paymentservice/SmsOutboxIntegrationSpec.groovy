package com.arman.bank.paymentservice
import com.arman.bank.runtime.Database
import com.arman.bank.paymentservice.application.*
import com.arman.bank.paymentservice.domain.*
import com.arman.bank.paymentservice.infrastructure.*
import org.testcontainers.containers.PostgreSQLContainer
import spock.lang.*
import java.util.concurrent.*
/** Synthetic PostgreSQL transaction/outbox evidence; not proof of ledger posting. */
class SmsOutboxIntegrationSpec extends Specification {
    @Shared PostgreSQLContainer postgres
    @Shared Database db
    PostgresPayments payments
    PostgresSmsOutbox outbox
    UUID alice=UUID.randomUUID(), bob=UUID.randomUUID()
    def setupSpec() {
        postgres=new PostgreSQLContainer('postgres:17.6-alpine'); postgres.start()
        db=new Database(postgres.jdbcUrl,postgres.username,postgres.password)
    }
    def cleanupSpec() { db?.close();postgres?.stop() }
    def setup() {
        db.transaction { it.execute('truncate payment_message_quarantine,payment_message_inbox,payment_message_outbox,payment_sagas,sms_outbox,email_outbox,notifications,payments,payment_history_versions') }
        payments=new PostgresPayments(db);outbox=new PostgresSmsOutbox(db)
    }
    def pending() {
        payments.create(alice,UUID.randomUUID().toString(),new PaymentRequest(UUID.randomUUID(),bob,'+971501234567','AED',125L),
            new PaymentPeers.Mapping(UUID.randomUUID(),UUID.randomUUID(),UUID.randomUUID()))
    }
    def terminal(outcome=PaymentPeers.Outcome.INSUFFICIENT_FUNDS) {
        def p=pending();assert payments.finish(payments.claim().get(),outcome);p
    }
    def rows() { db.transaction { it.fetch('select * from sms_outbox order by created_at,id') } }
    def expire(c) { db.transaction { it.execute("update sms_outbox set lease_until=clock_timestamp()-interval '1 second' where id=?",c.id()) } }
    def due() { db.transaction { it.execute("update sms_outbox set next_attempt_at=clock_timestamp()-interval '1 second' where status='PENDING'") } }
    def 'only confirmed terminal transition creates one intent per eligible owner and preserves channels'() {
        given:
        def p=pending()
        expect:
        rows().empty
        when:
        def claim=payments.claim().get()
        assert payments.finish(claim,PaymentPeers.Outcome.POSTED)
        then:
        !payments.finish(claim,PaymentPeers.Outcome.POSTED)
        rows()*.get('owner_id').toSet()==[alice,bob].toSet()
        rows()*.get('type').toSet()==['PAYMENT_COMPLETED','PAYMENT_RECEIVED'].toSet()
        rows()*.get('amount_minor').toSet()==[125L].toSet()
        db.transaction { it.fetchOne('select count(*) from email_outbox').get(0,Integer) }==2
        payments.notifications(alice).size()==1
        payments.notifications(bob).size()==1
    }
    def 'rejection only notifies sender and SMS insert failure rolls terminal state back'() {
        given:
        terminal()
        expect:
        rows()*.get('owner_id')==[alice]
        rows()*.get('type')==['PAYMENT_REJECTED']
        when:
        def p=pending();def claim=payments.claim().get()
        db.transaction {
            it.execute("CREATE FUNCTION fail_sms() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''synthetic failure''; END'")
            it.execute('CREATE TRIGGER reject_sms BEFORE INSERT ON sms_outbox FOR EACH ROW EXECUTE FUNCTION fail_sms()')
        }
        payments.finish(claim,PaymentPeers.Outcome.POSTED)
        then:
        thrown(org.jooq.exception.DataAccessException)
        payments.visible(alice,p.id()).get().status()=='PENDING'
        rows().size()==1
        payments.notifications(bob).empty
        cleanup:
        db.transaction { it.execute('DROP TRIGGER IF EXISTS reject_sms ON sms_outbox');it.execute('DROP FUNCTION IF EXISTS fail_sms()') }
    }
    def 'concurrent claims restart and expired leases fence all writes and pin immutable contact'() {
        given:
        terminal()
        def pool=Executors.newFixedThreadPool(4)
        when:
        def claims=(1..4).collect { pool.submit({outbox.claim()} as Callable) }.collect { it.get(10,TimeUnit.SECONDS) }.findAll { it.present }
        then:
        claims.size()==1
        when:
        def old=claims.first().get()
        assert outbox.pin(old,7,"a"*64)
        expire(old)
        def fresh=new PostgresSmsOutbox(db).claim().get()
        then:
        fresh.contactVersion()==7
        fresh.token()!=old.token()
        !outbox.pin(old,7,"a"*64)
        !outbox.finish(old,'SENT',null)
        !outbox.finish(old,'SKIPPED','contact_changed')
        rows().first().get('contact_version')==7L
        rows().first().get('contact_hash')=='a'*64
        when:
        outbox.retry(old,'stale')
        then:
        rows().first().get('lease_token')==fresh.token()
        !outbox.pin(fresh,8,"a"*64)
        when:
        db.transaction {it.execute('update sms_outbox set contact_version=8 where id=?',fresh.id())}
        then:
        thrown(org.jooq.exception.DataAccessException)
        cleanup:
        pool.shutdownNow()
    }
    def 'backoff and exhausted retries remain visible without affecting terminal payment'() {
        given:
        def p=terminal()
        when:
        (1..8).each { n ->
            def c=outbox.claim().get();assert c.attempts()==n
            assert outbox.pin(c,7L,'a'*64)
            outbox.retry(c,'sandbox_unavailable')
            assert outbox.claim().empty
            due()
        }
        then:
        rows().first().get('status')=='DEAD'
        rows().first().get('error_code')=='attempts_exhausted'
        rows().first().get('contact_version')==null
        rows().first().get('contact_hash')==null
        payments.visible(alice,p.id()).get().status()=='REJECTED'
        db.transaction {it.fetchOne('select status from email_outbox').get(0,String)}=='PENDING'
    }
    def 'expired deadline cannot dispatch even on first attempt after restart'() {
        given:
        def p=terminal()
        // Insert an old intent with its immutable deadline, instead of mutating an existing event.
        db.transaction {
            it.execute('delete from sms_outbox')
            it.execute("""insert into sms_outbox(id,owner_id,payment_id,type,amount_minor,created_at,deadline_at)
                values (?,?,?,'PAYMENT_REJECTED',125,statement_timestamp()-interval '7 hours',statement_timestamp()-interval '1 hour')""",
                UUID.randomUUID(),alice,p.id())
        }
        expect:
        outbox.claim().empty
        rows().first().get('status')=='DEAD'
        rows().first().get('error_code')=='delivery_deadline'
    }
    @Unroll
    def 'terminal #status #code erases contact pins and retains dedup identity'() {
        given:
        terminal()
        def c=outbox.claim().get()
        assert outbox.pin(c,7L,'a'*64)
        def original=rows().first()
        when:
        assert outbox.finish(c,status,code)
        def finished=rows().first()
        then:
        finished.get('contact_version')==null
        finished.get('contact_hash')==null
        finished.get('status')==status
        ['id','owner_id','payment_id','type','channel','amount_minor','created_at','deadline_at'].every { finished.get(it)==original.get(it) }
        !outbox.finish(c,'DEAD','duplicate')
        where:
        status | code
        'SENT' | null
        'SKIPPED' | 'contact_unavailable'
        'SKIPPED' | 'contact_changed'
        'SKIPPED' | 'sandbox_tombstone'
        'DEAD' | 'sandbox_rejected'
        'DEAD' | 'attempts_exhausted'
    }
    def 'pending retries cannot erase or retarget pin and terminal rows cannot resurrect'() {
        given:
        terminal()
        def c=outbox.claim().get()
        expect:
        !outbox.finish(c,'SENT',null)
        when:
        assert outbox.pin(c,7L,'a'*64)
        outbox.retry(c,'sandbox_unavailable')
        then:
        rows().first().get('contact_version')==7L
        rows().first().get('contact_hash')=='a'*64
        when:
        db.transaction {it.execute('update sms_outbox set contact_version=null,contact_hash=null where id=?',c.id())}
        then:
        thrown(org.jooq.exception.DataAccessException)
        when:
        due()
        def fresh=outbox.claim().get()
        assert outbox.finish(fresh,'SENT',null)
        db.transaction {it.execute("update sms_outbox set status='PENDING' where id=?",c.id())}
        then:
        thrown(org.jooq.exception.DataAccessException)
        when:
        db.transaction {it.execute('update sms_outbox set contact_version=7,contact_hash=? where id=?','a'*64,c.id())}
        then:
        thrown(org.jooq.exception.DataAccessException)
        !outbox.finish(c,'DEAD','stale')
        rows().first().get('status')=='SENT'
        rows().first().get('contact_hash')==null
    }
    @Unroll
    def 'claim cleanup erases pinned #reason intent without changing dedup identity'() {
        given:
        def p=terminal()
        def id=rows().first().get('id')
        // Synthetic immutable origin represents a process returning after its delivery deadline.
        db.transaction {
            it.execute('delete from sms_outbox')
            it.execute("""insert into sms_outbox(id,owner_id,payment_id,type,amount_minor,contact_version,contact_hash,attempts,created_at,deadline_at)
              values (?,?,?,'PAYMENT_REJECTED',125,7,?,?,statement_timestamp()-cast(? as interval),statement_timestamp()-cast(? as interval)+interval '6 hours')""",
              id,alice,p.id(),'a'*64,attempts,age,age)
        }
        when:
        assert outbox.claim().empty
        def finished=rows().first()
        then:
        finished.get('status')=='DEAD'
        finished.get('error_code')==reason
        finished.get('contact_version')==null
        finished.get('contact_hash')==null
        finished.get('id')==id
        finished.get('payment_id')==p.id()
        finished.get('owner_id')==alice
        finished.get('channel')=='SMS'
        where:
        reason | attempts | age
        'delivery_deadline' | 1 | '7 hours'
        'attempts_exhausted' | 8 | '1 hour'
    }
}
