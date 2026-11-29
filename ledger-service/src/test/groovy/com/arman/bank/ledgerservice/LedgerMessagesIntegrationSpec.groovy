package com.arman.bank.ledgerservice

import com.arman.bank.runtime.Database
import com.arman.bank.ledgerservice.application.LedgerService
import com.arman.bank.ledgerservice.infrastructure.*
import org.testcontainers.containers.PostgreSQLContainer
import org.jooq.exception.DataAccessException
import spock.lang.Specification
import java.util.concurrent.*

class LedgerMessagesIntegrationSpec extends Specification {
    PostgreSQLContainer postgres
    Database db
    LedgerService service
    PostgresLedgerMessages messages
    UUID alice = UUID.randomUUID(), bob = UUID.randomUUID()
    def a, b
    def setup() {
        postgres = new PostgreSQLContainer('postgres:17.6-alpine'); postgres.start()
        db = new Database(postgres.jdbcUrl, postgres.username, postgres.password)
        service = new LedgerService(new PostgresLedger(db)); messages = new PostgresLedgerMessages(db)
        a = service.open(alice, UUID.randomUUID(), 'AED'); b = service.open(bob, UUID.randomUUID(), 'AED')
    }
    def cleanup() { db?.close(); postgres?.stop() }
    def fund(target, long amount) {
        db.transaction { sql ->
            def clearing = UUID.randomUUID()
            sql.execute("insert into accounts(id,wallet_id,currency,account_kind) values (?,?,'AED','CLEARING')", clearing, UUID.randomUUID())
            sql.execute("insert into transfers(payment_id,debit_account_id,credit_account_id,currency,amount_minor) values (?,?,?,'AED',?)",
                UUID.randomUUID(), clearing, target.id(), amount)
        }
    }
    Map command(long amount = 10, UUID payment = UUID.randomUUID()) {
        def value = LedgerMessageSpec.command(payment)
        value.payload = [requester_id:alice.toString(), debit_account_id:a.id().toString(), credit_account_id:b.id().toString(), currency:'AED', amount_minor:amount]
        value
    }
    void handle(Map value, long offset = 0) { messages.handle(LedgerMessage.COMMAND_TOPIC, 0, offset, value.payment_id, LedgerMessageSpec.bytes(value)) }
    int count(String table) { db.transaction { it.fetchOne("select count(*) from " + table).get(0, Integer) } }
    long balance(owner, account) { service.account(owner, account.id()).get().balanceMinor() }
    void reconciled() {
        assert db.transaction { it.fetchOne('select count(*) from accounts a where balance_minor <> coalesce((select sum(amount_minor) from postings where account_id=a.id),0)').get(0,Integer) } == 0
        assert db.transaction { it.fetchOne('select coalesce(sum(balance_minor::numeric),0) from accounts').get(0,BigDecimal) } == 0
        assert db.transaction { it.fetchOne('select count(*) from (select payment_id from postings group by payment_id having count(*)<>2 or sum(amount_minor)<>0) p').get(0,Integer) } == 0
    }

    def 'post restart replay and lost result acknowledgement retain original event and balanced effect'() {
        given:
        fund(a, 100)
        def value = command()
        handle(value)
        def original = messages.claim().get()
        messages.acknowledge(original)
        when:
        db.close(); db = new Database(postgres.jdbcUrl, postgres.username, postgres.password)
        service = new LedgerService(new PostgresLedger(db)); messages = new PostgresLedgerMessages(db)
        handle(value)
        def replay = messages.claim().get()
        then:
        replay.eventId() == original.eventId()
        replay.bytes() == original.bytes()
        !messages.acknowledge(original)
        balance(alice, a) == 90; balance(bob, b) == 10
        count('ledger_result_outbox') == 1; count('ledger_command_inbox') == 1
        when: 'the result is republished after an acknowledgement was lost'
        messages.retry(replay)
        db.transaction { it.execute("update ledger_result_outbox set next_attempt_at=current_timestamp") }
        def retry = messages.claim().get()
        then:
        retry.bytes() == original.bytes()
        retry.eventId() == original.eventId()
        cleanup:
        reconciled()
    }

    def 'same event changed bytes and payment changed payload quarantine without financial mutation'() {
        given:
        fund(a, 100)
        def value = command(); handle(value)
        when:
        handle(value + [future_optional:'changed'], 1)
        def changed = command(11, UUID.fromString(value.payment_id)); handle(changed, 2)
        then:
        count('ledger_command_quarantine') == 2
        count('ledger_command_inbox') == 1; count('ledger_result_outbox') == 1
        balance(alice, a) == 90; balance(bob, b) == 10
        cleanup:
        reconciled()
    }

    def 'quarantine retains only closed metadata and hashes without synthetic secret bodies keys or topics'() {
        given:
        def canary = 'synthetic-secret-canary-do-not-retain@example.invalid'
        byte[] malformed = ('{"password":"' + canary + '"').getBytes('UTF-8')
        byte[] oversized = (canary * 400).getBytes('UTF-8')
        def invalid = command(); invalid.producer = canary
        when:
        messages.handle(LedgerMessage.COMMAND_TOPIC,0,1,canary,malformed)
        messages.handle(LedgerMessage.COMMAND_TOPIC,0,2,canary,oversized)
        messages.handle(canary,0,3,canary,LedgerMessageSpec.bytes(invalid))
        then:
        count('ledger_command_quarantine') == 3
        count('ledger_command_inbox') == 0; count('ledger_result_outbox') == 0; count('transfer_requests') == 0
        db.transaction { sql ->
            def columns = sql.fetch("select column_name from information_schema.columns where table_schema='public' and table_name='ledger_command_quarantine'").getValues(0,String)
            assert columns.toSet() == ['topic','partition_id','record_offset','payload_hash','reason','created_at'].toSet()
            def rows = sql.fetch('select to_jsonb(q)::text from ledger_command_quarantine q').getValues(0,String)
            assert rows.every { !it.contains(canary) && !it.contains('password') }
            def hashes = sql.fetch('select payload_hash from ledger_command_quarantine').getValues(0,String)
            assert hashes.toSet() == [LedgerMessage.hash(malformed),LedgerMessage.hash(oversized),LedgerMessage.hash(LedgerMessageSpec.bytes(invalid))].toSet()
            true
        }
        cleanup:
        reconciled()
    }

    def 'new event for identical payment preserves original result event and transport identity is immutable'() {
        given:
        fund(a,100)
        def value = command(); handle(value)
        def first = messages.claim().get(); messages.acknowledge(first)
        when:
        handle(value + [event_id:UUID.randomUUID().toString()], 1)
        def replay = messages.claim().get()
        then:
        replay.eventId() == first.eventId(); replay.bytes() == first.bytes()
        count('ledger_command_inbox') == 2; count('ledger_result_outbox') == 1
        balance(alice,a) == 90; balance(bob,b) == 10
        when:
        db.transaction { it.execute("update ledger_result_outbox set event_bytes=? where event_id=?", new byte[0], first.eventId()) }
        then:
        thrown(DataAccessException)
        when:
        db.transaction { it.execute('delete from ledger_command_inbox') }
        then:
        thrown(DataAccessException)
        cleanup:
        reconciled()
    }

    def 'overflow missing accounts and foreign debit persist authoritative rejection without moving funds'() {
        given:
        fund(a,100); fund(b,Long.MAX_VALUE)
        def overflow = command(1)
        def missing = command(1); missing.payload.credit_account_id = UUID.randomUUID().toString()
        def foreign = command(1); foreign.payload.requester_id = bob.toString()
        when:
        handle(overflow); handle(missing,1); handle(foreign,2)
        then:
        service.result(alice,UUID.fromString(overflow.payment_id)).get().outcome().name() == 'BALANCE_LIMIT'
        service.result(alice,UUID.fromString(missing.payment_id)).get().outcome().name() == 'INVALID_ACCOUNT'
        service.result(bob,UUID.fromString(foreign.payment_id)).get().outcome().name() == 'INVALID_ACCOUNT'
        count('ledger_command_quarantine') == 0; count('ledger_result_outbox') == 3
        balance(alice,a) == 100; balance(bob,b) == Long.MAX_VALUE
        cleanup:
        reconciled()
    }

    def 'journal or outbox failure rolls back inbox result journal and both balances'() {
        given:
        fund(a, 100)
        def value = command()
        db.transaction { sql ->
            sql.execute("create function force_outbox_failure() returns trigger language plpgsql as 'begin raise exception ''injected failure''; end;'")
            sql.execute('create trigger zz_failure before insert on ledger_result_outbox for each row execute function force_outbox_failure()')
        }
        when:
        handle(value)
        then:
        thrown(DataAccessException)
        count('ledger_command_inbox') == 0; count('ledger_result_outbox') == 0; count('transfer_requests') == 0
        balance(alice, a) == 100; balance(bob, b) == 0
        when:
        db.transaction { it.execute('drop trigger zz_failure on ledger_result_outbox') }
        handle(value)
        then:
        balance(alice, a) == 90; balance(bob, b) == 10
        cleanup:
        reconciled()
    }

    def 'durable insufficient funds survives later funding and protocol errors quarantine without results'() {
        given:
        def value = command(); handle(value); fund(a,100)
        when:
        handle(value)
        def invalid = command(); invalid.payload.currency = 'USD'; handle(invalid, 1)
        then:
        service.result(alice, UUID.fromString(value.payment_id)).get().outcome().name() == 'INSUFFICIENT_FUNDS'
        count('transfer_requests') == 1; count('ledger_command_quarantine') == 1
        balance(alice,a) == 100; balance(bob,b) == 0
        cleanup:
        reconciled()
    }

    def 'concurrent debit retry and opposite directions preserve money and one result per payment'() {
        given:
        fund(a,100)
        def executor = Executors.newFixedThreadPool(8)
        def identical = command(10)
        when:
        (1..12).collect { executor.submit({ handle(identical) } as Callable) }.each { it.get(20,TimeUnit.SECONDS) }
        def distinct = (1..20).collect { command(10) }
        distinct.collect { value -> executor.submit({ handle(value) } as Callable) }.each { it.get(20,TimeUnit.SECONDS) }
        then:
        balance(alice,a) == 0; balance(bob,b) == 100
        count('transfer_requests') == 21; count('ledger_result_outbox') == 21
        when:
        fund(a,100)
        def opposite = (1..20).collect { i ->
            def value = command(1)
            if (i % 2) value.payload = value.payload + [requester_id:bob.toString(), debit_account_id:b.id().toString(), credit_account_id:a.id().toString()]
            value
        }
        opposite.collect { value -> executor.submit({ handle(value) } as Callable) }.each { it.get(20,TimeUnit.SECONDS) }
        then:
        balance(alice,a) == 100; balance(bob,b) == 100
        cleanup:
        executor?.shutdownNow(); reconciled()
    }

    def 'unconfirmed local commit never publishes and stale lease cannot complete another attempt'() {
        given:
        fund(a,100); handle(command())
        db.close(); db = new Database(postgres.jdbcUrl, postgres.username, postgres.password)
        service = new LedgerService(new PostgresLedger(db)); messages = new PostgresLedgerMessages(db)
        def first = messages.claim().get()
        def publications = []
        def unconfirmed = new LedgerReads(db, '', postgres.username, postgres.password, true)
        when:
        LedgerKafka.relayOne(messages, unconfirmed::confirmDurable, first, { publications << it })
        then:
        thrown(IllegalStateException)
        publications.empty
        when:
        db.transaction { it.execute('update ledger_result_outbox set next_attempt_at=current_timestamp') }
        def second = messages.claim().get()
        then:
        !messages.acknowledge(first)
        when:
        LedgerKafka.relayOne(messages, {}, second, { publications << it })
        then:
        publications.size() == 1
        messages.claim().empty
        cleanup:
        unconfirmed?.close(); reconciled()
    }
}
