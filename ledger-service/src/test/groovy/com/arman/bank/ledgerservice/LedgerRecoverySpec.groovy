package com.arman.bank.ledgerservice

import com.arman.bank.ledgerservice.application.*
import com.arman.bank.ledgerservice.infrastructure.*
import com.arman.bank.runtime.ServiceRuntime
import spock.lang.Specification
import java.net.http.*

class LedgerRecoverySpec extends Specification {
    def 'recovery fence defaults off and rejects ambiguous configuration'() {
        expect:
        !LedgerRecoveryFence.from([:]).fenced()
        LedgerRecoveryFence.from([LEDGER_RECOVERY_FENCED:'true']).fenced()
        when:
        LedgerRecoveryFence.from([LEDGER_RECOVERY_FENCED:'TRUE'])
        then:
        thrown(IllegalArgumentException)
    }

    def 'fenced private HTTP mutations and readiness fail closed before reaching financial storage'() {
        given:
        def store = Mock(LedgerStore)
        def fence = new LedgerRecoveryFence(true)
        def key = 'synthetic-ledger-key-at-least-32-characters'
        def routes = new LedgerRoutes(new LedgerService(store),key,fence)
        def runtime = ServiceRuntime.start('ledger-service',0,{ !fence.fenced() }, {}, routes::configure)
        def client = HttpClient.newHttpClient()
        def post = { path ->
            client.send(HttpRequest.newBuilder(URI.create("http://localhost:${runtime.port()}" + path))
                .header('X-Service-Key',key).header('X-Identity-Id',UUID.randomUUID().toString())
                .header('Content-Type','application/json').POST(HttpRequest.BodyPublishers.ofString('{}')).build(),HttpResponse.BodyHandlers.ofString())
        }
        when:
        def accountResponse = post('/v1/ledger/accounts')
        def transferResponse = post('/v1/ledger/transfers')
        def readyResponse = client.send(HttpRequest.newBuilder(URI.create("http://localhost:${runtime.port()}/health/ready")).build(),HttpResponse.BodyHandlers.ofString())
        then:
        accountResponse.statusCode() == 503
        transferResponse.statusCode() == 503
        readyResponse.statusCode() == 503
        0 * store._
        cleanup:
        client?.close(); runtime?.close()
    }

    def 'fenced Kafka does not handle quarantine or claim outgoing results'() {
        given:
        def messages = new PostgresLedgerMessages(null,new LedgerRecoveryFence(true))
        when:
        messages.handle(LedgerMessage.COMMAND_TOPIC,0,0,null,null)
        then:
        thrown(IllegalStateException)
        when:
        messages.claim()
        then:
        thrown(IllegalStateException)
    }
}
