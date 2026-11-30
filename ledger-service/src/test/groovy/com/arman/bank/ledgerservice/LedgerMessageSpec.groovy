package com.arman.bank.ledgerservice

import com.arman.bank.ledgerservice.infrastructure.*
import com.arman.bank.runtime.InternalHttp
import spock.lang.Specification
import spock.lang.Unroll

class LedgerMessageSpec extends Specification {
    static Map command(UUID payment = UUID.randomUUID()) {
        [schema_version:1, message_type:'PostTransfer', event_id:UUID.randomUUID().toString(), payment_id:payment.toString(),
         saga_id:payment.toString(), correlation_id:UUID.randomUUID().toString(), causation_id:UUID.randomUUID().toString(),
         producer:'payment-service', occurred_at:'2026-11-28T00:00:00Z', aggregate_version:1,
         payload:[requester_id:UUID.randomUUID().toString(), debit_account_id:UUID.randomUUID().toString(),
                  credit_account_id:UUID.randomUUID().toString(), currency:'AED', amount_minor:10L]]
    }
    static byte[] bytes(Map value) { InternalHttp.JSON.writeValueAsBytes(value) }

    def 'valid v1 preserves IDs and integer money and permits additive optional fields'() {
        given:
        def value = command()
        when:
        def parsed = LedgerMessage.command(value.payment_id, bytes(value + [future_optional:'safe']))
        then:
        parsed.transfer().paymentId().toString() == value.payment_id
        parsed.transfer().amountMinor() == 10L
        parsed.requester().toString() == value.payload.requester_id
    }

    @Unroll
    def 'invalid #amount amount cannot become a financial command'() {
        given:
        def value = command()
        value.payload.amount_minor = amount
        when:
        LedgerMessage.command(value.payment_id, bytes(value))
        then:
        thrown(IllegalArgumentException)
        where:
        amount << [0, -1, 1.5, '10', 9223372036854775808G]
    }

    def 'duplicate keys trailing JSON producer mismatch key mismatch and oversize records fail closed'() {
        given:
        def value = command()
        def json = new String(bytes(value), java.nio.charset.StandardCharsets.UTF_8)
        def invalid = [('{"schema_version":1,' + json.substring(1)).getBytes('UTF-8'),
                       (json + '{}').getBytes('UTF-8'), new byte[16385], bytes(value + [producer:'ledger-service']),
                       bytes(value + [schema_version:2]), bytes(value + [payment_id:UUID.randomUUID().toString()])]
        expect:
        invalid.every { raw ->
            try { LedgerMessage.command(value.payment_id, raw); false }
            catch (IllegalArgumentException expected) { true }
        }
    }

    def 'TLS is mandatory when enabled and transport is disabled by default'() {
        expect:
        !LedgerKafka.enabled([:])
        when:
        LedgerKafka.properties([KAFKA_BOOTSTRAP_SERVERS:'localhost:9093'])
        then:
        thrown(IllegalArgumentException)
        when:
        def config = LedgerKafka.properties([KAFKA_BOOTSTRAP_SERVERS:'localhost:9093',
            KAFKA_SSL_TRUSTSTORE_LOCATION:'synthetic-trust.p12', KAFKA_SSL_TRUSTSTORE_PASSWORD:'synthetic',
            KAFKA_SSL_KEYSTORE_LOCATION:'synthetic-client.p12', KAFKA_SSL_KEYSTORE_PASSWORD:'synthetic', KAFKA_SSL_KEY_PASSWORD:'synthetic'])
        then:
        config['security.protocol'] == 'SSL'
        config['ssl.endpoint.identification.algorithm'] == 'https'
        config['ssl.keystore.type'] == 'PKCS12'
    }
}
