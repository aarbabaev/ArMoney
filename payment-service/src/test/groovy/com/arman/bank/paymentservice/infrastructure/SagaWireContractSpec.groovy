package com.arman.bank.paymentservice.infrastructure

import com.arman.bank.paymentservice.application.PaymentPeers
import com.arman.bank.paymentservice.domain.Payment
import com.arman.bank.paymentservice.domain.PaymentRequest
import com.arman.bank.runtime.InternalHttp
import spock.lang.Specification

import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant

/** Synthetic wire compatibility only: fixtures do not establish financial posting. */
class SagaWireContractSpec extends Specification {
    private static UUID id(int value) {
        UUID.fromString(String.format('00000000-0000-0000-0000-%012x', value))
    }

    private static byte[] fixture(String name) {
        // Gradle uses the module directory; retain support for repository-root IDE runs.
        def file = [Path.of('..', 'contracts', 'kafka', 'v1', name),
                    Path.of('contracts', 'kafka', 'v1', name)].find { Files.isRegularFile(it) }
        assert file != null: "Missing shared Kafka contract fixture: ${name}"
        Files.readAllBytes(file)
    }

    def 'actual Payment command encoder matches the shared v1 command fixture semantically'() {
        given:
        def request = new PaymentRequest(id(10), id(9), '+971501234567', 'AED', 12345L)
        def time = Instant.parse('2026-11-28T00:00:00Z')
        def payment = new Payment(id(4), id(1), request, id(11), id(2), id(3), request.hash(),
                'PENDING', null, time, time)

        when:
        byte[] encoded = SagaMessages.command(payment, id(5), id(8), id(7))

        then:
        InternalHttp.JSON.readTree(encoded) == InternalHttp.JSON.readTree(fixture('post-transfer.json'))
        encoded.length <= SagaMessages.MAX_BYTES
    }

    def 'actual Payment decoder consumes shared ledger fixture #name with the complete expected tuple'() {
        when:
        def decoded = SagaMessages.result(id(4).toString(), fixture(name))

        then:
        decoded == new SagaMessages.Result(id(eventId), id(4), id(8), id(5), id(1), id(2), id(3),
                12345L, outcome)

        where:
        name                         | eventId | outcome
        'transfer-posted.json'       | 6       | PaymentPeers.Outcome.POSTED
        'transfer-insufficient.json' | 11      | PaymentPeers.Outcome.INSUFFICIENT_FUNDS
    }

    def 'additive optional envelope and payload fields preserve shared ledger fixture semantics'() {
        given:
        def schema = InternalHttp.JSON.readTree(fixture('message.schema.json'))
        def resultSchema = schema.path('allOf').get(1).path('oneOf').find {
            it.path('properties').path('message_type').path('const').textValue() == 'TransferResult'
        }
        assert schema.path('allOf').get(0).path('additionalProperties').booleanValue()
        assert resultSchema.path('properties').path('payload').path('additionalProperties').booleanValue()
        byte[] original = fixture('transfer-posted.json')
        def expanded = InternalHttp.JSON.readTree(original)
        expanded.put('optional_future_metadata', 'synthetic')
        expanded.path('payload').put('optional_future_payload_field', 42)

        expect:
        SagaMessages.result(id(4).toString(), InternalHttp.JSON.writeValueAsBytes(expanded)) ==
                SagaMessages.result(id(4).toString(), original)
    }
}
