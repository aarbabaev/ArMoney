package com.arman.bank.ledgerservice.infrastructure

import com.arman.bank.ledgerservice.domain.TransferResult
import com.arman.bank.runtime.InternalHttp
import spock.lang.Specification
import spock.lang.Unroll
import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant

/** Wire compatibility only: constructing a result here is not evidence of a financial posting. */
class LedgerWireContractSpec extends Specification {
    static byte[] fixture(String name) {
        // Gradle executes tests from the module; permit repository-root invocation too.
        def directory = Path.of('contracts/kafka/v1')
        if (!Files.isDirectory(directory)) directory = Path.of('../contracts/kafka/v1')
        Files.readAllBytes(directory.resolve(name))
    }

    def 'ledger command parser consumes the shared payment producer fixture'() {
        given:
        def raw = fixture('post-transfer.json')
        def wire = InternalHttp.JSON.readTree(raw)
        when:
        def command = LedgerMessage.command(wire.payment_id.textValue(), raw)
        then:
        command.eventId().toString() == wire.event_id.textValue()
        command.sagaId().toString() == wire.saga_id.textValue()
        command.correlationId().toString() == wire.correlation_id.textValue()
        command.requester().toString() == wire.payload.requester_id.textValue()
        command.transfer().paymentId().toString() == wire.payment_id.textValue()
        command.transfer().debitAccountId().toString() == wire.payload.debit_account_id.textValue()
        command.transfer().creditAccountId().toString() == wire.payload.credit_account_id.textValue()
        command.transfer().currency().currencyCode == 'AED'
        command.transfer().amountMinor() == 12345L
    }

    @Unroll
    def 'ledger result encoder matches shared #name fixture semantically'() {
        given:
        def commandBytes = fixture('post-transfer.json')
        def payment = InternalHttp.JSON.readTree(commandBytes).payment_id.textValue()
        def command = LedgerMessage.command(payment, commandBytes)
        def expected = InternalHttp.JSON.readTree(fixture(name))
        def result = new TransferResult(command.transfer(), TransferResult.Outcome.valueOf(expected.payload.outcome.textValue()))
        when:
        byte[] encoded = LedgerMessage.result(command, result, UUID.fromString(expected.event_id.textValue()), Instant.parse(expected.occurred_at.textValue()))
        then:
        InternalHttp.JSON.readTree(encoded) == expected
        encoded.length <= LedgerMessage.MAX_BYTES
        where:
        name << ['transfer-posted.json', 'transfer-insufficient.json']
    }

    @Unroll
    def 'additive fields preserve signed64 amount #amount through actual parser and result encoder'() {
        given:
        def wire = InternalHttp.JSON.readTree(fixture('post-transfer.json'))
        wire.put('future_optional', 'extension')
        wire.payload.put('future_payload_optional', true)
        wire.payload.put('amount_minor', amount)
        when:
        def command = LedgerMessage.command(wire.payment_id.textValue(), InternalHttp.JSON.writeValueAsBytes(wire))
        def encoded = InternalHttp.JSON.readTree(LedgerMessage.result(command,
            new TransferResult(command.transfer(), TransferResult.Outcome.INSUFFICIENT_FUNDS),
            UUID.fromString('00000000-0000-0000-0000-00000000000b'), Instant.parse('2026-11-28T00:00:00Z')))
        then:
        command.transfer().amountMinor() == amount
        encoded.payload.amount_minor.isIntegralNumber()
        encoded.payload.amount_minor.longValue() == amount
        encoded.correlation_id == wire.correlation_id
        encoded.causation_id == wire.event_id
        where:
        amount << [1L, Long.MAX_VALUE]
    }

    @Unroll
    def 'shared command fixture rejects invalid scalar amount #amount'() {
        given:
        def wire = InternalHttp.JSON.readTree(fixture('post-transfer.json'))
        def payload = InternalHttp.JSON.convertValue(wire, Map)
        payload.payload.amount_minor = amount
        when:
        LedgerMessage.command(wire.payment_id.textValue(), InternalHttp.JSON.writeValueAsBytes(payload))
        then:
        thrown(IllegalArgumentException)
        where:
        amount << [0L, -1L, 1.5G, '12345', 9223372036854775808G]
    }
}
