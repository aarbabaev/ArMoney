package com.arman.bank.paymentservice

import com.arman.bank.paymentservice.infrastructure.*
import com.arman.bank.paymentservice.domain.*
import com.arman.bank.runtime.InternalHttp
import spock.lang.Specification
import java.time.Instant

class SagaMessagesSpec extends Specification {
    def p = new Payment(UUID.randomUUID(), UUID.randomUUID(),new PaymentRequest(UUID.randomUUID(),UUID.randomUUID(),'+971501234567','AED',125L),UUID.randomUUID(),UUID.randomUUID(),UUID.randomUUID(),'0'*64,'PENDING',null,Instant.now(),Instant.now())
    Map message() {
        def n=InternalHttp.JSON.readValue(SagaMessages.command(p,UUID.randomUUID(),UUID.randomUUID(),UUID.randomUUID()),Map)
        n.message_type='TransferResult';n.producer='ledger-service'; n.payload.outcome='POSTED'; n
    }
    def 'valid additive optional result is decoded without changing financial fields'() {
        given:
        def m=message(); m.optional_future_field='supported';m.payload.optional_future_field=42
        when:
        def r=SagaMessages.result(p.id().toString(),InternalHttp.JSON.writeValueAsBytes(m))
        then:
        r.paymentId()==p.id()
        r.requesterId()==p.requesterId()
        r.amount()==125L
    }
    def 'strict decoder rejects malformed required data #label'() {
        given:
        def m=message(); mutate(m)
        when:
        SagaMessages.result(p.id().toString(),InternalHttp.JSON.writeValueAsBytes(m))
        then:
        thrown(IllegalArgumentException)
        where:
        label | mutate
        'float' | { it.payload.amount_minor=1.5 }
        'zero' | { it.payload.amount_minor=0 }
        'overflow' | { it.payload.amount_minor=new BigInteger('9223372036854775808') }
        'currency' | { it.payload.currency='USD' }
        'version' | { it.schema_version=2 }
        'producer' | { it.producer='payment-service' }
        'outcome' | { it.payload.outcome='TIMEOUT' }
        'saga' | { it.saga_id=UUID.randomUUID().toString() }
        'uuid' | { it.payment_id='1-1-1-1-1' }
        'timestamp' | { it.occurred_at='2026-11-28T00:00:00+02:00' }
    }
    def 'duplicate keys trailing content invalid utf8 oversize and mismatched record keys fail'() {
        given:
        byte[] valid=InternalHttp.JSON.writeValueAsBytes(message())
        expect:
        [('{"schema_version":1,"schema_version":1}').bytes, (new String(valid,'UTF-8')+' {}').bytes,
         [(byte)0xc3,(byte)0x28] as byte[], new byte[16385]].every { bytes ->
            try { SagaMessages.result(p.id().toString(),bytes);false } catch(IllegalArgumentException ignored) { true }
        }
        when:
        SagaMessages.result(UUID.randomUUID().toString(),valid)
        then:
        thrown(IllegalArgumentException)
    }
    def 'admission flag defaults disabled and cannot enable missing recovery transport'() {
        expect:
        !new SagaConfiguration([:]).admission
        !new SagaConfiguration([:]).configured
        when:
        new SagaConfiguration([PAYMENT_KAFKA_SAGA_ENABLED:'true'])
        then:
        thrown(IllegalArgumentException)
    }
    def 'restore fence is explicit external configuration and malformed switch fails closed'() {
        expect:
        new SagaConfiguration([PAYMENT_SAGA_RECOVERY_FENCED:'true']).recoveryFenced
        new SagaConfiguration([PAYMENT_SAGA_RECOVERY_FENCED:'true',PAYMENT_KAFKA_SAGA_ENABLED:'true']).recoveryFenced
        !new SagaConfiguration([:]).recoveryFenced
        when:
        new SagaConfiguration([PAYMENT_SAGA_RECOVERY_FENCED:'yes'])
        then:
        thrown(IllegalArgumentException)
    }
}
