package com.arman.bank.paymentservice
import com.arman.bank.paymentservice.application.*
import spock.lang.*
class SmsWorkerSpec extends Specification {
    SmsOutbox store=Mock()
    SmsDelivery delivery=Mock()
    UUID owner=UUID.randomUUID()
    def claim(Long version=null) {new SmsOutbox.Claim(UUID.randomUUID(),owner,UUID.randomUUID(),'PAYMENT_COMPLETED',125L,UUID.randomUUID(),1,version,version==null?null:SmsDelivery.phoneHash(new SmsDelivery.Contact(owner,'+971501234567',version)))}
    def 'accepted delivery pins current authoritative version before send'() {
        given:
        def c=claim();def contact=new SmsDelivery.Contact(owner,'+971501234567',3)
        def worker=new SmsWorker(store,delivery)
        when:
        worker.tick()
        then:
        1*store.claim()>>Optional.of(c)
        1*delivery.contact(owner)>>Optional.of(contact)
        then:
        1*store.pin(c,3,_)>>true
        then:
        1*delivery.send(c,contact)>>SmsDelivery.Result.ACCEPTED
        1*store.finish(c,'SENT',null)
        cleanup:
        worker.close()
    }
    @Unroll
    def 'missing and changed contacts never dispatch: #kind'() {
        given:
        def c=claim(2)
        def contact=kind=='missing'?Optional.empty():Optional.of(new SmsDelivery.Contact(owner,'+971501234567',3))
        def worker=new SmsWorker(store,delivery)
        when:
        worker.tick()
        then:
        1*store.claim()>>Optional.of(c)
        1*delivery.contact(owner)>>contact
        1*store.finish(c,'SKIPPED',code)
        0*delivery.send(_,_)
        cleanup:
        worker.close()
        where:
        kind | code
        'missing' | 'contact_unavailable'
        'changed' | 'contact_changed'
    }
    def 'same version with changed canonical phone is skipped rather than retargeted'() {
        given:
        def c=claim(2L);def worker=new SmsWorker(store,delivery)
        when:
        worker.tick()
        then:
        1*store.claim()>>Optional.of(c)
        1*delivery.contact(owner)>>Optional.of(new SmsDelivery.Contact(owner,'+971521234567',2L))
        1*store.finish(c,'SKIPPED','contact_changed')
        0*delivery.send(_,_)
        cleanup:
        worker.close()
    }
    def 'stale fenced claim never dispatches'() {
        given:
        def c=claim();def worker=new SmsWorker(store,delivery)
        when:
        worker.tick()
        then:
        1*store.claim()>>Optional.of(c)
        1*delivery.contact(owner)>>Optional.of(new SmsDelivery.Contact(owner,'+971501234567',1))
        1*store.pin(c,1,_)>>false
        0*delivery.send(_,_)
        cleanup:
        worker.close()
    }
    def 'timeout retries the same intent and tombstone is terminal without resend'() {
        given:
        def c=claim(1);def contact=new SmsDelivery.Contact(owner,'+971501234567',1)
        def worker=new SmsWorker(store,delivery)
        when:
        worker.tick();worker.tick()
        then:
        2*store.claim()>>Optional.of(c)
        2*delivery.contact(owner)>>Optional.of(contact)
        2*store.pin(c,1,_)>>true
        1*delivery.send(c,contact)>>{throw new java.io.IOException('synthetic timeout')}
        1*delivery.send(c,contact)>>SmsDelivery.Result.TOMBSTONED
        1*store.retry(c,'dependency_unavailable')
        1*store.finish(c,'SKIPPED','sandbox_tombstone')
        cleanup:
        worker.close()
    }
}
