package com.arman.bank.authservice.infrastructure

import spock.lang.Specification
import java.util.concurrent.*
import static com.arman.bank.authservice.infrastructure.ProductionProviderAcceptanceController.*

class ProductionProviderAcceptanceDeliveryReadSpec extends Specification {
    def 'cached facts cannot cross target purpose delivery or replaced fence and freeze global SMTP health independently'(){
        given:def cache=new ProductionProviderAcceptanceDelivery.WorkerObservations(['sender','recipient'] as Set)
        def oldId=UUID.randomUUID();def newId=UUID.randomUUID();def oldFence=UUID.randomUUID();def newFence=UUID.randomUUID()
        cache.claimed('sender',oldId,oldFence,'REGISTRATION_EMAIL');cache.state('sender',oldId,oldFence,WorkerState.ACCEPTED)
        cache.claimed('recipient',oldId,oldFence,'REGISTRATION_EMAIL');cache.claimed('recipient',newId,newFence,'REGISTRATION_PHONE')
        when:cache.state('recipient',oldId,oldFence,WorkerState.ACCEPTED);cache.state('recipient',newId,oldFence,WorkerState.TRANSPORT_ACK)
        cache.claimed('outsider',oldId,oldFence,'REGISTRATION_PHONE')
        then:cache.get('sender','REGISTRATION_EMAIL')==WorkerState.ACCEPTED
        cache.get('recipient','REGISTRATION_PHONE')==WorkerState.CLAIMED
        cache.get('recipient','REGISTRATION_EMAIL')==WorkerState.NOT_CLAIMED
        cache.get('outsider','REGISTRATION_PHONE')==WorkerState.NOT_CLAIMED
        when:def observation=new ReadObservation();observation.facts({->new ReadFacts(cache.get('recipient','REGISTRATION_PHONE'),SmtpHealth.FAILED_AFTER_ACK)} as java.util.function.Supplier)
        def frozen=observation.fail(ReadFailureKind.DEADLINE);cache.state('recipient',newId,newFence,WorkerState.ACCEPTED)
        then:frozen.facts().worker()==WorkerState.CLAIMED;frozen.facts().smtp()==SmtpHealth.FAILED_AFTER_ACK
    }
    def 'two interleaved reads cannot attribute sender readiness to recipient failure'(){
        given:def sender=new ReadObservation();def recipient=new ReadObservation()
        def pool=Executors.newFixedThreadPool(2);def ready=new CountDownLatch(1)
        when:def first=pool.submit({->sender.stage(ReadStage.READY);ready.countDown();sender.fail(ReadFailureKind.OTHER)} as Callable)
        def second=pool.submit({->assert ready.await(1,TimeUnit.SECONDS);recipient.stage(ReadStage.CAPTURE);recipient.fail(ReadFailureKind.DEADLINE)} as Callable)
        then:first.get(2,TimeUnit.SECONDS).body()==[diagnostic:'NATIVE_DELIVERY_READ_V2',read_stage:'READY',failure_kind:'OTHER',worker_state:'NOT_CLAIMED',smtp_health:'HEALTHY']
        second.get(2,TimeUnit.SECONDS).body()==[diagnostic:'NATIVE_DELIVERY_READ_V2',read_stage:'CAPTURE',failure_kind:'DEADLINE',worker_state:'NOT_CLAIMED',smtp_health:'HEALTHY']
        cleanup:pool?.shutdownNow();pool?.awaitTermination(2,TimeUnit.SECONDS)
    }
    def 'first failing snapshot is immutable after cancellation or later worker progress'(){
        given:def observation=new ReadObservation();observation.stage(ReadStage.FENCE)
        when:def frozen=observation.fail(ReadFailureKind.DEADLINE)
        observation.stage(ReadStage.READY);def repeated=observation.fail(ReadFailureKind.SQL_OR_UNAVAILABLE)
        then:frozen.is(repeated);frozen.stage()==ReadStage.FENCE;frozen.kind()==ReadFailureKind.DEADLINE
        when:frozen.body().put('private','CANARY')
        then:thrown(UnsupportedOperationException)
    }
    def 'typed failure retains only closed scalars and no exception payload'(){
        given:def observation=new ReadObservation();observation.stage(stage)
        when:def failure=new ReadFailure(observation.fail(kind))
        then:failure.message=='native_delivery_read_unavailable';failure.cause==null
        failure.snapshot.body().keySet()==['diagnostic','read_stage','failure_kind','worker_state','smtp_health'] as Set
        failure.snapshot.body().values().every{it instanceof String}
        where:
        stage << ReadStage.values().toList()
        kind << [ReadFailureKind.DEADLINE,ReadFailureKind.SQL_OR_UNAVAILABLE,ReadFailureKind.OTHER,ReadFailureKind.INTERRUPTED,ReadFailureKind.OTHER,ReadFailureKind.DEADLINE,ReadFailureKind.OTHER]
    }
}
