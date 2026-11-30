package com.arman.bank.authservice.infrastructure

import spock.lang.Specification
import java.util.concurrent.*
import static com.arman.bank.authservice.infrastructure.ProductionProviderAcceptanceController.*

class ProductionProviderAcceptanceDeliveryReadSpec extends Specification {
    def 'two interleaved reads cannot attribute sender readiness to recipient failure'(){
        given:def sender=new ReadObservation();def recipient=new ReadObservation()
        def pool=Executors.newFixedThreadPool(2);def ready=new CountDownLatch(1)
        when:def first=pool.submit({->sender.stage(ReadStage.READY);ready.countDown();sender.fail(ReadFailureKind.OTHER)} as Callable)
        def second=pool.submit({->assert ready.await(1,TimeUnit.SECONDS);recipient.stage(ReadStage.CAPTURE);recipient.fail(ReadFailureKind.DEADLINE)} as Callable)
        then:first.get(2,TimeUnit.SECONDS).body()==[diagnostic:'NATIVE_DELIVERY_READ_V1',read_stage:'READY',failure_kind:'OTHER']
        second.get(2,TimeUnit.SECONDS).body()==[diagnostic:'NATIVE_DELIVERY_READ_V1',read_stage:'CAPTURE',failure_kind:'DEADLINE']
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
        failure.snapshot.body().keySet()==['diagnostic','read_stage','failure_kind'] as Set
        failure.snapshot.body().values().every{it instanceof String}
        where:
        stage << ReadStage.values().toList()
        kind << [ReadFailureKind.DEADLINE,ReadFailureKind.SQL_OR_UNAVAILABLE,ReadFailureKind.OTHER,ReadFailureKind.INTERRUPTED,ReadFailureKind.OTHER,ReadFailureKind.DEADLINE,ReadFailureKind.OTHER]
    }
}
