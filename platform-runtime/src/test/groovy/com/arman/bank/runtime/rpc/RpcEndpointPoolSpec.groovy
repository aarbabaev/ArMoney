package com.arman.bank.runtime.rpc

import io.grpc.*
import io.grpc.stub.ClientCalls
import io.grpc.stub.ServerCalls
import io.grpc.stub.StreamObserver
import spock.lang.*
import spock.util.concurrent.PollingConditions
import java.util.concurrent.*
import java.util.concurrent.atomic.*

/** Actual ephemeral TLS transport evidence; no financial state is simulated as success. */
class RpcEndpointPoolSpec extends Specification {
    @Shared RpcTestCertificates certificates
    List<RpcServerHost> hosts = []
    RpcChannels pool
    static final def ECHO = RpcTransportSpec.ECHO
    def setupSpec() { certificates = new RpcTestCertificates() }
    def cleanupSpec() { certificates.close() }
    def cleanup() { pool?.close(); hosts.each { it.close() } }
    RpcServerHost server(int id, AtomicBoolean ready = new AtomicBoolean(true), Closure handler = null) {
        BindableService service = { -> ServerServiceDefinition.builder('test.Transport').addMethod(ECHO,
            ServerCalls.asyncUnaryCall({ byte[] value, StreamObserver<byte[]> observer ->
                if (handler != null) handler(value, observer)
                else { observer.onNext([id] as byte[]); observer.onCompleted() }
            } as ServerCalls.UnaryMethod<byte[],byte[]>)).build() } as BindableService
        def host = RpcServerHost.start(certificates.config('server', [INTERNAL_GRPC_PORT: RpcTestCertificates.availablePort().toString()]), { ready.get() }, [service])
        hosts.add(host); host
    }
    void open(List<RpcServerHost> destinations, String service = 'test.Transport', String store = 'client') {
        pool = RpcChannels.openCore(certificates.config(store), [INTERNAL_RPC_BALANCING_ENABLED:'true',
            AUTH_GRPC_TARGETS: destinations.collect { "localhost:${it.port()}" }.join(','), AUTH_GRPC_TARGET:'malformed-ignored'], 'AUTH_GRPC_TARGET', service)
    }
    byte[] call(long millis = 2000) { ClientCalls.blockingUnaryCall(pool.channel(), ECHO, CallOptions.DEFAULT.withDeadlineAfter(millis, TimeUnit.MILLISECONDS), [7] as byte[]) }
    void awaitReady() { new PollingConditions(timeout: 10, delay: 0.05).eventually { assert pool.ready() } }

    def 'strict opt in and authoritative bounded membership reject invalid configuration'() {
        when: RpcPoolConfiguration.enabled([INTERNAL_RPC_BALANCING_ENABLED:'TRUE'])
        then: thrown(IllegalArgumentException)
        when: RpcPoolConfiguration.endpoints([AUTH_GRPC_TARGETS: value], 'AUTH_GRPC_TARGET')
        then: thrown(IllegalArgumentException)
        where: value << ['', 'localhost:1,', 'localhost:1,LOCALHOST:1', 'http://localhost:1', (1..9).collect { "localhost:$it" }.join(',')]
    }
    def 'startup unknown fails closed then rotates eligible endpoints and removes and readds readiness'() {
        given:
        def readiness = new AtomicBoolean(false)
        def first = server(1, readiness)
        def second = server(2, new AtomicBoolean(false))
        open([first, second])
        expect: !pool.ready()
        when: call()
        then: thrown(StatusRuntimeException)
        when: readiness.set(true); awaitReady()
        then: (1..4).collect { this.call()[0] } == [1,1,1,1]
        when: readiness.set(false)
        then: new PollingConditions(timeout: 6).eventually { assert !pool.ready() }
        when: readiness.set(true); awaitReady()
        then: call()[0] == 1
    }
    def 'two healthy TLS endpoints round robin without singular fallback'() {
        given: open([server(1), server(2)]); awaitReady()
        // Both probes have completed before asserting deterministic membership.
        expect:
        new PollingConditions(timeout: 8).eventually { assert (1..4).collect { this.call()[0] }.toSet() == [1,2].toSet() }
        def values = (1..6).collect { this.call()[0] }
        values[0] != values[1] && values[0] == values[2] && values[1] == values[3]
    }
    def 'wrong exact health service and untrusted TLS identity remain ineligible'() {
        given: open([server(1)], service, store)
        when: Thread.sleep(2400)
        then: !pool.ready()
        when: call()
        then: def failure = thrown(StatusRuntimeException); failure.status.code == Status.Code.UNAVAILABLE
        where:
        service | store
        'test.Missing' | 'client'
        'test.Transport' | 'stranger.p12'
    }
    def 'lost mutation reply is never replayed on another eligible endpoint'() {
        given:
        def mutations = new AtomicInteger()
        Closure lost = { byte[] value, StreamObserver<byte[]> observer -> mutations.incrementAndGet(); observer.onError(Status.UNAVAILABLE.asRuntimeException()) }
        open([server(1, new AtomicBoolean(true), lost), server(2, new AtomicBoolean(true), lost)])
        awaitReady()
        when: call()
        then: def failure = thrown(StatusRuntimeException); failure.status.code == Status.Code.UNAVAILABLE
        mutations.get() == 1
        pool.snapshot().endpoints().sum { it.started_attempts() } == 1
        pool.snapshot().endpoints().sum { it.failed_attempts() } == 1
    }
    def 'shutdown terminates probes and all endpoints within aggregate bound'() {
        given: open([server(1), server(2)]); awaitReady()
        when: long start = System.nanoTime(); pool.close()
        then: TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start) < 10500
        pool.channel().isTerminated()
        !pool.ready()
    }
    def 'expired last success is ineligible even without a subsequent probe'() {
        given: open([server(1)]); awaitReady()
        def field = RpcEndpointPool.getDeclaredField('timer'); field.accessible = true
        (field.get(pool.channel()) as ScheduledExecutorService).shutdownNow()
        when: Thread.sleep(5200)
        then: !pool.ready()
        when: call()
        then: def failure = thrown(StatusRuntimeException); failure.status.code == Status.Code.UNAVAILABLE
    }
    def 'lost reply deadline never redispatches mutation and marks destination ineligible'() {
        given:
        def mutations = new AtomicInteger()
        open([server(1, new AtomicBoolean(true), { byte[] value, StreamObserver<byte[]> observer -> mutations.incrementAndGet() })])
        awaitReady()
        when: call(100)
        then: def failure = thrown(StatusRuntimeException); failure.status.code == Status.Code.DEADLINE_EXCEEDED
        mutations.get() == 1
        pool.snapshot().endpoints().sum { it.started_attempts() } == 1
        pool.snapshot().endpoints().sum { it.failed_attempts() } == 1
        !pool.ready()
    }
    def 'health probes do not count as business attempts and snapshot membership is immutable'() {
        given: open([server(1), server(2)]); awaitReady()
        when: Thread.sleep(2300); def snapshot = pool.snapshot()
        then: snapshot.mode() == 'balanced'
        snapshot.endpoints().size() == 2
        snapshot.endpoints().every { it.started_attempts() == 0 && it.failed_attempts() == 0 && it.lastSuccessAgeMs() >= 0 }
        when: snapshot.endpoints().clear()
        then: thrown(UnsupportedOperationException)
        when: this.call()
        then: pool.snapshot().endpoints().sum { it.started_attempts() } == 1
        pool.snapshot().endpoints().sum { it.failed_attempts() } == 0
    }}
