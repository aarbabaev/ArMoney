package com.arman.bank.runtime

import com.arman.bank.runtime.rpc.RpcPoolSnapshot
import com.fasterxml.jackson.databind.ObjectMapper
import spock.lang.Specification
import java.net.http.*
import java.util.concurrent.atomic.AtomicInteger
import java.util.function.*

class RpcPoolDiagnosticsHttpSpec extends Specification {
    static final String KEY = 'synthetic-metrics-key-at-least-32-characters'
    ServiceRuntime runtime
    HttpClient client = HttpClient.newHttpClient()
    def cleanup() { client.close(); runtime?.close() }
    void start(Supplier<Map<String,RpcPoolSnapshot>> supplier) {
        runtime = ServiceRuntime.start('rpc-diag-fixture', 0, { true } as BooleanSupplier, null,
            { config -> RpcPoolDiagnosticsHttp.configure(config, KEY, supplier) })
    }
    def get(String key = KEY) {
        def request = HttpRequest.newBuilder(URI.create("http://localhost:${runtime.port()}/internal/rpc-pools")).GET()
        if (key != null) request.header('X-Service-Key', key)
        client.send(request.build(), HttpResponse.BodyHandlers.ofString())
    }
    def 'unauthorized requests never evaluate snapshot supplier'() {
        given: def calls = new AtomicInteger(); start({ calls.incrementAndGet(); [:] })
        expect:
        [null, 'wrong', 'x'*257].collect { get(it) }.every { it.statusCode() == 401 && it.body() == '{"error":"request_rejected"}' && it.headers().firstValue('Cache-Control').orElse('') == 'no-store' }
        calls.get() == 0
    }
    def 'authorized bounded snapshot contains technical observations only'() {
        given: start({ [ledger: new RpcPoolSnapshot('balanced', [new RpcPoolSnapshot.Endpoint('localhost:9090', true, 40, 3, 1)])] })
        when: def response = get(); def body = new ObjectMapper().readValue(response.body(), Map)
        then:
        response.statusCode() == 200
        response.headers().firstValue('Cache-Control').orElse('') == 'no-store'
        body.pools.ledger.endpoints[0].started_attempts == 3
        body.pools.ledger.endpoints[0].failed_attempts == 1
        !response.body().contains(KEY)
        body.pools.ledger.endpoints[0].keySet() == ['authority','eligible','lastSuccessAgeMs','started_attempts','failed_attempts'].toSet()
    }
    def 'oversized malformed and failing suppliers return generic unavailability'() {
        given: start(supplier)
        when: def response = get()
        then: response.statusCode() == 503; response.body() == '{"error":"dependency_unavailable"}'
        where:
        supplier << [ { throw new IllegalStateException('private sensitive detail') },
            { (1..9).collectEntries { [("pool_$it".toString()): new RpcPoolSnapshot('single_unobserved', [])] } },
            { ['private@example.com': new RpcPoolSnapshot('single_unobserved', [])] } ]
    }
    def 'invalid configured credentials fail before registering route'() {
        when: RpcPoolDiagnosticsHttp.configure(null, key, { [:] })
        then: thrown(IllegalArgumentException)
        where: key << [null, '', 'short', 'x'*257, ' '*32]
    }
    def 'disabled RPC exposes an authenticated empty observation map'() {
        given: start({ [:] })
        when: def response = get()
        then: response.statusCode() == 200
        new ObjectMapper().readValue(response.body(), Map) == [pools:[:]]
    }}
