package com.arman.bank.appgateway

import com.arman.bank.runtime.*
import com.arman.bank.runtime.rpc.RpcPoolSnapshot
import spock.lang.Specification
import java.net.http.*
import java.util.concurrent.atomic.AtomicInteger
import java.util.function.Supplier

class GatewayPrivateDiagnosticsSpec extends Specification {
    static final String KEY = 'synthetic-private-diagnostics-key-0123456789'
    static final String BUSINESS = 'synthetic-business-service-key-0123456789'

    def 'only the dedicated key can read fixed private transport observations with no readiness or peer calls'() {
        given:
        def snapshots = new AtomicInteger()
        def readiness = new AtomicInteger()
        Supplier<Map<String,RpcPoolSnapshot>> observation = { ->
            snapshots.incrementAndGet()
            [auth:new RpcPoolSnapshot('balanced',[new RpcPoolSnapshot.Endpoint('auth-a:9090',true,20,7,1)]),
             user:new RpcPoolSnapshot('single_unobserved',[]),wallet:new RpcPoolSnapshot('single_unobserved',[]),payment:new RpcPoolSnapshot('single_unobserved',[])]
        } as Supplier
        def runtime = fixture([INTERNAL_METRICS_KEY:KEY],observation,{ readiness.incrementAndGet(); true })
        def client = HttpClient.newHttpClient()
        when:
        def denied = [null,'wrong',BUSINESS].collect { read(client,runtime,'/internal/rpc-pools',it) }
        then:
        denied*.statusCode() == [401,401,401]
        denied.every { it.body() == '{"error":"request_rejected"}' && it.headers().firstValue('Cache-Control').orElse('') == 'no-store' }
        snapshots.get() == 0 && readiness.get() == 0
        when: def accepted = read(client,runtime,'/internal/rpc-pools',KEY)
        then:
        accepted.statusCode() == 200
        accepted.headers().firstValue('Cache-Control').orElse('') == 'no-store'
        def data = InternalHttp.JSON.readTree(accepted.body())
        data.get('pools').fieldNames().toList().toSet() == ['auth','user','wallet','payment'].toSet()
        data.get('pools').get('auth').get('endpoints').first().get('started_attempts').longValue() == 7L
        data.get('pools').get('auth').get('endpoints').first().get('failed_attempts').longValue() == 1L
        !accepted.body().contains(KEY) && !accepted.body().contains('owner') && !accepted.body().contains('Bearer')
        snapshots.get() == 1 && readiness.get() == 0
        cleanup: client?.close();runtime?.close()
    }
    def 'no dedicated key registers no diagnostics route and client identity cannot add a public forwarding route'() {
        given:
        def calls = new AtomicInteger()
        def runtime = fixture(env,{ calls.incrementAndGet(); [:] } as Supplier,{ true })
        def client = HttpClient.newHttpClient()
        when:
        def responses = ['/internal/rpc-pools','/v1/internal/rpc-pools'].collect { path -> read(client,runtime,path,KEY) }
        then:
        responses*.statusCode() == [404,404]
        calls.get() == 0
        cleanup: client?.close();runtime?.close()
        where: env << [[:],[INTERNAL_AUTH_KEY:KEY]]
    }
    def 'disabled RPC produces an authenticated empty observation rather than claiming an endpoint was probed'() {
        given:
        def runtime = fixture([INTERNAL_METRICS_KEY:KEY],{ [:] } as Supplier,{ true })
        def client = HttpClient.newHttpClient()
        when: def response = read(client,runtime,'/internal/rpc-pools',KEY)
        then:
        response.statusCode() == 200
        InternalHttp.JSON.readTree(response.body()).get('pools').isEmpty()
        cleanup: client?.close();runtime?.close()
    }
    def 'supplier failure returns generic unavailability without exception text or partial snapshots'() {
        given:
        def runtime = fixture([INTERNAL_METRICS_KEY:KEY],{ throw new IllegalStateException('synthetic confidential detail') } as Supplier,{ true })
        def client = HttpClient.newHttpClient()
        when: def response = read(client,runtime,'/internal/rpc-pools',KEY)
        then:
        response.statusCode() == 503
        response.body() == '{"error":"dependency_unavailable"}'
        response.headers().firstValue('Cache-Control').orElse('') == 'no-store'
        cleanup: client?.close();runtime?.close()
    }
    def 'public route remains absent even when private diagnostics are enabled'() {
        given:
        def calls = new AtomicInteger()
        def runtime = fixture([INTERNAL_METRICS_KEY:KEY],{ calls.incrementAndGet(); [:] } as Supplier,{ true })
        def client = HttpClient.newHttpClient()
        expect:
        read(client,runtime,'/v1/internal/rpc-pools',KEY).statusCode() == 404
        calls.get() == 0
        cleanup: client?.close();runtime?.close()
    }
    private static ServiceRuntime fixture(Map env,Supplier<Map<String,RpcPoolSnapshot>> snapshots,Closure readiness) {
        def origin = URI.create('http://127.0.0.1:1')
        def proxy = new ProtectedProxy(origin,origin,origin,origin,BUSINESS)
        ServiceRuntime.start('app-gateway',0,{ true },proxy,{ config ->
            proxy.configure(config)
            Main.configureMetrics(config,env,new OperationalMetrics(),readiness as java.util.function.BooleanSupplier,snapshots)
        })
    }
    private static HttpResponse<String> read(HttpClient client,ServiceRuntime runtime,String path,String key) {
        def request = HttpRequest.newBuilder(URI.create("http://localhost:${runtime.port()}${path}"))
            .header('Authorization','Bearer '+('a'*43)).header('X-Identity-Id',UUID.randomUUID().toString()).GET()
        if(key != null)request.header('X-Service-Key',key)
        client.send(request.build(),HttpResponse.BodyHandlers.ofString())
    }
}
