package com.arman.bank.walletservice

import com.arman.bank.rpc.ledger.v1.*
import com.arman.bank.runtime.*
import com.arman.bank.runtime.rpc.*
import com.arman.bank.walletservice.domain.Wallet
import com.arman.bank.walletservice.infrastructure.GrpcLedgerAccounts
import io.grpc.Status
import io.grpc.stub.StreamObserver
import spock.lang.Shared
import spock.lang.Specification
import spock.util.concurrent.PollingConditions
import java.net.http.*
import java.util.concurrent.atomic.AtomicInteger

/** Private diagnostics contain technical dispatch observations, never account/balance evidence. */
class WalletRpcDiagnosticsSpec extends Specification {
    static final String KEY = 'synthetic-wallet-diagnostics-key-32-characters'
    @Shared RpcTestCertificates certificates
    RpcServerHost host
    GrpcLedgerAccounts ledger
    ServiceRuntime runtime
    HttpClient http = HttpClient.newHttpClient()
    def setupSpec() { certificates = new RpcTestCertificates() }
    def cleanupSpec() { certificates?.close() }
    def cleanup() { http?.close(); runtime?.close(); ledger?.close(); host?.close() }

    def 'diagnostics route is absent without dedicated metrics key'() {
        given:
        runtime = ServiceRuntime.start('wallet-service', 0, { true }, null, { config ->
            Main.configureMetrics(config, [INTERNAL_AUTH_KEY: KEY], new OperationalMetrics(), { true },
                { throw new AssertionError('Disabled diagnostics must not evaluate snapshots') })
        })
        expect:
        get(KEY).statusCode() == 404
    }

    def 'HTTP ledger mode exposes no authoritative pool observation'() {
        given:
        runtime = ServiceRuntime.start('wallet-service', 0, { true }, null, { config ->
            Main.configureMetrics(config, [INTERNAL_METRICS_KEY: KEY], new OperationalMetrics(), { true })
        })
        expect:
        get(KEY).statusCode() == 200
        InternalHttp.JSON.readTree(get(KEY).body()).path('pools').size() == 0
        get(KEY).headers().firstValue('Cache-Control').orElse('') == 'no-store'
    }

    def 'private snapshot counts one failed ledger dispatch without health probes or financial identifiers'() {
        given:
        def owner = UUID.randomUUID()
        def wallet = new Wallet(UUID.randomUUID(), owner, 'AED', 'ACTIVE')
        def attempts = new AtomicInteger()
        host = RpcServerHost.start(certificates.config('server.p12',
            [INTERNAL_GRPC_PORT: RpcTestCertificates.availablePort().toString()]), { true }, [new LedgerRpcGrpc.LedgerRpcImplBase() {
                @Override void openAccount(OpenAccountRequest request, StreamObserver<AccountReply> observer) {
                    attempts.incrementAndGet()
                    observer.onError(Status.UNAVAILABLE.asRuntimeException())
                }
            }])
        ledger = new GrpcLedgerAccounts(certificates.config('client.p12'),
            [INTERNAL_RPC_BALANCING_ENABLED: 'true', LEDGER_GRPC_TARGETS: "localhost:${host.port()}".toString()])
        new PollingConditions(timeout: 10, delay: 0.1).eventually {
            assert ledger.snapshot().endpoints().first().eligible()
        }
        runtime = ServiceRuntime.start('wallet-service', 0, { true }, null, { config ->
            Main.configureMetrics(config, [INTERNAL_METRICS_KEY: KEY, INTERNAL_AUTH_KEY: 'business-key'],
                new OperationalMetrics(), { true }, { [ledger: ledger.snapshot()] })
        })
        expect:
        [null, 'business-key', 'wrong'].every { get(it).statusCode() == 401 }
        ledger.snapshot().endpoints().first().started_attempts() == 0
        ledger.snapshot().endpoints().first().failed_attempts() == 0
        when:
        ledger.provision(wallet)
        then:
        thrown(IOException)
        when:
        def response = get(KEY)
        def snapshot = ledger.snapshot()
        then:
        response.statusCode() == 200
        response.headers().firstValue('Cache-Control').orElse('') == 'no-store'
        snapshot.endpoints().first().started_attempts() == 1
        snapshot.endpoints().first().failed_attempts() == 1
        attempts.get() == 1
        response.body().contains('started_attempts')
        response.body().contains('failed_attempts')
        !response.body().contains(owner.toString())
        !response.body().contains(wallet.id().toString())
        !response.body().contains(KEY)
        !response.body().contains(RpcTestCertificates.SERVICE_KEY)
        !response.body().contains('balance_minor')
        !response.body().contains('owner')
        !response.body().contains('wallet')
    }
    private HttpResponse<String> get(String key) {
        def request = HttpRequest.newBuilder(URI.create("http://localhost:${runtime.port()}/internal/rpc-pools")).GET()
        if (key != null) request.header('X-Service-Key', key)
        http.send(request.build(), HttpResponse.BodyHandlers.ofString())
    }
}
