package com.arman.bank.appgateway

import com.arman.bank.rpc.assistant.v1.*
import com.arman.bank.rpc.gateway.v1.GatewayAssistantRpcGrpc
import com.arman.bank.rpc.gateway.v1.BalanceRequest
import com.arman.bank.runtime.InternalHttp
import com.arman.bank.runtime.ServiceRuntime
import com.arman.bank.runtime.rpc.*
import com.sun.net.httpserver.HttpServer
import io.grpc.*
import io.grpc.health.v1.*
import spock.lang.*
import java.net.http.*
import java.time.*
import java.util.concurrent.atomic.*

/** Synthetic end-to-end HTTP -> purpose mTLS Respond -> purpose mTLS callback -> HTTP bank read. */
class AssistantRpcSpec extends Specification {
    static final String BANK = 'synthetic-bank-service-key-0123456789'
    static final String OUT = 'synthetic-gateway-assistant-key-0123456789'
    static final String IN = 'synthetic-assistant-gateway-key-0123456789'
    static final String TOKEN = 'Bearer ' + ('a' * 43)
    @Shared RpcTestCertificates certificates
    final UUID owner = UUID.randomUUID(), wallet = UUID.randomUUID()
    final AtomicInteger authCalls = new AtomicInteger(), backendCalls = new AtomicInteger(), respondCalls = new AtomicInteger()
    final AtomicInteger authStatus = new AtomicInteger(200)
    final Map seen = [:]
    HttpServer auth, backend
    RpcServerHost gatewayHost, assistantHost
    RpcChannels callbackChannel
    AssistantRespondClient responder
    AssistantProxy proxy
    GatewayDrain drain
    ServiceRuntime runtime
    HttpClient http
    Closure action
    String capturedHandle
    volatile java.util.concurrent.CountDownLatch authEntered
    volatile java.util.concurrent.CountDownLatch authRelease

    def setupSpec() { certificates = new RpcTestCertificates() }
    def cleanupSpec() { certificates?.close() }
    def setup() {
        auth = AssistantProxySpec.server { ex ->
            authCalls.incrementAndGet(); seen.authBearer = ex.requestHeaders.getFirst('Authorization')
            if (authEntered != null && authCalls.get() == 1) {
                authEntered.countDown()
                if (!authRelease.await(5, java.util.concurrent.TimeUnit.SECONDS)) throw new IllegalStateException('Synthetic Auth barrier timed out')
            }
            AssistantProxySpec.respond(ex, authStatus.get(), InternalHttp.JSON.writeValueAsString([id:this.owner.toString(), email:null]))
        }
        backend = AssistantProxySpec.server { ex ->
            backendCalls.incrementAndGet(); seen.owner = ex.requestHeaders.getFirst('X-Identity-Id'); seen.bankKey = ex.requestHeaders.getFirst('X-Service-Key')
            seen.backendBearer = ex.requestHeaders.getFirst('Authorization')
            def body
            if (ex.requestURI.path == '/v1/wallets') body = [wallets:[[id:wallet.toString(), owner_id:this.owner.toString(), currency:'AED', status:'ACTIVE', provisioning_status:'PENDING', ledger_account_id:null]]]
            else if (ex.requestURI.path.startsWith('/v1/wallets/')) body = [wallet_id:wallet.toString(), currency:'AED', balance_minor:123L]
            else { seen.historyQuery = ex.requestURI.query; body = [payments:[], next_cursor:null] }
            AssistantProxySpec.respond(ex, 200, InternalHttp.JSON.writeValueAsString(body))
        }
        def service = new AssistantRpcGrpc.AssistantRpcImplBase() {
            @Override void respond(RespondRequest request, io.grpc.stub.StreamObserver<RespondReply> observer) {
                respondCalls.incrementAndGet()
                capturedHandle = RpcPrincipal.requireContext('x-assistant-delegation')
                seen.writer = RpcPrincipal.requireWriter(); seen.message = request.message
                seen.respondBudget = Context.current().deadline.timeRemaining(java.util.concurrent.TimeUnit.NANOSECONDS)
                try { def reply = action.call(capturedHandle); observer.onNext(reply); observer.onCompleted() }
                catch (Exception failure) { observer.onError(Status.UNAVAILABLE.asRuntimeException()) }
            }
        }
        def respondPolicy = RpcMethodPolicy.purpose('x-gateway-assistant-key', [gateway:[OUT]], 4096, 32768, Duration.ofSeconds(30), ['x-assistant-delegation':43])
        def healthPolicy = RpcMethodPolicy.purpose('x-gateway-assistant-key', [gateway:[OUT]], 4096, 32768, Duration.ofSeconds(30))
        assistantHost = RpcServerHost.start(certificates.config('server', [INTERNAL_GRPC_PORT:RpcTestCertificates.availablePort().toString()]), { true }, [service],
            [(AssistantRpcGrpc.respondMethod.fullMethodName):respondPolicy, (HealthGrpc.checkMethod.fullMethodName):healthPolicy])
        responder = AssistantRespondClient.open(certificates.environment('client', [INTERNAL_AUTH_KEY:'DO-NOT-READ-FOR-PURPOSE',
            ASSISTANT_GRPC_TARGET:"localhost:${assistantHost.port()}".toString(), GATEWAY_ASSISTANT_KEY:OUT]), true)
        def trackedResponder = { String message, String handle, long deadline ->
            seen.respondEntered = true
            try { responder.respond(message, handle, deadline) }
            catch (Exception failure) { seen.transportFailure = failure; throw failure }
        } as AssistantProxy.AssistantResponder
        proxy = new AssistantProxy(AssistantProxySpec.uri(auth), AssistantProxySpec.uri(backend), AssistantProxySpec.uri(backend), BANK,
            URI.create('http://127.0.0.1:1'), OUT, IN, Clock.systemUTC(), null, trackedResponder)
        drain = new GatewayDrain(proxy::beginDrain)
        gatewayHost = RpcServerHost.start(RpcConfiguration.fromPurpose(certificates.environment('server', [INTERNAL_AUTH_KEY:'DO-NOT-READ-FOR-PURPOSE',
            INTERNAL_GRPC_PORT:RpcTestCertificates.availablePort().toString()])), { !drain.draining() },
            [new GatewayAssistantRpcAdapter(proxy)], GatewayAssistantRpcAdapter.policies(IN))
        callbackChannel = purposeChannel(IN)
        runtime = ServiceRuntime.start('app-gateway', 0, { !drain.draining() }, null, { drain.configure(it); proxy.configure(it) })
        http = HttpClient.newHttpClient()
        action = { String handle -> answer() }
    }
    def cleanup() {
        http?.close(); runtime?.close(); gatewayHost?.close(); proxy?.close(); responder?.close(); callbackChannel?.close(); assistantHost?.close()
        auth?.stop(0); backend?.stop(0)
    }
    RpcChannels purposeChannel(String key, String header = 'x-assistant-gateway-key') {
        def policy = RpcClientMethodPolicy.purpose(header, key, 4096, 65536, Duration.ofSeconds(10))
        RpcChannels.openPurpose(certificates.config('client'), new RpcEndpoint('localhost', gatewayHost.port()), [
            (GatewayAssistantRpcGrpc.listWalletsMethod.fullMethodName):policy, (GatewayAssistantRpcGrpc.getBalanceMethod.fullMethodName):policy,
            (GatewayAssistantRpcGrpc.readPaymentHistoryMethod.fullMethodName):policy, (HealthGrpc.checkMethod.fullMethodName):policy])
    }
    def callback(String handle = capturedHandle, RpcChannels channel = callbackChannel) {
        def stub = GatewayAssistantRpcGrpc.newBlockingStub(channel.channel())
        if (handle != null) stub = RpcCalls.withPurposeContext(stub, ['x-assistant-delegation':handle])
        RpcCalls.boundedPurpose(stub, Duration.ofSeconds(10))
    }
    def message(String body = '{"message":"My balance"}') {
        http.send(HttpRequest.newBuilder(URI.create("http://localhost:${runtime.port()}/v1/assistant/messages"))
            .header('Authorization',TOKEN).header('Content-Type','application/json').header('X-Service-Key','forged')
            .header('X-Identity-Id',UUID.randomUUID().toString()).header('X-Assistant-Delegation','forged')
            .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString())
    }
    static RespondReply answer(Answer.Builder builder = Answer.newBuilder().setReply('Insufficient policy evidence.').setOutcome(Outcome.INSUFFICIENT_EVIDENCE).setFacts(Facts.defaultInstance)) {
        RespondReply.newBuilder().setAnswer(builder).build()
    }
    def 'dedicated Respond client admits a bounded opaque delegation with no bank credential'() {
        when: def response = responder.respond('Synthetic message', 'a' * 43, System.nanoTime() + Duration.ofSeconds(35).toNanos())
        then:
        response.status() == 200
        response.body().get().get('outcome').textValue() == 'insufficient_evidence'
        respondCalls.get() == 1
    }
    def 'three typed callbacks retain capability scope projections grounding and cleanup'() {
        given:
        action = { String handle ->
            def wallets = callback(handle).listWallets(com.arman.bank.rpc.gateway.v1.Empty.defaultInstance)
            def balance = callback(handle).getBalance(BalanceRequest.newBuilder().setWalletId(wallet.toString()).build())
            def history = callback(handle).readPaymentHistory(com.arman.bank.rpc.gateway.v1.Empty.defaultInstance)
            assert wallets.wallets.walletsCount == 1 && wallets.wallets.walletsList.first().id == wallet.toString()
            assert balance.balance.hasBalanceMinor() && balance.balance.balanceMinor == 123L
            assert history.hasHistory() && history.history.paymentsCount == 0 && !history.history.hasNextCursor()
            answer(Answer.newBuilder().setReply('Your balance is 1.23 AED.').setOutcome(Outcome.ANSWERED).setFacts(Facts.newBuilder()
                .setWallets(WalletFacts.newBuilder().addWallets(Wallet.newBuilder().setWalletId(wallet.toString()).setCurrency(com.arman.bank.rpc.assistant.v1.Currency.AED).setBalanceMinor(123)))))
        }
        when: def response = message()
        then:
        seen.transportFailure == null
        seen.respondEntered == true
        response.statusCode() == 200
        InternalHttp.JSON.readTree(response.body()).get('facts').get('wallets').first().get('balance_minor').longValue() == 123L
        seen.owner == this.owner.toString() && seen.bankKey == BANK && seen.backendBearer == null && seen.authBearer == TOKEN
        seen.writer == 'gateway' && seen.message == 'My balance' && seen.historyQuery == 'limit=50'
        capturedHandle ==~ /[A-Za-z0-9_-]{43}/
        capturedHandle != TOKEN.substring(7)
        seen.respondBudget > 0 && seen.respondBudget <= Duration.ofSeconds(30).toNanos()
        authCalls.get() == 5 && backendCalls.get() == 3 && respondCalls.get() == 1
        proxy.activeDelegations() == 0
        callback().getBalance(BalanceRequest.newBuilder().setWalletId(wallet.toString()).build()).rejection.code == com.arman.bank.rpc.gateway.v1.RejectionCode.INVALID_DELEGATION
    }
    def 'eight callback budget is shared and closed turn cannot be replayed'() {
        given:
        action = { String handle ->
            8.times { assert callback(handle).getBalance(BalanceRequest.newBuilder().setWalletId(wallet.toString()).build()).hasBalance() }
            assert callback(handle).listWallets(com.arman.bank.rpc.gateway.v1.Empty.defaultInstance).rejection.code == com.arman.bank.rpc.gateway.v1.RejectionCode.INVALID_DELEGATION
            answer()
        }
        expect:
        message().statusCode() == 200
        backendCalls.get() == 8 && authCalls.get() == 10
        proxy.activeDelegations() == 0
        callback().listWallets(com.arman.bank.rpc.gateway.v1.Empty.defaultInstance).rejection.code == com.arman.bank.rpc.gateway.v1.RejectionCode.INVALID_DELEGATION
    }
    def 'RPC health accepts callback purpose without delegation and refuses authority metadata'() {
        expect:
        HealthGrpc.newBlockingStub(callbackChannel.channel()).check(HealthCheckRequest.defaultInstance).status == HealthCheckResponse.ServingStatus.SERVING
        when:
        RpcCalls.withContext(GatewayAssistantRpcGrpc.newBlockingStub(callbackChannel.channel()), UUID.randomUUID(), null, TOKEN)
            .listWallets(com.arman.bank.rpc.gateway.v1.Empty.defaultInstance)
        then: thrown(StatusRuntimeException)
        and: authCalls.get() == 0 && backendCalls.get() == 0
    }
    def 'shared key opposite purpose and wrong callback key never authorize callbacks: #kind'() {
        given:
        RpcChannels channel = kind == 'core' ? RpcChannels.open(certificates.config('client'), new RpcEndpoint('localhost',gatewayHost.port())) : purposeChannel(key, header)
        when: callback('a' * 43, channel).listWallets(com.arman.bank.rpc.gateway.v1.Empty.defaultInstance)
        then:
        def failure = thrown(StatusRuntimeException)
        failure.status.code == Status.Code.UNAUTHENTICATED
        authCalls.get() == 0 && backendCalls.get() == 0
        cleanup: channel?.close()
        where:
        kind       | key                                   | header
        'core'     | IN                                    | 'x-assistant-gateway-key'
        'opposite' | OUT                                   | 'x-gateway-assistant-key'
        'wrong'    | 'wrong-synthetic-key-0123456789012345' | 'x-assistant-gateway-key'
    }
    def 'missing handle is transport rejection whereas unknown or malformed handle is typed invalid delegation: #handle'() {
        when: def response = callback(handle).listWallets(com.arman.bank.rpc.gateway.v1.Empty.defaultInstance)
        then: response.rejection.code == com.arman.bank.rpc.gateway.v1.RejectionCode.INVALID_DELEGATION
        and: authCalls.get() == 0 && backendCalls.get() == 0
        where: handle << ['a' * 43, '!' * 43, 'a' * 42]
    }
    def 'missing delegation metadata fails closed before reading a bank session'() {
        when: callback(null).listWallets(com.arman.bank.rpc.gateway.v1.Empty.defaultInstance)
        then: thrown(StatusRuntimeException)
        and: authCalls.get() == 0 && backendCalls.get() == 0
    }
    def 'duplicate delegation metadata and delegation on health are rejected by exact method policy'() {
        given:
        def metadata = new Metadata()
        def delegation = Metadata.Key.of('x-assistant-delegation', Metadata.ASCII_STRING_MARSHALLER)
        metadata.put(delegation, 'a' * 43); metadata.put(delegation, 'b' * 43)
        def stub = GatewayAssistantRpcGrpc.newBlockingStub(callbackChannel.channel()).withInterceptors(io.grpc.stub.MetadataUtils.newAttachHeadersInterceptor(metadata))
        when: stub.listWallets(com.arman.bank.rpc.gateway.v1.Empty.defaultInstance)
        then: thrown(StatusRuntimeException)
        when:
        RpcCalls.withPurposeContext(HealthGrpc.newBlockingStub(callbackChannel.channel()), ['x-assistant-delegation':'a' * 43]).check(HealthCheckRequest.defaultInstance)
        then: thrown(StatusRuntimeException)
        and: authCalls.get() == 0 && backendCalls.get() == 0
    }
    def 'balance wire request requires a present canonical UUID before bank dispatch'() {
        given:
        action = { String handle ->
            assert callback(handle).getBalance(BalanceRequest.defaultInstance).rejection.code == com.arman.bank.rpc.gateway.v1.RejectionCode.INVALID_REQUEST
            assert callback(handle).getBalance(BalanceRequest.newBuilder().setWalletId('ABCDEF12-1234-1234-1234-123456789ABC').build()).rejection.code == com.arman.bank.rpc.gateway.v1.RejectionCode.INVALID_REQUEST
            answer()
        }
        expect:
        message().statusCode() == 200
        backendCalls.get() == 0 && authCalls.get() == 2
    }
    def 'revocation suppresses callbacks and final typed answer'() {
        given:
        action = { String handle ->
            authStatus.set(401)
            assert callback(handle).getBalance(BalanceRequest.newBuilder().setWalletId(wallet.toString()).build()).rejection.code == com.arman.bank.rpc.gateway.v1.RejectionCode.INVALID_DELEGATION
            answer()
        }
        when: def response = message()
        then:
        response.statusCode() == 401
        backendCalls.get() == 0 && proxy.activeDelegations() == 0
    }
    def 'final revocation takes precedence over malformed answer'() {
        given: action = { handle -> authStatus.set(401); RespondReply.defaultInstance }
        expect: message().statusCode() == 401
    }
    def 'malformed reply and fabricated facts cannot pass public grounding: #mode'() {
        given:
        action = { handle ->
            switch (mode) {
                case 'absent-result': return RespondReply.defaultInstance
                case 'absent-facts': return answer(Answer.newBuilder().setReply('Unsupported').setOutcome(Outcome.ANSWERED))
                case 'unknown-enum': return answer(Answer.newBuilder().setReply('Unsupported').setOutcomeValue(999).setFacts(Facts.defaultInstance))
                case 'fabricated-balance': return answer(Answer.newBuilder().setReply('Unsupported').setOutcome(Outcome.ANSWERED).setFacts(Facts.newBuilder()
                    .setWallets(WalletFacts.newBuilder().addWallets(Wallet.newBuilder().setWalletId(wallet.toString()).setCurrency(com.arman.bank.rpc.assistant.v1.Currency.AED).setBalanceMinor(999)))))
            }
        }
        when: def response = message()
        then:
        response.statusCode() == 503
        authCalls.get() == 2 && proxy.activeDelegations() == 0
        where: mode << ['absent-result', 'absent-facts', 'unknown-enum', 'fabricated-balance']
    }
    def 'typed assistant business errors retain final session check and public policy: #code'() {
        given: action = { handle -> RespondReply.newBuilder().setRejection(Rejection.newBuilder().setCode(code)).build() }
        when: def response = message()
        then:
        response.statusCode() == expected
        authCalls.get() == 2 && respondCalls.get() == 1 && proxy.activeDelegations() == 0
        where:
        code                              | expected
        RejectionCode.SERVER_BUSY         | 429
        RejectionCode.SERVICE_UNAVAILABLE | 503
        RejectionCode.INVALID_CREDENTIALS | 503
    }
    def 'oversized typed reply cannot bypass existing 32 KiB limit or cause HTTP fallback'() {
        given: action = { handle -> answer(Answer.newBuilder().setReply('x' * 32768).setOutcome(Outcome.ANSWERED).setFacts(Facts.defaultInstance)) }
        expect:
        message().statusCode() == 503
        respondCalls.get() == 1 && proxy.activeDelegations() == 0
    }
    def 'invalid public JSON rejects before typed assistant invocation'() {
        expect:
        message(body).statusCode() == status
        respondCalls.get() == 0 && authCalls.get() == 0
        where:
        body                                       | status
        '{"message":"A","message":"B"}'          | 400
        '{"message":42}'                           | 400
        '{"message":"A","unexpected":"B"}'       | 400
        ('x' * 4097)                               | 413
    }
    def 'draining removes new public admission and readiness while an already opened handle can finish current authenticated reads'() {
        given:
        action = { String handle ->
            drain.begin()
            assert drain.draining() && drain.active() == 1
            assert message().statusCode() == 503
            assert HealthGrpc.newBlockingStub(callbackChannel.channel()).check(HealthCheckRequest.defaultInstance).status == HealthCheckResponse.ServingStatus.NOT_SERVING
            def balance = callback(handle).getBalance(BalanceRequest.newBuilder().setWalletId(wallet.toString()).build())
            assert balance.hasBalance() && balance.balance.balanceMinor == 123L
            answer(Answer.newBuilder().setReply('Your balance is 1.23 AED.').setOutcome(Outcome.ANSWERED).setFacts(Facts.newBuilder()
                .setWallets(WalletFacts.newBuilder().addWallets(Wallet.newBuilder().setWalletId(wallet.toString()).setCurrency(com.arman.bank.rpc.assistant.v1.Currency.AED).setBalanceMinor(123)))))
        }
        when: def completed = message()
        then:
        completed.statusCode() == 200
        respondCalls.get() == 1 && backendCalls.get() == 1
        proxy.activeDelegations() == 0
        drain.await(Duration.ofSeconds(1))
        callback().listWallets(com.arman.bank.rpc.gateway.v1.Empty.defaultInstance).rejection.code == com.arman.bank.rpc.gateway.v1.RejectionCode.INVALID_DELEGATION
    }
    def 'pre-drain admitted HTTP request cannot create a new capability after its Auth check crosses the drain barrier'() {
        given:
        authEntered = new java.util.concurrent.CountDownLatch(1)
        authRelease = new java.util.concurrent.CountDownLatch(1)
        def executor = java.util.concurrent.Executors.newSingleThreadExecutor()
        when:
        def pending = executor.submit({ -> message() } as java.util.concurrent.Callable)
        assert authEntered.await(2,java.util.concurrent.TimeUnit.SECONDS)
        assert drain.active() == 1 && proxy.activeDelegations() == 0
        drain.begin()
        authRelease.countDown()
        def result = pending.get(3,java.util.concurrent.TimeUnit.SECONDS)
        then:
        result.statusCode() == 503
        respondCalls.get() == 0 && backendCalls.get() == 0
        proxy.activeDelegations() == 0
        drain.await(Duration.ofSeconds(1))
        callback('a' * 43).listWallets(com.arman.bank.rpc.gateway.v1.Empty.defaultInstance).rejection.code == com.arman.bank.rpc.gateway.v1.RejectionCode.INVALID_DELEGATION
        cleanup:
        authRelease?.countDown(); executor?.shutdownNow(); executor?.awaitTermination(1,java.util.concurrent.TimeUnit.SECONDS)
    }
}
