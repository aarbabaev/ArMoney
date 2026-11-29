package com.arman.bank.appgateway

import com.arman.bank.runtime.ServiceRuntime
import spock.lang.Specification
import java.net.http.*
import java.time.Clock
import java.util.concurrent.atomic.AtomicInteger

class GatewayQuotaParitySpec extends Specification {
    def 'shared quota denial and unknown outcomes preserve Auth status and stop dispatch before local validation: #decision'() {
        given:
        def gates = new AtomicInteger()
        def backendCalls = new AtomicInteger()
        def closed = new AtomicInteger()
        def admission = [authAttempt:{ gates.incrementAndGet(); decision }, assistant:{ UUID id -> GatewayAdmission.Decision.ALLOW },
            ready:{ true },close:{ closed.incrementAndGet() }] as GatewayAdmission
        def backend = AssistantProxySpec.server { ex -> backendCalls.incrementAndGet(); AssistantProxySpec.respond(ex,200,'{}') }
        def proxy = new AuthProxy(AssistantProxySpec.uri(backend), AssistantProxySpec.BANK, Clock.systemUTC(), null, admission)
        def runtime = ServiceRuntime.start('app-gateway',0,null,{ proxy.configure(it) })
        def client = HttpClient.newHttpClient()
        when:
        def response = client.send(HttpRequest.newBuilder(URI.create("http://localhost:${runtime.port()}/v1/auth/login"))
            .header('Content-Type','text/plain').POST(HttpRequest.BodyPublishers.ofString('malformed')).build(),HttpResponse.BodyHandlers.ofString())
        then:
        response.statusCode() == status
        response.body() == body
        response.headers().firstValue('Retry-After').orElse(null) == retry
        gates.get() == 1 && backendCalls.get() == 0
        when: proxy.close()
        then: closed.get() == 0 // Closing one Gateway never clears/closes shared admission authority.
        cleanup: runtime?.close(); proxy?.close();client?.close();backend?.stop(0)
        where:
        decision                           | status | body                                  | retry
        GatewayAdmission.Decision.ALLOW       | 400    | '{"error":"invalid_request"}'         | null
        GatewayAdmission.Decision.EXHAUSTED   | 429    | '{"error":"too_many_attempts"}'       | '60'
        GatewayAdmission.Decision.UNAVAILABLE | 503    | '{"error":"auth_unavailable"}'        | null
    }
    def 'assistant quota receives only current Auth owner and fails closed before invoking model: #decision'() {
        given:
        def verifiedOwner = UUID.randomUUID()
        def seen = []
        def modelCalls = new AtomicInteger()
        def admission = [authAttempt:{ GatewayAdmission.Decision.ALLOW }, assistant:{ UUID verified -> seen.add(verified); decision },
            ready:{ true }, close:{}] as GatewayAdmission
        def auth = AssistantProxySpec.server { ex -> AssistantProxySpec.respond(ex,200,'{"id":"'+verifiedOwner+'"}') }
        def unused = URI.create('http://127.0.0.1:1')
        def responder = { message, handle, deadline -> modelCalls.incrementAndGet(); throw new IllegalStateException() } as AssistantProxy.AssistantResponder
        def proxy = new AssistantProxy(AssistantProxySpec.uri(auth),unused,unused,AssistantProxySpec.BANK,unused,AssistantProxySpec.OUT,AssistantProxySpec.IN,
            Clock.systemUTC(),null,responder,admission)
        def runtime = ServiceRuntime.start('app-gateway',0,null,{ proxy.configure(it) })
        def client = HttpClient.newHttpClient()
        when:
        def response = client.send(HttpRequest.newBuilder(URI.create("http://localhost:${runtime.port()}/v1/assistant/messages"))
            .header('Authorization',AssistantProxySpec.TOKEN).header('X-Identity-Id',UUID.randomUUID().toString()).header('Content-Type','application/json')
            .POST(HttpRequest.BodyPublishers.ofString('{"message":"My balance"}')).build(),HttpResponse.BodyHandlers.ofString())
        then:
        response.statusCode() == status
        response.headers().firstValue('Retry-After').orElse(null) == retry
        seen == [verifiedOwner] && modelCalls.get() == 0 && proxy.activeDelegations() == 0
        cleanup: runtime?.close();proxy?.close();client?.close();auth?.stop(0)
        where:
        decision                           | status | retry
        GatewayAdmission.Decision.EXHAUSTED   | 429    | '60'
        GatewayAdmission.Decision.UNAVAILABLE | 503    | null
    }
}
