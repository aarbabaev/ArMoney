package com.arman.bank.paymentservice.infrastructure
import com.arman.bank.paymentservice.application.*
import com.sun.net.httpserver.HttpServer
import com.arman.bank.runtime.InternalHttp
import spock.lang.*
import java.util.concurrent.*
class LocalSmsDeliverySpec extends Specification {
    HttpServer server
    LocalSmsDelivery delivery
    volatile Throwable handlerFailure
    Closure handler
    UUID owner=UUID.randomUUID()
    def setup() {
        server=HttpServer.create(new InetSocketAddress('127.0.0.1',0),0)
        server.createContext('/') { exchange -> try { handler(exchange) } catch(Throwable failed) { handlerFailure=failed; respond(exchange,500,[error:'fixture_failure']) } }
        server.start()
        def origin=URI.create("http://127.0.0.1:${server.address.port}")
        delivery=new LocalSmsDelivery(origin,origin,'a'*32,'s'*32,true)
    }
    def cleanup() {delivery?.close();server?.stop(0)}
    def claim() {new SmsOutbox.Claim(UUID.randomUUID(),owner,UUID.randomUUID(),'PAYMENT_COMPLETED',125L,UUID.randomUUID(),1,4L,null)}
    def respond(ex,int status,Object body) {
        byte[] bytes=InternalHttp.JSON.writeValueAsBytes(body)
        ex.responseHeaders.set('Content-Type','application/json')
        ex.sendResponseHeaders(status,bytes.length);ex.responseBody.write(bytes);ex.close()
    }
    def 'lost acceptance response retries exact stable event recipient channel key and body once'() {
        given:
        def c=claim();def contact=new SmsDelivery.Contact(owner,'+971501234567',4)
        def accepted=[:];def calls=[];def id=UUID.randomUUID().toString()
        handler={ ex ->
            assert ex.requestURI.path=='/api/messages'
            assert ex.requestHeaders.getFirst('Authorization')=='Bearer '+('s'*32)
            def key=ex.requestHeaders.getFirst('Idempotency-Key')
            def body=new String(ex.requestBody.readAllBytes(),java.nio.charset.StandardCharsets.UTF_8)
            calls << [key,body]
            if(!accepted.containsKey(key)) {accepted[key]=body;ex.close();return}
            assert accepted[key]==body
            respond(ex,200,[id:id,createdAt:123L,replay:true])
        }
        when:
        delivery.send(c,contact)
        then:
        thrown(java.io.IOException)
        when:
        def result=delivery.send(c,contact)
        then:
        result==SmsDelivery.Result.ACCEPTED
        accepted.size()==1
        calls.size()==2
        calls[0]==calls[1]
        calls[0][0]=="sms:${c.paymentId()}:${owner}:PAYMENT_COMPLETED".toString()
        def body=InternalHttp.JSON.readTree(calls[0][1])
        body.path('destination').asText()=='+971501234567'
        body.path('purpose').asText()=='TRANSACTION_SMS'
        body.path('text').asText()=="ArMoney payment completed: AED 1.25. Reference ${c.paymentId()}.".toString()
    }
    def 'private contact lookup validates Auth identity verification version and no requester phone fallback'() {
        given:
        def identity=owner
        handler={ ex ->
            assert ex.requestURI.path=="/v1/internal/identities/${identity}/sms-contact".toString()
            assert ex.requestHeaders.getFirst('X-Service-Key')==('a'*32)
            respond(ex,200,[identity_id:identity.toString(),phone_number:'+971501234567',phone_verified:true,contact_version:4])
        }
        expect:
        handlerFailure==null
        delivery.contact(owner).get()==new SmsDelivery.Contact(owner,'+971501234567',4)
        when:
        handler={ex->respond(ex,200,[identity_id:UUID.randomUUID().toString(),phone_number:'+971501234567',phone_verified:true,contact_version:4])}
        delivery.contact(owner)
        then:
        thrown(java.io.IOException)
        when:
        handler={ex->respond(ex,200,[identity_id:identity.toString(),phone_number:'+971501234567',phone_verified:false,contact_version:4])}
        delivery.contact(owner)
        then:
        thrown(java.io.IOException)
    }
    @Unroll
    def 'sandbox #status maps to #expected without reading inbox'() {
        given:
        handler={ex->respond(ex,status,[error:'synthetic'])}
        expect:
        delivery.send(claim(),new SmsDelivery.Contact(owner,'+971501234567',4))==expected
        where:
        status | expected
        410 | SmsDelivery.Result.TOMBSTONED
        409 | SmsDelivery.Result.PERMANENT_FAILURE
        401 | SmsDelivery.Result.PERMANENT_FAILURE
        429 | SmsDelivery.Result.RETRY
        503 | SmsDelivery.Result.RETRY
        507 | SmsDelivery.Result.RETRY
    }
    @Unroll
    def 'malformed successful acknowledgement never establishes acceptance #body'() {
        given:
        handler={ex->respond(ex,201,body)}
        expect:
        delivery.send(claim(),new SmsDelivery.Contact(owner,'+971501234567',4))==SmsDelivery.Result.RETRY
        where:
        body << [[id:'wrong',createdAt:1,replay:false], [id:UUID.randomUUID().toString(),createdAt:1,replay:true],
                 [id:UUID.randomUUID().toString(),createdAt:-1,replay:false],
                 [id:UUID.randomUUID().toString(),createdAt:1,replay:false,text:'unexpected']]
    }
    def 'money rendering keeps maximum integer precision and no party personal data'() {
        given:
        def c=new SmsOutbox.Claim(UUID.randomUUID(),owner,UUID.randomUUID(),'PAYMENT_REJECTED',Long.MAX_VALUE,UUID.randomUUID(),1,null,null)
        expect:
        LocalSmsDelivery.text(c)=="ArMoney payment rejected: AED 92233720368547758.07. Reference ${c.paymentId()}.".toString()
        !LocalSmsDelivery.text(c).contains(owner.toString())
    }
    def 'injected contact authority keeps sandbox HTTP sends and current version without HTTP contact fallback'() {
        given:
        delivery.close()
        def origin = URI.create("http://127.0.0.1:${server.address.port}")
        def expected = new SmsDelivery.Contact(owner, '+971501234567', 4)
        def lookup = Mock(SmsContactLookup)
        delivery = new LocalSmsDelivery(origin, origin, 'a'*32, 's'*32, true, lookup)
        int sends = 0
        handler = { ex ->
            assert ex.requestURI.path == '/api/messages'
            assert ex.requestHeaders.getFirst('Authorization') == 'Bearer '+('s'*32)
            sends++
            respond(ex, 201, [id: UUID.randomUUID().toString(), createdAt: 123L, replay: false])
        }
        when:
        def contact = delivery.contact(owner).get()
        def sent = delivery.send(claim(), contact)
        then:
        1 * lookup.contact(owner) >> Optional.of(expected)
        contact == expected
        sent == SmsDelivery.Result.ACCEPTED
        sends == 1
        handlerFailure == null
    }
    def 'unknown injected SMS contact failure never consults HTTP contact or sandbox'() {
        given:
        delivery.close()
        def origin = URI.create("http://127.0.0.1:${server.address.port}")
        def lookup = Stub(SmsContactLookup) { contact(_) >> { throw new IOException('synthetic unknown') } }
        delivery = new LocalSmsDelivery(origin, origin, 'a'*32, 's'*32, true, lookup)
        handler = { ex -> throw new AssertionError('No HTTP fallback is allowed') }
        when:
        delivery.contact(owner)
        then:
        thrown(IOException)
        handlerFailure == null
    }
}
