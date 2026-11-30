package com.arman.bank.appgateway

import com.arman.bank.runtime.ServiceRuntime
import com.sun.net.httpserver.HttpServer
import java.net.http.*
import java.nio.charset.StandardCharsets
import java.time.Duration
import java.util.concurrent.atomic.AtomicBoolean
import spock.lang.Specification

/** Actual Javalin/proxy HTTP serialization only. The upstream is a loopback
 * contract peer, never Auth application/DB, Caddy, TLS ingress or banking proof.
 * Emit only closed shapes; no response/header values, cookies, URLs or bodies. */
class MigrationInitial503ShapeSpec extends Specification {
    static final String ORIGIN='https://bank.example'
    static final byte[] GATEWAY_BODY='Migration request rejected'.getBytes(StandardCharsets.UTF_8)
    static final byte[] AUTH_BODY='<!doctype html><html lang="en"><head><meta charset="UTF-8"><title>ArMoney migration</title></head><body>Migration request unavailable.</body></html>'.getBytes(StandardCharsets.UTF_8)
    static MigrationBrowserProxy proxy(URI upstream){
        new MigrationBrowserProxy(MigrationBrowserConfiguration.from([
            GATEWAY_MIGRATION_BROWSER_ENABLED:'true',MIGRATION_PUBLIC_ORIGIN:ORIGIN,
            MIGRATION_EDGE_TO_GATEWAY_KEY:'e'*43,MIGRATION_GATEWAY_TO_AUTH_KEY:'a'*43,
            MIGRATION_LEGACY_AUTHORIZATION_ENDPOINT:'https://legacy.example/authorize',MIGRATION_LEGACY_CLIENT_ID:'legacy',
            MIGRATION_MANAGED_AUTHORIZATION_ENDPOINT:'https://managed.example/authorize',MIGRATION_MANAGED_CLIENT_ID:'managed'],upstream))
    }
    static Map shape(HttpResponse<byte[]> response){
        def types=response.headers().allValues('Content-Type');String content='OTHER'
        if(types.empty)content='MISSING'
        else if(types.size()>1)content='MULTIPLE'
        else if(types.first() in ['text/plain; charset=utf-8','text/html; charset=utf-8'])content='CANONICAL'
        else if(types.first().length()<=128&&types.first()==~/(?i)text\/(?:plain|html)\s*;\s*charset\s*=\s*(?:utf-8|"utf-8")/)content='EQUIVALENT'
        byte[] body=response.body()
        String kind=body.length==0?'EMPTY':Arrays.equals(body,GATEWAY_BODY)?'GATEWAY_STATIC':Arrays.equals(body,AUTH_BODY)?'AUTH_STATIC':'OTHER'
        [content_type_shape:content,body_shape:kind,body_length_bucket:body.length==0?'ZERO':'NONZERO']
    }
    static HttpResponse<byte[]> get(HttpClient client,ServiceRuntime runtime){
        client.send(HttpRequest.newBuilder(URI.create('http://127.0.0.1:'+runtime.port()+'/migration/legacy'))
            .timeout(Duration.ofSeconds(8)).header('X-ArMoney-Migration-Edge-Key','e'*43)
            .header('X-ArMoney-Migration-Origin',ORIGIN).GET().build(),HttpResponse.BodyHandlers.ofByteArray())
    }
    static void observedShape(String probe,int status,Map observed){
        println 'MIGRATION_INITIAL503_SHAPE probe='+probe+' http_status='+status+' content_type_shape='+observed.content_type_shape+' body_shape='+observed.body_shape+' body_length_bucket='+observed.body_length_bucket
    }
    def 'closed actual gateway proxy serializes its fixed initial503 without any upstream request'(){
        given:def requested=new AtomicBoolean();def peer=HttpServer.create(new InetSocketAddress('127.0.0.1',0),0)
        peer.createContext('/migration/legacy'){exchange->requested.set(true);exchange.sendResponseHeaders(500,-1);exchange.close()};peer.start()
        def gateway=proxy(URI.create('http://127.0.0.1:'+peer.address.port));def runtime=ServiceRuntime.start('app-gateway',0,null,gateway::configure)
        def client=HttpClient.newHttpClient();gateway.close()
        when:def response=get(client,runtime);def observed=shape(response)
        boolean bodyMatches=Arrays.equals(response.body(),GATEWAY_BODY)
        observedShape('GATEWAY_CLOSED',response.statusCode(),observed)
        then:response.statusCode()==503;bodyMatches;!requested.get()
        observed.content_type_shape in ['CANONICAL','EQUIVALENT'];observed.body_shape=='GATEWAY_STATIC';observed.body_length_bucket=='NONZERO'
        cleanup:client?.close();runtime?.close();gateway?.close();peer?.stop(0)
    }
    def 'actual gateway preserves fixed503 from synthetic HTML contract peer across MIME syntax #variant'(){
        given:def admitted=new AtomicBoolean();def peer=HttpServer.create(new InetSocketAddress('127.0.0.1',0),0)
        peer.createContext('/migration/legacy'){exchange->
            try{
                boolean valid=exchange.requestMethod=='GET'&&exchange.requestHeaders.getFirst('X-ArMoney-Migration-Auth-Key')=='a'*43&&exchange.requestHeaders.getFirst('X-ArMoney-Migration-Origin')==ORIGIN
                admitted.set(valid)
                if(!valid){exchange.sendResponseHeaders(403,-1);return}
                ['Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff',
                 'Content-Security-Policy':"default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
                 'Content-Type':variant].each{key,value->exchange.responseHeaders.add(key,value)}
                exchange.sendResponseHeaders(503,AUTH_BODY.length);exchange.responseBody.write(AUTH_BODY)
            }finally{exchange.close()}
        };peer.start()
        def gateway=proxy(URI.create('http://127.0.0.1:'+peer.address.port));def runtime=ServiceRuntime.start('app-gateway',0,null,gateway::configure)
        def client=HttpClient.newHttpClient()
        when:def response=get(client,runtime);def observed=shape(response)
        boolean bodyMatches=Arrays.equals(response.body(),AUTH_BODY)
        observedShape('CONTRACT_AUTH_HTML',response.statusCode(),observed)
        then:admitted.get();response.statusCode()==503;bodyMatches
        observed.content_type_shape in ['CANONICAL','EQUIVALENT'];observed.body_shape=='AUTH_STATIC';observed.body_length_bucket=='NONZERO'
        cleanup:client?.close();runtime?.close();gateway?.close();peer?.stop(0)
        where:variant<<['text/html; charset=utf-8','text/html;charset=UTF-8']
    }
}
