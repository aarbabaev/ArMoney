package com.arman.bank.authservice

import com.arman.bank.authservice.application.*
import com.arman.bank.authservice.infrastructure.AuthRoutes
import groovy.json.JsonSlurper
import io.javalin.Javalin
import spock.lang.Specification
import java.net.http.*
import java.time.*

class SmsContactSpec extends Specification {
    static final String KEY = 'synthetic-sms-contact-service-key-0123456789'
    UUID owner = UUID.randomUUID()
    SmsContacts contacts = Mock()
    Javalin server
    HttpClient client
    def setup() {
        def passwords = Stub(PasswordHasher) { hash(_) >> 'synthetic-hash' }
        def auth = new AuthService(Stub(AuthStore), passwords, Clock.systemUTC(), Stub(RegistrationProfiles))
        def routes = new AuthRoutes(auth, KEY, { throw new AuthFailure(AuthFailure.Kind.UNAVAILABLE) } as SsoTokens, contacts)
        server = Javalin.create(routes::configure).start(0)
        client = HttpClient.newHttpClient()
    }
    def cleanup() { client?.close(); server?.stop() }
    def get(String id = owner.toString(), String key = KEY, String body = null) {
        def builder = HttpRequest.newBuilder(URI.create('http://localhost:' + server.port() + '/v1/internal/identities/' + id + '/sms-contact'))
            .timeout(Duration.ofSeconds(5)).header('X-Identity-Id', UUID.randomUUID().toString())
        if (key != null) builder.header('X-Service-Key', key)
        builder.method('GET', body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body))
        client.send(builder.build(), HttpResponse.BodyHandlers.ofString())
    }
    def 'service authentication precedes contact access and spoofed owner grants no authority'() {
        when:
        def response = get(owner.toString(), key)
        then:
        response.statusCode() == 401
        0 * contacts._
        where:
        key << [null, 'wrong']
    }
    def 'success binds exact requested Auth identity and explicit durable verified version'() {
        when:
        def response = get()
        then:
        1 * contacts.current(owner) >> new SmsContacts.Contact(owner, '+971501234567', 7)
        response.statusCode() == 200
        response.headers().firstValue('Cache-Control').orElse('') == 'no-store'
        new JsonSlurper().parseText(response.body()) == [identity_id: owner.toString(), phone_number: '+971501234567', phone_verified: true, contact_version: 7]
    }
    def 'a mismatched authority response fails closed'() {
        given:
        contacts.current(owner) >> new SmsContacts.Contact(UUID.randomUUID(), '+971501234567', 1)
        expect:
        get().statusCode() == 503
    }
    def 'invalid uuid and unexpected body never reach authority'() {
        when:
        def invalid = get('1-1-1-1-1')
        def body = get(owner.toString(), KEY, '{}')
        then:
        invalid.statusCode() == 400
        body.statusCode() == 400
        0 * contacts._
    }
    def 'authority outcomes have distinct stable errors'() {
        given:
        contacts.current(owner) >> { throw new SmsContacts.Failure(kind) }
        when:
        def response = get()
        then:
        response.statusCode() == status
        new JsonSlurper().parseText(response.body()) == [error: error]
        where:
        kind                           | status | error
        SmsContacts.Error.NOT_FOUND    | 404    | 'sms_contact_not_found'
        SmsContacts.Error.UNVERIFIED   | 409    | 'sms_contact_unverified'
        SmsContacts.Error.UNAVAILABLE  | 503    | 'service_unavailable'
    }
    def 'verified wire record rejects malformed contact and never prints PII'() {
        expect:
        !new SmsContacts.Contact(owner, '+971501234567', 1).toString().contains('971')
        when:
        new SmsContacts.Contact(owner, phone, version)
        then:
        thrown(IllegalArgumentException)
        where:
        phone          | version
        '+971501234567' | 0
        '0501234567'    | 1
        null           | 1
    }
}
