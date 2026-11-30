package com.arman.bank.authservice.infrastructure

import com.arman.bank.authservice.application.*
import com.arman.bank.authservice.domain.IdentityVerification.*
import com.arman.bank.authservice.domain.Verification
import com.arman.bank.authservice.domain.Verification.Purpose
import com.arman.bank.authservice.domain.VerificationProjection as P
import com.arman.bank.runtime.Database
import com.sun.net.httpserver.HttpServer
import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import org.testcontainers.containers.PostgreSQLContainer
import spock.lang.Specification
import java.net.http.*
import java.time.*

/** Actual Auth verification/enrollment SQL, claim worker, STARTTLS SMTP and controller.
 * Provider observations and User projection ACKs are synthetic ports. SMS is a local
 * HTTP contract peer, not the real sandbox/carrier. No bank session or financial success. */
class ProductionProviderAcceptanceCohortIntegrationSpec extends Specification {
    static final String ISSUER='https://fixture.local:8443/sso/realms/armoney',WRITER='cohort-fixture',KEY='cohort-controller-private-key-00000000'
    static final List<Map> TARGETS=[[username:'+971501234567',email:'first@example.test'],[username:'+971521234567',email:'second@example.test']]
    PostgreSQLContainer postgres;Database database;VerificationCrypto crypto
    PostgresIdentityVerificationStore authority;PostgresVerificationProjectionStore projections
    List<ProductionProviderAcceptanceEvidence> scopes
    ProductionProviderAcceptanceDelivery delivery
    ProductionProviderAcceptanceController controller
    HttpClient client=HttpClient.newHttpClient()
    SmsPeer sms
    def setup(){
        postgres=new PostgreSQLContainer('postgres:17.6-alpine');postgres.start();database=new Database(postgres.jdbcUrl,postgres.username,postgres.password)
        crypto=new VerificationCrypto('test',[test:([11]*32) as byte[]],[test:([22]*32) as byte[]])
        def policy=Policy.defaults([ISSUER] as Set,['armoney-web'] as Set,[WRITER] as Set)
        def reader=new PostgresIdentityVerificationStore(database,crypto,([41]*32) as byte[],policy,null)
        projections=new PostgresVerificationProjectionStore(database,P.Policy.defaults([WRITER] as Set),([42]*32) as byte[],
            {sql->{UUID owner,Instant now->reader.projectionAuthorityInTransaction(sql,owner,now)} as VerificationProjectionStore.AuthorityPort})
        authority=new PostgresIdentityVerificationStore(database,crypto,([41]*32) as byte[],policy,projections,WRITER,true)
        scopes=TARGETS.collect{new ProductionProviderAcceptanceEvidence(database,ISSUER,it.username,it.email)}
        sms=new SmsPeer()
    }
    def cleanup(){controller?.close();delivery?.close();client?.close();sms?.close();database?.close();postgres?.stop()}
    Map environment(){[VERIFICATION_SMS_BASE_URL:'http://sms-sandbox:8080',SMS_SANDBOX_READ_TOKEN:sms.readKey,VERIFICATION_SMS_SEND_TOKEN:sms.sendKey,
        MAILTRAP_SMTP_USERNAME:'synthetic-cohort-smtp-user',MAILTRAP_SMTP_PASSWORD:'synthetic-cohort-smtp-password',MAILTRAP_FROM_EMAIL:'sender@example.test',
        VERIFICATION_KEY_ID:'test',VERIFICATION_OTP_HMAC_KEY:Base64.encoder.encodeToString(([11]*32) as byte[]),VERIFICATION_DELIVERY_ENCRYPTION_KEY:Base64.encoder.encodeToString(([22]*32) as byte[])]}
    long count(String table){database.transaction{it.fetchOne('select count(*) from '+table).get(0,Long)}}
    def startCohort(){
        scopes.first().requireFresh(new ProductionProviderAcceptanceController.Deadline())
        delivery=new ProductionProviderAcceptanceDelivery(database,scopes,environment(),sms.origin())
        def operations=[:]
        scopes.each{scope->operations[scope.username]=new ProductionProviderAcceptanceController.Operations(){
            void observeDelivery(String purpose,ProductionProviderAcceptanceController.ReadObservation observation){ProductionProviderAcceptanceCohortIntegrationSpec.this.delivery.observe(scope.username,purpose,observation)}
            Map delivery(String purpose,ProductionProviderAcceptanceController.Deadline deadline){ProductionProviderAcceptanceCohortIntegrationSpec.this.delivery.read(scope.username,purpose,deadline)}
            Map delivery(String purpose,ProductionProviderAcceptanceController.Deadline deadline,ProductionProviderAcceptanceController.ReadObservation observation){ProductionProviderAcceptanceCohortIntegrationSpec.this.delivery.read(scope.username,purpose,deadline,observation)}
            Map outcomes(ProductionProviderAcceptanceController.Deadline deadline){scope.outcomes(deadline)}
            void removePolicy(ProductionProviderAcceptanceController.Deadline deadline){throw new ProductionProviderAcceptanceController.Rejected(503)}
            void restorePolicy(ProductionProviderAcceptanceController.Deadline deadline){throw new ProductionProviderAcceptanceController.Rejected(503)}
        }}
        controller=new ProductionProviderAcceptanceController(KEY,TARGETS.first().username,operations[TARGETS.first().username],operations)
        controller.start('127.0.0.1',0)
    }
    def post(String operation,Map body){client.send(HttpRequest.newBuilder(URI.create('http://127.0.0.1:'+controller.port()+ProductionProviderAcceptanceController.PREFIX+operation))
        .timeout(Duration.ofSeconds(5)).header(ProductionProviderAcceptanceController.HEADER,KEY).header('Content-Type','application/json')
        .POST(HttpRequest.BodyPublishers.ofString(JsonOutput.toJson(body))).build(),HttpResponse.BodyHandlers.ofString())}
    Map outcome(Map target){def response=post('outcomes',[username:target.username]);assert response.statusCode()==200;new JsonSlurper().parseText(response.body()) as Map}
    def 'actual unavailable Auth database yields only request scoped closed read diagnostic'(){
        given:startCohort();database.close()
        when:def actual=post('read_delivery',[username:TARGETS[1].username,purpose:'REGISTRATION_EMAIL'])
        boolean diagnosticMatches=new JsonSlurper().parseText(actual.body())==[diagnostic:'NATIVE_DELIVERY_READ_V3',read_stage:'DB_ACCEPTANCE',failure_kind:'SQL_OR_UNAVAILABLE',worker_state:'NOT_CLAIMED',smtp_health:'HEALTHY',read_purpose:'REGISTRATION_EMAIL',challenge_state:'UNOBSERVED',outbox_state:'UNOBSERVED',attempt_bucket:'UNOBSERVED']
        boolean privateValuesAbsent=!actual.body().contains('jdbc:')&&!actual.body().contains(TARGETS[1].email)&&!actual.body().contains(TARGETS[1].username)
        then:actual.statusCode()==503;diagnosticMatches;privateValuesAbsent
    }
    def 'scheduled worker read waits for genuine SMTP and accepted fence while unresolved target expires within original budget'(){
        given:startCohort();def first=enroll(TARGETS[0],'async-native')
        def issued=observed(TARGETS[0],first.flow){o,t->authority.issue(WRITER,new Issue(UUID.randomUUID(),first.enrollment,first.flow,Purpose.REGISTRATION_EMAIL,1),o,t)}
        assert issued.error()==null
        when:delivery.start() // Actual initial1s/fixed-delay2s scheduler; no manual tick.
        def actual=post('read_delivery',[username:TARGETS[0].username,purpose:'REGISTRATION_EMAIL'])
        def received=new JsonSlurper().parseText(actual.body())
        boolean receivedSchemaMatches=received.keySet()==['code','challenge_id'] as Set
        boolean validReceivedCode=received.code==~'[0-9]{6}'
        boolean sameChallenge=received.challenge_id==issued.challengeId().toString()
        then:actual.statusCode()==200;receivedSchemaMatches;validReceivedCode;sameChallenge
        database.transaction{it.fetchOne("select count(*) from verification_delivery_outbox where state='ACCEPTED'").get(0,Long)}==1L
        delivery.workerState(TARGETS[0].username,'REGISTRATION_EMAIL')==ProductionProviderAcceptanceController.WorkerState.ACCEPTED
        delivery.workerState(TARGETS[1].username,'REGISTRATION_EMAIL')==ProductionProviderAcceptanceController.WorkerState.NOT_CLAIMED
        when:def consumed=observed(TARGETS[0],first.flow){o,t->authority.consume(WRITER,new Consume(UUID.randomUUID(),first.enrollment,issued.challengeId(),first.flow,Purpose.REGISTRATION_EMAIL,1,received.code),o,t)}
        then:consumed.error()==null;count('verification_receipts')==1
        when:long before=System.nanoTime();def unresolved=post('read_delivery',[username:TARGETS[1].username,purpose:'REGISTRATION_EMAIL']);long elapsed=System.nanoTime()-before
        boolean pendingDiagnosticMatches=new JsonSlurper().parseText(unresolved.body())==[diagnostic:'NATIVE_DELIVERY_READ_V3',read_stage:'DB_ACCEPTANCE',failure_kind:'DEADLINE',worker_state:'NOT_CLAIMED',smtp_health:'HEALTHY',read_purpose:'REGISTRATION_EMAIL',challenge_state:'ENROLLMENT_MISSING',outbox_state:'NONE',attempt_bucket:'NONE']
        then:unresolved.statusCode()==503;pendingDiagnosticMatches
        elapsed<java.util.concurrent.TimeUnit.SECONDS.toNanos(6);count('verification_receipts')==1;count('sessions')==0
    }
    def observed(Map target,Flow flow,Closure action){def started=authority.admit(WRITER,flow);action.call(new Observation(flow,target.username,target.email,target.username,true,true,started.plusSeconds(600),started),started)}
    def enroll(Map target,String subject){
        def flow=new Flow(ISSUER,subject,'armoney-web','root-'+subject,'tab-'+subject,Base64.urlEncoder.withoutPadding().encodeToString(([3]*32) as byte[]))
        def result=observed(target,flow){o,t->authority.enroll(WRITER,new Enrollment(UUID.randomUUID(),flow,target.username,target.email),o,t)}
        assert result.error()==null
        [flow:flow,enrollment:result.enrollmentId()]
    }
    void verifyContacts(Map target,Map context){
        [Purpose.REGISTRATION_EMAIL,Purpose.REGISTRATION_PHONE].each{purpose->
            def issued=observed(target,context.flow){o,t->authority.issue(WRITER,new Issue(UUID.randomUUID(),context.enrollment,context.flow,purpose,1),o,t)}
            assert issued.error()==null
            delivery.tick()
            if(target.username==TARGETS[0].username&&purpose==Purpose.REGISTRATION_EMAIL){
                def other=post('read_delivery',[username:TARGETS[1].username,purpose:purpose.name()]);assert other.statusCode()==503
            }
            def response=post('read_delivery',[username:target.username,purpose:purpose.name()]);assert response.statusCode()==200
            def received=new JsonSlurper().parseText(response.body())
            boolean sameChallenge=received.challenge_id==issued.challengeId().toString();assert sameChallenge
            def consumed=observed(target,context.flow){o,t->authority.consume(WRITER,new Consume(UUID.randomUUID(),context.enrollment,issued.challengeId(),context.flow,purpose,1,received.code),o,t)}
            assert consumed.error()==null
        }
        def claimed=projections.claim(WRITER).orElseThrow();def command=claimed.command()
        assert authority.attach(WRITER,claimed,new P.Result(P.Outcome.ACK,new P.Ack(command.operationId(),command.identityId(),command.version(),command.phoneContactVersion(),command.verificationEpoch(),command.payloadHash())))
        observed(target,context.flow){o,t->authority.status(WRITER,context.enrollment,context.flow,o,t)}
    }
    def 'one fresh admitted controller and claim worker complete two exact scoped registrations without clearing first state'(){
        given:startCohort();int originalPort=controller.port();def first=enroll(TARGETS[0],'first-native')
        when:verifyContacts(TARGETS[0],first);Map retained=outcome(TARGETS[0])
        then:retained.registration_active;retained.projection_acknowledged;retained.bank_session_count==0
        count('verification_delivery_outbox')==2;sms.messages.size()==1
        when:scopes.first().requireFresh(new ProductionProviderAcceptanceController.Deadline())
        then:thrown(ProductionProviderAcceptanceController.Rejected) // Global guard remains strict; no restart bypass.
        when:def second=enroll(TARGETS[1],'second-native');verifyContacts(TARGETS[1],second)
        def finalFirst=outcome(TARGETS[0]);def finalSecond=outcome(TARGETS[1])
        then:controller.port()==originalPort;finalFirst==retained
        finalSecond.registration_active;finalSecond.projection_acknowledged;finalSecond.bank_session_count==0
        count('verification_enrollments')==2;count('verification_receipts')==4;count('verification_delivery_outbox')==4
        database.transaction{it.fetchOne("select count(*) from verification_delivery_outbox where state='ACCEPTED'").get(0,Long)}==4L
        sms.messages.size()==2
        count('sessions')==0;count('managed_banking_sessions')==0;count('login_notification_outbox')==0
    }
    def 'outsider enrollment or caller supplied owner cannot produce a cohort accepted capture or select another target'(){
        given:startCohort();def outsider=[username:'+971541234567',email:'outsider@example.test'];def context=enroll(outsider,'outside-native')
        def issued=observed(outsider,context.flow){o,t->authority.issue(WRITER,new Issue(UUID.randomUUID(),context.enrollment,context.flow,Purpose.REGISTRATION_EMAIL,1),o,t)}
        assert issued.error()==null
        when:delivery.tick()
        def response=post('read_delivery',[username:outsider.username,purpose:'REGISTRATION_EMAIL'])
        def owner=post('outcomes',[username:TARGETS[0].username,owner_id:UUID.randomUUID().toString()])
        then:response.statusCode()==400;owner.statusCode()==400
        database.transaction{it.fetchOne("select count(*) from verification_delivery_outbox where state='ACCEPTED'").get(0,Long)}==0L
        sms.messages.empty;!outcome(TARGETS[0]).registration_active;!outcome(TARGETS[1]).registration_active
        count('verification_receipts')==0;count('sessions')==0;count('managed_banking_sessions')==0
    }
    def 'dirty Auth startup is rejected after real historical registration instead of admitting retained unknown state'(){
        given:def auth=new AuthService(new PostgresAuthStore(database),new Argon2Passwords(),Clock.systemUTC(),{owner,phone->} as RegistrationProfiles)
        auth.register('historical@example.test','synthetic historical password 123','+971541234567')
        when:scopes.first().requireFresh(new ProductionProviderAcceptanceController.Deadline())
        then:thrown(ProductionProviderAcceptanceController.Rejected)
        count('identities')==1;count('sessions')==0;sms.messages.empty
    }
    def 'dirty registration SMS inbox still prevents initial worker construction without clearing it'(){
        given:def prior=new VerificationDeliveryTransport({recipient,subject,text,html->throw new AssertionError('SMS must not send email')} as VerificationDeliveryTransport.MailSender,sms.origin(),sms.sendKey,true)
        boolean accepted=prior.sendSms(UUID.randomUUID(),TARGETS[0].username,VerificationEmail.render('314159').text(),VerificationDeliveryTransport.SmsPurpose.REGISTRATION_PHONE)
        assert accepted
        when:new ProductionProviderAcceptanceDelivery(database,scopes,environment(),sms.origin())
        then:thrown(ProductionProviderAcceptanceController.Rejected);sms.messages.size()==1;count('verification_delivery_outbox')==0
        cleanup:prior?.close()
    }
    static class SmsPeer implements AutoCloseable {
        final String sendKey='s'*32,readKey='r'*32
        final HttpServer server;final List<Map> messages=new java.util.concurrent.CopyOnWriteArrayList<>();final Map<String,Map> keys=new java.util.concurrent.ConcurrentHashMap<>()
        SmsPeer(){server=HttpServer.create(new InetSocketAddress('127.0.0.1',0),0);server.createContext('/api/messages'){exchange->
            try{
                boolean post=exchange.requestMethod=='POST';String key=post?sendKey:readKey
                if(exchange.requestHeaders.getFirst('Authorization')!='Bearer '+key){exchange.sendResponseHeaders(401,-1);return}
                Object document;int status=200
                if(post){
                    def value=new JsonSlurper().parse(exchange.requestBody);String idempotency=exchange.requestHeaders.getFirst('Idempotency-Key');boolean replay=keys.containsKey(idempotency)
                    Map message=keys[idempotency]
                    if(message==null){message=[id:UUID.randomUUID().toString(),destination:value.destination,text:value.text,purpose:value.purpose,createdAt:System.currentTimeMillis()];keys[idempotency]=message;messages.add(message)}
                    document=[id:message.id,createdAt:message.createdAt,replay:replay];status=replay?200:201
                }else document=messages.findAll{it.purpose=='REGISTRATION_PHONE'}
                byte[] raw=JsonOutput.toJson(document).bytes;exchange.responseHeaders.set('Content-Type','application/json');exchange.sendResponseHeaders(status,raw.length);exchange.responseBody.write(raw)
            }finally{exchange.close()}
        };server.start()}
        URI origin(){URI.create('http://127.0.0.1:'+server.address.port)}
        void close(){server.stop(0)}
        String toString(){'SyntheticCohortSmsContractPeer[redacted]'}
    }
}
