package com.arman.bank.authservice.infrastructure

import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import spock.lang.Specification
import java.net.http.*
import java.time.Duration
import java.util.concurrent.atomic.AtomicInteger

/** Private controller contract only; no synthetic port claims real migration or delivered OTP evidence. */
class ProductionProviderAcceptanceMigrationSpec extends Specification {
    static final String KEY='synthetic-migration-controller-key-32'
    static final String PHONE='+971501234567'
    ProductionProviderAcceptanceController controller
    HttpClient client=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(1)).build()
    AtomicInteger calls=new AtomicInteger()
    Map failureFacts
    def setup(){
        controller=new ProductionProviderAcceptanceController(KEY,PHONE,new ProductionProviderAcceptanceController.MigrationOperations(){
            Map delivery(String p,UUID issue,ProductionProviderAcceptanceController.Deadline d){calls.incrementAndGet();throw new ProductionProviderAcceptanceController.Rejected(503)}
            Map journal(ProductionProviderAcceptanceController.Deadline d){calls.incrementAndGet();throw new ProductionProviderAcceptanceController.Rejected(503)}
            void closeDelivery(){calls.incrementAndGet()}
            Map deliveryDiagnostic(){failureFacts}
        })
        controller.start('127.0.0.1',0)
    }
    def cleanup(){controller?.close();client.close()}
    def post(String path,Map body=[:],String key=KEY){
        def request=HttpRequest.newBuilder(URI.create('http://127.0.0.1:'+controller.port()+ProductionProviderAcceptanceController.PREFIX+path))
            .timeout(Duration.ofSeconds(6)).header('Content-Type','application/json')
        if(key!=null)request.header(ProductionProviderAcceptanceController.HEADER,key)
        client.send(request.POST(HttpRequest.BodyPublishers.ofString(JsonOutput.toJson(body))).build(),HttpResponse.BodyHandlers.ofString())
    }
    def 'migration capabilities are explicit and do not weaken registration purpose parsing'(){
        when:def result=post('capabilities')
        then:result.statusCode()==200
        new JsonSlurper().parseText(result.body())==[version:3,production_provider_only:true,operations:['capabilities','bind_migration_context','migration_read_delivery','migration_journal','close_migration_delivery']]
        post('read_delivery',[username:PHONE,purpose:'REGISTRATION_EMAIL']).statusCode()==404
        calls.get()==0
    }
    def 'journal capture cannot accept caller owner or profile and requires authentication before work'(){
        expect:
        post('migration_journal',[owner_id:UUID.randomUUID().toString()]).statusCode()==400
        post('migration_journal',[:],null).statusCode()==401
        calls.get()==0
    }
    def 'wrong delivery purpose and invalid issue fail before capture work'(){
        expect:
        post('migration_read_delivery',[username:PHONE,purpose:'REGISTRATION_EMAIL',issue_command_id:UUID.randomUUID().toString()]).statusCode()==400
        post('migration_read_delivery',[username:PHONE,purpose:'LEGACY_MIGRATION_PHONE',issue_command_id:'invalid']).statusCode() in [400,503]
        calls.get()==0
    }
    def 'only fixed authenticated close operation acknowledges worker closure'(){
        expect:
        post('close_migration_delivery',[force:true]).statusCode()==400
        calls.get()==0
        when:def result=post('close_migration_delivery')
        then:result.statusCode()==200
        new JsonSlurper().parseText(result.body())==[state:'closed']
        calls.get()==1
    }
    def 'bind context has bounded closed schema and rejects authority credentials before work'(){
        expect:
        post('bind_migration_context',[owner_id:UUID.randomUUID().toString(),profile_id:UUID.randomUUID().toString(),email:'historical@example.test',phone:PHONE,password:'forbidden']).statusCode()==400
        post('bind_migration_context',[owner_id:UUID.randomUUID().toString(),profile_id:UUID.randomUUID().toString(),email:'historical@example.test',phone:PHONE],null).statusCode()==401
        post('bind_migration_context',[owner_id:1,profile_id:UUID.randomUUID().toString(),email:'historical@example.test',phone:PHONE]).statusCode()==400
        calls.get()==0
    }
    def 'only an authenticated exact migration delivery failure returns bounded closed diagnostic facts'(){
        given:
        failureFacts=new LinkedHashMap(ProductionProviderAcceptanceMigration.emptyDiagnostic(ProductionProviderAcceptanceMigration.DeliveryPhase.CLAIM))
        failureFacts.reason='CLAIM_FAILED';failureFacts.claim_count=64
        when:def response=post('migration_read_delivery',[username:PHONE,purpose:'LEGACY_MIGRATION_EMAIL',issue_command_id:UUID.randomUUID().toString()])
        then:response.statusCode()==503
        response.headers().firstValue('Content-Type').orElse('').startsWith('application/json')
        new JsonSlurper().parseText(response.body())==failureFacts
        when:def unauthenticated=post('migration_read_delivery',[username:PHONE,purpose:'LEGACY_MIGRATION_EMAIL',issue_command_id:UUID.randomUUID().toString()],null)
        then:unauthenticated.statusCode()==401;unauthenticated.body().empty
        when:def unrelated=post('migration_journal')
        then:unrelated.statusCode()==503;unrelated.body().empty
    }
    def 'unknown diagnostic fields enums and noninteger out of bounds counts stay opaque'(){
        given:
        failureFacts=new LinkedHashMap(ProductionProviderAcceptanceMigration.emptyDiagnostic(ProductionProviderAcceptanceMigration.DeliveryPhase.CLAIM))
        failureFacts.putAll(mutation)
        when:def response=post('migration_read_delivery',[username:PHONE,purpose:'LEGACY_MIGRATION_EMAIL',issue_command_id:UUID.randomUUID().toString()])
        then:response.statusCode()==503;response.body().empty
        where:mutation << [[diagnostic:'PRIVATE_SENTINEL'],[phase:'PRIVATE_SENTINEL'],[reason:'PRIVATE_SENTINEL'],[outbox_state:'PRIVATE_SENTINEL'],
            [claim_count:true],[validated_count:-1],[send_count:65],[capture_count:null],[extra:'PRIVATE_SENTINEL']]
    }

}