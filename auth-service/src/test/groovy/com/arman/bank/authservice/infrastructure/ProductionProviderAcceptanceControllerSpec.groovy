package com.arman.bank.authservice.infrastructure

import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import java.net.http.*
import java.time.Duration
import java.util.concurrent.*
import java.util.concurrent.atomic.AtomicInteger
import spock.lang.Specification

class ProductionProviderAcceptanceControllerSpec extends Specification {
    def 'rate rejected read has no diagnostic before request admission'(){
        given:def limited=null
        when:
        for(int i=0;i<64;i++){def response=post('capabilities',[:]);if(response.statusCode()==429){limited=response;break}}
        def read=post('read_delivery',[username:USER,purpose:'REGISTRATION_EMAIL'])
        boolean noBodies=limited!=null&&limited.body()==''&&read.body()==''
        then:limited!=null;noBodies;read.statusCode()==429;calls.get()==0
    }
    def 'native read failure diagnostics are scoped authenticated closed and retain actual HTTP status'(){
        given:
        controller.close()
        def operations=new ProductionProviderAcceptanceController.Operations(){
            Map delivery(String p,ProductionProviderAcceptanceController.Deadline d){throw new AssertionError('observation overload required')}
            Map delivery(String p,ProductionProviderAcceptanceController.Deadline d,ProductionProviderAcceptanceController.ReadObservation observation){
                calls.incrementAndGet();observation.stage(ProductionProviderAcceptanceController.ReadStage.DB_ACCEPTANCE)
                throw new ProductionProviderAcceptanceController.ReadFailure(observation.fail(ProductionProviderAcceptanceController.ReadFailureKind.SQL_OR_UNAVAILABLE))
            }
            Map outcomes(ProductionProviderAcceptanceController.Deadline d){throw new IllegalStateException('PRIVATE_SQL_CANARY')}
            void removePolicy(ProductionProviderAcceptanceController.Deadline d){}
            void restorePolicy(ProductionProviderAcceptanceController.Deadline d){}
        }
        controller=new ProductionProviderAcceptanceController(KEY,USER,operations);controller.start('127.0.0.1',0)
        when:def denied=post('read_delivery',[username:USER,purpose:'REGISTRATION_EMAIL'],'wrong')
        def outsider=post('read_delivery',[username:'+971541234567',purpose:'REGISTRATION_EMAIL'])
        def invalid=post('read_delivery',[username:USER,purpose:'OTHER'])
        boolean noRejectedBodies=denied.body()==''&&outsider.body()==''&&invalid.body()==''
        then:denied.statusCode()==401;outsider.statusCode()==400;invalid.statusCode()==400;noRejectedBodies;calls.get()==0
        when:def actual=post('read_delivery',[username:USER,purpose:'REGISTRATION_EMAIL'])
        boolean diagnosticMatches=new JsonSlurper().parseText(actual.body())==[diagnostic:'NATIVE_DELIVERY_READ_V3',read_stage:'DB_ACCEPTANCE',failure_kind:'SQL_OR_UNAVAILABLE',worker_state:'NOT_CLAIMED',smtp_health:'HEALTHY',read_purpose:'REGISTRATION_EMAIL',challenge_state:'UNOBSERVED',outbox_state:'UNOBSERVED',attempt_bucket:'UNOBSERVED']
        then:actual.statusCode()==503;diagnosticMatches;calls.get()==1
        when:def other=post('outcomes',[username:USER])
        boolean noPrivateBody=other.body()==''&&!actual.body().contains('PRIVATE_SQL_CANARY')
        then:other.statusCode()==503;noPrivateBody
    }
    def 'native read timeout freezes same request stage before cancelling original four second future'(){
        given:controller.close();def cancelled=new CountDownLatch(1)
        controller=new ProductionProviderAcceptanceController(KEY,USER,new ProductionProviderAcceptanceController.Operations(){
            Map delivery(String p,ProductionProviderAcceptanceController.Deadline d){throw new AssertionError('observation overload required')}
            Map delivery(String p,ProductionProviderAcceptanceController.Deadline d,ProductionProviderAcceptanceController.ReadObservation o){
                o.stage(ProductionProviderAcceptanceController.ReadStage.FENCE)
                try{new CountDownLatch(1).await(10,TimeUnit.SECONDS);return [:]}
                catch(InterruptedException interrupted){cancelled.countDown();o.stage(ProductionProviderAcceptanceController.ReadStage.READY);Thread.currentThread().interrupt();throw interrupted}
            }
            Map outcomes(ProductionProviderAcceptanceController.Deadline d){[:]}
            void removePolicy(ProductionProviderAcceptanceController.Deadline d){}
            void restorePolicy(ProductionProviderAcceptanceController.Deadline d){}
        });controller.start('127.0.0.1',0)
        when:long before=System.nanoTime();def actual=post('read_delivery',[username:USER,purpose:'REGISTRATION_PHONE']);long elapsed=System.nanoTime()-before
        boolean diagnosticMatches=new JsonSlurper().parseText(actual.body())==[diagnostic:'NATIVE_DELIVERY_READ_V3',read_stage:'FENCE',failure_kind:'DEADLINE',worker_state:'NOT_CLAIMED',smtp_health:'HEALTHY',read_purpose:'REGISTRATION_PHONE',challenge_state:'UNOBSERVED',outbox_state:'UNOBSERVED',attempt_bucket:'UNOBSERVED']
        then:actual.statusCode()==503;diagnosticMatches
        elapsed<TimeUnit.SECONDS.toNanos(6);cancelled.await(1,TimeUnit.SECONDS)
    }
    def 'historical namespace authenticates before bind and returns only six closed counts'(){
        given:
        controller.close()
        def disabled=[delivery:{p,d->throw new ProductionProviderAcceptanceController.Rejected(503)},outcomes:{d->throw new ProductionProviderAcceptanceController.Rejected(503)},removePolicy:{d->},restorePolicy:{d->}] as ProductionProviderAcceptanceController.Operations
        controller=new ProductionProviderAcceptanceController(KEY,USER,disabled)
        def counts=[candidate_count:2,intent_count:1,pending_count:1,sent_count:0,excluded_count:0,session_count:1]
        def open=new java.util.concurrent.atomic.AtomicBoolean(true)
        int touched=0
        controller.enableHistoricalEvidence([
            bind:{context,deadline->touched++;[state:'bound']},observe:{context,deadline->touched++;[candidate:false]},snapshot:{deadline->touched++;counts}
        ] as ProductionProviderAcceptanceController.HistoricalOperations,{open.get()} as java.util.function.BooleanSupplier)
        controller.start('127.0.0.1',0)
        def request={String operation,Object body,String key->
            client.send(HttpRequest.newBuilder(URI.create('http://127.0.0.1:'+controller.port()+'/fixture/historical-login-notice/v1/'+operation))
                .header('Content-Type','application/json').header(ProductionProviderAcceptanceController.HEADER,key)
                .POST(HttpRequest.BodyPublishers.ofString(JsonOutput.toJson(body))).build(),HttpResponse.BodyHandlers.ofString())
        }
        when:def denied=request('bind',[issuer:'https://fixture.test',client_id:'armoney-web',subject:UUID.randomUUID().toString()],'wrong')
        then:denied.statusCode()!=200;touched==0
        when:def actual=request('outcomes',[:],KEY)
        then:actual.statusCode()==200;new JsonSlurper().parseText(actual.body())==counts
        when:counts=counts+[recovery_locator:'must never escape'];def unsafe=request('outcomes',[:],KEY)
        then:unsafe.statusCode()==503;!unsafe.body().contains('must never escape')
        when:def unknown=request('observe-token',[issuer:'https://fixture.test',client_id:'armoney-web',subject:'private',sid:'session',jti:'token',extra:true],KEY)
        then:unknown.statusCode()==400
        when:int before=touched;open.set(false);def expired=request('outcomes',[:],KEY)
        then:expired.statusCode()==503;touched==before
    }
    static final String KEY='synthetic-private-production-controller-key'
    static final String USER='+971501234567'
    ProductionProviderAcceptanceController controller
    HttpClient client
    AtomicInteger calls=new AtomicInteger()
    Closure outcome={ deadline -> [registration_active:false,projection_acknowledged:false,bank_session_count:0,confirmed_event_ids:[]] }
    def setup(){
        controller=new ProductionProviderAcceptanceController(KEY,USER,new ProductionProviderAcceptanceController.Operations(){
            Map delivery(String purpose,ProductionProviderAcceptanceController.Deadline deadline){calls.incrementAndGet();throw new ProductionProviderAcceptanceController.Rejected(503)}
            Map outcomes(ProductionProviderAcceptanceController.Deadline deadline){calls.incrementAndGet();outcome.call(deadline)}
            void removePolicy(ProductionProviderAcceptanceController.Deadline deadline){calls.incrementAndGet()}
            void restorePolicy(ProductionProviderAcceptanceController.Deadline deadline){calls.incrementAndGet()}
        })
        controller.start('127.0.0.1',0)
        client=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(1)).followRedirects(HttpClient.Redirect.NEVER).build()
    }
    def cleanup(){controller?.close();client?.close()}
    def post(String operation,Object body,String key=KEY,boolean duplicateKey=false){
        String json=body instanceof String?body:JsonOutput.toJson(body)
        def builder=HttpRequest.newBuilder(URI.create('http://127.0.0.1:'+controller.port()+ProductionProviderAcceptanceController.PREFIX+operation))
            .timeout(Duration.ofSeconds(6)).header('Content-Type','application/json')
        if(key!=null)builder.header(ProductionProviderAcceptanceController.HEADER,key)
        if(duplicateKey)builder.header(ProductionProviderAcceptanceController.HEADER,KEY)
        client.send(builder.POST(HttpRequest.BodyPublishers.ofString(json)).build(),HttpResponse.BodyHandlers.ofString())
    }
    def 'authentication precedes malformed body and operation work'(){
        when:def response=post('outcomes','invalid json',key,duplicate)
        then:response.statusCode()==401;response.body()=='';calls.get()==0
        where:
        key << [null,'wrong-synthetic-key',KEY]
        duplicate << [false,false,true]
    }
    def 'capabilities exactly declares five supported operations without making authority calls'(){
        when:def response=post('capabilities',[:])
        then:
        response.statusCode()==200
        new JsonSlurper().parseText(response.body())==[version:2,production_provider_only:true,operations:['capabilities','outcomes','read_delivery','remove_policy','restore_policy']]
        response.headers().firstValue('Cache-Control').orElse('')=='no-store'
        calls.get()==0
    }
    def 'exact schema rejects malformed duplicate trailing foreign owner and invalid purpose'(){
        when:def response=post(operation,body)
        then:response.statusCode()==400;response.body()=='';calls.get()==0
        where:
        operation | body
        'capabilities' | '{"extra":true}'
        'capabilities' | '{} {}'
        'capabilities' | '[]'
        'outcomes' | '{"username":"+971501234567","username":"+971501234567"}'
        'outcomes' | '{"username":null}'
        'outcomes' | '{"username":"+971521234567"}'
        'read_delivery' | '{"username":"+971501234567","purpose":"LEGACY_MIGRATION_PHONE"}'
        'remove_policy' | '{"url":"https://caller.invalid"}'
        'restore_policy' | '{"enabled":true}'
    }
    def 'policy responses match driver lowercase closed schema'(){
        expect:
        new JsonSlurper().parseText(post('remove_policy',[:]).body())==[state:'disabled']
        new JsonSlurper().parseText(post('restore_policy',[:]).body())==[state:'restored']
        calls.get()==2
    }
    def 'version two outcomes returns complete sorted event inventory including zero and sixteen'(){
        given:
        def ids=(1..16).collect{String.format('00000000-0000-4000-8000-%012d',it)}
        outcome={ deadline -> [registration_active:true,projection_acknowledged:true,bank_session_count:2,confirmed_event_ids:ids.reverse()] }
        when:def response=post('outcomes',[username:USER])
        then:
        response.statusCode()==200
        new JsonSlurper().parseText(response.body())==[registration_active:true,projection_acknowledged:true,bank_session_count:2,confirmed_event_ids:ids.sort(false)]
        when:
        outcome={ deadline -> [registration_active:false,projection_acknowledged:false,bank_session_count:0,confirmed_event_ids:[]] }
        def empty=post('outcomes',[username:USER])
        then:new JsonSlurper().parseText(empty.body()).confirmed_event_ids==[]
    }
    def 'version two inventory rejects duplicate malformed noncanonical nonstring and overflow events'(){
        given:outcome={ deadline -> [registration_active:true,projection_acknowledged:true,bank_session_count:0,confirmed_event_ids:events] }
        when:def response=post('outcomes',[username:USER])
        then:response.statusCode()==503;response.body()==''
        where:
        events << [null,'not-an-array',[null],[42],['not-a-uuid'],['1-1-1-1-1'],['AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA'],
            ['00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000001'],
            (1..17).collect{String.format('00000000-0000-4000-8000-%012d',it)}]
    }
    def 'version one singular event response is rejected instead of silently adapted'(){
        given:outcome={ deadline -> [registration_active:false,projection_acknowledged:false,bank_session_count:0,confirmed_event_id:null] }
        when:def response=post('outcomes',[username:USER])
        then:response.statusCode()==503;response.body()==''
    }
    def 'operation deadline cancels blocked work and never emits stale success'(){
        given:
        def interrupted=new CountDownLatch(1)
        outcome={ deadline -> try{new CountDownLatch(1).await(10,TimeUnit.SECONDS);[:]}catch(InterruptedException cancelled){interrupted.countDown();Thread.currentThread().interrupt();throw new ProductionProviderAcceptanceController.Rejected(503)} }
        long started=System.nanoTime()
        when:def response=post('outcomes',[username:USER])
        then:
        response.statusCode()==503;response.body()==''
        TimeUnit.NANOSECONDS.toMillis(System.nanoTime()-started)<5500
        interrupted.await(1,TimeUnit.SECONDS)
    }
    def 'startup refuses unowned environment before allocating resources'(){
        when:ProductionProviderAcceptanceMain.validate([:])
        then:thrown(ProductionProviderAcceptanceController.Rejected)
    }
    def 'standalone SMTP helper captures an actually accepted TLS message without authority fixture classes'(){
        given:
        def mail=new EmailConfiguration([LOGIN_NOTIFICATIONS_ENABLED:'true',MAILTRAP_SMTP_USERNAME:'synthetic-local-smtp-user',
            MAILTRAP_SMTP_PASSWORD:'synthetic-local-smtp-password',MAILTRAP_FROM_EMAIL:'sender@example.test'])
        def smtp=new ProductionProviderAcceptanceTransport.LocalSmtp(mail.smtpUsername,mail.smtpPassword)
        smtp.recipient('recipient@example.test')
        def sender=new MailtrapSmtp(mail,'localhost',smtp.port(),smtp.clientTls.socketFactory,3000)
        def message=VerificationEmail.render('314159')
        when:
        def result=sender.send('recipient@example.test',message.subject(),message.text(),message.html())
        then:
        result==com.arman.bank.authservice.application.NotificationDelivery.Result.ACCEPTED
        smtp.code('recipient@example.test')=='314159'
        cleanup:smtp?.close()
    }
    def 'optional login notice namespace preserves baseline capabilities and rejects caller scopes'(){
        given:
        controller.close()
        controller=new ProductionProviderAcceptanceController(KEY,USER,new ProductionProviderAcceptanceController.Operations(){
            Map delivery(String p,ProductionProviderAcceptanceController.Deadline d){throw new ProductionProviderAcceptanceController.Rejected(503)}
            Map outcomes(ProductionProviderAcceptanceController.Deadline d){throw new ProductionProviderAcceptanceController.Rejected(503)}
            Map notices(ProductionProviderAcceptanceController.Deadline d){calls.incrementAndGet();[intent_count:1,sent_count:1,pending_count:0,trusted_event_count:1]}
            void removePolicy(ProductionProviderAcceptanceController.Deadline d){}
            void restorePolicy(ProductionProviderAcceptanceController.Deadline d){}
        })
        controller.enableLoginNoticeEvidence();controller.start('127.0.0.1',0)
        def notice={Map body,String key ->
            def builder=HttpRequest.newBuilder(URI.create('http://127.0.0.1:'+controller.port()+ProductionProviderAcceptanceController.NOTICE_PATH))
                .timeout(Duration.ofSeconds(5)).header('Content-Type','application/json')
            if(key!=null)builder.header(ProductionProviderAcceptanceController.HEADER,key)
            client.send(builder.POST(HttpRequest.BodyPublishers.ofString(JsonOutput.toJson(body))).build(),HttpResponse.BodyHandlers.ofString())
        }
        expect:
        new JsonSlurper().parseText(post('capabilities',[:]).body()).operations==['capabilities','outcomes','read_delivery','remove_policy','restore_policy']
        notice([username:USER],null).statusCode()==401
        notice([username:USER,owner_id:UUID.randomUUID().toString()],KEY).statusCode()==400
        calls.get()==0
        when:def result=notice([username:USER],KEY)
        then:result.statusCode()==200
        new JsonSlurper().parseText(result.body())==[intent_count:1,sent_count:1,pending_count:0,trusted_event_count:1]
        calls.get()==1
    }
    def 'login notice namespace stays absent by default'(){
        when:
        def request=HttpRequest.newBuilder(URI.create('http://127.0.0.1:'+controller.port()+ProductionProviderAcceptanceController.NOTICE_PATH))
            .header('Content-Type','application/json').header(ProductionProviderAcceptanceController.HEADER,KEY)
            .POST(HttpRequest.BodyPublishers.ofString(JsonOutput.toJson([username:USER]))).build()
        def response=client.send(request,HttpResponse.BodyHandlers.ofString())
        then:response.statusCode()==404;calls.get()==0
    }
    def 'immutable declared native targets route readouts without last target authority or outsider fallback'(){
        given:controller.close();def firstCalls=new AtomicInteger();def secondCalls=new AtomicInteger()
        def operations={AtomicInteger counter->[delivery:{p,d->counter.incrementAndGet();throw new ProductionProviderAcceptanceController.Rejected(503)},
            outcomes:{d->counter.incrementAndGet();[registration_active:false,projection_acknowledged:false,bank_session_count:0,confirmed_event_ids:[]]},
            removePolicy:{d->},restorePolicy:{d->}] as ProductionProviderAcceptanceController.Operations}
        def first=operations(firstCalls);def second=operations(secondCalls)
        def declaration=[(USER):first,('+971521234567'):second]
        controller=new ProductionProviderAcceptanceController(KEY,USER,first,declaration);declaration.clear();controller.start('127.0.0.1',0)
        when:def one=post('outcomes',[username:USER]);def two=post('outcomes',[username:'+971521234567']);def again=post('outcomes',[username:USER])
        then:one.statusCode()==200;two.statusCode()==200;again.statusCode()==200
        firstCalls.get()==2;secondCalls.get()==1
        when:
        def executor=Executors.newFixedThreadPool(2)
        def simultaneous=[USER,'+971521234567'].collect{phone->executor.submit({post('outcomes',[username:phone]).statusCode()} as Callable<Integer>)}
        def statuses=simultaneous.collect{it.get(5,TimeUnit.SECONDS)}
        then:statuses==[200,200];firstCalls.get()==3;secondCalls.get()==2
        when:def outsider=post('outcomes',[username:'+971531234567']);def wrong=post('read_delivery',[username:'+971521234567',purpose:'LEGACY_MIGRATION_PHONE'])
        def suppliedOwner=post('outcomes',[username:'+971521234567',owner_id:UUID.randomUUID().toString()])
        then:outsider.statusCode()==400;wrong.statusCode()==400;suppliedOwner.statusCode()==400
        firstCalls.get()==3;secondCalls.get()==2
        cleanup:executor?.shutdownNow();executor?.awaitTermination(3,TimeUnit.SECONDS)
    }

}
