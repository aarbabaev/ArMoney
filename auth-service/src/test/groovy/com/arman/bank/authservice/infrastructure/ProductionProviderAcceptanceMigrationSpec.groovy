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

    /** A real pool whose wrapper stays alive AFTER ThreadPoolExecutor signals TERMINATED. */
    static class PostTerminationThread implements AutoCloseable {
        final java.util.concurrent.CountDownLatch terminated=new java.util.concurrent.CountDownLatch(1)
        final java.util.concurrent.CountDownLatch release=new java.util.concurrent.CountDownLatch(1)
        final java.util.concurrent.atomic.AtomicReference<Thread> physical=new java.util.concurrent.atomic.AtomicReference<>()
        final java.util.concurrent.ScheduledThreadPoolExecutor pool
        PostTerminationThread(){
            pool=new java.util.concurrent.ScheduledThreadPoolExecutor(1,{Runnable command->
                def thread=new Thread({->command.run();Thread.interrupted();terminated.countDown();release.await(10,java.util.concurrent.TimeUnit.SECONDS)} as Runnable,'fixture-post-termination-worker')
                thread.daemon=true;physical.set(thread);thread
            } as java.util.concurrent.ThreadFactory)
            pool.submit({->} as Runnable).get(1,java.util.concurrent.TimeUnit.SECONDS)
        }
        void close(){pool.shutdownNow();if(!pool.awaitTermination(1,java.util.concurrent.TimeUnit.SECONDS))throw new IllegalStateException('Owned pool termination failed')}
        void finish(){release.countDown();pool.shutdownNow();physical.get()?.join(1000);assert !physical.get().alive}
    }
    def 'closed acknowledgement waits for actual worker thread exit after real executor termination'(){
        given:def worker=new PostTerminationThread();def executor=java.util.concurrent.Executors.newSingleThreadExecutor()
        def deadline=new ProductionProviderAcceptanceController.Deadline()
        when:def stopped=executor.submit({->ProductionProviderAcceptanceMigration.closeAndAwait(worker,{worker.physical.get()},deadline);true} as java.util.concurrent.Callable<Boolean>)
        assert worker.terminated.await(1,java.util.concurrent.TimeUnit.SECONDS)
        then:worker.pool.terminated;worker.physical.get().alive;!stopped.done
        when:worker.release.countDown()
        then:stopped.get(2,java.util.concurrent.TimeUnit.SECONDS);!worker.physical.get().alive
        cleanup:worker?.finish();executor?.shutdownNow();executor?.awaitTermination(2,java.util.concurrent.TimeUnit.SECONDS)
    }
    def 'original four second close deadline rejects a still alive post termination worker without invented acknowledgement'(){
        given:def worker=new PostTerminationThread();def deadline=new ProductionProviderAcceptanceController.Deadline()
        when:ProductionProviderAcceptanceMigration.closeAndAwait(worker,{worker.physical.get()},deadline)
        then:def rejected=thrown(ProductionProviderAcceptanceController.Rejected);rejected.status==503
        worker.pool.terminated;worker.physical.get().alive
        cleanup:worker?.finish()
    }
    def 'interruption during bounded physical join preserves interruption and cannot acknowledge closed'(){
        given:def worker=new PostTerminationThread();def executor=java.util.concurrent.Executors.newSingleThreadExecutor()
        def caller=new java.util.concurrent.atomic.AtomicReference<Thread>();def interrupted=new java.util.concurrent.atomic.AtomicBoolean()
        when:def stopped=executor.submit({->
            caller.set(Thread.currentThread())
            try{ProductionProviderAcceptanceMigration.closeAndAwait(worker,{worker.physical.get()},new ProductionProviderAcceptanceController.Deadline());return 200}
            catch(ProductionProviderAcceptanceController.Rejected rejection){interrupted.set(Thread.currentThread().isInterrupted());return rejection.status}
        } as java.util.concurrent.Callable<Integer>)
        assert worker.terminated.await(1,java.util.concurrent.TimeUnit.SECONDS);caller.get().interrupt()
        then:stopped.get(2,java.util.concurrent.TimeUnit.SECONDS)==503;interrupted.get();worker.physical.get().alive
        cleanup:worker?.finish();executor?.shutdownNow();executor?.awaitTermination(2,java.util.concurrent.TimeUnit.SECONDS)
    }

}