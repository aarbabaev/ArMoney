package com.arman.bank.authservice.infrastructure

import spock.lang.Specification
import java.util.concurrent.*
import static com.arman.bank.authservice.infrastructure.ProductionProviderAcceptanceController.*

class ProductionProviderAcceptanceDeliveryReadSpec extends Specification {
    def 'full closed V3 scalar envelope remains below unchanged 512 byte bound'(){
        given:def observation=new ReadObservation('REGISTRATION_PHONE');observation.stage(ReadStage.DB_ACCEPTANCE)
        observation.database(new DbFacts(ChallengeState.ENROLLMENT_MISSING,OutboxState.RETRY_WAIT,AttemptBucket.UNOBSERVED))
        observation.facts({->new ReadFacts(WorkerState.TRANSPORT_REJECTED,SmtpHealth.FAILED_BEFORE_ACK)} as java.util.function.Supplier)
        when:def body=observation.fail(ReadFailureKind.SQL_OR_UNAVAILABLE).body()
        int size=groovy.json.JsonOutput.toJson(body).getBytes(java.nio.charset.StandardCharsets.UTF_8).length
        then:body.size()==9;size<=512
    }
    def 'positive delivery SQL and parameters remain byte identical to pre diagnostic source'(){
        given:def path=java.nio.file.Path.of('src/test/java/com/arman/bank/authservice/infrastructure/ProductionProviderAcceptanceEvidence.java')
        if(!java.nio.file.Files.exists(path))path=java.nio.file.Path.of('auth-service').resolve(path)
        def source=java.nio.file.Files.readString(path)
        def matcher=source=~/(?s)var rows=sql.fetch\("""(.*?)""",purpose,e.get\("id",UUID.class\),purpose\);/
        boolean unique=matcher.find();String text=unique?matcher.group(0):'';boolean noOther=unique&&!matcher.find()
        String hash=java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance('SHA-256').digest(text.getBytes(java.nio.charset.StandardCharsets.UTF_8)))
        expect:unique;noOther;hash=='5bc0e792f3e0cc98f6afb7cd63f14385d67fae71d028932b8299eaf093013976'
    }
    def 'explicit validated purpose is mandatory and first failure retains only original cached DB facts'(){
        when:new ReadObservation('OTHER')
        then:thrown(Rejected)
        when:def observation=new ReadObservation('REGISTRATION_PHONE')
        observation.database(new DbFacts(ChallengeState.PENDING_DELIVERY,OutboxState.LEASED,AttemptBucket.NONZERO))
        def frozen=observation.fail(ReadFailureKind.DEADLINE)
        observation.database(new DbFacts(ChallengeState.OPEN,OutboxState.ACCEPTED,AttemptBucket.NONZERO))
        then:frozen.purpose()=='REGISTRATION_PHONE';frozen.database().challenge()==ChallengeState.PENDING_DELIVERY;frozen.database().outbox()==OutboxState.LEASED
    }
    def 'bounded projection parser returns only closed facts or UNKNOWN for ambiguity and foreign data'(){
        when:def facts=ProductionProviderAcceptanceEvidence.databaseFacts(raw)
        then:facts.challenge()==challenge;facts.outbox()==outbox;facts.attempts()==attempts
        where:
        raw | challenge | outbox | attempts
        '[]' | ChallengeState.NONE | OutboxState.NONE | AttemptBucket.NONE
        '[{"challenge_state":"PENDING_DELIVERY","outbox_state":"PENDING","attempts":0}]' | ChallengeState.PENDING_DELIVERY | OutboxState.PENDING | AttemptBucket.ZERO
        '[{"challenge_state":"PENDING_DELIVERY","outbox_state":"LEASED","attempts":1}]' | ChallengeState.PENDING_DELIVERY | OutboxState.LEASED | AttemptBucket.NONZERO
        '[{"challenge_state":"PENDING_DELIVERY","outbox_state":"RETRY_WAIT","attempts":1}]' | ChallengeState.PENDING_DELIVERY | OutboxState.RETRY_WAIT | AttemptBucket.NONZERO
        '[{"challenge_state":"OPEN","outbox_state":"ACCEPTED","attempts":1}]' | ChallengeState.OPEN | OutboxState.ACCEPTED | AttemptBucket.NONZERO
        '[{"challenge_state":"EXPIRED","outbox_state":"EXPIRED","attempts":1}]' | ChallengeState.EXPIRED | OutboxState.EXPIRED | AttemptBucket.NONZERO
        '[{"challenge_state":"LOCKED","outbox_state":"ACCEPTED","attempts":1}]' | ChallengeState.LOCKED | OutboxState.ACCEPTED | AttemptBucket.NONZERO
        '[{"challenge_state":"OPEN","outbox_state":null,"attempts":null}]' | ChallengeState.OPEN | OutboxState.NONE | AttemptBucket.NONE
        '[{},{}]' | ChallengeState.UNKNOWN | OutboxState.UNKNOWN | AttemptBucket.UNKNOWN
        '[{"challenge_state":"PRIVATE_CANARY","outbox_state":"PENDING","attempts":0}]' | ChallengeState.UNKNOWN | OutboxState.UNKNOWN | AttemptBucket.UNKNOWN
        '[{"challenge_state":"OPEN","outbox_state":"ACCEPTED","attempts":true}]' | ChallengeState.UNKNOWN | OutboxState.UNKNOWN | AttemptBucket.UNKNOWN
        '[{"challenge_state":"OPEN","outbox_state":"ACCEPTED","attempts":4}]' | ChallengeState.UNKNOWN | OutboxState.UNKNOWN | AttemptBucket.UNKNOWN
    }
    def 'cached facts cannot cross target purpose delivery or replaced fence and freeze global SMTP health independently'(){
        given:def cache=new ProductionProviderAcceptanceDelivery.WorkerObservations(['sender','recipient'] as Set)
        def oldId=UUID.randomUUID();def newId=UUID.randomUUID();def oldFence=UUID.randomUUID();def newFence=UUID.randomUUID()
        cache.claimed('sender',oldId,oldFence,'REGISTRATION_EMAIL');cache.state('sender',oldId,oldFence,WorkerState.ACCEPTED)
        cache.claimed('recipient',oldId,oldFence,'REGISTRATION_EMAIL');cache.claimed('recipient',newId,newFence,'REGISTRATION_PHONE')
        when:cache.state('recipient',oldId,oldFence,WorkerState.ACCEPTED);cache.state('recipient',newId,oldFence,WorkerState.TRANSPORT_ACK)
        cache.claimed('outsider',oldId,oldFence,'REGISTRATION_PHONE')
        then:cache.get('sender','REGISTRATION_EMAIL')==WorkerState.ACCEPTED
        cache.get('recipient','REGISTRATION_PHONE')==WorkerState.CLAIMED
        cache.get('recipient','REGISTRATION_EMAIL')==WorkerState.NOT_CLAIMED
        cache.get('outsider','REGISTRATION_PHONE')==WorkerState.NOT_CLAIMED
        when:def observation=new ReadObservation('REGISTRATION_PHONE');observation.facts({->new ReadFacts(cache.get('recipient','REGISTRATION_PHONE'),SmtpHealth.FAILED_AFTER_ACK)} as java.util.function.Supplier)
        def frozen=observation.fail(ReadFailureKind.DEADLINE);cache.state('recipient',newId,newFence,WorkerState.ACCEPTED)
        then:frozen.facts().worker()==WorkerState.CLAIMED;frozen.facts().smtp()==SmtpHealth.FAILED_AFTER_ACK
    }
    def 'two interleaved reads cannot attribute sender readiness to recipient failure'(){
        given:def sender=new ReadObservation('REGISTRATION_EMAIL');def recipient=new ReadObservation('REGISTRATION_EMAIL')
        def pool=Executors.newFixedThreadPool(2);def ready=new CountDownLatch(1)
        when:def first=pool.submit({->sender.stage(ReadStage.READY);ready.countDown();sender.fail(ReadFailureKind.OTHER)} as Callable)
        def second=pool.submit({->assert ready.await(1,TimeUnit.SECONDS);recipient.stage(ReadStage.CAPTURE);recipient.fail(ReadFailureKind.DEADLINE)} as Callable)
        then:first.get(2,TimeUnit.SECONDS).body()==[diagnostic:'NATIVE_DELIVERY_READ_V3',read_stage:'READY',failure_kind:'OTHER',worker_state:'NOT_CLAIMED',smtp_health:'HEALTHY',read_purpose:'REGISTRATION_EMAIL',challenge_state:'UNOBSERVED',outbox_state:'UNOBSERVED',attempt_bucket:'UNOBSERVED']
        second.get(2,TimeUnit.SECONDS).body()==[diagnostic:'NATIVE_DELIVERY_READ_V3',read_stage:'CAPTURE',failure_kind:'DEADLINE',worker_state:'NOT_CLAIMED',smtp_health:'HEALTHY',read_purpose:'REGISTRATION_EMAIL',challenge_state:'UNOBSERVED',outbox_state:'UNOBSERVED',attempt_bucket:'UNOBSERVED']
        cleanup:pool?.shutdownNow();pool?.awaitTermination(2,TimeUnit.SECONDS)
    }
    def 'first failing snapshot is immutable after cancellation or later worker progress'(){
        given:def observation=new ReadObservation('REGISTRATION_EMAIL');observation.stage(ReadStage.FENCE)
        when:def frozen=observation.fail(ReadFailureKind.DEADLINE)
        observation.stage(ReadStage.READY);def repeated=observation.fail(ReadFailureKind.SQL_OR_UNAVAILABLE)
        then:frozen.is(repeated);frozen.stage()==ReadStage.FENCE;frozen.kind()==ReadFailureKind.DEADLINE
        when:frozen.body().put('private','CANARY')
        then:thrown(UnsupportedOperationException)
    }
    def 'typed failure retains only closed scalars and no exception payload'(){
        given:def observation=new ReadObservation('REGISTRATION_EMAIL');observation.stage(stage)
        when:def failure=new ReadFailure(observation.fail(kind))
        then:failure.message=='native_delivery_read_unavailable';failure.cause==null
        failure.snapshot.body().keySet()==['diagnostic','read_stage','failure_kind','worker_state','smtp_health','read_purpose','challenge_state','outbox_state','attempt_bucket'] as Set
        failure.snapshot.body().values().every{it instanceof String}
        where:
        stage << ReadStage.values().toList()
        kind << [ReadFailureKind.DEADLINE,ReadFailureKind.SQL_OR_UNAVAILABLE,ReadFailureKind.OTHER,ReadFailureKind.INTERRUPTED,ReadFailureKind.OTHER,ReadFailureKind.DEADLINE,ReadFailureKind.OTHER]
    }
}
