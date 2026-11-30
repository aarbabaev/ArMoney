package com.arman.bank.authservice.infrastructure
import com.arman.bank.authservice.application.*
import com.arman.bank.authservice.application.NotificationDelivery.Result
import com.arman.bank.runtime.Database
import org.testcontainers.containers.PostgreSQLContainer
import spock.lang.Specification
import java.time.*
import java.nio.file.*
import java.util.concurrent.*

/** Real owning PostgreSQL and real session use cases. Provider/SMTP ports are synthetic;
 * these tests make no actual Keycloak/contact/SMTP acceptance claim. */
class HistoricalLoginNoticeIntegrationSpec extends Specification {
    def introspection(HistoricalNoticeCandidate c,Map changes=[:]){
        def supplied=new LinkedHashMap(changes);long skew=(supplied.remove('__skew__')?:0L) as long
        def fields=[active:true,iss:c.issuer(),sub:c.subject(),client_id:c.client(),azp:c.client(),sid:c.session(),jti:c.tokenId(),iat:c.tokenIssued().epochSecond,exp:c.tokenExpires().epochSecond,
            aud:['armoney-api'],token_type:'Bearer',phone_number:'+971501234567',email:'not-trusted@example.test',email_verified:true]+supplied
        fields=fields.findAll{key,value->value!='__absent__'}
        def server=com.sun.net.httpserver.HttpServer.create(new InetSocketAddress('127.0.0.1',0),0)
        server.createContext('/protocol/openid-connect/token/introspect'){exchange->
            exchange.requestBody.readAllBytes();byte[] raw=groovy.json.JsonOutput.toJson(fields).getBytes('UTF-8');exchange.sendResponseHeaders(200,raw.length)
            try{exchange.responseBody.write(raw)}finally{exchange.close()}
        };server.start()
        def provider=new KeycloakTokens(URI.create('http://127.0.0.1:'+server.address.port+'/protocol/openid-connect/token/introspect'),c.issuer(),'armoney-auth','synthetic-notice-introspection-secret-32chars',Clock.fixed(c.authenticated().minusSeconds(skew),ZoneOffset.UTC))
        [server:server,provider:provider]
    }
    PostgreSQLContainer pg;Database database;Path tls;HistoricalNoticeConfiguration config
    PostgresHistoricalLoginNoticeIntents intents;PostgresAuthStore store;AuthService auth
    def setup(){
        pg=new PostgreSQLContainer('postgres:17.6-alpine');pg.start()
        database=new Database(pg.jdbcUrl,pg.username,pg.password)
        tls=Files.createTempFile('historical-config-','.fixture');config=new HistoricalNoticeConfiguration(HistoricalLoginNoticeSpec.environment(tls))
        intents=new PostgresHistoricalLoginNoticeIntents(database,config);store=new PostgresAuthStore(database).historicalNotices(intents)
        auth=new AuthService(store,new Argon2Passwords(),Clock.systemUTC(),{owner,phone->} as RegistrationProfiles)
    }
    def cleanup(){database?.close();pg?.stop();if(tls!=null)Files.deleteIfExists(tls)}
    def candidate(String jti='original-jti',UUID event=UUID.randomUUID(),Instant at=Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)){HistoricalLoginNoticeSpec.candidate(jti,event,at)}
    def principal(HistoricalNoticeCandidate c,String subject=c.subject()){
        new SsoTokens.Principal(c.issuer(),subject,'+971501234567','not-trusted@example.test',true,true,
            new SsoTokens.TokenContext(SsoTokens.Metadata.present(c.client()),SsoTokens.Metadata.present(c.session()),SsoTokens.Metadata.present(c.tokenIssued()),SsoTokens.Metadata.present(c.tokenExpires()),SsoTokens.Metadata.absent(),SsoTokens.Metadata.present(c.tokenId())))
    }
    def exchange(HistoricalNoticeCandidate c){auth.sso('synthetic.provider.access',{token->principal(c)} as SsoTokens)}
    long count(String table){database.transaction{sql->sql.fetchOne('select count(*) from '+table).get(0,Long)}}
    def event(){database.transaction{it.fetchOne('select * from historical_login_notice_events').intoMap()}}
    def outbox(){database.transaction{it.fetchOne('select * from login_notification_outbox').intoMap()}}
    def contacts(boolean matching=true){[
        observe:{query,remaining->matching?new HistoricalNoticeContacts.Observation('verified@example.test',Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS),Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS).plusSeconds(5),null):new HistoricalNoticeContacts.Observation(null,null,null,HistoricalNoticeContacts.Rejection.CONTACT_CHANGED_OR_BINDING_MISMATCH)},close:{}] as HistoricalNoticeContacts}
    def worker(HistoricalNoticeContacts observed,Closure sender){new LoginNotificationWorker(intents,observed,{owner->'Safe profile'} as LoginNotificationProfiles,sender as LoginNotificationWorker.Sender)}
    def 'post prepare pause past contact deadline refuses SMTP and fresh authority retry sends once'(){
        given:def c=candidate();intents.register(c);exchange(c);int sends=0;int observations=0
        def observed=[observe:{query,remaining->observations++;def now=Instant.now();new HistoricalNoticeContacts.Observation('verified@example.test',now,now.plusMillis(observations==1?2000:5000),null)},close:{}] as HistoricalNoticeContacts
        def worker=LoginNotificationWorker.historical(intents,observed,{owner->'Safe profile'} as LoginNotificationProfiles,{prepared->
            if(observations==1){
                // Pause after prepare (as rendering/scheduling can) until the authoritative DB clock expires the frozen observation.
                while(database.transaction{sql->sql.fetchOne('select clock_timestamp()>=cast(? as timestamptz)',prepared.observationUntil().toString()).get(0,Boolean)}==false)Thread.sleep(10)
            }
            intents.send(prepared,{claim->sends++;Result.ACCEPTED} as LoginNotificationWorker.Sender)
        } as LoginNotificationWorker.HistoricalSender)
        when:worker.tick()
        then:sends==0;event().state=='PENDING';outbox().state=='PENDING'
        when:database.transaction{sql->sql.execute("update historical_login_notice_events set next_attempt_at=clock_timestamp() where state='PENDING'");sql.execute("update login_notification_outbox set next_attempt_at=clock_timestamp() where state='PENDING'")};worker.tick()
        then:observations==2;sends==1;event().state=='SENT';outbox().state=='SENT'
        cleanup:worker?.close()
    }
    def 'delayed final admission commit acknowledgement cannot use an expired observation budget'(){
        given:def c=candidate();intents.register(c);exchange(c)
        def pending=intents.claim().orElseThrow();def prepared=intents.prepareDelivery(pending,contacts().observe(pending.query(),Duration.ofSeconds(4)),'Safe profile').orElseThrow();int sends=0;int reads=0
        // The second monotonic read happens only AFTER the real final admission transaction
        // commits; model a delayed ACK consuming more than the immutable five-second lease.
        def monotonic={->reads++;reads==1?0L:Duration.ofSeconds(6).toNanos()} as java.util.function.LongSupplier
        when:def result=intents.send(prepared,{claim->sends++;Result.ACCEPTED} as LoginNotificationWorker.Sender,monotonic)
        then:reads==2;result==Result.TRANSIENT_FAILURE;sends==0;event().state=='LEASED'
        when:intents.finish(pending,prepared.claim(),result)
        then:event().state=='PENDING';outbox().state=='PENDING'
    }
    def 'replacement of the original event lease after prepare prevents old SMTP admission'(){
        given:def c=candidate();intents.register(c);exchange(c)
        def pending=intents.claim().orElseThrow();def prepared=intents.prepareDelivery(pending,contacts().observe(pending.query(),Duration.ofSeconds(4)),'Safe profile').orElseThrow();int sends=0
        when:database.transaction{it.execute("update historical_login_notice_events set lease_id=? where id=?",UUID.randomUUID(),pending.id())}
        def result=intents.send(prepared,{claim->sends++;Result.ACCEPTED} as LoginNotificationWorker.Sender)
        then:result==Result.TRANSIENT_FAILURE;sends==0;event().state=='LEASED';outbox().state=='LEASED'
        when:intents.finish(pending,prepared.claim(),Result.ACCEPTED)
        then:event().state=='LEASED';outbox().state=='LEASED'
    }
    def 'candidate registration is ownerless durable idempotent and exact alias conflicts do not overwrite'(){
        given:def c=candidate()
        when:def ack=intents.register(c);def replay=intents.register(c)
        then:ack==replay;count('historical_login_notice_events')==1;count('historical_login_notice_token_aliases')==1
        count('identities')==0;count('sessions')==0;count('login_notification_outbox')==0;event().identity_id==null
        when:intents.register(candidate(c.tokenId(),UUID.randomUUID(),c.authenticated()))
        then:thrown(PostgresHistoricalLoginNoticeIntents.Rejected)
        count('historical_login_notice_token_aliases')==1
    }
    def 'two original token aliases activate one event while preserving separate historical sessions'(){
        given:def c=candidate();def alias=candidate('second-original-jti',c.event(),c.authenticated())
        intents.register(c);intents.register(alias)
        when:def first=exchange(c);def repeated=exchange(c);def second=exchange(alias)
        then:first.accessToken()!=repeated.accessToken();second.accessToken()!=first.accessToken()
        count('sessions')==3;count('historical_login_notice_events')==1;count('historical_login_notice_token_aliases')==2
        event().identity_id!=null;event().state=='PENDING';count('login_notification_outbox')==0
        when:def notices=[];def worker=worker(contacts(),{claim->notices<<claim;Result.ACCEPTED});worker.tick();worker.tick()
        then:notices.size()==1;outbox().state=='SENT';event().state=='SENT';event().recovery_locator==null
        notices.first().recipient()=='verified@example.test'
        cleanup:worker?.close()
    }
    def 'original subject binding mismatch cannot adopt a genuine candidate or commit a session'(){
        given:def c=candidate();intents.register(c)
        when:auth.sso('synthetic.provider.access',{token->principal(c,'different-subject')} as SsoTokens)
        then:thrown(AuthFailure);count('sessions')==0;event().identity_id==null;event().state=='CANDIDATE'
    }
    def 'intent activation failure rolls back actual session while leaving ownerless candidate recoverable'(){
        given:def c=candidate();intents.register(c)
        database.transaction{it.execute("create function qa_historical_activation_failure() returns trigger language plpgsql as 'begin raise exception ''synthetic activation fault''; end'");it.execute('create trigger qa_historical_activation_failure before update on historical_login_notice_events for each row execute function qa_historical_activation_failure()')}
        when:exchange(c)
        then:thrown(RuntimeException);count('sessions')==0;event().state=='CANDIDATE';event().identity_id==null
    }
    def 'derived outbox encryption persistence incident recovers from minimal intent without losing successful login'(){
        given:def c=candidate();intents.register(c);def session=exchange(c)
        database.transaction{it.execute("create function qa_historical_payload_failure() returns trigger language plpgsql as 'begin raise exception ''synthetic derived payload fault''; end'");it.execute('create trigger qa_historical_payload_failure before insert on login_notification_outbox for each row execute function qa_historical_payload_failure()')}
        def sends=[];def worker=worker(contacts(),{claim->sends<<claim;Result.ACCEPTED})
        when:worker.tick()
        then:auth.me('Bearer '+session.accessToken()).id()!=null;count('sessions')==1;event().state=='PENDING';event().recovery_locator!=null
        count('login_notification_outbox')==0;sends.empty
        when:database.transaction{it.execute('drop trigger qa_historical_payload_failure on login_notification_outbox');it.execute("update historical_login_notice_events set next_attempt_at=clock_timestamp() where state='PENDING'")};worker.tick()
        then:sends.size()==1;event().state=='SENT';outbox().state=='SENT';event().recovery_locator==null
        cleanup:worker?.close()
    }
    def 'provider contact replacement suppresses old event without using cached token email or retargeting'(){
        given:def c=candidate();intents.register(c);def session=exchange(c);int sends=0
        def worker=worker(contacts(false),{claim->sends++;Result.ACCEPTED})
        when:worker.tick()
        then:sends==0;event().state=='SUPPRESSED';event().reason=='CONTACT_CHANGED_OR_BINDING_MISMATCH';event().recovery_locator==null
        auth.me('Bearer '+session.accessToken()).id()!=null;count('login_notification_outbox')==0
        cleanup:worker?.close()
    }
    def 'actual derived encryption failure leaves complete intent and does not consume an SMTP attempt'(){
        given:def c=candidate();intents.register(c);def session=exchange(c);int sends=0
        def broken=new PostgresHistoricalLoginNoticeIntents(database,config,{context,payload->throw new IllegalStateException('synthetic encryption incident')} as PostgresHistoricalLoginNoticeIntents.PayloadEncryption)
        def first=new LoginNotificationWorker(broken,contacts(),{owner->null} as LoginNotificationProfiles,{claim->sends++;Result.ACCEPTED} as LoginNotificationWorker.Sender)
        when:first.tick()
        then:event().state=='PENDING';event().recovery_locator!=null;count('login_notification_outbox')==0;sends==0;auth.me('Bearer '+session.accessToken()).id()!=null
        when:database.transaction{it.execute("update historical_login_notice_events set next_attempt_at=clock_timestamp() where state='PENDING'")}
        def recovered=worker(contacts(),{claim->sends++;Result.ACCEPTED});recovered.tick()
        then:sends==1;outbox().attempts==1;event().state=='SENT'
        cleanup:first?.close();recovered?.close()
    }
    def 'ON missing derived ring after restart keeps real candidate and session intent then recovery sends once'(){
        given:def c=candidate();intents.register(c)
        def values=HistoricalLoginNoticeSpec.environment(tls);values.remove('AUTH_HISTORICAL_NOTICE_CURRENT_KEY');values.remove('AUTH_HISTORICAL_NOTICE_CURRENT_KEY_ID')
        def missing=new HistoricalNoticeConfiguration(values);def pendingStore=new PostgresHistoricalLoginNoticeIntents(database,missing)
        def restarted=new AuthService(new PostgresAuthStore(database).historicalNotices(pendingStore),new Argon2Passwords(),Clock.systemUTC(),{owner,phone->} as RegistrationProfiles)
        int sends=0;def first=new LoginNotificationWorker(pendingStore,contacts(),{owner->null} as LoginNotificationProfiles,{claim->sends++;Result.ACCEPTED} as LoginNotificationWorker.Sender)
        when:def session=restarted.sso('synthetic.provider.access',{token->principal(c)} as SsoTokens);first.tick()
        then:missing.enabled;count('sessions')==1;event().state=='PENDING';event().recovery_locator!=null;count('login_notification_outbox')==0;sends==0
        restarted.me('Bearer '+session.accessToken()).id()!=null
        when:database.transaction{it.execute("update historical_login_notice_events set next_attempt_at=clock_timestamp() where state='PENDING'")}
        def recovered=worker(contacts(),{claim->sends++;Result.ACCEPTED});recovered.tick()
        then:sends==1;event().state=='SENT';outbox().attempts==1;event().recovery_locator==null
        cleanup:first?.close();recovered?.close()
    }
    def 'originally unverified event cannot become eligible after later contact verification'(){
        given:def original=candidate()
        def c=new HistoricalNoticeCandidate(original.issuer(),original.subject(),original.client(),original.session(),original.tokenId(),original.tokenIssued(),original.tokenExpires(),original.event(),original.authenticated(),original.redirect(),original.key(),false,original.commitment(),original.binding(),original.locator())
        intents.register(c);int sends=0
        when:def session=exchange(c);def worker=worker(contacts(),{claim->sends++;Result.ACCEPTED});worker.tick()
        then:sends==0;event().state=='SUPPRESSED';event().reason=='NO_VERIFIED_EMAIL';event().recovery_locator==null;count('login_notification_outbox')==0
        auth.me('Bearer '+session.accessToken()).id()!=null
        cleanup:worker?.close()
    }
    def 'logout preserves successful event but independent owner security revocation suppresses it'(){
        given:def c=candidate();intents.register(c);def session=exchange(c);def owner=auth.me('Bearer '+session.accessToken()).id();int sends=0
        if(security)store.revokeOwnerSessions(owner);else auth.logout('Bearer '+session.accessToken())
        def worker=worker(contacts(),{claim->sends++;Result.ACCEPTED})
        when:worker.tick()
        then:count('sessions')==0;sends==(security?0:1);event().state==(security?'SUPPRESSED':'SENT')
        cleanup:worker?.close()
        where:security<<[false,true]
    }
    def 'ordinary refresh jti with no candidate preserves login and creates no interactive notice'(){
        given:def original=candidate();intents.register(original);exchange(original)
        when:exchange(candidate('refresh-jti',original.event(),original.authenticated()))
        then:count('sessions')==2;count('historical_login_notice_events')==1;count('historical_login_notice_token_aliases')==1
    }
    def 'real LOCAL password login has explicit unverified exclusion never inferred verified from credential email'(){
        given:auth.register('local@example.test','Synthetic-local-password-123','+971501234568')
        when:def session=auth.login('local@example.test','Synthetic-local-password-123')
        then:auth.me('Bearer '+session.accessToken()).id()!=null;event().state=='SUPPRESSED';event().reason=='NO_VERIFIED_EMAIL';!event().eligible
        count('login_notification_outbox')==0
    }
    def 'ownerless orphan expires without fabricated owner erases locator and retains dedup through seven days'(){
        given:def c=candidate();intents.register(c)
        // Negative aging only in this fresh database. Restore the immutable guard before observing cleanup.
        database.transaction{sql->
            sql.execute('alter table historical_login_notice_events disable trigger historical_login_notice_guard')
            sql.execute("update historical_login_notice_events set authenticated_at=authenticated_at-interval '11 minutes',capture_deadline=capture_deadline-interval '11 minutes',delivery_deadline=delivery_deadline-interval '11 minutes'")
            sql.execute('alter table historical_login_notice_events enable trigger historical_login_notice_guard')
        }
        when:def claim=intents.claim()
        then:claim.empty;event().state=='EXPIRED';event().reason=='ORPHAN_EXPIRED';event().identity_id==null;event().recovery_locator==null
        count('identities')==0;count('sessions')==0;count('login_notification_outbox')==0;count('historical_login_notice_token_aliases')==1
        when:database.transaction{it.execute('delete from historical_login_notice_events')}
        then:def retained=thrown(RuntimeException);retained.message.contains('retained historical notice');count('historical_login_notice_events')==1
        when:intents.register(candidate(c.tokenId(),c.event(),c.authenticated().minusSeconds(660)))
        then:def rejection=thrown(PostgresHistoricalLoginNoticeIntents.Rejected)
        rejection.code==com.arman.bank.rpc.auth.v1.HistoricalNoticeCandidateRejectionCode.EVENT_EXPIRED
        when:database.transaction{sql->
            sql.execute('alter table historical_login_notice_events disable trigger historical_login_notice_guard')
            sql.execute("update historical_login_notice_events set created_at=clock_timestamp()-interval '8 days',tombstone_until=clock_timestamp()-interval '1 second'")
            sql.execute('alter table historical_login_notice_events enable trigger historical_login_notice_guard')
        };intents.claim()
        then:count('historical_login_notice_events')==0;count('historical_login_notice_token_aliases')==0
        when:intents.register(candidate(c.tokenId(),c.event(),c.authenticated().minusSeconds(660)))
        then:thrown(PostgresHistoricalLoginNoticeIntents.Rejected);count('historical_login_notice_events')==0
    }
    def 'private historical evidence binds once observes actual tuple and refuses unobserved candidates'(){
        given:def c=HistoricalLoginNoticeSpec.candidate('original-jti',UUID.randomUUID(),Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS),UUID.randomUUID().toString())
        def evidence=new ProductionProviderAcceptanceHistorical(database,c.issuer())
        def scope=[issuer:c.issuer(),client_id:c.client(),subject:c.subject()]
        expect:evidence.bind(scope,new ProductionProviderAcceptanceController.Deadline())==[state:'bound']
        evidence.snapshot(new ProductionProviderAcceptanceController.Deadline())==[candidate_count:0,intent_count:0,pending_count:0,sent_count:0,excluded_count:0,session_count:0]
        when:evidence.bind(scope,new ProductionProviderAcceptanceController.Deadline())
        then:thrown(ProductionProviderAcceptanceController.Rejected)
        when:intents.register(c);evidence.snapshot(new ProductionProviderAcceptanceController.Deadline())
        then:thrown(ProductionProviderAcceptanceController.Rejected)
        when:def observed=evidence.observe(scope+[sid:c.session(),jti:c.tokenId()],new ProductionProviderAcceptanceController.Deadline())
        then:observed==[candidate:true]
        evidence.snapshot(new ProductionProviderAcceptanceController.Deadline())==[candidate_count:1,intent_count:0,pending_count:0,sent_count:0,excluded_count:0,session_count:0]
        when:exchange(c)
        then:evidence.snapshot(new ProductionProviderAcceptanceController.Deadline())==[candidate_count:1,intent_count:1,pending_count:1,sent_count:0,excluded_count:0,session_count:1]
        when:def refreshed=evidence.observe(scope+[sid:c.session(),jti:'not-an-original-jti'],new ProductionProviderAcceptanceController.Deadline())
        then:refreshed==[candidate:false]
        when:evidence.observe(scope+[subject:UUID.randomUUID().toString(),sid:c.session(),jti:c.tokenId()],new ProductionProviderAcceptanceController.Deadline())
        then:thrown(ProductionProviderAcceptanceController.Rejected)
    }
    def 'candidate registration SQL lock wait stays within original request budget and rolls back'(){
        given:def locked=new CountDownLatch(1);def release=new CountDownLatch(1);def pool=Executors.newSingleThreadExecutor()
        def blocker=pool.submit({database.transaction{sql->sql.fetch('select pg_advisory_xact_lock(370037001)');locked.countDown();assert release.await(5,TimeUnit.SECONDS);null}} as Callable)
        assert locked.await(3,TimeUnit.SECONDS)
        long start=System.nanoTime()
        when:intents.register(candidate(),Duration.ofMillis(200))
        then:thrown(RuntimeException);TimeUnit.NANOSECONDS.toMillis(System.nanoTime()-start)<2000
        count('historical_login_notice_events')==0;count('historical_login_notice_token_aliases')==0
        cleanup:release?.countDown();blocker?.get(5,TimeUnit.SECONDS);pool?.shutdownNow();pool?.awaitTermination(3,TimeUnit.SECONDS)
    }
    def 'concurrent exact candidate registrations exchanges and workers have one event and one send'(){
        given:def c=candidate();def pool=Executors.newFixedThreadPool(2);def start=new CountDownLatch(1)
        when:def registrations=(1..2).collect{pool.submit({assert start.await(3,TimeUnit.SECONDS);intents.register(c)} as Callable)};start.countDown()
        def acknowledgements=registrations.collect{it.get(8,TimeUnit.SECONDS)}
        then:acknowledgements[0]==acknowledgements[1];count('historical_login_notice_events')==1;count('historical_login_notice_token_aliases')==1
        when:def sessions=(1..2).collect{pool.submit({exchange(c)} as Callable)}.collect{it.get(8,TimeUnit.SECONDS)}
        then:sessions*.accessToken().toSet().size()==2;count('sessions')==2;count('historical_login_notice_events')==1
        when:def sends=new java.util.concurrent.atomic.AtomicInteger();def first=worker(contacts(),{claim->sends.incrementAndGet();Result.ACCEPTED});def second=worker(contacts(),{claim->sends.incrementAndGet();Result.ACCEPTED})
        [first,second].collect{current->pool.submit({current.tick()} as Callable)}.each{it.get(8,TimeUnit.SECONDS)}
        then:sends.get()==1;count('login_notification_outbox')==1;event().state=='SENT'
        cleanup:first?.close();second?.close();pool?.shutdownNow();pool?.awaitTermination(3,TimeUnit.SECONDS)
    }
    def 'provider clock ahead within five seconds ACKs and actual introspection creates session plus intent while managed time stays strict'(){
        given:def base=Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        def c=candidate('clock-jti',UUID.randomUUID(),base.plusSeconds(skew));def peer=introspection(c,[__skew__:skew])
        when:def ack=intents.register(c);def principal=peer.provider.verify('synthetic.clock.access');def session=auth.sso('synthetic.clock.access',peer.provider)
        then:ack.eventId==c.event().toString();principal.tokenContext().issuedAt().status()==SsoTokens.MetadataStatus.MALFORMED
        principal.tokenContext().historicalTimes().issuedAt().status()==SsoTokens.MetadataStatus.PRESENT_VALID_FORMAT
        count('sessions')==1;event().identity_id!=null;event().state=='PENDING';event().recovery_locator!=null;count('login_notification_outbox')==0
        auth.me('Bearer '+session.accessToken()).id()!=null
        cleanup:peer?.provider?.close();peer?.server?.stop(0)
        where:skew<<[2,5]
    }
    def 'matched original candidate with malformed missing or out of range standard time or session cannot silently lose intent'(){
        given:def c=candidate();intents.register(c)
        def replacement=switch(mutation){case 'missing-iat'->[iat:'__absent__'];case 'malformed-iat'->[iat:'wrong'];case 'equal-exp'->[iat:c.tokenExpires().epochSecond];case 'after-exp'->[iat:c.tokenExpires().epochSecond+1];case 'missing-sid'->[sid:'__absent__'];default->[iat:c.tokenIssued().epochSecond+10]}
        def peer=introspection(c,replacement)
        when:auth.sso('synthetic.clock.access',peer.provider)
        then:def rejected=thrown(IllegalStateException);rejected.message=='Historical notice persistence unavailable'
        count('sessions')==0;event().identity_id==null;event().state=='CANDIDATE';count('login_notification_outbox')==0
        cleanup:peer?.provider?.close();peer?.server?.stop(0)
        where:mutation<<['missing-iat','malformed-iat','equal-exp','after-exp','missing-sid','future-outside']
    }
    def 'provider future event outside five seconds never receives durable ACK or becomes notice authority'(){
        given:def c=candidate('future-jti',UUID.randomUUID(),Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS).plusSeconds(10))
        when:intents.register(c)
        then:def rejected=thrown(PostgresHistoricalLoginNoticeIntents.Rejected)
        rejected.code==com.arman.bank.rpc.auth.v1.HistoricalNoticeCandidateRejectionCode.EVENT_IN_FUTURE
        count('historical_login_notice_events')==0;count('historical_login_notice_token_aliases')==0;count('sessions')==0
    }
}
