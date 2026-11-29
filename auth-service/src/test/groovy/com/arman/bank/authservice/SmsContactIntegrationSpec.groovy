package com.arman.bank.authservice.infrastructure

import com.arman.bank.authservice.application.*
import com.arman.bank.authservice.domain.IdentityVerification.*
import com.arman.bank.authservice.domain.Verification
import com.arman.bank.authservice.domain.Verification.Purpose
import com.arman.bank.authservice.domain.VerificationProjection as P
import com.arman.bank.authservice.infrastructure.*
import com.arman.bank.runtime.Database
import org.testcontainers.containers.PostgreSQLContainer
import spock.lang.Specification
import java.time.*
import java.util.concurrent.*

/** Real Auth verification flows and disposable PostgreSQL only; no live data or sends. */
class SmsContactIntegrationSpec extends Specification {
    static final String WRITER='fixture-auth'
    static final String ISSUER='https://issuer.example/realm'
    static final String PHONE='+971501234567'
    static final String EMAIL='fixture@example.test'
    boolean grantsEnabled=true
    com.sun.net.httpserver.HttpServer httpServer
    HttpVerificationObservations httpTransport
    java.util.concurrent.ExecutorService httpExecutor
    boolean providerEnabled=true, providerActive=true
    def httpRequests=new java.util.concurrent.CopyOnWriteArrayList()
    PostgreSQLContainer postgres
    Database database
    VerificationCrypto crypto
    PostgresIdentityVerificationStore authority
    PostgresVerificationProjectionStore projections
    Flow flow=new Flow(ISSUER,'new-subject','armoney-web','root','tab',Base64.urlEncoder.withoutPadding().encodeToString(([3]*32) as byte[]))
    def setup(){
        postgres=new PostgreSQLContainer('postgres:17.6-alpine');postgres.start()
        database=new Database(postgres.jdbcUrl,postgres.username,postgres.password)
        crypto=new VerificationCrypto('test',[test:([11]*32) as byte[]],[test:([22]*32) as byte[]])
        wire()
    }
    def cleanup(){httpTransport?.close();httpServer?.stop(0);httpExecutor?.shutdownNow();database?.close();postgres?.stop()}
    void wire(){
        def reader=new PostgresIdentityVerificationStore(database,crypto,([41]*32) as byte[],policy(),null)
        projections=new PostgresVerificationProjectionStore(database,P.Policy.defaults([WRITER] as Set),([42]*32) as byte[],
            { sql -> { UUID identity,Instant now -> reader.projectionAuthorityInTransaction(sql,identity,now) } as VerificationProjectionStore.AuthorityPort })
        authority=new PostgresIdentityVerificationStore(database,crypto,([41]*32) as byte[],policy(),projections,WRITER,grantsEnabled)
    }
    static Policy policy(){Policy.defaults([ISSUER] as Set,['armoney-web'] as Set,[WRITER] as Set)}
    def observed(Closure operation,String email=EMAIL){
        def started=authority.admit(WRITER,flow)
        def observation=new Observation(flow,PHONE,email,PHONE,true,true,started.plusSeconds(600),started)
        operation.call(observation,started)
    }
    def enroll(String email=EMAIL){observed({o,t->authority.enroll(WRITER,new Enrollment(UUID.randomUUID(),flow,PHONE,email),o,t)},email)}
    def open(UUID enrollment,Purpose purpose,int version=1,String email=EMAIL){
        def challenge=observed({o,t->authority.issue(WRITER,new Issue(UUID.randomUUID(),enrollment,flow,purpose,version),o,t)},email)
        assert challenge.error()==null
        def delivery=new PostgresVerificationStore(database,crypto)
        def lease=delivery.claimDelivery().orElseThrow()
        def payload=crypto.decrypt(lease.encrypted(),enrollment,lease.challengeId(),purpose,version)
        assert delivery.finishDelivery(lease.deliveryId(),lease.fence(),true)
        new Consume(UUID.randomUUID(),enrollment,challenge.challengeId(),flow,purpose,version,payload.code())
    }
    def consume(Consume command,String email=EMAIL){observed({o,t->authority.consume(WRITER,command,o,t)},email)}
    def prepare(UUID enrollment){observed({o,t->authority.prepare(WRITER,UUID.randomUUID(),enrollment,flow,o,t)})}
    def row(String table){database.transaction{it.fetchOne('select * from '+table)?.intoMap()}}
    long count(String table){database.transaction{it.fetchOne('select count(*) from '+table).get(0,Long)}}
    void execute(String query,Object...args){database.transaction{it.execute(query,args)}}
    static P.Result ack(P.Claim claim){def c=claim.command();new P.Result(P.Outcome.ACK,new P.Ack(c.operationId(),c.identityId(),c.version(),c.phoneContactVersion(),c.verificationEpoch(),c.payloadHash()))}
    def complete(){
        def enrolled=enroll()
        consume(open(enrolled.enrollmentId(),Purpose.REGISTRATION_EMAIL))
        consume(open(enrolled.enrollmentId(),Purpose.REGISTRATION_PHONE))
        enrolled
    }
    def projected(){
        def enrolled=complete()
        def claim=projections.claim(WRITER).orElseThrow()
        assert authority.attach(WRITER,claim,ack(claim))
        enrolled
    }
    def status(UUID enrollment,String email=EMAIL){observed({o,t->authority.status(WRITER,enrollment,flow,o,t)},email)}
    UUID eligible() { def enrolled=projected(); status(enrolled.enrollmentId()); row('identities').id as UUID }
    def contact(UUID id) { new PostgresSmsContacts(database,null).current(id) }
    SmsContacts.Error rejected(UUID id) {
        try { contact(id); assert false: 'Expected denied contact' }
        catch(SmsContacts.Failure failure) { return failure.error() }
    }
    def 'only current Auth verified evidence supplies phone and contact version'() {
        given:
        UUID owner=eligible()
        when:
        def result=contact(owner)
        then:
        result.identityId()==owner
        result.phoneNumber()==PHONE
        result.contactVersion()==1
        rejected(UUID.randomUUID())==SmsContacts.Error.NOT_FOUND
        when:
        UUID legacy=UUID.randomUUID()
        execute('insert into identities(id,email,password_hash,registration_phone) values(?,?,?,?)',legacy,'legacy@example.test','synthetic-hash','+971501234568')
        then:
        rejected(legacy)==SmsContacts.Error.UNVERIFIED
    }
    def 'owner security revocation permanently denies registration contact without invented recovery'() {
        given:
        UUID owner=eligible()
        assert contact(owner).phoneNumber()==PHONE
        when:
        new PostgresAuthStore(database).revokeOwnerSessions(owner)
        then:
        rejected(owner)==SmsContacts.Error.UNVERIFIED
    }
    def 'current suspension candidate mismatch consumed proof and association mutation deny'() {
        given:
        UUID owner=eligible()
        when:
        execute(mutation)
        then:
        rejected(owner) in [SmsContacts.Error.UNVERIFIED,SmsContacts.Error.UNAVAILABLE]
        where:
        mutation << [
            "update verification_authorities set state='SUSPENDED',verification_epoch=verification_epoch+1",
            "update verification_authorities set phone_candidate_id=email_candidate_id",
            "update verification_challenges set state='SUPERSEDED' where purpose='REGISTRATION_PHONE'",
            "delete from external_identities",
            "update auth_verification_projection_tombstones set recovery_barrier=true",
            "update verification_enrollments set phone='+971501234568'"
        ]
    }
    def 'database unavailability never falls back to a previous contact'() {
        given:
        UUID owner=eligible()
        assert contact(owner).contactVersion()==1
        when:
        database.close()
        then:
        rejected(owner)==SmsContacts.Error.UNAVAILABLE
    }

    /** Copy genuine flow evidence into a second migrated disposable DB with its original times aged.
     * No check/trigger is disabled or modified; immutable rows are inserted once in dependency order.
     */
    Database agedCopy() {
        def ordered=['identities','verification_enrollments','verification_candidates','verification_challenges',
            'verification_receipts','verification_authorities','verification_authority_phone_claims','external_identities',
            'managed_registration_principals','registration_completion_intents','banking_eligibility_grants',
            'auth_verification_projection_tombstones','auth_verification_projection_commands','managed_identity_sources']
        def snapshots=database.transaction { sql -> ordered.collectEntries { table ->
            [(table):sql.fetch('select to_jsonb(t)::text from '+table+' t').getValues(0,String)]
        }}
        java.sql.DriverManager.getConnection(postgres.jdbcUrl,postgres.username,postgres.password).withCloseable { connection ->
            connection.createStatement().withCloseable { it.execute('create database sms_aged_fixture') }
        }
        def url=postgres.jdbcUrl.replaceFirst('/[^/?]+(?=\\?|$)','/sms_aged_fixture')
        def aged=new Database(url,postgres.username,postgres.password)
        try {
            aged.transaction { sql ->
                snapshots.each { table, rows -> rows.each { json ->
                    def data=new groovy.json.JsonSlurper().parseText(json)
                    data.keySet().findAll { it.endsWith('_at') && data[it] instanceof String }.each { field ->
                        data[field]=OffsetDateTime.parse(data[field]).minusDays(10).toString()
                    }
                    sql.execute('insert into '+table+' select (jsonb_populate_record(null::'+table+',cast(? as jsonb))).*',groovy.json.JsonOutput.toJson(data))
                }}
                null
            }
            return aged
        } catch(Throwable failure) { aged.close(); throw failure }
    }
    def 'durable phone outlives enrollment grant replay expiry and deleted full command without granting login'() {
        given:
        UUID owner=eligible()
        def aged=agedCopy()
        when:
        new PostgresVerificationProjectionStore(aged,P.Policy.defaults([WRITER] as Set),([42]*32) as byte[],
            { sql -> { UUID id,Instant now -> throw new AssertionError('Cleanup must not request authority') } as VerificationProjectionStore.AuthorityPort }).cleanup()
        def current=new PostgresSmsContacts(aged,null).current(owner)
        then:
        current.phoneNumber()==PHONE
        current.contactVersion()==1
        aged.transaction { sql -> sql.fetchCount(org.jooq.impl.DSL.table('auth_verification_projection_commands')) }==0
        when:
        aged.transaction { sql ->
            PostgresVerificationProjectionStore.lockControls(sql)
            new PostgresBankingEligibilityStore(sql).requireManagedLocal(ISSUER,flow.subject())
        }
        then:
        thrown(Verification.Failure)
        cleanup:
        aged?.close()
    }
}
