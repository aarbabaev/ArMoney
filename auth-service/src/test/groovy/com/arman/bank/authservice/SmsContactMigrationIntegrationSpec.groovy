package com.arman.bank.authservice.infrastructure

import com.arman.bank.authservice.application.SmsContacts
import spock.lang.Specification

/** Actual Auth FINAL and actual UserMain process. Run in disposable CI, never against persistent port 8080. */
class SmsContactMigrationIntegrationSpec extends Specification {
    MigrationSourcePromotionIntegrationSpec fixture
    def setup() { fixture=new MigrationSourcePromotionIntegrationSpec(); fixture.setup() }
    def cleanup() { fixture?.cleanup() }
    def invokeFixture(String name,Class[] types,Object[] arguments) {
        def method=MigrationSourcePromotionIntegrationSpec.getDeclaredMethod(name,types)
        method.accessible=true
        try { method.invoke(fixture,arguments) }
        catch(java.lang.reflect.InvocationTargetException failure) { throw failure.cause }
    }
    def promoted(boolean sso) {
        def original=invokeFixture('prepared',[Boolean.TYPE,Boolean.TYPE] as Class[],[sso,false] as Object[])
        invokeFixture('promote',[Map] as Class[],[original] as Object[])
        original
    }
    def 'completed migration resolves current verified receipt without using requester profile or admission expiry'() {
        given:
        def prepared=promoted(sso)
        def managed=fixture.fixture.fixture
        when:
        def contact=new PostgresSmsContacts(managed.database,managed.crypto).current(prepared.original.identityId)
        then:
        contact.identityId()==prepared.original.identityId
        contact.phoneNumber()==managed.PHONE
        contact.contactVersion()==1
        where:
        sso << [false,true]
    }
    def 'migration missing keys suspended authority and association changes fail closed'() {
        given:
        def prepared=promoted(false)
        def managed=fixture.fixture.fixture
        UUID owner=prepared.original.identityId
        assert new PostgresSmsContacts(managed.database,managed.crypto).current(owner).contactVersion()==1
        when:
        if (mutation=='suspend') managed.database.transaction { sql ->
            PostgresVerificationProjectionStore.lockControls(sql)
            def row=sql.fetchOne('select issuer,subject from migration_banking_authority_current where identity_id=?',owner)
            def current=SourceEligibilitySql.requireCurrent(sql,row.get('issuer',String),row.get('subject',String),managed.crypto)
            SourceEligibilitySql.suspend(sql,current,'LOCAL_MUTATION',managed.crypto)
        }
        if (mutation=='association') managed.database.transaction { sql ->
            PostgresVerificationProjectionStore.lockControls(sql)
            PostgresLegacyMigrationStore.lockOwner(sql,owner)
            sql.execute('delete from external_identities where identity_id=?',owner)
        }
        new PostgresSmsContacts(managed.database,mutation=='missing-keys'?null:managed.crypto).current(owner)
        then:
        def denied=thrown(SmsContacts.Failure)
        denied.error()==expected
        where:
        mutation       | expected
        'missing-keys' | SmsContacts.Error.UNAVAILABLE
        'suspend'      | SmsContacts.Error.UNVERIFIED
        'association'  | SmsContacts.Error.UNAVAILABLE
    }
}
