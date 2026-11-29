package com.arman.bank.authservice.infrastructure
import com.arman.bank.authservice.domain.*
import com.arman.bank.rpc.user.bridges.v1.*
import com.arman.bank.rpc.sso.v1.*
import com.arman.bank.runtime.rpc.*
import spock.lang.Shared
import spock.lang.Specification
import java.time.*

class AuthOutboundRpcSpec extends Specification {
    @Shared RpcTestCertificates certificates
    def setupSpec(){certificates=new RpcTestCertificates()}
    def cleanupSpec(){certificates?.close()}
    def settings(Map overrides=[:]){AuthOutboundSettings.from(certificates.environment('client',[
        USER_GRPC_TARGET:'localhost:9091',USER_PRIMARY_GRPC_TARGET:'localhost:9092',SSO_GRPC_TARGET:'localhost:9093']+overrides))}
    def 'default HTTP ignores dormant RPC targets and never opens transport material'(){
        expect:
        !AuthOutboundSettings.from([USER_PRIMARY_GRPC_TARGET:'not a valid endpoint',SSO_GRPC_TARGET:'also invalid']).selected()
    }
    def 'primary is explicit host pinned and never falls back to general User target'(){
        expect:
        settings().primary(URI.create('http://localhost:8080')).port()==9092
        settings().user(URI.create('http://localhost:8080')).port()==9091
        when:
        settings([USER_PRIMARY_GRPC_TARGET:'other-host:9090']).primary(URI.create('http://localhost:8080'))
        then:
        thrown(IllegalArgumentException)
        when:
        settings([USER_PRIMARY_GRPC_TARGET:'']).primary(URI.create('http://localhost:8080'))
        then:
        thrown(IllegalArgumentException)
    }
    def 'typed current fields preserve false and null tuple instead of default zero'(){
        given:
        def value=UserRevision.newBuilder().setProfileId(UUID.randomUUID().toString()).setShardId('primary').setBaselineGeneration(1).setContactMutationRevision(0).setProjectionPresent(false).build()
        when:
        def fields=GrpcUserBridges.decode(value,LiveUserRevision.USER,['projection_revision','phone_contact_version','verification_epoch'] as Set)
        then:
        fields.projection_present==false
        fields.projection_revision==null&&fields.phone_contact_version==null&&fields.verification_epoch==null
        LiveUserRevision.user(fields)==fields
        when:
        GrpcUserBridges.decode(value.toBuilder().clearProjectionPresent().build(),LiveUserRevision.USER,['projection_revision','phone_contact_version','verification_epoch'] as Set)
        then:
        thrown(IllegalStateException)
    }
    def 'provider facts preserve negative flags and explicit nullable contact with relative lifetime'(){
        given:
        def binding=new LoginProof.Binding('https://issuer.example/realm','subject','client','session')
        def value=CodeSessionFacts.newBuilder().setBinding(SessionBinding.newBuilder().setIssuer(binding.issuer()).setSubject(binding.subject()).setClientId(binding.clientId()).setUserSessionId(binding.userSessionId()))
            .setUsername('+971501234567').setEmail(NullableText.newBuilder().setNullValue(true)).setPhoneNumber(NullableText.newBuilder().setNullValue(true))
            .setEnabled(false).setUserSessionActive(false).setClientSessionActive(true).setObservedAt('2030-01-01T00:00:00Z').setValidUntil('2030-01-01T00:00:05Z').build()
        when:
        def facts=GrpcSsoObservations.facts(binding,value)
        then:
        !facts.enabled()&&!facts.userSessionActive()&&facts.clientSessionActive()
        facts.email()==null&&facts.phone()==null
        when:
        GrpcSsoObservations.facts(binding,value.toBuilder().setEmail(NullableText.defaultInstance).build())
        then:
        thrown(LoginProof.Failure)
        when:
        GrpcSsoObservations.facts(binding,value.toBuilder().setValidUntil('2030-01-01T00:00:01Z').build())
        then:
        thrown(LoginProof.Failure)
        when:
        GrpcSsoObservations.facts(binding,value.toBuilder().clearEnabled().build())
        then:
        thrown(LoginProof.Failure)
    }
    def 'unknown resolution status is never release authority'(){
        when:
        GrpcUserBridges.decode(ResolveResult.newBuilder().setMigrationId(UUID.randomUUID().toString()).setDecisionId(UUID.randomUUID().toString()).setStateValue(127).build(),['migration_id','decision_id','state'],[] as Set)
        then:
        thrown(IllegalStateException)
    }
    def 'enabled legacy RPC configuration retains strict independent technical TLS credentials'(){
        given:
        def tls=certificates.environment('client',[RPC_TLS_TRUSTSTORE_PASSWORD:'synthetic-distinct-trust-password',RPC_TLS_KEYSTORE_PASSWORD:'synthetic-distinct-store-password',RPC_TLS_KEY_PASSWORD:'synthetic-distinct-entry-password'])
        tls.remove('INTERNAL_AUTH_KEY')
        def environment=LegacyMigrationConfigurationSpec.environment()+tls
        when:
        def selected=LegacyMigrationConfiguration.from(environment,[:])
        then:
        selected.enabled&&selected.outbound.selected()
        // Configuration validation only: these password strings do not open the original synthetic keystores.
        when:
        environment.RPC_TLS_KEY_PASSWORD=environment.RPC_TLS_KEYSTORE_PASSWORD
        LegacyMigrationConfiguration.from(environment,[:])
        then:
        thrown(IllegalArgumentException)
    }
}
