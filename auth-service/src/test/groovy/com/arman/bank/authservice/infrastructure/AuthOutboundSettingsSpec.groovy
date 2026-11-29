package com.arman.bank.authservice.infrastructure

import spock.lang.Specification

class AuthOutboundSettingsSpec extends Specification {
    def 'foreign null remains available for owner validation without eager RPC rejection'(){
        given:def source=[AUTH_SSO_CODE_INTENT_CONFIRMATION_ENABLED:null,AUTH_REGISTRATION_ELIGIBILITY_GRANTS_ENABLED:null]
        when:def outbound=AuthOutboundSettings.from(source)
        then:!outbound.selected()
        outbound.environment.containsKey('AUTH_SSO_CODE_INTENT_CONFIRMATION_ENABLED')
        outbound.environment.AUTH_SSO_CODE_INTENT_CONFIRMATION_ENABLED==null
        outbound.environment.AUTH_REGISTRATION_ELIGIBILITY_GRANTS_ENABLED==null
        outbound.toString()=='AuthOutboundSettings[redacted]'
    }
    def 'snapshot is independent immutable and does not discard foreign explicit null'(){
        given:def source=[USER_GRPC_TARGET:'original:9090',FOREIGN_CONFIG_KEY:null]
        def outbound=AuthOutboundSettings.from(source)
        when:source.USER_GRPC_TARGET='changed:9090';source.FOREIGN_CONFIG_KEY='changed'
        then:outbound.environment.USER_GRPC_TARGET=='original:9090'
        outbound.environment.containsKey('FOREIGN_CONFIG_KEY')&&outbound.environment.FOREIGN_CONFIG_KEY==null
        when:outbound.environment.put('USER_GRPC_TARGET','mutated:9090')
        then:thrown(UnsupportedOperationException)
    }
    def 'explicit null owned transport settings fail generically #name'(){
        when:AuthOutboundSettings.from([(name):null])
        then:def failure=thrown(IllegalArgumentException)
        failure.message=='Invalid Auth RPC configuration';failure.cause==null
        where:name << ['INTERNAL_GRPC_ENABLED','INTERNAL_RPC_TRANSPORT','INTERNAL_GRPC_PORT','INTERNAL_AUTH_KEY',
            'RPC_TLS_KEYSTORE_LOCATION','RPC_TLS_KEY_PASSWORD','INTERNAL_RPC_BALANCING_ENABLED']
    }
    def 'owned RPC flag literals remain strict #name #value'(){
        when:AuthOutboundSettings.from([(name):value])
        then:thrown(IllegalArgumentException)
        where:
        name | value
        'INTERNAL_GRPC_ENABLED' | ''
        'INTERNAL_GRPC_ENABLED' | 'TRUE'
        'INTERNAL_GRPC_ENABLED' | ' true'
        'INTERNAL_RPC_TRANSPORT' | ''
        'INTERNAL_RPC_TRANSPORT' | 'GRPC'
        'INTERNAL_RPC_TRANSPORT' | 'grpc '
    }
}
