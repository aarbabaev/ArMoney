package com.arman.bank.userservice

import com.arman.bank.userservice.infrastructure.*
import spock.lang.Specification

class UserAuthRpcTargetSpec extends Specification {
    def 'dedicated primary target must be explicit single authority matching existing host'() {
        expect:
        UserAuthRpcTarget.require([AUTH_PRIMARY_GRPC_TARGET:'auth-primary:9090'],new URI('http://auth-primary:8080')).host()=='auth-primary'
        !UserAuthRpcTarget.selected([:])
        UserAuthRpcTarget.selected([INTERNAL_RPC_TRANSPORT:'grpc'])
        when:
        UserAuthRpcTarget.require(settings,new URI('http://auth-primary:8080'))
        then:
        thrown(IllegalArgumentException)
        where:
        settings << [[:],[AUTH_GRPC_TARGET:'auth-primary:9090'],[AUTH_PRIMARY_GRPC_TARGET:'auth-service:9090'],
            [AUTH_PRIMARY_GRPC_TARGET:'auth-primary:9090,auth-other:9090'],[AUTH_PRIMARY_GRPC_TARGET:'http://auth-primary:9090'],
            [AUTH_PRIMARY_GRPC_TARGET:'auth-primary:0']]
    }
    def 'conflicting existing Auth primary hosts fail before client construction'() {
        given:
        def migration=new MigrationBaselineConfiguration(true,[auth:['synthetic-stage-key-at-least-32-characters']],[auth:['synthetic-publication-key-at-least-32-characters']],new URI('http://auth-primary:8080'),'synthetic-decision-key-at-least-32-characters')
        def live=new LiveUserRevisionConfiguration(true,[auth:['synthetic-current-key-at-least-32-characters']],new URI('http://different-primary:8080'),'user','synthetic-mutation-key-at-least-32-characters')
        when:
        UserAuthRpcTarget.validatePrimaries(migration,live)
        then:
        thrown(IllegalArgumentException)
    }
}
