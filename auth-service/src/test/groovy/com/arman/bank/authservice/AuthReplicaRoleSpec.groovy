package com.arman.bank.authservice

import com.arman.bank.authservice.application.*
import com.arman.bank.authservice.infrastructure.AuthReplicaRole
import spock.lang.Specification
import spock.lang.Unroll
import java.util.concurrent.atomic.AtomicInteger

class AuthReplicaRoleSpec extends Specification {
    def 'default preserves primary ownership and explicit secondary starts no maintenance groups'(){
        given:
        def calls=[]
        Runnable[] groups=(0..<5).collect{int index -> {calls << index} as Runnable} as Runnable[]
        when:AuthReplicaRole.from([:]).startBackgroundWorkers(groups)
        then:calls==[0,1,2,3,4]
        when:calls.clear();AuthReplicaRole.from([AUTH_REPLICA_ROLE:'secondary']).startBackgroundWorkers(groups)
        then:calls.empty
    }
    @Unroll
    def 'invalid replica selection fails closed: #value'(){
        when:AuthReplicaRole.from([AUTH_REPLICA_ROLE:value])
        then:thrown(IllegalArgumentException)
        where:value << ['', 'PRIMARY', ' secondary', 'standby', 'true']
    }
    def 'secondary keeps managed request service and closes observer without scheduling cleanup'(){
        given:
        def service=new ManagedBankingService(false,Mock(ManagedBankingStore),Mock(CodeConfirmationObservations),{issuer,client->false} as ManagedBankingService.PairScope)
        def cleanups=new AtomicInteger();def closes=new AtomicInteger()
        def resources=new Main.ManagedResources(service,{cleanups.incrementAndGet()} as Runnable,{closes.incrementAndGet()} as Runnable)
        when:AuthReplicaRole.SECONDARY.startBackgroundWorkers(resources::start)
        then:resources.service().is(service);cleanups.get()==0;closes.get()==0
        when:resources.close();resources.close()
        then:cleanups.get()==0;closes.get()==1
        cleanup:resources.close()
    }
}
