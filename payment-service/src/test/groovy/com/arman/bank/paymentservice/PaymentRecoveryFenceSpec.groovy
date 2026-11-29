package com.arman.bank.paymentservice

import com.arman.bank.paymentservice.application.*
import com.arman.bank.paymentservice.domain.*
import spock.lang.Specification
import java.time.Instant

class PaymentRecoveryFenceSpec extends Specification {
    def 'incident fence rejects new financial admission before remote mappings or durable writes'() {
        given:
        def store=Mock(PaymentStore)
        def peers=Mock(PaymentPeers)
        def history=Mock(PaymentHistory)
        def requester=UUID.randomUUID()
        def request=new PaymentRequest(UUID.randomUUID(),UUID.randomUUID(),'+971501234567','AED',125L)
        def service=new PaymentService(store,peers,history,true)
        when:
        service.submit(requester,'new',request)
        then:
        1 * store.findKey(requester,'new',request) >> Optional.empty()
        0 * store.create(_,_,_,_)
        0 * peers._
        0 * history._
        def failure=thrown(PaymentFailure)
        failure.status()==503
        failure.code()=='recovery_fenced'
    }
    def 'incident fence preserves durable replay and read evidence without remote commands'() {
        given:
        def store=Mock(PaymentStore)
        def peers=Mock(PaymentPeers)
        def history=Mock(PaymentHistory)
        def requester=UUID.randomUUID()
        def request=new PaymentRequest(UUID.randomUUID(),UUID.randomUUID(),'+971501234567','AED',125L)
        def p=new Payment(UUID.randomUUID(),requester,request,UUID.randomUUID(),UUID.randomUUID(),UUID.randomUUID(),request.hash(),'PENDING',null,Instant.now(),Instant.now())
        def service=new PaymentService(store,peers,history,true)
        when:
        def found=service.submit(requester,'replay',request)
        then:
        1 * store.findKey(requester,'replay',request) >> Optional.of(p)
        found==p
        0 * store.create(_,_,_,_)
        0 * peers._
        0 * history._
    }
}
