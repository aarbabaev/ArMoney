package com.arman.bank.runtime.rpc

import com.arman.bank.ledgerservice.application.*
import com.arman.bank.ledgerservice.infrastructure.LedgerRpcAdapter
import com.arman.bank.rpc.ledger.v1.*
import io.grpc.Context
import io.grpc.Status
import io.grpc.stub.StreamObserver
import spock.lang.Specification

class LedgerRpcAdapterSpec extends Specification {
    UUID owner = UUID.randomUUID()
    LedgerStore store = Mock()
    def adapter = new LedgerRpcAdapter(new LedgerService(store))
    def call(String method, Object request, boolean authenticated = true) {
        def result = [:]
        def observer = [onNext: { result.reply = it }, onError: { result.error = it }, onCompleted: { result.complete = true }] as StreamObserver
        def context = authenticated ? Context.current().withValue(RpcIdentity.CURRENT, new RpcIdentity(owner, null, null)) : Context.current()
        context.run { adapter."$method"(request, observer) }
        result
    }
    def 'all private methods require requester before application access'() {
        when:
        def result = call(method, request, false)
        then:
        Status.fromThrowable(result.error).code == Status.Code.UNAUTHENTICATED
        !result.complete
        0 * store._
        where:
        method << ['openAccount', 'getAccount', 'getConfirmedResult']
        request << [OpenAccountRequest.defaultInstance, AccountIdRequest.defaultInstance, PaymentIdRequest.defaultInstance]
    }
    def 'missing confirmed result is a rejection and never default POSTED'() {
        given:
        def id = UUID.randomUUID()
        store.result(owner, id) >> Optional.empty()
        when:
        def response = call('getConfirmedResult', PaymentIdRequest.newBuilder().setPaymentId(id.toString()).build()).reply
        then:
        !response.hasConfirmedResult()
        response.rejection.code == RejectionCode.NOT_FOUND_REJECTED
    }
    def 'durability exception cannot become financial success'() {
        given:
        def id = UUID.randomUUID()
        store.result(owner, id) >> { throw new IllegalStateException('Synthetic unavailable confirmation') }
        when:
        def response = call('getConfirmedResult', PaymentIdRequest.newBuilder().setPaymentId(id.toString()).build()).reply
        then:
        !response.hasConfirmedResult()
        response.rejection.code == RejectionCode.SERVICE_UNAVAILABLE
    }
    def 'recovery fence rejects provisioning before application access'() {
        given:
        adapter = new LedgerRpcAdapter(new LedgerService(store), new com.arman.bank.ledgerservice.infrastructure.LedgerRecoveryFence(true))
        when:
        def response = call('openAccount', OpenAccountRequest.newBuilder().setWalletId(UUID.randomUUID().toString()).setCurrency(Currency.AED).build()).reply
        then:
        !response.hasAccount()
        response.rejection.code == RejectionCode.SERVICE_UNAVAILABLE
        0 * store._
    }
}
