package com.arman.bank.paymentservice

import com.arman.bank.paymentservice.domain.*
import com.arman.bank.paymentservice.infrastructure.*
import com.arman.bank.rpc.auth.v1.*
import com.arman.bank.rpc.user.v1.UserRpcGrpc
import com.arman.bank.rpc.wallet.v1.WalletRpcGrpc
import com.arman.bank.rpc.ledger.v1.LedgerRpcGrpc
import com.arman.bank.runtime.rpc.*
import io.grpc.stub.StreamObserver
import spock.lang.Shared
import spock.lang.Specification
import spock.util.concurrent.PollingConditions
import java.time.Instant
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicBoolean

/** Actual mTLS pools with synthetic contacts/results: transport evidence, never financial acceptance. */
class GrpcPaymentPoolsSpec extends Specification {
    @Shared RpcTestCertificates certificates
    List<RpcServerHost> hosts=[]
    List<HttpPaymentPeers> postingClients=[]
    GrpcNotificationContacts contacts
    GrpcPaymentPeers peers
    UUID requester=UUID.randomUUID()
    def setupSpec() { certificates=new RpcTestCertificates() }
    def cleanupSpec() { certificates?.close() }
    def cleanup() { contacts?.close();peers?.close();postingClients.each { it.close() };hosts.reverseEach { it.close() } }
    def host(io.grpc.BindableService... services) {
        def h=RpcServerHost.start(certificates.config('server.p12',[INTERNAL_GRPC_PORT:RpcTestCertificates.availablePort().toString()]),{true},services.toList())
        hosts.add(h)
        return "localhost:${h.port()}".toString()
    }
    def posting() {
        def client=new HttpPaymentPeers('http://localhost:1','http://localhost:1','http://localhost:1','synthetic-payment-key-at-least-32-characters')
        postingClients.add(client)
        return client
    }
    def payment() {
        def request=new PaymentRequest(UUID.randomUUID(),UUID.randomUUID(),'+971501234567','AED',125L)
        new Payment(UUID.randomUUID(),requester,request,UUID.randomUUID(),UUID.randomUUID(),UUID.randomUUID(),request.hash(),'PENDING',null,Instant.now(),Instant.now())
    }
    def 'plural-only contacts independently select exact Auth and User services over real TLS'() {
        given:
        def identity=requester
        def authCalls=new AtomicInteger()
        def userCalls=new AtomicInteger()
        def auth=host(new AuthRpcGrpc.AuthRpcImplBase() {
            @Override void getEmailContact(EmailContactRequest r,StreamObserver<EmailContactReply> o) {
                assert RpcIdentity.requireRequester()==identity
                assert r.targetIdentityId==identity.toString()
                authCalls.incrementAndGet()
                o.onNext(EmailContactReply.newBuilder().setContact(EmailContact.newBuilder().setEmail('synthetic@example.test').setVerified(true)).build());o.onCompleted()
            }
        })
        def user=host(new UserRpcGrpc.UserRpcImplBase() {
            @Override void getProfile(com.arman.bank.rpc.user.v1.Empty r,StreamObserver<com.arman.bank.rpc.user.v1.ProfileReply> o) {
                assert RpcIdentity.requireRequester()==identity
                userCalls.incrementAndGet()
                o.onNext(com.arman.bank.rpc.user.v1.ProfileReply.newBuilder().setProfile(com.arman.bank.rpc.user.v1.Profile.newBuilder()
                    .setIdentityId(identity.toString()).setDisplayName('Synthetic')).build());o.onCompleted()
            }
        })
        // Each first endpoint is healthy for the other service only. Neither singular target exists.
        contacts=new GrpcNotificationContacts(certificates.config('client.p12'),
            [INTERNAL_RPC_BALANCING_ENABLED:'true',AUTH_GRPC_TARGETS:"$user,$auth".toString(),USER_GRPC_TARGETS:"$auth,$user".toString()],true)
        expect:
        new PollingConditions(timeout:12,delay:0.1).eventually {
            assert contacts.recipient(requester).displayName()=='Synthetic'
        }
        authCalls.get()>0
        userCalls.get()>0
    }
    def 'wrong-service healthy endpoint cannot establish SMS absence or contact success'() {
        given:
        def user=host(new UserRpcGrpc.UserRpcImplBase() {})
        contacts=new GrpcNotificationContacts(certificates.config('client.p12'),
            [INTERNAL_RPC_BALANCING_ENABLED:'true',AUTH_GRPC_TARGETS:user],false)
        when:
        contacts.contact(requester)
        then:
        thrown(IOException)
        when:
        contacts.recipient(requester)
        then:
        thrown(IOException)
    }
    def 'plural-only ledger lookup distinguishes explicit absence from unavailable without replay'() {
        given:
        def fail=new AtomicBoolean(false)
        def calls=new AtomicInteger()
        def p=payment()
        def ledger=host(new LedgerRpcGrpc.LedgerRpcImplBase() {
            @Override void getConfirmedResult(com.arman.bank.rpc.ledger.v1.PaymentIdRequest r,
                    StreamObserver<com.arman.bank.rpc.ledger.v1.ConfirmedResultReply> o) {
                assert r.paymentId==p.id().toString()
                assert RpcIdentity.requireRequester()==p.requesterId()
                calls.incrementAndGet()
                if(fail.get()) {o.onError(io.grpc.Status.UNAVAILABLE.asRuntimeException());return}
                o.onNext(com.arman.bank.rpc.ledger.v1.ConfirmedResultReply.newBuilder().setRejection(
                    com.arman.bank.rpc.ledger.v1.Rejection.newBuilder().setCode(com.arman.bank.rpc.ledger.v1.RejectionCode.NOT_FOUND_REJECTED)).build());o.onCompleted()
            }
        })
        def user=host(new UserRpcGrpc.UserRpcImplBase() {})
        def wallet=host(new WalletRpcGrpc.WalletRpcImplBase() {})
        peers=new GrpcPaymentPeers(certificates.config('client.p12'),[INTERNAL_RPC_BALANCING_ENABLED:'true',
            USER_GRPC_TARGETS:user,WALLET_GRPC_TARGETS:wallet,LEDGER_GRPC_TARGETS:"$user,$ledger".toString()],posting())
        new PollingConditions(timeout:12,delay:0.1).eventually { assert peers.lookup(p).empty }
        int before=calls.get()
        fail.set(true)
        when:
        peers.lookup(p)
        then:
        thrown(io.grpc.StatusRuntimeException)
        calls.get()==before+1
        // The typed ledger transport has no mutating posting method to pool/replay.
        LedgerRpcGrpc.getServiceDescriptor().methods.every { !it.bareMethodName.toLowerCase().contains('post') }
    }
    def 'enabled contact pool rejects missing malformed or duplicate plural membership at startup'() {
        given:
        def env=[INTERNAL_RPC_BALANCING_ENABLED:'true',AUTH_GRPC_TARGET:'localhost:1234']
        if(value!=null) env.AUTH_GRPC_TARGETS=value
        when:
        contacts=new GrpcNotificationContacts(certificates.config('client.p12'),env,false)
        then:
        thrown(IllegalArgumentException)
        where:
        value << [null,'','https://localhost:1234','localhost:1234,','localhost:1234,LOCALHOST:1234']
    }
    def 'enabled payment pool requires every destination plural without singular fallback'() {
        given:
        def env=[INTERNAL_RPC_BALANCING_ENABLED:'true',USER_GRPC_TARGETS:'localhost:1234',
            WALLET_GRPC_TARGETS:'localhost:1235',LEDGER_GRPC_TARGETS:'localhost:1236',
            USER_GRPC_TARGET:'localhost:1234',WALLET_GRPC_TARGET:'localhost:1235',LEDGER_GRPC_TARGET:'localhost:1236']
        env.remove(missing)
        when:
        peers=new GrpcPaymentPeers(certificates.config('client.p12'),env,posting())
        then:
        thrown(IllegalArgumentException)
        where:
        missing << ['USER_GRPC_TARGETS','WALLET_GRPC_TARGETS','LEDGER_GRPC_TARGETS']
    }
}
