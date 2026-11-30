package com.arman.bank.walletservice

import com.arman.bank.rpc.ledger.v1.*
import com.arman.bank.runtime.rpc.*
import com.arman.bank.walletservice.domain.Wallet
import com.arman.bank.walletservice.infrastructure.GrpcLedgerAccounts
import io.grpc.Status
import io.grpc.stub.StreamObserver
import spock.lang.Shared
import spock.lang.Specification
import spock.util.concurrent.PollingConditions
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/** Real mTLS transport/configuration evidence only; no ledger balance/posting proof. */
class GrpcLedgerPoolSpec extends Specification {
    @Shared RpcTestCertificates certificates
    List<RpcServerHost> hosts = []
    GrpcLedgerAccounts client
    def setupSpec() { certificates = new RpcTestCertificates() }
    def cleanupSpec() { certificates?.close() }
    def cleanup() { client?.close(); hosts.reverseEach { it.close() } }

    def 'invalid pool startup configuration fails closed before calls'() {
        when:
        client = new GrpcLedgerAccounts(certificates.config('client.p12'), environment)
        then:
        thrown(IllegalArgumentException)
        where:
        environment << [
            [:],
            [INTERNAL_RPC_BALANCING_ENABLED: 'false', LEDGER_GRPC_TARGET: 'invalid', LEDGER_GRPC_TARGETS: 'localhost:9090'],
            [INTERNAL_RPC_BALANCING_ENABLED: 'TRUE', LEDGER_GRPC_TARGET: 'localhost:9090'],
            [INTERNAL_RPC_BALANCING_ENABLED: 'true', LEDGER_GRPC_TARGET: 'localhost:9090'],
            [INTERNAL_RPC_BALANCING_ENABLED: 'true', LEDGER_GRPC_TARGETS: ''],
            [INTERNAL_RPC_BALANCING_ENABLED: 'true', LEDGER_GRPC_TARGETS: 'localhost:9090,LOCALHOST:9090'],
            [INTERNAL_RPC_BALANCING_ENABLED: 'true', LEDGER_GRPC_TARGETS: (1..9).collect { "localhost:${9090 + it}" }.join(',')]
        ]
    }

    def 'default singleton ignores plural targets and retains legacy construction'() {
        when:
        client = new GrpcLedgerAccounts(certificates.config('client.p12'),
            [LEDGER_GRPC_TARGET: 'localhost:9090', LEDGER_GRPC_TARGETS: 'invalid'])
        then:
        noExceptionThrown()
    }

    def 'healthy plural-only pool never reissues an uncertain OpenAccount automatically'() {
        given:
        def wallet = new Wallet(UUID.randomUUID(), UUID.randomUUID(), 'AED', 'ACTIVE')
        def accountId = UUID.randomUUID()
        def readyWallet = new Wallet(wallet.id(), wallet.ownerId(), 'AED', 'ACTIVE', 'READY', accountId)
        def attempts = new AtomicInteger()
        def unexpectedSecond = new CountDownLatch(1)
        def observed = Collections.synchronizedList([])
        2.times {
            def adapter = new LedgerRpcGrpc.LedgerRpcImplBase() {
                @Override void openAccount(OpenAccountRequest request, StreamObserver<AccountReply> observer) {
                    observed.add([request.walletId, RpcIdentity.requireRequester(), request.currency])
                    if (attempts.incrementAndGet() > 1) unexpectedSecond.countDown()
                    // Model a response lost after acceptance; no financial success is asserted.
                    observer.onError(Status.UNAVAILABLE.asRuntimeException())
                }
                @Override void getAccount(AccountIdRequest request, StreamObserver<AccountReply> observer) {
                    observer.onNext(AccountReply.newBuilder().setAccount(Account.newBuilder()
                        .setId(accountId.toString()).setWalletId(wallet.id().toString())
                        .setOwnerId(wallet.ownerId().toString()).setCurrency(Currency.AED).setBalanceMinor(9)).build())
                    observer.onCompleted()
                }
            }
            hosts.add(RpcServerHost.start(certificates.config('server.p12',
                [INTERNAL_GRPC_PORT: RpcTestCertificates.availablePort().toString()]), { true }, [adapter]))
        }
        client = new GrpcLedgerAccounts(certificates.config('client.p12'),
            [INTERNAL_RPC_BALANCING_ENABLED: 'true', LEDGER_GRPC_TARGET: 'deliberately-invalid-unused',
             LEDGER_GRPC_TARGETS: hosts.collect { "localhost:${it.port()}" }.join(',')])
        new PollingConditions(timeout: 10, delay: 0.1).eventually { assert client.balance(readyWallet) == 9 }
        when:
        client.provision(wallet)
        then:
        thrown(IOException)
        !unexpectedSecond.await(3, TimeUnit.SECONDS)
        attempts.get() == 1
        observed == [[wallet.id().toString(), wallet.ownerId(), Currency.AED]]
    }
}
