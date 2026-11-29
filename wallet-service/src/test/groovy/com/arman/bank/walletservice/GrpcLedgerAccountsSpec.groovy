package com.arman.bank.walletservice

import com.arman.bank.rpc.ledger.v1.*
import com.arman.bank.runtime.rpc.*
import com.arman.bank.walletservice.domain.Wallet
import com.arman.bank.walletservice.infrastructure.GrpcLedgerAccounts
import io.grpc.stub.StreamObserver
import spock.lang.Shared
import spock.lang.Specification

/** Transport/mapping tests only; returned values are not proof of real ledger posting. */
class GrpcLedgerAccountsSpec extends Specification {
    @Shared RpcTestCertificates certificates
    RpcServerHost host
    GrpcLedgerAccounts client
    def setupSpec() { certificates = new RpcTestCertificates() }
    def cleanupSpec() { certificates?.close() }
    def cleanup() { client?.close(); host?.close() }
    def connect(LedgerRpcGrpc.LedgerRpcImplBase adapter) {
        host = RpcServerHost.start(certificates.config('server.p12',
            [INTERNAL_GRPC_PORT: RpcTestCertificates.availablePort().toString()]), { true }, [adapter])
        client = new GrpcLedgerAccounts(certificates.config('client.p12'), new RpcEndpoint('localhost', host.port()))
    }
    def 'lost response retry retains wallet identity and validates authenticated owner'() {
        given:
        def wallet = new Wallet(UUID.randomUUID(), UUID.randomUUID(), 'AED', 'ACTIVE')
        def accountId = UUID.randomUUID()
        def seen = []
        int calls = 0
        connect(new LedgerRpcGrpc.LedgerRpcImplBase() {
            @Override void openAccount(OpenAccountRequest request, StreamObserver<AccountReply> observer) {
                seen.add([request.walletId, RpcIdentity.requireRequester()])
                if (++calls == 1) {
                    observer.onError(io.grpc.Status.UNAVAILABLE.asRuntimeException())
                    return
                }
                observer.onNext(AccountReply.newBuilder().setAccount(Account.newBuilder().setId(accountId.toString())
                    .setWalletId(wallet.id().toString()).setOwnerId(wallet.ownerId().toString())
                    .setCurrency(Currency.AED).setBalanceMinor(7)).build())
                observer.onCompleted()
            }
        })
        when:
        client.provision(wallet)
        then:
        thrown(IOException)
        when:
        def result = client.provision(wallet)
        then:
        result == accountId
        seen == [[wallet.id().toString(), wallet.ownerId()], [wallet.id().toString(), wallet.ownerId()]]
    }
    def 'account reads reject absent or mismatched authority fields instead of returning a balance'() {
        given:
        def accountId = UUID.randomUUID()
        def wallet = new Wallet(UUID.randomUUID(), UUID.randomUUID(), 'AED', 'ACTIVE', 'READY', accountId)
        connect(new LedgerRpcGrpc.LedgerRpcImplBase() {
            @Override void getAccount(AccountIdRequest request, StreamObserver<AccountReply> observer) {
                def account = Account.newBuilder().setId(accountId.toString()).setWalletId(wallet.id().toString())
                    .setOwnerId(wallet.ownerId().toString()).setCurrency(Currency.AED).setBalanceMinor(9)
                switch (invalid) {
                    case 'owner': account.setOwnerId(UUID.randomUUID().toString()); break
                    case 'wallet': account.setWalletId(UUID.randomUUID().toString()); break
                    case 'account': account.setId(UUID.randomUUID().toString()); break
                    case 'currency': account.setCurrencyValue(99); break
                    case 'missing balance': account.clearBalanceMinor(); break
                    case 'negative balance': account.setBalanceMinor(-1); break
                    case 'noncanonical': account.setId('1-1-1-1-1'); break
                }
                observer.onNext(AccountReply.newBuilder().setAccount(account).build())
                observer.onCompleted()
            }
        })
        when:
        client.balance(wallet)
        then:
        thrown(IOException)
        where:
        invalid << ['owner', 'wallet', 'account', 'currency', 'missing balance', 'negative balance', 'noncanonical']
    }
}
