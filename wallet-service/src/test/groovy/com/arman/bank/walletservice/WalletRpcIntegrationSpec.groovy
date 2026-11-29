package com.arman.bank.walletservice

import com.arman.bank.rpc.wallet.v1.*
import com.arman.bank.runtime.Database
import com.arman.bank.runtime.rpc.*
import com.arman.bank.walletservice.application.*
import com.arman.bank.walletservice.infrastructure.*
import io.grpc.Status
import io.grpc.StatusRuntimeException
import org.testcontainers.containers.PostgreSQLContainer
import spock.lang.Shared
import spock.lang.Specification
import java.time.Duration

/** Real private mTLS wire and disposable migrated PostgreSQL; no synthetic financial success. */
class WalletRpcIntegrationSpec extends Specification {
    @Shared RpcTestCertificates certificates
    PostgreSQLContainer postgres
    Database db
    PostgresWallets store
    RpcServerHost host
    RpcChannels channel
    UUID alice = UUID.randomUUID()
    UUID bob = UUID.randomUUID()
    def setupSpec() { certificates = new RpcTestCertificates() }
    def cleanupSpec() { certificates?.close() }
    def setup() {
        postgres = new PostgreSQLContainer('postgres:17.6-alpine')
        postgres.start()
        db = new Database(postgres.jdbcUrl, postgres.username, postgres.password)
        store = new PostgresWallets(db)
        LedgerBalances unavailable = { ignored -> throw new IOException('Synthetic ledger outage') } as LedgerBalances
        host = RpcServerHost.start(certificates.config('server.p12',
            [INTERNAL_GRPC_PORT: RpcTestCertificates.availablePort().toString()]), db::ready,
            [new WalletRpcAdapter(new WalletService(store), unavailable)])
        channel = RpcChannels.open(certificates.config('client.p12'), new RpcEndpoint('localhost', host.port()))
    }
    def cleanup() { channel?.close(); host?.close(); db?.close(); postgres?.stop() }
    def stub(UUID owner = alice) {
        RpcCalls.bounded(RpcCalls.withContext(WalletRpcGrpc.newBlockingStub(channel.channel()), owner, null, null), Duration.ofSeconds(5))
    }
    static CurrencyRequest aed() { CurrencyRequest.newBuilder().setCurrency(Currency.AED).build() }
    static WalletIdRequest wallet(String id) { WalletIdRequest.newBuilder().setWalletId(id).build() }

    def 'five wire methods preserve stable identity owner scope and unknown balance'() {
        when:
        def first = stub().openWallet(aed()).wallet
        def replay = stub().openWallet(aed()).wallet
        then:
        first.id == replay.id
        first.ownerId == alice.toString()
        first.status == WalletStatus.ACTIVE
        first.provisioningStatus == ProvisioningStatus.PENDING
        !first.hasLedgerAccountId()
        stub().listWallets(Empty.defaultInstance).wallets.walletsList*.id == [first.id]
        stub(bob).listWallets(Empty.defaultInstance).wallets.walletsCount == 0
        stub(null).getWallet(wallet(first.id)).wallet.id == first.id
        stub(null).findWallet(FindWalletRequest.newBuilder().setTargetOwnerId(alice.toString()).setCurrency(Currency.AED).build()).wallet.id == first.id
        stub().getBalance(wallet(first.id)).rejection.code == RejectionCode.CONFLICT_REJECTED
        stub(bob).getBalance(wallet(first.id)).rejection.code == RejectionCode.NOT_FOUND_REJECTED
        when:
        def account = UUID.randomUUID()
        store.complete(store.claim().orElseThrow(), account)
        then:
        stub().getWallet(wallet(first.id)).wallet.ledgerAccountId == account.toString()
        stub().getBalance(wallet(first.id)).rejection.code == RejectionCode.SERVICE_UNAVAILABLE
        !stub().getBalance(wallet(first.id)).hasBalance()
        when:
        db.transaction { it.execute("update wallets set status = 'CLOSED' where id = ?", UUID.fromString(first.id)) }
        then:
        stub().openWallet(aed()).wallet.status == WalletStatus.CLOSED
        stub().openWallet(aed()).wallet.id == first.id
        stub().getBalance(wallet(first.id)).rejection.code == RejectionCode.CONFLICT_REJECTED
        db.transaction { it.fetchCount(org.jooq.impl.DSL.table('wallets')) } == 1
    }

    def 'missing identity and invalid fields reject before writes'() {
        expect:
        stub().openWallet(CurrencyRequest.defaultInstance).rejection.code == RejectionCode.BAD_REQUEST_REJECTED
        stub().openWallet(CurrencyRequest.newBuilder().setCurrencyValue(99).build()).rejection.code == RejectionCode.INVALID_REQUEST
        stub().getWallet(wallet('1-1-1-1-1')).rejection.code == RejectionCode.INVALID_REQUEST
        stub().getWallet(WalletIdRequest.defaultInstance).rejection.code == RejectionCode.BAD_REQUEST_REJECTED
        stub().findWallet(FindWalletRequest.defaultInstance).rejection.code == RejectionCode.BAD_REQUEST_REJECTED
        stub().getBalance(wallet(UUID.randomUUID().toString())).rejection.code == RejectionCode.NOT_FOUND_REJECTED
        when:
        stub(null).openWallet(aed())
        then:
        def failure = thrown(StatusRuntimeException)
        failure.status.code == Status.Code.UNAUTHENTICATED
        db.transaction { it.fetchCount(org.jooq.impl.DSL.table('wallets')) } == 0
    }
}
