package com.arman.bank.ledgerservice

import com.arman.bank.ledgerservice.application.LedgerService
import com.arman.bank.ledgerservice.domain.Transfer
import com.arman.bank.ledgerservice.infrastructure.*
import com.arman.bank.rpc.ledger.v1.*
import com.arman.bank.runtime.Database
import com.arman.bank.runtime.rpc.*
import io.grpc.Status
import io.grpc.StatusRuntimeException
import org.testcontainers.containers.PostgreSQLContainer
import spock.lang.Shared
import spock.lang.Specification
import java.time.Duration

/** Real Netty mTLS and migrated disposable PostgreSQL; no posting RPC or live funding. */
class LedgerRpcIntegrationSpec extends Specification {
    @Shared RpcTestCertificates certificates
    PostgreSQLContainer postgres
    Database db
    RpcServerHost host
    RpcChannels channel
    LedgerService service
    LedgerReads reads
    UUID alice = UUID.randomUUID()
    UUID bob = UUID.randomUUID()
    def setupSpec() { certificates = new RpcTestCertificates() }
    def cleanupSpec() { certificates?.close() }
    def setup() {
        postgres = new PostgreSQLContainer('postgres:17.6-alpine')
        postgres.start()
        db = new Database(postgres.jdbcUrl, postgres.username, postgres.password)
        start(new LedgerService(new PostgresLedger(db)))
    }
    def start(LedgerService application, LedgerRecoveryFence recovery = new LedgerRecoveryFence(false)) {
        service = application
        host = RpcServerHost.start(certificates.config('server.p12',
            [INTERNAL_GRPC_PORT: RpcTestCertificates.availablePort().toString()]), db::ready, [new LedgerRpcAdapter(service, recovery)])
        channel = RpcChannels.open(certificates.config('client.p12'), new RpcEndpoint('localhost', host.port()))
    }
    def cleanup() { channel?.close(); host?.close(); reads?.close(); db?.close(); postgres?.stop() }
    def stub(UUID owner = alice) {
        RpcCalls.bounded(RpcCalls.withContext(LedgerRpcGrpc.newBlockingStub(channel.channel()), owner, null, null), Duration.ofSeconds(5))
    }
    static OpenAccountRequest open(UUID wallet) { OpenAccountRequest.newBuilder().setWalletId(wallet.toString()).setCurrency(Currency.AED).build() }
    static AccountIdRequest account(String id) { AccountIdRequest.newBuilder().setAccountId(id).build() }
    static PaymentIdRequest payment(UUID id) { PaymentIdRequest.newBuilder().setPaymentId(id.toString()).build() }

    def 'provisioning replay restart and owner isolation retain zero balance and immutable wallet mapping'() {
        given:
        def wallet = UUID.randomUUID()
        when:
        def first = stub().openAccount(open(wallet)).account
        then:
        first.hasBalanceMinor() && first.balanceMinor == 0L
        first.ownerId == alice.toString()
        first.currency == Currency.AED
        stub().openAccount(open(wallet)).account == first
        stub(bob).openAccount(open(wallet)).rejection.code == RejectionCode.IDEMPOTENCY_CONFLICT
        stub(bob).getAccount(account(first.id)).rejection.code == RejectionCode.NOT_FOUND_REJECTED
        stub().getAccount(account(first.id)).account == first
        when:
        channel.close(); host.close(); db.close()
        db = new Database(postgres.jdbcUrl, postgres.username, postgres.password)
        start(new LedgerService(new PostgresLedger(db)))
        then:
        stub().openAccount(open(wallet)).account == first
        stub(bob).getAccount(account(first.id)).rejection.code == RejectionCode.NOT_FOUND_REJECTED
        db.transaction { it.fetchOne('select count(*) from accounts where wallet_id = ?', wallet).get(0, Integer) } == 1
    }

    def 'confirmed reads retain full int64 rejection and requester privacy without inventing financial success'() {
        given:
        def debit = service.open(alice, UUID.randomUUID(), 'AED')
        def credit = service.open(bob, UUID.randomUUID(), 'AED')
        def command = new Transfer(UUID.randomUUID(), debit.id(), credit.id(), java.util.Currency.getInstance('AED'), Long.MAX_VALUE)
        service.post(alice, command)
        when:
        def reply = stub().getConfirmedResult(payment(command.paymentId()))
        then:
        reply.hasConfirmedResult()
        reply.confirmedResult.hasAmountMinor() && reply.confirmedResult.amountMinor == Long.MAX_VALUE
        reply.confirmedResult.outcome == TransferOutcome.INSUFFICIENT_FUNDS
        stub().getConfirmedResult(payment(command.paymentId())) == reply
        stub(bob).getConfirmedResult(payment(command.paymentId())).rejection.code == RejectionCode.NOT_FOUND_REJECTED
        stub().getConfirmedResult(payment(UUID.randomUUID())).rejection.code == RejectionCode.NOT_FOUND_REJECTED
        db.transaction { it.fetchOne('select count(*) from transfers').get(0, Integer) } == 0
    }

    def 'required presence malformed identifiers and unknown currency reject explicitly'() {
        expect:
        stub().openAccount(OpenAccountRequest.defaultInstance).rejection.code == RejectionCode.BAD_REQUEST_REJECTED
        stub().getAccount(AccountIdRequest.defaultInstance).rejection.code == RejectionCode.BAD_REQUEST_REJECTED
        stub().getConfirmedResult(PaymentIdRequest.defaultInstance).rejection.code == RejectionCode.BAD_REQUEST_REJECTED
        stub().getAccount(account('1-1-1-1-1')).rejection.code == RejectionCode.INVALID_REQUEST
        stub().openAccount(open(UUID.randomUUID()).toBuilder().setCurrencyValue(999).build()).rejection.code == RejectionCode.INVALID_REQUEST
        stub().openAccount(open(UUID.randomUUID()).toBuilder().setCurrency(Currency.CURRENCY_UNSPECIFIED).build()).rejection.code == RejectionCode.INVALID_REQUEST
    }

    def 'service credentials never replace trusted requester identity'() {
        when:
        stub(null).openAccount(open(UUID.randomUUID()))
        then:
        def failure = thrown(StatusRuntimeException)
        failure.status.code == Status.Code.UNAUTHENTICATED
        db.transaction { it.fetchOne('select count(*) from accounts').get(0, Integer) } == 0
    }

    def 'committed result remains uncertain when synchronous durability cannot be confirmed'() {
        given:
        def debit = service.open(alice, UUID.randomUUID(), 'AED')
        def credit = service.open(bob, UUID.randomUUID(), 'AED')
        def command = new Transfer(UUID.randomUUID(), debit.id(), credit.id(), java.util.Currency.getInstance('AED'), 1L)
        service.post(alice, command)
        channel.close(); host.close()
        reads = new LedgerReads(db, '', postgres.username, postgres.password, true)
        start(new LedgerService(new PostgresLedger(db, reads)))
        when:
        def reply = stub().getConfirmedResult(payment(command.paymentId()))
        then:
        !reply.hasConfirmedResult()
        reply.rejection.code == RejectionCode.SERVICE_UNAVAILABLE
        new LedgerService(new PostgresLedger(db)).result(alice, command.paymentId()).get().outcome().name() == 'INSUFFICIENT_FUNDS'
    }
    def 'shared recovery fence blocks account creation while preserving owner scoped confirmed reads'() {
        given:
        def debit = service.open(alice, UUID.randomUUID(), 'AED')
        def credit = service.open(bob, UUID.randomUUID(), 'AED')
        def command = new Transfer(UUID.randomUUID(), debit.id(), credit.id(), java.util.Currency.getInstance('AED'), 1L)
        service.post(alice, command)
        channel.close(); host.close()
        def recovery = new LedgerRecoveryFence(true)
        start(new LedgerService(new PostgresLedger(db, null, recovery)), recovery)
        when:
        def reply = stub().openAccount(open(UUID.randomUUID()))
        then:
        !reply.hasAccount()
        reply.rejection.code == RejectionCode.SERVICE_UNAVAILABLE
        db.transaction { it.fetchOne('select count(*) from accounts').get(0, Integer) } == 2
        stub().getAccount(account(debit.id().toString())).account.id == debit.id().toString()
        stub(bob).getAccount(account(debit.id().toString())).rejection.code == RejectionCode.NOT_FOUND_REJECTED
        stub().getConfirmedResult(payment(command.paymentId())).confirmedResult.outcome == TransferOutcome.INSUFFICIENT_FUNDS
        stub(bob).getConfirmedResult(payment(command.paymentId())).rejection.code == RejectionCode.NOT_FOUND_REJECTED
    }
}
