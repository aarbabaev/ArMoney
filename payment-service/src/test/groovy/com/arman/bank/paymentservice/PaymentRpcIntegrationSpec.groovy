package com.arman.bank.paymentservice

import com.arman.bank.rpc.payment.v1.*
import com.arman.bank.runtime.Database
import com.arman.bank.runtime.rpc.*
import com.arman.bank.paymentservice.application.*
import com.arman.bank.paymentservice.infrastructure.*
import io.grpc.Status
import io.grpc.StatusRuntimeException
import org.testcontainers.containers.PostgreSQLContainer
import spock.lang.Shared
import spock.lang.Specification
import java.time.Duration

/** Real mTLS and migrated isolated PostgreSQL; no posting is fabricated by this transport test. */
class PaymentRpcIntegrationSpec extends Specification {
    @Shared RpcTestCertificates certificates
    PostgreSQLContainer postgres
    Database db
    RpcServerHost host
    RpcChannels channel
    PostgresPayments store
    PaymentPeers peers
    UUID alice = UUID.randomUUID(), bob = UUID.randomUUID(), third = UUID.randomUUID()
    boolean unavailable
    def setupSpec() { certificates = new RpcTestCertificates() }
    def cleanupSpec() { certificates?.close() }
    def setup() {
        postgres = new PostgreSQLContainer('postgres:17.6-alpine'); postgres.start()
        db = new Database(postgres.jdbcUrl, postgres.username, postgres.password)
        store = new PostgresPayments(db)
        peers = Stub(PaymentPeers) {
            resolve(_, _) >> { if (unavailable) throw new IOException('synthetic outage'); new PaymentPeers.Mapping(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID()) }
            post(_) >> { throw new IOException('synthetic uncertain remote outcome') }
        }
        host = RpcServerHost.start(certificates.config('server.p12', [INTERNAL_GRPC_PORT: RpcTestCertificates.availablePort().toString()]),
            db::ready, [new PaymentRpcAdapter(new PaymentService(store, peers), 'test-payment-key-at-least-32-characters')])
        channel = RpcChannels.open(certificates.config('client.p12'), new RpcEndpoint('localhost', host.port()))
    }
    def cleanup() { channel?.close(); host?.close(); db?.close(); postgres?.stop() }
    def stub(UUID owner = alice) {
        RpcCalls.bounded(RpcCalls.withContext(PaymentRpcGrpc.newBlockingStub(channel.channel()), owner, null, null), Duration.ofSeconds(10))
    }
    def request() {
        SubmitPaymentRequest.newBuilder().setSourceWalletId(UUID.randomUUID().toString()).setRecipientId(bob.toString())
            .setRecipientPhone('+971501234567').setCurrency(Currency.AED).setAmountMinor(125).setIdempotencyKey('synthetic-key').build()
    }
    def 'admission replay owner isolation and uncertain recovery retain durable pending identity'() {
        given:
        def command = request()
        when:
        def first = stub().submitPayment(command).payment
        unavailable = true
        new PaymentWorker(store, peers).withCloseable { it.tick() }
        def replay = stub().submitPayment(command).payment
        then:
        first.status == PaymentStatus.PENDING
        replay.id == first.id
        replay.status == PaymentStatus.PENDING
        stub().submitPayment(command.toBuilder().setAmountMinor(126).build()).rejection.code == RejectionCode.IDEMPOTENCY_CONFLICT
        stub(bob).getPayment(PaymentIdRequest.newBuilder().setPaymentId(first.id).build()).rejection.code == RejectionCode.NOT_FOUND
        stub(third).listPayments(Empty.defaultInstance).payments.paymentsCount == 0
        stub().listPayments(Empty.defaultInstance).payments.paymentsList*.id == [first.id]
        stub().pagePayments(PageRequest.newBuilder().setLimit(1).build()).page.paymentsList*.id == [first.id]
        !stub().pagePayments(PageRequest.defaultInstance).page.hasNextCursor()
        stub().listNotifications(Empty.defaultInstance).notifications.notificationsCount == 0
        stub().pageNotifications(PageRequest.defaultInstance).page.notificationsCount == 0
        stub().readNotification(NotificationIdRequest.newBuilder().setNotificationId(UUID.randomUUID().toString()).build()).rejection.code == RejectionCode.NOT_FOUND
        new PostgresPayments(db).visible(alice, UUID.fromString(first.id)).get().status() == 'PENDING'
    }
    def 'required presence enum validation page validation and trusted requester fail closed'() {
        expect:
        stub().submitPayment(SubmitPaymentRequest.defaultInstance).rejection.code == RejectionCode.BAD_REQUEST_REJECTED
        stub().submitPayment(request().toBuilder().setCurrencyValue(999).build()).rejection.code == RejectionCode.INVALID_REQUEST
        stub().submitPayment(request().toBuilder().setAmountMinor(0).build()).rejection.code == RejectionCode.INVALID_REQUEST
        stub().getPayment(PaymentIdRequest.newBuilder().setPaymentId('1-1-1-1-1').build()).rejection.code == RejectionCode.INVALID_REQUEST
        stub().pagePayments(PageRequest.newBuilder().setLimit(0).build()).rejection.code == RejectionCode.INVALID_PAGE_REQUEST
        stub().pageNotifications(PageRequest.newBuilder().setCursor('invalid').build()).rejection.code == RejectionCode.INVALID_PAGE_REQUEST
        when:
        stub(null).submitPayment(request())
        then:
        def e = thrown(StatusRuntimeException)
        e.status.code == Status.Code.UNAUTHENTICATED
        store.history(alice).empty
    }
    def 'typed terminal rejection notifications and read replay share HTTP application state'() {
        given:
        def command = request()
        def first = stub().submitPayment(command).payment
        // A synthetic rejection tests transport mapping; this does not assert actual ledger execution.
        assert store.finish(store.claim().get(), PaymentPeers.Outcome.INSUFFICIENT_FUNDS)
        when:
        def replay = stub().submitPayment(command).payment
        def notifications = stub().listNotifications(Empty.defaultInstance).notifications.notificationsList
        def notificationId = notifications.first().id
        def read = stub().readNotification(NotificationIdRequest.newBuilder().setNotificationId(notificationId).build()).notification
        then:
        replay.id == first.id
        replay.status == PaymentStatus.REJECTED
        replay.rejectionReason == PaymentRejectionReason.INSUFFICIENT_FUNDS
        notifications.size() == 1
        notifications.first().type == NotificationType.PAYMENT_REJECTED
        !notifications.first().hasReadAt()
        read.hasReadAt()
        stub().readNotification(NotificationIdRequest.newBuilder().setNotificationId(notificationId).build()).notification == read
        stub(bob).readNotification(NotificationIdRequest.newBuilder().setNotificationId(notificationId).build()).rejection.code == RejectionCode.NOT_FOUND
        stub().pageNotifications(PageRequest.defaultInstance).page.notificationsList*.id == [notificationId]
    }
    def 'recovery fence preserves typed replay and reads while rejecting fresh admission before peer calls'() {
        given:
        def command = request()
        def accepted = stub().submitPayment(command).payment
        unavailable = true
        channel.close(); host.close()
        host = RpcServerHost.start(certificates.config('server.p12', [INTERNAL_GRPC_PORT: RpcTestCertificates.availablePort().toString()]),
            { false }, [new PaymentRpcAdapter(new PaymentService(new PostgresPayments(db, true), peers, true), 'test-payment-key-at-least-32-characters')])
        channel = RpcChannels.open(certificates.config('client.p12'), new RpcEndpoint('localhost', host.port()))
        when:
        def replay = stub().submitPayment(command).payment
        def rejected = stub().submitPayment(command.toBuilder().setIdempotencyKey('fresh-fenced-key').build())
        then:
        !host.isReady()
        replay.id == accepted.id
        replay.status == PaymentStatus.PENDING
        rejected.rejection.code == RejectionCode.RECOVERY_FENCED
        stub().getPayment(PaymentIdRequest.newBuilder().setPaymentId(accepted.id).build()).payment.id == accepted.id
        stub().listPayments(Empty.defaultInstance).payments.paymentsList*.id == [accepted.id]
        new PostgresPayments(db).history(alice).size() == 1
    }
}
