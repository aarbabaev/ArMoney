package com.arman.bank.appgateway

import com.arman.bank.rpc.user.v1.Profile
import com.arman.bank.rpc.payment.v1.*
import com.arman.bank.rpc.payment.v1.Currency
import spock.lang.Specification

class GatewayRpcClientsSpec extends Specification {
    final UUID owner = UUID.randomUUID()
    def 'HTTP default opens no RPC channels or required targets'() {
        expect: GatewayRpcClients.open([:]) == null
    }
    def 'canonical public UUID syntax accepts uppercase while malformed wire UUID is rejected'() {
        given: def id = 'abcdef12-1234-1234-1234-123456789abc'
        expect: GatewayRpcClients.publicUuid(id.toUpperCase(Locale.ROOT)) == id
        when: RpcJsonViews.uuid(id.toUpperCase(Locale.ROOT))
        then: thrown(GatewayRpcClients.InvalidReply)
        when: GatewayRpcClients.publicUuid('1-1-1-1-1')
        then: thrown(IllegalArgumentException)
    }
    def 'nullable profile phone and explicitly false verification survive JSON mapping including Unicode names'() {
        given:
        def name = '\uD83D\uDE00' * 100
        def profile = Profile.newBuilder().setId(UUID.randomUUID().toString()).setIdentityId(owner.toString()).setDisplayName(name).setPhoneVerified(false).build()
        expect:
        RpcJsonViews.profile(profile, owner).phone_number == null
        RpcJsonViews.profile(profile, owner).phone_verified == false
        RpcJsonViews.profile(profile, owner).display_name == name
    }
    def 'profile rejects absent boolean cross owner and ungrounded verified phone: #mode'() {
        given:
        def profile = Profile.newBuilder().setId(UUID.randomUUID().toString()).setIdentityId(mode == 'cross-owner' ? UUID.randomUUID().toString() : owner.toString()).setDisplayName('Owner')
        if (mode != 'absent-boolean') profile.setPhoneVerified(mode == 'verified-no-phone')
        when: RpcJsonViews.profile(profile.build(), owner)
        then: thrown(GatewayRpcClients.InvalidReply)
        where: mode << ['absent-boolean', 'cross-owner', 'verified-no-phone']
    }
    Payment.Builder payment() {
        Payment.newBuilder().setId(UUID.randomUUID().toString()).setRequesterId(owner.toString()).setRecipientId(UUID.randomUUID().toString())
            .setSourceWalletId(UUID.randomUUID().toString()).setDestinationWalletId(UUID.randomUUID().toString())
            .setRecipientPhone('+971501234567').setCurrency(Currency.AED).setAmountMinor(Long.MAX_VALUE)
            .setStatus(PaymentStatus.COMPLETED).setCreatedAt('2026-01-01T00:00:00Z').setUpdatedAt('2026-01-01T00:00:01Z')
    }
    def 'payment preserves exact int64 fils enum names null reason and timestamps'() {
        given: def payment = payment().build()
        when: def result = RpcJsonViews.payment(payment, owner)
        then:
        result.amount_minor == Long.MAX_VALUE
        result.currency == 'AED'
        result.status == 'COMPLETED'
        result.rejection_reason == null
        result.created_at == '2026-01-01T00:00:00Z'
    }
    def 'malformed typed financial reply cannot become public success: #mode'() {
        given:
        def payment = payment()
        switch (mode) {
            case 'unknown-status': payment.setStatusValue(99); break
            case 'unknown-currency': payment.setCurrencyValue(99); break
            case 'missing-amount': payment.clearAmountMinor(); break
            case 'zero-amount': payment.setAmountMinor(0); break
            case 'bad-timestamp': payment.setCreatedAt('invalid'); break
            case 'pending-reason': payment.setStatus(PaymentStatus.PENDING).setRejectionReason(PaymentRejectionReason.BALANCE_LIMIT); break
            case 'rejected-no-reason': payment.setStatus(PaymentStatus.REJECTED); break
            case 'cross-owner': payment.setRequesterId(UUID.randomUUID().toString()); break
            case 'recipient-pending': payment.setRequesterId(UUID.randomUUID().toString()).setRecipientId(owner.toString()).setStatus(PaymentStatus.PENDING); break
        }
        when: RpcJsonViews.payment(payment.build(), owner)
        then: thrown(GatewayRpcClients.InvalidReply)
        where: mode << ['unknown-status', 'unknown-currency', 'missing-amount', 'zero-amount', 'bad-timestamp', 'pending-reason', 'rejected-no-reason', 'cross-owner', 'recipient-pending']
    }
    def 'notification optional read time explicit type and exact fils retain public shape'() {
        given:
        def value = Notification.newBuilder().setId(UUID.randomUUID().toString()).setPaymentId(UUID.randomUUID().toString())
            .setType(NotificationType.PAYMENT_COMPLETED).setCurrency(Currency.AED).setAmountMinor(105).setCreatedAt('2026-01-01T00:00:00Z').build()
        expect:
        RpcJsonViews.notification(value).read_at == null
        RpcJsonViews.notification(value).amount_minor == 105L
        RpcJsonViews.notification(value).type == 'PAYMENT_COMPLETED'
        when: RpcJsonViews.notification(value.toBuilder().clearType().build())
        then: thrown(GatewayRpcClients.InvalidReply)
    }
}
