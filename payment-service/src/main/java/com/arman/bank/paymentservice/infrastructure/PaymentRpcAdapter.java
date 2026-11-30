package com.arman.bank.paymentservice.infrastructure;

import com.arman.bank.paymentservice.application.*;
import com.arman.bank.paymentservice.domain.PaymentRequest;
import com.arman.bank.rpc.payment.v1.*;
import com.arman.bank.runtime.rpc.RpcIdentity;
import io.grpc.Context;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.StreamObserver;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.Supplier;

/** Typed ingress reuses the durable owner-scoped HTTP application service. */
public final class PaymentRpcAdapter extends PaymentRpcGrpc.PaymentRpcImplBase {
    private final PaymentService service;
    private final PageCursor cursors;
    public PaymentRpcAdapter(PaymentService service, String key) { this.service = service; cursors = new PageCursor(key); }
    @Override public void submitPayment(SubmitPaymentRequest r, StreamObserver<PaymentReply> o) {
        invoke(o, () -> {
            var owner = RpcIdentity.requireRequester();
            require(r.hasSourceWalletId() && r.hasRecipientId() && r.hasRecipientPhone() && r.hasCurrency()
                && r.hasAmountMinor() && r.hasIdempotencyKey());
            if (r.getCurrency() != Currency.AED) throw new IllegalArgumentException();
            return PaymentReply.newBuilder().setPayment(payment(service.submit(owner, r.getIdempotencyKey(),
                new PaymentRequest(id(r.getSourceWalletId()), id(r.getRecipientId()), r.getRecipientPhone(), "AED", r.getAmountMinor())))).build();
        }, e -> PaymentReply.newBuilder().setRejection(e).build());
    }
    @Override public void getPayment(PaymentIdRequest r, StreamObserver<PaymentReply> o) {
        invoke(o, () -> { var owner = RpcIdentity.requireRequester(); require(r.hasPaymentId());
            return PaymentReply.newBuilder().setPayment(payment(service.payment(owner, id(r.getPaymentId())))).build();
        }, e -> PaymentReply.newBuilder().setRejection(e).build());
    }
    @Override public void listPayments(Empty r, StreamObserver<PaymentsReply> o) {
        invoke(o, () -> PaymentsReply.newBuilder().setPayments(Payments.newBuilder()
            .addAllPayments(service.history(RpcIdentity.requireRequester()).stream().map(PaymentRpcAdapter::payment).toList())).build(),
            e -> PaymentsReply.newBuilder().setRejection(e).build());
    }
    @Override public void listNotifications(Empty r, StreamObserver<NotificationsReply> o) {
        invoke(o, () -> NotificationsReply.newBuilder().setNotifications(Notifications.newBuilder()
            .addAllNotifications(service.notifications(RpcIdentity.requireRequester()).stream().map(PaymentRpcAdapter::notification).toList())).build(),
            e -> NotificationsReply.newBuilder().setRejection(e).build());
    }
    @Override public void readNotification(NotificationIdRequest r, StreamObserver<NotificationReply> o) {
        invoke(o, () -> { var owner = RpcIdentity.requireRequester(); require(r.hasNotificationId());
            return NotificationReply.newBuilder().setNotification(notification(service.readNotification(owner, id(r.getNotificationId())))).build();
        }, e -> NotificationReply.newBuilder().setRejection(e).build());
    }
    @Override public void pagePayments(PageRequest r, StreamObserver<PaymentsPageReply> o) {
        invoke(o, () -> {
            var owner = RpcIdentity.requireRequester(); int limit = limit(r);
            var rows = service.historyPage(owner, before(r, owner, false), limit + 1);
            var items = rows.subList(0, Math.min(limit, rows.size()));
            var page = PaymentsPage.newBuilder().addAllPayments(items.stream().map(PaymentRpcAdapter::payment).toList());
            if (rows.size() > limit) { var last = items.getLast(); page.setNextCursor(cursors.encode(owner, false, new PagePosition(last.createdAt(), last.id()))); }
            return PaymentsPageReply.newBuilder().setPage(page).build();
        }, e -> PaymentsPageReply.newBuilder().setRejection(e).build());
    }
    @Override public void pageNotifications(PageRequest r, StreamObserver<NotificationsPageReply> o) {
        invoke(o, () -> {
            var owner = RpcIdentity.requireRequester(); int limit = limit(r);
            var rows = service.notificationsPage(owner, before(r, owner, true), limit + 1);
            var items = rows.subList(0, Math.min(limit, rows.size()));
            var page = NotificationsPage.newBuilder().addAllNotifications(items.stream().map(PaymentRpcAdapter::notification).toList());
            if (rows.size() > limit) { var last = items.getLast(); page.setNextCursor(cursors.encode(owner, true, new PagePosition(last.createdAt(), last.id()))); }
            return NotificationsPageReply.newBuilder().setPage(page).build();
        }, e -> NotificationsPageReply.newBuilder().setRejection(e).build());
    }
    private static int limit(PageRequest r) {
        int n = r.hasLimit() ? r.getLimit() : 50;
        if (n < 1 || n > 100) throw PageCursor.invalid();
        return n;
    }
    private PagePosition before(PageRequest r, UUID owner, boolean notifications) {
        return r.hasCursor() ? cursors.decode(r.getCursor(), owner, notifications) : null;
    }
    private static Payment payment(com.arman.bank.paymentservice.domain.Payment p) {
        var b = Payment.newBuilder().setId(p.id().toString()).setRequesterId(p.requesterId().toString())
            .setRecipientId(p.request().recipientId().toString()).setSourceWalletId(p.request().sourceWalletId().toString())
            .setDestinationWalletId(p.destinationWalletId().toString()).setRecipientPhone(p.request().recipientPhone())
            .setCurrency(Currency.AED).setAmountMinor(p.request().amountMinor()).setStatus(PaymentStatus.valueOf(p.status()))
            .setCreatedAt(p.createdAt().toString()).setUpdatedAt(p.updatedAt().toString());
        if (p.rejectionReason() != null) b.setRejectionReason(PaymentRejectionReason.valueOf(p.rejectionReason()));
        return b.build();
    }
    private static Notification notification(com.arman.bank.paymentservice.domain.Notification n) {
        var b = Notification.newBuilder().setId(n.id().toString()).setPaymentId(n.paymentId().toString())
            .setType(NotificationType.valueOf(n.type())).setCurrency(Currency.AED).setAmountMinor(n.amountMinor()).setCreatedAt(n.createdAt().toString());
        if (n.readAt() != null) b.setReadAt(n.readAt().toString());
        return b.build();
    }
    private static UUID id(String s) { var id = UUID.fromString(s); if (!id.toString().equals(s)) throw new IllegalArgumentException(); return id; }
    private static void require(boolean b) { if (!b) throw new MissingField(); }
    private static final class MissingField extends RuntimeException {}
    private static Rejection rejection(RuntimeException e) {
        RejectionCode code;
        if (e instanceof MissingField) code = RejectionCode.BAD_REQUEST_REJECTED;
        else if (e instanceof PaymentFailure f) code = switch (f.code()) {
            case "invalid_request" -> RejectionCode.INVALID_REQUEST;
            case "not_found" -> RejectionCode.NOT_FOUND;
            case "invalid_page_request" -> RejectionCode.INVALID_PAGE_REQUEST;
            case "idempotency_conflict" -> RejectionCode.IDEMPOTENCY_CONFLICT;
            case "recipient_changed" -> RejectionCode.RECIPIENT_CHANGED;
            case "wallet_ineligible" -> RejectionCode.WALLET_INELIGIBLE;
            case "legacy_payment_unavailable" -> RejectionCode.LEGACY_PAYMENT_UNAVAILABLE;
            case "invalid_mapping" -> RejectionCode.INVALID_MAPPING;
            case "service_unavailable" -> RejectionCode.SERVICE_UNAVAILABLE;
            case "recovery_fenced" -> RejectionCode.RECOVERY_FENCED;
            default -> throw Status.INTERNAL.withDescription("Unrepresented payment rejection").asRuntimeException();
        };
        else if (e instanceof IllegalArgumentException) code = RejectionCode.INVALID_REQUEST;
        else code = RejectionCode.SERVICE_UNAVAILABLE;
        return Rejection.newBuilder().setCode(code).build();
    }
    private static <T> void invoke(StreamObserver<T> o, Supplier<T> work, Function<Rejection,T> rejected) {
        T response;
        try { if (Context.current().isCancelled()) throw Status.CANCELLED.asRuntimeException(); response = work.get(); }
        catch (StatusRuntimeException e) { o.onError(e); return; }
        catch (RuntimeException e) {
            try { response = rejected.apply(rejection(e)); }
            catch (StatusRuntimeException unsupported) { o.onError(unsupported); return; }
        }
        o.onNext(response); o.onCompleted();
    }
}
