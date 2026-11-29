package com.arman.bank.appgateway;

import com.arman.bank.rpc.gateway.v1.*;
import com.arman.bank.rpc.gateway.v1.Currency;
import com.arman.bank.runtime.rpc.*;
import com.fasterxml.jackson.databind.JsonNode;
import io.grpc.Context;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.health.v1.HealthGrpc;
import io.grpc.stub.StreamObserver;
import java.time.Duration;
import java.util.*;
import java.util.function.Function;
import java.util.function.Supplier;

/** Purpose-authenticated callbacks use the same local delegation/grounding path as HTTP. */
final class GatewayAssistantRpcAdapter extends GatewayAssistantRpcGrpc.GatewayAssistantRpcImplBase {
    private final AssistantProxy proxy;
    GatewayAssistantRpcAdapter(AssistantProxy proxy) { this.proxy = Objects.requireNonNull(proxy); }
    static Map<String,RpcMethodPolicy> policies(String key) {
        var readers = Map.of("assistant", List.of(key));
        var callback = RpcMethodPolicy.purpose("x-assistant-gateway-key", readers, 4096, 65536, Duration.ofSeconds(10), Map.of("x-assistant-delegation", 43));
        // Health authenticates the same purpose, but does not exercise a turn capability.
        var health = RpcMethodPolicy.purpose("x-assistant-gateway-key", readers, 4096, 65536, Duration.ofSeconds(10));
        return Map.of(GatewayAssistantRpcGrpc.getListWalletsMethod().getFullMethodName(), callback,
            GatewayAssistantRpcGrpc.getGetBalanceMethod().getFullMethodName(), callback,
            GatewayAssistantRpcGrpc.getReadPaymentHistoryMethod().getFullMethodName(), callback,
            HealthGrpc.getCheckMethod().getFullMethodName(), health);
    }
    @Override public void listWallets(Empty request, StreamObserver<WalletsReply> observer) {
        invoke(observer, () -> {
            var rows = read("wallets", null).get("wallets");
            var wallets = Wallets.newBuilder();
            for (var row : rows) wallets.addWallets(Wallet.newBuilder().setId(row.get("id").textValue()).setCurrency(Currency.AED)
                .setStatus(WalletStatus.valueOf(row.get("status").textValue()))
                .setProvisioningStatus(ProvisioningStatus.valueOf(row.get("provisioning_status").textValue())));
            return WalletsReply.newBuilder().setWallets(wallets).build();
        }, r -> WalletsReply.newBuilder().setRejection(r).build());
    }
    @Override public void getBalance(BalanceRequest request, StreamObserver<BalanceReply> observer) {
        invoke(observer, () -> {
            if (!request.hasWalletId()) throw new AssistantProxy.Rejected(400);
            String id;
            try { id = RpcJsonViews.uuid(request.getWalletId()); }
            catch (RuntimeException invalid) { throw new AssistantProxy.Rejected(400); }
            var data = read("balance", id);
            return BalanceReply.newBuilder().setBalance(Balance.newBuilder().setWalletId(data.get("wallet_id").textValue())
                .setCurrency(Currency.AED).setBalanceMinor(data.get("balance_minor").longValue())).build();
        }, r -> BalanceReply.newBuilder().setRejection(r).build());
    }
    @Override public void readPaymentHistory(Empty request, StreamObserver<HistoryReply> observer) {
        invoke(observer, () -> {
            var data = read("payments", null);
            var history = History.newBuilder();
            for (var row : data.get("payments")) history.addPayments(Payment.newBuilder().setId(row.get("id").textValue())
                .setCreatedAt(row.get("created_at").textValue()).setCurrency(Currency.AED).setAmountMinor(row.get("amount_minor").longValue())
                .setDirection(Direction.valueOf(row.get("direction").textValue().toUpperCase(Locale.ROOT)))
                .setStatus(row.get("status").textValue().equals("PENDING") ? PaymentStatus.PAYMENT_PENDING : PaymentStatus.valueOf(row.get("status").textValue())));
            if (!data.get("next_cursor").isNull()) history.setNextCursor(data.get("next_cursor").textValue());
            return HistoryReply.newBuilder().setHistory(history).build();
        }, r -> HistoryReply.newBuilder().setRejection(r).build());
    }
    private JsonNode read(String kind, String id) {
        if (!RpcPrincipal.requireWriter().equals("assistant")) throw Status.UNAUTHENTICATED.asRuntimeException();
        String handle = RpcPrincipal.requireContext("x-assistant-delegation");
        if (!handle.matches("[A-Za-z0-9_-]{43}")) throw new AssistantProxy.Rejected(401);
        try { return proxy.executeRead(handle, kind, id); }
        catch (AssistantProxy.Rejected rejection) { throw rejection; }
        catch (IllegalArgumentException invalid) { throw new AssistantProxy.Rejected(400); }
        catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); throw new AssistantProxy.Rejected(503); }
        catch (Exception unavailable) { throw new AssistantProxy.Rejected(503); }
    }
    private static <T> void invoke(StreamObserver<T> observer, Supplier<T> action, Function<Rejection,T> rejected) {
        if (Context.current().isCancelled()) { observer.onError(Status.CANCELLED.asRuntimeException()); return; }
        T reply;
        try { reply = action.get(); }
        catch (StatusRuntimeException authentication) { observer.onError(authentication); return; }
        catch (RuntimeException failure) {
            int status = failure instanceof AssistantProxy.Rejected r ? r.status : 503;
            var code = switch(status) {
                case 400 -> RejectionCode.INVALID_REQUEST; case 401 -> RejectionCode.INVALID_DELEGATION;
                case 404 -> RejectionCode.NOT_FOUND; case 409 -> RejectionCode.CONFLICT;
                case 429 -> RejectionCode.CAPACITY; default -> RejectionCode.UNAVAILABLE;
            };
            reply = rejected.apply(Rejection.newBuilder().setCode(code).build());
        }
        if (Context.current().isCancelled()) { observer.onError(Status.CANCELLED.asRuntimeException()); return; }
        observer.onNext(reply); observer.onCompleted();
    }
}
