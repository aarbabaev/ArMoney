package com.arman.bank.walletservice.infrastructure;

import com.arman.bank.rpc.wallet.v1.*;
import com.arman.bank.runtime.rpc.RpcIdentity;
import com.arman.bank.walletservice.application.WalletService;
import com.arman.bank.walletservice.application.LedgerBalances;
import io.grpc.Context;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.StreamObserver;
import java.util.UUID;
import java.util.Objects;
import java.util.function.Supplier;
import java.util.function.Function;

/** Typed private transport over existing wallet use cases; ledger remains balance authority. */
public final class WalletRpcAdapter extends WalletRpcGrpc.WalletRpcImplBase {
    private final WalletService service;
    private final LedgerBalances ledger;
    public WalletRpcAdapter(WalletService service, LedgerBalances ledger) {
        this.service = Objects.requireNonNull(service); this.ledger = Objects.requireNonNull(ledger);
    }
    @Override public void openWallet(CurrencyRequest request, StreamObserver<WalletReply> observer) {
        invoke(observer, () -> {
            var owner = RpcIdentity.requireRequester();
            require(request.hasCurrency()); currency(request.getCurrency());
            return reply(service.open(owner, "AED"));
        }, WalletRpcAdapter::rejected);
    }
    @Override public void listWallets(Empty request, StreamObserver<WalletsReply> observer) {
        invoke(observer, () -> WalletsReply.newBuilder().setWallets(Wallets.newBuilder().addAllWallets(
            service.list(RpcIdentity.requireRequester()).stream().map(WalletRpcAdapter::wire).toList())).build(),
            r -> WalletsReply.newBuilder().setRejection(r).build());
    }
    @Override public void getWallet(WalletIdRequest request, StreamObserver<WalletReply> observer) {
        invoke(observer, () -> {
            require(request.hasWalletId());
            return service.find(id(request.getWalletId())).map(WalletRpcAdapter::reply)
                .orElseGet(() -> rejected(rejection(RejectionCode.NOT_FOUND_REJECTED)));
        }, WalletRpcAdapter::rejected);
    }
    @Override public void findWallet(FindWalletRequest request, StreamObserver<WalletReply> observer) {
        invoke(observer, () -> {
            require(request.hasTargetOwnerId() && request.hasCurrency());
            currency(request.getCurrency());
            return service.find(id(request.getTargetOwnerId()), "AED").map(WalletRpcAdapter::reply)
                .orElseGet(() -> rejected(rejection(RejectionCode.NOT_FOUND_REJECTED)));
        }, WalletRpcAdapter::rejected);
    }
    @Override public void getBalance(WalletIdRequest request, StreamObserver<BalanceReply> observer) {
        invoke(observer, () -> {
            var owner = RpcIdentity.requireRequester(); require(request.hasWalletId());
            var wallet = service.find(id(request.getWalletId())).filter(w -> w.ownerId().equals(owner));
            if (wallet.isEmpty()) return BalanceReply.newBuilder().setRejection(rejection(RejectionCode.NOT_FOUND_REJECTED)).build();
            var w = wallet.get();
            if (!"ACTIVE".equals(w.status()) || !"READY".equals(w.provisioningStatus()))
                return BalanceReply.newBuilder().setRejection(rejection(RejectionCode.CONFLICT_REJECTED)).build();
            final long amount;
            try { amount = ledger.balance(w); }
            catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); throw new LedgerUnavailable(); }
            catch (Exception unavailable) { throw new LedgerUnavailable(); }
            return BalanceReply.newBuilder().setBalance(Balance.newBuilder().setWalletId(w.id().toString())
                .setCurrency(Currency.AED).setBalanceMinor(amount)).build();
        }, r -> BalanceReply.newBuilder().setRejection(r).build());
    }
    private static Wallet wire(com.arman.bank.walletservice.domain.Wallet w) {
        var result = Wallet.newBuilder().setId(w.id().toString()).setOwnerId(w.ownerId().toString())
            .setCurrency(Currency.AED).setStatus(WalletStatus.valueOf(w.status()))
            .setProvisioningStatus(ProvisioningStatus.valueOf(w.provisioningStatus()));
        if (w.ledgerAccountId() != null) result.setLedgerAccountId(w.ledgerAccountId().toString());
        return result.build();
    }
    private static WalletReply reply(com.arman.bank.walletservice.domain.Wallet w) { return WalletReply.newBuilder().setWallet(wire(w)).build(); }
    private static WalletReply rejected(Rejection r) { return WalletReply.newBuilder().setRejection(r).build(); }
    private static Rejection rejection(RejectionCode code) { return Rejection.newBuilder().setCode(code).build(); }
    private static void require(boolean present) { if (!present) throw new MissingField(); }
    private static void currency(Currency currency) { if (currency != Currency.AED) throw new IllegalArgumentException(); }
    private static UUID id(String value) {
        var id = UUID.fromString(value);
        if (!id.toString().equals(value)) throw new IllegalArgumentException();
        return id;
    }
    private static final class MissingField extends RuntimeException {}
    private static final class LedgerUnavailable extends RuntimeException {}
    private static <T> void invoke(StreamObserver<T> observer, Supplier<T> operation, Function<Rejection,T> rejected) {
        T result;
        try {
            if (Context.current().isCancelled()) throw Status.CANCELLED.asRuntimeException();
            result = operation.get();
        } catch (StatusRuntimeException authenticationOrCancellation) { observer.onError(authenticationOrCancellation); return; }
        catch (RuntimeException failure) {
            var code = failure instanceof MissingField ? RejectionCode.BAD_REQUEST_REJECTED
                : failure instanceof IllegalArgumentException ? RejectionCode.INVALID_REQUEST : RejectionCode.SERVICE_UNAVAILABLE;
            result = rejected.apply(rejection(code));
        }
        observer.onNext(result); observer.onCompleted();
    }
}
