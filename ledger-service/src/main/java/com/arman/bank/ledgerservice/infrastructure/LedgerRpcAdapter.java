package com.arman.bank.ledgerservice.infrastructure;

import com.arman.bank.ledgerservice.application.LedgerConflict;
import com.arman.bank.ledgerservice.application.LedgerService;
import com.arman.bank.rpc.ledger.v1.*;
import com.arman.bank.runtime.rpc.RpcIdentity;
import io.grpc.Context;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.StreamObserver;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.Supplier;

/** Private provisioning and confirmed reads; financial posting remains outside RPC. */
public final class LedgerRpcAdapter extends LedgerRpcGrpc.LedgerRpcImplBase {
    private final LedgerService service;
    private final LedgerRecoveryFence recovery;
    public LedgerRpcAdapter(LedgerService service) { this(service, new LedgerRecoveryFence(false)); }
    public LedgerRpcAdapter(LedgerService service, LedgerRecoveryFence recovery) {
        this.service = Objects.requireNonNull(service);
        this.recovery = Objects.requireNonNull(recovery);
    }

    @Override public void openAccount(OpenAccountRequest request, StreamObserver<AccountReply> observer) {
        invoke(observer, () -> {
            var owner = RpcIdentity.requireRequester();
            recovery.requireUnfenced();
            require(request.hasWalletId() && request.hasCurrency());
            if (request.getCurrency() != Currency.AED) throw new IllegalArgumentException("Unsupported currency");
            return account(service.open(owner, uuid(request.getWalletId()), "AED"));
        }, rejection -> AccountReply.newBuilder().setRejection(rejection).build());
    }
    @Override public void getAccount(AccountIdRequest request, StreamObserver<AccountReply> observer) {
        invoke(observer, () -> {
            var owner = RpcIdentity.requireRequester();
            require(request.hasAccountId());
            return service.account(owner, uuid(request.getAccountId())).map(LedgerRpcAdapter::account)
                .orElseGet(() -> AccountReply.newBuilder().setRejection(rejection(RejectionCode.NOT_FOUND_REJECTED)).build());
        }, rejection -> AccountReply.newBuilder().setRejection(rejection).build());
    }
    @Override public void getConfirmedResult(PaymentIdRequest request, StreamObserver<ConfirmedResultReply> observer) {
        invoke(observer, () -> {
            var requester = RpcIdentity.requireRequester();
            require(request.hasPaymentId());
            return service.result(requester, uuid(request.getPaymentId())).map(result -> {
                var transfer = result.transfer();
                if (!"AED".equals(transfer.currency().getCurrencyCode())) throw new IllegalStateException("Unsupported stored currency");
                return ConfirmedResultReply.newBuilder().setConfirmedResult(ConfirmedResult.newBuilder()
                    .setPaymentId(transfer.paymentId().toString()).setDebitAccountId(transfer.debitAccountId().toString())
                    .setCreditAccountId(transfer.creditAccountId().toString()).setCurrency(Currency.AED)
                    .setAmountMinor(transfer.amountMinor()).setOutcome(TransferOutcome.valueOf(result.outcome().name()))).build();
            }).orElseGet(() -> ConfirmedResultReply.newBuilder().setRejection(rejection(RejectionCode.NOT_FOUND_REJECTED)).build());
        }, rejection -> ConfirmedResultReply.newBuilder().setRejection(rejection).build());
    }
    private static AccountReply account(com.arman.bank.ledgerservice.domain.Account account) {
        if (!"AED".equals(account.currency())) throw new IllegalStateException("Unsupported stored currency");
        return AccountReply.newBuilder().setAccount(Account.newBuilder().setId(account.id().toString())
            .setWalletId(account.walletId().toString()).setOwnerId(account.ownerId().toString())
            .setCurrency(Currency.AED).setBalanceMinor(account.balanceMinor())).build();
    }
    private static UUID uuid(String value) {
        var id = UUID.fromString(value);
        if (!id.toString().equalsIgnoreCase(value)) throw new IllegalArgumentException("Invalid UUID");
        return id;
    }
    private static void require(boolean present) { if (!present) throw new MissingField(); }
    private static final class MissingField extends RuntimeException {}
    private static Rejection rejection(RejectionCode code) { return Rejection.newBuilder().setCode(code).build(); }
    private static <T> void invoke(StreamObserver<T> observer, Supplier<T> operation, Function<Rejection, T> rejected) {
        T response;
        try {
            if (Context.current().isCancelled()) throw Status.CANCELLED.asRuntimeException();
            response = operation.get();
        } catch (StatusRuntimeException failure) { observer.onError(failure); return; }
        catch (RuntimeException failure) {
            var code = failure instanceof MissingField ? RejectionCode.BAD_REQUEST_REJECTED
                : failure instanceof LedgerConflict ? RejectionCode.IDEMPOTENCY_CONFLICT
                : failure instanceof IllegalArgumentException ? RejectionCode.INVALID_REQUEST : RejectionCode.SERVICE_UNAVAILABLE;
            response = rejected.apply(rejection(code));
        }
        observer.onNext(response);
        observer.onCompleted();
    }
}
