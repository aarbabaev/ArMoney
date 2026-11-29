package com.arman.bank.paymentservice.infrastructure;

import com.arman.bank.paymentservice.application.*;
import com.arman.bank.paymentservice.domain.*;
import com.arman.bank.runtime.rpc.*;
import com.arman.bank.rpc.user.v1.UserRpcGrpc;
import com.arman.bank.rpc.user.v1.PhoneRequest;
import com.arman.bank.rpc.wallet.v1.*;
import com.arman.bank.rpc.ledger.v1.LedgerRpcGrpc;
import java.io.IOException;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/** Typed directory and authoritative result reads; posting remains the HTTP compatibility command. */
public final class GrpcPaymentPeers implements PaymentPeers, PaymentResultLookup {
    private final RpcChannels users, wallets, ledger;
    private final HttpPaymentPeers posting;
    private final Semaphore slots = new Semaphore(9);
    public GrpcPaymentPeers(RpcConfiguration config, RpcEndpoint user, RpcEndpoint wallet, RpcEndpoint ledgerEndpoint,
            HttpPaymentPeers posting) throws IOException {
        this.posting = posting;
        RpcChannels u = null, w = null, l = null;
        try { u = RpcChannels.open(config, user); w = RpcChannels.open(config, wallet); l = RpcChannels.open(config, ledgerEndpoint); }
        catch (IOException | RuntimeException e) { if (u != null) u.close(); if (w != null) w.close(); if (l != null) l.close(); throw e; }
        users = u; wallets = w; ledger = l;
    }
    /** Deployment-owned ordinary peers; migration purpose channels never enter these pools. */
    public GrpcPaymentPeers(RpcConfiguration config, java.util.Map<String, String> environment,
            HttpPaymentPeers posting) throws IOException {
        this.posting = posting;
        RpcChannels u = null, w = null, l = null;
        try {
            u = RpcChannels.openCore(config, environment, "USER_GRPC_TARGET", UserRpcGrpc.SERVICE_NAME);
            w = RpcChannels.openCore(config, environment, "WALLET_GRPC_TARGET", WalletRpcGrpc.SERVICE_NAME);
            l = RpcChannels.openCore(config, environment, "LEDGER_GRPC_TARGET", LedgerRpcGrpc.SERVICE_NAME);
        } catch (IOException | RuntimeException failure) {
            if (l != null) l.close(); if (w != null) w.close(); if (u != null) u.close(); throw failure;
        }
        users = u; wallets = w; ledger = l;
    }
    private static Duration remaining(long deadline) throws IOException {
        long n = Math.min(TimeUnit.SECONDS.toNanos(6), deadline - System.nanoTime());
        if (n <= 0) throw new IOException("Peer deadline exceeded");
        return Duration.ofNanos(n);
    }
    @Override public Mapping resolve(UUID requester, PaymentRequest request) throws Exception {
        if (!slots.tryAcquire()) throw new IOException("Peer capacity exceeded");
        try {
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
            var reply = RpcCalls.bounded(RpcCalls.withContext(UserRpcGrpc.newBlockingStub(users.channel()), requester, null, null), remaining(deadline))
                .resolvePhone(PhoneRequest.newBuilder().setPhoneNumber(request.recipientPhone()).build());
            if (!reply.hasRecipient()) {
                if (reply.hasRejection() && reply.getRejection().getCode() == com.arman.bank.rpc.user.v1.RejectionCode.NOT_FOUND_REJECTED)
                    throw new PaymentFailure(404, "not_found");
                throw new IOException("Recipient unavailable");
            }
            var recipient = reply.getRecipient();
            if (!recipient.hasIdentityId() || !recipient.hasPhoneNumber() || !recipient.hasDisplayName()
                    || !request.recipientPhone().equals(recipient.getPhoneNumber())) throw new IOException("Invalid recipient response");
            if (!request.recipientId().equals(id(recipient.getIdentityId()))) throw new PaymentFailure(409, "recipient_changed");
            var source = wallet(walletStub(requester, deadline).getWallet(WalletIdRequest.newBuilder()
                .setWalletId(request.sourceWalletId().toString()).build()));
            var debit = verify(source, requester, request.sourceWalletId());
            var destination = wallet(walletStub(requester, deadline).findWallet(FindWalletRequest.newBuilder()
                .setTargetOwnerId(request.recipientId().toString()).setCurrency(Currency.AED).build()));
            if (!destination.hasId()) throw new IOException("Missing destination wallet");
            var destinationId = id(destination.getId());
            var credit = verify(destination, request.recipientId(), destinationId);
            if (destinationId.equals(request.sourceWalletId()) || credit.equals(debit)) throw new IOException("Invalid account mapping");
            return new Mapping(destinationId, debit, credit);
        } finally { slots.release(); }
    }
    private WalletRpcGrpc.WalletRpcBlockingStub walletStub(UUID requester, long deadline) throws IOException {
        return RpcCalls.bounded(RpcCalls.withContext(WalletRpcGrpc.newBlockingStub(wallets.channel()), requester, null, null), remaining(deadline));
    }
    private static Wallet wallet(WalletReply reply) throws IOException {
        if (reply.hasWallet()) return reply.getWallet();
        if (reply.hasRejection()) {
            if (reply.getRejection().getCode() == RejectionCode.NOT_FOUND_REJECTED) throw new PaymentFailure(404, "not_found");
            if (reply.getRejection().getCode() == RejectionCode.CONFLICT_REJECTED) throw new PaymentFailure(409, "wallet_ineligible");
        }
        throw new IOException("Wallet unavailable");
    }
    private static UUID verify(Wallet wallet, UUID owner, UUID expected) throws IOException {
        if (!wallet.hasId() || !wallet.hasOwnerId() || !expected.equals(id(wallet.getId())) || !owner.equals(id(wallet.getOwnerId())))
            throw new PaymentFailure(404, "not_found");
        if (!wallet.hasCurrency() || wallet.getCurrency() != Currency.AED || !wallet.hasStatus() || wallet.getStatus() != WalletStatus.ACTIVE
                || !wallet.hasProvisioningStatus() || wallet.getProvisioningStatus() != ProvisioningStatus.READY)
            throw new PaymentFailure(409, "wallet_ineligible");
        if (!wallet.hasLedgerAccountId()) throw new IOException("Invalid wallet mapping");
        return id(wallet.getLedgerAccountId());
    }
    /** Empty means no authoritative result exists yet; transport failure is never absence or success. */
    @Override public java.util.Optional<Outcome> lookup(Payment payment) throws Exception {
        if (!slots.tryAcquire()) throw new IOException("Peer capacity exceeded");
        try {
            var reply = RpcCalls.bounded(RpcCalls.withContext(LedgerRpcGrpc.newBlockingStub(ledger.channel()), payment.requesterId(), null, null), Duration.ofSeconds(6))
                .getConfirmedResult(com.arman.bank.rpc.ledger.v1.PaymentIdRequest.newBuilder().setPaymentId(payment.id().toString()).build());
            if (!reply.hasConfirmedResult()) {
                if (reply.hasRejection() && reply.getRejection().hasCode()
                        && reply.getRejection().getCode() == com.arman.bank.rpc.ledger.v1.RejectionCode.NOT_FOUND_REJECTED
                        && !reply.getRejection().hasRetryAfterSeconds())
                    return java.util.Optional.empty();
                throw new IOException("Ledger result unavailable");
            }
            var r = reply.getConfirmedResult();
            if (!r.hasPaymentId() || !r.hasDebitAccountId() || !r.hasCreditAccountId() || !r.hasCurrency()
                    || !r.hasAmountMinor() || !r.hasOutcome() || !payment.id().equals(id(r.getPaymentId()))
                    || !payment.debitAccountId().equals(id(r.getDebitAccountId())) || !payment.creditAccountId().equals(id(r.getCreditAccountId()))
                    || r.getCurrency() != com.arman.bank.rpc.ledger.v1.Currency.AED || payment.request().amountMinor() != r.getAmountMinor())
                throw new IOException("Ledger result mismatch");
            return java.util.Optional.of(switch (r.getOutcome()) {
                case POSTED -> Outcome.POSTED;
                case INSUFFICIENT_FUNDS -> Outcome.INSUFFICIENT_FUNDS;
                case INVALID_ACCOUNT -> Outcome.INVALID_ACCOUNT;
                case BALANCE_LIMIT -> Outcome.BALANCE_LIMIT;
                default -> throw new IOException("Unknown ledger outcome");
            });
        } finally { slots.release(); }
    }
    @Override public Outcome post(Payment payment) throws Exception {
        return posting.post(payment);
    }
    private static UUID id(String s) throws IOException {
        try { var id = UUID.fromString(s); if (!id.toString().equals(s)) throw new IllegalArgumentException(); return id; }
        catch (IllegalArgumentException e) { throw new IOException("Invalid peer UUID"); }
    }
    @Override public void close() { try { users.close(); } finally { try { wallets.close(); } finally { try { ledger.close(); } finally { posting.close(); } } } }
}
