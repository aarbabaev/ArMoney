package com.arman.bank.walletservice.infrastructure;

import com.arman.bank.rpc.ledger.v1.*;
import com.arman.bank.runtime.rpc.*;
import com.arman.bank.walletservice.domain.Wallet;
import java.io.IOException;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.Semaphore;

/** Bounded typed ledger client. Provisioning identity survives uncertain remote outcomes. */
public final class GrpcLedgerAccounts implements LedgerPeer {
    private final RpcChannels channel;
    private final Semaphore slots = new Semaphore(16);
    public GrpcLedgerAccounts(RpcConfiguration configuration, RpcEndpoint endpoint) throws IOException {
        channel = RpcChannels.open(configuration, endpoint);
    }
    /** Deployment-owned ordinary ledger membership; the platform owns validation and routing. */
    public GrpcLedgerAccounts(RpcConfiguration configuration, java.util.Map<String, String> environment) throws IOException {
        channel = RpcChannels.openCore(configuration, environment, "LEDGER_GRPC_TARGET", LedgerRpcGrpc.SERVICE_NAME);
    }
    private LedgerRpcGrpc.LedgerRpcBlockingStub stub(Wallet wallet) {
        return RpcCalls.bounded(RpcCalls.withContext(LedgerRpcGrpc.newBlockingStub(channel.channel()),
            wallet.ownerId(), null, null), Duration.ofSeconds(5));
    }
    @Override public UUID provision(Wallet wallet) throws Exception {
        if (!slots.tryAcquire()) throw new IOException("Ledger client busy");
        try {
            var reply = stub(wallet).openAccount(OpenAccountRequest.newBuilder()
                .setWalletId(wallet.id().toString()).setCurrency(Currency.AED).build());
            if (!reply.hasAccount()) throw new IOException("Ledger provisioning unavailable");
            return verify(reply.getAccount(), wallet);
        } catch (io.grpc.StatusRuntimeException unavailable) { throw new IOException("Ledger provisioning unavailable"); }
        finally { slots.release(); }
    }
    @Override public long balance(Wallet wallet) throws Exception {
        if (!"ACTIVE".equals(wallet.status()) || !"READY".equals(wallet.provisioningStatus()))
            throw new IOException("Wallet not ready");
        if (!slots.tryAcquire()) throw new IOException("Ledger client busy");
        try {
            var reply = stub(wallet).getAccount(AccountIdRequest.newBuilder()
                .setAccountId(wallet.ledgerAccountId().toString()).build());
            if (!reply.hasAccount()) throw new IOException("Ledger balance unavailable");
            var account = reply.getAccount();
            verify(account, wallet);
            return account.getBalanceMinor();
        } catch (io.grpc.StatusRuntimeException unavailable) { throw new IOException("Ledger balance unavailable"); }
        finally { slots.release(); }
    }
    private static UUID verify(Account account, Wallet wallet) throws IOException {
        if (!account.hasId() || !account.hasWalletId() || !account.hasOwnerId()
                || !account.hasCurrency() || account.getCurrency() != Currency.AED
                || !account.hasBalanceMinor() || account.getBalanceMinor() < 0
                || !wallet.id().equals(id(account.getWalletId()))
                || !wallet.ownerId().equals(id(account.getOwnerId())))
            throw new IOException("Invalid ledger account mapping");
        var accountId = id(account.getId());
        if (wallet.ledgerAccountId() != null && !wallet.ledgerAccountId().equals(accountId))
            throw new IOException("Invalid ledger account mapping");
        return accountId;
    }
    private static UUID id(String value) throws IOException {
        try {
            var result = UUID.fromString(value);
            if (!result.toString().equals(value)) throw new IllegalArgumentException();
            return result;
        } catch (IllegalArgumentException invalid) { throw new IOException("Invalid ledger UUID"); }
    }
    /** Technical dispatch observations only; excludes health probes and financial state. */
    public RpcPoolSnapshot snapshot() { return channel.snapshot(); }
    @Override public void close() { channel.close(); }
}
