package com.arman.bank.paymentservice

import com.arman.bank.rpc.ledger.v1.*
import com.arman.bank.runtime.rpc.*
import com.arman.bank.paymentservice.domain.Payment
import com.arman.bank.paymentservice.domain.PaymentRequest
import com.arman.bank.paymentservice.infrastructure.*
import io.grpc.stub.StreamObserver
import spock.lang.Shared
import spock.lang.Specification
import java.time.Instant

/** Synthetic peer responses validate transport only, never proof of financial posting. */
class GrpcPaymentPeersSpec extends Specification {
    @Shared RpcTestCertificates certificates
    RpcServerHost host
    GrpcPaymentPeers client
    def setupSpec() { certificates = new RpcTestCertificates() }
    def cleanupSpec() { certificates?.close() }
    def cleanup() { client?.close(); host?.close() }
    def payment() {
        def request = new PaymentRequest(UUID.randomUUID(), UUID.randomUUID(), '+971501234567', 'AED', 125)
        new Payment(UUID.randomUUID(), UUID.randomUUID(), request, UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(), request.hash(), 'PENDING', null, Instant.now(), Instant.now())
    }
    def connect(io.grpc.BindableService... adapters) {
        host = RpcServerHost.start(certificates.config('server.p12', [INTERNAL_GRPC_PORT: RpcTestCertificates.availablePort().toString()]), { true }, adapters.toList())
        def endpoint = new RpcEndpoint('localhost', host.port())
        client = new GrpcPaymentPeers(certificates.config('client.p12'), endpoint, endpoint, endpoint,
            new HttpPaymentPeers('http://localhost:1', 'http://localhost:1', 'http://localhost:1', 'test-payment-key-at-least-32-characters'))
    }
    def 'uncertain result lookup does not retry automatically and retains payment and requester on caller retry'() {
        given:
        def p = payment()
        def seen = []
        connect(new LedgerRpcGrpc.LedgerRpcImplBase() {
            @Override void getConfirmedResult(PaymentIdRequest r, StreamObserver<ConfirmedResultReply> o) {
                seen.add([r.paymentId, RpcIdentity.requireRequester()])
                o.onError(io.grpc.Status.UNAVAILABLE.asRuntimeException())
            }
        })
        when:
        ((com.arman.bank.paymentservice.application.PaymentResultLookup) client).lookup(p)
        then:
        thrown(io.grpc.StatusRuntimeException)
        seen == [[p.id().toString(), p.requesterId()]]
        when:
        ((com.arman.bank.paymentservice.application.PaymentResultLookup) client).lookup(p)
        then:
        thrown(io.grpc.StatusRuntimeException)
        seen == [[p.id().toString(), p.requesterId()], [p.id().toString(), p.requesterId()]]
    }
    def 'result lookup validates complete matching monetary tuple and rejects unknown outcome'() {
        given:
        def p = payment()
        def scenario = invalid
        connect(new LedgerRpcGrpc.LedgerRpcImplBase() {
            @Override void getConfirmedResult(PaymentIdRequest r, StreamObserver<ConfirmedResultReply> o) {
                def b = ConfirmedResult.newBuilder().setPaymentId(p.id().toString()).setDebitAccountId(p.debitAccountId().toString())
                    .setCreditAccountId(p.creditAccountId().toString()).setCurrency(Currency.AED).setAmountMinor(125).setOutcome(TransferOutcome.POSTED)
                switch (scenario) {
                    case 'payment': b.setPaymentId(UUID.randomUUID().toString()); break
                    case 'debit': b.setDebitAccountId(UUID.randomUUID().toString()); break
                    case 'credit': b.setCreditAccountId(UUID.randomUUID().toString()); break
                    case 'currency': b.setCurrencyValue(99); break
                    case 'amount': b.setAmountMinor(126); break
                    case 'missing amount': b.clearAmountMinor(); break
                    case 'outcome': b.setOutcomeValue(99); break
                    case 'noncanonical': b.setPaymentId('1-1-1-1-1'); break
                }
                o.onNext(ConfirmedResultReply.newBuilder().setConfirmedResult(b).build()); o.onCompleted()
            }
        })
        when:
        ((com.arman.bank.paymentservice.application.PaymentResultLookup) client).lookup(p)
        then:
        thrown(IOException)
        where:
        invalid << ['payment', 'debit', 'credit', 'currency', 'amount', 'missing amount', 'outcome', 'noncanonical']
    }
    def 'only explicit ledger not found establishes absence'() {
        given:
        connect(new LedgerRpcGrpc.LedgerRpcImplBase() {
            @Override void getConfirmedResult(PaymentIdRequest r, StreamObserver<ConfirmedResultReply> o) {
                o.onNext(ConfirmedResultReply.newBuilder().setRejection(Rejection.newBuilder().setCode(RejectionCode.NOT_FOUND_REJECTED)).build()); o.onCompleted()
            }
        })
        expect:
        ((com.arman.bank.paymentservice.application.PaymentResultLookup) client).lookup(payment()).empty
    }
    def 'directory resolution verifies recipient and wallet ownership readiness and account mapping'() {
        given:
        def p = payment()
        def scenario = invalid
        def user = new com.arman.bank.rpc.user.v1.UserRpcGrpc.UserRpcImplBase() {
            @Override void resolvePhone(com.arman.bank.rpc.user.v1.PhoneRequest r, StreamObserver<com.arman.bank.rpc.user.v1.RecipientReply> o) {
                assert RpcIdentity.requireRequester() == p.requesterId()
                o.onNext(com.arman.bank.rpc.user.v1.RecipientReply.newBuilder().setRecipient(com.arman.bank.rpc.user.v1.Recipient.newBuilder()
                    .setIdentityId(p.request().recipientId().toString()).setDisplayName('Synthetic').setPhoneNumber(r.phoneNumber)).build()); o.onCompleted()
            }
        }
        def wallets = new com.arman.bank.rpc.wallet.v1.WalletRpcGrpc.WalletRpcImplBase() {
            def view(UUID walletId, UUID owner, UUID account) {
                def b = com.arman.bank.rpc.wallet.v1.Wallet.newBuilder().setId(walletId.toString()).setOwnerId(owner.toString())
                    .setCurrency(com.arman.bank.rpc.wallet.v1.Currency.AED).setStatus(com.arman.bank.rpc.wallet.v1.WalletStatus.ACTIVE)
                    .setProvisioningStatus(com.arman.bank.rpc.wallet.v1.ProvisioningStatus.READY).setLedgerAccountId(account.toString())
                if (scenario == 'foreign') b.setOwnerId(UUID.randomUUID().toString())
                if (scenario == 'pending') b.setProvisioningStatus(com.arman.bank.rpc.wallet.v1.ProvisioningStatus.PENDING)
                if (scenario == 'missing account') b.clearLedgerAccountId()
                com.arman.bank.rpc.wallet.v1.WalletReply.newBuilder().setWallet(b).build()
            }
            @Override void getWallet(com.arman.bank.rpc.wallet.v1.WalletIdRequest r, StreamObserver<com.arman.bank.rpc.wallet.v1.WalletReply> o) {
                assert RpcIdentity.requireRequester() == p.requesterId()
                o.onNext(view(p.request().sourceWalletId(), p.requesterId(), p.debitAccountId())); o.onCompleted()
            }
            @Override void findWallet(com.arman.bank.rpc.wallet.v1.FindWalletRequest r, StreamObserver<com.arman.bank.rpc.wallet.v1.WalletReply> o) {
                assert r.targetOwnerId == p.request().recipientId().toString()
                o.onNext(view(p.destinationWalletId(), p.request().recipientId(), p.creditAccountId())); o.onCompleted()
            }
        }
        connect(user, wallets)
        when:
        def mapping
        def failure
        try { mapping = client.resolve(p.requesterId(), p.request()) } catch (Exception e) { failure = e }
        then:
        if (invalid == 'valid') {
            assert failure == null
            assert mapping.destinationWalletId() == p.destinationWalletId()
            assert mapping.debitAccountId() == p.debitAccountId()
            assert mapping.creditAccountId() == p.creditAccountId()
        } else {
            assert failure != null
            if (invalid == 'foreign') assert failure instanceof com.arman.bank.paymentservice.application.PaymentFailure && failure.status() == 404
            if (invalid == 'pending') assert failure instanceof com.arman.bank.paymentservice.application.PaymentFailure && failure.status() == 409
            if (invalid == 'missing account') assert failure instanceof IOException
        }
        where:
        invalid << ['valid', 'foreign', 'pending', 'missing account']
    }
    def 'application lookup port treats nonabsence rejection and empty reply as unknown without HTTP fallback'() {
        given:
        def scenario = rejection
        int calls = 0
        connect(new LedgerRpcGrpc.LedgerRpcImplBase() {
            @Override void getConfirmedResult(PaymentIdRequest r, StreamObserver<ConfirmedResultReply> o) {
                calls++
                def reply = ConfirmedResultReply.newBuilder()
                if (scenario != null) reply.setRejection(Rejection.newBuilder().setCode(scenario))
                o.onNext(reply.build()); o.onCompleted()
            }
        })
        com.arman.bank.paymentservice.application.PaymentResultLookup lookup = client
        when:
        lookup.lookup(payment())
        then:
        thrown(IOException)
        calls == 1
        where:
        rejection << [RejectionCode.SERVICE_UNAVAILABLE, RejectionCode.IDEMPOTENCY_CONFLICT,
            RejectionCode.BAD_REQUEST_REJECTED, RejectionCode.REJECTION_CODE_UNSPECIFIED, null]
    }
    def 'application lookup port returns only a complete ledger confirmed result'() {
        given:
        def p = payment()
        connect(new LedgerRpcGrpc.LedgerRpcImplBase() {
            @Override void getConfirmedResult(PaymentIdRequest r, StreamObserver<ConfirmedResultReply> o) {
                assert RpcIdentity.requireRequester() == p.requesterId()
                assert r.paymentId == p.id().toString()
                o.onNext(ConfirmedResultReply.newBuilder().setConfirmedResult(ConfirmedResult.newBuilder()
                    .setPaymentId(p.id().toString()).setDebitAccountId(p.debitAccountId().toString())
                    .setCreditAccountId(p.creditAccountId().toString()).setCurrency(Currency.AED)
                    .setAmountMinor(p.request().amountMinor()).setOutcome(TransferOutcome.INSUFFICIENT_FUNDS)).build())
                o.onCompleted()
            }
        })
        com.arman.bank.paymentservice.application.PaymentResultLookup lookup = client
        expect:
        lookup.lookup(p).get() == com.arman.bank.paymentservice.application.PaymentPeers.Outcome.INSUFFICIENT_FUNDS
    }
    def 'compatibility posting remains HTTP with the original payment id and never invokes result RPC'() {
        given:
        def p = payment()
        int rpcCalls = 0
        connect(new LedgerRpcGrpc.LedgerRpcImplBase() {
            @Override void getConfirmedResult(PaymentIdRequest r, StreamObserver<ConfirmedResultReply> o) {
                rpcCalls++
                o.onError(io.grpc.Status.UNAVAILABLE.asRuntimeException())
            }
        })
        client.close()
        def http = com.sun.net.httpserver.HttpServer.create(new InetSocketAddress('localhost', 0), 0)
        def seen = new java.util.concurrent.atomic.AtomicReference()
        http.createContext('/v1/ledger/transfers') { exchange ->
            try {
                seen.set([owner: exchange.requestHeaders.getFirst('X-Identity-Id'),
                    body: com.arman.bank.runtime.InternalHttp.JSON.readTree(exchange.requestBody)])
                byte[] body = com.arman.bank.runtime.InternalHttp.JSON.writeValueAsBytes([
                    payment_id: p.id().toString(), debit_account_id: p.debitAccountId().toString(),
                    credit_account_id: p.creditAccountId().toString(), currency: 'AED', amount_minor: 125,
                    outcome: 'INSUFFICIENT_FUNDS'])
                exchange.responseHeaders.set('Content-Type', 'application/json')
                exchange.sendResponseHeaders(409, body.length); exchange.responseBody.write(body)
            } finally { exchange.close() }
        }
        http.start()
        def endpoint = new RpcEndpoint('localhost', host.port())
        client = new GrpcPaymentPeers(certificates.config('client.p12'), endpoint, endpoint, endpoint,
            HttpPaymentPeers.postingOnly("http://localhost:${http.address.port}", 'test-payment-key-at-least-32-characters'))
        when:
        def result = client.post(p)
        then:
        result == com.arman.bank.paymentservice.application.PaymentPeers.Outcome.INSUFFICIENT_FUNDS
        rpcCalls == 0
        seen.get().owner == p.requesterId().toString()
        seen.get().body.payment_id.textValue() == p.id().toString()
        seen.get().body.amount_minor.longValue() == p.request().amountMinor()
        cleanup:
        http?.stop(0)
    }
    def 'ledger not found with unexpected retry metadata remains unknown'() {
        given:
        def retry = retrySeconds
        connect(new LedgerRpcGrpc.LedgerRpcImplBase() {
            @Override void getConfirmedResult(PaymentIdRequest r, StreamObserver<ConfirmedResultReply> o) {
                o.onNext(ConfirmedResultReply.newBuilder().setRejection(Rejection.newBuilder()
                    .setCode(RejectionCode.NOT_FOUND_REJECTED).setRetryAfterSeconds(retry)).build())
                o.onCompleted()
            }
        })
        com.arman.bank.paymentservice.application.PaymentResultLookup lookup = client
        when:
        lookup.lookup(payment())
        then:
        thrown(IOException)
        where:
        retrySeconds << [0, 30, -1]
    }
}
