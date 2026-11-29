package com.arman.bank.appgateway

import com.arman.bank.runtime.ServiceRuntime
import com.arman.bank.runtime.InternalHttp
import com.arman.bank.runtime.rpc.*
import com.arman.bank.rpc.auth.v1.*
import com.arman.bank.rpc.user.v1.UserRpcGrpc
import com.arman.bank.rpc.user.v1.ProfileReply
import com.arman.bank.rpc.user.v1.Profile
import com.arman.bank.rpc.wallet.v1.WalletRpcGrpc
import com.arman.bank.rpc.wallet.v1.WalletReply
import com.arman.bank.rpc.wallet.v1.Wallet
import com.arman.bank.rpc.payment.v1.PaymentRpcGrpc
import io.grpc.*
import spock.lang.*
import java.net.http.*
import java.time.Clock
import java.util.concurrent.atomic.AtomicInteger

/** Actual ephemeral mTLS transport; synthetic handlers establish HTTP boundary parity only. */
class GatewayRpcParitySpec extends Specification {
    @Shared RpcTestCertificates certificates
    RpcServerHost host
    GatewayRpcClients rpc
    ServiceRuntime runtime
    AuthProxy authProxy
    ProtectedProxy protectedProxy
    HttpClient client
    final UUID owner = UUID.randomUUID()
    final UUID profileId = UUID.randomUUID()
    final UUID walletId = UUID.randomUUID()
    final UUID replayPaymentId = UUID.randomUUID()
    final AtomicInteger validations = new AtomicInteger()
    final AtomicInteger commands = new AtomicInteger()
    final List<Map> observed = Collections.synchronizedList([])
    String authMode = 'valid'
    String userMode = 'valid'
    String walletMode = 'valid'
    String paymentMode = 'uncertain'
    String providerToken
    long remainingNanos

    def setupSpec() { certificates = new RpcTestCertificates() }
    def cleanupSpec() { certificates?.close() }
    def setup() {
        def spec = this
        def authService = new AuthRpcGrpc.AuthRpcImplBase() {
            @Override void validateSession(com.arman.bank.rpc.auth.v1.Empty request, io.grpc.stub.StreamObserver<IdentityReply> out) {
                validations.incrementAndGet()
                if (authMode == 'transport') { out.onError(Status.UNAUTHENTICATED.asRuntimeException()); return }
                if (authMode == 'revoked') { respond(out, IdentityReply.newBuilder().setRejection(Rejection.newBuilder().setCode(RejectionCode.INVALID_CREDENTIALS)).build()); return }
                if (authMode == 'missing') { respond(out, IdentityReply.defaultInstance); return }
                def identity = Identity.newBuilder().setId(authMode == 'bad-id' ? 'invalid' : owner.toString())
                if (authMode != 'no-email') identity.setEmail(authMode == 'bad-email' ? 'invalid' : '  Owner@Example.TEST  ')
                respond(out, IdentityReply.newBuilder().setIdentity(identity).build())
            }
            @Override void register(RegisterRequest request, io.grpc.stub.StreamObserver<RegistrationReply> out) {
                commands.incrementAndGet(); respond(out, RegistrationReply.newBuilder().setProcessed(RegistrationProcessed.defaultInstance).build())
            }
            @Override void login(LoginRequest request, io.grpc.stub.StreamObserver<SessionReply> out) {
                commands.incrementAndGet()
                respond(out, SessionReply.newBuilder().setRejection(Rejection.newBuilder().setCode(RejectionCode.TOO_MANY_ATTEMPTS).setRetryAfterSeconds(900)).build())
            }
            @Override void exchangeSso(com.arman.bank.rpc.auth.v1.Empty request, io.grpc.stub.StreamObserver<SessionReply> out) {
                commands.incrementAndGet(); providerToken = RpcIdentity.authorization().orElse(null)
                respond(out, SessionReply.newBuilder().setSession(Session.newBuilder().setAccessToken('a' * 43).setTokenType('Bearer').setExpiresIn(1800).setExpiresAt('2030-01-01T00:00:00Z')).build())
            }
            @Override void logout(com.arman.bank.rpc.auth.v1.Empty request, io.grpc.stub.StreamObserver<EmptyReply> out) {
                commands.incrementAndGet(); respond(out, EmptyReply.newBuilder().setSuccess(com.arman.bank.rpc.auth.v1.Empty.defaultInstance).build())
            }
        }
        def users = new UserRpcGrpc.UserRpcImplBase() {
            @Override void changePhone(com.arman.bank.rpc.user.v1.PhoneRequest request, io.grpc.stub.StreamObserver<ProfileReply> out) {
                commands.incrementAndGet(); observed.add([phone:request.phoneNumber, owner:RpcIdentity.requireRequester(), email:RpcIdentity.emailHint().orElse(null)])
                respond(out, spec.profile('Owner').toBuilder().setProfile(spec.profile('Owner').profile.toBuilder().setPhoneNumber(request.phoneNumber)).build())
            }
            @Override void resolvePhone(com.arman.bank.rpc.user.v1.PhoneRequest request, io.grpc.stub.StreamObserver<com.arman.bank.rpc.user.v1.RecipientReply> out) {
                commands.incrementAndGet()
                respond(out, com.arman.bank.rpc.user.v1.RecipientReply.newBuilder().setRecipient(com.arman.bank.rpc.user.v1.Recipient.newBuilder()
                    .setIdentityId(profileId.toString()).setDisplayName('Recipient').setPhoneNumber(request.phoneNumber)).build())
            }
            @Override void saveProfile(com.arman.bank.rpc.user.v1.SaveProfileRequest request, io.grpc.stub.StreamObserver<ProfileReply> out) {
                commands.incrementAndGet()
                observed.add([owner: RpcIdentity.requireRequester(), email: RpcIdentity.emailHint().orElse(null), name: request.displayName])
                respond(out, spec.profile(request.displayName))
            }
            @Override void getProfile(com.arman.bank.rpc.user.v1.Empty request, io.grpc.stub.StreamObserver<ProfileReply> out) {
                commands.incrementAndGet(); observed.add([owner: RpcIdentity.requireRequester(), email: RpcIdentity.emailHint().orElse(null)])
                if (userMode == 'locked') { respond(out, ProfileReply.newBuilder().setRejection(com.arman.bank.rpc.user.v1.Rejection.newBuilder().setCode(com.arman.bank.rpc.user.v1.RejectionCode.MIGRATION_LOCKED_REJECTED)).build()); return }
                respond(out, spec.profile('Owner'))
            }
        }
        def wallets = new WalletRpcGrpc.WalletRpcImplBase() {
            @Override void listWallets(com.arman.bank.rpc.wallet.v1.Empty request, io.grpc.stub.StreamObserver<com.arman.bank.rpc.wallet.v1.WalletsReply> out) {
                commands.incrementAndGet()
                respond(out, com.arman.bank.rpc.wallet.v1.WalletsReply.newBuilder().setWallets(com.arman.bank.rpc.wallet.v1.Wallets.defaultInstance).build())
            }
            @Override void openWallet(com.arman.bank.rpc.wallet.v1.CurrencyRequest request, io.grpc.stub.StreamObserver<WalletReply> out) {
                commands.incrementAndGet()
                if (walletMode == 'uncertain') { out.onError(Status.UNAVAILABLE.asRuntimeException()); return }
                respond(out, WalletReply.newBuilder().setWallet(Wallet.newBuilder().setId(walletId.toString()).setOwnerId(owner.toString())
                    .setCurrency(com.arman.bank.rpc.wallet.v1.Currency.AED).setStatus(com.arman.bank.rpc.wallet.v1.WalletStatus.ACTIVE)
                    .setProvisioningStatus(com.arman.bank.rpc.wallet.v1.ProvisioningStatus.PENDING)).build())
            }
            @Override void getBalance(com.arman.bank.rpc.wallet.v1.WalletIdRequest request, io.grpc.stub.StreamObserver<com.arman.bank.rpc.wallet.v1.BalanceReply> out) {
                commands.incrementAndGet(); observed.add([wallet: request.walletId])
                respond(out, com.arman.bank.rpc.wallet.v1.BalanceReply.newBuilder().setBalance(com.arman.bank.rpc.wallet.v1.Balance.newBuilder()
                    .setWalletId(request.walletId).setCurrency(com.arman.bank.rpc.wallet.v1.Currency.AED).setBalanceMinor(123)).build())
            }
        }
        def payments = new PaymentRpcGrpc.PaymentRpcImplBase() {
            @Override void getPayment(com.arman.bank.rpc.payment.v1.PaymentIdRequest request, io.grpc.stub.StreamObserver<com.arman.bank.rpc.payment.v1.PaymentReply> out) {
                commands.incrementAndGet()
                respond(out, com.arman.bank.rpc.payment.v1.PaymentReply.newBuilder().setRejection(com.arman.bank.rpc.payment.v1.Rejection.newBuilder()
                    .setCode(paymentMode == 'fenced' ? com.arman.bank.rpc.payment.v1.RejectionCode.RECOVERY_FENCED : com.arman.bank.rpc.payment.v1.RejectionCode.NOT_FOUND)).build())
            }
            @Override void listPayments(com.arman.bank.rpc.payment.v1.Empty request, io.grpc.stub.StreamObserver<com.arman.bank.rpc.payment.v1.PaymentsReply> out) {
                commands.incrementAndGet()
                respond(out, com.arman.bank.rpc.payment.v1.PaymentsReply.newBuilder().setPayments(com.arman.bank.rpc.payment.v1.Payments.defaultInstance).build())
            }
            @Override void listNotifications(com.arman.bank.rpc.payment.v1.Empty request, io.grpc.stub.StreamObserver<com.arman.bank.rpc.payment.v1.NotificationsReply> out) {
                commands.incrementAndGet()
                respond(out, com.arman.bank.rpc.payment.v1.NotificationsReply.newBuilder().setNotifications(com.arman.bank.rpc.payment.v1.Notifications.defaultInstance).build())
            }
            @Override void pageNotifications(com.arman.bank.rpc.payment.v1.PageRequest request, io.grpc.stub.StreamObserver<com.arman.bank.rpc.payment.v1.NotificationsPageReply> out) {
                commands.incrementAndGet()
                respond(out, com.arman.bank.rpc.payment.v1.NotificationsPageReply.newBuilder().setPage(com.arman.bank.rpc.payment.v1.NotificationsPage.defaultInstance).build())
            }
            @Override void readNotification(com.arman.bank.rpc.payment.v1.NotificationIdRequest request, io.grpc.stub.StreamObserver<com.arman.bank.rpc.payment.v1.NotificationReply> out) {
                commands.incrementAndGet()
                respond(out, com.arman.bank.rpc.payment.v1.NotificationReply.newBuilder().setNotification(com.arman.bank.rpc.payment.v1.Notification.newBuilder()
                    .setId(request.notificationId).setPaymentId(walletId.toString()).setType(com.arman.bank.rpc.payment.v1.NotificationType.PAYMENT_RECEIVED)
                    .setCurrency(com.arman.bank.rpc.payment.v1.Currency.AED).setAmountMinor(120).setCreatedAt('2026-01-01T00:00:00Z').setReadAt('2026-01-01T00:00:01Z')).build())
            }
            @Override void submitPayment(com.arman.bank.rpc.payment.v1.SubmitPaymentRequest request, io.grpc.stub.StreamObserver<com.arman.bank.rpc.payment.v1.PaymentReply> out) {
                commands.incrementAndGet(); remainingNanos = Context.current().deadline.timeRemaining(java.util.concurrent.TimeUnit.NANOSECONDS)
                observed.add([owner: RpcIdentity.requireRequester(), source: request.sourceWalletId, recipient: request.recipientId, amount: request.amountMinor, key: request.idempotencyKey])
                if (paymentMode.startsWith('fenced')) {
                    def rejection = com.arman.bank.rpc.payment.v1.Rejection.newBuilder().setCode(com.arman.bank.rpc.payment.v1.RejectionCode.RECOVERY_FENCED)
                    if (paymentMode == 'fenced-invalid-retry') rejection.setRetryAfterSeconds(1)
                    respond(out, com.arman.bank.rpc.payment.v1.PaymentReply.newBuilder().setRejection(rejection).build())
                    return
                }
                if (paymentMode == 'completed-replay') {
                    respond(out, com.arman.bank.rpc.payment.v1.PaymentReply.newBuilder().setPayment(com.arman.bank.rpc.payment.v1.Payment.newBuilder()
                        .setId(replayPaymentId.toString()).setRequesterId(owner.toString()).setRecipientId(request.recipientId)
                        .setSourceWalletId(request.sourceWalletId).setDestinationWalletId(walletId.toString()).setRecipientPhone(request.recipientPhone)
                        .setCurrency(request.currency).setAmountMinor(request.amountMinor).setStatus(com.arman.bank.rpc.payment.v1.PaymentStatus.COMPLETED)
                        .setCreatedAt('2026-01-01T00:00:00Z').setUpdatedAt('2026-01-01T00:00:01Z')).build())
                    return
                }
                out.onError(Status.UNAVAILABLE.asRuntimeException())
            }
            @Override void pagePayments(com.arman.bank.rpc.payment.v1.PageRequest request, io.grpc.stub.StreamObserver<com.arman.bank.rpc.payment.v1.PaymentsPageReply> out) {
                commands.incrementAndGet(); observed.add([limit: request.hasLimit() ? request.limit : null, cursor: request.hasCursor() ? request.cursor : null])
                respond(out, com.arman.bank.rpc.payment.v1.PaymentsPageReply.newBuilder().setPage(com.arman.bank.rpc.payment.v1.PaymentsPage.defaultInstance).build())
            }
        }
        host = RpcServerHost.start(certificates.config('server', [INTERNAL_GRPC_PORT: RpcTestCertificates.availablePort().toString()]), { true }, [authService, users, wallets, payments])
        def target = "localhost:${host.port()}".toString()
        rpc = GatewayRpcClients.open(certificates.environment('client', [INTERNAL_GRPC_ENABLED:'false', AUTH_GRPC_TARGET:target, USER_GRPC_TARGET:target, WALLET_GRPC_TARGET:target, PAYMENT_GRPC_TARGET:target]))
        def unusedHttp = URI.create('http://127.0.0.1:1')
        authProxy = new AuthProxy(unusedHttp, RpcTestCertificates.SERVICE_KEY, Clock.systemUTC(), rpc)
        protectedProxy = new ProtectedProxy(unusedHttp, unusedHttp, unusedHttp, unusedHttp, RpcTestCertificates.SERVICE_KEY, rpc)
        runtime = ServiceRuntime.start('app-gateway', 0, null, { authProxy.configure(it); protectedProxy.configure(it) })
        client = HttpClient.newHttpClient()
    }
    ProfileReply profile(String name) {
        def p = Profile.newBuilder().setId(profileId.toString()).setIdentityId(owner.toString()).setDisplayName(name)
        if (userMode != 'missing-bool') p.setPhoneVerified(false)
        ProfileReply.newBuilder().setProfile(p).build()
    }
    static void respond(out, reply) { out.onNext(reply); out.onCompleted() }
    def cleanup() { client?.close(); runtime?.close(); authProxy?.close(); protectedProxy?.close(); rpc?.close(); host?.close() }
    def request(String method, String path, String body = null, Map headers = [:]) {
        def request = HttpRequest.newBuilder(URI.create("http://localhost:${runtime.port()}${path}"))
            .header('Authorization', 'Bearer ' + ('a' * 43)).header('Content-Type', 'application/json')
            .header('X-Identity-Id', UUID.randomUUID().toString()).header('X-Identity-Email', 'attacker@example.test').header('X-Service-Key', 'forged')
        headers.each { k,v -> request.header(k,v) }
        client.send(request.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString())
    }
    def 'verified owner and nullable email are forwarded only to profile save and session revalidated per request'() {
        when:
        def saved = request('PUT', '/v1/users/me', '{"display_name":"Owner"}')
        def read = request('GET', '/v1/users/me')
        then:
        saved.statusCode() == 200
        InternalHttp.JSON.readTree(saved.body()).get('phone_number').isNull()
        read.statusCode() == 200
        observed == [[owner:owner, email:'owner@example.test', name:'Owner'], [owner:owner, email:null]]
        validations.get() == 2
        when:
        authMode = 'revoked'
        def revoked = request('GET', '/v1/users/me')
        then:
        revoked.statusCode() == 401
        commands.get() == 2
        validations.get() == 3
    }
    def 'Auth invalid session differs from peer credentials and malformed typed identity: #mode'() {
        given: authMode = mode
        when: def response = request('GET', '/v1/users/me')
        then:
        response.statusCode() == status
        InternalHttp.JSON.readTree(response.body()).get('error').textValue() == code
        commands.get() == 0
        where:
        mode        | status | code
        'revoked'   | 401    | 'invalid_credentials'
        'transport' | 503    | 'service_unavailable'
        'missing'   | 503    | 'service_unavailable'
        'bad-id'    | 503    | 'service_unavailable'
        'bad-email' | 503    | 'service_unavailable'
    }
    def 'strict public JSON rejection precedes RPC mapping: #body'() {
        when: def response = request('PUT', '/v1/users/me', body)
        then:
        response.statusCode() == 400
        response.body() == '{"error":"request_rejected"}'
        commands.get() == 0
        where:
        body << ['{}', '[]', '{"display_name":1}', '{"display_name":null}', '{"display_name":"A","unexpected":"B"}', '{"display_name":"A","display_name":"B"}', '{"display_name":"A"} {}']
    }
    def 'missing verification flag and migration lock fail closed: #mode'() {
        given: userMode = mode
        when: def response = request('GET', '/v1/users/me')
        then: response.statusCode() == 503
        where: mode << ['missing-bool', 'locked']
    }
    def 'pending wallet admission preserves 202 and uncertain write has no HTTP fallback or retry'() {
        when: def opened = request('POST', '/v1/wallets', '{"currency":"AED"}')
        then:
        opened.statusCode() == 202
        InternalHttp.JSON.readTree(opened.body()).get('ledger_account_id').isNull()
        when:
        walletMode = 'uncertain'
        def uncertain = request('POST', '/v1/wallets', '{"currency":"AED"}')
        then:
        uncertain.statusCode() == 503
        commands.get() == 2
    }
    def 'accepted uppercase public UUID becomes canonical typed wallet id'() {
        when: def response = request('GET', "/v1/wallets/${walletId.toString().toUpperCase(Locale.ROOT)}/balance")
        then:
        response.statusCode() == 200
        observed == [[wallet:walletId.toString()]]
    }
    def 'payment dispatch retains canonical IDs stable key integer fils and twenty second cap under uncertainty'() {
        given:
        def recipient = UUID.randomUUID()
        def body = InternalHttp.JSON.writeValueAsString([source_wallet_id:walletId.toString().toUpperCase(Locale.ROOT), recipient_id:recipient.toString().toUpperCase(Locale.ROOT), recipient_phone:'+971501234567', currency:'AED', amount_minor:123L])
        when: def response = request('POST', '/v1/payments', body, ['Idempotency-Key':'stable_command'])
        then:
        response.statusCode() == 503
        commands.get() == 1
        observed == [[owner:owner, source:walletId.toString(), recipient:recipient.toString(), amount:123L, key:'stable_command']]
        remainingNanos > 0 && remainingNanos <= java.time.Duration.ofSeconds(20).toNanos()
    }
    def 'typed recovery fence preserves public HTTP unavailability policy and an authorized completed replay remains successful'() {
        given:
        def body = InternalHttp.JSON.writeValueAsString([source_wallet_id:walletId.toString(), recipient_id:UUID.randomUUID().toString(),
            recipient_phone:'+971501234567', currency:'AED', amount_minor:123L])
        paymentMode = 'fenced'
        when: def fenced = request('POST', '/v1/payments', body, ['Idempotency-Key':'stable_replay'])
        then:
        fenced.statusCode() == 503
        fenced.body() == '{"error":"service_unavailable"}'
        !fenced.headers().firstValue('Retry-After').present
        commands.get() == 1 && validations.get() == 1
        when:
        // Synthetic owning-service reply establishes gateway parity, not durable replay correctness.
        paymentMode = 'completed-replay'
        def replay = request('POST', '/v1/payments', body, ['Idempotency-Key':'stable_replay'])
        then:
        replay.statusCode() == 200
        InternalHttp.JSON.readTree(replay.body()).get('id').textValue() == replayPaymentId.toString()
        InternalHttp.JSON.readTree(replay.body()).get('status').textValue() == 'COMPLETED'
        commands.get() == 2 && validations.get() == 2
        observed[0] == observed[1]
    }
    def 'recovery fence cannot authorize reads or malformed retry semantics'() {
        given:
        paymentMode = 'fenced'
        when: def read = request('GET', "/v1/payments/${replayPaymentId}")
        then:
        read.statusCode() == 503
        read.body() == '{"error":"service_unavailable"}'
        when:
        paymentMode = 'fenced-invalid-retry'
        def body = InternalHttp.JSON.writeValueAsString([source_wallet_id:walletId.toString(), recipient_id:UUID.randomUUID().toString(),
            recipient_phone:'+971501234567', currency:'AED', amount_minor:123L])
        def malformed = request('POST', '/v1/payments', body, ['Idempotency-Key':'stable_replay'])
        then:
        malformed.statusCode() == 503
        malformed.body() == '{"error":"service_unavailable"}'
        !malformed.headers().firstValue('Retry-After').present
    }
    def 'page request and explicit null cursor retain public shape'() {
        when: def response = request('GET', '/v1/payments/page?limit=17&cursor=signed_cursor')
        then:
        response.statusCode() == 200
        response.body() == '{"payments":[],"next_cursor":null}'
        observed == [[limit:17, cursor:'signed_cursor']]
    }
    def 'remaining allowlisted business methods retain typed public response shapes: #path'() {
        when: def response = request(method, path, body)
        then:
        response.statusCode() == status
        InternalHttp.JSON.readTree(response.body()).has(field)
        commands.get() == 1
        where:
        method | path                        | body                                 | status | field
        'PUT'  | '/v1/users/me/phone'        | '{"phone_number":"+971501234567"}'  | 200    | 'phone_verified'
        'POST' | '/v1/recipients/resolve'    | '{"phone_number":"+971501234567"}'  | 200    | 'identity_id'
        'GET'  | '/v1/wallets'               | null                                 | 200    | 'wallets'
        'GET'  | '/v1/payments'              | null                                 | 200    | 'payments'
        'GET'  | '/v1/payments/11111111-1111-1111-1111-111111111111' | null           | 404    | 'error'
        'GET'  | '/v1/notifications'         | null                                 | 200    | 'notifications'
        'GET'  | '/v1/notifications/page'    | null                                 | 200    | 'next_cursor'
        'POST' | '/v1/notifications/11111111-1111-1111-1111-111111111111/read' | null | 200    | 'read_at'
    }
    def 'Auth rate limit preserves 900 seconds and logout remains body free'() {
        when:
        def limited = request('POST', '/v1/auth/login', '{"email":"a@example.test","password":"synthetic"}')
        def logout = request('POST', '/v1/auth/logout')
        then:
        limited.statusCode() == 429
        limited.headers().firstValue('Retry-After').orElse(null) == '900'
        logout.statusCode() == 204
        logout.body().empty
    }
    def 'SSO token larger than ordinary body is moved only into trusted bearer metadata'() {
        given: def token = 'x' * 6000
        when: def response = request('POST', '/v1/auth/sso', InternalHttp.JSON.writeValueAsString([access_token:token]))
        then:
        response.statusCode() == 200
        providerToken == 'Bearer ' + token
        commands.get() == 1
    }
    def 'public body bounds body free routes invalid pages and private route allowlist reject before business dispatch'() {
        when: def response = request(method, path, body)
        then:
        response.statusCode() == status
        commands.get() == 0
        where:
        method | path                          | body                       | status
        'PUT'  | '/v1/users/me'                | ('x' * 4097)               | 413
        'GET'  | '/v1/users/me'                | '{}'                       | 400
        'GET'  | '/v1/payments/page?limit=101'  | null                       | 400
        'POST' | '/v1/payments'                | '{}'                       | 400
        'GET'  | '/v1/internal/wallets/by-owner/x/currency/AED' | null       | 404
        'GET'  | '/v1/ledger/accounts'         | null                       | 404
    }
    def 'assistant Auth validation and bank reads use core typed clients without HTTP fallback in RPC mode'() {
        given:
        AssistantProxy assistant
        def responder = { String message, String handle, long deadline ->
            assert assistant.executeRead(handle, 'wallets', null).get('wallets').isArray()
            def balance = assistant.executeRead(handle, 'balance', walletId.toString())
            assert assistant.executeRead(handle, 'payments', null).get('payments').isArray()
            new AssistantProxy.AssistantAnswer(200, { -> InternalHttp.JSON.valueToTree([
                reply:'Your balance is 1.23 AED.', outcome:'answered', citations:[],
                facts:[wallets:[InternalHttp.JSON.convertValue(balance, Map)], last_transaction:null], provenance:[]])
            } as AssistantProxy.AnswerBody)
        } as AssistantProxy.AssistantResponder
        def unusedHttp = URI.create('http://127.0.0.1:1')
        assistant = new AssistantProxy(unusedHttp, unusedHttp, unusedHttp, RpcTestCertificates.SERVICE_KEY,
            unusedHttp, 'synthetic-gateway-assistant-key-0123456789', 'synthetic-assistant-gateway-key-0123456789', Clock.systemUTC(), rpc, responder)
        def assistantRuntime = ServiceRuntime.start('app-gateway', 0, null, { assistant.configure(it) })
        when:
        def response = client.send(HttpRequest.newBuilder(URI.create("http://localhost:${assistantRuntime.port()}/v1/assistant/messages"))
            .header('Authorization','Bearer ' + ('a' * 43)).header('Content-Type','application/json')
            .POST(HttpRequest.BodyPublishers.ofString('{"message":"My balance"}')).build(), HttpResponse.BodyHandlers.ofString())
        then:
        response.statusCode() == 200
        validations.get() == 5 && commands.get() == 3
        observed.contains([wallet:walletId.toString()])
        observed.contains([limit:50, cursor:null])
        assistant.activeDelegations() == 0
        cleanup:
        assistantRuntime?.close(); assistant?.close()
    }
}
