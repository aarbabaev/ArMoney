package com.arman.bank.appgateway;

import com.arman.bank.runtime.InternalHttp;
import com.arman.bank.runtime.rpc.*;
import com.arman.bank.rpc.auth.v1.AuthRpcGrpc;
import com.arman.bank.rpc.user.v1.UserRpcGrpc;
import com.arman.bank.rpc.wallet.v1.WalletRpcGrpc;
import com.arman.bank.rpc.payment.v1.PaymentRpcGrpc;
import io.grpc.Channel;
import io.grpc.stub.AbstractStub;
import io.javalin.http.Context;
import java.time.Duration;
import java.util.*;
import java.io.IOException;

/** Private typed callers only. Public routes and authorization remain gateway owned. */
final class GatewayRpcClients implements AutoCloseable {
    private final List<RpcChannels> channels;
    private final AuthRpcGrpc.AuthRpcBlockingStub auth;
    private final UserRpcGrpc.UserRpcBlockingStub users;
    private final WalletRpcGrpc.WalletRpcBlockingStub wallets;
    private final PaymentRpcGrpc.PaymentRpcBlockingStub payments;

    static GatewayRpcClients open(Map<String,String> env) throws IOException {
        var config = RpcConfiguration.from(env);
        if (!config.outboundEnabled()) return null;
        var opened = new ArrayList<RpcChannels>();
        try {
            opened.add(RpcChannels.openCore(config, env, "AUTH_GRPC_TARGET", "armoney.auth.v1.AuthRpc"));
            opened.add(RpcChannels.openCore(config, env, "USER_GRPC_TARGET", "armoney.user.v1.UserRpc"));
            opened.add(RpcChannels.openCore(config, env, "WALLET_GRPC_TARGET", "armoney.wallet.v1.WalletRpc"));
            opened.add(RpcChannels.openCore(config, env, "PAYMENT_GRPC_TARGET", "armoney.payment.v1.PaymentRpc"));
            return new GatewayRpcClients(opened);
        } catch (Exception failure) { opened.forEach(RpcChannels::close); throw failure; }
    }
    private GatewayRpcClients(List<RpcChannels> channels) {
        this(channels.get(0).channel(), channels.get(1).channel(), channels.get(2).channel(), channels.get(3).channel(), channels);
    }
    GatewayRpcClients(Channel auth, Channel users, Channel wallets, Channel payments) {
        this(auth, users, wallets, payments, List.of());
    }
    private GatewayRpcClients(Channel auth, Channel users, Channel wallets, Channel payments, List<RpcChannels> channels) {
        this.auth = AuthRpcGrpc.newBlockingStub(auth); this.users = UserRpcGrpc.newBlockingStub(users);
        this.wallets = WalletRpcGrpc.newBlockingStub(wallets); this.payments = PaymentRpcGrpc.newBlockingStub(payments);
        this.channels = List.copyOf(channels);
    }
    record Reply(int status, Object body, Integer retryAfter) {
        Reply(int status, Object body) { this(status, body, null); }
        void write(Context ctx) {
            if (retryAfter != null) ctx.header("Retry-After", retryAfter.toString());
            if (status == 204) ctx.status(204); else InternalHttp.reply(ctx, status, body);
        }
    }
    record Actor(UUID owner, String email) {}
    static final class InvalidSession extends RuntimeException {}
    static final class InvalidReply extends RuntimeException {}
    static void require(boolean condition) { if (!condition) throw new InvalidReply(); }
    private static <S extends AbstractStub<S>> S call(S stub, int seconds, Actor actor, String bearer) {
        return RpcCalls.bounded(RpcCalls.withContext(stub, actor == null ? null : actor.owner(),
            actor == null ? null : actor.email(), bearer), Duration.ofSeconds(seconds));
    }
    Actor validate(String token) {
        return validate(token, Duration.ofSeconds(5));
    }
    Actor validate(String token, Duration cap) {
        var reply = RpcCalls.bounded(RpcCalls.withContext(auth, null, null, token), cap)
            .validateSession(com.arman.bank.rpc.auth.v1.Empty.getDefaultInstance());
        if (reply.hasRejection()) {
            var rejection = reply.getRejection();
            require(rejection.hasCode() && !rejection.hasRetryAfterSeconds());
            if (rejection.getCode() == com.arman.bank.rpc.auth.v1.RejectionCode.INVALID_CREDENTIALS) throw new InvalidSession();
            throw new InvalidReply();
        }
        require(reply.hasIdentity());
        var identity = reply.getIdentity();
        require(identity.hasId());
        return new Actor(UUID.fromString(RpcJsonViews.uuid(identity.getId())),
            identity.hasEmail() ? RpcJsonViews.email(identity.getEmail()) : null);
    }
    Reply auth(Context ctx, String path, String bearer) {
        var stub = call(auth, 5, null, bearer);
        if (path.endsWith("/register")) {
            var body = authBody(ctx, "email", "password", "phone_number");
            if (body == null) return error(400, "invalid_request");
            var reply = stub.register(com.arman.bank.rpc.auth.v1.RegisterRequest.newBuilder()
                .setEmail(body.get("email").textValue()).setPassword(body.get("password").textValue())
                .setPhoneNumber(body.get("phone_number").textValue()).build());
            if (reply.hasRejection()) return authRejected(reply.getRejection());
            require(reply.hasProcessed());
            return new Reply(202, Map.of("message", "registration_processed"));
        }
        if (path.endsWith("/login") || path.endsWith("/sso")) {
            com.arman.bank.rpc.auth.v1.SessionReply reply;
            if (path.endsWith("/login")) {
                var body = authBody(ctx, "email", "password");
                if (body == null) return error(400, "invalid_request");
                reply = stub.login(com.arman.bank.rpc.auth.v1.LoginRequest.newBuilder()
                    .setEmail(body.get("email").textValue()).setPassword(body.get("password").textValue()).build());
            } else {
                // SSO is the existing 12 KiB public exception; only provider bearer becomes trusted metadata.
                var body = InternalHttp.body(ctx, "access_token");
                String accessToken = body.get("access_token").textValue();
                if (accessToken.length() > 8192 || !accessToken.matches("[A-Za-z0-9._~+/-]+=*")) return error(400, "invalid_request");
                reply = call(auth, 5, null, "Bearer " + accessToken).exchangeSso(com.arman.bank.rpc.auth.v1.Empty.getDefaultInstance());
            }
            if (reply.hasRejection()) return authRejected(reply.getRejection());
            require(reply.hasSession());
            return new Reply(200, RpcJsonViews.session(reply.getSession()));
        }
        if (path.endsWith("/me")) {
            var reply = stub.validateSession(com.arman.bank.rpc.auth.v1.Empty.getDefaultInstance());
            if (reply.hasRejection()) return authRejected(reply.getRejection());
            require(reply.hasIdentity());
            return new Reply(200, RpcJsonViews.identity(reply.getIdentity()));
        }
        if (path.endsWith("/logout")) {
            var reply = stub.logout(com.arman.bank.rpc.auth.v1.Empty.getDefaultInstance());
            if (reply.hasRejection()) return authRejected(reply.getRejection());
            require(reply.hasSuccess()); return new Reply(204, null);
        }
        throw new IllegalArgumentException("Unlisted Auth operation");
    }
    private static com.fasterxml.jackson.databind.JsonNode authBody(Context ctx, String... fields) {
        try { return InternalHttp.body(ctx, fields); }
        catch (io.javalin.http.BadRequestResponse invalid) { return null; }
    }
    static Reply error(int status, String error) { return new Reply(status, Map.of("error", error)); }
    private static Reply authRejected(com.arman.bank.rpc.auth.v1.Rejection r) {
        require(r.hasCode());
        int expectedRetry = switch (r.getCode()) { case TOO_MANY_ATTEMPTS -> 900; case SERVER_BUSY -> 1; default -> 0; };
        require(expectedRetry == 0 ? !r.hasRetryAfterSeconds() : r.hasRetryAfterSeconds() && r.getRetryAfterSeconds() == expectedRetry);
        var result = switch (r.getCode()) {
            case INVALID_REQUEST -> error(400, "invalid_request");
            case INVALID_CREDENTIALS -> error(401, "invalid_credentials");
            case REGISTRATION_CONFLICT -> error(409, "registration_conflict");
            case TOO_MANY_ATTEMPTS -> error(429, "too_many_attempts");
            case SERVER_BUSY -> error(429, "server_busy");
            case BAD_REQUEST_REJECTED -> error(400, "request_rejected");
            case UNAUTHORIZED_REJECTED -> error(401, "request_rejected");
            case NOT_FOUND_REJECTED -> error(404, "request_rejected");
            case PAYLOAD_TOO_LARGE_REJECTED -> error(413, "request_rejected");
            case SERVICE_UNAVAILABLE -> error(503, "service_unavailable");
            default -> throw new InvalidReply();
        };
        require(!r.hasRetryAfterSeconds() || r.getRetryAfterSeconds() > 0 && result.status() == 429);
        return new Reply(result.status(), result.body(), r.hasRetryAfterSeconds() ? r.getRetryAfterSeconds() : null);
    }
    Reply business(Context ctx, String path, Actor actor, String idempotencyKey) {
        if (path.startsWith("/v1/users/")) return user(ctx, path, actor);
        if (path.startsWith("/v1/wallets")) return wallet(ctx, path, actor);
        return payment(ctx, path, actor, idempotencyKey);
    }
    private Reply user(Context ctx, String path, Actor actor) {
        var stub = call(users, 8, path.equals("/v1/users/me") && ctx.method().name().equals("PUT") ? actor : new Actor(actor.owner(), null), null);
        if (path.equals("/v1/users/resolve-phone")) {
            var body = InternalHttp.body(ctx, "phone_number");
            var r = stub.resolvePhone(com.arman.bank.rpc.user.v1.PhoneRequest.newBuilder().setPhoneNumber(body.get("phone_number").textValue()).build());
            if (r.hasRejection()) return userRejected(r.getRejection());
            require(r.hasRecipient()); return new Reply(200, RpcJsonViews.recipient(r.getRecipient()));
        }
        com.arman.bank.rpc.user.v1.ProfileReply r;
        if (path.equals("/v1/users/me/phone")) {
            var body = InternalHttp.body(ctx, "phone_number");
            r = stub.changePhone(com.arman.bank.rpc.user.v1.PhoneRequest.newBuilder().setPhoneNumber(body.get("phone_number").textValue()).build());
        } else if (ctx.method().name().equals("PUT")) {
            var body = InternalHttp.body(ctx, "display_name");
            r = stub.saveProfile(com.arman.bank.rpc.user.v1.SaveProfileRequest.newBuilder().setDisplayName(body.get("display_name").textValue()).build());
        } else r = stub.getProfile(com.arman.bank.rpc.user.v1.Empty.getDefaultInstance());
        if (r.hasRejection()) return userRejected(r.getRejection());
        require(r.hasProfile()); return new Reply(200, RpcJsonViews.profile(r.getProfile(), actor.owner()));
    }
    private static Reply userRejected(com.arman.bank.rpc.user.v1.Rejection r) {
        require(r.hasCode());
        boolean limited = r.getCode() == com.arman.bank.rpc.user.v1.RejectionCode.LOOKUP_LIMIT_EXCEEDED
            || r.getCode() == com.arman.bank.rpc.user.v1.RejectionCode.MIGRATION_LIMIT_REJECTED;
        require(limited ? r.hasRetryAfterSeconds() && r.getRetryAfterSeconds() == 60 : !r.hasRetryAfterSeconds());
        return switch(r.getCode()) {
            case INVALID_REQUEST -> error(400, "invalid_request");
            case BAD_REQUEST_REJECTED -> error(400, "request_rejected");
            case NOT_FOUND_REJECTED -> error(404, "request_rejected");
            case CONFLICT_REJECTED -> error(409, "request_rejected");
            case PAYLOAD_TOO_LARGE_REJECTED -> error(413, "request_rejected");
            case REGISTRATION_PHONE_CONFLICT -> error(409, "registration_phone_conflict");
            case LOOKUP_LIMIT_EXCEEDED -> new Reply(429, Map.of("error", "lookup_limit_exceeded"), 60);
            case MIGRATION_CONFLICT_REJECTED -> error(409, "rejected");
            case MIGRATION_LIMIT_REJECTED -> new Reply(429, Map.of("error", "rejected"), 60);
            case SERVICE_UNAVAILABLE, MIGRATION_LOCKED_REJECTED, MIGRATION_UNAVAILABLE -> error(503, "service_unavailable");
            default -> throw new InvalidReply();
        };
    }
    private Reply wallet(Context ctx, String path, Actor actor) {
        var stub = call(wallets, 8, new Actor(actor.owner(), null), null);
        if (path.endsWith("/balance")) {
            var r = stub.getBalance(com.arman.bank.rpc.wallet.v1.WalletIdRequest.newBuilder().setWalletId(path.split("/")[3]).build());
            if (r.hasRejection()) return walletRejected(r.getRejection());
            require(r.hasBalance()); return new Reply(200, RpcJsonViews.balance(r.getBalance(), path.split("/")[3]));
        }
        if (ctx.method().name().equals("POST")) {
            var body = InternalHttp.body(ctx, "currency");
            if (!body.get("currency").textValue().equals("AED")) return error(400, "invalid_request");
            var r = stub.openWallet(com.arman.bank.rpc.wallet.v1.CurrencyRequest.newBuilder().setCurrency(com.arman.bank.rpc.wallet.v1.Currency.AED).build());
            if (r.hasRejection()) return walletRejected(r.getRejection());
            require(r.hasWallet()); var view = RpcJsonViews.wallet(r.getWallet(), actor.owner());
            return new Reply("ACTIVE".equals(view.get("status")) && "PENDING".equals(view.get("provisioning_status")) ? 202 : 200, view);
        }
        var r = stub.listWallets(com.arman.bank.rpc.wallet.v1.Empty.getDefaultInstance());
        if (r.hasRejection()) return walletRejected(r.getRejection());
        require(r.hasWallets());
        return new Reply(200, Map.of("wallets", r.getWallets().getWalletsList().stream().map(w -> RpcJsonViews.wallet(w, actor.owner())).toList()));
    }
    private static Reply walletRejected(com.arman.bank.rpc.wallet.v1.Rejection r) {
        require(r.hasCode() && !r.hasRetryAfterSeconds());
        return switch(r.getCode()) {
            case INVALID_REQUEST -> error(400, "invalid_request");
            case BAD_REQUEST_REJECTED -> error(400, "request_rejected");
            case NOT_FOUND_REJECTED -> error(404, "request_rejected");
            case CONFLICT_REJECTED -> error(409, "request_rejected");
            case PAYLOAD_TOO_LARGE_REJECTED -> error(413, "request_rejected");
            case SERVICE_UNAVAILABLE -> error(503, "service_unavailable");
            default -> throw new InvalidReply();
        };
    }
    private Reply payment(Context ctx, String path, Actor actor, String key) {
        boolean submit = path.equals("/v1/payments") && ctx.method().name().equals("POST");
        var stub = call(payments, submit ? 20 : 8, new Actor(actor.owner(), null), null);
        if (submit) {
            var body = paymentBody(ctx);
            if (body == null) return error(400, "request_rejected");
            String source, recipient;
            try { source = publicUuid(body.get("source_wallet_id").textValue()); recipient = publicUuid(body.get("recipient_id").textValue()); }
            catch (IllegalArgumentException e) { return error(400, "invalid_request"); }
            if (!body.get("currency").textValue().equals("AED")) return error(400, "invalid_request");
            var r = stub.submitPayment(com.arman.bank.rpc.payment.v1.SubmitPaymentRequest.newBuilder()
                .setSourceWalletId(source).setRecipientId(recipient).setRecipientPhone(body.get("recipient_phone").textValue())
                .setCurrency(com.arman.bank.rpc.payment.v1.Currency.AED).setAmountMinor(body.get("amount_minor").longValue()).setIdempotencyKey(key).build());
            if (r.hasRejection()) return paymentRejected(r.getRejection(), true);
            require(r.hasPayment()); return new Reply(r.getPayment().getStatus() == com.arman.bank.rpc.payment.v1.PaymentStatus.PENDING ? 202 : 200, RpcJsonViews.payment(r.getPayment(), actor.owner()));
        }
        if (path.startsWith("/v1/payments/page") || path.startsWith("/v1/notifications/page")) {
            var request = com.arman.bank.rpc.payment.v1.PageRequest.newBuilder();
            if (path.contains("?")) for (var pair : path.substring(path.indexOf('?') + 1).split("&")) {
                if (pair.startsWith("limit=")) request.setLimit(Integer.parseInt(pair.substring(6)));
                else request.setCursor(pair.substring(7));
            }
            if (path.startsWith("/v1/payments/")) {
                var r = stub.pagePayments(request.build());
                if (r.hasRejection()) return paymentRejected(r.getRejection());
                require(r.hasPage()); require(r.getPage().getPaymentsCount() <= 100);
                return new Reply(200, RpcJsonViews.map("payments", r.getPage().getPaymentsList().stream().map(p -> RpcJsonViews.payment(p, actor.owner())).toList(),
                    "next_cursor", r.getPage().hasNextCursor() ? RpcJsonViews.cursor(r.getPage().getNextCursor()) : null));
            }
            var r = stub.pageNotifications(request.build());
            if (r.hasRejection()) return paymentRejected(r.getRejection());
            require(r.hasPage()); require(r.getPage().getNotificationsCount() <= 100);
            return new Reply(200, RpcJsonViews.map("notifications", r.getPage().getNotificationsList().stream().map(RpcJsonViews::notification).toList(),
                "next_cursor", r.getPage().hasNextCursor() ? RpcJsonViews.cursor(r.getPage().getNextCursor()) : null));
        }
        if (path.equals("/v1/payments")) {
            var r = stub.listPayments(com.arman.bank.rpc.payment.v1.Empty.getDefaultInstance());
            if (r.hasRejection()) return paymentRejected(r.getRejection());
            require(r.hasPayments()); require(r.getPayments().getPaymentsCount() <= 100);
            return new Reply(200, Map.of("payments", r.getPayments().getPaymentsList().stream().map(p -> RpcJsonViews.payment(p, actor.owner())).toList()));
        }
        if (path.startsWith("/v1/payments/")) {
            var r = stub.getPayment(com.arman.bank.rpc.payment.v1.PaymentIdRequest.newBuilder().setPaymentId(path.split("/")[3]).build());
            if (r.hasRejection()) return paymentRejected(r.getRejection());
            require(r.hasPayment()); return new Reply(200, RpcJsonViews.payment(r.getPayment(), actor.owner()));
        }
        if (path.equals("/v1/notifications")) {
            var r = stub.listNotifications(com.arman.bank.rpc.payment.v1.Empty.getDefaultInstance());
            if (r.hasRejection()) return paymentRejected(r.getRejection());
            require(r.hasNotifications()); require(r.getNotifications().getNotificationsCount() <= 100);
            return new Reply(200, Map.of("notifications", r.getNotifications().getNotificationsList().stream().map(RpcJsonViews::notification).toList()));
        }
        if (path.startsWith("/v1/notifications/") && path.endsWith("/read")) {
            var r = stub.readNotification(com.arman.bank.rpc.payment.v1.NotificationIdRequest.newBuilder().setNotificationId(path.split("/")[3]).build());
            if (r.hasRejection()) return paymentRejected(r.getRejection());
            require(r.hasNotification()); return new Reply(200, RpcJsonViews.notification(r.getNotification()));
        }
        throw new IllegalArgumentException("Unlisted business operation");
    }
    static String publicUuid(String raw) {
        var id = UUID.fromString(raw).toString();
        if (!id.equalsIgnoreCase(raw)) throw new IllegalArgumentException("Invalid UUID"); return id;
    }
    private static com.fasterxml.jackson.databind.JsonNode paymentBody(Context ctx) {
        try {
            var body = InternalHttp.JSON.readTree(ctx.body());
            if (body == null || !body.isObject() || body.size() != 5) return null;
            for (var field : List.of("source_wallet_id", "recipient_id", "recipient_phone", "currency")) if (!body.path(field).isTextual()) return null;
            if (!body.path("amount_minor").isIntegralNumber() || !body.path("amount_minor").canConvertToLong()) return null;
            return body;
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) { return null; }
    }
    private static Reply paymentRejected(com.arman.bank.rpc.payment.v1.Rejection r) {
        return paymentRejected(r, false);
    }
    private static Reply paymentRejected(com.arman.bank.rpc.payment.v1.Rejection r, boolean admission) {
        require(r.hasCode() && !r.hasRetryAfterSeconds());
        return switch(r.getCode()) {
            case INVALID_REQUEST -> error(400, "invalid_request");
            case BAD_REQUEST_REJECTED -> error(400, "request_rejected");
            case NOT_FOUND -> error(404, "not_found");
            case NOT_FOUND_REJECTED -> error(404, "request_rejected");
            case PAYLOAD_TOO_LARGE_REJECTED -> error(413, "request_rejected");
            case INVALID_PAGE_REQUEST -> error(400, "invalid_page_request");
            case IDEMPOTENCY_CONFLICT -> error(409, "idempotency_conflict");
            case RECIPIENT_CHANGED -> error(409, "recipient_changed");
            case WALLET_INELIGIBLE -> error(409, "wallet_ineligible");
            case LEGACY_PAYMENT_UNAVAILABLE -> error(409, "legacy_payment_unavailable");
            case INVALID_MAPPING -> error(503, "service_unavailable");
            case SERVICE_UNAVAILABLE -> error(503, "service_unavailable");
            case RECOVERY_FENCED -> {
                require(admission);
                // ProtectedProxy normalizes private HTTP 503 responses at the public boundary.
                yield error(503, "service_unavailable");
            }
            default -> throw new InvalidReply();
        };
    }
    Reply assistantRead(String kind, UUID owner, String id, Duration cap) {
        if (kind.equals("wallets")) {
            var r = RpcCalls.bounded(RpcCalls.withContext(wallets, owner, null, null), cap)
                .listWallets(com.arman.bank.rpc.wallet.v1.Empty.getDefaultInstance());
            if (r.hasRejection()) return walletRejected(r.getRejection());
            require(r.hasWallets());
            return new Reply(200, Map.of("wallets", r.getWallets().getWalletsList().stream().map(w -> RpcJsonViews.wallet(w, owner)).toList()));
        }
        if (kind.equals("balance")) {
            var r = RpcCalls.bounded(RpcCalls.withContext(wallets, owner, null, null), cap)
                .getBalance(com.arman.bank.rpc.wallet.v1.WalletIdRequest.newBuilder().setWalletId(id).build());
            if (r.hasRejection()) return walletRejected(r.getRejection());
            require(r.hasBalance()); return new Reply(200, RpcJsonViews.balance(r.getBalance(), id));
        }
        if (kind.equals("payments")) {
            var r = RpcCalls.bounded(RpcCalls.withContext(payments, owner, null, null), cap)
                .pagePayments(com.arman.bank.rpc.payment.v1.PageRequest.newBuilder().setLimit(50).build());
            if (r.hasRejection()) return paymentRejected(r.getRejection());
            require(r.hasPage() && r.getPage().getPaymentsCount() <= 50);
            return new Reply(200, RpcJsonViews.map("payments", r.getPage().getPaymentsList().stream().map(p -> RpcJsonViews.payment(p, owner)).toList(),
                "next_cursor", r.getPage().hasNextCursor() ? RpcJsonViews.cursor(r.getPage().getNextCursor()) : null));
        }
        throw new IllegalArgumentException("Unlisted assistant read");
    }
    boolean ready() { return channels.stream().allMatch(RpcChannels::ready); }
    /** Fixed operator labels only; reading a snapshot performs no peer call. */
    Map<String,RpcPoolSnapshot> snapshot() {
        if (channels.isEmpty()) return Map.of();
        return Map.of("auth", channels.get(0).snapshot(), "user", channels.get(1).snapshot(),
            "wallet", channels.get(2).snapshot(), "payment", channels.get(3).snapshot());
    }
    @Override public void close() { channels.forEach(RpcChannels::close); }
}
