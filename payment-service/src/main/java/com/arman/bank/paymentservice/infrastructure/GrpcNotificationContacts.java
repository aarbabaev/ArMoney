package com.arman.bank.paymentservice.infrastructure;

import com.arman.bank.paymentservice.application.*;
import com.arman.bank.rpc.auth.v1.*;
import com.arman.bank.rpc.user.v1.UserRpcGrpc;
import com.arman.bank.runtime.rpc.*;
import java.io.IOException;
import java.time.Duration;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.Semaphore;

/** Core private mTLS contact reads; provider sends and channel-purpose HTTP credentials stay separate. */
public final class GrpcNotificationContacts implements EmailRecipientLookup, SmsContactLookup, AutoCloseable {
    private final RpcChannels auth, users;
    private final Semaphore slots = new Semaphore(9);
    public GrpcNotificationContacts(RpcConfiguration config, RpcEndpoint authEndpoint, RpcEndpoint userEndpoint) throws IOException {
        RpcChannels a = null, u = null;
        try {
            a = RpcChannels.open(config, authEndpoint);
            if (userEndpoint != null) u = RpcChannels.open(config, userEndpoint);
        } catch (IOException | RuntimeException failure) {
            if (u != null) u.close();
            if (a != null) a.close();
            throw failure;
        }
        auth = a; users = u;
    }
    /** Optional profile reads stay separate from the mandatory current Auth contact authority. */
    public GrpcNotificationContacts(RpcConfiguration config, java.util.Map<String, String> environment,
            boolean profileReads) throws IOException {
        RpcChannels a = null, u = null;
        try {
            a = RpcChannels.openCore(config, environment, "AUTH_GRPC_TARGET", AuthRpcGrpc.SERVICE_NAME);
            if (profileReads) u = RpcChannels.openCore(config, environment, "USER_GRPC_TARGET", UserRpcGrpc.SERVICE_NAME);
        } catch (IOException | RuntimeException failure) {
            if (u != null) u.close(); if (a != null) a.close(); throw failure;
        }
        auth = a; users = u;
    }
    private AuthRpcGrpc.AuthRpcBlockingStub auth(UUID owner, int seconds) {
        return RpcCalls.bounded(RpcCalls.withContext(AuthRpcGrpc.newBlockingStub(auth.channel()).withMaxInboundMessageSize(8192), owner, null, null), Duration.ofSeconds(seconds));
    }
    private void acquire() throws IOException, InterruptedException {
        if (Thread.currentThread().isInterrupted()) throw new InterruptedException("Notification contact interrupted");
        if (!slots.tryAcquire()) throw new IOException("Notification contact capacity exceeded");
        if (Thread.currentThread().isInterrupted()) { slots.release(); throw new InterruptedException("Notification contact interrupted"); }
    }
    @Override public EmailDelivery.Recipient recipient(UUID owner) throws Exception {
        acquire();
        try {
            var reply = auth(owner, 5).getEmailContact(EmailContactRequest.newBuilder().setTargetIdentityId(owner.toString()).build());
            if (!reply.hasContact()) {
                if (reply.hasRejection() && bare(reply.getRejection()) && reply.getRejection().getCode() == RejectionCode.NOT_FOUND_REJECTED)
                    return new EmailDelivery.Recipient(null, false);
                throw new IOException("Email contact unavailable");
            }
            var contact = reply.getContact();
            if (!contact.hasVerified()) throw new IOException("Invalid email contact");
            if (!contact.hasEmail()) return new EmailDelivery.Recipient(null, contact.getVerified());
            if (!EmailConfiguration.validEmail(contact.getEmail())) throw new IOException("Invalid email contact");
            return new EmailDelivery.Recipient(contact.getEmail(), contact.getVerified(), displayName(owner));
        } catch (io.grpc.StatusRuntimeException unavailable) {
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException("Notification contact interrupted");
            throw new IOException("Notification contact unavailable");
        } finally { slots.release(); }
    }
    @Override public Optional<SmsDelivery.Contact> contact(UUID owner) throws Exception {
        acquire();
        try {
            var reply = auth(owner, 4).getSmsContact(SmsContactRequest.newBuilder().setTargetIdentityId(owner.toString()).build());
            if (!reply.hasContact()) {
                if (reply.hasRejection() && bare(reply.getRejection())
                        && (reply.getRejection().getCode() == RejectionCode.SMS_CONTACT_NOT_FOUND
                            || reply.getRejection().getCode() == RejectionCode.SMS_CONTACT_UNVERIFIED)) return Optional.empty();
                throw new IOException("SMS contact unavailable");
            }
            var contact = reply.getContact();
            if (!contact.hasIdentityId() || !owner.equals(id(contact.getIdentityId())) || !contact.hasPhoneNumber()
                    || !contact.hasPhoneVerified() || !contact.getPhoneVerified() || !contact.hasContactVersion()
                    || contact.getContactVersion() < 1) throw new IOException("Invalid SMS contact");
            try { return Optional.of(new SmsDelivery.Contact(owner, contact.getPhoneNumber(), contact.getContactVersion())); }
            catch (IllegalArgumentException invalid) { throw new IOException("Invalid SMS contact"); }
        } catch (io.grpc.StatusRuntimeException unavailable) {
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException("Notification contact interrupted");
            throw new IOException("Notification contact unavailable");
        } finally { slots.release(); }
    }
    private static boolean bare(Rejection rejection) { return rejection.hasCode() && !rejection.hasRetryAfterSeconds(); }
    private String displayName(UUID owner) throws InterruptedException {
        if (users == null) return null;
        try {
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
            var reply = RpcCalls.bounded(RpcCalls.withContext(UserRpcGrpc.newBlockingStub(users.channel()).withMaxInboundMessageSize(8192), owner, null, null), Duration.ofSeconds(3))
                .getProfile(com.arman.bank.rpc.user.v1.Empty.getDefaultInstance());
            if (!reply.hasProfile()) return null;
            var profile = reply.getProfile();
            if (!profile.hasIdentityId() || !owner.equals(id(profile.getIdentityId())) || !profile.hasDisplayName()) return null;
            String name = profile.getDisplayName().strip();
            if (name.isEmpty() || name.codePointCount(0, name.length()) > 100 || name.codePoints().anyMatch(Character::isISOControl)) return null;
            return name;
        } catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); throw interrupted; }
        catch (Exception unavailable) {
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException("Notification contact interrupted");
            return null;
        }
    }
    private static UUID id(String value) throws IOException {
        try { var id = UUID.fromString(value); if (!id.toString().equals(value)) throw new IllegalArgumentException(); return id; }
        catch (IllegalArgumentException invalid) { throw new IOException("Invalid contact identity"); }
    }
    @Override public void close() { try { if (users != null) users.close(); } finally { auth.close(); } }
}
