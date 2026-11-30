package com.arman.bank.authservice.infrastructure;

import com.arman.bank.authservice.application.AuthFailure;
import com.arman.bank.authservice.application.AuthService;
import com.arman.bank.authservice.application.SsoTokens;
import com.arman.bank.rpc.auth.v1.*;
import com.arman.bank.runtime.rpc.RpcIdentity;
import io.grpc.Context;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.StreamObserver;
import java.util.Objects;
import java.util.concurrent.Semaphore;
import java.util.function.Function;
import java.util.function.Supplier;

/** Typed private adapter; bearer validation remains the Auth authority. Never log wire messages. */
public final class AuthRpcAdapter extends AuthRpcGrpc.AuthRpcImplBase {
    private final AuthService service;
    private final AuthValidationFailureDiagnostics validationDiagnostics;
    private final SsoTokens sso;
    private final Semaphore hashingSlots;
    private final com.arman.bank.authservice.application.SmsContacts smsContacts;
    public AuthRpcAdapter(AuthService service, SsoTokens sso, AuthRoutes routes) {
        this(service,sso,routes,identity->{throw new com.arman.bank.authservice.application.SmsContacts.Failure(
            com.arman.bank.authservice.application.SmsContacts.Error.UNAVAILABLE);});
    }
    public AuthRpcAdapter(AuthService service,SsoTokens sso,AuthRoutes routes,com.arman.bank.authservice.application.SmsContacts smsContacts) {
        this(service,sso,routes,smsContacts,AuthValidationFailureDiagnostics.DEFAULT);
    }
    AuthRpcAdapter(AuthService service,SsoTokens sso,AuthRoutes routes,com.arman.bank.authservice.application.SmsContacts smsContacts,
                   AuthValidationFailureDiagnostics validationDiagnostics) {
        this.validationDiagnostics=Objects.requireNonNull(validationDiagnostics);
        this.smsContacts=Objects.requireNonNull(smsContacts);
        this.service = Objects.requireNonNull(service);
        this.sso = Objects.requireNonNull(sso);
        this.hashingSlots = Objects.requireNonNull(routes).hashingSlots();
    }
    @Override public void register(RegisterRequest request, StreamObserver<RegistrationReply> observer) {
        invoke(observer, () -> hashed(() -> {
            require(request.hasEmail() && request.hasPassword() && request.hasPhoneNumber());
            service.register(request.getEmail(), request.getPassword(), request.getPhoneNumber());
            return RegistrationReply.newBuilder().setProcessed(RegistrationProcessed.getDefaultInstance()).build();
        }), r -> RegistrationReply.newBuilder().setRejection(r).build());
    }
    @Override public void login(LoginRequest request, StreamObserver<SessionReply> observer) {
        invoke(observer, () -> hashed(() -> {
            require(request.hasEmail() && request.hasPassword());
            return session(service.login(request.getEmail(), request.getPassword()));
        }), r -> SessionReply.newBuilder().setRejection(r).build());
    }
    @Override public void exchangeSso(Empty request, StreamObserver<SessionReply> observer) {
        invoke(observer, () -> {
            String authorization = RpcIdentity.authorization().orElse(null);
            require(authorization != null && authorization.startsWith("Bearer "));
            return session(service.sso(authorization.substring(7), sso));
        }, r -> SessionReply.newBuilder().setRejection(r).build());
    }
    @Override public void validateSession(Empty request, StreamObserver<IdentityReply> observer) {
        invoke(observer, () -> {
            try {
                var identity = service.me(RpcIdentity.authorization().orElse(null));
                var wire = Identity.newBuilder().setId(identity.id().toString());
                if (identity.email() != null) wire.setEmail(identity.email());
                return IdentityReply.newBuilder().setIdentity(wire).build();
            } catch (RuntimeException error) {
                if (!(error instanceof StatusRuntimeException) && failure(error).getCode() == RejectionCode.SERVICE_UNAVAILABLE)
                    validationDiagnostics.report(AuthValidationFailureDiagnostics.classify(error));
                throw error;
            }
        }, r -> IdentityReply.newBuilder().setRejection(r).build());
    }
    @Override public void logout(Empty request, StreamObserver<EmptyReply> observer) {
        invoke(observer, () -> {
            service.logout(RpcIdentity.authorization().orElse(null));
            return EmptyReply.newBuilder().setSuccess(Empty.getDefaultInstance()).build();
        }, r -> EmptyReply.newBuilder().setRejection(r).build());
    }
    @Override public void getEmailContact(EmailContactRequest request, StreamObserver<EmailContactReply> observer) {
        invoke(observer, () -> {
            require(request.hasTargetIdentityId() && request.getTargetIdentityId().matches(
                "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"));
            var contact = service.emailContact(java.util.UUID.fromString(request.getTargetIdentityId()));
            if (contact.isEmpty()) return EmailContactReply.newBuilder().setRejection(
                rejection(RejectionCode.NOT_FOUND_REJECTED)).build();
            var wire = EmailContact.newBuilder().setVerified(contact.get().verified());
            if (contact.get().email() != null) wire.setEmail(contact.get().email());
            return EmailContactReply.newBuilder().setContact(wire).build();
        }, r -> EmailContactReply.newBuilder().setRejection(r).build());
    }
    @Override public void getSmsContact(SmsContactRequest request,StreamObserver<SmsContactReply> observer) {
        invoke(observer,()->{
            require(request.hasTargetIdentityId()&&request.getTargetIdentityId().matches(
                "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"));
            var target=java.util.UUID.fromString(request.getTargetIdentityId());
            var contact=smsContacts.current(target);
            if(contact==null||!target.equals(contact.identityId())||contact.contactVersion()<=0
                ||!com.arman.bank.authservice.application.AuthService.canonicalPhone(contact.phoneNumber()))throw new AuthFailure(AuthFailure.Kind.UNAVAILABLE);
            return SmsContactReply.newBuilder().setContact(SmsContact.newBuilder().setIdentityId(contact.identityId().toString())
                .setPhoneNumber(contact.phoneNumber()).setPhoneVerified(true).setContactVersion(contact.contactVersion())).build();
        },r->SmsContactReply.newBuilder().setRejection(r).build());
    }
    private SessionReply session(AuthService.Session value) {
        return SessionReply.newBuilder().setSession(Session.newBuilder().setAccessToken(value.accessToken())
            .setTokenType("Bearer").setExpiresIn(service.expiresIn(value)).setExpiresAt(value.expiresAt().toString())).build();
    }
    private <T> T hashed(Supplier<T> action) {
        if (!hashingSlots.tryAcquire()) throw new Busy();
        try { return action.get(); } finally { hashingSlots.release(); }
    }
    private static final class Busy extends RuntimeException {}
    private static void require(boolean valid) { if (!valid) throw new AuthFailure(AuthFailure.Kind.BAD_INPUT); }
    private static Rejection rejection(RejectionCode code) { return Rejection.newBuilder().setCode(code).build(); }
    private static Rejection failure(RuntimeException failure) {
        if(failure instanceof com.arman.bank.authservice.application.SmsContacts.Failure contact)return rejection(switch(contact.error()){
            case NOT_FOUND->RejectionCode.SMS_CONTACT_NOT_FOUND;case UNVERIFIED->RejectionCode.SMS_CONTACT_UNVERIFIED;case UNAVAILABLE->RejectionCode.SERVICE_UNAVAILABLE;
        });
        if (failure instanceof Busy) return Rejection.newBuilder().setCode(RejectionCode.SERVER_BUSY).setRetryAfterSeconds(1).build();
        if (failure instanceof AuthFailure auth) {
            var code = switch (auth.kind()) {
                case BAD_INPUT -> RejectionCode.INVALID_REQUEST;
                case UNAUTHORIZED -> RejectionCode.INVALID_CREDENTIALS;
                case CONFLICT -> RejectionCode.REGISTRATION_CONFLICT;
                case RATE_LIMITED -> RejectionCode.TOO_MANY_ATTEMPTS;
                case UNAVAILABLE -> RejectionCode.SERVICE_UNAVAILABLE;
            };
            var reply = Rejection.newBuilder().setCode(code);
            if (auth.kind() == AuthFailure.Kind.RATE_LIMITED) reply.setRetryAfterSeconds(900);
            return reply.build();
        }
        return rejection(RejectionCode.SERVICE_UNAVAILABLE);
    }
    private static <T> void invoke(StreamObserver<T> observer, Supplier<T> action, Function<Rejection,T> rejected) {
        if (Context.current().isCancelled()) {
            observer.onError(Status.CANCELLED.asRuntimeException()); return;
        }
        T reply;
        try { reply = action.get(); }
        catch (StatusRuntimeException transport) { observer.onError(transport); return; }
        catch (RuntimeException error) { reply = rejected.apply(failure(error)); }
        if (Context.current().isCancelled()) { observer.onError(Status.CANCELLED.asRuntimeException()); return; }
        observer.onNext(reply); observer.onCompleted();
    }
}
