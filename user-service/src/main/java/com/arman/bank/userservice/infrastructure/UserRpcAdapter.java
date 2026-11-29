package com.arman.bank.userservice.infrastructure;

import com.arman.bank.rpc.user.v1.*;
import com.arman.bank.runtime.rpc.RpcIdentity;
import com.arman.bank.userservice.application.*;
import io.grpc.Context;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.StreamObserver;
import java.util.Objects;
import java.util.function.Function;
import java.util.function.Supplier;

/** Private typed transport over the same owner-scoped application use cases as HTTP. */
public final class UserRpcAdapter extends UserRpcGrpc.UserRpcImplBase {
    private final ProfileService service;
    public UserRpcAdapter(ProfileService service) { this.service = Objects.requireNonNull(service); }

    @Override public void registerPhone(PhoneRequest request, StreamObserver<EmptyReply> observer) {
        invoke(observer, () -> {
            var owner = RpcIdentity.requireRequester();
            require(request.hasPhoneNumber());
            service.registerPhone(owner, request.getPhoneNumber());
            return EmptyReply.newBuilder().setSuccess(Empty.getDefaultInstance()).build();
        }, rejection -> EmptyReply.newBuilder().setRejection(rejection).build());
    }
    @Override public void getProfile(Empty request, StreamObserver<ProfileReply> observer) {
        invoke(observer, () -> service.find(RpcIdentity.requireRequester())
            .map(UserRpcAdapter::profileReply).orElseGet(UserRpcAdapter::missing),
            rejection -> ProfileReply.newBuilder().setRejection(rejection).build());
    }
    @Override public void saveProfile(SaveProfileRequest request, StreamObserver<ProfileReply> observer) {
        invoke(observer, () -> {
            var owner = RpcIdentity.requireRequester();
            require(request.hasDisplayName());
            return profileReply(service.save(owner, request.getDisplayName(), RpcIdentity.emailHint().orElse(null)));
        }, rejection -> ProfileReply.newBuilder().setRejection(rejection).build());
    }
    @Override public void changePhone(PhoneRequest request, StreamObserver<ProfileReply> observer) {
        invoke(observer, () -> {
            var owner = RpcIdentity.requireRequester();
            require(request.hasPhoneNumber());
            return service.changePhone(owner, request.getPhoneNumber()).map(UserRpcAdapter::profileReply)
                .orElseGet(UserRpcAdapter::missing);
        }, rejection -> ProfileReply.newBuilder().setRejection(rejection).build());
    }
    @Override public void resolvePhone(PhoneRequest request, StreamObserver<RecipientReply> observer) {
        invoke(observer, () -> {
            var owner = RpcIdentity.requireRequester();
            require(request.hasPhoneNumber());
            return service.resolvePhone(owner, request.getPhoneNumber()).map(profile -> RecipientReply.newBuilder()
                .setRecipient(Recipient.newBuilder().setIdentityId(profile.identityId().toString())
                    .setDisplayName(profile.displayName()).setPhoneNumber(profile.phoneNumber())).build())
                .orElseGet(() -> RecipientReply.newBuilder().setRejection(rejection(RejectionCode.NOT_FOUND_REJECTED)).build());
        }, rejection -> RecipientReply.newBuilder().setRejection(rejection).build());
    }
    private static ProfileReply profileReply(com.arman.bank.userservice.domain.Profile profile) {
        var wire = Profile.newBuilder().setId(profile.id().toString()).setIdentityId(profile.identityId().toString())
            .setDisplayName(profile.displayName()).setPhoneVerified(profile.phoneVerified());
        if (profile.phoneNumber() != null) wire.setPhoneNumber(profile.phoneNumber());
        return ProfileReply.newBuilder().setProfile(wire).build();
    }
    private static ProfileReply missing() {
        return ProfileReply.newBuilder().setRejection(rejection(RejectionCode.NOT_FOUND_REJECTED)).build();
    }
    private static void require(boolean present) { if (!present) throw new MissingField(); }
    private static final class MissingField extends RuntimeException {}
    private static Rejection rejection(RejectionCode code) { return Rejection.newBuilder().setCode(code).build(); }
    private static Rejection failure(RuntimeException failure) {
        if (failure instanceof MissingField) return rejection(RejectionCode.BAD_REQUEST_REJECTED);
        if (failure instanceof RegistrationConflict) return rejection(RejectionCode.REGISTRATION_PHONE_CONFLICT);
        if (failure instanceof LookupLimitExceeded) return Rejection.newBuilder()
            .setCode(RejectionCode.LOOKUP_LIMIT_EXCEEDED).setRetryAfterSeconds(60).build();
        if (failure instanceof MigrationBaselineStore.Rejected rejected) return migrationFailure(rejected.status());
        if (failure instanceof IllegalArgumentException) return rejection(RejectionCode.INVALID_REQUEST);
        return rejection(RejectionCode.SERVICE_UNAVAILABLE);
    }
    private static Rejection migrationFailure(int status) {
        if (status == 429) return Rejection.newBuilder().setCode(RejectionCode.MIGRATION_LIMIT_REJECTED)
            .setRetryAfterSeconds(60).build();
        // Every supported status has its own frozen HTTP error pair.
        return rejection(switch (status) {
            case 423 -> RejectionCode.MIGRATION_LOCKED_REJECTED;
            case 409 -> RejectionCode.MIGRATION_CONFLICT_REJECTED;
            case 503 -> RejectionCode.MIGRATION_UNAVAILABLE;
            default -> throw Status.INTERNAL.withDescription("Unrepresented user rejection").asRuntimeException();
        });
    }
    private static <T> void invoke(StreamObserver<T> observer, Supplier<T> operation, Function<Rejection, T> rejected) {
        T response;
        try {
            if (Context.current().isCancelled()) throw Status.CANCELLED.asRuntimeException();
            response = operation.get();
        } catch (StatusRuntimeException authenticationOrCancellation) {
            observer.onError(authenticationOrCancellation); return;
        } catch (RuntimeException failure) {
            try { response = rejected.apply(failure(failure)); }
            catch (StatusRuntimeException unsupported) { observer.onError(unsupported); return; }
        }
        observer.onNext(response);
        observer.onCompleted();
    }
}
