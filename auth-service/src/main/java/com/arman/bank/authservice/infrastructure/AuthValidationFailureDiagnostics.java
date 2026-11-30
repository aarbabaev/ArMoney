package com.arman.bank.authservice.infrastructure;

import com.arman.bank.authservice.application.AuthFailure;
import com.arman.bank.authservice.domain.LoginProof;
import java.util.Objects;
import java.util.function.Consumer;
import java.util.function.LongSupplier;

/** Bounded code-only telemetry, never authority or a request/identity correlation cache. */
final class AuthValidationFailureDiagnostics {
    enum Category { LOGIN_RATE_LIMITED, LOGIN_OTHER_UNAVAILABLE, AUTH_UNAVAILABLE, OTHER_UNAVAILABLE, SUPPRESSED }
    private static final long QUIET_NANOS = 1_000_000_000L;
    private static final System.Logger LOG = System.getLogger(AuthValidationFailureDiagnostics.class.getName());
    static final AuthValidationFailureDiagnostics DEFAULT = new AuthValidationFailureDiagnostics(System::nanoTime,
        line -> LOG.log(System.Logger.Level.INFO, line));
    private final LongSupplier clock;
    private final Consumer<String> output;
    private boolean initialized, suppressed;
    private long lastEmission;
    AuthValidationFailureDiagnostics(LongSupplier clock, Consumer<String> output) {
        this.clock = Objects.requireNonNull(clock); this.output = Objects.requireNonNull(output);
    }
    static Category classify(RuntimeException error) {
        if (error instanceof LoginProof.Failure proof)
            return proof.error() == LoginProof.Error.RATE_LIMITED ? Category.LOGIN_RATE_LIMITED : Category.LOGIN_OTHER_UNAVAILABLE;
        if (error instanceof AuthFailure auth && auth.kind() == AuthFailure.Kind.UNAVAILABLE) return Category.AUTH_UNAVAILABLE;
        return Category.OTHER_UNAVAILABLE;
    }
    void report(Category category) {
        try {
            Objects.requireNonNull(category);
            long now = clock.getAsLong();
            Category emitted;
            synchronized (this) {
                long elapsed = now - lastEmission;
                if (!initialized || elapsed >= QUIET_NANOS) {
                    initialized = true; suppressed = false; lastEmission = now; emitted = category;
                } else if (!suppressed) {
                    // Negative elapsed never reopens admission. One marker also covers ambiguous/backward clocks.
                    suppressed = true; lastEmission = now < lastEmission ? lastEmission : now; emitted = Category.SUPPRESSED;
                } else return;
            }
            // Never perform logger/user code under the state lock; never pass a Throwable to logging.
            output.accept("AUTH_VALIDATE_FAILURE " + emitted.name());
        } catch (RuntimeException ignored) { /* Telemetry cannot change the original reply or exception. */ }
    }
}
