package com.arman.bank.paymentservice;

import com.arman.bank.runtime.*;
import com.arman.bank.paymentservice.application.*;
import com.arman.bank.paymentservice.infrastructure.*;

public final class Main {
    private Main() {}

    static void configureMetrics(io.javalin.config.JavalinConfig config,
            java.util.Map<String, String> environment, OperationalMetrics metrics,
            java.util.function.BooleanSupplier readiness) {
        configureMetrics(config, environment, metrics, readiness, () -> {});
    }

    static void configureMetrics(io.javalin.config.JavalinConfig config,
            java.util.Map<String, String> environment, OperationalMetrics metrics,
            java.util.function.BooleanSupplier readiness, Runnable observations) {
        var key = environment.get("INTERNAL_METRICS_KEY");
        if (key == null) return;
        if (key.isBlank()) throw new IllegalArgumentException("INTERNAL_METRICS_KEY must not be blank");
        OperationalMetricsHttp.configure(config, key, metrics, readiness, observations);
    }

    public static void main(String[] args) throws Exception {
        var emailConfig = new EmailConfiguration(System.getenv());
        var sagaConfig = new SagaConfiguration(System.getenv());
        var peers = new HttpPaymentPeers(ServiceRuntime.required("USER_BASE_URL"), ServiceRuntime.required("WALLET_BASE_URL"),
                ServiceRuntime.required("LEDGER_BASE_URL"), ServiceRuntime.required("INTERNAL_AUTH_KEY"));
        MailtrapDelivery delivery = null;
        EmailWorker emailWorker = null;
        Database db = null;
        ServiceRuntime runtime = null;
        PaymentWorker worker = null;
        KafkaPaymentSaga sagaWorker = null;
        try {
            db = new Database(ServiceRuntime.required("DB_URL"), ServiceRuntime.required("DB_USER"), ServiceRuntime.required("DB_PASSWORD"));
            var sagaStore = new PostgresPaymentSaga(db);
            if (!sagaConfig.recoveryFenced && !sagaConfig.configured && sagaStore.pending())
                throw new IllegalStateException("Outstanding Kafka payments require configured recovery transport");
            var store = new PostgresPayments(db, sagaConfig.admission);
            if (sagaConfig.configured && !sagaConfig.recoveryFenced) sagaWorker = new KafkaPaymentSaga(sagaStore, peers::lookup, sagaConfig);
            var routes = new PaymentRoutes(new PaymentService(store, peers, sagaConfig.recoveryFenced), ServiceRuntime.required("INTERNAL_AUTH_KEY"));
            var readinessDatabase = db;
            java.util.function.BooleanSupplier readiness = () -> !sagaConfig.recoveryFenced && (readinessDatabase == null || readinessDatabase.ready());
            var metrics = new OperationalMetrics();
            var observations = new PaymentMetrics(db, metrics);
            runtime = ServiceRuntime.start("payment-service", Integer.parseInt(System.getenv().getOrDefault("PORT", "8080")),
                    readiness, db, config -> {
                        routes.configure(config);
                        configureMetrics(config, System.getenv(), metrics, readiness, observations);
                    });
            worker = new PaymentWorker(store, peers, () -> metrics.increment(OperationalMetrics.Counter.RECOVERY_FAILURES));
            if (!sagaConfig.recoveryFenced) worker.start();
            if (sagaWorker != null) sagaWorker.start();
            if (emailConfig.enabled && !sagaConfig.recoveryFenced) {
                delivery = new MailtrapDelivery(emailConfig);
                emailWorker = new EmailWorker(new PostgresEmailOutbox(db), delivery, emailConfig.mode,
                        () -> metrics.increment(OperationalMetrics.Counter.OUTBOX_FAILURES));
                emailWorker.start();
            }
            var closingEmailWorker = emailWorker;
            var closingDelivery = delivery;
            var closingWorker = worker;
            var closingSagaWorker = sagaWorker;
            var closingRuntime = runtime;
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                try {
                    try { if (closingEmailWorker != null) closingEmailWorker.close(); }
                    finally { try { if (closingDelivery != null) closingDelivery.close(); } finally {
                        try { if (closingSagaWorker != null) closingSagaWorker.close(); } finally { closingWorker.close(); }
                    } }
                }
                finally { try { peers.close(); } finally { closingRuntime.close(); } }
            }, "payment-shutdown"));
        } catch (Exception e) {
            try {
                try { if (emailWorker != null) emailWorker.close(); }
                finally { try { if (delivery != null) delivery.close(); } finally {
                    try { if (sagaWorker != null) sagaWorker.close(); } finally { if (worker != null) worker.close(); }
                } }
            }
            finally { try { peers.close(); } finally { if (runtime != null) runtime.close(); else if (db != null) db.close(); } }
            throw e;
        }
    }
}
