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

    static void observeHistoryCache(OperationalMetrics metrics, CachedPaymentHistory history) {
        if (history == null) return;
        var observed = history.observations();
        metrics.observeCounter(OperationalMetrics.Counter.HISTORY_CACHE_READS, observed.get("reads"));
        metrics.observeCounter(OperationalMetrics.Counter.HISTORY_CACHE_HITS, observed.get("hits"));
        metrics.observeCounter(OperationalMetrics.Counter.HISTORY_CACHE_MISSES, observed.get("misses"));
        metrics.observeCounter(OperationalMetrics.Counter.HISTORY_CACHE_FALLBACKS, observed.get("fallbacks"));
        metrics.observeCounter(OperationalMetrics.Counter.HISTORY_CACHE_CORRUPTIONS, observed.get("corruptions"));
    }

    public static void main(String[] args) throws Exception {
        var emailConfig = new EmailConfiguration(System.getenv());
        var peers = new HttpPaymentPeers(ServiceRuntime.required("USER_BASE_URL"), ServiceRuntime.required("WALLET_BASE_URL"),
                ServiceRuntime.required("LEDGER_BASE_URL"), ServiceRuntime.required("INTERNAL_AUTH_KEY"));
        MailtrapDelivery delivery = null;
        EmailWorker emailWorker = null;
        Database db = null;
        ServiceRuntime runtime = null;
        PaymentWorker worker = null;
        RedisHistoryCache historyCache = null;
        try {
            db = new Database(ServiceRuntime.required("DB_URL"), ServiceRuntime.required("DB_USER"), ServiceRuntime.required("DB_PASSWORD"));
            var store = new PostgresPayments(db);
            var cacheConfig = new HistoryCacheConfiguration(System.getenv());
            PaymentHistory history = store;
            if (cacheConfig.enabled) {
                historyCache = new RedisHistoryCache(cacheConfig.createClient());
                history = new CachedPaymentHistory(store, new PostgresHistoryVersion(db), historyCache,
                        ServiceRuntime.required("INTERNAL_AUTH_KEY"));
            }
            var routes = new PaymentRoutes(new PaymentService(store, peers, history), ServiceRuntime.required("INTERNAL_AUTH_KEY"));
            var readinessDatabase = db;
            java.util.function.BooleanSupplier readiness = () -> readinessDatabase == null || readinessDatabase.ready();
            var metrics = new OperationalMetrics();
            var paymentMetrics = new PaymentMetrics(db, metrics);
            Runnable observations = history instanceof CachedPaymentHistory cached
                    ? () -> { paymentMetrics.run(); observeHistoryCache(metrics, cached); }
                    : paymentMetrics;
            runtime = ServiceRuntime.start("payment-service", Integer.parseInt(System.getenv().getOrDefault("PORT", "8080")),
                    readiness, db, config -> {
                        routes.configure(config);
                        configureMetrics(config, System.getenv(), metrics, readiness, observations);
                    });
            worker = new PaymentWorker(store, peers, () -> metrics.increment(OperationalMetrics.Counter.RECOVERY_FAILURES));
            worker.start();
            if (emailConfig.enabled) {
                delivery = new MailtrapDelivery(emailConfig);
                emailWorker = new EmailWorker(new PostgresEmailOutbox(db), delivery, emailConfig.mode,
                        () -> metrics.increment(OperationalMetrics.Counter.OUTBOX_FAILURES));
                emailWorker.start();
            }
            var closingEmailWorker = emailWorker;
            var closingDelivery = delivery;
            var closingWorker = worker;
            var closingRuntime = runtime;
            var closingHistoryCache = historyCache;
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                try {
                    try { if (closingEmailWorker != null) closingEmailWorker.close(); }
                    finally { try { if (closingDelivery != null) closingDelivery.close(); } finally { closingWorker.close(); } }
                }
                finally {
                    try { if (closingHistoryCache != null) closingHistoryCache.close(); }
                    finally { try { peers.close(); } finally { closingRuntime.close(); } }
                }
            }, "payment-shutdown"));
        } catch (Exception e) {
            try {
                try { if (emailWorker != null) emailWorker.close(); }
                finally { try { if (delivery != null) delivery.close(); } finally { if (worker != null) worker.close(); } }
            }
            finally {
                try { if (historyCache != null) historyCache.close(); }
                finally { try { peers.close(); } finally { if (runtime != null) runtime.close(); else if (db != null) db.close(); } }
            }
            throw e;
        }
    }
}
