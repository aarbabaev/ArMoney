package com.arman.bank.paymentservice;

import com.arman.bank.runtime.*;
import com.arman.bank.runtime.rpc.*;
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
        var smsConfig = new SmsConfiguration(System.getenv());
        var sagaConfig = new SagaConfiguration(System.getenv());
        var configuration = RpcConfiguration.from(System.getenv());
        var httpPeers = configuration.outboundEnabled()
            ? HttpPaymentPeers.postingOnly(ServiceRuntime.required("LEDGER_BASE_URL"), ServiceRuntime.required("INTERNAL_AUTH_KEY"))
            : new HttpPaymentPeers(ServiceRuntime.required("USER_BASE_URL"), ServiceRuntime.required("WALLET_BASE_URL"),
                ServiceRuntime.required("LEDGER_BASE_URL"), ServiceRuntime.required("INTERNAL_AUTH_KEY"));
        PaymentPeers peers;
        PaymentResultLookup lookup;
        try {
            if (configuration.outboundEnabled()) {
                var grpcPeers = new GrpcPaymentPeers(configuration,
                    RpcEndpoint.parse(ServiceRuntime.required("USER_GRPC_TARGET")),
                    RpcEndpoint.parse(ServiceRuntime.required("WALLET_GRPC_TARGET")),
                    RpcEndpoint.parse(ServiceRuntime.required("LEDGER_GRPC_TARGET")), httpPeers);
                peers = grpcPeers;
                lookup = grpcPeers;
            } else {
                peers = httpPeers;
                lookup = httpPeers;
            }
        } catch (Exception e) { httpPeers.close(); throw e; }
        RpcServerHost rpc = null;
        GrpcNotificationContacts contacts = null;
        MailtrapDelivery delivery = null;
        EmailWorker emailWorker = null;
        SmsWorker smsWorker = null;
        LocalSmsDelivery smsDelivery = null;
        Database db = null;
        ServiceRuntime runtime = null;
        PaymentWorker worker = null;
        KafkaPaymentSaga sagaWorker = null;
        RedisHistoryCache historyCache = null;
        try {
            db = new Database(ServiceRuntime.required("DB_URL"), ServiceRuntime.required("DB_USER"), ServiceRuntime.required("DB_PASSWORD"));
            var sagaStore = new PostgresPaymentSaga(db);
            if (!sagaConfig.recoveryFenced && !sagaConfig.configured && sagaStore.pending())
                throw new IllegalStateException("Outstanding Kafka payments require configured recovery transport");
            var store = new PostgresPayments(db, sagaConfig.admission);
            if (sagaConfig.configured && !sagaConfig.recoveryFenced)
                sagaWorker = new KafkaPaymentSaga(sagaStore, lookup, sagaConfig);
            var cacheConfig = new HistoryCacheConfiguration(System.getenv());
            PaymentHistory history = store;
            if (cacheConfig.enabled) {
                historyCache = new RedisHistoryCache(cacheConfig.createClient());
                history = new CachedPaymentHistory(store, new PostgresHistoryVersion(db), historyCache,
                    ServiceRuntime.required("INTERNAL_AUTH_KEY"));
            }
            var service = new PaymentService(store, peers, history, sagaConfig.recoveryFenced);
            var routes = new PaymentRoutes(service, ServiceRuntime.required("INTERNAL_AUTH_KEY"));
            var readinessDatabase = db;
            java.util.function.BooleanSupplier applicationReady = () -> !sagaConfig.recoveryFenced && readinessDatabase.ready();
            rpc = RpcServerHost.start(configuration, applicationReady,
                java.util.List.of(new PaymentRpcAdapter(service, ServiceRuntime.required("INTERNAL_AUTH_KEY"))));
            var runningRpc = rpc;
            java.util.function.BooleanSupplier readiness = () -> applicationReady.getAsBoolean() && runningRpc.isReady();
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
            if (!sagaConfig.recoveryFenced) worker.start();
            if (sagaWorker != null) sagaWorker.start();
            if (configuration.outboundEnabled() && !sagaConfig.recoveryFenced && (emailConfig.enabled || smsConfig.enabled))
                contacts = new GrpcNotificationContacts(configuration, RpcEndpoint.parse(ServiceRuntime.required("AUTH_GRPC_TARGET")),
                    emailConfig.enabled ? RpcEndpoint.parse(ServiceRuntime.required("USER_GRPC_TARGET")) : null);
            if (emailConfig.enabled && !sagaConfig.recoveryFenced) {
                delivery = new MailtrapDelivery(emailConfig, contacts);
                emailWorker = new EmailWorker(new PostgresEmailOutbox(db), delivery, emailConfig.mode,
                        () -> metrics.increment(OperationalMetrics.Counter.OUTBOX_FAILURES));
                emailWorker.start();
            }
            if (smsConfig.enabled && !sagaConfig.recoveryFenced) {
                smsDelivery = new LocalSmsDelivery(smsConfig, contacts);
                smsWorker = new SmsWorker(new PostgresSmsOutbox(db), smsDelivery);
                smsWorker.start();
            }
            var closingContacts = contacts;
            var closingSmsWorker = smsWorker;
            var closingSmsDelivery = smsDelivery;
            var closingEmailWorker = emailWorker;
            var closingDelivery = delivery;
            var closingWorker = worker;
            var closingSagaWorker = sagaWorker;
            var closingRuntime = runtime;
            var closingHistoryCache = historyCache;
            Runtime.getRuntime().addShutdownHook(new Thread(() -> closeAll(runningRpc,
                closingSmsWorker, closingSmsDelivery, closingEmailWorker, closingDelivery,
                closingSagaWorker, closingWorker, closingContacts, closingHistoryCache, peers, closingRuntime), "payment-shutdown"));
        } catch (Exception e) {
            try {
                closeAll(rpc, smsWorker, smsDelivery, emailWorker, delivery, sagaWorker, worker,
                    contacts, historyCache, peers, runtime != null ? runtime : db);
            } catch (RuntimeException cleanupFailure) { e.addSuppressed(cleanupFailure); }
            throw e;
        }
    }

    /** Attempt every close even when an earlier worker fails to stop. */
    private static void closeAll(AutoCloseable... resources) {
        RuntimeException failure = null;
        for (var resource : resources) {
            if (resource == null) continue;
            try { resource.close(); }
            catch (Exception e) {
                if (failure == null) failure = new IllegalStateException("Payment shutdown failed", e);
                else failure.addSuppressed(e);
            }
        }
        if (failure != null) throw failure;
    }
}
