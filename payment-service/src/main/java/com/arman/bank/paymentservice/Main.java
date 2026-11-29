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

    public static void main(String[] args) throws Exception {
        var emailConfig = new EmailConfiguration(System.getenv());
        var configuration = RpcConfiguration.from(System.getenv());
        var httpPeers = configuration.outboundEnabled()
            ? HttpPaymentPeers.postingOnly(ServiceRuntime.required("LEDGER_BASE_URL"), ServiceRuntime.required("INTERNAL_AUTH_KEY"))
            : new HttpPaymentPeers(ServiceRuntime.required("USER_BASE_URL"), ServiceRuntime.required("WALLET_BASE_URL"),
                ServiceRuntime.required("LEDGER_BASE_URL"), ServiceRuntime.required("INTERNAL_AUTH_KEY"));
        PaymentPeers peers;
        try {
            peers = configuration.outboundEnabled() ? new GrpcPaymentPeers(configuration,
                RpcEndpoint.parse(ServiceRuntime.required("USER_GRPC_TARGET")),
                RpcEndpoint.parse(ServiceRuntime.required("WALLET_GRPC_TARGET")),
                RpcEndpoint.parse(ServiceRuntime.required("LEDGER_GRPC_TARGET")), httpPeers) : httpPeers;
        } catch (Exception e) { httpPeers.close(); throw e; }
        RpcServerHost rpc = null;
        MailtrapDelivery delivery = null;
        EmailWorker emailWorker = null;
        Database db = null;
        ServiceRuntime runtime = null;
        PaymentWorker worker = null;
        try {
            db = new Database(ServiceRuntime.required("DB_URL"), ServiceRuntime.required("DB_USER"), ServiceRuntime.required("DB_PASSWORD"));
            var store = new PostgresPayments(db);
            var service = new PaymentService(store, peers);
            var routes = new PaymentRoutes(service, ServiceRuntime.required("INTERNAL_AUTH_KEY"));
            var readinessDatabase = db;
            rpc = RpcServerHost.start(configuration, readinessDatabase::ready,
                java.util.List.of(new PaymentRpcAdapter(service, ServiceRuntime.required("INTERNAL_AUTH_KEY"))));
            var runningRpc = rpc;
            java.util.function.BooleanSupplier readiness = () -> readinessDatabase.ready() && runningRpc.isReady();
            var metrics = new OperationalMetrics();
            var observations = new PaymentMetrics(db, metrics);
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
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                runningRpc.close();
                try {
                    try { if (closingEmailWorker != null) closingEmailWorker.close(); }
                    finally { try { if (closingDelivery != null) closingDelivery.close(); } finally { closingWorker.close(); } }
                }
                finally { try { peers.close(); } finally { closingRuntime.close(); } }
            }, "payment-shutdown"));
        } catch (Exception e) {
            if (rpc != null) rpc.close();
            try {
                try { if (emailWorker != null) emailWorker.close(); }
                finally { try { if (delivery != null) delivery.close(); } finally { if (worker != null) worker.close(); } }
            }
            finally { try { peers.close(); } finally { if (runtime != null) runtime.close(); else if (db != null) db.close(); } }
            throw e;
        }
    }
}
