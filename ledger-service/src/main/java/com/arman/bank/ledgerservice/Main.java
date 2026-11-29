package com.arman.bank.ledgerservice;
import com.arman.bank.runtime.*;
import com.arman.bank.ledgerservice.application.LedgerService;
import com.arman.bank.ledgerservice.infrastructure.*;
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
        var db = new Database(ServiceRuntime.required("DB_URL"), ServiceRuntime.required("DB_USER"), ServiceRuntime.required("DB_PASSWORD"));
        LedgerReads reads = null;
        LedgerReplicaObservation observation = null;
        LedgerKafka kafka = null;
        com.arman.bank.runtime.rpc.RpcServerHost rpc = null;
        try {
            reads = new LedgerReads(db, System.getenv().getOrDefault("LEDGER_READ_DB_URLS", ""), ServiceRuntime.required("DB_USER"), ServiceRuntime.required("DB_PASSWORD"),
                Boolean.parseBoolean(System.getenv().getOrDefault("LEDGER_REQUIRE_SYNC_CONFIRMATION", "false")));
            var ownedReads = reads;
            var recovery = LedgerRecoveryFence.from(System.getenv());
            var service = new LedgerService(new PostgresLedger(db, reads, recovery));
            var routes = new LedgerRoutes(service, ServiceRuntime.required("INTERNAL_AUTH_KEY"), recovery);
            java.util.function.BooleanSupplier ledgerReady = () -> !recovery.fenced() && ownedReads.ready();
            rpc = com.arman.bank.runtime.rpc.RpcServerHost.start(com.arman.bank.runtime.rpc.RpcConfiguration.from(System.getenv()),
                ledgerReady, java.util.List.of(new LedgerRpcAdapter(service, recovery)));
            var ownedRpc = rpc;
            java.util.function.BooleanSupplier readiness = () -> ledgerReady.getAsBoolean() && ownedRpc.isReady();
            var metrics = new OperationalMetrics();
            observation = new LedgerReplicaObservation(System.getenv(), metrics);
            var ownedObservation = observation;
            if (LedgerKafka.enabled(System.getenv()) && !recovery.fenced()) {
                kafka = new LedgerKafka(System.getenv(), new PostgresLedgerMessages(db, recovery), () -> { recovery.requireUnfenced(); ownedReads.confirmDurable(); });
            }
            var ownedKafka = kafka;
            var runtime = ServiceRuntime.start("ledger-service", Integer.parseInt(System.getenv().getOrDefault("PORT", "8080")), readiness,
                () -> { try { ownedRpc.close(); } finally {
                    try { if (ownedKafka != null) ownedKafka.close(); } finally {
                        try { ownedObservation.close(); } finally {
                            try { ownedReads.close(); } finally { db.close(); }
                        }
                    }
                } }, config -> {
                    routes.configure(config);
                    configureMetrics(config, System.getenv(), metrics, readiness, ownedObservation::observe);
                });
            if (kafka != null) kafka.start();
            Runtime.getRuntime().addShutdownHook(new Thread(runtime::close, "ledger-shutdown"));
        } catch (Exception e) {
            try { if (rpc != null) rpc.close(); } finally {
                try { if (kafka != null) kafka.close(); } finally {
                    try { if (observation != null) observation.close(); } finally {
                        try { if (reads != null) reads.close(); } finally { db.close(); }
                    }
                }
            }
            throw e;
        }
    }
}
