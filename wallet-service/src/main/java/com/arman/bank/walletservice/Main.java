package com.arman.bank.walletservice;
import com.arman.bank.runtime.Database;
import com.arman.bank.runtime.OperationalMetrics;
import com.arman.bank.runtime.OperationalMetricsHttp;
import com.arman.bank.runtime.ServiceRuntime;
import com.arman.bank.runtime.rpc.RpcConfiguration;
import com.arman.bank.runtime.rpc.RpcServerHost;
import com.arman.bank.walletservice.application.WalletService;
import com.arman.bank.walletservice.application.WalletProvisioner;
import com.arman.bank.walletservice.infrastructure.*;
public final class Main {
    private Main() {}
    static void configureMetrics(io.javalin.config.JavalinConfig config,
            java.util.Map<String, String> environment, OperationalMetrics metrics,
            java.util.function.BooleanSupplier readiness) {
        configureMetrics(config, environment, metrics, readiness, java.util.Map::of);
    }
    static void configureMetrics(io.javalin.config.JavalinConfig config,
            java.util.Map<String, String> environment, OperationalMetrics metrics,
            java.util.function.BooleanSupplier readiness,
            java.util.function.Supplier<java.util.Map<String, com.arman.bank.runtime.rpc.RpcPoolSnapshot>> pools) {
        var key = environment.get("INTERNAL_METRICS_KEY");
        if (key == null) return;
        if (key.isBlank()) throw new IllegalArgumentException("INTERNAL_METRICS_KEY must not be blank");
        OperationalMetricsHttp.configure(config, key, metrics, readiness);
        com.arman.bank.runtime.RpcPoolDiagnosticsHttp.configure(config, key, pools);
    }

    public static void main(String[] args) throws Exception {
        String key = ServiceRuntime.required("INTERNAL_AUTH_KEY");
        var configuration = RpcConfiguration.from(System.getenv());
        LedgerPeer ledger = configuration.outboundEnabled()
            ? new GrpcLedgerAccounts(configuration, System.getenv())
            : new HttpLedgerAccounts(ServiceRuntime.required("LEDGER_BASE_URL"), key);
        Database database = null;
        WalletProvisioner provisioner = null;
        ServiceRuntime runtime = null;
        RpcServerHost rpc = null;
        try {
            database = new Database(ServiceRuntime.required("DB_URL"), ServiceRuntime.required("DB_USER"), ServiceRuntime.required("DB_PASSWORD"));
            var store = new PostgresWallets(database);
            provisioner = new WalletProvisioner(store, ledger);
            var service = new WalletService(store);
            var routes = new WalletRoutes(service, key, ledger);
            var readinessDatabase = database;
            rpc = RpcServerHost.start(configuration, readinessDatabase::ready,
                java.util.List.of(new WalletRpcAdapter(service, ledger)));
            var runningRpc = rpc;
            java.util.function.BooleanSupplier readiness = () -> readinessDatabase.ready() && runningRpc.isReady();
            var metrics = new OperationalMetrics();
            runtime = ServiceRuntime.start("wallet-service", Integer.parseInt(System.getenv().getOrDefault("PORT", "8080")),
                    readiness, database, config -> {
                        routes.configure(config);
                        configureMetrics(config, System.getenv(), metrics, readiness,
                            () -> ledger instanceof GrpcLedgerAccounts grpc
                                ? java.util.Map.of("ledger", grpc.snapshot()) : java.util.Map.of());
                    });
            var worker = provisioner;
            var running = runtime;
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                runningRpc.close();
                worker.close();
                try { ledger.close(); } finally { running.close(); }
            }, "wallet-service-shutdown"));
            provisioner.start();
        } catch (Exception e) {
            if (rpc != null) rpc.close();
            if (provisioner != null) provisioner.close();
            ledger.close();
            if (runtime != null) runtime.close();
            else if (database != null) database.close();
            throw e;
        }
    }
}
