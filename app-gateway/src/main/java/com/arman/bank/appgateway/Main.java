package com.arman.bank.appgateway;
import com.arman.bank.runtime.ServiceRuntime;
import com.arman.bank.runtime.OperationalMetrics;
import com.arman.bank.runtime.OperationalMetricsHttp;
import java.net.URI;
import java.time.Clock;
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
            java.util.function.Supplier<java.util.Map<String, com.arman.bank.runtime.rpc.RpcPoolSnapshot>> snapshots) {
        var key = environment.get("INTERNAL_METRICS_KEY");
        if (key == null) return;
        if (key.isBlank()) throw new IllegalArgumentException("INTERNAL_METRICS_KEY must not be blank");
        OperationalMetricsHttp.configure(config, key, metrics, readiness);
        com.arman.bank.runtime.RpcPoolDiagnosticsHttp.configure(config, key, snapshots);
    }

    public static void main(String[] args) throws Exception {
        var env = System.getenv();
        var auth = URI.create(ServiceRuntime.required("AUTH_BASE_URL"));
        var users = URI.create(ServiceRuntime.required("USER_BASE_URL"));
        var wallets = URI.create(ServiceRuntime.required("WALLET_BASE_URL"));
        var payments = URI.create(ServiceRuntime.required("PAYMENT_BASE_URL"));
        var key = ServiceRuntime.required("INTERNAL_AUTH_KEY");
        var resources = new java.util.ArrayList<AutoCloseable>();
        try {
            var admission = RedisGatewayAdmission.open(env, Clock.systemUTC());
            resources.add(admission);
            var migrationSettings = MigrationBrowserConfiguration.from(env, auth);
            var rpc = GatewayRpcClients.open(env);
            if (rpc != null) resources.add(rpc);
            String assistantUrl = env.get("ASSISTANT_URL");
            URI assistant = assistantUrl == null || assistantUrl.isBlank() ? null : URI.create(assistantUrl);
            var responder = AssistantRespondClient.open(env, assistant != null);
            if (responder != null) resources.add(responder);
            var migration = migrationSettings.enabled() ? new MigrationBrowserProxy(migrationSettings) : null;
            if (migration != null) resources.add(migration);
            var assistantProxy = new AssistantProxy(auth, wallets, payments, key, assistant,
                env.get("GATEWAY_ASSISTANT_KEY"), env.get("ASSISTANT_GATEWAY_KEY"), Clock.systemUTC(), rpc, responder, admission);
            resources.add(assistantProxy);
            var drain = new GatewayDrain(assistantProxy::beginDrain);
            var proxy = new AuthProxy(auth, key, Clock.systemUTC(), rpc, admission);
            resources.add(proxy);
            var protectedProxy = new ProtectedProxy(auth, users, wallets, payments, key, rpc);
            resources.add(protectedProxy);
            java.util.function.BooleanSupplier readiness = () -> !drain.draining() && admission.ready() && (rpc == null || rpc.ready());
            var purpose = com.arman.bank.runtime.rpc.RpcConfiguration.fromPurpose(env);
            if (assistant != null && purpose.enabled()) {
                var callbacks = com.arman.bank.runtime.rpc.RpcServerHost.start(purpose, readiness,
                    java.util.List.of(new GatewayAssistantRpcAdapter(assistantProxy)),
                    GatewayAssistantRpcAdapter.policies(env.get("ASSISTANT_GATEWAY_KEY")));
                resources.add(callbacks);
            }
            var metrics = new OperationalMetrics();
            var runtime = ServiceRuntime.start("app-gateway", Integer.parseInt(env.getOrDefault("PORT", "8080")),
                readiness, null, config -> {
                    drain.configure(config);
                    proxy.configure(config); protectedProxy.configure(config); assistantProxy.configure(config);
                    if (migration != null) migration.configure(config);
                    configureMetrics(config, env, metrics, readiness, rpc == null ? java.util.Map::of : rpc::snapshot);
                });
            resources.add(runtime);
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                drain.begin();
                drain.await(java.time.Duration.ofSeconds(35));
                closeAll(resources);
            }, "gateway-shutdown"));
        } catch (Exception failure) {
            try { closeAll(resources); } catch (RuntimeException closeFailure) { failure.addSuppressed(closeFailure); }
            throw failure;
        }
    }
    private static void closeAll(java.util.List<AutoCloseable> resources) {
        RuntimeException failure = null;
        for (int i = resources.size() - 1; i >= 0; i--) {
            try { resources.get(i).close(); }
            catch (Exception closeFailure) {
                if (failure == null) failure = new IllegalStateException("Gateway resource shutdown failed");
                failure.addSuppressed(closeFailure);
            }
        }
        if (failure != null) throw failure;
    }
}
