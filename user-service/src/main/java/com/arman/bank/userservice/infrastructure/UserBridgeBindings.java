package com.arman.bank.userservice.infrastructure;

import com.arman.bank.runtime.rpc.*;
import com.arman.bank.userservice.application.*;
import com.arman.bank.rpc.user.bridges.v1.*;
import io.grpc.BindableService;
import java.time.Duration;
import java.util.*;

/** Optional purpose services and HTTP adapters share the same admission gates and stores. */
public final class UserBridgeBindings {
    final VerificationProjectionRoutes projectionRoutes;
    final MigrationBaselineRoutes migrationRoutes;
    private final LiveUserCurrentRoutes currentRoutes;
    private final List<BindableService> services = new ArrayList<>();
    private final Map<String,RpcMethodPolicy> policies = new LinkedHashMap<>();
    public UserBridgeBindings(VerificationProjectionConfiguration projection, VerificationProjectionStore projectionStore,
            MigrationBaselineConfiguration migration, MigrationBaselineStore migrationStore,
            LiveUserRevisionConfiguration live, LiveUserCurrentStore currentStore) {
        if (projection.enabled()) {
            var gate = new UserBridgeAdmission(0);
            projectionRoutes = new VerificationProjectionRoutes(projectionStore, projection, gate);
            var adapter = new UserBridgeRpcAdapters.Projection(projectionStore, gate);
            Map<String,List<String>> writers = new LinkedHashMap<>();
            projection.writers().forEach((writer,key)->writers.put(writer,List.of(key)));
            add(adapter, RpcMethodPolicy.purpose("x-armoney-verification-projection-key",writers,12288,12288,Duration.ofSeconds(4)));
        } else projectionRoutes = null;
        if (migration.enabled()) {
            var gate = new UserBridgeAdmission(120);
            migrationRoutes = new MigrationBaselineRoutes(migrationStore,migration,gate);
            var adapter = new UserBridgeRpcAdapters.Migration(migrationStore,gate);
            services.add(adapter);
            var stage = RpcMethodPolicy.purpose("x-armoney-migration-stage-key",migration.stageWriters(),12288,12288,Duration.ofSeconds(4));
            var publish = RpcMethodPolicy.purpose("x-armoney-migration-publication-key",migration.publicationWriters(),12288,12288,Duration.ofSeconds(4));
            adapter.bindService().getMethods().forEach(method -> policies.put(method.getMethodDescriptor().getFullMethodName(),
                method.getMethodDescriptor().getFullMethodName().equals(UserMigrationRpcGrpc.getStageMethod().getFullMethodName()) ? stage : publish));
        } else migrationRoutes = null;
        if (live.enabled()) {
            var gate = new UserBridgeAdmission(0);
            currentRoutes = new LiveUserCurrentRoutes(currentStore,live,gate);
            add(new UserBridgeRpcAdapters.Current(currentStore,gate),RpcMethodPolicy.purpose(
                "x-armoney-migration-user-current-key",live.currentWriters(),4096,4096,Duration.ofSeconds(4)));
        } else currentRoutes = null;
    }
    private void add(BindableService service,RpcMethodPolicy policy) {
        services.add(service);
        service.bindService().getMethods().forEach(method -> policies.put(method.getMethodDescriptor().getFullMethodName(),policy));
    }
    public LiveUserCurrentRoutes currentRoutes() { return currentRoutes; }
    public List<BindableService> services() { return List.copyOf(services); }
    public Map<String,RpcMethodPolicy> policies() { return Map.copyOf(policies); }
}
