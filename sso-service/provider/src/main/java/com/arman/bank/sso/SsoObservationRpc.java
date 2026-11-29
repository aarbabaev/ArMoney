package com.arman.bank.sso;

import com.arman.bank.rpc.sso.v1.*;
import com.arman.bank.runtime.rpc.*;
import io.grpc.*;
import io.grpc.stub.StreamObserver;
import org.keycloak.models.*;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.services.Urls;
import java.time.Clock;
import java.util.concurrent.*;
import java.util.function.Function;

/** Each RPC uses an independent, short-lived Keycloak transaction and detached facts only. */
final class SsoObservationRpc extends SsoObservationsRpcGrpc.SsoObservationsRpcImplBase {
    private final KeycloakSessionFactory factory;
    private final Executor executor;
    private final SsoRpcResources.Settings settings;
    SsoObservationRpc(KeycloakSessionFactory factory,Executor executor,SsoRpcResources.Settings settings){
        this.factory=factory;this.executor=executor;this.settings=settings;
    }
    @Override public void observeEnrollment(EnrollmentBinding request,StreamObserver<EnrollmentFacts> response){
        if(!settings.enrollment()){unavailable(response);return;}
        final EnrollmentObservation.Binding binding;
        try{binding=EnrollmentObservation.parse(SsoObservationWire.enrollment(request));}
        catch(IllegalArgumentException invalid){malformed(response);return;}
        call(response,session->observation(()->SsoObservationWire.enrollmentFacts(EnrollmentObservation.observe(session,binding,settings.bindingKey()))));
    }
    @Override public void observeCodeSession(com.arman.bank.rpc.sso.v1.SessionBinding request,StreamObserver<CodeSessionFacts> response){
        if(!settings.codeSession()||settings.statusKey().length()>256){unavailable(response);return;}
        final CodeSessionObservation.Binding binding;
        try{binding=CodeSessionObservation.parse(SsoObservationWire.session(request));}
        catch(IllegalArgumentException invalid){malformed(response);return;}
        call(response,session->observation(()->SsoObservationWire.sessionFacts(CodeSessionObservation.observe(session,binding,Clock.systemUTC()))));
    }
    @Override public void observeMigrationReadiness(MigrationRequest request,StreamObserver<MigrationFacts> response){
        if(!settings.codeSession()||settings.statusKey().length()>256){unavailable(response);return;}
        final MigrationReadinessObservation.Request parsed;
        try{parsed=MigrationReadinessObservation.parse(SsoObservationWire.migration(request));}
        catch(IllegalArgumentException invalid){malformed(response);return;}
        call(response,session->observation(()->SsoObservationWire.migrationFacts(MigrationReadinessObservation.observe(session,parsed,Clock.systemUTC(),
            CodeIntentLoginProtocolFactory.owner(session).configuration()))));
    }
    private static void unavailable(StreamObserver<?> response){response.onError(Status.UNAVAILABLE.withDescription("Observation unavailable").asRuntimeException());}
    private static void malformed(StreamObserver<?> response){response.onError(Status.INVALID_ARGUMENT.withDescription("Invalid observation request").asRuntimeException());}
    private static <T> T observation(java.util.function.Supplier<T> operation){
        try{return operation.get();}catch(RuntimeException unavailable){throw new Bridge.Unavailable();}
    }
    private <T> void call(StreamObserver<T> response,Function<KeycloakSession,T> operation){
        Context context=Context.current();
        try{executor.execute(context.wrap(()->{
            if(context.isCancelled())return;
            try{
                T result=KeycloakModelUtils.runJobInTransactionWithResult(factory,session->{
                    if(context.isCancelled())throw Status.CANCELLED.asRuntimeException();
                    prepare(session,settings.issuer());
                    return operation.apply(session);
                });
                if(!context.isCancelled()){response.onNext(result);response.onCompleted();}
            }catch(RuntimeException unavailable){if(!context.isCancelled())response.onError(Status.UNAVAILABLE.withDescription("Observation unavailable").asRuntimeException());}
        }));}catch(RejectedExecutionException full){response.onError(Status.RESOURCE_EXHAUSTED.withDescription("Observation capacity exhausted").asRuntimeException());}
    }
    static void prepare(KeycloakSession session,String issuer){
        RealmModel realm=session.realms().getRealmByName("armoney");
        if(realm==null)throw new Bridge.Unavailable();
        session.getContext().setRealm(realm);
        // Full frontend hostname is required: fail closed if no request-free issuer is available.
        if(!issuer.equals(Urls.realmIssuer(session.getContext().getUri().getBaseUri(),realm.getName())))throw new Bridge.Unavailable();
    }
}
