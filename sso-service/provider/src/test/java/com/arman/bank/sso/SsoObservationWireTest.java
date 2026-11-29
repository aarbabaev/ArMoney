package com.arman.bank.sso;

import com.arman.bank.rpc.sso.v1.*;
import org.junit.jupiter.api.Test;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

final class SsoObservationWireTest {
    @Test void missingSecurityInputNeverBecomesDefaultBinding(){
        assertThrows(IllegalArgumentException.class,()->SsoObservationWire.enrollment(EnrollmentBinding.getDefaultInstance()));
        assertThrows(IllegalArgumentException.class,()->SsoObservationWire.session(com.arman.bank.rpc.sso.v1.SessionBinding.getDefaultInstance()));
        assertThrows(IllegalArgumentException.class,()->SsoObservationWire.migration(MigrationRequest.getDefaultInstance()));
    }
    @Test void nullableContactsAndExplicitFalseSurviveTypedOutput()throws Exception{
        var json=Bridge.strictJson(("{\"issuer\":\"https://fixture.example/sso/realms/armoney\",\"subject\":\"subject\",\"client_id\":\"armoney-ios\","
            +"\"user_session_id\":\"session\",\"username\":\"legacy-user\",\"email\":null,\"phone_number\":null,\"enabled\":false,"
            +"\"user_session_active\":true,\"client_session_active\":true,\"observed_at\":\"2026-01-01T00:00:00Z\",\"valid_until\":\"2026-01-01T00:00:30Z\"}").getBytes(java.nio.charset.StandardCharsets.UTF_8));
        var facts=SsoObservationWire.sessionFacts(json);
        assertTrue(facts.hasEnabled());assertFalse(facts.getEnabled());
        assertEquals(NullableText.ValueCase.NULL_VALUE,facts.getEmail().getValueCase());assertTrue(facts.getEmail().getNullValue());
        assertEquals(NullableText.ValueCase.NULL_VALUE,facts.getPhoneNumber().getValueCase());
        ((com.fasterxml.jackson.databind.node.ObjectNode)json).remove("enabled");
        assertThrows(IllegalArgumentException.class,()->SsoObservationWire.sessionFacts(json));
    }
    @Test void unknownPurposeAndMissingVersionFailClosed(){
        var binding=com.arman.bank.rpc.sso.v1.SessionBinding.newBuilder().setIssuer("issuer").setSubject("subject").setClientId("client").setUserSessionId("session");
        var request=MigrationRequest.newBuilder().setBinding(binding).setProtocolVersion(2).setPurposeValue(99).setOriginalRedirectUri("https://fixture.example/callback").build();
        assertThrows(IllegalArgumentException.class,()->SsoObservationWire.migration(request));
    }
    @Test void disabledResourcesReadNoGlobalCredentialOrAllocateListener(){
        var environment=new HashMap<String,String>(){
            @Override public String get(Object key){if("INTERNAL_AUTH_KEY".equals(key))fail("Global credential accessed");return super.get(key);}
            @Override public String getOrDefault(Object key,String fallback){if("INTERNAL_AUTH_KEY".equals(key))fail("Global credential accessed");return super.getOrDefault(key,fallback);}
        };
        var settings=SsoRpcResources.Settings.from(environment);
        assertFalse(settings.transport().enabled());assertNull(settings.statusKey());
        assertThrows(IllegalStateException.class,()->SsoRpcResources.start(settings,null));
        assertThrows(IllegalArgumentException.class,()->SsoRpcResources.Settings.from(Map.of("INTERNAL_GRPC_ENABLED","TRUE")));
    }
    @Test void disabledFactoryNeverStartsOnSyntheticRuntimeEvent(){
        var factory=new StatusResourceFactory(SsoRpcResources.Settings.from(Map.of()));
        factory.start(null);assertTrue(factory.rpcReady());factory.close();assertFalse(factory.rpcReady());factory.close();
    }
    @Test void malformedAndDisabledMethodsNeverOpenModelTransactions(){
        var transport=com.arman.bank.runtime.rpc.RpcConfiguration.fromPurpose(Map.of());
        var settings=new SsoRpcResources.Settings(transport,"https://fixture.example/sso/realms/armoney","K".repeat(32),"B".repeat(32),true,true);
        var rpc=new SsoObservationRpc(null,command->{fail("Malformed input dispatched");},settings);
        var enrollment=new Observer<EnrollmentFacts>();rpc.observeEnrollment(EnrollmentBinding.getDefaultInstance(),enrollment);
        assertEquals(io.grpc.Status.Code.INVALID_ARGUMENT,enrollment.code);
        var session=new Observer<CodeSessionFacts>();rpc.observeCodeSession(com.arman.bank.rpc.sso.v1.SessionBinding.getDefaultInstance(),session);
        assertEquals(io.grpc.Status.Code.INVALID_ARGUMENT,session.code);
        var migration=new Observer<MigrationFacts>();rpc.observeMigrationReadiness(MigrationRequest.getDefaultInstance(),migration);
        assertEquals(io.grpc.Status.Code.INVALID_ARGUMENT,migration.code);
        var disabled=new SsoObservationRpc(null,command->{fail("Disabled input dispatched");},
            new SsoRpcResources.Settings(transport,null,null,null,false,false));
        var rejected=new Observer<EnrollmentFacts>();disabled.observeEnrollment(EnrollmentBinding.getDefaultInstance(),rejected);
        assertEquals(io.grpc.Status.Code.UNAVAILABLE,rejected.code);
        var oversizedKey=new SsoObservationRpc(null,command->{fail("Invalid configuration dispatched");},
            new SsoRpcResources.Settings(transport,null,"K".repeat(257),null,false,true));
        var keyRejected=new Observer<CodeSessionFacts>();oversizedKey.observeCodeSession(com.arman.bank.rpc.sso.v1.SessionBinding.getDefaultInstance(),keyRejected);
        assertEquals(io.grpc.Status.Code.UNAVAILABLE,keyRejected.code);
    }
    private static final class Observer<T> implements io.grpc.stub.StreamObserver<T>{
        io.grpc.Status.Code code;
        @Override public void onNext(T value){fail("Unexpected observation success");}
        @Override public void onCompleted(){fail("Unexpected completion");}
        @Override public void onError(Throwable failure){code=io.grpc.Status.fromThrowable(failure).getCode();}
    }
}
