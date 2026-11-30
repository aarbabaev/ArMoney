package com.arman.bank.sso.acceptance;

import com.arman.bank.rpc.sso.v1.SessionBinding;
import io.grpc.Status;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class RpcPeerPackagedTest {
    @Test void outageFailureContainsOnlyClosedStepAndCodeWithoutUnderlyingThrowable(){
        var privateFailure=Status.DEADLINE_EXCEEDED.withDescription("PRIVATE_CANARY").withCause(new IllegalStateException("private"));
        var safe=new RpcPeer.OutageFailure(RpcPeer.OutageStep.DECISION,privateFailure.asRuntimeException());
        assertEquals("{\"diagnostic\":\"PURPOSE_OUTAGE_V1\",\"step\":\"DECISION\",\"grpc_code\":\"DEADLINE_EXCEEDED\"}",safe.document());
        assertNull(safe.getCause());assertEquals(0,safe.getSuppressed().length);assertEquals(0,safe.getStackTrace().length);
        assertFalse(safe.toString().contains("PRIVATE"));assertFalse(safe.document().contains("PRIVATE"));
        assertTrue(new RpcPeer.OutageFailure(RpcPeer.OutageStep.CONTEXT,new IllegalArgumentException("PRIVATE_CANARY")).document().contains("LOCAL_CHECK"));
        for(var code:Status.Code.values())assertTrue(new RpcPeer.OutageFailure(RpcPeer.OutageStep.ORDINARY_BEFORE,code.toStatus().asRuntimeException()).document().contains("\"grpc_code\":\""+code.name()+"\""));
    }

    @Test void stoppedPrimaryAcceptsOnlyUnavailableOrDeadlineAcrossAllSeventeenCodes(){
        assertEquals(17,Status.Code.values().length);
        int accepted=0;
        for(var code:Status.Code.values()){
            boolean expected=code==Status.Code.UNAVAILABLE||code==Status.Code.DEADLINE_EXCEEDED;
            assertEquals(expected,RpcPeer.stoppedPrimaryTransportFailure(code),code.name());
            if(expected)accepted++;
            var safe=new RpcPeer.OutageFailure(RpcPeer.OutageStep.EVIDENCE,code.toStatus().asRuntimeException());
            assertTrue(safe.document().contains("\"grpc_code\":\""+code.name()+"\""));
        }
        assertEquals(2,accepted);
    }
    private SessionBinding binding(String sid){return SessionBinding.newBuilder().setIssuer("https://fixture.local:8443/sso/realms/armoney")
        .setSubject("synthetic-subject").setClientId("armoney-android").setUserSessionId(sid).build();}
    @Test void captureIsArmedOnceAndRetainsFirstActualAcknowledgedBinding(){
        var capture=new RpcPeer.PackagedCapture();capture.record(binding("unarmed"));
        assertThrows(IllegalArgumentException.class,capture::binding);capture.arm();
        capture.record(binding("first"));capture.record(binding("later"));assertEquals(binding("first"),capture.binding());
        assertThrows(IllegalArgumentException.class,capture::arm);assertFalse(capture.toString().contains("first"));
    }
    @Test void onlyExactProviderRejectionCanRepresentCapturedSessionRejection(){
        assertTrue(RpcPeer.observationRejected(Status.UNAVAILABLE.withDescription("Observation unavailable").asRuntimeException()));
        for(var status:new Status[]{Status.UNAVAILABLE,Status.UNAVAILABLE.withDescription("transport unavailable"),
            Status.UNAUTHENTICATED.withDescription("Observation unavailable"),Status.DEADLINE_EXCEEDED.withDescription("Observation unavailable")})
            assertFalse(RpcPeer.observationRejected(status.asRuntimeException()));
    }
    @Test void opaqueTagBindsKeyAndLengthDelimitedIssuerSubjectSession(){
        var first=binding("session-one");String tag=RpcPeer.bindingTag("C".repeat(64),first);
        assertTrue(tag.matches("[A-Za-z0-9_-]{43}"));assertEquals(tag,RpcPeer.bindingTag("C".repeat(64),first));
        assertNotEquals(tag,RpcPeer.bindingTag("D".repeat(64),first));
        assertNotEquals(tag,RpcPeer.bindingTag("C".repeat(64),binding("session-two")));
        assertNotEquals(tag,RpcPeer.bindingTag("C".repeat(64),first.toBuilder().setSubject("other").build()));
    }
    @Test void explicitPackagedTechnicalBudgetNeverChangesDefaultNineHundredSeconds(){
        long start=100;
        assertEquals(900_000_000_000L,RpcAcceptanceMain.fixtureRemaining(start,start,900_000_000_000L));
        assertThrows(IllegalArgumentException.class,()->RpcAcceptanceMain.fixtureRemaining(start,start,2100_000_000_000L));
        assertEquals(2100_000_000_000L,RpcAcceptanceMain.packagedRemaining(start,start,2100));
        assertEquals(0,RpcAcceptanceMain.packagedRemaining(start,start+2100_000_000_000L,2100));
        assertThrows(IllegalArgumentException.class,()->RpcAcceptanceMain.packagedRemaining(start,start,2101));
    }
}
