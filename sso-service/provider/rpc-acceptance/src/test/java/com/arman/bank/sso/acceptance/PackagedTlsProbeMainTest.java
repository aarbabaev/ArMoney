package com.arman.bank.sso.acceptance;

import org.junit.jupiter.api.Test;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class PackagedTlsProbeMainTest {
    Properties properties() {
        var p = new Properties(); p.setProperty("mode", "TRUSTED");
        p.setProperty("trust_password", "a".repeat(64)); p.setProperty("key_password", "b".repeat(64)); return p;
    }
    @Test void failureReceiptsExposeOnlyClosedStageAndClassWithoutUnderlyingThrowable(){
        for(var stage:PackagedTlsProbeMain.Stage.values()){
            var safe=new PackagedTlsProbeMain.ProbeFailure(stage,new javax.net.ssl.SSLHandshakeException("PRIVATE_CANARY"));
            assertNull(safe.getCause());assertEquals(0,safe.getSuppressed().length);assertEquals(0,safe.getStackTrace().length);
            String receipt=PackagedTlsProbeMain.failureReceipt(PackagedTlsProbeMain.Mode.TRUSTED,safe.stage,safe.kind);
            assertTrue(receipt.contains("\"stage\":\""+stage.name()+"\""));assertTrue(receipt.contains("SSL_HANDSHAKE"));assertFalse(receipt.contains("PRIVATE"));
        }
        assertEquals(PackagedTlsProbeMain.FailureClass.FILE_MISSING,PackagedTlsProbeMain.failureClass(new java.nio.file.NoSuchFileException("PRIVATE_CANARY")));
        assertEquals(PackagedTlsProbeMain.FailureClass.TIMEOUT,PackagedTlsProbeMain.failureClass(new java.net.SocketTimeoutException("PRIVATE_CANARY")));
        assertEquals(PackagedTlsProbeMain.FailureClass.OTHER,PackagedTlsProbeMain.failureClass(new Exception("PRIVATE_CANARY")));
        String load=PackagedTlsProbeMain.failureReceipt(null,PackagedTlsProbeMain.Stage.LOAD,PackagedTlsProbeMain.FailureClass.ILLEGAL_ARGUMENT);
        assertTrue(load.contains("\"mode\":\"UNKNOWN\""));assertTrue(load.contains("not_verified"));
    }
    @Test void closedModesAndNoCredentialDiagnostics() {
        for (var mode : PackagedTlsProbeMain.Mode.values()) {
            var p = properties(); p.setProperty("mode", mode.name());
            var settings = PackagedTlsProbeMain.parse(p);
            assertEquals(mode, settings.mode()); assertEquals("PackagedTlsSettings[REDACTED]", settings.toString());
        }
    }
    @Test void unknownTargetsAndModesAreRejected() {
        var p = properties(); p.setProperty("target", "elsewhere:9090");
        assertThrows(IllegalArgumentException.class, () -> PackagedTlsProbeMain.parse(p));
        p.remove("target"); p.setProperty("mode", "SKIP_TLS");
        assertThrows(IllegalArgumentException.class, () -> PackagedTlsProbeMain.parse(p));
    }
    @Test void privateCredentialsHaveClosedFormat() {
        var p = properties(); p.setProperty("trust_password", "short");
        assertThrows(IllegalArgumentException.class, () -> PackagedTlsProbeMain.parse(p));
    }
    @Test void endpointVerificationAndH2RemainEnabledForAllModes() {
        for (var mode : PackagedTlsProbeMain.Mode.values()) {
            var p = PackagedTlsProbeMain.parameters(mode);
            assertEquals("HTTPS", p.getEndpointIdentificationAlgorithm());
            assertArrayEquals(new String[]{"h2"}, p.getApplicationProtocols());
            assertArrayEquals(new String[]{"TLSv1.2"}, p.getProtocols());
            assertEquals(1, p.getServerNames().size());
        }
    }
    @Test void receiptsCannotTurnUnexpectedAcceptanceIntoSuccess() {
        assertThrows(IllegalArgumentException.class, () -> PackagedTlsProbeMain.receipt(PackagedTlsProbeMain.Mode.MISSING_CLIENT_CERT, "accepted"));
        assertThrows(IllegalArgumentException.class, () -> PackagedTlsProbeMain.receipt(PackagedTlsProbeMain.Mode.TRUSTED, "rejected"));
    }
    @Test void commandLineSecretsAndOtherPathsAreRejected() {
        assertThrows(IllegalArgumentException.class, () -> PackagedTlsProbeMain.load(new String[]{"/tmp/probe.properties"}, Map.of()));
        assertThrows(IllegalArgumentException.class, () -> PackagedTlsProbeMain.load(new String[]{"/run/armoney-rpc/packaged-tls.properties", "password"}, Map.of()));
    }
}
