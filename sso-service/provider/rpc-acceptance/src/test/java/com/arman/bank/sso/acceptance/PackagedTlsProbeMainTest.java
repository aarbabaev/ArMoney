package com.arman.bank.sso.acceptance;

import org.junit.jupiter.api.Test;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class PackagedTlsProbeMainTest {
    Properties properties() {
        var p = new Properties(); p.setProperty("mode", "TRUSTED");
        p.setProperty("trust_password", "a".repeat(64)); p.setProperty("key_password", "b".repeat(64)); return p;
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
