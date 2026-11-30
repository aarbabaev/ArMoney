package com.arman.bank.sso;

import org.junit.jupiter.api.Test;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Fixture build inputs belong to the disposable module, never the production provider context. */
class FixtureThemeInputsTest {
    @Test void everyFixtureIncludesEmailAndAllPackagingTestInputs() throws Exception {
        for (String fixture : List.of("Dockerfile", "Dockerfile.code-intent", "Dockerfile.visibility")) {
            String dockerfile = Files.readString(Path.of(fixture));
            assertTrue(dockerfile.contains("COPY sso-service/themes/armoney/email/ ./sso-service/themes/armoney/email/"), fixture);
            for (String input : List.of("Dockerfile", "Dockerfile.code-intent", "Dockerfile.visibility")) {
                assertTrue(dockerfile.lines().anyMatch(line -> line.startsWith("COPY ")
                        && List.of(line.split("\\s+")).contains("sso-service/provider/acceptance-fixture/" + input)),
                        fixture + " must include packaging-test input " + input);
            }
        }
    }
}
