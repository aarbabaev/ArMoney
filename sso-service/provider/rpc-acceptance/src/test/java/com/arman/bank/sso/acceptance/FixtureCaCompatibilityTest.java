package com.arman.bank.sso.acceptance;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.*;
import java.util.regex.Pattern;
import static org.junit.jupiter.api.Assertions.*;

/** Actual keytool CA output from each production fixture's literal recipe. */
final class FixtureCaCompatibilityTest {
    @TempDir Path directory;

    @Test void ordinaryAndForeignFixtureAuthoritiesHaveCriticalSigningUsage() throws Exception {
        for(String producer:List.of("FixtureKeyStores","PackagedUntrustedKeyStores")){
            var source=Path.of("src/main/java/com/arman/bank/sso/acceptance/"+producer+".java");
            var commands=Files.readAllLines(source).stream()
                .filter(line->line.contains("\"-genkeypair\",\"-alias\",\"fixture-ca\"")).toList();
            assertEquals(1,commands.size());
            var arguments=new ArrayList<String>();
            var strings=Pattern.compile("\"([^\"]*)\"").matcher(commands.getFirst());
            while(strings.find())arguments.add(strings.group(1));
            var store=directory.resolve(producer+".p12");
            int position=arguments.indexOf("-keystore");assertTrue(position>=0);
            arguments.add(position+1,store.toString());
            String password=UUID.randomUUID().toString()+UUID.randomUUID();
            FixtureKeyStores.command(password,arguments);
            var keys=KeyStore.getInstance("PKCS12");
            try(var input=Files.newInputStream(store)){keys.load(input,password.toCharArray());}
            var certificate=(X509Certificate)keys.getCertificate("fixture-ca");
            assertNotNull(certificate);certificate.checkValidity();
            assertTrue(certificate.getBasicConstraints()>=0);
            var usage=certificate.getKeyUsage();assertNotNull(usage);
            assertTrue(usage.length>6&&usage[5]&&usage[6]);
            assertTrue(certificate.getCriticalExtensionOIDs().contains("2.5.29.15"));
        }
    }
}
