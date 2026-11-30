package com.arman.bank.sso.acceptance;
import org.junit.jupiter.api.Test;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;
class PackagedUntrustedKeyStoresTest {
    Properties valid(){var value=new Properties();value.setProperty("ca_password","a".repeat(64));value.setProperty("store_password","b".repeat(64));value.setProperty("trust_password","c".repeat(64));return value;}
    @Test void exactIndependentPrivatePasswordInventory(){
        var accepted=valid();assertSame(accepted,PackagedUntrustedKeyStores.validate(accepted));
        for(String key:List.of("ca_password","store_password","trust_password")){
            var missing=valid();missing.remove(key);assertThrows(IllegalArgumentException.class,()->PackagedUntrustedKeyStores.validate(missing));
            var malformed=valid();malformed.setProperty(key,"a".repeat(63));assertThrows(IllegalArgumentException.class,()->PackagedUntrustedKeyStores.validate(malformed));
        }
        var duplicate=valid();duplicate.setProperty("store_password",duplicate.getProperty("ca_password"));
        assertThrows(IllegalArgumentException.class,()->PackagedUntrustedKeyStores.validate(duplicate));
        var extra=valid();extra.setProperty("target","foreign");assertThrows(IllegalArgumentException.class,()->PackagedUntrustedKeyStores.validate(extra));
        assertEquals(9,FixtureKeyStores.ROLES.size());
    }
}
