package com.arman.bank.sso.acceptance;
import org.junit.jupiter.api.Test;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;
class ReplicaFixtureKeyStoresTest {
 @Test void closedReplicaRolesPreserveDefaultAndBindExactAliases(){
  assertEquals(20,ReplicaFixtureKeyStores.ROLES.size());assertEquals(20,new HashSet<>(ReplicaFixtureKeyStores.ROLES).size());
  assertEquals(List.of("auth-a","auth-service"),ReplicaFixtureKeyStores.dns("auth-a"));
  assertEquals(List.of("auth-b"),ReplicaFixtureKeyStores.dns("auth-b"));
  assertEquals(List.of("fixture.local","replica.fixture.local"),ReplicaFixtureKeyStores.dns("edge"));
  assertEquals(List.of("sandbox.smtp.mailtrap.io"),ReplicaFixtureKeyStores.dns("smtp-sink"));
  assertThrows(IllegalArgumentException.class,()->ReplicaFixtureKeyStores.dns("other"));
  assertEquals(9,FixtureKeyStores.ROLES.size());
 }
 @Test void driverReplicaProfileHasExactTargetsAndDefaultStillRejectsThem(){
  var values=new HashMap<String,String>();values.put("mode","peer");values.put("SSO_TARGET","sso-service:9090");
  values.put("AUTH_BACKEND_TARGET","auth-service:9090");values.put("AUTH_SECONDARY_TARGET","auth-b:9090");
  values.put("AUTH_TO_SSO_STATUS_KEY","A".repeat(32));values.put("CONTROL_KEY","C".repeat(32));values.put("INTERNAL_AUTH_KEY","Z".repeat(32));
  int i=0;for(String key:List.of("SSO_VERIFICATION_BRIDGE_KEY","SSO_LOGIN_PROOF_WRITE_KEY","SSO_LOGIN_PROOF_RESOLVE_KEY","SSO_CODE_INTENT_LOOKUP_KEY","SSO_LOGIN_PROOF_CONFIRM_KEY"))values.put(key,String.valueOf((char)('D'+i++)).repeat(32));
  assertThrows(IllegalArgumentException.class,()->new DriverSettings(values));
  values.put("fixture_profile","replica");assertDoesNotThrow(()->new DriverSettings(values));
  values.put("AUTH_BACKEND_TARGET","auth-b:9090");assertThrows(IllegalArgumentException.class,()->new DriverSettings(values));
  values.put("AUTH_BACKEND_TARGET","auth-service:9090");values.put("fixture_profile","arbitrary");assertThrows(IllegalArgumentException.class,()->new DriverSettings(values));
 }
}
