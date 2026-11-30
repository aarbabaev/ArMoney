package com.arman.bank.sso.acceptance;
import org.junit.jupiter.api.Test;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;
final class DriverSettingsTest {
 private Map<String,String> values(){var v=new HashMap<String,String>();v.put("mode","probe");v.put("SSO_TARGET","sso-service:9090");v.put("AUTH_TO_SSO_STATUS_KEY","A".repeat(32));v.put("CONTROL_KEY","C".repeat(32));return v;}
 @Test void fixedPrivateTargetAndIndependentControlAreRequired(){
  assertDoesNotThrow(()->new DriverSettings(values()));var v=values();v.put("SSO_TARGET","localhost:9090");assertThrows(IllegalArgumentException.class,()->new DriverSettings(v));
  v.put("SSO_TARGET","sso-service:9090");v.put("CONTROL_KEY",v.get("AUTH_TO_SSO_STATUS_KEY"));assertThrows(IllegalArgumentException.class,()->new DriverSettings(v));
 }
 @Test void unknownKeysAndGlobalBusinessCredentialAreRefused(){var v=values();v.put("INTERNAL_AUTH_KEY","G".repeat(32));assertThrows(IllegalArgumentException.class,()->new DriverSettings(v));}
 @Test void noHistoricalProviderActivationIsIntroducedByPeerSettings(){var v=values();v.put("mode","peer");v.put("AUTH_BACKEND_TARGET","auth-backend:9090");v.put("AUTH_SECONDARY_TARGET","auth-secondary:9090");v.put("INTERNAL_AUTH_KEY","Z".repeat(32));
  int n=0;for(String key:List.of("SSO_VERIFICATION_BRIDGE_KEY","SSO_LOGIN_PROOF_WRITE_KEY","SSO_LOGIN_PROOF_RESOLVE_KEY","SSO_CODE_INTENT_LOOKUP_KEY","SSO_LOGIN_PROOF_CONFIRM_KEY"))v.put(key,String.valueOf((char)('D'+n++)).repeat(32));
  var settings=new DriverSettings(v);assertEquals(9,settings.authClientPolicies().size());assertEquals(10,settings.authServerPolicies().size());assertEquals(900,settings.lifetimeSeconds());
  v.put("mode","packaged-peer");assertEquals(2100,new DriverSettings(v).lifetimeSeconds());
  v.put("fixture_profile","replica");assertThrows(IllegalArgumentException.class,()->new DriverSettings(v));
 }
 @Test void missingCustodyMarkerFailsBeforeFileAccess(){assertThrows(IllegalArgumentException.class,()->DriverSettings.load(java.nio.file.Path.of("/run/armoney-rpc/probe.properties"),Map.of()));}
}
