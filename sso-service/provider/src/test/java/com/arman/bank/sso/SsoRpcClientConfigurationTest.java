package com.arman.bank.sso;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;
final class SsoRpcClientConfigurationTest {
 @TempDir Path temporary;
 private Map<String,String> environment()throws Exception{
  var values=new HashMap<String,String>();values.put("INTERNAL_RPC_TRANSPORT","grpc");values.put("AUTH_PRIMARY_GRPC_TARGET","auth-service:9090");
  values.put("ARMONEY_AUTH_BRIDGE_URL","http://auth-service:8081");values.put("ARMONEY_VERIFICATION_ENABLED","true");values.put("SSO_VERIFICATION_BRIDGE_KEY","E".repeat(32));
  values.put("RPC_TLS_TRUSTSTORE_LOCATION",Files.createFile(temporary.resolve(UUID.randomUUID()+".p12")).toString());
  values.put("RPC_TLS_KEYSTORE_LOCATION",Files.createFile(temporary.resolve(UUID.randomUUID()+".p12")).toString());
  values.put("RPC_TLS_TRUSTSTORE_PASSWORD","synthetic-trust-password");values.put("RPC_TLS_KEYSTORE_PASSWORD","synthetic-store-password");values.put("RPC_TLS_KEY_PASSWORD","synthetic-key-password");return values;
 }
 @Test void activeClientWithoutListenerNeedsNoObservationKeyOrIssuer()throws Exception{
  var settings=SsoRpcResources.Settings.from(environment());assertTrue(settings.hasClient());assertFalse(settings.transport().enabled());assertNull(settings.statusKey());assertNull(settings.issuer());
  assertEquals(4,SsoRpcResources.clientPolicies(settings).size());
 }
 @Test void activeTargetIsExplicitAndBoundToExistingOrigin()throws Exception{
  var values=environment();values.remove("AUTH_PRIMARY_GRPC_TARGET");assertThrows(IllegalArgumentException.class,()->SsoRpcResources.Settings.from(values));
  values.put("AUTH_PRIMARY_GRPC_TARGET","alternate-auth:9090");assertThrows(IllegalArgumentException.class,()->SsoRpcResources.Settings.from(values));
  values.put("AUTH_PRIMARY_GRPC_TARGET","auth-service:9090");assertDoesNotThrow(()->SsoRpcResources.Settings.from(values));
 }
 @Test void inactiveGrpcModeAllocatesNothingAndReadsNoCoreCredential(){
  var values=new HashMap<String,String>(){
   @Override public String get(Object key){if("INTERNAL_AUTH_KEY".equals(key))fail("Global key read");return super.get(key);}
   @Override public Set<Entry<String,String>> entrySet(){fail("Unfiltered configuration scan");return Set.of();}
  };values.put("INTERNAL_RPC_TRANSPORT","grpc");var settings=SsoRpcResources.Settings.from(values);
  assertFalse(settings.hasClient());assertFalse(settings.transport().enabled());
 }
 @Test void allNineMethodsHaveExplicitPurposePoliciesOnly()throws Exception{
  var values=environment();values.put("ARMONEY_LOGIN_PROOF_ENABLED","true");values.put("SSO_LOGIN_PROOF_WRITE_KEY","W".repeat(32));
  values.put("SSO_LOGIN_PROOF_RESOLVE_KEY","R".repeat(32));values.put("SSO_CODE_INTENT_LOOKUP_KEY","L".repeat(32));values.put("SSO_LOGIN_PROOF_CONFIRM_KEY","C".repeat(32));
  var settings=SsoRpcResources.Settings.from(values);assertEquals(9,SsoRpcResources.clientPolicies(settings).size());
  assertTrue(SsoRpcResources.clientPolicies(settings).keySet().stream().allMatch(name->name.startsWith("armoney.auth.v1.AuthSsoRpc/")));
 }
}
