package com.arman.bank.sso.acceptance;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
final class ManagedControlInputTest {
 @Test void closedProviderTokenInputRejectsUnknownDuplicateAndEscapedFields(){
  assertEquals("aaa.bbb.ccc",RpcPeer.managedToken("{\"provider_token\":\"aaa.bbb.ccc\"}"));
  for(String raw:java.util.List.of("{}","{\"provider_token\":\"aaa.bbb.ccc\",\"other\":1}",
   "{\"provider_token\":\"aaa.bbb.ccc\",\"provider_token\":\"aaa.bbb.ccc\"}",
   "{\"provider_token\":\"opaque\"}","{\"provider_token\":\"aaa.bbb.ccc\"} "))
   assertThrows(IllegalArgumentException.class,()->RpcPeer.managedToken(raw));
 }
 @Test void fixtureLifetimeUsesOriginalShortDeadline(){
  assertEquals(5,RpcAcceptanceMain.fixtureRemaining(10,15,10));
  assertEquals(0,RpcAcceptanceMain.fixtureRemaining(10,21,10));
  assertThrows(IllegalArgumentException.class,()->RpcAcceptanceMain.fixtureRemaining(0,0,java.util.concurrent.TimeUnit.SECONDS.toNanos(901)));
 }
 @Test void purposeWitnessInputIsClosedAndCanonical(){
  String id="10000000-0000-0000-0000-000000000001",hash="a".repeat(64);
  String json="{\"migration_id\":\""+id+"\",\"stage_operation_id\":\""+id+"\",\"command_id\":\""+id+"\",\"payload_hash\":\""+hash+"\",\"decision_id\":\""+id+"\",\"baseline_hash\":\""+hash+"\",\"stage_ack_hash\":\""+hash+"\",\"identity_id\":\""+id+"\"}";
  assertEquals(id,RpcPeer.migrationInput(json).get("migration_id"));
  assertThrows(IllegalArgumentException.class,()->RpcPeer.migrationInput(json+" "));
  assertThrows(IllegalArgumentException.class,()->RpcPeer.migrationInput(json.replace(hash,"bad")));
 }
}
