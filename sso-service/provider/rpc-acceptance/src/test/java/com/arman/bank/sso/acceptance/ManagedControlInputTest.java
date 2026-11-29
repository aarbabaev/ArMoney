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
}
