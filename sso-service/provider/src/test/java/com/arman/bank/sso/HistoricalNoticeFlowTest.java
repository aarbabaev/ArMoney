package com.arman.bank.sso;

import org.junit.jupiter.api.Test;
import org.keycloak.models.*;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.protocol.oidc.utils.OAuth2Code;
import org.keycloak.util.JsonSerialization;
import java.lang.reflect.Proxy;
import java.time.*;
import java.util.*;
import java.util.function.BiFunction;
import static org.junit.jupiter.api.Assertions.*;

class HistoricalNoticeFlowTest {
    @SuppressWarnings("unchecked") static <T>T model(Class<T> type,BiFunction<String,Object[],Object> body){return (T)Proxy.newProxyInstance(type.getClassLoader(),new Class<?>[]{type},(p,m,args)->body.apply(m.getName(),args));}
    static class Fixture {
        final Map<String,String> notes=new HashMap<>();final Map<String,Map<String,String>> codes=new HashMap<>();String email="a@fixture.test";
        final HistoricalNoticeConfiguration config=HistoricalNoticeTest.config();
        final RealmModel realm=model(RealmModel.class,(m,a)->m.equals("isEnabled")?true:null);
        final ClientModel client=model(ClientModel.class,(m,a)->switch(m){case "getClientId"->"armoney-android";case "isEnabled"->true;default->null;});
        final UserModel person=model(UserModel.class,(m,a)->switch(m){case "getId"->"subject";case "getEmail"->email;case "isEmailVerified","isEnabled"->true;default->null;});
        final UserSessionModel user=model(UserSessionModel.class,(m,a)->switch(m){case "getId"->"session";case "getRealm"->realm;case "getUser"->person;default->null;});
        final AuthenticationSessionModel auth=model(AuthenticationSessionModel.class,(m,a)->switch(m){case "getClient"->client;case "getAuthNote"->notes.get(a[0]);case "setAuthNote"->{notes.put((String)a[0],(String)a[1]);yield null;}default->null;});
        final SingleUseObjectProvider objects=model(SingleUseObjectProvider.class,(m,a)->switch(m){case "get"->codes.get(a[0]);case "remove"->codes.remove(a[0]);case "put"->{codes.put((String)a[0],new HashMap<>((Map<String,String>)a[2]));yield null;}default->null;});
        final KeycloakSession session=model(KeycloakSession.class,(m,a)->m.equals("singleUseObjects")?objects:null);
        OAuth2Code code(String id,String redirect){return new OAuth2Code(id,"internal",(int)HistoricalNoticeTest.NOW.plusSeconds(60).getEpochSecond(),"nonce","openid",null,redirect,"A".repeat(43),"S256",null,"session");}
        OAuth2Code code(String id){return code(id,HistoricalNoticeTest.REDIRECT);}
        void password(){notes.put(PasswordProofFactory.NOTE,"00000000-0000-4000-8000-000000000001");notes.put(PasswordProofFactory.TIME_NOTE,HistoricalNoticeTest.NOW.toString());}
        void stage(OAuth2Code code){HistoricalNoticeFlow.stageChecked(session,auth,user,code,config,HistoricalNoticeTest.NOW);}
        HistoricalNoticeCrypto.Snapshot consume(OAuth2Code code){return HistoricalNoticeFlow.consumeChecked(session,user,client,code,config,HistoricalNoticeTest.NOW);}
    }
    @Test void cookieDecisionIsExplicitButAbsentContextFails(){var f=new Fixture();var code=f.code("one");assertThrows(IllegalArgumentException.class,()->f.consume(code));f.stage(code);assertNull(f.consume(code));assertThrows(IllegalArgumentException.class,()->f.consume(code));}
    @Test void passwordSnapshotIsFrozenAcrossCodesAndContactChanges(){var f=new Fixture();f.password();f.stage(f.code("one"));var first=f.consume(f.code("one"));f.email="b@fixture.test";f.stage(f.code("two"));var second=f.consume(f.code("two"));assertArrayEquals(first.locator(),second.locator());assertArrayEquals(first.commitment(),second.commitment());assertEquals(first.binding(),second.binding());}
    @Test void originalCodeRedirectAndPkceCannotBeRebound(){var f=new Fixture();f.password();f.stage(f.code("one"));assertThrows(IllegalArgumentException.class,()->f.consume(f.code("one","com.armoney.android:/oauth/other")));}
    @Test void partialPasswordEventIsNotNonInteractive(){var f=new Fixture();f.notes.put(PasswordProofFactory.NOTE,"00000000-0000-4000-8000-000000000001");assertThrows(IllegalArgumentException.class,()->f.stage(f.code("one")));}
    @Test void newPasswordEventRequiresNewSnapshot(){var f=new Fixture();f.password();f.stage(f.code("one"));f.notes.put(PasswordProofFactory.NOTE,"00000000-0000-4000-8000-000000000003");assertThrows(IllegalArgumentException.class,()->f.stage(f.code("two")));f.notes.remove(HistoricalNoticeFlow.SNAPSHOT_NOTE);f.stage(f.code("two"));assertEquals("00000000-0000-4000-8000-000000000003",f.consume(f.code("two")).binding().event().toString());}
    @Test void expiredPasswordCannotStageNewAlias(){var f=new Fixture();f.password();f.notes.put(PasswordProofFactory.TIME_NOTE,HistoricalNoticeTest.NOW.minusSeconds(606).toString());assertThrows(IllegalArgumentException.class,()->f.stage(f.code("one")));}
    @Test void missingOrDisabledOwnedProfileFailsBeforeCodeRelease()throws Exception{
        var profiles=JsonSerialization.mapper.readTree("{\"profiles\":[{\"name\":\"armoney-historical-notice\",\"executors\":[{\"executor\":\"armoney-code-intent-confirmation\"}]}]}");
        var policies=JsonSerialization.mapper.readTree("{\"policies\":[{\"name\":\"armoney-historical-notice\",\"enabled\":true,\"profiles\":[\"armoney-historical-notice\"],\"conditions\":[{\"condition\":\"client-access-type\",\"configuration\":{\"type\":[\"public\"]}}]}]}");
        assertDoesNotThrow(()->HistoricalNoticeFlow.profileTrees(profiles,policies));
        assertThrows(IllegalArgumentException.class,()->HistoricalNoticeFlow.profileTrees(JsonSerialization.mapper.createObjectNode(),policies));
        ((com.fasterxml.jackson.databind.node.ObjectNode)policies.path("policies").get(0)).put("enabled",false);assertThrows(IllegalArgumentException.class,()->HistoricalNoticeFlow.profileTrees(profiles,policies));
    }
}
