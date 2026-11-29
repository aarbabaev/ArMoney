package com.arman.bank.sso;

import org.junit.jupiter.api.Test;
import org.keycloak.models.*;
import org.keycloak.protocol.oidc.grants.*;
import org.keycloak.protocol.oidc.utils.*;
import org.keycloak.events.EventType;
import org.keycloak.representations.AccessToken;
import org.keycloak.services.cors.Cors;
import org.keycloak.services.CorsErrorResponseException;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.*;
import java.io.ByteArrayInputStream;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

/** Synthetic delegate/response tests, not a substitute for actual Keycloak code/PKCE checks. */
class HistoricalNoticeGrantTest {
    static final String ID="00000000-0000-4000-8000-000000000010";
    static class Stock implements OAuth2GrantType {
        int calls;boolean preprocessed,closed;java.util.function.Function<Context,Response> operation=c->Response.ok().build();
        @Override public Response process(Context c){calls++;return operation.apply(c);}
        @Override public EventType getEventType(){return EventType.CODE_TO_TOKEN;}
        @Override public Set<String> getTokenParameterNames(){return Set.of("code");}
        @Override public Set<String> getSupportedMultivaluedRequestParameters(){return Set.of("stock");}
        @Override public void preProcess(KeycloakSession session,MultivaluedMap<String,String> form){preprocessed=true;}
        @Override public boolean isTokenAllowed(KeycloakSession session,AccessToken token){return false;}
        @Override public void close(){closed=true;}
    }
    static class Fixture {
        final HistoricalNoticeFlowTest.Fixture original=new HistoricalNoticeFlowTest.Fixture();
        final Map<String,Object> attributes=new HashMap<>();int reads,writes,removals;
        final ClientModel client=HistoricalNoticeFlowTest.model(ClientModel.class,(m,a)->switch(m){case "getId"->"internal";case "getClientId"->"armoney-android";case "getProtocol"->"openid-connect";default->null;});
        final RealmModel realm=HistoricalNoticeFlowTest.model(RealmModel.class,(m,a)->m.equals("getName")?"armoney":null);
        final KeycloakContext context=HistoricalNoticeFlowTest.model(KeycloakContext.class,(m,a)->switch(m){case "getRealm"->realm;case "getClient"->client;default->null;});
        final SingleUseObjectProvider codes=HistoricalNoticeFlowTest.model(SingleUseObjectProvider.class,(m,a)->switch(m){case "get"->{reads++;yield original.codes.get(a[0]);}case "remove"->{removals++;yield original.codes.remove(a[0]);}case "put"->{writes++;throw new AssertionError("Guard must never append cache state");}default->throw new AssertionError(m);});
        final KeycloakSession session=HistoricalNoticeFlowTest.model(KeycloakSession.class,(m,a)->switch(m){case "getContext"->context;case "singleUseObjects"->codes;case "getAttribute"->attributes.get(a[0]);case "setAttribute"->{attributes.put((String)a[0],a[1]);yield null;}case "removeAttribute"->attributes.remove(a[0]);case "getProvider"->null;default->throw new AssertionError(m);});
        final Cors cors=HistoricalNoticeFlowTest.model(Cors.class,(m,a)->m.equals("add")?((Response.ResponseBuilder)a[0]).build():null);
        final MultivaluedMap<String,String> form=new MultivaluedHashMap<>();
        final Stock stock=new Stock();final OAuth2GrantType.Context request;
        boolean bodyClosed;AccessToken completedToken;
        Fixture(boolean interactive,String redirect){
            var code=original.code(ID,redirect);
            if(interactive)original.password();
            if(redirect.equals(HistoricalNoticeTest.REDIRECT))original.stage(code);
            original.codes.put(OAuth2CodeParser.CACHE_KEY_PREFIX+ID,code.serializeCode());
            form.putSingle("grant_type","authorization_code");form.putSingle("code",ID+".session.internal");form.putSingle("redirect_uri",redirect);
            request=new OAuth2GrantType.Context(session,null,Map.of(),form,null,cors,null);
        }
        HistoricalNoticeGrant grant(){return new HistoricalNoticeGrant(stock,original.config,CodeIntentProviderConfiguration.from(Map.of()));}
        Response secretResponse(){var body=new ByteArrayInputStream(new byte[]{1,2,3}){@Override public void close(){bodyClosed=true;}};return Response.ok(body).header("Authorization","synthetic-token").header("X-Token-Sentinel","synthetic").cookie(new NewCookie.Builder("token").value("synthetic").build()).build();}
        void complete(String decision,Object invocation){
            var token=new AccessToken();token.id("actual-original-jti");token.issuer(HistoricalNoticeTest.ISSUER);token.subject("subject");token.issuedFor("armoney-android");token.setSessionId("session");token.iat(HistoricalNoticeTest.NOW.getEpochSecond());token.exp(HistoricalNoticeTest.NOW.plusSeconds(300).getEpochSecond());completedToken=token;
            attributes.put(HistoricalNoticeFlow.completedKey(ID),new HistoricalNoticeFlow.Completion(invocation,token,ID,HistoricalNoticeTest.ISSUER,"subject","armoney-android","session",HistoricalNoticeTest.REDIRECT,decision,token.getId(),token.getIat(),token.getExp()));
        }
    }
    @Test void factoryPreservesStockIdShortcutOrderAndLiteralOffType(){var off=new HistoricalNoticeGrantFactory(false);assertEquals("authorization_code",off.getId());assertEquals("ac",off.getShortcut());assertEquals(1000,off.order());assertEquals(AuthorizationCodeGrantType.class,off.create(null).getClass());assertEquals(HistoricalNoticeGrant.class,new HistoricalNoticeGrantFactory(true).create(null).getClass());}
    @Test void metadataAndPreprocessingAreExactlyDelegated()throws Exception{var stock=new Stock();var guard=new HistoricalNoticeGrant(stock,HistoricalNoticeConfiguration.off(),CodeIntentProviderConfiguration.from(Map.of()));assertEquals(stock.getEventType(),guard.getEventType());assertEquals(Set.of("stock"),guard.getSupportedMultivaluedRequestParameters());assertEquals(Set.of("code"),guard.getTokenParameterNames());guard.preProcess(null,new MultivaluedHashMap<>());assertTrue(stock.preprocessed);assertFalse(guard.isTokenAllowed(null,null));guard.close();assertTrue(stock.closed);}
    @Test void missingCallbackAfterStockSuccessDiscardsAllTokenMaterial(){var f=new Fixture(true,HistoricalNoticeTest.REDIRECT);f.stock.operation=c->f.secretResponse();var error=assertThrows(CorsErrorResponseException.class,()->f.grant().process(f.request));try(var response=error.getResponse()){assertEquals(503,response.getStatus());assertNull(response.getHeaderString("Authorization"));assertNull(response.getHeaderString("X-Token-Sentinel"));assertTrue(response.getCookies().isEmpty());assertEquals("no-store",response.getHeaderString("Cache-Control"));assertEquals("no-cache",response.getHeaderString("Pragma"));}assertTrue(f.bodyClosed);assertEquals(1,f.stock.calls);assertEquals(0,f.writes);assertEquals(0,f.removals);}
    @Test void validInteractiveCompletionPassesOnlyAfterStockIsCalled(){var f=new Fixture(true,HistoricalNoticeTest.REDIRECT);var response=Response.ok("stock-success").build();f.stock.operation=c->{assertNotNull(f.original.codes.get(OAuth2CodeParser.CACHE_KEY_PREFIX+ID));f.complete("INTERACTIVE",f.attributes.get(HistoricalNoticeFlow.INVOCATION_ATTRIBUTE));return response;};assertSame(response,f.grant().process(f.request));assertEquals(1,f.stock.calls);assertFalse(f.attributes.containsKey(HistoricalNoticeFlow.INVOCATION_ATTRIBUTE));assertFalse(f.attributes.containsKey(HistoricalNoticeFlow.completedKey(ID)));}
    @Test void explicitNoninteractiveCompletionIsRequiredAndAccepted(){var f=new Fixture(false,HistoricalNoticeTest.REDIRECT);f.stock.operation=c->{f.complete("NON_INTERACTIVE",f.attributes.get(HistoricalNoticeFlow.INVOCATION_ATTRIBUTE));return Response.ok().build();};try(var response=f.grant().process(f.request)){assertEquals(200,response.getStatus());}var missing=new Fixture(false,HistoricalNoticeTest.REDIRECT);assertThrows(CorsErrorResponseException.class,()->missing.grant().process(missing.request));}
    @Test void staleInvocationWrongDecisionAndChangedJtiAreRejected(){for(int variant=0;variant<3;variant++){var f=new Fixture(true,HistoricalNoticeTest.REDIRECT);int selected=variant;f.stock.operation=c->{f.complete(selected==1?"NON_INTERACTIVE":"INTERACTIVE",selected==0?new Object():f.attributes.get(HistoricalNoticeFlow.INVOCATION_ATTRIBUTE));if(selected==2)f.completedToken.id("mutated-after-ack");return f.secretResponse();};assertThrows(CorsErrorResponseException.class,()->f.grant().process(f.request));assertTrue(f.bodyClosed);}}
    @Test void everyOriginalBindingFieldMustMatchThisRequestCompletion(){
        var f=new Fixture(true,HistoricalNoticeTest.REDIRECT);Object invocation=new Object();f.complete("INTERACTIVE",invocation);
        var completion=(HistoricalNoticeFlow.Completion)f.attributes.get(HistoricalNoticeFlow.completedKey(ID));
        var expected=new HistoricalNoticeGrant.Expected(ID,HistoricalNoticeTest.ISSUER,"subject","armoney-android","session",HistoricalNoticeTest.REDIRECT,"INTERACTIVE",true);
        assertTrue(HistoricalNoticeGrant.completed(expected,completion,invocation));
        var variants=List.of(
            new HistoricalNoticeGrant.Expected("other-code",expected.issuer(),expected.subject(),expected.client(),expected.session(),expected.redirect(),expected.decision(),true),
            new HistoricalNoticeGrant.Expected(expected.code(),"https://other.invalid",expected.subject(),expected.client(),expected.session(),expected.redirect(),expected.decision(),true),
            new HistoricalNoticeGrant.Expected(expected.code(),expected.issuer(),"other-subject",expected.client(),expected.session(),expected.redirect(),expected.decision(),true),
            new HistoricalNoticeGrant.Expected(expected.code(),expected.issuer(),expected.subject(),"other-client",expected.session(),expected.redirect(),expected.decision(),true),
            new HistoricalNoticeGrant.Expected(expected.code(),expected.issuer(),expected.subject(),expected.client(),"other-session",expected.redirect(),expected.decision(),true),
            new HistoricalNoticeGrant.Expected(expected.code(),expected.issuer(),expected.subject(),expected.client(),expected.session(),"other-redirect",expected.decision(),true));
        for(var changed:variants)assertFalse(HistoricalNoticeGrant.completed(changed,completion,invocation));
        f.completedToken.exp(completion.expires()+1);assertFalse(HistoricalNoticeGrant.completed(expected,completion,invocation));
    }
    @Test void missingCompanionOrMalformedCodeCannotQuietlyBecomeNoninteractive(){var missing=new Fixture(true,HistoricalNoticeTest.REDIRECT);missing.original.codes.remove(HistoricalNoticeFlow.CODE_PREFIX+ID);assertThrows(CorsErrorResponseException.class,()->missing.grant().process(missing.request));var malformed=new Fixture(true,HistoricalNoticeTest.REDIRECT);malformed.form.putSingle("code","not-a-code");assertThrows(CorsErrorResponseException.class,()->malformed.grant().process(malformed.request));assertEquals(1,malformed.stock.calls);}
    @Test void unselectedRedirectUsesServerCodeNotCallerRedirectAndStaysStock(){var f=new Fixture(false,"com.armoney.android:/oauth/other");f.form.putSingle("redirect_uri",HistoricalNoticeTest.REDIRECT);var response=Response.ok("stock-other").build();f.stock.operation=c->response;assertSame(response,f.grant().process(f.request));assertEquals(1,f.reads);assertEquals(0,f.writes);assertEquals(0,f.removals);}
    @Test void invalidGrantErrorRemainsStockAndAlwaysRunsValidation(){var f=new Fixture(true,HistoricalNoticeTest.REDIRECT);var stockError=new WebApplicationException(Response.status(400).entity("stock-invalid-grant").build());f.stock.operation=c->{throw stockError;};assertSame(stockError,assertThrows(WebApplicationException.class,()->f.grant().process(f.request)));assertEquals(1,f.stock.calls);}
    @Test void offGuardPerformsNoCodeCacheReads(){var f=new Fixture(true,HistoricalNoticeTest.REDIRECT);try(var response=new HistoricalNoticeGrant(f.stock,HistoricalNoticeConfiguration.off(),CodeIntentProviderConfiguration.from(Map.of())).process(f.request)){assertEquals(200,response.getStatus());}assertEquals(0,f.reads);assertEquals(0,f.writes);assertEquals(0,f.removals);}
}
