package com.arman.bank.sso;

import org.junit.jupiter.api.Test;
import org.keycloak.models.*;
import org.keycloak.protocol.oidc.utils.*;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.urls.*;
import jakarta.ws.rs.core.*;
import jakarta.ws.rs.WebApplicationException;
import java.net.URI;
import java.time.Clock;
import static org.junit.jupiter.api.Assertions.*;

/** R37SCOPE02: same-client unselected redirects retain stock form_post behavior. */
class HistoricalNoticeScopeTest {
    Response redirect(String original,boolean notice){
        var owner=new CodeIntentLoginProtocolFactory(CodeIntentProviderConfiguration.from(java.util.Map.of()),null,notice?HistoricalNoticeTest.config():HistoricalNoticeConfiguration.off());
        var client=HistoricalNoticeFlowTest.model(ClientModel.class,(m,a)->m.equals("getClientId")?"armoney-android":null);
        var auth=HistoricalNoticeFlowTest.model(AuthenticationSessionModel.class,(m,a)->switch(m){case "getClient"->client;case "getClientNote"->a[0].equals("redirect_uri")?original:a[0].equals("response_type")?"code":a[0].equals("response_mode")?"form_post":null;default->throw new AssertionError(m);});
        var uriDelegate=HistoricalNoticeFlowTest.model(UriInfo.class,(m,a)->URI.create("https://fixture.local/sso/"));
        var hostname=HistoricalNoticeFlowTest.model(HostnameProvider.class,(m,a)->URI.create("https://fixture.local/sso/"));
        var uri=new KeycloakUriInfo(HistoricalNoticeFlowTest.model(KeycloakSession.class,(m,a)->hostname),UrlType.FRONTEND,uriDelegate);
        var realm=HistoricalNoticeFlowTest.model(RealmModel.class,(m,a)->m.equals("getName")?"armoney":null);
        var protocol=new CodeIntentLoginProtocol(null,owner,Clock.fixed(HistoricalNoticeTest.NOW,java.time.ZoneOffset.UTC));protocol.setRealm(realm).setUriInfo(uri);
        return protocol.buildRedirectUri(new OIDCRedirectUriBuilder(null){public OIDCRedirectUriBuilder addParam(String k,String v){throw new AssertionError();}public Response build(){return Response.ok("stock-form-post-sentinel").build();}},auth,null,null);
    }
    @Test void unselectedSameClientRedirectDelegatesStockFormPost(){try(var response=redirect("com.armoney.android:/oauth/other",true)){assertEquals(200,response.getStatus());assertEquals("stock-form-post-sentinel",response.getEntity());}}
    @Test void selectedRedirectStillRequiresStrictQueryCode(){var rejected=assertThrows(WebApplicationException.class,()->redirect(HistoricalNoticeTest.REDIRECT,true));assertEquals(503,rejected.getResponse().getStatus());}
    @Test void disabledNoticesPreserveStockSelectedRedirectBehavior(){try(var response=redirect(HistoricalNoticeTest.REDIRECT,false)){assertEquals(200,response.getStatus());}}
}
