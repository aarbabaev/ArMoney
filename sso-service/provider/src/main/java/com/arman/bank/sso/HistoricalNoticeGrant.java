package com.arman.bank.sso;

import jakarta.ws.rs.core.*;
import org.keycloak.models.KeycloakSession;
import org.keycloak.events.EventType;
import org.keycloak.protocol.oidc.grants.*;
import org.keycloak.protocol.oidc.utils.*;
import org.keycloak.representations.AccessToken;
import org.keycloak.services.CorsErrorResponseException;
import org.keycloak.services.clientpolicy.ClientPolicyException;
import java.util.*;

/** Stock validation/consumption first; never return an uncovered selected code response. */
final class HistoricalNoticeGrant implements OAuth2GrantType {
    private final OAuth2GrantType stock;
    private final HistoricalNoticeConfiguration configuredNotice;
    private final CodeIntentProviderConfiguration configuredCode;
    HistoricalNoticeGrant(OAuth2GrantType stock){this(stock,null,null);}
    HistoricalNoticeGrant(OAuth2GrantType stock,HistoricalNoticeConfiguration notice,CodeIntentProviderConfiguration code){this.stock=Objects.requireNonNull(stock);configuredNotice=notice;configuredCode=code;}
    record Expected(String code,String issuer,String subject,String client,String session,String redirect,String decision,boolean valid){
        @Override public String toString(){return "HistoricalNoticeExpectation[redacted]";}
    }
    private static Expected invalid(){return new Expected(null,null,null,null,null,null,null,false);}
    static Expected peek(Context context,HistoricalNoticeConfiguration notice,CodeIntentProviderConfiguration managed){
        if(!notice.enabled||!"armoney".equals(context.getRealm().getName())||!notice.client(notice.issuer,context.getClient().getClientId()))return null;
        // Read only server-owned code and companion entries. No pop, put, session
        // lookup, parsed bearer or caller redirect participates in authority.
        try{
            String raw=context.getFormParams().getFirst("code");HistoricalNoticeCrypto.require(raw!=null&&raw.length()<=1024);String[] pieces=raw.split("\\.",-1);HistoricalNoticeCrypto.require(pieces.length==3);String id=HistoricalNoticeCrypto.uuid(pieces[0]).toString();
            var stored=context.getSession().singleUseObjects().get(OAuth2CodeParser.CACHE_KEY_PREFIX+id);HistoricalNoticeCrypto.require(stored!=null);var code=OAuth2Code.deserializeCode(new HashMap<>(stored));HistoricalNoticeCrypto.require(id.equals(code.getId())&&context.getClient().getId().equals(code.getClientUUID()));
            if(!notice.selected(notice.issuer,context.getClient().getClientId(),code.getRedirectUriParam()))return null;
            if(managed.enabled())HistoricalNoticeCrypto.require(managed.purpose(notice.issuer,context.getClient().getClientId(),code.getRedirectUriParam())==CodeIntentProviderConfiguration.Purpose.LEGACY_STOCK);
            var original=context.getSession().singleUseObjects().get(HistoricalNoticeFlow.CODE_PREFIX+id);HistoricalNoticeCrypto.require(original!=null);var decision=Map.copyOf(original);
            HistoricalNoticeCrypto.require(decision.keySet().equals(Set.of("version","issuer","subject","code","session","client","redirect","challenge","method","expires","kind","locator"))&&decision.get("version").equals("1")&&decision.get("issuer").equals(notice.issuer)&&decision.get("code").equals(id)&&decision.get("session").equals(code.getUserSessionId())&&decision.get("client").equals(context.getClient().getClientId())&&decision.get("redirect").equals(code.getRedirectUriParam())&&decision.get("challenge").equals(code.getCodeChallenge())&&decision.get("method").equals(code.getCodeChallengeMethod())&&decision.get("expires").equals(Long.toString(code.getExpiration())));
            String kind=decision.get("kind"),subject=HistoricalNoticeCrypto.text(decision.get("subject"),255);
            if(kind.equals("INTERACTIVE")){var snapshot=notice.crypto.open(Base64.getDecoder().decode(decision.get("locator")));var b=snapshot.binding();HistoricalNoticeCrypto.require(b.issuer().equals(notice.issuer)&&b.subject().equals(subject)&&b.client().equals(context.getClient().getClientId())&&b.session().equals(code.getUserSessionId())&&b.redirect().equals(code.getRedirectUriParam()));}
            else HistoricalNoticeCrypto.require(kind.equals("NON_INTERACTIVE")&&decision.get("locator").isEmpty());
            return new Expected(id,notice.issuer,subject,context.getClient().getClientId(),code.getUserSessionId(),code.getRedirectUriParam(),kind,true);
        }catch(RuntimeException malformed){return invalid();}
    }
    static boolean completed(Expected expected,Object value,Object invocation){
        if(expected==null)return true;
        if(!expected.valid()||!(value instanceof HistoricalNoticeFlow.Completion actual))return false;
        return actual.invocation()==invocation&&actual.tokenMatches()&&actual.code().equals(expected.code())&&actual.issuer().equals(expected.issuer())&&actual.subject().equals(expected.subject())&&actual.client().equals(expected.client())&&actual.session().equals(expected.session())&&actual.redirect().equals(expected.redirect())&&actual.decision().equals(expected.decision());
    }
    @Override public Response process(Context context){
        var session=context.getSession();HistoricalNoticeConfiguration notice=configuredNotice;CodeIntentProviderConfiguration managed=configuredCode;
        if(notice==null){var owner=CodeIntentLoginProtocolFactory.owner(session);notice=owner.notice();managed=owner.configuration();}
        if(!notice.enabled)return stock.process(context);
        Expected expected=peek(context,notice,managed);Object invocation=new Object();
        session.setAttribute(HistoricalNoticeFlow.INVOCATION_ATTRIBUTE,invocation);
        try{
            Response response=stock.process(context); // All stock validation and consumption, exactly once.
            if(response!=null&&response.getStatusInfo().getFamily()==Response.Status.Family.SUCCESSFUL&&!completed(expected,expected!=null&&expected.code()!=null?session.getAttribute(HistoricalNoticeFlow.completedKey(expected.code())):null,invocation)){
                discard(response);
                // Stock token endpoint already installs no-store/no-cache headers.
                // Reuse its CORS-aware error plumbing; never copy response entities or headers.
                throw new CorsErrorResponseException(context.getCors(),"temporarily_unavailable","Code confirmation unavailable",Response.Status.SERVICE_UNAVAILABLE){
                    @Override public Response getResponse(){return Response.fromResponse(super.getResponse()).header("Cache-Control","no-store").header("Pragma","no-cache").build();}
                };
            }
            return response;
        }finally{
            session.removeAttribute(HistoricalNoticeFlow.INVOCATION_ATTRIBUTE);
            if(expected!=null&&expected.code()!=null)session.removeAttribute(HistoricalNoticeFlow.completedKey(expected.code()));
        }
    }
    private static void discard(Response response){
        // RESTEasy outbound responses do not necessarily close their entity stream.
        // Close resources without reading, serializing or logging any entity bytes.
        try{Object entity=response.getEntity();if(entity instanceof java.io.Closeable body)body.close();}
        catch(Exception ignored){ /* Cleanup failure must not expose discarded material. */ }
        finally{try{response.close();}catch(RuntimeException ignored){ /* Fixed 503 still wins. */ }}
    }
    @Override public EventType getEventType(){return stock.getEventType();}
    @Override public Set<String> getSupportedMultivaluedRequestParameters(){return stock.getSupportedMultivaluedRequestParameters();}
    @Override public Set<String> getTokenParameterNames(){return stock.getTokenParameterNames();}
    @Override public void preProcess(KeycloakSession session,MultivaluedMap<String,String> form)throws ClientPolicyException{stock.preProcess(session,form);}
    @Override public boolean isTokenAllowed(KeycloakSession session,AccessToken token){return stock.isTokenAllowed(session,token);}
    @Override public void close(){stock.close();}
}
