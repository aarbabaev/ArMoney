package com.arman.bank.sso;

import org.keycloak.models.KeycloakSession;
import org.keycloak.services.Urls;
import org.keycloak.services.clientpolicy.*;
import org.keycloak.services.clientpolicy.context.TokenResponseContext;
import org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProvider;
import org.keycloak.representations.idm.ClientPolicyExecutorConfigurationRepresentation;
import java.time.*;

/** Validated original-code callback for native proofs and independent notice candidates. */
final class CodeIntentTokenPolicy implements ClientPolicyExecutorProvider<ClientPolicyExecutorConfigurationRepresentation> {
    static final String ID="armoney-code-intent-confirmation";
    private final KeycloakSession session;
    private final Clock clock;
    CodeIntentTokenPolicy(KeycloakSession session,Clock clock){this.session=session;this.clock=clock;}
    @Override public String getProviderId(){return ID;}
    @Override public void executeOnEvent(ClientPolicyContext event)throws ClientPolicyException{
        if(!(event instanceof TokenResponseContext response))return; // Never mint on refresh, exchange or direct grants.
        try(InvocationDeadline deadline=InvocationDeadline.start()){
            var context=session.getContext();var owner=CodeIntentLoginProtocolFactory.owner(session);var config=owner.configuration();
            String issuer=Urls.realmIssuer(context.getUri().getBaseUri(),context.getRealm().getName());
            var notice=owner.notice();
            if(!config.purposeClient(issuer,context.getClient().getClientId())&&!notice.client(issuer,context.getClient().getClientId()))return;
            var builder=response.getAccessTokenResponseBuilder();
            var parsed=response.getParseResult();
            if(parsed==null||parsed.isIllegalCode()||parsed.isExpiredCode()||parsed.getCodeData()==null)throw new IllegalStateException();
            var data=parsed.getCodeData();var client=response.getClientSession();var user=client.getUserSession();
            if(!data.getUserSessionId().equals(user.getId())||!data.getClientUUID().equals(client.getClient().getId())
                    ||!client.getClient().getId().equals(context.getClient().getId()))throw new IllegalStateException();
            boolean noticeSelected=notice.selected(issuer,client.getClient().getClientId(),data.getRedirectUriParam());
            if(!config.purposeClient(issuer,client.getClient().getClientId())&&!noticeSelected)return;
            ProofClaims.clear(builder.getAccessToken().getOtherClaims());
            if(builder.getRefreshToken()!=null)ProofClaims.clear(builder.getRefreshToken().getOtherClaims());
            if(builder.getIdToken()!=null)ProofClaims.clear(builder.getIdToken().getOtherClaims());
            CodeIntentLoginProtocol.requirePublicCode(client.getClient(),data.getCodeChallenge(),data.getCodeChallengeMethod());
            if(noticeSelected){
                if(config.enabled()&&config.purpose(issuer,client.getClient().getClientId(),data.getRedirectUriParam())!=CodeIntentProviderConfiguration.Purpose.LEGACY_STOCK)throw new IllegalStateException();
                var original=builder.getAccessToken();HistoricalNoticeCrypto.require(original!=null&&original.getIat()!=null&&original.getExp()!=null);
                Object invocation=session.getAttribute(HistoricalNoticeFlow.INVOCATION_ATTRIBUTE);HistoricalNoticeCrypto.require(invocation!=null);
                String completedKey=HistoricalNoticeFlow.completedKey(data.getId());Object completed=session.getAttribute(completedKey);
                if(completed instanceof HistoricalNoticeFlow.Completion prior){
                    var repeated=new HistoricalNoticeFlow.Completion(invocation,original,data.getId(),issuer,user.getUser().getId(),client.getClient().getClientId(),user.getId(),data.getRedirectUriParam(),prior.decision(),original.getId(),original.getIat(),original.getExp());HistoricalNoticeCrypto.require(prior.equals(repeated));deadline.requireOpen();return;
                }
                HistoricalNoticeCrypto.require(completed==null);
                var snapshot=HistoricalNoticeFlow.consume(session,user,client.getClient(),data,notice,Instant.ofEpochSecond(clock.instant().getEpochSecond()));
                if(snapshot!=null){var token=builder.getAccessToken();HistoricalNoticeCrypto.require(token!=null&&token.getIat()!=null&&token.getExp()!=null&&issuer.equals(token.getIssuer())&&user.getUser().getId().equals(token.getSubject())&&client.getClient().getClientId().equals(token.getIssuedFor())&&user.getId().equals(token.getSessionId()));owner.noticeClient().register(snapshot,token.getId(),token.getIat(),token.getExp(),deadline);}
                deadline.requireOpen();session.setAttribute(completedKey,new HistoricalNoticeFlow.Completion(invocation,original,data.getId(),issuer,user.getUser().getId(),client.getClient().getClientId(),user.getId(),data.getRedirectUriParam(),snapshot==null?"NON_INTERACTIVE":"INTERACTIVE",original.getId(),original.getIat(),original.getExp()));return;
            }
            if(!config.enabled()){deadline.requireOpen();return;}
            // Consumed code data retains the original redirect; present client-session notes have no authority.
            var purpose=config.purpose(issuer,client.getClient().getClientId(),data.getRedirectUriParam());
            if(purpose!=CodeIntentProviderConfiguration.Purpose.BANK_NATIVE){deadline.requireOpen();return;}
            TokenLifetime.configured(user.getRealm(),client.getClient());TokenLifetime.actual(builder.getAccessToken(),clock.instant());
            var binding=new LoginProof.Binding(issuer,user.getUser().getId(),client.getClient().getClientId(),user.getId());
            var resources=owner.resources();var proof=resources.client().lookupAndConfirm(resources.keys(),binding,data.getId(),Instant.ofEpochSecond(data.getExpiration()),deadline);
            deadline.requireOpen();ProofClaims.put(builder.getAccessToken().getOtherClaims(),proof);
        }catch(Exception rejected){throw new ClientPolicyException("temporarily_unavailable","Code confirmation unavailable",jakarta.ws.rs.core.Response.Status.SERVICE_UNAVAILABLE);}
    }
}
