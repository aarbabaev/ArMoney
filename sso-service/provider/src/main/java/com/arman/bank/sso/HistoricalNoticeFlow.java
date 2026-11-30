package com.arman.bank.sso;

import org.keycloak.models.*;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.protocol.oidc.utils.OAuth2Code;
import org.keycloak.services.clientpolicy.ClientPolicyManager;
import org.keycloak.util.JsonSerialization;
import com.fasterxml.jackson.databind.JsonNode;
import java.time.*;
import java.util.*;

/** Temporary original-code association only; Auth owns all post-response durability. */
final class HistoricalNoticeFlow {
    static final String SNAPSHOT_NOTE="armoney.historical-notice.snapshot";
    static final String INVOCATION_ATTRIBUTE="armoney.historical-notice.grant-invocation";
    static String completedKey(String code){return "armoney.historical-notice.completed."+code;}
    record Completion(Object invocation,org.keycloak.representations.AccessToken token,String code,String issuer,String subject,String client,String session,String redirect,String decision,String jti,long issued,long expires){
        Completion{HistoricalNoticeCrypto.require(invocation!=null&&token!=null&&Set.of("INTERACTIVE","NON_INTERACTIVE").contains(decision)&&expires>issued);HistoricalNoticeCrypto.text(jti,255);}
        boolean tokenMatches(){return jti.equals(token.getId())&&token.getIat()!=null&&issued==token.getIat()&&token.getExp()!=null&&expires==token.getExp()&&issuer.equals(token.getIssuer())&&subject.equals(token.getSubject())&&client.equals(token.getIssuedFor())&&session.equals(token.getSessionId());}
        @Override public String toString(){return "HistoricalNoticeCompletion[redacted]";}
    }
    static final String CODE_PREFIX="armoney.historical-notice.code.";
    static void profile(KeycloakSession session){
        try{
            HistoricalNoticeCrypto.require(org.keycloak.common.Profile.isFeatureEnabled(org.keycloak.common.Profile.Feature.CLIENT_POLICIES));
            HistoricalNoticeCrypto.require(session.getKeycloakSessionFactory().getProviderFactory(org.keycloak.protocol.oidc.grants.OAuth2GrantType.class,"authorization_code") instanceof HistoricalNoticeGrantFactory);
            HistoricalNoticeCrypto.require(session.getKeycloakSessionFactory().getProviderFactory(org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProvider.class,CodeIntentTokenPolicy.ID) instanceof CodeIntentTokenPolicyFactory);
            var manager=session.clientPolicy();HistoricalNoticeCrypto.require(manager!=null);
            JsonNode profiles=JsonSerialization.mapper.valueToTree(manager.getClientProfiles(session.getContext().getRealm(),false));
            JsonNode policies=JsonSerialization.mapper.valueToTree(manager.getClientPolicies(session.getContext().getRealm(),false));
            profileTrees(profiles,policies);
        }catch(Exception invalid){throw HistoricalNoticeCrypto.invalid();}
    }
    static void profileTrees(JsonNode profiles,JsonNode policies){
            boolean attached=false,executor=false;
            for(JsonNode p:profiles.path("profiles"))if(p.path("name").asText().equals("armoney-historical-notice")){
                var ex=p.path("executors");HistoricalNoticeCrypto.require(ex.isArray()&&ex.size()==1);executor=ex.get(0).path("executor").asText().equals(CodeIntentTokenPolicy.ID);
            }
            for(JsonNode p:policies.path("policies"))if(p.path("name").asText().equals("armoney-historical-notice")){
                var conditions=p.path("conditions");var names=p.path("profiles");HistoricalNoticeCrypto.require(p.path("enabled").asBoolean()&&names.isArray()&&names.size()==1&&names.get(0).asText().equals("armoney-historical-notice")&&conditions.isArray()&&conditions.size()==1);
                var condition=conditions.get(0);HistoricalNoticeCrypto.require(condition.path("condition").asText().equals("client-access-type")&&!condition.path("configuration").path("is-negative-logic").asBoolean());var type=condition.path("configuration").path("type");attached=type.isArray()&&type.size()==1&&type.get(0).asText().equals("public");
            }
            HistoricalNoticeCrypto.require(attached&&executor);
    }
    static void stage(KeycloakSession session,AuthenticationSessionModel auth,UserSessionModel user,OAuth2Code code,HistoricalNoticeConfiguration config,Instant now){
        profile(session);stageChecked(session,auth,user,code,config,now);
    }
    static void stageChecked(KeycloakSession session,AuthenticationSessionModel auth,UserSessionModel user,OAuth2Code code,HistoricalNoticeConfiguration config,Instant now){
        HistoricalNoticeCrypto.require(config.selected(config.issuer,auth.getClient().getClientId(),code.getRedirectUriParam()));
        long lifetime=code.getExpiration()-now.getEpochSecond();HistoricalNoticeCrypto.require(lifetime>0&&lifetime<=600);
        var context=new HashMap<String,String>();context.put("version","1");context.put("issuer",config.issuer);context.put("subject",user.getUser().getId());context.put("code",code.getId());context.put("session",user.getId());context.put("client",auth.getClient().getClientId());context.put("redirect",code.getRedirectUriParam());context.put("challenge",code.getCodeChallenge());context.put("method",code.getCodeChallengeMethod());context.put("expires",Long.toString(code.getExpiration()));
        String event=auth.getAuthNote(PasswordProofFactory.NOTE),time=auth.getAuthNote(PasswordProofFactory.TIME_NOTE);
        if(event==null&&time==null){context.put("kind","NON_INTERACTIVE");context.put("locator","");}
        else{
            HistoricalNoticeCrypto.require(event!=null&&time!=null);var binding=new HistoricalNoticeCrypto.Binding(config.issuer,user.getUser().getId(),auth.getClient().getClientId(),user.getId(),code.getRedirectUriParam(),HistoricalNoticeCrypto.uuid(event),HistoricalNoticeCrypto.instant(time));
            HistoricalNoticeCrypto.require(!binding.authenticated().isAfter(now.plusSeconds(5))&&!now.isAfter(binding.authenticated().plusSeconds(605)));
            String frozen=auth.getAuthNote(SNAPSHOT_NOTE);HistoricalNoticeCrypto.Snapshot snapshot;
            if(frozen!=null){HistoricalNoticeCrypto.require(frozen.length()<=5464);snapshot=config.crypto.open(Base64.getDecoder().decode(frozen));HistoricalNoticeCrypto.require(snapshot.binding().equals(binding));}
            else{var person=user.getUser();String email=person.getEmail();boolean canonical=email!=null&&EnrollmentObservation.canonicalEmail(email);boolean eligible=realmEnabled(user)&&auth.getClient().isEnabled()&&person.isEnabled()&&canonical&&person.isEmailVerified();snapshot=config.crypto.snapshot(binding,eligible,canonical?email:"");frozen=Base64.getEncoder().encodeToString(snapshot.locator());auth.setAuthNote(SNAPSHOT_NOTE,frozen);}
            context.put("kind","INTERACTIVE");context.put("locator",frozen);
        }
        String cacheKey=CODE_PREFIX+code.getId();var previous=session.singleUseObjects().get(cacheKey);HistoricalNoticeCrypto.require(previous==null||previous.equals(context));if(previous==null)session.singleUseObjects().put(cacheKey,lifetime,context);
    }
    private static boolean realmEnabled(UserSessionModel user){return user.getRealm().isEnabled();}
    static HistoricalNoticeCrypto.Snapshot consume(KeycloakSession session,UserSessionModel user,ClientModel client,OAuth2Code code,HistoricalNoticeConfiguration config,Instant now){
        profile(session);return consumeChecked(session,user,client,code,config,now);
    }
    static HistoricalNoticeCrypto.Snapshot consumeChecked(KeycloakSession session,UserSessionModel user,ClientModel client,OAuth2Code code,HistoricalNoticeConfiguration config,Instant now){
        var staged=session.singleUseObjects().remove(CODE_PREFIX+code.getId());HistoricalNoticeCrypto.require(staged!=null&&staged.keySet().equals(Set.of("version","issuer","subject","code","session","client","redirect","challenge","method","expires","kind","locator"))&&staged.get("version").equals("1")&&staged.get("issuer").equals(config.issuer)&&staged.get("subject").equals(user.getUser().getId())&&staged.get("code").equals(code.getId())&&staged.get("session").equals(user.getId())&&staged.get("client").equals(client.getClientId())&&staged.get("redirect").equals(code.getRedirectUriParam())&&staged.get("challenge").equals(code.getCodeChallenge())&&staged.get("method").equals(code.getCodeChallengeMethod())&&staged.get("expires").equals(Long.toString(code.getExpiration()))&&now.getEpochSecond()<code.getExpiration());
        if(staged.get("kind").equals("NON_INTERACTIVE")){HistoricalNoticeCrypto.require(staged.get("locator").isEmpty());return null;}
        HistoricalNoticeCrypto.require(staged.get("kind").equals("INTERACTIVE"));var snapshot=config.crypto.open(Base64.getDecoder().decode(staged.get("locator")));var b=snapshot.binding();HistoricalNoticeCrypto.require(b.issuer().equals(config.issuer)&&b.subject().equals(user.getUser().getId())&&b.client().equals(client.getClientId())&&b.session().equals(user.getId())&&b.redirect().equals(code.getRedirectUriParam())&&!b.authenticated().isAfter(now.plusSeconds(5))&&!now.isAfter(b.authenticated().plusSeconds(605)));return snapshot;
    }
}
