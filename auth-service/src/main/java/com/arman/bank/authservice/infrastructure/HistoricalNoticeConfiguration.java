package com.arman.bank.authservice.infrastructure;

import com.arman.bank.authservice.application.HistoricalNoticeCandidate;
import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.core.JsonParser;
import java.net.URI;
import java.security.MessageDigest;
import java.util.*;

/** Independent notice-only configuration. OFF never selects the managed banking graph. */
public final class HistoricalNoticeConfiguration {
    public record Source(String issuer,String client,String redirect){}
    public final boolean enabled;
    public final String status;
    final String candidateKey,contactKey;
    final ManagedBankingKeys keys;
    final AuthOutboundSettings outbound;
    final URI provider;
    final Set<Source> sources;
    final LoginNotificationConfiguration delivery;
    public HistoricalNoticeConfiguration(Map<String,String> env){
        String flag=env.getOrDefault("AUTH_HISTORICAL_LOGIN_NOTIFICATIONS_ENABLED","false");
        if(!Set.of("true","false").contains(flag))throw invalid();
        if(flag.equals("false")){enabled=false;status="DISABLED";candidateKey=contactKey=null;keys=null;outbound=null;provider=null;sources=Set.of();delivery=null;return;}
        candidateKey=credential(env.get("SSO_TO_AUTH_NOTICE_CANDIDATE_KEY"));contactKey=credential(env.get("AUTH_TO_SSO_NOTICE_CONTACT_KEY"));
        if(same(candidateKey,contactKey))throw invalid();
        Map<String,String> ring=new LinkedHashMap<>();
        boolean ringAvailable=env.containsKey("AUTH_HISTORICAL_NOTICE_CURRENT_KEY_ID")&&env.containsKey("AUTH_HISTORICAL_NOTICE_CURRENT_KEY");
        if(ringAvailable)ring.put(required(env,"AUTH_HISTORICAL_NOTICE_CURRENT_KEY_ID"),required(env,"AUTH_HISTORICAL_NOTICE_CURRENT_KEY"));
        String previousId=env.get("AUTH_HISTORICAL_NOTICE_PREVIOUS_KEY_ID"),previous=env.get("AUTH_HISTORICAL_NOTICE_PREVIOUS_KEY");
        if((previousId==null)!=(previous==null))throw invalid();
        if(previousId!=null&&ring.putIfAbsent(previousId,previous)!=null)throw invalid();
        for(String secret:List.of(candidateKey,contactKey))for(var entry:env.entrySet())
            if(!Set.of("SSO_TO_AUTH_NOTICE_CANDIDATE_KEY","AUTH_TO_SSO_NOTICE_CONTACT_KEY").contains(entry.getKey())
                    &&isSecret(entry.getKey())&&same(secret,entry.getValue()))throw invalid();
        for(String secret:ring.values())for(var entry:env.entrySet())
            if(!Set.of("AUTH_HISTORICAL_NOTICE_CURRENT_KEY","AUTH_HISTORICAL_NOTICE_PREVIOUS_KEY").contains(entry.getKey())
                    &&isSecret(entry.getKey())&&same(secret,entry.getValue()))throw invalid();
        keys=ringAvailable?new ManagedBankingKeys(required(env,"AUTH_HISTORICAL_NOTICE_CURRENT_KEY_ID"),ring):null;
        outbound=AuthOutboundSettings.from(env);if(!outbound.selected()||!outbound.transport.enabled())throw invalid();
        try{provider=URI.create(required(env,"SSO_INTROSPECTION_URL")).resolve("/");outbound.sso(provider);}catch(RuntimeException failure){throw invalid();}
        sources=parseSources(required(env,"AUTH_HISTORICAL_NOTICE_SOURCES"));
        String issuer=required(env,"SSO_ISSUER");if(sources.stream().anyMatch(source->!source.issuer().equals(issuer)))throw invalid();
        var scopes=new CodeIntentPairScopes(env.getOrDefault("ARMONEY_SSO_MANAGED_PAIRS","[]"),env.getOrDefault("ARMONEY_SSO_LEGACY_PAIRS","[]"));
        for(Source source:sources)if(scopes.managed().stream().anyMatch(pair->pair.issuer().equals(source.issuer())&&pair.clientId().equals(source.client())))throw invalid();
        delivery=LoginNotificationConfiguration.historical(env);enabled=true;status=ringAvailable?"ENABLED":"PENDING_ENCRYPTION";
    }
    public boolean allows(HistoricalNoticeCandidate candidate){return sources.contains(new Source(candidate.issuer(),candidate.client(),candidate.redirect()));}
    private static Set<Source> parseSources(String text){
        try{
            if(text.length()>12288)throw invalid();
            var json=new ObjectMapper().enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION).enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).readTree(text);
            if(!json.isArray()||json.isEmpty()||json.size()>16)throw invalid();
            var result=new HashSet<Source>();
            for(var entry:json){
                if(!entry.isObject()||entry.size()!=3||!entry.has("issuer")||!entry.has("client_id")||!entry.has("redirect_uri"))throw invalid();
                for(String name:List.of("issuer","client_id","redirect_uri"))if(!entry.get(name).isTextual())throw invalid();
                String issuer=entry.get("issuer").textValue(),client=entry.get("client_id").textValue(),redirect=entry.get("redirect_uri").textValue();
                HistoricalNoticeCandidate.text(issuer,512);HistoricalNoticeCandidate.text(client,128);HistoricalNoticeCandidate.text(redirect,2048);
                var origin=URI.create(issuer);var target=URI.create(redirect);
                if(!"https".equals(origin.getScheme())||origin.getHost()==null||origin.getUserInfo()!=null||origin.getRawQuery()!=null||origin.getRawFragment()!=null||issuer.endsWith("/")
                    ||!Set.of("armoney-ios","armoney-android","armoney-web").contains(client)||target.getScheme()==null||target.getRawFragment()!=null||target.getUserInfo()!=null
                    ||!target.toASCIIString().equals(redirect)||!target.normalize().equals(target)||target.getRawQuery()!=null||redirect.contains("*")||redirect.contains("%")
                    ||redirect.contains("/migration/")||!result.add(new Source(issuer,client,redirect)))throw invalid();
                if(client.equals("armoney-android")&&!redirect.equals("com.armoney.android:/oauth/callback")
                    ||client.equals("armoney-ios")&&!redirect.equals("com.armoney.ios:/oauth/callback")
                    ||client.equals("armoney-web")&&(!"https".equals(target.getScheme())||target.getHost()==null||!"/oauth/callback".equals(target.getRawPath())))throw invalid();
            }
            return Set.copyOf(result);
        }catch(Exception failure){throw invalid();}
    }
    private static boolean isSecret(String name){return name.contains("KEY")&&!name.endsWith("_KEY_ID")||name.contains("PASSWORD")||name.contains("SECRET")||name.endsWith("_TOKEN");}
    private static boolean same(String a,String b){if(a==null||b==null)return false;for(byte[] first:aliases(a))for(byte[] second:aliases(b))if(MessageDigest.isEqual(first,second))return true;return false;}
    private static List<byte[]> aliases(String value){var result=new ArrayList<byte[]>();result.add(value.getBytes(java.nio.charset.StandardCharsets.UTF_8));try{result.add(Base64.getDecoder().decode(value));}catch(RuntimeException ignored){}if(value.matches("[0-9A-Fa-f]{64}"))result.add(HexFormat.of().parseHex(value));return result;}
    private static String required(Map<String,String> env,String name){String value=env.get(name);if(value==null||value.isBlank())throw invalid();return value;}
    private static String credential(String value){if(value==null||!value.matches("[!-~]{32,512}"))throw invalid();return value;}
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("Historical notice configuration rejected");}
    @Override public String toString(){return "HistoricalNoticeConfiguration["+status+"]";}
}
