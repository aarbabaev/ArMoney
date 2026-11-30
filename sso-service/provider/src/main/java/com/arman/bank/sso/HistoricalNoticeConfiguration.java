package com.arman.bank.sso;

import java.net.URI;
import java.security.MessageDigest;
import java.util.*;
import com.fasterxml.jackson.databind.JsonNode;

/** Independent notice flag and exact legacy stock sources. OFF consumes no keys. */
final class HistoricalNoticeConfiguration {
    static final String FLAG="ARMONEY_HISTORICAL_LOGIN_NOTICE_ENABLED",SOURCES="ARMONEY_HISTORICAL_NOTICE_SOURCES";
    record Source(String issuer,String client,String redirect){@Override public String toString(){return "HistoricalNoticeSource[redacted]";}}
    final boolean enabled;final String issuer,candidateKey,contactKey,target;
    final Set<Source> sources;final HistoricalNoticeCrypto crypto;
    private HistoricalNoticeConfiguration(){enabled=false;issuer=candidateKey=contactKey=target=null;sources=Set.of();crypto=null;}
    private HistoricalNoticeConfiguration(String issuer,String candidate,String contact,String target,Set<Source> sources,HistoricalNoticeCrypto crypto){enabled=true;this.issuer=issuer;candidateKey=candidate;contactKey=contact;this.target=target;this.sources=Set.copyOf(sources);this.crypto=crypto;}
    static HistoricalNoticeConfiguration off(){return new HistoricalNoticeConfiguration();}
    static HistoricalNoticeConfiguration from(Map<String,String> env){
        String flag=env.getOrDefault(FLAG,"false");HistoricalNoticeCrypto.require(Set.of("true","false").contains(flag));if(flag.equals("false"))return off();
        String issuer=HistoricalNoticeCrypto.text(env.get("SSO_ISSUER"),512);URI uri=URI.create(issuer);HistoricalNoticeCrypto.require("https".equals(uri.getScheme())&&uri.getHost()!=null&&uri.getUserInfo()==null&&uri.getQuery()==null&&uri.getFragment()==null&&uri.getPath().equals("/sso/realms/armoney"));
        String candidate=credential(env.get("SSO_TO_AUTH_NOTICE_CANDIDATE_KEY")),contact=credential(env.get("AUTH_TO_SSO_NOTICE_CONTACT_KEY"));HistoricalNoticeCrypto.require(!candidate.equals(contact));
        String target=env.get("AUTH_PRIMARY_GRPC_TARGET");com.arman.bank.runtime.rpc.RpcEndpoint.parse(target);
        HistoricalNoticeCrypto.require("grpc".equals(env.get("INTERNAL_RPC_TRANSPORT"))&&"true".equals(env.get("INTERNAL_GRPC_ENABLED")));
        HistoricalNoticeCrypto.require(!env.containsKey("ARMONEY_SSO_RPC_ISSUER")||issuer.equals(env.get("ARMONEY_SSO_RPC_ISSUER")));
        var masters=new LinkedHashMap<String,byte[]>();String current=add(masters,env,"CURRENT");
        boolean previous=env.containsKey("ARMONEY_NOTICE_CONTACT_PREVIOUS_KEY_ID")||env.containsKey("ARMONEY_NOTICE_CONTACT_PREVIOUS_KEY");if(previous)add(masters,env,"PREVIOUS");
        for(var entry:env.entrySet())if(!Set.of("SSO_TO_AUTH_NOTICE_CANDIDATE_KEY","AUTH_TO_SSO_NOTICE_CONTACT_KEY").contains(entry.getKey())&&(entry.getKey().endsWith("KEY")||entry.getKey().endsWith("PASSWORD"))){HistoricalNoticeCrypto.require(!candidate.equals(entry.getValue())&&!contact.equals(entry.getValue()));}
        for(var entry:env.entrySet())if(!entry.getKey().startsWith("ARMONEY_NOTICE_CONTACT_")&&entry.getValue()!=null){for(byte[] master:masters.values())HistoricalNoticeCrypto.require(!entry.getValue().contains(Base64.getEncoder().encodeToString(master)));}
        JsonNode array=json(HistoricalNoticeCrypto.text(env.get(SOURCES),16384).getBytes(java.nio.charset.StandardCharsets.UTF_8));HistoricalNoticeCrypto.require(array.isArray()&&array.size()>0&&array.size()<=16);var sources=new HashSet<Source>();
        for(JsonNode item:array){var names=new HashSet<String>();item.fieldNames().forEachRemaining(names::add);HistoricalNoticeCrypto.require(item.isObject()&&names.equals(Set.of("issuer","client_id","redirect_uri","purpose"))&&item.path("purpose").asText().equals("LEGACY_STOCK"));String i=field(item,"issuer",512),client=field(item,"client_id",128),redirect=field(item,"redirect_uri",2048);URI callback=URI.create(redirect);HistoricalNoticeCrypto.require(i.equals(issuer)&&Set.of("armoney-ios","armoney-android","armoney-web").contains(client)&&callback.getRawQuery()==null&&callback.getRawFragment()==null&&callback.getUserInfo()==null&&redirect.indexOf('*')<0&&redirect.indexOf('%')<0);
            HistoricalNoticeCrypto.require(client.equals("armoney-ios")?redirect.equals("com.armoney.ios:/oauth/callback"):client.equals("armoney-android")?redirect.equals("com.armoney.android:/oauth/callback"):"https".equals(callback.getScheme())&&callback.getHost()!=null&&callback.getPath().equals("/oauth/callback"));HistoricalNoticeCrypto.require(sources.add(new Source(i,client,redirect)));}
        return new HistoricalNoticeConfiguration(issuer,candidate,contact,target,sources,new HistoricalNoticeCrypto(current,masters));
    }
    private static JsonNode json(byte[] data){try{return Bridge.strictJson(data);}catch(java.io.IOException invalid){throw HistoricalNoticeCrypto.invalid();}}
    private static String add(Map<String,byte[]> keys,Map<String,String> env,String position){String id=env.get("ARMONEY_NOTICE_CONTACT_"+position+"_KEY_ID"),raw=env.get("ARMONEY_NOTICE_CONTACT_"+position+"_KEY");HistoricalNoticeCrypto.require(id!=null&&id.matches("[A-Za-z0-9_-]{1,32}")&&raw!=null&&raw.length()==44);byte[] material=Base64.getDecoder().decode(raw);HistoricalNoticeCrypto.require(material.length==32&&Base64.getEncoder().encodeToString(material).equals(raw)&&!keys.containsKey(id));for(byte[] old:keys.values())HistoricalNoticeCrypto.require(!MessageDigest.isEqual(old,material));keys.put(id,material);return id;}
    private static String field(JsonNode n,String key,int bound){HistoricalNoticeCrypto.require(n.path(key).isTextual());return HistoricalNoticeCrypto.text(n.get(key).textValue(),bound);}
    private static String credential(String value){HistoricalNoticeCrypto.require(value!=null&&value.matches("[!-~]{32,256}"));return value;}
    boolean client(String issuer,String client){return enabled&&sources.stream().anyMatch(s->s.issuer().equals(issuer)&&s.client().equals(client));}
    boolean selected(String issuer,String client,String redirect){return enabled&&sources.contains(new Source(issuer,client,redirect));}
    @Override public String toString(){return "HistoricalNoticeConfiguration[redacted]";}
}
