package com.arman.bank.sso;

import java.io.*;
import java.nio.*;
import java.nio.charset.*;
import java.security.*;
import java.time.*;
import java.time.format.DateTimeFormatter;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.*;

/** Versioned notice-only transcripts. No token, email or bank grant in a locator. */
final class HistoricalNoticeCrypto {
    record Binding(String issuer,String subject,String client,String session,String redirect,UUID event,Instant authenticated) {
        Binding { text(issuer,512);text(subject,255);text(client,128);text(session,255);text(redirect,2048);require(event!=null&&authenticated!=null&&authenticated.getNano()==0); }
        @Override public String toString(){return "HistoricalNoticeBinding[redacted]";}
    }
    record Snapshot(Binding binding,String key,boolean eligible,byte[] commitment,byte[] locator) {
        Snapshot { commitment=commitment.clone();locator=locator.clone(); }
        @Override public byte[] commitment(){return commitment.clone();}
        @Override public byte[] locator(){return locator.clone();}
        @Override public String toString(){return "HistoricalNoticeSnapshot[redacted]";}
    }
    private final Map<String,byte[]> masters;
    private final String current;
    HistoricalNoticeCrypto(String current,Map<String,byte[]> masters){this.current=current;var copy=new HashMap<String,byte[]>();masters.forEach((k,v)->copy.put(k,v.clone()));this.masters=Map.copyOf(copy);}
    static void require(boolean condition){if(!condition)throw invalid();}
    static IllegalArgumentException invalid(){return new IllegalArgumentException("Historical notice unavailable");}
    static String text(String value,int limit){
        require(value!=null&&!value.isEmpty()&&value.getBytes(StandardCharsets.UTF_8).length<=limit);
        for(int i=0;i<value.length();i++){char c=value.charAt(i);require(!Character.isISOControl(c));if(Character.isHighSurrogate(c)){require(++i<value.length()&&Character.isLowSurrogate(value.charAt(i)));}else require(!Character.isLowSurrogate(c));}return value;
    }
    static UUID uuid(String value){text(value,36);UUID id=UUID.fromString(value);require(id.toString().equals(value));return id;}
    static Instant instant(String value){text(value,20);Instant time=Instant.parse(value);require(time.getNano()==0&&time.toString().equals(value)&&value.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"));return time;}
    static byte[] sha(byte[] value){try{return MessageDigest.getInstance("SHA-256").digest(value);}catch(GeneralSecurityException e){throw invalid();}}
    static byte[] mac(byte[] key,byte[] data){try{Mac mac=Mac.getInstance("HmacSHA256");mac.init(new SecretKeySpec(key,"HmacSHA256"));return mac.doFinal(data);}catch(GeneralSecurityException e){throw invalid();}}
    static byte[] concat(byte[]... values){var out=new ByteArrayOutputStream();for(byte[] v:values)out.writeBytes(v);return out.toByteArray();}
    static byte[] ascii(String value){return value.getBytes(StandardCharsets.US_ASCII);}
    static byte[] lp(String value){byte[] bytes=value.getBytes(StandardCharsets.UTF_8);return concat(ByteBuffer.allocate(4).putInt(bytes.length).array(),bytes);}
    static byte[] i64(long value){return ByteBuffer.allocate(8).putLong(value).array();}
    static byte[] transcript(Binding b){return concat(ascii("ARMONEY_NOTICE_BINDING_V1\n"),new byte[]{1},lp("HISTORICAL_SSO_INTERACTIVE"),lp(b.issuer()),lp(b.subject()),lp(b.client()),lp(b.session()),lp(b.redirect()),ByteBuffer.allocate(16).putLong(b.event().getMostSignificantBits()).putLong(b.event().getLeastSignificantBits()).array(),i64(b.authenticated().getEpochSecond()));}
    byte[] key(String id,String label){byte[] master=masters.get(id);if(master==null)throw new Unavailable();return mac(mac(new byte[32],master),concat(ascii(label),new byte[]{1}));}
    byte[] commitment(String id,Binding binding,boolean eligible,String email){return mac(key(id,"armoney.notice.contact-hmac.v1"),concat(ascii("ARMONEY_NOTICE_CONTACT_V1\n"),lp(id),transcript(binding),new byte[]{(byte)(eligible?1:0)},lp(email)));}
    Snapshot snapshot(Binding binding,boolean eligible,String email){
        try{byte[] commitment=commitment(current,binding,eligible,email),nonce=new byte[12];new SecureRandom().nextBytes(nonce);
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.ENCRYPT_MODE,new SecretKeySpec(key(current,"armoney.notice.recovery-aead.v1"),"AES"),new GCMParameterSpec(128,nonce));cipher.updateAAD(aad(current));
            byte[] ciphertext=cipher.doFinal(concat(transcript(binding),new byte[]{(byte)(eligible?1:0)},commitment));
            byte[] locator=concat(new byte[]{1,(byte)current.length()},ascii(current),nonce,ByteBuffer.allocate(4).putInt(ciphertext.length).array(),ciphertext);require(locator.length<=4096);return new Snapshot(binding,current,eligible,commitment,locator);
        }catch(GeneralSecurityException e){throw invalid();}
    }
    private static byte[] aad(String id){return concat(ascii("ARMONEY_NOTICE_RECOVERY_V1\n"),new byte[]{1},lp(id));}
    Snapshot open(byte[] locator){
        try{require(locator!=null&&locator.length>34&&locator.length<=4096);ByteBuffer wire=ByteBuffer.wrap(locator);require(wire.get()==1);int size=Byte.toUnsignedInt(wire.get());require(size>=1&&size<=32&&wire.remaining()>size+16);byte[] idBytes=new byte[size];wire.get(idBytes);String id=new String(idBytes,StandardCharsets.US_ASCII);require(id.matches("[A-Za-z0-9_-]{1,32}"));byte[] nonce=new byte[12];wire.get(nonce);int count=wire.getInt();require(count>=16&&count==wire.remaining());byte[] encrypted=new byte[count];wire.get(encrypted);
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.DECRYPT_MODE,new SecretKeySpec(key(id,"armoney.notice.recovery-aead.v1"),"AES"),new GCMParameterSpec(128,nonce));cipher.updateAAD(aad(id));ByteBuffer plain=ByteBuffer.wrap(cipher.doFinal(encrypted));
            byte[] prefix=ascii("ARMONEY_NOTICE_BINDING_V1\n");byte[] actual=new byte[prefix.length];plain.get(actual);require(Arrays.equals(prefix,actual)&&plain.get()==1&&read(plain,64).equals("HISTORICAL_SSO_INTERACTIVE"));
            Binding binding=new Binding(read(plain,512),read(plain,255),read(plain,128),read(plain,255),read(plain,2048),new UUID(plain.getLong(),plain.getLong()),Instant.ofEpochSecond(plain.getLong()));byte eligible=plain.get();require((eligible==0||eligible==1)&&plain.remaining()==32);byte[] commitment=new byte[32];plain.get(commitment);return new Snapshot(binding,id,eligible==1,commitment,locator);
        }catch(Unavailable e){throw e;}catch(Exception e){throw invalid();}
    }
    static final class Unavailable extends IllegalStateException { Unavailable(){super("Historical contact unavailable");} }
    private static String read(ByteBuffer input,int maximum)throws CharacterCodingException{int size=input.getInt();require(size>0&&size<=maximum&&size<=input.remaining());byte[] bytes=new byte[size];input.get(bytes);String value=StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();return text(value,maximum);}
    static byte[] tokenHash(String jti){text(jti,255);return sha(concat(ascii("ARMONEY_NOTICE_TOKEN_ID_V1\n"),lp(jti)));}
    static byte[] payload(Snapshot s,String jti,long issued,long expires){return sha(concat(ascii("ARMONEY_NOTICE_CANDIDATE_V1\n"),transcript(s.binding()),lp(jti),i64(issued),i64(expires),lp(s.key()),new byte[]{(byte)(s.eligible()?1:0)},s.commitment(),sha(s.locator())));}
}
