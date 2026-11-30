package com.arman.bank.authservice.application;

import java.io.*;
import java.nio.*;
import java.nio.charset.*;
import java.security.*;
import java.time.*;
import java.util.*;

/** Notice-only authenticated provider event. Never a principal, session or banking grant. */
public record HistoricalNoticeCandidate(String issuer,String subject,String client,String session,String tokenId,
        Instant tokenIssued,Instant tokenExpires,UUID event,Instant authenticated,String redirect,String key,
        boolean eligible,byte[] commitment,byte[] binding,byte[] locator) {
    public HistoricalNoticeCandidate {
        text(issuer,512);text(subject,255);text(client,128);text(session,255);text(tokenId,255);text(redirect,2048);
        if(key==null||!key.matches("[A-Za-z0-9_-]{1,32}")||event==null||authenticated==null||tokenIssued==null||tokenExpires==null
                ||!tokenIssued.isBefore(tokenExpires)||authenticated.getNano()!=0||tokenIssued.getNano()!=0||tokenExpires.getNano()!=0)throw invalid();
        if(commitment==null||commitment.length!=32||binding==null||binding.length!=32||locator==null||locator.length<1||locator.length>4096)throw invalid();
        commitment=commitment.clone();binding=binding.clone();locator=locator.clone();
        if(!MessageDigest.isEqual(binding,binding(issuer,subject,client,session,redirect,event,authenticated)))throw invalid();
        validateLocator(locator,key,transcript(issuer,subject,client,session,redirect,event,authenticated).length+49);
    }
    @Override public byte[] commitment(){return commitment.clone();}
    @Override public byte[] binding(){return binding.clone();}
    @Override public byte[] locator(){return locator.clone();}
    @Override public String toString(){return "HistoricalNoticeCandidate[REDACTED]";}
    public Instant captureDeadline(){return authenticated.plusSeconds(600);}
    public Instant deliveryDeadline(){return authenticated.plusSeconds(86405);}
    public byte[] tokenHash(){return tokenHash(tokenId);}
    public byte[] payloadHash(){return hash(bytes(out->{ascii(out,"ARMONEY_NOTICE_CANDIDATE_V1\n");out.write(transcript(issuer,subject,client,session,redirect,event,authenticated));lp(out,tokenId);out.writeLong(tokenIssued.getEpochSecond());out.writeLong(tokenExpires.getEpochSecond());lp(out,key);out.writeByte(eligible?1:0);out.write(commitment);out.write(hash(locator));}));}
    public static byte[] tokenHash(String token){text(token,255);return hash(bytes(out->{ascii(out,"ARMONEY_NOTICE_TOKEN_ID_V1\n");lp(out,token);}));}
    public static byte[] binding(String issuer,String subject,String client,String session,String redirect,UUID event,Instant at){return hash(transcript(issuer,subject,client,session,redirect,event,at));}
    private static byte[] transcript(String issuer,String subject,String client,String session,String redirect,UUID event,Instant at){
        text(issuer,512);text(subject,255);text(client,128);text(session,255);text(redirect,2048);
        if(event==null||at==null||at.getNano()!=0)throw invalid();
        return bytes(out->{ascii(out,"ARMONEY_NOTICE_BINDING_V1\n");out.writeByte(1);lp(out,"HISTORICAL_SSO_INTERACTIVE");for(String value:List.of(issuer,subject,client,session,redirect))lp(out,value);out.writeLong(event.getMostSignificantBits());out.writeLong(event.getLeastSignificantBits());out.writeLong(at.getEpochSecond());});
    }
    public static void text(String value,int max){
        if(value==null||value.isEmpty()||value.codePoints().anyMatch(c->Character.isISOControl(c)||Character.isWhitespace(c)||Character.isSpaceChar(c)||Character.getType(c)==Character.FORMAT))throw invalid();
        try{var encoder=StandardCharsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT);if(encoder.encode(CharBuffer.wrap(value)).remaining()>max)throw invalid();}
        catch(CharacterCodingException failure){throw invalid();}
    }
    public static UUID uuid(String value){try{var result=UUID.fromString(value);if(!result.toString().equals(value))throw invalid();return result;}catch(RuntimeException failure){throw invalid();}}
    public static Instant time(String value){try{var result=Instant.parse(value);if(result.getNano()!=0||!result.toString().equals(value)||value.length()!=20)throw invalid();return result;}catch(RuntimeException failure){throw invalid();}}
    private static void validateLocator(byte[] locator,String key,int expectedCipherBytes){
        try{
            var buffer=ByteBuffer.wrap(locator).order(ByteOrder.BIG_ENDIAN);
            if(Byte.toUnsignedInt(buffer.get())!=1)throw invalid();int length=Byte.toUnsignedInt(buffer.get());
            if(length<1||length>32||buffer.remaining()<length+16)throw invalid();byte[] id=new byte[length];buffer.get(id);
            if(!Arrays.equals(id,key.getBytes(StandardCharsets.US_ASCII)))throw invalid();
            buffer.position(buffer.position()+12);long cipher=Integer.toUnsignedLong(buffer.getInt());
            if(cipher!=expectedCipherBytes||cipher!=buffer.remaining())throw invalid();
        }catch(RuntimeException malformed){throw invalid();}
    }
    @FunctionalInterface private interface Write{void run(DataOutputStream out)throws IOException;}
    private static byte[] bytes(Write write){try{var bytes=new ByteArrayOutputStream();write.run(new DataOutputStream(bytes));return bytes.toByteArray();}catch(IOException impossible){throw invalid();}}
    private static void lp(DataOutputStream out,String value)throws IOException{byte[] encoded=value.getBytes(StandardCharsets.UTF_8);out.writeInt(encoded.length);out.write(encoded);}
    private static void ascii(DataOutputStream out,String value)throws IOException{out.write(value.getBytes(StandardCharsets.US_ASCII));}
    private static byte[] hash(byte[] value){try{return MessageDigest.getInstance("SHA-256").digest(value);}catch(NoSuchAlgorithmException impossible){throw new IllegalStateException("Notice digest unavailable");}}
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("Historical notice evidence rejected");}
}
