package com.arman.bank.authservice.application;
import java.time.*;
import java.util.*;
/** Fresh provider-current contact observation, independent of banking authority. */
public interface HistoricalNoticeContacts extends AutoCloseable {
    enum Rejection { INELIGIBLE_AT_EVENT,CONTACT_CHANGED_OR_BINDING_MISMATCH,CONTACT_UNVERIFIED,CONTACT_MISSING,CONTACT_INVALID,SUBJECT_DISABLED,SUBJECT_MISSING,SOURCE_DISABLED,EVENT_EXPIRED }
    record Query(UUID nonce,String issuer,UUID event,Instant authenticated,String key,byte[] binding,byte[] commitment,byte[] locator){
        public Query{Objects.requireNonNull(nonce);binding=binding.clone();commitment=commitment.clone();locator=locator.clone();}
        @Override public byte[] binding(){return binding.clone();}@Override public byte[] commitment(){return commitment.clone();}@Override public byte[] locator(){return locator.clone();}
        @Override public String toString(){return "HistoricalNoticeQuery[REDACTED]";}
    }
    record Observation(String email,Instant observed,Instant until,Rejection rejected){
        public Observation{if((rejected==null)!=(email!=null&&observed!=null&&until!=null))throw new IllegalArgumentException("Notice observation rejected");}
        public boolean matched(){return rejected==null;}
        @Override public String toString(){return "HistoricalNoticeObservation[REDACTED]";}
    }
    Observation observe(Query request,Duration remaining);
    @Override void close();
}
