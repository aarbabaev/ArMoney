package com.arman.bank.sso;

import org.junit.jupiter.api.Test;
import com.arman.bank.rpc.auth.v1.*;
import com.google.protobuf.ByteString;
import io.grpc.*;
import java.util.concurrent.atomic.AtomicLong;
import static org.junit.jupiter.api.Assertions.*;

/** Typed future-stub tests with synthetic in-process calls; not mTLS/PG evidence. */
class HistoricalNoticeClientTest {
    static class Calls extends Channel {
        int count,cancelled;Status failure;RegisterHistoricalNoticeCandidateResponse reply;Runnable beforeReply=()->{};
        @Override public String authority(){return "synthetic.invalid";}
        @Override public <Q,A> ClientCall<Q,A> newCall(MethodDescriptor<Q,A> method,CallOptions options){
            count++;assertEquals(AuthHistoricalNoticeRpcGrpc.getRegisterCandidateMethod().getFullMethodName(),method.getFullMethodName());assertNotNull(options.getDeadline());
            return new ClientCall<>(){
                Listener<A> listener;
                @Override public void start(Listener<A> listener,Metadata headers){this.listener=listener;}
                @Override public void request(int count){}
                @Override public void cancel(String message,Throwable cause){cancelled++;}
                @Override public void sendMessage(Q request){}
                @SuppressWarnings("unchecked") @Override public void halfClose(){beforeReply.run();if(failure!=null)listener.onClose(failure,new Metadata());else{listener.onMessage((A)reply);listener.onClose(Status.OK,new Metadata());}}
            };
        }
    }
    static HistoricalNoticeCrypto.Snapshot snapshot(){return HistoricalNoticeTest.config().crypto.snapshot(HistoricalNoticeTest.binding(),true,"a@fixture.test");}
    static RegisterHistoricalNoticeCandidateResponse ack(HistoricalNoticeCrypto.Snapshot s){long i=HistoricalNoticeTest.NOW.getEpochSecond();return RegisterHistoricalNoticeCandidateResponse.newBuilder().setAck(HistoricalNoticeCandidateAck.newBuilder().setVersion(1).setEventId(s.binding().event().toString()).setTokenIdHash(ByteString.copyFrom(HistoricalNoticeCrypto.tokenHash("original"))).setCandidatePayloadHash(ByteString.copyFrom(HistoricalNoticeCrypto.payload(s,"original",i,i+300))).setBindingDigest(ByteString.copyFrom(HistoricalNoticeCrypto.sha(HistoricalNoticeCrypto.transcript(s.binding())))).setContactKeyId(s.key()).setRecipientCommitment(ByteString.copyFrom(s.commitment())).setEventCaptureDeadline(s.binding().authenticated().plusSeconds(600).toString())).build();}
    @Test void durableAckIsRequiredAndTransportFailureNeverRetries(){var s=snapshot();var calls=new Calls();calls.failure=Status.UNAVAILABLE;try(var client=new HistoricalNoticeClient(calls);var deadline=InvocationDeadline.start()){assertThrows(IllegalArgumentException.class,()->client.register(s,"original",HistoricalNoticeTest.NOW.getEpochSecond(),HistoricalNoticeTest.NOW.plusSeconds(300).getEpochSecond(),deadline));assertEquals(1,calls.count);}}
    @Test void missingAckAndContradictoryEchoNeverAuthorizeCodeResponse(){var s=snapshot();var calls=new Calls();calls.reply=RegisterHistoricalNoticeCandidateResponse.getDefaultInstance();try(var client=new HistoricalNoticeClient(calls);var deadline=InvocationDeadline.start()){assertThrows(IllegalArgumentException.class,()->client.register(s,"original",HistoricalNoticeTest.NOW.getEpochSecond(),HistoricalNoticeTest.NOW.plusSeconds(300).getEpochSecond(),deadline));assertEquals(1,calls.count);}}
    @Test void originalInvocationExpirationAfterAckStillFails(){var s=snapshot();var calls=new Calls();calls.reply=ack(s);var nanos=new AtomicLong();calls.beforeReply=()->nanos.set(4_000_000_001L);try(var client=new HistoricalNoticeClient(calls);var deadline=new InvocationDeadline(nanos::get)){assertThrows(IllegalArgumentException.class,()->client.register(s,"original",HistoricalNoticeTest.NOW.getEpochSecond(),HistoricalNoticeTest.NOW.plusSeconds(300).getEpochSecond(),deadline));assertEquals(1,calls.count);}}
    @Test void exactAckSucceedsButClosedClientAllocatesNoCall(){var s=snapshot();var calls=new Calls();calls.reply=ack(s);var client=new HistoricalNoticeClient(calls);try(var deadline=InvocationDeadline.start()){assertDoesNotThrow(()->client.register(s,"original",HistoricalNoticeTest.NOW.getEpochSecond(),HistoricalNoticeTest.NOW.plusSeconds(300).getEpochSecond(),deadline));}client.close();try(var deadline=InvocationDeadline.start()){assertThrows(IllegalArgumentException.class,()->client.register(s,"original",HistoricalNoticeTest.NOW.getEpochSecond(),HistoricalNoticeTest.NOW.plusSeconds(300).getEpochSecond(),deadline));assertEquals(1,calls.count);}}
}
