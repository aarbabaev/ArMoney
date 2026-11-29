package com.arman.bank.sso;

import com.arman.bank.rpc.auth.v1.*;
import io.grpc.*;
import org.junit.jupiter.api.Test;
import java.net.URI;
import java.time.*;
import java.util.*;
import java.util.concurrent.atomic.*;
import java.util.function.BiFunction;
import static org.junit.jupiter.api.Assertions.*;

final class AuthSsoRpcClientTest {
    private static final String ID="00000000-0000-0000-0000-000000000001",EVENT="00000000-0000-0000-0000-000000000002";
    private static final String ISSUER="https://fixture.example/sso/realms/armoney",KEY="synthetic-purpose-credential-1234567890";
    private static final Instant NOW=Instant.parse("2026-01-01T00:00:00Z");
    @Test void explicitMissingOnlyPermitsPreviousCodeKeyLookup(){
        for(boolean missing:List.of(true,false)){
            var attempts=new AtomicInteger();var channel=new Fixture((method,request)->{
                assertEquals("ResolveLoginProof",method);
                if(attempts.incrementAndGet()==1)return AuthSsoProofReply.newBuilder().setRejection(AuthSsoRejection.newBuilder().setCode(missing?AuthSsoRejectionCode.SSO_PROOF_MISSING:AuthSsoRejectionCode.SSO_UNAVAILABLE)).build();
                return AuthSsoProofReply.newBuilder().setProof(snapshot()).build();
            });
            var rpc=new AuthSsoRpcClient(channel);var client=new ProofClient(URI.create("http://auth-service:8081"),KEY,KEY+"resolve",rpc);
            var keys=new CodeKeys(new CodeKeys.Key("current",new byte[32]),new CodeKeys.Key("previous",filled()));
            var binding=new LoginProof.Binding(ISSUER,"subject","armoney-ios","session");
            if(missing){assertNotNull(client.resolve(keys,binding,ID,NOW.plusSeconds(60),NOW));assertEquals(2,attempts.get());}
            else {assertThrows(ProofClient.Failure.class,()->client.resolve(keys,binding,ID,NOW.plusSeconds(60),NOW));assertEquals(1,attempts.get());}
            rpc.close();
        }
    }
    @Test void grpcNotFoundIsNotTypedProofAbsence(){
        var calls=new AtomicInteger();var rpc=new AuthSsoRpcClient(new Fixture((method,request)->{calls.incrementAndGet();throw Status.NOT_FOUND.asRuntimeException();}));
        var client=new ProofClient(URI.create("http://auth-service:8081"),KEY,KEY+"resolve",rpc);
        assertThrows(ProofClient.Failure.class,()->client.resolve(new CodeKeys(new CodeKeys.Key("current",new byte[32]),new CodeKeys.Key("previous",filled())),
            new LoginProof.Binding(ISSUER,"subject","armoney-ios","session"),ID,NOW.plusSeconds(60),NOW));assertEquals(1,calls.get());
    }
    @Test void lookupAndConfirmConsumeOneOriginalInvocationBudget(){
        var nanos=new AtomicLong();var channel=new Fixture((method,request)->{
            if(method.equals("LookupCodeIntentKey")){nanos.addAndGet(3_500_000_000L);return AuthSsoLookupReply.newBuilder().setSelected(AuthSsoSelectedKey.newBuilder().setCodeKeyId("current")).build();}
            assertEquals("ConfirmCodeIntent",method);return AuthSsoProofReply.newBuilder().setProof(snapshot()).build();
        });var rpc=new AuthSsoRpcClient(channel);
        try(var deadline=new InvocationDeadline(nanos::get)){
            var lookup=binding();lookup.put("candidates",List.of(Map.of("code_key_id","current","code_digest","a".repeat(64))));
            rpc.codeIntent(CodeIntentHttp.Operation.KEY,lookup,deadline);
            var confirm=binding();confirm.put("code_key_id","current");confirm.put("code_digest","a".repeat(64));
            rpc.codeIntent(CodeIntentHttp.Operation.CONFIRM,confirm,deadline);
            assertEquals(2,channel.deadlines.size());assertTrue(channel.deadlines.get(0)>3_000_000_000L);assertTrue(channel.deadlines.get(1)<=500_000_000L);
        }
    }
    @Test void expiredInvocationCancelsDispatchedExchangeAndCannotReset(){
        var nanos=new AtomicLong();var channel=new Fixture((method,request)->{nanos.set(4_000_000_001L);return AuthSsoLookupReply.newBuilder().setSelected(AuthSsoSelectedKey.newBuilder().setCodeKeyId("current")).build();});
        var rpc=new AuthSsoRpcClient(channel);var lookup=binding();lookup.put("candidates",List.of(Map.of("code_key_id","current","code_digest","a".repeat(64))));
        try(var deadline=new InvocationDeadline(nanos::get)){
            assertThrows(CodeIntentHttp.Failure.class,()->rpc.codeIntent(CodeIntentHttp.Operation.KEY,lookup,deadline));
            assertThrows(InvocationDeadline.Expired.class,deadline::remaining);
        }
        assertEquals(1,channel.calls.size());
    }
    @Test void enrollmentRejectionsPreserveDefinitiveVersusUncertainCommands(){
        for(var code:List.of(AuthSsoRejectionCode.SSO_CONFLICT,AuthSsoRejectionCode.SSO_RATE_LIMITED,AuthSsoRejectionCode.SSO_UNAVAILABLE,AuthSsoRejectionCode.SSO_PROOF_MISSING)){
            var rpc=new AuthSsoRpcClient(new Fixture((method,request)->AuthSsoEnrollmentReply.newBuilder().setRejection(AuthSsoRejection.newBuilder().setCode(code)).build()));
            var fields=enrollment();fields.put("command_id",ID);fields.put("phone_number","+971501234567");fields.put("email","fixture@example.test");
            if(code==AuthSsoRejectionCode.SSO_CONFLICT||code==AuthSsoRejectionCode.SSO_RATE_LIMITED)assertThrows(Bridge.Rejected.class,()->rpc.enrollment("/internal/enrollments",fields));
            else assertThrows(Bridge.Unavailable.class,()->rpc.enrollment("/internal/enrollments",fields));
        }
    }
    @Test void typedRepliesRejectMissingSecurityFlagsAndNullDiscriminators(){
        assertThrows(IllegalArgumentException.class,()->AuthSsoWire.enrollment(AuthSsoEnrollment.getDefaultInstance()));
        assertThrows(IllegalArgumentException.class,()->AuthSsoWire.proof(snapshot().toBuilder().clearLoginNoticeEligible().build()));
        assertThrows(IllegalArgumentException.class,()->AuthSsoWire.proof(snapshot().toBuilder().setEventId(AuthSsoNullableText.getDefaultInstance()).build()));
        assertThrows(IllegalArgumentException.class,()->AuthSsoWire.proof(snapshot().toBuilder().setKindValue(99).build()));
        assertThrows(IllegalArgumentException.class,()->AuthSsoWire.rejection(AuthSsoRejection.newBuilder().setCodeValue(99).build()));
        var reuse=snapshot().toBuilder().setEventId(AuthSsoNullableText.newBuilder().setNullValue(true)).setKind(AuthSsoProofKind.SSO_REUSE).setLoginNoticeEligible(false).build();
        var decoded=AuthSsoWire.proof(reuse);assertTrue(decoded.get("event_id").isNull());assertFalse(decoded.get("login_notice_eligible").booleanValue());
        assertThrows(IllegalArgumentException.class,()->AuthSsoWire.proof(reuse.toBuilder().setEventId(AuthSsoNullableText.newBuilder().setNullValue(false)).build()));
    }
    @Test void allNineCallsUseTypedMethodsAndKeepImmutableCommandIds(){
        var write=new LoginProof.Write(UUID.fromString(ID),"a".repeat(64),"current",new LoginProof.Binding(ISSUER,"subject","armoney-ios","session"),"auth-session",NOW,NOW.plusSeconds(60),"interactive",UUID.fromString(EVENT),NOW);
        var channel=new Fixture((method,request)->switch(method){
            case "Enroll","EnrollmentStatus"->AuthSsoEnrollmentReply.newBuilder().setEnrollment(AuthSsoEnrollment.newBuilder().setEnrollmentId(ID).setVersion(1)
                .setState(AuthSsoEnrollmentState.SSO_PENDING_CONTACTS).setEmailContactVersion(1).setPhoneContactVersion(1).setEmailVerified(false).setPhoneVerified(false)).build();
            case "IssueChallenge"->AuthSsoChallengeReply.newBuilder().setChallenge(AuthSsoChallenge.newBuilder().setChallengeId(ID).setState(AuthSsoChallengeState.SSO_PENDING_DELIVERY)
                .setExpiresAt(AuthSsoNullableText.newBuilder().setNullValue(true)).setResendAt(AuthSsoNullableText.newBuilder().setNullValue(true)).setAttemptsRemaining(3)).build();
            case "ConsumeChallenge"->AuthSsoReceiptReply.newBuilder().setReceipt(AuthSsoReceipt.newBuilder().setReceiptId(ID).setContactVersion(1).setState(AuthSsoReceiptState.SSO_CONSUMED)).build();
            case "WriteLoginProof"->{assertEquals(ID,((AuthSsoProofWrite)request).getCommandId());yield AuthSsoWriteProofReply.newBuilder().setProof(AuthSsoWrittenProof.newBuilder().setSnapshot(snapshot()).setCodeKeyId("current").setState(AuthSsoProofState.SSO_RECORDED)).build();}
            case "ResolveLoginProof","ConfirmCodeIntent"->AuthSsoProofReply.newBuilder().setProof(snapshot()).build();
            case "StageCodeIntent"->{assertEquals(ID,((AuthSsoProofWrite)request).getCommandId());yield AuthSsoIntentReply.newBuilder().setIntent(AuthSsoIntent.newBuilder().setIntentId(ID).setCodeKeyId("current").setState(AuthSsoIntentState.SSO_STAGED).setIssuedAt(NOW.toString()).setExpiresAt(NOW.plusSeconds(60).toString())).build();}
            case "LookupCodeIntentKey"->AuthSsoLookupReply.newBuilder().setSelected(AuthSsoSelectedKey.newBuilder().setCodeKeyId("current")).build();
            default->throw new AssertionError("Unexpected typed method");
        });var rpc=new AuthSsoRpcClient(channel);
        var enroll=enrollment();enroll.put("command_id",ID);enroll.put("phone_number","+971501234567");enroll.put("email","fixture@example.test");
        rpc.enrollment("/internal/enrollments",enroll);rpc.enrollment("/internal/enrollments/"+ID+"/status",enrollment());
        var issue=enrollment();issue.put("command_id",ID);issue.put("purpose","REGISTRATION_EMAIL");issue.put("contact_version",1);
        rpc.enrollment("/internal/enrollments/"+ID+"/challenges",issue);var consume=new LinkedHashMap<>(issue);consume.put("code","123456");
        rpc.enrollment("/internal/enrollments/"+ID+"/challenges/"+ID+"/consume",consume);
        try(var deadline=InvocationDeadline.start()){
            rpc.proof("",write.fields(),deadline);
            var resolve=binding();resolve.put("code_key_id","current");resolve.put("code_digest","a".repeat(64));rpc.proof("/resolve",resolve,deadline);
            rpc.codeIntent(CodeIntentHttp.Operation.STAGE,write.fields(),deadline);
            var lookup=binding();lookup.put("candidates",List.of(Map.of("code_key_id","current","code_digest","a".repeat(64))));rpc.codeIntent(CodeIntentHttp.Operation.KEY,lookup,deadline);
            rpc.codeIntent(CodeIntentHttp.Operation.CONFIRM,resolve,deadline);
        }
        assertEquals(List.of("Enroll","EnrollmentStatus","IssueChallenge","ConsumeChallenge","WriteLoginProof","ResolveLoginProof","StageCodeIntent","LookupCodeIntentKey","ConfirmCodeIntent"),channel.calls);
    }
    @Test void closeCancelsAnOwnedPendingExchange()throws Exception{
        var entered=new java.util.concurrent.CountDownLatch(1);var channel=new Fixture((method,request)->{entered.countDown();return Fixture.PENDING;});
        var rpc=new AuthSsoRpcClient(channel);var executor=java.util.concurrent.Executors.newSingleThreadExecutor();
        try{
            var result=executor.submit(()->{try(var deadline=InvocationDeadline.start()){
                var lookup=binding();lookup.put("candidates",List.of(Map.of("code_key_id","current","code_digest","a".repeat(64))));
                assertThrows(CodeIntentHttp.Failure.class,()->rpc.codeIntent(CodeIntentHttp.Operation.KEY,lookup,deadline));
            }});
            assertTrue(entered.await(2,java.util.concurrent.TimeUnit.SECONDS));rpc.close();result.get(2,java.util.concurrent.TimeUnit.SECONDS);assertTrue(channel.cancellations.get()>0);
        }finally{rpc.close();executor.shutdownNow();assertTrue(executor.awaitTermination(2,java.util.concurrent.TimeUnit.SECONDS));}
    }
    private static byte[] filled(){var result=new byte[32];Arrays.fill(result,(byte)1);return result;}
    private static Map<String,Object> binding(){return new LinkedHashMap<>(Map.of("issuer",ISSUER,"subject","subject","client_id","armoney-ios","user_session_id","session"));}
    private static Map<String,Object> enrollment(){return new LinkedHashMap<>(Map.of("issuer",ISSUER,"subject","subject","client_id","armoney-ios","provider_root_session_id","root","provider_tab_id","tab","authentication_session_id","A".repeat(43)));}
    private static AuthSsoProofSnapshot snapshot(){return AuthSsoProofSnapshot.newBuilder().setProofId(ID).setEventId(AuthSsoNullableText.newBuilder().setText(EVENT)).setKind(AuthSsoProofKind.SSO_INTERACTIVE)
        .setLoginNoticeEligible(true).setIssuedAt(NOW.toString()).setExpiresAt(NOW.plusSeconds(60).toString()).build();}
    private static final class Fixture extends Channel {
        static final Object PENDING=new Object();final AtomicInteger cancellations=new AtomicInteger();
        final BiFunction<String,Object,Object> handler;final List<String> calls=new ArrayList<>();final List<Long> deadlines=new ArrayList<>();
        Fixture(BiFunction<String,Object,Object> handler){this.handler=handler;}
        @Override public String authority(){return "synthetic-auth";}
        @Override public <Q,A> ClientCall<Q,A> newCall(MethodDescriptor<Q,A> method,CallOptions options){
            return new ClientCall<>(){
                Listener<A> listener;Q request;
                @Override public void start(Listener<A> value,Metadata headers){listener=value;}
                @Override public void request(int count){}
                @Override public void cancel(String reason,Throwable cause){cancellations.incrementAndGet();if(listener!=null)listener.onClose(Status.CANCELLED,new Metadata());}
                @Override public void sendMessage(Q value){request=value;}
                @SuppressWarnings("unchecked") @Override public void halfClose(){
                    String name=method.getBareMethodName();calls.add(name);deadlines.add(options.getDeadline().timeRemaining(java.util.concurrent.TimeUnit.NANOSECONDS));
                    try{Object reply=handler.apply(name,request);if(reply==PENDING)return;listener.onMessage((A)reply);listener.onClose(Status.OK,new Metadata());}
                    catch(StatusRuntimeException unavailable){listener.onClose(unavailable.getStatus(),new Metadata());}
                }
            };
        }
    }
}
