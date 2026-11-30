package com.arman.bank.authservice.infrastructure;

import com.arman.bank.authservice.application.MigrationProviderReadinessPort;
import com.arman.bank.authservice.domain.*;
import com.arman.bank.rpc.sso.v1.*;
import com.arman.bank.runtime.rpc.*;
import com.google.protobuf.Message;
import java.net.URI;
import java.time.*;
import java.util.*;

/** Typed observations only, never receipts or grants. Provider relative lifetime retains the original DB anchor. */
final class GrpcSsoObservations implements AutoCloseable {
    private final RpcChannels channel;
    private volatile boolean closed;
    GrpcSsoObservations(AuthOutboundSettings settings,URI origin,String credential){
        var policy=RpcClientMethodPolicy.purpose("x-armoney-auth-status-key",credential,12288,12288,Duration.ofSeconds(4));
        var methods=new HashMap<String,RpcClientMethodPolicy>();
        for(var method:List.of(SsoObservationsRpcGrpc.getObserveEnrollmentMethod(),SsoObservationsRpcGrpc.getObserveCodeSessionMethod(),SsoObservationsRpcGrpc.getObserveMigrationReadinessMethod()))methods.put(method.getFullMethodName(),policy);
        try{channel=RpcChannels.openPurpose(settings.transport,settings.sso(origin),methods);}catch(Exception unavailable){throw new IllegalArgumentException("Provider RPC initialization failed");}
    }
    private SsoObservationsRpcGrpc.SsoObservationsRpcBlockingStub stub(Duration remaining){
        if(closed||remaining==null||remaining.isZero()||remaining.isNegative()||remaining.compareTo(Duration.ofSeconds(4))>0||Thread.currentThread().isInterrupted())throw unavailable();
        AuthSsoRpcBudget.check();return RpcCalls.boundedPurpose(SsoObservationsRpcGrpc.newBlockingStub(channel.channel()),remaining);
    }
    IdentityVerification.Observation enrollment(IdentityVerification.Flow expected,Instant start,IdentityVerification.Policy policy,boolean status){
        try{
            IdentityVerification.validate(expected,policy);if(start==null)throw unavailable();
            var request=EnrollmentBinding.newBuilder().setIssuer(expected.issuer()).setSubject(expected.subject()).setClientId(expected.clientId()).setProviderRootSessionId(expected.rootSessionId())
                .setProviderTabId(expected.tabId()).setAuthenticationSessionId(expected.authenticationSessionId()).build();
            var reply=stub(Duration.ofSeconds(4)).observeEnrollment(request);if(!reply.hasBinding())throw unavailable();
            var echo=reply.getBinding();for(String field:List.of("issuer","subject","client_id","provider_root_session_id","provider_tab_id","authentication_session_id"))
                if(!text(request,field,512,false).equals(text(echo,field,512,false)))throw unavailable();
            require(reply.hasEnabled()&&reply.hasAuthenticationSessionActive());
            String expiry=text(reply,"authentication_session_expires_at",40,false);Instant end=Instant.parse(expiry);
            if(!end.toString().equals(expiry)||!expiry.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}T.*Z"))throw unavailable();
            var result=new IdentityVerification.Observation(expected,text(reply,"username",13,false),text(reply,"email",254,false),text(reply,"phone_number",13,false),reply.getEnabled(),reply.getAuthenticationSessionActive(),end,start);
            if(status)IdentityVerification.statusEvidence(expected,result,start);else IdentityVerification.evidence(expected,result,start);
            AuthSsoRpcBudget.check();if(closed)throw unavailable();return result;
        }catch(RuntimeException invalid){throw new Verification.Failure(Verification.Error.UNAVAILABLE);}
    }
    CodeConfirmation.Facts code(LoginProof.Binding expected,Instant originalStart,Duration remaining){
        try{
            if(originalStart==null)throw unavailable();var reply=stub(remaining).observeCodeSession(binding(expected));
            var result=facts(expected,reply);AuthSsoRpcBudget.check();if(closed)throw unavailable();return result;
        }catch(RuntimeException invalid){throw unavailable();}
    }
    MigrationProviderReadinessPort.Observation readiness(MigrationProviderReadinessPort.Request expected,Instant originalStart,Duration remaining){
        try{
            if(originalStart==null||expected==null)throw unavailable();validateRedirect(expected.originalRedirectUri());
            var purpose=switch(expected.purpose()){case MIGRATION_ACCOUNT->MigrationPurpose.MIGRATION_ACCOUNT;case MIGRATION_MANAGED->MigrationPurpose.MIGRATION_MANAGED;};
            var request=MigrationRequest.newBuilder().setProtocolVersion(2).setPurpose(purpose).setOriginalRedirectUri(expected.originalRedirectUri()).setBinding(binding(expected.binding())).build();
            var reply=stub(remaining).observeMigrationReadiness(request);
            require(reply.hasProtocolVersion()&&reply.getProtocolVersion()==2&&reply.hasPurpose()&&reply.getPurpose()==purpose&&reply.hasOriginalRedirectUri()
                &&reply.getOriginalRedirectUri().equals(expected.originalRedirectUri())&&reply.hasFacts()&&reply.hasProviderEmailVerified());
            var result=new MigrationProviderReadinessPort.Observation(expected,facts(expected.binding(),reply.getFacts()),reply.getProviderEmailVerified());
            AuthSsoRpcBudget.check();if(closed)throw unavailable();return result;
        }catch(RuntimeException invalid){throw unavailable();}
    }
    private static SessionBinding binding(LoginProof.Binding expected){return SessionBinding.newBuilder().setIssuer(expected.issuer()).setSubject(expected.subject()).setClientId(expected.clientId()).setUserSessionId(expected.userSessionId()).build();}
    static CodeConfirmation.Facts facts(LoginProof.Binding expected,CodeSessionFacts reply){
        require(reply.hasBinding());var actual=reply.getBinding();var original=binding(expected);
        for(String field:List.of("issuer","subject","client_id","user_session_id"))if(!text(original,field,512,true).equals(text(actual,field,512,true)))throw unavailable();
        require(reply.hasEnabled()&&reply.hasUserSessionActive()&&reply.hasClientSessionActive()&&reply.hasEmail()&&reply.hasPhoneNumber());
        String email=nullable(reply.getEmail(),254),phone=nullable(reply.getPhoneNumber(),13);
        if(email!=null&&(!email.equals(email.toLowerCase(Locale.ROOT))||!email.matches("[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+")))throw unavailable();
        if(phone!=null&&!phone.matches("\\+9715[024568][0-9]{7}"))throw unavailable();
        var observed=seconds(text(reply,"observed_at",20,true));var valid=seconds(text(reply,"valid_until",20,true));long delta=Duration.between(observed,valid).getSeconds();
        if(delta<2||delta>5)throw unavailable();
        return new CodeConfirmation.Facts(expected,text(reply,"username",255,true),email,phone,reply.getEnabled(),reply.getUserSessionActive(),reply.getClientSessionActive(),observed,valid);
    }
    private static String nullable(NullableText value,int maximum){return switch(value.getValueCase()){
        case NULL_VALUE->{require(value.getNullValue());yield null;}
        case TEXT->{if(!bounded(value.getText(),maximum,true))throw unavailable();yield value.getText();}
        default->throw unavailable();};}
    private static String text(Message value,String name,int maximum,boolean strict){var field=value.getDescriptorForType().findFieldByName(name);require(field!=null&&value.hasField(field));String text=(String)value.getField(field);if(!bounded(text,maximum,strict))throw unavailable();return text;}
    private static boolean bounded(String text,int maximum,boolean strict){return text!=null&&!text.isBlank()&&text.length()<=maximum&&(!strict||text.codePoints().noneMatch(c->Character.isWhitespace(c)||Character.isSpaceChar(c)||Character.isISOControl(c)||(c>=0xd800&&c<=0xdfff)));}
    private static Instant seconds(String value){if(!value.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"))throw unavailable();var time=Instant.parse(value);if(!time.toString().equals(value))throw unavailable();return time;}
    private static void validateRedirect(String value){var uri=URI.create(value);if(!bounded(value,2048,true)||!"https".equals(uri.getScheme())||uri.getHost()==null||uri.getRawUserInfo()!=null||uri.getRawQuery()!=null||uri.getRawFragment()!=null||uri.getRawPath().isEmpty()||uri.getRawPath().contains("%"))throw unavailable();}
    private static void require(boolean condition){if(!condition)throw unavailable();}
    private static LoginProof.Failure unavailable(){return new LoginProof.Failure(LoginProof.Error.UNAVAILABLE);}
    @Override public void close(){closed=true;channel.close();}
    @Override public String toString(){return "GrpcSsoObservations[redacted]";}
}
