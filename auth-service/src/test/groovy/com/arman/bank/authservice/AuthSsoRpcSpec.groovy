package com.arman.bank.runtime.rpc

import com.arman.bank.authservice.application.*
import com.arman.bank.authservice.domain.*
import com.arman.bank.authservice.domain.LoginProof as L
import com.arman.bank.authservice.infrastructure.*
import com.arman.bank.rpc.auth.v1.*
import io.grpc.Context
import io.grpc.Status
import io.grpc.stub.StreamObserver
import spock.lang.Specification
import java.time.*
import java.util.function.Function

class AuthSsoRpcSpec extends Specification {
    static final String ISSUER='https://issuer.example/realm'
    static final String BRIDGE='synthetic-bridge-key-01234567890123456789'
    static final String WRITE='synthetic-write-key-01234567890123456789'
    static final String RESOLVE='synthetic-resolve-key-01234567890123456789'
    static final String LOOKUP='synthetic-lookup-key-01234567890123456789'
    static final String CONFIRM='synthetic-confirm-key-01234567890123456789'
    LoginProofStore proofs=Mock(); LoginProofStore.Request proofRequest=Mock()
    CodeIntentStore intents=Mock(); CodeIntentStore.Request intentRequest=Mock()
    CodeIntentKeyLookupStore keys=Mock(); CodeIntentKeyLookupStore.Request keyRequest=Mock()
    CodeConfirmationStore confirmations=Mock(); CodeConfirmationStore.Request confirmRequest=Mock()
    IdentityVerificationStore verification=Mock()
    def now=Instant.parse('2026-11-29T00:00:00Z')
    def policy=L.Policy.defaults([ISSUER] as Set,['armoney-web'] as Set,['key-v1'] as Set,['provider'] as Set)
    AuthSsoRpcAdapter adapter
    boolean confirmationScopeReturned=false
    def setup(){
        proofs.inRequest(_,_) >> {String writer,Function action->action.apply(proofRequest)}
        intents.inRequest(_,_) >> {String writer,Function action->action.apply(intentRequest)}
        keys.inRequest(_,_) >> {String writer,Function action->action.apply(keyRequest)}
        confirmations.inRequest(_,_) >> {String writer,Function action->def value=action.apply(confirmRequest);confirmationScopeReturned=true;value}
        verification.admit(_,_) >> now
        def observation={flow,start->new IdentityVerification.Observation(flow,'+971501234567','synthetic@example.test','+971501234567',true,true,start.plusSeconds(60),start)} as IdentityVerificationStore.Observations
        def authority=new IdentityVerificationService(verification,observation,IdentityVerification.Policy.defaults([ISSUER] as Set,['armoney-web'] as Set,['sso-provider'] as Set))
        def scope=new CodeIntentPairScopes('[{"issuer":"'+ISSUER+'","client_id":"armoney-web"}]','[]')
        def confirmer=new CodeConfirmationService(confirmations,{binding,start->new CodeConfirmation.Facts(binding,'+971501234567','synthetic@example.test','+971501234567',true,true,true,now,now.plusSeconds(5))} as CodeConfirmationObservations)
        adapter=new AuthSsoRpcAdapter(new VerificationRoutes(authority,BRIDGE),new LoginProofRoutes(proofs,policy,'provider',WRITE,RESOLVE),
            new CodeIntentRoutes(intents,policy,'provider',WRITE),new CodeIntentKeyLookupRoutes(keys,policy,scope,'provider',LOOKUP),new CodeConfirmationRoutes(confirmer,policy,scope,'provider',CONFIRM))
    }
    def invokeRpc(String method,Object request,String writer='provider'){
        def output=[:]
        def observer=[onNext:{output.reply=it;output.scopeReturned=confirmationScopeReturned},onError:{output.error=it},onCompleted:{output.done=true}] as StreamObserver
        def context=writer==null?Context.current():Context.current().withValue(RpcPrincipal.CURRENT,new RpcPrincipal(writer,[:]))
        context.run{adapter."$method"(request,observer)};output
    }
    def write(){AuthSsoProofWrite.newBuilder().setCommandId(UUID.randomUUID().toString()).setCodeDigest('a'*64).setCodeKeyId('key-v1')
        .setIssuer(ISSUER).setSubject('subject').setClientId('armoney-web').setUserSessionId('session').setAuthenticationSessionId('auth-session')
        .setIssuedAt(now.toString()).setExpiresAt(now.plusSeconds(120).toString()).setKind(AuthSsoProofKind.SSO_INTERACTIVE)
        .setEventId(AuthSsoWire.nullable(UUID.randomUUID().toString())).setPasswordAuthenticatedAt(AuthSsoWire.nullable(now.toString())).build()}
    def resolve(){AuthSsoProofResolve.newBuilder().setCodeDigest('a'*64).setCodeKeyId('key-v1').setIssuer(ISSUER).setSubject('subject').setClientId('armoney-web').setUserSessionId('session').build()}
    def lookup(){AuthSsoLookupRequest.newBuilder().setIssuer(ISSUER).setSubject('subject').setClientId('armoney-web').setUserSessionId('session')
        .addCandidates(AuthSsoKeyCandidate.newBuilder().setCodeKeyId('key-v1').setCodeDigest('a'*64)).build()}
    def snapshot(){new L.Snapshot(UUID.randomUUID(),'key-v1',UUID.randomUUID(),L.Kind.INTERACTIVE,true,now,now.plusSeconds(120))}
    def 'all nine bindings retain named method policies and no banking ACTIVE enrollment enum'(){
        expect:
        adapter.bindService().methods.size()==9
        adapter.bindService().methods*.methodDescriptor*.fullMethodName.toSet()==adapter.policies().keySet()
        AuthSsoRpcAdapter.configured(null,null,null).empty
    }
    def 'missing or other purpose writer cannot enter request scope'(){
        when:
        def result=invokeRpc('resolveLoginProof',resolve(),writer)
        then:
        Status.fromThrowable(result.error).code==Status.Code.UNAUTHENTICATED
        0 * proofs._
        where:
        writer << [null,'core','sso-provider']
    }
    def 'only explicit resolve MISSING is previous-key eligible and write MISSING is unavailable'(){
        given:
        proofRequest.resolve(_) >> {throw new L.Failure(error)}
        when:
        def result=invokeRpc('resolveLoginProof',resolve())
        then:
        result.reply.rejection.code==code
        where:
        error               | code
        L.Error.MISSING     | AuthSsoRejectionCode.SSO_PROOF_MISSING
        L.Error.UNAVAILABLE | AuthSsoRejectionCode.SSO_UNAVAILABLE
        L.Error.UNAUTHORIZED| AuthSsoRejectionCode.SSO_UNAUTHORIZED
        L.Error.CONFLICT    | AuthSsoRejectionCode.SSO_CONFLICT
        L.Error.EXPIRED     | AuthSsoRejectionCode.SSO_EXPIRED
        L.Error.RATE_LIMITED| AuthSsoRejectionCode.SSO_RATE_LIMITED
    }
    def 'write accepts typed snapshot and preserves required nullable event semantics'(){
        when:
        def result=invokeRpc('writeLoginProof',write())
        then:
        1 * proofRequest.write(_) >> snapshot()
        result.reply.proof.snapshot.hasLoginNoticeEligible()&&result.reply.proof.snapshot.loginNoticeEligible
        result.reply.proof.snapshot.hasEventId()
        result.reply.proof.state==AuthSsoProofState.SSO_RECORDED
        result.reply.proof.codeKeyId=='key-v1'
    }
    def 'write missing remains unavailable and never permits previous code key lookup'(){
        given:
        proofRequest.write(_) >> {throw new L.Failure(L.Error.MISSING)}
        expect:
        invokeRpc('writeLoginProof',write()).reply.rejection.code==AuthSsoRejectionCode.SSO_UNAVAILABLE
    }
    def 'missing nullable discriminator unknown kind and fractional input times reject after existing scope admission'(){
        given:
        def original=write()
        def invalid=switch(which){
            case 'missing-event'->original.toBuilder().clearEventId().build()
            case 'missing-null-discriminator'->original.toBuilder().setEventId(AuthSsoNullableText.defaultInstance).build()
            case 'false-null'->original.toBuilder().setEventId(AuthSsoNullableText.newBuilder().setNullValue(false)).build()
            case 'unknown-kind'->original.toBuilder().setKindValue(127).build()
            case 'fractional-time'->original.toBuilder().setIssuedAt('2026-11-29T00:00:00.001Z').build()
        }
        when:
        def result=invokeRpc('writeLoginProof',invalid)
        then:
        result.reply.rejection.code==AuthSsoRejectionCode.SSO_BAD_INPUT
        0 * proofRequest.write(_)
        where:
        which << ['missing-event','missing-null-discriminator','false-null','unknown-kind','fractional-time']
    }
    def 'reuse keeps explicit nulls and nil upper-case UUID semantics of existing HTTP domain'(){
        given:
        def original=write().toBuilder().setKind(AuthSsoProofKind.SSO_REUSE).setEventId(AuthSsoWire.nullable((String)null))
            .setPasswordAuthenticatedAt(AuthSsoWire.nullable((String)null)).setCommandId('00000000-0000-0000-0000-000000000000').build()
        def decoded=AuthSsoWire.write(original)
        expect:
        decoded.commandId()==new UUID(0,0)
        decoded.eventId()==null&&decoded.passwordAuthenticatedAt()==null
        AuthSsoWire.write(original.toBuilder().setCommandId('AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA').build()).commandId().toString()=='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
    }
    def 'stage reuse remains conflict and lookup missing never becomes proof missing'(){
        when:
        def rejected=invokeRpc('stageCodeIntent',write().toBuilder().setKind(AuthSsoProofKind.SSO_REUSE).setEventId(AuthSsoWire.nullable((String)null)).setPasswordAuthenticatedAt(AuthSsoWire.nullable((String)null)).build())
        then:
        rejected.reply.rejection.code==AuthSsoRejectionCode.SSO_CONFLICT
        0 * intentRequest.stage(_)
        when:
        def missing=invokeRpc('lookupCodeIntentKey',lookup())
        then:
        1 * keyRequest.lookup(_) >> {throw new CodeIntentKeyLookup.Failure(CodeIntentKeyLookup.Error.MISSING)}
        missing.reply.rejection.code==AuthSsoRejectionCode.SSO_INTENT_MISSING
    }
    def 'committed denial is emitted only after confirmation owner scope returns'(){
        given:
        def admission=Stub(CodeConfirmationStore.Admission){binding() >> new L.Binding(ISSUER,'subject','armoney-web','session');startedAt() >> now}
        confirmRequest.admit(_) >> admission
        confirmRequest.complete(_,_) >> CodeConfirmation.Outcome.denied()
        when:
        def result=invokeRpc('confirmCodeIntent',resolve())
        then:
        result.reply.rejection.code==AuthSsoRejectionCode.SSO_CONFLICT
        result.scopeReturned
    }
    def 'confirmation missing retains its own typed case'(){
        given:
        confirmRequest.admit(_) >> {throw new L.Failure(L.Error.MISSING)}
        expect:
        invokeRpc('confirmCodeIntent',resolve()).reply.rejection.code==AuthSsoRejectionCode.SSO_CONFIRMATION_MISSING
    }
}
