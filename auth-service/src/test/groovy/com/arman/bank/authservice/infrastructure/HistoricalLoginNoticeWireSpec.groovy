package com.arman.bank.authservice.infrastructure

import com.arman.bank.authservice.application.*
import com.arman.bank.rpc.auth.v1.*
import com.arman.bank.rpc.sso.v1.*
import com.arman.bank.runtime.rpc.*
import com.google.protobuf.ByteString
import com.google.protobuf.UnknownFieldSet
import io.grpc.*
import io.grpc.stub.*
import spock.lang.Shared
import spock.lang.Specification
import java.nio.file.Path
import java.time.*
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.function.BiFunction

/** Real loopback gRPC/mTLS policy and codec acceptance. Registrar/contact business ports
 * are synthetic; durable owning PostgreSQL and actual provider acceptance are separate. */
class HistoricalLoginNoticeWireSpec extends Specification {
    @Shared RpcTestCertificates certificates
    static final String CANDIDATE_HEADER='x-armoney-historical-notice-candidate-key'
    static final String CONTACT_HEADER='x-armoney-notice-contact-key'
    static final Instant NOW=Instant.parse('2026-11-29T00:00:00Z')
    List<AutoCloseable> opened=[]
    AtomicInteger registrations=new AtomicInteger()
    def setupSpec(){certificates=new RpcTestCertificates()}
    def cleanupSpec(){certificates?.close()}
    def cleanup(){opened.reverseEach{it.close()}}
    def config(int port){
        def tls=certificates.environment('client',[:])
        def env=HistoricalLoginNoticeSpec.environment(Path.of(tls.RPC_TLS_KEYSTORE_LOCATION))+tls+[
            SSO_GRPC_TARGET:'localhost:'+port,SSO_INTROSPECTION_URL:'http://localhost:8080/sso/realms/armoney/protocol/openid-connect/token/introspect']
        new HistoricalNoticeConfiguration(env)
    }
    def candidateRequest(){def c=HistoricalLoginNoticeSpec.candidate();RegisterHistoricalNoticeCandidateRequest.newBuilder().setVersion(1)
        .setIssuer(c.issuer()).setSubject(c.subject()).setClientId(c.client()).setProviderSessionId(c.session()).setOriginalTokenJti(c.tokenId())
        .setTokenIssuedAt(c.tokenIssued().epochSecond).setTokenExpiresAt(c.tokenExpires().epochSecond).setEventId(c.event().toString()).setAuthenticatedAt(c.authenticated().toString())
        .setOriginalRedirectUri(c.redirect()).setContactKeyId(c.key()).setContactEligible(true).setRecipientCommitment(ByteString.copyFrom(c.commitment()))
        .setBindingDigest(ByteString.copyFrom(c.binding())).setRecoveryLocator(ByteString.copyFrom(c.locator())).build()}
    def ingress(){
        def settings=config(9090)
        BiFunction registrar={HistoricalNoticeCandidate c,Duration remaining->
            registrations.incrementAndGet()
            HistoricalNoticeCandidateAck.newBuilder().setVersion(1).setEventId(c.event().toString()).setTokenIdHash(ByteString.copyFrom(c.tokenHash()))
                .setCandidatePayloadHash(ByteString.copyFrom(c.payloadHash())).setBindingDigest(ByteString.copyFrom(c.binding())).setContactKeyId(c.key())
                .setRecipientCommitment(ByteString.copyFrom(c.commitment())).setEventCaptureDeadline(c.captureDeadline().toString()).build()
        } as BiFunction
        def adapter=new AuthHistoricalNoticeRpcAdapter(registrar,settings)
        def host=RpcServerHost.start(certificates.config('server',[INTERNAL_GRPC_PORT:RpcTestCertificates.availablePort().toString()]),{true},[adapter],adapter.policies()+[(io.grpc.health.v1.HealthGrpc.getCheckMethod().fullMethodName):RpcMethodPolicy.core(RpcTestCertificates.SERVICE_KEY)]);opened<<host
        [host:host,settings:settings]
    }
    def candidateStub(def server,String header=CANDIDATE_HEADER,String key=null,String identity='client',String hostname='localhost'){
        def policy = header == 'x-service-key' ? null : RpcClientMethodPolicy.purpose(header,key?:server.settings.candidateKey,8192,4096,Duration.ofSeconds(4))
        def channel = header == 'x-service-key' ? RpcChannels.open(certificates.config(identity),new RpcEndpoint(hostname,server.host.port())) :
            RpcChannels.openPurpose(certificates.config(identity),new RpcEndpoint(hostname,server.host.port()),[(AuthHistoricalNoticeRpcGrpc.getRegisterCandidateMethod().fullMethodName):policy]);opened<<channel
        RpcCalls.boundedPurpose(AuthHistoricalNoticeRpcGrpc.newBlockingStub(channel.channel()),Duration.ofSeconds(4))
    }
    def query(){new HistoricalNoticeContacts.Query(UUID.randomUUID(),'https://id.example.test/realms/armoney',UUID.randomUUID(),NOW,'provider-v1',([1]*32) as byte[],([2]*32) as byte[],([3]*64) as byte[])}
    def contactReply(HistoricalNoticeContactRequest r){HistoricalNoticeContactResponse.newBuilder().setRequestNonce(r.requestNonce).setIssuer(r.issuer).setEventId(r.eventId)
        .setAuthenticatedAt(r.authenticatedAt).setContactKeyId(r.contactKeyId).setBindingDigest(r.bindingDigest).setRecipientCommitment(r.recipientCommitment)
        .setVerified(VerifiedHistoricalNoticeContact.newBuilder().setCanonicalEmail('verified@example.test').setVerified(true).setObservedAt(NOW.toString()).setValidUntil(NOW.plusSeconds(5).toString())).build()}
    def contactServer(Closure reply){
        def policy=RpcMethodPolicy.purpose(CONTACT_HEADER,['auth-notice':['O'*48]],8192,4096,Duration.ofSeconds(4))
        def service=new SsoHistoricalNoticeRpcGrpc.SsoHistoricalNoticeRpcImplBase(){
            @Override void observeHistoricalNoticeContact(HistoricalNoticeContactRequest request,StreamObserver<HistoricalNoticeContactResponse> observer){
                try{observer.onNext(reply.call(request));observer.onCompleted()}catch(StatusRuntimeException failure){observer.onError(failure)}
            }
        }
        def host=RpcServerHost.start(certificates.config('server',[INTERNAL_GRPC_PORT:RpcTestCertificates.availablePort().toString()]),{true},[service],[(SsoHistoricalNoticeRpcGrpc.getObserveHistoricalNoticeContactMethod().fullMethodName):policy,(io.grpc.health.v1.HealthGrpc.getCheckMethod().fullMethodName):RpcMethodPolicy.core(RpcTestCertificates.SERVICE_KEY)]);opened<<host
        def client=new GrpcHistoricalNoticeContacts(config(host.port()),Clock.fixed(NOW,ZoneOffset.UTC));opened<<client
        [host:host,client:client]
    }
    def 'actual mTLS ingress derives the purpose writer and reaches the candidate parser once'(){
        given:def server=ingress();def request=candidateRequest()
        when:def result=candidateStub(server).registerCandidate(request)
        then:result.hasAck();result.ack.eventId==request.eventId;registrations.get()==1
    }
    def 'wrong missing or cross purpose credential and foreign identity metadata cannot invoke registration'(){
        given:def server=ingress();def stub=candidateStub(server,header,key)
        if(identity){def metadata=new Metadata();metadata.put(Metadata.Key.of('x-identity-spoof',Metadata.ASCII_STRING_MARSHALLER),UUID.randomUUID().toString());stub=stub.withInterceptors(MetadataUtils.newAttachHeadersInterceptor(metadata))}
        when:stub.registerCandidate(candidateRequest())
        then:def failure=thrown(StatusRuntimeException);failure.status.code==Status.Code.UNAUTHENTICATED;registrations.get()==0
        where:
        header           | key       | identity
        CANDIDATE_HEADER | 'W'*48    | false
        CONTACT_HEADER   | 'O'*48    | false
        'x-service-key'  | RpcTestCertificates.SERVICE_KEY | false
        CANDIDATE_HEADER | null      | true
    }
    def 'untrusted or absent client certificate and wrong server hostname fail real TLS before registration'(){
        given:def server=ingress();def stub=candidateStub(server,CANDIDATE_HEADER,null,identity,hostname)
        when:stub.registerCandidate(candidateRequest())
        then:def failure=thrown(StatusRuntimeException);failure.status.code==Status.Code.UNAVAILABLE;registrations.get()==0
        where:identity | hostname
        'untrusted' | 'localhost'
        'no-client-key' | 'localhost'
        'client' | '127.0.0.1'
    }
    def 'missing unknown and oversized candidate fields reject over actual authenticated wire'(){
        given:def server=ingress();def request=candidateRequest().toBuilder()
        switch(mutation){
            case 'missing':request.clearContactEligible();break
            case 'unknown':request.setUnknownFields(UnknownFieldSet.newBuilder().addField(100,UnknownFieldSet.Field.newBuilder().addVarint(1).build()).build());break
            case 'locator':request.setRecoveryLocator(ByteString.copyFrom(new byte[4097]));break
            case 'wire-limit':request.setRecoveryLocator(ByteString.copyFrom(new byte[8193]));break
        }
        when:candidateStub(server).registerCandidate(request.build())
        then:def failure=thrown(StatusRuntimeException);failure.status.code==expected;registrations.get()==0
        where:mutation | expected
        'missing' | Status.Code.INVALID_ARGUMENT
        'unknown' | Status.Code.INVALID_ARGUMENT
        'locator' | Status.Code.INVALID_ARGUMENT
        'wire-limit' | Status.Code.RESOURCE_EXHAUSTED
    }
    def 'real contact wire returns canonical verified result and preserves explicit semantic rejection'(){
        given:def peer=contactServer{r->contactReply(r)}
        when:def observed=peer.client.observe(query(),Duration.ofSeconds(4))
        then:observed.matched();observed.email()=='verified@example.test';observed.until()==NOW.plusSeconds(5)
        when:def denied=contactServer{r->contactReply(r).toBuilder().setRejected(HistoricalNoticeContactRejection.newBuilder().setCode(HistoricalNoticeContactRejectionCode.CONTACT_UNVERIFIED)).build()}
        def rejected=denied.client.observe(query(),Duration.ofSeconds(4))
        then:!rejected.matched();rejected.rejected()==HistoricalNoticeContacts.Rejection.CONTACT_UNVERIFIED
    }
    def 'contact echo outcome canonicalization and five second lease failures never become recipient authority'(){
        given:def peer=contactServer{r->
            def b=contactReply(r).toBuilder()
            switch(mutation){
                case 'empty':return HistoricalNoticeContactResponse.defaultInstance
                case 'outcome':b.clearOutcome();break
                case 'unknown':b.setUnknownFields(UnknownFieldSet.newBuilder().addField(100,UnknownFieldSet.Field.newBuilder().addVarint(1).build()).build());break
                case 'nonce':b.setRequestNonce(UUID.randomUUID().toString());break
                case 'event':b.setEventId(UUID.randomUUID().toString());break
                case 'digest':b.setBindingDigest(ByteString.copyFrom(new byte[32]));break
                case 'commitment':b.setRecipientCommitment(ByteString.copyFrom(new byte[32]));break
                case 'stale':b.setVerified(b.verified.toBuilder().setObservedAt(NOW.minusSeconds(6).toString()).setValidUntil(NOW.minusSeconds(1).toString()));break
                case 'lease':b.setVerified(b.verified.toBuilder().setValidUntil(NOW.plusSeconds(6).toString()));break
                case 'future':b.setVerified(b.verified.toBuilder().setObservedAt(NOW.plusSeconds(6).toString()).setValidUntil(NOW.plusSeconds(11).toString()));break
                case 'false':b.setVerified(b.verified.toBuilder().setVerified(false));break
                case 'email':b.setVerified(b.verified.toBuilder().setCanonicalEmail('UPPER@example.test'));break
                case 'enum':b.setRejected(HistoricalNoticeContactRejection.newBuilder().setCodeValue(99));break
            };b.build()
        }
        when:peer.client.observe(query(),Duration.ofSeconds(4))
        then:thrown(IllegalStateException)
        where:mutation<<['empty','outcome','unknown','nonce','event','digest','commitment','stale','lease','future','false','email','enum']
    }
    def 'provider transport outage stays unavailable with zero HTTP fallback'(){
        given:def peer=contactServer{r->throw Status.UNAVAILABLE.asRuntimeException()}
        def http=com.sun.net.httpserver.HttpServer.create(new InetSocketAddress('127.0.0.1',0),0);def calls=new AtomicInteger()
        http.createContext('/'){exchange->calls.incrementAndGet();exchange.sendResponseHeaders(503,-1);exchange.close()};http.start()
        def settings=HistoricalLoginNoticeSpec.environment(Path.of(certificates.environment('client',[:]).RPC_TLS_KEYSTORE_LOCATION))+certificates.environment('client',[:])+[
            SSO_GRPC_TARGET:'localhost:'+peer.host.port(),SSO_INTROSPECTION_URL:'http://localhost:'+http.address.port+'/protocol/openid-connect/token/introspect']
        def client=new GrpcHistoricalNoticeContacts(new HistoricalNoticeConfiguration(settings),Clock.fixed(NOW,ZoneOffset.UTC));opened<<client
        when:client.observe(query(),Duration.ofSeconds(4))
        then:thrown(IllegalStateException);calls.get()==0
        cleanup:http?.stop(0)
    }
}
