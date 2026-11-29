package com.arman.bank.authservice.infrastructure

import com.arman.bank.authservice.application.*
import com.arman.bank.authservice.domain.LoginProof
import com.arman.bank.rpc.auth.v1.*
import com.arman.bank.runtime.ServiceRuntime
import com.arman.bank.runtime.rpc.*
import spock.lang.Shared
import spock.lang.Specification
import java.net.http.*
import java.time.*

/** Real HTTP and mTLS gRPC codecs. Synthetic negative admission only, no database/session success. */
class ManagedBankingReplayTransportSpec extends Specification {
    @Shared RpcTestCertificates certificates
    def setupSpec(){certificates=new RpcTestCertificates()}
    def cleanupSpec(){certificates?.close()}
    def 'known managed replay is generic credential denial while operational failure remains unavailable over HTTP and mTLS'(){
        given:
        def store=Mock(AuthStore);def managedStore=Mock(ManagedBankingStore);def passwords=Mock(PasswordHasher)
        def profiles=Mock(RegistrationProfiles);def observations=Mock(CodeConfirmationObservations)
        def managed=new ManagedBankingService(true,managedStore,observations,{issuer,clientId->true} as ManagedBankingService.PairScope)
        def service=new AuthService(store,passwords,Clock.systemUTC(),profiles,managed,{issuer,clientId->false})
        def now=Instant.now()
        def context=new SsoTokens.TokenContext(SsoTokens.Metadata.present('armoney-web'),SsoTokens.Metadata.present('provider-session'),
            SsoTokens.Metadata.present(now),SsoTokens.Metadata.present(now.plusSeconds(120)),
            SsoTokens.Metadata.present(new SsoTokens.ProofClaims('interactive',UUID.randomUUID(),true)))
        def provider={token->new SsoTokens.Principal('https://issuer.example','subject','+971501234567','fixture@example.test',true,true,context)} as SsoTokens
        managedStore.inRequest(_) >> {throw new LoginProof.Failure(error)}
        def routes=new AuthRoutes(service,RpcTestCertificates.SERVICE_KEY,provider)
        def http=ServiceRuntime.start('auth-service',0,null,{config->routes.configure(config)})
        def client=HttpClient.newHttpClient()
        def host=RpcServerHost.start(certificates.config('server',[INTERNAL_GRPC_PORT:RpcTestCertificates.availablePort().toString()]),{true},[new AuthRpcAdapter(service,provider,routes)])
        def channel=RpcChannels.open(certificates.config('client'),new RpcEndpoint('localhost',host.port()))
        when:
        def request=HttpRequest.newBuilder(URI.create('http://127.0.0.1:'+http.port()+'/v1/auth/sso')).timeout(Duration.ofSeconds(5))
            .header('X-Service-Key',RpcTestCertificates.SERVICE_KEY).header('Content-Type','application/json')
            .POST(HttpRequest.BodyPublishers.ofString('{"access_token":"synthetic.provider.token"}')).build()
        def response=client.send(request,HttpResponse.BodyHandlers.ofString())
        def stub=RpcCalls.bounded(RpcCalls.withContext(AuthRpcGrpc.newBlockingStub(channel.channel()),null,null,'Bearer synthetic.provider.token'),Duration.ofSeconds(5))
        def reply=stub.exchangeSso(Empty.defaultInstance)
        then:
        response.statusCode()==status
        response.body()==body
        reply.hasRejection();reply.rejection.code==code;!reply.rejection.hasRetryAfterSeconds()
        0 * store.saveSession(*_);0 * store.saveHistoricalSession(*_);0 * store.externalIdentity(_)
        0 * profiles._;0 * observations._
        cleanup:channel?.close();host?.close();client?.close();http?.close()
        where:
        error                       | status | code                              | body
        LoginProof.Error.CONFLICT    | 401    | RejectionCode.INVALID_CREDENTIALS | '{"error":"invalid_credentials"}'
        LoginProof.Error.UNAVAILABLE | 503    | RejectionCode.SERVICE_UNAVAILABLE | '{"error":"service_unavailable"}'
    }
}
