package com.arman.bank.authservice.infrastructure

import com.arman.bank.authservice.application.*
import com.arman.bank.authservice.domain.IdentityVerification.Flow
import com.arman.bank.authservice.domain.LoginProof
import com.arman.bank.rpc.auth.v1.*
import com.arman.bank.runtime.ServiceRuntime
import com.arman.bank.runtime.rpc.*
import spock.lang.Shared
import spock.lang.Specification
import java.net.http.*
import java.time.*
import java.util.concurrent.*
import java.util.concurrent.atomic.*

/** Actual owning PostgreSQL + HTTP/mTLS codecs; provider observations are synthetic.
 * Captured encrypted intents are not SMTP delivery or real-provider acceptance evidence. */
class ManagedBankingConcurrencyTransportIntegrationSpec extends Specification {
    @Shared RpcTestCertificates certificates
    ManagedBankingIntegrationSpec fixture
    def setupSpec(){certificates=new RpcTestCertificates()}
    def cleanupSpec(){certificates?.close()}
    def setup(){
        fixture=new ManagedBankingIntegrationSpec();fixture.grantsEnabled=true
        fixture.flow=new Flow(fixture.ISSUER,'concurrent-native-subject','armoney-web','root','tab',Base64.urlEncoder.withoutPadding().encodeToString(([3]*32) as byte[]))
        fixture.setup()
    }
    def cleanup(){fixture?.cleanup()}
    boolean responseHasToken(HttpResponse<String> response){
        try{return new com.fasterxml.jackson.databind.ObjectMapper().readTree(response.body()).has('access_token')}
        catch(com.fasterxml.jackson.core.JsonProcessingException ignored){return true} // Unknown response fails closed without printing it.
    }
    Map replyFacts(SessionReply reply){[rejected:reply.hasRejection(),session:reply.hasSession(),code:reply.hasRejection()?reply.rejection.code:null]}
    void awaitCredits(){
        long limit=System.nanoTime()+TimeUnit.SECONDS.toNanos(12)
        boolean full=false
        while(!full&&System.nanoTime()<limit){
            full=fixture.database.transaction{sql->
                def row=sql.fetchOne('select least(20,credits+greatest(0,extract(epoch from clock_timestamp()-refilled_at))*2)>=20 as full from sso_login_proof_admission where writer_hash=?',new Object[]{LoginProof.writerHash(fixture.WRITER)})
                row==null||Boolean.TRUE.equals(row.get('full',Boolean))
            }
            if(!full)Thread.sleep(25)
        }
        assert full:'Original shared admission credits did not naturally replenish'
    }
    def 'in flight exchange is unavailable and completed replay is denied without adopting an orphan #observerFails'(boolean observerFails){
        given:
        def original=fixture.confirmed();awaitCredits()
        def current=new AtomicReference(original);def entered=new CountDownLatch(1);def proceed=new CountDownLatch(1)
        def observations=new AtomicInteger()
        def pairs={issuer,clientId->issuer==fixture.ISSUER&&clientId=='armoney-web'} as ManagedBankingService.PairScope
        def store=new PostgresManagedBankingStore(fixture.database,fixture.bankingKeys(),pairs,fixture.WRITER,null,null,true)
        def consumer=new ManagedBankingService(true,store,{binding,start->
            if(observations.incrementAndGet()==1){
                entered.countDown();assert proceed.await(3,TimeUnit.SECONDS)
                if(observerFails)throw new LoginProof.Failure(LoginProof.Error.UNAVAILABLE)
            }
            fixture.committedFacts(binding)
        } as CodeConfirmationObservations,pairs)
        def service=new AuthService(new PostgresAuthStore(fixture.database),new Argon2Passwords(),Clock.systemUTC(),
            {id,phone->throw new AssertionError('Managed exchange must not provision profiles')} as RegistrationProfiles,consumer,{issuer,clientId->false})
        def provider={token->fixture.principal(current.get())} as SsoTokens
        def routes=new AuthRoutes(service,RpcTestCertificates.SERVICE_KEY,provider)
        def http=ServiceRuntime.start('auth-service',0,null,{config->routes.configure(config)})
        def client=HttpClient.newHttpClient()
        def host=RpcServerHost.start(certificates.config('server',[INTERNAL_GRPC_PORT:RpcTestCertificates.availablePort().toString()]),{true},[new AuthRpcAdapter(service,provider,routes)])
        def channel=RpcChannels.open(certificates.config('client'),new RpcEndpoint('localhost',host.port()))
        def stub=RpcCalls.bounded(RpcCalls.withContext(AuthRpcGrpc.newBlockingStub(channel.channel()),null,null,'Bearer synthetic.original.token'),Duration.ofSeconds(5))
        def request={->HttpRequest.newBuilder(URI.create('http://127.0.0.1:'+http.port()+'/v1/auth/sso')).timeout(Duration.ofSeconds(5))
            .header('X-Service-Key',RpcTestCertificates.SERVICE_KEY).header('Content-Type','application/json')
            .POST(HttpRequest.BodyPublishers.ofString('{"access_token":"synthetic.original.token"}')).build()}
        def executor=Executors.newSingleThreadExecutor()
        when:
        def first=executor.submit({client.send(request(),HttpResponse.BodyHandlers.ofString())} as Callable<HttpResponse<String>>)
        assert entered.await(2,TimeUnit.SECONDS)
        def pending=client.send(request(),HttpResponse.BodyHandlers.ofString())
        def pendingRpc=replyFacts(stub.exchangeSso(Empty.defaultInstance))
        then:
        pending.statusCode()==503;!responseHasToken(pending)
        pendingRpc.rejected;pendingRpc.code==RejectionCode.SERVICE_UNAVAILABLE;!pendingRpc.session
        observations.get()==1
        fixture.count('managed_banking_sessions')==0;fixture.count('managed_banking_event_consumptions')==0
        fixture.count('login_notification_outbox')==0;fixture.count('managed_banking_operations')==1
        when:
        proceed.countDown();def completed=first.get(5,TimeUnit.SECONDS)
        def repeated=client.send(request(),HttpResponse.BodyHandlers.ofString())
        def repeatedRpc=replyFacts(stub.exchangeSso(Empty.defaultInstance))
        then:
        completed.statusCode()==(observerFails?503:200)
        repeated.statusCode()==(observerFails?503:401);!responseHasToken(repeated)
        repeatedRpc.rejected;repeatedRpc.code==(observerFails?RejectionCode.SERVICE_UNAVAILABLE:RejectionCode.INVALID_CREDENTIALS);!repeatedRpc.session
        observations.get()==1
        fixture.count('managed_banking_sessions')==(observerFails?0:1)
        fixture.count('managed_banking_event_consumptions')==(observerFails?0:1)
        fixture.count('login_notification_outbox')==(observerFails?0:1)
        when:
        if(observerFails){
            assert !responseHasToken(completed)
            fixture.awaitReplayWindow();awaitCredits()
            def fresh=fixture.command();def staging=fixture.staged(fresh)
            def confirmed=fixture.confirmer(fixture.confirmations(staging)).confirm(fixture.WRITER,fixture.lookup(fresh))
            assert !confirmed.deniedCommitted()
            current.set(fresh)
            def recovered=client.send(request(),HttpResponse.BodyHandlers.ofString())
            assert recovered.statusCode()==200
        }
        then:
        fixture.count('managed_banking_sessions')==1;fixture.count('managed_banking_event_consumptions')==1
        fixture.count('login_notification_outbox')==1
        fixture.count('managed_banking_operations')==(observerFails?2:1)
        cleanup:
        proceed?.countDown();executor?.shutdownNow();executor?.awaitTermination(3,TimeUnit.SECONDS)
        channel?.close();host?.close();client?.close();http?.close()
        where:observerFails<<[false,true]
    }
}
