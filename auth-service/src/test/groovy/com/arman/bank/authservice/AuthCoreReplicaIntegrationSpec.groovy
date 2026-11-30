package com.arman.bank.authservice

import com.arman.bank.runtime.Database
import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import org.testcontainers.containers.PostgreSQLContainer
import spock.lang.Specification
import java.net.http.*
import java.nio.file.*
import java.sql.DriverManager
import java.time.Duration
import java.util.concurrent.*

/** Actual primary/secondary AuthMain JVMs share isolated owning PG; UserMain owns a separate database.
 * No fixed operator ports, inherited authority material, or positive provider/financial mocks. */
class AuthCoreReplicaIntegrationSpec extends Specification {
    static final String KEY='synthetic-replica-core-service-key-32'
    PostgreSQLContainer postgres
    Database database
    HttpClient client=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build()
    List<Process> processes=[]
    List<Path> logs=[]
    def setup(){
        postgres=new PostgreSQLContainer('postgres:17.6-alpine');postgres.start()
        database=new Database(postgres.jdbcUrl,postgres.username,postgres.password)
        DriverManager.getConnection(postgres.jdbcUrl,postgres.username,postgres.password).withCloseable{c->c.createStatement().withCloseable{it.execute('create database user_replica_fixture')}}
    }
    def cleanup(){
        processes.each{it.destroy()}
        processes.each{if(!it.waitFor(8,TimeUnit.SECONDS)){it.destroyForcibly();assert it.waitFor(5,TimeUnit.SECONDS)}}
        client.close();database?.close();postgres?.stop();logs.each{Files.deleteIfExists(it)}
    }
    int start(String module,String main,String jdbc,Map extra=[:]){
        int port
        new ServerSocket(0,0,InetAddress.loopbackAddress).withCloseable{port=it.localPort}
        Path lib=Path.of('..',module,'build','install',module,'lib').toAbsolutePath().normalize()
        assert Files.isDirectory(lib)
        def executable=Path.of(System.getProperty('java.home'),'bin',System.getProperty('os.name').toLowerCase().contains('win')?'java.exe':'java').toString()
        def builder=new ProcessBuilder(executable,'-Xms32m','-Xmx256m','-cp',lib.toString()+File.separator+'*',main)
        def env=builder.environment()
        env.keySet().removeIf{it.startsWith('AUTH_')||it.startsWith('SSO_')||it.startsWith('VERIFICATION_')||it.startsWith('ARMONEY_')||it.startsWith('INTERNAL_')||it.startsWith('USER_')||it.startsWith('DB_')}
        env.putAll([DB_URL:jdbc,DB_USER:postgres.username,DB_PASSWORD:postgres.password,PORT:port.toString(),INTERNAL_AUTH_KEY:KEY]+extra)
        Path log=Files.createTempFile('auth-replica-fixture-','.log');logs.add(log)
        def process=builder.redirectErrorStream(true).redirectOutput(log.toFile()).start();processes.add(process)
        long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(45)
        boolean ready=false
        while(process.alive&&!ready&&System.nanoTime()<deadline){
            try{ready=client.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:${port}/health/ready")).timeout(Duration.ofSeconds(1)).GET().build(),HttpResponse.BodyHandlers.discarding()).statusCode()==200}
            catch(IOException ignored){}
            if(!ready)Thread.sleep(50)
        }
        assert ready:'Actual service process failed readiness; child log retained locally until cleanup'
        port
    }
    HttpResponse<String> request(int port,String path,String method='GET',Map body=null,String token=null){
        def builder=HttpRequest.newBuilder(URI.create("http://127.0.0.1:${port}${path}")).timeout(Duration.ofSeconds(12)).header('X-Service-Key',KEY)
        if(token!=null)builder.header('Authorization','Bearer '+token)
        if(body!=null)builder.header('Content-Type','application/json')
        client.send(builder.method(method,body==null?HttpRequest.BodyPublishers.noBody():HttpRequest.BodyPublishers.ofString(JsonOutput.toJson(body))).build(),HttpResponse.BodyHandlers.ofString())
    }
    def 'sessions and revocation cross actual replica processes and duplicate registration remains unique'(){
        given:
        int user=start('user-service','com.arman.bank.userservice.Main',postgres.jdbcUrl.replace('/test','/user_replica_fixture'))
        def common=[USER_BASE_URL:"http://127.0.0.1:${user}".toString()]
        int a=start('auth-service','com.arman.bank.authservice.Main',postgres.jdbcUrl,common+[AUTH_REPLICA_ROLE:'primary'])
        int b=start('auth-service','com.arman.bank.authservice.Main',postgres.jdbcUrl,common+[AUTH_REPLICA_ROLE:'secondary'])
        def credentials=[email:'replica@example.test',password:'synthetic replica password 123',phone_number:'+971501234567']
        def executor=Executors.newFixedThreadPool(2)
        when:
        def futures=[a,b].collect{int port->executor.submit({request(port,'/v1/auth/register','POST',credentials).statusCode()} as Callable<Integer>)}
        def statuses=futures.collect{it.get(20,TimeUnit.SECONDS)}
        then:
        statuses.every{it==202 || it==409}
        statuses.contains(202)
        database.transaction{it.fetchOne('select count(*) as n from identities where email=?',credentials.email).get('n',Integer)}==1
        when:
        def login=request(a,'/v1/auth/login','POST',[email:credentials.email,password:credentials.password])
        then:login.statusCode()==200
        when:
        String token=new JsonSlurper().parseText(login.body()).access_token
        def me=request(b,'/v1/auth/me','GET',null,token)
        then:
        me.statusCode()==200
        database.transaction{it.fetchOne('select count(*) as n from sessions where token_hash=?',token).get('n',Integer)}==0
        when:def logout=request(b,'/v1/auth/logout','POST',null,token)
        then:logout.statusCode()==204
        request(a,'/v1/auth/me','GET',null,token).statusCode()==401
        request(b,'/v1/auth/login','POST',[email:'unknown@example.test',password:credentials.password]).statusCode()==401
        cleanup:
        executor.shutdownNow();assert executor.awaitTermination(5,TimeUnit.SECONDS)
    }
    def 'secondary managed owner validates with shared authority keys and observer while all maintenance starts remain zero'(){
        given:
        def fixture=new com.arman.bank.authservice.infrastructure.ManagedBankingIntegrationSpec()
        fixture.database=database
        fixture.grantsEnabled=true
        fixture.flow=new com.arman.bank.authservice.domain.IdentityVerification.Flow(fixture.ISSUER,'replica-managed-subject','armoney-web','root','tab',Base64.urlEncoder.withoutPadding().encodeToString(([3]*32) as byte[]))
        fixture.crypto=new com.arman.bank.authservice.infrastructure.VerificationCrypto('test',[test:([11]*32) as byte[]],[test:([22]*32) as byte[]])
        fixture.wire()
        def input=fixture.confirmed()
        def session=fixture.consumer().exchange('replica-managed-fixture',fixture.principal(input))
        int observations=0,starts=0,closed=0
        def secondary=fixture.consumer({binding,start->observations++;fixture.committedFacts(binding)})
        def owner=new Main.ManagedResources(secondary,{starts++} as Runnable,{closed++} as Runnable)
        when:
        com.arman.bank.authservice.infrastructure.AuthReplicaRole.SECONDARY.startBackgroundWorkers(owner::start)
        def identity=owner.service().validate('Bearer '+session.accessToken())
        then:
        identity==fixture.row('managed_registration_principals').identity_id
        observations==1
        starts==0
        when:owner.close();owner.close()
        then:closed==1;starts==0
        cleanup:owner?.close()
    }
}