package com.arman.bank.authservice.infrastructure

import spock.lang.*
import javax.net.ssl.*
import java.nio.file.*
import java.security.KeyStore
import java.net.http.*
import java.time.Duration
import java.util.concurrent.*

/** Actual child restart and actual local SMTP failure/recovery, isolated PostgreSQL.
 * Provider observations are synthetic; this does not establish AuthMain/provider wiring. */
class LoginNotificationProcessesIntegrationSpec extends Specification {
    @TempDir Path directory
    ManagedBankingIntegrationSpec fixture
    def input
    Process child
    HttpClient client=HttpClient.newHttpClient()
    SSLContext tls
    Path keys
    int smtpPort
    List<Path> logs=[]
    Sink sink
    String failureCategory='NONE'
    def setup(){
        fixture=new ManagedBankingIntegrationSpec()
        fixture.grantsEnabled=true
        fixture.flow=new com.arman.bank.authservice.domain.IdentityVerification.Flow(fixture.ISSUER,'new-subject','armoney-web','root','tab',Base64.urlEncoder.withoutPadding().encodeToString(([3]*32) as byte[]))
        fixture.setup();input=fixture.confirmed()
        keys=directory.resolve('ephemeral.p12')
        def executable=Path.of(System.getProperty('java.home'),'bin',System.getProperty('os.name').startsWith('Windows')?'keytool.exe':'keytool')
        def generator=new ProcessBuilder(executable.toString(),'-genkeypair','-alias','fixture','-keyalg','RSA','-keysize','2048','-storetype','PKCS12','-keystore',keys.toString(),'-storepass','synthetic-password','-keypass','synthetic-password','-dname','CN=localhost','-ext','SAN=dns:localhost','-validity','2','-noprompt').redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start()
        try{assert generator.waitFor(30,TimeUnit.SECONDS);assert generator.exitValue()==0}finally{if(generator.alive){generator.destroyForcibly();assert generator.waitFor(5,TimeUnit.SECONDS)}}
        def store=KeyStore.getInstance('PKCS12');Files.newInputStream(keys).withCloseable{store.load(it,'synthetic-password'.toCharArray())}
        def km=KeyManagerFactory.getInstance(KeyManagerFactory.defaultAlgorithm);km.init(store,'synthetic-password'.toCharArray())
        tls=SSLContext.getInstance('TLS');tls.init(km.keyManagers,null,null)
        new ServerSocket(0,0,InetAddress.loopbackAddress).withCloseable{smtpPort=it.localPort}
    }
    def cleanup(){try{stop()}finally{try{sink?.close()}finally{try{client?.close()}finally{fixture?.cleanup()}}}}
    void stop(){if(child!=null){child.destroyForcibly();assert child.waitFor(8,TimeUnit.SECONDS);child=null}}
    int start(){
        int port;new ServerSocket(0,0,InetAddress.loopbackAddress).withCloseable{port=it.localPort}
        def java=Path.of(System.getProperty('java.home'),'bin',System.getProperty('os.name').startsWith('Windows')?'java.exe':'java')
        String cp=Path.of('build/classes/java/test').toAbsolutePath().toString()+File.pathSeparator+Path.of('build/install/auth-service/lib').toAbsolutePath()+File.separator+'*'
        def builder=new ProcessBuilder(java.toString(),'-Xms32m','-Xmx256m','-cp',cp,'com.arman.bank.authservice.infrastructure.LoginNotificationProcessFixture')
        def env=builder.environment();env.clear()
        // Preserve only OS necessities; no inherited service/provider/operator credentials.
        ['SystemRoot','WINDIR','TEMP','TMP','PATH'].each{if(System.getenv(it)!=null)env[it]=System.getenv(it)}
        env.putAll([DB_URL:fixture.postgres.jdbcUrl,DB_USER:fixture.postgres.username,DB_PASSWORD:fixture.postgres.password,PORT:port.toString(),FIXTURE_TRUST:keys.toString(),FIXTURE_SMTP_PORT:smtpPort.toString(),FIXTURE_ISSUED:input.issuedAt().toString(),FIXTURE_EXPIRES:input.expiresAt().toString(),FIXTURE_EVENT:input.eventId().toString()])
        Path log=directory.resolve('child-'+logs.size()+'.log');logs.add(log)
        child=builder.redirectErrorStream(true).redirectOutput(log.toFile()).start()
        await(30){child.alive&&request(port,'ready','GET')==200}
        port
    }
    int request(int port,String path,String method='POST'){
        try{def response=client.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:${port}/${path}")).timeout(Duration.ofSeconds(3)).method(method,HttpRequest.BodyPublishers.noBody()).build(),HttpResponse.BodyHandlers.discarding());failureCategory=response.headers().firstValue('X-Fixture-Failure').orElse('NONE');response.statusCode()}catch(IOException ignored){0}
    }
    static void await(int seconds,Closure condition,Closure diagnostics={[:]}){
        long end=System.nanoTime()+TimeUnit.SECONDS.toNanos(seconds)
        while(true){
            // PENDING is transient: accept the observed state instead of probing it again.
            if(condition.call())return
            assert System.nanoTime()<end:[category:'AWAIT_TIMEOUT',outbox:diagnostics.call()]
            Thread.sleep(100)
        }
    }
    Map safeState(){def current=row();[state:current?.state in ['PENDING','LEASED','SENT','DEAD','EXPIRED','SKIPPED']?current.state:'ABSENT_OR_OTHER',attempts:current?.attempts instanceof Number?current.attempts:-1]}
    def row(){fixture.row('login_notification_outbox')}
    def 'SMTP outage leaves authenticated session usable and actual restarted child recovers one encrypted notice'(){
        given:
        int probes=0
        await(1){++probes==1}
        assert probes==1 // The next observation would be false; observed success must stand.
        boolean rejectedTimeout=false
        try{await(0){false}}catch(AssertionError expected){rejectedTimeout=true}
        assert rejectedTimeout // A predicate never observed true must still fail.
        int port=start()
        when:
        ['refresh','missing-proof','wrong-session','unknown-email'].each{assert request(port,'negative/'+it)==401}
        assert fixture.count('login_notification_outbox')==0
        assert fixture.count('managed_banking_sessions')==0
        assert request(port,'login')==200:failureCategory
        then:
        await(12,{def observed=row();observed?.state=='PENDING'&&observed.attempts>=1},{safeState()})
        row().ciphertext!=null
        request(port,'validate')==200
        request(port,'replay')==401
        fixture.count('login_notification_outbox')==1
        when:
        stop();sink=new Sink(tls,smtpPort);start()
        then:
        await(25){row().state=='SENT'}
        row().ciphertext==null
        sink.accepted.get()==1
        sink.authenticated
        sink.failure==null
        when:Thread.sleep(4500)
        then:sink.accepted.get()==1;fixture.count('managed_banking_sessions')==1;fixture.count('login_notification_outbox')==1
    }
    def 'killed worker leaves real lease that expires naturally before restarted child recovers'(){
        given:sink=new Sink(tls,smtpPort,true);int port=start()
        when:assert request(port,'login')==200:failureCategory
        then:await(8){row()?.state=='LEASED'&&row().profile_frozen&&sink.connected}
        when:
        UUID previous=row().lease_id
        stop();sink.close();sink=new Sink(tls,smtpPort);start()
        then:
        await(75){row().state=='SENT'}
        row().attempts==2
        row().lease_id==null
        previous!=null
        row().ciphertext==null
        sink.accepted.get()==1
        sink.authenticated
        sink.failure==null
        fixture.count('managed_banking_event_consumptions')==1
        fixture.count('login_notification_outbox')==1
    }
    static class Sink implements AutoCloseable {
        ServerSocket server
        volatile Socket socket
        volatile boolean connected,authenticated,closed
        volatile Throwable failure
        def accepted=new java.util.concurrent.atomic.AtomicInteger()
        Thread thread
        Sink(SSLContext tls,int port,boolean stall=false){
            server=new ServerSocket();server.reuseAddress=true;server.bind(new InetSocketAddress('127.0.0.1',port));server.soTimeout=1000
            thread=Thread.startVirtualThread{
                while(!closed){
                    try{
                        socket=server.accept();socket.soTimeout=10000;connected=true
                        if(stall){while(!closed&&socket.inputStream.read()!=-1){};continue}
                        def reader=socket.inputStream.newReader('UTF-8');def writer=socket.outputStream.newWriter('UTF-8')
                        def reply={String s->writer.write(s+'\r\n');writer.flush()}
                        reply('220 synthetic SMTP')
                        String line
                        while((line=reader.readLine())!=null){
                            if(line.startsWith('EHLO ')){reply('250-localhost');if(!(socket instanceof SSLSocket))reply('250-STARTTLS');reply('250 AUTH PLAIN')}
                            else if(line=='STARTTLS'){
                                reply('220 TLS');socket=tls.socketFactory.createSocket(socket,'localhost',port,true);((SSLSocket)socket).useClientMode=false;((SSLSocket)socket).startHandshake()
                                reader=socket.inputStream.newReader('UTF-8');writer=socket.outputStream.newWriter('UTF-8')
                            }else if(line.startsWith('AUTH PLAIN ')){
                                assert socket instanceof SSLSocket
                                def fields=new String(Base64.decoder.decode(line.substring(11)),'UTF-8').split('\u0000',-1).toList()
                                authenticated=fields in [['','synthetic-user','synthetic-password'],['synthetic-user','synthetic-user','synthetic-password']]
                                assert authenticated;reply('235 accepted')
                            }else if(line.startsWith('MAIL FROM:')||line.startsWith('RCPT TO:')){assert authenticated;reply('250 accepted')}
                            else if(line=='DATA'){
                                reply('354 content');def lines=[];while((line=reader.readLine())!=null&&line!='.')lines.add(line)
                                assert line=='.';assert lines.join('\n').contains('ArMoney');accepted.incrementAndGet();reply('250 accepted')
                            }else if(line=='QUIT')break
                            else if(line=='RSET')reply('250 reset')
                            else throw new IllegalStateException('Unexpected synthetic protocol operation')
                        }
                    }catch(SocketTimeoutException ignored){}catch(SocketException ignored){if(!closed)failure=new IllegalStateException('Unexpected synthetic socket failure')}
                    catch(Throwable problem){failure=new IllegalStateException('Synthetic SMTP protocol failed')}
                    finally{socket?.close()}
                }
            }
        }
        void close(){closed=true;socket?.close();server.close();thread.join(5000);assert !thread.alive}
    }
}
