package com.arman.bank.appgateway

import com.arman.bank.runtime.rpc.RpcTestCertificates
import spock.lang.*
import javax.net.ssl.*
import java.nio.file.*
import java.security.KeyStore
import java.util.concurrent.*
import java.util.concurrent.atomic.*

/** Real ephemeral mutual TLS and TCP faults. This fixture does NOT execute Redis Lua. */
class RedisGatewayAdmissionSpec extends Specification {
    @Shared RpcTestCertificates certificates
    Path directory
    SSLServerSocket listener
    ExecutorService server
    final Set<Socket> sockets = ConcurrentHashMap.newKeySet()
    final AtomicInteger gates = new AtomicInteger(), connects = new AtomicInteger()
    final AtomicInteger admissions = new AtomicInteger()
    volatile String mode = 'allow'
    RedisGatewayAdmission quota
    Map env
    def setupSpec() { certificates = new RpcTestCertificates() }
    def cleanupSpec() { certificates?.close() }
    def setup() {
        directory = Files.createTempDirectory('armoney-quota-client-spec-')
        def tlsEnv = certificates.environment('server',[:])
        listener = (SSLServerSocket) context(tlsEnv).serverSocketFactory.createServerSocket(0,16,InetAddress.getByName('127.0.0.1'))
        listener.needClientAuth = true
        server = Executors.newFixedThreadPool(5,{ r -> Thread.ofPlatform().daemon(true).name('synthetic-quota-server').unstarted(r) } as ThreadFactory)
        server.submit({ ->
            while (!listener.closed) {
                try {
                    def socket = listener.accept(); sockets.add(socket); connects.incrementAndGet()
                    server.submit({ -> serve(socket) } as Runnable)
                } catch (IOException closed) { break }
            }
        } as Runnable)
        env = environment('client')
    }
    Map environment(String store) {
        def rpc = certificates.environment(store,[:])
        def values = [GATEWAY_QUOTA_REDIS_ENABLED:'true',GATEWAY_REPLICATED:'true',GATEWAY_INSTANCE_ID:'g1',
            GATEWAY_QUOTA_REDIS_HOST:'localhost',GATEWAY_QUOTA_REDIS_PORT:listener.localPort.toString(),GATEWAY_QUOTA_REDIS_USERNAME:'synthetic-gateway',
            GATEWAY_QUOTA_REDIS_TLS_TRUSTSTORE_LOCATION:rpc.RPC_TLS_TRUSTSTORE_LOCATION,GATEWAY_QUOTA_REDIS_TLS_KEYSTORE_LOCATION:rpc.RPC_TLS_KEYSTORE_LOCATION]
        [GATEWAY_QUOTA_REDIS_PASSWORD_FILE:'synthetic-quota-password-0123456789012345',
         GATEWAY_QUOTA_REDIS_TLS_TRUSTSTORE_PASSWORD_FILE:rpc.RPC_TLS_TRUSTSTORE_PASSWORD,
         GATEWAY_QUOTA_REDIS_TLS_KEYSTORE_PASSWORD_FILE:rpc.RPC_TLS_KEYSTORE_PASSWORD,
         GATEWAY_QUOTA_REDIS_TLS_KEY_PASSWORD_FILE:rpc.RPC_TLS_KEY_PASSWORD,
         GATEWAY_QUOTA_OWNER_HMAC_KEY_FILE:Base64.encoder.encodeToString(new byte[32])].each { key,value ->
            def file = directory.resolve(store+'-'+key); Files.writeString(file,value.toString()); values[key] = file.toString()
        }
        values
    }
    static SSLContext context(Map env) {
        def keys = KeyStore.getInstance('PKCS12'), trust = KeyStore.getInstance('PKCS12')
        Files.newInputStream(Path.of(env.RPC_TLS_KEYSTORE_LOCATION)).withCloseable { keys.load(it,env.RPC_TLS_KEYSTORE_PASSWORD.toCharArray()) }
        Files.newInputStream(Path.of(env.RPC_TLS_TRUSTSTORE_LOCATION)).withCloseable { trust.load(it,env.RPC_TLS_TRUSTSTORE_PASSWORD.toCharArray()) }
        def km = KeyManagerFactory.getInstance(KeyManagerFactory.defaultAlgorithm); km.init(keys,env.RPC_TLS_KEY_PASSWORD.toCharArray())
        def tm = TrustManagerFactory.getInstance(TrustManagerFactory.defaultAlgorithm); tm.init(trust)
        def context = SSLContext.getInstance('TLS'); context.init(km.keyManagers,tm.trustManagers,null); context
    }
    void serve(Socket socket) {
        try {
            socket.tcpNoDelay = true
            while (!socket.closed) {
                def parts = (List) QuotaResp.read(socket.inputStream)
                if (parts[0] == 'EVALSHA') {
                    gates.incrementAndGet(); admissions.incrementAndGet()
                    if (mode == 'drop') { socket.close(); return }
                    if (mode == 'stall') { new CountDownLatch(1).await(500,TimeUnit.MILLISECONDS); continue }
                    if (mode == 'oom') { reply(socket,'-OOM synthetic\r\n'); continue }
                    if (mode == 'malformed') { reply(socket,'*3\r\n:01\r\n:0\r\n:0\r\n'); continue }
                    long now = System.currentTimeMillis()*1000
                    reply(socket,"*3\r\n:${mode == 'deny' ? 0 : 1}\r\n:${now}\r\n:${(long)(now/60000000L)}\r\n")
                } else if (parts[0] == 'AUTH') reply(socket,'+OK\r\n')
                else if (parts[0] == 'TYPE') reply(socket,parts[1] == RedisGatewayAdmission.OWNERS ? '+none\r\n' : '+hash\r\n')
                else if (parts[0] == 'PTTL') reply(socket,parts[1] == RedisGatewayAdmission.OWNERS ? ':-2\r\n' : ':-1\r\n')
                else if (parts[0] == 'HLEN') reply(socket,parts[1] == RedisGatewayAdmission.META ? ':4\r\n' : parts[1] == RedisGatewayAdmission.STATE ? ':5\r\n' : ':0\r\n')
                else if (parts[0] == 'SCRIPT') reply(socket,'*1\r\n:1\r\n')
                else if (parts[0] == 'TIME') {
                    long now = System.currentTimeMillis()*1000
                    bulkArray(socket,[(long)(now/1000000),now%1000000])
                } else if (parts[0] == 'HMGET' && parts[1] == RedisGatewayAdmission.META) bulkArray(socket,['1','a'*32,RedisGatewayAdmission.scriptSha(),'0'])
                else if (parts[0] == 'HMGET' && parts[1] == RedisGatewayAdmission.STATE) {
                    long now = System.currentTimeMillis()*1000
                    bulkArray(socket,['ACTIVE',0,0,0,0])
                } else { socket.close(); return }
            }
        } catch (Exception ignored) { /* Synthetic peer disconnect/negative TLS, never log messages. */ }
        finally { sockets.remove(socket); try { socket.close() } catch (IOException ignored) {} }
    }
    void reply(Socket socket, String value) {
        byte[] bytes = value.getBytes('US-ASCII')
        if (mode == 'fragment') for (byte b : bytes) socket.outputStream.write(b)
        else socket.outputStream.write(bytes)
        socket.outputStream.flush()
    }
    void bulkArray(Socket socket,List values) {
        reply(socket,'*'+values.size()+'\r\n'+values.collect { def s=it.toString(); '$'+s.length()+'\r\n'+s+'\r\n' }.join(''))
    }
    boolean awaitReady() {
        long deadline = System.nanoTime()+TimeUnit.SECONDS.toNanos(5)
        while (!quota.ready() && System.nanoTime()<deadline) Thread.sleep(10)
        quota.ready()
    }
    def cleanup() {
        quota?.close(); listener?.close(); sockets.each { try { it.close() } catch (IOException ignored) {} }; server?.shutdownNow()
        server?.awaitTermination(1,TimeUnit.SECONDS)
        if (directory != null) Files.walk(directory).withCloseable { stream -> stream.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
    def 'ready mTLS connection performs one exact admission and fragmented reply retains integer precision'() {
        given:
        mode='fragment'; quota=new RedisGatewayAdmission(GatewayQuotaConfiguration.from(env))
        expect: awaitReady()
        when: def result=quota.authAttempt()
        then:
        result==GatewayAdmission.Decision.ALLOW
        gates.get()==1
        quota.ownerDigest(UUID.fromString('abcdef12-1234-1234-1234-123456789abc')).matches('[A-Za-z0-9_-]{43}')
    }
    def 'dropped reply OOM malformed and stalled response deny without retry or late permit: #fault'() {
        given:
        quota=new RedisGatewayAdmission(GatewayQuotaConfiguration.from(env)); assert awaitReady(); mode=fault
        when:
        long start=System.nanoTime(); def result=quota.authAttempt(); long elapsed=System.nanoTime()-start
        then:
        result==GatewayAdmission.Decision.UNAVAILABLE
        gates.get()==1
        elapsed<TimeUnit.MILLISECONDS.toNanos(250) // Scheduling tolerance; source deadline itself is exactly100ms.
        cleanup: mode='allow'
        where: fault << ['drop','oom','malformed','stall']
    }
    def 'unknown SAN or untrusted client never publishes a ready connection or sends admission: #fault'() {
        given:
        def settings=fault=='client' ? environment('stranger.p12') : new HashMap(env)
        if(fault=='hostname')settings.GATEWAY_QUOTA_REDIS_HOST='127.0.0.1'
        quota=new RedisGatewayAdmission(GatewayQuotaConfiguration.from(settings))
        when:
        Thread.sleep(400)
        def result=quota.authAttempt()
        then:
        !quota.ready() && result==GatewayAdmission.Decision.UNAVAILABLE
        gates.get()==0
        where: fault << ['client','hostname']
    }
    def 'empty ready pool returns unavailable without a request connection or script attempt'() {
        given:
        listener.close()
        quota=new RedisGatewayAdmission(GatewayQuotaConfiguration.from(env))
        when: def result=quota.authAttempt()
        then: result==GatewayAdmission.Decision.UNAVAILABLE && gates.get()==0
    }
}
