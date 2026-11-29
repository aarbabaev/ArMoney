package com.arman.bank.paymentservice

import com.arman.bank.paymentservice.application.*
import com.arman.bank.paymentservice.infrastructure.*
import com.arman.bank.paymentservice.domain.*
import com.arman.bank.runtime.*
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.testcontainers.containers.GenericContainer
import org.testcontainers.containers.PostgreSQLContainer
import org.testcontainers.containers.wait.strategy.Wait
import org.testcontainers.utility.DockerImageName
import org.testcontainers.utility.MountableFile
import redis.clients.jedis.*
import spock.lang.*
import spock.util.concurrent.PollingConditions

import java.net.http.*
import java.nio.charset.StandardCharsets
import java.nio.file.*
import java.security.KeyStore
import java.sql.DriverManager
import java.time.*
import java.util.concurrent.*
import java.util.concurrent.atomic.AtomicInteger

/** Real isolated PostgreSQL + mTLS Redis. Synthetic status fixtures test projections, never money movement. */
class HistoryCacheIntegrationSpec extends Specification {
    static final String KEY = HistoryCacheSpec.KEY
    @Shared PostgreSQLContainer pg
    @Shared Database db
    @Shared HistoryCacheRedisFixture redisFixture
    PostgresPayments store
    PostgresHistoryVersion versions
    RedisHistoryCache entries
    RedisClient inspector
    CachedPaymentHistory cache
    ServiceRuntime runtime
    HttpClient http
    UUID alice = UUID.randomUUID(), bob = UUID.randomUUID(), stranger = UUID.randomUUID()

    def 'Kafka terminal decision invalidates a warmed history projection and captures SMS in the same transaction'() {
        given:
        assert cache.history(alice).empty
        def kafkaPayments = new PostgresPayments(db, true)
        def request = new PaymentRequest(UUID.randomUUID(), bob, '+971501234567', 'AED', 125L)
        def p = kafkaPayments.create(alice, 'cached-saga', request,
            new PaymentPeers.Mapping(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID()))
        assert cache.history(alice)*.status() == ['PENDING']
        assert cache.history(alice)*.status() == ['PENDING']
        assert cache.history(bob).empty
        def bytes = db.transaction { it.fetchOne("select payload from payment_message_outbox where payment_id=? and message_type='PostTransfer'", p.id()).get('payload', byte[]) }
        def result = InternalHttp.JSON.readValue(bytes, Map)
        result.causation_id = result.event_id
        result.event_id = UUID.randomUUID().toString()
        result.producer = 'ledger-service'
        result.message_type = 'TransferResult'
        result.payload.outcome = 'INSUFFICIENT_FUNDS'
        def wire = InternalHttp.JSON.writeValueAsBytes(result)
        def sagas = new PostgresPaymentSaga(db)
        when:
        sagas.receive(SagaMessages.RESULTS, 0, 0, p.id().toString(), wire)
        sagas.receive(SagaMessages.RESULTS, 0, 1, p.id().toString(), wire)
        then:
        versions.applyAsLong(alice) == 2L
        versions.applyAsLong(bob) == 2L
        cache.history(alice)*.status() == ['REJECTED']
        cache.history(bob).empty
        kafkaPayments.visible(alice, p.id()).get().rejectionReason() == 'INSUFFICIENT_FUNDS'
        db.transaction { it.fetchCount(org.jooq.impl.DSL.table('sms_outbox')) } == 1
        db.transaction { it.fetchCount(org.jooq.impl.DSL.table('email_outbox')) } == 1
        kafkaPayments.claim().empty
    }
    def setupSpec() {
        try {
            pg = new PostgreSQLContainer('postgres:17.6-alpine')
            pg.start()
            db = new Database(pg.jdbcUrl, pg.username, pg.password)
            redisFixture = new HistoryCacheRedisFixture()
            redisFixture.start()
        } catch (Throwable failure) {
            try { redisFixture?.close() } finally { try { db?.close() } finally { pg?.stop() } }
            throw failure
        }
    }
    def cleanupSpec() {
        try { redisFixture?.close() } finally { try { db?.close() } finally { pg?.stop() } }
    }
    def setup() {
        db.transaction { it.execute('truncate payment_message_quarantine,payment_message_inbox,payment_message_outbox,payment_sagas,sms_outbox,email_outbox,notifications,payments,payment_history_versions') }
        inspector = redisFixture.client('inspector')
        inspector.flushAll()
        inspector.configSet('maxmemory', '64mb')
        inspector.sendCommand(Protocol.Command.CONFIG, 'RESETSTAT')
        store = new PostgresPayments(db)
        versions = new PostgresHistoryVersion(db)
        entries = new RedisHistoryCache(redisFixture.client())
        cache = new CachedPaymentHistory(store, versions, entries, KEY)
        def routes = new PaymentRoutes(new PaymentService(store, Stub(PaymentPeers), cache), KEY)
        runtime = ServiceRuntime.start('payment-service', 0, null, routes::configure)
        http = HttpClient.newHttpClient()
    }
    def cleanup() {
        try { http?.close() }
        finally { try { runtime?.close() } finally { try { entries?.close() } finally { inspector?.close() } } }
    }
    Payment pending(UUID requester = alice, UUID recipient = bob) {
        def request = new PaymentRequest(UUID.randomUUID(), recipient, '+971501234567', 'AED', 125L)
        store.create(requester, UUID.randomUUID().toString(), request,
            new PaymentPeers.Mapping(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID()))
    }
    void seed(int count, String status = 'COMPLETED') {
        db.transaction { sql ->
            (0..<count).each { n ->
                sql.execute('''
                    insert into payments(id,requester_id,idempotency_key,request_hash,source_wallet_id,destination_wallet_id,
                      currency,amount_minor,status,recipient_id,recipient_phone,debit_account_id,credit_account_id,created_at,rejection_reason)
                    values (?,?,?,?,?,?,'AED',125,?,?,'+971501234567',?,?,timestamptz '2026-10-13T12:00:00.123456Z',?)
                    ''', UUID.randomUUID(), alice, UUID.randomUUID().toString(), 'a' * 64, UUID.randomUUID(), UUID.randomUUID(),
                    status, bob, UUID.randomUUID(), UUID.randomUUID(), status == 'REJECTED' ? 'INSUFFICIENT_FUNDS' : null)
            }
        }
    }
    HttpResponse<String> get(String path, UUID owner = alice, String serviceKey = KEY) {
        def request = HttpRequest.newBuilder(URI.create("http://localhost:${runtime.port()}" + path)).GET().timeout(Duration.ofSeconds(10))
        if (owner != null) request.header('X-Identity-Id', owner.toString())
        if (serviceKey != null) request.header('X-Service-Key', serviceKey)
        http.send(request.build(), HttpResponse.BodyHandlers.ofString())
    }
    static Map<String, String> info(String text) {
        text.readLines().findAll { !it.startsWith('#') && it.contains(':') }.collectEntries {
            def split = it.split(':', 2); [(split[0]): split[1]]
        }
    }

    def 'two instances invalidate both participants on creation and terminal completion or rejection'() {
        given:
        def secondEntries = new RedisHistoryCache(redisFixture.client())
        def second = new CachedPaymentHistory(new PostgresPayments(db), new PostgresHistoryVersion(db), secondEntries, KEY)
        assert cache.history(alice).empty
        assert second.history(bob).empty
        when:
        def payment = pending()
        then:
        versions.applyAsLong(alice) == 1
        versions.applyAsLong(bob) == 1
        second.history(alice)*.status() == ['PENDING']
        cache.history(bob).empty
        when:
        def claim = store.claim().orElseThrow()
        long beforeLease = versions.applyAsLong(alice)
        assert claim.payment().id() == payment.id()
        assert store.finish(claim, outcome)
        then:
        beforeLease == 1
        versions.applyAsLong(alice) == 2
        versions.applyAsLong(bob) == 2
        cache.history(alice)*.status() == [expected]
        second.history(alice)*.status() == [expected]
        second.history(bob).size() == incoming
        cache.history(bob).size() == incoming
        !store.finish(claim, outcome)
        versions.applyAsLong(alice) == 2
        cleanup:
        secondEntries?.close()
        where:
        outcome << [PaymentPeers.Outcome.POSTED, PaymentPeers.Outcome.INSUFFICIENT_FUNDS]
        expected << ['COMPLETED', 'REJECTED']
        incoming << [1, 0]
    }

    def 'generation and intent roll back together and replay and lease retry do not invalidate history'() {
        given:
        def p = pending()
        def original = versions.applyAsLong(alice)
        when:
        db.transaction { sql ->
            sql.execute("update payments set status='REJECTED', rejection_reason='INSUFFICIENT_FUNDS' where id=?", p.id())
            assert sql.fetchOne('select generation from payment_history_versions where owner_id=?', alice).get(0, Long) == original + 1
            throw new IllegalStateException('synthetic rollback')
        }
        then:
        thrown(IllegalStateException)
        versions.applyAsLong(alice) == original
        versions.applyAsLong(bob) == original
        cache.history(alice)*.status() == ['PENDING']
        when:
        store.create(alice, db.transaction { it.fetchOne('select idempotency_key from payments where id=?', p.id()).get(0, String) }, p.request(),
            new PaymentPeers.Mapping(p.destinationWalletId(), p.debitAccountId(), p.creditAccountId()))
        store.retry(store.claim().orElseThrow())
        then:
        versions.applyAsLong(alice) == original
        versions.applyAsLong(bob) == original
    }

    def 'opposite participant writers finish within a bound with no lost generation advances'() {
        given:
        def executor = Executors.newFixedThreadPool(2)
        def start = new CountDownLatch(1)
        when:
        def futures = [[alice, bob], [bob, alice]].collect { pair ->
            executor.submit({
                assert start.await(5, TimeUnit.SECONDS)
                (1..10).collect { pending(pair[0], pair[1]).id() }
            } as Callable)
        }
        start.countDown()
        def ids = futures.collectMany { it.get(15, TimeUnit.SECONDS) }
        then:
        ids.size() == 20
        ids.toSet().size() == 20
        versions.applyAsLong(alice) == 20
        versions.applyAsLong(bob) == 20
        cache.history(alice).size() == 10
        cache.history(bob).size() == 10
        cleanup:
        start.countDown()
        executor.shutdownNow()
        assert executor.awaitTermination(5, TimeUnit.SECONDS)
    }

    def 'legacy and all keyset pages remain deterministic with ties and hits preserve owner cursor validation'() {
        given:
        seed(137)
        seed(2, 'PENDING')
        def expected = store.historyPage(alice, null, 101)*.id()
        def first = get('/v1/payments/page?limit=17')
        def originalFirst = first.body()
        def page = InternalHttp.JSON.readTree(first.body())
        def cursor = page.get('next_cursor').asText()
        when:
        assert get('/v1/payments/page?limit=17').body() == originalFirst
        def ids = page.get('payments').collect { UUID.fromString(it.get('id').asText()) }
        int traversed = 0
        while (!page.get('next_cursor').isNull()) {
            assert traversed++ < 20
            def response = get('/v1/payments/page?limit=17&cursor=' + page.get('next_cursor').asText())
            assert response.statusCode() == 200
            page = InternalHttp.JSON.readTree(response.body())
            ids.addAll(page.get('payments').collect { UUID.fromString(it.get('id').asText()) })
        }
        then:
        first.statusCode() == 200
        ids.size() == 139
        ids.toSet().size() == 139
        ids.take(101) == expected
        cache.history(alice) == store.history(alice)
        cache.history(alice) == store.history(alice)
        cache.history(bob).size() == 100
        cache.history(stranger).empty
        get('/v1/payments/page?limit=17', null).statusCode() == 401
        get('/v1/payments/page?limit=17', alice, null).statusCode() == 401
        get('/v1/payments/page?cursor=' + cursor, stranger).statusCode() == 400
        get('/v1/notifications/page?cursor=' + cursor).statusCode() == 400
        ['cursor=x', 'limit=0', 'limit=101', 'limit=1&limit=2', 'limit=%31', 'limit=17&unknown=x'].every {
            get('/v1/payments/page?' + it).statusCode() == 400
        }
        cache.observations().hits >= 2
    }

    def 'real Redis corrupted copied and oversized entries cannot invent financial history'() {
        given:
        seed(3)
        def expected = cache.history(alice)
        def key = CachedPaymentHistory.key(alice, versions.applyAsLong(alice), null, 100, false)
        byte[] authentic = inspector.get(key.bytes)
        when:
        byte[] broken = authentic.clone()
        broken[40] = (byte) (broken[40] ^ 1)
        inspector.set(key.bytes, broken)
        then:
        cache.history(alice) == expected
        cache.observations().corruptions == 1
        when:
        def strangerKey = CachedPaymentHistory.key(stranger, 0, null, 100, false)
        inspector.set(strangerKey.bytes, authentic)
        then:
        cache.history(stranger).empty
        cache.observations().corruptions == 2
        when:
        inspector.set(key.bytes, new byte[CachedPaymentHistory.MAX_ENTRY_BYTES + 1])
        then:
        cache.history(alice) == expected
        cache.observations().corruptions == 3
        inspector.ttl(key) > 0
        inspector.ttl(key) <= RedisHistoryCache.TTL_SECONDS
    }

    def 'real slow fill racing a commit is unreachable by new instances'() {
        given:
        def p = pending()
        def readOld = new CountDownLatch(1)
        def releaseOld = new CountDownLatch(1)
        def slowSource = Stub(PaymentHistory) {
            history(_) >> { UUID owner ->
                def captured = store.history(owner)
                readOld.countDown()
                assert releaseOld.await(5, TimeUnit.SECONDS)
                captured
            }
        }
        def slow = new CachedPaymentHistory(slowSource, versions, entries, KEY)
        def executor = Executors.newSingleThreadExecutor()
        when:
        def future = executor.submit({ slow.history(alice) } as Callable)
        assert readOld.await(5, TimeUnit.SECONDS)
        assert store.finish(store.claim().orElseThrow(), PaymentPeers.Outcome.POSTED)
        def current = cache.history(alice)
        releaseOld.countDown()
        def old = future.get(5, TimeUnit.SECONDS)
        then:
        old*.status() == ['PENDING']
        current*.status() == ['COMPLETED']
        new CachedPaymentHistory(store, versions, entries, KEY).history(alice)*.status() == ['COMPLETED']
        inspector.exists(CachedPaymentHistory.key(alice, 1, null, 100, false))
        inspector.exists(CachedPaymentHistory.key(alice, 2, null, 100, false))
        cleanup:
        releaseOld.countDown()
        executor.shutdownNow()
        assert executor.awaitTermination(5, TimeUnit.SECONDS)
    }

    def 'cold concurrent readers coalesce fills with fixed bounded coordination'() {
        given:
        seed(60)
        def sourceQueries = new AtomicInteger()
        def sourceNanos = new ConcurrentLinkedQueue<Long>()
        def source = Stub(PaymentHistory) {
            history(_) >> { UUID owner ->
                sourceQueries.incrementAndGet()
                long begin = System.nanoTime()
                try { store.history(owner) } finally { sourceNanos.add(System.nanoTime() - begin) }
            }
        }
        def cold = new CachedPaymentHistory(source, versions, entries, KEY)
        def executor = Executors.newFixedThreadPool(8)
        def ready = new CountDownLatch(8)
        def start = new CountDownLatch(1)
        when:
        def futures = (1..8).collect {
            executor.submit({ ready.countDown(); assert start.await(5, TimeUnit.SECONDS); cold.history(alice) } as Callable)
        }
        assert ready.await(5, TimeUnit.SECONDS)
        start.countDown()
        def results = futures.collect { it.get(10, TimeUnit.SECONDS) }
        println('HISTORY_COLD_FILL ' + InternalHttp.JSON.writeValueAsString(
            [readers: 8, source_queries: sourceQueries.get(), source_query_ms: sourceNanos.collect { it / 1_000_000.0 },
             observations: cold.observations()]))
        then:
        results.every { it == store.history(alice) }
        sourceQueries.get() == 1
        cold.observations().reads == 8
        cold.observations().hits == 7
        cleanup:
        start.countDown()
        executor.shutdownNow()
        assert executor.awaitTermination(5, TimeUnit.SECONDS)
    }

    def 'bounded Redis eviction and TTL expiration remain transparent database misses'() {
        given:
        seed(110)
        cache.history(alice)
        def legacy = CachedPaymentHistory.key(alice, versions.applyAsLong(alice), null, 100, false)
        assert inspector.ttl(legacy) > 0 && inspector.ttl(legacy) <= 30
        long baselineBytes = info(inspector.info('memory')).used_memory as long
        long bound = baselineBytes + 256 * 1024
        inspector.configSet('maxmemory', bound.toString())
        when:
        (1..101).each { limit -> assert cache.historyPage(alice, null, limit) == store.historyPage(alice, null, limit) }
        then:
        (info(inspector.info('stats')).evicted_keys as long) > 0
        (info(inspector.info('memory')).used_memory as long) < bound + 128 * 1024
        when:
        inspector.configSet('maxmemory', '64mb')
        cache.history(alice)
        inspector.pexpire(legacy, 1L)
        new PollingConditions(timeout: 5).eventually { assert !inspector.exists(legacy) }
        then:
        cache.history(alice) == store.history(alice)
        inspector.ttl(legacy) > 0
        cleanup:
        inspector.configSet('maxmemory', '64mb')
    }

    def 'Redis outage and restart never stop durable writes or restore stale projections'() {
        given:
        def p = pending()
        assert cache.history(alice)*.status() == ['PENDING']
        def container = redisFixture.container
        when:
        container.dockerClient.stopContainerCmd(container.containerId).withTimeout(0).exec()
        long started = System.nanoTime()
        def duringOutage = cache.history(alice)
        long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)
        assert store.finish(store.claim().orElseThrow(), PaymentPeers.Outcome.POSTED)
        def changed = cache.history(alice)
        container.dockerClient.startContainerCmd(container.containerId).exec()
        // Docker reassigns an automatically published host port on restart. Model an application
        // restart with newly discovered transport coordinates; no old projection is restored.
        inspector.close()
        inspector = redisFixture.client('inspector')
        entries.close()
        entries = new RedisHistoryCache(redisFixture.client())
        new PollingConditions(timeout: 10).eventually { assert inspector.ping() == 'PONG' }
        then:
        elapsedMs < 2000
        duringOutage*.status() == ['PENDING']
        changed*.status() == ['COMPLETED']
        versions.applyAsLong(alice) == 2
        inspector.dbSize() == 0
        when:
        def restarted = new CachedPaymentHistory(new PostgresPayments(db), new PostgresHistoryVersion(db), entries, KEY)
        then:
        restarted.history(alice)*.status() == ['COMPLETED']
        restarted.history(bob)*.status() == ['COMPLETED']
        restarted.history(alice)*.status() == ['COMPLETED']
        restarted.observations().hits == 1
        cleanup:
        if (!container.isRunning()) {
            container.dockerClient.startContainerCmd(container.containerId).exec()
            inspector?.close()
            inspector = redisFixture.client('inspector')
            new PollingConditions(timeout: 10).eventually { assert inspector.ping() == 'PONG' }
        }
    }

    def 'TLS hostname credentials trust and client certificate failures fall back without plaintext'() {
        given:
        seed(2)
        def environment = new LinkedHashMap(redisFixture.environment())
        if (failure == 'hostname') environment.PAYMENT_HISTORY_REDIS_HOST = '127.0.0.1'
        if (failure == 'credentials') environment.PAYMENT_HISTORY_REDIS_PASSWORD = 'incorrect-synthetic-password'
        if (failure == 'trust') environment.PAYMENT_HISTORY_REDIS_CA_STORE_PATH = redisFixture.directory.resolve('client.p12').toString()
        if (failure == 'client_certificate') environment.PAYMENT_HISTORY_REDIS_CLIENT_STORE_PATH = redisFixture.directory.resolve('trust.p12').toString()
        def badEntries = new RedisHistoryCache(new HistoryCacheConfiguration(environment).createClient())
        def fallback = new CachedPaymentHistory(store, versions, badEntries, KEY)
        expect:
        fallback.history(alice) == store.history(alice)
        fallback.observations().fallbacks > 0
        fallback.observations().hits == 0
        cleanup:
        badEntries?.close()
        where:
        failure << ['hostname', 'credentials', 'trust', 'client_certificate']
    }

    def 'populated V5 upgrade backfills both owners without inventing cache or changing payments'() {
        given:
        String url = pg.jdbcUrl + (pg.jdbcUrl.contains('?') ? '&' : '?') + 'currentSchema=history_upgrade'
        def flyway = Class.forName('org.flywaydb.core.Flyway').getMethod('configure').invoke(null)
        flyway.dataSource(url, pg.username, pg.password).schemas('history_upgrade').defaultSchema('history_upgrade')
            .locations('classpath:db/migration').target('5').load().migrate()
        UUID id = UUID.randomUUID()
        def connection = DriverManager.getConnection(url, pg.username, pg.password)
        try {
            DSL.using(connection, SQLDialect.POSTGRES).execute('''
                insert into payments(id,requester_id,idempotency_key,request_hash,source_wallet_id,destination_wallet_id,
                  currency,amount_minor,status,recipient_id,recipient_phone,debit_account_id,credit_account_id)
                values (?,?,?,'fixture',?,?,'AED',125,'PENDING',?,'+971501234567',?,?)
                ''', id, alice, id.toString(), UUID.randomUUID(), UUID.randomUUID(), bob, UUID.randomUUID(), UUID.randomUUID())
        } finally { connection.close() }
        when:
        def upgraded = new Database(url, pg.username, pg.password)
        then:
        new PostgresHistoryVersion(upgraded).applyAsLong(alice) == 1
        new PostgresHistoryVersion(upgraded).applyAsLong(bob) == 1
        new PostgresPayments(upgraded).visible(alice, id).orElseThrow().status() == 'PENDING'
        cleanup:
        upgraded?.close()
    }
}

/** Shared only by this module's isolated cache tests and fixed-workload benchmark. */
class HistoryCacheRedisFixture implements AutoCloseable {
    static final String IMAGE = 'redis:8.10.3-alpine@sha256:7958cfbb9d152f87dadfbc89f1b0b15938f0b81ff8982feb327476f4911935c3'
    static final String PASSWORD = 'synthetic-disposable-cache-password'
    static final String STORE_PASSWORD = 'synthetic-store-password'
    Path directory
    GenericContainer container

    void start() {
        directory = Files.createTempDirectory('armoney-history-tls-')
        generateStore('server', 'CN=localhost', 'SAN=dns:localhost')
        generateStore('client', 'CN=synthetic-history-client', null)
        def server = loadStore('server'), client = loadStore('client')
        Files.writeString(directory.resolve('server.key'), pem('PRIVATE KEY', server.getKey('server', STORE_PASSWORD.toCharArray()).encoded))
        Files.writeString(directory.resolve('server.crt'), pem('CERTIFICATE', server.getCertificate('server').encoded))
        Files.writeString(directory.resolve('ca.crt'), pem('CERTIFICATE', client.getCertificate('client').encoded))
        def trust = KeyStore.getInstance('PKCS12')
        trust.load(null, STORE_PASSWORD.toCharArray())
        trust.setCertificateEntry('server', server.getCertificate('server'))
        Files.newOutputStream(directory.resolve('trust.p12')).withCloseable { trust.store(it, STORE_PASSWORD.toCharArray()) }
        Files.writeString(directory.resolve('redis.conf'), '''
port 0
tls-port 6379
tls-cert-file /fixture/server.crt
tls-key-file /fixture/server.key
tls-ca-cert-file /fixture/ca.crt
tls-auth-clients yes
save ""
appendonly no
maxmemory 64mb
maxmemory-policy allkeys-lru
user default off
''' + "user history on >${PASSWORD} ~armoney:payment-history:v1:* +auth +get +set +del\n" +
            "user inspector on >${PASSWORD} ~* +@all\n")
        container = new GenericContainer(DockerImageName.parse(IMAGE)).withExposedPorts(6379)
            .withCommand('redis-server', '/fixture/redis.conf')
            .waitingFor(Wait.forLogMessage('.*Ready to accept connections.*\\n', 1))
        ['server.key', 'server.crt', 'ca.crt', 'redis.conf'].each { name ->
            container.withCopyFileToContainer(MountableFile.forHostPath(directory.resolve(name), 0444), '/fixture/' + name)
        }
        container.start()
    }
    Map<String, String> environment(String user = 'history') {
        [PAYMENT_HISTORY_CACHE_ENABLED: 'true', PAYMENT_HISTORY_REDIS_HOST: 'localhost',
         PAYMENT_HISTORY_REDIS_PORT: container.dockerClient.inspectContainerCmd(container.containerId).exec()
             .networkSettings.ports.bindings[com.github.dockerjava.api.model.ExposedPort.tcp(6379)][0].hostPortSpec,
         PAYMENT_HISTORY_REDIS_USERNAME: user,
         PAYMENT_HISTORY_REDIS_PASSWORD: PASSWORD, PAYMENT_HISTORY_REDIS_CA_STORE_PATH: directory.resolve('trust.p12').toString(),
         PAYMENT_HISTORY_REDIS_CA_STORE_PASSWORD: STORE_PASSWORD, PAYMENT_HISTORY_REDIS_CLIENT_STORE_PATH: directory.resolve('client.p12').toString(),
         PAYMENT_HISTORY_REDIS_CLIENT_STORE_PASSWORD: STORE_PASSWORD]
    }
    RedisClient client(String user = 'history') { new HistoryCacheConfiguration(environment(user)).createClient() }
    private void generateStore(String name, String dn, String extension) {
        String binary = System.getProperty('os.name').toLowerCase().contains('win') ? 'keytool.exe' : 'keytool'
        def command = [Path.of(System.getProperty('java.home'), 'bin', binary).toString(), '-genkeypair', '-alias', name,
            '-keyalg', 'EC', '-groupname', 'secp256r1', '-storetype', 'PKCS12', '-keystore', directory.resolve(name + '.p12').toString(),
            '-storepass', STORE_PASSWORD, '-keypass', STORE_PASSWORD, '-dname', dn, '-validity', '2', '-noprompt']
        if (extension != null) command.addAll(['-ext', extension])
        def process = new ProcessBuilder(command as List<String>).redirectErrorStream(true).start()
        try {
            assert process.waitFor(20, TimeUnit.SECONDS)
            assert process.exitValue() == 0: 'Synthetic TLS fixture generation failed'
        } finally { process.destroyForcibly() }
    }
    private KeyStore loadStore(String name) {
        def store = KeyStore.getInstance('PKCS12')
        Files.newInputStream(directory.resolve(name + '.p12')).withCloseable { store.load(it, STORE_PASSWORD.toCharArray()) }
        store
    }
    private static String pem(String type, byte[] bytes) {
        '-----BEGIN ' + type + '-----\n' + Base64.mimeEncoder.encodeToString(bytes) + '\n-----END ' + type + '-----\n'
    }
    void close() {
        try { container?.stop() }
        finally {
            if (directory != null) Files.walk(directory).withCloseable { paths ->
                paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) }
            }
        }
    }
}
