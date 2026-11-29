package com.arman.bank.paymentservice

import com.arman.bank.paymentservice.application.*
import com.arman.bank.paymentservice.infrastructure.*
import com.arman.bank.runtime.*
import org.testcontainers.containers.PostgreSQLContainer
import spock.lang.Specification

import java.net.http.*
import java.nio.file.Files
import java.nio.file.Path
import java.time.*
import java.util.concurrent.*

/** Synthetic history-read performance fixtures; these are never evidence of ledger posting.
 * Every run uses a fresh PostgreSQL container, deterministic data and identical request sequences.
 */
class HistoryCacheBenchmarkIntegrationSpec extends Specification {
    static final String KEY = 'synthetic-history-benchmark-key-32-characters'
    static final int OWNER_COUNT = 20
    static final int ROWS_PER_OWNER = 1000
    static final int WARMUP = 300
    static final int MEASURED = 2000
    static final long SEED = 400040L
    PostgreSQLContainer pg
    Database db
    ServiceRuntime runtime
    HttpClient client
    HistoryCacheRedisFixture redisFixture
    RedisHistoryCache entries
    redis.clients.jedis.RedisClient inspector
    CachedPaymentHistory cache
    ServiceRuntime cachedRuntime
    List<UUID> owners = (0..<OWNER_COUNT).collect { UUID.nameUUIDFromBytes(('history-owner-' + it).bytes) }
    List<Map> results = []

    def setup() {
        pg = new PostgreSQLContainer('postgres:17.6-alpine')
            .withCommand('postgres', '-c', 'shared_preload_libraries=pg_stat_statements')
        pg.start()
        db = new Database(pg.jdbcUrl, pg.username, pg.password)
        db.transaction { it.execute('create extension pg_stat_statements') }
        seedReadFixtures()
        def routes = new PaymentRoutes(new PaymentService(new PostgresPayments(db), Stub(PaymentPeers)), KEY)
        // The test owns db separately so an early route failure still releases it.
        runtime = ServiceRuntime.start('payment-service', 0, null, routes::configure)
        client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build()
    }

    def cleanup() {
        try { client?.close() }
        finally {
            try { cachedRuntime?.close() }
            finally {
                try { runtime?.close() }
                finally {
                    try { entries?.close() }
                    finally {
                        try { inspector?.close() }
                        finally { try { redisFixture?.close() } finally { try { db?.close() } finally { pg?.stop() } } }
                    }
                }
            }
        }
    }

    def 'measure identical uncached and cached history workloads with actual database queries and Redis memory'() {
        when:
        ['uncached', 'cached'].each { phase ->
        if (phase == 'cached') {
            redisFixture = new HistoryCacheRedisFixture()
            redisFixture.start()
            inspector = redisFixture.client('inspector')
            entries = new RedisHistoryCache(redisFixture.client())
            def store = new PostgresPayments(db)
            cache = new CachedPaymentHistory(store, new PostgresHistoryVersion(db), entries, KEY)
            def routes = new PaymentRoutes(new PaymentService(store, Stub(PaymentPeers), cache), KEY)
            cachedRuntime = ServiceRuntime.start('payment-service', 0, null, routes::configure)
        }
        [1, 8].each { concurrency ->
            (1..3).each { repetition ->
                def workload = workload(WARMUP + MEASURED)
                int port = phase == 'cached' ? cachedRuntime.port() : runtime.port()
                execute(workload.take(WARMUP), concurrency, port)
                def beforeObservations = cache?.observations()
                db.transaction { it.fetch('select pg_stat_statements_reset()') }
                long started = System.nanoTime()
                def samples = execute(workload.drop(WARMUP), concurrency, port)
                long elapsed = System.nanoTime() - started
                def queryCounts = db.transaction { sql ->
                    sql.fetch('''
                        select query, calls, rows from pg_stat_statements
                        where (query ilike '%from payments%' or query ilike '%from payment_history_versions%')
                          and query ~* '^[[:space:]]*select'
                        order by query
                        ''').map { [query: it.get('query', String), calls: it.get('calls', Long), rows: it.get('rows', Long)] }
                }
                def summaries = samples.groupBy { it.mode }.collectEntries { mode, items ->
                    def times = items.collect { it.nanos as long }.sort()
                    [(mode): [requests: times.size(), p95_ms: percentile(times, 0.95), p99_ms: percentile(times, 0.99)]]
                }
                def result = [phase: phase, concurrency: concurrency, repetition: repetition,
                    measured: MEASURED, elapsed_ms: elapsed / 1_000_000.0,
                    modes: summaries,
                    history_select_calls: queryCounts.findAll { !it.query.contains('payment_history_versions') }.sum { it.calls } ?: 0,
                    generation_select_calls: queryCounts.findAll { it.query.contains('payment_history_versions') }.sum { it.calls } ?: 0,
                    postgres_statements: queryCounts]
                if (phase == 'uncached') {
                    assert result.history_select_calls == MEASURED
                    assert result.generation_select_calls == 0
                } else {
                    assert result.generation_select_calls == MEASURED
                    assert result.history_select_calls <= MEASURED
                    result.cache_observations_delta = cache.observations().collectEntries { name, value ->
                        [(name): value - beforeObservations[name]]
                    }
                    result.redis_memory = HistoryCacheIntegrationSpec.info(inspector.info('memory'))
                        .findAll { name, value -> name in ['used_memory', 'used_memory_peak', 'maxmemory', 'maxmemory_policy'] }
                    result.redis_keys = inspector.dbSize()
                    result.redis_evicted_keys = HistoryCacheIntegrationSpec.info(inspector.info('stats')).evicted_keys as long
                }
                results.add(result)
                println('HISTORY_BENCHMARK ' + InternalHttp.JSON.writeValueAsString(result))
            }
        }
        }
        def report = [fixture: 'synthetic history only; no ledger posting claimed', schema: 1,
            seed: SEED, owners: OWNER_COUNT, rows_per_owner: ROWS_PER_OWNER,
            hot_owner_count: 8, hot_probability_percent: 80, warmup_requests_per_run: WARMUP,
            measured_requests_per_run: MEASURED, runs: results]
        def destination = Path.of('build', 'reports', 'history-cache-benchmark-comparison.json')
        Files.createDirectories(destination.parent)
        Files.writeString(destination, InternalHttp.JSON.writerWithDefaultPrettyPrinter().writeValueAsString(report))

        then:
        results.size() == 12
        results.every { it.modes.keySet() == ['legacy', 'first_page', 'cursor_page'].toSet() }
    }

    private void seedReadFixtures() {
        owners.eachWithIndex { owner, index ->
            UUID recipient = owners[(index + 1) % OWNER_COUNT]
            db.transaction { sql ->
                sql.execute('''
                    insert into payments(id,requester_id,idempotency_key,request_hash,source_wallet_id,
                      destination_wallet_id,currency,amount_minor,status,recipient_id,recipient_phone,
                      debit_account_id,credit_account_id,created_at,updated_at,rejection_reason)
                    select md5(cast(? as text) || ':' || n)::uuid, cast(? as uuid), 'fixture-' || n,
                      repeat('a',64), md5('source:' || cast(? as text))::uuid,
                      md5('destination:' || cast(? as text))::uuid, 'AED', 125,
                      case when n % 10 = 0 then 'REJECTED' when n % 10 = 1 then 'PENDING' else 'COMPLETED' end,
                      cast(? as uuid), '+971501234567', md5('debit:' || cast(? as text))::uuid,
                      md5('credit:' || cast(? as text))::uuid,
                      timestamptz '2026-10-13T12:00:00Z' + (n / 5) * interval '1 second',
                      timestamptz '2026-10-13T12:00:00Z' + (n / 5) * interval '1 second',
                      case when n % 10 = 0 then 'INSUFFICIENT_FUNDS' else null end
                    from generate_series(1, ?) n
                    ''', owner, owner, owner, recipient, recipient, owner, recipient, ROWS_PER_OWNER)
            }
        }
        db.transaction { it.execute('analyze payments') }
    }

    private List<Map> workload(int count) {
        def cursors = owners.collectEntries { owner ->
            def position = db.transaction { sql ->
                def row = sql.fetchOne('''
                    select created_at, id from payments where recipient_id is not null
                      and (requester_id = ? or (recipient_id = ? and status = 'COMPLETED'))
                    order by created_at desc, id desc offset 49 limit 1
                    ''', owner, owner)
                new PagePosition(row.get('created_at', OffsetDateTime).toInstant(), row.get('id', UUID))
            }
            [(owner): new PageCursor(KEY).encode(owner, false, position)]
        }
        def random = new Random(SEED)
        (0..<count).collect { i ->
            int ownerIndex = random.nextInt(100) < 80 ? random.nextInt(8) : 8 + random.nextInt(12)
            UUID owner = owners[ownerIndex]
            def mode = ['legacy', 'first_page', 'cursor_page'][i % 3]
            def path = mode == 'legacy' ? '/v1/payments' : '/v1/payments/page?limit=50'
            if (mode == 'cursor_page') path += '&cursor=' + cursors[owner]
            [owner: owner, mode: mode, path: path, expected: mode == 'legacy' ? 100 : 50]
        }
    }

    private List<Map> execute(List<Map> workload, int concurrency, int port) {
        def executor = Executors.newFixedThreadPool(concurrency)
        try {
            def tasks = workload.collect { item ->
                ({
                    def request = HttpRequest.newBuilder(URI.create("http://localhost:${port}" + item.path))
                        .timeout(Duration.ofSeconds(10)).header('X-Service-Key', KEY)
                        .header('X-Identity-Id', item.owner.toString()).GET().build()
                    long started = System.nanoTime()
                    def response = client.send(request, HttpResponse.BodyHandlers.ofString())
                    long nanos = System.nanoTime() - started
                    assert response.statusCode() == 200
                    def body = InternalHttp.JSON.readTree(response.body())
                    assert body.get('payments').size() == item.expected
                    assert body.get('payments').every { row ->
                        row.get('requester_id').asText() == item.owner.toString() ||
                            (row.get('recipient_id').asText() == item.owner.toString() && row.get('status').asText() == 'COMPLETED')
                    }
                    [mode: item.mode, nanos: nanos]
                } as Callable<Map>)
            }
            def futures = executor.invokeAll(tasks, 3, TimeUnit.MINUTES)
            return futures.collect { it.get() }
        } finally {
            executor.shutdownNow()
            assert executor.awaitTermination(15, TimeUnit.SECONDS)
        }
    }

    private static double percentile(List<Long> sorted, double fraction) {
        sorted[Math.max(0, (int) Math.ceil(sorted.size() * fraction) - 1)] / 1_000_000.0
    }
}
