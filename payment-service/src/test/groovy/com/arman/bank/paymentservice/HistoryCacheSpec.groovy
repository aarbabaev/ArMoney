package com.arman.bank.paymentservice

import com.arman.bank.paymentservice.application.*
import com.arman.bank.paymentservice.domain.*
import com.arman.bank.paymentservice.infrastructure.*
import com.arman.bank.runtime.OperationalMetrics
import com.arman.bank.runtime.ServiceRuntime
import spock.lang.Specification

import java.time.Instant
import java.net.http.*
import java.util.concurrent.*
import java.util.concurrent.atomic.*

/** Adapter behavior only. Real Redis/PostgreSQL guarantees belong to HistoryCacheIntegrationSpec. */
class HistoryCacheSpec extends Specification {
    static final String KEY = 'synthetic-history-cache-signing-key-at-least32'
    UUID alice = UUID.randomUUID(), bob = UUID.randomUUID()
    MemoryEntries entries = new MemoryEntries()
    AtomicLong generation = new AtomicLong(1)
    AtomicInteger queries = new AtomicInteger(), versionReads = new AtomicInteger()

    Payment payment(UUID requester = alice, UUID recipient = bob, String status = 'COMPLETED',
                    UUID id = UUID.randomUUID(), Instant time = Instant.parse('2026-10-13T12:00:00Z')) {
        def request = new PaymentRequest(UUID.randomUUID(), recipient, '+971501234567', 'AED', 125L)
        new Payment(id, requester, request, UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(), request.hash(),
            status, status == 'REJECTED' ? 'INSUFFICIENT_FUNDS' : null, time, time)
    }
    CachedPaymentHistory adapter(PaymentHistory source, String key = KEY) {
        new CachedPaymentHistory(source, { UUID owner -> versionReads.incrementAndGet(); generation.get() }, entries, key)
    }
    PaymentHistory source(List<Payment> rows) {
        Stub(PaymentHistory) {
            history(_) >> { queries.incrementAndGet(); rows }
            historyPage(_, _, _) >> { queries.incrementAndGet(); rows }
        }
    }

    def 'hit authenticates key payload and every read consults authoritative generation'() {
        given:
        def rows = [payment()]
        def cache = adapter(source(rows))
        expect:
        cache.history(alice) == rows
        cache.history(alice) == rows
        queries.get() == 1
        versionReads.get() == 2
        cache.observations().reads == 2
        cache.observations().hits == 1
        when:
        generation.incrementAndGet()
        then:
        cache.history(alice) == rows
        queries.get() == 2
        entries.values.size() == 2
    }

    def 'schema owner mode page limit and decoded position have independent signed keys'() {
        given:
        def cache = adapter(source([]))
        def position = new PagePosition(Instant.parse('2026-10-13T12:00:00.123456Z'), UUID.randomUUID())
        when:
        cache.history(alice)
        cache.history(bob)
        cache.historyPage(alice, null, 51)
        cache.historyPage(alice, null, 101)
        cache.historyPage(alice, position, 51)
        then:
        entries.values.size() == 5
        entries.values.keySet().every { it.startsWith(CachedPaymentHistory.NAMESPACE) }
        when: 'an authentic blob is copied to another key'
        def original = entries.values[CachedPaymentHistory.key(alice, 1, null, 100, false)]
        entries.values[CachedPaymentHistory.key(bob, 1, null, 100, false)] = original
        cache.history(bob)
        then:
        cache.observations().corruptions == 1
        queries.get() == 6
    }

    def 'corrupt oversized truncated trailing and wrong signing key entries fall back to source'() {
        given:
        def rows = [payment()]
        def cache = adapter(source(rows))
        cache.history(alice)
        def key = CachedPaymentHistory.key(alice, 1, null, 100, false)
        byte[] authentic = entries.values[key].clone()
        when:
        entries.values[key] = mutate.call(authentic)
        def actual = cache.history(alice)
        then:
        actual == rows
        queries.get() == 2
        cache.observations().corruptions == 1
        where:
        mutate << [
            { byte[] value -> value[40] = (byte) (value[40] ^ 1); value },
            { byte[] value -> new byte[CachedPaymentHistory.MAX_ENTRY_BYTES + 1] },
            { byte[] value -> Arrays.copyOf(value, 31) },
            { byte[] value -> Arrays.copyOf(value, value.length + 1) }
        ]
    }

    def 'signing rotation invalidates cache and malformed rows never become reusable entries'() {
        given:
        def rows = [payment()]
        def cache = adapter(source(rows))
        cache.history(alice)
        def rotated = adapter(source(rows), KEY + '-rotated')
        expect:
        rotated.history(alice) == rows
        rotated.observations().corruptions == 1
        when:
        entries.values.clear()
        def invalid = adapter(source([payment(bob, UUID.randomUUID(), 'PENDING')]))
        invalid.history(alice)
        then:
        entries.values.isEmpty()
    }

    def 'PostgreSQL UUID ordering is unsigned and preserves timestamp ties'() {
        given:
        def time = Instant.parse('2026-10-13T12:00:00Z')
        def rows = [payment(alice, bob, 'COMPLETED', UUID.fromString('ffffffff-ffff-ffff-ffff-ffffffffffff'), time),
                    payment(alice, bob, 'COMPLETED', UUID.fromString('00000000-0000-0000-0000-000000000001'), time)]
        def cache = adapter(source(rows))
        expect:
        cache.history(alice) == rows
        cache.history(alice) == rows
        queries.get() == 1
    }

    def 'slow old fill cannot populate current generation after a committed change'() {
        given:
        def oldRead = new CountDownLatch(1)
        def finishOld = new CountDownLatch(1)
        def oldRows = [payment(alice, bob, 'PENDING')]
        def newRows = [payment()]
        def source = Stub(PaymentHistory) {
            history(_) >> {
                if (queries.incrementAndGet() == 1) {
                    oldRead.countDown()
                    assert finishOld.await(5, TimeUnit.SECONDS)
                    return oldRows
                }
                newRows
            }
        }
        def cache = adapter(source)
        def executor = Executors.newSingleThreadExecutor()
        when:
        def pending = executor.submit({ cache.history(alice) } as Callable)
        assert oldRead.await(5, TimeUnit.SECONDS)
        generation.incrementAndGet()
        def current = cache.history(alice)
        finishOld.countDown()
        def old = pending.get(5, TimeUnit.SECONDS)
        then:
        old == oldRows
        current == newRows
        cache.history(alice) == newRows
        entries.values.keySet().any { it.contains(':1:legacy:') }
        entries.values.keySet().any { it.contains(':2:legacy:') }
        cleanup:
        finishOld.countDown()
        executor.shutdownNow()
        assert executor.awaitTermination(5, TimeUnit.SECONDS)
    }

    def 'Redis failure uses source and bounded circuit without hiding database failure'() {
        given:
        def rows = [payment()]
        def calls = new AtomicInteger()
        def broken = Stub(CachedPaymentHistory.Entries) {
            get(_) >> { calls.incrementAndGet(); throw new IllegalStateException('synthetic unavailable') }
        }
        def cache = new CachedPaymentHistory(source(rows), { 1L }, broken, KEY)
        expect:
        (1..10).every { cache.history(alice) == rows }
        queries.get() == 10
        calls.get() == 1
        cache.observations().reads == 10
        cache.observations().fallbacks == 10
        when:
        def dbFailure = Stub(PaymentHistory) { history(_) >> { throw new IllegalStateException('synthetic database failure') } }
        new CachedPaymentHistory(dbFailure, { 1L }, broken, KEY).history(alice)
        then:
        def failure = thrown(IllegalStateException)
        failure.message == 'synthetic database failure'
    }

    def 'invalid page arguments cannot hit cache and disabled config needs no Redis credentials'() {
        given:
        def cache = adapter(source([]))
        expect:
        !new HistoryCacheConfiguration([:]).enabled
        !new HistoryCacheConfiguration([PAYMENT_HISTORY_REDIS_PASSWORD: 'ignored-in-disabled-mode']).enabled
        when:
        cache.historyPage(alice, null, 102)
        then:
        thrown(IllegalArgumentException)
        versionReads.get() == 0
        entries.values.isEmpty()
        when:
        new HistoryCacheConfiguration([PAYMENT_HISTORY_CACHE_ENABLED: 'TRUE'])
        then:
        thrown(IllegalArgumentException)
    }

    def 'enabled runtime counters expose cumulative aggregate reads without probing Redis or database'() {
        given:
        def cache = adapter(source([payment()]))
        def metrics = new OperationalMetrics()
        Main.observeHistoryCache(metrics, cache)
        assert metrics.render().contains('armoney_history_cache_reads_total 0\n')
        cache.history(alice)
        cache.history(alice)
        when:
        Main.observeHistoryCache(metrics, cache)
        def rendered = metrics.render()
        Main.observeHistoryCache(metrics, cache)
        then:
        metrics.render() == rendered
        rendered.contains('armoney_history_cache_reads_total 2\n')
        rendered.contains('armoney_history_cache_hits_total 1\n')
        rendered.contains('armoney_history_cache_misses_total 1\n')
        rendered.contains('armoney_history_cache_fallbacks_total 0\n')
        rendered.contains('armoney_history_cache_corruptions_total 0\n')
        !rendered.contains(alice.toString())
        !rendered.contains(bob.toString())
        queries.get() == 1
        versionReads.get() == 2
    }

    def 'disabled cache counters remain absent and failed generation never counts an eligible read'() {
        given:
        def metrics = new OperationalMetrics()
        Main.observeHistoryCache(metrics, null)
        def cache = new CachedPaymentHistory(source([]), { throw new IllegalStateException('synthetic database unavailable') }, entries, KEY)
        expect:
        metrics.render() == ''
        when:
        cache.history(alice)
        then:
        thrown(IllegalStateException)
        cache.observations().reads == 0
        queries.get() == 0
    }

    def 'private runtime scrape exports cache counters without performing another history or Redis read'() {
        given:
        def cache = adapter(source([payment()]))
        cache.history(alice)
        cache.history(alice)
        def metrics = new OperationalMetrics()
        def runtime = ServiceRuntime.start('payment-service', 0, null, { config ->
            Main.configureMetrics(config, [INTERNAL_METRICS_KEY: KEY], metrics, { true }, {
                Main.observeHistoryCache(metrics, cache)
            })
        })
        def client = HttpClient.newHttpClient()
        when:
        def unauthorized = client.send(HttpRequest.newBuilder(URI.create("http://localhost:${runtime.port()}/internal/metrics"))
            .GET().build(), HttpResponse.BodyHandlers.ofString())
        def accepted = client.send(HttpRequest.newBuilder(URI.create("http://localhost:${runtime.port()}/internal/metrics"))
            .header('X-Service-Key', KEY).GET().build(), HttpResponse.BodyHandlers.ofString())
        then:
        unauthorized.statusCode() == 401
        accepted.statusCode() == 200
        accepted.body().contains('armoney_history_cache_reads_total 2\n')
        accepted.body().contains('armoney_history_cache_hits_total 1\n')
        !accepted.body().contains(alice.toString())
        queries.get() == 1
        versionReads.get() == 2
        entries.gets.get() == 3
        cleanup:
        client?.close()
        runtime?.close()
    }

    static class MemoryEntries implements CachedPaymentHistory.Entries {
        final Map<String, byte[]> values = new ConcurrentHashMap<>()
        final AtomicInteger gets = new AtomicInteger()
        byte[] get(String key) { gets.incrementAndGet(); values[key] }
        void put(String key, byte[] value) { values[key] = value }
        void remove(String key) { values.remove(key) }
    }
}
