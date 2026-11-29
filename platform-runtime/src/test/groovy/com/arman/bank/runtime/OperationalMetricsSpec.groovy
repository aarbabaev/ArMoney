package com.arman.bank.runtime

import spock.lang.Specification
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class OperationalMetricsSpec extends Specification {
    def "cache counters remain unknown until observed and cumulative snapshots cannot decrease them"() {
        given:
        def metrics = new OperationalMetrics()
        expect:
        !metrics.render().contains('armoney_history_cache_hits_total')
        when:
        metrics.observeCounter(OperationalMetrics.Counter.HISTORY_CACHE_HITS, 13)
        metrics.increment(OperationalMetrics.Counter.HISTORY_CACHE_HITS)
        metrics.observeCounter(OperationalMetrics.Counter.HISTORY_CACHE_HITS, 2)
        then:
        metrics.render().contains('armoney_history_cache_hits_total 14\n')
        when:
        metrics.observeCounter(OperationalMetrics.Counter.HISTORY_CACHE_HITS, -1)
        then:
        thrown(IllegalArgumentException)
    }

    def "unknown and unavailable observations are absent instead of healthy zeroes"() {
        given:
        def metrics = new OperationalMetrics()
        expect:
        metrics.render() == ''
        when:
        metrics.set(OperationalMetrics.Gauge.REPLICA_LAG_SECONDS, 17)
        then:
        metrics.render().contains('armoney_replica_lag_seconds 17\n')
        when:
        metrics.unavailable(OperationalMetrics.Gauge.REPLICA_LAG_SECONDS)
        then:
        metrics.render() == ''
    }

    def "negative gauges and nonboolean readiness are rejected"() {
        when:
        new OperationalMetrics().set(gauge, value)
        then:
        thrown(IllegalArgumentException)
        where:
        gauge                                      | value
        OperationalMetrics.Gauge.OUTBOX_BACKLOG     | -1L
        OperationalMetrics.Gauge.READY              | 2L
    }

    def "concurrent failure increments retain all observations"() {
        given:
        def metrics = new OperationalMetrics()
        def pool = Executors.newFixedThreadPool(4)
        when:
        def tasks = (1..4).collect {
            pool.submit({ (1..250).each { metrics.increment(OperationalMetrics.Counter.OUTBOX_FAILURES) } } as Runnable)
        }
        tasks.each { it.get(10, TimeUnit.SECONDS) }
        then:
        metrics.render().contains('armoney_outbox_failures_total 1000\n')
        cleanup:
        pool.shutdownNow()
        pool.awaitTermination(10, TimeUnit.SECONDS)
    }
}
