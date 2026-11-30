package com.arman.bank.appgateway

import spock.lang.Specification
import java.time.*
import java.util.concurrent.atomic.AtomicReference

class GatewayAdmissionSpec extends Specification {
    def 'legacy auth fixed window is shared across routes and assistant capacity checks existing owners before new owners'() {
        given:
        def now = new AtomicReference(Instant.parse('2026-01-01T00:00:00Z'))
        def clock = new Clock() {
            ZoneId getZone() { ZoneOffset.UTC }
            Clock withZone(ZoneId zone) { this }
            Instant instant() { now.get() }
        }
        def quota = GatewayAdmission.local(clock)
        def first = UUID.randomUUID()
        expect:
        60.times { assert quota.authAttempt() == GatewayAdmission.Decision.ALLOW }
        quota.authAttempt() == GatewayAdmission.Decision.EXHAUSTED
        quota.assistant(first) == GatewayAdmission.Decision.ALLOW
        4095.times { assert quota.assistant(UUID.randomUUID()) == GatewayAdmission.Decision.ALLOW }
        quota.assistant(UUID.randomUUID()) == GatewayAdmission.Decision.EXHAUSTED
        9.times { assert quota.assistant(first) == GatewayAdmission.Decision.ALLOW }
        quota.assistant(first) == GatewayAdmission.Decision.EXHAUSTED
        when: now.set(now.get().plusSeconds(60))
        then:
        quota.authAttempt() == GatewayAdmission.Decision.ALLOW
        quota.assistant(UUID.randomUUID()) == GatewayAdmission.Decision.ALLOW
        cleanup: quota?.close()
    }
    def 'disabled quota allocates no TLS client while enabled or replicated invalid configuration fails closed'() {
        expect: !GatewayQuotaConfiguration.from([:]).enabled
        when: GatewayQuotaConfiguration.from(env)
        then: thrown(IllegalArgumentException)
        where:
        env << [[GATEWAY_REPLICATED:'true'],[GATEWAY_QUOTA_REDIS_ENABLED:'yes'],[GATEWAY_REPLICATED:'false',GATEWAY_QUOTA_REDIS_ENABLED:'true'],
            [GATEWAY_REPLICATED:'true',GATEWAY_QUOTA_REDIS_ENABLED:'true',GATEWAY_INSTANCE_ID:'bad/instance']]
    }
    def 'drain atomically closes capability creation while preserving already opened handle reads'() {
        given:
        def registry = new AssistantDelegations()
        def owner = UUID.randomUUID()
        def existing = registry.create('Bearer ' + ('a' * 43),owner,System.nanoTime()+java.util.concurrent.TimeUnit.SECONDS.toNanos(30))
        def drain = new GatewayDrain(registry::stopCreating)
        when: drain.begin()
        then:
        drain.draining()
        registry.acquire(existing.handle).is(existing)
        when: registry.create('Bearer ' + ('b' * 43),owner,System.nanoTime()+java.util.concurrent.TimeUnit.SECONDS.toNanos(30))
        then: thrown(IllegalStateException)
        and: registry.size() == 1
        cleanup: registry?.clear()
    }
}
