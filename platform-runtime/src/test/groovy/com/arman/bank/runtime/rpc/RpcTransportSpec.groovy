package com.arman.bank.runtime.rpc

import io.grpc.*
import io.grpc.health.v1.*
import io.grpc.netty.shaded.io.grpc.netty.NettyChannelBuilder
import io.grpc.stub.ClientCalls
import io.grpc.stub.MetadataUtils
import io.grpc.stub.ServerCalls
import io.grpc.stub.StreamObserver
import spock.lang.Shared
import spock.lang.Specification

import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.*
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/** Real ephemeral Netty mTLS, never the persistent banking stack. */
class RpcTransportSpec extends Specification {
    @Shared RpcTestCertificates certificates
    static final String KEY = 'rpc-test-service-key-01234567890123456789'
    static final UUID OWNER = UUID.fromString('00000000-0000-0000-0000-000000000123')
    static final MethodDescriptor<byte[], byte[]> ECHO = MethodDescriptor.<byte[], byte[]>newBuilder()
        .setType(MethodDescriptor.MethodType.UNARY).setFullMethodName('test.Transport/Echo')
        .setRequestMarshaller(bytesMarshaller()).setResponseMarshaller(bytesMarshaller()).build()
    static final MethodDescriptor<byte[], byte[]> EXTENDED = ECHO.toBuilder().setFullMethodName('test.Transport/Extended').build()
    static final String PURPOSE_HEADER = 'x-gateway-assistant-key'
    static final String PURPOSE_KEY = 'purpose-current-fixture-0123456789012345'
    static final String PREVIOUS_KEY = 'purpose-previous-fixture-012345678901234'
    RpcServerHost host
    RpcChannels client
    List<ManagedChannel> rawChannels = []

    static MethodDescriptor.Marshaller<byte[]> bytesMarshaller() {
        [stream: { byte[] value -> new ByteArrayInputStream(value) },
         parse: { InputStream input -> input.readAllBytes() }] as MethodDescriptor.Marshaller<byte[]>
    }

    def setupSpec() { certificates = new RpcTestCertificates() }

    def cleanup() {
        client?.close()
        rawChannels.each { it.shutdownNow().awaitTermination(5, TimeUnit.SECONDS) }
        host?.close()
    }

    def cleanupSpec() { certificates?.close() }

    RpcConfiguration config(String store, Map<String, String> overrides = [:]) { certificates.config(store, overrides) }

    void start(Closure handler = { byte[] value, StreamObserver<byte[]> observer -> observer.onNext(value); observer.onCompleted() },
               AtomicBoolean ready = new AtomicBoolean(true)) {
        // Reserve an ephemeral port, then bind it explicitly; no public stack port is used.
        int port = RpcTestCertificates.availablePort()
        BindableService service = { -> ServerServiceDefinition.builder('test.Transport')
            .addMethod(ECHO, ServerCalls.asyncUnaryCall({ byte[] request, StreamObserver<byte[]> observer -> handler(request, observer) } as ServerCalls.UnaryMethod<byte[], byte[]>)).build()
        } as BindableService
        host = RpcServerHost.start(config('server.p12', [INTERNAL_GRPC_PORT: port.toString()]), { ready.get() }, [service])
        client = RpcChannels.open(config('client.p12'), new RpcEndpoint('localhost', host.port()))
    }

    byte[] call(Channel channel = client.channel(), byte[] value = [7] as byte[], long millis = 2000) {
        ClientCalls.blockingUnaryCall(channel, ECHO, CallOptions.DEFAULT.withDeadlineAfter(millis, TimeUnit.MILLISECONDS), value)
    }

    Channel raw(String store = 'client.p12', Metadata headers = new Metadata(), String target = 'localhost') {
        def channel = NettyChannelBuilder.forAddress(target, host.port()).sslContext(RpcTls.client(config(store))).disableRetry().build()
        rawChannels.add(channel)
        ClientInterceptors.intercept(channel, MetadataUtils.newAttachHeadersInterceptor(headers))
    }

    RpcConfiguration purposeConfig(String store, Map<String, String> overrides = [:]) {
        def settings = certificates.environment(store, overrides)
        settings.remove('INTERNAL_AUTH_KEY')
        RpcConfiguration.fromPurpose(settings)
    }

    RpcMethodPolicy purposePolicy(int request = 12288, Duration cap = Duration.ofSeconds(30), Map<String, Integer> context = [:]) {
        RpcMethodPolicy.purpose(PURPOSE_HEADER, ['writer_a': [PURPOSE_KEY, PREVIOUS_KEY]], request, 32768, cap, context)
    }

    void startPolicies(RpcMethodPolicy policy, Closure handler, RpcMethodPolicy healthPolicy = null) {
        BindableService service = { -> ServerServiceDefinition.builder('test.Transport')
            .addMethod(ECHO, ServerCalls.asyncUnaryCall({ byte[] value, StreamObserver<byte[]> observer ->
                observer.onNext(value); observer.onCompleted()
            } as ServerCalls.UnaryMethod<byte[], byte[]>))
            .addMethod(EXTENDED, ServerCalls.asyncUnaryCall({ byte[] value, StreamObserver<byte[]> observer -> handler(value, observer) } as ServerCalls.UnaryMethod<byte[], byte[]>)).build()
        } as BindableService
        def policies = [(ECHO.fullMethodName): RpcMethodPolicy.core(KEY), (EXTENDED.fullMethodName): policy,
            (HealthGrpc.getCheckMethod().fullMethodName): healthPolicy ?: purposePolicy(4096, Duration.ofSeconds(2))]
        host = RpcServerHost.start(purposeConfig('server', [INTERNAL_GRPC_PORT: RpcTestCertificates.availablePort().toString()]), { true }, [service], policies)
        client = RpcChannels.openPurpose(purposeConfig('client'), new RpcEndpoint('localhost', host.port()),
            [(EXTENDED.fullMethodName): RpcClientMethodPolicy.purpose(PURPOSE_HEADER, PURPOSE_KEY, 12288, 32768, Duration.ofSeconds(30))])
    }

    byte[] extended(Channel channel = client.channel(), byte[] value = [7] as byte[], long millis = 2000) {
        ClientCalls.blockingUnaryCall(channel, EXTENDED, CallOptions.DEFAULT.withDeadlineAfter(millis, TimeUnit.MILLISECONDS), value)
    }

    def 'purpose-only TLS channel authenticates server-mapped writer without a shared key or requester authority'() {
        given:
        def writer = new AtomicReference<String>()
        def requesterRejected = new AtomicBoolean()
        startPolicies(purposePolicy(), { value, observer ->
            writer.set(RpcPrincipal.requireWriter())
            try { RpcIdentity.requireRequester() } catch (StatusRuntimeException denied) { requesterRejected.set(denied.status.code == Status.Code.UNAUTHENTICATED) }
            observer.onNext(value); observer.onCompleted()
        })
        expect:
        extended() == ([7] as byte[])
        writer.get() == 'writer_a'
        requesterRejected.get()
        when:
        def previous = new Metadata(); previous.put(Metadata.Key.of(PURPOSE_HEADER, Metadata.ASCII_STRING_MARSHALLER), PREVIOUS_KEY)
        then:
        extended(raw('client', previous)) == ([7] as byte[])
        when:
        call() // Not present in the purpose channel's exact method allowlist.
        then:
        def denied = thrown(StatusRuntimeException)
        denied.status.code == Status.Code.UNAUTHENTICATED
    }

    def 'purpose policies reject credential confusion and requester metadata before application'() {
        given:
        def invoked = new AtomicBoolean()
        startPolicies(purposePolicy(), { value, observer -> invoked.set(true); observer.onNext(value); observer.onCompleted() })
        def headers = new Metadata()
        def credential = Metadata.Key.of(PURPOSE_HEADER, Metadata.ASCII_STRING_MARSHALLER)
        if (mode != 'core-only') headers.put(credential, PURPOSE_KEY)
        if (mode in ['core-only', 'both']) headers.put(RpcMetadata.KEY, KEY)
        if (mode == 'duplicate') headers.put(credential, PURPOSE_KEY)
        if (mode == 'cross-purpose') headers.put(Metadata.Key.of('x-armoney-migration-stage-key', Metadata.ASCII_STRING_MARSHALLER), PURPOSE_KEY)
        if (mode == 'owner') headers.put(RpcMetadata.OWNER, OWNER.toString())
        if (mode == 'email') headers.put(RpcMetadata.EMAIL, 'owner@example.test')
        if (mode == 'bearer') headers.put(RpcMetadata.AUTHORIZATION, 'Bearer fixture')
        when:
        extended(raw('client', headers))
        then:
        def denied = thrown(StatusRuntimeException)
        denied.status.code == Status.Code.UNAUTHENTICATED
        !invoked.get()
        where:
        mode << ['core-only', 'both', 'duplicate', 'cross-purpose', 'owner', 'email', 'bearer']
    }

    def 'existing dotted writer identifiers survive authenticated purpose transport'() {
        given:
        def observed = new AtomicReference<String>()
        def policy = RpcMethodPolicy.purpose(PURPOSE_HEADER, ['auth.primary': [PURPOSE_KEY, PREVIOUS_KEY]],
            4096, 32768, Duration.ofSeconds(2))
        startPolicies(policy, { value, observer ->
            observed.set(RpcPrincipal.requireWriter())
            observer.onNext(value); observer.onCompleted()
        }, policy)
        expect:
        extended() == ([7] as byte[])
        observed.get() == 'auth.primary'
        when:
        def previous = new Metadata()
        previous.put(Metadata.Key.of(PURPOSE_HEADER, Metadata.ASCII_STRING_MARSHALLER), PREVIOUS_KEY)
        then:
        extended(raw('client', previous)) == ([7] as byte[])
        observed.get() == 'auth.primary'
    }

    def 'purpose credential cannot authorize a core method or health without its exact policy'() {
        given:
        startPolicies(purposePolicy(), { value, observer -> observer.onNext(value); observer.onCompleted() })
        def headers = new Metadata(); headers.put(Metadata.Key.of(PURPOSE_HEADER, Metadata.ASCII_STRING_MARSHALLER), PURPOSE_KEY)
        when:
        call(raw('client', headers))
        then:
        def denied = thrown(StatusRuntimeException)
        denied.status.code == Status.Code.UNAUTHENTICATED
        when:
        def coreHeaders = new Metadata(); coreHeaders.put(RpcMetadata.KEY, KEY)
        HealthGrpc.newBlockingStub(raw('client', coreHeaders)).withDeadlineAfter(2, TimeUnit.SECONDS).check(HealthCheckRequest.defaultInstance)
        then:
        def healthDenied = thrown(StatusRuntimeException)
        healthDenied.status.code == Status.Code.UNAUTHENTICATED
        expect:
        HealthGrpc.newBlockingStub(raw('client', headers)).withDeadlineAfter(2, TimeUnit.SECONDS)
            .check(HealthCheckRequest.defaultInstance).status == HealthCheckResponse.ServingStatus.SERVING
    }

    def 'only named purpose method gets extended request size and its own deadline cap'() {
        given:
        def invoked = new AtomicBoolean()
        startPolicies(purposePolicy(12288, Duration.ofMillis(100)), { value, observer ->
            invoked.set(true)
            if (value.length > 1) { observer.onNext(value); observer.onCompleted() }
        })
        expect:
        extended(client.channel(), new byte[6000]).length == 6000
        when:
        def core = new Metadata(); core.put(RpcMetadata.KEY, KEY)
        call(raw('client', core), new byte[6000])
        then:
        def boundedCore = thrown(StatusRuntimeException)
        boundedCore.status.code == Status.Code.RESOURCE_EXHAUSTED
        when:
        extended(client.channel(), new byte[12289])
        then:
        def boundedPurpose = thrown(StatusRuntimeException)
        boundedPurpose.status.code == Status.Code.RESOURCE_EXHAUSTED
        when:
        extended(client.channel(), [1] as byte[], 2000)
        then:
        def expired = thrown(StatusRuntimeException)
        expired.status.code == Status.Code.DEADLINE_EXCEEDED
        invoked.get()
    }

    def 'opaque delegation is required only by explicitly listed purpose methods'() {
        given:
        def seen = new AtomicReference<String>()
        startPolicies(purposePolicy(4096, Duration.ofSeconds(2), ['x-assistant-delegation': 64]), { value, observer ->
            seen.set(RpcPrincipal.requireContext('x-assistant-delegation'))
            observer.onNext(value); observer.onCompleted()
        })
        when:
        extended()
        then:
        def missing = thrown(StatusRuntimeException)
        missing.status.code == Status.Code.UNAUTHENTICATED
        when:
        def metadata = new Metadata(); metadata.put(Metadata.Key.of('x-assistant-delegation', Metadata.ASCII_STRING_MARSHALLER), 'opaque-fixture')
        then:
        extended(ClientInterceptors.intercept(client.channel(), MetadataUtils.newAttachHeadersInterceptor(metadata))) == ([7] as byte[])
        seen.get() == 'opaque-fixture'
        when:
        def health = new Metadata(); health.put(Metadata.Key.of(PURPOSE_HEADER, Metadata.ASCII_STRING_MARSHALLER), PURPOSE_KEY)
        health.put(Metadata.Key.of('x-assistant-delegation', Metadata.ASCII_STRING_MARSHALLER), 'opaque-fixture')
        HealthGrpc.newBlockingStub(raw('client', health)).withDeadlineAfter(2, TimeUnit.SECONDS).check(HealthCheckRequest.defaultInstance)
        then:
        def extraContext = thrown(StatusRuntimeException)
        extraContext.status.code == Status.Code.UNAUTHENTICATED
    }

    def 'purpose credentials preserve existing 512 character bound without enlarging core credentials'() {
        given:
        String header = 'x-armoney-auth-status-key'
        String key = 'p' * 512
        def invoked = new AtomicBoolean()
        def policy = RpcMethodPolicy.purpose(header, ['auth': [key]], 12288, 12288, Duration.ofSeconds(4))
        startPolicies(policy, { value, observer -> invoked.set(true); observer.onNext(value); observer.onCompleted() }, policy)
        client.close()
        client = RpcChannels.openPurpose(purposeConfig('client'), new RpcEndpoint('localhost', host.port()),
            [(EXTENDED.fullMethodName): RpcClientMethodPolicy.purpose(header, key, 12288, 12288, Duration.ofSeconds(4))])
        expect:
        extended() == ([7] as byte[])
        invoked.get()
        when:
        invoked.set(false)
        def invalid = new Metadata()
        invalid.put(Metadata.Key.of(header, Metadata.ASCII_STRING_MARSHALLER), key + 'p')
        extended(raw('client', invalid))
        then:
        def denied = thrown(StatusRuntimeException)
        denied.status.code == Status.Code.UNAUTHENTICATED
        !invoked.get()
        when:
        RpcMethodPolicy.core(key)
        then:
        thrown(IllegalArgumentException)
        when:
        RpcClientMethodPolicy.purpose(header, key + 'p', 12288, 12288, Duration.ofSeconds(4))
        then:
        thrown(IllegalArgumentException)
    }

    def 'ambiguous writer keys and incomplete method policies fail at startup'() {
        when:
        RpcMethodPolicy.purpose(PURPOSE_HEADER, ['writer_a': [PURPOSE_KEY], 'writer_b': [PURPOSE_KEY]], 4096, 32768, Duration.ofSeconds(2))
        then:
        thrown(IllegalArgumentException)
        when:
        RpcServerHost.start(purposeConfig('server'), { true }, [], ['test.Unknown/Call': purposePolicy()])
        then:
        thrown(IllegalArgumentException)
        expect:
        !purposePolicy().toString().contains(PURPOSE_KEY)
        !RpcClientMethodPolicy.purpose(PURPOSE_HEADER, PURPOSE_KEY, 4096, 32768, Duration.ofSeconds(30)).toString().contains(PURPOSE_KEY)
    }

    def 'valid mutual TLS carries authenticated requester and bounded metadata'() {
        given:
        def seen = new AtomicReference<UUID>()
        def hint = new AtomicReference<String>()
        start({ value, observer ->
            seen.set(RpcIdentity.requireRequester()); hint.set(RpcIdentity.emailHint().orElse(null))
            observer.onNext(value); observer.onCompleted()
        })
        def metadata = new Metadata()
        metadata.put(RpcMetadata.OWNER, OWNER.toString())
        metadata.put(RpcMetadata.EMAIL, 'owner@example.test')
        def authenticated = ClientInterceptors.intercept(client.channel(), MetadataUtils.newAttachHeadersInterceptor(metadata))
        expect:
        call(authenticated) == ([7] as byte[])
        seen.get() == OWNER
        hint.get() == 'owner@example.test'
        host.isReady()
    }

    def 'health uses current owner readiness and the same authentication'() {
        given:
        def ready = new AtomicBoolean(true)
        start({ value, observer -> observer.onNext(value); observer.onCompleted() }, ready)
        def stub = RpcCalls.bounded(HealthGrpc.newBlockingStub(client.channel()), Duration.ofSeconds(2))
        expect:
        stub.check(HealthCheckRequest.defaultInstance).status == HealthCheckResponse.ServingStatus.SERVING
        when:
        ready.set(false)
        then:
        !host.isReady()
        stub.check(HealthCheckRequest.defaultInstance).status == HealthCheckResponse.ServingStatus.NOT_SERVING
        when:
        HealthGrpc.newBlockingStub(raw()).withDeadlineAfter(2, TimeUnit.SECONDS).check(HealthCheckRequest.defaultInstance)
        then:
        def rejected = thrown(StatusRuntimeException)
        rejected.status.code == Status.Code.UNAUTHENTICATED
    }

    def 'missing wrong and duplicate metadata fail closed before application'() {
        given:
        def invoked = new AtomicBoolean()
        start({ value, observer -> invoked.set(true); observer.onNext(value); observer.onCompleted() })
        def headers = new Metadata()
        if (mode != 'missing') headers.put(RpcMetadata.KEY, mode == 'wrong' ? 'wrong-key' : KEY)
        if (mode == 'duplicate-key') headers.put(RpcMetadata.KEY, KEY)
        if (mode == 'malformed-owner') headers.put(RpcMetadata.OWNER, 'not-a-uuid')
        if (mode == 'duplicate-owner') { headers.put(RpcMetadata.OWNER, OWNER.toString()); headers.put(RpcMetadata.OWNER, OWNER.toString()) }
        if (mode == 'duplicate-bearer') { headers.put(RpcMetadata.AUTHORIZATION, 'Bearer one'); headers.put(RpcMetadata.AUTHORIZATION, 'Bearer two') }
        when:
        call(raw('client.p12', headers))
        then:
        def rejected = thrown(StatusRuntimeException)
        rejected.status.code == Status.Code.UNAUTHENTICATED
        !invoked.get()
        where:
        mode << ['missing', 'wrong', 'duplicate-key', 'malformed-owner', 'duplicate-owner', 'duplicate-bearer']
    }

    def 'trusted service without requester cannot enter an owner method'() {
        given:
        start({ value, observer -> RpcIdentity.requireRequester(); observer.onNext(value); observer.onCompleted() })
        when:
        call()
        then:
        def rejected = thrown(StatusRuntimeException)
        rejected.status.code == Status.Code.UNAUTHENTICATED
    }

    def 'untrusted or missing certificate cannot authenticate even with valid service key'() {
        given:
        start()
        def headers = new Metadata(); headers.put(RpcMetadata.KEY, KEY)
        when:
        call(raw(store, headers))
        then:
        def rejected = thrown(StatusRuntimeException)
        rejected.status.code in [Status.Code.UNAVAILABLE, Status.Code.DEADLINE_EXCEEDED]
        where:
        store << ['stranger.p12', 'trust.p12']
    }

    def 'client rejects the wrong server hostname with no authority override'() {
        given:
        start()
        def headers = new Metadata(); headers.put(RpcMetadata.KEY, KEY)
        when:
        call(raw('client.p12', headers, '127.0.0.1'))
        then:
        def rejected = thrown(StatusRuntimeException)
        rejected.status.code in [Status.Code.UNAVAILABLE, Status.Code.DEADLINE_EXCEEDED]
    }

    def 'oversized request and response never reach successful completion'() {
        given:
        start({ value, observer -> observer.onNext(new byte[131073]); observer.onCompleted() })
        when:
        call()
        then:
        def response = thrown(StatusRuntimeException)
        response.status.code == Status.Code.RESOURCE_EXHAUSTED
        when:
        call(client.channel(), new byte[4097])
        then:
        def request = thrown(StatusRuntimeException)
        request.status.code in [Status.Code.CANCELLED, Status.Code.RESOURCE_EXHAUSTED]
    }

    def 'handler failures are sanitized'() {
        given:
        start({ value, observer -> throw new IllegalStateException('secret fixture marker') })
        when:
        call()
        then:
        def rejected = thrown(StatusRuntimeException)
        rejected.status.code == Status.Code.INTERNAL
        !rejected.message.contains('secret fixture marker')
    }

    def 'provider token authorization preserves the existing 8192 character token limit'() {
        given:
        def received = new AtomicReference<String>()
        start({ value, observer ->
            received.set(RpcIdentity.authorization().orElse(null))
            observer.onNext(value); observer.onCompleted()
        })
        String authorization = 'Bearer ' + ('a' * 8192)
        def headers = new Metadata()
        headers.put(RpcMetadata.KEY, KEY)
        headers.put(RpcMetadata.AUTHORIZATION, authorization)
        expect:
        authorization.length() == 8199
        call(raw('client.p12', headers)) == ([7] as byte[])
        received.get() == authorization
        when:
        def oversized = new Metadata()
        oversized.put(RpcMetadata.KEY, KEY)
        oversized.put(RpcMetadata.AUTHORIZATION, authorization + 'a')
        call(raw('client.p12', oversized))
        then:
        def rejected = thrown(StatusRuntimeException)
        rejected.status.code == Status.Code.UNAUTHENTICATED
        received.get() == authorization
        when:
        RpcCalls.withContext(HealthGrpc.newBlockingStub(client.channel()), null, null, authorization + 'a')
        then:
        thrown(IllegalArgumentException)
    }

    def 'aggregate metadata over sixteen KiB fails closed before application'() {
        given:
        def invoked = new AtomicBoolean()
        start({ value, observer -> invoked.set(true); observer.onNext(value); observer.onCompleted() })
        def headers = new Metadata()
        headers.put(RpcMetadata.KEY, KEY)
        headers.put(Metadata.Key.of('x-test-padding', Metadata.ASCII_STRING_MARSHALLER), 'a' * 16384)
        when:
        call(raw('client.p12', headers))
        then:
        def rejected = thrown(StatusRuntimeException)
        // Netty enforces the peer's advertised HTTP/2 header-list limit before
        // sending this stream; assert that precise bound failure, not a handler error.
        rejected.status.code == Status.Code.INTERNAL
        rejected.status.description == 'http2 exception'
        rejected.status.cause.class.simpleName == 'HeaderListSizeException'
        rejected.status.cause.message.contains('(16384)')
        !invoked.get()
    }

    def 'deadline cancels an unfinished call and capacity returns after cancellation'() {
        given:
        def entered = new CountDownLatch(16)
        start({ value, observer ->
            if (value[0] == 1) entered.countDown()
            else { observer.onNext(value); observer.onCompleted() }
        })
        def pending = (1..16).collect {
            ClientCalls.futureUnaryCall(client.channel().newCall(ECHO, CallOptions.DEFAULT.withDeadlineAfter(5, TimeUnit.SECONDS)), [1] as byte[])
        }
        assert entered.await(3, TimeUnit.SECONDS)
        when:
        call()
        then:
        def saturated = thrown(StatusRuntimeException)
        saturated.status.code == Status.Code.RESOURCE_EXHAUSTED
        when:
        pending.first().cancel(true)
        def recovered = false
        long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
        while (!recovered && System.nanoTime() < until) {
            try { recovered = call() == ([7] as byte[]) }
            catch (StatusRuntimeException unavailable) {
                assert unavailable.status.code == Status.Code.RESOURCE_EXHAUSTED
                Thread.sleep(10)
            }
        }
        then:
        recovered
        when:
        pending.each { it.cancel(true) }
        call(client.channel(), [1] as byte[], 100)
        then:
        def expired = thrown(StatusRuntimeException)
        expired.status.code == Status.Code.DEADLINE_EXCEEDED
        cleanup:
        pending?.each { it.cancel(true) }
    }

    def 'blocked synchronous handlers retain capacity after #termination until their callbacks return'() {
        given:
        def entered = new CountDownLatch(16)
        def release = new CountDownLatch(1)
        def returned = new CountDownLatch(16)
        def extraEntered = new AtomicBoolean()
        start({ value, observer ->
            if (value[0] == 1) {
                entered.countDown()
                try { assert release.await(15, TimeUnit.SECONDS) }
                finally { returned.countDown() }
            } else {
                if (value[0] == 2) extraEntered.set(true)
                observer.onNext(value); observer.onCompleted()
            }
        })
        assert call() == ([7] as byte[]) // Complete TLS setup before the bounded batch.
        def pending = (1..16).collect {
            ClientCalls.futureUnaryCall(client.channel().newCall(ECHO,
                CallOptions.DEFAULT.withDeadlineAfter(termination == 'cancellation' ? 10 : 3, TimeUnit.SECONDS)), [1] as byte[])
        }
        assert entered.await(2, TimeUnit.SECONDS)

        when:
        if (termination == 'cancellation') pending.each { assert it.cancel(true) }
        else pending.each {
            try { it.get(5, TimeUnit.SECONDS); assert false }
            catch (ExecutionException expired) {
                assert Status.fromThrowable(expired.cause).code == Status.Code.DEADLINE_EXCEEDED
            }
        }
        // Give the transport cancellation/deadline callbacks time to run; the
        // application callbacks deliberately remain blocked throughout.
        Thread.sleep(100)
        call(client.channel(), [2] as byte[])
        then:
        def saturated = thrown(StatusRuntimeException)
        saturated.status.code == Status.Code.RESOURCE_EXHAUSTED
        !extraEntered.get()
        returned.count == 16

        when:
        release.countDown()
        assert returned.await(3, TimeUnit.SECONDS)
        boolean recovered = false
        long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
        while (!recovered && System.nanoTime() < until) {
            try { recovered = call(client.channel(), [2] as byte[]) == ([2] as byte[]) }
            catch (StatusRuntimeException unavailable) {
                assert unavailable.status.code == Status.Code.RESOURCE_EXHAUSTED
                Thread.sleep(10)
            }
        }
        then:
        recovered
        extraEntered.get()

        cleanup:
        release.countDown()
        pending?.each { it.cancel(true) }

        where:
        termination << ['cancellation', 'deadline']
    }

    def 'terminal cleanup is forwarded once after response close or deadline close for #termination'() {
        given:
        def terminalEntered = new CountDownLatch(16)
        def releaseCleanup = new CountDownLatch(1)
        def terminalReturned = new CountDownLatch(16)
        def completes = new AtomicInteger()
        def cancels = new AtomicInteger()
        def handler = ServerCalls.asyncUnaryCall({ byte[] value, StreamObserver<byte[]> observer ->
            if (value[0] != 1 || termination == 'response') {
                observer.onNext(value); observer.onCompleted()
            }
        } as ServerCalls.UnaryMethod<byte[], byte[]>)
        ServerCallHandler<byte[], byte[]> instrumented = { ServerCall<byte[], byte[]> serverCall, Metadata headers ->
            def delegate = handler.startCall(serverCall, headers)
            new ForwardingServerCallListener.SimpleForwardingServerCallListener<byte[]>(delegate) {
                private void cleanup(boolean cancelled) {
                    if (cancelled) cancels.incrementAndGet()
                    else completes.incrementAndGet()
                    terminalEntered.countDown()
                    try { assert releaseCleanup.await(15, TimeUnit.SECONDS) }
                    finally { terminalReturned.countDown() }
                }
                @Override void onCancel() { try { super.onCancel() } finally { cleanup(true) } }
                @Override void onComplete() { try { super.onComplete() } finally { cleanup(false) } }
            }
        } as ServerCallHandler<byte[], byte[]>
        BindableService service = { -> ServerServiceDefinition.builder('test.Transport').addMethod(ECHO, instrumented).build() } as BindableService
        host = RpcServerHost.start(config('server.p12', [INTERNAL_GRPC_PORT: RpcTestCertificates.availablePort().toString()]), { true }, [service])
        client = RpcChannels.open(config('client.p12'), new RpcEndpoint('localhost', host.port()))
        def pending = (1..16).collect {
            ClientCalls.futureUnaryCall(client.channel().newCall(ECHO,
                CallOptions.DEFAULT.withDeadlineAfter(3, TimeUnit.SECONDS)), [1] as byte[])
        }

        expect:
        terminalEntered.await(6, TimeUnit.SECONDS)
        completes.get() == (termination == 'response' ? 16 : 0)
        cancels.get() == (termination == 'deadline' ? 16 : 0)
        terminalReturned.count == 16

        when:
        call()
        then:
        def saturated = thrown(StatusRuntimeException)
        saturated.status.code == Status.Code.RESOURCE_EXHAUSTED

        when:
        releaseCleanup.countDown()
        assert terminalReturned.await(3, TimeUnit.SECONDS)
        boolean recovered = false
        long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
        while (!recovered && System.nanoTime() < until) {
            try { recovered = call() == ([7] as byte[]) }
            catch (StatusRuntimeException unavailable) {
                assert unavailable.status.code == Status.Code.RESOURCE_EXHAUSTED
                Thread.sleep(10)
            }
        }
        then:
        recovered

        cleanup:
        releaseCleanup.countDown()
        pending?.each { it.cancel(true) }

        where:
        termination << ['response', 'deadline']
    }

    def 'startCall errors propagate without leaking capacity when no listener was returned'() {
        given:
        // Exercise the interceptor synchronously: a real network deliberately
        // dispatches Errors to an uncaught-exception handler on another thread.
        def timer = Executors.newSingleThreadScheduledExecutor()
        def constructor = Class.forName('com.arman.bank.runtime.rpc.RpcServerHost$Guard')
            .getDeclaredConstructor(Map, ScheduledExecutorService)
        constructor.accessible = true
        ServerInterceptor guard = constructor.newInstance([(ECHO.fullMethodName): RpcMethodPolicy.core(KEY)], timer) as ServerInterceptor
        def certificate = new java.security.cert.Certificate('synthetic') {
            @Override byte[] getEncoded() { new byte[0] }
            @Override void verify(java.security.PublicKey key) {}
            @Override void verify(java.security.PublicKey key, String provider) {}
            @Override java.security.PublicKey getPublicKey() { null }
            @Override String toString() { 'synthetic transport certificate' }
        }
        def session = Stub(javax.net.ssl.SSLSession) {
            getPeerCertificates() >> ([certificate] as java.security.cert.Certificate[])
        }
        def attributes = Attributes.newBuilder().set(Grpc.TRANSPORT_ATTR_SSL_SESSION, session).build()
        def serverCall = new ServerCall<byte[], byte[]>() {
            @Override void request(int count) {}
            @Override void sendHeaders(Metadata metadata) {}
            @Override void sendMessage(byte[] value) {}
            @Override void close(Status status, Metadata metadata) {}
            @Override boolean isCancelled() { false }
            @Override MethodDescriptor<byte[], byte[]> getMethodDescriptor() { ECHO }
            @Override Attributes getAttributes() { attributes }
        }
        def headers = new Metadata(); headers.put(RpcMetadata.KEY, KEY)
        def failure = new AssertionError((Object) 'synthetic transport fixture')
        ServerCallHandler failing = { call, metadata -> throw failure } as ServerCallHandler
        def admitted = new AtomicBoolean()
        ServerCallHandler valid = { call, metadata ->
            admitted.set(true)
            new ServerCall.Listener<byte[]>() {}
        } as ServerCallHandler

        when:
        16.times {
            try { guard.interceptCall(serverCall, headers, failing); assert false }
            catch (AssertionError propagated) { assert propagated.is(failure) }
        }
        def listener = guard.interceptCall(serverCall, headers, valid)
        then:
        admitted.get()

        when:
        listener.onComplete()
        admitted.set(false)
        def recovered = guard.interceptCall(serverCall, headers, valid)
        then:
        admitted.get()

        cleanup:
        recovered?.onComplete()
        timer.shutdownNow()
    }

    def 'outbound and listener flags are independent and disabled config reads no secrets'() {
        expect:
        !RpcConfiguration.from([:]).enabled()
        !RpcConfiguration.from([:]).outboundEnabled()
        config('client.p12', [INTERNAL_GRPC_ENABLED: 'false']).outboundEnabled()
        config('client.p12', [INTERNAL_RPC_TRANSPORT: 'http']).enabled()
        !RpcConfiguration.from([:]).toString().contains(KEY)
        when:
        def disabled = RpcServerHost.start(RpcConfiguration.from([:]), { false }, [])
        then:
        disabled.isReady()
        disabled.port() == -1
        cleanup:
        disabled?.close()
    }

    def 'invalid stores or passwords cannot create a fallback channel'() {
        when:
        RpcChannels.open(config('client.p12', [RPC_TLS_KEY_PASSWORD: 'incorrect-password']), new RpcEndpoint('localhost', 9090))
        then:
        thrown(IOException)
    }

    def 'absent key password loads same-password PKCS12 without mutating configuration input'() {
        given:
        def serverSettings = certificates.environment('server', [INTERNAL_GRPC_PORT: RpcTestCertificates.availablePort().toString()])
        def clientSettings = certificates.environment('client', [:])
        serverSettings.remove('RPC_TLS_KEY_PASSWORD')
        clientSettings.remove('RPC_TLS_KEY_PASSWORD')
        BindableService service = { -> ServerServiceDefinition.builder('test.Transport')
            .addMethod(ECHO, ServerCalls.asyncUnaryCall({ byte[] value, StreamObserver<byte[]> observer ->
                observer.onNext(value); observer.onCompleted()
            } as ServerCalls.UnaryMethod<byte[], byte[]>)).build()
        } as BindableService
        host = RpcServerHost.start(RpcConfiguration.from(serverSettings), { true }, [service])
        client = RpcChannels.open(RpcConfiguration.from(clientSettings), new RpcEndpoint('localhost', host.port()))
        expect:
        call() == ([7] as byte[])
        !serverSettings.containsKey('RPC_TLS_KEY_PASSWORD')
        !clientSettings.containsKey('RPC_TLS_KEY_PASSWORD')
        when:
        def purpose = certificates.environment('client', [:])
        purpose.remove('RPC_TLS_KEY_PASSWORD'); purpose.remove('INTERNAL_AUTH_KEY')
        def rawClient = NettyChannelBuilder.forAddress('localhost', host.port())
            .sslContext(RpcTls.client(RpcConfiguration.fromPurpose(purpose))).disableRetry().build()
        rawChannels.add(rawClient)
        def headers = new Metadata(); headers.put(RpcMetadata.KEY, KEY)
        then:
        call(ClientInterceptors.intercept(rawClient, MetadataUtils.newAttachHeadersInterceptor(headers))) == ([7] as byte[])
    }

    def 'explicit distinct key password loads actual PKCS12 key and incorrect explicit value fails closed'() {
        given:
        start()
        client.close()
        client = RpcChannels.open(config('client-distinct', [RPC_TLS_KEY_PASSWORD: RpcTestCertificates.DISTINCT_KEY_PASSWORD]),
            new RpcEndpoint('localhost', host.port()))
        expect:
        call() == ([7] as byte[])
        when:
        RpcChannels.open(config('client-distinct'), new RpcEndpoint('localhost', host.port()))
        then:
        def wrong = thrown(IOException)
        wrong.message == 'Private RPC channel initialization failed'
        wrong.cause == null
        !wrong.message.contains(RpcTestCertificates.DISTINCT_KEY_PASSWORD)
    }

    def 'explicit empty or blank key password is invalid rather than defaulted'() {
        when:
        config('client', [RPC_TLS_KEY_PASSWORD: supplied])
        then:
        def invalid = thrown(IllegalArgumentException)
        invalid.message == 'Missing or invalid RPC_TLS_KEY_PASSWORD'
        where:
        supplied << ['', ' ', '\t']
    }

    def 'expired caller budget rejects before dispatch and close is idempotent'() {
        given:
        start()
        def scheduler = Executors.newSingleThreadScheduledExecutor()
        def context = Context.current().withDeadlineAfter(-1, TimeUnit.MILLISECONDS, scheduler)
        when:
        context.run { RpcCalls.bounded(HealthGrpc.newBlockingStub(client.channel()), Duration.ofSeconds(2)) }
        then:
        def expired = thrown(StatusRuntimeException)
        expired.status.code == Status.Code.DEADLINE_EXCEEDED
        when:
        host.close(); host.close()
        then:
        !host.isReady()
        cleanup:
        context?.cancel(null)
        scheduler.shutdownNow()
    }
}
