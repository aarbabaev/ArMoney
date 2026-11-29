package com.arman.bank.userservice

import com.arman.bank.rpc.user.v1.*
import com.arman.bank.runtime.Database
import com.arman.bank.runtime.rpc.*
import com.arman.bank.userservice.application.*
import com.arman.bank.userservice.domain.MigrationBaseline
import com.arman.bank.userservice.infrastructure.*
import io.grpc.Status
import io.grpc.StatusRuntimeException
import org.testcontainers.containers.PostgreSQLContainer
import spock.lang.Shared
import spock.lang.Specification
import java.time.Duration

/** Real typed Netty mTLS calls and isolated migrated PostgreSQL, never the live stack. */
class UserRpcIntegrationSpec extends Specification {
    @Shared RpcTestCertificates certificates
    PostgreSQLContainer postgres
    Database db
    ProfileShards shards
    RpcServerHost host
    RpcChannels channel
    UUID alice = UUID.randomUUID()
    UUID bob = UUID.randomUUID()

    def setupSpec() { certificates = new RpcTestCertificates() }
    def cleanupSpec() { certificates?.close() }
    def setup() {
        postgres = new PostgreSQLContainer('postgres:17.6-alpine')
        postgres.start()
        db = new Database(postgres.jdbcUrl, postgres.username, postgres.password)
        shards = new ProfileShards([primary: db], [:], 'primary')
        def service = new ProfileService(new PostgresProfiles(shards))
        host = RpcServerHost.start(certificates.config('server.p12',
            [INTERNAL_GRPC_PORT: RpcTestCertificates.availablePort().toString()]), shards::ready, [new UserRpcAdapter(service)])
        channel = RpcChannels.open(certificates.config('client.p12'), new RpcEndpoint('localhost', host.port()))
    }
    def cleanup() { channel?.close(); host?.close(); shards?.close(); postgres?.stop() }
    def stub(UUID owner = alice, String email = 'synthetic@example.test') {
        RpcCalls.bounded(RpcCalls.withContext(UserRpcGrpc.newBlockingStub(channel.channel()), owner, email, null), Duration.ofSeconds(5))
    }
    static PhoneRequest phone(String value = '+971501234567') { PhoneRequest.newBuilder().setPhoneNumber(value).build() }
    static SaveProfileRequest name(String value) { SaveProfileRequest.newBuilder().setDisplayName(value).build() }

    def 'five real wire methods preserve registration replay stable profile identity and owner isolation'() {
        expect:
        stub().getProfile(Empty.defaultInstance).rejection.code == RejectionCode.NOT_FOUND_REJECTED
        stub().registerPhone(phone()).resultCase == EmptyReply.ResultCase.SUCCESS
        stub().registerPhone(phone()).resultCase == EmptyReply.ResultCase.SUCCESS
        stub(bob).resolvePhone(phone()).rejection.code == RejectionCode.NOT_FOUND_REJECTED
        when:
        def first = stub().saveProfile(name(' Synthetic ')).profile
        def second = stub().saveProfile(name('Updated')).profile
        def recipient = stub(bob).resolvePhone(phone()).recipient
        then:
        first.id == second.id
        first.id != alice.toString()
        first.identityId == alice.toString()
        first.displayName == 'Synthetic'
        first.phoneNumber == '+971501234567'
        first.hasPhoneVerified() && !first.phoneVerified
        stub().getProfile(Empty.defaultInstance).profile.displayName == 'Updated'
        stub(bob).getProfile(Empty.defaultInstance).rejection.code == RejectionCode.NOT_FOUND_REJECTED
        recipient.identityId == alice.toString()
        recipient.displayName == 'Updated'
        stub().changePhone(phone()).profile.id == first.id
        stub().changePhone(phone('+971501234568')).rejection.code == RejectionCode.REGISTRATION_PHONE_CONFLICT
        stub(bob).registerPhone(phone()).rejection.code == RejectionCode.REGISTRATION_PHONE_CONFLICT
        new PostgresProfiles(shards).find(alice).get().phoneNumber() == '+971501234567'
        !new PostgresProfiles(shards).find(alice).get().phoneVerified()
    }

    def 'trusted email validation and required field presence reject before persistence'() {
        expect:
        stub().saveProfile(SaveProfileRequest.defaultInstance).rejection.code == RejectionCode.BAD_REQUEST_REJECTED
        stub().saveProfile(name(' ')).rejection.code == RejectionCode.INVALID_REQUEST
        stub(alice, 'invalid-email').saveProfile(name('Synthetic')).rejection.code == RejectionCode.INVALID_REQUEST
        stub().registerPhone(PhoneRequest.defaultInstance).rejection.code == RejectionCode.BAD_REQUEST_REJECTED
        stub().registerPhone(phone('0501234567')).rejection.code == RejectionCode.INVALID_REQUEST
        db.transaction { it.fetchCount(org.jooq.impl.DSL.table('profile_directory')) } == 0
        db.transaction { it.fetchCount(org.jooq.impl.DSL.table('registration_phone_claims')) } == 0
    }

    def 'service authentication alone never supplies a requester'() {
        when:
        stub(null).saveProfile(name('Synthetic'))
        then:
        def failure = thrown(StatusRuntimeException)
        failure.status.code == Status.Code.UNAUTHENTICATED
        db.transaction { it.fetchCount(org.jooq.impl.DSL.table('profiles')) } == 0
    }

    def 'actual reserved migration returns distinct locked rejection over the wire'() {
        given:
        stub().registerPhone(phone())
        def saved = stub().saveProfile(name('Synthetic')).profile
        def command = MigrationBaselineSpec.stage(alice, UUID.fromString(saved.id))
        def decision = { ignored -> throw new IllegalStateException('Not needed for stage') } as MigrationDecisionPort
        def proof = { first, second -> throw new IllegalStateException('Not needed for stage') } as MigrationPublicationEvidencePort
        new PostgresMigrationBaselineStore(shards, decision, proof).stage('auth', MigrationBaseline.stage(command))
        expect:
        stub().registerPhone(phone()).rejection.code == RejectionCode.MIGRATION_LOCKED_REJECTED
        stub().getProfile(Empty.defaultInstance).profile.id == saved.id
    }

    def 'actual lookup quota retains retry metadata'() {
        given:
        db.transaction { sql -> sql.execute('insert into phone_lookup_limits(requester_id, window_start, attempts) values (?, current_timestamp, 30)', bob); null }
        when:
        def rejected = stub(bob).resolvePhone(phone()).rejection
        then:
        rejected.code == RejectionCode.LOOKUP_LIMIT_EXCEEDED
        rejected.hasRetryAfterSeconds() && rejected.retryAfterSeconds == 60
    }
}
