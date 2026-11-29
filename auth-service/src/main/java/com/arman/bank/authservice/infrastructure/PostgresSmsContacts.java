package com.arman.bank.authservice.infrastructure;

import com.arman.bank.authservice.application.SmsContacts;
import com.arman.bank.authservice.domain.VerificationProjection;
import com.arman.bank.runtime.Database;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Objects;
import java.util.UUID;
import org.jooq.DSLContext;
import org.jooq.Record;
import static com.arman.bank.authservice.application.SmsContacts.Error.*;

/** Durable contact evidence only. Login-admission and replay deadlines remain unchanged. */
public final class PostgresSmsContacts implements SmsContacts {
    private final Database database;
    private final LegacyMigrationManagedProofCrypto migrationCrypto;
    public PostgresSmsContacts(Database database, LegacyMigrationManagedProofCrypto migrationCrypto) {
        this.database = Objects.requireNonNull(database); this.migrationCrypto = migrationCrypto;
    }
    @Override public Contact current(UUID identity) {
        if (identity == null) throw new Failure(NOT_FOUND);
        try {
            return database.transaction(sql -> {
                sql.execute("set local lock_timeout = '2s'");
                sql.execute("set local statement_timeout = '3s'");
                PostgresVerificationProjectionStore.lockControls(sql);
                var owner = sql.fetchOne("select id from identities where id=?", identity);
                if (owner == null) throw new Failure(NOT_FOUND);
                PostgresLegacyMigrationStore.lockOwner(sql, identity);
                var registration = sql.fetchOne("select * from managed_registration_principals where identity_id=?", identity);
                var migration = sql.fetchOne("select * from migration_banking_authority_current where identity_id=?", identity);
                var source = sql.fetchOne("select * from managed_identity_sources where identity_id=?", identity);
                if (registration != null && migration != null) throw new Failure(UNAVAILABLE);
                if (migration != null) {
                    if (source == null || !SourceEligibilitySql.MIGRATION.equals(source.get("source_kind"))) throw new Failure(UNAVAILABLE);
                    var selected = sql.fetchOne("select state from migration_banking_authorities where identity_id=? and decision_id=? and verification_epoch=? and source_revision=?",
                        identity, migration.get("decision_id"), migration.get("current_epoch"), migration.get("current_source_revision"));
                    if (selected != null && "SUSPENDED".equals(selected.get("state"))) throw new Failure(UNVERIFIED);
                    var current = SourceEligibilitySql.requireCurrent(sql, migration.get("issuer",String.class), migration.get("subject",String.class), migrationCrypto);
                    var authority = current.authority();
                    if (!identity.equals(authority.get("identity_id"))) throw new Failure(UNAVAILABLE);
                    return new Contact(identity, authority.get("canonical_phone",String.class), number(authority,"phone_receipt_generation"));
                }
                if (registration == null) {
                    if (source != null) throw new Failure(UNAVAILABLE);
                    if (sql.fetchOne("select registration_phone from identities where id=?",identity).get(0)==null)
                        throw new Failure(NOT_FOUND);
                    throw new Failure(UNVERIFIED); // A legacy phone claim or provider flag is not verification evidence.
                }
                UUID enrollment = registration.get("enrollment_id",UUID.class);
                if (source != null && (!"REGISTRATION_DUAL_CONTACT".equals(source.get("source_kind"))
                    || !enrollment.equals(source.get("registration_enrollment_id")))) throw new Failure(UNAVAILABLE);
                return registration(sql, identity, enrollment);
            });
        } catch (Failure rejected) { throw rejected; }
        catch (RuntimeException unavailable) { throw new Failure(UNAVAILABLE); }
    }
    private static Contact registration(DSLContext sql,UUID identity,UUID enrollment) {
        var e = required(sql.fetchOne("select * from verification_enrollments where id=?", enrollment));
        var a = required(sql.fetchOne("select * from verification_authorities where enrollment_id=?", enrollment));
        if (!"PROJECTED".equals(a.get("state")) || !"VERIFIED".equals(e.get("state"))) throw new Failure(UNVERIFIED);
        same(identity,a.get("mapped_identity_id")); same(identity,a.get("pending_identity_id"));
        var generations = required(sql.fetchOne("select owner_generation from legacy_auth_generations where identity_id=?", identity));
        // No durable original-generation snapshot exists for registration. Never resurrect after security revocation.
        if (number(generations,"owner_generation") != 0) throw new Failure(UNVERIFIED);
        var association = required(sql.fetchOne("select * from legacy_auth_association_generations where issuer=? and subject=?",e.get("issuer"),e.get("subject")));
        if (!Boolean.TRUE.equals(association.get("active")) || number(association,"generation") != 0) throw new Failure(UNVERIFIED);
        same(identity,association.get("identity_id"));
        if (sql.fetchOne("select identity_id from external_identities where issuer=? and subject=? and identity_id=?",e.get("issuer"),e.get("subject"),identity)==null)
            throw new Failure(UNVERIFIED);
        var phone = candidate(sql,a,enrollment,"phone_candidate_id","REGISTRATION_PHONE");
        var email = candidate(sql,a,enrollment,"email_candidate_id","REGISTRATION_EMAIL");
        same(e.get("phone"),phone.get("canonical_value")); same(e.get("email"),email.get("canonical_value"));
        if (sql.fetchOne("select phone from verification_authority_phone_claims where phone=? and enrollment_id=?",phone.get("canonical_value"),enrollment)==null)
            throw new Failure(UNAVAILABLE);
        var phoneReceipt = receipt(sql,phone); var emailReceipt = receipt(sql,email);
        var grant = required(sql.fetchOne("select * from banking_eligibility_grants where identity_id=? and verification_epoch=?",identity,a.get("verification_epoch")));
        same(enrollment,grant.get("enrollment_id"));
        same(phone.get("id"),grant.get("phone_candidate_id")); same(email.get("id"),grant.get("email_candidate_id"));
        same(phoneReceipt.get("id"),grant.get("phone_receipt_id")); same(emailReceipt.get("id"),grant.get("email_receipt_id"));
        same(phone.get("version"),grant.get("phone_contact_version")); same(email.get("version"),grant.get("email_contact_version"));
        same(a.get("projection_operation_id"),grant.get("projection_operation_id")); same(a.get("projection_revision"),grant.get("projection_revision"));
        if (!MessageDigest.isEqual(grant.get("association_digest",byte[].class),com.arman.bank.authservice.domain.IdentityVerification.hash(
            "armoney-eligibility-association-v1", e.get("issuer",String.class), e.get("subject",String.class),identity.toString()))) throw new Failure(UNAVAILABLE);
        UUID operation = grant.get("projection_operation_id",UUID.class);
        var completion = required(sql.fetchOne("select * from registration_completion_intents where enrollment_id=? and identity_id=? and operation_id=?",enrollment,identity,operation));
        same(a.get("verification_epoch"),completion.get("verification_epoch")); same(a.get("projection_revision"),completion.get("projection_revision"));
        String writer = a.get("projection_writer",String.class);
        if (writer == null) throw new Failure(UNAVAILABLE);
        byte[] writerHash = sha256("armoney-auth-projection-writer-v1:" + writer);
        var tomb = required(sql.fetchOne("select * from auth_verification_projection_tombstones where writer_hash=? and operation_id=?",writerHash,operation));
        if (!"ACKNOWLEDGED".equals(tomb.get("state")) || !Boolean.FALSE.equals(tomb.get("recovery_barrier"))) throw new Failure(UNVERIFIED);
        same(grant.get("projection_revision"),tomb.get("version")); same(grant.get("phone_contact_version"),tomb.get("phone_contact_version"));
        same(a.get("verification_epoch"),tomb.get("verification_epoch")); same(grant.get("projection_payload_hash"),tomb.get("payload_hash"));
        int version = grant.get("projection_revision",Integer.class);
        VerificationProjection.validate(new VerificationProjection.Command(operation,identity,version-1,version,phone.get("canonical_value",String.class),
            phone.get("version",Integer.class),number(a,"verification_epoch"),grant.get("projection_payload_hash",String.class)));
        // Deliberately no now<enrollment/grant/tomb expiry and no deleted full-command dependency.
        return new Contact(identity,phone.get("canonical_value",String.class),number(phone,"version"));
    }
    private static Record candidate(DSLContext sql,Record a,UUID enrollment,String field,String purpose) {
        return required(sql.fetchOne("select * from verification_candidates where id=? and enrollment_id=? and purpose=?",a.get(field),enrollment,purpose));
    }
    private static Record receipt(DSLContext sql,Record candidate) {
        return required(sql.fetchOne("select r.id from verification_receipts r join verification_challenges c on c.id=r.challenge_id where r.candidate_id=? and r.enrollment_id=? and r.purpose=? and r.contact_version=? and c.candidate_id=r.candidate_id and c.enrollment_id=r.enrollment_id and c.purpose=r.purpose and c.contact_version=r.contact_version and c.state='CONSUMED'",
            candidate.get("id"),candidate.get("enrollment_id"),candidate.get("purpose"),candidate.get("version")));
    }
    private static Record required(Record row) { if(row==null)throw new Failure(UNAVAILABLE);return row; }
    private static void same(Object expected,Object actual) { if(expected==null||!expected.equals(actual))throw new Failure(UNAVAILABLE); }
    private static long number(Record row,String field) { return ((Number)row.get(field)).longValue(); }
    private static byte[] sha256(String value) {
        try { return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)); }
        catch(java.security.NoSuchAlgorithmException unavailable){throw new Failure(UNAVAILABLE);}
    }
}
