package com.arman.bank.paymentservice.infrastructure;
import com.arman.bank.paymentservice.application.*;
import com.arman.bank.runtime.Database;
import java.util.*;
public final class PostgresSmsOutbox implements SmsOutbox {
    private final Database db;
    public PostgresSmsOutbox(Database db) { this.db=db; }
    @Override public Optional<Claim> claim() {
        return db.transaction(sql -> {
            sql.execute("""
                update sms_outbox set status='DEAD',error_code=case when deadline_at<=clock_timestamp()
                  then 'delivery_deadline' else 'attempts_exhausted' end,
                  contact_version=null,contact_hash=null,lease_token=null,lease_until=null,updated_at=clock_timestamp()
                where id in (select id from sms_outbox where status='PENDING'
                  and (attempts>=8 or deadline_at<=clock_timestamp())
                  and (lease_until is null or lease_until<=clock_timestamp()) for update skip locked limit 100)
                """);
            var r=sql.fetchOne("""
                select * from sms_outbox where status='PENDING' and attempts<8
                  and deadline_at>clock_timestamp()+interval '10 seconds' and next_attempt_at<=clock_timestamp()
                  and (lease_until is null or lease_until<=clock_timestamp())
                order by next_attempt_at,created_at,id for update skip locked limit 1
                """);
            if(r==null) return Optional.empty();
            var token=UUID.randomUUID();
            var c=sql.fetchOne("""
                update sms_outbox set lease_token=?,lease_until=least(deadline_at,clock_timestamp()+interval '30 seconds'),
                  attempts=attempts+1,updated_at=clock_timestamp() where id=? returning *
                """,token,r.get("id",UUID.class));
            return Optional.of(new Claim(c.get("id",UUID.class),c.get("owner_id",UUID.class),c.get("payment_id",UUID.class),
                c.get("type",String.class),c.get("amount_minor",Long.class),token,c.get("attempts",Integer.class),c.get("contact_version",Long.class),c.get("contact_hash",String.class)));
        });
    }
    @Override public boolean pin(Claim c,long version,String hash) {
        if(version<1 || hash==null || !hash.matches("[0-9a-f]{64}")) throw new IllegalArgumentException("Invalid contact version");
        return db.transaction(sql -> sql.execute("""
            update sms_outbox set contact_version=coalesce(contact_version,?),contact_hash=coalesce(contact_hash,?),updated_at=clock_timestamp()
            where id=? and status='PENDING' and lease_token=? and lease_until>clock_timestamp()
              and lease_until>clock_timestamp()+interval '5 seconds'
              and deadline_at>clock_timestamp()+interval '5 seconds' and (contact_version is null or (contact_version=? and contact_hash=?))
            """,version,hash,c.id(),c.token(),version,hash)==1);
    }
    @Override public boolean finish(Claim c,String status,String code) {
        if(!Set.of("SENT","SKIPPED","DEAD").contains(status)) throw new IllegalArgumentException("Invalid SMS status");
        return db.transaction(sql -> sql.execute("""
            update sms_outbox set status=?,error_code=?,contact_version=null,contact_hash=null,lease_token=null,lease_until=null,updated_at=clock_timestamp()
            where id=? and status='PENDING' and lease_token=? and lease_until>clock_timestamp()
                and (?<>'SENT' or contact_version is not null)
            """,status,code,c.id(),c.token(),status)==1);
    }
    @Override public void retry(Claim c,String code) {
        if(c.attempts()>=8) { finish(c,"DEAD","attempts_exhausted"); return; }
        int seconds=Math.min(3600,15<<Math.min(c.attempts(),8));
        db.transaction(sql -> sql.execute("""
            update sms_outbox set error_code=?,lease_token=null,lease_until=null,updated_at=clock_timestamp(),
              next_attempt_at=clock_timestamp()+(? * interval '1 second')
            where id=? and status='PENDING' and lease_token=? and lease_until>clock_timestamp()
            """,code,seconds,c.id(),c.token()));
    }
}
