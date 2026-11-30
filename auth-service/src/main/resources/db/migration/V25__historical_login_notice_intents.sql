-- Notice-only durable events. Candidates cannot bind an owner or issue a session.
create table historical_login_notice_events (
 id uuid primary key, source_kind varchar(24) not null check(source_kind in ('HISTORICAL_SSO','HISTORICAL_LOCAL')),
 issuer varchar(512) not null,client_id varchar(128) not null,original_redirect_uri varchar(2048) not null,
 event_id uuid not null,authenticated_at timestamptz not null,provider_key_id varchar(32),eligible boolean not null,
 binding_digest bytea not null check(octet_length(binding_digest)=32),recipient_commitment bytea not null check(octet_length(recipient_commitment)=32),
 recovery_locator bytea check(octet_length(recovery_locator) between 1 and 4096),
 created_at timestamptz not null default clock_timestamp(),capture_deadline timestamptz not null,delivery_deadline timestamptz not null,tombstone_until timestamptz not null,
 identity_id uuid references identities(id),owner_generation bigint,credential_generation bigint,association_generation bigint,association_digest bytea,
 state varchar(16) not null check(state in ('CANDIDATE','PENDING','LEASED','SENT','SUPPRESSED','EXPIRED')),
 reason varchar(64),attempts integer not null default 0 check(attempts>=0),next_attempt_at timestamptz not null default clock_timestamp(),lease_id uuid,leased_until timestamptz,
 unique(source_kind,issuer,event_id),
 check(capture_deadline=authenticated_at+interval '600 seconds'),check(delivery_deadline=authenticated_at+interval '86405 seconds'),
 check(tombstone_until>=created_at+interval '7 days'),
 check((state='LEASED')=(lease_id is not null and leased_until is not null)),
 check((identity_id is null and state in ('CANDIDATE','EXPIRED')) or (identity_id is not null and state<>'CANDIDATE')),
 check(identity_id is null or (owner_generation is not null and credential_generation is not null and owner_generation>=0 and credential_generation>=0)),
 check(source_kind<>'HISTORICAL_SSO' or identity_id is null or (association_generation is not null and association_generation>=0 and association_digest is not null)),
 check(state not in ('PENDING','LEASED') or eligible),
 check(source_kind<>'HISTORICAL_SSO' or (provider_key_id is not null and (state in ('SENT','SUPPRESSED','EXPIRED') or recovery_locator is not null))),
 check(state not in ('SENT','SUPPRESSED','EXPIRED') or recovery_locator is null),
 check(association_digest is null or octet_length(association_digest)=32)
);
create table historical_login_notice_token_aliases (
 issuer varchar(512) not null,client_id varchar(128) not null,token_id_hash bytea not null check(octet_length(token_id_hash)=32),
 event_row_id uuid not null references historical_login_notice_events(id),token_issued_at timestamptz not null,token_expires_at timestamptz not null,
 candidate_payload_hash bytea not null check(octet_length(candidate_payload_hash)=32),
 primary key(issuer,client_id,token_id_hash),check(token_expires_at>token_issued_at)
);
create index historical_login_notice_due on historical_login_notice_events(next_attempt_at,id) where state in ('PENDING','LEASED');
alter table login_notification_outbox add column source_kind varchar(24) not null default 'MANAGED' check(source_kind in ('MANAGED','HISTORICAL_SSO'));
alter table login_notification_outbox add column historical_intent_id uuid unique references historical_login_notice_events(id);
alter table login_notification_outbox add check((source_kind='MANAGED')=(historical_intent_id is null));
create function historical_login_notice_guard() returns trigger language plpgsql as $$
begin
 if TG_OP='DELETE' then
  if OLD.state<>'CANDIDATE' and OLD.tombstone_until>clock_timestamp() then raise exception 'retained historical notice'; end if;
  if OLD.state='CANDIDATE' and OLD.capture_deadline+interval '5 seconds'>clock_timestamp() then raise exception 'live notice candidate'; end if;
  return OLD;
 end if;
 if row(NEW.id,NEW.source_kind,NEW.issuer,NEW.client_id,NEW.original_redirect_uri,NEW.event_id,NEW.authenticated_at,NEW.provider_key_id,NEW.eligible,NEW.binding_digest,NEW.recipient_commitment,NEW.created_at,NEW.capture_deadline,NEW.delivery_deadline,NEW.tombstone_until)
  is distinct from row(OLD.id,OLD.source_kind,OLD.issuer,OLD.client_id,OLD.original_redirect_uri,OLD.event_id,OLD.authenticated_at,OLD.provider_key_id,OLD.eligible,OLD.binding_digest,OLD.recipient_commitment,OLD.created_at,OLD.capture_deadline,OLD.delivery_deadline,OLD.tombstone_until)
  or (OLD.identity_id is not null and row(NEW.identity_id,NEW.owner_generation,NEW.credential_generation,NEW.association_generation,NEW.association_digest) is distinct from row(OLD.identity_id,OLD.owner_generation,OLD.credential_generation,OLD.association_generation,OLD.association_digest))
  or OLD.state in ('SENT','SUPPRESSED','EXPIRED') or NEW.attempts<OLD.attempts
  or (NEW.recovery_locator is distinct from OLD.recovery_locator and not (NEW.recovery_locator is null and NEW.state in ('SENT','SUPPRESSED','EXPIRED')))
 then raise exception 'immutable historical notice'; end if;
 return NEW;
end $$;
create trigger historical_login_notice_guard before update or delete on historical_login_notice_events for each row execute function historical_login_notice_guard();
create function historical_login_notice_alias_guard() returns trigger language plpgsql as $$
begin
 if TG_OP='UPDATE' then raise exception 'immutable notice alias'; end if;
 if exists(select 1 from historical_login_notice_events e where e.id=OLD.event_row_id and ((e.state='CANDIDATE' and e.capture_deadline+interval '5 seconds'>clock_timestamp()) or (e.state<>'CANDIDATE' and e.tombstone_until>clock_timestamp()))) then raise exception 'retained notice alias'; end if;
 return OLD;
end $$;
create trigger historical_login_notice_alias_guard before update or delete on historical_login_notice_token_aliases for each row execute function historical_login_notice_alias_guard();
create function historical_login_notice_outbox_source_guard() returns trigger language plpgsql as $$
begin
 if TG_OP='UPDATE' and row(NEW.source_kind,NEW.historical_intent_id) is distinct from row(OLD.source_kind,OLD.historical_intent_id) then raise exception 'immutable notice source'; end if;
 if NEW.source_kind='HISTORICAL_SSO' and not exists(select 1 from historical_login_notice_events e where e.id=NEW.historical_intent_id and e.identity_id=NEW.identity_id and e.event_id=NEW.event_id and e.eligible and e.state in ('PENDING','LEASED')) then raise exception 'unbound historical notice outbox'; end if;
 return NEW;
end $$;
create trigger historical_login_notice_outbox_source_guard before insert or update on login_notification_outbox for each row execute function historical_login_notice_outbox_source_guard();
