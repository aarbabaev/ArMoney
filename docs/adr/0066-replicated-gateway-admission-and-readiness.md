# ADR 0066: Replicated Gateway admission and readiness

Status: accepted design and opt-in implementation candidate for #34. The actual
#33 multi-handler recovery proof passed independent financial/security review at
revision 9fc4eb2. Ordinary RPC pools, Auth maintenance roles, Gateway admission
and draining, and runtime preparation are implemented candidates. Actual Redis
protocol/ACL/UID checks, multi-Gateway failover acceptance, required exact-head
CI and verified deployment remain gates. This ADR is not evidence of deployed
replication or PostgreSQL HA.

## Required topology and trust

Run two public Gateways behind the existing edge. A single public Gateway is
not completion of #34. Ordinary Auth, User, Wallet, Payment and Ledger RPCs may
use explicitly configured readiness-aware endpoint sets. Auth core replication
still requires actual two-process evidence, identical key/configuration and the
same directly accessed owning PostgreSQL primary. Migration and SSO purpose
clients retain singleton, origin-matched Auth/User primary targets; they never
fall back to an ordinary pool.

Pair gateway-g1 with assistant-a and gateway-g2 with assistant-b using separate
purpose credentials and fixed callback targets. Delegations, bearer material,
read facts and grounding remain in the originating Gateway process. An origin
failure ends that turn closed; another Gateway cannot adopt its handle. Browser
PKCE/state stays tab-local. No shared capability or banking-session store is
introduced.

## Global admission budgets

Gateway process replication must not multiply the current global 60 credential
attempts per minute, 10 assistant admissions per verified owner per minute, or
4,096 distinct owners in the current window. Preserve existing validation and
capacity ordering. Hashing, introspection, request and turn concurrency remain
explicit per-process capacities, not globally promised principal quotas.

Use a separate private ephemeral Redis admission store, never the history cache
or its LRU policy, credentials or signing key. Proposed bounds are 32 MiB with
noeviction, no persistence or host port, dedicated mTLS/ACL credentials and a
fixed namespace. Store only counters and domain-separated owner HMACs; no
bearers, delegation handles, contact data or financial state. Gateway service
code owns this technical adapter and no other service database is queried.

A fixed reviewed Lua script uses Redis TIME for one shared minute clock and
atomically applies bounded gates. Atomic execution is not rollback: unexpected
errors may consume budget but must never grant extra admission. An unknown,
timed-out, missing-state or NOSCRIPT result fails closed without retry, local
fallback or request-side initialization. The proposed total operation budget is
100 ms with bounded connections and pending work; exact tested sub-budgets must
be frozen before implementation, including pool wait, DNS, connect, TLS and command time. A
socket timeout alone does not establish a total deadline.

An authorized initializer creates the protocol state and script, with readiness
quarantined until the next minute boundary. Gateway restart never resets counts;
Redis restart cannot reopen the partially consumed current window. Backward
clock movement fails closed until Redis time catches up. Redis TIME is the sole quota-window authority: a forward clock step may open a new window and permit more admissions within a host-observed minute. This is an explicit clock dependency, not a promise of 60 admissions in every host-wall-clock minute. The script cannot distinguish a forward step from idle time. No additional host UTC clock is an authorization authority. The initializer uses credentials distinct from the Gateway and is
never a request-side reset path. Freeze the exact state schema, TTL, script provenance,
owner-capacity ordering and partial-write behavior before coding. Redis clock jumps and the
shared store's
availability are explicit operational dependencies.

ACLs cannot make a permitted counter command callable only inside one script
SHA. A compromised trusted Gateway credential may alter its quota namespace;
this store is not an authorization or financial authority against that peer.
Separate credentials/namespaces prevent history-cache or assistant access. Replicated endpoints
require new exact certificate SANs and paired purpose credentials; the current single-service
generator does not establish those identities. Do
not claim cryptographic counter integrity or per-script ACL isolation.

## Discovery, failures and draining

Endpoint membership is a validated static list of one to eight unique addresses,
updated through an explicit configuration rollout. It is not database HA or an
unselected external registry. Proposed authenticated owner-health probes use a
one-second deadline, two-second cycle and five-second monotonic last-success
expiry, with bounded parallel work and initially ineligible endpoints. Health
and business readiness must not form circular peer dependencies.

All automatic business RPC, Redis and edge redispatch/retry/hedge budgets are
zero; no retry backoff is promised when retries are disabled. A lost mutation
reply remains unknown. Explicit durable recovery or client replay must retain
the original requester, key and payload. Kafka owns asynchronous financial
execution; no Ledger posting RPC is introduced. Control-plane probes and
background reconnection never repeat a business request.

Draining first removes new public admission and advertises NOT_SERVING. Already
opened local assistant handles must still accept their bounded authenticated
callbacks; a blanket listener-wide rejection would break the turn contract.
The proposed 35-second grace requires separate lifecycle implementation and
actual tests before replacing current shutdown behavior. Then cancel remaining
work and close channels/listeners within a reviewed bound. Primary Auth workers
with process-local release cadence/cooldown remain primary-only; composing core
authority dependencies must be separate from starting those background workers.

## Acceptance and limitations

Required actual disposable evidence includes both public Gateways participating;
shared quotas across distinct tokens for the same owner; concurrent limits and
window rollover; Gateway/Redis restarts and quarantine; dropped script replies,
OOM, wrong types, ACL/TLS failures and no hidden retries; origin-bound assistant
callbacks; authenticated endpoint removal/re-addition and stale-health expiry;
reads and uncertain transfers during process loss with original-key replay and
one balanced journal outcome; primary isolation; and bounded graceful drain.
Record actual dispatches, revision/image custody, latency and recovery lag. Mock
responses do not establish money correctness or failover.

The shared quota store adds an explicit fail-closed availability dependency.
Same-host replicas do not survive host/storage loss. PostgreSQL HA, promotion,
replication recovery and fencing remain separate operational boundaries. Full
checks, Compose acceptance, independent review, green required exact-head CI and
verified deployment remain gates before #34 is Done.
