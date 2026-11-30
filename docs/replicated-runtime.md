# Replicated runtime configuration

This opt-in source transforms the operator's **complete selected and resolved**
Compose model. It does not deploy containers, promote databases, seed funds, or
establish acceptance of #34. Keep the original project name and owning database
volumes. Same-host process replication does not provide PostgreSQL or host HA.

Run `docker compose` with the exact existing overlay selection and external env
files, then save `config --format json` directly into a private external file.
That file contains resolved secrets: never print it, commit it, upload it as a
CI artifact, or put it in the checkout. No `extends` chain or partial secondary
environment is used. The renderer clones each selected application's full model,
including managed authority, projection, Kafka principal, worker fencing,
network, health and feature configuration. Unsupported fixed container names,
network modes, preexisting replicas and application named data volumes fail
closed pending review. Databases, Kafka resources and data volumes are retained.

Generate new RPC material with
`infra/replicated-runtime/generate-rpc-credentials.sh /absolute/external/new-rpc`.
This separate Linux/OpenSSL/JDK offline generator creates fourteen replica leaf
keys and a singleton SSO key under a new CA. Primary certificates also contain
original compatibility DNS SANs. The old eight-role generator is unchanged.
Generate dedicated admission credentials with
`infra/replicated-runtime/generate-quota-credentials.sh /absolute/external/new-quota`;
its CA, server key, four client keys, ACL passwords and owner HMAC are independent
of RPC, purpose and history-cache secrets. Keep both `ca/` directories offline;
mount only individual intended runtime files, read-only. A TLS SAN does not bind
an authenticated Redis username; possession of both independent credentials is
required. Redis ACL EVALSHA permission cannot restrict execution to one SHA.

The generators create private files, not a finished runtime permission grant.
Provision each exact reader without group/world exposure. Observed Java image
UID is 999, SSO UID 1000/GID 0 and .NET UID 1654; the selected Saga services may
override their UID to 1000:1000. Inspect actual candidate containers and prove
read access under the effective UID before deployment; these observations are
not candidate proof. Do not mount a parent secret directory or chmod secrets
world-readable. The supplied quota container uses UID/GID 999:999; verify the
selected image's actual process and file readability as part of acceptance.

Supply a protected external JSON file with exactly `forward1`, `callback1`,
`forward2`, `callback2`, each a distinct independently generated secret of at
least 32 characters and different from every existing configuration secret.
The renderer reads the new RPC store passwords from its protected `secrets/`
files and replaces the selected stores and passwords together.

Invoke `scripts/render-replicated-runtime.py` with `--input`, `--output`,
`--credentials`, `--pair-keys`, `--source-revision` (40 hexadecimal characters),
`--quota-credentials`, and `--edge-variant`. The variant must match the operator's selected default,
web, migration, or web-migration ingress. The output must be new and outside the
checkout in an existing protected directory. Symlinks and Windows reparse
ancestors are refused. Unix input paths require no group/other access. Windows
requires an already protected DACL allowing only the current principal, SYSTEM
and Administrators; filesystem mode bits alone are not an ACL guarantee. The
renderer never creates an unprotected parent, overwrites a file or prints its
configuration. Capture selected overlay paths and their hashes separately in
private custody evidence. Labels record the supplied source SHA and input model
SHA-256; a supplied SHA alone does not attest to clean source or image contents.
The orchestrator must record the actual source/dirty manifest and candidate image
IDs before claiming revision custody.

The original primary service names remain stable dependency targets. Existing
explicit primary bank aliases are preserved and deduplicated; only the new b
alias is assigned to each secondary. Explicit aliases on other networks also
remain primary-only and are removed from the secondary clone. Custom pinned
DNS names still require matching exact certificate SANs; preserving an alias
does not prove TLS identity coverage. Explicit
aliases advertise gateway-g1/gateway-g2 and auth/user/wallet/payment/ledger a/b
replicas. Ordinary configured core clients use two-target plural lists. Purpose
Auth/User singleton targets remain unchanged. Auth-a runs primary background
workers; auth-b does not promote or start primary-only workers. Both retain the
same owning database and authority dependencies. Payment/Ledger replicas retain
the existing same owning Kafka application principal and worker configuration;
this does not itself prove concurrent consumer correctness.

Gateway-g1 is permanently paired with assistant-a and gateway-g2 with assistant-b,
with distinct purpose credentials and fixed callback targets. Assistants share
the existing policy-index database only. Capabilities, grounding and bearer
material stay process-local. A lost origin ends its turn closed. Gateway public
host ports are removed so public ingress flows through the selected edge.
The four copied edge variants retain existing SSO/migration private filters,
select both Gateways, check readiness with a one-second timeout every two
seconds and have zero redispatch budget. Gateway upstream HTTP keepalive is off
to avoid transparent connection replay. Existing non-Gateway routes are retained.

`compose.quota.yaml` and `redis.conf` describe the dedicated quota server source:
pinned Redis, private internal network, no host port/persistence, 32 MiB
noeviction, 128 MiB container memory, nonroot read-only process, and mandatory
client mTLS. The fragment intentionally contains no credential values. The external renderer wires the frozen Gateway quota environment, individual
PKCS12/password/HMAC mounts and dedicated server mounts. Generated ACLs separate
g1/g2, initializer and observer. The trusted initializer may load scripts and
EVALSHA; it cannot be constrained to a particular SHA by Redis ACLs. Gateway
credentials cannot load scripts. The separately reviewed `initialize.lua`
atomically requires DB0 empty and all three fixed keys absent, uses Redis TIME,
creates only meta/state and leaves owners absent. Concurrent initialization
cannot reset existing state; partial failures leave state that fails closed.
The initializer must load provenance-verified gate and initializer bytes, verify
the returned SHA1 values, invoke the initializer with an independent 16-byte
hex boot ID and gate SHA1, and complete before either Gateway starts. The implemented operator helper `infra/replicated-runtime/bootstrap-quota.py`
uses fixed `redis-quota:6379`, TLS 1.3, CA and exact SAN verification, and the
dedicated initializer identity. Before connecting, it verifies reviewed SHA-256
values for both bounded scripts; SCRIPT LOAD replies must match their SHA1.
DNS, connect, TLS and commands share a five-second caller deadline and one
attempt. Its single daemon DNS resolver may outlive the wait; physical OS DNS
cancellation is not promised. Never put the password in arguments or logs.

In the private quota network, mount the reviewed helper read-only at
`/opt/armoney/bootstrap-quota.py`, individual `gate.lua` and `initialize.lua` at
`/run/quota-scripts/`, and only initializer `ca.crt`, `certificate.crt`, `key.pem`
and `password` at `/run/quota-init/`. Never mount signing keys or parent secret
directories. Use the verified immutable Python image and a UID proven able to
read these private files:

```sh
python -B /opt/armoney/bootstrap-quota.py --mode bootstrap \
  --gate-sha256 "$REVIEWED_GATE_SHA256" --init-sha256 "$REVIEWED_INIT_SHA256" \
  --boot-id "$INDEPENDENT_RANDOM_32_HEX_BOOT_ID"
```

These arguments are non-secret provenance/boot values; hashes must come from
the reviewed source artifact. `initialized_quarantined` does not assert readiness.
For NOSCRIPT only, use `--mode restore-gate` with the same two hashes and no boot
ID. It requires existing metadata protocol/gate SHA to match, loads only that
gate artifact, and never executes INIT, updates counters or repairs state. A lost
reply is unknown; do not automatically retry INIT. Inspect state through the
reviewed operator procedure.

The helper and offline TLS/provenance regressions are implemented. Actual Redis
initialization, concurrent callers, partial/OOM faults, mounted UID access and
startup orchestration remain integration work. A fragment alone is not a
deployable admission service.

Request-side initialization, FLUSH/reset,
local fallback and automatic business retries are prohibited. Initialization
must refuse partial state and quarantine a fresh empty state until the next
strict Redis minute; NOSCRIPT restoration must not alter counters.

Run `python -B scripts/test-replicated-runtime-config.py` for offline cloning,
parity, pairing and ingress-filter regressions. These tests do not establish
Caddy adapter validity, effective UID reads, quota script/ACL behavior, runtime
health/failover, primary isolation, concurrent real financial recovery or bounded
drain. Actual disposable acceptance and independent security/financial review,
required exact-head CI and verified deployment remain completion gates.

Private client dispatch observations
------------------------------------

When the existing `INTERNAL_METRICS_KEY` is configured, Gateway and Wallet expose
`GET /internal/rpc-pools` only on their private HTTP listeners. Supply that key
in `X-Service-Key`; missing/wrong keys return generic 401, observations are
`no-store`, and a supplier/shape failure returns generic 503 without data. The
edge and public proxy allowlists do not forward this path. An authenticated
empty map means no observed RPC pools, not healthy dependencies.

Gateway uses fixed Auth/User/Wallet/Payment names; Wallet uses Ledger. Each
balanced snapshot contains at most eight validated endpoint authorities,
eligibility, last-success age, client-initiated business starts and failed
completions. Health probes are excluded. Counters are process-local and reset
on restart; they do not prove server execution, hashing starts, financial success
or a cluster-wide concurrency limit. Snapshot reads perform no I/O. Singleton
channels report `single_unobserved` with no observed endpoints. Keep the metrics
credential in private operator inputs and never put it into public requests,
arguments or reports. Test the actual paired topology and fault behavior before
using these observations as acceptance witnesses.

Disposable acceptance controller
--------------------------------

`infra/local-ci/Start-ReplicaProof.ps1` requires PowerShell 7.2+, a clean exact
committed revision in a canonical LF checkout, a fresh proof project and a new
protected output directory outside the checkout. The orchestrator holds one
heavy-job slot throughout execution. It creates an isolated Docker daemon,
builds actual application images and synthetic model-text fixtures, and never
adopts the persistent bank or Kafka stack. Financial funding is restricted to
fresh admitted fixture resources and uses balanced clearing transfers through
the production journal triggers.

The default `-Mode Full` is a source candidate for all eight groups in one
managed-SSO replicated topology. It provisions real provider identities and
public Auth sessions against the same owning databases used by the financial
probe. Historical setup, verified delivery and DECISION preparation precede the
final immutable model/resource seal; phase replacement is restricted to the
expected SSO/Auth/controller containers and preserves database and PKI volumes.
Fresh banking bearers are then obtained inside the probe and kept in memory.
The purpose-bound positive reads and primary outage run first, before the
remaining financial/admission groups, without extending business expiries.
Full runtime acceptance remains unverified. Provider email verification must
finish through a real signed verification link before the bounded Auth attempt;
setting an administrator's verified-email flag is not equivalent evidence.
`-Mode LegacyAvailable`
runs seven implemented groups: financial recovery, replica eligibility, shared
credential quota, owner Assistant quota, Redis owner capacity, Redis uncertainty
and drain/origin isolation. `-Mode Financial` requests only the financial group.
These explicit scoped modes retain `passed_scoped` evidence with full and
managed-SSO verification false. They cannot close #34. Full requires actual PASS
results for all eight groups, genuine historical context, final custody and
cleanup. A native managed registration alone is not migration-purpose evidence.
Even a successful Full receipt verifies the runtime contract only: whole-issue
completion stays false until independent review, CI, merge and deployment gates
have passed.

The disposable capacity probe has its own Redis AUTH principal, separate private
configuration and read-only probe mount. It can execute the unchanged gate on
its exact three literal keys; ordinary observation retains the read-only
observer role. This technical writer can mutate those keys directly and is not
an authenticated customer authority. Production ACLs, the gate bytes and the
4096/4097-owner assertions remain unchanged. See [ADR 0069](adr/0069-disposable-quota-capacity-principal.md).

The probe verifies the public edge identity at
`https://replica.fixture.local:8443` while connecting privately to `edge:443`,
using only the admitted edge's public root certificate. Actual result-event
evidence means one logical Ledger outbox event with matching retained bytes and
deduplicated Payment inbox application; it does not mean one physical Kafka
delivery. Image provenance, live resource custody, selected case results and
cleanup receipts must all pass independently. Source review and offline guards
do not establish that these runtime cases have executed successfully.

Full uses the separate disposable `Caddyfile.acceptance-managed` and a coherent
20-role fixture PKI. The same edge serves the unchanged financial origin on
private port 443 and the fixed `https://fixture.local:8443` provider fixture on
private port 8443. One dual-SAN leaf and explicit SNI/Host boundary checks bind
both sites; only the fixture site exposes authenticated test controllers. CA
private material is never mounted. The normal renderer, its fifteen-role PKI
and production edge variants do not select this fixture profile.

The profile retains the canonical HTTP bridge URL required by provider startup
validation. Its provider gRPC target uses the same Auth Main hostname, satisfying
both production validators. The technical peer remains a separate control actor;
selecting gRPC does not bypass or broaden the HTTP destination allowlist.

The Full fixture starts Keycloak with only the master realm and its private
listener disabled. Its guarded provider provisioner creates the isolated ArMoney
realm before any banking identity or session is created. The fixed `sso_ready`
phase replaces only the owned SSO container, enabling the listener with the same
database, image, PKI, secrets and networks. `controller_ready` then starts one
controller for exactly two immutable native-registration recipients. Its global
Auth freshness and empty SMS inbox checks run before historical public Auth setup.
The sender and recipient phases replace only Auth A/B and retain the controller
identity, configuration, single worker and original 600-second lifetime; they do
not reset its budget or clear delivery evidence. Migration replaces it with the
existing historical-owner-bound v3 controller and removes native cohort settings.
The launcher admits Full evidence only with genuine managed authority, the six
ordered replacement witnesses and all eight nested QA cases passing. Scoped
receipts retain their unverified managed-authority status. Quota bootstrap keeps
its decimal-string wire format; the marker builder validates a canonical positive
ASCII value and converts it to the integer required by the strict QA contract.

Managed Full replica-eligibility reads verify sequential routing, retirement and
readmission correctness, not throughput. They preserve all 240 requests (96 with
both replicas up, 48 with secondaries stopped, 96 after readmission), gateway and
token alternation, strict HTTP-200 checks, and endpoint-attempt/age assertions.
Full uses one monotonic pacer across positive owner-session exchanges, direct
Auth and gateway validation checks, and eligibility reads. These first attempts
are spaced at least one second apart, including across batch boundaries. Both
Auth instances still share a 20-credit burst and two-credit-per-second refill;
primary cleanup and other shared work also consume that budget. This limits the
fixture's foreground admission load but reserves no credits and does not
guarantee admission. No rejected request is retried, and no admission credit is
reset or increased. Concurrent financial attempts and explicit quota bursts
retain their original concurrency and request counts.

The managed Full shared-owner Assistant quota probe spaces its eleven actual
request starts at least 2.2 seconds apart, including an initial wait after
acquiring the same held lease. Each successful policy turn performs four managed
Auth validations against the shared admission budget. This scheduled probe tests
the owner quota within one authoritative Redis minute, not maximum throughput.
It retains both tokens and gateways, ten exact successes followed by 429,
`Retry-After: 60`, one owner slot and ten recorded turns. Lease expiry, the
original Full deadline or minute rollover fails the attempt without renewal,
retry or restarting the experiment. The margin does not reserve admission
credits or guarantee availability. Legacy probes and the Auth flood are unchanged.

Pacing and each read consume the original 1200-second QA managed-proof deadline,
anchored before QA ReplicaLive/session/wallet preparation, after the parent's
genuine-authority seal. Read timeouts are capped by its remaining
time; expiry fails before another request. All pacing, genuine authentication
and business work must fit the remaining budget without an extension. Other
modes retain their behavior. Failed reads retain only closed stage, endpoint, gateway,
iteration, status and same-response error-code categories. These observations
do not prove that an earlier 503 was caused by admission exhaustion. Actual
Full acceptance remains required.

Fresh Kafka preparation failures can include a bounded formatting diagnostic.
It distinguishes inventory before formatting from the format command and
retains only known node, phase, failure categories and allowlisted source
frames. Unknown or malformed details remain unavailable; exception prose,
commands, private paths and raw output are not retained. Diagnostics preserve the
original failure and do not relax resource admission or retry formatting.

The original managed proof expiry also caps its banking session. Full therefore
acquires genuine fresh sessions for the same canonical owners at explicit
positive-business boundaries. Eligibility uses ten fixed batches of 24 reads;
each batch freezes its credentials and checks their actual remaining lifetime.
No renewal occurs inside a batch or in response to a failed business request.
Both-replica phases retain issuer and validator coverage; authentication while
secondaries are stopped is explicitly surviving-primary reauthentication, with
the stopped-replica no-dispatch observation spanning renewal traffic too.

This checks same-owner session renewal, not uninterrupted validity of one
session. Original held purpose, replay, invalid-session and logout checks keep
their raw credentials and authority records. Fresh authentication must preserve
the provider identity, Auth owner, User profile and Wallet; it must not reenroll
an owner, recreate a wallet, extend a proof lifetime or change payment payloads,
requester-scoped keys, payment IDs, recovery attempts or deadlines. Concurrent
payment attempts use a preacquired frozen lease. Cleanup reports bounded logout
observations separately from destruction of the disposable project; expiry or
unavailability is not proof that an individual token was revoked.

Full tests self-recipient rejection with an exact 400 response and foreign-source
wallet rejection with a separate, otherwise valid request requiring 404. Both
negative requests preserve the recipient-scoped idempotency key and must leave
payment reservations, Payment/Ledger identity projections and account balances unchanged. These
SELECT-only snapshots remain private; failure receipts expose only closed scope,
status and error-code fields.

Only the existing managed sender payment replay after Payment B stops permits a
30-second configured socket wait. Gateway validation and submission can consume
sequential five- and twenty-second RPC budgets. Other requests retain their
20-second cap. The replay remains bounded by its original 180-second case budget,
the 1200-second Full budget and the conservative session expiry. This is not an
aggregate wall-clock guarantee. A transport timeout still fails; it never becomes
a synthetic 503 or another retry. The existing explicit HTTP-response replay loop,
request identity and financial assertions remain unchanged.

After restarting the secondaries, technical pool-metrics readmission uses one
absolute deadline bounded by the original 45 seconds and the remaining Full
budget. Only connection-refused, connection-reset or timeout failures from the
known restarted Wallet B metrics endpoint may be polled again. HTTP errors,
including 401, 403 and 503, DNS failures, malformed metrics and errors from other
services still fail immediately. Business requests are never retried by this
helper. Closed service/status/exception metadata identifies later failures
without retaining URLs, credentials, response bodies or exception prose. This
corrects a fixture polling gap; it does not establish the cause of an earlier
unclassified readmission failure.

Native delivery failures may include closed diagnostic enums. V2 adds cached
worker state and global fixture SMTP health; a missing worker observation does
not prove that SQL never claimed the delivery. V3 also binds the actual request
purpose and projects scoped challenge/outbox state and an attempt bucket inside
the existing enrollment read. The original positive delivery query and all
success predicates remain unchanged, with no additional database roundtrip,
poll, retry or deadline extension. These observations are not a coherent
database snapshot or proof of a recipient-specific cause. Consumers retain
strict V1/V2 compatibility and require V3 purpose to match the failed request.

All six transitions across the seven states must pass custody before sealing:

```mermaid
flowchart LR
    H[historical] --> S[sso_ready]
    S --> C[controller_ready]
    C --> A[managed_sender]
    A --> B[managed_recipient]
    B --> M[migration_delivery]
    M --> D[decision_primary]
```

The initial state names the legacy Auth configuration; its historical API calls
run after `controller_ready`, while Auth still uses that configuration. Initial
SSO readiness checks the master realm; after replacement, TCP availability is a
prerequisite and the authenticated RPC probe must pass before enrollment. The
optional cohort applies only to this disposable normal controller; the default
single-recipient fixture is unchanged. Ordinary Compose imports its configured
realm. This lifecycle is a source candidate, not a completed runtime receipt.

The Full SSO fixture declares UID/GID 1000 explicitly before private reader
preparation. Its dedicated public CA copy and leaf stores remain mode 0600
and readable by that UID, even when the image originally declares only UID
1000. The original CA inputs and private signing store are not changed.

The Full profile's two Gradle-based drivers, `sso-auth-peer` and `rpc-probe`,
cover the pinned image's inherited `/home/gradle/.gradle` volume with a fresh
private 8 MiB tmpfs. Admission requires the exact declared image volume and
UID/GID 1000, mode 0700 and restrictive mount options. The separately built
`production-controller` uses the pinned JRE and must declare no image volumes
or Gradle cache cover. Unknown inherited volumes remain an error. These checks
prevent unmodelled anonymous volumes without changing application images or
persistent banking resources.

The validation-only helper restores only `NET_BIND_SERVICE` for the exact
`caddy validate --config /etc/caddy/Caddyfile` command on the verified pinned
Caddy image. Its executable file capability requires this even for validation.
The helper retains its read-only filesystem, dropped default capabilities and
no-new-privileges setting; other one-off tools receive no added capabilities.

The disposable probe installs Git from signature-checked default Alpine package
repositories during image build only. Its base images are pinned, but the APK
indexes are mutable; the proof records the installed package manifest, Git
version, image identity and manifest hash. A read-only, network-disabled image
audit checks that provenance before use. Runtime probes use the exact mounted
checkout as their working directory and disable optional Git index writes.
