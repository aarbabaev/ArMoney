# Optional private RPC runtime

`compose.private-rpc.yaml` selects the implemented private gRPC adapters. Base
Compose remains HTTP unless this overlay is explicitly supplied. Public HTTP,
standard OIDC, cookies, callback URLs and financial command ownership do not
change. Ledger transfer commands remain governed by the Saga rollout; selecting
gRPC does not execute the Saga as a blocking RPC chain or complete its deployment.

The overlay configures the six Java services, Keycloak provider and C# assistant
on container port 9090, without publishing that port. Every role mounts only its
own keystore and truststore files read-only. No CA private key, external parent
directory, secret directory or peer keystore is mounted. Existing Compose
project, networks and persistent database volume names remain unchanged.

## Required file order and configuration

This full overlay requires both optional service definitions. It does not supply
their database, provider or purpose credentials and does not activate verification,
migration, login-proof, notice or ingestion features. Supply their existing
independent credentials through the normal private environment file. In particular,
the SSO listener requires the existing `AUTH_TO_SSO_STATUS_KEY`; generating TLS
material does not generate or authorize that observation credential.

Use this exact relative order, with any already authorized application overlays
before the final private-RPC overlay:

```sh
docker compose --env-file /private/application.env \
  --env-file /srv/armoney/private-rpc-2026-11/passwords.env \
  -f compose.yaml -f compose.sso.yaml -f compose.assistant.yaml \
  -f compose.private-rpc.yaml config --quiet
```

`config` renders configuration; it does not prove readiness or start services.
Actual deployment remains the primary orchestrator's serialized operation. Do not
add this full overlay without `compose.sso.yaml` and `compose.assistant.yaml`: those
files define the images, databases and required assistant settings. Assistant
operator ingestion remains a separately selected profile.

Targets are fixed service DNS authorities on 9090: Auth, User, Wallet, Payment,
Ledger, Assistant, Gateway and SSO. Auth/User migration primary targets remain
`auth-service:9090` and `user-service:9090`. Existing primary HTTP origins must
name those same hosts; their owning adapters reject mismatches rather than
falling back or silently choosing another primary. A custom topology needs an
explicitly reviewed override updating both origins and corresponding RPC targets.
The provider RPC issuer uses exactly the existing SSO overlay's Auth issuer:
`https://${ARMONEY_HOST:-localhost}:8443/sso/realms/armoney`. A custom issuer override
must update both values identically, including scheme, path and port.

## Generate external TLS material

On Linux, with OpenSSL, JDK `keytool` and `realpath` installed, run as uid 1000 or
root. The parent must already exist and be private to the provisioning operator;
the destination must be a new canonical
absolute directory outside the checkout, without symlink ancestors. Existing
files/directories are never replaced. Failed generation retains its incomplete
directory for owner inspection; choose a fresh destination after diagnosis.

```sh
bash infra/private-rpc/generate-local-credentials.sh /srv/armoney/private-rpc-2026-11
```

The offline generator creates one encrypted local CA (365 days), eight distinct
role keys/certificates (90 days) with serverAuth and clientAuth EKUs, and DNS SANs
matching each exact Compose service name. It deliberately adds no localhost,
wildcard, public host or alternate-primary SANs. Each role receives a PKCS12
keystore and a CA-only PKCS12 truststore. CA material stays under `ca/`, separate
from every runtime mount; transfer it to protected offline custody.

Directories are 0700 and files 0600. Root generation assigns initial ownership
to uid/gid 1000. OpenSSL and keytool receive passwords through private files, not
command-line password values. No secret is printed. Two fresh, independent
technical passwords protect keystores and truststores. The external
`passwords.env` contains only `RPC_TLS_DIR`, `RPC_TLS_KEYSTORE_PASSWORD` and
`RPC_TLS_TRUSTSTORE_PASSWORD`; keep it private and never commit it or include it
in build contexts, logs or support attachments. Compose environments remain
visible to privileged Docker operators; this is local provisioning, not a secret
manager or compromised-host isolation.

All Java services omit `RPC_TLS_KEY_PASSWORD`, using the absent-only keystore
password fallback. An explicitly blank key password is invalid. Auth must not
receive an explicit duplicate key password: its existing secret inventory rejects
duplicate `KEY`/`PASSWORD` values. C# currently requires an explicit equal key
password, so the overlay supplies that variable only to `ai-assistant-service`.
Never reuse either technical password as a business or purpose credential.

## Provision the effective runtime file readers

Generation is not permission provisioning for every image. Inspect the **effective
merged Compose user and actual image UID/GID** for each role before deployment.
Do not assume that a Dockerfile's user is still effective after other overlays.
The Java `bank` system user's numeric ID is not pinned; .NET's `APP_UID` differs;
Keycloak uses uid 1000. Saga overlays may explicitly select uid 1000 for Payment
and Ledger. Verify the actual selected revision and configuration rather than
copying these assumptions as evidence.

As the host administrator, assign each role's two private runtime files to only
that role's effective UID/GID, or provision an equivalently narrow private ACL.
For example, after resolving the actual numeric values, apply `chown` to that
role's `keystore.p12` and `truststore.p12` only and retain mode 0600. Do not chown
the whole credential tree to an application identity, broaden directory traversal
or grant world/group read access. Parent directories stay 0700; Docker binds the
individual existing files into containers, so application users need no access to
the external parent or CA directory. Verify this on the actual Docker host;
Windows bind-mount ownership semantics are not established by Linux mode checks.
The overlay does not change application users or silently create missing files.

## Trust limits, expiry and rotation

Clients verify the destination hostname and CA chain; listeners require a client
certificate and their selected service/purpose credential. There is no plaintext,
trust-all or HTTP fallback after dispatch. Core adapters share their existing
service key. Purpose adapters retain their separate method credentials, mapped
writers, opaque delegation and primary bindings; the assistant gets no global
business key or customer bearer.

The shared CA is **not certificate-SAN-to-service-role authorization**. A trusted
certificate alone does not identify an independently authorized workload; the
service/purpose keys remain part of the current trust boundary. This overlay does
not add online certificate revocation, discovery, host failover or sticky callback
routing. Assistant callbacks must reach the gateway holding the turn capability.

Check each public certificate's expiry offline; the command below fails if fewer
than 30 days remain:

```sh
openssl x509 -checkend 2592000 -noout \
  -in /srv/armoney/private-rpc-2026-11/auth-service/certificate.crt
```

Repeat for every role and track the CA expiry separately. Generate a fresh tree
before expiry; never overwrite live material. Existing channels load certificates
at construction and do not hot-reload. Drain assistant turns and requests, retain
durable command IDs, stop/recreate the affected application processes with the
new individual mounts/environment, and recheck readiness and negative TLS cases.
For a CA rollover, coordinate all peers or separately review overlapping trust
stores; this generator produces one new CA and supplies no rolling-rotation
protocol. Preserve the previous private tree for a controlled rollback until
acceptance, then remove it through an owner-approved retention process. Never
delete banking volumes or infer that a timed-out mutation rolled back.

## SSO outbound transport readiness

When an SSO profile configures an outbound Auth channel, its private
`/armoney-status/rpc-ready` response and owner gRPC health readiness require that
same channel to report gRPC `READY`. The nonblocking state read requests connection
establishment without sending a business or health RPC. Closed channels, other
connectivity states and state-observation failures are not ready. Profiles without
an outbound channel retain their existing checks; ordinary OIDC health remains a
separate endpoint.

This proves TLS/HTTP2 connectivity only. It does not authorize a purpose credential,
verify Auth storage or guarantee the next request: the connection can fail after
observation. Existing request deadlines and fail-closed business responses remain
unchanged. The disposable Full harness waits for this existing private readiness
endpoint after Auth replacement within its original phase deadline, before making
the first business attempt. It does not retry that business attempt or reset the
phase budget. See [ADR 0068](adr/0068-sso-outbound-transport-readiness.md).

Full acceptance anchors the existing 360-second outer tool cap once, before each
managed Auth replacement. Replacement readiness, private SSO readmission and the
following child share its remaining time. The child's internal 300-second timer
is unchanged; the parent hard bound limits effective runtime to the smaller of
that timer and the remaining phase time. This is stricter than separate
readiness and tool windows.
Scoped/default modes retain their existing deadlines.

Full additionally waits for both gateway readiness endpoints and the public API
edge. Its generated Caddy variant includes an exact GET-only, query-free
`/migration/_proof_ready` probe, rewritten to fixed `/health/ready` inside the
same migration handler before its existing reverse-proxy import. This observes
that handler's own upstream selection without creating a migration form. It adds
no proxy instance and is absent from normal, default and scoped configurations.
The probe uses the migration hostname, the existing CA and the same phase
deadline; redirects, unexpected health responses and unavailable pools fail
closed. Actual Caddy validation and routing tests remain required.

The Full-generated variant also preserves literal site handler order so its
existing SNI rejection precedes every proxy, and supplies a 404 fallback for
unmatched Host values on both private listeners. It uses the same TLS leaf and
does not change the source template or ordinary ingress. Acceptance requires all
six cross-origin SNI/Host/listener combinations to return 404 while both valid
authenticated routes retain their owner checks. Technical matrix collection
alone is not a passing origin check or banking acceptance.

## Auth validation failure diagnostics

Only private Auth `ValidateSession` failures already mapped to
`SERVICE_UNAVAILABLE` emit bounded, code-only diagnostics. The fixed
`AUTH_VALIDATE_FAILURE` categories distinguish a direct login-proof admission
denial from other login-proof, Auth or unexpected unavailability. Success,
credential rejection, client throttling and transport exceptions retain their
existing behavior. No message, cause, throwable, identity, token, request body or
header is passed to the logger; replies and original exceptions are unchanged.

The process-local sampler emits a category and at most one suppression marker
before a quiet interval. Logger calls happen outside its state lock. Runtime
logger failures cannot replace the original failure. This telemetry is not authority or
a request-correlation cache. A failed Full probe may collect only allowlisted
categories from the exact owned Auth containers within its QA time window;
missing, multiple, suppressed or ambiguous observations remain `UNKNOWN`.
Temporal observations support diagnosis but never prove which request failed,
and cannot turn a failed acceptance into success.

## Evidence required before deployment is Done

Run the cheap offline guard/configuration checks:

```sh
python3 scripts/test-private-rpc-runtime-config.py
```

They use failing crypto stubs and real `docker compose config --format json`
with synthetic environment values. They neither generate usable credentials nor
contact a Docker daemon. Their success proves guards and rendered configuration,
not actual certificate interoperability or deployed readiness.

Before claiming completion, independently verify actual generated PKCS12 loading
on Java and .NET, effective per-role file permissions, exact issuer/primary host
matching, all selected owner readiness predicates and authenticated gRPC health.
Test valid calls and missing/untrusted/wrong-host certificates, wrong/cross-purpose
credentials, duplicate metadata, owner isolation, size/deadline/capacity limits,
public HTTP status/body parity and cancellation. Run required shared checks and
isolated Compose acceptance on the exact delivered revision. Financial duplicate,
uncertain-result and recovery acceptance remains mandatory; the configuration
overlay is not financial evidence. Record the deployed revision and evidence;
pending/failed checks must remain explicit.

## Disposable packaged SSO acceptance

`infra/local-ci/Start-SsoProof.ps1` defaults to `-Mode Baseline`. The explicit
`-Mode Packaged` extension requires that unchanged baseline first, followed by
four separately recorded phases: setup, lifecycle, natural expiry and removal.
Mode, source revision/archive and all seven actual application images must match
the custody record. This is a manual disposable proof, not a GitHub CI result.

The lifecycle phase checks packaged listener/client flags, real TLS rejection and
shutdown/recovery. Natural expiry uses a fresh genuine provider session and a
quiescent 1921-second observation interval for the pinned 1800-second idle policy;
the short observation response lease is not session expiry. It runs separately
from the original 900-second baseline budget. A distinct live control session and
typed provider rejection distinguish absence from a transport outage. Removal
also requires actual provider session absence.

A failed later phase can retain validated completed-prefix receipts for diagnosis.
It cannot turn a nonzero child exit, incomplete phase or unverified cleanup into
success. Source tests and driver compilation do not establish that these runtime
cases passed; packaged execution and deployment remain separate gates.

Handshake socket failures may include the optional closed `io_direction` value
`READ`, `WRITE` or `UNKNOWN`. Classification examines at most 32 exception
frames against fixed JDK class/method pairs; absent, conflicting, foreign or
oversized evidence remains unknown. It exports no exception message, cause,
file path or stack. Older receipts remain accepted. This is diagnostic context,
not cause proof: the original failure class, nonzero exit and TLS acceptance
predicates remain unchanged.

Packaged declares exactly two immutable native contacts while Auth and the SMS
inbox are fresh. It genuinely enrolls the expiry victim after the original
Baseline notice/session checks and before migration replaces the controller.
Both enrollments share the original controller and its 600-second lifetime;
the outer Baseline budget cannot extend that lifetime. A fixed ordered signal
and acknowledgment attest completed victim enrollment. Setup cannot pass
without that evidence, and no later controller recreation bypasses freshness.
The subsequent natural-expiry phase still waits against the real provider
session policy; the native controller does not need to survive that wait.
Packaged startup probes the fixed internal readiness URL directly with proxies
and redirects disabled, accepting HTTP 200 without reading a response body.
The public browser Wire retains its HTTPS origin allowlist. This availability
probe grants no authority and remains within the original phase deadline.
Removal uses a Packaged-only DELETE operation on the bound disposable victim's
canonical session/user IDs after checking the actual provider session. The
fresh-realm provisioner's transport retains its narrower method policy. Fixed
internal paths, existing admin authorization and absence readbacks remain
mandatory; this helper is not a persistent-realm administration interface.
Shutdown proves `process_and_endpoint_removed`: the same previously live,
exactly admitted provider has PID zero, an allowed exit status, and no remaining
or reassigned private endpoint. Its saved IPv4 stays in RAM. One numeric TCP
probe is supplemental: a successful connection vetoes closure; a TCP reset is
not required after Docker withdraws the endpoint. `WOULD_BLOCK` records EAGAIN
without calling it a timeout. Unknown inspection, control or socket results fail
closed. Listener-enabled startup retains real positive listener/health checks;
client-only startup keeps its distinct live-process/no-listener check. Each stop
and its stopped verification share one deadline. Repeated stops reuse only the
exact prior actor admission.

After all phase, close, image and budget checks succeed, Packaged seals a RAM-only
terminal record of that exact actor and its stopped-state fingerprint. A later
redundant stop rechecks identity, start/finish times, restart count, exit state
and absence of its endpoint. It does not contact the old IP, which Docker may
have assigned to a new helper. Unknown, changed or unsealed actors cannot use
this record. A fresh start retires it; every new live closure still requires
the full endpoint, non-reassignment and supplemental connection checks.

`-Mode Historical` is a separate disposable proof for historical login notices.
It requires ten explicit outcomes, including real stock provider verification,
Auth session/intent activation and verified SMTP, recovery after an observed
SMTP refusal and restart, contact revocation, policy removal after code issuance,
and an unselected stock form-post redirect. Its 1200-second phase includes setup
and retains the original clock across restarts; the 1500-second parent budget
also covers private generation and cleanup. It does not claim Baseline or
Packaged coverage. All ten cases, exact source/images and cleanup must pass;
unexecuted cases and preserved failure evidence cannot make the proof green.

The pinned-primary outage fixture accepts either raw `UNAVAILABLE` or
`DEADLINE_EXCEEDED`: both production reads fail closed with HTTP 503. The
three-second per-call cap remains within the original four-second request
budget, with no redispatch or HTTP fallback. After a failed proof stops its tools
container, restoration may probe the fixed primary readiness URL through the
still-admitted technical driver. HTTP 200 proves readiness only, not successful
business execution; the original restoration deadline still applies.

Historical evidence uses an additional test-only controller class family. Both
builders require exactly eight named fixture families, including Historical,
and reject missing or unexpected families. None belongs in the normal Auth
artifact. The protected controller's immutable scope and observed token bindings
only read evidence; they cannot insert candidates, grant sessions or verify email.

## Scoped generator verification

The external generator passed a network-isolated ephemeral proof for all eight
roles: unique keys, exact DNS SANs and server/client EKUs, validity bounds,
Java PKCS12 private-key and trusted-certificate loading, private filesystem
permissions and unchanged files after an overwrite attempt. All generated key
material was discarded with the helper. This is generator evidence only; .NET
loading, effective deployed UID access, service interoperability and rollout
remain required acceptance gates.
