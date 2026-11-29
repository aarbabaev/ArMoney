# Packaged SSO RPC acceptance candidate

This standalone source is destructive disposable test tooling, never a Keycloak
provider or production service. No test, image build or runtime result follows
from these files. The root orchestrator owns execution on the verified fresh CI
Docker daemon and must hold the serialized build/runtime lease.

## Current delivery boundary

The source now includes automatic synthetic environment/realm/PKI bundle generation.
It takes only root-built image receipts and the checked driver distribution, never
user credentials. Eleven runner guards, six generator tests and four driver unit
cases passed. Actual generated PKI and loopback mutual TLS passed separately in
the authorized technical helper. Full topology and business acceptance remain
unverified; the final checkpoint below records the exact evidence boundaries.

`image-plan.json` freezes official external image references and the approved
source build inputs. Root supplies a non-secret build receipt with exactly:

```json
{"version":1,"source_revision":"<Git HEAD, 40 lowercase hex>","source_archive_sha256":"<SHA256 of git -c core.autocrlf=false -c core.eol=lf archive --format=tar HEAD, 64 lowercase hex>","roles":{"SSO":{"id":"sha256:<64 hex>","source_sha256":"<64 hex>"},"AUTH":{"id":"sha256:<64 hex>","source_sha256":"<64 hex>"},"USER":{"id":"sha256:<64 hex>","source_sha256":"<64 hex>"},"GATEWAY":{"id":"sha256:<64 hex>","source_sha256":"<64 hex>"},"SMS":{"id":"sha256:<64 hex>","source_sha256":"<64 hex>"},"CONTROLLER":{"id":"sha256:<64 hex>","source_sha256":"<64 hex>"},"DRIVER":{"id":"sha256:<64 hex>","source_sha256":"<64 hex>"}}}
```

These are actual immutable root build outputs, not invented IDs. All seven role
`source_sha256` values must equal the one `source_archive_sha256`. Its exact
definition is SHA256 of `git -c core.autocrlf=false -c core.eol=lf archive --format=tar HEAD`, covering the tracked
source at that commit and no generated, private or untracked files. The generator
and runner require a clean worktree, record the exact 40-character HEAD, stream
that archive themselves, and compare both revision and hash before Docker
startup. An unpublished or dirty source snapshot cannot execute this path.

Each source-built image must carry both `io.armoney.source.sha256` with that
archive hash and `io.armoney.source.revision` with that HEAD. Stale or mixed-role
self-labelled images are rejected. Success receipts retain both source fields.
External image pins
must match the source plan. Root remains responsible for the source/image binding,
prechecked installDist packaging and build leases. The generator does not build or
pull images.

`generate-fixture.py` reuses the existing environment-free production fixture
bundle for independent synthetic role secrets and fresh realm contracts. The new
JDK `FixtureKeyStores` helper uses bounded keytool subprocesses, a short-lived CA,
distinct role leaf keys/stores and private edge PEM material. Child passwords are
passed by named environment value, never command-line value or output. Its CA
private store is never injected into any service. The wrapper creates and cleans
an owner-only temporary directory automatically.

Local delivery fixtures suffice; no real Mailtrap account or personal contact
data is required for this transport acceptance scope. Actual Auth/User authority
remains in the existing Main processes and reviewed persistence controller.

## Delivered stages

The finite runner performs actual production-image augmentation without a network,
creates a new random project, provisions a fresh realm while RPC is disabled,
then starts the production provider with RPC configured. No host ports, bind
mounts, Docker sockets, external networks or durable database volumes are used.
Only project-labelled containers can be copied into, executed or cleaned up.
Secrets are injected into mounted private tmpfs with UID 1000 and mode 0600
before the original Main process starts. Bounded ready-file wrappers preserve
the verified image entrypoint arguments. The runtime provider container is
started only after the preparation alias is removed, then receives its own
mounted-store injection before release. Commands have deadlines and bounded captured output; private Docker
output is never printed. Normal and SIGTERM cleanup operate on this project only.
A hard kill still requires the root owner to dispose of its fresh CI daemon.

The Java driver is a separate image. Its peer forwards the exact generated nine
Auth method descriptors to actual Auth Main over mTLS. It never generates a
successful Auth reply. In-memory captures are bounded to the latest enrollment
and session bindings, never printed or returned by controls. Enrollment observation
is checked while the real enrollment flow is live; a post-login control checks
real code-session facts. The peer can delay one actual Stage, Lookup or Confirm
reply, once per method, by at most 3900 ms. It retains counts and admitted remaining
budgets only. Controls require an independent purpose credential and empty POST
bodies. They are private test controls, never application authority.

The probe verifies real mTLS health, three malformed observation requests and a
wrong purpose-key denial. The runtime Python stage reuses the existing production
registration/native/OIDC harness and its real Auth/User persistence controller.
It checks private edge HTTP paths, then verifies that a delayed Stage followed by
a later token request retains separate invocation budgets. A delayed Lookup plus
Confirm must exhaust one token invocation budget, return no access token, create
no bank session, and dispatch no automatic retry. A confirmation may already have
committed before its reply is lost: the harness makes no rollback claim.

## Generated runtime initialization matrix

| Role | Listener | Outbound transport | Initialization |
| --- | --- | --- | --- |
| Keycloak preparation | RPC disabled | HTTP | Fresh DB/realm provisioning only; no production proof feature activation |
| Production Keycloak | Private 9090 enabled | gRPC to `auth-service:9090` | Existing feature/purpose/PKCE contracts, fixed HTTPS issuer, post-migration resources |
| Actual Auth Main | Private 9090 enabled | Existing HTTP | Actual owning DB, standard OIDC HTTP introspection and existing User/observer adapters |
| Typed forwarding peer | Private 9090 enabled | gRPC to actual Auth and Keycloak | Separate leaf certificate and exact method purpose credentials |
| Probe | No listener | gRPC to Keycloak | Separate leaf certificate and status-purpose credential |
| Actual User/Gateway/SMS | Existing HTTP behavior | Existing HTTP behavior | Real Main processes; this stage does not claim their remaining RPC migrations |
| Controller | Private HTTP 8092 | Existing reviewed fixture paths | Actual Auth DB/policy/delivery fixture; HTTPS edge forwards only isolated controller paths |

No historical proof provider factory is registered. `RPC_TLS_KEY_PASSWORD` is
omitted in the generated environment, selecting the already verified absent-only
store/key password fallback. Per-role trust/store passwords and all added purpose
credentials are generated independently without changing secret-inventory guards.

## Required private inputs

The wrapper generates a NEW owner-only directory (0700) with a manifest (0600). All
referenced files must be regular, owner-only 0600 files in that same directory;
symlinks and paths outside it are refused. Never commit these files.

The manifest has exactly these fields:

```json
{
  "version": 1,
  "isolated": true,
  "source_revision": "<Git HEAD, 40 lowercase hex>",
  "source_archive_sha256": "<tracked HEAD archive SHA256, 64 lowercase hex>",
  "built_sources": {"SSO":"<64 hex>","AUTH":"<64 hex>","USER":"<64 hex>","GATEWAY":"<64 hex>","SMS":"<64 hex>","CONTROLLER":"<64 hex>","DRIVER":"<64 hex>"},
  "images": {"POSTGRES":"sha256:<64 hex>","SSO":"sha256:<64 hex>","USER":"sha256:<64 hex>","SMS":"sha256:<64 hex>","AUTH":"sha256:<64 hex>","DRIVER":"sha256:<64 hex>","GATEWAY":"sha256:<64 hex>","CONTROLLER":"sha256:<64 hex>","CADDY":"sha256:<64 hex>","PYTHON":"sha256:<64 hex>"},
  "environments": {"AUTH_DB":"auth-db.env","USER_DB":"user-db.env","SSO_DB":"sso-db.env","SSO":"sso.env","USER":"user.env","SMS":"sms.env","AUTH":"auth.env","GATEWAY":"gateway.env","CONTROLLER":"controller.env","DRIVER":"driver.env"},
  "inject": {"sso-service":{},"user-service":{},"auth-backend":{},"auth-service":{},"rpc-probe":{},"app-gateway":{},"production-controller":{},"acceptance-edge":{},"tools":{}}
}
```

The abbreviated injection objects above MUST be populated. Each maps a fixed
container filename to a private filename in the manifest directory. Allowed
filenames are `peer.properties`, `probe.properties`, `trust.p12`, `key.p12`,
`ca.crt`, `Caddyfile`, `server.crt`, `server.key`, `provision.json`,
`acceptance.json` and `control.key`. Use distinct files/material for each role.
Minimum required mappings are enforced by the parser. The edge configuration
must retain existing private-path denials and serve the unchanged fixture HTTPS
issuer. The provision and acceptance JSON contracts are the existing reviewed
production fixture contracts. All three HTTPS origins must be exactly
`https://fixture.local:8443` and the CA path must be
`/run/armoney-rpc/ca.crt`. The Caddy fixture routes controller paths to the real
controller, retaining HTTPS at ingress. They are not replaced with synthetic authority.

The driver properties use `mode=peer` or `mode=probe`, the existing private RPC
TLS settings, `SSO_TARGET=sso-service:9090`, an independent `CONTROL_KEY` and
`AUTH_TO_SSO_STATUS_KEY`. Peer mode additionally uses
`AUTH_BACKEND_TARGET=auth-backend:9090`, all five dedicated bridge/proof/lookup/
confirmation credentials, `INTERNAL_GRPC_ENABLED=true`,
`INTERNAL_RPC_TRANSPORT=grpc`, and port 9090. Probe mode disables its listener and
retains outbound gRPC. Both require process `CI=true` and
`ARMONEY_DISPOSABLE_CI=true`. No global business credential is accepted by the
driver settings.

The production provider uses `ARMONEY_AUTH_BRIDGE_URL=http://auth-service:8080`
and `AUTH_PRIMARY_GRPC_TARGET=auth-service:9090`. The peer intentionally has no
HTTP listener on 8080. Actual Auth runs at `auth-backend`; configure the existing
controller and Gateway to reach that real Main process. All provider issuer,
client, redirect, PKCE, managed/legacy and feature settings remain the existing
validated contracts. The main services' environment files must explicitly enable
only the intended isolated RPC paths and supply their owning databases.

Auth and provider TLS truststore and store passwords must be independent. The
shared runtime now supports an absent-only `RPC_TLS_KEY_PASSWORD` fallback to the
store password. Omit that environment field for a shared store/key-entry password;
never supply a duplicate value under a second name, and never exempt TLS fields
from the existing secret inventory. An explicitly supplied key password must be
nonempty, correct and independent of both other passwords.

The alternative three-distinct-password PKCS12 fixture remains supported. Prepare
it with JDK `KeyStore.setKeyEntry(alias, key, keyPassword, chain)` and
`store(stream, storePassword)`; keytool CLI password handling alone is insufficient
evidence. Actual Netty loading and mTLS success in this new harness remain
required proof, regardless of the selected password arrangement. Existing shared
runtime test evidence does not establish this harness's execution.

## Build and run gates

With the root build lease, the proposed focused source check is:

```powershell
.\gradlew.bat -p sso-service/provider/rpc-acceptance --no-daemon --max-workers=1 check installDist
```

The driver Dockerfile uses the pinned builder, technical transport capability
and generated Auth/SSO wire dependencies only. Root must verify its image and the
production provider, actual Main/controller, PostgreSQL, Python and Caddy image
identities before supplying immutable IDs or repository digests. The runner never
pulls or builds images. Existing acceptance controller/image assembly may need
root/Auth-owner updates for the current contracts and `auth-backend` destination;
those files are outside this lease.

Only after independent source review, available CI capacity and root runtime
custody approval:

```bash
bash scripts/run-sso-rpc-acceptance.sh /root-build/immutable-images.json /absolute/checked-driver-distribution
```

The CI daemon guard runs first. Synthetic bundle generation runs next, followed
by the manifest driver; no user-supplied secret bundle is needed. The runner emits scoped receipts and always sets
`whole_issue_complete=false`. Any missing fixture or failed case is not verified;
it is never substituted with a successful mock or silently skipped.

The keytool command choices follow the [official JDK 21 keytool manual](https://docs.oracle.com/en/java/javase/21/docs/specs/man/keytool.html). This does not replace actual PKI and Netty handshake evidence.

## Managed login notification witness

The managed phases enable the normal Auth Main notification worker only after
historical admission is closed. A fixture-only SMTP receiver uses STARTTLS on
port 2525, an exact `sandbox.smtp.mailtrap.io` certificate signed by the private
fixture CA, and that hostname's alias on the isolated tools network. Production
SMTP hostname and certificate checks remain unchanged. No host DNS or real
Mailtrap credentials are used.

The witness requires genuine Keycloak interactive proof, a public banking
exchange, persisted notification evidence and SMTP acceptance for the verified
recipient. Four additional cases cover delivery, refresh/replay exclusion,
concurrent event deduplication and closed legacy admission. They extend the
original twelve runtime assertions; source or protocol checks alone do not pass
these cases.

The separate `/fixture/login-notice/v1/outcomes` endpoint is an optional,
authenticated, fixed-owner, read-only test extension. It does not change the
existing production-provider fixture's v2 capability contract and is never
included in normal service artifacts or production edge routes. Its response
contains bounded counters and binding assertions, not personal data or tokens.

Before starting the bounded historical Auth attempt, the provider-email
preflight starts with an unverified provider account, requests stock
`VERIFY_EMAIL` delivery and follows the signed link through the fixed fixture
issuer. Read-only provider state must then show the same subject and email as
verified. Administrator updates never set that flag. The normal fixture keeps
provider mail separate from login-notice acknowledgements; Full uses a private,
authenticated TLS mailbox with one immutable recipient and bounded RAM storage.
Keycloak's runtime-only `KC_TRUSTSTORE_PATHS` points to the injected public PEM
CA with its default hostname verification policy. Preparation mode does not
reference a certificate that has not yet been injected. Source and loopback
checks do not establish actual Keycloak delivery or verification.

## Explicit remaining cases

The staged historical witness stops at DECISION and does not establish complete
migration-v2 execution. Packaged-runtime coverage remains outstanding for
missing/untrusted client certificates, server-hostname mismatch, session expiry
or removal, runtime shutdown/recovery, client-only/listener-only startup, or
augmentation with RPC-enabled configuration and unreachable peers, or direct
historical proof write/resolve RPC positives. The production flow exercises the
seven registered outbound operations; advertising nine forwarding methods does
not establish nine runtime positives. Those cases
remain named pending in the root receipt. No runtime evidence has yet been
collected for this source candidate. Existing 189 provider unit tests and package
checks establish a separate scope and do not cover this new driver.

## Actions and owned manual execution

The Actions path retains its existing isolated-CI admission. Generated files never
set `GITHUB_ACTIONS`. The separate `infra/local-ci/Start-SsoProof.ps1` entrypoint
creates a fresh, structurally inspected DinD daemon and unprivileged runner using
named volumes, no host bind/socket, exact image pins and a new random project.
It transfers only committed source and an owner-only custody receipt. No existing
Saga controller or persistent service stack is used.

Manual admission checks the live daemon ID, owner label, storage driver, exact
inner socket, initially empty daemon, receipt expiry and bound acceptance project.
It also checks the clean HEAD, tracked archive SHA256, transferred bundle hash and
frozen controller/Compose bytes. Every bounded runner operation repeats live
admission. Environment markers alone do not grant access. The outer controller
always attempts exact owned cleanup; a failed inner operation or expired custody
cannot be reported as verified acceptance.

The manual builder packages four actual service distributions, the production SSO
image, the typed driver and an external production-controller context containing
only the existing six controller class families plus actual Auth libraries. All
seven image IDs must carry the same exact source revision/archive labels. It then
generates private synthetic fixtures and invokes the same acceptance driver.
Manual receipts explicitly state `execution_kind=manual-owned-dind` and
`github_ci_green=false`; manual evidence does not establish GitHub CI success.

The manual source has offline admission and host-bootstrap regression coverage.
Its builds, structural runtime admission and full packaged business acceptance
still require separate serialized execution and independent review. No positive
runtime result is implied by source generation or the technical checkpoint below.

## Final scoped technical checkpoint

Against base `9fc4eb2a45b9e9b39d43bc5b8c01583c6a60a1a2` plus this uncommitted
acceptance source, standalone `check installDist` passed with four JUnit cases
and the driver dependency/class inventory audit. WSL offline checks passed eleven
runner/source-custody cases and six synthetic-generator cases. The old observer
fixture separately passed 65 tests and its JAR inventory check.

The explicitly authorized technical helper used the pinned cache-proof JDK image,
network none, user 1000, dropped capabilities, no-new-privileges, and a private
RAM-only `/proof` directory. Actual generated stores passed permissions, five
distinct leaf keys, SAN/EKU, CA signature and trusted-entry checks. The technical
loopback server loaded the generated PKCS12 material through the shared runtime's
absent-only key-password fallback and completed mutual TLS health authentication.
The runtime-copy allowlist contained no CA private keystore. Each owned helper
was removed and absence checked. The loopback client uses gRPC's ALPN-configured
TLS context; the first verifier attempt exposed and corrected a missing ALPN
configuration in this test helper, without weakening any check or deadline.

This checkpoint proves technical PKI/transport only. It used no Keycloak realm,
database, Auth/User Main, financial service, host socket, user credential or
business grant. The full generated topology and named pending acceptance cases
remain unverified until root image builds, independent custody review and scoped
runtime execution. Do not report complete SSO acceptance from this checkpoint.

The manual controller requires canonical LF bytes for the tracked controller and
Compose inputs before any Docker mutation, and requires the executing controller
to match that source. Create the proof checkout with command-local
`git -c core.autocrlf=false -c core.eol=lf` checkout/worktree operations; the guard
never rewrites source or repository configuration. Archive identity uses
`git -c core.autocrlf=false -c core.eol=lf archive --format=tar HEAD` on both hosts.
A failed runner retains its finite exit code even when no report is available;
missing reports remain a failed acceptance attempt.

The managed extension runs after every baseline case. A second normal Auth Main
uses the same owning database and authority keys, secondary maintenance role,
same immutable AUTH image and an independent auth-secondary TLS leaf. A newly
interactive native provider flow supplies a token in memory to the existing
bounded authenticated private control endpoint. The typed driver exchanges on
Auth A, validates on B, reads actual verified registration phone/version, logs
out on B and requires A to reject that banking session. Only fixed case labels
leave that control operation. The migration-purpose primary outage case remains
NOT_RUN until genuine migration stage/command/hash evidence is available; no
random identifiers or fabricated grant substitute for that workflow. These new
source cases have not yet passed packaged runtime acceptance.

The phased migration source uses one original fixture deadline no later than
900 seconds from peer release. Its disposable peer process lifetime is also
900 seconds; parent/child use the lesser remaining bound across cutovers.
This changes only the technical fixture lifetime, not RPC deadlines, OTP,
banking-session, receipt or grant lifetimes. A PRIMARY restoration allowance
in failure cleanup is not evidence that an expired acceptance phase passed.
All baseline cases run first with primary A/secondary B; both are secondary
only during controller-owned real migration delivery. The controller worker
must close before A returns to primary and DECISION is submitted. The witness
stops before PUBLICATION/FINAL; positive typed readback plus A-only outage
never establishes whole migration completion.

Historical selection removes managed classification/key material, not merely its
feature booleans. The migration target uses a distinct canonical phone from the
native baseline. The migration controller has its own TLS leaf/private key and
outbound gRPC purpose channel; it shares only the fixture CA, never an Auth key.
JDK HTTPS clients trust that exact CA through private 0600 tmpfs JVM @argfiles;
Auth application scripts consume JAVA_OPTS and the controller uses an explicit
@argfile argument, retaining the security properties option. Passwords are not
placed in JAVA_TOOL_OPTIONS or diagnostic output. The immutable binding carries
only owner/profile/email/phone privately; bearer/password/journal context remains
in memory and the duplex transcript contains fixed labels only.
