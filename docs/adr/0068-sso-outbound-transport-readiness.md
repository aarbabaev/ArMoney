# ADR 0068: SSO outbound transport readiness

Status: Accepted for the integration candidate; runtime acceptance and deployment
remain required.

## Context

A configured gRPC channel can be open while it is idle, connecting or recovering
from a peer outage. Checking only that it is not shut down therefore cannot
establish outbound transport readiness. The SSO private readiness endpoint and
owner health already include the outbound Auth channel as a dependency.

## Decision

Require the same retained channel to report `ConnectivityState.READY`, as well as
passing its lifecycle checks. Use nonblocking `getState(true)` to request
connection establishment; other states and observation exceptions fail closed.
Do not add business calls, purpose-key permissions, health RPCs, request retries,
`waitForReady` or longer deadlines. Null-channel profiles retain their existing
checks. Transport connection establishment does not depend on Auth application
health, so this introduces no reciprocal application-readiness dependency.

After replacing Auth in disposable Full acceptance, observe the existing private
SSO readiness endpoint within the original phase deadline before the first
business attempt. Anchor the existing 360-second outer tool cap before each
managed Auth replacement and let replacement readiness, SSO readmission and the
child consume the same remaining budget. Leave the child's internal 300-second
timer unchanged and enforce the remaining phase time through the parent hard
bound. This tightens the earlier separate windows. Keep business calls, custody
transitions and scoped/default mode deadlines unchanged.

Also observe both gateways and the public API edge. In the Full-generated Caddy
variant only, add an exact GET-only, query-free `/migration/_proof_ready` matcher
that rewrites to fixed `/health/ready` inside the existing migration handler,
before the same reverse-proxy import. Probe it with the real migration hostname
and trusted CA within that same deadline. Normal/default/scoped configurations
are unchanged. This makes no business request or new proxy pool.

In that same Full-only generated variant, preserve each site's literal handler
order with `route`, so its existing SNI rejection runs before proxy handlers.
Add a hostless 404 fallback on both private listeners using the same TLS leaf.
The source template and ordinary ingress remain unchanged. An actual isolated
eight-cell SNI/Host/listener characterization found five cross-origin requests
returning 200 in the earlier generated variant; collection success did not meet
the six required negative assertions. Require the corrected variant to reject
all six while preserving valid routes. Caddy's [route directive](https://caddyserver.com/docs/caddyfile/directives/route)
retains literal handler order; actual adaptation and routing remain separate gates.

Caddy stores active health on individual upstream objects; another handler's
health is not sufficient evidence for the migration handler. See the pinned
[Caddy 2.11.4 upstream implementation](https://github.com/caddyserver/caddy/blob/v2.11.4/modules/caddyhttp/reverseproxy/hosts.go).
Source checks alone do not prove routing; actual Caddy adaptation, validation and
positive/negative routing evidence are required.

## Consequences

Readiness can become unavailable during connection establishment and recovery.
It proves TLS/HTTP2 connectivity, not purpose authorization, storage readiness or
successful login; a state-observation/request race remains possible. Ordinary OIDC
health and listener-only/default-disabled profiles retain their separate behavior.
State-matrix tests and real mTLS stop/restart on the same channel verify this
contract. Full acceptance, required CI and deployment remain independent gates.
