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

## Consequences

Readiness can become unavailable during connection establishment and recovery.
It proves TLS/HTTP2 connectivity, not purpose authorization, storage readiness or
successful login; a state-observation/request race remains possible. Ordinary OIDC
health and listener-only/default-disabled profiles retain their separate behavior.
State-matrix tests and real mTLS stop/restart on the same channel verify this
contract. Full acceptance, required CI and deployment remain independent gates.
