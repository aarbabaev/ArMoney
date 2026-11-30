# ADR 0065: Isolated private RPC dependencies for Keycloak

Status: implementation candidate for #25. Phase-one archive checks pass; packaged
Keycloak runtime acceptance and deployment remain unverified.

## Decision

Keep the standalone Keycloak 26.7.4 provider build. Consume the explicit
`com.arman.bank:armoney-private-rpc-transport` capability of `platform-runtime`,
whose classified JAR contains only technical `runtime.rpc` classes. Its separate
API/runtime variants expose gRPC and protobuf dependencies, never the normal
HTTP, database or application runtime graph. Service-owned contract artifacts
contain wire classes only. No business class or service implementation is shared.

Package one shaded provider using Shadow 9.2.2 and the existing Gradle 8.14.3
wrapper. Relocate transport, protobuf, Guava and annotation dependencies into the
provider-private namespace. Preserve the eight original Keycloak SPI descriptors
byte-for-byte, allow only the required relocated gRPC service descriptors, and
audit classes against a positive namespace inventory. Reject host Keycloak,
Jakarta, Jackson, unrelocated libraries, HTTP/database dependencies and fixtures.
Shading mitigates dependency collisions; it is not a separate security classloader.
See [Keycloak provider guidance](https://www.keycloak.org/server/configuration-provider).

`StatusResourceFactory` owns process resources. Initialization validates
configuration; a runtime `PostMigrationEvent` starts enabled resources after
model migration/import. Augmentation must create no listener or outbound
exchange. Each observation opens and closes its own model session/transaction
for the fixed realm and validated frontend issuer; no JAX-RS request session or
model handle escapes the call. Partial startup and shutdown close owned resources.

Mutual TLS, hostname validation and exact purpose credentials authenticate calls.
The provider uses purpose-only configuration and never reads the global business
service key. This does not claim independent inbound certificate-role pinning.
Private health and the private `rpc-ready` HTTP view share owner readiness without
an Auth probe. Listener and outbound transport opt-ins remain independent;
disabled defaults preserve HTTP and public OIDC behavior.

## Release gates

Verify the final archive, dependency closure, augmentation safety, actual
Keycloak startup, per-call transaction isolation, mTLS and credential confusion,
deadline/cancellation behavior, canonical wire parity and unchanged public flows
against the packaged artifact. Unit or archive checks do not establish those
runtime properties. Browser redirects, issuer/client bindings, PKCE and proof
authority remain governed by their existing contracts.
