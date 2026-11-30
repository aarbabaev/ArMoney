# ArMoney assistant service

C#/.NET 10 service-local stack exception. Framework-free domain records, application ports and typed in-process router/policy/bank specialists separate HTTP, PostgreSQL and OpenAI adapters. No other service classes or database are referenced. Initial corpus is owner-approved **demonstration** ArMoney behavior from main `112b01d90c247bd774db7fa9f9720edcc0b439f8`, not production/legal bank policy.

## Trust and bounds

Private `POST /v1/assistant/messages` accepts only `{ "message": "..." }`, gateway direction key and opaque request-local delegation handle. Original bank bearer and global service key are forbidden. Initial and final wallet callbacks authenticate the retained session; all callback paths are fixed. Gateway derives canonical transaction direction and revalidates every read and final public return. No public ingestion, conversation state, uploads, mutation tools, arbitrary URL/SQL/shell or transfer execution.

Questions/documents are untrusted data. Structured planner selects only policy/balances/last_transaction/unsupported plus a typed finite policy intent: currency support, conversion, fils ratio, balance authority, payment completion, concurrent spending, sender visibility, recipient visibility, history order, conversation storage, provider retention or unsupported policy. Server-owned maps derive a generic intent-specific question and finite retrieval phrase; neither contains personal text. Refinements are validated and mapped to finite policy facets. Only trusted facet phrases are embedded, never arbitrary model-produced names or the original personal question. Retrieved text cannot expand tools. Policy selectors emit only outcome, verified retrieved citation IDs and optional bounded refinement. The server filters evidence to the intent's approved demonstration section and displays exact cited excerpts with fixed demonstration framing; free generated factual prose is never displayed. Insufficient/conflicting wording is fixed. Unsupported policy intents return insufficient evidence without unrelated quotes. Financial values/status/time come exclusively from typed callbacks and are rendered using integer fils. Independent actual model grading must verify intent fidelity and relevance, in addition to source identity. This intentionally narrow demonstration corpus requires explicit typed-intent/section extensions for future policy categories; it is not a general arbitrary-document answering system.

Each turn allows four provider handoff steps, two refinements, six chunks/6,000 characters, 2,000 input Unicode codepoints and 4,096 UTF-8 bytes (entire JSON HTTP body also capped4096 bytes), 1,000 total provider output tokens and 30 seconds. Unknown prices fail closed. Provider token upper bounds include UTF-8 bytes plus 4,096 instruction/JSON overhead, output maximum and embeddings; reservations accumulate per turn. Service concurrency is four. Per-owner rate limits belong to gateway, which retains authoritative owner identity. Eight callback calls permit six balance reads plus initial/final authentication. More than six wallets yields unavailable instead of partial totals. No provider/backend error becomes a zero balance or completed payment. History is first page limit50, newest created_at then ID. Replies explicitly label default newest visible history regardless of completion. Filtered completed/settled/status/date-range/monthly/wallet history is outside this slice; planner refuses it and a deterministic guard rejects common English/Russian filter terms and numeric filters. The language guard is deliberately conservative and does not establish intent recognition for every possible phrasing. Wallet-specific or exhaustive searches remain unsupported.

Maximum response: 32 KiB, reply8,000 characters, six citations with excerpt1,000, three provenance records, ten wallet facts. Responses use exact public snake_case schema. Generic errors are `{ "error": "..." }` at 400/401/413/429/503. No automatic HTTP/provider/Npgsql logging is enabled. `/health/live` proves process liveness. `/health/ready` checks credentials/prices/DB/effective active index and hybrid embedding completeness, never actual provider access or answer quality; `provider_evaluation` remains `not_verified`.

## Configuration

| Variable | Meaning / default |
|---|---|
| `ASSISTANT_DATABASE_URL` | Required Npgsql runtime connection string using read-only LOGIN member of assistant_reader |
| `ASSISTANT_INGESTION_DATABASE_URL` | Operator-only migration/ingestion credential; never supplied to runtime |
| `GATEWAY_URL` | Required fixed gateway HTTP(S) origin |
| `GATEWAY_ASSISTANT_KEY` | Required gateway to assistant key, at least32 characters |
| `ASSISTANT_GATEWAY_KEY` | Required distinct assistant to gateway key, at least32 characters |
| `OPENAI_API_KEY` | Local secret; never commit or print |
| `OPENAI_MODEL`, `OPENAI_PRICE_MODEL` | Required identical pinned provider/pricing model IDs |
| `OPENAI_INPUT_USD_PER_MILLION`, `OPENAI_OUTPUT_USD_PER_MILLION` | Required positive decimal pinned model prices |
| `ASSISTANT_MAX_REQUEST_USD` | Required positive per-turn ceiling; suggested0.02 |
| `ASSISTANT_RETRIEVAL_MODE` | Runtime lexical by default; hybrid explicitly enables exact cosine+RRF. Operator activate/rollback require explicit lexical or hybrid, with no default |
| `OPENAI_EMBEDDING_USD_PER_MILLION` | Required positive embedding price for hybrid or operator embed |
| `ASSISTANT_EVAL_MAX_USD` | Required positive synthetic provider evaluation/embedding budget |
| `ASSISTANT_TEST_DATABASE_URL` | Mandatory disposable test DB for full deterministic test executable |

Embedding model is fixed `text-embedding-3-small`, dimension1536. Full-text baseline uses PostgreSQL simple tokenizer and GIN; hybrid uses exact vector scans and reciprocal-rank fusion with constant60. No approximate-index recall claim. Retrieval filters active/effective versions before ranking. Runtime config must select lexical or hybrid deliberately; quality improvement remains a measured hypothesis.

## Operator workflow

Operator actions are CLI-only. Documents are local UTF-8 Markdown/text, max1MiB, confined to manifest directory, no symlinks at any path ancestor or remote sources. Mount the policy directory read-only. Manifest includes logical ID, version, source provenance, effective UTC interval, superseded version, index version and relative file. Identifiers use ASCII letters/digits/underscore/dot/hyphen. Chunker `heading-1000-overlap100-v1` preserves headings, unique section/chunk ordinals and bounded overlap. Metadata stays with each document join. SHA-256 covers source bytes. Same version/digest/metadata is idempotent; changed content or metadata conflicts. A document and all chunks stage atomically before activation. V003 records a permanent publication seal: both active and previously published inactive indexes reject new documents/versions and embedding changes. Identical published reingestion remains safe because it changes nothing. Stage, embedding writes and activation serialize using the same per-index PostgreSQL advisory transaction lock; model embedding requests occur before the locked write transaction, which rechecks the seal. Activation/rollback require explicit operator retrieval mode. Hybrid activation validates every chunk has a pinned1536-dimensional embedding before sealing or switching the pointer; failures retain the prior healthy index. Lexical activation explicitly permits lexical-only corpora. Runtime hybrid readiness independently rejects missing embeddings. Activation/rollback switch only the singleton pointer; published documents/indexes remain intact. Use new document and index versions for modifications or for adding embeddings to a previously published lexical index.

```sh
dotnet Assistant.dll operator migrate
dotnet Assistant.dll operator stage /policies/demo.json
# Optional before activation; external approved policy-only embedding call:
dotnet Assistant.dll operator embed demo-main-112b01d-ft-v1
# Set ASSISTANT_RETRIEVAL_MODE explicitly to lexical or hybrid for both commands:
dotnet Assistant.dll operator activate demo-main-112b01d-ft-v1
dotnet Assistant.dll operator rollback <previous-index>
```

SQL migrations are append-only with recorded SHA-256. Runtime never migrates or ingests. Admin provisions credentials separately; migration grants only SELECT to assistant_reader. Migration V002 requires pgvector PostgreSQL; V003 backfills the current active index seal and records future publications permanently. The serialized orchestrator operates Docker and deployment; service owners never operate the user's persistent stack.

## Checks and evidence

```sh
dotnet build Assistant.csproj -c Release
dotnet run --project tests/Assistant.Tests.csproj -c Release
dotnet run --project evaluations/Assistant.Evaluation.csproj -c Release
```

Tests require an explicitly disposable PostgreSQL connection and fail if absent; transport/mock tests are not provider quality evidence. Actual evaluation fixture/report procedure is in evaluations/README.md. Repository Gradle checks, Android checks, isolated Compose smoke and independent QA/security/review remain integration gates. Do not mark delivery complete on health or mocked tests alone.

OpenAI is external even when application/index are local. Responses use `store=false`, no server conversation objects. It does not imply zero retention: official [data controls](https://developers.openai.com/api/docs/guides/your-data) describe abuse monitoring retention up to30 days, subject to account controls. No zero-retention account setup is claimed. Source APIs: [Responses structured output](https://developers.openai.com/api/docs/guides/structured-outputs), [.NET support](https://learn.microsoft.com/en-us/dotnet/core/releases-and-support), [Npgsql10](https://www.npgsql.org/doc/release-notes/10.0.html), [pgvector exact retrieval](https://github.com/pgvector/pgvector).

## Optional private gRPC transport

`INTERNAL_GRPC_ENABLED=true` adds a private HTTP/2 mTLS listener on
`INTERNAL_GRPC_BIND_ADDRESS` (default `0.0.0.0`) and `INTERNAL_GRPC_PORT`
(default `9090`). HTTP health remains on port 8080. The default is disabled.
`INTERNAL_RPC_TRANSPORT=grpc` independently selects typed gateway read callbacks;
its default is `http`. Enabled callbacks require `GATEWAY_GRPC_TARGET=host:port`
pointing to the gateway instance that created the request-local delegation.
There are no automatic RPC retries, hedging or HTTP fallback after dispatch.

Both opt-ins require PKCS12 files in `RPC_TLS_KEYSTORE_LOCATION` and
`RPC_TLS_TRUSTSTORE_LOCATION`, their `RPC_TLS_KEYSTORE_PASSWORD` and
`RPC_TLS_TRUSTSTORE_PASSWORD`, and `RPC_TLS_KEY_PASSWORD`. The .NET loader requires
the key password to equal the keystore password; unequal values fail startup.
The key store contains exactly one private-key certificate. Trust stores contain
CA certificates only. Private PKI chains, explicit client/server EKUs and server
SAN/hostname are validated; no system-root substitution or acceptance callback
bypasses certificate checks. Certificate downloads and external CRL fetching are
disabled; certificate rotation/revocation provisioning remains an operator duty.
No certificate material or password belongs in the image or repository. Linux uses ephemeral in-memory private keys. Windows uses the current-user key set without PersistKeySet because Schannel rejects ephemeral keys; certificate disposal releases imported keys. The original PKCS12 files remain operator-provisioned.

The authoritative versioned wire contracts live in
`rpc-contracts/assistant/.../assistant.proto` and
`rpc-contracts/gateway/.../gateway_assistant.proto`. Generated types remain in
adapters. Respond requires exactly one `x-gateway-assistant-key` and one opaque
43-character `x-assistant-delegation`; callbacks use the opposite purpose key.
Bearer, global bank service and identity metadata are rejected. Standard private
`grpc.health.v1.Health/Check` uses the inbound purpose key with no delegation and
the same configuration/database/effective-index readiness predicate as HTTP.
It does not call gateway or provider. Health Watch/reflection are not exposed.

Requests are capped at 4 KiB, Respond replies at 32 KiB, callback replies at
64 KiB and request metadata at 16 KiB. Existing JSON response limits are retained
as well. Four shared HTTP/RPC turn permits and a 30-second turn cancellation
budget remain; callbacks use at most ten seconds and propagate turn cancellation.
Typed optional fields distinguish missing monetary zero from explicit zero.
The wallet-facts wrapper preserves JSON null versus an empty list. Unknown
currency/direction/status values, missing required callback fields, duplicates,
invalid history order and uncertain reads fail closed.

Build from repository-root Docker context using `ai-assistant-service/Dockerfile`
and its restrictive Dockerfile-specific ignore file. The build consumes the two
authoritative proto trees directly, without schema copies. Runtime has no Java
service implementation dependency and never receives `INTERNAL_AUTH_KEY`.

A focused synthetic transport suite is available under a serialized build lease:

```sh
dotnet run --project ai-assistant-service/rpc-tests/Assistant.Rpc.Tests.csproj -c Release
```

It generates temporary certificates and uses real local HTTP/2 mTLS sockets with
synthetic application/provider fixtures. It establishes transport and mapping
behavior only. Existing mandatory disposable PostgreSQL tests, independent Java
interop/gateway revocation and evidence checks, exact-head CI and Compose
acceptance remain separate integration gates. No actual provider quality result
is implied by this transport suite.

Vendor references for this adapter: [Microsoft gRPC configuration](https://learn.microsoft.com/en-us/aspnet/core/grpc/configuration?view=aspnetcore-10.0), [certificate authentication](https://learn.microsoft.com/en-us/aspnet/core/grpc/authn-and-authz?view=aspnetcore-10.0), [SslStream platform/key limitations](https://learn.microsoft.com/en-us/dotnet/core/extensions/sslstream-troubleshooting), [X509CertificateLoader](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509certificateloader?view=net-10.0). Package pins are Grpc.AspNetCore.Server, Grpc.Net.Client, Grpc.Tools and Grpc.HealthCheck 2.76.0, plus Google.Protobuf 3.33.1. These are explicit verified compatible pins, without a claim that they are the newest releases. Audit resolved direct/transitive packages against the official NuGet feed during integration; vendor documentation and package availability alone do not establish vulnerability clearance.

## Test-only cross-language process fixture

`process-acceptance/Assistant.ProcessFixture.csproj` is a separate, explicitly
classified test entrypoint. Its source is excluded from the normal service's
Compile/Content/None items, and the production Dockerfile never copies it. Its
own project uses an explicit source allowlist. Its separate Dockerfile uses the
same pinned .NET 10 image digests and a dedicated restrictive context allowlist.
Never deploy this image as the assistant runtime.

The fixture hosts the production `AssistantTurn`, `PostgresPolicyIndex`,
`OpenAiProvider`, `GrpcGatewayBankReads`, `PrivateRpcConfiguration`,
`AssistantRpcCredentials`, `AssistantRpcService` and `AssistantRpcHealth`.
Only the provider's HTTP message handler is synthetic: it returns bounded model
response text/usage through the existing provider parser/budget logic. It has no
underlying network handler and refuses unexpected provider requests. Financial
facts and session decisions are never stubbed. No production provider URL,
test flag or public test/control route is introduced.

The root controller provisions fresh real Auth/User/Wallet/Payment/Ledger
processes and their PostgreSQL databases, plus the real assistant policy database.
Use the existing production operator migration/stage/lexical-activation commands
for the demonstration corpus. Configure the test host with
`ASSISTANT_FIXTURE_MODE=synthetic-provider-only`, a read-only
`ASSISTANT_DATABASE_URL`, distinct direction keys, both gRPC opt-ins, its TLS
stores and the fixed origin gateway's `GATEWAY_GRPC_TARGET`. It refuses any
`INTERNAL_AUTH_KEY` and any non-synthetic `OPENAI_API_KEY`; omit that key or use
`synthetic-assistant-process-only`. Health is the only HTTP surface, so positive
message results require Java-to-C# Respond RPC. The root controller owns isolated
Docker/process/network operations, exact source/image receipts and cleanup.

After a root-created disposable marker binds the gateway origin and project,
`process-acceptance/check.py` compares two fresh owners' assistant facts with
actual owner-scoped zero-fils ledger reads, checks empty history and policy
citations/provenance, and checks spoofing, malformed requests and logged-out
sessions. It performs no SQL, funding or transfers. It imports only the existing
black-box client/safety helpers and reports synthetic model text honestly.
Four positive turns establish transport/business interoperability, not model
quality, provider authority or financial mutation correctness. Root-managed
outage/revocation-during-turn cases require separate controller evidence.

Build/run acceptance only under a separately granted lease. Record actual
commands/results against the integrated source/image receipts; the existence
of this fixture does not prove it has been executed. Managed-provider authority
remains a separate SSO acceptance responsibility.
