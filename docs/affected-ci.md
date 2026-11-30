# Affected CI checks

The existing Linux build job runs the complete private-RPC and replica-proof
Python suites after toolchain/daemon isolation and before Gradle. This includes
POSIX-only guards and actual Compose configuration rendering. Configuration-only
checks still require a working Docker CLI and Compose plugin; a disabled desktop
integration shim is not a Linux Compose environment. The step has a five-minute
bound and does not replace Gradle, database or runtime acceptance.

The impact job has a ten-minute total watchdog for ephemeral-runner setup and
selection checks. It runs the same mandatory checks; a failed, cancelled or
expired impact result still blocks every dependent component guard. This bound
does not extend test deadlines or the backend job budget.

Pull requests select checks from the complete merge-base-to-head Git diff. The
selector verifies the checked-out head and handles deletions and both sides of
renames. Missing history or unknown paths select the full suite; invalid head
provenance stops selection rather than producing green checks.

| Changed files | Selected work |
| --- | --- |
| Documentation only | Selector regression tests and explicit component no-op summaries |
| Android | Android unit tests, lint and APK |
| Web tests | Web build, unit and browser fixtures (when the web job is present) |
| Web runtime | Web checks and real browser/SSO acceptance |
| Java service tests | That module's `check`, including PostgreSQL integration tests |
| Java service runtime or migration | That module's `check` and linked cross-service acceptance |
| Shared Java runtime | All dependent Java module checks and related acceptance |
| Public API contracts | Service/dependent checks plus consuming clients |
| Kafka infrastructure | Kafka guards and isolated cluster acceptance |
| Dispatcher/dashboard | Queue, process and dashboard checks |
| Assistant tests | Assistant checks |
| Assistant runtime | Assistant checks and real gateway/provider-outage acceptance |
| CI, shared build tooling, unknown paths | Full suite |
| Known module-local build files | Affected module checks and dependency-linked acceptance |

Service code has no direct cross-service Java dependency. The shared
`platform-runtime` is a dependency of the service modules. Acceptance links are
explicit in `scripts/ci-impact.py`; update them when contracts or ownership change.

Auth registration-readiness process acceptance launches the real User distribution
to obtain persisted projection acknowledgements and the local SMS sandbox to verify
actual delivery. Auth's integration task therefore depends on
`:user-service:installDist` and `:sms-sandbox:installDist` without adding their
classes to Auth's classpath. Production, build, resource and migration changes in
either consumed module also select the Auth check; test-only changes remain scoped
to their own module. These test-consumer edges add no unrelated client suites or
production Java dependency.

The existing required job names remain stable. An unaffected job checks out the
revision and records that no component build/tests were executed; it does not
report that omitted tests passed. These lightweight jobs still incur local runner
startup overhead. No branch protections are changed. A failed selector prevents
all dependent checks from succeeding.

There is no automatic duplicate CI run on `push` to main after a reviewed merge.
Use **Actions > CI > Run workflow** for a full release check. This does not replace
local deployment/readiness acceptance or authorize deployment. Direct main pushes
remain prohibited by repository delivery policy.

Scoped Java checks use a fixed module allowlist and `:module:check`, retaining
unit, architecture and real PostgreSQL tests. `clean` is no longer forced. When
cross-service acceptance needs a runnable bank, distribution/container builds for
otherwise unchanged services are still fixture prerequisites; their unrelated
unit/integration suites are not rerun. This is dependency work, not a claim of
zero compilation outside the changed directory. Fresh disposable runners do not
provide a persistent Gradle/Docker cache across jobs.

Selector/Gradle safety tests run on every PR. Full mode is also required when the
selector or workflow changes, so this optimization validates its own deployment
with the existing complete suite. iOS remains paused; emulator execution is never
part of these jobs.

When SSO checks are selected, the existing backend job also runs the isolated
registration-fixture module's unfiltered `check jar` and its JAR-profile guard,
plus offline realm-provisioning, private-configuration and native-controller unit
tests. The browser is not launched by those unit tests. This adds no parallel job
and does not establish native acceptance. Local backend artifacts retain JUnit
XML as well as HTML test reports, including the standalone fixture module.

The backend job has a bounded 180-minute aggregate budget for cold full-suite
execution followed by linked Compose acceptance. An observed cold PostgreSQL
suite alone took 79 minutes and 25 seconds; the previous 90-minute aggregate
budget cancelled the job during SMS acceptance. Individual test and acceptance
deadlines, selected checks and failure conditions are unchanged. An incomplete
or cancelled job does not satisfy required CI.
