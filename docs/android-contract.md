# Android implementation contract

The assistant feature slice adds an authenticated Assistant tab using
`POST /v1/assistant/messages` through gateway; see
[assistant contract](ai-assistant-contract.md). It shows plain-text replies,
document/version/section/excerpt citations and separate bank facts/provenance.
Policies are clearly labeled demonstration rules. Request/response bounds,
exact integer fils and Asia/Dubai display apply. Turns are volatile, cleared on
session/owner/origin change; late asynchronous results are rejected. No provider
key, server conversation persistence or automatic message retry is introduced.
Feature JVM/lint/APK evidence and physical-device acceptance are distinct; an APK
build does not establish deployed assistant or model quality. Issue #43 / PR #46
track integration and deployment.

Native Kotlin/Jetpack Compose in a separate android/ Gradle build. Functional
scope matches the iOS slice: browser SSO, wallets/open/balances, exact phone
recipient confirmation, P2P/history/details, in-app notifications/read, profile
name/immutable registration phone/verification status and account/sign-out. See p2p-contract.md and the
gateway OpenAPI. No new external provider or backend financial behavior.

Android 8/API26 minimum; compile/target36. AGP8.13.2, Kotlin2.2.21, Compose compiler
plugin matching Kotlin; use existing Gradle8.14.3 wrapper via root -p android.
Origin comes from a local ignored property, defaults to an invalid HTTPS placeholder.
Android Studio opens android/. Build outputs/local.properties/signing material are ignored.

SSO client armoney-android is public, authorization code only with S256 PKCE;
redirect exactly com.armoney.android:/oauth/callback and logout URI
com.armoney.android:/oauth/logout. Audience armoney-api (and armoney-auth for
introspection). Existing issuer, token exchange /v1/auth/sso, opaque bank session,
issuer+subject identity mapping and local logout semantics remain unchanged.
Auth accepts only armoney-ios or armoney-android, with matching azp when present.
Browser uses the same LAN HTTPS origin as the gateway; no localhost on a phone.

Use AppAuth Android for browser flow, strict state/redirect handling and PKCE.
Each authorization request asks for `prompt=login` and `max_age=0`. These are
fresh-interaction requests, not proof of verification or banking eligibility;
the provider and Auth must independently enforce those requirements. This
source change does not establish native or deployed provider acceptance.
Never persist provider refresh tokens or embed a client secret. Pending authorization
must survive activity recreation without accepting an unsolicited/replayed callback.
Bank session and pending immutable payment command use Keystore AES-GCM encryption
in app-private no-backup storage. An attempt marker is durable BEFORE a POST. Known
pre-acceptance refusal is discardable only without a prior uncertain attempt. Store
by origin+verified identity; logout preserves uncertain payment intent. Fail closed
on unreadable storage. Async responses from an old session must not update a new one.

HTTPS certificate validation stays enabled. Debug-only network security config
may trust a user-installed local CA; release uses system roots and no cleartext.
No generic trust-all manager, hostname bypass, WebView login or analytics/push SDK.

Acceptance: assemble debug APK, lint, JVM tests for exact Long money/phone/identity/
payment recovery, HTTP contracts and OAuth checks. Emulator tests for actual Keystore
persistence/owner isolation and native screens remain available only on explicit
owner request; routine CI does not run them or claim this coverage. Disposable Keycloak browser
tests exercise both OIDC clients, retaining their SSO contracts while native iOS
development and CI are paused by owner instruction (see ADR 0016). Physical-device
and LAN certificate/browser validation are separate evidence.

On 2026-10-31 the owner explicitly authorized API36 emulator validation for #27.
This paragraph records historical evidence, not validation of a later delivery
revision. The standalone increment from main `201fdef` requires its own source,
APK and test receipts; it carries no separate backend integration changes.
The configured debug APK was installed while preserving existing app data. The
design fixture renders the actual composables with separate temporary storage
and a visible synthetic-data banner: 57 screenshots cover light/dark themes and
1.5x dark text, all tabs, review/cancel, pending, empty, loading and error states.
It submits no payment or other network command and does not load the existing
user session. Four emulator tests, 31 JVM tests, assembly and lint passed (zero
lint errors). Large-text navigation uses one-line ellipsis while retaining full
semantic labels and at least 48dp targets. These are UI fixture and installation
results; live Android authentication/TLS, system-bar contrast, TalkBack and
physical-device acceptance are not established by this matrix. Exact source/APK
hashes and independent visual assessment belong in the delivery PR evidence.

Fresh standalone validation on 2026-11-30 used a newly created disposable API36
emulator without existing account data. Android `check`, lint and APK assemblies
passed, with 31 debug and 31 release JVM tests, zero lint errors, 14 warnings and
one hint. Four targeted visual/phone tests passed in 38.428 seconds and produced
57 new synthetic screenshots with the final profile wording. An initial
keyboard-dependent fixture failure was retained and fixed by closing the IME
and scrolling before local review; no financial assertion was removed. The
delivery PR records the configured APK, signing certificate and source hashes.
This is branch-source evidence; final merged-source custody and post-merge
installation remain separate gates.

The same fresh branch APK launched normally and opened the configured HTTPS
browser sign-in page on that emulator using the independently identified local
public CA installed through Android's standard UI. Authorization-entry checks
confirmed the native client/callback, code response and S256 PKCE without
retaining the authorization URL or parameter values. No credentials, completed
login, callback exchange, bank session or financial request were tested.

Currency policy: AED only for new wallets and transfers, with amounts in integer
fils (100 fils = 1 AED). There is no currency selector or FX. Existing encrypted
uncertain commands retain their original currency, key and payload; the client
never relabels or discards them to satisfy the new policy. See ADR 0011.


History and inbox use the gateway `/v1/payments/page` and `/v1/notifications/page`
contracts. Load-more preserves existing items and the continuation cursor on
failure. Explicit refresh restarts traversal, and responses from an earlier
session or superseded request must not alter current pages. Notification read
updates preserve loaded history. Invalid cursors offer a first-page refresh;
newer entries appear on refresh. Native iOS retains its legacy bounded endpoints
while development remains paused. See the pagination section in p2p-contract.md.

