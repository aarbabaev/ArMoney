#!/usr/bin/env bash
# Requires the serialized build lease. Does not build an image, start Keycloak or modify a realm.
set -euo pipefail
export LC_ALL=C

module_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_dir="$(cd -- "$module_dir/../.." && pwd)"
output="${1:-$module_dir/build/package}"
if [[ "$#" -gt 1 || -e "$output" ]]; then
  printf '%s\n' 'Use one new, absent package output directory.' >&2
  exit 1
fi
case "$output" in /*) ;; *) output="$PWD/$output" ;; esac

# Wrapper checksum and standalone dependency pin are part of the packaging contract.
grep -Fqx 'distributionUrl=https\://services.gradle.org/distributions/gradle-8.14.3-bin.zip' "$repo_dir/gradle/wrapper/gradle-wrapper.properties"
grep -Fqx 'distributionSha256Sum=bd71102213493060956ec229d946beee57158dbd89d0e62b91bca0fa2c5f3531' "$repo_dir/gradle/wrapper/gradle-wrapper.properties"
grep -Fqx "def keycloakVersion = '26.7.4'" "$module_dir/build.gradle"
javac -version 2>&1 | grep -E '^javac 21\.' >/dev/null

# BUILD-only selection. The Dockerfile FROM digest supplies builder custody;
# the fixed executable path and version check do not independently attest an image.
gradle_command=(bash "$repo_dir/gradlew")
gradle_execution=wrapper
gradle_tool=repository-gradlew
case "${ARMONEY_PROVIDER_USE_INSTALLED_GRADLE-false}" in
  false) ;;
  true)
    test "${GRADLE_HOME:-}" = /opt/gradle
    test -x /opt/gradle/bin/gradle
    /opt/gradle/bin/gradle --version --no-daemon | grep -Fx 'Gradle 8.14.3' >/dev/null
    gradle_command=(/opt/gradle/bin/gradle)
    gradle_execution=installed-pinned-builder
    gradle_tool=/opt/gradle/bin/gradle
    ;;
  *) printf '%s\n' 'Invalid build-only Gradle selector.' >&2; exit 1 ;;
esac

# Do not alter the leased build file. Apply deterministic archive settings through a generated init script.
mkdir -p "$module_dir/build"
init_script="$(mktemp "$module_dir/build/package-init.XXXXXX.gradle")"
trap 'rm -f -- "$init_script"' EXIT
cat > "$init_script" <<'GRADLE'
allprojects {
    tasks.withType(org.gradle.api.tasks.bundling.AbstractArchiveTask).configureEach {
        preserveFileTimestamps = false
        reproducibleFileOrder = true
    }
    tasks.withType(JavaCompile).configureEach { options.encoding = 'UTF-8' }
    tasks.register('packageDependencyProvenance') {
        dependsOn configurations.compileClasspath, configurations.runtimeClasspath, configurations.testRuntimeClasspath
        doLast {
            def lines = new TreeSet<String>()
            ['compileClasspath', 'runtimeClasspath', 'testRuntimeClasspath'].each { name ->
                configurations.getByName(name).resolvedConfiguration.resolvedArtifacts.each { artifact ->
                    if (!artifact.file.exists()) {
                        if (artifact.type != 'java-classes-directory' || !artifact.file.path.replace('\\', '/').endsWith('/classes/groovy/main'))
                            throw new GradleException('Missing dependency artifact')
                        lines.add("NO-SOURCE  ${artifact.moduleVersion.id}:@java-classes-directory/groovy/main")
                        return
                    }
                    def inputs = artifact.file.isDirectory()
                        ? fileTree(artifact.file).files.sort { a, b -> a.path <=> b.path }
                        : [artifact.file]
                    inputs.each { input ->
                        def digest = java.security.MessageDigest.getInstance('SHA-256')
                        input.withInputStream { stream ->
                            byte[] buffer = new byte[16384]
                            int count
                            while ((count = stream.read(buffer)) != -1) digest.update(buffer, 0, count)
                        }
                        def suffix = artifact.file.isDirectory()
                            ? '/' + artifact.file.toPath().relativize(input.toPath()).toString().replace('\\', '/') : ''
                        lines.add("${digest.digest().encodeHex()}  ${artifact.moduleVersion.id}:${artifact.classifier ?: ''}@${artifact.extension}${suffix}")
                    }
                }
            }
            layout.buildDirectory.file('package-dependencies.sha256').get().asFile.setText(lines.join('\n') + '\n', 'UTF-8')
        }
    }
}
GRADLE
"${gradle_command[@]}" --project-dir "$module_dir" --no-daemon --max-workers=1 --init-script "$init_script" check shadowJar packageDependencyProvenance

artifact="$module_dir/build/libs/armoney-keycloak-provider-0.1.0-isolated.jar"
test -s "$artifact"

# Exact nine-SPI production allowlist: notice grant guard is not a historical proof factory.
# Fixture providers, direct historical proof factories and token mappers remain forbidden.
services="$module_dir/src/main/resources/META-INF/services"
test "$(find "$services" -type f | wc -l | tr -d ' ')" = 9
printf '%s\n' com.arman.bank.sso.EmailVerificationFactory com.arman.bank.sso.PhoneVerificationFactory com.arman.bank.sso.MigrationEmailVerificationFactory | cmp - "$services/org.keycloak.authentication.RequiredActionFactory"
printf '%s\n' com.arman.bank.sso.StrictMailtrapEmailSenderFactory | cmp - "$services/org.keycloak.email.EmailSenderProviderFactory"
printf '%s\n' com.arman.bank.sso.PasswordProofFactory | cmp - "$services/org.keycloak.authentication.AuthenticatorFactory"
printf '%s\n' com.arman.bank.sso.StatusResourceFactory | cmp - "$services/org.keycloak.services.resource.RealmResourceProviderFactory"
printf '%s\n' com.arman.bank.sso.CodeIntentLoginProtocolFactory | cmp - "$services/org.keycloak.protocol.LoginProtocolFactory"
printf '%s\n' com.arman.bank.sso.CodeIntentTokenPolicyFactory | cmp - "$services/org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProviderFactory"
printf '%s\n' com.arman.bank.sso.CodeIntentIntrospectionFactory | cmp - "$services/org.keycloak.protocol.oidc.TokenIntrospectionProviderFactory"
printf '%s\n' com.arman.bank.sso.CodeIntentRegistrationFactory | cmp - "$services/org.keycloak.authentication.FormActionFactory"
printf '%s\n' com.arman.bank.sso.HistoricalNoticeGrantFactory | cmp - "$services/org.keycloak.protocol.oidc.grants.OAuth2GrantTypeFactory"

audit_dir="$(mktemp -d "$module_dir/build/package-audit.XXXXXX")"
(cd -- "$audit_dir" && jar --extract --file "$artifact" META-INF/services)
# Additional service descriptors must be relocated gRPC transport descriptors only.
find "$audit_dir/META-INF/services" -type f | while IFS= read -r descriptor; do
  name="${descriptor##*/}"
  if [[ ! -f "$services/$name" && "$name" != com.arman.bank.sso.privategrpc.io.grpc.* ]]; then
    printf '%s\n' 'Unexpected packaged service descriptor.' >&2; exit 1
  fi
done
for descriptor in "$services"/*; do
  cmp "$descriptor" "$audit_dir/META-INF/services/${descriptor##*/}"
done
jar --list --file "$artifact" > "$audit_dir/classes.txt"
if grep -E '\.class$' "$audit_dir/classes.txt" | grep -Ev '^(com/arman/bank/sso/|com/arman/bank/rpc/sso/|com/arman/bank/rpc/auth/)'; then
  printf '%s\n' 'Non-isolated transport or host classes rejected.' >&2; exit 1
fi
for name in CodeIntentLoginProtocol CodeIntentLoginProtocolFactory CodeIntentTokenPolicy CodeIntentTokenPolicyFactory \
  CodeIntentIntrospection CodeIntentIntrospectionFactory CodeIntentRegistrationAction CodeIntentRegistrationFactory \
  CodeIntentRegistrationGuard CodeIntentRegistrationContinuation CodeIntentProviderConfiguration \
  HistoricalNoticeCandidate HistoricalNoticeClient HistoricalNoticeConfiguration HistoricalNoticeContactRpc \
  HistoricalNoticeCrypto HistoricalNoticeFlow HistoricalNoticeGrant HistoricalNoticeGrantFactory \
  'HistoricalNoticeConfiguration$Source' 'HistoricalNoticeCrypto$Binding' 'HistoricalNoticeCrypto$Snapshot' \
  'HistoricalNoticeCrypto$Unavailable' 'HistoricalNoticeFlow$Completion' 'HistoricalNoticeGrant$Expected' 'HistoricalNoticeGrant$1' \
  MigrationEmailVerificationFactory MigrationReadinessObservation StrictMailtrapEmailSenderFactory \
  StrictMailtrapEmailSender StrictMailtrapSmtpTransport smtp/QuietSmtpTransport \
  'smtp/QuietSmtpTransport$DataWriteObserver' 'smtp/QuietSmtpTransport$1'; do
  grep -Fqx "com/arman/bank/sso/$name.class" "$audit_dir/classes.txt"
done
if grep -Eq '^com/arman/bank/sso/[^/]*(Fixture|Observer|Visibility)[^/]*\.class$|^com/arman/bank/sso/Proof[^/]*Factory\.class$' "$audit_dir/classes.txt"; then
  printf '%s\n' 'Non-production provider class inventory rejected.' >&2
  exit 1
fi

mkdir -p -- "$(dirname -- "$output")"
mkdir -- "$output"
mkdir -p "$output/providers" "$output/themes/armoney/login" "$output/themes/armoney/email" "$output/provenance"
cp "$artifact" "$output/providers/armoney-keycloak-provider.jar"
cp "$module_dir/build/package-dependencies.sha256" "$output/provenance/dependency-files.sha256"
cp -R "$repo_dir/sso-service/themes/armoney/login/." "$output/themes/armoney/login/"
cp -R "$repo_dir/sso-service/themes/armoney/email/." "$output/themes/armoney/email/"

# Hash precisely the allowlisted build inputs; no .git, credentials, realm exports or sibling service files.
(
  cd -- "$repo_dir"
  find gradlew gradle/wrapper settings.gradle build.gradle platform-runtime/build.gradle platform-runtime/src/main sso-service/Dockerfile \
    sso-service/provider/build.gradle sso-service/provider/settings.gradle \
    sso-service/provider/package-provider.sh sso-service/provider/src \
    sso-service/themes/armoney/login sso-service/themes/armoney/email -type f -print0 |
    sort -z | xargs -0 sha256sum
  find rpc-contracts -type d -name build -prune -o -type d -name .gradle -prune -o -type f -print0 | sort -z | xargs -0 sha256sum
) > "$output/provenance/source-files.sha256"
(
  cd -- "$output"
  find providers themes -type f -print0 | sort -z | xargs -0 sha256sum
) > "$output/provenance/package-files.sha256"
(
  cd -- "$output/provenance"
  printf '%s\n' \
    'format=armoney-keycloak-package-v1' \
    'coordinate=com.arman.bank:armoney-keycloak-provider:0.1.0' \
    'keycloak=26.7.4' \
    'gradle=8.14.3' \
    "gradle_execution=$gradle_execution" \
    "gradle_tool=$gradle_tool" \
    'gradle_distribution_sha256=bd71102213493060956ec229d946beee57158dbd89d0e62b91bca0fa2c5f3531' \
    'gradle_distribution_sha256_scope=wrapper-properties-pin; installed mode uses the pinned builder tool and version assertion, not a downloaded zip' \
    'builder=gradle:8.14.3-jdk21@sha256:21bd311ed01360c189b8870c6b6e988199ff10f72d445d02fb39d3cff9da91d7' \
    'base=quay.io/keycloak/keycloak:26.7.4@sha256:82a77884f3af238beab1e7afd63b5f530e1b5c0590bd7aa60b40a40463e29b2c' \
    'historical_proof_factories_registered=false' \
    'code_intent_production_factories_registered=true; runtime_enabled=false unless explicit validated configuration' \
    'fixture_providers_packaged=false' \
    'realm_configuration_applied=false' \
    'source_revision=unrecorded; source-files.sha256 identifies actual input bytes' \
    'validation=standalone-provider check shadowJar packageDependencyProvenance; not runtime acceptance'
  sha256sum source-files.sha256 package-files.sha256 dependency-files.sha256
) > "$output/provenance/manifest.txt"
printf '%s\n' "Provider package created: $output" 'Inspect provenance/manifest.txt and retain test reports before integration.'
