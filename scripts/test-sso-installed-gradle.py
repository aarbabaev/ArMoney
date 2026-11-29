"""Offline build-tool and archive-guard checks. No Gradle, Docker or network runs.

Synthetic ZIP entries exercise packaging guards only; they are not provider-runtime proof.
"""
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest
import zipfile

ROOT=Path(__file__).resolve().parents[1]
PACKAGE=ROOT/'sso-service/provider/package-provider.sh'
PIN='gradle:8.14.3-jdk21@sha256:21bd311ed01360c189b8870c6b6e988199ff10f72d445d02fb39d3cff9da91d7'
BASH=str(Path(os.environ.get('ProgramFiles','C:/Program Files'))/'Git/bin/bash.exe') if os.name=='nt' else shutil.which('bash')

@unittest.skipUnless(BASH and Path(BASH).exists(),'Bash required')
class BuildGradle(unittest.TestCase):
    def select(self,mode=None,version='8.14.3',home='/opt/gradle',missing=False):
        source=PACKAGE.read_text()
        snippet=source[source.index('gradle_command='):source.index('# Do not alter the leased build file.')]
        with tempfile.TemporaryDirectory() as temp:
            tool=Path(temp)/'gradle'
            if not missing:
                tool.write_text("#!/bin/sh\nprintf '%s\\n' 'Gradle "+version+"'\n");tool.chmod(0o755)
            # Only the test executable is substituted; production path is literal.
            snippet=snippet.replace('/opt/gradle/bin/gradle',shlex.quote(tool.as_posix()))
            script='set -euo pipefail\nrepo_dir=/synthetic-repository\n'+snippet+"\nprintf '%s:%s:%s\\n' \"$gradle_execution\" \"$gradle_tool\" \"${gradle_command[*]}\"\n"
            env={k:v for k,v in os.environ.items() if k not in ('ARMONEY_PROVIDER_USE_INSTALLED_GRADLE','GRADLE_HOME')}
            env['GRADLE_HOME']=home
            if mode is not None:env['ARMONEY_PROVIDER_USE_INSTALLED_GRADLE']=mode
            return subprocess.run([BASH,'-c',script],env=env,capture_output=True,text=True,timeout=10)

    def test_default_and_explicit_false_keep_repository_wrapper(self):
        for mode in (None,'false'):
            result=self.select(mode)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(result.stdout.strip(),'wrapper:repository-gradlew:bash /synthetic-repository/gradlew')

    def test_explicit_true_accepts_only_pinned_version_fixed_home_and_executable(self):
        result=self.select('true');self.assertEqual(result.returncode,0,result.stderr)
        self.assertTrue(result.stdout.startswith('installed-pinned-builder:'))
        for kwargs in ({'version':'8.14.2'},{'home':'/untrusted'},{'missing':True}):
            with self.subTest(kwargs=kwargs):self.assertNotEqual(self.select('true',**kwargs).returncode,0)

    def test_selector_is_closed_boolean_not_path_or_truthy_string(self):
        for value in ('TRUE','1','yes','/some/gradle',''):
            with self.subTest(value=value):self.assertNotEqual(self.select(value).returncode,0)

    def test_all_pinned_builder_stages_opt_in_without_final_runtime_flag(self):
        files=[ROOT/'sso-service/Dockerfile',*[ROOT/'sso-service/provider/acceptance-fixture'/name for name in ('Dockerfile','Dockerfile.visibility','Dockerfile.code-intent')]]
        for file in files:
            source=file.read_text();next_stage=source.index('\nFROM ',source.index('FROM ')+1);first,remaining=source[:next_stage],source[next_stage:]
            self.assertIn('FROM '+PIN+' AS ',first)
            self.assertIn('ENV ARMONEY_PROVIDER_USE_INSTALLED_GRADLE=true',first)
            self.assertNotIn('ARMONEY_PROVIDER_USE_INSTALLED_GRADLE',remaining)
            self.assertIn('bash sso-service/provider/package-provider.sh /provider-package',first)
            if file.name!='Dockerfile' or file.parent.name=='acceptance-fixture':
                self.assertIn("/opt/gradle/bin/gradle --version --no-daemon | grep -Fx 'Gradle 8.14.3'",first)
                self.assertIn('/opt/gradle/bin/gradle -p sso-service/provider/acceptance-fixture check ',first)
                self.assertNotIn('bash gradlew -p',first)

    def test_all_checks_checksum_and_provenance_remain_explicit(self):
        source=PACKAGE.read_text()
        self.assertIn('distributionSha256Sum=bd71102213493060956ec229d946beee57158dbd89d0e62b91bca0fa2c5f3531',source)
        self.assertIn('"${gradle_command[@]}" --project-dir "$module_dir" --no-daemon --max-workers=1 --init-script "$init_script" check shadowJar packageDependencyProvenance',source)
        self.assertIn('"gradle_execution=$gradle_execution"',source)
        self.assertIn('wrapper-properties-pin; installed mode uses the pinned builder tool',source)
        self.assertNotIn('--exclude-task',source)


SERVICES = {
    'org.keycloak.authentication.RequiredActionFactory': ['EmailVerificationFactory', 'PhoneVerificationFactory', 'MigrationEmailVerificationFactory'],
    'org.keycloak.email.EmailSenderProviderFactory': ['StrictMailtrapEmailSenderFactory'],
    'org.keycloak.authentication.AuthenticatorFactory': ['PasswordProofFactory'],
    'org.keycloak.services.resource.RealmResourceProviderFactory': ['StatusResourceFactory'],
    'org.keycloak.protocol.LoginProtocolFactory': ['CodeIntentLoginProtocolFactory'],
    'org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProviderFactory': ['CodeIntentTokenPolicyFactory'],
    'org.keycloak.protocol.oidc.TokenIntrospectionProviderFactory': ['CodeIntentIntrospectionFactory'],
    'org.keycloak.authentication.FormActionFactory': ['CodeIntentRegistrationFactory'],
    'org.keycloak.protocol.oidc.grants.OAuth2GrantTypeFactory': ['HistoricalNoticeGrantFactory'],
}
DESCRIPTORS = {name: ''.join('com.arman.bank.sso.'+factory+'\n' for factory in factories) for name,factories in SERVICES.items()}
GRANT = 'org.keycloak.protocol.oidc.grants.OAuth2GrantTypeFactory'
HISTORICAL_CLASSES = (
    'HistoricalNoticeCandidate', 'HistoricalNoticeClient', 'HistoricalNoticeConfiguration', 'HistoricalNoticeContactRpc',
    'HistoricalNoticeCrypto', 'HistoricalNoticeFlow', 'HistoricalNoticeGrant', 'HistoricalNoticeGrantFactory',
    'HistoricalNoticeConfiguration$Source', 'HistoricalNoticeCrypto$Binding', 'HistoricalNoticeCrypto$Snapshot',
    'HistoricalNoticeCrypto$Unavailable', 'HistoricalNoticeFlow$Completion', 'HistoricalNoticeGrant$Expected', 'HistoricalNoticeGrant$1',
)
OLD_CLASSES = (
    'CodeIntentLoginProtocol', 'CodeIntentLoginProtocolFactory', 'CodeIntentTokenPolicy', 'CodeIntentTokenPolicyFactory',
    'CodeIntentIntrospection', 'CodeIntentIntrospectionFactory', 'CodeIntentRegistrationAction', 'CodeIntentRegistrationFactory',
    'CodeIntentRegistrationGuard', 'CodeIntentRegistrationContinuation', 'CodeIntentProviderConfiguration',
    'MigrationEmailVerificationFactory', 'MigrationReadinessObservation', 'StrictMailtrapEmailSenderFactory',
    'StrictMailtrapEmailSender', 'StrictMailtrapSmtpTransport', 'smtp/QuietSmtpTransport',
    'smtp/QuietSmtpTransport$DataWriteObserver', 'smtp/QuietSmtpTransport$1',
)
JAR = str(Path(os.environ['JAVA_HOME'])/'bin'/('jar.exe' if os.name=='nt' else 'jar')) if os.environ.get('JAVA_HOME') else shutil.which('jar')


@unittest.skipUnless(BASH and Path(BASH).exists() and JAR and Path(JAR).exists(), 'Bash and JDK jar required')
class PackageInventory(unittest.TestCase):
    def audit(self, source=None, packaged=None, missing_class=None, extra_class=None):
        source=dict(DESCRIPTORS if source is None else source)
        packaged=dict(DESCRIPTORS if packaged is None else packaged)
        text=PACKAGE.read_text()
        snippet=text[text.index('# Exact nine-SPI production allowlist:'):text.index('\nmkdir -p -- "$(dirname -- "$output")"')]
        self.assertNotIn('${gradle_command[@]}', snippet)
        with tempfile.TemporaryDirectory(prefix='armoney-package-audit-') as temp:
            module=Path(temp)/'module'; services=module/'src/main/resources/META-INF/services'
            services.mkdir(parents=True); (module/'build').mkdir()
            for name,body in source.items(): (services/name).write_bytes(body.encode())
            artifact=Path(temp)/'synthetic.jar'
            with zipfile.ZipFile(artifact,'w') as archive:
                for name,body in packaged.items(): archive.writestr('META-INF/services/'+name,body)
                # The four relocated descriptors remain permitted; no transport is loaded.
                prefix='com.arman.bank.sso.privategrpc.io.grpc.'
                for name in ('NameResolverProvider','LoadBalancerProvider','ManagedChannelProvider','ServerProvider'):
                    archive.writestr('META-INF/services/'+prefix+name, prefix+'SyntheticTransportProvider\n')
                classes=set(OLD_CLASSES+HISTORICAL_CLASSES)
                if missing_class: classes.remove(missing_class)
                if extra_class: classes.add(extra_class)
                for name in classes: archive.writestr('com/arman/bank/sso/'+name+'.class',b'')
            script='set -euo pipefail\nexport LC_ALL=C\nmodule_dir='+shlex.quote(module.as_posix())+'\nartifact='+shlex.quote(artifact.as_posix())+'\n'
            script+='jar() { '+shlex.quote(Path(JAR).as_posix())+' "$@"; }\n'+snippet
            return subprocess.run([BASH,'-c',script],capture_output=True,text=True,timeout=15)

    def test_exact_nine_source_and_archive_descriptors_are_accepted(self):
        result=self.audit(); self.assertEqual(result.returncode,0,result.stderr)

    def test_missing_wrong_or_duplicate_notice_grant_registration_is_rejected(self):
        for body in (None,'com.arman.bank.sso.HistoricalNoticeAuthorizationCodeGrantFactory\n',DESCRIPTORS[GRANT]*2):
            source=dict(DESCRIPTORS)
            if body is None: del source[GRANT]
            else: source[GRANT]=body
            with self.subTest(body=body): self.assertNotEqual(self.audit(source=source).returncode,0)

    def test_unknown_tenth_source_and_archive_spi_are_rejected(self):
        source=dict(DESCRIPTORS); source['org.keycloak.unknown.TenthFactory']='com.arman.bank.sso.UnknownFactory\n'
        self.assertNotEqual(self.audit(source=source).returncode,0)
        packaged=dict(DESCRIPTORS); packaged['org.keycloak.unknown.TenthFactory']='com.arman.bank.sso.UnknownFactory\n'
        self.assertNotEqual(self.audit(packaged=packaged).returncode,0)

    def test_archive_must_match_exact_notice_grant_descriptor(self):
        for body in (None,'com.arman.bank.sso.CodeIntentLoginProtocolFactory\n',DESCRIPTORS[GRANT]*2):
            packaged=dict(DESCRIPTORS)
            if body is None: del packaged[GRANT]
            else: packaged[GRANT]=body
            with self.subTest(body=body): self.assertNotEqual(self.audit(packaged=packaged).returncode,0)

    def test_every_new_historical_production_class_is_required(self):
        for name in HISTORICAL_CLASSES:
            with self.subTest(name=name): self.assertNotEqual(self.audit(missing_class=name).returncode,0)

    def test_fixture_and_direct_historical_proof_factories_remain_forbidden(self):
        for name in ('SyntheticFixture','VisibilityProbe','ObserverProbe','ProofFactory','ProofHistoricalFactory'):
            with self.subTest(name=name): self.assertNotEqual(self.audit(extra_class=name).returncode,0)

    def test_unrelocated_transport_descriptor_is_rejected(self):
        packaged=dict(DESCRIPTORS); packaged['io.grpc.NameResolverProvider']='io.grpc.internal.DnsNameResolverProvider\n'
        self.assertNotEqual(self.audit(packaged=packaged).returncode,0)

if __name__=='__main__':unittest.main()
