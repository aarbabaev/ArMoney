"""Offline build-tool selection checks. No Gradle tasks, Docker or network runs."""
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest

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

if __name__=='__main__':unittest.main()
