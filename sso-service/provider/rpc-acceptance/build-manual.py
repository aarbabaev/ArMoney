"""Manual trusted inner-DinD build and acceptance pipeline; never an Actions result."""
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


R = module('sso_runtime_guard', 'run-acceptance.py')
M = module('sso_manual_guard', 'manual-custody.py')
MAINS = {'AUTH': 'auth-service', 'USER': 'user-service', 'GATEWAY': 'app-gateway', 'SMS': 'sms-sandbox'}
FAMILIES = ('Main', 'Controller', 'Delivery', 'Evidence', 'Policy', 'Transport', 'Migration', 'Historical')
phase = 'admission'
role = 'NONE'
operation = 'admission'
report = None
result = {'execution_kind': 'manual-owned-dind', 'github_ci_green': False, 'status': 'pending', 'cleanup_verified': False}


def checkpoint(next_phase, next_role, next_operation):
    global phase, role, operation
    phase, role, operation = next_phase, next_role, next_operation
    result.update(phase=phase, role=role, operation=operation)
    if report is not None:
        report.write_text(json.dumps(result, separators=(',', ':')))
        report.chmod(0o600)


def failed(error):
    # Never serialize exception messages, subprocess arguments, output or environment.
    metadata = error.metadata if isinstance(error, R.CommandFailure) else {}
    safe = {key: metadata[key] for key in ('exit_code', 'timeout', 'output_overflow', 'incomplete_stream', 'build_failure_category', 'build_failure_stage', 'child_receipts','validated_success_receipts') if key in metadata}
    safe['exception_class'] = type(error).__name__ if type(error).__module__ in ('builtins', R.__name__) else 'OtherException'
    result.update(status='not_verified',cleanup_verified=False,baseline_verified=False,packaged_verified=False,historical_verified=False,whole_issue_complete=False,phase=phase, role=role, operation=operation, failure=safe)
    if report is not None:
        report.write_text(json.dumps(result, separators=(',', ':')))
        report.chmod(0o600)
    return result


def need(value):
    R.require(value)


def controller_fixture_classes(source):
    families=('Main','Controller','Delivery','Evidence','Policy','Transport','Migration','Historical')
    pattern=r'ProductionProviderAcceptance(Main|Controller|Delivery|Evidence|Policy|Transport|Migration|Historical)(\$[^/]+)?\.class'
    paths=sorted(source.glob('ProductionProviderAcceptance*.class'))
    for family in families:need((source/('ProductionProviderAcceptance'+family+'.class')).is_file())
    for path in paths:
        need(re.fullmatch(pattern,path.name) is not None and path.is_file() and not path.is_symlink() and path.stat().st_nlink==1)
    return paths


def copy_tree(source, destination):
    need(source.is_dir() and not source.is_symlink())
    for path in source.rglob('*'):
        details = path.lstat()
        need(not path.is_symlink() and (stat.S_ISDIR(details.st_mode) or stat.S_ISREG(details.st_mode)))
        if path.is_file():
            need(details.st_nlink == 1)
    shutil.copytree(source, destination)


def inspect(command, reference, revision=None, archive=None):
    values = json.loads(command(['docker', '--host', M.HOST, 'image', 'inspect', reference]))
    need(type(values) is list and len(values) == 1)
    row = values[0]
    need(row.get('Os') == 'linux' and row.get('Architecture') == 'amd64'
        and re.fullmatch(r'sha256:[0-9a-f]{64}', row.get('Id', '')) is not None)
    if revision is not None:
        labels = row['Config'].get('Labels') or {}
        need(labels.get('io.armoney.source.revision') == revision and labels.get('io.armoney.source.sha256') == archive)
    else:
        need(reference in (row.get('RepoDigests') or []))
    return row['Id']


def check_source(expected):
    need(R.current_source() == expected)


PACKAGED_PHASES=('sso_packaged_setup','sso_packaged_lifecycle','sso_packaged_natural_expiry','sso_packaged_removal')

HISTORICAL_CASES=('historical_verified_starttls','historical_repeated_concurrent_exchange_dedup',
    'historical_new_password_event','historical_refresh_cookie_exclusion','historical_smtp_restart_logout_recovery',
    'historical_contact_changed_fail_closed','historical_contact_unverified_fail_closed','historical_initially_unverified_exclusion',
    'historical_policy_removal_after_code_fail_closed','historical_unselected_redirect_stock_compatibility')

def validate_historical_receipt(row,context):
    need(context.get('historical') is True and context.get('packaged') is False)
    need(type(row) is dict and set(row)=={'phase','status','cases','whole_issue_complete','execution_kind','github_ci_green','source_revision','source_archive_sha256','image_ids','phase_cleanup_complete'})
    need(row['phase']=='historical_login_notice' and row['status']=='scoped_passed' and row['whole_issue_complete'] is False and row['github_ci_green'] is False and row['phase_cleanup_complete'] is True)
    need(all(row[key]==context[key] for key in ('execution_kind','source_revision','source_archive_sha256','image_ids')))
    need(type(row['cases']) is dict and set(row['cases'])==set(HISTORICAL_CASES) and all(status=='PASS_SCOPED' for status in row['cases'].values()))

def acceptance_arguments(mode,receipt_path,distribution):
    need(mode in M.MODES)
    return ['bash','scripts/run-sso-rpc-acceptance.sh',str(receipt_path),str(distribution)]+(['--packaged'] if mode=='Packaged' else ['--historical'] if mode=='Historical' else [])

def validate_acceptance(raw,context):
    expected=['historical_login_notice'] if context.get('historical',False) else ['sso_rpc_acceptance']+(list(PACKAGED_PHASES) if context['packaged'] else [])
    observed=[]
    for line in raw.splitlines():
        need(len(line)<=8192)
        try:row=M.strict(line)
        except (ValueError,TypeError):continue
        if type(row) is not dict:continue
        phase=row.get('phase')
        if type(phase) is str and (phase.startswith(('sso_','historical_')) or phase in ('rpc_acceptance_wrapper','historical_login_notice')):
            observed.append(phase)
            need(row.get('status')=='scoped_passed')
    need(observed==expected)
    records=R.validated_success_receipts([raw,b''],context)
    need([row['phase'] for row in records]==expected)
    if context.get('historical',False):validate_historical_receipt(records[0],context)
    return records

def run():
    global phase, report, result
    output = Path('/artifacts/sso-proof')
    need(not output.is_symlink() and not Path('/artifacts').is_symlink())
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    report = output / 'build-progress.json'
    need(not report.exists())
    checkpoint('admission', 'NONE', 'admission')
    source = R.current_source()
    custody = M.admit(M.FILE, os.environ, ROOT, source, initial=True)
    revision, archive = source
    mode=custody['mode']
    result.update(mode=mode,purpose=custody['purpose'],whole_issue_complete=False,baseline_verified=False,packaged_verified=False,historical_verified=False,source_revision=revision, source_archive_sha256=archive)
    scaffold = {'source_revision': revision, 'source_archive_sha256': archive, 'images': {}, 'environments': {}}
    executor = R.Runner(scaffold, Path('/work'), custody)
    command = executor.call
    plan = json.loads((HERE / 'image-plan.json').read_bytes())
    pins = dict(plan['external_images'])
    pins['JRE'] = plan['root_main_runtime_base']
    for pin, reference in pins.items():
        checkpoint('dependencies', 'NONE', 'inspect_dependency')
        inspect(command, reference)
    for artifact_role, name in MAINS.items():
        checkpoint('artifacts', artifact_role, 'gradle_distribution')
        command(['bash', './gradlew', '--no-daemon', '--console=plain', '--max-workers=1', ':' + name + ':installDist'], timeout=3600)
    checkpoint('artifacts', 'CONTROLLER', 'gradle_controller_classes')
    command(['bash', './gradlew', '--no-daemon', '--console=plain', '--max-workers=1', ':auth-service:compileTestJava'], timeout=3600)
    checkpoint('artifacts', 'DRIVER', 'gradle_driver')
    command(['bash', './gradlew', '-p', 'sso-service/provider/rpc-acceptance', '--no-daemon', '--console=plain', '--max-workers=1', 'check', 'installDist'], timeout=1200)
    check_source(source)
    result.update(source_revision=revision, source_archive_sha256=archive, project=custody['acceptance_project'],
                  inner_daemon_id=custody['inner_daemon_id'])
    checkpoint('images', 'NONE', 'prepare_images')
    with tempfile.TemporaryDirectory(prefix='armoney-sso-build-', dir='/work') as temporary:
        directory = Path(temporary)
        need(not directory.is_relative_to(ROOT))
        directory.chmod(0o700)
        images = {}
        labels = ['--label', 'io.armoney.source.revision=' + revision, '--label', 'io.armoney.source.sha256=' + archive]
        def build(role, context, dockerfile=None, offline=True):
            checkpoint('images', role, 'source_admission')
            check_source(source)
            M.admit(M.FILE, os.environ, ROOT, source)
            tag = 'armoney-sso-manual/' + role.lower() + ':' + custody['project'].removeprefix('armoney-sso-proof-')
            args = ['docker', '--host', M.HOST, 'build', '--pull=false', *labels, '--tag', tag]
            if offline:
                args += ['--network=none']
            if dockerfile is not None:
                args += ['--file', str(dockerfile)]
            checkpoint('images', role, 'docker_build')
            command([*args, str(context)], timeout=1800, build_diagnostics=True)
            checkpoint('images', role, 'inspect_built_image')
            images[role] = inspect(command, tag, revision, archive)
        phase = 'main_images'
        for role, name in MAINS.items():
            checkpoint('images', role, 'prepare_context')
            context = directory / role
            context.mkdir(mode=0o700)
            distribution = ROOT / name / 'build/install' / name
            need((distribution / 'bin' / name).is_file())
            copy_tree(distribution, context / 'service')
            shutil.copyfile(ROOT / 'infra/runtime/java-security.properties', context / 'java-security.properties')
            (context / '.dockerignore').write_text('**\n!Dockerfile\n!service/\n!service/**\n!java-security.properties\n')
            (context / 'Dockerfile').write_text('FROM ' + pins['JRE'] + '\nWORKDIR /opt/service\n'
                'COPY --chown=1000:1000 service/ ./\nRUN mv bin/' + name + ' bin/start-service\n'
                'COPY java-security.properties ./java-security.properties\n'
                'ENV JAVA_TOOL_OPTIONS="-Djava.security.properties=/opt/service/java-security.properties"\n'
                'USER 1000:1000\nENTRYPOINT ["/opt/service/bin/start-service"]\n')
            build(role, context)
        checkpoint('images', 'CONTROLLER', 'prepare_context')
        context = directory / 'CONTROLLER'
        classes = context / 'classes/com/arman/bank/authservice/infrastructure'
        classes.mkdir(mode=0o700, parents=True)
        source_classes = ROOT / 'auth-service/build/classes/java/test/com/arman/bank/authservice/infrastructure'
        for path in controller_fixture_classes(source_classes):shutil.copyfile(path,classes/path.name)
        copy_tree(ROOT / 'auth-service/build/install/auth-service/lib', context / 'lib')
        shutil.copyfile(ROOT / 'infra/runtime/java-security.properties', context / 'java-security.properties')
        (context / '.dockerignore').write_text('**\n!Dockerfile\n!classes/\n!classes/**\n!lib/\n!lib/**\n!java-security.properties\n')
        (context / 'Dockerfile').write_text('FROM ' + pins['JRE'] + '\nWORKDIR /opt/acceptance\n'
            'COPY --chown=1000:1000 classes/ ./classes/\nCOPY --chown=1000:1000 lib/ ./lib/\n'
            'COPY java-security.properties ./java-security.properties\nUSER 1000:1000\n'
            'ENTRYPOINT ["java","-Djava.security.properties=/opt/acceptance/java-security.properties","-cp","/opt/acceptance/classes:/opt/acceptance/lib/*","com.arman.bank.authservice.infrastructure.ProductionProviderAcceptanceMain"]\n')
        build('CONTROLLER', context)
        phase = 'provider_driver_images'
        # Reviewed production-only Dockerfile and separate technical driver; Maven fetches stay inside this disposable daemon.
        build('SSO', ROOT, ROOT / 'sso-service/Dockerfile', offline=False)
        build('DRIVER', ROOT, HERE / 'Dockerfile', offline=False)
        check_source(source)
        receipts = {'version': 1, 'source_revision': revision, 'source_archive_sha256': archive,
            'roles': {role: {'id': identifier, 'source_sha256': archive} for role, identifier in images.items()}}
        need(set(receipts['roles']) == {'SSO', 'AUTH', 'USER', 'GATEWAY', 'SMS', 'DRIVER', 'CONTROLLER'})
        receipt_path = output / (revision + '-images.json')
        need(not receipt_path.exists())
        receipt_path.write_text(json.dumps(receipts, separators=(',', ':')))
        receipt_path.chmod(0o600)
        result.update(phase='acceptance', images=images)
        report.write_text(json.dumps(result, separators=(',', ':')))
        checkpoint('acceptance', 'NONE', 'run_acceptance')
        distribution = HERE / 'build/install/armoney-sso-rpc-acceptance'
        context={'source_revision':revision,'source_archive_sha256':archive,'execution_kind':'manual-owned-dind','image_ids':dict(images),'packaged':mode=='Packaged'}
        if mode=='Historical':context['historical']=True
        # The existing bounded child collector retains only validated closed public
        # receipts on failure, never transient stdout or private configuration.
        raw = command(acceptance_arguments(mode,receipt_path,distribution), timeout=6000 if mode=='Packaged' else 1500 if mode=='Historical' else 1800, child_diagnostics=True, success_context=context)
        accepted=validate_acceptance(raw,context)
        result.update(phase='complete',status='packaged_scoped_passed' if mode=='Packaged' else 'historical_scoped_passed' if mode=='Historical' else 'scoped_passed',cleanup_verified=True,
            baseline_verified=mode!='Historical',packaged_verified=mode=='Packaged',historical_verified=mode=='Historical',acceptance=None if mode=='Historical' else accepted[0],packaged_acceptance=accepted[1:] if mode=='Packaged' else [],historical_acceptance=accepted[0] if mode=='Historical' else None)
        report.write_text(json.dumps(result, separators=(',', ':')))
    print(json.dumps({'mode':mode,'execution_kind': 'manual-owned-dind', 'status': 'packaged_scoped_passed' if mode=='Packaged' else 'historical_scoped_passed' if mode=='Historical' else 'scoped_passed', 'source_revision': revision,
        'source_archive_sha256': archive, 'github_ci_green': False}, separators=(',', ':')))


if __name__ == '__main__':
    try:
        run()
    except Exception as error:
        failed(error)
        print(json.dumps({'execution_kind': 'manual-owned-dind', 'status': 'not_verified', 'phase': phase, 'role': role, 'operation': operation, 'failure': result.get('failure', {}),
            'github_ci_green': False}, separators=(',', ':')))
        raise SystemExit(1)
