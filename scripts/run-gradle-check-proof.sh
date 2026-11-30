#!/usr/bin/env bash
set -euo pipefail
umask 077
# Manual isolated check only. The Python guard runs before any Gradle/test property is set.
exec python3 -B - <<'PY_GRADLE_CHECK'
import hashlib,json,os,re,shutil,stat,struct,subprocess,sys,time
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT=Path('/work/ArMoney/ArMoney')
ARTIFACTS=Path('/artifacts/gradle-check-proof')
PG='postgres@sha256:ef257d85f76e48da1c64832459b59fcaba1a4dac97bf5d7450c77753542eee94'
REDIS='redis@sha256:7958cfbb9d152f87dadfbc89f1b0b15938f0b81ff8982feb327476f4911935c3'
SOCKET='unix:///run/inner-docker/docker.sock'
AUTH_SUITES=tuple('com.arman.bank.authservice.infrastructure.'+name for name in ('LoginProofEligibilityIntegrationSpec','MigrationSourcePromotionIntegrationSpec','MigrationUserReleaseRecoveryIntegrationSpec'))
MODES={'Full':'full-gradle-check','AuthMigration':'auth-migration-regressions'}

def selected_mode(env):
    mode=env.get('GRADLE_CHECK_PROOF_MODE','Full');require(mode in MODES);return mode

def gradle_arguments(mode):
    require(mode in MODES)
    if mode=='Full':return ['./gradlew','--no-daemon','--max-workers=1','--continue','check']
    return ['./gradlew','--no-daemon','--max-workers=1',':auth-service:integrationTest']+[value for suite in AUTH_SUITES for value in ('--tests',suite)]


def require(value):
    if not value:raise RuntimeError('manual_gradle_check_rejected')

def output(args,timeout=30):
    return subprocess.check_output(args,stderr=subprocess.DEVNULL,timeout=timeout)

DIAGNOSTIC=None

def save_diagnostic():
    if DIAGNOSTIC is not None:
        (ARTIFACTS/'preflight.json').write_text(json.dumps(DIAGNOSTIC,separators=(',',':')))

def checkpoint(name,details=None):
    if DIAGNOSTIC is not None:
        DIAGNOSTIC['checkpoint']=name
        if details is not None:DIAGNOSTIC['details']=details
        else:DIAGNOSTIC.pop('details',None)
        save_diagnostic()

def guard(name,value,details=None):
    checkpoint(name,details)
    require(value)
    if DIAGNOSTIC is not None:DIAGNOSTIC['checks'][name]=True;save_diagnostic()

def closed_id(value,lengths=(12,40,64)):
    return value if type(value) is str and any(re.fullmatch('[a-f0-9]{'+str(n)+'}',value) for n in lengths) else 'OTHER'

def verify_custody(env,custody,info,head,dirty,archive,hostname,kernel_hostname):
    forbidden=('CI','GITHUB_ACTIONS','ARMONEY_DISPOSABLE_CI','DOCKER_CONTEXT','JAVA_TOOL_OPTIONS',
        'TESTCONTAINERS_HOST_OVERRIDE','TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE','TESTCONTAINERS_RYUK_DISABLED')
    offending=[key for key in forbidden if env.get(key)]
    guard('ambient_environment',not offending,{'offending_environment_names':offending})
    guard('inner_socket_selection',env.get('DOCKER_HOST')==SOCKET and env.get('GRADLE_CHECK_PROOF_CUSTODY_FILE')=='/work/gradle-check-proof-custody.json',
        {'docker_host_matches':env.get('DOCKER_HOST')==SOCKET,'custody_location_matches':env.get('GRADLE_CHECK_PROOF_CUSTODY_FILE')=='/work/gradle-check-proof-custody.json'})
    mode=selected_mode(env)
    guard('custody_kind',custody.get('mode')==mode and custody.get('execution_kind')=='manual-owned-dind' and custody.get('purpose')==MODES[mode] and custody.get('initial_empty') is True and custody.get('github_ci_green') is False)
    guard('project_identity',bool(re.fullmatch(r'armoney-gradle-check-proof-[a-f0-9]{32}',custody.get('project',''))))
    guard('finite_lifetime',type(custody.get('expires_at')) is int and time.time()<custody['expires_at']<=time.time()+180*60)
    guard('source_revision_and_cleanliness',custody.get('source_revision')==env.get('GRADLE_CHECK_PROOF_REVISION')==head and not dirty,
        {'expected_revision':closed_id(custody.get('source_revision')),'actual_revision':closed_id(head),'environment_revision_matches':env.get('GRADLE_CHECK_PROOF_REVISION')==head,'clean':not bool(dirty)})
    guard('canonical_archive',archive==custody.get('source_archive_sha256') and custody.get('docker_host')==SOCKET,
        {'expected_archive_sha256':closed_id(custody.get('source_archive_sha256')),'actual_archive_sha256':closed_id(archive),'custody_socket_matches':custody.get('docker_host')==SOCKET})
    guard('fresh_owned_inner_daemon',info.get('ID')==custody.get('inner_daemon_id') and info.get('Containers')==0 and 'io.armoney.gradle-check-proof='+custody['project'] in info.get('Labels',[]),
        {'daemon_id_matches':info.get('ID')==custody.get('inner_daemon_id'),'container_count':info.get('Containers') if type(info.get('Containers')) is int else None,'label_matches':'io.armoney.gradle-check-proof='+custody['project'] in info.get('Labels',[])})
    runner=custody.get('runner_container','');daemon=custody.get('daemon_container','');expected=custody.get('execution_hostname','')
    guard('runner_shared_namespace',bool(re.fullmatch(r'[a-f0-9]{64}',runner)) and bool(re.fullmatch(r'[a-f0-9]{64}',daemon)) and runner!=daemon
        and custody.get('runner_network_mode')=='container:'+daemon and expected==daemon[:12],
        {'runner_id_valid':bool(re.fullmatch(r'[a-f0-9]{64}',runner)),'daemon_id_valid':bool(re.fullmatch(r'[a-f0-9]{64}',daemon)),
         'network_mode_matches':custody.get('runner_network_mode')=='container:'+daemon,'execution_hostname_matches_daemon':expected==daemon[:12]})
    guard('runner_hostname',hostname==kernel_hostname==expected,
        {'expected_execution_hostname':closed_id(expected),'environment_hostname':closed_id(hostname),'kernel_hostname':closed_id(kernel_hostname),'environment_matches_kernel':hostname==kernel_hostname})
    guard('runner_image',custody.get('runner_image')=='sha256:7cf4aea277ca4c4710b769b39aa91dac34d51c313cfddc0065d76acc718b7460')

def summarize(root,mode='Full'):
    require(mode in MODES)
    totals=dict(tests=0,failures=0,errors=0,skipped=0,integration_tests=0,integration_skipped=0,xml_files=0)
    seen=set();nonempty=set()
    for path in sorted(root.glob('**/build/test-results/*/TEST-*.xml')):
        if 'buildSrc' in path.parts:continue
        data=ET.parse(path).getroot();require(data.tag=='testsuite')
        totals['xml_files']+=1;seen.add(data.attrib.get('name'))
        if int(data.attrib.get('tests','0'))>0:nonempty.add(data.attrib.get('name'))
        for key in ('tests','failures','errors','skipped'):
            value=data.attrib.get(key,'0');require(re.fullmatch(r'[0-9]+',value));totals[key]+=int(value)
        if path.parent.name=='integrationTest':
            totals['integration_tests']+=int(data.attrib['tests']);totals['integration_skipped']+=int(data.attrib.get('skipped','0'))
    expected=set()
    for source in root.glob('*/src/test/groovy/**/*IntegrationSpec.groovy'):
        text=source.read_text();package=re.search(r'^package\s+([\w.]+)',text,re.M)
        if package and re.search(r'\bclass\s+'+re.escape(source.stem)+r'\b',text) and not re.search(r'\babstract\s+class\s+'+re.escape(source.stem)+r'\b',text):expected.add(package[1]+'.'+source.stem)
    if mode=='AuthMigration':expected=set(AUTH_SUITES)
    totals['missing_integration_suites']=len(expected-seen)
    totals['required_suites']=sorted(expected)
    totals['missing_nonempty_required_suites']=len(expected-nonempty)
    if mode=='AuthMigration':require(seen<=expected)
    return totals

def main():
    global DIAGNOSTIC
    os.umask(0o077);ARTIFACTS.mkdir(parents=True,exist_ok=True)
    DIAGNOSTIC={'status':'preflight_running','checkpoint':'initial','checks':{},'gradle_started':False,'githubCiGreen':False}
    diagnostic_mode=os.environ.get('GRADLE_CHECK_PROOF_MODE','Full')
    DIAGNOSTIC.update(mode=diagnostic_mode if diagnostic_mode in MODES else 'OTHER',purpose=MODES.get(diagnostic_mode,'OTHER'),fullCheckVerified=False,scopedVerified=False)
    save_diagnostic()
    guard('canonical_workspace',Path.cwd()==ROOT)
    custody_path=Path(os.environ.get('GRADLE_CHECK_PROOF_CUSTODY_FILE','/invalid'))
    checkpoint('custody_metadata_read')
    metadata=custody_path.lstat();guard('custody_metadata',stat.S_ISREG(metadata.st_mode) and stat.S_IMODE(metadata.st_mode)==0o600 and metadata.st_size<=16384,{'regular_file':stat.S_ISREG(metadata.st_mode),'mode':stat.S_IMODE(metadata.st_mode),'bytes':metadata.st_size})
    checkpoint('custody_decode')
    custody=json.loads(custody_path.read_text())
    checkpoint('canonical_archive_read')
    archive=hashlib.sha256(output(['git','-c','core.autocrlf=false','-c','core.eol=lf','archive','--format=tar','HEAD'],60)).hexdigest()
    checkpoint('source_metadata_read')
    head=output(['git','rev-parse','HEAD']).decode().strip();dirty=output(['git','status','--porcelain','--untracked-files=all']).strip()
    checkpoint('inner_daemon_read')
    info=json.loads(output(['docker','info','--format','{{json .}}']))
    verify_custody(os.environ,custody,info,head,dirty,archive,os.environ.get('HOSTNAME',''),os.uname().nodename)
    mode=selected_mode(os.environ)
    checkpoint('source_bundle_read')
    bundle_hash=hashlib.sha256(Path('/work/source.bundle').read_bytes()).hexdigest()
    guard('source_bundle_hash',bundle_hash==custody.get('source_bundle_sha256'),{'expected_bundle_sha256':closed_id(custody.get('source_bundle_sha256')),'actual_bundle_sha256':closed_id(bundle_hash)})
    checkpoint('jdk_version_read')
    java=subprocess.run(['java','-version'],capture_output=True,timeout=15);guard('jdk_21',(java.returncode==0 and re.search(rb'version "21[.]',java.stderr)))
    for pin in (PG,REDIS):
        checkpoint('postgres_image_read' if pin==PG else 'redis_image_read')
        image=json.loads(output(['docker','image','inspect',pin]))[0];guard('postgres_image' if pin==PG else 'redis_image',pin in image.get('RepoDigests',[]) and image.get('Os')=='linux' and image.get('Architecture')=='amd64',{'digest_matches':pin in image.get('RepoDigests',[]),'actual_image_id':closed_id(image.get('Id','').removeprefix('sha256:'))})
    # Use the approved PostgreSQL image for the unchanged Testcontainers source tag.
    checkpoint('postgres_tag')
    subprocess.run(['docker','tag',PG,'postgres:17.6-alpine'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    env=dict(os.environ,JAVA_TOOL_OPTIONS='-Dapi.version=1.44 -Darmoney.test.isolated.user.fixture=true',
        TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE='/run/inner-docker/docker.sock')
    checkpoint('gradle_launch')
    code=-1
    with (ARTIFACTS/'gradle.log').open('xb') as log:
        try:
            task=subprocess.Popen(gradle_arguments(mode),env=env,stdout=log,stderr=subprocess.STDOUT)
            DIAGNOSTIC['gradle_started']=True;save_diagnostic()
            code=task.wait(timeout=max(1,custody['expires_at']-time.time()-60))
        except subprocess.TimeoutExpired:
            task.kill();task.wait();code=124
    DIAGNOSTIC['gradle_exit_code']=code;save_diagnostic()
    checkpoint('junit_copy')
    for path in ROOT.glob('**/build/test-results/*/TEST-*.xml'):
        dest=ARTIFACTS/'junit'/path.relative_to(ROOT);dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(path,dest);dest.chmod(0o600)
    checkpoint('junit_summary')
    counts=summarize(ROOT,mode)
    checkpoint('resolved_images')
    images=[]
    for line in output(['docker','image','ls','--digests','--no-trunc','--format','{{json .}}']).splitlines():
        require(len(images)<4096);row=json.loads(line);images.append({key:row.get(key) for key in ('ID','Repository','Tag','Digest')})
    (ARTIFACTS/'resolved-images.json').write_text(json.dumps(images,separators=(',',':')))
    passed=code==0 and counts['tests']>0 and counts['xml_files']>0 and counts['integration_tests']>0 and counts['failures']==0 and counts['errors']==0 and counts['integration_skipped']==0 and counts['skipped']==0 and counts['missing_integration_suites']==0 and counts['missing_nonempty_required_suites']==0
    summary=dict(counts,mode=mode,purpose=MODES[mode],fullCheckVerified=(passed and mode=='Full'),scopedVerified=(passed and mode=='AuthMigration'),status=('manual_check_passed' if mode=='Full' else 'auth_migration_passed_scoped') if passed else 'manual_check_failed',gradle_exit_code=code,
        source_revision=head,source_archive_sha256=archive,execution_kind='manual-owned-dind',githubCiGreen=False)
    (ARTIFACTS/'summary.json').write_text(json.dumps(summary,separators=(',',':')))
    print(json.dumps(summary,separators=(',',':')))
    return 0 if passed else code if 0<code<256 else 1

def record_failure(failure):
    category=type(failure).__name__ if type(failure).__name__ in ('CalledProcessError','TimeoutExpired','JSONDecodeError','FileNotFoundError','PermissionError') else 'GUARD_OR_EVIDENCE'
    if DIAGNOSTIC is not None:
        DIAGNOSTIC['status']='preflight_failed' if not DIAGNOSTIC['gradle_started'] else 'evidence_failed'
        DIAGNOSTIC['category']=category
        if isinstance(failure,subprocess.CalledProcessError):DIAGNOSTIC['operation_exit_code']=failure.returncode
        save_diagnostic()
        summary=dict(DIAGNOSTIC,status='manual_check_failed')
        summary.setdefault('gradle_exit_code',None)
        (ARTIFACTS/'summary.json').write_text(json.dumps(summary,separators=(',',':')))

if __name__=='__main__':
    try:sys.exit(main())
    except Exception as failure:
        record_failure(failure)
        print('{"status":"manual_check_failed","category":"guard_or_evidence","githubCiGreen":false}')
        sys.exit(1)
PY_GRADLE_CHECK
