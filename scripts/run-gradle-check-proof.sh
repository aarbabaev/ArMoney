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

def require(value):
    if not value:raise RuntimeError('manual_gradle_check_rejected')

def output(args,timeout=30):
    return subprocess.check_output(args,stderr=subprocess.DEVNULL,timeout=timeout)

def verify_custody(env,custody,info,head,dirty,archive,hostname):
    require(not any(env.get(key) for key in ('CI','GITHUB_ACTIONS','ARMONEY_DISPOSABLE_CI','DOCKER_CONTEXT','JAVA_TOOL_OPTIONS',
        'TESTCONTAINERS_HOST_OVERRIDE','TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE','TESTCONTAINERS_RYUK_DISABLED')))
    require(env.get('DOCKER_HOST')==SOCKET and env.get('GRADLE_CHECK_PROOF_CUSTODY_FILE')=='/work/gradle-check-proof-custody.json')
    require(custody.get('execution_kind')=='manual-owned-dind' and custody.get('purpose')=='full-gradle-check' and custody.get('initial_empty') is True and custody.get('github_ci_green') is False)
    require(re.fullmatch(r'armoney-gradle-check-proof-[a-f0-9]{32}',custody.get('project','')))
    require(type(custody.get('expires_at')) is int and time.time()<custody['expires_at']<=time.time()+180*60)
    require(custody.get('source_revision')==env.get('GRADLE_CHECK_PROOF_REVISION')==head and not dirty)
    require(archive==custody.get('source_archive_sha256') and custody.get('docker_host')==SOCKET)
    require(info.get('ID')==custody.get('inner_daemon_id') and info.get('Containers')==0 and 'io.armoney.gradle-check-proof='+custody['project'] in info.get('Labels',[]))
    require(re.fullmatch(r'[a-f0-9]{64}',custody.get('runner_container','')) and hostname==custody['runner_container'][:12])
    require(custody.get('runner_image')=='sha256:7cf4aea277ca4c4710b769b39aa91dac34d51c313cfddc0065d76acc718b7460')

def summarize(root):
    totals=dict(tests=0,failures=0,errors=0,skipped=0,integration_tests=0,integration_skipped=0,xml_files=0)
    seen=set()
    for path in sorted(root.glob('**/build/test-results/*/TEST-*.xml')):
        if 'buildSrc' in path.parts:continue
        data=ET.parse(path).getroot();require(data.tag=='testsuite')
        totals['xml_files']+=1;seen.add(data.attrib.get('name'))
        for key in ('tests','failures','errors','skipped'):
            value=data.attrib.get(key,'0');require(re.fullmatch(r'[0-9]+',value));totals[key]+=int(value)
        if path.parent.name=='integrationTest':
            totals['integration_tests']+=int(data.attrib['tests']);totals['integration_skipped']+=int(data.attrib.get('skipped','0'))
    expected=set()
    for source in root.glob('*/src/test/groovy/**/*IntegrationSpec.groovy'):
        text=source.read_text();package=re.search(r'^package\s+([\w.]+)',text,re.M)
        if package and re.search(r'\bclass\s+'+re.escape(source.stem)+r'\b',text) and not re.search(r'\babstract\s+class\s+'+re.escape(source.stem)+r'\b',text):expected.add(package[1]+'.'+source.stem)
    totals['missing_integration_suites']=len(expected-seen)
    return totals

def main():
    os.umask(0o077);require(Path.cwd()==ROOT)
    ARTIFACTS.mkdir(parents=True,exist_ok=True)
    custody_path=Path(os.environ.get('GRADLE_CHECK_PROOF_CUSTODY_FILE','/invalid'))
    metadata=custody_path.lstat();require(stat.S_ISREG(metadata.st_mode) and stat.S_IMODE(metadata.st_mode)==0o600 and metadata.st_size<=16384)
    custody=json.loads(custody_path.read_text())
    archive=hashlib.sha256(output(['git','-c','core.autocrlf=false','-c','core.eol=lf','archive','--format=tar','HEAD'],60)).hexdigest()
    head=output(['git','rev-parse','HEAD']).decode().strip();dirty=output(['git','status','--porcelain','--untracked-files=all']).strip()
    info=json.loads(output(['docker','info','--format','{{json .}}']))
    verify_custody(os.environ,custody,info,head,dirty,archive,os.environ.get('HOSTNAME',''))
    require(hashlib.sha256(Path('/work/source.bundle').read_bytes()).hexdigest()==custody.get('source_bundle_sha256'))
    java=subprocess.run(['java','-version'],capture_output=True,timeout=15);require(java.returncode==0 and re.search(rb'version "21[.]',java.stderr))
    for pin in (PG,REDIS):
        image=json.loads(output(['docker','image','inspect',pin]))[0];require(pin in image.get('RepoDigests',[]) and image.get('Os')=='linux' and image.get('Architecture')=='amd64')
    # Use the approved PostgreSQL image for the unchanged Testcontainers source tag.
    subprocess.run(['docker','tag',PG,'postgres:17.6-alpine'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    env=dict(os.environ,JAVA_TOOL_OPTIONS='-Dapi.version=1.44 -Darmoney.test.isolated.user.fixture=true',
        TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE='/run/inner-docker/docker.sock')
    code=-1
    with (ARTIFACTS/'gradle.log').open('xb') as log:
        try:
            task=subprocess.run(['./gradlew','--no-daemon','--max-workers=1','check'],env=env,stdout=log,stderr=subprocess.STDOUT,
                timeout=max(1,custody['expires_at']-time.time()-60))
            code=task.returncode
        except subprocess.TimeoutExpired:code=124
    for path in ROOT.glob('**/build/test-results/*/TEST-*.xml'):
        dest=ARTIFACTS/'junit'/path.relative_to(ROOT);dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(path,dest);dest.chmod(0o600)
    counts=summarize(ROOT)
    images=[]
    for line in output(['docker','image','ls','--digests','--no-trunc','--format','{{json .}}']).splitlines():
        require(len(images)<4096);row=json.loads(line);images.append({key:row.get(key) for key in ('ID','Repository','Tag','Digest')})
    (ARTIFACTS/'resolved-images.json').write_text(json.dumps(images,separators=(',',':')))
    passed=code==0 and counts['tests']>0 and counts['xml_files']>0 and counts['integration_tests']>0 and counts['failures']==0 and counts['errors']==0 and counts['integration_skipped']==0 and counts['missing_integration_suites']==0
    summary=dict(counts,status='manual_check_passed' if passed else 'manual_check_failed',gradle_exit_code=code,
        source_revision=head,source_archive_sha256=archive,execution_kind='manual-owned-dind',githubCiGreen=False)
    (ARTIFACTS/'summary.json').write_text(json.dumps(summary,separators=(',',':')))
    print(json.dumps(summary,separators=(',',':')))
    return 0 if passed else code if 0<code<256 else 1

if __name__=='__main__':
    try:sys.exit(main())
    except Exception:
        print('{"status":"manual_check_failed","category":"guard_or_evidence","githubCiGreen":false}')
        sys.exit(1)
PY_GRADLE_CHECK
