#!/usr/bin/env python3
"""Finite, operator-launched cache-only proof; no database or banking API access.

Requires a reviewed, already-local digest-pinned helper image containing bash,
OpenSSL, keytool, Python 3 and coreutils. Never installs packages or pulls images.
Run only after independent source review and the orchestrator's runtime lease.
Credentials live in newly created volumes, never Windows bind mounts. Receipts
contain assertions/resource IDs/source hashes only, never helper output or secrets.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time
import zipfile

ROOT = Path(__file__).resolve().parents[1]
HELPER = 'sha256:7cf4aea277ca4c4710b769b39aa91dac34d51c313cfddc0065d76acc718b7460'
IMAGE = 'redis:8.10.3-alpine@sha256:7958cfbb9d152f87dadfbc89f1b0b15938f0b81ff8982feb327476f4911935c3'
LABEL = 'io.armoney.history-operational'
SOURCES = ('compose.history-cache.yaml', 'infra/history-cache/generate-local-credentials.sh',
           'infra/history-cache/redis.conf', 'infra/history-cache/health.sh',
           'payment-service/src/main/java/com/arman/bank/paymentservice/infrastructure/HistoryCacheConfiguration.java',
           'payment-service/src/main/java/com/arman/bank/paymentservice/infrastructure/RedisHistoryCache.java',
           'payment-service/src/test/java/com/arman/bank/paymentservice/HistoryCacheOperationalProbe.java',
           'scripts/history-cache-operational.py')
BUDGET = dict(max_concurrent_containers=2, server_memory_bytes=134217728,
              helper_memory_bytes=268435456, server_cpus=0.5, helper_cpus=0.5,
              server_pids=64, helper_pids=128, command_seconds=120, readiness_seconds=40)


class GateError(Exception):
    pass


SETUP_STEPS = {'CAPABILITIES','GENERATE','PRIVATE_MODES','DISTINCT_PASSWORDS','VERIFY_PKI',
               'COPY_READERS','EXTRACT_CLIENT','STRANGER_PKI','JAVA_STORES','PROBE_CONFIG','PROVISION_READERS'}


def failure_metadata(args, stage, exit_code=None, timed_out=False, output='', timeout=120):
    operations = {'context.inspect','info.--format','image.inspect','network.create','network.inspect',
                  'network.ls','network.rm','volume.create','volume.inspect','volume.ls','volume.rm',
                  'container.create','container.inspect','container.ls','container.start',
                  'container.exec','container.stop','container.rm'}
    operation='.'.join(args[:2])
    bounded=(output or b'')[-65536:]
    steps=[line[7:] for line in (bounded.decode(errors='replace') if isinstance(bounded,bytes) else bounded).splitlines()
           if line.startswith('HCSTEP:') and line[7:] in SETUP_STEPS]
    return dict(operation=operation if operation in operations else 'OTHER',stage=stage,
                exit_code=exit_code,timed_out=timed_out,timeout_seconds=timeout,
                setup_step=steps[-1] if steps else None)


class DockerFailure(GateError):
    def __init__(self, metadata):
        super().__init__('Docker operation failed (output withheld)')
        self.metadata=metadata


def runtime_policy(obj, role):
    host=obj['HostConfig']
    added=sorted(p.removeprefix('CAP_') for p in host.get('CapAdd') or [])
    dropped=sorted(p.removeprefix('CAP_') for p in host.get('CapDrop') or [])
    require(added==(['CHOWN','DAC_OVERRIDE'] if role=='setup' else []), 'unexpected capabilities')
    require(dropped==['ALL'], 'capability drop policy mismatch')
    require(obj['Config']['User']==('0:0' if role=='setup' else '1000:1000'), 'reader UID policy mismatch')
    require(host['ReadonlyRootfs'] and not host['PortBindings'], 'unsafe container configuration')
    if role=='setup': require(host['NetworkMode']=='none', 'setup networking prohibited')
    return dict(cap_add=added,cap_drop=dropped,user=obj['Config']['User'],
                memory_bytes=host['Memory'],readonly=host['ReadonlyRootfs'])


def state_snapshot(obj):
    state=obj['State']
    return dict(oom_killed=bool(state.get('OOMKilled')),exit_code=state.get('ExitCode'),
                running=bool(state.get('Running')),error_class='PRESENT_WITHHELD' if state.get('Error') else 'NONE')


def require(value, message):
    if not value:
        raise GateError(message)


def safe_endpoint(endpoint):
    # Explicit local daemon only. Never inherit DOCKER_HOST or a TCP/SSH context.
    return endpoint.startswith('unix:///') or endpoint.startswith('npipe:////./pipe/')


def validate_identity(context, endpoint, daemon_id, expected):
    require(bool(re.fullmatch(r'[A-Za-z0-9_.-]{1,80}', context)), 'unsafe context')
    require(safe_endpoint(endpoint), 'remote daemon prohibited')
    require(bool(expected) and daemon_id == expected, 'daemon identity mismatch')


def verify_bundle(archive, manifest_bytes, archive_hash, manifest_hash, revision):
    """Closed archive: exact checked installDist libraries plus one probe class family."""
    require(len(archive) <= 268435456 and len(manifest_bytes) <= 65536, 'oversized artifact')
    require(hashlib.sha256(archive).hexdigest() == archive_hash, 'archive hash mismatch')
    require(hashlib.sha256(manifest_bytes).hexdigest() == manifest_hash, 'manifest hash mismatch')
    manifest = json.loads(manifest_bytes)
    require(set(manifest) == {'revision','source_sha256','files'}, 'manifest fields mismatch')
    require(re.fullmatch('[0-9a-f]{40}', revision) and manifest['revision'] == revision, 'revision mismatch')
    require(manifest['source_sha256'] == {p:hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in SOURCES}, 'artifact source predicate mismatch')
    normal = ROOT/'payment-service/build/install/payment-service/lib'
    require(normal.is_dir(), 'checked Payment installDist libraries missing')
    expected = {'lib/'+p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in normal.glob('*.jar')}
    require(bool(expected), 'checked Payment libraries empty')
    files = manifest['files']
    require(set(files) == set(expected) | {'probe/probe.jar'}, 'artifact allowlist mismatch')
    require(all(files[name] == digest for name,digest in expected.items()), 'runtime library mismatch')
    with zipfile.ZipFile(io.BytesIO(archive)) as zipped:
        names = zipped.namelist()
        require(len(names) == len(set(names)) and set(names) == set(files), 'archive entries mismatch')
        require(sum(p.file_size for p in zipped.infolist()) <= 268435456, 'expanded archive too large')
        result = {}
        for name in names:
            require(re.fullmatch(r'(?:lib/[A-Za-z0-9_.+-]+\.jar|probe/probe\.jar)',name), 'unsafe archive path')
            value=zipped.read(name)
            require(hashlib.sha256(value).hexdigest()==files[name], 'artifact content mismatch')
            with zipfile.ZipFile(io.BytesIO(value)) as jar:
                entries=jar.namelist()
                if name=='probe/probe.jar':
                    require(any(p.endswith('/HistoryCacheOperationalProbe.class') for p in entries), 'probe class missing')
                    require(all(p in ('META-INF/','META-INF/MANIFEST.MF') or re.fullmatch(r'com/arman/bank/paymentservice/HistoryCacheOperationalProbe(?:\$[A-Za-z0-9_]+)?\.class',p) for p in entries), 'non-probe class packaged')
                else:
                    require(not any('AcceptanceMain' in p or 'SagaAcceptanceOwnership' in p or 'HistoryCacheOperationalProbe' in p or '/src/test/' in p for p in entries), 'acceptance fixture in runtime artifact')
            result[name]=value
    return result


class Docker:
    def __init__(self, context):
        self.context = context
        self.stage = 'PREFLIGHT'

    def call(self, *args, data=None, timeout=120):
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(('DOCKER_', 'COMPOSE_'))}
        try:
            result = byte_transport(['docker', '--context', self.context, *args],
                                    data=data,timeout=timeout,env=env)
        except subprocess.TimeoutExpired as error:
            raise DockerFailure(failure_metadata(args,self.stage,timed_out=True,output=error.stdout,timeout=timeout)) from None
        # Docker/helper output may contain generated secrets; never surface it.
        if result.returncode != 0:
            raise DockerFailure(failure_metadata(args,self.stage,exit_code=result.returncode,output=result.stdout,timeout=timeout))
        require(len(result.stdout)<=16777216, 'Docker output exceeds receipt parser budget')
        try:
            return result.stdout.decode('utf-8',errors='strict').strip()
        except UnicodeDecodeError:
            raise GateError('Docker output is not UTF-8 (output withheld)') from None

    def inspect(self, kind, identifier):
        return json.loads(self.call(kind, 'inspect', identifier))[0]


def byte_transport(command, data=None, timeout=120, env=None):
    """Preserve Linux script LF bytes across Windows subprocess pipe boundaries."""
    require(data is None or isinstance(data,str), 'stdin must be UTF-8 script text')
    return subprocess.run(command,input=data.encode('utf-8') if data is not None else None,
                          capture_output=True,text=False,timeout=timeout,env=env)


class Custody:
    """Only IDs returned by this invocation are eligible for deletion."""
    def __init__(self, docker, token):
        self.docker, self.token, self.created = docker, token, []

    def vacant(self, kind, name):
        names = self.docker.call(kind, 'ls', '--format', '{{.Name}}' if kind != 'container' else '{{.Names}}').splitlines()
        require(name not in names, 'resource collision; refusing adoption')

    def record(self, kind, identifier):
        obj = self.docker.inspect(kind, identifier)
        labels = obj.get('Labels') if kind != 'container' else obj['Config'].get('Labels')
        require((labels or {}).get(LABEL) == self.token, 'created resource custody mismatch')
        self.created.append((kind, identifier))

    def cleanup(self):
        failed = []
        for kind, identifier in reversed(self.created):
            try:
                obj = self.docker.inspect(kind, identifier)
                labels = obj.get('Labels') if kind != 'container' else obj['Config'].get('Labels')
                require((labels or {}).get(LABEL) == self.token, 'cleanup custody mismatch')
                self.docker.call(kind, 'rm', *(['-f'] if kind == 'container' else []), identifier)
                remaining = self.docker.call(kind, 'ls', '-q', '--filter', f'label={LABEL}={self.token}').splitlines()
                require(identifier not in remaining, 'resource still present')
            except Exception:
                failed.append({'kind': kind, 'id': identifier})
        return failed


SETUP = r'''
set -Eeuo pipefail
umask 077
step() { printf 'HCSTEP:%s\n' "$1"; }
step CAPABILITIES
capability_verified=false
while read -r name bits; do
 if [[ "$name" == CapEff: ]]; then [[ "$bits" == 0000000000000003 ]]; capability_verified=true; fi
done < /proc/self/status
[[ "$capability_verified" == true ]]
step GENERATE
bash /source/infra/history-cache/generate-local-credentials.sh /work/generated >/dev/null 2>&1
step PRIVATE_MODES
test "$(stat -c %a /work/generated)" = 700
for name in app-password observer-password store-password; do
  test "$(stat -c %a /work/generated/secrets/$name)" = 600
done
step DISTINCT_PASSWORDS
! cmp -s /work/generated/secrets/app-password /work/generated/secrets/observer-password
! cmp -s /work/generated/secrets/app-password /work/generated/secrets/store-password
! cmp -s /work/generated/secrets/observer-password /work/generated/secrets/store-password
step VERIFY_PKI
openssl verify -CAfile /work/generated/tls/ca.crt /work/generated/tls/server.crt /work/generated/tls/observer.crt >/dev/null 2>&1
openssl x509 -in /work/generated/tls/server.crt -noout -checkhost history-cache >/dev/null 2>&1
step COPY_READERS
cp /work/generated/tls/{server.crt,server.key,ca.crt,observer.crt,observer.key} /server/
cp /work/generated/secrets/users.acl /server/history-cache-users-acl
cp /work/generated/secrets/observer-password /server/history-cache-observer-password
cp /work/generated/tls/ca.crt /app/
cp /work/generated/secrets/app-password /app/password
cp /work/generated/secrets/store-password /app/store-password
cp /work/generated/tls/{client.p12,truststore.p12} /app/
cp /work/generated/tls/ca.crt /observer/
cp /work/generated/tls/observer.crt /observer/client.pem
cat /work/generated/tls/observer.key >> /observer/client.pem
cp /work/generated/secrets/observer-password /observer/password
step EXTRACT_CLIENT
openssl pkcs12 -in /work/generated/tls/client.p12 -passin file:/work/generated/secrets/store-password -nodes -out /app/client.pem >/dev/null 2>&1
step STRANGER_PKI
openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=untrusted-synthetic -keyout /app/stranger.key -out /app/stranger.crt >/dev/null 2>&1
step JAVA_STORES
openssl pkcs12 -export -inkey /app/stranger.key -in /app/stranger.crt -out /app/stranger.p12 -passout file:/app/store-password >/dev/null 2>&1
keytool -importcert -noprompt -alias stranger -storetype PKCS12 -keystore /app/wrong-trust.p12 -storepass:file /app/store-password -file /app/stranger.crt >/dev/null 2>&1
step PROBE_CONFIG
printf '%s\n' 'password=/credentials/password' 'storePassword=/credentials/store-password' 'client=/credentials/client.p12' 'trust=/credentials/truststore.p12' 'wrongTrust=/credentials/wrong-trust.p12' 'stranger=/credentials/stranger.p12' 'emptyClient=/credentials/truststore.p12' > /app/probe.properties
step PROVISION_READERS
chmod 700 /server /app /observer
chmod 600 /server/* /app/* /observer/*
chown -R 1000:1000 /server
chown -R 1000:1000 /app
chown -R 1000:1000 /observer
'''

PROBE = r'''
import json, os, socket, ssl, stat, time
from pathlib import Path
root=Path('/credentials')
assert os.getuid()==1000
assert stat.S_IMODE(root.stat().st_mode)==0o700
for p in root.iterdir():
 assert p.stat().st_uid==1000 and stat.S_IMODE(p.stat().st_mode)==0o600
def connect(hostname='history-cache', ca='ca.crt', cert='client.pem'):
 c=ssl.create_default_context(cafile=str(root/ca))
 if cert: c.load_cert_chain(str(root/cert), str(root/'stranger.key') if cert=='stranger.crt' else None)
 return c.wrap_socket(socket.create_connection(('history-cache',6379),timeout=3),server_hostname=hostname)
def command(s,*parts):
 raw=[p if isinstance(p,bytes) else str(p).encode() for p in parts]
 s.sendall(b'*'+str(len(raw)).encode()+b'\r\n'+b''.join(b'$'+str(len(p)).encode()+b'\r\n'+p+b'\r\n' for p in raw))
 def line():
  out=b''
  while not out.endswith(b'\r\n'):
   q=s.recv(1)
   if not q: raise OSError('closed')
   out+=q
  return out[:-2]
 h=line()
 if h.startswith(b'$'):
  n=int(h[1:])
  if n<0:return None
  out=b''
  while len(out)<n+2:
   q=s.recv(n+2-len(out))
   if not q:raise OSError('closed')
   out+=q
  return out[:-2]
 return h
for kwargs in ({'hostname':'invalid.synthetic'}, {'ca':'stranger.crt'}, {'cert':None}, {'cert':'stranger.crt'}):
 try:
  with connect(**kwargs) as s: command(s,'PING')
 except (ssl.SSLError,OSError): pass
 else: raise AssertionError('TLS did not fail closed')
with connect() as s:
 assert command(s,'AUTH','payment-history',(root/'password').read_bytes())==b'+OK'
 assert command(s,'AUTH','cache-observer',(root/'password').read_bytes()).startswith(b'-WRONGPASS')
 assert command(s,'AUTH','payment-history',(root/'password').read_bytes())==b'+OK'
 assert command(s,'PING')==b'+PONG'
 key='armoney:payment-history:v1:synthetic-opaque'
 assert command(s,'SET',key,'opaque-fixture','EX',30)==b'+OK'
 assert command(s,'GET',key)==b'opaque-fixture'
 for args in [('GET','forbidden:synthetic'),('SET','forbidden:synthetic','opaque'),('DEL','forbidden:synthetic'),('KEYS','*'),('CONFIG','GET','*'),('FLUSHALL',),('INFO',),('EVAL','return 1',0),('TTL',key),('ACL','LIST')]:
  assert command(s,*args).startswith(b'-NOPERM')
 # TTL is intentionally unavailable to the application principal. Observe expiry.
 time.sleep(31)
 assert command(s,'GET',key) is None
 assert command(s,'SET',key+':restart','opaque-fixture','EX',30)==b'+OK'
 assert command(s,'SET',key,'opaque-fixture','EX',30)==b'+OK'
 assert command(s,'DEL',key)==b':1'
 assert command(s,'GET',key) is None
print(json.dumps({'tls_negative_cases':4,'application_acl':True,'ttl_30_expiry':True,'per_reader_0600':True}))
'''


def run(args):
    require(args.helper_image == HELPER, 'helper must match independently reviewed image ID')
    docker = Docker(args.context)
    token = secrets.token_hex(16)
    prefix = 'armoney-history-proof-' + token
    receipt = dict(schema=1, status='FAIL', token=token, budgets=BUDGET,
                   scope='Cache-only operational Python TLS/RESP and actual Payment Java/Jedis adapter proof; no financial workflow claim',
                   artifact=dict(revision=args.revision,archive_sha256=args.bundle_sha256,manifest_sha256=args.manifest_sha256),
                   sources={p: hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in SOURCES},
                   redis_image=IMAGE, helper_image=args.helper_image, assertions={}, resources=[])
    custody = Custody(docker, token)
    try:
        require(bool(re.fullmatch(r'[A-Za-z0-9_.-]{1,80}', args.context)), 'unsafe context')
        context = json.loads(docker.call('context', 'inspect', args.context))[0]
        require(safe_endpoint(context['Endpoints']['docker']['Host']), 'remote daemon prohibited')
        daemon = json.loads(docker.call('info', '--format', '{{json .}}'))
        validate_identity(args.context, context['Endpoints']['docker']['Host'], daemon['ID'], args.expected_daemon_id)
        receipt['daemon_id'] = daemon['ID']
        for image in (IMAGE, args.helper_image):
            require(docker.inspect('image', image)['Os'] == 'linux', 'Linux image required')
        # Fixtures exercise actual source, including the reviewed production UID.
        require('user: "1000:1000"' in (ROOT/SOURCES[0]).read_text(), 'shared Compose UID 1000 contract not yet integrated')
        network = prefix+'-net'
        custody.vacant('network', network)
        identifier = docker.call('network', 'create', '--internal', '--label', LABEL+'='+token, network)
        custody.record('network', identifier)
        volumes = {}
        for role in ('work','server','app','observer'):
            name = prefix+'-'+role
            custody.vacant('volume', name)
            identifier = docker.call('volume', 'create', '--label', LABEL+'='+token, name)
            custody.record('volume', identifier)
            volumes[role] = name

        def container(role, image, command, mounts, uid='0:0', net='none', data=None):
            docker.stage={'setup':'SETUP','redis':'SERVER','probe':'PYTHON_PROBE','observer-probe':'OBSERVER_PROBE',
                          'java-probe':'JAVA_PROBE','restart-probe':'RESTART_PROBE'}[role]
            name = prefix+'-'+role
            custody.vacant('container', name)
            options = ['container','create','-i','--name',name,'--label',LABEL+'='+token,
                       '--user',uid,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true',
                       '--memory','128m' if role=='redis' else '256m','--cpus','0.5',
                       '--pids-limit','64' if role=='redis' else '128','--network',net,
                       '--tmpfs',('/tmp:rw,noexec,nosuid,size=16777216,uid=1000,gid=1000,mode=0700'
                                  if role=='redis' else '/tmp:rw,noexec,nosuid,size=16777216,mode=1777')]
            # Root setup needs only CHOWN/DAC_OVERRIDE for private per-reader copies.
            if role=='setup': options += ['--cap-add','CHOWN','--cap-add','DAC_OVERRIDE']
            if role=='redis': options += ['--network-alias','history-cache','--network-alias','invalid.synthetic']
            for mount in mounts: options += ['--mount',mount]
            identifier = docker.call(*options,'--entrypoint',command[0],image,*command[1:])
            custody.record('container',identifier)
            inspected=docker.inspect('container',identifier)
            policy=runtime_policy(inspected,role)
            receipt['resources'].append({'role':role,'id':identifier,'image_id':inspected['Image'],'policy':policy})
            if role=='redis':
                docker.call('container','start',identifier)
            else:
                output=docker.call('container','start','-a','-i',identifier,data=data)
                require(docker.inspect('container',identifier)['State']['ExitCode']==0,'helper failed')
                # Remove completed helpers before the next starts; max live containers = 2.
                return identifier,output
            return identifier,''

        def volume(role,target,ro=True):
            return 'type=volume,src='+volumes[role]+',dst='+target+(',readonly' if ro else '')
        def bind(relative,target):
            source=(ROOT/relative).resolve()
            require(source.is_file(),'source file required')
            return 'type=bind,src='+str(source)+',dst='+target+',readonly'
        setup,_=container('setup',args.helper_image,['bash','-s'],
                          [volume('work','/work',False),volume('server','/server',False),volume('app','/app',False),volume('observer','/observer',False),
                           bind(SOURCES[1],'/source/infra/history-cache/generate-local-credentials.sh')],data=SETUP)
        docker.call('container','rm',setup); custody.created.remove(('container',setup))
        receipt['assertions']['generated_private_pki_distinct_passwords']=True
        server,_=container('redis',IMAGE,['redis-server','/usr/local/etc/redis/redis.conf'],
                           [volume('server','/run/history-cache'),volume('server','/run/secrets'),
                            bind(SOURCES[2],'/usr/local/etc/redis/redis.conf'),bind(SOURCES[3],'/usr/local/bin/history-cache-health.sh')],uid='1000:1000',net=network)
        # Inspect actual mounted ownership as the server reader, without widening modes.
        docker.call('container','exec',server,'sh','-ec',
                    'test "$(id -u)" = 1000; for f in /run/history-cache/*; do test "$(stat -c %u:%a "$f")" = 1000:600; test -r "$f"; done')
        until=time.monotonic()+40
        while True:
            try:
                docker.call('container','exec',server,'sh','/usr/local/bin/history-cache-health.sh',timeout=5)
                break
            except GateError:
                require(time.monotonic()<until,'readiness timeout')
                time.sleep(1)
        probe,output=container('probe',args.helper_image,['python3','-B','-'],[volume('app','/credentials')],uid='1000:1000',net=network,data=PROBE)
        receipt['assertions'].update(json.loads(output))
        docker.call('container','rm',probe); custody.created.remove(('container',probe))
        observer_probe = PROBE.split('for kwargs in ')[0] + '''
with connect() as s:
 assert command(s,'AUTH','cache-observer',(root/'password').read_bytes())==b'+OK'
 assert command(s,'PING')==b'+PONG'
 for args in [('GET','armoney:payment-history:v1:synthetic-opaque'),('SET','armoney:payment-history:v1:synthetic-opaque','opaque'),('KEYS','*'),('CONFIG','GET','*')]:
  assert command(s,*args).startswith(b'-NOPERM')
 assert b'aof_enabled:0' in command(s,'INFO','persistence')
'''
        observer,_=container('observer-probe',args.helper_image,['python3','-B','-'],[volume('observer','/credentials')],uid='1000:1000',net=network,data=observer_probe)
        docker.call('container','rm',observer); custody.created.remove(('container',observer))
        receipt['assertions']['observer_acl']=True
        java_mounts=[volume('app','/credentials')]
        for name,path in args.java_files.items():
            java_mounts.append('type=bind,src='+str(path)+',dst=/proof/'+name+',readonly')
        java,output=container('java-probe',args.helper_image,
                              ['java','-cp','/proof/probe/probe.jar:/proof/lib/*','com.arman.bank.paymentservice.HistoryCacheOperationalProbe'],
                              java_mounts,uid='1000:1000',net=network)
        receipt['assertions'].update(json.loads(output))
        docker.call('container','rm',java); custody.created.remove(('container',java))
        receipt['assertions'].update(server_uid_1000=True,server_readonly=True,no_host_ports=True,readiness=True)
        # Actual Redis configuration, without mounting application credentials in exec argv.
        docker.call('container','exec',server,'sh','-ec',
                    'test "$(find /tmp -name "*.rdb" -o -name "*.aof" | wc -l)" = 0')
        receipt['assertions']['no_persistence_files']=True
        docker.call('container','stop','--time','5',server)
        docker.call('container','start',server)
        until=time.monotonic()+40
        while True:
            try:
                docker.call('container','exec',server,'sh','/usr/local/bin/history-cache-health.sh',timeout=5)
                break
            except GateError:
                require(time.monotonic()<until,'restart readiness timeout')
                time.sleep(1)
        restart_probe = PROBE.split('for kwargs in ')[0] + '''
with connect() as s:
 assert command(s,'AUTH','payment-history',(root/'password').read_bytes())==b'+OK'
 assert command(s,'GET','armoney:payment-history:v1:synthetic-opaque:restart') is None
'''
        container('restart-probe',args.helper_image,['python3','-B','-'],[volume('app','/credentials')],uid='1000:1000',net=network,data=restart_probe)
        receipt['assertions']['restart_discards_cache']=True
        require(receipt['sources']=={p:hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in SOURCES}, 'source changed during proof')
        receipt['status']='PASS'
    except Exception as error:
        receipt['failure'] = str(error) if isinstance(error,GateError) else type(error).__name__
        if isinstance(error,DockerFailure): receipt['failure_metadata']=error.metadata
        receipt['failure_container_states']=[]
        docker.stage='FAILURE_SNAPSHOT'
        for kind,identifier in custody.created:
            if kind!='container': continue
            try:
                obj=docker.inspect(kind,identifier)
                require((obj['Config'].get('Labels') or {}).get(LABEL)==token,'snapshot custody mismatch')
                receipt['failure_container_states'].append(dict(id=identifier,state=state_snapshot(obj),
                    cap_add=obj['HostConfig'].get('CapAdd') or [],user=obj['Config']['User'],memory_bytes=obj['HostConfig']['Memory']))
            except Exception:
                receipt['failure_container_states'].append(dict(id=identifier,state='UNAVAILABLE'))
    finally:
        docker.stage='CLEANUP'
        receipt['cleanup_failures']=custody.cleanup()
        receipt['cleanup_complete']=not receipt['cleanup_failures']
        if receipt['cleanup_failures']: receipt['status']='FAIL'
    return receipt


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--context',required=True)
    parser.add_argument('--expected-daemon-id',required=True)
    parser.add_argument('--helper-image',required=True)
    parser.add_argument('--receipt',type=Path,required=True)
    parser.add_argument('--java-bundle',type=Path,required=True)
    parser.add_argument('--java-manifest',type=Path,required=True)
    parser.add_argument('--bundle-sha256',required=True)
    parser.add_argument('--manifest-sha256',required=True)
    parser.add_argument('--revision',required=True)
    args=parser.parse_args()
    require(args.java_bundle.stat().st_size<=268435456 and args.java_manifest.stat().st_size<=65536,'oversized artifact')
    files=verify_bundle(args.java_bundle.read_bytes(),args.java_manifest.read_bytes(),args.bundle_sha256,args.manifest_sha256,args.revision)
    # Exclusive receipt creation prevents overwriting/adopting an earlier proof.
    with tempfile.TemporaryDirectory(prefix='armoney-history-probe-') as temporary, args.receipt.open('x',encoding='utf-8') as output:
        args.java_files={}
        for name,value in files.items():
            path=Path(temporary)/name
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(value)
            args.java_files[name]=path.resolve()
        receipt=run(args)
        json.dump(receipt,output,indent=2)
        output.write('\n')
    return 0 if receipt['status']=='PASS' else 1


if __name__=='__main__':
    raise SystemExit(main())
