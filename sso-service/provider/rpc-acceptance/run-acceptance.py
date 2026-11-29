"""Finite root custody runner. Read private files, operate only its fresh Compose project.

This source does not authorize execution. Call through scripts/run-sso-rpc-acceptance.sh
in the dedicated disposable CI daemon with the serialized runtime/build lease.
"""
import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import queue
import secrets
import signal
import stat
import subprocess
import tarfile
import threading
import time

ROOT = Path(__file__).resolve().parents[3]
IMAGES = ('POSTGRES', 'SSO', 'USER', 'SMS', 'AUTH', 'DRIVER', 'GATEWAY', 'CONTROLLER', 'CADDY', 'PYTHON')
ENVS = ('AUTH_DB', 'USER_DB', 'SSO_DB', 'SSO', 'USER', 'SMS', 'AUTH', 'AUTH_HISTORICAL', 'AUTH_MIGRATION', 'AUTH_MIGRATION_SECONDARY', 'AUTH_MIGRATION_PRIMARY_SECONDARY', 'CONTROLLER_MIGRATION', 'AUTH_SECONDARY', 'GATEWAY', 'CONTROLLER', 'DRIVER')
SERVICES = ('sso-service', 'user-service', 'auth-backend', 'auth-secondary', 'auth-service', 'rpc-probe', 'app-gateway',
            'production-controller', 'acceptance-edge', 'tools')
ALLOWED_NAMES = frozenset(('peer.properties', 'probe.properties', 'trust.p12', 'key.p12', 'ca.crt',
                          'http-trust.args', 'Caddyfile', 'server.crt', 'server.key', 'provision.json', 'acceptance.json', 'migration.json', 'control.key', 'smtp-sink.crt', 'smtp-sink.key', 'login-notice.json'))
RUNTIME_CASES = ('actual_authority_and_standard_oidc', 'real_enrollment_observation', 'real_code_session_observation',
                 'edge_http_private_path_denial', 'separate_authorization_and_token_budgets',
                 'shared_lookup_confirmation_budget_no_false_token', 'managed_session_cross_node_validation',
                 'verified_registration_sms_contact', 'managed_logout_cross_node_revocation',
                 'genuine_login_notice_starttls', 'login_notice_refresh_replay_exclusion',
                 'login_notice_concurrent_event_dedup', 'managed_cutover_legacy_admission_denied',
                 'genuine_historical_migration_decision',
                 'purpose_primary_readback_positive', 'purpose_primary_outage_ordinary_secondary_healthy')
PENDING = ('migration_v2_positive', 'untrusted_client_certificate', 'missing_client_certificate',
           'server_hostname_mismatch', 'session_expiry_removal', 'runtime_shutdown_recovery',
           'client_only_startup', 'listener_only_startup', 'enabled_augmentation_without_network',
           'historical_proof_direct_auth_rpc')


# Keycloak's minimal image has no tar. This script uses POSIX shell builtins only.
KEYCLOAK_IMPORT = r"""
PATH=/__no_external_commands
export PATH
umask 077
set -C
cd /run/armoney-rpc || exit 1
IFS= read -r version || exit 1
[ "$version" = ARMONEY_PRIVATE_V1 ] || exit 1
IFS= read -r count || exit 1
case "$count" in 1|2|3|4) ;; *) exit 1 ;; esac
n1= n2= n3= n4= d1= d2= d3= d4=
i=1
while [ "$i" -le "$count" ]; do
  IFS= read -r name || exit 1
  case "$name" in key.p12|trust.p12|ca.crt|ready) ;; *) exit 1 ;; esac
  [ "$name" != "$n1" ] && [ "$name" != "$n2" ] && [ "$name" != "$n3" ] && [ "$name" != "$n4" ] || exit 1
  IFS= read -r size || exit 1
  case "$size" in ''|*[!0-9]*|0[0-9]*) exit 1 ;; esac
  [ "${#size}" -le 5 ] && [ "$size" -le 16384 ] || exit 1
  IFS= read -r data || exit 1
  [ "${#data}" -eq "$((size * 5))" ] || exit 1
  rest=$data
  while [ -n "$rest" ]; do
    tail=${rest#?????}
    [ "$tail" != "$rest" ] || exit 1
    group=${rest%"$tail"}
    case "$group" in \\0[0-3][0-7][0-7]) ;; *) exit 1 ;; esac
    rest=$tail
  done
  case "$i" in 1) n1=$name; d1=$data ;; 2) n2=$name; d2=$data ;; 3) n3=$name; d3=$data ;; 4) n4=$name; d4=$data ;; esac
  i=$((i + 1))
done
IFS= read -r end || exit 1
[ "$end" = END ] || exit 1
extra=
if IFS= read -r extra || [ -n "$extra" ]; then exit 1; fi
for name in "$n1" "$n2" "$n3" "$n4"; do
  [ -z "$name" ] && continue
  [ ! -e "./$name" ] && [ ! -L "./$name" ] || exit 1
done
write_file() {
  [ -z "$1" ] && return 0
  printf '%b' "$2" > "./$1" || return 1
}
# Ready is always written last, after all frames and destinations were validated.
[ "$n1" = ready ] || write_file "$n1" "$d1" || exit 1
[ "$n2" = ready ] || write_file "$n2" "$d2" || exit 1
[ "$n3" = ready ] || write_file "$n3" "$d3" || exit 1
[ "$n4" = ready ] || write_file "$n4" "$d4" || exit 1
[ "$n1" != ready ] || write_file "$n1" "$d1" || exit 1
[ "$n2" != ready ] || write_file "$n2" "$d2" || exit 1
[ "$n3" != ready ] || write_file "$n3" "$d3" || exit 1
[ "$n4" != ready ] || write_file "$n4" "$d4" || exit 1
"""


def keycloak_payload(entries):
    require(type(entries) is dict and 1<=len(entries)<=4 and set(entries)<= {'key.p12','trust.p12','ca.crt','ready'})
    frames=[b'ARMONEY_PRIVATE_V1',str(len(entries)).encode('ascii')]
    for name,body in entries.items():
        require(type(body) is bytes and len(body)<=16384)
        encoded=''.join('\\0%03o'%value for value in body).encode('ascii')
        frames.extend((name.encode('ascii'),str(len(body)).encode('ascii'),encoded))
    return b'\n'.join((*frames,b'END'))+b'\n'


class Refused(Exception):
    pass


def require(value):
    if not value:
        raise Refused() from None


def private_file(path, directory, limit=65536):
    require(type(path) is str and re.fullmatch(r'[A-Za-z0-9_.-]{1,100}', path) is not None)
    target = directory / path
    info = target.lstat()
    require(stat.S_ISREG(info.st_mode) and not target.is_symlink() and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= limit)
    return target


def parse_manifest(path):
    require(os.name == 'posix' and path.is_absolute() and not path.is_symlink())
    directory = path.parent
    info = directory.lstat()
    require(directory.resolve() == directory and stat.S_ISDIR(info.st_mode) and not directory.is_symlink() and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o700)
    private_file(path.name, directory)
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result)
            result[key] = value
        return result
    data = json.loads(path.read_bytes(), object_pairs_hook=pairs)
    require(type(data) is dict and set(data) == {'version', 'isolated', 'source_revision', 'source_archive_sha256', 'images', 'built_sources', 'environments', 'inject'})
    require(type(data['version']) is int and data['version'] == 1 and data['isolated'] is True)
    require(type(data['source_revision']) is str and re.fullmatch(r'[0-9a-f]{40}', data['source_revision']) is not None)
    require(type(data['source_archive_sha256']) is str and re.fullmatch(r'[0-9a-f]{64}', data['source_archive_sha256']) is not None)
    require(type(data['images']) is dict and set(data['images']) == set(IMAGES))
    plan = json.loads((ROOT / 'sso-service/provider/rpc-acceptance/image-plan.json').read_bytes())
    require(type(data['built_sources']) is dict and set(data['built_sources']) == set(plan['root_built_roles']))
    require(all(type(value) is str and value == data['source_archive_sha256'] for value in data['built_sources'].values()))
    require(all(data['images'].get(role) == value for role, value in plan['external_images'].items()))
    for image in data['images'].values():
        require(type(image) is str and re.fullmatch(r'(?:[A-Za-z0-9./:_-]+@)?sha256:[0-9a-f]{64}', image) is not None)
    require(type(data['environments']) is dict and set(data['environments']) == set(ENVS))
    for value in data['environments'].values():
        private_file(value, directory)
    # Preserve Auth's strict inventory; absence alone selects the verified key/store fallback.
    for role in ('AUTH', 'SSO'):
        raw = (directory / data['environments'][role]).read_text(encoding='utf-8')
        values = {}
        for line in raw.splitlines():
            if not line or line.startswith('#'):
                continue
            key, separator, value = line.partition('=')
            require(separator and key not in values)
            if value.startswith("'") and value.endswith("'"):
                value = value[1:-1]
            values[key] = value
        passwords = [values.get(name) for name in ('RPC_TLS_TRUSTSTORE_PASSWORD', 'RPC_TLS_KEYSTORE_PASSWORD')]
        require(all(type(value) is str and 1 <= len(value) <= 4096 for value in passwords) and len(set(passwords)) == 2)
        if 'RPC_TLS_KEY_PASSWORD' in values:
            key_password = values['RPC_TLS_KEY_PASSWORD']
            require(1 <= len(key_password) <= 4096 and key_password not in passwords)
    require(type(data['inject']) is dict and set(data['inject']) == set(SERVICES))
    for entries in data['inject'].values():
        require(type(entries) is dict and len(entries) <= 16 and set(entries) <= ALLOWED_NAMES)
        for name, source in entries.items():
            private_file(source, directory, 1024 * 1024 if name.endswith('.p12') else 65536)
    require({'peer.properties', 'trust.p12', 'key.p12'} <= set(data['inject']['auth-service']))
    require({'probe.properties', 'trust.p12', 'key.p12'} <= set(data['inject']['rpc-probe']))
    require({'trust.p12', 'key.p12'} <= set(data['inject']['sso-service']))
    require({'Caddyfile', 'server.crt', 'server.key'} <= set(data['inject']['acceptance-edge']))
    require({'provision.json', 'acceptance.json', 'migration.json', 'control.key', 'ca.crt','smtp-sink.crt','smtp-sink.key','login-notice.json'} <= set(data['inject']['tools']))
    supplied = data['inject']['tools']
    acceptance = json.loads((directory / supplied['acceptance.json']).read_bytes(), object_pairs_hook=pairs)
    require(type(acceptance) is dict and all(acceptance.get(key) == 'https://fixture.local:8443'
        for key in ('origin', 'controller_origin', 'gateway_origin'))
        and acceptance.get('ca_file') == '/run/armoney-rpc/ca.crt')
    provision = json.loads((directory / supplied['provision.json']).read_bytes(), object_pairs_hook=pairs)
    require(type(provision) is dict and provision.get('expected_issuer') == 'https://fixture.local:8443/sso/realms/armoney')
    return data


def current_source():
    """Exact custody definition: clean worktree, HEAD40, SHA256(git -c core.autocrlf=false -c core.eol=lf archive --format=tar HEAD)."""
    def capture(arguments, limit):
        process = subprocess.Popen(['git', *arguments], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        watchdog = threading.Timer(60, process.kill)
        watchdog.start()
        try:
            output = process.stdout.read(limit + 1)
            if len(output) > limit:
                process.kill()
            require(process.wait(timeout=5) == 0 and len(output) <= limit)
            return output
        finally:
            watchdog.cancel()
            process.stdout.close()
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
    require(not capture(['status', '--porcelain', '--untracked-files=all'], 65536))
    revision = capture(['rev-parse', '--verify', 'HEAD'], 128).decode('ascii').strip()
    require(re.fullmatch(r'[0-9a-f]{40}', revision) is not None)
    process = subprocess.Popen(['git', '-c', 'core.autocrlf=false', '-c', 'core.eol=lf', 'archive', '--format=tar', 'HEAD'], cwd=ROOT,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    watchdog = threading.Timer(90, process.kill)
    watchdog.start()
    digest = hashlib.sha256()
    try:
        while True:
            block = process.stdout.read(1024 * 1024)
            if not block:
                break
            digest.update(block)
        require(process.wait(timeout=5) == 0)
    finally:
        watchdog.cancel()
        process.stdout.close()
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
    require(capture(['rev-parse', '--verify', 'HEAD'], 128).decode('ascii').strip() == revision)
    require(not capture(['status', '--porcelain', '--untracked-files=all'], 65536))
    return revision, digest.hexdigest()


def verify_source(data):
    revision, archive = current_source()
    require(data['source_revision'] == revision and data['source_archive_sha256'] == archive
            and all(value == archive for value in data['built_sources'].values()))

def manual_guard(source):
    path = Path(os.environ.get('SSO_PROOF_CUSTODY_FILE', ''))
    spec = importlib.util.spec_from_file_location('sso_manual_custody', ROOT / 'sso-service/provider/rpc-acceptance/manual-custody.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.admit(path, os.environ, ROOT, source)

INJECT_OPERATIONS={'payload_validate','source_read','target_admission','tar_import','builtin_import','start_waiting_services'}
INJECT_ITEMS={'configuration','ready','provisioner','production_core','concurrency','runtime_cases','migration_prefinal','migration_complete','migration_witness','login_notice_witness','provider_email_witness'}
STDERR_CATEGORIES={'permission_denied','readonly_filesystem','executable_missing','container_not_running','container_missing','invalid_archive','unclassified'}


def command_stderr_category(buffers):
    text=bytes(buffers[1]).lower()
    patterns=(('permission_denied',(b'permission denied',b'operation not permitted')),
        ('readonly_filesystem',(b'read-only file system',b'rootfs is marked read-only')),
        ('executable_missing',(b'executable file not found',b'tar: not found',b'command not found')),
        ('container_not_running',(b'is not running',)),('container_missing',(b'no such container',)),
        ('invalid_archive',(b'invalid tar',b'invalid magic',b'short read')))
    return next((category for category,markers in patterns if any(marker in text for marker in markers)),'unclassified')


def closed_runtime_failure(error, current=None):
    metadata=error.metadata if isinstance(error,CommandFailure) else {}
    out={}
    for key in ('timeout','output_overflow','incomplete_stream'):
        if type(metadata.get(key)) is bool:out[key]=metadata[key]
    if type(metadata.get('exit_code')) is int and -65536<=metadata['exit_code']<=65535:out['exit_code']=metadata['exit_code']
    if metadata.get('stderr_category') in STDERR_CATEGORIES:out['stderr_category']=metadata['stderr_category']
    if isinstance(error,Refused):out['category']='guard_rejected'
    elif isinstance(error,CommandFailure):out['category']='CommandFailure'
    elif type(error).__name__ in ('FileNotFoundError','PermissionError','OSError','KeyError','ValueError'):out['category']=type(error).__name__
    else:out['category']='OtherException'
    detail=metadata.get('injection',current)
    if type(detail) is dict:
        if detail.get('service') in (*SERVICES,'NONE'):out['service']=detail['service']
        if detail.get('operation') in INJECT_OPERATIONS:out['operation']=detail['operation']
        if detail.get('item') in INJECT_ITEMS:out['item']=detail['item']
    return out


def sanitized_child_receipts(buffers):
    phases={'rpc_acceptance_wrapper','synthetic_rpc_bundle','sso_rpc_acceptance'}
    checkpoints={'admission','bundle_directory','generation','acceptance','cleanup','material','bundle_write','driver_distribution','pki','source_custody',
        'custody','images','augmentation','create','inject','provision','runtime','probe','authority_budgets'}
    categories={'command_failed','cleanup_failed','ValueError','OSError','KeyError','TimeoutExpired','FileNotFoundError','PermissionError','OtherException','guard_rejected','CommandFailure'}
    records=[]
    for line in bytes(buffers[0]).splitlines():
        if len(line)>8192:continue
        try: value=json.loads(line)
        except Exception:continue
        if type(value) is not dict or type(value.get('phase')) is not str or type(value.get('status')) is not str or value['phase'] not in phases or value['status'] not in ('not_verified','cleanup_failed'):continue
        row={'phase':value['phase'],'status':value['status']}
        if type(value.get('checkpoint')) is str and value['checkpoint'] in checkpoints:row['checkpoint']=value['checkpoint']
        if type(value.get('category')) is str and value['category'] in categories:row['category']=value['category']
        if type(value.get('service')) is str and value['service'] in (*SERVICES,'NONE'):row['service']=value['service']
        if type(value.get('operation')) is str and value['operation'] in INJECT_OPERATIONS:row['operation']=value['operation']
        if type(value.get('item')) is str and value['item'] in INJECT_ITEMS:row['item']=value['item']
        if type(value.get('stderr_category')) is str and value['stderr_category'] in STDERR_CATEGORIES:row['stderr_category']=value['stderr_category']
        if type(value.get('exit_code')) is int and -65536<=value['exit_code']<=65535:row['exit_code']=value['exit_code']
        for key in ('timeout','output_overflow','incomplete_stream'):
            if type(value.get(key)) is bool:row[key]=value[key]
        records.append(row)
    return records[-8:]


def classify_build_output(streams):
    """Static labels from transient bounded output; never expose matched text."""
    text=b'\n'.join(bytes(value) for value in streams).lower()
    categories=(
        ('context_input', (b'failed to compute cache key', b'copy failed:', b'failed to calculate checksum')),
        ('dependency_resolution', (b'could not resolve all', b'could not resolve ', b'could not get resource', b'plugin [id:')),
        ('wrapper_distribution_timeout', (b'downloading from https://services.gradle.org/distributions/gradle-8.14.3-bin.zip failed: timeout',)),
        ('network_resolution', (b'temporary failure in name resolution', b'unknownhostexception', b'network is unreachable')),
        ('gradle_configuration', (b'a problem occurred configuring', b'a problem occurred evaluating', b'project directory does not exist')),
        ('java_compilation', (b'compilation failed', b'error: cannot find symbol', b'error: package ')),
        ('test_failure', (b'there were failing tests',)),
        ('archive_inventory', (b'provider class inventory rejected', b'unexpected provider', b'provider artifact inventory')),
        ('keycloak_augmentation', (b'failed to run \'build\' command', b'failed to start quarkus')),
    )
    return next((name for name, patterns in categories if any(pattern in text for pattern in patterns)), 'unclassified')


def classify_build_stage(streams):
    text=b'\n'.join(bytes(value) for value in streams).lower()
    # Only exact reviewed commands/task identifiers are emitted, never captured names.
    candidates={
        'gradle_wrapper_distribution': b'downloading https://services.gradle.org/distributions/gradle-8.14.3-bin.zip',
        'provider_package': b'run bash sso-service/provider/package-provider.sh',
        'keycloak_augmentation': b'/opt/keycloak/bin/kc.sh build',
        'provider_tests': b'> task :test',
        'provider_shadow_archive': b'> task :shadowjar',
        'provider_compile': b'> task :compilejava',
        'platform_compile': b'> task :arman-bank:platform-runtime:compilejava',
        'auth_wire_generation': b':rpc-contracts:auth:generateproto',
        'sso_wire_generation': b':rpc-contracts:sso:generateproto',
    }
    found=[(text.rfind(marker),name) for name,marker in candidates.items() if marker in text]
    return max(found)[1] if found else 'unclassified'


class CommandFailure(Exception):
    """Finite command facts only; never command text or captured private output."""
    def __init__(self, code=None, timeout=False, output_overflow=False, incomplete_stream=False):
        super().__init__('Bounded subprocess failed')
        self.metadata = {'exit_code': code, 'timeout': timeout, 'output_overflow': output_overflow,
                         'incomplete_stream': incomplete_stream}


class Runner:
    def __init__(self, manifest, directory, manual=None):
        self.data, self.directory = manifest, directory
        self.manual = manual
        self.source_identity = (manifest['source_revision'], manifest['source_archive_sha256'])
        self.execution_kind = 'manual-owned-dind' if manual is not None else 'github-actions'
        self.project = manual['acceptance_project'] if manual is not None else 'armoney-rpc-ci-' + secrets.token_hex(16)
        self.environment = {key: value for key, value in os.environ.items()
            if not key.startswith(('COMPOSE_', 'RPC_ACCEPTANCE_'))}
        self.environment['COMPOSE_PROJECT_NAME'] = self.project
        for key, value in manifest['images'].items():
            self.environment['RPC_ACCEPTANCE_' + key + '_IMAGE'] = value
        for key, value in manifest['environments'].items():
            self.environment['RPC_ACCEPTANCE_' + key + '_ENV'] = str(directory / value)
        self.compose = ['docker', 'compose', '--project-name', self.project, '--file', str(ROOT / 'compose.sso-rpc-acceptance.yaml')]
        self.created = False
        self.cases = []
        self.phase = 'images'
        self.current_operation=None

    def call(self, arguments, timeout=60, payload=None, build_diagnostics=False, child_diagnostics=False):
        if self.manual is not None:
            admitted = manual_guard(self.source_identity)
            require(admitted['acceptance_project'] == self.project and admitted['inner_daemon_id'] == self.manual['inner_daemon_id'])
        # Neither successful output nor private failure text is printed automatically.
        process = subprocess.Popen(arguments, cwd=ROOT, env=self.environment,
            stdin=subprocess.PIPE if payload is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        buffers = [bytearray(), bytearray()]
        overflow = threading.Event()
        def read(stream, index):
            try:
                while True:
                    block = stream.read(8192)
                    if not block:
                        return
                    available = 131073 - len(buffers[index])
                    buffers[index].extend(block[:max(0, available)])
                    if len(buffers[index]) > 131072:
                        overflow.set()
                        process.kill()
                        return
            finally:
                stream.close()
        threads = [threading.Thread(target=read, args=(process.stdout, 0), daemon=True),
                   threading.Thread(target=read, args=(process.stderr, 1), daemon=True)]
        if payload is not None:
            def write():
                try:
                    process.stdin.write(payload)
                except (OSError, ValueError):
                    pass
                finally:
                    process.stdin.close()
            threads.append(threading.Thread(target=write, daemon=True))
        for thread in threads:
            thread.start()
        try:
            code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            code = process.wait(timeout=10)
            failure=CommandFailure(code, timeout=True, output_overflow=overflow.is_set())
            failure.metadata['stderr_category']=command_stderr_category(buffers)
            if getattr(self,'current_operation',None) is not None:failure.metadata['injection']=dict(self.current_operation)
            raise failure from None
        except BaseException:
            process.kill()
            process.wait(timeout=10)
            raise
        finally:
            for thread in threads:
                thread.join(timeout=2)
        if code != 0 or overflow.is_set() or any(thread.is_alive() for thread in threads):
            failure=CommandFailure(code, output_overflow=overflow.is_set(), incomplete_stream=any(thread.is_alive() for thread in threads))
            failure.metadata['stderr_category']=command_stderr_category(buffers)
            if getattr(self,'current_operation',None) is not None:failure.metadata['injection']=dict(self.current_operation)
            if child_diagnostics:failure.metadata['child_receipts']=sanitized_child_receipts(buffers)
            if build_diagnostics:
                failure.metadata['build_failure_category']=classify_build_output(buffers)
                failure.metadata['build_failure_stage']=classify_build_stage(buffers)
            raise failure
        return bytes(buffers[0])

    def duplex(self, arguments, exchanges, timeout):
        """Fixed-state private tools channel: context remains in child memory only."""
        allowed={'HISTORICAL_READY','MANAGED_READY','BASELINE_COMPLETE','DELIVERY_CLOSED',
                 'PURPOSE_READS_READY','PRIMARY_RESTORED','CUTOVER_COMPLETE',
                 'MIGRATION_DELIVERY_READY','PRIMARY_STOPPED','COMPLETE'}
        require(type(timeout) in (int,float) and 0<timeout<=900)
        require(all(expected in allowed and answer in allowed for expected,_,answer in exchanges))
        verify_source(self.data)
        if self.manual is not None:
            admitted=manual_guard(self.source_identity)
            require(admitted['acceptance_project']==self.project and admitted['inner_daemon_id']==self.manual['inner_daemon_id'])
        deadline=time.monotonic()+timeout
        completed=False
        tools_id=self.cid('tools')
        process=subprocess.Popen(arguments,cwd=ROOT,env=self.environment,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        messages=queue.Queue(maxsize=16)
        invalid=threading.Event()
        def receive():
            try:
                while True:
                    raw=process.stdout.readline(65)
                    if not raw: return
                    if len(raw)>64 or not raw.endswith(b'\n'):
                        invalid.set();process.kill();return
                    try: signal=raw[:-1].decode('ascii')
                    except UnicodeError: invalid.set();process.kill();return
                    if signal not in allowed:
                        invalid.set();process.kill();return
                    try: messages.put_nowait(signal)
                    except queue.Full: invalid.set();process.kill();return
            except Exception:
                invalid.set()
                if process.poll() is None:process.kill()
            finally: process.stdout.close()
        def discard():
            total=0
            try:
                while True:
                    raw=process.stderr.read(8192)
                    if not raw:return
                    total+=len(raw)
                    if total>131072:invalid.set();process.kill();return
            except Exception:
                invalid.set()
                if process.poll() is None:process.kill()
            finally:process.stderr.close()
        threads=[threading.Thread(target=receive,daemon=True),threading.Thread(target=discard,daemon=True)]
        for thread in threads:thread.start()
        try:
            for expected,mutation,answer in exchanges:
                require(messages.get(timeout=max(0.001,deadline-time.monotonic()))==expected and not invalid.is_set())
                verify_source(self.data)
                if self.manual is not None:manual_guard(self.source_identity)
                require(time.monotonic()<deadline)
                mutation(deadline)
                require(time.monotonic()<deadline)
                process.stdin.write((answer+'\n').encode('ascii'));process.stdin.flush()
            require(messages.get(timeout=max(0.001,deadline-time.monotonic()))=='COMPLETE' and not invalid.is_set())
            process.stdin.close()
            require(process.wait(timeout=max(0.001,deadline-time.monotonic()))==0)
            for thread in threads:thread.join(timeout=min(2,max(0.001,deadline-time.monotonic())))
            require(time.monotonic()<deadline and messages.empty() and not invalid.is_set() and not any(thread.is_alive() for thread in threads))
            completed=True
        finally:
            if process.poll() is None:process.kill();process.wait(timeout=10)
            if not process.stdin.closed:process.stdin.close()
            for thread in threads:thread.join(timeout=2)
            if not completed:self.stop_duplex_tools(tools_id)
        require(not invalid.is_set() and not any(thread.is_alive() for thread in threads))

    def stop_duplex_tools(self, expected):
        # Re-admit exact project ownership before destroying private process memory.
        identifier=self.cid('tools')
        require(identifier==expected)
        self.call(['docker','stop','--time','5',identifier],timeout=15)

    def cid(self, service):
        value = self.call(self.compose + ['ps', '-aq', service]).decode('ascii').strip()
        require(re.fullmatch(r'[0-9a-f]{12,64}', value) is not None)
        # Check ownership again before exec/copy rather than accepting an arbitrary container ID.
        owner = self.call(['docker', 'inspect', '--format', '{{index .Config.Labels "com.docker.compose.project"}}', value]).decode('ascii').strip()
        require(owner == self.project)
        return value

    def injection_operation(self,service,operation,item='configuration'):
        require(service in (*SERVICES,'NONE') and operation in INJECT_OPERATIONS and item in INJECT_ITEMS)
        self.current_operation={'service':service,'operation':operation,'item':item}

    def inject_bytes(self, service, entries, item='configuration'):
        require(type(service) is str and service in SERVICES and type(entries) is dict and len(entries)<=16)
        self.injection_operation(service,'payload_validate',item)
        if service=='sso-service':
            payload=keycloak_payload(entries)
            self.injection_operation(service,'target_admission',item)
            identifier=self.cid(service)
            self.injection_operation(service,'builtin_import',item)
            output=self.call(['docker','exec','-i','--user','1000:1000',identifier,'/bin/sh','-c',KEYCLOAK_IMPORT],payload=payload)
            require(output==b'')
            self.current_operation=None
            return
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode='w') as tar:
            for name, body in entries.items():
                require(type(name) is str and name not in ('.','..') and re.fullmatch(r'[A-Za-z0-9_.-]{1,100}', name) is not None
                    and type(body) is bytes and len(body) <= 1024 * 1024)
                info = tarfile.TarInfo(name)
                info.uid = info.gid = 1000
                info.mode, info.size = 0o600, len(body)
                tar.addfile(info, io.BytesIO(body))
        self.injection_operation(service,'target_admission',item)
        identifier=self.cid(service)  # Re-admit exact project ownership before exec.
        self.injection_operation(service,'tar_import',item)
        self.call(['docker','exec','-i','--user','1000:1000',identifier,'tar','-xf','-','-C','/run/armoney-rpc'],payload=archive.getvalue())
        self.current_operation=None

    def inject(self, service, entries):
        self.inject_bytes(service, {name: (self.directory / source).read_bytes() for name, source in entries.items()})

    def release(self, service):
        self.inject_bytes(service, {'ready': b'disposable-ready\n'},item='ready')

    def source(self, source, destination):
        items={'provision.py':'provisioner','test_production_provider_acceptance.py':'production_core',
            'test_production_provider_concurrency.py':'concurrency','runtime-cases.py':'runtime_cases',
            'test_production_provider_prefinal_migration.py':'migration_prefinal','test_production_provider_complete_migration.py':'migration_complete',
            'migration-witness.py':'migration_witness','login-notice-witness.py':'login_notice_witness','provider-email-witness.py':'provider_email_witness'}
        require(destination in items)
        self.injection_operation('tools','source_read',items[destination])
        self.inject_bytes('tools', {destination: source.read_bytes()},item=items[destination])

    def wait_for_injection(self):
        # Image-original Main processes wait until their tmpfs is mounted and fully populated.
        mapping = {'sso-service': 'SSO', 'auth-backend': 'AUTH', 'auth-secondary': 'AUTH', 'user-service': 'USER',
                   'app-gateway': 'GATEWAY', 'production-controller': 'CONTROLLER',
                   'auth-service': 'DRIVER', 'rpc-probe': 'DRIVER', 'acceptance-edge': 'CADDY'}
        overrides = {}
        wait = 'i=0; while [ ! -f /run/armoney-rpc/ready ]; do i=$((i+1)); [ "$i" -lt 300 ]; sleep 1; done; exec "$@"'
        wait = wait.replace('$', '$$')  # Compose must preserve the shell's own variables.
        for service, role in mapping.items():
            if service == 'acceptance-edge':
                original = ['caddy', 'run', '--config', '/run/armoney-rpc/Caddyfile', '--adapter', 'caddyfile']
            else:
                image = self.data['images'][role]
                entry = json.loads(self.call(['docker', 'image', 'inspect', '--format', '{{json .Config.Entrypoint}}', image])) or []
                command = json.loads(self.call(['docker', 'image', 'inspect', '--format', '{{json .Config.Cmd}}', image])) or []
                require(type(entry) is list and type(command) is list)
                original = entry + command
                if service == 'production-controller':
                    require(original[0]=='java')
                    original.insert(1,'@/run/armoney-rpc/http-trust.args')
                if service == 'sso-service':
                    original = entry + ['start', '--optimized']
                elif service in ('auth-service', 'rpc-probe'):
                    original = entry + ['/run/armoney-rpc/' + ('peer.properties' if service == 'auth-service' else 'probe.properties')]
            require(0 < len(original) <= 64 and all(type(arg) is str and 0 < len(arg) <= 4096
                    and all(32 <= ord(char) < 127 for char in arg) for arg in original))
            overrides[service] = {'entrypoint': ['/bin/sh', '-ec', wait, 'rpc-private-injection', *[arg.replace('$', '$$') for arg in original]], 'command': []}
        path = self.directory / 'runtime-entrypoints.json'
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'w') as stream:
            json.dump({'services': overrides}, stream, separators=(',', ':'))
        self.compose.extend(['--file', str(path)])

    def tools(self, *arguments, timeout=60):
        return self.call(['docker', 'exec', self.cid('tools'), 'python', '-B', *arguments], timeout)

    def ready(self, url, deadline=None):
        # Only fixed local read-only readiness requests can retry. No mutation is retried.
        require(url in ('http://sso-service:8080/sso/realms/master', 'http://auth-backend:8080/ready', 'http://auth-secondary:8080/ready',
                        'http://user-service:8080/ready', 'http://sms-sandbox:8080/health/ready', 'http://sso-service:8080/sso/realms/armoney/armoney-status/rpc-ready'))
        code = 'import urllib.request,time\nu=urllib.request.build_opener(urllib.request.ProxyHandler({}))\nfor i in range(90):\n try:\n  r=u.open(' + repr(url) + ',timeout=2); ok=r.status==200; r.close()\n  if ok: raise SystemExit(0)\n except Exception: pass\n time.sleep(1)\nraise SystemExit(1)'
        self.tools('-c', code, timeout=280 if deadline is None else min(280,max(0.001,deadline-time.monotonic())))

    def restart_phase(self, name, services, deadline):
        require(name in ('managed','migration_delivery','decision_primary'))
        require(time.monotonic()<deadline)
        selections={
            'managed': {'auth-backend':'AUTH_MIGRATION','auth-secondary':'AUTH_MIGRATION_SECONDARY'},
            'migration_delivery': {'auth-backend':'AUTH_MIGRATION_PRIMARY_SECONDARY','auth-secondary':'AUTH_MIGRATION_SECONDARY','production-controller':'CONTROLLER_MIGRATION'},
            'decision_primary': {'auth-backend':'AUTH_MIGRATION'},
        }[name]
        require(set(services)==set(selections))
        verify_source(self.data)
        self.call(self.compose+['stop','--timeout','20',*services],timeout=min(90,max(1,deadline-time.monotonic())))
        self.call(self.compose+['rm','-f',*services],timeout=min(60,max(1,deadline-time.monotonic())))
        path=self.directory/('phase-'+name+'-'+secrets.token_hex(8)+'.json')
        descriptor=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(descriptor,'w') as stream:
            json.dump({'services':{service:{'env_file':[str(self.directory/self.data['environments'][role])]} for service,role in selections.items()}},stream,separators=(',',':'))
        self.compose.extend(['--file',str(path)])
        self.call(self.compose+['--profile','controller','up','--no-build','--no-deps','-d',*services],timeout=min(90,max(1,deadline-time.monotonic())))
        for service in services:
            self.inject(service,self.data['inject'][service]);self.release(service)
        for service in services:
            if service in ('auth-backend','auth-secondary'):self.ready('http://'+service+':8080/ready',deadline)
        require(time.monotonic()<deadline)

    def execute(self):
        verify_source(self.data)
        require(not self.call(['docker', 'ps', '-aq', '--filter', 'label=com.docker.compose.project=' + self.project]).strip())
        for image in self.data['images'].values():
            observed = self.call(['docker', 'image', 'inspect', '--format', '{{.Id}}', image]).decode('ascii').strip()
            require(re.fullmatch(r'sha256:[0-9a-f]{64}', observed) is not None)
        self.phase = 'augmentation'
        plan = json.loads((ROOT / 'sso-service/provider/rpc-acceptance/image-plan.json').read_bytes())
        label = plan['source_label']
        require(re.fullmatch(r'[a-z0-9.-]{1,64}', label) is not None)
        for role, expected in self.data['built_sources'].items():
            observed = self.call(['docker', 'image', 'inspect', '--format', '{{index .Config.Labels "' + label + '"}}', self.data['images'][role]]).decode('ascii').strip()
            require(observed == expected)
            observed_revision = self.call(['docker', 'image', 'inspect', '--format', '{{index .Config.Labels "io.armoney.source.revision"}}', self.data['images'][role]]).decode('ascii').strip()
            require(observed_revision == self.data['source_revision'])
        verify_source(self.data)
        # Actual packaged provider augmentation; no network, realm or persisted data.
        self.call(['docker', 'run', '--rm', '--network', 'none', '--cap-drop', 'ALL',
            '--security-opt', 'no-new-privileges:true', '--label', 'com.docker.compose.project=' + self.project, '--label', 'com.docker.compose.service=augmentation', self.data['images']['SSO'], 'build', '--db=postgres'], timeout=240)
        self.cases.append('packaged_augmentation_default_off')
        self.wait_for_injection()
        profiles = ['--profile', 'prepare', '--profile', 'runtime', '--profile', 'probe', '--profile', 'controller']
        verify_source(self.data)
        self.phase = 'create'
        self.created = True
        self.call(self.compose + profiles + ['create', '--no-build'], timeout=120)
        self.phase = 'inject'
        # Start waiting shells first so every private tmpfs mount exists before injection.
        self.tools_deadline=time.monotonic()+900
        self.injection_operation('NONE','start_waiting_services')
        self.call(self.compose + profiles + ['up', '--no-build', '-d', 'sso-prepare', 'tools', 'user-service', 'auth-backend', 'auth-secondary', 'sms-sandbox', 'auth-service', 'app-gateway', 'production-controller', 'acceptance-edge', 'rpc-probe'], timeout=180)
        self.current_operation=None
        for service, entries in self.data['inject'].items():
            if service != 'sso-service':
                self.inject(service, entries)
        fixture = ROOT / 'sso-service/provider/acceptance-fixture'
        self.source(ROOT / 'scripts/provision-production-provider-fixture.py', 'provision.py')
        self.source(fixture / 'test_production_provider_acceptance.py', 'test_production_provider_acceptance.py')
        self.source(fixture / 'test_production_provider_concurrency.py', 'test_production_provider_concurrency.py')
        self.source(ROOT / 'sso-service/provider/rpc-acceptance/runtime-cases.py', 'runtime-cases.py')
        for module in ('test_production_provider_prefinal_migration.py','test_production_provider_complete_migration.py'):
            self.source(fixture/module,module)
        self.source(ROOT/'sso-service/provider/rpc-acceptance/migration-witness.py','migration-witness.py')
        self.source(ROOT/'sso-service/provider/rpc-acceptance/login-notice-witness.py','login-notice-witness.py')
        self.source(ROOT/'sso-service/provider/rpc-acceptance/provider-email-witness.py','provider-email-witness.py')
        for service in ('user-service', 'auth-backend'):
            self.release(service)
        self.ready('http://sms-sandbox:8080/health/ready')
        self.phase = 'provision'
        self.ready('http://sso-service:8080/sso/realms/master')
        self.tools('-c', "import socket; s=socket.socket(); s.settimeout(2); result=s.connect_ex(('sso-service',9090)); s.close(); raise SystemExit(0 if result != 0 else 1)")
        self.cases.append('disabled_runtime_has_no_rpc_listener')
        self.tools('/run/armoney-rpc/provision.py', '--input', '/run/armoney-rpc/provision.json', '--result', '/tmp/provision-result.json', timeout=120)
        self.call(self.compose + ['stop', '--timeout', '20', 'sso-prepare'])
        self.call(self.compose + ['rm', '-f', 'sso-prepare'])
        verify_source(self.data)
        self.phase = 'runtime'
        self.call(self.compose + profiles + ['up', '--no-build', '-d', 'sso-service'], timeout=90)
        self.inject('sso-service', self.data['inject']['sso-service'])
        self.peer_deadline=min(self.tools_deadline,time.monotonic()+900)
        for service in ('auth-service', 'sso-service', 'app-gateway', 'acceptance-edge'):
            self.release(service)
        self.ready('http://auth-backend:8080/ready')
        self.ready('http://user-service:8080/ready')
        self.ready('http://sso-service:8080/sso/realms/armoney/armoney-status/rpc-ready')
        self.cases.append('fresh_realm_runtime_listener_ready')
        self.release('production-controller')
        self.release('rpc-probe')
        self.phase = 'probe'
        probe = self.cid('rpc-probe')
        exit_code = self.call(['docker', 'wait', probe], timeout=60).decode('ascii').strip()
        require(exit_code == '0')
        probe_output = self.call(['docker', 'logs', '--tail', '20', probe])
        require(b'{"phase":"sso_rpc_transport_probe","status":"scoped_passed","cases":5}' in probe_output)
        self.cases.append('mtls_health_schema_and_wrong_purpose_key')
        self.phase = 'authority_budgets'
        exchanges=[
            ('HISTORICAL_READY',lambda deadline:self.restart_phase('managed',('auth-backend','auth-secondary'),deadline),'CUTOVER_COMPLETE'),
            ('BASELINE_COMPLETE',lambda deadline:self.restart_phase('migration_delivery',('auth-backend','auth-secondary','production-controller'),deadline),'MIGRATION_DELIVERY_READY'),
            ('DELIVERY_CLOSED',lambda deadline:self.restart_phase('decision_primary',('auth-backend',),deadline),'PRIMARY_RESTORED'),
            ('PURPOSE_READS_READY',lambda deadline:self.call(self.compose+['stop','--timeout','20','auth-backend'],timeout=min(40,max(1,deadline-time.monotonic()))),'PRIMARY_STOPPED')]
        try:
            self.duplex(['docker','exec','-i',self.cid('tools'),'python','-B','/run/armoney-rpc/runtime-cases.py',
                '--input','/run/armoney-rpc/acceptance.json','--control-key','/run/armoney-rpc/control.key','--phased','--deadline',str(self.peer_deadline)],exchanges,timeout=min(900,self.peer_deadline-time.monotonic()))
        finally:
            # Restoration is required even if the witness fails after stopping PRIMARY.
            self.restart_phase('decision_primary',('auth-backend',),time.monotonic()+120)
        self.cases.extend(RUNTIME_CASES)
        return {'phase': 'sso_rpc_acceptance', 'status': 'scoped_passed', 'execution_kind': self.execution_kind, 'github_ci_green': False, 'source_revision': self.data['source_revision'],
                'source_archive_sha256': self.data['source_archive_sha256'], 'cases': self.cases, 'pending': list(PENDING), 'whole_issue_complete': False}

    def cleanup(self):
        if self.created:
            self.call(self.compose + ['--profile', 'prepare', '--profile', 'runtime', '--profile', 'probe', '--profile', 'controller', 'down', '--volumes', '--remove-orphans', '--timeout', '20'], timeout=90)
        remaining = self.call(['docker', 'ps', '-aq', '--filter', 'label=com.docker.compose.project=' + self.project]).decode('ascii').split()
        for container in remaining:
            require(re.fullmatch(r'[0-9a-f]{12,64}', container) is not None)
            owner = self.call(['docker', 'inspect', '--format', '{{index .Config.Labels "com.docker.compose.project"}}', container]).decode('ascii').strip()
            require(owner == self.project)
            self.call(['docker', 'rm', '-f', container])
        require(not self.call(['docker', 'ps', '-aq', '--filter', 'label=com.docker.compose.project=' + self.project]).strip())


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--manifest', required=True)
    args = parser.parse_args()
    def interrupted(signum, frame):
        raise Refused() from None
    signal.signal(signal.SIGTERM, interrupted)
    runner, receipt = None, {'phase': 'sso_rpc_acceptance', 'status': 'not_verified', 'whole_issue_complete': False}
    try:
        require(os.environ.get('CI') == 'true'
                and os.environ.get('ARMONEY_DISPOSABLE_CI') == 'true'
                and os.environ.get('DOCKER_HOST') == 'unix:///run/inner-docker/docker.sock'
                and not os.environ.get('DOCKER_CONTEXT') and not os.environ.get('COMPOSE_FILE'))
        path = Path(args.manifest)
        data = parse_manifest(path)
        if os.environ.get('GITHUB_ACTIONS') == 'true':
            require(not os.environ.get('SSO_PROOF_CUSTODY_FILE'))
            manual = None
        else:
            manual = manual_guard((data['source_revision'], data['source_archive_sha256']))
        runner = Runner(data, path.parent, manual)
        receipt = runner.execute()
    except Exception as error:
        receipt.update(closed_runtime_failure(error,getattr(runner,'current_operation',None)))
        receipt['checkpoint'] = runner.phase if runner is not None else 'custody'
    finally:
        if runner is not None:
            try:
                runner.cleanup()
            except Exception:
                receipt = {'phase': 'sso_rpc_acceptance', 'status': 'cleanup_failed', 'whole_issue_complete': False}
    print(json.dumps(receipt, separators=(',', ':')))
    return 0 if receipt['status'] == 'scoped_passed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
