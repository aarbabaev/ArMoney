#!/usr/bin/env python3
"""Root-owned disposable replica proof with explicit legacy and managed modes.

Financial assertions and guarded clearing SQL belong exclusively to the independent
replicated-runtime acceptance module. Missing full cases always remain non-PASS.
"""
import ast
import datetime
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import threading
import urllib.error
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[1]
HOST = 'unix:///run/inner-docker/docker.sock'
JAVA = ('app-gateway', 'auth-service', 'user-service', 'wallet-service', 'payment-service', 'ledger-service')
PAIRS = {'app-gateway': ('gateway-g1','gateway-g2'), 'auth-service': ('auth-a','auth-b'),
         'user-service': ('user-a','user-b'), 'wallet-service': ('wallet-a','wallet-b'),
         'payment-service': ('payment-a','payment-b'), 'ledger-service': ('ledger-a','ledger-b'),
         'ai-assistant-service': ('assistant-a','assistant-b')}
CASES = ('financial-failover','replica-eligibility','shared-auth-quota','assistant-owner-quota',
         'redis-owner-capacity','redis-uncertainty','drain-and-origin','purpose-isolation')
LABEL = 'io.armoney.replica-process'
SELECTED_COMPOSE=('compose.yaml','compose.sso.yaml','compose.assistant.yaml','compose.private-rpc.yaml')
PRIVATE_STEPS=('GENERATE_RPC','GENERATE_QUOTA','SELECT_INPUTS','CHECK_REQUIRED_INPUTS','RESOLVE_SELECTED','RENDER_REPLICAS','INSPECT_FIXTURE_VOLUMES','EXTEND_QUOTA','CONFIGURE_TRANSPORT','NAME_RESOURCES')
private_render_step=None
last_command_failure=None
PINS = {
    'postgres': 'postgres@sha256:ef257d85f76e48da1c64832459b59fcaba1a4dac97bf5d7450c77753542eee94',
    'python': 'python@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e',
    'jre': 'eclipse-temurin@sha256:ccbad9e7cb84c27092b12c40a4143e5733e050db9c3784d84f632dcf423fb2ef',
    'pgvector': 'pgvector/pgvector:pg17@sha256:ac08538c6f8b9904c33c8224c5e5706dbe760aca29db1d096972b4052c22a75d',
    'sdk': 'mcr.microsoft.com/dotnet/sdk:10.0@sha256:e70cdb7f80b0348f5cb85f19a8f670fca061f033d57eed12fa003d58b0e06317',
    'aspnet': 'mcr.microsoft.com/dotnet/aspnet:10.0@sha256:222759b391a1aaf241166672c8f99b2d4ada452e7b5319f3c6e8f265a37b5ad4',
    'redis': 'redis@sha256:7958cfbb9d152f87dadfbc89f1b0b15938f0b81ff8982feb327476f4911935c3',
    'edge': 'caddy@sha256:6aeddd44c3078b0f9a35206472a11420648a79c184603ef95957d0a20044cb2b',
    'kafka': 'apache/kafka:4.3.1@sha256:77e3df9054047a88b520d0cc46e16696d3b22022e1d580aeccd2632df6532837',
    'netadmin': 'docker@sha256:3f3c01aaaebf7cce837356b688b7c059a4749f10bd7660dec7c58fc454a283f0',
    'gradle': 'gradle:8.14.3-jdk21@sha256:21bd311ed01360c189b8870c6b6e988199ff10f72d445d02fb39d3cff9da91d7',
    'keycloak': 'quay.io/keycloak/keycloak:26.7.4@sha256:82a77884f3af238beab1e7afd63b5f530e1b5c0590bd7aa60b40a40463e29b2c',
}

def need(value):
    if not value:
        raise RuntimeError('Replica process proof rejected; private details withheld')

def module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result

def common_functions():
    # Reuse definitions only. Never execute the old assistant acceptance main.
    body = (ROOT / 'scripts/run-assistant-process-ci.sh').read_text().split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]
    wanted = {'command','docker','source','canonical_source','image','safe_extract','copy_tree'}
    scope = dict(globals())
    nodes = [node for node in ast.parse(body).body if isinstance(node, ast.FunctionDef) and node.name in wanted]
    need(len(nodes) == len(wanted))
    exec(compile(ast.Module(body=nodes, type_ignores=[]), 'audited-proof-definitions', 'exec'), scope)
    scope['command']=checked_command
    return {name: scope[name] for name in wanted}

def private_step(name):
    global private_render_step,private_render_reason
    need(name in PRIVATE_STEPS);private_render_step=name;private_render_reason=None

def checked_command(args,timeout=90):
    global last_command_failure
    last_command_failure=None
    executable=Path(args[0]).name.lower()
    operation='PYTHON' if executable.startswith('python') else executable.upper() if executable in ('git','bash','docker') else 'OTHER'
    last_command_failure={'operation':operation,'exit_code':None}
    try:
        result=subprocess.run(args,cwd=ROOT,capture_output=True,text=True,timeout=timeout)
    except subprocess.TimeoutExpired:
        last_command_failure={'operation':operation,'exit_code':None};raise
    if result.returncode:
        last_command_failure={'operation':operation,'exit_code':result.returncode}
        raise subprocess.CalledProcessError(result.returncode,args)
    last_command_failure=None
    return result.stdout

def selected_required_inputs(env):
    # Only direct required variables in the four fixed selected inputs. Optional
    # ${NAME:-default} expressions remain the Compose implementation's concern.
    required=set()
    for name in SELECTED_COMPOSE:
        required.update(re.findall(r'\$\{([A-Z][A-Z0-9_]*):\?',(ROOT/name).read_text()))
    need(all(isinstance(env.get(name),str) and bool(env[name].strip()) for name in required))

def renderer_preflight(model,pair_keys):
    # Reuse the frozen pure topology validator with synthetic/nonexistent paths;
    # transform never reads those files or opens any service/database/socket.
    global private_render_reason
    private_render_reason=None
    renderer=module(ROOT/'scripts/render-replicated-runtime.py','replica_renderer_preflight')
    reasons={
        'Full private-RPC, SSO, assistant and edge model required':'INCOMPLETE_TOPOLOGY',
        'Already replicated or conflicting service model':'ALREADY_REPLICATED',
        'Four independent purpose keys of at least 32 characters required':'PAIR_KEY_SHAPE',
        'Replica purpose keys must be independent of existing credentials':'PAIR_KEY_ALIAS',
        'All replicated roles require enabled private gRPC':'RPC_SELECTION',
        'Resolved bank network mapping required':'BANK_NETWORK_MAPPING',
        'Unsupported fixed container/network/scale selection':'FIXED_NAMESPACE',
        'Replicated applications may not have writable named data volumes':'WRITABLE_APPLICATION_VOLUME',
        'Individual existing private-RPC mounts required':'RPC_MOUNT_SHAPE',
        'Edge variant must match the complete selected input model':'EDGE_VARIANT',
    }
    try:renderer.transform(model,Path('/synthetic-preflight-not-read'),pair_keys,'Caddyfile')
    except (ValueError,KeyError,TypeError) as error:
        private_render_reason=reasons.get(str(error),'RENDERER_CONTRACT')
        raise RuntimeError('Replica renderer contract rejected; private details withheld') from None


def private_failure(error):
    names={'RuntimeError','KeyError','ValueError','TypeError','OSError','PermissionError','FileNotFoundError','TimeoutExpired','CalledProcessError','KeyboardInterrupt'}
    result={'step':private_render_step,'exception_type':type(error).__name__ if type(error).__name__ in names else 'OTHER',
            'operation':(last_command_failure or {}).get('operation','SOURCE_GUARD'),'exit_code':(last_command_failure or {}).get('exit_code')}
    if globals().get('private_render_reason') is not None:result['reason']=private_render_reason
    return result

RUNTIME_STEPS=('PROBE_EXIT','MANAGED_READINESS','COMPOSE','CONTAINER_IDENTITY','RESOURCE_IDENTITY','ROW_IMAGE','ROW_CAPABILITIES','ROW_NETWORK','ROW_ALIASES','ROW_USER','ROW_ENVIRONMENT','ROW_COMMAND','ROW_MOUNTS','ROW_BINDS','ROW_TMPFS','RESOURCE_GRAPH','FIXTURE_IMAGE_VOLUMES','TOOL_ADMIT','TOOL_START','TOOL_EXIT','CLEANUP_INVENTORY','CLEANUP_CONTAINERS','CLEANUP_RESOURCES')
MANAGED_SUBPHASES=('historical','provision','sso_ready','controller_ready','managed_sender','probe','enroll_sender','managed_recipient','enroll_recipient','migration_delivery','migration','seal')
managed_readiness_role=None
managed_subphase=None
runtime_step=None
RUNTIME_ROLES=frozenset((*JAVA,'gateway-g2','auth-b','user-b','wallet-b','payment-b','ledger-b','ai-assistant-service','assistant-b','edge','sso-service','sso-auth-peer','production-controller','rpc-probe','provider-email-receiver','sms-sandbox','replica-proof-probe','redis-quota','fault-gateway','fault-assistant','auth-db','user-db','wallet-db','payment-db','ledger-db','assistant-db','sso-db'))
runtime_role=None

def runtime_checkpoint(step,role=None):
    global runtime_step,runtime_role
    need(step in RUNTIME_STEPS);runtime_step=step
    runtime_role=(role if role in RUNTIME_ROLES else 'OTHER') if role is not None else runtime_role if step.startswith('ROW_') else None

KAFKA_FORMAT_NODES=tuple('kafka-'+role+'-'+str(n)for role in ('controller','broker')for n in (1,2,3))
KAFKA_DIAG_OPERATIONS=('ps', 'inspect', 'volume', 'network', 'compose', 'create', 'start', 'stop', 'rm', 'unknown')
KAFKA_DIAG_SUBCOMMANDS=('ls', 'inspect', 'rm', 'create', 'run', 'up', 'config', 'none')
KAFKA_DIAG_ERROR_TYPES=('AuthorizationException', 'TopicAuthorizationException', 'GroupAuthorizationException', 'ClusterAuthorizationException', 'SSLHandshakeException', 'SslAuthenticationException', 'TimeoutException', 'NotEnoughReplicasException', 'NotEnoughReplicasAfterAppendException', 'ConfigException', 'IllegalArgumentException', 'AccessDeniedException')
KAFKA_DIAG_STAGES=('CLUSTER_ID', 'CONFIG', 'EMPTY_ROOT', 'INITIAL_CONTROLLERS', 'METADATA', 'OWNERSHIP', 'STORAGE_TOOL', 'UNKNOWN')
KAFKA_DIAG_REASONS=('CLUSTER_ID', 'EXISTING_IDENTITY', 'GROUP_NORMALIZATION', 'INITIAL_CONTROLLERS', 'KEYSTORE_ENCODING', 'NODE_CONFIGURATION', 'NODE_IDENTITY', 'NONEMPTY_STORAGE', 'NOT_DIRECTORY', 'OWNERSHIP', 'ROOT_INVENTORY', 'ROOT_REJECTED', 'UID_GID', 'UNCLASSIFIED')
KAFKA_DIAG_STORAGE_CATEGORIES=('OOM', 'DISK', 'PERMISSION', 'UNSUPPORTED_FLAG', 'INVALID_CONFIG', 'JAVA_RUNTIME', 'IO', 'KAFKA', 'UNKNOWN')
KAFKA_DIAG_GUARDS={'Container project mismatch': 'CONTAINER_PROJECT_MISMATCH', 'Unexpected service': 'UNEXPECTED_SERVICE', 'Unexpected container identity': 'UNEXPECTED_CONTAINER_IDENTITY', 'Unexpected Compose source': 'UNEXPECTED_COMPOSE_SOURCE', 'Invalid container ID': 'INVALID_CONTAINER_ID', 'Unsafe container configuration': 'UNSAFE_CONTAINER_CONFIGURATION', 'Unexpected persistent mount': 'UNEXPECTED_PERSISTENT_MOUNT', 'Foreign container network': 'FOREIGN_CONTAINER_NETWORK', 'Container replaced during acceptance': 'CONTAINER_REPLACED_DURING_ACCEPTANCE', 'Foreign data volume': 'FOREIGN_DATA_VOLUME', 'Read-only fixture bind required': 'READ_ONLY_FIXTURE_BIND_REQUIRED', 'Foreign source mount': 'FOREIGN_SOURCE_MOUNT', 'Foreign credentials mount': 'FOREIGN_CREDENTIALS_MOUNT', 'Project has not passed freshness check': 'PROJECT_HAS_NOT_PASSED_FRESHNESS_CHECK', 'Compose source changed during test': 'COMPOSE_SOURCE_CHANGED_DURING_TEST', 'Unknown fixture principal': 'UNKNOWN_FIXTURE_PRINCIPAL', 'Unexpected project volume': 'UNEXPECTED_PROJECT_VOLUME', 'Unexpected project network': 'UNEXPECTED_PROJECT_NETWORK', 'Foreign volume ownership/options': 'FOREIGN_VOLUME_OWNERSHIP_OPTIONS', 'Foreign network or member': 'FOREIGN_NETWORK_OR_MEMBER', 'Incomplete cluster resources': 'INCOMPLETE_CLUSTER_RESOURCES', 'Duplicate node': 'DUPLICATE_NODE'}

def kafka_format_unknown(substep,node):
    return {'substep':substep if substep in ('INVENTORY_BEFORE_FORMAT','FORMAT_NODE')else'UNKNOWN','format_node':node if node in KAFKA_FORMAT_NODES else'UNKNOWN','origin':'UNKNOWN','guard':'UNKNOWN','operation':'UNKNOWN','subcommand':'UNKNOWN','principal':'UNKNOWN','command_node':'UNKNOWN','exit_code':None,'errors':[],'format_stage':'UNKNOWN','format_reason':'UNKNOWN','storage_category':'UNKNOWN','trace':[]}

def validated_kafka_format(value):
    if type(value)is not dict or set(value)!=set(kafka_format_unknown('UNKNOWN','UNKNOWN')):return None
    enums={'substep':('INVENTORY_BEFORE_FORMAT','FORMAT_NODE','UNKNOWN'),'format_node':(*KAFKA_FORMAT_NODES,'UNKNOWN'),'origin':('DOCKER','GUARD','UNKNOWN'),'guard':(*KAFKA_DIAG_GUARDS.values(),'UNKNOWN'),'operation':(*KAFKA_DIAG_OPERATIONS,'UNKNOWN'),'subcommand':(*KAFKA_DIAG_SUBCOMMANDS,'UNKNOWN'),'principal':('admin','payment','ledger','denied','none','UNKNOWN'),'command_node':(*KAFKA_FORMAT_NODES,'none','UNKNOWN'),'format_stage':KAFKA_DIAG_STAGES,'format_reason':(*KAFKA_DIAG_REASONS,'UNKNOWN'),'storage_category':KAFKA_DIAG_STORAGE_CATEGORIES}
    if any(type(value[key])is not str or value[key]not in allowed for key,allowed in enums.items()):return None
    if value['exit_code']is not None and (type(value['exit_code'])is not int or not -2147483648<=value['exit_code']<=2147483647):return None
    if type(value['errors'])is not list or len(value['errors'])>len(KAFKA_DIAG_ERROR_TYPES)or any(type(v)is not str or v not in KAFKA_DIAG_ERROR_TYPES for v in value['errors'])or len(set(value['errors']))!=len(value['errors']):return None
    if value['errors']!=[v for v in KAFKA_DIAG_ERROR_TYPES if v in value['errors']]:return None
    if type(value['trace'])is not list or len(value['trace'])>6:return None
    for frame in value['trace']:
        if type(frame)is not dict or set(frame)!={'function','line'}or frame['function']not in ('require','check_container','inventory','resources','docker','compose')or type(frame['line'])is not int or not 0<frame['line']<=100000:return None
    return dict(value,errors=list(value['errors']),trace=[dict(frame)for frame in value['trace']])

def kafka_format_failure(error,substep,node,K):
    value=kafka_format_unknown(substep,node);tb=error.__traceback__;frames=[]
    while tb is not None:
        code=tb.tb_frame.f_code
        if code.co_filename==str(ROOT/'scripts/kafka-smoke.py')and code.co_name in ('require','check_container','inventory','resources','docker','compose')and 0<tb.tb_lineno<=100000:frames.append({'function':code.co_name,'line':tb.tb_lineno})
        tb=tb.tb_next
    value['trace']=frames[-6:]
    if type(error)is not K.Failed or len(error.args)!=1 or type(error.args[0])is not str or len(error.args[0])>2048:return value
    message=error.args[0]
    if message in KAFKA_DIAG_GUARDS:value.update(origin='GUARD',guard=KAFKA_DIAG_GUARDS[message]);return value
    choose=lambda values:'(?:'+'|'.join(re.escape(v)for v in values)+')'
    pattern=('Docker failure: phase=format operation=(?P<operation>'+choose(KAFKA_DIAG_OPERATIONS)+') subcommand=(?P<subcommand>'+choose(KAFKA_DIAG_SUBCOMMANDS)+') principal=(?P<principal>admin|payment|ledger|denied|none) node=(?P<command_node>'+choose((*KAFKA_FORMAT_NODES,'none'))+') exit=(?P<exit>0|[1-9][0-9]{0,9}|-[1-9][0-9]{0,9}|unknown) errors=(?P<errors>unclassified|'+choose(KAFKA_DIAG_ERROR_TYPES)+'(?:,'+choose(KAFKA_DIAG_ERROR_TYPES)+')*) format_stage=(?P<format_stage>'+choose(KAFKA_DIAG_STAGES)+') format_reason=(?P<format_reason>'+choose(KAFKA_DIAG_REASONS)+')(?: storage_tool_category=(?P<storage_category>'+choose(KAFKA_DIAG_STORAGE_CATEGORIES)+'))?')
    match=re.fullmatch(pattern,message)
    if match is None:return value
    fields=match.groupdict()
    if substep=='FORMAT_NODE' and (fields['operation']!='compose' or fields['subcommand']!='run' or fields['command_node']!=node):return value
    if (fields['format_stage']=='STORAGE_TOOL')!=(fields['storage_category']is not None):return value
    candidate=dict(value,origin='DOCKER',operation=fields['operation'],subcommand=fields['subcommand'],principal=fields['principal'],command_node=fields['command_node'],exit_code=None if fields['exit']=='unknown'else int(fields['exit']),errors=[]if fields['errors']=='unclassified'else fields['errors'].split(','),format_stage=fields['format_stage'],format_reason=fields['format_reason'],storage_category=fields['storage_category']or'UNKNOWN')
    return validated_kafka_format(candidate)or value

def format_kafka_nodes(kafka,K):
    previous_phase=getattr(kafka,'phase','prepare')
    kafka.stage('format')
    try:
        for node in K.NODES:
            substep='INVENTORY_BEFORE_FORMAT'
            try:
                kafka.inventory()
                substep='FORMAT_NODE'
                kafka.compose('run','--rm','--no-deps','-T','--name',kafka.project+'-probe',node,'bash','/opt/armoney/format.sh')
            except (Exception,KeyboardInterrupt)as error:
                try:error.proof_kafka_format=kafka_format_failure(error,substep,node,K)
                except (Exception,KeyboardInterrupt):error.proof_kafka_format=kafka_format_unknown(substep,node)
                raise
    finally:
        kafka.phase=previous_phase  # Do not label later startup/cleanup work as formatting.


def runtime_failure(error):
    # Source locations only: no exception messages, source text, locals or arguments.
    names={'RuntimeError','KeyError','ValueError','TypeError','OSError','PermissionError','FileNotFoundError','TimeoutExpired','CalledProcessError','KeyboardInterrupt','AssertionError'}
    functions={'need','main','dc','inventory','admit_row','resources','cleanup','checked_command','runtime_checkpoint','runtime_failure','admit_process','compose_process','argv','__init__','tool','add_fault_helpers','wait_probe_exit','prepare_model','prepare_profile_readers','cover_fixture_image_volumes','renderer_preflight','tool_capabilities','admit_tool_capabilities','raise_tool_failure','prepare_managed_authority','phase','managed_ready'}
    frames=[];tb=error.__traceback__
    while tb is not None:
        code=tb.tb_frame.f_code
        if code.co_filename==__file__ and code.co_name in functions and 0<tb.tb_lineno<=100000:
            frames.append({'file':'prepare-replica-process.py','line':tb.tb_lineno,'function':code.co_name})
        tb=tb.tb_next
    command=last_command_failure or {}
    operation=command.get('operation','SOURCE_GUARD')
    exit_code=command.get('exit_code')
    result={'step':runtime_step if runtime_step in RUNTIME_STEPS else 'OTHER','service':runtime_role if runtime_role in RUNTIME_ROLES else 'OTHER',
            'exception_type':type(error).__name__ if type(error).__name__ in names else 'OTHER',
            'operation':operation if operation in ('PYTHON','GIT','BASH','DOCKER','SOURCE_GUARD','OTHER') else 'OTHER',
            'exit_code':exit_code if type(exit_code) is int and -2147483648<=exit_code<=2147483647 else None,
            'trace':frames[-8:]}
    kafka_failure=validated_kafka_format(getattr(error,'proof_kafka_format',None))
    if kafka_failure is not None:
        result['kafka_format_failure']=kafka_failure
        if kafka_failure['origin']=='DOCKER':result['operation']='DOCKER';result['exit_code']=kafka_failure['exit_code']
    probe_code=getattr(error,'proof_probe_exit_code',None)
    if type(probe_code) is int and -2**31<=probe_code<2**31:result['probe_exit_code']=probe_code
    if managed_subphase in MANAGED_SUBPHASES:result['managed_subphase']=managed_subphase
    if managed_readiness_role in ('auth-service','auth-b','production-controller','sso-service','sms-sandbox','gateway-g1','gateway-g2','edge'):result['managed_readiness_role']=managed_readiness_role
    state=getattr(error,'proof_readiness_state',None)
    if state=={'available':False}:result['readiness_role_state']={'available':False}
    elif type(state) is dict and set(state)=={'available','status','exit_code','oom_killed'} and state['available'] is True and state['status'] in ('created','running','paused','restarting','removing','exited','dead') and type(state['exit_code']) is int and -2147483648<=state['exit_code']<=2147483647 and type(state['oom_killed']) is bool:result['readiness_role_state']=dict(state)
    ready=getattr(error,'proof_readiness_failure',None)
    if ready is not None:
        ready=readiness_failure_metadata(json.dumps({'readiness_failure':ready}))
        if ready is not None:result['readiness_failure']=ready
    child=getattr(error,'proof_managed_failure',None)
    if child is not None:
        checked=managed_failure_metadata(json.dumps({'managed_failure':child})+'\nManaged replica preparation non-PASS; private diagnostics withheld')
        if checked is not None:result['managed_child_failure']=checked
    barrier=getattr(error,'proof_barrier_failure',None)
    if type(barrier) is dict and set(barrier)=={'reason','child_exit_code'} and barrier['reason'] in BARRIER_FAILURE_REASONS:
        code=barrier['child_exit_code']
        if code is None or type(code) is int and -2147483648<=code<=2147483647:result['barrier_failure']=dict(barrier)
    tool_failure=getattr(error,'proof_tool_failure',None)
    if type(tool_failure) is dict and set(tool_failure)=={'cli_exit_code','container_exit_code','category'} and tool_failure['category'] in TOOL_FAILURE_CATEGORIES:
        result['tool_failure']={key:value if type(value) is int and -2147483648<=value<=2147483647 else None for key,value in tool_failure.items() if key!='category'}
        result['tool_failure']['category']=tool_failure['category']
        result['operation']='DOCKER';result['exit_code']=result['tool_failure']['cli_exit_code']
    return result


def argv(value):
    # Engine may serialize an empty argv as null or []. Never normalize a
    # nonempty argv, split strings, expand shell syntax, or discard arguments.
    if value is None or value=='':return ()
    need(type(value) is list and all(type(item) is str and '\x00' not in item for item in value))
    return tuple(value)

def compose_process(spec,defaults):
    # https://docs.docker.com/reference/compose-file/container-spec/#entrypoint
    # A non-null entrypoint suppresses image CMD, including when command is null.
    entrypoint=spec.get('entrypoint')
    command=spec.get('command')
    expected_entrypoint=defaults.get('Entrypoint') if entrypoint is None else entrypoint
    expected_command=(defaults.get('Cmd') if entrypoint is None else None) if command is None else command
    return argv(expected_entrypoint),argv(expected_command)

def admit_process(config,spec,defaults):
    need((argv(config.get('Entrypoint')),argv(config.get('Cmd')))==compose_process(spec,defaults))


def guard(env):
    need(all(env.get(key) == 'true' for key in ('CI','ARMONEY_DISPOSABLE_CI','ARMONEY_REPLICA_ACCEPTANCE_ISOLATED')))
    need(env.get('DOCKER_HOST') == HOST and not env.get('DOCKER_CONTEXT'))
    need(ROOT.as_posix().startswith('/work/') and Path(env.get('GITHUB_WORKSPACE','')).resolve() == ROOT)
    need(re.fullmatch('[a-f0-9]{64}', env.get('REPLICA_PROCESS_EXPECTED_ARCHIVE_SHA256','')) is not None)
    need(not any((ROOT / name).exists() for name in ('.env','compose.override.yaml','compose.override.yml','docker-compose.override.yml')))
    need(env.get('REPLICA_PROOF_MODE','full') in ('full','available','financial'))

def private(path, value):
    need(not path.exists() and not path.is_symlink())
    with path.open('x', encoding='utf-8') as stream:
        stream.write(value if isinstance(value, str) else json.dumps(value))
    path.chmod(0o600)
    return path

def private_input(path):
    path=Path(path);need(path.is_absolute() and str(path).startswith('/work/') and path==path.resolve(strict=True))
    info=path.stat();need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)&0o077==0)
    need(not any(parent.is_symlink() for parent in (path,*path.parents)))
    return path

def probe_recipe():
    return ('FROM '+PINS['netadmin']+' AS cli\nFROM '+PINS['python']+'\n'
            'RUN apk add --no-cache git\n'
            'COPY --from=cli /usr/local/bin/docker /usr/local/bin/docker\n'
            'RUN set -eu; mkdir -p /usr/local/share/replica-proof; '
            'git --version > /usr/local/share/replica-proof/git-version; '
            'apk info -v > /tmp/replica-proof-packages; '
            'LC_ALL=C sort /tmp/replica-proof-packages > /usr/local/share/replica-proof/apk-manifest; '
            'rm /tmp/replica-proof-packages\n'
            'WORKDIR /work/ArMoney/ArMoney\nENTRYPOINT []\n')

def probe_provenance(identity,directory,nonce):
    """Actual installed public package metadata, without any runtime package fetch."""
    row=image(identity);labels=row['Config'].get('Labels') or {}
    need(labels.get('io.armoney.replica.probe.recipe-version')=='1')
    need(labels.get('io.armoney.replica.probe.package-policy')=='signed-apk-index-mutable-build-only')
    need(row['Config'].get('WorkingDir')=='/work/ArMoney/ArMoney')
    name='replica-probe-package-audit-'+nonce
    script=('set -eu; test "$(git --version)" = "$(cat /usr/local/share/replica-proof/git-version)"; '
            'apk info -v > /tmp/current; LC_ALL=C sort /tmp/current > /tmp/sorted; '
            'cmp /tmp/sorted /usr/local/share/replica-proof/apk-manifest; '
            'git --version; cat /usr/local/share/replica-proof/apk-manifest')
    audit=docker('create','--name',name,'--network=none','--entrypoint','/bin/sh','--read-only','--cap-drop=ALL','--security-opt=no-new-privileges:true','--tmpfs','/tmp',
                 '--label',LABEL+'='+nonce,identity,'-ec',script).strip()
    try:
        actual=json.loads(docker('inspect',audit))[0];hc=actual['HostConfig']
        need(actual['Id']==audit and actual['Image']==identity and actual['Name']=='/'+name and actual['Config']['Labels'].get(LABEL)==nonce)
        need(hc['NetworkMode']=='none' and not hc['Privileged'] and hc['ReadonlyRootfs'] and not hc.get('Binds'))
        need(not any(hc.get(k) for k in ('PortBindings','Devices','DeviceRequests','VolumesFrom','CapAdd')))
        need(actual['Config']['Entrypoint']==['/bin/sh'] and actual['Config']['Cmd']==['-ec',script])
        need(set(hc.get('Tmpfs') or {})=={'/tmp'} and all(m['Type']=='tmpfs' and m['Destination']=='/tmp' for m in actual['Mounts']))
        raw=docker('start','-a',audit,timeout=60)
        state=json.loads(docker('inspect',audit))[0]['State'];need(not state['Running'] and state['ExitCode']==0)
        lines=raw.splitlines();need(lines and re.fullmatch(r'git version [0-9][A-Za-z0-9.+_-]*',lines[0]) is not None)
        packages=lines[1:];need(0<len(packages)<=512 and all(re.fullmatch(r'[\x20-\x7e]{1,1024}',line) for line in packages))
        need(any(line.startswith('git-') for line in packages))
        manifest='\n'.join(packages)+'\n';digest=hashlib.sha256(manifest.encode('utf-8')).hexdigest()
        private(directory/'probe-apk-manifest.txt',manifest)
        return {'schema_version':1,'recipe_version':1,'package_policy':'signed-apk-index-mutable-build-only','base_image':PINS['python'],
                'image':identity,'git_version':lines[0],'apk_manifest_sha256':digest,'apk_manifest':packages,'index_mutability':'Alpine signed package indexes may change between builds'}
    finally:
        actual=json.loads(docker('inspect',audit))[0]
        need(actual['Id']==audit and actual['Name']=='/'+name and actual['Config']['Labels'].get(LABEL)==nonce)
        docker('rm','-f',audit)

def strip_known_ports(name,row):
    if row.get('ports'):
        need(name in ('app-gateway','edge'))
        row.pop('ports')

def edge_contract(ca_file):
    return {'origin':'https://replica.fixture.local:8443','connect_host':'edge','connect_port':443,'ca_file':ca_file.as_posix()}

def copy_edge_public_ca(runtime,destination):
    # Inventory admits exact image, command, mounts and identity before this copy.
    runtime.inventory()
    need('edge' in runtime.ids)
    row=json.loads(docker('inspect',runtime.ids['edge']))[0]
    need(row['Id']==runtime.ids['edge'] and row['State']['Running'])
    private_input(destination)
    docker('cp',runtime.ids['edge']+':/data/caddy/pki/authorities/local/root.crt',str(destination))
    destination.chmod(0o600);os.chown(destination,os.geteuid(),os.getegid())
    private_input(destination)
    data=destination.read_text(encoding='ascii')
    need(len(data)<=32768 and data.count('-----BEGIN CERTIFICATE-----')==1 and 'PRIVATE KEY' not in data)
    ssl.PEM_cert_to_DER_cert(data)

def validate_database_scopes(model):
    need(model['networks']['bank'].get('internal') is True)
    for role in ('auth','user','wallet','payment','ledger'):
        for service in (role+'-service',PAIRS[role+'-service'][1]):
            env=model['services'][service]['environment']
            need(env.get('DB_URL')=='jdbc:postgresql://'+role+'-db:5432/bank' and env.get('DB_USER')=='bank')
            if role=='user':need(not env.get('USER_SHARD_IDS'))

def build_images(directory, revision, archive_sha, nonce, source_context):
    command(['bash','./gradlew','--no-daemon','--console=plain', *[':' + role + ':installDist' for role in JAVA]], timeout=3600)
    images = {}
    for role in JAVA:
        source(revision)
        context = directory / role; context.mkdir()
        copy_tree(ROOT / role / 'build/install' / role, context / 'service')
        shutil.copyfile(ROOT / 'infra/runtime/java-security.properties', context / 'java-security.properties')
        (context / '.dockerignore').write_text('**\n!Dockerfile\n!service/\n!service/**\n!java-security.properties\n')
        (context / 'Dockerfile').write_text('FROM '+PINS['jre']+'\nWORKDIR /opt/service\nCOPY --chown=1000:1000 service/ ./\nRUN mv bin/'+role+' bin/start-service\nCOPY java-security.properties ./\nENV JAVA_TOOL_OPTIONS="-Djava.security.properties=/opt/service/java-security.properties"\nUSER 1000:1000\nENTRYPOINT ["/opt/service/bin/start-service"]\n')
        tag = 'armoney-replica-proof/' + role + ':' + nonce
        docker('build','--pull=false','--network=none','--label','io.armoney.replica.source-revision='+revision,'--label','io.armoney.replica.source-archive-sha256='+archive_sha,'--tag',tag,str(context),timeout=600)
        images[role] = image(tag)['Id']
    for role, file in (('normal-assistant','ai-assistant-service/Dockerfile'),('assistant','ai-assistant-service/process-acceptance/Dockerfile'),('sso','sso-service/Dockerfile')):
        source(revision)
        tag = 'armoney-replica-proof/' + role + ':' + nonce
        docker('build','--pull=false','--label','io.armoney.replica.source-revision='+revision,'--label','io.armoney.replica.source-archive-sha256='+archive_sha,
               '--build-arg','CI_SOURCE_REVISION='+revision,'--build-arg','CI_SOURCE_ARCHIVE_SHA256='+archive_sha,
               '--file',str(source_context / file),'--tag',tag,str(source_context),timeout=1800)
        row = image(tag)
        if role == 'assistant':
            labels = row['Config'].get('Labels') or {}
            need(labels.get('org.armoney.fixture') == 'assistant-rpc-synthetic-provider-only')
            need(labels.get('org.armoney.fixture.source-revision') == revision and labels.get('org.armoney.fixture.source-archive-sha256') == archive_sha)
        images[role] = row['Id']
    # The actual normal publish filesystem must exclude the test-only provider.
    audit = docker('create','--network=none','--label',LABEL+'='+nonce,images['normal-assistant']).strip()
    try:
        row = json.loads(docker('inspect',audit))[0]
        need(row['Image'] == images['normal-assistant'] and not row['Mounts'] and row['HostConfig']['NetworkMode'] == 'none' and not row['HostConfig']['Privileged'])
        output = directory / 'normal-publish.tar'
        docker('export','--output',str(output),audit,timeout=180)
        with tarfile.open(output) as data:
            need(not any('Assistant.ProcessFixture' in entry.name for entry in data.getmembers()))
            assembly = data.extractfile('app/Assistant.dll')
            need(assembly is not None and b'SyntheticModelText' not in assembly.read())
    finally:
        docker('rm',audit)
    # Probe includes the actual Docker CLI, never a mocked financial adapter.
    context = directory / 'probe'; context.mkdir()
    (context / 'Dockerfile').write_text(probe_recipe())
    tag = 'armoney-replica-proof/probe:' + nonce
    docker('build','--pull=false','--network=default','--label','io.armoney.replica.source-revision='+revision,'--label','io.armoney.replica.source-archive-sha256='+archive_sha,
           '--label','io.armoney.replica.probe.recipe-version=1','--label','io.armoney.replica.probe.package-policy=signed-apk-index-mutable-build-only','--tag',tag,str(context),timeout=600)
    images['probe'] = image(tag)['Id']
    for role, identity in images.items():
        labels = image(identity)['Config'].get('Labels') or {}
        need(labels.get('io.armoney.replica.source-revision') == revision and labels.get('io.armoney.replica.source-archive-sha256') == archive_sha)
    return images,probe_provenance(images['probe'],directory,nonce)

def build_managed_images(directory, revision, archive_sha, nonce, images):
    """Real test controller and typed peer; never embed fixtures into AuthMain."""
    command(['bash','./gradlew','--no-daemon','--console=plain','--max-workers=1',
             ':sms-sandbox:installDist',':auth-service:compileTestJava'],timeout=3600)
    command(['bash','./gradlew','-p','sso-service/provider/rpc-acceptance','--no-daemon',
             '--console=plain','--max-workers=1','check','installDist'],timeout=1800)
    source(revision)
    contexts={}
    sms=directory/'managed-sms-image';sms.mkdir()
    copy_tree(ROOT/'sms-sandbox/build/install/sms-sandbox',sms/'service')
    shutil.copyfile(ROOT/'infra/runtime/java-security.properties',sms/'java-security.properties')
    (sms/'Dockerfile').write_text('FROM '+PINS['jre']+'\nWORKDIR /opt/service\nCOPY --chown=1000:1000 service/ ./\nRUN mv bin/sms-sandbox bin/start-service\nCOPY java-security.properties ./\nENV JAVA_TOOL_OPTIONS="-Djava.security.properties=/opt/service/java-security.properties"\nUSER 1000:1000\nENTRYPOINT ["/opt/service/bin/start-service"]\n')
    contexts['SMS']=(sms,None,True)
    controller=directory/'managed-controller-image'
    classes=controller/'classes/com/arman/bank/authservice/infrastructure';classes.mkdir(parents=True)
    built=ROOT/'auth-service/build/classes/java/test/com/arman/bank/authservice/infrastructure'
    for path in controller_fixture_classes(built):shutil.copyfile(path,classes/path.name)
    copy_tree(ROOT/'auth-service/build/install/auth-service/lib',controller/'lib')
    shutil.copyfile(ROOT/'infra/runtime/java-security.properties',controller/'java-security.properties')
    (controller/'Dockerfile').write_text('FROM '+PINS['jre']+'\nWORKDIR /opt/acceptance\nCOPY --chown=1000:1000 classes/ ./classes/\nCOPY --chown=1000:1000 lib/ ./lib/\nCOPY java-security.properties ./\nUSER 1000:1000\nENTRYPOINT ["java","-Djava.security.properties=/opt/acceptance/java-security.properties","-cp","/opt/acceptance/classes:/opt/acceptance/lib/*","com.arman.bank.authservice.infrastructure.ProductionProviderAcceptanceMain"]\n')
    contexts['CONTROLLER']=(controller,None,True)
    contexts['DRIVER']=(ROOT,ROOT/'sso-service/provider/rpc-acceptance/Dockerfile',False)
    mapped={'AUTH':images['auth-service'],'USER':images['user-service'],'GATEWAY':images['app-gateway'],'SSO':images['sso']}
    for role,(context,file,offline) in contexts.items():
        source(revision);tag='armoney-replica-proof/managed-'+role.lower()+':'+nonce
        args=['build','--pull=false','--label','io.armoney.replica.source-revision='+revision,
              '--label','io.armoney.replica.source-archive-sha256='+archive_sha,'--tag',tag]
        if offline:args+=['--network=none']
        if file:args+=['--file',str(file)]
        docker(*args,str(context),timeout=1800);mapped[role]=image(tag)['Id']
    return mapped

class OwnedRuntime:
    def __init__(self, project, nonce, path, revision, daemon):
        self.project, self.nonce, self.path, self.revision, self.daemon = project, nonce, path, revision, daemon
        self.hash = hashlib.sha256(path.read_bytes()).hexdigest()
        self.model = json.loads(path.read_text())
        validate_database_scopes(self.model)
        self.ids, self.volumes, self.networks, self.jobs = {}, {}, {}, {}
        need(all(not row.get('ports') and not row.get('build') and not row.get('privileged') for row in self.model['services'].values()))
        for kind in ('container','volume','network'):
            need(not docker(kind,'ls','-q','--filter','label=com.docker.compose.project='+project).strip())
        need(not docker('ps','-aq','--filter','name=^/'+project+'-').strip())
        for kind in ('volume','network'):
            need(not any(name.startswith(project+'_') for name in docker(kind,'ls','--format','{{.Name}}').splitlines()))

    def dc(self, *args, timeout=180):
        runtime_checkpoint('COMPOSE')
        source(self.revision)
        need(hashlib.sha256(self.path.read_bytes()).hexdigest() == self.hash)
        need(docker('info','--format','{{.ID}}').strip() == self.daemon)
        if args[0] == 'start': self.inventory()
        return docker('compose','--project-name',self.project,'--project-directory',str(ROOT),'-f',str(self.path),*args,timeout=timeout)

    def inventory(self, shape=True):
        need(docker('info','--format','{{.ID}}').strip() == self.daemon)
        current = docker('ps','-aq','--filter','label=com.docker.compose.project='+self.project).split()
        rows = json.loads(docker('inspect',*current)) if current else []
        runtime_checkpoint('CONTAINER_IDENTITY')
        for row in rows:
            labels = row['Config'].get('Labels') or {}; role = labels.get('com.docker.compose.service')
            need(role in self.model['services'] and labels.get(LABEL) == self.nonce and row['Name'] == '/'+self.project+'-'+role+'-1')
            need(role not in self.ids or self.ids[role] == row['Id']); self.ids[role] = row['Id']
        runtime_checkpoint('RESOURCE_IDENTITY')
        for kind, known in (('volume',self.volumes),('network',self.networks)):
            for name in docker(kind,'ls','-q','--filter','label=com.docker.compose.project='+self.project).split():
                item = json.loads(docker(kind,'inspect',name))[0]
                need(item['Name'] in {v['name'] for v in self.model[kind+'s'].values() if not v.get('external')})
                need(item['Labels'].get(LABEL) == self.nonce)
                value = {'created_at':item['CreatedAt']} if kind == 'volume' else item['Id']
                resource_name=item['Name']
                need(resource_name not in known or known[resource_name] == value); known[resource_name] = value
                if shape:
                    need(item.get('Scope') == 'local')
                    need(item['Driver'] == ('local' if kind == 'volume' else 'bridge'))
                    if kind == 'volume': need(not item.get('Options'))
        if shape:
            for row in rows: self.admit_row(row,self.model['services'][row['Config']['Labels']['com.docker.compose.service']])
        return rows

    def admit_row(self,row,spec):
        hc = row['HostConfig']
        role=row['Config']['Labels']['com.docker.compose.service']
        runtime_checkpoint('ROW_IMAGE',role)
        defaults = image(spec['image'])['Config']
        if role in ('fault-gateway','fault-assistant'):
            target='app-gateway' if role=='fault-gateway' else 'ai-assistant-service'
            need(target in self.ids and hc['NetworkMode']=='container:'+self.ids[target])
            need(row['Image']==spec['image'] and row['Config'].get('Entrypoint')==['/bin/sh'] and row['Config'].get('Cmd')==['-ec','exec sleep 2100'])
            runtime_checkpoint('ROW_CAPABILITIES',role)
            need(not hc.get('Privileged') and hc.get('CapAdd') in (['NET_ADMIN'],['CAP_NET_ADMIN']) and hc.get('CapDrop')==['ALL'])
            need(not any(hc.get(k) for k in ('PortBindings','PublishAllPorts','Devices','DeviceRequests','VolumesFrom','PidMode','UTSMode','UsernsMode','Binds')))
            need(hc.get('ReadonlyRootfs') and not row['NetworkSettings']['Networks'])
            need(set(hc.get('Tmpfs') or {})=={'/var/lib/docker'})
            need(all(m['Type']=='tmpfs' and m['Destination']=='/var/lib/docker' for m in row['Mounts']))
            return
        runtime_checkpoint('ROW_IMAGE')
        need(row['Image'] == spec['image'] and not hc.get('Privileged') and not hc.get('PortBindings') and not hc.get('PublishAllPorts'))
        need(not any(hc.get(k) for k in ('Devices','DeviceRequests','VolumesFrom','CapAdd','PidMode','UTSMode','UsernsMode')))
        need(hc.get('IpcMode') in ('',None,'private'))
        runtime_checkpoint('ROW_NETWORK')
        expected_networks = {self.model['networks'][key]['name'] for key in spec.get('networks',{})}
        need(set(row['NetworkSettings']['Networks']) == expected_networks and hc['NetworkMode'] not in ('host','none'))
        runtime_checkpoint('ROW_ALIASES')
        for network,settings in spec.get('networks',{}).items():
            wanted=set((settings or {}).get('aliases',[]));actual=set(row['NetworkSettings']['Networks'][self.model['networks'][network]['name']].get('Aliases') or [])
            need(wanted<=actual and actual<=wanted|{role,row['Name'].removeprefix('/'),row['Id'][:12]})
        runtime_checkpoint('ROW_USER')
        need(row['Config'].get('User','') == spec.get('user',defaults.get('User','')))
        need(row['Config'].get('WorkingDir','') == spec.get('working_dir',defaults.get('WorkingDir','')))
        runtime_checkpoint('ROW_ENVIRONMENT')
        pairs=[value.split('=',1) for value in row['Config'].get('Env') or []]
        need(all(len(value)==2 for value in pairs) and len({value[0] for value in pairs})==len(pairs))
        actual_env=dict(pairs)
        need(all(actual_env.get(key)==str(value) for key,value in spec.get('environment',{}).items()))
        runtime_checkpoint('ROW_COMMAND')
        admit_process(row['Config'],spec,defaults)
        need(hc.get('ReadonlyRootfs',False) == spec.get('read_only',False))
        runtime_checkpoint('ROW_MOUNTS')
        wanted = spec.get('volumes',[]); mounts = [m for m in row['Mounts'] if m['Type'] != 'tmpfs']
        need(len(mounts) == len(wanted) and len({m['Destination'] for m in mounts}) == len(mounts))
        for mount in mounts:
            match = [m for m in wanted if m['target'] == mount['Destination']]; need(len(match)==1); value=match[0]
            need(mount['Type'] == value['type'] and mount['RW'] == (not value.get('read_only',False)))
            if value['type']=='bind':
                need(mount['Source']==value['source'] and Path(value['source']).exists() and not Path(value['source']).is_symlink())
                need(str(value['source']).startswith(('/work/','/artifacts/','/run/inner-docker/')))
            else:
                expected_name=self.model['volumes'].get(value['source'],{}).get('name',value['source'])
                need(mount['Name']==expected_name and mount['Name'] in self.volumes)
                volume=json.loads(docker('volume','inspect',mount['Name']))[0]; need(mount['Source']==volume['Mountpoint'])
        runtime_checkpoint('ROW_BINDS')
        allowed={(self.model['volumes'].get(m['source'],{}).get('name',m['source']) if m['type']=='volume' else m['source'])+':'+m['target']+':'+('ro' if m.get('read_only') else 'rw') for m in wanted}
        need(all(v in allowed for v in hc.get('Binds') or []))
        runtime_checkpoint('ROW_TMPFS')
        need(set(hc.get('Tmpfs') or {}) == {value.split(':',1)[0] for value in spec.get('tmpfs',[])})
        if FIXTURE_CACHE_TARGET in (hc.get('Tmpfs') or {}):
            need(role in ('sso-auth-peer','rpc-probe') and FIXTURE_CACHE_TMPFS in spec.get('tmpfs',[]))
            actual_options=hc['Tmpfs'][FIXTURE_CACHE_TARGET].replace('mode=0700','mode=700').split(',')
            wanted_options=FIXTURE_CACHE_TMPFS.split(':',1)[1].replace('mode=0700','mode=700').split(',')
            need(len(actual_options)==len(wanted_options) and set(actual_options)==set(wanted_options))

    def resources(self):
        self.inventory()
        runtime_checkpoint('RESOURCE_GRAPH')
        need(set(self.ids)==set(self.model['services']))
        return {'containers':dict(self.ids),'volumes':dict(self.volumes),'networks':dict(self.networks)}

    def configure_managed_phases(self, phases):
        need(not hasattr(self,'managed_phases'))
        names=('historical','sso_ready','controller_ready','managed_sender','managed_recipient','migration_delivery','decision_primary')
        need(set(phases)==set(names))
        need(set(phases['historical'])=={'auth-service','auth-b'})
        need(set(phases['sso_ready'])=={'sso-service'})
        initial=self.model['services']['sso-service']['environment']
        need(initial.get('INTERNAL_GRPC_ENABLED')=='false')
        need(phases['sso_ready']['sso-service']==dict(initial,INTERNAL_GRPC_ENABLED='true'))
        need(set(phases['controller_ready'])=={'production-controller'})
        need(phases['controller_ready']['production-controller']==self.model['services']['production-controller']['environment'])
        for phase in ('managed_sender','managed_recipient'):need(set(phases[phase])=={'auth-service','auth-b'})
        need(set(phases['migration_delivery'])=={'auth-service','auth-b','production-controller'})
        need(set(phases['decision_primary'])=={'auth-service'})
        self.managed_phases=json.loads(json.dumps(phases));self.managed_phase='historical';self.phase_evidence=[]
        self.managed_sealed=False

    def transition_managed_phase(self, phase):
        """Exact fenced pre-seal replacements, preserving images, mounts and DBs."""
        need(not self.managed_sealed)
        order=('historical','sso_ready','controller_ready','managed_sender','managed_recipient','migration_delivery','decision_primary')
        need(phase in order and order.index(phase)==order.index(self.managed_phase)+1)
        self.inventory();before_volumes=dict(self.volumes);before_networks=dict(self.networks)
        expected=self.managed_phases[phase];roles=tuple(expected)
        required={'sso_ready':{'sso-service'},'controller_ready':{'production-controller'},'managed_sender':{'auth-service','auth-b'},'managed_recipient':{'auth-service','auth-b'},'migration_delivery':{'auth-service','auth-b','production-controller'},'decision_primary':{'auth-service'}}
        need(set(roles)==required[phase])
        if phase=='controller_ready':need(expected['production-controller']==self.model['services']['production-controller']['environment'])
        if phase=='sso_ready':
            need(set(expected)=={'sso-service'} and expected['sso-service']==dict(self.model['services']['sso-service']['environment'],INTERNAL_GRPC_ENABLED='true'))
        retired={role:self.ids[role] for role in roles}
        self.dc('stop','--timeout','35',*roles,timeout=90)
        self.dc('rm','--force',*roles,timeout=60)
        actual_rows=docker('ps','-aq','--no-trunc','--filter','label=com.docker.compose.project='+self.project).split()
        need(all(re.fullmatch('[a-f0-9]{64}',identity) is not None for identity in actual_rows))
        actual=set(actual_rows)
        need(not set(retired.values())&actual)
        for role in roles:
            self.ids.pop(role)
            self.model['services'][role]['environment']=expected[role]
        validate_database_scopes(self.model)
        self.path.write_text(json.dumps(self.model));self.hash=hashlib.sha256(self.path.read_bytes()).hexdigest()
        self.dc('create',*roles);self.inventory()
        need(self.volumes==before_volumes and self.networks==before_networks)
        replacements={role:self.ids[role] for role in roles}
        need(not set(retired.values())&set(replacements.values()))
        self.dc('start',*roles)
        self.phase_evidence.append({'phase':phase,'model_sha256':self.hash,'retired_ids':retired,'replacement_ids':replacements})
        self.managed_phase=phase

    def seal_managed(self):
        need(self.managed_phase=='decision_primary' and len(self.phase_evidence)==6 and not self.managed_sealed)
        self.inventory();self.managed_sealed=True

    def add_fault_helpers(self, image_id):
        self.inventory();need(hashlib.sha256(self.path.read_bytes()).hexdigest()==self.hash)
        for role,target in (('fault-gateway','app-gateway'),('fault-assistant','ai-assistant-service')):
            need(role not in self.model['services'])
            self.model['services'][role]={'image':image_id,'entrypoint':['/bin/sh'],'command':['-ec','exec sleep 2100'],
                'user':'0:0','read_only':True,'cap_drop':['ALL'],'cap_add':['NET_ADMIN'],'security_opt':['no-new-privileges:true'],
                'network_mode':'container:'+self.ids[target],'tmpfs':['/var/lib/docker:rw,noexec,nosuid,size=1048576'],'labels':{LABEL:self.nonce}}
        self.path.write_text(json.dumps(self.model));self.hash=hashlib.sha256(self.path.read_bytes()).hexdigest()
        self.dc('create','fault-gateway','fault-assistant');self.inventory()

    def cleanup(self):
        runtime_checkpoint('CLEANUP_INVENTORY')
        self.inventory(shape=False)
        enumerated=docker('ps','-aq','--no-trunc','--filter','label='+LABEL+'='+self.nonce).split()
        need(all(re.fullmatch('[a-f0-9]{64}',identity) is not None for identity in enumerated) and len(enumerated)==len(set(enumerated)))
        union=set(enumerated)
        need(union==set(self.ids.values())|set(self.jobs))
        for identity,name in list(self.jobs.items()):
            row=json.loads(docker('inspect',identity))[0]
            need(row['Name']=='/'+name and row['Config']['Labels'].get(LABEL)==self.nonce)
            docker('rm','-f',identity);self.jobs.pop(identity,None)
        order=[role for role in ('replica-proof-probe','fault-gateway','fault-assistant') if role in self.ids]
        order += [role for role in self.ids if role not in order]
        runtime_checkpoint('CLEANUP_CONTAINERS')
        for role in order: docker('rm','-f',self.ids[role])
        runtime_checkpoint('CLEANUP_RESOURCES')
        for kind, known in (('volume',self.volumes),('network',self.networks)):
            for name in known: docker(kind,'rm',name)
        for kind in ('container','volume','network'):
            need(not docker(kind,'ls','-q','--filter','label=com.docker.compose.project='+self.project).strip())

FIXTURE_CACHE_TARGET='/home/gradle/.gradle'
FIXTURE_CACHE_TMPFS=FIXTURE_CACHE_TARGET+':rw,noexec,nosuid,nodev,uid=1000,gid=1000,mode=0700,size=8388608'

def cover_fixture_image_volumes(model):
    # DRIVER is built FROM pinned Gradle and declares its cache VOLUME. The
    # selected CONTROLLER is instead a minimal pinned JRE image, with no VOLUME.
    # Inspect each exact role contract; never adopt anonymous data volumes.
    for role in ('sso-auth-peer','rpc-probe','production-controller'):
        if role not in model['services']:continue
        runtime_checkpoint('FIXTURE_IMAGE_VOLUMES',role)
        row=model['services'][role]
        declared=image(row['image'])['Config'].get('Volumes')
        need(declared is None or type(declared) is dict)
        require_volumes={} if declared is None else declared
        need(row.get('user')=='1000:1000')
        need(not any(m.get('target')==FIXTURE_CACHE_TARGET for m in row.get('volumes',[])))
        need(not any(value.split(':',1)[0]==FIXTURE_CACHE_TARGET for value in row.get('tmpfs',[])))
        if role=='production-controller':
            need(not require_volumes)
        else:
            need(set(require_volumes)=={FIXTURE_CACHE_TARGET})
            row.setdefault('tmpfs',[]).append(FIXTURE_CACHE_TMPFS)


def controller_fixture_classes(source):
    families=('Main','Controller','Delivery','Evidence','Policy','Transport','Migration','Historical')
    pattern=r'ProductionProviderAcceptance(Main|Controller|Delivery|Evidence|Policy|Transport|Migration|Historical)(\$[^/]+)?\.class'
    paths=sorted(source.glob('ProductionProviderAcceptance*.class'))
    for family in families:need((source/('ProductionProviderAcceptance'+family+'.class')).is_file())
    for path in paths:
        need(re.fullmatch(pattern,path.name) is not None and path.is_file() and not path.is_symlink() and path.stat().st_nlink==1)
    return paths


def bind(origin,target,readonly=True):
    return {'type':'bind','source':str(origin),'target':target,'read_only':readonly,'bind':{'create_host_path':False}}

def quota_extension(directory):
    # Disposable proof ACL extension only. Production generator and ACL stay untouched.
    password = secrets.token_hex(32)
    source_acl = (directory/'quota/users.acl').read_text()
    digest = hashlib.sha256(password.encode()).hexdigest()
    admin_password=secrets.token_hex(32);admin_hash=hashlib.sha256(admin_password.encode()).hexdigest()
    capacity_password=secrets.token_hex(32);capacity_hash=hashlib.sha256(capacity_password.encode()).hexdigest()
    extension=('user replica-proof-observer on #'+digest+' ~armoney:quota:v1:* -@all +auth +time +hmget +hget +hvals +hlen +pttl +type +evalsha +script|exists\n'
               +'user replica-proof-admin on #'+admin_hash+' ~armoney:quota:v1:* -@all +auth +config|get +config|set +script|flush +script|load +script|exists +evalsha +set +del +hset +hget +hlen +hmget +time +dbsize +exists +type +pttl\n')
    extension+='user replica-proof-capacity on #'+capacity_hash+' ~armoney:quota:v1:meta ~armoney:quota:v1:state ~armoney:quota:v1:owners -@all +auth +time +hget +hmget +hlen +pttl +type +evalsha +script|exists +hset +hincrby +del\n'
    path = private(directory/'quota-proof.acl',source_acl+extension)
    os.chown(path,999,999)
    # Only the Redis process reads these server files; preserve private 0600 mode.
    for name in ('certificate.crt','key.pem','ca.crt'): os.chown(directory/'quota/redis-quota'/name,999,999)
    copied=directory/'observer'; copied.mkdir(mode=0o700)
    for name in ('certificate.crt','key.pem','ca.crt'):
        shutil.copyfile(directory/'quota/observer'/name,copied/name); (copied/name).chmod(0o600)
    private(copied/'password',password)
    admin=directory/'admin';admin.mkdir(mode=0o700)
    for name in ('certificate.crt','key.pem','ca.crt'):
        shutil.copyfile(directory/'quota/initializer'/name,admin/name);(admin/name).chmod(0o600)
    private(admin/'password',admin_password)
    capacity=directory/'capacity';capacity.mkdir(mode=0o700)
    for name in ('certificate.crt','key.pem','ca.crt'):
        shutil.copyfile(directory/'quota/observer'/name,capacity/name);(capacity/name).chmod(0o600)
    private(capacity/'password',capacity_password)
    return path, copied

def full_migration_readmission_config(text):
    """Full-only generated Caddy overlay; probe and business GET use one proxy handler."""
    expression="""        expression `"https://" + {http.request.hostport} == "https://fixture.local:8443" && ({http.request.tls.server_name} == "" || {http.request.tls.server_name} == "fixture.local") && ({http.request.orig_uri}.matches('^/migration/(legacy|legacy/verify/status|legacy/account-oidc/callback([?].*)?|managed/callback([?].*)?)$'))`"""
    handler="    handle @migrationGet {\n        import migrationUpstream\n    }"
    need(type(text) is str and '_proof_ready' not in text)
    need(text.count(expression)==1 and text.count(handler)==1)
    # Admit only the two known fixture sites. The template itself stays unchanged.
    markers=('https://replica.fixture.local:443 {','https://fixture.local:8443 {')
    need(text.count('\nhttps://')==2 and all(text.count(marker)==1 for marker in markers))
    need('    route {' not in text)
    first,financial=text.split(markers[0],1)
    financial,managed=financial.split(markers[1],1)
    tls='    tls /run/replica-managed/edge.crt /run/replica-managed/edge.key\n'
    sites=[]
    for host,body in (('replica.fixture.local',financial),('fixture.local',managed)):
        need(body.startswith('\n'+tls) and body.endswith('}\n'))
        handlers=body[len('\n'+tls):-2]
        guard='    @wrongSni expression `{http.request.tls.server_name} != "" && {http.request.tls.server_name} != "'+host+'"`\n    respond @wrongSni 404\n'
        need(handlers.count(guard)==1 and handlers.count('@wrongSni expression')==1 and handlers.count('    respond @wrongSni 404\n')==1)
        need(handlers.index(guard)<handlers.index('    handle '))
        sites.append((host,handlers))
    # route preserves literal directive order: SNI denial must precede every proxy/handle.
    output=first
    for marker,(host,handlers) in zip(markers,sites):
        handlers=handlers.replace(expression,expression.replace('^/migration/(legacy|','^/migration/(_proof_ready|legacy|'),1).replace(
            handler,"    handle @migrationGet {\n        rewrite /migration/_proof_ready /health/ready\n        import migrationUpstream\n    }",1)
        output+=marker+'\n'+tls+'    route {\n'+''.join('    '+line if line.strip() else line for line in handlers.splitlines(keepends=True))+'    }\n}\n'
    # Caddy otherwise answers unmatched Host routes with an empty 200 on these listeners.
    output+='https://:443, https://:8443 {\n'+tls+'    respond 404\n}\n'
    return output


def prepare_model(directory,revision,images,pinned,nonce,kafka_network,managed_images=None,archive_sha=None):
    # Render complete selected source model privately before applying the frozen renderer.
    rpc=directory/'rpc'; quota=directory/'quota'
    private_step('GENERATE_RPC')
    if managed_images is None:
        command(['bash','infra/replicated-runtime/generate-rpc-credentials.sh',str(rpc)],timeout=240)
    else:
        config=private(directory/'replica-pki.properties',''.join(key+'='+secrets.token_hex(32)+'\n' for key in ('ca_password','store_password','trust_password')))
        command([str(Path(os.environ['JAVA_HOME'])/'bin/java'),'-cp',str(ROOT/'sso-service/provider/rpc-acceptance/build/install/armoney-sso-rpc-acceptance/lib/*'),
                 'com.arman.bank.sso.acceptance.ReplicaFixtureKeyStores',str(config),str(rpc)],timeout=250)
    private_step('GENERATE_QUOTA')
    command(['bash','infra/replicated-runtime/generate-quota-credentials.sh',str(quota)],timeout=240)
    private_step('SELECT_INPUTS')
    pair={name:secrets.token_urlsafe(40) for name in ('forward1','callback1','forward2','callback2')}
    pair_path=private(directory/'pair-keys.json',pair)
    env={'INTERNAL_AUTH_KEY':secrets.token_urlsafe(40),'LOCAL_DB_PASSWORD':secrets.token_urlsafe(32),'SSO_DB_PASSWORD':secrets.token_urlsafe(32),
         'SSO_ADMIN_PASSWORD':secrets.token_urlsafe(32),'SSO_CLIENT_SECRET':secrets.token_urlsafe(40),'AUTH_TO_SSO_STATUS_KEY':secrets.token_urlsafe(40),'ASSISTANT_DB_PASSWORD':secrets.token_urlsafe(32),
         'ASSISTANT_RUNTIME_DB_PASSWORD':secrets.token_urlsafe(32),'GATEWAY_ASSISTANT_KEY':secrets.token_urlsafe(40),'ASSISTANT_GATEWAY_KEY':secrets.token_urlsafe(40),
         'OPENAI_API_KEY':'synthetic-assistant-process-only','ARMONEY_HOST':'replica.fixture.local','RPC_TLS_DIR':str(rpc),
         'RPC_TLS_KEYSTORE_PASSWORD':(rpc/'secrets/keystore-password').read_text().strip(),'RPC_TLS_TRUSTSTORE_PASSWORD':(rpc/'secrets/truststore-password').read_text().strip(),
         'INTERNAL_METRICS_KEY':secrets.token_urlsafe(40)}
    need(len({env['AUTH_TO_SSO_STATUS_KEY'],env['INTERNAL_AUTH_KEY'],env['SSO_CLIENT_SECRET'],env['GATEWAY_ASSISTANT_KEY'],env['ASSISTANT_GATEWAY_KEY'],*pair.values()})==9)
    private_step('CHECK_REQUIRED_INPUTS');selected_required_inputs(env)
    envfile=private(directory/'selected.env',''.join(k+'='+v+'\n' for k,v in env.items()))
    args=['compose','--project-name','armoney-replicated-test-'+nonce,'--env-file',str(envfile)]
    for name in SELECTED_COMPOSE:args+=['-f',str(ROOT/name)]
    private_step('RESOLVE_SELECTED')
    model=json.loads(docker(*args,'config','--format','json'))
    for name,row in model['services'].items():
        row.pop('build',None); strip_known_ports(name,row); row.pop('depends_on',None)
        if name in JAVA: row['image']=images[name]; row['user']='1000:1000'
        elif name=='ai-assistant-service': row['image']=images['assistant']; row['user']='1000:1000'
        elif name=='sso-service': row['image']=images['sso']
        elif name=='edge': row['image']=pinned['edge']
        elif name=='assistant-db': row['image']=pinned['pgvector']
        elif name.endswith('-db'): row['image']=pinned['postgres']
        else: need(name=='assistant-ingestion'); row['image']=images['normal-assistant']
    # Operator job uses normal production Assistant.dll. It is not part of the runtime inventory.
    model['services'].pop('assistant-ingestion',None)
    for role in JAVA:
        environment=model['services'][role]['environment']; environment['EMAIL_DELIVERY_ENABLED']='false'; environment['TRANSACTION_SMS_ENABLED']='false'
        if role in ('app-gateway','wallet-service'):environment['INTERNAL_METRICS_KEY']=env['INTERNAL_METRICS_KEY']
        if role=='auth-service' and managed_images is None:
            for key in tuple(environment):
                if key.startswith(('SSO_','REGISTRATION_','LOGIN_PROOF_')): environment.pop(key)
    assistant=model['services']['ai-assistant-service']['environment']
    assistant.pop('INTERNAL_AUTH_KEY',None); assistant.pop('OPENAI_API_KEY',None)
    assistant['ASSISTANT_FIXTURE_MODE']='synthetic-provider-only'
    profile=None
    if managed_images is not None:
        profile=module(ROOT/'sso-service/provider/rpc-acceptance/replica-managed-profile.py','replica_managed_profile').build_profile(
            model,directory,managed_images,revision,archive_sha,rpc)
        config_path=Path(profile.edge['config'])
        config_text=full_migration_readmission_config(config_path.read_text())
        config_path.write_text(config_text,encoding='utf-8',newline='\n')
        model=profile.model
    base=private(directory/'base.json',model)
    rendered=directory/'replicated.json'
    private_step('RENDER_REPLICAS')
    renderer_preflight(model,pair)
    command([sys.executable,'-B','scripts/render-replicated-runtime.py','--input',str(base),'--output',str(rendered),'--credentials',str(rpc),
             '--quota-credentials',str(quota),'--pair-keys',str(pair_path),'--source-revision',revision,'--edge-variant','Caddyfile'])
    model=json.loads(rendered.read_text())
    if profile is not None:
        need(model['services']['provider-email-receiver']['image']==PINS['python'])
        model['services']['provider-email-receiver']['image']=pinned['python']
        # The frozen renderer clones normal service plumbing. Apply only phase
        # selection on top of those exact expected complete replica environments.
        model['services']['edge']['volumes']=[v for v in model['services']['edge']['volumes'] if v['target']!='/etc/caddy/Caddyfile']
        model['services']['edge']['volumes'].append(bind(profile.edge['config'],'/etc/caddy/Caddyfile'))
        for role in ('auth-service','auth-b'):
            for phase in profile.phase_environments.values():
                if role in phase:
                    # Preserve all actual service dependencies/pools added by rendering.
                    phase[role]={**model['services'][role]['environment'],**phase[role]}
        # The initial admitted phase is explicitly historical on both Auth nodes.
        for role,environment in profile.phase_environments['historical'].items():
            model['services'][role]['environment']=environment
    private_step('INSPECT_FIXTURE_VOLUMES')
    cover_fixture_image_volumes(model)
    private_step('EXTEND_QUOTA');acl,observer=quota_extension(directory)
    model['services']['redis-quota']['image']=pinned['redis']
    for mount in model['services']['redis-quota']['volumes']:
        if mount['target']=='/run/quota/users.acl':mount['source']=str(acl)
    private_step('CONFIGURE_TRANSPORT')
    for name,row in model['services'].items():
        row.setdefault('labels',{})[LABEL]=nonce
        strip_known_ports(name,row); row.pop('depends_on',None); row.pop('profiles',None)
        if name in ('payment-service','payment-b'):
            row['environment']['PAYMENT_KAFKA_SAGA_ENABLED']='true'
        if name in ('ledger-service','ledger-b'):
            row['environment']['LEDGER_KAFKA_ENABLED']='true'
        if name in ('payment-service','payment-b','ledger-service','ledger-b'):
            principal='payment' if name.startswith('payment') else 'ledger'
            row['environment'].update(KAFKA_BOOTSTRAP_SERVERS='kafka-broker-1:9092,kafka-broker-2:9092,kafka-broker-3:9092',
                KAFKA_SSL_KEYSTORE_LOCATION='/run/kafka/keystore.p12',KAFKA_SSL_TRUSTSTORE_LOCATION='/run/kafka/truststore.p12',
                KAFKA_SSL_KEYSTORE_PASSWORD=(directory/'kafka-secrets'/principal/'password').read_text().strip(),
                KAFKA_SSL_TRUSTSTORE_PASSWORD=(directory/'kafka-secrets'/principal/'password').read_text().strip(),
                KAFKA_SSL_KEY_PASSWORD=(directory/'kafka-secrets'/principal/'password').read_text().strip())
            row['volumes'] += [bind(directory/'kafka-secrets'/principal/f,'/run/kafka/'+f) for f in ('keystore.p12','truststore.p12')]
            row['networks']['saga-kafka']=None
    model['networks']['saga-kafka']={'external':True,'name':kafka_network}
    for name,value in model['networks'].items():
        if not value.get('external'): value['internal']=True; value['labels']={LABEL:nonce}
    for value in model.get('volumes',{}).values(): value['labels']={LABEL:nonce}
    # Dedicated frozen renderer paths stay unchanged; only assign explicit names to private resources.
    private_step('NAME_RESOURCES');project='armoney-replicated-test-'+nonce
    for kind in ('networks','volumes'):
        for key,value in model.get(kind,{}).items():
            if not value.get('external'): value['name']=project+'_'+key
    prepare_profile_readers(model,profile,directory)
    return model,env,observer,profile

def prepare_profile_readers(model,profile,directory):
    if profile is None:return
    # The stock Keycloak image inherits UID 1000 even when Compose omits user.
    # Make that existing non-root identity explicit so the same private reader
    # preparation used by other fixture services also covers SSO's CA and leaves.
    sso=model['services']['sso-service']
    need(sso.get('user') in (None,'1000','1000:1000'))
    need(image(sso['image'])['Config'].get('User') in ('1000','1000:1000'))
    sso['user']='1000:1000'
    # Bind file readers only; the CA private directory is never a runtime mount.
    readers=directory/'runtime-readers';readers.mkdir(mode=0o700)
    root_inputs={str(profile.inputs['ca_file']),str(profile.inputs['provider_email'])}
    for row in model['services'].values():
        if row.get('user')=='1000:1000':
            for mount in row.get('volumes',[]):
                path=Path(mount.get('source',''))
                if mount.get('type')=='bind' and directory in path.parents and path.is_file():
                    if str(path) in root_inputs:
                        copied=readers/path.name
                        if not copied.exists():shutil.copyfile(path,copied);copied.chmod(0o600);os.chown(copied,1000,1000)
                        mount['source']=str(copied)
                    else:os.chown(path,1000,1000)


CADDY_VALIDATE_ARGS=('caddy','validate','--config','/etc/caddy/Caddyfile')
TOOL_FAILURE_CATEGORIES=('EXEC_PERMISSION','FILE_PERMISSION','READ_ONLY','TLS_CERTIFICATE','CADDY_CONFIG','OTHER')

def tool_capabilities(image_id,args):
    if tuple(args)!=CADDY_VALIDATE_ARGS:return []
    # The pinned official binary carries NET_BIND_SERVICE as a file capability;
    # execution itself needs this bounding-set entry even for validate/version.
    expected=image(PINS['edge'],digest=PINS['edge'])['Id']
    need(image_id==expected)
    return ['NET_BIND_SERVICE']

def admit_tool_capabilities(actual,expected):
    # Docker Engine may return the canonical CAP_ spelling. Admit only this
    # single proven equivalence, never normalize arbitrary capability names.
    actual=[] if actual is None else actual
    need(type(actual) is list and expected in ([],['NET_BIND_SERVICE']))
    need(actual==expected or (expected==['NET_BIND_SERVICE'] and actual==['CAP_NET_BIND_SERVICE']))


MANAGED_NESTED_TRACE_FUNCTIONS={'MIGRATION_WITNESS': ('require', 'load_drivers', 'bounded', 'canonical_id', '__init__', 'digest', 'text', 'provision_historical', 'request', 'canonical_queries', 'witness_until_decision', 'retain', 'wrapped', 'post'), 'PREFINAL': ('configuration', '__init__', 'handle_starttag', 'handle_endtag', 'cookie', 'forms_response', 'post', 'authorization', 'provider_callback', 'execute'), 'COMPLETE': ('response_forms', '__init__', 'handle_starttag', 'handle_endtag')}
MANAGED_NESTED_TRACE_FUNCTIONS['CORE']=('require', 'unique', 'parse_json', 'expected_status', 'submit', 'follow', 'authorize', 'client_redirect', 'callback', 'read_private', 'before_post', 'request', 'control', '__init__', 'handle_starttag', 'handle_endtag', 'handle_data', 'require_phone_transition', 'await_registration_info', 'outcomes', 'confirmation_ids', 'session_count', 'proof', 'token_response', 'inspect_jwt', 'check_nonce')


def valid_native_delivery_diagnostic(value):
    base={'diagnostic','read_stage','failure_kind'}
    if type(value) is not dict:return False
    version=value.get('diagnostic')
    if version=='NATIVE_DELIVERY_READ_V1':
        if set(value)!=base:return False
    elif version in ('NATIVE_DELIVERY_READ_V2','NATIVE_DELIVERY_READ_V3'):
        extra={'read_purpose','challenge_state','outbox_state','attempt_bucket'} if version=='NATIVE_DELIVERY_READ_V3' else set()
        if set(value)!=base|{'worker_state','smtp_health'}|extra:return False
        if version=='NATIVE_DELIVERY_READ_V3':
            fields={'read_purpose':('REGISTRATION_EMAIL','REGISTRATION_PHONE'),
                'challenge_state':('UNOBSERVED','ENROLLMENT_MISSING','NONE','PENDING_DELIVERY','OPEN','CONSUMED','SUPERSEDED','LOCKED','DELIVERY_FAILED','EXPIRED','UNKNOWN'),
                'outbox_state':('UNOBSERVED','NONE','PENDING','LEASED','RETRY_WAIT','ACCEPTED','FAILED','EXPIRED','UNKNOWN'),
                'attempt_bucket':('UNOBSERVED','NONE','ZERO','NONZERO','UNKNOWN')}
            if any(type(value[key]) is not str or value[key] not in allowed for key,allowed in fields.items()):return False
        if type(value['worker_state']) is not str or value['worker_state'] not in ('NOT_CLAIMED','CLAIMED','VALIDATED','TRANSPORT_REJECTED','TRANSPORT_ACK','RECEIVE_REJECTED','CAPTURED','FINISH_REJECTED','ACCEPTED','BLOCKED'):return False
        if type(value['smtp_health']) is not str or value['smtp_health'] not in ('HEALTHY','FAILED_BEFORE_ACK','FAILED_AFTER_ACK','CLOSED'):return False
    else:return False
    return (type(value['read_stage']) is str and value['read_stage'] in ('ADMISSION','DB_ACCEPTANCE','CAPTURE','METADATA','FENCE','READY','CLOSED')
        and type(value['failure_kind']) is str and value['failure_kind'] in ('DEADLINE','INTERRUPTED','SQL_OR_UNAVAILABLE','OTHER'))


def diagnostic_pairs(items):
    result={}
    for key,value in items:
        if key in result:raise ValueError('Duplicate diagnostic field')
        result[key]=value
    return result


def managed_failure_metadata(stderr):
    if type(stderr) is not str or len(stderr)>8192:return None
    lines=stderr.splitlines()
    if len(lines)!=2 or lines[1]!='Managed replica preparation non-PASS; private diagnostics withheld':return None
    try:value=json.loads(lines[0],object_pairs_hook=diagnostic_pairs)
    except (ValueError,TypeError):return None
    if type(value) is not dict or set(value)!={'managed_failure'}:return None
    value=value['managed_failure']
    if type(value) is not dict:return None
    expected={'phase','exception_type','http_status','trace'}
    if value.get('phase')=='provision':expected.add('provision_stage')
    if 'native_delivery_read' in value:expected.add('native_delivery_read')
    if 'registration_send_feedback' in value:expected.add('registration_send_feedback')
    if 'migration_response_provenance' in value:expected.add('migration_response_provenance')
    if 'migration_response_shape' in value:expected.add('migration_response_shape')
    if set(value)!=expected:return None
    if value.get('phase')=='provision' and value['provision_stage'] not in ('config','token','absent','create','clients','roles','flows','actions','profiles','policies','activate','readback'):return None
    if value['phase'] not in ('provision','historical','enroll_sender','enroll_recipient','migration','OTHER'):return None
    if value['exception_type'] not in ('RuntimeError','ValueError','KeyError','TypeError','AssertionError','HTTPError','URLError','TimeoutError','KeyboardInterrupt','OTHER'):return None
    if 'native_delivery_read' in value:
        native=value['native_delivery_read']
        if value.get('phase') not in ('enroll_sender','enroll_recipient') or value.get('http_status')!=503:return None
        if not valid_native_delivery_diagnostic(native):return None
    if 'registration_send_feedback' in value:
        feedback=value['registration_send_feedback'];native=value.get('native_delivery_read')
        if value.get('phase') not in ('enroll_sender','enroll_recipient') or value.get('http_status')!=503:return None
        if type(feedback) is not dict or set(feedback)!={'read_purpose','kind'}:return None
        if feedback.get('read_purpose')!='REGISTRATION_EMAIL' or type(feedback.get('kind')) is not str or feedback['kind'] not in ('ACKNOWLEDGED','BRIDGE_REJECTED','VERIFICATION_UNAVAILABLE','UNKNOWN'):return None
        if not valid_native_delivery_diagnostic(native) or native.get('diagnostic')!='NATIVE_DELIVERY_READ_V3' or native.get('read_purpose')!=feedback['read_purpose']:return None
    if 'migration_response_provenance' in value:
        if value.get('phase')!='migration' or value.get('http_status')!=503 or type(value['migration_response_provenance']) is not str or value['migration_response_provenance'] not in ('GATEWAY_REJECTION','AUTH_UNAVAILABLE','UNKNOWN'):return None
    if 'migration_response_shape' in value:
        shape=value['migration_response_shape']
        if value.get('phase')!='migration' or value.get('http_status')!=503 or value.get('migration_response_provenance') not in ('GATEWAY_REJECTION','AUTH_UNAVAILABLE','UNKNOWN'):return None
        if type(shape) is not dict or set(shape)!={'content_type_shape','body_shape','body_length_bucket'}:return None
        if type(shape['content_type_shape']) is not str or shape['content_type_shape'] not in ('CANONICAL','EQUIVALENT','MISSING','MULTIPLE','OTHER'):return None
        if type(shape['body_shape']) is not str or shape['body_shape'] not in ('GATEWAY_STATIC','AUTH_STATIC','EMPTY','OTHER'):return None
        if type(shape['body_length_bucket']) is not str or shape['body_length_bucket'] not in ('ZERO','NONZERO'):return None
        if (shape['body_shape']=='EMPTY')!=(shape['body_length_bucket']=='ZERO'):return None
    status=value['http_status']
    if status is not None and (type(status) is not int or not 100<=status<=599):return None
    if type(value['trace']) is not list or len(value['trace'])>6:return None
    for frame in value['trace']:
        if type(frame) is not dict or set(frame) not in ({'function','line'},{'module','function','line'}):return None
        if 'module' in frame:
            if type(frame['module']) is not str or frame['module'] not in MANAGED_NESTED_TRACE_FUNCTIONS:return None
            functions=MANAGED_NESTED_TRACE_FUNCTIONS[frame['module']]
        else:functions=('main','prepare_phase','enroll','initialize_migration_provider','require','bounded')
        if type(frame['function']) is not str or frame['function'] not in functions:return None
        if type(frame['line']) is not int or not 0<frame['line']<=100000:return None
    return value


def readiness_failure_metadata(stderr):
    if type(stderr) is not str or len(stderr)>2048:return None
    try:outer=json.loads(stderr)
    except (TypeError,ValueError):return None
    if type(outer) is not dict or set(outer)!={'readiness_failure'}:return None
    value=outer['readiness_failure']
    if type(value) is not dict or set(value)!={'role','gate','http_status','exception_type'}:return None
    if value['role'] not in ('auth-service','auth-b','production-controller','sso-service','sms-sandbox','gateway-g1','gateway-g2','edge'):return None
    if value['gate'] not in ('HTTP','TCP'):return None
    if value['exception_type'] not in ('NONE','OTHER','HTTPError','URLError','TimeoutError','ConnectionError','ConnectionRefusedError','OSError'):return None
    if 'native_delivery_read' in value:
        native=value['native_delivery_read']
        if value.get('phase') not in ('enroll_sender','enroll_recipient') or value.get('http_status')!=503:return None
        if not valid_native_delivery_diagnostic(native):return None
    status=value['http_status']
    if status is not None and (type(status) is not int or not 100<=status<=599):return None
    return value


def raise_tool_failure(cli_exit_code,container_exit_code,stderr):
    text=stderr.lower() if type(stderr) is str else ''
    patterns=(('EXEC_PERMISSION',('operation not permitted',)),('FILE_PERMISSION',('permission denied',)),
              ('READ_ONLY',('read-only file system',)),('TLS_CERTIFICATE',('loading certificates','private key does not match','malformed certificate')),
              ('CADDY_CONFIG',('unrecognized directive','parsing caddyfile','adapting config')))
    category=next((name for name,markers in patterns if any(marker in text for marker in markers)),'OTHER')
    error=RuntimeError('Replica one-off tool failed; private details withheld')
    error.proof_readiness_failure=readiness_failure_metadata(stderr)
    error.proof_managed_failure=managed_failure_metadata(stderr)
    error.proof_tool_failure={'cli_exit_code':cli_exit_code,'container_exit_code':container_exit_code,'category':category}
    raise error


BARRIER_FAILURE_REASONS=('CHILD_EXIT_BEFORE_BARRIER','BARRIER_DEADLINE','BARRIER_REJECTED')


def preserve_barrier_failure(child,deadline,error):
    """Drain only on failure; attach closed metadata, never private stdout/stderr."""
    code=child.poll()
    reason='CHILD_EXIT_BEFORE_BARRIER' if code is not None else ('BARRIER_DEADLINE' if time.monotonic()>=deadline else 'BARRIER_REJECTED')
    if code is None:
        try:child.kill()
        except Exception:pass
    try:
        unused_stdout,stderr=child.communicate(timeout=10)
        diagnostic=managed_failure_metadata(stderr)
        if diagnostic is not None:error.proof_managed_failure=diagnostic
    except Exception:pass
    code=child.poll()
    error.proof_barrier_failure={'reason':reason,'child_exit_code':code if type(code) is int and -2147483648<=code<=2147483647 else None}


def phase_remaining(deadline,cap):
    need(type(deadline) in (int,float) and math.isfinite(deadline))
    need(type(cap) in (int,float) and math.isfinite(cap) and cap>0)
    remaining=deadline-time.monotonic();need(remaining>0)
    return min(cap,remaining)


def tool(runtime, image_id, args, mounts, networks=('bank',), environment=None, timeout=180, allow_failure=False, barrier=None,deadline=None):
    """Create, inspect and only then start a bounded one-shot owned helper."""
    if deadline is not None:timeout=phase_remaining(deadline,timeout)
    runtime.inventory()
    runtime_checkpoint('TOOL_ADMIT')
    caps=tool_capabilities(image_id,args)
    name=runtime.project+'-tool-'+uuid.uuid4().hex
    create=['create','--name',name,'--entrypoint','','--network',runtime.model['networks'][networks[0]]['name'],'--user','0:0','--read-only','--cap-drop=ALL',
            '--security-opt=no-new-privileges:true','--tmpfs','/tmp','--label',LABEL+'='+runtime.nonce]
    for capability in caps:create+=['--cap-add',capability]
    for origin,target,readonly in mounts:
        need(Path(origin).exists() and not Path(origin).is_symlink())
        create+=['--mount','type=bind,source='+str(origin)+',target='+target+(',readonly' if readonly else '')]
    if environment: create+=['--env-file',str(environment)]
    identity=docker(*create,image_id,*args).strip()
    need(re.fullmatch('[a-f0-9]{64}',identity) is not None)
    runtime.jobs[identity]=name
    try:
        for network in networks[1:]: docker('network','connect',runtime.model['networks'][network]['name'],identity)
        row=json.loads(docker('inspect',identity))[0]; hc=row['HostConfig']
        need(row['Image']==image_id and row['Name']=='/'+name and row['Config']['Labels'].get(LABEL)==runtime.nonce)
        need(row['Config']['User']=='0:0' and row['Config']['Cmd']==list(args) and not hc['Privileged'] and hc['ReadonlyRootfs'])
        need(not row['Config'].get('Entrypoint'))
        need(not any(hc.get(k) for k in ('PortBindings','PublishAllPorts','Devices','DeviceRequests','VolumesFrom','PidMode','UTSMode','UsernsMode')))
        admit_tool_capabilities(hc.get('CapAdd'),caps)
        need(hc.get('CapDrop')==['ALL'] and hc.get('SecurityOpt')==['no-new-privileges:true'])
        need(set(row['NetworkSettings']['Networks'])=={runtime.model['networks'][key]['name'] for key in networks})
        actual=[m for m in row['Mounts'] if m['Type']!='tmpfs']; need(len(actual)==len(mounts))
        for mount in actual: need(mount['Type']=='bind' and (Path(mount['Source']),mount['Destination'],not mount['RW']) in [(Path(a),b,c) for a,b,c in mounts])
        # Docker wait/start can return a nonzero child code; keep raw diagnostics private.
        runtime_checkpoint('TOOL_START')
        if deadline is not None:timeout=phase_remaining(deadline,timeout)
        if barrier is None:
            result=subprocess.run(['docker','--host',HOST,'start','-a',identity],capture_output=True,text=True,timeout=timeout)
        else:
            began=time.monotonic()
            with subprocess.Popen(['docker','--host',HOST,'start','-a',identity],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) as child:
                try:
                    barrier(child,began+timeout)
                    remaining=timeout-(time.monotonic()-began)
                    if deadline is not None:remaining=phase_remaining(deadline,remaining);need(remaining>0)
                    stdout,stderr=child.communicate(timeout=remaining if deadline is not None else max(.1,remaining))
                    result=subprocess.CompletedProcess(child.args,child.returncode,stdout,stderr)
                except BaseException as error:
                    try:preserve_barrier_failure(child,began+timeout,error)
                    except Exception:pass  # Diagnostic failure must not replace the original barrier failure.
                    raise
        state=json.loads(docker('inspect',identity))[0]['State']
        runtime_checkpoint('TOOL_EXIT')
        need(not state['Running'])
        if not allow_failure and (result.returncode!=0 or state['ExitCode']!=0):raise_tool_failure(result.returncode,state['ExitCode'],result.stderr)
        return state['ExitCode'],result.stdout
    finally:
        row=json.loads(docker('inspect',identity))[0]
        need(row['Name']=='/'+name and row['Config']['Labels'].get(LABEL)==runtime.nonce)
        docker('rm','-f',identity); runtime.jobs.pop(identity,None)

def probe_mounts(directory):
    return [(ROOT,str(ROOT),True)]

def public_setup(sessions):
    """Supported public Auth/session/wallet APIs only. No SQL or funds here."""
    def request(gateway,method,path,token=None,body=None):
        headers={'Content-Type':'application/json'}
        if token:headers['Authorization']='Bearer '+token
        req=urllib.request.Request('http://'+gateway+':8080'+path,data=None if body is None else json.dumps(body).encode(),headers=headers,method=method)
        try: response=urllib.request.urlopen(req,timeout=20)
        except urllib.error.HTTPError as error: response=error
        with response:
            raw=response.read(65537); need(len(raw)<=65536)
            return response.status,json.loads(raw) if raw else None
    sessions=private_input(sessions);result={}
    for index,role in enumerate(('sender','recipient')):
        phone='+97158'+str(secrets.randbelow(10000000)).zfill(7)
        credentials={'email':'replica-proof-'+uuid.uuid4().hex+'@example.test','password':secrets.token_urlsafe(32)}
        code,_=request('gateway-g1','POST','/v1/auth/register',body={**credentials,'phone_number':phone}); need(code==202)
        tokens=[]
        for _ in range(2 if role=='sender' else 1):
            code,login=request('gateway-g1','POST','/v1/auth/login',body=credentials); need(code==200);tokens.append(login['access_token'])
        code,me=request('gateway-g1','GET','/v1/auth/me',tokens[0]);need(code==200);owner=me['id'];need(str(uuid.UUID(owner))==owner)
        for token in tokens:
            for gateway in ('gateway-g1','gateway-g2'):
                code,me=request(gateway,'GET','/v1/auth/me',token);need(code==200 and me['id']==owner)
        code,_=request('gateway-g1','PUT','/v1/users/me',tokens[0],{'display_name':'Synthetic Replica '+str(index)});need(code==200)
        code,_=request('gateway-g1','POST','/v1/wallets',tokens[0],{'currency':'AED'});need(code in (200,202))
        deadline=time.monotonic()+90
        while True:
            code,wallets=request('gateway-g1','GET','/v1/wallets',tokens[0]);need(code==200)
            if len(wallets['wallets'])==1 and wallets['wallets'][0]['provisioning_status']=='READY': break
            need(time.monotonic()<deadline);time.sleep(1)
        wallet=wallets['wallets'][0]['id'];need(str(uuid.UUID(wallet))==wallet)
        code,balance=request('gateway-g2','GET','/v1/wallets/'+wallet+'/balance',tokens[0]);need(code==200 and balance['balance_minor']==0 and type(balance['balance_minor']) is int and balance['currency']=='AED')
        result[role]={'identity_id':owner,'phone_number':phone,'wallet_id':wallet,'tokens':tokens}
    need(set(result)=={'sender','recipient'})
    Path(sessions).write_text(json.dumps(result));Path(sessions).chmod(0o600)

def managed_mounts(profile):
    inputs=profile.inputs
    paths=[*inputs['acceptance'].values(),inputs['provision'],inputs['control_key'],inputs['ca_file'],inputs['provider_email'],str(Path(inputs['provision']).parent/'profile.json')]
    return [(ROOT,str(ROOT),True)]+[(Path(path),str(path),True) for path in dict.fromkeys(paths)]

def managed_ready(runtime,probe,role,environment,mounts,deadline=None):
    global managed_readiness_role
    managed_readiness_role=role
    need(role in ('auth-service','auth-b','production-controller','sso-service','sso-auth-peer','sms-sandbox'))
    path='/sso/realms/master' if role=='sso-service' else '/health/ready'
    # Auth uses ServiceRuntime /health/ready. The controller uses the TCP gate
    # below; peer readiness is gRPC-only and is never claimed by this helper.
    need(role!='sso-auth-peer')
    port=8092 if role=='production-controller' else 8080
    script=("import time,urllib.request\nu=urllib.request.build_opener(urllib.request.ProxyHandler({}))\nend=time.monotonic()+150\nwhile True:\n try:\n  r=u.open("+repr('http://'+role+':'+str(port)+path)+",timeout=2);ok=r.status==200;r.close()\n  if ok:break\n except Exception:pass\n if time.monotonic()>end:raise SystemExit(1)\n time.sleep(.5)\n")
    if role=='sso-service' and runtime.model['services'][role]['environment'].get('INTERNAL_GRPC_ENABLED')=='true':
        script+="gate='TCP';last_status=None\nimport socket\nwhile True:\n try:\n  s=socket.create_connection(('sso-service',9090),timeout=2);s.close();break\n except OSError:pass\n if time.monotonic()>end:raise SystemExit(1)\n time.sleep(.5)\n"
    if role=='production-controller':
        script="import socket,time\nend=time.monotonic()+150\nwhile True:\n try:\n  s=socket.create_connection(('production-controller',8092),timeout=2);s.close();break\n except OSError:\n  if time.monotonic()>end:raise SystemExit(1)\n  time.sleep(.5)\n"
    # Fixed metadata only; no URL, body, credentials or exception text.
    prefix=("import json,sys\nlast_status=None;last_exception='NONE';gate='"+('TCP' if role=='production-controller' else 'HTTP')+"'\ndef failed():\n print(json.dumps({'readiness_failure':{'role':"+repr(role)+",'gate':gate,'http_status':last_status,'exception_type':last_exception}},separators=(',',':')),file=sys.stderr);raise SystemExit(1)\n")
    script=script.replace('raise SystemExit(1)','failed()')
    script=script.replace('ok=r.status==200;r.close()',"ok=r.status==200;last_status=r.status;last_exception='NONE';r.close()")
    script=script.replace('except Exception:pass',"except Exception as failure:\n  last_exception=type(failure).__name__ if type(failure).__name__ in ('HTTPError','URLError','TimeoutError','ConnectionError','OSError') else 'OTHER'\n  last_status=failure.code if isinstance(failure,urllib.error.HTTPError) else None")
    script=script.replace('except OSError:',"except OSError as failure:\n  last_exception=type(failure).__name__ if type(failure).__name__ in ('TimeoutError','ConnectionRefusedError','OSError') else 'OTHER'\n ")
    script=prefix+script
    if deadline is not None:script=script.replace('time.monotonic()+150','time.monotonic()+'+repr(phase_remaining(deadline,150)))
    runtime_checkpoint('MANAGED_READINESS',role)
    try:
        options={} if deadline is None else {'deadline':deadline}
        tool(runtime,probe,('python3','-B','-c',script),mounts,environment=environment,timeout=170 if deadline is None else phase_remaining(deadline,170),**options)
        if deadline is not None:phase_remaining(deadline,170)
    except BaseException as error:
        error.proof_readiness_state={'available':False}
        try:
            runtime.inventory()
            identity=runtime.ids[role]
            row=json.loads(docker('inspect',identity))[0]
            need(row['Id']==identity and row['Config']['Labels'].get(LABEL)==runtime.nonce and row['Config']['Labels'].get('com.docker.compose.service')==role)
            state=row['State'];status=state.get('Status');code=state.get('ExitCode')
            need(status in ('created','running','paused','restarting','removing','exited','dead') and type(code) is int and -2147483648<=code<=2147483647 and type(state.get('OOMKilled')) is bool)
            error.proof_readiness_state={'available':True,'status':status,'exit_code':code,'oom_killed':state['OOMKilled']}
        except BaseException:pass
        runtime_checkpoint('MANAGED_READINESS',role)
        raise
    managed_readiness_role=None


def managed_sso_readmitted(runtime,probe,phase,environment,mounts,deadline):
    """Technical readiness of SSO's retained outbound channel, never a business retry."""
    global managed_readiness_role
    need(phase in ('managed_sender','managed_recipient','migration_delivery','decision_primary'))
    values=runtime.model['services']['sso-service']['environment']
    need(values.get('INTERNAL_RPC_TRANSPORT') in (None,'http','grpc'))
    if values.get('INTERNAL_RPC_TRANSPORT')!='grpc':return False
    budget=phase_remaining(deadline,360);managed_readiness_role='sso-service'
    script=r"""import time,urllib.request,urllib.error,json,sys,re
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*args,**kwargs):return None
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
end=time.monotonic()+BUDGET
last_status=None;last_exception='NONE'
while True:
 remaining=end-time.monotonic()
 if remaining<=0:break
 try:
  with opener.open('http://sso-service:8080/sso/realms/armoney/armoney-status/rpc-ready',timeout=min(2,remaining)) as response:
   last_status=response.status;last_exception='NONE'
   types=response.headers.get_all('Content-Type',[])
   valid_type=len(types)==1 and re.fullmatch(r'(?i)application/json(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?',types[0]) is not None
   empty=response.read(1)==b''
   if last_status==200 and valid_type and empty and time.monotonic()<end:raise SystemExit(0)
 except urllib.error.HTTPError as error:
  last_status=error.code;last_exception='HTTPError';error.close()
 except Exception as error:
  last_status=None;last_exception=type(error).__name__ if type(error).__name__ in ('URLError','TimeoutError','ConnectionError','OSError') else 'OTHER'
 remaining=end-time.monotonic()
 if remaining<=0:break
 time.sleep(min(.5,remaining))
print(json.dumps({'readiness_failure':{'role':'sso-service','gate':'HTTP','http_status':last_status,'exception_type':last_exception}},separators=(',',':')),file=sys.stderr)
raise SystemExit(1)
""".replace('BUDGET',repr(budget))
    runtime_checkpoint('MANAGED_READINESS','sso-service')
    tool(runtime,probe,('python3','-B','-c',script),mounts,environment=environment,timeout=budget,deadline=deadline)
    phase_remaining(deadline,360);managed_readiness_role=None
    return True

def managed_edge_readmitted(runtime,probe,phase,environment,mounts,deadline,ca_file):
    """Readmit both gateways and the public TLS edge under the original phase clock."""
    global managed_readiness_role
    need(phase in ('managed_sender','managed_recipient','migration_delivery','decision_primary'))
    values=runtime.model['services']['sso-service']['environment']
    need(values.get('INTERNAL_RPC_TRANSPORT') in (None,'http','grpc'))
    if values.get('INTERNAL_RPC_TRANSPORT')!='grpc':return False
    budget=phase_remaining(deadline,360)
    script=r"""import time,urllib.request,urllib.error,json,sys,re,ssl,http.client
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*args,**kwargs):return None
class EdgeConnection(http.client.HTTPSConnection):
 def connect(self):
  if (self.host,self.port) not in (('replica.fixture.local',443),('fixture.local',8443)):raise ValueError('fixed_technical_endpoint')
  self.sock=self._create_connection(('edge',self.port),self.timeout,self.source_address)
  self.sock=self._context.wrap_socket(self.sock,server_hostname=self.host)
class EdgeHandler(urllib.request.HTTPSHandler):
 def https_open(self,request):return self.do_open(EdgeConnection,request,context=self._context)
context=ssl.create_default_context(cafile=CA_FILE)
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),EdgeHandler(context=context))
end=time.monotonic()+BUDGET
for role,url in (('gateway-g1','http://gateway-g1:8080/health/ready'),('gateway-g2','http://gateway-g2:8080/health/ready'),('edge','https://replica.fixture.local/health/ready'),('edge','https://fixture.local:8443/migration/_proof_ready')):
 last_status=None;last_exception='NONE';ready=False
 while True:
  remaining=end-time.monotonic()
  if remaining<=0:break
  try:
   with opener.open(url,timeout=min(2,remaining)) as response:
    last_status=response.status;last_exception='NONE'
    types=response.headers.get_all('Content-Type',[])
    valid_type=len(types)==1 and re.fullmatch(r'(?i)application/json(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?',types[0]) is not None
    body=response.read(65)
    valid_body=len(body)<=64 and json.loads(body)=={'status':'UP'}
    if last_status==200 and valid_type and valid_body and time.monotonic()<end:ready=True;break
  except urllib.error.HTTPError as error:
   last_status=error.code;last_exception='HTTPError';error.close()
  except Exception as error:
   last_status=None;last_exception=type(error).__name__ if type(error).__name__ in ('URLError','TimeoutError','ConnectionError','OSError') else 'OTHER'
  remaining=end-time.monotonic()
  if remaining<=0:break
  time.sleep(min(.5,remaining))
 if not ready:
  print(json.dumps({'readiness_failure':{'role':role,'gate':'HTTP','http_status':last_status,'exception_type':last_exception}},separators=(',',':')),file=sys.stderr)
  raise SystemExit(1)
raise SystemExit(0)
""".replace('CA_FILE',repr(str(ca_file))).replace('BUDGET',repr(budget))
    managed_readiness_role='edge';runtime_checkpoint('MANAGED_READINESS','edge')
    tool(runtime,probe,('python3','-B','-c',script),mounts,environment=environment,timeout=budget,deadline=deadline)
    phase_remaining(deadline,360);managed_readiness_role=None
    return True

def prepare_managed_authority(runtime,profile,images,directory,helper_env):
    """Same DBs, real historical APIs/registration OTPs/DECISION; no funding."""
    global managed_subphase
    phase_end=None
    mounts=managed_mounts(profile);profile_path=Path(profile.inputs['provision']).parent/'profile.json'
    def phase(name,original=None,barrier=None):
        global managed_subphase
        need(name in ('provision','historical','enroll_sender','enroll_recipient','migration'));managed_subphase=name
        args=['python3','-B',str(ROOT/'scripts/replica-managed-witness.py'),'--profile',str(profile_path),'--phase',name]
        current=list(mounts)
        if original is not None:args+=['--original',str(original)];current.append((original,str(original),True))
        callback=None
        if barrier is not None:
            args+=['--barrier',str(barrier)];current.append((barrier,str(barrier),False))
            def callback(child,deadline):
                request=barrier/'request.json'
                while not request.exists():
                    need(child.poll() is None and time.monotonic()<deadline);time.sleep(.1)
                need(json.loads(private_input(request).read_text())=={'phase':'decision_primary','delivery':'closed'})
                runtime.transition_managed_phase('decision_primary')
                remaining_end=min(deadline,phase_end)
                managed_ready(runtime,images['probe'],'auth-service',helper_env,mounts,remaining_end)
                managed_sso_readmitted(runtime,images['probe'],'decision_primary',helper_env,mounts,remaining_end)
                managed_edge_readmitted(runtime,images['probe'],'decision_primary',helper_env,mounts,remaining_end,profile.inputs['ca_file'])
                private(barrier/'ack.json',{'phase':'decision_primary','ready':True})
        timeout=180 if name=='provision' else 360
        options={}
        if phase_end is not None and name in ('enroll_sender','enroll_recipient','migration'):
            timeout=phase_remaining(phase_end,timeout);options['deadline']=phase_end
        _,raw=tool(runtime,images['probe'],args,current,environment=helper_env,timeout=timeout,barrier=callback,**options)
        if options:phase_remaining(phase_end,360)
        need(len(raw)<=131072);return json.loads(raw)
    # Provider realm provisioning creates no banking grants or bank sessions.
    # The actual provisioner runs inside the admitted network helper.
    need(phase('provision')=={'state':'provider_configured'})
    managed_subphase='sso_ready'
    runtime.transition_managed_phase('sso_ready')
    managed_ready(runtime,images['probe'],'sso-service',helper_env,mounts)
    managed_subphase='controller_ready'
    runtime.transition_managed_phase('controller_ready')
    managed_ready(runtime,images['probe'],'production-controller',helper_env,mounts)
    cohort_id=runtime.ids['production-controller']
    cohort_environment=json.loads(json.dumps(runtime.model['services']['production-controller']['environment']))
    historical=private(directory/'historical-context.json',phase('historical'))
    need('original_session' not in json.loads(historical.read_text()))
    managed_subphase='managed_sender'
    phase_end=time.monotonic()+360
    runtime.transition_managed_phase('managed_sender')
    need(runtime.ids['production-controller']==cohort_id and runtime.model['services']['production-controller']['environment']==cohort_environment)
    for role in ('auth-service','auth-b'):managed_ready(runtime,images['probe'],role,helper_env,mounts,phase_end)
    managed_sso_readmitted(runtime,images['probe'],'managed_sender',helper_env,mounts,phase_end)
    managed_edge_readmitted(runtime,images['probe'],'managed_sender',helper_env,mounts,phase_end,profile.inputs['ca_file'])
    managed_subphase='probe'
    runtime.dc('start','rpc-probe',timeout=phase_remaining(phase_end,180))
    runtime.inventory()
    code=docker('wait',runtime.ids['rpc-probe'],timeout=phase_remaining(phase_end,60)).strip();need(code=='0')
    state=json.loads(docker('inspect',runtime.ids['rpc-probe']))[0]['State']
    need(not state['Running'] and state['ExitCode']==0)
    need(phase('enroll_sender')=={'state':'genuine_registration_complete'})
    managed_subphase='managed_recipient'
    phase_end=time.monotonic()+360
    runtime.transition_managed_phase('managed_recipient')
    need(runtime.ids['production-controller']==cohort_id and runtime.model['services']['production-controller']['environment']==cohort_environment)
    for role in ('auth-service','auth-b'):managed_ready(runtime,images['probe'],role,helper_env,mounts,phase_end)
    managed_sso_readmitted(runtime,images['probe'],'managed_recipient',helper_env,mounts,phase_end)
    managed_edge_readmitted(runtime,images['probe'],'managed_recipient',helper_env,mounts,phase_end,profile.inputs['ca_file'])
    need(phase('enroll_recipient')=={'state':'genuine_registration_complete'})
    managed_subphase='migration_delivery'
    phase_end=time.monotonic()+360
    runtime.transition_managed_phase('migration_delivery')
    for role in ('auth-service','auth-b','production-controller'):managed_ready(runtime,images['probe'],role,helper_env,mounts,phase_end)
    managed_sso_readmitted(runtime,images['probe'],'migration_delivery',helper_env,mounts,phase_end)
    managed_edge_readmitted(runtime,images['probe'],'migration_delivery',helper_env,mounts,phase_end,profile.inputs['ca_file'])
    barrier=directory/'decision-barrier';barrier.mkdir(mode=0o700)
    purpose=directory/'purpose-context.json';private_input(purpose)
    purpose.write_text(json.dumps(phase('migration',historical,barrier)))
    managed_subphase='seal'
    runtime.seal_managed()
    managed_subphase=None
    return purpose

def quota_time(path):
    qa=module(ROOT/'scripts/replicated-runtime-acceptance.py','replica_quota_observer')
    config=qa.load(Path(path));connection=qa.Quota(config)
    try:
        value=connection.command('TIME');need(type(value) is list and len(value)==2)
        return int(value[0])//60
    finally:connection.close()

def complete_report(value):
    return (type(value) is dict and value.get('verified') is True and type(value.get('cases')) is dict and set(value['cases'])==set(CASES)
            and all(value['cases'][case]=='PASS' for case in CASES))

def quota_marker_bootstrap(boot):
    value=boot['not_before_us']
    need(type(value) is str and re.fullmatch('[1-9][0-9]{0,15}',value) is not None)
    number=int(value);need(0<number<4102444800000000)
    result={key:boot[key] for key in ('gate_sha256','init_sha256','boot_id','not_before_us','status')}
    result['not_before_us']=number
    return result


def validate_optional_qa_failure(value):
    need(type(value) is dict)
    if 'failure_metadata' in value:
        QA=module(ROOT/'scripts/replicated-runtime-acceptance.py','replica_qa_failure_contract')
        need(QA.validated_failure_metadata(value['failure_metadata']) is not None)


def acceptance_receipt(value,mode,revision,archive_sha):
    need(mode in ('full','available','financial') and type(value) is dict)
    validate_optional_qa_failure(value);need('failure_metadata' not in value)
    need(value.get('schema_version')==1 and type(value['schema_version']) is int and value.get('mode')==mode)
    need(value.get('source_revision')==revision and value.get('source_archive_sha256')==archive_sha and value.get('cancelled') is False)
    need(value.get('whole_issue_34_verified') is False)
    required=list(CASES if mode=='full' else CASES[:-1] if mode=='available' else ('financial-failover',))
    need(value.get('required_cases')==required)
    if mode=='full':
        need(complete_report(value) and value.get('full_verified') is True and value.get('managed_sso_verified') is True)
        need(value.get('scope')=='same_topology_managed_replicas_all_eight_runtime_cases')
        need(value.get('scoped_verified') is False and value.get('legacy_scope_verified') is False)
        return {'result':'passed','verified':True,'full_verified':True,'managed_sso_verified':True,'scoped_verified':False,'legacy_scope_verified':False,'required_cases':required,'scope':value['scope']}
    need(value.get('managed_sso_verified') is False)
    need(value.get('verified') is False and value.get('full_verified') is False and value.get('scoped_verified') is True)
    need(value.get('legacy_scope_verified') is (mode=='available'))
    need(value.get('scope')==('available_legacy_financial_and_admission' if mode=='available' else 'legacy_public_financial_replicas'))
    need(type(value.get('cases')) is dict and set(value['cases'])==set(CASES))
    need(all(value['cases'][case]==('PASS_SCOPED' if case in required else 'NOT_RUN') for case in CASES))
    return {'result':'passed_scoped','verified':False,'full_verified':False,'scoped_verified':True,'legacy_scope_verified':mode=='available','required_cases':required,'scope':value['scope']}

AUTH_LOG_CATEGORIES=frozenset(('LOGIN_RATE_LIMITED','LOGIN_OTHER_UNAVAILABLE','AUTH_UNAVAILABLE','OTHER_UNAVAILABLE','SUPPRESSED'))
AUTH_LOG_ROLES=('auth-service','auth-b')

def auth_temporal_result(ambiguity='COLLECTION_FAILED',counts=None,category='UNKNOWN'):
    counts=counts or {};known=category if ambiguity=='NONE' else 'UNKNOWN'
    return {'scope':'TEMPORAL_SUPPORT_NOT_SAME_RESPONSE_CAUSE','category':known,'ambiguity':ambiguity,
            'roles':[{'role':role,'count':min(2,counts.get(role,0)),'category':known if counts.get(role)==1 else 'UNKNOWN'}for role in AUTH_LOG_ROLES]}

def validated_auth_temporal(value):
    if type(value)is not dict or set(value)!={'scope','category','ambiguity','roles'}:return None
    if value['scope']!='TEMPORAL_SUPPORT_NOT_SAME_RESPONSE_CAUSE':return None
    if type(value['category'])is not str or value['category']not in AUTH_LOG_CATEGORIES|{'UNKNOWN'}:return None
    if type(value['ambiguity'])is not str or value['ambiguity']not in ('NONE','NO_EVENTS','MULTIPLE_EVENTS','SUPPRESSED','MALFORMED','TRUNCATED','CUSTODY','DEADLINE','COLLECTION_FAILED'):return None
    if type(value['roles'])is not list or len(value['roles'])!=2:return None
    for role,row in zip(AUTH_LOG_ROLES,value['roles']):
        if type(row)is not dict or set(row)!={'role','count','category'}or row['role']!=role:return None
        if type(row['count'])is not int or not 0<=row['count']<=2 or type(row['category'])is not str or row['category']not in AUTH_LOG_CATEGORIES|{'UNKNOWN'}:return None
    if value['ambiguity']!='NONE' and (value['category']!='UNKNOWN'or any(row['category']!='UNKNOWN'for row in value['roles'])):return None
    if value['ambiguity']=='NONE' and (value['category']in('UNKNOWN','SUPPRESSED')or sum(row['count']for row in value['roles'])!=1 or any(row['category']!=(value['category']if row['count']==1 else 'UNKNOWN')for row in value['roles'])):return None
    return value

def parse_auth_temporal(streams):
    if type(streams)is not dict or set(streams)!=set(AUTH_LOG_ROLES)or any(type(streams[role])is not tuple or len(streams[role])!=2 or any(type(raw)is not bytes for raw in streams[role])or sum(map(len,streams[role]))>16384 for role in AUTH_LOG_ROLES):return auth_temporal_result('MALFORMED')
    counts={};categories=[]
    for role in AUTH_LOG_ROLES:
        count=0
        for raw in streams[role]:
            for line in raw.splitlines():
                if b'AUTH_VALIDATE_FAILURE' not in line:continue
                # Default JUL INFO is source-bound; bare line is the helper's fixed message ABI.
                match=re.fullmatch(rb'(?:INFO: )?AUTH_VALIDATE_FAILURE (LOGIN_RATE_LIMITED|LOGIN_OTHER_UNAVAILABLE|AUTH_UNAVAILABLE|OTHER_UNAVAILABLE|SUPPRESSED)',line)
                if match is None:return auth_temporal_result('MALFORMED')
                count+=1;categories.append(match.group(1).decode('ascii'))
        counts[role]=count
    if 'SUPPRESSED' in categories:return auth_temporal_result('SUPPRESSED',counts)
    if len(categories)==0:return auth_temporal_result('NO_EVENTS',counts)
    if len(categories)!=1:return auth_temporal_result('MULTIPLE_EVENTS',counts)
    return auth_temporal_result('NONE',counts,categories[0])

def bounded_auth_logs(identity,since,deadline):
    remaining=deadline-time.monotonic()
    if remaining<=0:return None,'DEADLINE'
    child=None;readers=[];chunks=[bytearray(),bytearray()];lock=threading.Lock();overflow=threading.Event();failed=threading.Event()
    try:
        child=subprocess.Popen(['docker','--host',HOST,'logs','--since',since,identity],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        def drain(index,stream):
            try:
                while True:
                    block=stream.read(1024)
                    if not block:return
                    with lock:
                        total=sum(len(value)for value in chunks)
                        if total+len(block)>16384:overflow.set();return
                        chunks[index].extend(block)
            except Exception:failed.set()
        for index,stream in enumerate((child.stdout,child.stderr)):
            reader=threading.Thread(target=drain,args=(index,stream),daemon=True);readers.append(reader);reader.start()
        while child.poll() is None:
            if overflow.is_set():return None,'TRUNCATED'
            if time.monotonic()>=deadline:return None,'DEADLINE'
            time.sleep(min(.02,max(0,deadline-time.monotonic())))
        for reader in readers:reader.join(max(0,deadline-time.monotonic()))
        if overflow.is_set():return None,'TRUNCATED'
        if any(reader.is_alive()for reader in readers)or failed.is_set()or child.returncode!=0:return None,'COLLECTION_FAILED'
        return tuple(bytes(value)for value in chunks),None
    except (Exception,KeyboardInterrupt):return None,'COLLECTION_FAILED'
    finally:
        if child is not None and child.poll() is None:
            try:child.kill();child.wait(timeout=.2)
            except (Exception,KeyboardInterrupt):pass

def collect_auth_temporal(runtime,qa,since):
    try:
        if type(qa)is not dict or 'failure_metadata'not in qa:return None
        validate_optional_qa_failure(qa)
        if qa['failure_metadata'].get('read_witness',{}).get('response_code')!='service_unavailable':return None
        if runtime is None or type(since)is not str or re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z',since)is None:return auth_temporal_result('CUSTODY')
        deadline=getattr(runtime,'probe_deadline',None)
        if type(deadline)not in(int,float)or not math.isfinite(deadline)or deadline<=time.monotonic():return auth_temporal_result('DEADLINE')
        deadline=min(deadline,time.monotonic()+5)
        ids=[runtime.ids.get(role)for role in AUTH_LOG_ROLES]
        if len(set(ids))!=2 or any(type(value)is not str or re.fullmatch('[a-f0-9]{64}',value)is None for value in ids):return auth_temporal_result('CUSTODY')
        streams={}
        for role,identity in zip(AUTH_LOG_ROLES,ids):
            remaining=deadline-time.monotonic()
            if remaining<=0:return auth_temporal_result('DEADLINE')
            rows=json.loads(docker('inspect',identity,timeout=min(2,remaining)))
            if type(rows)is not list or len(rows)!=1:return auth_temporal_result('CUSTODY')
            row=rows[0];labels=row['Config'].get('Labels')or{}
            if row['Id']!=identity or row['Name']!='/'+runtime.project+'-'+role+'-1' or labels.get('com.docker.compose.project')!=runtime.project or labels.get('com.docker.compose.service')!=role or labels.get(LABEL)!=runtime.nonce:return auth_temporal_result('CUSTODY')
            try:runtime.admit_row(row,runtime.model['services'][role])
            except (Exception,KeyboardInterrupt):return auth_temporal_result('CUSTODY')
            data,error=bounded_auth_logs(identity,since,deadline)
            if error:return auth_temporal_result(error)
            streams[role]=data
        return parse_auth_temporal(streams)
    except (Exception,KeyboardInterrupt):return auth_temporal_result('COLLECTION_FAILED')

def wait_probe_exit(runtime,timeout=1800):
    identity=runtime.ids['replica-proof-probe'];deadline=time.monotonic()+timeout
    runtime.probe_deadline=deadline
    while True:
        row=json.loads(docker('inspect',identity))[0]
        labels=row['Config'].get('Labels') or {}
        need(row['Id']==identity and row['Name']=='/'+runtime.project+'-replica-proof-probe-1')
        need(labels.get('com.docker.compose.project')==runtime.project and labels.get('com.docker.compose.service')=='replica-proof-probe' and labels.get(LABEL)==runtime.nonce)
        runtime.admit_row(row,runtime.model['services']['replica-proof-probe'])
        state=row['State']
        runtime_checkpoint('PROBE_EXIT','replica-proof-probe')
        if not state['Running']:
            runtime.probe_exit_code=state.get('ExitCode')
            try:need(type(state.get('ExitCode')) is int and state['ExitCode']==0)
            except RuntimeError as error:
                error.proof_probe_exit_code=state.get('ExitCode');raise
            return
        need(time.monotonic()<deadline);time.sleep(2)

def main():
    global command,docker,source,canonical_source,image,safe_extract,copy_tree
    guard(os.environ)
    mode=os.environ.get('REPLICA_PROOF_MODE','full')
    globals().update(common_functions())
    revision=source();nonce=uuid.uuid4().hex;project='armoney-replicated-test-'+nonce
    daemon=docker('info','--format','{{.ID}}').strip();need(daemon)
    pinned={key:image(pin,digest=re.sub(r':[^/@]+@','@',pin))['Id'] for key,pin in PINS.items()}
    output=Path('/artifacts/replicas');need(output.is_dir() and not output.is_symlink())
    result=output/'result.json';need(not result.exists())
    report={'schema_version':1,'mode':mode,'source_revision':revision,'result':'failed','cleanup_verified':False,'normal_publish_fixture_absent':False,
            'capabilities':{'legacy_public_financial':True,'managed_sso':False},'sso_state':'not_created','qa':None,
            'phase':'CANONICAL_SOURCE','github_ci_green':False,'whole_issue_34_complete':False,'verified':False,'full_verified':False,'scoped_verified':False,'legacy_scope_verified':False}
    private(result,report)
    directory=Path(tempfile.mkdtemp(prefix='replica-proof-',dir='/work'));directory.chmod(0o700)
    runtime=None;kafka=None;stage='CANONICAL_SOURCE';qa_path=output/'qa.json';qa_started_at=None
    def interrupted(signum,frame):raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
    try:
        archive=directory/'source.tar'
        report['source_archive_sha256']=canonical_source(archive,revision,os.environ['REPLICA_PROCESS_EXPECTED_ARCHIVE_SHA256'])
        context=directory/'source';context.mkdir();safe_extract(archive,context)
        stage='BUILD_NORMAL_IMAGES'
        images,package_provenance=build_images(directory,revision,report['source_archive_sha256'],nonce,context)
        managed_images=build_managed_images(directory,revision,report['source_archive_sha256'],nonce,images) if mode=='full' else None
        report['artifact_attestation']={'version':1,'source_revision':revision,'source_archive_sha256':report['source_archive_sha256'],'roles':images}
        report['probe_package_provenance']=package_provenance
        report['normal_publish_fixture_absent']=True
        stage='FRESH_KAFKA'
        K=module(ROOT/'scripts/kafka-smoke.py','replica_kafka_custody')
        K.guard('armoney-kafka-test-'+nonce,os.environ,ROOT)
        kafka=K.Smoke('armoney-kafka-test-'+nonce);kafka.prepare()
        kafka.compose('create',*K.NODES);_,_,_,kafka.known=kafka.inventory()
        format_kafka_nodes(kafka,K)
        kafka.compose('up','-d','--wait','--wait-timeout','240',*K.NODES,timeout=300)
        kafka.compose('run','--rm','--no-deps','-T','--name',kafka.project+'-probe','kafka-init');kafka.wait_isr({'101','102','103'})
        for principal in ('payment','ledger'):
            target=directory/'kafka-secrets'/principal;target.mkdir(parents=True)
            for file in ('keystore.p12','truststore.p12','password'):
                shutil.copyfile(kafka.secrets/principal/file,target/file);(target/file).chmod(0o600);os.chown(target/file,1000,1000)
        stage='PRIVATE_RENDER'
        model,env,observer,profile=prepare_model(directory,revision,images,pinned,nonce,kafka.project+'_kafka',managed_images,report['source_archive_sha256'])
        project_path=directory/'runtime.json'
        marker_path=private(directory/'marker.json',{})
        sessions=private(directory/'sessions.json',{})
        quota_json=private(directory/'quota.json',{'host':'redis-quota','port':6379,'ca':str(observer/'ca.crt'),'cert':str(observer/'certificate.crt'),'key':str(observer/'key.pem'),
                                               'username':'replica-proof-observer','password_file':str(observer/'password')})
        capacity=directory/'capacity'
        capacity_json=private(directory/'capacity.json',{'host':'redis-quota','port':6379,'ca':str(capacity/'ca.crt'),'cert':str(capacity/'certificate.crt'),'key':str(capacity/'key.pem'),'username':'replica-proof-capacity','password_file':str(capacity/'password')})
        metrics_json=private(directory/'metrics.json',{'key':env['INTERNAL_METRICS_KEY']})
        edge_ca=private(directory/'edge-root.crt','')
        edge_json=private(directory/'edge.json',edge_contract(edge_ca))
        managed_json=None
        if profile is not None:
            private(directory/'purpose-context.json',{})
            managed_json=private(directory/'managed-probe.json',{'sender':profile.inputs['acceptance']['sender'],
                'recipient':profile.inputs['acceptance']['recipient'],'control_key':profile.inputs['control_key'],
                'purpose':str(directory/'purpose-context.json')})
        admin=directory/'admin'
        faults_json=private(directory/'faults.json',{'admin':{'host':'redis-quota','port':6379,'ca':str(admin/'ca.crt'),'cert':str(admin/'certificate.crt'),
            'key':str(admin/'key.pem'),'username':'replica-proof-admin','password_file':str(admin/'password')},'gateways_helper':'fault-gateway','assistant_helper':'fault-assistant'})
        probe_env={'CI':'true','ARMONEY_DISPOSABLE_CI':'true','ARMONEY_REPLICA_ACCEPTANCE_ISOLATED':'true','DOCKER_HOST':HOST,'GITHUB_WORKSPACE':str(ROOT),'GIT_OPTIONAL_LOCKS':'0',
                   'REPLICA_PROCESS_EXPECTED_ARCHIVE_SHA256':report['source_archive_sha256']}
        helper_env=private(directory/'helper.env',''.join(key+'='+value+'\n' for key,value in probe_env.items()))
        probe={'image':images['probe'],'user':'0:0','working_dir':str(ROOT),'read_only':True,'cap_drop':['ALL'],'security_opt':['no-new-privileges:true'],'tmpfs':['/tmp'],
               'entrypoint':['python3','-B',str(ROOT/'scripts/replicated-runtime-acceptance.py')],
               'command':['--marker',str(marker_path),'--model',str(project_path),'--sessions',str(sessions),'--quota',str(quota_json),'--capacity-quota',str(capacity_json),'--metrics',str(metrics_json),'--faults',str(faults_json),'--edge',str(edge_json),'--output',str(output/'qa.json'),'--mode',mode],
               'environment':probe_env,'networks':{'bank':None,'quota-admission':None},'labels':{LABEL:nonce},
               'volumes':[bind(ROOT,str(ROOT)),bind(marker_path,str(marker_path)),bind(project_path,str(project_path)),bind(sessions,str(sessions)),bind(quota_json,str(quota_json)),bind(capacity_json,str(capacity_json)),bind(metrics_json,str(metrics_json)),bind(faults_json,str(faults_json)),bind(edge_json,str(edge_json)),bind(edge_ca,str(edge_ca)),
                          bind(output,str(output),False),bind(Path('/run/inner-docker/docker.sock'),HOST.removeprefix('unix://'),False)]+
                         [bind(observer/file,str(observer/file)) for file in ('ca.crt','certificate.crt','key.pem','password')]+
                         [bind(capacity/file,str(capacity/file)) for file in ('ca.crt','certificate.crt','key.pem','password')]+
                         [bind(admin/file,str(admin/file)) for file in ('ca.crt','certificate.crt','key.pem','password')]}
        if profile is not None:
            probe['command']+=['--managed',str(managed_json)]
            probe['volumes'] += [bind(managed_json,str(managed_json)),bind(directory/'purpose-context.json',str(directory/'purpose-context.json'))]
            probe['volumes'] += [bind(a,b) for a,b,readonly in managed_mounts(profile) if a!=ROOT]
        model['services']['replica-proof-probe']=probe
        private(project_path,model)
        runtime=OwnedRuntime(project,nonce,project_path,revision,daemon)
        if profile is not None:runtime.configure_managed_phases(profile.phase_environments)
        stage='CREATE_RUNTIME'
        runtime.dc('create');resources=runtime.resources()
        report['custody']={'project':project,'daemon_id':daemon,'resources':resources,'kafka_project':kafka.project}
        # Never start SSO or claim its readiness in the legacy capability phase.
        sso=json.loads(docker('inspect',runtime.ids['sso-service']))[0]
        need(sso['State']['Status']=='created');report['sso_state']='created'
        stage='DATABASES_AND_QUOTA'
        dbs=[name for name in model['services'] if name.endswith('-db') and (name!='sso-db' or profile is not None)]
        runtime.dc('start',*dbs,'redis-quota')
        deadline=time.monotonic()+180
        while True:
            runtime.inventory();states=[json.loads(docker('inspect',runtime.ids[db]))[0]['State'] for db in dbs]
            if all(state.get('Health',{}).get('Status')=='healthy' for state in states):break
            need(time.monotonic()<deadline);time.sleep(2)
        stage='QUOTA_BOOTSTRAP'
        gate=ROOT/'app-gateway/src/main/resources/quota/v1/gate.lua';initialize=ROOT/'infra/replicated-runtime/initialize.lua'
        gate_hash=hashlib.sha256(gate.read_bytes()).hexdigest();init_hash=hashlib.sha256(initialize.read_bytes()).hexdigest()
        init_dir=directory/'initializer';init_dir.mkdir(mode=0o700)
        for source_file,target in ((directory/'quota/initializer/certificate.crt','certificate.crt'),(directory/'quota/initializer/key.pem','key.pem'),(directory/'quota/initializer/ca.crt','ca.crt'),(directory/'quota/secrets/initializer-password','password')):
            shutil.copyfile(source_file,init_dir/target);(init_dir/target).chmod(0o600)
        mounts=(probe_mounts(directory)+[(gate,'/run/quota-scripts/gate.lua',True),(initialize,'/run/quota-scripts/initialize.lua',True)]+
                [(init_dir/file,'/run/quota-init/'+file,True) for file in ('certificate.crt','key.pem','ca.crt','password')])
        code,raw=tool(runtime,images['probe'],('python3','-B',str(ROOT/'infra/replicated-runtime/bootstrap-quota.py'),'--mode','bootstrap','--gate-sha256',gate_hash,'--init-sha256',init_hash,'--boot-id',nonce),mounts,('quota-admission',))
        boot=json.loads(raw);need(boot['status']=='initialized_quarantined')
        quota_bootstrap=quota_marker_bootstrap(boot)
        observer_mounts=probe_mounts(directory)+[(quota_json,str(quota_json),True)]+[(observer/file,str(observer/file),True) for file in ('ca.crt','certificate.crt','key.pem','password')]
        def current_minute():
            _,raw=tool(runtime,images['probe'],('python3','-B',str(ROOT/'scripts/prepare-replica-process.py'),'--quota-time',str(quota_json)),observer_mounts,('quota-admission',),environment=helper_env)
            value=json.loads(raw);need(type(value) is int);return value
        deadline=time.monotonic()+75
        while current_minute()*60000000<int(boot['not_before_us']):need(time.monotonic()<deadline);time.sleep(1)
        stage='POLICY_INGESTION'
        operator_env=private(directory/'operator.env','ASSISTANT_INGESTION_DATABASE_URL=Host=assistant-db;Database=assistant;Username=assistant_operator;Password='+env['ASSISTANT_DB_PASSWORD']+';Timeout=5;Command Timeout=5\nASSISTANT_RETRIEVAL_MODE=lexical\n')
        corpus=ROOT/'ai-assistant-service/policies'
        for args in (('operator','migrate'),('operator','stage','/policies/demo.json'),('operator','activate','demo-main-112b01d-ft-v1')):
            tool(runtime,images['normal-assistant'],('dotnet','/app/Assistant.dll',*args),[(corpus/file,'/policies/'+file,True) for file in ('demo.json','demo.md')],networks=('assistant-data',),environment=operator_env)
        stage='CADDY_VALIDATE'
        caddy_mounts=[(ROOT/'infra/replicated-runtime/Caddyfile','/etc/caddy/Caddyfile',True)] if profile is None else [
            (Path(profile.edge['config']),'/etc/caddy/Caddyfile',True),(Path(profile.edge['certificate']),'/run/replica-managed/edge.crt',True),
            (Path(profile.edge['private_key']),'/run/replica-managed/edge.key',True)]
        tool(runtime,pinned['edge'],('caddy','validate','--config','/etc/caddy/Caddyfile'),caddy_mounts,environment=private(directory/'edge.env','ARMONEY_HOST=replica.fixture.local\n'))
        stage='START_LEGACY_REPLICAS'
        excluded=(*dbs,'sso-db','sso-service','redis-quota','replica-proof-probe','production-controller','rpc-probe')
        apps=[name for name in model['services'] if name not in excluded]
        if profile is not None:
            runtime.dc('start','sso-service')
            managed_ready(runtime,images['probe'],'sso-service',helper_env,managed_mounts(profile))
            report['sso_state']='started'
        runtime.dc('start',*apps)
        health=private(directory/'health.py',"import time,urllib.request\nend=time.monotonic()+180\nfor role in "+repr([name for name in apps if name not in ('edge','sso-auth-peer','provider-email-receiver')])+":\n while True:\n  try:\n   assert urllib.request.urlopen('http://'+role+':8080/health/ready',timeout=3).status==200\n   break\n  except Exception:\n   if time.monotonic()>end:raise SystemExit(1)\n   time.sleep(1)\n")
        tool(runtime,images['probe'],('python3','-B','/health.py'),[(health,'/health.py',True)],timeout=210)
        stage='PIN_EDGE_PUBLIC_CA'
        if profile is None:copy_edge_public_ca(runtime,edge_ca)
        else:
            private_input(profile.edge['ca_file']);edge_ca.write_bytes(Path(profile.edge['ca_file']).read_bytes())
        stage='PREPARE_BOUND_NETWORK_FAULTS'
        runtime.add_fault_helpers(pinned['netadmin']);model=runtime.model
        runtime.dc('start','fault-gateway','fault-assistant')
        stage='REAL_PUBLIC_SESSIONS'
        if profile is None:
            tool(runtime,images['probe'],('python3','-B',str(ROOT/'scripts/prepare-replica-process.py'),'--public-setup',str(sessions)),probe_mounts(directory)+[(sessions,str(sessions),False)],environment=helper_env,timeout=240)
        else:
            stage='GENUINE_MANAGED_AUTHORITY'
            prepare_managed_authority(runtime,profile,images,directory,helper_env)
            model=runtime.model
            report['managed_phase_evidence']=runtime.phase_evidence
            report['capabilities']['managed_sso']=True
            report['sso_state']='genuine_authority_prepared'
        setup_minute=current_minute();deadline=time.monotonic()+75
        while current_minute()<=setup_minute:need(time.monotonic()<deadline);time.sleep(1)
        resources=runtime.resources()
        sibling=json.loads(docker('network','inspect',kafka.project+'_kafka'))[0]
        need(sibling['Labels'].get('com.docker.compose.project')==kafka.project);resources['networks'][sibling['Name']]=sibling['Id']
        marker={'version':1,'source_revision':revision,'project':project,'docker_host':HOST,'daemon_id':daemon,'model_sha256':runtime.hash,
                'images':{name:model['services'][name]['image'] for name in resources['containers']},'resources':resources,
                'capabilities':report['capabilities'],'quota_bootstrap':quota_bootstrap,'setup_complete_redis_minute':setup_minute}
        marker_path.write_text(json.dumps(marker))
        report['model_sha256']=runtime.hash;report['images']=marker['images']
        QA=module(ROOT/'scripts/replicated-runtime-acceptance.py','replica_qa_contract');QA.marker_contract(marker,os.environ)
        stage='INDEPENDENT_'+mode.upper()+'_ACCEPTANCE'
        qa_started_at=datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')
        runtime.dc('start','replica-proof-probe')
        wait_probe_exit(runtime)
        need(qa_path.is_file() and not qa_path.is_symlink())
        evidence=json.loads(qa_path.read_text());validate_optional_qa_failure(evidence)
        report['qa']=evidence
        report.update(acceptance_receipt(report['qa'],mode,revision,report['source_archive_sha256']))
    except (Exception,KeyboardInterrupt) as error:
        report.update(result='failed',verified=False,full_verified=False,scoped_verified=False,legacy_scope_verified=False)
        report['failure_metadata']=runtime_failure(error)
        if stage=='PRIVATE_RENDER':report['private_render_failure']=private_failure(error)
    finally:
        report['phase']=stage;runtime_clean=False;kafka_clean=False
        # Preserve sanitized partial evidence independently of accepting a probe.
        if report['qa'] is None:
            try:
                need(qa_path.is_file() and not qa_path.is_symlink() and qa_path.stat().st_size<=262144)
                evidence=json.loads(qa_path.read_text());need(type(evidence) is dict and evidence.get('source_revision')==revision)
                validate_optional_qa_failure(evidence)
                report['qa']=evidence
            except (Exception,KeyboardInterrupt):pass
        if report['result']=='failed':
            temporal=collect_auth_temporal(runtime,report['qa'],qa_started_at)
            if temporal is not None:report['auth_validation_temporal_support']=validated_auth_temporal(temporal) or auth_temporal_result()
        report['probe_exit_code']=getattr(runtime,'probe_exit_code',None)
        if runtime is not None:
            try:runtime.cleanup();runtime_clean=True
            except (Exception,KeyboardInterrupt) as error:report.setdefault('cleanup_failures',{})['runtime']=runtime_failure(error)
        else:runtime_clean=True
        if kafka is not None and runtime_clean:
            try:kafka.cleanup();kafka_clean=True
            except (Exception,KeyboardInterrupt) as error:report.setdefault('cleanup_failures',{})['kafka']=runtime_failure(error)
        elif kafka is None:kafka_clean=True
        report['cleanup_verified']=runtime_clean and kafka_clean
        if runtime is not None:
            report.setdefault('custody',{})['resources']={'containers':dict(runtime.ids),'volumes':dict(runtime.volumes),'networks':dict(runtime.networks)}
        if not report['cleanup_verified']:
            report.update(result='failed',verified=False,full_verified=False,scoped_verified=False,legacy_scope_verified=False)
        result.write_text(json.dumps(report))
        print('Sanitized legacy replica proof report: '+str(result))
    need(report['result']==('passed' if mode=='full' else 'passed_scoped') and report['cleanup_verified'])
    print(('PASS' if mode=='full' else 'PASS_SCOPED')+': '+mode+' replica runtime evidence; whole issue delivery and GitHub CI remain separate')

if __name__=='__main__':
    try:
        if len(sys.argv)==3 and sys.argv[1]=='--public-setup': guard(os.environ);public_setup(sys.argv[2])
        elif len(sys.argv)==3 and sys.argv[1]=='--quota-time': guard(os.environ);print(json.dumps(quota_time(sys.argv[2])))
        else: need(len(sys.argv)==1);main()
    except (Exception,KeyboardInterrupt):
        raise SystemExit('Replica proof non-PASS; private diagnostics withheld') from None
