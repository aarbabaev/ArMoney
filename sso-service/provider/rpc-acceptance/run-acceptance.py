"""Finite root custody runner. Read private files, operate only its fresh Compose project.

This source does not authorize execution. Call through scripts/run-sso-rpc-acceptance.sh
in the dedicated disposable CI daemon with the serialized runtime/build lease.
"""
import argparse
import hashlib
import hmac
import base64
import struct
import importlib.util
import io
import json
import math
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
HISTORICAL_SERVICES=tuple(service for service in SERVICES if service not in ('auth-service','rpc-probe'))
PACKAGED_SERVICES=('packaged-tools','packaged-peer','packaged-tls')
DIAGNOSTIC_SERVICES=(*SERVICES,*PACKAGED_SERVICES,'sso-prepare','sms-sandbox')
RUNTIME_OPERATIONS={'runtime_up','readiness_http'}
CONTAINER_STATES={'created','running','paused','restarting','removing','exited','dead','missing','unavailable','unknown'}
CONTAINER_HEALTH={'none','starting','healthy','unhealthy','unknown'}
SSO_DEPENDENCIES=('production-controller','sso-service','sso-db','auth-backend','auth-secondary','auth-service','user-service','auth-db','user-db','tools','app-gateway','acceptance-edge')
PROVIDER_ERROR_MARKERS={
    'KEYCLOAK_START_FAILURE':b'Failed to start server in (production) mode',
    'SSO_OBSERVATION_STARTUP_UNAVAILABLE':b'SSO private observation startup unavailable',
    'SSO_RPC_STARTUP_UNAVAILABLE':b'SSO RPC startup unavailable',
    'INVALID_SSO_RPC_ISSUER':b'Invalid SSO RPC issuer',
    'DISTINCT_OBSERVATION_CREDENTIALS_REQUIRED':b'Distinct observation credentials required',
    'INVALID_AUTH_PRIMARY_RPC_TARGET':b'Invalid Auth primary RPC target',
    'INVALID_OBSERVATION_MODE':b'Invalid observation mode',
    'INVALID_OBSERVATION_CREDENTIAL':b'Invalid observation credential',
    'CONFLICTING_ACTIVE_AUTH_ORIGINS':b'Conflicting active Auth origins',
    'CODE_INTENT_PROVIDER_CONFIGURATION_REJECTED':b'Code-intent provider configuration rejected',
    'GENERIC_JDBC_MARKER':b'JDBC'}
PROVIDER_EXCEPTION_CLASSES=('IllegalStateException','IllegalArgumentException','IOException','NoClassDefFoundError',
    'ClassNotFoundException','LinkageError','UnsatisfiedLinkError','SSLException','SSLHandshakeException',
    'SQLException','PSQLException','FlywayException','BindException','ConnectException','UnknownHostException')
PROVIDER_STARTUP_STAGES={'ACTIVE_ORIGIN_VALIDATE','OUTBOUND_CHANNEL_OPEN','MODEL_PREPARE','WORKER_POOL','SERVER_OPEN'}
PROVIDER_STARTUP_CLASSES={'ILLEGAL_ARGUMENT','ILLEGAL_STATE','NULL_POINTER','UNSUPPORTED_OPERATION','REJECTED_EXECUTION',
    'CONTEXT_NOT_ACTIVE','SECURITY','IO','MODEL','PERSISTENCE','UNKNOWN'}

def provider_failure_markers(raw):
    require(type(raw) is bytes and len(raw)<=131072)
    errors=[name for name,literal in PROVIDER_ERROR_MARKERS.items() if literal in raw]
    classes=[name for name in PROVIDER_EXCEPTION_CLASSES if re.search(rb'(?<![A-Za-z0-9_$])'+name.encode('ascii')+rb'(?![A-Za-z0-9_$])',raw)]
    out={'provider_log_status':'classified' if errors or classes else 'no_known_marker',
        'provider_error_ids':errors,'provider_exception_classes':classes}
    for stage,kind in re.findall(rb'ARMONEY_SSO_RPC_STARTUP stage=([A-Z_]+) class=([A-Z_]+)(?![A-Z_])',raw):
        stage=stage.decode('ascii');kind=kind.decode('ascii')
        if stage in PROVIDER_STARTUP_STAGES and kind in PROVIDER_STARTUP_CLASSES:
            out.update(provider_log_status='classified',provider_startup_stage=stage,provider_startup_class=kind)
    return out

EDGE_PROXY_MARKERS={
    'DNS_FAILURE':rb'no such host|server misbehaving|temporary failure in name resolution',
    'CONNECTION_REFUSED':rb'connect: connection refused',
    'UPSTREAM_EOF':rb'\bEOF\b',
    'TLS_FAILURE':rb'tls:|TLS handshake',
    'HTTP_PROTOCOL_FAILURE':rb'malformed HTTP response|HTTP/1\.x transport connection broken|server gave HTTP response to HTTPS client',
    'UPSTREAM_TIMEOUT':rb'i/o timeout|context deadline exceeded',
    'CONNECTION_RESET':rb'connection reset by peer|broken pipe'}
CONTROLLER_FATAL_MARKERS={
    'NO_CLASS_DEF_FOUND':rb'java\.lang\.NoClassDefFoundError',
    'NO_SUCH_METHOD':rb'java\.lang\.NoSuchMethodError',
    'LINKAGE_ERROR':rb'java\.lang\.LinkageError',
    'OUT_OF_MEMORY':rb'java\.lang\.OutOfMemoryError',
    'EXCEPTION_IN_INITIALIZER':rb'java\.lang\.ExceptionInInitializerError',
    'STACK_OVERFLOW':rb'java\.lang\.StackOverflowError',
    'REJECTED_EXECUTION':rb'java\.util\.concurrent\.RejectedExecutionException',
    'SQL_EXCEPTION':rb'java\.sql\.SQLException|org\.postgresql\.util\.PSQLException'}
TARGETED_LOG_FIELDS={
    'acceptance-edge':('edge_proxy_log_status','edge_proxy_error_ids',EDGE_PROXY_MARKERS),
    'production-controller':('controller_log_status','controller_fatal_class_ids',CONTROLLER_FATAL_MARKERS)}


EDGE_DNS_ROLES=('CONTROLLER','GATEWAY','SSO','UNKNOWN')
EDGE_DNS_REQUESTS=('BIND','OBSERVE_TOKEN','OUTCOMES','OTHER')
EDGE_DNS_CONTEXT_LIMIT=8
EDGE_DNS_HOSTS={'CONTROLLER':'production-controller','GATEWAY':'app-gateway','SSO':'sso-service'}
EDGE_DNS_PATHS={'/fixture/historical-login-notice/v1/bind':'BIND',
    '/fixture/historical-login-notice/v1/observe-token':'OBSERVE_TOKEN',
    '/fixture/historical-login-notice/v1/outcomes':'OUTCOMES'}


def edge_dns_contexts(raw):
    """Same-entry marker association only; no line, hostname or URI is retained."""
    require(type(raw) is bytes and len(raw)<=32768)
    contexts=[]
    def add(role='UNKNOWN',request='OTHER'):
        item={'upstream_role':role,'request_kind':request}
        if item not in contexts and len(contexts)<EDGE_DNS_CONTEXT_LIMIT:contexts.append(item)
    def unique(pairs):
        value={}
        for key,item in pairs:
            if key in value:raise ValueError()
            value[key]=item
        return value
    for line in raw.splitlines()[:40]:
        if not re.search(EDGE_PROXY_MARKERS['DNS_FAILURE'],line):continue
        try:value=json.loads(line,object_pairs_hook=unique)
        except (ValueError,UnicodeError,RecursionError):add();continue
        if type(value) is not dict or type(value.get('msg')) is not str:add();continue
        message=value['msg']
        if not re.search(EDGE_PROXY_MARKERS['DNS_FAILURE'].decode('ascii'),message):add();continue
        roles=[role for role,host in EDGE_DNS_HOSTS.items() if re.search(r'\blookup '+re.escape(host)+r'(?=[:\s]|$)',message)]
        if len(roles)!=1:add();continue
        request=value.get('request');uri=request.get('uri') if type(request) is dict else None
        kind=EDGE_DNS_PATHS.get(uri,'OTHER') if type(uri) is str else 'OTHER'
        add(roles[0],kind)
    if not contexts and re.search(EDGE_PROXY_MARKERS['DNS_FAILURE'],raw):add()
    return contexts


def historical_failure_markers(service,raw):
    """Marker presence only, never a causal diagnosis or retained log content."""
    require(service in TARGETED_LOG_FIELDS and type(raw) is bytes and len(raw)<=32768)
    status,field,patterns=TARGETED_LOG_FIELDS[service]
    items=[name for name,pattern in patterns.items() if re.search(pattern,raw)]
    out={status:'classified' if items else 'no_known_marker',field:items}
    if service=='acceptance-edge' and 'DNS_FAILURE' in items:out['edge_dns_contexts']=edge_dns_contexts(raw)
    return out


def closed_targeted_logs(value):
    out={}
    for status,field,patterns in TARGETED_LOG_FIELDS.values():
        if value.get(status) in ('classified','no_known_marker','unavailable'):out[status]=value[status]
        items=value.get(field)
        if type(items) is list and len(items)<=len(patterns) and all(type(item) is str and item in patterns for item in items) and len(set(items))==len(items):out[field]=items
    contexts=value.get('edge_dns_contexts')
    if type(contexts) is list and len(contexts)<=EDGE_DNS_CONTEXT_LIMIT and all(type(item) is dict and set(item)=={'upstream_role','request_kind'} and type(item['upstream_role']) is str and item['upstream_role'] in EDGE_DNS_ROLES and type(item['request_kind']) is str and item['request_kind'] in EDGE_DNS_REQUESTS for item in contexts):
        if len({(item['upstream_role'],item['request_kind']) for item in contexts})==len(contexts):out['edge_dns_contexts']=[dict(item) for item in contexts]
    return out


def closed_dependency_states(value, services=SSO_DEPENDENCIES):
    if type(value) is not dict:return {}
    out={}
    for service in services:
        state=value.get(service)
        if type(state) is not dict:continue
        row={}
        if type(state.get('state')) is str and state['state'] in CONTAINER_STATES:row['state']=state['state']
        if type(state.get('health')) is str and state['health'] in CONTAINER_HEALTH:row['health']=state['health']
        if type(state.get('exit_code')) is int and -65536<=state['exit_code']<=65535:row['exit_code']=state['exit_code']
        if type(state.get('oom_killed')) is bool:row['oom_killed']=state['oom_killed']
        if row:out[service]=row
    return out
ALLOWED_NAMES = frozenset(('peer.properties', 'probe.properties', 'trust.p12', 'key.p12', 'ca.crt',
                          'http-trust.args', 'Caddyfile', 'server.crt', 'server.key', 'provision.json', 'acceptance.json', 'migration.json', 'control.key', 'smtp-sink.crt', 'smtp-sink.key', 'login-notice.json','packaged-victim.json','historical.json'))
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
BASELINE_CASES=('packaged_augmentation_default_off','disabled_runtime_has_no_rpc_listener',
    'fresh_realm_runtime_listener_ready','mtls_health_schema_and_wrong_purpose_key',*RUNTIME_CASES)
PACKAGED_CASES={
    'sso_packaged_setup':('genuine_packaged_victim_registration',),
    'sso_packaged_lifecycle':('enabled_augmentation_without_network','client_only_startup','listener_only_startup','both_startup',
        'missing_client_certificate','untrusted_client_certificate','server_hostname_mismatch','runtime_shutdown_recovery'),
    'sso_packaged_natural_expiry':('real_provider_natural_session_expiry',),
    'sso_packaged_removal':('real_provider_session_removal','real_provider_user_removal')}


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


def packaged_binding_tag(key,binding):
    require(type(key) is str and type(binding) is dict and set(binding)=={'iss','sub','sid'})
    body=b'armoney-packaged-session-v1\n'
    for field in ('iss','sub','sid'):
        value=binding[field];require(type(value) is str and 1<=len(value)<=2048)
        raw=value.encode('utf-8');body+=struct.pack('>I',len(raw))+raw
    return base64.urlsafe_b64encode(hmac.new(key.encode('ascii'),body,hashlib.sha256).digest()).rstrip(b'=').decode('ascii')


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
    required={'version', 'isolated', 'source_revision', 'source_archive_sha256', 'images', 'built_sources', 'environments', 'inject'}
    require(type(data) is dict and set(data) in (required,required|{'packaged_tls_modes','packaged_victim'},required|{'historical'}))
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
    require(type(data['inject']) is dict and set(data['inject']) == set(HISTORICAL_SERVICES if 'historical' in data else SERVICES))
    for entries in data['inject'].values():
        require(type(entries) is dict and len(entries) <= 16 and set(entries) <= ALLOWED_NAMES)
        for name, source in entries.items():
            private_file(source, directory, 1024 * 1024 if name.endswith('.p12') else 65536)
    if 'historical' not in data:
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
    if 'historical' in data:
        require(data['historical']=={'configuration':'historical.json'} and supplied.get('historical.json')=='historical.json')
        private_file('historical.json',directory)
        settings=json.loads((directory/'historical.json').read_bytes(),object_pairs_hook=pairs)
        require(type(settings) is dict and set(settings)=={'recipient','changed_recipient','smtp_username','smtp_password'})
        require(settings['recipient']==acceptance.get('email') and settings['recipient']!=settings['changed_recipient'])
        require(all(type(settings[key]) is str and re.fullmatch(r'[a-z0-9._+\-]+@[a-z0-9.\-]+\.(test|invalid)',settings[key]) for key in ('recipient','changed_recipient')))
        def environment(role):
            values={}
            for line in (directory/data['environments'][role]).read_text(encoding='ascii').splitlines():
                if not line or line.startswith('#'):continue
                key,separator,value=line.partition('=');require(separator and key not in values)
                values[key]=value[1:-1] if value.startswith("'") and value.endswith("'") else value
            return values
        auth=environment('AUTH');provider=environment('SSO');controller=environment('CONTROLLER')
        require(auth.get('AUTH_HISTORICAL_LOGIN_NOTIFICATIONS_ENABLED')=='true' and provider.get('ARMONEY_HISTORICAL_LOGIN_NOTICE_ENABLED')=='true'
            and controller.get('AUTH_PRODUCTION_ACCEPTANCE_HISTORICAL_NOTICE_ENABLED')=='true')
        require(provider.get('AUTH_PRIMARY_GRPC_TARGET')=='auth-backend:9090' and auth.get('SSO_GRPC_TARGET')=='sso-service:9090')
        for flag in ('AUTH_MANAGED_BANKING_ENABLED','AUTH_SSO_CODE_INTENT_STAGE_ENABLED','AUTH_SSO_CODE_INTENT_CONFIRMATION_ENABLED'):
            require(auth.get(flag)=='false' and controller.get(flag)=='false')
        for flag in ('ARMONEY_LOGIN_PROOF_ENABLED','ARMONEY_VERIFICATION_ENABLED','ARMONEY_CODE_SESSION_OBSERVATION_ENABLED'):
            require(provider.get(flag)=='false')
        for role in (auth,controller):
            require(not set(role).intersection(('ARMONEY_SSO_MANAGED_PAIRS','ARMONEY_SSO_LEGACY_PAIRS','AUTH_MANAGED_BANKING_KEY_ID','AUTH_MANAGED_BANKING_KEY','AUTH_MANAGED_BANKING_PREVIOUS_KEYS')))
        selected={'issuer':'https://fixture.local:8443/sso/realms/armoney','client_id':'armoney-android','redirect_uri':'com.armoney.android:/oauth/callback'}
        require(json.loads(auth.get('AUTH_HISTORICAL_NOTICE_SOURCES','null'),object_pairs_hook=pairs)==[selected]
            and json.loads(provider.get('ARMONEY_HISTORICAL_NOTICE_SOURCES','null'),object_pairs_hook=pairs)==[dict(selected,purpose='LEGACY_STOCK')])
        for key in ('SSO_TO_AUTH_NOTICE_CANDIDATE_KEY','AUTH_TO_SSO_NOTICE_CONTACT_KEY'):
            require(type(auth.get(key)) is str and re.fullmatch('[!-~]{32,256}',auth[key]) and auth[key]==provider.get(key))
        require(auth['SSO_TO_AUTH_NOTICE_CANDIDATE_KEY']!=auth['AUTH_TO_SSO_NOTICE_CONTACT_KEY'])
    if 'packaged_tls_modes' not in data:
        raw=(directory/data['environments']['CONTROLLER']).read_text(encoding='ascii')
        require(not any(line.partition('=')[0] in {'AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_ENABLED','AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_TARGETS'} for line in raw.splitlines()))
    if 'packaged_tls_modes' in data:
        victim=data['packaged_victim']
        require(type(victim) is dict and set(victim)=={'configuration','controller_environment'})
        for source in victim.values():private_file(source,directory)
        require(data['inject']['tools'].get('packaged-victim.json')==victim['configuration'])
        target=json.loads((directory/victim['configuration']).read_bytes(),object_pairs_hook=pairs)
        require(type(target) is dict and all(target.get(key)==acceptance.get(key) for key in ('origin','controller_origin','gateway_origin','ca_file')))
        require(target.get('username')!=acceptance.get('username') and target.get('email')!=acceptance.get('email'))
        def environment(source):
            values={}
            for line in (directory/source).read_text(encoding='ascii').splitlines():
                if not line or line.startswith('#'):continue
                key,separator,value=line.partition('=');require(separator and key not in values)
                values[key]=value[1:-1] if value.startswith("'") and value.endswith("'") else value
            return values
        original=environment(data['environments']['CONTROLLER']);changed=environment(victim['controller_environment'])
        cohort_keys={'AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_ENABLED','AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_TARGETS'}
        require(original.get('AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_ENABLED')=='true')
        declared=json.loads(original.get('AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_TARGETS','null'),object_pairs_hook=pairs)
        require(declared==[{'username':acceptance.get('username'),'email':acceptance.get('email')},
            {'username':target.get('username'),'email':target.get('email')}])
        require(original.get('AUTH_PRODUCTION_ACCEPTANCE_USERNAME')==acceptance.get('username')
            and original.get('AUTH_PRODUCTION_ACCEPTANCE_EMAIL')==acceptance.get('email'))
        expected={key:value for key,value in original.items() if key not in cohort_keys}
        expected.update(AUTH_PRODUCTION_ACCEPTANCE_USERNAME=target['username'],AUTH_PRODUCTION_ACCEPTANCE_EMAIL=target['email'])
        require(changed==expected)
        require(not cohort_keys.intersection(environment(data['environments']['CONTROLLER_MIGRATION'])))
        require(changed['AUTH_PRODUCTION_ACCEPTANCE_USERNAME']==target['username'] and changed['AUTH_PRODUCTION_ACCEPTANCE_EMAIL']==target['email'])
        modes=data['packaged_tls_modes']
        require(type(modes) is dict and set(modes)=={'TRUSTED','MISSING_CLIENT_CERT','UNTRUSTED_CLIENT_CERT','WRONG_HOSTNAME'})
        for mode,entries in modes.items():
            require(type(entries) is dict and set(entries)=={'packaged-tls.properties','trust.p12','key.p12'})
            for name,source in entries.items():private_file(source,directory,65536)
            properties={}
            for line in (directory/entries['packaged-tls.properties']).read_text(encoding='ascii').splitlines():
                key,separator,value=line.partition('=');require(separator and key not in properties);properties[key]=value
            require(set(properties)=={'mode','trust_password','key_password'} and properties['mode']==mode)
            require(all(re.fullmatch('[a-f0-9]{64}',properties[key]) for key in ('trust_password','key_password')))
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
INJECT_ITEMS={'configuration','ready','provisioner','production_core','concurrency','runtime_cases','migration_prefinal','migration_complete','migration_witness','login_notice_witness','provider_email_witness','historical_runtime','historical_witness','historical_smtp'}
STDERR_CATEGORIES={'permission_denied','readonly_filesystem','executable_missing','container_not_running','container_missing','invalid_archive','packaged_socket_name_resolution','packaged_socket_timeout','packaged_socket_other','packaged_socket_deadline','unclassified'}


def command_stderr_category(buffers):
    text=bytes(buffers[1]).lower()
    patterns=(('packaged_socket_name_resolution',(b'armoney_packaged_socket=name_resolution',)),('packaged_socket_timeout',(b'armoney_packaged_socket=timeout',)),('packaged_socket_other',(b'armoney_packaged_socket=other',)),('packaged_socket_deadline',(b'armoney_packaged_socket=deadline',)),('permission_denied',(b'permission denied',b'operation not permitted')),
        ('readonly_filesystem',(b'read-only file system',b'rootfs is marked read-only')),
        ('executable_missing',(b'executable file not found',b'tar: not found',b'command not found')),
        ('container_not_running',(b'is not running',)),('container_missing',(b'no such container',)),
        ('invalid_archive',(b'invalid tar',b'invalid magic',b'short read')))
    return next((category for category,markers in patterns if any(marker in text for marker in markers)),'unclassified')


CHILD_CHECKPOINTS={0:'ADMISSION',1:'CONFIGURATION',2:'SMTP_SETUP',3:'HISTORICAL_REGISTER',4:'HISTORICAL_LOGIN',
    5:'HISTORICAL_ME',6:'HISTORICAL_PROFILE_UPDATE',7:'HISTORICAL_PROFILE_READ',8:'MANAGED_CUTOVER',
    9:'BASELINE_CASES',10:'NOTICE_CASES',11:'ORDINARY_SESSION',12:'MIGRATION_DELIVERY',13:'PROVIDER_SETUP',
    14:'PROVIDER_EMAIL',15:'MIGRATION_DECISION',16:'PURPOSE_READBACK',17:'PURPOSE_OUTAGE',18:'COMPLETE'}
CHILD_CLASSES={0:'UNKNOWN',1:'CONTRACT_REJECTED',2:'RUNTIME_ERROR',3:'VALUE_ERROR',4:'KEY_ERROR',5:'OS_ERROR',6:'TIMEOUT_ERROR',
    7:'TLS_CA_KEY_USAGE_MISSING',8:'TLS_CERTIFICATE_ERROR',9:'NOTICE_REJECTED'}
CHILD_ASSERTIONS={0:'UNCLASSIFIED',1:'custody',2:'rpc_control_key',3:'original_fixture_deadline',4:'transport',
    5:'response_bound',6:'controller_status',7:'controller_schema',8:'client_redirect',9:'missing_form',
    10:'contract',11:'historical_response_bound',12:'historical_public_route',13:'migration_custody'}
SMTP_PHASES=('ACCEPT','GREETING','COMMAND','STARTTLS','AUTH','AUTH_LOGIN','AUTH_PLAIN','MAIL','RCPT','DATA',
    'MIME_PARSE','PROVIDER_MESSAGE','MIME_HEADERS','MIME_PARTS','MIME_CONTENT','DATA_ACK','QUIT','CLOSE')
SMTP_REASONS=('NONE','ASSERTION_REJECTED','UNKNOWN_COMMAND','EARLY_EOF','INVALID_LINE','TLS_ERROR','IO_ERROR',
    'MIME_ERROR','MALFORMED_AUTH','UNEXPECTED_EXCEPTION')
SMTP_VERBS=('OTHER','EHLO','HELO','STARTTLS','AUTH','MAIL','RCPT','DATA','RSET','QUIT','NOOP')


NOTICE_ASSERTION_CODES={21: 'NOTICE_SMTP_PROTOCOL', 22: 'NOTICE_EVIDENCE_SCHEMA', 23: 'NOTICE_EVIDENCE_COUNTS', 24: 'NOTICE_EVIDENCE_BINDING', 25: 'NOTICE_DEADLINE', 26: 'NOTICE_SINK_HEALTHY', 27: 'NOTICE_FIRST_EXCHANGE', 28: 'NOTICE_SESSION_SCHEMA', 29: 'NOTICE_FIRST_DELTA', 30: 'NOTICE_SESSION_VALIDATION', 31: 'NOTICE_STABLE_COUNTS', 32: 'NOTICE_REPLAY_EXCLUSION', 33: 'NOTICE_FAILED_PASSWORD', 34: 'NOTICE_CODE_REUSE', 35: 'NOTICE_REFRESH_PRESENT', 36: 'NOTICE_REFRESH_EXCLUSION', 37: 'NOTICE_LEGACY_LOGIN', 38: 'NOTICE_LEGACY_REGISTER', 39: 'NOTICE_CONCURRENT_EXCHANGE', 40: 'NOTICE_CONCURRENT_DELTA', 41: 'NOTICE_FINAL_SESSION'}
CHILD_ASSERTIONS.update(NOTICE_ASSERTION_CODES)
CHILD_ASSERTIONS.update({42: 'http_status', 43: 'token_schema', 44: 'inactive_token', 45: 'unexpected_proof', 46: 'missing_proof', 47: 'proof_event', 48: 'proof_value', 49: 'jwt', 50: 'id_nonce', 51: 'id_binding', 52: 'id_proof', 53: 'form_override', 54: 'redirect_origin', 55: 'redirect_bound', 56: 'callback_target', 57: 'callback_fields', 58: 'callback_state', 59: 'callback_code', 60: 'callback_issuer', 61: 'body_bound', 62: 'json', 63: 'duplicate_field'})
CHILD_CHECKPOINTS.update({19: 'NOTICE_FIRST_CODE', 20: 'NOTICE_FIRST_TOKEN', 21: 'NOTICE_FIRST_INTROSPECTION', 22: 'NOTICE_FAILED_PASSWORD_AUTHORIZE', 23: 'NOTICE_FAILED_PASSWORD_SUBMIT', 24: 'NOTICE_REFRESH_TOKEN', 25: 'NOTICE_REFRESH_INTROSPECTION', 26: 'NOTICE_SECOND_CODE', 27: 'NOTICE_SECOND_TOKEN', 28: 'NOTICE_SECOND_INTROSPECTION'})
CHILD_ASSERTIONS.update({64: 'migration_signal', 65: 'migration_ack', 66: 'migration_control_route', 67: 'migration_control_status', 68: 'migration_control_schema', 69: 'migration_issue', 70: 'migration_delivery', 71: 'migration_delivery_closed', 72: 'migration_binding'})
CHILD_CHECKPOINTS.update({29: 'MIGRATION_BIND', 30: 'MIGRATION_EMAIL_DELIVERY', 31: 'MIGRATION_PHONE_DELIVERY', 32: 'MIGRATION_CLOSE_DELIVERY', 33: 'MIGRATION_RESTORE_PRIMARY', 34: 'MIGRATION_JOURNAL'})
CHILD_ASSERTIONS.update({73: 'MIGRATION_DELIVERY_EXPIRE_FAILED', 74: 'MIGRATION_DELIVERY_CLAIM_FAILED', 75: 'MIGRATION_DELIVERY_VALIDATE_FAILED', 76: 'MIGRATION_DELIVERY_VALIDATE_REJECTED', 77: 'MIGRATION_DELIVERY_METADATA_REJECTED', 78: 'MIGRATION_DELIVERY_DESTINATION_REJECTED', 79: 'MIGRATION_DELIVERY_CAPTURE_LIMIT', 80: 'MIGRATION_DELIVERY_SEND_REJECTED', 81: 'MIGRATION_DELIVERY_RECEIVE_REJECTED', 82: 'MIGRATION_DELIVERY_UNSENT_FINISH', 83: 'MIGRATION_DELIVERY_FINISH_REJECTED', 84: 'MIGRATION_DELIVERY_PHASE_UNBOUND', 85: 'MIGRATION_DELIVERY_PHASE_CLOSED', 86: 'MIGRATION_DELIVERY_PHASE_IDLE', 87: 'MIGRATION_DELIVERY_PHASE_EXPIRE', 88: 'MIGRATION_DELIVERY_PHASE_CLAIM', 89: 'MIGRATION_DELIVERY_PHASE_CLAIM_EMPTY', 90: 'MIGRATION_DELIVERY_PHASE_CLAIMED', 91: 'MIGRATION_DELIVERY_PHASE_VALIDATE', 92: 'MIGRATION_DELIVERY_PHASE_VALIDATED', 93: 'MIGRATION_DELIVERY_PHASE_METADATA', 94: 'MIGRATION_DELIVERY_PHASE_SEND', 95: 'MIGRATION_DELIVERY_PHASE_RECEIVE', 96: 'MIGRATION_DELIVERY_PHASE_CAPTURED', 97: 'MIGRATION_DELIVERY_PHASE_FINISH', 98: 'MIGRATION_DELIVERY_PHASE_ACCEPTED'})
CHILD_CHECKPOINTS.update({50: 'HISTORICAL_ADMISSION', 51: 'HISTORICAL_CONFIGURATION', 52: 'HISTORICAL_PROFILE_SETUP', 53: 'HISTORICAL_PROVIDER_USER', 54: 'HISTORICAL_SMTP_SETUP', 55: 'HISTORICAL_CONTROLLER_BIND', 56: 'HISTORICAL_CONTROLLER_OBSERVE', 57: 'HISTORICAL_CONTROLLER_OUTCOMES', 58: 'HISTORICAL_WITNESS', 59: 'HISTORICAL_AUTHORIZATION', 60: 'HISTORICAL_COOKIE_AUTHORIZATION', 61: 'HISTORICAL_UNSELECTED_AUTHORIZATION', 62: 'HISTORICAL_AUTH_RESTART', 63: 'HISTORICAL_CONTACT_CHANGE', 64: 'HISTORICAL_CONTACT_UNVERIFY', 65: 'HISTORICAL_POLICY_DISABLE', 66: 'HISTORICAL_POLICY_RESTORE', 67: 'HISTORICAL_SMTP_BLOCK', 68: 'HISTORICAL_SMTP_RESTORE', 69: 'HISTORICAL_SMTP_REFUSAL', 70: 'HISTORICAL_COMPLETE_ACK'})
CHILD_ASSERTIONS.update({14:"historical_runtime_contract"})
CHILD_CHECKPOINTS.update({71: 'PURPOSE_OUTAGE_CONTEXT', 72: 'PURPOSE_OUTAGE_ORDINARY_BEFORE', 73: 'PURPOSE_OUTAGE_CHANNEL_OPEN', 74: 'PURPOSE_OUTAGE_DECISION', 75: 'PURPOSE_OUTAGE_EVIDENCE', 76: 'PURPOSE_OUTAGE_CHANNEL_CLOSE', 77: 'PURPOSE_OUTAGE_ORDINARY_AFTER'})
CHILD_ASSERTIONS.update({100: 'PURPOSE_OUTAGE_OK', 101: 'PURPOSE_OUTAGE_CANCELLED', 102: 'PURPOSE_OUTAGE_UNKNOWN', 103: 'PURPOSE_OUTAGE_INVALID_ARGUMENT', 104: 'PURPOSE_OUTAGE_DEADLINE_EXCEEDED', 105: 'PURPOSE_OUTAGE_NOT_FOUND', 106: 'PURPOSE_OUTAGE_ALREADY_EXISTS', 107: 'PURPOSE_OUTAGE_PERMISSION_DENIED', 108: 'PURPOSE_OUTAGE_RESOURCE_EXHAUSTED', 109: 'PURPOSE_OUTAGE_FAILED_PRECONDITION', 110: 'PURPOSE_OUTAGE_ABORTED', 111: 'PURPOSE_OUTAGE_OUT_OF_RANGE', 112: 'PURPOSE_OUTAGE_UNIMPLEMENTED', 113: 'PURPOSE_OUTAGE_INTERNAL', 114: 'PURPOSE_OUTAGE_UNAVAILABLE', 115: 'PURPOSE_OUTAGE_DATA_LOSS', 116: 'PURPOSE_OUTAGE_UNAUTHENTICATED', 117: 'PURPOSE_OUTAGE_LOCAL_CHECK'})
CHILD_ASSERTIONS.update({15:'purpose_peer_route',16:'purpose_peer_bound',17:'purpose_peer_reply'})
CHILD_CHECKPOINTS.update({81: 'HISTORICAL_PUBLIC_SSO', 82: 'HISTORICAL_PUBLIC_ME', 83: 'HISTORICAL_PUBLIC_LOGOUT', 84: 'HISTORICAL_TOKEN', 85: 'HISTORICAL_INTROSPECTION'})
CHILD_ASSERTIONS.update({200: 'HISTORICAL_WITNESS_EVIDENCE_36', 201: 'HISTORICAL_WITNESS_EVIDENCE_37', 202: 'HISTORICAL_WITNESS_EVIDENCE_38', 203: 'HISTORICAL_WITNESS_TOKEN_FAILURE_51', 204: 'HISTORICAL_WITNESS_TOKEN_FAILURE_53', 205: 'HISTORICAL_WITNESS_TOKEN_FAILURE_55', 206: 'HISTORICAL_WITNESS_COMPLETED_RECEIPT_59', 207: 'HISTORICAL_WITNESS_COMPLETED_RECEIPT_61', 208: 'HISTORICAL_WITNESS_AWAIT_REFUSAL_THEN_LOGOUT_70', 209: 'HISTORICAL_WITNESS_AWAIT_REFUSAL_THEN_LOGOUT_71', 210: 'HISTORICAL_WITNESS_EXECUTE_112', 211: 'HISTORICAL_WITNESS_EXECUTE_113', 212: 'HISTORICAL_WITNESS_EXECUTE_114', 213: 'HISTORICAL_WITNESS_EXECUTE_115', 214: 'HISTORICAL_WITNESS_EXECUTE_117', 215: 'HISTORICAL_WITNESS_EXECUTE_119', 216: 'HISTORICAL_WITNESS_BOUNDED_124', 217: 'HISTORICAL_WITNESS_SMTP_131', 218: 'HISTORICAL_WITNESS_SMTP_132', 219: 'HISTORICAL_WITNESS_STABLE_144', 220: 'HISTORICAL_WITNESS_INSPECT_152', 221: 'HISTORICAL_WITNESS_INSPECT_153', 222: 'HISTORICAL_WITNESS_INSPECT_155', 223: 'HISTORICAL_WITNESS_INSPECT_158', 224: 'HISTORICAL_WITNESS_EXCHANGE_164', 225: 'HISTORICAL_WITNESS_EXCHANGE_166', 226: 'HISTORICAL_WITNESS_CONTROL_170', 227: 'HISTORICAL_WITNESS_CONTROL_173', 228: 'HISTORICAL_WITNESS_SENT_178', 229: 'HISTORICAL_WITNESS_EXECUTE_184', 230: 'HISTORICAL_WITNESS_EXECUTE_185', 231: 'HISTORICAL_WITNESS_EXECUTE_190', 232: 'HISTORICAL_WITNESS_EXECUTE_194', 233: 'HISTORICAL_WITNESS_EXECUTE_195', 234: 'HISTORICAL_WITNESS_EXECUTE_208', 235: 'HISTORICAL_WITNESS_EXECUTE_210', 236: 'HISTORICAL_WITNESS_EXECUTE_211', 237: 'HISTORICAL_WITNESS_EXECUTE_220', 238: 'HISTORICAL_WITNESS_EXECUTE_229', 239: 'HISTORICAL_WITNESS_EXECUTE_233', 240: 'HISTORICAL_WITNESS_EXECUTE_244', 241: 'HISTORICAL_WITNESS_EXECUTE_252', 242: 'HISTORICAL_WITNESS_EXECUTE_273', 243: 'HISTORICAL_WITNESS_EXECUTE_276', 244: 'HISTORICAL_WITNESS_EXECUTE_281', 245: 'HISTORICAL_WITNESS_EXECUTE_293', 246: 'HISTORICAL_WITNESS_EXECUTE_314', 247: 'HISTORICAL_WITNESS_EXECUTE_316', 248: 'HISTORICAL_WITNESS_EXECUTE_331'})
CHILD_ASSERTIONS.update({300: 'HISTORICAL_CONTACT_I0_E0_S0_SMTP_UNOBSERVED', 301: 'HISTORICAL_CONTACT_I1_E0_S0_SMTP_UNOBSERVED', 302: 'HISTORICAL_CONTACT_I0_E1_S0_SMTP_UNOBSERVED', 303: 'HISTORICAL_CONTACT_I1_E1_S0_SMTP_UNOBSERVED', 304: 'HISTORICAL_CONTACT_I0_E0_S1_SMTP_UNOBSERVED', 305: 'HISTORICAL_CONTACT_I1_E0_S1_SMTP_UNOBSERVED', 306: 'HISTORICAL_CONTACT_I0_E1_S1_SMTP_UNOBSERVED', 307: 'HISTORICAL_CONTACT_I1_E1_S1_SMTP_FALSE'})
CHILD_CHECKPOINTS.update({86:"HISTORICAL_CONTACT_CHANGE",87:"HISTORICAL_CONTACT_UNVERIFY"})
CHILD_HTTP_STATUSES={0,200,201,202,204,302,303,400,401,403,404,409,415,422,429,500,502,503,504}

def parse_duplex_failure(raw):
    require(type(raw) is bytes and len(raw)<=64)
    match=re.fullmatch(rb'FAIL ([0-9]{1,2}) ([0-9]) ([0-9]{1,3}) ([0-9]{1,3})\n',raw)
    if match is None:return None
    values=tuple(int(value) for value in match.groups())
    if any(str(value).encode('ascii')!=text for value,text in zip(values,match.groups())):return None
    stage,kind,assertion,status=values
    if kind==9 and assertion not in NOTICE_ASSERTION_CODES:return None
    if stage not in CHILD_CHECKPOINTS or kind not in CHILD_CLASSES or assertion not in CHILD_ASSERTIONS or status not in CHILD_HTTP_STATUSES:return None
    return {'child_checkpoint':CHILD_CHECKPOINTS[stage],'child_exception_class':CHILD_CLASSES[kind],
        'child_assertion':CHILD_ASSERTIONS[assertion],'child_http_status':status}


def parse_smtp_failure(raw):
    require(type(raw) is bytes and len(raw)<=64)
    match=re.fullmatch(rb'SMTP ([0-9]{1,2}) ([0-9]) (-|[0-9,]{1,47})\n',raw)
    if match is None:return None
    phase,reason=(int(value) for value in match.groups()[:2])
    if str(phase).encode()!=match[1] or str(reason).encode()!=match[2] or not 0<=phase<len(SMTP_PHASES) or not 0<reason<len(SMTP_REASONS):return None
    codes=[] if match[3]==b'-' else match[3].split(b',')
    if len(codes)>16 or any(not code.isdigit() or str(int(code)).encode()!=code or int(code)>=len(SMTP_VERBS) for code in codes):return None
    return {'smtp_phase':SMTP_PHASES[phase],'smtp_reason':SMTP_REASONS[reason],'smtp_verbs':[SMTP_VERBS[int(code)] for code in codes]}


def closed_duplex_failure(value):
    if type(value) is not dict:return {}
    out={}
    if type(value.get('smtp_phase')) is str and value['smtp_phase'] in SMTP_PHASES and type(value.get('smtp_reason')) is str and value['smtp_reason'] in SMTP_REASONS[1:] and type(value.get('smtp_verbs')) is list and len(value['smtp_verbs'])<=16 and all(type(verb) is str and verb in SMTP_VERBS for verb in value['smtp_verbs']):
        out.update(smtp_phase=value['smtp_phase'],smtp_reason=value['smtp_reason'],smtp_verbs=list(value['smtp_verbs']))
    for key,allowed in (('child_checkpoint',CHILD_CHECKPOINTS.values()),('child_exception_class',CHILD_CLASSES.values()),('child_assertion',CHILD_ASSERTIONS.values())):
        if type(value.get(key)) is str and value[key] in allowed:out[key]=value[key]
    if type(value.get('child_http_status')) is int and value['child_http_status'] in CHILD_HTTP_STATUSES:out['child_http_status']=value['child_http_status']
    if value.get('child_exit_reason') in ('REPORTED_FAILURE','EOF_BEFORE_COMPLETION','NONZERO_EXIT','PROTOCOL_REJECTED','STDERR_OVERFLOW','STREAM_FAILURE','DEADLINE'):out['child_exit_reason']=value['child_exit_reason']
    for key in ('tools_cleanup_failed','primary_restore_failed','child_forced_termination','duplex_cleanup_failed'):
        if type(value.get(key)) is bool:out[key]=value[key]
    return out


def closed_historical_clock(value):
    if type(value) is not dict:return {}
    out={}
    if value.get('failure_snapshot_timing') in ('before_runtime_teardown',):
        out['failure_snapshot_timing']=value['failure_snapshot_timing']
    if value.get('historical_phase_clock_status') in ('known','unavailable'):
        out['historical_phase_clock_status']=value['historical_phase_clock_status']
    for name in ('historical_phase_elapsed_seconds','historical_phase_remaining_seconds'):
        if type(value.get(name)) is int and 0<=value[name]<=1500:out[name]=value[name]
    if type(value.get('historical_phase_expired')) is bool:out['historical_phase_expired']=value['historical_phase_expired']
    return out


PACKAGED_SUBSTEPS=frozenset(('DATABASES','BASELINE_STOP','BASELINE_REMOVE','TOOLS_START','TOOLS_FILES','TOOLS_INJECT','PEER_STOP','PEER_REMOVE','PEER_START','PEER_INJECT','PEER_RELEASE','PEER_READY','SSO_STOP','SSO_REMOVE','SSO_START','SSO_INJECT','SSO_RELEASE','SSO_READY','CLOSED_STOP','CLOSED_STATE','CLOSED_SOCKET','PACKAGED_STOP','PACKAGED_REMOVE','PACKAGED_ABSENCE','FINAL_IMAGE','RECEIPT_BUDGET','REMOTE_ADMISSION','SOCKET_RESULT','TERMINAL_SEAL','TLS_STOP','TLS_REMOVE','TLS_START','TLS_INJECT','TLS_RELEASE','TLS_WAIT','TLS_RECEIPT'))
PACKAGED_TRACE_FUNCTIONS=frozenset(('execute_packaged','__init__','budget','mutate','remote','setup','restart_peer','augment_enabled_without_network','stop','stopped','start','observe','tls','typed_observation','capture_genuine_session','observe_captured_session','realm_session_policy','wait_quiescent','remove','close','seal_terminal','terminal_handoff','terminal_fingerprint','daemon_identity','closure_inspect','closure_actor','closure_network','live_closure_binding','stopped_closure_binding','cid','call','require','inject','inject_bytes','release','manual_guard','verify_source'))
def packaged_trace(error):
    frames=[];trace=error.__traceback__
    while trace is not None:
        code=trace.tb_frame.f_code
        if Path(code.co_filename).resolve()==Path(__file__).resolve() and code.co_name in PACKAGED_TRACE_FUNCTIONS and 1<=trace.tb_lineno<=10000:
            frames.append({'function':code.co_name,'line':trace.tb_lineno})
        trace=trace.tb_next
    return frames[-8:]

def packaged_command_facts(value):
    if type(value) is not dict:return {}
    out={}
    if type(value.get('exit_code')) is int and -65536<=value['exit_code']<=65535:out['exit_code']=value['exit_code']
    for key in ('timeout','output_overflow','incomplete_stream'):
        if type(value.get(key)) is bool:out[key]=value[key]
    if type(value.get('stderr_category')) is str and value['stderr_category'] in STDERR_CATEGORIES:out['stderr_category']=value['stderr_category']
    if type(value.get('packaged_peer_http_status')) is int and 100<=value['packaged_peer_http_status']<=599:out['http_status']=value['packaged_peer_http_status']
    return out

def peer_http_status(buffers):
    matches=re.findall(rb'(?m)^ARMONEY_PACKAGED_PEER_HTTP=([1-5][0-9]{2})\r?$',bytes(buffers[1]))
    return int(matches[0]) if len(matches)==1 else None


PACKAGED_TLS_MODES=('TRUSTED','MISSING_CLIENT_CERT','UNTRUSTED_CLIENT_CERT','WRONG_HOSTNAME')
PACKAGED_TLS_STAGES=('LOAD','CONTEXT','CONNECT','HANDSHAKE','ASSERTION')
PACKAGED_TLS_CLASSES=('ILLEGAL_ARGUMENT','FILE_MISSING','FILE_ACCESS','SECURITY','SSL_HANDSHAKE','SSL','CONNECT','TIMEOUT','DNS','EOF_EXCEPTION','SOCKET_EXCEPTION','IO','OTHER')
def closed_tls_failure(value,requested):
    if type(requested) is not str or requested not in PACKAGED_TLS_MODES:return None
    if type(value) is not dict or set(value) not in ({'mode','stage','failure_class'},{'mode','stage','failure_class','io_direction'}):return None
    if any(type(value[key]) is not str for key in value):return None
    if value['stage'] not in PACKAGED_TLS_STAGES or value['failure_class'] not in PACKAGED_TLS_CLASSES:return None
    if value['mode']!=requested and not(value['mode']=='UNKNOWN' and value['stage']=='LOAD'):return None
    if 'io_direction' in value and (value['stage']!='HANDSHAKE' or value['failure_class']!='SOCKET_EXCEPTION' or value['io_direction'] not in ('READ','WRITE','UNKNOWN')):return None
    return dict(value)

def parse_tls_failure(raw,requested):
    if type(raw) is not bytes or len(raw)>512:return None
    def unique(items):
        value={}
        for key,item in items:
            if key in value:raise ValueError('Duplicate diagnostic field')
            value[key]=item
        return value
    try:value=json.loads(raw,object_pairs_hook=unique)
    except (ValueError,Refused):return None
    if type(value) is not dict or set(value) not in ({'phase','mode','status','stage','failure_class'},{'phase','mode','status','stage','failure_class','io_direction'}) or value['phase']!='packaged_tls' or value['status']!='not_verified':return None
    return closed_tls_failure({key:item for key,item in value.items() if key not in ('phase','status')},requested)

def closed_packaged_failure(value):
    if type(value) is not dict:return {}
    out={}
    if type(value.get('packaged_substep')) is str and value['packaged_substep'] in PACKAGED_SUBSTEPS:out['packaged_substep']=value['packaged_substep']
    if value.get('packaged_snapshot_timing') in ('before_adapter_close','during_adapter_close_failure','after_adapter_close_failure'):out['packaged_snapshot_timing']=value['packaged_snapshot_timing']
    if type(value.get('packaged_socket_result')) is str and value['packaged_socket_result'] in ('REFUSED','CONNECTED','TIMEOUT','HOST_UNREACHABLE','NETWORK_UNREACHABLE','WOULD_BLOCK','OTHER'):out['packaged_socket_result']=value['packaged_socket_result']
    if value.get('packaged_closure_proof')=='process_and_endpoint_removed':out['packaged_closure_proof']='process_and_endpoint_removed'
    if value.get('packaged_close_failed') is True:out['packaged_close_failed']=True
    if type(value.get('packaged_close_substep')) is str and value['packaged_close_substep'] in PACKAGED_SUBSTEPS:out['packaged_close_substep']=value['packaged_close_substep']
    trace=value.get('packaged_failure_trace')
    if type(trace) is list and len(trace)<=8 and all(type(frame) is dict and set(frame)=={'function','line'} and type(frame['function']) is str and frame['function'] in PACKAGED_TRACE_FUNCTIONS and type(frame['line']) is int and 1<=frame['line']<=10000 for frame in trace):out['packaged_failure_trace']=[dict(frame) for frame in trace]
    if type(value.get('peer_deadline_exhausted')) is bool:out['peer_deadline_exhausted']=value['peer_deadline_exhausted']
    attempt=value.get('peer_last_attempt')
    if type(attempt) is dict:
        converted=dict(attempt)
        if 'http_status' in converted:converted['packaged_peer_http_status']=converted.pop('http_status')
        safe=packaged_command_facts(converted)
        if safe:out['peer_last_attempt']=safe
    mode=value.get('packaged_tls_mode')
    if type(mode) is str and mode in PACKAGED_TLS_MODES:
        out['packaged_tls_mode']=mode
        failure=closed_tls_failure(value.get('packaged_tls_failure'),mode)
        if failure is not None:out['packaged_tls_failure']=failure
    if type(value.get('packaged_tls_exit_code')) is int and 0<=value['packaged_tls_exit_code']<=255:out['packaged_tls_exit_code']=value['packaged_tls_exit_code']
    states=closed_dependency_states(value.get('packaged_states'),PACKAGED_SERVICES)
    if states:out['packaged_states']=states
    return out


def closed_runtime_failure(error, current=None):
    metadata=error.metadata if isinstance(error,CommandFailure) else {}
    out=closed_duplex_failure(metadata)
    out.update(closed_packaged_failure(getattr(error,"packaged_failure_facts",{})))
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
        if detail.get('service') in (*DIAGNOSTIC_SERVICES,'NONE'):out['service']=detail['service']
        if detail.get('operation') in INJECT_OPERATIONS|RUNTIME_OPERATIONS:out['operation']=detail['operation']
        if detail.get('item') in INJECT_ITEMS:out['item']=detail['item']
    return out


def sanitized_child_receipts(buffers):
    phases={'rpc_acceptance_wrapper','synthetic_rpc_bundle','sso_rpc_acceptance',
        'sso_packaged_setup','sso_packaged_lifecycle','sso_packaged_natural_expiry','sso_packaged_removal','historical_login_notice'}
    checkpoints={'admission','bundle_directory','generation','acceptance','cleanup','material','bundle_write','driver_distribution','pki','source_custody',
        'custody','images','augmentation','create','inject','provision','runtime','probe','authority_budgets',
        'packaged_setup','packaged_lifecycle','packaged_natural_expiry','packaged_removal','historical_login_notice'}
    categories={'command_failed','cleanup_failed','ValueError','OSError','KeyError','TimeoutExpired','FileNotFoundError','PermissionError','OtherException','guard_rejected','CommandFailure'}
    records=[]
    for line in bytes(buffers[0]).splitlines():
        if len(line)>8192:continue
        try: value=json.loads(line)
        except Exception:continue
        if type(value) is not dict or type(value.get('phase')) is not str or type(value.get('status')) is not str or value['phase'] not in phases or value['status'] not in ('not_verified','cleanup_failed'):continue
        row={'phase':value['phase'],'status':value['status']}
        row.update(closed_historical_clock(value))
        row.update(closed_packaged_failure(value))
        row.update(closed_targeted_logs(value))
        if type(value.get('checkpoint')) is str and value['checkpoint'] in checkpoints:row['checkpoint']=value['checkpoint']
        if type(value.get('category')) is str and value['category'] in categories:row['category']=value['category']
        if type(value.get('service')) is str and value['service'] in (*DIAGNOSTIC_SERVICES,'NONE'):row['service']=value['service']
        if type(value.get('operation')) is str and value['operation'] in INJECT_OPERATIONS|RUNTIME_OPERATIONS:row['operation']=value['operation']
        if type(value.get('item')) is str and value['item'] in INJECT_ITEMS:row['item']=value['item']
        if type(value.get('container_state')) is str and value['container_state'] in CONTAINER_STATES:row['container_state']=value['container_state']
        if type(value.get('container_health')) is str and value['container_health'] in CONTAINER_HEALTH:row['container_health']=value['container_health']
        if type(value.get('container_exit_code')) is int and -65536<=value['container_exit_code']<=65535:row['container_exit_code']=value['container_exit_code']
        if type(value.get('container_oom_killed')) is bool:row['container_oom_killed']=value['container_oom_killed']
        dependencies=closed_dependency_states(value.get('dependency_states'))
        if dependencies:row['dependency_states']=dependencies
        if value.get('provider_log_status') in ('classified','no_known_marker','unavailable'):row['provider_log_status']=value['provider_log_status']
        if value.get('provider_startup_stage') in tuple(PROVIDER_STARTUP_STAGES) and value.get('provider_startup_class') in tuple(PROVIDER_STARTUP_CLASSES):
            row['provider_startup_stage']=value['provider_startup_stage'];row['provider_startup_class']=value['provider_startup_class']
        for field,allowed in (('provider_error_ids',PROVIDER_ERROR_MARKERS),('provider_exception_classes',PROVIDER_EXCEPTION_CLASSES)):
            items=value.get(field)
            if type(items) is list and len(items)<=len(allowed) and all(type(item) is str and item in allowed for item in items):row[field]=items
        if type(value.get('stderr_category')) is str and value['stderr_category'] in STDERR_CATEGORIES:row['stderr_category']=value['stderr_category']
        if type(value.get('exit_code')) is int and -65536<=value['exit_code']<=65535:row['exit_code']=value['exit_code']
        for key in ('timeout','output_overflow','incomplete_stream'):
            if type(value.get(key)) is bool:row[key]=value[key]
        row.update(closed_duplex_failure(value))
        records.append(row)
    return records[-8:]


def validated_success_receipts(buffers,context):
    """Retain only closed, source-bound completed prefixes on a FAILED child.

    This metadata never changes the child's nonzero/timeout/overflow result.
    Unknown fields, wrong vectors, cross-mode receipts and secrets are omitted.
    """
    require(type(context) is dict and set(context) in ({'source_revision','source_archive_sha256','execution_kind','image_ids','packaged'}, {'source_revision','source_archive_sha256','execution_kind','image_ids','packaged','historical'}))
    historical=context.get('historical',False)
    require(type(historical) is bool and not (historical and context['packaged']))
    require(re.fullmatch('[a-f0-9]{40}',context['source_revision']) and re.fullmatch('[a-f0-9]{64}',context['source_archive_sha256']))
    require(context['execution_kind'] in ('manual-owned-dind','github-actions') and type(context['packaged']) is bool)
    images=context['image_ids'];require(type(images) is dict and set(images)=={'SSO','AUTH','USER','GATEWAY','SMS','DRIVER','CONTROLLER'})
    require(all(type(value) is str and re.fullmatch('sha256:[a-f0-9]{64}',value) for value in images.values()))
    historical_cases=('historical_verified_starttls','historical_repeated_concurrent_exchange_dedup','historical_new_password_event','historical_refresh_cookie_exclusion','historical_smtp_restart_logout_recovery','historical_contact_changed_fail_closed','historical_contact_unverified_fail_closed','historical_initially_unverified_exclusion','historical_policy_removal_after_code_fail_closed','historical_unselected_redirect_stock_compatibility')
    order=['historical_login_notice'] if historical else ['sso_rpc_acceptance']+(list(PACKAGED_CASES) if context['packaged'] else [])
    records=[]
    def pairs(items):
        result={}
        for key,value in items:
            if key in result:raise ValueError('duplicate receipt key')
            result[key]=value
        return result
    for raw in bytes(buffers[0]).splitlines(keepends=True):
        if not raw.endswith(b'\n') or len(raw)>16384:continue
        try:value=json.loads(raw,object_pairs_hook=pairs)
        except (ValueError,UnicodeDecodeError):continue
        if type(value) is not dict or value.get('status')!='scoped_passed':continue
        phase=value.get('phase')
        if phase not in ('sso_rpc_acceptance','historical_login_notice',*PACKAGED_CASES):continue
        if len(records)>=len(order) or phase!=order[len(records)]:return []
        keys={'phase','status','execution_kind','github_ci_green','source_revision','source_archive_sha256','cases','whole_issue_complete'}
        keys|={'pending'} if phase=='sso_rpc_acceptance' else {'image_ids','phase_cleanup_complete'}
        if set(value)!=keys or value['github_ci_green'] is not False or value['whole_issue_complete'] is not False:continue
        if any(value[key]!=context[key] for key in ('execution_kind','source_revision','source_archive_sha256')):continue
        if phase=='sso_rpc_acceptance':
            if value['cases']!=list(BASELINE_CASES) or value['pending']!=list(PENDING):continue
        elif phase=='historical_login_notice':
            if value['cases']!={case:'PASS_SCOPED' for case in historical_cases} or value['image_ids']!=images or value['phase_cleanup_complete'] is not True:continue
        elif value['cases']!=list(PACKAGED_CASES[phase]) or value['image_ids']!=images or value['phase_cleanup_complete'] is not True:continue
        records.append(value)
    return records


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


PACKAGED_REMOTE=r'''
import importlib.util,json,socket,sys,time,urllib.request,urllib.error,re,uuid,http.client,threading,ipaddress,errno
from pathlib import Path
def need(value):
 if not value:raise ValueError('packaged_hook_rejected')
def load(name,file):
 s=importlib.util.spec_from_file_location(name,'/run/armoney-rpc/'+file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def stopped_socket_result(code):
 if type(code) is not int:return 'OTHER'
 return {0:'CONNECTED',errno.ECONNREFUSED:'REFUSED',errno.ETIMEDOUT:'TIMEOUT',errno.EHOSTUNREACH:'HOST_UNREACHABLE',errno.ENETUNREACH:'NETWORK_UNREACHABLE',errno.EAGAIN:'WOULD_BLOCK'}.get(code,'OTHER')

def stopped_socket(address,deadline):
 need(type(address) is str and str(ipaddress.IPv4Address(address))==address)
 remaining=deadline-time.monotonic();need(remaining>0)
 s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.settimeout(min(1,remaining))
 try:return {'result':stopped_socket_result(s.connect_ex((address,9090)))}
 except socket.gaierror:
  sys.stderr.write('ARMONEY_PACKAGED_SOCKET=NAME_RESOLUTION\n');raise
 except socket.timeout:
  sys.stderr.write('ARMONEY_PACKAGED_SOCKET=TIMEOUT\n');raise
 except OSError:
  sys.stderr.write('ARMONEY_PACKAGED_SOCKET=OTHER\n');raise
 finally:s.close()

def closed_socket(deadline):
 remaining=deadline-time.monotonic()
 if remaining<=0:
  sys.stderr.write('ARMONEY_PACKAGED_SOCKET=DEADLINE\n');raise ValueError('packaged_hook_rejected')
 s=socket.socket();s.settimeout(min(1,remaining))
 try:return s.connect_ex(('sso-service',9090))==0
 except socket.gaierror:
  sys.stderr.write('ARMONEY_PACKAGED_SOCKET=NAME_RESOLUTION\n');raise
 except socket.timeout:
  sys.stderr.write('ARMONEY_PACKAGED_SOCKET=TIMEOUT\n');raise
 except OSError:
  sys.stderr.write('ARMONEY_PACKAGED_SOCKET=OTHER\n');raise
 finally:s.close()

def delete_victim(operation,binding,token,deadline):
 need(operation in ('remove_session','remove_user') and type(binding) is dict and set(binding)=={'iss','sub','sid'})
 need(binding['iss']=='https://fixture.local:8443/sso/realms/armoney')
 for field in ('sub','sid'):
  value=binding[field];need(type(value) is str and str(uuid.UUID(value))==value and uuid.UUID(value).int!=0)
 need(type(token) is str and 1<=len(token)<=32768 and all(33<=ord(c)<=126 for c in token))
 remaining=deadline-time.monotonic();need(remaining>0)
 path='/sso/admin/realms/armoney/'+('sessions/'+binding['sid'] if operation=='remove_session' else 'users/'+binding['sub'])
 connection=http.client.HTTPConnection('sso-service',8080,timeout=min(4,remaining))
 timer=threading.Timer(min(4,remaining),connection.close);timer.daemon=True;timer.start()
 try:
  need(time.monotonic()<deadline)
  connection.request('DELETE',path,headers={'Authorization':'Bearer '+token,'Connection':'close'})
  response=connection.getresponse();need(response.status==204 and time.monotonic()<deadline)
 finally:timer.cancel();connection.close()

def fixed_ready(deadline):
 remaining=deadline-time.monotonic()
 if remaining<=0:return False
 try:
  opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),C.NoRedirect())
  remaining=deadline-time.monotonic()
  if remaining<=0:return False
  with opener.open('http://sso-service:8080/sso/realms/armoney/armoney-status/rpc-ready',timeout=min(3,remaining)) as response:
   return response.status==200
 except urllib.error.HTTPError as error:
  error.close();return False
 except Exception:return False
try:
 raw=sys.stdin.buffer.read(16385);need(len(raw)<=16384)
 data=json.loads(raw);op=data['operation'];deadline=data['deadline'];need(time.monotonic()<deadline and deadline-time.monotonic()<=2100)
 C=load('packaged_core','test_production_provider_acceptance.py')
 actor=data.get('actor','victim');need(actor in ('victim','control'))
 target=C.configuration(C.read_private('/run/armoney-rpc/'+('packaged-victim.json' if actor=='victim' else 'acceptance.json')))
 wire=C.Wire(target);wire.deadline=deadline;wire.control_pacer=C.ControlPacer(deadline)
 def bounded():need(time.monotonic()<deadline)
 if op=='socket':
  result={'listening':closed_socket(deadline)}
 elif op=='stopped_socket':
  result=stopped_socket(data['closure_ip'],deadline)
 elif op=='ready':
  result={'ready':fixed_ready(deadline)}
 elif op in ('arm','observe','positive','health','peer_ready'):
  paths={'arm':'packaged-arm-session','observe':'packaged-observe-session','positive':'packaged-positive-control','health':'packaged-health','peer_ready':'state'}
  key=C.read_private('/run/armoney-rpc/control.key').decode('ascii').strip()
  request=urllib.request.Request('http://packaged-peer:9091/control/'+paths[op],data=None if op=='peer_ready' else b'',method='GET' if op=='peer_ready' else 'POST',headers={'X-ArMoney-Rpc-Control-Key':key})
  opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),C.NoRedirect())
  try:
   with opener.open(request,timeout=min(9,deadline-time.monotonic())) as response:
    body=response.read(16385);need(response.status==200 and len(body)<=16384);result=C.parse_json(body)
    if op=='peer_ready':need(type(result) is dict);result={'peer_ready':True}
  except urllib.error.HTTPError as error:
   if op=='peer_ready' and type(error.code) is int and 100<=error.code<=599:sys.stderr.write('ARMONEY_PACKAGED_PEER_HTTP='+str(error.code)+'\n')
   error.close();raise
 elif op=='enroll':
  witness=load('packaged_registration','replica-managed-witness.py');result=witness.enroll(C,wire,deadline)
 elif op=='controller_ready':
  need(wire.control('capabilities',{})=={'version':2,'production_provider_only':True,'operations':sorted(C.OPERATIONS)})
  result={'controller_ready':True}
 elif op=='login':
  form,nonce=C.fresh_code(wire);tokens=C.token_response(wire,form,nonce);C.proof(C.introspect(wire,tokens['access_token']),True)
  claims=C.inspect_jwt(tokens['access_token']);need(claims['iss']=='https://fixture.local:8443/sso/realms/armoney')
  need(all(type(claims.get(k)) is str and re.fullmatch('[A-Za-z0-9_-]{1,255}',claims[k]) for k in ('sub','sid')))
  result={key:claims[key] for key in ('iss','sub','sid')}
 elif op in ('policy','remove_session','remove_user'):
  if op!='policy':need(actor=='victim')
  P=load('packaged_provision','provision.py');config=P.configuration(C.read_private('/run/armoney-rpc/provision.json'));admin=P.Provisioner(P.Transport())
  token=admin.call('POST',P.BASE+'/realms/master/protocol/openid-connect/token',200,{'client_id':'admin-cli','grant_type':'password','username':config['admin_username'],'password':config['admin_password']},form=True)['access_token']
  if op=='policy':
   realm=admin.call('GET',P.REALM,200,token=token)
   result={name:realm.get(key,0) for name,key in (('idle_seconds','ssoSessionIdleTimeout'),('max_seconds','ssoSessionMaxLifespan'),('client_idle_seconds','clientSessionIdleTimeout'),('client_max_seconds','clientSessionMaxLifespan'))}
  else:
   binding=data['binding'];need(set(binding)=={'iss','sub','sid'} and binding['iss']==target['origin']+'/sso/realms/armoney')
   need(all(re.fullmatch('[A-Za-z0-9_-]{1,255}',binding[key]) for key in ('sub','sid')))
   user=P.REALM+'/users/'+binding['sub'];sessions=admin.call('GET',user+'/sessions',200,token=token)
   matched=[row for row in sessions if row.get('id')==binding['sid']]
   need(len(matched)==1 and matched[0].get('userId')==binding['sub'] and matched[0].get('username')==target['username'])
   if op=='remove_session':
    delete_victim(op,binding,token,deadline)
    need(all(row.get('id')!=binding['sid'] for row in admin.call('GET',user+'/sessions',200,token=token)))
   else:
    delete_victim(op,binding,token,deadline);admin.call('GET',user,404,token=token,document=False)
   result={'removed':True}
 else:raise ValueError('packaged_hook_rejected')
 bounded();sys.stdout.write(json.dumps(result,separators=(',',':')))
except Exception:raise SystemExit(1) from None
'''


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

    def call(self, arguments, timeout=60, payload=None, build_diagnostics=False, child_diagnostics=False,success_context=None,combine_output=False):
        if hasattr(self,'historical_started') and getattr(self,'phase',None)!='cleanup':
            remaining=self.historical_started+1200-time.monotonic();require(remaining>0)
            timeout=min(timeout,remaining)
        if success_context is not None:validated_success_receipts((b'',b''),success_context)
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
            for thread in threads:thread.join(timeout=2)
            failure=CommandFailure(code, timeout=True, output_overflow=overflow.is_set())
            failure.metadata['stderr_category']=command_stderr_category(buffers)
            status=peer_http_status(buffers)
            if status is not None:failure.metadata['packaged_peer_http_status']=status
            if getattr(self,'current_operation',None) is not None:failure.metadata['injection']=dict(self.current_operation)
            if child_diagnostics:failure.metadata['child_receipts']=sanitized_child_receipts(buffers)
            if success_context is not None:failure.metadata['validated_success_receipts']=validated_success_receipts(buffers,success_context)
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
            status=peer_http_status(buffers)
            if status is not None:failure.metadata['packaged_peer_http_status']=status
            if getattr(self,'current_operation',None) is not None:failure.metadata['injection']=dict(self.current_operation)
            if child_diagnostics:failure.metadata['child_receipts']=sanitized_child_receipts(buffers)
            if success_context is not None:failure.metadata['validated_success_receipts']=validated_success_receipts(buffers,success_context)
            if build_diagnostics:
                failure.metadata['build_failure_category']=classify_build_output(buffers)
                failure.metadata['build_failure_stage']=classify_build_stage(buffers)
            raise failure
        if combine_output:
            require(len(buffers[0])+len(buffers[1])<=131072)
            return bytes(buffers[0])+b'\n'+bytes(buffers[1])
        return bytes(buffers[0])

    def duplex(self, arguments, exchanges, timeout):
        """Fixed-state private tools channel: context remains in child memory only."""
        allowed={'HISTORICAL_READY','MANAGED_READY','BASELINE_COMPLETE','DELIVERY_CLOSED',
                 'PURPOSE_READS_READY','PRIMARY_RESTORED','CUTOVER_COMPLETE',
                 'MIGRATION_DELIVERY_READY','PRIMARY_STOPPED','COMPLETE'}
        historical='historical' in self.data
        if 'packaged_victim' in self.data:allowed.update(('VICTIM_ENROLLED','VICTIM_ACK'))
        if historical:allowed.update(('HISTORICAL_AUTH_RESTART','HISTORICAL_AUTH_READY','HISTORICAL_CASES_PASSED','HISTORICAL_ACK'))
        require(type(timeout) in (int,float) and 0<timeout<=(1200 if historical else 900))
        require(all(expected in allowed and answer in allowed for expected,_,answer in exchanges))
        verify_source(self.data)
        if self.manual is not None:
            admitted=manual_guard(self.source_identity)
            require(admitted['acceptance_project']==self.project and admitted['inner_daemon_id']==self.manual['inner_daemon_id'])
        deadline=time.monotonic()+timeout
        if historical:deadline=min(deadline,self.historical_started+1200)
        completed=False
        tools_id=self.cid('tools')
        process=subprocess.Popen(arguments,cwd=ROOT,env=self.environment,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        messages=queue.Queue(maxsize=16)
        invalid=threading.Event()
        stdout_closed=threading.Event()
        failures=[];invalid_reason=['PROTOCOL_REJECTED'];original_failure=None
        def receive():
            try:
                while True:
                    raw=process.stdout.readline(65)
                    if not raw: return
                    if len(raw)>64 or not raw.endswith(b'\n'):
                        invalid.set();process.kill();return
                    diagnostic=parse_duplex_failure(raw)
                    if diagnostic is not None:
                        if failures:invalid.set();process.kill();return
                        failures.append(diagnostic);continue
                    smtp=parse_smtp_failure(raw)
                    if smtp is not None:
                        if len(failures)!=1 or failures[0].get('child_assertion')!='NOTICE_SINK_HEALTHY' or 'smtp_phase' in failures[0]:
                            invalid.set();process.kill();return
                        failures[0].update(smtp);continue
                    try: signal=raw[:-1].decode('ascii')
                    except UnicodeError: invalid.set();process.kill();return
                    if signal not in allowed:
                        invalid.set();process.kill();return
                    try: messages.put_nowait(signal)
                    except queue.Full: invalid.set();process.kill();return
            except Exception:
                invalid_reason[0]='STREAM_FAILURE'
                invalid.set()
                if process.poll() is None:process.kill()
            finally:
                stdout_closed.set()
                try:process.stdout.close()
                except Exception:invalid_reason[0]='STREAM_FAILURE';invalid.set()
        def discard():
            total=0
            try:
                while True:
                    raw=process.stderr.read(8192)
                    if not raw:return
                    total+=len(raw)
                    if total>131072:invalid_reason[0]='STDERR_OVERFLOW';invalid.set();process.kill();return
            except Exception:
                invalid_reason[0]='STREAM_FAILURE'
                invalid.set()
                if process.poll() is None:process.kill()
            finally:
                try:process.stderr.close()
                except Exception:invalid_reason[0]='STREAM_FAILURE';invalid.set()
        threads=[threading.Thread(target=receive,daemon=True),threading.Thread(target=discard,daemon=True)]
        for thread in threads:thread.start()
        def failed(reason,timeout=False):
            code=process.poll()
            if code is None and (stdout_closed.is_set() or failures):
                try:code=process.wait(timeout=min(.5,max(.001,deadline-time.monotonic())))
                except subprocess.TimeoutExpired:pass
            if code is not None and failures:stdout_closed.wait(timeout=min(.1,max(0,deadline-time.monotonic())))
            error=CommandFailure(code,timeout=timeout or time.monotonic()>=deadline,output_overflow=reason=='STDERR_OVERFLOW',incomplete_stream=reason=='STREAM_FAILURE')
            error.metadata['child_exit_reason']=reason
            if failures:error.metadata.update(failures[0])
            return error
        def next_message():
            while True:
                if failures:raise failed('REPORTED_FAILURE')
                if invalid.is_set():raise failed(invalid_reason[0])
                remaining=deadline-time.monotonic()
                if remaining<=0:raise failed('DEADLINE',True)
                try:return messages.get(timeout=min(.05,remaining))
                except queue.Empty:
                    if failures or invalid.is_set():continue
                    if stdout_closed.is_set():raise failed('EOF_BEFORE_COMPLETION')
        try:
            for expected,mutation,answer in exchanges:
                require(next_message()==expected and not invalid.is_set())
                verify_source(self.data)
                if self.manual is not None:manual_guard(self.source_identity)
                require(time.monotonic()<deadline)
                mutation(deadline)
                require(time.monotonic()<deadline)
                try:process.stdin.write((answer+'\n').encode('ascii'));process.stdin.flush()
                except (OSError,ValueError):raise failed('STREAM_FAILURE') from None
            require(next_message()=='COMPLETE' and not invalid.is_set())
            try:process.stdin.close()
            except (OSError,ValueError):raise failed('STREAM_FAILURE') from None
            if process.wait(timeout=max(0.001,deadline-time.monotonic()))!=0:raise failed('NONZERO_EXIT')
            for thread in threads:thread.join(timeout=min(2,max(0.001,deadline-time.monotonic())))
            if failures:raise failed('REPORTED_FAILURE')
            if invalid.is_set():raise failed(invalid_reason[0])
            require(time.monotonic()<deadline and messages.empty() and not invalid.is_set() and not any(thread.is_alive() for thread in threads))
            completed=True
        except BaseException as error:
            original_failure=error
            if hasattr(self,'historical_started'):
                # Clock capture is local only; never delay prompt child termination.
                self.historical_failure_clock=self.historical_failure_clock_facts()
            raise
        finally:
            # Each cleanup step is independent: broken stdin must never skip
            # receiver joins or destruction of the admitted private tools context.
            cleanup_failed=False;forced=False;tools_failed=False
            try:
                if process.poll() is None:process.kill();forced=True;process.wait(timeout=10)
            except Exception:cleanup_failed=True
            try:
                if not process.stdin.closed:process.stdin.close()
            except Exception:cleanup_failed=True
            for thread in threads:
                try:thread.join(timeout=2)
                except Exception:cleanup_failed=True
            if not completed or cleanup_failed:
                if hasattr(self,'historical_started'):
                    try:self.capture_historical_failure('before_runtime_teardown')
                    except Exception:
                        self.historical_failure_facts=dict(getattr(self,'historical_failure_clock',{}),
                            failure_snapshot_timing='before_runtime_teardown',
                            dependency_states={name:{'state':'unavailable'} for name in SSO_DEPENDENCIES})
                try:self.stop_duplex_tools(tools_id)
                except Exception:tools_failed=True
            if isinstance(original_failure,CommandFailure):
                if failures:original_failure.metadata.update(closed_duplex_failure(failures[0]))
                if original_failure.metadata.get('exit_code') is None:original_failure.metadata['exit_code']=process.poll()
                if forced:original_failure.metadata['child_forced_termination']=True
                if cleanup_failed:original_failure.metadata['duplex_cleanup_failed']=True
                if tools_failed:original_failure.metadata['tools_cleanup_failed']=True
            elif original_failure is None and (cleanup_failed or tools_failed):
                error=CommandFailure(process.poll(),incomplete_stream=True)
                error.metadata.update(child_exit_reason='STREAM_FAILURE',duplex_cleanup_failed=cleanup_failed,tools_cleanup_failed=tools_failed)
                raise error
        require(not invalid.is_set() and not any(thread.is_alive() for thread in threads))

    def stop_duplex_tools(self, expected):
        # Re-admit exact project ownership before destroying private process memory.
        identifier=self.cid('tools')
        require(identifier==expected)
        self.call(['docker','stop','--time','5',identifier],timeout=15)

    def cid(self, service, *, deadline=None):
        def admitted_call(arguments):
            if deadline is None:return self.call(arguments)
            remaining=deadline-time.monotonic();require(remaining>0)
            return self.call(arguments,timeout=min(3,remaining))
        value = admitted_call(self.compose + ['ps', '-aq', service]).decode('ascii').strip()
        require(re.fullmatch(r'[0-9a-f]{12,64}', value) is not None)
        # Check ownership again before exec/copy rather than accepting an arbitrary container ID.
        owner = admitted_call(['docker', 'inspect', '--format', '{{index .Config.Labels "com.docker.compose.project"}}', value]).decode('ascii').strip()
        require(owner == self.project)
        return value

    def injection_operation(self,service,operation,item='configuration'):
        require(service in (*SERVICES,*PACKAGED_SERVICES,'NONE') and operation in INJECT_OPERATIONS and item in INJECT_ITEMS)
        self.current_operation={'service':service,'operation':operation,'item':item}

    def runtime_operation(self,service,operation):
        require(service in DIAGNOSTIC_SERVICES and operation in RUNTIME_OPERATIONS)
        self.current_operation={'service':service,'operation':operation}

    def runtime_failure_state(self,error):
        """Read only four daemon fields; never inspect logs, env or health output."""
        metadata=error.metadata if isinstance(error,CommandFailure) else {}
        detail=metadata.get('injection',self.current_operation)
        if type(detail) is not dict or detail.get('service') not in DIAGNOSTIC_SERVICES:return {}
        try:
            service=detail['service']
            identity=self.call(self.compose+['ps','-aq',service],timeout=3).decode('ascii').strip()
            if not identity:return {'container_state':'missing'}
            require(re.fullmatch('[a-f0-9]{12,64}',identity))
            owner=self.call(['docker','inspect','--format','{{index .Config.Labels "com.docker.compose.project"}}',identity],timeout=3).decode('ascii').strip()
            require(owner==self.project)
            template='{"state":{{json .State.Status}},"exit":{{.State.ExitCode}},"oom":{{.State.OOMKilled}},"health":{{if .State.Health}}{{json .State.Health.Status}}{{else}}"none"{{end}}}'
            raw=self.call(['docker','inspect','--format',template,identity],timeout=3)
            require(len(raw)<=512);state=json.loads(raw)
            out={'container_state':state.get('state') if state.get('state') in CONTAINER_STATES else 'unknown',
                'container_health':state.get('health') if state.get('health') in CONTAINER_HEALTH else 'unknown'}
            if type(state.get('exit')) is int and -65536<=state['exit']<=65535:out['container_exit_code']=state['exit']
            if type(state.get('oom')) is bool:out['container_oom_killed']=state['oom']
            return out
        except Exception:return {'container_state':'unavailable'}

    def historical_failure_clock_facts(self):
        facts={'historical_phase_clock_status':'unavailable'}
        try:
            now=time.monotonic();started=self.historical_started
            require(type(started) in (int,float) and math.isfinite(started) and math.isfinite(now) and now>=started)
            end=started+1200
            facts.update(historical_phase_clock_status='known',
                historical_phase_elapsed_seconds=min(1500,max(0,int(now-started))),
                historical_phase_remaining_seconds=min(1500,max(0,int(end-now))),historical_phase_expired=now>=end)
        except Exception:pass
        return facts

    def capture_historical_failure(self,timing):
        if getattr(self,'historical_failure_facts',None) is not None:return self.historical_failure_facts
        clock=getattr(self,'historical_failure_clock',None)
        facts=dict(clock if clock is not None else self.historical_failure_clock_facts(),failure_snapshot_timing=timing)
        try:facts.update(self.runtime_failure_dependencies())
        except Exception:facts['dependency_states']={name:{'state':'unavailable'} for name in SSO_DEPENDENCIES}
        self.historical_failure_facts=facts
        return facts

    def runtime_failure_dependencies(self):
        """Failure-only fixed dependency snapshot and marker-only provider tail.

        Raw log data remains in bounded transient memory and is never returned.
        A JDBC marker is presence evidence, not a diagnosis of a DB cause.
        """
        out={};end=time.monotonic()+15
        def budget():
            remaining=end-time.monotonic();require(remaining>0);return min(3,remaining)
        try:
            identities=self.call(self.compose+['ps','-aq',*SSO_DEPENDENCIES],timeout=budget()).decode('ascii').split()
            require(len(identities)<=len(SSO_DEPENDENCIES) and all(re.fullmatch('[a-f0-9]{12,64}',identity) for identity in identities))
            states={name:{'state':'missing'} for name in SSO_DEPENDENCIES}
            if identities:
                template='{"project":{{json (index .Config.Labels "com.docker.compose.project")}},"service":{{json (index .Config.Labels "com.docker.compose.service")}},"state":{{json .State.Status}},"exit_code":{{.State.ExitCode}},"oom_killed":{{.State.OOMKilled}},"health":{{if .State.Health}}{{json .State.Health.Status}}{{else}}"none"{{end}}}'
                raw=self.call(['docker','inspect','--format',template,*identities],timeout=budget())
                require(len(raw)<=8192);seen=set()
                for line in raw.splitlines():
                    state=json.loads(line);service=state.get('service')
                    require(state.get('project')==self.project and service in SSO_DEPENDENCIES and service not in seen)
                    seen.add(service);states.update(closed_dependency_states({service:state}))
            out['dependency_states']=states
        except Exception:out['dependency_states']={name:{'state':'unavailable'} for name in SSO_DEPENDENCIES}
        if hasattr(self,'historical_started'):
            # Prioritize these Historical presence facts inside the same end/budget.
            for service in ('acceptance-edge','production-controller'):
                status,_,_=TARGETED_LOG_FIELDS[service]
                try:
                    require(end-time.monotonic()>0)
                    identity=self.cid(service,deadline=end)
                    raw=self.call(['docker','logs','--tail','40',identity],timeout=budget(),combine_output=True)
                    out.update(historical_failure_markers(service,raw))
                except Exception:out[status]='unavailable'
        try:
            # cid rechecks exact Compose project ownership before reading this tail.
            identity=self.cid('sso-service',deadline=end)
            raw=self.call(['docker','logs','--tail','80',identity],timeout=budget(),combine_output=True)
            out.update(provider_failure_markers(raw))
        except Exception:out['provider_log_status']='unavailable'
        return out

    def inject_bytes(self, service, entries, item='configuration'):
        require(type(service) is str and service in (*SERVICES,*PACKAGED_SERVICES) and type(entries) is dict and len(entries)<=16)
        self.injection_operation(service,'payload_validate',item)
        if service=='sso-service':
            payload=keycloak_payload(entries)
            self.injection_operation(service,'target_admission',item)
            identifier=self.cid(service)
            if getattr(self,'phase',None)=='runtime':self.baseline_sso_identity=identifier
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
            'replica-managed-witness.py':'runtime_cases',
            'test_production_provider_prefinal_migration.py':'migration_prefinal','test_production_provider_complete_migration.py':'migration_complete',
    'migration-witness.py':'migration_witness','login-notice-witness.py':'login_notice_witness','provider-email-witness.py':'provider_email_witness',
    'historical-runtime-cases.py':'historical_runtime','historical-login-notice-witness.py':'historical_witness','active-smtp-sink.py':'historical_smtp'}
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
            if 'historical' in self.data and service in ('auth-service','rpc-probe'):continue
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
        if 'historical' in self.data:
            overrides['tools']={'command':['import time; time.sleep(1200)']}
            require(type(self.historical_epoch) is int and re.fullmatch('[0-9]{13}',str(self.historical_epoch)))
            overrides['production-controller']['environment']={'AUTH_PRODUCTION_ACCEPTANCE_HISTORICAL_PHASE_STARTED_EPOCH_MS':str(self.historical_epoch)}
        path = self.directory / 'runtime-entrypoints.json'
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'w') as stream:
            json.dump({'services': overrides}, stream, separators=(',', ':'))
        self.compose.extend(['--file', str(path)])

    def tools(self, *arguments, timeout=60):
        return self.call(['docker', 'exec', self.cid('tools'), 'python', '-B', *arguments], timeout)

    def ready(self, url, deadline=None):
        # Only fixed local read-only readiness requests can retry. No mutation is retried.
        require(url in ('http://sso-service:8080/sso/realms/master', 'http://auth-backend:8080/health/ready', 'http://auth-secondary:8080/health/ready',
                        'http://user-service:8080/health/ready', 'http://sms-sandbox:8080/health/ready', 'http://sso-service:8080/sso/realms/armoney/armoney-status/rpc-ready'))
        code = 'import urllib.request,time\nu=urllib.request.build_opener(urllib.request.ProxyHandler({}))\nfor i in range(90):\n try:\n  r=u.open(' + repr(url) + ',timeout=2); ok=r.status==200; r.close()\n  if ok: raise SystemExit(0)\n except Exception: pass\n time.sleep(1)\nraise SystemExit(1)'
        service=url.split('/')[2].split(':')[0]
        if service=='sso-service' and self.phase=='provision':service='sso-prepare'
        self.runtime_operation(service,'readiness_http')
        self.tools('-c', code, timeout=280 if deadline is None else min(280,max(0.001,deadline-time.monotonic())))
        self.current_operation=None

    def restoration_ready(self, deadline):
        require(time.monotonic()<deadline)
        tools=self.cid('tools',deadline=deadline)
        remaining=lambda:max(0.001,deadline-time.monotonic())
        running=self.call(['docker','inspect','--format','{{.State.Running}}',tools],timeout=min(3,remaining())).strip()
        require(running in (b'true',b'false'))
        if running==b'true':
            return self.ready('http://auth-backend:8080/health/ready',deadline)
        peer=self.cid('auth-service',deadline=deadline)
        row=json.loads(self.call(['docker','inspect',peer],timeout=min(3,remaining())))
        require(type(row) is list and len(row)==1)
        row=row[0]
        require(row.get('Id')==peer and row.get('Image')==self.data['images']['DRIVER'])
        require(row.get('Config',{}).get('Labels',{}).get('com.docker.compose.project')==self.project)
        require(row.get('Config',{}).get('Labels',{}).get('com.docker.compose.service')=='auth-service')
        require(row.get('State',{}).get('Running') is True)
        require(time.monotonic()<deadline)
        self.call(['docker','exec','--user','1000:1000',peer,'java','-cp','/opt/rpc-driver/lib/*',
            'com.arman.bank.sso.acceptance.PrimaryAuthReadinessProbe',str(max(1,min(120000,int(remaining()*1000))))],timeout=remaining())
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
        overrides={service:{'env_file':[str(self.directory/self.data['environments'][role])]} for service,role in selections.items()}
        if name=='migration_delivery' and 'packaged_victim' in self.data:
            overrides['production-controller']['environment']={
                'AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_ENABLED':None,
                'AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_TARGETS':None}
        with os.fdopen(descriptor,'w') as stream:
            json.dump({'services':overrides},stream,separators=(',',':'))
        self.compose.extend(['--file',str(path)])
        self.call(self.compose+['--profile','controller','up','--no-build','--no-deps','-d',*services],timeout=min(90,max(1,deadline-time.monotonic())))
        for service in services:
            self.inject(service,self.data['inject'][service]);self.release(service)
        for service in services:
            if service in ('auth-backend','auth-secondary'):
                if name=='decision_primary':self.restoration_ready(deadline)
                else:self.ready('http://'+service+':8080/health/ready',deadline)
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
        selected=['sso-prepare','sms-sandbox',*HISTORICAL_SERVICES] if 'historical' in self.data else []
        self.call(self.compose + profiles + ['create', '--no-build',*selected], timeout=120)
        self.phase = 'inject'
        # Start waiting shells first so every private tmpfs mount exists before injection.
        if 'historical' in self.data:self.tools_deadline=self.historical_started+1200
        else:self.tools_deadline=time.monotonic()+900
        self.injection_operation('NONE','start_waiting_services')
        waiting=['sso-prepare','tools','user-service','auth-backend','auth-secondary','sms-sandbox','auth-service','app-gateway','production-controller','acceptance-edge','rpc-probe']
        if 'historical' in self.data:waiting=[service for service in waiting if service not in ('auth-service','rpc-probe')]
        self.call(self.compose + profiles + ['up', '--no-build', '-d',*waiting], timeout=180)
        self.current_operation=None
        for service, entries in self.data['inject'].items():
            if service != 'sso-service':
                self.inject(service, entries)
        fixture = ROOT / 'sso-service/provider/acceptance-fixture'
        self.source(ROOT / 'scripts/provision-production-provider-fixture.py', 'provision.py')
        self.source(fixture / 'test_production_provider_acceptance.py', 'test_production_provider_acceptance.py')
        self.source(fixture / 'test_production_provider_concurrency.py', 'test_production_provider_concurrency.py')
        self.source(ROOT / 'sso-service/provider/rpc-acceptance/runtime-cases.py', 'runtime-cases.py')
        if 'packaged_victim' in self.data:self.source(ROOT/'scripts/replica-managed-witness.py','replica-managed-witness.py')
        for module in ('test_production_provider_prefinal_migration.py','test_production_provider_complete_migration.py'):
            self.source(fixture/module,module)
        self.source(ROOT/'sso-service/provider/rpc-acceptance/migration-witness.py','migration-witness.py')
        self.source(ROOT/'sso-service/provider/rpc-acceptance/login-notice-witness.py','login-notice-witness.py')
        self.source(ROOT/'sso-service/provider/rpc-acceptance/provider-email-witness.py','provider-email-witness.py')
        if 'historical' in self.data:
            for module in ('historical-runtime-cases.py','historical-login-notice-witness.py','active-smtp-sink.py'):
                self.source(ROOT/'sso-service/provider/rpc-acceptance'/module,module)
        for service in ('user-service', 'auth-backend'):
            self.release(service)
        if 'historical' in self.data:self.release('auth-secondary')
        self.ready('http://sms-sandbox:8080/health/ready')
        self.phase = 'provision'
        self.ready('http://sso-service:8080/sso/realms/master')
        self.tools('-c', "import socket; s=socket.socket(); s.settimeout(2); result=s.connect_ex(('sso-service',9090)); s.close(); raise SystemExit(0 if result != 0 else 1)")
        self.cases.append('disabled_runtime_has_no_rpc_listener')
        self.tools('/run/armoney-rpc/provision.py', '--input', '/run/armoney-rpc/provision.json', '--result', '/tmp/provision-result.json', timeout=120)
        if 'historical' in self.data:
            self.tools('/run/armoney-rpc/historical-runtime-cases.py','--prepare','--started',str(self.historical_started),
                '--deadline',str(self.tools_deadline),timeout=min(120,self.tools_deadline-time.monotonic()))
        self.call(self.compose + ['stop', '--timeout', '20', 'sso-prepare'])
        self.call(self.compose + ['rm', '-f', 'sso-prepare'])
        verify_source(self.data)
        self.phase = 'runtime'
        self.runtime_operation('sso-service','runtime_up')
        self.call(self.compose + profiles + ['up', '--no-build', '-d', 'sso-service'], timeout=90)
        self.inject('sso-service', self.data['inject']['sso-service'])
        self.peer_deadline=min(self.tools_deadline,time.monotonic()+900)
        for service in ('auth-service', 'sso-service', 'app-gateway', 'acceptance-edge'):
            if 'historical' in self.data and service=='auth-service':continue
            self.release(service)
        self.ready('http://auth-backend:8080/health/ready')
        self.ready('http://user-service:8080/health/ready')
        self.ready('http://sso-service:8080/sso/realms/armoney/armoney-status/rpc-ready')
        self.cases.append('fresh_realm_runtime_listener_ready')
        if 'packaged_victim' in self.data:self.native_controller_deadline=min(self.peer_deadline,time.monotonic()+600)
        self.release('production-controller')
        if 'historical' in self.data:
            self.ready('http://auth-secondary:8080/health/ready')
            return self.execute_historical()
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
        if 'packaged_victim' in self.data:
            def victim_enrolled(deadline):
                require(not getattr(self,'victim_enrolled',False) and time.monotonic()<self.native_controller_deadline)
                self.victim_enrolled=True
            exchanges.insert(1,('VICTIM_ENROLLED',victim_enrolled,'VICTIM_ACK'))
        duplex_failure=None
        try:
            self.duplex(['docker','exec','-i',self.cid('tools'),'python','-B','/run/armoney-rpc/runtime-cases.py',
                '--input','/run/armoney-rpc/acceptance.json','--control-key','/run/armoney-rpc/control.key','--phased','--deadline',str(self.peer_deadline)]+(['--victim-deadline',str(self.native_controller_deadline)] if 'packaged_victim' in self.data else []),exchanges,timeout=min(900,self.peer_deadline-time.monotonic()))
        except BaseException as error:
            duplex_failure=error;raise
        finally:
            # Restoration is required even if the witness fails after stopping PRIMARY.
            try:self.restart_phase('decision_primary',('auth-backend',),time.monotonic()+120)
            except Exception:
                if duplex_failure is None:raise
                if isinstance(duplex_failure,CommandFailure):duplex_failure.metadata['primary_restore_failed']=True
        self.cases.extend(RUNTIME_CASES)
        return {'phase': 'sso_rpc_acceptance', 'status': 'scoped_passed', 'execution_kind': self.execution_kind, 'github_ci_green': False, 'source_revision': self.data['source_revision'],
                'source_archive_sha256': self.data['source_archive_sha256'], 'cases': self.cases, 'pending': list(PENDING), 'whole_issue_complete': False}

    def execute_historical(self):
        require(time.monotonic()<self.tools_deadline<=self.historical_started+1200)
        self.phase='historical_login_notice'
        def restart(deadline):
            verify_source(self.data)
            for command in (['stop','--timeout','15','auth-backend'],['rm','-f','auth-backend'],['up','--no-build','-d','auth-backend']):
                require(time.monotonic()<deadline)
                self.call(self.compose+command,timeout=min(45,deadline-time.monotonic()))
            self.inject('auth-backend',self.data['inject']['auth-backend']);self.release('auth-backend')
            self.ready('http://auth-backend:8080/health/ready',deadline)
        exchanges=[('HISTORICAL_AUTH_RESTART',restart,'HISTORICAL_AUTH_READY'),
            ('HISTORICAL_CASES_PASSED',lambda deadline:require(time.monotonic()<deadline),'HISTORICAL_ACK')]
        self.duplex(['docker','exec','-i',self.cid('tools'),'python','-B','/run/armoney-rpc/historical-runtime-cases.py',
            '--started',str(self.historical_started),'--deadline',str(self.tools_deadline)],exchanges,
            timeout=self.tools_deadline-time.monotonic())
        spec=importlib.util.spec_from_file_location('frozen_historical_cases',ROOT/'sso-service/provider/rpc-acceptance/historical-login-notice-witness.py')
        witness=importlib.util.module_from_spec(spec);spec.loader.exec_module(witness)
        return {'phase':'historical_login_notice','status':'scoped_passed','execution_kind':self.execution_kind,
            'github_ci_green':False,'whole_issue_complete':False,'source_revision':self.data['source_revision'],
            'source_archive_sha256':self.data['source_archive_sha256'],'image_ids':{role:self.data['images'][role] for role in ('SSO','AUTH','USER','GATEWAY','SMS','DRIVER','CONTROLLER')},
            'cases':{case:'PASS_SCOPED' for case in witness.REQUIRED+witness.OPTIONAL}}

    def execute_packaged(self):
        require(set(RUNTIME_CASES)<=set(self.cases) and 'packaged_victim' in self.data and 'packaged_tls_modes' in self.data)
        verify_source(self.data)
        spec=importlib.util.spec_from_file_location('packaged_assertions',ROOT/'sso-service/provider/rpc-acceptance/packaged-lifecycle.py')
        assertions=importlib.util.module_from_spec(spec);spec.loader.exec_module(assertions)
        phases=(('setup',900,None),('lifecycle',900,assertions.run_lifecycle),
            ('natural_expiry',2100,assertions.run_natural_expiry),('removal',120,assertions.run_session_removal))
        for name,seconds,operation in phases:
            self.phase='packaged_'+name
            adapter=PackagedAdapter(self,seconds)
            original_failure=None
            try:
                adapter.setup()
                if name=='setup':
                    adapter.start(assertions.Mode.BOTH,adapter.budget(120))
                    require(getattr(self,'victim_enrolled',False))
                    cases=('genuine_packaged_victim_registration',)
                else:
                    if name!='lifecycle':adapter.start(assertions.Mode.BOTH,adapter.budget(120))
                    cases=operation(adapter)
                require(type(cases) is tuple and cases and all(type(case) is str for case in cases))
            except BaseException as error:
                original_failure=error
                trace=packaged_trace(error)
                try:error.packaged_failure_facts=closed_packaged_failure(adapter.failure_facts())
                except Exception:error.packaged_failure_facts={'packaged_substep':getattr(adapter,'substep','DATABASES'),'packaged_snapshot_timing':'before_adapter_close','packaged_states':{role:{'state':'unavailable'} for role in PACKAGED_SERVICES}}
                error.packaged_failure_facts['packaged_failure_trace']=trace
                raise
            finally:
                try:adapter.close()
                except Exception as close_error:
                    if original_failure is not None:
                        original_failure.packaged_failure_facts.update(packaged_close_failed=True,packaged_close_substep=getattr(adapter,'substep','CLOSED_STOP'))
                    else:
                        close_trace=packaged_trace(close_error)
                        close_error.packaged_failure_facts=adapter.safe_failure_facts('during_adapter_close_failure')
                        close_error.packaged_failure_facts['packaged_failure_trace']=close_trace
                        raise
            phase='sso_packaged_'+name
            try:
                require(cases==PACKAGED_CASES[phase])
                adapter.substep='FINAL_IMAGE'
                image_ids={role:self.call(['docker','image','inspect','--format','{{.Id}}',self.data['images'][role]]).decode('ascii').strip() for role in self.data['built_sources']}
                require(all(image_ids[role]==self.data['images'][role] for role in image_ids))
                adapter.substep='RECEIPT_BUDGET';adapter.budget(.001)
                adapter.substep='TERMINAL_SEAL';adapter.seal_terminal()
            except Exception as error:
                trace=packaged_trace(error);error.packaged_failure_facts=adapter.safe_failure_facts('after_adapter_close_failure');error.packaged_failure_facts['packaged_failure_trace']=trace;raise
            yield {'phase':phase,'status':'scoped_passed','execution_kind':self.execution_kind,'github_ci_green':False,
                'source_revision':self.data['source_revision'],'source_archive_sha256':self.data['source_archive_sha256'],
                'cases':list(cases),'image_ids':image_ids,'phase_cleanup_complete':True,'whole_issue_complete':False}

    def cleanup(self):
        if hasattr(self,'historical_started'):self.phase='cleanup'
        if self.created:
            self.call(self.compose + ['--profile', 'prepare', '--profile', 'runtime', '--profile', 'probe', '--profile', 'controller', '--profile','packaged','down', '--volumes', '--remove-orphans', '--timeout', '20'], timeout=90)
        remaining = self.call(['docker', 'ps', '-aq', '--filter', 'label=com.docker.compose.project=' + self.project]).decode('ascii').split()
        for container in remaining:
            require(re.fullmatch(r'[0-9a-f]{12,64}', container) is not None)
            owner = self.call(['docker', 'inspect', '--format', '{{index .Config.Labels "com.docker.compose.project"}}', container]).decode('ascii').strip()
            require(owner == self.project)
            self.call(['docker', 'rm', '-f', container])
        require(not self.call(['docker', 'ps', '-aq', '--filter', 'label=com.docker.compose.project=' + self.project]).strip())


class PackagedAdapter:
    """Actual same-project hooks. Private bindings never enter case receipts.

    Each adapter owns a NEW technical tools/peer phase. The baseline tools and
    peer budgets remain unchanged; every operation also obeys this original
    phase deadline, including setup. Only bounded cleanup may outlive it.
    """
    def __init__(self,runner,seconds):
        require(seconds in (120,900,2100) and set(RUNTIME_CASES)<=set(runner.cases))
        require('packaged_tls_modes' in runner.data)
        self.runner=runner;self.deadline=time.monotonic()+seconds;self.binding=None
        self.control_key=(runner.directory/runner.data['inject']['tools']['control.key']).read_text().strip()
        self.mode=None;self.stopped_id=None

    def budget(self,timeout):
        require(type(timeout) in (int,float) and timeout>0)
        value=min(timeout,self.deadline-time.monotonic());require(value>0);return value

    def mutate(self,args,timeout):
        verify_source(self.runner.data)
        return self.runner.call(self.runner.compose+args,timeout=timeout)

    def remote(self,operation,timeout,binding=None,cleanup=False,actor='victim',closure_ip=None,closure_deadline=None):
        deadline=time.monotonic()+min(30,timeout) if cleanup else min(self.deadline,time.monotonic()+self.budget(timeout))
        if closure_deadline is not None:
            require(operation=='stopped_socket');deadline=min(deadline,closure_deadline)
        require(actor in ('victim','control'));data={'operation':operation,'deadline':deadline,'actor':actor}
        if binding is not None:data['binding']=binding
        if closure_ip is not None:
            require(operation=='stopped_socket');data['closure_ip']=closure_ip
        raw=self.runner.call(['docker','exec','-i',(self.runner.cid('packaged-tools',deadline=deadline) if operation=='stopped_socket' else self.runner.cid('packaged-tools')),'python','-B','-c',PACKAGED_REMOTE],
            timeout=max(.001,deadline-time.monotonic()),payload=json.dumps(data,separators=(',',':')).encode('ascii'))
        require(len(raw)<=16384)
        return json.loads(raw)

    def safe_failure_facts(self,timing):
        try:return self.failure_facts(timing)
        except Exception:return {'packaged_substep':getattr(self,'substep','DATABASES'),'packaged_snapshot_timing':timing,'packaged_states':{role:{'state':'unavailable'} for role in PACKAGED_SERVICES}}

    def failure_facts(self,timing='before_adapter_close'):
        facts={'packaged_substep':getattr(self,'substep','DATABASES'),'packaged_snapshot_timing':timing}
        states={role:{'state':'unavailable'} for role in PACKAGED_SERVICES}
        end=min(getattr(self,'close_deadline',self.deadline),time.monotonic()+15)
        for role in PACKAGED_SERVICES:
            try:
                require(time.monotonic()<end)
                identifier=self.runner.cid(role,deadline=end)
                remaining=end-time.monotonic();require(remaining>0)
                raw=self.runner.call(['docker','inspect','--format','{{json .State}}',identifier],timeout=min(3,remaining))
                require(len(raw)<=32768);state=json.loads(raw)
                states.update(closed_dependency_states({role:{'state':state.get('Status'),'exit_code':state.get('ExitCode'),'oom_killed':state.get('OOMKilled')}},PACKAGED_SERVICES))
            except Exception:pass
        facts['packaged_states']=states
        if hasattr(self,'tls_mode'):facts['packaged_tls_mode']=self.tls_mode
        if getattr(self,'tls_exit_code',None) is not None:facts['packaged_tls_exit_code']=self.tls_exit_code
        if getattr(self,'tls_failure',None) is not None:facts['packaged_tls_failure']=self.tls_failure
        if hasattr(self,'peer_deadline_exhausted'):facts['peer_deadline_exhausted']=self.peer_deadline_exhausted
        if getattr(self,'peer_last_attempt',None):facts['peer_last_attempt']=dict(self.peer_last_attempt)
        if getattr(self,'socket_result',None) in ('REFUSED','CONNECTED','TIMEOUT','HOST_UNREACHABLE','NETWORK_UNREACHABLE','WOULD_BLOCK','OTHER'):facts['packaged_socket_result']=self.socket_result
        if getattr(self,'closure_proof',None)=='process_and_endpoint_removed':facts['packaged_closure_proof']='process_and_endpoint_removed'
        return closed_packaged_failure(facts)

    def setup(self):
        self.substep='DATABASES'
        for database in ('auth-db','user-db','sso-db'):
            state=json.loads(self.runner.call(['docker','inspect','--format','{{json .State}}',self.runner.cid(database)]))
            require(state.get('Running') is True and state.get('Health',{}).get('Status')=='healthy')
        self.substep='BASELINE_STOP'
        self.mutate(['stop','--timeout','5','tools','auth-service'],self.budget(15))
        self.substep='BASELINE_REMOVE'
        self.mutate(['rm','-f','tools','auth-service'],self.budget(15))
        self.substep='TOOLS_START'
        self.mutate(['--profile','packaged','up','--no-build','--no-deps','-d','packaged-tools'],self.budget(30))
        self.substep='TOOLS_FILES'
        sources={'provision.py':ROOT/'scripts/provision-production-provider-fixture.py',
            'test_production_provider_acceptance.py':ROOT/'sso-service/provider/acceptance-fixture/test_production_provider_acceptance.py',
            'replica-managed-witness.py':ROOT/'scripts/replica-managed-witness.py'}
        entries={name:path.read_bytes() for name,path in sources.items()}
        for name in ('acceptance.json','packaged-victim.json','provision.json','ca.crt','control.key'):
            entries[name]=(self.runner.directory/self.runner.data['inject']['tools'][name]).read_bytes()
        self.substep='TOOLS_INJECT'
        self.runner.inject_bytes('packaged-tools',entries)
        self.restart_peer(self.budget(30))

    def restart_peer(self,timeout):
        self.peer_deadline_exhausted=False;self.peer_last_attempt={}
        end=time.monotonic()+self.budget(timeout)
        self.substep='PEER_STOP'
        self.mutate(['--profile','packaged','stop','--timeout','5','packaged-peer'],min(10,end-time.monotonic()))
        self.substep='PEER_REMOVE'
        self.mutate(['--profile','packaged','rm','-f','packaged-peer'],min(10,end-time.monotonic()))
        self.substep='PEER_START'
        self.mutate(['--profile','packaged','up','--no-build','--no-deps','-d','packaged-peer'],min(15,end-time.monotonic()))
        entries={name:(self.runner.directory/path).read_bytes() for name,path in self.runner.data['inject']['auth-service'].items()}
        properties=entries['peer.properties'].decode('ascii');require(properties.count('mode=peer\n')==1)
        entries['peer.properties']=properties.replace('mode=peer\n','mode=packaged-peer\n').encode('ascii')
        self.substep='PEER_INJECT'
        self.runner.inject_bytes('packaged-peer',entries)
        self.substep='PEER_RELEASE';self.runner.release('packaged-peer')
        self.substep='PEER_READY'
        # Ownership/readiness of the real listener, never a synthetic serving flag.
        while True:
            if time.monotonic()>=end:
                self.peer_deadline_exhausted=True;require(False)
            self.peer_last_attempt={}
            try:
                require(self.remote('peer_ready',min(9,end-time.monotonic()))=={'peer_ready':True});break
            except CommandFailure as failure:
                self.peer_last_attempt=packaged_command_facts(failure.metadata)
                time.sleep(min(.1,max(0,end-time.monotonic())))

    def augment_enabled_without_network(self,timeout):
        verify_source(self.runner.data)
        # Private settings are supplied by file, never expanded into argv/output.
        identifier=self.runner.call(['docker','create','--network','none','--cap-drop','ALL',
            '--security-opt','no-new-privileges:true','--label','com.docker.compose.project='+self.runner.project,
            '--label','com.docker.compose.service=packaged-augmentation','--env-file',
            str(self.runner.directory/self.runner.data['environments']['SSO']),
            '-e','INTERNAL_GRPC_ENABLED=true','-e','INTERNAL_RPC_TRANSPORT=grpc',
            self.runner.data['images']['SSO'],'build','--db=postgres'],timeout=self.budget(timeout)).decode('ascii').strip()
        require(re.fullmatch('[a-f0-9]{64}',identifier))
        try:
            row=json.loads(self.runner.call(['docker','inspect',identifier],timeout=self.budget(timeout)))[0]
            require(row['Config']['Labels']['com.docker.compose.project']==self.runner.project and row['HostConfig']['NetworkMode']=='none')
            require(row['Image']==self.runner.data['images']['SSO'])
            self.runner.call(['docker','start','-a',identifier],timeout=self.budget(timeout))
            state=json.loads(self.runner.call(['docker','inspect','--format','{{json .State}}',identifier],timeout=self.budget(timeout)))
            require(state.get('Running') is False and type(state.get('ExitCode')) is int and state['ExitCode']==0)
            return {'exit_code':state['ExitCode'],'network_disabled':row['HostConfig']['NetworkMode']=='none'}
        finally:
            verify_source(self.runner.data)
            owner=self.runner.call(['docker','inspect','--format','{{index .Config.Labels "com.docker.compose.project"}}',identifier],timeout=10).decode('ascii').strip()
            require(owner==self.runner.project)
            self.runner.call(['docker','rm','-f',identifier],timeout=15)

    def closure_inspect(self,kind,identifier,end):
        remaining=end-time.monotonic();require(remaining>0)
        arguments=['docker','inspect',identifier] if kind=='container' else ['docker','network','inspect',identifier]
        raw=self.runner.call(arguments,timeout=min(3,remaining));require(len(raw)<=32768)
        rows=json.loads(raw);require(type(rows) is list and len(rows)==1 and type(rows[0]) is dict)
        return rows[0]

    def closure_actor(self,identifier,end):
        row=self.closure_inspect('container',identifier,end)
        require(row.get('Id')==identifier and re.fullmatch('[a-f0-9]{64}',identifier))
        require(row.get('Image')==self.runner.data['images']['SSO'])
        labels=row.get('Config',{}).get('Labels',{})
        require(labels.get('com.docker.compose.project')==self.runner.project and labels.get('com.docker.compose.service')=='sso-service')
        return row

    def closure_network(self,identifier,end):
        row=self.closure_inspect('network',identifier,end)
        require(row.get('Id')==identifier and re.fullmatch('[a-f0-9]{64}',identifier))
        labels=row.get('Labels',{})
        require(labels.get('com.docker.compose.project')==self.runner.project and labels.get('com.docker.compose.network')=='rpc-acceptance' and row.get('Internal') is True)
        return row

    def live_closure_binding(self,identifier,end):
        import ipaddress
        from types import MappingProxyType
        row=self.closure_actor(identifier,end);state=row.get('State',{})
        require(state.get('Running') is True and type(state.get('Pid')) is int and state['Pid']>0 and state.get('OOMKilled') is False)
        endpoints=row.get('NetworkSettings',{}).get('Networks',{});require(type(endpoints) is dict and len(endpoints)==1)
        network_name,endpoint=next(iter(endpoints.items()));network=endpoint.get('NetworkID');address=endpoint.get('IPAddress')
        require(type(address) is str and str(ipaddress.IPv4Address(address))==address)
        admitted=self.closure_network(network,end)
        subnets=[ipaddress.ip_network(entry['Subnet'],strict=True) for entry in admitted.get('IPAM',{}).get('Config',[]) if type(entry) is dict and type(entry.get('Subnet')) is str and ':' not in entry['Subnet']]
        require(len(subnets)==1 and ipaddress.IPv4Address(address) in subnets[0])
        own=admitted.get('Containers',{}).get(identifier);require(type(own) is dict and str(ipaddress.IPv4Interface(own.get('IPv4Address','')).ip)==address)
        profiles=getattr(self.runner,'closure_profiles',{})
        profile=profiles.get(identifier)
        if profile is None:
            require(self.mode is None and self.runner.phase=='packaged_setup' and getattr(self.runner,'baseline_sso_identity',None)==identifier and set(RUNTIME_CASES)<=set(self.runner.cases))
            profile=MappingProxyType({'listener_expected':True,'listener_positive':True}) # Actual completed baseline typed-listener case.
            if not hasattr(self.runner,'closure_profiles'):self.runner.closure_profiles={}
            self.runner.closure_profiles[identifier]=profile
        require(type(profile) in (dict,MappingProxyType) and set(profile)=={'listener_expected','listener_positive'} and all(type(value) is bool for value in profile.values()))
        require(profile['listener_positive']==profile['listener_expected'])
        if self.mode is not None:require(self.mode.value[1]==profile['listener_expected'])
        from types import MappingProxyType
        return MappingProxyType({'container':identifier,'image':row['Image'],'network':network,'network_name':network_name,'address':address,'subnet':str(subnets[0]),'listener_expected':profile['listener_expected'],'listener_positive':profile['listener_positive']})

    def stopped_closure_binding(self,identifier,end):
        import ipaddress
        cache=getattr(self.runner,'closure_bindings',{});require(identifier in cache)
        binding=cache[identifier];require(binding['container']==identifier and binding['image']==self.runner.data['images']['SSO'])
        require(type(binding.get('listener_expected')) is bool and type(binding.get('listener_positive')) is bool and binding['listener_expected']==binding['listener_positive'])
        if self.mode is not None:require(self.mode.value[1]==binding['listener_expected'])
        row=self.closure_actor(identifier,end);state=row.get('State',{})
        require(state.get('Running') is False and type(state.get('Pid')) is int and state['Pid']==0 and state.get('OOMKilled') is False and type(state.get('ExitCode')) is int and state['ExitCode'] in (0,143))
        actor_networks=row.get('NetworkSettings',{}).get('Networks',{});require(type(actor_networks) is dict and set(actor_networks)=={binding['network_name']})
        endpoint=actor_networks[binding['network_name']];require(endpoint.get('NetworkID') in ('',binding['network']) and endpoint.get('IPAddress') in ('',binding['address']))
        network=self.closure_network(binding['network'],end)
        subnets=[entry.get('Subnet') for entry in network.get('IPAM',{}).get('Config',[]) if type(entry) is dict and type(entry.get('Subnet')) is str and ':' not in entry['Subnet']]
        require(subnets==[binding['subnet']] and str(ipaddress.IPv4Address(binding['address']))==binding['address'] and ipaddress.IPv4Address(binding['address']) in ipaddress.ip_network(binding['subnet'],strict=True))
        endpoints=network.get('Containers');require(type(endpoints) is dict)
        for endpoint in endpoints.values():
            require(type(endpoint) is dict and type(endpoint.get('IPv4Address')) is str)
            value=endpoint['IPv4Address']
            if value:require(str(ipaddress.IPv4Interface(value).ip)!=binding['address'])
        return binding

    def daemon_identity(self,end):
        manual=getattr(self.runner,'manual',None)
        if manual is not None:return manual['inner_daemon_id']
        remaining=end-time.monotonic();require(remaining>0)
        value=self.runner.call(['docker','info','--format','{{.ID}}'],timeout=min(3,remaining)).decode('ascii').strip()
        require(re.fullmatch('[A-Za-z0-9:._-]{1,128}',value));return value

    def terminal_fingerprint(self,row):
        state=row.get('State',{})
        require(state.get('Running') is False and type(state.get('Pid')) is int and state['Pid']==0 and state.get('OOMKilled') is False and type(state.get('ExitCode')) is int and state['ExitCode'] in (0,143))
        require(type(row.get('RestartCount')) is int and 0<=row['RestartCount']<=1000000)
        for field in ('StartedAt','FinishedAt'):
            require(type(state.get(field)) is str and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z',state[field]) and not state[field].startswith('0001-'))
        endpoints=row.get('NetworkSettings',{}).get('Networks');require(type(endpoints) is dict and len(endpoints)==1)
        endpoint=next(iter(endpoints.values()));require(type(endpoint) is dict)
        values=tuple(endpoint.get(key) for key in ('NetworkID','IPAddress','EndpointID'))
        require(all(type(value) is str for value in values))
        return (state['StartedAt'],state['FinishedAt'],row['RestartCount'],state['ExitCode'],next(iter(endpoints)),values)

    def seal_terminal(self):
        from types import MappingProxyType
        end=self.deadline;require(time.monotonic()<end and self.closure_proof=='process_and_endpoint_removed')
        identifier=self.stopped_id;require(self.runner.cid('sso-service',deadline=end)==identifier)
        binding=self.stopped_closure_binding(identifier,end)
        row=self.closure_actor(identifier,end);fingerprint=self.terminal_fingerprint(row)
        network=self.closure_network(binding['network'],end)
        require(type(network.get('Containers')) is dict and identifier not in network['Containers'])
        require(self.runner.phase in ('packaged_setup','packaged_lifecycle','packaged_natural_expiry','packaged_removal'))
        record=MappingProxyType({'container':identifier,'image':binding['image'],'project':self.runner.project,
            'daemon':self.daemon_identity(end),'source':tuple(self.runner.source_identity),'binding':binding,
            'fingerprint':fingerprint,'phase':self.runner.phase,'proof':'process_and_endpoint_removed'})
        require(time.monotonic()<end)
        if not hasattr(self.runner,'terminal_closures'):self.runner.terminal_closures={}
        self.runner.terminal_closures[identifier]=record

    def terminal_handoff(self,identifier,end):
        from types import MappingProxyType
        require(time.monotonic()<end)
        records=getattr(self.runner,'terminal_closures',{})
        if identifier not in records:return False
        record=records[identifier]
        require(record['container']==identifier and record['image']==self.runner.data['images']['SSO'] and record['project']==self.runner.project and record['proof']=='process_and_endpoint_removed')
        require(record['source']==tuple(self.runner.source_identity) and record['daemon']==self.daemon_identity(end))
        binding=record['binding'];require(getattr(self.runner,'closure_bindings',{}).get(identifier) is binding)
        profile=getattr(self.runner,'closure_profiles',{}).get(identifier)
        require(type(profile) in (dict,MappingProxyType) and profile=={'listener_expected':binding['listener_expected'],'listener_positive':binding['listener_positive']})
        if self.mode is not None:require(self.mode.value[1]==binding['listener_expected'])
        row=self.closure_actor(identifier,end);require(self.terminal_fingerprint(row)==record['fingerprint'])
        require(record['fingerprint'][4]==binding['network_name'])
        network=self.closure_network(binding['network'],end)
        subnets=[entry.get('Subnet') for entry in network.get('IPAM',{}).get('Config',[]) if type(entry) is dict and type(entry.get('Subnet')) is str and ':' not in entry['Subnet']]
        require(subnets==[binding['subnet']] and type(network.get('Containers')) is dict and identifier not in network['Containers'])
        require(time.monotonic()<end);return True

    def stop(self,timeout):
        self.socket_result=None;self.closure_proof=None;self.handoff_id=None
        end=time.monotonic()+timeout;self.stop_deadline=end
        identifier=self.runner.cid('sso-service',deadline=end)
        row=self.closure_actor(identifier,end)
        if identifier in getattr(self.runner,'terminal_closures',{}):require(row.get('State',{}).get('Running') is False)
        if row.get('State',{}).get('Running') is True:
            binding=self.live_closure_binding(identifier,end)
            if not hasattr(self.runner,'closure_bindings'):self.runner.closure_bindings={}
            self.runner.closure_bindings[identifier]=binding
        else:
            if self.terminal_handoff(identifier,end):
                self.stopped_id=identifier;self.handoff_id=identifier;return
            self.stopped_closure_binding(identifier,end)
        self.stopped_id=identifier
        remaining=end-time.monotonic();require(remaining>0)
        self.mutate(['stop','--timeout',str(max(1,min(20,int(remaining)-1))),'sso-service'],remaining)

    def stopped(self,timeout):
        self.socket_result=None;self.closure_proof=None
        require(hasattr(self,'stop_deadline'))
        end=min(self.stop_deadline,time.monotonic()+timeout)
        require(self.stopped_id is not None and self.runner.cid('sso-service',deadline=end)==self.stopped_id)
        self.substep='CLOSED_STATE'
        if getattr(self,'handoff_id',None)==self.stopped_id:
            require(self.terminal_handoff(self.stopped_id,end));self.closure_proof='process_and_endpoint_removed'
            return {'process_exited':True,'rpc_closed':True}
        binding=self.stopped_closure_binding(self.stopped_id,end)
        self.closure_proof='process_and_endpoint_removed'
        self.substep='REMOTE_ADMISSION';self.socket_result=None
        remaining=end-time.monotonic();require(remaining>0)
        try:result=self.remote('stopped_socket',remaining,cleanup=True,closure_ip=binding['address'],closure_deadline=end)
        except CommandFailure as error:
            category=error.metadata.get('stderr_category')
            if category=='packaged_socket_timeout':self.socket_result='TIMEOUT'
            elif category in ('packaged_socket_name_resolution','packaged_socket_other'):self.socket_result='OTHER'
            raise
        self.substep='SOCKET_RESULT'
        require(type(result) is dict and set(result)=={'result'} and type(result['result']) is str and result['result'] in ('REFUSED','CONNECTED','TIMEOUT','HOST_UNREACHABLE','NETWORK_UNREACHABLE','WOULD_BLOCK','OTHER'))
        self.socket_result=result['result']
        # Endpoint withdrawal may produce ARP timeout/would-block instead of a TCP reset.
        # Physical actor/endpoint removal above is the proof; a connection vetoes it.
        require(self.socket_result in ('REFUSED','TIMEOUT','HOST_UNREACHABLE','NETWORK_UNREACHABLE','WOULD_BLOCK'))
        return {'process_exited':True,'rpc_closed':True}

    def start(self,mode,timeout):
        end=time.monotonic()+self.budget(timeout)
        require(type(mode.value) is tuple and mode.value in ((True,False),(False,True),(True,True)))
        self.substep='SSO_STOP'
        self.stop(min(25,end-time.monotonic()))
        getattr(self.runner,'terminal_closures',{}).pop(self.stopped_id,None)
        self.handoff_id=None
        self.substep='SSO_REMOVE'
        self.mutate(['rm','-f','sso-service'],min(15,end-time.monotonic()))
        path=self.runner.directory/('packaged-mode-'+secrets.token_hex(8)+'.json')
        flags={'INTERNAL_RPC_TRANSPORT':'grpc' if mode.value[0] else 'http','INTERNAL_GRPC_ENABLED':'true' if mode.value[1] else 'false'}
        descriptor=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(descriptor,'w') as stream:json.dump({'services':{'sso-service':{'environment':flags}}},stream,separators=(',',':'))
        self.runner.compose+=['--file',str(path)]
        self.substep='SSO_START'
        self.mutate(['--profile','runtime','up','--no-build','--no-deps','-d','sso-service'],min(30,end-time.monotonic()))
        self.substep='SSO_INJECT'
        self.runner.inject('sso-service',self.runner.data['inject']['sso-service'])
        self.substep='SSO_RELEASE';self.runner.release('sso-service')
        self.substep='SSO_READY'
        self.mode=mode
        while True:
            require(time.monotonic()<end)
            if self.remote('ready',min(5,end-time.monotonic()))=={'ready':True}:
                if not mode.value[1]:break
                try:
                    require(self.remote('health',min(9,end-time.monotonic()))=={'serving':True});break
                except CommandFailure:pass
            time.sleep(min(.1,max(0,end-time.monotonic())))
        identifier=self.runner.cid('sso-service',deadline=end)
        if not hasattr(self.runner,'closure_profiles'):self.runner.closure_profiles={}
        self.runner.closure_profiles[identifier]={'listener_expected':mode.value[1],'listener_positive':mode.value[1]}

    def observe(self,timeout):
        running=self.runner.call(['docker','inspect','--format','{{.State.Running}}',self.runner.cid('sso-service')],timeout=self.budget(timeout)).strip()
        ready=self.remote('ready',timeout);socket=self.remote('socket',timeout)
        require(type(ready) is dict and set(ready)=={'ready'} and type(ready['ready']) is bool)
        require(type(socket) is dict and set(socket)=={'listening'} and type(socket['listening']) is bool)
        require(running in (b'true',b'false'))
        if self.mode is not None and self.mode.value[1]:require(self.remote('health',timeout)=={'serving':True})
        return {'process_alive':running==b'true','ready':ready['ready'],'rpc_listening':socket['listening']}

    def tls(self,mode,timeout):
        require(mode in self.runner.data['packaged_tls_modes'])
        self.tls_mode=mode;self.tls_exit_code=None;self.tls_failure=None
        end=time.monotonic()+self.budget(timeout)
        self.substep='TLS_STOP'
        self.mutate(['--profile','packaged','stop','--timeout','1','packaged-tls'],max(.001,end-time.monotonic()))
        self.substep='TLS_REMOVE'
        self.mutate(['--profile','packaged','rm','-f','packaged-tls'],max(.001,end-time.monotonic()))
        self.substep='TLS_START'
        self.mutate(['--profile','packaged','up','--no-build','--no-deps','-d','packaged-tls'],max(.001,end-time.monotonic()))
        self.substep='TLS_INJECT';self.runner.inject('packaged-tls',self.runner.data['packaged_tls_modes'][mode])
        self.substep='TLS_RELEASE';self.runner.release('packaged-tls')
        identity=self.runner.cid('packaged-tls')
        self.substep='TLS_WAIT'
        exited=self.runner.call(['docker','wait',identity],timeout=max(.001,end-time.monotonic())).strip()
        if re.fullmatch(rb'(?:0|[1-9][0-9]{0,2})',exited) and int(exited)<=255:self.tls_exit_code=int(exited)
        if exited!=b'0':
            try:
                self.substep='TLS_RECEIPT'
                raw=self.runner.call(['docker','logs',identity],timeout=max(.001,end-time.monotonic()))
                self.tls_failure=parse_tls_failure(raw,mode)
            except Exception:pass
            self.substep='TLS_WAIT';require(False)
        self.substep='TLS_RECEIPT'
        raw=self.runner.call(['docker','logs',identity],timeout=max(.001,end-time.monotonic()))
        require(len(raw)<=512);result=json.loads(raw)
        require(result=={'phase':'packaged_tls','mode':mode,'status':'accepted' if mode=='TRUSTED' else 'rejected'})
        return result

    def typed_observation(self,timeout):
        if self.binding is None:
            require(self.remote('health',timeout)=={'serving':True})
        else:
            positive=self.remote('login',timeout,actor='control')
            require(positive['sid']!=self.binding['sid'])
            result=self.remote('positive',timeout)
            require(result=={'state':'ACTIVE','binding_tag':packaged_binding_tag(self.control_key,positive)})
        return {'serving':True}

    def capture_genuine_session(self,timeout):
        if self.binding is not None:
            self.binding=None
            self.restart_peer(min(30,timeout))
            self.start(self.mode,self.budget(timeout))
        require(self.remote('arm',timeout)=={'state':'capture_armed'})
        self.binding=self.remote('login',timeout)
        require(self.observe_captured_session(timeout)=='ACTIVE')

    def observe_captured_session(self,timeout):
        require(self.binding is not None)
        result=self.remote('observe',timeout)
        require(type(result) is dict and set(result)=={'state','binding_tag'}
            and result['state'] in ('ACTIVE','REJECTED_UNAVAILABLE')
            and hmac.compare_digest(result['binding_tag'],packaged_binding_tag(self.control_key,self.binding)))
        return result['state']

    def realm_session_policy(self,timeout):return self.remote('policy',timeout)

    def wait_quiescent(self,seconds):
        require(type(seconds) in (int,float) and 0<seconds<=60)
        require(seconds<=self.budget(seconds));time.sleep(seconds)

    def remove(self,kind,timeout):
        require(kind in ('session','user') and self.binding is not None)
        require(self.remote('remove_'+kind,timeout,self.binding)=={'removed':True})

    def close(self):
        failure=None;failed_step=None;end=time.monotonic()+30;self.close_deadline=end
        def cleanup_budget(cap):
            remaining=end-time.monotonic();require(remaining>0);return min(cap,remaining)
        try:
            self.substep='CLOSED_STOP';self.stop(cleanup_budget(20))
            require(self.stopped(cleanup_budget(4))=={'process_exited':True,'rpc_closed':True})
        except Exception as unavailable:failure=unavailable;failed_step=self.substep
        operations=(
            ('PACKAGED_STOP',lambda:self.mutate(['--profile','packaged','stop','--timeout','1',*PACKAGED_SERVICES],cleanup_budget(3))),
            ('PACKAGED_REMOVE',lambda:self.mutate(['--profile','packaged','rm','-f',*PACKAGED_SERVICES],cleanup_budget(3))),
            ('PACKAGED_ABSENCE',lambda:require(not self.runner.call(self.runner.compose+['--profile','packaged','ps','-aq',*PACKAGED_SERVICES],timeout=cleanup_budget(2)).strip())))
        for step,operation in operations:
            self.substep=step
            try:operation()
            except Exception as unavailable:
                if failure is None:failure=unavailable;failed_step=step
        if failure is not None:
            self.substep=failed_step;raise failure
        cleanup_budget(.001)



def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--manifest', required=True)
    parser.add_argument('--packaged',action='store_true')
    parser.add_argument('--historical',action='store_true')
    args = parser.parse_args()
    phase_started=time.monotonic();phase_epoch=int(time.time()*1000)
    def interrupted(signum, frame):
        raise Refused() from None
    signal.signal(signal.SIGTERM, interrupted)
    runner, receipts = None, []
    try:
        require(os.environ.get('CI') == 'true'
                and os.environ.get('ARMONEY_DISPOSABLE_CI') == 'true'
                and os.environ.get('DOCKER_HOST') == 'unix:///run/inner-docker/docker.sock'
                and not os.environ.get('DOCKER_CONTEXT') and not os.environ.get('COMPOSE_FILE'))
        requested_mode=os.environ.get('SSO_PROOF_MODE','Baseline')
        require(requested_mode in ('Baseline','Packaged','Historical') and args.packaged==(requested_mode=='Packaged')
            and args.historical==(requested_mode=='Historical') and not (args.packaged and args.historical))
        path = Path(args.manifest)
        data = parse_manifest(path)
        if args.packaged:require('packaged_tls_modes' in data and 'packaged_victim' in data)
        require(args.historical==('historical' in data))
        if os.environ.get('GITHUB_ACTIONS') == 'true':
            require(not os.environ.get('SSO_PROOF_CUSTODY_FILE'))
            manual = None
        else:
            manual = manual_guard((data['source_revision'], data['source_archive_sha256']))
            mode=manual.get('mode','Baseline')
            require(mode==requested_mode)
        runner = Runner(data, path.parent, manual)
        if args.historical:runner.historical_started=phase_started;runner.historical_epoch=phase_epoch
        receipts.append(runner.execute())
        if args.packaged:
            for receipt in runner.execute_packaged():receipts.append(receipt)
    except Exception as error:
        phase='historical_login_notice' if args.historical else (('sso_'+runner.phase) if runner is not None and runner.phase in ('packaged_setup','packaged_lifecycle','packaged_natural_expiry','packaged_removal') else 'sso_rpc_acceptance')
        receipt={'phase':phase,'status':'not_verified','whole_issue_complete':False}
        receipt.update(closed_runtime_failure(error,getattr(runner,'current_operation',None)))
        if runner is not None:receipt.update(runner.runtime_failure_state(error))
        if runner is not None:
            receipt.update(runner.capture_historical_failure('before_runtime_teardown') if args.historical else runner.runtime_failure_dependencies())
        receipt['checkpoint'] = runner.phase if runner is not None else 'custody'
        receipts.append(receipt)
    finally:
        if runner is not None:
            try:
                runner.cleanup()
                if args.historical:
                    for receipt in receipts:
                        if receipt.get('phase')=='historical_login_notice' and receipt.get('status')=='scoped_passed':receipt['phase_cleanup_complete']=True
            except Exception:
                failure={'phase':'sso_rpc_acceptance','status':'cleanup_failed','whole_issue_complete':False}
                if args.packaged or args.historical:receipts.append(failure)
                else:receipts=[failure]
    for receipt in receipts:print(json.dumps(receipt,separators=(',',':')))
    return 0 if receipts and all(receipt['status']=='scoped_passed' for receipt in receipts) else 1


if __name__ == '__main__':
    raise SystemExit(main())
