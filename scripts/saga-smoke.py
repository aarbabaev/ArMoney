"""Disposable inner-CI Payment->Kafka->Ledger acceptance; never the user daemon.

Core suite is not full #33 acceptance. Full boundary cases require the separate
real-adapter acceptance launchers, not production fault switches or mock money.
"""
import argparse
import concurrent.futures
import contextlib
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import sys
import time
import threading
import unittest
import uuid
import zipfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('kafka_acceptance', ROOT / 'scripts/kafka-smoke.py')
K = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(K)
HOST = K.HOST
# Preserve production leases while covering expiry, peer ACK and explicit release.
BOUNDARY_HOLD_MS = 120000
STALE_LEASE_WAIT_SECONDS = 75
STALE_PEER_WAIT_SECONDS = 20
STALE_RELEASE_WAIT_SECONDS = 10
APPS = ('user-service', 'wallet-service', 'payment-a', 'payment-b', 'ledger-a', 'ledger-b')
DBS = ('user-db', 'wallet-db', 'payment-db', 'ledger-db')
BRIDGES = ('payment-a', 'payment-b', 'ledger-a', 'ledger-b')
FIXTURES = ('payment-fixture', 'ledger-fixture')
MAINS = {'payment': 'com.arman.bank.paymentservice.infrastructure.PaymentSagaAcceptanceMain',
         'ledger': 'com.arman.bank.ledgerservice.infrastructure.LedgerSagaAcceptanceMain'}
IMAGE_ROLES = ('user', 'wallet', 'payment', 'ledger', 'postgres', 'curl', 'netadmin')
NETADMIN_DIGEST = 'docker@sha256:3f3c01aaaebf7cce837356b688b7c059a4749f10bd7660dec7c58fc454a283f0'
CORE = ('posted', 'insufficient-funds', 'same-key-and-duplicate-records', 'broker-outage-and-handler-restart')
BOUNDARIES = ('ledger-db-before-offset', 'payment-db-before-offset', 'ledger-ack-before-outbox',
              'payment-ack-before-outbox', 'broker-network-ack-loss', 'delayed-result-reconciliation',
              'stale-outbox-lease', 'multi-instance-load-and-recovery')
KAFKA_SETUP_STEPS = frozenset(('PREPARE_CREDENTIALS', 'CREATE_NODES', 'INVENTORY',
                               'FORMAT_NODE', 'START_QUORUM', 'INIT_TOPICS', 'WAIT_ISR'))


LOAD_STEPS=frozenset(('AUDIT_ABSENT','CREATE_PAIRS','STOP_BROKERS','ADMIT_PENDING','UNIQUE_IDS','KILL_HANDLERS','RESTORE_BROKERS','WAIT_GROUPS','FINISH_PAYMENTS','CATCH_UP','ASSERT_PAYMENTS','RESTORE_HANDLERS'))
INVENTORY_CLAUSES=frozenset(('RESOURCE_LIST','BANK_ROW','BANK_LABELS','BANK_NAME','BANK_IMAGE','BANK_USER','BANK_MOUNTS','BANK_CAPABILITIES','BANK_IDENTITY','BANK_VOLUMES','BANK_NETWORK','NETWORK_ONEOFF','KAFKA_ROW','KAFKA_VOLUMES','KAFKA_NETWORK','COMPLETE_GRAPH'))
DIAGNOSTIC_ROLES=frozenset((*APPS,*DBS,*FIXTURES,*K.NODES,'curl-client','fault-helper'))
DIAGNOSTIC_FUNCTIONS=frozenset(('need','concurrent_recovery_load','admit','finish','inventory','inventory_once','bank_row','fault_row','change','http','sql','expect','group_members','terminal','assert_payment','eventually','scenario_pair','make_owner','inventory_snapshot','http_probe','admit_http_probe','control','boundary_case','begin_fixture','end_fixture','read_boundary','release_fixture','fixture_command','drain','caught_up','group_offsets','peer_marked'))
_DIAGNOSTIC=threading.local()
STALE_STEPS=frozenset(('SETUP','DRAIN','ADMISSION','MARKER','SNAPSHOT','OFFSET','EXPIRY','PEER_CLAIM','RELEASE_CUSTODY','ACK_WITNESS','SNAPSHOT_STABLE','AUDIT_STABLE','RESTORE','TERMINAL','FINANCIAL_RECONCILE'))
RETRY_CATEGORIES=frozenset(('NONE','SAGA_GUARD','KAFKA_GUARD','PREDICATE_NOT_MET'))
def stale_checkpoint(step,role,enabled=True):
    _DIAGNOSTIC.stale_context={'substep':step,'assertion_category':step,'service_role':role} if enabled else None
    _DIAGNOSTIC.last_retry_category='NONE'
def stale_diagnostic(error):
    value=getattr(error,'stale_context',None)
    fields={'substep','assertion_category','service_role','last_retry_category'}
    if type(value) is not dict or set(value) not in (fields,fields|{'snapshot_witness'}):return None
    if not all(type(value[k]) is str for k in fields):return None
    if 'snapshot_witness' in value:
        witness=value['snapshot_witness']
        if type(witness) is not dict or set(witness)!={'token_is_null','marked_is_null','hash_matches_marker','event_is_canonical'} or not all(type(v) is bool for v in witness.values()):return None
    if value['substep'] not in STALE_STEPS or value['assertion_category'] not in STALE_STEPS or value['service_role'] not in ('payment','ledger') or value['last_retry_category'] not in RETRY_CATEGORIES:return None
    return {**value,**({'snapshot_witness':dict(value['snapshot_witness'])} if 'snapshot_witness' in value else {})}

def snapshot_witness(snapshot,marker):
    # Facts only from the existing read; never retain identifiers or payloads.
    if type(snapshot) is not dict or not {'event','token','marked','hash'}<=set(snapshot) or type(marker) is not dict or 'hash' not in marker:return None
    event=snapshot['event']
    try:event_valid=type(event) is str and str(uuid.UUID(event))==event
    except (ValueError,AttributeError):event_valid=False
    return {'token_is_null':snapshot['token'] is None,'marked_is_null':snapshot['marked'] is None,
            'hash_matches_marker':snapshot['hash']==marker['hash'],'event_is_canonical':event_valid}

HTTP_STAGES=frozenset(('CREATE','ADMIT','ATTACH','EXIT_ADMIT','REMOVE'))
HTTP_COMMANDS=frozenset(('UNKNOWN','LOCK_WAIT','DOCKER_CREATE','DOCKER_INSPECT','DOCKER_START','DOCKER_REMOVE','DOCKER_LIST','DOCKER_IMAGE','DOCKER_NETWORK','DOCKER_VOLUME','DOCKER_COMPOSE','DOCKER_OTHER'))
HTTP_FIELDS={'stage','target_role','http_status','command_category','returncode','container_exit_code','timeout_category'}
def validated_http(value):
    if type(value) is not dict or set(value)!=HTTP_FIELDS:return None
    if type(value['stage']) is not str or value['stage'] not in HTTP_STAGES or type(value['target_role']) is not str or value['target_role'] not in APPS:return None
    if type(value['command_category']) is not str or value['command_category'] not in HTTP_COMMANDS:return None
    if type(value['timeout_category']) is not str or value['timeout_category'] not in ('NONE','SUBPROCESS_TIMEOUT','OPERATION_DEADLINE'):return None
    if value['http_status'] is not None and (type(value['http_status']) is not int or not 100<=value['http_status']<=599):return None
    for key in ('returncode','container_exit_code'):
        if value[key] is not None and (type(value[key]) is not int or not -2**31<=value[key]<2**31):return None
    return dict(value)
def http_begin(role):
    _DIAGNOSTIC.http_context={'stage':'ADMIT','target_role':role,'http_status':None,'command_category':'UNKNOWN','returncode':None,'container_exit_code':None,'timeout_category':'NONE'}
    _DIAGNOSTIC.last_http_result=None
def http_fact(**facts):
    value=getattr(_DIAGNOSTIC,'http_context',None)
    if type(value) is dict:_DIAGNOSTIC.http_context={**value,**facts}
def snapshot_http(error):
    if validated_http(getattr(error,'http_failure',None)) is None:
        value=validated_http(getattr(_DIAGNOSTIC,'http_context',None))
        if value is not None:error.http_failure=value
def validated_retry(value):
    if type(value) is not dict or set(value)!={'category','http'} or type(value['category']) is not str or value['category'] not in RETRY_CATEGORIES:return None
    http=validated_http(value['http'])
    if value['http'] is not None and http is None:return None
    return {'category':value['category'],'http':http}

def load_step(step):
    _DIAGNOSTIC.stale_context=None
    _DIAGNOSTIC.step=step if step in LOAD_STEPS else 'UNKNOWN'
    _DIAGNOSTIC.clause='NONE';_DIAGNOSTIC.role='NONE'
def inventory_clause(clause,role=None):
    _DIAGNOSTIC.clause=clause if clause in INVENTORY_CLAUSES else 'UNKNOWN'
    _DIAGNOSTIC.role=role if role in DIAGNOSTIC_ROLES else 'NONE'
def load_diagnostic(error):
    value=getattr(error,'load_context',{})
    if type(value) is not dict or set(value)!={'substep','inventory_clause','service_role'} or not all(type(v) is str for v in value.values()):value={}
    step=value.get('substep','UNKNOWN');clause=value.get('inventory_clause','NONE');role=value.get('service_role','NONE')
    frames=[];tb=error.__traceback__
    while tb is not None:
        code=tb.tb_frame.f_code
        if code.co_filename==__file__ and code.co_name in DIAGNOSTIC_FUNCTIONS and 0<tb.tb_lineno<=100000:
            frames.append({'function':code.co_name,'line':tb.tb_lineno})
        tb=tb.tb_next
    return {'substep':step if step in LOAD_STEPS else 'UNKNOWN','inventory_clause':clause if clause in INVENTORY_CLAUSES else 'NONE',
            'service_role':role if role in DIAGNOSTIC_ROLES else 'NONE','trace':frames[-6:]}


class Failed(Exception):
    pass


def closed_failure(error):
    """Persist finite labels only, including Kafka's already sanitized command record."""
    category = ('KAFKA_GUARD' if isinstance(error, K.Failed) else
                'SAGA_GUARD' if isinstance(error, Failed) else
                'SUBPROCESS_TIMEOUT' if isinstance(error, subprocess.TimeoutExpired) else
                'INVALID_JSON' if isinstance(error, json.JSONDecodeError) else
                'OS_ERROR' if isinstance(error, OSError) else
                'CANCELLED' if isinstance(error, KeyboardInterrupt) else 'UNKNOWN')
    record = {'failure_class': category, 'operation': 'unknown', 'subcommand': 'none',
              'principal': 'none', 'node': 'none', 'exit_code': None,
              'timeout_category': 'COMMAND_TIMEOUT' if category == 'SUBPROCESS_TIMEOUT' else 'UNKNOWN',
              'errors': [], 'format_stage': 'UNKNOWN', 'format_reason': 'UNCLASSIFIED',
              'storage_tool_category': 'UNKNOWN'}
    record['saga_diagnostic']=load_diagnostic(error)
    http=validated_http(getattr(error,'http_failure',None))
    if http is not None:record['http_failure']=http
    retry=validated_retry(getattr(error,'retry_failure',None))
    if retry is not None:record['retry_failure']=retry
    if getattr(error,'inventory_reason',None)=='INSPECT_LISTED_CONTAINER':record['inventory_reason']='INSPECT_LISTED_CONTAINER'
    if getattr(error,'http_cleanup_verified',None) is False:record['http_cleanup_verified']=False
    stale=stale_diagnostic(error)
    if stale is not None:record['stale_diagnostic']=stale
    if not isinstance(error, K.Failed):
        return record
    # Never publish exception prose. Only a complete known formatter shape may
    # supply values, and every extracted value is independently allowlisted.
    text = str(error)
    match = re.fullmatch(r'Docker failure: phase=(\S+) operation=(\S+) subcommand=(\S+) '
                         r'principal=(\S+) node=(\S+) exit=(-?[0-9]+|unknown) errors=(\S+)'
                         r'(?: format_stage=(\S+) format_reason=(\S+))?'
                         r'(?: storage_tool_category=(\S+))?', text) if len(text) <= 2048 else None
    if match is not None:
        phase, operation, subcommand, principal, node, code, errors, stage, reason, storage = match.groups()
        if phase not in K.PHASES:
            return record
        record['operation'] = operation if operation in K.OPERATIONS else 'unknown'
        record['subcommand'] = subcommand if subcommand in K.SUBCOMMANDS else 'none'
        record['principal'] = principal if principal in ('admin', 'payment', 'ledger', 'denied') else 'none'
        record['node'] = node if node in K.NODES else 'none'
        if code != 'unknown' and -2**31 <= int(code) < 2**31:
            record['exit_code'] = int(code)
        record['errors'] = [value for value in errors.split(',') if value in K.ERROR_TYPES]
        record['timeout_category'] = 'COMMAND_TIMEOUT' if 'TimeoutException' in record['errors'] else 'NOT_REPORTED'
        record['format_stage'] = stage if stage in K.FORMAT_STAGES else 'UNKNOWN'
        record['format_reason'] = reason if reason in set(K.FORMAT_REASONS.values()) else 'UNCLASSIFIED'
        record['storage_tool_category'] = storage if storage in {item[0] for item in K.STORAGE_TOOL_CATEGORIES} else 'UNKNOWN'
    elif text == 'ISR convergence timed out':
        record['timeout_category'] = 'CONVERGENCE_TIMEOUT'
    return record


class DiagnosedKafka(K.Smoke):
    """Keep a closed command cause even when Kafka's convergence loop retries it."""
    def docker(self, *args, **kwargs):
        try:
            return super().docker(*args, **kwargs)
        except K.Failed as error:
            self.last_command_failure = closed_failure(error)
            raise


def execute_suite(smoke, suite):
    """Preserve the primary failure and report cleanup separately, without raw diagnostics."""
    primary = None
    try:
        smoke.prepare()
        smoke.run_core()
        if suite == 'network-ack':
            smoke.network_ack_loss()
        elif suite == 'full':
            smoke.run_full()
    except BaseException as error:
        primary = error
        # A setup checkpoint captured before cleanup cannot be replaced by its failure.
        smoke.report.setdefault('failure', closed_failure(error))
        raise
    finally:
        try:
            smoke.cleanup()
        except BaseException as error:
            smoke.report['cleanup_failure'] = closed_failure(error)
            if primary is None:
                raise
        finally:
            print(json.dumps(smoke.report), flush=True)


def need(ok):
    if not ok:
        error=Failed('Saga acceptance guard failed; private details withheld')
        error.load_context={'substep':getattr(_DIAGNOSTIC,'step','UNKNOWN'),'inventory_clause':getattr(_DIAGNOSTIC,'clause','NONE'),'service_role':getattr(_DIAGNOSTIC,'role','NONE')}
        stale=getattr(_DIAGNOSTIC,'stale_context',None)
        if type(stale) is dict:error.stale_context={**stale,'last_retry_category':getattr(_DIAGNOSTIC,'last_retry_category','NONE')}
        snapshot_http(error)
        raise error


def strict_json(raw):
    def pairs(items):
        out = {}
        for key, value in items:
            need(key not in out)
            out[key] = value
        return out
    return json.loads(raw, object_pairs_hook=pairs)


def canonical(value):
    try:
        need(type(value) is str and str(uuid.UUID(value)) == value)
        return value
    except (ValueError, AttributeError):
        raise Failed('Invalid fixture UUID') from None


def guard(project, marker, env, root=ROOT):
    need(re.fullmatch('armoney-saga-test-[a-f0-9]{32}', project) is not None)
    token = project.removeprefix('armoney-saga-test-')
    kafka = 'armoney-kafka-test-' + token
    # Existing strict CI/inner Unix socket/exact /work checkout/override guard.
    K.guard(kafka, env, root)
    keys = {'version', 'project', 'kafka_project', 'bank_network', 'kafka_network',
            'docker_host', 'daemon_id', 'source_revision', 'images'}
    need(type(marker) is dict and set(marker) == keys and type(marker['version']) is int and marker['version'] == 1)
    need(marker['project'] == project and marker['kafka_project'] == kafka)
    need(marker['bank_network'] == project + '_bank' and marker['kafka_network'] == kafka + '_kafka')
    need(marker['docker_host'] == HOST and type(marker['daemon_id']) is str and 0 < len(marker['daemon_id']) <= 128)
    need(re.fullmatch('[a-f0-9]{40}', marker['source_revision']) is not None)
    need(type(marker['images']) is dict and set(marker['images']) == set(IMAGE_ROLES))
    need(all(type(v) is str and re.fullmatch('sha256:[a-f0-9]{64}', v) is not None for v in marker['images'].values()))
    return token


def percentile(values, fraction):
    need(values and 0 < fraction <= 1 and all(type(v) in (float, int) and v >= 0 for v in values))
    return sorted(values)[max(0, math.ceil(len(values) * fraction) - 1)]


def boundary_marker(record, role, phase):
    need(role in MAINS and phase in ('consumed', 'published'))
    need(type(record) is dict and set(record) == {'phase', 'topic', 'partition', 'offset', 'hash', 'pid'})
    expected = K.TOPICS[0] if (role, phase) in (('ledger', 'consumed'), ('payment', 'published')) else K.TOPICS[1]
    need(record['phase'] == phase and record['topic'] == expected)
    need(type(record['partition']) is int and 0 <= record['partition'] <= 2 and type(record['offset']) is int and record['offset'] >= 0)
    need(type(record['pid']) is int and 0 < record['pid'] <= 2**63 - 1 and re.fullmatch('[a-f0-9]{64}', record['hash']) is not None)
    return record


def fixture_classes(role):
    main = MAINS[role].replace('.', '/')
    package = main.rsplit('/', 1)[0] + '/'
    names = {main + '.class', main + '$1.class',
             package + 'SagaAcceptanceOwnership.class',
             package + 'SagaAcceptanceOwnershipRegression.class',
             package + 'SagaAcceptanceOwnershipRegression$Checked.class'}
    if role == 'payment':
        names.add(main + '$Boundary.class')
    return names


def contains_fixture_class(names, role):
    # Exclusion is intentionally broader than the exact fixture admission list:
    # any nested class of an acceptance-only type must stay out of normal JARs.
    stems = {name[:-6].split('$', 1)[0] for name in fixture_classes(role)}
    return any(name == stem + '.class' or (name.startswith(stem + '$') and name.endswith('.class'))
               for name in names for stem in stems)

def validate_fixture_archive(archive, role):
    names = archive.namelist()
    need(len(names) == len(set(names)) and len(names) < 1000)
    need(sum(item.file_size for item in archive.infolist()) <= 2 * 1024**2)
    need({name for name in names if name.endswith('.class')} == fixture_classes(role))
    for name in names:
        need('..' not in Path(name).parts and not name.startswith('/'))

def fixture_spec(path, revision):
    need(path.is_absolute() and not path.is_symlink() and path.is_file() and path.stat().st_nlink == 1 and path.stat().st_size <= 8192)
    need(path.resolve().as_posix().startswith('/work/'))
    spec = strict_json(path.read_text())
    need(type(spec) is dict and set(spec) == {'version', 'source_revision', 'artifacts'} and type(spec['version']) is int and spec['version'] == 1)
    need(spec['source_revision'] == revision and type(spec['artifacts']) is dict and set(spec['artifacts']) == set(MAINS))
    for role, item in spec['artifacts'].items():
        module = role + '-service'
        need(type(item) is dict and set(item) == {'path', 'sha256'} and re.fullmatch('[a-f0-9]{64}', item['sha256']) is not None)
        jar = Path(item['path'])
        need(jar.is_absolute() and jar.is_file() and not jar.is_symlink() and jar.stat().st_nlink == 1 and jar.stat().st_size <= 2 * 1024**2)
        need(jar.resolve().is_relative_to(ROOT / module / 'build/libs') and jar.name.endswith('-saga-acceptance.jar'))
        need(hashlib.sha256(jar.read_bytes()).hexdigest() == item['sha256'])
        with zipfile.ZipFile(jar) as archive:
            validate_fixture_archive(archive, role)
        # Independently inspect the actual normal installDist JARs, not a boolean assertion.
        libraries = list((ROOT / module / 'build/install' / module / 'lib').glob('*.jar'))
        need(libraries)
        for library in libraries:
            need(library.is_file() and not library.is_symlink())
            with zipfile.ZipFile(library) as archive:
                need(not contains_fixture_class(archive.namelist(), role))
    return spec['artifacts']


class SagaSmoke:
    def __init__(self, project, marker):
        self.token = guard(project, marker, os.environ)
        self.marker = marker
        self.project = project
        self.kafka = DiagnosedKafka(marker['kafka_project'])
        self.kafka.env = {k: v for k, v in self.kafka.env.items() if not k.upper().startswith('SAGA_')}
        self.control_lock=threading.RLock()
        self.http_owned={}
        self.known = {}
        self.owned = False
        self.env = None
        self.envfile = None
        self.fault_id = None
        self.fault_active = False
        self.fault_install_attempted = False
        self.fixture = None
        self.fixture_artifacts = None
        self.compose_path = ROOT / 'compose.saga-acceptance.yaml'
        self.compose_hash = hashlib.sha256(self.compose_path.read_bytes()).digest()
        self.report = {'source_revision': marker['source_revision'], 'core': {},
                       'full_boundary_matrix': {k: 'NOT_RUN' for k in BOUNDARIES},
                       'issue_33_complete': False, 'measurements': {}, 'cleanup_verified': False, 'phase': 'PREFLIGHT'}

    def setup_call(self, step, action, node='none', kafka_phase='prepare'):
        need(step in KAFKA_SETUP_STEPS and (node == 'none' or node in K.NODES))
        checkpoint = {'step': step, 'node': node, 'status': 'STARTED'}
        self.report['kafka_setup'] = checkpoint
        self.kafka.last_command_failure = None
        self.kafka.stage(kafka_phase)
        try:
            value = action()
        except BaseException as error:
            checkpoint['status'] = 'FAILED'
            self.report['failure'] = closed_failure(error)
            if self.kafka.last_command_failure is not None:
                self.report['last_kafka_command_failure'] = self.kafka.last_command_failure
            raise
        checkpoint['status'] = 'COMPLETED'
        return value

    @contextlib.contextmanager
    def control(self):
        http_fact(command_category='LOCK_WAIT',returncode=None)
        deadline=getattr(_DIAGNOSTIC,'http_deadline',None)
        wait=90 if deadline is None else max(0,deadline-time.monotonic())
        need(wait>0 and self.control_lock.acquire(timeout=wait))
        try:yield
        finally:self.control_lock.release()

    def docker(self, *args, input=None, timeout=90, check=True):
        deadline=getattr(_DIAGNOSTIC,'http_deadline',None)
        if deadline is not None:
            remaining=deadline-time.monotonic();need(remaining>0);timeout=min(timeout,remaining)
        categories={'create':'DOCKER_CREATE','inspect':'DOCKER_INSPECT','start':'DOCKER_START','rm':'DOCKER_REMOVE','ps':'DOCKER_LIST','image':'DOCKER_IMAGE','network':'DOCKER_NETWORK','volume':'DOCKER_VOLUME','compose':'DOCKER_COMPOSE'}
        http_fact(command_category=categories.get(args[0] if args else None,'DOCKER_OTHER'),returncode=None)
        try:
            result = subprocess.run(['docker', '--host', HOST, *args], env=self.kafka.env,
                                    input=input, text=True, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired as error:
            http_fact(timeout_category='SUBPROCESS_TIMEOUT');snapshot_http(error);raise
        http_fact(returncode=result.returncode)
        if check:
            need(result.returncode == 0)
        return result

    def compose(self, *args, input=None, timeout=120):
        need(self.owned and hashlib.sha256(self.compose_path.read_bytes()).digest() == self.compose_hash)
        return self.docker('compose', '--project-directory', str(ROOT), '--env-file', str(self.envfile),
                           '-p', self.project, '-f', str(self.compose_path), *args, input=input, timeout=timeout)

    def resources(self):
        selector = 'label=com.docker.compose.project=' + self.project
        return (self.docker('ps', '-aq', '--no-trunc', '--filter', selector).stdout.split(),
                self.docker('volume', 'ls', '-q', '--filter', selector).stdout.split(),
                self.docker('network', 'ls', '-q', '--no-trunc', '--filter', selector).stdout.split())

    def bank_row(self, row):
        inventory_clause('BANK_ROW',row.get('Config',{}).get('Labels',{}).get('com.docker.compose.service'))
        labels = row['Config'].get('Labels') or {}
        service = labels.get('com.docker.compose.service')
        inventory_clause('BANK_LABELS',service)
        need(labels.get('com.docker.compose.project') == self.project and labels.get('io.armoney.saga-fixture') == self.token)
        need(labels.get('com.docker.compose.project.config_files') == str(self.compose_path))
        oneoff = labels.get('com.docker.compose.oneoff', '').lower() == 'true'
        if service == 'fault-helper':
            need(row['Name'].lstrip('/') == self.project + '-fault-helper' and row['Id'] == self.fault_id)
            self.fault_row(row)
            return service, row['Id'], True
        inventory_clause('BANK_NAME',service)
        need((service in APPS + DBS + FIXTURES and not oneoff and row['Name'].lstrip('/') == self.project + '-' + service + '-1')
             or (service == 'curl-client' and oneoff and re.fullmatch(re.escape(self.project) + '-probe-[a-f0-9]{32}', row['Name'].lstrip('/')) is not None))
        h = row['HostConfig']
        need(h['ReadonlyRootfs'] and not h.get('Privileged') and not h.get('PortBindings') and not h.get('Devices') and not h.get('VolumesFrom'))
        need(h.get('CapDrop') == ['ALL'] and tuple(h.get('SecurityOpt') or []) in (('no-new-privileges:true',), ('no-new-privileges',)))
        need(not any((row['NetworkSettings'].get('Ports') or {}).values()))
        expected_networks = {self.project + '_bank'} | ({self.kafka.project + '_kafka'} if service in BRIDGES + FIXTURES else set())
        need(set(row['NetworkSettings']['Networks']) == expected_networks)
        role = 'postgres' if service in DBS else 'payment' if service.startswith('payment-') else 'ledger' if service.startswith('ledger-') else 'user' if service == 'user-service' else 'wallet' if service == 'wallet-service' else 'curl'
        inventory_clause('BANK_IMAGE',service)
        need(row['Image'] == self.marker['images'][role])
        inventory_clause('BANK_USER',service)
        if service in APPS + FIXTURES:
            need(row['Config']['User'] == '1000:1000')
        inventory_clause('BANK_MOUNTS',service)
        persistent = [m for m in row['Mounts'] if m['Type'] != 'tmpfs']
        if service in DBS:
            need(len(persistent) == 1 and persistent[0]['Type'] == 'volume' and persistent[0]['Name'] == self.project + '_' + service
                 and persistent[0]['Destination'] == '/var/lib/postgresql/data' and persistent[0]['RW'])
            need(set(h.get('CapAdd') or []) == {'CAP_CHOWN', 'CAP_FOWNER', 'CAP_DAC_OVERRIDE', 'CAP_SETUID', 'CAP_SETGID'})
        elif service in BRIDGES + FIXTURES:
            principal = 'payment' if service.startswith('payment') else 'ledger'
            need(len(persistent) == (3 if service in FIXTURES else 1))
            tls = [m for m in persistent if m['Destination'] == '/run/kafka-secrets']
            need(len(tls) == 1 and tls[0]['Type'] == 'bind' and not tls[0]['RW'] and Path(tls[0]['Source']).resolve() == (self.kafka.secrets / principal).resolve())
            need(not h.get('CapAdd'))
            if service in FIXTURES:
                need(self.fixture is not None and self.fixture['service'] == service)
                if self.fixture.get('id') is not None:
                    need(row['Id'] == self.fixture['id'])
                mounted = {m['Destination']: m for m in persistent}
                for target, source, rw in (('/opt/saga-acceptance/fixture.jar', self.fixture['jar'], False), ('/run/saga-acceptance', self.fixture['directory'], True)):
                    need(target in mounted and mounted[target]['Type'] == 'bind' and mounted[target]['RW'] == rw and Path(mounted[target]['Source']).resolve() == source.resolve())
                need(row['Config']['Entrypoint'] == ['java'] and row['Config']['Cmd'] == self.fixture_command(principal, self.fixture['phase']))
                values = dict(v.split('=', 1) for v in row['Config']['Env'] if '=' in v)
                need(values.get('CI') == 'true' and values.get('ARMONEY_SAGA_ACCEPTANCE_ISOLATED') == 'true')
        else:
            need(not persistent and not h.get('CapAdd'))
        inventory_clause('BANK_IDENTITY',service)
        if not oneoff and service in self.known:
            need(self.known[service] == row['Id'])
        return service, row['Id'], oneoff

    def fault_row(self, row):
        h = row['HostConfig']
        labels = row['Config'].get('Labels') or {}
        need(self.fault_id is not None and row['Id'] == self.fault_id and row['Image'] == self.marker['images']['netadmin'])
        need(labels.get('com.docker.compose.project') == self.project and labels.get('io.armoney.saga-fixture') == self.token
             and labels.get('com.docker.compose.service') == 'fault-helper')
        need(row['Name'].lstrip('/') == self.project + '-fault-helper'
             and labels.get('com.docker.compose.project.config_files') == str(self.compose_path))
        need(h['NetworkMode'] == 'container:' + self.known['payment-a'] and h['ReadonlyRootfs'] and not h.get('Privileged'))
        need(h.get('CapDrop') == ['ALL'] and set(h.get('CapAdd') or []) == {'CAP_NET_ADMIN'})
        need(tuple(h.get('SecurityOpt') or []) in (('no-new-privileges:true',), ('no-new-privileges',)))
        need(not h.get('Binds') and not h.get('PortBindings') and not h.get('Devices') and not h.get('VolumesFrom')
             and not h.get('PidMode') and not h.get('IpcMode') == 'host')
        need(h.get('Memory') == 64 * 1024**2 and h.get('NanoCpus') == 250000000 and h.get('PidsLimit') == 16)
        need(not [m for m in row['Mounts'] if m['Type'] != 'tmpfs'] and set(h.get('Tmpfs') or {}) == {'/var/lib/docker'})
        need(row['Config']['Entrypoint'] == ['sh'] and row['Config']['Cmd'] == ['-c', 'sleep 180'])
        peer = json.loads(self.docker('inspect', self.known['payment-a']).stdout)[0]
        service, identity, oneoff = self.bank_row(peer)
        need(service == 'payment-a' and identity == self.known['payment-a'] and not oneoff and peer['State']['Running'])

    def firewall(self, operation):
        need(operation in ('install', 'remove', 'counter'))
        row = json.loads(self.docker('inspect', self.fault_id).stdout)[0]
        self.fault_row(row)
        need(row['State']['Running'])
        comment = 'armoney-saga-' + self.token
        rule = ['INPUT', '-p', 'tcp', '--sport', '9092', '-m', 'comment', '--comment', comment, '-j', 'DROP']
        if operation == 'install':
            need(not self.fault_active and not self.fault_install_attempted)
            # A lost exec response does not establish that the rule was absent.
            self.fault_install_attempted = True
            self.docker('exec', self.fault_id, 'iptables', '-w', '5', '-I', *rule)
            self.fault_active = True
        elif operation == 'remove':
            need(self.fault_install_attempted)
            if self.fault_rule_present():
                try:
                    self.docker('exec', self.fault_id, 'iptables', '-w', '5', '-D', *rule)
                except Exception:
                    # Delete may likewise have succeeded before its response was lost.
                    need(not self.fault_rule_present())
            need(not self.fault_rule_present())
            self.fault_active = False
            self.fault_install_attempted = False
        else:
            output = self.docker('exec', self.fault_id, 'iptables', '-w', '5', '-n', '-v', '-x', '-L', 'INPUT', '--line-numbers').stdout
            rows = [line.split() for line in output.splitlines() if line.rstrip().endswith('/* ' + comment + ' */')]
            need(len(rows) == 1 and len(rows[0]) >= 4 and rows[0][1].isdigit() and rows[0][3] == 'DROP')
            return int(rows[0][1])

    def fault_rule_present(self):
        row = json.loads(self.docker('inspect', self.fault_id).stdout)[0]
        self.fault_row(row)
        need(row['State']['Running'])
        output = self.docker('exec', self.fault_id, 'iptables', '-w', '5', '-S', 'INPUT').stdout
        comment = 'armoney-saga-' + self.token
        rules = [shlex.split(line) for line in output.splitlines() if line]
        matches = [rule for rule in rules if '--comment' in rule and rule[rule.index('--comment') + 1:] and rule[rule.index('--comment') + 1] == comment]
        need(len(matches) <= 1)
        if matches:
            expected = ['-A', 'INPUT', '-p', 'tcp', '--sport', '9092', '-m', 'comment', '--comment', comment, '-j', 'DROP']
            need(matches[0] == expected or matches[0] == expected[:4] + ['-m', 'tcp'] + expected[4:])
        return bool(matches)

    def remove_fault(self):
        if self.fault_id is not None:
            if self.fault_install_attempted:
                self.firewall('remove')
            row = json.loads(self.docker('inspect', self.fault_id).stdout)[0]
            self.fault_row(row)
            self.docker('rm', '-f', self.fault_id)
            self.fault_id = None

    def inventory(self, complete=True):
        with self.control():return self.inventory_snapshot(complete)

    def inventory_snapshot(self, complete=True):
        # Read-only snapshots may race bounded one-off HTTP probes. Every retry
        # still performs full admission; no unknown resource is exempted.
        for attempt in range(3):
            try:
                return self.inventory_once(complete)
            except (Failed, K.Failed):
                if attempt == 2:
                    raise

    def inventory_once(self, complete=True):
        inventory_clause('RESOURCE_LIST')
        bank_ids, volumes, networks = self.resources()
        services = {}
        bridges = set()
        for cid in bank_ids:
            inventory_clause('RESOURCE_LIST')
            try:row = json.loads(self.docker('inspect', cid).stdout)[0]
            except BaseException as error:
                error.inventory_reason='INSPECT_LISTED_CONTAINER';raise
            service, identity, oneoff = self.bank_row(row)
            if not oneoff:
                need(service not in services)
                services[service] = identity
                if service in BRIDGES + FIXTURES:
                    bridges.add(identity)
        inventory_clause('BANK_VOLUMES')
        need(set(volumes) <= {self.project + '_' + s for s in DBS} and len(networks) <= 1)
        for name in volumes:
            inventory_clause('BANK_VOLUMES')
            row = json.loads(self.docker('volume', 'inspect', name).stdout)[0]
            labels = row.get('Labels') or {}
            need(labels.get('com.docker.compose.project') == self.project and labels.get('com.docker.compose.volume') in DBS
                 and row['Driver'] == 'local' and not row.get('Options'))
        for net in networks:
            inventory_clause('BANK_NETWORK')
            row = json.loads(self.docker('network', 'inspect', net).stdout)[0]
            for extra in set(row.get('Containers') or {}) - set(bank_ids):
                probe = json.loads(self.docker('inspect', extra).stdout)[0]
                _, identity, oneoff = self.bank_row(probe)
                need(oneoff)
                bank_ids.append(identity)
            inventory_clause('BANK_NETWORK')
            need(row['Name'] == self.project + '_bank' and row['Internal'] and row['Driver'] == 'bridge'
                 and row.get('Labels', {}).get('com.docker.compose.project') == self.project
                 and set(row.get('Containers') or {}) <= set(bank_ids))
        # Explicit union admission; the Kafka-only inventory remains unchanged.
        kafka_ids, kafka_volumes, kafka_networks = self.kafka.resources()
        nodes = {}
        for cid in kafka_ids:
            row = json.loads(self.docker('inspect', cid).stdout)[0]
            inventory_clause('KAFKA_ROW',row.get('Config',{}).get('Labels',{}).get('com.docker.compose.service'))
            service, identity, oneoff = K.check_container(row, self.kafka.project, ROOT, self.kafka.secrets, self.kafka.known)
            if not oneoff:
                nodes[service] = identity
        inventory_clause('KAFKA_VOLUMES')
        expected = {self.kafka.project + '_' + n + '-data' for n in K.NODES}
        need(set(kafka_volumes) == expected and len(kafka_networks) == 1 and set(nodes) == set(K.NODES))
        for name in kafka_volumes:
            row = json.loads(self.docker('volume', 'inspect', name).stdout)[0]
            need(row.get('Labels', {}).get('com.docker.compose.project') == self.kafka.project and row['Driver'] == 'local' and not row.get('Options'))
        inventory_clause('KAFKA_NETWORK')
        net = json.loads(self.docker('network', 'inspect', kafka_networks[0]).stdout)[0]
        need(net['Name'] == self.kafka.project + '_kafka' and net['Internal'] and net['Driver'] == 'bridge'
             and net.get('Labels', {}).get('com.docker.compose.project') == self.kafka.project
             and set(net.get('Containers') or {}) <= set(kafka_ids) | bridges)
        if complete:
            inventory_clause('COMPLETE_GRAPH')
            need(set(services) == set(APPS + DBS) | ({self.fixture['service']} if self.fixture else set()) and len(volumes) == len(DBS) and len(networks) == 1)
        inventory_clause('UNKNOWN')
        return bank_ids, volumes, networks, services

    def kafka_probe(self, principal, *command, input=None, check=True):
        self.inventory()
        return self.kafka.compose('run', '--rm', '--no-deps', '-T', '--name', self.kafka.project + '-probe',
                                  'kafka-client', *command, principal=principal, input=input, check=check, timeout=90)

    def eventually(self, action, predicate=lambda value: bool(value), seconds=180):
        deadline = time.monotonic() + seconds
        last_retry=None;last_retry_cleanup=None;_DIAGNOSTIC.last_http_result=None
        while True:
            _DIAGNOSTIC.last_http_result=None
            try:
                value = action()
                if predicate(value):
                    _DIAGNOSTIC.last_http_result=None
                    return value
                _DIAGNOSTIC.last_retry_category='PREDICATE_NOT_MET'
                last_retry={'category':'PREDICATE_NOT_MET','http':validated_http(getattr(_DIAGNOSTIC,'last_http_result',None))}
                last_retry_cleanup=None
            except (Failed, K.Failed) as retry_error:
                _DIAGNOSTIC.last_retry_category='KAFKA_GUARD' if isinstance(retry_error,K.Failed) else 'SAGA_GUARD'
                last_retry={'category':_DIAGNOSTIC.last_retry_category,'http':validated_http(getattr(retry_error,'http_failure',None))}
                last_retry_cleanup=False if getattr(retry_error,'http_cleanup_verified',None) is False else None
            try:need(time.monotonic() < deadline)
            except Failed as deadline_error:
                retry=validated_retry(last_retry)
                if retry is not None:deadline_error.retry_failure=retry
                if last_retry_cleanup is False:deadline_error.http_cleanup_verified=False
                _DIAGNOSTIC.last_http_result=None
                raise
            time.sleep(1)

    def http(self, method, service, path, owner=None, body=None, key=None):
        http_begin(service)
        try:
            need(service in APPS and (path.startswith('/v1/') or path == '/health/ready' or service == 'user-service' and path == '/internal/registrations/me'))
            need('\n' not in path and '\r' not in path)
            config = ['url = ' + json.dumps('http://' + service + ':8080' + path), 'request = ' + json.dumps(method),
                      'header = ' + json.dumps('X-Service-Key: ' + self.env['SAGA_INTERNAL_KEY'])]
            if owner is not None:
                config += ['header = ' + json.dumps('X-Identity-Id: ' + canonical(owner))]
            if key is not None:
                need(re.fullmatch('[A-Za-z0-9_-]{1,128}', key) is not None)
                config += ['header = ' + json.dumps('Idempotency-Key: ' + key)]
            if body is not None:
                config += ['header = "Content-Type: application/json"', 'data = ' + json.dumps(json.dumps(body))]
            self.inventory()
            result = self.http_probe('\n'.join(config))
            raw, status = result.stdout.rsplit('\n', 1)
            need(len(raw.encode()) <= 131072 and re.fullmatch('[0-9]{3}', status) is not None)
            http_fact(stage='EXIT_ADMIT',http_status=int(status) if 100<=int(status)<=599 else None,command_category='DOCKER_START',returncode=result.returncode)
            result_value=(int(status), json.loads(raw) if raw else None)
            _DIAGNOSTIC.last_http_result=validated_http(getattr(_DIAGNOSTIC,'http_context',None))
            return result_value
        except BaseException as error:
            snapshot_http(error);raise
        finally:
            _DIAGNOSTIC.http_context=None

    def admit_http_probe(self,row,identity,name,args,defaults):
        need(self.http_owned.get(identity)==name)
        service,cid,oneoff=self.bank_row(row)
        need(service=='curl-client' and cid==identity and oneoff and row['Name']=='/'+name)
        config=row['Config'];host=row['HostConfig']
        need(config.get('Cmd')==list(args) and config.get('Entrypoint')==defaults.get('Entrypoint') and config.get('User')==defaults.get('User','') and config.get('Env')==defaults.get('Env'))
        need(config.get('OpenStdin') is True and not config.get('Tty') and not host.get('AutoRemove'))
        need(host.get('Memory')==64*1024**2 and host.get('PidsLimit')==32 and not row['Mounts'])
        need(host.get('NetworkMode')==self.project+'_bank' and not any(host.get(key) for key in ('PidMode','UTSMode','UsernsMode','DeviceRequests','Binds')))
        return row

    def http_probe(self,config):
        # The original initial inventory precedes the single45second operation.
        http_fact(stage='CREATE',command_category='UNKNOWN',returncode=None,container_exit_code=None,http_status=None,timeout_category='NONE')
        deadline=time.monotonic()+45;_DIAGNOSTIC.http_deadline=deadline
        args=('--silent','--show-error','--max-time','25','--max-filesize','131072','--write-out','\n%{http_code}','--config','-')
        name=self.project+'-probe-'+uuid.uuid4().hex;identity=None;defaults=None;primary=None;created=False
        try:
            with self.control():
                need(self.owned and hashlib.sha256(self.compose_path.read_bytes()).digest()==self.compose_hash)
                need(not self.docker('ps','-aq','--filter','name=^/'+name+'$').stdout.strip())
                defaults=json.loads(self.docker('image','inspect',self.marker['images']['curl']).stdout)[0]['Config']
                labels={'com.docker.compose.project':self.project,'com.docker.compose.service':'curl-client','com.docker.compose.oneoff':'True','com.docker.compose.project.config_files':str(self.compose_path),'io.armoney.saga-fixture':self.token}
                command=['create','--interactive','--name',name,'--network',self.project+'_bank','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true','--memory',str(64*1024**2),'--pids-limit','32']
                for key,value in labels.items():command+=['--label',key+'='+value]
                created=True
                identity=self.docker(*command,self.marker['images']['curl'],*args).stdout.strip();need(re.fullmatch('[a-f0-9]{64}',identity))
                self.http_owned[identity]=name
                http_fact(stage='ADMIT')
                self.admit_http_probe(json.loads(self.docker('inspect',identity).stdout)[0],identity,name,args,defaults)
            # Attach/network waiting is deliberately outside the shared control lock.
            remaining=deadline-time.monotonic()-8;need(remaining>0)
            http_fact(stage='ATTACH')
            result=self.docker('start','--attach','--interactive',identity,input=config,timeout=remaining)
            http_fact(stage='EXIT_ADMIT')
            with self.control():
                row=self.admit_http_probe(json.loads(self.docker('inspect',identity).stdout)[0],identity,name,args,defaults)
                http_fact(container_exit_code=row['State']['ExitCode'])
                need(not row['State']['Running'] and row['State']['ExitCode']==0)
            return result
        except BaseException as error:
            snapshot_http(error);primary=error;raise
        finally:
            http_fact(stage='REMOVE')
            cleanup_ok=not created
            if identity in self.http_owned:
                try:
                    with self.control():
                        self.admit_http_probe(json.loads(self.docker('inspect',identity).stdout)[0],identity,name,args,defaults)
                        self.docker('rm','-f',identity)
                        need(identity not in self.docker('ps','-aq','--no-trunc').stdout.split())
                        self.http_owned.pop(identity,None);cleanup_ok=True
                except BaseException:
                    cleanup_ok=False
            del _DIAGNOSTIC.http_deadline
            if not cleanup_ok:
                if primary is not None:primary.http_cleanup_verified=False
                else:
                    error=Failed('HTTP probe cleanup unverified; private details withheld');error.http_cleanup_verified=False;snapshot_http(error);raise error

    def expect(self, statuses, result):
        need(result[0] in statuses)
        return result[1]

    def sql(self, service, statement):
        need(service in DBS)
        self.inventory()
        return self.compose('exec', '-T', service, 'psql', '-X', '-q', '-A', '-t', '-U', 'bank', '-d', 'bank',
                            '-v', 'ON_ERROR_STOP=1', input=statement, timeout=45).stdout.strip()

    def change(self, action, services):
        need(action in ('stop', 'start', 'kill') and set(services) <= set(BRIDGES) | set(K.NODES))
        self.inventory()
        identities = [self.known[s] if s in self.known else self.kafka.known[s] for s in services]
        self.docker(action, *identities, timeout=120)

    def group_members(self, group):
        need(group in ('ledger-transfer-v1', 'payment-ledger-result-v1'))
        result = self.kafka_probe('admin', '/opt/kafka/bin/kafka-consumer-groups.sh', '--bootstrap-server', K.BOOTSTRAP,
                                  '--command-config', K.CONFIG, '--describe', '--group', group, '--members')
        return sum(1 for line in result.stdout.splitlines() if line.split() and line.split()[0] == group)

    def group_offsets(self, group):
        need(group in ('ledger-transfer-v1', 'payment-ledger-result-v1'))
        result = self.kafka_probe('admin', '/opt/kafka/bin/kafka-consumer-groups.sh', '--bootstrap-server', K.BOOTSTRAP,
                                  '--command-config', K.CONFIG, '--describe', '--group', group)
        offsets = {}
        for line in result.stdout.splitlines():
            columns = line.split()
            if len(columns) >= 6 and columns[0] == group and columns[2].isdigit():
                need(columns[1] == (K.TOPICS[0] if group == 'ledger-transfer-v1' else K.TOPICS[1]) and (columns[3] == '-' or columns[3].isdigit()) and 0 <= int(columns[2]) <= 2)
                need(columns[4].isdigit() and (columns[5].isdigit() or columns[3] == columns[5] == '-'))
                committed = None if columns[3] == '-' else int(columns[3])
                end = int(columns[4])
                # Fresh non-retained fixture topics start at zero. Preserve absent
                # commits as None; never invent committed-offset evidence.
                lag = end if committed is None else int(columns[5])
                need(committed is None or 0 <= committed <= end)
                offsets[columns[1] + ':' + columns[2]] = {'committed': committed, 'end': end, 'lag': lag}
        need(len(offsets) == 3)
        lag = sum(row['lag'] for row in offsets.values())
        self.report['measurements'].setdefault('observed_group_lag_records', []).append(lag)
        return offsets

    @staticmethod
    def fixture_command(role, phase):
        need(role in MAINS and phase in ('consumed', 'published'))
        return ['-cp', '/opt/saga-acceptance/fixture.jar:/opt/service/lib/*', MAINS[role], '--phase', phase,
                '--marker', '/run/saga-acceptance/marker.json', '--hold-ms', str(BOUNDARY_HOLD_MS), '--max-run-seconds', '300']

    def begin_fixture(self, role, phase):
        need(self.fixture is None and self.fixture_artifacts is not None)
        item = self.fixture_artifacts[role]
        directory = self.kafka.secret_parent / ('boundary-' + role + '-' + phase + '-' + uuid.uuid4().hex)
        directory.mkdir(mode=0o700)
        os.chown(directory, 1000, 1000)
        jar = directory / 'fixture.jar'
        raw = Path(item['path']).read_bytes()
        need(hashlib.sha256(raw).hexdigest() == item['sha256'])
        jar.write_bytes(raw)
        jar.chmod(0o644)
        self.fixture = {'service': role + '-fixture', 'role': role, 'phase': phase, 'directory': directory, 'jar': jar, 'id': None}
        self.env.update(SAGA_FIXTURE_JAR=str(jar), SAGA_FAULT_DIR=str(directory), SAGA_FAULT_PHASE=phase)
        self.envfile.write_text(''.join(k + '=' + v + '\n' for k, v in self.env.items()))
        self.compose('--profile', 'faults', 'up', '-d', '--no-deps', self.fixture['service'])
        _, _, _, services = self.inventory()
        self.fixture['id'] = services[self.fixture['service']]
        return self.fixture

    def end_fixture(self):
        if self.fixture is not None:
            self.inventory()
            self.docker('rm', '-f', self.fixture['id'])
            self.fixture = None

    def read_boundary(self, suffix=''):
        need(self.fixture is not None and suffix in ('', '.ack-attempted'))
        path = self.fixture['directory'] / ('marker.json' + suffix)
        if not path.exists():
            return None
        need(not path.is_symlink() and path.is_file() and path.stat().st_nlink == 1 and path.stat().st_size <= 512)
        if path.stat().st_size == 0:
            return None
        try:
            value = strict_json(path.read_text())
        except json.JSONDecodeError:
            return None  # The owner fixture may still be completing its bounded write.
        return boundary_marker(value, self.fixture['role'], self.fixture['phase'])

    def release_fixture(self):
        self.inventory()
        need(self.fixture is not None)
        self.docker('exec', self.fixture['id'], 'sh', '-c', 'umask 077; set -C; : > /run/saga-acceptance/marker.json.release')

    def drain(self):
        self.caught_up('ledger-transfer-v1')
        self.caught_up('payment-ledger-result-v1')
        self.eventually(lambda: self.sql('payment-db', 'SELECT count(*) FROM payment_message_outbox WHERE published_at IS NULL;'), lambda value: value == '0')
        self.eventually(lambda: self.sql('ledger-db', 'SELECT count(*) FROM ledger_result_outbox WHERE delivered_at IS NULL;'), lambda value: value == '0')

    def caught_up(self, group):
        return self.eventually(lambda: self.group_offsets(group), lambda rows: all(row['lag'] == 0 for row in rows.values()))

    def render_contract(self, config):
        # Read-only Compose rendering precedes broker/container creation. Never log
        # this JSON: environment expansion contains fresh synthetic credentials.
        need(set(config['services']) == set(APPS + DBS + FIXTURES + ('curl-client',)))
        need(set(config['networks']) == {'bank', 'kafka'} and config['networks']['bank']['internal'] is True)
        need(config['networks']['kafka']['external'] is True and config['networks']['kafka']['name'] == self.kafka.project + '_kafka')
        for service, row in config['services'].items():
            need(not row.get('ports') and row.get('read_only') is True and not row.get('privileged'))
            if service in BRIDGES + FIXTURES:
                role = 'payment' if service.startswith('payment') else 'ledger'
                env = row['environment']
                need(row['image'] == self.marker['images'][role] and row['user'] == '1000:1000')
                need(env['DB_URL'] == 'jdbc:postgresql://' + role + '-db:5432/bank')
                need(env['KAFKA_SSL_TRUSTSTORE_LOCATION'] == '/run/kafka-secrets/truststore.p12'
                     and env['KAFKA_SSL_KEYSTORE_LOCATION'] == '/run/kafka-secrets/keystore.p12')
                need(all(env[k] == self.env['SAGA_' + role.upper() + '_TLS_PASSWORD'] for k in
                         ('KAFKA_SSL_TRUSTSTORE_PASSWORD', 'KAFKA_SSL_KEYSTORE_PASSWORD', 'KAFKA_SSL_KEY_PASSWORD')))
                if service in FIXTURES:
                    need(row['entrypoint'] == ['java'] and row['command'] == self.fixture_command(role, 'consumed'))
                    need(env['CI'] == 'true' and env['ARMONEY_SAGA_ACCEPTANCE_ISOLATED'] == 'true')

    def prepare(self):
        need(self.docker('info', '--format', '{{.ID}}').stdout.strip() == self.marker['daemon_id'])
        revision = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], capture_output=True, text=True, timeout=15)
        need(revision.returncode == 0 and revision.stdout.strip() == self.marker['source_revision'])
        status = subprocess.run(['git', '-C', str(ROOT), 'status', '--porcelain'], capture_output=True, text=True, timeout=15)
        need(status.returncode == 0 and not status.stdout.strip())
        need(not any(self.resources()))
        for args in (('ps', '-aq', '--filter', 'name=' + self.project + '-'), ('volume', 'ls', '-q', '--filter', 'name=' + self.project + '_'), ('network', 'ls', '-q', '--filter', 'name=' + self.project + '_')):
            need(not self.docker(*args).stdout.strip())
        for role, image in self.marker['images'].items():
            row = json.loads(self.docker('image', 'inspect', image).stdout)[0]
            need(row['Id'] == image)
            if role in ('payment', 'ledger', 'user', 'wallet'):
                need((row['Config'].get('Labels') or {}).get('io.armoney.saga.source-revision') == self.marker['source_revision'])
            if role == 'netadmin':
                need(NETADMIN_DIGEST in (row.get('RepoDigests') or []) and set(row['Config'].get('Volumes') or {}) <= {'/var/lib/docker'})
        self.report['phase'] = 'KAFKA_SETUP'
        self.setup_call('PREPARE_CREDENTIALS', self.kafka.prepare)
        self.report['phase'] = 'BANK_CONFIGURATION'
        self.envfile = self.kafka.secret_parent / 'bank.private.env'
        self.env = {'SAGA_NONCE': self.token, 'SAGA_INTERNAL_KEY': secrets.token_urlsafe(40),
                    'SAGA_DB_PASSWORD': secrets.token_urlsafe(32), 'SAGA_TLS_DIR': str(self.kafka.secrets),
                    'SAGA_KAFKA_NETWORK': self.kafka.project + '_kafka'}
        for role, image in self.marker['images'].items():
            self.env['SAGA_' + role.upper() + '_IMAGE'] = image
        for principal in ('payment', 'ledger'):
            password = (self.kafka.secrets / principal / 'password').read_text().strip()
            need(password and '\n' not in password and '\r' not in password)
            self.env['SAGA_' + principal.upper() + '_TLS_PASSWORD'] = password
        fd = os.open(self.envfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as stream:
            stream.write(''.join(k + '=' + v + '\n' for k, v in self.env.items()))
        self.report['phase'] = 'BANK_CONFIGURATION'
        rendered = self.docker('compose', '--project-directory', str(ROOT), '--env-file', str(self.envfile), '-p', self.project, '-f', str(self.compose_path), '--profile', 'faults', '--profile', 'tools', 'config', '--format', 'json').stdout
        self.render_contract(strict_json(rendered))
        self.report['phase'] = 'KAFKA_SETUP'
        self.setup_call('CREATE_NODES', lambda: self.kafka.compose('create', *K.NODES))
        _, _, _, self.kafka.known = self.setup_call('INVENTORY', self.kafka.inventory)
        for node in K.NODES:
            self.setup_call('FORMAT_NODE', lambda: self.kafka.compose('run', '--rm', '--no-deps', '-T', '--name', self.kafka.project + '-probe', node, 'bash', '/opt/armoney/format.sh'), node, 'format')
        self.setup_call('START_QUORUM', lambda: self.kafka.compose('up', '-d', '--wait', '--wait-timeout', '240', *K.NODES, timeout=300), kafka_phase='initial-start')
        self.setup_call('INIT_TOPICS', lambda: self.kafka.compose('run', '--rm', '--no-deps', '-T', '--name', self.kafka.project + '-probe', 'kafka-init'), kafka_phase='topics')
        self.setup_call('WAIT_ISR', lambda: self.kafka.wait_isr({'101', '102', '103'}), kafka_phase='topics')
        self.report['phase'] = 'BANK_SETUP'
        self.owned = True
        self.compose('up', '-d', *APPS, *DBS, timeout=180)
        _, _, _, self.known = self.inventory()
        for service in APPS:
            self.eventually(lambda: self.http('GET', service, '/health/ready'), lambda value: value[0] == 200)
        for group in ('ledger-transfer-v1', 'payment-ledger-result-v1'):
            self.eventually(lambda: self.group_members(group), lambda count: count == 2)

    def make_owner(self, phone):
        owner = str(uuid.uuid4())
        self.expect((204,), self.http('PUT', 'user-service', '/internal/registrations/me', owner, {'phone_number': phone}))
        self.expect((200,), self.http('PUT', 'user-service', '/v1/users/me', owner, {'display_name': 'Saga synthetic'}))
        wallet = self.expect((200, 202), self.http('POST', 'wallet-service', '/v1/wallets', owner, {'currency': 'AED'}))
        def ready():
            rows = self.expect((200,), self.http('GET', 'wallet-service', '/v1/wallets', owner))['wallets']
            return next((w for w in rows if w['id'] == wallet['id'] and w['provisioning_status'] == 'READY'), None)
        return owner, self.eventually(ready)

    def terminal(self, payment_id, owner):
        canonical(payment_id)
        return self.eventually(lambda: self.expect((200,), self.http('GET', 'payment-b', '/v1/payments/' + payment_id, owner)),
                               lambda row: row['status'] in ('COMPLETED', 'REJECTED'), seconds=240)

    def assert_payment(self, pid, status):
        canonical(pid)
        payment = json.loads(self.sql('payment-db', "SELECT json_build_array(status,transport_mode,(SELECT count(*) FROM payment_sagas s WHERE s.payment_id=p.id)) FROM payments p WHERE id='" + pid + "';"))
        need(payment == [status, 'KAFKA', 1])
        transfers = int(self.sql('ledger-db', "SELECT count(*) FROM transfers WHERE payment_id='" + pid + "';"))
        need(transfers == (1 if status == 'COMPLETED' else 0))
        need(int(self.sql('ledger-db', "SELECT count(*) FROM ledger_result_outbox WHERE payment_id='" + pid + "';")) == 1)
        expected = 2 if status == 'COMPLETED' else 1
        need(int(self.sql('payment-db', "SELECT count(*) FROM notifications WHERE payment_id='" + pid + "';")) == expected)
        need(self.sql('ledger-db', 'SELECT coalesce(sum(amount_minor),0) FROM postings;') == '0')
        need(self.sql('ledger-db', "SELECT count(*) FROM accounts a WHERE a.balance_minor <> coalesce((SELECT sum(p.amount_minor) FROM postings p WHERE p.account_id=a.id),0);") == '0')

    def submit(self, owner, command, key=None, service='payment-a'):
        start = time.monotonic()
        result = self.expect((200, 202), self.http('POST', service, '/v1/payments', owner, command, key or uuid.uuid4().hex))
        return result, time.monotonic() - start

    def run_core(self):
        self.report['phase'] = 'PROFILES_AND_WALLETS'
        alice, a = self.make_owner('+971560000001')
        bob, b = self.make_owner('+971560000002')
        debit, credit = canonical(a['ledger_account_id']), canonical(b['ledger_account_id'])
        reserve, reserve_wallet, funding = (str(uuid.uuid4()) for _ in range(3))
        # Sole funding operation: real immutable ledger transfer, balanced clearing counterpart.
        self.report['phase'] = 'BALANCED_FUNDING'
        self.sql('ledger-db', f"BEGIN; INSERT INTO accounts(id,wallet_id,currency,account_kind) VALUES ('{reserve}','{reserve_wallet}','AED','CLEARING'); INSERT INTO transfers(payment_id,debit_account_id,credit_account_id,currency,amount_minor) VALUES ('{funding}','{reserve}','{debit}','AED',100000); COMMIT;")
        command = {'source_wallet_id': canonical(a['id']), 'recipient_id': bob, 'recipient_phone': '+971560000002', 'currency': 'AED', 'amount_minor': 250}
        admission, completion = [], []
        self.report['phase'] = 'POSTED'
        started = time.monotonic()
        p, elapsed = self.submit(alice, command)
        admission.append(elapsed)
        need(self.terminal(p['id'], alice)['status'] == 'COMPLETED')
        completion.append(time.monotonic() - started)
        self.assert_payment(p['id'], 'COMPLETED')
        # Require the actual event path, not HTTP reconciliation alone, for baseline success.
        need(self.sql('payment-db', "SELECT result_event_id IS NOT NULL FROM payment_sagas WHERE payment_id='" + canonical(p['id']) + "';") == 't')
        self.report['core'][CORE[0]] = 'PASS'
        self.report['phase'] = 'INSUFFICIENT_FUNDS'
        declined, _ = self.submit(alice, dict(command, amount_minor=200000))
        end = self.terminal(declined['id'], alice)
        need(end['status'] == 'REJECTED' and end['rejection_reason'] == 'INSUFFICIENT_FUNDS')
        self.assert_payment(declined['id'], 'REJECTED')
        self.report['core'][CORE[1]] = 'PASS'
        self.report['phase'] = 'CONCURRENT_REPLAY'
        key = uuid.uuid4().hex
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            copies = list(pool.map(lambda index: self.submit(alice, command, key, 'payment-a' if index % 2 == 0 else 'payment-b')[0], range(4)))
        need(len({row['id'] for row in copies}) == 1)
        replay = copies[0]
        self.expect((409,), self.http('POST', 'payment-b', '/v1/payments', alice, dict(command, amount_minor=251), key))
        need(self.terminal(replay['id'], alice)['status'] == 'COMPLETED')
        original = self.sql('payment-db', "SELECT convert_from(payload,'UTF8') FROM payment_message_outbox WHERE payment_id='" + canonical(replay['id']) + "' AND message_type='PostTransfer';")
        event = json.loads(original)
        need(event['schema_version'] == 1 and event['payment_id'] == replay['id'] and event['producer'] == 'payment-service')
        for _ in range(2):
            self.kafka_probe('payment', 'bash', '/opt/armoney/client.sh', 'produce', K.TOPICS[0], input=replay['id'] + ':' + original + '\n')
        self.caught_up('ledger-transfer-v1')
        self.caught_up('payment-ledger-result-v1')
        self.eventually(lambda: self.sql('ledger-db', "SELECT count(*) FROM ledger_command_inbox WHERE payment_id='" + canonical(replay['id']) + "';"), lambda count: count == '1')
        self.assert_payment(replay['id'], 'COMPLETED')
        self.report['core'][CORE[2]] = 'PASS'
        self.report['phase'] = 'BROKER_OUTAGE'
        self.change('stop', ('kafka-broker-1', 'kafka-broker-2', 'kafka-broker-3'))
        outage_started = time.monotonic()
        try:
            pending, _ = self.submit(alice, command)
            need(pending['status'] == 'PENDING')
            self.change('kill', ('payment-a', 'ledger-a'))
            need(self.expect((200,), self.http('GET', 'payment-b', '/v1/payments/' + pending['id'], alice))['status'] == 'PENDING')
        finally:
            self.change('start', ('kafka-broker-1', 'kafka-broker-2', 'kafka-broker-3'))
        self.report['phase'] = 'SURVIVING_HANDLER_RECOVERY'
        # Leave the killed pair down: surviving instances must recover the work.
        for group in ('ledger-transfer-v1', 'payment-ledger-result-v1'):
            self.eventually(lambda: self.group_members(group), lambda count: count == 1)
        need(self.terminal(pending['id'], alice)['status'] == 'COMPLETED')
        self.assert_payment(pending['id'], 'COMPLETED')
        self.report['measurements']['broker_outage_start_to_terminal_seconds'] = time.monotonic() - outage_started
        self.report['core'][CORE[3]] = 'PASS'
        self.change('start', ('payment-a', 'ledger-a'))
        for group in ('ledger-transfer-v1', 'payment-ledger-result-v1'):
            self.eventually(lambda: self.group_members(group), lambda count: count == 2)
        self.report['phase'] = 'MEASUREMENTS'
        for _ in range(12):
            started = time.monotonic()
            measured, elapsed = self.submit(alice, dict(command, amount_minor=1))
            admission.append(elapsed)
            need(self.terminal(measured['id'], alice)['status'] == 'COMPLETED')
            completion.append(time.monotonic() - started)
            self.assert_payment(measured['id'], 'COMPLETED')
        self.report['measurements'].update({'samples': len(completion), 'admission_p95_seconds': percentile(admission, .95),
            'admission_p99_seconds': percentile(admission, .99), 'terminal_p95_seconds': percentile(completion, .95),
            'terminal_p99_seconds': percentile(completion, .99), 'load_model': 'sequential_http_probe_containers'})

    def cleanup(self):
        # Firewall removal precedes any peer/namespace teardown and requires custody.
        self.remove_fault()
        if self.owned:
            containers, volumes, networks, _ = self.inventory(complete=False)
            if containers:
                self.docker('rm', '-f', *containers, timeout=120)
            if volumes:
                self.docker('volume', 'rm', *volumes)
            if networks:
                self.docker('network', 'rm', *networks)
            need(not any(self.resources()))
            self.owned = False
        # Only after all bridge members are gone is Kafka-only custody valid again.
        self.kafka.cleanup()
        self.report['cleanup_verified'] = True

    def network_ack_loss(self):
        self.report['phase'] = 'NETWORK_ACK_LOSS'
        self.change('stop', ('payment-b',))
        try:
            for group in ('payment-ledger-result-v1',):
                self.eventually(lambda: self.group_members(group), lambda count: count == 1)
            # Warm every command partition with A alone, proving its existing TLS
            # producer has reached every broker before responses are interrupted.
            alice, a = self.make_owner('+971560000003')
            bob, b = self.make_owner('+971560000004')
            debit = canonical(a['ledger_account_id'])
            reserve, reserve_wallet, funding = (str(uuid.uuid4()) for _ in range(3))
            self.sql('ledger-db', f"BEGIN; INSERT INTO accounts(id,wallet_id,currency,account_kind) VALUES ('{reserve}','{reserve_wallet}','AED','CLEARING'); INSERT INTO transfers(payment_id,debit_account_id,credit_account_id,currency,amount_minor) VALUES ('{funding}','{reserve}','{debit}','AED',10000); COMMIT;")
            command = {'source_wallet_id': canonical(a['id']), 'recipient_id': bob, 'recipient_phone': '+971560000004', 'currency': 'AED', 'amount_minor': 1}
            baseline = self.group_offsets('ledger-transfer-v1')
            warmed = False
            for _ in range(30):
                p, _ = self.submit(alice, command)
                self.eventually(lambda: self.expect((200,), self.http('GET', 'payment-a', '/v1/payments/' + p['id'], alice)), lambda row: row['status'] == 'COMPLETED')
                current = self.caught_up('ledger-transfer-v1')
                if all(current[key]['end'] > baseline[key]['end'] for key in baseline):
                    warmed = True
                    break
            need(warmed)
            self.inventory()
            result = self.docker('create', '--name', self.project + '-fault-helper',
                '--label', 'com.docker.compose.project=' + self.project,
                '--label', 'com.docker.compose.service=fault-helper',
                '--label', 'com.docker.compose.project.config_files=' + str(self.compose_path),
                '--label', 'io.armoney.saga-fixture=' + self.token,
                '--network', 'container:' + self.known['payment-a'], '--read-only', '--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN',
                '--security-opt', 'no-new-privileges', '--memory', '64m', '--cpus', '0.25', '--pids-limit', '16',
                '--tmpfs', '/var/lib/docker:rw,noexec,nosuid,size=1048576', '--entrypoint', 'sh', self.marker['images']['netadmin'], '-c', 'sleep 180')
            self.fault_id = result.stdout.strip()
            need(re.fullmatch('[a-f0-9]{64}', self.fault_id) is not None)
            self.fault_row(json.loads(self.docker('inspect', self.fault_id).stdout)[0])
            self.docker('start', self.fault_id)
            self.inventory()
            self.firewall('install')
            p, _ = self.submit(alice, command)
            pid = canonical(p['id'])
            retained = self.sql('payment-db', "SELECT json_build_array(event_id,payload_hash) FROM payment_message_outbox WHERE payment_id='" + pid + "' AND message_type='PostTransfer';")
            # Real Ledger inbox + immutable posting proves original broker delivery.
            self.eventually(lambda: self.sql('ledger-db', "SELECT count(*) FROM ledger_command_inbox WHERE payment_id='" + pid + "';"), lambda count: count == '1', seconds=25)
            need(self.sql('ledger-db', "SELECT payload_hash FROM ledger_command_inbox WHERE payment_id='" + pid + "';") == strict_json(retained)[1])
            need(self.sql('ledger-db', "SELECT count(*) FROM transfers WHERE payment_id='" + pid + "';") == '1')
            def deferred():
                return self.sql('payment-db', "SELECT published_at IS NULL AND lease_token IS NULL AND attempts>0 FROM payment_message_outbox WHERE payment_id='" + pid + "' AND message_type='PostTransfer';")
            self.eventually(deferred, lambda value: value == 't', seconds=20)
            need(self.sql('ledger-db', "SELECT count(*) FROM ledger_result_outbox WHERE payment_id='" + pid + "';") == '1')
            packets = self.firewall('counter')
            need(packets > 0)
            self.report['measurements']['network_ack_loss_dropped_packets'] = packets
        finally:
            self.remove_fault()
            self.change('start', ('payment-b',))
        need(self.terminal(pid, alice)['status'] == 'COMPLETED')
        need(self.sql('payment-db', "SELECT json_build_array(event_id,payload_hash) FROM payment_message_outbox WHERE payment_id='" + pid + "' AND message_type='PostTransfer';") == retained)
        self.eventually(lambda: self.sql('payment-db', "SELECT published_at IS NOT NULL FROM payment_message_outbox WHERE payment_id='" + pid + "' AND message_type='PostTransfer';"), lambda value: value == 't')
        self.assert_payment(pid, 'COMPLETED')
        self.caught_up('ledger-transfer-v1')
        self.caught_up('payment-ledger-result-v1')
        self.report['full_boundary_matrix']['broker-network-ack-loss'] = 'PASS'

    def scenario_pair(self, first, second):
        owner, wallet = self.make_owner(first)
        recipient, _ = self.make_owner(second)
        clearing, clearing_wallet, funding = (str(uuid.uuid4()) for _ in range(3))
        account = canonical(wallet['ledger_account_id'])
        self.sql('ledger-db', f"BEGIN; INSERT INTO accounts(id,wallet_id,currency,account_kind) VALUES ('{clearing}','{clearing_wallet}','AED','CLEARING'); INSERT INTO transfers(payment_id,debit_account_id,credit_account_id,currency,amount_minor) VALUES ('{funding}','{clearing}','{account}','AED',10000); COMMIT;")
        return owner, {'source_wallet_id': canonical(wallet['id']), 'recipient_id': recipient, 'recipient_phone': second, 'currency': 'AED', 'amount_minor': 1}

    def delayed_result(self):
        self.report['phase'] = 'DELAYED_RESULT'
        owner, command = self.scenario_pair('+971560000005', '+971560000006')
        self.change('stop', ('ledger-a', 'ledger-b'))
        try:
            payment, _ = self.submit(owner, command)
            pid = canonical(payment['id'])
            need(payment['status'] == 'PENDING')
            # Admission commits an outbox, not a broker publication. Keep its
            # relays alive until the original command has actually been ACKed.
            # Ledger is still stopped, so no result can complete the payment.
            self.eventually(lambda: self.sql('payment-db', "SELECT published_at IS NOT NULL FROM payment_message_outbox WHERE payment_id='" + pid + "' AND message_type='PostTransfer';"), lambda value: value == 't')
            self.change('stop', ('payment-a', 'payment-b'))
        finally:
            self.change('start', ('ledger-a', 'ledger-b'))
        try:
            self.eventually(lambda: self.sql('ledger-db', "SELECT delivered_at IS NOT NULL FROM ledger_result_outbox WHERE payment_id='" + pid + "';"), lambda value: value == 't')
            need(self.sql('payment-db', "SELECT status FROM payments WHERE id='" + pid + "';") == 'PENDING')
            self.eventually(lambda: self.sql('payment-db', "SELECT clock_timestamp()>=response_due_at FROM payment_sagas WHERE payment_id='" + pid + "';"), lambda value: value == 't', seconds=90)
        finally:
            self.change('start', ('payment-a', 'payment-b'))
        need(self.terminal(pid, owner)['status'] == 'COMPLETED')
        self.caught_up('ledger-transfer-v1')
        self.caught_up('payment-ledger-result-v1')
        self.assert_payment(pid, 'COMPLETED')
        self.report['full_boundary_matrix']['delayed-result-reconciliation'] = 'PASS'

    def _boundary_restore(self, actions, primary):
        # Attempt every restoration; keep the first failure unless the assay
        # already failed. Cleanup-only failures must still prevent a PASS.
        failure = None
        for action in actions:
            try:
                action()
            except BaseException as error:
                if failure is None:
                    failure = error
        if primary is None and failure is not None:
            raise failure

    def boundary_case(self, role, phase, stale=False):
        stale_checkpoint('SETUP',role,stale)
        need(role in MAINS and phase in ('consumed', 'published') and (not stale or phase == 'published'))
        self.report['phase'] = 'STALE_LEASE' if stale else 'BOUNDARY_' + role.upper() + '_' + phase.upper()
        index = (0 if role == 'ledger' else 2) + (0 if phase == 'consumed' else 1) + (4 if stale else 0)
        owner, command = self.scenario_pair('+9715600001' + f'{index * 2:02d}', '+9715600001' + f'{index * 2 + 1:02d}')
        stale_checkpoint('DRAIN',role,stale)
        self.drain()
        pair = ('ledger-a', 'ledger-b') if role == 'ledger' else ('payment-a', 'payment-b')
        stale_checkpoint('ADMISSION',role,stale)
        isolate_ledger = stale and role == 'payment' and phase == 'published'
        restore_ledger = False
        primary = None
        payment = None
        try:
            if role == 'payment':
                # Admit via the real HTTP server while no producer can obtain an ACK;
                # then the excluded fixture owns that same durable command/result.
                self.change('stop', ('kafka-broker-1', 'kafka-broker-2', 'kafka-broker-3'))
                try:
                    payment, _ = self.submit(owner, command)
                    need(payment['status'] == 'PENDING')
                    if isolate_ledger:
                        # Keep recovery's ledger lookup unavailable during the lease assay;
                        # a confirmed missing result would reconcile this same outbox row.
                        restore_ledger = True
                        self.change('stop', ('ledger-a', 'ledger-b'))
                    self.change('stop', pair)
                finally:
                    if isolate_ledger:
                        self._boundary_restore((lambda: self.change('start', ('kafka-broker-1', 'kafka-broker-2', 'kafka-broker-3')),), sys.exc_info()[1])
                    else:
                        self.change('start', ('kafka-broker-1', 'kafka-broker-2', 'kafka-broker-3'))
            else:
                self.change('stop', pair)
            audit_attempted = False
            try:
                self.begin_fixture(role, phase)
                if payment is None:
                    payment, _ = self.submit(owner, command)
                pid = canonical(payment['id'])
                stale_checkpoint('MARKER',role,stale)
                marker = self.eventually(self.read_boundary, seconds=100)
                db = 'ledger-db' if role == 'ledger' else 'payment-db'
                table = 'ledger_result_outbox' if role == 'ledger' else 'payment_message_outbox'
                marked = 'delivered_at' if role == 'ledger' else 'published_at'
                if phase == 'consumed':
                    if role == 'ledger':
                        need(self.sql('ledger-db', "SELECT count(*) FROM transfers WHERE payment_id='" + pid + "';") == '1')
                        expected_hash = self.sql('payment-db', "SELECT payload_hash FROM payment_message_outbox WHERE payment_id='" + pid + "' AND message_type='PostTransfer';")
                    else:
                        need(self.sql('payment-db', "SELECT status FROM payments WHERE id='" + pid + "';") == 'COMPLETED')
                        expected_hash = self.sql('ledger-db', "SELECT payload_hash FROM ledger_result_outbox WHERE payment_id='" + pid + "';")
                    need(marker['hash'] == expected_hash)
                    group = 'ledger-transfer-v1' if role == 'ledger' else 'payment-ledger-result-v1'
                    key = marker['topic'] + ':' + str(marker['partition'])
                    before = self.group_offsets(group)[key]
                    need(before['committed'] is None or before['committed'] <= marker['offset'])
                else:
                    condition = "payment_id='" + pid + "'" + (" AND message_type='PostTransfer'" if role == 'payment' else '')
                    stale_checkpoint('SNAPSHOT',role,stale)
                    snapshot = strict_json(self.sql(db, 'SELECT json_build_object(\'event\',event_id,\'hash\',payload_hash,\'token\',lease_token,\'marked\',' + marked + ',\'attempts\',attempts) FROM ' + table + ' WHERE ' + condition + ';'))
                    try:
                        event = canonical(snapshot['event'])
                        original_token = canonical(snapshot['token'])
                        need(snapshot['hash'] == marker['hash'] and snapshot['marked'] is None)
                    except Exception as error:
                        if stale:
                            witness = snapshot_witness(snapshot,marker)
                            context = getattr(error,'stale_context',None)
                            if type(context) is not dict:
                                context = {**_DIAGNOSTIC.stale_context,'last_retry_category':_DIAGNOSTIC.last_retry_category}
                            if witness is not None:error.stale_context = {**context,'snapshot_witness':witness}
                        raise
                    group = 'payment-ledger-result-v1' if role == 'ledger' else 'ledger-transfer-v1'
                    key = marker['topic'] + ':' + str(marker['partition'])
                    stale_checkpoint('OFFSET',role,stale)
                    need(self.group_offsets(group)[key]['end'] > marker['offset'])
                    if stale:
                        # AFTER UPDATE copies observation metadata only. It neither
                        # changes NEW nor expires a lease or writes financial state.
                        audit_attempted = True
                        self.sql(db, f"""CREATE TABLE ci_saga_lease_audit(ordinal bigint generated always as identity,token uuid,attempts bigint,marked timestamptz);
CREATE FUNCTION ci_saga_lease_observe() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
IF NEW.event_id='{event}'::uuid THEN INSERT INTO ci_saga_lease_audit(token,attempts,marked) VALUES(NEW.lease_token,NEW.attempts,NEW.{marked}); END IF;
RETURN NEW; END; $$;
CREATE TRIGGER ci_saga_lease_observe AFTER UPDATE ON {table} FOR EACH ROW EXECUTE FUNCTION ci_saga_lease_observe();""")
                        stale_checkpoint('EXPIRY',role,stale)
                        self.eventually(lambda: self.sql(db, "SELECT lease_until<clock_timestamp() FROM " + table + " WHERE event_id='" + event + "';"), lambda value: value == 't', seconds=STALE_LEASE_WAIT_SECONDS)
                        stale_checkpoint('PEER_CLAIM',role,stale)
                        self.change('start', (pair[0],))
                        def peer_marked():
                            return self.sql(db, f"SELECT {marked} IS NOT NULL AND EXISTS(SELECT 1 FROM ci_saga_lease_audit WHERE token IS NOT NULL AND token<>'{original_token}'::uuid) FROM {table} WHERE event_id='{event}';")
                        self.eventually(peer_marked, lambda value: value == 't', seconds=STALE_PEER_WAIT_SECONDS)
                        stable = self.sql(db, f"SELECT json_build_array(event_id,payload_hash,{marked},attempts) FROM {table} WHERE event_id='{event}';")
                        history = self.sql(db, 'SELECT coalesce(json_agg(json_build_array(token,attempts,marked) ORDER BY ordinal),\'[]\'::json) FROM ci_saga_lease_audit;')
                        stale_checkpoint('RELEASE_CUSTODY',role,stale)
                        self.release_fixture()
                        stale_checkpoint('ACK_WITNESS',role,stale)
                        witness = self.eventually(lambda: self.read_boundary('.ack-attempted'), seconds=STALE_RELEASE_WAIT_SECONDS)
                        need(witness == marker)
                        stale_checkpoint('SNAPSHOT_STABLE',role,stale)
                        need(self.sql(db, f"SELECT json_build_array(event_id,payload_hash,{marked},attempts) FROM {table} WHERE event_id='{event}';") == stable)
                        stale_checkpoint('AUDIT_STABLE',role,stale)
                        need(self.sql(db, 'SELECT coalesce(json_agg(json_build_array(token,attempts,marked) ORDER BY ordinal),\'[]\'::json) FROM ci_saga_lease_audit;') == history)
                if not stale:
                    self.inventory()
                    need(json.loads(self.docker('inspect', self.fixture['id']).stdout)[0]['State']['Running'])
                    self.docker('kill', self.fixture['id'])
                    need(json.loads(self.docker('inspect', self.fixture['id']).stdout)[0]['State']['ExitCode'] == 137)
                self.end_fixture()
            finally:
                stale_checkpoint('RESTORE',role,stale)
                if isolate_ledger:
                    actions = []
                    if audit_attempted:
                        actions.append(lambda: self.sql(db, 'DROP TRIGGER IF EXISTS ci_saga_lease_observe ON ' + table + '; DROP FUNCTION IF EXISTS ci_saga_lease_observe(); DROP TABLE IF EXISTS ci_saga_lease_audit;'))
                    actions.extend((self.end_fixture, lambda: self.change('start', pair)))
                    self._boundary_restore(actions, sys.exc_info()[1])
                else:
                    if audit_attempted:
                        self.sql(db, 'DROP TRIGGER IF EXISTS ci_saga_lease_observe ON ' + table + '; DROP FUNCTION IF EXISTS ci_saga_lease_observe(); DROP TABLE IF EXISTS ci_saga_lease_audit;')
                    self.end_fixture()
                    self.change('start', pair)
        except BaseException as error:
            primary = error
            raise
        finally:
            if restore_ledger:
                self._boundary_restore((lambda: self.change('start', ('ledger-a',)), lambda: self.change('start', ('ledger-b',))), primary)
        stale_checkpoint('TERMINAL',role,stale)
        need(self.terminal(pid, owner)['status'] == 'COMPLETED')
        stale_checkpoint('FINANCIAL_RECONCILE',role,stale)
        self.caught_up('ledger-transfer-v1')
        self.caught_up('payment-ledger-result-v1')
        self.assert_payment(pid, 'COMPLETED')
        if phase == 'consumed':
            after = self.group_offsets(group)[key]
            need(after['committed'] is not None and after['committed'] > marker['offset'])
        if stale:
            self.report['full_boundary_matrix'].setdefault('stale-lease-services', []).append(role)
        else:
            label = role + ('-db-before-offset' if phase == 'consumed' else '-ack-before-outbox')
            self.report['full_boundary_matrix'][label] = 'PASS'

    def run_full(self):
        need(self.fixture_artifacts is not None)
        for role in MAINS:
            for phase in ('consumed', 'published'):
                self.boundary_case(role, phase)
            self.boundary_case(role, 'published', stale=True)
        need(set(self.report['full_boundary_matrix'].get('stale-lease-services', [])) == set(MAINS))
        self.report['full_boundary_matrix']['stale-outbox-lease'] = 'PASS'
        self.network_ack_loss()
        self.delayed_result()
        self.concurrent_recovery_load()
        need(all(self.report['full_boundary_matrix'][case] == 'PASS' for case in BOUNDARIES))
        self.report['full_matrix_verified'] = True
        # Tracker completion additionally requires independent review and the
        # owning service/infrastructure checks; the harness cannot close #33.

    def concurrent_recovery_load(self):
        self.report['phase'] = 'CONCURRENT_RECOVERY_LOAD'
        load_step('AUDIT_ABSENT')
        for database in ('payment-db', 'ledger-db'):
            need(self.sql(database, "SELECT to_regclass('public.ci_saga_lease_audit') IS NULL AND to_regprocedure('public.ci_saga_lease_observe()') IS NULL;") == 't')
        load_step('CREATE_PAIRS')
        commands = []
        for index in range(4):
            owner, command = self.scenario_pair('+9715600000' + str(10 + index * 2), '+9715600000' + str(11 + index * 2))
            commands += [(owner, command, uuid.uuid4().hex, n % 2) for n in range(8)]
        load_step('STOP_BROKERS')
        self.change('stop', ('kafka-broker-1', 'kafka-broker-2', 'kafka-broker-3'))
        def admit(item):
            load_step('ADMIT_PENDING')
            owner, command, key, endpoint = item
            started = time.monotonic()
            payment, seconds = self.submit(owner, command, key, 'payment-a' if endpoint == 0 else 'payment-b')
            need(payment['status'] == 'PENDING')
            return owner, canonical(payment['id']), started, seconds
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                accepted = list(pool.map(admit, commands))
            load_step('UNIQUE_IDS')
            need(len({p[1] for p in accepted}) == len(commands))
            load_step('KILL_HANDLERS')
            self.change('kill', ('payment-a', 'ledger-a'))
        finally:
            load_step('RESTORE_BROKERS')
            self.change('start', ('kafka-broker-1', 'kafka-broker-2', 'kafka-broker-3'))
        restored = time.monotonic()
        try:
            load_step('WAIT_GROUPS')
            for group in ('ledger-transfer-v1', 'payment-ledger-result-v1'):
                self.eventually(lambda: self.group_members(group), lambda count: count == 1)
            def finish(item):
                load_step('FINISH_PAYMENTS')
                owner, pid, started, admission = item
                need(self.terminal(pid, owner)['status'] == 'COMPLETED')
                return admission, time.monotonic() - started
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                times = list(pool.map(finish, accepted))
            load_step('CATCH_UP')
            self.caught_up('ledger-transfer-v1')
            self.caught_up('payment-ledger-result-v1')
            load_step('ASSERT_PAYMENTS')
            for _, pid, _, _ in accepted:
                self.assert_payment(pid, 'COMPLETED')
            self.report['measurements']['concurrent_backlog'] = {'samples': len(times), 'admission_concurrency': 8,
                'admission_p95_seconds': percentile([p[0] for p in times], .95), 'admission_p99_seconds': percentile([p[0] for p in times], .99),
                'fault_inclusive_terminal_p95_seconds': percentile([p[1] for p in times], .95), 'fault_inclusive_terminal_p99_seconds': percentile([p[1] for p in times], .99),
                'broker_restore_to_all_terminal_seconds': time.monotonic() - restored,
                'load_model': '32_unique_payments_4_owners_broker_outage_then_one_surviving_handler_per_group'}
            self.report['full_boundary_matrix']['multi-instance-load-and-recovery'] = 'PASS'
        finally:
            load_step('RESTORE_HANDLERS')
            self.change('start', ('payment-a', 'ledger-a'))


def self_test():
    class Guards(unittest.TestCase):
        def test_marker_rejects_unknown_daemon_projects_and_images_before_docker(self):
            token = 'a' * 32
            project = 'armoney-saga-test-' + token
            marker = {'version': 1, 'project': project, 'kafka_project': 'armoney-kafka-test-' + token,
                      'bank_network': project + '_bank', 'kafka_network': 'armoney-kafka-test-' + token + '_kafka',
                      'docker_host': HOST, 'daemon_id': 'synthetic', 'source_revision': 'b' * 40,
                      'images': {k: 'sha256:' + 'c' * 64 for k in IMAGE_ROLES}}
            with patch.object(K, 'guard'), patch.object(subprocess, 'run', side_effect=AssertionError('No Docker in offline test')):
                self.assertEqual(guard(project, marker, {}), token)
                for change in ({'docker_host': 'unix:///var/run/docker.sock'}, {'project': 'arman-bank'}, {'images': {}}, {'extra': True}):
                    with self.assertRaises(Failed):
                        guard(project, dict(marker, **change), {})
        def test_actual_inner_guard_rejects_host_ci_spoof(self):
            with self.assertRaises(K.Failed):
                K.guard('armoney-kafka-test-' + 'a' * 32, {'CI': 'true', 'ARMONEY_DISPOSABLE_CI': 'true', 'DOCKER_HOST': 'unix:///var/run/docker.sock'})
        def test_stale_window_covers_natural_ledger_lease_and_explicit_release(self):
            self.assertGreater(STALE_LEASE_WAIT_SECONDS, 60)
            self.assertGreater(BOUNDARY_HOLD_MS / 1000,
                               STALE_LEASE_WAIT_SECONDS + STALE_PEER_WAIT_SECONDS + STALE_RELEASE_WAIT_SECONDS)
            for role in MAINS:
                command = SagaSmoke.fixture_command(role, 'published')
                self.assertEqual(int(command[command.index('--hold-ms') + 1]), BOUNDARY_HOLD_MS)
        def test_fixture_zip_requires_exact_approved_classes(self):
            import io
            for role in MAINS:
                approved = fixture_classes(role)
                def archive(classes):
                    data = io.BytesIO()
                    with zipfile.ZipFile(data, 'w') as output:
                        output.writestr('META-INF/MANIFEST.MF', 'Manifest-Version: 1.0\n')
                        for name in classes:
                            output.writestr(name, b'synthetic-class')
                    data.seek(0)
                    return zipfile.ZipFile(data)
                self.assertTrue(contains_fixture_class(approved, role))
                for helper in approved:
                    self.assertTrue(contains_fixture_class([helper], role))
                self.assertFalse(contains_fixture_class(['foreign/Normal.class'], role))
                self.assertTrue(contains_fixture_class([MAINS[role].replace('.', '/') + '$Unapproved.class'], role))
                with archive(approved) as good:
                    validate_fixture_archive(good, role)
                for classes in (approved | {'foreign/Unsafe.class'},
                                approved | {MAINS[role].replace('.', '/') + '$Unapproved.class'},
                                approved - {MAINS[role].replace('.', '/') + '.class'},
                                approved - {next(n for n in approved if n.endswith('/SagaAcceptanceOwnership.class'))}):
                    with archive(classes) as bad, self.assertRaises(Failed):
                        validate_fixture_archive(bad, role)
        def test_delayed_result_publishes_before_stopping_payment_relays(self):
            smoke = SagaSmoke.__new__(SagaSmoke)
            smoke.report = {'full_boundary_matrix': {}}
            pid, owner = str(uuid.uuid4()), str(uuid.uuid4())
            smoke.scenario_pair = lambda *args: (owner, {})
            smoke.submit = lambda *args: ({'id': pid, 'status': 'PENDING'}, None)
            events = []
            smoke.change = lambda action, names: events.append((action, names))
            def sql(database, query):
                if 'published_at IS NOT NULL' in query:
                    events.append(('command-published', pid))
                    return 't'
                return 'PENDING' if 'SELECT status' in query else 't'
            smoke.sql = sql
            smoke.eventually = lambda action, accept, **kwargs: self.assertTrue(accept(action()))
            smoke.terminal = lambda *args: {'status': 'COMPLETED'}
            smoke.caught_up = lambda *args: None
            smoke.assert_payment = lambda *args: None
            smoke.delayed_result()
            self.assertLess(events.index(('command-published', pid)),
                            events.index(('stop', ('payment-a', 'payment-b'))))
            self.assertLess(events.index(('stop', ('ledger-a', 'ledger-b'))),
                            events.index(('command-published', pid)))
        def test_percentiles_and_uuid_bounds(self):
            self.assertEqual(percentile(list(range(1, 101)), .95), 95)
            self.assertEqual(percentile(list(range(1, 101)), .99), 99)
            with self.assertRaises(Failed):
                canonical('not-an-owner')
        def test_duplicate_marker_keys_rejected(self):
            with self.assertRaises(Failed):
                strict_json('{"project":"safe","project":"foreign"}')
        def test_network_fault_custody_rejects_host_wrong_peer_caps_and_mounts(self):
            token = 'a' * 32
            smoke = SagaSmoke.__new__(SagaSmoke)
            smoke.token = token
            smoke.project = 'armoney-saga-test-' + token
            smoke.compose_path = ROOT / 'compose.saga-acceptance.yaml'
            smoke.fault_id = 'b' * 64
            smoke.known = {'payment-a': 'c' * 64}
            smoke.marker = {'images': {'netadmin': 'sha256:' + 'd' * 64}}
            peer = {'State': {'Running': True}}
            smoke.docker = lambda *args: subprocess.CompletedProcess([], 0, json.dumps([peer]), '')
            smoke.bank_row = lambda row: ('payment-a', 'c' * 64, False)
            row = {'Id': smoke.fault_id, 'Name': '/' + smoke.project + '-fault-helper', 'Image': smoke.marker['images']['netadmin'],
                   'Config': {'Labels': {'com.docker.compose.project': smoke.project, 'io.armoney.saga-fixture': token,
                       'com.docker.compose.service': 'fault-helper', 'com.docker.compose.project.config_files': str(smoke.compose_path)},
                       'Entrypoint': ['sh'], 'Cmd': ['-c', 'sleep 180']},
                   'HostConfig': {'NetworkMode': 'container:' + smoke.known['payment-a'], 'ReadonlyRootfs': True,
                       'CapDrop': ['ALL'], 'CapAdd': ['CAP_NET_ADMIN'], 'SecurityOpt': ['no-new-privileges'],
                       'Memory': 64 * 1024**2, 'NanoCpus': 250000000, 'PidsLimit': 16, 'Tmpfs': {'/var/lib/docker': ''}}, 'Mounts': []}
            smoke.fault_row(row)
            for key, value in (('NetworkMode', 'host'), ('NetworkMode', 'container:' + 'e' * 64),
                               ('CapAdd', ['CAP_SYS_ADMIN']), ('Binds', ['/var/run/docker.sock:/var/run/docker.sock']), ('Privileged', True)):
                bad = json.loads(json.dumps(row))
                bad['HostConfig'][key] = value
                with self.assertRaises(Failed):
                    smoke.fault_row(bad)
        def test_lost_install_response_reconciles_exact_rule_before_helper_teardown(self):
            smoke = SagaSmoke.__new__(SagaSmoke)
            smoke.token = 'a' * 32
            smoke.fault_id = 'b' * 64
            smoke.fault_active = False
            smoke.fault_install_attempted = False
            smoke.fault_row = lambda row: None
            remote = {'installed': False}
            events = []
            def command(*args, **kwargs):
                if args[0] == 'inspect':
                    return subprocess.CompletedProcess([], 0, json.dumps([{'State': {'Running': True}}]), '')
                self.assertNotIn('-F', args)
                if args[0] == 'rm':
                    self.assertFalse(remote['installed'])
                    events.append('teardown')
                    return subprocess.CompletedProcess([], 0, '', '')
                if '-I' in args:
                    remote['installed'] = True
                    events.append('installed-response-lost')
                    raise subprocess.TimeoutExpired('synthetic-exec', 1)
                if '-S' in args:
                    events.append('presence-query')
                    line = '-A INPUT -p tcp -m tcp --sport 9092 -m comment --comment armoney-saga-' + smoke.token + ' -j DROP\n' if remote['installed'] else '-P INPUT ACCEPT\n'
                    return subprocess.CompletedProcess([], 0, line, '')
                if '-D' in args:
                    remote['installed'] = False
                    events.append('exact-delete')
                    return subprocess.CompletedProcess([], 0, '', '')
                raise AssertionError('Unexpected synthetic command')
            smoke.docker = command
            with self.assertRaises(subprocess.TimeoutExpired):
                smoke.firewall('install')
            self.assertTrue(smoke.fault_install_attempted)
            smoke.remove_fault()
            self.assertEqual(events, ['installed-response-lost', 'presence-query', 'exact-delete', 'presence-query', 'teardown'])
            self.assertIsNone(smoke.fault_id)
        def test_boundary_schema_is_exact_and_not_a_success_or_secret_channel(self):
            valid = {'phase': 'consumed', 'topic': K.TOPICS[0], 'partition': 0, 'offset': 4, 'hash': 'a' * 64, 'pid': 1}
            self.assertIs(boundary_marker(valid, 'ledger', 'consumed'), valid)
            for change in ({'pid': True}, {'pid': 0}, {'partition': 3}, {'offset': -1}, {'hash': 'PRIVATE'},
                           {'body': 'PRIVATE'}, {'phase': 'published'}, {'topic': K.TOPICS[1]}):
                with self.assertRaises(Failed):
                    boundary_marker(dict(valid, **change), 'ledger', 'consumed')
        def test_group_offsets_preserve_absent_commit_instead_of_inventing_zero(self):
            smoke = SagaSmoke.__new__(SagaSmoke)
            smoke.report = {'measurements': {}}
            output = '\n'.join('ledger-transfer-v1 ' + K.TOPICS[0] + ' ' + str(n) + ' ' + ('- 0 -' if n == 0 else '2 3 1') for n in range(3))
            smoke.kafka_probe = lambda *args: subprocess.CompletedProcess([], 0, output, '')
            result = smoke.group_offsets('ledger-transfer-v1')
            self.assertIsNone(result[K.TOPICS[0] + ':0']['committed'])
            self.assertEqual(result[K.TOPICS[0] + ':0']['lag'], 0)
            self.assertEqual(smoke.report['measurements']['observed_group_lag_records'], [2])
    result = unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Guards))
    need(result.wasSuccessful())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--project')
    parser.add_argument('--fixture-marker', type=Path)
    parser.add_argument('--fixture-spec', type=Path)
    parser.add_argument('--suite', choices=('core', 'network-ack', 'full'), default='core')
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    need(args.project is not None and args.fixture_marker is not None)
    need(args.fixture_marker.is_absolute() and not args.fixture_marker.is_symlink() and args.fixture_marker.is_file()
         and args.fixture_marker.stat().st_nlink == 1 and 0 < args.fixture_marker.stat().st_size <= 8192)
    need(args.fixture_marker.resolve().as_posix().startswith('/work/'))
    marker = strict_json(args.fixture_marker.read_text())
    smoke = SagaSmoke(args.project, marker)
    # Exact crash/offset cases require audited, excluded fixture artifacts.
    if args.suite == 'full':
        need(args.fixture_spec is not None)
        smoke.fixture_artifacts = fixture_spec(args.fixture_spec, marker['source_revision'])
    else:
        need(args.fixture_spec is None)
    execute_suite(smoke, args.suite)
    need(set(smoke.report['core']) == set(CORE) and smoke.report['cleanup_verified'])
    print('PASS: disposable Saga ' + args.suite + ' assertions; independent verification and issue acceptance remain required')


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('Saga acceptance FAILED; sensitive diagnostics withheld', file=sys.stderr)
        raise SystemExit(1)
