"""Disposable replica acceptance. Missing phases never become a full PASS.

Runs inside the root-owned proof probe. Fixture sessions must originate from real
Auth; validating them is mandatory before any isolated balanced funding.
"""
import argparse
import base64
import concurrent.futures
import hashlib
import hmac
import http.client
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import signal
import stat
import socket
import ssl
import subprocess
import time
import threading
import urllib.error
import urllib.request
import uuid

HOST = 'unix:///run/inner-docker/docker.sock'
ROOT = Path(__file__).resolve().parents[1]
PRIMARY = ('app-gateway', 'auth-service', 'user-service', 'wallet-service',
           'payment-service', 'ledger-service', 'ai-assistant-service')
SECONDARY = ('gateway-g2', 'auth-b', 'user-b', 'wallet-b', 'payment-b', 'ledger-b', 'assistant-b')
REQUIRED = set(PRIMARY + SECONDARY + ('edge', 'sso-service', 'redis-quota', 'ledger-db', 'payment-db'))
MANAGED_REQUIRED = {'auth-db','user-db','sso-db','sso-auth-peer','production-controller','sms-sandbox','rpc-probe','provider-email-receiver'}
DATABASES = {'auth-service': 'auth-db', 'auth-b': 'auth-db', 'user-service': 'user-db', 'user-b': 'user-db',
             'wallet-service': 'wallet-db', 'wallet-b': 'wallet-db', 'payment-service': 'payment-db',
             'payment-b': 'payment-db', 'ledger-service': 'ledger-db', 'ledger-b': 'ledger-db'}
CASES = ('financial-failover', 'replica-eligibility', 'shared-auth-quota',
         'assistant-owner-quota', 'redis-owner-capacity', 'redis-uncertainty',
         'drain-and-origin', 'purpose-isolation')


QA_PHASES=frozenset(('SOURCE','INVENTORY','MANAGED_AUTHORITY','PURPOSE','ELIGIBILITY','FINANCIAL','AUTH_QUOTA','ASSISTANT_QUOTA','DRAIN_ORIGIN','REDIS_FAULTS','REDIS_CAPACITY','FINAL_INVENTORY','OTHER'))
QA_SERVICES=frozenset((*PRIMARY,*SECONDARY,'edge','sso-service','redis-quota','auth-db','user-db','wallet-db','ledger-db','payment-db','sso-db','assistant-db','fault-gateway','fault-assistant','replica-proof-probe','sso-auth-peer','production-controller','sms-sandbox','rpc-probe','provider-email-receiver','OTHER'))
QA_FUNCTIONS=frozenset(('main','need','inventory','sql','http','command','docker','sessions','financial','eligibility','public_quotas','quota','capacity','snapshots','drain_origin','redis_faults','fault_config','rule','address','wait','reads','no_starts','owning_database_contract','private_file','load','marker_contract','full_complete','scoped_complete','canonical','managed_edge_origins','edge_closure','owner_http','owner_pair','owner_sessions','eligibility_reads','wait_wallet_readmission','negative_payment_requests','negative_payment_response','negative_payment_effects'))
QA_EXCEPTIONS=frozenset(('Failed','QuotaRejected','ValueError','TypeError','KeyError','OSError','TimeoutExpired','CalledProcessError','JSONDecodeError','KeyboardInterrupt','AssertionError','OTHER'))
_QA_CONTEXT=threading.local()
def qa_checkpoint(phase):
    _QA_CONTEXT.phase=phase if phase in QA_PHASES else 'OTHER';_QA_CONTEXT.service='OTHER'
def qa_service(service):_QA_CONTEXT.service=service if service in QA_SERVICES else 'OTHER'
def validated_read_witness(value):
    if type(value) is not dict or set(value)!={'stage','endpoint','gateway','iteration','status','response_code'}:return None
    for key,allowed in (('stage',('BOTH_UP_INITIAL','SECONDARY_DOWN','READMITTED')),('endpoint',('AUTH_ME','USER_ME','WALLETS','PAYMENTS','WALLET_BALANCE')),('gateway',('G1','G2')),('response_code',('service_unavailable','auth_unavailable','OTHER','ABSENT'))):
        if type(value[key]) is not str or value[key] not in allowed:return None
    if type(value['iteration']) is not int or not 0<=value['iteration']<=15:return None
    if type(value['status']) is not int or not 100<=value['status']<=599:return None
    return dict(value)

METRICS_SERVICES={'gateway-g1':'app-gateway','gateway-g2':'gateway-g2','wallet-a':'wallet-service','wallet-b':'wallet-b'}
METRICS_EXCEPTION_TYPES=('HTTPError','URLError','ConnectionRefusedError','ConnectionResetError','TimeoutError','JSONDecodeError','UnicodeDecodeError','Failed','KeyError','TypeError','ValueError','OTHER')
def validated_metrics_witness(value):
    if type(value)is not dict or set(value)!={'stage','service','http_status','exception_type','transport_reason'}:return None
    for key,allowed in (('stage',('FETCH','READMISSION_DEADLINE')),('service',tuple(METRICS_SERVICES.values())),('exception_type',METRICS_EXCEPTION_TYPES),('transport_reason',('ConnectionRefusedError','ConnectionResetError','TimeoutError','OTHER'))):
        if type(value[key])is not str or value[key]not in allowed:return None
    if value['http_status']is not None and (type(value['http_status'])is not int or not 100<=value['http_status']<=599):return None
    if value['exception_type']=='HTTPError' and value['transport_reason']!='OTHER':return None
    if value['transport_reason']!='OTHER' and value['exception_type']not in ('URLError',value['transport_reason']):return None
    if value['stage']=='READMISSION_DEADLINE' and (value['service']!='wallet-b' or value['transport_reason']=='OTHER'):return None
    return dict(value)

def metrics_failure(error,alias,status):
    kind=type(error).__name__;kind=kind if kind in METRICS_EXCEPTION_TYPES else 'OTHER'
    reason=error.reason if type(error)is urllib.error.URLError else error
    transport=type(reason).__name__ if type(reason)in(ConnectionRefusedError,ConnectionResetError,TimeoutError)else'OTHER'
    if isinstance(error,urllib.error.HTTPError):status=error.code;transport='OTHER'
    status=status if type(status)is int and 100<=status<=599 else None
    return {'stage':'FETCH','service':METRICS_SERVICES[alias],'http_status':status,'exception_type':kind,'transport_reason':transport}

def retry_wallet_metrics(error):
    value=validated_metrics_witness(getattr(error,'qa_metrics_witness',None))
    if value is None or value['service']!='wallet-b' or value['http_status']not in(None,200)or isinstance(error,urllib.error.HTTPError):return False
    reason=error.reason if type(error)is urllib.error.URLError else error
    return type(reason)in(ConnectionRefusedError,ConnectionResetError,TimeoutError)

FINANCIAL_IO_TYPES=('TimeoutError','RemoteDisconnected','ConnectionResetError','ConnectionAbortedError','ConnectionRefusedError','SSLError','SSLCertVerificationError','SSLEOFError','SSLZeroReturnError','SSLWantReadError','SSLWantWriteError','BadStatusLine','LineTooLong','IncompleteRead','CannotSendRequest','ResponseNotReady','HTTPException','OSError','JSONDecodeError','UnicodeDecodeError','Failed','KeyboardInterrupt','OTHER')

def financial_io_context(attempt,case_deadline,lease_deadline,global_deadline):
    if type(attempt)is not int or not 1<=attempt<=1000 or case_deadline is None:return None
    if any(value is not None and (type(value)not in(int,float)or not math.isfinite(value))for value in(case_deadline,lease_deadline,global_deadline)):return None
    return dict(attempt=attempt,case_deadline=case_deadline,lease_deadline=lease_deadline,global_deadline=global_deadline)

def validated_financial_io(value):
    fields={'scope','stage','attempt','exception_type','http_status','timeout_ms','elapsed_ms','case_remaining_ms','lease_remaining_ms','global_remaining_ms','timing_capped','close_failed'}
    if type(value)is not dict or set(value)!=fields:return None
    if value['scope']!='PAYMENT_REPLAY_AFTER_B_STOP' or value['stage']not in('REQUEST_WRITE','RESPONSE_HEADERS','RESPONSE_BODY'):return None
    if type(value['exception_type'])is not str or value['exception_type']not in FINANCIAL_IO_TYPES:return None
    if type(value['attempt'])is not int or not 1<=value['attempt']<=1000 or type(value['timing_capped'])is not bool or type(value['close_failed'])is not bool:return None
    if value['http_status']is not None and (type(value['http_status'])is not int or not 100<=value['http_status']<=599):return None
    if value['stage']!='RESPONSE_BODY' and value['http_status']is not None:return None
    for key in('timeout_ms','elapsed_ms','case_remaining_ms','lease_remaining_ms','global_remaining_ms'):
        number=value[key]
        if number is None and key in('lease_remaining_ms','global_remaining_ms'):continue
        if type(number)is not int or not 0<=number<=(30000 if key=='timeout_ms'else 3600000):return None
    return dict(value)

def financial_io_failure(error,context,stage,status,timeout,start,now):
    if type(context)is not dict or set(context)!={'attempt','case_deadline','lease_deadline','global_deadline'}:return None
    if financial_io_context(context['attempt'],context['case_deadline'],context['lease_deadline'],context['global_deadline']) is None:return None
    if any(type(number)not in(int,float)or not math.isfinite(number)for number in(timeout,start,now)):return None
    if timeout<=0 or timeout>30 or now<start:return None
    capped=False
    def milliseconds(seconds):
        nonlocal capped
        if seconds is None:return None
        raw=max(0,seconds*1000);capped=capped or raw>3600000
        return min(3600000,int(raw))
    value={'scope':'PAYMENT_REPLAY_AFTER_B_STOP','stage':stage,'attempt':context['attempt'],'exception_type':type(error).__name__ if type(error).__name__ in FINANCIAL_IO_TYPES else 'OTHER','http_status':status if type(status)is int and 100<=status<=599 else None,'timeout_ms':milliseconds(timeout),'elapsed_ms':milliseconds(now-start)}
    for key in('case','lease','global'):
        end=context[key+'_deadline'];value[key+'_remaining_ms']=milliseconds(None if end is None else end-start)
    value['timing_capped']=capped;value['close_failed']=False
    return validated_financial_io(value)

NEGATIVE_PAYMENT_SCOPES=('SELF_RECIPIENT','FOREIGN_SOURCE_WALLET')
NEGATIVE_PAYMENT_ERRORS=('invalid_request','not_found','service_unavailable','auth_unavailable','request_rejected','OTHER','ABSENT')
def validated_negative_response(value):
    if type(value)is not dict or set(value)!={'scope','status','error_code'}:return None
    if type(value['scope'])is not str or value['scope']not in NEGATIVE_PAYMENT_SCOPES:return None
    if type(value['error_code'])is not str or value['error_code']not in NEGATIVE_PAYMENT_ERRORS:return None
    if value['status']is not None and (type(value['status'])is not int or not 100<=value['status']<=599):return None
    return dict(value)

# Immutable identity projections only. Publication leases/attempts/timestamps may legitimately advance.
NEGATIVE_EFFECT_TABLES={
    'payment-db':(('payments','id,requester_id,idempotency_key,request_hash','id'),('payment_sagas','payment_id,saga_id,contract_version,command_event_id,correlation_id,admission_id','payment_id'),('payment_message_outbox','event_id,payment_id,payload_hash','event_id'),('payment_message_inbox','handler,event_id,payment_id,payload_hash','handler,event_id'),('payment_message_quarantine','id,payload_hash,reason','id'),('notifications','id,payment_id,owner_id,type,amount_minor','id')),
    'ledger-db':(('transfers','payment_id,debit_account_id,credit_account_id,currency,amount_minor','payment_id'),('transfer_requests','payment_id,requester_id,debit_account_id,credit_account_id,currency,amount_minor,outcome','payment_id'),('accounts','id,balance_minor','id'),('ledger_command_inbox','event_id,payment_id,payload_hash','event_id'),('ledger_result_outbox','event_id,payment_id,payload_hash','event_id'),('ledger_command_quarantine','topic,partition_id,record_offset,payload_hash,reason','topic,partition_id,record_offset,payload_hash,reason'),('postings','payment_id,account_id,currency,amount_minor','payment_id,account_id')),
}
NEGATIVE_EFFECT_QUERIES={service:'SELECT json_build_array('+','.join("(SELECT coalesce(json_agg(json_build_array("+columns+") ORDER BY "+order+"),'[]'::json) FROM "+table+")"for table,columns,order in tables)+')::text;'for service,tables in NEGATIVE_EFFECT_TABLES.items()}

QUOTA_RESPONSE_CODES=('invalid_request','invalid_credentials','request_too_large','server_busy','request_rejected','service_unavailable','OTHER','ABSENT')

def validated_quota_witness(value):
    if type(value)is not dict or set(value)!={'scope','observations'} or value['scope']!='ASSISTANT_OWNER_BURST':return None
    rows=value['observations']
    if type(rows)is not list or len(rows)>11:return None
    for index,row in enumerate(rows):
        if type(row)is not dict or set(row)not in ({'gateway','slot','status','error_code'},{'gateway','slot','status','error_code','retry_after','start_ms','end_ms'}):return None
        if 'retry_after'in row:
            if row['retry_after']is not None and (type(row['retry_after'])is not int or not 0<=row['retry_after']<=3600):return None
            if any(type(row[k])is not int or not 0<=row[k]<=1200000 for k in ('start_ms','end_ms')) or row['end_ms']<row['start_ms']:return None
        if row['gateway']!=('G1','G2')[index%2] or type(row['slot'])is not int or row['slot']!=index%2:return None
        if type(row['status'])is not int or not 100<=row['status']<=599:return None
        if type(row['error_code'])is not str or row['error_code']not in QUOTA_RESPONSE_CODES:return None
    return {'scope':'ASSISTANT_OWNER_BURST','observations':[dict(row)for row in rows]}

def validated_failure_metadata(value):
    if type(value) is not dict or set(value) not in ({'phase','service','exception_type','trace'},{'phase','service','exception_type','trace','read_witness'},{'phase','service','exception_type','trace','metrics_witness'},{'phase','service','exception_type','trace','financial_io'},{'phase','service','exception_type','trace','negative_response'},{'phase','service','exception_type','trace','quota_witness'}):return None
    if 'quota_witness' in value and (value['phase']!='ASSISTANT_QUOTA' or value['service']!='OTHER' or validated_quota_witness(value['quota_witness']) is None):return None
    if 'read_witness' in value and (value['phase']!='ELIGIBILITY' or validated_read_witness(value['read_witness']) is None):return None
    if 'metrics_witness' in value and (value['phase']!='ELIGIBILITY' or validated_metrics_witness(value['metrics_witness']) is None or value['service']!=value['metrics_witness']['service']):return None
    if 'financial_io' in value and (value['phase']!='FINANCIAL' or value['service']!='edge' or validated_financial_io(value['financial_io']) is None):return None
    if 'negative_response' in value and (value['phase']!='FINANCIAL' or value['service']!='gateway-g2' or validated_negative_response(value['negative_response']) is None):return None
    for key,allowed in (('phase',QA_PHASES),('service',QA_SERVICES),('exception_type',QA_EXCEPTIONS)):
        if type(value[key]) is not str or value[key] not in allowed:return None
    if type(value['trace']) is not list or len(value['trace'])>6:return None
    for frame in value['trace']:
        if type(frame) is not dict or set(frame)!={'function','line'}:return None
        if type(frame['function']) is not str or frame['function'] not in QA_FUNCTIONS or type(frame['line']) is not int or not 0<frame['line']<=100000:return None
    result={'phase':value['phase'],'service':value['service'],'exception_type':value['exception_type'],'trace':[dict(f) for f in value['trace']]}
    if 'read_witness' in value:result['read_witness']=validated_read_witness(value['read_witness'])
    if 'metrics_witness' in value:result['metrics_witness']=validated_metrics_witness(value['metrics_witness'])
    if 'financial_io' in value:result['financial_io']=validated_financial_io(value['financial_io'])
    if 'negative_response' in value:result['negative_response']=validated_negative_response(value['negative_response'])
    if 'quota_witness' in value:result['quota_witness']=validated_quota_witness(value['quota_witness'])
    return result
def failure_metadata(error):
    context=getattr(error,'qa_context',None)
    if type(context) is not dict or set(context)!={'phase','service'}:context={'phase':getattr(_QA_CONTEXT,'phase','OTHER'),'service':'OTHER'}
    phase=context.get('phase');service=context.get('service');frames=[];tb=error.__traceback__
    while tb is not None:
        code=tb.tb_frame.f_code
        if code.co_filename==__file__ and code.co_name in QA_FUNCTIONS and 0<tb.tb_lineno<=100000:frames.append({'function':code.co_name,'line':tb.tb_lineno})
        tb=tb.tb_next
    value={'phase':phase if type(phase) is str and phase in QA_PHASES else 'OTHER','service':service if type(service) is str and service in QA_SERVICES else 'OTHER','exception_type':type(error).__name__ if type(error).__name__ in QA_EXCEPTIONS else 'OTHER','trace':frames[-6:]}
    if hasattr(error,'qa_read_witness'):value['read_witness']=error.qa_read_witness
    if hasattr(error,'qa_metrics_witness'):value['metrics_witness']=error.qa_metrics_witness
    if hasattr(error,'qa_financial_io'):value['financial_io']=error.qa_financial_io
    if hasattr(error,'qa_negative_response'):value['negative_response']=error.qa_negative_response
    if hasattr(error,'qa_quota_witness'):value['quota_witness']=error.qa_quota_witness
    return validated_failure_metadata(value)


class Failed(Exception):
    """Closed diagnostic; never attach subprocess output or HTTP bodies."""


class QuotaRejected(Failed):
    def __init__(self, code):
        self.code = code
        super().__init__('Quota command rejected; no automatic replay')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, newurl):
        return None


def edge_contract(config):
    need(set(config) == {'origin', 'connect_host', 'connect_port', 'ca_file'})
    need(config['origin'] == 'https://replica.fixture.local:8443')
    need(config['connect_host'] == 'edge' and config['connect_port'] == 443)


def http_body(status, raw):
    try:
        return json.loads(raw) if raw else None
    except (ValueError, UnicodeError):
        need(status >= 400)  # Caddy's closed-path response is deliberately plain text.
        return None


def scoped_complete(phase, cases):
    if set(cases) != set(CASES) or any(value not in ('NOT_RUN', 'PASS_SCOPED') for value in cases.values()):
        return False
    if phase == 'legacy-complete':
        return all(cases[name] == 'PASS_SCOPED' for name in CASES[:-1]) and cases['purpose-isolation'] == 'NOT_RUN'
    if phase == 'financial':
        return cases['financial-failover'] == 'PASS_SCOPED' and all(cases[name] == 'NOT_RUN' for name in CASES[1:])
    return False


def full_complete(marker, result):
    return (marker['capabilities'].get('managed_sso') is True
            and result.get('managed_sso_verified') is True
            and result.get('cancelled') is False
            and type(result.get('cases')) is dict and set(result['cases']) == set(CASES)
            and all(value == 'PASS' for value in result['cases'].values()))


def owning_database_contract(service, configured, actual, containers):
    need(service in DATABASES and DATABASES[service] in containers)
    need(configured['DB_URL'] == 'jdbc:postgresql://' + DATABASES[service] + ':5432/bank')
    need(configured['DB_USER'] == 'bank' and actual['DB_URL'] == configured['DB_URL'] and actual['DB_USER'] == 'bank')
    if service in ('user-service', 'user-b'):
        need(not configured.get('USER_SHARD_IDS') and not actual.get('USER_SHARD_IDS'))
    if service in ('payment-service', 'payment-b'):
        need(configured.get('PAYMENT_KAFKA_SAGA_ENABLED') == 'true' and actual.get('PAYMENT_KAFKA_SAGA_ENABLED') == 'true')
        need(configured.get('LEDGER_BASE_URL') == 'http://ledger-service:8080' and actual.get('LEDGER_BASE_URL') == configured['LEDGER_BASE_URL'])


class EdgeConnection(http.client.HTTPSConnection):
    """Fixed private TCP destination with the real public TLS/HTTP authority."""
    def connect(self):
        self.sock = self._context.wrap_socket(socket.create_connection(('edge', 443), timeout=self.timeout),
                                               server_hostname='replica.fixture.local')


def need(value):
    if not value:
        error=Failed('Replica acceptance assertion failed; private diagnostics withheld')
        error.qa_context={'phase':getattr(_QA_CONTEXT,'phase','OTHER'),'service':getattr(_QA_CONTEXT,'service','OTHER')}
        raise error


def canonical(value):
    need(isinstance(value, str))
    need(str(uuid.UUID(value)) == value)
    return value


def private_file(path):
    path = Path(path)
    need(path.is_absolute() and str(path).startswith('/work/') and path == path.resolve(strict=True))
    for parent in (path, *path.parents):
        need(not parent.is_symlink())
    info = path.stat()
    need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid())
    need(stat.S_IMODE(info.st_mode) & 0o077 == 0 and info.st_size <= 4_194_304)
    return path


def load(path):
    def unique(pairs):
        out = {}
        for key, value in pairs:
            need(key not in out)
            out[key] = value
        return out
    return json.loads(private_file(path).read_text(), object_pairs_hook=unique)


def marker_contract(marker, env):
    need(set(marker) == {'version', 'source_revision', 'project', 'docker_host', 'daemon_id',
                         'model_sha256', 'images', 'resources', 'capabilities',
                         'quota_bootstrap', 'setup_complete_redis_minute'})
    need(marker['version'] == 1 and type(marker['version']) is int)
    need(re.fullmatch('[a-f0-9]{40}', marker['source_revision']) is not None)
    need(re.fullmatch('armoney-replicated-test-[a-f0-9]{32}', marker['project']) is not None)
    need(marker['docker_host'] == HOST and env.get('DOCKER_HOST') == HOST)
    need(not env.get('DOCKER_CONTEXT'))
    need(all(env.get(key) == 'true' for key in ('CI', 'ARMONEY_DISPOSABLE_CI', 'ARMONEY_REPLICA_ACCEPTANCE_ISOLATED')))
    need(isinstance(marker['daemon_id'], str) and 0 < len(marker['daemon_id']) <= 128)
    need(re.fullmatch('[a-f0-9]{64}', marker['model_sha256']) is not None)
    need(set(marker['resources']) == {'containers', 'volumes', 'networks'})
    need(REQUIRED <= set(marker['resources']['containers']))
    need(all(re.fullmatch('[a-f0-9]{64}', value) for value in marker['resources']['containers'].values()))
    need(len(set(marker['resources']['containers'].values())) == len(marker['resources']['containers']))
    need(set(marker['images']) == set(marker['resources']['containers']))
    need(all(re.fullmatch('sha256:[a-f0-9]{64}', value) for value in marker['images'].values()))
    need(set(marker['capabilities']) == {'legacy_public_financial', 'managed_sso'})
    need(marker['capabilities']['legacy_public_financial'] is True)
    need(type(marker['capabilities']['managed_sso']) is bool)
    if marker['capabilities']['managed_sso']:
        need(MANAGED_REQUIRED <= set(marker['resources']['containers']))
    quota = marker['quota_bootstrap']
    need(set(quota) == {'gate_sha256', 'init_sha256', 'boot_id', 'not_before_us', 'status'})
    need(quota['status'] == 'initialized_quarantined')
    need(re.fullmatch('[a-f0-9]{32}', quota['boot_id']))
    need(all(re.fullmatch('[a-f0-9]{64}', quota[key]) for key in ('gate_sha256', 'init_sha256')))
    need(type(quota['not_before_us']) is int and 0 < quota['not_before_us'] < 4_102_444_800_000_000)
    need(type(marker['setup_complete_redis_minute']) is int and marker['setup_complete_redis_minute'] > 0)
    for name in marker['resources']['volumes']:
        need(name.startswith(marker['project'] + '_'))
    for name, identity in marker['resources']['networks'].items():
        sibling = 'armoney-kafka-test-' + marker['project'].removeprefix('armoney-replicated-test-') + '_kafka'
        need((name.startswith(marker['project'] + '_') or name == sibling) and re.fullmatch('[a-f0-9]{64}', identity))


class Quota:
    """Actual bounded RESP2 over verified TLS; no retries after uncertain commands."""
    def __init__(self, config, admin=False, capacity=False):
        need(set(config) == {'host', 'port', 'ca', 'cert', 'key', 'username', 'password_file'})
        need(config['host'] == 'redis-quota' and config['port'] == 6379)
        need(type(admin)is bool and type(capacity)is bool and not(admin and capacity))
        need(config['username'] == ('replica-proof-admin' if admin else 'replica-proof-capacity' if capacity else 'replica-proof-observer'))
        files = {key: private_file(config[key]) for key in ('ca', 'cert', 'key', 'password_file')}
        context = ssl.create_default_context(cafile=str(files['ca']))
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(str(files['cert']), str(files['key']))
        self.socket = context.wrap_socket(socket.create_connection(('redis-quota', 6379), timeout=2), server_hostname='redis-quota')
        need(self.socket.version() == 'TLSv1.3')
        self.stream = self.socket.makefile('rb')
        need(self.command('AUTH', config['username'], files['password_file'].read_text().strip()) == 'OK')

    def read(self, depth=0):
        need(depth <= 3)
        line = self.stream.readline(4097)
        need(line.endswith(b'\r\n') and len(line) <= 4096)
        kind, value = line[:1], line[1:-2]
        if kind == b'+': return value.decode('ascii')
        if kind == b'-':
            code = value.split(b' ', 1)[0].decode('ascii')
            need(re.fullmatch('[A-Z_]{1,64}', code))
            raise QuotaRejected(code)
        if kind == b':': return int(value)
        if kind == b'$':
            size = int(value)
            if size == -1: return None
            need(0 <= size <= 8192)
            data = self.stream.read(size + 2)
            need(len(data) == size + 2 and data.endswith(b'\r\n'))
            return data[:-2].decode('ascii')
        if kind == b'*':
            size = int(value)
            need(0 <= size <= 16)
            return [self.read(depth + 1) for _ in range(size)]
        raise Failed('Malformed quota reply')

    def command(self, *values):
        encoded = [str(value).encode('ascii') for value in values]
        need(len(encoded) <= 16 and sum(map(len, encoded)) <= 32768)
        payload = b'*' + str(len(encoded)).encode() + b'\r\n'
        payload += b''.join(b'$' + str(len(value)).encode() + b'\r\n' + value + b'\r\n' for value in encoded)
        self.socket.sendall(payload)
        return self.read()

    def close(self):
        self.stream.close()
        self.socket.close()


class Run:
    load_private = staticmethod(load)
    def __init__(self, marker, model, credentials, metrics=None, edge=None):
        self.marker, self.model, self.credentials = marker, model, credentials
        self.started = time.monotonic()
        self.samples = []
        self.source_images = set()
        self.archive_sha256 = None
        self.metrics_key = None
        self.active_bootstrap = marker['quota_bootstrap']
        self.edge_context = None
        if edge is not None:
            edge_contract(edge)
            self.edge_context = ssl.create_default_context(cafile=str(private_file(edge['ca_file'])))
            self.edge_context.minimum_version = ssl.TLSVersion.TLSv1_3
            need(self.edge_context.check_hostname and self.edge_context.verify_mode == ssl.CERT_REQUIRED)
        if metrics is not None:
            need(set(metrics) == {'key'} and isinstance(metrics['key'], str))
            need(32 <= len(metrics['key']) <= 256 and all(32 < ord(c) < 127 for c in metrics['key']))
            self.metrics_key = metrics['key']
            for service in ('app-gateway', 'gateway-g2', 'wallet-service', 'wallet-b'):
                need(model['services'][service]['environment'].get('INTERNAL_METRICS_KEY') == self.metrics_key)
            for service in model['services'].values():
                need(all(value != self.metrics_key for key, value in service.get('environment', {}).items()
                         if key.endswith('_KEY') and key != 'INTERNAL_METRICS_KEY'))

    def command(self, args, data=None, timeout=30):
        result = subprocess.run(args, input=data, text=True, capture_output=True, timeout=timeout)
        need(result.returncode == 0)
        return result.stdout

    def managed_edge_origins(self):
        """Actual TLS SNI/HTTP Host matrix on the two fixed private listeners."""
        need(self.edge_context is not None)
        results=[]
        for port,origin in ((443,'replica.fixture.local'),(8443,'fixture.local')):
            for sni in ('replica.fixture.local','fixture.local'):
                for authority in ('replica.fixture.local','fixture.local'):
                    connection=http.client.HTTPSConnection(sni,8443,context=self.edge_context,timeout=20)
                    try:
                        connection.sock=self.edge_context.wrap_socket(socket.create_connection(('edge',port),timeout=20),server_hostname=sni)
                        connection.request('GET','/v1/auth/me',headers={'Host':authority+':8443',
                            'Authorization':'Bearer '+self.credentials['sender']['tokens'][0]})
                        response=connection.getresponse();raw=response.read(65537);need(len(raw)<=65536)
                        expected=200 if sni==authority==origin else 404
                        need(response.status==expected)
                        if expected==200:need(http_body(response.status,raw)['id']==self.credentials['sender']['identity_id'])
                        results.append({'private_port':port,'sni':sni,'authority':authority,'status':response.status})
                    finally:connection.close()
        return results

    def docker(self, *args, data=None, timeout=30):
        return self.command(['docker', '--host', HOST, *args], data, timeout)

    def inventory(self):
        qa_service('OTHER')
        need(self.docker('info', '--format', '{{.ID}}').strip() == self.marker['daemon_id'])
        ids = self.docker('ps', '-aq', '--no-trunc', '--filter', 'label=com.docker.compose.project=' + self.marker['project']).split()
        need(set(ids) == set(self.marker['resources']['containers'].values()))
        for service, identity in self.marker['resources']['containers'].items():
            qa_service(service)
            row = json.loads(self.docker('inspect', identity))[0]
            need(row['Id'] == identity and row['Image'] == self.marker['images'][service])
            if service in set(PRIMARY + SECONDARY + ('sso-service', 'replica-proof-probe','sso-auth-peer','production-controller','sms-sandbox','rpc-probe')) and row['Image'] not in self.source_images:
                image = json.loads(self.docker('image', 'inspect', row['Image']))[0]
                labels = image['Config'].get('Labels') or {}
                need(labels.get('io.armoney.replica.source-revision') == self.marker['source_revision'])
                archive = labels.get('io.armoney.replica.source-archive-sha256', '')
                need(re.fullmatch('[a-f0-9]{64}', archive))
                need(self.archive_sha256 is None or archive == self.archive_sha256)
                self.archive_sha256 = archive
                self.source_images.add(row['Image'])
            need(row['Config']['Labels'].get('com.docker.compose.project') == self.marker['project'])
            need(row['Config']['Labels'].get('com.docker.compose.service') == service)
            if service in DATABASES:
                configured = self.model['services'][service]['environment']
                actual = dict(value.split('=', 1) for value in row['Config']['Env'])
                owning_database_contract(service, configured, actual, self.marker['resources']['containers'])
            need(not row['HostConfig'].get('Privileged') and not row['HostConfig'].get('PortBindings'))
            need(not row['HostConfig'].get('Devices') and not row['HostConfig'].get('VolumesFrom'))
            need(row['HostConfig'].get('NetworkMode') not in ('host', 'none'))
            if service in ('fault-gateway', 'fault-assistant'):
                target = 'app-gateway' if service == 'fault-gateway' else 'ai-assistant-service'
                need(row['HostConfig']['NetworkMode'] == 'container:' + self.marker['resources']['containers'][target])
                need(row['HostConfig'].get('CapAdd') in (['NET_ADMIN'],['CAP_NET_ADMIN']) and row['HostConfig'].get('CapDrop') == ['ALL'])
                need(row['HostConfig'].get('ReadonlyRootfs') is True and not row['HostConfig'].get('Binds'))
                need(row['Config'].get('User') in ('0', '0:0'))
                need(set(row['HostConfig'].get('Tmpfs', {})) == {'/var/lib/docker'})
                need(row['Config']['Entrypoint'] == ['/bin/sh'] and row['Config']['Cmd'] == ['-ec', 'exec sleep 2100'])
                need(all(mount['Type'] == 'tmpfs' and mount['Destination'] == '/var/lib/docker' for mount in row['Mounts']))
                image = json.loads(self.docker('image', 'inspect', row['Image']))[0]
                need('docker@sha256:3f3c01aaaebf7cce837356b688b7c059a4749f10bd7660dec7c58fc454a283f0' in image.get('RepoDigests', []))
            else:
                need(not row['HostConfig'].get('CapAdd'))
            need(set(row['NetworkSettings']['Networks']) <= set(self.marker['resources']['networks']))
            for mount in row['Mounts']:
                if mount['Type'] == 'volume':
                    need(mount['Name'] in self.marker['resources']['volumes'])
                elif mount['Type'] == 'bind':
                    configured = [v for v in self.model['services'][service].get('volumes', [])
                                  if v['type'] == 'bind' and v['source'] == mount['Source'] and v['target'] == mount['Destination']]
                    need(len(configured) == 1)
                    if service == 'replica-proof-probe' and mount['RW']:
                        need(mount['Source'] == mount['Destination'])
                        need(mount['Source'] in ('/run/inner-docker/docker.sock', '/artifacts/replicas'))
                        path = Path(mount['Source'])
                        need(path == path.resolve(strict=True) and not path.is_symlink())
                        info = path.stat()
                        need(info.st_uid == os.geteuid())
                        if mount['Source'].endswith('.sock'):
                            need(stat.S_ISSOCK(info.st_mode))
                        else:
                            need(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) & 0o077 == 0)
                    else:
                        need(not mount['RW'] and mount['Source'].startswith('/work/'))
                        need(configured[0].get('read_only') is True)
                else:
                    need(mount['Type'] == 'tmpfs')
        qa_service('OTHER')
        for name, expected in self.marker['resources']['networks'].items():
            row = json.loads(self.docker('network', 'inspect', name))[0]
            network_project = self.marker['project'] if name.startswith(self.marker['project'] + '_') else name.removesuffix('_kafka')
            need(row['Id'] == expected and row['Labels'].get('com.docker.compose.project') == network_project)
            need(row['Driver'] == 'bridge' and row['Scope'] == 'local')
            if name == self.marker['project'] + '_bank':
                need(row.get('Internal') is True)
        for name, expected in self.marker['resources']['volumes'].items():
            row = json.loads(self.docker('volume', 'inspect', name))[0]
            need(row['Labels'].get('com.docker.compose.project') == self.marker['project'])
            need(row['Driver'] == 'local' and row['Scope'] == 'local' and not row.get('Options'))
            need(row['CreatedAt'] == expected['created_at'])

    def sql(self, service, statement):
        need(service in ('ledger-db', 'payment-db'))
        self.inventory()  # Includes exact owning DB identity immediately before SQL.
        env = self.model['services'][service]['environment']
        need(env['POSTGRES_DB'] == 'bank' and env['POSTGRES_USER'] == 'bank')
        return self.docker('exec', '-i', self.marker['resources']['containers'][service],
                           'psql', '-X', '-qAt', '-U', 'bank', '-d', 'bank', '-v', 'ON_ERROR_STOP=1',
                           data=statement).strip()

    def http(self, gateway, method, path, token, body=None, key=None, deadline=None, financial_io=None, replay_wait=False, quota_observation=None):
        need(gateway in ('gateway-g1', 'gateway-g2', 'edge'))
        timeout=20
        if (replay_wait is True and gateway=='edge' and method=='POST' and path=='/v1/payments'
                and getattr(_QA_CONTEXT,'phase','OTHER')=='FINANCIAL'
                and getattr(self,'marker',{}).get('capabilities',{}).get('managed_sso') is True
                and type(financial_io)is dict and set(financial_io)=={'attempt','case_deadline','lease_deadline','global_deadline'}
                and financial_io_context(financial_io['attempt'],financial_io['case_deadline'],financial_io['lease_deadline'],financial_io['global_deadline']) is not None
                and all(financial_io[k] is not None for k in ('case_deadline','lease_deadline','global_deadline'))):
            timeout=30
            deadline=min(deadline if deadline is not None else financial_io['case_deadline'],financial_io['case_deadline'],financial_io['lease_deadline']-2,financial_io['global_deadline'])
        if deadline is not None:
            remaining=deadline-time.monotonic();need(remaining>0);timeout=min(timeout,remaining)
        headers = {'Content-Type': 'application/json'}
        if token is not None:
            headers['Authorization'] = 'Bearer ' + token
        if key is not None:
            headers['Idempotency-Key'] = key
        if gateway == 'edge':
            need(self.edge_context is not None)
            need(path.startswith('/') and not path.startswith('//') and '\r' not in path and '\n' not in path)
            headers['Host'] = 'replica.fixture.local:8443'
            connection = EdgeConnection('replica.fixture.local', 8443, timeout=timeout, context=self.edge_context)
            start = time.monotonic();io_stage='REQUEST_WRITE';io_status=None;io_primary=None
            try:
                connection.request(method, path, body=None if body is None else json.dumps(body).encode(), headers=headers)
                io_stage='RESPONSE_HEADERS'
                response = connection.getresponse()
                io_stage='RESPONSE_BODY';io_status=response.status
                raw = response.read(65537)
                need(len(raw) <= 65536)
                return response.status, http_body(response.status, raw)
            except (Exception,KeyboardInterrupt)as error:
                if financial_io is not None and gateway=='edge' and method=='POST' and path=='/v1/payments' and getattr(_QA_CONTEXT,'phase','OTHER')=='FINANCIAL':
                    try:
                        witness=financial_io_failure(error,financial_io,io_stage,io_status,timeout,start,time.monotonic())
                        if witness is not None:error.qa_financial_io=witness;error.qa_context={'phase':'FINANCIAL','service':'edge'};io_primary=error
                    except (Exception,KeyboardInterrupt):pass
                raise
            finally:
                if io_primary is None:
                    connection.close()
                    self.samples.append(time.monotonic() - start)
                else:
                    try:connection.close()
                    except (Exception,KeyboardInterrupt):io_primary.qa_financial_io['close_failed']=True
                    try:self.samples.append(time.monotonic() - start)
                    except (Exception,KeyboardInterrupt):pass
        request = urllib.request.Request('http://' + gateway + ':8080' + path,
                    data=None if body is None else json.dumps(body).encode(), headers=headers, method=method)
        start = time.monotonic()
        try:
            response = urllib.request.build_opener(NoRedirect).open(request, timeout=timeout)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            if (type(quota_observation)is dict and not quota_observation and gateway in ('gateway-g1','gateway-g2')
                    and method=='POST' and path=='/v1/assistant/messages' and getattr(_QA_CONTEXT,'phase','OTHER')=='ASSISTANT_QUOTA'):
                header=response.headers.get('Retry-After')
                quota_observation['retry_after']=int(header) if type(header)is str and re.fullmatch('[0-9]{1,4}',header) and int(header)<=3600 else None
            raw = response.read(65537)
            need(len(raw) <= 65536)
            result = response.status, http_body(response.status, raw)
        self.samples.append(time.monotonic() - start)
        return result

    def owner_pair(self, role='sender', deadline=None, scope='BOTH_UP', minimum=22, fresh=False):
        leases=getattr(self,'owner_leases',None)
        if leases is None:return None
        return leases.acquire(role,deadline,scope,minimum) if fresh else leases.lease(role,deadline,scope,minimum)

    def owner_http(self, gateway, method, path, role='sender', slot=0, body=None, key=None, deadline=None, lease=None, pace=False, io_attempt=None, quota_observation=None):
        leases=getattr(self,'owner_leases',None)
        if leases is None:
            options={}
            if io_attempt is not None:
                context=financial_io_context(io_attempt,deadline,None,None)
                if context is not None:options['financial_io']=context
            return self.http(gateway,method,path,self.credentials[role]['tokens'][slot],body,key,**options)
        selected=self.owner_pair(role,deadline) if lease is None else lease
        need(selected['role']==role)
        if lease is None or pace:leases.before_request(min(leases.end(deadline),selected['expires_at']))
        token,end=leases.token(selected,slot,deadline)
        options={}
        if io_attempt is not None:
            context=financial_io_context(io_attempt,deadline,selected['expires_at'],leases.deadline)
            if context is not None:
                options['financial_io']=context
                if role=='sender':options['replay_wait']=True
        if (type(quota_observation)is dict and not quota_observation and role=='sender'
                and getattr(self,'marker',{}).get('capabilities',{}).get('managed_sso') is True
                and gateway in ('gateway-g1','gateway-g2') and method=='POST' and path=='/v1/assistant/messages'
                and getattr(_QA_CONTEXT,'phase','OTHER')=='ASSISTANT_QUOTA'):
            options['quota_observation']=quota_observation
        result=self.http(gateway,method,path,token,body,key,deadline=end,**options)
        if method=='GET' and result[0]==200:leases.observe(role,path,result[1])
        return result

    def owner_sessions(self):
        if getattr(self,'owner_leases',None) is None:return self.sessions()
        for role in ('sender','recipient'):self.owner_pair(role)
        # Acquisition validates both real Auth nodes and both gateways against original owners.

    def sessions(self):
        need(set(self.credentials) == {'sender', 'recipient'})
        need(self.credentials['sender']['identity_id'] != self.credentials['recipient']['identity_id'])
        need(self.credentials['sender']['wallet_id'] != self.credentials['recipient']['wallet_id'])
        need(self.credentials['sender']['phone_number'] != self.credentials['recipient']['phone_number'])
        for role in ('sender', 'recipient'):
            fixture = self.credentials[role]
            need(set(fixture) == {'identity_id', 'phone_number', 'wallet_id', 'tokens'})
            canonical(fixture['identity_id']); canonical(fixture['wallet_id'])
            need(re.fullmatch(r'\+9715[024568][0-9]{7}', fixture['phone_number']))
            need(len(fixture['tokens']) == (2 if role == 'sender' else 1))
            need(len(set(fixture['tokens'])) == len(fixture['tokens']))
            for token in fixture['tokens']:
                need(isinstance(token, str) and 16 <= len(token) <= 4096)
                for gateway in ('gateway-g1', 'gateway-g2'):
                    status, body = self.http(gateway, 'GET', '/v1/auth/me', token)
                    need(status == 200 and body['id'] == fixture['identity_id'])

    def negative_payment_effects(self, owner, key):
        owner=canonical(owner);need(type(key)is str and re.fullmatch('[a-f0-9]{32}',key))
        need(self.sql('payment-db',f"SELECT count(*) FROM payments WHERE requester_id='{owner}' AND idempotency_key='{key}';")=='0')
        snapshots=[]
        for service in ('payment-db','ledger-db'):
            value=json.loads(self.sql(service,NEGATIVE_EFFECT_QUERIES[service]))
            need(type(value)is list and len(value)==len(NEGATIVE_EFFECT_TABLES[service])and all(type(rows)is list for rows in value))
            snapshots.append(value)
        return snapshots

    def negative_payment_response(self, code, body, scope, before, owner, key):
        try:
            if scope=='SELF_RECIPIENT':need(code==400)
            else:
                need(scope=='FOREIGN_SOURCE_WALLET');need(code==404)
            need(self.negative_payment_effects(owner,key)==before)
        except Failed as error:
            kind=body.get('error')if type(body)is dict and 'error'in body else None
            kind='ABSENT'if type(body)is not dict or 'error'not in body else kind if type(kind)is str and kind in NEGATIVE_PAYMENT_ERRORS[:-2]else'OTHER'
            witness=validated_negative_response({'scope':scope,'status':code if type(code)is int and 100<=code<=599 else None,'error_code':kind})
            if witness is not None:error.qa_negative_response=witness;error.qa_context={'phase':'FINANCIAL','service':'gateway-g2'}
            raise

    def negative_payment_requests(self, sender, recipient, payload, key):
        # Same requester/key must remain completely unreserved for the later legitimate reverse transfer.
        before=self.negative_payment_effects(recipient['identity_id'],key)
        code,body=self.owner_http('gateway-g2','POST','/v1/payments',role='recipient',body=payload,key=key)
        self.negative_payment_response(code,body,'SELF_RECIPIENT',before,recipient['identity_id'],key)
        foreign=dict(payload,recipient_id=sender['identity_id'],recipient_phone=sender['phone_number'])
        code,body=self.owner_http('gateway-g2','POST','/v1/payments',role='recipient',body=foreign,key=key)
        self.negative_payment_response(code,body,'FOREIGN_SOURCE_WALLET',before,recipient['identity_id'],key)

    def financial(self):
        need(self.edge_context is not None)
        self.owner_sessions()
        sender, recipient = self.credentials['sender'], self.credentials['recipient']
        tokens = sender['tokens']
        status, body = self.owner_http('gateway-g1', 'GET', '/v1/wallets')
        need(status == 200)
        wallet = next(w for w in body['wallets'] if w['id'] == sender['wallet_id'])
        need(wallet['currency'] == 'AED' and wallet['status'] == 'ACTIVE' and wallet['provisioning_status'] == 'READY')
        need(wallet['owner_id'] == sender['identity_id'])
        account = canonical(wallet['ledger_account_id'])
        for fixture in (sender, recipient):
            code, balance = self.owner_http('gateway-g1', 'GET', '/v1/wallets/' + canonical(fixture['wallet_id']) + '/balance', role='sender' if fixture is sender else 'recipient')
            need(code == 200 and balance['currency'] == 'AED' and balance['balance_minor'] == 0)
        # Sole financial fixture: explicit clearing counterpart, immutable production transfer/triggers.
        clearing, clearing_wallet, funding = (str(uuid.uuid4()) for _ in range(3))
        self.sql('ledger-db', f"BEGIN; INSERT INTO accounts(id,wallet_id,currency,account_kind) VALUES ('{clearing}','{clearing_wallet}','AED','CLEARING'); INSERT INTO transfers(payment_id,debit_account_id,credit_account_id,currency,amount_minor) VALUES ('{funding}','{clearing}','{account}','AED',10000); COMMIT;")
        payload = {'source_wallet_id': sender['wallet_id'], 'recipient_id': recipient['identity_id'],
                   'recipient_phone': recipient['phone_number'], 'currency': 'AED', 'amount_minor': 125}
        key = uuid.uuid4().hex
        def admit(index):
            code, payment = self.owner_http('edge', 'POST', '/v1/payments', slot=index % 2, body=payload, key=key, lease=admission_lease)
            need(code in (200, 202))
            return canonical(payment['id'])
        self.inventory()
        stopped = self.marker['resources']['containers']['payment-b']
        ledgers = [self.marker['resources']['containers'][name] for name in ('ledger-service', 'ledger-b')]
        # Authoritative handlers are stopped first: admission must remain durably
        # pending, so stopping Payment B cannot accidentally test an already completed transfer.
        try:
            self.docker('stop', '--time', '35', *ledgers, timeout=60)
            admission_lease=self.owner_pair('sender',minimum=32)
            before_edge = self.snapshots(('gateway-g1', 'gateway-g2'))
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                payments = list(pool.map(admit, range(4)))
            after_edge = self.snapshots(('gateway-g1', 'gateway-g2'))
            edge_deltas = {alias: sum(row['started_attempts'] - before_edge[alias][name]['started_attempts']
                                     for name, row in rows.items() if name.startswith('payment/'))
                           for alias, rows in after_edge.items()}
            need(all(value > 0 for value in edge_deltas.values()) and sum(edge_deltas.values()) == 4)
            payment_b_starts = sum(rows['payment/payment-b:9090']['started_attempts'] - before_edge[alias]['payment/payment-b:9090']['started_attempts']
                                   for alias, rows in after_edge.items())
            need(payment_b_starts > 0)
            need(len(set(payments)) == 1)
            payment = payments[0]
            code, pending = self.owner_http('gateway-g1', 'GET', '/v1/payments/' + payment)
            need(code == 200 and pending['status'] == 'PENDING')
            need(self.sql('payment-db', f"SELECT transport_mode FROM payments WHERE id='{payment}';") == 'KAFKA')
            need(self.sql('ledger-db', f"SELECT count(*) FROM transfers WHERE payment_id='{payment}';") == '0')
            self.inventory()
            self.docker('stop', '--time', '35', stopped, timeout=45)
            deadline = time.monotonic() + 180
            replay_attempt=0
            while True:
                replay_attempt+=1
                code, replay = self.owner_http('edge', 'POST', '/v1/payments', slot=1, body=payload, key=key, deadline=deadline, io_attempt=replay_attempt)
                need(code in (200, 202, 503))
                if code != 503:
                    need(canonical(replay['id']) == payment)
                    break
                need(time.monotonic() < deadline)
                time.sleep(0.25)
            need(replay['status'] == 'PENDING')
            self.inventory()
            self.docker('start', *ledgers)
            while True:
                code, state = self.owner_http('gateway-g2', 'GET', '/v1/payments/' + payment, slot=1, deadline=deadline)
                need(code in (200, 503))
                if code == 200 and state['status'] == 'COMPLETED':
                    break
                need(code != 200 or state['status'] == 'PENDING')
                need(time.monotonic() < deadline)
                time.sleep(0.25)
        finally:
            self.inventory()
            self.docker('start', stopped, *ledgers)
        code, _ = self.owner_http('gateway-g1', 'POST', '/v1/payments', body=dict(payload, amount_minor=126), key=key)
        need(code == 409)
        code, _ = self.owner_http('gateway-g2', 'GET', '/v1/wallets/' + sender['wallet_id'] + '/balance', role='recipient')
        need(code == 404)
        self.negative_payment_requests(sender,recipient,payload,key)
        # Source IDs are canonical, generated or round-tripped; no arbitrary SQL fragments enter here.
        need(self.sql('ledger-db', f"SELECT count(*) FROM transfers WHERE payment_id='{payment}';") == '1')
        need(self.sql('ledger-db', f"SELECT count(*) FROM transfers WHERE payment_id='{payment}' AND currency='AED' AND amount_minor=125;") == '1')
        need(self.sql('ledger-db', f"SELECT count(*)||':'||sum(amount_minor)::text FROM postings WHERE payment_id='{payment}' AND currency='AED';") == '2:0')
        need(self.sql('ledger-db', 'SELECT coalesce(sum(amount_minor),0) FROM postings;') == '0')
        need(self.sql('ledger-db', 'SELECT count(*) FROM accounts a WHERE a.balance_minor<>coalesce((SELECT sum(p.amount_minor) FROM postings p WHERE p.account_id=a.id),0);') == '0')
        need(self.sql('payment-db', f"SELECT count(*) FROM notifications WHERE payment_id='{payment}';") == '2')
        sender_id, recipient_id = canonical(sender['identity_id']), canonical(recipient['identity_id'])
        need(self.sql('payment-db', f"SELECT count(*) FROM notifications WHERE payment_id='{payment}' AND amount_minor=125 AND ((owner_id='{sender_id}' AND type='PAYMENT_COMPLETED') OR (owner_id='{recipient_id}' AND type='PAYMENT_RECEIVED'));") == '2')
        need(self.sql('ledger-db', f"SELECT count(*) FROM ledger_result_outbox WHERE payment_id='{payment}';") == '1')
        outgoing = json.loads(self.sql('ledger-db', f"SELECT json_build_object('event_id',event_id,'hash',payload_hash,'event_text',convert_from(event_bytes,'UTF8')) FROM ledger_result_outbox WHERE payment_id='{payment}';"))
        event_id = canonical(outgoing['event_id'])
        envelope = json.loads(outgoing['event_text'])
        need(re.fullmatch('[a-f0-9]{64}', outgoing['hash']))
        need(hashlib.sha256(outgoing['event_text'].encode()).hexdigest() == outgoing['hash'])
        need(envelope['event_id'] == event_id and envelope['payment_id'] == payment and envelope['message_type'] == 'TransferResult')
        need(envelope['saga_id'] == payment and envelope['producer'] == 'ledger-service' and envelope['schema_version'] == 1)
        need(envelope['payload']['requester_id'] == sender_id and envelope['payload']['outcome'] == 'POSTED')
        need(envelope['payload']['currency'] == 'AED' and envelope['payload']['amount_minor'] == 125)
        debit, credit = canonical(envelope['payload']['debit_account_id']), canonical(envelope['payload']['credit_account_id'])
        need(self.sql('ledger-db', f"SELECT count(*) FROM transfers WHERE payment_id='{payment}' AND debit_account_id='{debit}' AND credit_account_id='{credit}';") == '1')
        command_id = canonical(envelope['causation_id'])
        correlation_id = canonical(envelope['correlation_id'])
        need(self.sql('payment-db', f"SELECT count(*) FROM payment_sagas WHERE payment_id='{payment}' AND state='COMPLETED' AND result_event_id='{event_id}' AND command_event_id='{command_id}' AND correlation_id='{correlation_id}';") == '1')
        need(self.sql('payment-db', f"SELECT count(*) FROM payment_message_inbox WHERE handler='payment-ledger-result-v1' AND payment_id='{payment}' AND event_id='{event_id}' AND payload_hash='{outgoing['hash']}' AND disposition='APPLIED';") == '1')
        need(self.sql('payment-db', f"SELECT count(*) FROM payment_message_inbox WHERE payment_id='{payment}' AND disposition='APPLIED';") == '1')
        need(self.sql('payment-db', f"SELECT count(*) FROM payment_message_outbox WHERE payment_id='{payment}' AND message_type='PostTransfer' AND event_id='{command_id}';") == '1')
        # The same client key is a distinct legitimate command for the other owner.
        reverse = {'source_wallet_id': recipient['wallet_id'], 'recipient_id': sender['identity_id'],
                   'recipient_phone': sender['phone_number'], 'currency': 'AED', 'amount_minor': 1}
        code, other = self.owner_http('edge', 'POST', '/v1/payments', role='recipient', body=reverse, key=key)
        need(code in (200, 202))
        other_id = canonical(other['id'])
        need(other_id != payment)
        other_deadline=time.monotonic()+180
        def other_completed():
            status, body = self.owner_http('edge', 'GET', '/v1/payments/' + other_id, role='recipient', deadline=other_deadline)
            need(status == 200)
            need(body['status'] in ('PENDING', 'COMPLETED'))
            return body['status'] == 'COMPLETED'
        self.wait(other_completed, 180)
        need(self.sql('payment-db', f"SELECT count(*) FROM payments WHERE (id='{payment}' AND requester_id='{sender_id}') OR (id='{other_id}' AND requester_id='{recipient_id}');") == '2')
        need(self.sql('ledger-db', f"SELECT count(*) FROM transfers WHERE payment_id='{other_id}' AND amount_minor=1 AND currency='AED';") == '1')
        need(self.sql('ledger-db', f"SELECT count(*)||':'||sum(amount_minor)::text FROM postings WHERE payment_id='{other_id}';") == '2:0')
        for fixture, expected_balance in ((sender, 9876), (recipient, 124)):
            code, balance = self.owner_http('edge', 'GET', '/v1/wallets/' + fixture['wallet_id'] + '/balance', role='sender' if fixture is sender else 'recipient')
            need(code == 200 and balance['currency'] == 'AED' and balance['balance_minor'] == expected_balance)
        code, rejection = self.owner_http('gateway-g1', 'POST', '/v1/payments', body=dict(payload, amount_minor=20000), key=uuid.uuid4().hex)
        need(code in (200, 202))
        rejected_id = canonical(rejection['id'])
        decline_deadline=time.monotonic()+180
        def declined():
            status, body = self.owner_http('gateway-g2', 'GET', '/v1/payments/' + rejected_id, slot=1, deadline=decline_deadline)
            need(status == 200)
            if body['status'] == 'PENDING': return False
            need(body['status'] == 'REJECTED' and body['rejection_reason'] == 'INSUFFICIENT_FUNDS')
            return True
        self.wait(declined, 180)
        need(self.sql('ledger-db', f"SELECT count(*) FROM transfers WHERE payment_id='{rejected_id}';") == '0')
        need(self.sql('payment-db', f"SELECT count(*) FROM notifications WHERE payment_id='{rejected_id}';") == '1')
        need(self.sql('payment-db', f"SELECT count(*) FROM notifications WHERE payment_id='{rejected_id}' AND owner_id='{sender_id}' AND type='PAYMENT_REJECTED';") == '1')
        need(self.sql('ledger-db', 'SELECT coalesce(sum(amount_minor),0) FROM postings;') == '0')
        need(self.sql('ledger-db', 'SELECT count(*) FROM accounts a WHERE a.balance_minor<>coalesce((SELECT sum(p.amount_minor) FROM postings p WHERE p.account_id=a.id),0);') == '0')
        return {'two_public_gateways': True, 'two_real_auth_tokens_same_owner': True,
                'real_edge_tls_ingress_both_gateway_dispatch_deltas': edge_deltas,
                'edge_admission_no_extra_payment_client_dispatch': True,
                'edge_uncertain_upstream_wire_retry': 'NOT_CLAIMED',
                'stable_requester_key_payload_payment': True, 'one_balanced_transfer': True,
                'all_account_projections_reconciled': True, 'kafka_result_event_confirmed': True,
                'one_ledger_result_event_matches_applied_payment_inbox_and_saga': True,
                'legitimate_other_owner_same_key_distinct_payment': True,
                'payment_b_client_start_delta': payment_b_starts,
                'payment_b_winning_admission_instance': 'NOT_CLAIMED',
                'new_accounts_start_zero': True, 'foreign_wallet_rejected': True,
                'self_recipient_invalid_request_rejected': True, 'negative_payment_and_ledger_effects_unchanged': True,
                'insufficient_funds_no_posting_sender_notice_only': True,
                'fault_window': 'both ledger handlers stopped before durable PENDING; Payment B stopped before ledger recovery'}

    def edge_closure(self):
        need(self.edge_context is not None)
        sender = self.credentials['sender']
        closure_lease=self.owner_pair('sender',minimum=32)
        ordinary=sender['tokens'][0] if closure_lease is None else self.owner_leases.token(closure_lease,0)[0]
        paths = ('/internal/rpc-pools', '/internal/metrics', '/v1/internal/rpc-pools',
                 '/v1/internal/assistant/wallets', '/v1/internal/assistant/payments/page',
                 '/v1/internal/assistant/wallets/' + canonical(sender['wallet_id']) + '/balance',
                 '/v1/internal/identities/' + canonical(sender['identity_id']) + '/sms-contact')
        for path in paths:
            for token in (None, ordinary):
                code, _ = self.http('edge', 'GET', path, token)
                need(code in (401, 403, 404, 405))
        return {'private_paths_checked': len(paths), 'ordinary_bearer_cannot_access_private_routes': True,
                'metrics_not_exposed_at_edge': True}

    def capacity(self, config):
        self.inventory()
        quota = self.quota(config,capacity=True)
        try:
            # Wait for a real Redis window boundary; never rewrite/reset counters.
            seconds, micros = map(int, quota.command('TIME'))
            delay = 60 - seconds % 60 + 0.1
            time.sleep(delay)
            sha = hashlib.sha1((ROOT / 'app-gateway/src/main/resources/quota/v1/gate.lua').read_bytes()).hexdigest()
            key = os.urandom(32)  # Synthetic owner namespace, never an Auth credential.
            owners = [base64.urlsafe_b64encode(hmac.new(key, ('synthetic-capacity-' + str(index)).encode(), hashlib.sha256).digest()).decode().rstrip('=') for index in range(4097)]
            windows = set()
            for index, owner in enumerate(owners):
                reply = quota.command('EVALSHA', sha, 3, 'armoney:quota:v1:meta', 'armoney:quota:v1:state',
                                      'armoney:quota:v1:owners', 'ASSISTANT', owner, sha)
                need(isinstance(reply, list) and len(reply) == 3 and reply[0] == (1 if index < 4096 else 0))
                windows.add(reply[2])
            need(len(windows) == 1)
            # A retained owner still has its slot, while a new owner is denied.
            retained = quota.command('EVALSHA', sha, 3, 'armoney:quota:v1:meta', 'armoney:quota:v1:state',
                                     'armoney:quota:v1:owners', 'ASSISTANT', owners[0], sha)
            need(retained[0] == 1 and retained[2] in windows)
            need(quota.command('HLEN', 'armoney:quota:v1:owners') == 4096)
            return {'scope': 'actual_redis_tls_protocol_synthetic_owners_no_auth_claim',
                    'new_owner_allows': 4096, 'new_owner_exhausted': 1,
                    'existing_owner_retained': True, 'one_redis_authoritative_window': True}
        finally:
            quota.close()

    def public_quotas(self, config):
        self.owner_sessions()
        self.inventory()
        quota = self.quota(config)
        assistant_failure=None
        def fresh_window():
            seconds, _ = map(int, quota.command('TIME'))
            time.sleep(60 - seconds % 60 + 0.1)
        try:
            fresh_window()
            credentials = {'email': 'replica-no-account-' + uuid.uuid4().hex + '@example.invalid',
                           'password': uuid.uuid4().hex + '!Synthetic'}
            auth_status = []
            for index in range(60):
                code, _ = self.http(('gateway-g1', 'gateway-g2')[index % 2], 'POST', '/v1/auth/login', None, credentials)
                auth_status.append(code)
            before_exhausted = self.snapshots(('gateway-g1', 'gateway-g2'))
            for gateway in ('gateway-g1', 'gateway-g2'):
                code, _ = self.http(gateway, 'POST', '/v1/auth/login', None, credentials)
                auth_status.append(code)
            after_exhausted = self.snapshots(('gateway-g1', 'gateway-g2'))
            need(auth_status[:60] == [401] * 60 and auth_status[60:] == [429, 429])
            need(all(after_exhausted[alias][key]['started_attempts'] == entry['started_attempts']
                     for alias, rows in before_exhausted.items() for key, entry in rows.items() if key.startswith('auth/')))
            need(quota.command('HGET', 'armoney:quota:v1:state', 'auth_count') == '60')
            auth_witness = {'scope': 'two_public_gateways_shared_redis_credential_attempt_limit',
                            'real_auth_denials': 60, 'shared_exhausted': 2,
                            'exhausted_requests_auth_client_start_delta': 0,
                            'auth_hash_starts_per_process': 'NOT_INSTRUMENTED_NOT_CLAIMED'}
            fresh_window()
            qa_checkpoint('ASSISTANT_QUOTA')
            observations=[]
            try:
                assistant_lease=self.owner_pair('sender',minimum=32)
                tokens = self.credentials['sender']['tokens']
                managed=(getattr(self,'owner_leases',None) is not None and getattr(self,'marker',{}).get('capabilities',{}).get('managed_sso') is True)
                anchor=time.monotonic();previous_start=anchor
                if managed:
                    end=min(self.owner_leases.end(),assistant_lease['expires_at'])
                    def redis_minute():
                        remaining=end-time.monotonic();need(remaining>0)
                        quota.socket.settimeout(min(2,remaining))
                        seconds,_=map(int,quota.command('TIME'));return seconds//60
                    minute=redis_minute()
                replies = []
                for index in range(11):
                    options={};header_observation={}
                    if managed:
                        now=time.monotonic();due=previous_start+2.2;need(now<end and due<end)
                        if now<due:time.sleep(due-now)
                        now=time.monotonic();need(now<end);previous_start=now
                        options={'deadline':end,'quota_observation':header_observation}
                    started=time.monotonic()
                    code, body = self.owner_http(('gateway-g1', 'gateway-g2')[index % 2], 'POST', '/v1/assistant/messages',
                                        slot=index % 2, body={'message': 'Explain the AED minor-unit policy without account details.'}, lease=assistant_lease,**options)
                    finished=time.monotonic()
                    replies.append(code)
                    kind=body.get('error') if type(body)is dict and 'error' in body else None
                    category='ABSENT' if type(body)is not dict or 'error'not in body else kind if type(kind)is str and kind in QUOTA_RESPONSE_CODES[:-2] else 'OTHER'
                    row={'gateway':('G1','G2')[index%2],'slot':index%2,'status':code,'error_code':category}
                    if managed:row.update(retry_after=header_observation.get('retry_after'),start_ms=max(0,int((started-anchor)*1000)),end_ms=max(0,int((finished-anchor)*1000)))
                    observations.append(row)
                if managed:need(redis_minute()==minute)
                need(replies[:10] == [200] * 10 and replies[10] == 429)
                if managed:need(observations[10]['retry_after']==60)
                need(quota.command('HLEN', 'armoney:quota:v1:owners') == 1)
                need(quota.command('HVALS', 'armoney:quota:v1:owners') == ['10'])
            except (Exception,KeyboardInterrupt)as error:
                assistant_failure=error
                error.qa_quota_witness=validated_quota_witness({'scope':'ASSISTANT_OWNER_BURST','observations':observations})
                error.qa_context={'phase':'ASSISTANT_QUOTA','service':'OTHER'}
                raise
            return auth_witness, {'scope': 'two_real_auth_tokens_same_owner_two_public_gateways',
                                  'successful_turns': 10, 'shared_exhausted': 1,
                                  'owner_slots': 1, 'carrier_or_financial_claim': False}
        finally:
            if assistant_failure is None:quota.close()
            else:
                try:quota.close()
                except Exception:pass

    def quota(self, config, capacity=False):
        quota = Quota(config,capacity=True) if capacity else Quota(config)
        try:
            bootstrap = self.active_bootstrap
            need(quota.command('HGET', 'armoney:quota:v1:meta', 'boot_id') == bootstrap['boot_id'])
            need(quota.command('HGET', 'armoney:quota:v1:meta', 'not_before_us') == str(bootstrap['not_before_us']))
            sha = hashlib.sha1((ROOT / 'app-gateway/src/main/resources/quota/v1/gate.lua').read_bytes()).hexdigest()
            need(quota.command('HGET', 'armoney:quota:v1:meta', 'script_sha1') == sha)
            seconds, micros = map(int, quota.command('TIME'))
            need(seconds * 1_000_000 + micros >= bootstrap['not_before_us'])
            need(seconds // 60 > self.marker['setup_complete_redis_minute'])
            return quota
        except Exception:
            quota.close()
            raise

    def snapshots(self, aliases=('gateway-g1', 'gateway-g2', 'wallet-a', 'wallet-b'), deadline=None):
        need(self.metrics_key is not None)
        result = {}
        for alias in aliases:
            need(alias in ('gateway-g1', 'gateway-g2', 'wallet-a', 'wallet-b'))
            request = urllib.request.Request('http://' + alias + ':8080/internal/rpc-pools',
                                             headers={'X-Service-Key': self.metrics_key})
            status=None
            try:
                timeout=5
                if deadline is not None:
                    remaining=deadline-time.monotonic();need(remaining>0);timeout=min(timeout,remaining)
                with urllib.request.urlopen(request, timeout=timeout) as response:
                    status=response.status
                    need(response.status == 200)
                    raw = response.read(32769)
                    need(len(raw) <= 32768)
                    body = json.loads(raw)
                need(set(body) == {'pools'})
                need(set(body['pools']) == ({'auth', 'user', 'wallet', 'payment'} if alias.startswith('gateway') else {'ledger'}))
                rows = {}
                for name, pool in body['pools'].items():
                    need(set(pool) == {'mode', 'endpoints'} and pool['mode'] == 'balanced')
                    need(1 <= len(pool['endpoints']) <= 8)
                    for endpoint in pool['endpoints']:
                        need(set(endpoint) == {'authority', 'eligible', 'lastSuccessAgeMs', 'started_attempts', 'failed_attempts'})
                        need(type(endpoint['eligible']) is bool)
                        need(all(type(endpoint[k]) is int for k in ('lastSuccessAgeMs', 'started_attempts', 'failed_attempts')))
                        need(endpoint['lastSuccessAgeMs'] >= -1 and 0 <= endpoint['failed_attempts'] <= endpoint['started_attempts'])
                        expected = {'auth': ('auth-a:9090', 'auth-b:9090'), 'user': ('user-a:9090', 'user-b:9090'),
                                    'wallet': ('wallet-a:9090', 'wallet-b:9090'), 'payment': ('payment-a:9090', 'payment-b:9090'),
                                    'ledger': ('ledger-a:9090', 'ledger-b:9090')}[name]
                        need(endpoint['authority'] in expected)
                        key = name + '/' + endpoint['authority']
                        need(key not in rows)
                        rows[key] = endpoint
                    need({e['authority'] for e in pool['endpoints']} == set(expected))
                result[alias] = rows
            except (Exception,KeyboardInterrupt)as error:
                if deadline is not None:
                    error.qa_metrics_witness=metrics_failure(error,alias,status)
                    error.qa_context={'phase':getattr(_QA_CONTEXT,'phase','OTHER'),'service':METRICS_SERVICES[alias]}
                raise
        return result

    def wait_wallet_readmission(self, deadline=None):
        end=time.monotonic()+45
        if deadline is not None:end=min(end,deadline)
        last=None
        while True:
            try:need(time.monotonic()<end)
            except Failed as error:
                if last is not None:
                    error.qa_metrics_witness=dict(last,stage='READMISSION_DEADLINE')
                    error.qa_context={'phase':getattr(_QA_CONTEXT,'phase','OTHER'),'service':'wallet-b'}
                raise
            try:
                snapshots=self.snapshots(deadline=end)
            except (Exception,KeyboardInterrupt)as error:
                if not retry_wallet_metrics(error):
                    if type(error)is Failed and time.monotonic()>=end and last is not None:
                        error.qa_metrics_witness=dict(last,stage='READMISSION_DEADLINE');error.qa_context={'phase':getattr(_QA_CONTEXT,'phase','OTHER'),'service':'wallet-b'}
                    raise
                last=dict(error.qa_metrics_witness)
                if time.monotonic()>=end:
                    error.qa_metrics_witness=dict(last,stage='READMISSION_DEADLINE')
                    raise
            else:
                if time.monotonic()>=end:continue
                if all(e['eligible'] for rows in snapshots.values() for e in rows.values()):return
            remaining=end-time.monotonic()
            if remaining>0:time.sleep(min(.2,remaining))

    @staticmethod
    def wait(action, timeout=30):
        deadline = time.monotonic() + timeout
        while True:
            value = action()
            if value: return value
            need(time.monotonic() < deadline)
            time.sleep(0.2)

    def reads(self, count=8, stage='BOTH_UP_INITIAL', pacing=None, start_index=0, lease=None):
        sender = self.credentials['sender']
        paths = ('/v1/auth/me', '/v1/users/me', '/v1/wallets', '/v1/payments',
                 '/v1/wallets/' + canonical(sender['wallet_id']) + '/balance',
                 '/v1/wallets/' + canonical(sender['wallet_id']) + '/balance')
        for index in range(start_index,start_index+count):
            for path in paths:
                options={}
                if pacing is not None:
                    now=time.monotonic();need(now<pacing['deadline'])
                    while now<pacing['next_at']:
                        time.sleep(min(pacing['next_at']-now,pacing['deadline']-now))
                        now=time.monotonic();need(now<pacing['deadline'])
                    pacing['next_at']=now+0.5
                    options['deadline']=pacing['deadline']
                if lease is None:
                    code, body = self.http(('gateway-g1', 'gateway-g2')[index % 2], 'GET', path, sender['tokens'][index % 2], **options)
                else:
                    code, body = self.owner_http(('gateway-g1', 'gateway-g2')[index % 2], 'GET', path, slot=index % 2, lease=lease, pace=True, **options)
                try:
                    need(code == 200)
                except Failed as error:
                    # Capture only the actual failed response, never a shared last request.
                    response_code=body.get('error') if type(body) is dict and 'error' in body else None
                    response_code=('ABSENT' if type(body) is not dict or 'error' not in body else response_code if type(response_code) is str and response_code in ('service_unavailable','auth_unavailable') else 'OTHER')
                    error.qa_read_witness={'response_code':response_code,'stage':stage,'endpoint':('AUTH_ME','USER_ME','WALLETS','PAYMENTS','WALLET_BALANCE','WALLET_BALANCE')[paths.index(path)],'gateway':('G1','G2')[index % 2],'iteration':index,'status':code}
                    raise
                if pacing is not None:need(time.monotonic()<pacing['deadline'])

    def eligibility_reads(self, count, stage, pacing):
        if getattr(self,'owner_leases',None) is None:return self.reads(count,stage=stage,pacing=pacing)
        scope='PRIMARY_ONLY_OUTAGE' if stage=='SECONDARY_DOWN' else 'BOTH_UP'
        for start in range(0,count,4):
            lease=self.owner_pair('sender',deadline=pacing['deadline'],scope=scope,minimum=32,fresh=True)
            aliases=('gateway-g1','gateway-g2','wallet-a')if scope=='PRIMARY_ONLY_OUTAGE'else('gateway-g1','gateway-g2','wallet-a','wallet-b')
            before=self.snapshots(aliases)
            self.reads(4,stage=stage,pacing=pacing,start_index=start,lease=lease)
            after=self.snapshots(aliases)
            if scope=='BOTH_UP':
                need(all(after[alias][key]['started_attempts']>entry['started_attempts']for alias,rows in before.items()for key,entry in rows.items()))
            else:
                need(all(after[alias][key]['started_attempts']==entry['started_attempts']for alias,rows in before.items()for key,entry in rows.items()if '-b:'in key))

    def eligibility(self, deadline=None):
        pacing=None if deadline is None else {'deadline':deadline,'next_at':time.monotonic()}
        self.owner_sessions()
        self.wait(lambda: all(e['eligible'] for rows in self.snapshots().values() for e in rows.values()))
        before = self.snapshots()
        self.eligibility_reads(16,'BOTH_UP_INITIAL',pacing)
        after = self.snapshots()
        need(all(after[alias][key]['started_attempts'] > entry['started_attempts']
                 for alias, rows in before.items() for key, entry in rows.items()))
        stopped = [self.marker['resources']['containers'][service] for service in
                   ('auth-b', 'user-b', 'wallet-b', 'payment-b', 'ledger-b')]
        self.inventory()
        self.docker('stop', '--time', '35', *stopped, timeout=60)
        try:
            def removed():
                snapshots = self.snapshots(('gateway-g1', 'gateway-g2', 'wallet-a'))
                return snapshots if all(not entry['eligible'] and entry['lastSuccessAgeMs'] >= 5000
                    for rows in snapshots.values() for key, entry in rows.items() if '-b:' in key) else None
            removed_snapshot = self.wait(removed, 30)
            self.eligibility_reads(8,'SECONDARY_DOWN',pacing)
            stable = self.snapshots(('gateway-g1', 'gateway-g2', 'wallet-a'))
            need(all(stable[alias][key]['started_attempts'] == entry['started_attempts']
                     for alias, rows in removed_snapshot.items() for key, entry in rows.items() if '-b:' in key))
        finally:
            self.inventory()
            self.docker('start', *stopped)
        self.wait_wallet_readmission(deadline)
        before = self.snapshots()
        self.eligibility_reads(16,'READMITTED',pacing)
        after = self.snapshots()
        need(all(after[alias][key]['started_attempts'] > entry['started_attempts']
                 for alias, rows in before.items() for key, entry in rows.items()))
        return {'both_up_business_client_starts': True, 'all_five_secondaries_removed': True,
                'stale_health_age_at_least_5000ms': True, 'no_dispatch_to_ineligible_endpoints': True,
                'business_dispatch_after_readmission': True, 'scope': 'client_start_observations_not_server_execution_or_hashing'}

    def fault_config(self, config):
        need(set(config) == {'admin', 'gateways_helper', 'assistant_helper'})
        need(config['gateways_helper'] == 'fault-gateway' and config['assistant_helper'] == 'fault-assistant')
        need({'fault-gateway', 'fault-assistant'} <= set(self.marker['resources']['containers']))
        return config

    def address(self, service, suffix):
        row = json.loads(self.docker('inspect', self.marker['resources']['containers'][service]))[0]
        address = row['NetworkSettings']['Networks'][self.marker['project'] + '_' + suffix]['IPAddress']
        need(re.fullmatch(r'(?:[0-9]{1,3}\.){3}[0-9]{1,3}', address))
        need(all(int(part) <= 255 for part in address.split('.')))
        return address

    def rule(self, helper, chain, address, port, operation):
        self.inventory()
        need(helper in ('fault-gateway', 'fault-assistant') and chain in ('INPUT', 'OUTPUT'))
        need(port in (6379, 9090) and operation in ('install', 'counter', 'remove'))
        identity = self.marker['resources']['containers'][helper]
        tag = 'armoney-proof-' + self.marker['project'].removeprefix('armoney-replicated-test-')
        spec = [chain, '-p', 'tcp', '-s' if chain == 'INPUT' else '-d', address,
                '--sport' if chain == 'INPUT' else '--dport', str(port), '-m', 'comment', '--comment', tag, '-j', 'DROP']
        if operation == 'counter':
            rows = self.docker('exec', identity, 'iptables', '-w', '3', '-n', '-v', '-x', '-L', chain)
            matches = [line for line in rows.splitlines() if tag in line]
            need(len(matches) == 1)
            return int(matches[0].split()[0])
        self.docker('exec', identity, 'iptables', '-w', '3', '-I' if operation == 'install' else '-D', *spec)
        if operation == 'remove':
            rows = self.docker('exec', identity, 'iptables', '-w', '3', '-n', '-v', '-x', '-L', chain)
            need(all(tag not in line for line in rows.splitlines()))

    @staticmethod
    def no_starts(before, after, prefix='auth/'):
        return all(after[alias][key]['started_attempts'] == entry['started_attempts']
                   for alias, rows in before.items() for key, entry in rows.items() if key.startswith(prefix))

    def drain_origin(self, fault_config, quota_config):
        self.fault_config(fault_config)
        self.owner_sessions()
        quota = self.quota(quota_config)
        try:
            seconds, _ = map(int, quota.command('TIME'))
            time.sleep(60 - seconds % 60 + 0.1)
        finally:
            quota.close()
        sender = self.credentials['sender']
        token = sender['tokens'][0]
        code, expected = self.owner_http('gateway-g2', 'GET', '/v1/wallets/' + sender['wallet_id'] + '/balance')
        need(code == 200)
        helper = fault_config['assistant_helper']
        gateway = self.marker['resources']['containers']['app-gateway']
        first = None
        hold_seconds = []
        for mode in ('drain', 'origin-loss'):
            turn_lease=self.owner_pair('sender',minimum=32)
            options={}
            if turn_lease is not None:token,end=self.owner_leases.token(turn_lease,0);options['deadline']=end
            address = self.address('app-gateway', 'bank')
            installed = False
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                try:
                    # Set intent before install so a lost exec response still attempts exact removal.
                    installed = True
                    self.rule(helper, 'OUTPUT', address, 9090, 'install')
                    turn_started = time.monotonic()
                    future = pool.submit(self.http, 'gateway-g1', 'POST', '/v1/assistant/messages', token,
                                         {'message': 'What is my AED wallet balance?'}, **options)
                    self.wait(lambda: self.rule(helper, 'OUTPUT', address, 9090, 'counter') > 0, 8)
                    before = self.snapshots(('gateway-g2',))
                    self.docker('kill', '--signal', 'TERM' if mode == 'drain' else 'KILL', gateway)
                    if mode == 'drain':
                        def draining():
                            request = urllib.request.Request('http://gateway-g1:8080/health/ready')
                            try:
                                with urllib.request.urlopen(request, timeout=1) as response:
                                    return response.status == 503
                            except urllib.error.HTTPError as error:
                                return error.code == 503
                        self.wait(draining, 5)
                        need(json.loads(self.docker('inspect', gateway))[0]['State']['Running'])
                        code, _ = self.http('gateway-g1', 'GET', '/v1/auth/me', token)
                        need(code == 503)
                    self.rule(helper, 'OUTPUT', address, 9090, 'remove')
                    installed = False
                    hold_seconds.append(time.monotonic() - turn_started)
                    need(hold_seconds[-1] < 10)
                    if mode == 'drain':
                        code, body = future.result(timeout=15)
                        need(code == 200)
                        need(any(row == expected for row in body['facts']['wallets']))
                        first = True
                    else:
                        try:
                            code, _ = future.result(timeout=15)
                            need(code >= 500)
                        except (urllib.error.URLError, ConnectionError, TimeoutError):
                            pass  # Unknown transport result, never accepted as success.
                        need(self.no_starts(before, self.snapshots(('gateway-g2',)), prefix=''))
                finally:
                    if installed:
                        self.rule(helper, 'OUTPUT', address, 9090, 'remove')
                    self.inventory()
                    self.docker('start', gateway)
                    self.wait(lambda: all(e['eligible'] for e in self.snapshots(('gateway-g1',))['gateway-g1'].values()), 30)
                    self.docker('restart', self.marker['resources']['containers'][fault_config['gateways_helper']])
        code, body = self.owner_http('gateway-g2', 'POST', '/v1/assistant/messages', slot=1,
                               body={'message': 'What is my AED wallet balance?'})
        need(code == 200 and any(row == expected for row in body['facts']['wallets']))
        return {'drop_counter_callback_attempt_witness': True, 'drain_readiness_and_new_request_503': True,
                'existing_turn_completed_with_real_grounded_balance': first,
                'origin_loss_failed_closed_without_other_gateway_dispatch': True,
                'fresh_other_pair_turn_succeeded': True, 'drain_timeout_ceiling_source_seconds': 35,
                'callback_drop_hold_seconds': hold_seconds,
                'physical_35_second_timeout_exhaustion': 'NOT_CLAIMED'}

    def redis_faults(self, fault_config, quota_config):
        self.fault_config(fault_config)
        self.inventory()
        admin_config = fault_config['admin']
        admin = Quota(admin_config, admin=True)
        observer = self.quota(quota_config)
        script = (ROOT / 'app-gateway/src/main/resources/quota/v1/gate.lua').read_text()
        sha = hashlib.sha1(script.encode()).hexdigest()
        login = {'email': 'quota-fault-' + uuid.uuid4().hex + '@example.invalid',
                 'password': uuid.uuid4().hex + '!Synthetic'}
        witnesses = {}
        def denied_without_dispatch():
            before = self.snapshots(('gateway-g1', 'gateway-g2'))
            for alias in ('gateway-g1', 'gateway-g2'):
                code, _ = self.http(alias, 'POST', '/v1/auth/login', None, login)
                need(code == 503)
            need(self.no_starts(before, self.snapshots(('gateway-g1', 'gateway-g2'))))
        try:
            seconds, _ = map(int, observer.command('TIME'))
            time.sleep(60 - seconds % 60 + 0.1)
            # Explicit warmup before one uncertain operation; never retry that operation.
            code, _ = self.http('gateway-g1', 'POST', '/v1/auth/login', None, login)
            need(code == 401)
            count = int(observer.command('HGET', 'armoney:quota:v1:state', 'auth_count'))
            before = self.snapshots(('gateway-g1',))
            address = self.address('redis-quota', 'quota-admission')
            helper = fault_config['gateways_helper']
            installed = False
            try:
                installed = True
                self.rule(helper, 'INPUT', address, 6379, 'install')
                code, _ = self.http('gateway-g1', 'POST', '/v1/auth/login', None, login)
                need(code == 503)
                need(self.rule(helper, 'INPUT', address, 6379, 'counter') > 0)
                need(int(observer.command('HGET', 'armoney:quota:v1:state', 'auth_count')) == count + 1)
                need(self.no_starts(before, self.snapshots(('gateway-g1',))))
                time.sleep(0.5)
                need(int(observer.command('HGET', 'armoney:quota:v1:state', 'auth_count')) == count + 1)
                witnesses['lost_evalsha_reply_consumed_once_no_auth_dispatch_no_retry'] = True
            finally:
                if installed:
                    self.rule(helper, 'INPUT', address, 6379, 'remove')
            # Recovery is a new explicit request only after transport restoration.
            def recovered():
                code, _ = self.http('gateway-g1', 'POST', '/v1/auth/login', None, login)
                need(code in (401, 503))
                return code == 401
            self.wait(recovered, 10)
            old_memory = admin.command('CONFIG', 'GET', 'maxmemory')
            need(len(old_memory) == 2 and old_memory[0] == 'maxmemory' and old_memory[1].isdigit())
            try:
                need(admin.command('CONFIG', 'SET', 'maxmemory', '1') == 'OK')
                try:
                    admin.command('EVALSHA', sha, 3, 'armoney:quota:v1:meta', 'armoney:quota:v1:state',
                                  'armoney:quota:v1:owners', 'AUTH', '', sha)
                    raise Failed('Native Redis OOM was not observed')
                except QuotaRejected as error:
                    need(error.code == 'OOM')
                denied_without_dispatch()
                witnesses['native_redis_oom_fail_closed'] = True
                witnesses['mid_lua_partial_oom'] = 'NOT_CLAIMED'
            finally:
                need(admin.command('CONFIG', 'SET', 'maxmemory', old_memory[1]) == 'OK')
            count = observer.command('HGET', 'armoney:quota:v1:state', 'auth_count')
            need(admin.command('SCRIPT', 'FLUSH') == 'OK')
            denied_without_dispatch()
            need(observer.command('HGET', 'armoney:quota:v1:state', 'auth_count') == count)
            need(admin.command('SCRIPT', 'LOAD', script) == sha)
            need(observer.command('HGET', 'armoney:quota:v1:state', 'auth_count') == count)
            self.wait(recovered, 10)
            witnesses['noscript_no_reload_or_replay_by_request'] = True
            # These are deliberately injected invalid states, not evidence of mid-Lua OOM.
            admin.command('HSET', 'armoney:quota:v1:state', 'phase', 'ROTATING')
            denied_without_dispatch()
            witnesses['injected_partial_state_fail_closed'] = True
            admin.command('DEL', 'armoney:quota:v1:state')
            need(admin.command('SET', 'armoney:quota:v1:state', 'synthetic-wrong-type') == 'OK')
            denied_without_dispatch()
            witnesses['injected_wrong_type_fail_closed'] = True
        finally:
            observer.close()
            admin.close()
        # No live namespace reset or repair: restart owned nonpersistent Redis and initialize fresh DB0.
        self.inventory()
        redis_id = self.marker['resources']['containers']['redis-quota']
        self.docker('restart', redis_id)
        admin = None
        deadline = time.monotonic() + 15
        while admin is None:
            try: admin = Quota(admin_config, admin=True)
            except (OSError, Failed):
                need(time.monotonic() < deadline)
                time.sleep(0.2)
        try:
            need(admin.command('DBSIZE') == 0)
            need(admin.command('SCRIPT', 'LOAD', script) == sha)
            initializer = (ROOT / 'infra/replicated-runtime/initialize.lua').read_text()
            init_sha = hashlib.sha1(initializer.encode()).hexdigest()
            need(admin.command('SCRIPT', 'LOAD', initializer) == init_sha)
            def initialize(_):
                client = Quota(admin_config, admin=True)
                try:
                    try:
                        return client.command('EVALSHA', init_sha, 3, 'armoney:quota:v1:meta',
                            'armoney:quota:v1:state', 'armoney:quota:v1:owners', uuid.uuid4().hex, sha)
                    except QuotaRejected as error:
                        need(error.code == 'QUOTA_INIT_NOT_EMPTY')
                        return 'EXISTING_STATE_REFUSED'
                finally: client.close()
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                outcomes = list(pool.map(initialize, range(2)))
            winners = [value for value in outcomes if isinstance(value, list)]
            need(len(winners) == 1 and outcomes.count('EXISTING_STATE_REFUSED') == 1)
            winner = winners[0]
            need(len(winner) == 4 and winner[0] == 'INITIALIZED' and winner[3] == sha)
            not_before = int(winner[1])
            need(admin.command('HGET', 'armoney:quota:v1:meta', 'boot_id') == winner[2])
            denied_without_dispatch()  # Restart and next-minute quarantine are unavailable.
            self.active_bootstrap = dict(self.marker['quota_bootstrap'], boot_id=winner[2], not_before_us=not_before)
            while True:
                seconds, micros = map(int, admin.command('TIME'))
                if seconds * 1_000_000 + micros >= not_before: break
                time.sleep(0.2)
            witnesses['fresh_restart_concurrent_init_one_winner'] = True
            witnesses['redis_authoritative_next_minute_quarantine'] = True
        finally:
            admin.close()
        observer = self.quota(quota_config)
        observer.close()
        self.wait(recovered, 10)
        return witnesses


def main():
    def cancel(signum, frame):
        raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM, cancel)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--marker', required=True, type=Path)
    parser.add_argument('--model', required=True, type=Path)
    parser.add_argument('--sessions', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--quota', type=Path)
    parser.add_argument('--capacity-quota', type=Path)
    parser.add_argument('--metrics', type=Path)
    parser.add_argument('--faults', type=Path)
    parser.add_argument('--edge', type=Path)
    parser.add_argument('--managed', type=Path)
    parser.add_argument('--mode', choices=('available', 'financial', 'full'))
    parser.add_argument('--phase', choices=('preflight', 'financial', 'eligibility', 'public-quota', 'drain-origin', 'redis-faults', 'redis-capacity', 'legacy-complete', 'full'), default='full')
    args = parser.parse_args()
    if args.mode is not None:
        need(args.phase == 'full')  # No ambiguous combination or silent downgrade.
        args.phase = {'available': 'legacy-complete', 'financial': 'financial', 'full': 'full'}[args.mode]
    marker = load(args.marker)
    marker_contract(marker, os.environ)
    model_path = private_file(args.model)
    need(hashlib.sha256(model_path.read_bytes()).hexdigest() == marker['model_sha256'])
    for key, relative in (('gate_sha256', 'app-gateway/src/main/resources/quota/v1/gate.lua'),
                          ('init_sha256', 'infra/replicated-runtime/initialize.lua')):
        need(hashlib.sha256((ROOT / relative).read_bytes()).hexdigest() == marker['quota_bootstrap'][key])
    need(ROOT.as_posix().startswith('/work/') and os.environ.get('GITHUB_WORKSPACE') == str(ROOT))
    required_cases = list(CASES[:-1]) if args.phase == 'legacy-complete' else (['financial-failover'] if args.phase == 'financial' else list(CASES))
    result = {'schema_version': 1, 'source_revision': marker['source_revision'],
              'scope': 'available_legacy_financial_and_admission' if args.phase == 'legacy-complete' else 'legacy_public_financial_replicas',
              'cases': {case: 'NOT_RUN' for case in CASES}, 'verified': False, 'github_ci_green': False,
              'managed_sso_verified': False, 'resources_cleaned_by_runner': False,
              'cancelled': False, 'requested_phase': args.phase, 'mode': args.mode or args.phase,
              'required_cases': required_cases, 'scoped_verified': False, 'legacy_scope_verified': False,
              'full_verified': False, 'whole_issue_34_verified': False}
    need(args.output.is_absolute() and args.output.parent.resolve().as_posix().startswith('/artifacts/'))
    need(not args.output.exists() and not args.output.is_symlink())
    need(args.phase == 'preflight' or args.metrics is not None)
    need(args.phase not in ('financial', 'legacy-complete', 'full') or args.edge is not None)
    need((args.managed is not None) is (args.phase=='full'))
    need(args.phase!='full' or marker['capabilities']['managed_sso'] is True)
    if args.phase!='full':need(marker['capabilities']['managed_sso'] is False)
    run = Run(marker, load(args.model), load(args.sessions), None if args.metrics is None else load(args.metrics),
              None if args.edge is None else load(args.edge))
    qa_checkpoint('SOURCE')
    try:
        need(run.command(['git', 'rev-parse', 'HEAD']).strip() == marker['source_revision'])
        need(not run.command(['git', 'status', '--porcelain', '--untracked-files=all']).strip())
        qa_checkpoint('INVENTORY')
        run.inventory()
        if args.phase=='full':
            qa_checkpoint('MANAGED_AUTHORITY')
            spec=importlib.util.spec_from_file_location('replica_managed_witness',ROOT/'scripts/replica-managed-witness.py')
            managed=importlib.util.module_from_spec(spec);spec.loader.exec_module(managed)
            deadline=time.monotonic()+1200
            live=managed.ReplicaLive(load(args.managed),run,deadline)
            run.credentials=managed.prepare_wallets(run,live.sessions(deadline),deadline)
            run.sessions()
            result['managed_edge_origin_witnesses']=run.managed_edge_origins()
            # Real historical purpose records expire normally; test them first.
            qa_checkpoint('PURPOSE')
            result['purpose_witnesses']=managed.purpose_isolation(run,live,deadline)
            result['cases']['purpose-isolation']='PASS'
            result['managed_sso_verified']=True
            run.owner_leases=managed.OwnerLeases(live,run.credentials,deadline)
        passed='PASS' if args.phase=='full' else 'PASS_SCOPED'
        if args.phase in ('eligibility', 'legacy-complete', 'full'):
            qa_checkpoint('ELIGIBILITY')
            result['eligibility_witnesses'] = run.eligibility(deadline=deadline) if args.phase=='full' else run.eligibility()
            result['cases']['replica-eligibility'] = passed
        if args.phase in ('financial', 'legacy-complete', 'full'):
            qa_checkpoint('FINANCIAL')
            result['edge_closure_witnesses'] = run.edge_closure()
            qa_checkpoint('FINANCIAL')
            result['financial_witnesses'] = run.financial()
            result['cases']['financial-failover'] = passed
        if args.phase in ('public-quota', 'legacy-complete', 'full'):
            qa_checkpoint('AUTH_QUOTA')
            need(args.quota is not None)
            auth, assistant = run.public_quotas(load(args.quota))
            result['auth_quota_witnesses'], result['assistant_quota_witnesses'] = auth, assistant
            result['cases']['shared-auth-quota'] = passed
            result['cases']['assistant-owner-quota'] = passed
        if args.phase in ('drain-origin', 'legacy-complete', 'full'):
            qa_checkpoint('DRAIN_ORIGIN')
            need(args.quota is not None and args.faults is not None)
            result['drain_origin_witnesses'] = run.drain_origin(load(args.faults), load(args.quota))
            result['cases']['drain-and-origin'] = passed
        if args.phase in ('redis-faults', 'legacy-complete', 'full'):
            need(args.quota is not None and args.faults is not None)
            qa_checkpoint('REDIS_FAULTS')
            result['redis_fault_witnesses'] = run.redis_faults(load(args.faults), load(args.quota))
            result['cases']['redis-uncertainty'] = passed
        if args.phase in ('redis-capacity', 'legacy-complete', 'full'):
            need(args.quota is not None)
            qa_checkpoint('REDIS_CAPACITY')
            need(args.capacity_quota is not None)
            result['capacity_witnesses'] = run.capacity(load(args.capacity_quota))
            result['cases']['redis-owner-capacity'] = passed
        # Managed purpose isolation remains separate from every available scoped case.
        result['requested_phase'] = args.phase
        result['http_sample_count'] = len(run.samples)
        if run.samples:
            ordered = sorted(run.samples)
            result['http_probe_latency_seconds'] = {str(percent): ordered[math.ceil(len(ordered) * percent / 100) - 1]
                                                     for percent in (95, 99)}
        result['performance_scope'] = 'fault_inclusive_probe_latency_not_production_SLA'
        result['auth_hash_starts_per_process'] = 'NOT_INSTRUMENTED_NOT_CLAIMED'
        result['global_postgres_permits'] = 'NOT_INSTRUMENTED_NOT_CLAIMED'
        result['elapsed_seconds'] = time.monotonic() - run.started
        result['source_archive_sha256'] = run.archive_sha256
        if args.phase == 'full':
            need(full_complete(marker,result))
            qa_checkpoint('FINAL_INVENTORY')
            run.inventory()
            result.update(verified=True,full_verified=True,scope='same_topology_managed_replicas_all_eight_runtime_cases')
        if args.phase in ('legacy-complete', 'financial'):
            need(scoped_complete(args.phase, result['cases']))
            result['scoped_verified'] = True
            result['legacy_scope_verified'] = args.phase == 'legacy-complete'
    except (Exception, KeyboardInterrupt) as error:
        if isinstance(error,KeyboardInterrupt):result['cancelled'] = True
        result['failure_metadata']=failure_metadata(error)
        raise
    finally:
        if getattr(run,'owner_leases',None) is not None:
            try:result['owner_lease_witnesses']=run.owner_leases.close()
            except (Exception,KeyboardInterrupt):result['owner_lease_cleanup_status']='UNAVAILABLE'
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as stream:
            json.dump(result, stream)


if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt):
        raise SystemExit('Replica acceptance non-PASS; sanitized report may be available') from None
