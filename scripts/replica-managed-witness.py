"""Same-topology managed acceptance helpers. Tokens stay in the calling probe's memory.

No identity, grant, session or financial SQL is permitted here. The SSO profile
supplies genuine provider exchanges and historical OTP/DECISION reconstruction;
this module owns public wallet preparation and the bounded Auth A outage.
"""
import argparse
import sys
from email import policy
from email.parser import BytesParser
import importlib.util
import json
import os
from pathlib import Path
import re
import ssl
import time
import threading
import urllib.error
import urllib.request
import uuid
from html.parser import HTMLParser

ROOT = Path(__file__).resolve().parents[1]


def module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def drivers():
    fixture = ROOT / 'sso-service/provider/acceptance-fixture'
    core = module(fixture / 'test_production_provider_acceptance.py', 'replica_managed_core')
    migration = module(ROOT / 'sso-service/provider/rpc-acceptance/migration-witness.py', 'replica_migration')
    return core, migration


NATIVE_READ_STAGES=('ADMISSION','DB_ACCEPTANCE','CAPTURE','METADATA','FENCE','READY','CLOSED')
NATIVE_READ_FAILURE_KINDS=('DEADLINE','INTERRUPTED','SQL_OR_UNAVAILABLE','OTHER')
SEND_FEEDBACK_KINDS=('ACKNOWLEDGED','BRIDGE_REJECTED','VERIFICATION_UNAVAILABLE','UNKNOWN')


def first_send_feedback(page):
    """Read-only classification of the existing exact FTL paragraph/form pair.
    Acknowledged is diagnostic feedback, never enrollment or delivery authority.
    No HTML/text is retained in the returned closed scalar.
    """
    messages={'If delivery is available, enter the six-digit code.':'ACKNOWLEDGED',
              'Code not accepted. Request a new code or try again.':'BRIDGE_REJECTED',
              'Verification is unavailable. Please try again.':'VERIFICATION_UNAVAILABLE'}
    class Feedback(HTMLParser):
        void={'area','base','br','col','embed','hr','img','input','link','meta','param','source','track','wbr'}
        def __init__(self):
            super().__init__(convert_charrefs=True);self.stack=[];self.previous={};self.sequence=0;self.matches=[];self.forms=0;self.invalid=False
        def handle_starttag(self,tag,attrs):
            parent=self.stack[-1]['id'] if self.stack else 0
            if self.stack and self.stack[-1]['tag']=='p':self.stack[-1]['plain']=False
            if tag=='form':
                ids=[value for key,value in attrs if key=='id']
                if 'armoney-verification' in ids:
                    self.forms+=1
                    values=dict(attrs)
                    if len(ids)!=1 or len(values)!=len(attrs) or values.get('method')!='post' or not values.get('action'):self.invalid=True
                    self.matches.append(self.previous.get(parent,'UNKNOWN'))
            self.previous[parent]='UNKNOWN';self.sequence+=1
            if len(self.stack)>=128:raise ValueError('closed_feedback_depth')
            if tag not in self.void:self.stack.append({'tag':tag,'id':self.sequence,'parent':parent,'text':[],'plain':tag=='p' and not attrs})
        def handle_startendtag(self,tag,attrs):
            self.handle_starttag(tag,attrs)
            if tag not in self.void:self.handle_endtag(tag)
        def handle_endtag(self,tag):
            if tag in self.void:return
            if not self.stack or self.stack[-1]['tag']!=tag:self.invalid=True;return
            item=self.stack.pop()
            if tag=='p':self.previous[item['parent']]=messages.get(''.join(item['text']),'UNKNOWN') if item['plain'] else 'UNKNOWN'
        def handle_data(self,text):
            if self.stack and self.stack[-1]['tag']=='p':
                item=self.stack[-1]
                if sum(map(len,item['text']))+len(text)>256:item['plain']=False;return
                item['text'].append(text)
            elif text.strip():self.previous[self.stack[-1]['id'] if self.stack else 0]='UNKNOWN'
        def handle_comment(self,text):
            if self.stack and self.stack[-1]['tag']=='p':self.stack[-1]['plain']=False
            self.previous[self.stack[-1]['id'] if self.stack else 0]='UNKNOWN'
        def handle_decl(self,text):self.handle_comment(text)
        def handle_pi(self,text):self.handle_comment(text)
    try:
        if type(page) is not tuple or len(page)!=4 or page[0]!=200 or type(page[2]) is not bytes or len(page[2])>1048576:return 'UNKNOWN'
        parsed=Feedback();parsed.feed(page[2].decode('utf-8'));parsed.close()
        return parsed.matches[0] if not parsed.invalid and not parsed.stack and parsed.forms==1 and len(parsed.matches)==1 else 'UNKNOWN'
    except (UnicodeError,ValueError,TypeError,IndexError):return 'UNKNOWN'


def valid_send_feedback(value,native):
    return (type(value) is dict and set(value)=={'read_purpose','kind'} and value.get('read_purpose')=='REGISTRATION_EMAIL'
            and type(value.get('kind')) is str and value['kind'] in SEND_FEEDBACK_KINDS
            and valid_native_delivery_diagnostic(native) and native.get('diagnostic')=='NATIVE_DELIVERY_READ_V3'
            and native.get('read_purpose')==value['read_purpose'])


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


def native_delivery_diagnostic(core,raw):
    if type(raw) is not bytes or len(raw)>512:return None
    try:value=core.parse_json(raw)
    except core.Rejected:return None
    return dict(value) if valid_native_delivery_diagnostic(value) else None


def native_delivery_wire(core,data):
    class NativeDeliveryWire(core.Wire):
        def __init__(self,data):
            super().__init__(data);self._control_observation=threading.local()
        def request(self,url,**kwargs):
            response=super().request(url,**kwargs)
            current=getattr(self._control_observation,'value',None)
            if current is not None and url==current['url']:
                current['responses']+=1;status=response[0]
                current['status']=status if type(status) is int and 100<=status<=599 else None
                if status==503 and current['operation']=='read_delivery':
                    diagnostic=native_delivery_diagnostic(core,response[2])
                    if diagnostic is not None and (diagnostic['diagnostic']!='NATIVE_DELIVERY_READ_V3' or diagnostic['read_purpose']==current['purpose']):current['diagnostic']=diagnostic
            return response
        def control(self,operation,payload):
            previous=getattr(self._control_observation,'value',None)
            current={'operation':operation,'url':self.data['controller_origin']+self.data['controller_paths'].get(operation,''),
                'responses':0,'status':None,'diagnostic':None,
                'purpose':payload.get('purpose') if type(payload) is dict and type(payload.get('purpose')) is str and payload['purpose'] in ('REGISTRATION_EMAIL','REGISTRATION_PHONE') else None}
            self._control_observation.value=current
            try:return super().control(operation,payload)
            except Exception as error:
                error.__dict__.pop('native_control_http_status',None);error.__dict__.pop('native_delivery_read',None)
                error.__dict__.pop('registration_send_feedback',None)
                status=current['status']
                if current['responses']==1 and status is not None and status!=200:
                    error.native_control_http_status=status
                    if current['diagnostic'] is not None:error.native_delivery_read=dict(current['diagnostic'])
                raise
            finally:self._control_observation.value=previous
    return NativeDeliveryWire(data)


def initial_migration_provenance(headers,body):
    if type(body) is not bytes:return 'UNKNOWN'
    try:
        if hasattr(headers,'get_all'):
            types=headers.get_all('Content-Type',[])
        else:types=[value for key,value in headers.items() if type(key) is str and key.lower()=='content-type']
        if len(types)!=1:return 'UNKNOWN'
        if types[0]=='text/plain; charset=utf-8' and body==b'Migration request rejected':return 'GATEWAY_REJECTION'
        if types[0]=='text/html; charset=utf-8' and body==b'<!doctype html><html lang="en"><head><meta charset="UTF-8"><title>ArMoney migration</title></head><body>Migration request unavailable.</body></html>':return 'AUTH_UNAVAILABLE'
    except (TypeError,AttributeError):pass
    return 'UNKNOWN'


def initial_migration_shape(headers,body):
    """Closed observations only; MIME equivalence never changes provenance authority."""
    if type(body) is not bytes:return None
    content='OTHER'
    try:
        types=headers.get_all('Content-Type',[]) if hasattr(headers,'get_all') else [value for key,value in headers.items() if type(key) is str and key.lower()=='content-type']
        if not types:content='MISSING'
        elif len(types)>1:content='MULTIPLE'
        elif type(types[0]) is str:
            value=types[0]
            if value in ('text/plain; charset=utf-8','text/html; charset=utf-8'):content='CANONICAL'
            elif len(value)<=128 and re.fullmatch(r'(?i)text/(?:plain|html)\s*;\s*charset\s*=\s*(?:utf-8|"utf-8")',value):content='EQUIVALENT'
    except (TypeError,AttributeError,ValueError):pass
    body_shape=('EMPTY' if not body else 'GATEWAY_STATIC' if body==b'Migration request rejected' else 'AUTH_STATIC'
                if body==b'<!doctype html><html lang="en"><head><meta charset="UTF-8"><title>ArMoney migration</title></head><body>Migration request unavailable.</body></html>' else 'OTHER')
    return {'content_type_shape':content,'body_shape':body_shape,'body_length_bucket':'ZERO' if not body else 'NONZERO'}


def valid_migration_shape(value):
    return (type(value) is dict and set(value)=={'content_type_shape','body_shape','body_length_bucket'}
            and type(value['content_type_shape']) is str and value['content_type_shape'] in ('CANONICAL','EQUIVALENT','MISSING','MULTIPLE','OTHER')
            and type(value['body_shape']) is str and value['body_shape'] in ('GATEWAY_STATIC','AUTH_STATIC','EMPTY','OTHER')
            and type(value['body_length_bucket']) is str and value['body_length_bucket'] in ('ZERO','NONZERO')
            and ((value['body_shape']=='EMPTY')==(value['body_length_bucket']=='ZERO')))


def migration_initial_status_factory(core,observation):
    class InitialMigrationWire(core.Wire):
        def request(self,url,**kwargs):
            observation.clear()
            response=super().request(url,**kwargs)
            if url=='https://fixture.local:8443/migration/legacy' and not kwargs:
                status=response[0]
                if type(status) is int and 100<=status<=599:observation['status']=status
                if status==503:
                    observation['provenance']=initial_migration_provenance(response[1],response[2])
                    shape=initial_migration_shape(response[1],response[2])
                    if valid_migration_shape(shape):observation['shape']=shape
            return response
    return InitialMigrationWire


def with_initial_migration_status(operation,observation):
    try:return operation()
    except Exception as error:
        error.__dict__.pop('migration_initial_http_status',None)
        error.__dict__.pop('migration_response_provenance',None)
        error.__dict__.pop('migration_response_shape',None)
        status=observation.get('status')
        if type(status) is int and 100<=status<=599 and status!=200:error.migration_initial_http_status=status
        if status==503 and observation.get('provenance') in ('GATEWAY_REJECTION','AUTH_UNAVAILABLE','UNKNOWN'):error.migration_response_provenance=observation['provenance']
        if status==503 and valid_migration_shape(observation.get('shape')):error.migration_response_shape=dict(observation['shape'])
        raise
    finally:observation.clear()


def profile_inputs(value):
    require(type(value) is dict and value.get('version') == 1 and type(value['version']) is int
            and value.get('profile') == 'replica')
    require(value.get('origins') == {'financial': 'https://replica.fixture.local:8443',
                                    'sso': 'https://fixture.local:8443'})
    require(value.get('roles') == {'auth_primary': 'auth-service', 'auth_secondary': 'auth-b',
                                  'peer': 'sso-auth-peer'})
    require(set(value.get('acceptance', {})) == {'sender', 'recipient', 'migration'})
    require(re.fullmatch('[a-f0-9]{40}', value.get('source_revision', ''))
            and re.fullmatch('[a-f0-9]{64}', value.get('source_archive_sha256', '')))
    return value


class PreparationPorts:
    """Fixed same-stack public routes and genuine OTP controller ports before seal."""
    def __init__(self, core, wire, deadline, barrier=None):
        self.core, self.wire, self.deadline, self.barrier = core, wire, deadline, barrier

    def require_custody(self, deadline):
        bounded(deadline)
        require(deadline <= self.deadline and self.wire.data['origin'] == 'https://fixture.local:8443')
        require(all(os.environ.get(key) == 'true' for key in
                    ('CI', 'ARMONEY_DISPOSABLE_CI', 'ARMONEY_REPLICA_ACCEPTANCE_ISOLATED')))
        require(os.environ.get('DOCKER_HOST') == 'unix:///run/inner-docker/docker.sock')

    def public_request(self, method, path, body, bearer, deadline):
        self.require_custody(deadline)
        require((method, path) in (('POST', '/v1/auth/register'), ('POST', '/v1/auth/login'),
                ('GET', '/v1/auth/me'), ('PUT', '/v1/users/me'), ('GET', '/v1/users/me')))
        headers = {} if bearer is None else {'Authorization': 'Bearer ' + bearer}
        data = None if body is None else json.dumps(body, separators=(',', ':')).encode('ascii')
        if body is not None: headers['Content-Type'] = 'application/json'
        request = urllib.request.Request(self.wire.data['gateway_origin'] + path, data=data, headers=headers, method=method)
        try: response = self.wire.opener.open(request, timeout=min(10, deadline-time.monotonic()))
        except urllib.error.HTTPError as error: response = error
        with response:
            raw = response.read(self.core.LIMIT+1)
            require(len(raw) <= self.core.LIMIT)
            status = response.status
        self.require_custody(deadline)
        return status, self.core.parse_json(raw)

    def migration_control(self, operation, payload, deadline):
        self.require_custody(deadline)
        require(operation in ('bind_migration_context', 'migration_read_delivery', 'migration_journal', 'close_migration_delivery'))
        self.wire.control_pacer.before_post()
        status, _, raw = self.wire.request(self.wire.data['controller_origin'] + '/fixture/production-provider/' + operation,
            document=payload, headers={'X-ArMoney-Production-Acceptance-Key': self.wire.data['controller_key']})
        self.require_custody(deadline)
        require(status == 200)
        result = self.core.parse_json(raw)
        require(type(result) is dict)
        return result

    def acquire_code(self, channel, command, deadline):
        require(channel in ('EMAIL', 'PHONE'))
        canonical(command)
        purpose = 'LEGACY_MIGRATION_' + channel
        result = self.migration_control('migration_read_delivery', {'username': self.wire.data['username'],
            'purpose': purpose, 'issue_command_id': command}, deadline)
        require(set(result) == {'code', 'issue_command_id', 'purpose'} and result['purpose'] == purpose
                and result['issue_command_id'] == command and type(result['code']) is str
                and re.fullmatch('[0-9]{6}', result['code']))
        return result['code']

    def capture_queries(self, owner, profile, deadline):
        canonical(owner); canonical(profile)
        return self.migration_control('migration_journal', {}, deadline)

    def before_decision(self, deadline):
        require(self.migration_control('close_migration_delivery', {}, deadline) == {'state': 'closed'})
        self.require_custody(deadline)
        require(self.barrier is not None)
        request, ack = self.barrier / 'request.json', self.barrier / 'ack.json'
        require(not request.exists() and not ack.exists())
        with request.open('x') as output:
            os.chmod(request, 0o600)
            json.dump({'phase': 'decision_primary', 'delivery': 'closed'}, output)
        while not ack.exists():
            self.require_custody(deadline)
            time.sleep(.1)
        require(self.core.parse_json(self.core.read_private(ack)) == {'phase': 'decision_primary', 'ready': True})
        self.require_custody(deadline)


def enroll(core, wire, deadline):
    """Reuse genuine browser forms and actual delivered registration challenges."""
    bounded(deadline)
    require(wire.control('capabilities', {}) == {'version': 2, 'production_provider_only': True,
                                               'operations': sorted(core.OPERATIONS)})
    page, _, _, _ = core.authorize(wire, registration=True)
    data = wire.data
    page = core.follow(wire, core.submit(wire, page, 'kc-register-form', {
        'username': data['username'], 'email': data['email'], 'firstName': data['first_name'],
        'lastName': data['last_name'], 'password': data['password'], 'password-confirm': data['password']}))
    for purpose in ('REGISTRATION_EMAIL', 'REGISTRATION_PHONE'):
        bounded(deadline)
        if purpose == 'REGISTRATION_PHONE': core.require_phone_transition(wire, page)
        page = core.follow(wire, core.submit(wire, page, 'armoney-verification', {'operation': 'send'}))
        feedback=first_send_feedback(page) if purpose=='REGISTRATION_EMAIL' else None
        try:delivery = wire.control('read_delivery', {'username': data['username'], 'purpose': purpose})
        except Exception as error:
            error.__dict__.pop('registration_send_feedback',None)
            value={'read_purpose':purpose,'kind':feedback}
            if getattr(error,'native_control_http_status',None)==503 and valid_send_feedback(value,getattr(error,'native_delivery_read',None)):
                error.registration_send_feedback=value
            raise
        require(set(delivery) == {'code', 'challenge_id'} and type(delivery['code']) is str
                and re.fullmatch('[0-9]{6}', delivery['code']))
        canonical(delivery['challenge_id'])
        page = core.follow(wire, core.submit(wire, page, 'armoney-verification',
                                          {'operation': 'verify', 'code': delivery['code']}))
        del delivery
    core.await_registration_info(wire, page)
    authority = core.outcomes(wire)
    require(authority['registration_active'] is True and authority['projection_acknowledged'] is True
            and authority['bank_session_count'] == 0 and authority['confirmed_event_ids'] == [])
    bounded(deadline)
    return {'state': 'genuine_registration_complete'}


class ReplicaLive:
    """Final sealed-topology probe. No environment changes or token files.

    inputs contain fixed private sender/recipient acceptance configurations,
    control key, and the real historical reconstruction's captured store rows.
    The latter contains {original, captured}; original contains no session.
    All mutable historical/cutover work must finish before constructing Run.
    """
    def __init__(self, inputs, run, deadline):
        require(set(inputs) == {'sender', 'recipient', 'control_key', 'purpose'})
        self.core, self.migration = drivers()
        self.run, self.deadline = run, deadline
        self.configs = {role: self.core.configuration(self.core.read_private(inputs[role]))
                        for role in ('sender', 'recipient')}
        require(self.configs['sender']['username'] != self.configs['recipient']['username'])
        self.control_key = self.core.read_private(inputs['control_key']).decode('ascii').strip()
        require(re.fullmatch(r'[!-~]{32,512}', self.control_key))
        # run.load verifies private ownership, size, permissions and duplicate keys.
        self.purpose = run.load_private(inputs['purpose'])
        require(set(self.purpose) == {'original', 'captured'})
        require('original_session' not in self.purpose['original'])
        self.queries = self.migration.canonical_queries(self.purpose['captured'], self.purpose['original'])
        self.prepared = False
        self.initial_provider_bindings = {}

    def __repr__(self):
        return 'ReplicaManagedLive[redacted]'

    def custody(self, deadline):
        bounded(deadline)
        require(deadline <= self.deadline and self.run.marker['capabilities']['managed_sso'] is True)
        self.run.inventory()

    def wire(self, role, deadline):
        self.custody(deadline)
        wire = self.core.Wire(self.configs[role])
        wire.deadline = deadline
        wire.control_pacer = self.core.ControlPacer(deadline)
        return wire

    def provider_token(self, role, deadline):
        wire = self.wire(role, deadline)
        form, nonce = self.core.fresh_code(wire)
        tokens = self.core.token_response(wire, form, nonce)
        facts=self.core.introspect(wire,tokens['access_token']);self.core.proof(facts,True)
        binding=(facts.get('iss'),canonical(facts.get('sub')),facts.get('email'),facts.get('phone_number'))
        require(binding[0]==wire.data['origin']+'/sso/realms/armoney' and binding[2]==wire.data['email'] and binding[3]==wire.data['username'])
        require(role not in self.initial_provider_bindings or self.initial_provider_bindings[role]==binding)
        self.initial_provider_bindings[role]=binding
        self.custody(deadline)
        return tokens['access_token']

    def sessions(self, deadline):
        """Every bank token is returned by actual AuthMain's managed exchange."""
        self.custody(deadline)
        identities = {}
        for role in ('sender', 'recipient'):
            tokens, owner = [], None
            for _ in range(2 if role == 'sender' else 1):
                provider = self.provider_token(role, deadline)
                status, bank = self.run.http('gateway-g1', 'POST', '/v1/auth/sso', None, {'access_token': provider})
                del provider
                require(status == 200 and bank['token_type'] == 'Bearer'
                        and type(bank['expires_in']) is int and 0 < bank['expires_in'] <= 1800)
                token = bank['access_token']
                require(type(token) is str and re.fullmatch(r'[A-Za-z0-9_-]{43}', token))
                status, me = self.run.http('gateway-g2', 'GET', '/v1/auth/me', token)
                require(status == 200)
                current = canonical(me['id'])
                require(owner is None or current == owner)
                owner = current
                tokens.append(token)
            identities[role] = {'identity_id': owner, 'phone_number': self.configs[role]['username'], 'tokens': tokens}
        self.custody(deadline)
        return identities

    def peer(self, operation, document, deadline):
        self.custody(deadline)
        require(operation in ('retain-ordinary-session', 'migration-readback', 'migration-outage'))
        body = b'' if document is None else json.dumps(document, separators=(',', ':')).encode('ascii')
        require(len(body) <= 12288)
        request = urllib.request.Request('http://sso-auth-peer:9091/control/' + operation,
            data=body, method='POST', headers={'X-ArMoney-Rpc-Control-Key': self.control_key, 'Content-Type': 'application/json'})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open(request, timeout=min(15, deadline-time.monotonic())) as response:
            raw = response.read(1025)
            require(response.status == 200 and len(raw) <= 1024)
            result = self.core.parse_json(raw)
        self.custody(deadline)
        return result

    def prepare_purpose(self, deadline):
        require(not self.prepared)
        provider = self.provider_token('sender', deadline)
        require(self.peer('retain-ordinary-session', {'provider_token': provider}, deadline)
                == {'state': 'ordinary_session_retained'})
        del provider
        fields = self.queries.fields
        query = fields['decision_query']
        document = {name: query[name] for name in ('migration_id', 'stage_operation_id', 'command_id', 'payload_hash')}
        document.update(decision_id=fields['evidence_query']['decision_id'], baseline_hash=fields['baseline_hash'],
                        stage_ack_hash=fields['stage_ack_hash'], identity_id=self.purpose['original']['original_owner'])
        result = self.peer('migration-readback', document, deadline)
        require(result == {'state': 'purpose_reads_verified'})
        self.prepared = True
        return result

    def purpose_outage(self, deadline):
        require(self.prepared)
        # Typed peer retains the actual canonical queries from the positive call.
        return self.peer('migration-outage', None, deadline)


class Rejected(Exception):
    def __init__(self):
        super().__init__('replica_managed_witness_rejected')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, newurl):
        return None


def require(value):
    if not value:
        raise Rejected() from None


def bounded(deadline):
    require(type(deadline) in (int, float) and time.monotonic() < deadline)


def canonical(value):
    require(type(value) is str)
    require(str(uuid.UUID(value)) == value and uuid.UUID(value).int != 0)
    return value


class OwnerLeases:
    """Explicit Full-only positive-auth leases. Never intercepts raw held-token HTTP."""
    def __init__(self, live, credentials, deadline):
        require(deadline<=live.deadline)
        self.live,self.run,self.deadline=live,live.run,deadline
        self.original=json.loads(json.dumps(credentials));self.configs=json.loads(json.dumps(live.configs));self.held_purpose=json.loads(json.dumps(live.purpose));self.profiles=dict(self.run.initial_profile_ids);self.current={};self.provider_bindings=dict(live.initial_provider_bindings);self.issued=[]
        require(set(self.profiles)==set(self.provider_bindings)=={'sender','recipient'})
        self.thread=threading.get_ident();self.events=[];self.last_admission=None
    def __repr__(self):return 'ReplicaOwnerLeases[redacted]'
    def end(self, deadline=None):
        end=self.deadline if deadline is None else min(self.deadline,deadline)
        bounded(end);return end
    def before_request(self, deadline, cost=1):
        # Fixture dispatch pacing only: never reads, resets or increases Auth credits.
        require(threading.get_ident()==self.thread and cost in (1,3))
        end=self.end(deadline);now=time.monotonic()
        due=(now if self.last_admission is None else self.last_admission)+cost
        require(due<end)
        while now<due:
            time.sleep(min(due-now,end-now));now=time.monotonic();bounded(end)
        self.last_admission=now

    def acquire(self, role, deadline=None, scope='BOTH_UP', minimum=22):
        require(threading.get_ident()==self.thread and role in ('sender','recipient') and scope in ('BOTH_UP','PRIMARY_ONLY_OUTAGE'))
        end=self.end(deadline);require(end-time.monotonic()>minimum);original=self.original[role]
        require(self.live.configs==self.configs and self.live.purpose==self.held_purpose)
        require(all(self.run.credentials[r][key]==self.original[r][key]for r in ('sender','recipient')for key in ('identity_id','phone_number','wallet_id')));tokens=[];expiries=[];issuers=[]
        for _ in range(2 if role=='sender' else 1):
            self.before_request(end,cost=3)  # One STAGE/KEY/CONFIRM provider-flow reservation, separate purpose budgets.
            wire=self.live.wire(role,end)
            form,nonce=self.live.core.fresh_code(wire)
            provider=self.live.core.token_response(wire,form,nonce)['access_token']
            facts=self.live.core.introspect(wire,provider);self.live.core.proof(facts,True)
            binding=(facts.get('iss'),canonical(facts.get('sub')),facts.get('email'),facts.get('phone_number'))
            require(binding[0]==wire.data['origin']+'/sso/realms/armoney' and binding[2]==wire.data['email'] and binding[3]==original['phone_number'])
            require(self.provider_bindings[role]==binding)
            self.provider_bindings[role]=binding
            before=self.run.snapshots(('gateway-g1',))['gateway-g1']
            self.before_request(end)
            began=time.monotonic()
            status,bank=self.run.http('gateway-g1','POST','/v1/auth/sso',None,{'access_token':provider},deadline=end)
            del provider
            after=self.run.snapshots(('gateway-g1',))['gateway-g1']
            require(status==200 and bank['token_type']=='Bearer' and type(bank['expires_in'])is int and 0<bank['expires_in']<=1800)
            token=bank['access_token'];require(type(token)is str and re.fullmatch('[A-Za-z0-9_-]{43}',token) and all(token!=entry[0]for entry in self.issued))
            expires=began+bank['expires_in'];self.issued.append((token,expires));require(len(self.issued)<=512)
            deltas={key:after[key]['started_attempts']-row['started_attempts']for key,row in before.items()if key.startswith('auth/')}
            require(set(deltas)=={'auth/auth-a:9090','auth/auth-b:9090'} and sorted(deltas.values())==[0,1])
            issuer=next(key for key,value in deltas.items()if value==1)
            if scope=='PRIMARY_ONLY_OUTAGE':require(issuer=='auth/auth-a:9090')
            issuers.append(issuer);tokens.append(token);expiries.append(expires)
        if scope=='BOTH_UP' and role=='sender':require(set(issuers)=={'auth/auth-a:9090','auth/auth-b:9090'})
        validators=('auth-service','auth-b')if scope=='BOTH_UP'else('auth-service',)
        for token in tokens:
            for service in validators:
                self.before_request(end);require(auth_identity(self.run,service,token,end)==original['identity_id'])
            for gateway in ('gateway-g1','gateway-g2'):
                self.before_request(end)
                status,me=self.run.http(gateway,'GET','/v1/auth/me',token,deadline=end)
                require(status==200 and canonical(me['id'])==original['identity_id'])
        lease={'role':role,'tokens':tuple(tokens),'expires_at':min(expiries)-2,'scope':scope}
        require(lease['expires_at']-time.monotonic()>minimum)
        self.current[role]=lease;self.events.append({'role':role,'scope':scope,'issuers':sorted(set('PRIMARY'if value.endswith('auth-a:9090')else'SECONDARY'for value in issuers)),'validators':['PRIMARY','SECONDARY']if scope=='BOTH_UP'else['PRIMARY']})
        self.end(end);return lease
    def lease(self, role, deadline=None, scope='BOTH_UP', minimum=22):
        end=self.end(deadline);current=self.current.get(role)
        if current is None or current['scope']!=scope or current['expires_at']-time.monotonic()<=minimum:return self.acquire(role,end,scope,minimum)
        return current
    def token(self, lease, slot, deadline=None):
        end=min(self.end(deadline),lease['expires_at']);bounded(end)
        require(type(slot)is int and 0<=slot<len(lease['tokens']))
        return lease['tokens'][slot],end
    def observe(self, role, path, body):
        original=self.original[role]
        if path=='/v1/users/me':
            require(type(body)is dict and canonical(body['identity_id'])==original['identity_id'])
            profile=canonical(body['id']);require(self.profiles[role]==profile)
        if path=='/v1/wallets':
            require(type(body)is dict and type(body['wallets'])is list and len(body['wallets'])==1)
            wallet=body['wallets'][0];require(canonical(wallet['id'])==original['wallet_id'] and canonical(wallet['owner_id'])==original['identity_id'] and wallet['currency']=='AED')
        if path=='/v1/wallets/'+original['wallet_id']+'/balance':
            require(type(body)is dict and canonical(body['wallet_id'])==original['wallet_id'] and body['currency']=='AED')

    def close(self):
        counts={'logout_acknowledged':0,'advertised_expiry_elapsed_no_logout':0,'logout_unavailable_or_unconfirmed':0,'budget_exhausted_no_logout':0}
        for token,expires in self.issued:
            now=time.monotonic()
            if now>=expires:counts['advertised_expiry_elapsed_no_logout']+=1;continue
            if now>=self.deadline:counts['budget_exhausted_no_logout']+=1;continue
            try:
                self.before_request(min(self.deadline,expires))
                status,_=self.run.http('gateway-g1','POST','/v1/auth/logout',token,deadline=min(self.deadline,expires))
                counts['logout_acknowledged'if status==204 else'logout_unavailable_or_unconfirmed']+=1
            except (Exception,KeyboardInterrupt):counts['logout_unavailable_or_unconfirmed']+=1
        return {'scope':'FIXTURE_LOGOUT_OBSERVATIONS_ONLY_OUTER_AUTHORITY_DESTRUCTION_SEPARATE','issued_count':len(self.issued),'counts':counts,'leases':list(self.events)}


def auth_identity(run, service, token, deadline):
    """Validate the real bank bearer against each actual AuthMain, never the peer."""
    bounded(deadline)
    require(service in ('auth-service', 'auth-b'))
    run.inventory()
    key = run.model['services'][service]['environment']['INTERNAL_AUTH_KEY']
    request = urllib.request.Request('http://' + service + ':8080/v1/auth/me',
        headers={'Authorization': 'Bearer ' + token, 'X-Service-Key': key})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(request, timeout=min(10, deadline-time.monotonic())) as response:
        raw = response.read(65537)
        require(response.status == 200 and len(raw) <= 65536)
        value = json.loads(raw)
    bounded(deadline)
    return canonical(value['id'])


def prepare_wallets(run, identities, deadline):
    """Only fresh actual managed sessions may open zero-funded AED wallets."""
    bounded(deadline)
    require(type(identities) is dict and set(identities) == {'sender', 'recipient'})
    result = {}
    seen_tokens = set()
    for index, role in enumerate(('sender', 'recipient')):
        identity = identities[role]
        require(type(identity) is dict and set(identity) == {'identity_id', 'phone_number', 'tokens'})
        owner = canonical(identity['identity_id'])
        require(type(identity['phone_number']) is str and re.fullmatch(r'\+9715[024568][0-9]{7}', identity['phone_number']))
        tokens = identity['tokens']
        require(type(tokens) is list and len(tokens) == (2 if role == 'sender' else 1))
        for token in tokens:
            require(type(token) is str and re.fullmatch(r'[A-Za-z0-9_-]{43}', token) and token not in seen_tokens)
            seen_tokens.add(token)
            for service in ('auth-service', 'auth-b'):
                require(auth_identity(run, service, token, deadline) == owner)
            for gateway in ('gateway-g1', 'gateway-g2'):
                bounded(deadline)
                status, me = run.http(gateway, 'GET', '/v1/auth/me', token)
                require(status == 200 and me['id'] == owner)
        token = tokens[0]
        status, wallets = run.http('gateway-g1', 'GET', '/v1/wallets', token)
        require(status == 200 and wallets['wallets'] == [])
        status, initial_profile = run.http('gateway-g1', 'PUT', '/v1/users/me', token,
                             {'display_name': 'Synthetic Replica ' + str(index)})
        require(status == 200)
        require(type(initial_profile)is dict and canonical(initial_profile['identity_id'])==owner)
        if not hasattr(run,'initial_profile_ids'):run.initial_profile_ids={}
        require(role not in run.initial_profile_ids);run.initial_profile_ids[role]=canonical(initial_profile['id'])
        status, _ = run.http('gateway-g1', 'POST', '/v1/wallets', token, {'currency': 'AED'})
        require(status in (200, 202))
        wallet_deadline = min(deadline, time.monotonic() + 90)
        while True:
            bounded(wallet_deadline)
            status, wallets = run.http('gateway-g1', 'GET', '/v1/wallets', token)
            require(status == 200 and len(wallets['wallets']) == 1)
            wallet = wallets['wallets'][0]
            require(wallet['owner_id'] == owner and wallet['currency'] == 'AED')
            if wallet['provisioning_status'] == 'READY':
                require(wallet['status'] == 'ACTIVE')
                break
            require(wallet['provisioning_status'] == 'PENDING')
            time.sleep(1)
        wallet_id = canonical(wallet['id'])
        status, balance = run.http('gateway-g2', 'GET', '/v1/wallets/' + wallet_id + '/balance', token)
        require(status == 200 and type(balance['balance_minor']) is int and balance['balance_minor'] == 0
                and balance['currency'] == 'AED')
        result[role] = dict(identity, wallet_id=wallet_id)
    require(result['sender']['identity_id'] != result['recipient']['identity_id'])
    require(result['sender']['phone_number'] != result['recipient']['phone_number'])
    require(result['sender']['wallet_id'] != result['recipient']['wallet_id'])
    bounded(deadline)
    return result


def purpose_isolation(run, live, deadline):
    """Positive actual pinned reads precede the same-query outage experiment.

    live.prepare_purpose must reconstruct the historical owner using real OTPs
    through DECISION, retain actual queries privately and obtain both typed
    positive reads. live.purpose_outage repeats those exact retained queries and
    validates the ordinary managed session directly on Auth B before/after.
    """
    bounded(deadline)
    run.inventory()
    require(live.prepare_purpose(deadline) == {'state': 'purpose_reads_verified'})
    bounded(deadline)
    primary = run.marker['resources']['containers']['auth-service']
    secondary = run.marker['resources']['containers']['auth-b']
    require(primary != secondary)
    run.inventory()
    try:
        # Only A is stopped. No Core pool or secondary is modified by this witness.
        run.docker('stop', '--time', '35', primary, timeout=min(45, max(1, deadline-time.monotonic())))
        require(live.purpose_outage(deadline) == {'state': 'pinned_outage_verified'})
        bounded(deadline)
    finally:
        run.inventory()
        run.docker('start', primary)
    run.wait(lambda: all(entry['eligible'] for rows in run.snapshots().values() for entry in rows.values()), 45)
    return {'historical_actual_otp_decision': True, 'pinned_positive_decision_and_evidence': True,
            'same_queries_fail_closed_with_auth_a_down': True, 'ordinary_managed_session_auth_b_healthy': True,
            'auth_a_restored': True, 'whole_migration_completion_claimed': False}


class ProviderEmailPorts:
    """Actual stock action, authenticated private RAM mailbox, real HTTPS browser."""
    def __init__(self, core, wire, admin, provision, token, subject, config, deadline):
        require(set(config)=={'recipient','username','password','mailbox_key'})
        require(config['recipient']==wire.data['email'])
        require(all(type(config[key]) is str and re.fullmatch('[a-f0-9]{64}',config[key])
                    for key in ('username','password','mailbox_key')))
        require(len({config[key] for key in ('username','password','mailbox_key')})==3)
        self.core,self.wire,self.admin,self.provision=core,wire,admin,provision
        self.token,self.subject,self.config,self.deadline=token,subject,config,deadline
        self.messages=[]
        context=ssl.create_default_context(cafile=wire.data['ca_file'])
        context.minimum_version=ssl.TLSVersion.TLSv1_2
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=context))

    def __repr__(self):return 'PrivateProviderEmailPorts[redacted]'

    def bounded(self):bounded(self.deadline)

    def mailbox_fetch(self,cursor):
        self.bounded();require(type(cursor) is int and 0<=cursor<=4)
        request=urllib.request.Request('https://sandbox.smtp.mailtrap.io:9094/provider-email',headers={
            'X-ArMoney-Provider-Mailbox-Key':self.config['mailbox_key'],
            'X-ArMoney-Provider-Mailbox-Cursor':str(cursor)})
        with self.opener.open(request,timeout=min(3,self.deadline-time.monotonic())) as response:
            raw=response.read(65537)
            require(response.status in (200,204) and len(raw)<=65536)
            require(response.headers.get_content_type()=='message/rfc822')
            require((response.status==204 and raw==b'') or (response.status==200 and bool(raw)))
        self.bounded()
        return raw

    def await_empty_receiver(self):
        # Only this read-only readiness request retries; mutations never do.
        while True:
            self.bounded()
            try:
                raw=self.mailbox_fetch(0)
                require(raw==b'');return
            except urllib.error.HTTPError:
                raise
            except (urllib.error.URLError,TimeoutError,ConnectionError):
                self.bounded();time.sleep(min(.1,max(0,self.deadline-time.monotonic())))

    def provider_email_verified(self):
        self.bounded()
        actual=self.admin.call('GET',self.provision.REALM+'/users/'+self.subject,200,token=self.token)
        require(actual.get('id')==self.subject and actual.get('email')==self.config['recipient']
                and type(actual.get('emailVerified')) is bool)
        self.bounded();return actual['emailVerified']

    def trigger_verify_email(self):
        self.bounded()
        self.admin.call('PUT',self.provision.REALM+'/users/'+self.subject+'/execute-actions-email',204,
                        ['VERIFY_EMAIL'],token=self.token,document=False)
        self.bounded()

    def mailbox_messages(self,recipient):
        require(recipient==self.config['recipient'])
        raw=self.mailbox_fetch(len(self.messages))
        if raw:
            require(len(self.messages)<4)
            message=BytesParser(policy=policy.default).parsebytes(raw)
            require(not message.defects)
            self.messages.append(message)
        return list(self.messages)

    def browser_request(self,method,url,fields):
        self.bounded();require(method in ('GET','POST'))
        require((method=='GET' and fields is None) or (method=='POST' and type(fields) is dict))
        result=self.wire.request(url,form=fields)
        self.bounded();return result


def initialize_migration_provider(core, target, provision_path, deadline, provider_email_path):
    """Only the fresh synthetic provider account is added; no banking authority."""
    provision = module(ROOT / 'scripts/provision-production-provider-fixture.py', 'replica_provision')
    config = provision.configuration(core.read_private(provision_path))
    admin = provision.Provisioner(provision.Transport())
    bounded(deadline)
    token = admin.call('POST', provision.BASE + '/realms/master/protocol/openid-connect/token', 200,
        {'client_id': 'admin-cli', 'grant_type': 'password', 'username': config['admin_username'],
         'password': config['admin_password']}, form=True)['access_token']
    import urllib.parse
    path = provision.REALM + '/users?username=' + urllib.parse.quote(target['username'], safe='') + '&exact=true'
    require(admin.call('GET', path, 200, token=token) == [])
    admin.call('POST', provision.REALM + '/users', 201, {'username': target['username'], 'email': target['email'],
        'firstName': target['first_name'], 'lastName': target['last_name'], 'enabled': True, 'emailVerified': False,
        'credentials': [{'type': 'password', 'value': target['password'], 'temporary': False}]}, token=token, document=False)
    users = admin.call('GET', path, 200, token=token)
    require(type(users) is list and len(users) == 1)
    subject = canonical(users[0]['id'])
    actual = admin.call('GET', provision.REALM + '/users/' + subject, 200, token=token)
    require(actual.get('username') == target['username'] and actual.get('email') == target['email']
            and actual.get('enabled') is True and actual.get('emailVerified') is False
            and not actual.get('attributes') and not actual.get('federatedIdentities'))
    mailbox=core.parse_json(core.read_private(provider_email_path))
    require(type(mailbox) is dict and set(mailbox)=={'recipient','username','password','mailbox_key'}
            and mailbox['recipient']==target['email'])
    smtp={'host':'sandbox.smtp.mailtrap.io','port':'2525','starttls':'true','ssl':'false','auth':'true',
          'user':mailbox['username'],'password':mailbox['password'],'from':'provider@example.test'}
    admin.call('PUT',provision.REALM,204,{'smtpServer':smtp},token=token,document=False)
    realm=admin.call('GET',provision.REALM,200,token=token)
    require(all(realm.get('smtpServer',{}).get(key)==value for key,value in smtp.items() if key!='password'))
    wire=core.Wire(target);wire.deadline=deadline
    ports=ProviderEmailPorts(core,wire,admin,provision,token,subject,mailbox,deadline)
    ports.await_empty_receiver()
    helper=module(ROOT/'sso-service/provider/rpc-acceptance/provider-email-witness.py','replica_stock_provider_email')
    require(helper.verify_provider_email(ports,target['email'],deadline)=={'state':'stock_provider_email_verified'})
    bounded(deadline)


def provision_phase(profile):
    provision=module(ROOT/'scripts/provision-production-provider-fixture.py','replica_provision')
    last_status=None
    class ObservedTransport(provision.Transport):
        def request(self,*args,**kwargs):
            nonlocal last_status
            last_status=None
            status,raw=super().request(*args,**kwargs);last_status=status
            return status,raw
    runner=provision.Provisioner(ObservedTransport())
    try:
        config=provision.configuration(Path(profile['provision']).read_bytes())
        result=runner.run(config)
        require(result['status']=='configured')
        return {'state':'provider_configured'}
    except Exception as failure:
        failure.provision_stage=runner.stage if runner.stage in provision.STAGES else 'config'
        failure.provision_http_status=last_status if type(last_status) is int and 100<=last_status<=599 else None
        raise


def prepare_phase(profile, phase, original=None, barrier=None):
    """Called only by an admitted fresh-daemon parent helper, before final seal."""
    core, migration = drivers()
    profile = profile_inputs(profile)
    deadline = time.monotonic() + 300
    if phase=='provision':
        return provision_phase(profile)
    role = {'historical': 'migration', 'enroll_sender': 'sender', 'enroll_recipient': 'recipient', 'migration': 'migration'}[phase]
    target = core.configuration(core.read_private(profile['acceptance'][role]))
    wire = native_delivery_wire(core,target) if phase in ('enroll_sender','enroll_recipient') else core.Wire(target)
    wire.deadline = deadline; wire.control_pacer = core.ControlPacer(deadline)
    ports = PreparationPorts(core, wire, deadline, barrier)
    ports.require_custody(deadline)
    if phase == 'historical':
        credentials = {'email': target['email'], 'password': target['password'],
                       'phone_number': target['username'], 'display_name': 'Historical synthetic owner'}
        retained = migration.provision_historical(credentials, ports, deadline)
        # The legacy bearer is unnecessary after historical public provisioning.
        # Never serialize it, including into a protected context file.
        retained.fields.pop('original_session')
        return retained.fields
    if phase in ('enroll_sender', 'enroll_recipient'):
        return enroll(core, wire, deadline)
    require(phase == 'migration' and type(original) is dict and 'original_session' not in original)
    binding = {'owner_id': original['original_owner'], 'profile_id': original['original_profile'],
               'email': original['legacy_login'], 'phone': original['phone_number']}
    require(ports.migration_control('bind_migration_context', binding, deadline) == {'state': 'bound'})
    initialize_migration_provider(core, target, profile['provision'], deadline, profile['provider_email'])
    initial_response={}
    factory=migration_initial_status_factory(core,initial_response)
    with_initial_migration_status(lambda:migration.witness_until_decision(migration.PrivateContext(original), target, ports, deadline,factory=factory),initial_response)
    captured = ports.capture_queries(original['original_owner'], original['original_profile'], deadline)
    migration.canonical_queries(captured, original)
    return {'original': original, 'captured': captured}


NESTED_TRACE_MODULES={'MIGRATION_WITNESS': ('sso-service/provider/rpc-acceptance/migration-witness.py', ('require', 'load_drivers', 'bounded', 'canonical_id', '__init__', 'digest', 'text', 'provision_historical', 'request', 'canonical_queries', 'witness_until_decision', 'retain', 'wrapped', 'post')), 'PREFINAL': ('sso-service/provider/acceptance-fixture/test_production_provider_prefinal_migration.py', ('configuration', '__init__', 'handle_starttag', 'handle_endtag', 'cookie', 'forms_response', 'post', 'authorization', 'provider_callback', 'execute')), 'COMPLETE': ('sso-service/provider/acceptance-fixture/test_production_provider_complete_migration.py', ('response_forms', '__init__', 'handle_starttag', 'handle_endtag'))}
NESTED_TRACE_MODULES['CORE']=('sso-service/provider/acceptance-fixture/test_production_provider_acceptance.py', ('require', 'unique', 'parse_json', 'expected_status', 'submit', 'follow', 'authorize', 'client_redirect', 'callback', 'read_private', 'before_post', 'request', 'control', '__init__', 'handle_starttag', 'handle_endtag', 'handle_data', 'require_phone_transition', 'await_registration_info', 'outcomes', 'confirmation_ids', 'session_count', 'proof', 'token_response', 'inspect_jwt', 'check_nonce'))


def failure_diagnostic(error, phase):
    """Closed metadata only; never exception messages, bodies or private values."""
    phases=('provision','historical','enroll_sender','enroll_recipient','migration')
    names=('RuntimeError','ValueError','KeyError','TypeError','AssertionError','HTTPError','URLError','TimeoutError','KeyboardInterrupt')
    frames=[];tb=error.__traceback__
    while tb is not None:
        code=tb.tb_frame.f_code
        if 0<tb.tb_lineno<=100000:
            try:location=Path(code.co_filename).resolve()
            except (OSError,ValueError,RuntimeError):location=None
            if location==Path(__file__).resolve() and code.co_name in ('main','prepare_phase','enroll','initialize_migration_provider','require','bounded'):
                frames.append({'function':code.co_name,'line':tb.tb_lineno})
            else:
                for label,(relative,functions) in NESTED_TRACE_MODULES.items():
                    if location==(ROOT/relative).resolve() and code.co_name in functions:
                        frames.append({'module':label,'function':code.co_name,'line':tb.tb_lineno});break
        tb=tb.tb_next
    status=error.code if isinstance(error,urllib.error.HTTPError) else None
    initial_status=getattr(error,'migration_initial_http_status',None)
    if phase=='migration' and type(initial_status) is int and 100<=initial_status<=599 and initial_status!=200:status=initial_status
    control_status=getattr(error,'native_control_http_status',None)
    if type(control_status) is int and 100<=control_status<=599 and control_status!=200:status=control_status
    result={'phase':phase if phase in phases else 'OTHER','exception_type':type(error).__name__ if type(error).__name__ in names else 'OTHER',
            'http_status':status if type(status) is int and 100<=status<=599 else None,'trace':frames[-6:]}
    provenance=getattr(error,'migration_response_provenance',None)
    if phase=='migration' and status==503 and type(provenance) is str and provenance in ('GATEWAY_REJECTION','AUTH_UNAVAILABLE','UNKNOWN'):result['migration_response_provenance']=provenance
    shape=getattr(error,'migration_response_shape',None)
    if phase=='migration' and status==503 and provenance in ('GATEWAY_REJECTION','AUTH_UNAVAILABLE','UNKNOWN') and valid_migration_shape(shape):result['migration_response_shape']=dict(shape)
    native=getattr(error,'native_delivery_read',None)
    if valid_native_delivery_diagnostic(native) and status==503 and phase in ('enroll_sender','enroll_recipient'):
        result['native_delivery_read']=dict(native)
        feedback=getattr(error,'registration_send_feedback',None)
        if valid_send_feedback(feedback,native):result['registration_send_feedback']=dict(feedback)
    if phase=='provision':
        result['provision_stage']=getattr(error,'provision_stage','config')
        result['http_status']=getattr(error,'provision_http_status',None)
    return result


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--profile', required=True)
    parser.add_argument('--phase', required=True, choices=('provision', 'historical', 'enroll_sender', 'enroll_recipient', 'migration'))
    parser.add_argument('--original')
    parser.add_argument('--barrier', type=Path)
    args = parser.parse_args()
    global diagnostic_phase
    diagnostic_phase=args.phase
    core, _ = drivers()
    profile = core.parse_json(core.read_private(args.profile))
    original = None if args.original is None else core.parse_json(core.read_private(args.original))
    result = prepare_phase(profile, args.phase, original, args.barrier)
    print(json.dumps(result, separators=(',', ':')))


if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt) as error:
        print(json.dumps({'managed_failure':failure_diagnostic(error,globals().get('diagnostic_phase'))},separators=(',',':')),file=sys.stderr)
        raise SystemExit('Managed replica preparation non-PASS; private diagnostics withheld') from None
