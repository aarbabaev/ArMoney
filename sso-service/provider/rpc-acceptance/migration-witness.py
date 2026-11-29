"""Source-only adapter for a genuine disposable migration readback witness.

No CLI, sockets, SQL, Docker, account seeding or grant creation. Root must admit
custody and supply bounded live ports. Historical phase uses public Gateway
register/login/me and User profile APIs. Restart/cutover belongs to root, outside
this module. Migration phase reuses genuine prefinal callbacks and whole-driver
forms, stops after DECISION, and returns private canonical queries, never a whole
migration PASS. EMAIL/PHONE ports must read actual delivered messages, never OTP
DB plaintext/decryption or a synthesized delivery ACK.

Port contract (all must enforce the passed original monotonic deadline):
 require_custody(deadline): raises unless reviewed disposable topology admitted.
 public_request(method,path,body,bearer,deadline): (HTTP status, parsed JSON).
 acquire_code(channel,issue_command_id,deadline): delivered six-digit string;
   whole.PrivateCodeGate can be supplied for a real private inbox-code file.
 before_decision(deadline): closes controller delivery; parent restores Auth A primary and ACKs.
 capture_queries(owner,profile,deadline): private owning-store read-only result
   exactly {stage_request,stage_ack,decision_id}; root scopes by original owner,
   requires exactly one current migration and original retained stage/ACK/journal.
Wire construction defaults to the existing real cookie/HTTPS/provider client;
root packages both original fixture modules alongside this adapter unchanged.
No alternate in-memory Wire is evidence of a runtime migration.
"""
import hashlib
import importlib.util
from pathlib import Path
import re
import struct
import time
import uuid


class Rejected(Exception):
    def __init__(self):
        super().__init__('migration_witness_rejected')


def require(condition):
    if not condition:
        raise Rejected() from None


def load_drivers(directory=None):
    directory = Path(directory) if directory is not None else Path(__file__).parent
    result = []
    for name in ('test_production_provider_prefinal_migration', 'test_production_provider_complete_migration'):
        path = directory / (name + '.py')
        if not path.is_file():
            path = Path(__file__).parent.parent / 'acceptance-fixture' / (name + '.py')
        require(path.is_file())
        spec = importlib.util.spec_from_file_location('witness_' + name, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        result.append(module)
    return tuple(result)


def bounded(deadline):
    require(type(deadline) in (float, int) and time.monotonic() < deadline)


def canonical_id(value):
    try:
        require(type(value) is str and str(uuid.UUID(value)) == value and uuid.UUID(value).int != 0)
    except (ValueError, AttributeError):
        raise Rejected() from None
    return value


class PrivateContext:
    def __init__(self, fields):
        self.fields = dict(fields)

    def __repr__(self):
        return 'PrivateMigrationWitness[redacted]'


STAGE = ('protocol_version','migration_id','stage_operation_id','command_id','decision_command_id','identity_id','profile_id','canonical_phone','email_contact_version','email_digest','policy_version','created_at','authorization_deadline','payload_hash')
ACK = ('protocol_version','migration_id','stage_operation_id','identity_id','profile_id','baseline_generation','contact_mutation_revision','projection_present','projection_revision','phone_contact_version','verification_epoch','email_contact_version','email_digest','baseline_hash','authorization_deadline','payload_hash','stage_ack_hash')


def digest(domain, keys, fields):
    def text(value):
        if value is None: return 'null'
        if type(value) is bool: return 'true' if value else 'false'
        require(type(value) in (str, int))
        return str(value)
    hashed = hashlib.sha256()
    for value in (domain, *(fields[key] for key in keys)):
        raw = text(value).encode('utf-8')
        hashed.update(struct.pack('>I', len(raw))); hashed.update(raw)
    return hashed.hexdigest()


def provision_historical(credentials, ports, deadline):
    """Run BEFORE managed cutover. Returns credentials/session privately only."""
    bounded(deadline); ports.require_custody(deadline)
    require(type(credentials) is dict and set(credentials) == {'email','password','phone_number','display_name'})
    require(type(credentials['email']) is str and re.fullmatch(r'[a-z0-9._+-]+@[a-z0-9.-]+\.(test|invalid)', credentials['email']))
    require(type(credentials['password']) is str and 12 <= len(credentials['password']) <= 128)
    require(type(credentials['phone_number']) is str and re.fullmatch(r'\+9715[024568][0-9]{7}', credentials['phone_number']))
    require(type(credentials['display_name']) is str and 1 <= len(credentials['display_name']) <= 80)
    def request(method, path, body=None, token=None, expected=200):
        bounded(deadline)
        status, value = ports.public_request(method, path, body, token, deadline)
        bounded(deadline); require(type(status) is int and status == expected and type(value) is dict)
        return value
    registration = {key: credentials[key] for key in ('email','password','phone_number')}
    request('POST','/v1/auth/register',registration,expected=202)
    login = request('POST','/v1/auth/login',{key: credentials[key] for key in ('email','password')})
    token = login.get('access_token')
    require(type(token) is str and re.fullmatch(r'[A-Za-z0-9_-]{43}',token) and login.get('token_type') == 'Bearer')
    owner = request('GET','/v1/auth/me',token=token)
    identity = canonical_id(owner.get('id')); require(owner.get('email') == credentials['email'])
    request('PUT','/v1/users/me',{'display_name':credentials['display_name']},token)
    profile = request('GET','/v1/users/me',token=token)
    profile_id = canonical_id(profile.get('id'))
    require(profile.get('identity_id') == identity and profile.get('phone_number') == credentials['phone_number'])
    return PrivateContext({'original_owner':identity,'original_profile':profile_id,'original_session':token,
        'legacy_login':credentials['email'],'legacy_password':credentials['password'],'phone_number':credentials['phone_number']})


def canonical_queries(captured, original):
    require(type(captured) is dict and set(captured) == {'stage_request','stage_ack','decision_id'})
    stage, ack = captured['stage_request'], captured['stage_ack']
    require(type(stage) is dict and set(stage) == set(STAGE) and type(ack) is dict and set(ack) == set(ACK))
    for key in ('migration_id','stage_operation_id','command_id','decision_command_id','identity_id','profile_id'):
        canonical_id(stage[key])
    require(stage['identity_id'] == original['original_owner'] and stage['profile_id'] == original['original_profile'] and stage['canonical_phone'] == original['phone_number'])
    require(stage['protocol_version'] == 1 and type(stage['protocol_version']) is int)
    for key in ('email_contact_version','policy_version'):
        require(type(stage[key]) is int and stage[key] > 0)
    for key in ('created_at','authorization_deadline'):
        require(type(stage[key]) is int and stage[key] >= 0)
    require(0 < stage['authorization_deadline'] - stage['created_at'] <= 900000)
    for key in ('email_digest','payload_hash'):
        require(type(stage[key]) is str and re.fullmatch(r'[a-f0-9]{64}',stage[key]))
    require(stage['payload_hash'] == digest('armoney-user-migration-stage-v1', STAGE[:-1],stage))
    for key in ('protocol_version','migration_id','stage_operation_id','identity_id','profile_id','email_contact_version','email_digest','authorization_deadline','payload_hash'):
        require(ack[key] == stage[key] and type(ack[key]) is type(stage[key]))
    require(type(ack['projection_present']) is bool)
    for key in ('baseline_generation','contact_mutation_revision'):
        require(type(ack[key]) is int and ack[key] >= (0 if key == 'contact_mutation_revision' else 1))
    for key in ('projection_revision','phone_contact_version','verification_epoch'):
        require((ack[key] is None) if not ack['projection_present'] else type(ack[key]) is int and ack[key] > 0)
    for key in ('baseline_hash','stage_ack_hash'):
        require(type(ack[key]) is str and re.fullmatch(r'[a-f0-9]{64}',ack[key]))
    require(ack['stage_ack_hash'] == digest('armoney-user-migration-stage-ack-v1', ACK[:-1],ack))
    decision = canonical_id(captured['decision_id'])
    query = {key:stage[key] for key in ('migration_id','stage_operation_id','payload_hash')}
    query['command_id'] = stage['decision_command_id']
    return PrivateContext({'decision_query':query,'evidence_query':dict(query,decision_id=decision),
        'baseline_hash':ack['baseline_hash'],'stage_ack_hash':ack['stage_ack_hash']})


def witness_until_decision(original, data, ports, deadline, *, drivers=None, factory=None):
    """No FINAL/grant/session issuance. Exceptions and return context stay private."""
    bounded(deadline); ports.require_custody(deadline)
    require(isinstance(original,PrivateContext))
    prefinal, whole = drivers if drivers is not None else load_drivers()
    retained = []
    make = factory if factory is not None else prefinal.C.Wire
    def retain(config):
        wire = make(config); request = wire.request
        def wrapped(url, **kwargs):
            answer = request(url, **kwargs)
            if url.startswith(prefinal.ORIGIN + prefinal.MANAGED_CALLBACK + '?'):
                retained.append((wire,answer))
            return answer
        wire.request = wrapped
        return wire
    fields = original.fields
    prefinal.execute(dict(fields,mode='local'),data,factory=retain,deadline=deadline)
    require(len(retained) == 1)
    wire, callback = retained[0]
    limit = min(deadline,wire.deadline)
    forms = whole.response_forms(callback,[{whole.STAGE}])
    def post(path,expected,code=None):
        nonlocal forms
        bounded(limit); require(path in forms)
        body = dict(forms[path])
        if code is not None:
            require(path == whole.CONSUME and type(code) is str and re.fullmatch(r'[0-9]{6}',code))
            body['code'] = code
        answer = wire.request(prefinal.ORIGIN + path,form=body,headers={'Origin':prefinal.ORIGIN})
        bounded(limit); forms = whole.response_forms(answer,expected)
    post(whole.STAGE,[{whole.ISSUE}])
    for channel in ('EMAIL','PHONE'):
        command = forms[whole.ISSUE]['command_id']
        post(whole.ISSUE,[{whole.CONSUME},{whole.CONSUME,whole.ISSUE}])
        code = ports.acquire_code(channel,command,limit); bounded(limit)
        post(whole.CONSUME,[{whole.ISSUE} if channel == 'EMAIL' else {whole.DECISION}],code)
        del code
    ports.before_decision(limit); bounded(limit)
    post(whole.DECISION,[{whole.PUBLICATION}])
    captured = ports.capture_queries(fields['original_owner'],fields['original_profile'],limit)
    bounded(limit)
    return canonical_queries(captured,fields)
