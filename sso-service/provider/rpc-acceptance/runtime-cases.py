"""Actual production flows plus bounded typed-peer experiments. No synthetic authority."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import ssl
import time
import urllib.request

HERE = Path(__file__).parent
CORE=HERE/'test_production_provider_acceptance.py'
if not CORE.is_file():CORE=HERE.parent/'acceptance-fixture/test_production_provider_acceptance.py'
SPEC = importlib.util.spec_from_file_location('rpc_production_core',CORE)
C = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(C)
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
child_checkpoint=0
child_http_status=0
notice_rejection_type=None

def checkpoint(value):
    global child_checkpoint,child_http_status
    C.require(type(value) is int and value in CHILD_CHECKPOINTS)
    child_checkpoint=value;child_http_status=0

def notice_diagnostic(stage,status):
    global child_http_status
    if stage is not None:checkpoint(stage)
    if status is not None:child_http_status=status if type(status) is int and status in CHILD_HTTP_STATUSES else 0


def failure_frame(error):
    # Exact known types only. Never inspect arbitrary message/cause/toString.
    kinds={C.Rejected:1,RuntimeError:2,ValueError:3,KeyError:4,OSError:5,TimeoutError:6}
    kind=kinds.get(type(error),0);assertion=0;observed_status=child_http_status
    if notice_rejection_type is not None and type(error) is notice_rejection_type:
        if type(error.code) is int and 20+error.code in NOTICE_ASSERTION_CODES:kind=9;assertion=20+error.code
        if type(error.http_status) is int and error.http_status in CHILD_HTTP_STATUSES:observed_status=error.http_status
    reason=error.reason if type(error) is urllib.error.URLError else error
    if type(reason) is ssl.SSLCertVerificationError:
        kind=7 if getattr(reason,'verify_code',None)==92 else 8
    if type(error) is C.Rejected and type(error.args) is tuple and len(error.args)==1 and type(error.args[0]) is str:
        assertion=next((code for code,label in CHILD_ASSERTIONS.items() if error.args[0]==label),0)
    frame=('FAIL %d %d %d %d\n'%(child_checkpoint,kind,assertion,observed_status)).encode('ascii')
    smtp=error.smtp if kind==9 and assertion==26 else None
    if type(smtp) is dict and set(smtp)=={'phase','reason','verbs'} and type(smtp['phase']) is str and smtp['phase'] in SMTP_PHASES and type(smtp['reason']) is str and smtp['reason'] in SMTP_REASONS[1:] and type(smtp['verbs']) is list and len(smtp['verbs'])<=16 and all(type(verb) is str and verb in SMTP_VERBS for verb in smtp['verbs']):
        verbs=','.join(str(SMTP_VERBS.index(verb)) for verb in smtp['verbs']) or '-'
        frame+=('SMTP %d %d %s\n'%(SMTP_PHASES.index(smtp['phase']),SMTP_REASONS.index(smtp['reason']),verbs)).encode('ascii')
    return frame


def control(key, path, method='GET'):
    C.require(path == '/control/state' or path in ('/control/observe-session', '/control/arm/stage/2500',
        '/control/arm/lookup/3000', '/control/arm/confirm/2000'), 'rpc_control_path')
    request = urllib.request.Request('http://auth-service:9091' + path,
        data=b'' if method == 'POST' else None, method=method,
        headers={'X-ArMoney-Rpc-Control-Key': key})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), C.NoRedirect())
    with opener.open(request, timeout=6) as response:
        raw = response.read(8193)
        C.require(response.status == 200 and len(raw) <= 8192, 'rpc_control_reply')
        value = C.parse_json(raw)
    C.require(type(value) is dict and set(value) == {'captured_enrollment', 'captured_session',
        'enrollment_probes', 'session_probes', 'methods'}, 'rpc_control_schema')
    C.require(all(type(value[name]) is bool for name in ('captured_enrollment', 'captured_session'))
        and all(type(value[name]) is int and 0 <= value[name] <= 512 for name in ('enrollment_probes', 'session_probes')), 'rpc_control_schema')
    methods = ('Enroll', 'EnrollmentStatus', 'IssueChallenge', 'ConsumeChallenge', 'WriteLoginProof',
        'ResolveLoginProof', 'StageCodeIntent', 'LookupCodeIntentKey', 'ConfirmCodeIntent')
    C.require(type(value['methods']) is dict and set(value['methods']) == set(methods), 'rpc_control_methods')
    for result in value['methods'].values():
        C.require(type(result) is dict and set(result) == {'attempts', 'sent', 'discarded', 'admitted_budget_ms'}
            and all(type(item) is int and 0 <= item <= 4000 for item in result.values()), 'rpc_control_counts')
    return value


def execute(data, key):
    wire = C.Wire(data)
    wire.deadline = time.monotonic() + 360
    wire.control_pacer = C.ControlPacer(wire.deadline)
    completed = []
    # Existing controller checks real Auth/User persistence and real verification consumption.
    C.execute(wire)
    completed.append('actual_authority_and_standard_oidc')
    state = control(key, '/control/state')
    C.require(state['enrollment_probes'] > 0, 'real_enrollment_observation')
    control(key, '/control/observe-session', 'POST')
    completed.extend(('real_enrollment_observation', 'real_code_session_observation'))
    for path in ('/sso/realms/armoney/armoney-status/rpc-ready',
                 '/sso/realms/armoney/armoney-status/enrollment',
                 '/sso/realms/armoney/armoney-status/code-session/v2',
                 '/internal/enrollments', '/armoney.auth.v1.AuthSsoRpc/Enroll'):
        status, _, _ = wire.request(data['origin'] + path)
        C.require(status in (403, 404), 'private_edge_denial')
    completed.append('edge_http_private_path_denial')
    control(key, '/control/arm/stage/2500', 'POST')
    start = time.monotonic()
    form, nonce = C.fresh_code(wire)
    # Deliberately cross four seconds between separate HTTP invocations.
    time.sleep(max(0, 4.2 - (time.monotonic() - start)))
    tokens = C.token_response(wire, form, nonce)
    C.proof(C.introspect(wire, tokens['access_token']), True)
    completed.append('separate_authorization_and_token_budgets')
    form, _ = C.fresh_code(wire)
    sessions = C.session_count(wire)
    before = control(key, '/control/state')['methods']
    control(key, '/control/arm/lookup/3000', 'POST')
    control(key, '/control/arm/confirm/2000', 'POST')
    started = time.monotonic()
    status, _, raw = wire.request(data['origin'] + '/sso/realms/armoney/protocol/openid-connect/token', form=form)
    elapsed = time.monotonic() - started
    C.require(status == 503 and elapsed <= 6.0, 'shared_token_invocation_deadline')
    failure = C.parse_json(raw)
    C.require(type(failure) is dict and 'access_token' not in failure, 'no_token_on_uncertainty')
    after = control(key, '/control/state')['methods']
    C.require(after['LookupCodeIntentKey']['attempts'] == before['LookupCodeIntentKey']['attempts'] + 1
        and after['ConfirmCodeIntent']['attempts'] == before['ConfirmCodeIntent']['attempts'] + 1
        and after['ConfirmCodeIntent']['sent'] == before['ConfirmCodeIntent']['sent']
        and 0 < after['ConfirmCodeIntent']['admitted_budget_ms'] <= 1500, 'remaining_budget_and_no_retry')
    C.require(C.session_count(wire) == sessions, 'no_bank_session_on_uncertainty')
    # Auth confirmation may already have committed; no rollback claim is made.
    completed.append('shared_lookup_confirmation_budget_no_false_token')
    # All baseline checks finish first. A new prompt=login native authorization
    # obtains genuine provider authority; no captured grant or database reset.
    form, nonce = C.fresh_code(wire)
    managed = C.token_response(wire, form, nonce)
    C.proof(C.introspect(wire, managed['access_token']), True)
    body=json.dumps({'provider_token':managed['access_token']},separators=(',',':')).encode('ascii')
    request=urllib.request.Request('http://auth-service:9091/control/managed-session',data=body,method='POST',
        headers={'X-ArMoney-Rpc-Control-Key':key,'Content-Type':'application/json'})
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),C.NoRedirect())
    with opener.open(request,timeout=25) as response:
        raw=response.read(1025)
        C.require(response.status==200 and len(raw)<=1024,'managed_check_reply')
        result=C.parse_json(raw)
    expected=['managed_session_cross_node_validation','verified_registration_sms_contact','managed_logout_cross_node_revocation']
    C.require(type(result) is dict and set(result)=={'cases'} and result['cases']==expected,'managed_check_cases')
    completed.extend(expected)
    return completed



MIGRATION_DELIVERY_PHASES=('UNBOUND', 'CLOSED', 'IDLE', 'EXPIRE', 'CLAIM', 'CLAIM_EMPTY', 'CLAIMED', 'VALIDATE', 'VALIDATED', 'METADATA', 'SEND', 'RECEIVE', 'CAPTURED', 'FINISH', 'ACCEPTED')
MIGRATION_DELIVERY_REASONS=('NONE', 'EXPIRE_FAILED', 'CLAIM_FAILED', 'VALIDATE_FAILED', 'VALIDATE_REJECTED', 'METADATA_REJECTED', 'DESTINATION_REJECTED', 'CAPTURE_LIMIT', 'SEND_REJECTED', 'RECEIVE_REJECTED', 'UNSENT_FINISH', 'FINISH_REJECTED')
MIGRATION_DELIVERY_STATES=('NONE','PENDING','LEASED','ACCEPTED','RETRY_WAIT','FAILED','EXPIRED','OTHER')
MIGRATION_DELIVERY_COUNTS=('claim_count','validated_count','send_count','capture_count','finish_count','accepted_fence_count')


def migration_delivery_failure(raw):
    # Failure-only test fixture evidence. Never retain the document or arbitrary values.
    if type(raw) is not bytes or len(raw)>2048:return None
    try:value=C.parse_json(raw)
    except C.Rejected:return None
    if type(value) is not dict or set(value)!={'diagnostic','phase','reason','outbox_state',*MIGRATION_DELIVERY_COUNTS}:return None
    if value['diagnostic']!='MIGRATION_DELIVERY_V1':return None
    for field,allowed in (('phase',MIGRATION_DELIVERY_PHASES),('reason',MIGRATION_DELIVERY_REASONS),('outbox_state',MIGRATION_DELIVERY_STATES)):
        if type(value[field]) is not str or value[field] not in allowed:return None
    if any(type(value[name]) is not int or not 0<=value[name]<=64 for name in MIGRATION_DELIVERY_COUNTS):return None
    return ('MIGRATION_DELIVERY_'+value['reason']) if value['reason']!='NONE' else ('MIGRATION_DELIVERY_PHASE_'+value['phase'])


class MigrationPorts:
    """Live fixed-origin ports; private credentials/context never enter receipts."""
    def __init__(self,wire,deadline):
        self.wire=wire
        self.deadline=deadline
    def require_custody(self,deadline):
        C.require(deadline<=self.deadline and time.monotonic()<deadline
            and os.environ.get('CI')=='true' and os.environ.get('ARMONEY_DISPOSABLE_CI')=='true'
            and self.wire.data['origin']=='https://fixture.local:8443','migration_custody')
    def exchange_signal(self,signal,expected,deadline):
        import sys
        self.require_custody(deadline)
        C.require((signal,expected) in (('HISTORICAL_READY','CUTOVER_COMPLETE'),('VICTIM_ENROLLED','VICTIM_ACK'),
            ('BASELINE_COMPLETE','MIGRATION_DELIVERY_READY'),('DELIVERY_CLOSED','PRIMARY_RESTORED'),
            ('PURPOSE_READS_READY','PRIMARY_STOPPED')),'migration_signal')
        print(signal,flush=True)
        observed=sys.stdin.buffer.readline(65)
        C.require(observed==(expected+'\n').encode('ascii'),'migration_ack')
        self.require_custody(deadline)
    def public_request(self,method,path,body,bearer,deadline):
        global child_http_status
        stages={('POST','/v1/auth/register'):3,('POST','/v1/auth/login'):4,('GET','/v1/auth/me'):5,
            ('PUT','/v1/users/me'):6,('GET','/v1/users/me'):7}
        if (method,path) in stages:checkpoint(stages[(method,path)])
        self.require_custody(deadline)
        C.require((method,path) in (('POST','/v1/auth/register'),('POST','/v1/auth/login'),
            ('GET','/v1/auth/me'),('PUT','/v1/users/me'),('GET','/v1/users/me')),'historical_public_route')
        headers={} if bearer is None else {'Authorization':'Bearer '+bearer}
        raw_body=None if body is None else json.dumps(body,separators=(',',':')).encode('ascii')
        if body is not None:headers['Content-Type']='application/json'
        request=urllib.request.Request(self.wire.data['gateway_origin']+path,data=raw_body,headers=headers,method=method)
        try:response=self.wire.opener.open(request,timeout=min(10,deadline-time.monotonic()))
        except urllib.error.HTTPError as failure:response=failure
        with response:
            status=response.status
            child_http_status=status if type(status) is int and status in CHILD_HTTP_STATUSES else 0
            raw=response.read(C.LIMIT+1)
            C.require(len(raw)<=C.LIMIT,'historical_response_bound')
        self.require_custody(deadline)
        return status,C.parse_json(raw)
    def migration_control(self,operation,payload,deadline):
        global child_http_status
        stage={'bind_migration_context':29,'close_migration_delivery':32,'migration_journal':34}.get(operation)
        if stage is not None:checkpoint(stage)
        self.require_custody(deadline)
        C.require(operation in ('bind_migration_context','migration_read_delivery','migration_journal','close_migration_delivery'),'migration_control_route')
        self.wire.control_pacer.before_post()
        status,_,raw=self.wire.request(self.wire.data['controller_origin']+'/fixture/production-provider/'+operation,
            document=payload,headers={'X-ArMoney-Production-Acceptance-Key':self.wire.data['controller_key']})
        child_http_status=status if type(status) is int and status in CHILD_HTTP_STATUSES else 0
        self.require_custody(deadline)
        if status==503 and operation=='migration_read_delivery':
            diagnostic=migration_delivery_failure(raw)
            if diagnostic is not None:raise C.Rejected(diagnostic) from None
        C.require(status==200,'migration_control_status')
        result=C.parse_json(raw);C.require(type(result) is dict,'migration_control_schema')
        return result
    def acquire_code(self,channel,issue_command_id,deadline):
        import uuid
        C.require(channel in ('EMAIL','PHONE') and str(uuid.UUID(issue_command_id))==issue_command_id,'migration_issue')
        checkpoint(30 if channel=='EMAIL' else 31)
        purpose='LEGACY_MIGRATION_'+channel
        result=self.migration_control('migration_read_delivery',{'username':self.wire.data['username'],
            'purpose':purpose,'issue_command_id':issue_command_id},deadline)
        C.require(set(result)=={'code','issue_command_id','purpose'} and result['issue_command_id']==issue_command_id
            and result['purpose']==purpose and type(result['code']) is str and re.fullmatch(r'[0-9]{6}',result['code']), 'migration_delivery')
        return result['code']
    def capture_queries(self,owner,profile,deadline):
        # Controller binding fixes the scope; witness validates returned owner/profile/hash chain.
        return self.migration_control('migration_journal',{},deadline)
    def before_decision(self,deadline):
        C.require(self.migration_control('close_migration_delivery',{},deadline)=={'state':'closed'},'migration_delivery_closed')
        checkpoint(33)
        self.exchange_signal('DELIVERY_CLOSED','PRIMARY_RESTORED',deadline)


PURPOSE_OUTAGE_STEPS=('CONTEXT', 'ORDINARY_BEFORE', 'CHANNEL_OPEN', 'DECISION', 'EVIDENCE', 'CHANNEL_CLOSE', 'ORDINARY_AFTER')
PURPOSE_OUTAGE_CODES=('OK', 'CANCELLED', 'UNKNOWN', 'INVALID_ARGUMENT', 'DEADLINE_EXCEEDED', 'NOT_FOUND', 'ALREADY_EXISTS', 'PERMISSION_DENIED', 'RESOURCE_EXHAUSTED', 'FAILED_PRECONDITION', 'ABORTED', 'OUT_OF_RANGE', 'UNIMPLEMENTED', 'INTERNAL', 'UNAVAILABLE', 'DATA_LOSS', 'UNAUTHENTICATED', 'LOCAL_CHECK')


def purpose_outage_failure(raw):
    if type(raw) is not bytes or len(raw)>1024:return None
    try:value=C.parse_json(raw)
    except C.Rejected:return None
    if type(value) is not dict or set(value)!={'diagnostic','step','grpc_code'} or value['diagnostic']!='PURPOSE_OUTAGE_V1':return None
    if type(value['step']) is not str or value['step'] not in PURPOSE_OUTAGE_STEPS:return None
    if type(value['grpc_code']) is not str or value['grpc_code'] not in PURPOSE_OUTAGE_CODES:return None
    return PURPOSE_OUTAGE_STEPS.index(value['step'])+71,'PURPOSE_OUTAGE_'+value['grpc_code']


def peer_document(key,path,document,deadline):
    global child_http_status
    C.require(path in ('retain-ordinary-session','migration-readback','migration-outage'),'purpose_peer_route')
    body=b'' if document is None else json.dumps(document,separators=(',',':')).encode('ascii')
    C.require(len(body)<=12288 and time.monotonic()<deadline,'purpose_peer_bound')
    request=urllib.request.Request('http://auth-service:9091/control/'+path,data=body,method='POST',
        headers={'X-ArMoney-Rpc-Control-Key':key,'Content-Type':'application/json'})
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),C.NoRedirect())
    try:response=opener.open(request,timeout=min(15,deadline-time.monotonic()))
    except urllib.error.HTTPError as failure:response=failure
    with response:
        status=response.status
        child_http_status=status if type(status) is int and status in CHILD_HTTP_STATUSES else 0
        raw=response.read(1025)
        if path=='migration-outage' and status==503:
            diagnostic=purpose_outage_failure(raw)
            if diagnostic is not None:
                stage,label=diagnostic;checkpoint(stage);child_http_status=503
                raise C.Rejected(label) from None
        C.require(status==200 and len(raw)<=1024,'purpose_peer_reply')
        return C.parse_json(raw)


def initialize_migration_provider(target,deadline,mailbox,smtp):
    spec=importlib.util.spec_from_file_location('migration_admin',HERE/'provision.py')
    provision=importlib.util.module_from_spec(spec);spec.loader.exec_module(provision)
    config=provision.configuration(C.read_private('/run/armoney-rpc/provision.json'))
    admin=provision.Provisioner(provision.Transport())
    C.require(time.monotonic()<deadline,'provider_setup_deadline')
    token=admin.call('POST',provision.BASE+'/realms/master/protocol/openid-connect/token',200,
        {'client_id':'admin-cli','grant_type':'password','username':config['admin_username'],'password':config['admin_password']},form=True)['access_token']
    import urllib.parse
    path=provision.REALM+'/users?username='+urllib.parse.quote(target['username'],safe='')+'&exact=true'
    C.require(admin.call('GET',path,200,token=token)==[],'fresh_provider_target')
    admin.call('POST',provision.REALM+'/users',201,{'username':target['username'],'email':target['email'],
        'firstName':target['first_name'],'lastName':target['last_name'],'enabled':True,'emailVerified':False,
        'credentials':[{'type':'password','value':target['password'],'temporary':False}]},token=token,document=False)
    users=admin.call('GET',path,200,token=token)
    C.require(type(users) is list and len(users)==1,'provider_target_singleton')
    subject=provision.canonical_id(users[0]['id'])
    actual=admin.call('GET',provision.REALM+'/users/'+subject,200,token=token)
    C.require(actual.get('username')==target['username'] and actual.get('email')==target['email']
        and actual.get('enabled') is True and actual.get('emailVerified') is False
        and not actual.get('attributes') and not actual.get('federatedIdentities'),'provider_target_unverified')
    C.require(time.monotonic()<deadline,'provider_setup_deadline')


    admin.call('PUT',provision.REALM,204,{'smtpServer':{'host':'sandbox.smtp.mailtrap.io','port':'2525',
        'starttls':'true','ssl':'false','auth':'true','user':smtp['smtp_username'],'password':smtp['smtp_password'],
        'from':'bank@fixture.test','fromDisplayName':'ArMoney fixture'}},token=token,document=False)
    browser=C.Wire(target);browser.deadline=deadline
    class ProviderEmailPorts:
        def provider_email_verified(self):
            C.require(time.monotonic()<deadline,'provider_email_deadline')
            row=admin.call('GET',provision.REALM+'/users/'+subject,200,token=token)
            C.require(row.get('id')==subject and row.get('email')==target['email'],'provider_email_binding')
            value=row.get('emailVerified');C.require(type(value) is bool,'provider_email_flag');return value
        def trigger_verify_email(self):
            C.require(time.monotonic()<deadline,'provider_email_deadline')
            admin.call('PUT',provision.REALM+'/users/'+subject+'/execute-actions-email',204,
                ['VERIFY_EMAIL'],token=token,document=False)
        def mailbox_messages(self,recipient):return mailbox.messages(recipient)
        def browser_request(self,method,url,fields):
            C.require(method in ('GET','POST') and (method=='POST')==(fields is not None),'provider_email_method')
            return browser.request(url,form=fields)
    return ProviderEmailPorts()


class NoticePorts:
    # Separate optional test-only namespace; baseline v2 capabilities remain unchanged.
    def __init__(self,wire,deadline):self.wire=wire;self.deadline=deadline
    def snapshot(self,deadline):
        C.require(deadline<=self.deadline and time.monotonic()<deadline
            and os.environ.get('CI')=='true' and os.environ.get('ARMONEY_DISPOSABLE_CI')=='true','notice_custody')
        self.wire.control_pacer.before_post()
        status,_,raw=self.wire.request(self.wire.data['controller_origin']+'/fixture/login-notice/v1/outcomes',
            document={'username':self.wire.data['username']},headers={'X-ArMoney-Production-Acceptance-Key':self.wire.data['controller_key']})
        C.require(status==200 and time.monotonic()<deadline,'notice_evidence_status')
        return C.parse_json(raw)


def execute_phased(data,key,original_deadline,victim_deadline=None):
    global notice_rejection_type
    checkpoint(2)
    deadline=min(time.monotonic()+900,original_deadline)
    C.require(time.monotonic()<deadline,'original_fixture_deadline')
    spec=importlib.util.spec_from_file_location('genuine_login_notice',HERE/'login-notice-witness.py')
    notice=importlib.util.module_from_spec(spec);spec.loader.exec_module(notice)
    notice_rejection_type=notice.NoticeRejected
    credentials=C.parse_json(C.read_private('/run/armoney-rpc/login-notice.json'))
    C.require(type(credentials) is dict and set(credentials)=={'smtp_username','smtp_password'},'notice_private_schema')
    email_spec=importlib.util.spec_from_file_location('stock_provider_email',HERE/'provider-email-witness.py')
    provider_email=importlib.util.module_from_spec(email_spec);email_spec.loader.exec_module(provider_email)
    target=C.configuration(C.read_private('/run/armoney-rpc/migration.json'))
    mailbox=provider_email.Mailbox(target['email'])
    with notice.SmtpSink('/run/armoney-rpc/smtp-sink.crt','/run/armoney-rpc/smtp-sink.key',
            credentials['smtp_username'],credentials['smtp_password'],data['email'],deadline,
            provider_recipient=target['email'],provider_mailbox=mailbox.accept) as sink:
        _execute_phased(data,key,deadline,notice,sink,provider_email,mailbox,credentials,victim_deadline)


def _execute_phased(data,key,original_deadline,notice,sink,provider_email,mailbox,smtp,victim_deadline=None):
    deadline=min(time.monotonic()+900,original_deadline)
    C.require(time.monotonic()<deadline,'original_fixture_deadline')
    target=C.configuration(C.read_private('/run/armoney-rpc/migration.json'))
    wire=C.Wire(target);wire.deadline=deadline;wire.control_pacer=C.ControlPacer(deadline)
    ports=MigrationPorts(wire,deadline)
    spec=importlib.util.spec_from_file_location('live_migration_witness',HERE/'migration-witness.py')
    witness=importlib.util.module_from_spec(spec);spec.loader.exec_module(witness)
    credentials={'email':target['email'],'password':target['password'],'phone_number':target['username'],'display_name':'Historical synthetic owner'}
    original=witness.provision_historical(credentials,ports,deadline)
    checkpoint(8)
    ports.exchange_signal('HISTORICAL_READY','CUTOVER_COMPLETE',deadline)
    checkpoint(9)
    baseline=execute(data,key)
    C.require(baseline==['actual_authority_and_standard_oidc','real_enrollment_observation','real_code_session_observation',
        'edge_http_private_path_denial','separate_authorization_and_token_budgets','shared_lookup_confirmation_budget_no_false_token',
        'managed_session_cross_node_validation','verified_registration_sms_contact','managed_logout_cross_node_revocation'],'baseline_case_inventory')
    checkpoint(10)
    notice_wire=C.Wire(data);notice_wire.deadline=deadline;notice_wire.control_pacer=C.ControlPacer(deadline)
    C.require(notice.execute(C,notice_wire,NoticePorts(notice_wire,deadline),sink,deadline,diagnostic=notice_diagnostic)==
        ['genuine_login_notice_starttls','login_notice_refresh_replay_exclusion','login_notice_concurrent_event_dedup','managed_cutover_legacy_admission_denied'],'notice_case_inventory')
    # A second genuine interactive authorization establishes the ordinary B witness.
    checkpoint(11)
    ordinary=C.Wire(data);ordinary.deadline=deadline;ordinary.control_pacer=C.ControlPacer(deadline)
    form,nonce=C.fresh_code(ordinary);tokens=C.token_response(ordinary,form,nonce)
    C.proof(C.introspect(ordinary,tokens['access_token']),True)
    C.require(peer_document(key,'retain-ordinary-session',{'provider_token':tokens['access_token']},deadline)=={'state':'ordinary_session_retained'},'ordinary_retention')
    del tokens
    if victim_deadline is not None:
        C.require(time.monotonic()<victim_deadline<=deadline,'victim_original_deadline')
        victim=C.configuration(C.read_private('/run/armoney-rpc/packaged-victim.json'))
        C.require(victim['username']!=data['username'] and victim['email']!=data['email'],'victim_distinct')
        spec=importlib.util.spec_from_file_location('packaged_registration',HERE/'replica-managed-witness.py')
        registration=importlib.util.module_from_spec(spec);spec.loader.exec_module(registration)
        victim_wire=C.Wire(victim);victim_wire.deadline=victim_deadline;victim_wire.control_pacer=C.ControlPacer(victim_deadline)
        C.require(registration.enroll(C,victim_wire,victim_deadline)=={'state':'genuine_registration_complete'},'victim_registration')
        C.require(time.monotonic()<victim_deadline,'victim_original_deadline')
        ports.exchange_signal('VICTIM_ENROLLED','VICTIM_ACK',deadline)
    checkpoint(12)
    ports.exchange_signal('BASELINE_COMPLETE','MIGRATION_DELIVERY_READY',deadline)
    binding={'owner_id':original.fields['original_owner'],'profile_id':original.fields['original_profile'],
        'email':credentials['email'],'phone':credentials['phone_number']}
    C.require(ports.migration_control('bind_migration_context',binding,deadline)=={'state':'bound'},'migration_binding')
    checkpoint(13)
    email_ports=initialize_migration_provider(target,deadline,mailbox,smtp)
    checkpoint(14)
    C.require(provider_email.verify_provider_email(email_ports,target['email'],deadline)==
        {'state':'stock_provider_email_verified'},'stock_provider_email_verified')
    checkpoint(15)
    queries=witness.witness_until_decision(original,target,ports,deadline)
    fields=queries.fields;query=fields['decision_query']
    document={name:query[name] for name in ('migration_id','stage_operation_id','command_id','payload_hash')}
    document.update(decision_id=fields['evidence_query']['decision_id'],baseline_hash=fields['baseline_hash'],
        stage_ack_hash=fields['stage_ack_hash'],identity_id=original.fields['original_owner'])
    checkpoint(16)
    C.require(peer_document(key,'migration-readback',document,deadline)=={'state':'purpose_reads_verified'},'purpose_positive')
    ports.exchange_signal('PURPOSE_READS_READY','PRIMARY_STOPPED',deadline)
    checkpoint(17)
    C.require(peer_document(key,'migration-outage',None,deadline)=={'state':'pinned_outage_verified'},'purpose_outage')
    ports.require_custody(deadline)
    checkpoint(18)
    print('COMPLETE',flush=True)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--input', required=True)
    parser.add_argument('--control-key', required=True)
    parser.add_argument('--phased',action='store_true')
    parser.add_argument('--deadline',type=float)
    parser.add_argument('--victim-deadline',type=float)
    args = parser.parse_args()
    checkpoint(0)
    try:
        C.require(os.environ.get('CI') == 'true' and os.environ.get('ARMONEY_DISPOSABLE_CI') == 'true', 'custody')
        checkpoint(1)
        data = C.configuration(C.read_private(args.input))
        key = C.read_private(args.control_key).decode('ascii').strip()
        C.require(re.fullmatch(r'[!-~]{32,512}', key) is not None, 'rpc_control_key')
        if args.phased:
            C.require(args.deadline is not None and 0<args.deadline-time.monotonic()<=900,'original_fixture_deadline')
            execute_phased(data,key,args.deadline,args.victim_deadline)
            return 0
        cases = execute(data, key)
        print(json.dumps({'phase': 'packaged_rpc_runtime', 'status': 'scoped_passed', 'cases': cases,
            'pending': ['migration_v2_positive', 'untrusted_client_certificate', 'missing_client_certificate',
                        'server_hostname_mismatch', 'session_expiry_removal', 'runtime_shutdown_recovery'],
            'whole_issue_complete': False}, separators=(',', ':')))
        return 0
    except Exception as error:
        if args.phased:
            import sys
            sys.stdout.buffer.write(failure_frame(error));sys.stdout.buffer.flush()
            return 1
        print('{"phase":"packaged_rpc_runtime","status":"not_verified","whole_issue_complete":false}')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
