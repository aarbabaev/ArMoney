"""Offline adapter contracts only; synthetic ports never establish runtime migration."""
import copy
import importlib.util
from pathlib import Path
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

HERE = Path(__file__).parent
SPEC = importlib.util.spec_from_file_location('migration_witness', HERE / 'migration-witness.py')
W = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(W)
OWNER, PROFILE, MIGRATION, STAGE, COMMAND, READ_COMMAND, DECISION = [str(uuid.UUID(int=n)) for n in range(1,8)]
ORIGINAL = dict(original_owner=OWNER, original_profile=PROFILE, original_session='s'*43,
    legacy_login='legacy@example.test', legacy_password='synthetic-password-123',phone_number='+971501234567')


def captured():
    stage = dict(protocol_version=1,migration_id=MIGRATION,stage_operation_id=STAGE,command_id=COMMAND,
        decision_command_id=READ_COMMAND,identity_id=OWNER,profile_id=PROFILE,canonical_phone=ORIGINAL['phone_number'],
        email_contact_version=1,email_digest='a'*64,policy_version=1,created_at=1000,authorization_deadline=121000)
    stage['payload_hash']=W.digest('armoney-user-migration-stage-v1',W.STAGE[:-1],stage)
    ack = {key:stage[key] for key in ('protocol_version','migration_id','stage_operation_id','identity_id','profile_id',
        'email_contact_version','email_digest','authorization_deadline','payload_hash')}
    ack.update(baseline_generation=1,contact_mutation_revision=0,projection_present=False,
        projection_revision=None,phone_contact_version=None,verification_epoch=None,baseline_hash='b'*64)
    ack['stage_ack_hash']=W.digest('armoney-user-migration-stage-ack-v1',W.ACK[:-1],ack)
    return dict(stage_request=stage,stage_ack=ack,decision_id=DECISION)


class HistoricalPorts:
    def __init__(self, failure=None): self.calls=[]; self.failure=failure
    def require_custody(self, deadline): W.bounded(deadline)
    def public_request(self,method,path,body,token,deadline):
        self.calls.append((method,path,body,token)); W.bounded(deadline)
        if path==self.failure: return 503,{}
        if path.endswith('/register'): return 202,{'message':'registration_processed'}
        if path.endswith('/login'): return 200,{'access_token':'s'*43,'token_type':'Bearer'}
        if path=='/v1/auth/me': return 200,{'id':OWNER,'email':ORIGINAL['legacy_login']}
        return 200,{'id':PROFILE,'identity_id':OWNER,'phone_number':ORIGINAL['phone_number']}


class WitnessTests(unittest.TestCase):
    def test_historical_seed_uses_supported_public_apis_and_actual_profile_creation(self):
        ports=HistoricalPorts()
        context=W.provision_historical(dict(email=ORIGINAL['legacy_login'],password=ORIGINAL['legacy_password'],
            phone_number=ORIGINAL['phone_number'],display_name='Synthetic Owner'),ports,time.monotonic()+10)
        self.assertEqual(context.fields,ORIGINAL)
        self.assertEqual([(m,p) for m,p,_,_ in ports.calls],[('POST','/v1/auth/register'),('POST','/v1/auth/login'),
            ('GET','/v1/auth/me'),('PUT','/v1/users/me'),('GET','/v1/users/me')])
        self.assertNotIn(ORIGINAL['original_session'],repr(context))
        self.assertNotIn(ORIGINAL['legacy_password'],repr(context))

    def test_cutover_denial_cannot_be_reported_as_seed_success(self):
        ports=HistoricalPorts('/v1/auth/register')
        with self.assertRaisesRegex(W.Rejected,'^migration_witness_rejected$'):
            W.provision_historical(dict(email=ORIGINAL['legacy_login'],password=ORIGINAL['legacy_password'],
                phone_number=ORIGINAL['phone_number'],display_name='Synthetic'),ports,time.monotonic()+10)
        self.assertEqual(len(ports.calls),1)

    def test_original_decision_command_and_generated_hash_are_preserved(self):
        private=W.canonical_queries(captured(),ORIGINAL)
        self.assertEqual(private.fields['decision_query']['command_id'],READ_COMMAND)
        self.assertEqual(private.fields['evidence_query']['decision_id'],DECISION)
        self.assertEqual(private.fields['evidence_query']['payload_hash'],captured()['stage_request']['payload_hash'])
        self.assertNotIn(READ_COMMAND,repr(private))

    def test_hash_owner_ack_and_absent_projection_corruption_fail_closed(self):
        mutations=[lambda c:c['stage_request'].update(payload_hash='c'*64),
            lambda c:c['stage_request'].update(identity_id=str(uuid.UUID(int=99))),
            lambda c:c['stage_ack'].update(stage_ack_hash='c'*64),
            lambda c:c['stage_ack'].update(verification_epoch=1),
            lambda c:c.update(decision_id=str(uuid.UUID(int=0))),
            lambda c:c['stage_request'].update(protocol_version=True)]
        for mutation in mutations:
            with self.subTest(mutation=mutations.index(mutation)):
                value=captured(); mutation(value)
                with self.assertRaises(W.Rejected): W.canonical_queries(value,ORIGINAL)

    def test_no_custody_or_expired_deadline_sends_nothing(self):
        ports=HistoricalPorts()
        with self.assertRaises(W.Rejected): W.provision_historical({},ports,time.monotonic()-1)
        self.assertEqual(ports.calls,[])
        with self.assertRaises(AttributeError):
            W.provision_historical({},object(),time.monotonic()+10)

    def test_real_form_parser_stops_after_decision_and_requires_both_delivered_codes(self):
        prefinal,whole=W.load_drivers()
        calls=[]; codes=[]
        def page(path,number):
            command=str(uuid.UUID(int=number))
            hidden='<input type="hidden" name="csrf" value="'+'c'*43+'"><input type="hidden" name="command_id" value="'+command+'">'
            visible='<input name="code">' if path==whole.CONSUME else ''
            return 200,{'Content-Type':'text/html'},('<form method="post" action="'+path+'">'+hidden+visible+'</form>').encode()
        transitions={whole.STAGE:whole.ISSUE,whole.DECISION:whole.PUBLICATION}
        class Wire:
            def __init__(self,data): self.deadline=time.monotonic()+10; self.consumed=0;self.number=30
            def request(self,url,**kwargs):
                path=url.split('?',1)[0].removeprefix(prefinal.ORIGIN);calls.append(path);self.number+=1
                if path==prefinal.MANAGED_CALLBACK:return page(whole.STAGE,self.number)
                if path==whole.ISSUE:return page(whole.CONSUME,self.number)
                if path==whole.CONSUME:
                    self.assert_code(kwargs['form']['code']);self.consumed+=1
                    return page(whole.ISSUE if self.consumed==1 else whole.DECISION,self.number)
                return page(transitions[path],self.number)
            @staticmethod
            def assert_code(code): W.require(code=='123456')
        def execute(value,data,*,factory,deadline):
            factory(data).request(prefinal.ORIGIN+prefinal.MANAGED_CALLBACK+'?code=synthetic')
        ports=SimpleNamespace(require_custody=lambda d:W.bounded(d),
            acquire_code=lambda channel,command,d:(codes.append((channel,command)) or '123456'),
            before_decision=lambda d:codes.append(("PRIMARY_RESTORED", "")), capture_queries=lambda owner,profile,d:captured())
        with patch.object(prefinal,'execute',execute):
            result=W.witness_until_decision(W.PrivateContext(ORIGINAL),{},ports,time.monotonic()+10,
                drivers=(prefinal,whole),factory=Wire)
        self.assertEqual([c for c,_ in codes],['EMAIL','PHONE','PRIMARY_RESTORED'])
        self.assertEqual(calls,[prefinal.MANAGED_CALLBACK,whole.STAGE,whole.ISSUE,whole.CONSUME,whole.ISSUE,whole.CONSUME,whole.DECISION])
        self.assertNotIn(whole.PUBLICATION,calls);self.assertNotIn(whole.FINAL,calls)
        self.assertEqual(result.fields['decision_query']['command_id'],READ_COMMAND)

    def test_driver_loader_uses_real_existing_source_without_execution(self):
        prefinal,whole=W.load_drivers()
        self.assertTrue(callable(prefinal.execute));self.assertTrue(callable(whole.execute))
        self.assertTrue(callable(whole.PrivateCodeGate))


if __name__=='__main__': unittest.main()
