"""Offline marker guards only. Never starts Docker or funds any database."""
import copy
import importlib.util
import io
import json
from pathlib import Path
import unittest
from types import SimpleNamespace
from unittest.mock import patch

SOURCE = Path(__file__).with_name('replicated-runtime-acceptance.py')
spec = importlib.util.spec_from_file_location('replica_acceptance', SOURCE)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class Guards(unittest.TestCase):
    def setUp(self):
        project = 'armoney-replicated-test-' + 'a' * 32
        services = sorted(runner.REQUIRED)
        self.marker = dict(version=1, source_revision='b' * 40, project=project,
            docker_host=runner.HOST, daemon_id='synthetic-owned-daemon', model_sha256='c' * 64,
            images={name: 'sha256:' + 'd' * 64 for name in services},
            resources={'containers': {name: f'{index + 1:064x}' for index, name in enumerate(services)},
                       'volumes': {project + '_ledger': {'created_at': 'synthetic'}},
                       'networks': {project + '_bank': 'e' * 64}},
            capabilities={'legacy_public_financial': True, 'managed_sso': False},
            quota_bootstrap={'gate_sha256': 'f' * 64, 'init_sha256': 'a' * 64,
                             'boot_id': 'b' * 32, 'not_before_us': 1_000_000,
                             'status': 'initialized_quarantined'}, setup_complete_redis_minute=1)
        self.env = dict(CI='true', ARMONEY_DISPOSABLE_CI='true',
                        ARMONEY_REPLICA_ACCEPTANCE_ISOLATED='true', DOCKER_HOST=runner.HOST)

    def helper_inventory_fixture(self,helper):
        project=self.marker['project'];target='app-gateway' if helper=='fault-gateway' else 'ai-assistant-service';helper_id='1'*64;target_id='2'*64;helper_image='sha256:'+'3'*64;target_image='sha256:'+'4'*64
        run=runner.Run.__new__(runner.Run);run.marker={'daemon_id':'owned','project':project,'source_revision':'b'*40,'images':{helper:helper_image,target:target_image},'resources':{'containers':{helper:helper_id,target:target_id},'networks':{},'volumes':{}}};run.source_images=set();run.archive_sha256=None
        def row(role,identity,image):return {'Id':identity,'Image':image,'Config':{'Labels':{'com.docker.compose.project':project,'com.docker.compose.service':role},'User':'0:0','Entrypoint':['/bin/sh'],'Cmd':['-ec','exec sleep 2100']},'HostConfig':{'NetworkMode':project+'_bank','ReadonlyRootfs':True,'CapDrop':['ALL']},'NetworkSettings':{'Networks':{}},'Mounts':[]}
        rows={helper_id:row(helper,helper_id,helper_image),target_id:row(target,target_id,target_image)};host=rows[helper_id]['HostConfig'];host.update(NetworkMode='container:'+target_id,CapAdd=['CAP_NET_ADMIN'],Tmpfs={'/var/lib/docker':'rw,noexec,nosuid,size=1048576'})
        rows[helper_id]['Mounts']=[{'Type':'tmpfs','Destination':'/var/lib/docker','RW':True}]
        def docker(*args,**kwargs):
            if args[0]=='info':return 'owned'
            if args[0]=='ps':return ' '.join(value if '--no-trunc' in args else value[:12] for value in (helper_id,target_id))
            if args[0]=='inspect':return json.dumps([rows[args[1]]])
            if args[:2]==('image','inspect'):
                return json.dumps([{'Config':{'Labels':{'io.armoney.replica.source-revision':'b'*40,'io.armoney.replica.source-archive-sha256':'c'*64}},'RepoDigests':['docker@sha256:3f3c01aaaebf7cce837356b688b7c059a4749f10bd7660dec7c58fc454a283f0']}])
            raise AssertionError('Unexpected synthetic Engine operation')
        run.docker=docker
        return run,rows,helper_id,target_id

    def test_actual_inventory_admits_only_both_single_net_admin_spellings_for_helper_roles(self):
        for helper in ('fault-gateway','fault-assistant'):
            run,rows,identity,target=self.helper_inventory_fixture(helper)
            for caps in (['NET_ADMIN'],['CAP_NET_ADMIN']):rows[identity]['HostConfig']['CapAdd']=caps;run.inventory()
            for caps in (None,[],['CAP_SYS_ADMIN'],['net_admin'],['NET_ADMIN','CAP_NET_ADMIN'],['CAP_NET_ADMIN','CAP_NET_ADMIN'],['CAP_CAP_NET_ADMIN'],'CAP_NET_ADMIN'):
                rows[identity]['HostConfig']['CapAdd']=caps
                with self.assertRaises(runner.Failed):run.inventory()
            rows[identity]['HostConfig']['CapAdd']=['CAP_NET_ADMIN']
            for field,value in (('CapDrop',['ALL','ALL']),('Privileged',True),('ReadonlyRootfs',False),('NetworkMode','host'),('Binds',['/host:/host'])):
                saved=copy.deepcopy(rows[identity]);rows[identity]['HostConfig'][field]=value
                with self.assertRaises(runner.Failed):run.inventory()
                rows[identity]=saved
            rows[target]['HostConfig']['CapAdd']=['CAP_NET_ADMIN']
            with self.assertRaises(runner.Failed):run.inventory()

    def test_inventory_requests_full_ids_and_rejects_extra_missing_or_same_prefix_actor(self):
        run,rows,identity,target=self.helper_inventory_fixture('fault-gateway');original=run.docker;calls=[]
        def recorded(*args,**kwargs):calls.append(args);return original(*args,**kwargs)
        run.docker=recorded;run.inventory()
        self.assertTrue(all('--no-trunc' in args for args in calls if args[0]=='ps'))
        self.assertEqual(original('ps','-aq').split(),[identity[:12],target[:12]])
        for mutation in ('extra','missing','same_prefix'):
            def changed(*args,mutation=mutation,**kwargs):
                value=original(*args,**kwargs)
                if args[0]=='ps':
                    ids=value.split()
                    if mutation=='extra':ids.append('f'*64)
                    elif mutation=='missing':ids.pop()
                    else:ids[0]=ids[0][:12]+'9'*52
                    return ' '.join(ids)
                return value
            run.docker=changed;runner.qa_checkpoint('INVENTORY');runner.qa_service('fault-assistant')
            try:run.inventory()
            except runner.Failed as error:metadata=runner.failure_metadata(error)
            else:self.fail('Non-exact inventory must fail')
            self.assertEqual(metadata['phase'],'INVENTORY');self.assertEqual(metadata['service'],'OTHER')

    def test_actual_inventory_failure_metadata_survives_later_phase_and_excludes_private_values(self):
        run,rows,identity,target=self.helper_inventory_fixture('fault-assistant');rows[identity]['HostConfig']['CapAdd']=['PRIVATE_CANARY'];runner.qa_checkpoint('INVENTORY')
        try:
            try:run.inventory()
            finally:runner.qa_checkpoint('FINAL_INVENTORY')
        except runner.Failed as error:value=runner.failure_metadata(error)
        else:self.fail('Expected real guard failure')
        self.assertEqual(value['phase'],'INVENTORY');self.assertEqual(value['service'],'fault-assistant');self.assertTrue(value['trace']);self.assertLessEqual(len(value['trace']),6);self.assertIn('inventory',[f['function']for f in value['trace']]);self.assertNotIn('PRIVATE_',json.dumps(value));self.assertNotIn(str(SOURCE.parent),json.dumps(value))
        for change in ({'raw':'PRIVATE_CANARY'},{'phase':'PRIVATE_CANARY'},{'service':[]},{'trace':[{'function':'inventory','line':True}]},{'trace':[{'function':'inventory','line':1,'path':'PRIVATE_CANARY'}]},{'trace':[{'function':'inventory','line':1}]*7}):
            self.assertIsNone(runner.validated_failure_metadata({**value,**change}))

    def test_accepts_closed_synthetic_marker_without_docker(self):
        runner.marker_contract(self.marker, self.env)

    def test_rejects_host_routing_and_spoofed_ci(self):
        for key, value in [('DOCKER_HOST', 'unix:///var/run/docker.sock'), ('CI', 'false'),
                           ('DOCKER_CONTEXT', 'desktop-linux'), ('ARMONEY_REPLICA_ACCEPTANCE_ISOLATED', 'false')]:
            with self.subTest(key=key), self.assertRaises(runner.Failed):
                runner.marker_contract(self.marker, dict(self.env, **{key: value}))

    def test_rejects_persistent_names_missing_replica_and_changed_image(self):
        for mutation in ('project', 'volume', 'replica', 'image', 'extra'):
            marker = copy.deepcopy(self.marker)
            if mutation == 'project': marker['project'] = 'arman-bank'
            elif mutation == 'volume': marker['resources']['volumes'] = {'arman-bank_ledger-data': {}}
            elif mutation == 'replica': del marker['resources']['containers']['payment-b']
            elif mutation == 'image': marker['images']['payment-b'] = 'payment:latest'
            else: marker['raw_secret'] = 'synthetic'
            with self.subTest(mutation=mutation), self.assertRaises(runner.Failed):
                runner.marker_contract(marker, self.env)

    def test_rejects_sql_ids_that_are_not_canonical(self):
        for value in ("x'; DROP TABLE accounts;--", '1-1-1-1-1', None):
            with self.subTest(value=value), self.assertRaises((runner.Failed, ValueError)):
                runner.canonical(value)

    def test_full_phase_requires_all_eight_actual_cases_and_managed_capability(self):
        marker=copy.deepcopy(self.marker);marker['capabilities']['managed_sso']=True
        result={'managed_sso_verified':True,'cancelled':False,'cases':{case:'PASS' for case in runner.CASES}}
        self.assertTrue(runner.full_complete(marker,result))
        self.assertFalse(runner.full_complete(self.marker,result))
        for case in runner.CASES:
            for status in ('PASS_SCOPED','NOT_RUN','FAILED'):
                changed=copy.deepcopy(result);changed['cases'][case]=status
                with self.subTest(case=case,status=status):self.assertFalse(runner.full_complete(marker,changed))
        for key,value in (('managed_sso_verified',False),('managed_sso_verified','true'),('cancelled',True)):
            with self.subTest(key=key,value=value):self.assertFalse(runner.full_complete(marker,dict(result,**{key:value})))
        source = SOURCE.read_text()
        self.assertIn("'verified': False", source)
        self.assertNotIn('UPDATE accounts', source)
        self.assertNotIn('UPDATE payments', source)

    def test_resp_bounds_and_error_reply_never_imply_admission(self):
        for data in (b'-NOSCRIPT synthetic\r\n', b'$9000\r\n', b'*17\r\n', b'+truncated'):
            quota = runner.Quota.__new__(runner.Quota)
            quota.stream = io.BytesIO(data)
            with self.subTest(data=data), self.assertRaises(runner.Failed):
                quota.read()
        quota = runner.Quota.__new__(runner.Quota)
        quota.stream = io.BytesIO(b'*3\r\n:0\r\n:123\r\n:0\r\n')
        self.assertEqual(quota.read(), [0, 123, 0])

    def test_uncertain_redis_send_is_attempted_once(self):
        class Lost:
            attempts = 0
            def sendall(self, payload):
                self.attempts += 1
                raise TimeoutError('synthetic lost response')
        quota = runner.Quota.__new__(runner.Quota)
        quota.socket = Lost()
        with self.assertRaises(TimeoutError):
            quota.command('EVALSHA', 'a' * 40)
        self.assertEqual(quota.socket.attempts, 1)

    def test_edge_authority_cannot_be_changed_to_host_or_plaintext(self):
        good = dict(origin='https://replica.fixture.local:8443', connect_host='edge',
                    connect_port=443, ca_file='/work/private/edge-ca.crt')
        runner.edge_contract(good)
        for name, value in [('origin', 'http://replica.fixture.local:8443'),
                            ('connect_host', 'host.docker.internal'), ('connect_port', 8443)]:
            with self.subTest(name=name), self.assertRaises(runner.Failed):
                runner.edge_contract(dict(good, **{name: value}))

    def test_plain_closed_edge_response_never_becomes_success_body(self):
        self.assertIsNone(runner.http_body(404, b'Not Found'))
        with self.assertRaises(runner.Failed):
            runner.http_body(200, b'Not Found')

    def test_managed_edge_matrix_checks_actual_status_and_owner_on_each_listener(self):
        run=runner.Run.__new__(runner.Run);run.credentials={'sender':{'identity_id':'synthetic-owner','tokens':['private-synthetic-token']}}
        observed=[];force_success=[False]
        class Context:
            def wrap_socket(self,sock,server_hostname):return (sock,server_hostname)
        run.edge_context=Context()
        class Connection:
            def __init__(self,*args,**kwargs):pass
            def request(self,method,path,headers):self.headers=headers
            def getresponse(self):
                target,sni=self.sock;port=target[1];host=self.headers['Host'].split(':')[0]
                expected='replica.fixture.local' if port==443 else 'fixture.local'
                status=200 if force_success[0] or sni==host==expected else 404
                observed.append((port,sni,host,status))
                return SimpleNamespace(status=status,read=lambda limit:b'{"id":"synthetic-owner"}' if status==200 else b'Not Found')
            def close(self):pass
        with patch.object(runner.http.client,'HTTPSConnection',Connection),patch.object(runner.socket,'create_connection',lambda address,timeout:address):
            witnesses=run.managed_edge_origins()
            self.assertEqual(len(witnesses),8)
            self.assertEqual(sum(row['status']==200 for row in witnesses),2)
            force_success[0]=True
            with self.assertRaises(runner.Failed):run.managed_edge_origins()

    def test_managed_marker_requires_real_auxiliary_roles_and_owning_databases(self):
        marker=copy.deepcopy(self.marker);marker['capabilities']['managed_sso']=True
        with self.assertRaises(runner.Failed):runner.marker_contract(marker,self.env)
        for index,name in enumerate(sorted(runner.MANAGED_REQUIRED-set(marker['resources']['containers']))):
            marker['resources']['containers'][name]=f'{index+100:064x}'
            marker['images'][name]='sha256:'+'d'*64
        runner.marker_contract(marker,self.env)
        for name in runner.MANAGED_REQUIRED:
            changed=copy.deepcopy(marker);changed['resources']['containers'].pop(name)
            changed['images'].pop(name)
            with self.subTest(name=name),self.assertRaises(runner.Failed):runner.marker_contract(changed,self.env)

    def test_available_scope_requires_every_available_case_and_keeps_purpose_gap(self):
        cases = {name: 'PASS_SCOPED' for name in runner.CASES}
        cases['purpose-isolation'] = 'NOT_RUN'
        self.assertTrue(runner.scoped_complete('legacy-complete', cases))
        self.assertFalse(runner.scoped_complete('full', cases))
        for name in runner.CASES[:-1]:
            with self.subTest(name=name):
                self.assertFalse(runner.scoped_complete('legacy-complete', dict(cases, **{name: 'NOT_RUN'})))

    def test_financial_scope_never_establishes_available_or_full_scope(self):
        cases = {name: 'NOT_RUN' for name in runner.CASES}
        cases['financial-failover'] = 'PASS_SCOPED'
        self.assertTrue(runner.scoped_complete('financial', cases))
        self.assertFalse(runner.scoped_complete('legacy-complete', cases))
        self.assertFalse(runner.scoped_complete('full', cases))

    def test_payment_owner_database_cannot_target_host_foreign_db_or_http_dispatch(self):
        good = dict(DB_URL='jdbc:postgresql://payment-db:5432/bank', DB_USER='bank',
                    PAYMENT_KAFKA_SAGA_ENABLED='true', LEDGER_BASE_URL='http://ledger-service:8080')
        containers = {'payment-db': 'a' * 64}
        runner.owning_database_contract('payment-service', good, good, containers)
        for field, value in [('DB_URL', 'jdbc:postgresql://host.docker.internal:5432/bank'),
                             ('DB_URL', 'jdbc:postgresql://ledger-db:5432/bank'), ('DB_USER', 'root'),
                             ('PAYMENT_KAFKA_SAGA_ENABLED', 'false'), ('LEDGER_BASE_URL', 'http://host.docker.internal:8080')]:
            with self.subTest(field=field, value=value), self.assertRaises(runner.Failed):
                runner.owning_database_contract('payment-service', good, dict(good, **{field: value}), containers)


class ReadDiagnostics(unittest.TestCase):
    def test_actual_non200_read_captures_closed_witness_and_survives_cleanup(self):
        for status,offset,stage in ((503,0,'BOTH_UP_INITIAL'),(401,7,'SECONDARY_DOWN'),(404,15,'READMITTED')):
            calls=[]
            def http(*args):
                calls.append(args)
                return (status if len(calls)==offset+1 else 200), {'private':'PRIVATE_CANARY'}
            run=object.__new__(runner.Run);run.credentials={'sender':{'wallet_id':'a'*8+'-aaaa-aaaa-aaaa-'+'a'*12,'tokens':['PRIVATE_TOKEN_A','PRIVATE_TOKEN_B']}};run.http=http
            runner.qa_checkpoint('ELIGIBILITY')
            try:run.reads(16,stage=stage)
            except runner.Failed as error:original=error
            else:self.fail('Non200 must still reject')
            runner.qa_checkpoint('FINAL_INVENTORY');runner.qa_service('edge')
            value=runner.failure_metadata(original)
            self.assertEqual(value['phase'],'ELIGIBILITY');self.assertEqual(value['read_witness'],dict(stage=stage,endpoint=('AUTH_ME','USER_ME','WALLETS','PAYMENTS','WALLET_BALANCE','WALLET_BALANCE')[offset%6],gateway=('G1','G2')[(offset//6)%2],iteration=offset//6,status=status,response_code='ABSENT'))
            self.assertEqual(len(calls),offset+1);self.assertNotIn('PRIVATE',json.dumps(value));self.assertNotIn('aaaa',json.dumps(value))
    def test_success_has_exact96_calls_order_and_no_later_stale_witness(self):
        calls=[];run=object.__new__(runner.Run);wallet='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';run.credentials={'sender':{'wallet_id':wallet,'tokens':['TOKEN_A','TOKEN_B']}}
        run.http=lambda *args:(calls.append(args)or(200,{}))
        run.reads(16)
        paths=('/v1/auth/me','/v1/users/me','/v1/wallets','/v1/payments','/v1/wallets/'+wallet+'/balance','/v1/wallets/'+wallet+'/balance')
        self.assertEqual(calls,[(('gateway-g1','gateway-g2')[i%2],'GET',path,('TOKEN_A','TOKEN_B')[i%2])for i in range(16)for path in paths])
        runner.qa_checkpoint('ELIGIBILITY')
        try:runner.need(False)
        except runner.Failed as error:self.assertNotIn('read_witness',runner.failure_metadata(error))
    def test_witness_schema_rejects_unknown_canary_boolean_bounds_and_wrong_phase(self):
        witness=dict(stage='READMITTED',endpoint='PAYMENTS',gateway='G2',iteration=15,status=503,response_code='ABSENT')
        base=dict(phase='ELIGIBILITY',service='OTHER',exception_type='Failed',trace=[],read_witness=witness)
        self.assertEqual(runner.validated_failure_metadata(base)['read_witness'],witness)
        for key,bad in [('stage','PRIVATE_CANARY'),('endpoint','/private/path'),('gateway','unknown'),('iteration',True),('iteration',16),('status',True),('status',99),('status',600),('raw','PRIVATE_CANARY')]:
            changed=copy.deepcopy(base);changed['read_witness'][key]=bad;self.assertIsNone(runner.validated_failure_metadata(changed))
        self.assertIsNone(runner.validated_failure_metadata(dict(base,phase='FINANCIAL')))
        self.assertIsNone(runner.validated_failure_metadata(dict(base,read_witness=None)))

class FullEligibilityPacing(unittest.TestCase):
    def run_fixture(self):
        run=object.__new__(runner.Run);run.credentials={'sender':{'wallet_id':'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','tokens':['A','B']}}
        run.marker={'resources':{'containers':{s:s for s in ('auth-b','user-b','wallet-b','payment-b','ledger-b')}}};return run
    def test_actual_eligibility_all240_first_attempts_share_original_deadline_and_order(self):
        run=self.run_fixture();clock=[0.0];calls=[];stopped=[False];frozen=[0]
        def http(*args,**kw):calls.append((clock[0],args,kw));return 200,{}
        def docker(verb,*args,**kw):
            if verb=='stop':stopped[0]=True;frozen[0]=len(calls)
            if verb=='start':stopped[0]=False
        def snapshots(*args,**kwargs):
            return {'pool':{'auth/auth-b:9090':dict(eligible=not stopped[0],lastSuccessAgeMs=5000,started_attempts=frozen[0]if stopped[0]else len(calls))}}
        run.http=http;run.sessions=lambda:None;run.inventory=lambda:None;run.docker=docker;run.snapshots=snapshots
        with patch.object(runner.time,'monotonic',side_effect=lambda:clock[0]),patch.object(runner.time,'sleep',side_effect=lambda delay:clock.__setitem__(0,clock[0]+delay)):
            result=run.eligibility(deadline=1000)
        self.assertTrue(result['both_up_business_client_starts']);self.assertEqual(len(calls),240)
        self.assertEqual([t for t,_,_ in calls],[i*.5 for i in range(240)])
        paths=('/v1/auth/me','/v1/users/me','/v1/wallets','/v1/payments','/v1/wallets/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/balance','/v1/wallets/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/balance')
        expected=[(('gateway-g1','gateway-g2')[i%2],'GET',path,('A','B')[i%2])for count in (16,8,16)for i in range(count)for path in paths]
        self.assertEqual([args for _,args,_ in calls],expected);self.assertTrue(all(kw=={'deadline':1000}for _,_,kw in calls))
    def test_expired_deadline_and_expiry_during_spacing_never_dispatch(self):
        for deadline,next_at in ((0,0),(.25,.5)):
            run=self.run_fixture();clock=[0.0];calls=[];run.http=lambda *a,**k:calls.append(a)
            with patch.object(runner.time,'monotonic',side_effect=lambda:clock[0]),patch.object(runner.time,'sleep',side_effect=lambda delay:clock.__setitem__(0,clock[0]+delay)):
                with self.assertRaises(runner.Failed):run.reads(16,pacing={'deadline':deadline,'next_at':next_at})
            self.assertEqual(calls,[]);self.assertLessEqual(clock[0],deadline)
    def test_scoped_eligibility_has_same240_requests_without_pacing_or_deadline(self):
        run=self.run_fixture();calls=[];stopped=[False];frozen=[0]
        run.http=lambda *a,**k:(calls.append((a,k))or(200,{}));run.sessions=lambda:None;run.inventory=lambda:None
        def docker(verb,*a,**k):
            if verb=='stop':stopped[0]=True;frozen[0]=len(calls)
            if verb=='start':stopped[0]=False
        run.docker=docker;run.snapshots=lambda *a,**kw:{'p':{'auth/auth-b:9090':dict(eligible=not stopped[0],lastSuccessAgeMs=5000,started_attempts=frozen[0]if stopped[0]else len(calls))}}
        with patch.object(runner.time,'sleep',side_effect=AssertionError('Scoped must not pace')):run.eligibility()
        self.assertEqual(len(calls),240);self.assertTrue(all(not kw for _,kw in calls))
    def test_http_default20_and_original_deadline_cap_and_expiry_no_network(self):
        class Response(io.BytesIO):status=200
        run=self.run_fixture();run.samples=[]
        for deadline,expected in ((None,20),(105,5)):
            opener=SimpleNamespace(open=lambda *a,**kw:Response(b'{}'))
            with patch.object(runner.time,'monotonic',return_value=100),patch.object(runner.urllib.request,'build_opener',return_value=opener):
                with patch.object(opener,'open',side_effect=opener.open)as opened:run.http('gateway-g1','GET','/v1/auth/me','TOKEN',deadline=deadline);self.assertEqual(opened.call_args.kwargs['timeout'],expected)
        with patch.object(runner.time,'monotonic',return_value=100),patch.object(runner.urllib.request,'build_opener')as opened:
            with self.assertRaises(runner.Failed):run.http('gateway-g1','GET','/v1/auth/me','TOKEN',deadline=100)
            opened.assert_not_called()
    def test_full_only_uses_original_managed_deadline_without_new_window(self):
        import inspect
        source=inspect.getsource(runner.main)
        self.assertEqual(source.count('deadline=time.monotonic()+1200'),1)
        self.assertLess(source.index('deadline=time.monotonic()+1200'),source.index('managed.ReplicaLive'))
        self.assertLess(source.index('managed.purpose_isolation'),source.index('run.eligibility(deadline=deadline)'))
        self.assertIn("run.eligibility(deadline=deadline) if args.phase=='full' else run.eligibility()",source)

    def test_response_code_uses_only_actual_same_failure_payload_and_closed_enum(self):
        for body,expected in (({'error':'service_unavailable'},'service_unavailable'),({'error':'auth_unavailable'},'auth_unavailable'),({'error':'PRIVATE_CANARY'},'OTHER'),({'error':None},'OTHER'),({},'ABSENT'),(None,'ABSENT')):
            run=self.run_fixture();run.http=lambda *a,**k:(503,body);runner.qa_checkpoint('ELIGIBILITY')
            try:run.reads()
            except runner.Failed as error:value=runner.failure_metadata(error)
            self.assertEqual(value['read_witness']['response_code'],expected);self.assertNotIn('PRIVATE_CANARY',json.dumps(value))
        witness=dict(stage='READMITTED',endpoint='PAYMENTS',gateway='G2',iteration=0,status=503,response_code='PRIVATE_CANARY')
        self.assertIsNone(runner.validated_read_witness(witness))

class OwnerLeaseIntegration(unittest.TestCase):
    def run_fixture(self):
        run=object.__new__(runner.Run);run.credentials={'sender':{'identity_id':'11111111-1111-1111-1111-111111111111','wallet_id':'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','tokens':['HELD_A','HELD_B']},'recipient':{'tokens':['HELD_C']}}
        return run
    def test_full_all240_batches_exclude_renewals_and_outage_negative_includes_them(self):
        run=self.run_fixture();clock=[0.0];calls=[];events=[];stopped=[False];counters={'auth/auth-a:9090':0,'auth/auth-b:9090':0,'user/user-b:9090':0,'ledger/ledger-b:9090':0}
        class Leases:
            last=None
            def end(self,deadline):return 1000 if deadline is None else deadline
            def before_request(self,deadline):
                due=clock[0]+1 if self.last is None else self.last+1
                clock[0]=max(clock[0],due);self.last=clock[0]
            def lease(self,role,*args):return dict(role=role,tokens=('LEASE_A','LEASE_B'),expires_at=1000)
            def acquire(self,role,deadline,scope,minimum):
                events.append(('renew',scope));counters['auth/auth-a:9090']+=1;clock[0]+=1
                return dict(role=role,tokens=('LEASE_A','LEASE_B'),expires_at=clock[0]+40,scope=scope)
            def token(self,lease,slot,deadline):return lease['tokens'][slot],min(deadline,lease['expires_at'])
            def observe(self,*args):pass
        run.owner_leases=Leases();run.marker={'resources':{'containers':{s:s for s in ('auth-b','user-b','wallet-b','payment-b','ledger-b')}}};run.inventory=lambda:None
        def http(*args,**kw):
            events.append(('read',));calls.append((clock[0],args,kw))
            for key in counters:
                if not stopped[0]or '-b:'not in key:counters[key]+=1
            return 200,{}
        def snapshots(*args,**kwargs):
            events.append(('snapshot',));return {'pool':{key:dict(eligible=not stopped[0]if '-b:'in key else True,lastSuccessAgeMs=5000,started_attempts=count)for key,count in counters.items()}}
        def docker(verb,*args,**kw):
            if verb=='stop':stopped[0]=True
            if verb=='start':stopped[0]=False
        run.http=http;run.snapshots=snapshots;run.docker=docker
        with patch.object(runner.time,'monotonic',side_effect=lambda:clock[0]),patch.object(runner.time,'sleep',side_effect=lambda delay:clock.__setitem__(0,clock[0]+delay)):
            result=run.eligibility(deadline=1000)
        self.assertEqual(len(calls),240);self.assertEqual(sum(event[0]=='renew'for event in events),10);self.assertEqual(sum(event==('renew','PRIMARY_ONLY_OUTAGE')for event in events),2)
        paths=('/v1/auth/me','/v1/users/me','/v1/wallets','/v1/payments','/v1/wallets/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/balance','/v1/wallets/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/balance')
        self.assertEqual([args[:4]for _,args,_ in calls],[(('gateway-g1','gateway-g2')[i%2],'GET',path,('LEASE_A','LEASE_B')[i%2])for count in(16,8,16)for i in range(count)for path in paths])
        self.assertTrue(all(calls[i][0]-calls[i-1][0]>=1 for i in range(1,240)));self.assertTrue(result['no_dispatch_to_ineligible_endpoints'])
        for index,event in enumerate(events):
            if event[0]=='renew':self.assertEqual(events[index+1],('snapshot',));self.assertEqual(events[index+2:index+26],[('read',)]*24);self.assertEqual(events[index+26],('snapshot',))
    def test_expired_frozen_lease_cannot_dispatch_or_renew_mid_batch(self):
        run=self.run_fixture();manager=SimpleNamespace(token=lambda *a:runner.need(False));run.owner_leases=manager;run.http=lambda *a,**kw:self.fail('No expired dispatch')
        run.owner_pair=lambda *a,**kw:self.fail('No implicit frozen renewal')
        with self.assertRaises(runner.Failed):run.owner_http('gateway-g1','GET','/v1/auth/me',lease={'role':'sender'})
    def test_failed_business_response_never_triggers_reauthentication_or_retry(self):
        run=self.run_fixture();calls=[];acquires=[];lease=dict(role='sender',expires_at=100)
        run.owner_leases=SimpleNamespace(token=lambda *a:('FRESH',100),end=lambda *a:100,before_request=lambda *a:None)
        run.owner_pair=lambda *a,**kw:(acquires.append(1)or lease);run.http=lambda *a,**kw:(calls.append((a,kw))or(503,{'error':'service_unavailable'}))
        self.assertEqual(run.owner_http('edge','POST','/v1/payments',body={'amount_minor':125},key='same'),(503,{'error':'service_unavailable'}));self.assertEqual(len(calls),1);self.assertEqual(len(acquires),1)
        self.assertEqual(calls[0][0][4:],({'amount_minor':125},'same'))
    def test_four_money_attempts_remain_concurrent_with_preacquired_frozen_pair(self):
        import concurrent.futures,threading
        run=self.run_fixture();barrier=threading.Barrier(4);calls=[]
        run.owner_leases=SimpleNamespace(token=lambda lease,slot,deadline:(('FRESH_A','FRESH_B')[slot],100))
        run.owner_pair=lambda *a,**kw:self.fail('No auth acquisition in workers')
        def http(*a,**kw):calls.append(a);barrier.wait(timeout=2);return 202,{'id':'payment'}
        run.http=http;lease={'role':'sender'}
        with concurrent.futures.ThreadPoolExecutor(max_workers=4)as pool:results=list(pool.map(lambda i:run.owner_http('edge','POST','/v1/payments',slot=i%2,body={'same':'payload'},key='same-key',lease=lease),range(4)))
        self.assertEqual(len(calls),4);self.assertTrue(all(r[0]==202 for r in results));self.assertEqual({a[3]for a in calls},{'FRESH_A','FRESH_B'});self.assertTrue(all(a[4:]==({'same':'payload'},'same-key')for a in calls))
    def test_financial_lease_placement_and_original_case_deadlines_and_cleanup_failure_scope(self):
        import inspect
        source=inspect.getsource(runner.Run.financial)
        self.assertLess(source.index("self.docker('stop', '--time', '35', *ledgers"),source.index('admission_lease=self.owner_pair'))
        self.assertLess(source.index('admission_lease=self.owner_pair'),source.index('before_edge = self.snapshots'))
        self.assertIn('max_workers=4',source);self.assertIn('pool.map(admit, range(4))',source)
        self.assertEqual(source.count('deadline = time.monotonic() + 180'),1)
        self.assertIn('deadline=other_deadline',source);self.assertIn('deadline=decline_deadline',source)
        main=inspect.getsource(runner.main)
        self.assertLess(main.index("result['cases']['purpose-isolation']='PASS'"),main.index('run.owner_leases=managed.OwnerLeases'))
        self.assertIn("except (Exception,KeyboardInterrupt):result['owner_lease_cleanup_status']='UNAVAILABLE'",main)
        for name in ('public_quotas','drain_origin'):
            method=inspect.getsource(getattr(runner.Run,name));self.assertLess(method.rindex('fresh_window()')if name=='public_quotas'else method.index('time.sleep(60 - seconds % 60 + 0.1)'),method.index('assistant_lease=self.owner_pair')if name=='public_quotas'else method.index("self.owner_http('gateway-g2', 'GET'"))

    def test_raw_held_http_and_security_methods_do_not_opt_in_to_owner_leases(self):
        import inspect
        self.assertNotIn('owner_leases',inspect.getsource(runner.Run.http));self.assertNotIn('owner_http',inspect.getsource(runner.Run.sessions));self.assertNotIn('owner_http',inspect.getsource(runner.Run.redis_faults))
        self.assertNotIn('owner_http',inspect.getsource(runner.Run.managed_edge_origins))

class ColdWalletMetrics(unittest.TestCase):
    def fixture(self):
        run=object.__new__(runner.Run);run.metrics_key='PRIVATE_CANARY';runner.qa_checkpoint('ELIGIBILITY');return run
    def response(self,alias,raw=None):
        class Response(io.BytesIO):status=200
        roles=('auth','user','wallet','payment')if alias.startswith('gateway')else('ledger',)
        body={'pools':{role:{'mode':'balanced','endpoints':[dict(authority=role+'-'+suffix+':9090',eligible=True,lastSuccessAgeMs=0,started_attempts=0,failed_attempts=0)for suffix in('a','b')]}for role in roles}}
        return Response(json.dumps(body).encode()if raw is None else raw)
    def test_only_cold_wallet_b_transport_poll_retries_in_same_fixed_order_then_validates(self):
        for reason in (ConnectionRefusedError('PRIVATE_CANARY'),ConnectionResetError('PRIVATE_CANARY'),TimeoutError('PRIVATE_CANARY')):
            run=self.fixture();clock=[0.0];calls=[];remaining=[2]
            def opened(request,timeout):
                alias=request.host.split(':')[0];calls.append((alias,timeout));self.assertTrue(request.get_header('X-service-key')=='PRIVATE_CANARY')
                if alias=='wallet-b'and remaining[0]:remaining[0]-=1;raise runner.urllib.error.URLError(reason)
                return self.response(alias)
            with patch.object(runner.time,'monotonic',side_effect=lambda:clock[0]),patch.object(runner.time,'sleep',side_effect=lambda delay:clock.__setitem__(0,clock[0]+delay)),patch.object(runner.urllib.request,'urlopen',side_effect=opened):run.wait_wallet_readmission(deadline=1000)
            self.assertEqual([alias for alias,_ in calls],list(runner.METRICS_SERVICES)*3);self.assertEqual(clock[0],.4);self.assertTrue(all(timeout==5 for _,timeout in calls))
    def test_other_service_http_dns_and_schema_errors_fail_immediate_same_exception(self):
        import socket
        for alias,error in [('gateway-g1',runner.urllib.error.URLError(ConnectionRefusedError('PRIVATE_CANARY'))),('gateway-g2',runner.urllib.error.URLError(TimeoutError('PRIVATE_CANARY'))),('wallet-a',runner.urllib.error.URLError(ConnectionResetError('PRIVATE_CANARY'))),('wallet-b',runner.urllib.error.URLError(socket.gaierror('PRIVATE_CANARY'))),('wallet-b',runner.urllib.error.URLError('PRIVATE_CANARY'))]+[('wallet-b',runner.urllib.error.HTTPError('private-url',status,'PRIVATE_CANARY',{},None))for status in(401,403,503)]:
            run=self.fixture();calls=[]
            def opened(request,timeout):
                role=request.host.split(':')[0];calls.append(role)
                if role==alias:raise error
                return self.response(role)
            with patch.object(runner.time,'monotonic',return_value=0),patch.object(runner.time,'sleep',side_effect=AssertionError('Never retry unsupported error')),patch.object(runner.urllib.request,'urlopen',side_effect=opened):
                try:run.wait_wallet_readmission(1000)
                except Exception as actual:self.assertIs(actual,error);value=runner.failure_metadata(actual)
                else:self.fail('Must reject')
            self.assertEqual(len(calls),list(runner.METRICS_SERVICES).index(alias)+1);self.assertNotIn('PRIVATE_CANARY',json.dumps(value));self.assertEqual(value['metrics_witness']['service'],runner.METRICS_SERVICES[alias])
        for raw,kind in ((b'PRIVATE_CANARY','JSONDecodeError'),(b'{}','Failed'),(b'{"pools":[]}', 'Failed')):
            run=self.fixture();calls=[]
            def opened(request,timeout):
                alias=request.host.split(':')[0];calls.append(alias);return self.response(alias,raw if alias=='wallet-b'else None)
            with patch.object(runner.time,'monotonic',return_value=0),patch.object(runner.time,'sleep',side_effect=AssertionError('No JSON/shape retry')),patch.object(runner.urllib.request,'urlopen',side_effect=opened):
                try:run.wait_wallet_readmission(1000)
                except Exception as error:value=runner.failure_metadata(error)
                else:self.fail('Must reject schema')
            self.assertEqual(calls,list(runner.METRICS_SERVICES));self.assertEqual(value['metrics_witness']['http_status'],200);self.assertEqual(value['metrics_witness']['exception_type'],kind);self.assertNotIn('PRIVATE_CANARY',json.dumps(value))
    def test_deadline_caps_each_request_sleep_and_retains_actual_last_failure_after_cleanup(self):
        for global_deadline,expected_end in ((.3,.3),(1000,45)):
            run=self.fixture();clock=[0.0];calls=[]
            def opened(request,timeout):
                alias=request.host.split(':')[0];calls.append((alias,timeout,clock[0]))
                self.assertLessEqual(timeout,expected_end-clock[0]+1e-9)
                if alias=='wallet-b':raise runner.urllib.error.URLError(ConnectionRefusedError('PRIVATE_CANARY'))
                return self.response(alias)
            with patch.object(runner.time,'monotonic',side_effect=lambda:clock[0]),patch.object(runner.time,'sleep',side_effect=lambda delay:clock.__setitem__(0,clock[0]+delay)),patch.object(runner.urllib.request,'urlopen',side_effect=opened):
                try:run.wait_wallet_readmission(global_deadline)
                except Exception as error:original=error
                else:self.fail('No time extension allowed')
            runner.qa_checkpoint('FINAL_INVENTORY');value=runner.failure_metadata(original)
            self.assertEqual(clock[0],expected_end);self.assertEqual(value['phase'],'ELIGIBILITY');self.assertEqual(value['metrics_witness'],dict(stage='READMISSION_DEADLINE',service='wallet-b',http_status=None,exception_type='URLError',transport_reason='ConnectionRefusedError'));self.assertNotIn('PRIVATE_CANARY',json.dumps(value))
            self.assertTrue(all(at<expected_end for _,_,at in calls))
    def test_expired_before_first_fetch_and_default_snapshots_never_retry(self):
        run=self.fixture()
        with patch.object(runner.time,'monotonic',return_value=10),patch.object(runner.urllib.request,'urlopen')as opened:
            with self.assertRaises(runner.Failed):run.wait_wallet_readmission(deadline=10)
            opened.assert_not_called()
        error=runner.urllib.error.URLError(ConnectionRefusedError('PRIVATE_CANARY'))
        with patch.object(runner.urllib.request,'urlopen',side_effect=error)as opened:
            with self.assertRaises(runner.urllib.error.URLError)as captured:run.snapshots(('wallet-b',))
        self.assertIs(captured.exception,error);self.assertFalse(hasattr(error,'qa_metrics_witness'));self.assertEqual(opened.call_count,1)
    def test_metrics_closed_schema_rejects_canary_unknown_status_boolean_and_cross_phase(self):
        witness=dict(stage='FETCH',service='wallet-b',http_status=None,exception_type='URLError',transport_reason='ConnectionRefusedError')
        base=dict(phase='ELIGIBILITY',service='wallet-b',exception_type='OTHER',trace=[],metrics_witness=witness)
        self.assertIsNotNone(runner.validated_failure_metadata(base))
        for key,bad in (('raw','PRIVATE_CANARY'),('service','PRIVATE_CANARY'),('stage','UNKNOWN'),('http_status',True),('http_status',600),('exception_type','PRIVATE_CANARY'),('transport_reason','PRIVATE_CANARY')):
            changed=copy.deepcopy(base);changed['metrics_witness'][key]=bad;self.assertIsNone(runner.validated_failure_metadata(changed))
        self.assertIsNone(runner.validated_failure_metadata(dict(base,phase='FINANCIAL')))
        self.assertIsNone(runner.validated_failure_metadata(dict(base,read_witness={})))

    def test_parent_imports_same_strict_metrics_schema_without_accepting_failed_case(self):
        spec=importlib.util.spec_from_file_location('readmission_parent_contract',SOURCE.with_name('prepare-replica-process.py'));parent=importlib.util.module_from_spec(spec);spec.loader.exec_module(parent)
        witness=dict(stage='FETCH',service='wallet-b',http_status=None,exception_type='URLError',transport_reason='ConnectionRefusedError')
        base=dict(phase='ELIGIBILITY',service='wallet-b',exception_type='OTHER',trace=[],metrics_witness=witness)
        parent.validate_optional_qa_failure({'failure_metadata':base})
        with self.assertRaises(RuntimeError):parent.validate_optional_qa_failure({'failure_metadata':dict(base,metrics_witness=dict(witness,raw='PRIVATE_CANARY'))})
        with self.assertRaises(RuntimeError):parent.validate_optional_qa_failure({'failure_metadata':dict(base,service='app-gateway')})
        with self.assertRaises(RuntimeError):parent.acceptance_receipt({'failure_metadata':base},'full','a'*40,'b'*64)
    def test_unknown_transport_subclasses_are_not_retryable_and_http_never_becomes_transport(self):
        class UnsupportedTimeout(TimeoutError):pass
        run=self.fixture();error=runner.urllib.error.URLError(UnsupportedTimeout('PRIVATE_CANARY'))
        with patch.object(runner.time,'monotonic',return_value=0),patch.object(runner.urllib.request,'urlopen',side_effect=error),patch.object(runner.time,'sleep',side_effect=AssertionError('No unknown retry')):
            with self.assertRaises(runner.urllib.error.URLError)as raised:run.wait_wallet_readmission(100)
        self.assertIs(raised.exception,error);self.assertEqual(error.qa_metrics_witness['transport_reason'],'OTHER')
        invalid=dict(stage='FETCH',service='wallet-b',http_status=503,exception_type='HTTPError',transport_reason='ConnectionRefusedError')
        self.assertIsNone(runner.validated_metrics_witness(invalid))

class CapacityPrincipalIsolation(unittest.TestCase):
    def test_role_selection_is_exact_boolean_and_cross_use_fails_before_files_or_connection(self):
        config=dict(host='redis-quota',port=6379,ca='private',cert='private',key='private',username='replica-proof-capacity',password_file='private')
        marker=RuntimeError('synthetic file boundary')
        for username,admin,capacity,allowed in (
                ('replica-proof-capacity',False,True,True),('replica-proof-observer',False,False,True),('replica-proof-admin',True,False,True),
                ('replica-proof-capacity',False,False,False),('replica-proof-observer',False,True,False),('replica-proof-admin',False,True,False),
                ('replica-proof-capacity',True,True,False),('replica-proof-capacity',False,1,False),('replica-proof-admin',1,False,False)):
            with patch.object(runner,'private_file',side_effect=marker)as private,patch.object(runner.socket,'create_connection')as connect:
                if allowed:
                    with self.assertRaises(RuntimeError)as error:runner.Quota(dict(config,username=username),admin=admin,capacity=capacity)
                    self.assertIs(error.exception,marker);private.assert_called_once()
                else:
                    with self.assertRaises(runner.Failed):runner.Quota(dict(config,username=username),admin=admin,capacity=capacity)
                    private.assert_not_called()
                connect.assert_not_called()
    def test_capacity_selects_only_capacity_role_and_preserves_4097_and_retained_assertions(self):
        run=object.__new__(runner.Run);run.inventory=lambda:None
        calls=[];count=[0]
        class FakeQuota:
            def command(self,*args):
                calls.append(args)
                if args[0]=='TIME':return ['120','0']
                if args[0]=='HLEN':return 4096
                index=count[0];count[0]+=1
                return [0 if index==4096 else 1,180000000,3]
            def close(self):calls.append(('CLOSE',))
        from unittest.mock import Mock
        run.quota=Mock(return_value=FakeQuota())
        with patch.object(runner.time,'sleep'):value=run.capacity({'private':'synthetic config'})
        run.quota.assert_called_once_with({'private':'synthetic config'},capacity=True)
        self.assertEqual(count[0],4098);self.assertEqual(value['new_owner_allows'],4096);self.assertEqual(value['new_owner_exhausted'],1)
        self.assertEqual(calls[-1],('CLOSE',));self.assertTrue(value['existing_owner_retained'])

class AssistantQuotaDiagnostics(unittest.TestCase):
    def fixture(self,statuses,error_at=None,close_failure=False):
        from unittest.mock import Mock
        run=object.__new__(runner.Run);run.owner_sessions=Mock();run.inventory=Mock();run.owner_pair=Mock(return_value=object());run.credentials={'sender':{'tokens':['held0','held1']}}
        quota=Mock();quota.command.side_effect=lambda *args:['120','0'] if args[0]=='TIME' else '60' if args[0]=='HGET' else 1 if args[0]=='HLEN' else ['10']
        if close_failure:quota.close.side_effect=OSError('PRIVATE_CLOSE')
        run.quota=Mock(return_value=quota);run.snapshots=Mock(return_value={});count=[0]
        def auth(*args,**kwargs):count[0]+=1;return (401 if count[0]<=60 else 429),{}
        run.http=Mock(side_effect=auth);calls=[]
        def assistant(*args,**kwargs):
            index=len(calls);calls.append((args,kwargs))
            if error_at is not None and index==error_at[0]:raise error_at[1]
            return statuses[index],{'error':'PRIVATE_BODY_CANARY'}
        run.owner_http=Mock(side_effect=assistant);return run,quota,calls
    def test_existing_eleven_calls_strict_vector_and_private_body_closed(self):
        for statuses in ([503]+[200]*9+[429],[200]*10+[401],[200]*11):
            run,quota,calls=self.fixture(statuses)
            with patch.object(runner.time,'sleep'),self.assertRaises(runner.Failed)as error:run.public_quotas({})
            witness=runner.failure_metadata(error.exception)
            self.assertEqual(witness['phase'],'ASSISTANT_QUOTA');self.assertEqual(len(witness['quota_witness']['observations']),11)
            self.assertEqual([v['status']for v in witness['quota_witness']['observations']],statuses)
            self.assertEqual([v['gateway']for v in witness['quota_witness']['observations']],['G1','G2']*5+['G1'])
            self.assertNotIn('PRIVATE',json.dumps(witness));self.assertEqual(len(calls),11);self.assertEqual(run.http.call_count,62);quota.close.assert_called_once()
    def test_partial_original_exception_survives_cleanup_and_parent_strictly_validates(self):
        primary=TimeoutError('PRIVATE_CANARY');run,quota,calls=self.fixture([200]*11,(3,primary),True)
        with patch.object(runner.time,'sleep'),self.assertRaises(TimeoutError)as actual:run.public_quotas({})
        self.assertIs(actual.exception,primary);value=runner.failure_metadata(primary);self.assertEqual(len(value['quota_witness']['observations']),3);self.assertNotIn('PRIVATE',json.dumps(value));self.assertEqual(len(calls),4)
        spec=importlib.util.spec_from_file_location('quota_parent',SOURCE.with_name('prepare-replica-process.py'));parent=importlib.util.module_from_spec(spec);spec.loader.exec_module(parent)
        parent.validate_optional_qa_failure({'failure_metadata':value})
        bad=copy.deepcopy(value);bad['quota_witness']['raw']='PRIVATE'
        with self.assertRaises(RuntimeError):parent.validate_optional_qa_failure({'failure_metadata':bad})
    def test_strict_schema_and_unchanged_success(self):
        run,quota,calls=self.fixture([200]*10+[429])
        with patch.object(runner.time,'sleep'):result=run.public_quotas({})
        self.assertEqual(result[1]['successful_turns'],10);self.assertEqual(len(calls),11)
        base={'scope':'ASSISTANT_OWNER_BURST','observations':[{'gateway':'G1','slot':0,'status':503,'error_code':'service_unavailable'}]}
        self.assertIsNotNone(runner.validated_quota_witness(base))
        for field,bad in (('gateway','PRIVATE'),('slot',True),('status',True),('status',600),('error_code','PRIVATE')):
            value=copy.deepcopy(base);value['observations'][0][field]=bad;self.assertIsNone(runner.validated_quota_witness(value))
        self.assertIsNone(runner.validated_quota_witness(dict(base,raw='PRIVATE')))
        self.assertIsNone(runner.validated_quota_witness(dict(base,observations=base['observations']*12)))
        value=dict(phase='AUTH_QUOTA',service='OTHER',exception_type='Failed',trace=[],quota_witness=base);self.assertIsNone(runner.validated_failure_metadata(value))

class ManagedAssistantPacing(unittest.TestCase):
    def managed(self,duration=0,remaining=40,cross=False,header=60):
        from unittest.mock import Mock
        run,quota,calls=AssistantQuotaDiagnostics.fixture(self,[200]*10+[429]);clock=[100.];sleeps=[];starts=[];times=[0]
        run.marker={'capabilities':{'managed_sso':True}}
        run.owner_leases=SimpleNamespace(end=lambda:10000)
        lease={'role':'sender','expires_at':0,'tokens':('fixed0','fixed1')}
        def pair(*args,**kwargs):lease['expires_at']=clock[0]+remaining;return lease
        run.owner_pair=Mock(side_effect=pair)
        def command(*args):
            if args[0]=='TIME':
                times[0]+=1;return [str(int(clock[0])+(60 if cross and times[0]==4 else 0)),'0']
            return '60' if args[0]=='HGET' else 1 if args[0]=='HLEN' else ['10']
        quota.command.side_effect=command
        def assistant(*args,**kwargs):
            index=len(starts);starts.append(clock[0]);calls.append((args,kwargs));self.assertIs(kwargs['lease'],lease)
            self.assertEqual(kwargs['deadline'],lease['expires_at']);self.assertEqual(kwargs['slot'],index%2)
            self.assertGreater(kwargs['deadline'],clock[0]);kwargs['quota_observation']['retry_after']=header
            clock[0]+=duration
            return (429 if index==10 else 200),{}
        run.owner_http=Mock(side_effect=assistant)
        def sleep(delay):self.assertGreaterEqual(delay,0);sleeps.append(delay);clock[0]+=delay
        return run,quota,clock,sleep,starts,sleeps,times
    def test_managed_initial_and_actual_start_spacing_slow_calls_do_not_add_post_completion_sleep(self):
        for duration in (0,3):
            run,quota,clock,sleep,starts,sleeps,times=self.managed(duration)
            with patch.object(runner.time,'monotonic',side_effect=lambda:clock[0]),patch.object(runner.time,'sleep',side_effect=sleep):result=run.public_quotas({})
            self.assertEqual(len(starts),11);self.assertTrue(all(b-a>=2.2-1e-9 for a,b in zip(starts,starts[1:])))
            self.assertAlmostEqual(sleeps[2],2.2);self.assertEqual(len(sleeps),3 if duration==3 else 13)
            self.assertEqual(times[0],4);self.assertEqual(result[1]['shared_exhausted'],1);run.owner_pair.assert_called_once_with('sender',minimum=32)
    def test_expired_or_insufficient_lease_global_and_cross_window_never_restart(self):
        for remaining,global_limit in ((1,10000),(40,0)):
            run,quota,clock,sleep,starts,sleeps,times=self.managed(remaining=remaining)
            run.owner_leases.end=lambda:global_limit
            with patch.object(runner.time,'monotonic',side_effect=lambda:clock[0]),patch.object(runner.time,'sleep',side_effect=sleep),self.assertRaises(runner.Failed):run.public_quotas({})
            self.assertEqual(starts,[]);run.owner_pair.assert_called_once()
        run,quota,clock,sleep,starts,sleeps,times=self.managed(remaining=10)
        with patch.object(runner.time,'monotonic',side_effect=lambda:clock[0]),patch.object(runner.time,'sleep',side_effect=sleep),self.assertRaises(runner.Failed):run.public_quotas({})
        self.assertEqual(len(starts),4)
        run,quota,clock,sleep,starts,sleeps,times=self.managed(cross=True)
        with patch.object(runner.time,'monotonic',side_effect=lambda:clock[0]),patch.object(runner.time,'sleep',side_effect=sleep),self.assertRaises(runner.Failed)as error:run.public_quotas({})
        self.assertEqual(len(starts),11);self.assertEqual(times[0],4);self.assertEqual(len(runner.failure_metadata(error.exception)['quota_witness']['observations']),11)
    def test_managed_retry_after_must_be_actual_sixty_and_new_fields_strict(self):
        for header in (None,1,61):
            run,quota,clock,sleep,starts,sleeps,times=self.managed(header=header)
            with patch.object(runner.time,'monotonic',side_effect=lambda:clock[0]),patch.object(runner.time,'sleep',side_effect=sleep),self.assertRaises(runner.Failed)as error:run.public_quotas({})
            rows=runner.failure_metadata(error.exception)['quota_witness']['observations'];self.assertEqual(rows[-1]['retry_after'],header);self.assertEqual(len(starts),11)
            self.assertGreaterEqual(rows[0]['start_ms'],2199)
            for field,value in (('retry_after',True),('retry_after',3601),('start_ms',True),('end_ms',-1)):
                witness={'scope':'ASSISTANT_OWNER_BURST','observations':copy.deepcopy(rows)};witness['observations'][0][field]=value;self.assertIsNone(runner.validated_quota_witness(witness))
    def test_existing_http_header_capture_is_explicit_bounded_and_defaults_unchanged(self):
        from unittest.mock import Mock,MagicMock
        for header,expected in (('60',60),('PRIVATE_CANARY',None),('99999',None),('60 PRIVATE_CANARY',None)):
            run=object.__new__(runner.Run);run.samples=[];response=MagicMock(status=429);response.__enter__.return_value=response;response.read.return_value=b'{"error":"server_busy"}';response.headers={'Retry-After':header}
            opener=Mock();opener.open.return_value=response;observed={};runner.qa_checkpoint('ASSISTANT_QUOTA')
            with patch.object(runner.urllib.request,'build_opener',return_value=opener):result=run.http('gateway-g1','POST','/v1/assistant/messages','held',{},quota_observation=observed)
            self.assertEqual(result,(429,{'error':'server_busy'}));self.assertEqual(observed,{'retry_after':expected});self.assertNotIn('PRIVATE',json.dumps(observed));opener.open.assert_called_once();self.assertEqual(opener.open.call_args.kwargs['timeout'],20)

class FinancialIOWitness(unittest.TestCase):
    def fixture(self):
        run=object.__new__(runner.Run);run.edge_context=object();run.samples=[];runner.qa_checkpoint('FINANCIAL');return run
    def test_mocked_write_headers_body_failures_keep_identity_stage_and_private_data_out(self):
        from unittest.mock import Mock
        for stage,error in (('REQUEST_WRITE',ConnectionResetError('PRIVATE_CANARY')),('RESPONSE_HEADERS',runner.http.client.RemoteDisconnected('PRIVATE_CANARY')),('RESPONSE_BODY',runner.http.client.IncompleteRead(b'PRIVATE_CANARY'))):
            run=self.fixture();clock=[10.];response=SimpleNamespace(status=202);connection=Mock()
            def request(*args,**kwargs):
                clock[0]+=.125
                if stage=='REQUEST_WRITE':raise error
            def headers():
                clock[0]+=.25
                if stage=='RESPONSE_HEADERS':raise error
                return response
            def read(*args):clock[0]+=.5;raise error
            response.read=Mock(side_effect=read);connection.request.side_effect=request;connection.getresponse.side_effect=headers
            context=runner.financial_io_context(2,100,80,1200)
            with patch.object(runner,'EdgeConnection',return_value=connection),patch.object(runner.time,'monotonic',side_effect=lambda:clock[0]):
                try:run.http('edge','POST','/v1/payments','PRIVATE_TOKEN',{'PRIVATE_PAYLOAD':'PRIVATE_CANARY'},'PRIVATE_KEY',deadline=80,financial_io=context)
                except Exception as actual:self.assertIs(actual,error);original=actual
                else:self.fail('Must preserve failure')
            runner.qa_checkpoint('FINAL_INVENTORY');value=runner.failure_metadata(original);w=value['financial_io']
            self.assertEqual(value['phase'],'FINANCIAL');self.assertEqual(value['service'],'edge');self.assertEqual(w['stage'],stage);self.assertEqual(w['attempt'],2);self.assertEqual(w['timeout_ms'],20000);self.assertEqual((w['case_remaining_ms'],w['lease_remaining_ms'],w['global_remaining_ms']),(90000,70000,1190000))
            self.assertEqual(w['http_status'],202 if stage=='RESPONSE_BODY'else None);self.assertFalse(w['close_failed']);self.assertNotIn('PRIVATE',json.dumps(value));connection.request.assert_called_once();connection.close.assert_called_once()
            self.assertEqual(response.read.call_count,1 if stage=='RESPONSE_BODY'else 0)
    def test_primary_error_and_diagnostics_survive_close_failure_without_baseexception_catch(self):
        from unittest.mock import Mock
        run=self.fixture();primary=TimeoutError('PRIVATE_CANARY');connection=Mock();connection.getresponse.side_effect=primary;connection.close.side_effect=ConnectionResetError('PRIVATE_CLOSE_CANARY')
        with patch.object(runner,'EdgeConnection',return_value=connection),patch.object(runner.time,'monotonic',return_value=10):
            try:run.http('edge','POST','/v1/payments','token',{},'key',deadline=15,financial_io=runner.financial_io_context(1,100,15,1200))
            except Exception as actual:self.assertIs(actual,primary)
            else:self.fail('Must retain primary')
        w=runner.failure_metadata(primary)['financial_io'];self.assertTrue(w['close_failed']);self.assertEqual(w['exception_type'],'TimeoutError');self.assertEqual(w['timeout_ms'],5000);self.assertEqual(w['lease_remaining_ms'],5000);self.assertNotIn('PRIVATE',json.dumps(w))
    def test_successful503_stays_one_response_no_retry_no_extra_auth_or_witness(self):
        from unittest.mock import Mock
        run=self.fixture();connection=Mock();response=Mock(status=503);response.read.return_value=b'{"error":"service_unavailable"}';connection.getresponse.return_value=response
        lease=dict(role='sender',expires_at=80);run.owner_pair=Mock(return_value=lease);run.owner_leases=SimpleNamespace(deadline=1200,end=lambda end:end,before_request=Mock(),token=lambda *a:('token',80))
        with patch.object(runner,'EdgeConnection',return_value=connection),patch.object(runner.time,'monotonic',return_value=10):result=run.owner_http('edge','POST','/v1/payments',body={'amount_minor':125},key='same',deadline=100,io_attempt=3)
        self.assertEqual(result,(503,{'error':'service_unavailable'}));run.owner_pair.assert_called_once();connection.request.assert_called_once();connection.getresponse.assert_called_once();response.read.assert_called_once();self.assertEqual(len(run.samples),1)
    def test_expired_pre_dispatch_keeps_guard_and_does_not_create_io_attempt(self):
        run=self.fixture()
        with patch.object(runner,'EdgeConnection')as connection,patch.object(runner.time,'monotonic',return_value=10):
            with self.assertRaises(runner.Failed)as error:run.http('edge','POST','/v1/payments','token',{},'key',deadline=10,financial_io=runner.financial_io_context(1,10,10,1200))
        connection.assert_not_called();self.assertFalse(hasattr(error.exception,'qa_financial_io'))
    def test_malformed_context_and_default_held_request_do_not_export_witness(self):
        from unittest.mock import Mock
        for context in (None,{'raw':'PRIVATE_CANARY'},runner.financial_io_context(True,100,80,1200)):
            run=self.fixture();error=TimeoutError('PRIVATE_CANARY');connection=Mock();connection.getresponse.side_effect=error
            with patch.object(runner,'EdgeConnection',return_value=connection),patch.object(runner.time,'monotonic',return_value=10):
                with self.assertRaises(TimeoutError)as actual:run.http('edge','POST','/v1/payments','held',{},'key',financial_io=context)
            self.assertIs(actual.exception,error);self.assertFalse(hasattr(error,'qa_financial_io'));connection.request.assert_called_once()
    def test_unknown_exception_type_is_closed_other_and_legacy_scope_keeps_existing_timeout(self):
        from unittest.mock import Mock
        class PrivateCanaryException(Exception):pass
        run=self.fixture();run.credentials={'sender':{'tokens':['held']}};error=PrivateCanaryException('PRIVATE_CANARY');connection=Mock();connection.getresponse.side_effect=error
        with patch.object(runner,'EdgeConnection',return_value=connection)as factory,patch.object(runner.time,'monotonic',return_value=10):
            try:run.owner_http('edge','POST','/v1/payments',body={},key='same',deadline=11,io_attempt=1)
            except Exception as actual:self.assertIs(actual,error)
        w=runner.failure_metadata(error)['financial_io'];self.assertEqual(w['exception_type'],'OTHER');self.assertIsNone(w['lease_remaining_ms']);self.assertIsNone(w['global_remaining_ms']);self.assertEqual(w['case_remaining_ms'],1000);self.assertEqual(factory.call_args.kwargs['timeout'],20);self.assertNotIn('PrivateCanary',json.dumps(w))
    def test_scope_absence_old_failure_receipts_and_invalid_numeric_contexts_remain_closed(self):
        value=dict(phase='FINANCIAL',service='OTHER',exception_type='OTHER',trace=[])
        self.assertEqual(runner.validated_failure_metadata(value),value)
        for attempt in (True,0,-1,1001):self.assertIsNone(runner.financial_io_context(attempt,100,80,1200))
        for case in (None,True,float('inf'),float('nan')):self.assertIsNone(runner.financial_io_context(1,case,80,1200))
        context=runner.financial_io_context(1,100,80,1200)
        for timeout,start,now in ((0,10,11),(-1,10,11),(31,10,11),(20,10,float('nan')),(20,10,9)):
            self.assertIsNone(runner.financial_io_failure(TimeoutError(),context,'RESPONSE_HEADERS',None,timeout,start,now))

    def test_replay_wait_exact_managed_sender_scope_and_original_deadline_caps(self):
        from unittest.mock import Mock
        for case_end,lease_end,global_end,expected in ((190,100,1200,30),(25,100,1200,15),(190,23,1200,11),(190,100,17,7)):
            run=self.fixture();run.marker={'capabilities':{'managed_sso':True}}
            lease=dict(role='sender',expires_at=lease_end)
            run.owner_pair=Mock(return_value=lease)
            run.owner_leases=SimpleNamespace(deadline=global_end,end=lambda end:end,before_request=Mock(),token=lambda *a:('token',min(case_end,lease_end-2,global_end)))
            connection=Mock();primary=TimeoutError('PRIVATE_CANARY');connection.getresponse.side_effect=primary
            with patch.object(runner,'EdgeConnection',return_value=connection)as factory,patch.object(runner.time,'monotonic',return_value=10):
                with self.assertRaises(TimeoutError)as actual:run.owner_http('edge','POST','/v1/payments',body={},key='same',deadline=case_end,io_attempt=1)
            self.assertIs(actual.exception,primary);self.assertEqual(factory.call_args.kwargs['timeout'],expected);connection.request.assert_called_once()
            self.assertEqual(runner.failure_metadata(primary)['financial_io']['timeout_ms'],expected*1000)
        for role,managed in (('recipient',True),('sender',False)):
            run=self.fixture();run.marker={'capabilities':{'managed_sso':managed}};lease=dict(role=role,expires_at=100)
            run.owner_pair=Mock(return_value=lease);run.owner_leases=SimpleNamespace(deadline=1200,end=lambda end:end,before_request=Mock(),token=lambda *a:('token',98))
            connection=Mock();connection.getresponse.return_value=Mock(status=503,read=Mock(return_value=b'{"error":"service_unavailable"}'))
            with patch.object(runner,'EdgeConnection',return_value=connection)as factory,patch.object(runner.time,'monotonic',return_value=10):
                self.assertEqual(run.owner_http('edge','POST','/v1/payments',role=role,body={},key='same',deadline=190,io_attempt=1)[0],503)
            self.assertEqual(factory.call_args.kwargs['timeout'],20);connection.request.assert_called_once()
        run=self.fixture();run.marker={'capabilities':{'managed_sso':True}};run.owner_leases=object()
        context=runner.financial_io_context(1,190,100,1200)
        for method,path,phase,ctx,flag in (('GET','/v1/payments','FINANCIAL',context,True),('POST','/v1/other','FINANCIAL',context,True),('POST','/v1/payments','ELIGIBILITY',context,True),('POST','/v1/payments','FINANCIAL',{'private':'CANARY'},True),('POST','/v1/payments','FINANCIAL',context,False)):
            runner.qa_checkpoint(phase);connection=Mock();connection.getresponse.return_value=Mock(status=503,read=Mock(return_value=b'{"error":"service_unavailable"}'))
            with patch.object(runner,'EdgeConnection',return_value=connection)as factory,patch.object(runner.time,'monotonic',return_value=10):
                self.assertEqual(run.http('edge',method,path,'held',{},'same',financial_io=ctx,replay_wait=flag)[0],503)
            self.assertEqual(factory.call_args.kwargs['timeout'],20);connection.request.assert_called_once()
        runner.qa_checkpoint('FINANCIAL')
        with patch.object(runner,'EdgeConnection')as factory,patch.object(runner.time,'monotonic',return_value=10):
            with self.assertRaises(runner.Failed):run.http('edge','POST','/v1/payments','held',{},'same',financial_io=runner.financial_io_context(1,190,11,1200),replay_wait=True)
        factory.assert_not_called()

    def test_strict_schema_timing_bounds_and_parent_imports_reject_malformed_or_failed(self):
        context=runner.financial_io_context(1,100,80,1200);w=runner.financial_io_failure(TimeoutError('PRIVATE_CANARY'),context,'RESPONSE_HEADERS',None,20,10,11)
        self.assertIsNotNone(w);self.assertEqual(w['elapsed_ms'],1000)
        value=dict(phase='FINANCIAL',service='edge',exception_type='OTHER',trace=[],financial_io=w)
        self.assertIsNotNone(runner.validated_failure_metadata(value))
        for key,bad in (('raw','PRIVATE_CANARY'),('attempt',True),('attempt',-1),('timeout_ms',30001),('timeout_ms',True),('elapsed_ms',-1),('lease_remaining_ms',float('inf')),('stage','PRIVATE_CANARY'),('exception_type','PRIVATE_CANARY'),('close_failed',1)):
            changed=copy.deepcopy(value);changed['financial_io'][key]=bad;self.assertIsNone(runner.validated_failure_metadata(changed))
        self.assertIsNone(runner.validated_failure_metadata(dict(value,phase='ELIGIBILITY')));self.assertIsNone(runner.validated_failure_metadata(dict(value,service='app-gateway')));self.assertIsNone(runner.validated_failure_metadata(dict(value,read_witness={})))
        self.assertIsNone(runner.financial_io_context(1,float('nan'),80,1200));self.assertIsNone(runner.financial_io_context(True,100,80,1200));self.assertIsNone(runner.financial_io_failure(TimeoutError(),context,'RESPONSE_HEADERS',None,20,10,9))
        capped=runner.financial_io_failure(TimeoutError(),context,'RESPONSE_HEADERS',None,20,10,4000);self.assertEqual(capped['elapsed_ms'],3600000);self.assertTrue(capped['timing_capped'])
        spec=importlib.util.spec_from_file_location('financial_io_parent',SOURCE.with_name('prepare-replica-process.py'));parent=importlib.util.module_from_spec(spec);spec.loader.exec_module(parent)
        parent.validate_optional_qa_failure({'failure_metadata':value})
        with self.assertRaises(RuntimeError):parent.validate_optional_qa_failure({'failure_metadata':dict(value,financial_io=dict(w,raw='PRIVATE_CANARY'))})
        with self.assertRaises(RuntimeError):parent.acceptance_receipt({'failure_metadata':value},'full','a'*40,'b'*64)

class ForeignWalletNegativeFixtures(unittest.TestCase):
    def fixture(self,responses=None,mutation=None,reserved=False):
        run=object.__new__(runner.Run);runner.qa_checkpoint('FINANCIAL');requests=[];queries=[]
        sender=dict(identity_id='11111111-1111-1111-1111-111111111111',phone_number='+971580000000',wallet_id='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa')
        recipient=dict(identity_id='22222222-2222-2222-2222-222222222222',phone_number='+971580000001',wallet_id='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb')
        payload=dict(source_wallet_id=sender['wallet_id'],recipient_id=recipient['identity_id'],recipient_phone=recipient['phone_number'],currency='AED',amount_minor=125)
        baseline={role:[[['stable-'+str(i)]]for i in range(len(tables))]for role,tables in runner.NEGATIVE_EFFECT_TABLES.items()}
        replies=responses or[(400,{'error':'invalid_request'}),(404,{'error':'not_found'})]
        def http(*args,**kwargs):requests.append((args,copy.deepcopy(kwargs)));return replies[len(requests)-1]
        def sql(service,query):
            queries.append((service,query));self.assertTrue(query.startswith('SELECT '));self.assertNotIn('FOR UPDATE',query)
            if query.startswith('SELECT count(*) FROM payments WHERE'):return '1'if reserved else'0'
            self.assertEqual(query,runner.NEGATIVE_EFFECT_QUERIES[service]);value=copy.deepcopy(baseline[service])
            if mutation is not None and len(requests)>=mutation[0]and service==mutation[1]:value[mutation[2]][0]=['PRIVATE_EFFECT_CANARY']
            return json.dumps(value)
        run.owner_http=http;run.sql=sql
        return run,sender,recipient,payload,requests,queries
    def test_strict_self400_and_genuine_foreign404_use_original_key_without_mutating_payload(self):
        run,sender,recipient,payload,requests,queries=self.fixture();original=copy.deepcopy(payload);key='a'*32
        run.negative_payment_requests(sender,recipient,payload,key)
        self.assertEqual(len(requests),2);self.assertEqual(payload,original)
        for args,kwargs in requests:self.assertEqual(args,('gateway-g2','POST','/v1/payments'));self.assertEqual(kwargs['role'],'recipient');self.assertEqual(kwargs['key'],key)
        self.assertEqual(requests[0][1]['body'],original);self.assertEqual(requests[0][1]['body']['recipient_id'],recipient['identity_id'])
        foreign=requests[1][1]['body'];self.assertNotEqual(foreign['recipient_id'],recipient['identity_id']);self.assertEqual(foreign['recipient_id'],sender['identity_id']);self.assertEqual(foreign['recipient_phone'],sender['phone_number']);self.assertEqual(foreign['source_wallet_id'],sender['wallet_id'])
        self.assertEqual({k:v for k,v in foreign.items()if k not in('recipient_id','recipient_phone')},{k:v for k,v in original.items()if k not in('recipient_id','recipient_phone')})
        self.assertEqual(len(queries),9);self.assertEqual(sum(query.startswith('SELECT count(*) FROM payments WHERE')for _,query in queries),3)
    def test_no_union_status_or_retry_and_actual_response_witness_is_sanitized(self):
        for stage,status in [('self',v)for v in(200,401,404,409,503)]+[('foreign',v)for v in(200,400,401,409,503)]:
            responses=[(400,{'error':'invalid_request'}),(404,{'error':'not_found'})];responses[0 if stage=='self'else 1]=(status,{'error':'PRIVATE_CANARY'})
            run,sender,recipient,payload,requests,queries=self.fixture(responses)
            try:run.negative_payment_requests(sender,recipient,payload,'a'*32)
            except runner.Failed as error:original=error
            else:self.fail('Unexpected status cannot pass')
            runner.qa_checkpoint('FINAL_INVENTORY');value=runner.failure_metadata(original)
            self.assertEqual(value['phase'],'FINANCIAL');self.assertEqual(value['service'],'gateway-g2');self.assertEqual(value['negative_response'],dict(scope='SELF_RECIPIENT'if stage=='self'else'FOREIGN_SOURCE_WALLET',status=status,error_code='OTHER'));self.assertNotIn('PRIVATE',json.dumps(value));self.assertEqual(len(requests),1 if stage=='self'else 2)
    def test_each_immutable_projection_replacement_detected_after_each_negative_without_export(self):
        for negative in(1,2):
            for service,tables in runner.NEGATIVE_EFFECT_TABLES.items():
                for index in range(len(tables)):
                    run,sender,recipient,payload,requests,queries=self.fixture(mutation=(negative,service,index))
                    try:run.negative_payment_requests(sender,recipient,payload,'a'*32)
                    except runner.Failed as error:value=runner.failure_metadata(error)
                    else:self.fail('Equal row count must not hide replacement')
                    self.assertEqual(len(requests),negative);self.assertEqual(value['negative_response']['status'],400 if negative==1 else 404);self.assertNotIn('PRIVATE_EFFECT_CANARY',json.dumps(value))
    def test_recipient_key_reservation_fails_before_request_and_queries_avoid_delivery_mutability(self):
        run,sender,recipient,payload,requests,queries=self.fixture(reserved=True)
        with self.assertRaises(runner.Failed):run.negative_payment_requests(sender,recipient,payload,'a'*32)
        self.assertEqual(requests,[])
        for query in runner.NEGATIVE_EFFECT_QUERIES.values():
            self.assertTrue(query.startswith('SELECT json_build_array('))
            for field in('lease_token','lease_until','next_attempt_at','published_at','delivered_at','attempts'):self.assertNotIn(field,query)
            self.assertNotIn('UPDATE ',query);self.assertNotIn('INSERT ',query);self.assertNotIn('DELETE ',query)
        for key in("bad'key",'PRIVATE_CANARY'):
            run,sender,recipient,payload,requests,queries=self.fixture()
            with self.assertRaises(runner.Failed):run.negative_payment_requests(sender,recipient,payload,key)
            self.assertEqual(queries,[]);self.assertEqual(requests,[])
    def test_negative_response_schema_error_enums_and_parent_strict_import(self):
        run,sender,recipient,payload,requests,queries=self.fixture()
        before=run.negative_payment_effects(recipient['identity_id'],'a'*32)
        for body,expected in ((None,'ABSENT'),({},'ABSENT'),({'error':None},'OTHER'),({'error':'service_unavailable'},'service_unavailable'),({'error':'auth_unavailable'},'auth_unavailable')):
            runner.qa_checkpoint('FINANCIAL')
            try:run.negative_payment_response(503,body,'FOREIGN_SOURCE_WALLET',before,recipient['identity_id'],'a'*32)
            except runner.Failed as error:value=runner.failure_metadata(error)
            self.assertEqual(value['negative_response']['error_code'],expected)
        base=dict(phase='FINANCIAL',service='gateway-g2',exception_type='Failed',trace=[],negative_response=dict(scope='FOREIGN_SOURCE_WALLET',status=503,error_code='service_unavailable'))
        self.assertIsNotNone(runner.validated_failure_metadata(base))
        for key,bad in(('raw','PRIVATE_CANARY'),('status',True),('status',99),('scope','UNKNOWN'),('error_code','PRIVATE_CANARY')):
            changed=copy.deepcopy(base);changed['negative_response'][key]=bad;self.assertIsNone(runner.validated_failure_metadata(changed))
        self.assertIsNone(runner.validated_failure_metadata(dict(base,phase='ELIGIBILITY')));self.assertIsNone(runner.validated_failure_metadata(dict(base,financial_io={})))
        spec=importlib.util.spec_from_file_location('negative_payment_parent',SOURCE.with_name('prepare-replica-process.py'));parent=importlib.util.module_from_spec(spec);spec.loader.exec_module(parent)
        parent.validate_optional_qa_failure({'failure_metadata':base})
        with self.assertRaises(RuntimeError):parent.validate_optional_qa_failure({'failure_metadata':dict(base,negative_response=dict(base['negative_response'],raw='PRIVATE_CANARY'))})
        with self.assertRaises(RuntimeError):parent.acceptance_receipt({'failure_metadata':base},'full','a'*40,'b'*64)

if __name__ == '__main__':
    unittest.main()
