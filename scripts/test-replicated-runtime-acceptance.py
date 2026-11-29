"""Offline marker guards only. Never starts Docker or funds any database."""
import copy
import importlib.util
import io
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


if __name__ == '__main__':
    unittest.main()
