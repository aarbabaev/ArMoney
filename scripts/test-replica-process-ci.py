"""Offline replica-builder contracts. Never executes Docker or financial SQL."""
import ast
import copy
import importlib.util
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('replica_builder',ROOT/'scripts/prepare-replica-process.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class ReplicaBuilder(unittest.TestCase):
    def test_optional_qa_failure_metadata_is_closed_and_cannot_be_promoted_to_success(self):
        value={'phase':'INVENTORY','service':'fault-assistant','exception_type':'Failed','trace':[{'function':'inventory','line':311}]}
        m.validate_optional_qa_failure({'failure_metadata':value})
        for changed in (dict(value,raw='PRIVATE_CANARY'),dict(value,trace=[{'function':'inventory','line':True}]),dict(value,service='PRIVATE_CANARY'),None):
            with self.assertRaises(RuntimeError):m.validate_optional_qa_failure({'failure_metadata':changed})
        with self.assertRaises(RuntimeError):m.acceptance_receipt({'failure_metadata':value},'full','a'*40,'b'*64)

    def test_parent_read_failure_witness_is_strict_and_never_success(self):
        witness=dict(stage='BOTH_UP_INITIAL',endpoint='USER_ME',gateway='G1',iteration=0,status=503,response_code='ABSENT')
        metadata=dict(phase='ELIGIBILITY',service='OTHER',exception_type='Failed',trace=[],read_witness=witness)
        m.validate_optional_qa_failure({'failure_metadata':metadata})
        for changed in (dict(witness,status=True),dict(witness,raw='PRIVATE_CANARY'),dict(witness,gateway='PRIVATE_CANARY'),dict(witness,stage='UNKNOWN'),dict(witness,response_code='PRIVATE_CANARY')):
            with self.assertRaises(RuntimeError):m.validate_optional_qa_failure({'failure_metadata':dict(metadata,read_witness=changed)})
        with self.assertRaises(RuntimeError):m.acceptance_receipt({'failure_metadata':metadata},'full','a'*40,'b'*64)

    def temporal_fixture(self):
        ids={'auth-service':'a'*64,'auth-b':'b'*64};runtime=SimpleNamespace(ids=ids,project='owned-project',nonce='nonce',probe_deadline=100,model={'services':{r:{}for r in ids}},admit_row=lambda row,spec:None)
        qa={'failure_metadata':dict(phase='ELIGIBILITY',service='OTHER',exception_type='Failed',trace=[],read_witness=dict(stage='BOTH_UP_INITIAL',endpoint='USER_ME',gateway='G1',iteration=0,status=503,response_code='service_unavailable'))}
        rows={identity:[{'Id':identity,'Name':'/owned-project-'+role+'-1','Config':{'Labels':{'com.docker.compose.project':'owned-project','com.docker.compose.service':role,m.LABEL:'nonce'}}}]for role,identity in ids.items()}
        return runtime,qa,rows
    def test_temporal_parser_exact_both_streams_no_cause_claim_and_all_ambiguities(self):
        for index in (0,1):
            streams={'auth-service':(b'',b''),'auth-b':(b'',b'')};parts=[b'',b''];parts[index]=b'INFO: AUTH_VALIDATE_FAILURE LOGIN_RATE_LIMITED\n';streams['auth-b']=tuple(parts)
            value=m.parse_auth_temporal(streams);self.assertEqual(value['category'],'LOGIN_RATE_LIMITED');self.assertEqual(value['ambiguity'],'NONE');self.assertEqual(value['scope'],'TEMPORAL_SUPPORT_NOT_SAME_RESPONSE_CAUSE');self.assertIsNotNone(m.validated_auth_temporal(value))
        for raw,ambiguity in ((b'','NO_EVENTS'),(b'AUTH_VALIDATE_FAILURE SUPPRESSED\n','SUPPRESSED'),(b'AUTH_VALIDATE_FAILURE AUTH_UNAVAILABLE\nAUTH_VALIDATE_FAILURE AUTH_UNAVAILABLE\n','MULTIPLE_EVENTS'),(b'WARNING: AUTH_VALIDATE_FAILURE AUTH_UNAVAILABLE\n','MALFORMED'),(b'INFO: AUTH_VALIDATE_FAILURE AUTH_UNAVAILABLE PRIVATE_CANARY\n','MALFORMED'),(b'AUTH_VALIDATE_FAILURE PRIVATE_CANARY\n','MALFORMED')):
            value=m.parse_auth_temporal({'auth-service':(raw,b''),'auth-b':(b'',b'')});self.assertEqual(value['category'],'UNKNOWN');self.assertEqual(value['ambiguity'],ambiguity);self.assertNotIn('PRIVATE_CANARY',json.dumps(value));self.assertIsNotNone(m.validated_auth_temporal(value))
        value=m.parse_auth_temporal({'auth-service':(b'AUTH_VALIDATE_FAILURE AUTH_UNAVAILABLE\n',b''),'auth-b':(b'',b'AUTH_VALIDATE_FAILURE OTHER_UNAVAILABLE\n')});self.assertEqual(value['ambiguity'],'MULTIPLE_EVENTS')
        for malformed in ({},{'PRIVATE_CANARY':(b'',b'')},{'auth-service':(b'',b''),'auth-b':(b'',b''),'raw':b'PRIVATE_CANARY'}):self.assertEqual(m.parse_auth_temporal(malformed)['category'],'UNKNOWN')
    def test_temporal_collector_requires_exact_custody_budget_and_failed_response(self):
        runtime,qa,rows=self.temporal_fixture();since='2026-11-30T10:00:00.000000Z';calls=[]
        def inspect(*args,**kwargs):calls.append(args);return json.dumps(rows[args[1]])
        with patch.object(m.time,'monotonic',return_value=90),patch.object(m,'docker',side_effect=inspect,create=True),patch.object(m,'bounded_auth_logs',side_effect=[((b'',b'INFO: AUTH_VALIDATE_FAILURE AUTH_UNAVAILABLE\n'),None),((b'',b''),None)])as logs:
            result=m.collect_auth_temporal(runtime,qa,since)
        self.assertEqual(result['category'],'AUTH_UNAVAILABLE');self.assertEqual(len(calls),2);self.assertTrue(all(call.args[2]==95 for call in logs.call_args_list))
        for mode in ('id','label','shape','deadline','nonqualifying','exception'):
            runtime,qa,rows=self.temporal_fixture()
            if mode=='id':runtime.ids['auth-b']=runtime.ids['auth-service']
            if mode=='label':rows['a'*64][0]['Config']['Labels'][m.LABEL]='foreign'
            if mode=='shape':runtime.admit_row=lambda *a:(_ for _ in ()).throw(RuntimeError('PRIVATE_CANARY'))
            if mode=='deadline':runtime.probe_deadline=90
            if mode=='nonqualifying':qa['failure_metadata']['read_witness']['response_code']='auth_unavailable'
            with patch.object(m.time,'monotonic',return_value=90),patch.object(m,'docker',side_effect=(RuntimeError('PRIVATE_CANARY')if mode=='exception'else inspect),create=True),patch.object(m,'bounded_auth_logs')as logs:
                value=m.collect_auth_temporal(runtime,qa,since);logs.assert_not_called()
            if mode=='nonqualifying':self.assertIsNone(value)
            else:self.assertEqual(value['category'],'UNKNOWN');self.assertNotIn('PRIVATE_CANARY',json.dumps(value))
    def test_temporal_bounded_log_reader_caps_both_streams_without_persisting(self):
        import io
        def child(stdout,stderr):return SimpleNamespace(stdout=io.BytesIO(stdout),stderr=io.BytesIO(stderr),returncode=0,poll=lambda:0)
        for stdout,stderr,expected in ((b'public',b'INFO: AUTH_VALIDATE_FAILURE AUTH_UNAVAILABLE\n',None),(b'x'*16385,b'','TRUNCATED'),(b'x'*9000,b'y'*9000,'TRUNCATED')):
            with patch.object(m.time,'monotonic',return_value=0),patch.object(m.subprocess,'Popen',return_value=child(stdout,stderr))as spawned:
                value,error=m.bounded_auth_logs('a'*64,'2026-11-30T10:00:00.000000Z',5)
            self.assertEqual(error,expected);self.assertEqual(spawned.call_args.args[0],['docker','--host',m.HOST,'logs','--since','2026-11-30T10:00:00.000000Z','a'*64])
        with patch.object(m.time,'monotonic',return_value=5),patch.object(m.subprocess,'Popen')as spawned:self.assertEqual(m.bounded_auth_logs('a'*64,'unused',5),(None,'DEADLINE'));spawned.assert_not_called()
    def test_temporal_log_timeout_kills_only_owned_cli_and_reports_unknown(self):
        import io
        tick=[0];killed=[]
        def clock():tick[0]+=1;return tick[0]
        child=SimpleNamespace(stdout=io.BytesIO(b''),stderr=io.BytesIO(b''),poll=lambda:-9 if killed else None,kill=lambda:killed.append(True),wait=lambda **kw:-9)
        with patch.object(m.time,'monotonic',side_effect=clock),patch.object(m.time,'sleep'),patch.object(m.subprocess,'Popen',return_value=child):
            value,error=m.bounded_auth_logs('a'*64,'2026-11-30T10:00:00.000000Z',3)
        self.assertEqual((value,error),(None,'DEADLINE'));self.assertEqual(killed,[True])

    def test_temporal_schema_and_finally_preserve_original_failure_before_cleanup(self):
        import inspect,copy
        value=m.auth_temporal_result('NONE',{'auth-service':1},'AUTH_UNAVAILABLE');self.assertIsNotNone(m.validated_auth_temporal(value))
        for changed in (dict(value,raw='PRIVATE_CANARY'),dict(value,category='PRIVATE_CANARY'),dict(value,scope='SAME_RESPONSE_CAUSE'),dict(value,roles=[])):
            self.assertIsNone(m.validated_auth_temporal(changed))
        changed=copy.deepcopy(value);changed['roles'][0]['count']=True;self.assertIsNone(m.validated_auth_temporal(changed))
        source=inspect.getsource(m.main);self.assertLess(source.index('report[\'failure_metadata\']=runtime_failure(error)'),source.index('collect_auth_temporal(runtime'))
        self.assertLess(source.index('collect_auth_temporal(runtime'),source.index('runtime.cleanup()'));self.assertIn("if report['result']=='failed':",source)
        self.assertLess(source.index('qa_started_at=datetime.datetime.now'),source.index("runtime.dc('start','replica-proof-probe')"))
        self.assertIn('runtime.probe_deadline=deadline',inspect.getsource(m.wait_probe_exit))

    def test_probe_exit_failure_checkpoint_overrides_successful_tmpfs_admission(self):
        identity='a'*64;project='armoney-replicated-test-'+'b'*32
        runtime=SimpleNamespace(ids={'replica-proof-probe':identity},project=project,nonce='b'*32,model={'services':{'replica-proof-probe':{}}},admit_row=lambda row,spec:m.runtime_checkpoint('ROW_TMPFS','replica-proof-probe'))
        row={'Id':identity,'Name':'/'+project+'-replica-proof-probe-1','Config':{'Labels':{'com.docker.compose.project':project,'com.docker.compose.service':'replica-proof-probe',m.LABEL:'b'*32}},'State':{'Running':False,'ExitCode':1}}
        with patch.object(m,'docker',return_value=json.dumps([row]),create=True):
            try:m.wait_probe_exit(runtime)
            except RuntimeError as error:value=m.runtime_failure(error)
            else:self.fail('Nonzero actual probe must fail')
        self.assertEqual(value['step'],'PROBE_EXIT');self.assertEqual(value['service'],'replica-proof-probe');self.assertEqual(value['probe_exit_code'],1);self.assertEqual(runtime.probe_exit_code,1)

    def test_full_migration_probe_is_inside_same_exact_get_handler_and_default_source_unchanged(self):
        source=(ROOT/'infra/replicated-runtime/Caddyfile.acceptance-managed').read_text()
        actual=m.full_migration_readmission_config(source)
        self.assertNotIn('_proof_ready',source)
        self.assertEqual(actual.count('rewrite /migration/_proof_ready /health/ready'),1)
        self.assertIn('handle @migrationGet {\n            rewrite /migration/_proof_ready /health/ready\n            import migrationUpstream\n        }',actual)
        self.assertEqual(actual.count('reverse_proxy '),source.count('reverse_proxy '))
        self.assertEqual(actual.count('import migrationUpstream'),source.count('import migrationUpstream'))
        self.assertIn('^/migration/(_proof_ready|legacy|',actual)
        self.assertNotIn('_proof_ready',(ROOT/'infra/replicated-runtime/Caddyfile').read_text())
        for malformed in (source+'\n'+source,source.replace('    handle @migrationGet {','    handle @unknown {'),source.replace('legacy|legacy/verify/status','legacy|unknown'),actual):
            with self.assertRaises(RuntimeError):m.full_migration_readmission_config(malformed)
        function=__import__('inspect').getsource(m.prepare_model)
        self.assertIn("if managed_images is not None:",function)
        self.assertLess(function.index('full_migration_readmission_config'),function.index('config_path.write_text'))
        main=__import__('inspect').getsource(m.main)
        self.assertIn("if mode=='full' else None",main)

    def test_full_origin_guards_are_ordered_before_routes_and_unmatched_hosts_deny(self):
        source=(ROOT/'infra/replicated-runtime/Caddyfile.acceptance-managed').read_text()
        actual=m.full_migration_readmission_config(source)
        self.assertEqual(actual.count('    route {'),2)
        self.assertTrue(actual.endswith('https://:443, https://:8443 {\n    tls /run/replica-managed/edge.crt /run/replica-managed/edge.key\n    respond 404\n}\n'))
        for marker in ('https://replica.fixture.local:443 {','https://fixture.local:8443 {'):
            body=actual.split(marker,1)[1].split('\n}\n',1)[0]
            self.assertLess(body.index('    route {'),body.index('respond @wrongSni 404'))
            self.assertLess(body.index('respond @wrongSni 404'),body.index('handle '))
            self.assertIn('{http.request.tls.server_name} != "" &&',body)
        # Apart from wrapper indentation, SNI expression, proxy policies and headers remain exact.
        for line in source.splitlines():
            if any(word in line for word in ('header_up ','health_','timeout ','lb_','keepalive ','@wrongSni expression')):
                self.assertIn(line.strip(),actual)
        for changed in (source+'https://unexpected:443 {\n respond 200\n}\n',source.replace('https://fixture.local:8443 {','https://other:8443 {'),source.replace('    respond @wrongSni 404','    respond @wrongSni 200',1),source.replace('    respond @wrongSni 404','    respond @wrongSni 404\n    respond @wrongSni 404',1),source.replace('    @wrongSni expression','    @unknown expression',1),source.replace('    handle @oidc {','    route {\n    handle @oidc {',1)):
            with self.assertRaises(RuntimeError):m.full_migration_readmission_config(changed)

    def edge_script(self,deadline=102):
        captured={}
        with patch.object(m.time,'monotonic',return_value=100),patch.object(m,'tool',side_effect=lambda runtime,image,args,mounts,**kw:captured.update(script=args[-1],**kw)):
            self.assertTrue(m.managed_edge_readmitted(self.sso_readmission_runtime(),'probe','migration_delivery','private',[],deadline,'/private/ca.crt'))
        return captured

    def test_edge_gate_budget_noop_invalid_phase_and_expired_no_actor(self):
        captured=self.edge_script();self.assertEqual(captured['timeout'],2);self.assertEqual(captured['deadline'],102)
        for role in ('gateway-g1','gateway-g2','edge'):
            value={'role':role,'gate':'HTTP','http_status':503,'exception_type':'HTTPError'}
            self.assertEqual(m.readiness_failure_metadata(json.dumps({'readiness_failure':value})),value)
        self.assertIn("('edge',self.port)",captured['script']);self.assertIn("server_hostname=self.host",captured['script'])
        self.assertIn('https://fixture.local:8443/migration/_proof_ready',captured['script']);self.assertNotIn('/migration/legacy',captured['script']);self.assertNotIn('Authorization',captured['script'])
        for mode in (None,'http'):
            with patch.object(m,'tool') as tool:
                self.assertFalse(m.managed_edge_readmitted(self.sso_readmission_runtime(mode),'probe','managed_sender','private',[],0,'private'))
                tool.assert_not_called()
        for phase,deadline in (('foreign',102),('managed_sender',100)):
            with patch.object(m.time,'monotonic',return_value=100),patch.object(m,'tool') as tool,self.assertRaises(RuntimeError):
                m.managed_edge_readmitted(self.sso_readmission_runtime(),'probe',phase,'private',[],deadline,'private')
            tool.assert_not_called()

    def test_edge_generated_gate_actual_tls_hostname_ca_shapes_redirect_and_private_canary(self):
        import contextlib,io,ssl,socket,threading,urllib.request
        from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
        from email.message import Message
        # Public synthetic test-only TLS identity; never a deployment credential.
        certificate='-----BEGIN CERTIFICATE-----\nMIIDADCCAeigAwIBAgICBA4wDQYJKoZIhvcNAQELBQAwIDEeMBwGA1UEAwwVcmVw\nbGljYS5maXh0dXJlLmxvY2FsMB4XDTIwMDEwMTAwMDAwMFoXDTQwMDEwMTAwMDAw\nMFowIDEeMBwGA1UEAwwVcmVwbGljYS5maXh0dXJlLmxvY2FsMIIBIjANBgkqhkiG\n9w0BAQEFAAOCAQ8AMIIBCgKCAQEAk8s4iPQO8Xbws7RdOFOepn89RwDmXRE//I19\nRnBNYXWoG9SJTc44WFjt3kiEpQoQ8jJTcxZwsxzJ3ZYW7wUyo7OqcN3CzB+PShfy\njR1WQ6Ek5hHZEV5uqKophMIzFYQzP/04OIkCk5CGXiUs8hFn7cGKOQsy3XiXtvRI\nmG1qJ2u7HKB2zcSPwmIIla+mUTKNCKMWqEyxNOKcorEVqD8tzAibNJsyoBnGGe7n\nMfJ6BZyNTQLPTXoZOFg02b5tlHYgAUlMff3U4D0lUcnwE+vzbKCqH0+HPhiQfQQq\nRZrXkiLQ+AqczKsIXE+/eJFLU/QwDvqpeAzk9zHmTJWiL2+8IQIDAQABo0QwQjAv\nBgNVHREEKDAmghVyZXBsaWNhLmZpeHR1cmUubG9jYWyCDWZpeHR1cmUubG9jYWww\nDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAEtIA2haetTKZyQ7p\n0tg1rmt/syms10Rt0oTosOrdWBfab0f5uTlZv3VZsG7hSNIVOb34u8tXFizlwlKo\n42hfgqfi1zWaZdwCAaiScC9HQzFbJooXYDMYcVjgDJjFwsBiNkVUbZAEhNzVd8wM\n6Q+1AX0s+dXRPP0NV11Kppt6kh9PUBjxAl8KqsywZe/jMhpgfdK4Ui9BSx0qhtue\nxeveVlb/6Flvw8IWVWHIyPGGraye+NyRayoTQNrTk7mM8UFBTT2dX3gSmNue17Ab\nkHUo+n9SM43FolDXGZLTAgKy8EAk0SOA4PeYEMf7to1PtwAMeCzqYLjbNebbk7H5\nSM/iWw==\n-----END CERTIFICATE-----\n'
        private_key='-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCTyziI9A7xdvCz\ntF04U56mfz1HAOZdET/8jX1GcE1hdagb1IlNzjhYWO3eSISlChDyMlNzFnCzHMnd\nlhbvBTKjs6pw3cLMH49KF/KNHVZDoSTmEdkRXm6oqimEwjMVhDM//Tg4iQKTkIZe\nJSzyEWftwYo5CzLdeJe29EiYbWona7scoHbNxI/CYgiVr6ZRMo0IoxaoTLE04pyi\nsRWoPy3MCJs0mzKgGcYZ7ucx8noFnI1NAs9Nehk4WDTZvm2UdiABSUx9/dTgPSVR\nyfAT6/NsoKofT4c+GJB9BCpFmteSItD4CpzMqwhcT794kUtT9DAO+ql4DOT3MeZM\nlaIvb7whAgMBAAECggEADFoTaUTGe/FGGCrGkLbSX1VqhGTjm9sddyjHE8w+d1r7\nOAo5CHbn+CBEjwuOBHIVLPy+QzPYquuIxnttAsBzNUHGiKTMCz3G/rkGJTuSslfF\nKvJKazxycKe6DRWi6dUw6FPsLzNqMvWE+VjPixKf1jvS5sYUE/Tobxq294BLeyxR\n+5DucvvSe/d3kLTFWG8k0IsKmQ5TwqNoGdJiUNcgt5iIYoyyirbdrmrwKcRmj+X0\n3emNJ3z2l1TcboI7CbIw9DuaQuscXKfM+qa2cdlYo+tgb6gEMA9yAvgrRpTl6D1k\nePqNQnAAe2ttygYclrQwG2Tjrh1Qwi/NNHnZO6COcQKBgQDMMSnWu6nSeN5wSFyh\nPaJrTN/OhA+m/K5J/FWI+sjKC/v+JR/Go5B78edhLuoKDcTWZuJ9O2JKQT3OzWkr\nlNLTUw8i4YAqG10rG5P8cMQFr5MnguJdpjSAJGwZC2GzP317aA04b4mExvmwNFnr\nNeZjTOMWI3dWUBxvYhED1Woh2QKBgQC5StZ/W4ezYHESvOW9/SP9bpqT0ZuW4avh\nk/pxehBqJJiY2aKbpwgwupi8ssSOqVsMuqm6wIRDGOu9s3+W2zS7X40uvWmjWTdZ\naMLvTKb6E6iwkL5y0VabBiZpFapVAasnq8Zejpd5icXBbNw9wuZ9W1lGa+szRztC\nBKd51o43iQKBgGLR5EK0/cILlvNWQeYS8xjk0meayAxzu1G5Ghg57pTB6gmcI925\naQJjFyyUTNXixgFRN4mOBMqU+nmsNZrO4p09VFT4N1OpfJSROzRvyp5J03jKwgy6\nlCvz9JDGTlk2f98Kg2Ntr2sf9NUO8PmBU2d5XWlobqfKC4joN/3X+g45AoGADRlO\nSpiU4khqFfIGp8Sye6MLCHIj9qmjdgH5DXacnHRT2VJhXXGUcaVvUL+uh4tPZXn4\nr7wWXYvwdmuvFGIQu0JI/8niIusWr5ppVXNsxncHUNwaqpFD9xebNYiTjwjcKaTK\nFDsuWCg2M7NXaoJRuwDvMbxFV02s0cD0efeB/EkCgYBuvu4THmPDt01COfejwYR3\nWlOmYURj29BAlm6265kdIPPeMdk9zCjiJFp35eEiNRc1xx3k9y2vgoLbDU5YrcsJ\n//E9DS9te3WHyIzySImQT93YMZc6RbORwMydd1pMTBZd1Kn+WNzrmqEBdF1ov+MC\n+MJJkOtfbAYlb3jg/TYLyw==\n-----END PRIVATE KEY-----\n'
        class Reply:
            status=200
            def __init__(self):self.headers=Message();self.headers['Content-Type']='application/json; charset=UTF-8'
            def read(self,size):return b'{"status":"UP"}'
            def __enter__(self):return self
            def __exit__(self,*args):pass
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_GET(self):
                self.server.paths.append(self.path)
                self.send_response(200 if self.server.migration_only and self.path=='/health/ready' else self.server.code)
                self.send_header('Content-Type',self.server.media)
                if self.server.code==302:self.send_header('Location','https://PRIVATE_CANARY.invalid/')
                self.end_headers();self.wfile.write(self.server.payload)
        with tempfile.TemporaryDirectory() as temp:
            ca=Path(temp)/'ca.crt';ca.write_text(certificate);key=Path(temp)/'key.pem';key.write_text(private_key)
            server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
            tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(ca,key)
            server.socket=tls.wrap_socket(server.socket,server_side=True)
            worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
            original_build=urllib.request.build_opener;original_connect=socket.create_connection
            try:
                for code,media,payload,expected,migration_only in ((200,'Application/JSON; charset="utf-8"',b'{"status":"UP"}',0,False),(302,'application/json',b'PRIVATE_CANARY',1,False),(200,'application/json',b'PRIVATE_CANARY',1,False),(200,'text/plain',b'{"status":"UP"}',1,False),(503,'application/json',b'{"status":"UP"}',1,True)):
                    server.code=code;server.media=media;server.payload=payload;server.migration_only=migration_only;server.paths=[];calls=[]
                    script=self.edge_script()['script'].replace(repr('/private/ca.crt'),repr(str(ca)))
                    def build(*handlers):
                        actual=original_build(*handlers)
                        class Routed:
                            def open(self,url,**kwargs):
                                calls.append(url)
                                if url.startswith('http://gateway-'):return Reply()
                                return actual.open(url,**kwargs)
                        return Routed()
                    def connect(address,*args,**kw):
                        self.assertIn(address,(('edge',443),('edge',8443)));return original_connect(('127.0.0.1',server.server_port),*args,**kw)
                    stderr=io.StringIO()
                    with patch.object(urllib.request,'build_opener',side_effect=build),patch.object(socket,'create_connection',side_effect=connect),contextlib.redirect_stderr(stderr):
                        with self.assertRaises(SystemExit) as result:exec(compile(script,'technical-gate','exec'),{})
                    self.assertEqual(result.exception.code,expected)
                    self.assertEqual(calls[:2],['http://gateway-g1:8080/health/ready','http://gateway-g2:8080/health/ready'])
                    self.assertTrue(all(path in ('/health/ready','/migration/_proof_ready') for path in server.paths))
                    if expected==0:self.assertEqual(server.paths,['/health/ready','/migration/_proof_ready'])
                    if migration_only:
                        self.assertEqual(server.paths[0],'/health/ready');self.assertTrue('/migration/_proof_ready' in server.paths)
                        self.assertEqual(json.loads(stderr.getvalue())['readiness_failure']['http_status'],503)
                    self.assertNotIn('PRIVATE_CANARY',stderr.getvalue())
                    if expected:self.assertEqual(json.loads(stderr.getvalue())['readiness_failure']['role'],'edge')
                server.code=200;server.media='application/json';server.payload=b'{"status":"UP"}';server.migration_only=False
                script=self.edge_script()['script'].replace(repr('/private/ca.crt'),repr(str(ca)))
                system_context=ssl.create_default_context();stderr=io.StringIO()
                with patch.object(urllib.request,'build_opener',side_effect=build),patch.object(socket,'create_connection',side_effect=connect),patch.object(ssl,'create_default_context',return_value=system_context),contextlib.redirect_stderr(stderr):
                    with self.assertRaises(SystemExit) as result:exec(compile(script,'untrusted-technical-gate','exec'),{})
                self.assertEqual(result.exception.code,1);self.assertNotIn('PRIVATE_CANARY',stderr.getvalue())
            finally:server.shutdown();server.server_close();worker.join(2)

    def sso_readmission_runtime(self,transport='grpc'):
        return SimpleNamespace(model={'services':{'sso-service':{'environment':{'INTERNAL_RPC_TRANSPORT':transport}}}})
    def test_retained_channel_gate_uses_original_remaining_deadline_fixed_private_route_and_no_default_mode_work(self):
        runtime=self.sso_readmission_runtime();captured={}
        def admitted(runtime,image,args,mounts,**kwargs):captured.update(args=args,**kwargs);return 0,''
        with patch.object(m.time,'monotonic',return_value=100),patch.object(m,'tool',side_effect=admitted):
            self.assertTrue(m.managed_sso_readmitted(runtime,'probe','managed_recipient','private',[],112))
        self.assertEqual(captured['deadline'],112);self.assertEqual(captured['timeout'],12)
        self.assertIn('time.monotonic()+12',captured['args'][-1]);self.assertIn('/sso/realms/armoney/armoney-status/rpc-ready',captured['args'][-1])
        self.assertNotIn('/token',captured['args'][-1]);self.assertNotIn('HealthGrpc',captured['args'][-1]);self.assertNotIn('Authorization',captured['args'][-1])
        for transport in (None,'http'):
            with patch.object(m,'tool') as tool:self.assertFalse(m.managed_sso_readmitted(self.sso_readmission_runtime(transport),'probe','managed_sender','private',[],0))
            tool.assert_not_called()
        for phase in ('historical','provision','OTHER','auth-service',None):
            with patch.object(m,'tool') as tool,self.assertRaises(RuntimeError):m.managed_sso_readmitted(runtime,'probe',phase,'private',[],112)
            tool.assert_not_called()
        for deadline in (99,100,True,float('nan'),float('inf')):
            with patch.object(m.time,'monotonic',return_value=100),patch.object(m,'tool') as tool,self.assertRaises(RuntimeError):m.managed_sso_readmitted(runtime,'probe','managed_sender','private',[],deadline)
            tool.assert_not_called()
    def test_generated_readmission_polls_only_technical_endpoint_until_typed_empty200_and_never_redirects(self):
        from email.message import Message
        import contextlib,io,urllib.error,urllib.request
        runtime=self.sso_readmission_runtime();captured={}
        with patch.object(m.time,'monotonic',return_value=0),patch.object(m,'tool',side_effect=lambda runtime,image,args,mounts,**kwargs:captured.update(script=args[-1])):
            m.managed_sso_readmitted(runtime,'probe','managed_sender','private',[],2)
        class Response:
            status=200
            def __init__(self,media,body):self.headers=Message();self.headers['Content-Type']=media;self.body=body;self.sizes=[]
            def read(self,size):self.sizes.append(size);return self.body[:size]
            def __enter__(self):return self
            def __exit__(self,*args):pass
        for media in ('application/json','application/json;charset=UTF-8','APPLICATION/JSON; charset="utf-8"'):
            clock=[0.0];response=Response(media,b'');failure=urllib.error.HTTPError('private',503,'PRIVATE_CANARY',{},io.BytesIO(b'PRIVATE_CANARY'));opener=SimpleNamespace(open=unittest.mock.Mock(side_effect=[failure,response]))
            with patch('time.monotonic',side_effect=lambda:clock[0]),patch('time.sleep',side_effect=lambda pause:clock.__setitem__(0,clock[0]+pause)),patch('urllib.request.build_opener',return_value=opener) as build,contextlib.redirect_stderr(io.StringIO()) as stderr:
                with self.assertRaises(SystemExit) as done:exec(captured['script'],{})
            self.assertEqual(done.exception.code,0);self.assertEqual(stderr.getvalue(),'');self.assertEqual(opener.open.call_count,2);self.assertEqual(response.sizes,[1])
            self.assertTrue(all(call.args[0]=='http://sso-service:8080/sso/realms/armoney/armoney-status/rpc-ready' and 0<call.kwargs['timeout']<=2 for call in opener.open.call_args_list))
            self.assertIsNone(build.call_args.args[1].redirect_request(None,None,None,None,None,None))
        for media,body in (('text/html',b''),('application/json',b'PRIVATE_CANARY')):
            clock=[0.0];response=Response(media,body);opener=SimpleNamespace(open=unittest.mock.Mock(return_value=response))
            with patch('time.monotonic',side_effect=lambda:clock[0]),patch('time.sleep',side_effect=lambda pause:clock.__setitem__(0,clock[0]+pause)),patch('urllib.request.build_opener',return_value=opener),contextlib.redirect_stderr(io.StringIO()) as stderr:
                with self.assertRaises(SystemExit) as done:exec(captured['script'],{})
            self.assertEqual(done.exception.code,1);self.assertNotIn('PRIVATE',stderr.getvalue());self.assertEqual(clock[0],2)
            self.assertEqual(json.loads(stderr.getvalue())['readiness_failure']['role'],'sso-service')
    def test_tool_admission_delay_is_charged_to_same_phaseend_and_expiry_prevents_child_start(self):
        identity='sha256:'+'a'*64;args=('python3','-B','-c','pass')
        for after_create,permitted in ((108,True),(111,False)):
            runtime,calls,base,result=self.tool_harness(identity,args);clock=[100]
            def docker(*values):
                response=base(*values)
                if values[0]=='create':clock[0]=after_create
                return response
            with patch.object(m.time,'monotonic',side_effect=lambda:clock[0]),patch.object(m,'docker',side_effect=docker,create=True),patch.object(m.subprocess,'run',return_value=result) as start:
                if permitted:
                    m.tool(runtime,identity,args,[],timeout=360,deadline=110);self.assertEqual(start.call_args.kwargs['timeout'],2)
                else:
                    with self.assertRaises(RuntimeError):m.tool(runtime,identity,args,[],timeout=360,deadline=110)
                    start.assert_not_called()
            self.assertFalse(runtime.jobs);self.assertTrue(any(row[:2]==('rm','-f') for row in calls))
        with patch.object(m.time,'monotonic',return_value=100),patch.object(m.subprocess,'run') as start,patch.object(m,'docker',create=True) as docker,self.assertRaises(RuntimeError):m.tool(SimpleNamespace(),'unused',args,[],deadline=99)
        start.assert_not_called();docker.assert_not_called()
    def test_initial_migration503_shape_is_closed_scoped_and_not_provenance_authority(self):
        base={'phase':'migration','exception_type':'OTHER','http_status':503,'trace':[],'migration_response_provenance':'UNKNOWN',
              'migration_response_shape':{'content_type_shape':'MISSING','body_shape':'EMPTY','body_length_bucket':'ZERO'}}
        def envelope(value):return json.dumps({'managed_failure':value})+'\nManaged replica preparation non-PASS; private diagnostics withheld'
        self.assertEqual(base,m.managed_failure_metadata(envelope(base)))
        for shape in ({'content_type_shape':'EQUIVALENT','body_shape':'AUTH_STATIC','body_length_bucket':'NONZERO'},
                      {'content_type_shape':'CANONICAL','body_shape':'GATEWAY_STATIC','body_length_bucket':'NONZERO'}):
            actual=copy.deepcopy(base);actual['migration_response_shape']=shape
            self.assertEqual('UNKNOWN',m.managed_failure_metadata(envelope(actual))['migration_response_provenance'])
        for key,entry in (('phase','enroll_sender'),('http_status',200),('http_status',502),('migration_response_provenance','PRIVATE_CANARY')):
            actual=copy.deepcopy(base);actual[key]=entry;self.assertIsNone(m.managed_failure_metadata(envelope(actual)))
        actual=copy.deepcopy(base);actual.pop('migration_response_provenance');self.assertIsNone(m.managed_failure_metadata(envelope(actual)))
        for shape in ({'content_type_shape':'PRIVATE_CANARY','body_shape':'EMPTY','body_length_bucket':'ZERO'},
                      {'content_type_shape':'MISSING','body_shape':'EMPTY','body_length_bucket':'NONZERO'},
                      {'content_type_shape':'MISSING','body_shape':'EMPTY','body_length_bucket':True},
                      {'content_type_shape':'MISSING','body_shape':'EMPTY','body_length_bucket':'ZERO','raw_body':'PRIVATE_CANARY'}):
            actual=copy.deepcopy(base);actual['migration_response_shape']=shape;self.assertIsNone(m.managed_failure_metadata(envelope(actual)))
    def test_first_email_send_feedback_is_closed_and_bound_only_to_matching_native_v3_failure(self):
        native={'diagnostic':'NATIVE_DELIVERY_READ_V3','read_stage':'DB_ACCEPTANCE','failure_kind':'DEADLINE','worker_state':'NOT_CLAIMED','smtp_health':'HEALTHY','read_purpose':'REGISTRATION_EMAIL','challenge_state':'ENROLLMENT_MISSING','outbox_state':'NONE','attempt_bucket':'NONE'}
        value={'phase':'enroll_recipient','exception_type':'OTHER','http_status':503,'trace':[],'native_delivery_read':native,'registration_send_feedback':{'read_purpose':'REGISTRATION_EMAIL','kind':'VERIFICATION_UNAVAILABLE'}}
        def envelope(value):return json.dumps({'managed_failure':value})+'\nManaged replica preparation non-PASS; private diagnostics withheld'
        for phase in ('enroll_sender','enroll_recipient'):
            for kind in ('ACKNOWLEDGED','BRIDGE_REJECTED','VERIFICATION_UNAVAILABLE','UNKNOWN'):
                actual=copy.deepcopy(value);actual['phase']=phase;actual['registration_send_feedback']['kind']=kind
                self.assertEqual(actual,m.managed_failure_metadata(envelope(actual)))
        bad=[]
        for key,entry in (('phase','migration'),('http_status',200),('http_status',502)):
            actual=copy.deepcopy(value);actual[key]=entry;bad.append(actual)
        for feedback in ({'read_purpose':'REGISTRATION_PHONE','kind':'UNKNOWN'},{'read_purpose':'REGISTRATION_EMAIL','kind':'PRIVATE_CANARY'},{'read_purpose':'REGISTRATION_EMAIL','kind':True},{'read_purpose':'REGISTRATION_EMAIL','kind':'UNKNOWN','extra':True}):
            actual=copy.deepcopy(value);actual['registration_send_feedback']=feedback;bad.append(actual)
        actual=copy.deepcopy(value);actual.pop('native_delivery_read');bad.append(actual)
        actual=copy.deepcopy(value);actual['native_delivery_read']['read_purpose']='REGISTRATION_PHONE';bad.append(actual)
        actual=copy.deepcopy(value);actual['native_delivery_read']={'diagnostic':'NATIVE_DELIVERY_READ_V1','read_stage':'CAPTURE','failure_kind':'DEADLINE'};bad.append(actual)
        for actual in bad:self.assertIsNone(m.managed_failure_metadata(envelope(actual)))
    def test_quota_bootstrap_wire_string_converts_once_into_actual_strict_marker(self):
        import importlib.util
        spec=importlib.util.spec_from_file_location('qa_quota_contract',ROOT/'scripts/replicated-runtime-acceptance.py');qa=importlib.util.module_from_spec(spec);spec.loader.exec_module(qa)
        token='a'*32;project='armoney-replicated-test-'+token
        boot={'gate_sha256':'b'*64,'init_sha256':'c'*64,'boot_id':token,'not_before_us':'1796000000000000','status':'initialized_quarantined'}
        marker={'version':1,'source_revision':'d'*40,'project':project,'docker_host':qa.HOST,'daemon_id':'owned','model_sha256':'e'*64,
                'resources':{'containers':{role:f'{i+1:064x}' for i,role in enumerate(sorted(qa.REQUIRED))},'volumes':{},'networks':{}},'capabilities':{'legacy_public_financial':True,'managed_sso':False},'quota_bootstrap':m.quota_marker_bootstrap(boot),'setup_complete_redis_minute':1}
        marker['images']={role:'sha256:'+'f'*64 for role in qa.REQUIRED}
        env={'DOCKER_HOST':qa.HOST,'CI':'true','ARMONEY_DISPOSABLE_CI':'true','ARMONEY_REPLICA_ACCEPTANCE_ISOLATED':'true'}
        qa.marker_contract(marker,env);self.assertIs(type(marker['quota_bootstrap']['not_before_us']),int);self.assertIs(type(boot['not_before_us']),str)
        for value in (True,1,'0','01','+1',' 1','1\n','Ù¡','4102444800000000','9999999999999999'):
            with self.assertRaises(RuntimeError):m.quota_marker_bootstrap(dict(boot,not_before_us=value))

    def test_initial_migration503_provenance_exact_optional_parent_contract(self):
        def envelope(value):return json.dumps({'managed_failure':value})+'\nManaged replica preparation non-PASS; private diagnostics withheld'
        base={'phase':'migration','exception_type':'OTHER','http_status':503,'trace':[]}
        for label in ('GATEWAY_REJECTION','AUTH_UNAVAILABLE','UNKNOWN'):
            value=dict(base,migration_response_provenance=label)
            self.assertEqual(value,m.managed_failure_metadata(envelope(value)))
        for value in (dict(base,migration_response_provenance='PRIVATE_CANARY'),dict(base,migration_response_provenance=True),dict(base,migration_response_provenance='UNKNOWN',http_status=404),dict(base,migration_response_provenance='UNKNOWN',phase='enroll_sender')):
            self.assertIsNone(m.managed_failure_metadata(envelope(value)))
        spec=importlib.util.spec_from_file_location('same_wire_provenance',ROOT/'scripts/replica-managed-witness.py');w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
        core,_=w.drivers();observation={};factory=w.migration_initial_status_factory(core,observation);wire=factory.__new__(factory)
        def operation():core.expected_status(wire.request('https://fixture.local:8443/migration/legacy')[0],200)
        with patch.object(core.Wire,'request',return_value=(503,{'Content-Type':'text/plain; charset=utf-8'},b'Migration request rejected')):
            with self.assertRaises(core.Rejected) as caught:w.with_initial_migration_status(operation,observation)
        result=w.failure_diagnostic(caught.exception,'migration');self.assertEqual(result,m.managed_failure_metadata(envelope(result)))

    def test_v3_parent_accepts_only_exact_nine_fields_and_rejects_duplicate_projection(self):
        native={'diagnostic':'NATIVE_DELIVERY_READ_V3','read_stage':'CAPTURE','failure_kind':'DEADLINE','worker_state':'CAPTURED','smtp_health':'HEALTHY','read_purpose':'REGISTRATION_PHONE','challenge_state':'OPEN','outbox_state':'ACCEPTED','attempt_bucket':'NONZERO'}
        def envelope(value):return json.dumps({'managed_failure':{'phase':'enroll_recipient','exception_type':'OTHER','http_status':503,'trace':[],'native_delivery_read':value}})+'\nManaged replica preparation non-PASS; private diagnostics withheld'
        self.assertEqual(native,m.managed_failure_metadata(envelope(native))['native_delivery_read'])
        self.assertIsNotNone(m.managed_failure_metadata(envelope(dict(native,challenge_state='LOCKED'))))
        self.assertIsNone(m.managed_failure_metadata(envelope(dict(native,challenge_state='LOCKED_UNKNOWN'))))
        for key in ('read_purpose','challenge_state','outbox_state','attempt_bucket'):
            for value in (dict(native,**{key:'PRIVATE_CANARY'}),{k:v for k,v in native.items() if k!=key}):self.assertIsNone(m.managed_failure_metadata(envelope(value)))
        self.assertIsNone(m.managed_failure_metadata(envelope(dict(native,extra=True))))
        self.assertIsNone(m.managed_failure_metadata(envelope(native).replace('"attempt_bucket": "NONZERO"','"attempt_bucket":"NONZERO","attempt_bucket":"ZERO"')))

    def test_v2_native_closed_worker_and_global_smtp_markers_roundtrip_without_causality(self):
        base={'diagnostic':'NATIVE_DELIVERY_READ_V2','read_stage':'CAPTURE','failure_kind':'OTHER','worker_state':'NOT_CLAIMED','smtp_health':'HEALTHY'}
        def envelope(native,status=503):
            value={'phase':'enroll_sender','exception_type':'OTHER','http_status':status,'trace':[],'native_delivery_read':native}
            return json.dumps({'managed_failure':value})+'\nManaged replica preparation non-PASS; private diagnostics withheld'
        for worker in ('NOT_CLAIMED','CLAIMED','VALIDATED','TRANSPORT_REJECTED','TRANSPORT_ACK','RECEIVE_REJECTED','CAPTURED','FINISH_REJECTED','ACCEPTED','BLOCKED'):
            for health in ('HEALTHY','FAILED_BEFORE_ACK','FAILED_AFTER_ACK','CLOSED'):
                native=dict(base,worker_state=worker,smtp_health=health)
                self.assertEqual(native,m.managed_failure_metadata(envelope(native))['native_delivery_read'])
        for bad in (dict(base,worker_state='PRIVATE_CANARY'),dict(base,smtp_health='UNKNOWN'),dict(base,extra='PRIVATE_CANARY'),dict(base,diagnostic='NATIVE_DELIVERY_READ_V1'),{k:v for k,v in base.items() if k!='smtp_health'}):
            self.assertIsNone(m.managed_failure_metadata(envelope(bad)))
        self.assertIsNone(m.managed_failure_metadata(envelope(base,200)))

    def test_native_delivery_read_metadata_parser_accepts_only503_exact_closed_schema(self):
        native={'diagnostic':'NATIVE_DELIVERY_READ_V1','read_stage':'CAPTURE','failure_kind':'DEADLINE'}
        value={'phase':'enroll_recipient','exception_type':'OTHER','http_status':503,'trace':[],'native_delivery_read':native}
        def envelope(v):return json.dumps({'managed_failure':v})+'\nManaged replica preparation non-PASS; private diagnostics withheld'
        self.assertEqual(m.managed_failure_metadata(envelope(value)),value)
        for bad in (dict(native,raw='PRIVATE_CANARY'),dict(native,read_stage='UNKNOWN'),dict(native,failure_kind='UNKNOWN'),dict(native,diagnostic='UNKNOWN')):
            self.assertIsNone(m.managed_failure_metadata(envelope(dict(value,native_delivery_read=bad))))
        self.assertIsNone(m.managed_failure_metadata(envelope(dict(value,http_status=200))))
        self.assertIsNone(m.managed_failure_metadata(envelope(dict(value,phase='migration'))))
        self.assertIsNotNone(m.managed_failure_metadata(envelope({key:item for key,item in value.items() if key!='native_delivery_read'})))

    def test_core_registration_rejection_round_trips_existing_closed_trace_contract(self):
        spec=importlib.util.spec_from_file_location('core_trace_witness',ROOT/'scripts/replica-managed-witness.py');w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
        core,_=w.drivers()
        wire=SimpleNamespace(data={'username':'synthetic','email':'synthetic@fixture.test','first_name':'Synthetic','last_name':'Owner','password':'private-synthetic'},control=lambda *args:{'version':2,'production_provider_only':True,'operations':sorted(core.OPERATIONS)})
        with patch.object(core,'authorize',return_value=((503,{},b'PRIVATE_CANARY','private'),None,None,None)):
            try:w.enroll(core,wire,m.time.monotonic()+2)
            except Exception as error:value=w.failure_diagnostic(error,'enroll_recipient')
        def envelope(v):return json.dumps({'managed_failure':v})+'\nManaged replica preparation non-PASS; private diagnostics withheld'
        self.assertEqual(m.managed_failure_metadata(envelope(value)),value)
        self.assertTrue(any(frame.get('module')=='CORE' for frame in value['trace']))
        for frame in ({'module':'CORE','function':'canonical_queries','line':1},{'module':'CORE','function':'PRIVATE_CANARY','line':1},{'module':'FOREIGN','function':'require','line':1}):
            self.assertIsNone(m.managed_failure_metadata(envelope(dict(value,trace=[frame]))))
        self.assertNotIn('PRIVATE',json.dumps(value))

    def test_nested_managed_trace_module_function_pairs_are_closed_and_legacy_compatible(self):
        value={'phase':'migration','exception_type':'OTHER','http_status':None,'trace':[{'module':'MIGRATION_WITNESS','function':'canonical_queries','line':126}]}
        def envelope(value):return json.dumps({'managed_failure':value})+'\nManaged replica preparation non-PASS; private diagnostics withheld'
        self.assertEqual(m.managed_failure_metadata(envelope(value)),value)
        for frame in ({'module':'PRIVATE_CANARY','function':'require','line':1},
                {'module':'COMPLETE','function':'canonical_queries','line':1},
                {'module':'MIGRATION_WITNESS','function':'require','line':True},
                {'module':'MIGRATION_WITNESS','function':'require','line':100001},
                {'module':'MIGRATION_WITNESS','function':'require','line':1,'path':'PRIVATE_CANARY'}):
            self.assertIsNone(m.managed_failure_metadata(envelope(dict(value,trace=[frame]))))
        self.assertIsNone(m.managed_failure_metadata(envelope(dict(value,trace=value['trace']*7))))
        self.assertIsNotNone(m.managed_failure_metadata(envelope(dict(value,trace=[{'function':'prepare_phase','line':1}]))))
        spec=importlib.util.spec_from_file_location('managed_nested_contract',ROOT/'scripts/replica-managed-witness.py');w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
        self.assertEqual(m.MANAGED_NESTED_TRACE_FUNCTIONS,{key:value[1] for key,value in w.NESTED_TRACE_MODULES.items()})
        _,nested=w.drivers()
        try:nested.canonical_queries({'PRIVATE_CANARY':'private'}, {})
        except Exception as error:actual=w.failure_diagnostic(error,'migration')
        retained=m.managed_failure_metadata(envelope(actual))
        self.assertEqual(retained,actual);self.assertNotIn('PRIVATE',json.dumps(retained))

    def test_actual_tool_barrier_exception_branch_rethrows_original_after_child_drain(self):
        import sys,time
        source=(ROOT/'scripts/prepare-replica-process.py').read_text();tree=ast.parse(source)
        tool=next(node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='tool')
        block=next(node for node in ast.walk(tool) if isinstance(node,ast.With) and any(isinstance(item.context_expr,ast.Call) and isinstance(item.context_expr.func,ast.Attribute) and item.context_expr.func.attr=='Popen' for item in node.items))
        value={'phase':'migration','exception_type':'RuntimeError','http_status':None,'trace':[]}
        stderr=json.dumps({'managed_failure':value})+'\nManaged replica preparation non-PASS; private diagnostics withheld\n'
        actual_popen=subprocess.Popen;primary=RuntimeError('PRIVATE_PRIMARY')
        def create(*args,**kwargs):return actual_popen([sys.executable,'-c','import sys;sys.stderr.write('+repr(stderr)+');sys.exit(7)'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        def barrier(child,deadline):child.wait(timeout=2);raise primary
        scope={'subprocess':SimpleNamespace(Popen=create,PIPE=subprocess.PIPE),'HOST':'unused','identity':'unused','began':time.monotonic(),'timeout':3,'barrier':barrier,'preserve_barrier_failure':m.preserve_barrier_failure}
        with self.assertRaises(RuntimeError) as caught:exec(compile(ast.fix_missing_locations(ast.Module(body=[copy.deepcopy(block)],type_ignores=[])),'actual-tool-barrier','exec'),scope)
        self.assertIs(caught.exception,primary)
        self.assertEqual(m.runtime_failure(primary)['managed_child_failure'],value)
        self.assertEqual(m.runtime_failure(primary)['barrier_failure']['child_exit_code'],7)
        self.assertNotIn('PRIVATE',json.dumps(m.runtime_failure(primary)))

    def test_actual_early_barrier_child_retains_only_validated_metadata_and_exit(self):
        import sys,time
        value={'phase':'migration','exception_type':'HTTPError','http_status':503,'trace':[]}
        stderr=json.dumps({'managed_failure':value})+'\nManaged replica preparation non-PASS; private diagnostics withheld\n'
        for extra in ('','PRIVATE_CANARY'):
            script='import sys;sys.stdout.write("PRIVATE_JOURNAL");sys.stderr.write('+repr(stderr+extra)+');sys.exit(7)'
            child=subprocess.Popen([sys.executable,'-c',script],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            child.wait(timeout=3);primary=RuntimeError('PRIVATE_PRIMARY')
            m.preserve_barrier_failure(child,time.monotonic()+2,primary)
            detail=m.runtime_failure(primary)
            self.assertEqual(detail['barrier_failure'],{'reason':'CHILD_EXIT_BEFORE_BARRIER','child_exit_code':7})
            if extra:self.assertNotIn('managed_child_failure',detail)
            else:self.assertEqual(detail['managed_child_failure'],value)
            self.assertNotIn('PRIVATE',json.dumps(detail));self.assertIsNone(primary.__cause__)
    def test_actual_barrier_deadline_kills_promptly_and_never_changes_primary_error(self):
        import sys,time
        child=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        primary=RuntimeError('PRIVATE_PRIMARY');started=time.monotonic()
        m.preserve_barrier_failure(child,started-1,primary)
        self.assertLess(time.monotonic()-started,3);self.assertIsNotNone(child.poll())
        detail=m.runtime_failure(primary)
        self.assertEqual(detail['barrier_failure']['reason'],'BARRIER_DEADLINE')
        self.assertEqual(detail['barrier_failure']['child_exit_code'],child.returncode)
        self.assertNotIn('PRIVATE',json.dumps(detail))
    def test_barrier_drain_failure_preserves_original_and_closed_reason(self):
        from unittest.mock import Mock
        child=Mock();child.poll.side_effect=[None,-9];child.communicate.side_effect=OSError('PRIVATE_CANARY')
        primary=ValueError('PRIVATE_PRIMARY')
        m.preserve_barrier_failure(child,m.time.monotonic()+20,primary)
        child.kill.assert_called_once();child.communicate.assert_called_once_with(timeout=10)
        self.assertEqual(m.runtime_failure(primary)['barrier_failure'],{'reason':'BARRIER_REJECTED','child_exit_code':-9})
        primary.proof_barrier_failure={'reason':'PRIVATE_CANARY','child_exit_code':True}
        self.assertNotIn('barrier_failure',m.runtime_failure(primary))

    def test_actual_managed_preparation_orders_provision_controller_historical_and_retains_cohort(self):
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as temporary:
            directory=Path(temporary);provision=directory/'provision.json';provision.write_text('{}')
            (directory/'purpose-context.json').write_text('{}')
            profile=SimpleNamespace(inputs={'provision':str(provision),'ca_file':str(directory/'synthetic-ca.crt')})
            events=[];runtime=SimpleNamespace(ids={'production-controller':'initial','rpc-probe':'probe'},
                model={'services':{'production-controller':{'environment':{'cohort':'immutable'}}}},inventory=lambda:None)
            def transition(name):
                events.append(name)
                if name=='controller_ready':runtime.ids['production-controller']='cohort'
                if name=='migration_delivery':runtime.ids['production-controller']='migration'
            runtime.transition_managed_phase=transition;runtime.dc=lambda *a,**k:None
            runtime.seal_managed=lambda:events.append('seal')
            def tool(runtime,image,args,mounts,**kwargs):
                phase=args[args.index('--phase')+1];events.append(phase)
                if phase=='historical':
                    self.assertEqual(runtime.ids['production-controller'],'cohort');return None,json.dumps({'original_owner':'private-synthetic-owner'})
                if phase in ('enroll_sender','enroll_recipient'):
                    self.assertEqual(runtime.ids['production-controller'],'cohort')
                    self.assertEqual(runtime.model['services']['production-controller']['environment'],{'cohort':'immutable'})
                    return None,json.dumps({'state':'genuine_registration_complete'})
                if phase=='migration':
                    barrier=Path(args[args.index('--barrier')+1]);(barrier/'request.json').write_text(json.dumps({'phase':'decision_primary','delivery':'closed'}))
                    kwargs['barrier'](SimpleNamespace(poll=lambda:None),m.time.monotonic()+2)
                    return None,'{}'
                self.assertEqual(phase,'provision');return None,json.dumps({'state':'provider_configured'})
            def docker(*args,**kwargs):return '0' if args[0]=='wait' else json.dumps([{'State':{'Running':False,'ExitCode':0}}])
            with patch.object(m,'managed_mounts',return_value=[]),patch.object(m,'managed_ready',side_effect=lambda runtime,image,role,*a:events.append('ready-'+role)),patch.object(m,'managed_sso_readmitted',side_effect=lambda runtime,image,phase,*a:events.append('readmitted-'+phase)),patch.object(m,'managed_edge_readmitted',side_effect=lambda runtime,image,phase,*a:events.append('edge-'+phase)),patch.object(m,'private_input',side_effect=lambda p:Path(p)),patch.object(m,'tool',side_effect=tool),patch.object(m,'docker',side_effect=docker,create=True):
                m.prepare_managed_authority(runtime,profile,{'probe':'immutable-image'},directory,'private-env')
            self.assertLess(events.index('provision'),events.index('sso_ready'))
            self.assertLess(events.index('ready-production-controller'),events.index('historical'))
            self.assertLess(events.index('historical'),events.index('managed_sender'))
            self.assertLess(events.index('enroll_sender'),events.index('managed_recipient'))
            self.assertLess(events.index('enroll_recipient'),events.index('migration_delivery'))
            for phase,business in (('managed_sender','enroll_sender'),('managed_recipient','enroll_recipient'),('migration_delivery','migration')):
                self.assertLess(events.index(phase),events.index('readmitted-'+phase));self.assertLess(events.index('readmitted-'+phase),events.index('edge-'+phase));self.assertLess(events.index('edge-'+phase),events.index(business))
            self.assertLess(events.index('decision_primary'),events.index('readmitted-decision_primary'))
            self.assertEqual(events.count('controller_ready'),1);self.assertEqual(events[-1],'seal')

    def test_cleanup_requires_full_ids_and_exact_owned_actor_set_before_removal(self):
        for enumerated,accepted in ((['a'*64],True),(['a'*12],False),([],False),(['a'*64,'b'*64],False),(['a'*64,'a'*64],False)):
            runtime=m.OwnedRuntime.__new__(m.OwnedRuntime);runtime.project='synthetic';runtime.nonce='owned'
            runtime.ids={'auth-service':'a'*64};runtime.jobs={};runtime.volumes={};runtime.networks={}
            runtime.inventory=lambda shape=False:None;removed=[]
            def docker(*args):
                if args[:2]==('ps','-aq'):
                    self.assertIn('--no-trunc',args);return ' '.join(enumerated)
                if args[0]=='rm':removed.append(args[-1]);return ''
                if args[1]=='ls':return ''
                raise AssertionError('Unexpected fixture operation')
            with self.subTest(lengths=[len(v) for v in enumerated]),patch.object(m,'docker',side_effect=docker,create=True):
                if accepted:runtime.cleanup();self.assertEqual(removed,['a'*64])
                else:
                    with self.assertRaises(RuntimeError):runtime.cleanup()
                    self.assertEqual(removed,[])
    def test_managed_readiness_replaces_stale_row_checkpoint_after_state_inventory(self):
        m.runtime_checkpoint('ROW_TMPFS','redis-quota')
        def inventory():m.runtime_checkpoint('RESOURCE_IDENTITY')
        runtime=SimpleNamespace(nonce='owned',ids={'production-controller':'a'*64},inventory=inventory)
        primary=RuntimeError('PRIVATE_CANARY')
        row={'Id':'a'*64,'Config':{'Labels':{m.LABEL:'owned','com.docker.compose.service':'production-controller'}},'State':{'Status':'exited','ExitCode':1,'OOMKilled':False}}
        def failed_tool(*args,**kwargs):
            m.runtime_checkpoint('TOOL_EXIT');raise primary
        with patch.object(m,'tool',side_effect=failed_tool),patch.object(m,'docker',return_value=json.dumps([row]),create=True):
            with self.assertRaises(RuntimeError) as caught:m.managed_ready(runtime,'probe','production-controller','private-env',[])
        self.assertIs(caught.exception,primary)
        detail=m.runtime_failure(primary)
        self.assertEqual(detail['step'],'MANAGED_READINESS');self.assertEqual(detail['service'],'production-controller')
        self.assertEqual(detail['readiness_role_state']['exit_code'],1);self.assertNotIn('PRIVATE',json.dumps(detail))

    def test_readiness_role_state_is_captured_without_replacing_primary_failure(self):
        for unavailable in (False,True):
            runtime=SimpleNamespace(nonce='owned',ids={'auth-service':'a'*64},inventory=lambda:None)
            primary=RuntimeError('primary-private')
            row={'Id':'a'*64,'Config':{'Labels':{m.LABEL:'owned','com.docker.compose.service':'auth-service'}},'State':{'Status':'exited','ExitCode':7,'OOMKilled':False}}
            with patch.object(m,'tool',side_effect=primary),patch.object(m,'docker',side_effect=RuntimeError('private-inspect') if unavailable else None,return_value=json.dumps([row]),create=True):
                with self.assertRaises(RuntimeError) as caught:m.managed_ready(runtime,'probe','auth-service','env',[])
            self.assertIs(caught.exception,primary)
            expected={'available':False} if unavailable else {'available':True,'status':'exited','exit_code':7,'oom_killed':False}
            self.assertEqual(m.runtime_failure(primary)['readiness_role_state'],expected)

    def test_readiness_failure_actual_subprocess_is_closed_role_status_and_nonzero(self):
        import sys
        for role in ('auth-service','auth-b','production-controller'):
            with patch.object(m,'tool') as tool:
                m.managed_ready('owned-runtime','probe',role,'private-env',[])
            script=tool.call_args.args[2][-1].replace('time.monotonic()+150','time.monotonic()-1')
            if role=='production-controller':
                setup="import socket\ndef denied(*a,**k):raise ConnectionRefusedError('private-token')\nsocket.create_connection=denied\n"
            else:
                setup="import urllib.request,urllib.error\nclass Denied:\n def open(self,*a,**k):raise urllib.error.HTTPError('https://private.invalid',503,'private-token',{},None)\nurllib.request.build_opener=lambda *a:Denied()\n"
            result=subprocess.run([sys.executable,'-B','-c',setup+script],capture_output=True,text=True,timeout=5)
            self.assertEqual(result.returncode,1);value=m.readiness_failure_metadata(result.stderr)
            self.assertEqual(value['role'],role);self.assertEqual(value['gate'],'TCP' if role=='production-controller' else 'HTTP')
            self.assertEqual(value['http_status'],None if role=='production-controller' else 503)
            self.assertNotIn('private',result.stderr)
            with self.assertRaises(RuntimeError) as raised:m.raise_tool_failure(1,1,result.stderr)
            self.assertEqual(m.runtime_failure(raised.exception)['readiness_failure'],value)
            self.assertIsNone(m.readiness_failure_metadata(json.dumps({'readiness_failure':dict(value,raw='private')})))

    def test_provision_metadata_requires_exact_stage_and_keeps_original_180_second_budget(self):
        value={'phase':'provision','exception_type':'OTHER','http_status':409,'trace':[],'provision_stage':'create'}
        def envelope(v):return json.dumps({'managed_failure':v})+'\nManaged replica preparation non-PASS; private diagnostics withheld'
        self.assertEqual(m.managed_failure_metadata(envelope(value)),value)
        self.assertIsNone(m.managed_failure_metadata(envelope(dict(value,provision_stage='private'))))
        self.assertIsNone(m.managed_failure_metadata(envelope(dict(value,body='private'))))
        self.assertIn("timeout=180 if name=='provision' else 360",(ROOT/'scripts/prepare-replica-process.py').read_text())

    def test_managed_child_failure_closed_metadata_survives_tool_and_report(self):
        value={'phase':'historical','exception_type':'HTTPError','http_status':401,'trace':[{'function':'prepare_phase','line':512}]}
        stderr=json.dumps({'managed_failure':value})+'\nManaged replica preparation non-PASS; private diagnostics withheld'
        with patch.object(m,'managed_subphase','historical'):
            try:m.raise_tool_failure(1,1,stderr)
            except RuntimeError as error:report=m.runtime_failure(error)
        self.assertEqual(report['managed_subphase'],'historical');self.assertEqual(report['managed_child_failure'],value)
        for bad in (stderr+'private',json.dumps({'managed_failure':dict(value,raw='private')})+'\nManaged replica preparation non-PASS; private diagnostics withheld',stderr.replace('512','true'),stderr.replace('401','999'),stderr.replace('prepare_phase','secretvalue')):
            self.assertIsNone(m.managed_failure_metadata(bad))

    def test_fault_helpers_admit_only_single_engine_equivalent_net_admin_capability(self):
        runtime=object.__new__(m.OwnedRuntime)
        runtime.ids={'app-gateway':'a'*64,'ai-assistant-service':'b'*64}
        spec={'image':'sha256:'+'c'*64}
        for role,target in (('fault-gateway','app-gateway'),('fault-assistant','ai-assistant-service')):
            row={'Image':spec['image'],'Config':{'Labels':{'com.docker.compose.service':role},'Entrypoint':['/bin/sh'],'Cmd':['-ec','exec sleep 2100']},
                 'HostConfig':{'NetworkMode':'container:'+runtime.ids[target],'CapAdd':['CAP_NET_ADMIN'],'CapDrop':['ALL'],'ReadonlyRootfs':True,'Tmpfs':{'/var/lib/docker':'rw,noexec,nosuid,size=1048576'}},
                 'NetworkSettings':{'Networks':{}},'Mounts':[{'Type':'tmpfs','Destination':'/var/lib/docker'}]}
            with patch.object(m,'image',return_value={'Config':{}},create=True):
                for caps in (['NET_ADMIN'],['CAP_NET_ADMIN']):
                    row['HostConfig']['CapAdd']=caps;runtime.admit_row(row,spec)
                for caps in (None,[],['CAP_SYS_ADMIN'],['net_admin'],['CAP_CAP_NET_ADMIN'],['NET_ADMIN','CAP_NET_ADMIN'],['CAP_NET_ADMIN','CAP_NET_ADMIN'],['CAP_NET_ADMIN','CAP_SYS_ADMIN'],'CAP_NET_ADMIN'):
                    row['HostConfig']['CapAdd']=caps
                    with self.assertRaises(RuntimeError):runtime.admit_row(row,spec)
                row['HostConfig']['CapAdd']=['CAP_NET_ADMIN']
                for field,value in (('CapDrop',['ALL','ALL']),('Privileged',True),('NetworkMode','host')):
                    bad=copy.deepcopy(row);bad['HostConfig'][field]=value
                    with self.assertRaises(RuntimeError):runtime.admit_row(bad,spec)
                bad=copy.deepcopy(row);bad['Image']='sha256:'+'d'*64
                with self.assertRaises(RuntimeError):runtime.admit_row(bad,spec)

    def reader_fixture(self,directory):
        ca=directory/'ca';ca.mkdir();leaf=directory/'sso-service';leaf.mkdir()
        certificate=m.private(ca/'ca.crt','public-ca-shape-fixture')
        ca_private=m.private(ca/'ca.p12','private-ca-shape-fixture')
        provider=m.private(directory/'provider-email.json',{'fixture':True})
        keys=[m.private(leaf/name,'private-leaf-shape-fixture') for name in ('keystore.p12','truststore.p12')]
        mounts=[m.bind(certificate,'/run/replica-managed/ca.crt')]+[m.bind(key,'/run/armoney-rpc/'+key.name) for key in keys]
        model={'services':{'sso-service':{'image':'immutable-keycloak-uid1000','volumes':mounts},'unrelated':{'user':'0:0','volumes':[]}}}
        profile=SimpleNamespace(inputs={'ca_file':str(certificate),'provider_email':str(provider)})
        return model,profile,certificate,ca_private,keys

    def test_inherited_keycloak_user_gets_private_ca_copy_and_readable_leaf_ownership(self):
        with tempfile.TemporaryDirectory() as temp:
            directory=Path(temp);model,profile,certificate,ca_private,keys=self.reader_fixture(directory)
            original_model=copy.deepcopy(model);original_ca=certificate.read_bytes();original_private=ca_private.read_bytes()
            real_posix=os.name=='posix' and os.geteuid()==0
            chown=os.chown if real_posix else lambda *args:None
            with patch.object(m,'image',return_value={'Config':{'User':'1000'}},create=True),patch.object(m.os,'chown',side_effect=chown,create=True) as ownership:
                m.prepare_profile_readers(model,profile,directory)
            sso=model['services']['sso-service'];self.assertEqual(sso['user'],'1000:1000')
            self.assertEqual(model['services']['unrelated'],original_model['services']['unrelated'])
            copied=directory/'runtime-readers/ca.crt'
            self.assertEqual(sso['volumes'][0]['source'],str(copied));self.assertEqual(copied.read_bytes(),original_ca)
            self.assertTrue(all(mount['read_only'] for mount in sso['volumes']))
            self.assertEqual([v['target'] for v in sso['volumes']],[v['target'] for v in original_model['services']['sso-service']['volumes']])
            self.assertEqual(certificate.read_bytes(),original_ca);self.assertEqual(ca_private.read_bytes(),original_private)
            changed={Path(call.args[0]) for call in ownership.call_args_list}
            self.assertEqual(changed,{copied,*keys});self.assertNotIn(certificate,changed);self.assertNotIn(ca_private,changed)
            self.assertNotIn(str(ca_private),[value['source'] for value in sso['volumes']])
            if real_posix:
                for file in (copied,*keys):self.assertEqual((file.stat().st_uid,file.stat().st_gid,file.stat().st_mode&0o777),(1000,1000,0o600))
                for file in (certificate,ca_private):self.assertEqual((file.stat().st_uid,file.stat().st_mode&0o777),(0,0o600))
                self.assertEqual((directory/'runtime-readers').stat().st_mode&0o777,0o700)

    def test_reader_preparation_legacy_unchanged_and_unexpected_sso_identity_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            directory=Path(temp);model,profile,*_=self.reader_fixture(directory);original=copy.deepcopy(model)
            with patch.object(m,'image',create=True) as image:m.prepare_profile_readers(model,None,directory)
            image.assert_not_called();self.assertEqual(model,original);self.assertFalse((directory/'runtime-readers').exists())
            for user in ('0','root',''):
                with patch.object(m,'image',return_value={'Config':{'User':user}},create=True),self.assertRaises(RuntimeError):m.prepare_profile_readers(copy.deepcopy(model),profile,directory)
            bad=copy.deepcopy(model);bad['services']['sso-service']['user']='0:0'
            with patch.object(m,'image',create=True),self.assertRaises(RuntimeError):m.prepare_profile_readers(bad,profile,directory)
            self.assertFalse((directory/'runtime-readers').exists())

    def tool_harness(self,image_id,args,extra_caps=None,exit_code=0,container_code=0,stderr=''):
        identity='b'*64;calls=[];created={}
        runtime=SimpleNamespace(project='owned',nonce='nonce',jobs={},model={'networks':{'bank':{'name':'owned-bank'}}},inventory=lambda:m.runtime_checkpoint('ROW_TMPFS','sso-auth-peer'))
        def docker(*values):
            calls.append(values)
            if values[0]=='create':
                created['name']=values[values.index('--name')+1]
                return identity
            if values[0]=='inspect':
                caps=extra_caps if extra_caps is not None else ['NET_BIND_SERVICE'] if tuple(args)==m.CADDY_VALIDATE_ARGS else []
                return json.dumps([{'Id':identity,'Name':'/'+created['name'],'Image':image_id,'Config':{'User':'0:0','Cmd':list(args),'Entrypoint':None,'Labels':{m.LABEL:'nonce'}},'HostConfig':{'Privileged':False,'ReadonlyRootfs':True,'CapAdd':caps,'CapDrop':['ALL'],'SecurityOpt':['no-new-privileges:true']},'NetworkSettings':{'Networks':{'owned-bank':{}}},'Mounts':[],'State':{'Running':False,'ExitCode':container_code}}])
            if values[:2]==('rm','-f'):return ''
            raise AssertionError('unexpected tool operation')
        result=subprocess.CompletedProcess([],exit_code,'public-output',stderr)
        return runtime,calls,docker,result

    def test_only_exact_pinned_caddy_validate_gets_the_single_file_capability(self):
        identity='sha256:'+'a'*64
        with patch.object(m,'image',return_value={'Id':identity},create=True) as inspect:
            self.assertEqual(m.tool_capabilities(identity,m.CADDY_VALIDATE_ARGS),['NET_BIND_SERVICE'])
            inspect.assert_called_once_with(m.PINS['edge'],digest=m.PINS['edge'])
            with self.assertRaises(RuntimeError):m.tool_capabilities('sha256:'+'c'*64,m.CADDY_VALIDATE_ARGS)
        for args in [('caddy','version'),('caddy','validate','--config','/other'),('python3','-B','helper.py')]:
            with patch.object(m,'image',create=True) as inspect:
                self.assertEqual(m.tool_capabilities(identity,args),[]);inspect.assert_not_called()
        runtime,calls,docker,result=self.tool_harness(identity,m.CADDY_VALIDATE_ARGS)
        with patch.object(m,'image',return_value={'Id':identity},create=True),patch.object(m,'docker',side_effect=docker,create=True),patch.object(m.subprocess,'run',return_value=result):
            self.assertEqual(m.tool(runtime,identity,m.CADDY_VALIDATE_ARGS,[]),(0,'public-output'))
        create=calls[0];self.assertEqual(create[create.index('--cap-add')+1],'NET_BIND_SERVICE')
        self.assertIn('--cap-drop=ALL',create);self.assertIn('--read-only',create);self.assertIn('--security-opt=no-new-privileges:true',create)
        self.assertEqual(create[create.index('--tmpfs')+1],'/tmp')
        self.assertEqual(create[create.index('--user')+1],'0:0')
        self.assertFalse(runtime.jobs)
        for args,caps in [(m.CADDY_VALIDATE_ARGS,['NET_BIND_SERVICE','NET_ADMIN']),(('python3','-B','helper.py'),['NET_BIND_SERVICE']),(m.CADDY_VALIDATE_ARGS,[])]:
            runtime,calls,docker,result=self.tool_harness(identity,args,extra_caps=caps)
            with patch.object(m,'image',return_value={'Id':identity},create=True),patch.object(m,'docker',side_effect=docker,create=True),patch.object(m.subprocess,'run',return_value=result) as start,self.assertRaises(RuntimeError):m.tool(runtime,identity,args,[])
            start.assert_not_called();self.assertFalse(runtime.jobs)

    def test_engine_canonical_cap_prefix_is_exact_single_equivalence_only(self):
        identity='sha256:'+'a'*64
        for actual in (['NET_BIND_SERVICE'],['CAP_NET_BIND_SERVICE']):
            runtime,calls,docker,result=self.tool_harness(identity,m.CADDY_VALIDATE_ARGS,extra_caps=actual)
            with patch.object(m,'image',return_value={'Id':identity},create=True),patch.object(m,'docker',side_effect=docker,create=True),patch.object(m.subprocess,'run',return_value=result):
                self.assertEqual(m.tool(runtime,identity,m.CADDY_VALIDATE_ARGS,[]),(0,'public-output'))
        for actual in (['CAP_NET_ADMIN'],['CAP_NET_BIND_SERVICE','NET_BIND_SERVICE'],['CAP_NET_BIND_SERVICE','CAP_NET_BIND_SERVICE'],['CAP_NET_BIND_SERVICE','CAP_SYS_ADMIN'],['net_bind_service'],['CAP_CAP_NET_BIND_SERVICE'],{},'CAP_NET_BIND_SERVICE'):
            with self.assertRaises(RuntimeError):m.admit_tool_capabilities(actual,['NET_BIND_SERVICE'])
        for actual in (['NET_BIND_SERVICE'],['CAP_NET_BIND_SERVICE']):
            with self.assertRaises(RuntimeError):m.admit_tool_capabilities(actual,[])
        m.admit_tool_capabilities(None,[]);m.admit_tool_capabilities([],[])

    def test_tool_nonzero_preserves_current_stage_actual_codes_and_closed_category(self):
        identity='sha256:'+'a'*64;args=m.CADDY_VALIDATE_ARGS
        runtime,calls,docker,result=self.tool_harness(identity,args,exit_code=255,container_code=126,stderr='PRIVATE_KEY_AND_TOKEN operation not permitted')
        with patch.object(m,'image',return_value={'Id':identity},create=True),patch.object(m,'docker',side_effect=docker,create=True),patch.object(m.subprocess,'run',return_value=result):
            try:m.tool(runtime,identity,args,[])
            except RuntimeError as error:
                diagnostic=m.runtime_failure(error)
                self.assertEqual(diagnostic['step'],'TOOL_EXIT');self.assertEqual(diagnostic['service'],'OTHER')
                self.assertEqual(diagnostic['operation'],'DOCKER');self.assertEqual(diagnostic['exit_code'],255)
                self.assertEqual(diagnostic['tool_failure'],{'cli_exit_code':255,'container_exit_code':126,'category':'EXEC_PERMISSION'})
                self.assertNotIn('PRIVATE_',json.dumps(diagnostic))
            else:self.fail('nonzero tool promoted')
        self.assertFalse(runtime.jobs)

    def test_exact_eight_controller_class_families_require_historical_and_reject_ninth(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            families=('Main','Controller','Delivery','Evidence','Policy','Transport','Migration','Historical')
            for family in families:(root/('ProductionProviderAcceptance'+family+'.class')).write_bytes(b'public-class-shape-fixture')
            (root/'ProductionProviderAcceptanceHistorical$Event.class').write_bytes(b'public-inner-shape')
            self.assertEqual(len(m.controller_fixture_classes(root)),9)
            extra=root/'ProductionProviderAcceptanceUnknown.class';extra.write_bytes(b'unknown')
            with self.assertRaises(Exception):m.controller_fixture_classes(root)
            extra.unlink();(root/'ProductionProviderAcceptanceHistorical.class').unlink()
            with self.assertRaises(Exception):m.controller_fixture_classes(root)

    def test_full_receipt_requires_managed_all_eight_and_keeps_delivery_unverified(self):
        value=dict(schema_version=1,mode='full',source_revision='a'*40,source_archive_sha256='b'*64,
            cancelled=False,whole_issue_34_verified=False,managed_sso_verified=True,
            required_cases=list(m.CASES),verified=True,full_verified=True,scoped_verified=False,legacy_scope_verified=False,
            scope='same_topology_managed_replicas_all_eight_runtime_cases',cases={case:'PASS' for case in m.CASES})
        self.assertTrue(m.acceptance_receipt(value,'full','a'*40,'b'*64)['full_verified'])
        for key,changed in (('managed_sso_verified',False),('whole_issue_34_verified',True),('scope','separate_sso_stack'),('cancelled',True)):
            with self.subTest(key=key),self.assertRaises(RuntimeError):
                m.acceptance_receipt(dict(value,**{key:changed}),'full','a'*40,'b'*64)
        for case in m.CASES:
            invalid=copy.deepcopy(value);invalid['cases'][case]='PASS_SCOPED'
            with self.subTest(case=case),self.assertRaises(RuntimeError):m.acceptance_receipt(invalid,'full','a'*40,'b'*64)

    def phase_runtime(self,directory):
        runtime=m.OwnedRuntime.__new__(m.OwnedRuntime)
        runtime.path=directory/'model.json';runtime.model={'services':{
            name:{'environment':{},'image':'sha256:'+'c'*64} for name in ('auth-service','auth-b','production-controller','sso-service')}}
        runtime.model['services']['sso-service']['environment']={'INTERNAL_GRPC_ENABLED':'false'}
        runtime.model['services']['production-controller']['environment']={'PHASE':'cohort'}
        runtime.path.write_text(json.dumps(runtime.model));runtime.hash='initial'
        runtime.ids={name:f'{index+1:064x}' for index,name in enumerate(runtime.model['services'])}
        runtime.volumes={'owned':{'created_at':'initial'}};runtime.networks={'owned':'a'*64};runtime.project='synthetic'
        runtime.inventory=lambda:None
        phases={'historical':{name:{} for name in ('auth-service','auth-b')},
                'sso_ready':{'sso-service':{'INTERNAL_GRPC_ENABLED':'true'}},
                'controller_ready':{'production-controller':{'PHASE':'cohort'}},
                **{phase:{name:{'PHASE':phase} for name in ('auth-service','auth-b')}
                   for phase in ('managed_sender','managed_recipient')},
                'migration_delivery':{name:{'PHASE':'migration_delivery'} for name in ('auth-service','auth-b','production-controller')},
                'decision_primary':{'auth-service':{'PHASE':'decision_primary'}}}
        runtime.configure_managed_phases(phases)
        def dc(*args,**kw):
            if args[0]=='create':
                for index,name in enumerate(args[1:]):runtime.ids[name]=f'{10+len(runtime.phase_evidence)*3+index:064x}'
        runtime.dc=dc
        return runtime

    def test_sso_ready_phase_accepts_only_listener_toggle_and_exact_sso_role(self):
        for mutate in ('extra_role','extra_env','wrong_listener'):
            with tempfile.TemporaryDirectory() as temp:
                runtime=self.phase_runtime(Path(temp))
                if mutate=='extra_role':runtime.managed_phases['sso_ready']['auth-service']={}
                elif mutate=='extra_env':runtime.managed_phases['sso_ready']['sso-service']['PRIVATE']='changed'
                else:runtime.managed_phases['sso_ready']['sso-service']['INTERNAL_GRPC_ENABLED']='false'
                with self.assertRaises(RuntimeError):runtime.transition_managed_phase('sso_ready')

    def test_controller_ready_rejects_changed_cohort_and_registration_replacement(self):
        for mutation in ('cohort_env','sender_controller'):
            with tempfile.TemporaryDirectory() as temp:
                runtime=self.phase_runtime(Path(temp))
                with patch.object(m,'docker',return_value='',create=True),patch.object(m,'validate_database_scopes'):
                    runtime.transition_managed_phase('sso_ready')
                    if mutation=='cohort_env':
                        runtime.managed_phases['controller_ready']['production-controller']['PHASE']='changed'
                        with self.assertRaises(RuntimeError):runtime.transition_managed_phase('controller_ready')
                    else:
                        runtime.transition_managed_phase('controller_ready')
                        runtime.managed_phases['managed_sender']['production-controller']={'PHASE':'changed'}
                        with self.assertRaises(RuntimeError):runtime.transition_managed_phase('managed_sender')

    def test_preseal_phases_are_fenced_and_seal_forbids_more_replacements(self):
        with tempfile.TemporaryDirectory() as temp:
            runtime=self.phase_runtime(Path(temp))
            with patch.object(m,'docker',return_value='',create=True),patch.object(m,'validate_database_scopes'):
                with self.assertRaises(RuntimeError):runtime.transition_managed_phase('migration_delivery')
                for phase in ('sso_ready','controller_ready','managed_sender','managed_recipient','migration_delivery','decision_primary'):
                    before_controller=runtime.ids['production-controller']
                    runtime.transition_managed_phase(phase)
                    if phase in ('managed_sender','managed_recipient'):self.assertEqual(runtime.ids['production-controller'],before_controller)
                runtime.seal_managed()
                self.assertEqual(len(runtime.phase_evidence),6)
                self.assertEqual(set(runtime.phase_evidence[-1]['retired_ids']),{'auth-service'})
                with self.assertRaises(RuntimeError):runtime.transition_managed_phase('managed_sender')
            self.assertEqual(runtime.volumes,{'owned':{'created_at':'initial'}})

    def test_phase_refuses_old_container_survival_and_changed_volume_identity(self):
        with tempfile.TemporaryDirectory() as temp:
            runtime=self.phase_runtime(Path(temp));old=runtime.ids['sso-service']
            with patch.object(m,'docker',return_value=old,create=True),self.assertRaises(RuntimeError):
                runtime.transition_managed_phase('sso_ready')
            self.assertEqual(runtime.managed_phase,'historical')
        with tempfile.TemporaryDirectory() as temp:
            runtime=self.phase_runtime(Path(temp));dc=runtime.dc
            def changed(*args,**kwargs):
                dc(*args,**kwargs)
                if args[0]=='create':runtime.volumes['foreign']={'created_at':'new'}
            runtime.dc=changed
            with patch.object(m,'docker',return_value='',create=True),patch.object(m,'validate_database_scopes'),self.assertRaises(RuntimeError):
                runtime.transition_managed_phase('sso_ready')
            self.assertEqual(runtime.managed_phase,'historical')
    def test_managed_auth_readiness_uses_production_runtime_route_and_controller_remains_tcp(self):
        runtime_source=(ROOT/'platform-runtime/src/main/java/com/arman/bank/runtime/ServiceRuntime.java').read_text()
        self.assertIn('config.routes.get("/health/ready",',runtime_source)
        self.assertNotIn('config.routes.get("/ready",',runtime_source)
        for role,path in [('auth-service','/health/ready'),('auth-b','/health/ready'),('sms-sandbox','/health/ready'),('sso-service','/sso/realms/master')]:
            with patch.object(m,'tool') as tool:
                m.managed_ready(SimpleNamespace(model={'services':{'sso-service':{'environment':{'INTERNAL_GRPC_ENABLED':'false'}}}}),'immutable-probe',role,'private-env',[])
                args=tool.call_args;script=args.args[2][-1];ast.parse(script)
                self.assertIn('http://'+role+':8080'+path,script)
                self.assertNotIn(':8080/ready',script)
                self.assertIn('time.monotonic()+150',script)
                self.assertEqual(args.kwargs['timeout'],170)
        with patch.object(m,'tool') as tool:
            m.managed_ready('owned-runtime','immutable-probe','production-controller','private-env',[])
            script=tool.call_args.args[2][-1];ast.parse(script)
            self.assertIn("socket.create_connection(('production-controller',8092)",script)
            self.assertNotIn('urllib',script)
            self.assertNotIn('/health/ready',script)
        with patch.object(m,'tool') as tool,self.assertRaises(RuntimeError):m.managed_ready('owned','probe','sso-auth-peer','private',[])
        tool.assert_not_called()
    def test_mixed_driver_gradle_and_minimal_jre_controller_volume_contracts(self):
        roles=('sso-auth-peer','rpc-probe','production-controller')
        model={'services':{role:{'image':role,'user':'1000:1000','tmpfs':['/tmp:rw'],'volumes':[{'type':'bind','source':'/work/private/key.p12','target':'/run/armoney-rpc/key.p12','read_only':True}]} for role in roles}}
        original=copy.deepcopy(model)
        def image(role):return {'Config':{'Volumes':None if role=='production-controller' else {m.FIXTURE_CACHE_TARGET:{}}}}
        with patch.object(m,'image',side_effect=image,create=True):m.cover_fixture_image_volumes(model)
        for role in roles:
            self.assertEqual(model['services'][role]['volumes'],original['services'][role]['volumes'])
            self.assertEqual(model['services'][role]['tmpfs'],['/tmp:rw']+([] if role=='production-controller' else [m.FIXTURE_CACHE_TMPFS]))
        # Anchor the distinction in the actual owned image recipes, not the
        # former incorrect assumption that all technical images use Gradle.
        source=(ROOT/'scripts/prepare-replica-process.py').read_text()
        self.assertIn("(controller/'Dockerfile').write_text('FROM '+PINS['jre']",source)
        self.assertIn('FROM '+m.PINS['gradle'],(ROOT/'sso-service/provider/rpc-acceptance/Dockerfile').read_text())
        for role,volumes in [('rpc-probe',{}),('rpc-probe',{'/foreign':{}}),('rpc-probe',{m.FIXTURE_CACHE_TARGET:{},'/extra':{}}),('production-controller',{m.FIXTURE_CACHE_TARGET:{}}),('production-controller',{'/foreign':{}}),('production-controller',[])]:
            def wrong_image(name):return {'Config':{'Volumes':volumes}} if name==role else image(name)
            with patch.object(m,'image',side_effect=wrong_image,create=True),self.assertRaises(RuntimeError):m.cover_fixture_image_volumes(copy.deepcopy(original))
        for change in ('bind','tmpfs','user'):
            bad=copy.deepcopy(original);row=bad['services']['rpc-probe']
            if change=='bind':row['volumes'].append({'target':m.FIXTURE_CACHE_TARGET})
            elif change=='tmpfs':row['tmpfs'].append(m.FIXTURE_CACHE_TARGET)
            else:row['user']='0:0'
            with patch.object(m,'image',side_effect=image,create=True),self.assertRaises(RuntimeError):m.cover_fixture_image_volumes(bad)
        m.cover_fixture_image_volumes({'services':{}})

    def test_fixture_volume_failure_keeps_closed_role_and_nested_source_location(self):
        model={'services':{'production-controller':{'image':'immutable','user':'1000:1000','volumes':[],'tmpfs':[]}}}
        m.private_step('INSPECT_FIXTURE_VOLUMES')
        with patch.object(m,'image',return_value={'Config':{'Volumes':{'/unexpected':{}}}},create=True):
            try:m.cover_fixture_image_volumes(model)
            except RuntimeError as error:
                diagnostic=m.runtime_failure(error)
                self.assertEqual(diagnostic['step'],'FIXTURE_IMAGE_VOLUMES')
                self.assertEqual(diagnostic['service'],'production-controller')
                self.assertIn('cover_fixture_image_volumes',[frame['function'] for frame in diagnostic['trace']])
                self.assertEqual(m.private_failure(error)['step'],'INSPECT_FIXTURE_VOLUMES')
                self.assertNotIn('/unexpected',json.dumps(diagnostic))
            else:self.fail('unknown image volume admitted')

    def test_engine_cache_tmpfs_replaces_anonymous_volume_without_relaxing_mount_checks(self):
        runtime=m.OwnedRuntime.__new__(m.OwnedRuntime);runtime.model={'networks':{'bank':{'name':'owned-bank'}},'volumes':{}};runtime.volumes={}
        desired={'image':'sha256:'+'a'*64,'user':'1000:1000','entrypoint':['driver'],'command':['probe.properties'],'read_only':True,'networks':{'bank':None},'volumes':[],'tmpfs':[m.FIXTURE_CACHE_TMPFS]}
        row={'Image':desired['image'],'Id':'b'*64,'Name':'/owned-rpc-probe-1','Config':{'User':'1000:1000','Entrypoint':['driver'],'Cmd':['probe.properties'],'Labels':{'com.docker.compose.service':'rpc-probe'}},'HostConfig':{'NetworkMode':'owned-bank','ReadonlyRootfs':True,'Tmpfs':{m.FIXTURE_CACHE_TARGET:m.FIXTURE_CACHE_TMPFS.split(':',1)[1]}},'NetworkSettings':{'Networks':{'owned-bank':{'Aliases':['rpc-probe']}}},'Mounts':[{'Type':'tmpfs','Destination':m.FIXTURE_CACHE_TARGET}]}
        with patch.object(m,'image',return_value={'Config':{'User':'1000:1000'}},create=True):
            runtime.admit_row(row,desired)
            for replacement in ('mode=0777','uid=0','size=16777216'):
                bad=copy.deepcopy(row);old='mode=0700' if replacement.startswith('mode') else 'uid=1000' if replacement.startswith('uid') else 'size=8388608';bad['HostConfig']['Tmpfs'][m.FIXTURE_CACHE_TARGET]=bad['HostConfig']['Tmpfs'][m.FIXTURE_CACHE_TARGET].replace(old,replacement)
                with self.assertRaises(RuntimeError):runtime.admit_row(bad,desired)
            bad=copy.deepcopy(row);bad['Mounts'].append({'Type':'volume','Destination':'/unexpected','Name':'c'*64})
            with self.assertRaises(RuntimeError):runtime.admit_row(bad,desired)
    def test_compose_process_null_empty_and_override_semantics_preserve_exact_arguments(self):
        defaults={'Entrypoint':['original-entry'],'Cmd':['image-command','arg with spaces']}
        cases=[({},(('original-entry',),('image-command','arg with spaces'))),
               ({'entrypoint':None,'command':None},(('original-entry',),('image-command','arg with spaces'))),
               ({'entrypoint':['python','-B','receiver.py']},(('python','-B','receiver.py'),())),
               ({'entrypoint':['python'],'command':None},(('python',),())),
               ({'entrypoint':[]},((),())),({'entrypoint':''},((),())),
               ({'command':[]},(('original-entry',),())),({'command':''},(('original-entry',),())),
               ({'entrypoint':None,'command':['literal','']},(('original-entry',),('literal',''))),
               ({'entrypoint':[],'command':['exact']},((),('exact',)))]
        for spec,expected in cases:
            with self.subTest(spec=spec):self.assertEqual(m.compose_process(spec,defaults),expected)
        desired={'entrypoint':['python','-B','receiver.py']}
        for empty in (None,[]):m.admit_process({'Entrypoint':desired['entrypoint'],'Cmd':empty},desired,defaults)
        for config in ({'Entrypoint':['python','receiver.py'],'Cmd':None},
                       {'Entrypoint':['python','-B','receiver.py'],'Cmd':['python3']},
                       {'Entrypoint':['python','-B','receiver.py','extra'],'Cmd':[]},
                       {'Entrypoint':['python','-B','receiver.py'],'Cmd':['']},
                       {'Entrypoint':'python -B receiver.py','Cmd':None}):
            with self.assertRaises(RuntimeError):m.admit_process(config,desired,defaults)
        for value in ('unresolved string',False,[None],['bad\x00arg']):
            with self.assertRaises(RuntimeError):m.argv(value)
    def test_closed_row_role_diagnostic_never_emits_unknown_service_values(self):
        m.runtime_checkpoint('ROW_COMMAND','provider-email-receiver')
        diagnostic=m.runtime_failure(RuntimeError('private argv'))
        self.assertEqual(diagnostic['service'],'provider-email-receiver')
        m.runtime_checkpoint('ROW_COMMAND','private-value-not-a-role')
        self.assertEqual(m.runtime_failure(RuntimeError())['service'],'OTHER')
        m.runtime_checkpoint('RESOURCE_IDENTITY')
        self.assertEqual(m.runtime_failure(RuntimeError())['service'],'OTHER')
    def test_engine_network_ids_are_recorded_under_admitted_names(self):
        runtime=m.OwnedRuntime.__new__(m.OwnedRuntime)
        runtime.project='armoney-replicated-test-'+'a'*32;runtime.nonce='nonce';runtime.daemon='daemon'
        name=runtime.project+'_bank';identity='b'*64
        runtime.model={'services':{},'volumes':{},'networks':{'bank':{'name':name}}}
        runtime.ids={};runtime.volumes={};runtime.networks={}
        def docker(*args):
            if args[:2]==('info','--format'):return 'daemon'
            if args[:2]==('ps','-aq'):return ''
            if args[:2]==('volume','ls'):return ''
            if args[:2]==('network','ls'):return identity[:12]
            if args==('network','inspect',identity[:12]):return json.dumps([{'Name':name,'Id':identity,'Labels':{m.LABEL:'nonce'},'Scope':'local','Driver':'bridge'}])
            raise AssertionError('unexpected operation')
        with patch.object(m,'docker',docker,create=True):runtime.inventory()
        self.assertEqual(runtime.networks,{name:identity})
        self.assertNotIn(identity[:12],runtime.networks)

    def test_closed_primary_and_cleanup_diagnostics_do_not_expose_private_values(self):
        m.runtime_checkpoint('ROW_NETWORK')
        try:m.need(False)
        except RuntimeError as error:diagnostic=m.runtime_failure(error)
        self.assertEqual(diagnostic['step'],'ROW_NETWORK')
        self.assertTrue(diagnostic['trace'])
        self.assertEqual(diagnostic['trace'][-1]['function'],'need')
        self.assertLessEqual(len(diagnostic['trace']),8)
        self.assertTrue(all(set(row)=={'file','line','function'} and row['file']=='prepare-replica-process.py' and 0<row['line']<=100000 for row in diagnostic['trace']))
        try:raise ValueError('secret-token /private/source password=example')
        except ValueError as error:cleanup=m.runtime_failure(error)
        self.assertEqual(cleanup['trace'],[])
        self.assertNotIn('secret-token',json.dumps(cleanup))
        self.assertNotIn('/private',json.dumps(cleanup))
        source=(ROOT/'scripts/prepare-replica-process.py').read_text()
        self.assertIn("report['failure_metadata']=runtime_failure(error)",source)
        self.assertIn("['runtime']=runtime_failure(error)",source)
        self.assertIn("['kafka']=runtime_failure(error)",source)

    def test_selected_inputs_require_independent_status_key_and_honor_defaults(self):
        required=set()
        for name in m.SELECTED_COMPOSE:required.update(re.findall(r'\$\{([A-Z][A-Z0-9_]*):\?',(ROOT/name).read_text()))
        self.assertIn('AUTH_TO_SSO_STATUS_KEY',required)
        env={key:'synthetic-'+key for key in required}
        m.selected_required_inputs(env)
        for missing in ('AUTH_TO_SSO_STATUS_KEY','RPC_TLS_DIR','INTERNAL_AUTH_KEY'):
            bad=dict(env);bad.pop(missing)
            with self.assertRaises(RuntimeError):m.selected_required_inputs(bad)
        tree=ast.parse((ROOT/'scripts/prepare-replica-process.py').read_text())
        function=next(node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='prepare_model')
        env_node=next(node.value for node in ast.walk(function) if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='env' for t in node.targets))
        calls={key.value:ast.unparse(value) for key,value in zip(env_node.keys,env_node.values)}
        self.assertEqual(calls['AUTH_TO_SSO_STATUS_KEY'],'secrets.token_urlsafe(40)')
        self.assertNotIn('PAIR',calls['AUTH_TO_SSO_STATUS_KEY'])

    def test_actual_renderer_reproduces_original_pair_alias_and_accepts_independent_placeholder(self):
        renderer=m.module(ROOT/'scripts/render-replicated-runtime.py','actual_renderer_contract')
        pair={name:'synthetic-final-'+name+'x'*40 for name in ('forward1','callback1','forward2','callback2')}
        services={role:{'environment':{'INTERNAL_GRPC_ENABLED':'true','INTERNAL_RPC_TRANSPORT':'grpc'},'networks':{'bank':None},
            'volumes':[renderer.bind('/synthetic/'+name,'/run/armoney-rpc/'+name) for name in ('keystore.p12','truststore.p12')]} for role in renderer.ROLES}
        services['sso-service']=copy.deepcopy(services['auth-service'])
        services['edge']={'volumes':[renderer.bind('/synthetic/Caddyfile','/etc/caddy/Caddyfile')]}
        model={'services':services}
        services['app-gateway']['environment']['GATEWAY_ASSISTANT_KEY']=pair['forward1']
        services['ai-assistant-service']['environment']['ASSISTANT_GATEWAY_KEY']=pair['callback1']
        m.private_step('RENDER_REPLICAS')
        with self.assertRaisesRegex(RuntimeError,'^Replica renderer contract rejected; private details withheld$'):
            m.renderer_preflight(model,pair)
        diagnostic=m.private_failure(RuntimeError('must-not-appear'))
        self.assertEqual(diagnostic['reason'],'PAIR_KEY_ALIAS')
        self.assertNotIn(pair['forward1'],json.dumps(diagnostic))
        services['app-gateway']['environment']['GATEWAY_ASSISTANT_KEY']='synthetic-original-forward-'+'z'*40
        services['ai-assistant-service']['environment']['ASSISTANT_GATEWAY_KEY']='synthetic-original-callback-'+'q'*40
        before=copy.deepcopy(model);m.renderer_preflight(model,pair)
        self.assertEqual(model,before)
        self.assertIsNone(m.private_failure(RuntimeError()).get('reason'))
        after=renderer.transform(model,Path('/synthetic'),pair,'Caddyfile')
        self.assertEqual(after['services']['app-gateway']['environment']['GATEWAY_ASSISTANT_KEY'],pair['forward1'])
        self.assertEqual(after['services']['gateway-g2']['environment']['GATEWAY_ASSISTANT_KEY'],pair['forward2'])

    def test_base_placeholder_credentials_are_generated_independently_of_final_pairs(self):
        tree=ast.parse((ROOT/'scripts/prepare-replica-process.py').read_text())
        function=next(node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='prepare_model')
        env_node=next(node.value for node in ast.walk(function) if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='env' for t in node.targets))
        calls={key.value:ast.unparse(value) for key,value in zip(env_node.keys,env_node.values)}
        self.assertEqual(calls['GATEWAY_ASSISTANT_KEY'],'secrets.token_urlsafe(40)')
        self.assertEqual(calls['ASSISTANT_GATEWAY_KEY'],'secrets.token_urlsafe(40)')

    @unittest.skipUnless(shutil.which('docker'),'Docker Compose CLI needed; config-only, no daemon')
    def test_actual_compose_config_reproduces_missing_key_then_accepts_synthetic_input(self):
        with tempfile.TemporaryDirectory() as temp:
            directory=Path(temp);envfile=directory/'synthetic.env'
            required=set()
            for name in m.SELECTED_COMPOSE:required.update(re.findall(r'\$\{([A-Z][A-Z0-9_]*):\?',(ROOT/name).read_text()))
            values={key:'synthetic-config-'+key for key in required};values['RPC_TLS_DIR']=str(directory/'rpc')
            args=[shutil.which('docker'),'compose','--project-name','replica-config-offline','--env-file',str(envfile)]
            for name in m.SELECTED_COMPOSE:args+=['-f',str(ROOT/name)]
            args+=['config','--quiet']
            env={key:value for key,value in os.environ.items() if key in ('PATH','Path','SystemRoot','SYSTEMROOT','COMSPEC','PATHEXT','TEMP','TMP','PROGRAMFILES','ProgramFiles')}
            env['DOCKER_CONFIG']=str(directory/'docker-config')
            envfile.write_text(''.join(key+'='+value+'\n' for key,value in values.items() if key!='AUTH_TO_SSO_STATUS_KEY'))
            failed=subprocess.run(args,cwd=ROOT,env=env,capture_output=True,text=True,timeout=30)
            self.assertNotEqual(failed.returncode,0)
            self.assertIn('AUTH_TO_SSO_STATUS_KEY',failed.stderr)
            envfile.write_text(''.join(key+'='+value+'\n' for key,value in values.items()))
            passed=subprocess.run(args,cwd=ROOT,env=env,capture_output=True,text=True,timeout=30)
            self.assertEqual(passed.returncode,0,'Synthetic config render rejected; raw diagnostics withheld')
            self.assertFalse(passed.stdout)

    def test_private_render_diagnostics_are_closed_preserve_step_exit_without_arguments(self):
        m.private_step('RESOLVE_SELECTED')
        with patch.object(m.subprocess,'run',return_value=SimpleNamespace(returncode=17,stdout='private-json',stderr='private-secret')):
            with self.assertRaises(subprocess.CalledProcessError) as failure:m.checked_command(['docker','private-path','private-secret'])
        diagnostic=m.private_failure(failure.exception)
        self.assertEqual(diagnostic,{'step':'RESOLVE_SELECTED','exception_type':'CalledProcessError','operation':'DOCKER','exit_code':17})
        self.assertNotIn('private-',json.dumps(diagnostic))
        saved=dict(diagnostic)
        m.private_step('EXTEND_QUOTA')
        with patch.object(m.subprocess,'run',return_value=SimpleNamespace(returncode=99,stdout='',stderr='private-cleanup')):
            with self.assertRaises(subprocess.CalledProcessError):m.checked_command(['docker','cleanup'])
        self.assertEqual(saved['exit_code'],17)
        with self.assertRaises(RuntimeError):m.private_step('ARBITRARY_PRIVATE_TEXT')
    def test_manual_guard_requires_actual_inner_workspace_and_no_host_context(self):
        root=Path('/work/synthetic');env={'CI':'true','ARMONEY_DISPOSABLE_CI':'true','ARMONEY_REPLICA_ACCEPTANCE_ISOLATED':'true','DOCKER_HOST':m.HOST,'GITHUB_WORKSPACE':'/work/synthetic','REPLICA_PROCESS_EXPECTED_ARCHIVE_SHA256':'a'*64}
        original=Path.resolve
        with patch.object(m,'ROOT',root),patch.object(Path,'resolve',lambda path:root if path.as_posix()=='/work/synthetic' else original(path)):
            m.guard(env)
            for change in ({'DOCKER_HOST':'unix:///var/run/docker.sock'},{'DOCKER_CONTEXT':'host'},{'CI':'false'},{'GITHUB_WORKSPACE':'/home/live'},{'REPLICA_PROCESS_EXPECTED_ARCHIVE_SHA256':'bad'}):
                with self.subTest(change=change),self.assertRaises(RuntimeError):m.guard(dict(env,**change))

    def test_missing_or_scoped_cases_never_promote_full_success(self):
        value={'verified':True,'cases':{case:'PASS' for case in m.CASES}}
        self.assertTrue(m.complete_report(value))
        for case in m.CASES:
            for status in ('NOT_RUN','PASS_SCOPED','FAILED'):
                changed=copy.deepcopy(value);changed['cases'][case]=status
                self.assertFalse(m.complete_report(changed))
        self.assertFalse(m.complete_report({'verified':True,'cases':{}}))
        self.assertFalse(m.complete_report(dict(value,verified='true')))

    def test_reuses_definitions_without_executing_previous_acceptance(self):
        with patch.object(m,'ROOT',ROOT):
            functions=m.common_functions()
        self.assertEqual(set(functions),{'command','docker','source','canonical_source','image','safe_extract','copy_tree'})
        self.assertIn('core.autocrlf=false',functions['canonical_source'].__code__.co_consts)
        self.assertNotIn('main',functions)

    def test_private_marker_sessions_and_metrics_are_not_public_files(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'sessions.json'
            m.private(path,{'sender':{},'recipient':{}})
            self.assertEqual(json.loads(path.read_text()),{'sender':{},'recipient':{}})
            with self.assertRaises(RuntimeError):m.private(path,{'overwrite':True})

    def test_actual_model_shape_denies_foreign_images_mounts_ports_namespaces_and_aliases(self):
        runtime=m.OwnedRuntime.__new__(m.OwnedRuntime);runtime.project='armoney-replicated-test-'+'a'*32;runtime.nonce='a'*32
        volume=runtime.project+'_ledger-db';network=runtime.project+'_bank';identity='b'*64;image='sha256:'+'c'*64
        runtime.volumes={volume:{'created_at':'owned'}};runtime.model={'volumes':{'ledger-db':{'name':volume}},'networks':{'bank':{'name':network}}}
        defaults={'Config':{'User':'','Cmd':['postgres'],'Entrypoint':['docker-entrypoint.sh']}}
        row={'Id':identity,'Name':'/'+runtime.project+'-ledger-db-1','Image':image,'Config':{'User':'','Cmd':['postgres'],'Entrypoint':['docker-entrypoint.sh'],'Labels':{'com.docker.compose.service':'ledger-db'}},
             'HostConfig':{'Privileged':False,'NetworkMode':network,'ReadonlyRootfs':False,'Binds':[volume+':/var/lib/postgresql/data:rw']},
             'NetworkSettings':{'Networks':{network:{'Aliases':['ledger-db',runtime.project+'-ledger-db-1']}}},
             'Mounts':[{'Type':'volume','Name':volume,'Source':'/var/lib/docker/volumes/'+volume+'/_data','Destination':'/var/lib/postgresql/data','RW':True}]}
        desired={'image':image,'networks':{'bank':None},'volumes':[{'type':'volume','source':'ledger-db','target':'/var/lib/postgresql/data'}]}
        with patch.object(m,'image',return_value=defaults,create=True),patch.object(m,'docker',return_value=json.dumps([{'Mountpoint':row['Mounts'][0]['Source']}] ),create=True):
            runtime.admit_row(row,desired)
            bad=[]
            for field,value in (('Privileged',True),('PortBindings',{'5432/tcp':[{'HostPort':'5432'}]}),('NetworkMode','host'),('Devices',[{'PathOnHost':'/dev/sda'}]),('CapAdd',['NET_ADMIN'])):
                changed=copy.deepcopy(row);changed['HostConfig'][field]=value;bad.append(changed)
            changed=copy.deepcopy(row);changed['Mounts'][0]['Type']='bind';bad.append(changed)
            changed=copy.deepcopy(row);changed['Image']='sha256:'+'d'*64;bad.append(changed)
            changed=copy.deepcopy(row);changed['Config']['WorkingDir']='/outside-checkout';bad.append(changed)
            changed=copy.deepcopy(row);changed['NetworkSettings']['Networks'][network]['Aliases'].append('gateway-g1');bad.append(changed)
            for changed in bad:
                with self.assertRaises(RuntimeError):runtime.admit_row(changed,desired)

    def test_source_keeps_financial_assertions_in_independent_qa_and_legacy_scope_explicit(self):
        text=(ROOT/'scripts/prepare-replica-process.py').read_text();ast.parse(text)
        self.assertNotIn('INSERT INTO',text)
        self.assertNotIn('UPDATE accounts',text)
        self.assertIn("'managed_sso':False",text)
        self.assertIn("'whole_issue_34_complete':False",text)
        self.assertIn("'--mode',mode",text)
        self.assertIn("runtime.dc('start','replica-proof-probe')",text)
        self.assertIn("'setup_complete_redis_minute':setup_minute",text)
        self.assertIn('while current_minute()<=setup_minute',text)
        self.assertNotIn('GITHUB_ACTIONS',text)
        for pin in m.PINS.values():self.assertRegex(pin,r'@sha256:[a-f0-9]{64}$')

    def test_cleanup_removes_namespace_helpers_before_targets_and_refuses_unknown_ids(self):
        runtime=m.OwnedRuntime.__new__(m.OwnedRuntime);runtime.project='armoney-replicated-test-'+'a'*32;runtime.nonce='a'*32
        runtime.ids={'app-gateway':'a'*64,'ai-assistant-service':'b'*64,'fault-gateway':'c'*64,'fault-assistant':'d'*64,'replica-proof-probe':'e'*64}
        runtime.volumes={};runtime.networks={};runtime.jobs={};runtime.inventory=lambda shape=False:[]
        live=set(runtime.ids.values());calls=[]
        def docker(*args):
            if args[:2]==('ps','-aq'):return ' '.join(live)
            if args[0]=='rm':calls.append(args[-1]);live.remove(args[-1]);return ''
            if args[1]=='ls':return ''
            raise AssertionError('unexpected fake Docker operation')
        with patch.object(m,'docker',side_effect=docker,create=True):runtime.cleanup()
        self.assertLess(calls.index(runtime.ids['fault-gateway']),calls.index(runtime.ids['app-gateway']))
        self.assertLess(calls.index(runtime.ids['fault-assistant']),calls.index(runtime.ids['ai-assistant-service']))
        live.update(runtime.ids.values());live.add('f'*64);calls.clear()
        with patch.object(m,'docker',side_effect=docker,create=True),self.assertRaises(RuntimeError):runtime.cleanup()
        self.assertFalse(calls)

    def test_quota_test_acl_is_a_separate_private_extension_without_generator_mutation(self):
        with tempfile.TemporaryDirectory() as temp:
            directory=Path(temp)
            for role in ('observer','initializer','redis-quota'):
                folder=directory/'quota'/role;folder.mkdir(parents=True)
                for name in ('certificate.crt','key.pem','ca.crt'):(folder/name).write_text('synthetic fixture file')
            original=directory/'quota/users.acl';original.write_text('user default off\n')
            with patch.object(m.os,'chown',create=True) as chown:
                acl,observer=m.quota_extension(directory)
            self.assertEqual(original.read_text(),'user default off\n')
            self.assertEqual(acl.name,'quota-proof.acl')
            self.assertIn('user replica-proof-observer on #',acl.read_text())
            self.assertIn('user replica-proof-admin on #',acl.read_text())
            capacity_line=next(line for line in acl.read_text().splitlines() if line.startswith('user replica-proof-capacity '))
            words=capacity_line.split();self.assertEqual(words[:3],['user','replica-proof-capacity','on']);self.assertRegex(words[3],r'^#[a-f0-9]{64}$')
            self.assertEqual(words[4:],['~armoney:quota:v1:meta','~armoney:quota:v1:state','~armoney:quota:v1:owners','-@all','+auth','+time','+hget','+hmget','+hlen','+pttl','+type','+evalsha','+script|exists','+hset','+hincrby','+del'])
            self.assertNotIn((directory/'capacity/password').read_text(),acl.read_text())
            self.assertEqual(len({(directory/role/'password').read_text() for role in ('observer','admin','capacity')}),3)
            observer_line=next(line for line in acl.read_text().splitlines() if line.startswith('user replica-proof-observer '))
            self.assertNotIn('+hset',observer_line);self.assertNotIn('+hincrby',observer_line);self.assertNotIn('+del',observer_line)
            for name in ('certificate.crt','key.pem','ca.crt'):
                self.assertEqual((directory/'capacity'/name).read_bytes(),(directory/'quota/observer'/name).read_bytes())

            self.assertNotIn((observer/'password').read_text(),acl.read_text())
            self.assertNotIn((directory/'admin/password').read_text(),acl.read_text())
            self.assertTrue(all(call.args[1:]==(999,999) for call in chown.call_args_list))

    def test_edge_contract_preserves_public_origin_without_published_ports(self):
        self.assertEqual(m.edge_contract(Path('/work/private/edge-root.crt')),
                         {'origin':'https://replica.fixture.local:8443','connect_host':'edge','connect_port':443,'ca_file':'/work/private/edge-root.crt'})
        for role in ('app-gateway','edge'):
            row={'ports':[{'published':'8443','target':443}]};m.strip_known_ports(role,row);self.assertNotIn('ports',row)
        for role in ('gateway-g2','wallet-service','sso-service','redis-quota'):
            row={'ports':[{'published':'9999','target':9999}]}
            with self.assertRaises(RuntimeError):m.strip_known_ports(role,row)
            self.assertIn('ports',row)

    def test_edge_public_ca_only_copied_after_live_identity_admission(self):
        identity='a'*64;events=[]
        runtime=SimpleNamespace(ids={'edge':identity},inventory=lambda:events.append('admit'))
        with tempfile.TemporaryDirectory() as temp:
            target=Path(temp)/'public-ca.crt';target.write_text('')
            def docker(*args):
                events.append(args[0])
                if args[0]=='inspect':return json.dumps([{'Id':identity,'State':{'Running':True}}])
                self.assertEqual(args,('cp',identity+':/data/caddy/pki/authorities/local/root.crt',str(target)))
                target.write_text('-----BEGIN CERTIFICATE-----\nc3ludGhldGlj\n-----END CERTIFICATE-----\n');return ''
            with patch.object(m,'docker',side_effect=docker,create=True),patch.object(m,'private_input'),patch.object(m.ssl,'PEM_cert_to_DER_cert'),patch.object(m.os,'chown',create=True),patch.object(m.os,'geteuid',return_value=0,create=True),patch.object(m.os,'getegid',return_value=0,create=True):
                m.copy_edge_public_ca(runtime,target)
            self.assertEqual(events,['admit','inspect','cp'])
            events.clear()
            with patch.object(m,'docker',return_value=json.dumps([{'Id':'b'*64,'State':{'Running':True}}]),create=True) as engine,self.assertRaises(RuntimeError):
                m.copy_edge_public_ca(runtime,target)
            self.assertEqual(engine.call_count,1)

    def test_explicit_scoped_modes_preserve_evidence_without_full_promotion(self):
        revision='a'*40;digest='b'*64
        for mode,required in [('available',list(m.CASES[:-1])),('financial',['financial-failover'])]:
            qa=dict(schema_version=1,mode=mode,source_revision=revision,source_archive_sha256=digest,cancelled=False,
                    scoped_verified=True,legacy_scope_verified=mode=='available',verified=False,full_verified=False,whole_issue_34_verified=False,managed_sso_verified=False,
                    scope='available_legacy_financial_and_admission' if mode=='available' else 'legacy_public_financial_replicas',required_cases=required,cases={case:'PASS_SCOPED' if case in required else 'NOT_RUN' for case in m.CASES})
            receipt=m.acceptance_receipt(qa,mode,revision,digest)
            self.assertEqual(receipt['result'],'passed_scoped');self.assertFalse(receipt['verified'] or receipt['full_verified'])
            self.assertTrue(receipt['scoped_verified'])
            for key,value in [('mode','full'),('verified',True),('cancelled',True),('required_cases',[])]:
                with self.subTest(mode=mode,key=key),self.assertRaises(RuntimeError):m.acceptance_receipt(dict(qa,**{key:value}),mode,revision,digest)
            changed=copy.deepcopy(qa);changed['cases'][required[0]]='NOT_RUN'
            with self.assertRaises(RuntimeError):m.acceptance_receipt(changed,mode,revision,digest)
            with self.assertRaises(RuntimeError):m.acceptance_receipt(qa,'full',revision,digest)

    def test_nonzero_actual_admitted_probe_exit_denies_even_a_valid_scoped_receipt(self):
        identity='a'*64;project='armoney-replicated-test-'+'b'*32
        runtime=SimpleNamespace(ids={'replica-proof-probe':identity},project=project,nonce='b'*32,model={'services':{'replica-proof-probe':{}}},admit_row=lambda row,spec:None)
        row={'Id':identity,'Name':'/'+project+'-replica-proof-probe-1','Config':{'Labels':{'com.docker.compose.project':project,'com.docker.compose.service':'replica-proof-probe',m.LABEL:'b'*32}},'State':{'Running':False,'ExitCode':1}}
        qa=dict(schema_version=1,mode='financial',source_revision='c'*40,source_archive_sha256='d'*64,cancelled=False,scoped_verified=True,legacy_scope_verified=False,verified=False,full_verified=False,whole_issue_34_verified=False,managed_sso_verified=False,scope='legacy_public_financial_replicas',required_cases=['financial-failover'],cases={case:'PASS_SCOPED' if case=='financial-failover' else 'NOT_RUN' for case in m.CASES})
        self.assertEqual(m.acceptance_receipt(qa,'financial','c'*40,'d'*64)['result'],'passed_scoped')
        with patch.object(m,'docker',return_value=json.dumps([row]),create=True),self.assertRaises(RuntimeError):m.wait_probe_exit(runtime)
        self.assertEqual(runtime.probe_exit_code,1)
        row['State']['ExitCode']=0
        with patch.object(m,'docker',return_value=json.dumps([row]),create=True):m.wait_probe_exit(runtime)
        self.assertEqual(runtime.probe_exit_code,0)

    def test_exact_owning_database_scopes_deny_external_dsn_and_unselected_shards(self):
        model={'networks':{'bank':{'internal':True}},'services':{}}
        for role in ('auth','user','wallet','payment','ledger'):
            for name in (role+'-service',m.PAIRS[role+'-service'][1]):model['services'][name]={'environment':{'DB_URL':'jdbc:postgresql://'+role+'-db:5432/bank','DB_USER':'bank'}}
        m.validate_database_scopes(model)
        changed=copy.deepcopy(model);changed['services']['ledger-b']['environment']['DB_URL']='jdbc:postgresql://external-host:5432/bank'
        with self.assertRaises(RuntimeError):m.validate_database_scopes(changed)
        changed=copy.deepcopy(model);changed['services']['user-b']['environment']['USER_SHARD_IDS']='external'
        with self.assertRaises(RuntimeError):m.validate_database_scopes(changed)

    def test_probe_recipe_has_build_only_git_and_explicit_checkout_workdir(self):
        recipe=m.probe_recipe()
        self.assertIn('FROM '+m.PINS['python'],recipe)
        self.assertIn('RUN apk add --no-cache git',recipe)
        self.assertIn('WORKDIR /work/ArMoney/ArMoney',recipe)
        self.assertIn('git --version > /usr/local/share/replica-proof/git-version',recipe)
        self.assertIn('apk info -v > /tmp/replica-proof-packages',recipe)
        self.assertNotIn('--allow-untrusted',recipe)
        self.assertNotIn('--no-check-certificate',recipe)
        text=(ROOT/'scripts/prepare-replica-process.py').read_text()
        self.assertIn("'--network=default'",text)
        self.assertIn("'working_dir':str(ROOT)",text)
        self.assertIn("'GIT_OPTIONAL_LOCKS':'0'",text)
        self.assertIn('working_dir: /work/ArMoney/ArMoney',(ROOT/'compose.replicated-runtime-acceptance.yaml').read_text())

    def test_actual_public_package_provenance_bound_to_image_and_successful_audit_exit(self):
        identity='sha256:'+'a'*64;audit='b'*64;nonce='c'*32
        image={'Config':{'WorkingDir':'/work/ArMoney/ArMoney','Labels':{'io.armoney.replica.probe.recipe-version':'1','io.armoney.replica.probe.package-policy':'signed-apk-index-mutable-build-only'}}}
        calls=[];created=[];exit_code=[0]
        def docker(*args,**kwargs):
            calls.append(args)
            if args[0]=='create':created.extend(args);return audit
            if args[0]=='inspect':
                return json.dumps([{'Id':audit,'Image':identity,'Name':'/replica-probe-package-audit-'+nonce,
                    'Config':{'Labels':{m.LABEL:nonce},'Entrypoint':['/bin/sh'],'Cmd':['-ec',created[-1]]},
                    'HostConfig':{'NetworkMode':'none','Privileged':False,'ReadonlyRootfs':True,'Tmpfs':{'/tmp':''}},
                    'Mounts':[],'State':{'Running':False,'ExitCode':exit_code[0]}}])
            if args[0]=='start':return 'git version 2.52.0\nalpine-baselayout-3.7.0-r0\ngit-2.52.0-r0\n'
            if args[0]=='rm':return ''
            raise AssertionError('unexpected fake operation')
        with tempfile.TemporaryDirectory() as temp,patch.object(m,'image',return_value=image,create=True),patch.object(m,'docker',side_effect=docker,create=True):
            proof=m.probe_provenance(identity,Path(temp),nonce)
            self.assertEqual(proof['image'],identity)
            self.assertEqual(proof['git_version'],'git version 2.52.0')
            self.assertEqual(proof['recipe_version'],1)
            self.assertIn('mutable',proof['package_policy'])
            self.assertEqual(len(proof['apk_manifest_sha256']),64)
            self.assertIn('git-2.52.0-r0',proof['apk_manifest'])
            self.assertTrue(all('apk add' not in str(call) for call in calls))
            exit_code[0]=1
            with self.assertRaises(RuntimeError):m.probe_provenance(identity,Path(temp),nonce)
        bad=copy.deepcopy(image);bad['Config']['WorkingDir']='/'
        with tempfile.TemporaryDirectory() as temp,patch.object(m,'image',return_value=bad,create=True),patch.object(m,'docker',create=True) as engine,self.assertRaises(RuntimeError):
            m.probe_provenance(identity,Path(temp),nonce)
        engine.assert_not_called()

class KafkaFormatDiagnostics(unittest.TestCase):
    def setUp(self):
        self.K=m.module(ROOT/'scripts/kafka-smoke.py','replica_kafka_format_unit')
    def test_known_contract_matches_existing_kafka_formatter_without_service_edits(self):
        K=self.K
        self.assertEqual(tuple(K.NODES),m.KAFKA_FORMAT_NODES)
        self.assertEqual(set(m.KAFKA_DIAG_OPERATIONS),K.OPERATIONS|{'unknown'})
        self.assertEqual(set(m.KAFKA_DIAG_STAGES),K.FORMAT_STAGES|{'UNKNOWN'})
        self.assertEqual(set(m.KAFKA_DIAG_REASONS),set(K.FORMAT_REASONS.values())|{'UNCLASSIFIED'})
        self.assertEqual(m.KAFKA_DIAG_ERROR_TYPES,K.ERROR_TYPES)
    def test_actual_static_guard_exception_retains_identity_clause_substep_and_own_trace(self):
        K=self.K;events=[]
        def inventory():
            events.append('inventory');K.require(False,'Foreign network or member')
        kafka=SimpleNamespace(project='synthetic',stage=lambda phase:events.append(('stage',phase)),inventory=inventory,compose=lambda *a:self.fail('No format after failed inventory'))
        try:m.format_kafka_nodes(kafka,K)
        except K.Failed as error:original=error
        else:self.fail('Must preserve failure')
        value=m.runtime_failure(original)['kafka_format_failure']
        self.assertEqual(value['origin'],'GUARD');self.assertEqual(value['guard'],'FOREIGN_NETWORK_OR_MEMBER');self.assertEqual(value['substep'],'INVENTORY_BEFORE_FORMAT');self.assertEqual(value['format_node'],K.NODES[0]);self.assertEqual(value['trace'][-1]['function'],'require')
        before=copy.deepcopy(original.proof_kafka_format)
        try:K.require(False,'PRIVATE_CANARY cleanup error')
        except K.Failed:pass
        self.assertEqual(original.proof_kafka_format,before);self.assertEqual(events,[('stage','format'),'inventory'])
    def test_real_formatter_nonzero_and_timeout_fields_survive_on_original_error(self):
        K=self.K
        for code,stdout,stderr,expected_stage,expected_category in ((137,'ARMONEY_KAFKA_FORMAT_STAGE=STORAGE_TOOL\nPRIVATE_CANARY','OutOfMemoryError','STORAGE_TOOL','OOM'),(-1,'','TimeoutException','UNKNOWN','UNKNOWN')):
            events=[];holder={};kafka=SimpleNamespace(project='synthetic',phase='prepare')
            kafka.stage=lambda phase:setattr(kafka,'phase',phase);kafka.inventory=lambda:events.append('inventory')
            def compose(*args,**kwargs):
                events.append(('compose',args,kwargs));message=K.safe_docker_failure(['compose',*args],subprocess.CompletedProcess([],code,stdout,stderr),kafka.phase,{'KAFKA_CLIENT_PRINCIPAL':'denied'})
                holder['error']=K.Failed(message);raise holder['error']
            kafka.compose=compose
            with self.assertRaises(K.Failed)as raised:m.format_kafka_nodes(kafka,K)
            self.assertIs(raised.exception,holder['error']);value=m.runtime_failure(raised.exception)
            self.assertEqual(value['operation'],'DOCKER');self.assertEqual(value['exit_code'],code)
            detail=value['kafka_format_failure'];self.assertEqual(detail['substep'],'FORMAT_NODE');self.assertEqual(detail['operation'],'compose');self.assertEqual(detail['format_stage'],expected_stage);self.assertEqual(detail['storage_category'],expected_category);self.assertNotIn('PRIVATE_CANARY',json.dumps(detail))
            if code==-1:self.assertEqual(detail['errors'],['TimeoutException'])
            self.assertEqual(events[0],'inventory');self.assertEqual(len(events),2)
    def test_whole_grammar_private_canary_unknown_prefix_trailing_and_duplicates_reject(self):
        K=self.K;message=K.safe_docker_failure(['compose','run',K.NODES[0]],subprocess.CompletedProcess([],1,'',''), 'format',{'KAFKA_CLIENT_PRINCIPAL':'denied'})
        self.assertEqual(m.kafka_format_failure(K.Failed(message),'FORMAT_NODE',K.NODES[0],K)['origin'],'DOCKER')
        for altered in (message+' PRIVATE_CANARY',message+'\n','PRIVATE_CANARY '+message,message.replace('principal=denied','principal=PRIVATE_CANARY'),message.replace('errors=unclassified','errors=TimeoutException,TimeoutException'),message.replace('exit=1','exit=01'),message.replace(K.NODES[0],K.NODES[1]),'Foreign network or member PRIVATE_CANARY','PRIVATE_CANARY'):
            value=m.kafka_format_failure(K.Failed(altered),'FORMAT_NODE',K.NODES[0],K);self.assertEqual(value['origin'],'UNKNOWN');self.assertNotIn('PRIVATE_CANARY',json.dumps(value))
        self.assertEqual(m.kafka_format_failure(RuntimeError(message),'FORMAT_NODE',K.NODES[0],K)['origin'],'UNKNOWN')
    def test_success_preserves_exact_six_inventory_format_calls_order_arguments_and_budgets(self):
        K=self.K;events=[]
        kafka=SimpleNamespace(project='synthetic',stage=lambda phase:events.append(('stage',phase)),inventory=lambda:events.append(('inventory',)),compose=lambda *a,**kw:events.append(('compose',a,kw)))
        m.format_kafka_nodes(kafka,K)
        expected=[('stage','format')]
        for node in K.NODES:expected.extend([('inventory',),('compose',('run','--rm','--no-deps','-T','--name','synthetic-probe',node,'bash','/opt/armoney/format.sh'),{})])
        self.assertEqual(events,expected);self.assertEqual(kafka.phase,'prepare')
    def test_closed_metadata_rejects_malformed_fields_and_six_frame_bound(self):
        value=m.kafka_format_unknown('FORMAT_NODE',self.K.NODES[0]);self.assertIsNotNone(m.validated_kafka_format(value))
        for bad in (dict(value,raw='PRIVATE_CANARY'),dict(value,exit_code=True),dict(value,errors=[{}]),dict(value,format_node='PRIVATE_CANARY'),dict(value,trace=[{'function':'PRIVATE_CANARY','line':1}]),dict(value,trace=[{'function':'require','line':True}]),dict(value,trace=[{'function':'require','line':1}]*7)):
            self.assertIsNone(m.validated_kafka_format(bad))
        original=RuntimeError('PRIVATE_CANARY');original.proof_kafka_format=dict(value,raw='PRIVATE_CANARY');self.assertNotIn('kafka_format_failure',m.runtime_failure(original));self.assertNotIn('PRIVATE_CANARY',json.dumps(m.runtime_failure(original)))

if __name__=='__main__':unittest.main()
