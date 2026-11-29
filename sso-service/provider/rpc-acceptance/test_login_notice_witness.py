"""Offline and real loopback STARTTLS protocol checks; no Auth/provider/Docker claims."""
import importlib.util
import base64
from pathlib import Path
import shutil
import smtplib
import socket
import ssl
import subprocess
import tempfile
import time
import unittest
from email.message import EmailMessage

HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location('login_notice',HERE/'login-notice-witness.py')
N=importlib.util.module_from_spec(spec);spec.loader.exec_module(N)
OPENSSL=shutil.which('openssl') or (r'C:\Program Files\Git\usr\bin\openssl.exe' if Path(r'C:\Program Files\Git\usr\bin\openssl.exe').is_file() else None)

class EvidenceTests(unittest.TestCase):
    def test_concurrent_result_requires_one_winner_and_token_free_loser(self):
        import json
        from types import SimpleNamespace
        core=SimpleNamespace(parse_json=json.loads)
        winner=(200,{},json.dumps({'access_token':'a'*43}).encode())
        for status in (401,503):
            self.assertEqual(N.concurrent_result(core,[winner,(status,{},b'{"error":"rejected"}')]),{'access_token':'a'*43})
        for pair in ([(503,{},b'{}')]*2,[winner,winner],
                [winner,(503,{},b'{"access_token":"forbidden"}')],
                [winner,(401,{},b'{"error":{"token":"forbidden"}}')],
                [winner,(429,{},b'{}')]):
            with self.subTest(statuses=[row[0] for row in pair]),self.assertRaises(N.NoticeRejected):N.concurrent_result(core,pair)
    def test_concurrency_sequence_keeps_exact_session_notice_and_terminal_replay_checks(self):
        import ast
        source=(HERE/'login-notice-witness.py').read_text();tree=ast.parse(source)
        execute=next(node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='execute')
        segment=ast.get_source_segment(source,execute)
        self.assertLess(segment.index('concurrent_result(core,responses)'),segment.rindex('require_http(exchange(tokens'))
        self.assertEqual(segment.count('core.session_count(wire)==sessions_before+1'),2)
        self.assertIn("final['intent_count']==after['intent_count']+1",segment)
        self.assertIn("final['sent_count']==after['sent_count']+1",segment)
        self.assertIn('stable(final)',segment)

    def test_actual_concurrency_tail_rejects_bad_terminal_replay_and_count_deltas(self):
        import ast,json,copy
        from types import SimpleNamespace
        from unittest.mock import Mock
        tree=ast.parse((HERE/'login-notice-witness.py').read_text())
        execute=next(node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='execute')
        start=next(i for i,node in enumerate(execute.body) if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='sessions_before' for t in node.targets))
        for replay,sessions,delta,valid in ((401,1,1,True),(200,1,1,False),(401,2,1,False),(401,1,2,False)):
            with self.subTest(replay=replay,sessions=sessions,delta=delta):
                responses=iter([(200,{},json.dumps({'access_token':'a'*43}).encode()),(503,{},b'{"error":"unavailable"}')])
                core=SimpleNamespace(Wire=lambda data:SimpleNamespace(request=lambda *a,**k:next(responses)),
                    parse_json=json.loads,session_count=Mock(side_effect=[0,sessions,sessions]))
                def final_request(url,**kwargs):
                    # The original provider client session was detached by consumed-code reuse.
                    token=kwargs['headers']['Authorization']
                    return (200 if token=='Bearer '+'a'*43 else 503),{},b'{}'
                wire=SimpleNamespace(data={'gateway_origin':'https://fixture.local:8443'},request=final_request)
                final=dict(intent_count=1+delta,sent_count=1+delta,pending_count=0,trusted_event_count=1+delta)
                scope=dict(vars(N),core=core,wire=wire,deadline=time.monotonic()+2,tokens={'access_token':'private'},
                    after=dict(intent_count=1,sent_count=1),accepted=0,sink=SimpleNamespace(snapshot=lambda:{'accepted':2}),
                    settle=lambda:final,exchange=lambda token:(replay,{},b'{}'),stable=Mock(),session={'access_token':'old'})
                function=ast.FunctionDef(name='tail',args=ast.arguments(posonlyargs=[],args=[],kwonlyargs=[],kw_defaults=[],defaults=[]),
                    body=copy.deepcopy(execute.body[start:]),decorator_list=[])
                module=ast.fix_missing_locations(ast.Module(body=[function],type_ignores=[]));exec(compile(module,'actual-witness-tail','exec'),scope)
                if valid:self.assertEqual(len(scope['tail']()),4)
                else:
                    with self.assertRaises(N.NoticeRejected):scope['tail']()

    def test_actual_witness_refreshes_before_consumed_code_detaches_client_session(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        class ReuseReached(Exception):pass
        events=[];state={'exchanged':False,'detached':False}
        class Wire:
            data={'origin':'https://fixture.local:8443','gateway_origin':'https://fixture.local:8443',
                  'username':'synthetic-owner','password':'synthetic-password'}
            cookies=Mock()
            def request(self,url,**kwargs):
                if url.endswith('/v1/auth/sso'):
                    token=kwargs['document']['access_token'];events.append('exchange-'+token)
                    if token=='original' and not state['exchanged']:
                        state['exchanged']=True;return 200,{},b'{}'
                    return 401,{},b'{}'
                if url.endswith('/v1/auth/me'):return 200,{},b'{}'
                if kwargs.get('form')=={'code':'consumed'}:
                    state['detached']=True;events.append('consumed-code-400')
                    self_test.assertIn('refresh-no-proof',events)
                    self_test.assertIn('exchange-refreshed',events)
                    raise ReuseReached()
                raise AssertionError('Unexpected witness operation')
        self_test=self
        def tokens(wire,form,nonce=None):
            if form.get('grant_type')=='refresh_token':
                self.assertFalse(state['detached']);events.append('refresh-200')
                return {'access_token':'refreshed'}
            return {'access_token':'original','refresh_token':'private-refresh'}
        def proof(value,present):
            if not present:events.append('refresh-no-proof')
        core=SimpleNamespace(CLIENT='client',fresh_code=lambda wire:({'code':'consumed'},'nonce'),
            token_response=tokens,introspect=lambda wire,token:token,proof=proof,
            parse_json=lambda raw:{'access_token':'a'*43},authorize=lambda wire:(None,None,None,None),
            submit=lambda *args:(200,{},b'',None))
        def snapshot(deadline):
            count=int(state['exchanged'])
            return dict(intent_count=count,sent_count=count,pending_count=0,trusted_event_count=count)
        sink=SimpleNamespace(snapshot=lambda:dict(accepted=int(state['exchanged']),failed=False))
        with self.assertRaises(ReuseReached):
            N.execute(core,Wire(),SimpleNamespace(snapshot=snapshot),sink,time.monotonic()+3)
        self.assertLess(events.index('refresh-200'),events.index('consumed-code-400'))

    def test_status_failures_preserve_predicate_and_only_closed_http_status(self):
        N.require_http(401,401,12)
        for status in (200,400,429,503):
            with self.assertRaises(N.NoticeRejected) as caught:N.require_http(status,401,12)
            self.assertEqual(caught.exception.code,12);self.assertEqual(caught.exception.http_status,status)
        with self.assertRaises(N.NoticeRejected) as caught:N.require_http('PRIVATE_STATUS',401,12)
        self.assertEqual(caught.exception.http_status,0);self.assertNotIn('PRIVATE_STATUS',repr(caught.exception))
    def test_real_witness_rejection_has_only_a_fixed_code(self):
        with self.assertRaises(N.NoticeRejected) as caught:N.evidence({'PRIVATE_SENTINEL':'private recipient'})
        self.assertEqual(caught.exception.code,2)
        self.assertEqual(str(caught.exception),'Login notice assertion rejected')
        self.assertNotIn('PRIVATE_SENTINEL',repr(caught.exception))
    def test_provider_only_requires_one_fixed_recipient_and_callback(self):
        arguments=('unused','unused','synthetic-user','synthetic-password','fixture@example.test',time.monotonic()+2)
        for options in ({'provider_only':True},
                {'provider_only':True,'provider_recipient':'other@example.test','provider_mailbox':lambda message:None},
                {'provider_only':True,'provider_recipient':'fixture@example.test'},
                {'provider_recipient':'fixture@example.test','provider_mailbox':lambda message:None}):
            with self.subTest(options=list(options)),self.assertRaises(RuntimeError):N.SmtpSink(*arguments,**options)
    def test_closed_count_schema_rejects_untrusted_missing_extra_and_boolean_counts(self):
        good={'intent_count':2,'sent_count':1,'pending_count':0,'trusted_event_count':2}
        self.assertEqual(N.evidence(good),good)
        for bad in (dict(good,trusted_event_count=1),dict(good,recipient='private@example.test'),dict(good,intent_count=True),{}):
            with self.assertRaises(RuntimeError):N.evidence(bad)
    def test_production_smtp_host_and_verification_are_not_weakened(self):
        root=HERE.parents[2]
        source=(root/'auth-service/src/main/java/com/arman/bank/authservice/infrastructure/EmailConfiguration.java').read_text()
        self.assertIn('smtpHost.equals("sandbox.smtp.mailtrap.io")',source)
        source=(root/'auth-service/src/main/java/com/arman/bank/authservice/infrastructure/MailtrapSmtp.java').read_text()
        self.assertIn('mail.smtp.ssl.checkserveridentity',source)
        self.assertIn('mail.smtp.starttls.required',source)
    def test_generator_notice_flag_excludes_historical_and_real_worker_keeps_authority_scope(self):
        source=(HERE/'generate-fixture.py').read_text()
        self.assertLess(source.index("historical = dict(auth"),source.index("migration['AUTH_LOGIN_NOTIFICATIONS_ENABLED']='true'"))
        self.assertIn("controller['AUTH_PRODUCTION_ACCEPTANCE_LOGIN_NOTICE_EVIDENCE_ENABLED']='true'",source)
        self.assertIn("'smtp-sink.crt':'smtp-sink.crt'",source)

@unittest.skipUnless(OPENSSL,'OpenSSL required for bounded loopback certificate generation')
class ProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory=tempfile.TemporaryDirectory();root=Path(cls.directory.name)
        cls.cert=root/'sink.crt';cls.key=root/'sink.key'
        result=subprocess.run([OPENSSL,'req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(cls.key),'-out',str(cls.cert),
            '-days','1','-subj','/CN='+N.HOST,'-addext','subjectAltName=DNS:'+N.HOST],capture_output=True,timeout=15)
        if result.returncode:raise AssertionError('Ephemeral TLS fixture certificate unavailable')
    @classmethod
    def tearDownClass(cls):cls.directory.cleanup()
    def sink(self):return N.SmtpSink(str(self.cert),str(self.key),'synthetic-user','synthetic-password','fixture@example.test',time.monotonic()+12,bind='127.0.0.1',port=0)
    def client(self,port):
        class Client(smtplib.SMTP):
            def _get_socket(self,host,selected_port,timeout):
                if host!=N.HOST:raise AssertionError('Unexpected test hostname')
                return socket.create_connection(('127.0.0.1',selected_port),timeout)
        return Client(N.HOST,port,timeout=3)
    def test_actual_starttls_hostname_auth_and_data_ack(self):
        with self.sink() as sink:
            context=ssl.create_default_context(cafile=str(self.cert));self.assertTrue(context.check_hostname)
            with self.client(sink.port) as client:
                client.starttls(context=context);client.login('synthetic-user','synthetic-password')
                message=EmailMessage();message['From']='bank@example.test';message['To']='fixture@example.test';message['Subject']='ArMoney successful sign-in'
                message.set_content('ArMoney successful sign-in at 2030-01-01T00:00:00Z (UTC).')
                message.add_alternative('<html>ArMoney successful sign-in at 2030-01-01T00:00:00Z (UTC).</html>',subtype='html')
                self.assertEqual(client.send_message(message),{})
            self.assertEqual(sink.snapshot(),{'accepted':1,'failed':False})
            self.assertNotIn('synthetic-password',repr(sink))
    def valid_notice(self):
        message=EmailMessage();message['From']='bank@example.test';message['To']='fixture@example.test';message['Subject']='ArMoney successful sign-in'
        message.set_content('ArMoney successful sign-in at 2030-01-01T00:00:00Z (UTC).')
        message.add_alternative('<html>ArMoney successful sign-in at 2030-01-01T00:00:00Z (UTC).</html>',subtype='html')
        return message
    def await_connection_close(self,sink):
        for _ in range(100):
            if sink.active is None:return
            time.sleep(.01)
        self.fail('Bounded SMTP connection did not close')
    def test_data_250_then_socket_close_without_quit_is_normal(self):
        with self.sink() as sink:
            client=self.client(sink.port);client.starttls(context=ssl.create_default_context(cafile=str(self.cert)))
            client.login('synthetic-user','synthetic-password');self.assertEqual(client.send_message(self.valid_notice()),{})
            client.close()  # Production sender closes its owned raw socket before transport.close().
            self.await_connection_close(sink)
            self.assertEqual(sink.snapshot(),{'accepted':1,'failed':False})
    def test_plain_accepts_empty_or_same_identity_authorization_only(self):
        for identity in ('','synthetic-user'):
            with self.subTest(identity_empty=not identity),self.sink() as sink:
                client=self.client(sink.port);client.starttls(context=ssl.create_default_context(cafile=str(self.cert)));client.ehlo()
                reply=base64.b64encode((identity+'\0synthetic-user\0synthetic-password').encode()).decode('ascii')
                self.assertEqual(client.docmd('AUTH','PLAIN '+reply)[0],235)
                self.assertEqual(client.send_message(self.valid_notice()),{});client.close();self.await_connection_close(sink)
                self.assertEqual(sink.snapshot(),{'accepted':1,'failed':False})
    def test_plain_rejects_delegated_identity_wrong_authc_and_password(self):
        for identity,user,password in (('other-identity','synthetic-user','synthetic-password'),
                ('','other-user','synthetic-password'),('synthetic-user','synthetic-user','wrong-password')):
            with self.sink() as sink:
                client=self.client(sink.port);client.starttls(context=ssl.create_default_context(cafile=str(self.cert)));client.ehlo()
                reply=base64.b64encode((identity+'\0'+user+'\0'+password).encode()).decode('ascii')
                with self.assertRaises(smtplib.SMTPServerDisconnected):client.docmd('AUTH','PLAIN '+reply)
                client.close();self.await_connection_close(sink)
                self.assertEqual(sink.snapshot(),{'accepted':0,'failed':True})
                diagnostic=sink.diagnostic()
                self.assertEqual(diagnostic['phase'],'AUTH_PLAIN');self.assertEqual(diagnostic['reason'],'ASSERTION_REJECTED')
                self.assertLessEqual(len(diagnostic['verbs']),16)
                self.assertNotIn(reply,repr(diagnostic));self.assertNotIn(password,repr(diagnostic))
    def test_unknown_verb_retains_no_command_arguments(self):
        with self.sink() as sink:
            client=self.client(sink.port)
            with self.assertRaises(smtplib.SMTPServerDisconnected):client.docmd('PRIVATE_SENTINEL','private-command-argument')
            client.close();self.await_connection_close(sink)
            diagnostic=sink.diagnostic()
            self.assertEqual(diagnostic,{'phase':'COMMAND','reason':'UNKNOWN_COMMAND','verbs':['OTHER']})
            self.assertNotIn('PRIVATE',repr(diagnostic));self.assertNotIn('private-command',repr(diagnostic))
    def test_eof_before_completed_data_or_during_new_envelope_remains_failure(self):
        for stage in ('AUTH_ONLY','MAIL','RCPT','PARTIAL_DATA','AFTER_GOOD_MAIL'):
            with self.subTest(stage=stage),self.sink() as sink:
                client=self.client(sink.port);client.starttls(context=ssl.create_default_context(cafile=str(self.cert)))
                client.login('synthetic-user','synthetic-password')
                if stage=='AFTER_GOOD_MAIL':self.assertEqual(client.send_message(self.valid_notice()),{})
                if stage!='AUTH_ONLY':self.assertEqual(client.mail('bank@example.test')[0],250)
                if stage in ('RCPT','PARTIAL_DATA'):self.assertEqual(client.rcpt('fixture@example.test')[0],250)
                if stage=='PARTIAL_DATA':
                    self.assertEqual(client.docmd('DATA')[0],354);client.send(b'incomplete body\r\n')
                client.close();self.await_connection_close(sink)
                self.assertEqual(sink.snapshot(),{'accepted':1 if stage=='AFTER_GOOD_MAIL' else 0,'failed':True})
    def test_provider_mailbox_ack_cannot_satisfy_login_notice_count(self):
        spec=importlib.util.spec_from_file_location('provider_mailbox',HERE/'provider-email-witness.py')
        provider=importlib.util.module_from_spec(spec);spec.loader.exec_module(provider)
        mailbox=provider.Mailbox('migration@example.test')
        with N.SmtpSink(str(self.cert),str(self.key),'synthetic-user','synthetic-password','fixture@example.test',
                time.monotonic()+12,bind='127.0.0.1',port=0,provider_recipient='migration@example.test',provider_mailbox=mailbox.accept) as sink:
            with self.client(sink.port) as client:
                client.starttls(context=ssl.create_default_context(cafile=str(self.cert)));client.login('synthetic-user','synthetic-password')
                message=EmailMessage();message['From']='bank@example.test';message['To']='migration@example.test'
                message.set_content('https://fixture.local:8443/sso/realms/armoney/login-actions/action-token?key=synthetic-test')
                self.assertEqual(client.send_message(message),{})
            self.assertEqual(sink.snapshot(),{'accepted':0,'failed':False})
            self.assertEqual(sink.provider_accepted,1)
            self.assertEqual(len(mailbox.messages('migration@example.test')),1)
    def test_provider_callback_rejects_login_content_wrong_purpose(self):
        spec=importlib.util.spec_from_file_location('provider_mailbox_wrong',HERE/'provider-email-witness.py')
        provider=importlib.util.module_from_spec(spec);spec.loader.exec_module(provider)
        mailbox=provider.Mailbox('migration@example.test')
        with N.SmtpSink(str(self.cert),str(self.key),'synthetic-user','synthetic-password','fixture@example.test',
                time.monotonic()+12,bind='127.0.0.1',port=0,provider_recipient='migration@example.test',provider_mailbox=mailbox.accept) as sink:
            with self.client(sink.port) as client:
                client.starttls(context=ssl.create_default_context(cafile=str(self.cert)));client.login('synthetic-user','synthetic-password')
                message=EmailMessage();message['From']='bank@example.test';message['To']='migration@example.test';message.set_content('ArMoney successful sign-in')
                with self.assertRaises(smtplib.SMTPServerDisconnected):client.send_message(message)
            self.assertEqual(sink.snapshot(),{'accepted':0,'failed':True})
            self.assertEqual(sink.provider_accepted,0)
            self.assertEqual(mailbox.messages('migration@example.test'),[])
    def test_provider_only_actual_tls_startup_and_stock_message_zero_login_ack(self):
        spec=importlib.util.spec_from_file_location('provider_only_positive',HERE/'provider-email-witness.py')
        provider=importlib.util.module_from_spec(spec);spec.loader.exec_module(provider)
        mailbox=provider.Mailbox('migration@example.test')
        with N.SmtpSink(str(self.cert),str(self.key),'synthetic-user','synthetic-password','migration@example.test',
                time.monotonic()+12,bind='127.0.0.1',port=0,provider_recipient='migration@example.test',
                provider_mailbox=mailbox.accept,provider_only=True) as sink:
            with self.client(sink.port) as client:
                client.starttls(context=ssl.create_default_context(cafile=str(self.cert)));client.login('synthetic-user','synthetic-password')
                message=EmailMessage();message['From']='bank@example.test';message['To']='migration@example.test'
                message.set_content('https://fixture.local:8443/sso/realms/armoney/login-actions/action-token?key=synthetic-test')
                self.assertEqual(client.send_message(message),{})
            self.assertEqual(sink.snapshot(),{'accepted':0,'failed':False})
            self.assertEqual(sink.provider_accepted,1)
            self.assertEqual(len(mailbox.messages('migration@example.test')),1)
    def test_provider_only_actual_tls_rejects_login_notice_purpose(self):
        spec=importlib.util.spec_from_file_location('provider_only_negative',HERE/'provider-email-witness.py')
        provider=importlib.util.module_from_spec(spec);spec.loader.exec_module(provider)
        mailbox=provider.Mailbox('migration@example.test')
        with N.SmtpSink(str(self.cert),str(self.key),'synthetic-user','synthetic-password','migration@example.test',
                time.monotonic()+12,bind='127.0.0.1',port=0,provider_recipient='migration@example.test',
                provider_mailbox=mailbox.accept,provider_only=True) as sink:
            with self.client(sink.port) as client:
                client.starttls(context=ssl.create_default_context(cafile=str(self.cert)));client.login('synthetic-user','synthetic-password')
                message=EmailMessage();message['From']='bank@example.test';message['To']='migration@example.test';message['Subject']='ArMoney successful sign-in'
                message.set_content('ArMoney successful sign-in at 2030-01-01T00:00:00Z (UTC).')
                message.add_alternative('<html>ArMoney successful sign-in at 2030-01-01T00:00:00Z (UTC).</html>',subtype='html')
                with self.assertRaises(smtplib.SMTPServerDisconnected):client.send_message(message)
            self.assertEqual(sink.snapshot(),{'accepted':0,'failed':True})
            self.assertEqual(sink.provider_accepted,0)
            self.assertEqual(mailbox.messages('migration@example.test'),[])
    def test_plaintext_auth_is_rejected_before_credential_or_delivery(self):
        with self.sink() as sink:
            with socket.create_connection(('127.0.0.1',sink.port),timeout=3) as client:
                stream=client.makefile('rwb',buffering=0);self.assertTrue(stream.readline().startswith(b'220'))
                stream.write(b'AUTH LOGIN\r\n');self.assertEqual(stream.readline(),b'');stream.close()
            self.assertEqual(sink.snapshot(),{'accepted':0,'failed':True})
    def test_wrong_hostname_is_rejected_even_with_trusted_fixture_ca(self):
        with self.sink() as sink:
            client=self.client(sink.port);client._host='wrong.example.test'
            try:
                with self.assertRaises(ssl.SSLCertVerificationError):client.starttls(context=ssl.create_default_context(cafile=str(self.cert)))
            finally:client.close()
            self.assertEqual(sink.snapshot()['accepted'],0)
    def test_untrusted_certificate_is_rejected_without_tls_bypass(self):
        with self.sink() as sink:
            client=self.client(sink.port)
            try:
                with self.assertRaises(ssl.SSLCertVerificationError):client.starttls(context=ssl.create_default_context())
            finally:client.close()
            self.assertEqual(sink.snapshot()['accepted'],0)

if __name__=='__main__':unittest.main()
