#!/usr/bin/env python3
"""Offline bootstrap protocol and bounded TLS regressions. No Docker operations."""
import hashlib
import os
import importlib.util
from pathlib import Path
import socket
import ssl
import tempfile
import subprocess
import shutil
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('bootstrap', ROOT / 'infra/replicated-runtime/bootstrap-quota.py')
b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b)


class FakeClient:
    def __init__(self, replies):
        self.replies = iter(replies)
        self.commands = []
        self.closed = False

    def command(self, *args):
        self.commands.append(args)
        value = next(self.replies)
        if isinstance(value, BaseException):
            raise value
        return value

    def close(self):
        self.closed = True


class Stream:
    def __init__(self, payload): self.payload = payload; self.sent = []; self.timeouts = []
    def recv(self, size):
        value, self.payload = self.payload[:size], self.payload[size:]
        return value
    def settimeout(self, value): self.timeouts.append(value)
    def sendall(self, value): self.sent.append(value)
    def close(self): pass


class Bootstrap(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        directory = Path(self.directory.name)
        self.scripts = directory/'scripts'; self.scripts.mkdir()
        self.credentials = directory/'credentials'; self.credentials.mkdir()
        self.gate = b'-- reviewed gate\n'
        self.init = b'-- reviewed initializer\n'
        (self.scripts/'gate.lua').write_bytes(self.gate)
        (self.scripts/'initialize.lua').write_bytes(self.init)
        (self.credentials/'password').write_bytes(b'a'*64)
        self.patches = [mock.patch.object(b,'SCRIPT_ROOT',self.scripts),mock.patch.object(b,'CREDENTIAL_ROOT',self.credentials)]
        for patch in self.patches: patch.start(); self.addCleanup(patch.stop)
        self.gh = hashlib.sha256(self.gate).hexdigest(); self.ih = hashlib.sha256(self.init).hexdigest()
        self.gs = hashlib.sha1(self.gate).hexdigest().encode(); self.ins = hashlib.sha1(self.init).hexdigest().encode()
        self.boot = '1'*32

    def execute(self, client, mode='bootstrap', boot=True):
        connector=mock.Mock(return_value=client)
        value=b.execute(mode,self.gh,self.ih,self.boot if boot else None,connector)
        self.assertEqual(1,connector.call_count)
        self.assertTrue(client.closed)
        return value

    def test_bad_provenance_and_credential_fail_before_connect(self):
        connector=mock.Mock()
        with self.assertRaises(b.Rejected): b.execute('bootstrap','0'*64,self.ih,self.boot,connector)
        connector.assert_not_called()
        (self.credentials/'password').write_bytes(b'a'*64+b'\n')
        with self.assertRaises(b.Rejected): b.execute('bootstrap',self.gh,self.ih,self.boot,connector)
        connector.assert_not_called()

    def test_nonregular_or_hardlinked_source_rejected_before_connect(self):
        connector=mock.Mock()
        original=self.scripts/'gate.lua'
        original.unlink(); original.mkdir()
        with self.assertRaises(b.Rejected): b.execute('bootstrap',self.gh,self.ih,self.boot,connector)
        connector.assert_not_called()
        original.rmdir(); original.write_bytes(self.gate)
        os.link(original,self.scripts/'duplicate.lua')
        with self.assertRaises(b.Rejected): b.execute('bootstrap',self.gh,self.ih,self.boot,connector)
        connector.assert_not_called()

    def test_oversized_source_fails_before_connect(self):
        connector=mock.Mock(); (self.scripts/'gate.lua').write_bytes(b'x'*16385)
        with self.assertRaises(b.Rejected): b.execute('bootstrap',self.gh,self.ih,self.boot,connector)
        connector.assert_not_called()

    def test_fresh_bootstrap_fixed_keys_exact_shas(self):
        client=FakeClient([b'OK',self.gs,self.ins,[b'INITIALIZED',b'120000000',self.boot.encode(),self.gs]])
        report=self.execute(client)
        self.assertEqual('initialized_quarantined',report['status'])
        self.assertEqual(('AUTH','initializer',b'a'*64),client.commands[0])
        self.assertEqual(('EVALSHA',self.ins,'3',*b.KEYS,self.boot,self.gs),client.commands[-1])

    def test_partial_state_or_concurrent_second_initializer_is_never_retried(self):
        # Real Redis concurrency remains runtime acceptance; this verifies that
        # the atomic initializer's rejection never triggers reset or recovery.
        client=FakeClient([b'OK',self.gs,self.ins,b.Rejected('redis_rejected')])
        with self.assertRaises(b.Rejected): self.execute(client)
        self.assertEqual(4,len(client.commands)); self.assertTrue(client.closed)

    def test_script_sha_mismatch_stops_before_initialization(self):
        client=FakeClient([b'OK',b'0'*40])
        with self.assertRaises(b.Rejected): self.execute(client)
        self.assertEqual(2,len(client.commands)); self.assertTrue(client.closed)

    def test_auth_failure_never_loads_or_retries(self):
        for failure in (b'NO',b.Rejected('redis_rejected'),socket.timeout()):
            client=FakeClient([failure])
            with self.assertRaises((b.Rejected,socket.timeout)): self.execute(client)
            self.assertEqual(1,len(client.commands)); self.assertTrue(client.closed)

    def test_invalid_init_reply_rejected(self):
        for boundary in (b'0120000000',b'120000001',b'0',120000000):
            client=FakeClient([b'OK',self.gs,self.ins,[b'INITIALIZED',boundary,self.boot.encode(),self.gs]])
            with self.assertRaises(b.Rejected): self.execute(client)

    def test_restore_reads_version_then_only_loads_gate(self):
        client=FakeClient([b'OK',[b'1',self.gs],self.gs])
        report=self.execute(client,'restore-gate',False)
        self.assertEqual('artifact_restored',report['status'])
        self.assertEqual(['AUTH','HMGET','SCRIPT'],[v[0] for v in client.commands])
        client=FakeClient([b'OK',[b'1',b'0'*40]])
        with self.assertRaises(b.Rejected): self.execute(client,'restore-gate',False)
        self.assertEqual(2,len(client.commands))

    def test_bounded_resp_rejects_errors_oversize_depth_and_truncation(self):
        for payload in (b'-private text\r\n',b'$513\r\n',b'*17\r\n',b'*1\r\n'*4+b'+x\r\n',b'+x',b':01\r\n',b'+'+b'x'*513+b'\r\n', b'*16\r\n'+(b'$512\r\n'+b'x'*512+b'\r\n')*16):
            with self.subTest(payload=payload[:12]):
                with self.assertRaises(b.Rejected): b.Resp(Stream(payload),time.monotonic()+1).command('TIME')
        stream=Stream(b'*2\r\n$1\r\n1\r\n$1\r\n2\r\n')
        self.assertEqual([b'1',b'2'],b.Resp(stream,time.monotonic()+1).command('TIME'))
        self.assertEqual(1,len(stream.sent))

    def test_expired_deadline_never_sends_command(self):
        stream=Stream(b'+OK\r\n')
        with self.assertRaises(b.Rejected): b.Resp(stream,time.monotonic()-1).command('AUTH','initializer','secret')
        self.assertFalse(stream.sent)

    def test_dns_deadline_bounds_caller_without_claiming_resolver_cancellation(self):
        import threading
        release=threading.Event()
        def blocked(*args,**kwargs): release.wait(1); return []
        with mock.patch.object(b.socket,'getaddrinfo',side_effect=blocked):
            started=time.monotonic()
            with self.assertRaises(b.Rejected): b.resolve_once(b.HOST,b.PORT,started+0.03)
            self.assertLess(time.monotonic()-started,0.3)
            release.set()

    def test_tls_configuration_requires_exact_san_and_trusted_tls13(self):
        # Inspect real SSLContext flags without creating persistent credentials.
        for name in ('ca.crt','certificate.crt','key.pem'):
            (self.credentials/name).write_bytes(b'placeholder')
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        with mock.patch.object(type(context),'load_verify_locations'), \
             mock.patch.object(type(context),'load_cert_chain'):
            actual=b.tls_context()
        self.assertTrue(actual.check_hostname)
        self.assertFalse(actual.hostname_checks_common_name)
        self.assertEqual(ssl.CERT_REQUIRED,actual.verify_mode)
        self.assertEqual(ssl.TLSVersion.TLSv1_3,actual.minimum_version)
        self.assertEqual(ssl.TLSVersion.TLSv1_3,actual.maximum_version)

    def test_actual_ephemeral_tls_hostname_and_trust(self):
        openssl=shutil.which('openssl')
        bundled=Path('C:/Program Files/Git/usr/bin/openssl.exe')
        if not openssl and bundled.is_file(): openssl=str(bundled)
        if not openssl: self.skipTest('OpenSSL unavailable for ephemeral certificate fixture')
        directory=Path(self.directory.name)
        def certificate(name,san):
            cert=directory/(name+'.crt'); key=directory/(name+'.key')
            subprocess.run([openssl,'req','-new','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256',
                '-nodes','-days','1','-subj','/CN='+name,'-addext','subjectAltName=DNS:'+san,
                '-keyout',str(key),'-out',str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
            return cert,key
        correct=certificate('valid','redis-quota')
        wrong=certificate('wrong-san','other-host')
        untrusted=certificate('other-ca','redis-quota')
        for candidate,trust,expected in [(correct,correct,True),(wrong,wrong,False),(untrusted,correct,False)]:
            (self.credentials/'ca.crt').write_bytes(trust[0].read_bytes())
            (self.credentials/'certificate.crt').write_bytes(trust[0].read_bytes())
            (self.credentials/'key.pem').write_bytes(trust[1].read_bytes())
            server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.minimum_version=ssl.TLSVersion.TLSv1_3
            server.maximum_version=ssl.TLSVersion.TLSv1_3
            server.load_cert_chain(str(candidate[0]),str(candidate[1]))
            # Exercise actual mutual TLS too; fixture client is signed/trusted
            # by the selected self-signed fixture authority.
            server.verify_mode=ssl.CERT_REQUIRED
            server.load_verify_locations(cafile=str(trust[0]))
            listener=socket.socket(); listener.bind(('127.0.0.1',0)); listener.listen(1); listener.settimeout(2)
            address=listener.getsockname(); failures=[]
            def serve():
                try:
                    raw,_=listener.accept()
                    with raw:
                        raw.settimeout(2)
                        with server.wrap_socket(raw,server_side=True): pass
                except (ssl.SSLError,OSError) as error: failures.append(type(error).__name__)
                finally: listener.close()
            worker=threading.Thread(target=serve,daemon=True); worker.start()
            with mock.patch.object(b,'resolve_once',return_value=(socket.AF_INET,socket.SOCK_STREAM,6,'',address)):
                if expected:
                    client=b.connect_once(time.monotonic()+2)
                    self.assertEqual('TLSv1.3',client.stream.version()); client.close()
                else:
                    with self.assertRaises(ssl.SSLCertVerificationError): b.connect_once(time.monotonic()+2)
            worker.join(3); self.assertFalse(worker.is_alive())

    def test_handshake_san_or_certificate_failure_closes_single_attempt(self):
        for failure in (ssl.SSLCertVerificationError('hostname mismatch'),ssl.SSLError('untrusted certificate'),socket.timeout()):
            stream=mock.Mock(); stream.do_handshake.side_effect=failure
            context=mock.Mock(); context.wrap_socket.return_value=stream
            raw=mock.Mock()
            with mock.patch.object(b,'tls_context',return_value=context), \
                 mock.patch.object(b,'resolve_once',return_value=(socket.AF_INET,socket.SOCK_STREAM,6,'',('127.0.0.1',6379))), \
                 mock.patch.object(b.socket,'socket',return_value=raw):
                with self.assertRaises((ssl.SSLError,socket.timeout)): b.connect_once(time.monotonic()+1)
            self.assertEqual(1,raw.connect.call_count)
            self.assertEqual(b.HOST,context.wrap_socket.call_args.kwargs['server_hostname'])
            stream.close.assert_called_once()


if __name__ == '__main__': unittest.main()
