"""Historical private SMTP protocol tests; no bank/provider acceptance claims."""
import importlib.util
import base64
from pathlib import Path
import smtplib
import ssl
import time
import unittest
from email.message import EmailMessage

HERE=Path(__file__).parent
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,HERE/path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
S=load('historical_sink','active-smtp-sink.py')
P=load('historical_provider_email','provider-email-witness.py')
T=load('existing_loopback_certificate_fixture','test_login_notice_witness.py')

class ProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not T.OPENSSL:raise AssertionError('OpenSSL required for actual isolated TLS check')
        T.ProtocolTests.setUpClass()
    @classmethod
    def tearDownClass(cls):T.ProtocolTests.tearDownClass()
    def message(self,provider=False,ambiguous=False):
        mail=EmailMessage();mail['From']='bank@fixture.test';mail['To']='a@fixture.test'
        mail['Subject']='Verify email' if provider else 'ArMoney successful sign-in'
        text='ArMoney 2026-11-29T01:02:03Z (UTC)'
        if provider or ambiguous:text+=' https://fixture.local:8443/sso/realms/armoney/login-actions/action-token?key=public-synthetic'
        mail.set_content(text);mail.add_alternative('<p>'+text+'</p>',subtype='html');return mail
    def sink(self):
        mailboxes={value:P.Mailbox(value) for value in ('a@fixture.test','b@fixture.test')}
        sink=S.ActiveSmtpSink(str(T.ProtocolTests.cert),str(T.ProtocolTests.key),'fixture-user','fixture-password',
            tuple(mailboxes),time.monotonic()+10,{key:box.accept for key,box in mailboxes.items()},bind='127.0.0.1',port=0)
        return sink,mailboxes
    def client(self,sink,authenticate=True):
        context=ssl.create_default_context(cafile=str(T.ProtocolTests.cert))
        smtp=smtplib.SMTP(timeout=3);smtp.connect('127.0.0.1',sink.port);smtp._host=S.HOST
        smtp.ehlo();smtp.starttls(context=context);smtp.ehlo()
        if authenticate:smtp.login('fixture-user','fixture-password')
        return smtp
    def test_plain_empty_and_same_identity_preserve_separate_login_counter(self):
        for identity in ('','fixture-user'):
            sink,boxes=self.sink()
            with sink,self.client(sink,False) as smtp:
                reply=base64.b64encode((identity+'\0fixture-user\0fixture-password').encode()).decode('ascii')
                self.assertEqual(smtp.docmd('AUTH','PLAIN '+reply)[0],235)
                smtp.send_message(self.message())
                self.assertEqual(sink.snapshot(),{'accepted':1,'failed':False})
                self.assertEqual(sink.provider_accepted,0)
                self.assertEqual(boxes['a@fixture.test'].messages('a@fixture.test'),[])
    def test_plain_delegation_wrong_authc_and_password_are_rejected(self):
        for identity,user,password in (('other','fixture-user','fixture-password'),('','other','fixture-password'),('fixture-user','fixture-user','wrong')):
            sink,_=self.sink()
            with sink:
                smtp=self.client(sink,False)
                reply=base64.b64encode((identity+'\0'+user+'\0'+password).encode()).decode('ascii')
                with self.assertRaises(smtplib.SMTPServerDisconnected):smtp.docmd('AUTH','PLAIN '+reply)
                smtp.close();self.assertEqual(sink.snapshot(),{'accepted':0,'failed':True})
                self.assertEqual(sink.provider_accepted,0)
    def test_actual_tls_same_recipient_separates_verification_and_login_ack(self):
        sink,boxes=self.sink()
        with sink,self.client(sink) as smtp:
            smtp.send_message(self.message(True));self.assertEqual(sink.snapshot(),{'accepted':0,'failed':False})
            smtp.send_message(self.message());self.assertEqual(sink.snapshot(),{'accepted':1,'failed':False})
            self.assertEqual(len(boxes['a@fixture.test'].messages('a@fixture.test')),1)
    def test_actual_refusal_is_observed_without_protocol_failure(self):
        sink,_=self.sink()
        with sink,self.client(sink) as smtp:
            before=sink.set_blocked(True)
            with self.assertRaises(smtplib.SMTPDataError):smtp.send_message(self.message())
            self.assertEqual(sink.refusal_count(),before+1)
            self.assertEqual(sink.snapshot(),{'accepted':0,'failed':False})
            # Contact-change negatives still require real stock verification
            # while Auth notice delivery is deliberately unavailable.
            smtp.send_message(self.message(True))
            self.assertEqual(sink.snapshot(),{'accepted':0,'failed':False})
            sink.set_blocked(False);smtp.send_message(self.message())
            self.assertEqual(sink.snapshot(),{'accepted':1,'failed':False})
    def test_ambiguous_and_unknown_mail_never_ack(self):
        sink,_=self.sink()
        with sink:
            for message in (self.message(ambiguous=True),EmailMessage()):
                with self.assertRaises(RuntimeError):sink.accept_message(message,'a@fixture.test')
            with self.assertRaises(RuntimeError):sink.accept_message(self.message(),'third@fixture.test')
            self.assertEqual(sink.snapshot(),{'accepted':0,'failed':False})

if __name__=='__main__':unittest.main()
