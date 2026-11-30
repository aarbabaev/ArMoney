import importlib.util
from pathlib import Path
import time
import unittest
from email.message import EmailMessage

spec=importlib.util.spec_from_file_location('provider_email_witness',Path(__file__).with_name('provider-email-witness.py'))
W=importlib.util.module_from_spec(spec);spec.loader.exec_module(W)
LINK=W.ORIGIN+W.PREFIX+'action-token?key=synthetic-signed-test-token'

def message(recipient='owner@fixture.test',link=LINK):
    result=EmailMessage();result['To']=recipient;result.set_content('Verify '+link);return result

class Ports:
    def __init__(self):self.verified=False;self.sent=False;self.calls=[]
    def provider_email_verified(self):return self.verified
    def trigger_verify_email(self):self.sent=True
    def mailbox_messages(self,recipient):return [message()] if self.sent else []
    def browser_request(self,method,url,fields):
        self.calls.append((method,url,fields))
        if len(self.calls)==1:return 200,{},b'<form method="post" action="required-action?execution=VERIFY_EMAIL"><input type="hidden" name="confirm" value="true"></form>'
        if method=='POST':self.verified=True;return 200,{},b'Verified'
        return 400,{},b'Expired'

class ProviderEmailWitnessTest(unittest.TestCase):
    def test_actual_port_sequence_requires_initial_false_and_post_confirmation(self):
        ports=Ports()
        self.assertEqual(W.verify_provider_email(ports,'owner@fixture.test',time.monotonic()+2),{'state':'stock_provider_email_verified'})
        self.assertEqual([x[0] for x in ports.calls],['GET','POST','GET'])
    def test_foreign_origins_userinfo_ports_and_paths_rejected(self):
        for value in ('http://fixture.local:8443'+W.PREFIX+'action-token?key=x',
            'https://fixture.local:8443.evil.test'+W.PREFIX+'action-token?key=x',
            'https://user@fixture.local:8443'+W.PREFIX+'action-token?key=x',
            W.ORIGIN+'/sso/realms/other/login-actions/action-token?key=x',LINK+'#fragment'):
            with self.subTest(value=value),self.assertRaisesRegex(RuntimeError,'^provider_email_witness_rejected$'):W.action_url(value)
    def test_wrong_recipient_and_duplicate_links_rejected(self):
        with self.assertRaises(RuntimeError):W.message_link(message('other@fixture.test'),'owner@fixture.test')
        msg=message();msg.set_content(LINK+' '+LINK+'&other=x')
        with self.assertRaises(RuntimeError):W.message_link(msg,'owner@fixture.test')
    def test_initial_verified_cannot_pass(self):
        ports=Ports();ports.verified=True
        with self.assertRaises(RuntimeError):W.verify_provider_email(ports,'owner@fixture.test',time.monotonic()+2)
        self.assertFalse(ports.sent)
    def test_unconfirmed_provider_cannot_pass(self):
        ports=Ports();ports.browser_request=lambda *args:(200,{},b'No confirmation')
        with self.assertRaises(RuntimeError):W.verify_provider_email(ports,'owner@fixture.test',time.monotonic()+2)
    def test_foreign_redirect_not_followed(self):
        ports=Ports();ports.browser_request=lambda *args:(302,{'Location':'https://foreign.test/steal'},b'')
        with self.assertRaises(RuntimeError):W.verify_provider_email(ports,'owner@fixture.test',time.monotonic()+2)
    def test_stock_info_action_uri_confirmation_link(self):
        ports=Ports()
        def browser(method,url,fields):
            ports.calls.append((method,url,fields))
            if len(ports.calls)==1:return 200,{},b'<a href="action-token?key=synthetic-confirmation">Proceed</a>'
            ports.verified=True;return 200,{},b'Verified'
        ports.browser_request=browser
        self.assertEqual(W.verify_provider_email(ports,'owner@fixture.test',time.monotonic()+2),{'state':'stock_provider_email_verified'})
        self.assertEqual(len(ports.calls),3)
    def test_mailbox_is_single_recipient_single_message(self):
        box=W.Mailbox('owner@fixture.test');box.accept(message())
        self.assertEqual(len(box.messages('owner@fixture.test')),1)
        with self.assertRaises(RuntimeError):box.accept(message())
        with self.assertRaises(RuntimeError):box.messages('other@fixture.test')
        self.assertNotIn('owner@fixture.test',repr(box))
    def test_stock_second_verification_mail_is_followed_without_resend(self):
        ports=Ports();messages=[]
        second=LINK+'&verification=second'
        ports.mailbox_messages=lambda recipient:list(messages)
        ports.trigger_verify_email=lambda:messages.append(message())
        def browser(method,url,fields):
            ports.calls.append((method,url,fields))
            if len(ports.calls)==1:
                messages.append(message(link=second))
                return 200,{},b'<a href="required-action?execution=VERIFY_EMAIL">Resend</a>'
            if url==second:ports.verified=True
            return 200,{},b'Verified'
        ports.browser_request=browser
        self.assertEqual(W.verify_provider_email(ports,'owner@fixture.test',time.monotonic()+2),{'state':'stock_provider_email_verified'})
        self.assertEqual(ports.calls[1][1],second)
        self.assertEqual(len(ports.calls),4)
    def test_mailbox_four_message_bound(self):
        box=W.Mailbox('owner@fixture.test')
        for number in range(4):box.accept(message(link=LINK+'&sequence='+str(number)))
        with self.assertRaises(RuntimeError):box.accept(message(link=LINK+'&sequence=4'))
    def test_expired_deadline_never_sends_mail(self):
        ports=Ports()
        with self.assertRaises(RuntimeError):W.verify_provider_email(ports,'owner@fixture.test',time.monotonic()-1)
        self.assertFalse(ports.sent)
    def test_replay_cannot_reenter_confirmation(self):
        ports=Ports()
        def browser(method,url,fields):
            ports.verified=True
            return 200,{},b'<form method="post" action="required-action?execution=VERIFY_EMAIL"></form>'
        ports.browser_request=browser
        with self.assertRaises(RuntimeError):W.verify_provider_email(ports,'owner@fixture.test',time.monotonic()+2)

if __name__=='__main__':unittest.main()
