"""Pure private-mailbox admission tests; no service or network startup."""
from email.message import EmailMessage
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock

HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location('provider_receiver',HERE/'provider-email-receiver.py')
R=importlib.util.module_from_spec(spec);spec.loader.exec_module(R)

class MailboxAdmissionTests(unittest.TestCase):
    def request(self,headers,cursor='0',messages=()):
        mailbox=Mock();mailbox.recipient='target@fixture.test';mailbox.messages.return_value=list(messages)
        handler=R.handler(mailbox,'a'*64,time.monotonic()+10).__new__(R.handler(mailbox,'a'*64,time.monotonic()+10))
        handler.path='/provider-email';handler.headers=EmailMessage()
        for key,value in headers:handler.headers[key]=value
        if cursor is not None:handler.headers['X-ArMoney-Provider-Mailbox-Cursor']=cursor
        handler.send_response=Mock();handler.send_header=Mock();handler.end_headers=Mock();handler.wfile=io.BytesIO()
        handler.do_GET();return handler,mailbox
    def test_authentication_precedes_any_mailbox_read(self):
        for headers in ([],[('X-ArMoney-Provider-Mailbox-Key','wrong')],
                        [('X-ArMoney-Provider-Mailbox-Key','a'*64)]*2):
            handler,mailbox=self.request(headers)
            handler.send_response.assert_called_once_with(403);mailbox.messages.assert_not_called()
    def test_closed_cursor_and_empty_response(self):
        for cursor in (None,'-1','5','00','../1'):
            handler,mailbox=self.request([('X-ArMoney-Provider-Mailbox-Key','a'*64)],cursor)
            handler.send_response.assert_called_once_with(403);mailbox.messages.assert_not_called()
        handler,_=self.request([('X-ArMoney-Provider-Mailbox-Key','a'*64)])
        handler.send_response.assert_called_once_with(204);self.assertEqual(handler.wfile.getvalue(),b'')
    def test_returns_only_selected_real_message_bytes(self):
        first=EmailMessage();first.set_content('public synthetic first')
        second=EmailMessage();second.set_content('public synthetic second')
        handler,_=self.request([('X-ArMoney-Provider-Mailbox-Key','a'*64)],'1',(first,second))
        handler.send_response.assert_called_once_with(200);self.assertEqual(handler.wfile.getvalue(),second.as_bytes())
        rejected,_=self.request([('X-ArMoney-Provider-Mailbox-Key','a'*64)],'3',(first,second))
        rejected.send_response.assert_called_once_with(403)
    @unittest.skipUnless(os.name=='posix','POSIX private-file custody')
    def test_config_exact_schema_and_private_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'config.json';value={'recipient':'target@fixture.test','username':'a'*64,'password':'b'*64,'mailbox_key':'c'*64}
            path.write_text(json.dumps(value));path.chmod(0o600)
            self.assertEqual(R.configuration(path),value)
            path.chmod(0o644)
            with self.assertRaises(ValueError):R.configuration(path)
            path.chmod(0o600);path.write_text(json.dumps(dict(value,endpoint='untrusted')))
            with self.assertRaises(ValueError):R.configuration(path)

if __name__=='__main__':unittest.main()
