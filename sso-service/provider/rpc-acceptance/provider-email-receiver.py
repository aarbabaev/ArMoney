"""Disposable, single-recipient SMTP mailbox. Messages stay in private RAM.

Only authenticated STARTTLS SMTP can populate it; authenticated HTTPS GET can
read the one validated stock-provider message. No provider/bank state is written.
"""
import hmac
from http.server import HTTPServer, BaseHTTPRequestHandler
import importlib.util
import json
import os
from pathlib import Path
import re
import ssl
import stat
import time

HERE=Path(__file__).resolve().parent
def need(value):
    if not value:raise ValueError('provider_email_receiver_rejected') from None
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,HERE/file)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
Provider=load('receiver_provider','provider-email-witness.py')
Notice=load('receiver_notice','login-notice-witness.py')

def configuration(path):
    path=Path(path);info=path.lstat()
    need(not path.is_symlink() and stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode)==0o600 and info.st_uid==os.getuid() and info.st_nlink==1 and info.st_size<=4096)
    value=json.loads(path.read_bytes())
    need(type(value) is dict and set(value)=={'recipient','username','password','mailbox_key'})
    need(type(value['recipient']) is str and re.fullmatch(r'[a-z0-9._+\-]+@[a-z0-9.\-]+\.(test|invalid)',value['recipient']))
    for key in ('username','password','mailbox_key'):
        need(type(value[key]) is str and re.fullmatch('[a-f0-9]{64}',value[key]))
    need(len({value[key] for key in ('username','password','mailbox_key')})==3)
    return value

def handler(mailbox,key,deadline):
    class ReadOnlyMailbox(BaseHTTPRequestHandler):
        protocol_version='HTTP/1.0'
        def log_message(self,*args):pass
        def setup(self):
            self.request.settimeout(3);super().setup()
        def do_GET(self):
            accepted=(time.monotonic()<deadline and self.path=='/provider-email'
                and self.headers.get_all('X-ArMoney-Provider-Mailbox-Key')==[key]
                and not self.headers.get('Transfer-Encoding') and not self.headers.get('Content-Length'))
            if not accepted:
                self.send_response(403);self.end_headers();return
            cursors=self.headers.get_all('X-ArMoney-Provider-Mailbox-Cursor')
            if cursors is None or len(cursors)!=1 or cursors[0] not in ('0','1','2','3','4'):
                self.send_response(403);self.end_headers();return
            messages=mailbox.messages(mailbox.recipient);need(len(messages)<=4)
            cursor=int(cursors[0])
            if cursor>len(messages):
                self.send_response(403);self.end_headers();return
            raw=messages[cursor].as_bytes() if cursor<len(messages) else b''
            need(len(raw)<=65536)
            self.send_response(200 if raw else 204)
            self.send_header('Content-Type','message/rfc822');self.send_header('Content-Length',str(len(raw)))
            self.end_headers();self.wfile.write(raw)
    # Authenticate in constant time before permitting an exact single header.
    original=ReadOnlyMailbox.do_GET
    def authenticated(self):
        values=self.headers.get_all('X-ArMoney-Provider-Mailbox-Key')
        if values is None or len(values)!=1 or not re.fullmatch('[a-f0-9]{64}',values[0]) or not hmac.compare_digest(values[0],key):
            self.send_response(403);self.end_headers();return
        original(self)
    ReadOnlyMailbox.do_GET=authenticated
    return ReadOnlyMailbox

def serve():
    deadline=time.monotonic()+900
    value=configuration('/run/provider-email/config.json')
    certificate='/run/provider-email/server.crt';private_key='/run/provider-email/server.key'
    mailbox=Provider.Mailbox(value['recipient'])
    sink=Notice.SmtpSink(certificate,private_key,value['username'],value['password'],value['recipient'],deadline,
        provider_recipient=value['recipient'],provider_mailbox=mailbox.accept,provider_only=True)
    server=None
    try:
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.minimum_version=ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certificate,private_key)
        class PrivateServer(HTTPServer):
            def handle_error(self,*args):pass
            def get_request(self):
                connection,address=super().get_request();connection.settimeout(3)
                try:return context.wrap_socket(connection,server_side=True),address
                except Exception:connection.close();raise
        server=PrivateServer(('0.0.0.0',9094),handler(mailbox,value['mailbox_key'],deadline));server.timeout=.25
        while time.monotonic()<deadline:
            need(not sink.failed);server.handle_request()
    finally:
        if server is not None:server.server_close()
        sink.close()

if __name__=='__main__':
    try:serve()
    except Exception:raise SystemExit(1) from None
