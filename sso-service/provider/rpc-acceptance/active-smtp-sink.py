"""Historical-only private STARTTLS sink. Raw signed mail remains in bounded RAM; no CLI.
Provider links and genuine login MIME have independent ACK counters.
"""
import base64
from email.parser import BytesParser
from email import policy
import re
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor

HOST='sandbox.smtp.mailtrap.io'


def require(value):
    if not value: raise RuntimeError('login_notice_witness_rejected') from None


class ActiveSmtpSink:
    def __init__(self,certificate,private_key,username,password,recipients,deadline,provider_mailboxes, *, bind='0.0.0.0',port=2525):
        require(type(recipients) is tuple and len(recipients)==2 and len(set(recipients))==2)
        require(all(type(value) is str and re.fullmatch(r'[a-z0-9._+\-]+@[a-z0-9.\-]+\.(test|invalid)',value) for value in recipients))
        require(type(provider_mailboxes) is dict and set(provider_mailboxes)==set(recipients))
        require(all(callable(value) for value in provider_mailboxes.values()))
        require(type(username) is str and type(password) is str and username and password and username!=password)
        require(time.monotonic()<deadline)
        import importlib.util
        from pathlib import Path
        spec=importlib.util.spec_from_file_location('historical_email_classifier',Path(__file__).with_name('provider-email-witness.py'))
        helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
        self.provider_link=helper.message_link
        self.recipients=recipients;self.provider_mailboxes=provider_mailboxes
        self.provider_accepted=0;self.blocked=False;self.refused=0
        recipient=recipients[0]
        self.context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);self.context.minimum_version=ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(certificate,private_key)
        self.username=username;self.password=password;self.recipient=recipient;self.deadline=deadline
        self.messages=[];self.failed=False;self.closed=False;self.active=None;self.lock=threading.Lock()
        self.server=socket.socket();self.server.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        self.server.bind((bind,port));self.server.listen(4);self.server.settimeout(.25)
        self.port=self.server.getsockname()[1]
        self.thread=threading.Thread(target=self._serve,daemon=True);self.thread.start()
    def __enter__(self):return self
    def __exit__(self,*ignored):self.close()
    def __repr__(self):return 'PrivateHistoricalSmtpSink[redacted]'
    def snapshot(self):
        with self.lock:return {'accepted':len(self.messages),'failed':self.failed}
    def _serve(self):
        while not self.closed and time.monotonic()<self.deadline:
            try:
                connection,_=self.server.accept();self.active=connection
                connection.settimeout(min(5,max(.1,self.deadline-time.monotonic())))
                self._conversation(connection)
            except socket.timeout:continue
            except Exception:
                if not self.closed:
                    with self.lock:self.failed=True
            finally:
                if self.active is not None:self.active.close();self.active=None
    def _conversation(self,connection):
        stream=connection.makefile('rwb',buffering=0);secure=False;authenticated=False;envelope=False;recipient=False
        def send(text):stream.write((text+'\r\n').encode('ascii'))
        def line(allow_eof=False):
            value=stream.readline(8193)
            if value==b'' and allow_eof:return None
            require(0<len(value)<=8192 and value.endswith(b'\r\n'));return value[:-2]
        send('220 private fixture ESMTP')
        try:
            for _ in range(40):
                require(time.monotonic()<self.deadline)
                command=line(authenticated and not envelope)
                if command is None:return
                verb=command.split(b' ',1)[0].upper()
                if verb in (b'EHLO',b'HELO'):
                    send('250-private fixture');send('250 AUTH LOGIN PLAIN' if secure else '250 STARTTLS')
                elif command.upper()==b'STARTTLS':
                    require(not secure);send('220 Ready for TLS');stream.close()
                    connection=self.context.wrap_socket(connection,server_side=True);self.active=connection
                    stream=connection.makefile('rwb',buffering=0);secure=True
                elif verb==b'AUTH':
                    require(secure and not authenticated)
                    fields=command.split(b' ')
                    if fields[1].upper()==b'LOGIN':
                        if len(fields)==2:send('334 VXNlcm5hbWU6');user=base64.b64decode(line(),validate=True)
                        else:user=base64.b64decode(fields[2],validate=True)
                        send('334 UGFzc3dvcmQ6');password=base64.b64decode(line(),validate=True)
                        require(user==self.username.encode() and password==self.password.encode())
                    elif fields[1].upper()==b'PLAIN':
                        if len(fields)==2:send('334');raw=base64.b64decode(line(),validate=True)
                        else:raw=base64.b64decode(fields[2],validate=True)
                        pieces=raw.split(b'\0');require(len(pieces)==3 and pieces[0] in (b'',self.username.encode()) and pieces[1]==self.username.encode() and pieces[2]==self.password.encode())
                    else:raise RuntimeError('login_notice_witness_rejected')
                    authenticated=True;send('235 Authentication successful')
                elif verb==b'MAIL':require(secure and authenticated and not envelope);envelope=True;send('250 Sender accepted')
                elif verb==b'RCPT':
                    require(envelope and not recipient)
                    address=command[8:].decode('ascii')
                    require(address in tuple('<'+value+'>' for value in self.recipients))
                    recipient=address[1:-1];send('250 Recipient accepted')
                elif verb==b'DATA':
                    require(recipient)
                    send('354 End with dot');chunks=[];size=0
                    while True:
                        raw=line()
                        if raw==b'.':break
                        raw=raw[1:] if raw.startswith(b'..') else raw;size+=len(raw)+2;require(size<=65536);chunks.append(raw)
                    message=BytesParser(policy=policy.default).parsebytes(b'\r\n'.join(chunks)+b'\r\n')
                    accepted=self.accept_message(message,recipient)
                    send('250 Message accepted' if accepted else '451 Controlled fixture refusal');envelope=False;recipient=False
                elif verb==b'RSET':envelope=False;recipient=False;send('250 Reset')
                elif verb==b'QUIT':send('221 Goodbye');return
                else:raise RuntimeError('login_notice_witness_rejected')
        finally:stream.close()
    def set_blocked(self,value):
        require(type(value) is bool)
        with self.lock:self.blocked=value;return self.refused
    def refusal_count(self):
        with self.lock:return self.refused
    def accept_message(self,message,recipient):
        require(recipient in self.recipients and message.get_all('To')==[recipient]
            and not message.get_all('Cc') and not message.get_all('Bcc'))
        provider=False
        try:
            self.provider_link(message,recipient);provider=True
        except RuntimeError:pass
        login=message.get_all('Subject')==['ArMoney successful sign-in'] and message.is_multipart()
        text=message.get_body(preferencelist=('plain',));html=message.get_body(preferencelist=('html',))
        if login:
            require(text is not None and html is not None)
            plain=text.get_content();markup=html.get_content()
            stamp=re.search(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[.]\d+)?Z',plain)
            require(stamp is not None and stamp.group(0) in markup and '(UTC)' in plain
                and 'ArMoney' in plain and 'ArMoney' in markup and self.password not in plain and self.password not in markup)
        require(provider != login)
        if provider:
            self.provider_mailboxes[recipient](message)
            with self.lock:require(self.provider_accepted<16);self.provider_accepted+=1
        else:
            with self.lock:
                if self.blocked:self.refused+=1;return False
                require(len(self.messages)<64);self.messages.append(True)
        return True

    def close(self):
        self.closed=True;self.server.close()
        active=self.active
        if active is not None:
            try:active.shutdown(socket.SHUT_RDWR)
            except OSError:pass
        self.thread.join(6);require(not self.thread.is_alive())
