"""Genuine login notice witness and private STARTTLS SMTP sink. No CLI/service startup on import.
The root-admitted tools container owns sandbox.smtp.mailtrap.io on its private network.
Certificates must contain that exact SAN and chain to the Auth JVM fixture truststore.
Production Main's MailtrapSmtp/worker/configuration remain unchanged.
Optional provider_only mode has one fixed recipient and a validating private
mailbox callback. Its ACKs never enter login notice counts or prove issue #37.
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
SMTP_PHASES=('ACCEPT','GREETING','COMMAND','STARTTLS','AUTH','AUTH_LOGIN','AUTH_PLAIN','MAIL','RCPT','DATA',
    'MIME_PARSE','PROVIDER_MESSAGE','MIME_HEADERS','MIME_PARTS','MIME_CONTENT','DATA_ACK','QUIT','CLOSE')
SMTP_REASONS=('NONE','ASSERTION_REJECTED','UNKNOWN_COMMAND','EARLY_EOF','INVALID_LINE','TLS_ERROR','IO_ERROR',
    'MIME_ERROR','MALFORMED_AUTH','UNEXPECTED_EXCEPTION')
SMTP_VERBS=('OTHER','EHLO','HELO','STARTTLS','AUTH','MAIL','RCPT','DATA','RSET','QUIT','NOOP')
NOTICE_HTTP_STATUSES=(0,200,201,202,204,302,303,400,401,403,404,409,415,422,429,500,502,503,504)

class SinkRejected(RuntimeError):
    def __init__(self,reason):
        if reason not in SMTP_REASONS:raise ValueError('smtp_reason_rejected') from None
        self.reason=reason;super().__init__('SMTP fixture rejected')


NOTICE_ASSERTIONS={1:'NOTICE_SMTP_PROTOCOL',2:'NOTICE_EVIDENCE_SCHEMA',3:'NOTICE_EVIDENCE_COUNTS',4:'NOTICE_EVIDENCE_BINDING',
    5:'NOTICE_DEADLINE',6:'NOTICE_SINK_HEALTHY',7:'NOTICE_FIRST_EXCHANGE',8:'NOTICE_SESSION_SCHEMA',9:'NOTICE_FIRST_DELTA',
    10:'NOTICE_SESSION_VALIDATION',11:'NOTICE_STABLE_COUNTS',12:'NOTICE_REPLAY_EXCLUSION',13:'NOTICE_FAILED_PASSWORD',
    14:'NOTICE_CODE_REUSE',15:'NOTICE_REFRESH_PRESENT',16:'NOTICE_REFRESH_EXCLUSION',17:'NOTICE_LEGACY_LOGIN',
    18:'NOTICE_LEGACY_REGISTER',19:'NOTICE_CONCURRENT_EXCHANGE',20:'NOTICE_CONCURRENT_DELTA',21:'NOTICE_FINAL_SESSION'}

class NoticeRejected(RuntimeError):
    def __init__(self,code,smtp=None,http_status=0):
        if type(code) is not int or code not in NOTICE_ASSERTIONS:raise ValueError('notice_assertion_code_rejected') from None
        self.code=code
        self.smtp=smtp
        self.http_status=http_status if type(http_status) is int and http_status in NOTICE_HTTP_STATUSES else 0
        super().__init__('Login notice assertion rejected')

def require(value,code=1,http_status=0):
    if not value:raise NoticeRejected(code,http_status=http_status) from None

def require_http(actual,expected,code):
    require(actual==expected,code,http_status=actual)


class SmtpSink:
    def __init__(self, certificate, private_key, username, password, recipient, deadline, *, bind='0.0.0.0', port=2525,
                 provider_recipient=None, provider_mailbox=None, provider_only=False):
        require(type(username) is str and type(password) is str and username and password and username!=password)
        require(type(recipient) is str and re.fullmatch(r'[a-z0-9._+\-]+@[a-z0-9.\-]+\.(test|invalid)',recipient))
        require(time.monotonic()<deadline)
        require(type(provider_only) is bool)
        require((not provider_only and provider_recipient is None and provider_mailbox is None) or
            (type(provider_recipient) is str and (provider_recipient==recipient if provider_only else provider_recipient!=recipient)
             and re.fullmatch(r'[a-z0-9._+\-]+@[a-z0-9.\-]+\.(test|invalid)',provider_recipient)
             and callable(provider_mailbox)))
        self.provider_recipient=provider_recipient;self.provider_mailbox=provider_mailbox;self.provider_accepted=0
        self.context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);self.context.minimum_version=ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(certificate,private_key)
        self.username=username;self.password=password;self.recipient=recipient;self.deadline=deadline
        self.messages=[];self.failed=False;self.closed=False;self.active=None;self.lock=threading.Lock()
        self.smtp_phase='ACCEPT';self.smtp_verbs=[];self.smtp_failure=None
        self.server=socket.socket();self.server.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        self.server.bind((bind,port));self.server.listen(4);self.server.settimeout(.25)
        self.port=self.server.getsockname()[1]
        self.thread=threading.Thread(target=self._serve,daemon=True);self.thread.start()
    def __enter__(self):return self
    def __exit__(self,*ignored):self.close()
    def __repr__(self):return 'PrivateLoginNoticeSmtpSink[redacted]'
    def snapshot(self):
        with self.lock:return {'accepted':len(self.messages),'failed':self.failed}
    def diagnostic(self):
        with self.lock:
            value=self.smtp_failure or {'phase':'ACCEPT','reason':'NONE','verbs':[]}
            return dict(value,verbs=list(value['verbs']))
    def phase(self,value):
        if value not in SMTP_PHASES:raise ValueError('smtp_phase_rejected') from None
        self.smtp_phase=value
    def _serve(self):
        while not self.closed and time.monotonic()<self.deadline:
            try:
                connection,_=self.server.accept();self.active=connection
                self.phase('ACCEPT');self.smtp_verbs=[]
                connection.settimeout(min(5,max(.1,self.deadline-time.monotonic())))
                self._conversation(connection)
            except socket.timeout:continue
            except Exception as error:
                if not self.closed:
                    reason='UNEXPECTED_EXCEPTION'
                    if type(error) is SinkRejected:reason=error.reason
                    elif type(error) is NoticeRejected:reason='ASSERTION_REJECTED'
                    elif isinstance(error,ssl.SSLError):reason='TLS_ERROR'
                    elif isinstance(error,OSError):reason='IO_ERROR'
                    elif isinstance(error,(ValueError,UnicodeError)):reason='MALFORMED_AUTH' if self.smtp_phase.startswith('AUTH') else 'MIME_ERROR'
                    with self.lock:
                        self.failed=True
                        if self.smtp_failure is None:self.smtp_failure={'phase':self.smtp_phase,'reason':reason,'verbs':list(self.smtp_verbs)}
            finally:
                if self.active is not None:self.active.close();self.active=None
    def _conversation(self,connection):
        stream=connection.makefile('rwb',buffering=0);secure=False;authenticated=False;envelope=False;recipient=False;completed_transaction=False
        def send(text):stream.write((text+'\r\n').encode('ascii'))
        def line(allow_eof=False):
            value=stream.readline(8193)
            if value==b'' and allow_eof:return None
            if not value:raise SinkRejected('EARLY_EOF') from None
            if len(value)>8192 or not value.endswith(b'\r\n'):raise SinkRejected('INVALID_LINE') from None
            return value[:-2]
        self.phase('GREETING')
        send('220 private fixture ESMTP')
        try:
            for _ in range(40):
                require(time.monotonic()<self.deadline)
                self.phase('COMMAND')
                command=line(secure and authenticated and completed_transaction and not envelope)
                if command is None:return
                verb=command.split(b' ',1)[0].upper()
                label=next((value for value in SMTP_VERBS if value.encode('ascii')==verb),'OTHER')
                self.smtp_verbs=(self.smtp_verbs+[label])[-16:]
                if verb in (b'EHLO',b'HELO'):
                    send('250-private fixture');send('250 AUTH LOGIN PLAIN' if secure else '250 STARTTLS')
                elif command.upper()==b'STARTTLS':
                    self.phase('STARTTLS')
                    require(not secure);send('220 Ready for TLS');stream.close()
                    connection=self.context.wrap_socket(connection,server_side=True);self.active=connection
                    stream=connection.makefile('rwb',buffering=0);secure=True
                elif verb==b'AUTH':
                    self.phase('AUTH')
                    require(secure and not authenticated)
                    fields=command.split(b' ')
                    if fields[1].upper()==b'LOGIN':
                        self.phase('AUTH_LOGIN')
                        if len(fields)==2:send('334 VXNlcm5hbWU6');user=base64.b64decode(line(),validate=True)
                        else:user=base64.b64decode(fields[2],validate=True)
                        send('334 UGFzc3dvcmQ6');password=base64.b64decode(line(),validate=True)
                        require(user==self.username.encode() and password==self.password.encode())
                    elif fields[1].upper()==b'PLAIN':
                        self.phase('AUTH_PLAIN')
                        if len(fields)==2:send('334');raw=base64.b64decode(line(),validate=True)
                        else:raw=base64.b64decode(fields[2],validate=True)
                        pieces=raw.split(b'\0');require(len(pieces)==3 and pieces[0] in (b'',self.username.encode()) and pieces[1]==self.username.encode() and pieces[2]==self.password.encode())
                    else:raise SinkRejected('MALFORMED_AUTH') from None
                    authenticated=True;send('235 Authentication successful')
                elif verb==b'MAIL':self.phase('MAIL');require(secure and authenticated and not envelope);completed_transaction=False;envelope=True;send('250 Sender accepted')
                elif verb==b'RCPT':
                    self.phase('RCPT')
                    require(envelope and not recipient)
                    address=command[8:].decode('ascii')
                    require(address=='<'+self.recipient+'>' or
                        (self.provider_recipient is not None and address=='<'+self.provider_recipient+'>'))
                    recipient=address[1:-1];send('250 Recipient accepted')
                elif verb==b'DATA':
                    self.phase('DATA')
                    require(recipient);send('354 End with dot');chunks=[];size=0
                    while True:
                        raw=line()
                        if raw==b'.':break
                        raw=raw[1:] if raw.startswith(b'..') else raw;size+=len(raw)+2;require(size<=65536);chunks.append(raw)
                    self.phase('MIME_PARSE');message=BytesParser(policy=policy.default).parsebytes(b'\r\n'.join(chunks)+b'\r\n')
                    if recipient==self.provider_recipient:
                        self.phase('PROVIDER_MESSAGE')
                        require(message.get_all('To')==[self.provider_recipient] and not message.get_all('Cc') and not message.get_all('Bcc'))
                        require(self.provider_accepted<4)
                        # The trusted callback validates exact fixture issuer/action URL before ACK.
                        self.provider_mailbox(message);self.provider_accepted+=1
                        self.phase('DATA_ACK');send('250 Message accepted');envelope=False;recipient=False;completed_transaction=True;continue
                    self.phase('MIME_HEADERS')
                    require(message['To']==self.recipient and message.is_multipart())
                    require(message['Subject']=='ArMoney successful sign-in')
                    self.phase('MIME_PARTS')
                    text=message.get_body(preferencelist=('plain',));html=message.get_body(preferencelist=('html',))
                    require(text is not None and html is not None)
                    self.phase('MIME_CONTENT')
                    plain=text.get_content();markup=html.get_content()
                    require('ArMoney' in plain and 'ArMoney' in markup and '(UTC)' in plain)
                    stamp=re.search(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[.]\d+)?Z',plain)
                    require(stamp is not None and stamp.group(0) in markup and self.password not in plain and self.password not in markup)
                    with self.lock:require(len(self.messages)<64);self.messages.append(True)
                    self.phase('DATA_ACK');send('250 Message accepted');envelope=False;recipient=False;completed_transaction=True
                elif verb==b'RSET':envelope=False;recipient=False;send('250 Reset')
                elif verb==b'QUIT':self.phase('QUIT');send('221 Goodbye');return
                else:raise SinkRejected('UNKNOWN_COMMAND') from None
        finally:stream.close()
    def close(self):
        self.closed=True;self.server.close()
        active=self.active
        if active is not None:
            try:active.shutdown(socket.SHUT_RDWR)
            except OSError:pass
        self.thread.join(6);require(not self.thread.is_alive())


def evidence(value):
    require(type(value) is dict and set(value)=={'intent_count','sent_count','pending_count','trusted_event_count'},2)
    require(all(type(count) is int and 0<=count<=64 for count in value.values()),3)
    require(value['sent_count']<=value['intent_count'] and value['pending_count']<=value['intent_count'] and value['trusted_event_count']==value['intent_count'],4)
    return dict(value)


class ObservedWire:
    """Transparent notice-only observer; never retains request arguments or response data."""
    def __init__(self,wire,observe):self._wire=wire;self._observe=observe
    def __getattr__(self,name):return getattr(self._wire,name)
    def request(self,*args,**kwargs):
        result=self._wire.request(*args,**kwargs)
        status=result[0]
        self._observe(status if type(status) is int and status in NOTICE_HTTP_STATUSES else 0)
        return result


def concurrent_result(core,responses):
    """One completed admission; an in-flight loser has no token authority."""
    statuses=[response[0] for response in responses]
    require(len(statuses)==2 and sorted(statuses) in ([200,401],[200,503]),19,
            http_status=next((status for status in statuses if status not in (200,401)),statuses[0] if statuses else 0))
    loser=next(response for response in responses if response[0]!=200)
    document=core.parse_json(loser[2])
    def no_token(value):
        if type(value) is dict:return all(key not in {'access_token','refresh_token','id_token','token'} and no_token(item) for key,item in value.items())
        if type(value) is list:return all(no_token(item) for item in value)
        return True
    require(type(document) is dict and no_token(document),19,http_status=loser[0])
    winner=core.parse_json(next(response for response in responses if response[0]==200)[2])
    require(type(winner) is dict and type(winner.get('access_token')) is str and re.fullmatch(r'[A-Za-z0-9_-]{43}',winner['access_token']),8)
    return winner


def execute(core, wire, ports, sink, deadline, diagnostic=None):
    """Only real public/Keycloak calls and fixed read-only evidence ports at runtime.
    ports.snapshot(deadline) returns counts from fixed-owner Auth outbox/proof rows.
    No timestamp/provider authority is supplied by this witness or synthesized in SQL.
    """
    def stage(value):
        if diagnostic is not None:diagnostic(value,None)
    if diagnostic is not None:wire=ObservedWire(wire,lambda status:diagnostic(None,status))
    def bounded():require(time.monotonic()<deadline,5)
    def snapshot():bounded();return evidence(ports.snapshot(deadline))
    def stable(before):require(snapshot()==before,11)
    def exchange(token):return wire.request(wire.data['gateway_origin']+'/v1/auth/sso',document={'access_token':token})
    def settle():
        while True:
            state=snapshot()
            if sink.snapshot()['failed']:raise NoticeRejected(6,sink.diagnostic()) from None
            if state['pending_count']==0:return state
            bounded();time.sleep(.1)
    before=settle();accepted=sink.snapshot()['accepted']
    stage(19);form,nonce=core.fresh_code(wire)
    stage(20);tokens=core.token_response(wire,form,nonce)
    stage(21);core.proof(core.introspect(wire,tokens['access_token']),True)
    status,_,raw=exchange(tokens['access_token']);require_http(status,200,7)
    session=core.parse_json(raw);require(type(session.get('access_token')) is str and re.fullmatch(r'[A-Za-z0-9_-]{43}',session['access_token']),8)
    after=settle();require(after['intent_count']==before['intent_count']+1 and after['sent_count']==before['sent_count']+1 and sink.snapshot()['accepted']==accepted+1,9)
    require_http(wire.request(wire.data['gateway_origin']+'/v1/auth/me',headers={'Authorization':'Bearer '+session['access_token']})[0],200,10);stable(after)
    require_http(exchange(tokens['access_token'])[0],401,12);stable(after)
    wire.cookies.clear();stage(22);failed_page,_,_,_=core.authorize(wire)
    stage(23);failed=core.submit(wire,failed_page,'kc-form-login',{'username':wire.data['username'],'password':'synthetic-wrong-password-never-accepted'})
    require(failed[0]==200 and 'Location' not in failed[1],13,http_status=failed[0]);stable(after)
    require(type(tokens.get('refresh_token')) is str,15)
    stage(24);refreshed=core.token_response(wire,{'grant_type':'refresh_token','client_id':core.CLIENT,'refresh_token':tokens['refresh_token']})
    stage(25);core.proof(core.introspect(wire,refreshed['access_token']),False)
    require_http(exchange(refreshed['access_token'])[0],401,16);stable(after)
    # Keycloak 26.7.4 detaches the client session on consumed-code reuse. Test it after refresh.
    require_http(wire.request(wire.data['origin']+'/sso/realms/armoney/protocol/openid-connect/token',form=form)[0],400,14);stable(after)
    for path,body in (('/v1/auth/login',{'email':wire.data['email'],'password':wire.data['password']}),
                      ('/v1/auth/register',{'email':wire.data['email'],'password':wire.data['password'],'phone_number':wire.data['username']})):
        require_http(wire.request(wire.data['gateway_origin']+path,document=body)[0],401,17 if path.endswith('/login') else 18);stable(after)
    stage(26);form,nonce=core.fresh_code(wire)
    stage(27);tokens=core.token_response(wire,form,nonce)
    stage(28);core.proof(core.introspect(wire,tokens['access_token']),True)
    sessions_before=core.session_count(wire)
    # Independent HTTP clients avoid sharing the browser cookie jar across threads.
    def concurrent_exchange(_):
        own=core.Wire(wire.data);own.deadline=deadline
        return own.request(wire.data['gateway_origin']+'/v1/auth/sso',document={'access_token':tokens['access_token']})
    with ThreadPoolExecutor(max_workers=2) as executor:
        futures=[executor.submit(concurrent_exchange,i) for i in range(2)]
        responses=[future.result(timeout=max(.1,deadline-time.monotonic())) for future in futures]
    concurrent_session=concurrent_result(core,responses)
    require(core.session_count(wire)==sessions_before+1,20)
    final=settle();require(final['intent_count']==after['intent_count']+1 and final['sent_count']==after['sent_count']+1 and sink.snapshot()['accepted']==accepted+2,20)
    require_http(exchange(tokens['access_token'])[0],401,12);stable(final)
    require(core.session_count(wire)==sessions_before+1 and sink.snapshot()['accepted']==accepted+2,20)
    require_http(wire.request(wire.data['gateway_origin']+'/v1/auth/me',headers={'Authorization':'Bearer '+concurrent_session['access_token']})[0],200,21)
    return ['genuine_login_notice_starttls','login_notice_refresh_replay_exclusion','login_notice_concurrent_event_dedup','managed_cutover_legacy_admission_denied']
