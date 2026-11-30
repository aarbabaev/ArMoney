"""Real notice-only ports; all contacts, tokens and action links stay in RAM.

Container mutations belong to the admitted parent through a fixed signal ABI.
No bank facts or verified-email claims are seeded by this module.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import secrets
import sys
import time
import urllib.parse

HERE=Path(__file__).parent
def load(name,filename):
    path=HERE/filename
    if not path.is_file() and filename=='provision.py':path=HERE.parents[2]/'scripts/provision-production-provider-fixture.py'
    if not path.is_file() and filename=='test_production_provider_acceptance.py':path=HERE.parent/'acceptance-fixture'/filename
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
C=load('historical_actual_core','test_production_provider_acceptance.py')
ORIGIN='https://fixture.local:8443'
SELECTED='com.armoney.android:/oauth/callback'
UNSELECTED=ORIGIN+'/oauth/callback'
HISTORICAL_STAGES={50: 'HISTORICAL_ADMISSION', 51: 'HISTORICAL_CONFIGURATION', 52: 'HISTORICAL_PROFILE_SETUP', 53: 'HISTORICAL_PROVIDER_USER', 54: 'HISTORICAL_SMTP_SETUP', 55: 'HISTORICAL_CONTROLLER_BIND', 56: 'HISTORICAL_CONTROLLER_OBSERVE', 57: 'HISTORICAL_CONTROLLER_OUTCOMES', 58: 'HISTORICAL_WITNESS', 59: 'HISTORICAL_AUTHORIZATION', 60: 'HISTORICAL_COOKIE_AUTHORIZATION', 61: 'HISTORICAL_UNSELECTED_AUTHORIZATION', 62: 'HISTORICAL_AUTH_RESTART', 63: 'HISTORICAL_CONTACT_CHANGE', 64: 'HISTORICAL_CONTACT_UNVERIFY', 65: 'HISTORICAL_POLICY_DISABLE', 66: 'HISTORICAL_POLICY_RESTORE', 67: 'HISTORICAL_SMTP_BLOCK', 68: 'HISTORICAL_SMTP_RESTORE', 69: 'HISTORICAL_SMTP_REFUSAL', 70: 'HISTORICAL_COMPLETE_ACK'}
HISTORICAL_STAGES.update({81: 'HISTORICAL_PUBLIC_SSO', 82: 'HISTORICAL_PUBLIC_ME', 83: 'HISTORICAL_PUBLIC_LOGOUT', 84: 'HISTORICAL_TOKEN', 85: 'HISTORICAL_INTROSPECTION'})
HISTORICAL_STAGES.update({86:"HISTORICAL_CONTACT_CHANGE",87:"HISTORICAL_CONTACT_UNVERIFY"})
HISTORICAL_HTTP_STATUSES={0,200,201,202,204,302,303,400,401,403,404,409,415,422,429,500,502,503,504}
HISTORICAL_CORE_LABELS={'http_status':42,'token_schema':43,'inactive_token':44,'unexpected_proof':45,'missing_proof':46,
    'proof_event':47,'proof_value':48,'jwt':49,'id_nonce':50,'id_binding':51,'id_proof':52,'missing_form':9,
    'form_override':53,'redirect_origin':54,'redirect_bound':55,'callback_target':56,'callback_fields':57,
    'callback_state':58,'callback_code':59,'callback_issuer':60,'body_bound':61,'json':62,'duplicate_field':63}
HISTORICAL_WITNESS_SOURCE_SHA256='600587a5e3391002e06e19c9201f9b2d7b98071f6b5455d5df81feb389359cd7'
HISTORICAL_WITNESS_CHECKS={('evidence', 36): 200, ('evidence', 37): 201, ('evidence', 38): 202, ('token_failure', 51): 203, ('token_failure', 53): 204, ('token_failure', 55): 205, ('completed_receipt', 59): 206, ('completed_receipt', 61): 207, ('await_refusal_then_logout', 70): 208, ('await_refusal_then_logout', 71): 209, ('execute', 112): 210, ('execute', 113): 211, ('execute', 114): 212, ('execute', 115): 213, ('execute', 117): 214, ('execute', 119): 215, ('bounded', 124): 216, ('smtp', 131): 217, ('smtp', 132): 218, ('stable', 144): 219, ('inspect', 152): 220, ('inspect', 153): 221, ('inspect', 155): 222, ('inspect', 158): 223, ('exchange', 164): 224, ('exchange', 166): 225, ('control', 170): 226, ('control', 173): 227, ('sent', 178): 228, ('execute', 184): 229, ('execute', 185): 230, ('execute', 190): 231, ('execute', 194): 232, ('execute', 195): 233, ('execute', 208): 234, ('execute', 210): 235, ('execute', 211): 236, ('execute', 220): 237, ('execute', 229): 238, ('execute', 233): 239, ('execute', 244): 240, ('execute', 252): 241, ('execute', 273): 242, ('execute', 276): 243, ('execute', 281): 244, ('execute', 293): 245, ('execute', 314): 246, ('execute', 316): 247, ('execute', 331): 248}
HISTORICAL_CONTACT_COUNTS=('candidate_count','intent_count','pending_count','sent_count','excluded_count','session_count')
historical_count_context={'last':None,'baseline':None,'accepted':None,'baseline_accepted':None,'mutation':None}


def cache_historical_counts(value):
    valid=type(value) is dict and set(value)==set(HISTORICAL_CONTACT_COUNTS)
    valid=valid and all(type(value[key]) is int and 0<=value[key]<=4096 for key in HISTORICAL_CONTACT_COUNTS)
    valid=valid and value['pending_count']+value['sent_count']+value['excluded_count']<=value['intent_count']
    historical_count_context['last']=tuple(value[key] for key in HISTORICAL_CONTACT_COUNTS) if valid else None


def historical_contact_failure():
    before=historical_count_context['baseline'];closed=historical_count_context['last'];mutation=historical_count_context['mutation']
    if type(before) is not tuple or type(closed) is not tuple or mutation not in ('CHANGE','UNVERIFY'):return None
    # These are only cached, schema-checked integer comparisons. SMTP is not read here.
    checks=(closed[1]==before[1]+1,closed[4]==before[4]+1,closed[3]==before[3])
    return (86 if mutation=='CHANGE' else 87),300+sum((1<<index) for index,value in enumerate(checks) if value)


historical_stage=50
historical_http_status=0

class HistoricalRejected(RuntimeError):pass

def checkpoint(stage):
    global historical_stage,historical_http_status
    if type(stage) is not int or stage not in HISTORICAL_STAGES:raise HistoricalRejected() from None
    historical_stage=stage;historical_http_status=0

def observe_wire(wire):
    request=wire.request
    def observed(*args,**kwargs):
        global historical_http_status
        endpoints={ORIGIN+'/v1/auth/sso':81,ORIGIN+'/v1/auth/me':82,ORIGIN+'/v1/auth/logout':83,
            ORIGIN+'/sso/realms/armoney/protocol/openid-connect/token':84,
            ORIGIN+'/sso/realms/armoney/protocol/openid-connect/token/introspect':85}
        url=args[0] if args else kwargs.get('url')
        if type(url) is str and url in endpoints:checkpoint(endpoints[url])
        response=request(*args,**kwargs);status=response[0]
        historical_http_status=status if type(status) is int and status in HISTORICAL_HTTP_STATUSES else 0
        return response
    wire.request=observed;return wire

def failure_frame(error):
    kind={C.Rejected:1,RuntimeError:2,HistoricalRejected:2,ValueError:3,KeyError:4,OSError:5,TimeoutError:6}.get(type(error),0)
    assertion=14 if type(error) is HistoricalRejected else 0;direct_frozen_require=False
    if type(error) is C.Rejected and len(error.args)==1 and type(error.args[0]) is str:
        assertion=HISTORICAL_CORE_LABELS.get(error.args[0],0)
    if type(error) is RuntimeError:
        # Exact frozen source callsites only. Never consult exception arguments or frame locals.
        expected=(HERE/'historical-login-notice-witness.py').resolve();tb=error.__traceback__;direct_frozen_require=False
        while tb is not None:
            try:known=Path(tb.tb_frame.f_code.co_filename).resolve()==expected
            except (OSError,ValueError,RuntimeError):known=False
            code=HISTORICAL_WITNESS_CHECKS.get((tb.tb_frame.f_code.co_name,tb.tb_lineno)) if known else None
            if code is not None:assertion=code
            if known and (tb.tb_frame.f_code.co_name,tb.tb_lineno)==('execute',281):
                next_frame=tb.tb_next
                if next_frame is not None and next_frame.tb_next is None:
                    try:direct_frozen_require=Path(next_frame.tb_frame.f_code.co_filename).resolve()==expected and next_frame.tb_frame.f_code.co_name=='require' and next_frame.tb_lineno==32
                    except (OSError,ValueError,RuntimeError):direct_frozen_require=False
            tb=tb.tb_next
    stage=historical_stage
    if assertion==HISTORICAL_WITNESS_CHECKS[('execute',281)] and direct_frozen_require:
        contact=historical_contact_failure()
        if contact is not None:stage,assertion=contact
    return ('FAIL %d %d %d %d\n'%(stage,kind,assertion,historical_http_status)).encode('ascii')

def require(value):
    if not value:raise HistoricalRejected() from None
def phase_bound(started,deadline):
    require(type(started) in (int,float) and type(deadline) in (int,float)
        and started<=time.monotonic()<deadline<=started+1200)

class Admin:
    def __init__(self,deadline):
        self.P=load('historical_private_admin','provision.py')
        self.deadline=deadline;self.admin=self.P.Provisioner(self.P.Transport())
        self.config=self.P.configuration(C.read_private('/run/armoney-rpc/provision.json'))
        self.authenticate()
    def authenticate(self):
        require(time.monotonic()<self.deadline)
        result=self.admin.call('POST',self.P.BASE+'/realms/master/protocol/openid-connect/token',200,
            {'client_id':'admin-cli','grant_type':'password','username':self.config['admin_username'],'password':self.config['admin_password']},form=True)
        require(type(result.get('expires_in')) is int and 5<result['expires_in']<=36000 and type(result.get('access_token')) is str)
        self.token=result['access_token'];self.service_auth_deadline=time.monotonic()+min(45,result['expires_in']-5)
    def call(self,method,path,status=200,body=None,document=True):
        require(time.monotonic()<self.deadline)
        if time.monotonic()>=self.service_auth_deadline:self.authenticate()
        value=self.admin.call(method,path,status,body,token=self.token,document=document)
        require(time.monotonic()<self.deadline);return value
    def __repr__(self):return 'PrivateHistoricalAdmin[redacted]'

def install_profile(deadline):
    checkpoint(52)
    admin=Admin(deadline);realm=admin.P.REALM
    profiles=admin.call('GET',realm+'/client-policies/profiles')
    policies=admin.call('GET',realm+'/client-policies/policies')
    require(type(profiles.get('profiles')) is list and type(policies.get('policies')) is list)
    profile={'name':'armoney-historical-notice','executors':[{'executor':'armoney-code-intent-confirmation','configuration':{}}]}
    policy={'name':'armoney-historical-notice','enabled':True,'conditions':[{'condition':'client-access-type',
        'configuration':{'type':['public'],'is-negative-logic':False}}],'profiles':['armoney-historical-notice']}
    admin.call('PUT',realm+'/client-policies/profiles',204,{'profiles':[profile]},False)
    admin.call('PUT',realm+'/client-policies/policies',204,{'policies':[policy]},False)
    require(admin.call('GET',realm+'/client-policies/profiles').get('profiles')==[profile])
    require(admin.call('GET',realm+'/client-policies/policies').get('policies')==[policy])
    clients=admin.call('GET',realm+'/clients?clientId=armoney-android');require(type(clients) is list and len(clients)==1)
    client=clients[0];client['redirectUris']=list(dict.fromkeys([*client['redirectUris'],UNSELECTED]))
    admin.call('PUT',realm+'/clients/'+admin.P.canonical_id(client['id']),204,client,False)
    alias='armoney-historical-browser'
    admin.call('POST',realm+'/authentication/flows',201,{'alias':alias,'providerId':'basic-flow','topLevel':True,'builtIn':False},False)
    priorities={'auth-cookie':10,'armoney-password-proof':20}
    for provider,priority in priorities.items():
        admin.call('POST',realm+'/authentication/flows/'+alias+'/executions/execution',201,{'provider':provider,'priority':priority},False)
    executions=admin.call('GET',realm+'/authentication/flows/'+alias+'/executions');require(type(executions) is list and len(executions)==2)
    for execution in executions:
        require(execution.get('providerId') in ('auth-cookie','armoney-password-proof'))
        execution['requirement']='ALTERNATIVE';admin.call('PUT',realm+'/authentication/flows/'+alias+'/executions',204,execution,False)
        detail=admin.call('GET',realm+'/authentication/executions/'+admin.P.canonical_id(execution['id']))
        require(detail.get('requirement')=='ALTERNATIVE' and detail.get('authenticator')==execution['providerId']
            and detail.get('priority')==priorities[execution['providerId']])
    admin.call('PUT',realm,204,{'browserFlow':alias,'registrationAllowed':False},False)

def pinned_form_post(html):
    """Only Keycloak 26.7.4's exact noscript submit is non-protocol input."""
    from html.parser import HTMLParser
    class Form(HTMLParser):
        def __init__(self):
            super().__init__();self.action=None;self.fields={};self.inside=False;self.noscript=False;self.continue_seen=False
        def handle_starttag(self,tag,attrs):
            row=dict(attrs);require(len(row)==len(attrs))
            if tag=='form':
                require(self.action is None and not self.inside and row.get('method','').lower()=='post')
                self.action=row.get('action');require(type(self.action) is str);self.inside=True
            elif tag=='noscript':
                require(self.inside and not self.noscript);self.noscript=True
            elif tag=='input':
                require(self.inside)
                if row.get('type','').lower()=='submit':
                    require(self.noscript and not self.continue_seen and row=={'name':'continue','type':row['type'],'value':'CONTINUE'})
                    self.continue_seen=True
                else:
                    require(row.get('type','').lower()=='hidden' and not self.noscript)
                    name=row.get('name');require(name in {'state','session_state','iss','code'} and name not in self.fields)
                    self.fields[name]=row.get('value','')
        def handle_endtag(self,tag):
            if tag=='noscript':require(self.noscript);self.noscript=False
            elif tag=='form':require(self.inside and not self.noscript);self.inside=False
    form=Form();form.feed(html);form.close();require(form.action is not None and not form.inside and not form.noscript)
    return form

class HistoricalPorts:
    def __init__(self,wire,settings,sink,mailboxes,admin,subject,deadline):
        self.wire,self.settings,self.sink,self.mailboxes,self.admin,self.subject,self.deadline=wire,settings,sink,mailboxes,admin,subject,deadline
        self.recipient=settings['recipient'];self.changed_recipient=settings['changed_recipient'];self.current=self.recipient
        self.capabilities=frozenset(('smtp_restart_logout','contact_changed','contact_unverified','initially_unverified','policy_removal','unselected_redirect'))
        self.refusal_origin=None
        self.control_pacer=C.ControlPacer(deadline)
        historical_count_context.update(last=None,baseline=None,accepted=None,baseline_accepted=None,mutation=None)
    def require_custody(self,deadline):
        require(deadline<=self.deadline and time.monotonic()<deadline and os.environ.get('CI')=='true'
            and os.environ.get('ARMONEY_DISPOSABLE_CI')=='true' and self.wire.data['origin']==ORIGIN)
        return {'isolated':True,'actual_auth_main':True,'auth_managed':False,'provider_code_intent':False}
    def controller(self,operation,payload,deadline):
        checkpoint({'bind':55,'observe-token':56,'outcomes':57}.get(operation,50))
        self.require_custody(deadline);require(operation in ('bind','observe-token','outcomes'))
        require(len(json.dumps(payload,separators=(',',':')).encode('ascii'))<=2048)
        self.control_pacer.before_post()
        self.require_custody(deadline)
        original=self.wire.deadline
        try:
            self.wire.deadline=min(deadline,time.monotonic()+4)
            status,_,raw=self.wire.request(ORIGIN+'/fixture/historical-login-notice/v1/'+operation,document=payload,
                headers={'X-ArMoney-Production-Acceptance-Key':self.wire.data['controller_key']})
            require(status==200 and len(raw)<=2048)
            result=C.parse_json(raw)
            if operation=='outcomes':cache_historical_counts(result)
            return result
        finally:self.wire.deadline=original
    def snapshot(self,deadline):return self.controller('outcomes',{},deadline)
    def smtp_snapshot(self,deadline):
        self.require_custody(deadline);result=self.sink.snapshot()
        valid=type(result) is dict and set(result)=={'accepted','failed'} and type(result['accepted']) is int and 0<=result['accepted']<=4096 and result['failed'] is False
        historical_count_context['accepted']=result['accepted'] if valid else None
        return result
    def observe_token(self,claims,deadline):
        require(claims.get('iss')==ORIGIN+'/sso/realms/armoney' and claims.get('sub')==self.subject)
        client=claims.get('client_id');require(client=='armoney-android' and claims.get('azp',client)==client)
        require(all(type(claims.get(key)) is str and 1<=len(claims[key])<=255 for key in ('sid','jti')))
        return self.controller('observe-token',{'issuer':claims['iss'],'client_id':client,'subject':self.subject,'sid':claims['sid'],'jti':claims['jti']},deadline)
    def provider_email_ports(self):
        owner=self;recipient=self.current
        helper=load('historical_fresh_mailbox','provider-email-witness.py')
        mailbox=helper.Mailbox(recipient);self.mailboxes[recipient]=mailbox
        browser=observe_wire(C.Wire(self.wire.data));browser.deadline=self.deadline
        class EmailPorts:
            def provider_email_verified(self):
                row=owner.admin.call('GET',owner.admin.P.REALM+'/users/'+owner.subject)
                require(row.get('id')==owner.subject and row.get('email')==recipient and type(row.get('emailVerified')) is bool)
                return row['emailVerified']
            def trigger_verify_email(self):owner.admin.call('PUT',owner.admin.P.REALM+'/users/'+owner.subject+'/execute-actions-email',204,['VERIFY_EMAIL'],False)
            def mailbox_messages(self,expected):return mailbox.messages(expected)
            def browser_request(self,method,url,fields):
                require(method in ('GET','POST'));return browser.request(url,form=fields if method=='POST' else None)
        return EmailPorts()
    def control(self,operation,deadline):
        checkpoint({'restart_auth':62,'change_contact':63,'unverify_contact':64,'notice_policy_disable':65,'notice_policy_restore':66,'smtp_block':67,'smtp_restore':68,'await_smtp_refusal':69}.get(operation,50))
        self.require_custody(deadline)
        if operation=='smtp_block':
            historical_count_context.update(baseline=historical_count_context['last'],baseline_accepted=historical_count_context['accepted'],mutation=None)
            self.refusal_origin=self.sink.set_blocked(True)
        elif operation=='smtp_restore':self.sink.set_blocked(False)
        elif operation=='await_smtp_refusal':
            require(type(self.refusal_origin) is int)
            while self.sink.refusal_count()<=self.refusal_origin:
                self.require_custody(deadline);time.sleep(min(.05,max(0,deadline-time.monotonic())))
        elif operation=='restart_auth':
            sys.stdout.buffer.write(b'HISTORICAL_AUTH_RESTART\n');sys.stdout.buffer.flush()
            require(sys.stdin.buffer.readline(65)==b'HISTORICAL_AUTH_READY\n');self.require_custody(deadline)
        elif operation in ('change_contact','unverify_contact'):
            historical_count_context['mutation']='CHANGE' if operation=='change_contact' else 'UNVERIFY'
            if operation=='unverify_contact':
                self.control('await_smtp_refusal',deadline)
                checkpoint(64)
            if operation=='change_contact':self.current=self.changed_recipient
            self.admin.call('PUT',self.admin.P.REALM+'/users/'+self.subject,204,{'email':self.current,'emailVerified':False},False)
            if operation=='unverify_contact':
                current=self.admin.call('GET',self.admin.P.REALM+'/users/'+self.subject)
                require(type(current) is dict and current.get('id')==self.subject and current.get('email')==self.current and current.get('emailVerified') is False)
                while True:
                    self.require_custody(deadline)
                    counts=self.controller('outcomes',{},deadline)
                    cache_historical_counts(counts);require(historical_count_context['last'] is not None)
                    if counts['pending_count']==0:break
        elif operation in ('notice_policy_disable','notice_policy_restore'):
            path=self.admin.P.REALM+'/client-policies/policies';value=self.admin.call('GET',path)
            require(type(value.get('policies')) is list and len(value['policies'])==1 and value['policies'][0]['name']=='armoney-historical-notice')
            value['policies'][0]['enabled']=operation=='notice_policy_restore';self.admin.call('PUT',path,204,value,False)
        else:raise RuntimeError('historical_control_rejected')
    def authorization(self,deadline,*,cookie=False,unselected=False):
        checkpoint(61 if unselected else (60 if cookie else 59))
        self.require_custody(deadline);wire=self.wire
        if not cookie:wire.cookies.clear()
        verifier,challenge=C.pkce();state=secrets.token_urlsafe(32);nonce=secrets.token_urlsafe(32)
        redirect=UNSELECTED if unselected else SELECTED
        query={'client_id':'armoney-android','redirect_uri':redirect,'response_type':'code','scope':'openid',
            'state':state,'nonce':nonce,'code_challenge':challenge,'code_challenge_method':'S256'}
        if not cookie:query.update(prompt='login',max_age='0')
        if unselected:query['response_mode']='form_post'
        url=ORIGIN+'/sso/realms/armoney/protocol/openid-connect/auth?'+urllib.parse.urlencode(query)
        status,headers,raw=wire.request(url);page=C.follow(wire,(status,headers,raw,url))
        if not cookie:page=C.follow(wire,C.submit(wire,page,'kc-form-login',{'username':wire.data['username'],'password':wire.data['password']}))
        if unselected:
            require(page[0]==200)
            form=pinned_form_post(page[2].decode('utf-8'))
            require(form.action==UNSELECTED and form.fields.get('state')==state and set(form.fields)<= {'state','session_state','iss','code'})
            require(form.fields.get('iss',ORIGIN+'/sso/realms/armoney')==ORIGIN+'/sso/realms/armoney')
            code=form.fields.get('code');require(type(code) is str and 1<=len(code)<=8192)
        else:
            require(page[0]==302);code=C.callback(page[1].get('Location',''),redirect,state,ORIGIN+'/sso/realms/armoney')
        return C.token_response(wire,{'grant_type':'authorization_code','client_id':'armoney-android','redirect_uri':redirect,'code':code,'code_verifier':verifier},nonce)
    def cookie_token(self,deadline):return self.authorization(deadline,cookie=True)
    def unselected_form_post_token(self,deadline):return self.authorization(deadline,unselected=True)

def execute(started,deadline):
    phase_bound(started,deadline)
    require(os.environ.get('CI')=='true' and os.environ.get('ARMONEY_DISPOSABLE_CI')=='true')
    checkpoint(51)
    data=C.configuration(C.read_private('/run/armoney-rpc/acceptance.json'))
    settings=C.parse_json(C.read_private('/run/armoney-rpc/historical.json'))
    require(set(settings)=={'recipient','changed_recipient','smtp_username','smtp_password'} and settings['recipient']==data['email'])
    email=load('historical_stock_mail','provider-email-witness.py')
    smtp=load('historical_private_smtp','active-smtp-sink.py')
    witness=load('historical_frozen_assertions','historical-login-notice-witness.py')
    checkpoint(53)
    admin=Admin(deadline);realm=admin.P.REALM
    query=realm+'/users?username='+urllib.parse.quote(data['username'],safe='')+'&exact=true'
    require(admin.call('GET',query)==[])
    admin.call('POST',realm+'/users',201,{'username':data['username'],'email':data['email'],'enabled':True,'emailVerified':False,
        'firstName':data['first_name'],'lastName':data['last_name'],
        'credentials':[{'type':'password','value':data['password'],'temporary':False}]},False)
    users=admin.call('GET',query);require(type(users) is list and len(users)==1)
    subject=admin.P.canonical_id(users[0]['id']);actual=admin.call('GET',realm+'/users/'+subject)
    require(actual.get('id')==subject and actual.get('username')==data['username'] and actual.get('email')==data['email']
        and actual.get('enabled') is True and actual.get('emailVerified') is False
        and not actual.get('attributes') and not actual.get('federatedIdentities'))
    checkpoint(54)
    admin.call('PUT',realm,204,{'smtpServer':{'host':'sandbox.smtp.mailtrap.io','port':'2525','starttls':'true','ssl':'false','auth':'true',
        'user':settings['smtp_username'],'password':settings['smtp_password'],'from':'bank@fixture.test','fromDisplayName':'ArMoney fixture'}},False)
    wire=observe_wire(C.Wire(data));wire.deadline=deadline
    mailboxes={value:email.Mailbox(value) for value in (settings['recipient'],settings['changed_recipient'])}
    with smtp.ActiveSmtpSink('/run/armoney-rpc/smtp-sink.crt','/run/armoney-rpc/smtp-sink.key',
            settings['smtp_username'],settings['smtp_password'],tuple(mailboxes),deadline,
            {key:(lambda message,recipient=key:mailboxes[recipient].accept(message)) for key in mailboxes}) as sink:
        ports=HistoricalPorts(wire,settings,sink,mailboxes,admin,subject,deadline)
        require(ports.controller('bind',{'issuer':ORIGIN+'/sso/realms/armoney','client_id':'armoney-android','subject':subject},deadline)=={'state':'bound'})
        checkpoint(58)
        result=witness.execute(C,wire,ports,deadline,phase_started=started,phase_seconds=1200)
        require(result['status']=='scoped_passed' and all(value=='PASS_SCOPED' for value in result['cases'].values()))
    phase_bound(started,deadline)
    checkpoint(70)
    sys.stdout.buffer.write(b'HISTORICAL_CASES_PASSED\n');sys.stdout.buffer.flush()
    require(sys.stdin.buffer.readline(65)==b'HISTORICAL_ACK\n')
    phase_bound(started,deadline)
    sys.stdout.buffer.write(b'COMPLETE\n');sys.stdout.buffer.flush()

def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--prepare',action='store_true');parser.add_argument('--started',required=True,type=float)
    parser.add_argument('--deadline',required=True,type=float);args=parser.parse_args()
    try:
        require(os.environ.get('CI')=='true' and os.environ.get('ARMONEY_DISPOSABLE_CI')=='true')
        phase_bound(args.started,args.deadline)
        if args.prepare:install_profile(args.deadline)
        else:execute(args.started,args.deadline)
        return 0
    except Exception as error:
        # The duplex accepts only bounded integer failures, never private JSON/error text.
        sys.stdout.buffer.write(failure_frame(error));sys.stdout.buffer.flush()
        return 1
if __name__=='__main__':raise SystemExit(main())
