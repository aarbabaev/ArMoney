"""Closed same-stack Replica SSO configuration, never acceptance or authority evidence.

Only the dedicated disposable preparer calls this module. No network, Docker,
DB, token/session seed or service startup occurs here. Runtime identity, native
OTP and migration DECISION witnesses remain real live-probe responsibilities.
"""
import copy
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import stat

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
ORIGINS={'financial':'https://replica.fixture.local:8443','sso':'https://fixture.local:8443'}
ROLES={'auth_primary':'auth-service','auth_secondary':'auth-b','peer':'sso-auth-peer'}
IMAGE_ROLES={'AUTH','USER','GATEWAY','SSO','SMS','CONTROLLER','DRIVER'}
PKI_ROLES=('gateway-g1','gateway-g2','auth-a','auth-b','user-a','user-b','wallet-a','wallet-b','payment-a','payment-b','ledger-a','ledger-b','assistant-a','assistant-b','sso-service','sso-auth-peer','production-controller','rpc-probe','smtp-sink','edge')
EDGE_TEMPLATE=ROOT/'infra/replicated-runtime/Caddyfile.acceptance-managed'

def need(value):
    if not value:raise ValueError('Closed Replica managed profile refused')

def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,HERE/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

def protected(path,directory=False):
    path=Path(path);need(path.is_absolute() and path.resolve()==path and not path.is_symlink())
    info=path.lstat();need(info.st_uid==os.getuid() and stat.S_IMODE(info.st_mode)==(0o700 if directory else 0o600))
    need(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink==1)
    return path

class PrivateProfile:
    def __init__(self,model,inputs,phases,edge,mounts):
        self.model,self.inputs,self.phase_environments,self.edge,self.probe_mounts=model,inputs,phases,edge,mounts
        self.roles=dict(ROLES)
    def __repr__(self):return 'ReplicaManagedProfile[REDACTED; runtime_unverified]'

def build_profile(model,directory,images,source_revision,source_archive_sha256,credentials):
    need(type(model) is dict and type(model.get('services')) is dict)
    need(type(images) is dict and set(images)==IMAGE_ROLES and all(type(value) is str and re.fullmatch('sha256:[a-f0-9]{64}',value) for value in images.values()))
    need(type(source_revision) is str and re.fullmatch('[a-f0-9]{40}',source_revision) and type(source_archive_sha256) is str and re.fullmatch('[a-f0-9]{64}',source_archive_sha256))
    parent=protected(directory,True);credentials=protected(credentials,True)
    need(not parent.is_relative_to(ROOT) and not credentials.is_relative_to(ROOT))
    services=model['services']
    for name,role in (('auth-service','AUTH'),('user-service','USER'),('app-gateway','GATEWAY'),('sso-service','SSO')):
        need(type(services.get(name)) is dict and services[name].get('image')==images[role] and type(services[name].get('environment')) is dict)
    need(not any(name in services for name in ('auth-b','gateway-g2','sso-auth-peer','production-controller','rpc-probe','sms-sandbox','provider-email-receiver')))
    core=services['auth-service']['environment'].get('INTERNAL_AUTH_KEY')
    need(type(core) is str and re.fullmatch('[!-~]{32,256}',core))
    for name in ('user-service','app-gateway','wallet-service','payment-service','ledger-service'):
        need(services.get(name,{}).get('environment',{}).get('INTERNAL_AUTH_KEY')==core)
    databases={}
    for role,name in (('AUTH','auth-service'),('USER','user-service')):
        environment=services[name]['environment'];databases[role]={key:environment[key] for key in ('DB_URL','DB_USER','DB_PASSWORD')}
        need(all(type(value) is str and value for value in databases[role].values()))
    selected_sso=services['sso-service']['environment']
    sso_database={key:selected_sso[key] for key in ('KC_DB_URL','KC_DB_USERNAME','KC_DB_PASSWORD')}
    store=protected(credentials/'secrets/keystore-password').read_text().strip()
    trust=protected(credentials/'secrets/truststore-password').read_text().strip()
    need(re.fullmatch('[a-f0-9]{64}',store) and re.fullmatch('[a-f0-9]{64}',trust) and store!=trust)
    ca=protected(credentials/'ca/ca.crt')
    for role in PKI_ROLES:
        protected(credentials/role,True)
        for filename in ('keystore.p12','truststore.p12','certificate.crt'):protected(credentials/role/filename)
    for role in ('edge','smtp-sink'):protected(credentials/role/'key.pem')
    output=parent/'managed';need(not output.exists() and not output.is_symlink());output.mkdir(mode=0o700)
    generated=load('replica_base_generator','generate-fixture.py')
    receipt={'version':1,'source_revision':source_revision,'source_archive_sha256':source_archive_sha256,
        'roles':{role:{'id':value,'source_sha256':source_archive_sha256} for role,value in images.items()}}
    material=generated.material(receipt)
    env={name:generated.environment(value) for name,value in material.items() if name.endswith('.env')}
    # This fresh Full fixture provisions its ABSENT realm through the guarded
    # production provisioner before historical banking mutations. Master-realm readiness
    # is sufficient before that; importing the normal realm would violate absence.
    sso_command=services['sso-service'].get('command')
    need(sso_command==['start','--import-realm'])
    original_auth=services['auth-service']['environment']
    need(original_auth.get('INTERNAL_RPC_TRANSPORT')=='grpc' and original_auth.get('INTERNAL_GRPC_ENABLED')=='true')
    for name,values in env.items():
        if name.startswith('auth') or name.startswith('controller'):
            values.update(databases['AUTH'])
            values['AUTH_LOGIN_NOTIFICATIONS_ENABLED']='false'
            values['AUTH_PRODUCTION_ACCEPTANCE_LOGIN_NOTICE_EVIDENCE_ENABLED']='false'
        elif name=='user.env':values.update(databases['USER'])
        if 'INTERNAL_AUTH_KEY' in values:values['INTERNAL_AUTH_KEY']=core
        for key in tuple(values):
            value=values[key]
            if value=='http://auth-backend:8080':values[key]='http://auth-service:8080'
            elif value=='auth-backend:9090':values[key]='auth-service:9090'
        if 'RPC_TLS_KEYSTORE_LOCATION' in values:
            values.update(RPC_TLS_KEYSTORE_LOCATION='/run/armoney-rpc/keystore.p12',RPC_TLS_TRUSTSTORE_LOCATION='/run/armoney-rpc/truststore.p12',RPC_TLS_KEYSTORE_PASSWORD=store,RPC_TLS_TRUSTSTORE_PASSWORD=trust)
        if 'JAVA_OPTS' in values:values['JAVA_OPTS']='@/run/replica-managed/http-trust.args'
    for name,values in tuple(env.items()):
        if name.startswith('auth'):
            combined=dict(original_auth);combined.update(values)
            combined['INTERNAL_RPC_TRANSPORT']='grpc';combined['INTERNAL_GRPC_ENABLED']='true'
            if name in ('auth.env','auth-historical.env'):
                for key in ('ARMONEY_SSO_MANAGED_PAIRS','ARMONEY_SSO_LEGACY_PAIRS','AUTH_MANAGED_BANKING_KEY_ID','AUTH_MANAGED_BANKING_KEY','AUTH_MANAGED_BANKING_PREVIOUS_KEYS'):
                    combined.pop(key,None)
            env[name]=combined
    # The production provider validates its HTTP bridge configuration at init,
    # even when actual requests use gRPC. Keep the canonical base-generator URL;
    # select the actual Auth primary through the same-host RPC target.
    need(env['sso.env'].get('ARMONEY_AUTH_BRIDGE_URL')=='http://auth-service:8080')
    env['sso.env'].update(sso_database,KC_HOSTNAME=ORIGINS['sso']+'/sso',AUTH_PRIMARY_GRPC_TARGET='auth-service:9090')
    env['user.env'].update(AUTH_MIGRATION_PRIMARY_ORIGIN='http://auth-service:8080',AUTH_PRIMARY_GRPC_TARGET='auth-service:9090')
    base=generated.strict(material['acceptance.json']);migration=generated.strict(material['migration.json'])
    recipient=copy.deepcopy(base);fresh=generated.strict(generated.B.bundle(True,True,str(ca))['acceptance.json'])
    recipient.update(username='+971501234569',email=fresh['email'],password=fresh['password'])
    for value in (base,recipient,migration):
        value.update(ca_file=str(ca),origin=ORIGINS['sso'],controller_origin=ORIGINS['sso'],gateway_origin=ORIGINS['sso'])
    need(len({value['username'] for value in (base,recipient,migration)})==3 and len({value['email'] for value in (base,recipient,migration)})==3)
    peer=dict(line.split('=',1) for line in material['peer.properties'].decode('ascii').splitlines())
    peer.update(fixture_profile='replica',AUTH_BACKEND_TARGET='auth-service:9090',AUTH_SECONDARY_TARGET='auth-b:9090',INTERNAL_AUTH_KEY=core,
        RPC_TLS_KEYSTORE_LOCATION='/run/armoney-rpc/keystore.p12',RPC_TLS_TRUSTSTORE_LOCATION='/run/armoney-rpc/truststore.p12',RPC_TLS_KEYSTORE_PASSWORD=store,RPC_TLS_TRUSTSTORE_PASSWORD=trust)
    probe=dict(line.split('=',1) for line in material['probe.properties'].decode('ascii').splitlines())
    probe.update(fixture_profile='replica',RPC_TLS_KEYSTORE_LOCATION='/run/armoney-rpc/keystore.p12',RPC_TLS_TRUSTSTORE_LOCATION='/run/armoney-rpc/truststore.p12',RPC_TLS_KEYSTORE_PASSWORD=store,RPC_TLS_TRUSTSTORE_PASSWORD=trust)
    paths={}
    def write(name,raw):
        need(re.fullmatch('[A-Za-z0-9_.-]{1,100}',name))
        path=output/name
        descriptor=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(descriptor,'wb') as stream:stream.write(raw)
        paths[name]=str(path);return str(path)
    def document(name,value):return write(name,json.dumps(value,separators=(',',':')).encode('ascii'))
    acceptance={scope:document(scope+'-acceptance.json',value) for scope,value in (('sender',base),('recipient',recipient),('migration',migration))}
    provision=document('provision.json',generated.strict(material['provision.json']))
    peer_path=write('peer.properties',generated.properties(peer));probe_path=write('probe.properties',generated.properties(probe))
    control=write('control.key',material['control.key']);notice=write('login-notice.json',material['login-notice.json'])
    provider_email=document('provider-email.json',{'recipient':migration['email'],'username':secrets.token_hex(32),
        'password':secrets.token_hex(32),'mailbox_key':secrets.token_hex(32)})
    http_args=write('http-trust.args',('-Djavax.net.ssl.trustStore=/run/armoney-rpc/truststore.p12\n-Djavax.net.ssl.trustStoreType=PKCS12\n-Djavax.net.ssl.trustStorePassword='+trust+'\n').encode('ascii'))
    sender_controller=dict(env['controller.env'],RPC_TLS_KEYSTORE_LOCATION='/run/armoney-rpc/keystore.p12',RPC_TLS_TRUSTSTORE_LOCATION='/run/armoney-rpc/truststore.p12',
        RPC_TLS_KEYSTORE_PASSWORD=store,RPC_TLS_TRUSTSTORE_PASSWORD=trust,INTERNAL_GRPC_ENABLED='false',INTERNAL_RPC_TRANSPORT='grpc',SSO_GRPC_TARGET='sso-service:9090')
    sender_controller.update(AUTH_PRODUCTION_ACCEPTANCE_USERNAME=base['username'],AUTH_PRODUCTION_ACCEPTANCE_EMAIL=base['email'])
    sender_controller.update(AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_ENABLED='true',
        AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_TARGETS=json.dumps(
            [{'username':value['username'],'email':value['email']} for value in (base,recipient)],separators=(',',':')))
    for name in ('AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_ENABLED','AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_TARGETS'):
        env['controller-migration.env'].pop(name,None)
    historical_secondary=dict(env['auth-historical.env'],AUTH_REPLICA_ROLE='secondary')
    phases={
        'historical':{'auth-service':env['auth-historical.env'],'auth-b':historical_secondary},
        'sso_ready':{'sso-service':dict(env['sso.env'],INTERNAL_GRPC_ENABLED='true')},
        'controller_ready':{'production-controller':sender_controller},
        'managed_sender':{'auth-service':env['auth-migration.env'],'auth-b':env['auth-migration-secondary.env']},
        'managed_recipient':{'auth-service':env['auth-migration.env'],'auth-b':env['auth-migration-secondary.env']},
        'migration_delivery':{'auth-service':env['auth-migration-primary-secondary.env'],'auth-b':env['auth-migration-secondary.env'],'production-controller':env['controller-migration.env']},
        'decision_primary':{'auth-service':env['auth-migration.env']}}
    for phase,rows in phases.items():
        if phase!='sso_ready':
            for name,values in rows.items():document(phase+'-'+name+'.json',values)
    def bind(source,target):return {'type':'bind','source':str(source),'target':target,'read_only':True}
    def tls_mounts(role):return [bind(credentials/role/'keystore.p12','/run/armoney-rpc/keystore.p12'),bind(credentials/role/'truststore.p12','/run/armoney-rpc/truststore.p12')]
    def auxiliary(image,environment,role=None,entrypoint=None,command=None,extra=()):
        row={'image':images[image],'environment':environment,'user':'1000:1000','read_only':True,'cap_drop':['ALL'],
            'security_opt':['no-new-privileges:true'],'networks':{'bank':{}},'restart':'no','init':True,
            'tmpfs':['/tmp:rw,nosuid,nodev,mode=1777,size=256m'],'volumes':list(extra)+(tls_mounts(role) if role else [])}
        if entrypoint is not None:row['entrypoint']=entrypoint
        if command is not None:row['command']=command
        return row
    additions={
        'sms-sandbox':auxiliary('SMS',env['sms.env']),
        'sso-auth-peer':auxiliary('DRIVER',{'CI':'true','ARMONEY_DISPOSABLE_CI':'true'},'sso-auth-peer',command=['/run/armoney-rpc/peer.properties'],extra=[bind(peer_path,'/run/armoney-rpc/peer.properties')]),
        'production-controller':auxiliary('CONTROLLER',sender_controller,'production-controller',extra=[bind(http_args,'/run/replica-managed/http-trust.args')]),
        'rpc-probe':auxiliary('DRIVER',{'CI':'true','ARMONEY_DISPOSABLE_CI':'true'},'rpc-probe',command=['/run/armoney-rpc/probe.properties'],extra=[bind(probe_path,'/run/armoney-rpc/probe.properties')])}
    external=json.loads((HERE/'image-plan.json').read_bytes())['external_images']['PYTHON']
    additions['provider-email-receiver']={
        'image':external,'user':'1000:1000','read_only':True,'cap_drop':['ALL'],
        'security_opt':['no-new-privileges:true'],'restart':'no','init':True,'pids_limit':32,
        'networks':{'bank':{'aliases':['sandbox.smtp.mailtrap.io']}},
        'tmpfs':['/tmp:rw,nosuid,nodev,mode=0700,uid=1000,gid=1000,size=8m'],
        'entrypoint':['python','-B','/opt/provider-email/provider-email-receiver.py'],
        'volumes':[bind(provider_email,'/run/provider-email/config.json'),
            bind(credentials/'smtp-sink/certificate.crt','/run/provider-email/server.crt'),
            bind(credentials/'smtp-sink/key.pem','/run/provider-email/server.key')]+
            [bind(HERE/name,'/opt/provider-email/'+name) for name in
             ('provider-email-receiver.py','provider-email-witness.py','login-notice-witness.py')]}
    controller_command=['java','@/run/replica-managed/http-trust.args','-Djava.security.properties=/opt/acceptance/java-security.properties','-cp','/opt/acceptance/classes:/opt/acceptance/lib/*','com.arman.bank.authservice.infrastructure.ProductionProviderAcceptanceMain']
    additions['production-controller']['entrypoint']=controller_command;additions['production-controller']['command']=[]
    selected=copy.deepcopy(model)
    selected['services']['sso-service']['command']=[value for value in sso_command if value!='--import-realm']
    for name,values in (('auth-service',phases['historical']['auth-service']),('user-service',env['user.env']),('app-gateway',env['gateway.env']),('sso-service',env['sso.env'])):
        if name=='auth-service':selected['services'][name]['environment']=dict(values)
        else:selected['services'][name]['environment'].update(values)
    selected['services']['sso-service']['environment']['INTERNAL_GRPC_ENABLED']='false'
    selected['services']['auth-service'].setdefault('volumes',[]).append(bind(http_args,'/run/replica-managed/http-trust.args'))
    selected['services']['sso-service']['environment']['KC_TRUSTSTORE_PATHS']='/run/replica-managed/ca.crt'
    selected['services']['sso-service'].setdefault('volumes',[]).append(bind(ca,'/run/replica-managed/ca.crt'))
    phases['sso_ready']={'sso-service':dict(selected['services']['sso-service']['environment'],INTERNAL_GRPC_ENABLED='true')}
    document('sso_ready-sso-service.json',phases['sso_ready']['sso-service'])
    selected['services'].update(additions)
    edge_key=env['gateway.env']['MIGRATION_EDGE_TO_GATEWAY_KEY']
    template=EDGE_TEMPLATE.read_text();need(template.count('@@MIGRATION_EDGE_KEY@@')==1)
    filled=write('Caddyfile',template.replace('@@MIGRATION_EDGE_KEY@@',edge_key).encode('ascii'))
    edge={'ca_file':str(ca),'certificate':str(credentials/'edge/certificate.crt'),'private_key':str(credentials/'edge/key.pem'),'migration_edge_key':edge_key,'config':filled}
    edge_row=selected['services']['edge'];edge_row.setdefault('volumes',[])
    edge_row['volumes']=[mount for mount in edge_row['volumes'] if mount.get('target') not in ('/etc/caddy/Caddyfile','/run/replica-managed/edge.crt','/run/replica-managed/edge.key')]
    edge_row['volumes'] += [bind(filled,'/etc/caddy/Caddyfile'),bind(edge['certificate'],'/run/replica-managed/edge.crt'),bind(edge['private_key'],'/run/replica-managed/edge.key')]
    networks=edge_row.setdefault('networks',{});need(type(networks) is dict);need(networks.get('bank') is None or type(networks.get('bank')) is dict)
    if networks.get('bank') is None:networks['bank']={}
    networks['bank'].setdefault('aliases',[]).append('fixture.local')
    inputs={'version':1,'profile':'replica','source_revision':source_revision,'source_archive_sha256':source_archive_sha256,
        'origins':dict(ORIGINS),'roles':dict(ROLES),'acceptance':acceptance,'provision':provision,'peer_properties':peer_path,'probe_properties':probe_path,
        'control_key':control,'login_notice':notice,'ca_file':str(ca),'provider_email':provider_email}
    document('profile.json',inputs)
    mounts=[bind(path,path) for path in paths.values()]+[bind(ca,ca)]
    return PrivateProfile(selected,inputs,copy.deepcopy(phases),edge,mounts)
