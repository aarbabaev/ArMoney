"""Generate a NEW synthetic private bundle from reviewed source pins and root image receipts.

No Docker, database, service, real account or user credential is accessed. PKI uses
only the built JDK helper and short-lived synthetic keytool material.
"""
import argparse
import base64
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SPEC = importlib.util.spec_from_file_location('production_synthetic_bundle', ROOT / 'scripts/production-provider-fixture-environment.py')
B = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(B)
ROLES = ('auth-backend', 'auth-secondary', 'user-service', 'production-controller', 'sso-service', 'auth-service', 'rpc-probe', 'edge', 'smtp-sink')
checkpoint='admission'

BUILT = ('SSO', 'AUTH', 'USER', 'GATEWAY', 'SMS', 'CONTROLLER', 'DRIVER')


def require(condition):
    if not condition:
        raise ValueError('Synthetic RPC fixture refused') from None


def strict(raw):
    def pairs(items):
        out = {}
        for key, value in items:
            require(key not in out)
            out[key] = value
        return out
    return json.loads(raw, object_pairs_hook=pairs)


def image_receipts(data):
    require(type(data) is dict and set(data) == {'version', 'source_revision', 'source_archive_sha256', 'roles'} and type(data['version']) is int and data['version'] == 1)
    require(type(data['source_revision']) is str and re.fullmatch(r'[0-9a-f]{40}', data['source_revision']) is not None)
    require(type(data['source_archive_sha256']) is str and re.fullmatch(r'[0-9a-f]{64}', data['source_archive_sha256']) is not None)
    require(type(data['roles']) is dict and set(data['roles']) == set(BUILT))
    for value in data['roles'].values():
        require(type(value) is dict and set(value) == {'id', 'source_sha256'}
            and type(value['id']) is str and re.fullmatch(r'sha256:[0-9a-f]{64}', value['id']) is not None
            and type(value['source_sha256']) is str and value['source_sha256'] == data['source_archive_sha256'])
    return data


def environment(raw):
    out = {}
    for line in raw.decode('ascii').splitlines():
        key, separator, value = line.partition('=')
        require(separator and key not in out and value.startswith("'") and value.endswith("'"))
        out[key] = value[1:-1]
    return out


def properties(values):
    require(all(re.fullmatch(r'[A-Za-z0-9_.-]+', key) and type(value) is str
        and all(33 <= ord(char) < 127 and char not in '\\=\r\n' for char in value) for key, value in values.items()))
    return ''.join(key + '=' + value + '\n' for key, value in sorted(values.items())).encode('ascii')


def material(receipt, *, packaged_tls=False, historical=False):
    require(type(packaged_tls) is bool and type(historical) is bool and not (packaged_tls and historical))
    historical_mode=historical
    image_receipts(receipt)
    receipts = receipt['roles']
    plan = strict((HERE / 'image-plan.json').read_bytes())
    require(set(plan['root_built_roles']) == set(BUILT))
    base = B.bundle(True, True, '/run/armoney-rpc/ca.crt')
    env = {name: environment(raw) for name, raw in base.items() if name.endswith('.env')}
    seen = set()
    for values in env.values():
        for name, value in values.items():
            if name.endswith(('_KEY', '_PASSWORD', '_SECRET', '_TOKEN')):
                seen.update(B.aliases(value))
    def fresh():
        while True:
            value = secrets.token_hex(32)
            aliases = B.aliases(value)
            if not seen.intersection(aliases):
                seen.update(aliases)
                return value
    passwords = {'ca_password': fresh()}
    for role in ROLES:
        passwords[role + '.store_password'] = fresh()
        passwords[role + '.trust_password'] = fresh()
    def tls(role):
        return {'RPC_TLS_TRUSTSTORE_LOCATION': '/run/armoney-rpc/trust.p12',
            'RPC_TLS_KEYSTORE_LOCATION': '/run/armoney-rpc/key.p12',
            'RPC_TLS_TRUSTSTORE_PASSWORD': passwords[role + '.trust_password'],
            'RPC_TLS_KEYSTORE_PASSWORD': passwords[role + '.store_password']}
    auth, provider = env['auth.env'], env['sso.env']
    auth.update(tls('auth-backend'))
    auth.update(INTERNAL_GRPC_ENABLED='true', INTERNAL_RPC_TRANSPORT='http')
    secondary = dict(auth)
    secondary.update(tls('auth-secondary'), AUTH_REPLICA_ROLE='secondary')
    env['auth-secondary.env'] = secondary
    # The historical provider factories remain unregistered; its two direct RPC positives stay pending.
    resolve = fresh()
    auth['SSO_LOGIN_PROOF_RESOLVE_KEY'] = resolve
    provider.update(tls('sso-service'))
    provider.update(INTERNAL_GRPC_ENABLED='true', INTERNAL_RPC_TRANSPORT='grpc',
        ARMONEY_SSO_RPC_ISSUER=B.ISSUER, AUTH_PRIMARY_GRPC_TARGET='auth-service:9090')
    env['gateway.env']['AUTH_BASE_URL'] = 'http://auth-backend:8080'
    env['controller.env']['AUTH_BASE_URL'] = 'http://auth-backend:8080'
    env['driver.env'] = {'CI': 'true', 'ARMONEY_DISPOSABLE_CI': 'true'}
    control = fresh()
    migration_edge = fresh()
    status = provider['AUTH_TO_SSO_STATUS_KEY']
    peer = dict(tls('auth-service'), mode='peer', INTERNAL_GRPC_ENABLED='true', INTERNAL_RPC_TRANSPORT='grpc',
        SSO_TARGET='sso-service:9090', AUTH_BACKEND_TARGET='auth-backend:9090', AUTH_SECONDARY_TARGET='auth-secondary:9090', INTERNAL_AUTH_KEY=auth['INTERNAL_AUTH_KEY'], CONTROL_KEY=control, AUTH_TO_SSO_STATUS_KEY=status)
    for key in ('SSO_VERIFICATION_BRIDGE_KEY', 'SSO_LOGIN_PROOF_WRITE_KEY', 'SSO_CODE_INTENT_LOOKUP_KEY', 'SSO_LOGIN_PROOF_CONFIRM_KEY'):
        peer[key] = provider[key]
    peer['SSO_LOGIN_PROOF_RESOLVE_KEY'] = resolve
    probe = dict(tls('rpc-probe'), mode='probe', INTERNAL_GRPC_ENABLED='false', INTERNAL_RPC_TRANSPORT='grpc',
        SSO_TARGET='sso-service:9090', CONTROL_KEY=control, AUTH_TO_SSO_STATUS_KEY=status)
    # Separate target account from the native baseline; no credentials or authority are shared.
    target = strict(B.bundle(True, True, '/run/armoney-rpc/ca.crt')['acceptance.json'])
    target['username']='+971501234568'
    require(target['username']!=strict(base['acceptance.json'])['username'])
    historical = dict(auth,AUTH_REPLICA_ROLE='primary')
    for name in ('AUTH_VERIFICATION_AUTHORITY_BRIDGE_ENABLED','AUTH_REGISTRATION_AUTHORITY_COMPLETION_ENABLED',
                 'AUTH_REGISTRATION_ELIGIBILITY_GRANTS_ENABLED','AUTH_VERIFICATION_PROJECTION_ENABLED',
                 'AUTH_SSO_CODE_INTENT_STAGE_ENABLED','AUTH_SSO_CODE_INTENT_CONFIRMATION_ENABLED',
                 'AUTH_MANAGED_BANKING_ENABLED','AUTH_BANKING_ELIGIBILITY_ENFORCED'):
        historical[name]='false'
    for name in ('ARMONEY_SSO_MANAGED_PAIRS','ARMONEY_SSO_LEGACY_PAIRS','AUTH_MANAGED_BANKING_KEY_ID','AUTH_MANAGED_BANKING_KEY','AUTH_MANAGED_BANKING_PREVIOUS_KEYS'):
        historical.pop(name,None)
    env['auth-historical.env']=historical
    migration = dict(auth)
    migration.update(AUTH_MIGRATION_BROWSER_ENABLED='true',AUTH_MIGRATION_ACTOR_ID='migration',AUTH_REPLICA_ROLE='primary',JAVA_OPTS='@/run/armoney-rpc/http-trust.args',
        MIGRATION_PUBLIC_ORIGIN=B.ORIGIN, MIGRATION_GATEWAY_TO_AUTH_KEY=fresh(),
        AUTH_MIGRATION_LEGACY_CLIENT_ID='armoney-migration-account',AUTH_MIGRATION_MANAGED_CLIENT_ID='armoney-android',
        AUTH_TO_USER_MIGRATION_STAGE_KEY=fresh(),AUTH_TO_USER_MIGRATION_PUBLICATION_KEY=fresh(),
        USER_TO_AUTH_MIGRATION_DECISION_KEY=fresh())
    for role in ('CUSTODY','DIGEST','PROOF','OTP'):
        migration['AUTH_MIGRATION_'+role+'_CURRENT_KEY_ID']='k1'
    for role in ('CUSTODY_ENCRYPTION','DIGEST','PROOF','OTP_HMAC','OTP_ENCRYPTION'):
        migration['AUTH_MIGRATION_'+role+'_KEYS']=json.dumps({'k1':base64.b64encode(bytes.fromhex(fresh())).decode('ascii')},separators=(',',':'))
    for mode in ('LEGACY','MANAGED'):
        for suffix,path in (('AUTHORIZATION_ENDPOINT','auth'),('TOKEN_ENDPOINT','token'),('JWKS_URI','certs')):
            migration['AUTH_MIGRATION_'+mode+'_'+suffix]=B.ISSUER+'/protocol/openid-connect/'+path
    migration['ARMONEY_SSO_LEGACY_PAIRS']=json.dumps([{'issuer':B.ISSUER,'client_id':'armoney-migration-account'}],separators=(',',':'))
    controller=env['controller.env']
    controller['AUTH_PRODUCTION_ACCEPTANCE_LOGIN_NOTICE_EVIDENCE_ENABLED']='true'
    migration['AUTH_LOGIN_NOTIFICATIONS_ENABLED']='true'
    for name in ('VERIFICATION_SMS_BASE_URL','VERIFICATION_SMS_SEND_TOKEN','MAILTRAP_SMTP_USERNAME','MAILTRAP_SMTP_PASSWORD','MAILTRAP_FROM_EMAIL','MAILTRAP_FROM_NAME'):
        migration[name]=controller[name]
    env['auth-migration.env']=migration
    env['auth-migration-secondary.env']=dict(migration,**tls('auth-secondary'),AUTH_REPLICA_ROLE='secondary')
    env['auth-migration-primary-secondary.env']=dict(migration,AUTH_REPLICA_ROLE='secondary')
    migration_controller=dict(controller);migration_controller.update(migration)
    migration_controller.update(PORT='8092',AUTH_PRODUCTION_ACCEPTANCE_MIGRATION_ENABLED='true',
        AUTH_PRODUCTION_ACCEPTANCE_USERNAME=target['username'],AUTH_PRODUCTION_ACCEPTANCE_EMAIL=target['email'])
    migration_controller.update(tls('production-controller'),INTERNAL_GRPC_ENABLED='false',INTERNAL_RPC_TRANSPORT='grpc',SSO_GRPC_TARGET='sso-service:9090')
    env['controller-migration.env']=migration_controller
    user=env['user.env'];user.update(tls('user-service'),INTERNAL_GRPC_ENABLED='true',INTERNAL_RPC_TRANSPORT='grpc',
        USER_MIGRATION_BASELINE_ENABLED='true',USER_MIGRATION_WRITER_ID='migration',
        AUTH_MIGRATION_PRIMARY_ORIGIN='http://auth-backend:8080',AUTH_PRIMARY_GRPC_TARGET='auth-backend:9090',
        **{name:migration[name] for name in ('AUTH_TO_USER_MIGRATION_STAGE_KEY','AUTH_TO_USER_MIGRATION_PUBLICATION_KEY','USER_TO_AUTH_MIGRATION_DECISION_KEY')})
    gateway=env['gateway.env'];gateway.update(GATEWAY_MIGRATION_BROWSER_ENABLED='true',MIGRATION_PUBLIC_ORIGIN=B.ORIGIN,
        MIGRATION_EDGE_TO_GATEWAY_KEY=migration_edge,MIGRATION_GATEWAY_TO_AUTH_KEY=migration['MIGRATION_GATEWAY_TO_AUTH_KEY'],
        MIGRATION_LEGACY_CLIENT_ID='armoney-migration-account',MIGRATION_MANAGED_CLIENT_ID='armoney-android',
        MIGRATION_LEGACY_AUTHORIZATION_ENDPOINT=B.ISSUER+'/protocol/openid-connect/auth',
        MIGRATION_MANAGED_AUTHORIZATION_ENDPOINT=B.ISSUER+'/protocol/openid-connect/auth')
    peer['MIGRATION_DECISION_KEY']=migration['USER_TO_AUTH_MIGRATION_DECISION_KEY']
    env['auth.env']=historical
    target['controller_key']=strict(base['acceptance.json'])['controller_key']
    target['introspection_secret']=strict(base['acceptance.json'])['introspection_secret']
    target['password']=fresh()
    output = {name: raw for name, raw in base.items() if not name.endswith('.env')}
    output.update({name: B.env_bytes(values) for name, values in env.items()})
    output.update({'peer.properties': properties(peer), 'probe.properties': properties(probe),
        'migration.json': json.dumps(target,separators=(',',':')).encode('ascii'),
        'login-notice.json':json.dumps({'smtp_username':controller['MAILTRAP_SMTP_USERNAME'],'smtp_password':controller['MAILTRAP_SMTP_PASSWORD']},separators=(',',':')).encode('ascii'), '.pki.properties': properties(passwords), 'control.key': control.encode('ascii'),
        'Caddyfile': (HERE / 'Caddyfile.template').read_text().replace('@@MIGRATION_EDGE_KEY@@',migration_edge).encode('ascii')})
    for role in ('auth-backend','auth-secondary','production-controller'):
        output[role+'-http-trust.args']=('-Djavax.net.ssl.trustStore=/run/armoney-rpc/trust.p12\n-Djavax.net.ssl.trustStoreType=PKCS12\n-Djavax.net.ssl.trustStorePassword='+passwords[role+'.trust_password']+'\n').encode('ascii')
    def injected(role, **extra):
        return dict({'trust.p12': role + '-trust.p12', 'key.p12': role + '-key.p12'}, **extra)
    images = dict(plan['external_images'])
    images.update({role: value['id'] for role, value in receipts.items()})
    manifest = {'version': 1, 'isolated': True, 'source_revision': receipt['source_revision'],
        'source_archive_sha256': receipt['source_archive_sha256'], 'images': images,
        'built_sources': {role: value['source_sha256'] for role, value in receipts.items()},
        'environments': {name: name.lower().replace('_', '-') + '.env' for name in
            ('AUTH_DB', 'USER_DB', 'SSO_DB', 'SSO', 'USER', 'SMS', 'AUTH', 'AUTH_HISTORICAL', 'AUTH_MIGRATION', 'AUTH_MIGRATION_SECONDARY', 'AUTH_MIGRATION_PRIMARY_SECONDARY', 'CONTROLLER_MIGRATION', 'AUTH_SECONDARY', 'GATEWAY', 'CONTROLLER', 'DRIVER')},
        'inject': {'sso-service': injected('sso-service',**{'ca.crt':'ca.crt'}), 'user-service': injected('user-service'), 'auth-backend': injected('auth-backend',**{'http-trust.args':'auth-backend-http-trust.args'}), 'auth-secondary': injected('auth-secondary',**{'http-trust.args':'auth-secondary-http-trust.args'}),
            'auth-service': injected('auth-service', **{'peer.properties': 'peer.properties'}),
            'rpc-probe': injected('rpc-probe', **{'probe.properties': 'probe.properties'}), 'app-gateway': {},
            'production-controller': injected('production-controller',**{'http-trust.args':'production-controller-http-trust.args'}), 'acceptance-edge': {'Caddyfile': 'Caddyfile', 'server.crt': 'edge.crt', 'server.key': 'edge.key'},
            'tools': {'provision.json': 'provision.json', 'acceptance.json': 'acceptance.json', 'migration.json': 'migration.json', 'login-notice.json':'login-notice.json','smtp-sink.crt':'smtp-sink.crt','smtp-sink.key':'smtp-sink.key', 'control.key': 'control.key', 'ca.crt': 'ca.crt'}}}
    output['manifest.json'] = json.dumps(manifest, separators=(',', ':')).encode('ascii')
    if packaged_tls:
        # A second native identity is registered through real public forms later.
        # This private plan contains credentials only, never a banking bearer.
        victim=dict(strict(base['acceptance.json']))
        victim.update(username='+971501234569',email='packaged-victim@fixture.test',password=fresh(),
            first_name='Packaged',last_name='Victim')
        require(victim['username'] not in (target['username'],strict(base['acceptance.json'])['username'])
            and victim['email'] not in (target['email'],strict(base['acceptance.json'])['email']))
        output['packaged-victim.json']=json.dumps(victim,separators=(',',':')).encode('ascii')
        cohort=dict(controller,AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_ENABLED='true',
            AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_TARGETS=json.dumps([{'username':controller['AUTH_PRODUCTION_ACCEPTANCE_USERNAME'],'email':controller['AUTH_PRODUCTION_ACCEPTANCE_EMAIL']},{'username':victim['username'],'email':victim['email']}],separators=(',',':')))
        output['controller.env']=B.env_bytes(cohort)
        victim_controller=dict(controller,AUTH_PRODUCTION_ACCEPTANCE_USERNAME=victim['username'],
            AUTH_PRODUCTION_ACCEPTANCE_EMAIL=victim['email'])
        output['controller-packaged.env']=B.env_bytes(victim_controller)
        manifest['packaged_victim']={'configuration':'packaged-victim.json','controller_environment':'controller-packaged.env'}
        manifest['inject']['tools']['packaged-victim.json']='packaged-victim.json'
        additional={'ca_password':fresh(),'store_password':fresh(),'trust_password':fresh()}
        output['.packaged-pki.properties']=properties(additional)
        modes={}
        for mode in ('TRUSTED','MISSING_CLIENT_CERT','UNTRUSTED_CLIENT_CERT','WRONG_HOSTNAME'):
            untrusted=mode=='UNTRUSTED_CLIENT_CERT'
            filename='packaged-tls-'+mode+'.properties'
            output[filename]=properties({'mode':mode,
                'trust_password':additional['trust_password'] if untrusted else passwords['rpc-probe.trust_password'],
                'key_password':additional['store_password'] if untrusted else passwords['rpc-probe.store_password']})
            modes[mode]={'packaged-tls.properties':filename,
                'trust.p12':'packaged-untrusted-trust.p12' if untrusted else 'rpc-probe-trust.p12',
                'key.p12':'packaged-untrusted-key.p12' if untrusted else 'rpc-probe-key.p12'}
        manifest['packaged_tls_modes']=modes
        output['manifest.json']=json.dumps(manifest,separators=(',',':')).encode('ascii')
    if historical_mode:
        historical_material(output,fresh)
    return output


def historical_material(output,fresh):
    """Independent notice-only graph. No managed admission or fixture grants."""
    manifest=strict(output['manifest.json'])
    auth=environment(output['auth-historical.env'])
    provider=environment(output['sso.env'])
    selected={'issuer':B.ISSUER,'client_id':'armoney-android','redirect_uri':'com.armoney.android:/oauth/callback'}
    candidate,contact=fresh(),fresh()
    auth.update(AUTH_HISTORICAL_LOGIN_NOTIFICATIONS_ENABLED='true',
        AUTH_HISTORICAL_NOTICE_SOURCES=json.dumps([selected],separators=(',',':')),
        AUTH_HISTORICAL_NOTICE_CURRENT_KEY_ID='historical-v1',
        AUTH_HISTORICAL_NOTICE_CURRENT_KEY=base64.b64encode(bytes.fromhex(fresh())).decode('ascii'),
        SSO_TO_AUTH_NOTICE_CANDIDATE_KEY=candidate,AUTH_TO_SSO_NOTICE_CONTACT_KEY=contact,
        INTERNAL_GRPC_ENABLED='true',INTERNAL_RPC_TRANSPORT='grpc',SSO_GRPC_TARGET='sso-service:9090',
        USER_GRPC_TARGET='user-service:9090',USER_PRIMARY_GRPC_TARGET='user-service:9090',
        JAVA_OPTS='@/run/armoney-rpc/http-trust.args')
    original_controller=environment(output['controller.env'])
    for name in ('MAILTRAP_SMTP_USERNAME','MAILTRAP_SMTP_PASSWORD','MAILTRAP_FROM_EMAIL','MAILTRAP_FROM_NAME'):
        auth[name]=original_controller[name]
    provider.update(ARMONEY_HISTORICAL_LOGIN_NOTICE_ENABLED='true',
        ARMONEY_HISTORICAL_NOTICE_SOURCES=json.dumps([dict(selected,purpose='LEGACY_STOCK')],separators=(',',':')),
        ARMONEY_NOTICE_CONTACT_CURRENT_KEY_ID='provider-v1',
        ARMONEY_NOTICE_CONTACT_CURRENT_KEY=base64.b64encode(bytes.fromhex(fresh())).decode('ascii'),
        SSO_TO_AUTH_NOTICE_CANDIDATE_KEY=candidate,AUTH_TO_SSO_NOTICE_CONTACT_KEY=contact,
        AUTH_PRIMARY_GRPC_TARGET='auth-backend:9090',SSO_ISSUER=B.ISSUER,
        ARMONEY_LOGIN_PROOF_ENABLED='false',ARMONEY_VERIFICATION_ENABLED='false',
        ARMONEY_CODE_SESSION_OBSERVATION_ENABLED='false',ARMONEY_SSO_LEGACY_PAIRS='[]')
    provider.pop('ARMONEY_CODE_INTENT_PURPOSE_MANIFEST',None)
    provider.pop('ARMONEY_CODE_INTENT_CODE_HMAC_KEYS',None)
    controller=dict(original_controller)
    for name in ('ARMONEY_SSO_MANAGED_PAIRS','ARMONEY_SSO_LEGACY_PAIRS','AUTH_MANAGED_BANKING_KEY_ID','AUTH_MANAGED_BANKING_KEY','AUTH_MANAGED_BANKING_PREVIOUS_KEYS'):
        controller.pop(name,None)
    controller.update(auth)
    controller.update(PORT='8092',AUTH_PRODUCTION_ACCEPTANCE_HISTORICAL_NOTICE_ENABLED='true',
        AUTH_PRODUCTION_ACCEPTANCE_LOGIN_NOTICE_EVIDENCE_ENABLED='false')
    # Controller outbound contact TLS uses its own leaf and password pair.
    pki=dict(line.split('=',1) for line in output['.pki.properties'].decode('ascii').splitlines())
    controller['RPC_TLS_TRUSTSTORE_PASSWORD']=pki['production-controller.trust_password']
    controller['RPC_TLS_KEYSTORE_PASSWORD']=pki['production-controller.store_password']
    secondary=dict(auth,AUTH_REPLICA_ROLE='secondary')
    previous_secondary=environment(output['auth-secondary.env'])
    for name in ('RPC_TLS_TRUSTSTORE_PASSWORD','RPC_TLS_KEYSTORE_PASSWORD'):
        secondary[name]=previous_secondary[name]
    gateway=environment(output['gateway.env']);gateway['GATEWAY_MIGRATION_BROWSER_ENABLED']='false'
    for name in ('MIGRATION_PUBLIC_ORIGIN', 'MIGRATION_EDGE_TO_GATEWAY_KEY', 'MIGRATION_GATEWAY_TO_AUTH_KEY', 'MIGRATION_LEGACY_AUTHORIZATION_ENDPOINT', 'MIGRATION_LEGACY_CLIENT_ID', 'MIGRATION_MANAGED_AUTHORIZATION_ENDPOINT', 'MIGRATION_MANAGED_CLIENT_ID'):gateway.pop(name,None)
    user=environment(output['user.env']);user['USER_MIGRATION_BASELINE_ENABLED']='false'
    target=strict(output['acceptance.json'])
    target.update(email='historical-a@fixture.test',password=fresh())
    controller.update(AUTH_PRODUCTION_ACCEPTANCE_USERNAME=target['username'],AUTH_PRODUCTION_ACCEPTANCE_EMAIL=target['email'])
    for filename,values in (('auth.env',auth),('auth-secondary.env',secondary),('sso.env',provider),
                            ('controller.env',controller),('gateway.env',gateway),('user.env',user)):
        output[filename]=B.env_bytes(values)
    output['acceptance.json']=json.dumps(target,separators=(',',':')).encode('ascii')
    settings={'recipient':target['email'],'changed_recipient':'historical-b@fixture.test',
        'smtp_username':auth['MAILTRAP_SMTP_USERNAME'],'smtp_password':auth['MAILTRAP_SMTP_PASSWORD']}
    output['historical.json']=json.dumps(settings,separators=(',',':')).encode('ascii')
    manifest['historical']={'configuration':'historical.json'}
    for unused in ('auth-service','rpc-probe'):manifest['inject'].pop(unused)
    manifest['inject']['tools']['historical.json']='historical.json'
    routes='\n'.join('  handle /fixture/historical-login-notice/v1/'+operation+' {\n    reverse_proxy production-controller:8092\n  }' for operation in ('bind','observe-token','outcomes'))
    edge=output['Caddyfile'].decode('ascii')
    require(edge.count('  @migrationGet {')==1)
    output['Caddyfile']=edge.replace('  @migrationGet {',routes+'\n  @migrationGet {').encode('ascii')
    output['manifest.json']=json.dumps(manifest,separators=(',',':')).encode('ascii')


def create(directory, receipts, distribution, java, *, packaged_tls=False, historical=False):
    global checkpoint
    checkpoint='bundle_directory'
    require(directory.is_absolute() and distribution.is_absolute() and java.is_absolute())
    root = B.private_directory(str(directory))
    try:
        checkpoint='material'
        generated=material(receipts,packaged_tls=packaged_tls,historical=historical)
        checkpoint='bundle_write'
        for name, raw in generated.items():
            require(re.fullmatch(r'[A-Za-z0-9_.-]{1,100}', name) is not None and len(raw) <= 131072)
            descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=root)
            with os.fdopen(descriptor, 'wb') as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
        os.fsync(root)
    finally:
        os.close(root)
    checkpoint='driver_distribution'
    require((distribution / 'lib/armoney-sso-rpc-acceptance-0.1.0.jar').is_file())
    checkpoint='pki'
    result = subprocess.run([str(java), '-cp', str(distribution / 'lib/*'),
        'com.arman.bank.sso.acceptance.FixtureKeyStores', str(directory / '.pki.properties')],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=240, check=False)
    require(result.returncode == 0)
    if packaged_tls:
        checkpoint='packaged_negative_pki'
        result=subprocess.run([str(java),'-cp',str(distribution/'lib/*'),
            'com.arman.bank.sso.acceptance.PackagedUntrustedKeyStores',str(directory/'.packaged-pki.properties')],
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=240,check=False)
        require(result.returncode==0)
    return directory / 'manifest.json'


def main():
    global checkpoint
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--images', required=True)
    parser.add_argument('--directory', required=True)
    parser.add_argument('--distribution', required=True)
    parser.add_argument('--packaged-tls',action='store_true')
    parser.add_argument('--historical',action='store_true')
    args = parser.parse_args()
    try:
        require(os.name == 'posix' and os.environ.get('CI') == 'true' and os.environ.get('ARMONEY_DISPOSABLE_CI') == 'true')
        receipt = Path(args.images)
        require(receipt.is_file() and not receipt.is_symlink() and receipt.stat().st_size <= 16384)
        roles = image_receipts(strict(receipt.read_bytes()))
        guard_spec = importlib.util.spec_from_file_location('rpc_source_custody', HERE / 'run-acceptance.py')
        guard = importlib.util.module_from_spec(guard_spec)
        guard_spec.loader.exec_module(guard)
        checkpoint='source_custody'
        revision, archive = guard.current_source()
        require(roles['source_revision'] == revision and roles['source_archive_sha256'] == archive)
        create(Path(args.directory), roles, Path(args.distribution), Path(os.environ['JAVA_HOME']) / 'bin/java',packaged_tls=args.packaged_tls,historical=args.historical)
        print(json.dumps({'phase': 'synthetic_rpc_bundle', 'status': 'generated',
            'source_revision': revision, 'source_archive_sha256': archive}, separators=(',', ':')))
        return 0
    except Exception as error:
        category=type(error).__name__ if type(error).__name__ in ('ValueError','OSError','KeyError','TimeoutExpired','FileNotFoundError','PermissionError') else 'OtherException'
        print(json.dumps({'phase':'synthetic_rpc_bundle','status':'not_verified','checkpoint':checkpoint,'category':category},separators=(',',':')))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
