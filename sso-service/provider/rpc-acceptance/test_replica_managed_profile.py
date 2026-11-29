"""Offline closed model/profile guards. Dummy public certificate bytes are NOT TLS or runtime evidence."""
import copy
import importlib.util
import json
import os
import re
from urllib.parse import urlsplit
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch
HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location('replica_profile',HERE/'replica-managed-profile.py')
P=importlib.util.module_from_spec(spec);spec.loader.exec_module(P)

@unittest.skipUnless(os.name=='posix','private POSIX configuration contract')
class ProfileTests(unittest.TestCase):
 def fixture(self,root):
  root.chmod(0o700);credentials=root/'rpc';credentials.mkdir(mode=0o700)
  for directory in ('ca','secrets',*P.PKI_ROLES):(credentials/directory).mkdir(mode=0o700)
  def write(path,body):path.write_text(body);path.chmod(0o600)
  write(credentials/'ca/ca.crt','PUBLIC DUMMY CA')
  write(credentials/'secrets/keystore-password','1'*64);write(credentials/'secrets/truststore-password','2'*64)
  for role in P.PKI_ROLES:
   for name in ('certificate.crt','keystore.p12','truststore.p12'):write(credentials/role/name,'PUBLIC DUMMY MODEL INPUT')
  for role in ('edge','smtp-sink'):write(credentials/role/'key.pem','PUBLIC DUMMY MODEL INPUT')
  images={role:'sha256:'+str(index)*64 for index,role in enumerate(sorted(P.IMAGE_ROLES),1)}
  services={}
  for name in ('auth-service','user-service','app-gateway','wallet-service','payment-service','ledger-service'):
   env={'INTERNAL_AUTH_KEY':'K'*64,'INTERNAL_GRPC_ENABLED':'true','INTERNAL_RPC_TRANSPORT':'grpc','PRESERVED_ROUTING':'yes'}
   if name in ('auth-service','user-service'):env.update(DB_URL='jdbc:postgresql://'+('auth-db:5432/bank' if name=='auth-service' else 'user-db:5432/users'),DB_USER='bank' if name=='auth-service' else 'users',DB_PASSWORD='independent-'+name)
   if name=='auth-service':env.update(USER_GRPC_TARGET='user-service:9090',USER_PRIMARY_GRPC_TARGET='user-service:9090',SSO_GRPC_TARGET='sso-service:9090')
   role={'auth-service':'AUTH','user-service':'USER','app-gateway':'GATEWAY'}.get(name)
   services[name]={'image':images[role] if role else 'sha256:'+'f'*64,'environment':env,'networks':{'bank':{}},'volumes':[]}
  services['sso-service']={'image':images['SSO'],'environment':{'KC_DB_URL':'jdbc:postgresql://sso-db:5432/keycloak','KC_DB_USERNAME':'keycloak','KC_DB_PASSWORD':'independent-sso'},'networks':{'bank':{}},'volumes':[]}
  services['edge']={'image':'sha256:'+'f'*64,'environment':{},'networks':{'bank':{}},'volumes':[{'source':'/public/Caddyfile','target':'/etc/caddy/Caddyfile'}]}
  return {'services':services,'networks':{'bank':{}}},images,credentials
 def build(self,root):
  model,images,credentials=self.fixture(root);original=copy.deepcopy(model)
  result=P.build_profile(model,root,images,'a'*40,'b'*64,credentials)
  self.assertEqual(model,original)
  return result,model
 def test_complete_closed_profile_preserves_same_databases_and_real_topology_contract(self):
  with tempfile.TemporaryDirectory() as directory:
   profile,original=self.build(Path(directory))
   self.assertEqual(profile.roles,P.ROLES);self.assertEqual(profile.inputs['origins'],P.ORIGINS)
   self.assertEqual(set(profile.phase_environments),{'historical','managed_sender','managed_recipient','migration_delivery','decision_primary'})
   self.assertEqual(set(profile.phase_environments['decision_primary']),{'auth-service'})
   for phase,rows in profile.phase_environments.items():
    for name,env in rows.items():
     self.assertEqual(env['DB_URL'],original['services']['auth-service']['environment']['DB_URL'])
     self.assertEqual(env['INTERNAL_AUTH_KEY'],'K'*64)
     self.assertEqual(env['AUTH_LOGIN_NOTIFICATIONS_ENABLED'],'false')
     self.assertEqual(env['INTERNAL_RPC_TRANSPORT'],'grpc')
   self.assertEqual(profile.phase_environments['migration_delivery']['auth-service']['AUTH_REPLICA_ROLE'],'secondary')
   self.assertEqual(profile.phase_environments['decision_primary']['auth-service']['AUTH_REPLICA_ROLE'],'primary')
   self.assertNotIn('AUTH_MANAGED_BANKING_KEY',profile.phase_environments['historical']['auth-service'])
   self.assertEqual(set(profile.model['services'])-set(original['services']),{'sms-sandbox','sso-auth-peer','production-controller','rpc-probe','provider-email-receiver'})
   self.assertEqual(profile.model['services']['sso-service']['environment']['AUTH_PRIMARY_GRPC_TARGET'],'sso-auth-peer:9090')
   for scope,path in profile.inputs['acceptance'].items():
    value=json.loads(Path(path).read_bytes());self.assertEqual(value['origin'],P.ORIGINS['sso'])
   self.assertNotIn('K'*64,repr(profile));self.assertNotIn('ca.p12',repr(profile.probe_mounts))
   mailbox=json.loads(Path(profile.inputs['provider_email']).read_bytes())
   migration=json.loads(Path(profile.inputs['acceptance']['migration']).read_bytes())
   self.assertEqual(mailbox['recipient'],migration['email'])
   self.assertEqual(len({mailbox[key] for key in ('username','password','mailbox_key')}),3)
   receiver=profile.model['services']['provider-email-receiver']
   self.assertNotIn('ports',receiver);self.assertTrue(receiver['read_only'])
   self.assertEqual(receiver['networks'],{'bank':{'aliases':['sandbox.smtp.mailtrap.io']}})
   self.assertEqual(profile.model['services']['sso-service']['environment']['KC_TRUSTSTORE_PATHS'],'/run/replica-managed/ca.crt')
 def test_bridge_url_preserves_production_allowed_host_and_rpc_peer_is_separate(self):
  source=(P.ROOT/'sso-service/provider/src/main/java/com/arman/bank/sso/Bridge.java').read_text()
  allowed=re.findall(r'"http"\.equals\(base\.getScheme\(\)\).*?"([^" ]+)"\.equals\(base\.getHost\(\)\)',source,re.S)
  self.assertEqual(allowed,['auth-service'])
  with tempfile.TemporaryDirectory() as directory:
   profile,_=self.build(Path(directory))
   env=profile.model['services']['sso-service']['environment']
   uri=urlsplit(env['ARMONEY_AUTH_BRIDGE_URL'])
   self.assertEqual((uri.scheme,uri.hostname,uri.port,uri.path,uri.query,uri.fragment,uri.username),('http',allowed[0],8080,'','','',None))
   self.assertEqual(env['AUTH_PRIMARY_GRPC_TARGET'],'sso-auth-peer:9090')
   self.assertEqual(env['INTERNAL_RPC_TRANSPORT'],'grpc')
   self.assertNotEqual(uri.hostname,env['AUTH_PRIMARY_GRPC_TARGET'].split(':')[0])
 def test_base_generator_technical_http_alias_regression_fails_before_startup(self):
  original_load=P.load
  def load(name,filename):
   generated=original_load(name,filename)
   if filename=='generate-fixture.py':
    environment=generated.environment
    def wrong(value):
     parsed=environment(value)
     if 'ARMONEY_AUTH_BRIDGE_URL' in parsed:parsed['ARMONEY_AUTH_BRIDGE_URL']='http://sso-auth-peer:8080'
     return parsed
    generated.environment=wrong
   return generated
  with tempfile.TemporaryDirectory() as directory:
   root=Path(directory);model,images,credentials=self.fixture(root)
   with patch.object(P,'load',side_effect=load),self.assertRaises(ValueError):P.build_profile(model,root,images,'a'*40,'b'*64,credentials)
 def test_profile_files_and_specific_readonly_mounts_do_not_include_ca_private_material(self):
  with tempfile.TemporaryDirectory() as directory:
   profile,_=self.build(Path(directory))
   for path in (Path(directory)/'managed').iterdir():self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
   for row in profile.model['services'].values():
    for mount in row.get('volumes',[]):
     self.assertNotIn('/ca/ca.p12',mount.get('source',''));self.assertTrue(mount.get('read_only',True))
   peer=Path(profile.inputs['peer_properties']).read_text()
   self.assertIn('fixture_profile=replica',peer);self.assertIn('AUTH_BACKEND_TARGET=auth-service:9090',peer);self.assertIn('AUTH_SECONDARY_TARGET=auth-b:9090',peer)
 def test_wrong_image_or_symlink_pki_and_reuse_fail_closed(self):
  with tempfile.TemporaryDirectory() as directory:
   root=Path(directory);model,images,credentials=self.fixture(root)
   wrong=dict(images,AUTH='sha256:'+'0'*64)
   with self.assertRaises(ValueError):P.build_profile(model,root,wrong,'a'*40,'b'*64,credentials)
   store=credentials/'auth-a/keystore.p12';store.unlink();store.symlink_to(credentials/'auth-a/certificate.crt')
   with self.assertRaises(ValueError):P.build_profile(model,root,images,'a'*40,'b'*64,credentials)
 def test_no_arbitrary_origin_role_or_issuer_input_is_accepted(self):
  self.assertEqual(P.ROLES,{'auth_primary':'auth-service','auth_secondary':'auth-b','peer':'sso-auth-peer'})
  self.assertEqual(P.ORIGINS,{'financial':'https://replica.fixture.local:8443','sso':'https://fixture.local:8443'})
  self.assertEqual(len(P.PKI_ROLES),20);self.assertEqual(len(set(P.PKI_ROLES)),20)
if __name__=='__main__':unittest.main()
