"""Offline closed model/profile guards. Dummy public certificate bytes are NOT TLS or runtime evidence."""
import copy
import base64
import importlib.util
import json
import os
import re
import hashlib
import subprocess
import sys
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
  services['sso-service']={'command':['start','--import-realm'],'image':images['SSO'],'environment':{'KC_DB_URL':'jdbc:postgresql://sso-db:5432/keycloak','KC_DB_USERNAME':'keycloak','KC_DB_PASSWORD':'independent-sso'},'networks':{'bank':{}},'volumes':[]}
  services['sso-service']['volumes']=[{'type':'bind','source':str(credentials/'sso-service'/name),'target':'/run/armoney-rpc/'+name,'read_only':True} for name in ('keystore.p12','truststore.p12')]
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
   self.assertEqual(set(profile.phase_environments),{'historical','sso_ready','controller_ready','managed_sender','managed_recipient','migration_delivery','decision_primary'})
   self.assertEqual(set(profile.phase_environments['decision_primary']),{'auth-service'})
   cohort=profile.phase_environments['controller_ready']['production-controller']
   self.assertEqual(cohort['AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_ENABLED'],'true')
   targets=json.loads(cohort['AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_TARGETS'])
   acceptance=[json.loads(Path(profile.inputs['acceptance'][name]).read_text()) for name in ('sender','recipient')]
   self.assertEqual(targets,[{'username':value['username'],'email':value['email']} for value in acceptance])
   self.assertEqual((cohort['AUTH_PRODUCTION_ACCEPTANCE_USERNAME'],cohort['AUTH_PRODUCTION_ACCEPTANCE_EMAIL']),(targets[0]['username'],targets[0]['email']))
   for phase in ('managed_sender','managed_recipient'):self.assertEqual(set(profile.phase_environments[phase]),{'auth-service','auth-b'})
   for name in ('AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_ENABLED','AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_TARGETS'):
    self.assertNotIn(name,profile.phase_environments['migration_delivery']['production-controller'])

   for phase,rows in profile.phase_environments.items():
    for name,env in rows.items():
     if name=='sso-service':
      self.assertEqual(env['INTERNAL_GRPC_ENABLED'],'true');continue
     self.assertEqual(env['DB_URL'],original['services']['auth-service']['environment']['DB_URL'])
     self.assertEqual(env['INTERNAL_AUTH_KEY'],'K'*64)
     self.assertEqual(env['AUTH_LOGIN_NOTIFICATIONS_ENABLED'],'false')
     self.assertEqual(env['INTERNAL_RPC_TRANSPORT'],'grpc')
   self.assertEqual(profile.phase_environments['migration_delivery']['auth-service']['AUTH_REPLICA_ROLE'],'secondary')
   self.assertEqual(profile.phase_environments['decision_primary']['auth-service']['AUTH_REPLICA_ROLE'],'primary')
   self.assertNotIn('AUTH_MANAGED_BANKING_KEY',profile.phase_environments['historical']['auth-service'])
   self.assertEqual(set(profile.model['services'])-set(original['services']),{'sms-sandbox','sso-auth-peer','production-controller','rpc-probe','provider-email-receiver'})
   self.assertEqual(profile.model['services']['sso-service']['environment']['AUTH_PRIMARY_GRPC_TARGET'],'auth-service:9090')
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
 def test_bridge_url_and_provider_rpc_target_share_production_allowed_auth_host(self):
  source=(P.ROOT/'sso-service/provider/src/main/java/com/arman/bank/sso/Bridge.java').read_text()
  allowed=re.findall(r'"http"\.equals\(base\.getScheme\(\)\).*?"([^" ]+)"\.equals\(base\.getHost\(\)\)',source,re.S)
  self.assertEqual(allowed,['auth-service'])
  with tempfile.TemporaryDirectory() as directory:
   profile,_=self.build(Path(directory))
   env=profile.model['services']['sso-service']['environment']
   uri=urlsplit(env['ARMONEY_AUTH_BRIDGE_URL'])
   self.assertEqual((uri.scheme,uri.hostname,uri.port,uri.path,uri.query,uri.fragment,uri.username),('http',allowed[0],8080,'','','',None))
   self.assertEqual(env['AUTH_PRIMARY_GRPC_TARGET'],'auth-service:9090')
   self.assertEqual(env['INTERNAL_RPC_TRANSPORT'],'grpc')
   self.assertEqual(uri.hostname,env['AUTH_PRIMARY_GRPC_TARGET'].split(':')[0])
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
 def test_full_removes_only_realm_import_before_guarded_absent_provisioning(self):
  with tempfile.TemporaryDirectory() as directory:
   root=Path(directory);model,images,credentials=self.fixture(root)
   model['services']['sso-service']['command']=['start','--import-realm']
   profile=P.build_profile(model,root,images,'a'*40,'b'*64,credentials)
   self.assertEqual(profile.model['services']['sso-service']['command'],['start'])
   initial=profile.model['services']['sso-service']['environment']
   self.assertEqual(initial['INTERNAL_GRPC_ENABLED'],'false')
   self.assertEqual(profile.phase_environments['sso_ready'],{'sso-service':dict(initial,INTERNAL_GRPC_ENABLED='true')})
   self.assertEqual(model['services']['sso-service']['command'],['start','--import-realm'])
  source=(P.ROOT/'scripts/prepare-replica-process.py').read_text()
  self.assertIn("path='/sso/realms/master' if role=='sso-service'",source)
  self.assertIn('command: ["start", "--import-realm"]',(P.ROOT/'compose.sso.yaml').read_text())
  for command in (None,[],['start'],['start','--import-realm','--verbose'],['start','--import-realm','--import-realm'],['start-dev','--import-realm']):
   with tempfile.TemporaryDirectory() as directory:
    root=Path(directory);model,images,credentials=self.fixture(root);model['services']['sso-service']['command']=command
    with self.assertRaises(ValueError):P.build_profile(model,root,images,'a'*40,'b'*64,credentials)

 def test_no_arbitrary_origin_role_or_issuer_input_is_accepted(self):
  self.assertEqual(P.ROLES,{'auth_primary':'auth-service','auth_secondary':'auth-b','peer':'sso-auth-peer'})
  self.assertEqual(P.ORIGINS,{'financial':'https://replica.fixture.local:8443','sso':'https://fixture.local:8443'})
  self.assertEqual(len(P.PKI_ROLES),20);self.assertEqual(len(set(P.PKI_ROLES)),20)
SETTINGS_PROBE = r"""
import java.lang.reflect.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;
class SettingsProbe {
 static String digest(Class<?> c)throws Exception {
  Path jar=Path.of(c.getProtectionDomain().getCodeSource().getLocation().toURI());
  return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(jar)));
 }
 public static void main(String[] ignored){try {
  if(!System.getProperty("java.specification.version").equals("21"))throw new IllegalStateException();
  Class<?> bridge=Class.forName("com.arman.bank.sso.Bridge");
  Class<?> settings=Class.forName("com.arman.bank.sso.SsoRpcResources$Settings");
  if(!digest(bridge).equals(digest(settings)))throw new IllegalStateException();
  boolean bridgeAccepted=false,settingsAccepted=false;int policies=0;
  Method validate=bridge.getDeclaredMethod("validateConfiguration");validate.setAccessible(true);
  try{validate.invoke(null);bridgeAccepted=true;}catch(InvocationTargetException failure){if(!(failure.getCause() instanceof IllegalArgumentException))throw failure;}
  Method from=settings.getDeclaredMethod("from",Map.class);from.setAccessible(true);
  try {
   Object value=from.invoke(null,new HashMap<String,String>(System.getenv()));settingsAccepted=true;
   Method methods=Class.forName("com.arman.bank.sso.SsoRpcResources").getDeclaredMethod("clientPolicies",settings);methods.setAccessible(true);
   policies=((Map<?,?>)methods.invoke(null,value)).size();
  }catch(InvocationTargetException failure){if(!(failure.getCause() instanceof IllegalArgumentException))throw failure;}
  System.out.println("{\"bridge_accepted\":"+bridgeAccepted+",\"settings_accepted\":"+settingsAccepted+",\"method_policy_count\":"+policies+",\"production_jar_sha256\":\""+digest(settings)+"\"}");
 }catch(Throwable failure){System.out.println("{\"status\":\"PRODUCTION_SETTINGS_PROBE_FAILED\"}");System.exit(2);}}
}
"""

def production_settings_regression(java,classpath,shared_directory):
 """No network or Gradle. Calls real compiled production parsers, not ports.

 Only TLS paths are rebased to the generated synthetic bind-source files.
 The Windows-JDK/WSL combination uses a caller-owned shared temporary directory
 for these PUBLIC DUMMY store bytes and the public reflection-only Java source.
 No generated keys, credentials, environment values or stderr are printed/saved.
 """
 if os.name!='posix':raise RuntimeError('POSIX fixture generation required')
 jar=P.ROOT/'sso-service/provider/build/libs/armoney-keycloak-provider-0.1.0-isolated.jar'
 if not jar.is_file():raise RuntimeError('Existing checked provider archive required')
 expected=hashlib.sha256(jar.read_bytes()).hexdigest()
 with tempfile.TemporaryDirectory() as private_temp,tempfile.TemporaryDirectory(prefix='settings-probe-',dir=shared_directory) as public_temp:
  test=ProfileTests();profile,_=test.build(Path(private_temp))
  generated=dict(profile.model['services']['sso-service']['environment']);env=dict(generated)
  def input_hash(values):return hashlib.sha256(json.dumps(values,sort_keys=True,separators=(',',':')).encode()).hexdigest()
  if env.get('ARMONEY_VERIFICATION_ENABLED')!='true' or env.get('ARMONEY_LOGIN_PROOF_ENABLED')!='true':raise AssertionError('Generated Full mode differs')
  target=Path(public_temp);program=target/'SettingsProbe.java';program.write_text(SETTINGS_PROBE)
  windows=java.lower().endswith('.exe')
  def native(path):return subprocess.check_output(['wslpath','-w',str(path)],text=True).strip() if windows else str(path)
  mounts={mount['target']:Path(mount['source']) for mount in profile.model['services']['sso-service']['volumes']}
  for key in ('RPC_TLS_KEYSTORE_LOCATION','RPC_TLS_TRUSTSTORE_LOCATION'):
   source=mounts[env[key]];rebased=target/source.name;rebased.write_bytes(source.read_bytes());rebased.chmod(0o600);env[key]=native(rebased)
  tls_names={'RPC_TLS_KEYSTORE_LOCATION','RPC_TLS_TRUSTSTORE_LOCATION'}
  if set(env)!=set(generated) or any(env[key]!=generated[key] for key in env if key not in tls_names):raise AssertionError('Generated environment changed beyond TLS path rebase')
  cp_files={}
  for entry in classpath.split(';' if windows else ':'):
   path=Path(subprocess.check_output(['wslpath','-u',entry],text=True).strip()) if windows else Path(entry)
   if not path.is_file() or path.name in cp_files:raise RuntimeError('Exact cached classpath jar inventory required')
   cp_files[path.name]=hashlib.sha256(path.read_bytes()).hexdigest()
  cases=(('mixed_hosts',{'AUTH_PRIMARY_GRPC_TARGET':'sso-auth-peer:9090'},True,False,0),
         ('technical_http_pair',{'ARMONEY_AUTH_BRIDGE_URL':'http://sso-auth-peer:8080','AUTH_PRIMARY_GRPC_TARGET':'sso-auth-peer:9090'},False,False,0),
         ('coherent_auth_pair',{},True,True,7))
  results=[]
  for name,changes,bridge,settings,policies in cases:
   environment={k:v for k,v in os.environ.items() if k not in ('JAVA_TOOL_OPTIONS','JDK_JAVA_OPTIONS','_JAVA_OPTIONS','CLASSPATH')};environment.update(env);environment.update(changes)
   if windows:
    for key in ('JAVA_TOOL_OPTIONS','JDK_JAVA_OPTIONS','_JAVA_OPTIONS'):environment[key]=''
    environment['WSLENV']=':'.join((*env.keys(),'JAVA_TOOL_OPTIONS','JDK_JAVA_OPTIONS','_JAVA_OPTIONS'))
   result=subprocess.run([java,'-cp',classpath,native(program)],env=environment,capture_output=True,text=True,timeout=30)
   if result.returncode:raise RuntimeError('Production parser probe unavailable; private diagnostics withheld')
   value=json.loads(result.stdout)
   if value!={'bridge_accepted':bridge,'settings_accepted':settings,'method_policy_count':policies,'production_jar_sha256':expected}:raise AssertionError('Actual production parser regression failed')
   actual_input=dict(env);actual_input.update(changes)
   results.append({'case':name,'input_sha256':input_hash(actual_input),**value})
  print(json.dumps({'status':'PRODUCTION_CONFIGURATION_REGRESSION_PASSED','cases':results,'jdk_major':21,'provider_archive_sha256':expected,'classpath_jars_sha256':cp_files,'generated_environment_sha256':input_hash(generated),'rebased_environment_sha256':input_hash(env),'profile_source_sha256':hashlib.sha256(Path(P.__file__).read_bytes()).hexdigest(),'probe_source_sha256':hashlib.sha256(SETTINGS_PROBE.encode()).hexdigest(),'tls_path_rebase_only':True,'runtime_verified':False,'business_verified':False},separators=(',',':')))

if __name__=='__main__':
 if len(sys.argv)==5 and sys.argv[1]=='--production-settings':
  classpath=base64.b64decode(sys.argv[3][7:],validate=True).decode() if sys.argv[3].startswith('base64:') else sys.argv[3]
  production_settings_regression(sys.argv[2],classpath,sys.argv[4])
 else:unittest.main()
