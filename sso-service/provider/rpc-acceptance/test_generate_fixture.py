"""Synthetic bundle tests only. No Java keytool, Docker, database or service operation."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('rpc_fixture_generator', HERE / 'generate-fixture.py')
G = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(G)


class BundleTests(unittest.TestCase):
    def test_historical_disabled_migration_removes_exact_production_settings_only(self):
        keys=('MIGRATION_PUBLIC_ORIGIN', 'MIGRATION_EDGE_TO_GATEWAY_KEY', 'MIGRATION_GATEWAY_TO_AUTH_KEY', 'MIGRATION_LEGACY_AUTHORIZATION_ENDPOINT', 'MIGRATION_LEGACY_CLIENT_ID', 'MIGRATION_MANAGED_AUTHORIZATION_ENDPOINT', 'MIGRATION_MANAGED_CLIENT_ID')
        normal=G.environment(G.material(self.receipts())['gateway.env'])
        historical=G.environment(G.material(self.receipts(),historical=True)['gateway.env'])
        self.assertEqual(normal['GATEWAY_MIGRATION_BROWSER_ENABLED'],'true')
        self.assertEqual(historical['GATEWAY_MIGRATION_BROWSER_ENABLED'],'false')
        for key in keys:self.assertIn(key,normal);self.assertNotIn(key,historical)
        self.assertEqual({key:value for key,value in normal.items() if key not in keys and key!='GATEWAY_MIGRATION_BROWSER_ENABLED'}.keys(),
                         {key:value for key,value in historical.items() if key!='GATEWAY_MIGRATION_BROWSER_ENABLED'}.keys())
        production=(HERE.parents[2]/'app-gateway/src/main/java/com/arman/bank/appgateway/MigrationBrowserConfiguration.java').read_text()
        section=production.split('var names = List.of(',1)[1].split(');',1)[0]
        import re
        self.assertEqual(tuple(re.findall(r'"([A-Z_]+)"',section)),keys)

    def test_historical_mode_uses_actual_auth_and_independent_notice_authorities(self):
        output=G.material(self.receipts(),historical=True)
        manifest=G.strict(output['manifest.json'])
        self.assertEqual(manifest['historical'],{'configuration':'historical.json'})
        self.assertNotIn('packaged_victim',manifest)
        auth=G.environment(output['auth.env']);provider=G.environment(output['sso.env'])
        controller=G.environment(output['controller.env'])
        self.assertEqual(provider['AUTH_PRIMARY_GRPC_TARGET'],'auth-backend:9090')
        self.assertEqual(provider['ARMONEY_HISTORICAL_LOGIN_NOTICE_ENABLED'],'true')
        self.assertEqual(auth['AUTH_HISTORICAL_LOGIN_NOTIFICATIONS_ENABLED'],'true')
        for flag in ('AUTH_MANAGED_BANKING_ENABLED','AUTH_SSO_CODE_INTENT_STAGE_ENABLED','AUTH_SSO_CODE_INTENT_CONFIRMATION_ENABLED'):
            self.assertEqual(auth[flag],'false')
        for flag in ('ARMONEY_LOGIN_PROOF_ENABLED','ARMONEY_VERIFICATION_ENABLED','ARMONEY_CODE_SESSION_OBSERVATION_ENABLED'):
            self.assertEqual(provider[flag],'false')
        self.assertEqual(controller['AUTH_PRODUCTION_ACCEPTANCE_HISTORICAL_NOTICE_ENABLED'],'true')
        secrets=[auth['AUTH_HISTORICAL_NOTICE_CURRENT_KEY'],provider['ARMONEY_NOTICE_CONTACT_CURRENT_KEY'],
            provider['SSO_TO_AUTH_NOTICE_CANDIDATE_KEY'],provider['AUTH_TO_SSO_NOTICE_CONTACT_KEY']]
        self.assertEqual(len(set(secrets)),4)
        self.assertEqual(G.strict(provider['ARMONEY_HISTORICAL_NOTICE_SOURCES'])[0]['purpose'],'LEGACY_STOCK')
        self.assertEqual(controller['INTERNAL_GRPC_ENABLED'],'true')
        for role in (auth,controller):
            self.assertFalse(set(role).intersection(('ARMONEY_SSO_MANAGED_PAIRS','ARMONEY_SSO_LEGACY_PAIRS','AUTH_MANAGED_BANKING_KEY_ID','AUTH_MANAGED_BANKING_KEY','AUTH_MANAGED_BANKING_PREVIOUS_KEYS')))
        edge=output['Caddyfile'].decode('ascii')
        for operation in ('bind','observe-token','outcomes'):
            self.assertIn('handle /fixture/historical-login-notice/v1/'+operation+' {',edge)
        self.assertNotIn('handle /fixture/historical-login-notice/*',edge)
        self.assertNotIn('/fixture/historical-login-notice/',G.material(self.receipts())['Caddyfile'].decode('ascii'))
        self.assertNotIn('historical',G.strict(G.material(self.receipts())['manifest.json']))
        with self.assertRaises(ValueError):G.material(self.receipts(),historical=True,packaged_tls=True)
    def test_packaged_tls_is_explicit_and_never_injects_private_ca(self):
        ordinary=G.material(self.receipts())
        self.assertNotIn('packaged_tls_modes',G.strict(ordinary['manifest.json']))
        self.assertNotIn('.packaged-pki.properties',ordinary)
        self.assertNotIn('packaged-victim.json',ordinary)
        self.assertNotIn('controller-packaged.env',ordinary)
        extra=G.material(self.receipts(),packaged_tls=True)
        manifest=G.strict(extra['manifest.json'])
        modes=manifest['packaged_tls_modes']
        self.assertEqual(set(modes),{'TRUSTED','MISSING_CLIENT_CERT','UNTRUSTED_CLIENT_CERT','WRONG_HOSTNAME'})
        original=dict(line.split('=',1) for line in extra['.pki.properties'].decode().splitlines())
        additional=dict(line.split('=',1) for line in extra['.packaged-pki.properties'].decode().splitlines())
        self.assertEqual(set(additional),{'ca_password','store_password','trust_password'})
        self.assertEqual(len(set(original.values())|set(additional.values())),22)
        for mode,files in modes.items():
            self.assertEqual(set(files),{'packaged-tls.properties','trust.p12','key.p12'})
            self.assertFalse(any('ca.' in source or source.startswith('.') for source in files.values()))
            settings=dict(line.split('=',1) for line in extra[files['packaged-tls.properties']].decode().splitlines())
            self.assertEqual(set(settings),{'mode','trust_password','key_password'})
            self.assertEqual(settings['mode'],mode)
            if mode=='UNTRUSTED_CLIENT_CERT':
                self.assertEqual(files['trust.p12'],'packaged-untrusted-trust.p12')
                self.assertEqual(files['key.p12'],'packaged-untrusted-key.p12')
                self.assertEqual(settings['key_password'],additional['store_password'])
                self.assertEqual(settings['trust_password'],additional['trust_password'])
            else:
                self.assertEqual(files['key.p12'],'rpc-probe-key.p12')
                self.assertEqual(settings['key_password'],original['rpc-probe.store_password'])
                self.assertEqual(settings['trust_password'],original['rpc-probe.trust_password'])
        self.assertEqual(len(original),19)
        with self.assertRaises(ValueError):G.material(self.receipts(),packaged_tls='true')
    def test_packaged_victim_is_distinct_fixed_scope_without_mutating_baseline(self):
        output=G.material(self.receipts(),packaged_tls=True)
        baseline=G.strict(output['acceptance.json']);migration=G.strict(output['migration.json'])
        victim=G.strict(output['packaged-victim.json'])
        self.assertEqual(set(victim),set(baseline))
        self.assertEqual(victim['username'],'+971501234569')
        self.assertEqual(victim['email'],'packaged-victim@fixture.test')
        for key in ('username','email','password'):
            self.assertNotEqual(victim[key],baseline[key]);self.assertNotEqual(victim[key],migration[key])
        for key in baseline:
            if key not in ('username','email','password','first_name','last_name'):self.assertEqual(victim[key],baseline[key])
        original=G.environment(output['controller.env']);selected=G.environment(output['controller-packaged.env'])
        differences={key for key in set(original)|set(selected) if original.get(key)!=selected.get(key)}
        self.assertEqual(differences,{'AUTH_PRODUCTION_ACCEPTANCE_USERNAME','AUTH_PRODUCTION_ACCEPTANCE_EMAIL','AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_ENABLED','AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_TARGETS'})
        self.assertEqual(original['AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_ENABLED'],'true')
        self.assertEqual(json.loads(original['AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_TARGETS']),[{'username':baseline['username'],'email':baseline['email']},{'username':victim['username'],'email':victim['email']}])
        for filename in ('controller-migration.env',):
            self.assertNotIn('AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_TARGETS',G.environment(output[filename]))
        self.assertNotIn('AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_TARGETS',G.environment(G.material(self.receipts())['controller.env']))
        self.assertEqual(selected['AUTH_PRODUCTION_ACCEPTANCE_USERNAME'],victim['username'])
        self.assertEqual(selected['AUTH_PRODUCTION_ACCEPTANCE_EMAIL'],victim['email'])
        manifest=G.strict(output['manifest.json'])
        self.assertEqual(manifest['packaged_victim'],{'configuration':'packaged-victim.json','controller_environment':'controller-packaged.env'})
        self.assertEqual(manifest['inject']['tools']['packaged-victim.json'],'packaged-victim.json')
        self.assertFalse(any(key in victim for key in ('access_token','refresh_token','session','identity_id','owner_id')))
    def receipts(self):
        return {'version': 1, 'source_revision': 'c' * 40, 'source_archive_sha256': 'b' * 64,
                'roles': {role: {'id': 'sha256:' + 'a' * 64, 'source_sha256': 'b' * 64} for role in G.BUILT}}

    def test_only_complete_root_built_immutable_receipts_are_accepted(self):
        value = self.receipts()
        self.assertEqual(G.image_receipts(value), value)
        value['roles']['SSO']['id'] = 'local-provider:latest'
        with self.assertRaises(ValueError):
            G.image_receipts(value)

    def test_every_role_must_match_one_head_archive_digest(self):
        value = self.receipts()
        value['roles']['USER']['source_sha256'] = 'd' * 64
        with self.assertRaises(ValueError):
            G.image_receipts(value)
        value = self.receipts()
        value['source_revision'] = 'main'
        with self.assertRaises(ValueError):
            G.image_receipts(value)

    def test_fresh_synthetic_bundle_preserves_authority_and_runtime_matrix(self):
        with patch.object(G.subprocess, 'run') as process:
            output = G.material(self.receipts())
            auth = G.environment(output['auth.env'])
            provider = G.environment(output['sso.env'])
            self.assertEqual(auth['INTERNAL_GRPC_ENABLED'], 'true')
            self.assertEqual(auth['INTERNAL_RPC_TRANSPORT'], 'http')
            secondary = G.environment(output['auth-secondary.env'])
            self.assertEqual(secondary['AUTH_REPLICA_ROLE'], 'secondary')
            for key in ('DB_URL', 'INTERNAL_AUTH_KEY'):
                self.assertEqual(secondary[key], auth[key])
            self.assertNotEqual(secondary['RPC_TLS_KEYSTORE_PASSWORD'], auth['RPC_TLS_KEYSTORE_PASSWORD'])
            self.assertEqual(provider['INTERNAL_RPC_TRANSPORT'], 'grpc')
            self.assertNotIn('KC_TRUSTSTORE_PATHS',provider)
            manifest=G.strict(output['manifest.json'])
            self.assertEqual(manifest['inject']['sso-service']['ca.crt'],'ca.crt')
            self.assertEqual(provider['AUTH_PRIMARY_GRPC_TARGET'], 'auth-service:9090')
            self.assertEqual(provider['ARMONEY_AUTH_BRIDGE_URL'], 'http://auth-service:8080')
            self.assertEqual(auth['AUTH_SSO_LOGIN_PROOF_ENABLED'], 'false')
            self.assertEqual(provider['ARMONEY_LOGIN_PROOF_ENABLED'], 'true')
            self.assertNotIn('INTERNAL_AUTH_KEY', provider)
            self.assertNotIn('GITHUB_ACTIONS', G.environment(output['driver.env']))
            self.assertNotIn('RPC_TLS_KEY_PASSWORD', auth)
            self.assertNotEqual(auth['RPC_TLS_KEYSTORE_PASSWORD'], auth['RPC_TLS_TRUSTSTORE_PASSWORD'])
            self.assertEqual(G.environment(output['controller.env'])['PORT'], '8092')
            process.assert_not_called()

    def test_historical_cutover_and_private_jdk_trust_are_explicit(self):
        output=G.material(self.receipts())
        old=G.environment(output['auth-historical.env'])
        self.assertEqual(old['AUTH_MANAGED_BANKING_ENABLED'],'false')
        for key in ('ARMONEY_SSO_MANAGED_PAIRS','ARMONEY_SSO_LEGACY_PAIRS','AUTH_MANAGED_BANKING_KEY_ID','AUTH_MANAGED_BANKING_KEY'):
            self.assertNotIn(key,old)
        native=G.strict(output['acceptance.json']);target=G.strict(output['migration.json'])
        self.assertNotEqual(native['username'],target['username'])
        self.assertNotEqual(native['email'],target['email'])
        selected=G.environment(output['auth-migration.env'])
        self.assertEqual(selected['JAVA_OPTS'],'@/run/armoney-rpc/http-trust.args')
        controller=G.environment(output['controller-migration.env'])
        self.assertEqual(controller['INTERNAL_GRPC_ENABLED'],'false')
        self.assertEqual(controller['INTERNAL_RPC_TRANSPORT'],'grpc')
        self.assertEqual(controller['SSO_GRPC_TARGET'],'sso-service:9090')
        self.assertNotEqual(controller['RPC_TLS_KEYSTORE_PASSWORD'],selected['RPC_TLS_KEYSTORE_PASSWORD'])
        self.assertIn(b'-Djavax.net.ssl.trustStorePassword=',output['auth-backend-http-trust.args'])
        self.assertNotIn('trustStorePassword',selected.get('JAVA_TOOL_OPTIONS',''))
        manifest=G.strict(output['manifest.json'])
        self.assertEqual(manifest['inject']['production-controller']['key.p12'],'production-controller-key.p12')
        self.assertEqual(manifest['inject']['production-controller']['http-trust.args'],'production-controller-http-trust.args')

    def test_migration_edge_is_exact_and_strips_caller_authority(self):
        output=G.material(self.receipts())
        edge=output['Caddyfile'].decode('ascii')
        self.assertNotIn('@@MIGRATION_EDGE_KEY@@',edge)
        self.assertIn('request_header -X-ArMoney-Migration-*',edge)
        self.assertIn('header_up -Authorization',edge)
        self.assertIn('keepalive off',edge)
        self.assertIn('@migrationDenied path /migration /migration/*',edge)
        self.assertIn('handle @migrationDenied {\n    respond 404',edge)
        self.assertNotIn('handle /migration/*',edge)

    def test_tls_material_is_independent_between_roles_and_bundles(self):
        first, second = G.material(self.receipts()), G.material(self.receipts())
        for filename in ('auth.env', 'sso.env', 'peer.properties', 'probe.properties', '.pki.properties'):
            self.assertNotEqual(first[filename], second[filename])
        values = dict(line.split('=', 1) for line in first['.pki.properties'].decode().splitlines())
        roles={'auth-backend','auth-secondary','user-service','production-controller','sso-service','auth-service','rpc-probe','edge','smtp-sink'}
        self.assertEqual(set(G.ROLES),roles)
        self.assertEqual(set(values),{'ca_password'}|{role+'.'+kind for role in roles for kind in ('store_password','trust_password')})
        self.assertEqual(len(values), 19)
        self.assertEqual(len(set(values.values())), 19)
        old_values={key:value for key,value in values.items() if not key.startswith('smtp-sink.')}
        self.assertEqual(len(set(old_values.values())),17)
        self.assertTrue(set(old_values.values()).isdisjoint({values['smtp-sink.store_password'],values['smtp-sink.trust_password']}))

    def test_manifest_uses_only_reviewed_external_pins_and_private_leaf_files(self):
        output = G.material(self.receipts())
        manifest = G.strict(output['manifest.json'])
        plan = G.strict((HERE / 'image-plan.json').read_bytes())
        for role, reference in plan['external_images'].items():
            self.assertEqual(manifest['images'][role], reference)
        self.assertEqual(manifest['inject']['auth-backend']['key.p12'], 'auth-backend-key.p12')
        self.assertEqual(manifest['inject']['auth-service']['key.p12'], 'auth-service-key.p12')
        self.assertTrue(all('ca.p12' not in files.values() for files in manifest['inject'].values()))
        self.assertEqual(manifest['inject']['tools']['smtp-sink.crt'],'smtp-sink.crt')
        self.assertEqual(manifest['inject']['tools']['smtp-sink.key'],'smtp-sink.key')
        self.assertTrue(all('ca.p12' not in files.values() for files in manifest['inject'].values()))
        self.assertEqual(G.strict(output['acceptance.json'])['ca_file'], '/run/armoney-rpc/ca.crt')

    def test_duplicate_json_and_unsafe_property_encoding_are_rejected(self):
        with self.assertRaises(ValueError):
            G.strict('{"version":1,"version":1}')
        with self.assertRaises(ValueError):
            G.properties({'key': 'value\nINJECTED=secret'})


if __name__ == '__main__':
    unittest.main()
