#!/usr/bin/env python3
"""Offline topology/parity checks; does not operate a Docker daemon."""
import copy
import importlib.util
from pathlib import Path
import unittest
spec = importlib.util.spec_from_file_location('renderer', Path(__file__).with_name('render-replicated-runtime.py'))
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


def fixture():
    services = {}
    for role in r.ROLES:
        services[role] = {'environment': {'INTERNAL_RPC_TRANSPORT': 'grpc', 'INTERNAL_GRPC_ENABLED': 'true',
            'DB_URL': 'owning-' + role, 'MANAGED_AUTHORITY_ENABLED': 'true', 'AUTH_PRIMARY_GRPC_TARGET': 'auth-service:9090',
            'USER_PRIMARY_GRPC_TARGET': 'user-service:9090', 'AUTH_GRPC_TARGET': 'auth-service:9090',
            'KAFKA_SSL_KEYSTORE_LOCATION': '/run/kafka/keystore.p12'},
            'networks': {'bank': None, 'owning-data': None}, 'ports': [{'target': 8080}],
            'volumes': [r.bind('/old/' + f, '/run/armoney-rpc/' + f) for f in ('keystore.p12', 'truststore.p12')]}
    services['sso-service'] = copy.deepcopy(services['auth-service'])
    services['edge'] = {'volumes': [r.bind('/source/infra/edge/Caddyfile.web-migration', '/etc/caddy/Caddyfile')], 'environment': {'MIGRATION_EDGE_TO_GATEWAY_KEY': 'private'}}
    return {'services': services, 'volumes': {'owning-db': {}}, 'networks': {'bank': {}, 'owning-data': {}}}


class ReplicatedRuntime(unittest.TestCase):
    def render(self, model=None):
        return r.transform(model or fixture(), Path('/private/new'), {n: str(i)*32 for i,n in enumerate(('forward1','callback1','forward2','callback2'),1)}, 'Caddyfile.web-migration')

    def test_environment_parity_and_primary_pins(self):
        before = fixture()
        after = self.render(before)
        allowed = {'INTERNAL_RPC_BALANCING_ENABLED','AUTH_GRPC_TARGETS','AUTH_REPLICA_ROLE','GATEWAY_ASSISTANT_KEY','ASSISTANT_GATEWAY_KEY','ASSISTANT_GRPC_TARGET','ASSISTANT_URL','GATEWAY_GRPC_TARGET','GATEWAY_URL'}
        for role, aliases in r.ROLES.items():
            for name in (role, aliases[1]):
                env = after['services'][name]['environment']
                self.assertEqual({k:v for k,v in before['services'][role]['environment'].items() if k not in allowed}, {k:v for k,v in env.items() if k not in allowed})
                self.assertEqual('auth-service:9090', env['AUTH_PRIMARY_GRPC_TARGET'])
                self.assertEqual('user-service:9090', env['USER_PRIMARY_GRPC_TARGET'])
                self.assertEqual(before['services'][role]['networks']['owning-data'], after['services'][name]['networks']['owning-data'])
            self.assertNotIn('ports', after['services'][aliases[1]])
        self.assertEqual(before['volumes'], after['volumes'])
        self.assertEqual('primary', after['services']['auth-service']['environment']['AUTH_REPLICA_ROLE'])
        self.assertEqual('secondary', after['services']['auth-b']['environment']['AUTH_REPLICA_ROLE'])
        self.assertEqual(before, fixture())

    def test_custom_primary_aliases_and_pins_are_not_shared(self):
        before = fixture()
        for role, pin in [('auth-service','auth-primary'),('user-service','user-primary')]:
            before['services'][role]['networks']['bank'] = {'aliases':[pin,pin], 'priority':10}
            before['services'][role]['networks']['owning-data'] = {'aliases':[pin+'-private'], 'priority':5}
        for service in before['services'].values():
            if 'environment' in service:
                service['environment']['AUTH_PRIMARY_GRPC_TARGET'] = 'auth-primary:9090'
                service['environment']['USER_PRIMARY_GRPC_TARGET'] = 'user-primary:9090'
        after = self.render(before)
        for role, pin in [('auth-service','auth-primary'),('user-service','user-primary')]:
            primary, secondary = r.ROLES[role]
            self.assertEqual([pin,primary],after['services'][role]['networks']['bank']['aliases'])
            self.assertEqual([secondary],after['services'][secondary]['networks']['bank']['aliases'])
            self.assertEqual({'aliases':[pin+'-private'],'priority':5},after['services'][role]['networks']['owning-data'])
            self.assertEqual({'priority':5},after['services'][secondary]['networks']['owning-data'])
        for service in after['services'].values():
            if 'environment' in service and 'AUTH_PRIMARY_GRPC_TARGET' in service['environment']:
                self.assertEqual('auth-primary:9090', service['environment']['AUTH_PRIMARY_GRPC_TARGET'])
                self.assertEqual('user-primary:9090', service['environment']['USER_PRIMARY_GRPC_TARGET'])
        self.assertEqual(['auth-primary','auth-primary'],before['services']['auth-service']['networks']['bank']['aliases'])

    def test_fixed_assistant_pairs(self):
        model = self.render()['services']
        for gateway, assistant, suffix in [('app-gateway','ai-assistant-service','1'), ('gateway-g2','assistant-b','2')]:
            self.assertEqual(model[gateway]['environment']['GATEWAY_ASSISTANT_KEY'], model[assistant]['environment']['GATEWAY_ASSISTANT_KEY'])
            self.assertEqual('gateway-g'+suffix+':9090', model[assistant]['environment']['GATEWAY_GRPC_TARGET'])

    def test_tls_store_passwords_move_together(self):
        passwords={'RPC_TLS_KEYSTORE_PASSWORD':'k'*64,'RPC_TLS_TRUSTSTORE_PASSWORD':'t'*64}
        model=r.transform(fixture(),Path('/private/new'),{n:str(i)*32 for i,n in enumerate(('forward1','callback1','forward2','callback2'),1)},'Caddyfile.web-migration',passwords)
        for name in ('app-gateway','gateway-g2','auth-service','auth-b','sso-service','assistant-b'):
            self.assertEqual('k'*64,model['services'][name]['environment']['RPC_TLS_KEYSTORE_PASSWORD'])
        self.assertEqual('k'*64,model['services']['assistant-b']['environment']['RPC_TLS_KEY_PASSWORD'])

    def test_quota_separation_and_bounds(self):
        model=r.add_quota(self.render(), Path('/private/quota'))
        quota=model['services']['redis-quota']
        self.assertNotIn('ports',quota)
        self.assertEqual('128m',quota['mem_limit'])
        self.assertEqual({'quota-admission':None},quota['networks'])
        for name, identity in [('app-gateway','g1'),('gateway-g2','g2')]:
            env=model['services'][name]['environment']
            self.assertEqual(identity,env['GATEWAY_INSTANCE_ID'])
            self.assertEqual('gateway-'+identity,env['GATEWAY_QUOTA_REDIS_USERNAME'])
        self.assertNotIn('quota-admission',model['services']['assistant-b']['networks'])

    def test_rejects_unreviewed_named_application_volume(self):
        model=fixture(); model['services']['auth-service']['volumes'].append({'type':'volume','source':'other','target':'/data'})
        with self.assertRaises(ValueError): self.render(model)

    def test_rejects_mismatched_ingress_selection(self):
        model = fixture()
        model['services']['edge']['volumes'][0]['source'] = '/other/Caddyfile'
        with self.assertRaises(ValueError): self.render(model)

    def test_edge_preserves_filters_and_disables_retries(self):
        for original in (r.ROOT/'infra/edge').glob('Caddyfile*'):
            text=(r.ROOT/'infra/replicated-runtime'/original.name).read_text()
            self.assertNotIn('reverse_proxy app-gateway:8080', text)
            self.assertIn('lb_try_duration 0s', text)
            for line in original.read_text().splitlines():
                if any(word in line for word in ('@oidc','@migration','header_up','expression','respond 404','@internal','@blockedSso')):
                    self.assertIn(line, text)

if __name__ == '__main__': unittest.main()
