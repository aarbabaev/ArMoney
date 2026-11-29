#!/usr/bin/env python3
"""Transform a complete private `docker compose config --format json` model.
Never prints configuration or accepts an unresolved Compose file.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
ROLES = {'app-gateway': ('gateway-g1', 'gateway-g2'),
         'auth-service': ('auth-a', 'auth-b'), 'user-service': ('user-a', 'user-b'),
         'wallet-service': ('wallet-a', 'wallet-b'), 'payment-service': ('payment-a', 'payment-b'),
         'ledger-service': ('ledger-a', 'ledger-b'),
         'ai-assistant-service': ('assistant-a', 'assistant-b')}
POOL_ROLES = ('AUTH', 'USER', 'WALLET', 'PAYMENT', 'LEDGER')


def protected(path, directory=False):
    """Require existing private canonical paths; Windows requires a protected DACL."""
    path = Path(path)
    if not path.is_absolute() or path != path.resolve(strict=True):
        raise ValueError('Canonical absolute existing private path required')
    for ancestor in (path, *path.parents):
        if ancestor.is_symlink() or (getattr(ancestor.stat(), 'st_file_attributes', 0) & 1024):
            raise ValueError('Symlink/reparse paths forbidden')
    if path == ROOT or ROOT in path.parents:
        raise ValueError('Private paths must be outside the checkout')
    if path.is_dir() != directory:
        raise ValueError('Unexpected private path type')
    if os.name == 'nt':
        # SID allowlist avoids localized account names; no ACL mutation here.
        script = '$a=Get-Acl -LiteralPath $env:ARMONEY_PRIVATE_PATH; if(!$a.AreAccessRulesProtected){exit 2}; $me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value; $owner=$a.GetOwner([Security.Principal.SecurityIdentifier]).Value; if($owner -notin @($me,"S-1-5-18","S-1-5-32-544")){exit 4}; foreach($r in $a.Access){$s=$r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value; if($r.AccessControlType -eq "Allow" -and $s -notin @($me,"S-1-5-18","S-1-5-32-544")){exit 3}}'
        subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command', script],
                       env={**os.environ, 'ARMONEY_PRIVATE_PATH': str(path)}, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    elif stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise ValueError('Private path must deny group/other permissions')
    return path


def bind(source, target):
    return {'type': 'bind', 'source': str(source), 'target': target,
            'read_only': True, 'bind': {'create_host_path': False}}


def transform(model, credentials, pair_keys, edge_variant, tls_passwords=None):
    result = copy.deepcopy(model)
    services = result.get('services', {})
    if any(name not in services for name in (*ROLES, 'sso-service', 'edge')):
        raise ValueError('Full private-RPC, SSO, assistant and edge model required')
    if any(alias in services for names in ROLES.values() for alias in names):
        raise ValueError('Already replicated or conflicting service model')
    if len(set(pair_keys.values())) != 4 or any(len(v) < 32 for v in pair_keys.values()):
        raise ValueError('Four independent purpose keys of at least 32 characters required')
    existing = set()
    for service in services.values():
        existing.update(v for v in service.get('environment', {}).values() if isinstance(v, str))
    if existing.intersection(pair_keys.values()):
        raise ValueError('Replica purpose keys must be independent of existing credentials')
    # Retain original names for dependency references and singleton purpose targets.
    # The explicit aliases carry both endpoint pools and certificate SAN identities.
    for role, aliases in ROLES.items():
        original = services[role]
        env = original.get('environment', {})
        if env.get('INTERNAL_RPC_TRANSPORT') != 'grpc' or env.get('INTERNAL_GRPC_ENABLED') != 'true':
            raise ValueError('All replicated roles require enabled private gRPC')
        if not isinstance(original.get('networks'), dict) or 'bank' not in original['networks']:
            raise ValueError('Resolved bank network mapping required')
        if original.get('container_name') or original.get('network_mode') or original.get('deploy', {}).get('replicas', 1) != 1:
            raise ValueError('Unsupported fixed container/network/scale selection')
        # Unknown bind data is preserved; named writable application volumes require review.
        if any(v.get('type') == 'volume' for v in original.get('volumes', [])):
            raise ValueError('Replicated applications may not have writable named data volumes')
        secondary = copy.deepcopy(original)
        secondary.pop('ports', None)
        secondary.pop('hostname', None)
        services[aliases[1]] = secondary
        for index, service in enumerate((original, secondary)):
            alias = aliases[index]
            service['networks']['bank'] = copy.deepcopy(service['networks']['bank'] or {})
            if index == 0:
                primary_aliases = service['networks']['bank'].get('aliases', [])
                service['networks']['bank']['aliases'] = list(dict.fromkeys([*primary_aliases, alias]))
            else:
                # Explicit aliases in the selected model belong to the primary.
                # Never let the secondary answer purpose-pinned DNS identities,
                # including aliases on a second shared application network.
                for network, settings in service['networks'].items():
                    if isinstance(settings, dict):
                        settings.pop('aliases', None)
                service['networks']['bank']['aliases'] = [alias]
            environment = service['environment']
            if tls_passwords:
                environment.update(tls_passwords)
                if role == 'ai-assistant-service':
                    environment['RPC_TLS_KEY_PASSWORD'] = tls_passwords['RPC_TLS_KEYSTORE_PASSWORD']
            environment['INTERNAL_RPC_BALANCING_ENABLED'] = 'true'
            for pool in POOL_ROLES:
                if pool + '_GRPC_TARGET' in environment:
                    targets = ROLES[pool.lower() + '-service']
                    environment[pool + '_GRPC_TARGETS'] = ','.join(a + ':9090' for a in targets)
            if role == 'auth-service':
                environment['AUTH_REPLICA_ROLE'] = 'primary' if index == 0 else 'secondary'
            if role in ('app-gateway', 'ai-assistant-service'):
                suffix = str(index + 1)
                environment['GATEWAY_ASSISTANT_KEY'] = pair_keys['forward' + suffix]
                environment['ASSISTANT_GATEWAY_KEY'] = pair_keys['callback' + suffix]
                if role == 'app-gateway':
                    environment['ASSISTANT_GRPC_TARGET'] = ROLES['ai-assistant-service'][index] + ':9090'
                    environment['ASSISTANT_URL'] = 'http://' + ROLES['ai-assistant-service'][index] + ':8080'
                else:
                    environment['GATEWAY_GRPC_TARGET'] = ROLES['app-gateway'][index] + ':9090'
                    environment['GATEWAY_URL'] = 'http://' + ROLES['app-gateway'][index] + ':8080'
            mounts = service.get('volumes', [])
            targets = {'/run/armoney-rpc/keystore.p12', '/run/armoney-rpc/truststore.p12'}
            if {v['target'] for v in mounts}.intersection(targets) != targets:
                raise ValueError('Individual existing private-RPC mounts required')
            service['volumes'] = [v for v in mounts if v['target'] not in targets]
            for filename in ('keystore.p12', 'truststore.p12'):
                service['volumes'].append(bind(credentials / alias / filename, '/run/armoney-rpc/' + filename))
    # Nonreplicated SSO remains a singleton but trusts the new replica CA.
    sso = services['sso-service']
    if tls_passwords:
        sso['environment'].update(tls_passwords)
    targets = {'/run/armoney-rpc/keystore.p12', '/run/armoney-rpc/truststore.p12'}
    sso['volumes'] = [v for v in sso.get('volumes', []) if v['target'] not in targets]
    for filename in ('keystore.p12', 'truststore.p12'):
        sso['volumes'].append(bind(credentials / 'sso-service' / filename, '/run/armoney-rpc/' + filename))
    edge = services['edge']
    selected = [v for v in edge.get('volumes', []) if v['target'] == '/etc/caddy/Caddyfile']
    if len(selected) != 1 or Path(selected[0].get('source', '')).name != edge_variant:
        raise ValueError('Edge variant must match the complete selected input model')
    edge['volumes'] = [v for v in edge.get('volumes', []) if v['target'] != '/etc/caddy/Caddyfile']
    edge['volumes'].append(bind(ROOT / 'infra/replicated-runtime' / edge_variant, '/etc/caddy/Caddyfile'))
    # Gateway host ingress would bypass the edge and its selected origin policy.
    services['app-gateway'].pop('ports', None)
    return result


def add_quota(model, directory):
    services = model['services']
    if 'redis-quota' in services or 'quota-admission' in model.get('networks', {}):
        raise ValueError('Quota namespace already selected')
    model.setdefault('networks', {})['quota-admission'] = {'internal': True}
    services['redis-quota'] = {
        'image': 'redis:8.10.3-alpine@sha256:7958cfbb9d152f87dadfbc89f1b0b15938f0b81ff8982feb327476f4911935c3',
        'user': '999:999', 'command': ['redis-server', '/run/quota/redis.conf'],
        'read_only': True, 'tmpfs': ['/tmp'], 'cap_drop': ['ALL'],
        'security_opt': ['no-new-privileges:true'], 'mem_limit': '128m',
        'networks': {'quota-admission': None},
        'volumes': [bind(ROOT / 'infra/replicated-runtime/redis.conf', '/run/quota/redis.conf'),
                    bind(directory / 'users.acl', '/run/quota/users.acl')] +
                   [bind(directory / 'redis-quota' / f, '/run/quota/' + f)
                    for f in ('certificate.crt', 'key.pem', 'ca.crt')]}
    for name, identity in (('app-gateway', 'g1'), ('gateway-g2', 'g2')):
        service = services[name]
        role = 'gateway-' + identity
        service['networks']['quota-admission'] = None
        env = service['environment']
        env.update({'GATEWAY_REPLICATED': 'true', 'GATEWAY_INSTANCE_ID': identity,
                    'GATEWAY_QUOTA_REDIS_ENABLED': 'true',
                    'GATEWAY_QUOTA_REDIS_HOST': 'redis-quota',
                    'GATEWAY_QUOTA_REDIS_PORT': '6379',
                    'GATEWAY_QUOTA_REDIS_USERNAME': role})
        files = {'PASSWORD_FILE': ('secrets/' + role + '-password', 'password'),
                 'TLS_TRUSTSTORE_LOCATION': (role + '/truststore.p12', 'truststore.p12'),
                 'TLS_TRUSTSTORE_PASSWORD_FILE': ('secrets/truststore-password', 'truststore-password'),
                 'TLS_KEYSTORE_LOCATION': (role + '/keystore.p12', 'keystore.p12'),
                 'TLS_KEYSTORE_PASSWORD_FILE': ('secrets/keystore-password', 'keystore-password'),
                 'TLS_KEY_PASSWORD_FILE': ('secrets/keystore-password', 'keystore-password')}
        mounts = {}
        for suffix, (source, target) in files.items():
            env['GATEWAY_QUOTA_REDIS_' + suffix] = '/run/quota/' + target
            mounts[target] = bind(directory / source, '/run/quota/' + target)
        env['GATEWAY_QUOTA_OWNER_HMAC_KEY_FILE'] = '/run/quota/owner-hmac'
        mounts['owner-hmac'] = bind(directory / 'secrets/owner-hmac', '/run/quota/owner-hmac')
        service['volumes'].extend(mounts.values())
    return model


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', required=True, help='Private complete rendered JSON file; never stdout')
    parser.add_argument('--output', required=True, help='New external JSON file in an already protected directory')
    parser.add_argument('--credentials', required=True)
    parser.add_argument('--quota-credentials', required=True)
    parser.add_argument('--pair-keys', required=True, help='Private JSON: forward1, callback1, forward2, callback2')
    parser.add_argument('--source-revision', required=True)
    parser.add_argument('--edge-variant', choices=('Caddyfile', 'Caddyfile.web', 'Caddyfile.migration', 'Caddyfile.web-migration'), required=True)
    args = parser.parse_args()
    if len(args.source_revision) != 40 or any(c not in '0123456789abcdef' for c in args.source_revision):
        raise ValueError('Exact source SHA required')
    source = protected(args.input)
    keys = protected(args.pair_keys)
    credentials = protected(args.credentials, True)
    quota = protected(args.quota_credentials, True)
    output = Path(args.output)
    parent = protected(output.parent, True)
    if not output.is_absolute() or output.name in ('', '.', '..') or output.exists() or output.is_symlink():
        raise ValueError('New absolute external output required')
    if parent == ROOT or ROOT in parent.parents:
        raise ValueError('Private output must be outside the checkout')
    raw = source.read_bytes()
    tls_passwords = {
        'RPC_TLS_KEYSTORE_PASSWORD': protected(credentials / 'secrets/keystore-password').read_text().strip(),
        'RPC_TLS_TRUSTSTORE_PASSWORD': protected(credentials / 'secrets/truststore-password').read_text().strip()}
    if any(len(v) < 32 for v in tls_passwords.values()) or len(set(tls_passwords.values())) != 2:
        raise ValueError('Independent replica TLS passwords required')
    for alias in (*[a for names in ROLES.values() for a in names], 'sso-service'):
        for filename in ('keystore.p12', 'truststore.p12'):
            protected(credentials / alias / filename)
    model = transform(json.loads(raw), credentials, json.loads(keys.read_text()), args.edge_variant, tls_passwords)
    for role in ('redis-quota', 'gateway-g1', 'gateway-g2'):
        for filename in (('certificate.crt', 'key.pem', 'ca.crt') if role == 'redis-quota' else ('keystore.p12', 'truststore.p12')):
            protected(quota / role / filename)
    for filename in ('gateway-g1-password', 'gateway-g2-password', 'keystore-password', 'truststore-password', 'owner-hmac'):
        protected(quota / 'secrets' / filename)
    protected(quota / 'users.acl')
    model = add_quota(model, quota)
    # Source/config custody contains only hashes; the complete result is private.
    labels = model['services']['edge'].setdefault('labels', {})
    labels['io.armoney.replica.source-revision'] = args.source_revision
    labels['io.armoney.replica.input-sha256'] = hashlib.sha256(raw).hexdigest()
    data = json.dumps(model, indent=2).encode() + b'\n'
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as handle:
        handle.write(data)
    if os.name == 'nt':
        # A restrictive parent protects creation; freeze the inherited rules on
        # the new file so later parent ACL edits cannot silently broaden it.
        subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command',
            '$a=Get-Acl -LiteralPath $env:ARMONEY_PRIVATE_PATH; $a.SetAccessRuleProtection($true,$true); Set-Acl -LiteralPath $env:ARMONEY_PRIVATE_PATH -AclObject $a'],
            env={**os.environ, 'ARMONEY_PRIVATE_PATH': str(output)}, check=True,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    protected(output)
    print('Private replicated model written; runtime acceptance remains required.')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError, KeyError, TypeError):
        print('Replicated runtime rendering rejected; check protected inputs and supported topology.', file=sys.stderr)
        sys.exit(2)
