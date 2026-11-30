#!/usr/bin/env python3
"""Offline adversarial custody tests. No Docker, network or usable credentials."""
import importlib.util
import hashlib
import io
import json
from pathlib import Path
import tempfile
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

SPEC = importlib.util.spec_from_file_location('history_operational', Path(__file__).with_name('history-cache-operational.py'))
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)


class FakeDocker:
    def __init__(self):
        self.objects = {}
        self.removed = []

    def inspect(self, kind, identifier):
        return self.objects[(kind, identifier)]

    def call(self, kind, operation, *args):
        if operation == 'ls':
            if '--format' in args:
                return '\n'.join(identifier for k, identifier in self.objects if k == kind)
            return '\n'.join(identifier for (k, identifier), obj in self.objects.items()
                             if k == kind and (obj.get('Labels') or {}).get(gate.LABEL) == 'owned')
        if operation == 'rm':
            identifier = args[-1]
            self.removed.append((kind, identifier))
            del self.objects[(kind, identifier)]
            return ''
        raise AssertionError('unexpected operation')


class SafetyGuards(unittest.TestCase):
    def test_real_child_receives_exact_lf_bytes_through_runtime_transport(self):
        # Uses the production pipe transport, not a mock of subprocess kwargs.
        # Text-mode stdin on Windows would change each 0a into 0d0a and fail.
        result=gate.byte_transport([sys.executable,'-B','-c',
            'import sys; sys.stdout.buffer.write(sys.stdin.buffer.read().hex().encode("ascii"))'],
            data='one\ntwo\n',timeout=10)
        self.assertEqual(0,result.returncode)
        self.assertEqual(b'6f6e650a74776f0a',result.stdout)
        self.assertEqual(b'',result.stderr)

    def test_success_output_requires_strict_utf8_without_exposing_provider_bytes(self):
        result=SimpleNamespace(returncode=0,stdout=b'private-provider-data\xff',stderr=b'')
        with patch.object(gate.subprocess,'run',return_value=result):
            with self.assertRaises(gate.GateError) as caught:gate.Docker('local').call('info','--format','unused')
        self.assertEqual('Docker output is not UTF-8 (output withheld)',str(caught.exception))

    def test_failure_metadata_never_retains_outputs_or_command_arguments(self):
        secret='synthetic-secret-not-for-receipt'
        result=SimpleNamespace(returncode=23,stdout=('HCSTEP:GENERATE\n'+secret+'\nHCSTEP:'+secret).encode(),stderr=secret.encode())
        docker=gate.Docker('local')
        docker.stage='SETUP'
        with patch.object(gate.subprocess,'run',return_value=result):
            with self.assertRaises(gate.DockerFailure) as caught:docker.call('container','start','-a','-i',secret)
        value=caught.exception.metadata
        self.assertEqual({'operation':'container.start','stage':'SETUP','exit_code':23,'timed_out':False,'timeout_seconds':120,'setup_step':'GENERATE'},value)
        self.assertNotIn(secret,json.dumps(value)+str(caught.exception))
        timeout=subprocess.TimeoutExpired(['secret-argv'],7,output=b'HCSTEP:VERIFY_PKI\nsecret-output',stderr=b'secret-error')
        with patch.object(gate.subprocess,'run',side_effect=timeout):
            with self.assertRaises(gate.DockerFailure) as caught:docker.call('container','start','private-id',timeout=7)
        self.assertEqual(True,caught.exception.metadata['timed_out'])
        self.assertEqual('VERIFY_PKI',caught.exception.metadata['setup_step'])
        self.assertIsNone(caught.exception.metadata['exit_code'])
        self.assertNotIn('secret',json.dumps(caught.exception.metadata))

    def test_setup_capabilities_are_narrow_and_readers_have_none(self):
        obj={'Config':{'User':'0:0'},'HostConfig':{'CapAdd':['CHOWN','DAC_OVERRIDE'],'CapDrop':['ALL'],'ReadonlyRootfs':True,'PortBindings':{},'NetworkMode':'none','Memory':268435456}}
        self.assertEqual(['CHOWN','DAC_OVERRIDE'],gate.runtime_policy(obj,'setup')['cap_add'])
        obj['HostConfig']['CapAdd'].append('FOWNER')
        with self.assertRaises(gate.GateError):gate.runtime_policy(obj,'setup')
        obj['HostConfig']['CapAdd']=[]
        obj['Config']['User']='1000:1000'
        self.assertEqual([],gate.runtime_policy(obj,'java-probe')['cap_add'])
        obj['HostConfig']['CapAdd']=['CHOWN']
        with self.assertRaises(gate.GateError):gate.runtime_policy(obj,'java-probe')

    def test_container_state_snapshot_excludes_runtime_error_text(self):
        value=gate.state_snapshot({'State':{'OOMKilled':True,'ExitCode':137,'Running':False,'Error':'secret-runtime-error'}})
        self.assertEqual({'oom_killed':True,'exit_code':137,'running':False,'error_class':'PRESENT_WITHHELD'},value)
        self.assertNotIn('secret',json.dumps(value))

    def test_remote_context_is_rejected_before_any_daemon_request(self):
        calls=[]
        class RemoteContext:
            def __init__(self, context):pass
            def call(self,*args,**kwargs):
                calls.append(args)
                if args==('context','inspect','reviewed-name'):
                    return json.dumps([{'Endpoints':{'docker':{'Host':'tcp://remote.invalid:2376'}}}])
                raise AssertionError('daemon request attempted')
        args=SimpleNamespace(helper_image=gate.HELPER,context='reviewed-name',revision='a'*40,
                             bundle_sha256='b'*64,manifest_sha256='c'*64,expected_daemon_id='expected')
        with patch.object(gate,'Docker',RemoteContext):result=gate.run(args)
        self.assertEqual('remote daemon prohibited',result['failure'])
        self.assertEqual([('context','inspect','reviewed-name')],calls)
        self.assertEqual([],result['resources'])
        calls.clear()
        args.context='unsafe/context'
        with patch.object(gate,'Docker',RemoteContext):result=gate.run(args)
        self.assertEqual('unsafe context',result['failure'])
        self.assertEqual([],calls)

    def test_embedded_python_probes_parse(self):
        compile(gate.PROBE,'operational-probe','exec')

    def test_remote_and_identity_switch_rejected(self):
        for endpoint in ('tcp://127.0.0.1:2375', 'ssh://root@localhost', 'unix://relative', ''):
            with self.subTest(endpoint=endpoint), self.assertRaises(gate.GateError):
                gate.validate_identity('desktop-linux', endpoint, 'id', 'id')
        with self.assertRaises(gate.GateError):
            gate.validate_identity('desktop-linux', 'unix:///var/run/docker.sock', 'changed', 'approved')
        gate.validate_identity('desktop-linux', 'npipe:////./pipe/dockerDesktopLinuxEngine', 'approved', 'approved')

    def test_collision_cannot_be_adopted_or_deleted(self):
        docker = FakeDocker()
        docker.objects[('volume', 'existing')] = {'Labels': {gate.LABEL: 'owned'}}
        custody = gate.Custody(docker, 'owned')
        with self.assertRaises(gate.GateError):
            custody.vacant('volume', 'existing')
        self.assertEqual([], custody.cleanup())
        self.assertEqual([], docker.removed)

    def test_cleanup_does_not_follow_mutated_labels(self):
        docker = FakeDocker()
        docker.objects[('volume', 'fresh')] = {'Labels': {gate.LABEL: 'owned'}}
        custody = gate.Custody(docker, 'owned')
        custody.record('volume', 'fresh')
        docker.objects[('volume', 'fresh')]['Labels'][gate.LABEL] = 'foreign'
        self.assertEqual([{'kind': 'volume', 'id': 'fresh'}], custody.cleanup())
        self.assertEqual([], docker.removed)

    def test_partial_setup_failure_cleans_only_recorded_ids_in_reverse(self):
        docker = FakeDocker()
        custody = gate.Custody(docker, 'owned')
        for kind, identifier in [('network','net'), ('volume','private'), ('container','helper')]:
            docker.objects[(kind,identifier)] = ({'Config': {'Labels': {gate.LABEL:'owned'}}}
                                                if kind=='container' else {'Labels': {gate.LABEL:'owned'}})
            custody.record(kind,identifier)
        docker.objects[('volume','unrelated')] = {'Labels':{gate.LABEL:'foreign'}}
        self.assertEqual([],custody.cleanup())
        self.assertEqual([('container','helper'),('volume','private'),('network','net')],docker.removed)
        self.assertIn(('volume','unrelated'),docker.objects)

    def test_creation_label_mismatch_is_not_registered(self):
        docker=FakeDocker()
        docker.objects[('volume','foreign')]={'Labels':{gate.LABEL:'other'}}
        custody=gate.Custody(docker,'owned')
        with self.assertRaises(gate.GateError): custody.record('volume','foreign')
        self.assertEqual([],custody.created)


class ArtifactGuards(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.old_root=gate.ROOT
        self.addCleanup(setattr,gate,'ROOT',self.old_root)
        gate.ROOT=Path(temporary.name)
        for source in gate.SOURCES:
            path=gate.ROOT/source
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(b'synthetic-source')
        self.normal=gate.ROOT/'payment-service/build/install/payment-service/lib'
        self.normal.mkdir(parents=True)

    @staticmethod
    def jar(entries):
        output=io.BytesIO()
        with zipfile.ZipFile(output,'w') as zipped:
            for name in entries:zipped.writestr(name,b'offline-nonexecutable-fixture')
        return output.getvalue()

    def bundle(self, extra_probe=(), runtime_classes=('public/Normal.class',)):
        library=self.jar(runtime_classes)
        (self.normal/'runtime.jar').write_bytes(library)
        values={'lib/runtime.jar':library,'probe/probe.jar':self.jar(('com/arman/bank/paymentservice/HistoryCacheOperationalProbe.class',)+tuple(extra_probe))}
        output=io.BytesIO()
        with zipfile.ZipFile(output,'w') as zipped:
            for name,value in values.items():zipped.writestr(name,value)
        archive=output.getvalue()
        manifest=json.dumps({'revision':'a'*40,'source_sha256':{p:hashlib.sha256((gate.ROOT/p).read_bytes()).hexdigest() for p in gate.SOURCES},'files':{p:hashlib.sha256(v).hexdigest() for p,v in values.items()}}).encode()
        return archive,manifest,hashlib.sha256(archive).hexdigest(),hashlib.sha256(manifest).hexdigest(),'a'*40

    def test_closed_artifact_accepts_only_frozen_normal_libs_and_probe(self):
        self.assertEqual({'lib/runtime.jar','probe/probe.jar'},set(gate.verify_bundle(*self.bundle())))

    def test_extra_test_class_is_rejected_even_with_correct_hashes(self):
        with self.assertRaises(gate.GateError):
            gate.verify_bundle(*self.bundle(extra_probe=('com/arman/bank/paymentservice/FinancialFixture.class',)))

    def test_acceptance_fixture_in_normal_library_is_rejected(self):
        with self.assertRaises(gate.GateError):
            gate.verify_bundle(*self.bundle(runtime_classes=('com/arman/PaymentSagaAcceptanceMain.class',)))

    def test_source_drift_and_archive_substitution_fail_closed(self):
        bundle=self.bundle()
        (gate.ROOT/gate.SOURCES[-1]).write_bytes(b'changed-after-build')
        with self.assertRaises(gate.GateError):gate.verify_bundle(*bundle)
        archive,manifest,archive_hash,manifest_hash,revision=self.bundle()
        with self.assertRaises(gate.GateError):gate.verify_bundle(archive+b'tampered',manifest,archive_hash,manifest_hash,revision)


if __name__ == '__main__':
    unittest.main()
