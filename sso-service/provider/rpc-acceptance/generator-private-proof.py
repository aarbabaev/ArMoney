"""Technical synthetic generator/PKI/manifest proof only; never runtime authority.

Fixed public source, image-receipt metadata and checked driver inputs. All generated
credentials and keys stay under private /proof RAM storage. No Docker or services.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat

HERE=Path(__file__).resolve().parent

def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,HERE/filename)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

def require(value):
    if not value:raise ValueError('Technical proof refused')

def run():
    checkpoint='public_inputs'
    receipt={'phase':'synthetic_generator_private_proof','status':'not_verified','business_authority_verified':False}
    try:
        require(os.name=='posix' and os.getuid()==1000)
        root=Path('/proof');details=root.lstat()
        require(root.resolve()==root and not root.is_symlink() and stat.S_IMODE(details.st_mode)==0o700 and details.st_uid==os.getuid())
        output=root/'private';require(not output.exists());output.mkdir(mode=0o700)
        image_file=Path('/public/images.json');distribution=Path('/public/driver')
        require(image_file.is_file() and not image_file.is_symlink() and image_file.stat().st_size<=16384)
        generator=load('private_generator','generate-fixture.py')
        images=generator.image_receipts(generator.strict(image_file.read_bytes()))
        receipt.update(source_revision=images['source_revision'],source_archive_sha256=images['source_archive_sha256'],
            image_receipt_sha256=hashlib.sha256(image_file.read_bytes()).hexdigest(),image_role_count=len(images['roles']))
        java=Path(os.environ['JAVA_HOME'])/'bin/java'
        checkpoint='generator'
        generator.create(output,images,distribution,java)
        checkpoint='manifest_parser'
        runner=load('private_parser','run-acceptance.py')
        manifest=runner.parse_manifest(output/'manifest.json')
        require(manifest['source_revision']==images['source_revision'] and manifest['source_archive_sha256']==images['source_archive_sha256'])
        checkpoint='private_permissions'
        for path in output.iterdir():
            value=path.lstat();require(path.is_file() and not path.is_symlink() and value.st_nlink==1
                and value.st_uid==os.getuid() and stat.S_IMODE(value.st_mode)==0o600)
        require(all('ca.p12' not in entries.values() for entries in manifest['inject'].values()))
        receipt.update(status='technical_passed',checkpoint='complete',tls_role_count=len(generator.ROLES),
            runtime_verified=False,image_ids_observed=False)
        return receipt,0
    except Exception as error:
        if checkpoint=='generator':checkpoint=generator.checkpoint
        receipt.update(checkpoint=checkpoint,category=type(error).__name__ if type(error).__name__ in
            ('ValueError','OSError','KeyError','TimeoutExpired','FileNotFoundError','PermissionError') else 'OtherException')
        return receipt,1

if __name__=='__main__':
    import sys
    if len(sys.argv)!=1:raise SystemExit(1)
    receipt,code=run();print(json.dumps(receipt,separators=(',',':')));raise SystemExit(code)
