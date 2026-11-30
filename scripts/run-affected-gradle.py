"""Run only allowlisted affected Java checks; provision distributions only for fixtures."""
import json
import os
from pathlib import Path
import re
import subprocess

MODULES = frozenset(("platform-runtime", "app-gateway", "auth-service", "user-service", "wallet-service", "payment-service", "ledger-service", "sms-sandbox"))
BANK = sorted(MODULES - {"platform-runtime", "sms-sandbox"})

def command(raw, images, sms_image="false"):
    selected = json.loads(raw)
    if not isinstance(selected, list) or any(not isinstance(x, str) or x not in MODULES for x in selected) or len(selected) != len(set(selected)):
        raise ValueError("Invalid affected module selection")
    if images not in ("true", "false") or sms_image not in ("true", "false"):
        raise ValueError("Invalid fixture selection")
    tasks = ["check"] if set(selected) == MODULES else [f":{module}:check" for module in sorted(selected)]
    if images == "true":
        tasks += [f":{module}:installDist" for module in BANK]
    if sms_image == "true":
        tasks.append(":sms-sandbox:installDist")
    return ["./gradlew", "--no-daemon", *tasks] if tasks else []

MARKER = Path('.gradle/ci-bank-source-revision')

def assert_revision(expected):
    if not re.fullmatch('[0-9a-f]{40}', expected):
        raise ValueError('Exact CI source revision required')
    actual = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=all'], text=True).strip()
    if actual != expected or dirty:
        raise ValueError('Clean exact CI source revision required')

def run(raw, images, dockerfile='', revision='', sms_image='false'):
    MARKER.unlink(missing_ok=True)
    if dockerfile not in ('', 'Dockerfile', 'Dockerfile.ci'):
        raise ValueError('Unsupported bank Dockerfile')
    packaging = dockerfile == 'Dockerfile.ci'
    args = command(raw, images, sms_image)
    if packaging:
        assert_revision(revision)
    if args:
        print("Affected Java tasks: " + " ".join(args[2:]), flush=True)
        subprocess.run(args, check=True)
    else:
        print("No affected Java modules or bank fixture distributions.")
    if packaging and (images == 'true' or sms_image == 'true'):
        assert_revision(revision)
        distributions = (BANK if images == 'true' else []) + (['sms-sandbox'] if sms_image == 'true' else [])
        for service in distributions:
            if not Path(service, 'build', 'install', service, 'bin', service).is_file():
                raise ValueError('Fresh bank distribution missing: ' + service)
        MARKER.parent.mkdir(parents=True, exist_ok=True)
        MARKER.write_text(revision + '\n', encoding='ascii')

if __name__ == "__main__":
    run(os.environ["AFFECTED_MODULES"], os.environ["NEED_BANK_IMAGES"],
        os.environ.get('BANK_DOCKERFILE', ''), os.environ.get('BANK_SOURCE_REVISION', ''),
        os.environ.get('NEED_SMS_IMAGE', 'false'))
