"""Opt-in technical regression: JDK21 producer recipe and Python3.13+ defaults.

Generate on the JDK host, then verify on a Python host with strict defaults.
No Gradle, Docker, external network, financial authority or POSIX-lifecycle claim.
All credentials and certificates are synthetic; stdout contains fixed metadata.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import http.server
import urllib.error
from unittest.mock import patch

HERE=Path(__file__).resolve().parent

def require(value):
    if not value:raise RuntimeError('technical_ca_regression_rejected') from None

def generate(directory,java_home,distribution):
    require(directory.is_absolute() and not directory.exists() and java_home.is_absolute() and distribution.is_absolute())
    directory.mkdir(mode=0o700)
    source=HERE/'src/main/java/com/arman/bank/sso/acceptance/FixtureKeyStores.java'
    raw=source.read_bytes();text=raw.decode('utf-8');calls=[]
    for line in text.splitlines():
        line=line.strip()
        if line.startswith('command(') and any(token in line for token in ('"-genkeypair"','"-exportcert"','"-certreq"','"-gencert"','"-importcert"')) and not line.startswith('command(trustPassword'):
            calls.append(line.split(';protect',1)[0].rstrip(';')+';')
    require(len(calls)==7)
    extension='"-ext","KU:critical=keyCertSign,cRLSign",'
    require(calls[0].count(extension)==1)
    current=calls[0];legacy=current.replace(extension,'',1)
    code='''package com.arman.bank.sso.acceptance;
import java.nio.file.*;import java.security.*;import java.util.*;
import static com.arman.bank.sso.acceptance.FixtureKeyStores.*;
public final class FixtureCaStrictProbe {
 public static void main(String[] argv)throws Exception {
  Path directory=Path.of(argv[0]);Files.createDirectory(directory);
  Path ca=directory.resolve("ca.p12"),certificate=directory.resolve("ca.crt");
  String caPassword=System.getenv("PROOF_CA_PASSWORD"),password=System.getenv("PROOF_EDGE_PASSWORD");
  if(argv[1].equals("CURRENT")){CURRENT_CALL}else if(argv[1].equals("LEGACY")){LEGACY_CALL}else throw new IllegalArgumentException();
  REMAINING_CALLS
  KeyStore keys=KeyStore.getInstance("PKCS12");try(var input=Files.newInputStream(store)){keys.load(input,password.toCharArray());}
  Key key=keys.getKey("fixture-key",password.toCharArray());
  Files.writeString(directory.resolve("edge.key"),"-----BEGIN PRIVATE KEY-----\\n"+Base64.getMimeEncoder(64,new byte[]{'\\n'}).encodeToString(key.getEncoded())+"\\n-----END PRIVATE KEY-----\\n");
 }
}
'''.replace('CURRENT_CALL',current).replace('LEGACY_CALL',legacy)
    remaining=calls[1]+'\nString dns="fixture.local";Path store=directory.resolve("edge-key.p12"),csr=directory.resolve("edge.csr"),signed=directory.resolve("edge.crt");\n'+'\n'.join(calls[2:])
    code=code.replace('REMAINING_CALLS',remaining)
    classes=directory/'classes';classes.mkdir(mode=0o700)
    copy=directory/'FixtureKeyStores.java';copy.write_bytes(raw)
    probe=directory/'FixtureCaStrictProbe.java';probe.write_text(code,encoding='utf-8')
    suffix='.exe' if os.name=='nt' else ''
    libs=distribution/'lib/*'
    result=subprocess.run([str(java_home/'bin'/('javac'+suffix)),'-cp',str(libs),'-d',str(classes),str(copy),str(probe)],capture_output=True,timeout=30)
    require(result.returncode==0)
    for mode in ('LEGACY','CURRENT'):
        environment=dict(os.environ,PROOF_CA_PASSWORD=secrets.token_hex(32),PROOF_EDGE_PASSWORD=secrets.token_hex(32))
        result=subprocess.run([str(java_home/'bin'/('java'+suffix)),'-cp',str(classes)+os.pathsep+str(libs),
            'com.arman.bank.sso.acceptance.FixtureCaStrictProbe',str(directory/mode),mode],env=environment,
            capture_output=True,timeout=65)
        require(result.returncode==0)
    (directory/'source.json').write_text(json.dumps({'fixture_source_sha256':hashlib.sha256(raw).hexdigest(),
        'legacy_difference':'only CA signing KeyUsage removed','synthetic_only':True})+'\n')

def verify(directory):
    spec=importlib.util.spec_from_file_location('actual_ca_runtime',HERE/'runtime-cases.py')
    runtime=importlib.util.module_from_spec(spec);spec.loader.exec_module(runtime)
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self,*unused):pass
        def do_POST(self):
            length=int(self.headers.get('Content-Length','0'));require(length<=2048);self.rfile.read(length)
            body=b'{"error":"technical_probe_only"}'
            self.send_response(503);self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
    observations=[];flags=[]
    for mode in ('LEGACY','CURRENT'):
        material=directory/mode
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(material/'edge.crt',material/'edge.key')
        server=http.server.HTTPServer(('127.0.0.1',0),Handler);server.socket=context.wrap_socket(server.socket,server_side=True)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        origin='https://fixture.local:'+str(server.server_port)
        data={'origin':'https://fixture.local:8443','gateway_origin':origin,'controller_origin':origin,'ca_file':str(material/'ca.crt')}
        wire=runtime.C.Wire(data);wire.deadline=runtime.time.monotonic()+5
        require(wire.context.check_hostname and wire.context.verify_mode==ssl.CERT_REQUIRED)
        flags.append(int(wire.context.verify_flags));require(flags[-1]&ssl.VERIFY_X509_STRICT)
        ports=runtime.MigrationPorts(wire,wire.deadline)
        original=socket.create_connection
        def connect(address,*args,**kwargs):
            require(address==('fixture.local',server.server_port))
            return original(('127.0.0.1',server.server_port),*args,**kwargs)
        try:
            with patch.dict(runtime.os.environ,{'CI':'true','ARMONEY_DISPOSABLE_CI':'true'}),patch.object(socket,'create_connection',side_effect=connect):
                status,_=ports.public_request('POST','/v1/auth/register',{'synthetic':'technical-only'},None,wire.deadline)
            observations.append({'mode':mode,'result':'HTTP_RESPONSE','http_status':status})
        except urllib.error.URLError as error:
            reason=error.reason
            require(type(reason) is ssl.SSLCertVerificationError)
            observations.append({'mode':mode,'result':'TLS_REJECTED','verify_code':reason.verify_code})
        finally:
            server.shutdown();server.server_close();thread.join(2);require(not thread.is_alive())
    require(flags[0]==flags[1] and observations==[{'mode':'LEGACY','result':'TLS_REJECTED','verify_code':92},
        {'mode':'CURRENT','result':'HTTP_RESPONSE','http_status':503}])
    source=json.loads((directory/'source.json').read_text())
    return {'phase':'fixture_ca_strict','status':'technical_passed','fixture_source_sha256':source['fixture_source_sha256'],
        'python_version':sys.version.split()[0],'verify_flags':flags[0],'check_hostname':True,'observations':observations,
        'business_verified':False,'posix_helper_lifecycle_verified':False}

def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--generate',action='store_true');parser.add_argument('--verify',action='store_true')
    parser.add_argument('--directory',required=True,type=Path);parser.add_argument('--java-home',type=Path)
    parser.add_argument('--distribution',type=Path);args=parser.parse_args()
    try:
        require(args.generate!=args.verify)
        if args.generate:
            require(args.java_home is not None and args.distribution is not None)
            generate(args.directory,args.java_home,args.distribution)
            receipt={'phase':'fixture_ca_generation','status':'technical_generated','business_verified':False}
        else:receipt=verify(args.directory)
        print(json.dumps(receipt,separators=(',',':')));return 0
    except Exception:
        print('{"phase":"fixture_ca_strict","status":"not_verified","business_verified":false}');return 1
if __name__=='__main__':raise SystemExit(main())
