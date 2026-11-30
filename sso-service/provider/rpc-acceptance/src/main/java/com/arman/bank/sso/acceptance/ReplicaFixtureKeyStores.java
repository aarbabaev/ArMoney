package com.arman.bank.sso.acceptance;

import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.*;
import java.util.*;
import java.util.concurrent.TimeUnit;

/** Closed disposable Replica PKI only. Default provider fixture and production generator are unchanged. */
public final class ReplicaFixtureKeyStores {
    static final List<String> ROLES=List.of("gateway-g1","gateway-g2","auth-a","auth-b","user-a","user-b", "wallet-a","wallet-b","payment-a","payment-b","ledger-a","ledger-b","assistant-a","assistant-b","sso-service", "sso-auth-peer","production-controller","rpc-probe","smtp-sink","edge");
    static List<String> dns(String role){
        if(!ROLES.contains(role))throw DriverSettings.refused();
        return switch(role){
            case "gateway-g1"->List.of(role,"app-gateway"); case "auth-a"->List.of(role,"auth-service");
            case "user-a"->List.of(role,"user-service");case "wallet-a"->List.of(role,"wallet-service");
            case "payment-a"->List.of(role,"payment-service");case "ledger-a"->List.of(role,"ledger-service");
            case "assistant-a"->List.of(role,"ai-assistant-service");case "smtp-sink"->List.of("sandbox.smtp.mailtrap.io");
            case "edge"->List.of("fixture.local","replica.fixture.local");default->List.of(role);
        };
    }
    private static void require(boolean value){if(!value)throw DriverSettings.refused();}
    private static void protect(Path path)throws Exception{Files.setPosixFilePermissions(path,PosixFilePermissions.fromString("rw-------"));}
    private static void directory(Path path)throws Exception{require(!Files.exists(path,LinkOption.NOFOLLOW_LINKS));Files.createDirectory(path,PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));}
    private static void write(Path path,String value)throws Exception{Files.writeString(path,value,StandardOpenOption.CREATE_NEW);protect(path);}
    private static void command(long stop,String password,String... arguments)throws Exception{
        long remaining=stop-System.nanoTime();require(remaining>0);
        var all=new ArrayList<String>();all.add(Path.of(System.getProperty("java.home"),"bin","keytool").toString());all.addAll(List.of(arguments));
        var builder=new ProcessBuilder(all).redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD);
        builder.environment().clear();builder.environment().put("FIXTURE_STORE_PASSWORD",password);
        var process=builder.start();try{
            if(!process.waitFor(Math.min(TimeUnit.SECONDS.toNanos(30),remaining),TimeUnit.NANOSECONDS)){process.destroyForcibly();process.waitFor(5,TimeUnit.SECONDS);throw DriverSettings.refused();}
            require(process.exitValue()==0);
        }finally{if(process.isAlive())process.destroyForcibly();}
    }
    static void create(Path config,Path output)throws Exception{
        require(config.isAbsolute()&&output.isAbsolute()&&!Files.isSymbolicLink(config)&&Files.isRegularFile(config,LinkOption.NOFOLLOW_LINKS)&&Files.size(config)<=4096);
        require(config.getParent().toRealPath().equals(config.getParent())&&output.getParent().equals(config.getParent())
            &&Files.getPosixFilePermissions(config).equals(PosixFilePermissions.fromString("rw-------"))
            &&Files.getPosixFilePermissions(config.getParent()).equals(PosixFilePermissions.fromString("rwx------")));
        var values=new Properties(){@Override public synchronized Object put(Object key,Object value){if(containsKey(key))throw DriverSettings.refused();return super.put(key,value);}};
        try(var reader=Files.newBufferedReader(config)){values.load(reader);}
        require(values.stringPropertyNames().equals(Set.of("ca_password","store_password","trust_password")));
        var unique=new HashSet<String>();for(String name:values.stringPropertyNames()){String value=values.getProperty(name);require(value.matches("[a-f0-9]{64}")&&unique.add(value));}
        String caPassword=values.getProperty("ca_password"),storePassword=values.getProperty("store_password"),trustPassword=values.getProperty("trust_password");
        directory(output);Path ca=output.resolve("ca"),secrets=output.resolve("secrets");directory(ca);directory(secrets);
        write(ca.resolve("password"),caPassword+"\n");write(secrets.resolve("keystore-password"),storePassword+"\n");write(secrets.resolve("truststore-password"),trustPassword+"\n");
        long stop=System.nanoTime()+TimeUnit.MINUTES.toNanos(4);Path caStore=ca.resolve("ca.p12"),caCert=ca.resolve("ca.crt");
        command(stop,caPassword,"-genkeypair","-alias","fixture-ca","-dname","CN=ArMoney Replica Fixture CA","-keyalg","RSA","-keysize","2048","-validity","2","-ext","bc:c","-ext","KU=keyCertSign,cRLSign","-storetype","PKCS12","-keystore",caStore.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-keypass:env","FIXTURE_STORE_PASSWORD","-noprompt");protect(caStore);
        command(stop,caPassword,"-exportcert","-rfc","-alias","fixture-ca","-keystore",caStore.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-file",caCert.toString());protect(caCert);
        for(String role:ROLES){
            Path dir=output.resolve(role);directory(dir);Path store=dir.resolve("keystore.p12"),trust=dir.resolve("truststore.p12"),csr=ca.resolve(role+".csr"),cert=dir.resolve("certificate.crt");
            command(stop,storePassword,"-genkeypair","-alias","fixture-key","-dname","CN="+dns(role).getFirst(),"-keyalg","RSA","-keysize","2048","-validity","2","-storetype","PKCS12","-keystore",store.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-keypass:env","FIXTURE_STORE_PASSWORD","-noprompt");protect(store);
            command(stop,storePassword,"-certreq","-alias","fixture-key","-keystore",store.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-file",csr.toString());protect(csr);
            String san=dns(role).stream().map(name->"dns:"+name).collect(java.util.stream.Collectors.joining(","));
            command(stop,caPassword,"-gencert","-rfc","-alias","fixture-ca","-keystore",caStore.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-infile",csr.toString(),"-outfile",cert.toString(),"-validity","2","-ext","SAN="+san,"-ext","KU=digitalSignature,keyEncipherment","-ext","EKU=serverAuth,clientAuth");protect(cert);
            command(stop,storePassword,"-importcert","-alias","fixture-ca","-keystore",store.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-file",caCert.toString(),"-noprompt");
            command(stop,storePassword,"-importcert","-alias","fixture-key","-keystore",store.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-file",cert.toString(),"-noprompt");
            command(stop,trustPassword,"-importcert","-alias","fixture-ca","-storetype","PKCS12","-keystore",trust.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-file",caCert.toString(),"-noprompt");protect(trust);
            if(Set.of("edge","smtp-sink").contains(role)){
                var keys=KeyStore.getInstance("PKCS12");try(var input=Files.newInputStream(store)){keys.load(input,storePassword.toCharArray());}
                var key=keys.getKey("fixture-key",storePassword.toCharArray());require(key instanceof PrivateKey);
                write(dir.resolve("key.pem"),"-----BEGIN PRIVATE KEY-----\n"+Base64.getMimeEncoder(64,new byte[]{'\n'}).encodeToString(key.getEncoded())+"\n-----END PRIVATE KEY-----\n");
            }
        }
    }
    public static void main(String[] args){int code=1;try{require(args.length==2);create(Path.of(args[0]),Path.of(args[1]));code=0;}catch(Exception refused){System.err.println("Replica fixture PKI unavailable");}System.exit(code);}
}
